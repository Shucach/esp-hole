/*
 * config.c - persistent settings in NVS (see config.h).
 */
#include "config.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "domain.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "fw_update.h"
#include "gravity.h"
#include "mbedtls/pkcs5.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "qlog.h"
#include "rules.h"
#include "sdkconfig.h"
#include "time_sync.h"
#include "updater.h"
#include "wifi_mgr.h"

static const char *TAG = "config";
static const char *NS = "eh";
static const char *RULES_PART = "rules";

typedef struct {
    uint8_t salt[16];
    uint8_t hash[32];
    uint32_t iterations;
} admin_cred_t;

static SemaphoreHandle_t s_lock;
static eh_settings_t s_cur;
static uint32_t s_boots;

void config_defaults(eh_settings_t *s)
{
    settings_defaults(s, CONFIG_EH_DEFAULT_TX_POWER_QDBM);
}

static esp_err_t nvs_init_part(const char *label)
{
    esp_err_t r = label ? nvs_flash_init_partition(label) : nvs_flash_init();
    if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS %s needs erase (%s)", label ? label : "nvs", esp_err_to_name(r));
        if (label) {
            nvs_flash_erase_partition(label);
            r = nvs_flash_init_partition(label);
        } else {
            nvs_flash_erase();
            r = nvs_flash_init();
        }
    }
    return r;
}

esp_err_t config_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    ESP_ERROR_CHECK(nvs_init_part(NULL));
    esp_err_t r = nvs_init_part(RULES_PART);
    if (r != ESP_OK) {
        ESP_LOGE(TAG, "rules NVS init failed: %s", esp_err_to_name(r));
    }
    eh_settings_t *s = malloc(sizeof(*s));
    config_defaults(s);
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READWRITE, &h) == ESP_OK) {
        size_t len = sizeof(*s);
        eh_settings_t *tmp = malloc(sizeof(*tmp));
        esp_err_t e = nvs_get_blob(h, "cfg", tmp, &len);
        if (e == ESP_OK && len == sizeof(*tmp) && tmp->version == EH_SETTINGS_VERSION && tmp->size == sizeof(*tmp)) {
            char err[96];
            if (config_validate(tmp, err, sizeof(err))) {
                *s = *tmp;
            } else {
                ESP_LOGW(TAG, "stored settings invalid (%s), using defaults", err);
            }
        } else if (e == ESP_OK) {
            ESP_LOGW(TAG, "settings format changed (v%u, %u bytes): defaults loaded, Wi-Fi and password kept",
                     (unsigned)tmp->version, (unsigned)len);
        }
        free(tmp);
        nvs_get_u32(h, "boots", &s_boots);
        s_boots++;
        nvs_set_u32(h, "boots", s_boots);
        nvs_commit(h);
        nvs_close(h);
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_cur = *s;
    xSemaphoreGive(s_lock);
    free(s);
    return ESP_OK;
}

uint32_t config_boot_count(void)
{
    return s_boots;
}

void config_get(eh_settings_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_cur;
    xSemaphoreGive(s_lock);
}

bool config_validate(const eh_settings_t *s, char *err, size_t errlen)
{
    uint32_t own_ip = 0, own_gw = 0, mask = 0;
    wifi_mgr_get_ip(&own_ip, &mask, &own_gw);
    return settings_validate(s, own_ip, own_gw, err, errlen);
}

void config_apply(const eh_settings_t *s)
{
    dns_engine_cfg_t d = s->dns;
    memcpy(d.hostname, s->hostname, sizeof(d.hostname));
    dns_engine_set_config(&d);
    qlog_set_enabled(s->qlog_enabled);
    setenv("TZ", s->tz, 1);
    tzset();
}

esp_err_t config_set(const eh_settings_t *in, char *err, size_t errlen)
{
    eh_settings_t *s = malloc(2 * sizeof(*s)); /* too big for the console's stack */
    if (!s) {
        if (err) {
            snprintf(err, errlen, "not saved: out of memory");
        }
        return ESP_ERR_NO_MEM;
    }
    eh_settings_t *old = s + 1;
    *s = *in;
    s->version = EH_SETTINGS_VERSION;
    s->size = sizeof(*s);
    memcpy(s->dns.hostname, s->hostname, sizeof(s->dns.hostname));
    if (!config_validate(s, err, errlen)) {
        free(s);
        return ESP_ERR_INVALID_ARG;
    }
    if (fw_update_pending()) { /* the previous firmware may not understand the new record */
        if (err) {
            snprintf(err, errlen, "not saved: the new firmware is still being tested, try again in a minute");
        }
        free(s);
        return ESP_ERR_INVALID_STATE;
    }
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_blob(h, "cfg", s, sizeof(*s));
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (r != ESP_OK) {
        if (err) {
            snprintf(err, errlen, "NVS write failed: %s", esp_err_to_name(r));
        }
        free(s);
        return r;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *old = s_cur;
    s_cur = *s;
    xSemaphoreGive(s_lock);
    config_apply(s);
    if (strcmp(old->ntp[0], s->ntp[0]) || strcmp(old->ntp[1], s->ntp[1])) {
        time_sync_restart();
    }
    wifi_mgr_settings_changed(old, s);
    free(s);
    return ESP_OK;
}

bool config_wifi_get(char ssid[33], char pass[65])
{
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t l1 = 33, l2 = 65;
    bool ok = nvs_get_str(h, "wifi_ssid", ssid, &l1) == ESP_OK && l1 > 1;
    if (ok && nvs_get_str(h, "wifi_pass", pass, &l2) != ESP_OK) {
        pass[0] = '\0';
    }
    nvs_close(h);
    return ok;
}

esp_err_t config_wifi_set(const char *ssid, const char *pass)
{
    if (!ssid || !ssid[0] || strlen(ssid) > 32 || (pass && strlen(pass) > 64) ||
        (pass && pass[0] && strlen(pass) < 8)) {
        return ESP_ERR_INVALID_ARG;
    }
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r != ESP_OK) {
        return r;
    }
    r = nvs_set_str(h, "wifi_ssid", ssid);
    if (r == ESP_OK) {
        r = nvs_set_str(h, "wifi_pass", pass ? pass : "");
    }
    if (r == ESP_OK) {
        r = nvs_commit(h);
    }
    nvs_close(h);
    return r;
}

static volatile bool s_admin_known; /* a password was seen or set: no need to ask NVS again */

static bool admin_load(admin_cred_t *c)
{
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t len = sizeof(*c);
    bool ok = nvs_get_blob(h, "admin", c, &len) == ESP_OK && len == sizeof(*c) && c->iterations >= 1000;
    nvs_close(h);
    return ok;
}

bool config_admin_is_set(void)
{
    if (s_admin_known) {
        return true;
    }
    /* Only "there is no such entry" means that the setup is open to everybody;
     * a read error must not. */
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READONLY, &h);
    if (r == ESP_OK) {
        size_t len = 0;
        r = nvs_get_blob(h, "admin", NULL, &len);
        nvs_close(h);
    }
    if (r == ESP_OK) {
        s_admin_known = true;
    }
    return r != ESP_ERR_NVS_NOT_FOUND;
}

static int derive(const char *pw, const uint8_t salt[16], uint32_t iter, uint8_t out[32])
{
    return mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)pw, strlen(pw), salt, 16, iter,
                                         32, out);
}

bool config_admin_check(const char *password)
{
    admin_cred_t c;
    if (!password || !admin_load(&c)) {
        return false;
    }
    uint8_t out[32];
    if (derive(password, c.salt, c.iterations, out) != 0) {
        return false;
    }
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= out[i] ^ c.hash[i];
    }
    return diff == 0;
}

esp_err_t config_admin_set(const char *password)
{
    if (!password || strlen(password) < 8 || strlen(password) > 64) {
        return ESP_ERR_INVALID_ARG;
    }
    admin_cred_t c;
    esp_fill_random(c.salt, sizeof(c.salt));
    c.iterations = CONFIG_EH_PBKDF2_ITERATIONS;
    if (derive(password, c.salt, c.iterations, c.hash) != 0) {
        return ESP_FAIL;
    }
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_blob(h, "admin", &c, sizeof(c));
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (r == ESP_OK) {
        s_admin_known = true;
    }
    return r;
}

esp_err_t config_rules_load(void)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open_from_partition(RULES_PART, "rules", NVS_READONLY, &h);
    if (r == ESP_ERR_NVS_NOT_FOUND) { /* nothing saved yet */
        rules_clear(RULES_ALLOW);
        rules_clear(RULES_DENY);
        return ESP_OK;
    }
    if (r != ESP_OK) {
        return r;
    }
    const char *keys[2] = {"allow", "deny"};
    for (int i = 0; i < 2; i++) {
        size_t len = 0;
        esp_err_t e = nvs_get_blob(h, keys[i], NULL, &len);
        if (e == ESP_ERR_NVS_NOT_FOUND || (e == ESP_OK && len == 0)) {
            rules_clear((rules_list_t)i);
            continue;
        }
        char *buf = e == ESP_OK ? malloc(len) : NULL;
        if (e == ESP_OK) {
            e = buf ? nvs_get_blob(h, keys[i], buf, &len) : ESP_ERR_NO_MEM;
        }
        if (e == ESP_OK) {
            uint32_t bad = 0;
            int n = rules_load_text((rules_list_t)i, buf, len, &bad);
            if (n >= 0) {
                ESP_LOGI(TAG, "%s rules: %d loaded, %u rejected", keys[i], n, (unsigned)bad);
            } else {
                e = ESP_ERR_NO_MEM;
            }
        }
        free(buf);
        if (e != ESP_OK) {
            ESP_LOGE(TAG, "%s rules not loaded: %s", keys[i], esp_err_to_name(e));
            r = e;
        }
    }
    nvs_close(h);
    return r;
}

esp_err_t config_rules_save(void)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open_from_partition(RULES_PART, "rules", NVS_READWRITE, &h);
    if (r == ESP_OK) {
        const char *keys[2] = {"allow", "deny"};
        for (int i = 0; i < 2 && r == ESP_OK; i++) {
            size_t need = rules_export((rules_list_t)i, NULL, 0) + 1;
            char *buf = malloc(need);
            if (!buf) {
                r = ESP_ERR_NO_MEM;
                break;
            }
            size_t n = rules_export((rules_list_t)i, buf, need);
            r = nvs_set_blob(h, keys[i], buf, n);
            free(buf);
        }
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (r != ESP_OK) {
        /* Filter by what is stored, not by rules that vanish at the next boot. */
        ESP_LOGE(TAG, "rules not saved (%s), back to the stored ones", esp_err_to_name(r));
        config_rules_load();
    }
    return r;
}

esp_err_t config_srcmeta_load(cfg_srcmeta_t meta[EH_MAX_SOURCES])
{
    memset(meta, 0, sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES);
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READONLY, &h);
    if (r != ESP_OK) {
        return r;
    }
    size_t len = sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES;
    r = nvs_get_blob(h, "srcmeta", meta, &len);
    if (r == ESP_OK && len != sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES) {
        memset(meta, 0, sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES);
    }
    nvs_close(h);
    return r;
}

esp_err_t config_srcmeta_save(const cfg_srcmeta_t meta[EH_MAX_SOURCES])
{
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_blob(h, "srcmeta", meta, sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES);
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    return r;
}

uint32_t config_db_tries_get(void)
{
    uint32_t n = 0;
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u32(h, "dbtries", &n);
        nvs_close(h);
    }
    return n;
}

esp_err_t config_db_tries_set(uint32_t n)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_u32(h, "dbtries", n);
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    return r;
}

bool config_alert_get(upd_alert_t *a)
{
    memset(a, 0, sizeof(*a));
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    size_t len = sizeof(*a);
    bool ok = nvs_get_blob(h, "lalert", a, &len) == ESP_OK && len == sizeof(*a) && a->kind <= UPD_ALERT_DROPPED &&
              memchr(a->list, 0, sizeof(a->list));
    nvs_close(h);
    if (!ok) {
        memset(a, 0, sizeof(*a));
    }
    return ok;
}

esp_err_t config_alert_set(const upd_alert_t *a)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_blob(h, "lalert", a, sizeof(*a));
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    return r;
}

void config_fw_rec_get(fw_rec_t *r)
{
    memset(r, 0, sizeof(*r));
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    size_t len = sizeof(*r);
    if (nvs_get_blob(h, "fwrec", r, &len) != ESP_OK || len != sizeof(*r) || r->state > FW_REC_ROLLED_BACK ||
        !memchr(r->version, 0, sizeof(r->version)) || !memchr(r->from, 0, sizeof(r->from))) {
        memset(r, 0, sizeof(*r));
    }
    nvs_close(h);
}

esp_err_t config_fw_rec_set(const fw_rec_t *rec)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_blob(h, "fwrec", rec, sizeof(*rec));
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    return r;
}

static bool get_flag(const char *key, bool dflt)
{
    uint8_t on = dflt;
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u8(h, key, &on);
        nvs_close(h);
    }
    return on != 0;
}

static esp_err_t set_flag(const char *key, bool on)
{
    nvs_handle_t h;
    esp_err_t r = nvs_open(NS, NVS_READWRITE, &h);
    if (r == ESP_OK) {
        r = nvs_set_u8(h, key, on);
        if (r == ESP_OK) {
            r = nvs_commit(h);
        }
        nvs_close(h);
    }
    return r;
}

bool config_fw_auto_get(void)
{
    return get_flag("fwauto", true);
}

esp_err_t config_fw_auto_set(bool on)
{
    return set_flag("fwauto", on);
}

bool config_fw_pre_get(void)
{
    return get_flag("fwpre", false);
}

esp_err_t config_fw_pre_set(bool on)
{
    return set_flag("fwpre", on);
}

esp_err_t config_factory_reset(void)
{
    ESP_LOGW(TAG, "factory reset");
    /* Private data first: the database is locked while lists or firmware are
     * downloaded, and the power may be cut before that ends. */
    nvs_flash_deinit_partition(RULES_PART);
    nvs_flash_erase_partition(RULES_PART);
    nvs_flash_deinit();
    esp_err_t r = nvs_flash_erase();
    if (updater_claim()) {
        gravity_erase_all();
    } else {
        ESP_LOGW(TAG, "an update is running, the blocklist database (public data) stays");
    }
    return r;
}
