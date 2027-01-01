/*
 * fw_update.c - firmware update over the air (see fw_update.h).  Decisions are
 * in components/eh_app/fw_policy.c.
 */
#include "fw_update.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "config.h"
#include "dns_cache.h"
#include "esp_app_desc.h"
#include "esp_app_format.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "fw_keys.h"
#include "gravity.h"
#include "https.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"
#include "plat.h"
#include "sdkconfig.h"
#include "storage.h"
#include "time_sync.h"
#include "upd_policy.h"
#include "updater.h"
#include "wifi_mgr.h"

#pragma GCC diagnostic ignored "-Wformat-truncation"

static const char *TAG = "fw";

#define SECTOR 4096
#define MANIFEST_NAME "esphole-update.txt"
#define URL_CAP 200
#define DOWNLOAD_LIMIT_MS (15 * 60 * 1000) /* all attempts together */
#define DOWNLOAD_TRIES 3
#define INFO_LIMIT_MS 60000        /* manifest, list of releases */
#define RELEASES_MAX (512 * 1024)  /* 10 releases: ~15 KB with few files each */

/* fw_policy.c reads the application descriptor by offset */
_Static_assert(sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t) == 32, "image header");
_Static_assert(offsetof(esp_app_desc_t, version) == 16 && offsetof(esp_app_desc_t, project_name) == 48, "app desc");
_Static_assert(FW_HEAD_MIN >= 32 + 48 + 32, "FW_HEAD_MIN");

static SemaphoreHandle_t s_lock;
static fw_status_t s_st;
static char s_want[16];        /* version the admin confirmed */
static fw_manifest_t *s_offer; /* found by the last check, NULL = nothing newer */
static volatile bool s_pending;
static uint32_t s_last_check; /* uptime */
static bool s_last_ok;

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

static void set_state(fw_state_t s)
{
    lock();
    s_st.state = s;
    s_st.bytes = s_st.total = 0;
    unlock();
}

static void set_result(const char *msg)
{
    lock();
    strlcpy(s_st.result, msg, sizeof(s_st.result));
    unlock();
    ESP_LOGI(TAG, "%s", msg);
}

static void save_rec(const fw_rec_t *r)
{
    lock();
    s_st.rec = *r;
    unlock();
    if (config_fw_rec_set(r) != ESP_OK) {
        ESP_LOGW(TAG, "cannot store the update record");
    }
}

/* ---- check --------------------------------------------------------------- */

static bool signature_ok(const uint8_t *sig, size_t siglen, const char *body, size_t len)
{
    uint8_t hash[32];
    if (mbedtls_sha256((const unsigned char *)body, len, hash, 0) != 0) {
        return false;
    }
    for (size_t i = 0; i < sizeof(k_fw_keys) / sizeof(k_fw_keys[0]); i++) {
        mbedtls_pk_context pk;
        mbedtls_pk_init(&pk);
        bool ok = mbedtls_pk_parse_public_key(&pk, k_fw_keys[i], sizeof(k_fw_keys[i])) == 0 &&
                  mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, siglen) == 0;
        mbedtls_pk_free(&pk);
        if (ok) {
            return true;
        }
    }
    return false;
}

/* The whole manifest, NUL-terminated; NULL and *err on failure. */
static char *fetch_manifest(const char *url, size_t *len, char *err, size_t errlen)
{
    https_resp_t hr;
    esp_http_client_handle_t c = https_open(url, NULL, NULL, HTTPS_TX_BUF_LONG, INFO_LIMIT_MS, &hr, err, errlen);
    if (!c) {
        return NULL;
    }
    char *buf = NULL;
    if (hr.status == 404) {
        snprintf(err, errlen, "the release has no update information");
    } else if (hr.status != 200) {
        snprintf(err, errlen, "HTTP %d", hr.status);
    } else if (!(buf = malloc(FW_MANIFEST_MAX + 1))) {
        snprintf(err, errlen, "out of memory");
    } else {
        size_t n = 0;
        int r = 1;
        while (n < FW_MANIFEST_MAX && (r = esp_http_client_read(c, buf + n, (int)(FW_MANIFEST_MAX - n))) > 0) {
            n += (size_t)r;
        }
        buf[n] = '\0';
        *len = n;
        if (r != 0 || !esp_http_client_is_complete_data_received(c)) {
            snprintf(err, errlen, n == FW_MANIFEST_MAX ? "update information is too large" : "connection closed early");
            free(buf);
            buf = NULL;
        }
    }
    https_close(c);
    return buf;
}

/* The highest version among all releases, pre-releases included; "" if there is none. */
static bool find_release(char version[16], bool *pre, char *err, size_t errlen)
{
    https_resp_t hr;
    esp_http_client_handle_t c = https_open(CONFIG_EH_FW_RELEASES_API "?per_page=10", NULL, NULL, HTTPS_TX_BUF,
                                            INFO_LIMIT_MS, &hr, err, errlen);
    if (!c) {
        return false;
    }
    struct {
        fw_releases_t scan;
        char buf[1024];
    } *t = malloc(sizeof(*t));
    bool ok = false;
    if (hr.status != 200) {
        snprintf(err, errlen, "HTTP %d", hr.status); /* 403, 429: asked too often from this address */
    } else if (!t) {
        snprintf(err, errlen, "out of memory");
    } else {
        fw_releases_begin(&t->scan);
        int r = 1;
        for (size_t n = 0; n < RELEASES_MAX; n += (size_t)r) {
            r = esp_http_client_read(c, t->buf, sizeof(t->buf));
            if (r <= 0) {
                break;
            }
            fw_releases_feed(&t->scan, t->buf, (size_t)r);
        }
        ok = r == 0 && fw_releases_end(&t->scan);
        if (ok) {
            strlcpy(version, t->scan.best, 16);
            *pre = t->scan.best_pre;
        } else {
            snprintf(err, errlen, "list not readable");
        }
    }
    free(t);
    https_close(c);
    return ok;
}

/* Fetch and check one manifest. */
static fw_offer_t look_at(const char *url, fw_manifest_t *m, char *res, size_t reslen)
{
    size_t len = 0;
    char *buf = fetch_manifest(url, &len, res, reslen);
    if (!buf) {
        return FW_INVALID;
    }
    uint8_t sig[FW_SIG_MAX];
    size_t siglen, blen;
    const char *body;
    fw_offer_t offer = FW_INVALID;
    if (!fw_manifest_split(buf, len, sig, &siglen, &body, &blen) || !signature_ok(sig, siglen, body, blen)) {
        snprintf(res, reslen, "the signature of the update information is wrong");
    } else {
        const esp_partition_t *p = storage_fw_partition(0);
        offer = fw_manifest_parse(body, CONFIG_IDF_TARGET, esp_app_get_description()->version,
                                  p ? p->size : UINT32_MAX, m, res, reslen);
        if (offer == FW_NEWER && !p) {
            offer = FW_NEEDS_USB; /* old partition table */
        }
    }
    free(buf);
    return offer;
}

static bool run_check(char *res, size_t reslen)
{
    size_t freeb = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    if (!upd_heap_ok(freeb, heap_caps_get_largest_free_block(MALLOC_CAP_8BIT))) {
        snprintf(res, reslen, "not enough free RAM (%u KB)", (unsigned)(freeb / 1024));
        return false;
    }
    fw_manifest_t *m = malloc(sizeof(*m));
    if (!m) {
        snprintf(res, reslen, "out of memory");
        return false;
    }
    lock();
    const bool allow_pre = s_st.allow_pre; /* cannot change during a check */
    unlock();
    char url[URL_CAP], newest[16] = "", err[64] = "";
    bool pre = false, pre_usb = false, complete = true;
    fw_offer_t offer = FW_INVALID;
    if (allow_pre) {
        complete = find_release(newest, &pre, err, sizeof(err));
        /* A full release comes only from "latest" below: marking an older one as
         * the latest has to withdraw a bad one for everybody. */
        if (pre && newest[0] && fw_version_cmp(newest, esp_app_get_description()->version) > 0) {
            snprintf(url, sizeof(url), CONFIG_EH_FW_RELEASES_URL "/download/v%s/" MANIFEST_NAME, newest);
            offer = look_at(url, m, res, reslen);
            pre_usb = offer == FW_NEEDS_USB;
            if (offer == FW_INVALID) {
                strlcpy(err, res, sizeof(err));
                complete = false;
            }
            if (offer != FW_NEWER) {
                ESP_LOGI(TAG, "%s cannot be installed here, looking at the latest full release", newest);
            }
        }
    }
    if (offer != FW_NEWER) { /* also when the newest one is of no use for this board */
        pre = false;
        res[0] = '\0';
        offer = look_at(CONFIG_EH_FW_RELEASES_URL "/latest/download/" MANIFEST_NAME, m, res, reslen);
    }
    if (offer == FW_INVALID) {
        free(m); /* what was found earlier stays */
        return false;
    }
    if (offer == FW_UP_TO_DATE) {
        if (pre_usb) {
            snprintf(res, reslen, "up to date; pre-release %s has to be installed over USB", newest);
        } else if (!res[0]) { /* else: newer, but not for this board */
            snprintf(res, reslen, "up to date");
        }
    } else {
        snprintf(res, reslen, "%s %s is available%s", pre ? "pre-release" : "version", m->version,
                 offer == FW_NEEDS_USB ? " (USB only)" : "");
    }
    if (!complete) {
        const size_t n = strlen(res);
        snprintf(res + n, reslen - n, "; pre-releases not checked: %s", err);
    }
    lock();
    if (!complete && s_offer && s_st.available_pre &&
        (offer == FW_UP_TO_DATE || fw_version_cmp(s_offer->version, m->version) > 0)) {
        unlock(); /* nothing says that the pre-release found earlier is gone */
        free(m);
        return false;
    }
    fw_manifest_t *old = s_offer;
    s_offer = offer == FW_UP_TO_DATE ? NULL : m;
    strlcpy(s_st.available, s_offer ? m->version : "", sizeof(s_st.available));
    s_st.available_pre = s_offer && pre;
    s_st.needs_usb = offer == FW_NEEDS_USB;
    s_st.last_check = plat_epoch();
    unlock();
    free(old);
    if (offer == FW_UP_TO_DATE) {
        free(m);
    }
    return complete;
}

/* ---- installation ---------------------------------------------------------- */

/* 0 = ok, 1 = network trouble (worth another try), -1 = refused / broken. */
static int download(const esp_partition_t *part, const fw_manifest_t *m, uint32_t limit_ms, char *err, size_t errlen)
{
    char url[URL_CAP];
    snprintf(url, sizeof(url), CONFIG_EH_FW_RELEASES_URL "/download/v%s/%s", m->version, m->file);
    https_resp_t hr;
    esp_http_client_handle_t c = https_open(url, NULL, NULL, HTTPS_TX_BUF_LONG, limit_ms, &hr, err, errlen);
    if (!c) {
        return 1;
    }
    int rc = 1;
    uint8_t *buf = malloc(2 * SECTOR), *head = buf ? buf + SECTOR : NULL;
    mbedtls_sha256_context sha;
    mbedtls_sha256_init(&sha);
    if (!buf) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (hr.status != 200) {
        snprintf(err, errlen, "HTTP %d", hr.status);
        goto out;
    }
    if (hr.length > 0 && hr.length != (int64_t)m->size) {
        snprintf(err, errlen, "the file has another size than announced");
        rc = -1;
        goto out;
    }
    lock();
    s_st.total = m->size;
    unlock();
    mbedtls_sha256_starts(&sha, 0);
    for (uint32_t off = 0; off < m->size; off += SECTOR) {
        const size_t want = m->size - off < SECTOR ? m->size - off : SECTOR;
        for (size_t n = 0; n < want;) {
            int r = esp_http_client_read(c, (char *)buf + n, (int)(want - n));
            if (r <= 0) {
                snprintf(err, errlen, "the connection was lost at %u of %u KB", (unsigned)((off + n) / 1024),
                         (unsigned)(m->size / 1024));
                goto out;
            }
            n += (size_t)r;
        }
        mbedtls_sha256_update(&sha, buf, want);
        memset(buf + want, 0xFF, SECTOR - want);
        if (off == 0) {
            rc = -1;
            if (!fw_image_head_ok(buf, want, m->version, err, errlen)) {
                goto out;
            }
            rc = 1;
            memcpy(head, buf, SECTOR); /* written last: without it the slot cannot be started */
        }
        if (esp_partition_erase_range(part, off, SECTOR) != ESP_OK ||
            (off > 0 && esp_partition_write(part, off, buf, SECTOR) != ESP_OK)) {
            snprintf(err, errlen, "flash write failed");
            rc = -1;
            goto out;
        }
        lock();
        s_st.bytes = off + want;
        unlock();
    }
    uint8_t digest[32];
    mbedtls_sha256_finish(&sha, digest);
    if (memcmp(digest, m->sha256, sizeof(digest)) != 0) {
        snprintf(err, errlen, "the downloaded file is damaged (checksum)");
        goto out;
    }
    rc = 0;
    if (esp_partition_write(part, 0, head, SECTOR) != ESP_OK) {
        snprintf(err, errlen, "flash write failed");
        rc = -1;
    }
out:
    mbedtls_sha256_free(&sha);
    free(buf);
    https_close(c);
    return rc;
}

/* Returns only on failure. */
static void run_install(char *res, size_t reslen)
{
    char err[80] = "";
    fw_manifest_t *m = malloc(sizeof(*m));
    if (!m) {
        snprintf(res, reslen, "out of memory");
        return;
    }
    lock();
    /* it may have been withdrawn or replaced since the button was pressed */
    const bool offered = s_offer && !s_st.needs_usb && strcmp(s_offer->version, s_want) == 0;
    if (offered) {
        *m = *s_offer;
    }
    unlock();
    if (!offered) {
        snprintf(res, reslen, "not installed: the version is no longer available");
        free(m);
        return;
    }
    size_t freeb = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    if (upd_lend_cache(0, freeb)) {
        cache_suspend();
        freeb = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    }
    const int slot = gravity_slot_borrow(); /* blocking goes on with the active database */
    const esp_partition_t *part = storage_fw_partition(slot);
    int rc = -1;
    if (!upd_heap_ok(freeb, heap_caps_get_largest_free_block(MALLOC_CAP_8BIT))) {
        snprintf(err, sizeof(err), "not enough free RAM (%u KB)", (unsigned)(freeb / 1024));
    } else {
        ESP_LOGI(TAG, "installing %s into %s", m->version, part->label);
        const int64_t end = plat_ms() + DOWNLOAD_LIMIT_MS;
        for (int i = 1; (rc = download(part, m, (uint32_t)(end - plat_ms()), err, sizeof(err))) > 0; i++) {
            ESP_LOGW(TAG, "attempt %d: %s", i, err);
            if (i == DOWNLOAD_TRIES || end - plat_ms() < 60000) {
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(3000 * i));
        }
    }
    ESP_LOGI(TAG, "lowest free heap %u", (unsigned)esp_get_minimum_free_heap_size());
    if (rc == 0) {
        esp_err_t e = esp_ota_set_boot_partition(part); /* checks the whole image once more */
        if (e == ESP_OK) {
            /* only now: a restart before this point starts the old firmware,
             * which must not report that the new one failed */
            fw_rec_t rec = {.state = FW_REC_INSTALLING, .target = part->address};
            strlcpy(rec.version, m->version, sizeof(rec.version));
            strlcpy(rec.from, esp_app_get_description()->version, sizeof(rec.from));
            save_rec(&rec);
            set_result("installed, restarting");
            set_state(FW_RESTARTING);
            vTaskDelay(pdMS_TO_TICKS(3000)); /* the web page sees it */
            esp_restart();
        }
        snprintf(err, sizeof(err), "the image was not accepted: %s", esp_err_to_name(e));
        esp_partition_erase_range(part, 0, SECTOR);
    }
    gravity_slot_return();
    if (!cache_resume()) {
        ESP_LOGW(TAG, "no memory for the DNS cache yet, will retry");
    }
    snprintf(res, reslen, "not installed: %s", err);
    free(m);
}

/* ---- task ----------------------------------------------------------------- */

static void fw_task(void *arg)
{
    const bool install = arg != NULL;
    char res[sizeof(s_st.result)] = "";
    if (install) {
        run_install(res, sizeof(res));
    } else {
        s_last_ok = run_check(res, sizeof(res));
        s_last_check = plat_uptime_s();
    }
    set_result(res);
    set_state(FW_IDLE);
    updater_release();
    vTaskDelete(NULL);
}

static bool start_task(bool install, char *err, size_t errlen)
{
    if (s_pending) {
        snprintf(err, errlen, "the new firmware is still being tested, try again in a minute");
        return false;
    }
    if (!updater_claim()) {
        snprintf(err, errlen, "another update is running, try again when it is finished");
        return false;
    }
    lock();
    s_st.state = install ? FW_DOWNLOADING : FW_CHECKING;
    s_st.bytes = s_st.total = 0;
    s_st.result[0] = '\0';
    unlock();
    if (xTaskCreate(fw_task, "fw_update", 8192, install ? (void *)1 : NULL, 3, NULL) != pdPASS) {
        set_state(FW_IDLE);
        updater_release();
        snprintf(err, errlen, "not enough memory");
        return false;
    }
    return true;
}

bool fw_update_check(char *err, size_t errlen)
{
    return start_task(false, err, errlen);
}

bool fw_update_install(const char *version, char *err, size_t errlen)
{
    lock();
    bool ok = s_st.state == FW_IDLE && s_offer && !s_st.needs_usb && version && strcmp(version, s_offer->version) == 0;
    if (ok) {
        strlcpy(s_want, version, sizeof(s_want));
    }
    const bool idle = s_st.state == FW_IDLE;
    unlock();
    if (!idle) {
        snprintf(err, errlen, "another update is running, try again when it is finished");
        return false;
    }
    if (!ok) {
        snprintf(err, errlen, "this version is not available, check for updates first");
        return false;
    }
    return start_task(true, err, errlen);
}

void fw_update_tick(void)
{
    if (s_pending || !s_st.auto_check || s_st.state != FW_IDLE || !wifi_mgr_connected() || !time_synced() ||
        plat_uptime_s() < fw_next_check(s_last_check, s_last_ok)) {
        return;
    }
    char err[80];
    start_task(false, err, sizeof(err)); /* busy: next minute */
}

/* ---- self-check of new firmware ------------------------------------------ */

static int probe_socket(int type, uint16_t port)
{
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv = {.tv_sec = 8}; /* the web server gives a slow client up to 5 s (CLIENT_WAIT_MS) */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The DNS server answers a query for its own name (no upstream needed). */
static bool dns_answers(void)
{
    uint8_t q[12 + 1 + 32 + 5] = {0}, r[128];
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return false;
    }
    config_get(s);
    const size_t n = strlen(s->hostname); /* 1-31 characters, one label (settings_validate) */
    memcpy(q + 13, s->hostname, n);
    free(s);
    uint32_t id = esp_random();
    memcpy(q, &id, 2);
    q[2] = 1; /* RD */
    q[5] = 1; /* one question */
    q[12] = (uint8_t)n;
    q[13 + n + 2] = 1; /* type A */
    q[13 + n + 4] = 1; /* class IN */
    const int len = (int)(13 + n + 5);
    int fd = probe_socket(SOCK_DGRAM, 53);
    bool ok = fd >= 0 && send(fd, q, (size_t)len, 0) == len && recv(fd, r, sizeof(r), 0) >= 12 &&
              memcmp(r, q, 2) == 0 && (r[2] & 0x80) && (r[3] & 0x0F) == 0;
    if (fd >= 0) {
        close(fd);
    }
    return ok;
}

static bool web_answers(void)
{
    static const char req[] = "GET /api/auth HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    static const char want[] = "HTTP/1.1 200";
    char r[sizeof(want)] = "";
    size_t got = 0;
    int fd = probe_socket(SOCK_STREAM, 80);
    if (fd >= 0 && send(fd, req, sizeof(req) - 1, 0) == (int)sizeof(req) - 1) {
        int n;
        while (got < sizeof(want) - 1 && (n = recv(fd, r + got, sizeof(want) - 1 - got, 0)) > 0) {
            got += (size_t)n;
        }
    }
    bool ok = strcmp(r, want) == 0;
    if (fd >= 0) {
        close(fd);
    }
    return ok;
}

static void confirm(void)
{
    esp_err_t e = esp_ota_mark_app_valid_cancel_rollback();
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "cannot confirm the firmware: %s", esp_err_to_name(e));
        return;
    }
    fw_rec_t rec = s_st.rec;
    if (rec.state == FW_REC_INSTALLING) {
        rec.state = FW_REC_DONE;
        save_rec(&rec);
    }
    s_pending = false;
    storage_lock(false); /* the slot of the old firmware belongs to the database now */
    set_state(FW_IDLE);
    updater_release();
    ESP_LOGI(TAG, "firmware %s confirmed after %u s", esp_app_get_description()->version, (unsigned)plat_uptime_s());
}

static void trial_task(void *arg)
{
    uint32_t good = 0;
    while (s_pending) {
        vTaskDelay(pdMS_TO_TICKS(FW_CHECK_PERIOD_S * 1000));
        bool wifi = wifi_mgr_connected(), dns = wifi && dns_answers(), web = dns && web_answers();
        ESP_LOGI(TAG, "self-check: Wi-Fi %d, DNS %d, web %d", wifi, dns, web);
        fw_verdict_t v = fw_check_step(&good, web, plat_uptime_s());
        if (v == FW_CHECK_CONFIRM) {
            confirm();
        } else if (v == FW_CHECK_ROLLBACK) {
            ESP_LOGE(TAG, "new firmware does not work here: back to the previous one");
            esp_ota_mark_app_invalid_rollback_and_reboot();
            ESP_LOGE(TAG, "there is no previous firmware, keeping this one");
            confirm();
        }
    }
    vTaskDelete(NULL);
}

/* ---- start, status --------------------------------------------------------- */

/* The self-check did not come to an end, or start-up hangs before it. */
static void trial_over(void *arg)
{
    if (s_pending) {
        ESP_LOGE(TAG, "new firmware was not confirmed in time: restarting with the previous one");
        esp_restart(); /* unconfirmed: the bootloader goes back */
    }
}

void fw_update_boot(void)
{
    s_lock = xSemaphoreCreateMutex();
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    s_pending = esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY;
    storage_lock(s_pending);
    if (s_pending) {
        const esp_timer_create_args_t a = {.callback = trial_over, .name = "fw_trial"};
        esp_timer_handle_t t;
        if (esp_timer_create(&a, &t) == ESP_OK) {
            esp_timer_start_once(t, (FW_CHECK_LIMIT_S + 60) * 1000000ULL);
        }
    }
    s_st.state = s_pending ? FW_TESTING : FW_IDLE;
    s_st.auto_check = config_fw_auto_get();
    s_st.allow_pre = config_fw_pre_get();
    config_fw_rec_get(&s_st.rec);
    fw_rec_t rec = s_st.rec;
    if (fw_rec_boot(&rec, run->address, esp_app_get_description()->version, s_pending)) {
        save_rec(&rec);
    }
    ESP_LOGI(TAG, "running from %s%s; last update: %s %s", run->label, s_pending ? " (on trial)" : "",
             fw_rec_name(rec.state), rec.version);
}

void fw_update_start(void)
{
    s_st.supported = storage_fw_partition(0) != NULL;
    if (s_pending && xTaskCreate(trial_task, "fw_trial", 4096, NULL, 3, NULL) != pdPASS) {
        ESP_LOGE(TAG, "no memory for the self-check"); /* trial_over() goes back */
    }
}

bool fw_update_pending(void)
{
    return s_pending;
}

void fw_update_get_status(fw_status_t *st)
{
    lock();
    *st = s_st;
    unlock();
}

void fw_update_notes(char *buf, size_t cap)
{
    lock();
    strlcpy(buf, s_offer ? s_offer->notes : "", cap);
    unlock();
}

void fw_update_seen(void)
{
    fw_rec_t rec = s_st.rec;
    if (rec.state == FW_REC_DONE || rec.state == FW_REC_ROLLED_BACK) {
        memset(&rec, 0, sizeof(rec));
        save_rec(&rec);
    }
}

esp_err_t fw_update_set_auto(bool on)
{
    esp_err_t r = config_fw_auto_set(on);
    if (r == ESP_OK) {
        lock();
        s_st.auto_check = on;
        unlock();
    }
    return r;
}

bool fw_update_set_pre(bool on, char *err, size_t errlen)
{
    fw_manifest_t *drop = NULL;
    lock();
    const bool idle = s_st.state == FW_IDLE;
    const bool before = s_st.allow_pre;
    if (idle) {
        s_st.allow_pre = on;
        if (!on && s_st.available_pre) {
            drop = s_offer;
            s_offer = NULL;
            s_st.available[0] = s_st.result[0] = '\0';
            s_st.available_pre = s_st.needs_usb = false;
        }
    }
    unlock();
    free(drop);
    if (!idle) {
        snprintf(err, errlen, "a firmware update is running, try again when it is finished");
        return false;
    }
    if (on != before && config_fw_pre_set(on) != ESP_OK) {
        lock();
        s_st.allow_pre = before;
        unlock();
        snprintf(err, errlen, "could not save to flash");
        return false;
    }
    return true;
}
