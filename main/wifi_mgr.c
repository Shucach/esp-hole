/*
 * wifi_mgr.c - station + setup AP management (see wifi_mgr.h).
 */
#include "wifi_mgr.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <string.h>

#include "config.h"
#include "dns_engine.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/etharp.h"
#include "lwip/tcpip.h"
#include "plat.h"
#include "time_sync.h"

static const char *TAG = "wifi";

#define RECONNECT_MAX_S 30
#define AP_AUTO_AFTER_S 300      /* offline this long -> recovery AP */
#define AP_STOP_AFTER_S 120      /* connected this long -> stop auto AP */
#define RESTART_OFFLINE_S 3600   /* offline this long -> restart device */

static esp_netif_t *s_sta, *s_ap;
static SemaphoreHandle_t s_lock;
static wifi_status_t s_st;
static esp_timer_handle_t s_reconnect;
static uint32_t s_backoff = 1;
static volatile bool s_scanning;
static bool s_ap_auto;
static volatile bool s_static_busy;

static void lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void unlock(void)
{
    xSemaphoreGive(s_lock);
}

/* The device itself resolves (NTP, list downloads) via the upstreams. */
static void set_own_dns(void)
{
    dns_engine_cfg_t c;
    dns_engine_get_config(&c);
    esp_netif_dns_info_t d = {0};
    d.ip.type = ESP_IPADDR_TYPE_V4;
    for (int i = 0, k = 0; i < EH_DNS_MAX_UPSTREAMS && k < 2; i++) {
        if (c.upstream[i].ip && c.upstream[i].port == 53) {
            d.ip.u_addr.ip4.addr = c.upstream[i].ip;
            esp_netif_set_dns_info(s_sta, k == 0 ? ESP_NETIF_DNS_MAIN : ESP_NETIF_DNS_BACKUP, &d);
            k++;
        }
    }
}

static void reconnect_cb(void *arg)
{
    (void)arg;
    if (!s_scanning && s_st.configured && !s_st.connected) {
        esp_wifi_connect();
    }
}

/* ---- static IP with ARP conflict probe ---------------------------------- */

typedef struct {
    struct netif *nif;
    ip4_addr_t ip;
    bool found;
    SemaphoreHandle_t done;
} arp_ctx_t;

static void arp_req_cb(void *p)
{
    arp_ctx_t *c = p;
    etharp_request(c->nif, &c->ip);
    xSemaphoreGive(c->done);
}

static void arp_find_cb(void *p)
{
    arp_ctx_t *c = p;
    struct eth_addr *ea = NULL;
    const ip4_addr_t *ipr = NULL;
    c->found = etharp_find_addr(c->nif, &c->ip, &ea, &ipr) >= 0;
    xSemaphoreGive(c->done);
}

static bool arp_in_use(uint32_t ip)
{
    arp_ctx_t c = {.nif = esp_netif_get_netif_impl(s_sta), .done = xSemaphoreCreateBinary()};
    c.ip.addr = ip;
    if (!c.nif || !c.done) {
        return false;
    }
    for (int i = 0; i < 3 && !c.found; i++) {
        if (tcpip_callback(arp_req_cb, &c) == ERR_OK) {
            xSemaphoreTake(c.done, portMAX_DELAY);
        }
        vTaskDelay(pdMS_TO_TICKS(400));
        if (tcpip_callback(arp_find_cb, &c) == ERR_OK) {
            xSemaphoreTake(c.done, portMAX_DELAY);
        }
    }
    vSemaphoreDelete(c.done);
    return c.found;
}

static void static_ip_task(void *arg)
{
    (void)arg;
    eh_settings_t *s = malloc(sizeof(*s));
    if (s) {
        config_get(s);
    }
    if (s && s->static_ip && s_st.connected && !s_st.static_ip) {
        bool conflict = (s->ip != s_st.ip) && arp_in_use(s->ip);
        if (conflict) {
            char b[16];
            ESP_LOGE(TAG, "static IP %s is used by another host; staying on DHCP",
                     inet_ntop(AF_INET, &s->ip, b, sizeof(b)));
            s_st.static_conflict = true;
        } else {
            esp_netif_dhcpc_stop(s_sta);
            esp_netif_ip_info_t info = {0};
            info.ip.addr = s->ip;
            info.netmask.addr = s->mask;
            info.gw.addr = s->gw;
            if (esp_netif_set_ip_info(s_sta, &info) == ESP_OK) {
                lock();
                s_st.static_ip = true;
                s_st.static_conflict = false;
                s_st.ip = s->ip;
                s_st.mask = s->mask;
                s_st.gw = s->gw;
                unlock();
                set_own_dns();
                dns_engine_set_netinfo(s->ip, s->mask, s->gw);
                ESP_LOGI(TAG, "static IP " IPSTR " applied", IP2STR(&info.ip));
            } else {
                esp_netif_dhcpc_start(s_sta);
            }
        }
    }
    free(s);
    s_static_busy = false;
    vTaskDelete(NULL);
}

static void maybe_apply_static(void)
{
    if (s_static_busy) {
        return;
    }
    s_static_busy = true;
    if (xTaskCreate(static_ip_task, "static_ip", 3072, NULL, 4, NULL) != pdPASS) {
        s_static_busy = false;
    }
}

/* ---- events -------------------------------------------------------------- */

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            if (s_st.configured) {
                esp_wifi_connect();
            }
            break;
        case WIFI_EVENT_STA_CONNECTED: {
            wifi_event_sta_connected_t *e = data;
            lock();
            s_st.channel = e->channel;
            unlock();
            ESP_LOGI(TAG, "associated (channel %u)", e->channel);
            break;
        }
        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *e = data;
            lock();
            if (s_st.connected) {
                s_st.disconnects++;
                s_st.disconnected_since = plat_uptime_s();
            }
            s_st.connected = false;
            s_st.last_reason = e->reason;
            unlock();
            ESP_LOGW(TAG, "disconnected (reason %u), retry in %us", e->reason, (unsigned)s_backoff);
            esp_timer_stop(s_reconnect);
            esp_timer_start_once(s_reconnect, (uint64_t)s_backoff * 1000000ULL);
            s_backoff = s_backoff * 2 > RECONNECT_MAX_S ? RECONNECT_MAX_S : s_backoff * 2;
            break;
        }
        case WIFI_EVENT_AP_STACONNECTED:
            ESP_LOGI(TAG, "setup AP: client connected");
            break;
        case WIFI_EVENT_AP_STADISCONNECTED:
            ESP_LOGI(TAG, "setup AP: client left");
            break;
        default:
            break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        wifi_ap_record_t ap;
        lock();
        s_st.connected = true;
        s_st.connected_since = plat_uptime_s();
        s_st.disconnected_since = 0;
        s_st.ip = e->ip_info.ip.addr;
        s_st.mask = e->ip_info.netmask.addr;
        s_st.gw = e->ip_info.gw.addr;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            s_st.rssi = ap.rssi;
            s_st.channel = ap.primary;
        }
        unlock();
        s_backoff = 1;
        ESP_LOGI(TAG, "got IP " IPSTR " gw " IPSTR, IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.gw));
        dns_engine_set_netinfo(s_st.ip, s_st.mask, s_st.gw);
        set_own_dns();
        time_sync_start();
        maybe_apply_static();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) {
        ESP_LOGW(TAG, "lost IP");
    }
}

static void build_ap_ssid(char *out, size_t n)
{
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    snprintf(out, n, "EspHole-%02X%02X", mac[4], mac[5]);
}

static void ap_configure(void)
{
    wifi_config_t ap = {0};
    build_ap_ssid((char *)ap.ap.ssid, sizeof(ap.ap.ssid));
    ap.ap.ssid_len = (uint8_t)strlen((char *)ap.ap.ssid);
    strlcpy((char *)ap.ap.password, CONFIG_EH_SETUP_AP_PASSWORD, sizeof(ap.ap.password));
    ap.ap.authmode = strlen(CONFIG_EH_SETUP_AP_PASSWORD) >= 8 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    ap.ap.max_connection = 3;
    ap.ap.channel = s_st.channel ? s_st.channel : 1;
    ap.ap.pmf_cfg.required = false;
    esp_wifi_set_config(WIFI_IF_AP, &ap);
    strlcpy(s_st.ap_ssid, (char *)ap.ap.ssid, sizeof(s_st.ap_ssid));
}

void wifi_mgr_start_setup_ap(void)
{
    if (s_st.ap_active) {
        return;
    }
    ESP_LOGW(TAG, "starting setup access point");
    esp_wifi_set_mode(WIFI_MODE_APSTA);
    ap_configure();
    lock();
    s_st.ap_active = true;
    unlock();
    dns_engine_set_captive(true, WIFI_AP_IP);
    ESP_LOGW(TAG, "setup AP \"%s\" up, open http://192.168.4.1/", s_st.ap_ssid);
}

void wifi_mgr_stop_setup_ap(void)
{
    if (!s_st.ap_active || !s_st.configured) {
        return; /* without credentials the AP is the only way in */
    }
    esp_wifi_set_mode(WIFI_MODE_STA);
    dns_engine_set_captive(false, 0);
    lock();
    s_st.ap_active = false;
    unlock();
    s_ap_auto = false;
    ESP_LOGI(TAG, "setup AP stopped");
}

static void sta_configure(const char *ssid, const char *pass)
{
    wifi_config_t sta = {0};
    strlcpy((char *)sta.sta.ssid, ssid, sizeof(sta.sta.ssid));
    strlcpy((char *)sta.sta.password, pass, sizeof(sta.sta.password));
    sta.sta.threshold.authmode = pass[0] ? WIFI_AUTH_WPA_PSK : WIFI_AUTH_OPEN;
    sta.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sta.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    sta.sta.pmf_cfg.capable = true;
    sta.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    sta.sta.failure_retry_cnt = 2;
    esp_wifi_set_config(WIFI_IF_STA, &sta);
}

esp_err_t wifi_mgr_start(void)
{
    s_lock = xSemaphoreCreateMutex();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    s_sta = esp_netif_create_default_wifi_sta();
    s_ap = esp_netif_create_default_wifi_ap();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    cfg.nvs_enable = 0;
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP, on_event, NULL);
    const esp_timer_create_args_t ta = {.callback = reconnect_cb, .name = "wifi_rc"};
    esp_timer_create(&ta, &s_reconnect);

    eh_settings_t *s = malloc(sizeof(*s));
    config_get(s);
    esp_netif_set_hostname(s_sta, s->hostname);
    uint8_t txp = s->tx_power_qdbm;
    free(s);

    char ssid[33] = {0}, pass[65] = {0};
    s_st.configured = config_wifi_get(ssid, pass);
    esp_read_mac(s_st.mac, ESP_MAC_WIFI_STA);
    s_st.disconnected_since = plat_uptime_s();
    if (s_st.configured) {
        strlcpy(s_st.ssid, ssid, sizeof(s_st.ssid));
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        sta_configure(ssid, pass);
    } else {
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
        ap_configure();
        s_st.ap_active = true;
        dns_engine_set_captive(true, WIFI_AP_IP);
    }
    memset(pass, 0, sizeof(pass));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_ps(WIFI_PS_NONE); /* no DTIM sleep: DNS latency matters */
    esp_wifi_set_max_tx_power((int8_t)txp);
    if (!s_st.configured) {
        ESP_LOGW(TAG, "no Wi-Fi credentials: setup AP \"%s\" (password \"%s\"), open http://192.168.4.1/",
                 s_st.ap_ssid, CONFIG_EH_SETUP_AP_PASSWORD);
    } else {
        ESP_LOGI(TAG, "connecting to \"%s\" (tx power %.2f dBm)", s_st.ssid, txp / 4.0);
    }
    return ESP_OK;
}

esp_err_t wifi_mgr_set_credentials(const char *ssid, const char *pass)
{
    esp_err_t r = config_wifi_set(ssid, pass ? pass : "");
    if (r != ESP_OK) {
        return r;
    }
    lock();
    s_st.configured = true;
    strlcpy(s_st.ssid, ssid, sizeof(s_st.ssid));
    s_st.connected = false;
    s_st.static_ip = false;
    unlock();
    esp_timer_stop(s_reconnect);
    s_backoff = 1;
    esp_wifi_disconnect();
    sta_configure(ssid, pass ? pass : "");
    if (s_st.ap_active) {
        s_ap_auto = true; /* stop it once the new network works */
    }
    esp_wifi_connect();
    ESP_LOGI(TAG, "new credentials stored, connecting to \"%s\"", ssid);
    return ESP_OK;
}

void wifi_mgr_get_status(wifi_status_t *st)
{
    lock();
    if (s_st.connected) {
        wifi_ap_record_t ap;
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            s_st.rssi = ap.rssi;
        }
    }
    *st = s_st;
    unlock();
}

bool wifi_mgr_connected(void)
{
    return s_st.connected;
}

void wifi_mgr_get_ip(uint32_t *ip, uint32_t *mask, uint32_t *gw)
{
    if (!s_lock) {
        *ip = *mask = *gw = 0;
        return;
    }
    lock();
    *ip = s_st.connected ? s_st.ip : 0;
    *mask = s_st.connected ? s_st.mask : 0;
    *gw = s_st.connected ? s_st.gw : 0;
    unlock();
}

uint32_t wifi_mgr_offline_s(void)
{
    if (s_st.connected || !s_st.disconnected_since) {
        return 0;
    }
    return plat_uptime_s() - s_st.disconnected_since;
}

int wifi_mgr_scan(wifi_ap_record_t *out, int max)
{
    s_scanning = true;
    if (s_st.configured && !s_st.connected) {
        esp_wifi_disconnect(); /* a pending connect attempt blocks scanning */
    }
    wifi_scan_config_t sc = {.show_hidden = false};
    int n = 0;
    if (esp_wifi_scan_start(&sc, true) == ESP_OK) {
        uint16_t num = (uint16_t)max;
        if (esp_wifi_scan_get_ap_records(&num, out) == ESP_OK) {
            n = num;
        }
    } else {
        ESP_LOGW(TAG, "scan failed");
    }
    s_scanning = false;
    if (s_st.configured && !s_st.connected) {
        esp_wifi_connect();
    }
    return n;
}

void wifi_mgr_settings_changed(const struct eh_settings *o, const struct eh_settings *n)
{
    if (strcmp(o->hostname, n->hostname) != 0) {
        esp_netif_set_hostname(s_sta, n->hostname);
    }
    if (o->tx_power_qdbm != n->tx_power_qdbm) {
        esp_wifi_set_max_tx_power((int8_t)n->tx_power_qdbm);
    }
    if (memcmp(o->dns.upstream, n->dns.upstream, sizeof(o->dns.upstream)) != 0) {
        set_own_dns();
    }
    bool static_changed = o->static_ip != n->static_ip || o->ip != n->ip || o->mask != n->mask || o->gw != n->gw;
    if (!static_changed) {
        return;
    }
    if (!n->static_ip) {
        if (s_st.static_ip) {
            lock();
            s_st.static_ip = false;
            unlock();
            esp_netif_dhcpc_start(s_sta);
            ESP_LOGI(TAG, "back to DHCP");
        }
    } else {
        lock();
        s_st.static_ip = false;
        s_st.static_conflict = false;
        unlock();
        maybe_apply_static();
    }
}

/* Called once per second from the monitor task. */
void wifi_mgr_tick(void)
{
    if (!s_st.configured) {
        return;
    }
    uint32_t off = wifi_mgr_offline_s();
    if (!s_st.connected && off >= AP_AUTO_AFTER_S && !s_st.ap_active) {
        ESP_LOGW(TAG, "offline for %us: enabling recovery setup AP", (unsigned)off);
        s_ap_auto = true;
        wifi_mgr_start_setup_ap();
    }
    if (s_st.connected && s_st.ap_active && s_ap_auto &&
        plat_uptime_s() - s_st.connected_since >= AP_STOP_AFTER_S) {
        wifi_sta_list_t list;
        if (esp_wifi_ap_get_sta_list(&list) != ESP_OK || list.num == 0) {
            wifi_mgr_stop_setup_ap();
        }
    }
    if (!s_st.connected && off >= RESTART_OFFLINE_S) {
        ESP_LOGE(TAG, "offline for %us: restarting", (unsigned)off);
        esp_restart();
    }
}
