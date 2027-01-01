/*
 * web.c - local web UI (static gzipped assets) and JSON API.
 *
 * Security:
 *   - only clients from private / link-local ranges are served (no WAN)
 *   - every API except /api/auth and /api/login needs a bearer token
 *     (random 128 bit, idle timeout 1 h); first start: setup page sets the
 *     admin password (PBKDF2-SHA256 in NVS)
 *   - login failures are rate limited with growing lockout
 *   - tokens travel in an Authorization header (not cookies) -> no CSRF
 *   - all user/DNS supplied strings are JSON-escaped; the UI renders them
 *     with textContent only
 */
#include "web.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "auth.h"
#include "cJSON.h"
#include "catalog.h"
#include "json_in.h"
#include "jw.h"
#include "netutil.h"
#include "settings.h"
#include "config.h"
#include "dns_cache.h"
#include "dns_engine.h"
#include "domain.h"
#include "esp_app_desc.h"
#include "esp_core_dump.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "fw_update.h"
#include "gravity.h"
#include "plat.h"
#include "qlog.h"
#include "rules.h"
#include "sdkconfig.h"
#include "time_sync.h"
#include "upd_policy.h"
#include "updater.h"
#include "wifi_mgr.h"

#pragma GCC diagnostic ignored "-Wformat-truncation"

static const char *TAG = "web";

extern const char *reset_reason_str(esp_reset_reason_t r);

/* ---- embedded assets ----------------------------------------------------- */

extern const uint8_t index_html_gz_start[] asm("_binary_index_html_gz_start");
extern const uint8_t index_html_gz_end[] asm("_binary_index_html_gz_end");
extern const uint8_t app_js_gz_start[] asm("_binary_app_js_gz_start");
extern const uint8_t app_js_gz_end[] asm("_binary_app_js_gz_end");
extern const uint8_t style_css_gz_start[] asm("_binary_style_css_gz_start");
extern const uint8_t style_css_gz_end[] asm("_binary_style_css_gz_end");

/* ---- JSON responses (writer: components/eh_app/jw.c) ---------------------- */

static int http_sink(void *ctx, const char *data, size_t len)
{
    return httpd_resp_send_chunk((httpd_req_t *)ctx, data, (ssize_t)len) == ESP_OK ? 0 : -1;
}

static jw_t *jw_begin(httpd_req_t *req)
{
    jw_t *w = malloc(sizeof(jw_t));
    if (!w) {
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "out of memory");
        return NULL;
    }
    jw_init(w, http_sink, req);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    jw_open(w, NULL, '{');
    return w;
}

static esp_err_t jw_end(jw_t *w)
{
    jw_close(w, '}');
    jw_flush(w);
    esp_err_t r = w->err ? ESP_FAIL : ESP_OK;
    if (r == ESP_OK) {
        r = httpd_resp_send_chunk((httpd_req_t *)w->ctx, NULL, 0);
    }
    free(w);
    return r;
}

static esp_err_t send_json_msg(httpd_req_t *req, const char *status, bool ok, const char *msg)
{
    if (status) {
        httpd_resp_set_status(req, status);
    }
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    jw_bool(w, "ok", ok);
    if (msg) {
        jw_str(w, ok ? "message" : "error", msg);
    }
    return jw_end(w);
}

/* ---- request helpers ------------------------------------------------------ */

static cJSON *read_json(httpd_req_t *req, size_t max)
{
    if (req->content_len == 0 || req->content_len > max) {
        return NULL;
    }
    char *buf = malloc(req->content_len + 1);
    if (!buf) {
        return NULL;
    }
    size_t got = 0;
    while (got < req->content_len) {
        int n = httpd_req_recv(req, buf + got, req->content_len - got);
        if (n <= 0) { /* closed, or too slow (sess_recv): no retry */
            free(buf);
            return NULL;
        }
        got += (size_t)n;
    }
    buf[got] = '\0';
    cJSON *j = json_parse_body(buf); /* never cJSON_Parse: see json_in.h */
    free(buf);
    return j;
}

/* Only clients on the LAN / setup AP may use the UI (see netutil.c). */
static bool client_is_local(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) {
        return false;
    }
    if (ss.ss_family == AF_INET) {
        return net_client_is_lan4(((struct sockaddr_in *)&ss)->sin_addr.s_addr, WIFI_AP_IP);
    }
#if CONFIG_LWIP_IPV6
    if (ss.ss_family == AF_INET6) {
        return net_client_is_lan6(((struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr, WIFI_AP_IP);
    }
#endif
    return false;
}

/* The client in the login lockout. */
static uint32_t client_key(httpd_req_t *req)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    if (getpeername(httpd_req_to_sockfd(req), (struct sockaddr *)&ss, &sl) != 0) {
        return 0;
    }
#if CONFIG_LWIP_IPV6
    if (ss.ss_family == AF_INET6) {
        return net_client_key6(((struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr);
    }
#endif
    return ((struct sockaddr_in *)&ss)->sin_addr.s_addr;
}

/* ---- sessions (components/eh_app/auth.c) ---------------------------------- */

static bool auth_header(httpd_req_t *req, char *h, size_t cap)
{
    return httpd_req_get_hdr_value_str(req, "Authorization", h, cap) == ESP_OK;
}

static bool token_valid(httpd_req_t *req, bool touch)
{
    char h[64];
    return auth_header(req, h, sizeof(h)) && strncmp(h, "Bearer ", 7) == 0 &&
           auth_session_check(h, plat_uptime_s(), touch);
}

/* Common gate: local client + auth.  Returns ESP_OK to continue. */
static esp_err_t gate(httpd_req_t *req, bool need_auth)
{
    if (!client_is_local(req)) {
        httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "local network only");
        return ESP_FAIL;
    }
    if (!need_auth) {
        return ESP_OK;
    }
    if (!config_admin_is_set()) {
        send_json_msg(req, "401 Unauthorized", false, "setup required");
        return ESP_FAIL;
    }
    if (!token_valid(req, true)) {
        send_json_msg(req, "401 Unauthorized", false, "login required");
        return ESP_FAIL;
    }
    return ESP_OK;
}

#define GATE(req)                           \
    do {                                    \
        if (gate((req), true) != ESP_OK) {  \
            return ESP_OK;                  \
        }                                   \
    } while (0)

/* ---- static files / captive portal ---------------------------------------- */

static esp_err_t send_asset(httpd_req_t *req, const uint8_t *start, const uint8_t *end, const char *type)
{
    httpd_resp_set_type(req, type);
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    httpd_resp_set_hdr(req, "Cache-Control", "no-cache");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                       "connect-src 'self'; frame-ancestors 'none'");
    return httpd_resp_send(req, (const char *)start, end - start);
}

static esp_err_t h_static(httpd_req_t *req)
{
    if (!client_is_local(req)) {
        return httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "local network only");
    }
    const char *u = req->uri;
    size_t ul = strcspn(u, "?");
    if ((ul == 1 && u[0] == '/') || (ul == 11 && strncmp(u, "/index.html", 11) == 0)) {
        return send_asset(req, index_html_gz_start, index_html_gz_end, "text/html; charset=utf-8");
    }
    if (ul == 7 && strncmp(u, "/app.js", 7) == 0) {
        return send_asset(req, app_js_gz_start, app_js_gz_end, "application/javascript");
    }
    if (ul == 10 && strncmp(u, "/style.css", 10) == 0) {
        return send_asset(req, style_css_gz_start, style_css_gz_end, "text/css");
    }
    wifi_status_t ws;
    wifi_mgr_get_status(&ws);
    if (ws.ap_active) {
        /* captive portal: send every unknown URL to the setup page */
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
        return httpd_resp_send(req, NULL, 0);
    }
    return httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "not found");
}

/* ---- auth endpoints ------------------------------------------------------- */

static esp_err_t h_auth(httpd_req_t *req)
{
    if (gate(req, false) != ESP_OK) {
        return ESP_OK;
    }
    wifi_status_t ws;
    wifi_mgr_get_status(&ws);
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    jw_bool(w, "setup", !config_admin_is_set());
    jw_bool(w, "auth", token_valid(req, false));
    jw_bool(w, "wifi_configured", ws.configured);
    jw_bool(w, "connected", ws.connected);
    jw_bool(w, "ap", ws.ap_active);
    jw_str(w, "hostname", NULL);
    jw_str(w, "version", esp_app_get_description()->version);
    return jw_end(w);
}

static esp_err_t h_login(httpd_req_t *req)
{
    if (gate(req, false) != ESP_OK) {
        return ESP_OK;
    }
    uint32_t now = plat_uptime_s(), client = client_key(req);
    uint32_t wait = auth_login_wait(client, now);
    if (wait) {
        char m[64];
        snprintf(m, sizeof(m), "too many attempts, wait %u s", (unsigned)wait);
        return send_json_msg(req, "429 Too Many Requests", false, m);
    }
    cJSON *j = read_json(req, 256);
    if (!j) { /* not a password guess: does not count for the lockout */
        return send_json_msg(req, "400 Bad Request", false, "invalid JSON");
    }
    const char *pw = json_str(j, "password");
    bool ok = pw && config_admin_is_set() && config_admin_check(pw);
    cJSON_Delete(j);
    auth_login_result(client, ok, now);
    if (!ok) {
        ESP_LOGW(TAG, "failed login (%u)", (unsigned)auth_login_failures(client));
        return send_json_msg(req, "401 Unauthorized", false, "wrong password");
    }
    char tok[AUTH_TOKEN_LEN + 1];
    auth_session_new(tok, now);
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    jw_bool(w, "ok", true);
    jw_str(w, "token", tok);
    return jw_end(w);
}

static esp_err_t h_logout(httpd_req_t *req)
{
    char h[64];
    if (auth_header(req, h, sizeof(h)) && strncmp(h, "Bearer ", 7) == 0) {
        auth_session_end(h);
    }
    return send_json_msg(req, NULL, true, NULL);
}

/* Setup: allowed without login only while no admin password exists. */
static esp_err_t setup_gate(httpd_req_t *req)
{
    if (!config_admin_is_set()) {
        return gate(req, false);
    }
    return gate(req, true);
}

static esp_err_t h_setup(httpd_req_t *req)
{
    if (setup_gate(req) != ESP_OK) {
        return ESP_OK;
    }
    cJSON *j = read_json(req, 512);
    if (!j) {
        return send_json_msg(req, "400 Bad Request", false, "invalid JSON");
    }
    if (setup_gate(req) != ESP_OK) { /* the console may have set a password while the body came in */
        cJSON_Delete(j);
        return ESP_OK;
    }
    const char *ssid = json_str(j, "ssid");
    const char *pass = json_str(j, "pass");
    const char *admin = json_str(j, "admin_password");
    char msg[96] = "";
    bool ok = true;
    if (!config_admin_is_set() && (!admin || strlen(admin) < 8)) {
        ok = false;
        snprintf(msg, sizeof(msg), "admin password (8-64 characters) is required");
    }
    if (ok && admin && admin[0]) {
        if (config_admin_set(admin) != ESP_OK) {
            ok = false;
            snprintf(msg, sizeof(msg), "admin password must be 8-64 characters");
        } else {
            auth_session_drop_all();
        }
    }
    if (ok && ssid && ssid[0]) {
        if (wifi_mgr_set_credentials(ssid, pass ? pass : "") != ESP_OK) {
            ok = false;
            snprintf(msg, sizeof(msg), "invalid SSID or Wi-Fi password (8-64 characters or empty)");
        } else {
            snprintf(msg, sizeof(msg), "saved; connecting to \"%.32s\"", ssid);
        }
    }
    cJSON_Delete(j);
    return send_json_msg(req, ok ? NULL : "400 Bad Request", ok, msg[0] ? msg : "saved");
}

static const char *authmode_str(wifi_auth_mode_t m)
{
    switch (m) {
    case WIFI_AUTH_OPEN: return "open";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default: return "other";
    }
}

static esp_err_t h_scan(httpd_req_t *req)
{
    if (setup_gate(req) != ESP_OK) {
        return ESP_OK;
    }
    const int max = 20;
    wifi_ap_record_t *ap = calloc(max, sizeof(wifi_ap_record_t));
    if (!ap) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    int n = wifi_mgr_scan(ap, max);
    jw_t *w = jw_begin(req);
    if (!w) {
        free(ap);
        return ESP_FAIL;
    }
    jw_open(w, "networks", '[');
    for (int i = 0; i < n; i++) {
        if (!ap[i].ssid[0]) {
            continue;
        }
        jw_open(w, NULL, '{');
        jw_str(w, "ssid", (const char *)ap[i].ssid);
        jw_int(w, "rssi", ap[i].rssi);
        jw_int(w, "channel", ap[i].primary);
        jw_str(w, "auth", authmode_str(ap[i].authmode));
        jw_close(w, '}');
    }
    jw_close(w, ']');
    free(ap);
    return jw_end(w);
}

/* ---- status --------------------------------------------------------------- */

static void write_db(jw_t *w)
{
    gravity_info_t g;
    gravity_get_info(&g);
    jw_open(w, "db", '{');
    jw_bool(w, "valid", g.valid);
    jw_int(w, "domains", g.nkeys);
    jw_int(w, "wildcards", g.nwild);
    jw_int(w, "bytes", g.bytes);
    jw_int(w, "capacity", g.capacity);
    jw_int(w, "fit_kb", upd_fit_kb(g.capacity));
    jw_int(w, "generation", g.generation);
    jw_str(w, "kind", g.kind == BLDB_KIND_MERGED ? "merged" : g.kind == BLDB_KIND_RUNS ? "runs" : "");
    jw_int(w, "built_at", g.built_at);
    jw_str(w, "slot", g.slot == 0 ? "A" : g.slot == 1 ? "B" : "");
    jw_bool(w, "fallback", g.fallback_valid);
    jw_open(w, "sources", '[');
    for (uint32_t i = 0; i < g.nsources && i < BLDB_MAX_SOURCES; i++) {
        jw_open(w, NULL, '{');
        jw_str(w, "name", g.src[i].name);
        jw_int(w, "valid", g.src[i].valid);
        jw_int(w, "invalid", g.src[i].invalid);
        jw_close(w, '}');
    }
    jw_close(w, ']');
    jw_close(w, '}');
}

static const char *upd_state_str(upd_state_t s)
{
    switch (s) {
    case UPD_CHECKING: return "checking";
    case UPD_DOWNLOADING: return "downloading";
    case UPD_COMMITTING: return "building";
    case UPD_COMPACTING: return "compacting";
    default: return "idle";
    }
}

static void write_update(jw_t *w)
{
    updater_status_t u;
    updater_get_status(&u);
    jw_open(w, "update", '{');
    jw_bool(w, "running", u.running);
    jw_bool(w, "trial", u.trial);
    jw_str(w, "state", upd_state_str(u.state));
    jw_int(w, "source", u.source);
    jw_int(w, "bytes", u.bytes);
    jw_int(w, "total", u.total);
    jw_int(w, "keys", u.keys);
    jw_int(w, "last_run", u.last_run);
    jw_int(w, "last_ok", u.last_ok);
    jw_int(w, "next_run", u.next_run);
    jw_int(w, "fails", u.fails);
    jw_str(w, "result", u.result);
    jw_open(w, "alert", '{');
    jw_str(w, "kind", upd_alert_name(u.alert.kind));
    jw_str(w, "list", u.alert.list);
    jw_int(w, "since", u.alert.since);
    jw_close(w, '}');
    jw_close(w, '}');
}

static const char *fw_state_str(fw_state_t s)
{
    switch (s) {
    case FW_CHECKING: return "checking";
    case FW_DOWNLOADING: return "downloading";
    case FW_RESTARTING: return "restarting";
    case FW_TESTING: return "testing";
    default: return "idle";
    }
}

static void write_fw(jw_t *w)
{
    fw_status_t f;
    fw_update_get_status(&f);
    jw_open(w, "fw", '{');
    jw_str(w, "state", fw_state_str(f.state));
    jw_str(w, "available", f.available);
    jw_bool(w, "prerelease", f.available_pre);
    jw_bool(w, "usb", f.needs_usb);
    jw_int(w, "bytes", f.bytes);
    jw_int(w, "total", f.total);
    jw_str(w, "result", f.result);
    jw_str(w, "event", fw_rec_name(f.rec.state));
    jw_str(w, "event_version", f.rec.version);
    jw_close(w, '}');
}

static esp_err_t h_status(httpd_req_t *req)
{
    GATE(req);
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    const esp_app_desc_t *app = esp_app_get_description();
    jw_str(w, "version", app->version);
    jw_str(w, "idf", app->idf_ver);
    jw_str(w, "chip", CONFIG_IDF_TARGET);
    jw_int(w, "uptime", plat_uptime_s());
    jw_int(w, "time", plat_epoch());
    jw_bool(w, "time_synced", time_synced());
    jw_str(w, "reset_reason", reset_reason_str(esp_reset_reason()));
    jw_int(w, "boots", config_boot_count());

    jw_open(w, "heap", '{');
    jw_int(w, "free", esp_get_free_heap_size());
    jw_int(w, "min", esp_get_minimum_free_heap_size());
    jw_int(w, "largest", heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    jw_int(w, "total", heap_caps_get_total_size(MALLOC_CAP_8BIT));
    jw_close(w, '}');

    wifi_status_t ws;
    wifi_mgr_get_status(&ws);
    jw_open(w, "wifi", '{');
    jw_bool(w, "connected", ws.connected);
    jw_str(w, "ssid", ws.ssid);
    jw_ip(w, "ip", ws.ip);
    jw_ip(w, "gw", ws.gw);
    jw_ip(w, "mask", ws.mask);
    jw_int(w, "rssi", ws.rssi);
    jw_int(w, "channel", ws.channel);
    jw_bool(w, "static", ws.static_ip);
    jw_bool(w, "static_conflict", ws.static_conflict);
    jw_int(w, "disconnects", ws.disconnects);
    jw_int(w, "last_reason", ws.last_reason);
    jw_bool(w, "ap", ws.ap_active);
    jw_str(w, "ap_ssid", ws.ap_ssid);
    char mac[18];
    snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", ws.mac[0], ws.mac[1], ws.mac[2], ws.mac[3],
             ws.mac[4], ws.mac[5]);
    jw_str(w, "mac", mac);
    jw_close(w, '}');

    uint32_t pause = 0;
    bool on = dns_engine_blocking(&pause);
    jw_open(w, "blocking", '{');
    jw_bool(w, "enabled", on);
    jw_int(w, "pause_left", pause);
    jw_close(w, '}');

    qstats_t q;
    qlog_get_stats(&q);
    jw_open(w, "queries", '{');
    jw_int(w, "total", q.total);
    for (int i = 0; i < QS_COUNT; i++) {
        jw_int(w, qstatus_name((qstatus_t)i), q.by_status[i]);
    }
    jw_int(w, "blocked_all", q.by_status[QS_BLOCKED] + q.by_status[QS_BLOCKED_USER] + q.by_status[QS_BLOCKED_CNAME]);
    jw_int(w, "upstream_sent", q.upstream_sent);
    jw_int(w, "upstream_timeouts", q.upstream_timeouts);
    jw_int(w, "overload", q.dropped_overload);
    jw_int(w, "tcp", q.tcp_queries);
    static const char *const tn[8] = {"A", "AAAA", "HTTPS", "PTR", "SVCB", "TXT", "SRV", "other"};
    jw_open(w, "types", '{');
    for (int i = 0; i < 8; i++) {
        jw_int(w, tn[i], q.by_type[i]);
    }
    jw_close(w, '}');
    jw_close(w, '}');

    cache_stats_t cs;
    cache_get_stats(&cs);
    jw_open(w, "cache", '{');
    jw_int(w, "used", cs.used);
    jw_int(w, "capacity", cs.capacity);
    jw_int(w, "hits", cs.hits);
    jw_int(w, "misses", cs.misses);
    jw_int(w, "evictions", cs.evictions);
    jw_int(w, "stale", cs.stale_served);
    jw_int(w, "bytes", cs.bytes);
    jw_close(w, '}');
    jw_int(w, "pending", dns_engine_pending());

    dns_upstream_stat_t up[EH_DNS_MAX_UPSTREAMS];
    dns_engine_upstream_stats(up);
    jw_open(w, "upstreams", '[');
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        if (!up[i].ip) {
            continue;
        }
        jw_open(w, NULL, '{');
        jw_ip(w, "ip", up[i].ip);
        jw_int(w, "port", up[i].port);
        jw_int(w, "sent", up[i].sent);
        jw_int(w, "answered", up[i].answered);
        jw_int(w, "timeouts", up[i].timeouts);
        jw_int(w, "errors", up[i].errors);
        jw_int(w, "rtt", up[i].rtt_ms);
        jw_bool(w, "down", up[i].down);
        jw_close(w, '}');
    }
    jw_close(w, ']');
    write_db(w);
    write_update(w);
    write_fw(w);
    jw_open(w, "rules", '{');
    jw_int(w, "allow", rules_count(RULES_ALLOW));
    jw_int(w, "deny", rules_count(RULES_DENY));
    jw_close(w, '}');
    return jw_end(w);
}

static esp_err_t h_history(httpd_req_t *req)
{
    GATE(req);
    uint16_t *t = malloc(QLOG_HIST_SLOTS * 2 * sizeof(uint16_t));
    if (!t) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    uint16_t *b = t + QLOG_HIST_SLOTS;
    qlog_get_history(t, b, QLOG_HIST_SLOTS);
    jw_t *w = jw_begin(req);
    if (!w) {
        free(t);
        return ESP_FAIL;
    }
    jw_int(w, "slot_s", 600);
    jw_int(w, "time", plat_epoch());
    jw_int(w, "uptime", plat_uptime_s());
    jw_open(w, "total", '[');
    for (int i = 0; i < QLOG_HIST_SLOTS; i++) {
        jw_int(w, NULL, t[i]);
    }
    jw_close(w, ']');
    jw_open(w, "blocked", '[');
    for (int i = 0; i < QLOG_HIST_SLOTS; i++) {
        jw_int(w, NULL, b[i]);
    }
    jw_close(w, ']');
    free(t);
    return jw_end(w);
}

static esp_err_t h_top(httpd_req_t *req)
{
    GATE(req);
    qtop_t *top = malloc(sizeof(qtop_t) * QLOG_TOP);
    qclient_t cl[QLOG_TOP];
    if (!top) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    jw_t *w = jw_begin(req);
    if (!w) {
        free(top);
        return ESP_FAIL;
    }
    for (int pass = 0; pass < 2; pass++) {
        size_t n = pass ? qlog_top_blocked(top, QLOG_TOP) : qlog_top_domains(top, QLOG_TOP);
        jw_open(w, pass ? "blocked" : "domains", '[');
        for (size_t i = 0; i < n; i++) {
            jw_open(w, NULL, '{');
            jw_str(w, "name", top[i].name);
            jw_int(w, "count", top[i].count);
            jw_close(w, '}');
        }
        jw_close(w, ']');
    }
    size_t n = qlog_top_clients(cl, QLOG_TOP);
    jw_open(w, "clients", '[');
    for (size_t i = 0; i < n; i++) {
        jw_open(w, NULL, '{');
        jw_ip(w, "ip", cl[i].ip);
        jw_int(w, "count", cl[i].count);
        jw_int(w, "blocked", cl[i].blocked);
        jw_close(w, '}');
    }
    jw_close(w, ']');
    free(top);
    return jw_end(w);
}

static esp_err_t h_log(httpd_req_t *req)
{
    GATE(req);
    char qs[160] = "", v[80];
    httpd_req_get_url_query_str(req, qs, sizeof(qs));
    int n = 100;
    uint32_t before = 0;
    int filter = -1;
    char sub[64] = "";
    if (httpd_query_key_value(qs, "n", v, sizeof(v)) == ESP_OK) {
        n = atoi(v);
    }
    if (n < 1 || n > 500) {
        n = 100;
    }
    if (httpd_query_key_value(qs, "before", v, sizeof(v)) == ESP_OK) {
        before = (uint32_t)strtoul(v, NULL, 10);
    }
    if (httpd_query_key_value(qs, "filter", v, sizeof(v)) == ESP_OK) {
        filter = strcmp(v, "blocked") == 0 ? 1 : strcmp(v, "allowed") == 0 ? 0 : -1;
    }
    if (httpd_query_key_value(qs, "q", sub, sizeof(sub)) != ESP_OK) {
        sub[0] = '\0';
    }
    for (char *p = sub; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') {
            *p = (char)(*p + 32);
        }
    }
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    jw_bool(w, "enabled", qlog_enabled());
    jw_open(w, "entries", '[');
    /* copy in small batches so the log lock is never held while sending */
    qlog_entry_t *batch = malloc(sizeof(qlog_entry_t) * 16);
    int sent = 0;
    while (batch && sent < n) {
        int want = n - sent > 16 ? 16 : n - sent;
        size_t k = qlog_read(batch, (size_t)want, before, filter, sub);
        for (size_t i = 0; i < k; i++) {
            char tb[12];
            jw_open(w, NULL, '{');
            jw_int(w, "seq", batch[i].seq);
            jw_int(w, "t", batch[i].t);
            jw_ip(w, "client", batch[i].client);
            jw_str(w, "type", dns_type_name(batch[i].qtype, tb));
            jw_str(w, "status", qstatus_name((qstatus_t)batch[i].status));
            jw_int(w, "ms", batch[i].ms);
            jw_str(w, "name", batch[i].name);
            jw_bool(w, "trunc", batch[i].name_len > QLOG_NAME_MAX);
            jw_close(w, '}');
            before = batch[i].seq;
        }
        sent += (int)k;
        if ((int)k < want) {
            break;
        }
    }
    free(batch);
    jw_close(w, ']');
    return jw_end(w);
}

static esp_err_t h_log_clear(httpd_req_t *req)
{
    GATE(req);
    qlog_clear();
    return send_json_msg(req, NULL, true, "log cleared");
}

static esp_err_t h_cache_flush(httpd_req_t *req)
{
    GATE(req);
    cache_flush();
    return send_json_msg(req, NULL, true, "cache flushed");
}

/* ---- settings <-> JSON (components/eh_app/settings_json.c) ---------------- */

static void write_sources(jw_t *w, const eh_settings_t *s, bool with_meta)
{
    cfg_srcmeta_t *meta = with_meta ? malloc(sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES) : NULL;
    if (meta) {
        updater_get_meta(meta);
    }
    settings_write_sources(w, s, meta);
    free(meta);
}

/* May these lists be tried out now?  Nothing has been stored yet. */
static bool trial_possible(const eh_settings_t *s, char *err, size_t errlen)
{
    cfg_srcmeta_t *meta = malloc(sizeof(cfg_srcmeta_t) * EH_MAX_SOURCES);
    if (!meta) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    updater_get_meta(meta);
    gravity_info_t g;
    gravity_get_info(&g);
    bool ok = upd_fits(s->sources, meta, g.capacity, err, errlen) && config_validate(s, err, errlen);
    free(meta);
    if (ok && (!wifi_mgr_connected() || !time_synced())) {
        snprintf(err, errlen, "not saved: new lists are downloaded and checked first, which needs a network "
                 "connection and the time (NTP)");
        ok = false;
    }
    return ok;
}

/*
 * Apply settings.  New or changed lists are not stored here: the updater tries
 * them first (*trial = true) and stores them if the database could be built.
 */
static bool save_settings(const cJSON *j, bool *trial, char *err, size_t errlen)
{
    eh_settings_t *s = malloc(2 * sizeof(*s)); /* s[0] stored, s[1] new */
    *trial = false;
    if (!s) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    config_get(&s[0]);
    s[1] = s[0];
    bool ok = settings_from_json(j, &s[1], err, errlen);
    const bool lists = ok && settings_sources_sig(&s[0]) != settings_sources_sig(&s[1]);
    if (lists) {
        updater_status_t u;
        updater_get_status(&u);
        if (u.running) {
            snprintf(err, errlen, "not saved: an update is running, try again when it is finished");
            ok = false;
        } else if (upd_needs_trial(s[0].sources, s[1].sources)) {
            *trial = ok = trial_possible(&s[1], err, errlen);
        }
    }
    if (*trial) {
        for (int i = 0; i < EH_MAX_SOURCES; i++) {
            cfg_source_t keep = s[0].sources[i];
            s[0].sources[i] = s[1].sources[i];
            s[1].sources[i] = keep;
        }
    }
    ok = ok && config_set(&s[1], err, errlen) == ESP_OK;
    if (ok && *trial) {
        ok = updater_try_sources(s[0].sources);
        if (!ok) {
            snprintf(err, errlen, "lists not saved: the check could not be started, try again");
        }
    } else if (ok && lists) {
        updater_sources_changed();
    }
    free(s);
    return ok;
}

static esp_err_t apply_settings_json(httpd_req_t *req, const cJSON *j)
{
    char err[160] = "";
    bool trial;
    bool ok = save_settings(j, &trial, err, sizeof(err));
    return send_json_msg(req, ok ? NULL : "400 Bad Request", ok,
                         !ok ? err : trial ? "checking the new lists, they are saved if they fit" : "saved");
}

static esp_err_t h_settings_get(httpd_req_t *req)
{
    GATE(req);
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    config_get(s);
    jw_t *w = jw_begin(req);
    if (w) {
        settings_write_json(w, s);
    }
    free(s);
    return w ? jw_end(w) : ESP_FAIL;
}

static esp_err_t h_settings_post(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 4096);
    if (!j) {
        return send_json_msg(req, "400 Bad Request", false, "invalid JSON");
    }
    cJSON_DeleteItemFromObjectCaseSensitive(j, "sources"); /* lists have their own endpoint */
    esp_err_t r = apply_settings_json(req, j);
    cJSON_Delete(j);
    return r;
}

static esp_err_t h_lists_get(httpd_req_t *req)
{
    GATE(req);
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    config_get(s);
    jw_t *w = jw_begin(req);
    if (w) {
        write_sources(w, s, true);
        gravity_info_t g;
        gravity_get_info(&g);
        catalog_write_json(w, upd_fit_kb(g.capacity));
        jw_int(w, "max_sources", EH_MAX_SOURCES);
        jw_bool(w, "update_enabled", s->update_enabled);
        jw_int(w, "update_interval_h", s->update_interval_h);
        jw_int(w, "update_hour", settings_update_hour(s));
        write_db(w);
        write_update(w);
    }
    free(s);
    return w ? jw_end(w) : ESP_FAIL;
}

static esp_err_t h_lists_post(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 4096);
    if (!j) {
        return send_json_msg(req, "400 Bad Request", false, "invalid JSON");
    }
    bool seen = false;
    if (json_bool(j, "seen", &seen) && seen) {
        cJSON_Delete(j);
        updater_alert_seen();
        return send_json_msg(req, NULL, true, "message closed");
    }
    /* only list related fields */
    cJSON *f = cJSON_CreateObject();
    const char *keys[] = {"sources", "update_enabled", "update_interval_h", "update_hour"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        cJSON *it = cJSON_DetachItemFromObjectCaseSensitive(j, keys[i]);
        if (it) {
            cJSON_AddItemToObject(f, keys[i], it);
        }
    }
    esp_err_t r = apply_settings_json(req, f);
    cJSON_Delete(f);
    cJSON_Delete(j);
    return r;
}

static esp_err_t h_update(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 128);
    bool force = false;
    if (j) {
        json_bool(j, "force", &force);
        cJSON_Delete(j);
    }
    if (!wifi_mgr_connected()) {
        return send_json_msg(req, "409 Conflict", false, "no network connection");
    }
    if (!time_synced()) {
        return send_json_msg(req, "409 Conflict", false, "clock not synchronised yet (NTP) - needed for TLS");
    }
    bool ok = updater_trigger(force);
    return send_json_msg(req, ok ? NULL : "409 Conflict", ok, ok ? "update started" : "another update is running");
}

/* ---- firmware ------------------------------------------------------------- */

static esp_err_t h_firmware_get(httpd_req_t *req)
{
    GATE(req);
    char *notes = malloc(FW_NOTES_MAX + 1);
    if (!notes) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    fw_update_notes(notes, FW_NOTES_MAX + 1);
    fw_status_t f;
    fw_update_get_status(&f);
    jw_t *w = jw_begin(req);
    if (w) {
        jw_str(w, "version", esp_app_get_description()->version);
        jw_bool(w, "supported", f.supported);
        jw_bool(w, "auto_check", f.auto_check);
        jw_bool(w, "allow_prerelease", f.allow_pre);
        jw_int(w, "last_check", f.last_check);
        jw_str(w, "notes", notes);
        write_fw(w);
    }
    free(notes);
    return w ? jw_end(w) : ESP_FAIL;
}

static esp_err_t h_firmware_post(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 256);
    const char *action = j ? json_str(j, "action") : NULL;
    bool on = false, ok = false;
    char msg[96] = "action, auto_check or allow_prerelease required";
    if (j && json_bool(j, "auto_check", &on)) {
        ok = fw_update_set_auto(on) == ESP_OK;
        snprintf(msg, sizeof(msg), "%s", ok ? "saved" : "could not save to flash");
    } else if (j && json_bool(j, "allow_prerelease", &on)) {
        ok = fw_update_set_pre(on, msg, sizeof(msg));
        if (ok) {
            snprintf(msg, sizeof(msg), "saved");
        }
    } else if (action && strcmp(action, "seen") == 0) {
        fw_update_seen();
        ok = true;
        snprintf(msg, sizeof(msg), "message closed");
    } else if (action && (strcmp(action, "check") == 0 || strcmp(action, "install") == 0)) {
        if (!wifi_mgr_connected() || !time_synced()) {
            snprintf(msg, sizeof(msg), "needs a network connection and the time (NTP)");
        } else if (action[0] == 'c') {
            ok = fw_update_check(msg, sizeof(msg));
        } else {
            ok = fw_update_install(json_str(j, "version"), msg, sizeof(msg));
        }
        if (ok) {
            snprintf(msg, sizeof(msg), "%s", action[0] == 'c' ? "looking for a new version" : "update started");
        }
    }
    cJSON_Delete(j);
    return send_json_msg(req, ok ? NULL : "400 Bad Request", ok, msg);
}

/* ---- rules ---------------------------------------------------------------- */

static void write_rules(jw_t *w)
{
    char buf[DOMAIN_KEY_BUF + 4];
    for (int l = 0; l < 2; l++) {
        jw_open(w, l == RULES_ALLOW ? "allow" : "deny", '[');
        size_t n = rules_count((rules_list_t)l);
        for (size_t i = 0; i < n; i++) {
            if (rules_get((rules_list_t)l, i, buf, sizeof(buf)) > 0) {
                jw_str(w, NULL, buf);
            }
        }
        jw_close(w, ']');
    }
}

static esp_err_t h_rules_get(httpd_req_t *req)
{
    GATE(req);
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    write_rules(w);
    jw_int(w, "max", EH_RULES_MAX);
    return jw_end(w);
}

static esp_err_t h_rules_post(httpd_req_t *req)
{
    GATE(req);
    /* a full set of rules, with JSON escapes */
    const size_t max_body = EH_RULES_TEXT_MAX + 4096;
    if (req->content_len > max_body) {
        return send_json_msg(req, "400 Bad Request", false, rules_result_str(RULES_ERR_SPACE));
    }
    cJSON *j = read_json(req, max_body);
    if (!j) {
        return send_json_msg(req, "400 Bad Request", false, "invalid JSON");
    }
    const char *list = json_str(j, "list");
    const char *op = json_str(j, "op");
    const char *dom = json_str(j, "domain");
    const char *text = json_str(j, "text");
    rules_list_t l = (list && strcmp(list, "allow") == 0) ? RULES_ALLOW : RULES_DENY;
    char msg[96];
    bool ok = false;
    if (!list || (strcmp(list, "allow") && strcmp(list, "deny")) || !op) {
        snprintf(msg, sizeof(msg), "list (allow|deny) and op required");
    } else if (strcmp(op, "add") == 0 && dom) {
        int r = rules_add(l, dom, strlen(dom));
        ok = r >= 0;
        snprintf(msg, sizeof(msg), "%s", rules_result_str(r));
    } else if (strcmp(op, "remove") == 0 && dom) {
        ok = rules_remove(l, dom, strlen(dom)) == 0;
        snprintf(msg, sizeof(msg), "%s", ok ? "removed" : "not found");
    } else if (strcmp(op, "set") == 0 && text) {
        uint32_t bad = 0;
        int n = rules_set_text(l, text, strlen(text), &bad);
        ok = n >= 0;
        if (ok) {
            snprintf(msg, sizeof(msg), "%d rules saved, %u rejected", n, (unsigned)bad);
        } else {
            snprintf(msg, sizeof(msg), "%s", rules_result_str(n));
        }
    } else {
        snprintf(msg, sizeof(msg), "unknown operation");
    }
    cJSON_Delete(j);
    if (ok && config_rules_save() != ESP_OK) {
        ok = false;
        snprintf(msg, sizeof(msg), "could not save rules to flash, change undone");
    }
    return send_json_msg(req, ok ? NULL : "400 Bad Request", ok, msg);
}

static esp_err_t h_blocking(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 128);
    bool en = true;
    double pause = 0;
    if (!j || !json_bool(j, "enabled", &en)) {
        cJSON_Delete(j);
        return send_json_msg(req, "400 Bad Request", false, "enabled required");
    }
    json_num(j, "pause", &pause);
    cJSON_Delete(j);
    if (pause < 0 || pause > 86400) {
        pause = 0;
    }
    dns_engine_set_blocking(en, en ? 0 : (uint32_t)pause);
    bool saved = true;
    if (en || pause == 0) {
        /* persistent switch; a timed pause is not persisted */
        eh_settings_t *s = malloc(sizeof(*s));
        if (s) {
            config_get(s);
            if (s->blocking_enabled != en) {
                s->blocking_enabled = en;
                char err[96];
                saved = config_set(s, err, sizeof(err)) == ESP_OK;
            }
            free(s);
        }
    }
    return send_json_msg(req, NULL, true, !saved ? "changed until the next restart, could not be saved now"
                                          : en   ? "blocking enabled"
                                                 : "blocking disabled");
}

static esp_err_t h_check(httpd_req_t *req)
{
    GATE(req);
    char qs[300] = "", dom[260] = "";
    httpd_req_get_url_query_str(req, qs, sizeof(qs));
    if (httpd_query_key_value(qs, "domain", dom, sizeof(dom)) != ESP_OK || !dom[0]) {
        return send_json_msg(req, "400 Bad Request", false, "domain required");
    }
    char why[96];
    qstatus_t st = dns_engine_check(dom, why, sizeof(why));
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    jw_str(w, "domain", dom);
    jw_str(w, "status", qstatus_name(st));
    jw_bool(w, "blocked", qstatus_is_blocked(st));
    jw_str(w, "reason", why);
    return jw_end(w);
}

static esp_err_t h_password(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 256);
    const char *old = j ? json_str(j, "old") : NULL;
    const char *nw = j ? json_str(j, "new") : NULL;
    esp_err_t r = ESP_FAIL;
    const char *msg = "current password is wrong";
    if (old && nw && config_admin_check(old)) {
        r = config_admin_set(nw);
        msg = r == ESP_OK ? "password changed, please log in again" : "new password must be 8-64 characters";
    }
    cJSON_Delete(j);
    if (r == ESP_OK) {
        auth_session_drop_all();
    }
    return send_json_msg(req, r == ESP_OK ? NULL : "400 Bad Request", r == ESP_OK, msg);
}

static void restart_task(void *arg)
{
    vTaskDelay(pdMS_TO_TICKS(800));
    if (arg) {
        config_factory_reset();
    }
    esp_restart();
}

static esp_err_t h_reboot(httpd_req_t *req)
{
    GATE(req);
    if (fw_update_pending()) { /* it would bring the previous firmware back */
        return send_json_msg(req, "409 Conflict", false,
                             "the new firmware is still being tested, try again in a minute");
    }
    send_json_msg(req, NULL, true, "restarting");
    xTaskCreate(restart_task, "restart", 3072, NULL, 5, NULL);
    return ESP_OK;
}

static esp_err_t h_factory(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 128);
    const char *c = j ? json_str(j, "confirm") : NULL;
    bool ok = c && strcmp(c, "RESET") == 0;
    cJSON_Delete(j);
    if (!ok) {
        return send_json_msg(req, "400 Bad Request", false, "confirm must be \"RESET\"");
    }
    send_json_msg(req, NULL, true, "factory reset; the device restarts in setup mode");
    xTaskCreate(restart_task, "restart", 4096, (void *)1, 5, NULL);
    return ESP_OK;
}

/* ---- export / import ---------------------------------------------------- */

static esp_err_t h_export(httpd_req_t *req)
{
    GATE(req);
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return send_json_msg(req, "500 Internal Server Error", false, "out of memory");
    }
    config_get(s);
    httpd_resp_set_hdr(req, "Content-Disposition", "attachment; filename=\"esphole-config.json\"");
    jw_t *w = jw_begin(req);
    if (w) {
        jw_str(w, "esphole_export", esp_app_get_description()->version);
        jw_open(w, "settings", '{');
        settings_write_json(w, s);
        jw_close(w, '}');
        write_sources(w, s, false);
        jw_open(w, "rules", '{');
        write_rules(w);
        jw_close(w, '}');
    }
    free(s);
    return w ? jw_end(w) : ESP_FAIL;
}

static esp_err_t h_import(httpd_req_t *req)
{
    GATE(req);
    cJSON *j = read_json(req, 32768);
    if (!j || !json_str(j, "esphole_export")) {
        cJSON_Delete(j);
        return send_json_msg(req, "400 Bad Request", false, "not an EspHole export file");
    }
    cJSON *settings = cJSON_DetachItemFromObjectCaseSensitive(j, "settings");
    cJSON *sources = cJSON_DetachItemFromObjectCaseSensitive(j, "sources");
    if (!settings) {
        settings = cJSON_CreateObject();
    }
    if (sources) {
        cJSON_AddItemToObject(settings, "sources", sources);
    }
    char err[160] = "";
    char msg[160];
    bool trial;
    bool ok = save_settings(settings, &trial, err, sizeof(err));
    snprintf(msg, sizeof(msg), "configuration imported%s", trial ? ", new lists are saved if they fit" : "");
    if (ok) {
        const cJSON *rules = cJSON_GetObjectItemCaseSensitive(j, "rules");
        const cJSON *arr[2] = {cJSON_GetObjectItemCaseSensitive(rules, "allow"),
                               cJSON_GetObjectItemCaseSensitive(rules, "deny")};
        /* clear both first: they share the size limit */
        for (int l = 0; l < 2; l++) {
            if (cJSON_IsArray(arr[l])) {
                rules_clear((rules_list_t)l);
            } else {
                arr[l] = NULL;
            }
        }
        unsigned skipped = 0;
        int why = 0;
        for (int l = 0; l < 2; l++) {
            const cJSON *it;
            cJSON_ArrayForEach(it, arr[l])
            {
                int r = cJSON_IsString(it) ? rules_add((rules_list_t)l, it->valuestring, strlen(it->valuestring))
                                           : RULES_ERR_INVALID;
                if (r < 0) {
                    skipped++;
                    why = r;
                }
            }
        }
        if (skipped) {
            size_t n = strlen(msg);
            snprintf(msg + n, sizeof(msg) - n, ", %u rules skipped: %s", skipped, rules_result_str(why));
        }
        if (config_rules_save() != ESP_OK) {
            ok = false;
            snprintf(err, sizeof(err), "settings imported, but the rules could not be saved to flash");
        }
    }
    cJSON_Delete(settings);
    cJSON_Delete(j);
    return send_json_msg(req, ok ? NULL : "400 Bad Request", ok, ok ? msg : err);
}

/* ---- diagnostics ---------------------------------------------------------- */

static esp_err_t h_diag(httpd_req_t *req)
{
    GATE(req);
    jw_t *w = jw_begin(req);
    if (!w) {
        return ESP_FAIL;
    }
    uint32_t flash = 0;
    esp_flash_get_size(NULL, &flash);
    jw_int(w, "flash_size", flash);
    jw_int(w, "psram", heap_caps_get_total_size(MALLOC_CAP_SPIRAM));
    jw_str(w, "reset_reason", reset_reason_str(esp_reset_reason()));
    jw_int(w, "boots", config_boot_count());
    int8_t txp = 0;
    esp_wifi_get_max_tx_power(&txp);
    jw_num(w, "tx_power", txp / 4.0);
    jw_open(w, "heap", '{');
    jw_int(w, "free", esp_get_free_heap_size());
    jw_int(w, "min", esp_get_minimum_free_heap_size());
    jw_int(w, "largest", heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    jw_int(w, "internal_free", heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    jw_close(w, '}');
#if CONFIG_FREERTOS_USE_TRACE_FACILITY
    UBaseType_t n = uxTaskGetNumberOfTasks();
    TaskStatus_t *t = malloc(sizeof(TaskStatus_t) * (n + 2));
    jw_open(w, "tasks", '[');
    if (t) {
        n = uxTaskGetSystemState(t, n + 2, NULL);
        for (UBaseType_t i = 0; i < n; i++) {
            jw_open(w, NULL, '{');
            jw_str(w, "name", t[i].pcTaskName);
            jw_int(w, "prio", t[i].uxCurrentPriority);
            jw_int(w, "stack_free", t[i].usStackHighWaterMark);
            jw_close(w, '}');
        }
        free(t);
    }
    jw_close(w, ']');
#endif
    jw_open(w, "coredump", '{');
    bool present = esp_core_dump_image_check() == ESP_OK;
    jw_bool(w, "present", present);
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH && CONFIG_ESP_COREDUMP_DATA_FORMAT_ELF
    if (present) {
        esp_core_dump_summary_t *sum = malloc(sizeof(*sum));
        if (sum && esp_core_dump_get_summary(sum) == ESP_OK) {
            char b[24];
            jw_str(w, "task", sum->exc_task);
            snprintf(b, sizeof(b), "0x%08lx", (unsigned long)sum->exc_pc);
            jw_str(w, "pc", b);
            jw_str(w, "app_sha", (const char *)sum->app_elf_sha256);
        }
        free(sum);
    }
#endif
    jw_close(w, '}');
    return jw_end(w);
}

static esp_err_t h_coredump_erase(httpd_req_t *req)
{
    GATE(req);
    esp_err_t r = esp_core_dump_image_erase();
    return send_json_msg(req, NULL, r == ESP_OK, r == ESP_OK ? "core dump erased" : esp_err_to_name(r));
}

/* ---- connections ---------------------------------------------------------- */

/* One task serves all clients: how long one of them may keep it waiting for
 * request data (headers and body, see net_recv_budget). */
#define CLIENT_WAIT_MS 5000

static int sess_recv(httpd_handle_t hd, int fd, char *buf, size_t len, int flags)
{
    net_rx_budget_t *b = httpd_sess_get_transport_ctx(hd, fd);
    if (!b) {
        return HTTPD_SOCK_ERR_FAIL;
    }
    int n = net_recv_budget(fd, buf, len, flags, b, CLIENT_WAIT_MS);
    return n >= 0 ? n : n == NET_RECV_TIMEOUT ? HTTPD_SOCK_ERR_TIMEOUT : HTTPD_SOCK_ERR_FAIL;
}

static esp_err_t sess_open(httpd_handle_t hd, int fd)
{
    net_rx_budget_t *b = malloc(sizeof(*b));
    if (!b) {
        return ESP_ERR_NO_MEM;
    }
    net_rx_budget_init(b, CLIENT_WAIT_MS);
    httpd_sess_set_transport_ctx(hd, fd, b, free);
    return httpd_sess_set_recv_override(hd, fd, sess_recv);
}

/* ---- start ---------------------------------------------------------------- */

esp_err_t web_start(void)
{
    auth_init();
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_uri_handlers = 32;
    cfg.max_open_sockets = 4;
    cfg.lru_purge_enable = true;
    cfg.stack_size = 6144;
    cfg.task_priority = 4;
    cfg.open_fn = sess_open;
    cfg.recv_wait_timeout = 5;
    cfg.send_wait_timeout = 5;
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    httpd_handle_t srv = NULL;
    esp_err_t r = httpd_start(&srv, &cfg);
    if (r != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start: %s", esp_err_to_name(r));
        return r;
    }
    static const struct {
        const char *uri;
        httpd_method_t m;
        esp_err_t (*h)(httpd_req_t *);
    } routes[] = {
        {"/api/auth", HTTP_GET, h_auth},
        {"/api/login", HTTP_POST, h_login},
        {"/api/logout", HTTP_POST, h_logout},
        {"/api/setup", HTTP_POST, h_setup},
        {"/api/setup/scan", HTTP_GET, h_scan},
        {"/api/status", HTTP_GET, h_status},
        {"/api/history", HTTP_GET, h_history},
        {"/api/top", HTTP_GET, h_top},
        {"/api/log", HTTP_GET, h_log},
        {"/api/log/clear", HTTP_POST, h_log_clear},
        {"/api/cache/flush", HTTP_POST, h_cache_flush},
        {"/api/settings", HTTP_GET, h_settings_get},
        {"/api/settings", HTTP_POST, h_settings_post},
        {"/api/lists", HTTP_GET, h_lists_get},
        {"/api/lists", HTTP_POST, h_lists_post},
        {"/api/update", HTTP_POST, h_update},
        {"/api/firmware", HTTP_GET, h_firmware_get},
        {"/api/firmware", HTTP_POST, h_firmware_post},
        {"/api/rules", HTTP_GET, h_rules_get},
        {"/api/rules", HTTP_POST, h_rules_post},
        {"/api/blocking", HTTP_POST, h_blocking},
        {"/api/check", HTTP_GET, h_check},
        {"/api/password", HTTP_POST, h_password},
        {"/api/reboot", HTTP_POST, h_reboot},
        {"/api/factory-reset", HTTP_POST, h_factory},
        {"/api/export", HTTP_GET, h_export},
        {"/api/import", HTTP_POST, h_import},
        {"/api/diag", HTTP_GET, h_diag},
        {"/api/coredump/erase", HTTP_POST, h_coredump_erase},
        {"/*", HTTP_GET, h_static},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        httpd_uri_t u = {.uri = routes[i].uri, .method = routes[i].m, .handler = routes[i].h};
        if (httpd_register_uri_handler(srv, &u) != ESP_OK) {
            ESP_LOGE(TAG, "cannot register %s", routes[i].uri);
        }
    }
    ESP_LOGI(TAG, "web UI on port %d", cfg.server_port);
    return ESP_OK;
}
