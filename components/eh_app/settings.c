/* settings.c - defaults and validation of eh_settings_t (see settings.h). */
#include "settings.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "catalog.h"
#include "domain.h"
#include "plat.h"
#include "upd_policy.h"

static const char *const k_block_modes[] = {"null", "nxdomain", "nodata", "ip"};
static const char *const k_formats[] = {"auto", "hosts", "domains", "adblock"};

const char *settings_block_mode_name(uint8_t mode)
{
    return k_block_modes[mode & 3];
}

const char *settings_format_name(uint8_t fmt)
{
    return k_formats[fmt & 3];
}

int settings_update_hour(const eh_settings_t *s)
{
    if (s->update_hour_enc == 0) {
        return SETTINGS_UPDATE_HOUR_DEFAULT;
    }
    return s->update_hour_enc <= 24 ? s->update_hour_enc - 1 : -1;
}

void settings_set_update_hour(eh_settings_t *s, int hour)
{
    s->update_hour_enc = hour >= 0 && hour <= 23 ? (uint8_t)(hour + 1) : 0xFF;
}

void settings_defaults(eh_settings_t *s, uint8_t tx_power_qdbm)
{
    memset(s, 0, sizeof(*s));
    s->version = EH_SETTINGS_VERSION;
    s->size = sizeof(*s);
    strcpy(s->hostname, "esphole");
    s->tx_power_qdbm = tx_power_qdbm;
    s->blocking_enabled = 1;
    s->qlog_enabled = 1;
    s->update_enabled = 1;
    s->update_interval_h = 24;
    settings_set_update_hour(s, SETTINGS_UPDATE_HOUR_DEFAULT);
    strcpy(s->ntp[0], "pool.ntp.org");
    strcpy(s->ntp[1], "time.google.com");
    strcpy(s->tz, "EET-2EEST,M3.5.0/3,M10.5.0/4"); /* Europe/Kyiv */
    dns_engine_default_config(&s->dns);
    int n;
    const catalog_entry_t *c = catalog_get(&n);
    for (int i = 0, k = 0; i < n && k < EH_MAX_SOURCES; i++) {
        if (c[i].on) {
            snprintf(s->sources[k].name, sizeof(s->sources[k].name), "%s", c[i].name);
            snprintf(s->sources[k].url, sizeof(s->sources[k].url), "%s", c[i].url);
            s->sources[k].enabled = 1;
            s->sources[k++].format = LIST_FMT_AUTO;
        }
    }
}

static bool valid_hostname(const char *h)
{
    size_t n = strnlen(h, 32);
    if (n == 0 || n > 31 || h[0] == '-' || h[n - 1] == '-') {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return false;
        }
    }
    return true;
}

/* NUL-terminated within max, printable ASCII. */
static bool printable(const char *s, size_t max, bool allow_space)
{
    size_t n = strnlen(s, max);
    if (n == max) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7E || (!allow_space && c == ' ')) {
            return false;
        }
    }
    return true;
}

static bool mask_ok(uint32_t m_n)
{
    uint32_t m = ntohl(m_n);
    return m != 0 && ((~m + 1) & ~m) == 0;
}

#define FAIL(...)                                    \
    do {                                             \
        if (err) {                                   \
            snprintf(err, errlen, __VA_ARGS__);      \
        }                                            \
        return false;                                \
    } while (0)

bool settings_validate(const eh_settings_t *s, uint32_t own_ip, uint32_t own_gw, char *err, size_t errlen)
{
    if (!valid_hostname(s->hostname)) {
        FAIL("hostname: 1-31 chars a-z 0-9 '-'");
    }
    if (s->tx_power_qdbm < 8 || s->tx_power_qdbm > 84) {
        FAIL("tx power out of range (2-21 dBm)");
    }
    if (s->update_interval_h < 1 || s->update_interval_h > 168) {
        FAIL("update interval must be 1-168 hours");
    }
    if (s->update_hour_enc > 24 && s->update_hour_enc != 0xFF) {
        FAIL("update hour must be 0-23 or -1");
    }
    if (!printable(s->tz, sizeof(s->tz), false) || !s->tz[0]) {
        FAIL("invalid time zone string");
    }
    for (int i = 0; i < 2; i++) {
        if (!printable(s->ntp[i], sizeof(s->ntp[i]), false)) {
            FAIL("invalid NTP server");
        }
    }
    if (!s->ntp[0][0] && !s->ntp[1][0]) {
        FAIL("at least one NTP server is required");
    }
    if (s->static_ip) {
        uint32_t ip = ntohl(s->ip), m = ntohl(s->mask);
        if (!mask_ok(s->mask) || !s->ip || !s->gw) {
            FAIL("static IP: invalid address or netmask");
        }
        if ((ip & ~m) == 0 || (ip & ~m) == ~m) {
            FAIL("static IP is a network/broadcast address");
        }
        if (((s->ip ^ s->gw) & s->mask) != 0) {
            FAIL("gateway is not in the static IP subnet");
        }
        if (s->ip == s->gw) {
            FAIL("static IP equals the gateway");
        }
    }
    const dns_engine_cfg_t *d = &s->dns;
    int n_up = 0;
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        uint32_t ip = d->upstream[i].ip;
        if (!ip) {
            continue;
        }
        uint32_t h = ntohl(ip);
        if (h == 0xFFFFFFFFu || (h >> 28) == 0xE || (h >> 24) == 127 || (h >> 24) == 0) {
            FAIL("upstream %d: invalid address", i + 1);
        }
        if ((own_ip && ip == own_ip) || (s->static_ip && ip == s->ip)) {
            FAIL("upstream %d points to this device (DNS loop)", i + 1);
        }
        if ((own_gw && ip == own_gw) || (s->static_ip && ip == s->gw)) {
            FAIL("upstream %d is the router: if the router forwards DNS to this device it loops. "
                 "Use a public resolver", i + 1);
        }
        if (d->upstream[i].port == 0) {
            FAIL("upstream %d: port 0", i + 1);
        }
        n_up++;
    }
    if (n_up == 0) {
        FAIL("at least one upstream DNS server is required");
    }
    if (d->block_mode > BLOCK_MODE_IP || d->block_ttl > 86400 || d->cache_max_ttl > 604800 ||
        d->cache_neg_ttl > 86400 || d->upstream_timeout_ms < 200 || d->upstream_timeout_ms > 4000 ||
        d->rl_window_s > 3600 || (d->rl_queries && !d->rl_window_s)) {
        FAIL("DNS option out of range");
    }
    if (!printable(d->local_domain, sizeof(d->local_domain), false)) {
        FAIL("invalid local domain");
    }
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        const cfg_source_t *src = &s->sources[i];
        if (!printable(src->name, sizeof(src->name), true) || !printable(src->url, sizeof(src->url), false)) {
            FAIL("source %d: invalid characters", i + 1);
        }
        if (src->format > LIST_FMT_ADBLOCK) {
            FAIL("source %d: invalid format", i + 1);
        }
        if (src->url[0] && !upd_url_ok(src->url)) {
            FAIL("source %d: only https:// URLs are allowed", i + 1);
        }
        if (src->enabled && !src->url[0]) {
            FAIL("source %d: URL is empty", i + 1);
        }
    }
    return true;
}

uint32_t settings_sources_sig(const eh_settings_t *s)
{
    return plat_crc32(0, s->sources, sizeof(s->sources));
}
