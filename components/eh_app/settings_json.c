/* settings_json.c - settings <-> JSON (web API, export/import). */
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#include "domain.h"
#include "netutil.h"
#include "settings.h"
#include "upd_policy.h"

const char *json_str(const cJSON *o, const char *k)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(o, k);
    return cJSON_IsString(i) ? i->valuestring : NULL;
}

bool json_num(const cJSON *o, const char *k, double *out)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(o, k);
    if (cJSON_IsNumber(i)) {
        *out = i->valuedouble;
        return true;
    }
    return false;
}

bool json_bool(const cJSON *o, const char *k, bool *out)
{
    const cJSON *i = cJSON_GetObjectItemCaseSensitive(o, k);
    if (cJSON_IsBool(i)) {
        *out = cJSON_IsTrue(i);
        return true;
    }
    return false;
}

void settings_write_sources(jw_t *w, const eh_settings_t *s, const cfg_srcmeta_t *meta)
{
    jw_open(w, "sources", '[');
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        const cfg_source_t *src = &s->sources[i];
        if (!src->url[0] && !src->name[0]) {
            continue;
        }
        jw_open(w, NULL, '{');
        jw_str(w, "name", src->name);
        jw_str(w, "url", src->url);
        jw_bool(w, "enabled", src->enabled);
        jw_str(w, "format", settings_format_name(src->format));
        jw_bool(w, "wildcard", src->wildcard);
        if (meta) {
            const cfg_srcmeta_t *m = &meta[i];
            jw_int(w, "kb", upd_source_kb(src, meta));
            jw_open(w, "meta", '{');
            jw_int(w, "valid", m->valid);
            jw_int(w, "invalid", m->invalid);
            jw_int(w, "bytes", m->bytes);
            jw_int(w, "http", m->http_status);
            jw_int(w, "checked_at", m->checked_at);
            jw_int(w, "updated_at", m->updated_at);
            jw_str(w, "error", m->error);
            jw_str(w, "sha256", m->sha256);
            jw_close(w, '}');
        }
        jw_close(w, '}');
    }
    jw_close(w, ']');
}

void settings_write_json(jw_t *w, const eh_settings_t *s)
{
    char b[48];
    jw_str(w, "hostname", s->hostname);
    jw_str(w, "local_domain", s->dns.local_domain);
    jw_bool(w, "static_ip", s->static_ip);
    jw_ip(w, "ip", s->ip);
    jw_ip(w, "mask", s->mask);
    jw_ip(w, "gw", s->gw);
    jw_num(w, "tx_power", s->tx_power_qdbm / 4.0);
    jw_open(w, "upstreams", '[');
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        if (!s->dns.upstream[i].ip) {
            continue;
        }
        net_format_upstream(&s->dns.upstream[i], b, sizeof(b));
        jw_str(w, NULL, b);
    }
    jw_close(w, ']');
    jw_str(w, "block_mode", settings_block_mode_name(s->dns.block_mode));
    jw_ip(w, "block_ip4", s->dns.block_ip4);
    inet_ntop(AF_INET6, s->dns.block_ip6, b, sizeof(b));
    jw_str(w, "block_ip6", b);
    jw_int(w, "block_ttl", s->dns.block_ttl);
    jw_bool(w, "cache_enabled", s->dns.cache_enabled);
    jw_int(w, "cache_max_ttl", s->dns.cache_max_ttl);
    jw_int(w, "cache_neg_ttl", s->dns.cache_neg_ttl);
    jw_bool(w, "serve_stale", s->dns.serve_stale);
    jw_bool(w, "block_canary", s->dns.block_canary);
    jw_bool(w, "bogus_priv", s->dns.bogus_priv);
    jw_bool(w, "local_only", s->dns.local_only);
    jw_bool(w, "cname_inspect", s->dns.cname_inspect);
    jw_bool(w, "tcp_enabled", s->dns.tcp_enabled);
    jw_int(w, "rl_queries", s->dns.rl_queries);
    jw_int(w, "rl_window", s->dns.rl_window_s);
    jw_int(w, "upstream_timeout_ms", s->dns.upstream_timeout_ms);
    jw_bool(w, "qlog_enabled", s->qlog_enabled);
    jw_bool(w, "blocking_enabled", s->blocking_enabled);
    jw_str(w, "ntp1", s->ntp[0]);
    jw_str(w, "ntp2", s->ntp[1]);
    jw_str(w, "tz", s->tz);
    jw_bool(w, "update_enabled", s->update_enabled);
    jw_int(w, "update_interval_h", s->update_interval_h);
    jw_int(w, "update_hour", settings_update_hour(s));
}

#define SET_ERR(...)                              \
    do {                                          \
        snprintf(err, errlen, __VA_ARGS__);       \
        return false;                             \
    } while (0)

static bool copy_str(const cJSON *j, const char *k, char *dst, size_t cap, char *err, size_t errlen)
{
    const char *v = json_str(j, k);
    if (!v) {
        return true;
    }
    if (strlen(v) >= cap) {
        SET_ERR("%s is too long", k);
    }
    strcpy(dst, v);
    return true;
}

static bool sources_from_json(const cJSON *arr, eh_settings_t *s, char *err, size_t errlen)
{
    if (!arr) {
        return true;
    }
    if (!cJSON_IsArray(arr)) {
        SET_ERR("sources must be an array");
    }
    if (cJSON_GetArraySize(arr) > EH_MAX_SOURCES) {
        SET_ERR("at most %d sources", EH_MAX_SOURCES);
    }
    memset(s->sources, 0, sizeof(s->sources));
    int i = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, arr)
    {
        cfg_source_t *src = &s->sources[i++];
        if (!cJSON_IsObject(it)) {
            SET_ERR("source %d: object expected", i);
        }
        if (!copy_str(it, "name", src->name, sizeof(src->name), err, errlen) ||
            !copy_str(it, "url", src->url, sizeof(src->url), err, errlen)) {
            return false;
        }
        bool b;
        if (json_bool(it, "enabled", &b)) {
            src->enabled = b;
        }
        if (json_bool(it, "wildcard", &b)) {
            src->wildcard = b;
        }
        const char *f = json_str(it, "format");
        src->format = LIST_FMT_AUTO;
        if (f) {
            int fm = -1;
            for (int k = 0; k < 4; k++) {
                if (strcmp(f, settings_format_name((uint8_t)k)) == 0) {
                    fm = k;
                }
            }
            if (fm < 0) {
                SET_ERR("source %d: unknown format \"%s\"", i, f);
            }
            src->format = (uint8_t)fm;
        }
        if (!src->name[0]) {
            snprintf(src->name, sizeof(src->name), "list %d", i);
        }
    }
    return true;
}

bool settings_from_json(const cJSON *j, eh_settings_t *s, char *err, size_t errlen)
{
    double d;
    bool b;
    const char *v;
    if (!cJSON_IsObject(j)) {
        SET_ERR("JSON object expected");
    }
    if (!copy_str(j, "hostname", s->hostname, sizeof(s->hostname), err, errlen) ||
        !copy_str(j, "local_domain", s->dns.local_domain, sizeof(s->dns.local_domain), err, errlen) ||
        !copy_str(j, "ntp1", s->ntp[0], sizeof(s->ntp[0]), err, errlen) ||
        !copy_str(j, "ntp2", s->ntp[1], sizeof(s->ntp[1]), err, errlen) ||
        !copy_str(j, "tz", s->tz, sizeof(s->tz), err, errlen)) {
        return false;
    }
    if (json_bool(j, "static_ip", &b)) {
        s->static_ip = b;
    }
    if ((v = json_str(j, "ip")) && v[0] && !net_parse_ip4(v, &s->ip)) {
        SET_ERR("invalid IP address");
    }
    if ((v = json_str(j, "mask")) && v[0] && !net_parse_ip4(v, &s->mask)) {
        SET_ERR("invalid netmask");
    }
    if ((v = json_str(j, "gw")) && v[0] && !net_parse_ip4(v, &s->gw)) {
        SET_ERR("invalid gateway");
    }
    if (json_num(j, "tx_power", &d)) {
        if (d < 2 || d > 21) {
            SET_ERR("tx power out of range (2-21 dBm)");
        }
        s->tx_power_qdbm = (uint8_t)(d * 4 + 0.5);
    }
    const cJSON *ups = cJSON_GetObjectItemCaseSensitive(j, "upstreams");
    if (ups && !cJSON_IsArray(ups)) {
        SET_ERR("upstreams must be an array");
    }
    if (ups) {
        memset(s->dns.upstream, 0, sizeof(s->dns.upstream));
        int i = 0;
        const cJSON *it;
        cJSON_ArrayForEach(it, ups)
        {
            if (!cJSON_IsString(it) || !it->valuestring[0]) {
                continue;
            }
            if (i >= EH_DNS_MAX_UPSTREAMS) {
                SET_ERR("at most %d upstream servers", EH_DNS_MAX_UPSTREAMS);
            }
            if (!net_parse_upstream(it->valuestring, &s->dns.upstream[i])) {
                SET_ERR("invalid upstream \"%.40s\" (IPv4[:port])", it->valuestring);
            }
            i++;
        }
    }
    if ((v = json_str(j, "block_mode"))) {
        int m = -1;
        for (int k = 0; k < 4; k++) {
            if (strcmp(v, settings_block_mode_name((uint8_t)k)) == 0) {
                m = k;
            }
        }
        if (m < 0) {
            SET_ERR("invalid block_mode");
        }
        s->dns.block_mode = (uint8_t)m;
    }
    if ((v = json_str(j, "block_ip4")) && !net_parse_ip4(v[0] ? v : "0.0.0.0", &s->dns.block_ip4)) {
        SET_ERR("invalid block_ip4");
    }
    if ((v = json_str(j, "block_ip6")) && !net_parse_ip6(v[0] ? v : "::", s->dns.block_ip6)) {
        SET_ERR("invalid block_ip6");
    }
#define NUM(key, field)                      \
    if (json_num(j, key, &d)) {              \
        if (d < 0 || d > 4294967295.0) {     \
            SET_ERR("%s out of range", key); \
        }                                    \
        field = (uint32_t)d;                 \
    }
#define BOOL(key, field)         \
    if (json_bool(j, key, &b)) { \
        field = b;               \
    }
    NUM("block_ttl", s->dns.block_ttl);
    NUM("cache_max_ttl", s->dns.cache_max_ttl);
    NUM("cache_neg_ttl", s->dns.cache_neg_ttl);
    NUM("rl_queries", s->dns.rl_queries);
    NUM("rl_window", s->dns.rl_window_s);
    NUM("upstream_timeout_ms", s->dns.upstream_timeout_ms);
    BOOL("cache_enabled", s->dns.cache_enabled);
    BOOL("serve_stale", s->dns.serve_stale);
    BOOL("block_canary", s->dns.block_canary);
    BOOL("bogus_priv", s->dns.bogus_priv);
    BOOL("local_only", s->dns.local_only);
    BOOL("cname_inspect", s->dns.cname_inspect);
    BOOL("tcp_enabled", s->dns.tcp_enabled);
    BOOL("qlog_enabled", s->qlog_enabled);
    BOOL("update_enabled", s->update_enabled);
#undef NUM
#undef BOOL
    if (json_num(j, "update_interval_h", &d)) {
        if (d < 1 || d > 168) {
            SET_ERR("update interval must be 1-168 hours");
        }
        s->update_interval_h = (uint16_t)d;
    }
    if (json_num(j, "update_hour", &d)) {
        if (d < -1 || d > 23 || d != (int)d) {
            SET_ERR("update hour must be 0-23 or -1 (any time)");
        }
        settings_set_update_hour(s, (int)d);
    }
    return sources_from_json(cJSON_GetObjectItemCaseSensitive(j, "sources"), s, err, errlen);
}
