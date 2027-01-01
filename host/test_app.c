/* test_app.c - application logic of components/eh_app: JSON writer,
 * settings (defaults, validation, JSON round trip), address parsing, LAN
 * check, web sessions and login lockout, updater policy, button/LED logic. */
#include <time.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include "auth.h"
#include "catalog.h"
#include "cJSON.h"
#include "json_in.h"
#include "jw.h"
#include "netutil.h"
#include "plat.h"
#include "plat_host.h"
#include "rules.h"
#include "settings.h"
#include "test.h"
#include "ui_logic.h"
#include "upd_policy.h"

/* ---- JSON writer into a buffer ------------------------------------------ */

typedef struct {
    char *buf;
    size_t len, cap;
    int calls;
    int fail_after; /* sink fails from this call on (0 = never) */
} sbuf_t;

static int sb_sink(void *ctx, const char *d, size_t n)
{
    sbuf_t *b = ctx;
    b->calls++;
    if (b->fail_after && b->calls >= b->fail_after) {
        return -1;
    }
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->buf = realloc(b->buf, b->cap);
    }
    memcpy(b->buf + b->len, d, n);
    b->len += n;
    b->buf[b->len] = 0;
    return 0;
}

static jw_t s_w;

static void wbegin(sbuf_t *b)
{
    memset(b, 0, sizeof(*b));
    jw_init(&s_w, sb_sink, b);
    jw_open(&s_w, NULL, '{');
}

static const char *wend(sbuf_t *b)
{
    jw_close(&s_w, '}');
    jw_flush(&s_w);
    return b->buf ? b->buf : "";
}

static void t_jw(void)
{
    sbuf_t b;
    wbegin(&b);
    jw_str(&s_w, "s", "a\"b\\c\n<script>\x01\x7f");
    jw_int(&s_w, "i", -42);
    jw_num(&s_w, "n", 2.5);
    jw_bool(&s_w, "t", true);
    jw_bool(&s_w, "f", false);
    jw_str(&s_w, "null", NULL);
    jw_ip(&s_w, "ip", inet_addr("192.168.1.2"));
    jw_ip(&s_w, "noip", 0);
    jw_open(&s_w, "arr", '[');
    jw_int(&s_w, NULL, 1);
    jw_open(&s_w, NULL, '{');
    jw_str(&s_w, "k", "v");
    jw_close(&s_w, '}');
    jw_open(&s_w, NULL, '[');
    jw_close(&s_w, ']');
    jw_close(&s_w, ']');
    const char *out = wend(&b);
    CHECK_EQ_STR(out, "{\"s\":\"a\\\"b\\\\c\\u000a\\u003cscript\\u003e\\u0001\\u007f\",\"i\":-42,\"n\":2.50,"
                      "\"t\":true,\"f\":false,\"null\":\"\",\"ip\":\"192.168.1.2\",\"noip\":\"\","
                      "\"arr\":[1,{\"k\":\"v\"},[]]}");
    cJSON *j = cJSON_Parse(out);
    CHECK(j != NULL);
    CHECK_EQ_STR(json_str(j, "s"), "a\"b\\c\n<script>\x01\x7f");
    cJSON_Delete(j);
    free(b.buf);

    /* large output is streamed in chunks and stays valid JSON */
    wbegin(&b);
    jw_open(&s_w, "list", '[');
    for (int i = 0; i < 500; i++) {
        jw_str(&s_w, NULL, "0123456789abcdef0123456789");
    }
    jw_close(&s_w, ']');
    out = wend(&b);
    CHECK(b.calls > 10);
    j = cJSON_Parse(out);
    CHECK(j != NULL);
    CHECK_EQ_INT(cJSON_GetArraySize(cJSON_GetObjectItem(j, "list")), 500);
    cJSON_Delete(j);
    free(b.buf);

    /* a failing sink stops output and reports the error */
    wbegin(&b);
    b.fail_after = 2;
    for (int i = 0; i < 300; i++) {
        jw_str(&s_w, "k", "0123456789012345678901234567890123456789");
    }
    wend(&b);
    CHECK(s_w.err != 0);
    CHECK_EQ_INT(b.calls, 2);
    free(b.buf);

    /* nesting deeper than the limit does not overflow */
    wbegin(&b);
    for (int i = 0; i < JW_MAX_DEPTH + 5; i++) {
        jw_open(&s_w, NULL, '[');
    }
    for (int i = 0; i < JW_MAX_DEPTH + 5; i++) {
        jw_close(&s_w, ']');
    }
    wend(&b);
    CHECK_EQ_INT(s_w.depth, 0);
    free(b.buf);
}

/* ---- settings ------------------------------------------------------------ */

static eh_settings_t S;

static bool valid(const char *expect_err_part)
{
    char err[200] = "";
    bool ok = settings_validate(&S, inet_addr("192.168.1.2"), inet_addr("192.168.1.1"), err, sizeof(err));
    if (expect_err_part) {
        if (ok || !strstr(err, expect_err_part)) {
            fprintf(stderr, "  expected error containing \"%s\", got \"%s\"\n", expect_err_part, ok ? "(ok)" : err);
            return false;
        }
        return true;
    }
    if (!ok) {
        fprintf(stderr, "  unexpected error: %s\n", err);
    }
    return ok;
}

#define BAD(stmt, part)                    \
    do {                                   \
        settings_defaults(&S, 34);         \
        stmt;                              \
        CHECK(valid(part));                \
    } while (0)

#define GOOD(stmt)                         \
    do {                                   \
        settings_defaults(&S, 34);         \
        stmt;                              \
        CHECK(valid(NULL));                \
    } while (0)

static void nest(char *buf, const char *open, int n)
{
    size_t ol = strlen(open);
    for (int i = 0; i < n; i++) {
        memcpy(buf + (size_t)i * ol, open, ol);
    }
    buf[(size_t)n * ol] = 0;
}

/* Nested JSON overflowed the httpd stack (reboot without a login). */
static void t_json_in(void)
{
    static char b[40000];
    const int D = JSON_MAX_DEPTH;
    nest(b, "[", D);
    CHECK(json_depth_ok(b, strlen(b), D));
    nest(b, "]", D); /* unbalanced ends do not underflow */
    strcat(b, "[");
    CHECK(json_depth_ok(b, strlen(b), 1));
    nest(b, "[", D + 1);
    CHECK(!json_depth_ok(b, strlen(b), D));
    CHECK(json_parse_body(b) == NULL);
    nest(b, "[", 200);
    CHECK(json_parse_body(b) == NULL);
    nest(b, "[", 32768);
    CHECK(json_parse_body(b) == NULL);
    nest(b, "{\"a\":", 60);
    CHECK(json_parse_body(b) == NULL);
    nest(b, "{\"a\":[", 30); /* mixed */
    CHECK(json_parse_body(b) == NULL);
    nest(b, " [\n", 60);
    CHECK(json_parse_body(b) == NULL);
    /* a string that ends with an escaped backslash does not hide brackets */
    strcpy(b, "[\"\\\\\",");
    nest(b + strlen(b), "[", 60);
    CHECK(json_parse_body(b) == NULL);
    /* deepest accepted document, balanced */
    nest(b, "[", D);
    nest(b + D, "]", D);
    cJSON *j = json_parse_body(b);
    CHECK(cJSON_IsArray(j));
    cJSON_Delete(j);
    /* siblings are not depth */
    strcpy(b, "[");
    nest(b + 1, "[],", 100);
    strcat(b, "{}]");
    j = json_parse_body(b);
    CHECK_EQ_INT(cJSON_GetArraySize(j), 101);
    cJSON_Delete(j);
    /* brackets and escaped quotes inside strings (a password) are data */
    j = json_parse_body("{\"password\":\"[[[[[[[[[[{{{{{{{{{{\\\"[[[[[[[[[[\"}");
    CHECK_EQ_STR(j ? json_str(j, "password") : "", "[[[[[[[[[[{{{{{{{{{{\"[[[[[[[[[[");
    cJSON_Delete(j);
    CHECK(json_parse_body("{\"a\":") == NULL);
    CHECK(json_parse_body("") == NULL);
    CHECK(json_parse_body(NULL) == NULL);
}

static void t_settings_validate(void)
{
    settings_defaults(&S, 34);
    CHECK(valid(NULL));
    CHECK_EQ_INT(S.version, EH_SETTINGS_VERSION);
    CHECK_EQ_INT(S.size, sizeof(S));
    CHECK_EQ_STR(S.hostname, "esphole");
    CHECK_EQ_INT(S.tx_power_qdbm, 34);
    CHECK_EQ_INT(S.update_interval_h, 24);
    CHECK_EQ_INT(settings_update_hour(&S), 3);
    CHECK(S.sources[0].enabled);
    CHECK(upd_url_ok(S.sources[0].url));
    CHECK(settings_validate(&S, 0, 0, NULL, 0));

    BAD(strcpy(S.hostname, ""), "hostname");
    BAD(strcpy(S.hostname, "Upper"), "hostname");
    BAD(strcpy(S.hostname, "-x"), "hostname");
    BAD(strcpy(S.hostname, "x-"), "hostname");
    BAD(strcpy(S.hostname, "a.b"), "hostname");
    BAD(memset(S.hostname, 'a', 32), "hostname");
    GOOD(strcpy(S.hostname, "dns-1"));
    BAD(S.tx_power_qdbm = 7, "tx power");
    BAD(S.tx_power_qdbm = 85, "tx power");
    GOOD(S.tx_power_qdbm = 8);
    GOOD(S.tx_power_qdbm = 84);
    BAD(S.update_interval_h = 0, "interval");
    BAD(S.update_interval_h = 169, "interval");
    BAD(S.update_hour_enc = 25, "update hour");
    BAD(S.tz[0] = 0, "time zone");
    BAD(strcpy(S.tz, "has space"), "time zone");
    BAD(memset(S.tz, 'A', sizeof(S.tz)), "time zone");
    BAD(strcpy(S.ntp[0], "bad\x01"), "NTP");
    BAD((S.ntp[0][0] = 0, S.ntp[1][0] = 0), "at least one NTP");
    GOOD(S.ntp[0][0] = 0);

    /* static IP */
#define STATIC(ip_, mask_, gw_) (S.static_ip = 1, S.ip = inet_addr(ip_), S.mask = inet_addr(mask_), S.gw = inet_addr(gw_))
    GOOD(STATIC("192.168.1.50", "255.255.255.0", "192.168.1.1"));
    GOOD(STATIC("10.0.5.5", "255.255.0.0", "10.0.0.1"));
    BAD(STATIC("192.168.1.50", "255.0.255.0", "192.168.1.1"), "netmask");
    BAD(STATIC("192.168.1.50", "0.0.0.0", "192.168.1.1"), "netmask");
    BAD(STATIC("0.0.0.0", "255.255.255.0", "192.168.1.1"), "invalid address");
    BAD(STATIC("192.168.1.50", "255.255.255.0", "0.0.0.0"), "invalid address");
    BAD(STATIC("192.168.1.0", "255.255.255.0", "192.168.1.1"), "network/broadcast");
    BAD(STATIC("192.168.1.255", "255.255.255.0", "192.168.1.1"), "network/broadcast");
    BAD(STATIC("192.168.1.50", "255.255.255.0", "192.168.2.1"), "gateway is not");
    BAD(STATIC("192.168.1.1", "255.255.255.0", "192.168.1.1"), "equals the gateway");
    GOOD((STATIC("192.168.1.50", "255.255.255.0", "192.168.1.1"), S.static_ip = 0, S.ip = 0)); /* ignored when off */

    /* upstreams */
    BAD(memset(S.dns.upstream, 0, sizeof(S.dns.upstream)), "at least one upstream");
    BAD(S.dns.upstream[0].ip = inet_addr("127.0.0.1"), "invalid address");
    BAD(S.dns.upstream[0].ip = inet_addr("224.0.0.1"), "invalid address");
    BAD(S.dns.upstream[0].ip = inet_addr("255.255.255.255"), "invalid address");
    BAD(S.dns.upstream[1].ip = inet_addr("0.1.2.3"), "upstream 2");
    BAD(S.dns.upstream[0].ip = inet_addr("192.168.1.2"), "DNS loop");
    BAD(S.dns.upstream[0].ip = inet_addr("192.168.1.1"), "router");
    BAD((STATIC("192.168.7.9", "255.255.255.0", "192.168.7.1"), S.dns.upstream[0].ip = inet_addr("192.168.7.9")),
        "DNS loop");
    BAD((STATIC("192.168.7.9", "255.255.255.0", "192.168.7.1"), S.dns.upstream[0].ip = inet_addr("192.168.7.1")),
        "router");
    BAD(S.dns.upstream[0].port = 0, "port 0");
    GOOD(S.dns.upstream[0].ip = inet_addr("192.168.1.53")); /* a LAN resolver is fine */
    /* the router check needs a known address: own_gw 0 = unknown */
    settings_defaults(&S, 34);
    S.dns.upstream[0].ip = inet_addr("192.168.1.1");
    CHECK(settings_validate(&S, 0, 0, NULL, 0));

    /* DNS ranges */
    BAD(S.dns.block_mode = 4, "DNS option");
    BAD(S.dns.block_ttl = 86401, "DNS option");
    BAD(S.dns.cache_max_ttl = 604801, "DNS option");
    BAD(S.dns.cache_neg_ttl = 86401, "DNS option");
    BAD(S.dns.upstream_timeout_ms = 199, "DNS option");
    BAD(S.dns.upstream_timeout_ms = 4001, "DNS option");
    BAD(S.dns.rl_window_s = 3601, "DNS option");
    BAD((S.dns.rl_queries = 10, S.dns.rl_window_s = 0), "DNS option");
    GOOD((S.dns.rl_queries = 0, S.dns.rl_window_s = 0));
    BAD(strcpy(S.dns.local_domain, "a b"), "local domain");
    GOOD(S.dns.local_domain[0] = 0);

    /* sources */
    BAD(strcpy(S.sources[1].url, "http://insecure.example/list"), "https");
    BAD(strcpy(S.sources[1].url, "https://"), "https");
    BAD(S.sources[EH_MAX_SOURCES - 1].enabled = 1, "URL is empty");
    BAD(S.sources[0].format = 4, "format");
    BAD(strcpy(S.sources[0].name, "tab\there"), "invalid characters");
    BAD(strcpy(S.sources[0].url, "https://x.example/a b"), "invalid characters");
    GOOD(strcpy(S.sources[0].name, "with space"));
    GOOD(S.sources[0].enabled = 0);
    char err[8];
    settings_defaults(&S, 34);
    S.hostname[0] = 0;
    CHECK(!settings_validate(&S, 0, 0, err, sizeof(err))); /* short error buffer */
    CHECK_EQ_INT(strlen(err), 7);

    /* source signature */
    settings_defaults(&S, 34);
    uint32_t sig = settings_sources_sig(&S);
    S.hostname[0] = 'x';
    CHECK_EQ_INT(settings_sources_sig(&S), sig);
    S.sources[0].wildcard = 1;
    CHECK(settings_sources_sig(&S) != sig);

    CHECK_EQ_STR(settings_block_mode_name(BLOCK_MODE_IP), "ip");
    CHECK_EQ_STR(settings_format_name(LIST_FMT_ADBLOCK), "adblock");
}

static char *settings_to_json(const eh_settings_t *s, bool sources, const cfg_srcmeta_t *meta)
{
    sbuf_t b;
    wbegin(&b);
    settings_write_json(&s_w, s);
    if (sources) {
        settings_write_sources(&s_w, s, meta);
    }
    wend(&b);
    return b.buf;
}

static bool from_json(const char *txt, eh_settings_t *s, char *err, size_t errlen)
{
    cJSON *j = cJSON_Parse(txt);
    if (!j) {
        snprintf(err, errlen, "parse error");
        return false;
    }
    bool ok = settings_from_json(j, s, err, errlen);
    cJSON_Delete(j);
    return ok;
}

static bool json_err(const char *txt, const char *part)
{
    eh_settings_t s;
    char err[200] = "";
    settings_defaults(&s, 34);
    bool ok = from_json(txt, &s, err, sizeof(err));
    if (ok || !strstr(err, part)) {
        fprintf(stderr, "  %s: expected error \"%s\", got \"%s\"\n", txt, part, ok ? "(ok)" : err);
        return false;
    }
    return true;
}

static void t_settings_json(void)
{
    /* round trip: every field written is read back identically */
    eh_settings_t a, b;
    settings_defaults(&a, 34);
    strcpy(a.hostname, "dns1");
    strcpy(a.dns.local_domain, "home.arpa");
    a.static_ip = 1;
    a.ip = inet_addr("192.168.1.50");
    a.mask = inet_addr("255.255.255.0");
    a.gw = inet_addr("192.168.1.1");
    a.tx_power_qdbm = 60;
    a.dns.upstream[0].ip = inet_addr("1.0.0.1");
    a.dns.upstream[0].port = 5353;
    a.dns.upstream[1].ip = inet_addr("8.8.8.8");
    a.dns.upstream[1].port = 53;
    a.dns.upstream[2].ip = inet_addr("9.9.9.10");
    a.dns.upstream[2].port = 53;
    a.dns.block_mode = BLOCK_MODE_IP;
    a.dns.block_ip4 = inet_addr("192.168.1.99");
    net_parse_ip6("fd00::99", a.dns.block_ip6);
    a.dns.block_ttl = 30;
    a.dns.cache_enabled = false;
    a.dns.cache_max_ttl = 3600;
    a.dns.cache_neg_ttl = 60;
    a.dns.serve_stale = false;
    a.dns.block_canary = false;
    a.dns.bogus_priv = false;
    a.dns.local_only = false;
    a.dns.cname_inspect = false;
    a.dns.tcp_enabled = false;
    a.dns.rl_queries = 77;
    a.dns.rl_window_s = 30;
    a.dns.upstream_timeout_ms = 900;
    a.qlog_enabled = 0;
    a.update_enabled = 0;
    a.update_interval_h = 6;
    settings_set_update_hour(&a, 0);
    strcpy(a.ntp[0], "ntp.example");
    strcpy(a.ntp[1], "");
    strcpy(a.tz, "UTC0");
    memset(&a.sources[1], 0, 2 * sizeof(a.sources[1])); /* default lists: no leftovers for memcmp */
    strcpy(a.sources[1].name, "Second <list>");
    strcpy(a.sources[1].url, "https://lists.example/ads.txt");
    a.sources[1].enabled = 1;
    a.sources[1].format = LIST_FMT_ADBLOCK;
    a.sources[1].wildcard = 1;
    char *txt = settings_to_json(&a, true, NULL);
    CHECK(strstr(txt, "\"upstreams\":[\"1.0.0.1:5353\",\"8.8.8.8\",\"9.9.9.10\"]") != NULL);
    CHECK(strstr(txt, "\"block_mode\":\"ip\"") != NULL);
    CHECK(strstr(txt, "\"tx_power\":15.00") != NULL);
    CHECK(strstr(txt, "\\u003clist\\u003e") != NULL);
    CHECK(strstr(txt, "\"meta\"") == NULL);
    settings_defaults(&b, 34);
    char err[200] = "";
    CHECK(from_json(txt, &b, err, sizeof(err)));
    b.blocking_enabled = a.blocking_enabled; /* not part of the settings form */
    CHECK(memcmp(&a, &b, sizeof(a)) == 0);
    if (memcmp(&a, &b, sizeof(a)) != 0) {
        const uint8_t *pa = (const uint8_t *)&a, *pb = (const uint8_t *)&b;
        for (size_t i = 0; i < sizeof(a); i++) {
            if (pa[i] != pb[i]) {
                fprintf(stderr, "  first difference at byte %zu\n", i);
                break;
            }
        }
    }
    CHECK(settings_validate(&b, 0, 0, err, sizeof(err)));
    free(txt);

    /* sources with metadata */
    cfg_srcmeta_t meta[EH_MAX_SOURCES];
    memset(meta, 0, sizeof(meta));
    meta[0].valid = 1234;
    strcpy(meta[0].error, "HTTP 404");
    txt = settings_to_json(&a, true, meta);
    cJSON *j = cJSON_Parse(txt);
    CHECK(j != NULL);
    const cJSON *srcs = cJSON_GetObjectItem(j, "sources");
    CHECK_EQ_INT(cJSON_GetArraySize(srcs), 2);
    const cJSON *m0 = cJSON_GetObjectItem(cJSON_GetArrayItem(srcs, 0), "meta");
    double d = 0;
    CHECK(json_num(m0, "valid", &d) && d == 1234);
    CHECK_EQ_STR(json_str(m0, "error"), "HTTP 404");
    cJSON_Delete(j);
    free(txt);

    /* partial update: absent members keep their values */
    settings_defaults(&b, 34);
    CHECK(from_json("{\"hostname\":\"x1\",\"cache_enabled\":false}", &b, err, sizeof(err)));
    CHECK_EQ_STR(b.hostname, "x1");
    CHECK(!b.dns.cache_enabled);
    CHECK(b.dns.upstream[0].ip != 0);
    CHECK(b.sources[0].enabled);
    /* empty strings clear addresses, empty upstream entries are skipped */
    CHECK(from_json("{\"upstreams\":[\"\",\"9.9.9.9\"],\"block_ip4\":\"\",\"block_ip6\":\"\"}", &b, err, sizeof(err)));
    CHECK_EQ_INT(b.dns.upstream[0].ip, inet_addr("9.9.9.9"));
    CHECK_EQ_INT(b.dns.upstream[1].ip, 0);
    CHECK_EQ_INT(b.dns.block_ip4, 0);
    /* source defaults: missing name gets "list N", format auto */
    CHECK(from_json("{\"sources\":[{\"url\":\"https://a.example/x\",\"enabled\":true}]}", &b, err, sizeof(err)));
    CHECK_EQ_STR(b.sources[0].name, "list 1");
    CHECK_EQ_INT(b.sources[0].format, LIST_FMT_AUTO);
    CHECK(b.sources[0].enabled);
    CHECK(!b.sources[1].url[0]);
    CHECK(from_json("{\"sources\":[]}", &b, err, sizeof(err)));
    CHECK(!b.sources[0].url[0]);

    /* errors */
    CHECK(json_err("[]", "object expected"));
    CHECK(json_err("{\"hostname\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", "hostname is too long"));
    CHECK(json_err("{\"ip\":\"1.2.3\"}", "invalid IP"));
    CHECK(json_err("{\"mask\":\"x\"}", "netmask"));
    CHECK(json_err("{\"gw\":\"300.1.1.1\"}", "gateway"));
    CHECK(json_err("{\"tx_power\":66}", "tx power"));
    CHECK(json_err("{\"tx_power\":1}", "tx power"));
    CHECK(json_err("{\"upstreams\":\"1.1.1.1\"}", "must be an array"));
    CHECK(json_err("{\"upstreams\":[\"1.1.1.1\",\"1.0.0.1\",\"8.8.8.8\",\"8.8.4.4\"]}", "at most"));
    CHECK(json_err("{\"upstreams\":[\"1.1.1.1:0\"]}", "invalid upstream"));
    CHECK(json_err("{\"upstreams\":[\"1.1.1.1:99999\"]}", "invalid upstream"));
    CHECK(json_err("{\"upstreams\":[\"1.1.1.1:53x\"]}", "invalid upstream"));
    CHECK(json_err("{\"upstreams\":[\"dns.google\"]}", "invalid upstream"));
    CHECK(json_err("{\"block_mode\":\"refuse\"}", "block_mode"));
    CHECK(json_err("{\"block_ip4\":\"::1\"}", "block_ip4"));
    CHECK(json_err("{\"block_ip6\":\"1.2.3.4\"}", "block_ip6"));
    CHECK(json_err("{\"block_ttl\":-1}", "block_ttl out of range"));
    CHECK(json_err("{\"cache_max_ttl\":1e12}", "cache_max_ttl out of range"));
    CHECK(json_err("{\"update_interval_h\":0}", "interval"));
    CHECK(json_err("{\"update_interval_h\":200}", "interval"));
    CHECK(json_err("{\"update_hour\":24}", "update hour"));
    CHECK(json_err("{\"update_hour\":-2}", "update hour"));
    CHECK(json_err("{\"update_hour\":3.5}", "update hour"));
    CHECK(json_err("{\"sources\":{}}", "array"));
    CHECK(json_err("{\"sources\":[1]}", "object expected"));
    CHECK(json_err("{\"sources\":[{},{},{},{},{}]}", "at most"));
    CHECK(json_err("{\"sources\":[{\"format\":\"csv\"}]}", "unknown format"));
    CHECK(json_err("{\"sources\":[{\"url\":\"https://x/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}",
                   "url is too long"));
    /* wrong JSON types are ignored (left unchanged) */
    settings_defaults(&b, 34);
    CHECK(from_json("{\"hostname\":5,\"cache_enabled\":\"no\",\"block_ttl\":\"9\"}", &b, err, sizeof(err)));
    CHECK_EQ_STR(b.hostname, "esphole");
    CHECK(b.dns.cache_enabled);
    CHECK_EQ_INT(b.dns.block_ttl, 2);
}

/* ---- netutil -------------------------------------------------------------- */

static void t_net(void)
{
    uint32_t ip;
    dns_upstream_t u;
    char b[32];
    CHECK(net_parse_ip4("10.1.2.3", &ip) && ip == inet_addr("10.1.2.3"));
    CHECK(!net_parse_ip4("10.1.2", &ip));
    CHECK(!net_parse_ip4("10.1.2.3 ", &ip));
    CHECK(!net_parse_ip4(NULL, &ip));
    uint8_t a6[16];
    CHECK(net_parse_ip6("::1", a6) && a6[15] == 1);
    CHECK(!net_parse_ip6("1.2.3.4", a6));
    CHECK(!net_parse_ip6(NULL, a6));

    CHECK(net_parse_upstream("1.1.1.1", &u) && u.ip == inet_addr("1.1.1.1") && u.port == 53);
    CHECK(net_parse_upstream("1.1.1.1:5353", &u) && u.port == 5353);
    CHECK(net_parse_upstream("1.1.1.1:65535", &u) && u.port == 65535);
    CHECK(!net_parse_upstream("1.1.1.1:", &u));
    CHECK(!net_parse_upstream("1.1.1.1:0", &u));
    CHECK(!net_parse_upstream("1.1.1.1:65536", &u));
    CHECK(!net_parse_upstream("1.1.1.1:123456", &u));
    CHECK(!net_parse_upstream("1.1.1.1:5x", &u));
    CHECK(!net_parse_upstream("1.1.1.1:-1", &u));
    CHECK(!net_parse_upstream("one.one.one.one", &u));
    CHECK(!net_parse_upstream("", &u));
    CHECK(!net_parse_upstream(NULL, &u));
    CHECK(!net_parse_upstream("111.111.111.111:53535353", &u));
    u.ip = inet_addr("9.9.9.9");
    u.port = 53;
    CHECK_EQ_INT(net_format_upstream(&u, b, sizeof(b)), 7);
    CHECK_EQ_STR(b, "9.9.9.9");
    u.port = 0;
    net_format_upstream(&u, b, sizeof(b));
    CHECK_EQ_STR(b, "9.9.9.9");
    u.port = 853;
    net_format_upstream(&u, b, sizeof(b));
    CHECK_EQ_STR(b, "9.9.9.9:853");
    CHECK_EQ_STR(net_ip4_str(inet_addr("1.2.3.4"), b), "1.2.3.4");

    uint32_t ap = inet_addr("192.168.4.1");
    dns_engine_set_netinfo(inet_addr("203.0.113.10"), inet_addr("255.255.255.0"), inet_addr("203.0.113.1"));
    CHECK(net_client_is_lan4(inet_addr("192.168.0.20"), ap));
    CHECK(net_client_is_lan4(inet_addr("10.0.0.5"), 0));
    CHECK(net_client_is_lan4(inet_addr("203.0.113.99"), ap)); /* own (public) subnet */
    CHECK(!net_client_is_lan4(inet_addr("8.8.8.8"), ap));
    CHECK(!net_client_is_lan4(inet_addr("8.8.8.8"), 0));
    CHECK(net_client_is_lan4(inet_addr("192.168.4.77"), ap));
    CHECK(net_client_is_lan4(inet_addr("44.1.1.7"), inet_addr("44.1.1.1"))); /* odd AP subnet */
    uint8_t v6[16];
    net_parse_ip6("fe80::1234", v6);
    CHECK(net_client_is_lan6(v6, ap));
    net_parse_ip6("fd12:3456::1", v6);
    CHECK(net_client_is_lan6(v6, ap));
    net_parse_ip6("fc00::1", v6);
    CHECK(net_client_is_lan6(v6, ap));
    net_parse_ip6("2001:db8::1", v6);
    CHECK(!net_client_is_lan6(v6, ap));
    net_parse_ip6("fec0::1", v6); /* deprecated site-local: not accepted */
    CHECK(!net_client_is_lan6(v6, ap));
    net_parse_ip6("::ffff:192.168.1.9", v6);
    CHECK(net_client_is_lan6(v6, ap));
    net_parse_ip6("::ffff:8.8.8.8", v6);
    CHECK(!net_client_is_lan6(v6, ap));
    dns_engine_set_netinfo(inet_addr("192.168.1.2"), inet_addr("255.255.255.0"), inet_addr("192.168.1.1"));
}

/* ---- sessions and login lockout ------------------------------------------- */

static void *trickle(void *arg)
{
    int fd = *(int *)arg;
    for (int i = 0; i < 30 && send(fd, "x", 1, 0) == 1; i++) {
        usleep(50 * 1000);
    }
    return NULL;
}

/* A silent or trickling web client must not hold the server for long. */
static void t_net_recv(void)
{
    int sv[2];
    char b[16];
    net_rx_budget_t bu;
    CHECK_EQ_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    net_rx_budget_init(&bu, 300);
    /* data that is already there costs nothing */
    send(sv[1], "hello", 5, 0);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, 2, 0, &bu, 300), 2);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), 3);
    CHECK_EQ_INT(bu.left_ms, 300);
    /* silence: given up once the budget is used, then at once */
    int64_t t0 = plat_ms();
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), NET_RECV_TIMEOUT);
    int64_t dt = plat_ms() - t0;
    CHECK(dt >= 290 && dt < 1000);
    t0 = plat_ms();
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), NET_RECV_TIMEOUT);
    CHECK(plat_ms() - t0 < 150);
    /* data is still accepted without waiting */
    send(sv[1], "x", 1, 0);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), 1);
    /* idle time refills it: a tenth, never above the maximum */
    plat_host_advance_ms(1000);
    send(sv[1], "x", 1, 0);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), 1);
    CHECK(bu.left_ms >= 100 && bu.left_ms < 200);
    plat_host_advance_ms(3600 * 1000);
    send(sv[1], "x", 1, 0);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), 1);
    CHECK_EQ_INT(bu.left_ms, 300);
    /* one byte every 50 ms for 1.5 s: the waits add up */
    pthread_t th;
    pthread_create(&th, NULL, trickle, &sv[1]);
    t0 = plat_ms();
    int n, got = 0;
    while ((n = net_recv_budget(sv[0], b, 1, 0, &bu, 300)) > 0) {
        got++;
    }
    CHECK_EQ_INT(n, NET_RECV_TIMEOUT);
    CHECK(got >= 1 && got < 25);
    CHECK(plat_ms() - t0 < 1200);
    pthread_join(th, NULL);
    /* closed by the peer, bad descriptor */
    close(sv[1]);
    while ((n = net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300)) > 0) {
    }
    CHECK_EQ_INT(n, 0);
    close(sv[0]);
    CHECK_EQ_INT(net_recv_budget(sv[0], b, sizeof(b), 0, &bu, 300), NET_RECV_ERR);
}

static void t_auth(void)
{
    auth_init();
    char t1[AUTH_TOKEN_LEN + 1], t2[AUTH_TOKEN_LEN + 1], hdr[64];
    uint32_t now = 1000;
    CHECK(!auth_session_check("", now, false));
    CHECK(!auth_session_check(NULL, now, false));
    auth_session_new(t1, now);
    CHECK_EQ_INT(strlen(t1), AUTH_TOKEN_LEN);
    for (int i = 0; i < AUTH_TOKEN_LEN; i++) {
        CHECK((t1[i] >= '0' && t1[i] <= '9') || (t1[i] >= 'a' && t1[i] <= 'f'));
    }
    auth_session_new(t2, now);
    CHECK(strcmp(t1, t2) != 0);
    snprintf(hdr, sizeof(hdr), "Bearer %s", t1);
    CHECK(auth_session_check(hdr, now, false));
    CHECK(auth_session_check(t1, now, false));
    char wrong[AUTH_TOKEN_LEN + 1];
    strcpy(wrong, t1);
    wrong[0] = wrong[0] == 'a' ? 'b' : 'a';
    CHECK(!auth_session_check(wrong, now, false));
    char prefix[16];
    memcpy(prefix, t1, 15);
    prefix[15] = 0;
    CHECK(!auth_session_check(prefix, now, false)); /* no prefix matches */
    CHECK(!auth_session_check("Bearer ", now, false));

    /* idle timeout; touching extends it */
    CHECK(auth_session_check(t1, now + AUTH_IDLE_S - 1, true));
    CHECK(auth_session_check(t1, now + 2 * AUTH_IDLE_S - 2, false));
    CHECK(!auth_session_check(t1, now + 2 * AUTH_IDLE_S, false));
    CHECK(!auth_session_check(t2, now + AUTH_IDLE_S, false));

    /* logout */
    auth_init();
    auth_session_new(t1, now);
    auth_session_new(t2, now);
    snprintf(hdr, sizeof(hdr), "Bearer %s", t1);
    auth_session_end(hdr);
    auth_session_end("");
    auth_session_end(NULL);
    CHECK(!auth_session_check(t1, now, false));
    CHECK(auth_session_check(t2, now, false));
    auth_session_drop_all();
    CHECK(!auth_session_check(t2, now, false));

    /* a 5th login replaces the least recently used session */
    char tk[AUTH_MAX_SESSIONS + 1][AUTH_TOKEN_LEN + 1];
    for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
        auth_session_new(tk[i], now + (uint32_t)i);
    }
    auth_session_check(tk[0], now + 10, true); /* 0 used recently, 1 is the oldest */
    auth_session_new(tk[AUTH_MAX_SESSIONS], now + 11);
    CHECK(auth_session_check(tk[0], now + 12, false));
    CHECK(!auth_session_check(tk[1], now + 12, false));
    CHECK(auth_session_check(tk[2], now + 12, false));
    CHECK(auth_session_check(tk[AUTH_MAX_SESSIONS], now + 12, false));
    /* expired slots are reused first */
    auth_session_new(t1, now + 12 + AUTH_IDLE_S);
    CHECK(auth_session_check(t1, now + 12 + AUTH_IDLE_S, false));

    /* 7 days at most, however busy */
    auth_init();
    auth_session_new(t1, now);
    for (uint32_t t = 0; t < AUTH_MAX_S; t += AUTH_IDLE_S / 2) {
        CHECK(auth_session_check(t1, now + t, true));
    }
    CHECK(!auth_session_check(t1, now + AUTH_MAX_S, true));

    /* lockout: 4 free failures, then 30 s doubling up to 900 s */
    auth_init();
    now = 5000;
    for (int i = 0; i < AUTH_FREE_FAILS - 1; i++) {
        auth_login_result(7, false, now);
        CHECK_EQ_INT(auth_login_wait(7, now), 0);
    }
    auth_login_result(7, false, now);
    CHECK_EQ_INT(auth_login_failures(7), 5);
    CHECK_EQ_INT(auth_login_wait(7, now), 30);
    CHECK_EQ_INT(auth_login_wait(7, now + 10), 20);
    CHECK_EQ_INT(auth_login_wait(7, now + 30), 0);
    auth_login_result(7, false, now + 30);
    CHECK_EQ_INT(auth_login_wait(7, now + 30), 60);
    static const uint32_t expect[] = {120, 240, 480, 900, 900, 900};
    for (int i = 0; i < 6; i++) {
        auth_login_result(7, false, now);
        CHECK_EQ_INT(auth_login_wait(7, now), expect[i]);
    }
    auth_login_result(7, true, now);
    CHECK_EQ_INT(auth_login_wait(7, now), 0);
    CHECK_EQ_INT(auth_login_failures(7), 0);
    /* uptime wrap does not lock forever */
    auth_init();
    for (int i = 0; i < AUTH_FREE_FAILS; i++) {
        auth_login_result(7, false, 0xFFFFFFF0u);
    }
    CHECK_EQ_INT(auth_login_wait(7, 0xFFFFFFF0u), 30);
    CHECK_EQ_INT(auth_login_wait(7, 0x0000000Eu), 0);
}

/* The lockout is per client. */
static void t_auth_clients(void)
{
    auth_init();
    uint32_t now = 5000;
    for (int i = 0; i < AUTH_FREE_FAILS; i++) {
        auth_login_result(1, false, now);
    }
    CHECK_EQ_INT(auth_login_wait(1, now), 30);
    CHECK_EQ_INT(auth_login_wait(2, now), 0); /* the admin still gets in */
    auth_login_result(2, true, now);
    CHECK_EQ_INT(auth_login_wait(1, now), 30); /* which does not free the attacker */
    CHECK_EQ_INT(auth_login_failures(1), 5);
    CHECK_EQ_INT(auth_login_failures(2), 0);

    /* forgotten after a day */
    CHECK_EQ_INT(auth_login_wait(1, now + AUTH_FORGET_S), 0);
    auth_login_result(1, false, now + AUTH_FORGET_S);
    CHECK_EQ_INT(auth_login_failures(1), 1);

    /* an attacker with many addresses does not get free attempts for ever */
    auth_init();
    int tries = 0;
    for (uint32_t c = 100; c < 400; c++) {
        if (auth_login_wait(c, now) == 0) {
            auth_login_result(c, false, now);
            tries++;
        }
    }
    CHECK(tries >= AUTH_LOGIN_CLIENTS);
    CHECK(tries <= AUTH_LOGIN_CLIENTS * AUTH_FREE_FAILS);
    uint32_t w = auth_login_wait(9999, now);
    CHECK(w > 0 && w <= AUTH_LOCK_BASE_S);
    CHECK_EQ_INT(auth_login_wait(9999, now + w), 0);
    auth_login_reset();
    CHECK_EQ_INT(auth_login_wait(9999, now), 0);

    /* who has logged in before is not affected by all of that */
    auth_login_result(50, true, now);
    for (uint32_t c = 100; c < 400; c++) {
        if (auth_login_wait(c, now) == 0) {
            auth_login_result(c, false, now);
        }
    }
    CHECK(auth_login_wait(9999, now) > 0);
    CHECK_EQ_INT(auth_login_wait(50, now), 0);
    for (int i = 1; i <= AUTH_FREE_FAILS; i++) { /* but is counted like everybody */
        CHECK_EQ_INT(auth_login_wait(50, now), 0);
        auth_login_result(50, false, now);
        CHECK_EQ_INT(auth_login_failures(50), i);
    }
    CHECK_EQ_INT(auth_login_wait(50, now), 30);
    /* and other addresses do not wipe that */
    for (uint32_t c = 1000; c < 1100; c++) {
        auth_login_result(c, false, now + 20);
    }
    CHECK_EQ_INT(auth_login_failures(50), AUTH_FREE_FAILS);
    CHECK_EQ_INT(auth_login_wait(50, now + 20), 10);
    auth_login_result(50, false, now + 30);
    CHECK_EQ_INT(auth_login_wait(50, now + 30), 60);
    CHECK_EQ_INT(auth_login_wait(50, now + 30 + AUTH_FORGET_S), 0);
    /* the last few are remembered */
    auth_login_reset();
    for (uint32_t c = 1; c <= AUTH_KNOWN_CLIENTS + 1; c++) {
        auth_login_result(c, true, now);
        auth_login_result(c, true, now);
    }
    for (uint32_t c = 100; c < 400; c++) {
        if (auth_login_wait(c, now) == 0) {
            auth_login_result(c, false, now);
        }
    }
    CHECK(auth_login_wait(1, now) > 0);
    for (uint32_t c = 2; c <= AUTH_KNOWN_CLIENTS + 1; c++) {
        CHECK_EQ_INT(auth_login_wait(c, now), 0);
    }
    auth_init();

    /* number of an IPv6 client: its /64, or the IPv4 address in it */
    uint8_t a[16], b[16];
    CHECK(net_parse_ip6("fe80::1", a) && net_parse_ip6("fe80::1234:5", b));
    CHECK_EQ_INT(net_client_key6(a), net_client_key6(b));
    CHECK(net_parse_ip6("fd00:0:0:1::1", b));
    CHECK(net_client_key6(a) != net_client_key6(b));
    uint32_t ip = 0;
    CHECK(net_parse_ip6("::ffff:192.168.1.5", a) && net_parse_ip4("192.168.1.5", &ip));
    CHECK_EQ_INT(net_client_key6(a), ip);
}

/* ---- updater policy -------------------------------------------------------- */

/* epoch of a local wall clock time */
static int64_t lt(int y, int mo, int d, int h, int mi)
{
    struct tm tm = {.tm_year = y - 1900, .tm_mon = mo - 1, .tm_mday = d, .tm_hour = h, .tm_min = mi, .tm_isdst = -1};
    return (int64_t)mktime(&tm);
}

static void test_update_hour(void)
{
    char *old = getenv("TZ") ? strdup(getenv("TZ")) : NULL;
    setenv("TZ", "EET-2EEST,M3.5.0/3,M10.5.0/4", 1);
    tzset();
#define DUE(last, iv, now) upd_next_due(true, last, iv, 3, 0, now)
    CHECK_EQ_INT(upd_next_hour(lt(2026, 12, 18, 23, 50), 3), lt(2026, 12, 19, 3, 0));
    CHECK_EQ_INT(upd_next_hour(lt(2026, 12, 19, 3, 0), 3), lt(2026, 12, 19, 3, 0));
    CHECK_EQ_INT(upd_next_hour(lt(2026, 12, 31, 12, 0), 0), lt(2027, 1, 1, 0, 0)); /* month/year wrap */
    /* updated by hand at any time of day: next run is the coming night */
    CHECK_EQ_INT(DUE(lt(2026, 12, 18, 23, 24), 24, lt(2026, 12, 18, 23, 50)), lt(2026, 12, 19, 3, 0));
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 14, 0), 24, lt(2026, 12, 19, 14, 5)), lt(2026, 12, 20, 3, 0));
    /* last night's run finished after 03:00: today again, not tomorrow */
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 3, 2), 24, lt(2026, 12, 19, 12, 0)), lt(2026, 12, 20, 3, 0));
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 3, 2), 24, lt(2026, 12, 20, 3, 1)), lt(2026, 12, 20, 3, 0)); /* due now */
    /* just updated: no second run in the same night */
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 3, 1), 24, lt(2026, 12, 19, 3, 2)), lt(2026, 12, 20, 3, 0));
    /* every two days / week */
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 3, 2), 48, lt(2026, 12, 19, 12, 0)), lt(2026, 12, 21, 3, 0));
    CHECK_EQ_INT(DUE(lt(2026, 12, 19, 3, 2), 168, lt(2026, 12, 19, 12, 0)), lt(2026, 12, 26, 3, 0));
    /* night missed (power off): not at 10 in the morning but the next night */
    CHECK_EQ_INT(DUE(lt(2026, 12, 18, 3, 2), 24, lt(2026, 12, 19, 10, 0)), lt(2026, 12, 20, 3, 0));
    CHECK_EQ_INT(DUE(lt(2026, 12, 18, 3, 2), 24, lt(2026, 12, 19, 5, 30)), lt(2026, 12, 19, 3, 0)); /* still night */
    /* never on at night: three days old lists are updated right away */
    CHECK(DUE(lt(2026, 12, 16, 10, 0), 24, lt(2026, 12, 19, 11, 0)) <= lt(2026, 12, 19, 11, 0));
    /* failed at 03:00: retried the same night, afterwards the next night */
    int64_t n = lt(2026, 12, 19, 3, 1);
    CHECK_EQ_INT(upd_next_due(true, lt(2026, 12, 18, 3, 2), 24, 3, n + 900, n), n + 900);
    n = lt(2026, 12, 19, 6, 30);
    CHECK_EQ_INT(upd_next_due(true, lt(2026, 12, 18, 3, 2), 24, 3, n - 60, n), lt(2026, 12, 20, 3, 0));
    /* no database or other sources: do not wait for the night */
    n = lt(2026, 12, 19, 12, 0);
    CHECK_EQ_INT(upd_next_due(false, 0, 24, 3, 0, n), n);
    /* shorter intervals and "any time" ignore the hour */
    CHECK_EQ_INT(DUE(n - 3600, 6, n), n + 5 * 3600);
    CHECK_EQ_INT(upd_next_due(true, n - 3600, 24, -1, 0, n), n + 23 * 3600);
    /* DST: simulate a year of nightly runs; exactly one per day, 02:00-04:59 */
    int64_t last = lt(2026, 12, 19, 3, 1);
    for (int i = 0; i < 366; i++) {
        int64_t due = DUE(last, 24, last + 60);
        time_t tt = (time_t)due;
        struct tm tm;
        localtime_r(&tt, &tm);
        CHECK(tm.tm_hour >= 2 && tm.tm_hour <= 4 && tm.tm_min == 0);
        CHECK(due - last > 22 * 3600 && due - last < 26 * 3600);
        last = due + 80;
    }
#undef DUE
    if (old) {
        setenv("TZ", old, 1);
        free(old);
    } else {
        unsetenv("TZ");
    }
    tzset();

    /* records written before the field existed hold 0 there: default hour */
    eh_settings_t s;
    settings_defaults(&s, 34);
    s.update_hour_enc = 0;
    char err[96];
    CHECK(settings_validate(&s, 0, 0, err, sizeof(err)));
    CHECK_EQ_INT(settings_update_hour(&s), SETTINGS_UPDATE_HOUR_DEFAULT);
    for (int h = -1; h < 24; h++) {
        settings_set_update_hour(&s, h);
        CHECK_EQ_INT(settings_update_hour(&s), h);
        CHECK(settings_validate(&s, 0, 0, err, sizeof(err)));
    }
}

static void t_upd(void)
{
    char err[160];
    list_stats_t ls = {.lines = 100, .valid = 90, .invalid = 2};
    CHECK(upd_check_list(&ls, 5000, 0, false, err, sizeof(err)));
    CHECK(!upd_check_list(&ls, 0, 0, false, err, sizeof(err)));
    CHECK(strstr(err, "no valid domains") != NULL);
    CHECK(!upd_check_list(&ls, UPD_MAX_LIST_BYTES + 1, 0, false, err, sizeof(err)));
    CHECK(strstr(err, "too large") != NULL);
    list_stats_t html = {.lines = 300, .valid = 0, .invalid = 50};
    CHECK(!upd_check_list(&html, 9000, 0, false, err, sizeof(err)));
    list_stats_t junk = {.lines = 300, .valid = 10, .invalid = 11};
    CHECK(!upd_check_list(&junk, 9000, 0, false, err, sizeof(err)));
    CHECK(strstr(err, "too many invalid") != NULL);
    list_stats_t eq = {.lines = 300, .valid = 10, .invalid = 10};
    CHECK(upd_check_list(&eq, 9000, 0, false, err, sizeof(err)));
    /* shrink protection: only for the same URL and a real previous list */
    list_stats_t small = {.lines = 300, .valid = 249, .invalid = 0};
    CHECK(!upd_check_list(&small, 9000, 1000 * 4 + 4, true, err, sizeof(err)));
    CHECK(strstr(err, "shrank") != NULL);
    CHECK(upd_check_list(&small, 9000, 996, true, err, sizeof(err)));
    CHECK(upd_check_list(&small, 9000, 100000, false, err, sizeof(err)));
    list_stats_t quarter = {.lines = 300, .valid = 2500, .invalid = 0};
    CHECK(upd_check_list(&quarter, 9000, 10000, true, err, sizeof(err)));
    quarter.valid = 2499;
    CHECK(!upd_check_list(&quarter, 9000, 10000, true, err, sizeof(err)));

    CHECK(upd_url_ok("https://a.example/x"));
    CHECK(!upd_url_ok("http://a.example/x"));
    CHECK(!upd_url_ok("HTTPS://a.example/x"));
    CHECK(!upd_url_ok("https://"));
    CHECK(!upd_url_ok("ftp://x"));
    CHECK(!upd_url_ok(NULL));
    CHECK(upd_is_redirect(301) && upd_is_redirect(302) && upd_is_redirect(303) && upd_is_redirect(307) &&
          upd_is_redirect(308));
    CHECK(!upd_is_redirect(200) && !upd_is_redirect(304) && !upd_is_redirect(300));
    CHECK(upd_url_hash("https://a") != 0);
    CHECK(upd_url_hash("https://a") != upd_url_hash("https://b"));
    CHECK(upd_url_hash("") & 1);

    cfg_srcmeta_t m = {0};
    strcpy(m.etag, "\"abc\"");
    strcpy(m.last_modified, "Mon, 01 Jan 2024 00:00:00 GMT");
    CHECK_EQ_INT(upd_changed(304, "", "", &m), 0);
    CHECK_EQ_INT(upd_changed(200, "\"abc\"", "", &m), 0);
    CHECK_EQ_INT(upd_changed(200, "\"new\"", "", &m), 1);
    CHECK_EQ_INT(upd_changed(200, "", "Mon, 01 Jan 2024 00:00:00 GMT", &m), 0);
    CHECK_EQ_INT(upd_changed(200, "", "Tue, 02 Jan 2024 00:00:00 GMT", &m), 1);
    CHECK_EQ_INT(upd_changed(200, "", "", &m), 1); /* no validators: download */
    CHECK_EQ_INT(upd_changed(404, "", "", &m), -1);
    CHECK_EQ_INT(upd_changed(500, "\"abc\"", "", &m), -1);

    CHECK_EQ_INT(upd_backoff_s(0), 0);
    CHECK_EQ_INT(upd_backoff_s(1), 15 * 60);
    CHECK_EQ_INT(upd_backoff_s(2), 30 * 60);
    CHECK_EQ_INT(upd_backoff_s(5), 4 * 3600);
    CHECK_EQ_INT(upd_backoff_s(50), 4 * 3600);

    /* interrupted database writes: one is retried at boot, a loop backs off */
    CHECK_EQ_INT(upd_boot_hold_s(0), 0);
    CHECK_EQ_INT(upd_boot_hold_s(1), 0);
    CHECK_EQ_INT(upd_boot_hold_s(2), 15 * 60);
    CHECK_EQ_INT(upd_boot_hold_s(3), 30 * 60);
    CHECK_EQ_INT(upd_boot_hold_s(UINT32_MAX), 4 * 3600);

    /* arena is picked after the TLS handshake: keep UPD_STREAM_RESERVE free */
    const size_t K = 1024;
    CHECK_EQ_INT(upd_pick_arena(48 * K, 200 * K, 300 * K), 48 * K);
    CHECK_EQ_INT(upd_pick_arena(48 * K, 200 * K, UPD_STREAM_RESERVE + 28 * K), 28 * K);
    CHECK_EQ_INT(upd_pick_arena(48 * K, 200 * K, UPD_STREAM_RESERVE), 0);
    CHECK_EQ_INT(upd_pick_arena(48 * K, 200 * K, 1 * K), 0);
    CHECK_EQ_INT(upd_pick_arena(48 * K, 30 * K, 300 * K), 26 * K); /* fragmented */
    CHECK_EQ_INT(upd_pick_arena(48 * K, 2 * K, 300 * K), 0);
    /* a tight heap: the smallest arena may use a part of the reserve, no more */
    const size_t low = UPD_STREAM_RESERVE_MIN + UPD_MIN_ARENA;
    CHECK(low < UPD_STREAM_RESERVE + UPD_MIN_ARENA);
    CHECK_EQ_INT(upd_pick_arena(64 * K, 32 * K, low), UPD_MIN_ARENA);
    CHECK_EQ_INT(upd_pick_arena(64 * K, 32 * K, UPD_STREAM_RESERVE + UPD_MIN_ARENA - 1), UPD_MIN_ARENA);
    CHECK_EQ_INT(upd_pick_arena(64 * K, 32 * K, UPD_STREAM_RESERVE + UPD_MIN_ARENA + K), UPD_MIN_ARENA + K);
    CHECK(upd_pick_arena(64 * K, 32 * K, low - 1) < UPD_MIN_ARENA);
    CHECK(upd_pick_arena(64 * K, UPD_MIN_ARENA + 4095, 300 * K) < UPD_MIN_ARENA); /* no such block */
    /* C3 profile: without user rules the arena was at least 23 KB, with the two
     * pointer tables of the old rule storage (2 KB) allocated.  The largest
     * accepted set of rules must not make the update impossible. */
    {
        const size_t c3_free = UPD_STREAM_RESERVE + 23 * K + 2 * K;
        char rule[32];
        rules_init();
        for (int l = 0; l < 2; l++) {
            for (int i = 0; i < EH_RULES_MAX; i++) {
                int n = snprintf(rule, sizeof(rule), "%s-%03d.filled.example", l ? "deny" : "allow", i);
                int x = rules_add(l ? RULES_DENY : RULES_ALLOW, rule, (size_t)n);
                CHECK(x == RULES_ADDED || x == RULES_ERR_SPACE);
            }
        }
        size_t used = rules_mem();
        CHECK(used > 11 * K);
        CHECK_EQ_INT(upd_pick_arena(64 * K, 32 * K, c3_free - used), UPD_MIN_ARENA);
        rules_clear(RULES_ALLOW);
        rules_clear(RULES_DENY);
    }
    /* the error says what is missing; it is stored in 64 characters */
    cfg_srcmeta_t sm;
    char em[128];
    upd_no_ram_msg(em, sizeof(em), 32 * K, low - 5 * K, 12 * K);
    CHECK_EQ_STR(em, "not enough RAM: 5 KB short, remove user rules (12 KB)");
    upd_no_ram_msg(em, sizeof(em), 20 * K, 300 * K, 100);
    CHECK_EQ_STR(em, "not enough RAM to build the database: 6 KB short");
    upd_no_ram_msg(em, sizeof(em), 100 * K, 300 * K, 12 * K);
    CHECK_EQ_STR(em, "not enough free RAM to build the database");
    upd_no_ram_msg(em, sizeof(em), 0, 0, 999 * K);
    CHECK(strlen(em) < sizeof(sm.error));
    /* measured on the C3 (57376 free after the handshake, record set aside):
     * refused with the DNS cache in RAM, enough once the cache is suspended */
    CHECK(upd_pick_arena(64 * K, 43008, 57376 - UPD_TLS_RECORD) < UPD_MIN_ARENA);
    CHECK(upd_pick_arena(64 * K, 43008, 57376 - UPD_TLS_RECORD + 37 * K) >= UPD_MIN_ARENA);
    CHECK(upd_lend_cache(64 * K, 89116)); /* C3 */
    CHECK(!upd_lend_cache(72 * K, 2048 * K)); /* S3 with PSRAM */
    CHECK(!upd_lend_cache(64 * K, 64 * K + UPD_TLS_HELD + UPD_TLS_RECORD + UPD_STREAM_RESERVE));
    CHECK(upd_lend_cache(64 * K, 64 * K + UPD_TLS_HELD + UPD_TLS_RECORD + UPD_STREAM_RESERVE - 1));
    /* enough heap to start a TLS handshake next to DNS/web? */
    CHECK(upd_heap_ok(87896, 77824)); /* measured on the C3: used to be refused */
    CHECK(upd_heap_ok(84492, 73728));
    CHECK(upd_heap_ok(UPD_TLS_MIN_FREE, UPD_TLS_MIN_BLOCK));
    CHECK(!upd_heap_ok(UPD_TLS_MIN_FREE - 1, UPD_TLS_MIN_BLOCK));
    CHECK(!upd_heap_ok(UPD_TLS_MIN_FREE, UPD_TLS_MIN_BLOCK - 1));

    /* database vs. configured sources */
    eh_settings_t s;
    settings_defaults(&s, 34);
    memset(&s.sources[1], 0, 2 * sizeof(s.sources[1])); /* one list is enough here */
    cfg_srcmeta_t meta[EH_MAX_SOURCES];
    memset(meta, 0, sizeof(meta));
    CHECK(!upd_db_matches(&s, meta, true)); /* never downloaded */
    meta[0].url_hash = upd_url_hash(s.sources[0].url);
    meta[0].updated_at = 1700000000;
    CHECK(upd_db_matches(&s, meta, true));
    CHECK(!upd_db_matches(&s, meta, false));
    strcpy(s.sources[0].url, "https://other.example/list");
    CHECK(!upd_db_matches(&s, meta, true)); /* URL changed */
    settings_defaults(&s, 34);
    memset(&s.sources[1], 0, 2 * sizeof(s.sources[1]));
    s.sources[0].enabled = 0;
    CHECK(!upd_db_matches(&s, meta, true)); /* disabled but still in the DB */
    meta[0].url_hash = 0;
    CHECK(upd_db_matches(&s, meta, true));
    CHECK(!upd_any_source(&s));
    CHECK(upd_db_matches(&s, meta, false)); /* no lists, no database: nothing to do */
    s.sources[0].enabled = 1;
    CHECK(upd_any_source(&s));
    CHECK(!upd_db_matches(&s, meta, false));
    s.sources[0].enabled = 0;

    memset(meta, 0, sizeof(meta));
    CHECK_EQ_INT(upd_last_good(100, meta, 50), 100);
    CHECK_EQ_INT(upd_last_good(100, meta, 150), 150);
    meta[1].url_hash = 7;
    meta[1].checked_at = 300;
    CHECK_EQ_INT(upd_last_good(100, meta, 150), 300);
    strcpy(meta[1].error, "HTTP 500"); /* failed checks do not count */
    CHECK_EQ_INT(upd_last_good(100, meta, 150), 150);
    meta[1].error[0] = 0;
    meta[1].url_hash = 0; /* unused slot */
    CHECK_EQ_INT(upd_last_good(100, meta, 150), 150);

    int64_t now = 1700000000;
    CHECK_EQ_INT(upd_next_due(false, 0, 24, -1, 0, now), now);
    CHECK_EQ_INT(upd_next_due(true, now - 3600, 24, -1, 0, now), now + 23 * 3600);
    CHECK_EQ_INT(upd_next_due(true, now - 48 * 3600, 24, -1, 0, now), now - 24 * 3600); /* overdue */
    CHECK_EQ_INT(upd_next_due(false, 0, 24, -1, now + 900, now), now + 900);             /* backoff wins */
    CHECK_EQ_INT(upd_next_due(true, now, 1, -1, now + 900, now), now + 3600);
    test_update_hour();
}

/* ---- built-in lists and the capacity check ------------------------------ */

#define C3_SLOT 0x140000u /* partitions_4mb.csv */
#define S3_SLOT 0x290000u /* partitions_8mb.csv */

static void pick(cfg_source_t *src, const char *url)
{
    memset(src, 0, sizeof(*src));
    strcpy(src->name, "x");
    strcpy(src->url, url);
    src->enabled = 1;
}

static const char *cat_url(const char *name)
{
    int n;
    const catalog_entry_t *c = catalog_get(&n);
    for (int i = 0; i < n; i++) {
        if (strcmp(c[i].name, name) == 0) {
            return c[i].url;
        }
    }
    CHECK(!"no such list in the catalog");
    return "";
}

static void t_catalog(void)
{
    int n;
    const catalog_entry_t *c = catalog_get(&n);
    CHECK(n >= 10);
    for (int i = 0; i < n; i++) {
        CHECK(strlen(c[i].name) < sizeof(((cfg_source_t *)0)->name));
        CHECK(strlen(c[i].url) < sizeof(((cfg_source_t *)0)->url));
        CHECK(upd_url_ok(c[i].url) && c[i].about[0] && c[i].domains > 0 && c[i].kb > 0);
        CHECK(catalog_find(c[i].url) == &c[i]); /* no URL twice */
        CHECK(c[i].kb <= upd_fit_kb(S3_SLOT));
    }
    CHECK(catalog_find("https://lists.example/x") == NULL);

    sbuf_t b;
    wbegin(&b);
    catalog_write_json(&s_w, upd_fit_kb(S3_SLOT));
    wend(&b);
    cJSON *j = cJSON_Parse(b.buf);
    const cJSON *arr = cJSON_GetObjectItem(j, "catalog");
    CHECK_EQ_INT(cJSON_GetArraySize(arr), n);
    CHECK_EQ_STR(json_str(cJSON_GetArrayItem(arr, 0), "url"), c[0].url);
    CHECK_EQ_STR(json_str(cJSON_GetArrayItem(arr, 0), "about"), c[0].about);
    cJSON_Delete(j);
    free(b.buf);

    /* a C3 does not offer what it can never hold */
    wbegin(&b);
    catalog_write_json(&s_w, upd_fit_kb(C3_SLOT));
    wend(&b);
    CHECK(strstr(b.buf, "HaGeZi TIF medium") == NULL);
    CHECK(strstr(b.buf, "HaGeZi Multi") == NULL);
    CHECK(strstr(b.buf, "Phishing Army") != NULL);
    j = cJSON_Parse(b.buf);
    CHECK_EQ_INT(cJSON_GetArraySize(cJSON_GetObjectItem(j, "catalog")), n - 2);
    cJSON_Delete(j);
    free(b.buf);
}

static void t_fit(void)
{
    char err[160];
    cfg_srcmeta_t meta[EH_MAX_SOURCES];
    cfg_source_t a[EH_MAX_SOURCES], b[EH_MAX_SOURCES];
    eh_settings_t d;
    memset(meta, 0, sizeof(meta));
    CHECK_EQ_INT(upd_fit_kb(C3_SLOT), 1241);

    /* a new device starts with three lists and a sixth of the slot free for their growth */
    settings_defaults(&d, 34);
    CHECK_EQ_STR(d.sources[0].name, "StevenBlack");
    CHECK_EQ_STR(d.sources[1].name, "EasyPrivacy");
    CHECK_EQ_STR(d.sources[2].name, "HaGeZi Fake");
    CHECK(!d.sources[3].url[0]); /* one place is free */
    uint32_t def = 0;
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        def += d.sources[i].enabled ? upd_source_kb(&d.sources[i], meta) : 0;
    }
    CHECK(def > 1000 && def <= C3_SLOT / 1024 * 5 / 6);
    CHECK(upd_fits(d.sources, meta, C3_SLOT, err, sizeof(err)));

    /* measured: these two fail with "database capacity exceeded" on a C3 */
    memset(a, 0, sizeof(a));
    pick(&a[0], cat_url("StevenBlack"));
    pick(&a[1], cat_url("Phishing Army Extended"));
    CHECK(!upd_fits(a, meta, C3_SLOT, err, sizeof(err)));
    CHECK_EQ_STR(err, "not saved: the selected lists need about 1765 KB, the database holds 1241 KB. "
                      "Switch some lists off");
    CHECK(upd_fits(a, meta, S3_SLOT, err, sizeof(err)));
    a[1].enabled = 0; /* disabled lists take no space */
    CHECK(upd_fits(a, meta, C3_SLOT, err, sizeof(err)));
    pick(&a[1], cat_url("OISD small")); /* measured: 1269 KB, fitted only before the slots shrank for updates over the air */
    CHECK(!upd_fits(a, meta, C3_SLOT, err, sizeof(err)));
    pick(&a[1], cat_url("HaGeZi Gambling mini"));
    CHECK(upd_fits(a, meta, C3_SLOT, err, sizeof(err)));
    pick(&a[1], cat_url("HaGeZi TIF medium"));
    a[0].enabled = 0;
    CHECK(!upd_fits(a, meta, C3_SLOT, err, sizeof(err)));

    /* the last download corrects the size, wherever its metadata is */
    const catalog_entry_t *sb = catalog_find(cat_url("StevenBlack"));
    pick(&a[0], sb->url);
    meta[2].url_hash = upd_url_hash(sb->url);
    meta[2].valid = sb->domains * 2;
    CHECK_EQ_INT(upd_source_kb(&a[0], meta), sb->kb); /* never finished: not used */
    meta[2].updated_at = 1;
    CHECK_EQ_INT(upd_source_kb(&a[0], meta), sb->kb * 2);
    /* own lists: unknown until downloaded, then a lower bound */
    pick(&a[0], "https://lists.example/x");
    CHECK_EQ_INT(upd_source_kb(&a[0], meta), 0);
    meta[1].url_hash = upd_url_hash(a[0].url);
    meta[1].updated_at = 1;
    meta[1].valid = 100000;
    CHECK_EQ_INT(upd_source_kb(&a[0], meta), 489);
    meta[1].valid = UINT32_MAX; /* no overflow */
    CHECK(!upd_fits(a, meta, C3_SLOT, err, sizeof(err)));

    /* only lists that were not in use are tried first */
    memset(a, 0, sizeof(a));
    pick(&a[0], "https://a.example/1");
    pick(&a[1], "https://a.example/2");
    memcpy(b, a, sizeof(a));
    CHECK(!upd_needs_trial(a, b));
    strcpy(b[0].name, "renamed");
    b[1].enabled = 0;
    CHECK(!upd_needs_trial(a, b));
    CHECK(upd_needs_trial(b, a)); /* switched on again: it may have grown */
    memset(b, 0, sizeof(b));
    CHECK(!upd_needs_trial(a, b)); /* all removed */
    b[0] = a[1];
    b[1] = a[0];
    CHECK(!upd_needs_trial(a, b)); /* other order */
    b[0].wildcard = 1;
    CHECK(upd_needs_trial(a, b));
    b[0] = a[1];
    b[0].format = LIST_FMT_HOSTS;
    CHECK(upd_needs_trial(a, b));
    b[0] = b[1]; /* the same list twice takes twice the space */
    CHECK(upd_needs_trial(a, b));
    pick(&b[0], "https://a.example/3");
    CHECK(upd_needs_trial(a, b));
    b[0].enabled = 0; /* a new list that is off */
    CHECK(!upd_needs_trial(a, b));

    /* stored lists that grew: never lose all blocking */
    CHECK(!upd_drop_source(a, true)); /* the old database stays */
    CHECK(upd_drop_source(a, false));
    a[0].enabled = 0;
    CHECK(!upd_drop_source(a, false)); /* the only one */

    /* too big is not a network problem: no retry every 15 minutes */
    CHECK_EQ_INT(upd_retry_s(1, false), upd_backoff_s(1));
    CHECK_EQ_INT(upd_retry_s(1, true), 24 * 3600);
}

static void t_alert(void)
{
    upd_alert_t a = {0};
    CHECK_EQ_STR(upd_alert_name(a.kind), "none");
    CHECK(!upd_alert_step(&a, UPD_EV_OK, "", 100));
    CHECK(!upd_alert_step(&a, UPD_EV_SEEN, "", 100));

    /* the lists grew: the message stays until an update works again */
    CHECK(upd_alert_step(&a, UPD_EV_FULL, "EasyPrivacy", 100));
    CHECK_EQ_STR(upd_alert_name(a.kind), "full");
    CHECK_EQ_STR(a.list, "EasyPrivacy");
    CHECK(!upd_alert_step(&a, UPD_EV_FULL, "EasyPrivacy", 200)); /* every night: no flash write */
    CHECK(!upd_alert_step(&a, UPD_EV_SEEN, "", 200));            /* reading it solves nothing */
    CHECK(upd_alert_step(&a, UPD_EV_FULL, "StevenBlack", 300));
    CHECK_EQ_INT(a.since, 100);
    CHECK_EQ_STR(a.list, "StevenBlack");
    CHECK(upd_alert_step(&a, UPD_EV_OK, "", 400));
    CHECK_EQ_INT(a.kind, UPD_ALERT_NONE);

    /* lists switched off: stays after good updates, until the admin reacts */
    CHECK(upd_alert_step(&a, UPD_EV_DROPPED, "One", 500));
    CHECK(upd_alert_step(&a, UPD_EV_DROPPED, "Two", 600));
    CHECK_EQ_STR(a.list, "One, Two");
    CHECK_EQ_INT(a.since, 500);
    CHECK(!upd_alert_step(&a, UPD_EV_OK, "", 700));
    CHECK_EQ_STR(upd_alert_name(a.kind), "dropped");
    for (int i = 0; i < 5; i++) { /* long names never overflow, whole names only */
        upd_alert_step(&a, UPD_EV_DROPPED, "12345678901234567890123", 800);
    }
    CHECK_EQ_STR(a.list, "One, Two, 12345678901234567890123, 12345678901234567890123");
    CHECK(upd_alert_step(&a, UPD_EV_SEEN, "", 900));
    CHECK_EQ_INT(a.kind, UPD_ALERT_NONE);
    CHECK_EQ_STR(a.list, "");
    /* a new problem replaces the old message */
    upd_alert_step(&a, UPD_EV_DROPPED, "One", 1000);
    CHECK(upd_alert_step(&a, UPD_EV_FULL, "", 1100));
    CHECK_EQ_INT(a.since, 1100);
    CHECK_EQ_STR(a.list, "");
}

/* ---- button / LED / watchdog -------------------------------------------- */

static void t_ui(void)
{
    uint32_t held = 0;
    int setup = 0, reset = 0;
    /* short press: nothing */
    for (int i = 0; i < 10; i++) {
        CHECK_EQ_INT(ui_button_step(&held, true, 50), UI_BTN_NONE);
    }
    CHECK_EQ_INT(ui_button_step(&held, false, 50), UI_BTN_NONE);
    CHECK_EQ_INT(held, 0);
    /* 3 s hold then release: setup AP */
    for (int i = 0; i < 60; i++) {
        setup += ui_button_step(&held, true, 50) == UI_BTN_SETUP_AP;
    }
    CHECK_EQ_INT(ui_led_mode(held, false, true), UI_LED_HOLD);
    CHECK_EQ_INT(ui_button_step(&held, false, 50), UI_BTN_SETUP_AP);
    CHECK_EQ_INT(setup, 0);
    /* 10 s hold: factory reset exactly once, no setup AP on release */
    for (int i = 0; i < 260; i++) {
        ui_btn_action_t a = ui_button_step(&held, true, 50);
        reset += a == UI_BTN_FACTORY_RESET;
        if (i == 170) {
            CHECK_EQ_INT(ui_led_mode(held, false, true), UI_LED_RESET);
        }
    }
    CHECK_EQ_INT(reset, 1);
    CHECK_EQ_INT(ui_button_step(&held, false, 50), UI_BTN_NONE);

    CHECK_EQ_INT(ui_led_mode(0, true, false), UI_LED_SETUP_AP);
    CHECK_EQ_INT(ui_led_mode(0, true, true), UI_LED_RUNNING);
    CHECK_EQ_INT(ui_led_mode(0, false, false), UI_LED_OFFLINE);
    CHECK_EQ_INT(ui_led_mode(0, false, true), UI_LED_RUNNING);
    int on[5] = {0};
    for (uint32_t t = 0; t < 60; t++) {
        for (int m = 0; m < 5; m++) {
            on[m] += ui_led_on(t, (ui_led_mode_t)m);
        }
    }
    CHECK_EQ_INT(on[UI_LED_SETUP_AP], 30);
    CHECK_EQ_INT(on[UI_LED_OFFLINE], 2);
    CHECK_EQ_INT(on[UI_LED_RUNNING], 1);
    CHECK_EQ_INT(on[UI_LED_HOLD], 60);
    CHECK_EQ_INT(on[UI_LED_RESET], 30);
    CHECK(!ui_led_on(0, (ui_led_mode_t)9));

    uint32_t last = 0, same = 0;
    int stalled_at = -1;
    for (int s = 0; s < 40; s++) {
        uint32_t hb = s < 5 ? (uint32_t)s * 10 : 40; /* stops moving after 4 s */
        if (ui_dns_stalled(hb, &last, &same) && stalled_at < 0) {
            stalled_at = s;
        }
    }
    CHECK_EQ_INT(stalled_at, 4 + UI_DNS_STALL_S);
    CHECK(!ui_dns_stalled(41, &last, &same));
    CHECK_EQ_INT(same, 0);
}

void test_app(void)
{
    t_jw();
    t_json_in();
    t_settings_validate();
    t_settings_json();
    t_net();
    t_net_recv();
    t_auth();
    t_auth_clients();
    t_upd();
    t_catalog();
    t_fit();
    t_alert();
    t_ui();
}
