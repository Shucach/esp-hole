/*
 * dns_engine.c - DNS filtering forwarder (UDP + TCP), see dns_engine.h.
 */
#include "dns_engine.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_cache.h"
#include "dns_msg.h"
#include "domain.h"
#include "gravity.h"
#include "plat.h"
#include "rules.h"

static const char *TAG = "dns";

#define MAX_ATTEMPTS 3
#define TOTAL_DEADLINE_MS 4500
#define DOWN_AFTER_FAILS 3
#define DOWN_FOR_MS 30000
#define TCP_RESP_CAP 4096
#define TCP_CLIENTS 3          /* parallel connections */
#define TCP_MAX_QUERIES 16     /* per connection */
/* No wait of the TCP task is open-ended: every transfer has a deadline for the
 * whole of it (not per recv, a client may trickle bytes), and the watchdog is
 * fed meanwhile (tcp_wait). */
#define TCP_QUERY_MS 5000      /* a client delivers its next complete query */
#define TCP_FORWARD_MS 6000    /* all upstream attempts of one query */
#define TCP_SEND_MS 2000       /* a client takes its answer */
#define TCP_EVICT_MS 500       /* all slots busy: a waiting client replaces an idle one */
#define TCP_WAIT_SLICE_MS 500
#define ROTATE_AFTER 512

#define PF_WHITELISTED 0x01
/* Typical queries are 30-130 bytes; bigger ones get a heap buffer. */
#define PEND_INLINE 176

/* ---- shared state ------------------------------------------------------ */

static plat_mutex_t *s_cfg_lock;
static dns_engine_cfg_t s_cfg;
static volatile uint32_t s_cfg_ver = 1;
static volatile uint32_t s_own_ip, s_own_mask, s_gw;
static volatile bool s_blocking = true;
static volatile uint32_t s_pause_until;
static volatile bool s_captive;
static volatile uint32_t s_ap_ip;
static volatile uint32_t s_heartbeat;
static volatile bool s_running;
static uint16_t s_port = 53;
#ifndef ESP_PLATFORM
/* Host tests only: pretend UDP clients come from this address (the test
 * client is always 127.0.0.1, which is local). */
static volatile uint32_t s_test_client_ip;
void dns_engine_test_client_ip(uint32_t ip)
{
    s_test_client_ip = ip;
}
#define POLICY_IP(ip) (s_test_client_ip ? s_test_client_ip : (ip))
static int s_udp_for_test = -1;
/* Host tests only: the receive queue limit of the DNS socket. */
int dns_engine_test_udp_queue(void)
{
    int q = 0;
    socklen_t l = sizeof(q);
    return getsockopt(s_udp_for_test, SOL_SOCKET, SO_RCVBUF, &q, &l) == 0 ? q : -1;
}
#else
#define POLICY_IP(ip) (ip)
#endif

typedef struct {
    uint32_t sent, answered, timeouts, errors, rtt;
    uint8_t consec;
    int64_t down_until;
} up_health_t;

static up_health_t s_up[EH_DNS_MAX_UPSTREAMS];
static plat_mutex_t *s_up_lock;

typedef struct {
    uint32_t ip;
    uint32_t win_start;
    uint32_t count;
} rl_t;

static rl_t s_rl[EH_RATELIMIT_CLIENTS];
static plat_mutex_t *s_rl_lock;

/* ---- UDP task state ---------------------------------------------------- */

typedef struct {
    bool used;
    uint8_t pflags;
    uint8_t attempts;
    uint8_t tried;      /* bit mask of upstream indexes */
    uint8_t cur;        /* upstream of the last attempt */
    uint16_t client_id;
    uint16_t up_id;
    uint16_t client_port; /* network byte order */
    uint16_t client_limit;
    uint16_t qlen;
    uint16_t q_end;
    uint32_t client_ip; /* network byte order */
    int64_t start_ms;
    int64_t sent_ms;
    uint8_t *query;     /* -> inline_q, or heap for rare big queries */
    uint8_t inline_q[PEND_INLINE];
} pending_t;

static pending_t *s_pend;
static int s_udp = -1, s_upsock = -1;
static uint32_t s_since_rotate;
static uint8_t *s_rx, *s_tx;

/* ------------------------------------------------------------------------ */

void dns_engine_default_config(dns_engine_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    c->upstream[0].ip = htonl(0x01010101); /* 1.1.1.1 */
    c->upstream[0].port = 53;
    c->upstream[1].ip = htonl(0x09090909); /* 9.9.9.9 */
    c->upstream[1].port = 53;
    c->block_mode = BLOCK_MODE_NULL;
    c->block_ttl = 2;
    c->cache_enabled = true;
    c->cache_max_ttl = 86400;
    c->cache_neg_ttl = 300;
    c->serve_stale = true;
    c->block_canary = true;
    c->bogus_priv = true;
    c->local_only = true;
    c->cname_inspect = true;
    c->tcp_enabled = true;
    c->rl_queries = 1000;
    c->rl_window_s = 60;
    c->upstream_timeout_ms = 1500;
    strcpy(c->hostname, "esphole");
    strcpy(c->local_domain, "lan");
}

static void ensure_locks(void)
{
    if (!s_cfg_lock) {
        s_cfg_lock = plat_mutex_new();
        s_up_lock = plat_mutex_new();
        s_rl_lock = plat_mutex_new();
        dns_engine_default_config(&s_cfg);
    }
}

void dns_engine_set_config(const dns_engine_cfg_t *cfg)
{
    ensure_locks();
    plat_mutex_lock(s_cfg_lock);
    s_cfg = *cfg;
    if (s_cfg.upstream_timeout_ms < 200) {
        s_cfg.upstream_timeout_ms = 200;
    }
    if (s_cfg.upstream_timeout_ms > 4000) {
        s_cfg.upstream_timeout_ms = 4000;
    }
    s_cfg_ver++;
    plat_mutex_unlock(s_cfg_lock);
    plat_mutex_lock(s_up_lock);
    memset(s_up, 0, sizeof(s_up));
    plat_mutex_unlock(s_up_lock);
}

void dns_engine_get_config(dns_engine_cfg_t *cfg)
{
    ensure_locks();
    plat_mutex_lock(s_cfg_lock);
    *cfg = s_cfg;
    plat_mutex_unlock(s_cfg_lock);
}

static void cfg_snapshot(dns_engine_cfg_t *c, uint32_t *ver)
{
    if (*ver != s_cfg_ver) {
        plat_mutex_lock(s_cfg_lock);
        *c = s_cfg;
        *ver = s_cfg_ver;
        plat_mutex_unlock(s_cfg_lock);
    }
}

void dns_engine_set_netinfo(uint32_t ip, uint32_t mask, uint32_t gw)
{
    s_own_ip = ip;
    s_own_mask = mask;
    s_gw = gw;
}

void dns_engine_set_blocking(bool enabled, uint32_t pause_s)
{
    if (enabled) {
        s_pause_until = 0;
        s_blocking = true;
    } else {
        s_pause_until = pause_s ? plat_uptime_s() + pause_s : 0;
        s_blocking = false;
    }
    PLOGI(TAG, "blocking %s%s", enabled ? "enabled" : "disabled", (!enabled && pause_s) ? " (paused)" : "");
}

bool dns_engine_blocking(uint32_t *remaining)
{
    if (!s_blocking && s_pause_until && (int32_t)(plat_uptime_s() - s_pause_until) >= 0) {
        s_pause_until = 0;
        s_blocking = true;
        PLOGI(TAG, "blocking re-enabled after pause");
    }
    if (remaining) {
        *remaining = (!s_blocking && s_pause_until) ? s_pause_until - plat_uptime_s() : 0;
    }
    return s_blocking;
}

void dns_engine_set_captive(bool on, uint32_t ap_ip)
{
    s_ap_ip = ap_ip;
    s_captive = on;
}

bool dns_engine_running(void)
{
    return s_running;
}

uint32_t dns_engine_heartbeat(void)
{
    return s_heartbeat;
}

bool dns_engine_is_local(uint32_t ip_n)
{
    uint32_t h = ntohl(ip_n);
    if ((h >> 24) == 10 || (h >> 24) == 127 || (h & 0xFFF00000u) == 0xAC100000u ||
        (h & 0xFFFF0000u) == 0xC0A80000u || (h & 0xFFC00000u) == 0x64400000u || (h & 0xFFFF0000u) == 0xA9FE0000u) {
        return true;
    }
    return s_own_mask && ((ip_n ^ s_own_ip) & s_own_mask) == 0;
}

void dns_engine_upstream_stats(dns_upstream_stat_t out[EH_DNS_MAX_UPSTREAMS])
{
    ensure_locks();
    dns_engine_cfg_t c;
    dns_engine_get_config(&c);
    int64_t now = plat_ms();
    plat_mutex_lock(s_up_lock);
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        out[i].ip = c.upstream[i].ip;
        out[i].port = c.upstream[i].port;
        out[i].sent = s_up[i].sent;
        out[i].answered = s_up[i].answered;
        out[i].timeouts = s_up[i].timeouts;
        out[i].errors = s_up[i].errors;
        out[i].rtt_ms = s_up[i].rtt;
        out[i].down = s_up[i].down_until > now;
    }
    plat_mutex_unlock(s_up_lock);
}

uint32_t dns_engine_pending(void)
{
    uint32_t n = 0;
    if (s_pend) {
        for (int i = 0; i < EH_DNS_MAX_PENDING; i++) {
            n += s_pend[i].used;
        }
    }
    return n;
}

/* ---- upstream health ------------------------------------------------- */

static bool up_usable(const dns_engine_cfg_t *c, int i)
{
    return c->upstream[i].ip != 0 && c->upstream[i].ip != s_own_ip;
}

static int pick_upstream(const dns_engine_cfg_t *c, uint8_t tried)
{
    int64_t now = plat_ms();
    plat_mutex_lock(s_up_lock);
    int pick = -1;
    for (int pass = 0; pass < 3 && pick < 0; pass++) {
        for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
            if (!up_usable(c, i)) {
                continue;
            }
            bool is_tried = tried & (1u << i);
            bool down = s_up[i].down_until > now;
            if ((pass == 0 && !is_tried && !down) || (pass == 1 && !is_tried) || pass == 2) {
                pick = i;
                break;
            }
        }
    }
    plat_mutex_unlock(s_up_lock);
    return pick;
}

static void up_event(int i, int what, uint32_t rtt)
{
    if (i < 0 || i >= EH_DNS_MAX_UPSTREAMS) {
        return;
    }
    plat_mutex_lock(s_up_lock);
    up_health_t *u = &s_up[i];
    switch (what) {
    case 0: /* sent */
        u->sent++;
        break;
    case 1: /* answered */
        u->answered++;
        u->consec = 0;
        u->down_until = 0;
        u->rtt = u->rtt ? (u->rtt * 7 + rtt) / 8 : rtt;
        break;
    case 2: /* timeout */
    case 3: /* error */
        if (what == 2) {
            u->timeouts++;
        } else {
            u->errors++;
        }
        if (++u->consec >= DOWN_AFTER_FAILS) {
            u->down_until = plat_ms() + DOWN_FOR_MS;
        }
        break;
    default:
        break;
    }
    plat_mutex_unlock(s_up_lock);
}

/* ---- rate limiting ---------------------------------------------------- */

static bool rate_limited(const dns_engine_cfg_t *c, uint32_t ip)
{
    if (!c->rl_queries || !c->rl_window_s) {
        return false;
    }
    uint32_t now = plat_uptime_s();
    bool limited = false;
    plat_mutex_lock(s_rl_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < EH_RATELIMIT_CLIENTS; i++) {
        if (s_rl[i].count && s_rl[i].ip == ip) {
            slot = i;
            break;
        }
        if (!s_rl[i].count || s_rl[i].win_start < s_rl[oldest].win_start) {
            oldest = i;
            if (!s_rl[i].count) {
                break;
            }
        }
    }
    if (slot < 0) {
        slot = oldest;
        s_rl[slot].ip = ip;
        s_rl[slot].win_start = now;
        s_rl[slot].count = 0;
    }
    rl_t *r = &s_rl[slot];
    if (now - r->win_start >= c->rl_window_s) {
        r->win_start = now;
        r->count = 0;
    }
    if (++r->count > c->rl_queries) {
        limited = true;
    }
    plat_mutex_unlock(s_rl_lock);
    return limited;
}

/* ---- local answers ---------------------------------------------------- */

static const char *zone_host(const dns_engine_cfg_t *c)
{
    return c->hostname[0] ? c->hostname : "esphole";
}

static size_t add_or_keep(size_t old, size_t now)
{
    return now ? now : old;
}

static size_t reply_blocked(const dns_engine_cfg_t *c, const uint8_t *pkt, const dns_query_t *q, uint8_t *out,
                            size_t cap)
{
    uint8_t rcode = c->block_mode == BLOCK_MODE_NXDOMAIN ? DNS_RCODE_NXDOMAIN : DNS_RCODE_NOERROR;
    size_t n = dns_reply_init(pkt, q, out, cap, rcode);
    if (!n) {
        return 0;
    }
    bool answered = false;
    bool ip_mode = c->block_mode == BLOCK_MODE_NULL || c->block_mode == BLOCK_MODE_IP;
    if (rcode == DNS_RCODE_NOERROR && ip_mode && q->qclass == DNS_CLASS_IN) {
        if (q->qtype == DNS_T_A) {
            uint32_t ip = c->block_mode == BLOCK_MODE_IP ? c->block_ip4 : 0;
            size_t t = dns_add_answer(out, n, cap, DNS_T_A, c->block_ttl, &ip, 4);
            answered = t != 0;
            n = add_or_keep(n, t);
        } else if (q->qtype == DNS_T_AAAA) {
            uint8_t ip6[16] = {0};
            if (c->block_mode == BLOCK_MODE_IP) {
                memcpy(ip6, c->block_ip6, 16);
            }
            size_t t = dns_add_answer(out, n, cap, DNS_T_AAAA, c->block_ttl, ip6, 16);
            answered = t != 0;
            n = add_or_keep(n, t);
        }
    }
    if (!answered) {
        n = add_or_keep(n, dns_add_soa(out, n, cap, zone_host(c), c->block_ttl));
    }
    if (q->has_edns) {
        n = add_or_keep(n, dns_add_opt(out, n, cap, EH_DNS_MAX_UDP, q->edns_do, DNS_EDE_BLOCKED, "Blocked by EspHole"));
    }
    return n;
}

static size_t reply_simple(const dns_engine_cfg_t *c, const uint8_t *pkt, const dns_query_t *q, uint8_t *out,
                           size_t cap, uint8_t rcode, bool soa)
{
    size_t n = dns_reply_init(pkt, q, out, cap, rcode);
    if (n && soa) {
        n = add_or_keep(n, dns_add_soa(out, n, cap, zone_host(c), 60));
    }
    if (n && q->has_edns) {
        n = add_or_keep(n, dns_add_opt(out, n, cap, EH_DNS_MAX_UDP, q->edns_do, -1, NULL));
    }
    return n;
}

static size_t reply_a(const dns_engine_cfg_t *c, const uint8_t *pkt, const dns_query_t *q, uint8_t *out, size_t cap,
                      uint32_t ip, uint32_t ttl)
{
    size_t n = dns_reply_init(pkt, q, out, cap, DNS_RCODE_NOERROR);
    if (!n) {
        return 0;
    }
    if (q->qtype == DNS_T_A || q->qtype == DNS_T_ANY) {
        n = add_or_keep(n, dns_add_answer(out, n, cap, DNS_T_A, ttl, &ip, 4));
    } else {
        n = add_or_keep(n, dns_add_soa(out, n, cap, zone_host(c), ttl));
    }
    if (q->has_edns) {
        n = add_or_keep(n, dns_add_opt(out, n, cap, EH_DNS_MAX_UDP, q->edns_do, -1, NULL));
    }
    return n;
}

static bool is_own_name(const dns_engine_cfg_t *c, const char *name)
{
    size_t hl = strlen(c->hostname);
    if (!hl || strncmp(name, c->hostname, hl) != 0) {
        return false;
    }
    if (name[hl] == '\0') {
        return true;
    }
    return name[hl] == '.' && c->local_domain[0] && strcmp(name + hl + 1, c->local_domain) == 0;
}

static bool is_canary(const char *name)
{
    return strcmp(name, "use-application-dns.net") == 0 || strcmp(name, "mask.icloud.com") == 0 ||
           strcmp(name, "mask-h2.icloud.com") == 0;
}

/* "d.c.b.a.in-addr.arpa" -> a.b.c.d (host order).  false if not a full name */
static bool parse_reverse_v4(const char *name, uint32_t *ip)
{
    unsigned o[4];
    char tail[16];
    if (sscanf(name, "%u.%u.%u.%u.%15s", &o[0], &o[1], &o[2], &o[3], tail) != 5) {
        return false;
    }
    if (strcmp(tail, "in-addr.arpa") != 0 || o[0] > 255 || o[1] > 255 || o[2] > 255 || o[3] > 255) {
        return false;
    }
    *ip = o[3] << 24 | o[2] << 16 | o[1] << 8 | o[0];
    return true;
}

/* ---- policy ----------------------------------------------------------- */

typedef enum { ACT_DROP, ACT_REPLY, ACT_FORWARD } act_t;

/* Lists only: rules first, then gravity. */
static qstatus_t policy_for_name(const char *name, size_t len, bool *whitelisted)
{
    char key[DOMAIN_KEY_BUF];
    size_t kl = domain_to_key(name, len, false, key);
    rule_verdict_t v = rules_match(key, kl);
    if (v == RULE_DENY) {
        return QS_BLOCKED_USER;
    }
    if (v == RULE_ALLOW) {
        if (whitelisted) {
            *whitelisted = true;
        }
        return QS_ALLOWED;
    }
    return gravity_match(key, kl) ? QS_BLOCKED : QS_FORWARDED;
}

static act_t evaluate(const dns_engine_cfg_t *c, const uint8_t *pkt, size_t len, uint32_t client, dns_query_t *q,
                      uint8_t *out, size_t cap, size_t *outlen, qstatus_t *st, uint8_t *pflags)
{
    *outlen = 0;
    *pflags = 0;
    int pr = dns_parse_query(pkt, len, q);
    if (pr < 0) {
        *st = QS_INVALID;
        return ACT_DROP;
    }
    if (c->local_only && !dns_engine_is_local(POLICY_IP(client))) {
        *st = QS_REFUSED;
        *outlen = reply_simple(c, pkt, q, out, cap, DNS_RCODE_REFUSED, false);
        return *outlen ? ACT_REPLY : ACT_DROP;
    }
    if (pr > 0 || len > EH_DNS_MAX_QUERY) {
        *st = QS_INVALID;
        *outlen = dns_reply_init(pkt, q, out, cap, pr > 0 ? (uint8_t)pr : DNS_RCODE_FORMERR);
        return *outlen ? ACT_REPLY : ACT_DROP;
    }
    if (rate_limited(c, client)) {
        *st = QS_REFUSED;
        *outlen = reply_simple(c, pkt, q, out, cap, DNS_RCODE_REFUSED, false);
        return ACT_REPLY;
    }
    if (s_captive && ((client ^ s_ap_ip) & htonl(0xFFFFFF00u)) == 0) {
        /* setup access point clients: captive portal */
        *st = QS_LOCAL;
        *outlen = reply_a(c, pkt, q, out, cap, s_ap_ip, 10);
        return ACT_REPLY;
    }
    if (q->qclass == DNS_CLASS_IN && q->name_len) {
        if (is_own_name(c, q->name) && s_own_ip) {
            *st = QS_LOCAL;
            *outlen = reply_a(c, pkt, q, out, cap, s_own_ip, 300);
            return ACT_REPLY;
        }
        if (c->block_canary && is_canary(q->name)) {
            *st = QS_LOCAL;
            *outlen = reply_simple(c, pkt, q, out, cap, DNS_RCODE_NXDOMAIN, true);
            return ACT_REPLY;
        }
        uint32_t rip;
        if (q->qtype == DNS_T_PTR && parse_reverse_v4(q->name, &rip)) {
            if (s_own_ip && htonl(rip) == s_own_ip) {
                char fq[64];
                snprintf(fq, sizeof(fq), "%s%s%s", zone_host(c), c->local_domain[0] ? "." : "", c->local_domain);
                size_t n = dns_reply_init(pkt, q, out, cap, DNS_RCODE_NOERROR);
                n = add_or_keep(n, dns_add_answer_name(out, n, cap, DNS_T_PTR, 300, fq));
                if (q->has_edns) {
                    n = add_or_keep(n, dns_add_opt(out, n, cap, EH_DNS_MAX_UDP, q->edns_do, -1, NULL));
                }
                *st = QS_LOCAL;
                *outlen = n;
                return ACT_REPLY;
            }
            if (c->bogus_priv && dns_engine_is_local(htonl(rip)) && (rip >> 24) != 100) {
                *st = QS_LOCAL;
                *outlen = reply_simple(c, pkt, q, out, cap, DNS_RCODE_NXDOMAIN, true);
                return ACT_REPLY;
            }
        }
    }
    bool blocking = dns_engine_blocking(NULL);
    *st = QS_FORWARDED;
    if (blocking && q->name_plain) {
        bool wl = false;
        qstatus_t ps = policy_for_name(q->name, q->name_len, &wl);
        if (ps == QS_BLOCKED || ps == QS_BLOCKED_USER) {
            *st = ps;
            *outlen = reply_blocked(c, pkt, q, out, cap);
            return ACT_REPLY;
        }
        if (wl) {
            *pflags |= PF_WHITELISTED;
            *st = QS_ALLOWED;
        }
    }
    if (c->cache_enabled) {
        uint8_t ef = 0;
        size_t n = cache_get(pkt, q, out, cap, false, &ef);
        if (n) {
            if (ef & CACHE_EF_CNAME_BLOCKED) {
                if (blocking) {
                    *st = QS_BLOCKED_CNAME;
                    *outlen = reply_blocked(c, pkt, q, out, cap);
                    return ACT_REPLY;
                }
            } else {
                *st = QS_CACHED;
                *outlen = n;
                return ACT_REPLY;
            }
        }
    }
    return ACT_FORWARD;
}

typedef struct {
    bool blocked;
} cname_ctx_t;

static bool cname_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    cname_ctx_t *cc = ctx;
    if (rr->section != 1 || rr->type != DNS_T_CNAME) {
        return true;
    }
    char name[256];
    bool plain = false;
    int n = dns_read_name(pkt, len, rr->rdata_off, name, NULL, &plain);
    if (n <= 0 || !plain) {
        return true;
    }
    qstatus_t s = policy_for_name(name, (size_t)n, NULL);
    if (s == QS_BLOCKED || s == QS_BLOCKED_USER) {
        cc->blocked = true;
        return false;
    }
    return true;
}

/*
 * Post-process an upstream answer for query q (client id in q->id).
 * Returns the buffer to send (resp itself or `out`), length in *olen.
 */
static const uint8_t *process_answer(const dns_engine_cfg_t *c, const uint8_t *qpkt, const dns_query_t *q,
                                     uint8_t *resp, size_t len, uint8_t *out, size_t cap, uint8_t pflags,
                                     qstatus_t *st, size_t *olen)
{
    *st = (pflags & PF_WHITELISTED) ? QS_ALLOWED : QS_FORWARDED;
    if (dns_walk(resp, len, NULL, NULL) != 0) {
        *st = QS_SERVFAIL;
        *olen = reply_simple(c, qpkt, q, out, cap, DNS_RCODE_SERVFAIL, false);
        return out;
    }
    uint8_t rcode = resp[3] & DNS_F_RCODE;
    bool blocked = false;
    if (rcode == DNS_RCODE_NOERROR && c->cname_inspect && !(pflags & PF_WHITELISTED) && dns_engine_blocking(NULL)) {
        cname_ctx_t cc = {false};
        dns_walk(resp, len, cname_cb, &cc);
        blocked = cc.blocked;
    }
    uint32_t ttl;
    if (c->cache_enabled && dns_cache_ttl(resp, len, &ttl)) {
        bool negative = rcode == DNS_RCODE_NXDOMAIN || dns_rd16(resp + 6) == 0;
        uint32_t cap_ttl = negative ? c->cache_neg_ttl : c->cache_max_ttl;
        if (ttl > cap_ttl) {
            ttl = cap_ttl;
        }
        cache_put(qpkt, q, resp, len, ttl, blocked ? CACHE_EF_CNAME_BLOCKED : 0);
    }
    if (blocked) {
        *st = QS_BLOCKED_CNAME;
        *olen = reply_blocked(c, qpkt, q, out, cap);
        return out;
    }
    dns_wr16(resp, q->id);
    *olen = len;
    return resp;
}

/* Truncate a UDP reply that exceeds the client's limit (sets TC). */
static size_t fit_udp(uint8_t *buf, size_t len, size_t limit, size_t q_end)
{
    if (len <= limit) {
        return len;
    }
    if (q_end < DNS_HDR_LEN || q_end > len) {
        q_end = DNS_HDR_LEN;
        dns_wr16(buf + 4, 0);
    }
    dns_wr16(buf + 2, (uint16_t)(dns_rd16(buf + 2) | DNS_F_TC));
    dns_wr16(buf + 6, 0);
    dns_wr16(buf + 8, 0);
    dns_wr16(buf + 10, 0);
    return q_end;
}

static uint32_t elapsed_ms(int64_t t0)
{
    int64_t d = plat_ms() - t0;
    return d < 0 ? 0 : (uint32_t)d;
}

/* ---- UDP ------------------------------------------------------------- */

static int make_udp(uint16_t port)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (port) {
        /* Bounded queue: what does not fit is dropped at once (lwIP checks it
         * on arrival), it never waits. Each queued packet holds a Wi-Fi
         * receive buffer, so a flood of big packets would otherwise take the
         * RAM a list update needs. Real queries are small and always fit. */
        int q = EH_DNS_UDP_QUEUE_KB * 1024;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &q, sizeof(q));
    }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(s);
        return -1;
    }
    int fl = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, fl | O_NONBLOCK);
    return s;
}

static void udp_send(const uint8_t *buf, size_t len, uint32_t ip, uint16_t port_n)
{
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = port_n;
    a.sin_addr.s_addr = ip;
    sendto(s_udp, buf, len, 0, (struct sockaddr *)&a, sizeof(a));
}

static uint16_t unique_up_id(void)
{
    for (;;) {
        uint16_t id = (uint16_t)plat_rand32();
        bool clash = false;
        for (int i = 0; i < EH_DNS_MAX_PENDING; i++) {
            if (s_pend[i].used && s_pend[i].up_id == id) {
                clash = true;
                break;
            }
        }
        if (!clash) {
            return id;
        }
    }
}

static bool pend_send(const dns_engine_cfg_t *c, pending_t *p, int idx)
{
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(c->upstream[idx].port ? c->upstream[idx].port : 53);
    a.sin_addr.s_addr = c->upstream[idx].ip;
    p->cur = (uint8_t)idx;
    p->tried |= (uint8_t)(1u << idx);
    p->attempts++;
    p->sent_ms = plat_ms();
    up_event(idx, 0, 0);
    qlog_count_event(0);
    ssize_t r = sendto(s_upsock, p->query, p->qlen, 0, (struct sockaddr *)&a, sizeof(a));
    return r == (ssize_t)p->qlen;
}

static void pend_finish(pending_t *p, const uint8_t *reply, size_t len, const dns_query_t *q, qstatus_t st)
{
    if (reply && len) {
        uint8_t *b = (uint8_t *)reply;
        len = fit_udp(b, len, p->client_limit, p->q_end);
        udp_send(b, len, p->client_ip, p->client_port);
    }
    qlog_add(p->client_ip, q ? q->name : "", q ? q->qtype : 0, st, elapsed_ms(p->start_ms));
    if (p->query != p->inline_q) {
        free(p->query);
    }
    p->query = NULL;
    p->used = false;
}

/* All attempts failed: stale answer or SERVFAIL. */
static void pend_fail(const dns_engine_cfg_t *c, pending_t *p)
{
    dns_query_t q;
    dns_parse_query(p->query, p->qlen, &q);
    q.id = p->client_id;
    uint8_t ef = 0;
    size_t n = 0;
    if (c->serve_stale && c->cache_enabled) {
        n = cache_get(p->query, &q, s_tx, EH_DNS_RX_BUF, true, &ef);
        if (n && (ef & CACHE_EF_CNAME_BLOCKED)) {
            n = reply_blocked(c, p->query, &q, s_tx, EH_DNS_RX_BUF);
            pend_finish(p, s_tx, n, &q, QS_BLOCKED_CNAME);
            return;
        }
    }
    if (n) {
        pend_finish(p, s_tx, n, &q, QS_STALE);
        return;
    }
    n = reply_simple(c, p->query, &q, s_tx, EH_DNS_RX_BUF, DNS_RCODE_SERVFAIL, false);
    pend_finish(p, s_tx, n, &q, QS_SERVFAIL);
}

static bool pend_retry(const dns_engine_cfg_t *c, pending_t *p)
{
    if (p->attempts >= MAX_ATTEMPTS || elapsed_ms(p->start_ms) + c->upstream_timeout_ms > TOTAL_DEADLINE_MS) {
        return false;
    }
    int idx = pick_upstream(c, p->tried);
    if (idx < 0) {
        return false;
    }
    return pend_send(c, p, idx);
}

static void handle_client(const dns_engine_cfg_t *c, const uint8_t *pkt, size_t len, const struct sockaddr_in *from)
{
    int64_t t0 = plat_ms();
    uint32_t cip = from->sin_addr.s_addr;
    dns_query_t q;
    size_t olen;
    qstatus_t st;
    uint8_t pflags;
    act_t act = evaluate(c, pkt, len, cip, &q, s_tx, EH_DNS_RX_BUF, &olen, &st, &pflags);
    if (act == ACT_DROP) {
        if (st == QS_INVALID) {
            qlog_add(cip, "", 0, QS_INVALID, 0);
        }
        return;
    }
    if (act == ACT_REPLY) {
        size_t limit = q.has_edns ? q.edns_size : 512;
        olen = fit_udp(s_tx, olen, limit, q.q_end);
        udp_send(s_tx, olen, cip, from->sin_port);
        qlog_add(cip, q.name, q.qtype, st, elapsed_ms(t0));
        return;
    }
    /* ACT_FORWARD */
    pending_t *p = NULL;
    for (int i = 0; i < EH_DNS_MAX_PENDING; i++) {
        pending_t *e = &s_pend[i];
        if (e->used && e->client_ip == cip && e->client_port == from->sin_port && e->client_id == q.id) {
            return; /* client retransmission while we are still waiting */
        }
        if (!e->used && !p) {
            p = e;
        }
    }
    if (!p) {
        qlog_count_event(2); /* overload: drop, the client will retry */
        return;
    }
    memset(p, 0, offsetof(pending_t, inline_q));
    p->query = len <= PEND_INLINE ? p->inline_q : malloc(len);
    if (!p->query) {
        qlog_count_event(2);
        return;
    }
    memcpy(p->query, pkt, len);
    p->qlen = (uint16_t)len;
    p->q_end = q.q_end;
    p->client_id = q.id;
    p->client_ip = cip;
    p->client_port = from->sin_port;
    p->client_limit = q.has_edns ? q.edns_size : 512;
    p->pflags = pflags;
    p->start_ms = t0;
    if (q.has_edns && q.edns_size > EH_DNS_MAX_UDP) {
        dns_set_edns_size(p->query, q.opt_off, EH_DNS_MAX_UDP);
    }
    p->up_id = unique_up_id();
    dns_wr16(p->query, p->up_id);
    p->used = true;
    int idx = pick_upstream(c, 0);
    if (idx < 0) {
        pend_fail(c, p);
        return;
    }
    s_since_rotate++;
    if (!pend_send(c, p, idx) && !pend_retry(c, p)) {
        pend_fail(c, p);
    }
}

static void handle_upstream(const dns_engine_cfg_t *c, uint8_t *buf, size_t len, const struct sockaddr_in *from)
{
    if (len < DNS_HDR_LEN || !(buf[2] & 0x80)) {
        return;
    }
    uint16_t id = dns_rd16(buf);
    pending_t *p = NULL;
    for (int i = 0; i < EH_DNS_MAX_PENDING; i++) {
        if (s_pend[i].used && s_pend[i].up_id == id) {
            p = &s_pend[i];
            break;
        }
    }
    if (!p) {
        return; /* late answer or spoofing attempt */
    }
    int ui = -1;
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        if ((p->tried & (1u << i)) && c->upstream[i].ip == from->sin_addr.s_addr &&
            htons(c->upstream[i].port ? c->upstream[i].port : 53) == from->sin_port) {
            ui = i;
            break;
        }
    }
    if (ui < 0 || !dns_same_question(buf, len, p->query, p->qlen, p->q_end)) {
        return;
    }
    uint8_t rcode = buf[3] & DNS_F_RCODE;
    if (rcode == DNS_RCODE_SERVFAIL || rcode == DNS_RCODE_REFUSED) {
        up_event(ui, 3, 0);
        if (pend_retry(c, p)) {
            return;
        }
    } else {
        up_event(ui, 1, elapsed_ms(p->sent_ms));
    }
    dns_query_t q;
    dns_parse_query(p->query, p->qlen, &q);
    q.id = p->client_id;
    qstatus_t st;
    size_t olen;
    const uint8_t *r = process_answer(c, p->query, &q, buf, len, s_tx, EH_DNS_RX_BUF, p->pflags, &st, &olen);
    if (rcode == DNS_RCODE_SERVFAIL || rcode == DNS_RCODE_REFUSED) {
        st = QS_SERVFAIL;
    }
    pend_finish(p, r, olen, &q, st);
}

static void check_timeouts(const dns_engine_cfg_t *c)
{
    int64_t now = plat_ms();
    for (int i = 0; i < EH_DNS_MAX_PENDING; i++) {
        pending_t *p = &s_pend[i];
        if (!p->used || now - p->sent_ms < (int64_t)c->upstream_timeout_ms) {
            continue;
        }
        up_event(p->cur, 2, 0);
        qlog_count_event(1);
        if (!pend_retry(c, p)) {
            pend_fail(c, p);
        }
    }
}

static void maybe_rotate(void)
{
    /* New source port now and then (makes blind spoofing harder). */
    if (s_since_rotate < ROTATE_AFTER || dns_engine_pending() != 0) {
        return;
    }
    int s = make_udp(0);
    if (s >= 0) {
        close(s_upsock);
        s_upsock = s;
        s_since_rotate = 0;
    }
}

static void udp_task(void *arg)
{
    (void)arg;
    plat_wdt_add_self();
    dns_engine_cfg_t cfg;
    uint32_t ver = 0;
    cfg_snapshot(&cfg, &ver);
    uint32_t rv = rules_version(), gv = gravity_version();
    bool bl = dns_engine_blocking(NULL);
    PLOGI(TAG, "UDP DNS listening on port %u", (unsigned)s_port);
    for (;;) {
        s_heartbeat++;
        plat_wdt_feed();
        cfg_snapshot(&cfg, &ver);
        uint32_t r = rules_version(), g = gravity_version();
        bool b = dns_engine_blocking(NULL);
        if (r != rv || g != gv || b != bl) {
            cache_flush();
            rv = r;
            gv = g;
            bl = b;
        }
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s_udp, &rf);
        FD_SET(s_upsock, &rf);
        int maxfd = s_udp > s_upsock ? s_udp : s_upsock;
        struct timeval tv = {0, 100 * 1000};
        int n = select(maxfd + 1, &rf, NULL, NULL, &tv);
        if (n < 0) {
            if (errno != EINTR) {
                PLOGW(TAG, "select: errno %d", errno);
                plat_sleep_ms(100);
            }
        } else if (n > 0) {
            struct sockaddr_in from;
            socklen_t fl;
            if (FD_ISSET(s_upsock, &rf)) {
                for (int k = 0; k < 16; k++) {
                    fl = sizeof(from);
                    ssize_t len = recvfrom(s_upsock, s_rx, EH_DNS_RX_BUF, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                    if (len <= 0) {
                        break;
                    }
                    handle_upstream(&cfg, s_rx, (size_t)len, &from);
                }
            }
            if (FD_ISSET(s_udp, &rf)) {
                for (int k = 0; k < 16; k++) {
                    fl = sizeof(from);
                    ssize_t len = recvfrom(s_udp, s_rx, EH_DNS_RX_BUF, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
                    if (len <= 0) {
                        break;
                    }
                    handle_client(&cfg, s_rx, (size_t)len, &from);
                }
            }
        }
        check_timeouts(&cfg);
        maybe_rotate();
    }
}

/* ---- TCP ------------------------------------------------------------- */

/* Wait until fd is readable / writable (or failed); false at the deadline. */
static bool tcp_wait(int fd, bool wr, int64_t deadline)
{
    for (;;) {
        plat_wdt_feed();
        int64_t left = deadline - plat_ms();
        if (left <= 0) {
            return false;
        }
        if (left > TCP_WAIT_SLICE_MS) {
            left = TCP_WAIT_SLICE_MS;
        }
        fd_set f;
        FD_ZERO(&f);
        FD_SET(fd, &f);
        struct timeval tv = {0, (int)left * 1000};
        int n = select(fd + 1, wr ? NULL : &f, wr ? &f : NULL, NULL, &tv);
        if (n > 0) {
            return true;
        }
        if (n < 0 && errno != EINTR) {
            return false;
        }
    }
}

static bool would_block(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool io_full(int fd, void *buf, size_t len, bool rd, int64_t deadline)
{
    uint8_t *p = buf;
    while (len) {
        if (!tcp_wait(fd, !rd, deadline)) {
            return false;
        }
        ssize_t n = rd ? recv(fd, p, len, MSG_DONTWAIT) : send(fd, p, len, MSG_DONTWAIT);
        if (n < 0 && would_block()) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        p += n;
        len -= (size_t)n;
    }
    return true;
}

static bool send_frame(int fd, const uint8_t *buf, size_t len, int64_t deadline)
{
    uint8_t l[2];
    dns_wr16(l, (uint16_t)len);
    return io_full(fd, l, 2, false, deadline) && io_full(fd, (void *)buf, len, false, deadline);
}

/* lwIP's close() waits up to 20 s for memory for the FIN, longer than the
 * watchdog allows, unless the socket has a send timeout. */
static void bound_close(int fd)
{
    struct timeval tv = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int tcp_connect(uint32_t ip, uint16_t port, int64_t deadline)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        return -1;
    }
    bound_close(s);
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port ? port : 53);
    a.sin_addr.s_addr = ip;
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        int err = 0;
        socklen_t el = sizeof(err);
        if (errno != EINPROGRESS || !tcp_wait(s, true, deadline) ||
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
            close(s);
            return -1;
        }
    }
    return s;
}

/* Results of tcp_forward besides a length. */
#define TCP_RELAYED SIZE_MAX      /* too big to inspect, already sent to the client */
#define TCP_BROKEN (SIZE_MAX - 1) /* the same, but cut off: the connection is unusable */

/*
 * Forward over TCP.  Returns response length in resp, 0 on failure, or one of
 * the codes above.  All attempts together take at most TCP_FORWARD_MS; every
 * upstream gets an equal share of what is left, so that dead ones leave time
 * for the others.
 */
static size_t tcp_forward(const dns_engine_cfg_t *c, const uint8_t *query, size_t qlen, uint8_t *resp, size_t cap,
                          int client)
{
    uint8_t tried = 0;
    int64_t end = plat_ms() + TCP_FORWARD_MS;
    int left = 0;
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        left += up_usable(c, i);
    }
    if (left > MAX_ATTEMPTS) {
        left = MAX_ATTEMPTS;
    }
    for (; left > 0; left--) {
        int idx = pick_upstream(c, tried);
        if (idx < 0 || (tried & (1u << idx))) {
            break;
        }
        tried |= (uint8_t)(1u << idx);
        up_event(idx, 0, 0);
        int64_t t0 = plat_ms();
        int64_t dl = t0 + (end - t0) / left;
        int64_t conn_dl = t0 + (int64_t)c->upstream_timeout_ms * 2;
        int s = tcp_connect(c->upstream[idx].ip, c->upstream[idx].port, conn_dl < dl ? conn_dl : dl);
        if (s < 0) {
            up_event(idx, 2, 0);
            continue;
        }
        uint8_t l[2];
        bool ok = send_frame(s, query, qlen, dl) && io_full(s, l, 2, true, dl);
        size_t rlen = ok ? dns_rd16(l) : 0;
        if (ok && rlen >= DNS_HDR_LEN && rlen <= cap) {
            ok = io_full(s, resp, rlen, true, dl);
            close(s);
            if (ok) { /* question is verified by the caller */
                up_event(idx, 1, elapsed_ms(t0));
                return rlen;
            }
        } else if (ok && rlen > cap) {
            /* Too big to inspect: relay as is. */
            uint8_t chunk[256];
            bool rel = io_full(client, l, 2, false, end);
            size_t todo = rlen;
            while (rel && todo) {
                size_t n = todo < sizeof(chunk) ? todo : sizeof(chunk);
                rel = io_full(s, chunk, n, true, end) && io_full(client, chunk, n, false, end);
                todo -= n;
            }
            close(s);
            up_event(idx, 1, elapsed_ms(t0));
            return rel ? TCP_RELAYED : TCP_BROKEN;
        } else {
            close(s);
        }
        up_event(idx, 2, 0);
    }
    return 0;
}

/* Answer one query.  Returns false if the connection has to be closed. */
static bool tcp_serve(const dns_engine_cfg_t *cfg, int fd, uint32_t cip, const uint8_t *qbuf, size_t qlen)
{
    const size_t out_cap = EH_DNS_MAX_QUERY + 256;
    uint8_t *resp = malloc(TCP_RESP_CAP);
    uint8_t *out = malloc(out_cap);
    bool keep = false;
    if (!resp || !out) {
        goto done;
    }
    qlog_count_event(3);
    int64_t t0 = plat_ms();
    dns_query_t q;
    size_t olen;
    qstatus_t st;
    uint8_t pflags;
    const uint8_t *r = out;
    act_t act = evaluate(cfg, qbuf, qlen, cip, &q, out, out_cap, &olen, &st, &pflags);
    if (act == ACT_DROP) {
        goto done;
    }
    if (act != ACT_REPLY) {
        size_t rlen = tcp_forward(cfg, qbuf, qlen, resp, TCP_RESP_CAP, fd);
        if (rlen == TCP_RELAYED || rlen == TCP_BROKEN) {
            qlog_add(cip, q.name, q.qtype, QS_FORWARDED, elapsed_ms(t0));
            keep = rlen == TCP_RELAYED;
            goto done;
        }
        if (rlen && dns_same_question(resp, rlen, qbuf, qlen, q.q_end)) {
            r = process_answer(cfg, qbuf, &q, resp, rlen, out, out_cap, pflags, &st, &olen);
        } else {
            uint8_t ef = 0;
            olen = (cfg->serve_stale && cfg->cache_enabled) ? cache_get(qbuf, &q, out, out_cap, true, &ef) : 0;
            st = olen ? QS_STALE : QS_SERVFAIL;
            if (!olen) {
                olen = reply_simple(cfg, qbuf, &q, out, out_cap, DNS_RCODE_SERVFAIL, false);
            }
        }
    }
    qlog_add(cip, q.name, q.qtype, st, elapsed_ms(t0));
    keep = send_frame(fd, r, olen, plat_ms() + TCP_SEND_MS);
done:
    free(resp);
    free(out);
    return keep;
}

typedef struct {
    int fd;
    uint32_t ip;
    int64_t since; /* accepted, or last query answered */
    uint16_t got;  /* bytes in buf */
    uint8_t queries;
    uint8_t buf[2 + EH_DNS_MAX_QUERY]; /* length prefix + query */
} tcp_client_t;

static tcp_client_t *tcp_client_new(int fd, uint32_t ip)
{
    tcp_client_t *t = malloc(sizeof(*t));
    if (!t) {
        close(fd);
        return NULL;
    }
    t->fd = fd;
    t->ip = ip;
    t->since = plat_ms();
    t->got = 0;
    t->queries = 0;
    return t;
}

static void tcp_client_drop(tcp_client_t **t)
{
    close((*t)->fd);
    free(*t);
    *t = NULL;
}

/* Take what has arrived, without waiting; answer the query once it is complete
 * (one per call, so that the clients take turns).  False: close. */
static bool tcp_client_read(const dns_engine_cfg_t *cfg, tcp_client_t *t)
{
    for (;;) {
        size_t want = 2;
        if (t->got >= 2) {
            size_t qlen = dns_rd16(t->buf);
            if (qlen < DNS_HDR_LEN || qlen > EH_DNS_MAX_QUERY) {
                return false;
            }
            want += qlen;
            if (t->got == want) {
                if (!tcp_serve(cfg, t->fd, t->ip, t->buf + 2, qlen) || ++t->queries >= TCP_MAX_QUERIES) {
                    return false;
                }
                t->got = 0;
                t->since = plat_ms();
                return true;
            }
        }
        ssize_t n = recv(t->fd, t->buf + t->got, want - t->got, MSG_DONTWAIT);
        if (n < 0 && would_block()) {
            return true;
        }
        if (n <= 0) {
            return false;
        }
        t->got = (uint16_t)(t->got + n);
    }
}

/*
 * A few connections are read in parallel, so that a slow or silent client does
 * not keep the others out; the queries are answered one after another.
 */
static void tcp_task(void *arg)
{
    (void)arg;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(ls, 2) != 0) {
        PLOGE(TAG, "TCP listen failed (errno %d)", errno);
        if (ls >= 0) {
            close(ls);
        }
        plat_wdt_remove_self();
        return;
    }
    PLOGI(TAG, "TCP DNS listening on port %u", (unsigned)s_port);
    dns_engine_cfg_t cfg;
    uint32_t ver = 0;
    tcp_client_t *cl[TCP_CLIENTS] = {0};
    plat_wdt_add_self();
    for (;;) {
        plat_wdt_feed();
        fd_set rf;
        FD_ZERO(&rf);
        int maxfd = ls;
        int slot = 0; /* for the next client: a free one, else the longest idle */
        for (int i = 0; i < TCP_CLIENTS; i++) {
            if (cl[i]) {
                FD_SET(cl[i]->fd, &rf);
                maxfd = cl[i]->fd > maxfd ? cl[i]->fd : maxfd;
            }
            if (cl[slot] && (!cl[i] || cl[i]->since < cl[slot]->since)) {
                slot = i;
            }
        }
        if (!cl[slot] || plat_ms() - cl[slot]->since >= TCP_EVICT_MS) {
            FD_SET(ls, &rf); /* otherwise it waits in the backlog */
        }
        struct timeval tv = {0, 200 * 1000};
        int n = select(maxfd + 1, &rf, NULL, NULL, &tv);
        if (n < 0) {
            plat_sleep_ms(50);
            continue;
        }
        /* Before anything is answered: that can take seconds, and the others
         * must not be blamed for it. */
        int64_t now = plat_ms();
        cfg_snapshot(&cfg, &ver);
        for (int i = 0; i < TCP_CLIENTS; i++) {
            if (!cl[i]) {
                continue;
            }
            int64_t since = cl[i]->since;
            bool keep = n == 0 || !FD_ISSET(cl[i]->fd, &rf) || tcp_client_read(&cfg, cl[i]);
            if (!keep || (cl[i]->since == since && now - since >= TCP_QUERY_MS)) {
                tcp_client_drop(&cl[i]);
            }
        }
        if (n == 0 || !FD_ISSET(ls, &rf) || (cl[slot] && now - cl[slot]->since < TCP_EVICT_MS)) {
            continue; /* (the last: the client in this slot was answered just now) */
        }
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        int fd = accept(ls, (struct sockaddr *)&from, &fl);
        if (fd < 0) {
            plat_sleep_ms(50);
            continue;
        }
        bound_close(fd);
        if (!cfg.tcp_enabled || (cfg.local_only && !dns_engine_is_local(from.sin_addr.s_addr))) {
            close(fd);
            continue;
        }
        if (cl[slot]) {
            tcp_client_drop(&cl[slot]);
        }
        cl[slot] = tcp_client_new(fd, from.sin_addr.s_addr);
    }
}

/* ---- start --------------------------------------------------------------- */

bool dns_engine_start(uint16_t port)
{
    ensure_locks();
    if (s_running) {
        return true;
    }
    s_port = port;
    s_pend = calloc(EH_DNS_MAX_PENDING, sizeof(pending_t));
    s_rx = malloc(EH_DNS_RX_BUF);
    s_tx = malloc(EH_DNS_RX_BUF);
    if (!s_pend || !s_rx || !s_tx) {
        PLOGE(TAG, "out of memory");
        return false;
    }
    s_udp = make_udp(port);
#ifndef ESP_PLATFORM
    s_udp_for_test = s_udp;
#endif
    s_upsock = make_udp(0);
    if (s_udp < 0 || s_upsock < 0) {
        PLOGE(TAG, "cannot bind UDP port %u (errno %d)", (unsigned)port, errno);
        return false;
    }
    if (!plat_task_create(udp_task, "dns_udp", 6144, NULL, 6)) {
        return false;
    }
    if (!plat_task_create(tcp_task, "dns_tcp", 4096, NULL, 5)) {
        PLOGW(TAG, "TCP task not started");
    }
    s_running = true;
    return true;
}

qstatus_t dns_engine_check(const char *domain, char *why, size_t cap)
{
    char norm[DOMAIN_KEY_BUF];
    bool wc;
    int n = domain_normalize(domain, strlen(domain), norm, &wc);
    if (n < 0) {
        snprintf(why, cap, "invalid domain");
        return QS_INVALID;
    }
    char key[DOMAIN_KEY_BUF];
    size_t kl = domain_to_key(norm, (size_t)n, false, key);
    rule_verdict_t v = rules_match(key, kl);
    bool g = gravity_match(key, kl);
    bool blocking = dns_engine_blocking(NULL);
    if (v == RULE_DENY) {
        snprintf(why, cap, "user blacklist%s", blocking ? "" : " (blocking paused)");
        return blocking ? QS_BLOCKED_USER : QS_FORWARDED;
    }
    if (v == RULE_ALLOW) {
        snprintf(why, cap, "user whitelist%s", g ? " (overrides blocklist match)" : "");
        return QS_ALLOWED;
    }
    if (g) {
        snprintf(why, cap, "blocklist%s", blocking ? "" : " (blocking paused)");
        return blocking ? QS_BLOCKED : QS_FORWARDED;
    }
    snprintf(why, cap, "not listed");
    return QS_FORWARDED;
}
