/* test_dns.c - dns_msg, rules, cache tests and a parser fuzz loop. */
#include <pthread.h>
#include <unistd.h>

#include <stdint.h>

#include "dns_cache.h"
#include "dns_msg.h"
#include "domain.h"
#include "plat.h"
#include "rules.h"
#include "test.h"

#include "test_util.h"

static bool find_cname_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    if (rr->type == DNS_T_CNAME) {
        char *out = ctx;
        dns_read_name(pkt, len, rr->rdata_off, out, NULL, NULL);
        return false;
    }
    return true;
}

void test_dns_msg(void)
{
    uint8_t q[512], r[1500];
    dns_query_t pq;
    size_t ql = mk_query(q, 0x1234, "WWW.Example.COM", DNS_T_A, true, 4096);
    CHECK_EQ_INT(dns_parse_query(q, ql, &pq), 0);
    CHECK_EQ_STR(pq.name, "www.example.com");
    CHECK(pq.name_plain);
    CHECK_EQ_INT(pq.nlabels, 3);
    CHECK(pq.has_edns);
    CHECK(pq.edns_do);
    CHECK_EQ_INT(pq.edns_size, 4096);
    CHECK_EQ_INT(pq.qtype, DNS_T_A);
    CHECK_EQ_INT(pq.q_end, 12 + 17 + 4);

    /* response flag set -> drop */
    q[2] |= 0x80;
    CHECK_EQ_INT(dns_parse_query(q, ql, &pq), -1);
    q[2] &= 0x7F;
    /* opcode != 0 -> NOTIMP */
    q[2] |= 0x10;
    CHECK_EQ_INT(dns_parse_query(q, ql, &pq), DNS_RCODE_NOTIMP);
    q[2] &= ~0x10;
    /* truncated packet -> FORMERR */
    CHECK_EQ_INT(dns_parse_query(q, 20, &pq), DNS_RCODE_FORMERR);
    /* compression pointer in question -> FORMERR */
    uint8_t bad[64];
    memcpy(bad, q, 12);
    dns_wr16(bad + 10, 0);
    bad[12] = 0xC0;
    bad[13] = 0x0C;
    CHECK_EQ_INT(dns_parse_query(bad, 18, &pq), DNS_RCODE_FORMERR);
    /* qdcount 2 */
    memcpy(bad, q, 12);
    dns_wr16(bad + 4, 2);
    CHECK_EQ_INT(dns_parse_query(bad, 12, &pq), DNS_RCODE_FORMERR);

    /* blocked-style reply */
    ql = mk_query(q, 0xBEEF, "ads.example.com", DNS_T_AAAA, false, 0);
    CHECK_EQ_INT(dns_parse_query(q, ql, &pq), 0);
    size_t n = dns_reply_init(q, &pq, r, sizeof(r), 0);
    uint8_t ip6[16] = {0};
    n = dns_add_answer(r, n, sizeof(r), DNS_T_AAAA, 2, ip6, 16);
    CHECK(n == ql + 12 + 16);
    CHECK_EQ_INT(dns_rd16(r), 0xBEEF);
    CHECK_EQ_INT(dns_rd16(r + 2), DNS_F_QR | DNS_F_RA | DNS_F_RD);
    CHECK_EQ_INT(dns_rd16(r + 6), 1);
    CHECK_EQ_INT(dns_walk(r, n, NULL, NULL), 0);
    n = dns_add_soa(r, n, sizeof(r), "esphole", 2);
    n = dns_add_opt(r, n, sizeof(r), 1232, false, DNS_EDE_BLOCKED, "Blocked");
    CHECK(n > 0);
    CHECK_EQ_INT(dns_walk(r, n, NULL, NULL), 0);
    CHECK_EQ_INT(dns_rd16(r + 8), 1);
    CHECK_EQ_INT(dns_rd16(r + 10), 1);

    /* CNAME response: name decompression, TTL, adjust */
    ql = mk_query(q, 7, "www.example.com", DNS_T_A, false, 0);
    size_t rl = mk_cname_resp(r, q, ql, 300, 60);
    CHECK_EQ_INT(dns_walk(r, rl, NULL, NULL), 0);
    char tgt[256] = "";
    dns_walk(r, rl, find_cname_cb, tgt);
    CHECK_EQ_STR(tgt, "cdn.tracker.net");
    uint32_t ttl = 0;
    CHECK(dns_cache_ttl(r, rl, &ttl));
    CHECK_EQ_INT(ttl, 60);
    dns_ttl_adjust(r, rl, 50, 0);
    CHECK(dns_cache_ttl(r, rl, &ttl));
    CHECK_EQ_INT(ttl, 10);
    CHECK(dns_same_question(r, rl, q, ql, ql));

    /* pointer loop must be rejected */
    uint8_t loop[40] = {0};
    dns_wr16(loop + 4, 1);
    loop[12] = 0xC0;
    loop[13] = 12; /* points to itself */
    char nm[256];
    CHECK(dns_read_name(loop, 20, 12, nm, NULL, NULL) < 0);

    /* NXDOMAIN with SOA -> negative TTL = min(soa ttl, minimum) */
    ql = mk_query(q, 9, "nx.example.com", DNS_T_A, false, 0);
    n = dns_reply_init(q, &pq, r, sizeof(r), DNS_RCODE_NXDOMAIN);
    dns_parse_query(q, ql, &pq);
    n = dns_reply_init(q, &pq, r, sizeof(r), DNS_RCODE_NXDOMAIN);
    n = dns_add_soa(r, n, sizeof(r), "esphole", 900);
    CHECK(dns_cache_ttl(r, n, &ttl));
    CHECK_EQ_INT(ttl, 900);
}

void test_rules(void)
{
    rules_init();
    CHECK_EQ_INT(rules_add(RULES_DENY, "*.example.com", 13), 0);
    CHECK_EQ_INT(rules_add(RULES_DENY, "*.example.com", 13), 1);
    CHECK_EQ_INT(rules_add(RULES_ALLOW, "good.example.com", 16), 0);
    CHECK_EQ_INT(rules_add(RULES_ALLOW, "*.safe.org", 10), 0);
    CHECK_EQ_INT(rules_add(RULES_DENY, "bad.safe.org", 12), 0);
    CHECK_EQ_INT(rules_add(RULES_DENY, "not valid", 9), -1);
    char key[DOMAIN_KEY_BUF];
#define VERDICT(d) rules_match(key, domain_to_key(d, strlen(d), false, key))
    CHECK_EQ_INT(VERDICT("example.com"), RULE_DENY);         /* wildcard covers apex */
    CHECK_EQ_INT(VERDICT("x.y.example.com"), RULE_DENY);
    CHECK_EQ_INT(VERDICT("good.example.com"), RULE_ALLOW);   /* exact allow beats wildcard deny */
    CHECK_EQ_INT(VERDICT("sub.good.example.com"), RULE_DENY);/* exact allow does not cover subs */
    CHECK_EQ_INT(VERDICT("www.safe.org"), RULE_ALLOW);
    CHECK_EQ_INT(VERDICT("bad.safe.org"), RULE_DENY);        /* exact deny beats wildcard allow */
    CHECK_EQ_INT(VERDICT("other.net"), RULE_NONE);
    /* equal specificity: whitelist wins */
    rules_add(RULES_ALLOW, "tie.net", 7);
    rules_add(RULES_DENY, "tie.net", 7);
    CHECK_EQ_INT(VERDICT("tie.net"), RULE_ALLOW);
    char buf[512];
    rules_export(RULES_DENY, buf, sizeof(buf));
    CHECK(strstr(buf, "*.example.com\n") != NULL);
    CHECK_EQ_INT(rules_remove(RULES_DENY, "*.example.com", 13), 0);
    CHECK_EQ_INT(VERDICT("x.example.com"), RULE_NONE);
    uint32_t inv = 0;
    CHECK_EQ_INT(rules_set_text(RULES_DENY, "a.com\n # c\n*.b.org\nbad name\n", 26, &inv), 2);
    CHECK_EQ_INT(inv, 1);
    CHECK_EQ_INT(VERDICT("q.b.org"), RULE_DENY);
    rules_clear(RULES_DENY);
    rules_clear(RULES_ALLOW);
}

typedef struct {
    volatile int stop;
    uint32_t hits;
} cache_reader_t;

/* Plays the DNS task: hammers the cache while it is suspended / resumed. */
static void *cache_reader(void *arg)
{
    cache_reader_t *c = arg;
    uint8_t q[512], r[600], out[600];
    dns_query_t pq;
    size_t ql = mk_query(q, 9, "race.example.com", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    size_t rl = mk_cname_resp(r, q, ql, 300, 60);
    while (!c->stop) {
        uint8_t ef;
        cache_put(q, &pq, r, rl, 60, 0);
        c->hits += cache_get(q, &pq, out, sizeof(out), false, &ef) == rl;
    }
    return NULL;
}

static void test_cache_suspend(void)
{
    uint8_t q[512], r[600], out[600];
    dns_query_t pq;
    uint8_t ef = 0;
    cache_stats_t a, b;
    size_t ql = mk_query(q, 1, "suspend.example.com", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    size_t rl = mk_cname_resp(r, q, ql, 300, 60);
    CHECK(cache_init());
    cache_put(q, &pq, r, rl, 60, 0);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), rl);
    cache_get_stats(&a);
    cache_suspend();
    cache_suspend(); /* idempotent */
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), true, &ef), 0);
    cache_put(q, &pq, r, rl, 60, 0); /* dropped */
    cache_flush();
    cache_get_stats(&b);
    CHECK_EQ_INT(b.used, 0);
    CHECK_EQ_INT(b.inserts, a.inserts);
    CHECK_EQ_INT(b.misses, a.misses + 1);
    CHECK(cache_resume());
    CHECK(cache_resume()); /* no-op when active */
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0); /* starts empty */
    cache_put(q, &pq, r, rl, 60, 0);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), rl);
    CHECK(cache_resume()); /* must not drop entries */
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), rl);
    cache_get_stats(&b);
    CHECK_EQ_INT(b.capacity, a.capacity);
    CHECK_EQ_INT(b.bytes, a.bytes);

    cache_reader_t rd = {0};
    pthread_t th;
    CHECK_EQ_INT(pthread_create(&th, NULL, cache_reader, &rd), 0);
    for (int i = 0; i < 300; i++) {
        cache_suspend();
        usleep(50);
        CHECK(cache_resume());
        usleep(50);
    }
    rd.stop = 1;
    pthread_join(th, NULL);
    CHECK(rd.hits > 0);
    cache_flush();
}

void test_cache(void)
{
    test_cache_suspend();
    CHECK(cache_init());
    uint8_t q[512], r[600], out[600];
    dns_query_t pq;
    size_t ql = mk_query(q, 1, "www.example.com", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    size_t rl = mk_cname_resp(r, q, ql, 300, 60);
    uint8_t ef = 0;
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0);
    cache_put(q, &pq, r, rl, 60, 0);
    /* same name in different case and new id hits, echoing the client's spelling */
    ql = mk_query(q, 0x4242, "WWW.example.COM", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    size_t n = cache_get(q, &pq, out, sizeof(out), false, &ef);
    CHECK_EQ_INT(n, rl);
    CHECK_EQ_INT(dns_rd16(out), 0x4242);
    CHECK(memcmp(out + 12, q + 12, ql - 12) == 0);
    /* different type misses */
    ql = mk_query(q, 2, "www.example.com", DNS_T_AAAA, false, 0);
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0);
    /* EDNS query does not get the non-EDNS entry */
    ql = mk_query(q, 2, "www.example.com", DNS_T_A, true, 1232);
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0);
    /* fill the cache well beyond capacity: must not crash, used <= capacity */
    char name[64];
    for (int i = 0; i < 2000; i++) {
        snprintf(name, sizeof(name), "h%d.example.org", i);
        ql = mk_query(q, 3, name, DNS_T_A, false, 0);
        dns_parse_query(q, ql, &pq);
        rl = mk_cname_resp(r, q, ql, 100, 100);
        cache_put(q, &pq, r, rl, 100, (uint8_t)(i & 1));
    }
    cache_stats_t st;
    cache_get_stats(&st);
    CHECK(st.used <= st.capacity);
    CHECK(st.evictions > 0);
    cache_flush();
    cache_get_stats(&st);
    CHECK_EQ_INT(st.used, 0);
}

static uint32_t xs = 2463534242u;
static uint32_t rnd(void)
{
    xs ^= xs << 13;
    xs ^= xs >> 17;
    xs ^= xs << 5;
    return xs;
}

static bool nop_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    char name[256];
    (void)ctx;
    dns_read_name(pkt, len, rr->name_off, name, NULL, NULL);
    if (rr->type == DNS_T_CNAME) {
        dns_read_name(pkt, len, rr->rdata_off, name, NULL, NULL);
    }
    return true;
}

void test_fuzz(void)
{
    /* Mutate valid packets and random bytes; ASan/UBSan catch memory errors. */
    uint8_t base[600], pkt[600], out[1500];
    size_t bl = mk_query(base, 1, "www.example.com", DNS_T_A, true, 1232);
    uint8_t q2[512];
    size_t q2l = mk_query(q2, 1, "www.example.com", DNS_T_A, false, 0);
    uint8_t resp[600];
    size_t rl = mk_cname_resp(resp, q2, q2l, 300, 60);
    for (int it = 0; it < 200000; it++) {
        const uint8_t *src = (it & 1) ? resp : base;
        size_t len = (it & 1) ? rl : bl;
        memcpy(pkt, src, len);
        int muts = 1 + (int)(rnd() % 4);
        for (int m = 0; m < muts; m++) {
            pkt[rnd() % len] = (uint8_t)rnd();
        }
        if (rnd() % 8 == 0) {
            len = rnd() % (len + 1);
        }
        if (rnd() % 16 == 0) {
            len = rnd() % sizeof(pkt);
            for (size_t i = 0; i < len; i++) {
                pkt[i] = (uint8_t)rnd();
            }
        }
        dns_query_t q;
        if (dns_parse_query(pkt, len, &q) == 0) {
            size_t n = dns_reply_init(pkt, &q, out, sizeof(out), 0);
            uint32_t z = 0;
            n = dns_add_answer(out, n, sizeof(out), DNS_T_A, 1, &z, 4);
            (void)n;
        }
        dns_walk(pkt, len, nop_cb, NULL);
        uint32_t ttl;
        dns_cache_ttl(pkt, len, &ttl);
        dns_ttl_adjust(pkt, len, 5, 0);
    }
    CHECK(1);
}
