/* test_edges.c - edge cases of the core modules that the main tests do not
 * reach: parser corner cases, rule list limits, cache classes and flags,
 * message builder capacity limits, database error paths. */
#include "bldb.h"
#include "dns_cache.h"
#include "dns_msg.h"
#include "domain.h"
#include "plat_host.h"
#include "rules.h"
#include "slot_mem.h"
#include "test.h"
#include "test_util.h"

typedef struct {
    int n;
    char last[DOMAIN_KEY_BUF];
    int fail_at; /* emit returns an error on this call (1-based), 0 never */
} cnt_t;

static int cnt_emit(void *ctx, const char *key, size_t len)
{
    cnt_t *c = ctx;
    c->n++;
    memcpy(c->last, key, len);
    c->last[len] = 0;
    return c->fail_at && c->n == c->fail_at ? -42 : 0;
}

static list_stats_t parse_st(const char *text, list_fmt_t fmt, bool wild, cnt_t *c)
{
    list_parser_t *p = calloc(1, sizeof(*p));
    list_parser_init(p, fmt, wild, cnt_emit, c);
    list_parser_feed(p, text, strlen(text));
    list_parser_finish(p);
    list_stats_t st = p->st;
    free(p);
    return st;
}

static void edges_domain(void)
{
    char out[DOMAIN_KEY_BUF];
    bool wc;
    /* surrounding blanks, leading dot = wildcard, trailing dot */
    CHECK_EQ_INT(domain_normalize("  .Example.org.  ", 17, out, &wc), 11);
    CHECK_EQ_STR(out, "example.org");
    CHECK(wc);
    CHECK_EQ_INT(domain_normalize("", 0, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("   ", 3, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize(".", 1, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("*.", 2, out, &wc), -1);
    /* permissive like real resolvers: '-' at label edges and '_' pass, so
     * such list entries still block */
    CHECK_EQ_INT(domain_normalize("-a.com", 6, out, &wc), 6);
    CHECK_EQ_INT(domain_normalize("a-.com", 6, out, &wc), 6);
    CHECK_EQ_INT(domain_normalize("a.-com", 6, out, &wc), 6);
    CHECK_EQ_INT(domain_normalize("a.b*c.com", 9, out, &wc), -1);
    CHECK_EQ_INT(domain_normalize("xn--80ak6aa92e.com", 18, out, &wc), 18); /* punycode */
    /* 254+ characters */
    char longd[400];
    size_t o = 0;
    for (int i = 0; i < 5; i++) {
        memset(longd + o, 'a' + i, 60);
        o += 60;
        longd[o++] = '.';
    }
    memcpy(longd + o, "com", 4);
    CHECK_EQ_INT(domain_normalize(longd, strlen(longd), out, &wc), -1);
    /* exactly 253 characters is accepted */
    o = 0;
    for (int i = 0; i < 4; i++) {
        memset(longd + o, 'a' + i, 62);
        o += 62;
        longd[o++] = '.';
    }
    memcpy(longd + o, "a", 2); /* 4*63 + 1 = 253 */
    CHECK_EQ_INT(domain_normalize(longd, strlen(longd), out, &wc), 253);

    CHECK_EQ_INT(domain_rule_to_key("not valid", 9, out), -1);
    CHECK(!domain_looks_like_ip("", 0));
    CHECK(domain_looks_like_ip("fe80::1%lo0", 11));
    CHECK(!domain_looks_like_ip("abc%x", 5));
    CHECK(!domain_looks_like_ip("1.2.3.a", 7));
    CHECK(!domain_looks_like_ip("g.1.2.3", 7));

    cnt_t c = {0};
    list_stats_t st;
    /* adblock: URL patterns and modifiers are ignored, $important kept */
    st = parse_st("||ads.example.com^$important\n"
                  "||ads.example.com/path^\n"
                  "||*.example.com^\n"
                  "||x.example.com^$domain=foo.com\n"
                  "!comment\n"
                  "[Adblock Plus 2.0]\n"
                  "example.com#@#.x\n"
                  "example.com#?#.x\n"
                  "example.com#$#.x\n",
                  LIST_FMT_AUTO, false, &c);
    CHECK_EQ_INT(st.valid, 1);
    CHECK_EQ_STR(c.last, "com.example.ads.");
    CHECK_EQ_INT(st.ignored, 8);
    /* adblock-only format: plain domains accepted, other syntax ignored */
    c.n = 0;
    st = parse_st("plain.example.com\nfoo$bar\n||ok.example.com^\n", LIST_FMT_ADBLOCK, false, &c);
    CHECK_EQ_INT(st.valid, 2);
    CHECK_EQ_INT(st.ignored, 1);
    /* hosts format: adblock lines and single domains are invalid */
    c.n = 0;
    st = parse_st("||x.example.com^\nsingle.example.com\n0.0.0.0\n", LIST_FMT_HOSTS, false, &c);
    CHECK_EQ_INT(st.valid, 0);
    CHECK_EQ_INT(st.invalid, 3);
    /* domains format: an IP is just an invalid domain */
    c.n = 0;
    st = parse_st("0.0.0.0 x.example.com\nok.example.com\n", LIST_FMT_DOMAINS, false, &c);
    CHECK_EQ_INT(st.valid, 1);
    /* whole-list wildcard flag */
    c.n = 0;
    st = parse_st("0.0.0.0 w.example.com\n", LIST_FMT_AUTO, true, &c);
    CHECK_EQ_STR(c.last, "com.example.w.");
    /* comment-only line after a hash, hosts specials ignored */
    c.n = 0;
    st = parse_st("   # only comment\n0.0.0.0 0.0.0.0 localhost local broadcasthost ip6-localhost\n",
                  LIST_FMT_AUTO, false, &c);
    CHECK_EQ_INT(st.valid, 0);
    CHECK_EQ_INT(c.n, 0);
    /* more than 16 tokens: the rest of the line is dropped */
    c.n = 0;
    st = parse_st("0.0.0.0 a1.x.com a2.x.com a3.x.com a4.x.com a5.x.com a6.x.com a7.x.com a8.x.com a9.x.com "
                  "a10.x.com a11.x.com a12.x.com a13.x.com a14.x.com a15.x.com a16.x.com a17.x.com\n",
                  LIST_FMT_AUTO, false, &c);
    CHECK_EQ_INT(st.valid, 15);
    /* emit errors stop the parser and are returned */
    list_parser_t *p = calloc(1, sizeof(*p));
    cnt_t cf = {.fail_at = 2};
    list_parser_init(p, LIST_FMT_AUTO, false, cnt_emit, &cf);
    const char *t2 = "a.example.com\nb.example.com\nc.example.com\n";
    CHECK_EQ_INT(list_parser_feed(p, t2, strlen(t2)), -42);
    cf.n = 0;
    cf.fail_at = 2;
    list_parser_init(p, LIST_FMT_AUTO, false, cnt_emit, &cf);
    const char *t3 = "0.0.0.0 a.example.com b.example.com\n";
    CHECK_EQ_INT(list_parser_feed(p, t3, strlen(t3)), -42);
    cf.n = 0;
    cf.fail_at = 1;
    list_parser_init(p, LIST_FMT_AUTO, false, cnt_emit, &cf);
    list_parser_feed(p, "last.example.com", 16); /* no newline */
    CHECK_EQ_INT(list_parser_finish(p), -42);
    /* over-long last line without newline */
    cf.n = 0;
    cf.fail_at = 0;
    list_parser_init(p, LIST_FMT_AUTO, false, cnt_emit, &cf);
    char *big = malloc(EH_LINE_MAX + 100);
    memset(big, 'y', EH_LINE_MAX + 99);
    list_parser_feed(p, big, EH_LINE_MAX + 99);
    list_parser_finish(p);
    CHECK_EQ_INT(p->st.too_long, 1);
    free(big);
    free(p);
}

static void edges_rules(void)
{
    char buf[DOMAIN_KEY_BUF];
    rules_init();
    rules_clear(RULES_ALLOW);
    rules_clear(RULES_DENY);
    CHECK_EQ_INT(rules_count(RULES_DENY), 0);
    CHECK_EQ_INT(rules_get(RULES_DENY, 0, buf, sizeof(buf)), -1);
    uint32_t v0 = rules_version();
    CHECK_EQ_INT(rules_add(RULES_DENY, "b.example.com", 13), 0);
    CHECK_EQ_INT(rules_add(RULES_DENY, "*.a.example.com", 15), 0);
    CHECK(rules_version() != v0);
    CHECK_EQ_INT(rules_count(RULES_DENY), 2);
    /* sorted by key: "com.example.a." < "com.example.b" */
    CHECK_EQ_INT(rules_get(RULES_DENY, 0, buf, sizeof(buf)), 15);
    CHECK_EQ_STR(buf, "*.a.example.com");
    CHECK_EQ_INT(rules_get(RULES_DENY, 1, buf, sizeof(buf)), 13);
    CHECK_EQ_STR(buf, "b.example.com");
    CHECK_EQ_INT(rules_remove(RULES_DENY, "nothere.com", 11), -1);
    CHECK_EQ_INT(rules_remove(RULES_DENY, "bad rule", 8), -1);
    /* export into a too small buffer reports the needed size */
    char small[8];
    size_t need = rules_export(RULES_DENY, small, sizeof(small));
    CHECK_EQ_INT(need, 15 + 1 + 13 + 1);
    CHECK_EQ_STR(small, ""); /* whole rules only, never garbage */
    char mid[20];
    rules_export(RULES_DENY, mid, sizeof(mid));
    CHECK_EQ_STR(mid, "*.a.example.com\n");
    /* text import: commas, CR/LF, tabs, comments, wildcards */
    uint32_t inv = 9;
    CHECK_EQ_INT(rules_set_text(RULES_ALLOW, "\tx.com ,y.com\r\n#c\n\n*.z.org", 26, &inv), 3);
    CHECK_EQ_INT(inv, 0);
    CHECK_EQ_INT(rules_set_text(RULES_ALLOW, "", 0, NULL), 0);
    CHECK_EQ_INT(rules_count(RULES_ALLOW), 0);
    /* list full */
    rules_clear(RULES_DENY);
    char r[32];
    int added = 0, full = 0;
    for (int i = 0; i < EH_RULES_MAX + 5; i++) {
        int n = snprintf(r, sizeof(r), "h%d.full.test", i);
        int x = rules_add(RULES_DENY, r, (size_t)n);
        added += x == 0;
        full += x == -2;
    }
    CHECK_EQ_INT(added, EH_RULES_MAX);
    CHECK_EQ_INT(full, 5);
    /* text import beyond capacity counts the overflow as invalid */
    rules_clear(RULES_DENY);
    size_t cap = (EH_RULES_MAX + 3) * 20;
    char *txt = malloc(cap);
    size_t o = 0;
    for (int i = 0; i < EH_RULES_MAX + 3; i++) {
        o += (size_t)snprintf(txt + o, cap - o, "t%d.full.test\n", i);
    }
    inv = 0;
    CHECK_EQ_INT(rules_set_text(RULES_DENY, txt, o, &inv), EH_RULES_MAX);
    CHECK_EQ_INT(inv, 3);
    free(txt);
    rules_clear(RULES_DENY);
    /* empty key never matches */
    CHECK_EQ_INT(rules_match("", 0), RULE_NONE);
}

static void edges_cache(void)
{
    CHECK(cache_init());
    uint8_t q[512], r[600], out[600];
    dns_query_t pq;
    uint8_t ef;
    /* flags: CD and DO are part of the key */
    size_t ql = mk_query(q, 1, "flags.example", DNS_T_A, true, 1232);
    q[3] |= DNS_F_CD;
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(cache_key_flags(&pq), CACHE_KF_EDNS | CACHE_KF_DO | CACHE_KF_CD);
    size_t ql2 = mk_query(r, 1, "flags.example", DNS_T_A, false, 0);
    size_t rl = mk_cname_resp(out, r, ql2, 100, 100);
    cache_put(q, &pq, out, rl, 100, 0);
    q[3] &= (uint8_t)~DNS_F_CD;
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(cache_get(q, &pq, r, sizeof(r), false, &ef), 0);

    /* an entry that grows moves to a bigger slot class */
    ql = mk_query(q, 2, "grow.example", DNS_T_TXT, false, 0);
    dns_parse_query(q, ql, &pq);
    memcpy(r, q, ql);
    dns_wr16(r + 2, DNS_F_QR | DNS_F_RD | DNS_F_RA);
    cache_put(q, &pq, r, ql, 60, 0);
    memset(r + ql, 0, 400);
    cache_put(q, &pq, r, ql + 400, 60, 0); /* not a valid message, only size matters */
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), ql + 400);
    /* too big for any class: not stored; output buffer too small: miss */
    cache_put(q, &pq, r, 600, 60, 0);
    CHECK_EQ_INT(cache_get(q, &pq, out, 20, false, &ef), 0);

    /* expiry and stale window */
    ql = mk_query(q, 3, "exp.example", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    rl = mk_cname_resp(r, q, ql, 10, 10);
    cache_put(q, &pq, r, rl, 10, CACHE_EF_CNAME_BLOCKED);
    CHECK(cache_get(q, &pq, out, sizeof(out), false, &ef) > 0);
    CHECK_EQ_INT(ef, CACHE_EF_CNAME_BLOCKED);
    plat_host_advance_ms(11 * 1000);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), false, &ef), 0);
    CHECK(cache_get(q, &pq, out, sizeof(out), true, &ef) > 0);
    plat_host_advance_ms((CACHE_STALE_MAX_S + 10) * 1000LL);
    CHECK_EQ_INT(cache_get(q, &pq, out, sizeof(out), true, &ef), 0);
    cache_stats_t st;
    cache_get_stats(&st);
    CHECK(st.stale_served >= 1);
    CHECK(st.hits >= 1 && st.misses >= 1);
    cache_flush();
}

static void edges_msg(void)
{
    uint8_t q[512], r[1500];
    dns_query_t pq;
    char tb[12];
    CHECK_EQ_STR(dns_type_name(DNS_T_A, tb), "A");
    CHECK_EQ_STR(dns_type_name(DNS_T_AAAA, tb), "AAAA");
    CHECK_EQ_STR(dns_type_name(DNS_T_HTTPS, tb), "HTTPS");
    CHECK_EQ_STR(dns_type_name(DNS_T_NS, tb), "NS");
    CHECK_EQ_STR(dns_type_name(DNS_T_CNAME, tb), "CNAME");
    CHECK_EQ_STR(dns_type_name(DNS_T_SOA, tb), "SOA");
    CHECK_EQ_STR(dns_type_name(DNS_T_PTR, tb), "PTR");
    CHECK_EQ_STR(dns_type_name(DNS_T_MX, tb), "MX");
    CHECK_EQ_STR(dns_type_name(DNS_T_TXT, tb), "TXT");
    CHECK_EQ_STR(dns_type_name(DNS_T_SRV, tb), "SRV");
    CHECK_EQ_STR(dns_type_name(DNS_T_SVCB, tb), "SVCB");
    CHECK_EQ_STR(dns_type_name(DNS_T_ANY, tb), "ANY");
    CHECK_EQ_STR(dns_type_name(999, tb), "TYPE999");

    /* builders refuse to overflow the output buffer */
    size_t ql = mk_query(q, 1, "cap.example.com", DNS_T_A, false, 0);
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(dns_reply_init(q, &pq, r, ql - 1, 0), 0);
    size_t n = dns_reply_init(q, &pq, r, sizeof(r), 0);
    uint32_t z = 0;
    CHECK_EQ_INT(dns_add_answer(r, n, n + 10, DNS_T_A, 1, &z, 4), 0);
    CHECK_EQ_INT(dns_add_answer_name(r, n, n + 5, DNS_T_PTR, 1, "x.example"), 0);
    CHECK_EQ_INT(dns_add_soa(r, n, n + 20, "esphole", 1), 0);
    CHECK_EQ_INT(dns_add_opt(r, n, n + 5, 1232, false, -1, NULL), 0);
    CHECK_EQ_INT(dns_add_opt(r, n, n + 15, 1232, false, DNS_EDE_BLOCKED, "long text"), 0);
    CHECK_EQ_INT(dns_add_answer_name(r, n, sizeof(r), DNS_T_PTR, 1, "bad..name"), 0);
    /* long EDE text is cut */
    char lt[200];
    memset(lt, 'e', 199);
    lt[199] = 0;
    CHECK(dns_add_opt(r, n, sizeof(r), 1232, true, DNS_EDE_FILTERED, lt) > n);

    /* EDNS: small advertised size is raised to 512; two OPT RRs -> FORMERR */
    ql = mk_query(q, 2, "e.example.com", DNS_T_A, true, 100);
    CHECK_EQ_INT(dns_parse_query(q, ql, &pq), 0);
    CHECK_EQ_INT(pq.edns_size, 512);
    dns_set_edns_size(q, pq.opt_off, 4000);
    dns_parse_query(q, ql, &pq);
    CHECK_EQ_INT(pq.edns_size, 4000);
    memcpy(q + ql, q + ql - 11, 11);
    dns_wr16(q + 10, 2);
    CHECK_EQ_INT(dns_parse_query(q, ql + 11, &pq), DNS_RCODE_FORMERR);
    /* OPT owner must be the root name */
    ql = mk_query(q, 2, "e.example.com", DNS_T_A, false, 0);
    memcpy(q + ql, "\x01x\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00", 13);
    dns_wr16(q + 10, 1);
    CHECK_EQ_INT(dns_parse_query(q, ql + 13, &pq), DNS_RCODE_FORMERR);

    /* read_name: next offset after a pointer and after a plain name */
    ql = mk_query(q, 3, "www.example.com", DNS_T_A, false, 0);
    size_t rl = mk_cname_resp(r, q, ql, 60, 60);
    char nm[256];
    size_t next = 0;
    bool plain = false;
    CHECK(dns_read_name(r, rl, 12, nm, &next, &plain) > 0);
    CHECK_EQ_INT(next, ql - 4);
    CHECK(plain);
    CHECK(dns_read_name(r, rl, ql, nm, &next, NULL) > 0); /* pointer */
    CHECK_EQ_INT(next, ql + 2);
    CHECK(dns_read_name(r, rl, rl + 5, nm, &next, NULL) < 0);
    CHECK(dns_skip_name(r, rl, 12) > 0);
    /* same_question: different length / content */
    CHECK(!dns_same_question(r, 11, q, ql, ql));
    uint8_t q2[512];
    size_t q2l = mk_query(q2, 3, "www.example.org", DNS_T_A, false, 0);
    CHECK(!dns_same_question(r, rl, q2, q2l, q2l));
    /* TTL floor */
    dns_ttl_adjust(r, rl, 1000, 7);
    uint32_t ttl;
    CHECK(dns_cache_ttl(r, rl, &ttl));
    CHECK_EQ_INT(ttl, 7);
    /* no answers and no SOA: not cacheable */
    n = dns_reply_init(q, &pq, r, sizeof(r), DNS_RCODE_NOERROR);
    dns_parse_query(q, ql, &pq);
    n = dns_reply_init(q, &pq, r, sizeof(r), DNS_RCODE_NOERROR);
    CHECK(!dns_cache_ttl(r, n, &ttl));
}

static void edges_bldb(void)
{
    CHECK_EQ_STR(bldb_strerror(BLDB_OK), "ok");
    CHECK_EQ_STR(bldb_strerror(BLDB_ERR_NOMEM), "out of memory");
    CHECK_EQ_STR(bldb_strerror(BLDB_ERR_FULL), "database capacity exceeded");
    CHECK_EQ_STR(bldb_strerror(BLDB_ERR_IO), "flash I/O error");
    CHECK(strstr(bldb_strerror(BLDB_ERR_RUNS), "runs") != NULL);
    CHECK_EQ_STR(bldb_strerror(BLDB_ERR_CORRUPT), "database corrupt");
    CHECK_EQ_STR(bldb_strerror(BLDB_ERR_ABORT), "aborted");
    CHECK_EQ_STR(bldb_strerror(-99), "unknown error");

    bldb_slot_t s;
    slot_mem_init(&s, "e", 64 * 1024);
    bldb_view_t v;
    /* garbage / erased header */
    CHECK(bldb_open(slot_mem_raw(&s), s.size, false, &v) != BLDB_OK);
    CHECK(bldb_open(slot_mem_raw(&s), 100, false, &v) != BLDB_OK);
    int err;
    bldb_builder_t *b = bldb_build_begin(&s, 4096, &err);
    CHECK_EQ_INT(bldb_build_add(b, "com.example.a", 13), 0);
    CHECK_EQ_INT(bldb_build_add(b, "", 0), 0); /* ignored */
    CHECK_EQ_INT(bldb_build_keys(b), 1);
    CHECK(bldb_build_bytes_used(b) >= 4096);
    bldb_build_set_source(b, -1, "bad index", 1, 1);
    bldb_build_set_source(b, BLDB_MAX_SOURCES, "bad index", 1, 1);
    bldb_build_set_source(b, 1, "a source name that is far too long for the field", 5, 0);
    CHECK_EQ_INT(bldb_build_commit(b, 3, 42), BLDB_OK);
    CHECK_EQ_INT(bldb_open(slot_mem_raw(&s), s.size, true, &v), BLDB_OK);
    CHECK_EQ_INT(v.hdr->nsources, 2);
    CHECK_EQ_INT(strlen(v.hdr->src[1].name), 23);
    CHECK_EQ_INT(v.hdr->built_at, 42);
    /* header claims data beyond the slot */
    CHECK(bldb_open(slot_mem_raw(&s), 4096, true, &v) != BLDB_OK);
    /* write fault while committing the header */
    b = bldb_build_begin(&s, 4096, &err);
    bldb_build_add(b, "com.example.b", 13);
    slot_mem_faults(&s, 0, false, false);
    CHECK_EQ_INT(bldb_build_commit(b, 4, 0), BLDB_ERR_IO);
    slot_mem_faults(&s, -1, false, false);
    /* compaction of a corrupt / empty source and into an unwritable slot */
    b = bldb_build_begin(&s, 4096, &err);
    for (int i = 0; i < 3000; i++) {
        char k[32];
        int n = snprintf(k, sizeof(k), "com.example.k%d", i);
        bldb_build_add(b, k, (size_t)n);
    }
    CHECK_EQ_INT(bldb_build_commit(b, 5, 0), BLDB_OK);
    CHECK_EQ_INT(bldb_open(slot_mem_raw(&s), s.size, true, &v), BLDB_OK);
    bldb_slot_t d;
    slot_mem_init(&d, "d", 64 * 1024);
    slot_mem_faults(&d, -1, true, false);
    CHECK_EQ_INT(bldb_compact(&v, &d, 6), BLDB_ERR_IO);
    slot_mem_faults(&d, 50, false, false);
    CHECK_EQ_INT(bldb_compact(&v, &d, 6), BLDB_ERR_IO);
    slot_mem_faults(&d, -1, false, false);
    bldb_slot_t tiny;
    slot_mem_init(&tiny, "t", 8192);
    CHECK_EQ_INT(bldb_compact(&v, &tiny, 6), BLDB_ERR_FULL);
    CHECK_EQ_INT(bldb_compact(&v, &d, 6), BLDB_OK);
    /* invalidate with erase failure */
    slot_mem_faults(&d, -1, true, false);
    CHECK(bldb_invalidate(&d) != 0);
    slot_mem_faults(&d, -1, false, false);
    CHECK_EQ_INT(bldb_invalidate(&d), 0);
    /* arena size is clamped */
    b = bldb_build_begin(&s, 1, &err);
    CHECK(b != NULL);
    bldb_build_abort(b);
    b = bldb_build_begin(&s, 10 * 1024 * 1024, &err);
    CHECK(b != NULL);
    bldb_build_abort(b);
    bldb_build_abort(NULL);
    slot_mem_free(&s);
    slot_mem_free(&d);
    slot_mem_free(&tiny);
}

void test_edges(void)
{
    edges_domain();
    edges_rules();
    edges_cache();
    edges_msg();
    edges_bldb();
}
