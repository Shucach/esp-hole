/*
 * test_engine.c - end-to-end tests of the DNS engine over real sockets on
 * 127.0.0.1: two scripted fake upstream servers (UDP + TCP) and a client.
 *
 * The fake upstream reacts to the first label of the query name:
 *   drop-*      never answers           drop1-*     only upstream #1 drops
 *   servfail-*  SERVFAIL                servfail1-* only upstream #1 fails
 *   nx-*        NXDOMAIN + SOA          ttl5-*      A with TTL 5
 *   cname-*     CNAME cname-target.blocked.test + A
 *   cnameok-*   CNAME target.ok.test + A
 *   cnameodd-*  CNAME x!y.wild.blocked.test + A
 *   big-*       ~1100 byte TXT (TC when the requester's limit is smaller)
 *   bigtcp-*    ~5000 byte TXT over TCP (TC over UDP)
 *   flaky-*     every second query is dropped, starting with the first
 *   slow-*      answers after 300 ms
 *   spoof-*     forged answers (other port, wrong id, wrong question) first
 *   wrongq-*    only an answer with a different question
 *   bad-*       answer with a truncated resource record
 *   hugeudp-*   ~1100 byte TXT over UDP even without EDNS (broken server)
 *   anything else: A 93.184.216.34 / AAAA 2606:2800::1 / TXT, TTL 300
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_cache.h"
#include "dns_engine.h"
#include "dns_msg.h"
#include "domain.h"
#include "gravity.h"
#include "plat.h"
#include "plat_host.h"
#include "qlog.h"
#include "rules.h"
#include "slot_mem.h"
#include "test.h"
#include "test_util.h"

#define LO htonl(INADDR_LOOPBACK)

void dns_engine_test_client_ip(uint32_t ip); /* host-only hook */
int dns_engine_test_udp_queue(void);         /* host-only hook */
void dns_engine_test_send_fails(int n);      /* host-only hook */
void dns_engine_test_fail_port(uint16_t port); /* host-only hook */

/* ---- fake upstream ------------------------------------------------------ */

typedef struct {
    int idx;
    int udp, tcp, spoof;
    uint16_t port;
    atomic_int dead;
    atomic_int tcp_off; /* closes TCP connections at once */
    atomic_int count;
    atomic_int tcp_count;
    atomic_int port_changes; /* source port of the queries */
    atomic_int port_steps;   /* ... changed by less than 16 */
    atomic_int last_rd;   /* RD flag of the last query */
    atomic_int last_edns; /* EDNS size of the last query, 0 = none */
    pthread_t th;
} fake_up_t;

static fake_up_t U[2];

static size_t put_name(uint8_t *b, size_t o, const char *name)
{
    const char *p = name;
    while (*p) {
        const char *d = strchr(p, '.');
        size_t l = d ? (size_t)(d - p) : strlen(p);
        b[o++] = (uint8_t)l;
        memcpy(b + o, p, l);
        o += l;
        p += l + (d ? 1 : 0);
    }
    b[o++] = 0;
    return o;
}

/* RR with owner at `owner_off` (compression pointer). */
static size_t put_rr(uint8_t *b, size_t o, uint16_t owner_off, uint16_t type, uint32_t ttl, const void *rd,
                     uint16_t rdlen)
{
    dns_wr16(b + o, (uint16_t)(0xC000 | owner_off));
    dns_wr16(b + o + 2, type);
    dns_wr16(b + o + 4, 1);
    dns_wr32(b + o + 6, ttl);
    dns_wr16(b + o + 10, rdlen);
    memcpy(b + o + 12, rd, rdlen);
    return o + 12 + rdlen;
}

static size_t put_txt(uint8_t *b, size_t o, size_t total)
{
    /* answer RR with total bytes of TXT strings (chunks of 200) */
    dns_wr16(b + o, 0xC00C);
    dns_wr16(b + o + 2, DNS_T_TXT);
    dns_wr16(b + o + 4, 1);
    dns_wr32(b + o + 6, 300);
    size_t rd = o + 12, p = rd;
    while (total) {
        size_t n = total > 200 ? 200 : total;
        b[p++] = (uint8_t)n;
        memset(b + p, 'x', n);
        p += n;
        total -= n;
    }
    dns_wr16(b + o + 10, (uint16_t)(p - rd));
    return p;
}

static bool pfx(const char *name, const char *p)
{
    return strncmp(name, p, strlen(p)) == 0;
}

/* Build the answer for query `q` (len ql).  Returns length, 0 = no answer. */
static size_t fake_answer(fake_up_t *u, const uint8_t *q, size_t ql, uint8_t *r, size_t cap, bool tcp)
{
    dns_query_t pq;
    if (dns_parse_query(q, ql, &pq) != 0) {
        return 0;
    }
    const char *n = pq.name;
    atomic_store(&u->last_edns, pq.has_edns ? pq.edns_size : 0);
    if (atomic_load(&u->dead) || pfx(n, "drop-") || (u->idx == 0 && pfx(n, "drop1-")) || pfx(n, "wrongq-")) {
        return 0;
    }
    static int flaky[2];
    if (pfx(n, "flaky-") && ++flaky[u->idx] % 2) {
        return 0;
    }
    if (pfx(n, "slow-")) {
        usleep(300 * 1000);
    }
    size_t o = pq.q_end;
    memcpy(r, q, o);
    dns_wr16(r + 2, DNS_F_QR | DNS_F_RD | DNS_F_RA);
    dns_wr16(r + 6, 0);
    dns_wr16(r + 8, 0);
    dns_wr16(r + 10, 0);
    if (pfx(n, "servfail-") || (u->idx == 0 && pfx(n, "servfail1-"))) {
        r[3] |= DNS_RCODE_SERVFAIL;
        return o;
    }
    if (pfx(n, "nx-")) {
        r[3] |= DNS_RCODE_NXDOMAIN;
        return dns_add_soa(r, o, cap, "ns.fake", 3600);
    }
    if (pfx(n, "bad-")) {
        dns_wr16(r + 6, 1);
        dns_wr16(r + o, 0xC00C);
        return o + 5; /* truncated RR */
    }
    uint32_t ttl = pfx(n, "ttl5-") ? 5 : 300;
    if (pfx(n, "cname-") || pfx(n, "cnameok-") || pfx(n, "cnameodd-")) {
        uint8_t tgt[64];
        size_t tl = put_name(tgt, 0, pfx(n, "cname-")      ? "cname-target.blocked.test"
                                       : pfx(n, "cnameodd-") ? "x!y.wild.blocked.test"
                                                             : "target.ok.test");
        size_t t_off = o + 12;
        o = put_rr(r, o, 12, DNS_T_CNAME, ttl, tgt, (uint16_t)tl);
        uint8_t a4[4] = {9, 9, 9, 9};
        o = put_rr(r, o, (uint16_t)t_off, DNS_T_A, ttl, a4, 4);
        dns_wr16(r + 6, 2);
        return o;
    }
    size_t limit = tcp ? 65535 : (pq.has_edns ? pq.edns_size : 512);
    if (pfx(n, "hugeudp-")) {
        o = put_txt(r, o, 1100);
        dns_wr16(r + 6, 1);
        return o;
    }
    if (pfx(n, "big-") || pfx(n, "bigtcp-")) {
        size_t sz = pfx(n, "big-") ? 1100 : 5000;
        if (sz + o + 40 > limit) {
            r[2] |= DNS_F_TC >> 8;
            return o;
        }
        o = put_txt(r, o, sz);
        dns_wr16(r + 6, 1);
        return o;
    }
    if (pq.qtype == DNS_T_A) {
        uint8_t a4[4] = {93, 184, 216, 34};
        o = put_rr(r, o, 12, DNS_T_A, ttl, a4, 4);
        dns_wr16(r + 6, 1);
    } else if (pq.qtype == DNS_T_AAAA) {
        uint8_t a6[16] = {0x26, 0x06, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        o = put_rr(r, o, 12, DNS_T_AAAA, ttl, a6, 16);
        dns_wr16(r + 6, 1);
    } else if (pq.qtype == DNS_T_TXT) {
        o = put_txt(r, o, 20);
        dns_wr16(r + 6, 1);
    }
    return o; /* other types: NODATA */
}

static void fake_udp(fake_up_t *u)
{
    uint8_t q[1500], r[8192];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t ql = recvfrom(u->udp, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
    if (ql <= 0) {
        return;
    }
    atomic_store(&u->last_rd, q[2] & 1);
    atomic_fetch_add(&u->count, 1);
    static int last_port[2];
    int port = ntohs(from.sin_port), diff = port - last_port[u->idx];
    if (last_port[u->idx] && diff) {
        atomic_fetch_add(&u->port_changes, 1);
        atomic_fetch_add(&u->port_steps, diff > -16 && diff < 16);
    }
    last_port[u->idx] = port;
    dns_query_t pq;
    bool spoof = dns_parse_query(q, (size_t)ql, &pq) == 0 && pfx(pq.name, "spoof-");
    bool wrongq = dns_parse_query(q, (size_t)ql, &pq) == 0 && pfx(pq.name, "wrongq-");
    if (spoof || wrongq) {
        /* answer with a different question (same id, right source) */
        uint8_t q2[512];
        size_t q2l = mk_query(q2, dns_rd16(q), "other.example", DNS_T_A, false, 0);
        size_t n = fake_answer(u, q2, q2l, r, sizeof(r), false);
        sendto(u->udp, r, n, 0, (struct sockaddr *)&from, fl);
    }
    if (spoof) {
        size_t n = fake_answer(u, q, (size_t)ql, r, sizeof(r), false);
        r[n - 1] = 6; /* forged address ...6 */
        sendto(u->spoof, r, n, 0, (struct sockaddr *)&from, fl); /* wrong source port */
        dns_wr16(r, (uint16_t)(dns_rd16(q) ^ 0x5555));
        sendto(u->udp, r, n, 0, (struct sockaddr *)&from, fl); /* wrong id */
    }
    size_t n = fake_answer(u, q, (size_t)ql, r, sizeof(r), false);
    if (n) {
        sendto(u->udp, r, n, 0, (struct sockaddr *)&from, fl);
    }
}

static bool rd_full(int fd, void *b, size_t n)
{
    uint8_t *p = b;
    while (n) {
        ssize_t k = recv(fd, p, n, 0);
        if (k <= 0) {
            return false;
        }
        p += k;
        n -= (size_t)k;
    }
    return true;
}

static void fake_tcp(fake_up_t *u)
{
    int fd = accept(u->tcp, NULL, NULL);
    if (fd < 0) {
        return;
    }
    if (atomic_load(&u->tcp_off)) {
        close(fd);
        return;
    }
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t l[2], q[1500], r[8192];
    while (rd_full(fd, l, 2)) {
        size_t ql = dns_rd16(l);
        if (ql > sizeof(q) || !rd_full(fd, q, ql)) {
            break;
        }
        atomic_fetch_add(&u->tcp_count, 1);
        atomic_store(&u->last_rd, q[2] & 1);
        size_t n = atomic_load(&u->dead) ? 0 : fake_answer(u, q, ql, r, sizeof(r), true);
        if (!n) {
            break;
        }
        dns_wr16(l, (uint16_t)n);
        send(fd, l, 2, 0);
        send(fd, r, n, 0);
    }
    close(fd);
}

static void *fake_thread(void *arg)
{
    fake_up_t *u = arg;
    for (;;) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(u->udp, &rf);
        FD_SET(u->tcp, &rf);
        int m = u->udp > u->tcp ? u->udp : u->tcp;
        if (select(m + 1, &rf, NULL, NULL, NULL) <= 0) {
            continue;
        }
        if (FD_ISSET(u->udp, &rf)) {
            fake_udp(u);
        }
        if (FD_ISSET(u->tcp, &rf)) {
            fake_tcp(u);
        }
    }
    return NULL;
}

static int bind_lo(int type, uint16_t port)
{
    int s = socket(AF_INET, type, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = LO;
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static uint16_t sock_port(int s)
{
    struct sockaddr_in a;
    socklen_t l = sizeof(a);
    getsockname(s, (struct sockaddr *)&a, &l);
    return ntohs(a.sin_port);
}

static void fake_start(fake_up_t *u, int idx)
{
    u->idx = idx;
    u->udp = bind_lo(SOCK_DGRAM, 0);
    u->port = sock_port(u->udp);
    u->tcp = bind_lo(SOCK_STREAM, u->port);
    listen(u->tcp, 4);
    u->spoof = bind_lo(SOCK_DGRAM, 0);
    pthread_create(&u->th, NULL, fake_thread, u);
}

/* ---- client side ---------------------------------------------------------- */

static uint16_t s_port; /* engine port */
static uint16_t s_id = 100;

/* Send a raw packet, wait for the reply (timeout ms).  Returns reply length. */
static size_t xchg_raw(const uint8_t *q, size_t ql, uint8_t *r, size_t cap, int timeout_ms)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = LO;
    struct timeval tv = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sendto(s, q, ql, 0, (struct sockaddr *)&a, sizeof(a));
    ssize_t n = recv(s, r, cap, 0);
    close(s);
    return n > 0 ? (size_t)n : 0;
}

static size_t ask_ex(const char *name, uint16_t type, bool edns, uint16_t esize, uint8_t *r, size_t cap)
{
    uint8_t q[600];
    uint16_t id = ++s_id;
    size_t ql = mk_query(q, id, name, type, edns, esize);
    size_t n = xchg_raw(q, ql, r, cap, 4000);
    if (n >= 12 && dns_rd16(r) != id) {
        fprintf(stderr, "reply id mismatch for %s\n", name);
        return 0;
    }
    return n;
}

static size_t ask(const char *name, uint16_t type, uint8_t *r)
{
    return ask_ex(name, type, false, 0, r, 1500);
}

/* A record of the reply as "a.b.c.d", "" if none. */
static const char *a_of(const uint8_t *r, size_t n, uint32_t *ttl)
{
    static char buf[20];
    uint8_t a[4];
    buf[0] = 0;
    if (n && dns_find_answer(r, n, DNS_T_A, a, 4, ttl) == 4) {
        snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    }
    return buf;
}

/* Status of the newest log entry for `name` (waits briefly for the engine). */
static int last_status(const char *name)
{
    qlog_entry_t e;
    for (int i = 0; i < 50; i++) {
        if (qlog_read(&e, 1, 0, -1, NULL) == 1 && strcmp(e.name, name) == 0) {
            return e.status;
        }
        plat_sleep_ms(10);
    }
    return -1;
}

static int tcp_open(void)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = LO;
    struct timeval tv = {5, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static size_t tcp_ask(int s, const char *name, uint16_t type, uint8_t *r, size_t cap)
{
    uint8_t q[600], l[2];
    size_t ql = mk_query(q + 2, ++s_id, name, type, false, 0);
    dns_wr16(q, (uint16_t)ql);
    if (send(s, q, ql + 2, 0) != (ssize_t)(ql + 2) || !rd_full(s, l, 2)) {
        return 0;
    }
    size_t n = dns_rd16(l);
    if (n > cap) {
        uint8_t sink[512];
        size_t left = n;
        while (left) {
            size_t k = left > sizeof(sink) ? sizeof(sink) : left;
            if (!rd_full(s, sink, k)) {
                return 0;
            }
            if (left == n) {
                memcpy(r, sink, k < cap ? k : cap);
            }
            left -= k;
        }
        return n;
    }
    return rd_full(s, r, n) ? n : 0;
}

static dns_engine_cfg_t s_cfg;

static void cfg_reset(void)
{
    dns_engine_default_config(&s_cfg);
    s_cfg.upstream[0].ip = LO;
    s_cfg.upstream[0].port = U[0].port;
    s_cfg.upstream[1].ip = LO;
    s_cfg.upstream[1].port = U[1].port;
    s_cfg.upstream_timeout_ms = 200;
    s_cfg.rl_queries = 0;
    dns_engine_set_config(&s_cfg);
}

static void cfg_push(void)
{
    dns_engine_set_config(&s_cfg);
    plat_sleep_ms(150); /* the UDP loop picks the change up within 100 ms */
}

static int emit_key(void *ctx, const char *key, size_t len)
{
    return bldb_build_add(ctx, key, len);
}

static void make_db(void)
{
    static bldb_slot_t a, b;
    slot_mem_init(&a, "A", 0x40000);
    slot_mem_init(&b, "B", 0x40000);
    gravity_init(&a, &b);
    int err;
    bldb_builder_t *bl = gravity_build_begin(8192, &err);
    list_parser_t *p = calloc(1, sizeof(*p));
    list_parser_init(p, LIST_FMT_AUTO, false, emit_key, bl);
    const char *list = "0.0.0.0 ads.blocked.test\n"
                       "cname-target.blocked.test\n"
                       "||wild.blocked.test^\n"
                       "0.0.0.0 allowme.blocked.test\n";
    list_parser_feed(p, list, strlen(list));
    list_parser_finish(p);
    CHECK_EQ_INT(gravity_build_commit(bl), 0);
    free(p);
}

/* ---- tests ------------------------------------------------------------------ */

static void t_forward_and_cache(void)
{
    uint8_t r[1500];
    uint32_t ttl;
    int c0 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    size_t n = ask("www.fwd.test", DNS_T_A, r);
    CHECK(n > 12);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK(dns_rd16(r + 2) & DNS_F_QR);
    CHECK(dns_rd16(r + 2) & DNS_F_RA);
    CHECK_EQ_STR(a_of(r, n, &ttl), "93.184.216.34");
    CHECK_EQ_INT(ttl, 300);
    CHECK_EQ_INT(last_status("www.fwd.test"), QS_FORWARDED);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 1);

    /* cached: no upstream traffic, TTL decreases with (virtual) time */
    plat_host_advance_ms(10 * 1000);
    n = ask("www.fwd.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "93.184.216.34");
    CHECK(ttl <= 290 && ttl >= 288);
    CHECK_EQ_INT(last_status("www.fwd.test"), QS_CACHED);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 1);

    /* 0x20: the client's spelling is echoed, cache is case-insensitive */
    n = ask("WwW.FwD.TeSt", DNS_T_A, r);
    CHECK(n > 12 && memcmp(r + 13, "WwW", 3) == 0);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 1);

    /* AAAA, TXT and an empty (NODATA) answer are forwarded */
    n = ask("www.fwd.test", DNS_T_AAAA, r);
    uint8_t a6[16];
    CHECK_EQ_INT(dns_find_answer(r, n, DNS_T_AAAA, a6, 16, NULL), 16);
    CHECK_EQ_INT(a6[0], 0x26);
    n = ask("www.fwd.test", DNS_T_TXT, r);
    CHECK(dns_find_answer(r, n, DNS_T_TXT, NULL, 0, NULL) > 0);
    n = ask("www.fwd.test", DNS_T_MX, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(dns_ancount(r), 0);

    /* expiry: after the TTL the next query goes upstream again */
    n = ask("ttl5-x.fwd.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "93.184.216.34");
    int c1 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    ask("ttl5-x.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c1);
    plat_host_advance_ms(6000);
    ask("ttl5-x.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c1 + 1);

    /* EDNS: the client's buffer size is clamped to 1232 towards upstream */
    n = ask_ex("edns.fwd.test", DNS_T_A, true, 4096, r, sizeof(r));
    CHECK(n > 12);
    int e0 = atomic_load(&U[0].last_edns), e1 = atomic_load(&U[1].last_edns);
    CHECK(e0 == EH_DNS_MAX_UDP || e1 == EH_DNS_MAX_UDP);

    /* long name (> inline pending buffer) */
    char longn[260];
    snprintf(longn, sizeof(longn), "%s.%s.%s.%s.long.test",
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
             "ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
             "ddddddddddddddddddddddddddddddddddd");
    n = ask(longn, DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");

    /* NXDOMAIN: negative answer capped by cache_neg_ttl */
    s_cfg.cache_neg_ttl = 5;
    cfg_push();
    n = ask("nx-1.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    int c2 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    n = ask("nx-1.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c2);
    plat_host_advance_ms(6000);
    ask("nx-1.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c2 + 1);

    /* cache disabled: every query goes upstream */
    s_cfg.cache_enabled = false;
    cfg_push();
    c2 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    ask("nocache.fwd.test", DNS_T_A, r);
    ask("nocache.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c2 + 2);
    cfg_reset();
}

static void t_blocking(void)
{
    uint8_t r[1500];
    uint32_t ttl;
    int c0 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    size_t n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_STR(a_of(r, n, &ttl), "0.0.0.0");
    CHECK_EQ_INT(ttl, 2);
    CHECK_EQ_INT(last_status("ads.blocked.test"), QS_BLOCKED);
    uint8_t a6[16];
    n = ask("ads.blocked.test", DNS_T_AAAA, r);
    CHECK_EQ_INT(dns_find_answer(r, n, DNS_T_AAAA, a6, 16, NULL), 16);
    static const uint8_t zero16[16];
    CHECK(memcmp(a6, zero16, 16) == 0);
    /* other types: NODATA with SOA */
    n = ask("ads.blocked.test", DNS_T_HTTPS, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(dns_ancount(r), 0);
    CHECK_EQ_INT(dns_rd16(r + 8), 1);
    /* EDNS: Extended DNS Error 15 (Blocked) */
    n = ask_ex("ads.blocked.test", DNS_T_A, true, 1232, r, sizeof(r));
    CHECK_EQ_INT(dns_find_ede(r, n), DNS_EDE_BLOCKED);
    /* wildcard list entry covers apex and subdomains, not siblings */
    n = ask("wild.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    n = ask("x.y.wild.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    /* a name with odd characters is no way around it (as query or as CNAME target) */
    n = ask("a!b.wild.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    n = ask("x.a b.wild.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    n = ask("cnameodd-1.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    CHECK_EQ_INT(last_status("cnameodd-1.test"), QS_BLOCKED_CNAME);
    c0 += 1; /* forwarded to see the CNAME */
    n = ask("notwild.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    n = ask("sub.ads.blocked.test", DNS_T_A, r); /* exact entry only */
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 2);

    /* block modes */
    s_cfg.block_mode = BLOCK_MODE_NXDOMAIN;
    cfg_push();
    n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    CHECK_EQ_INT(dns_ancount(r), 0);
    s_cfg.block_mode = BLOCK_MODE_NODATA;
    cfg_push();
    n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(dns_ancount(r), 0);
    s_cfg.block_mode = BLOCK_MODE_IP;
    s_cfg.block_ip4 = inet_addr("192.168.1.250");
    s_cfg.block_ip6[15] = 7;
    s_cfg.block_ttl = 60;
    cfg_push();
    n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "192.168.1.250");
    CHECK_EQ_INT(ttl, 60);
    n = ask("ads.blocked.test", DNS_T_AAAA, r);
    CHECK_EQ_INT(dns_find_answer(r, n, DNS_T_AAAA, a6, 16, NULL), 16);
    CHECK_EQ_INT(a6[15], 7);
    cfg_reset();

    /* user rules: deny (wildcard), allow overrides the blocklist */
    CHECK_EQ_INT(rules_add(RULES_DENY, "*.user.test", 11), 0);
    CHECK_EQ_INT(rules_add(RULES_ALLOW, "allowme.blocked.test", 20), 0);
    plat_sleep_ms(150); /* rules change flushes the cache in the UDP loop */
    n = ask("x.user.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    CHECK_EQ_INT(last_status("x.user.test"), QS_BLOCKED_USER);
    n = ask("allowme.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(last_status("allowme.blocked.test"), QS_ALLOWED);

    /* names with characters outside the list alphabet are never looked up */
    n = ask("ads\\.blocked.test", DNS_T_A, r);
    CHECK(n > 12);

    /* blocking off / paused */
    char why[64];
    dns_engine_set_blocking(false, 0);
    plat_sleep_ms(150);
    uint32_t rem = 1;
    CHECK(!dns_engine_blocking(&rem));
    CHECK_EQ_INT(rem, 0);
    n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    n = ask("y.user.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(dns_engine_check("ads.blocked.test", why, sizeof(why)), QS_FORWARDED);
    CHECK(strstr(why, "paused") != NULL);
    CHECK_EQ_INT(dns_engine_check("z.user.test", why, sizeof(why)), QS_FORWARDED);
    CHECK(strstr(why, "paused") != NULL);
    dns_engine_set_blocking(false, 120);
    CHECK(!dns_engine_blocking(&rem));
    CHECK(rem >= 119 && rem <= 120);
    plat_host_advance_ms(121 * 1000);
    CHECK(dns_engine_blocking(&rem));
    CHECK_EQ_INT(rem, 0);
    plat_sleep_ms(150);
    n = ask("ads.blocked.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    dns_engine_set_blocking(true, 0);

    /* "check domain" explanations */
    CHECK_EQ_INT(dns_engine_check("ads.blocked.test", why, sizeof(why)), QS_BLOCKED);
    CHECK_EQ_STR(why, "blocklist");
    CHECK_EQ_INT(dns_engine_check("ADS.Blocked.Test.", why, sizeof(why)), QS_BLOCKED);
    CHECK_EQ_INT(dns_engine_check("a.user.test", why, sizeof(why)), QS_BLOCKED_USER);
    CHECK_EQ_STR(why, "user blacklist");
    CHECK_EQ_INT(dns_engine_check("allowme.blocked.test", why, sizeof(why)), QS_ALLOWED);
    CHECK(strstr(why, "overrides") != NULL);
    rules_add(RULES_ALLOW, "fine.test", 9);
    CHECK_EQ_INT(dns_engine_check("fine.test", why, sizeof(why)), QS_ALLOWED);
    CHECK_EQ_STR(why, "user whitelist");
    CHECK_EQ_INT(dns_engine_check("example.org", why, sizeof(why)), QS_FORWARDED);
    CHECK_EQ_STR(why, "not listed");
    CHECK_EQ_INT(dns_engine_check("bad name!", why, sizeof(why)), QS_INVALID);
    CHECK_EQ_STR(why, "invalid domain");
    rules_clear(RULES_ALLOW);
    rules_clear(RULES_DENY);
}

static void t_cname(void)
{
    uint8_t r[1500];
    int c0 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    size_t n = ask("cname-1.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    CHECK_EQ_INT(dns_ancount(r), 1);
    CHECK_EQ_INT(last_status("cname-1.example"), QS_BLOCKED_CNAME);
    /* the decision is cached: no second upstream query */
    n = ask("cname-1.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    CHECK_EQ_INT(last_status("cname-1.example"), QS_BLOCKED_CNAME);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 1);
    /* harmless CNAME chain passes */
    n = ask("cnameok-1.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "9.9.9.9");
    CHECK_EQ_INT(dns_ancount(r), 2);
    /* whitelisted name: CNAME target is not inspected */
    rules_add(RULES_ALLOW, "cname-2.example", 15);
    n = ask("cname-2.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "9.9.9.9");
    rules_clear(RULES_ALLOW);
    /* blocking paused: cached CNAME-blocked entry is not used for blocking */
    plat_sleep_ms(150);
    ask("cname-3.example", DNS_T_A, r);
    dns_engine_set_blocking(false, 0);
    n = ask("cname-3.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "9.9.9.9");
    dns_engine_set_blocking(true, 0);
    /* inspection disabled */
    s_cfg.cname_inspect = false;
    cfg_push();
    n = ask("cname-4.example", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "9.9.9.9");
    cfg_reset();
}

static void t_local(void)
{
    uint8_t r[1500];
    uint32_t ttl;
    char nm[256];
    dns_engine_set_netinfo(inet_addr("192.168.1.2"), inet_addr("255.255.255.0"), inet_addr("192.168.1.1"));
    size_t n = ask("esphole", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "192.168.1.2");
    CHECK_EQ_INT(ttl, 300);
    CHECK_EQ_INT(last_status("esphole"), QS_LOCAL);
    n = ask("ESPHOLE.lan", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    n = ask("esphole.lan", DNS_T_AAAA, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(dns_ancount(r), 0);
    n = ask_ex("esphole.lan", DNS_T_A, true, 1232, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    CHECK_EQ_INT(dns_rd16(r + 10), 1); /* OPT echoed */
    n = ask("esphole.other", DNS_T_A, r);    /* other domain: forwarded */
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    n = ask("esphole2", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    /* reverse of own address */
    n = ask("2.1.168.192.in-addr.arpa", DNS_T_PTR, r);
    CHECK(dns_find_answer(r, n, DNS_T_PTR, NULL, 0, NULL) > 0);
    size_t ptr_off = 0;
    (void)ptr_off;
    CHECK(dns_read_name(r, n, n - 13, nm, NULL, NULL) > 0);
    CHECK_EQ_STR(nm, "esphole.lan");
    /* custom hostname without local domain */
    strcpy(s_cfg.hostname, "dnsbox");
    s_cfg.local_domain[0] = 0;
    cfg_push();
    n = ask("dnsbox", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    n = ask("dnsbox.lan", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    n = ask("2.1.168.192.in-addr.arpa", DNS_T_PTR, r);
    CHECK(dns_read_name(r, n, n - 8, nm, NULL, NULL) > 0);
    CHECK_EQ_STR(nm, "dnsbox");
    cfg_reset();

    /* canary domains */
    n = ask("use-application-dns.net", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    CHECK_EQ_INT(last_status("use-application-dns.net"), QS_LOCAL);
    n = ask("mask.icloud.com", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    n = ask("mask-h2.icloud.com", DNS_T_AAAA, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    s_cfg.block_canary = false;
    cfg_push();
    n = ask("use-application-dns.net", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    cfg_reset();

    /* bogus-priv: private reverse lookups are answered locally */
    n = ask("3.2.1.10.in-addr.arpa", DNS_T_PTR, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    n = ask("9.1.168.192.in-addr.arpa", DNS_T_PTR, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NXDOMAIN);
    int c0 = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    n = ask("8.8.8.8.in-addr.arpa", DNS_T_PTR, r); /* public: forwarded */
    CHECK_EQ_INT(dns_rcode(r), 0);
    n = ask("1.0.64.100.in-addr.arpa", DNS_T_PTR, r); /* CGNAT: forwarded */
    CHECK_EQ_INT(dns_rcode(r), 0);
    n = ask("1.2.3.in-addr.arpa", DNS_T_PTR, r); /* partial name: forwarded */
    n = ask("1.2.3.300.in-addr.arpa", DNS_T_PTR, r); /* invalid octet: forwarded */
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), c0 + 4);
    s_cfg.bogus_priv = false;
    cfg_push();
    n = ask("4.2.1.10.in-addr.arpa", DNS_T_PTR, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    cfg_reset();

    /* captive portal for setup-AP clients (127.0.0.0/24 here) */
    dns_engine_set_captive(true, inet_addr("127.0.0.1"));
    n = ask("connectivitycheck.gstatic.com", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "127.0.0.1");
    CHECK_EQ_INT(ttl, 10);
    n = ask("connectivitycheck.gstatic.com", DNS_T_AAAA, r);
    CHECK_EQ_INT(dns_ancount(r), 0);
    dns_engine_set_captive(true, inet_addr("192.168.4.1")); /* other subnet */
    n = ask("captive2.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    dns_engine_set_captive(false, 0);

    /* is_local */
    CHECK(dns_engine_is_local(inet_addr("10.1.2.3")));
    CHECK(dns_engine_is_local(inet_addr("172.16.0.1")));
    CHECK(dns_engine_is_local(inet_addr("172.31.255.1")));
    CHECK(!dns_engine_is_local(inet_addr("172.32.0.1")));
    CHECK(dns_engine_is_local(inet_addr("192.168.200.1")));
    CHECK(dns_engine_is_local(inet_addr("100.64.0.1")));
    CHECK(dns_engine_is_local(inet_addr("169.254.1.1")));
    CHECK(dns_engine_is_local(inet_addr("127.0.0.5")));
    CHECK(!dns_engine_is_local(inet_addr("8.8.8.8")));
    CHECK(!dns_engine_is_local(inet_addr("100.128.0.1")));
    dns_engine_set_netinfo(inet_addr("203.0.113.10"), inet_addr("255.255.255.0"), inet_addr("203.0.113.1"));
    CHECK(dns_engine_is_local(inet_addr("203.0.113.77"))); /* own public subnet */
    CHECK(!dns_engine_is_local(inet_addr("203.0.114.77")));
    dns_engine_set_netinfo(inet_addr("192.168.1.2"), inet_addr("255.255.255.0"), inet_addr("192.168.1.1"));
}

static void t_upstream_failures(void)
{
    uint8_t r[1500];
    dns_upstream_stat_t us[EH_DNS_MAX_UPSTREAMS];
    cfg_reset();

    /* SERVFAIL from #1 -> retried on #2 */
    size_t n = ask("servfail1-a.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    /* SERVFAIL everywhere -> SERVFAIL to the client */
    n = ask("servfail-a.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK_EQ_INT(last_status("servfail-a.test"), QS_SERVFAIL);
    /* malformed upstream answer -> SERVFAIL */
    n = ask("bad-a.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);

    /* forged answers are ignored, the genuine one is delivered */
    n = ask("spoof-a.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    /* only a wrong-question answer: times out on both -> SERVFAIL */
    n = ask("wrongq-a.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    cfg_reset();

    /* timeout on #1 -> fail-over to #2 */
    int64_t t0 = plat_ms();
    n = ask("drop1-a.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 >= 150);

    /* #1 dead: after 3 failures it is marked down and skipped */
    atomic_store(&U[0].dead, 1);
    cfg_reset();
    for (int i = 0; i < 4; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "dead%d.test", i);
        n = ask(nm, DNS_T_A, r);
        CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    }
    dns_engine_upstream_stats(us);
    CHECK(us[0].down);
    CHECK(!us[1].down);
    CHECK(us[0].timeouts >= 3);
    CHECK(us[1].answered >= 4);
    CHECK_EQ_INT(us[0].port, U[0].port);
    int c0 = atomic_load(&U[0].count);
    t0 = plat_ms();
    n = ask("dead-skip.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 < 150); /* no timeout wait */
    CHECK_EQ_INT(atomic_load(&U[0].count), c0);
    /* after 30 s it is probed again */
    atomic_store(&U[0].dead, 0);
    plat_host_advance_ms(31 * 1000);
    for (int i = 0; i < 3; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "back%d.test", i);
        ask(nm, DNS_T_A, r);
    }
    CHECK(atomic_load(&U[0].count) > c0);
    dns_engine_upstream_stats(us);
    CHECK(!us[0].down);

    /* everything down: SERVFAIL; with serve-stale an expired entry is served */
    n = ask("ttl5-stale.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    plat_host_advance_ms(10 * 1000);
    atomic_store(&U[0].dead, 1);
    atomic_store(&U[1].dead, 1);
    uint32_t ttl;
    n = ask("ttl5-stale.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, &ttl), "93.184.216.34");
    CHECK_EQ_INT(ttl, CACHE_STALE_TTL);
    CHECK_EQ_INT(last_status("ttl5-stale.test"), QS_STALE);
    n = ask("never-seen.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK_EQ_INT(last_status("never-seen.test"), QS_SERVFAIL);
    /* stale CNAME-blocked decision stays blocked */
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].dead, 0);
    cfg_reset();
    ask("cname-stale.test", DNS_T_A, r);
    plat_host_advance_ms(400 * 1000);
    atomic_store(&U[0].dead, 1);
    atomic_store(&U[1].dead, 1);
    n = ask("cname-stale.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    CHECK_EQ_INT(last_status("cname-stale.test"), QS_BLOCKED_CNAME);
    /* serve-stale off */
    s_cfg.serve_stale = false;
    cfg_push();
    n = ask("ttl5-stale.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].dead, 0);

    /* no usable upstream at all (0.0.0.0, or our own address) */
    dns_engine_default_config(&s_cfg);
    s_cfg.upstream[0].ip = 0;
    s_cfg.upstream[1].ip = inet_addr("192.168.1.2"); /* = own IP */
    s_cfg.upstream[2].ip = 0;
    cfg_push();
    n = ask("noupstream.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    cfg_reset();

    /* client retransmission while the query is pending: forwarded once */
    s_cfg.upstream_timeout_ms = 1000;
    cfg_push();
    uint8_t q[512];
    size_t ql = mk_query(q, 0x7777, "slow-dup.test", DNS_T_A, false, 0);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = LO;
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    int before = atomic_load(&U[0].count) + atomic_load(&U[1].count);
    sendto(s, q, ql, 0, (struct sockaddr *)&a, sizeof(a));
    plat_sleep_ms(50);
    sendto(s, q, ql, 0, (struct sockaddr *)&a, sizeof(a));
    CHECK(recv(s, r, sizeof(r), 0) > 12);
    CHECK_EQ_INT(dns_rd16(r), 0x7777);
    tv.tv_sec = 0;
    tv.tv_usec = 500 * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    CHECK(recv(s, r, sizeof(r), 0) < 0); /* exactly one answer */
    close(s);
    CHECK_EQ_INT(atomic_load(&U[0].count) + atomic_load(&U[1].count), before + 1);

    /* timeout setting is clamped */
    s_cfg.upstream_timeout_ms = 10;
    dns_engine_set_config(&s_cfg);
    dns_engine_cfg_t got;
    dns_engine_get_config(&got);
    CHECK_EQ_INT(got.upstream_timeout_ms, 200);
    s_cfg.upstream_timeout_ms = 60000;
    dns_engine_set_config(&s_cfg);
    dns_engine_get_config(&got);
    CHECK_EQ_INT(got.upstream_timeout_ms, 4000);
    cfg_reset();
    dns_engine_upstream_stats(us);
    CHECK_EQ_INT(us[0].sent, 0); /* reset by a config change */
}

static int cl_open(void)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = LO;
    struct timeval tv = {3, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    connect(s, (struct sockaddr *)&a, sizeof(a));
    return s;
}

static void cl_send(int s, uint16_t id, const char *name, bool edns, uint16_t esize)
{
    uint8_t q[512];
    size_t ql = mk_query(q, id, name, DNS_T_A, edns, esize);
    send(s, q, ql, 0);
}

static int up_count(void)
{
    return atomic_load(&U[0].count) + atomic_load(&U[1].count);
}

static bool wait_pending(uint32_t n)
{
    for (int i = 0; i < 100 && dns_engine_pending() != n; i++) {
        plat_sleep_ms(10);
    }
    return dns_engine_pending() == n;
}

/* Several clients ask the same at once; forged answers; source ports. */
static void t_same_question(void)
{
    uint8_t r[1500];
    int s[4];
    cfg_reset();
    s_cfg.upstream_timeout_ms = 1000;
    cfg_push();
    for (int i = 0; i < 4; i++) {
        s[i] = cl_open();
    }
    /* one upstream query, everybody gets the answer with the own id */
    int before = up_count();
    for (int i = 0; i < 4; i++) {
        cl_send(s[i], (uint16_t)(0x4000 + i), "slow-same.test", false, 0);
    }
    for (int i = 0; i < 4; i++) {
        ssize_t n = recv(s[i], r, sizeof(r), 0);
        CHECK(n > 12);
        CHECK_EQ_INT(dns_rd16(r), 0x4000 + i);
        CHECK_EQ_STR(a_of(r, n > 0 ? (size_t)n : 0, NULL), "93.184.216.34");
    }
    CHECK_EQ_INT(up_count(), before + 1);
    CHECK(wait_pending(0));

    /* other spelling (0x20) or other flags: a query of its own */
    before = up_count();
    cl_send(s[0], 1, "slow-own.test", false, 0);
    cl_send(s[1], 2, "slow-OWN.test", false, 0);
    cl_send(s[2], 3, "slow-own.test", true, 1232);
    cl_send(s[3], 4, "slow-own.test", true, 512); /* same as the one before, only the size differs */
    for (int i = 0; i < 4; i++) {
        ssize_t n = recv(s[i], r, sizeof(r), 0);
        CHECK(n > 12);
        CHECK_EQ_INT(dns_rd16(r), i + 1);
        CHECK_EQ_INT(r[18] == 'O', i == 1);
    }
    CHECK_EQ_INT(up_count(), before + 3);

    /* the RD flag alone makes no difference upstream; everybody gets the own one back */
    uint8_t q[512];
    before = up_count();
    size_t rl = mk_query(q, 0x41, "slow-rd.test", DNS_T_A, false, 0);
    q[2] &= 0xFE;
    send(s[0], q, rl, 0);
    plat_sleep_ms(30);
    cl_send(s[1], 0x42, "slow-rd.test", false, 0);
    for (int i = 0; i < 2; i++) {
        ssize_t n = recv(s[i], r, sizeof(r), 0);
        CHECK_EQ_STR(a_of(r, n > 0 ? (size_t)n : 0, NULL), "93.184.216.34");
        CHECK_EQ_INT(r[2] & 1, i);
    }
    CHECK_EQ_INT(up_count(), before + 1);

    /* the shared answer is cut for the client that takes less */
    size_t ql = mk_query(q, 0x51, "hugeudp-share.test", DNS_T_TXT, true, 1232);
    send(s[0], q, ql, 0);
    ql = mk_query(q, 0x52, "hugeudp-share.test", DNS_T_TXT, true, 512);
    send(s[1], q, ql, 0);
    ssize_t n0 = recv(s[0], r, sizeof(r), 0);
    CHECK(n0 > 1100 && !(r[2] & 0x02));
    n0 = recv(s[1], r, sizeof(r), 0);
    CHECK(n0 > 12 && n0 <= 512 && (r[2] & 0x02));
    CHECK_EQ_INT(dns_rd16(r), 0x52);

    /* nobody answers: everybody is told */
    s_cfg.upstream_timeout_ms = 200;
    cfg_push();
    for (int i = 0; i < 4; i++) {
        cl_send(s[i], (uint16_t)(0x60 + i), "drop-same.test", false, 0);
    }
    for (int i = 0; i < 4; i++) {
        CHECK(recv(s[i], r, sizeof(r), 0) > 0);
        CHECK_EQ_INT(dns_rd16(r), 0x60 + i);
        CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    }
    CHECK(wait_pending(0));

    /* three attempts within the total time, the last one may be shorter */
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    before = up_count();
    int64_t t0 = plat_ms();
    cl_send(s[0], 0x70, "drop-third.test", false, 0);
    for (int i = 1; i <= 3; i++) {
        for (int k = 0; k < 100 && up_count() < before + i; k++) {
            plat_sleep_ms(10);
        }
        CHECK_EQ_INT(up_count(), before + i);
        plat_sleep_ms(20);
        plat_host_advance_ms(1510);
    }
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK(plat_ms() - t0 < 5500);
    CHECK_EQ_INT(up_count(), before + 3);

    /* a packet to the upstream was lost: the client asks again after half a
     * second, from a new port or the same one, and gets its answer then, not
     * after the timeout */
    cfg_reset(); /* forget which upstream is down */
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    before = up_count();
    cl_send(s[0], 0x75, "drop1-nudge.test", false, 0);
    for (int k = 0; k < 100 && up_count() < before + 1; k++) {
        plat_sleep_ms(10);
    }
    cl_send(s[1], 0x76, "drop1-nudge.test", false, 0); /* too early to ask upstream again */
    CHECK(wait_pending(2));
    plat_sleep_ms(50);
    CHECK_EQ_INT(up_count(), before + 1);
    plat_host_advance_ms(420);
    t0 = plat_ms();
    cl_send(s[2], 0x77, "drop1-nudge.test", false, 0);
    for (int i = 0; i < 3; i++) {
        ssize_t n = recv(s[i], r, sizeof(r), 0);
        CHECK_EQ_INT(dns_rd16(r), 0x75 + i);
        CHECK_EQ_STR(a_of(r, n > 0 ? (size_t)n : 0, NULL), "93.184.216.34");
    }
    CHECK(plat_ms() - t0 < 500);
    CHECK_EQ_INT(up_count(), before + 2);
    cfg_reset(); /* forget which upstream is down */
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    before = up_count();
    cl_send(s[0], 0x78, "drop1-nudge2.test", false, 0);
    CHECK(wait_pending(1));
    plat_sleep_ms(50);
    plat_host_advance_ms(420);
    cl_send(s[0], 0x78, "drop1-nudge2.test", false, 0);
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(up_count(), before + 2);
    cfg_reset(); /* forget which upstream is down */
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    /* asking again and again does not use up the attempts */
    before = up_count();
    cl_send(s[0], 0x79, "drop-nudge3.test", false, 0);
    CHECK(wait_pending(1));
    plat_sleep_ms(50);
    for (int i = 0; i < 9; i++) {
        plat_host_advance_ms(420);
        cl_send(s[0], 0x79, "drop-nudge3.test", false, 0);
        plat_sleep_ms(30);
        CHECK_EQ_INT(dns_engine_pending(), 1);
    }
    CHECK(up_count() > before + 3 && up_count() <= before + 12);
    plat_host_advance_ms(1000);
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK(wait_pending(0));

    /* the first upstream is dead and clients ask again after a second: it is
     * marked down all the same, then it is not waited for */
    cfg_reset();
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    atomic_store(&U[0].dead, 1);
    for (int i = 0; i < 3; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "dead1-%d.test", i);
        cl_send(s[0], (uint16_t)(0x200 + i), nm, false, 0);
        CHECK(wait_pending(1));
        plat_sleep_ms(30);
        plat_host_advance_ms(1000);
        cl_send(s[0], (uint16_t)(0x200 + i), nm, false, 0);
        CHECK(recv(s[0], r, sizeof(r), 0) > 0);
        CHECK_EQ_INT(dns_rcode(r), 0);
    }
    dns_upstream_stat_t ud[EH_DNS_MAX_UPSTREAMS];
    dns_engine_upstream_stats(ud);
    CHECK(ud[0].down);
    CHECK(!ud[1].down);
    int dead0 = atomic_load(&U[0].count);
    t0 = plat_ms();
    ask("dead1-next.test", DNS_T_A, r);
    CHECK(plat_ms() - t0 < 300);
    /* one lost packet to the only one that works: asked again, not the dead one */
    cl_send(s[0], 0x210, "flaky-1.test", false, 0);
    CHECK(wait_pending(1));
    plat_sleep_ms(30);
    plat_host_advance_ms(1510);
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK_EQ_INT(atomic_load(&U[0].count), dead0);
    /* a name that only gives errors does not get the working one marked down */
    int alive0 = atomic_load(&U[1].count);
    cl_send(s[0], 0x211, "servfail-one.test", false, 0);
    CHECK(wait_pending(1));
    plat_sleep_ms(50);
    plat_host_advance_ms(1510);
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK_EQ_INT(atomic_load(&U[1].count), alive0 + 2);
    dns_engine_upstream_stats(ud);
    CHECK(!ud[1].down);
    atomic_store(&U[0].dead, 0);
    /* packets to the first one never leave (a host in the LAN that is off):
     * the second one is asked soon */
    cfg_reset();
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();
    dns_engine_test_fail_port(U[0].port);
    t0 = plat_ms();
    size_t no = ask("noarp.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, no, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 < 1000);
    /* also when that one is marked down (it works again) */
    dns_engine_test_fail_port(0);
    cfg_reset();
    s_cfg.upstream[0].port = U[1].port;
    s_cfg.upstream[1].port = U[0].port;
    cfg_push();
    atomic_store(&U[0].dead, 1);
    atomic_store(&U[1].dead, 1);
    ask("bothdown.test", DNS_T_A, r);
    ask("bothdown2.test", DNS_T_A, r);
    ask("bothdown3.test", DNS_T_A, r);
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].dead, 0);
    dns_engine_upstream_stats(ud);
    CHECK(ud[0].down && ud[1].down);
    dns_engine_test_fail_port(U[1].port);
    t0 = plat_ms();
    no = ask("noarp2.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, no, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 < 1000);
    /* ... and the silent one is the only one that counts as up */
    dns_engine_test_fail_port(0);
    cfg_reset();
    cfg_push();
    atomic_store(&U[0].dead, 1);
    for (int i = 0; i < 3; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "onedown%d.test", i);
        ask(nm, DNS_T_A, r);
    }
    atomic_store(&U[0].dead, 0);
    dns_engine_upstream_stats(ud);
    CHECK(ud[0].down && !ud[1].down);
    dns_engine_test_fail_port(U[1].port);
    t0 = plat_ms();
    no = ask("noarp3.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, no, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 < 1000);
    dns_engine_test_fail_port(0);
    cfg_reset();
    s_cfg.upstream_timeout_ms = 1500;
    cfg_push();

    /* no memory to send for a moment: a short delay, no SERVFAIL, and the
     * upstream is not blamed for it */
    dns_upstream_stat_t us0[EH_DNS_MAX_UPSTREAMS], us1[EH_DNS_MAX_UPSTREAMS];
    dns_engine_upstream_stats(us0);
    before = up_count();
    dns_engine_test_send_fails(2);
    size_t nf = ask("nomem-a.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, nf, NULL), "93.184.216.34");
    CHECK_EQ_INT(up_count(), before + 1);
    dns_engine_upstream_stats(us1);
    CHECK_EQ_INT(us1[0].sent + us1[1].sent, us0[0].sent + us0[1].sent + 1);
    CHECK_EQ_INT(us1[0].errors + us1[1].errors, us0[0].errors + us0[1].errors);
    /* for ever: SERVFAIL after the total time */
    dns_engine_test_send_fails(1000000);
    cl_send(s[0], 0x71, "nomem-b.test", false, 0);
    CHECK(wait_pending(1));
    plat_host_advance_ms(4600);
    CHECK(recv(s[0], r, sizeof(r), 0) > 0);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    dns_engine_test_send_fails(0);
    CHECK_EQ_INT(up_count(), before + 1);

    /* the source port changes under steady load too, not to a neighbour */
    s_cfg.upstream_timeout_ms = 4000;
    cfg_push();
    int c0 = atomic_load(&U[0].port_changes) + atomic_load(&U[1].port_changes);
    int st0 = atomic_load(&U[0].port_steps) + atomic_load(&U[1].port_steps);
    cl_send(s[0], 0x80, "drop-hold1.test", false, 0);
    for (int i = 0; i < 200; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "port%d.test", i);
        size_t n = ask(nm, DNS_T_A, r);
        CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    }
    CHECK(dns_engine_pending() == 1);
    CHECK(atomic_load(&U[0].port_changes) + atomic_load(&U[1].port_changes) > c0);
    /* and after a minute with few queries */
    plat_host_advance_ms(5000);
    CHECK(wait_pending(0));
    plat_sleep_ms(250);
    ask("port-a.test", DNS_T_A, r);
    int c1 = atomic_load(&U[0].port_changes) + atomic_load(&U[1].port_changes);
    plat_host_advance_ms(61 * 1000);
    plat_sleep_ms(250);
    ask("port-b.test", DNS_T_A, r);
    CHECK_EQ_INT(atomic_load(&U[0].port_changes) + atomic_load(&U[1].port_changes), c1 + 1);
    CHECK(atomic_load(&U[0].port_steps) + atomic_load(&U[1].port_steps) <= st0 + 1); /* by chance: 1 in 1500 */
    for (int i = 0; i < 4; i++) {
        close(s[i]);
    }
    cfg_reset();
}

/* One client fills the table of waiting queries: others are still served. */
static void t_fair_table(void)
{
    uint8_t r[1500];
    qstats_t a, b;
    cfg_reset();
    s_cfg.upstream_timeout_ms = 3000;
    cfg_push();
    int s1 = cl_open(), s2 = cl_open();
    dns_engine_test_client_ip(inet_addr("192.168.1.66"));
    cl_send(s1, 1, "drop-shared.test", false, 0); /* the oldest one, and somebody else waits for it too */
    CHECK(wait_pending(1));
    dns_engine_test_client_ip(inet_addr("192.168.1.77"));
    uint8_t q[512];
    size_t ql = mk_query(q, 2, "drop-shared.test", DNS_T_A, false, 0);
    q[2] &= 0xFE; /* without RD: must not go upstream like that when it takes over */
    send(s2, q, ql, 0);
    CHECK(wait_pending(2));
    dns_engine_test_client_ip(inet_addr("192.168.1.66"));
    for (int i = 0; i < EH_DNS_MAX_PENDING - 2; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "drop-fill%d.test", i);
        cl_send(s1, (uint16_t)(100 + i), nm, false, 0);
        CHECK(wait_pending((uint32_t)(3 + i))); /* the receive queue of the engine is short */
    }
    CHECK(wait_pending(EH_DNS_MAX_PENDING));
    qlog_get_stats(&a);
    /* the same client: no slot left */
    cl_send(s1, 0x999, "full-same.test", false, 0);
    plat_sleep_ms(100);
    qlog_get_stats(&b);
    CHECK_EQ_INT(b.dropped_overload, a.dropped_overload + 1);
    CHECK_EQ_INT(dns_engine_pending(), EH_DNS_MAX_PENDING);
    /* another one takes the oldest slot of the first */
    dns_engine_test_client_ip(inet_addr("192.168.1.88"));
    for (int i = 0; i < 5; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "full-other%d.test", i);
        size_t n = ask(nm, DNS_T_A, r);
        CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    }
    CHECK_EQ_INT(dns_engine_pending(), EH_DNS_MAX_PENDING - 1);
    dns_engine_test_client_ip(0);
    /* the query of the evicted client lives on for the one who asked the same */
    atomic_store(&U[0].last_rd, -1);
    atomic_store(&U[1].last_rd, -1);
    plat_host_advance_ms(3050);
    plat_sleep_ms(250);
    CHECK(atomic_load(&U[0].last_rd) == 1 || atomic_load(&U[1].last_rd) == 1);
    CHECK(atomic_load(&U[0].last_rd) != 0 && atomic_load(&U[1].last_rd) != 0);
    plat_host_advance_ms(1600);
    ssize_t n = recv(s2, r, sizeof(r), 0);
    CHECK(n > 0);
    CHECK_EQ_INT(dns_rd16(r), 2);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK(wait_pending(0));
    close(s1);
    close(s2);
    cfg_reset();
}

static void t_malformed_and_limits(void)
{
    uint8_t q[600], r[1500];
    qstats_t st0, st1;
    qlog_get_stats(&st0);
    /* garbage: dropped */
    memset(q, 0xAB, 40);
    CHECK_EQ_INT(xchg_raw(q, 40, r, sizeof(r), 300), 0);
    CHECK_EQ_INT(xchg_raw(q, 5, r, sizeof(r), 300), 0);
    /* a response sent to us: dropped */
    size_t ql = mk_query(q, 1, "x.test", DNS_T_A, false, 0);
    q[2] |= 0x80;
    CHECK_EQ_INT(xchg_raw(q, ql, r, sizeof(r), 300), 0);
    qlog_get_stats(&st1);
    CHECK(st1.by_status[QS_INVALID] >= st0.by_status[QS_INVALID] + 3);
    /* opcode UPDATE: NOTIMP */
    ql = mk_query(q, 2, "x.test", DNS_T_A, false, 0);
    q[2] |= 0x28;
    size_t n = xchg_raw(q, ql, r, sizeof(r), 2000);
    CHECK(n >= 12);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_NOTIMP);
    /* two questions: FORMERR */
    ql = mk_query(q, 3, "x.test", DNS_T_A, false, 0);
    dns_wr16(q + 4, 2);
    n = xchg_raw(q, ql, r, sizeof(r), 2000);
    CHECK(n >= 12);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_FORMERR);
    /* oversized query (> 512 bytes): FORMERR */
    ql = mk_query(q, 4, "big.query.test", DNS_T_A, false, 0);
    memset(q + ql, 0, 540 - ql);
    n = xchg_raw(q, 540, r, sizeof(r), 2000);
    CHECK(n >= 12);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_FORMERR);

    /* rate limit per client */
    plat_host_advance_ms(61 * 1000); /* fresh window */
    s_cfg.rl_queries = 5;
    s_cfg.rl_window_s = 60;
    cfg_push();
    int refused = 0;
    for (int i = 0; i < 8; i++) {
        n = ask("esphole", DNS_T_A, r);
        refused += n >= 12 && dns_rcode(r) == DNS_RCODE_REFUSED;
    }
    CHECK_EQ_INT(refused, 3);
    plat_host_advance_ms(61 * 1000); /* new window */
    n = ask("esphole", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    cfg_reset();

    /* truncation: big answer over UDP sets TC; TCP gets it all */
    n = ask("big-1.test", DNS_T_TXT, r);
    CHECK(n >= 12);
    CHECK(dns_rd16(r + 2) & DNS_F_TC);
    n = ask_ex("big-2.test", DNS_T_TXT, true, 1232, r, sizeof(r));
    CHECK(n > 1100);
    CHECK(!(dns_rd16(r + 2) & DNS_F_TC));

    /* upstream ignores the 512 byte limit: the engine truncates (TC) */
    n = ask("hugeudp-1.test", DNS_T_TXT, r);
    CHECK_EQ_INT(n, 12 + 16 + 4);
    CHECK(dns_rd16(r + 2) & DNS_F_TC);
    CHECK_EQ_INT(dns_ancount(r), 0);
    CHECK_EQ_INT(dns_rd16(r + 4), 1);

    /* bounded receive queue: a flood of big junk packets is dropped on
     * arrival, real queries asked meanwhile and afterwards are answered */
    CHECK(dns_engine_test_udp_queue() >= EH_DNS_UDP_QUEUE_KB * 1024);
    {
        int f = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(s_port), .sin_addr.s_addr = LO};
        uint8_t junk[1400];
        memset(junk, 0xA5, sizeof(junk));
        int answered = 0;
        for (int round = 0; round < 10; round++) {
            for (int i = 0; i < 100; i++) {
                sendto(f, junk, sizeof(junk), 0, (struct sockaddr *)&to, sizeof(to));
            }
            uint8_t q[64];
            uint16_t id = ++s_id;
            size_t ql = mk_query(q, id, "flood.fwd.test", DNS_T_A, false, 0);
            for (int k = 0; k < 3; k++) { /* like a client: a few tries */
                size_t m = xchg_raw(q, ql, r, sizeof(r), 500);
                if (m >= 12 && dns_rd16(r) == id) {
                    answered++;
                    break;
                }
            }
        }
        close(f);
        CHECK_EQ_INT(answered, 10);
        n = ask("www.fwd.test", DNS_T_A, r);
        CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    }

    /* local_only: clients outside private ranges are refused */
    dns_engine_test_client_ip(inet_addr("8.8.4.4"));
    n = ask("www.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_REFUSED);
    CHECK_EQ_INT(dns_ancount(r), 0);
    s_cfg.local_only = false;
    cfg_push();
    n = ask("www.fwd.test", DNS_T_A, r);
    CHECK_EQ_INT(dns_rcode(r), 0);
    dns_engine_test_client_ip(0);
    cfg_reset();

    /* overload: more parallel queries than pending slots -> some dropped */
    atomic_store(&U[0].dead, 1);
    atomic_store(&U[1].dead, 1);
    qlog_get_stats(&st0);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(s_port);
    a.sin_addr.s_addr = LO;
    for (int i = 0; i < EH_DNS_MAX_PENDING + 20; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "ovl%d.test", i);
        ql = mk_query(q, (uint16_t)(1000 + i), nm, DNS_T_A, false, 0);
        sendto(s, q, ql, 0, (struct sockaddr *)&a, sizeof(a));
        plat_sleep_ms(1); /* fill the table, not the engine's receive queue */
    }
    plat_sleep_ms(100);
    CHECK(dns_engine_pending() > 0);
    plat_sleep_ms(1200);
    close(s);
    qlog_get_stats(&st1);
    CHECK(st1.dropped_overload > st0.dropped_overload);
    CHECK_EQ_INT(dns_engine_pending(), 0);
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].dead, 0);
    cfg_reset();

    /* upstream source port rotation after many queries keeps working */
    for (int i = 0; i < 530; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "rot%d.test", i);
        ask(nm, DNS_T_A, r);
    }
    n = ask("after-rotation.test", DNS_T_A, r);
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
}

static void t_tcp(void)
{
    uint8_t r[8192];
    cfg_reset();
    int s = tcp_open();
    CHECK(s >= 0);
    if (s < 0) {
        return;
    }
    int t0 = atomic_load(&U[0].tcp_count) + atomic_load(&U[1].tcp_count);
    size_t n = tcp_ask(s, "tcp1.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(atomic_load(&U[0].tcp_count) + atomic_load(&U[1].tcp_count), t0 + 1);
    /* several queries on one connection: blocked, local, cached */
    n = tcp_ask(s, "ads.blocked.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    n = tcp_ask(s, "esphole", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    n = tcp_ask(s, "tcp1.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(last_status("tcp1.test"), QS_CACHED);
    /* truncated over UDP -> full over TCP */
    n = tcp_ask(s, "big-3.test", DNS_T_TXT, r, sizeof(r));
    CHECK(n > 1100);
    /* bigger than the inspection buffer: relayed as is */
    n = tcp_ask(s, "bigtcp-1.test", DNS_T_TXT, r, sizeof(r));
    CHECK(n > 5000);
    CHECK_EQ_INT(dns_rd16(r + 6), 1);
    /* CNAME inspection over TCP */
    n = tcp_ask(s, "cname-tcp.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "0.0.0.0");
    /* upstream failure over TCP: SERVFAIL, stale answer if cached */
    n = tcp_ask(s, "ttl5-tcpstale.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    plat_host_advance_ms(10 * 1000);
    atomic_store(&U[0].dead, 1);
    atomic_store(&U[1].dead, 1);
    n = tcp_ask(s, "ttl5-tcpstale.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK_EQ_INT(last_status("ttl5-tcpstale.test"), QS_STALE);
    n = tcp_ask(s, "tcp-nothing.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].dead, 0);
    close(s);

    /* malformed frame closes the connection */
    s = tcp_open();
    uint8_t junk[4] = {0, 2, 0xFF, 0xFF};
    send(s, junk, sizeof(junk), 0);
    CHECK(recv(s, r, sizeof(r), 0) <= 0);
    close(s);

    /* TCP connection to a dead upstream port: fail-over */
    s_cfg.upstream[0].port = 1; /* nothing listens there */
    cfg_push();
    s = tcp_open();
    n = tcp_ask(s, "tcp-failover.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    close(s);

    /* the one that is up does not talk TCP, the other is marked down: it is asked */
    cfg_reset();
    cfg_push();
    atomic_store(&U[0].dead, 1);
    for (int i = 0; i < 3; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "tcp-down%d.test", i);
        ask(nm, DNS_T_A, r);
    }
    dns_upstream_stat_t us[EH_DNS_MAX_UPSTREAMS];
    dns_engine_upstream_stats(us);
    CHECK(us[0].down && !us[1].down);
    atomic_store(&U[0].dead, 0);
    atomic_store(&U[1].tcp_off, 1);
    s = tcp_open();
    n = tcp_ask(s, "tcp-second.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    atomic_store(&U[1].tcp_off, 0);
    /* without RD: recursive upstream, the client's flag in the answer */
    uint8_t q[128];
    size_t ql = mk_query(q + 2, 0x5151, "tcp-rd.test", DNS_T_A, false, 0);
    dns_wr16(q, (uint16_t)ql);
    q[4] &= 0xFE;
    atomic_store(&U[0].last_rd, -1);
    atomic_store(&U[1].last_rd, -1);
    send(s, q, ql + 2, 0);
    CHECK(rd_full(s, q, 2) && dns_rd16(q) < sizeof(r) && rd_full(s, r, dns_rd16(q)));
    CHECK_EQ_INT(r[2] & 1, 0);
    CHECK_EQ_INT(dns_rcode(r), 0);
    CHECK(atomic_load(&U[0].last_rd) == 1 || atomic_load(&U[1].last_rd) == 1);
    /* the same for a big answer that is relayed */
    ql = mk_query(q + 2, 0x5252, "bigtcp-rd.test", DNS_T_TXT, false, 0);
    dns_wr16(q, (uint16_t)ql);
    q[4] &= 0xFE;
    send(s, q, ql + 2, 0);
    CHECK(rd_full(s, q, 2) && dns_rd16(q) > 5000 && dns_rd16(q) < sizeof(r) && rd_full(s, r, dns_rd16(q)));
    CHECK_EQ_INT(dns_rd16(r), 0x5252);
    CHECK_EQ_INT(r[2] & 1, 0);
    n = tcp_ask(s, "bigtcp-rd2.test", DNS_T_TXT, r, sizeof(r));
    CHECK(n > 5000 && (r[2] & 1));
    close(s);

    /* TCP disabled: connection is closed without an answer */
    s_cfg.tcp_enabled = false;
    cfg_push();
    s = tcp_open();
    if (s >= 0) {
        n = tcp_ask(s, "tcp2.test", DNS_T_A, r, sizeof(r));
        CHECK_EQ_INT(n, 0);
        close(s);
    }
    cfg_reset();
    qstats_t st;
    qlog_get_stats(&st);
    CHECK(st.tcp_queries >= 9);
}

/* Does anything (an accept or a refusal) come back from this address? */
static bool tcp_reacts(uint32_t ip, uint16_t port, int timeout_ms)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = ip;
    fcntl(s, F_SETFL, O_NONBLOCK);
    bool r = connect(s, (struct sockaddr *)&a, sizeof(a)) == 0 || errno != EINPROGRESS;
    if (!r) {
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        struct timeval tv = {0, timeout_ms * 1000};
        r = select(s + 1, NULL, &wf, NULL, &tv) == 1;
    }
    close(s);
    return r;
}

/* Connection closed by the engine within ms? */
static bool closed_within(int s, int ms)
{
    uint8_t b;
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(s, &b, 1, 0);
    return n == 0 || (n < 0 && errno == ECONNRESET);
}

/* The TCP task must never wait longer than the task watchdog allows (15 s on
 * the device), and one bad client must not keep the others out. */
static void t_tcp_slow(void)
{
    uint8_t r[8192];
    cfg_reset();
    plat_host_wdt_reset();

    /* a client that stalls inside the length prefix does not block others */
    const uint8_t part[8] = {0, 40, 1, 2, 3, 4, 5, 6};
    int bad[4];
    bad[0] = tcp_open();
    send(bad[0], part, 1, 0);
    plat_sleep_ms(50);
    int64_t t0 = plat_ms();
    int s = tcp_open();
    size_t n = tcp_ask(s, "esphole", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    CHECK(plat_ms() - t0 < 400);
    close(s);

    /* all slots taken by stalled clients: the oldest one has to go */
    for (int i = 1; i < 4; i++) {
        bad[i] = tcp_open();
        send(bad[i], part, 5, 0);
    }
    t0 = plat_ms();
    s = tcp_open();
    n = tcp_ask(s, "esphole", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "192.168.1.2");
    CHECK(plat_ms() - t0 < 2500);
    CHECK(closed_within(bad[0], 500));

    /* trickling bytes does not extend the time for one query */
    uint8_t b = 0;
    for (int i = 0; i < 15; i++) {
        send(bad[3], &b, 1, 0);
        plat_sleep_ms(100);
    }
    plat_host_advance_ms(5000);
    send(bad[3], &b, 1, 0);
    CHECK(closed_within(bad[3], 1000));
    CHECK(closed_within(s, 1000)); /* idle: the same limit */
    close(s);
    for (int i = 0; i < 4; i++) {
        close(bad[i]);
    }

    /* 16 queries on one connection, in one burst (pipelined), then it is closed */
    s = tcp_open();
    uint8_t q[600], l[2];
    for (int i = 0; i < 16; i++) {
        size_t ql = mk_query(q + 2, (uint16_t)(500 + i), "esphole", DNS_T_A, false, 0);
        dns_wr16(q, (uint16_t)ql);
        send(s, q, ql + 2, 0);
    }
    int got = 0;
    while (got < 16 && rd_full(s, l, 2) && rd_full(s, r, dns_rd16(l))) {
        CHECK_EQ_INT(dns_rd16(r), 500 + got);
        got++;
    }
    CHECK_EQ_INT(got, 16);
    CHECK(closed_within(s, 1000));
    close(s);

    /* an upstream that accepts but never answers leaves time for the next one */
    int dead = bind_lo(SOCK_STREAM, 0);
    listen(dead, 16);
    s_cfg.upstream[0].port = sock_port(dead);
    s_cfg.upstream_timeout_ms = 4000;
    cfg_push();
    struct timeval tv = {30, 0};
    s = tcp_open();
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    t0 = plat_ms();
    n = tcp_ask(s, "tcp-silent.test", DNS_T_A, r, sizeof(r));
    CHECK_EQ_STR(a_of(r, n, NULL), "93.184.216.34");
    CHECK(plat_ms() - t0 < 4000);

    /* no upstream reachable, longest timeout: used to take 3 x 8 s without
     * feeding the watchdog, i.e. a reboot.  macOS has no host 127.0.0.2, SYNs
     * vanish there; elsewhere the silent listener is used instead. */
    uint32_t hole = htonl(0x7F000002);
    if (tcp_reacts(hole, sock_port(dead), 200)) {
        hole = LO;
    }
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        s_cfg.upstream[i].ip = hole;
        s_cfg.upstream[i].port = sock_port(dead);
    }
    cfg_push();
    t0 = plat_ms();
    n = tcp_ask(s, "tcp-alldead.test", DNS_T_A, r, sizeof(r));
    CHECK(n >= 12);
    CHECK_EQ_INT(dns_rcode(r), DNS_RCODE_SERVFAIL);
    CHECK(plat_ms() - t0 < 7000);
    close(s);
    close(dead);
    cfg_reset();
    plat_sleep_ms(300); /* a hanging task reports its gap when it feeds again */
    int64_t gap = plat_host_wdt_max_gap();
    if (gap >= 1500) {
        fprintf(stderr, "watchdog not fed for %lld ms\n", (long long)gap);
    }
    CHECK(gap < 1500);
}

void test_engine(void)
{
    rules_init();
    cache_init();
    qlog_init(64);
    make_db();
    fake_start(&U[0], 0);
    fake_start(&U[1], 1);

    /* free port for the engine (UDP and TCP) */
    int probe = bind_lo(SOCK_DGRAM, 0);
    s_port = sock_port(probe);
    close(probe);
    cfg_reset();
    dns_engine_set_netinfo(inet_addr("192.168.1.2"), inet_addr("255.255.255.0"), inet_addr("192.168.1.1"));
    CHECK(!dns_engine_running());
    CHECK(dns_engine_start(s_port));
    CHECK(dns_engine_start(s_port)); /* second start is a no-op */
    CHECK(dns_engine_running());
    plat_sleep_ms(200);
    uint32_t hb = dns_engine_heartbeat();
    plat_sleep_ms(250);
    CHECK(dns_engine_heartbeat() != hb);

    t_forward_and_cache();
    t_blocking();
    t_cname();
    t_local();
    t_upstream_failures();
    t_same_question();
    t_fair_table();
    t_malformed_and_limits();
    t_tcp();
    t_tcp_slow();
}
