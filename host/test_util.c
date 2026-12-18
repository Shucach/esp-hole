/* test_util.c - DNS packet builders and readers shared by the host tests. */
#include "test_util.h"

#include <string.h>

/* Build a query for name/type; returns length. */
size_t mk_query(uint8_t *b, uint16_t id, const char *name, uint16_t type, bool edns, uint16_t esize)
{
    memset(b, 0, 12);
    dns_wr16(b, id);
    dns_wr16(b + 2, DNS_F_RD);
    dns_wr16(b + 4, 1);
    size_t o = 12;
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
    dns_wr16(b + o, type);
    dns_wr16(b + o + 2, 1);
    o += 4;
    if (edns) {
        dns_wr16(b + 10, 1);
        b[o++] = 0;
        dns_wr16(b + o, DNS_T_OPT);
        dns_wr16(b + o + 2, esize);
        dns_wr32(b + o + 4, 0x8000);
        dns_wr16(b + o + 8, 0);
        o += 10;
    }
    return o;
}

/* Build a response: www.example.com CNAME cdn.tracker.net, cdn.tracker.net A 1.2.3.4 */
size_t mk_cname_resp(uint8_t *b, const uint8_t *q, size_t qlen_noedns, uint32_t ttl1, uint32_t ttl2)
{
    memcpy(b, q, qlen_noedns);
    dns_wr16(b + 2, DNS_F_QR | DNS_F_RD | DNS_F_RA);
    dns_wr16(b + 6, 2);
    dns_wr16(b + 10, 0);
    size_t o = qlen_noedns;
    /* CNAME */
    dns_wr16(b + o, 0xC00C);
    dns_wr16(b + o + 2, DNS_T_CNAME);
    dns_wr16(b + o + 4, 1);
    dns_wr32(b + o + 6, ttl1);
    static const uint8_t target[] = {3, 'c', 'd', 'n', 7, 't', 'r', 'a', 'c', 'k', 'e', 'r', 3, 'n', 'e', 't', 0};
    dns_wr16(b + o + 10, sizeof(target));
    memcpy(b + o + 12, target, sizeof(target));
    size_t tgt_off = o + 12;
    o += 12 + sizeof(target);
    /* A, owner = pointer to target */
    dns_wr16(b + o, (uint16_t)(0xC000 | tgt_off));
    dns_wr16(b + o + 2, DNS_T_A);
    dns_wr16(b + o + 4, 1);
    dns_wr32(b + o + 6, ttl2);
    dns_wr16(b + o + 10, 4);
    b[o + 12] = 1;
    b[o + 13] = 2;
    b[o + 14] = 3;
    b[o + 15] = 4;
    return o + 16;
}


size_t dns_ancount(const uint8_t *r)
{
    return dns_rd16(r + 6);
}

int dns_rcode(const uint8_t *r)
{
    return r[3] & DNS_F_RCODE;
}

typedef struct {
    uint16_t type;
    uint8_t *out;
    size_t cap;
    size_t found;
    uint32_t ttl;
    int ede;
} find_ctx_t;

static bool find_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    find_ctx_t *f = ctx;
    if (rr->type == DNS_T_OPT) {
        /* EDNS options: code(2) len(2) data */
        size_t o = rr->rdata_off, end = o + rr->rdlen;
        while (o + 4 <= end) {
            uint16_t code = dns_rd16(pkt + o), ol = dns_rd16(pkt + o + 2);
            if (code == 15 && ol >= 2) {
                f->ede = dns_rd16(pkt + o + 4);
            }
            o += 4 + ol;
        }
        return true;
    }
    if (rr->section == 1 && rr->type == f->type && !f->found) {
        size_t n = rr->rdlen < f->cap ? rr->rdlen : f->cap;
        if (f->out) {
            memcpy(f->out, pkt + rr->rdata_off, n);
        }
        f->found = rr->rdlen ? rr->rdlen : 1;
        f->ttl = rr->ttl;
    }
    return true;
}

size_t dns_find_answer(const uint8_t *r, size_t len, uint16_t type, void *rdata, size_t cap, uint32_t *ttl)
{
    find_ctx_t f = {type, rdata, cap, 0, 0, -1};
    if (dns_walk(r, len, find_cb, &f) != 0) {
        return 0;
    }
    if (ttl) {
        *ttl = f.ttl;
    }
    return f.found;
}

int dns_find_ede(const uint8_t *r, size_t len)
{
    find_ctx_t f = {0, NULL, 0, 0, 0, -1};
    dns_walk(r, len, find_cb, &f);
    return f.ede;
}
