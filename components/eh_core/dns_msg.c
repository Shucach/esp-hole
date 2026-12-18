/*
 * dns_msg.c - DNS wire format parsing and building.
 */
#include "dns_msg.h"

#include <stdio.h>
#include <string.h>

static inline bool plain_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

int dns_parse_query(const uint8_t *pkt, size_t len, dns_query_t *q)
{
    q->name[0] = '\0';
    q->name_len = 0;
    q->nlabels = 0;
    q->name_plain = false;
    q->q_end = 0;
    q->has_edns = false;
    q->edns_do = false;
    q->edns_version = 0;
    q->edns_size = 512;
    q->opt_off = 0;
    q->qtype = 0;
    q->qclass = 0;
    if (len < DNS_HDR_LEN) {
        return -1;
    }
    q->id = dns_rd16(pkt);
    q->flags = dns_rd16(pkt + 2);
    if (q->flags & DNS_F_QR) {
        return -1; /* not a query */
    }
    if (q->flags & DNS_F_OPCODE) {
        return DNS_RCODE_NOTIMP;
    }
    uint16_t qd = dns_rd16(pkt + 4), an = dns_rd16(pkt + 6), ns = dns_rd16(pkt + 8), ar = dns_rd16(pkt + 10);
    if (qd != 1 || an != 0 || ns != 0 || ar > 4) {
        return DNS_RCODE_FORMERR;
    }
    size_t off = DNS_HDR_LEN, wire = 0, o = 0;
    bool plain = true;
    for (;;) {
        if (off >= len) {
            return DNS_RCODE_FORMERR;
        }
        uint8_t l = pkt[off];
        if (l == 0) {
            off++;
            wire++;
            break;
        }
        if (l > 63 || off + 1 + l > len) {
            return DNS_RCODE_FORMERR; /* also rejects compression pointers */
        }
        wire += 1u + l;
        if (wire > 254) {
            return DNS_RCODE_FORMERR;
        }
        if (o) {
            q->name[o++] = '.';
        }
        for (uint8_t i = 0; i < l; i++) {
            uint8_t c = pkt[off + 1 + i];
            if (c >= 'A' && c <= 'Z') {
                c = (uint8_t)(c + 32);
            }
            if (!plain_char(c)) {
                plain = false;
                if (c == '.' || c < 0x21 || c > 0x7E) {
                    c = '?';
                }
            }
            q->name[o++] = (char)c;
        }
        q->nlabels++;
        off += 1u + l;
    }
    q->name[o] = '\0';
    q->name_len = (uint8_t)o;
    q->name_plain = plain && o > 0;
    if (off + 4 > len) {
        return DNS_RCODE_FORMERR;
    }
    q->qtype = dns_rd16(pkt + off);
    q->qclass = dns_rd16(pkt + off + 2);
    off += 4;
    q->q_end = (uint16_t)off;
    for (uint16_t i = 0; i < ar; i++) {
        size_t start = off;
        int n = dns_skip_name(pkt, len, off);
        if (n < 0 || (size_t)n + 10 > len) {
            return DNS_RCODE_FORMERR;
        }
        off = (size_t)n;
        uint16_t type = dns_rd16(pkt + off), cls = dns_rd16(pkt + off + 2);
        uint32_t ttl = dns_rd32(pkt + off + 4);
        uint16_t rdlen = dns_rd16(pkt + off + 8);
        if (off + 10 + rdlen > len) {
            return DNS_RCODE_FORMERR;
        }
        if (type == DNS_T_OPT) {
            if (q->has_edns || pkt[start] != 0) {
                return DNS_RCODE_FORMERR;
            }
            q->has_edns = true;
            q->edns_size = cls < 512 ? 512 : cls;
            q->edns_version = (uint8_t)(ttl >> 16);
            q->edns_do = (ttl & 0x8000) != 0;
            q->opt_off = (uint16_t)start;
        }
        off += 10u + rdlen;
    }
    return 0;
}

size_t dns_reply_init(const uint8_t *qpkt, const dns_query_t *q, uint8_t *out, size_t cap, uint8_t rcode)
{
    size_t qlen = q->q_end ? (size_t)q->q_end - DNS_HDR_LEN : 0;
    if (cap < DNS_HDR_LEN + qlen) {
        return 0;
    }
    memset(out, 0, DNS_HDR_LEN);
    dns_wr16(out, q->id);
    dns_wr16(out + 2, (uint16_t)(DNS_F_QR | DNS_F_RA | (q->flags & (DNS_F_RD | DNS_F_CD)) | (rcode & 0x0F)));
    if (qlen) {
        dns_wr16(out + 4, 1);
        memcpy(out + DNS_HDR_LEN, qpkt + DNS_HDR_LEN, qlen);
    }
    return DNS_HDR_LEN + qlen;
}

static void inc_count(uint8_t *out, size_t at)
{
    dns_wr16(out + at, (uint16_t)(dns_rd16(out + at) + 1));
}

size_t dns_add_answer(uint8_t *out, size_t len, size_t cap, uint16_t type, uint32_t ttl, const void *rdata,
                      uint16_t rdlen)
{
    if (!len || len + 12u + rdlen > cap || dns_rd16(out + 4) == 0) {
        return 0;
    }
    uint8_t *p = out + len;
    dns_wr16(p, 0xC00C);
    dns_wr16(p + 2, type);
    dns_wr16(p + 4, DNS_CLASS_IN);
    dns_wr32(p + 6, ttl);
    dns_wr16(p + 10, rdlen);
    memcpy(p + 12, rdata, rdlen);
    inc_count(out, 6);
    return len + 12u + rdlen;
}

static int encode_name(const char *name, uint8_t *out, size_t cap)
{
    size_t o = 0, nl = strlen(name);
    size_t i = 0;
    while (i < nl) {
        size_t j = i;
        while (j < nl && name[j] != '.') {
            j++;
        }
        size_t l = j - i;
        if (l == 0 || l > 63 || o + 1 + l + 1 > cap) {
            return -1;
        }
        out[o++] = (uint8_t)l;
        memcpy(out + o, name + i, l);
        o += l;
        i = j + 1;
    }
    if (o + 1 > cap) {
        return -1;
    }
    out[o++] = 0;
    return (int)o;
}

size_t dns_add_answer_name(uint8_t *out, size_t len, size_t cap, uint16_t type, uint32_t ttl, const char *name)
{
    uint8_t wire[256];
    int n = encode_name(name, wire, sizeof(wire));
    if (n < 0) {
        return 0;
    }
    return dns_add_answer(out, len, cap, type, ttl, wire, (uint16_t)n);
}

size_t dns_add_soa(uint8_t *out, size_t len, size_t cap, const char *zone_host, uint32_t ttl)
{
    uint8_t rd[200];
    int n1 = encode_name(zone_host, rd, 64);
    if (n1 < 0 || !len || dns_rd16(out + 4) == 0) {
        return 0;
    }
    char rname[80];
    snprintf(rname, sizeof(rname), "hostmaster.%s", zone_host);
    int n2 = encode_name(rname, rd + n1, 96);
    if (n2 < 0) {
        return 0;
    }
    size_t o = (size_t)(n1 + n2);
    dns_wr32(rd + o, 1);        /* serial */
    dns_wr32(rd + o + 4, 3600); /* refresh */
    dns_wr32(rd + o + 8, 600);  /* retry */
    dns_wr32(rd + o + 12, 86400);
    dns_wr32(rd + o + 16, ttl); /* minimum (negative TTL) */
    o += 20;
    if (len + 12 + o > cap) {
        return 0;
    }
    uint8_t *p = out + len;
    dns_wr16(p, 0xC00C);
    dns_wr16(p + 2, DNS_T_SOA);
    dns_wr16(p + 4, DNS_CLASS_IN);
    dns_wr32(p + 6, ttl);
    dns_wr16(p + 10, (uint16_t)o);
    memcpy(p + 12, rd, o);
    inc_count(out, 8);
    return len + 12 + o;
}

size_t dns_add_opt(uint8_t *out, size_t len, size_t cap, uint16_t udp_size, bool do_bit, int ede, const char *ede_text)
{
    size_t tl = (ede >= 0 && ede_text) ? strlen(ede_text) : 0;
    if (tl > 64) {
        tl = 64;
    }
    uint16_t rdlen = ede >= 0 ? (uint16_t)(4 + 2 + tl) : 0;
    if (!len || len + 11u + rdlen > cap) {
        return 0;
    }
    uint8_t *p = out + len;
    p[0] = 0;
    dns_wr16(p + 1, DNS_T_OPT);
    dns_wr16(p + 3, udp_size);
    dns_wr32(p + 5, do_bit ? 0x8000u : 0u);
    dns_wr16(p + 9, rdlen);
    if (ede >= 0) {
        dns_wr16(p + 11, 15); /* option code: Extended DNS Error */
        dns_wr16(p + 13, (uint16_t)(2 + tl));
        dns_wr16(p + 15, (uint16_t)ede);
        memcpy(p + 17, ede_text, tl);
    }
    inc_count(out, 10);
    return len + 11u + rdlen;
}

int dns_read_name(const uint8_t *pkt, size_t len, size_t off, char *out, size_t *next, bool *plain)
{
    size_t pos = off, o = 0, wire = 0;
    bool jumped = false, pl = true;
    int hops = 0;
    for (;;) {
        if (pos >= len) {
            return -1;
        }
        uint8_t l = pkt[pos];
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= len) {
                return -1;
            }
            size_t ptr = (size_t)(l & 0x3F) << 8 | pkt[pos + 1];
            if (ptr >= pos || ++hops > 64) {
                return -1; /* forward pointers could loop */
            }
            if (!jumped && next) {
                *next = pos + 2;
            }
            jumped = true;
            pos = ptr;
            continue;
        }
        if (l & 0xC0) {
            return -1;
        }
        if (l == 0) {
            if (!jumped && next) {
                *next = pos + 1;
            }
            break;
        }
        if (pos + 1 + l > len) {
            return -1;
        }
        wire += 1u + l;
        if (wire > 254) {
            return -1;
        }
        if (o) {
            out[o++] = '.';
        }
        for (uint8_t i = 0; i < l; i++) {
            uint8_t c = pkt[pos + 1 + i];
            if (c >= 'A' && c <= 'Z') {
                c = (uint8_t)(c + 32);
            }
            if (!plain_char(c)) {
                pl = false;
                if (c == '.' || c < 0x21 || c > 0x7E) {
                    c = '?';
                }
            }
            out[o++] = (char)c;
        }
        pos += 1u + l;
    }
    out[o] = '\0';
    if (plain) {
        *plain = pl && o > 0;
    }
    return (int)o;
}

int dns_skip_name(const uint8_t *pkt, size_t len, size_t off)
{
    size_t pos = off, wire = 0;
    for (;;) {
        if (pos >= len) {
            return -1;
        }
        uint8_t l = pkt[pos];
        if ((l & 0xC0) == 0xC0) {
            return pos + 1 < len ? (int)(pos + 2) : -1;
        }
        if (l & 0xC0) {
            return -1;
        }
        if (l == 0) {
            return (int)(pos + 1);
        }
        wire += 1u + l;
        if (wire > 254 || pos + 1 + l > len) {
            return -1;
        }
        pos += 1u + l;
    }
}

int dns_walk(const uint8_t *pkt, size_t len, dns_rr_cb cb, void *ctx)
{
    if (len < DNS_HDR_LEN) {
        return -1;
    }
    uint16_t cnt[4] = {dns_rd16(pkt + 4), dns_rd16(pkt + 6), dns_rd16(pkt + 8), dns_rd16(pkt + 10)};
    size_t off = DNS_HDR_LEN;
    for (uint16_t i = 0; i < cnt[0]; i++) {
        int n = dns_skip_name(pkt, len, off);
        if (n < 0 || (size_t)n + 4 > len) {
            return -1;
        }
        off = (size_t)n + 4;
    }
    bool stop = false;
    for (uint8_t s = 1; s <= 3; s++) {
        for (uint16_t i = 0; i < cnt[s]; i++) {
            dns_rr_t rr;
            rr.section = s;
            rr.name_off = (uint16_t)off;
            int n = dns_skip_name(pkt, len, off);
            if (n < 0 || (size_t)n + 10 > len) {
                return -1;
            }
            off = (size_t)n;
            rr.type = dns_rd16(pkt + off);
            rr.cls = dns_rd16(pkt + off + 2);
            rr.ttl_off = (uint16_t)(off + 4);
            rr.ttl = dns_rd32(pkt + off + 4);
            rr.rdlen = dns_rd16(pkt + off + 8);
            rr.rdata_off = (uint16_t)(off + 10);
            off += 10;
            if (off + rr.rdlen > len) {
                return -1;
            }
            off += rr.rdlen;
            if (!stop && cb && !cb(ctx, pkt, len, &rr)) {
                stop = true; /* keep validating the structure */
            }
        }
    }
    return 0;
}

typedef struct {
    uint32_t min_an;
    uint16_t n_an;
    bool soa;
    uint32_t soa_ttl;
} ttl_ctx_t;

static bool ttl_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    (void)len;
    ttl_ctx_t *t = ctx;
    if (rr->section == 1) {
        t->n_an++;
        if (rr->ttl < t->min_an) {
            t->min_an = rr->ttl;
        }
    } else if (rr->section == 2 && rr->type == DNS_T_SOA && rr->rdlen >= 22 && !t->soa) {
        uint32_t minimum = dns_rd32(pkt + rr->rdata_off + rr->rdlen - 4);
        t->soa = true;
        t->soa_ttl = rr->ttl < minimum ? rr->ttl : minimum;
    }
    return true;
}

bool dns_cache_ttl(const uint8_t *pkt, size_t len, uint32_t *ttl)
{
    if (len < DNS_HDR_LEN) {
        return false;
    }
    uint16_t flags = dns_rd16(pkt + 2);
    uint8_t rcode = flags & DNS_F_RCODE;
    if (flags & DNS_F_TC || (rcode != DNS_RCODE_NOERROR && rcode != DNS_RCODE_NXDOMAIN)) {
        return false;
    }
    ttl_ctx_t t = {.min_an = UINT32_MAX};
    if (dns_walk(pkt, len, ttl_cb, &t) != 0) {
        return false;
    }
    if (rcode == DNS_RCODE_NOERROR && t.n_an > 0) {
        *ttl = t.min_an;
    } else if (t.soa) {
        *ttl = t.soa_ttl;
    } else {
        return false;
    }
    /* Signed 32-bit TTL values with the top bit set are treated as 0 (RFC 2181). */
    if (*ttl & 0x80000000u) {
        *ttl = 0;
    }
    return *ttl > 0;
}

typedef struct {
    uint8_t *pkt;
    uint32_t elapsed, floor;
} adj_ctx_t;

static bool adj_cb(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr)
{
    (void)pkt;
    (void)len;
    adj_ctx_t *a = ctx;
    if (rr->type == DNS_T_OPT) {
        return true;
    }
    uint32_t t = rr->ttl & 0x80000000u ? 0 : rr->ttl;
    t = t > a->elapsed ? t - a->elapsed : 0;
    if (t < a->floor) {
        t = a->floor;
    }
    dns_wr32(a->pkt + rr->ttl_off, t);
    return true;
}

void dns_ttl_adjust(uint8_t *pkt, size_t len, uint32_t elapsed, uint32_t floor)
{
    adj_ctx_t a = {pkt, elapsed, floor};
    dns_walk(pkt, len, adj_cb, &a);
}

bool dns_same_question(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, size_t q_end)
{
    if (q_end <= DNS_HDR_LEN || alen < q_end || blen < q_end) {
        return false;
    }
    if (dns_rd16(a + 4) != 1 || dns_rd16(b + 4) != 1) {
        return false;
    }
    return memcmp(a + DNS_HDR_LEN, b + DNS_HDR_LEN, q_end - DNS_HDR_LEN) == 0;
}

void dns_set_edns_size(uint8_t *pkt, size_t opt_off, uint16_t size)
{
    dns_wr16(pkt + opt_off + 3, size);
}

const char *dns_type_name(uint16_t type, char buf[12])
{
    switch (type) {
    case DNS_T_A: return "A";
    case DNS_T_NS: return "NS";
    case DNS_T_CNAME: return "CNAME";
    case DNS_T_SOA: return "SOA";
    case DNS_T_PTR: return "PTR";
    case DNS_T_MX: return "MX";
    case DNS_T_TXT: return "TXT";
    case DNS_T_AAAA: return "AAAA";
    case DNS_T_SRV: return "SRV";
    case DNS_T_SVCB: return "SVCB";
    case DNS_T_HTTPS: return "HTTPS";
    case DNS_T_ANY: return "ANY";
    default:
        snprintf(buf, 12, "TYPE%u", (unsigned)type);
        return buf;
    }
}
