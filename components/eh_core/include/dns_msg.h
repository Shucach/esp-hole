/*
 * dns_msg.h - bounds-checked DNS wire format helpers (RFC 1035, 6891, 8914).
 * Nothing here allocates memory; every read is checked against the packet
 * length, compression pointers may only point backwards (no loops).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNS_HDR_LEN 12

enum {
    DNS_RCODE_NOERROR = 0,
    DNS_RCODE_FORMERR = 1,
    DNS_RCODE_SERVFAIL = 2,
    DNS_RCODE_NXDOMAIN = 3,
    DNS_RCODE_NOTIMP = 4,
    DNS_RCODE_REFUSED = 5,
};

enum {
    DNS_T_A = 1,
    DNS_T_NS = 2,
    DNS_T_CNAME = 5,
    DNS_T_SOA = 6,
    DNS_T_PTR = 12,
    DNS_T_MX = 15,
    DNS_T_TXT = 16,
    DNS_T_AAAA = 28,
    DNS_T_SRV = 33,
    DNS_T_OPT = 41,
    DNS_T_SVCB = 64,
    DNS_T_HTTPS = 65,
    DNS_T_ANY = 255,
};

#define DNS_CLASS_IN 1

#define DNS_F_QR 0x8000
#define DNS_F_OPCODE 0x7800
#define DNS_F_AA 0x0400
#define DNS_F_TC 0x0200
#define DNS_F_RD 0x0100
#define DNS_F_RA 0x0080
#define DNS_F_AD 0x0020
#define DNS_F_CD 0x0010
#define DNS_F_RCODE 0x000F

/* EDE info-codes (RFC 8914) */
#define DNS_EDE_BLOCKED 15
#define DNS_EDE_FILTERED 17

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    uint16_t q_end;       /* offset just past the question */
    uint8_t name_len;     /* length of `name` */
    uint8_t nlabels;
    bool name_plain;      /* all labels [a-z0-9-_] -> list lookups apply */
    bool has_edns;
    bool edns_do;
    uint8_t edns_version;
    uint16_t edns_size;
    uint16_t opt_off;     /* offset of the OPT RR (its root name byte) */
    char name[256];       /* lower-case, dotted, no trailing dot, "" = root */
} dns_query_t;

/*
 * Parse and validate a query.
 * Returns 0 if valid, a positive RCODE (FORMERR/NOTIMP) when the query must be
 * answered with an error, or -1 when it must be dropped silently.
 */
int dns_parse_query(const uint8_t *pkt, size_t len, dns_query_t *q);

static inline uint16_t dns_rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}
static inline uint32_t dns_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline void dns_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static inline void dns_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/*
 * Start a reply to `q` (parsed from `qpkt`): header + echoed question.
 * rcode and flags: QR, RA, RD/CD copied from the query.  Returns length or 0.
 * If the question could not be parsed (q->q_end == 0) only a header is built.
 */
size_t dns_reply_init(const uint8_t *qpkt, const dns_query_t *q, uint8_t *out, size_t cap, uint8_t rcode);

/* Append an answer RR (owner = question name via pointer 0xC00C). */
size_t dns_add_answer(uint8_t *out, size_t len, size_t cap, uint16_t type, uint32_t ttl, const void *rdata,
                      uint16_t rdlen);
/* Append a PTR/CNAME style answer whose RDATA is a domain name (dotted). */
size_t dns_add_answer_name(uint8_t *out, size_t len, size_t cap, uint16_t type, uint32_t ttl, const char *name);
/* Append an SOA in the authority section (for negative answers). */
size_t dns_add_soa(uint8_t *out, size_t len, size_t cap, const char *zone_host, uint32_t ttl);
/* Append OPT (EDNS) to the additional section; ede < 0 for none. */
size_t dns_add_opt(uint8_t *out, size_t len, size_t cap, uint16_t udp_size, bool do_bit, int ede, const char *ede_text);

/* Read a (possibly compressed) name at `off`.  Writes a lower-case dotted
 * name to `out` (256 bytes), sets *next to the offset after the name in the
 * original position.  Returns name length or -1 if malformed. */
int dns_read_name(const uint8_t *pkt, size_t len, size_t off, char *out, size_t *next, bool *plain);
/* Skip a name; returns next offset or -1. */
int dns_skip_name(const uint8_t *pkt, size_t len, size_t off);

typedef struct {
    uint8_t section; /* 1 = answer, 2 = authority, 3 = additional */
    uint16_t type;
    uint16_t cls;
    uint32_t ttl;
    uint16_t rdlen;
    uint16_t name_off;
    uint16_t ttl_off;
    uint16_t rdata_off;
} dns_rr_t;

/* Callback returns false to stop the walk early. */
typedef bool (*dns_rr_cb)(void *ctx, const uint8_t *pkt, size_t len, const dns_rr_t *rr);

/* Validate the whole message structure and call cb for each RR.
 * Returns 0 if well-formed, -1 otherwise. */
int dns_walk(const uint8_t *pkt, size_t len, dns_rr_cb cb, void *ctx);

/*
 * Compute the cache lifetime of a response:
 *   NOERROR with answers  -> min TTL of answer RRs
 *   NXDOMAIN / NODATA     -> min(SOA TTL, SOA MINIMUM) from authority
 * Returns false if the response must not be cached.
 */
bool dns_cache_ttl(const uint8_t *pkt, size_t len, uint32_t *ttl);

/* Decrease every RR TTL (except OPT) by `elapsed`, not below `floor`. */
void dns_ttl_adjust(uint8_t *pkt, size_t len, uint32_t elapsed, uint32_t floor);

/* True if the question sections (bytes 12..q_end) are identical. */
bool dns_same_question(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, size_t q_end);

/* Set the advertised UDP payload size in an OPT RR at `opt_off`. */
void dns_set_edns_size(uint8_t *pkt, size_t opt_off, uint16_t size);

const char *dns_type_name(uint16_t type, char buf[12]);

#ifdef __cplusplus
}
#endif
