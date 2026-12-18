/*
 * dns_cache.h - bounded DNS response cache.
 *
 * Fixed arena with three slot classes (128/256/512 bytes); no allocation on
 * the DNS path.  Entries are keyed by (qname case-insensitive, qtype, qclass,
 * EDNS/DO/CD flags).  TTLs are decremented on retrieval; expired entries can
 * be served "stale" (RFC 8767) when every upstream fails.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_msg.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CACHE_KF_EDNS 0x01
#define CACHE_KF_DO 0x02
#define CACHE_KF_CD 0x04

#define CACHE_EF_CNAME_BLOCKED 0x01 /* cached decision: answer is blocked */

#define CACHE_STALE_MAX_S 86400u
#define CACHE_STALE_TTL 30u

typedef struct {
    uint32_t capacity;
    uint32_t used;
    uint32_t hits;
    uint32_t misses;
    uint32_t inserts;
    uint32_t evictions;
    uint32_t stale_served;
    uint32_t bytes;
} cache_stats_t;

bool cache_init(void);
void cache_flush(void);

/*
 * Give the cache memory (~37 KB on the C3) back to the heap while a blocklist
 * is being downloaded, and take it again afterwards.  While suspended every
 * lookup is a miss and nothing is stored; safe to call while DNS is running.
 * cache_resume() is a no-op when active and returns false if the heap has no
 * room (call it again later).
 */
void cache_suspend(void);
bool cache_resume(void);

uint8_t cache_key_flags(const dns_query_t *q);

/*
 * Look up and build a reply for query q into out.
 * Returns reply length, 0 on miss.  *eflags receives entry flags.
 * With allow_stale, entries expired less than CACHE_STALE_MAX_S ago are
 * returned with TTL CACHE_STALE_TTL.
 */
size_t cache_get(const uint8_t *qpkt, const dns_query_t *q, uint8_t *out, size_t cap, bool allow_stale,
                 uint8_t *eflags);

/* Store a response (len <= 512).  ttl already clamped by the caller. */
void cache_put(const uint8_t *qpkt, const dns_query_t *q, const uint8_t *resp, size_t len, uint32_t ttl,
               uint8_t eflags);

void cache_get_stats(cache_stats_t *st);

#ifdef __cplusplus
}
#endif
