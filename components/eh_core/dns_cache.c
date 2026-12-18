/*
 * dns_cache.c - bounded DNS response cache (see dns_cache.h).
 */
#include "dns_cache.h"

#include <stdlib.h>
#include <string.h>

#include "eh_limits.h"
#include "plat.h"

#define NCLASS 3
static const uint16_t k_class_size[NCLASS] = {EH_CACHE_SMALL_SIZE, EH_CACHE_MEDIUM_SIZE, EH_CACHE_LARGE_SIZE};
static const uint16_t k_class_count[NCLASS] = {EH_CACHE_SMALL_SLOTS, EH_CACHE_MEDIUM_SLOTS, EH_CACHE_LARGE_SLOTS};

typedef struct {
    uint32_t hash;
    uint32_t stored_s;
    uint32_t expire_s;
    uint32_t used_s;
    uint16_t qtype;
    uint16_t qclass;
    uint16_t len;
    uint16_t q_end;
    uint8_t kflags;
    uint8_t eflags;
    uint8_t cls;
    uint8_t valid;
    uint8_t *data;
} entry_t;

static entry_t *s_ent; /* NULL: not initialised or suspended */
static uint32_t s_nent;
static uint8_t *s_arena[NCLASS]; /* one block per class: easier to get back from a fragmented heap */
static plat_mutex_t *s_lock;
static cache_stats_t s_st;

/* Caller holds s_lock. */
static void mem_free(void)
{
    free(s_ent);
    s_ent = NULL;
    for (int c = 0; c < NCLASS; c++) {
        free(s_arena[c]);
        s_arena[c] = NULL;
    }
    s_st.used = 0;
}

/* Caller holds s_lock. */
static bool mem_alloc(void)
{
    uint32_t n = 0;
    uint32_t bytes = 0;
    bool ok = true;
    for (int c = 0; c < NCLASS; c++) {
        size_t sz = (size_t)k_class_size[c] * k_class_count[c];
        s_arena[c] = malloc(sz);
        ok = ok && s_arena[c];
        n += k_class_count[c];
        bytes += (uint32_t)sz;
    }
    s_ent = ok ? calloc(n, sizeof(entry_t)) : NULL;
    if (!s_ent) {
        mem_free();
        return false;
    }
    uint32_t i = 0;
    for (int c = 0; c < NCLASS; c++) {
        for (uint16_t k = 0; k < k_class_count[c]; k++, i++) {
            s_ent[i].cls = (uint8_t)c;
            s_ent[i].data = s_arena[c] + (size_t)k * k_class_size[c];
        }
    }
    s_nent = n;
    s_st.capacity = n;
    s_st.bytes = bytes;
    return true;
}

bool cache_init(void)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
        if (!s_lock) {
            return false;
        }
    }
    return cache_resume();
}

bool cache_resume(void)
{
    if (!s_lock) {
        return false;
    }
    plat_mutex_lock(s_lock);
    bool ok = s_ent || mem_alloc();
    plat_mutex_unlock(s_lock);
    return ok;
}

void cache_suspend(void)
{
    if (!s_lock) {
        return;
    }
    plat_mutex_lock(s_lock);
    mem_free();
    plat_mutex_unlock(s_lock);
}

void cache_flush(void)
{
    if (!s_lock) {
        return;
    }
    plat_mutex_lock(s_lock);
    for (uint32_t i = 0; s_ent && i < s_nent; i++) {
        s_ent[i].valid = 0;
    }
    s_st.used = 0;
    plat_mutex_unlock(s_lock);
}

uint8_t cache_key_flags(const dns_query_t *q)
{
    uint8_t f = 0;
    if (q->has_edns) {
        f |= CACHE_KF_EDNS;
    }
    if (q->edns_do) {
        f |= CACHE_KF_DO;
    }
    if (q->flags & DNS_F_CD) {
        f |= CACHE_KF_CD;
    }
    return f;
}

static inline uint8_t lc(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
}

/* FNV-1a over the lower-cased question (name + type + class). */
static uint32_t qhash(const uint8_t *pkt, size_t q_end)
{
    uint32_t h = 2166136261u;
    for (size_t i = DNS_HDR_LEN; i < q_end; i++) {
        h ^= lc(pkt[i]);
        h *= 16777619u;
    }
    return h;
}

static bool q_equal_ci(const uint8_t *a, const uint8_t *b, size_t q_end)
{
    for (size_t i = DNS_HDR_LEN; i < q_end; i++) {
        if (lc(a[i]) != lc(b[i])) {
            return false;
        }
    }
    return true;
}

static entry_t *find(const uint8_t *qpkt, const dns_query_t *q, uint32_t h, uint8_t kf)
{
    for (uint32_t i = 0; i < s_nent; i++) {
        entry_t *e = &s_ent[i];
        if (e->valid && e->hash == h && e->qtype == q->qtype && e->qclass == q->qclass && e->kflags == kf &&
            e->q_end == q->q_end && q_equal_ci(e->data, qpkt, q->q_end)) {
            return e;
        }
    }
    return NULL;
}

size_t cache_get(const uint8_t *qpkt, const dns_query_t *q, uint8_t *out, size_t cap, bool allow_stale,
                 uint8_t *eflags)
{
    if (!s_lock || !q->q_end) {
        return 0;
    }
    uint8_t kf = cache_key_flags(q);
    uint32_t h = qhash(qpkt, q->q_end);
    uint32_t now = plat_uptime_s();
    size_t len = 0;
    plat_mutex_lock(s_lock);
    entry_t *e = s_ent ? find(qpkt, q, h, kf) : NULL;
    if (e && e->len <= cap) {
        bool fresh = (int32_t)(e->expire_s - now) > 0;
        bool stale_ok = allow_stale && (now - e->expire_s) < CACHE_STALE_MAX_S;
        if (fresh || stale_ok) {
            memcpy(out, e->data, e->len);
            len = e->len;
            *eflags = e->eflags;
            e->used_s = now;
            /* client's id, RD/CD and question spelling (0x20 case) */
            dns_wr16(out, q->id);
            uint16_t fl = dns_rd16(out + 2);
            fl = (uint16_t)((fl & ~(DNS_F_RD | DNS_F_CD)) | (q->flags & (DNS_F_RD | DNS_F_CD)));
            dns_wr16(out + 2, fl);
            memcpy(out + DNS_HDR_LEN, qpkt + DNS_HDR_LEN, q->q_end - DNS_HDR_LEN);
            if (fresh) {
                dns_ttl_adjust(out, len, now - e->stored_s, 0);
                s_st.hits++;
            } else {
                dns_ttl_adjust(out, len, UINT32_MAX, CACHE_STALE_TTL);
                s_st.stale_served++;
            }
        }
    }
    if (!len && !allow_stale) {
        s_st.misses++;
    }
    plat_mutex_unlock(s_lock);
    return len;
}

void cache_put(const uint8_t *qpkt, const dns_query_t *q, const uint8_t *resp, size_t len, uint32_t ttl,
               uint8_t eflags)
{
    if (!s_lock || !q->q_end || len > EH_CACHE_LARGE_SIZE || len < q->q_end || ttl == 0) {
        return;
    }
    uint8_t kf = cache_key_flags(q);
    uint32_t h = qhash(qpkt, q->q_end);
    uint32_t now = plat_uptime_s();
    int cls = 0;
    while (cls < NCLASS && k_class_size[cls] < len) {
        cls++;
    }
    plat_mutex_lock(s_lock);
    if (!s_ent) { /* suspended */
        plat_mutex_unlock(s_lock);
        return;
    }
    entry_t *e = find(qpkt, q, h, kf);
    if (e && k_class_size[e->cls] < len) {
        e->valid = 0; /* re-insert into a bigger class */
        s_st.used--;
        e = NULL;
    }
    if (!e) {
        /* free slot in the best fitting class or a bigger one */
        for (uint32_t i = 0; i < s_nent && !e; i++) {
            if (!s_ent[i].valid && s_ent[i].cls >= cls) {
                e = &s_ent[i];
            }
        }
        if (!e) {
            /* evict: long-expired first, otherwise least recently used */
            entry_t *victim = NULL;
            uint32_t best = 0;
            for (uint32_t i = 0; i < s_nent; i++) {
                entry_t *c = &s_ent[i];
                if (c->cls != cls) {
                    continue;
                }
                bool expired = (int32_t)(c->expire_s - now) <= 0;
                uint32_t score = expired ? 0x80000000u + (now - c->expire_s) : (now - c->used_s);
                if (!victim || score > best) {
                    victim = c;
                    best = score;
                }
            }
            e = victim;
            s_st.evictions++;
            s_st.used--;
        }
        if (!e) {
            plat_mutex_unlock(s_lock);
            return;
        }
        s_st.used++;
    }
    memcpy(e->data, resp, len);
    e->len = (uint16_t)len;
    e->hash = h;
    e->qtype = q->qtype;
    e->qclass = q->qclass;
    e->q_end = q->q_end;
    e->kflags = kf;
    e->eflags = eflags;
    e->stored_s = now;
    e->expire_s = now + ttl;
    e->used_s = now;
    e->valid = 1;
    s_st.inserts++;
    plat_mutex_unlock(s_lock);
}

void cache_get_stats(cache_stats_t *st)
{
    if (!s_lock) {
        memset(st, 0, sizeof(*st));
        return;
    }
    plat_mutex_lock(s_lock);
    *st = s_st;
    plat_mutex_unlock(s_lock);
}
