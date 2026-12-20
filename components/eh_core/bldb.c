/*
 * bldb.c - flash-resident blocklist database (see bldb.h for the format).
 */
#include "bldb.h"

#include <stdlib.h>
#include <string.h>

#include "bldb_code.h"
#include "plat.h"

static const char *TAG = "bldb";

#define SECTOR 4096u

const char *bldb_strerror(int err)
{
    switch (err) {
    case BLDB_OK: return "ok";
    case BLDB_ERR_NOMEM: return "out of memory";
    case BLDB_ERR_FULL: return "database capacity exceeded";
    case BLDB_ERR_IO: return "flash I/O error";
    case BLDB_ERR_RUNS: return "too many runs (list too large for RAM arena)";
    case BLDB_ERR_CORRUPT: return "database corrupt";
    case BLDB_ERR_EMPTY: return "no valid domains";
    case BLDB_ERR_ABORT: return "aborted";
    default: return "unknown error";
    }
}

static inline uint32_t rd32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

/* ------------------------------------------------------------------------
 * Key coding (static tables in bldb_code.h)
 * ------------------------------------------------------------------------ */

/* Character -> symbol, 0 for characters that cannot be in a key. */
static inline uint8_t char_sym(uint8_t c)
{
    if (c >= 'a' && c <= 'z') {
        return (uint8_t)(c - 'a' + 14);
    }
    if (c >= '0' && c <= '9') {
        return (uint8_t)(c - '0' + 3);
    }
    return c == '-' ? 1 : c == '.' ? 2 : c == '_' ? 13 : 0;
}

typedef struct {
    const uint8_t *p;
    uint32_t acc;
    uint32_t n; /* valid low bits of acc */
} bits_t;

/* The next CODE_MAXLEN bits.  Reads up to 3 bytes past the last code; the
 * block index follows the codes, so that stays inside the slot. */
static inline __attribute__((always_inline)) uint32_t bits_peek(bits_t *b)
{
    if (b->n < CODE_MAXLEN) {
        b->acc = b->acc << 16 | (uint32_t)b->p[0] << 8 | b->p[1];
        b->p += 2;
        b->n += 16;
    }
    return (b->acc >> (b->n - CODE_MAXLEN)) & ((1u << CODE_MAXLEN) - 1);
}

static inline __attribute__((always_inline)) uint32_t dec_sym(bits_t *b, const code_dec_t *t, const uint8_t *order)
{
    uint32_t v = bits_peek(b);
    uint32_t e = t->fast[v >> (CODE_MAXLEN - CODE_FAST)];
    if (e) {
        b->n -= e & 15;
        return e >> 4;
    }
    uint32_t i = 0;
    while (v >= t->limit[i]) { /* ends: the last limit is above any v */
        i++;
    }
    uint32_t len = CODE_FAST + 1 + i;
    b->n -= len;
    return order[(int32_t)(v >> (CODE_MAXLEN - len)) + t->base[i]];
}

/*
 * Decode the next key of a block over `key`, which holds the previous one.
 * false: corrupt data or longer than cap (CRC-checked data never gets there).
 */
static bool dec_key(bits_t *bits, uint8_t *key, size_t *len, size_t cap, size_t *shared)
{
    bits_t b = *bits; /* local copy: stays in registers in the loop below */
    size_t s = dec_sym(&b, &k_shared_dec, k_shared_order);
    if (s == CODE_NSHARED - 1) {
        s = bits_peek(&b) >> (CODE_MAXLEN - 8);
        b.n -= 8;
    }
    if (s > *len) {
        return false;
    }
    size_t n = s;
    uint32_t ctx = s ? char_sym(key[s - 1]) : 0;
    while ((ctx = dec_sym(&b, &k_char_dec[ctx], k_char_order[ctx])) != 0) {
        if (n >= cap) {
            return false;
        }
        key[n++] = (uint8_t)k_code_chars[ctx];
    }
    *bits = b;
    *len = n;
    *shared = s;
    return true;
}

static inline int keycmp(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    size_t n = alen < blen ? alen : blen;
    int c = memcmp(a, b, n);
    if (c) {
        return c;
    }
    return (alen > blen) - (alen < blen);
}

/* ------------------------------------------------------------------------
 * Reader
 * ------------------------------------------------------------------------ */

static uint32_t hdr_crc(const bldb_header_t *h)
{
    return plat_crc32(0, h, offsetof(bldb_header_t, header_crc));
}

int bldb_open(const uint8_t *base, uint32_t slot_size, bool verify_data, bldb_view_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!base) {
        return BLDB_ERR_IO;
    }
    /* Copy-free: the header lives in mapped flash. */
    const bldb_header_t *h = (const bldb_header_t *)base;
    if (h->magic != BLDB_MAGIC || h->version != BLDB_VERSION || h->header_size != sizeof(bldb_header_t)) {
        return BLDB_ERR_CORRUPT;
    }
    if (hdr_crc(h) != h->header_crc) {
        return BLDB_ERR_CORRUPT;
    }
    if (h->nruns == 0 || h->nruns > BLDB_MAX_RUNS || h->data_end > slot_size || h->data_end < SECTOR ||
        h->nsources > BLDB_MAX_SOURCES || (h->kind != BLDB_KIND_RUNS && h->kind != BLDB_KIND_MERGED)) {
        return BLDB_ERR_CORRUPT;
    }
    uint32_t total = 0;
    for (uint32_t r = 0; r < h->nruns; r++) {
        const bldb_run_t *run = &h->runs[r];
        uint32_t expect_blocks = (run->nkeys + BLDB_BLOCK_KEYS - 1) / BLDB_BLOCK_KEYS;
        if (run->nkeys == 0 || run->nblocks != expect_blocks || run->index_off < SECTOR || (run->index_off & 3) ||
            run->max_key == 0 || run->max_key > 255 ||
            run->index_off + run->nblocks * 4ull > h->data_end) {
            return BLDB_ERR_CORRUPT;
        }
        total += run->nkeys;
    }
    if (h->kind == BLDB_KIND_MERGED && (h->nruns != 1 || total != h->nkeys)) {
        return BLDB_ERR_CORRUPT;
    }
    if (verify_data) {
        uint32_t crc = 0;
        for (uint32_t off = SECTOR; off < h->data_end;) {
            uint32_t n = h->data_end - off;
            if (n > 32768) {
                n = 32768;
            }
            crc = plat_crc32(crc, base + off, n);
            off += n;
            plat_wdt_feed();
        }
        if (crc != h->data_crc) {
            PLOGW(TAG, "data CRC mismatch");
            return BLDB_ERR_CORRUPT;
        }
        /* Every block offset must point inside the data area. */
        for (uint32_t r = 0; r < h->nruns; r++) {
            const bldb_run_t *run = &h->runs[r];
            const uint8_t *idx = base + run->index_off;
            for (uint32_t b = 0; b < run->nblocks; b++) {
                uint32_t off = rd32(idx + b * 4);
                if (off < SECTOR || off >= run->index_off) {
                    return BLDB_ERR_CORRUPT;
                }
            }
        }
    }
    out->base = base;
    out->hdr = h;
    return BLDB_OK;
}

static bool run_contains(const uint8_t *base, const bldb_run_t *run, const uint8_t *key, size_t len)
{
    const uint8_t *idx = base + run->index_off;
    /* Find the last block whose first key <= key. */
    int32_t lo = 0, hi = (int32_t)run->nblocks - 1, found = -1;
    while (lo <= hi) {
        int32_t mid = lo + (hi - lo) / 2;
        const uint8_t *p = base + rd32(idx + (uint32_t)mid * 4);
        int c = keycmp(p + 1, p[0], key, len);
        if (c == 0) {
            return true;
        }
        if (c < 0) {
            found = mid;
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    if (found < 0) {
        return false;
    }
    uint32_t nkeys = run->nkeys - (uint32_t)found * BLDB_BLOCK_KEYS;
    if (nkeys > BLDB_BLOCK_KEYS) {
        nkeys = BLDB_BLOCK_KEYS;
    }
    const uint8_t *p = base + rd32(idx + (uint32_t)found * 4);
    uint8_t cur[256];
    size_t clen = p[0];
    memcpy(cur, p + 1, clen);
    bits_t b = {.p = p + 1 + clen};
    /* Every key before the searched one is smaller and shares its first `same`
     * characters with it, so the shared length alone often decides. */
    size_t same = 0;
    while (same < clen && same < len && cur[same] == key[same]) {
        same++;
    }
    for (uint32_t i = 1; i < nkeys; i++) {
        size_t shared;
        if (!dec_key(&b, cur, &clen, 255, &shared)) {
            return false;
        }
        if (shared > same) {
            continue; /* differs where the previous key did */
        }
        if (shared < same) {
            return false; /* already past the searched key */
        }
        while (same < clen && same < len && cur[same] == key[same]) {
            same++;
        }
        if (same == len) {
            return clen == len;
        }
        if (same < clen && cur[same] > key[same]) {
            return false;
        }
    }
    return false;
}

bool bldb_contains(const bldb_view_t *v, const char *key, size_t len)
{
    if (!v || !v->hdr || len == 0 || len > 255) {
        return false;
    }
    for (uint32_t r = 0; r < v->hdr->nruns; r++) {
        if (run_contains(v->base, &v->hdr->runs[r], (const uint8_t *)key, len)) {
            return true;
        }
    }
    return false;
}

bool bldb_match(const bldb_view_t *v, const char *key, size_t len)
{
    if (!v || !v->hdr || len == 0 || len > 253) {
        return false;
    }
    if (bldb_contains(v, key, len)) {
        return true;
    }
    if (v->hdr->nwild == 0) {
        return false;
    }
    char buf[256];
    memcpy(buf, key, len);
    buf[len] = '.';
    for (size_t i = 0; i <= len; i++) {
        if (buf[i] == '.' && bldb_contains(v, buf, i + 1)) {
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------------
 * Writer (sequential, erases sectors lazily just ahead of the write pointer)
 * ------------------------------------------------------------------------ */

typedef struct {
    bldb_slot_t *slot;
    uint32_t pos;       /* next slot offset to write */
    uint32_t erased_to; /* [.., erased_to) is erased */
    uint32_t crc;
    uint32_t blen;
    uint8_t buf[512];
    int err;
} writer_t;

static int wr_flush(writer_t *w)
{
    if (w->err || w->blen == 0) {
        return w->err;
    }
    uint32_t start = w->pos - w->blen;
    while (w->erased_to < w->pos) {
        if (w->slot->erase(w->slot->ctx, w->erased_to, SECTOR) != 0) {
            return w->err = BLDB_ERR_IO;
        }
        w->erased_to += SECTOR;
        plat_yield();
    }
    if (w->slot->write(w->slot->ctx, start, w->buf, w->blen) != 0) {
        return w->err = BLDB_ERR_IO;
    }
    w->blen = 0;
    return 0;
}

static int wr_put(writer_t *w, const void *data, uint32_t len)
{
    const uint8_t *d = data;
    if (w->err) {
        return w->err;
    }
    if ((uint64_t)w->pos + len > w->slot->size) {
        return w->err = BLDB_ERR_FULL;
    }
    w->crc = plat_crc32(w->crc, d, len);
    while (len) {
        uint32_t n = sizeof(w->buf) - w->blen;
        if (n > len) {
            n = len;
        }
        memcpy(w->buf + w->blen, d, n);
        w->blen += n;
        w->pos += n;
        d += n;
        len -= n;
        if (w->blen == sizeof(w->buf) && wr_flush(w)) {
            return w->err;
        }
    }
    return 0;
}

static int wr_align4(writer_t *w)
{
    static const uint8_t zero[4] = {0};
    uint32_t pad = (4 - (w->pos & 3)) & 3;
    return pad ? wr_put(w, zero, pad) : 0;
}

/* Front-coding block encoder for one run. */
typedef struct {
    writer_t *w;
    uint32_t *boffs;
    uint32_t bcap;
    uint32_t nblocks;
    uint32_t nkeys;
    uint32_t nwild;
    uint32_t acc;   /* bits not written yet: the low nbits (< 8 between keys) */
    uint32_t nbits;
    uint8_t prev[256];
    uint8_t plen;
    uint8_t maxlen;
} enc_t;

/* Codes of one key.  Worst case: escaped shared length (12 + 8 bits), 255
 * characters and the end symbol. */
typedef struct {
    uint32_t acc, nbits, n;
    uint8_t buf[(20 + 256 * CODE_MAXLEN) / 8 + 2];
} obits_t;

static inline void ob_put(obits_t *o, uint32_t v, uint32_t len)
{
    o->acc = o->acc << len | v;
    o->nbits += len;
    while (o->nbits >= 8) {
        o->nbits -= 8;
        o->buf[o->n++] = (uint8_t)(o->acc >> o->nbits);
    }
}

static inline void ob_code(obits_t *o, uint16_t e)
{
    ob_put(o, e >> 4, e & 15);
}

/* Pad the last byte of a block. */
static int enc_align(enc_t *e)
{
    if (e->nbits == 0) {
        return 0;
    }
    uint8_t c = (uint8_t)(e->acc << (8 - e->nbits));
    e->nbits = 0;
    return wr_put(e->w, &c, 1);
}

static int enc_add(enc_t *e, const uint8_t *key, uint8_t len)
{
    if (e->nkeys % BLDB_BLOCK_KEYS == 0) {
        if (e->nblocks >= e->bcap) {
            return BLDB_ERR_NOMEM;
        }
        if (enc_align(e)) {
            return e->w->err;
        }
        e->boffs[e->nblocks++] = e->w->pos;
        uint8_t l = len;
        if (wr_put(e->w, &l, 1) || wr_put(e->w, key, len)) {
            return e->w->err;
        }
    } else {
        uint8_t shared = 0;
        uint8_t m = len < e->plen ? len : e->plen;
        while (shared < m && key[shared] == e->prev[shared]) {
            shared++;
        }
        obits_t o;
        o.acc = e->acc;
        o.nbits = e->nbits;
        o.n = 0;
        if (shared < CODE_NSHARED - 1) {
            ob_code(&o, k_shared_enc[shared]);
        } else {
            ob_code(&o, k_shared_enc[CODE_NSHARED - 1]);
            ob_put(&o, shared, 8);
        }
        uint8_t ctx = shared ? char_sym(key[shared - 1]) : 0;
        for (uint32_t i = shared; i < len; i++) {
            uint8_t sym = char_sym(key[i]);
            ob_code(&o, k_char_enc[ctx][sym]);
            ctx = sym;
        }
        ob_code(&o, k_char_enc[ctx][0]);
        e->acc = o.acc;
        e->nbits = o.nbits;
        if (wr_put(e->w, o.buf, o.n)) {
            return e->w->err;
        }
    }
    memcpy(e->prev, key, len);
    e->plen = len;
    if (len > e->maxlen) {
        e->maxlen = len;
    }
    e->nkeys++;
    if (len && key[len - 1] == '.') {
        e->nwild++;
    }
    return 0;
}

/* Writes the block index; fills `run`. */
static int enc_finish(enc_t *e, bldb_run_t *run)
{
    if (enc_align(e) || wr_align4(e->w)) {
        return e->w->err;
    }
    run->index_off = e->w->pos;
    run->nblocks = e->nblocks;
    run->nkeys = e->nkeys;
    run->max_key = e->maxlen;
    for (uint32_t i = 0; i < e->nblocks; i++) {
        if (wr_put(e->w, &e->boffs[i], 4)) {
            return e->w->err;
        }
    }
    return 0;
}

static int write_header(bldb_slot_t *slot, bldb_header_t *h)
{
    h->magic = BLDB_MAGIC;
    h->version = BLDB_VERSION;
    h->header_size = sizeof(*h);
    h->header_crc = hdr_crc(h);
    return slot->write(slot->ctx, 0, h, sizeof(*h)) == 0 ? 0 : BLDB_ERR_IO;
}

int bldb_invalidate(bldb_slot_t *slot)
{
    return slot->erase(slot->ctx, 0, SECTOR) == 0 ? 0 : BLDB_ERR_IO;
}

/* ------------------------------------------------------------------------
 * Builder: RAM arena -> sorted runs
 * ------------------------------------------------------------------------ */

struct bldb_builder {
    bldb_slot_t *slot;
    writer_t w;
    bldb_header_t hdr;
    uint8_t *keys;      /* [len][bytes]... */
    uint32_t kcap, kused;
    uint16_t *idx;      /* offsets into keys */
    uint32_t icap, nidx;
    uint32_t *boffs;
    uint32_t bcap;
    uint32_t nkeys;     /* keys written to runs (after per-run dedup) */
    uint32_t nwild;
    int err;
};

static inline int arena_cmp(const uint8_t *k, uint16_t a, uint16_t b)
{
    return keycmp(k + a + 1, k[a], k + b + 1, k[b]);
}

static void sift_down(const uint8_t *k, uint16_t *v, uint32_t start, uint32_t end)
{
    uint32_t root = start;
    while (2 * root + 1 < end) {
        uint32_t child = 2 * root + 1;
        if (child + 1 < end && arena_cmp(k, v[child], v[child + 1]) < 0) {
            child++;
        }
        if (arena_cmp(k, v[root], v[child]) >= 0) {
            return;
        }
        uint16_t t = v[root];
        v[root] = v[child];
        v[child] = t;
        root = child;
    }
}

static void heapsort_idx(const uint8_t *k, uint16_t *v, uint32_t n)
{
    if (n < 2) {
        return;
    }
    for (uint32_t s = n / 2; s-- > 0;) {
        sift_down(k, v, s, n);
    }
    for (uint32_t end = n - 1; end > 0; end--) {
        uint16_t t = v[0];
        v[0] = v[end];
        v[end] = t;
        sift_down(k, v, 0, end);
    }
}

static void arena_free(bldb_builder_t *b)
{
    free(b->keys);
    free(b->idx);
    free(b->boffs);
    b->keys = NULL;
    b->idx = NULL;
    b->boffs = NULL;
    b->kcap = b->icap = b->bcap = 0;
    b->kused = b->nidx = 0;
}

static int arena_alloc(bldb_builder_t *b, size_t arena_bytes)
{
    if (arena_bytes < 4096) {
        arena_bytes = 4096;
    }
    if (arena_bytes > 65536 + 8192) {
        arena_bytes = 65536 + 8192;
    }
    /* ~21 bytes per key on average + 2 bytes index */
    b->icap = (uint32_t)(arena_bytes / 23);
    b->kcap = (uint32_t)(arena_bytes - b->icap * 2);
    if (b->kcap > 65535) {
        b->kcap = 65535;
    }
    b->bcap = b->icap / BLDB_BLOCK_KEYS + 2;
    b->keys = malloc(b->kcap);
    b->idx = malloc(b->icap * sizeof(uint16_t));
    b->boffs = malloc(b->bcap * sizeof(uint32_t));
    if (!b->keys || !b->idx || !b->boffs) {
        arena_free(b);
        return BLDB_ERR_NOMEM;
    }
    return 0;
}

bldb_builder_t *bldb_build_begin(bldb_slot_t *slot, size_t arena_bytes, int *err)
{
    *err = BLDB_ERR_NOMEM;
    bldb_builder_t *b = calloc(1, sizeof(*b));
    if (!b) {
        return NULL;
    }
    if (arena_bytes && arena_alloc(b, arena_bytes) != 0) {
        bldb_build_abort(b);
        return NULL;
    }
    b->slot = slot;
    b->w.slot = slot;
    if (bldb_invalidate(slot) != 0) {
        *err = BLDB_ERR_IO;
        bldb_build_abort(b);
        return NULL;
    }
    b->w.pos = SECTOR;
    b->w.erased_to = SECTOR;
    *err = 0;
    return b;
}

static int flush_run(bldb_builder_t *b)
{
    if (b->nidx == 0) {
        return 0;
    }
    if (b->hdr.nruns >= BLDB_MAX_RUNS) {
        return BLDB_ERR_RUNS;
    }
    heapsort_idx(b->keys, b->idx, b->nidx);
    enc_t e = {.w = &b->w, .boffs = b->boffs, .bcap = b->bcap};
    const uint8_t *last = NULL;
    uint8_t lastlen = 0;
    for (uint32_t i = 0; i < b->nidx; i++) {
        const uint8_t *k = b->keys + b->idx[i];
        if (last && keycmp(last, lastlen, k + 1, k[0]) == 0) {
            continue; /* duplicate inside this run */
        }
        int r = enc_add(&e, k + 1, k[0]);
        if (r) {
            return r;
        }
        last = k + 1;
        lastlen = k[0];
        if ((i & 255) == 0) {
            plat_wdt_feed();
        }
    }
    int r = enc_finish(&e, &b->hdr.runs[b->hdr.nruns]);
    if (r) {
        return r;
    }
    b->hdr.nruns++;
    b->nkeys += e.nkeys;
    b->nwild += e.nwild;
    b->nidx = 0;
    b->kused = 0;
    return 0;
}

int bldb_build_set_arena(bldb_builder_t *b, size_t arena_bytes)
{
    if (!b->err) {
        b->err = flush_run(b);
    }
    arena_free(b);
    if (b->err || arena_bytes == 0) {
        return b->err;
    }
    return arena_alloc(b, arena_bytes);
}

int bldb_build_add(bldb_builder_t *b, const char *key, size_t len)
{
    if (b->err) {
        return b->err;
    }
    if (len == 0 || len > 255) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        if (char_sym((uint8_t)key[i]) == 0) {
            return 0; /* not a domain key: the list parser never emits these */
        }
    }
    if (!b->keys) {
        return b->err = BLDB_ERR_NOMEM;
    }
    if (b->nidx >= b->icap || b->kused + 1 + len > b->kcap) {
        int r = flush_run(b);
        if (r) {
            return b->err = r;
        }
    }
    b->idx[b->nidx++] = (uint16_t)b->kused;
    b->keys[b->kused] = (uint8_t)len;
    memcpy(b->keys + b->kused + 1, key, len);
    b->kused += 1 + (uint32_t)len;
    return 0;
}

void bldb_build_set_source(bldb_builder_t *b, int idx, const char *name, uint32_t valid, uint32_t invalid)
{
    if (idx < 0 || idx >= BLDB_MAX_SOURCES) {
        return;
    }
    bldb_src_t *s = &b->hdr.src[idx];
    memset(s->name, 0, sizeof(s->name));
    strncpy(s->name, name ? name : "", sizeof(s->name) - 1);
    s->valid = valid;
    s->invalid = invalid;
    if ((uint32_t)idx + 1 > b->hdr.nsources) {
        b->hdr.nsources = (uint32_t)idx + 1;
    }
}

uint32_t bldb_build_bytes_used(const bldb_builder_t *b)
{
    return b->w.pos;
}

uint32_t bldb_build_keys(const bldb_builder_t *b)
{
    return b->nkeys + b->nidx;
}

void bldb_build_abort(bldb_builder_t *b)
{
    if (!b) {
        return;
    }
    arena_free(b);
    free(b);
}

int bldb_build_commit(bldb_builder_t *b, uint32_t generation, int64_t built_at)
{
    int r = b->err;
    if (!r) {
        r = flush_run(b);
    }
    if (!r && b->hdr.nruns == 0) {
        r = BLDB_ERR_EMPTY;
    }
    /* Free the big arena before touching flash for the header. */
    arena_free(b);
    if (!r) {
        r = wr_flush(&b->w);
    }
    if (!r) {
        bldb_header_t *h = &b->hdr;
        h->generation = generation;
        h->kind = BLDB_KIND_RUNS;
        h->nkeys = b->nkeys;
        h->nwild = b->nwild;
        h->data_end = b->w.pos;
        h->data_crc = b->w.crc;
        h->built_at = built_at;
        r = write_header(b->slot, h);
    }
    if (r) {
        PLOGW(TAG, "build failed: %s", bldb_strerror(r));
    } else {
        PLOGI(TAG, "runs committed: %u runs, %u keys, %u bytes", (unsigned)b->hdr.nruns, (unsigned)b->nkeys,
              (unsigned)b->w.pos);
    }
    bldb_build_abort(b);
    return r;
}

/* ------------------------------------------------------------------------
 * Compaction: k-way merge of runs into a single run in another slot
 * ------------------------------------------------------------------------ */

typedef struct {
    const uint8_t *idx;
    uint32_t nkeys;
    uint32_t k;   /* index of the key currently in `key` */
    bits_t b;     /* next encoded key */
    size_t len;
    uint8_t *key; /* max bytes */
    uint32_t max;
} cursor_t;

/* First key of the block of c->k. */
static bool cur_block(const uint8_t *base, cursor_t *c)
{
    const uint8_t *p = base + rd32(c->idx + (c->k / BLDB_BLOCK_KEYS) * 4);
    if (p[0] > c->max) {
        return false;
    }
    c->len = p[0];
    memcpy(c->key, p + 1, c->len);
    c->b = (bits_t){.p = p + 1 + c->len};
    return true;
}

/* Advance to the next key: 1 = ok, 0 = end of the run, -1 = corrupt. */
static int cur_next(const uint8_t *base, cursor_t *c)
{
    if (++c->k >= c->nkeys) {
        return 0;
    }
    if (c->k % BLDB_BLOCK_KEYS == 0) {
        return cur_block(base, c) ? 1 : -1;
    }
    size_t shared;
    return dec_key(&c->b, c->key, &c->len, c->max, &shared) ? 1 : -1;
}

/* Min-heap of cursor numbers, ordered by the current key. */
static void heap_down(const cursor_t *cur, uint8_t *heap, uint32_t n, uint32_t i)
{
    for (;;) {
        uint32_t m = i;
        for (uint32_t c = 2 * i + 1; c <= 2 * i + 2 && c < n; c++) {
            const cursor_t *a = &cur[heap[c]], *b = &cur[heap[m]];
            if (keycmp(a->key, a->len, b->key, b->len) < 0) {
                m = c;
            }
        }
        if (m == i) {
            return;
        }
        uint8_t t = heap[i];
        heap[i] = heap[m];
        heap[m] = t;
        i = m;
    }
}

int bldb_compact(const bldb_view_t *src, bldb_slot_t *dst, uint32_t generation)
{
    const bldb_header_t *sh = src->hdr;
    uint32_t nr = sh->nruns;
    /* Cursors and their key buffers, each as long as the longest key of the run */
    size_t kbytes = 0;
    for (uint32_t i = 0; i < nr; i++) {
        kbytes += sh->runs[i].max_key;
    }
    cursor_t *cur = calloc(1, nr * sizeof(cursor_t) + kbytes);
    uint8_t heap[BLDB_MAX_RUNS];
    uint32_t nheap = nr;
    uint32_t bcap = sh->nkeys / BLDB_BLOCK_KEYS + 2;
    uint32_t *boffs = malloc(bcap * sizeof(uint32_t));
    writer_t *w = calloc(1, sizeof(writer_t));
    bldb_header_t *h = calloc(1, sizeof(bldb_header_t));
    int r = 0;
    if (!cur || !boffs || !w || !h) {
        r = BLDB_ERR_NOMEM;
        goto out;
    }
    uint8_t *kbuf = (uint8_t *)(cur + nr);
    for (uint32_t i = 0; i < nr; i++) {
        cur[i].idx = src->base + sh->runs[i].index_off;
        cur[i].nkeys = sh->runs[i].nkeys;
        cur[i].key = kbuf;
        cur[i].max = sh->runs[i].max_key;
        kbuf += cur[i].max;
        heap[i] = (uint8_t)i;
        if (!cur_block(src->base, &cur[i])) {
            r = BLDB_ERR_CORRUPT;
            goto out;
        }
    }
    for (uint32_t i = nr / 2; i-- > 0;) {
        heap_down(cur, heap, nheap, i);
    }
    if (bldb_invalidate(dst) != 0) {
        r = BLDB_ERR_IO;
        goto out;
    }
    w->slot = dst;
    w->pos = SECTOR;
    w->erased_to = SECTOR;
    enc_t e = {.w = w, .boffs = boffs, .bcap = bcap};
    uint8_t last[256];
    int lastlen = -1;
    uint32_t iter = 0;
    while (nheap) {
        cursor_t *c = &cur[heap[0]];
        if (lastlen < 0 || keycmp(last, (size_t)lastlen, c->key, c->len) != 0) {
            r = enc_add(&e, c->key, (uint8_t)c->len);
            if (r) {
                goto out;
            }
            memcpy(last, c->key, c->len);
            lastlen = (int)c->len;
        }
        int more = cur_next(src->base, c);
        if (more < 0) {
            r = BLDB_ERR_CORRUPT;
            goto out;
        }
        if (more == 0) {
            heap[0] = heap[--nheap];
        }
        heap_down(cur, heap, nheap, 0);
        if ((++iter & 1023) == 0) {
            plat_wdt_feed();
            plat_yield();
        }
    }
    if (e.nkeys == 0) {
        r = BLDB_ERR_EMPTY;
        goto out;
    }
    r = enc_finish(&e, &h->runs[0]);
    if (!r) {
        r = wr_flush(w);
    }
    if (r) {
        goto out;
    }
    h->generation = generation;
    h->kind = BLDB_KIND_MERGED;
    h->nruns = 1;
    h->nkeys = e.nkeys;
    h->nwild = e.nwild;
    h->data_end = w->pos;
    h->data_crc = w->crc;
    h->built_at = sh->built_at;
    h->nsources = sh->nsources;
    memcpy(h->src, sh->src, sizeof(h->src));
    r = write_header(dst, h);
    if (!r) {
        PLOGI(TAG, "compacted %u runs -> %u unique keys, %u bytes", (unsigned)nr, (unsigned)e.nkeys,
              (unsigned)w->pos);
    }
out:
    if (r) {
        PLOGW(TAG, "compaction failed: %s", bldb_strerror(r));
    }
    free(cur);
    free(boffs);
    free(w);
    free(h);
    return r;
}
