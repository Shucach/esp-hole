#include <time.h>

#include "bldb.h"
#include "domain.h"
#include "plat.h"
#include "slot_mem.h"
#include "test.h"
#include "upd_policy.h"

#define SLOT_SIZE 0x158000u /* bl_a / bl_b of partitions_4mb.csv */

typedef struct {
    bldb_builder_t *b;
    char **keys;
    size_t n, cap;
} build_ctx_t;

static int emit(void *ctx, const char *key, size_t len)
{
    build_ctx_t *c = ctx;
    if (c->keys) {
        if (c->n == c->cap) {
            c->cap = c->cap ? c->cap * 2 : 1024;
            c->keys = realloc(c->keys, c->cap * sizeof(char *));
        }
        c->keys[c->n] = malloc(len + 1);
        memcpy(c->keys[c->n], key, len);
        c->keys[c->n][len] = 0;
        c->n++;
    }
    return c->b ? bldb_build_add(c->b, key, len) : 0;
}

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void test_small(void)
{
    bldb_slot_t a;
    slot_mem_init(&a, "a", 64 * 1024);
    int err;
    bldb_builder_t *b = bldb_build_begin(&a, 4096, &err);
    CHECK(b != NULL);
    const char *rules[] = {"com.example.ads", "net.tracker.", "org.x.y.z", "com.example.ads"};
    for (int i = 0; i < 4; i++) {
        CHECK_EQ_INT(bldb_build_add(b, rules[i], strlen(rules[i])), 0);
    }
    CHECK_EQ_INT(bldb_build_commit(b, 7, 123), 0);
    bldb_view_t v;
    CHECK_EQ_INT(bldb_open(a.map(a.ctx), a.size, true, &v), 0);
    CHECK_EQ_INT(v.hdr->generation, 7);
    CHECK_EQ_INT(v.hdr->nkeys, 3);
    CHECK_EQ_INT(v.hdr->nwild, 1);
    CHECK(bldb_match(&v, "com.example.ads", 15));
    CHECK(!bldb_match(&v, "com.example.ads.sub", 19)); /* exact rule: no subdomains */
    CHECK(!bldb_match(&v, "com.example", 11));
    CHECK(bldb_match(&v, "net.tracker", 11));          /* wildcard covers apex */
    CHECK(bldb_match(&v, "net.tracker.a.b", 15));
    CHECK(!bldb_match(&v, "net.trackerx", 12));
    CHECK(!bldb_match(&v, "net", 3));

    /* Corruption of one data byte is detected. */
    uint8_t *raw = slot_mem_raw(&a);
    raw[4096 + 3] ^= 0x01;
    CHECK(bldb_open(raw, a.size, true, &v) == BLDB_ERR_CORRUPT);
    raw[4096 + 3] ^= 0x01;
    raw[8] ^= 0x01; /* header */
    CHECK(bldb_open(raw, a.size, false, &v) == BLDB_ERR_CORRUPT);

    /* Empty build must fail */
    b = bldb_build_begin(&a, 4096, &err);
    CHECK_EQ_INT(bldb_build_commit(b, 8, 0), BLDB_ERR_EMPTY);
    CHECK(bldb_open(raw, a.size, false, &v) != 0); /* header invalidated */

    /* Capacity overflow */
    b = bldb_build_begin(&a, 4096, &err);
    char key[64];
    int r = 0;
    for (int i = 0; i < 20000 && r == 0; i++) {
        int n = snprintf(key, sizeof(key), "com.example%07d.host%d", i * 7919 % 100003, i);
        r = bldb_build_add(b, key, (size_t)n);
    }
    if (r == 0) {
        r = bldb_build_commit(b, 9, 0);
    } else {
        bldb_build_abort(b);
    }
    CHECK_EQ_INT(r, BLDB_ERR_FULL);
}

/* The updater attaches the arena only while a list is streaming and drops it
 * between sources (so it never overlaps a TLS handshake). */
static void test_arena_switch(void)
{
    bldb_slot_t a;
    slot_mem_init(&a, "a", 64 * 1024);
    int err;
    bldb_builder_t *b = bldb_build_begin(&a, 0, &err);
    CHECK(b != NULL);
    CHECK_EQ_INT(err, 0);
    CHECK_EQ_INT(bldb_build_set_arena(b, 0), 0); /* nothing attached yet */
    CHECK_EQ_INT(bldb_build_set_arena(b, 4096), 0);
    CHECK_EQ_INT(bldb_build_add(b, "com.one", 7), 0);
    CHECK_EQ_INT(bldb_build_add(b, "com.two", 7), 0);
    CHECK_EQ_INT(bldb_build_keys(b), 2);
    CHECK_EQ_INT(bldb_build_set_arena(b, 0), 0); /* keys are flushed, not lost */
    CHECK_EQ_INT(bldb_build_keys(b), 2);
    CHECK_EQ_INT(bldb_build_set_arena(b, 8192), 0); /* second source, other size */
    CHECK_EQ_INT(bldb_build_add(b, "com.two", 7), 0);
    CHECK_EQ_INT(bldb_build_add(b, "net.three.", 10), 0);
    CHECK_EQ_INT(bldb_build_set_arena(b, 4096), 0); /* direct switch flushes too */
    CHECK_EQ_INT(bldb_build_add(b, "org.four", 8), 0);
    CHECK_EQ_INT(bldb_build_set_arena(b, 0), 0);
    CHECK_EQ_INT(bldb_build_commit(b, 1, 5), 0); /* commit without an arena */
    bldb_view_t v;
    CHECK_EQ_INT(bldb_open(a.map(a.ctx), a.size, true, &v), 0);
    CHECK_EQ_INT(v.hdr->nruns, 3);
    CHECK_EQ_INT(v.hdr->nwild, 1);
    CHECK(bldb_match(&v, "com.one", 7) && bldb_match(&v, "com.two", 7) && bldb_match(&v, "org.four", 8));
    CHECK(bldb_match(&v, "net.three.sub", 13));
    CHECK(!bldb_match(&v, "com.three", 9));

    /* Adding without an arena is an error, not a crash, and it is sticky. */
    b = bldb_build_begin(&a, 0, &err);
    CHECK(b != NULL);
    CHECK_EQ_INT(bldb_build_add(b, "com.one", 7), BLDB_ERR_NOMEM);
    CHECK_EQ_INT(bldb_build_set_arena(b, 4096), BLDB_ERR_NOMEM);
    CHECK_EQ_INT(bldb_build_commit(b, 2, 0), BLDB_ERR_NOMEM);

    /* Nothing added at all */
    b = bldb_build_begin(&a, 0, &err);
    CHECK_EQ_INT(bldb_build_commit(b, 2, 0), BLDB_ERR_EMPTY);

    /* A flash error while flushing is reported by the detach. */
    b = bldb_build_begin(&a, 4096, &err);
    char key[32];
    for (int i = 0; i < 60; i++) {
        int n = snprintf(key, sizeof(key), "com.host%02d.abcdefghij", i);
        CHECK_EQ_INT(bldb_build_add(b, key, (size_t)n), 0);
    }
    slot_mem_faults(&a, 0, false, false);
    CHECK_EQ_INT(bldb_build_set_arena(b, 0), BLDB_ERR_IO);
    CHECK_EQ_INT(bldb_build_commit(b, 3, 0), BLDB_ERR_IO);
    slot_mem_free(&a);
}

/* The smallest arena the updater accepts must be enough for the real list in
 * the C3 slot (run limit and size of the unmerged database). */
static void test_min_arena_real_list(const char *hosts_path)
{
    FILE *f = fopen(hosts_path, "rb");
    if (!f) {
        return;
    }
    bldb_slot_t a;
    slot_mem_init(&a, "a", SLOT_SIZE);
    int err;
    build_ctx_t ctx = {0};
    ctx.b = bldb_build_begin(&a, 0, &err);
    CHECK(ctx.b != NULL);
    CHECK_EQ_INT(bldb_build_set_arena(ctx.b, UPD_MIN_ARENA), 0);
    list_parser_t *p = malloc(sizeof(*p));
    list_parser_init(p, LIST_FMT_AUTO, false, emit, &ctx);
    char buf[2048];
    size_t n;
    int r = 0;
    while (r == 0 && (n = fread(buf, 1, sizeof(buf), f)) > 0) {
        r = list_parser_feed(p, buf, n);
    }
    fclose(f);
    CHECK_EQ_INT(r, 0);
    CHECK_EQ_INT(list_parser_finish(p), 0);
    CHECK_EQ_INT(bldb_build_set_arena(ctx.b, 0), 0);
    CHECK_EQ_INT(bldb_build_commit(ctx.b, 1, 0), 0);
    bldb_view_t v;
    CHECK_EQ_INT(bldb_open(a.map(a.ctx), a.size, true, &v), 0);
    printf("  minimum arena %u KB: %u runs of %u, %u bytes\n", (unsigned)(UPD_MIN_ARENA / 1024), v.hdr->nruns,
           (unsigned)BLDB_MAX_RUNS, v.hdr->data_end);
    /* Regression guard for the key coding (2026-12-20: 46 % of the slot). */
    CHECK(v.hdr->data_end < SLOT_SIZE / 2);
    free(p);
    slot_mem_free(&a);
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Builds the keys in small runs, merges them and compares both databases with
 * the key set: every key found, every other probe not. */
static void check_set(char **keys, size_t n, size_t arena, const char *what)
{
    bldb_slot_t a, b;
    slot_mem_init(&a, "a", 1024 * 1024);
    slot_mem_init(&b, "b", 1024 * 1024);
    int err;
    bldb_builder_t *bl = bldb_build_begin(&a, arena, &err);
    for (size_t i = 0; i < n; i++) {
        CHECK_EQ_INT(bldb_build_add(bl, keys[i], strlen(keys[i])), 0);
    }
    CHECK_EQ_INT(bldb_build_commit(bl, 1, 0), 0);
    bldb_view_t va, vb;
    CHECK_EQ_INT(bldb_open(a.map(a.ctx), a.size, true, &va), 0);
    CHECK_EQ_INT(bldb_compact(&va, &b, 2), 0);
    CHECK_EQ_INT(bldb_open(b.map(b.ctx), b.size, true, &vb), 0);
    qsort(keys, n, sizeof(*keys), cmp_str);
    size_t uniq = 0, wrong = 0;
    uint32_t longest = 0;
    for (size_t i = 0; i < n; i++) {
        uniq += i == 0 || strcmp(keys[i], keys[i - 1]) != 0;
        size_t l = strlen(keys[i]);
        longest = l > longest ? (uint32_t)l : longest;
        wrong += !bldb_contains(&va, keys[i], l) || !bldb_contains(&vb, keys[i], l);
        /* near misses: one character changed, removed, added */
        char m[260], *pm = m;
        for (int k = 0; k < 4; k++) {
            strcpy(m, keys[i]);
            size_t at = (i * 31 + (size_t)k * 7) % l;
            if (k == 0) {
                m[at] = m[at] == 'z' ? 'a' : (char)(m[at] + 1); /* may leave the key alphabet */
            } else if (k == 1) {
                m[l - 1] = 0;
            } else if (k == 2 && l < 254) {
                strcat(m, "a");
            } else {
                m[at] = '-';
            }
            size_t ml = strlen(m);
            if (ml == 0) {
                continue;
            }
            bool want = bsearch(&pm, keys, n, sizeof(*keys), cmp_str) != NULL;
            wrong += bldb_contains(&va, m, ml) != want;
            wrong += bldb_contains(&vb, m, ml) != want;
        }
    }
    CHECK_EQ_INT(wrong, 0);
    CHECK_EQ_INT(vb.hdr->nkeys, uniq);
    CHECK_EQ_INT(vb.hdr->runs[0].max_key, longest);
    if (wrong) {
        printf("  check_set %s failed\n", what);
    }
    slot_mem_free(&a);
    slot_mem_free(&b);
}

/* The static codes must handle every key, not only the ones they were made
 * for: each pair of characters, shared prefixes of any length, random keys. */
static void test_codes(void)
{
    static const char chars[] = "-.0123456789_abcdefghijklmnopqrstuvwxyz";
    const size_t nc = sizeof(chars) - 1;
    enum { MAXK = 12000 };
    char **k = malloc(MAXK * sizeof(char *));
    size_t n = 0;
    char buf[260];
    for (size_t x = 0; x < nc; x++) {
        for (size_t y = 0; y < nc; y++) {
            snprintf(buf, sizeof(buf), "com.q%c%c%c", chars[x], chars[y], chars[x]);
            k[n++] = strdup(buf);
        }
    }
    check_set(k, n, 4096, "pairs");
    for (size_t i = 0; i < n; i++) {
        free(k[i]);
    }

    /* Neighbours sharing 1..253 characters (escape above 62), up to 254 long. */
    n = 0;
    for (size_t l = 1; l <= 253; l++) {
        memset(buf, 'm', l);
        buf[l] = 'b';
        buf[l + 1] = 0;
        k[n++] = strdup(buf);
        buf[l] = '_';
        k[n++] = strdup(buf);
        buf[l] = 0;
        k[n++] = strdup(buf);
    }
    check_set(k, n, 8192, "shared");
    for (size_t i = 0; i < n; i++) {
        free(k[i]);
    }

    /* Random keys: dense ones (many neighbours, duplicates) and long ones. */
    unsigned seed = 12345;
    for (n = 0; n < MAXK; n++) {
        size_t l = n % 5 ? 1 + (size_t)rand_r(&seed) % 5 : 1 + (size_t)rand_r(&seed) % 254;
        size_t range = n % 3 ? 4 : nc;
        for (size_t i = 0; i < l; i++) {
            buf[i] = chars[(size_t)rand_r(&seed) % range];
        }
        buf[l] = 0;
        k[n] = strdup(buf);
    }
    check_set(k, n, 64 * 1024, "random");
    for (size_t i = 0; i < n; i++) {
        free(k[i]);
    }
    free(k);
}

/* Databases of another format version, foreign characters, the run limit and
 * damaged data. */
static void test_format(void)
{
    bldb_slot_t a, b;
    slot_mem_init(&a, "a", 256 * 1024);
    slot_mem_init(&b, "b", 256 * 1024);
    uint8_t *raw = slot_mem_raw(&a);
    int err;
    bldb_view_t v;

    /* Characters outside the key alphabet are not stored and break nothing. */
    bldb_builder_t *bl = bldb_build_begin(&a, 4096, &err);
    const char *odd[] = {"com.Upper", "com.sp ace", "com.\xc3\xa9", "com.a/b", "com.good"};
    for (int i = 0; i < 5; i++) {
        CHECK_EQ_INT(bldb_build_add(bl, odd[i], strlen(odd[i])), 0);
    }
    CHECK_EQ_INT(bldb_build_keys(bl), 1);
    CHECK_EQ_INT(bldb_build_commit(bl, 1, 0), 0);
    CHECK_EQ_INT(bldb_open(raw, a.size, true, &v), 0);
    CHECK(bldb_contains(&v, "com.good", 8));
    CHECK(!bldb_contains(&v, "com.Upper", 9));
    CHECK(!bldb_contains(&v, "com.\xff", 5));

    /* A database of the previous format is rejected although its CRC is fine. */
    bldb_header_t *h = (bldb_header_t *)raw;
    uint32_t crc = h->header_crc;
    h->version = BLDB_VERSION - 1;
    h->header_crc = plat_crc32(0, h, offsetof(bldb_header_t, header_crc));
    CHECK_EQ_INT(bldb_open(raw, a.size, true, &v), BLDB_ERR_CORRUPT);
    h->version = BLDB_VERSION;
    h->header_crc = crc;
    CHECK_EQ_INT(bldb_open(raw, a.size, true, &v), 0);
    uint32_t mk = h->runs[0].max_key;
    h->runs[0].max_key = 256;
    h->header_crc = plat_crc32(0, h, offsetof(bldb_header_t, header_crc));
    CHECK_EQ_INT(bldb_open(raw, a.size, true, &v), BLDB_ERR_CORRUPT);
    h->runs[0].max_key = mk;

    /* As many runs as allowed, all with common keys: merged and de-duplicated. */
    char key[64];
    for (int extra = 0; extra <= 1; extra++) {
        bl = bldb_build_begin(&a, 0, &err);
        int r = 0;
        for (int i = 0; i < BLDB_MAX_RUNS + extra && r == 0; i++) {
            r = bldb_build_set_arena(bl, 4096);
            for (int j = 0; j < 100 && r == 0; j++) {
                int n = snprintf(key, sizeof(key), "com.k%d", i * 50 + j); /* half of it again in the next run */
                r = bldb_build_add(bl, key, (size_t)n);
            }
        }
        if (r == 0) {
            r = bldb_build_set_arena(bl, 0);
        }
        CHECK_EQ_INT(r, extra ? BLDB_ERR_RUNS : 0);
        if (extra) {
            bldb_build_abort(bl);
            break;
        }
        CHECK_EQ_INT(bldb_build_commit(bl, 2, 0), 0);
        CHECK_EQ_INT(bldb_open(raw, a.size, true, &v), 0);
        CHECK_EQ_INT(v.hdr->nruns, BLDB_MAX_RUNS);
        CHECK_EQ_INT(bldb_compact(&v, &b, 3), 0);
        bldb_view_t m;
        CHECK_EQ_INT(bldb_open(slot_mem_raw(&b), b.size, true, &m), 0);
        CHECK_EQ_INT(m.hdr->nkeys, BLDB_MAX_RUNS * 50 + 50);
        size_t miss = 0;
        for (int i = 0; i < BLDB_MAX_RUNS * 50 + 50; i++) {
            int n = snprintf(key, sizeof(key), "com.k%d", i);
            miss += !bldb_contains(&m, key, (size_t)n) || !bldb_contains(&v, key, (size_t)n);
        }
        CHECK_EQ_INT(miss, 0);

        /* Damaged codes: the CRC finds them at boot.  Without that check
         * lookups and the merge must still stay inside their buffers (ASan). */
        unsigned seed = 99;
        for (int round = 0; round < 300; round++) {
            uint32_t off = 4096 + (uint32_t)rand_r(&seed) % (v.hdr->runs[BLDB_MAX_RUNS / 2].index_off - 4096);
            uint8_t old = raw[off];
            raw[off] = (uint8_t)(old ^ (1 + rand_r(&seed) % 255));
            bldb_view_t d;
            CHECK_EQ_INT(bldb_open(raw, a.size, true, &d), BLDB_ERR_CORRUPT);
            raw[off] = old;
        }
        for (uint32_t i = 1; i <= v.hdr->runs[0].nkeys / 2; i++) {
            uint32_t off = 4096 + 8 + i; /* behind the first, uncoded key */
            uint8_t old = raw[off];
            raw[off] ^= 0xFF;
            bldb_contains(&v, "com.k99", 7);
            int c = bldb_compact(&v, &b, 4);
            CHECK(c == BLDB_OK || c == BLDB_ERR_CORRUPT || c == BLDB_ERR_FULL);
            raw[off] = old;
        }
    }
    slot_mem_free(&a);
    slot_mem_free(&b);
}

void test_bldb(const char *hosts_path)
{
    test_small();
    test_codes();
    test_format();
    test_arena_switch();
    if (hosts_path) {
        test_min_arena_real_list(hosts_path);
    }
    if (!hosts_path) {
        return;
    }
    FILE *f = fopen(hosts_path, "rb");
    if (!f) {
        fprintf(stderr, "skip real-list test: %s not found\n", hosts_path);
        return;
    }
    bldb_slot_t a, bslot;
    slot_mem_init(&a, "A", SLOT_SIZE);
    slot_mem_init(&bslot, "B", SLOT_SIZE);
    int err;
    build_ctx_t ctx = {0};
    ctx.keys = calloc(1, sizeof(char *));
    ctx.b = bldb_build_begin(&a, 48 * 1024, &err);
    CHECK(ctx.b != NULL);
    list_parser_t *p = malloc(sizeof(*p));
    list_parser_init(p, LIST_FMT_AUTO, false, emit, &ctx);
    char buf[1460];
    size_t n;
    double t = now_s();
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        CHECK_EQ_INT(list_parser_feed(p, buf, n), 0);
    }
    fclose(f);
    list_parser_finish(p);
    bldb_build_set_source(ctx.b, 0, "StevenBlack", p->st.valid, p->st.invalid);
    CHECK_EQ_INT(bldb_build_commit(ctx.b, 1, 1700000000), 0);
    double t_build = now_s() - t;

    bldb_view_t va, vb;
    CHECK_EQ_INT(bldb_open(a.map(a.ctx), a.size, true, &va), 0);
    printf("  list: %u lines, %u valid, %u invalid, %u ignored\n", p->st.lines, p->st.valid, p->st.invalid,
           p->st.ignored);
    printf("  runs: %u runs, %u keys, %u bytes (%.1f s host)\n", va.hdr->nruns, va.hdr->nkeys, va.hdr->data_end,
           t_build);

    t = now_s();
    CHECK_EQ_INT(bldb_compact(&va, &bslot, 2), 0);
    double t_compact = now_s() - t;
    CHECK_EQ_INT(bldb_open(bslot.map(bslot.ctx), bslot.size, true, &vb), 0);
    printf("  merged: %u keys, %u bytes, %u blocks (%.2f s host)\n", vb.hdr->nkeys, vb.hdr->data_end,
           vb.hdr->runs[0].nblocks, t_compact);
    CHECK_EQ_INT(vb.hdr->generation, 2);
    CHECK_EQ_INT(vb.hdr->nsources, 1);
    CHECK_EQ_STR(vb.hdr->src[0].name, "StevenBlack");

    /* Every key must be found in both representations. */
    size_t miss_a = 0, miss_b = 0;
    t = now_s();
    for (size_t i = 0; i < ctx.n; i++) {
        size_t l = strlen(ctx.keys[i]);
        if (!bldb_match(&vb, ctx.keys[i], l)) {
            miss_b++;
        }
    }
    double t_lookup = now_s() - t;
    for (size_t i = 0; i < ctx.n; i++) {
        if (!bldb_match(&va, ctx.keys[i], strlen(ctx.keys[i]))) {
            miss_a++;
        }
    }
    CHECK_EQ_INT(miss_a, 0);
    CHECK_EQ_INT(miss_b, 0);
    printf("  lookups: %zu keys, %.2f us/lookup (host)\n", ctx.n, t_lookup * 1e6 / ctx.n);

    /* Near misses must not match (no false positives). */
    size_t fp = 0;
    char key[300];
    for (size_t i = 0; i < ctx.n; i += 7) {
        size_t l = strlen(ctx.keys[i]);
        memcpy(key, ctx.keys[i], l);
        memcpy(key + l, ".zz9", 4);
        if (bldb_match(&vb, key, l + 4)) {
            fp++;
        }
        if (l > 3) {
            memcpy(key, ctx.keys[i], l);
            key[l - 1] ^= 0x20 ^ 0x01;
            if (bldb_match(&vb, key, l) && !bldb_contains(&vb, key, l)) {
                fp++;
            }
        }
    }
    CHECK_EQ_INT(fp, 0);
    for (size_t i = 0; i < ctx.n; i++) {
        free(ctx.keys[i]);
    }
    free(ctx.keys);
    free(p);
}
