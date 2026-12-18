#include <time.h>

#include "bldb.h"
#include "domain.h"
#include "slot_mem.h"
#include "test.h"
#include "upd_policy.h"

#define SLOT_SIZE 0x128000u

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
    slot_mem_init(&a, "a", 0x148000u);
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
    free(p);
    slot_mem_free(&a);
}

void test_bldb(const char *hosts_path)
{
    test_small();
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
