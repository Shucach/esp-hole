/* test_gravity.c - A/B slot manager: activation, generations, fallback,
 * failed builds, boot recovery, erase, lookups during a build. */
#include <pthread.h>
#include <stdatomic.h>

#include "domain.h"
#include "gravity.h"
#include "slot_mem.h"
#include "test.h"

#define GSLOT 0x40000u /* 256 KB per slot */

static bool gm(const char *domain)
{
    char key[DOMAIN_KEY_BUF];
    size_t kl = domain_to_key(domain, strlen(domain), false, key);
    return gravity_match(key, kl);
}

static int add_dom(bldb_builder_t *b, const char *d, bool wild)
{
    char key[DOMAIN_KEY_BUF];
    size_t kl = domain_to_key(d, strlen(d), wild, key);
    return bldb_build_add(b, key, kl);
}

/* Build a database with n generated names "h<i>.<tag>.test" plus extras. */
static int build_a(size_t arena, const char *tag, int n, const char *extra_exact, const char *extra_wild)
{
    int err = 0;
    bldb_builder_t *b = gravity_build_begin(arena, &err);
    if (!b) {
        return err;
    }
    char d[64];
    int r = 0;
    for (int i = 0; i < n && r == 0; i++) {
        snprintf(d, sizeof(d), "h%d.%s.test", i, tag);
        r = add_dom(b, d, false);
    }
    if (r == 0 && extra_exact) {
        r = add_dom(b, extra_exact, false);
    }
    if (r == 0 && extra_wild) {
        r = add_dom(b, extra_wild, true);
    }
    if (r != 0) {
        gravity_build_abort(b);
        return r;
    }
    bldb_build_set_source(b, 0, tag, (uint32_t)n, 1);
    return gravity_build_commit(b);
}

static int build(const char *tag, int n, const char *extra_exact, const char *extra_wild)
{
    return build_a(8192, tag, n, extra_exact, extra_wild);
}

static atomic_int s_stop;
static atomic_long s_lookups, s_misses;

static void *reader(void *arg)
{
    (void)arg;
    while (!atomic_load(&s_stop)) {
        /* present in every database built by the concurrency test */
        if (!gm("always.blocked.test")) {
            atomic_fetch_add(&s_misses, 1);
        }
        atomic_fetch_add(&s_lookups, 1);
    }
    return NULL;
}

void test_gravity(void)
{
    static bldb_slot_t a, b;
    slot_mem_init(&a, "A", GSLOT);
    slot_mem_init(&b, "B", GSLOT);
    gravity_info_t gi;

    /* Fresh (never erased) flash: no database, nothing blocked. */
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_ERR_EMPTY);
    gravity_get_info(&gi);
    CHECK(!gi.valid);
    CHECK_EQ_INT(gi.slot, -1);
    CHECK_EQ_INT(gi.capacity, GSLOT);
    CHECK(!gm("h1.one.test"));
    CHECK_EQ_INT(gravity_compact_if_needed(), BLDB_OK); /* nothing to do */

    /* First build: committed as RUNS in A, then compacted into B. */
    uint32_t v0 = gravity_version();
    CHECK_EQ_INT(build("one", 500, "exact.one.test", "wild.one.test"), BLDB_OK);
    CHECK(gravity_version() != v0);
    gravity_get_info(&gi);
    CHECK(gi.valid);
    CHECK_EQ_INT(gi.slot, 1);
    CHECK_EQ_INT(gi.kind, BLDB_KIND_MERGED);
    CHECK_EQ_INT(gi.generation, 2);
    CHECK_EQ_INT(gi.nkeys, 502);
    CHECK_EQ_INT(gi.nwild, 1);
    CHECK_EQ_INT(gi.nsources, 1);
    CHECK_EQ_STR(gi.src[0].name, "one");
    CHECK_EQ_INT(gi.src[0].valid, 500);
    CHECK_EQ_INT(gi.src[0].invalid, 1);
    CHECK(gi.fallback_valid);
    CHECK(gi.bytes > 4096 && gi.bytes < GSLOT);
    CHECK(gm("h0.one.test"));
    CHECK(gm("h499.one.test"));
    CHECK(!gm("h500.one.test"));
    CHECK(gm("exact.one.test"));
    CHECK(!gm("sub.exact.one.test"));
    CHECK(gm("wild.one.test"));
    CHECK(gm("a.b.wild.one.test"));
    CHECK(!gm("one.test"));

    /* Second build replaces the first one completely. */
    CHECK_EQ_INT(build("two", 300, NULL, NULL), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.slot, 1);
    CHECK_EQ_INT(gi.generation, 4);
    CHECK_EQ_INT(gi.nkeys, 300);
    CHECK(gm("h299.two.test"));
    CHECK(!gm("h1.one.test"));
    CHECK(!gm("wild.one.test"));

    /* Aborted build: the active database is untouched, builds still work. */
    int err;
    bldb_builder_t *bb = gravity_build_begin(8192, &err);
    CHECK(bb != NULL);
    add_dom(bb, "aborted.test", false);
    gravity_build_abort(bb);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.generation, 4);
    CHECK(gm("h5.two.test"));
    CHECK(!gm("aborted.test"));

    /* Empty build fails and keeps the active database. */
    bb = gravity_build_begin(8192, &err);
    CHECK_EQ_INT(gravity_build_commit(bb), BLDB_ERR_EMPTY);
    CHECK(gm("h5.two.test"));

    /* Too big for the slot: fails, old database stays active. */
    CHECK_EQ_INT(build_a(64 * 1024, "huge", 150000, NULL, NULL), BLDB_ERR_FULL);
    /* Too many runs for a tiny arena: fails the same way. */
    CHECK_EQ_INT(build_a(4096, "runs", 60000, NULL, NULL), BLDB_ERR_RUNS);
    gravity_get_info(&gi);
    CHECK(gi.valid);
    CHECK_EQ_INT(gi.generation, 4);
    CHECK(gm("h7.two.test"));

    /* Flash write error during the build: old database stays active. */
    gravity_get_info(&gi);
    bldb_slot_t *target = gi.slot == 0 ? &b : &a;
    slot_mem_faults(target, 6000, false, false);
    CHECK(build("ioerr", 2000, NULL, NULL) != BLDB_OK);
    slot_mem_faults(target, -1, false, false);
    CHECK(gm("h7.two.test"));
    CHECK(!gm("h1.ioerr.test"));

    /* Erase failure at build start. */
    slot_mem_faults(target, -1, true, false);
    CHECK(gravity_build_begin(8192, &err) == NULL);
    CHECK(err != 0);
    slot_mem_faults(target, -1, false, false);
    CHECK(gm("h7.two.test"));

    /* Compaction fails (destination unwritable): the RUNS database stays
     * active and valid, the next boot compacts it. */
    CHECK_EQ_INT(build("three", 400, NULL, NULL), BLDB_OK);
    gravity_get_info(&gi);
    int runs_slot = 1 - gi.slot; /* next build goes to this slot */
    bldb_slot_t *rs = runs_slot == 0 ? &a : &b, *other = runs_slot == 0 ? &b : &a;
    slot_mem_faults(other, 100, false, false); /* compaction target */
    CHECK_EQ_INT(build("four", 400, NULL, NULL), BLDB_OK);
    slot_mem_faults(other, -1, false, false);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.kind, BLDB_KIND_RUNS);
    CHECK_EQ_INT(gi.slot, runs_slot);
    CHECK(!gi.fallback_valid); /* the old slot was invalidated */
    CHECK(gm("h399.four.test"));
    CHECK(!gm("h1.three.test"));

    /* "Reboot": init again from the same flash -> RUNS active, then compact. */
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.kind, BLDB_KIND_RUNS);
    CHECK(gm("h3.four.test"));
    uint32_t gen_runs = gi.generation;
    CHECK_EQ_INT(gravity_compact_if_needed(), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.kind, BLDB_KIND_MERGED);
    CHECK_EQ_INT(gi.generation, gen_runs + 1);
    CHECK_EQ_INT(gi.slot, 1 - runs_slot);
    CHECK(gm("h3.four.test"));
    CHECK(gi.fallback_valid);

    /* Corrupted newest slot: boot falls back to the older valid slot. */
    gravity_get_info(&gi);
    bldb_slot_t *newest = gi.slot == 0 ? &a : &b;
    slot_mem_raw(newest)[4096 + 10] ^= 0xFF;
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.slot, runs_slot);
    CHECK_EQ_INT(gi.generation, gen_runs);
    CHECK(!gi.fallback_valid);
    CHECK(gm("h3.four.test"));
    slot_mem_raw(newest)[4096 + 10] ^= 0xFF;
    (void)rs;

    /* Map failure of one slot at boot: the other one is used. */
    slot_mem_faults(newest, -1, false, true);
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.slot, runs_slot);
    slot_mem_faults(newest, -1, false, false);
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_OK);
    gravity_get_info(&gi);
    CHECK_EQ_INT(gi.slot, 1 - runs_slot); /* newest again (corruption undone) */

    /* Lookups keep working while new databases are built and switched. */
    atomic_store(&s_stop, 0);
    atomic_store(&s_lookups, 0);
    atomic_store(&s_misses, 0);
    CHECK_EQ_INT(build("c0", 200, "always.blocked.test", NULL), BLDB_OK);
    pthread_t th[2];
    for (int i = 0; i < 2; i++) {
        pthread_create(&th[i], NULL, reader, NULL);
    }
    for (int round = 1; round <= 6; round++) {
        char tag[8];
        snprintf(tag, sizeof(tag), "c%d", round);
        CHECK_EQ_INT(build(tag, 300 + round * 50, "always.blocked.test", NULL), BLDB_OK);
    }
    atomic_store(&s_stop, 1);
    for (int i = 0; i < 2; i++) {
        pthread_join(th[i], NULL);
    }
    CHECK(atomic_load(&s_lookups) > 0);
    CHECK_EQ_INT(atomic_load(&s_misses), 0);

    /* The inactive slot is lent to a firmware image: blocking goes on, the
     * database survives a restart next to the image, later builds reuse the slot. */
    gravity_get_info(&gi);
    const int active = gi.slot;
    const int lent = gravity_slot_borrow();
    CHECK_EQ_INT(lent, 1 - active);
    bldb_slot_t *ls = lent ? &b : &a;
    memset(slot_mem_raw(ls), 0xE9, GSLOT); /* the whole slot is overwritten */
    CHECK(gm("always.blocked.test"));
    gravity_slot_return();
    gravity_get_info(&gi);
    CHECK(gi.valid && gi.slot == active && !gi.fallback_valid);
    CHECK_EQ_INT(gravity_init(&b, &a), BLDB_OK); /* the slots may come in another order */
    CHECK(gm("always.blocked.test"));
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_OK);
    CHECK_EQ_INT(build("fw", 400, "always.blocked.test", NULL), BLDB_OK);
    CHECK(gm("h399.fw.test"));

    /* A slot that must not be written (previous firmware, see storage_lock):
     * every build fails, the active database stays. */
    gravity_get_info(&gi);
    slot_mem_faults(&a, 0, true, false);
    slot_mem_faults(&b, 0, true, false);
    CHECK(build("locked", 10, NULL, NULL) != BLDB_OK);
    CHECK(gm("h399.fw.test"));
    slot_mem_faults(&a, -1, false, false);
    slot_mem_faults(&b, -1, false, false);

    /* Factory reset of the blocklist. */
    CHECK_EQ_INT(gravity_erase_all(), 0);
    gravity_get_info(&gi);
    CHECK(!gi.valid);
    CHECK(!gm("always.blocked.test"));
    CHECK_EQ_INT(gravity_init(&a, &b), BLDB_ERR_EMPTY);
    slot_mem_faults(&a, -1, true, false);
    CHECK_EQ_INT(gravity_erase_all(), BLDB_ERR_IO);
    slot_mem_faults(&a, -1, false, false);

    /* Leave a small valid database for later tests (engine). */
    CHECK_EQ_INT(build("final", 10, NULL, NULL), BLDB_OK);
}
