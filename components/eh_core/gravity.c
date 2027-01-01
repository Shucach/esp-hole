/*
 * gravity.c - A/B blocklist slot manager (see gravity.h).
 */
#include "gravity.h"

#include <string.h>

#include "plat.h"

static const char *TAG = "gravity";

typedef struct {
    bldb_slot_t *slot;
    const uint8_t *map;
    bldb_view_t view;
    bool valid;
} slot_state_t;

static slot_state_t s_slot[2];
static int s_active = -1;
static plat_mutex_t *s_lock;    /* protects s_active / views for readers */
static plat_mutex_t *s_build;   /* serialises builds/compaction */
static volatile uint32_t s_version;

static void slot_unmap(int i)
{
    if (s_slot[i].map) {
        s_slot[i].slot->unmap(s_slot[i].slot->ctx);
        s_slot[i].map = NULL;
    }
    s_slot[i].valid = false;
    memset(&s_slot[i].view, 0, sizeof(s_slot[i].view));
}

/* Map and fully verify slot i. */
static int slot_load(int i)
{
    slot_unmap(i);
    const uint8_t *m = s_slot[i].slot->map(s_slot[i].slot->ctx);
    if (!m) {
        return BLDB_ERR_IO;
    }
    s_slot[i].map = m;
    int r = bldb_open(m, s_slot[i].slot->size, true, &s_slot[i].view);
    s_slot[i].valid = (r == BLDB_OK);
    return r;
}

static uint32_t max_generation(void)
{
    uint32_t g = 0;
    for (int i = 0; i < 2; i++) {
        if (s_slot[i].valid && s_slot[i].view.hdr->generation > g) {
            g = s_slot[i].view.hdr->generation;
        }
    }
    return g;
}

static void set_active(int i)
{
    plat_mutex_lock(s_lock);
    s_active = i;
    s_version++;
    plat_mutex_unlock(s_lock);
}

int gravity_init(bldb_slot_t *a, bldb_slot_t *b)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
        s_build = plat_gate_new(); /* held for the whole build */
    }
    s_slot[0].slot = a;
    s_slot[1].slot = b;
    for (int i = 0; i < 2; i++) {
        int r = slot_load(i);
        PLOGI(TAG, "slot %s: %s", s_slot[i].slot->name, r == 0 ? "valid" : bldb_strerror(r));
        if (r == 0) {
            const bldb_header_t *h = s_slot[i].view.hdr;
            PLOGI(TAG, "  gen %u kind %u keys %u bytes %u", (unsigned)h->generation, (unsigned)h->kind,
                  (unsigned)h->nkeys, (unsigned)h->data_end);
        }
    }
    int best = -1;
    for (int i = 0; i < 2; i++) {
        if (s_slot[i].valid && (best < 0 || s_slot[i].view.hdr->generation > s_slot[best].view.hdr->generation)) {
            best = i;
        }
    }
    set_active(best);
    return best >= 0 ? BLDB_OK : BLDB_ERR_EMPTY;
}

bool gravity_match(const char *key, size_t len)
{
    bool hit = false;
    plat_mutex_lock(s_lock);
    if (s_active >= 0) {
        hit = bldb_match(&s_slot[s_active].view, key, len);
    }
    plat_mutex_unlock(s_lock);
    return hit;
}

uint32_t gravity_version(void)
{
    return s_version;
}

void gravity_get_info(gravity_info_t *out)
{
    memset(out, 0, sizeof(*out));
    out->slot = -1;
    plat_mutex_lock(s_lock);
    int a = s_active;
    if (a >= 0) {
        const bldb_header_t *h = s_slot[a].view.hdr;
        out->valid = true;
        out->slot = a;
        out->generation = h->generation;
        out->kind = h->kind;
        out->nkeys = h->nkeys;
        out->nwild = h->nwild;
        out->bytes = h->data_end;
        out->built_at = h->built_at;
        out->nsources = h->nsources;
        memcpy(out->src, h->src, sizeof(out->src));
        out->fallback_valid = s_slot[1 - a].valid;
    }
    out->capacity = s_slot[0].slot ? s_slot[0].slot->size : 0;
    plat_mutex_unlock(s_lock);
}

bldb_builder_t *gravity_build_begin(size_t arena_bytes, int *err)
{
    plat_mutex_lock(s_build);
    int target = s_active < 0 ? 0 : 1 - s_active;
    /* The inactive slot is never read by DNS lookups; unmap it so the map
     * after the build reflects the new contents. */
    slot_unmap(target);
    bldb_builder_t *b = bldb_build_begin(s_slot[target].slot, arena_bytes, err);
    if (!b) {
        plat_mutex_unlock(s_build);
    }
    return b;
}

void gravity_build_abort(bldb_builder_t *b)
{
    bldb_build_abort(b);
    plat_mutex_unlock(s_build);
}

/* Merge active RUNS database into the other slot and activate it.
 * Caller holds s_build. */
static int compact_locked(void)
{
    int src = s_active;
    if (src < 0 || s_slot[src].view.hdr->kind != BLDB_KIND_RUNS) {
        return BLDB_OK;
    }
    int dst = 1 - src;
    slot_unmap(dst);
    uint32_t gen = s_slot[src].view.hdr->generation + 1;
    int64_t t0 = plat_ms();
    int r = bldb_compact(&s_slot[src].view, s_slot[dst].slot, gen);
    if (r == BLDB_OK) {
        r = slot_load(dst);
        if (r == BLDB_OK) {
            set_active(dst);
            PLOGI(TAG, "compaction done in %u ms, active slot %s", (unsigned)(plat_ms() - t0),
                  s_slot[dst].slot->name);
        }
    }
    if (r != BLDB_OK) {
        PLOGW(TAG, "compaction failed (%s); keeping unmerged database", bldb_strerror(r));
        bldb_invalidate(s_slot[dst].slot);
        slot_unmap(dst);
    }
    return r;
}

int gravity_build_commit(bldb_builder_t *b)
{
    int target = s_active < 0 ? 0 : 1 - s_active;
    uint32_t gen = max_generation() + 1;
    int r = bldb_build_commit(b, gen, plat_epoch());
    if (r == BLDB_OK) {
        r = slot_load(target);
        if (r != BLDB_OK) {
            PLOGE(TAG, "new database failed verification: %s", bldb_strerror(r));
            bldb_invalidate(s_slot[target].slot);
            slot_unmap(target);
        }
    }
    if (r == BLDB_OK) {
        int old = s_active;
        set_active(target);
        PLOGI(TAG, "activated slot %s (gen %u)", s_slot[target].slot->name, (unsigned)gen);
        if (old >= 0) {
            slot_unmap(old); /* about to be overwritten by compaction */
        }
        compact_locked(); /* failure leaves the (valid) RUNS database active */
    }
    plat_mutex_unlock(s_build);
    return r;
}

int gravity_compact_if_needed(void)
{
    plat_mutex_lock(s_build);
    int r = compact_locked();
    plat_mutex_unlock(s_build);
    return r;
}

int gravity_slot_borrow(void)
{
    plat_mutex_lock(s_build);
    int target = s_active < 0 ? 0 : 1 - s_active;
    slot_unmap(target);
    return target;
}

void gravity_slot_return(void)
{
    plat_mutex_unlock(s_build);
}

int gravity_erase_all(void)
{
    plat_mutex_lock(s_build);
    set_active(-1);
    int r = 0;
    for (int i = 0; i < 2; i++) {
        slot_unmap(i);
        if (bldb_invalidate(s_slot[i].slot) != 0) {
            r = BLDB_ERR_IO;
        }
    }
    plat_mutex_unlock(s_build);
    return r;
}
