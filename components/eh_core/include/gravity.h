/*
 * gravity.h - manages the two blocklist database slots (A/B) and the atomic
 * switch between them.  Lookups always use the active slot; builds always go
 * to the inactive one, so DNS keeps working while a new list is prepared and
 * a failed or corrupt build never replaces the working database.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bldb.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool valid;
    int slot;            /* 0 = A, 1 = B, -1 none */
    uint32_t generation;
    uint32_t kind;       /* BLDB_KIND_* */
    uint32_t nkeys;
    uint32_t nwild;
    uint32_t bytes;      /* used bytes in slot */
    uint32_t capacity;   /* slot size */
    int64_t built_at;
    uint32_t nsources;
    bldb_src_t src[BLDB_MAX_SOURCES];
    bool fallback_valid; /* the other slot holds an older valid database */
} gravity_info_t;

int gravity_init(bldb_slot_t *a, bldb_slot_t *b);

/* Exact + wildcard match against the active database. */
bool gravity_match(const char *key, size_t len);

void gravity_get_info(gravity_info_t *out);
/* Changes on every switch (used to invalidate the DNS cache). */
uint32_t gravity_version(void);

/* Start a build in the inactive slot.  NULL on error (*err set). */
bldb_builder_t *gravity_build_begin(size_t arena_bytes, int *err);
/* Commit, verify, activate, then compact.  Returns BLDB_OK or error; on
 * error the previously active database stays active. */
int gravity_build_commit(bldb_builder_t *b);
void gravity_build_abort(bldb_builder_t *b);

/* If the active database is still in RUNS form, merge it (boot recovery). */
int gravity_compact_if_needed(void);

/*
 * Lend the inactive slot to something else (a firmware image): no build or
 * compaction runs until it is returned, lookups go on in the active one.
 * Returns the slot index; what the slot held before may be overwritten.
 */
int gravity_slot_borrow(void);
void gravity_slot_return(void);

/* Erase both slots (factory reset of the blocklist). */
int gravity_erase_all(void);

#ifdef __cplusplus
}
#endif
