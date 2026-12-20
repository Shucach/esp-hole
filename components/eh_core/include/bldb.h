/*
 * bldb.h - compact flash-resident blocklist database.
 *
 * Layout of one slot (a raw flash partition, read through a memory map):
 *
 *   0x0000  header sector (bldb_header_t, written LAST -> commit point)
 *   0x1000  run 0: blocks..., block index (uint32 offsets)
 *           run 1: ...
 *
 * A run is a sorted, de-duplicated sequence of lookup keys (see domain.h),
 * front-coded in blocks of up to BLDB_BLOCK_KEYS keys:
 *
 *   first key : [len u8][len bytes]
 *   next keys : one bit stream (MSB first, padded to a byte at the block end);
 *               per key the length of the prefix shared with the previous key,
 *               the other characters and an end symbol
 *
 * Both are static prefix codes (bldb_code.h, made by tools/gen_bldb_code.py).
 * The code of a character depends on the one before it, which takes about 3.5
 * bits instead of 8.  Keys may only contain [a-z0-9-_.].
 *
 * Lookups binary-search the block index (comparing the full first key of a
 * block) and then scan one block.  Matching is always on the complete key, so
 * there are no false positives from hash collisions.
 *
 * Building with ~22-64 KB of RAM:
 *   1. keys are collected in a RAM arena; when it is full it is sorted,
 *      de-duplicated and written as one run ("kind = RUNS");
 *   2. the RUNS database is validated and activated;
 *   3. runs are k-way merged into the other slot ("kind = MERGED", one run)
 *      and that slot is activated.
 * Each step is committed by writing a header with a higher generation and
 * valid CRCs; on boot the valid slot with the highest generation wins, so a
 * power loss at any point leaves a working database.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BLDB_MAGIC        0x42444845u /* "EHDB" */
#define BLDB_VERSION      3u
#define BLDB_HDR_SECTOR   4096u
#define BLDB_MAX_RUNS     224 /* header must fit one sector; numbers fit uint8_t */
#define BLDB_BLOCK_KEYS   64
#define BLDB_MAX_SOURCES  8

enum { BLDB_KIND_RUNS = 1, BLDB_KIND_MERGED = 2 };

typedef struct {
    uint32_t index_off; /* slot offset of uint32 block offsets */
    uint32_t nblocks;
    uint32_t nkeys;
    uint32_t max_key;   /* length of the longest key */
} bldb_run_t;

typedef struct {
    char name[24];
    uint32_t valid;   /* valid domains parsed from this source */
    uint32_t invalid; /* rejected entries */
} bldb_src_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t header_size;
    uint32_t generation;
    uint32_t kind;
    uint32_t nruns;
    uint32_t nkeys;     /* keys in all runs (unique after merge) */
    uint32_t data_end;  /* first unused byte */
    uint32_t data_crc;  /* CRC32 of [BLDB_HDR_SECTOR, data_end) */
    uint32_t nsources;
    uint32_t nwild;     /* wildcard keys (0 -> wildcard probes skipped) */
    uint32_t reserved;
    int64_t built_at;   /* epoch seconds */
    bldb_src_t src[BLDB_MAX_SOURCES];
    bldb_run_t runs[BLDB_MAX_RUNS];
    uint32_t header_crc; /* CRC32 of everything above */
} bldb_header_t;

_Static_assert(sizeof(bldb_header_t) <= BLDB_HDR_SECTOR, "header must fit one sector");

/* Storage backend for one slot. */
typedef struct bldb_slot {
    const char *name;
    uint32_t size;
    void *ctx;
    /* off/len multiples of 4096 */
    int (*erase)(void *ctx, uint32_t off, uint32_t len);
    int (*write)(void *ctx, uint32_t off, const void *buf, uint32_t len);
    int (*read)(void *ctx, uint32_t off, void *buf, uint32_t len);
    /* Map the whole slot read-only; NULL on failure.  Must reflect writes
     * done before the call. */
    const uint8_t *(*map)(void *ctx);
    void (*unmap)(void *ctx);
} bldb_slot_t;

/* Read-only view of a committed database. */
typedef struct {
    const uint8_t *base;
    const bldb_header_t *hdr;
} bldb_view_t;

/* Errors (negative). */
#define BLDB_OK         0
#define BLDB_ERR_NOMEM  -1
#define BLDB_ERR_FULL   -2 /* slot capacity exceeded */
#define BLDB_ERR_IO     -3
#define BLDB_ERR_RUNS   -4 /* too many runs */
#define BLDB_ERR_CORRUPT -5
#define BLDB_ERR_EMPTY  -6
#define BLDB_ERR_ABORT  -7

const char *bldb_strerror(int err);

/* Validate header (+ data CRC if verify_data) of a mapped slot. */
int bldb_open(const uint8_t *base, uint32_t slot_size, bool verify_data, bldb_view_t *out);

/* Exact key lookup. */
bool bldb_contains(const bldb_view_t *v, const char *key, size_t len);

/*
 * Is `domain_key` (exact key of a queried name, no wildcard marker) blocked?
 * Checks the exact key and every wildcard key covering it.
 */
bool bldb_match(const bldb_view_t *v, const char *domain_key, size_t len);

/* Invalidate a slot (erase its header sector). */
int bldb_invalidate(bldb_slot_t *slot);

/* ---- builder -------------------------------------------------------- */
typedef struct bldb_builder bldb_builder_t;

/* Starts a RUNS database in `slot` (erases header first).  arena_bytes is the
 * RAM used for sorting (keys + 2 bytes/key index), at most 72 KB; 0 = attach
 * one later with bldb_build_set_arena(). */
bldb_builder_t *bldb_build_begin(bldb_slot_t *slot, size_t arena_bytes, int *err);
/* Write out the collected keys, free the arena and allocate a new one (0 =
 * none).  Lets the caller use the RAM for something else between lists.
 * After BLDB_ERR_NOMEM from the allocation the call can be repeated. */
int bldb_build_set_arena(bldb_builder_t *b, size_t arena_bytes);
/* Add a key (already in key form, <= 254 bytes).  Anything that cannot be a
 * domain key (empty, too long, other characters) is ignored. */
int bldb_build_add(bldb_builder_t *b, const char *key, size_t len);
/* Per-source bookkeeping stored in the header. */
void bldb_build_set_source(bldb_builder_t *b, int idx, const char *name, uint32_t valid, uint32_t invalid);
/* Flush and commit with `generation`.  Builder is freed in all cases. */
int bldb_build_commit(bldb_builder_t *b, uint32_t generation, int64_t built_at);
void bldb_build_abort(bldb_builder_t *b);
uint32_t bldb_build_bytes_used(const bldb_builder_t *b);
uint32_t bldb_build_keys(const bldb_builder_t *b);

/* Merge all runs of `src` into one run in `dst` and commit with generation. */
int bldb_compact(const bldb_view_t *src, bldb_slot_t *dst, uint32_t generation);

#ifdef __cplusplus
}
#endif
