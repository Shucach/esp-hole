/*
 * upd_policy.h - decisions of the blocklist updater: list sanity checks,
 * retry backoff, schedule, redirects, sort arena size.  Pure functions.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "domain.h"
#include "settings.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UPD_MAX_LIST_BYTES (16u * 1024 * 1024)
#define UPD_RETRY_BASE_S (15 * 60)
#define UPD_NIGHT_WINDOW_S (3 * 3600)
#define UPD_MAX_OVERDUE_S (48 * 3600)
#define UPD_RETRY_MAX_SHIFT 4 /* 15 min .. 4 h */
/* Heap needed to start an update: TLS handshake peak + what DNS, Wi-Fi and the
 * web UI need meanwhile. */
#define UPD_TLS_MIN_FREE (64 * 1024)
#define UPD_TLS_MIN_BLOCK (24 * 1024)
/* One received TLS record (16 KB + overhead) is a single allocation.  The
 * updater keeps a block of this size aside while it allocates the arena. */
#define UPD_TLS_RECORD (17 * 1024)
/* Held by the TLS session and HTTP client after the handshake (measured 32 KB). */
#define UPD_TLS_HELD (36 * 1024)
/* Besides record and arena, kept free while a list is streaming: up to
 * ~19 KB of received packets queue up during flash writes (measured on the
 * C3), the rest is the safety margin for DNS, Wi-Fi and the web UI.  A bigger
 * arena would only save a few runs. */
#define UPD_STREAM_RESERVE (50 * 1024)
/* With many user rules that much is not left: rather than refusing the update,
 * the smallest arena may use a part of the margin.  38 KB still covers the
 * queued packets and ~20 KB for everything else. */
#define UPD_STREAM_RESERVE_MIN (38 * 1024)
/* Smaller arenas give more than BLDB_MAX_RUNS runs for a list that fills a C3
 * slot (~105k domains), i.e. the build would fail after the download. */
#define UPD_MIN_ARENA (22 * 1024)

uint32_t upd_url_hash(const char *url); /* never 0 */
bool upd_url_ok(const char *url);       /* https:// only */
bool upd_is_redirect(int status);

/* Downloaded list acceptable?  prev_valid / same_url describe the previous
 * successful download of this source (shrink protection). */
bool upd_check_list(const list_stats_t *ls, uint32_t bytes, uint32_t prev_valid, bool same_url, char *err,
                    size_t errlen);

/* Conditional check result: 1 changed, 0 not modified, -1 error. */
int upd_changed(int status, const char *etag, const char *last_modified, const cfg_srcmeta_t *m);

/* Delay before retry number `fails` (1 = first failure). */
uint32_t upd_backoff_s(uint32_t fails);

/* Delay after boot before flash is rewritten again, when the last
 * `interrupted` database writes never finished (crash, watchdog, power loss).
 * One interruption is retried at once; more back off like failures, so a
 * reboot loop cannot erase the same sectors on every boot. */
uint32_t upd_boot_hold_s(uint32_t interrupted);

/* Enough heap to start downloading without starving the DNS service? */
bool upd_heap_ok(size_t free_heap, size_t largest_block);

/* Must the DNS cache lend its memory for a rebuild with a `want` byte arena?
 * Only on small heaps (C3); boards with spare RAM keep the cache. */
bool upd_lend_cache(size_t want, size_t free_heap);

/* Sort arena, picked after the TLS handshake: wanted size limited by the
 * largest free block (minus 4 KB) and by free heap minus the streaming
 * reserve, both measured with the TLS record block set aside.  If that gives
 * less than UPD_MIN_ARENA, UPD_MIN_ARENA when UPD_STREAM_RESERVE_MIN still
 * stays free.  0 if nothing is left. */
size_t upd_pick_arena(size_t want, size_t largest_block, size_t free_heap);

/* Error text (below 64 characters) when no arena was possible: how much is
 * missing, and the user rules if they are a noticeable part of it. */
void upd_no_ram_msg(char *err, size_t errlen, size_t largest_block, size_t free_heap, size_t rules_bytes);

/* Does the active database (db_valid) come from exactly the enabled sources? */
bool upd_db_matches(const eh_settings_t *s, const cfg_srcmeta_t meta[EH_MAX_SOURCES], bool db_valid);

/* Last time the lists were known to be current. */
int64_t upd_last_good(int64_t db_built_at, const cfg_srcmeta_t meta[EH_MAX_SOURCES], int64_t last_ok);

/* First local HH:00 (TZ environment) at or after t. */
int64_t upd_next_hour(int64_t t, int hour);

/*
 * Next scheduled run (epoch).  Stale/missing database: now.
 * hour -1, or an interval below 24 h: last_good + interval.  Otherwise the run
 * is at local HH:00, the interval counted in whole days.  A run missed by more
 * than UPD_NIGHT_WINDOW_S (device off, network down, retries failed) waits for
 * the next HH:00 instead of running in the daytime - unless the lists are
 * UPD_MAX_OVERDUE_S late (device never on at that hour).
 */
int64_t upd_next_due(bool db_matches, int64_t last_good, uint16_t interval_h, int hour, int64_t retry_at,
                     int64_t now);

#ifdef __cplusplus
}
#endif
