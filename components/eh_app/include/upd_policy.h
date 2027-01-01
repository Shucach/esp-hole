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
 * slot (~195k domains), i.e. the build would fail after the download. */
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

/* A list that does not fit will not fit 15 minutes later either: without this
 * every retry would download everything and rewrite a whole slot for nothing. */
#define UPD_RETRY_FULL_S (24 * 3600)
uint32_t upd_retry_s(uint32_t fails, bool full);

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

/* ---- does a selection of lists fit the database slot? ------------------- */

/* Share of the slot that lists may take according to the estimate: they grow
 * a little every day. */
#define UPD_FIT_PERCENT 97
uint32_t upd_fit_kb(uint32_t capacity); /* slot size in bytes -> limit in KB */

/* Estimated database space of one list, 0 = unknown.  Built-in lists: the
 * measured size, scaled to the last download.  Others: the last download with
 * the fewest bytes per domain seen, so that nothing is refused by mistake. */
uint32_t upd_source_kb(const cfg_source_t *src, const cfg_srcmeta_t meta[EH_MAX_SOURCES]);

/* Check the enabled lists before downloading anything.  false: they cannot fit
 * (*err says why).  true is no guarantee, see upd_needs_trial. */
bool upd_fits(const cfg_source_t src[EH_MAX_SOURCES], const cfg_srcmeta_t meta[EH_MAX_SOURCES], uint32_t capacity,
              char *err, size_t errlen);

/* Does `new_src` contain an enabled list that is not enabled in `old_src` the
 * same way?  Then it is built first and stored only if that worked.  Switching
 * lists off needs no trial: a part of what fits always fits. */
bool upd_needs_trial(const cfg_source_t old_src[EH_MAX_SOURCES], const cfg_source_t new_src[EH_MAX_SOURCES]);

/* The stored lists do not fit (they grew).  With a database the old one simply
 * stays.  Without one nothing would be blocked at all: true = switch the list
 * off that did not fit and build the rest. */
bool upd_drop_source(const cfg_source_t src[EH_MAX_SOURCES], bool db_valid);

/*
 * What the admin has to know and decide, kept in flash until then:
 * FULL: the stored lists grew and do not fit any more, the old database stays
 * in use.  Goes away only when an update works again.
 * DROPPED: there was no database, so lists that did not fit were switched off.
 * Goes away when the admin confirms it or changes the lists.
 */
enum { UPD_ALERT_NONE = 0, UPD_ALERT_FULL, UPD_ALERT_DROPPED };

typedef struct {
    uint8_t kind;
    char list[63]; /* name(s), may be empty */
    int64_t since; /* epoch */
} upd_alert_t;

typedef enum {
    UPD_EV_OK,      /* the stored lists are up to date */
    UPD_EV_FULL,    /* the stored lists do not fit; list = where it ended */
    UPD_EV_DROPPED, /* `list` was switched off */
    UPD_EV_SEEN,    /* the admin confirmed or changed the lists */
} upd_event_t;

/* true: *a changed and has to be stored (no flash write every night). */
bool upd_alert_step(upd_alert_t *a, upd_event_t ev, const char *list, int64_t now);
const char *upd_alert_name(uint8_t kind);

/* Does the active database (db_valid) come from exactly the enabled sources? */
bool upd_db_matches(const eh_settings_t *s, const cfg_srcmeta_t meta[EH_MAX_SOURCES], bool db_valid);
/* Is any list switched on?  If not, there is nothing to update regularly. */
bool upd_any_source(const eh_settings_t *s);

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
