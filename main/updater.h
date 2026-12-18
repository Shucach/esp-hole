/*
 * updater.h - blocklist download and database rebuild.
 *
 * Runs in its own short-lived task (created on demand, lower priority than
 * DNS).  Sources are fetched over HTTPS with certificate verification; a new
 * database is built in the inactive slot and activated only after every
 * source passed validation.  Any failure keeps the current database.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "config.h"

typedef enum {
    UPD_IDLE = 0,
    UPD_CHECKING,
    UPD_DOWNLOADING,
    UPD_COMMITTING,
    UPD_COMPACTING,
} upd_state_t;

typedef struct {
    upd_state_t state;
    bool running;
    int source;          /* index being downloaded */
    uint32_t bytes;      /* bytes of the current source */
    int32_t total;       /* Content-Length or -1 */
    uint32_t keys;       /* keys collected so far */
    int64_t last_run;    /* epoch of last attempt */
    int64_t last_ok;     /* epoch of last successful check/build */
    int64_t next_run;    /* epoch of next scheduled attempt (0 = unknown) */
    uint32_t fails;      /* consecutive failures */
    char result[112];    /* human readable result of the last run */
} updater_status_t;

void updater_init(void);
/* Start an update now.  force = rebuild even if sources are unchanged. */
bool updater_trigger(bool force);
/* Scheduler, called about once a minute. */
void updater_tick(void);
void updater_get_status(updater_status_t *st);
void updater_get_meta(cfg_srcmeta_t meta[EH_MAX_SOURCES]);
/* Forget download metadata (e.g. after the source list changed). */
void updater_sources_changed(void);
