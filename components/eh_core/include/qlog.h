/*
 * qlog.h - bounded query log (RAM ring buffer) and statistics.
 * Nothing is written to flash; the log can be disabled at runtime.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    QS_FORWARDED = 0,  /* answered by upstream */
    QS_CACHED,         /* answered from cache */
    QS_BLOCKED,        /* blocklist (gravity) */
    QS_BLOCKED_USER,   /* user blacklist */
    QS_BLOCKED_CNAME,  /* CNAME target blocked */
    QS_LOCAL,          /* answered locally (own name, canary, bogus PTR) */
    QS_ALLOWED,        /* whitelisted, forwarded */
    QS_STALE,          /* expired cache entry served (upstream down) */
    QS_SERVFAIL,       /* upstream failure */
    QS_REFUSED,        /* non-local client or rate limited */
    QS_INVALID,        /* malformed query */
    QS_COUNT
} qstatus_t;

const char *qstatus_name(qstatus_t s);
bool qstatus_is_blocked(qstatus_t s);

#define QLOG_NAME_MAX 63

typedef struct {
    uint32_t seq;
    uint32_t t;          /* epoch seconds, or uptime seconds if not synced */
    uint32_t client;     /* IPv4, network byte order */
    uint16_t qtype;
    uint16_t ms;         /* reply time in ms (capped) */
    uint8_t status;      /* qstatus_t */
    uint8_t name_len;    /* full length (name may be truncated) */
    char name[QLOG_NAME_MAX + 1];
} qlog_entry_t;

#define QLOG_HIST_SLOTS 144 /* 24 h in 10 minute slots */
#define QLOG_TOP 10

typedef struct {
    uint32_t total;
    uint32_t by_status[QS_COUNT];
    uint32_t by_type[8]; /* A, AAAA, HTTPS, PTR, CNAME?, TXT, SRV, other */
    uint32_t upstream_sent;
    uint32_t upstream_timeouts;
    uint32_t dropped_overload;
    uint32_t tcp_queries;
} qstats_t;

typedef struct {
    char name[QLOG_NAME_MAX + 1];
    uint32_t count;
} qtop_t;

typedef struct {
    uint32_t ip;
    uint32_t count;
    uint32_t blocked;
} qclient_t;

void qlog_init(size_t entries);
void qlog_set_enabled(bool on);
bool qlog_enabled(void);
void qlog_clear(void);

/* Record a finished query (stats always, log entry if enabled). */
void qlog_add(uint32_t client, const char *name, uint16_t qtype, qstatus_t st, uint32_t ms);
void qlog_count_event(int which); /* 0=upstream sent, 1=timeout, 2=overload, 3=tcp */

void qlog_get_stats(qstats_t *out);
/* Histogram: oldest first; total and blocked per 10 minute slot. */
void qlog_get_history(uint16_t *total, uint16_t *blocked, size_t n);
size_t qlog_top_blocked(qtop_t *out, size_t n);
size_t qlog_top_domains(qtop_t *out, size_t n);
size_t qlog_top_clients(qclient_t *out, size_t n);

/*
 * Copy up to `max` entries with seq < before_seq (0 = newest), newest first,
 * optionally filtered by status group (-1 all, 0 allowed, 1 blocked) and a
 * substring of the name.  Returns the number copied.
 */
size_t qlog_read(qlog_entry_t *out, size_t max, uint32_t before_seq, int blocked_filter, const char *substr);

#ifdef __cplusplus
}
#endif
