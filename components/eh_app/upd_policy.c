/* upd_policy.c - see upd_policy.h. */
#include "upd_policy.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "catalog.h"
#include "plat.h"

uint32_t upd_url_hash(const char *url)
{
    return plat_crc32(0, url, strlen(url)) | 1u;
}

bool upd_url_ok(const char *url)
{
    return url && strncmp(url, "https://", 8) == 0 && url[8] != '\0';
}

bool upd_is_redirect(int status)
{
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

bool upd_check_list(const list_stats_t *ls, uint32_t bytes, uint32_t prev_valid, bool same_url, char *err,
                    size_t errlen)
{
    if (bytes > UPD_MAX_LIST_BYTES) {
        snprintf(err, errlen, "list too large");
        return false;
    }
    if (bytes == 0 || ls->valid == 0) {
        snprintf(err, errlen, "no valid domains (%u lines) - not a blocklist?", (unsigned)ls->lines);
        return false;
    }
    if (ls->invalid > ls->valid) {
        snprintf(err, errlen, "too many invalid lines (%u invalid, %u valid)", (unsigned)ls->invalid,
                 (unsigned)ls->valid);
        return false;
    }
    if (same_url && prev_valid > 1000 && ls->valid < prev_valid / 4) {
        snprintf(err, errlen, "list shrank from %u to %u domains - refusing (truncated?)", (unsigned)prev_valid,
                 (unsigned)ls->valid);
        return false;
    }
    return true;
}

int upd_changed(int status, const char *etag, const char *last_modified, const cfg_srcmeta_t *m)
{
    if (status == 304) {
        return 0;
    }
    if (status != 200) {
        return -1;
    }
    /* Servers that ignore conditional headers: compare the validators. */
    if ((etag[0] && strcmp(etag, m->etag) == 0) ||
        (!etag[0] && last_modified[0] && strcmp(last_modified, m->last_modified) == 0)) {
        return 0;
    }
    return 1;
}

uint32_t upd_backoff_s(uint32_t fails)
{
    if (fails == 0) {
        return 0;
    }
    uint32_t shift = fails - 1 > UPD_RETRY_MAX_SHIFT ? UPD_RETRY_MAX_SHIFT : fails - 1;
    return (uint32_t)UPD_RETRY_BASE_S << shift;
}

uint32_t upd_retry_s(uint32_t fails, bool full)
{
    return full ? UPD_RETRY_FULL_S : upd_backoff_s(fails);
}

uint32_t upd_boot_hold_s(uint32_t interrupted)
{
    return interrupted < 2 ? 0 : upd_backoff_s(interrupted - 1);
}

bool upd_heap_ok(size_t freeb, size_t largest)
{
    return freeb >= UPD_TLS_MIN_FREE && largest >= UPD_TLS_MIN_BLOCK;
}

bool upd_lend_cache(size_t want, size_t freeb)
{
    return freeb < want + UPD_TLS_HELD + UPD_TLS_RECORD + UPD_STREAM_RESERVE;
}

size_t upd_pick_arena(size_t want, size_t largest, size_t freeb)
{
    size_t a = want;
    size_t by_block = largest > 4096 ? largest - 4096 : 0;
    size_t by_free = freeb > UPD_STREAM_RESERVE ? freeb - UPD_STREAM_RESERVE : 0;
    if (a > by_block) {
        a = by_block;
    }
    if (a > by_free) {
        a = by_free;
    }
    if (a < UPD_MIN_ARENA && want >= UPD_MIN_ARENA && by_block >= UPD_MIN_ARENA &&
        freeb >= UPD_MIN_ARENA + UPD_STREAM_RESERVE_MIN) {
        a = UPD_MIN_ARENA;
    }
    return a;
}

void upd_no_ram_msg(char *err, size_t errlen, size_t largest, size_t freeb, size_t rules_bytes)
{
    const size_t need_free = UPD_MIN_ARENA + UPD_STREAM_RESERVE_MIN, need_block = UPD_MIN_ARENA + 4096;
    size_t miss = need_free > freeb ? need_free - freeb : 0;
    if (need_block > largest && need_block - largest > miss) {
        miss = need_block - largest;
    }
    unsigned kb = (unsigned)((miss + 1023) / 1024);
    if (kb == 0) {
        snprintf(err, errlen, "not enough free RAM to build the database");
    } else if (rules_bytes >= 2048) {
        snprintf(err, errlen, "not enough RAM: %u KB short, remove user rules (%u KB)", kb,
                 (unsigned)(rules_bytes / 1024));
    } else {
        snprintf(err, errlen, "not enough RAM to build the database: %u KB short", kb);
    }
}

#define MIN_BYTES_PER_DOMAIN 5 /* exact names, many per registered domain */

uint32_t upd_fit_kb(uint32_t capacity)
{
    return (uint32_t)((uint64_t)capacity * UPD_FIT_PERCENT / 100 / 1024);
}

uint32_t upd_source_kb(const cfg_source_t *src, const cfg_srcmeta_t meta[EH_MAX_SOURCES])
{
    uint32_t valid = 0, hash = upd_url_hash(src->url);
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        if (meta[i].url_hash == hash && meta[i].updated_at) {
            valid = meta[i].valid;
        }
    }
    const catalog_entry_t *c = catalog_find(src->url);
    if (c) {
        return valid ? (uint32_t)(((uint64_t)c->kb * valid + c->domains - 1) / c->domains) : c->kb;
    }
    return (uint32_t)(((uint64_t)valid * MIN_BYTES_PER_DOMAIN + 1023) / 1024);
}

bool upd_fits(const cfg_source_t src[EH_MAX_SOURCES], const cfg_srcmeta_t meta[EH_MAX_SOURCES], uint32_t capacity,
              char *err, size_t errlen)
{
    uint32_t sum = 0, limit = upd_fit_kb(capacity);
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        if (src[i].enabled) {
            sum += upd_source_kb(&src[i], meta);
        }
    }
    if (sum > limit) {
        snprintf(err, errlen, "not saved: the selected lists need about %u KB, the database holds %u KB. "
                 "Switch some lists off", (unsigned)sum, (unsigned)limit);
        return false;
    }
    return true;
}

bool upd_needs_trial(const cfg_source_t old_src[EH_MAX_SOURCES], const cfg_source_t new_src[EH_MAX_SOURCES])
{
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        const cfg_source_t *n = &new_src[i];
        int same = 0, want = 0; /* counted: the same list twice takes twice the space */
        if (!n->enabled) {
            continue;
        }
        for (int k = 0; k < EH_MAX_SOURCES; k++) {
            const cfg_source_t *o = &old_src[k], *m = &new_src[k];
            same += o->enabled && o->format == n->format && o->wildcard == n->wildcard && !strcmp(o->url, n->url);
            want += m->enabled && m->format == n->format && m->wildcard == n->wildcard && !strcmp(m->url, n->url);
        }
        if (want > same) {
            return true;
        }
    }
    return false;
}

bool upd_drop_source(const cfg_source_t src[EH_MAX_SOURCES], bool db_valid)
{
    int n = 0;
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        n += src[i].enabled != 0;
    }
    return !db_valid && n > 1;
}

bool upd_alert_step(upd_alert_t *a, upd_event_t ev, const char *list, int64_t now)
{
    switch (ev) {
    case UPD_EV_OK:
        if (a->kind != UPD_ALERT_FULL) {
            return false;
        }
        memset(a, 0, sizeof(*a));
        return true;
    case UPD_EV_SEEN:
        if (a->kind != UPD_ALERT_DROPPED) {
            return false;
        }
        memset(a, 0, sizeof(*a));
        return true;
    case UPD_EV_FULL:
        if (a->kind == UPD_ALERT_FULL) {
            if (strcmp(a->list, list) == 0) {
                return false;
            }
        } else {
            a->since = now;
        }
        a->kind = UPD_ALERT_FULL;
        snprintf(a->list, sizeof(a->list), "%s", list);
        return true;
    case UPD_EV_DROPPED: {
        if (a->kind != UPD_ALERT_DROPPED) {
            memset(a, 0, sizeof(*a));
            a->kind = UPD_ALERT_DROPPED;
            a->since = now;
        }
        size_t n = strlen(a->list);
        if (n + strlen(list) + 2 < sizeof(a->list)) {
            snprintf(a->list + n, sizeof(a->list) - n, "%s%s", n ? ", " : "", list);
        }
        return true;
    }
    }
    return false;
}

const char *upd_alert_name(uint8_t kind)
{
    return kind == UPD_ALERT_FULL ? "full" : kind == UPD_ALERT_DROPPED ? "dropped" : "none";
}

bool upd_any_source(const eh_settings_t *s)
{
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        if (s->sources[i].enabled) {
            return true;
        }
    }
    return false;
}

bool upd_db_matches(const eh_settings_t *s, const cfg_srcmeta_t meta[EH_MAX_SOURCES], bool db_valid)
{
    if (!db_valid && upd_any_source(s)) { /* without lists there is no database */
        return false;
    }
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        const cfg_source_t *src = &s->sources[i];
        if (src->enabled) {
            if (meta[i].url_hash != upd_url_hash(src->url) || meta[i].updated_at == 0) {
                return false;
            }
        } else if (meta[i].url_hash != 0) {
            return false;
        }
    }
    return true;
}

int64_t upd_last_good(int64_t db_built_at, const cfg_srcmeta_t meta[EH_MAX_SOURCES], int64_t last_ok)
{
    int64_t t = db_built_at;
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        if (meta[i].url_hash && !meta[i].error[0] && meta[i].checked_at > t) {
            t = meta[i].checked_at;
        }
    }
    return last_ok > t ? last_ok : t;
}

int64_t upd_next_hour(int64_t t, int hour)
{
    time_t tt = (time_t)t;
    struct tm base;
    localtime_r(&tt, &base);
    for (int d = 0; d < 3; d++) {
        struct tm c = base;
        c.tm_mday += d;
        c.tm_hour = hour;
        c.tm_min = 0;
        c.tm_sec = 0;
        c.tm_isdst = -1;
        int64_t r = (int64_t)mktime(&c);
        if (r >= t) {
            return r;
        }
    }
    return t + 86400;
}

int64_t upd_next_due(bool db_matches, int64_t last_good, uint16_t interval_h, int hour, int64_t retry_at,
                     int64_t now)
{
    int64_t due;
    if (!db_matches) {
        due = now;
    } else if (hour < 0 || interval_h < 24) {
        due = last_good + (int64_t)interval_h * 3600;
    } else {
        /* 23 h less: yesterday's run ended a bit after HH:00 and must not push
         * today's to tomorrow (also covers the 23 h day of the DST change). */
        due = upd_next_hour(last_good + ((int64_t)interval_h - 23) * 3600, hour);
        if (now > due + UPD_NIGHT_WINDOW_S && now < last_good + (int64_t)interval_h * 3600 + UPD_MAX_OVERDUE_S) {
            due = upd_next_hour(now, hour);
        }
    }
    return retry_at > due ? retry_at : due;
}
