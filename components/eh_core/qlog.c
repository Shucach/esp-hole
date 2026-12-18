/*
 * qlog.c - query log ring buffer, counters, 24h histogram and top lists
 * (Space-Saving algorithm: bounded memory, approximate counts).
 */
#include "qlog.h"

#include <stdlib.h>
#include <string.h>

#include "dns_msg.h"
#include "plat.h"

#define TOP_SLOTS 32
#define TOP_CLIENTS 16

static const char *const k_status_names[QS_COUNT] = {
    "forwarded", "cached", "blocked", "blocked_user", "blocked_cname", "local",
    "allowed", "stale", "servfail", "refused", "invalid",
};

const char *qstatus_name(qstatus_t s)
{
    return s < QS_COUNT ? k_status_names[s] : "?";
}

bool qstatus_is_blocked(qstatus_t s)
{
    return s == QS_BLOCKED || s == QS_BLOCKED_USER || s == QS_BLOCKED_CNAME;
}

static plat_mutex_t *s_lock;
static qlog_entry_t *s_ring;
static size_t s_cap;
static size_t s_head; /* next write position */
static size_t s_count;
static uint32_t s_seq;
static bool s_enabled = true;
static qstats_t s_st;

static uint16_t s_hist_total[QLOG_HIST_SLOTS];
static uint16_t s_hist_blocked[QLOG_HIST_SLOTS];
static uint32_t s_hist_slot; /* absolute slot number (uptime / 600) */

static qtop_t s_top_blocked[TOP_SLOTS];
static qtop_t s_top_domains[TOP_SLOTS];
static qclient_t s_clients[TOP_CLIENTS];

void qlog_init(size_t entries)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
    }
    plat_mutex_lock(s_lock);
    free(s_ring);
    s_ring = entries ? calloc(entries, sizeof(qlog_entry_t)) : NULL;
    s_cap = s_ring ? entries : 0;
    s_head = s_count = 0;
    s_hist_slot = plat_uptime_s() / 600;
    plat_mutex_unlock(s_lock);
}

void qlog_set_enabled(bool on)
{
    s_enabled = on;
    if (!on) {
        qlog_clear();
    }
}

bool qlog_enabled(void)
{
    return s_enabled;
}

void qlog_clear(void)
{
    if (!s_lock) {
        return;
    }
    plat_mutex_lock(s_lock);
    s_head = s_count = 0;
    memset(s_top_blocked, 0, sizeof(s_top_blocked));
    memset(s_top_domains, 0, sizeof(s_top_domains));
    memset(s_clients, 0, sizeof(s_clients));
    plat_mutex_unlock(s_lock);
}

static void hist_advance(uint32_t now_slot)
{
    if (now_slot - s_hist_slot >= QLOG_HIST_SLOTS) {
        memset(s_hist_total, 0, sizeof(s_hist_total));
        memset(s_hist_blocked, 0, sizeof(s_hist_blocked));
    } else {
        while (s_hist_slot != now_slot) {
            s_hist_slot++;
            s_hist_total[s_hist_slot % QLOG_HIST_SLOTS] = 0;
            s_hist_blocked[s_hist_slot % QLOG_HIST_SLOTS] = 0;
        }
    }
    s_hist_slot = now_slot;
}

static void top_add(qtop_t *t, const char *name)
{
    int min_i = 0;
    for (int i = 0; i < TOP_SLOTS; i++) {
        if (t[i].count && strcmp(t[i].name, name) == 0) {
            t[i].count++;
            return;
        }
        if (t[i].count < t[min_i].count) {
            min_i = i;
        }
    }
    /* Space-Saving: replace the minimum, inherit its count */
    strncpy(t[min_i].name, name, QLOG_NAME_MAX);
    t[min_i].name[QLOG_NAME_MAX] = '\0';
    t[min_i].count++;
}

static void client_add(uint32_t ip, bool blocked)
{
    int min_i = 0;
    for (int i = 0; i < TOP_CLIENTS; i++) {
        if (s_clients[i].count && s_clients[i].ip == ip) {
            s_clients[i].count++;
            s_clients[i].blocked += blocked;
            return;
        }
        if (s_clients[i].count < s_clients[min_i].count) {
            min_i = i;
        }
    }
    s_clients[min_i].ip = ip;
    s_clients[min_i].count++;
    s_clients[min_i].blocked += blocked;
}

static int type_bucket(uint16_t t)
{
    switch (t) {
    case DNS_T_A: return 0;
    case DNS_T_AAAA: return 1;
    case DNS_T_HTTPS: return 2;
    case DNS_T_PTR: return 3;
    case DNS_T_SVCB: return 4;
    case DNS_T_TXT: return 5;
    case DNS_T_SRV: return 6;
    default: return 7;
    }
}

void qlog_add(uint32_t client, const char *name, uint16_t qtype, qstatus_t st, uint32_t ms)
{
    if (!s_lock) {
        return;
    }
    bool blocked = qstatus_is_blocked(st);
    plat_mutex_lock(s_lock);
    s_st.total++;
    if (st < QS_COUNT) {
        s_st.by_status[st]++;
    }
    s_st.by_type[type_bucket(qtype)]++;
    hist_advance(plat_uptime_s() / 600);
    uint32_t slot = s_hist_slot % QLOG_HIST_SLOTS;
    if (s_hist_total[slot] < UINT16_MAX) {
        s_hist_total[slot]++;
    }
    if (blocked && s_hist_blocked[slot] < UINT16_MAX) {
        s_hist_blocked[slot]++;
    }
    if (s_enabled) {
        if (name && name[0] && st != QS_INVALID && st != QS_REFUSED) {
            top_add(blocked ? s_top_blocked : s_top_domains, name);
        }
        client_add(client, blocked);
        if (s_cap) {
            qlog_entry_t *e = &s_ring[s_head];
            e->seq = ++s_seq;
            int64_t ep = plat_epoch();
            e->t = ep > 0 ? (uint32_t)ep : plat_uptime_s();
            e->client = client;
            e->qtype = qtype;
            e->ms = ms > 65535 ? 65535 : (uint16_t)ms;
            e->status = (uint8_t)st;
            size_t nl = name ? strlen(name) : 0;
            e->name_len = (uint8_t)(nl > 255 ? 255 : nl);
            if (nl > QLOG_NAME_MAX) {
                nl = QLOG_NAME_MAX;
            }
            memcpy(e->name, name ? name : "", nl);
            e->name[nl] = '\0';
            s_head = (s_head + 1) % s_cap;
            if (s_count < s_cap) {
                s_count++;
            }
        }
    }
    plat_mutex_unlock(s_lock);
}

void qlog_count_event(int which)
{
    if (!s_lock) {
        return;
    }
    plat_mutex_lock(s_lock);
    switch (which) {
    case 0: s_st.upstream_sent++; break;
    case 1: s_st.upstream_timeouts++; break;
    case 2: s_st.dropped_overload++; break;
    case 3: s_st.tcp_queries++; break;
    default: break;
    }
    plat_mutex_unlock(s_lock);
}

void qlog_get_stats(qstats_t *out)
{
    if (!s_lock) {
        memset(out, 0, sizeof(*out));
        return;
    }
    plat_mutex_lock(s_lock);
    *out = s_st;
    plat_mutex_unlock(s_lock);
}

void qlog_get_history(uint16_t *total, uint16_t *blocked, size_t n)
{
    if (n > QLOG_HIST_SLOTS) {
        n = QLOG_HIST_SLOTS;
    }
    plat_mutex_lock(s_lock);
    hist_advance(plat_uptime_s() / 600);
    for (size_t i = 0; i < n; i++) {
        uint32_t slot = (s_hist_slot - (uint32_t)(n - 1 - i)) % QLOG_HIST_SLOTS;
        total[i] = s_hist_total[slot];
        blocked[i] = s_hist_blocked[slot];
    }
    plat_mutex_unlock(s_lock);
}

static size_t top_sorted(const qtop_t *src, qtop_t *out, size_t n)
{
    size_t k = 0;
    plat_mutex_lock(s_lock);
    for (int i = 0; i < TOP_SLOTS; i++) {
        if (!src[i].count) {
            continue;
        }
        /* insertion into out (descending), bounded by n */
        size_t pos = k;
        while (pos > 0 && out[pos - 1].count < src[i].count) {
            pos--;
        }
        if (pos >= n) {
            continue;
        }
        size_t move = (k < n ? k : n - 1) - pos;
        memmove(&out[pos + 1], &out[pos], move * sizeof(qtop_t));
        out[pos] = src[i];
        if (k < n) {
            k++;
        }
    }
    plat_mutex_unlock(s_lock);
    return k;
}

size_t qlog_top_blocked(qtop_t *out, size_t n)
{
    return top_sorted(s_top_blocked, out, n);
}

size_t qlog_top_domains(qtop_t *out, size_t n)
{
    return top_sorted(s_top_domains, out, n);
}

size_t qlog_top_clients(qclient_t *out, size_t n)
{
    size_t k = 0;
    plat_mutex_lock(s_lock);
    for (int i = 0; i < TOP_CLIENTS; i++) {
        if (!s_clients[i].count) {
            continue;
        }
        size_t pos = k;
        while (pos > 0 && out[pos - 1].count < s_clients[i].count) {
            pos--;
        }
        if (pos >= n) {
            continue;
        }
        size_t move = (k < n ? k : n - 1) - pos;
        memmove(&out[pos + 1], &out[pos], move * sizeof(qclient_t));
        out[pos] = s_clients[i];
        if (k < n) {
            k++;
        }
    }
    plat_mutex_unlock(s_lock);
    return k;
}

size_t qlog_read(qlog_entry_t *out, size_t max, uint32_t before_seq, int blocked_filter, const char *substr)
{
    size_t k = 0;
    if (!s_lock) {
        return 0;
    }
    plat_mutex_lock(s_lock);
    for (size_t i = 0; i < s_count && k < max; i++) {
        size_t idx = (s_head + s_cap - 1 - i) % s_cap;
        const qlog_entry_t *e = &s_ring[idx];
        if (before_seq && e->seq >= before_seq) {
            continue;
        }
        if (blocked_filter >= 0 && (int)qstatus_is_blocked((qstatus_t)e->status) != blocked_filter) {
            continue;
        }
        if (substr && substr[0] && !strstr(e->name, substr)) {
            continue;
        }
        out[k++] = *e;
    }
    plat_mutex_unlock(s_lock);
    return k;
}
