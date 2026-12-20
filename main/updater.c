/*
 * updater.c - blocklist download and database rebuild (see updater.h).
 */
#include "updater.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dns_cache.h"
#include "domain.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "gravity.h"
#include "mbedtls/sha256.h"
#include "plat.h"
#include "rules.h"
#include "sdkconfig.h"
#include "time_sync.h"
#include "upd_policy.h"
#include "wifi_mgr.h"

/* snprintf truncation of status messages is intended */
#pragma GCC diagnostic ignored "-Wformat-truncation"

static const char *TAG = "updater";

#define SOURCE_DEADLINE_MS (300 * 1000)
#define HTTP_TIMEOUT_MS 20000
#define MAX_REDIRECTS 3
#define RX_BUF 2048

static SemaphoreHandle_t s_lock;
static updater_status_t s_st;
static cfg_srcmeta_t s_meta[EH_MAX_SOURCES];
static int64_t s_next_try;
static cfg_source_t *s_trial;         /* lists to try, owned by the updater task */
static bool s_job;                   /* database write in progress (updater task) */
static volatile bool s_compact_due;  /* interrupted build waits for compaction */
static volatile uint32_t s_hold_until; /* uptime (s): no automatic database write before */

static void st_lock(void)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
}

static void st_unlock(void)
{
    xSemaphoreGive(s_lock);
}

static void set_result(const char *msg)
{
    st_lock();
    strlcpy(s_st.result, msg, sizeof(s_st.result));
    st_unlock();
    ESP_LOGI(TAG, "%s", msg);
}

static void set_state(upd_state_t st, int src)
{
    st_lock();
    s_st.state = st;
    s_st.source = src;
    if (st != UPD_DOWNLOADING) {
        s_st.bytes = 0;
        s_st.total = -1;
    }
    st_unlock();
}

static void alert_event(upd_event_t ev, const char *list)
{
    st_lock();
    bool changed = upd_alert_step(&s_st.alert, ev, list, plat_epoch());
    upd_alert_t a = s_st.alert;
    st_unlock();
    if (changed) {
        ESP_LOGW(TAG, "message for the admin: %s %s", upd_alert_name(a.kind), a.list);
        if (config_alert_set(&a) != ESP_OK) {
            ESP_LOGW(TAG, "cannot store the message, it is lost at a restart");
        }
    }
}

/*
 * Bracket every database write.  The counter is in NVS: it must survive the
 * reset or power loss that interrupted the write (see upd_boot_hold_s).
 */
static void job_begin(void)
{
    if (!s_job) {
        s_job = true;
        if (config_db_tries_set(config_db_tries_get() + 1) != ESP_OK) {
            ESP_LOGW(TAG, "cannot store the database write counter");
        }
    }
}

static void job_end(void)
{
    if (s_job) {
        s_job = false;
        s_hold_until = 0;
        config_db_tries_set(0);
    }
}

static uint32_t hold_left_s(void)
{
    uint32_t until = s_hold_until, up = plat_uptime_s();
    return until > up ? until - up : 0;
}

/* ---- HTTP ------------------------------------------------------------- */

typedef struct {
    char etag[80];
    char lm[40];
} hdr_ctx_t;

static esp_err_t http_evt(esp_http_client_event_t *e)
{
    hdr_ctx_t *h = e->user_data;
    if (e->event_id == HTTP_EVENT_ON_HEADER && h && e->header_key && e->header_value) {
        if (strcasecmp(e->header_key, "ETag") == 0) {
            strlcpy(h->etag, e->header_value, sizeof(h->etag));
        } else if (strcasecmp(e->header_key, "Last-Modified") == 0) {
            strlcpy(h->lm, e->header_value, sizeof(h->lm));
        }
    }
    return ESP_OK;
}

typedef struct {
    bldb_builder_t *b;
    int err;
} emit_ctx_t;

static int emit_key(void *ctx, const char *key, size_t len)
{
    emit_ctx_t *c = ctx;
    int r = bldb_build_add(c->b, key, len);
    if (r) {
        c->err = r;
    }
    return r;
}

/*
 * Open `url`, follow up to MAX_REDIRECTS https redirects.
 * Returns the client with headers fetched (status in *status), or NULL.
 */
static esp_http_client_handle_t http_open(const char *url, const cfg_srcmeta_t *m, bool conditional, hdr_ctx_t *hdr,
                                          int *status, int64_t *clen, char *err, size_t errlen)
{
    esp_http_client_config_t hc = {
        .url = url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .buffer_size = RX_BUF,
        .buffer_size_tx = 1024,
        .event_handler = http_evt,
        .user_data = hdr,
        .user_agent = "EspHole/1.0",
        .disable_auto_redirect = true,
        .keep_alive_enable = false,
    };
    esp_http_client_handle_t c = esp_http_client_init(&hc);
    if (!c) {
        snprintf(err, errlen, "HTTP client init failed (memory?)");
        return NULL;
    }
    if (conditional && m->etag[0]) {
        esp_http_client_set_header(c, "If-None-Match", m->etag);
    }
    if (conditional && m->last_modified[0]) {
        esp_http_client_set_header(c, "If-Modified-Since", m->last_modified);
    }
    esp_http_client_set_header(c, "Accept-Encoding", "identity");
    for (int redir = 0;; redir++) {
        esp_err_t r = esp_http_client_open(c, 0);
        if (r != ESP_OK) {
            snprintf(err, errlen, "connect/TLS failed: %s", esp_err_to_name(r));
            esp_http_client_cleanup(c);
            return NULL;
        }
        *clen = esp_http_client_fetch_headers(c);
        *status = esp_http_client_get_status_code(c);
        if (!upd_is_redirect(*status)) {
            return c;
        }
        if (redir >= MAX_REDIRECTS) {
            snprintf(err, errlen, "too many redirects");
            break;
        }
        if (esp_http_client_set_redirection(c) != ESP_OK) {
            snprintf(err, errlen, "bad redirect");
            break;
        }
        char newurl[200];
        if (esp_http_client_get_url(c, newurl, sizeof(newurl)) != ESP_OK || !upd_url_ok(newurl)) {
            snprintf(err, errlen, "redirect to non-https URL refused");
            break;
        }
        ESP_LOGI(TAG, "redirect -> %s", newurl);
        esp_http_client_close(c);
    }
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return NULL;
}

/* Conditional request: 1 = changed, 0 = not modified, -1 = error. */
static int source_changed(const cfg_source_t *src, cfg_srcmeta_t *m, char *err, size_t errlen)
{
    hdr_ctx_t hdr = {0};
    int status = 0;
    int64_t clen = 0;
    esp_http_client_handle_t c = http_open(src->url, m, true, &hdr, &status, &clen, err, errlen);
    if (!c) {
        return -1;
    }
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    m->http_status = status;
    int r = upd_changed(status, hdr.etag, hdr.lm, m);
    if (r < 0) {
        snprintf(err, errlen, "HTTP %d", status);
    }
    return r;
}

/*
 * Allocate the sort arena once the TLS handshake peak is over.  A block for
 * one TLS record is held meanwhile, so that mbedTLS finds it later.
 */
static bool attach_arena(bldb_builder_t *b, char *err, size_t errlen)
{
    void *record = malloc(UPD_TLS_RECORD);
    if (!record) {
        upd_no_ram_msg(err, errlen, 0, heap_caps_get_free_size(MALLOC_CAP_8BIT), rules_mem());
        return false;
    }
    size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    size_t freeb = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    size_t a = upd_pick_arena((size_t)CONFIG_EH_BUILD_ARENA_KB * 1024, largest, freeb);
    int r = a < UPD_MIN_ARENA ? BLDB_ERR_NOMEM : bldb_build_set_arena(b, a);
    free(record);
    ESP_LOGI(TAG, "after TLS handshake: free %u + %u record, largest block %u, lowest %u -> sort arena %u",
             (unsigned)freeb, (unsigned)UPD_TLS_RECORD, (unsigned)largest,
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT), (unsigned)a);
    if (r == BLDB_ERR_NOMEM) {
        upd_no_ram_msg(err, errlen, largest, freeb, rules_mem());
    } else if (r) {
        snprintf(err, errlen, "%s", bldb_strerror(r));
    }
    return r == 0;
}

/* 0 = ok, else a BLDB_ERR_* code (BLDB_ERR_ABORT: not a database problem). */
static int download_source(int idx, const cfg_source_t *src, cfg_srcmeta_t *m, bldb_builder_t *b, char *err,
                           size_t errlen)
{
    hdr_ctx_t hdr = {0};
    int status = 0;
    int64_t clen = 0;
    int64_t t0 = plat_ms();
    set_state(UPD_DOWNLOADING, idx);
    esp_http_client_handle_t c = http_open(src->url, m, false, &hdr, &status, &clen, err, errlen);
    if (!c) {
        return BLDB_ERR_ABORT;
    }
    m->http_status = status;
    int rc = BLDB_ERR_ABORT;
    char *buf = malloc(RX_BUF);
    list_parser_t *p = malloc(sizeof(list_parser_t));
    mbedtls_sha256_context *sha = calloc(1, sizeof(mbedtls_sha256_context)); /* "out:" frees it before init */
    emit_ctx_t ec = {.b = b};
    if (!buf || !p || !sha) {
        snprintf(err, errlen, "out of memory");
        goto out;
    }
    if (status != 200) {
        snprintf(err, errlen, "HTTP %d", status);
        goto out;
    }
    if (clen > (int64_t)UPD_MAX_LIST_BYTES) {
        snprintf(err, errlen, "list too large (%lld bytes)", (long long)clen);
        goto out;
    }
    st_lock();
    s_st.total = clen > 0 ? (int32_t)clen : -1;
    st_unlock();
    /* Only now: the handshake peak is over, so the arena and the handshake
     * never need RAM at the same time. */
    if (!attach_arena(b, err, errlen)) {
        goto out;
    }
    mbedtls_sha256_init(sha);
    mbedtls_sha256_starts(sha, 0);
    list_parser_init(p, (list_fmt_t)src->format, src->wildcard, emit_key, &ec);
    uint32_t total = 0;
    for (;;) {
        int n = esp_http_client_read(c, buf, RX_BUF);
        if (n < 0) {
            snprintf(err, errlen, "read error (%d)", n);
            goto out;
        }
        if (n == 0) {
            if (!esp_http_client_is_complete_data_received(c)) {
                snprintf(err, errlen, "connection closed early (incomplete download)");
                goto out;
            }
            break;
        }
        total += (uint32_t)n;
        if (total > UPD_MAX_LIST_BYTES) {
            snprintf(err, errlen, "list too large");
            goto out;
        }
        if (plat_ms() - t0 > SOURCE_DEADLINE_MS) {
            snprintf(err, errlen, "download took too long");
            goto out;
        }
        mbedtls_sha256_update(sha, (const unsigned char *)buf, (size_t)n);
        if (list_parser_feed(p, buf, (size_t)n) != 0) {
            snprintf(err, errlen, "%s", bldb_strerror(ec.err));
            rc = ec.err;
            goto out;
        }
        st_lock();
        s_st.bytes = total;
        s_st.keys = bldb_build_keys(b);
        st_unlock();
    }
    if (list_parser_finish(p) != 0) {
        snprintf(err, errlen, "%s", bldb_strerror(ec.err));
        rc = ec.err;
        goto out;
    }
    uint8_t digest[32];
    mbedtls_sha256_finish(sha, digest);
    const list_stats_t *ls = &p->st;
    if (!upd_check_list(ls, total, m->valid, m->url_hash == upd_url_hash(src->url), err, errlen)) {
        goto out;
    }
    m->valid = ls->valid;
    m->invalid = ls->invalid;
    m->bytes = total;
    strlcpy(m->etag, hdr.etag, sizeof(m->etag));
    strlcpy(m->last_modified, hdr.lm, sizeof(m->last_modified));
    for (int i = 0; i < 32; i++) {
        snprintf(m->sha256 + i * 2, 3, "%02x", digest[i]);
    }
    bldb_build_set_source(b, idx, src->name, ls->valid, ls->invalid);
    ESP_LOGI(TAG, "%s: %u bytes, %u lines, %u valid, %u invalid, %u ignored in %u ms", src->name, (unsigned)total,
             (unsigned)ls->lines, (unsigned)ls->valid, (unsigned)ls->invalid, (unsigned)ls->ignored,
             (unsigned)(plat_ms() - t0));
    rc = 0;
out:
    if (sha) {
        mbedtls_sha256_free(sha);
    }
    free(sha);
    free(p);
    free(buf);
    esp_http_client_close(c);
    esp_http_client_cleanup(c);
    return rc;
}

/* ---- update run ----------------------------------------------------------- */

static bool db_matches_sources(const eh_settings_t *s)
{
    gravity_info_t gi;
    gravity_get_info(&gi);
    return upd_db_matches(s, s_meta, gi.valid);
}

static bool is_full(int berr)
{
    return berr == BLDB_ERR_FULL || berr == BLDB_ERR_RUNS;
}

/* Store a new source list, other settings as they are now. */
static bool save_sources(const cfg_source_t *src, char *err, size_t errlen)
{
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    config_get(s);
    memcpy(s->sources, src, sizeof(s->sources));
    bool ok = config_set(s, err, errlen) == ESP_OK;
    free(s);
    return ok;
}

typedef struct {
    bool force;
    const cfg_source_t *trial; /* lists to try instead of the stored ones */
    bool full;                 /* out: the lists do not fit */
    bool again;                /* out: a list was switched off, build the rest */
    char dropped[sizeof(((cfg_source_t *)0)->name)]; /* ... its name */
    char last[sizeof(((cfg_source_t *)0)->name)];    /* out, with full: list that went over the limit */
} run_t;

static bool run_update(run_t *run, char *res, size_t reslen)
{
    const bool force = run->force;
    const cfg_source_t *trial = run->trial;
    run->again = run->full = false;
    run->last[0] = '\0';
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        snprintf(res, reslen, "out of memory");
        return false;
    }
    config_get(s);
    if (trial) {
        memcpy(s->sources, trial, sizeof(s->sources));
    }
    bool ok = false;
    int n_enabled = 0;
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        n_enabled += s->sources[i].enabled != 0;
    }
    int64_t now = plat_epoch();

    if (n_enabled == 0) {
        gravity_info_t gi;
        gravity_get_info(&gi);
        if (gi.valid) {
            gravity_erase_all();
        }
        memset(s_meta, 0, sizeof(s_meta));
        config_srcmeta_save(s_meta);
        snprintf(res, reslen, "no sources enabled: blocklist cleared (user rules still apply)");
        free(s);
        return true;
    }

    size_t freeb = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    ESP_LOGI(TAG, "heap free %u, largest block %u", (unsigned)freeb, (unsigned)largest);
    if (!upd_heap_ok(freeb, largest)) {
        snprintf(res, reslen, "not enough free RAM for an update (%u KB free)", (unsigned)(freeb / 1024));
        free(s);
        return false;
    }

    char err[96] = "";
    if (!force && !trial && db_matches_sources(s)) {
        set_state(UPD_CHECKING, -1);
        bool changed = false;
        for (int i = 0; i < EH_MAX_SOURCES && !changed; i++) {
            if (!s->sources[i].enabled) {
                continue;
            }
            int c = source_changed(&s->sources[i], &s_meta[i], err, sizeof(err));
            s_meta[i].checked_at = now;
            if (c < 0) {
                strlcpy(s_meta[i].error, err, sizeof(s_meta[i].error));
                config_srcmeta_save(s_meta);
                snprintf(res, reslen, "%s: %s", s->sources[i].name, err);
                free(s);
                return false;
            }
            s_meta[i].error[0] = '\0';
            changed = c > 0;
        }
        if (!changed) {
            config_srcmeta_save(s_meta);
            snprintf(res, reslen, "all lists up to date");
            free(s);
            return true;
        }
    }

    int berr = 0;
    job_begin();
    bldb_builder_t *b = gravity_build_begin(0, &berr); /* arena: see download_source */
    if (!b) {
        snprintf(res, reslen, "cannot start build: %s", bldb_strerror(berr));
        free(s);
        return false;
    }
    cfg_srcmeta_t *nm = malloc(sizeof(s_meta));
    if (!nm) {
        gravity_build_abort(b);
        snprintf(res, reslen, "out of memory");
        free(s);
        return false;
    }
    memcpy(nm, s_meta, sizeof(s_meta));
    int failed = -1;
    /* The lists really changed (or there is no database): lend the DNS cache
     * memory to TLS + sorting until the downloads are done.  Queries go to the
     * upstream meanwhile; the cache is flushed at the database switch anyway. */
    if (upd_lend_cache((size_t)CONFIG_EH_BUILD_ARENA_KB * 1024, heap_caps_get_free_size(MALLOC_CAP_8BIT))) {
        cache_suspend();
    }
    for (int i = 0; i < EH_MAX_SOURCES; i++) {
        if (!s->sources[i].enabled) {
            memset(&nm[i], 0, sizeof(nm[i]));
            continue;
        }
        nm[i].checked_at = now;
        heap_caps_monitor_local_minimum_free_size_start();
        int dr = download_source(i, &s->sources[i], &nm[i], b, err, sizeof(err));
        ESP_LOGI(TAG, "%s: lowest free heap during download %u", s->sources[i].name,
                 (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT));
        heap_caps_monitor_local_minimum_free_size_stop();
        if (dr == 0) {
            /* free the arena for the next source's handshake */
            int ar = bldb_build_set_arena(b, 0);
            if (ar) {
                snprintf(err, sizeof(err), "%s", bldb_strerror(ar));
                dr = ar;
            }
        }
        if (dr != 0) {
            failed = i;
            run->full = is_full(dr);
            strlcpy(run->last, s->sources[i].name, sizeof(run->last));
            strlcpy(nm[i].error, err, sizeof(nm[i].error));
            break;
        }
        nm[i].error[0] = '\0';
    }
    if (failed >= 0) {
        gravity_build_abort(b);
    }
    if (!cache_resume()) {
        ESP_LOGW(TAG, "no memory for the DNS cache yet, will retry");
    }
    if (failed >= 0 && trial) {
        /* s_meta describes the stored lists: not touched */
        snprintf(res, reslen, "%s: %s", s->sources[failed].name, err);
        free(nm);
        free(s);
        return false;
    }
    if (failed >= 0) {
        gravity_info_t gi;
        gravity_get_info(&gi);
        if (run->full && upd_drop_source(s->sources, gi.valid)) {
            strlcpy(run->dropped, s->sources[failed].name, sizeof(run->dropped));
            s->sources[failed].enabled = 0;
            run->again = save_sources(s->sources, err, sizeof(err));
            if (run->again) {
                alert_event(UPD_EV_DROPPED, run->dropped);
            }
        }
        /* keep error info, but not the half-updated validators */
        strlcpy(s_meta[failed].error, nm[failed].error, sizeof(s_meta[failed].error));
        s_meta[failed].checked_at = now;
        s_meta[failed].http_status = nm[failed].http_status;
        config_srcmeta_save(s_meta);
        snprintf(res, reslen, "%s: %s (current database kept)", s->sources[failed].name, err);
        free(nm);
        free(s);
        return false;
    }
    set_state(UPD_COMMITTING, -1);
    int64_t t0 = plat_ms();
    int r = gravity_build_commit(b); /* also compacts */
    if (r != 0) {
        run->full = is_full(r);
        snprintf(res, reslen, "database build failed: %s (current database kept)", bldb_strerror(r));
    } else {
        for (int i = 0; i < EH_MAX_SOURCES; i++) {
            if (s->sources[i].enabled) {
                nm[i].updated_at = now;
                nm[i].url_hash = upd_url_hash(s->sources[i].url);
            }
        }
        memcpy(s_meta, nm, sizeof(s_meta));
        config_srcmeta_save(s_meta);
        gravity_info_t gi;
        gravity_get_info(&gi);
        snprintf(res, reslen, "database updated: %u domains, %u KB (%s), commit %u ms", (unsigned)gi.nkeys,
                 (unsigned)(gi.bytes / 1024), gi.kind == 2 ? "compacted" : "unmerged",
                 (unsigned)(plat_ms() - t0));
        ok = true;
        if (run->dropped[0]) {
            snprintf(res, reslen, "database updated without %s: it did not fit and was switched off", run->dropped);
        }
        if (trial && !save_sources(s->sources, err, sizeof(err))) {
            /* the next tick sees the mismatch and builds the stored lists again */
            snprintf(res, reslen, "%s", err);
            ok = false;
        }
    }
    free(nm);
    free(s);
    return ok;
}

#define MODE_NORMAL 0
#define MODE_FORCE 1
#define MODE_COMPACT_ONLY 2
#define MODE_TRIAL 3

static void update_task(void *arg)
{
    int mode = (int)(intptr_t)arg;
    run_t run = {.force = mode == MODE_FORCE, .trial = mode == MODE_TRIAL ? s_trial : NULL};
    char *res = malloc(112);
    st_lock();
    s_st.last_run = plat_epoch();
    st_unlock();
    gravity_info_t gi;
    gravity_get_info(&gi);
    if (gi.valid && gi.kind == BLDB_KIND_RUNS) {
        set_state(UPD_COMPACTING, -1);
        job_begin();
        gravity_compact_if_needed();
    }
    bool ok;
    if (mode == MODE_COMPACT_ONLY) {
        ok = true;
        if (res) {
            snprintf(res, 112, "interrupted database build finished (compaction)");
        }
    } else {
        do { /* each round has one list less */
            ok = res && run_update(&run, res, 112);
        } while (run.again);
        if (ok) {
            alert_event(UPD_EV_OK, "");
            if (mode == MODE_TRIAL) {
                alert_event(UPD_EV_SEEN, "");
            }
        } else if (run.full && mode != MODE_TRIAL) {
            alert_event(UPD_EV_FULL, run.last);
        }
    }
    job_end();
    if (res && mode == MODE_TRIAL && !ok) { /* whatever went wrong: the UI tells success by this prefix */
        char msg[sizeof(s_st.result)];
        snprintf(msg, sizeof(msg), "not saved: %s", res);
        set_result(msg);
    } else if (res) {
        set_result(res);
    }
    st_lock();
    int64_t now = plat_epoch();
    if (ok) {
        s_st.fails = 0;
        s_st.last_ok = now;
        s_next_try = 0;
    } else if (mode != MODE_TRIAL) { /* the schedule of the stored lists goes on */
        s_st.fails++;
        s_next_try = now + upd_retry_s(s_st.fails, run.full);
    }
    if (mode == MODE_TRIAL) {
        free(s_trial);
        s_trial = NULL;
    }
    s_st.running = false;
    s_st.state = UPD_IDLE;
    s_st.source = -1;
    st_unlock();
    free(res);
    ESP_LOGI(TAG, "update finished, free heap %u, min %u", (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size());
    vTaskDelete(NULL);
}

/* trial: MODE_TRIAL only, the task frees it (also when it cannot start). */
static bool start_task(int mode, cfg_source_t *trial)
{
    st_lock();
    if (s_st.running) {
        st_unlock();
        free(trial);
        return false;
    }
    s_trial = trial;
    s_st.trial = trial != NULL;
    s_st.running = true;
    s_st.result[0] = '\0';
    st_unlock();
    if (xTaskCreate(update_task, "updater", 8192, (void *)(intptr_t)mode, 3, NULL) != pdPASS) {
        st_lock();
        free(s_trial);
        s_trial = NULL;
        s_st.running = false;
        strlcpy(s_st.result, "cannot start updater task (memory)", sizeof(s_st.result));
        st_unlock();
        return false;
    }
    return true;
}

bool updater_trigger(bool force)
{
    return start_task(force ? MODE_FORCE : MODE_NORMAL, NULL);
}

bool updater_try_sources(const cfg_source_t *src)
{
    cfg_source_t *c = malloc(sizeof(cfg_source_t) * EH_MAX_SOURCES);
    if (!c) {
        return false;
    }
    memcpy(c, src, sizeof(cfg_source_t) * EH_MAX_SOURCES);
    return start_task(MODE_TRIAL, c);
}

static int64_t last_good_check(void)
{
    gravity_info_t gi;
    gravity_get_info(&gi);
    return upd_last_good(gi.valid ? gi.built_at : 0, s_meta, s_st.last_ok);
}

void updater_tick(void)
{
    if (!s_st.running && !cache_resume()) {
        ESP_LOGW(TAG, "DNS cache still off: no memory");
    }
    uint32_t hold = hold_left_s();
    if (s_compact_due && !s_st.running && hold == 0) {
        s_compact_due = !start_task(MODE_COMPACT_ONLY, NULL);
        return;
    }
    if (s_st.running || !wifi_mgr_connected() || !time_synced()) {
        return;
    }
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return;
    }
    config_get(s);
    bool enabled = s->update_enabled;
    uint16_t interval_h = s->update_interval_h;
    int hour = settings_update_hour(s);
    bool match = db_matches_sources(s);
    free(s);
    int64_t now = plat_epoch();
    int64_t due = upd_next_due(match, match ? last_good_check() : 0, interval_h, hour, s_next_try, now);
    if (hold && due < now + hold) {
        due = now + hold;
    }
    st_lock();
    s_st.next_run = enabled ? due : 0;
    st_unlock();
    if (enabled && now >= due) {
        ESP_LOGI(TAG, "scheduled update");
        updater_trigger(false);
    }
}

void updater_get_status(updater_status_t *st)
{
    st_lock();
    *st = s_st;
    st_unlock();
}

void updater_get_meta(cfg_srcmeta_t meta[EH_MAX_SOURCES])
{
    st_lock();
    memcpy(meta, s_meta, sizeof(s_meta));
    st_unlock();
}

void updater_sources_changed(void)
{
    /* Next tick sees the mismatch and rebuilds; retry backoff is reset. */
    s_next_try = 0;
    st_lock();
    s_st.fails = 0;
    st_unlock();
    alert_event(UPD_EV_SEEN, "");
}

void updater_alert_seen(void)
{
    alert_event(UPD_EV_SEEN, "");
}

void updater_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_st.source = -1;
    s_st.total = -1;
    config_srcmeta_load(s_meta);
    config_alert_get(&s_st.alert);
    uint32_t tries = config_db_tries_get();
    uint32_t hold = upd_boot_hold_s(tries);
    if (hold) {
        s_hold_until = plat_uptime_s() + hold;
        ESP_LOGW(TAG, "%u database writes in a row were interrupted by a reset or power loss: next one in %u s",
                 (unsigned)tries, (unsigned)hold);
    }
    gravity_info_t gi;
    gravity_get_info(&gi);
    if (gi.valid) {
        s_st.last_ok = gi.built_at;
        if (gi.kind == BLDB_KIND_RUNS) {
            /* Interrupted before compaction: finish it in the background. */
            s_compact_due = hold > 0 || !start_task(MODE_COMPACT_ONLY, NULL);
        }
    }
}
