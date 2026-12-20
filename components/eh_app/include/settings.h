/*
 * settings.h - persistent settings record, its defaults, validation and the
 * JSON form used by the web API and export/import.  Pure logic: persistence
 * (NVS) lives in main/config.c.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "dns_engine.h"
#include "eh_limits.h"
#include "jw.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bump when eh_settings_t changes layout: stored settings of another version
 * are replaced by defaults (Wi-Fi, password and rules are kept). */
#define EH_SETTINGS_VERSION 1

typedef struct {
    char name[24];
    char url[200];
    uint8_t enabled;
    uint8_t format;   /* list_fmt_t */
    uint8_t wildcard; /* treat every entry as *.domain */
    uint8_t reserved;
} cfg_source_t;

typedef struct eh_settings {
    uint32_t version;
    uint32_t size;
    char hostname[32];
    uint8_t static_ip;
    uint8_t tx_power_qdbm; /* 0.25 dBm units */
    uint8_t blocking_enabled;
    uint8_t qlog_enabled;
    uint32_t ip, mask, gw; /* static IPv4, network byte order */
    uint8_t update_enabled;
    uint8_t update_hour_enc; /* use settings_update_hour(); 0 in records written before it existed */
    uint16_t update_interval_h;
    char ntp[2][48];
    char tz[64];
    dns_engine_cfg_t dns;
    cfg_source_t sources[EH_MAX_SOURCES];
} eh_settings_t;

/* Per-source download metadata (persisted separately). */
typedef struct {
    char etag[80];
    char last_modified[40];
    uint32_t valid;
    uint32_t invalid;
    uint32_t bytes;
    int32_t http_status;
    int64_t checked_at;  /* last download attempt */
    int64_t updated_at;  /* last successful download */
    char error[64];
    char sha256[65];
    uint32_t url_hash;   /* detects URL changes */
} cfg_srcmeta_t;

/* Local hour of the automatic update, -1 = any time.  Stored as hour + 1 so
 * that 0 (older records, same layout) means the default hour. */
#define SETTINGS_UPDATE_HOUR_DEFAULT 3
int settings_update_hour(const eh_settings_t *s);
void settings_set_update_hour(eh_settings_t *s, int hour);

void settings_defaults(eh_settings_t *s, uint8_t tx_power_qdbm);

/*
 * Check every field.  own_ip / own_gw (network order, 0 = unknown) are the
 * current interface address and router: upstreams pointing there would loop.
 */
bool settings_validate(const eh_settings_t *s, uint32_t own_ip, uint32_t own_gw, char *err, size_t errlen);

/* Signature of the source list (changes when any source field changes). */
uint32_t settings_sources_sig(const eh_settings_t *s);

/* JSON: write all settings fields as members of the current object. */
void settings_write_json(jw_t *w, const eh_settings_t *s);
/* "sources": [...]; meta (EH_MAX_SOURCES entries) adds download info and the
 * estimated size. */
void settings_write_sources(jw_t *w, const eh_settings_t *s, const cfg_srcmeta_t *meta);

/*
 * Apply the members present in j on top of *s (partial update).  Only
 * syntax / range is checked here; call settings_validate afterwards.
 */
bool settings_from_json(const cJSON *j, eh_settings_t *s, char *err, size_t errlen);

/* Typed member access (NULL / false when missing or of another type). */
const char *json_str(const cJSON *o, const char *k);
bool json_num(const cJSON *o, const char *k, double *out);
bool json_bool(const cJSON *o, const char *k, bool *out);

const char *settings_block_mode_name(uint8_t mode);
const char *settings_format_name(uint8_t fmt);

#ifdef __cplusplus
}
#endif
