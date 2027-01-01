/*
 * config.h - persistent settings (NVS), versioned.
 *
 * NVS partition "nvs", namespace "eh":
 *   wifi_ssid / wifi_pass  strings (kept across settings format changes)
 *   admin                  blob  admin_cred_t (PBKDF2-SHA256)
 *   cfg                    blob  eh_settings_t (version + size checked)
 *   srcmeta                blob  per-source download metadata
 *   boots                  u32   boot counter
 *   dbtries                u32   database writes started but never finished
 *   lalert                 blob  message for the admin about the lists
 *   fwrec / fwauto         blob / u8  last firmware update, daily check on
 * NVS partition "rules", namespace "rules":
 *   allow / deny           newline separated rule text
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "dns_engine.h"
#include "eh_limits.h"
#include "esp_err.h"
#include "fw_policy.h" /* fw_rec_t */
#include "upd_policy.h" /* upd_alert_t */
#include "settings.h" /* eh_settings_t, cfg_source_t, cfg_srcmeta_t */

esp_err_t config_init(void);

void config_defaults(eh_settings_t *s);
/* Thread-safe copy of the current settings. */
void config_get(eh_settings_t *out);
/* Validate, persist and apply.  err receives a message on failure. */
esp_err_t config_set(const eh_settings_t *in, char *err, size_t errlen);
bool config_validate(const eh_settings_t *s, char *err, size_t errlen);

bool config_wifi_get(char ssid[33], char pass[65]);
esp_err_t config_wifi_set(const char *ssid, const char *pass);

bool config_admin_is_set(void);
bool config_admin_check(const char *password);
esp_err_t config_admin_set(const char *password);

esp_err_t config_rules_load(void);
/* On failure the rules in RAM are reloaded from flash (the change is undone). */
esp_err_t config_rules_save(void);

esp_err_t config_srcmeta_load(cfg_srcmeta_t meta[EH_MAX_SOURCES]);
esp_err_t config_srcmeta_save(const cfg_srcmeta_t meta[EH_MAX_SOURCES]);

uint32_t config_boot_count(void);

/* Database writes started since the last one that ended cleanly. */
uint32_t config_db_tries_get(void);
esp_err_t config_db_tries_set(uint32_t n);
/* Message for the admin about the lists (NVS "lalert"); get: false = none stored. */
bool config_alert_get(upd_alert_t *a);
esp_err_t config_alert_set(const upd_alert_t *a);

/* Last firmware installation (NVS "fwrec"), all zero if none. */
void config_fw_rec_get(fw_rec_t *r);
esp_err_t config_fw_rec_set(const fw_rec_t *r);
/* Look for new firmware once a day (NVS "fwauto", default on). */
bool config_fw_auto_get(void);
esp_err_t config_fw_auto_set(bool on);
/* Offer pre-releases as well (default off). */
bool config_fw_pre_get(void);
esp_err_t config_fw_pre_set(bool on);

/* Erase settings, credentials, rules and blocklist database. */
esp_err_t config_factory_reset(void);

/* Push settings into the running services (DNS engine, qlog, ...). */
void config_apply(const eh_settings_t *s);
