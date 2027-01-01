/*
 * fw_update.h - firmware update over the air from the GitHub releases.
 *
 * Trust: the release manifest is signed with an offline key (tools/release.py);
 * the public keys are in fw_keys.h.  The manifest names the SHA-256 of the
 * image, so neither the download server nor TLS has to be trusted.
 *
 * Fail-safe: the image goes to the inactive database slot, its first sector is
 * written last, after the hash matched.  The bootloader starts it once; it has
 * to confirm itself (Wi-Fi, DNS and web interface work), otherwise any restart
 * brings the previous firmware back.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "fw_policy.h"

typedef enum {
    FW_IDLE = 0,
    FW_CHECKING,
    FW_DOWNLOADING,
    FW_RESTARTING,
    FW_TESTING, /* new firmware, not confirmed yet */
} fw_state_t;

typedef struct {
    fw_state_t state;
    bool supported;     /* partition table with firmware slots */
    bool auto_check;
    bool allow_pre;     /* offer pre-releases as well */
    char available[16]; /* newer version, "" = none known */
    bool available_pre; /* it is a pre-release */
    bool needs_usb;     /* it cannot be installed over the air */
    uint32_t bytes, total; /* download */
    int64_t last_check; /* epoch, 0 = none since boot */
    char result[96];    /* of the last check or installation */
    fw_rec_t rec;       /* last installation, survives restarts */
} fw_status_t;

/* Before storage_init(): find out whether this image is on trial. */
void fw_update_boot(void);
/* After updater_init(): start the self-check if it is. */
void fw_update_start(void);
/* true: this firmware is not confirmed yet.  Nothing that the previous one
 * could not read may be written to flash, and no restart on request. */
bool fw_update_pending(void);

/* Look for a new version now.  false: busy (*err). */
bool fw_update_check(char *err, size_t errlen);
/* Install `version`, which must be the one found by the last check. */
bool fw_update_install(const char *version, char *err, size_t errlen);
/* The admin has read the result of the last installation. */
void fw_update_seen(void);
esp_err_t fw_update_set_auto(bool on);
/* Offer pre-releases as well.  Switching it off withdraws a pre-release that is
 * on offer; one that is installed stays until a newer full release. */
bool fw_update_set_pre(bool on, char *err, size_t errlen);

/* Scheduler, called about once a minute. */
void fw_update_tick(void);
void fw_update_get_status(fw_status_t *st);
/* Release notes of the available version, "" if none.  buf: FW_NOTES_MAX + 1. */
void fw_update_notes(char *buf, size_t cap);
