/*
 * fw_policy.h - decisions of the firmware update over the air: the signed
 * release manifest, version comparison, image checks, what a restart means,
 * and when new firmware counts as working.  Pure functions; flash, TLS and
 * the signature itself are in main/fw_update.c.
 *
 * Manifest file (written by tools/release.py):
 *   line 1   base64 of the ECDSA P-256 signature (DER) of everything after it
 *   the rest JSON:
 *     {"product":"esphole","version":"1.2.0","notes":"...",
 *      "images":{"esp32c3":{"layout":2,"file":"...bin","size":N,"sha256":"<hex>"}}}
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Partition table generation.  A release that needs another table carries
 * another number: it cannot be installed over the air. */
#define FW_LAYOUT 2

#define FW_MANIFEST_MAX 4096
#define FW_SIG_MAX 80 /* DER signature of P-256: at most 72 bytes */
#define FW_NOTES_MAX 600
#define FW_MIN_IMAGE (64u * 1024)

typedef struct {
    char version[16];
    char file[64];
    char notes[FW_NOTES_MAX + 1];
    uint32_t size;
    uint8_t sha256[32];
} fw_manifest_t;

/* "1.2.3" exactly: digits and dots only, no leading zeros, each part < 10000. */
bool fw_version_ok(const char *v);
/* <0, 0, >0.  A suffix ("1.2.0-dev", "v1.1.0-3-gabc") makes a version older
 * than the release of the same number; an unreadable one is the oldest. */
int fw_version_cmp(const char *a, const char *b);

/* Split the file: *sig (raw DER) and the signed part.  buf stays unchanged. */
bool fw_manifest_split(const char *buf, size_t len, uint8_t sig[FW_SIG_MAX], size_t *siglen, const char **body,
                       size_t *bodylen);

typedef enum {
    FW_NEWER,      /* *m is filled in and can be installed */
    FW_UP_TO_DATE, /* nothing newer for this chip; *err set: there is one for other boards */
    FW_NEEDS_USB,  /* newer, but with another partition table; only m->version and m->notes are set */
    FW_INVALID,    /* *err says why */
} fw_offer_t;

/* `body` must be NUL-terminated and its signature already verified. */
fw_offer_t fw_manifest_parse(const char *body, const char *chip, const char *current, uint32_t slot_size,
                             fw_manifest_t *m, char *err, size_t errlen);

/* ---- list of releases (GitHub API), for devices that also take pre-releases --
 * GET /repos/<owner>/<repo>/releases: [{"tag_name":"v1.3.0","prerelease":true,...},...]
 * Read as a stream (one release is several KB) without keeping it.  Not signed,
 * so it only says where to look: the manifest found there is checked as usual. */
typedef struct {
    char best[16]; /* highest version so far, "" = none */
    bool best_pre; /* it is marked as a pre-release */
    /* internal */
    char tok[20], tag[16];
    uint8_t n, key, depth;
    bool in_str, esc, value, pre, failed;
} fw_releases_t;

void fw_releases_begin(fw_releases_t *s);
void fw_releases_feed(fw_releases_t *s, const char *data, size_t len);
/* true: a complete list was read. */
bool fw_releases_end(const fw_releases_t *s);

/* First bytes of a downloaded image: an EspHole application of this version? */
#define FW_HEAD_MIN 112
bool fw_image_head_ok(const uint8_t *head, size_t len, const char *version, char *err, size_t errlen);

/* ---- record of the last installation (NVS), across restarts -------------- */

enum { FW_REC_NONE = 0, FW_REC_INSTALLING, FW_REC_DONE, FW_REC_ROLLED_BACK };

typedef struct {
    uint8_t state;
    char version[16]; /* that was installed */
    char from[16];    /* that ran before */
    uint32_t target;  /* flash address of the slot it was written to */
} fw_rec_t;

/* At boot.  pending: the bootloader started this image for the first time and
 * goes back to the old one unless it is confirmed.  A message about another
 * version than the running one (flashed over USB since) is dropped.
 * true: *r changed, store it. */
bool fw_rec_boot(fw_rec_t *r, uint32_t running_addr, const char *running, bool pending);
const char *fw_rec_name(uint8_t state); /* "none", "installing", "updated", "rolled_back" */

/* ---- self-check of new firmware ------------------------------------------ */

#define FW_CHECK_PERIOD_S 10
#define FW_CHECK_NEEDED 3    /* in a row */
#define FW_CHECK_LIMIT_S 300 /* after boot */

typedef enum { FW_CHECK_WAIT, FW_CHECK_CONFIRM, FW_CHECK_ROLLBACK } fw_verdict_t;
/* One round: ok = Wi-Fi up, DNS and web interface answer. */
fw_verdict_t fw_check_step(uint32_t *good, bool ok, uint32_t uptime_s);

/* ---- schedule of the automatic check (uptime in s) ------------------------ */

#define FW_FIRST_CHECK_S 180
#define FW_CHECK_EVERY_S (24 * 3600)
#define FW_CHECK_RETRY_S 3600
/* last: uptime of the last check, 0 = none since boot. */
uint32_t fw_next_check(uint32_t last, bool last_ok);

#ifdef __cplusplus
}
#endif
