/*
 * catalog.h - blocklists offered by the firmware.  The user only switches them
 * on or off; the size is known in advance, so a selection that cannot fit the
 * database slot is refused before anything is downloaded.
 */
#pragma once

#include <stdint.h>

#include "jw.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *name;  /* shorter than cfg_source_t.name */
    const char *url;
    const char *about;
    uint32_t domains;  /* when measured */
    uint16_t kb;       /* database space while building (runs, 22 KB arena) */
    uint8_t on;        /* enabled on a new device */
} catalog_entry_t;

const catalog_entry_t *catalog_get(int *count);
const catalog_entry_t *catalog_find(const char *url); /* NULL: not a built-in list */
/* "catalog": [...], without the lists that need more than max_kb: what can never
 * be switched on here (a C3 has smaller slots than an S3) is not offered. */
void catalog_write_json(jw_t *w, uint32_t max_kb);

#ifdef __cplusplus
}
#endif
