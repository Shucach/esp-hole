#pragma once
#include <stdbool.h>
#include <stdint.h>

#include "bldb.h"

void slot_mem_init(bldb_slot_t *s, const char *name, uint32_t size);
uint8_t *slot_mem_raw(bldb_slot_t *s);
uint32_t slot_mem_erases(bldb_slot_t *s);
/* Fault injection: writes fail once write_budget bytes are used (-1 = never),
 * erase / map fail when set. */
void slot_mem_faults(bldb_slot_t *s, int64_t write_budget, bool fail_erase, bool fail_map);
void slot_mem_free(bldb_slot_t *s);
