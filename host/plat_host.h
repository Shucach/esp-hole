/* plat_host.h - test hooks of the host platform layer (plat_host.c). */
#pragma once
#include <stdint.h>

/* Move the monotonic clock (plat_ms / plat_uptime_s) forward. */
void plat_host_advance_ms(int64_t ms);
/* Fix the wall clock: -1 real time (default), 0 unsynchronised, else epoch. */
void plat_host_set_epoch(int64_t epoch);
/* Longest real time (ms) a task subscribed to the watchdog went without
 * feeding it since the last reset (counted when it feeds again). */
void plat_host_wdt_reset(void);
int64_t plat_host_wdt_max_gap(void);
