/*
 * plat.h - minimal platform abstraction used by the portable core modules.
 *
 * The core (DNS parsing, blocklist DB, rules, cache, DNS engine) is plain C and
 * builds both for ESP-IDF (plat_esp.c) and for the host (plat_host.c), so it
 * can be unit-tested and fuzzed on a PC before it runs on the device.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Monotonic milliseconds since boot. */
int64_t plat_ms(void);
/* Monotonic seconds since boot. */
uint32_t plat_uptime_s(void);
/* Wall clock (UNIX epoch seconds), or 0 when the clock is not synchronised. */
int64_t plat_epoch(void);

uint32_t plat_rand32(void);
void plat_rand(void *buf, size_t len);

/* Non-recursive mutex. */
typedef struct plat_mutex plat_mutex_t;
plat_mutex_t *plat_mutex_new(void);
void plat_mutex_lock(plat_mutex_t *m);
void plat_mutex_unlock(plat_mutex_t *m);
/*
 * Lock that is held for a long time (a whole database build); same lock/unlock
 * calls.  No priority inheritance: FreeRTOS only drops an inherited priority
 * when a task has released *all* its mutexes, so a background task holding a
 * normal mutex for a minute would keep e.g. the Wi-Fi task's priority once
 * inherited and starve the DNS task.
 */
plat_mutex_t *plat_gate_new(void);

/* Called by long-running loops so a watchdog (if any) is fed. */
void plat_wdt_feed(void);
/* Give other tasks a chance to run (used inside long flash/CPU loops). */
void plat_yield(void);

/* Tasks (FreeRTOS on ESP, pthreads on the host). prio: 1 (low) .. 10 (high) */
typedef void (*plat_task_fn)(void *arg);
bool plat_task_create(plat_task_fn fn, const char *name, uint32_t stack_bytes, void *arg, int prio);
void plat_sleep_ms(uint32_t ms);
/* Subscribe / unsubscribe the calling task to the task watchdog. */
void plat_wdt_add_self(void);
void plat_wdt_remove_self(void);

/* CRC32 (IEEE 802.3, same as zlib crc32()). */
uint32_t plat_crc32(uint32_t crc, const void *buf, size_t len);

#if defined(ESP_PLATFORM)
#include "esp_log.h"
#define PLOGE(tag, ...) ESP_LOGE(tag, __VA_ARGS__)
#define PLOGW(tag, ...) ESP_LOGW(tag, __VA_ARGS__)
#define PLOGI(tag, ...) ESP_LOGI(tag, __VA_ARGS__)
#define PLOGD(tag, ...) ESP_LOGD(tag, __VA_ARGS__)
#else
void plat_log(char level, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
#define PLOGE(tag, ...) plat_log('E', tag, __VA_ARGS__)
#define PLOGW(tag, ...) plat_log('W', tag, __VA_ARGS__)
#define PLOGI(tag, ...) plat_log('I', tag, __VA_ARGS__)
#define PLOGD(tag, ...) plat_log('D', tag, __VA_ARGS__)
#endif

#ifdef __cplusplus
}
#endif
