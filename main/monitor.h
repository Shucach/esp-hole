/*
 * monitor.h - supervisor task: status LED, BOOT button (setup AP / factory
 * reset), DNS task liveness, Wi-Fi supervisor, update scheduler, heap watch.
 */
#pragma once
#include <stdint.h>

void monitor_start(void);

typedef struct {
    uint32_t heap_free;
    uint32_t heap_min;
    uint32_t heap_largest;
    uint32_t dns_restarts_avoided;
} monitor_info_t;
