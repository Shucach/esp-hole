/* plat_esp.c - ESP-IDF implementation of plat.h */
#include <stdlib.h>
#include <sys/time.h>

#include "esp_random.h"
#include "esp_rom_crc.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "plat.h"

int64_t plat_ms(void)
{
    return esp_timer_get_time() / 1000;
}

uint32_t plat_uptime_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

int64_t plat_epoch(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    /* Before SNTP sync the clock starts at 1970; treat < 2024 as unknown. */
    return tv.tv_sec > 1704067200 ? (int64_t)tv.tv_sec : 0;
}

uint32_t plat_rand32(void)
{
    return esp_random();
}

void plat_rand(void *buf, size_t len)
{
    esp_fill_random(buf, len);
}

plat_mutex_t *plat_mutex_new(void)
{
    return (plat_mutex_t *)xSemaphoreCreateMutex();
}

plat_mutex_t *plat_gate_new(void)
{
    SemaphoreHandle_t s = xSemaphoreCreateBinary(); /* created "taken" */
    if (s) {
        xSemaphoreGive(s);
    }
    return (plat_mutex_t *)s;
}

void plat_mutex_lock(plat_mutex_t *m)
{
    xSemaphoreTake((SemaphoreHandle_t)m, portMAX_DELAY);
}

void plat_mutex_unlock(plat_mutex_t *m)
{
    xSemaphoreGive((SemaphoreHandle_t)m);
}

void plat_wdt_feed(void)
{
    /* Only tasks subscribed with plat_wdt_add_self() are watched. */
    if (esp_task_wdt_status(NULL) == ESP_OK) {
        esp_task_wdt_reset();
    }
}

void plat_yield(void)
{
    vTaskDelay(1);
}

typedef struct {
    plat_task_fn fn;
    void *arg;
} start_t;

static void tramp(void *p)
{
    start_t s = *(start_t *)p;
    free(p);
    s.fn(s.arg);
    vTaskDelete(NULL);
}

bool plat_task_create(plat_task_fn fn, const char *name, uint32_t stack_bytes, void *arg, int prio)
{
    start_t *s = malloc(sizeof(*s));
    if (!s) {
        return false;
    }
    s->fn = fn;
    s->arg = arg;
    if (xTaskCreate(tramp, name, stack_bytes, s, (UBaseType_t)prio, NULL) != pdPASS) {
        free(s);
        return false;
    }
    return true;
}

void plat_sleep_ms(uint32_t ms)
{
    vTaskDelay(pdMS_TO_TICKS(ms) ? pdMS_TO_TICKS(ms) : 1);
}

void plat_wdt_add_self(void)
{
    if (esp_task_wdt_status(NULL) != ESP_OK) {
        esp_task_wdt_add(NULL);
    }
}

void plat_wdt_remove_self(void)
{
    if (esp_task_wdt_status(NULL) == ESP_OK) {
        esp_task_wdt_delete(NULL);
    }
}

uint32_t plat_crc32(uint32_t crc, const void *buf, size_t len)
{
    return esp_rom_crc32_le(crc, buf, (uint32_t)len);
}
