/*
 * monitor.c - supervisor task (see monitor.h).
 */
#include "monitor.h"

#include "config.h"
#include "dns_engine.h"
#include "driver/gpio.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "fw_update.h"
#include "plat.h"
#include "sdkconfig.h"
#include "ui_logic.h"
#include "updater.h"
#include "wifi_mgr.h"

static const char *TAG = "monitor";

#define TICK_MS 50

static void led_set(bool on)
{
#if CONFIG_EH_LED_GPIO >= 0
#if CONFIG_EH_LED_ACTIVE_LOW
    gpio_set_level(CONFIG_EH_LED_GPIO, on ? 0 : 1);
#else
    gpio_set_level(CONFIG_EH_LED_GPIO, on ? 1 : 0);
#endif
#else
    (void)on;
#endif
}

static bool button_pressed(void)
{
#if CONFIG_EH_BUTTON_GPIO >= 0
    return gpio_get_level(CONFIG_EH_BUTTON_GPIO) == 0;
#else
    return false;
#endif
}

static void monitor_task(void *arg)
{
    (void)arg;
    uint32_t tick = 0;
    uint32_t held_ms = 0;
    uint32_t last_hb = 0, hb_same_s = 0;
    uint32_t low_heap_logged = 0;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
        tick++;
        wifi_status_t ws;
        wifi_mgr_get_status(&ws);

        /* button and LED (state machines in components/eh_app/ui_logic.c) */
        ui_btn_action_t act = ui_button_step(&held_ms, button_pressed(), TICK_MS);
        if (act == UI_BTN_FACTORY_RESET) {
            ESP_LOGW(TAG, "button held 10 s: factory reset");
            led_set(true);
            config_factory_reset();
            vTaskDelay(pdMS_TO_TICKS(300));
            esp_restart();
        } else if (act == UI_BTN_SETUP_AP) {
            ESP_LOGW(TAG, "button held 3 s: starting setup access point");
            wifi_mgr_start_setup_ap();
        }
        led_set(ui_led_on(tick, ui_led_mode(held_ms, ws.ap_active, ws.connected)));

        if (tick % (1000 / TICK_MS) == 0) {
            wifi_mgr_tick();
            /* DNS task liveness: its loop runs at least every 100 ms */
            if (dns_engine_running() && ui_dns_stalled(dns_engine_heartbeat(), &last_hb, &hb_same_s)) {
                ESP_LOGE(TAG, "DNS task stalled for %u s: restarting", (unsigned)hb_same_s);
                esp_restart();
            }
            uint32_t freeh = esp_get_free_heap_size();
            if (freeh < 16 * 1024 && plat_uptime_s() - low_heap_logged > 60) {
                low_heap_logged = plat_uptime_s();
                ESP_LOGW(TAG, "low heap: %u free, largest block %u", (unsigned)freeh,
                         (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
            }
        }
        if (tick % (60000 / TICK_MS) == (20000 / TICK_MS)) {
            updater_tick();
        }
        if (tick % (60000 / TICK_MS) == (50000 / TICK_MS)) {
            fw_update_tick();
        }
        if (tick % (600000 / TICK_MS) == 0) {
            ESP_LOGI(TAG, "uptime %u s, heap free %u (min %u, largest %u), dns pending %u", (unsigned)plat_uptime_s(),
                     (unsigned)esp_get_free_heap_size(), (unsigned)esp_get_minimum_free_heap_size(),
                     (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT), (unsigned)dns_engine_pending());
        }
    }
}

void monitor_start(void)
{
#if CONFIG_EH_LED_GPIO >= 0
    gpio_reset_pin(CONFIG_EH_LED_GPIO);
    gpio_set_direction(CONFIG_EH_LED_GPIO, GPIO_MODE_OUTPUT);
    led_set(false);
#endif
#if CONFIG_EH_BUTTON_GPIO >= 0
    gpio_reset_pin(CONFIG_EH_BUTTON_GPIO);
    gpio_set_direction(CONFIG_EH_BUTTON_GPIO, GPIO_MODE_INPUT);
    gpio_set_pull_mode(CONFIG_EH_BUTTON_GPIO, GPIO_PULLUP_ONLY);
#endif
    xTaskCreate(monitor_task, "monitor", 3072, NULL, 4, NULL);
}
