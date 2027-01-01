/*
 * EspHole - network-wide DNS ad blocker for ESP32-C3 SuperMini / ESP32-S3.
 *
 * Boot sequence:
 *   NVS settings -> rules -> cache/log -> blocklist DB (A/B slots)
 *   -> DNS engine (UDP+TCP :53) -> Wi-Fi -> web UI -> console -> monitor
 *   -> updater (schedules list downloads once Wi-Fi and time are up)
 */
#include <stdio.h>
#include <string.h>

#include "config.h"
#include "console.h"
#include "dns_cache.h"
#include "dns_engine.h"
#include "esp_app_desc.h"
#include "esp_chip_info.h"
#include "esp_core_dump.h"
#include "esp_flash.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_system.h"
#include "fw_update.h"
#include "gravity.h"
#include "monitor.h"
#include "qlog.h"
#include "rules.h"
#include "sdkconfig.h"
#include "storage.h"
#include "updater.h"
#include "web.h"
#include "wifi_mgr.h"

static const char *TAG = "esphole";

const char *reset_reason_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON: return "power-on";
    case ESP_RST_EXT: return "external pin";
    case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "panic (crash)";
    case ESP_RST_INT_WDT: return "interrupt watchdog";
    case ESP_RST_TASK_WDT: return "task watchdog";
    case ESP_RST_WDT: return "other watchdog";
    case ESP_RST_DEEPSLEEP: return "deep sleep";
    case ESP_RST_BROWNOUT: return "brownout (power supply!)";
    case ESP_RST_SDIO: return "SDIO";
    case ESP_RST_USB: return "USB";
    case ESP_RST_JTAG: return "JTAG";
    case ESP_RST_EFUSE: return "eFuse error";
    case ESP_RST_PWR_GLITCH: return "power glitch";
    case ESP_RST_CPU_LOCKUP: return "CPU lockup";
    default: return "unknown";
    }
}

static void print_banner(void)
{
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    uint32_t flash = 0;
    esp_flash_get_size(NULL, &flash);
    const esp_app_desc_t *app = esp_app_get_description();
    ESP_LOGI(TAG, "EspHole %s (ESP-IDF %s)", app->version, app->idf_ver);
    ESP_LOGI(TAG, "chip %s rev %d.%d, %d core(s), flash %u MB, PSRAM %u KB", CONFIG_IDF_TARGET, ci.revision / 100,
             ci.revision % 100, ci.cores, (unsigned)(flash / (1024 * 1024)),
             (unsigned)(heap_caps_get_total_size(MALLOC_CAP_SPIRAM) / 1024));
    ESP_LOGI(TAG, "reset reason: %s, boot #%u", reset_reason_str(esp_reset_reason()), (unsigned)config_boot_count());
    ESP_LOGI(TAG, "heap free %u, internal %u", (unsigned)esp_get_free_heap_size(),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}

/*
 * The core dump partition of a board that ran other firmware, or that lost
 * power while dumping, holds garbage: ESP-IDF logs an error for it at every
 * boot.  Erase it once; a blank partition and a readable dump are left alone.
 */
static void coredump_cleanup(void)
{
    const esp_partition_t *p =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_COREDUMP, NULL);
    uint32_t size = UINT32_MAX;
    if (!p || esp_partition_read(p, 0, &size, sizeof(size)) != ESP_OK || size == UINT32_MAX) {
        return;
    }
    esp_err_t r = esp_core_dump_image_check();
    if (r == ESP_ERR_INVALID_SIZE || r == ESP_ERR_INVALID_CRC) {
        r = esp_core_dump_image_erase();
        ESP_LOGW(TAG, "unreadable core dump erased: %s", esp_err_to_name(r));
    }
}

void app_main(void)
{
    ESP_ERROR_CHECK(config_init());
    print_banner();
    coredump_cleanup();

    eh_settings_t *s = malloc(sizeof(*s));
    config_get(s);

    rules_init();
    config_rules_load();
    if (!cache_init()) {
        ESP_LOGE(TAG, "DNS cache allocation failed");
    }
    qlog_init(CONFIG_EH_QLOG_ENTRIES);
    fw_update_boot(); /* first: decides which slots the database may write */
    storage_init();

    config_apply(s);
    dns_engine_set_blocking(s->blocking_enabled, 0);
    free(s);

    /* wifi_mgr_start() runs esp_netif_init() (lwIP tcpip thread): no socket
     * may be created before it, or lwip asserts "Invalid mbox". */
    ESP_ERROR_CHECK(wifi_mgr_start());
    /* DNS binds INADDR_ANY: it serves as soon as an interface has an IP. */
    if (!dns_engine_start(53)) {
        ESP_LOGE(TAG, "DNS engine failed to start");
    }
    web_start();
    console_start();
    updater_init();
    fw_update_start();
    monitor_start();
    ESP_LOGI(TAG, "startup complete, heap free %u (min %u)", (unsigned)esp_get_free_heap_size(),
             (unsigned)esp_get_minimum_free_heap_size());
}
