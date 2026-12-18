/* time_sync.c - SNTP client (servers from settings). */
#include "time_sync.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"

static const char *TAG = "time";
static bool s_started;
static volatile bool s_synced;
static char s_srv[2][48];

static void on_sync(struct timeval *tv)
{
    s_synced = true;
    time_t now = tv->tv_sec;
    struct tm tm;
    localtime_r(&now, &tm);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    ESP_LOGI(TAG, "time synchronised: %s", buf);
}

void time_sync_start(void)
{
    if (s_started) {
        return;
    }
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return;
    }
    config_get(s);
    memcpy(s_srv, s->ntp, sizeof(s_srv));
    free(s);
    const char *a = s_srv[0][0] ? s_srv[0] : s_srv[1];
    const char *b = s_srv[0][0] && s_srv[1][0] ? s_srv[1] : NULL;
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG(a);
    if (b) {
        cfg.num_of_servers = 2;
        cfg.servers[1] = b;
    }
    cfg.sync_cb = on_sync;
    cfg.start = true;
    cfg.server_from_dhcp = false;
    cfg.wait_for_sync = false;
    if (esp_netif_sntp_init(&cfg) == ESP_OK) {
        s_started = true;
        ESP_LOGI(TAG, "SNTP started (%s%s%s)", a, b ? ", " : "", b ? b : "");
    }
}

void time_sync_restart(void)
{
    if (s_started) {
        esp_netif_sntp_deinit();
        s_started = false;
    }
    time_sync_start();
}

bool time_synced(void)
{
    if (!s_synced) {
        /* Also accept a clock set by an earlier sync (survives soft restarts
         * only while powered, so check plausibility). */
        time_t now = time(NULL);
        if (now > 1704067200 && sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED) {
            s_synced = true;
        }
    }
    return s_synced;
}
