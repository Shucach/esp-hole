/*
 * wifi_mgr.h - Wi-Fi station with automatic reconnection, setup access point
 * (captive portal) for first configuration and recovery, optional static IP
 * with ARP conflict check.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_wifi_types.h"

struct eh_settings;

typedef struct {
    bool configured;       /* credentials stored */
    bool connected;        /* associated and has IP */
    bool ap_active;        /* setup AP running */
    bool static_ip;        /* static address in use */
    bool static_conflict;  /* static address was taken by another host */
    char ssid[33];
    int8_t rssi;
    uint8_t channel;
    uint8_t mac[6];
    uint32_t ip, mask, gw; /* network byte order */
    uint32_t disconnects;
    uint8_t last_reason;
    uint32_t connected_since; /* uptime s */
    uint32_t disconnected_since;
    char ap_ssid[33];
} wifi_status_t;

#define WIFI_AP_IP 0x0104A8C0u /* 192.168.4.1 in network byte order */

esp_err_t wifi_mgr_start(void);
void wifi_mgr_get_status(wifi_status_t *st);
bool wifi_mgr_connected(void);
void wifi_mgr_get_ip(uint32_t *ip, uint32_t *mask, uint32_t *gw);
/* Seconds since the station lost its connection (0 when connected). */
uint32_t wifi_mgr_offline_s(void);

/* Start the setup access point next to the station (recovery). */
void wifi_mgr_start_setup_ap(void);
void wifi_mgr_stop_setup_ap(void);

/* Store new credentials and reconnect. */
esp_err_t wifi_mgr_set_credentials(const char *ssid, const char *pass);

/* Blocking scan; returns number of records written. */
int wifi_mgr_scan(wifi_ap_record_t *out, int max);

/* Hostname / TX power / static IP changes. */
void wifi_mgr_settings_changed(const struct eh_settings *old_s, const struct eh_settings *new_s);

/* Supervisor, called once per second: recovery AP, restart when offline long. */
void wifi_mgr_tick(void);
