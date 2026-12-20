/*
 * eh_limits.h - compile-time resource limits (feature profile).
 *
 * On ESP-IDF they come from Kconfig (menu "EspHole"), so ESP32-C3 (Base
 * profile) and ESP32-S3 (Extended profile) share one code base and differ only
 * in sdkconfig.defaults.<target>.  On the host the C3 values are used.
 */
#pragma once

#if defined(ESP_PLATFORM)
#include "sdkconfig.h"
#define EH_DNS_MAX_PENDING      CONFIG_EH_DNS_MAX_PENDING
#define EH_DNS_UDP_QUEUE_KB     CONFIG_EH_DNS_UDP_QUEUE_KB
#define EH_CACHE_SMALL_SLOTS    CONFIG_EH_CACHE_SMALL_SLOTS
#define EH_CACHE_MEDIUM_SLOTS   CONFIG_EH_CACHE_MEDIUM_SLOTS
#define EH_CACHE_LARGE_SLOTS    CONFIG_EH_CACHE_LARGE_SLOTS
#define EH_QLOG_ENTRIES         CONFIG_EH_QLOG_ENTRIES
#define EH_RULES_MAX            CONFIG_EH_RULES_MAX
#define EH_RULES_TEXT_KB        CONFIG_EH_RULES_TEXT_KB
#define EH_MAX_SOURCES          CONFIG_EH_MAX_SOURCES
#define EH_RATELIMIT_CLIENTS    CONFIG_EH_RATELIMIT_CLIENTS
#else
#define EH_DNS_MAX_PENDING      48
#define EH_DNS_UDP_QUEUE_KB     6
#define EH_CACHE_SMALL_SLOTS    96
#define EH_CACHE_MEDIUM_SLOTS   48
#define EH_CACHE_LARGE_SLOTS    16
#define EH_QLOG_ENTRIES         200
#define EH_RULES_MAX            256
#define EH_RULES_TEXT_KB        12
#define EH_MAX_SOURCES          4
#define EH_RATELIMIT_CLIENTS    32
#endif

/* Both user lists together, as text.  Two constraints:
 *  - RAM: the C3 must still be able to rebuild the blocklist (upd_policy.h);
 *  - flash: NVS writes the new copy of a list before it deletes the old one, so
 *    the 64 KB "rules" partition (15 usable pages of 4000 bytes) must hold
 *    twice this size. */
#define EH_RULES_TEXT_MAX       (EH_RULES_TEXT_KB * 1024u)

#define EH_STR_(x)              #x
#define EH_STR(x)               EH_STR_(x)

/* Sizes of cache slot classes (bytes of stored DNS message). */
#define EH_CACHE_SMALL_SIZE     128
#define EH_CACHE_MEDIUM_SIZE    256
#define EH_CACHE_LARGE_SIZE     512

/* Largest UDP payload we advertise upstream (DNS flag day 2020 value).
 * Bigger answers are truncated by the upstream (TC) and clients retry via TCP. */
#define EH_DNS_MAX_UDP          1232
/* Max query size we accept from clients. */
#define EH_DNS_MAX_QUERY        512
/* Receive buffer for upstream UDP answers. */
#define EH_DNS_RX_BUF           1500

#define EH_DNS_MAX_UPSTREAMS    3

/* Domain name limits. */
#define EH_DOMAIN_MAX           253
#define EH_LINE_MAX             512
