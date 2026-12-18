/*
 * dns_engine.h - the DNS filtering forwarder.
 *
 * UDP task:  one socket on :53 for clients, one ephemeral socket for
 *            upstream traffic, a fixed table of pending transactions
 *            (random upstream IDs, question + source verification), retries
 *            with fail-over between upstreams, cache, CNAME inspection.
 * TCP task:  RFC 7766 DNS over TCP for clients (one connection at a time),
 *            forwarded to the upstream over TCP; used for truncated answers.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "eh_limits.h"
#include "qlog.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BLOCK_MODE_NULL = 0,     /* A 0.0.0.0, AAAA ::, others NODATA (default) */
    BLOCK_MODE_NXDOMAIN = 1, /* NXDOMAIN for every type */
    BLOCK_MODE_NODATA = 2,   /* NOERROR without answers */
    BLOCK_MODE_IP = 3,       /* A block_ip4, AAAA block_ip6 */
} block_mode_t;

typedef struct {
    uint32_t ip;   /* IPv4, network byte order; 0 = unused */
    uint16_t port; /* host byte order */
} dns_upstream_t;

typedef struct {
    dns_upstream_t upstream[EH_DNS_MAX_UPSTREAMS];
    uint8_t block_mode;
    uint32_t block_ip4; /* network byte order */
    uint8_t block_ip6[16];
    uint32_t block_ttl;
    bool cache_enabled;
    uint32_t cache_max_ttl;
    uint32_t cache_neg_ttl;  /* cap for negative answers */
    bool serve_stale;
    bool block_canary;       /* disable Firefox DoH / iCloud Private Relay */
    bool bogus_priv;         /* answer private-range PTR locally (NXDOMAIN) */
    bool local_only;         /* refuse clients outside private ranges */
    bool cname_inspect;
    bool tcp_enabled;
    uint32_t rl_queries;     /* per client per rl_window_s; 0 = unlimited */
    uint32_t rl_window_s;
    uint32_t upstream_timeout_ms;
    char hostname[32];       /* answered locally (A = own IP) */
    char local_domain[24];   /* hostname.<local_domain> is answered too */
} dns_engine_cfg_t;

void dns_engine_default_config(dns_engine_cfg_t *cfg);
void dns_engine_set_config(const dns_engine_cfg_t *cfg);
void dns_engine_get_config(dns_engine_cfg_t *cfg);

/* Own interface address (network byte order). */
void dns_engine_set_netinfo(uint32_t ip, uint32_t mask, uint32_t gw);

/* Blocking switch: pause_s > 0 disables blocking for that many seconds. */
void dns_engine_set_blocking(bool enabled, uint32_t pause_s);
bool dns_engine_blocking(uint32_t *pause_remaining_s);

/* Captive portal for setup-AP clients (same /24 as ap_ip): A -> ap_ip. */
void dns_engine_set_captive(bool on, uint32_t ap_ip);

/* Starts the UDP (and optionally TCP) tasks.  Returns false on error. */
bool dns_engine_start(uint16_t port);
bool dns_engine_running(void);
/* Incremented by the UDP loop; a stuck value means the task hung. */
uint32_t dns_engine_heartbeat(void);

typedef struct {
    uint32_t ip;
    uint16_t port;
    uint32_t sent;
    uint32_t answered;
    uint32_t timeouts;
    uint32_t errors; /* SERVFAIL / REFUSED from upstream */
    uint32_t rtt_ms; /* smoothed */
    bool down;
} dns_upstream_stat_t;

void dns_engine_upstream_stats(dns_upstream_stat_t out[EH_DNS_MAX_UPSTREAMS]);
uint32_t dns_engine_pending(void);

/* What would happen to a query for `domain`?  (Web UI "check domain".) */
qstatus_t dns_engine_check(const char *domain, char *why, size_t cap);

/* Is the address (network byte order) private / local? */
bool dns_engine_is_local(uint32_t ip);

#ifdef __cplusplus
}
#endif
