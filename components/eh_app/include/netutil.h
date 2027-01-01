/* netutil.h - address parsing/formatting and "is this client on our LAN". */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Dotted IPv4 -> network order.  Strict (no trailing junk). */
bool net_parse_ip4(const char *s, uint32_t *out);
bool net_parse_ip6(const char *s, uint8_t out[16]);
/* "a.b.c.d" or "a.b.c.d:port" (port 1-65535, default 53). */
bool net_parse_upstream(const char *s, dns_upstream_t *out);
/* "a.b.c.d" (port 53) or "a.b.c.d:port"; returns length. */
int net_format_upstream(const dns_upstream_t *u, char *buf, size_t cap);
const char *net_ip4_str(uint32_t ip, char buf[16]);

/* May this client use the web UI?  Private/link-local/own subnet (see
 * dns_engine_is_local) or the setup access point /24 around ap_ip. */
bool net_client_is_lan4(uint32_t ip, uint32_t ap_ip);
/* IPv6: link-local, ULA, or an IPv4-mapped address that passes the above. */
bool net_client_is_lan6(const uint8_t a[16], uint32_t ap_ip);
/* Number that stands for an IPv6 client in the login lockout: the address of
 * an IPv4-mapped one, else its /64 (a host can use any address in it). */
uint32_t net_client_key6(const uint8_t a[16]);

/*
 * Receive for a server that handles one request at a time (esp_http_server): a
 * timeout per recv() is not enough, a client that stays silent or sends a byte
 * now and then would keep everybody else out.  Every connection may make the
 * server wait max_ms in total; a tenth of the time it does not wait is given
 * back, so that long-lived connections do not run out.
 */
typedef struct {
    int32_t left_ms;
    int64_t at_ms; /* end of the last call */
} net_rx_budget_t;

#define NET_RECV_ERR (-1)
#define NET_RECV_TIMEOUT (-2) /* budget used up */

void net_rx_budget_init(net_rx_budget_t *b, int32_t max_ms);
/* Like recv(): bytes received, 0 = closed by the peer, or one of the above. */
int net_recv_budget(int fd, void *buf, size_t len, int flags, net_rx_budget_t *b, int32_t max_ms);

#ifdef __cplusplus
}
#endif
