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

#ifdef __cplusplus
}
#endif
