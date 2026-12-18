/* test_util.h - DNS packet helpers shared by host tests. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_msg.h"

/* Query for name/type (optionally with an EDNS OPT); returns length. */
size_t mk_query(uint8_t *b, uint16_t id, const char *name, uint16_t type, bool edns, uint16_t esize);
/* Response to q: <qname> CNAME cdn.tracker.net, cdn.tracker.net A 1.2.3.4 */
size_t mk_cname_resp(uint8_t *b, const uint8_t *q, size_t qlen_noedns, uint32_t ttl1, uint32_t ttl2);

size_t dns_ancount(const uint8_t *r);
int dns_rcode(const uint8_t *r);
/* First answer-section RR of `type`: copies rdata, returns rdlen (0 = none). */
size_t dns_find_answer(const uint8_t *r, size_t len, uint16_t type, void *rdata, size_t cap, uint32_t *ttl);
/* Extended DNS error code in the OPT record, -1 if none. */
int dns_find_ede(const uint8_t *r, size_t len);
