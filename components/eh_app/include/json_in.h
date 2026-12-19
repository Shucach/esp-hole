/*
 * json_in.h - parsing of JSON received from the network.
 *
 * cJSON is recursive and its own limit (CJSON_NESTING_LIMIT, 1000 levels) is
 * far beyond the httpd task stack: ~60 nested '[' overflowed it and rebooted
 * the device, without a login.  Request bodies must only be parsed with
 * json_parse_body() (checked by tools/check_init_order.py).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>

#include "cJSON.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The deepest document the API accepts (an export file) has 3 levels. */
#define JSON_MAX_DEPTH 16

/* No more than max_depth nested arrays/objects?  Brackets in strings do not
 * count.  Says nothing about the syntax. */
bool json_depth_ok(const char *s, size_t len, int max_depth);

/* cJSON_Parse with the depth limit; NULL if too deep or malformed. */
cJSON *json_parse_body(const char *s);

#ifdef __cplusplus
}
#endif
