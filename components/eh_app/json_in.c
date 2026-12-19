/* json_in.c - see json_in.h. */
#include "json_in.h"

#include <string.h>

bool json_depth_ok(const char *s, size_t len, int max_depth)
{
    int depth = 0;
    bool in_str = false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (in_str) {
            if (c == '\\') {
                i++; /* escaped character, may be a quote */
            } else if (c == '"') {
                in_str = false;
            }
        } else if (c == '"') {
            in_str = true;
        } else if (c == '[' || c == '{') {
            if (++depth > max_depth) {
                return false;
            }
        } else if ((c == ']' || c == '}') && depth > 0) {
            depth--;
        }
    }
    return true;
}

cJSON *json_parse_body(const char *s)
{
    return s && json_depth_ok(s, strlen(s), JSON_MAX_DEPTH) ? cJSON_Parse(s) : NULL;
}
