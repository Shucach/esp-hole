/*
 * jw.h - streaming JSON writer with constant memory.  Output goes to a sink
 * in chunks (HTTP chunked response on the device, a buffer in tests).
 * Strings are escaped for JSON and additionally '<' '>' become \u003c/\u003e
 * so the output is safe to embed in HTML.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define JW_MAX_DEPTH 12

/* Returns 0 on success; any other value stops further output. */
typedef int (*jw_sink_fn)(void *ctx, const char *data, size_t len);

typedef struct {
    jw_sink_fn sink;
    void *ctx;
    size_t len;
    int depth;
    bool need_comma[JW_MAX_DEPTH];
    int err;
    char buf[1024];
} jw_t;

void jw_init(jw_t *w, jw_sink_fn sink, void *ctx);
void jw_flush(jw_t *w);
void jw_raw(jw_t *w, const char *s, size_t n);
void jw_escaped(jw_t *w, const char *s);
/* key NULL inside arrays */
void jw_open(jw_t *w, const char *key, char c); /* '{' or '[' */
void jw_close(jw_t *w, char c);
void jw_str(jw_t *w, const char *key, const char *v);
void jw_int(jw_t *w, const char *key, long long v);
void jw_num(jw_t *w, const char *key, double v);
void jw_bool(jw_t *w, const char *key, bool v);
void jw_ip(jw_t *w, const char *key, uint32_t ip); /* IPv4, network order; 0 -> "" */

#ifdef __cplusplus
}
#endif
