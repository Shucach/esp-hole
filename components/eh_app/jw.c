/* jw.c - streaming JSON writer (see jw.h). */
#include "jw.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

void jw_init(jw_t *w, jw_sink_fn sink, void *ctx)
{
    memset(w, 0, sizeof(*w));
    w->sink = sink;
    w->ctx = ctx;
}

void jw_flush(jw_t *w)
{
    if (w->len && w->err == 0) {
        w->err = w->sink(w->ctx, w->buf, w->len);
    }
    w->len = 0;
}

void jw_raw(jw_t *w, const char *s, size_t n)
{
    while (n) {
        if (w->len == sizeof(w->buf)) {
            jw_flush(w);
        }
        size_t k = sizeof(w->buf) - w->len;
        if (k > n) {
            k = n;
        }
        memcpy(w->buf + w->len, s, k);
        w->len += k;
        s += k;
        n -= k;
    }
}

static void jw_rawz(jw_t *w, const char *s)
{
    jw_raw(w, s, strlen(s));
}

void jw_escaped(jw_t *w, const char *s)
{
    jw_raw(w, "\"", 1);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            char e[2] = {'\\', (char)c};
            jw_raw(w, e, 2);
        } else if (c < 0x20 || c == 0x7F || c == '<' || c == '>') {
            char e[8];
            snprintf(e, sizeof(e), "\\u%04x", c);
            jw_raw(w, e, 6);
        } else {
            jw_raw(w, (const char *)&c, 1);
        }
    }
    jw_raw(w, "\"", 1);
}

static void jw_key(jw_t *w, const char *key)
{
    if (w->need_comma[w->depth]) {
        jw_raw(w, ",", 1);
    }
    w->need_comma[w->depth] = true;
    if (key) {
        jw_escaped(w, key);
        jw_raw(w, ":", 1);
    }
}

void jw_open(jw_t *w, const char *key, char c)
{
    jw_key(w, key);
    jw_raw(w, &c, 1);
    if (w->depth < JW_MAX_DEPTH - 1) {
        w->depth++;
    }
    w->need_comma[w->depth] = false;
}

void jw_close(jw_t *w, char c)
{
    jw_raw(w, &c, 1);
    if (w->depth > 0) {
        w->depth--;
    }
}

void jw_str(jw_t *w, const char *key, const char *v)
{
    jw_key(w, key);
    jw_escaped(w, v ? v : "");
}

void jw_int(jw_t *w, const char *key, long long v)
{
    char b[24];
    jw_key(w, key);
    snprintf(b, sizeof(b), "%lld", v);
    jw_rawz(w, b);
}

void jw_num(jw_t *w, const char *key, double v)
{
    char b[32];
    jw_key(w, key);
    snprintf(b, sizeof(b), "%.2f", v);
    jw_rawz(w, b);
}

void jw_bool(jw_t *w, const char *key, bool v)
{
    jw_key(w, key);
    jw_rawz(w, v ? "true" : "false");
}

void jw_ip(jw_t *w, const char *key, uint32_t ip)
{
    char b[16];
    inet_ntop(AF_INET, &ip, b, sizeof(b));
    jw_str(w, key, ip ? b : "");
}
