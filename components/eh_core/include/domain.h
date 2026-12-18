/*
 * domain.h - domain name normalisation, lookup-key encoding and blocklist
 * line parsing (hosts / plain domains / adblock "||domain^" formats).
 *
 * Lookup key encoding
 * -------------------
 * Domains are stored with their labels reversed: "ads.example.com" becomes
 * "com.example.ads".  Sorted keys then share long prefixes (good front-coding
 * compression) and suffix ("wildcard") rules become prefix checks.
 *
 *   exact rule     "ads.example.com"   -> key "com.example.ads"
 *   wildcard rule  "*.example.com"     -> key "com.example."  (trailing '.')
 *
 * A wildcard rule matches the domain itself and every subdomain.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "eh_limits.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Big enough for any key: 253 chars + wildcard dot + NUL. */
#define DOMAIN_KEY_BUF (EH_DOMAIN_MAX + 3)

/*
 * Normalise a textual domain: lower-case, strip one trailing dot, validate
 * characters [a-z0-9-_], label length 1..63, total <= 253, at least two
 * labels and a non-numeric last label.
 * A leading "*." or "." marks a wildcard rule (*wildcard set to true).
 * Returns normalised length, or -1 if invalid.  `out` needs DOMAIN_KEY_BUF.
 */
int domain_normalize(const char *in, size_t len, char *out, bool *wildcard);

/* "a.b.c" -> "c.b.a" (+ '.' if wildcard).  Returns key length. */
size_t domain_to_key(const char *dom, size_t len, bool wildcard, char *key);

/* Reverse of domain_to_key. Returns domain length; *wildcard reports marker. */
size_t key_to_domain(const char *key, size_t len, char *dom, bool *wildcard);

/* Parse a user-entered rule ("example.com", "*.example.com") into a key.
 * Returns key length or -1. */
int domain_rule_to_key(const char *in, size_t len, char *key);

typedef enum {
    LIST_FMT_AUTO = 0,   /* detect per line */
    LIST_FMT_HOSTS = 1,  /* "0.0.0.0 domain" */
    LIST_FMT_DOMAINS = 2,/* "domain" */
    LIST_FMT_ADBLOCK = 3,/* "||domain^" */
} list_fmt_t;

typedef struct {
    uint32_t lines;      /* lines seen */
    uint32_t valid;      /* domains emitted */
    uint32_t invalid;    /* entries rejected by validation */
    uint32_t ignored;    /* comments, blank lines, unsupported adblock rules */
    uint32_t too_long;   /* lines longer than EH_LINE_MAX (skipped) */
} list_stats_t;

/* Called for each domain found; key is already in lookup-key form. */
typedef int (*list_emit_fn)(void *ctx, const char *key, size_t keylen);

/*
 * Streaming line splitter + parser.  Feed arbitrary chunks of a downloaded
 * list; complete lines are parsed and keys emitted through `emit`.
 * If emit returns non-zero, parsing stops and that value is returned.
 */
typedef struct {
    list_fmt_t fmt;
    bool all_wildcard;   /* treat every entry as "*.domain" */
    list_emit_fn emit;
    void *ctx;
    list_stats_t st;
    size_t llen;
    bool overflow;
    char line[EH_LINE_MAX + 1];
} list_parser_t;

void list_parser_init(list_parser_t *p, list_fmt_t fmt, bool all_wildcard, list_emit_fn emit, void *ctx);
int list_parser_feed(list_parser_t *p, const char *data, size_t len);
int list_parser_finish(list_parser_t *p);

/* Parse one line (no newline).  Exposed for tests. */
int list_parse_line(list_parser_t *p, char *line, size_t len);

/* True if `s` is a syntactically plausible IPv4 or IPv6 literal. */
bool domain_looks_like_ip(const char *s, size_t len);

#ifdef __cplusplus
}
#endif
