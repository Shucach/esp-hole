/*
 * domain.c - domain normalisation, key encoding and blocklist line parsing.
 * Downloaded lists are treated strictly as data: every entry is validated
 * character by character and nothing in them is ever interpreted otherwise.
 */
#include "domain.h"

#include <string.h>

static inline bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static inline bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static inline bool is_hex(char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int domain_normalize(const char *in, size_t len, char *out, bool *wildcard)
{
    bool wc = false;
    while (len && is_space(in[0])) {
        in++;
        len--;
    }
    while (len && is_space(in[len - 1])) {
        len--;
    }
    if (len >= 2 && in[0] == '*' && in[1] == '.') {
        wc = true;
        in += 2;
        len -= 2;
    } else if (len >= 1 && in[0] == '.') {
        wc = true;
        in++;
        len--;
    }
    if (len && in[len - 1] == '.') {
        len--;
    }
    if (len == 0 || len > EH_DOMAIN_MAX) {
        return -1;
    }
    size_t lab = 0;
    int labels = 1;
    bool last_numeric = true;
    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c >= 'A' && c <= 'Z') {
            c = (char)(c + ('a' - 'A'));
        }
        if (c == '.') {
            if (lab == 0) {
                return -1;
            }
            labels++;
            lab = 0;
            last_numeric = true;
        } else if ((c >= 'a' && c <= 'z') || is_digit(c) || c == '-' || c == '_') {
            if (++lab > 63) {
                return -1;
            }
            if (!is_digit(c)) {
                last_numeric = false;
            }
        } else {
            return -1;
        }
        out[i] = c;
    }
    if (lab == 0 || labels < 2 || last_numeric) {
        return -1;
    }
    out[len] = '\0';
    if (wildcard) {
        *wildcard = wc;
    }
    return (int)len;
}

size_t domain_to_key(const char *dom, size_t len, bool wildcard, char *key)
{
    size_t o = 0;
    size_t end = len;
    while (len) {
        size_t start = end;
        while (start > 0 && dom[start - 1] != '.') {
            start--;
        }
        memcpy(key + o, dom + start, end - start);
        o += end - start;
        if (start == 0) {
            break;
        }
        key[o++] = '.';
        end = start - 1;
    }
    if (wildcard) {
        key[o++] = '.';
    }
    key[o] = '\0';
    return o;
}

size_t key_to_domain(const char *key, size_t len, char *dom, bool *wildcard)
{
    bool wc = false;
    if (len && key[len - 1] == '.') {
        wc = true;
        len--;
    }
    if (wildcard) {
        *wildcard = wc;
    }
    /* Reversing labels is its own inverse. */
    return domain_to_key(key, len, false, dom);
}

int domain_rule_to_key(const char *in, size_t len, char *key)
{
    char norm[DOMAIN_KEY_BUF];
    bool wc = false;
    int n = domain_normalize(in, len, norm, &wc);
    if (n < 0) {
        return -1;
    }
    return (int)domain_to_key(norm, (size_t)n, wc, key);
}

bool domain_looks_like_ip(const char *s, size_t len)
{
    if (len == 0) {
        return false;
    }
    bool colon = false;
    int dots = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == ':') {
            colon = true;
        } else if (c == '.') {
            dots++;
        } else if (c == '%') {
            /* IPv6 zone id, e.g. fe80::1%lo0 */
            return colon;
        } else if (!is_hex(c)) {
            return false;
        }
    }
    if (colon) {
        return true;
    }
    if (dots != 3) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (s[i] != '.' && !is_digit(s[i])) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------ */

void list_parser_init(list_parser_t *p, list_fmt_t fmt, bool all_wildcard, list_emit_fn emit, void *ctx)
{
    memset(p, 0, sizeof(*p));
    p->fmt = fmt;
    p->all_wildcard = all_wildcard;
    p->emit = emit;
    p->ctx = ctx;
}

static int emit_domain(list_parser_t *p, const char *s, size_t len, bool force_wc)
{
    char norm[DOMAIN_KEY_BUF];
    char key[DOMAIN_KEY_BUF];
    bool wc = false;
    int n = domain_normalize(s, len, norm, &wc);
    if (n < 0) {
        p->st.invalid++;
        return 0;
    }
    size_t klen = domain_to_key(norm, (size_t)n, wc || force_wc || p->all_wildcard, key);
    p->st.valid++;
    return p->emit ? p->emit(p->ctx, key, klen) : 0;
}

static bool is_hosts_special(const char *s, size_t len)
{
    static const char *const names[] = {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
        "ip6-allhosts", "0.0.0.0",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strlen(names[i]) == len && strncmp(names[i], s, len) == 0) {
            return true;
        }
    }
    return memchr(s, '.', len) == NULL; /* single-label host names */
}

static bool starts_with(const char *s, size_t len, const char *pfx)
{
    size_t n = strlen(pfx);
    return len >= n && memcmp(s, pfx, n) == 0;
}

static bool contains(const char *s, size_t len, const char *needle)
{
    size_t n = strlen(needle);
    if (n > len) {
        return false;
    }
    for (size_t i = 0; i + n <= len; i++) {
        if (memcmp(s + i, needle, n) == 0) {
            return true;
        }
    }
    return false;
}

static int parse_adblock(list_parser_t *p, const char *s, size_t len)
{
    /* "||domain^" or "||domain^$important" */
    s += 2;
    len -= 2;
    size_t dl = 0;
    while (dl < len && s[dl] != '^' && s[dl] != '$') {
        dl++;
    }
    const char *rest = s + dl;
    size_t rl = len - dl;
    if (rl && rest[0] == '^') {
        rest++;
        rl--;
    }
    if (rl && !(rl == 10 && memcmp(rest, "$important", 10) == 0)) {
        p->st.ignored++; /* modifiers we cannot express in DNS */
        return 0;
    }
    for (size_t i = 0; i < dl; i++) {
        if (s[i] == '*' || s[i] == '/' || s[i] == ':' || s[i] == '|') {
            p->st.ignored++; /* URL patterns: not a pure domain rule */
            return 0;
        }
    }
    return emit_domain(p, s, dl, true);
}

int list_parse_line(list_parser_t *p, char *s, size_t len)
{
    p->st.lines++;
    /* UTF-8 BOM on the first line */
    if (p->st.lines == 1 && len >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) {
        s += 3;
        len -= 3;
    }
    while (len && is_space(s[0])) {
        s++;
        len--;
    }
    while (len && is_space(s[len - 1])) {
        len--;
    }
    if (len == 0 || s[0] == '#' || s[0] == '!' || s[0] == '[') {
        p->st.ignored++;
        return 0;
    }
    if (starts_with(s, len, "@@") || s[0] == '/' || contains(s, len, "##") || contains(s, len, "#@#") ||
        contains(s, len, "#?#") || contains(s, len, "#$#")) {
        p->st.ignored++; /* exceptions, regexes, cosmetic filters */
        return 0;
    }
    if (starts_with(s, len, "||")) {
        if (p->fmt == LIST_FMT_AUTO || p->fmt == LIST_FMT_ADBLOCK) {
            return parse_adblock(p, s, len);
        }
        p->st.invalid++;
        return 0;
    }
    if (p->fmt == LIST_FMT_ADBLOCK && (memchr(s, '$', len) || memchr(s, '|', len) || memchr(s, '^', len))) {
        p->st.ignored++;
        return 0;
    }
    /* Inline comment */
    char *hash = memchr(s, '#', len);
    if (hash) {
        len = (size_t)(hash - s);
        while (len && is_space(s[len - 1])) {
            len--;
        }
        if (len == 0) {
            p->st.ignored++;
            return 0;
        }
    }
    /* Tokenise */
    const char *tok[16];
    size_t tlen[16];
    int nt = 0;
    size_t i = 0;
    while (i < len && nt < 16) {
        while (i < len && is_space(s[i])) {
            i++;
        }
        if (i >= len) {
            break;
        }
        size_t st = i;
        while (i < len && !is_space(s[i])) {
            i++;
        }
        tok[nt] = s + st;
        tlen[nt] = i - st;
        nt++;
    }
    if (nt == 0) {
        p->st.ignored++;
        return 0;
    }
    bool first_ip = domain_looks_like_ip(tok[0], tlen[0]);
    if (first_ip && p->fmt != LIST_FMT_DOMAINS) {
        if (nt < 2) {
            p->st.invalid++;
            return 0;
        }
        for (int t = 1; t < nt; t++) {
            if (is_hosts_special(tok[t], tlen[t])) {
                p->st.ignored++;
                continue;
            }
            int r = emit_domain(p, tok[t], tlen[t], false);
            if (r) {
                return r;
            }
        }
        return 0;
    }
    if (nt != 1 || p->fmt == LIST_FMT_HOSTS) {
        p->st.invalid++;
        return 0;
    }
    return emit_domain(p, tok[0], tlen[0], false);
}

int list_parser_feed(list_parser_t *p, const char *data, size_t len)
{
    while (len) {
        const char *nl = memchr(data, '\n', len);
        size_t chunk = nl ? (size_t)(nl - data) : len;
        if (!p->overflow) {
            if (p->llen + chunk <= EH_LINE_MAX) {
                memcpy(p->line + p->llen, data, chunk);
                p->llen += chunk;
            } else {
                p->overflow = true;
            }
        }
        if (nl) {
            int r = 0;
            if (p->overflow) {
                p->st.lines++;
                p->st.too_long++;
            } else {
                p->line[p->llen] = '\0';
                r = list_parse_line(p, p->line, p->llen);
            }
            p->llen = 0;
            p->overflow = false;
            if (r) {
                return r;
            }
            chunk++; /* consume '\n' */
        }
        data += chunk;
        len -= chunk;
    }
    return 0;
}

int list_parser_finish(list_parser_t *p)
{
    int r = 0;
    if (p->overflow) {
        p->st.lines++;
        p->st.too_long++;
    } else if (p->llen) {
        p->line[p->llen] = '\0';
        r = list_parse_line(p, p->line, p->llen);
    }
    p->llen = 0;
    p->overflow = false;
    return r;
}
