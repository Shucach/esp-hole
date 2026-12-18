/*
 * rules.c - user whitelist / blacklist (sorted key arrays, binary search).
 */
#include "rules.h"

#include <stdlib.h>
#include <string.h>

#include "domain.h"
#include "eh_limits.h"
#include "plat.h"

typedef struct {
    char **keys; /* sorted, NUL terminated key strings */
    size_t n;
} list_t;

static list_t s_lists[2];
static plat_mutex_t *s_lock;
static volatile uint32_t s_version;

void rules_init(void)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
        s_lists[0].keys = calloc(EH_RULES_MAX, sizeof(char *));
        s_lists[1].keys = calloc(EH_RULES_MAX, sizeof(char *));
    }
}

uint32_t rules_version(void)
{
    return s_version;
}

/* Binary search; returns index of match or -(insertion point) - 1. */
static long find(const list_t *l, const char *key, size_t len)
{
    long lo = 0, hi = (long)l->n - 1;
    while (lo <= hi) {
        long mid = lo + (hi - lo) / 2;
        const char *k = l->keys[mid];
        size_t kl = strlen(k);
        size_t m = kl < len ? kl : len;
        int c = memcmp(k, key, m);
        if (c == 0) {
            c = (kl > len) - (kl < len);
        }
        if (c == 0) {
            return mid;
        }
        if (c < 0) {
            lo = mid + 1;
        } else {
            hi = mid - 1;
        }
    }
    return -lo - 1;
}

static int add_key(list_t *l, const char *key, size_t len)
{
    long pos = find(l, key, len);
    if (pos >= 0) {
        return 1;
    }
    if (l->n >= EH_RULES_MAX) {
        return -2;
    }
    char *k = malloc(len + 1);
    if (!k) {
        return -2;
    }
    memcpy(k, key, len);
    k[len] = '\0';
    size_t at = (size_t)(-pos - 1);
    memmove(&l->keys[at + 1], &l->keys[at], (l->n - at) * sizeof(char *));
    l->keys[at] = k;
    l->n++;
    return 0;
}

static void clear_list(list_t *l)
{
    for (size_t i = 0; i < l->n; i++) {
        free(l->keys[i]);
    }
    l->n = 0;
}

int rules_add(rules_list_t which, const char *rule, size_t len)
{
    char key[DOMAIN_KEY_BUF];
    int kl = domain_rule_to_key(rule, len, key);
    if (kl < 0) {
        return -1;
    }
    plat_mutex_lock(s_lock);
    int r = add_key(&s_lists[which], key, (size_t)kl);
    if (r == 0) {
        s_version++;
    }
    plat_mutex_unlock(s_lock);
    return r;
}

int rules_remove(rules_list_t which, const char *rule, size_t len)
{
    char key[DOMAIN_KEY_BUF];
    int kl = domain_rule_to_key(rule, len, key);
    if (kl < 0) {
        return -1;
    }
    plat_mutex_lock(s_lock);
    list_t *l = &s_lists[which];
    long pos = find(l, key, (size_t)kl);
    if (pos >= 0) {
        free(l->keys[pos]);
        memmove(&l->keys[pos], &l->keys[pos + 1], (l->n - (size_t)pos - 1) * sizeof(char *));
        l->n--;
        s_version++;
    }
    plat_mutex_unlock(s_lock);
    return pos >= 0 ? 0 : -1;
}

void rules_clear(rules_list_t which)
{
    plat_mutex_lock(s_lock);
    clear_list(&s_lists[which]);
    s_version++;
    plat_mutex_unlock(s_lock);
}

int rules_set_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid)
{
    uint32_t bad = 0;
    int ok = 0;
    plat_mutex_lock(s_lock);
    list_t *l = &s_lists[which];
    clear_list(l);
    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && text[j] != '\n' && text[j] != ',') {
            j++;
        }
        const char *line = text + i;
        size_t ll = j - i;
        while (ll && (line[0] == ' ' || line[0] == '\t' || line[0] == '\r')) {
            line++;
            ll--;
        }
        while (ll && (line[ll - 1] == ' ' || line[ll - 1] == '\t' || line[ll - 1] == '\r')) {
            ll--;
        }
        if (ll && line[0] != '#') {
            char key[DOMAIN_KEY_BUF];
            int kl = domain_rule_to_key(line, ll, key);
            if (kl < 0) {
                bad++;
            } else {
                int r = add_key(l, key, (size_t)kl);
                if (r == 0) {
                    ok++;
                } else if (r == -2) {
                    bad++;
                }
            }
        }
        i = j + 1;
    }
    s_version++;
    plat_mutex_unlock(s_lock);
    if (invalid) {
        *invalid = bad;
    }
    return ok;
}

size_t rules_count(rules_list_t which)
{
    return s_lists[which].n;
}

static int key_to_rule(const char *key, char *out, size_t cap)
{
    char dom[DOMAIN_KEY_BUF];
    bool wc;
    size_t n = key_to_domain(key, strlen(key), dom, &wc);
    size_t need = n + (wc ? 2 : 0);
    if (need + 1 > cap) {
        return -1;
    }
    size_t o = 0;
    if (wc) {
        out[o++] = '*';
        out[o++] = '.';
    }
    memcpy(out + o, dom, n);
    out[need] = '\0';
    return (int)need;
}

int rules_get(rules_list_t which, size_t i, char *out, size_t cap)
{
    int r = -1;
    plat_mutex_lock(s_lock);
    if (i < s_lists[which].n) {
        r = key_to_rule(s_lists[which].keys[i], out, cap);
    }
    plat_mutex_unlock(s_lock);
    return r;
}

size_t rules_export(rules_list_t which, char *buf, size_t cap)
{
    size_t o = 0, w = 0; /* bytes needed / bytes written (whole rules only) */
    char tmp[DOMAIN_KEY_BUF + 2];
    plat_mutex_lock(s_lock);
    list_t *l = &s_lists[which];
    for (size_t i = 0; i < l->n; i++) {
        int n = key_to_rule(l->keys[i], tmp, sizeof(tmp));
        if (n < 0) {
            continue;
        }
        if (buf && w == o && o + (size_t)n + 1 < cap) {
            memcpy(buf + o, tmp, (size_t)n);
            buf[o + (size_t)n] = '\n';
            w = o + (size_t)n + 1;
        }
        o += (size_t)n + 1;
    }
    plat_mutex_unlock(s_lock);
    if (buf && cap) {
        buf[w] = '\0';
    }
    return o;
}

/* Best specificity of a match in list l: exact = 2*labels+1, wildcard with k
 * labels = 2*k, none = 0. */
static int best_score(const list_t *l, const char *key, size_t len)
{
    if (l->n == 0) {
        return 0;
    }
    int labels = 1;
    for (size_t i = 0; i < len; i++) {
        labels += key[i] == '.';
    }
    if (find(l, key, len) >= 0) {
        return 2 * labels + 1;
    }
    char buf[DOMAIN_KEY_BUF];
    memcpy(buf, key, len);
    buf[len] = '.';
    /* Longest wildcard first: walk label boundaries from the end. */
    int k = labels;
    for (size_t i = len + 1; i-- > 0;) {
        if (buf[i] == '.') {
            if (find(l, buf, i + 1) >= 0) {
                return 2 * k;
            }
            k--;
        }
    }
    return 0;
}

rule_verdict_t rules_match(const char *key, size_t len)
{
    if (len == 0 || len > EH_DOMAIN_MAX) {
        return RULE_NONE;
    }
    plat_mutex_lock(s_lock);
    int a = best_score(&s_lists[RULES_ALLOW], key, len);
    int d = best_score(&s_lists[RULES_DENY], key, len);
    plat_mutex_unlock(s_lock);
    if (a == 0 && d == 0) {
        return RULE_NONE;
    }
    return a >= d ? RULE_ALLOW : RULE_DENY;
}
