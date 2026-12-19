/*
 * rules.c - user whitelist / blacklist (sorted key arrays, binary search).
 */
#include "rules.h"

#include <stdlib.h>
#include <string.h>

#include "domain.h"
#include "eh_limits.h"
#include "plat.h"

/*
 * One list: the keys (sorted, NUL terminated) packed into a single block, plus
 * their offsets.  One allocation per rule cost up to 12 bytes of overhead each
 * and scattered hundreds of small blocks over the heap, which left too little
 * RAM for a blocklist update on the C3.
 */
typedef struct {
    char *pool;
    uint16_t *off;    /* EH_RULES_MAX entries, allocated with the first rule */
    size_t n;
    size_t used, cap; /* bytes in pool */
    size_t text;      /* size of the list as text (rules_export), as stored in NVS */
} list_t;

#define POOL_STEP 256
#define POOL_MAX UINT16_MAX

static list_t s_lists[2];
static plat_mutex_t *s_lock;
static volatile uint32_t s_version;

void rules_init(void)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
    }
}

uint32_t rules_version(void)
{
    return s_version;
}

static const char *key_at(const list_t *l, size_t i)
{
    return l->pool + l->off[i];
}

/* Binary search; returns index of match or -(insertion point) - 1. */
static long find(const list_t *l, const char *key, size_t len)
{
    long lo = 0, hi = (long)l->n - 1;
    while (lo <= hi) {
        long mid = lo + (hi - lo) / 2;
        const char *k = key_at(l, (size_t)mid);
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

/* Length of a key in user syntax, with the newline ("com.x." -> "*.x.com\n"). */
static size_t text_len(const char *key, size_t len)
{
    return len + 1 + (key[len - 1] == '.');
}

static bool pool_resize(list_t *l, size_t need)
{
    size_t cap = (need + POOL_STEP - 1) / POOL_STEP * POOL_STEP;
    if (cap == l->cap) {
        return true;
    }
    if (cap == 0) {
        free(l->pool);
        l->pool = NULL;
        l->cap = 0;
        return true;
    }
    char *p = realloc(l->pool, cap);
    if (!p) {
        return need <= l->cap; /* could not shrink: still usable */
    }
    l->pool = p;
    l->cap = cap;
    return true;
}

/* text_limit: most bytes of text this list may have. */
static int add_key(list_t *l, const char *key, size_t len, size_t text_limit)
{
    long pos = find(l, key, len);
    if (pos >= 0) {
        return RULES_PRESENT;
    }
    if (l->n >= EH_RULES_MAX) {
        return RULES_ERR_FULL;
    }
    if (l->text + text_len(key, len) > text_limit || l->used + len + 1 > POOL_MAX) {
        return RULES_ERR_SPACE;
    }
    if (!l->off && !(l->off = malloc(EH_RULES_MAX * sizeof(*l->off)))) {
        return RULES_ERR_NOMEM;
    }
    if (l->used + len + 1 > l->cap && !pool_resize(l, l->used + len + 1)) {
        return RULES_ERR_NOMEM;
    }
    size_t at = (size_t)(-pos - 1);
    size_t byte = at < l->n ? l->off[at] : l->used;
    memmove(l->pool + byte + len + 1, l->pool + byte, l->used - byte);
    memcpy(l->pool + byte, key, len);
    l->pool[byte + len] = '\0';
    for (size_t i = l->n; i > at; i--) {
        l->off[i] = (uint16_t)(l->off[i - 1] + len + 1);
    }
    l->off[at] = (uint16_t)byte;
    l->n++;
    l->used += len + 1;
    l->text += text_len(key, len);
    return RULES_ADDED;
}

static void remove_at(list_t *l, size_t at)
{
    size_t byte = l->off[at], kl = strlen(key_at(l, at));
    l->text -= text_len(key_at(l, at), kl);
    memmove(l->pool + byte, l->pool + byte + kl + 1, l->used - byte - kl - 1);
    for (size_t i = at; i + 1 < l->n; i++) {
        l->off[i] = (uint16_t)(l->off[i + 1] - kl - 1);
    }
    l->n--;
    l->used -= kl + 1;
    pool_resize(l, l->used);
}

static void clear_list(list_t *l)
{
    free(l->pool);
    free(l->off);
    memset(l, 0, sizeof(*l));
}

/* Text bytes left for list `which` next to the other list. */
static size_t text_room(rules_list_t which, size_t limit)
{
    size_t other = s_lists[which == RULES_ALLOW ? RULES_DENY : RULES_ALLOW].text;
    return limit > other ? limit - other : 0;
}

int rules_add(rules_list_t which, const char *rule, size_t len)
{
    char key[DOMAIN_KEY_BUF];
    int kl = domain_rule_to_key(rule, len, key);
    if (kl <= 0) {
        return RULES_ERR_INVALID;
    }
    plat_mutex_lock(s_lock);
    int r = add_key(&s_lists[which], key, (size_t)kl, text_room(which, EH_RULES_TEXT_MAX));
    if (r == RULES_ADDED) {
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
        return RULES_ERR_INVALID;
    }
    plat_mutex_lock(s_lock);
    list_t *l = &s_lists[which];
    long pos = find(l, key, (size_t)kl);
    if (pos >= 0) {
        remove_at(l, (size_t)pos);
        s_version++;
    }
    plat_mutex_unlock(s_lock);
    return pos >= 0 ? 0 : RULES_ERR_INVALID;
}

void rules_clear(rules_list_t which)
{
    plat_mutex_lock(s_lock);
    clear_list(&s_lists[which]);
    s_version++;
    plat_mutex_unlock(s_lock);
}

static int set_text(rules_list_t which, const char *text, size_t len, size_t limit, uint32_t *invalid)
{
    uint32_t bad = 0;
    int err = 0, count = 0;
    /* Built aside: the DNS task never waits for it, and a list that does not
     * fit leaves the current one untouched. */
    list_t nl = {0};
    if (len && !pool_resize(&nl, len + 1 < POOL_MAX ? len + 1 : POOL_MAX)) {
        return RULES_ERR_NOMEM;
    }
    size_t i = 0;
    while (i < len && !err) {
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
            int r = kl > 0 ? add_key(&nl, key, (size_t)kl, limit) : RULES_ERR_INVALID;
            if (r == RULES_ERR_SPACE || r == RULES_ERR_NOMEM) {
                err = r;
            } else if (r < 0) {
                bad++;
            }
        }
        i = j + 1;
    }
    if (!err) {
        pool_resize(&nl, nl.used);
        plat_mutex_lock(s_lock);
        if (nl.text > text_room(which, limit)) {
            err = RULES_ERR_SPACE;
        } else {
            list_t old = s_lists[which];
            s_lists[which] = nl;
            nl = old;
            count = (int)s_lists[which].n;
            s_version++;
        }
        plat_mutex_unlock(s_lock);
    }
    clear_list(&nl); /* the old list, or the rejected new one */
    if (invalid) {
        *invalid = bad;
    }
    return err ? err : count;
}

int rules_set_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid)
{
    return set_text(which, text, len, EH_RULES_TEXT_MAX, invalid);
}

int rules_load_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid)
{
    return set_text(which, text, len, SIZE_MAX, invalid);
}

const char *rules_result_str(int r)
{
    switch (r) {
    case RULES_ADDED: return "added";
    case RULES_PRESENT: return "already present";
    case RULES_ERR_FULL: return "list is full (" EH_STR(EH_RULES_MAX) " rules)";
    case RULES_ERR_SPACE:
        return "no space: all allow and deny rules together are limited to " EH_STR(EH_RULES_TEXT_KB) " KB of text";
    case RULES_ERR_NOMEM: return "out of memory";
    default: return "invalid domain";
    }
}

size_t rules_mem(void)
{
    size_t b = 0;
    plat_mutex_lock(s_lock);
    for (int i = 0; i < 2; i++) {
        b += s_lists[i].cap + (s_lists[i].off ? EH_RULES_MAX * sizeof(uint16_t) : 0);
    }
    plat_mutex_unlock(s_lock);
    return b;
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
        r = key_to_rule(key_at(&s_lists[which], i), out, cap);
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
        int n = key_to_rule(key_at(l, i), tmp, sizeof(tmp));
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
