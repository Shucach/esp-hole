/* auth.c - see auth.h. */
#include "auth.h"

#include <stdio.h>
#include <string.h>

#include "plat.h"

typedef struct {
    char tok[AUTH_TOKEN_LEN + 1];
    uint32_t last, created;
} sess_t;

typedef struct {
    uint32_t client;
    uint32_t fails; /* 0 = free */
    uint32_t until, last;
} login_t;

static sess_t s_sess[AUTH_MAX_SESSIONS];
static plat_mutex_t *s_lock;
static login_t s_login[AUTH_LOGIN_CLIENTS];
static login_t s_known[AUTH_KNOWN_CLIENTS]; /* logged in before, newest first; client 0 = free */

void auth_init(void)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
    }
    plat_mutex_lock(s_lock);
    memset(s_sess, 0, sizeof(s_sess));
    memset(s_login, 0, sizeof(s_login));
    memset(s_known, 0, sizeof(s_known));
    plat_mutex_unlock(s_lock);
}

static bool expired(const sess_t *s, uint32_t now)
{
    return now - s->last >= AUTH_IDLE_S || now - s->created >= AUTH_MAX_S;
}

static const char *bare(const char *header)
{
    if (!header) {
        return "";
    }
    return strncmp(header, "Bearer ", 7) == 0 ? header + 7 : header;
}

void auth_session_new(char out[AUTH_TOKEN_LEN + 1], uint32_t now)
{
    uint8_t r[AUTH_TOKEN_LEN / 2];
    plat_rand(r, sizeof(r));
    for (size_t i = 0; i < sizeof(r); i++) {
        snprintf(out + i * 2, 3, "%02x", r[i]);
    }
    plat_mutex_lock(s_lock);
    int slot = 0;
    for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
        if (!s_sess[i].tok[0] || expired(&s_sess[i], now)) {
            slot = i;
            break;
        }
        if (s_sess[i].last < s_sess[slot].last) {
            slot = i;
        }
    }
    strcpy(s_sess[slot].tok, out);
    s_sess[slot].last = s_sess[slot].created = now;
    plat_mutex_unlock(s_lock);
}

bool auth_session_check(const char *header, uint32_t now, bool touch)
{
    const char *t = bare(header);
    if (strlen(t) != AUTH_TOKEN_LEN) {
        return false;
    }
    bool ok = false;
    plat_mutex_lock(s_lock);
    for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
        if (s_sess[i].tok[0] && !expired(&s_sess[i], now) && strcmp(s_sess[i].tok, t) == 0) {
            if (touch) {
                s_sess[i].last = now;
            }
            ok = true;
            break;
        }
    }
    plat_mutex_unlock(s_lock);
    return ok;
}

void auth_session_end(const char *header)
{
    const char *t = bare(header);
    if (!t[0]) {
        return;
    }
    plat_mutex_lock(s_lock);
    for (int i = 0; i < AUTH_MAX_SESSIONS; i++) {
        if (strcmp(s_sess[i].tok, t) == 0) {
            memset(&s_sess[i], 0, sizeof(s_sess[i]));
        }
    }
    plat_mutex_unlock(s_lock);
}

void auth_session_drop_all(void)
{
    if (!s_lock) { /* console before the web server */
        return;
    }
    plat_mutex_lock(s_lock);
    memset(s_sess, 0, sizeof(s_sess));
    plat_mutex_unlock(s_lock);
}

/* ---- login lockout: per client, so that nobody can lock out the admin ------ */

static uint32_t login_left(const login_t *e, uint32_t now)
{
    return e->fails && (int32_t)(e->until - now) > 0 ? e->until - now : 0;
}

/* The client's entry; NULL if it has none.  *spare: the entry a new client
 * gets: a free one, else the one with the fewest failures that is not locked. */
static login_t *login_find(uint32_t client, uint32_t now, login_t **spare)
{
    login_t *own = NULL;
    *spare = NULL;
    for (int i = 0; i < AUTH_LOGIN_CLIENTS; i++) {
        login_t *e = &s_login[i];
        if (e->fails && (int32_t)(now - e->last) >= AUTH_FORGET_S) {
            e->fails = 0;
        }
        if (e->fails && e->client == client) {
            own = e;
        }
        if (!login_left(e, now) && (!*spare || e->fails < (*spare)->fails)) {
            *spare = e;
        }
    }
    return own;
}

/* Clients that logged in before have entries of their own: nobody else can
 * lock them out, and nobody else's attempts can wipe their failures. */
static login_t *login_known(uint32_t client, uint32_t now)
{
    for (int i = 0; i < AUTH_KNOWN_CLIENTS; i++) {
        login_t *e = &s_known[i];
        if (client && e->client == client) {
            if (e->fails && (int32_t)(now - e->last) >= AUTH_FORGET_S) {
                e->fails = 0;
            }
            return e;
        }
    }
    return NULL;
}

static void login_remember(uint32_t client)
{
    int i = 0;
    while (i < AUTH_KNOWN_CLIENTS - 1 && s_known[i].client != client) {
        i++;
    }
    memmove(s_known + 1, s_known, (size_t)i * sizeof(s_known[0]));
    s_known[0] = (login_t){.client = client};
}

uint32_t auth_login_wait(uint32_t client, uint32_t now)
{
    login_t *spare;
    uint32_t w = 0;
    plat_mutex_lock(s_lock);
    login_t *known = login_known(client, now), *e = login_find(client, now, &spare);
    e = known ? known : e;
    if (e) {
        w = login_left(e, now);
    } else if (!spare) { /* many locked addresses: probably one attacker, new ones wait too */
        w = AUTH_LOCK_MAX_S;
        for (int i = 0; i < AUTH_LOGIN_CLIENTS; i++) {
            uint32_t l = login_left(&s_login[i], now);
            w = l < w ? l : w;
        }
    }
    plat_mutex_unlock(s_lock);
    return w;
}

void auth_login_result(uint32_t client, bool ok, uint32_t now)
{
    login_t *spare;
    plat_mutex_lock(s_lock);
    login_t *known = login_known(client, now), *e = login_find(client, now, &spare);
    if (ok) {
        if (e) {
            e->fails = 0;
        }
        login_remember(client);
    } else {
        e = known ? known : e ? e : spare;
        if (e) {
            /* A reused entry keeps its count: changing the address does not
             * give an attacker new free attempts for ever. */
            e->client = client;
            e->last = now;
            e->fails++;
            if (e->fails >= AUTH_FREE_FAILS) {
                uint32_t n = e->fails - AUTH_FREE_FAILS;
                uint32_t lock = (uint32_t)AUTH_LOCK_BASE_S << (n > 5 ? 5 : n);
                e->until = now + (lock > AUTH_LOCK_MAX_S ? AUTH_LOCK_MAX_S : lock);
            } else {
                e->until = now;
            }
        }
    }
    plat_mutex_unlock(s_lock);
}

uint32_t auth_login_failures(uint32_t client)
{
    uint32_t n = 0;
    plat_mutex_lock(s_lock);
    for (int i = 0; i < AUTH_LOGIN_CLIENTS; i++) {
        n = s_login[i].fails && s_login[i].client == client ? s_login[i].fails : n;
    }
    for (int i = 0; i < AUTH_KNOWN_CLIENTS; i++) {
        n = client && s_known[i].client == client ? s_known[i].fails : n;
    }
    plat_mutex_unlock(s_lock);
    return n;
}

void auth_login_reset(void)
{
    if (s_lock) {
        plat_mutex_lock(s_lock);
        memset(s_login, 0, sizeof(s_login));
        memset(s_known, 0, sizeof(s_known));
        plat_mutex_unlock(s_lock);
    }
}
