/* auth.c - see auth.h. */
#include "auth.h"

#include <stdio.h>
#include <string.h>

#include "plat.h"

typedef struct {
    char tok[AUTH_TOKEN_LEN + 1];
    uint32_t last;
} sess_t;

static sess_t s_sess[AUTH_MAX_SESSIONS];
static plat_mutex_t *s_lock;
static uint32_t s_fails;
static uint32_t s_lock_until;

void auth_init(void)
{
    if (!s_lock) {
        s_lock = plat_mutex_new();
    }
    plat_mutex_lock(s_lock);
    memset(s_sess, 0, sizeof(s_sess));
    s_fails = 0;
    s_lock_until = 0;
    plat_mutex_unlock(s_lock);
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
        if (!s_sess[i].tok[0] || now - s_sess[i].last >= AUTH_IDLE_S) {
            slot = i;
            break;
        }
        if (s_sess[i].last < s_sess[slot].last) {
            slot = i;
        }
    }
    strcpy(s_sess[slot].tok, out);
    s_sess[slot].last = now;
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
        if (s_sess[i].tok[0] && now - s_sess[i].last < AUTH_IDLE_S && strcmp(s_sess[i].tok, t) == 0) {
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
    plat_mutex_lock(s_lock);
    memset(s_sess, 0, sizeof(s_sess));
    plat_mutex_unlock(s_lock);
}

uint32_t auth_login_wait(uint32_t now)
{
    return (int32_t)(s_lock_until - now) > 0 ? s_lock_until - now : 0;
}

void auth_login_result(bool ok, uint32_t now)
{
    plat_mutex_lock(s_lock);
    if (ok) {
        s_fails = 0;
        s_lock_until = 0;
    } else {
        s_fails++;
        if (s_fails >= AUTH_FREE_FAILS) {
            uint32_t n = s_fails - AUTH_FREE_FAILS;
            uint32_t lock = (uint32_t)AUTH_LOCK_BASE_S << (n > 5 ? 5 : n);
            s_lock_until = now + (lock > AUTH_LOCK_MAX_S ? AUTH_LOCK_MAX_S : lock);
        }
    }
    plat_mutex_unlock(s_lock);
}

uint32_t auth_login_failures(void)
{
    return s_fails;
}
