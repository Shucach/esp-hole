/*
 * auth.h - web UI sessions (bearer tokens with idle timeout) and the login
 * failure lockout.  Time is passed in (uptime seconds) so it is testable.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AUTH_MAX_SESSIONS 4
#define AUTH_IDLE_S 3600
#define AUTH_TOKEN_LEN 32 /* hex characters */
#define AUTH_FREE_FAILS 5 /* failures before the lockout starts */
#define AUTH_LOCK_BASE_S 30
#define AUTH_LOCK_MAX_S 900

void auth_init(void);

/* New random token (oldest / expired session is replaced). */
void auth_session_new(char out[AUTH_TOKEN_LEN + 1], uint32_t now);
/* Accepts "Bearer <tok>" or the bare token.  touch refreshes the idle timer. */
bool auth_session_check(const char *header, uint32_t now, bool touch);
void auth_session_end(const char *header);
void auth_session_drop_all(void);

/* Seconds until the next login attempt is allowed (0 = allowed now). */
uint32_t auth_login_wait(uint32_t now);
/* Record a login attempt result (failures extend the lockout). */
void auth_login_result(bool ok, uint32_t now);
uint32_t auth_login_failures(void);

#ifdef __cplusplus
}
#endif
