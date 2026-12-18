/*
 * rules.h - user whitelist ("allow") and blacklist ("deny") rules, held in RAM.
 *
 * Rule syntax:  "example.com"   exact domain
 *               "*.example.com" example.com and all of its subdomains
 *
 * Precedence (documented in docs/ARCHITECTURE.md):
 *   1. Among user rules the most specific match wins
 *      (exact > wildcard; longer wildcard > shorter wildcard).
 *   2. On equal specificity the whitelist wins.
 *   3. Any matching user whitelist rule overrides the downloaded blocklists;
 *      a matching user blacklist rule blocks regardless of the blocklists.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { RULES_ALLOW = 0, RULES_DENY = 1 } rules_list_t;
typedef enum { RULE_NONE = 0, RULE_ALLOW, RULE_DENY } rule_verdict_t;

void rules_init(void);

/* Replace a list from newline separated text.  Returns accepted count. */
int rules_set_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid);
/* 0 added, 1 already present, -1 invalid, -2 list full */
int rules_add(rules_list_t which, const char *rule, size_t len);
/* 0 removed, -1 not found / invalid */
int rules_remove(rules_list_t which, const char *rule, size_t len);
void rules_clear(rules_list_t which);
size_t rules_count(rules_list_t which);
/* Rule i in user syntax; returns length or -1. */
int rules_get(rules_list_t which, size_t i, char *out, size_t cap);
/* Newline separated user syntax; returns bytes needed (excluding NUL). */
size_t rules_export(rules_list_t which, char *buf, size_t cap);

/* Evaluate the user rules for an exact domain key ("com.example.www"). */
rule_verdict_t rules_match(const char *key, size_t len);

/* Incremented on every change (used to invalidate the DNS cache). */
uint32_t rules_version(void);

#ifdef __cplusplus
}
#endif
