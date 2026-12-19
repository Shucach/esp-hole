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

/* Results of rules_add / rules_set_text. */
enum {
    RULES_ADDED = 0,
    RULES_PRESENT = 1,
    RULES_ERR_INVALID = -1,
    RULES_ERR_FULL = -2,  /* EH_RULES_MAX rules */
    RULES_ERR_SPACE = -3, /* EH_RULES_TEXT_MAX bytes in both lists */
    RULES_ERR_NOMEM = -4,
};

void rules_init(void);

/* Replace a list from newline separated text.  Returns the accepted count
 * (*invalid: malformed rules and those above EH_RULES_MAX), or
 * RULES_ERR_SPACE / RULES_ERR_NOMEM with the old list unchanged. */
int rules_set_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid);
/* The same without the EH_RULES_TEXT_MAX limit: rules that are already stored
 * in flash are never dropped. */
int rules_load_text(rules_list_t which, const char *text, size_t len, uint32_t *invalid);
int rules_add(rules_list_t which, const char *rule, size_t len);
/* 0 removed, -1 not found / invalid */
int rules_remove(rules_list_t which, const char *rule, size_t len);
/* Message for a result code. */
const char *rules_result_str(int r);
/* Heap used by both lists (bytes). */
size_t rules_mem(void);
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
