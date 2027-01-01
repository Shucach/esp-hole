/* test.h - tiny assertion helpers for host tests. */
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int g_failures;
extern int g_checks;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                              \
    } while (0)

#define CHECK_EQ_INT(a, b)                                                             \
    do {                                                                               \
        long long _a = (long long)(a), _b = (long long)(b);                            \
        g_checks++;                                                                    \
        if (_a != _b) {                                                                \
            g_failures++;                                                              \
            fprintf(stderr, "FAIL %s:%d: %s == %s (%lld != %lld)\n", __FILE__, __LINE__, \
                    #a, #b, _a, _b);                                                   \
        }                                                                              \
    } while (0)

#define CHECK_EQ_STR(a, b)                                                             \
    do {                                                                               \
        const char *_a = (a), *_b = (b);                                               \
        g_checks++;                                                                    \
        if (strcmp(_a, _b) != 0) {                                                     \
            g_failures++;                                                              \
            fprintf(stderr, "FAIL %s:%d: %s == %s (\"%s\" != \"%s\")\n", __FILE__,      \
                    __LINE__, #a, #b, _a, _b);                                         \
        }                                                                              \
    } while (0)

void test_domain(void);
void test_bldb(const char *hosts_path);
void test_dns_msg(void);
void test_rules(void);
void test_rules_storage(void);
void test_cache(void);
void test_fuzz(void);
void test_gravity(void);
void test_qlog(void);
void test_engine(void);
void test_edges(void);
void test_app(void);
void test_fw(void);
