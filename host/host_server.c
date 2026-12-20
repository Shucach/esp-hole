/*
 * host_server.c - runs the real DNS engine on a PC for integration tests.
 *   eh_server <port> <hosts-file|-> <seconds> [upstream-ip]
 * Builds the blocklist DB (RAM-backed slots) from the hosts file, adds a few
 * user rules and serves DNS until the time is up, then prints statistics.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dns_cache.h"
#include "dns_engine.h"
#include "domain.h"
#include "gravity.h"
#include "plat.h"
#include "qlog.h"
#include "rules.h"
#include "slot_mem.h"

static int emit(void *ctx, const char *key, size_t len)
{
    return bldb_build_add(ctx, key, len);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s port hosts-file seconds [upstream]\n", argv[0]);
        return 2;
    }
    int port = atoi(argv[1]);
    int secs = atoi(argv[3]);
    static bldb_slot_t a, b;
    slot_mem_init(&a, "A", 0x158000);
    slot_mem_init(&b, "B", 0x158000);
    gravity_init(&a, &b);
    rules_init();
    cache_init();
    qlog_init(200);

    if (strcmp(argv[2], "-") != 0) {
        FILE *f = fopen(argv[2], "rb");
        if (!f) {
            perror("hosts");
            return 1;
        }
        int err;
        bldb_builder_t *bld = gravity_build_begin(48 * 1024, &err);
        list_parser_t *p = malloc(sizeof(*p));
        list_parser_init(p, LIST_FMT_AUTO, false, emit, bld);
        char buf[1460];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            list_parser_feed(p, buf, n);
        }
        list_parser_finish(p);
        fclose(f);
        /* extra test entries: a CNAME target used by the CNAME test */
        const char *extra = "0.0.0.0 cname-target.test-blocked.example\n||wild-blocked.example^\n";
        list_parser_feed(p, extra, strlen(extra));
        bldb_build_set_source(bld, 0, "test", p->st.valid, p->st.invalid);
        int r = gravity_build_commit(bld);
        printf("gravity build: %s (%u valid)\n", bldb_strerror(r), p->st.valid);
        free(p);
    }
    rules_add(RULES_DENY, "*.user-blocked.example", 22);
    rules_add(RULES_ALLOW, "allowed.wild-blocked.example", 28);

    dns_engine_cfg_t cfg;
    dns_engine_default_config(&cfg);
    if (argc > 4) {
        cfg.upstream[0].ip = inet_addr(argv[4]);
        cfg.upstream[1].ip = 0;
    }
    dns_engine_set_config(&cfg);
    dns_engine_set_netinfo(inet_addr("192.168.1.2"), inet_addr("255.255.255.0"), inet_addr("192.168.1.1"));
    if (!dns_engine_start((uint16_t)port)) {
        return 1;
    }
    printf("serving on port %d for %d s\n", port, secs);
    fflush(stdout);
    plat_sleep_ms((uint32_t)secs * 1000);

    qstats_t st;
    qlog_get_stats(&st);
    printf("total %u:", st.total);
    for (int i = 0; i < QS_COUNT; i++) {
        if (st.by_status[i]) {
            printf(" %s=%u", qstatus_name((qstatus_t)i), st.by_status[i]);
        }
    }
    printf(" | upstream sent %u timeouts %u overload %u tcp %u\n", st.upstream_sent, st.upstream_timeouts,
           st.dropped_overload, st.tcp_queries);
    cache_stats_t cs;
    cache_get_stats(&cs);
    printf("cache: used %u/%u hits %u misses %u evict %u stale %u\n", cs.used, cs.capacity, cs.hits, cs.misses,
           cs.evictions, cs.stale_served);
    qlog_entry_t e[12];
    size_t n = qlog_read(e, 12, 0, -1, NULL);
    for (size_t i = 0; i < n; i++) {
        printf("  %-40s %-14s %ums\n", e[i].name, qstatus_name((qstatus_t)e[i].status), e[i].ms);
    }
    return 0;
}
