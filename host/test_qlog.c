/* test_qlog.c - query log ring, filters, paging, counters, top lists and
 * the 24 h histogram (with the virtual clock of plat_host). */
#include <arpa/inet.h>

#include "dns_msg.h"
#include "plat.h"
#include "plat_host.h"
#include "qlog.h"
#include "test.h"

static uint32_t ip(const char *s)
{
    return inet_addr(s);
}

void test_qlog(void)
{
    qstats_t st;
    qlog_entry_t e[64];
    qtop_t top[QLOG_TOP];
    qclient_t cl[QLOG_TOP];

    /* Status names and groups. */
    CHECK_EQ_STR(qstatus_name(QS_FORWARDED), "forwarded");
    CHECK_EQ_STR(qstatus_name(QS_BLOCKED_CNAME), "blocked_cname");
    CHECK_EQ_STR(qstatus_name(QS_INVALID), "invalid");
    CHECK_EQ_STR(qstatus_name(QS_COUNT), "?");
    CHECK(qstatus_is_blocked(QS_BLOCKED));
    CHECK(qstatus_is_blocked(QS_BLOCKED_USER));
    CHECK(qstatus_is_blocked(QS_BLOCKED_CNAME));
    CHECK(!qstatus_is_blocked(QS_ALLOWED));
    CHECK(!qstatus_is_blocked(QS_CACHED));

    plat_host_set_epoch(1700000000);
    qlog_init(8);
    qlog_set_enabled(true);
    CHECK(qlog_enabled());
    qlog_get_stats(&st);
    uint32_t total0 = st.total;

    /* Ring buffer: newest first, wraps after 8 entries. */
    char name[80];
    for (int i = 0; i < 12; i++) {
        snprintf(name, sizeof(name), "n%d.example.com", i);
        qlog_add(ip("192.168.1.10"), name, DNS_T_A, (i % 3 == 0) ? QS_BLOCKED : QS_FORWARDED, (uint32_t)i);
    }
    size_t n = qlog_read(e, 64, 0, -1, NULL);
    CHECK_EQ_INT(n, 8);
    CHECK_EQ_STR(e[0].name, "n11.example.com");
    CHECK_EQ_STR(e[7].name, "n4.example.com");
    CHECK(e[0].seq > e[1].seq);
    CHECK_EQ_INT(e[0].t, 1700000000);
    CHECK_EQ_INT(e[0].ms, 11);
    CHECK_EQ_INT(e[0].qtype, DNS_T_A);
    CHECK_EQ_INT(e[0].client, ip("192.168.1.10"));

    /* Paging with before_seq. */
    size_t k = qlog_read(e, 3, 0, -1, NULL);
    CHECK_EQ_INT(k, 3);
    uint32_t last = e[2].seq;
    k = qlog_read(e, 64, last, -1, NULL);
    CHECK_EQ_INT(k, 5);
    CHECK(e[0].seq < last);
    CHECK_EQ_STR(e[4].name, "n4.example.com");

    /* Filters: blocked only, allowed only, substring. */
    k = qlog_read(e, 64, 0, 1, NULL);
    CHECK_EQ_INT(k, 2); /* n9, n6 */
    CHECK_EQ_STR(e[0].name, "n9.example.com");
    k = qlog_read(e, 64, 0, 0, NULL);
    CHECK_EQ_INT(k, 6);
    k = qlog_read(e, 64, 0, -1, "n1");
    CHECK_EQ_INT(k, 2); /* n11, n10 */
    k = qlog_read(e, 64, 0, -1, "");
    CHECK_EQ_INT(k, 8);
    k = qlog_read(e, 64, 0, 1, "n9");
    CHECK_EQ_INT(k, 1);
    k = qlog_read(e, 64, 0, -1, "nothing");
    CHECK_EQ_INT(k, 0);

    /* Counters. */
    qlog_get_stats(&st);
    CHECK_EQ_INT(st.total - total0, 12);
    qlog_count_event(0);
    qlog_count_event(1);
    qlog_count_event(2);
    qlog_count_event(3);
    qlog_count_event(99);
    qstats_t st2;
    qlog_get_stats(&st2);
    CHECK_EQ_INT(st2.upstream_sent, st.upstream_sent + 1);
    CHECK_EQ_INT(st2.upstream_timeouts, st.upstream_timeouts + 1);
    CHECK_EQ_INT(st2.dropped_overload, st.dropped_overload + 1);
    CHECK_EQ_INT(st2.tcp_queries, st.tcp_queries + 1);

    /* Type buckets. */
    static const uint16_t types[] = {DNS_T_A, DNS_T_AAAA, DNS_T_HTTPS, DNS_T_PTR, DNS_T_SVCB, DNS_T_TXT, DNS_T_SRV, DNS_T_MX};
    qlog_get_stats(&st);
    for (int i = 0; i < 8; i++) {
        qlog_add(ip("10.0.0.1"), "t.example", types[i], QS_FORWARDED, 1);
    }
    qlog_get_stats(&st2);
    for (int i = 0; i < 8; i++) {
        CHECK_EQ_INT(st2.by_type[i], st.by_type[i] + 1);
    }
    CHECK_EQ_INT(st2.by_status[QS_FORWARDED], st.by_status[QS_FORWARDED] + 8);

    /* Long names: truncated copy, full length kept; reply time capped. */
    char longname[200];
    memset(longname, 'a', 150);
    longname[150] = 0;
    qlog_add(ip("10.0.0.1"), longname, DNS_T_A, QS_FORWARDED, 100000);
    k = qlog_read(e, 1, 0, -1, NULL);
    CHECK_EQ_INT(e[0].name_len, 150);
    CHECK_EQ_INT(strlen(e[0].name), QLOG_NAME_MAX);
    CHECK_EQ_INT(e[0].ms, 65535);
    qlog_add(ip("10.0.0.1"), NULL, 0, QS_INVALID, 0);
    k = qlog_read(e, 1, 0, -1, NULL);
    CHECK_EQ_STR(e[0].name, "");
    CHECK_EQ_INT(e[0].status, QS_INVALID);

    /* Unsynchronised clock: uptime instead of epoch. */
    plat_host_set_epoch(0);
    qlog_add(ip("10.0.0.1"), "up.example", DNS_T_A, QS_FORWARDED, 0);
    qlog_read(e, 1, 0, -1, NULL);
    CHECK_EQ_INT(e[0].t, plat_uptime_s());
    plat_host_set_epoch(1700000000);

    /* Top lists (descending), refused/invalid are not counted. */
    qlog_clear();
    CHECK_EQ_INT(qlog_read(e, 64, 0, -1, NULL), 0);
    CHECK_EQ_INT(qlog_top_domains(top, QLOG_TOP), 0);
    for (int i = 0; i < 5; i++) {
        qlog_add(ip("192.168.1.20"), "ads.example", DNS_T_A, QS_BLOCKED, 1);
    }
    for (int i = 0; i < 2; i++) {
        qlog_add(ip("192.168.1.21"), "track.example", DNS_T_A, QS_BLOCKED_USER, 1);
    }
    for (int i = 0; i < 7; i++) {
        qlog_add(ip("192.168.1.21"), "www.example", DNS_T_A, QS_CACHED, 1);
    }
    qlog_add(ip("192.168.1.22"), "mail.example", DNS_T_A, QS_FORWARDED, 1);
    qlog_add(ip("192.168.1.23"), "refused.example", DNS_T_A, QS_REFUSED, 1);
    k = qlog_top_blocked(top, QLOG_TOP);
    CHECK_EQ_INT(k, 2);
    CHECK_EQ_STR(top[0].name, "ads.example");
    CHECK_EQ_INT(top[0].count, 5);
    CHECK_EQ_STR(top[1].name, "track.example");
    k = qlog_top_domains(top, QLOG_TOP);
    CHECK_EQ_INT(k, 2);
    CHECK_EQ_STR(top[0].name, "www.example");
    CHECK_EQ_INT(top[0].count, 7);
    k = qlog_top_domains(top, 1); /* bounded output */
    CHECK_EQ_INT(k, 1);
    CHECK_EQ_STR(top[0].name, "www.example");
    k = qlog_top_clients(cl, QLOG_TOP);
    CHECK_EQ_INT(k, 4);
    CHECK_EQ_INT(cl[0].ip, ip("192.168.1.21"));
    CHECK_EQ_INT(cl[0].count, 9);
    CHECK_EQ_INT(cl[0].blocked, 2);
    CHECK_EQ_INT(cl[1].ip, ip("192.168.1.20"));
    CHECK_EQ_INT(cl[1].blocked, 5);
    k = qlog_top_clients(cl, 2);
    CHECK_EQ_INT(k, 2);
    CHECK(cl[0].count >= cl[1].count);

    /* Space-Saving: many distinct names keep the heavy hitter on top. */
    qlog_clear();
    for (int i = 0; i < 400; i++) {
        snprintf(name, sizeof(name), "u%d.example", i);
        qlog_add(ip("10.0.0.2"), name, DNS_T_A, QS_FORWARDED, 1);
        if (i % 4 == 0) {
            qlog_add(ip("10.0.0.2"), "heavy.example", DNS_T_A, QS_FORWARDED, 1);
        }
    }
    k = qlog_top_domains(top, QLOG_TOP);
    CHECK_EQ_INT(k, QLOG_TOP);
    CHECK_EQ_STR(top[0].name, "heavy.example");
    for (size_t i = 1; i < k; i++) {
        CHECK(top[i - 1].count >= top[i].count);
    }
    /* many clients: table bounded, sorted */
    for (int i = 0; i < 40; i++) {
        qlog_add(htonl(0x0A000100u + (uint32_t)i), "c.example", DNS_T_A, QS_FORWARDED, 1);
    }
    k = qlog_top_clients(cl, QLOG_TOP);
    CHECK_EQ_INT(k, QLOG_TOP);
    for (size_t i = 1; i < k; i++) {
        CHECK(cl[i - 1].count >= cl[i].count);
    }

    /* Disabled log: counters continue, entries and tops are not kept. */
    qlog_get_stats(&st);
    qlog_set_enabled(false);
    CHECK(!qlog_enabled());
    qlog_add(ip("10.0.0.3"), "private.example", DNS_T_A, QS_FORWARDED, 1);
    CHECK_EQ_INT(qlog_read(e, 64, 0, -1, NULL), 0);
    CHECK_EQ_INT(qlog_top_domains(top, QLOG_TOP), 0);
    CHECK_EQ_INT(qlog_top_clients(cl, QLOG_TOP), 0);
    qlog_get_stats(&st2);
    CHECK_EQ_INT(st2.total, st.total + 1);
    qlog_set_enabled(true);

    /* Size 0: statistics only. */
    qlog_init(0);
    qlog_add(ip("10.0.0.3"), "x.example", DNS_T_A, QS_FORWARDED, 1);
    CHECK_EQ_INT(qlog_read(e, 64, 0, -1, NULL), 0);
    CHECK_EQ_INT(qlog_top_domains(top, QLOG_TOP), 1);

    /* Histogram: 10 minute slots, oldest first, 24 h window. */
    qlog_init(16);
    uint16_t tot[QLOG_HIST_SLOTS], blk[QLOG_HIST_SLOTS];
    plat_host_advance_ms(QLOG_HIST_SLOTS * 600 * 1000LL); /* clear the window */
    qlog_get_history(tot, blk, QLOG_HIST_SLOTS);
    uint32_t sum = 0;
    for (int i = 0; i < QLOG_HIST_SLOTS; i++) {
        sum += tot[i];
    }
    CHECK_EQ_INT(sum, 0);
    qlog_add(ip("10.0.0.4"), "a.example", DNS_T_A, QS_FORWARDED, 1);
    qlog_add(ip("10.0.0.4"), "b.example", DNS_T_A, QS_BLOCKED, 1);
    plat_host_advance_ms(600 * 1000);
    qlog_add(ip("10.0.0.4"), "c.example", DNS_T_A, QS_BLOCKED_CNAME, 1);
    qlog_get_history(tot, blk, QLOG_HIST_SLOTS);
    CHECK_EQ_INT(tot[QLOG_HIST_SLOTS - 1], 1);
    CHECK_EQ_INT(blk[QLOG_HIST_SLOTS - 1], 1);
    CHECK_EQ_INT(tot[QLOG_HIST_SLOTS - 2], 2);
    CHECK_EQ_INT(blk[QLOG_HIST_SLOTS - 2], 1);
    uint16_t t3[3], b3[3];
    qlog_get_history(t3, b3, 3);
    CHECK_EQ_INT(t3[2], 1);
    CHECK_EQ_INT(t3[1], 2);
    CHECK_EQ_INT(t3[0], 0);
    /* n larger than the window is clamped */
    uint16_t tbig[QLOG_HIST_SLOTS + 10], bbig[QLOG_HIST_SLOTS + 10];
    qlog_get_history(tbig, bbig, QLOG_HIST_SLOTS + 10);
    CHECK_EQ_INT(tbig[QLOG_HIST_SLOTS - 1], 1);
    /* 3 slots later the old ones shift left */
    plat_host_advance_ms(3 * 600 * 1000);
    qlog_get_history(tot, blk, QLOG_HIST_SLOTS);
    CHECK_EQ_INT(tot[QLOG_HIST_SLOTS - 1], 0);
    CHECK_EQ_INT(tot[QLOG_HIST_SLOTS - 4], 1);
    CHECK_EQ_INT(tot[QLOG_HIST_SLOTS - 5], 2);
    /* after 24 h everything has aged out */
    plat_host_advance_ms(QLOG_HIST_SLOTS * 600 * 1000LL);
    qlog_get_history(tot, blk, QLOG_HIST_SLOTS);
    sum = 0;
    for (int i = 0; i < QLOG_HIST_SLOTS; i++) {
        sum += tot[i] + blk[i];
    }
    CHECK_EQ_INT(sum, 0);

    plat_host_set_epoch(-1);
    qlog_init(200);
}
