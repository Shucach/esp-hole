/*
 * console.c - serial console (USB Serial/JTAG) for provisioning and recovery
 * without Wi-Fi: idf.py monitor, then type "help".
 */
#include "auth.h"
#include "console.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "dns_cache.h"
#include "dns_engine.h"
#include "esp_app_desc.h"
#include "esp_console.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "fw_update.h"
#include "gravity.h"
#include "plat.h"
#include "qlog.h"
#include "netutil.h"
#include "rules.h"
#include "updater.h"
#include "wifi_mgr.h"

static const char *TAG = "console";

static const char *ipstr(uint32_t ip, char *b)
{
    return inet_ntop(AF_INET, &ip, b, 16);
}

static int cmd_status(int argc, char **argv)
{
    wifi_status_t w;
    wifi_mgr_get_status(&w);
    char a[16], b[16];
    printf("uptime      %u s\n", (unsigned)plat_uptime_s());
    printf("wifi        %s \"%s\" ip %s gw %s rssi %d ch %u%s%s\n", w.connected ? "connected" : "OFFLINE", w.ssid,
           ipstr(w.ip, a), ipstr(w.gw, b), w.rssi, w.channel, w.static_ip ? " (static)" : "",
           w.ap_active ? " [setup AP on]" : "");
    gravity_info_t g;
    gravity_get_info(&g);
    printf("blocklist   %s: %u domains, %u/%u KB, gen %u, slot %c%s\n", g.valid ? "valid" : "NONE",
           (unsigned)g.nkeys, (unsigned)(g.bytes / 1024), (unsigned)(g.capacity / 1024), (unsigned)g.generation,
           g.slot == 0 ? 'A' : g.slot == 1 ? 'B' : '-', g.kind == 1 ? " (unmerged)" : "");
    uint32_t pause = 0;
    bool on = dns_engine_blocking(&pause);
    printf("blocking    %s", on ? "enabled" : "DISABLED");
    if (!on && pause) {
        printf(" (%u s left)", (unsigned)pause);
    }
    printf(", rules allow %u deny %u\n", (unsigned)rules_count(RULES_ALLOW), (unsigned)rules_count(RULES_DENY));
    qstats_t q;
    qlog_get_stats(&q);
    uint32_t blocked = q.by_status[QS_BLOCKED] + q.by_status[QS_BLOCKED_USER] + q.by_status[QS_BLOCKED_CNAME];
    printf("queries     %u total, %u blocked, %u cached, %u forwarded, %u servfail\n", (unsigned)q.total,
           (unsigned)blocked, (unsigned)q.by_status[QS_CACHED], (unsigned)q.by_status[QS_FORWARDED],
           (unsigned)q.by_status[QS_SERVFAIL]);
    dns_upstream_stat_t up[EH_DNS_MAX_UPSTREAMS];
    dns_engine_upstream_stats(up);
    for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
        if (up[i].ip) {
            printf("upstream %d  %s:%u sent %u ok %u timeouts %u rtt %u ms%s\n", i + 1, ipstr(up[i].ip, a),
                   up[i].port, (unsigned)up[i].sent, (unsigned)up[i].answered, (unsigned)up[i].timeouts,
                   (unsigned)up[i].rtt_ms, up[i].down ? " DOWN" : "");
        }
    }
    updater_status_t us;
    updater_get_status(&us);
    printf("updater     %s; last: %s\n", us.running ? "running" : "idle", us.result[0] ? us.result : "-");
    time_t tnow = time(NULL), tnext = (time_t)us.next_run;
    struct tm tm;
    char tb[2][24] = {"-", "-"};
    if (plat_epoch()) {
        strftime(tb[0], sizeof(tb[0]), "%Y-%m-%d %H:%M:%S", localtime_r(&tnow, &tm));
    }
    if (us.next_run) {
        strftime(tb[1], sizeof(tb[1]), "%Y-%m-%d %H:%M:%S", localtime_r(&tnext, &tm));
    }
    printf("time        %s; next update %s\n", tb[0], tb[1]);
    if (us.alert.kind == UPD_ALERT_FULL) {
        printf("ATTENTION   the blocklists do not fit any more (%s), the old database stays in use: "
               "switch a list off\n", us.alert.list);
    } else if (us.alert.kind == UPD_ALERT_DROPPED) {
        printf("ATTENTION   switched off, did not fit: %s\n", us.alert.list);
    }
    printf("heap        free %u, min %u, largest %u\n", (unsigned)esp_get_free_heap_size(),
           (unsigned)esp_get_minimum_free_heap_size(),
           (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_8BIT));
    return 0;
}

static int cmd_wifi(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: wifi <ssid> [password]\n");
        return 1;
    }
    esp_err_t r = wifi_mgr_set_credentials(argv[1], argc > 2 ? argv[2] : "");
    printf("%s\n", r == ESP_OK ? "saved, connecting..." : "invalid (ssid 1-32, password 8-64 chars or empty)");
    return r == ESP_OK ? 0 : 1;
}

static int cmd_passwd(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: passwd <new admin password (8-64 chars)>\n");
        return 1;
    }
    esp_err_t r = config_admin_set(argv[1]);
    if (r == ESP_OK) { /* everybody has to log in again, and may */
        auth_session_drop_all();
        auth_login_reset();
    }
    printf("%s\n", r == ESP_OK ? "admin password set" : "failed (8-64 chars)");
    return r == ESP_OK ? 0 : 1;
}

static int cmd_update(int argc, char **argv)
{
    bool force = argc > 1 && strcmp(argv[1], "force") == 0;
    printf("%s\n", updater_trigger(force) ? "update started (see log)" : "update already running");
    return 0;
}

static int cmd_block(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: block on | off | pause <seconds>\n");
        return 1;
    }
    if (strcmp(argv[1], "on") == 0) {
        dns_engine_set_blocking(true, 0);
    } else if (strcmp(argv[1], "off") == 0) {
        dns_engine_set_blocking(false, 0);
    } else if (strcmp(argv[1], "pause") == 0 && argc > 2) {
        dns_engine_set_blocking(false, (uint32_t)atoi(argv[2]));
    } else {
        return 1;
    }
    return 0;
}

static int cmd_check(int argc, char **argv)
{
    if (argc < 2) {
        printf("usage: check <domain>\n");
        return 1;
    }
    char why[96];
    qstatus_t s = dns_engine_check(argv[1], why, sizeof(why));
    printf("%s: %s (%s)\n", argv[1], qstatus_name(s), why);
    return 0;
}

static int cmd_log(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 15;
    if (n < 1 || n > 50) {
        n = 15;
    }
    qlog_entry_t *e = malloc(sizeof(qlog_entry_t) * (size_t)n);
    if (!e) {
        return 1;
    }
    size_t k = qlog_read(e, (size_t)n, 0, -1, NULL);
    char a[16], tb[12];
    for (size_t i = 0; i < k; i++) {
        printf("%-15s %-6s %-14s %4u ms  %s\n", ipstr(e[i].client, a), dns_type_name(e[i].qtype, tb),
               qstatus_name((qstatus_t)e[i].status), e[i].ms, e[i].name);
    }
    free(e);
    return 0;
}

static int cmd_upstream(int argc, char **argv)
{
    eh_settings_t *s = malloc(sizeof(*s));
    if (!s) {
        return 1;
    }
    config_get(s);
    if (argc < 2) {
        char a[16];
        for (int i = 0; i < EH_DNS_MAX_UPSTREAMS; i++) {
            if (s->dns.upstream[i].ip) {
                printf("%d: %s:%u\n", i + 1, ipstr(s->dns.upstream[i].ip, a), s->dns.upstream[i].port);
            }
        }
        free(s);
        return 0;
    }
    memset(s->dns.upstream, 0, sizeof(s->dns.upstream));
    for (int i = 1; i < argc && i <= EH_DNS_MAX_UPSTREAMS; i++) {
        if (!net_parse_upstream(argv[i], &s->dns.upstream[i - 1])) {
            printf("invalid upstream (IPv4[:port]): %s\n", argv[i]);
            free(s);
            return 1;
        }
    }
    char err[160];
    esp_err_t r = config_set(s, err, sizeof(err));
    printf("%s\n", r == ESP_OK ? "saved" : err);
    free(s);
    return r == ESP_OK ? 0 : 1;
}

static int cmd_rule(int argc, char **argv)
{
    if (argc < 3 || (strcmp(argv[1], "add") && strcmp(argv[1], "del"))) {
        printf("usage: %s add|del <domain or *.domain>\n", argv[0]);
        return 1;
    }
    rules_list_t l = strcmp(argv[0], "allow") == 0 ? RULES_ALLOW : RULES_DENY;
    bool add = strcmp(argv[1], "add") == 0;
    int r = add ? rules_add(l, argv[2], strlen(argv[2])) : rules_remove(l, argv[2], strlen(argv[2]));
    if (r >= 0 && config_rules_save() != ESP_OK) {
        printf("could not save rules to flash, change undone\n");
        return 1;
    }
    printf("%s\n", add ? rules_result_str(r) : r == 0 ? "removed" : "invalid / not found");
    return r < 0;
}

static int cmd_firmware(int argc, char **argv)
{
    fw_status_t st;
    fw_update_get_status(&st);
    char err[96];
    const char *op = argc > 1 ? argv[1] : "";
    if (strcmp(op, "check") == 0) {
        printf("%s\n", fw_update_check(err, sizeof(err)) ? "checking (see log)" : err);
        return 0;
    }
    if (strcmp(op, "install") == 0) {
        printf("%s\n", fw_update_install(st.available, err, sizeof(err)) ? "installing (see log)" : err);
        return 0;
    }
    if (strcmp(op, "prerelease") == 0 && argc > 2 && (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "off") == 0)) {
        printf("%s\n", fw_update_set_pre(argv[2][1] == 'n', err, sizeof(err)) ? "saved, look for updates with: firmware check" : err);
        return 0;
    }
    static const char *const names[] = {"idle", "checking", "downloading", "restarting", "on trial"};
    printf("running     %s, %s\n", esp_app_get_description()->version, names[st.state]);
    printf("available   %s%s%s\n", st.available[0] ? st.available : "-", st.available_pre ? " (pre-release)" : "",
           st.needs_usb ? " (USB only)" : "");
    printf("prereleases %s\n", st.allow_pre ? "on" : "off");
    printf("last check  %s\n", st.result[0] ? st.result : "-");
    printf("last update %s %s\n", fw_rec_name(st.rec.state), st.rec.version);
    printf("usage: firmware [check|install|prerelease on|off]\n");
    return 0;
}

static int cmd_reboot(int argc, char **argv)
{
    if (fw_update_pending() && (argc < 2 || strcmp(argv[1], "force"))) {
        printf("new firmware is being tested, a restart now brings the old one back. Wait a minute, "
               "or type: reboot force\n");
        return 1;
    }
    printf("rebooting...\n");
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_restart();
    return 0;
}

static int cmd_factory_reset(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "YES") != 0) {
        printf("erases Wi-Fi, password, settings, rules and blocklists. Type: factory_reset YES\n");
        return 1;
    }
    config_factory_reset();
    vTaskDelay(pdMS_TO_TICKS(200));
    esp_restart();
    return 0;
}

static int cmd_tasks(int argc, char **argv)
{
#if CONFIG_FREERTOS_USE_TRACE_FACILITY
    UBaseType_t n = uxTaskGetNumberOfTasks();
    TaskStatus_t *t = malloc(sizeof(TaskStatus_t) * n);
    if (!t) {
        return 1;
    }
    n = uxTaskGetSystemState(t, n, NULL);
    printf("%-16s prio  min-free-stack\n", "task");
    for (UBaseType_t i = 0; i < n; i++) {
        printf("%-16s %4u  %u\n", t[i].pcTaskName, (unsigned)t[i].uxCurrentPriority,
               (unsigned)t[i].usStackHighWaterMark);
    }
    free(t);
#endif
    return 0;
}

static int cmd_flush(int argc, char **argv)
{
    cache_flush();
    printf("DNS cache flushed\n");
    return 0;
}

void console_start(void)
{
    esp_console_repl_t *repl = NULL;
    esp_console_repl_config_t rc = ESP_CONSOLE_REPL_CONFIG_DEFAULT();
    rc.prompt = "esphole>";
    rc.max_cmdline_length = 160;
    rc.task_stack_size = 4096;
    esp_err_t r;
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    esp_console_dev_usb_serial_jtag_config_t dc = ESP_CONSOLE_DEV_USB_SERIAL_JTAG_CONFIG_DEFAULT();
    r = esp_console_new_repl_usb_serial_jtag(&dc, &rc, &repl);
#else
    esp_console_dev_uart_config_t dc = ESP_CONSOLE_DEV_UART_CONFIG_DEFAULT();
    r = esp_console_new_repl_uart(&dc, &rc, &repl);
#endif
    if (r != ESP_OK) {
        ESP_LOGW(TAG, "console not available: %s", esp_err_to_name(r));
        return;
    }
    const esp_console_cmd_t cmds[] = {
        {.command = "status", .help = "Show device, Wi-Fi, DNS and blocklist status", .func = cmd_status},
        {.command = "wifi", .help = "wifi <ssid> [password] - set Wi-Fi credentials", .func = cmd_wifi},
        {.command = "passwd", .help = "passwd <password> - set the web admin password", .func = cmd_passwd},
        {.command = "update", .help = "update [force] - download blocklists now", .func = cmd_update},
        {.command = "firmware", .help = "firmware [check|install|prerelease on|off] - update the firmware", .func = cmd_firmware},
        {.command = "block", .help = "block on|off|pause <s>", .func = cmd_block},
        {.command = "check", .help = "check <domain> - would it be blocked?", .func = cmd_check},
        {.command = "log", .help = "log [n] - last DNS queries", .func = cmd_log},
        {.command = "upstream", .help = "upstream [ip [ip [ip]]] - show/set upstream DNS", .func = cmd_upstream},
        {.command = "allow", .help = "allow add|del <domain> - whitelist", .func = cmd_rule},
        {.command = "deny", .help = "deny add|del <domain> - blacklist", .func = cmd_rule},
        {.command = "flush", .help = "flush the DNS cache", .func = cmd_flush},
        {.command = "tasks", .help = "task list with stack headroom", .func = cmd_tasks},
        {.command = "reboot", .help = "restart the device", .func = cmd_reboot},
        {.command = "factory_reset", .help = "factory_reset YES - erase everything", .func = cmd_factory_reset},
    };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        esp_console_cmd_register(&cmds[i]);
    }
    esp_console_register_help_command();
    esp_console_start_repl(repl);
}
