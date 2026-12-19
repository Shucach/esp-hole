---
name: esphole-dev
description: Architecture map, invariants and step-by-step recipes for changing the EspHole firmware (ESP32 DNS ad blocker) - adding settings, API endpoints, web UI, console commands, Kconfig limits, blocklist/DNS features - including the tests every change must add and run. Use before planning or writing any change in components/, main/ or web/, and read STATUS.md in this folder for the current state and known gaps.
---

# EspHole: development guide

Read `STATUS.md` (same folder) first: what is verified, what is not, open risks, ideas backlog.
Plan source: `ESP32_Mini_DNS_AdBlock_Plan_C3_S3.docx` (project root, local only, git-ignored). User docs: `README.md` (English).

## Working rules (from the user)

- Chat with the user in **Ukrainian**; code comments, commit messages, skills in English.
- **Commits**: only when the user asks for one (or says "так" to the question). Then commit directly to the current branch with a short one-line message in English (no task number, no `Co-Authored-By` or other Claude attribution), as the user's git identity. **Never push** as part of it: push only on a separate explicit request. Check `git status`/`git diff --stat` first: no secrets, build output or `node_modules`.
- Ask before flashing a board or erasing flash.
- No stubs/pseudocode: every change is built for C3 **and** S3, and behaviour is verified (host tests, host server or device). Don't claim hardware capabilities that aren't verified.
- **Tests on every change (mandatory)**: each functional change, improvement or bug fix adds or extends tests for the changed behaviour (bug fix → a test that reproduced the bug), then `tools/run_tests.sh` must be fully green before the work is called done. Never weaken or delete a test to get green; if behaviour changed on purpose, change the test and tell the user. Details, file map and fixtures: **esphole-testing** skill (§0, §2).
- Keep skills current: after a change that affects build, tests, architecture, budgets or status, update the relevant `.claude/skills/esphole-*/` file in the same task.

## Module map

| Area | Files | Notes |
|---|---|---|
| Platform abstraction | `components/eh_core/include/plat.h`, `plat_esp.c`, `host/plat_host.c` | time, rand, mutex, tasks, WDT, CRC32, logging. Core code must use only this + libc + lwIP sockets |
| Limits | `eh_limits.h`, `components/eh_core/Kconfig` | Kconfig on device, defaults for host |
| Domain handling | `domain.h/.c` | normalisation, reversed-label keys (`ads.example.com`→`com.example.ads`, wildcard = trailing `.`), streaming list parser (hosts/domains/adblock) |
| Blocklist DB | `bldb.h/.c` | on-flash format v2: front-coded 64-key blocks, runs → k-way merge; header written last with CRC; lookup from mmap, zero RAM |
| A/B slots | `gravity.h/.c` | picks highest valid generation, build in inactive slot, commit → activate → compact into other slot |
| DNS wire format | `dns_msg.h/.c` | strict query parser, reply builders, EDNS/EDE, name reader (backward pointers only) |
| DNS server | `dns_engine.h/.c` | UDP task (select loop, pending table, retries/failover, upstream health, serve-stale, rate limit, local answers, CNAME inspection), TCP task (3 connections read in parallel, queries answered one by one, a deadline for every transfer) |
| Cache | `dns_cache.h/.c` | 3 slot classes, LRU, key includes EDNS/DO/CD, internal mutex |
| Rules | `rules.h/.c` | allow/deny keys sorted in one packed buffer per list; limits `EH_RULES_MAX` per list and `EH_RULES_TEXT_MAX` for both; most specific wins, tie → allow |
| Log/stats | `qlog.h/.c` | ring buffer, per-status/type counters, 24 h histogram, Space-Saving tops |
| Portable app logic | `components/eh_app/` | host-tested (`host/test_app.c`): `settings.h/.c` (eh_settings_t, defaults, validation), `settings_json.c` (settings ⇄ JSON, sources), `jw.c` (streaming JSON writer with sink), `json_in.c` (depth-limited JSON parsing of request bodies), `netutil.c` (IP/upstream parse/format, LAN checks, receive with a waiting budget per client), `auth.c` (sessions, login lockout), `upd_policy.c` (updater decisions: URL checks, change detection, backoff, arena, schedule), `ui_logic.c` (BOOT button, LED patterns, DNS stall) |
| Settings storage | `main/config.h/.c` | NVS `eh` namespace: `cfg` blob (eh_settings_t from `settings.h`), Wi-Fi, admin PBKDF2, srcmeta; rules in NVS partition `rules`; `config_validate` = own IP/gw + `settings_validate` |
| Wi-Fi | `main/wifi_mgr.c` | STA backoff, setup/recovery AP, static IP with ARP probe, TX power, supervisor tick |
| Time | `main/time_sync.c` | SNTP; TLS needs synced time (MBEDTLS_HAVE_TIME_DATE) |
| Flash slots | `main/storage.c` | partitions `bl_a`/`bl_b` (subtype 0x40) as bldb slots |
| Updater | `main/updater.c` | HTTPS download → parser → bldb builder; decisions in `upd_policy`; on-demand task |
| Web | `main/web.c`, `web/*` | esp_http_server glue: `jw_*` over an httpd sink, `auth_*` sessions, LAN-only gate (`net_client_is_lan4/6`), gzipped static UI |
| Tests | `host/`, `web/test/`, `tools/` | `tools/run_tests.sh` runs everything; see esphole-testing |
| Console | `main/console.c` | esp_console REPL over USB Serial/JTAG |
| Supervisor | `main/monitor.c` | LED, BOOT button (`ui_logic`), DNS heartbeat watchdog, wifi_mgr_tick, updater_tick, heap log |
| Boot | `main/app_main.c` | init order: config → rules → cache/qlog → storage/gravity → config_apply → DNS → Wi-Fi → web → console → updater → monitor |

Tasks / stacks / priorities: `dns_udp` 6144 p6, `dns_tcp` 4096 p5, `httpd` 6144 p4, `monitor` 3072 p4, `console` 4096, `updater` 8192 p3 (on demand). Check headroom with console `tasks`.

## Invariants (do not break)

1. **DNS hot path**: no malloc per query (pending table + inline buffers; heap only as overflow fallback), no blocking calls besides `select`, mutexes held briefly. Blocklist lookups never allocate.
2. **Flash**: never write the active slot; header (with CRC) is written last; write flash only when content changes (conditional GET, settings compare). Changing the bldb format → bump `BLDB_VERSION` (old DBs are rejected and rebuilt at the next update).
3. **Settings**: `eh_settings_t` layout change → bump `EH_SETTINGS_VERSION` in `components/eh_app/include/settings.h`. On mismatch the device loads defaults (Wi-Fi, admin password and rules survive, everything else is lost) — prefer using `reserved` fields or write a migration in `config_init` for released versions. Every field must be checked in `settings_validate`.
4. **Upstream loop prevention**: upstream must not be the device's own IP or the gateway (`config_validate`).
5. **Security**: every `/api/*` handler starts with `GATE(req)` except auth/login/logout and setup (setup only while no admin password). LAN-only check for everything. JSON output only through `jw_*` (escapes `<`, `>`, controls). UI renders data only via `textContent`/`el()`; CSP forbids inline `<script>` and `style=` attributes (setting `el.style.x` from JS is fine). Never log or export passwords. Request bodies are parsed only with `json_parse_body()` (depth limit; cJSON is recursive and overflows the httpd stack), enforced by `tools/check_init_order.py`. Outbound traffic only to upstream DNS, NTP and list URLs (https only, generic UA `EspHole/1.0`). No telemetry.
6. **Stack use**: `eh_settings_t`, srcmeta arrays, big buffers → `malloc` inside handlers/tasks, not on the stack.
7. **Portability**: `components/eh_core` and `components/eh_app` must keep compiling on the host (`make -C host test`). ESP-only code goes to `main/` or `plat_esp.c`; keep it thin glue and put decisions (parsing, validation, policies, state machines) into `eh_app` so they are host-testable.
8. **Watchdog**: long loops in core call `plat_wdt_feed()` / `plat_yield()` (see bldb build/compact). Socket waits of a watched task need an absolute deadline for the whole transfer and feed meanwhile (`tcp_wait` / `io_full` in dns_engine.c): `SO_RCVTIMEO` alone lets a client trickle bytes forever. The same for the single httpd task: all its receives go through `sess_recv` (web.c) with a budget per connection, handlers never retry a failed `httpd_req_recv`.
9. **Start-up order** (`main/app_main.c`): config/rules/cache/qlog/storage/config_apply → `wifi_mgr_start()` (runs `esp_netif_init()` + default event loop) → only then anything that opens sockets or registers events (`dns_engine_start`, `web_start`, `console_start`, `updater_init`, `monitor_start`). A socket before `esp_netif_init()` asserts "Invalid mbox" in lwIP and boot-loops the device. Enforced by `tools/check_init_order.py` (part of run_tests.sh) — update its lists when adding a start-up call.
10. **Update memory (C3)**: handshake, sort arena and DNS cache do not fit together. Order: `cache_suspend` → handshake → arena attach → stream → arena detach (per source) → `cache_resume` → commit/compact. Limits and their measurements live in `upd_policy.h`; keep the lowest free heap during an update above ~20 KB. User rules stay in RAM during an update: raising `EH_RULES_TEXT_KB` on the C3 needs the C3 profile test in `test_app.c` (`t_upd`) to stay green. It also must not exceed 24: NVS holds the old and the new copy during a save.
11. **Long-held locks** (whole build) use `plat_gate_new()`, not `plat_mutex_new()`: FreeRTOS keeps an inherited priority until all mutexes are released.

## Recipes

**New setting**
1. Field in `eh_settings_t` (`components/eh_app/include/settings.h`) or `dns_engine_cfg_t` (`dns_engine.h`, if the DNS engine uses it); bump `EH_SETTINGS_VERSION`.
2. Default in `settings_defaults` / `dns_engine_default_config`; check in `settings_validate`; apply in `config_apply` (or the engine reads it from its config).
3. `components/eh_app/settings_json.c`: `settings_write_json` (output) and `settings_from_json` (input, type + range check, error message). Export/import use the same functions automatically.
4. `web/index.html`: an input with `name="<json key>"` inside `#f-settings` — `app.js` maps fields by name (checkbox → bool, number → Number; `upstreams` = array built from the `#ups-list` checkboxes + the custom textarea, see `UPS`/`setUps` in app.js). Keep the input `min`/`max` equal to `settings_validate`.
5. Tests: `host/test_app.c` (default, validation limits, JSON round trip, wrong type/range errors); add the key to `GET /api/settings` in `web/test/api_contract.json` and to the mock's `settings`; `ui.test.mjs` settings test checks the form posts every contract key.
6. `tools/run_tests.sh` green.

**New API endpoint**: handler `static esp_err_t h_x(httpd_req_t *req)` → `GATE(req)` → `read_json(req, max)` for input → `jw_begin/jw_*/jw_end` or `send_json_msg`. Add to `routes[]` in `web_start` **before** `"/*"`. `max_uri_handlers` is 32 (28 used) — raise it when adding more. Logic beyond glue → `eh_app` + `test_app.c`. Add the endpoint and the members the UI reads to `web/test/api_contract.json`, implement it in `web/test/mock_device.mjs`, add a UI test if app.js uses it, a check in `tools/device_test.py` if it is safe to call on a live device. Document in README API table.

**New console command**: function `cmd_x(int argc, char **argv)` + entry in `cmds[]` in `console_start`; document in README.

**New resource limit**: `components/eh_core/Kconfig` entry → mapping + host default in `eh_limits.h` → per-target values in `sdkconfig.defaults.esp32c3/.esp32s3` → regenerate sdkconfig (see esphole-build).

**DNS behaviour change**: implement in `dns_engine.c`/`dns_msg.c`, add host tests (`test_engine.c` end-to-end through sockets — add a fake-upstream prefix if needed; `test_dns.c`/`test_edges.c` for wire format), add a check to `tools/device_test.py`, run `tools/run_tests.sh`, then on device.

**Web UI change**: colours only through the CSS variables, defined twice in `style.css` (dark = `:root`, light = `:root[data-theme=light]`). Brand colour is lime: `--solid` is a light fill, so text on it is `--on-solid` (dark), never white; `--accent` is for text and links. The logo (four circles) is drawn once as `#logo` in the header of `index.html` and reused with `<use>`; the favicon data URI repeats the same circles. A UI test checks that they match and that the contrast holds in both themes. `web/index.html` + `app.js`; test in `web/test/ui.test.mjs` (DOM + request body); try it by hand with `node web/test/mock_device.mjs 8080`. Look at it in dark and light and at 320-1000 px wide (same-origin iframes of different widths work well); jsdom does not see layout. Below 900 px the sources table and below 640 px the log table turn into grids: a new column needs a class and a grid position in `style.css`.

**Blocklist format/parser change**: `domain.c` parser + `test_domain.c`; real-list test via `HOSTS=`; keep "no false positives" exact matching.

## Code style

C gnu11/gnu17, 4-space indent, ~120 columns, braces always, `snprintf`/`strlcpy`, English comments explaining *why*. Builds clean with `-Wall -Wextra` (`-Wformat-truncation` intentionally disabled in `updater.c` and `web.c` for status messages). JS: vanilla, no runtime dependencies (jsdom is a test-only dev dependency in `web/package.json`; `web/node_modules` is not embedded — only `index.html`, `app.js`, `style.css` are).

## Maintaining this skill

Update the module map, invariants and recipes when architecture changes; update `STATUS.md` after every work session (what changed, what was verified, measurements, new risks).
