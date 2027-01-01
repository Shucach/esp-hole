---
name: esphole-testing
description: How to test EspHole and the mandatory test-on-every-change workflow - tools/run_tests.sh (host C tests with ASan/UBSan, API contract, web UI tests in jsdom, C3/S3 builds), which test file covers which module, fixtures (fake upstreams, virtual clock, flash fault injection, web mock device), coverage, the host DNS server, tools/device_test.py and the on-device matrix. Use whenever code in components/, main/ or web/ is changed or added, when fixing a bug, before declaring any work done, and when verifying behaviour on the device.
---

# EspHole: testing

## 0. Mandatory rule: every change is tested (do not skip)

For **every** functional change, improvement or bug fix — however small:

1. **Before**: know which tests cover the area (table in §2). For a bug fix, first write a test that reproduces the bug and fails.
2. **Write/extend tests** for the new or changed behaviour in the matching test file: normal path, limits, error paths. New module → new test file (register it, §2). Logic that lives in ESP-only code (`main/`) and can be made portable goes into `components/eh_app` or `eh_core` so that it can be tested on the host.
3. **API / UI changes**: update `web/test/api_contract.json` (members app.js reads), `web/test/mock_device.mjs` (same JSON shape as `main/web.c`) and `web/test/ui.test.mjs`.
4. **Run the whole suite**: `tools/run_tests.sh` (sandbox disabled, timeout 600000). Everything must be green: 0 failures, no sanitizer report, no new compiler warnings in `main/`/`components/`, both firmware builds pass. `--quick` (no firmware builds) is fine while iterating, the full run is required before calling the work done.
5. **Never** weaken, delete or skip a test to make the suite pass. If the expected behaviour really changed, change the test and tell the user why.
6. Report to the user what was tested (check counts, new tests) and update the numbers in this skill and `esphole-dev/STATUS.md`.
7. Hardware-dependent behaviour (Wi-Fi, TLS heap, flash timing, LED/button) cannot be proven on the host: say so and add it to the device checklist (§6) / STATUS.md "not verified".

## 1. One command

```bash
tools/run_tests.sh                 # host tests + static checks + release tool + web UI tests + C3 & S3 builds  (~1-3 min)
tools/run_tests.sh --quick         # without firmware builds
tools/run_tests.sh --coverage      # + host/build/coverage.txt and HTML in host/build/cov/index.html
tools/run_tests.sh --device <IP> [--password PW]   # + tools/device_test.py against a flashed board
EH_HOSTS=$SCRATCH/dl/hosts tools/run_tests.sh      # + real StevenBlack list test
```

Needs `dangerouslyDisableSandbox: true` (the host tests bind fake DNS servers on 127.0.0.1, the builds need the IDF toolchain). Logs: `host/build/test-logs/*.log`; a failed step prints its log tail.

Last known results (2026-12-31): host **32619 checks** with the real list, 0 failures; API contract 14 endpoints; release tool 38 checks; web UI 24 tests; (2026-12-18) coverage of `eh_core`+`eh_app`: lines 95.6 %, functions 100 %, branches 82.8 %.

StevenBlack list for `EH_HOSTS` (network → sandbox off): `curl -sSL -o $SCRATCH/dl/hosts https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts`. Reference: 2.77 MB, 91,974 valid, 0 invalid, 6,834 ignored; runs ≈ 615 KB (45 runs, 48 KB arena); merged ≈ 443 KB.

## 2. What tests what

| Changed code | Add / extend tests in | Notes |
|---|---|---|
| `eh_core/domain.c` | `host/test_domain.c`, `test_edges.c` | parser formats, normalisation; '-' at label edges is accepted on purpose |
| `eh_core/bldb.c` | `test_bldb.c` (format, key codes with arbitrary keys in `test_codes`, versions/run limit/damage in `test_format`, real list), `test_edges.c` (IO faults, open errors, compaction errors) | |
| `eh_core/dns_msg.c` | `test_dns.c`, `test_edges.c`, fuzz in `test_dns.c` | builders/parsers, capacity limits, OPT handling |
| `eh_core/rules.c`, `dns_cache.c` | `test_dns.c`, `test_edges.c` | precedence, export, limits; cache flags/classes/stale |
| `eh_app/fw_policy.c` | `test_fw.c` | manifest format and parsing, version compare, image header, update record after a boot, self-check verdict, check schedule |
| `tools/release.py`, `main/fw_keys.h` | `tools/test_release.py` | throw-away keys: sign/verify, changed or foreign files, old sdkconfig, no private key in the repository |
| `eh_core/gravity.c` | `test_gravity.c` | A/B slots, lending a slot to a firmware image, write-locked slot, build/abort/full/runs, reboot recovery, corruption fallback, concurrent readers, fault injection |
| `eh_core/qlog.c` | `test_qlog.c` | ring, paging, filters, counters, tops, histogram (virtual clock) |
| `eh_core/dns_engine.c` | `test_engine.c` | real UDP/TCP sockets against two scripted fake upstreams |
| `components/eh_app/*` | `test_app.c` | settings defaults/validate/JSON round trip, jw, json_in (depth limit), netutil (incl. the receive budget), auth/lockout, updater policy, catalog and capacity check (`t_catalog`, `t_fit`), message for the admin (`t_alert`), button/LED logic |
| `main/web.c` JSON output | `web/test/api_contract.json` → `tools/check_api_contract.py` | static: every member the UI reads is written by the handler |
| `main/app_main.c` start-up order | `tools/check_init_order.py` (lists `NET_INIT`, `NEEDS_NET`, `NEEDS_BEFORE`; also `fw_update_boot` before `storage_init`, partition tables with three equal slots) | static: nothing opens sockets before `wifi_mgr_start()` (lwIP "Invalid mbox" boot loop found on the first flash); also that the gravity build lock is a `plat_gate`, and that no code calls `cJSON_Parse` directly |
| `web/app.js`, `web/index.html` | `web/test/ui.test.mjs` + `mock_device.mjs` | real page in jsdom against the mock |
| other `main/*.c` glue (Wi-Fi, NVS, httpd, TLS, console) | firmware build + `tools/device_test.py` + §6 | keep glue thin, move decisions to `eh_app` |

New host test file: add `test_x.c` to `TEST_SRCS` in `host/Makefile`, declare `void test_x(void);` in `host/test.h`, call it in `host/test_main.c`. New `eh_app` source: add to `SRCS_APP` in `host/Makefile` and `components/eh_app/CMakeLists.txt`.

## 3. Host test infrastructure (`host/`)

- `test.h`: `CHECK(cond)`, `CHECK_EQ_INT(a,b)`, `CHECK_EQ_STR(a,b)` — a failed check prints file:line and the run continues; the summary line is `N checks, M failures`. Built with `-fsanitize=address,undefined`: any sanitizer report is a failure.
- `test_util.c/.h`: `mk_query`, `mk_cname_resp`, `dns_ancount`, `dns_rcode`, `dns_find_answer(r,len,type,rdata,cap,&ttl)`, `dns_find_ede`.
- **Virtual clock** (`plat_host.h`): `plat_host_advance_ms(ms)` moves `plat_ms()`/uptime forward; `plat_host_set_epoch(e)` fixes `plat_epoch()` (-1 = real time). Use it for TTLs, idle timeouts, lockouts, histograms, rate-limit windows — never `sleep` for long.
- **Watchdog gap** (`plat_host.h`): `plat_host_wdt_reset()` / `plat_host_wdt_max_gap()` measure the longest real time a watched task did not feed the watchdog; see `t_tcp_slow`.
- **Flash emulation** (`slot_mem.c/.h`): RAM slot behaving like NOR (writing a non-erased byte is an error, starts filled with 0x5A). Fault injection: `slot_mem_faults(slot, write_budget, fail_erase, fail_map)` (`write_budget` = bytes until writes fail, -1 = off); `slot_mem_free`.
- **Fake upstreams** (`test_engine.c`): two UDP+TCP servers on 127.0.0.1, behaviour chosen by the query name prefix: `drop-` (never answer), `drop1-` (only upstream 0 drops), `servfail-`, `servfail1-`, `nx-`, `ttl5-`, `cname-` (→ blocked target), `cnameok-`, `big-` (1100 B), `bigtcp-` (5000 B, TCP), `slow-` (300 ms), `flaky-` (every second query dropped, starting with the first), `cnameodd-` (CNAME to an odd name below a wildcard), `spoof-` (answer from wrong id first), `wrongq-` (answer for another question), `bad-` (malformed), `hugeudp-` (oversized UDP). Add a prefix in `fake_answer()` for new upstream behaviour. Helpers: `ask`, `ask_ex`, `tcp_ask`, `a_of`, `last_status`, `cfg_reset`/`cfg_push`, `make_db`.
- **Engine hook** (host only, `#ifndef ESP_PLATFORM`): `dns_engine_test_client_ip(ip)` fakes the client address for `local_only` and fairness tests; `dns_engine_test_send_fails(n)`: the next n upstream sends fail with ENOMEM, `dns_engine_test_fail_port(port)`: all to this upstream port do. `cfg_reset()` also forgets which upstream is down: call it between tests that let one fail.
- `eh_app` tests link cJSON from `$(IDF_PATH)/components/json/cJSON` (`IDF_PATH` defaults to `~/esp/esp-idf-v5.5.7`).
- Coverage: `make -C host coverage [HOSTS=...]` (clang source-based, `xcrun llvm-cov`). Look at uncovered lines in `host/build/cov/index.html` when adding a feature: new code should be covered.

Running pieces directly: `make -C host test [HOSTS=...]`, `make -C host coverage`, `cd web && npm test`, `python3 tools/check_api_contract.py`, `python3 tools/check_init_order.py`.

## 4. Web UI tests (`web/test/`, Node ≥ 20, dev dependency jsdom only)

- `ui.test.mjs` loads the real `index.html` + `app.js` into jsdom with `fetch` routed to the mock. Covers first-run setup, login + lockout, every page, request bodies sent to the API, hostile strings rendered as text (XSS), 401 → login, export/import, logout.
- `mock_device.mjs`: in-memory device with the same JSON as `main/web.c`; `state.requests` records every call for assertions. Also a dev server for UI work without hardware: `node web/test/mock_device.mjs 8080` → http://127.0.0.1:8080, password `adminpass` (`MOCK_FRESH=1` = first-run setup).
- The mock reads the built-in lists from `components/eh_app/catalog.c` and imitates the trial of new lists: it ends at the second `/api/status` poll (the UI polls every 2 s), a URL containing `huge` does not fit.
- jsdom gaps handled in the harness: named form controls (`form.ssid`) are shimmed; `File.text()` missing → tests use Node's `File`; windows are closed in `afterEach` after in-flight requests settle.
- Pattern for a new UI feature: add the element to `index.html`, logic to `app.js`, the endpoint/fields to `mock_device.mjs` and `api_contract.json`, a test that clicks/submits and asserts both the DOM and `lastReq(ui, method, path).body`.

## 5. Host DNS server and device integration script

```bash
make -C host server
./host/build/eh_server 5354 $SCRATCH/dl/hosts 300 [upstream-ip] &      # port, list or '-', seconds
python3 tools/device_test.py 127.0.0.1 --dns-port 5354 --no-api --host-fixtures --burst 150
```

`eh_server` fixtures: `cname-target.test-blocked.example`, `||wild-blocked.example^`, deny `*.user-blocked.example`, allow `allowed.wild-blocked.example`, netinfo 192.168.1.2/24 gw .1.

`tools/device_test.py` (stdlib only): DNS (resolve, cache TTL, 0x20, canary, bogus-priv, type 65, TCP pipelining, TC→TCP, EDNS/EDE 15, malformed packets, a trickling TCP client, blocking, queries answered during 500 junk packets/s of 1400 B, own hostname, temporary deny rule round trip via API) and web API (static files, auth gate, nested JSON, stalled/trickling clients, wrong password, login, every GET endpoint against `api_contract.json`, validation errors). It writes only a temporary deny rule `eh-devtest-*.example` and removes it. Verified against `eh_server` (23/23) and the mock (`--no-dns --http-port 8080 --password adminpass`, 42/42).

Manual dig: zsh does not word-split variables — use a function `D(){ dig @127.0.0.1 -p 5354 "$@"; }`. macOS dig 9.10 does not know `HTTPS`; use `type65`.

| Query | Expect |
|---|---|
| `D example.com` | NOERROR; second query cached, TTL decreasing |
| `D doubleclick.net +ednsopt` | `0.0.0.0`, TTL 2, EDE 15 (only when the query has EDNS) |
| `D doubleclick.net AAAA` | `::` |
| user deny / allow overrides gravity | blocked / forwarded |
| `D sub.wild-blocked.example` | blocked (wildcard incl. apex) |
| `D esphole` / `esphole.lan`, `-x <ip>` | device IP / `esphole.lan.` |
| `D use-application-dns.net` | NXDOMAIN |
| `D -x 10.1.2.3` | NXDOMAIN (bogus-priv) |
| `D example.com +tcp`, `D txt google.com +bufsize=512` | TCP answer; TC=1 → TCP retry |
| `D ExAmPlE.CoM` | 0x20 case preserved |

To see "lists do not fit" on a board without waiting for them to grow: copy the project to a temporary folder, set `.size` in `main/storage.c` to e.g. 0x90000, build and `flash` that copy, `update force` in the console, then flash the normal build again. The stored database survives as long as it is smaller than the faked size.

### Firmware update on a board without a public release

Patched copy outside the repository, never the project itself: throw-away keys in `main/fw_keys.h`, `EH_FW_RELEASES_URL` = `http://<mac-ip>:8099`, `upd_url_ok` allowing that one address. A small HTTP server signs a manifest per scenario. Scenarios run on 2026-12-31: no manifest, foreign signature, changed manifest, older version, other layout, damaged image, image of another version, stalled download, good update, firmware failing its self-check, `abort()` at start, restart during the trial, list update into the freed slot, and the genuine v1.1.0 file from GitHub through TLS and its redirects (firmware built as 1.0.9; 1.1.0 cannot confirm itself, so it must be rolled back).
Keep one program on the serial port for the whole run (opening it resets the board, which ends a trial).

## 6. On-device checklist (ESP32-C3) — only after the user agreed to flash

1. `tools/run_tests.sh --device $IP --password <admin pw>` — must be all green.
2. Boot log: banner, reset reason, partitions, `gravity` slot state, Wi-Fi, SNTP, DNS/web started. No `E (` lines.
3. First boot: setup AP `EspHole-XXXX` / `esphole-setup`, captive page at 192.168.4.1, setup works.
4. List download: Lists → Update now. Watch heap (`status` console, `/api/diag`), download + build + compact time; min free heap > ~20 KB.
5. Web UI in a real browser: every page, lockout after 5 failures, export/import, rules, log Allow/Block.
6. Robustness: reboot during list build (previous DB must survive), router WAN down (serve-stale), power cycle, AP off > 5 min (recovery AP), BOOT 3 s / 10 s.
7. Long run (hours): heap min stable, no task stack < 512 B (`tasks`), `boots` counter unchanged.

Record measurements in `.claude/skills/esphole-dev/STATUS.md`.

## Maintaining this skill

Update in the same task when tests/fixtures/prefixes are added or renamed, check counts or coverage change, the runner changes, or new expected behaviours exist.
