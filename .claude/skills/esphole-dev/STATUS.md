# EspHole status

_Update after every work session: date, what changed, what was verified, numbers._

## Current state (2026-12-18)

Full firmware feature set implemented for the C3 base profile; S3 profile compiles from the same code. **Runs on the ESP32-C3 SuperMini**: Wi-Fi client mode, SNTP and the full HTTPS list update (StevenBlack, 91,974 domains) work. DNS over the LAN not tested yet.

### Verified
- C3 build: app 0x11A990 of 0x140000 (12 % free); DRAM static ~125 KB of 321 KB. No warnings.
- S3 build: app 0x10B160 of 0x200000 (48 % free).
- `tools/run_tests.sh`: all green.
  - Host tests: 4184 checks with the real StevenBlack list, 0 failures (ASan/UBSan). Covers every eh_core module incl. dns_engine end-to-end over sockets with scripted fake upstreams, gravity A/B with flash fault injection, qlog, and all of eh_app. Real list: 91,974 domains, all found, no false positives; 200k-iteration fuzz.
  - Coverage (eh_core + eh_app): lines 95.6 %, functions 100 %, branches 82.8 % (lowest: dns_engine branches 78 %, settings/settings_json branches ~70 %).
  - API contract: 13 endpoints / 170 JSON members the UI reads are written by main/web.c (static check).
  - Web UI: 10 jsdom tests of the real index.html/app.js against the mock device (setup, login/lockout, all pages, XSS, 401, export/import).
- `tools/device_test.py` verified against eh_server (20/20 + 150-query burst) and the web mock (39/39); not yet against a board.
- Host DNS server with dig: forwarding, blocking (null/EDE 15), AAAA `::`, user deny/allow precedence, wildcard, local names + PTR, canary NXDOMAIN, bogus-priv, cache TTL decrement, TCP, truncation → TCP fallback, 0x20 case, type65, burst of 100 parallel queries with retries.
- `node --check web/app.js`.

### Verified on the board (ESP32-C3 QFN32 rev 0.4, embedded 4 MB XMC flash, MAC …:21:00)
- Flash over USB Serial/JTAG (`/dev/cu.usbmodem101`): bootloader + partition table + app, hashes verified.
- First boot without credentials: both blocklist slots reported "database corrupt" (blank flash, expected), setup AP `EspHole-2101` + DHCP 192.168.4.1, `dns: UDP/TCP DNS listening on port 53`, `web UI on port 80`, console prompt.
- Heap after start-up: 249 KB free before Wi-Fi → **89.6 KB free** after Wi-Fi/DNS/httpd.
- **List update (2026-12-18, web UI open, 7 forced full updates over two builds)**: TLS handshake peak ~40 KB, ~32 KB held afterwards, one 16.7 KB allocation per TLS record, up to ~19 KB of queued packets during flash writes. Arena 25–30 KB; **lowest free heap 36 KB in the final build** (27.6 KB before the priority fix). Download 36–45 s, compaction ~14 s. Database survives a reboot; unchanged list → "all lists up to date" in ~1 s. Updater stack headroom 4192 B.
- Stack headroom after boot (bytes): console_repl 3376, IDLE 1244, dns_udp 3880, tiT 1788, dns_tcp 1340, monitor 2628, httpd 5472, sys_evt 2284, esp_timer 3688, wifi 4560, Tmr Svc 1780.

### Not verified yet (needs the ESP32-C3 SuperMini)
- Wi-Fi stability at default TX 8.5 dBm; setup AP + captive portal; static IP ARP probe.
- DNS latency over the LAN during a list update (cache suspended ~40 s, then flash compaction ~14 s).
- Update with several sources on the device (arena detach/attach between sources is host-tested only).
- Web UI in a real browser (layout, CSP) — logic is covered by jsdom tests, rendering/CSP is not.
- ESP glue in main/ (NVS, httpd, Wi-Fi, TLS, console): only compiled; checked by `tools/device_test.py` once a board is flashed.
- Reboot during build (A/B fallback), offline behaviour, BOOT button, LED patterns, coredump/diag page.
- Long-run memory stability.
- Stack headroom after a list update / under DNS load (dns_tcp 1340 B and IDLE 1244 B are the smallest after boot).

## Known risks / limits
- C3 capacity depends on the list, the RUNS phase is the limit (measured 2026-12-19 with the host builder, 0x148000 slot, 25 KB arena): StevenBlack 91,974 = 86 % of the slot, HaGeZi Light 91,845 = 95 %, OISD small 69,408 = 68 %; StevenBlack + a second list stops at 104-106k keys (duplicates between lists count); AdGuard DNS filter alone stops at 75k, HaGeZi Multi/Pro at 87-88k (do not fit). S3 slot: HaGeZi Pro 236,690 = 99 %, AdGuard does not fit. Bigger lists → S3.
- UDP bursts on the C3: 30 simultaneous queries lose ~10 % even for cached/blocked names (cause not analysed, probably RX queue/Wi-Fi buffers); clients retransmit.
- Sort arena shrinks when heap is low; below `UPD_MIN_ARENA` (22 KB = 98 runs for StevenBlack, limit 128) the update is refused before downloading. Measured margin on the C3: 3–8 KB above that.
- Automatic update at a local hour (default 03:00, `update_hour`), see `upd_next_due`. The actual unattended 03:00 run has not been observed on the device yet (schedule verified via console `status`).
- App partition only 12 % free on C3.
- httpd: 28 of 32 URI handlers used; `LWIP_MAX_SOCKETS` 20 (estimated use ~13).
- Settings format changes reset non-Wi-Fi settings to defaults (no migration code yet; nothing released).
- No firmware OTA (4 MB flash has no room for two app slots + two DB slots); updates via USB.

## Backlog / ideas (not started)
- OTA on S3 (8 MB) profile.
- Listening on IPv6; DoT/DoH upstream (TLS memory on C3 is the constraint).
- Per-client groups / per-client blocking disable.
- Log persistence across reboot (flash wear trade-off).
- JS coverage for app.js (it is eval'd inside jsdom, so node's coverage does not see it).

## History
- 2026-12-18: core + host tests + host server; ESP app layer (config, wifi_mgr, time_sync, storage, updater, web + UI, console, monitor, app_main); C3/S3 builds; README; project skills created.
- 2026-12-18 (tests): coverage of eh_core 46.7 % → 95 % lines (new test_engine, test_gravity, test_qlog, test_edges; virtual clock, flash fault injection, fake upstreams). New component `components/eh_app` (settings, settings_json, jw, netutil, auth, upd_policy, ui_logic) moved out of main/ so it is host-tested (test_app). Web UI tests (jsdom + mock device), API contract check, `tools/device_test.py`, `tools/run_tests.sh`. Mandatory test-on-change rule added to the skills.
  Bugs found and fixed: `rules_export` left uninitialised bytes when the buffer was too small (latent); `tx_power` from JSON wrapped around when converted to uint8 before the range check; upstream port parsed with atoi (now strict 1–65535); non-array `upstreams`/`sources`, non-object source, unknown source format were silently ignored (now errors); static IP equal to the gateway was accepted.
  `.clangd`: firmware fragment gets the riscv sysroot/march, host fragment the eh_app/cJSON includes → no false IDE errors.
- 2026-12-18 (hardware): first flash of the C3 SuperMini. **Bug found on device**: `app_main` started the DNS engine (creates lwIP sockets) before `wifi_mgr_start()` (which runs `esp_netif_init()`), so lwIP asserted `tcpip_send_msg_wait_sem ... (Invalid mbox)` and the board boot-looped (~380 reboots before the fix). Fixed by starting DNS after Wi-Fi init; regression guard `tools/check_init_order.py` added to `tools/run_tests.sh` (host tests cannot see this: the host has OS sockets). Device now boots to the setup AP.
- 2026-12-18 (RAM): "not enough free RAM to build the database" on the C3 fixed. The old check wanted 72 KB TLS reserve + 16 KB arena at the same time, before the download. Now: arena attached after the TLS handshake and dropped between sources (`bldb_build_set_arena`), DNS cache lent to the updater while downloading (`cache_suspend/resume`, only on small heaps: `upd_lend_cache`), limits in `upd_policy.h` from measurements. Wi-Fi IRAM options left on (turning them off frees 19.4 KB but slows Wi-Fi; not needed).
  **Second bug found on device**: the updater ran at priority 23 for the whole update (inherited from the Wi-Fi task and kept because `s_build` was a mutex held for the whole build) and preempted the DNS task. `s_build` is now a `plat_gate` (binary semaphore); guarded by `tools/check_init_order.py`.
- 2026-12-18 (nightly update): `update_hour` (-1 any, 0-23; default 3) stored in the former `reserved8` byte, so no settings version bump: old records (0) get the default and everything else is kept. Applies to intervals >= 24 h. Missed by more than 3 h -> next night, unless lists are interval + 48 h old. Console `status` prints the clock and the next update. Flashed; settings and database survived.
- 2026-12-19 (hardware, OPEN): board "does not connect to Wi-Fi" = firmware does not boot, ROM loops on `invalid header: 0x00000000`. Embedded flash does not answer (JEDEC 000000, also after 0xAB wake and 66/99 reset); eFuses normal (flash 4M XMC, VDD_SPI_AS_GPIO=0, no encryption/secure boot). After re-entering download mode via BOOT the ID is still 000000; `write_flash` failed both with the stub (full image, 80 MHz) and with `--no-stub` (bootloader only, 40 MHz): `Serial data stream stopped`. Moved to another USB port (so really unpowered, off-time unknown): still 000000. Conclusion: embedded flash most likely dead, replace the board; cause of the failure unknown (check supply/cable/wiring before connecting a new one).
- 2026-12-19 (flash audit after the dead board): no code path found that could kill the flash chip (GPIO 8/9 only, no eFuse writes, each build erases every sector of a slot once, retries after a clean failure back off 15 min .. 4 h). The board ran from a multi-port QC charger that power-cycles its outputs when another device is plugged in: main suspect, not proven.
  **Weak spot fixed**: a database write interrupted by a crash/WDT/power loss was restarted on every boot without any delay (compaction in `updater_init`, rebuild ~20 s after boot), because the backoff was RAM-only. Now NVS `dbtries` counts writes that never finished (`job_begin`/`job_end` in updater.c) and `upd_boot_hold_s` delays the next automatic one: 1 interruption -> at once, then 15 min .. 4 h. Manual updates ignore the hold. Policy host-tested, calls guarded by `tools/check_init_order.py`; NOT run on a device. C3 app 0x11AC20 (12 % free), S3 0x10C330. All tests green (host run without the real StevenBlack list).
  Open: brownout threshold is the IDF default (C3 ~2.51 V), below the 3.0 V minimum of the embedded flash. Raising it can cause false resets on Wi-Fi peaks: decide after measuring on a new board.
- 2026-12-19 (hardware): replacement board flashed (ESP32-C3 QFN32 rev 0.4, 4 MB XMC, JEDEC 20 4016, MAC …:96:c4; it carried foreign firmware `m3200_tive` V2.3.0, full dump in `~/Embedded/board-backups/`). Firmware with the `dbtries` change boots, setup AP and web/DNS listeners start, heap 94 KB free at idle. Not yet checked: Wi-Fi join, list download, interrupted-write hold, whether the setup AP is visible over the air.
- 2026-12-19 (hardware): replacement board on the LAN: Wi-Fi join, web page, list blocking and the DNS part of `tools/device_test.py` (12/12) work; median latency cached 5.5 ms, blocked 5.8 ms, uncached 26 ms; ping 120/120. `--burst 100` fails (65/100 with one retransmission). API checks not run (no admin password).
- 2026-12-19 (web UI clean-up): style.css rewritten, index.html/app.js layout fixes on every page (spacing, aligned number columns, dark-theme badges, full-width source URLs, settings split into cards with a sticky save bar, address fields shown only when used, chart scale/hover value, phone layout for the log and the sources, scroll reset on page change). Checked in Chrome against the mock device: dark and light, no horizontal overflow at 320-1000 px. No API, settings or partition change. Flashed with `app-flash` (C3 app 0x11B630, 11 % free): Wi-Fi, admin password and blocklist database survived, the three web files served by the device match the repo, resolving and blocking work, 93 KB heap free after start-up. Pages behind the login were not looked at on the device itself (no admin password).
- 2026-12-19 (theme + login page): theme switch in the header (`data-theme` on `<html>`, `localStorage` key `eh_theme`), dark is the default and the OS preference is no longer used. Log in / setup cards centred, login errors shown under the password field instead of a toast, footer with the version always at the bottom of the window. 11 web UI tests, all green. Flashed with `app-flash` (C3 0x11B950, 11 % free; S3 0x10D060): Wi-Fi, password and database survived, served files match the repo.
- 2026-12-19 (upstream checkboxes): Settings → DNS lists built-in servers (Cloudflare, Google, Quad9 filtered/unfiltered, OpenDNS; `UPS` in app.js) as checkboxes, custom servers stay a text field, the "In use" list shows the order (= priority in `pick_upstream`) with "Make first". Locked at 3 servers, the last built-in one cannot be unchecked, a warning when there is no backup. UI only: API, settings format and engine unchanged; a stored built-in address shows up as a checkbox. **Bug fixed**: the upstream timeout field allowed 5000 ms, the firmware rejects above 4000. 12 web UI tests, `tools/run_tests.sh` green (host run without the real list, 2274 checks); layout checked in Chrome against the mock (dark/light, 320-1100 px). C3 0x11BDA0 (11 % free), S3 0x10D4C0. Flashed with `app-flash`: Wi-Fi, upstreams and database survived, served files match the repo, DNS part of `tools/device_test.py` 12/12, 98 KB heap free. The Settings page itself was not used on the device (no admin password).
- 2026-12-19 (publishing): README translated to English, the planning .docx is git-ignored (local only), board MAC addresses shortened here because the GitHub repository is public. No code change.
- 2026-12-19 (logo + lime palette): new "sinkhole" logo (four nested circles, inline SVG `#logo` in index.html, reused on the login page, same drawing in the favicon) and lime accent instead of blue in both themes; new variables `--on-solid`, `--accent-bg` (was `--blue-bg`). UI only: API, settings and engine unchanged. 2 new UI tests (logo = favicon, contrast in both themes), 14 in total, `tools/run_tests.sh` green (host run without the real list, 2274 checks). Checked in headless Chrome against the mock with the firmware CSP: login, dashboard, log, settings, blocklists at 760 px (dark and/or light), login and dashboard at 375 px. C3 0x11BE10 (11 % free), S3 0x10D520. Flashed with `app-flash`: Wi-Fi, admin password and database survived, the three served files match the repo, `doubleclick.net` -> 0.0.0.0, 98 KB heap free. `tools/device_test.py` without password 24/24. **Test bug fixed**: it searched index.html without unpacking gzip, so "references app.js" always failed on a real board (the mock does not compress). Pages behind the login were not looked at on the device (no admin password).
