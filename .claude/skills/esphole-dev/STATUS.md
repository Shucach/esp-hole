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
- C3 capacity ≈ 105k unique domains (runs phase ~12 B/domain in a 1.28 MB slot). Bigger lists → S3.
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
