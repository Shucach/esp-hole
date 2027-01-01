---
name: esphole-device-debug
description: Diagnose EspHole problems on a real ESP32-C3/S3 board - reading serial logs and console output, reset reasons, crash dumps, heap/stack headroom, Wi-Fi, TLS/list-update and DNS failures, LED patterns and recovery. Use when the device misbehaves, resets, cannot connect, fails to update lists, or when collecting on-device measurements.
---

# EspHole: on-device debugging

Connection, flashing and how to read the serial port from a tool call: see esphole-build. Ask the user before flashing or erasing.

## Where to look

| Source | How | Shows |
|---|---|---|
| Boot log | serial, first ~3 s | banner: version, chip rev, flash, PSRAM, **reset reason**, boot #, heap |
| Console | serial: `status`, `tasks`, `log 20`, `check <d>`, `upstream` | live state, stack headroom, recent queries |
| Web | `/api/status`, `/api/diag` (needs token) | counters, heap min/largest, tasks, coredump summary, TX power |
| Periodic log | every 10 min `monitor:` line | uptime, heap free/min/largest, DNS pending |
| Updater log | `updater:` lines | arena size, per-source bytes/valid/invalid/time, result |
| Automated check | `python3 tools/device_test.py $IP --password <pw> [--burst 100]` | DNS behaviour + every API endpoint vs `web/test/api_contract.json`; first thing to run after flashing or when something "seems broken" |

Log tags: `esphole` (boot), `config`, `storage`, `time` (SNTP), `wifi`, `dns`, `gravity`, `bldb`, `updater`, `fw` (firmware update), `web`, `monitor`, `console`.

## Reset reasons → action

- `brownout` — power: use a better 5 V supply/cable; lower TX power. Not a firmware bug.
- `task watchdog` — a task did not yield for 15 s: check which task in the panic output; long loops must call `plat_wdt_feed()/plat_yield()`.
- `panic` — crash; coredump is in the `coredump` partition. Decode: `idf.py -p PORT coredump-info` (or `coredump-debug`) with the same `build/esphole.elf`. Summary also in `/api/diag`; erase afterwards via Settings or `/api/coredump/erase`.
- `software restart` — intentional (reboot, factory reset, DNS stall watchdog `DNS task stalled`, offline > 1 h restart in wifi_mgr). Find the log line before the reset.

## Common problems

- **No Wi-Fi, no setup AP, serial repeats `invalid header: 0x00000000`**: the ROM cannot read the flash, the firmware never starts (not a Wi-Fi problem). Run `esptool --chip esp32c3 -p PORT flash_id`. Manufacturer `00`/device `0000` = the flash chip does not answer; `read_flash` then returns all zeros, which is NOT the real content. A chip reset does not power-cycle the flash: unplug USB and everything on the 5V/3V3 pins for ~30 s, check for shorts, retry `flash_id`. ID back (XMC, 4 MB) -> compare the contents with `build/`, reflash only if they differ. Still `00` -> suspect the hardware, try another board. (`0xffffffff` instead of zeros usually means blank flash -> reflash.) Seen 2026-12-19, root cause not confirmed yet.

- **Boot loop with `assert failed: tcpip_send_msg_wait_sem ... (Invalid mbox)`**: a socket was created before `esp_netif_init()` (start-up order, esphole-dev invariant 9). Decode the backtrace: `$(ls ~/.espressif/tools/riscv32-esp-elf/*/riscv32-esp-elf/bin/riscv32-esp-elf-addr2line) -pfiaC -e build/esphole.elf <addresses from "Stack memory">` — the `0x42xxxxxx`/`0x40xxxxxx` words are return addresses; the first project frame names the caller. Happened on the first flash (2026-12-18).

- **Wi-Fi does not connect / drops (SuperMini)**: antenna mismatch is typical. Try another TX power in Settings, in both directions: too much distorts on boards with a bad antenna, too little is not heard by the router. Measured 2026-12-31 at RSSI -71: with 8.5 dBm no address for minutes (reasons 2, 4, 15; also "associated" without an address), with 15 dBm 3 of 3 starts got one after 4.2 s; check `last_reason` in `/api/status` (e.g. 201 no AP found, 15/204 wrong password/handshake). Keep the board away from metal/USB hubs.
- **List update fails**:
  - `clock not synchronised` → NTP not reachable; TLS needs time.
  - `connect/TLS failed: ESP_ERR_...` → heap too low (check `heap.largest` > ~40 KB) or DNS resolution failing (the device resolves list hosts via its own upstreams).
  - `not enough free RAM …` → look at the `updater: after TLS handshake` line (free, largest block, arena; needs ≥ 22 KB arena, i.e. ≥ 60 KB free; `not enough RAM: N KB short` gives the gap and the RAM used by user rules) and `lowest free heap during download`. `alloc(16749 bytes) failed` = no room for a TLS record.
  - `too many runs` → list too large for the arena/slot; use S3.
  - Opening the serial port with pyserial resets the C3 (`rst:0x15 USB_UART_CHIP_RESET`, it drops DTR before RTS). To read a running board without a reset use `os.open(port, O_RDWR|O_NOCTTY|O_NONBLOCK)` + termios raw mode with `HUPCL` cleared and do not touch DTR/RTS (verified 2026-12-20: uptime kept over several opens).
  - `database capacity exceeded` → lists too big for the slot (C3 ≈ 165-195k domains, depends on the list).
  - `list shrank ...` / `too many invalid lines` → protection triggered; check the source URL.
  The previous database always stays active on failure.
- **`updater: N database writes in a row were interrupted by a reset or power loss`**: automatic writes are held back 15 min .. 4 h (NVS `dbtries`, cleared by the next write that ends cleanly; a manual update ignores the hold). Find out why the board resets during updates: reset reason in the banner, power supply (no QC/multi-port chargers that power-cycle their outputs), coredump.
- **Firmware update** (console `firmware`, log tag `fw`):
  - `the signature of the update information is wrong` → file not made by `tools/release.py`, or a proxy/captive portal answered instead of GitHub.
  - `the latest release has no update information` → that release has no `esphole-update.txt` (1.1.0 and older).
  - `USB only` / `supported: false` → old partition table on the board: full `idf.py flash` once.
  - `last update rolled_back X` → look at the lines before the restart: `self-check: Wi-Fi 1, DNS 0, web 0` names what failed; `reset reason: panic` = it crashed (core dump). Weak Wi-Fi that needs more than 5 minutes to connect also leads to a rollback.
  - A new build "has no effect" after `app-flash` → another slot is started, use the full `flash` (esphole-build).
- **DNS not answering**: `status` → is DNS running, `pending` count, upstream `DOWN`? `local_only` + client outside private ranges → REFUSED. Rate limit (default 1000/60 s per client) → REFUSED in log.
- **Rule refused with `no space: all allow and deny rules together …`**: limit `EH_RULES_TEXT_KB` (C3 12 KB); delete rules or use wildcards. `rules not saved (…), back to the stored ones` in the log = NVS write failed, the change was undone.
- **Some ads not blocked**: client uses DoH/DoT/VPN or a secondary public DNS from DHCP; `check <domain>` shows the decision and reason; CNAME inspection may be disabled.
- **Web UI unreachable**: only LAN/private clients are served (403 otherwise); after 5 wrong passwords login is locked for 30 s…15 min; forgotten password → console `passwd`.

## Recovery

- BOOT 3 s → setup AP `EspHole-XXXX` (password `esphole-setup`, or `CONFIG_EH_SETUP_AP_PASSWORD`), UI at 192.168.4.1.
- BOOT 10 s / `factory_reset YES` → erase settings, Wi-Fi, password, rules, blocklists.
- ROM download mode (hold BOOT, tap RESET) always allows reflashing over USB.

## LED (C3, GPIO8 active low)

1 short flash / 3 s = running; double flash = no Wi-Fi; fast blink = setup AP only; solid while BOOT held ≥ 3 s; flicker ≥ 8 s (factory reset at 10 s).

## Turning a device bug into a test

Once the cause is found, reproduce it on the host before fixing (esphole-testing §0): DNS/upstream behaviour → `host/test_engine.c` (fake-upstream prefix), flash/A-B → `test_gravity.c` with `slot_mem_faults`, settings/auth/updater/button decisions → `test_app.c`, API/UI → `web/test/`. Only ESP-glue bugs (Wi-Fi, NVS, TLS heap) stay device-only — add a check to `tools/device_test.py` if it can be observed over the network.

## History after the fact (board was used elsewhere)

RAM state (query log, counters, uptime) is lost with power; read `status`, `tasks`, `log 50` first, without a reset. Flash keeps more: `esptool read_flash 0x9000 0x6000` (resets the board, read only). NVS is a log, so erased entries still show old values of `boots`, `dbtries` and `srcmeta` (`checked_at`, `error`) in write order. The dump contains the Wi-Fi password and the admin hash: never print those keys, delete the dump afterwards. The Mac side of the timeline: `log show --predicate 'process == "kernel" AND eventMessage CONTAINS "USB JTAG"'` gives the plug/unplug times.

## Recording measurements

Put measured numbers (heap min during update, update/compaction durations, query latency, uptime without resets) into `.claude/skills/esphole-dev/STATUS.md`.

## Maintaining this skill

Add every newly diagnosed failure mode with its symptom and fix; update when log tags, console commands, diag fields or recovery steps change.
