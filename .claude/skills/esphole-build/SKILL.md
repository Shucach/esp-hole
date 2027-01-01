---
name: esphole-build
description: Build, size-check, flash and monitor the EspHole firmware (ESP32-C3 SuperMini base profile, ESP32-S3 extended profile) with ESP-IDF v5.5 on this Mac. Use before any idf.py command, when changing sdkconfig.defaults, partitions, Kconfig, CMake or embedded web assets, or when a build/flash fails.
---

# EspHole: build & flash

## Environment (this machine)

- ESP-IDF v5.5.7 at `~/esp/esp-idf-v5.5.7`, tools in `~/.espressif`, Python 3.13 from Homebrew.
- `export.sh` fails under zsh → always run idf.py through **bash**:

```bash
bash -c 'export PATH=/opt/homebrew/opt/python@3.13/libexec/bin:$PATH; . ~/esp/esp-idf-v5.5.7/export.sh >/dev/null 2>&1; cd /Users/ivh/Embedded/esp-hole && idf.py build'
```

- Builds/flashes need `dangerouslyDisableSandbox: true` (ESP-IDF writes into `~/.espressif`, serial ports and network are blocked in the sandbox). Use timeout 600000 for full builds.
- Redirect output to a log in the scratchpad and grep it; full idf.py output is huge:
  `... idf.py build > $SCRATCH/build.log 2>&1; grep -E "(error|warning):" $SCRATCH/build.log | grep -v .espressif | sort -u; grep "binary size" $SCRATCH/build.log`

## Targets

| Profile | Command | Build dir | sdkconfig |
|---|---|---|---|
| C3 (base) | `idf.py set-target esp32c3` once, then `idf.py build` | `build/` | `sdkconfig` |
| S3 (extended) | `idf.py -B build-s3 -D SDKCONFIG=build-s3/sdkconfig -D IDF_TARGET=esp32s3 build` | `build-s3/` | `build-s3/sdkconfig` |

After ANY firmware change build **both** profiles (C3 is the one that runs out of room first; S3 catches `#if CONFIG_...` mistakes for other limits/GPIOs).

## Config files

- `sdkconfig.defaults` (common) + `sdkconfig.defaults.esp32c3` / `.esp32s3` (flash size, partition CSV, CPU freq, console, EH_* limits, LED/button GPIOs).
- Wi-Fi receive buffers `CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM=32` go together with `EH_DNS_UDP_QUEUE_KB` (byte limit of the DNS socket queue). Do not raise the buffers or drop the limit without repeating the flood-during-update measurement (esphole-dev STATUS.md, Known risks).
- `sdkconfig` is GENERATED. After editing defaults: `rm sdkconfig build-s3/sdkconfig` and rebuild, otherwise old values stay. Verify with `grep CONFIG_X sdkconfig`.
- Unknown Kconfig symbols only produce a `warning: unknown kconfig symbol` line — check for it after editing defaults (symbols get renamed between IDF versions).
- Project Kconfig: `components/eh_core/Kconfig` (resource limits, mapped in `eh_limits.h` with host defaults) and `main/Kconfig.projbuild` (board GPIOs, setup AP password, default TX power, PBKDF2 iterations).

## Budgets to check after every build

- C3 slot = 0x140000 (1.25 MB). Last known (1.2.0): 0x110E60 used, **15 % free** (S3: 0x103CE0 of 0x290000, 60 % free). The slot size can never grow on devices in the field (see Partition tables): an image above 0x140000 cannot be installed over the air. Already trimmed in `sdkconfig.defaults` (enterprise Wi-Fi, TLS server, unused curves, assert texts: 84 KB). Below ~5 % free the next steps are, measured 2026-12-20 as 116 KB together: cert bundle → common subset (some list hosts may fail), `LWIP_IPV6=n`, nano printf (`%lld` in `jw.c`/`updater.c` breaks, rewrite first). The slots cannot be rebalanced, firmware and database share them.
- DRAM: `idf.py size` → DRAM used (last known ~125 KB of 321 KB on C3). The runtime needs ~60 KB for Wi-Fi/lwIP plus ~40–70 KB for TLS during list updates plus up to 64 KB sort arena.
- `idf.py size-components` shows which archive grew.

## Partition tables

- `partitions_4mb.csv` (C3) / `partitions_8mb.csv` (S3). Three equal slots `slot0..2` (`ota_0..2`): one holds the running firmware, the other two the blocklist database; `otadata` says which one starts. Settings in `nvs`, rules in separate NVS partition `rules`; `coredump` partition. `tools/check_init_order.py` checks the shape.
- **A released partition table is final**: it is only written over USB. If it has to change, bump `FW_LAYOUT` in `fw_policy.h`: devices then show the release as "USB only".
- Changing offsets/sizes invalidates data on flashed devices: bldb CRC rejects garbage (safe), NVS may need erase — mention this to the user and use `idf.py erase-flash` only with their consent.

## Web assets

`web/index.html`, `web/app.js`, `web/style.css` are gzipped at build time by `tools/gzip_asset.py` (via `main/CMakeLists.txt`) and linked as `_binary_<name>_gz_start/_end`. Adding a file: add it to the `foreach` list in `main/CMakeLists.txt`, declare the symbols in `main/web.c` and serve it in `h_static`. Run `node --check web/app.js` before building. `web/package.json`, `web/test/` and `web/node_modules/` (jsdom for UI tests) are never embedded.

## Builds as part of the test suite

`tools/run_tests.sh` builds C3 (`build/`) and S3 (`build-s3/`) after the host/web tests and fails on any warning/error in `main/` or `components/` (logs in `host/build/test-logs/fw-*.log`). Use it instead of separate builds before declaring a change done (esphole-testing §0).

## Flash & monitor (device connected over USB-C, USB Serial/JTAG)

```bash
ls /dev/cu.usbmodem*                       # find the port
idf.py -p /dev/cu.usbmodemXXXX flash       # bootloader + partition table + otadata + app
idf.py -p /dev/cu.usbmodemXXXX monitor     # interactive; Ctrl+] to quit (not usable from a tool call)
```

- **Do not use `app-flash` on a board that was updated over the air**: it writes slot0 only, while slot1/slot2 may be the one that starts (the new build seems to have no effect, and slot0 may hold the database). The full `flash` resets `otadata` to slot0. Settings, Wi-Fi and rules survive it; a database in slot0 is lost and is rebuilt from the other slot or downloaded.
- From a tool call, monitor is interactive and will hang: read logs instead with a time-boxed reader, e.g.
  `python -m serial.tools.miniterm` is also interactive — prefer
  `timeout 20 python -c "import serial,sys;s=serial.Serial('/dev/cu.usbmodemXXXX',115200,timeout=1);[sys.stdout.write(s.readline().decode(errors='replace')) for _ in range(400)]"` (run with the IDF python env).
- Console commands can be sent the same way (`s.write(b'status\r\n')`).
- Flashing overwrites the board — always ask the user before the first flash of a board and before `erase-flash`.
- Board not entering download mode: hold BOOT, tap RESET, release BOOT.
- Board not visible at all (no `/dev/cu.usbmodem*`, nothing under `ioreg -p IOUSB`): charge-only cable, USB-C↔C cable on SuperMini clones without CC resistors, or macOS "Allow accessory to connect" prompt pending. Ask the user to fix the cable/permission; it is not a firmware problem.
- **Only one program may hold the port.** A logger still running (background task) makes esptool fail with "device reports readiness to read but returned no data … multiple access on port". Stop own loggers before `flash`.
- Reading the boot log from a tool call: open the port with `dtr=False, rts=False` set **before** `open()` and do not toggle them — toggling DTR/RTS on the C3 USB Serial/JTAG easily lands in ROM download mode (`boot:0x7 … waiting for download`). Reliable way to see the boot from the start: `idf.py -p PORT flash` (esptool hard-resets at the end) immediately followed by a reader that waits for `/dev/cu.usbmodem*` to reappear and reopens it on disconnect; or ask the user to replug the board while the reader runs. Scripts used: open with `s=serial.Serial(); s.port=...; s.dtr=False; s.rts=False; s.open()`, read with timeout 0.2, reopen on `SerialException`.
- Stuck in `boot:0x5 (DOWNLOAD)` after flashing although BOOT is released (the strap stays latched when the board was put into download mode by hand): `python -m esptool --chip esp32c3 --port PORT --before no_reset --after watchdog_reset --no-stub read_mac` starts the firmware; replugging should too.
- Console commands: write `cmd\r\n`, sleep ~1 s, read (the REPL prints "terminal does not support escape sequences" — harmless). `status`, `tasks`, `help`, `wifi <ssid> [pw]`, `passwd <pw>`.
- First flash of this board (C3 SuperMini, rev 0.4, 4 MB XMC): ~9 s for the 1.15 MB app at ~1 Mbit/s.

## Release (over-the-air updates)

`tools/release.py build --notes FILE` → `dist/v<version>/` (app image, full image, signed `esphole-update.txt`, SHA256SUMS), `verify`, `publish` (creates a DRAFT with `gh`). README section 9. Only with the user's explicit OK: publishing the draft as the latest offers it to every device.

- Private keys: `~/.config/esphole/fw_signing_key.pem` (+ `_backup`, to be kept offline). Never print, copy, commit or upload them. `keygen` refuses to run again; new keys lock out all installed devices.
- `build` refuses a dirty tree (`--allow-dirty` for tests), an unknown key and an `sdkconfig` older than the defaults.

## Maintaining this skill

Update this file whenever the build procedure, environment, partition layout, budgets (sizes after a build) or flashing procedure changes. Keep "last known" numbers current.
