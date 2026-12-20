# EspHole — DNS ad blocker on an ESP32

EspHole is a DNS server for the home network that runs on an ESP32 microcontroller. It answers DNS queries from every device, blocks ad and tracker domains from blocklists (StevenBlack and others) and forwards all other queries to upstream resolvers (Cloudflare 1.1.1.1 and Quad9 9.9.9.9 by default).

| Profile | Board | Flash | RAM | Status |
|---|---|---|---|---|
| **Base** | ESP32-C3 SuperMini | 4 MB | 400 KB (no PSRAM) | main target |
| **Extended** | ESP32-S3 (N8/N16, optional PSRAM) | 8 MB+ | 512 KB + PSRAM | builds from the same code, higher limits |

---

## 1. Features

**DNS**
- UDP and TCP on port 53, IPv4; A, AAAA, CNAME, HTTPS/SVCB, PTR, TXT and any other record types are passed through transparently.
- Blocking: `0.0.0.0` / `::` (default), NXDOMAIN, NODATA or a custom IP. Blocked answers have a TTL of 2 s and the EDNS code EDE 15 "Blocked".
- CNAME chain inspection: if an allowed domain leads to a blocked one through a CNAME, it is blocked.
- TTL-aware cache (LRU, 3 slot classes), serve-stale (RFC 8767) when the upstream is unavailable.
- Up to 3 upstream servers, retries with failover, marking a server as "down", SERVFAIL/REFUSED → another server, random IDs and response source checks (anti-spoofing).
- Per-client rate limiting, on by default: 1000 queries / 60 s, then REFUSED until the period ends (Settings → DNS; 0 turns it off). Only clients from the local network are served (on by default). The DNS socket queue is limited in bytes: a flood of big junk packets is dropped on arrival and cannot take the memory a list update needs, while normal queries (a few dozen bytes) never wait for room.
- Own names: `esphole` and `esphole.lan` → device IP (and the reverse PTR).
- Canary domains (`use-application-dns.net`, iCloud Private Relay) → NXDOMAIN, so that browsers do not bypass the filter via DoH.
- Reverse lookups for private networks are not forwarded outside (bogus-priv).
- DNS loop protection: an upstream cannot be the address of EspHole itself or of the gateway.

**Blocklists**
- Formats: hosts (`0.0.0.0 domain`), plain domain list, Adblock `||domain^` (wildcard). Detected automatically.
- Up to 4 sources (C3) / 8 (S3), HTTPS only, with certificate verification (built-in CA bundle).
- Updates on a schedule (daily at 03:00 local time by default; the hour and the interval are set on the Lists page) and on demand. A missed night (board powered off, no network) waits for the next one unless the lists are older than 3 days. Conditional requests (ETag / Last-Modified): if a list has not changed, the flash is not rewritten.
- Validation: HTTP 200, complete download, ≤16 MB, ≤5 min, ≤3 redirects (https only), fewer invalid lines than valid ones, protection against a truncated list (rejected if the list shrank by more than a factor of 4).
- Atomic replacement: the new database is built in the inactive flash slot (A/B) and activated only after a CRC check. On any error the previous database stays. After a reboot or a power failure the latest valid database is selected.
- Exact domain comparison (no hashes) → no false positives caused by collisions.

**User rules**
- Allowlist and denylist, up to 256 rules each (C3), `example.com` or `*.example.com` (a wildcard covers both the domain itself and all its subdomains). All rules together may take up to 12 KB of text (C3) / 24 KB (S3), e.g. 512 rules of 23 characters; a rule that does not fit is refused with a message. The limit keeps enough RAM free for the blocklist update.
- Priority: the most specific user rule wins (exact name > longer wildcard > shorter wildcard); on a tie, allow wins. Any allow rule overrides the blocklists; deny always blocks.

**Web interface** (`http://<IP>/` or `http://esphole/`)
- Dashboard: statistics, 24-hour chart, top domains / blocked domains / clients, system state, upstreams.
- Query log with a filter and one-click "Allow / Block" buttons.
- Blocklists: sources, database state, update progress.
- Rules: allow/deny, bulk editing, domain check ("why is it blocked").
- Settings: DNS (built-in Cloudflare, Google, Quad9, OpenDNS as checkboxes + custom servers, up to 3 at a time; the first in the list is the primary, the rest are backups), network (static IP), NTP/time zone, Wi-Fi, password, configuration export/import, cache/log clearing, reboot, factory reset, diagnostics (heap, task stacks, crash dump).
- Administrator password login (PBKDF2-SHA256), token sessions, login attempt limiting, access from the local network only, CSP headers.

**Reliability**
- Task watchdog (15 s), DNS task heartbeat monitoring, restart on a hang.
- Brownout detector, reset reason shown in the interface, crash dump in flash.
- Wi-Fi: automatic reconnection with backoff, recovery AP after 5 min without a network, reboot after 1 h without a network.
- Offline: keeps working with the last saved database; cache + serve-stale.
- No telemetry. Outgoing connections go only to the upstream DNS servers, NTP and the blocklist URLs.

---

## 2. Hardware

### ESP32-C3 SuperMini

No extra components or soldering needed: just a USB-C cable and a 5 V power supply (≥ 500 mA).

| Element | GPIO | Purpose |
|---|---|---|
| Blue LED | GPIO8 (active LOW) | status indication |
| BOOT button | GPIO9 | 3 s — start the setup AP; 10 s — factory reset |
| USB-C | USB Serial/JTAG | power, flashing, console |

**LED patterns**

| Pattern | Meaning |
|---|---|
| Short flash every 3 s | running, Wi-Fi connected |
| Double flash | no Wi-Fi connection |
| Fast blinking | setup access point only |
| Constantly on (button held) | release now → setup AP |
| Flickering (button held > 8 s) | 2 more seconds → factory reset |

**Important note about the SuperMini:** on many boards the antenna is poorly matched, and at full transmit power Wi-Fi does not connect or drops often. The default TX power is therefore **8.5 dBm** (adjustable in Settings, 2–21 dBm). Keep the board away from metal and USB hubs, with the antenna (the ceramic chip near the edge) facing the router.

### ESP32-S3

Extended profile: the LED is not used (on many boards it is an addressable RGB LED), BOOT button = GPIO0. Can be changed in `idf.py menuconfig` → *EspHole board*.

---

## 3. Building and flashing

Requires ESP-IDF **v5.5** (tested with v5.5.7).

```bash
. ~/esp/esp-idf-v5.5.7/export.sh        # in bash
cd esp-hole

# ESP32-C3 SuperMini
idf.py set-target esp32c3
idf.py build
idf.py -p /dev/cu.usbmodem* flash monitor

# ESP32-S3 (separate build directory)
idf.py -B build-s3 -D SDKCONFIG=build-s3/sdkconfig -D IDF_TARGET=esp32s3 build
idf.py -B build-s3 -p /dev/cu.usbmodem* flash monitor
```

If the board does not enter download mode: hold BOOT, press and release RESET, release BOOT.

`sdkconfig` is generated from `sdkconfig.defaults` + `sdkconfig.defaults.<target>`. After changing the defaults, delete `sdkconfig` so that it is regenerated.

### Flash layout (C3, 4 MB)

| Partition | Offset | Size | Contents |
|---|---|---|---|
| nvs | 0x9000 | 24 KB | settings, Wi-Fi, password hash, source metadata |
| phy_init | 0xF000 | 4 KB | radio calibration |
| factory | 0x10000 | 1.13 MB | firmware (~1.05 MB, 7 % free) |
| rules | 0x130000 | 64 KB | NVS with the allow/deny rules |
| coredump | 0x140000 | 64 KB | dump after a crash |
| bl_a | 0x150000 | 1.34 MB | blocklist database slot A |
| bl_b | 0x2A8000 | 1.34 MB | blocklist database slot B |

S3 (8 MB): factory 2 MB, slots of 2.9 MB each.

---

## 4. First-time setup

1. Power on the device. Without saved Wi-Fi credentials it creates an access point **`EspHole-XXXX`** with the password **`esphole-setup`**.
2. Connect to it with a phone or laptop: the setup page opens (captive portal), or go to `http://192.168.4.1/`.
3. Set the **administrator password** (8–64 characters), choose a Wi-Fi network (Scan button) and enter its password.
4. The device connects to the router; the setup AP turns off 2 min after a successful connection.
5. Find out the device IP (the client list in the router, `status` in the console, or `http://esphole/` from a computer that already uses EspHole as its DNS).

**Alternative: the USB console** (`idf.py monitor`):

```
esphole> wifi MyNetwork MyPassword
esphole> passwd MyAdminPassword
esphole> status
```

### Router configuration

1. **Reserve an IP** for EspHole in the router's DHCP server (by MAC address, shown in Settings → Wi-Fi). Or set a static IP in Settings → Network (EspHole checks it for conflicts via ARP).
2. In the router's **DHCP server** settings, enter the EspHole IP as the **DNS server** (the only one; do not set a public resolver as the second DNS, otherwise clients will send some of their queries past the filter).
3. Reconnect the devices (or wait for the DHCP lease to renew).
4. Check: `nslookup doubleclick.net <IP>` → `0.0.0.0`.

> EspHole is **not** a DHCP server and does not route traffic; it only does DNS.

---

## 5. Usage

### Web interface

`http://<IP>/` — see section 1. A session lives for 1 h without activity. After 5 failed logins, access is locked with an increasing delay (30 s … 15 min).

### USB console

| Command | Action |
|---|---|
| `status` | state of Wi-Fi, database, DNS, upstreams, memory |
| `wifi <ssid> [pass]` | set Wi-Fi credentials |
| `passwd <password>` | set the administrator password (access recovery) |
| `update [force]` | update the lists now |
| `block on\|off\|pause <s>` | control blocking |
| `check <domain>` | whether a domain would be blocked, and why |
| `log [n]` | latest queries |
| `upstream [ip ...]` | show/set the upstream DNS servers |
| `allow add\|del <domain>`, `deny add\|del <domain>` | rules |
| `flush` | clear the DNS cache |
| `tasks` | tasks and stack headroom |
| `reboot`, `factory_reset YES` | restart / reset |

### Recovery

- Forgotten password: USB console → `passwd <new>`.
- Cannot connect: hold BOOT for 3 s → setup AP `EspHole-XXXX`.
- Full reset: BOOT for 10 s, or `factory_reset YES` in the console, or Settings → Factory reset. Erases Wi-Fi, password, settings, rules and databases.
- Flashing over USB is always possible (ROM bootloader).

### HTTP API

All requests except `/api/auth`, `/api/login` and (until a password is set) `/api/setup*` require the `Authorization: Bearer <token>` header.

| Method | Path | Description |
|---|---|---|
| GET | `/api/auth` | state: setup required / authorized |
| POST | `/api/login` `{password}` | → `{token}` |
| POST | `/api/logout` | end the session |
| POST | `/api/setup` `{ssid,pass,admin_password}` | first-time setup / change Wi-Fi |
| GET | `/api/setup/scan` | Wi-Fi scan |
| GET | `/api/status` | all counters and state |
| GET | `/api/history` | 144 × 10 min (total / blocked) |
| GET | `/api/top` | top domains / blocked domains / clients |
| GET | `/api/log?n=&before=&filter=blocked\|allowed&q=` | query log |
| POST | `/api/log/clear`, `/api/cache/flush` | clearing |
| GET/POST | `/api/settings` | settings |
| GET/POST | `/api/lists` | list sources, built-in catalog, schedule; new lists are stored only after a successful build (`update.trial`, `update.result`) |
| POST | `/api/update` `{force}` | start an update |
| GET | `/api/rules`; POST `{list,op:add\|remove\|set,domain\|text}` | rules |
| POST | `/api/blocking` `{enabled,pause}` | on / off / pause |
| GET | `/api/check?domain=` | domain check |
| POST | `/api/password` `{old,new}` | change the password |
| GET | `/api/export`; POST `/api/import` | configuration backup (without passwords) |
| GET | `/api/diag`; POST `/api/coredump/erase` | diagnostics |
| POST | `/api/reboot`; `/api/factory-reset` `{confirm:"RESET"}` | |

---

## 6. Architecture

```
                 ┌──────────────────────── ESP32-C3 ───────────────────────────┐
 LAN clients ───►│ dns_udp (prio 6) ──► rules ─► gravity (mmap flash) ─► cache │
   UDP/TCP 53    │ dns_tcp (prio 5)     │                                      │──► upstream DNS
                 │                      └─► pending table ── retry/failover ───│    (UDP/TCP 53)
                 │ httpd (prio 4) ── web UI / JSON API                         │
 browser ───────►│ monitor (prio 4): LED, button, DNS watchdog, Wi-Fi, schedule│
                 │ updater (prio 3, on demand): HTTPS ─► parser ─► bldb builder│──► HTTPS lists
                 │ console (USB Serial/JTAG)                                   │
                 └─────────────────────────────────────────────────────────────┘
```

**Directories**

| Path | Contents |
|---|---|
| `components/eh_core/` | platform-independent core: `domain` (normalization, list parser), `bldb` (on-flash database format), `gravity` (A/B slots), `dns_msg` (DNS parser/generator), `dns_engine` (server, forwarder), `dns_cache`, `rules`, `qlog` (log and statistics), `plat_esp.c` (FreeRTOS adapter) |
| `components/eh_app/` | application logic without hardware dependencies: `settings`, `settings_json`, `jw` (JSON writer), `netutil`, `auth` (sessions, login limiting), `upd_policy` (update schedule, limits, capacity check), `catalog` (built-in lists), `ui_logic` |
| `main/` | ESP-IDF part: `config` (NVS), `wifi_mgr`, `time_sync` (SNTP), `storage` (flash partitions), `updater`, `web`, `console`, `monitor`, `app_main` |
| `web/` | static UI (HTML/JS/CSS), gzipped and embedded into the firmware at build time |
| `host/` | core tests on macOS/Linux (ASan/UBSan) and `eh_server`, the same core running as a DNS server on a PC |
| `tools/` | test runner, static checks, on-device test script |

**Blocklist database (bldb).** Domains are stored as "reversed" keys (`ads.example.com` → `com.example.ads`, a wildcard has a trailing dot), sorted and stored in blocks of 64 keys: each key only as the difference to the previous one, in a static prefix code (≈ 5–7 bytes per domain instead of ≈ 20). A lookup is a binary search over the block index plus linear decoding of one block, straight from memory-mapped flash, with **0 bytes of RAM** used for the database. Building: keys are collected in a RAM arena (up to 64 KB, sized to the free memory), sorted and written as sorted runs to the inactive slot; after the commit (the header with the CRC is written last) the database is already usable, and then a k-way merge into the other slot compacts it (StevenBlack: 630 KB of runs → 440 KB). Flash is written only when the lists have really changed.

**Built-in lists and the capacity check.** The *Blocklists* page offers a catalog of well-known lists with a short description and the space each one takes (only those that fit into the slot of the board); a new device starts with StevenBlack, EasyPrivacy and HaGeZi Fake (~145 thousand domains, 77 % of a C3 slot, so there is room for the lists to grow), the rest is switched on as needed, up to 4 lists at a time on the C3 (8 on the S3), own URLs included. A selection that is known to be too big is refused at once. Any other new list is first downloaded and built into the inactive slot, and the selection is **stored only if that worked**; otherwise the settings, the database and the schedule stay as they were. If stored lists outgrow the slot later, the old database stays active, the next attempt is a day later, and a message on every page of the web interface (and in the console `status`) waits until the administrator switches a list off; it survives restarts and disappears only when an update works again. On a device without any database the list that did not fit is switched off, so that the others still work, and the message says which one.

**Capacity (C3, 1.34 MB slot):** the limit is the runs phase (≈ 7–8 bytes/domain); depending on the list this gives ≈ 165–195 thousand domains in total from all sources (longer names take more space, duplicates between lists count too). Measured with the real lists: StevenBlack unified (~92 thousand) takes 45 % of the slot, HaGeZi Light 49 %, HaGeZi Multi Normal (~180 thousand) 92 % as plain domains. The Adblock-style versions used by the catalog also block all subdomains and take more: Light 60 %, Multi does not fit; OISD big and HaGeZi Pro (more than 215 thousand) fit only on the S3 profile (2.9 MB slot). If the lists do not fit, the update ends with the error "database capacity exceeded" and the previous database stays active.

**Memory (C3):** ~125 KB of 321 KB DRAM is used statically; the DNS path runs without malloc in the hot loop (a static table of 48 pending queries, a ~32 KB cache, a 200-entry log). While the database is being rebuilt, TLS (~40 KB peak) and the arena (~25–30 KB) do not fit together with the cache, so the DNS cache is temporarily released while the lists are downloaded (~40 s) and queries go straight to the upstream; at least ~22 KB of heap stays free (measured, also with the user rules filled up). With many user rules the update falls back to the smallest arena (22 KB) and a smaller reserve; if even that does not fit, the update ends with "not enough RAM: N KB short" and the previous database stays active.

---

## 7. Limitations

- IPv4 transport (AAAA records are served; listening on IPv6 is not supported).
- Wi-Fi: WPA2/WPA3-Personal or open networks; enterprise networks (802.1X) are not supported.
- No DoH/DoT to the upstream (classic DNS on port 53). Clients with their own DoH/DoT (Chrome "Secure DNS" with a manually chosen provider, Android Private DNS, VPN) bypass any DNS filter; this has to be turned off on the devices or blocked on the router.
- Regular expressions and cosmetic Adblock rules are ignored (cosmetic rules have no meaning at the DNS level).
- Log time in the UI is valid after NTP synchronization; before that it is counted from start-up.
- Up to 3 DNS TCP connections at a time (TCP is rarely used, only for large answers); their queries are answered one after another, each within 6 s.
- C3 performance: hundreds of queries/s from the cache, which leaves plenty of headroom for a home network (dozens of devices).

---

## 8. Testing

**All tests without a board, in one command:**

```bash
tools/run_tests.sh             # C tests of the core and logic (ASan/UBSan), API contract, start-up order, web UI tests, C3 and S3 builds
tools/run_tests.sh --quick     # the same without the firmware builds
tools/run_tests.sh --coverage  # + coverage report in host/build/coverage.txt
EH_HOSTS=/path/to/hosts tools/run_tests.sh   # + a test with the real StevenBlack list
```

Requires ESP-IDF (`~/esp/esp-idf-v5.5.7` or `IDF_PATH`), clang/make and Node.js ≥ 20 (for the UI tests, `npm install` is run once in `web/`).
The web interface without a board: `node web/test/mock_device.mjs 8080` → http://127.0.0.1:8080 (password `adminpass`).

**The core on a PC, manually:**

```bash
make -C host test HOSTS=/path/to/hosts     # unit and integration tests + the real StevenBlack list + 200k fuzz
make -C host server
./host/build/eh_server 5354 hosts 60       # DNS on 127.0.0.1:5354
dig @127.0.0.1 -p 5354 doubleclick.net
```

**On the device:**

```bash
tools/run_tests.sh --device 192.168.1.50 --password 'admin-password'   # automatic DNS + API check
# or just the script itself (Python standard library only):
python3 tools/device_test.py 192.168.1.50 --password 'admin-password' --burst 100
```

The script only adds an `eh-devtest-*.example` rule for a few seconds and then removes it; it makes no other changes on the device.

Manually with dig:

```bash
IP=192.168.1.50
dig @$IP example.com                   # forwarding
dig @$IP doubleclick.net               # 0.0.0.0, TTL 2, EDE 15
dig @$IP doubleclick.net AAAA          # ::
dig @$IP esphole.lan                   # device IP
dig @$IP use-application-dns.net       # NXDOMAIN
dig @$IP example.com +tcp              # TCP
dig @$IP txt google.com +bufsize=512   # truncation → retry over TCP
for i in $(seq 200); do dig @$IP +short +tries=1 +time=2 site$i.example.com & done; wait   # load
```

---

## 9. License

EspHole is released under the [MIT License](LICENSE). Blocklists are downloaded from their authors and have their own licenses.
