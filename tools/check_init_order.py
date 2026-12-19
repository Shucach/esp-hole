#!/usr/bin/env python3
"""Static check of the start-up order in main/app_main.c.

lwIP sockets may only be created after esp_netif_init() (run inside
wifi_mgr_start()); creating one earlier asserts "Invalid mbox" in
tcpip_send_msg_wait_sem and boot-loops the device. Host tests cannot catch
this (the host has a real OS socket layer), so it is checked here.

Also checks that the gravity build lock is a plat_gate (no priority
inheritance): as a mutex held for the whole update it left the updater task at
the Wi-Fi priority (23), above the DNS task.

And that main/updater.c counts every database write (job_begin) before it
starts: without it a reboot loop erases the same flash sectors on every boot.

And that request bodies are parsed with json_parse_body() (depth limit), never
with cJSON_Parse(): nested JSON overflows the httpd stack and reboots the device.

Usage: check_init_order.py [path/to/app_main.c]   exit 1 on violation
"""
import glob
import re
import sys

NET_INIT = "wifi_mgr_start("
# Calls that open sockets or need the tcpip thread / default event loop.
NEEDS_NET = ["dns_engine_start(", "web_start(", "updater_init(", "monitor_start(", "console_start("]
# Calls that must run before Wi-Fi starts (it reads settings and pushes
# netinfo/captive state into the DNS engine).
NEEDS_BEFORE = ["config_init(", "config_apply(", "rules_init(", "storage_init("]


def body_of_app_main(src):
    m = re.search(r"\bvoid\s+app_main\s*\(\s*void\s*\)\s*\{", src)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(src) and depth:
        depth += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.end():i]


def check_build_lock(path="components/eh_core/gravity.c"):
    src = re.sub(r"/\*.*?\*/", "", open(path, encoding="utf-8").read(), flags=re.S)
    if not re.search(r"\bs_build\s*=\s*plat_gate_new\s*\(", src):
        print(f"FAIL: {path}: s_build must be created with plat_gate_new()")
        return 1
    return 0


def check_write_counter(path="main/updater.c"):
    src = re.sub(r"/\*.*?\*/", "", open(path, encoding="utf-8").read(), flags=re.S)
    fails = 0
    for call in ("gravity_build_begin(", "gravity_compact_if_needed("):
        for m in re.finditer(re.escape(call), src):
            if "job_begin();" not in src[max(0, m.start() - 80):m.start()]:
                print(f"FAIL: {path}: {call}) without job_begin() right before it")
                fails += 1
    if "job_end();" not in src:
        print(f"FAIL: {path}: job_end() is never called")
        fails += 1
    return fails


def check_json_parse():
    fails = 0
    for path in sorted(glob.glob("main/*.c") + glob.glob("components/eh_*/*.c")):
        src = re.sub(r"/\*.*?\*/", "", open(path, encoding="utf-8").read(), flags=re.S)
        if not path.endswith("/json_in.c") and re.search(r"\bcJSON_Parse\w*\s*\(", src):
            print(f"FAIL: {path}: cJSON_Parse() without a depth limit, use json_parse_body()")
            fails += 1
    return fails


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "main/app_main.c"
    src = open(path, encoding="utf-8").read()
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    body = body_of_app_main(src)
    if body is None:
        print(f"FAIL: app_main() not found in {path}")
        return 1
    net = body.find(NET_INIT)
    if net < 0:
        print(f"FAIL: {NET_INIT}) not called in app_main()")
        return 1
    fails = check_build_lock() + check_write_counter() + check_json_parse()
    for call in NEEDS_NET:
        pos = body.find(call)
        if pos < 0:
            print(f"FAIL: {call}) missing from app_main()")
            fails += 1
        elif pos < net:
            print(f"FAIL: {call}) runs before {NET_INIT}) - lwIP is not initialised yet")
            fails += 1
    for call in NEEDS_BEFORE:
        pos = body.find(call)
        if pos < 0:
            print(f"FAIL: {call}) missing from app_main()")
            fails += 1
        elif pos > net:
            print(f"FAIL: {call}) must run before {NET_INIT})")
            fails += 1
    if fails:
        return 1
    print(f"init order ok ({len(NEEDS_BEFORE)} before, {len(NEEDS_NET)} after {NET_INIT}))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
