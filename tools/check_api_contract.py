#!/usr/bin/env python3
"""Static check: does the firmware emit every JSON member the web UI uses?

web/test/api_contract.json lists, per endpoint, the response members app.js
reads.  For each endpoint this script finds the handler in main/web.c's route
table, collects the handler and every function it calls (transitively, within
main/web.c and the JSON writers of components/eh_app), gathers the key literals
written through jw_*() and checks that every component of every contract path
is among them.  Catches renamed/removed JSON keys and missing routes without
hardware.  The mock device (web/test/mock_device.mjs) is checked against the
same contract by `npm test`, and a real device by tools/device_test.py.

    python3 tools/check_api_contract.py      # exit 1 on any mismatch
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [ROOT / "main/web.c", ROOT / "components/eh_app/settings_json.c",
           ROOT / "components/eh_app/catalog.c"]
QLOG = ROOT / "components/eh_core/qlog.c"
CONTRACT = ROOT / "web/test/api_contract.json"
# members added by send_json_msg() / generic writers
COMMON = {"ok", "message", "error"}

FUNC_RE = re.compile(r"^(?:static\s+)?[\w \*]+?\b(\w+)\s*\(([^;{]*)\)\s*\n\{(.*?)^\}", re.S | re.M)
STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
CALL_RE = re.compile(r"\b(\w+)\s*\(")


def functions():
    funcs = {}
    for src in SOURCES:
        for m in FUNC_RE.finditer(src.read_text()):
            funcs[m.group(1)] = m.group(3)
    return funcs


def key_literals(body, status_names):
    keys = set()
    for line in body.splitlines():
        s = line.strip()
        if "jw_" in s or s.startswith("static const char *const") or s.startswith('"'):
            keys.update(STR_RE.findall(s))
        if "qstatus_name(" in s and "jw_" in s:
            keys.update(status_names)
    return keys


def main():
    funcs = functions()
    web = SOURCES[0].read_text()
    routes = {}
    for path, method, handler in re.findall(r'\{"(/api/[^"]*)",\s*HTTP_(GET|POST),\s*(\w+)\}', web):
        routes[f"{method} {path}"] = handler
    qlog = QLOG.read_text()
    m = re.search(r"k_status_names\[[^\]]*\]\s*=\s*\{(.*?)\};", qlog, re.S)
    status_names = set(STR_RE.findall(m.group(1))) if m else set()

    contract = json.loads(Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else CONTRACT.read_text())
    errors = 0
    for ep, paths in contract.items():
        if ep.startswith("_"):
            continue
        handler = routes.get(ep)
        if not handler:
            print(f"FAIL {ep}: no route in main/web.c")
            errors += 1
            continue
        seen, todo, keys = set(), [handler], set(COMMON)
        while todo:
            f = todo.pop()
            if f in seen or f not in funcs:
                continue
            seen.add(f)
            keys |= key_literals(funcs[f], status_names)
            todo.extend(c for c in CALL_RE.findall(funcs[f]) if c in funcs)
        missing = sorted({p for p in paths for part in p.replace("[]", "").split(".") if part not in keys})
        if missing:
            print(f"FAIL {ep} ({handler}): not written by the firmware: {', '.join(missing)}")
            errors += 1
    total = sum(len(v) for k, v in contract.items() if not k.startswith("_"))
    print(f"api contract: {len(contract) - 1} endpoints, {total} members, {errors} failures")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
