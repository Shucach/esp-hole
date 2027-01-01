#!/usr/bin/env python3
"""End-to-end test of a running EspHole (real board, host eh_server, or the
web mock).  Python standard library only.

    # real device: DNS + web API (password of the admin account)
    python3 tools/device_test.py 192.168.1.50 --password '...'
    # host DNS server (make -C host server; ./host/build/eh_server 5354 <hosts> 300)
    python3 tools/device_test.py 127.0.0.1 --dns-port 5354 --no-api --host-fixtures
    # web mock (node web/test/mock_device.mjs 8080)
    python3 tools/device_test.py 127.0.0.1 --http-port 8080 --no-dns --password adminpass

What it changes on the device: adds the deny rule `eh-devtest-<random>.example`
for a few seconds and removes it again; with --password it also logs in and out.
Nothing else is written.

Exit status 0 when every check passes.
"""
import argparse
import gzip
import json
import os
import random
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILS = []
PASSES = 0


def check(cond, what, detail=""):
    global PASSES
    if cond:
        PASSES += 1
        print(f"  ok   {what}")
    else:
        FAILS.append(what)
        print(f"  FAIL {what} {detail}")
    return cond


# ---- minimal DNS client ------------------------------------------------------

T_A, T_NS, T_CNAME, T_PTR, T_TXT, T_AAAA, T_OPT, T_HTTPS = 1, 2, 5, 12, 16, 28, 41, 65


def build_query(name, qtype, qid=None, edns=None, rd=True):
    qid = random.randrange(65536) if qid is None else qid
    q = struct.pack(">HHHHHH", qid, 0x0100 if rd else 0, 1, 0, 0, 1 if edns else 0)
    for label in name.rstrip(".").split("."):
        if label:
            q += bytes([len(label)]) + label.encode()
    q += b"\0" + struct.pack(">HH", qtype, 1)
    if edns:
        q += b"\0" + struct.pack(">HHIH", T_OPT, edns, 0, 0)
    return qid, q


def read_name(msg, off):
    labels, jumped, end = [], False, off
    for _ in range(128):
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            jumped = True
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def parse(msg):
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    off = 12
    qname = None
    for _ in range(qd):
        qname, off = read_name(msg, off)
        off += 4
    rrs = []
    for sect, cnt in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(cnt):
            name, off = read_name(msg, off)
            t, c, ttl, ln = struct.unpack(">HHIH", msg[off:off + 10])
            off += 10
            rd = msg[off:off + ln]
            off += ln
            val = rd
            if t == T_A and ln == 4:
                val = socket.inet_ntop(socket.AF_INET, rd)
            elif t == T_AAAA and ln == 16:
                val = socket.inet_ntop(socket.AF_INET6, rd)
            elif t in (T_CNAME, T_PTR, T_NS):
                val = read_name(msg, off - ln)[0]
            rrs.append({"sect": sect, "name": name, "type": t, "class": c, "ttl": ttl, "data": val, "raw": rd})
    return {"id": qid, "rcode": flags & 0xF, "tc": bool(flags & 0x200), "ra": bool(flags & 0x80),
            "qname": qname, "rrs": rrs, "answers": [r for r in rrs if r["sect"] == "an"]}


class Dns:
    def __init__(self, host, port, timeout=3.0):
        self.host, self.port, self.timeout = host, port, timeout

    def udp(self, name, qtype=T_A, edns=None, retries=3):
        qid, q = build_query(name, qtype, edns=edns)
        for _ in range(retries):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(self.timeout)
            try:
                s.sendto(q, (self.host, self.port))
                while True:
                    data, _ = s.recvfrom(65535)
                    if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
                        return parse(data)
            except socket.timeout:
                continue
            finally:
                s.close()
        return None

    def tcp(self, names, qtype=T_A):
        """several queries on one connection (pipelined); returns the answers by name"""
        s = socket.create_connection((self.host, self.port), timeout=self.timeout * 2)
        try:
            ids = {}
            for n in names:
                qid, q = build_query(n, qtype)
                ids[qid] = n
                s.sendall(struct.pack(">H", len(q)) + q)
            out = {}
            buf = b""
            while len(out) < len(names):
                chunk = s.recv(65535)
                if not chunk:
                    break
                buf += chunk
                while len(buf) >= 2 and len(buf) >= 2 + struct.unpack(">H", buf[:2])[0]:
                    ln = struct.unpack(">H", buf[:2])[0]
                    r = parse(buf[2:2 + ln])
                    buf = buf[2 + ln:]
                    out[ids.get(r["id"], "?")] = r
            return out
        finally:
            s.close()


def ede_codes(r):
    """Extended DNS Error codes (RFC 8914) in the OPT record"""
    codes = []
    for x in (r or {}).get("rrs", []):
        if x["type"] != T_OPT:
            continue
        o = x["raw"]
        while len(o) >= 4:
            code, ln = struct.unpack(">HH", o[:4])
            if code == 15 and ln >= 2:
                codes.append(struct.unpack(">H", o[4:6])[0])
            o = o[4 + ln:]
    return codes


def a_of(r):
    return [x["data"] for x in r["answers"]] if r else []


# ---- HTTP API ------------------------------------------------------------------

class Api:
    def __init__(self, host, port):
        self.base = f"http://{host}:{port}"
        self.token = ""

    def call(self, path, body=None):
        req = urllib.request.Request(self.base + path, method="GET" if body is None else "POST")
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, data, timeout=15) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}

    def post_raw(self, path, data):
        """status of a POST with arbitrary bytes, None if the device did not answer"""
        req = urllib.request.Request(self.base + path, data, {"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code
        except OSError:
            return None

    def raw(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=15) as r:
                body = r.read()
                if r.headers.get("Content-Encoding") == "gzip":  # the firmware always sends the UI gzipped
                    body = gzip.decompress(body)
                return r.status, r.headers, body
        except urllib.error.HTTPError as e:
            return e.code, e.headers, b""


def has_path(obj, p):
    head, _, rest = p.partition(".")
    if head.endswith("[]"):
        arr = obj.get(head[:-2]) if isinstance(obj, dict) else None
        return isinstance(arr, list) and (not rest or all(has_path(e, rest) for e in arr))
    if not isinstance(obj, dict) or head not in obj:
        return False
    return not rest or has_path(obj[head], rest)


# ---- test groups -------------------------------------------------------------

def test_api(api, password, contract):
    print("== web API")
    st, a = api.call("/api/auth")
    if not check(st == 200, "GET /api/auth answers", st):
        return None
    for k in contract["GET /api/auth"]:
        check(k in a, f"/api/auth has {k}")
    for p in ("/", "/app.js", "/style.css"):
        st, h, body = api.raw(p)
        check(st == 200 and len(body) > 100, f"static {p} served", st)
        if p == "/":
            check(b"/app.js" in body, "index.html references app.js")
    st, _ = api.call("/api/status")
    check(st == 401, "/api/status needs login", st)
    # nested JSON used to overflow the httpd stack: reboot without a login
    for what, body in (("[", b"[" * 200), ('{"a":', b'{"a":' * 50)):
        st = api.post_raw("/api/login", body)
        check(st == 400, f"deeply nested {what} rejected with 400", st)
    st, _ = api.call("/api/auth")
    check(st == 200, "device alive after nested JSON", st)
    test_http_slow(api)
    if a.get("setup"):
        print("  (device is in first-run setup mode; skipping authenticated checks)")
        return None
    if not password:
        print("  (no --password; skipping authenticated checks)")
        return None
    st, j = api.call("/api/login", {"password": password + "x-wrong"})
    check(st == 401 and j.get("ok") is False, "wrong password rejected", st)
    st, j = api.call("/api/login", {"password": password})
    if not check(st == 200 and j.get("token"), "login", f"{st} {j}"):
        return None
    api.token = j["token"]
    check(len(api.token) == 32, "token is 32 hex chars")
    st, a = api.call("/api/auth")
    check(a.get("auth") is True, "/api/auth reports authenticated")
    status = None
    for ep, paths in contract.items():
        if ep.startswith("_") or not ep.startswith("GET ") or ep in ("GET /api/auth", "GET /api/setup/scan"):
            continue
        path = ep[4:]
        if path == "/api/check":
            path += "?domain=example.com"
        st, j = api.call(path)
        if not check(st == 200, f"{ep} 200", st):
            continue
        if path == "/api/status":
            status = j
        missing = [p for p in paths if not has_path(j, p)]
        # meta / array members are optional when the array is empty
        missing = [p for p in missing if "[]" not in p or j.get(p.split("[]")[0].split(".")[-1]) not in ([], None)]
        if "/api/lists" in ep:
            missing = [p for p in missing if not p.startswith("sources[].meta.") or any(s.get("meta") for s in j.get("sources", []))]
        check(not missing, f"{ep} has all {len(paths)} members the UI uses", missing)
    st, j = api.call("/api/check?domain=")
    check(st == 400, "/api/check without domain -> 400", st)
    st, j = api.call("/api/rules", {"list": "deny", "op": "add", "domain": "not a domain"})
    check(st == 400 and j.get("ok") is False, "invalid rule rejected", st)
    for body in ({}, {"action": "erase"}, {"action": "install"}, {"action": "install", "version": "99.0.0"}):
        st, j = api.call("/api/firmware", body)
        check(st in (400, 409), f"/api/firmware refuses {body}", (st, j))
    st, j = api.call("/api/settings", {"hostname": "Bad_Name!"})
    check(st == 400 and "hostname" in j.get("error", ""), "invalid setting rejected", j)
    # more built-in lists than the database holds: refused before any download, nothing stored
    st, before = api.call("/api/lists")
    pick, need = [], 0
    for c in sorted(before.get("catalog", []), key=lambda c: -c["kb"])[:before.get("max_sources", 0)]:
        pick.append({"name": c["name"], "url": c["url"], "enabled": True})
        need += c["kb"]
    if need > before.get("db", {}).get("fit_kb", 0) * 2:  # sizes drift: only if it is far too much
        st, j = api.call("/api/lists", {"sources": pick})
        check(st == 400 and "not saved" in j.get("error", ""), "lists that do not fit are refused", j)
        st, after = api.call("/api/lists")
        strip = lambda x: [(s["url"], s["enabled"]) for s in x.get("sources", [])]
        check(strip(after) == strip(before), "stored lists unchanged after the refusal", strip(after))
    else:
        print("  skip: the catalog is not big enough to exceed this database")
    return status


def test_dns(dns, api, status, host_fixtures, blocked_domain):
    print("== DNS")
    r = dns.udp("example.com")
    if not check(r is not None, "UDP query answered"):
        return
    check(r["rcode"] == 0 and a_of(r), "example.com resolves", r and r["rcode"])
    check(r["ra"], "RA flag set")
    r2 = dns.udp("example.com")
    if r2 and r2["answers"] and r["answers"]:
        check(r2["answers"][0]["ttl"] <= r["answers"][0]["ttl"], "second answer TTL not larger (cache)")
    r = dns.udp("ExAmPlE.CoM")
    check(r and r["qname"] == "ExAmPlE.CoM", "0x20 case of the question preserved", r and r["qname"])
    r = dns.udp("use-application-dns.net")
    check(r and r["rcode"] == 3, "use-application-dns.net -> NXDOMAIN (canary)", r and r["rcode"])
    r = dns.udp("3.2.1.10.in-addr.arpa", T_PTR)
    check(r and r["rcode"] == 3, "PTR 10.1.2.3 -> NXDOMAIN (bogus-priv)", r and r["rcode"])
    r = dns.udp("example.com", T_HTTPS)
    check(r and r["rcode"] in (0, 3), "HTTPS (type 65) forwarded", r and r["rcode"])
    out = dns.tcp(["example.com", "example.net"])
    check(len(out) == 2 and all(x["rcode"] == 0 and x["answers"] for x in out.values()),
          "TCP: two pipelined queries answered", list(out))
    r = dns.udp("google.com", T_TXT, edns=None)
    if r and r["tc"]:
        out = dns.tcp(["google.com"], T_TXT)
        check(out.get("google.com") and out["google.com"]["answers"], "TC answer retried over TCP")
    else:
        check(r is not None, "TXT google.com answered (fits 512)")
    r = dns.udp("example.com", edns=4096)
    check(r and any(x["type"] == T_OPT for x in r["rrs"]), "EDNS query gets an OPT record")
    # garbage must not kill the server
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for junk in (b"\x00", b"\xff" * 12, os.urandom(300)):
        s.sendto(junk, (dns.host, dns.port))
    s.close()
    time.sleep(0.2)
    check(dns.udp("example.org") is not None, "still answering after malformed packets")
    test_flood(dns)

    test_tcp_slow(dns)

    db_valid = status and status.get("db", {}).get("valid")
    if host_fixtures:
        r = dns.udp("cname-target.test-blocked.example")
        check(r and a_of(r) == ["0.0.0.0"], "blocklist entry -> 0.0.0.0", a_of(r))
        check(r and r["answers"] and r["answers"][0]["ttl"] == 2, "block TTL 2")
        r = dns.udp("cname-target.test-blocked.example", edns=1232)
        check(ede_codes(r) == [15], "blocked answer carries EDE 15 (Blocked)", ede_codes(r))
        r = dns.udp("cname-target.test-blocked.example", T_AAAA)
        check(r and a_of(r) == ["::"], "blocked AAAA -> ::", a_of(r))
        r = dns.udp("x.wild-blocked.example")
        check(r and a_of(r) == ["0.0.0.0"], "wildcard entry blocks subdomain", a_of(r))
        r = dns.udp("a.user-blocked.example")
        check(r and a_of(r) == ["0.0.0.0"], "user deny rule", a_of(r))
        r = dns.udp("esphole")
        check(r and a_of(r) == ["192.168.1.2"], "own hostname -> device IP", a_of(r))
        r = dns.udp("2.1.168.192.in-addr.arpa", T_PTR)
        check(r and r["answers"] and r["answers"][0]["data"].startswith("esphole"), "reverse of device IP")
    elif db_valid and blocked_domain:
        r = dns.udp(blocked_domain)
        check(r and a_of(r) == ["0.0.0.0"], f"{blocked_domain} blocked by the list", a_of(r))
        r = dns.udp(blocked_domain, edns=1232)
        check(ede_codes(r) == [15], "blocked answer carries EDE 15 (Blocked)", ede_codes(r))
        r = dns.udp(blocked_domain, T_AAAA)
        check(r and a_of(r) == ["::"], f"{blocked_domain} AAAA blocked", a_of(r))
    elif not db_valid:
        print("  (no blocklist database on the device yet; list blocking not checked)")

    if status:
        ip = status["wifi"]["ip"]
        r = dns.udp(api_settings_hostname(api) or "esphole")
        check(r and a_of(r) == [ip], "own hostname -> device IP", a_of(r))

    if api and api.token:
        name = f"eh-devtest-{random.randrange(1 << 30):x}.example"
        st, j = api.call("/api/rules", {"list": "deny", "op": "add", "domain": name})
        if check(st == 200, "add temporary deny rule", j):
            r = dns.udp(name)
            check(r and a_of(r) == ["0.0.0.0"], "deny rule takes effect immediately", a_of(r))
            st, j = api.call(f"/api/check?domain={name}")
            check(j.get("blocked") is True, "/api/check reports the rule", j)
            st, j = api.call("/api/rules", {"list": "deny", "op": "remove", "domain": name})
            check(st == 200, "remove temporary deny rule", j)
            r = dns.udp(name)
            check(r and a_of(r) != ["0.0.0.0"], "rule removed -> not blocked", a_of(r))


def test_http_slow(api):
    """One task serves the web UI: a client that does not finish its request
    must be dropped, not waited for."""
    host, port = api.base[7:].rsplit(":", 1)
    head = b"POST /api/login HTTP/1.1\r\nHost: x\r\n"
    for what, start, drip in (("body never sent", head + b"Content-Length: 100\r\n\r\n{", b""),
                              ("trickled body", head + b"Content-Length: 200\r\n\r\n{", b" "),
                              ("trickled headers", head + b"X-Slow: ", b"a")):
        bad = socket.create_connection((host, int(port)), timeout=5)
        stop = threading.Event()

        def drip_loop():
            try:
                while drip and not stop.wait(0.4):
                    bad.sendall(drip)
            except OSError:
                pass  # dropped by the server, as it should be

        bad.sendall(start)
        th = threading.Thread(target=drip_loop)
        th.start()
        time.sleep(0.3)
        t0 = time.time()
        try:
            st, _ = api.call("/api/auth")
        except OSError as e:
            st = e
        dt = time.time() - t0
        stop.set()
        th.join()
        bad.close()
        check(st == 200 and dt < 8, f"web UI answers despite a stalled client ({what})", f"{st} {dt:.1f} s")


def test_tcp_slow(dns):
    """One client trickles a query for longer than the task watchdog allows
    (15 s); it must be cut off, and others must be served meanwhile."""
    slow = socket.create_connection((dns.host, dns.port), timeout=5)
    slow.settimeout(0.5)
    slow.sendall(b"\x01")  # length prefix 0x0100: the query never completes
    t0 = time.time()
    served, closed = 0, None
    while time.time() - t0 < 8 and closed is None:
        try:
            slow.sendall(b"\x00")
            if slow.recv(1) == b"":
                closed = time.time() - t0
        except socket.timeout:
            pass
        except OSError:
            closed = time.time() - t0
        if served < 2:
            try:
                served += len(dns.tcp(["example.com"]))
            except OSError:
                pass
    slow.close()
    check(served == 2, "TCP clients served while another one stalls", served)
    check(closed is not None and closed < 7, "stalled TCP client is disconnected", closed)
    check(dns.udp("example.com") is not None, "UDP answering after the stalled TCP client")


def api_settings_hostname(api):
    if not api or not api.token:
        return None
    st, j = api.call("/api/settings")
    return j.get("hostname") if st == 200 else None


def test_flood(dns, seconds=3.0, pps=500):
    """Big junk packets from one host (500 x 1400 B/s = 5.6 Mbit/s) must not
    crowd out real queries asked meanwhile, each like a client (3 tries,
    0.5 s apart). The C3 keeps up to ~1000/s; at full Wi-Fi speed the radio
    itself is jammed and no firmware can answer."""
    stop = time.time() + seconds
    def junk():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        nxt = time.time()
        while time.time() < stop:
            nxt += 1 / pps
            try:
                s.sendto(os.urandom(1400), (dns.host, dns.port))
            except OSError:
                pass
            if nxt > time.time():
                time.sleep(nxt - time.time())
        s.close()
    t = threading.Thread(target=junk)
    t.start()
    asked = answered = 0
    lat = []
    keep, dns.timeout = dns.timeout, 0.5
    try:
        while time.time() < stop:
            asked += 1
            t0 = time.time()
            if dns.udp(f"flood{asked}.example.com", retries=3) is not None:
                answered += 1
                lat.append(time.time() - t0)
            time.sleep(0.05)
    finally:
        dns.timeout = keep
        t.join()
    worst = max(lat) if lat else 0
    check(asked and answered == asked, f"answering during {pps} big junk packets/s: {answered}/{asked}, worst {worst * 1000:.0f} ms")
    time.sleep(0.5)
    check(dns.udp("example.org") is not None, "answering after the flood")


def test_burst(dns, n):
    print(f"== burst of {n} parallel UDP queries")
    socks, ids = [], {}
    t0 = time.time()
    for i in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
        qid, q = build_query(f"burst{i}.example.com" if i % 2 else "example.com", T_A)
        s.sendto(q, (dns.host, dns.port))
        socks.append((s, q, qid))
    answered = 0
    deadline = time.time() + 6
    pending = list(socks)
    resent = 0
    while pending and time.time() < deadline:
        time.sleep(0.05)
        still = []
        for s, q, qid in pending:
            try:
                data = s.recv(4096)
                if struct.unpack(">H", data[:2])[0] == qid:
                    answered += 1
                    s.close()
                    continue
            except BlockingIOError:
                pass
            still.append((s, q, qid))
        pending = still
        if time.time() - t0 > 1.5 and resent == 0:  # one client-style retransmission
            for s, q, _ in pending:
                s.sendto(q, (dns.host, dns.port))
            resent = len(pending)
    for s, _, _ in pending:
        s.close()
    check(answered == n, f"{answered}/{n} answered (retransmitted {resent}) in {time.time() - t0:.1f} s")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("host")
    ap.add_argument("--password", default=os.environ.get("EH_PASSWORD"), help="admin password (or EH_PASSWORD)")
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--http-port", type=int, default=80)
    ap.add_argument("--no-api", action="store_true")
    ap.add_argument("--no-dns", action="store_true")
    ap.add_argument("--host-fixtures", action="store_true", help="expect host/host_server.c fixtures")
    ap.add_argument("--blocked", default="doubleclick.net", help="a domain on the device's blocklist")
    ap.add_argument("--burst", type=int, default=0, help="also send N parallel queries")
    a = ap.parse_args()

    contract = json.loads((ROOT / "web/test/api_contract.json").read_text())
    api = None if a.no_api else Api(a.host, a.http_port)
    status = test_api(api, a.password, contract) if api else None
    if not a.no_dns:
        dns = Dns(a.host, a.dns_port)
        test_dns(dns, api, status, a.host_fixtures, a.blocked)
        if a.burst:
            test_burst(dns, a.burst)
    if api and api.token:
        api.call("/api/logout", {})
    print(f"\n{PASSES} passed, {len(FAILS)} failed")
    for f in FAILS:
        print("  FAILED:", f)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
