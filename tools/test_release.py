#!/usr/bin/env python3
"""Tests of tools/release.py with throw-away keys: nothing is built, uploaded or read from ~/.config.

Part of tools/run_tests.sh.  Needs openssl.
"""
import base64
import contextlib
import io
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release as r  # noqa: E402

checks = failures = 0


def check(ok, what):
    global checks, failures
    checks += 1
    if not ok:
        failures += 1
        print(f"FAIL: {what}")


def refused(fn, *args, text=""):
    """fn must stop with an error message that contains text."""
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fn(*args)
    except SystemExit as e:
        return text in str(e.code)
    return False


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def image(path, version, project=b"esphole", size=5000):
    """An application image as far as release.py looks at it."""
    d = bytearray(b"\x5a" * size)
    d[0] = 0xE9
    d[32:36] = bytes.fromhex("3254cdab")
    d[48:80] = version.encode().ljust(32, b"\0")
    d[80:112] = project.ljust(32, b"\0")
    path.write_bytes(d)
    return path


def main():
    # the public keys of the firmware: two different P-256 keys, readable by openssl
    real = r.device_keys()
    check(len(real) == 2 and real[0] != real[1] and all(len(k) == 91 for k in real), "main/fw_keys.h has two keys")
    for k in real:
        out = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-noout", "-text"], input=k,
                             capture_output=True).stdout.decode()
        check("prime256v1" in out or "P-256" in out, "main/fw_keys.h: P-256 key")
    check("PRIVATE" not in r.KEYS_H.read_text(), "main/fw_keys.h has no private key")
    tracked = subprocess.run(["git", "ls-files"], cwd=r.ROOT, capture_output=True, text=True).stdout
    check(not re.search(r"\.pem$|^dist/", tracked, re.M), "no key or release file is tracked by git")
    check(all(r.ROOT not in k.parents for k in r.KEYS), "private keys are kept outside the repository")

    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        r.KEY_DIR, r.KEYS_H = t / "keys", t / "fw_keys.h"
        r.KEYS = [r.KEY_DIR / "a.pem", r.KEY_DIR / "b.pem"]
        quiet(r.cmd_keygen, None)
        check(all(k.stat().st_mode & 0o077 == 0 for k in r.KEYS), "keys are readable by the owner only")
        check(r.device_keys() == [r.public_der(k) for k in r.KEYS], "fw_keys.h holds the public keys")
        check(refused(r.cmd_keygen, None, text="exist already"), "existing keys are never replaced")
        foreign = t / "foreign.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out",
                        str(foreign)], check=True, capture_output=True)

        d = t / "v1.2.3"
        d.mkdir()
        app = image(d / "esphole-1.2.3-esp32c3-app.bin", "1.2.3")
        notes = "## **Faster** `lookups`\nand “quotes”\n\nnot shown on the device"

        full = d / "esphole-1.2.3-esp32c3-4mb.bin"
        full.write_bytes(b"complete image for USB")

        def sums(names=(r.MANIFEST, app.name, full.name)):
            (d / "SHA256SUMS").write_text("".join(
                f"{r.hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in names))

        def put(key=r.KEYS[0], ver="1.2.3"):
            (d / r.MANIFEST).write_bytes(r.manifest_file(ver, notes, {"esp32c3": app}, key))
            sums()

        put()
        m = quiet(r.verify, d, "1.2.3")
        check(m["notes"] == "Faster lookups\nand “quotes”", "notes: first paragraph without markup")
        check(m["images"]["esp32c3"]["layout"] == r.layout() and m["images"]["esp32c3"]["size"] == 5000, "image entry")
        put(r.KEYS[1])
        check(quiet(r.verify, d, "1.2.3") is not None, "the backup key is accepted")
        put(foreign)
        check(refused(r.verify, d, "1.2.3", text="signature"), "foreign key")

        put()
        good = (d / r.MANIFEST).read_bytes()
        (d / r.MANIFEST).write_bytes(good.replace(b"1.2.3", b"1.2.4", 1))
        check(refused(r.verify, d, None, text="signature"), "changed manifest")
        line, body = good.split(b"\n", 1)
        sig = bytearray(base64.b64decode(line))
        sig[-1] ^= 1
        (d / r.MANIFEST).write_bytes(base64.b64encode(sig) + b"\n" + body)
        check(refused(r.verify, d, None, text="signature"), "changed signature")
        (d / r.MANIFEST).write_bytes(good)
        check(refused(r.verify, d, "1.2.4", text="wrong product or version"), "directory of another version")

        raw = app.read_bytes()
        app.write_bytes(raw[:-1] + b"\0")
        check(refused(r.verify, d, None, text="does not match"), "changed image")
        app.write_bytes(raw[:-1])
        check(refused(r.verify, d, None, text="does not match"), "short image")
        image(app, "1.2.2")
        put()
        check(refused(r.verify, d, None, text="not version 1.2.3"), "image of another version")
        image(app, "1.2.3", project=b"other")
        put()
        check(refused(r.verify, d, None, text="not version 1.2.3"), "image of another project")
        app.write_bytes(b"\0" * 5000)
        put()
        check(refused(r.verify, d, None, text="not an ESP32 application"), "not an application")
        check(refused(r.summary, "x" * 601, text="600 bytes"), "notes too long")

        image(app, "1.2.3")
        put()
        full.write_bytes(b"something else")
        check(refused(r.verify, d, None, text="changed after the build"), "changed USB image")
        full.write_bytes(b"complete image for USB")
        sums((r.MANIFEST, full.name))
        check(refused(r.verify, d, None, text="not complete"), "SHA256SUMS without the app")
        put()
        check(quiet(r.verify, d, "1.2.3") is not None, "all files as built")

        # the release is tagged at the commit it was built from
        src, real_git = d / "SOURCE.json", r.git
        r.git = lambda *a: "  origin/main" if a[-1] == "aaaa" else ""
        src.write_text('{"commit": "aaaa", "dirty": false}')
        check(r.check_source(d) == "aaaa", "commit of the build")
        src.write_text('{"commit": "aaaa", "dirty": true}')
        check(refused(r.check_source, d, text="uncommitted"), "built with uncommitted changes")
        src.write_text('{"commit": "bbbb", "dirty": false}')
        check(refused(r.check_source, d, text="push it first"), "commit is not on GitHub")
        r.git = real_git

        for pre in (False, True):  # always a draft; full release unless asked otherwise
            c = r.draft_command("1.2.3", d, [app], "abc", pre)
            check("--draft" in c and ("--prerelease" in c) == pre and "--latest" not in c, f"gh command, prerelease={pre}")

        r.IDF = t  # cmd_build has to stop before it builds anything
        args = type("A", (), {"notes": str(t / "none.md"), "chips": "esp32c3", "allow_dirty": True})
        r.os.environ["EH_SIGNING_KEY"] = str(foreign)
        check(refused(r.cmd_build, args, text="does not belong to"), "build with a key the devices do not know")
        r.os.environ["EH_SIGNING_KEY"] = str(t / "missing.pem")
        check(refused(r.cmd_build, args, text="no signing key"), "build without a key")

        # an old sdkconfig without the rollback option must not end up in a release
        want = dict(re.findall(r"^(CONFIG_\w+)=(.*)$", (r.ROOT / "sdkconfig.defaults").read_text() + "\n" +
                               (r.ROOT / "sdkconfig.defaults.esp32c3").read_text(), re.M))
        cfg = t / "sdkconfig"
        full = "\n".join(f"# {k} is not set" if v == "n" else f"{k}={v}" for k, v in want.items())
        urls = dict(re.findall(r'config (EH_FW_RELEASES_\w+)\n.*\n\s+default (".*")', r.KCONFIG.read_text()))
        check(len(urls) == 2 and all("Shucach/esp-hole/releases" in u for u in urls.values()), "two release addresses")
        full += "".join(f"\nCONFIG_{k}={v}" for k, v in urls.items())
        cfg.write_text(full)
        check(r.check_sdkconfig(cfg, "esp32c3") is None, "current sdkconfig")
        opt = "CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE"
        check(want.get(opt) == "y", "sdkconfig.defaults switches the rollback on")
        cfg.write_text(full.replace(f"{opt}=y", f"# {opt} is not set"))
        check(refused(r.check_sdkconfig, cfg, "esp32c3", text=opt), "sdkconfig without rollback")
        for k, v in urls.items():
            cfg.write_text(full.replace(f"CONFIG_{k}={v}", f'CONFIG_{k}="http://192.0.2.1:8099"'))
            check(refused(r.check_sdkconfig, cfg, "esp32c3", text=k), f"sdkconfig with a test address: {k}")

    print(f"release tool: {checks} checks, {failures} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
