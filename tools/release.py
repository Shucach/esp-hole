#!/usr/bin/env python3
"""Build, sign and (as a draft) upload an EspHole release.

    tools/release.py keygen                 once: create the two signing keys and main/fw_keys.h
    tools/release.py build --notes FILE     build the firmware and write the signed files to dist/v<version>/
    tools/release.py verify [DIR]           check signature, hashes and images of a finished directory
    tools/release.py publish [--prerelease] verify and create a DRAFT release on GitHub (gh)

Devices look at <releases>/latest/download/esphole-update.txt, so they see a new
version only when the draft is published by hand and marked as the latest.
Published as a pre-release it is offered only to devices with "Offer pre-releases
too" switched on.  Unticking "pre-release" on GitHub later offers the same files
to everybody; nothing is built or signed again.

The version comes from PROJECT_VER in CMakeLists.txt.  The first lines of the
notes file (up to an empty line, at most 600 bytes) are shown on the devices.

Keys: ~/.config/esphole/fw_signing_key.pem and fw_signing_key_backup.pem
(EH_SIGNING_KEY overrides the first).  They never belong into the repository or
into CI.  Devices accept both; keep the backup key offline.  Without either of
them installed devices can only be updated over USB.

File format of esphole-update.txt: see components/eh_app/include/fw_policy.h.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_DIR = Path.home() / ".config/esphole"
KEYS = [KEY_DIR / "fw_signing_key.pem", KEY_DIR / "fw_signing_key_backup.pem"]
KEYS_H = ROOT / "main/fw_keys.h"
KCONFIG = ROOT / "main/Kconfig.projbuild"
POLICY_H = ROOT / "components/eh_app/include/fw_policy.h"
MANIFEST = "esphole-update.txt"
IDF = Path(os.environ.get("IDF_PATH", Path.home() / "esp/esp-idf-v5.5.7"))
# chip -> build directory, extra idf.py arguments, flash size, slot size
CHIPS = {
    "esp32c3": ("build", [], "4mb", 0x140000),
    "esp32s3": ("build-s3", ["-D", "SDKCONFIG=build-s3/sdkconfig", "-D", "IDF_TARGET=esp32s3"], "8mb", 0x290000),
}


def die(msg):
    sys.exit(f"release.py: {msg}")


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def idf(*args):
    """idf.py / esptool need the ESP-IDF environment (export.sh works in bash only)."""
    run("bash", "-c", 'export PATH=/opt/homebrew/opt/python@3.13/libexec/bin:$PATH; '
        '. "$0/export.sh" >/dev/null 2>&1; cd "$1"; shift; exec "$@"', IDF, ROOT, *args)


def version():
    v = re.search(r'PROJECT_VER "([^"]+)"', (ROOT / "CMakeLists.txt").read_text()).group(1)
    if not re.fullmatch(r"(0|[1-9]\d{0,3})(\.(0|[1-9]\d{0,3})){2}", v):
        die(f"PROJECT_VER {v} is not a release version (x.y.z)")
    return v


def layout():
    return int(re.search(r"#define FW_LAYOUT (\d+)", POLICY_H.read_text()).group(1))


# ---- keys -------------------------------------------------------------------

def public_der(key):
    return run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", stdout=subprocess.PIPE).stdout


def device_keys():
    """The public keys compiled into the firmware."""
    return [bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", block))
            for block in re.findall(r"\{((?:\s*0x[0-9a-f]{2},?)+)\s*\}", KEYS_H.read_text())]


def cmd_keygen(_):
    if KEYS_H.exists() or any(k.exists() for k in KEYS):
        die(f"keys exist already ({KEY_DIR}, {KEYS_H}); new ones would lock out every installed device")
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    blocks = []
    for k in KEYS:
        old = os.umask(0o077)
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", k,
            stderr=subprocess.DEVNULL)
        os.umask(old)
        der = public_der(k)
        rows = [", ".join(f"0x{b:02x}" for b in der[i:i + 16]) for i in range(0, len(der), 16)]
        blocks.append("    {" + ",\n     ".join(rows) + "},")
    KEYS_H.write_text(
        "/*\n * fw_keys.h - public keys that may sign firmware updates (ECDSA P-256,\n"
        " * SubjectPublicKeyInfo DER): the release key and its offline backup.\n"
        " * Written by tools/release.py keygen.  Replacing a key locks out devices that\n"
        " * do not know the new one: ship it in a release signed with the other key first.\n */\n"
        "#pragma once\n\n#include <stdint.h>\n\n"
        f"static const uint8_t k_fw_keys[2][{len(der)}] = {{\n" + "\n".join(blocks) + "\n};\n")
    print(f"created {KEYS[0]}\n        {KEYS[1]}\n        {KEYS_H}\n"
          "Move the backup key to an offline medium now.")


def sign(body, key):
    return run("openssl", "dgst", "-sha256", "-sign", key, input=body, stdout=subprocess.PIPE).stdout


def check_signature(sig, body):
    with tempfile.TemporaryDirectory() as t:
        (Path(t) / "sig").write_bytes(sig)
        for i, der in enumerate(device_keys()):
            (Path(t) / "pub").write_bytes(der)
            pem = run("openssl", "pkey", "-pubin", "-inform", "DER", "-in", Path(t) / "pub",
                      stdout=subprocess.PIPE).stdout
            (Path(t) / "pem").write_bytes(pem)
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", f"{t}/pem", "-signature", f"{t}/sig"],
                               input=body, capture_output=True)
            if r.returncode == 0:
                return i
    return None


# ---- files --------------------------------------------------------------------

def summary(notes):
    """First paragraph, as plain text, at most 600 bytes."""
    text = re.split(r"\n\s*\n", notes.strip(), maxsplit=1)[0]
    text = re.sub(r"[*`]|^#+\s*", "", text, flags=re.M)
    if len(text.encode()) > 600:
        die("the first paragraph of the notes is longer than 600 bytes")
    return text


def manifest_file(ver, notes, images, key):
    """images: {chip: path of the app image}.  Returns the bytes of esphole-update.txt."""
    body = json.dumps({
        "product": "esphole", "version": ver, "notes": summary(notes),
        "images": {chip: {"layout": layout(), "file": p.name, "size": p.stat().st_size,
                          "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for chip, p in images.items()},
    }, ensure_ascii=False, indent=1).encode() + b"\n"
    out = base64.b64encode(sign(body, key)) + b"\n" + body
    if len(out) > 4096:
        die("the manifest is larger than 4096 bytes")
    return out


def app_info(image):
    """(version, project name) from esp_app_desc_t."""
    d = image.read_bytes()[:256]
    if d[0] != 0xE9 or d[32:36] != bytes.fromhex("3254cdab"):
        die(f"{image} is not an ESP32 application")
    return tuple(d[o:o + 32].split(b"\0")[0].decode() for o in (48, 80))


def check_sdkconfig(path, chip):
    """An sdkconfig generated earlier silently keeps old options."""
    have = path.read_text().splitlines()
    want = {}
    for f in ("sdkconfig.defaults", f"sdkconfig.defaults.{chip}"):
        want.update(re.findall(r"^(CONFIG_\w+)=(.*)$", (ROOT / f).read_text(), re.M))
    for k, v in want.items():
        if (f"# {k} is not set" if v == "n" else f"{k}={v}") not in have and not (v == "n" and not any(
                x.startswith(k + "=") for x in have)):
            die(f"{path} is older than sdkconfig.defaults ({k}): delete it and build again")
    # local test values survive in sdkconfig; devices would look for updates there for ever
    for k, v in re.findall(r"config (EH_FW_RELEASES_\w+)\n(?:.*\n)*?\s+default (\".*\")", KCONFIG.read_text()):
        if f"CONFIG_{k}={v}" not in have:
            die(f"{path}: CONFIG_{k} is not {v}")


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def cmd_build(a):
    ver, key = version(), Path(os.environ.get("EH_SIGNING_KEY", KEYS[0]))
    if not key.exists():
        die(f"no signing key at {key}")
    if public_der(key) not in device_keys():
        die(f"{key} does not belong to main/fw_keys.h: no device would accept it")
    source = {"commit": git("rev-parse", "HEAD"), "dirty": bool(git("status", "--porcelain"))}
    if source["dirty"] and not a.allow_dirty:
        die("uncommitted changes: a release is built from a commit (--allow-dirty for a test)")
    notes = Path(a.notes).read_text()
    out = ROOT / "dist" / f"v{ver}"
    out.mkdir(parents=True, exist_ok=True)
    images, fulls = {}, []
    for chip in a.chips.split(","):
        bdir, extra, flash, slot = CHIPS[chip]
        idf("idf.py", "-B", bdir, *extra, "build")
        check_sdkconfig(ROOT / ("sdkconfig" if chip == "esp32c3" else f"{bdir}/sdkconfig"), chip)
        app = out / f"esphole-{ver}-{chip}-app.bin"
        shutil.copy(ROOT / bdir / "esphole.bin", app)
        if app.stat().st_size > slot:
            die(f"{app.name} does not fit into a firmware slot")
        full = out / f"esphole-{ver}-{chip}-{flash}.bin"
        idf("bash", "-c", 'cd "$0" && python -m esptool --chip "$1" merge_bin -o "$2" @flash_args',
            ROOT / bdir, chip, full)
        images[chip] = app
        fulls.append(full)
    (out / MANIFEST).write_bytes(manifest_file(ver, notes, images, key))
    files = sorted([*images.values(), *fulls, out / MANIFEST])
    (out / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files))
    shutil.copy(a.notes, out / "NOTES.md")
    (out / "SOURCE.json").write_text(json.dumps(source) + "\n")  # not uploaded, see check_source()
    verify(out, ver)
    print(f"\n{out}\nNext: tools/release.py publish")


def check_source(d):
    """The commit the files were built from; it becomes the tag of the release."""
    s = json.loads((d / "SOURCE.json").read_text())
    if s["dirty"]:
        die("built with uncommitted changes (--allow-dirty): commit and build again")
    if not git("branch", "-r", "--contains", s["commit"]):
        die(f"commit {s['commit'][:10]} is not on GitHub yet: push it first")
    return s["commit"]


def verify(d, ver):
    raw = (d / MANIFEST).read_bytes()
    line, body = raw.split(b"\n", 1)
    k = check_signature(base64.b64decode(line, validate=True), body)
    if k is None:
        die("the signature does not match main/fw_keys.h")
    m = json.loads(body)
    if m["product"] != "esphole" or (ver and m["version"] != ver):
        die("wrong product or version in the manifest")
    for chip, i in m["images"].items():
        p = d / i["file"]
        if p.stat().st_size != i["size"] or hashlib.sha256(p.read_bytes()).hexdigest() != i["sha256"]:
            die(f"{p.name} does not match the manifest")
        if app_info(p) != (m["version"], "esphole"):
            die(f"{p.name} contains {app_info(p)}, not version {m['version']}")
        print(f"ok  {p.name}  {i['size']} bytes, layout {i['layout']}, {chip}")
    sums = [line.split("  ", 1) for line in (d / "SHA256SUMS").read_text().splitlines()]
    if not {MANIFEST, *(i["file"] for i in m["images"].values())} <= {n for _, n in sums}:
        die("SHA256SUMS is not complete")
    for h, name in sums:
        if hashlib.sha256((d / name).read_bytes()).hexdigest() != h:
            die(f"{name} was changed after the build (SHA256SUMS)")
    print(f"ok  signature ({'release' if k == 0 else 'backup'} key), version {m['version']}")
    return m


def cmd_verify(a):
    verify(Path(a.dir) if a.dir else ROOT / "dist" / f"v{version()}", None)


def draft_command(ver, d, files, head, prerelease):
    return ["gh", "release", "create", f"v{ver}", "--draft", *(["--prerelease"] if prerelease else []),
            "--target", head, "--title", f"EspHole {ver}", "--notes-file", d / "NOTES.md", *files]


def cmd_publish(a):
    ver = version()
    d = ROOT / "dist" / f"v{ver}"
    if not d.is_dir():
        die("nothing built, run: tools/release.py build --notes FILE")
    verify(d, ver)
    head = check_source(d)
    files = [d / line.split()[1] for line in (d / "SHA256SUMS").read_text().splitlines()] + [d / "SHA256SUMS"]
    run(*draft_command(ver, d, files, head, a.prerelease), cwd=ROOT)
    print("Draft created, nobody is offered it yet. Check it on GitHub and publish it there: as a pre-release for\n"
          "devices that asked for them, or as the latest release for all.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").set_defaults(f=cmd_keygen)
    b = sub.add_parser("build")
    b.add_argument("--notes", required=True, help="Markdown file with the release notes")
    b.add_argument("--chips", default="esp32c3", help="comma separated: esp32c3,esp32s3 (default: tested hardware only)")
    b.add_argument("--allow-dirty", action="store_true")
    b.set_defaults(f=cmd_build)
    v = sub.add_parser("verify")
    v.add_argument("dir", nargs="?")
    v.set_defaults(f=cmd_verify)
    p = sub.add_parser("publish")
    p.add_argument("--prerelease", action="store_true", help="tick \"pre-release\" in the draft (can be changed on GitHub)")
    p.set_defaults(f=cmd_publish)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
