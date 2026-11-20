#!/usr/bin/env python3
"""Install vendored wheels into a virtual environment without pip and without the network (S0.9 task 4).

The aarch64 builder's Python 3.10 has neither pip nor ensurepip (qualify.sh tool inventory: "pip: absent"), so
make-sysroot.sh --with-nixl cannot run `pip install --no-index`. This does the PEP 427 install steps for the four NIXL
build tools (meson, ninja, pybind11, tomlkit; ninja is a platform wheel, the others pure):

  1. every file listed in the wheel's RECORD must match its recorded sha256 (the wheel itself was already checked
     against vendor/nvidia/INDEX.md by the caller); a file not in RECORD, or a RECORD entry without a hash (other than
     RECORD itself), refuses the wheel;
  2. purelib files go to the venv's site-packages; `<name>.data/scripts/*` to VENV/bin (mode 0755);
     `<name>.data/data/*` under VENV; `<name>.data/{purelib,platlib}/*` to site-packages; headers are refused (none of
     the four ships any);
  3. each [console_scripts] entry point becomes a VENV/bin wrapper run by the venv's python.

Usage: wheel_install.py VENV WHEEL [WHEEL ...]
"""
import base64
import configparser
import csv
import hashlib
import io
import os
import sys
import zipfile
from pathlib import Path, PurePosixPath


def die(msg):
    print(f"wheel_install: {msg}", file=sys.stderr)
    sys.exit(1)


def site_packages(venv):
    found = sorted(Path(venv).glob("lib/python3*/site-packages"))
    if len(found) != 1:
        die(f"cannot find the one site-packages of {venv} (found {len(found)})")
    return found[0]


def safe_rel(name):
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts:
        die(f"unsafe path in wheel: {name!r}")
    return p


def record_digest(entry):
    algo, _, b64 = entry.partition("=")
    if algo != "sha256" or not b64:
        return None
    return base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))


def install(venv, wheel):
    zf = zipfile.ZipFile(wheel)
    names = [n for n in zf.namelist() if not n.endswith("/")]
    dist_info = {n.split("/", 1)[0] for n in names if n.split("/", 1)[0].endswith(".dist-info")}
    if len(dist_info) != 1:
        die(f"{wheel}: expected one .dist-info directory, found {sorted(dist_info)}")
    di = dist_info.pop()
    wheel_meta = zf.read(f"{di}/WHEEL").decode()
    if "Wheel-Version: 1." not in wheel_meta:
        die(f"{wheel}: not a version 1 wheel")
    # Root-Is-Purelib false (ninja: a platform wheel) puts the root in platlib, the same site-packages in a venv.
    record = {}
    for row in csv.reader(io.StringIO(zf.read(f"{di}/RECORD").decode())):
        if row:
            record[row[0]] = row[1] if len(row) > 1 else ""
    for n in names:
        if n not in record:
            die(f"{wheel}: {n} is not listed in RECORD")
        if n == f"{di}/RECORD":
            continue
        want = record_digest(record[n])
        if want is None:
            die(f"{wheel}: RECORD has no sha256 for {n}")
        if hashlib.sha256(zf.read(n)).digest() != want:
            die(f"{wheel}: {n} does not match its RECORD sha256")
    sp = site_packages(venv)
    data_prefix = di[: -len(".dist-info")] + ".data/"
    written = 0
    for n in names:
        rel = safe_rel(n)
        if n.startswith(data_prefix):
            kind, _, rest = n[len(data_prefix):].partition("/")
            rest = safe_rel(rest)
            if kind == "scripts":
                dest, mode = Path(venv) / "bin" / rest, 0o755
            elif kind == "data":
                dest, mode = Path(venv) / rest, 0o644
            elif kind in ("purelib", "platlib"):
                dest, mode = sp / rest, 0o644
            else:
                die(f"{wheel}: unsupported .data kind {kind!r}")
        else:
            dest, mode = sp / rel, 0o644
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(zf.read(n))
        os.chmod(dest, mode)
        written += 1
    scripts = 0
    if f"{di}/entry_points.txt" in names:
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        cp.read_string(zf.read(f"{di}/entry_points.txt").decode())
        if cp.has_section("console_scripts"):
            for script, target in cp.items("console_scripts"):
                mod, _, func = target.partition(":")
                if not mod or not func or "/" in script:
                    die(f"{wheel}: bad console script {script} = {target}")
                path = Path(venv) / "bin" / script
                path.write_text(f"#!{Path(venv).resolve()}/bin/python3\nimport sys\nfrom {mod} import {func}\n"
                                f"sys.exit({func}())\n")
                os.chmod(path, 0o755)
                scripts += 1
    print(f"installed {Path(wheel).name}: {written} files, {scripts} console scripts (RECORD sha256 verified)")


def main():
    if len(sys.argv) < 3:
        die("usage: wheel_install.py VENV WHEEL [WHEEL ...]")
    venv = sys.argv[1]
    if not (Path(venv) / "bin" / "python3").exists():
        die(f"{venv} is not a virtual environment (no bin/python3)")
    for w in sys.argv[2:]:
        install(venv, w)


if __name__ == "__main__":
    main()
