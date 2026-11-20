#!/usr/bin/env python3
"""Vendor library pins (WP-M0-09 task 1 part B2, plan P2): soname and file digest of every pinned vendor library.

For each pinned library the checker reads the ELF DT_SONAME with a small stdlib-only ELF parser (no readelf), and the
SHA-256 of the real file the pinned path resolves to, and compares both with vendor-pins.toml. The second oracle for
the soname is `readelf -d` in tools/qualify.sh.

The builder runs Python 3.10 (no tomllib), so the pins table is read by a minimal reader for exactly the shape this
file uses (`[profile.<p>.libs]` with one-line inline tables of strings); `--selftest` checks it against tomllib.

Usage:
  lib_pins.py check  --sysroot DIR --pins vendor-pins.toml --profile NAME [--require-ucx]   (UCX and NIXL)
  lib_pins.py emit   --sysroot DIR NAME=RELPATH [NAME=RELPATH ...]    # print measured TOML lines
  lib_pins.py selftest --pins vendor-pins.toml --profile NAME          # minimal reader == tomllib (Python >= 3.11)
"""
import argparse
import hashlib
import os
import re
import struct
import sys

PT_LOAD, PT_DYNAMIC = 1, 2
UNPINNED = "not-pinned:built-from-source"
DT_NULL, DT_STRTAB, DT_SONAME = 0, 5, 14


def elf_soname(path):
    """DT_SONAME of an ELF64 little-endian shared object, or None. Raises ValueError on a malformed file."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"{path}: not an ELF64 little-endian file")
    e_phoff, = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads, dyn = [], None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, off)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn = (p_offset, p_filesz)
    if dyn is None:
        return None

    def vaddr_to_off(v):
        for vaddr, offset, size in loads:
            if vaddr <= v < vaddr + size:
                return offset + (v - vaddr)
        raise ValueError(f"{path}: address {v:#x} not in a PT_LOAD segment")

    strtab = soname_off = None
    for i in range(dyn[1] // 16):
        tag, val = struct.unpack_from("<qQ", data, dyn[0] + 16 * i)
        if tag == DT_NULL:
            break
        if tag == DT_STRTAB:
            strtab = val
        elif tag == DT_SONAME:
            soname_off = val
    if soname_off is None or strtab is None:
        return None
    start = vaddr_to_off(strtab) + soname_off
    end = data.index(b"\0", start)
    return data[start:end].decode()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve(sysroot, rel):
    """Follows symlinks inside the sysroot (absolute targets are re-rooted there)."""
    p = os.path.join(sysroot, rel)
    for _ in range(16):
        if not os.path.islink(p):
            return p
        t = os.readlink(p)
        p = os.path.join(sysroot, t.lstrip("/")) if os.path.isabs(t) else os.path.join(os.path.dirname(p), t)
    raise ValueError(f"{rel}: symlink loop")


ENTRY = re.compile(r'^([A-Za-z0-9_.+-]+)\s*=\s*\{(.*)\}\s*(#.*)?$')
FIELD = re.compile(r'([a-z_][a-z0-9_]*)\s*=\s*"([^"]*)"')  # field names include digits (sha256)


# The trees make-sysroot.sh builds from pinned source tarballs (--with-ucx; --with-nixl, S0.9 task 4).
SOURCE_BUILT = ("opt/ucx/lib/", "opt/nixl/lib/")


def built_from_source(rel):
    return os.path.normpath(rel).startswith(SOURCE_BUILT)


def read_libs(pins_path, profile):
    """Minimal reader: the [profile.<profile>.libs] table, one-line inline tables of string fields."""
    header = f"[profile.{profile}.libs]"
    libs, inside = {}, False
    with open(pins_path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("["):
                inside = line == header
                continue
            if not inside or not line or line.startswith("#"):
                continue
            m = ENTRY.match(line)
            if not m:
                raise ValueError(f"unparsable line in {header}: {line}")
            libs[m.group(1)] = dict(FIELD.findall(m.group(2)))
    return libs


def cmd_check(a):
    libs = read_libs(a.pins, a.profile)
    if not libs:
        print(f"NO DATA: no [profile.{a.profile}.libs] entries")
        return 2
    bad = checked = 0
    for name, want in sorted(libs.items()):
        missing = [k for k in ("path", "soname", "file", "sha256") if not want.get(k)]
        if missing:
            checked += 1
            bad += 1
            print(f"MISMATCH {name}: entry lacks {', '.join(missing)}")
            continue
        if (built_from_source(want["path"]) and not a.require_ucx
                and not os.path.exists(os.path.join(a.sysroot, want["path"]))):
            print(f"SKIP {name}: no UCX/NIXL build in this sysroot")
            continue
        checked += 1
        path = os.path.join(a.sysroot, want["path"])
        try:
            real = resolve(a.sysroot, want["path"])
            got = {"soname": elf_soname(real), "file": os.path.basename(real), "sha256": sha256(real)}
        except (OSError, ValueError, struct.error) as e:  # struct.error: a truncated or malformed ELF
            print(f"MISMATCH {name}: {e}")
            bad += 1
            continue
        keys = ["soname", "file", "sha256"]
        note = ""
        if want.get("sha256") == UNPINNED and not built_from_source(want["path"]):
            # Only the libraries make-sysroot.sh builds from source may be unpinned; a vendor .deb library never is.
            bad += 1
            print(f"MISMATCH {name} ({path}): sha256 may be unpinned only under {' or '.join(SOURCE_BUILT)}")
            continue
        if want.get("sha256") == UNPINNED:
            # A library built from a pinned source tarball in this run: its bytes embed the build paths, so only the
            # soname and file name are pinned (the source is pinned by its INDEX.md digest). Reported, never hidden.
            keys.remove("sha256")
            note = f" (sha256 not pinned: built from source; this build {got['sha256'][:16]}...)"
        diffs = [f"{k}: pinned {want.get(k)!r} measured {got[k]!r}" for k in keys if want.get(k) != got[k]]
        if diffs:
            bad += 1
            print(f"MISMATCH {name} ({path}): " + "; ".join(diffs))
        else:
            print(f"OK {name}: {got['soname']} -> {got['file']} sha256:{got['sha256'][:16]}...{note}")
    print(f"lib_pins checked={checked} mismatches={bad}")
    if checked == 0:
        return 2
    return 1 if bad else 0


def cmd_emit(a):
    for spec in a.libs:
        name, rel = spec.split("=", 1)
        real = resolve(a.sysroot, rel)
        print(f'{name} = {{ path = "{rel}", soname = "{elf_soname(real)}", file = "{os.path.basename(real)}", '
              f'sha256 = "{sha256(real)}" }}')
    return 0


def cmd_selftest(a):
    import tomllib  # Python >= 3.11 (workstation)
    with open(a.pins, "rb") as f:
        full = tomllib.load(f)
    want = full["profile"][a.profile]["libs"]
    got = read_libs(a.pins, a.profile)
    ok = {k: {kk: str(vv) for kk, vv in v.items()} for k, v in want.items()} == got
    print(f"selftest minimal-reader == tomllib: {ok} ({len(got)} entries)")
    return 0 if ok and got else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--sysroot", required=True)
    c.add_argument("--pins", required=True)
    c.add_argument("--profile", required=True)
    c.add_argument("--require-ucx", action="store_true")
    e = sub.add_parser("emit")
    e.add_argument("--sysroot", required=True)
    e.add_argument("libs", nargs="+")
    s = sub.add_parser("selftest")
    s.add_argument("--pins", required=True)
    s.add_argument("--profile", required=True)
    a = ap.parse_args()
    return {"check": cmd_check, "emit": cmd_emit, "selftest": cmd_selftest}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
