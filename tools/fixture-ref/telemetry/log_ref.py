#!/usr/bin/env python3
"""Independent reference for SEAM-18 `nvstx.log.v1` records (§3.4), for CT-TEL-06's golden fixtures.

It builds each expected record from the §3.4 table and rules alone (keys, types, the 1 KiB message, 256 B field and
8 KiB record bounds, `"trunc":true` when anything is cut, secrets redacted, `origin`) and shares no code with the Rust
crate `nv-stx-telemetry` (M0 rule F24). The fixture is the expected JSON *object*: §3.4 fixes the keys and values, not
their order, so the test compares parsed objects and checks the line bounds separately.

The producer facts are the test's: `svc` "storage", `boot` 0, wall clock 1_762_429_200 s + 5 ns, `mono_ns` 42; no
time status, tenant or node is wired, so `clk` is `unqualified` (no `unc_ns`) and `scope` is `system`. Field values
whose names name a secret (`token`, `key`, `secret`, `password`, `credential` as a `_`-separated segment) are written
as "[redacted]". Not covered here (owed): `origin` other than `core` (plugin records arrive through `host.log`, which
has no code yet).

Usage (standard library only):
  python3 -I tools/fixture-ref/telemetry/log_ref.py --write   # (re)generate schemas/telemetry/fixtures/log/*.expect.json
  python3 -I tools/fixture-ref/telemetry/log_ref.py --check   # regenerate in memory and compare with the files
"""
import datetime
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "schemas" / "telemetry" / "fixtures" / "log"
TARGET = "ct_tel_06"
MAX_MSG, MAX_FIELD, MAX_RECORD = 1024, 256, 8192
SECRET_SEGMENTS = {"token", "key", "secret", "password", "credential"}
SECS, NANOS, MONO = 1_762_429_200, 5, 42


def ts():
    t = datetime.datetime.fromtimestamp(SECS, tz=datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{NANOS:09d}Z"


def cut(s, limit):
    b = s.encode("utf-8")
    if len(b) <= limit:
        return s, False
    b = b[:limit]
    while True:  # back off to a UTF-8 boundary
        try:
            return b.decode("utf-8"), True
        except UnicodeDecodeError:
            b = b[:-1]


def record(sev, msg, fields):
    trunc = False
    msg, c = cut(msg, MAX_MSG)
    trunc |= c
    f = {"target": TARGET}
    for name, value in fields:
        if isinstance(value, str):
            if SECRET_SEGMENTS & set(name.split("_")):
                value = "[redacted]"
            else:
                value, c = cut(value, MAX_FIELD)
                trunc |= c
        f[name] = value
    rec = {
        "schema": "nvstx.log.v1",
        "ts": ts(),
        "clk": "unqualified",
        "mono_ns": MONO,
        "sev": sev,
        "scope": "system",
        "svc": "storage",
        "boot": 0,
        "msg": msg,
        "f": f,
        "origin": "core",
    }
    if trunc:
        rec["trunc"] = True
    return rec


# The cases. The Rust test emits the same events (same level, message and fields, in this order).
CASES = {
    "basic": ("INFO", "pool opened", [("pool_count", 3), ("ready", True), ("ratio", 0.5), ("name", "p1")]),
    "secrets": (
        "WARN",
        "login refused",
        [("session_token", "s3cr3t-value"), ("private_key", "-----BEGIN"), ("user_count", 1)],
    ),
    "msg-cut": ("DEBUG", "a" * 1100, []),
    "field-cut": ("ERROR", "long detail", [("detail", "b" * 300)]),
    "multibyte-cut": ("INFO", "wide", [("detail", "é" * 200)]),  # 400 B: cut to 256 on a char boundary
    "escape": ("TRACE", 'q"b\\n\nt\tc\x01 é✓', [("note", 'x"y')]),
}

# The record-bound case is a property, not one object: 31 fields of 256 B (8,215 B of fields alone) cannot fit in 8 KiB, so the record is
# cut at a field boundary. The fixture states what must hold.
BOUND = {
    "case": "record-bound",
    "sev": "INFO",
    "msg": "many fields",
    "fields": [f"f{i:02}" for i in range(31)],
    "value": "c" * 256,
    "max_record_bytes": MAX_RECORD,
    "trunc": True,
    "rule": "every kept field is whole and the kept fields are a prefix of the emitted ones, in order",
}


def render():
    out = {f"{name}.expect.json": json.dumps(record(*c), ensure_ascii=False, sort_keys=True, indent=1) + "\n"
           for name, c in CASES.items()}
    out["record-bound.expect.json"] = json.dumps(BOUND, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    return out


def main(argv):
    files = render()
    if argv[1:] == ["--write"]:
        OUT.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (OUT / name).write_text(text, encoding="utf-8")
        print(f"wrote {len(files)} fixtures to {OUT}")
        return 0
    if argv[1:] == ["--check"]:
        bad = [n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_text(encoding="utf-8") != t]
        for n in bad:
            print(f"log_ref: {n} differs from the reference")
        return 1 if bad else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
