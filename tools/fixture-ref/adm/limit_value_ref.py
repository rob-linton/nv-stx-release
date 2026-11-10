#!/usr/bin/env python3
"""Independent reference for SEAM-21 `LimitValue` (§3.5), for CT-ADM-01's golden fixture.

Written from the §3.5 text alone and sharing no code with the Rust crate `nv-stx-admission` (M0 rule F24):
- binary record form: tag u8 (1 Disabled, 2 UnlimitedWithinParent, 3 Max) then a u64 only for 3, big-endian as every
  SEAM-02 DM-CBE integer; tag 0 is invalid;
- JSON form: {"mode": "disabled" | "unlimited_within_parent" | "max", "value": "<decimal>"}, value present only with
  max, every u64 a decimal string (no numeric sentinel, ADMIN §6 L210).

The fixture `schemas/records/adm/fixtures/limit-value/v1/cases.json` is the output of `--print`, committed as is
(the path is skill-gated, so it is written with the editor, never by this script). `--check` compares the committed
file with a fresh rendering.

Usage (standard library only):
  python3 -I tools/fixture-ref/adm/limit_value_ref.py --print
  python3 -I tools/fixture-ref/adm/limit_value_ref.py --check
"""
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "schemas" / "records" / "adm" / "fixtures" / "limit-value" / "v1" / "cases.json"
U64_MAX = 2**64 - 1


def binary(mode, n=None):
    tag = {"disabled": 1, "unlimited_within_parent": 2, "max": 3}[mode]
    return bytes([tag]) + (struct.pack(">Q", n) if mode == "max" else b"")


def wire(mode, n=None):
    return {"mode": mode, **({"value": str(n)} if mode == "max" else {})}


VALID = [
    ("disabled", "disabled", None),
    ("unlimited-within-parent", "unlimited_within_parent", None),
    ("max-zero", "max", 0),
    ("max-one", "max", 1),
    ("max-1tib", "max", 1_099_511_627_776),
    ("max-u64-max", "max", U64_MAX),
]

# JSON forms that must be refused: numeric sentinels, wrong shapes, non-canonical decimals.
JSON_REJECT = [
    ("bare-number", 0),
    ("bare-minus-one", -1),
    ("bare-string", "1024"),
    ("null", None),
    ("number-value", {"mode": "max", "value": 1024}),
    ("negative-value", {"mode": "max", "value": "-1"}),
    ("plus-sign", {"mode": "max", "value": "+1"}),
    ("leading-zero", {"mode": "max", "value": "01"}),
    ("empty-value", {"mode": "max", "value": ""}),
    ("overflow", {"mode": "max", "value": str(U64_MAX + 1)}),
    ("exponent", {"mode": "max", "value": "1e3"}),
    ("max-without-value", {"mode": "max"}),
    ("disabled-with-value", {"mode": "disabled", "value": "0"}),
    ("unlimited-with-value", {"mode": "unlimited_within_parent", "value": "5"}),
    ("unknown-mode", {"mode": "unlimited"}),
    ("mode-case", {"mode": "Max", "value": "1"}),
    ("unknown-key", {"mode": "disabled", "scope": "x"}),
    ("no-mode", {"value": "1"}),
]

# Binary forms that must be refused, as hex.
BIN_REJECT = [
    ("empty", ""),
    ("tag-zero", "00"),
    ("tag-four", "04"),
    ("tag-ff", "ff"),
    ("max-truncated", "03" + "00" * 7),
    ("max-no-value", "03"),
    ("disabled-trailing", "0100"),
    ("max-trailing", "03" + "00" * 8 + "00"),
]


def render():
    doc = {
        "seam": "SEAM-21",
        "section": "3.5",
        "ct": "CT-ADM-01",
        "valid": [
            {"case": c, "json": wire(m, n), "binary_hex": binary(m, n).hex(),
             "value": {"mode": m, **({"max": str(n)} if m == "max" else {})}}
            for c, m, n in VALID
        ],
        "json_reject": [{"case": c, "json": j} for c, j in JSON_REJECT],
        "binary_reject": [{"case": c, "binary_hex": h} for c, h in BIN_REJECT],
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"limit_value_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
