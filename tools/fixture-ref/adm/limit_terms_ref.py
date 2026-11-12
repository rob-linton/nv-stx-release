#!/usr/bin/env python3
"""Independent reference for SEAM-21 `BurstPolicy` and `LimitTerms` (§3.5), for CT-ADM-01's `limit-terms` fixture.

Written from the §3.5 text and the slice-1 encoding rules alone, sharing no code with the Rust crate
`nv-stx-admission` (M0 rule F24):
- BurstPolicy binary form (INVENTED in SEAM-21 slice 1, SEAM-21 changelog row owed): tag u8 (1 None, 2 UpToCeiling,
  3 Max) then a big-endian u64 only for 3; tag 0 and tags above 3 are invalid. JSON: {"mode": "none" |
  "up_to_ceiling" | "max", "value": "<decimal>"}, value only with max.
- LimitTerms binary form (INVENTED likewise): ceiling (LimitValue form: tag 1 Disabled, 2 UnlimitedWithinParent,
  3 Max + u64 BE) || guaranteed (u64 BE) || burst (BurstPolicy form), nothing after. JSON: {"ceiling": LimitValue,
  "guaranteed": "<decimal>", "burst": BurstPolicy}, every key required, no other key.

The fixture `schemas/records/adm/fixtures/limit-terms/v1/cases.json` is the output of `--print`, committed as is (the
path is skill-gated, so it is written with the editor, never by this script). `--check` compares the committed file
with a fresh rendering.

Usage (standard library only):
  python3 -I tools/fixture-ref/adm/limit_terms_ref.py --print
  python3 -I tools/fixture-ref/adm/limit_terms_ref.py --check
"""
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "schemas" / "records" / "adm" / "fixtures" / "limit-terms" / "v1" / "cases.json"
U64_MAX = 2**64 - 1

CEILING_TAG = {"disabled": 1, "unlimited_within_parent": 2, "max": 3}
BURST_TAG = {"none": 1, "up_to_ceiling": 2, "max": 3}


def tagged(table, mode, n):
    return bytes([table[mode]]) + (struct.pack(">Q", n) if mode == "max" else b"")


def wire(mode, n):
    return {"mode": mode, **({"value": str(n)} if mode == "max" else {})}


def terms_binary(c, cn, g, b, bn):
    return tagged(CEILING_TAG, c, cn) + struct.pack(">Q", g) + tagged(BURST_TAG, b, bn)


def terms_json(c, cn, g, b, bn):
    return {"ceiling": wire(c, cn), "guaranteed": str(g), "burst": wire(b, bn)}


BURST_VALID = [
    ("none", "none", None),
    ("up-to-ceiling", "up_to_ceiling", None),
    ("max-zero", "max", 0),
    ("max-u64-max", "max", U64_MAX),
]

# (case, ceiling mode, ceiling n, guaranteed, burst mode, burst n)
TERMS_VALID = [
    ("default-unlimited", "unlimited_within_parent", None, 0, "none", None),
    ("default-disabled", "disabled", None, 0, "none", None),
    ("one-tib-none", "max", 1_099_511_627_776, 0, "none", None),
    ("max-zero-up-to-ceiling", "max", 0, 0, "up_to_ceiling", None),
    ("guaranteed-burst-max", "max", 1000, 10, "max", 500),
    ("all-u64-max", "max", U64_MAX, U64_MAX, "max", U64_MAX),
]

BURST_JSON_REJECT = [
    ("bare-string", "none"),
    ("null", None),
    ("number-value", {"mode": "max", "value": 5}),
    ("max-without-value", {"mode": "max"}),
    ("none-with-value", {"mode": "none", "value": "0"}),
    ("unknown-mode", {"mode": "unlimited"}),
    ("unknown-key", {"mode": "none", "x": 1}),
    ("leading-zero", {"mode": "max", "value": "01"}),
]

BURST_BIN_REJECT = [
    ("empty", ""),
    ("tag-zero", "00"),
    ("tag-four", "04"),
    ("max-truncated", "03" + "00" * 7),
    ("none-trailing", "0100"),
]

TERMS_JSON_REJECT = [
    ("no-burst", {"ceiling": wire("max", 1), "guaranteed": "0"}),
    ("no-guaranteed", {"ceiling": wire("max", 1), "burst": wire("none", None)}),
    ("numeric-guaranteed", {"ceiling": wire("max", 1), "guaranteed": 0, "burst": wire("none", None)}),
    ("negative-guaranteed", {"ceiling": wire("max", 1), "guaranteed": "-1", "burst": wire("none", None)}),
    ("unknown-key", {"ceiling": wire("max", 1), "guaranteed": "0", "burst": wire("none", None), "x": "1"}),
    ("bad-ceiling", {"ceiling": wire("unlimited", None), "guaranteed": "0", "burst": wire("none", None)}),
]

TERMS_BIN_REJECT = [
    ("empty", ""),
    ("ceiling-tag-zero", "00" + "00" * 8 + "01"),
    ("burst-tag-zero", "02" + "00" * 8 + "00"),
    ("no-burst", "02" + "00" * 8),
    ("short-guaranteed", "02" + "00" * 7),
    ("trailing", "02" + "00" * 8 + "01" + "00"),
    ("burst-max-truncated", "02" + "00" * 8 + "03" + "00" * 7),
]


def render():
    doc = {
        "seam": "SEAM-21",
        "section": "3.5",
        "ct": "CT-ADM-01",
        "burst_valid": [
            {"case": c, "json": wire(m, n), "binary_hex": tagged(BURST_TAG, m, n).hex()}
            for c, m, n in BURST_VALID
        ],
        "terms_valid": [
            {"case": t[0], "json": terms_json(*t[1:]), "binary_hex": terms_binary(*t[1:]).hex()}
            for t in TERMS_VALID
        ],
        "burst_json_reject": [{"case": c, "json": j} for c, j in BURST_JSON_REJECT],
        "burst_binary_reject": [{"case": c, "binary_hex": h} for c, h in BURST_BIN_REJECT],
        "terms_json_reject": [{"case": c, "json": j} for c, j in TERMS_JSON_REJECT],
        "terms_binary_reject": [{"case": c, "binary_hex": h} for c, h in TERMS_BIN_REJECT],
    }
    return json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n"


def main(argv):
    if argv[1:] == ["--print"]:
        sys.stdout.write(render())
        return 0
    if argv[1:] == ["--check"]:
        ok = FIXTURE.exists() and FIXTURE.read_text(encoding="utf-8") == render()
        if not ok:
            print(f"limit_terms_ref: {FIXTURE} differs from the reference")
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
