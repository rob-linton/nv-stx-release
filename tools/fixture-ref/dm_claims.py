#!/usr/bin/env python3
"""Independent reference for SEAM-02 `ClaimClass` DM-CBE golden cases (CT-DM-22; M0 rule F24: shares no code with
nv-stx-types). Stdlib only; run with `python3 -I`.

  python3 -I tools/fixture-ref/dm_claims.py --write   # (re)generate the fixture
  python3 -I tools/fixture-ref/dm_claims.py --check   # exit 1 if the committed fixture differs from this reference

Source of truth: SEAM-02 §3.7 (`HardwareMeasured = 1, AdministratorAuthorized = 2, RuntimeObserved = 3`, code 0
invalid) and §3.16 (an enum is its 2-byte variant code, big-endian, plus payload; ClaimClass has no payload).
"""

import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "schemas/records/dm/fixtures/claims/claim-class.v1.json"

CLASSES = [("HardwareMeasured", 1), ("AdministratorAuthorized", 2), ("RuntimeObserved", 3)]
INVALID = [0, 4, 0x00FF, 0x0100, 0x0101, 0x8001, 0xFFFF]


def cbe(code):
    return struct.pack(">H", code).hex()


def build():
    return {
        "description": "Golden cases for ClaimClass (SEAM-02 §3.7, §3.16; semantics SEAM-13 §3.7): `valid` gives each "
        "class's DM-CBE bytes (the 2-byte big-endian variant code, no payload); every `invalid_codes` entry must be "
        "rejected with UnknownRepresentation carrying the same code, never mapped to a class. CT-DM-22.",
        "generator": "tools/fixture-ref/dm_claims.py (Python struct; shares no code with nv-stx-types)",
        "seam": "SEAM-02",
        "valid": [{"name": n, "code": c, "cbe_hex": cbe(c)} for n, c in CLASSES],
        "invalid_codes": [{"code": c, "cbe_hex": cbe(c)} for c in INVALID],
    }


def render():
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main(argv):
    if argv[1:] == ["--write"]:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(render(), encoding="utf-8")
        print(f"wrote {FIXTURE.relative_to(ROOT)}")
        return 0
    if argv[1:] == ["--check"]:
        have = FIXTURE.read_text(encoding="utf-8") if FIXTURE.exists() else ""
        if have != render():
            print(f"MISMATCH: {FIXTURE.relative_to(ROOT)} differs from the reference")
            return 1
        print("dm_claims check: pass")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
