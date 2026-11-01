#!/usr/bin/env python3
"""Independent reference for SEAM-02 DM slice 2 golden cases (CT-DM-02, CT-DM-16, CT-DM-22; M0 rule F24: shares no
code with nv-stx-types). Stdlib only; run with `python3 -I`.

  python3 -I tools/fixture-ref/dm_slice2.py --write   # (re)generate the three fixtures
  python3 -I tools/fixture-ref/dm_slice2.py --check   # exit 1 if a committed fixture differs from this reference

Sources: SEAM-02 §3.2 (ID text: `<prefix>_` + 26 lowercase Crockford base32 digits of the 130-bit big-endian value
whose top 2 bits are zero; all-zero invalid), §3.8 (generations: non-zero u64, decimal string, 8 bytes BE),
§3.16 (DM-CBE/1) and §3.16a (struct codes), §3.7 (ServiceRole codes), §3.12 (ProfileRef).
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "schemas/records/dm/fixtures"
CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def id_text(prefix, raw):
    v = int.from_bytes(raw, "big")  # 128 bits; as a 130-bit value the top 2 bits are zero
    digits = []
    for i in range(26):
        shift = 130 - 5 * (i + 1)
        digits.append(CROCKFORD[(v >> shift) & 0x1F])
    return prefix + "_" + "".join(digits)


def ids():
    kinds = [("tn", "TenantId"), ("ky", "KeyId"), ("kz", "RewrapCampaignId")]  # one DM, one KEY, one KMS kind
    values = [
        ("one", (1).to_bytes(16, "big")),
        ("max", b"\xff" * 16),
        ("ascending", bytes(range(16))),
        ("high-bit", b"\x80" + bytes(15)),
    ]
    valid = []
    for prefix, name in kinds:
        for vname, raw in values + [("sha256-of-name", hashlib.sha256(name.encode()).digest()[:16])]:
            valid.append({"kind": name, "prefix": prefix, "case": vname, "bytes_hex": raw.hex(),
                          "text": id_text(prefix, raw)})
    good = id_text("tn", bytes(range(16)))
    body = good[3:]
    invalid = [
        {"case": "all-zero (InvalidId)", "text": "tn_" + "0" * 26, "error": "InvalidId"},
        {"case": "uppercase", "text": "tn_" + body.upper(), "error": "NonCanonicalText"},
        {"case": "uppercase-prefix", "text": "TN_" + body, "error": "NonCanonicalText"},
        {"case": "letter-i", "text": "tn_" + body[:-1] + "i", "error": "NonCanonicalText"},
        {"case": "letter-l", "text": "tn_" + body[:-1] + "l", "error": "NonCanonicalText"},
        {"case": "letter-o", "text": "tn_" + body[:-1] + "o", "error": "NonCanonicalText"},
        {"case": "letter-u", "text": "tn_" + body[:-1] + "u", "error": "NonCanonicalText"},
        {"case": "top-bits-set", "text": "tn_8" + body[1:], "error": "NonCanonicalText"},
        {"case": "25-digits", "text": "tn_" + body[:-1], "error": "NonCanonicalText"},
        {"case": "27-digits", "text": "tn_" + body + "0", "error": "NonCanonicalText"},
        {"case": "padding", "text": "tn_" + body + "=", "error": "NonCanonicalText"},
        {"case": "wrong-prefix", "text": "ns_" + body, "error": "NonCanonicalText"},
        {"case": "no-separator", "text": "tn" + body, "error": "NonCanonicalText"},
        {"case": "dash-separator", "text": "tn-" + body, "error": "NonCanonicalText"},
        {"case": "empty", "text": "", "error": "NonCanonicalText"},
    ]
    return {
        "description": "Golden cases for TypedId (SEAM-02 §3.2, §3.16; CT-DM-02, CT-DM-22): `valid` maps the 16 DM-CBE "
        "bytes to the canonical text for several kinds; every `invalid` text must be rejected by the TenantId parser "
        "with the named error.",
        "generator": "tools/fixture-ref/dm_slice2.py (Python int/hashlib; shares no code with nv-stx-types)",
        "seam": "SEAM-02",
        "valid": valid,
        "invalid": invalid,
    }


def generations():
    values = [1, 2, 255, 2**32, 2**53 + 1, 2**64 - 1]
    valid = [{"value": str(v), "cbe_hex": struct.pack(">Q", v).hex(), "json": json.dumps(str(v))} for v in values]
    invalid_text = ["0", "01", "+1", "-1", "", " 1", "1 ", "18446744073709551616", "1e3", "0x10", "1.0"]
    invalid_json = ["7", "null", "\"07\"", "\"0\"", "[\"7\"]", "{\"g\":\"7\"}", "7.0", "true"]
    invalid_cbe = [bytes(8).hex(), bytes(7).hex(), "00" * 9]
    return {
        "description": "Golden cases for Generation<K> (SEAM-02 §3.8, §3.16; CT-DM-16, CT-DM-22): a non-zero u64, DM-CBE "
        "8 bytes big-endian, text and JSON a decimal string with no sign or leading zeros. Invalid texts are "
        "NonCanonicalText; invalid JSON documents fail to deserialize; invalid DM-CBE is MalformedEncoding.",
        "generator": "tools/fixture-ref/dm_slice2.py (Python struct; shares no code with nv-stx-types)",
        "seam": "SEAM-02",
        "valid": valid,
        "invalid_text": invalid_text,
        "invalid_json": invalid_json,
        "invalid_cbe_hex": invalid_cbe,
    }


def canon():
    tenant = bytes([0x11] * 16)
    namespace = bytes([0x22] * 16)
    b = bytearray()
    b += struct.pack(">HH", 0x0201, 1)          # struct header: code 0x0201, schema version 1
    b += tenant + namespace                     # NamespaceScope: tenant ID then namespace ID
    b += b"\x01" + struct.pack(">Q", 7)          # Option<NamespaceEpoch>: Some(7)
    b += b"\x01"                                 # bool true
    b += bytes([10]) + b"hybrid-kms" + struct.pack(">H", 1)   # ProfileRef ("hybrid-kms", 1)
    roles = sorted(struct.pack(">H", c) for c in (4, 1))      # set {Kms = 4, Agent = 1}, sorted by encoding
    b += struct.pack(">I", len(roles)) + b"".join(roles)
    good = bytes(b)
    off_bool = 4 + 32 + 9
    off_set = off_bool + 1 + 1 + 10 + 2
    neg = [
        ("truncated", good[:-1]),
        ("trailing-byte", good + b"\x00"),
        ("bool-2", good[:off_bool] + b"\x02" + good[off_bool + 1:]),
        ("option-tag-2", good[:36] + b"\x02" + good[37:]),
        ("unsorted-set", good[:off_set] + struct.pack(">I", 2) + struct.pack(">H", 4) + struct.pack(">H", 1)),
        ("duplicate-in-set", good[:off_set] + struct.pack(">I", 2) + struct.pack(">H", 4) * 2),
        ("set-count-beyond-input", good[:off_set] + struct.pack(">I", 0xFFFFFFFF)),
        ("struct-code-0000", b"\x00\x00" + good[2:]),
        ("struct-code-low-byte-00", b"\x02\x00" + good[2:]),
        ("struct-code-not-a-seam-0A01", b"\x0a\x01" + good[2:]),
        ("other-struct-code-0202", b"\x02\x02" + good[2:]),
        ("zero-tenant-id", good[:4] + bytes(16) + good[20:]),
    ]
    errors = {
        "struct-code-0000": "UnsupportedSchema", "struct-code-low-byte-00": "UnsupportedSchema",
        "struct-code-not-a-seam-0A01": "UnsupportedSchema", "other-struct-code-0202": "UnsupportedSchema",
        "zero-tenant-id": "InvalidId",
    }
    return {
        "description": "A DM-CBE/1 composite (SEAM-02 §3.16, §3.16a; CT-DM-22): struct header 0x0201 v1, NamespaceScope "
        "(0x11.., 0x22..), Option<NamespaceEpoch> Some(7), bool true, ProfileRef (hybrid-kms, 1), set of ServiceRole "
        "{Kms, Agent}. Every `invalid` case must be rejected with the named error.",
        "generator": "tools/fixture-ref/dm_slice2.py (Python struct; shares no code with nv-stx-types)",
        "seam": "SEAM-02",
        "valid_hex": good.hex(),
        "invalid": [{"case": n, "hex": h.hex(), "error": errors.get(n, "MalformedEncoding")} for n, h in neg],
    }


FILES = {
    OUT / "id/typed-id.v1.json": ids,
    OUT / "generation/generation.v1.json": generations,
    OUT / "canon/canon.v1.json": canon,
}


def render(fn):
    return json.dumps(fn(), indent=2, ensure_ascii=False) + "\n"


def main(argv):
    if argv[1:] == ["--write"]:
        for path, fn in FILES.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render(fn), encoding="utf-8")
            print(f"wrote {path.relative_to(ROOT)}")
        return 0
    if argv[1:] == ["--check"]:
        bad = 0
        for path, fn in FILES.items():
            have = path.read_text(encoding="utf-8") if path.exists() else ""
            if have != render(fn):
                print(f"MISMATCH: {path.relative_to(ROOT)}")
                bad = 1
        print("dm_slice2 check: " + ("FAIL" if bad else "pass"))
        return bad
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
