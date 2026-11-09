#!/usr/bin/env python3
"""Independent reference for the host-journal `0x0031 UploadProgress` payload (payload_version 1; SEAM-19 §3.20
registry row 0x0031, payload text a seam note of WP-D0-07 S1.7 PR-2a): golden vectors for crates/nv-stx-config
(`upload_progress`). Written from the payload rules with dcbor_ref.py's hand-encoder (RFC 8949 §4.2.1), never from the
Rust codec.

Keys (all required): 1 upload_id (bstr 16, never all-zero), 2 owner (bstr 16, never all-zero), 3 artifact_kind (tstr,
one of the nine SEAM-02 §3.7c ArtifactKind text forms), 4 package_id, 5 release_id, 6 version (tstr, 1..256 bytes each),
7 expected_digest (bstr 32), 8 total_size (uint >= 1), 9 expires_at_ms (uint), 10 state (uint: 1 open, 2 completing,
3 verified, 4 failed, 5 aborted, 6 expired; never 0), 11 received (array of at most 256 [start, end] uint pairs with
start < end <= total_size and each start >= the previous end), 12 idempotency_key (tstr, 1..256 bytes),
13 request_digest (bstr 32). Any other key is refused.

Lines:
  accept <label> <state-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh.

Run: python3 -I tools/fixture-ref/upload_progress_ref.py [--print | --check]
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "upload-progress-v1.txt")

UID = bytes(range(0x10, 0x20))
OWNER = bytes(range(0xA0, 0xB0))
DIGEST = hashlib.sha256(b"artifact").digest()
REQUEST = hashlib.sha256(b"reservation body").digest()
TOTAL = 3000
KINDS = ["core", "data-service", "kms-service", "management-service", "provider", "plugin", "native-dependency",
         "third-party-runtime", "profile"]


def rec(state, upd=None):
    r = {1: UID, 2: OWNER, 3: "core", 4: "nv-stx-fixture", 5: "fixture-0.3.0", 6: "0.3.0", 7: DIGEST, 8: TOTAL,
         9: 1_793_577_600_000, 10: state, 11: [[0, 1000]], 12: "ik_0123456789abcdef", 13: REQUEST}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


def spaced(n):
    """n disjoint, non-adjacent one-byte ranges: [0,1], [2,3], ..."""
    return [[2 * i, 2 * i + 1] for i in range(n)]


ACCEPT = [
    ("open-empty", 1, rec(1, {11: []})),
    ("open-one-range", 1, rec(1)),
    ("open-two-ranges", 1, rec(1, {11: [[0, 1000], [2000, 3000]]})),
    ("open-adjacent-ranges", 1, rec(1, {11: [[0, 1000], [1000, 2000]]})),
    ("completing", 2, rec(2, {11: [[0, TOTAL]]})),
    ("verified", 3, rec(3, {11: [[0, TOTAL]]})),
    ("failed", 4, rec(4, {11: [[0, TOTAL]]})),
    ("aborted", 5, rec(5)),
    ("expired", 6, rec(6, {11: []})),
    ("text-256", 1, rec(1, {4: "p" * 256, 5: "r" * 256, 6: "v" * 256, 12: "k" * 256})),
    ("text-utf8", 1, rec(1, {4: "paquet-été"})),
    ("ranges-256", 1, rec(1, {8: 512, 11: spaced(256)})),
    ("total-size-1", 1, rec(1, {8: 1, 11: [[0, 1]]})),
    ("expires-zero", 1, rec(1, {9: 0})),
    ("large-total", 1, rec(1, {8: 2**40, 11: [[2**39, 2**40]]})),
]

REFUSE_VALUES = [
    ("unknown-key-14", "UnknownKey", {**rec(1), 14: 0}),
    ("unknown-key-0", "UnknownKey", {**rec(1), 0: 0}),
    ("text-key", "UnknownKey", {**rec(1), "x": 0}),
    ("state-0", "Rule", rec(0)),
    ("state-7", "Rule", rec(7)),
    ("state-as-text", "Rule", rec("open")),
    ("upload-id-zero", "Rule", rec(1, {1: bytes(16)})),  # SEAM-02 INV-DM-24: an all-zero PackageUploadId is invalid
    ("owner-zero", "Rule", rec(1, {2: bytes(16)})),
    ("upload-id-15", "Rule", rec(1, {1: UID[:15]})),
    ("owner-17", "Rule", rec(1, {2: OWNER + b"\0"})),
    ("kind-unknown", "Rule", rec(1, {3: "firmware"})),
    ("kind-retired-debug-tool", "Rule", rec(1, {3: "debug-tool"})),  # retired by operator ruling q78; never reuse
    ("kind-uppercase", "Rule", rec(1, {3: "Core"})),
    ("kind-snake", "Rule", rec(1, {3: "data_service"})),
    ("package-id-empty", "Rule", rec(1, {4: ""})),
    ("release-id-257", "Rule", rec(1, {5: "r" * 257})),
    ("version-bstr", "Rule", rec(1, {6: b"0.3.0"})),
    ("key-empty", "Rule", rec(1, {12: ""})),
    ("key-257", "Rule", rec(1, {12: "k" * 257})),
    ("digest-31", "Rule", rec(1, {7: DIGEST[:31]})),
    ("request-digest-33", "Rule", rec(1, {13: REQUEST + b"\0"})),
    ("total-size-0", "Rule", rec(1, {8: 0, 11: []})),
    ("range-end-past-total", "Rule", rec(1, {11: [[0, TOTAL + 1]]})),
    ("range-empty", "Rule", rec(1, {11: [[5, 5]]})),
    ("range-reversed", "Rule", rec(1, {11: [[10, 5]]})),
    ("ranges-out-of-order", "Rule", rec(1, {11: [[2000, 3000], [0, 1000]]})),
    ("ranges-overlap", "Rule", rec(1, {11: [[0, 1000], [999, 2000]]})),
    ("range-three-elements", "Rule", rec(1, {11: [[0, 1, 2]]})),
    ("range-not-array", "Rule", rec(1, {11: [5]})),
    ("received-not-array", "Rule", rec(1, {11: {0: 1}})),
    ("ranges-257", "Rule", rec(1, {8: 1024, 11: spaced(257)})),
    ("missing-owner", "Rule", rec(1, {2: None})),
    ("missing-received", "Rule", rec(1, {11: None})),
    ("missing-request-digest", "Rule", rec(1, {13: None})),
    ("not-a-map", "Rule", [1, 2, 3]),
]


def negative_expiry():
    """expires_at_ms as a negative integer (major type 1): key 9's value 0x20 (-1)."""
    good = enc(rec(1))
    assert good.count(enc(9) + enc(1_793_577_600_000)) == 1
    i = good.index(enc(9) + enc(1_793_577_600_000))
    n = len(enc(9) + enc(1_793_577_600_000))
    return good[:i] + enc(9) + bytes([0x20]) + good[i + n:]


def noncanonical():
    good = enc(rec(1))
    out = [("expires-negative", "Rule", negative_expiry())]
    # keys out of order: swap the first two entries of the top-level map (key 1 and key 2)
    k1 = enc(1) + enc(UID)
    k2 = enc(2) + enc(OWNER)
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 10's value 1 written as a one-byte-argument head (0x18 0x01)
    assert good.count(enc(10) + enc(1)) == 1
    i = good.index(enc(10) + enc(1))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(10) + bytes([0x18, 0x01]) + good[i + 2:]))
    out.append(("indefinite-map", "Malformed", bytes([0xBF]) + good[1:] + bytes([0xFF])))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    out.append(("duplicate-key", "Malformed", head(5, 14) + good[1:] + enc(10) + enc(1)))
    return out


RUN = 64


def packed(raw: bytes) -> str:
    """Hex with every run of at least RUN equal bytes written as "<hh>*<n>"."""
    parts, plain, i = [], bytearray(), 0
    while i < len(raw):
        j = i
        while j < len(raw) and raw[j] == raw[i]:
            j += 1
        if j - i >= RUN:
            if plain:
                parts.append(plain.hex())
                plain = bytearray()
            parts.append(f"{raw[i]:02x}*{j - i}")
        else:
            plain += raw[i:j]
        i = j
    if plain:
        parts.append(plain.hex())
    return "+".join(parts)


def render() -> str:
    assert len(KINDS) == 9
    lines = ["# 0x0031 UploadProgress payload v1: generated by tools/fixture-ref/upload_progress_ref.py"]
    for label, code, value in ACCEPT:
        lines.append(f"accept {label} {code} {packed(enc(value))}")
    for kind in KINDS:
        lines.append(f"accept kind-all-{kind} 1 {packed(enc(rec(1, {3: kind})))}")
    for label, cls, value in REFUSE_VALUES:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under any other payload_version is refused by type, before its bytes are read.
    for version in (0, 2):
        lines.append(f"refuse-version payload-version-{version} {version} {packed(enc(rec(1)))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("upload-progress vectors up to date" if ok else f"upload-progress vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
