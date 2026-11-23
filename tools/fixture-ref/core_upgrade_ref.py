#!/usr/bin/env python3
"""Independent reference for the SEAM-19 0.23 §3.18 `0x8041 CoreUpgrade` host-journal payload (payload_version 1):
golden vectors for crates/nv-stx-config (`upgrade_record`). Written from the seam text with dcbor_ref.py's hand-encoder
(RFC 8949 §4.2.1), never from the Rust codec (nv-stx's ruling D4, 2 November 2026).

Keys: 1 upgrade_id (bstr 16, never all-zero),2 to_digest (bstr 32), 3 from_digest (bstr 32), 4 expected_core_generation (uint),
5 expected_config_generation (uint; 0 = no config applied yet, XO ruling on SEAM-17 of 9 November 2026), 6 expected_development_epoch (uint >= 1), 7 state (uint 1..13, the §3.18 code
table; 13 superseded_by_loaded, q134, XO 22 November 2026), 8 dep_code (tstr DEP_[A-Z0-9_]+, iff state 9 or 11), 9 drain ({1: 1} or {1: 2, 2: deadline_s 1..2^32-1}),
10 checks (exactly six [name_code = position, result 1|2, detail?] with detail a non-empty tstr of at most 1024 bytes),
11 loaded_digest_after_restart (bstr 32: required in states 6, 7 and 13, optional in 10, 11 and 12, forbidden otherwise).

Lines:
  accept <label> <state-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion (SEAM-19 §5)
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh (the 1 KiB
check details stay readable).

Run: python3 -I tools/fixture-ref/core_upgrade_ref.py [--print | --check]
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "core-upgrade-v1.txt")

UID = bytes(range(1, 17))
TO = hashlib.sha256(b"to-core").digest()
FROM = hashlib.sha256(b"from-core").digest()
NOT_REQUIRED = {1: 1}
REQUIRED = {1: 2, 2: 300}


def checks(fail=None, detail=None):
    out = []
    for i in range(1, 7):
        if fail == i:
            out.append([i, 2, detail] if detail is not None else [i, 2])
        else:
            out.append([i, 1])
    return out


def rec(state, upd=None):
    r = {1: UID, 2: TO, 3: FROM, 4: 7, 5: 12, 6: 3, 7: state, 9: NOT_REQUIRED, 10: checks()}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


ACCEPT = [
    ("planned", 1, rec(1)),
    ("started-required-drain", 2, rec(2, {9: REQUIRED})),
    ("draining", 3, rec(3, {9: REQUIRED})),
    ("installing", 4, rec(4)),
    ("restarting", 5, rec(5)),
    ("committing-loaded", 6, rec(6, {11: TO})),
    ("completed-loaded", 7, rec(7, {11: TO})),
    ("cancelled", 8, rec(8)),
    ("failed-before-boundary", 9,
     rec(9, {8: "DEP_TARGET_MISMATCH", 10: checks(2, "DEP_TARGET_MISMATCH (SEAM-19 step 5)")})),
    ("activation-uncertain-no-loaded", 10, rec(10)),
    ("activation-uncertain-loaded", 10, rec(10, {11: FROM})),
    ("failed-after-boundary", 11, rec(11, {8: "DEP_LOADED_DIGEST_MISMATCH"})),
    ("failed-after-boundary-loaded", 11, rec(11, {8: "DEP_LOADED_DIGEST_MISMATCH", 11: FROM})),
    ("reverted-uncommitted", 12, rec(12)),
    ("reverted-uncommitted-loaded", 12, rec(12, {11: TO})),
    # q134 (XO 22 November 2026): from's artifact is gone and the loaded core verifies; key 11 is that core
    ("superseded-by-loaded", 13, rec(13, {11: hashlib.sha256(b"loaded-core").digest()})),
    ("detail-1024", 9, rec(9, {8: "DEP_PRESET_UNFIT", 10: checks(5, "x" * 1024)})),
    ("max-deadline", 2, rec(2, {9: {1: 2, 2: 0xFFFFFFFF}})),
    ("zero-core-generation", 1, rec(1, {4: 0})),
    # XO ruling on SEAM-17 (9 November 2026): an explicit 0 is "no config applied yet"
    ("zero-config-generation", 1, rec(1, {5: 0})),
]

REFUSE_VALUES = [
    ("unknown-key-12", "UnknownKey", {**rec(1), 12: 0}),
    ("unknown-key-0", "UnknownKey", {**rec(1), 0: 0}),
    ("dep-code-on-planned", "Rule", rec(1, {8: "DEP_X"})),
    ("dep-code-on-activation-uncertain", "Rule", rec(10, {8: "DEP_X"})),
    ("no-dep-code-failed-after", "Rule", rec(11)),
    ("no-dep-code-failed-before", "Rule", rec(9)),
    ("dep-code-lowercase", "Rule", rec(9, {8: "dep_target_mismatch"})),
    ("dep-code-no-prefix", "Rule", rec(9, {8: "TARGET_MISMATCH"})),
    ("loaded-on-planned", "Rule", rec(1, {11: TO})),
    ("loaded-on-restarting", "Rule", rec(5, {11: TO})),
    ("no-loaded-on-completed", "Rule", rec(7)),
    ("no-loaded-on-committing", "Rule", rec(6)),
    ("no-loaded-on-superseded", "Rule", rec(13)),
    ("dep-code-on-superseded", "Rule", rec(13, {8: "DEP_X", 11: TO})),
    ("loaded-31-bytes", "Rule", rec(7, {11: TO[:31]})),
    ("state-0", "Rule", rec(0)),
    ("state-14", "Rule", rec(14, {11: TO})),
    ("state-as-text", "Rule", rec("planned")),
    ("five-checks", "Rule", rec(1, {10: checks()[:5]})),
    ("seven-checks", "Rule", rec(1, {10: checks() + [[7, 1]]})),
    ("checks-out-of-order", "Rule", rec(1, {10: [checks()[1], checks()[0]] + checks()[2:]})),
    ("check-result-3", "Rule", rec(1, {10: [[1, 3]] + checks()[1:]})),
    ("check-result-0", "Rule", rec(1, {10: [[1, 0]] + checks()[1:]})),
    ("check-detail-1025", "Rule", rec(9, {8: "DEP_X", 10: checks(1, "x" * 1025)})),
    ("check-detail-empty", "Rule", rec(9, {8: "DEP_X", 10: checks(1, "")})),
    ("check-four-elements", "Rule", rec(1, {10: [[1, 1, "a", "b"]] + checks()[1:]})),
    ("drain-required-zero", "Rule", rec(2, {9: {1: 2, 2: 0}})),
    ("drain-required-over-u32", "Rule", rec(2, {9: {1: 2, 2: 0x100000000}})),
    ("drain-required-no-deadline", "Rule", rec(2, {9: {1: 2}})),
    ("drain-not-required-with-deadline", "Rule", rec(2, {9: {1: 1, 2: 5}})),
    ("drain-mode-3", "Rule", rec(2, {9: {1: 3}})),
    ("drain-unknown-key", "Rule", rec(2, {9: {1: 1, 3: 0}})),
    ("upgrade-id-15", "Rule", rec(1, {1: UID[:15]})),
    ("upgrade-id-zero", "Rule", rec(1, {1: bytes(16)})),  # SEAM-02 INV-DM-24: an all-zero OperationId is invalid
    ("to-digest-33", "Rule", rec(1, {2: TO + b"\0"})),
    ("development-epoch-0", "Rule", rec(1, {6: 0})),
    ("missing-from-digest", "Rule", rec(1, {3: None})),
    ("missing-checks", "Rule", rec(1, {10: None})),
    ("not-a-map", "Rule", [1, 2, 3]),
]


def noncanonical():
    good = enc(rec(1))
    out = []
    # keys out of order: swap the first two entries of the top-level map (key 1 and key 2)
    k1 = enc(1) + enc(UID)
    k2 = enc(2) + enc(TO)
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 4's value 7 written as a one-byte-argument head (0x18 0x07)
    i = good.index(enc(4) + enc(7))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(4) + bytes([0x18, 0x07]) + good[i + 2:]))
    # an indefinite-length top-level map
    body = good[1:]
    out.append(("indefinite-map", "Malformed", bytes([0xBF]) + body + bytes([0xFF])))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    out.append(("duplicate-key", "Malformed", head(5, 10) + good[1:] + enc(4) + enc(7)))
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
    lines = ["# SEAM-19 0.23 §3.18 0x8041 CoreUpgrade payload v1: generated by tools/fixture-ref/core_upgrade_ref.py"]
    for label, code, value in ACCEPT:
        lines.append(f"accept {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_VALUES:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under any other payload_version is refused by type, before its bytes are read (§5).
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
        print("core-upgrade vectors up to date" if ok else f"core-upgrade vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
