#!/usr/bin/env python3
"""Independent reference for the host-journal `0x8050 DevelopmentModeTransition` payload (payload_versions 1 and 2;
SEAM-19 §3.21; nv-stx3's rulings of 7 November 2026 (v1) and 14 November 2026 (v2), the payload text a seam note):
golden vectors for crates/nv-stx-config (`devmode_record`). Written from the payload rules with dcbor_ref.py's hand-encoder (RFC 8949 §4.2.1), never from the
Rust codec.

Keys: 1 mode (uint, a SEAM-19 §3.21 NodeMode tag: 0 production, 1 entering_development, 2 development, 3 disabling,
4 production_ineligible), 2 development_epoch (uint >= 1), 3 actor_uid (uint <= 2^32 - 1), 4 actor_tty (optional tstr,
1..64 bytes of printable ASCII 0x20..0x7e). Keys 1-3 are required. Any other key is refused (the sketch's
transition_step, workspace, requalification and session ID are not in v1).

v2 is the requalification record (the ProductionIneligible -> Production step) alone: keys 1-4 as v1, mode must be 0
(production), and key 5 `requalification` is required: a map {1..4 flags, each `true` (a stored false is refused),
5 rotated_key_epoch (uint >= 1), 6 fresh_admission {1 admission_id bstr 16, 2 issued_at_ms uint, 3 decision_sha256
bstr 32}}. Every key is required; any other key, at any level, is refused. Key 5 under v1 is UnknownKey.

Lines:
  accept <label> <mode-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
  refuse-v1 <label> <class> <bytes>   (v2 file) refused under payload_version 1
In the v1 file `refuse` lines decode under payload_version 1; in the v2 file under payload_version 2. Each refuse
vector breaks exactly one rule.
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh.

Run: python3 -I tools/fixture-ref/devmode_record_ref.py [--print | --check | --write]
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import N, enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "devmode-record-v1.txt")
OUT2 = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "devmode-record-v2.txt")

MODES = {0: "production", 1: "entering-development", 2: "development", 3: "disabling", 4: "production-ineligible"}
PRINTABLE = "".join(chr(c) for c in range(0x20, 0x7F))  # the 95 printable ASCII characters


def rec(upd=None):
    """An enable by root from a terminal: development at epoch 2."""
    r = {1: 2, 2: 2, 3: 0, 4: "pts/0"}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


ACCEPT = [
    ("enable-root-pts", 2, rec()),
    ("no-tty", 2, rec({4: None})),
    ("disable", 3, rec({1: 3, 2: 3})),
    ("epoch-1", 0, rec({1: 0, 2: 1})),
    ("epoch-max", 2, rec({2: 2**64 - 1})),
    ("uid-max", 2, rec({3: 2**32 - 1})),
    ("tty-one-byte", 2, rec({4: "x"})),
    ("tty-64-bytes", 2, rec({4: "t" * 64})),
    ("tty-every-printable-part-1", 2, rec({4: PRINTABLE[:64]})),
    ("tty-every-printable-part-2", 2, rec({4: PRINTABLE[64:]})),
]

REFUSE_VALUES = [
    ("unknown-key-5", "UnknownKey", {**rec(), 5: 0}),
    ("unknown-key-0", "UnknownKey", {**rec(), 0: 0}),
    ("text-key", "UnknownKey", {**rec(), "mode": 2}),
    ("negative-key", "UnknownKey", {**rec(), N(0): 0}),
    ("reserved-transition-step-as-key-5", "UnknownKey", {**rec(), 5: 1}),
    ("reserved-requalification-as-key-6", "UnknownKey", {**rec(), 6: {1: True}}),
    ("mode-5", "Rule", rec({1: 5})),
    ("mode-256", "Rule", rec({1: 256})),  # 256 as u8 would be 0, production: read unnarrowed
    ("mode-2-pow-64-minus-1", "Rule", rec({1: 2**64 - 1})),
    ("mode-text", "Rule", rec({1: "development"})),
    ("mode-negative", "Rule", rec({1: N(0)})),
    ("mode-missing", "Rule", rec({1: None})),
    ("epoch-0", "Rule", rec({2: 0})),
    ("epoch-text", "Rule", rec({2: "2"})),
    ("epoch-missing", "Rule", rec({2: None})),
    ("uid-2-pow-32", "Rule", rec({3: 2**32})),
    ("uid-negative", "Rule", rec({3: N(0)})),
    ("uid-bstr", "Rule", rec({3: b"\x00"})),
    ("uid-missing", "Rule", rec({3: None})),
    ("tty-empty", "Rule", rec({4: ""})),
    ("tty-65-bytes", "Rule", rec({4: "t" * 65})),
    ("tty-tab", "Rule", rec({4: "pts\t0"})),
    ("tty-del", "Rule", rec({4: "pts\x7f"})),
    ("tty-newline", "Rule", rec({4: "pts/0\n"})),
    ("tty-non-ascii", "Rule", rec({4: "pts/é"})),
    ("tty-bstr", "Rule", rec({4: b"pts/0"})),
    ("tty-null", "Rule", {**rec(), 4: None}),  # CBOR null (0xf6), not an absent key
    ("not-a-map", "Rule", [2, 2, 0]),
    ("empty-map", "Rule", {}),
]


def noncanonical():
    good = enc(rec())
    out = []
    k1 = enc(1) + enc(2)
    k2 = enc(2) + enc(2)
    assert good[0] == 0xA4, "the enable record is a 4-entry map (one-byte head)"
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 3's value 0 written with a one-byte argument (0x18 0x00)
    assert good.count(enc(3) + enc(0)) == 1
    i = good.index(enc(3) + enc(0))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(3) + bytes([0x18, 0x00]) + good[i + 2:]))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    out.append(("duplicate-key", "Malformed", head(5, 5) + good[1:] + enc(4) + enc("pts/1")))
    out.append(("indefinite-map", "Malformed", b"\xbf" + good[1:] + b"\xff"))
    out.append(("empty-input", "Malformed", b""))
    return out


def adm(upd=None):
    a = {1: bytes([0x5A]) * 16, 2: 1_793_491_200_001, 3: bytes([0xA5]) * 32}
    a.update(upd or {})
    return {k: v for k, v in a.items() if v is not None}


def rq(upd=None, admission=None):
    r = {1: True, 2: True, 3: True, 4: True, 5: 4, 6: adm(admission)}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


def rec2(upd=None, rq_upd=None, adm_upd=None):
    """A requalification by root from a terminal: production at epoch 3 (the disable's), key epoch 4."""
    r = {1: 0, 2: 3, 3: 0, 4: "pts/0", 5: rq(rq_upd, adm_upd)}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


ACCEPT2 = [
    ("requalify-root-pts", 0, rec2()),
    ("no-tty", 0, rec2({4: None})),
    ("rotated-epoch-1", 0, rec2(rq_upd={5: 1})),
    ("rotated-epoch-max", 0, rec2(rq_upd={5: 2**64 - 1})),
    ("issued-at-0", 0, rec2(adm_upd={2: 0})),
    ("issued-at-max", 0, rec2(adm_upd={2: 2**64 - 1})),
    ("admission-bytes-zero", 0, rec2(adm_upd={1: bytes(16), 3: bytes(32)})),
    ("admission-bytes-ff", 0, rec2(adm_upd={1: b"\xff" * 16, 3: b"\xff" * 32})),
    ("epoch-max", 0, rec2({2: 2**64 - 1})),
]

REFUSE2 = [
    ("no-requalification", "Rule", rec2({5: None})),
    ("requalification-null", "Rule", {**rec2(), 5: None}),
    ("requalification-array", "Rule", rec2({5: [True, True, True, True, 4]})),
    ("requalification-empty-map", "Rule", rec2({5: {}})),
    ("unknown-top-key-6", "UnknownKey", {**rec2(), 6: 0}),
    ("unknown-top-key-0", "UnknownKey", {**rec2(), 0: 0}),
    ("unknown-rq-key-7", "UnknownKey", rec2(rq_upd={7: True})),
    ("unknown-rq-key-0", "UnknownKey", rec2(rq_upd={0: True})),
    ("text-rq-key", "UnknownKey", {**rec2(), 5: {**rq(), "rotated_key_epoch": 4}}),
    ("unknown-admission-key-4", "UnknownKey", rec2(adm_upd={4: 0})),
    ("negative-admission-key", "UnknownKey", rec2(adm_upd={N(0): 0})),
    ("rotated-epoch-0", "Rule", rec2(rq_upd={5: 0})),
    ("rotated-epoch-text", "Rule", rec2(rq_upd={5: "4"})),
    ("rotated-epoch-negative", "Rule", rec2(rq_upd={5: N(0)})),
    ("rotated-epoch-missing", "Rule", rec2(rq_upd={5: None})),
    ("admission-missing", "Rule", rec2(rq_upd={6: None})),
    ("admission-array", "Rule", rec2(rq_upd={6: [bytes(16), 0, bytes(32)]})),
    ("admission-id-15", "Rule", rec2(adm_upd={1: bytes(15)})),
    ("admission-id-17", "Rule", rec2(adm_upd={1: bytes(17)})),
    ("admission-id-text", "Rule", rec2(adm_upd={1: "0" * 16})),
    ("admission-id-missing", "Rule", rec2(adm_upd={1: None})),
    ("issued-at-negative", "Rule", rec2(adm_upd={2: N(0)})),
    ("issued-at-text", "Rule", rec2(adm_upd={2: "1"})),
    ("issued-at-missing", "Rule", rec2(adm_upd={2: None})),
    ("sha256-31", "Rule", rec2(adm_upd={3: bytes(31)})),
    ("sha256-33", "Rule", rec2(adm_upd={3: bytes(33)})),
    ("sha256-missing", "Rule", rec2(adm_upd={3: None})),
    ("mode-256", "Rule", rec2({1: 256})),
    ("epoch-0", "Rule", rec2({2: 0})),
    ("uid-2-pow-32", "Rule", rec2({3: 2**32})),
    ("tty-empty", "Rule", rec2({4: ""})),
]
for k, name in [(1, "dev-artifacts-removed"), (2, "verified-core-restored"),
                (3, "verified-providers-and-config-restored"), (4, "state-sanitized-or-reprovisioned")]:
    REFUSE2.append((f"flag-false-{name}", "Rule", rec2(rq_upd={k: False})))
    REFUSE2.append((f"flag-missing-{name}", "Rule", rec2(rq_upd={k: None})))
    REFUSE2.append((f"flag-uint-{name}", "Rule", rec2(rq_upd={k: 1})))
    REFUSE2.append((f"flag-null-{name}", "Rule", {**rec2(), 5: {**rq(), k: None}}))
for code, name in MODES.items():
    if code != 0:
        # per nv-stx3's v2 ruling, key 5 travels only on the step to production
        REFUSE2.append((f"requalification-on-mode-{name}", "Rule", rec2({1: code})))


def noncanonical2():
    good = enc(rec2())
    out = []
    a = enc(adm())
    assert good.count(a) == 1 and a[0] == 0xA3
    k1 = enc(1) + enc(bytes([0x5A]) * 16)
    k2 = enc(2) + enc(1_793_491_200_001)
    assert a[1:1 + len(k1) + len(k2)] == k1 + k2
    swapped = a[:1] + k2 + k1 + a[1 + len(k1) + len(k2):]
    out.append(("nested-keys-out-of-order", "Malformed", good.replace(a, swapped)))
    out.append(("nested-indefinite-map", "Malformed", good.replace(a, b"\xbf" + a[1:] + b"\xff")))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    return out


def render2() -> str:
    lines = ["# 0x8050 DevelopmentModeTransition payload v2: generated by tools/fixture-ref/devmode_record_ref.py"]
    for label, mode, value in ACCEPT2:
        lines.append(f"accept {label} {mode} {packed(enc(value))}")
    for label, cls, value in REFUSE2:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical2():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # forward-only: key 5 is never read under v1, and a v1 record is never v2
    lines.append(f"refuse-v1 v2-record-under-v1 UnknownKey {packed(enc(rec2()))}")
    lines.append(f"refuse-v1 v2-record-no-tty-under-v1 UnknownKey {packed(enc(rec2({4: None})))}")
    lines.append(f"refuse v1-record-under-v2 Rule {packed(enc(rec()))}")
    lines.append(f"refuse v1-production-under-v2 Rule {packed(enc(rec({1: 0, 2: 3})))}")
    return "\n".join(lines) + "\n"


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
    return "+".join(parts) if parts else "-"


def render() -> str:
    assert len(PRINTABLE) == 95
    lines = ["# 0x8050 DevelopmentModeTransition payload v1: generated by tools/fixture-ref/devmode_record_ref.py"]
    for label, mode, value in ACCEPT:
        lines.append(f"accept {label} {mode} {packed(enc(value))}")
    for code, name in MODES.items():
        lines.append(f"accept mode-all-{name} {code} {packed(enc(rec({1: code})))}")
    for label, cls, value in REFUSE_VALUES:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under an unknown payload_version is refused by type, before its bytes are read (2 is the
    # requalification version: the v2 file covers it).
    for version in (0, 3, 65535):
        lines.append(f"refuse-version payload-version-{version} {version} {packed(enc(rec()))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    outs = [(OUT, render()), (OUT2, render2())]
    if "--print" in sys.argv:
        sys.stdout.write("".join(t for _, t in outs))
        return 0
    if "--check" in sys.argv:
        bad = [p for p, t in outs if not (os.path.exists(p) and open(p).read() == t)]
        print("devmode-record vectors up to date" if not bad else f"devmode-record vectors differ: {bad}")
        return 0 if not bad else 1
    if "--write" in sys.argv:
        for p, t in outs:
            with open(p, "w") as f:
                f.write(t)
        return 0
    sys.stdout.write("".join(t for _, t in outs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
