#!/usr/bin/env python3
"""Independent reference for the SEAM-19 §3.17 / §3.20 `0x8032 InstallationRecord` host-journal payload
(payload_versions 1 and 2; SEAM-19 owner ruling Q4, SEAM-16 owner ruling on key 6): golden vectors for crates/nv-stx-config
(`installation_record`). Written from the payload rules with dcbor_ref.py's hand-encoder (RFC 8949 §4.2.1), never from
the Rust codec.

Keys: 1 installation_id (bstr 16, a SEAM-02 InstallationId, never all-zero), 2 instance (tstr, one of the closed
hostable provider list cp-023, cp-020), 3 artifact (bstr 32), 4 generation (uint 1..2^53-1), 5 state (uint: 1 activating,
2 active, 3 failed, 4 removed, 5 revoked), 6 dep_code (tstr, a registered SEAM-20 code name of any domain, present iff
state 3), 7 floor (uint >= 1, present iff state 5). Every other key is refused.

payload_version 2 (S2.2 task 5b; the CDDL's rule "a new field is payload_version 2") is version 1's map plus key 8
desired (uint, exactly 2 = disabled, required in version 2). Key 5 state stays the effective state, 1..5 in both
versions (the PATCH records the desired state only; the effective one follows the provider unit). Desired enabled is
key 8 absent and always version 1, so every record has one encoding. The SEAM-19 owner pins the two exact-shape rules:
key 8 in a version-1 body (any value) is UnknownKey, and a version-2 body without key 8, or with key 8 = 1 (enabled),
is DesiredShape (a second encoding of a version-1 record; its own refusal class, SEAM-19 owner ruling), checked before
every field rule.
Key 8 with any other value but 2 is Rule. A version-1-only reader refuses every version-2 body as
UnknownPayloadVersion(2) before reading it (the Rust test runs the accept-v2 vectors so).

The registered names are read from the `name = "..."` rows of schemas/errors/*.v1.toml, and every code name this
script uses as accepted (or as the unregistered refusal) is asserted present (or absent) there.

Lines:
  accept <label> <state-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion (SEAM-19 §5)
  accept-v2 <label> <state-code> <bytes>    decoded as payload_version 2
  refuse-v2 <label> <class> <bytes>         refused as payload_version 2 (class: DesiredShape, UnknownKey, Rule)
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh.

Run: python3 -I tools/fixture-ref/installation_record_ref.py [--print | --check]
"""

import glob
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "installation-record-v1.txt")

ACCEPTED_CODES = ["DEP_HELPER_REFUSED", "EXT_PACKAGE_REJECTED", "DEP_GENERATION_CONFLICT"]
UNREGISTERED_CODE = "DEP_NOT_A_REGISTERED_CODE"


def registered_names():
    names = set()
    for path in sorted(glob.glob(os.path.join(ROOT, "schemas", "errors", "*.v1.toml"))):
        with open(path) as f:
            for line in f:
                m = re.match(r'^name\s*=\s*"([^"]+)"\s*$', line)
                if m:
                    names.add(m.group(1))
    return names


NAMES = registered_names()
for _code in ACCEPTED_CODES:
    assert _code in NAMES, f"{_code} is not registered in schemas/errors/*.v1.toml"
assert UNREGISTERED_CODE not in NAMES, f"{UNREGISTERED_CODE} is registered; pick another unregistered name"
assert UNREGISTERED_CODE.lower() not in NAMES

IID = bytes(range(0x21, 0x31))
ART = hashlib.sha256(b"cp-020-release").digest()
MAX_GEN = (1 << 53) - 1

ACTIVATING, ACTIVE, FAILED, REMOVED, REVOKED = 1, 2, 3, 4, 5
ENABLED, DISABLED = 1, 2  # key 8, payload_version 2 only, and there only 2 (enabled is version 1, key 8 absent)


def rec(state, upd=None):
    r = {1: IID, 2: "cp-020", 3: ART, 4: 2, 5: state}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


ACCEPT = [
    ("activating", ACTIVATING, rec(ACTIVATING)),
    ("active", ACTIVE, rec(ACTIVE)),
    ("failed-dep-helper-refused", FAILED, rec(FAILED, {6: "DEP_HELPER_REFUSED"})),
    ("failed-ext-package-rejected", FAILED, rec(FAILED, {6: "EXT_PACKAGE_REJECTED"})),
    ("failed-dep-generation-conflict", FAILED, rec(FAILED, {6: "DEP_GENERATION_CONFLICT"})),
    ("removed", REMOVED, rec(REMOVED)),
    ("revoked-floor", REVOKED, rec(REVOKED, {7: 2})),
    ("cp-023-generation-1", ACTIVE, rec(ACTIVE, {2: "cp-023", 4: 1})),
    ("generation-max", ACTIVE, rec(ACTIVE, {4: MAX_GEN})),
]

REFUSE_VALUES = [
    ("unknown-key-0", "UnknownKey", {**rec(ACTIVE), 0: 0}),
    ("unknown-key-8", "UnknownKey", {**rec(ACTIVE), 8: 0}),
    ("desired-disabled-in-v1", "UnknownKey", rec(ACTIVE, {8: DISABLED})),
    ("desired-enabled-in-v1", "UnknownKey", rec(ACTIVE, {8: ENABLED})),
    ("dep-code-on-activating", "Rule", rec(ACTIVATING, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-active", "Rule", rec(ACTIVE, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-removed", "Rule", rec(REMOVED, {6: "DEP_HELPER_REFUSED"})),
    ("dep-code-on-revoked", "Rule", rec(REVOKED, {6: "DEP_HELPER_REFUSED", 7: 2})),
    ("no-dep-code-on-failed", "Rule", rec(FAILED)),
    ("dep-code-unregistered", "Rule", rec(FAILED, {6: UNREGISTERED_CODE})),
    ("dep-code-lowercase", "Rule", rec(FAILED, {6: "dep_helper_refused"})),
    ("dep-code-as-uint", "Rule", rec(FAILED, {6: 26})),
    ("floor-on-activating", "Rule", rec(ACTIVATING, {7: 2})),
    ("floor-on-failed", "Rule", rec(FAILED, {6: "DEP_HELPER_REFUSED", 7: 2})),
    ("no-floor-on-revoked", "Rule", rec(REVOKED)),
    ("floor-0", "Rule", rec(REVOKED, {7: 0})),
    ("generation-0", "Rule", rec(ACTIVE, {4: 0})),
    ("generation-2-53", "Rule", rec(ACTIVE, {4: 1 << 53})),
    ("instance-cp-099", "Rule", rec(ACTIVE, {2: "cp-099"})),
    ("instance-path", "Rule", rec(ACTIVE, {2: "../x"})),
    ("instance-as-bstr", "Rule", rec(ACTIVE, {2: b"cp-020"})),
    ("artifact-31-bytes", "Rule", rec(ACTIVE, {3: ART[:31]})),
    ("installation-id-15-bytes", "Rule", rec(ACTIVE, {1: IID[:15]})),
    ("installation-id-zero", "Rule", rec(ACTIVE, {1: bytes(16)})),  # SEAM-02 INV-DM-24
    ("state-0", "Rule", rec(0)),
    ("state-6", "Rule", rec(6)),
    ("missing-installation-id", "Rule", rec(ACTIVE, {1: None})),
    ("missing-instance", "Rule", rec(ACTIVE, {2: None})),
    ("missing-artifact", "Rule", rec(ACTIVE, {3: None})),
    ("missing-generation", "Rule", rec(ACTIVE, {4: None})),
    ("missing-state", "Rule", rec(ACTIVE, {5: None})),
    ("not-a-map", "Rule", [1, 2, 3]),
]

# payload_version 2: key 8 desired = 2 (disabled), required; the effective state any of 1..5 with its own key rules
ACCEPT_V2 = [
    ("disabled-active", ACTIVE, rec(ACTIVE, {8: DISABLED})),
    ("disabled-revoked", REVOKED, rec(REVOKED, {7: 2, 8: DISABLED})),
    ("disabled-failed", FAILED, rec(FAILED, {6: "DEP_HELPER_REFUSED", 8: DISABLED})),
    ("disabled-cp-023-generation-max", ACTIVE, rec(ACTIVE, {2: "cp-023", 4: MAX_GEN, 8: DISABLED})),
]

REFUSE_V2 = [
    # the owner's exact-shape rule: desired enabled is only ever version 1, so these are a second encoding
    # (DesiredShape), refused before the field rules (the third line also breaks the dep_code rule, which must not win)
    ("no-desired-in-v2", "DesiredShape", rec(ACTIVE)),
    ("desired-1-in-v2", "DesiredShape", rec(ACTIVE, {8: ENABLED})),
    ("no-desired-dep-code-on-active-v2", "DesiredShape", rec(ACTIVE, {6: "DEP_HELPER_REFUSED"})),
    ("desired-0-in-v2", "Rule", rec(ACTIVE, {8: 0})),
    ("desired-3-in-v2", "Rule", rec(ACTIVE, {8: 3})),
    ("desired-as-text", "Rule", rec(ACTIVE, {8: "disabled"})),
    ("state-6-in-v2", "Rule", rec(6, {8: DISABLED})),
    ("dep-code-on-active-v2", "Rule", rec(ACTIVE, {6: "DEP_HELPER_REFUSED", 8: DISABLED})),
    ("no-floor-on-revoked-v2", "Rule", rec(REVOKED, {8: DISABLED})),
    ("unknown-key-9", "UnknownKey", {**rec(ACTIVE, {8: DISABLED}), 9: 0}),
]


def noncanonical():
    good = enc(rec(ACTIVE))
    out = []
    # keys out of order: swap the first two entries of the top-level map (key 1 and key 2)
    k1 = enc(1) + enc(IID)
    k2 = enc(2) + enc("cp-020")
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 4's value 2 written as a one-byte-argument head (0x18 0x02)
    i = good.index(enc(4) + enc(2))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(4) + bytes([0x18, 0x02]) + good[i + 2:]))
    # an indefinite-length top-level map
    out.append(("indefinite-map", "Malformed", bytes([0xBF]) + good[1:] + bytes([0xFF])))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    # key 5 appended a second time, with the map head counting six entries
    assert good[0] == 0xA5
    out.append(("duplicate-key", "Malformed", head(5, 6) + good[1:] + enc(5) + enc(ACTIVE)))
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
    lines = [
        "# SEAM-19 §3.17/§3.20 0x8032 InstallationRecord payload v1 and v2: generated by "
        "tools/fixture-ref/installation_record_ref.py"
    ]
    for label, code, value in ACCEPT:
        lines.append(f"accept {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_VALUES:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under any payload_version but 1 and 2 is refused by type, before its bytes are read (§5).
    for version in (0, 3):
        lines.append(f"refuse-version payload-version-{version} {version} {packed(enc(rec(ACTIVE)))}")
    for label, code, value in ACCEPT_V2:
        lines.append(f"accept-v2 {label} {code} {packed(enc(value))}")
    for label, cls, value in REFUSE_V2:
        lines.append(f"refuse-v2 {label} {cls} {packed(enc(value))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("installation-record vectors up to date" if ok else f"installation-record vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
