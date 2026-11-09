#!/usr/bin/env python3
"""Independent reference for the host-journal `0x8030` payload, VerificationRecord + staged state (payload_version 1;
SEAM-19 §3.20 registry row 0x8030, §3.15 VerificationRecord, schemas/formats/verification-record.v1.schema.json; the
payload text a seam note of WP-D0-07 S1.7 PR-2b): golden vectors for crates/nv-stx-config (`staged_artifact`). Written
from the payload rules with dcbor_ref.py's hand-encoder (RFC 8949 §4.2.1), never from the Rust codec.

Keys: 1 artifact (bstr 32), 2 kind (tstr, one of the nine SEAM-02 §3.7c ArtifactKind text forms), 3 name (tstr,
^[a-z0-9-]{1,64}$), 4 version (tstr, 5..128 chars), 5 mode (uint: 1 production, 2 development), 6 development_epoch
(uint >= 1, present exactly when mode is 2), 7 signature_status (1 verified, 2 not_required_development),
8 provenance_status (1 verified, 2 unverified), 9 signers (array of at most 8 [key_id, alg, publisher_id]: key_id
^[a-z0-9][a-z0-9._-]{0,63}$, alg 1 ed25519 / 2 ecdsa-p256-sha256 / 3 ml-dsa-65, publisher_id ^[a-z0-9][a-z0-9.-]{0,63}$),
10 builder (optional tstr, 1..256 chars), 11 trust_generation (uint <= 2^53 - 1), 12 trust_timestamp_sequence
(optional uint, 1..2^53 - 1), 13 platform_match (array of unique codes: 1 triple, 2 cpu_features, 3 glibc, 4 kernel,
5 os, 6 bsp, 7 doca, 8 card, 9 elf_machine, 10 deployment_profile, 11 host_class), 14 verified_at_journal_seq (uint,
1..2^53 - 1), 15 verifier_version (tstr, 1..128 chars), 16 staged_state (uint: 1 staged; never 0), 17 upload_id
(bstr 16, never all-zero), 18 owner (bstr 16, never all-zero), 19 release_id (tstr, 1..256 bytes). Every key is
required except 6 (by rule), 10 and 12. Any other key is refused.

Lines:
  accept <label> <mode-code> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<bytes> is parts joined by "+": a part is lowercase hex, or "<hh>*<n>" for n >= 64 copies of the byte hh.

Run: python3 -I tools/fixture-ref/staged_artifact_ref.py [--print | --check]
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dcbor_ref import enc, head  # noqa: E402  (the independent RFC 8949 hand-encoder)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-config", "tests", "vectors", "staged-artifact-v1.txt")

DIGEST = hashlib.sha256(b"staged artifact").digest()
UID = bytes(range(0x20, 0x30))
OWNER = bytes(range(0xB0, 0xC0))
MAX_SAFE = 2**53 - 1
KINDS = ["core", "data-service", "kms-service", "management-service", "provider", "plugin", "native-dependency",
         "third-party-runtime", "profile"]


def rec(upd=None):
    """A production record: signed, provenance verified, one signer, card facts."""
    r = {1: DIGEST, 2: "core", 3: "nv-stx-fixture", 4: "0.3.0", 5: 1, 7: 1, 8: 1,
         9: [["fixture-release-1", 1, "nv-stx.fixture"]], 10: "nv-stx-x86-cross-build", 11: 3, 12: 42,
         13: [8, 2, 10, 9, 3, 4, 5, 6, 1], 14: 17, 15: "nv-stx-agent/0.1.0", 16: 1, 17: UID, 18: OWNER,
         19: "fixture-0.3.0"}
    r.update(upd or {})
    return {k: v for k, v in r.items() if v is not None}


def dev(upd=None):
    """A development record: unsigned, no trust policy, epoch 7."""
    base = {5: 2, 6: 7, 7: 2, 8: 2, 9: [], 10: None, 11: 0, 12: None}
    base.update(upd or {})
    return rec(base)


ACCEPT = [
    ("production", 1, rec()),
    ("development", 2, dev()),
    ("development-epoch-max", 2, dev({6: 2**64 - 1})),
    ("no-builder-no-timestamp", 1, rec({10: None, 12: None})),
    ("eight-signers", 1, rec({9: [[f"k{i}", 1 + i % 3, "p.example"] for i in range(8)]})),
    ("signer-patterns", 1, rec({9: [["0a._-" + "z" * 59, 2, "9b.-" + "y" * 60]]})),
    ("every-platform-fact", 1, rec({13: list(range(11, 0, -1))})),
    ("no-platform-fact", 1, rec({13: []})),
    ("bounds", 1, rec({3: "a" * 64, 4: "v" * 128, 10: "b" * 256, 11: MAX_SAFE, 12: MAX_SAFE, 14: MAX_SAFE,
                       15: "x" * 128, 19: "r" * 256})),
    ("short-texts", 1, rec({3: "a", 4: "1.0.0", 10: "b", 15: "x", 19: "r"})),
    ("utf8-chars", 1, rec({4: "é" * 128})),  # 128 chars, 256 bytes: the bound counts chars
    ("trust-generation-0", 1, rec({11: 0, 12: 1, 14: 1})),
]

REFUSE_VALUES = [
    ("unknown-key-20", "UnknownKey", {**rec(), 20: 0}),
    ("unknown-key-0", "UnknownKey", {**rec(), 0: 0}),
    ("text-key", "UnknownKey", {**rec(), "x": 0}),
    ("artifact-31", "Rule", rec({1: DIGEST[:31]})),
    ("kind-unknown", "Rule", rec({2: "firmware"})),
    ("kind-retired-debug-tool", "Rule", rec({2: "debug-tool"})),  # retired by operator ruling q78; never reuse
    ("name-uppercase", "Rule", rec({3: "NV-stx"})),
    ("name-65", "Rule", rec({3: "a" * 65})),
    ("version-4-chars", "Rule", rec({4: "0.30"})),
    ("version-129-chars", "Rule", rec({4: "v" * 129})),
    ("mode-0", "Rule", rec({5: 0})),
    ("mode-3", "Rule", rec({5: 3})),
    ("production-with-epoch", "Rule", rec({6: 1})),
    ("development-without-epoch", "Rule", dev({6: None})),
    ("development-epoch-0", "Rule", dev({6: 0})),
    ("signature-status-3", "Rule", rec({7: 3})),
    ("provenance-status-0", "Rule", rec({8: 0})),
    ("nine-signers", "Rule", rec({9: [[f"k{i}", 1, "p"] for i in range(9)]})),
    ("signer-alg-4", "Rule", rec({9: [["k", 4, "p"]]})),
    ("signer-key-id-leading-dot", "Rule", rec({9: [[".k", 1, "p"]]})),
    ("signer-publisher-underscore", "Rule", rec({9: [["k", 1, "p_x"]]})),
    ("signer-two-elements", "Rule", rec({9: [["k", 1]]})),
    ("builder-empty", "Rule", rec({10: ""})),
    ("builder-257-chars", "Rule", rec({10: "b" * 257})),
    ("trust-generation-past-safe", "Rule", rec({11: MAX_SAFE + 1})),
    ("trust-timestamp-sequence-0", "Rule", rec({12: 0})),
    ("platform-code-12", "Rule", rec({13: [12]})),
    ("platform-repeated", "Rule", rec({13: [1, 2, 1]})),
    ("seq-0", "Rule", rec({14: 0})),
    ("seq-past-safe", "Rule", rec({14: MAX_SAFE + 1})),
    ("verifier-version-empty", "Rule", rec({15: ""})),
    ("staged-state-0", "Rule", rec({16: 0})),
    ("staged-state-2", "Rule", rec({16: 2})),
    ("upload-id-zero", "Rule", rec({17: bytes(16)})),  # SEAM-02 INV-DM-24: an all-zero PackageUploadId is invalid
    ("owner-zero", "Rule", rec({18: bytes(16)})),
    ("release-id-257", "Rule", rec({19: "r" * 257})),
    ("missing-artifact", "Rule", rec({1: None})),
    ("missing-platform-match", "Rule", rec({13: None})),
    ("missing-owner", "Rule", rec({18: None})),
    ("not-a-map", "Rule", [1, 2, 3]),
]


def noncanonical():
    good = enc(rec())
    out = []
    # keys out of order: swap the first two entries of the top-level map (key 1 and key 2)
    k1 = enc(1) + enc(DIGEST)
    k2 = enc(2) + enc("core")
    assert good[0] == 0xB2, "the production record is an 18-entry map (one-byte head)"
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-out-of-order", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest head: key 16's value 1 written as a one-byte-argument head (0x18 0x01)
    assert good.count(enc(16) + enc(1)) == 1
    i = good.index(enc(16) + enc(1))
    out.append(("non-shortest-head", "Malformed", good[:i] + enc(16) + bytes([0x18, 0x01]) + good[i + 2:]))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    out.append(("duplicate-key", "Malformed", head(5, 19) + good[1:] + enc(16) + enc(1)))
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
    lines = ["# 0x8030 VerificationRecord + staged state payload v1: generated by tools/fixture-ref/staged_artifact_ref.py"]
    for label, mode, value in ACCEPT:
        lines.append(f"accept {label} {mode} {packed(enc(value))}")
    for kind in KINDS:
        lines.append(f"accept kind-all-{kind} 1 {packed(enc(rec({2: kind})))}")
    for label, cls, value in REFUSE_VALUES:
        lines.append(f"refuse {label} {cls} {packed(enc(value))}")
    for label, cls, raw in noncanonical():
        lines.append(f"refuse {label} {cls} {packed(raw)}")
    # A valid v1 body under any other payload_version is refused by type, before its bytes are read.
    for version in (0, 2):
        lines.append(f"refuse-version payload-version-{version} {version} {packed(enc(rec()))}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("staged-artifact vectors up to date" if ok else f"staged-artifact vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
