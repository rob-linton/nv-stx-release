#!/usr/bin/env python3
"""Independent reference for the host-journal record_type 0x0040 OperationRecord, payload_version 1: golden vectors for
crates/nv-stx-mgmt-api (`operation`). Written from the CDDL rule operation-record-v1 in
schemas/records/mgmt/host-journal-mgt.v1.cddl (SEAM-17 operations; S1.6 task 3 ruling S6-R13) with its own stdlib
hand-encoder (RFC 8949 §4.2.1, the same rules as dcbor_ref.py), never from the Rust codec.

One map with uint keys:
  1 operation_id (bstr 16, never all-zero), 2 kind (1 upload_complete, 2 plugin_installation, 3 service_upgrade; any
  other value, 0 included, is refused as UnknownKind), 3 state (1 queued, 2 running, 3 cancelling, 4 awaiting_reconciliation, 5 succeeded, 6 failed,
  7 cancelled), 4 target (tstr of 1..512 bytes), 5 initiated_by (tstr: "pr_" and 26 lowercase Crockford base32
  digits, the first 0-7, never the all-zero value), 6 origin (1 http_node, 2 http_cluster, 3 local_socket,
  4 console_channel, 5 recovery), ? 7 idempotency_key (tstr of 16..128 bytes), 8 development_epoch (uint >= 1),
  9 accepted_unix_ms (uint), ? 10 finished_unix_ms (uint; present iff state is 5, 6 or 7), ? 11 error_detail_code
  (tstr, a registered SEAM-20 detail code; present iff state is 6), 12 rev (uint >= 1).
Unknown keys and any payload_version other than 1 are refused.

The detail code is checked against the SEAM-20 registry text itself: a `name = "<CODE>"` line in a
schemas/errors/*.v1.toml file.

Lines:
  accept <label> <expect> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, UnknownKind, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<expect> is ";"-joined name=value fields (split at the first "="):
  id=<hex>;kind=<n>;state=<n>;target=<text>;by=<text>;origin=<n>;ikey=<text>|-;epoch=<n>;acc=<n>;fin=<n>|-;err=<text>|-;rev=<n>
<bytes> is lowercase hex.

Run: python3 -I tools/fixture-ref/mgt_operation_ref.py [--print | --check | --write]
"""

import glob
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-mgmt-api", "tests", "vectors", "host-journal-mgt-operation-v1.txt")

# ---- deterministic CBOR hand-encoder (RFC 8949 §4.2.1: shortest heads, definite lengths, map keys sorted by their
# encoded bytes). Standard library only.


def head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 0x100:
        return bytes([(major << 5) | 24, n])
    if n < 0x10000:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    if n < 0x100000000:
        return bytes([(major << 5) | 26]) + struct.pack(">I", n)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", n)


def enc(v) -> bytes:
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        assert v >= 0
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


# ---- SEAM-02 ID text: prefix "_" then 26 lowercase Crockford digits of the 130-bit value (2 zero bits + 128).
CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"


def id_text(prefix: str, raw: bytes) -> str:
    v = int.from_bytes(raw, "big")
    return prefix + "_" + "".join(CROCKFORD[(v >> (125 - 5 * i)) & 0x1F] for i in range(26))


def principal_text_ok(t) -> bool:
    if not isinstance(t, str) or not t.startswith("pr_"):
        return False
    d = t[3:]
    if len(d) != 26 or any(c not in CROCKFORD for c in d) or CROCKFORD.index(d[0]) > 7:
        return False
    return any(c != "0" for c in d)


def registered_codes() -> set:
    names = set()
    for path in glob.glob(os.path.join(ROOT, "schemas", "errors", "*.v1.toml")):
        with open(path) as f:
            names.update(re.findall(r'^name\s*=\s*"([A-Z0-9_]+)"', f.read(), re.M))
    return names


CODES = registered_codes()


def id16(tag: int) -> bytes:
    """A 16-byte non-zero ID: 0x40, then zeros, then the tag."""
    return bytes([0x40]) + bytes(14) + bytes([tag])


OP_ID = id16(0x17)
OP_ID2 = id16(0x18)
INITIATOR = id_text("pr", id16(0x65))
TARGET = "/v1/system/plugin-packages/uploads/up_1"
IKEY = "idem-key-0123456789abcdef"
ACCEPTED = 1_762_560_000_000
FINISHED = 1_762_560_004_250
FAIL_CODE = "DEP_ARTIFACT_DIGEST_MISMATCH"
TERMINAL = (5, 6, 7)


def rec(upd=None, drop=()):
    r = {1: OP_ID, 2: 1, 3: 2, 4: TARGET, 5: INITIATOR, 6: 1, 8: 1, 9: ACCEPTED, 12: 1}
    r.update(upd or {})
    for k in drop:
        r.pop(k, None)
    return r


def valid(r) -> str:
    """The class this reference assigns, from the CDDL rule and its listed cross-field rules."""
    if any(not isinstance(k, int) or isinstance(k, bool) or k < 1 or k > 12 for k in r):
        return "UnknownKey"
    for k in (1, 2, 3, 4, 5, 6, 8, 9, 12):
        if k not in r:
            return "Rule"
    if not isinstance(r[1], bytes) or len(r[1]) != 16 or r[1] == bytes(16):
        return "Rule"
    if not isinstance(r[2], int) or isinstance(r[2], bool):
        return "Rule"
    if r[2] not in (1, 2, 3):
        return "UnknownKind"
    if not isinstance(r[3], int) or not 1 <= r[3] <= 7:
        return "Rule"
    if not isinstance(r[4], str) or not 1 <= len(r[4].encode()) <= 512:
        return "Rule"
    if not principal_text_ok(r[5]):
        return "Rule"
    if not isinstance(r[6], int) or not 1 <= r[6] <= 5:
        return "Rule"
    if 7 in r and (not isinstance(r[7], str) or not 16 <= len(r[7].encode()) <= 128):
        return "Rule"
    if not isinstance(r[8], int) or r[8] < 1 or not isinstance(r[9], int) or r[9] < 0:
        return "Rule"
    if not isinstance(r[12], int) or r[12] < 1:
        return "Rule"
    if (10 in r) != (r[3] in TERMINAL) or (10 in r and not isinstance(r[10], int)):
        return "Rule"
    if (11 in r) != (r[3] == 6) or (11 in r and (not isinstance(r[11], str) or r[11] not in CODES)):
        return "Rule"
    return "ok"


def expect(r) -> str:
    return ";".join([
        f"id={r[1].hex()}", f"kind={r[2]}", f"state={r[3]}", f"target={r[4]}", f"by={r[5]}", f"origin={r[6]}",
        f"ikey={r.get(7, '-')}", f"epoch={r[8]}", f"acc={r[9]}", f"fin={r.get(10, '-')}", f"err={r.get(11, '-')}",
        f"rev={r[12]}",
    ])


ACCEPT = [
    ("running-rev1", rec()),
    ("running-rev1-idempotency-key", rec({7: IKEY})),
    ("succeeded-rev2", rec({3: 5, 10: FINISHED, 12: 2})),
    ("failed-rev2-error", rec({3: 6, 10: FINISHED, 11: FAIL_CODE, 12: 2})),
    ("awaiting-reconciliation-rev2", rec({3: 4, 12: 2, 6: 3, 2: 1})),
    ("cancelled-console-key-128", rec({1: OP_ID2, 3: 7, 6: 4, 7: "k" * 128, 8: 7, 10: FINISHED, 12: 3})),
    # S1.7 PR-2: kind 2 plugin_installation, the 202 operation of POST /v1/system/plugin-installations
    ("plugin-installation-running", rec({2: 2, 4: "/v1/system/plugin-installations/in_1", 7: IKEY})),
    # S2.2 task 7b: kind 3 service_upgrade, a planned native-dependency upgrade (queued) naming its staged artifact
    ("service-upgrade-queued", rec({2: 3, 3: 1, 4: "/v1/system/plugin-packages/staged/sha256:" + "ab" * 32, 7: IKEY})),
    ("queued-target-512-epoch-max", rec({3: 1, 4: "/" + "t" * 511, 6: 5, 8: 2**64 - 1, 12: 2**64 - 1})),
]

REFUSE = [
    ("unknown-key-13", "UnknownKey", rec({13: 0})),
    ("unknown-key-0", "UnknownKey", rec({0: 0})),
    ("operation-id-all-zero", "Rule", rec({1: bytes(16)})),
    ("operation-id-15-bytes", "Rule", rec({1: OP_ID[:15]})),
    ("finished-on-running", "Rule", rec({10: FINISHED})),
    ("finished-on-awaiting-reconciliation", "Rule", rec({3: 4, 10: FINISHED})),
    ("succeeded-without-finished", "Rule", rec({3: 5, 12: 2})),
    ("error-on-succeeded", "Rule", rec({3: 5, 10: FINISHED, 11: FAIL_CODE, 12: 2})),
    ("error-on-running", "Rule", rec({11: FAIL_CODE})),
    ("failed-without-error", "Rule", rec({3: 6, 10: FINISHED, 12: 2})),
    ("failed-unregistered-code", "Rule", rec({3: 6, 10: FINISHED, 11: "MGT_NOT_A_REGISTERED_CODE", 12: 2})),
    ("kind-0", "UnknownKind", rec({2: 0})),
    ("kind-4", "UnknownKind", rec({2: 4})),
    ("state-0", "Rule", rec({3: 0})),
    ("state-8", "Rule", rec({3: 8})),
    ("origin-0", "Rule", rec({6: 0})),
    ("origin-6", "Rule", rec({6: 6})),
    ("target-empty", "Rule", rec({4: ""})),
    ("target-513-bytes", "Rule", rec({4: "/" + "t" * 512})),
    ("initiator-wrong-prefix", "Rule", rec({5: "nd" + INITIATOR[2:]})),
    ("initiator-uppercase", "Rule", rec({5: INITIATOR.upper()})),
    ("initiator-all-zero", "Rule", rec({5: "pr_" + "0" * 26})),
    ("idempotency-key-15-bytes", "Rule", rec({7: "k" * 15})),
    ("idempotency-key-129-bytes", "Rule", rec({7: "k" * 129})),
    ("epoch-0", "Rule", rec({8: 0})),
    ("rev-0", "Rule", rec({12: 0})),
    ("missing-accepted", "Rule", rec(drop=(9,))),
    ("missing-initiator", "Rule", rec(drop=(5,))),
]


def render() -> str:
    lines = ["# SEAM-17 0x0040 OperationRecord payload v1 (S6-R13): generated by tools/fixture-ref/mgt_operation_ref.py"]
    for label, r in ACCEPT:
        assert valid(r) == "ok", label
        lines.append(f"accept {label} {expect(r)} {enc(r).hex()}")
    for label, cls, r in REFUSE:
        assert valid(r) == cls, (label, valid(r))
        lines.append(f"refuse {label} {cls} {enc(r).hex()}")
    # not one nvstx-dcbor-v1 item: a trailing byte, and a non-shortest uint head for rev
    good = enc(rec())
    trailing = good + b"\x00"
    lines.append(f"refuse trailing-byte Malformed {trailing.hex()}")
    assert good.endswith(b"\x0c\x01")
    non_shortest = good[:-1] + b"\x18\x01"
    lines.append(f"refuse non-shortest-rev Malformed {non_shortest.hex()}")
    lines.append(f"refuse not-a-map Rule {enc([1, 2]).hex()}")
    # a valid v1 record under any other payload_version is refused before its bytes are read
    for version in (0, 2):
        lines.append(f"refuse-version payload-version-{version} {version} {good.hex()}")
    return "\n".join(lines) + "\n"


def main() -> int:
    assert FAIL_CODE in CODES, "the failed vector's detail code is not in schemas/errors"
    text = render()
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("mgt operation vectors up to date" if ok else f"mgt operation vectors differ from {OUT}")
        return 0 if ok else 1
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w") as f:
            f.write(text)
        return 0
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
