#!/usr/bin/env python3
"""Independent reference for the host-journal record_type 0x0042 IdempotencyRecord, payload_version 1: golden vectors
for crates/nv-stx-mgmt-api (`idempotency`). Written from the CDDL rule idempotency-record-v1 in
schemas/records/mgmt/host-journal-mgt.v1.cddl (SEAM-17 §3.6 "Storage"; SEAM-20 §3.16 "Record") with its own stdlib
hand-encoder (RFC 8949 §4.2.1, the same rules as dcbor_ref.py), never from the Rust codec.

One map with uint keys:
  1 key (tstr, 16..128 bytes of [A-Za-z0-9._~-]), 2 actor (bstr 16, never all-zero), 3 operation (tstr, 1..128
  bytes), 4 binding_digest (bstr 32), 5 state (1 accepted, 2 completed), ? 6 operation_id (bstr 16, never all-zero;
  present iff state is 1), 7 http_status (200..299; 202 when state is 1), ? 8 resource_id (bstr 16, never all-zero),
  ? 9 body (bstr, 0..1024 bytes), ? 10 body_sha256 (bstr 32), ? 11 link (tstr, 1..512 bytes) -- exactly one of 9,
  or 10 with 11 --, ? 12 etag (tstr, 1..128 bytes), ? 13 location (tstr, 1..512 bytes), 14 created_unix_ms (uint),
  15 expires_unix_ms (uint; expires - created is 3,600,000..604,800,000), 16 time_qualified (bool), 17 audit_ref
  (bstr 16, never all-zero), ? 18 boot_id (bstr 16, never all-zero: the kernel boot ID at the terminal outcome),
  ? 19 boottime_ns (uint: CLOCK_BOOTTIME at the terminal outcome) -- 18 and 19 both present or both absent (an
  unstamped record) -- (XO ruling, 10 November 2026, under SEAM-20 §3.16: retention runs on the boot clock).
Unknown keys and any payload_version other than 1 are refused.

Lines:
  accept <label> <expect> <bytes>
  refuse <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, Rule
  refuse-version <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<expect> is ";"-joined name=value fields (split at the first "="); "-" is an absent field, an empty value an empty
body:
  key=<text>;actor=<hex>;op=<text>;digest=<hex>;state=<n>;opid=<hex>|-;status=<n>;res=<hex>|-;body=<hex>|-;
  sha=<hex>|-;link=<text>|-;etag=<text>|-;loc=<text>|-;created=<n>;expires=<n>;tq=<0|1>;audit=<hex>;
  boot=<hex>|-;bt=<n>|-
<bytes> is lowercase hex.

Run: python3 -I tools/fixture-ref/mgt_idempotency_ref.py [--print | --check]
(--check compares with the committed vectors file; the file itself is written with the Write tool, never by this
script, because it sits on a skill-gated path.)
"""

import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-mgmt-api", "tests", "vectors", "host-journal-mgt-idempotency-v1.txt")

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


KEY_RE = re.compile(r"^[A-Za-z0-9._~-]{16,128}$")
HOUR = 3_600_000
WEEK = 604_800_000


def id16(tag: int) -> bytes:
    """A 16-byte non-zero ID: 0x40, then zeros, then the tag."""
    return bytes([0x40]) + bytes(14) + bytes([tag])


IKEY = "ik_0123456789ABCDEFGHJKMNPQRS"
ACTOR = id16(0x65)
DIGEST = bytes(range(32))
AUDIT = id16(0xA3)
OP_ID = id16(0x17)
RES = id16(0xC1)
CREATED = 1_762_560_000_000
BODY = b'{"generation":"6"}'
SHA = bytes([0xEE]) * 32
# a boot ID as the kernel prints it (/proc/sys/kernel/random/boot_id), parsed: 16 bytes of its 32 hex digits
BOOT = bytes.fromhex("3f0c2a5e9b7d4c61a8e2f1d07b6c5a49")
# CLOCK_BOOTTIME 1 h 23 min 20 s after the boot, in nanoseconds
BOOTTIME = 5_000_000_000_000


def is_uint(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def nonzero16(v) -> bool:
    return isinstance(v, bytes) and len(v) == 16 and v != bytes(16)


def tlen(v, lo: int, hi: int) -> bool:
    return isinstance(v, str) and lo <= len(v.encode()) <= hi


def rec(upd=None, drop=()):
    r = {1: IKEY, 2: ACTOR, 3: "system.trust.update", 4: DIGEST, 5: 2, 7: 200, 9: BODY, 14: CREATED,
         15: CREATED + 86_400_000, 16: False, 17: AUDIT, 18: BOOT, 19: BOOTTIME}
    r.update(upd or {})
    for k in drop:
        r.pop(k, None)
    return r


def valid(r) -> str:
    """The class this reference assigns, from the CDDL rule and its listed cross-field rules."""
    if any(not is_uint(k) or k < 1 or k > 19 for k in r):
        return "UnknownKey"
    for k in (1, 2, 3, 4, 5, 7, 14, 15, 16, 17):
        if k not in r:
            return "Rule"
    if not isinstance(r[1], str) or not KEY_RE.match(r[1]):
        return "Rule"
    if not nonzero16(r[2]) or not tlen(r[3], 1, 128):
        return "Rule"
    if not isinstance(r[4], bytes) or len(r[4]) != 32:
        return "Rule"
    if r[5] not in (1, 2) or isinstance(r[5], bool):
        return "Rule"
    if (6 in r) != (r[5] == 1) or (6 in r and not nonzero16(r[6])):
        return "Rule"
    if not is_uint(r[7]) or not 200 <= r[7] <= 299 or (r[5] == 1 and r[7] != 202):
        return "Rule"
    if 8 in r and not nonzero16(r[8]):
        return "Rule"
    inline = 9 in r and 10 not in r and 11 not in r
    linked = 9 not in r and 10 in r and 11 in r
    if not (inline or linked):
        return "Rule"
    if inline and (not isinstance(r[9], bytes) or len(r[9]) > 1024):
        return "Rule"
    if linked and (not isinstance(r[10], bytes) or len(r[10]) != 32 or not tlen(r[11], 1, 512)):
        return "Rule"
    if 12 in r and not tlen(r[12], 1, 128):
        return "Rule"
    if 13 in r and not tlen(r[13], 1, 512):
        return "Rule"
    if not is_uint(r[14]) or not is_uint(r[15]) or not HOUR <= r[15] - r[14] <= WEEK:
        return "Rule"
    if not isinstance(r[16], bool):
        return "Rule"
    if not nonzero16(r[17]):
        return "Rule"
    # the boot stamp: both members or neither
    if (18 in r) != (19 in r):
        return "Rule"
    if 18 in r and (not nonzero16(r[18]) or not is_uint(r[19])):
        return "Rule"
    return "ok"


def opt_hex(r, k) -> str:
    return r[k].hex() if k in r else "-"


def expect(r) -> str:
    return ";".join([
        f"key={r[1]}", f"actor={r[2].hex()}", f"op={r[3]}", f"digest={r[4].hex()}", f"state={r[5]}",
        f"opid={opt_hex(r, 6)}", f"status={r[7]}", f"res={opt_hex(r, 8)}", f"body={opt_hex(r, 9)}",
        f"sha={opt_hex(r, 10)}", f"link={r.get(11, '-')}", f"etag={r.get(12, '-')}", f"loc={r.get(13, '-')}",
        f"created={r[14]}", f"expires={r[15]}", f"tq={1 if r[16] else 0}", f"audit={r[17].hex()}",
        f"boot={opt_hex(r, 18)}", f"bt={r.get(19, '-')}",
    ])


def linked(upd=None):
    r = rec({10: SHA, 11: "/v1/system/trust", 12: '"6"'}, drop=(9,))
    r.update(upd or {})
    return r


ACCEPT = [
    ("completed-inline", rec()),
    ("completed-inline-etag", rec({12: '"6"'})),
    ("completed-linked-etag", linked()),
    ("completed-202-resource-inline", rec({3: "system.console_bindings.create", 7: 202, 8: RES})),
    ("accepted-202-operation-location", rec({5: 1, 6: OP_ID, 7: 202, 13: "/v1/operations/op_1"})),
    ("completed-empty-body", rec({7: 204, 9: b""})),
    ("retention-1h-time-qualified", rec({15: CREATED + HOUR, 16: True})),
    ("retention-7d-key-128-limits", linked({1: "k" * 128, 3: "o" * 128, 12: "e" * 128, 15: CREATED + WEEK})),
    ("status-299-key-charset", rec({1: "AZaz09._~-AZaz09._~-", 7: 299})),
    ("unstamped-no-boot", rec(drop=(18, 19))),
    ("boottime-zero", rec({19: 0})),
    ("boottime-u64-max", rec({19: 2**64 - 1})),
]

REFUSE = [
    ("unknown-key-20", "UnknownKey", rec({20: 0})),
    ("unknown-key-0", "UnknownKey", rec({0: 0})),
    ("key-15-bytes", "Rule", rec({1: "k" * 15})),
    ("key-129-bytes", "Rule", rec({1: "k" * 129})),
    ("key-bad-char", "Rule", rec({1: "ik_0123456789/BCDEF"})),
    ("key-not-text", "Rule", rec({1: IKEY.encode()})),
    ("actor-all-zero", "Rule", rec({2: bytes(16)})),
    ("actor-15-bytes", "Rule", rec({2: ACTOR[:15]})),
    ("operation-empty", "Rule", rec({3: ""})),
    ("operation-129-bytes", "Rule", rec({3: "o" * 129})),
    ("digest-31-bytes", "Rule", rec({4: DIGEST[:31]})),
    ("state-0", "Rule", rec({5: 0})),
    ("state-3", "Rule", rec({5: 3})),
    ("accepted-without-operation-id", "Rule", rec({5: 1, 7: 202})),
    ("completed-with-operation-id", "Rule", rec({6: OP_ID})),
    ("accepted-status-200", "Rule", rec({5: 1, 6: OP_ID})),
    ("operation-id-all-zero", "Rule", rec({5: 1, 6: bytes(16), 7: 202})),
    ("status-199", "Rule", rec({7: 199})),
    ("status-300", "Rule", rec({7: 300})),
    ("status-409-refusal", "Rule", rec({7: 409})),
    ("resource-all-zero", "Rule", rec({8: bytes(16)})),
    ("body-and-link", "Rule", rec({10: SHA, 11: "/v1/system/trust"})),
    ("no-body", "Rule", rec(drop=(9,))),
    ("linked-without-link", "Rule", rec({10: SHA}, drop=(9,))),
    ("linked-without-sha", "Rule", rec({11: "/v1/system/trust"}, drop=(9,))),
    ("sha-31-bytes", "Rule", linked({10: SHA[:31]})),
    ("link-empty", "Rule", linked({11: ""})),
    ("etag-empty", "Rule", rec({12: ""})),
    ("etag-129-bytes", "Rule", rec({12: "e" * 129})),
    ("location-empty", "Rule", rec({13: ""})),
    ("retention-under-1h", "Rule", rec({15: CREATED + HOUR - 1})),
    ("retention-over-7d", "Rule", rec({15: CREATED + WEEK + 1})),
    ("expires-before-created", "Rule", rec({15: CREATED - 1})),
    ("time-qualified-not-bool", "Rule", rec({16: 1})),
    ("audit-ref-all-zero", "Rule", rec({17: bytes(16)})),
    ("missing-audit-ref", "Rule", rec(drop=(17,))),
    ("missing-created", "Rule", rec(drop=(14,))),
    ("missing-time-qualified", "Rule", rec(drop=(16,))),
    ("boot-id-without-boottime", "Rule", rec(drop=(19,))),
    ("boottime-without-boot-id", "Rule", rec(drop=(18,))),
    ("boot-id-all-zero", "Rule", rec({18: bytes(16)})),
    ("boot-id-15-bytes", "Rule", rec({18: BOOT[:15]})),
    ("boot-id-not-bytes", "Rule", rec({18: BOOT.hex()})),
    ("boottime-not-uint", "Rule", rec({19: "5000000000000"})),
]


def render() -> str:
    lines = ["# SEAM-17 0x0042 IdempotencyRecord payload v1 (SEAM-20 §3.16): generated by "
             "tools/fixture-ref/mgt_idempotency_ref.py"]
    for label, r in ACCEPT:
        assert valid(r) == "ok", (label, valid(r))
        lines.append(f"accept {label} {expect(r)} {enc(r).hex()}")
    for label, cls, r in REFUSE:
        assert valid(r) == cls, (label, valid(r))
        lines.append(f"refuse {label} {cls} {enc(r).hex()}")
    # not one nvstx-dcbor-v1 item: a trailing byte, and a non-shortest uint head for the status (200 fits one byte
    # after 0x18; 0x19 0x00 0xc8 is the two-byte head)
    good = enc(rec())
    trailing = good + b"\x00"
    lines.append(f"refuse trailing-byte Malformed {trailing.hex()}")
    shortest = b"\x07\x18\xc8"
    assert good.count(shortest) == 1
    non_shortest = good.replace(shortest, b"\x07\x19\x00\xc8")
    lines.append(f"refuse non-shortest-status Malformed {non_shortest.hex()}")
    lines.append(f"refuse not-a-map Rule {enc([1, 2]).hex()}")
    # a valid v1 record under any other payload_version is refused before its bytes are read
    for version in (0, 2):
        lines.append(f"refuse-version payload-version-{version} {version} {good.hex()}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("mgt idempotency vectors up to date" if ok else f"mgt idempotency vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
