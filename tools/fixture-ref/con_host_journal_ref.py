#!/usr/bin/env python3
"""Independent reference for CON's host-journal payloads, payload_version 1: golden vectors for
crates/nv-stx-console-proto (`binding`). Written from the CDDL (schemas/records/con/host-journal-con.v1.cddl) with its
own stdlib hand-encoder (RFC 8949 §4.2.1, the same rules as dcbor_ref.py), never from the Rust codec.

- record_type 0x8021 ConsoleBinding (SEAM-23 §3.5.1): keys 1 binding_id (bstr 16), 2 console_url (tstr), 3
  console_identity (tstr), 4 console-pin {1: trust-ref (0 | {1: bstr 32}), ? 2: bstr 32}, ? 5 console_id (bstr 16),
  6 binding_generation (uint), ? 7 credential_generation, ? 8 key_epoch, ? 9 [+ bstr], ? 10 credential_not_after,
  ? 11 [* action-group], 12 [* action-group], ? 13 delegation_revision, 14 state (0..4), 15 channel (0 | 1),
  ? 16 console-role (0 | 1), ? 17 bstr, ? 18 established_at, ? 19 [revision, bstr 32], ? 20 transfer-pending, ? 21 uint,
  ? 22 binding_floor, ? 23 revocation-clamps {* [bstr 16, bstr 16] => [uint, uint]}.
  The rules beyond the CDDL that the decoder enforces (class Rule):
  - key 6 in every frame and >= 1;
  - keys 22 and 23 exactly when state is 0 (pending), and then key 6 = key 22 + 1;
  - key 23 at most 64 entries; a clamp of 0 or above its signed bound refused; a signed bound of 0 refused;
  - keys 5, 7-11, 13, 16-18 absent in state 0, all present in states 1-3, all present or all absent in state 4;
  - key 2 starts with "https://" and is 1..2048 bytes; key 3 is 1..253 bytes;
  - keys 11 and 12: action-group codes 1..8, strictly ascending;
  - key 20 (transfer-pending) is refused: it has no CDDL before the transfer slice;
  - key 19 (WP-D1-01 T5 desired-state receipts, code first) is [revision uint >= 1, digest bstr .size 32], the
    last accepted receipt (SEAM-23 §3.15.3 "journals the revision number and digest ... (key 19)");
  - 16-byte IDs (keys 1, 5, a clamp's id and subject) are never all-zero.
- record_type 0x8023 EnrollmentClaim with a console body (SEAM-17 §3.13.1 envelope {1: kind, 2: body}; nv-stx3's
  ruling R1): kind 1, 2 or 3 (any other kind is UnknownKind), body console-claim-v1 {1 claim_id, 2 binding_id,
  3 request_id (bstr 16 each, never all-zero), 4 state (1 pending, 2 authorized or 3 failed), 5 rev (uint >= 1),
  ? 6 sealed (bstr of exactly 117 bytes), ? 7 seal_key_epoch (uint >= 1), ? 8 expires_at_unix_ms (uint >= 1),
  ? 9 console_id (bstr 16, never all-zero), ? 10 console_role (0 | 1), ? 11 cause (1..8)}; keys 6-10 are present
  exactly in state 2 (rulings R-S1 and R-S2, slice 2a; OQ-3, slice 3b), key 11 exactly in state 3 (OQ-4).
- record_type 0x8020 ConsumedClaim (SEAM-23 §3.5.1, slice 3b): {1 claim_id (bstr 16), 2 kind (1, 2 or 3; any other is
  UnknownKind), 3 bstr of exactly 32 bytes, 4 console_id (bstr 16), 5 uint, 6 uint}, every key required, IDs never
  all-zero.

In all three, unknown keys (UnknownKey) and unknown payload_versions are refused.

The two size boundaries whose frames run to 4-5 KB each (a 2048-byte URL accepted and a 2049-byte one refused; 64
clamps accepted and 65 refused) are not lines here: the console-proto test ct_con_44 builds them from nv-stx-dcbor
values (never the binding encoder). Their small siblings (253- and 254-byte identities, the clamp rules) are here.

Lines (record is 8020, 8021 or 8023):
  accept <record> <label> <expect> <bytes>
  refuse <record> <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, UnknownKind, Rule
  refuse-version <record> <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<expect> is ";"-joined name=value fields (split at the first "="); no test URL or identity holds ";" or a space:
  8021: id=<hex>;url=<text>;ident=<text>;trust=0|<hex>;spki=<hex>|-;g=<n>;est=<est>|-;ceiling=<c,..>|-;state=<n>;
        ch=0|1;dr=<n>/<digest hex>|-;rf=<n>|-;floor=<n>|-;clamps=<clamps>|-
        <est> = <console_id hex>/<cgen>/<key_epoch>/<chain length>/<not_after>/<delegated c+c..|->/<drev>/<role>/
                <desired key hex>/<established_at>
        <clamps> = the entries <id>/<subject>/<bound>/<clamp> in key order, ","-joined when at most 4, else
                   <count>:<first entry>..<last entry>
        url and ident are verbatim up to 64 bytes, else #<byte length>
  8023: k=<n>;id=<hex>;b=<hex>;rq=<hex>;st=<n>;rev=<n>;sealed=<hex>|-;sek=<n>|-;exp=<n>|-;cs=<hex>|-;role=<n>|-;
        cause=<n>|-
  8020: id=<hex>;k=<n>;rk=<hex>;cs=<hex>;at=<n>;pnb=<n>
<bytes> is lowercase hex.

Run: python3 -I tools/fixture-ref/con_host_journal_ref.py [--print | --check]
"""

import hashlib
import os
import struct
import sys

# ---- deterministic CBOR hand-encoder (RFC 8949 §4.2.1: shortest heads, definite lengths, map keys sorted by their
# encoded bytes). Standard library only; no CBOR library and no code shared with the Rust codec.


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


class Pairs:
    """A map given as an ordered list of (key, value) pairs, for maps whose keys are arrays (not hashable)."""

    def __init__(self, items):
        self.items = list(items)


def enc(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        assert v >= 0, "only unsigned integers occur in these payloads"
        return head(0, v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, (dict, Pairs)):
        pairs = v.items() if isinstance(v, dict) else v.items
        items = sorted(((enc(k), enc(x)) for k, x in pairs), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-console-proto", "tests", "vectors", "host-journal-con-v1.txt")


def id16(tag: int) -> bytes:
    """A 16-byte non-zero ID: 0x40, then zeros, then the tag."""
    return bytes([0x40]) + bytes(14) + bytes([tag])


BINDING = id16(0x1A)
BINDING2 = id16(0x2A)
CONSOLE = id16(0xC0)
CLAIM = id16(0x1B)
REQUEST = id16(0x16)
NODE = id16(0x10)
CA = hashlib.sha256(b"console CA file").digest()
SPKI = hashlib.sha256(b"console SPKI").digest()
DIGEST = hashlib.sha256(b"a DeviceDesiredState").digest()
URL = "https://c.test/e"
IDENT = "c.test"
DEFAULT_CEILING = [1, 2, 3, 4, 5, 6, 7]
# short stand-ins: the codec reads these as opaque bstr (it never parses DER)
LEAF = b"\x30\x01"
CA_CERT = b"\x30\x02"
DESIRED_KEY = b"\x30\x03"

NOT_PENDING_KEYS = (5, 7, 8, 9, 10, 11, 13, 16, 17, 18)


def pending(upd=None):
    """A pending reservation frame (the console_pairing create's record): keys 1-4, 6, 12, 14 = 0, 15, 22, 23."""
    b = {1: BINDING, 2: URL, 3: IDENT, 4: {1: 0}, 6: 1, 12: list(DEFAULT_CEILING), 14: 0, 15: 1, 22: 0,
         23: Pairs([])}
    b.update(upd or {})
    return {k: v for k, v in b.items() if v is not None}


def established(upd=None):
    e = {5: CONSOLE, 7: 1, 8: 1, 9: [LEAF, CA_CERT], 10: 1_800_000_000, 11: [1, 2, 3], 13: 1, 16: 0,
         17: DESIRED_KEY, 18: 42}
    e.update(upd or {})
    return e


def active(upd=None):
    """An active frame: the pending keys without 22 and 23, plus the redeemed keys."""
    b = {1: BINDING, 2: URL, 3: IDENT, 4: {1: 0}, 6: 1, 12: list(DEFAULT_CEILING), 14: 1, 15: 1}
    b.update(established())
    b.update(upd or {})
    return {k: v for k, v in b.items() if v is not None}


def clamp(tag: int, bound: int, c: int):
    return ([id16(tag), NODE], [bound, c])


def short(t: str) -> str:
    """A text field as the expectation writes it: verbatim up to 64 bytes, else `#<byte length>`."""
    n = len(t.encode())
    return t if n <= 64 else f"#{n}"


def binding_expect(b) -> str:
    pin = b[4]
    trust = pin[1]
    trust_s = "0" if trust == 0 else trust[1].hex()
    if 5 in b:
        dlg = "+".join(str(c) for c in b[11]) or "-"
        est = "/".join([b[5].hex(), str(b[7]), str(b[8]), str(len(b[9])), str(b[10]), dlg, str(b[13]),
                        str(b[16]), b[17].hex(), str(b[18])])
    else:
        est = "-"
    cl = b.get(23)
    if cl is None or not cl.items:
        clamps_s = "-"
    else:
        ordered = [f"{k[0].hex()}/{k[1].hex()}/{v[0]}/{v[1]}" for k, v in sorted(cl.items, key=lambda kv: enc(kv[0]))]
        clamps_s = ",".join(ordered) if len(ordered) <= 4 else f"{len(ordered)}:{ordered[0]}..{ordered[-1]}"
    return ";".join([
        f"id={b[1].hex()}",
        f"url={short(b[2])}",
        f"ident={short(b[3])}",
        f"trust={trust_s}",
        f"spki={pin[2].hex() if 2 in pin else '-'}",
        f"g={b[6]}",
        f"est={est}",
        f"ceiling={','.join(str(c) for c in b[12]) or '-'}",
        f"state={b[14]}",
        f"ch={b[15]}",
        f"dr={str(b[19][0]) + '/' + b[19][1].hex() if 19 in b else '-'}",
        f"rf={b[21] if 21 in b else '-'}",
        f"floor={b[22] if 22 in b else '-'}",
        f"clamps={clamps_s}",
    ])


def removed_from_pending():
    b = pending({14: 4})
    del b[22], b[23]
    return b


LONG_HOST = "a" * 253
U64_MAX = 2**64 - 1

BINDING_ACCEPT = [
    ("pending-first-pairing", pending()),
    ("pending-ca-and-spki", pending({4: {1: {1: CA}, 2: SPKI}, 6: 42, 22: 41, 12: [1, 4], 15: 0})),
    ("pending-spki-only", pending({4: {1: 0, 2: SPKI}})),
    ("pending-empty-ceiling", pending({12: []})),
    ("pending-every-group", pending({12: [1, 2, 3, 4, 5, 6, 7, 8]})),
    ("pending-with-clamps", pending({6: 8, 22: 7, 23: Pairs([clamp(2, 9, 9), clamp(1, 9, 8)])})),
    ("pending-longest-identity", pending({3: LONG_HOST})),
    ("pending-largest-reservation", pending({6: U64_MAX, 22: U64_MAX - 1})),
    ("pending-with-keys-19-and-21", pending({19: [3, DIGEST], 21: 2})),
    ("active", active()),
    ("active-pdk-role", active({16: 1, 11: []})),
    ("transferring", active({14: 2})),
    ("revoked-with-floor", active({14: 3, 21: 1, 19: [4, DIGEST]})),
    ("active-largest-desired-revision", active({19: [U64_MAX, DIGEST]})),
    ("removed-from-active", active({14: 4})),
    ("removed-from-pending", removed_from_pending()),
]

BINDING_REFUSE = [
    ("unknown-key-24", "UnknownKey", {**pending(), 24: 0}),
    ("unknown-key-0", "UnknownKey", {**pending(), 0: 0}),
    ("pin-unknown-key-3", "UnknownKey", pending({4: {1: 0, 3: b""}})),
    ("trust-ref-map-unknown-key-2", "UnknownKey", pending({4: {1: {1: CA, 2: 0}}})),
    ("missing-key-6", "Rule", pending({6: None})),
    ("key-6-zero-on-active", "Rule", active({6: 0})),
    ("pending-without-key-22", "Rule", pending({22: None})),
    ("pending-without-key-23", "Rule", pending({23: None})),
    ("pending-key-6-not-floor-plus-1", "Rule", pending({6: 2, 22: 0})),
    ("pending-key-6-below-floor", "Rule", pending({6: 5, 22: 5})),
    ("pending-floor-u64-max", "Rule", pending({6: U64_MAX, 22: U64_MAX})),
    ("active-with-key-22", "Rule", active({22: 0})),
    ("active-with-key-23", "Rule", active({23: Pairs([])})),
    ("active-with-keys-22-and-23", "Rule", active({22: 0, 23: Pairs([])})),
    ("removed-with-keys-22-and-23", "Rule", pending({14: 4})),
    ("revoked-with-keys-22-and-23", "Rule", active({14: 3, 22: 0, 23: Pairs([])})),
    ("clamp-zero", "Rule", pending({23: Pairs([clamp(1, 5, 0)])})),
    ("clamp-above-signed-bound", "Rule", pending({23: Pairs([clamp(1, 5, 6)])})),
    ("clamp-signed-bound-zero", "Rule", pending({23: Pairs([clamp(1, 0, 0)])})),
    ("clamp-id-all-zero", "Rule", pending({23: Pairs([([bytes(16), NODE], [5, 3])])})),
    ("clamp-subject-all-zero", "Rule", pending({23: Pairs([([id16(1), bytes(16)], [5, 3])])})),
    ("clamp-id-15-bytes", "Rule", pending({23: Pairs([([id16(1)[:15], NODE], [5, 3])])})),
    ("clamp-key-not-an-array", "Rule", pending({23: {1: [5, 3]}})),
    ("clamp-value-three-items", "Rule", pending({23: Pairs([([id16(1), NODE], [5, 3, 1])])})),
    ("clamps-not-a-map", "Rule", pending({23: []})),
    ("pending-with-console-id", "Rule", pending({5: CONSOLE})),
    ("pending-with-every-redeemed-key", "Rule", {**pending(), **established()}),
    ("active-without-key-17", "Rule", active({17: None})),
    ("active-without-redeemed-keys", "Rule", {k: v for k, v in active().items() if k not in NOT_PENDING_KEYS}),
    ("removed-with-some-redeemed-keys", "Rule", {**removed_from_pending(), 5: CONSOLE, 7: 1}),
    ("active-credential-generation-0", "Rule", active({7: 0})),
    ("active-empty-chain", "Rule", active({9: []})),
    ("active-console-id-all-zero", "Rule", active({5: bytes(16)})),
    ("active-role-2", "Rule", active({16: 2})),
    ("active-delegated-unsorted", "Rule", active({11: [2, 1]})),
    ("key-20-transfer-pending", "Rule", active({14: 2, 20: {1: CLAIM}})),
    ("key-19-a-bare-uint", "Rule", active({19: 4})),
    ("key-19-revision-0", "Rule", active({19: [0, DIGEST]})),
    ("key-19-digest-31-bytes", "Rule", active({19: [4, DIGEST[:31]]})),
    ("key-19-digest-33-bytes", "Rule", active({19: [4, DIGEST + b"\x00"]})),
    ("key-19-three-items", "Rule", active({19: [4, DIGEST, 1]})),
    ("key-19-digest-as-text", "Rule", active({19: [4, DIGEST.hex()]})),
    ("binding-id-all-zero", "Rule", pending({1: bytes(16)})),
    ("binding-id-15-bytes", "Rule", pending({1: BINDING[:15]})),
    ("binding-id-as-text", "Rule", pending({1: "cb_x"})),
    ("url-http", "Rule", pending({2: "http://console.example.com"})),
    ("url-empty", "Rule", pending({2: ""})),
    ("identity-empty", "Rule", pending({3: ""})),
    ("identity-254-bytes", "Rule", pending({3: LONG_HOST + "a"})),
    ("trust-ref-1", "Rule", pending({4: {1: 1}})),
    ("trust-ref-ca-31-bytes", "Rule", pending({4: {1: {1: CA[:31]}}})),
    ("spki-31-bytes", "Rule", pending({4: {1: 0, 2: SPKI[:31]}})),
    ("pin-without-trust-ref", "Rule", pending({4: {2: SPKI}})),
    ("ceiling-unsorted", "Rule", pending({12: [2, 1]})),
    ("ceiling-duplicate", "Rule", pending({12: [1, 1]})),
    ("ceiling-code-0", "Rule", pending({12: [0]})),
    ("ceiling-code-9", "Rule", pending({12: [9]})),
    ("missing-ceiling", "Rule", pending({12: None})),
    ("state-5", "Rule", pending({14: 5})),
    ("channel-2", "Rule", pending({15: 2})),
    ("channel-as-bool", "Rule", pending({15: True})),
    ("missing-url", "Rule", pending({2: None})),
    ("not-a-map", "Rule", [BINDING, URL]),
]


def binding_noncanonical():
    good = enc(pending())
    out = []
    # unsorted top-level keys: swap the encoded entries of keys 1 and 2
    k1 = enc(1) + enc(BINDING)
    k2 = enc(2) + enc(URL)
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-unsorted", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    # a non-shortest integer: key 6's value 1 written with a one-byte-argument head (0x18 0x01)
    i = good.index(enc(6) + enc(1))
    out.append(("generation-non-shortest", "Malformed", good[:i] + enc(6) + bytes([0x18, 0x01]) + good[i + 2:]))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    return out


# ---- 0x8023


def body(upd=None):
    b = {1: CLAIM, 2: BINDING, 3: REQUEST, 4: 1, 5: 1}
    b.update(upd or {})
    return {k: v for k, v in b.items() if v is not None}


def claim(body_value, kind=1):
    return {1: kind, 2: body_value}


def claim_expect(kind, b) -> str:
    def opt(k):
        return str(b[k]) if k in b else "-"
    return ";".join([f"k={kind}", f"id={b[1].hex()}", f"b={b[2].hex()}", f"rq={b[3].hex()}", f"st={b[4]}",
                     f"rev={b[5]}", f"sealed={b[6].hex() if 6 in b else '-'}", f"sek={opt(7)}", f"exp={opt(8)}",
                     f"cs={b[9].hex() if 9 in b else '-'}", f"role={opt(10)}", f"cause={opt(11)}"])


# Rulings R-S1 and R-S2 (7 November 2026): state 2 `authorized` carries key 6 `sealed` (exactly 117 bytes: nonce 12,
# the 89-byte plaintext encrypted, tag 16; opaque to this codec) and key 7 `seal_key_epoch` (uint >= 1). Ruling OQ-3
# (slice 3b): it also carries key 8 expires_at_unix_ms (uint >= 1), key 9 console_id (bstr 16) and key 10 console_role
# (0 | 1). Keys 6-10 are present exactly in state 2.
SEALED = bytes((0x5E + i) & 0xFF for i in range(117))
EXPIRES_AT = 1_762_400_900_000


def authorized(upd=None):
    return body({4: 2, 5: 2, 6: SEALED, 7: 1, 8: EXPIRES_AT, 9: CONSOLE, 10: 1, **(upd or {})})


# Ruling OQ-4 (slice 3b): state 3 `failed` carries key 11 cause (1..8) and none of keys 6-10.
def failed(cause, upd=None):
    return body({4: 3, 5: 3, 11: cause, **(upd or {})})


CLAIM_ACCEPT = [
    ("console-pairing", 1, body()),
    ("transfer", 2, body({2: BINDING2})),
    ("reauthorization", 3, body({5: 7})),
    ("largest-rev", 1, body({5: U64_MAX})),
    ("authorized", 1, authorized()),
    ("authorized-largest-epoch", 1, authorized({7: U64_MAX})),
    ("authorized-production", 1, authorized({10: 0, 8: U64_MAX})),
    ("failed-denied", 1, failed(1)),
    ("failed-unsealable", 1, failed(7)),
    ("failed-expired-local", 1, failed(8)),
]

CLAIM_REFUSE = [
    ("kind-4-node-activation", "UnknownKind", claim(body(), kind=4)),
    ("kind-5-cluster-join", "UnknownKind", claim(body(), kind=5)),
    ("kind-0", "UnknownKind", claim(body(), kind=0)),
    ("kind-6", "UnknownKind", claim(body(), kind=6)),
    ("envelope-unknown-key-3", "UnknownKey", {**claim(body()), 3: 0}),
    ("envelope-unknown-key-0", "UnknownKey", {**claim(body()), 0: 0}),
    ("body-unknown-key-12", "UnknownKey", claim({**authorized(), 12: b"sealed device code"})),
    ("body-unknown-key-0", "UnknownKey", claim({**body(), 0: 0})),
    ("state-2", "Rule", claim(body({4: 2}))),
    ("state-0", "Rule", claim(body({4: 0}))),
    ("state-3-with-sealed-keys", "Rule", claim(authorized({4: 3}))),
    ("state-4", "Rule", claim(failed(1, {4: 4}))),
    ("pending-with-sealed", "Rule", claim(body({6: SEALED, 7: 1}))),
    ("authorized-without-epoch", "Rule", claim(authorized({7: None}))),
    ("authorized-without-sealed", "Rule", claim(authorized({6: None}))),
    ("authorized-without-key-8", "Rule", claim(authorized({8: None}))),
    ("authorized-without-key-9", "Rule", claim(authorized({9: None}))),
    ("authorized-without-key-10", "Rule", claim(authorized({10: None}))),
    ("authorized-without-keys-8-to-10", "Rule", claim(authorized({8: None, 9: None, 10: None}))),
    ("authorized-key-8-zero", "Rule", claim(authorized({8: 0}))),
    ("authorized-console-id-all-zero", "Rule", claim(authorized({9: bytes(16)}))),
    ("authorized-console-id-15-bytes", "Rule", claim(authorized({9: CONSOLE[:15]}))),
    ("authorized-role-2", "Rule", claim(authorized({10: 2}))),
    ("authorized-with-cause", "Rule", claim(authorized({11: 1}))),
    ("pending-with-keys-8-to-10", "Rule", claim(body({8: EXPIRES_AT, 9: CONSOLE, 10: 1}))),
    ("pending-with-cause", "Rule", claim(body({11: 1}))),
    ("failed-without-cause", "Rule", claim(failed(None))),
    ("failed-with-keys-8-to-10", "Rule", claim(failed(1, {8: EXPIRES_AT, 9: CONSOLE, 10: 1}))),
    ("failed-with-sealed", "Rule", claim(failed(1, {6: SEALED, 7: 1}))),
    ("failed-cause-0", "Rule", claim(failed(0))),
    ("failed-cause-9", "Rule", claim(failed(9))),
    ("sealed-116-bytes", "Rule", claim(authorized({6: SEALED[:116]}))),
    ("sealed-118-bytes", "Rule", claim(authorized({6: SEALED + b"\x00"}))),
    ("sealed-as-text", "Rule", claim(authorized({6: "sealed"}))),
    ("seal-epoch-0", "Rule", claim(authorized({7: 0}))),
    ("rev-0", "Rule", claim(body({5: 0}))),
    ("claim-id-all-zero", "Rule", claim(body({1: bytes(16)}))),
    ("binding-id-all-zero", "Rule", claim(body({2: bytes(16)}))),
    ("request-id-all-zero", "Rule", claim(body({3: bytes(16)}))),
    ("claim-id-15-bytes", "Rule", claim(body({1: CLAIM[:15]}))),
    ("request-id-17-bytes", "Rule", claim(body({3: REQUEST + b"\x00"}))),
    ("binding-id-as-text", "Rule", claim(body({2: "cb_x"}))),
    ("missing-claim-id", "Rule", claim(body({1: None}))),
    ("missing-binding-id", "Rule", claim(body({2: None}))),
    ("missing-request-id", "Rule", claim(body({3: None}))),
    ("missing-state", "Rule", claim(body({4: None}))),
    ("missing-rev", "Rule", claim(body({5: None}))),
    ("missing-kind", "Rule", {2: body()}),
    ("missing-body", "Rule", {1: 1}),
    ("kind-as-text", "Rule", claim(body(), kind="console_pairing")),
    ("body-not-a-map", "Rule", claim([CLAIM, BINDING])),
    ("not-a-map", "Rule", [1, body()]),
]


def claim_noncanonical():
    good = enc(claim(body()))
    b = enc(body())
    b1 = enc(1) + enc(CLAIM)
    b2 = enc(2) + enc(BINDING)
    assert b[1:1 + len(b1) + len(b2)] == b1 + b2
    swapped = b[:1] + b2 + b1 + b[1 + len(b1) + len(b2):]
    return [
        ("body-keys-unsorted", "Malformed", head(5, 2) + enc(1) + enc(1) + enc(2) + swapped),
        ("kind-non-shortest", "Malformed", head(5, 2) + enc(1) + bytes([0x18, 0x01]) + enc(2) + b),
        ("trailing-byte", "Malformed", good + b"\x00"),
    ]


# ---- 0x8020


REQUEST_KEY = hashlib.sha256(bytes(range(16)) + bytes(range(32, 64))).digest()


def consumed(upd=None):
    c = {1: CLAIM, 2: 1, 3: REQUEST_KEY, 4: CONSOLE, 5: 42, 6: 1_762_487_300}
    c.update(upd or {})
    return {k: v for k, v in c.items() if v is not None}


def consumed_expect(c) -> str:
    return ";".join([f"id={c[1].hex()}", f"k={c[2]}", f"rk={c[3].hex()}", f"cs={c[4].hex()}", f"at={c[5]}",
                     f"pnb={c[6]}"])


CONSUMED_ACCEPT = [
    ("console-pairing", consumed()),
    ("transfer", consumed({2: 2})),
    ("reauthorization-largest", consumed({2: 3, 5: U64_MAX, 6: U64_MAX})),
    ("zero-seq-and-prune", consumed({5: 0, 6: 0})),
]

CONSUMED_REFUSE = [
    ("unknown-key-7", "UnknownKey", {**consumed(), 7: 0}),
    ("unknown-key-0", "UnknownKey", {**consumed(), 0: 0}),
    ("kind-0", "UnknownKind", consumed({2: 0})),
    ("kind-4", "UnknownKind", consumed({2: 4})),
    ("claim-id-all-zero", "Rule", consumed({1: bytes(16)})),
    ("claim-id-15-bytes", "Rule", consumed({1: CLAIM[:15]})),
    ("console-id-all-zero", "Rule", consumed({4: bytes(16)})),
    ("request-key-31-bytes", "Rule", consumed({3: REQUEST_KEY[:31]})),
    ("request-key-33-bytes", "Rule", consumed({3: REQUEST_KEY + b"\x00"})),
    ("request-key-as-text", "Rule", consumed({3: "key"})),
    ("missing-claim-id", "Rule", consumed({1: None})),
    ("missing-kind", "Rule", consumed({2: None})),
    ("missing-request-key", "Rule", consumed({3: None})),
    ("missing-console-id", "Rule", consumed({4: None})),
    ("missing-seq", "Rule", consumed({5: None})),
    ("missing-prune", "Rule", consumed({6: None})),
    ("kind-as-text", "Rule", consumed({2: "console_pairing"})),
    ("not-a-map", "Rule", [CLAIM, 1]),
]


def consumed_noncanonical():
    good = enc(consumed())
    i = good.index(enc(5) + enc(42))
    return [
        ("seq-non-shortest", "Malformed", good[:i] + enc(5) + bytes([0x19, 0x00, 0x2a]) + good[i + 3:]),
        ("trailing-byte", "Malformed", good + b"\x00"),
    ]


def render() -> str:
    lines = ["# SEAM-23 §3.5.1 0x8021 ConsoleBinding, the 0x8023 console-claim-v1 body (ruling R1) and 0x8020 "
             "ConsumedClaim, payload version 1: generated by tools/fixture-ref/con_host_journal_ref.py"]
    for label, value in BINDING_ACCEPT:
        lines.append(f"accept 8021 {label} {binding_expect(value)} {enc(value).hex()}")
    for label, kind, b in CLAIM_ACCEPT:
        lines.append(f"accept 8023 {label} {claim_expect(kind, b)} {enc(claim(b, kind)).hex()}")
    for label, cls, value in BINDING_REFUSE:
        lines.append(f"refuse 8021 {label} {cls} {enc(value).hex()}")
    for label, cls, raw in binding_noncanonical():
        lines.append(f"refuse 8021 {label} {cls} {raw.hex()}")
    for label, cls, value in CLAIM_REFUSE:
        lines.append(f"refuse 8023 {label} {cls} {enc(value).hex()}")
    for label, cls, raw in claim_noncanonical():
        lines.append(f"refuse 8023 {label} {cls} {raw.hex()}")
    for label, value in CONSUMED_ACCEPT:
        lines.append(f"accept 8020 {label} {consumed_expect(value)} {enc(value).hex()}")
    for label, cls, value in CONSUMED_REFUSE:
        lines.append(f"refuse 8020 {label} {cls} {enc(value).hex()}")
    for label, cls, raw in consumed_noncanonical():
        lines.append(f"refuse 8020 {label} {cls} {raw.hex()}")
    # A valid v1 payload under any other payload_version is refused by type, before its bytes are read.
    for version in (0, 2):
        lines.append(f"refuse-version 8021 payload-version-{version} {version} {enc(pending()).hex()}")
        lines.append(f"refuse-version 8023 payload-version-{version} {version} {enc(claim(body())).hex()}")
        lines.append(f"refuse-version 8020 payload-version-{version} {version} {enc(consumed()).hex()}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("con host-journal vectors up to date" if ok else f"con host-journal vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
