#!/usr/bin/env python3
"""Independent reference for two host-journal payloads, payload_version 1: golden vectors for crates/nv-stx-auth
(`node::journal`). Written from the CDDL with its own stdlib hand-encoder (RFC 8949 §4.2.1, the same rules as
dcbor_ref.py), never from the Rust codec.

- record_type 0x8023 EnrollmentClaim (SEAM-17 0.15 §3.13.1, schemas/records/mgmt/host-journal-mgt.v1.cddl):
  envelope {1: kind uint 1..5, 2: body}. Kind 4's body is node-activation-claim-v1: 1 claim_id (bstr 16), 2 secret_hash
  (bstr 32), 3 secret_generation (uint >= 1), 4 state (1 open | 2 consumed), ? 5 consumed_by (bstr 16, present iff state
  is 2), 6 rev (uint >= 1), 7 realm (bstr 16). Kinds 1, 2, 3, 5 carry any well-formed item, not interpreted. Any other
  kind is refused.
- record_type 0x8060 LocalAccountVerifier (SEAM-14 0.15 §3.19, schemas/records/auz/host-journal-auz.v1.cddl):
  1 credential_id, 2 principal_id, 3 realm (bstr 16 each), 4 login (tstr, SEAM-14 §3.3: 1..64 bytes of [a-z0-9._-]
  starting with a letter or digit), 5 verifier (tstr of 1..128 bytes meeting the §3.4 verifier rules: the PHC string
  $argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash> with exactly the parameters m, t and p (each once, in that
  order; a missing, repeated, reordered or extra name is refused), each within the
  PasswordPolicy floor (m 19456, t 2, p 1) and ceiling (m 262144, t 10, p 4), a 16-byte salt and a 32-byte hash, both
  unpadded standard base64), 6 generation (uint >= 1), 7 must_change (bool), 8 state (1 active | 2 disabled |
  3 revoked), 9 roles (array of 0..4 tstr, each one of the SEAM-14 §3.19 node-local-account roles "node.admin",
  "node.kms-officer", "node.operator", "node.read-only", strictly ascending by bytes). Any other role text
  ("node.recovery", "node.console-delegate", "dev.session", "node-root", "node.x") and a verifier outside the rules
  are refused (class Rule): a damaged record, never a stale verifier to rehash.

In both, unknown keys and unknown payload_versions are refused, and a 16-byte SEAM-02 ID is never all-zero.

Lines (record is 8023 or 8060):
  accept <record> <label> <expect> <bytes>
  refuse <record> <label> <class> <bytes>      class: Malformed (not nvstx-dcbor-v1), UnknownKey, UnknownKind, Rule
  refuse-version <record> <label> <payload_version> <bytes>   refused as UnknownPayloadVersion
<expect> is ";"-joined name=value fields (split at the first "="); login, verifier and role names are written as text
(none of them can hold ";" or a space, and role names cannot hold ","):
  8023 kind 4:  k=4;id=<hex>;hash=<hex>;sgen=<n>;state=1|2;by=<hex>|-;rev=<n>;realm=<hex>
  8023 other:   k=<n>
  8060:         cred=<hex>;pr=<hex>;realm=<hex>;login=<text>;verifier=<text>;gen=<n>;mc=0|1;state=1|2|3;roles=<r1>,<r2>...|-
<bytes> is lowercase hex.

Run: python3 -I tools/fixture-ref/auz_host_journal_ref.py [--print | --check]
"""

import base64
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
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)


ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-auth", "tests", "vectors", "host-journal-auz-v1.txt")


def id16(tag: int) -> bytes:
    """A 16-byte non-zero ID: 0x40, then zeros, then the tag."""
    return bytes([0x40]) + bytes(14) + bytes([tag])


CLAIM_ID = id16(0x51)
REALM = id16(0x01)
ADMIN = id16(0x65)
CRED = id16(0x97)
CRED2 = id16(0x98)
PR2 = id16(0x66)
SECRET_HASH = hashlib.sha256(b"claim secret text, generation 1").digest()
SECRET_HASH2 = hashlib.sha256(b"claim secret text, generation 2").digest()


def phc(seed: bytes, t: int = 2, m: int = 19456, p: int = 1, alg: str = "argon2id", v: int = 19,
        salt_len: int = 16, hash_len: int = 32, extra: str = "", params=None) -> str:
    """A PHC string (B64 without padding, PHC string format) with the given fields; the salt and output are SHA-256
    derived bytes, never a hash of any real secret. The defaults meet every §3.4 rule (at the floor). `params`, when
    given, replaces the whole parameter field; an empty `params` leaves the field out ($argon2id$v=19$<salt>$<hash>)."""
    salt = (hashlib.sha256(b"salt:" + seed).digest() * 2)[:salt_len]
    out = (hashlib.sha256(b"out:" + seed).digest() * 2)[:hash_len]
    b64 = lambda b: base64.b64encode(b).decode().rstrip("=")  # noqa: E731
    field = f"m={m},t={t},p={p}{extra}" if params is None else params
    middle = f"${field}" if field else ""
    return f"${alg}$v={v}{middle}${b64(salt)}${b64(out)}"


# ---- the §3.4 verifier rules and the §3.19 roles rule, stated independently of the encoder (a self-check of every
# vector's intent)

FLOOR = (19456, 2, 1)
CEILING = (262144, 10, 4)
NODE_LOCAL_ROLES = ["node.admin", "node.kms-officer", "node.operator", "node.read-only"]


def b64_len(text: str):
    """The decoded length of unpadded standard base64 text, or None when it is not that."""
    if len(text) % 4 == 1 or not text or any(c not in base64_alphabet for c in text):
        return None
    return len(base64.b64decode(text + "=" * (-len(text) % 4)))


base64_alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def verifier_ok(v) -> bool:
    if not isinstance(v, str) or not 1 <= len(v.encode()) <= 128:
        return False
    parts = v.split("$")
    if len(parts) != 6 or parts[0] != "" or parts[1] != "argon2id" or parts[2] != "v=19":
        return False
    # exactly the three parameters m, t and p, each once, in that order (the form §3.4 and the CDDL write): a missing,
    # repeated, reordered or extra name is refused, whatever its value
    pairs = [kv.split("=", 1) for kv in parts[3].split(",")]
    if any(len(kv) != 2 for kv in pairs) or [kv[0] for kv in pairs] != ["m", "t", "p"]:
        return False
    params = dict(pairs)
    try:
        mtp = tuple(int(params[k]) for k in ("m", "t", "p"))
    except ValueError:
        return False
    if not all(lo <= x <= hi for lo, x, hi in zip(FLOOR, mtp, CEILING)):
        return False
    return b64_len(parts[4]) == 16 and b64_len(parts[5]) == 32


def roles_ok(r) -> bool:
    if not isinstance(r, list) or len(r) > 4 or not all(isinstance(x, str) and x in NODE_LOCAL_ROLES for x in r):
        return False
    return all(a.encode() < b.encode() for a, b in zip(r, r[1:]))


VERIFIER = phc(b"admin1")
VERIFIER2 = phc(b"ops", t=3)
VERIFIER_CEILING = phc(b"ceiling", m=262144, t=10, p=4)
# exactly 129 bytes: a 40-byte salt (54 base64 characters) beside the floor parameters and a 32-byte hash
VERIFIER_129 = phc(b"long", salt_len=40)
assert len(VERIFIER_129) == 129, len(VERIFIER_129)
assert verifier_ok(VERIFIER) and verifier_ok(VERIFIER2) and verifier_ok(VERIFIER_CEILING)

# ---- 0x8023


def body(upd=None):
    b = {1: CLAIM_ID, 2: SECRET_HASH, 3: 1, 4: 1, 6: 1, 7: REALM}
    b.update(upd or {})
    return {k: v for k, v in b.items() if v is not None}


def claim(body_value, kind=4):
    return {1: kind, 2: body_value}


def claim_expect(b) -> str:
    by = b.get(5)
    return ";".join([
        "k=4",
        f"id={b[1].hex()}",
        f"hash={b[2].hex()}",
        f"sgen={b[3]}",
        f"state={b[4]}",
        f"by={by.hex() if by is not None else '-'}",
        f"rev={b[6]}",
        f"realm={b[7].hex()}",
    ])


OPEN = body()
CONSUMED = body({4: 2, 5: ADMIN, 6: 2})
RENEWED = body({2: SECRET_HASH2, 3: 2, 6: 2})

CLAIM_ACCEPT = [
    ("open-claim", claim_expect(OPEN), claim(OPEN)),
    ("consumed-claim", claim_expect(CONSUMED), claim(CONSUMED)),
    ("renewed-claim", claim_expect(RENEWED), claim(RENEWED)),
    ("renewed-then-consumed", claim_expect(body({2: SECRET_HASH2, 3: 2, 4: 2, 5: ADMIN, 6: 3})),
     claim(body({2: SECRET_HASH2, 3: 2, 4: 2, 5: ADMIN, 6: 3}))),
    ("large-generations", claim_expect(body({3: 2**64 - 1, 6: 2**32})), claim(body({3: 2**64 - 1, 6: 2**32}))),
    # kinds 1, 2, 3, 5: any well-formed body, not interpreted (here maps of keys the kind-4 body would refuse)
    ("other-kind-console-pairing", "k=1", claim({1: b"\x01" * 16, 9: "pending", 10: [1, 2]}, kind=1)),
    ("other-kind-transfer", "k=2", claim([1, "x", False], kind=2)),
    ("other-kind-reauthorization", "k=3", claim(None, kind=3)),
    ("other-kind-cluster-join", "k=5", claim({99: b""}, kind=5)),
]

CLAIM_REFUSE = [
    ("envelope-unknown-key-3", "UnknownKey", {**claim(OPEN), 3: 0}),
    ("envelope-unknown-key-0", "UnknownKey", {**claim(OPEN), 0: 0}),
    ("body-unknown-key-8", "UnknownKey", claim({**OPEN, 8: 0})),
    ("body-unknown-key-0", "UnknownKey", claim({**OPEN, 0: 0})),
    ("kind-6", "UnknownKind", claim(OPEN, kind=6)),
    ("kind-0", "UnknownKind", claim(OPEN, kind=0)),
    ("kind-as-text", "Rule", claim(OPEN, kind="node_activation")),
    ("missing-kind", "Rule", {2: OPEN}),
    ("missing-body", "Rule", {1: 4}),
    ("kind-4-body-not-map", "Rule", claim([1, 2])),
    ("consumed-by-with-state-open", "Rule", claim(body({5: ADMIN}))),
    ("no-consumed-by-with-state-consumed", "Rule", claim(body({4: 2, 6: 2}))),
    ("state-0", "Rule", claim(body({4: 0}))),
    ("state-3", "Rule", claim(body({4: 3}))),
    ("claim-id-15-bytes", "Rule", claim(body({1: CLAIM_ID[:15]}))),
    ("claim-id-17-bytes", "Rule", claim(body({1: CLAIM_ID + b"\x00"}))),
    ("claim-id-as-text", "Rule", claim(body({1: "nc_x"}))),
    ("secret-hash-31-bytes", "Rule", claim(body({2: SECRET_HASH[:31]}))),
    ("realm-17-bytes", "Rule", claim(body({7: REALM + b"\x00"}))),
    ("consumed-by-15-bytes", "Rule", claim(body({4: 2, 5: ADMIN[:15], 6: 2}))),
    ("claim-id-all-zero", "Rule", claim(body({1: bytes(16)}))),
    ("realm-all-zero", "Rule", claim(body({7: bytes(16)}))),
    ("consumed-by-all-zero", "Rule", claim(body({4: 2, 5: bytes(16), 6: 2}))),
    ("secret-generation-0", "Rule", claim(body({3: 0}))),
    ("rev-0", "Rule", claim(body({6: 0}))),
    ("missing-claim-id", "Rule", claim(body({1: None}))),
    ("missing-secret-hash", "Rule", claim(body({2: None}))),
    ("missing-realm", "Rule", claim(body({7: None}))),
    ("missing-rev", "Rule", claim(body({6: None}))),
    ("not-a-map", "Rule", [4, OPEN]),
]


def claim_noncanonical():
    good = enc(claim(OPEN))
    out = []
    # unsorted envelope keys: write key 2 before key 1
    k1 = enc(1) + enc(4)
    k2 = enc(2) + enc(OPEN)
    assert good == head(5, 2) + k1 + k2
    out.append(("envelope-keys-unsorted", "Malformed", head(5, 2) + k2 + k1))
    # unsorted body keys: swap the body's keys 1 and 2
    b = enc(OPEN)
    b1 = enc(1) + enc(CLAIM_ID)
    b2 = enc(2) + enc(SECRET_HASH)
    assert b[1:1 + len(b1) + len(b2)] == b1 + b2
    swapped = b[:1] + b2 + b1 + b[1 + len(b1) + len(b2):]
    out.append(("body-keys-unsorted", "Malformed", head(5, 2) + k1 + enc(2) + swapped))
    # a non-shortest integer: the kind 4 written with a one-byte-argument head (0x18 0x04)
    out.append(("kind-non-shortest", "Malformed", head(5, 2) + enc(1) + bytes([0x18, 0x04]) + k2))
    # a non-shortest integer inside the body: rev 1 written as 0x18 0x01
    i = b.index(enc(6) + enc(1))
    nb = b[:i] + enc(6) + bytes([0x18, 0x01]) + b[i + 2:]
    out.append(("rev-non-shortest", "Malformed", head(5, 2) + k1 + enc(2) + nb))
    out.append(("duplicate-key", "Malformed", head(5, 3) + k1 + k2 + enc(2) + enc(OPEN)))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    out.append(("indefinite-map", "Malformed", bytes([0xBF]) + k1 + k2 + bytes([0xFF])))
    return out


# ---- 0x8060


def acct(upd=None):
    a = {1: CRED, 2: ADMIN, 3: REALM, 4: "admin1", 5: VERIFIER, 6: 1, 7: False, 8: 1, 9: ["node.admin"]}
    a.update(upd or {})
    return {k: v for k, v in a.items() if v is not None}


def acct_expect(a) -> str:
    for text in [a[4], a[5], *a[9]]:
        assert ";" not in text and " " not in text, text
    assert all("," not in r for r in a[9])
    roles = ",".join(a[9]) or "-"
    return ";".join([
        f"cred={a[1].hex()}",
        f"pr={a[2].hex()}",
        f"realm={a[3].hex()}",
        f"login={a[4]}",
        f"verifier={a[5]}",
        f"gen={a[6]}",
        f"mc={1 if a[7] else 0}",
        f"state={a[8]}",
        f"roles={roles}",
    ])


ADMIN_ACCT = acct()
DISABLED_TWO = acct({1: CRED2, 2: PR2, 4: "ops.team-2", 5: VERIFIER2, 6: 3, 7: True, 8: 2,
                     9: ["node.admin", "node.kms-officer"]})
REVOKED_NONE = acct({6: 2, 8: 3, 9: []})
ALL_FOUR = acct({9: list(NODE_LOCAL_ROLES)})
LONG_LOGIN = "9" + "z" * 63
AT_CEILING = acct({5: VERIFIER_CEILING})

ACCOUNT_ACCEPT = [
    ("admin-account", acct_expect(ADMIN_ACCT), ADMIN_ACCT),
    ("disabled-account-two-roles", acct_expect(DISABLED_TWO), DISABLED_TWO),
    ("revoked-account-no-roles", acct_expect(REVOKED_NONE), REVOKED_NONE),
    ("all-four-node-local-roles", acct_expect(ALL_FOUR), ALL_FOUR),
    ("login-64-bytes", acct_expect(acct({4: LONG_LOGIN})), acct({4: LONG_LOGIN})),
    ("verifier-at-ceiling", acct_expect(AT_CEILING), AT_CEILING),
    ("must-change-max-generation", acct_expect(acct({6: 2**64 - 1, 7: True})), acct({6: 2**64 - 1, 7: True})),
]
for _label, _expect, _a in ACCOUNT_ACCEPT:
    assert verifier_ok(_a[5]) and roles_ok(_a[9]), _label

ACCOUNT_REFUSE = [
    ("unknown-key-10", "UnknownKey", {**acct(), 10: 0}),
    ("unknown-key-0", "UnknownKey", {**acct(), 0: 0}),
    ("generation-0", "Rule", acct({6: 0})),
    ("state-0", "Rule", acct({8: 0})),
    ("state-4", "Rule", acct({8: 4})),
    ("credential-id-15-bytes", "Rule", acct({1: CRED[:15]})),
    ("principal-id-17-bytes", "Rule", acct({2: ADMIN + b"\x00"})),
    ("realm-15-bytes", "Rule", acct({3: REALM[:15]})),
    ("credential-id-all-zero", "Rule", acct({1: bytes(16)})),
    ("principal-id-all-zero", "Rule", acct({2: bytes(16)})),
    ("realm-all-zero", "Rule", acct({3: bytes(16)})),
    ("login-uppercase", "Rule", acct({4: "Admin1"})),
    ("login-empty", "Rule", acct({4: ""})),
    ("login-65-bytes", "Rule", acct({4: LONG_LOGIN + "z"})),
    ("login-leading-dot", "Rule", acct({4: ".admin"})),
    ("login-as-bytes", "Rule", acct({4: b"admin1"})),
    ("verifier-not-phc", "Rule", acct({5: "not a phc string"})),
    ("verifier-empty", "Rule", acct({5: ""})),
    ("verifier-129-bytes", "Rule", acct({5: VERIFIER_129})),
    ("verifier-m-below-floor", "Rule", acct({5: phc(b"v", m=19455)})),
    ("verifier-m-above-ceiling", "Rule", acct({5: phc(b"v", m=262145)})),
    ("verifier-t-below-floor", "Rule", acct({5: phc(b"v", t=1)})),
    ("verifier-t-above-ceiling", "Rule", acct({5: phc(b"v", t=11)})),
    ("verifier-p-above-ceiling", "Rule", acct({5: phc(b"v", p=5)})),
    ("verifier-argon2i", "Rule", acct({5: phc(b"v", alg="argon2i")})),
    ("verifier-argon2d", "Rule", acct({5: phc(b"v", alg="argon2d")})),
    ("verifier-version-16", "Rule", acct({5: phc(b"v", v=16)})),
    ("verifier-salt-15-bytes", "Rule", acct({5: phc(b"v", salt_len=15)})),
    ("verifier-salt-17-bytes", "Rule", acct({5: phc(b"v", salt_len=17)})),
    ("verifier-hash-31-bytes", "Rule", acct({5: phc(b"v", hash_len=31)})),
    ("verifier-hash-33-bytes", "Rule", acct({5: phc(b"v", hash_len=33)})),
    ("verifier-extra-parameter", "Rule", acct({5: phc(b"v", extra=",keyid=AAAAAA")})),
    ("verifier-no-salt-or-hash", "Rule", acct({5: "$argon2id$v=19$m=19456,t=2,p=1"})),
    # the parameter list is exactly m, t, p (nv-stx7's MED-1 of #613): argon2 0.6.0 fills a missing one with its
    # default (m 19456, t 2, p 1, the floor) and keeps the last of a repeated one, so each of these would parse
    ("verifier-only-m", "Rule", acct({5: phc(b"v", params="m=19456")})),
    ("verifier-no-params", "Rule", acct({5: phc(b"v", params="")})),
    ("verifier-m-t-only", "Rule", acct({5: phc(b"v", params="m=19456,t=2")})),
    ("verifier-m-repeated", "Rule", acct({5: phc(b"v", params="m=19456,t=2,p=1,m=19456")})),
    ("verifier-m-twice-no-p", "Rule", acct({5: phc(b"v", params="m=19456,t=2,m=19456")})),
    ("verifier-params-reordered", "Rule", acct({5: phc(b"v", params="t=2,m=19456,p=1")})),
    ("must-change-as-uint", "Rule", acct({7: 0})),
    ("roles-unsorted", "Rule", acct({9: ["node.kms-officer", "node.admin"]})),
    ("roles-duplicated", "Rule", acct({9: ["node.admin", "node.admin"]})),
    ("roles-5", "Rule", acct({9: NODE_LOCAL_ROLES + ["node.recovery"]})),
    ("role-node-recovery", "Rule", acct({9: ["node.recovery"]})),
    ("role-node-console-delegate", "Rule", acct({9: ["node.admin", "node.console-delegate"]})),
    ("role-dev-session", "Rule", acct({9: ["dev.session"]})),
    ("role-node-root", "Rule", acct({9: ["node-root"]})),
    ("role-node-x", "Rule", acct({9: ["node.x"]})),
    ("role-empty", "Rule", acct({9: [""]})),
    ("role-uppercase", "Rule", acct({9: ["Node.admin"]})),
    ("role-trailing-space", "Rule", acct({9: ["node.admin "]})),
    ("role-not-tstr", "Rule", acct({9: [1]})),
    ("roles-not-array", "Rule", acct({9: "node.admin"})),
    ("missing-roles", "Rule", acct({9: None})),
    ("missing-verifier", "Rule", acct({5: None})),
    ("missing-must-change", "Rule", acct({7: None})),
    ("not-a-map", "Rule", [1, 2]),
]
for _label, _cls, _a in ACCOUNT_REFUSE:
    # each verifier or roles refusal breaks exactly the rule it is named for, and nothing else
    if _label.startswith("verifier-"):
        assert not verifier_ok(_a[5]) and roles_ok(_a[9]), _label
    if _label.startswith("role"):
        assert verifier_ok(_a[5]) and not roles_ok(_a.get(9)), _label


def account_noncanonical():
    good = enc(acct())
    out = []
    k1 = enc(1) + enc(CRED)
    k2 = enc(2) + enc(ADMIN)
    assert good[1:1 + len(k1) + len(k2)] == k1 + k2
    out.append(("keys-unsorted", "Malformed", good[:1] + k2 + k1 + good[1 + len(k1) + len(k2):]))
    i = good.index(enc(6) + enc(1))
    out.append(("generation-non-shortest", "Malformed", good[:i] + enc(6) + bytes([0x18, 0x01]) + good[i + 2:]))
    out.append(("trailing-byte", "Malformed", good + b"\x00"))
    return out


def render() -> str:
    lines = ["# SEAM-17 0.15 0x8023 EnrollmentClaim and SEAM-14 0.15 0x8060 LocalAccountVerifier payloads v1: "
             "generated by tools/fixture-ref/auz_host_journal_ref.py"]
    for label, expect, value in CLAIM_ACCEPT:
        lines.append(f"accept 8023 {label} {expect} {enc(value).hex()}")
    for label, expect, value in ACCOUNT_ACCEPT:
        lines.append(f"accept 8060 {label} {expect} {enc(value).hex()}")
    for label, cls, value in CLAIM_REFUSE:
        lines.append(f"refuse 8023 {label} {cls} {enc(value).hex()}")
    for label, cls, raw in claim_noncanonical():
        lines.append(f"refuse 8023 {label} {cls} {raw.hex()}")
    for label, cls, value in ACCOUNT_REFUSE:
        lines.append(f"refuse 8060 {label} {cls} {enc(value).hex()}")
    for label, cls, raw in account_noncanonical():
        lines.append(f"refuse 8060 {label} {cls} {raw.hex()}")
    # A valid v1 body under any other payload_version is refused by type, before its bytes are read.
    for version in (0, 2):
        lines.append(f"refuse-version 8023 payload-version-{version} {version} {enc(claim(OPEN)).hex()}")
        lines.append(f"refuse-version 8060 payload-version-{version} {version} {enc(acct()).hex()}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv:
        ok = os.path.exists(OUT) and open(OUT).read() == text
        print("auz host-journal vectors up to date" if ok else f"auz host-journal vectors differ from {OUT}")
        return 0 if ok else 1
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
