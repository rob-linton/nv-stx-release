#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.6.11 R17 (0.21): the S3Credential `0x08` body v1, S3CredentialBody
(`schema_id` 0x030C, `s3-credential.v1.proto`).

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, a proto3 `optional`
field written when present even at 0, a present sub-message written even when empty, fields in tag order), with no
protobuf library and without the Rust codecs, so a defect on either side shows up as a golden mismatch. All cases go in
one file, `schemas/records/md/fixtures/s3-credential-bodies/v1/cases.hex`, as blocks separated by a blank line, in the
policy-state-bodies block format.

    python3 -I tools/fixture-ref/md_s3_credential.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_s3_credential.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror to the values listed in the test and re-encode byte for byte.
`expect: MD_VALUE_MALFORMED` cases break one rule each (`why` names it: R1, R2, R4, R17).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/md/fixtures/s3-credential-bodies/v1/cases.hex")


def varint(v):
    v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, v):
    """proto3 scalar: omitted when 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    """proto3 singular bytes: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_elem(field, b):
    """One element of a repeated bytes/string field: always written, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def f_msg(field, inner):
    """A present sub-message: always written, even when its encoding is empty."""
    return key(field, 2) + varint(len(inner)) + inner


def ident(b):
    return bytes([b]) * 16


CRED, PRINCIPAL, B1, B2 = ident(0x43), ident(0x50), ident(0x42), ident(0x44)
AKID = b"NXAB2345CDEFGH67IJKL"  # `NX` + 18 RFC 4648 base32 characters
NONCE, CT, TAG = bytes([0xA1]) * 12, bytes([0xA2]) * 30, bytes([0xA3]) * 16
CREATED = 1_793_000_000_000


def sealed(s):
    return (f_varint(1, s.get("key_id", 0)) + f_bytes(2, s.get("nonce", b"")) + f_bytes(3, s.get("ct", b""))
            + f_bytes(4, s.get("tag", b"")))


def restriction(r):
    return b"".join(f_elem(1, b) for b in r.get("buckets", [])) + b"".join(f_elem(2, a) for a in r.get("actions", []))


def body(c):
    out = f_bytes(1, c.get("cid", b"")) + f_bytes(2, c.get("akid", b"")) + f_bytes(3, c.get("pid", b""))
    out += f_varint(4, c.get("kind", 0))
    if "restriction" in c:
        out += f_msg(5, restriction(c["restriction"]))
    if "sealed" in c:
        out += f_msg(6, sealed(c["sealed"]))
    out += f_varint(7, c.get("state", 0)) + f_varint(8, c.get("gen", 0)) + f_varint(9, c.get("created", 0))
    if "expires" in c:
        out += key(10, 0) + varint(c["expires"])  # proto3 `optional`: written when present, even at 0
    if "parent_session" in c:
        out += f_bytes(11, c["parent_session"])
    return out


SEALED = {"key_id": 3, "nonce": NONCE, "ct": CT, "tag": TAG}
BASE = {"cid": CRED, "akid": AKID, "pid": PRINCIPAL, "kind": 1, "sealed": SEALED, "state": 1, "gen": 1,
        "created": CREATED}
RESTRICTION = {"buckets": [B1, B2], "actions": [b"s3:GetObject", b"s3:PutObject"]}


def d(base, **kw):
    return dict(base, **kw)


def drop(base, k):
    x = dict(base)
    del x[k]
    return x


def sealed_with(**kw):
    return d(BASE, sealed=d(SEALED, **kw))


def base_explicit_state_nonminimal():
    """BASE with `state` (field 7) written as the non-minimal varint 0x81 0x00 (value 1), in tag order."""
    b = body(BASE)
    want = key(7, 0) + varint(1)
    assert b.count(want) == 1
    return b.replace(want, key(7, 0) + b"\x81\x00")


def base_out_of_order():
    """BASE with `principal_id` (field 3) written before `credential_id` (field 1)."""
    return (f_bytes(3, PRINCIPAL) + f_bytes(1, CRED) + f_bytes(2, AKID)
            + body(drop(drop(drop(BASE, "cid"), "akid"), "pid")))


OK = {
    "minimal": body(BASE),
    "restricted": body(d(BASE, restriction=RESTRICTION)),
    "restricted-buckets-only": body(d(BASE, restriction={"buckets": [B1]})),
    "restricted-actions-only": body(d(BASE, restriction={"actions": [b"s3:ListBucket"]})),
    "with-expiry": body(d(BASE, expires=CREATED + 86_400_000)),
    "state-disabled": body(d(BASE, state=2)),
    "state-revoked": body(d(BASE, state=3, gen=7)),
    "state-expired": body(d(BASE, state=4, expires=CREATED + 1)),
    "key-id-zero": body(sealed_with(key_id=0)),
}

BAD = {
    "credential-id-zero": (body(d(BASE, cid=bytes(16))), "R1 credential_id all zero"),
    "credential-id-15": (body(d(BASE, cid=CRED[:15])), "R1 credential_id is 15 bytes"),
    "credential-id-absent": (body(drop(BASE, "cid")), "R1 credential_id absent"),
    "principal-id-zero": (body(d(BASE, pid=bytes(16))), "R1 principal_id all zero"),
    "principal-id-15": (body(d(BASE, pid=PRINCIPAL[:15])), "R1 principal_id is 15 bytes"),
    "access-key-id-19": (body(d(BASE, akid=AKID[:19])), "R17 access_key_id is 19 bytes"),
    "access-key-id-21": (body(d(BASE, akid=AKID + b"A")), "R17 access_key_id is 21 bytes"),
    "access-key-id-lowercase": (body(d(BASE, akid=b"NXab2345CDEFGH67IJKL")), "R17 access_key_id has lowercase"),
    "access-key-id-bad-prefix": (body(d(BASE, akid=b"NYAB2345CDEFGH67IJKL")), "R17 access_key_id prefix is not NX"),
    "access-key-id-digit-1": (body(d(BASE, akid=b"NXAB1345CDEFGH67IJKL")), "R17 access_key_id has 1 (not base32)"),
    "access-key-id-absent": (body(drop(BASE, "akid")), "R17 access_key_id absent"),
    "kind-0": (body(drop(BASE, "kind")), "R2 kind 0"),
    "kind-2-temporary": (body(d(BASE, kind=2)), "R17 kind TEMPORARY is reserved for FF-001"),
    "kind-3": (body(d(BASE, kind=3)), "R2 unknown kind"),
    "state-0": (body(drop(BASE, "state")), "R2 state 0"),
    "state-5": (body(d(BASE, state=5)), "R2 unknown state"),
    "nonce-11": (body(sealed_with(nonce=NONCE[:11])), "R17 nonce is 11 bytes"),
    "ciphertext-29": (body(sealed_with(ct=CT[:29])), "R17 ciphertext is 29 bytes"),
    "tag-17": (body(sealed_with(tag=TAG + b"\xa3")), "R17 tag is 17 bytes"),
    "sealed-secret-absent": (body(drop(BASE, "sealed")), "R17 sealed_secret absent"),
    "generation-0": (body(drop(BASE, "gen")), "R17 credential_generation 0"),
    "created-0": (body(drop(BASE, "created")), "R17 created_at_ms 0"),
    "expires-equal-created": (body(d(BASE, expires=CREATED)), "R17 expires_at_ms equals created_at_ms"),
    "expires-before-created": (body(d(BASE, expires=CREATED - 1)), "R17 expires_at_ms before created_at_ms"),
    "expires-explicit-0": (body(d(BASE, expires=0)), "R17 expires_at_ms present as 0"),
    "restriction-empty": (body(d(BASE, restriction={})), "R17 restriction present with both lists empty"),
    "restriction-buckets-65": (body(d(BASE, restriction={"buckets": [bytes([0x01, i]) * 8 for i in range(65)]})),
                               "R17 restriction has 65 buckets"),
    "restriction-actions-65": (body(d(BASE, restriction={"actions": [f"s3:A{i}".encode() for i in range(65)]})),
                               "R17 restriction has 65 actions"),
    "restriction-bucket-duplicate": (body(d(BASE, restriction={"buckets": [B1, B2, B1]})),
                                     "R17 restriction lists a bucket twice"),
    "restriction-bucket-zero": (body(d(BASE, restriction={"buckets": [bytes(16)]})), "R1 restriction bucket all zero"),
    "restriction-bucket-15": (body(d(BASE, restriction={"buckets": [B1[:15]]})), "R1 restriction bucket is 15 bytes"),
    "restriction-action-invalid": (body(d(BASE, restriction={"actions": [b"node:Reboot"]})),
                                   "R17 restriction action is not an ActionId (retired plane)"),
    "restriction-action-no-plane": (body(d(BASE, restriction={"actions": [b"GetObject"]})),
                                    "R17 restriction action is not an ActionId (no plane)"),
    "restriction-action-duplicate": (body(d(BASE, restriction={"actions": [b"s3:GetObject", b"s3:GetObject"]})),
                                     "R17 restriction lists an action twice"),
    "restriction-action-not-utf8": (body(d(BASE, restriction={"actions": [b"s3:Get\xffObject"]})),
                                    "wire: restriction action is not UTF-8"),
    "field-11-present": (body(d(BASE, parent_session=ident(0x51))), "R17 field 11 (parent_session) present in v1"),
    "unknown-field-12": (body(BASE) + f_varint(12, 1), "R4 unknown field 12"),
    "noncanonical-out-of-order": (base_out_of_order(), "R4 fields out of tag order"),
    "noncanonical-varint": (base_explicit_state_nonminimal(), "R4 non-minimal varint"),
    "noncanonical-explicit-default": (body(d(BASE, sealed=d(SEALED, key_id=0))).replace(
        f_msg(6, sealed(d(SEALED, key_id=0))),
        f_msg(6, key(1, 0) + b"\x00" + sealed(d(SEALED, key_id=0)))), "R4 key_id 0 explicitly encoded"),
    "truncated": (body(BASE)[:-1], "wire: truncated"),
}

MESSAGE = "S3CredentialBody"


def render(name, expect, why, b):
    lines = [f"# name: {name}", f"# message: {MESSAGE}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [b[i:i + 32].hex() for i in range(0, len(b), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, "ok", "", b) for n, b in OK.items()]
    blocks += [render(n, "MD_VALUE_MALFORMED", w, b) for n, (b, w) in BAD.items()]
    head = ("# SEAM-03 §3.6.11 R17 (0.21) S3Credential 0x08 body v1 golden cases. GENERATED by "
            "tools/fixture-ref/md_s3_credential.py; never edit by hand.\n\n")
    return head + "\n".join(blocks)


def main(mode):
    text = want()
    if mode == "--write":
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        open(OUT, "w", encoding="utf-8").write(text)
        print(f"wrote {OUT} ({len(OK)} ok, {len(BAD)} negative)")
        return 0
    have = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else None
    ok = have == text
    print("check:", f"ok ({len(OK) + len(BAD)} cases match)" if ok else "FAIL (cases.hex differs or is missing)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "--check"))
