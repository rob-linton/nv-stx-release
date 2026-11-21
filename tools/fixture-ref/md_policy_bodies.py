#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.6.11 (0.16): the ReadPolicyState read-set bodies v1 (`policy-state.v1.proto`):
BucketNameEntry (0x02, schema 0x0308), BucketRecord (0x03, 0x0309), PolicyDocument (0x06, 0x030A) and
S3CredentialById (0x45, 0x030B).

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, fields in tag order)
and the SEAM-02 §3.13 BucketContext DM-CBE by hand (big-endian), with no protobuf library and without the Rust codecs,
so a defect on either side shows up as a golden mismatch. All cases go in one file,
`schemas/records/md/fixtures/policy-state-bodies/v1/cases.hex`, as blocks separated by a blank line.

    python3 -I tools/fixture-ref/md_policy_bodies.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_policy_bodies.py --check   fail if the committed file differs

`expect: ok` cases must decode in the Rust mirror to the values listed in the test and re-encode byte for byte.
`expect: MD_VALUE_MALFORMED` cases break one rule each (`why` names it: R1, R2, R4, R13-R16). The R15 length
boundaries (20,480 accepted, 20,481 refused) are checked in the Rust test with built values, to keep this file small.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/records/md/fixtures/policy-state-bodies/v1/cases.hex")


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
    """proto3 scalar: omitted when 0; a negative int64 is its two's-complement u64 (10 bytes)."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


# --- SEAM-02 DM-CBE BucketContext (§3.13, 0.10), by hand ------------------------------------------------------------


def u16(v):
    return v.to_bytes(2, "big")


def u64(v):
    return v.to_bytes(8, "big")


def ident(b):
    return bytes([b]) * 16


BUCKET, OTHER_BUCKET, OWNER = ident(0x42), ident(0x43), ident(0x50)
PROFILE, OTHER_PROFILE, SEC_DOMAIN = ident(0x0E), ident(0x0F), ident(0x0C)


def bucket_context(bucket=BUCKET, bucket_gen=5, pipeline_gen=2, profile=PROFILE, encrypted=False):
    """bucket 16, bucket_generation u64, pipeline_generation u64, dedup Selection, compression Selection (0x0001
    None each), then BucketEncryptionSummary: id 16, mode (0x0001 None | 0x0002 + suite ReprTag code u16, version u16),
    security_domain 16."""
    mode = u16(0x0002) + u16(0x0202) + u16(1) if encrypted else u16(0x0001)
    return bucket + u64(bucket_gen) + u64(pipeline_gen) + u16(0x0001) + u16(0x0001) + profile + mode + SEC_DOMAIN


# --- bodies ---------------------------------------------------------------------------------------------------------


def catalog(c):
    return (f_bytes(1, c.get("bucket", b"")) + f_bytes(2, c.get("owner", b"")) + f_varint(3, c.get("gen", 0))
            + f_bytes(4, c.get("profile", b"")))


def record(r):
    return (f_bytes(1, r.get("bucket", b"")) + f_bytes(2, r.get("name", b"")) + f_bytes(3, r.get("owner", b""))
            + f_varint(4, r.get("created", 0)) + f_varint(5, r.get("versioning", 0))
            + f_bytes(6, r.get("profile", b"")) + f_varint(7, r.get("pipeline", 0))
            + f_varint(8, r.get("policy_gen", 0)) + f_varint(9, r.get("state", 0)) + f_bytes(10, r.get("ctx", b""))
            + f_varint(11, r.get("folders", 0)) + f_varint(12, r.get("whole_sha", 0)) + f_bytes(64, r.get("att", b"")))


# ---- S4.6 Object Lock slice 2: BucketRecord field 64, a SEAM-02 §3.13d ProviderAttachment (DM-CBE/1), written out as
# md_bodies.py lays ObjectVersion's (R5); copied, not imported, so this reference stays one self-contained file ----

ATTACHMENT_STRUCT_CODE, ATTACHMENT_VERSION = 0x0203, 1


def provider_attachment(schema, payload, code=ATTACHMENT_STRUCT_CODE):
    """Struct header (code u16, version u16), ProviderRef (package 16, release 16, release_digest 32), `schema` u16,
    `bytes` (u16 length + bytes), all big-endian. Nothing is checked, so the negatives can be laid with it."""
    provider = bytes(15) + b"\x01" + bytes(15) + b"\x02" + bytes([0x5A] * 32)
    return u16(code) + u16(ATTACHMENT_VERSION) + provider + u16(schema) + u16(len(payload)) + payload


ATT_LOCK = provider_attachment(1, b"\x01")


def policy_doc(d):
    return f_bytes(1, d)


def cred_index(a):
    return f_bytes(1, a)


CATALOG = {"bucket": BUCKET, "owner": OWNER, "gen": 5, "profile": PROFILE}
RECORD = {"bucket": BUCKET, "name": b"photos", "owner": OWNER, "created": 1_793_000_000_000_000_000,
          "versioning": 2, "profile": PROFILE, "pipeline": 2, "policy_gen": 7, "state": 1, "ctx": bucket_context()}
POLICY = b'{"version":"nv-stx-bucket-policy/1","statements":[]}'
AKID = b"NXAAAAAAAAAAAAAAAAAA"


def record_explicit_created_zero():
    """RECORD with `created_at_ns` (field 4) written as an explicit 0, in tag order: proto3 omits a default, so the
    canonical form has no field 4 here."""
    r = dict(RECORD, created=0)
    head = f_bytes(1, r["bucket"]) + f_bytes(2, r["name"]) + f_bytes(3, r["owner"])
    return head + key(4, 0) + b"\x00" + record(r)[len(head):]


def d(base, **kw):
    return dict(base, **kw)


def drop(base, k):
    x = dict(base)
    del x[k]
    return x


BNE, BR, PD, SCI = "BucketNameEntry", "BucketRecord", "PolicyDocument", "S3CredentialById"

OK = {
    "catalog": (BNE, catalog(CATALOG)),
    "record-plain": (BR, record(RECORD)),
    "record-encrypted-pre-epoch": (BR, record(d(RECORD, created=-1, versioning=3, state=2,
                                                ctx=bucket_context(encrypted=True)))),
    "policy-document": (PD, policy_doc(POLICY)),
    "credential-by-id": (SCI, cred_index(AKID)),
    "record-lock-enabled": (BR, record(d(RECORD, att=ATT_LOCK))),
    # S4.7: field 11 `folders_ever`, true (absent is false: record-plain)
    "record-folders-ever": (BR, record(d(RECORD, folders=1))),
    # q143 PR 3: field 12 `require_whole_sha256`, true (absent is false: record-plain, which a clear returns to)
    "record-require-whole-sha256": (BR, record(d(RECORD, whole_sha=1))),
}

BAD = {
    "catalog-bucket-15": (BNE, catalog(d(CATALOG, bucket=BUCKET[:15])), "R1 bucket_id is 15 bytes"),
    "catalog-bucket-zero": (BNE, catalog(d(CATALOG, bucket=bytes(16))), "R1 bucket_id all zero"),
    "catalog-owner-absent": (BNE, catalog(drop(CATALOG, "owner")), "R1 owner_principal absent"),
    "catalog-generation-0": (BNE, catalog(drop(CATALOG, "gen")), "R13 generation 0"),
    "catalog-profile-zero": (BNE, catalog(d(CATALOG, profile=bytes(16))), "R1 encryption_profile all zero"),
    "record-name-empty": (BR, record(drop(RECORD, "name")), "R14 name empty"),
    "record-name-64": (BR, record(d(RECORD, name=b"n" * 64)), "R14 name above 63 bytes"),
    "record-versioning-0": (BR, record(drop(RECORD, "versioning")), "R2 versioning 0"),
    "record-versioning-4": (BR, record(d(RECORD, versioning=4)), "R2 unknown versioning"),
    "record-state-0": (BR, record(drop(RECORD, "state")), "R2 state 0"),
    "record-state-4": (BR, record(d(RECORD, state=4)), "R2 unknown state"),
    "record-pipeline-0": (BR, record(drop(RECORD, "pipeline")), "R14 pipeline_generation 0"),
    "record-policy-generation-0": (BR, record(drop(RECORD, "policy_gen")), "R14 bucket_policy_generation 0"),
    "record-profile-zero": (BR, record(d(RECORD, profile=bytes(16))), "R1 encryption_profile all zero"),
    "record-context-absent": (BR, record(drop(RECORD, "ctx")), "R14 context absent"),
    "record-context-trailing": (BR, record(d(RECORD, ctx=bucket_context() + b"\x00")), "R14 context trailing byte"),
    "record-context-short": (BR, record(d(RECORD, ctx=bucket_context()[:-1])), "R14 context one byte short"),
    "record-context-other-bucket": (BR, record(d(RECORD, ctx=bucket_context(bucket=OTHER_BUCKET))),
                                    "R14 context names another bucket"),
    "record-context-other-pipeline": (BR, record(d(RECORD, pipeline=3)),
                                      "R14 context pipeline_generation differs (0xC2 changed, 0x03 not rewritten)"),
    "record-context-other-profile": (BR, record(d(RECORD, ctx=bucket_context(profile=OTHER_PROFILE))),
                                     "R14 context encryption profile differs"),
    "record-attachment-bad-header": (BR, record(d(RECORD, att=bytes([0xA5] * 4))),
                                     "field 64 is filler, not an attachment"),
    "record-attachment-1097": (BR, record(d(RECORD, att=provider_attachment(1, bytes([0xA5] * 1025)))),
                               "field 64 above 1,096 bytes"),
    "record-attachment-trailing": (BR, record(d(RECORD, att=ATT_LOCK + b"\x00")), "field 64 trailing byte"),
    "record-attachment-wrong-code": (BR, record(d(RECORD, att=provider_attachment(1, b"\x01", code=0x0202))),
                                     "field 64 struct code is not 0x0203"),
    "record-lock-suspended": (BR, record(d(RECORD, att=ATT_LOCK, versioning=3)),
                              "a lock-enabled bucket (field 64 present) is Suspended"),
    "record-lock-unversioned": (BR, record(d(RECORD, att=ATT_LOCK, versioning=1)),
                                "a lock-enabled bucket (field 64 present) is Unversioned"),
    "policy-document-empty": (PD, policy_doc(b""), "R15 document empty"),
    "credential-by-id-empty": (SCI, cred_index(b""), "R16 access_key_id empty"),
    "credential-by-id-129": (SCI, cred_index(b"N" * 129), "R16 access_key_id above 128 bytes"),
    "credential-by-id-space": (SCI, cred_index(b"NX AAAA"), "R16 access_key_id has a space (0x20)"),
    "credential-by-id-del": (SCI, cred_index(b"NX\x7fAAAA"), "R16 access_key_id has 0x7F"),
    "noncanonical-unknown-field": (BR, record(RECORD) + f_varint(99, 1), "R4 unknown field"),
    "noncanonical-explicit-default": (BR, record_explicit_created_zero(), "R4 created_at_ns 0 explicitly encoded"),
    "noncanonical-folders-ever-false": (BR, record(RECORD) + key(11, 0) + b"\x00",
                                        "R4 folders_ever false explicitly encoded (S4.7)"),
    "noncanonical-require-whole-sha256-false": (BR, record(RECORD) + key(12, 0) + b"\x00",
                                                "R4 require_whole_sha256 false explicitly encoded (q143 PR 3)"),
    "noncanonical-out-of-order": (BNE, f_varint(3, 5) + f_bytes(1, BUCKET) + f_bytes(2, OWNER) + f_bytes(4, PROFILE),
                                  "R4 fields out of tag order"),
    "truncated": (BR, record(RECORD)[:-1], "wire: truncated"),
}


def render(name, message, expect, why, body):
    lines = [f"# name: {name}", f"# message: {message}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [body[i:i + 32].hex() for i in range(0, len(body), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want():
    blocks = [render(n, m, "ok", "", b) for n, (m, b) in OK.items()]
    blocks += [render(n, m, "MD_VALUE_MALFORMED", w, b) for n, (m, b, w) in BAD.items()]
    head = ("# SEAM-03 §3.6.11 (0.16) ReadPolicyState read-set bodies v1 golden cases. GENERATED by "
            "tools/fixture-ref/md_policy_bodies.py; never edit by hand.\n\n")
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
