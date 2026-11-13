#!/usr/bin/env python3
"""Independent reference for SEAM-03 §3.6.11 (0.9; R5 rewritten in 0.20; R3 non-empty user-metadata names in 0.22):
the six publication body schemas v1.

Lays the protobuf wire bytes by hand (varint, zig-zag-free int64 as two's-complement varint, length-delimited fields,
proto3 defaults omitted, fields in tag order). It imports no protobuf library and never calls the Rust codec, so a
defect in either side shows up as a golden mismatch.

    python3 -I tools/fixture-ref/md_bodies.py --write   regenerate schemas/records/md/fixtures/publication-bodies/v1/
    python3 -I tools/fixture-ref/md_bodies.py --check   fail if a committed fixture differs

Positive fixtures (`expect: ok`) must decode in the Rust mirror to the values listed here and re-encode byte for byte.
Negatives (`expect: MD_VALUE_MALFORMED`) break one §3.6.11 rule each (the `why` line names it).

R5 (SEAM-03 0.20): ObjectVersion field 64, `provider_attachment`, is either absent (empty bytes, omitted per proto3:
the zero-plugin state) or exactly the DM-CBE of one SEAM-02 §3.13d `ProviderAttachment`. This script writes that
DM-CBE itself from the SEAM-02 §3.16 text (struct code 0x0203 and version 1 as big-endian u16s, `ProviderRef` as
package 16 + release 16 + release_digest 32, `schema` u16 non-zero, `bytes` as a 2-byte big-endian length then
1..=1,024 bytes; at most 1,096 bytes in all). MD decodes only that structure and never interprets `bytes`, so the
payloads here are test filler; anything that is not exactly one well-formed attachment is MD_VALUE_MALFORMED.

R19 (SEAM-03 0.24): ObjectVersion field 21, `payload_sha256`, is either absent (empty bytes, omitted per proto3) or
exactly 32 bytes, and only on kind OBJECT. MD never computes or compares the digest, so the 32 bytes here are filler
(0x80..0x9F, distinct so that a reordering shows); 31 or 33 bytes, an explicitly encoded empty field 21 (R4) and a
delete marker carrying it are MD_VALUE_MALFORMED.

S3.5 slice 2: ObjectVersion field 24, `lineage_ref`, is either absent (an ordinary version, omitted per proto3) or
exactly 16 non-zero bytes (a DerivedArtifactId), and only on kind OBJECT; 15 bytes, 16 zero bytes and a delete marker
carrying it are MD_VALUE_MALFORMED. The same script lays the DerivedArtifact 0x17 body (`derived-artifact.v1.proto`,
schema 0x0335) into schemas/records/md/fixtures/derived-artifact-bodies/v1/: positives, negatives (one rule each) and
the max row (64 sources whose keys fill the 60 KiB key bound).
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FIX = os.path.join(ROOT, "schemas/records/md/fixtures/publication-bodies/v1")
FIX_DA = os.path.join(ROOT, "schemas/records/md/fixtures/derived-artifact-bodies/v1")

# ---- wire format (protobuf encoding, written out) ----


def varint(v):
    v &= (1 << 64) - 1  # int64 negatives: two's complement, 10 bytes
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
    """A scalar varint field; proto3 omits the default 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    """A bytes field; proto3 omits the empty default."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, body):
    """A singular message field: present (even if empty) unless None."""
    return b"" if body is None else key(field, 2) + varint(len(body)) + body


def f_rep_msg(field, bodies):
    return b"".join(key(field, 2) + varint(len(b)) + b for b in bodies)


def f_rep_bytes(field, items):
    return b"".join(key(field, 2) + varint(len(b)) + b for b in items)


# ---- messages (publication.v1.proto) ----


def manifest_root(m):
    if m is None:
        return None
    return f_bytes(1, m["id"]) + f_varint(2, m["pages"]) + f_bytes(3, m["digest"]) + f_varint(4, m["fmt"])


def head(h):
    s = h.get("summary")
    summary = None if s is None else (f_varint(1, s["len"]) + f_bytes(2, s["etag"]) + f_varint(3, s["mtime"])
                                      + f_varint(4, s["class"]))
    return (f_bytes(1, h.get("current", b"")) + f_varint(2, h.get("kind", 0)) + f_varint(3, h.get("last_seq", 0))
            + f_bytes(4, h.get("null", b"")) + f_msg(5, manifest_root(h.get("manifest")))
            + f_msg(6, summary) + f_varint(7, h.get("rev", 0)) + f_bytes(8, h.get("commit", b"")))


def version(v):
    cks = [f_varint(1, c[0]) + f_varint(2, c[1]) + f_bytes(3, c[2]) for c in v.get("checksums", [])]
    meta = lambda es: [f_bytes(1, n) + f_bytes(2, x) for n, x in es]
    r = v.get("repr")
    rep = None if r is None else (f_bytes(1, r["profile"]) + f_varint(2, r["alg"]) + f_bytes(3, r["digest"])
                                  + f_varint(4, r["fmt"]))
    return (f_bytes(1, v.get("gen", b"")) + f_varint(2, v.get("seq", 0)) + f_varint(3, v.get("public", 0))
            + f_varint(4, v.get("kind", 0)) + f_bytes(5, v.get("commit", b"")) + f_varint(6, v.get("at", 0))
            + f_varint(7, v.get("len", 0)) + f_bytes(8, v.get("etag", b"")) + f_rep_msg(9, cks)
            + f_bytes(10, v.get("ctype", b"")) + f_rep_msg(11, meta(v.get("sys", [])))
            + f_rep_msg(12, meta(v.get("user", []))) + f_msg(13, manifest_root(v.get("manifest")))
            + f_msg(14, rep) + f_varint(15, v.get("policy", 0)) + f_varint(16, v.get("pipeline", 0))
            + f_varint(17, v.get("placement", 0)) + f_varint(18, v.get("bindings", 0))
            + f_bytes(19, v.get("owner", b"")) + f_bytes(21, v.get("sha", b""))
            + f_bytes(24, v.get("lineage", b"")) + f_bytes(64, v.get("attachment", b"")))


# ---- SEAM-02 §3.13d ProviderAttachment, DM-CBE/1 (§3.16), written out ----

ATTACHMENT_STRUCT_CODE, ATTACHMENT_VERSION = 0x0203, 1  # §3.16a registry row, version 1
ATTACHMENT_BYTES_MAX, ATTACHMENT_CBE_MAX = 1024, 1096  # PROVIDER_ATTACHMENT_BYTES_MAX / _CBE_MAX


def provider_ref(package, release, release_digest):
    """`ProviderRef`: package 16, release 16, release_digest 32; embedded, no struct header."""
    assert (len(package), len(release), len(release_digest)) == (16, 16, 32)
    return package + release + release_digest


def provider_attachment(provider, schema, payload, code=ATTACHMENT_STRUCT_CODE, ver=ATTACHMENT_VERSION):
    """Struct header (code u16, version u16), `provider` (64), `schema` u16, `bytes` (u16 length + bytes), all BE.

    `code`, `ver`, `schema` and the payload length are not checked, so the negatives can be laid with this writer."""
    assert len(provider) == 64
    return struct.pack(">HH", code, ver) + provider + struct.pack(">HH", schema, len(payload)) + payload


PROVIDER = provider_ref(bytes(15) + b"\x01", bytes(15) + b"\x02", bytes([0x5A] * 32))
ATT_SMALL = provider_attachment(PROVIDER, 7, bytes([0xA5] * 16))
ATT_MAX = provider_attachment(PROVIDER, 0xFFFF, bytes(i % 251 for i in range(ATTACHMENT_BYTES_MAX)))
assert len(ATT_SMALL) == 4 + 64 + 2 + 2 + 16 and len(ATT_MAX) == ATTACHMENT_CBE_MAX


def order(o):
    return f_bytes(1, o.get("gen", b"")) + f_varint(2, o.get("kind", 0))


def marker(m):
    return (f_bytes(1, m.get("commit", b"")) + f_varint(2, m.get("outcome", 0)) + f_bytes(3, m.get("bucket", b""))
            + f_bytes(4, m.get("key", b"")) + f_bytes(5, m.get("gen", b"")) + f_varint(6, m.get("expires", 0)))


def stripe(s):
    return f_varint(1, s.get("gen", 0))


def release(r):
    return (f_varint(1, r.get("state", 0)) + f_rep_bytes(2, r.get("receipts", [])) + f_varint(3, r.get("bindings", 0))
            + f_varint(4, r.get("at", 0)))


# ---- values (the Rust test builds the same values independently) ----

G1, G2, COMMIT, MANIFEST = bytes([0x61] * 16), bytes([0x62] * 16), bytes([0x63] * 16), bytes([0x64] * 16)
BUCKET, OWNER, PROFILE = bytes([0x65] * 16), bytes([0x66] * 16), bytes([0x67] * 16)
ROOT_DIGEST, PIPE_DIGEST = bytes([0x68] * 32), bytes([0x69] * 32)
PAYLOAD_SHA = bytes(range(0x80, 0xA0))  # R19 filler: 32 distinct bytes
assert len(PAYLOAD_SHA) == 32
T0 = 1793664000000000000  # 2026-11-02T00:00:00Z in ns
MAN = {"id": MANIFEST, "pages": 3, "digest": ROOT_DIGEST, "fmt": 1}
REPR = {"profile": PROFILE, "alg": 1, "digest": PIPE_DIGEST, "fmt": 1}

HEAD_OBJECT = {"current": G1, "kind": 1, "last_seq": 7, "null": G2, "manifest": MAN,
               "summary": {"len": 1048576, "etag": b'"abc"', "mtime": T0, "class": 1}, "rev": 9, "commit": COMMIT}
HEAD_DM = {"current": G1, "kind": 2, "last_seq": 8, "summary": {"len": 0, "etag": b"", "mtime": T0, "class": 0},
           "rev": 10, "commit": COMMIT}
HEAD_NONE = {"last_seq": 8, "rev": 11, "commit": COMMIT}
VER_OBJECT = {"gen": G1, "seq": 7, "public": 2, "kind": 1, "commit": COMMIT, "at": T0, "len": 1048576,
              "etag": b'"abc"', "checksums": [(1, 1, bytes([0x6A] * 4))], "ctype": b"image/jpeg",
              "user": [(b"color", b"blue")], "manifest": MAN, "repr": REPR, "policy": 3, "pipeline": 1,
              "placement": 2, "owner": OWNER}  # no "attachment": field 64 absent, the zero-plugin case (R5)
VER_DM = {"gen": G1, "seq": 8, "public": 2, "kind": 2, "commit": COMMIT, "at": T0, "repr": REPR, "policy": 3,
          "owner": OWNER}  # field 64 absent (R5)
VER_BOUNDS = dict(VER_OBJECT, etag=bytes([0x45] * 64), ctype=bytes([0x74] * 1024),
                  checksums=[(i + 1, 2, bytes([0x40 + i] * 64)) for i in range(8)],
                  user=[(bytes([0x6B] * 16), bytes([0x76] * 2032))], sys=[(b"x-sys", bytes([0x73] * 2043))],
                  attachment=ATT_MAX)  # 1,096 B, the R5 maximum
ORDER = {"gen": G1, "kind": 1}
MARKER = {"commit": COMMIT, "outcome": 1, "bucket": BUCKET, "key": b"photos/a\x00b.jpg", "gen": G1,
          "expires": T0 + 7 * 86400 * 10**9}
STRIPE = {"gen": 5}
RELEASE = {"state": 1, "bindings": 4, "at": T0}
LINEAGE = bytes([0x47] * 16)  # S3.5 slice 2: a DerivedArtifactId (SEAM-02 kind 0x0047), filler


def d(base, **kw):
    return dict(base, **kw)


def drop(base, k):
    x = dict(base)
    del x[k]
    return x


def with_att(attachment):
    """VER_OBJECT with field 64 set to `attachment` (DM-CBE bytes, or filler for a negative)."""
    return version(d(VER_OBJECT, attachment=attachment))


OK = {
    "object-head-object": ("ObjectHead", head(HEAD_OBJECT)),
    "object-head-delete-marker": ("ObjectHead", head(HEAD_DM)),
    "object-head-no-current": ("ObjectHead", head(HEAD_NONE)),
    "object-version-object": ("ObjectVersion", version(VER_OBJECT)),
    "object-version-delete-marker": ("ObjectVersion", version(VER_DM)),
    "object-version-at-bounds": ("ObjectVersion", version(VER_BOUNDS)),
    "object-version-with-attachment": ("ObjectVersion", with_att(ATT_SMALL)),
    # R19 (0.24): field 21 present, 32 bytes, laid between field 19 and field 64 (tag order)
    "object-version-payload-sha256": ("ObjectVersion", version(d(VER_OBJECT, sha=PAYLOAD_SHA, attachment=ATT_SMALL))),
    # The pre-0.20 name is kept; since 0.20 an absent field 64 is accepted (R5), and this body equals
    # object-version-object, whose field 64 is absent too.
    "version-protection-absent": ("ObjectVersion", version(VER_OBJECT)),
    "object-version-order": ("ObjectVersionOrder", order(ORDER)),
    "publication-marker-committed": ("PublicationMarker", marker(MARKER)),
    "publication-marker-abandoned": ("PublicationMarker", marker(d(MARKER, outcome=2))),
    "policy-stripe": ("PolicyStripe", stripe(STRIPE)),
    "release-row-released": ("VersionReleaseRow", release(RELEASE)),
    "release-row-negative-time": ("VersionReleaseRow", release(d(RELEASE, state=2, at=-5))),
    # S3.5 slice 2: field 24 present (16 bytes) between fields 21 and 64 (tag order)
    "object-version-lineage": ("ObjectVersion",
                               version(d(VER_OBJECT, sha=PAYLOAD_SHA, lineage=LINEAGE, attachment=ATT_SMALL))),
}

BAD = {
    "head-current-kind-unspecified": ("ObjectHead", head(drop(HEAD_OBJECT, "kind")), "R2 current_kind 0"),
    "head-zero-current": ("ObjectHead", head(d(HEAD_OBJECT, current=bytes(16))), "R1 all-zero optional id"),
    "head-short-commit-id": ("ObjectHead", head(d(HEAD_OBJECT, commit=COMMIT[:15])), "R1 15-byte id"),
    "head-no-current-with-summary": ("ObjectHead", head(d(HEAD_NONE, summary=HEAD_DM["summary"])), "R8 coupling"),
    "head-manifest-on-delete-marker": ("ObjectHead", head(d(HEAD_DM, manifest=MAN)), "R8 coupling"),
    "head-last-version-seq-0": ("ObjectHead", head(drop(HEAD_OBJECT, "last_seq")), "R3 last_version_seq 0"),
    "head-etag-65": ("ObjectHead", head(d(HEAD_OBJECT, summary=d(HEAD_OBJECT["summary"], etag=bytes(65)))),
                     "R3 etag above 64 B"),
    "head-truncated": ("ObjectHead", head(HEAD_OBJECT)[:-1], "wire: truncated"),
    "version-protection-1025": ("ObjectVersion", with_att(bytes([0xA5] * 1025)),
                                "R5 1,025 bytes of filler are not a ProviderAttachment"),
    "version-attachment-bad-header": ("ObjectVersion", with_att(bytes([0xA5] * 4)),
                                      "R5 4 bytes of filler are not a ProviderAttachment (struct code 0xA5A5)"),
    "version-attachment-schema-0": ("ObjectVersion", with_att(provider_attachment(PROVIDER, 0, bytes([0xA5] * 16))),
                                    "R5 ProviderAttachment schema 0"),
    "version-attachment-1097": ("ObjectVersion", with_att(provider_attachment(PROVIDER, 7, bytes([0xA5] * 1025))),
                                "R5 ProviderAttachment bytes of 1,025 (1,097 B, above 1,096)"),
    "version-attachment-trailing": ("ObjectVersion", with_att(ATT_SMALL + b"\x00"),
                                    "R5 trailing byte after the ProviderAttachment"),
    "version-attachment-empty-payload": ("ObjectVersion",
                                         with_att(provider_attachment(PROVIDER, 7, b"")),
                                         "R5 ProviderAttachment with 0 payload bytes (1..=1,024)"),
    # field 20 is reserved for the core `published_under` and refused until defined (§3.6, 0.20); written in tag
    # order after field 19 so that the unknown field, not the field order, is what the reader refuses
    "version-field-20-present": ("ObjectVersion", version(VER_OBJECT) + f_bytes(20, bytes([0x57] * 64)),
                                 "R5/§3.6 field 20 (published_under) is reserved and refused until defined"),
    "version-attachment-wrong-code": ("ObjectVersion",
                                      with_att(provider_attachment(PROVIDER, 7, bytes([0xA5] * 16), code=0x0202)),
                                      "R5 struct code 0x0202, not ProviderAttachment 0x0203"),
    "version-payload-sha256-31": ("ObjectVersion", version(d(VER_OBJECT, sha=PAYLOAD_SHA[:31])),
                                  "R19 payload_sha256 of 31 bytes (present means exactly 32)"),
    "version-payload-sha256-33": ("ObjectVersion", version(d(VER_OBJECT, sha=PAYLOAD_SHA + b"\x00")),
                                  "R19 payload_sha256 of 33 bytes (present means exactly 32)"),
    # field 21 written with length 0 after field 19 (VER_OBJECT has no field 64, so it is still in tag order): the
    # reader drops the empty default on re-encode, so R4 refuses it; absence is the omitted field, never an empty one
    "version-payload-sha256-empty": ("ObjectVersion", version(VER_OBJECT) + key(21, 2) + varint(0),
                                     "R4/R19 payload_sha256 encoded explicitly empty"),
    "version-payload-sha256-on-delete-marker": ("ObjectVersion", version(d(VER_DM, sha=PAYLOAD_SHA)),
                                                "R19 payload_sha256 on a delete marker (no bytes to hash)"),
    "version-etag-65": ("ObjectVersion", version(d(VER_OBJECT, etag=bytes([0x45] * 65))), "R3 etag"),
    "version-user-metadata-2049": ("ObjectVersion",
                                   version(d(VER_OBJECT, user=[(bytes([0x6B] * 16), bytes([0x76] * 2033))])),
                                   "R3 user metadata above 2 KiB"),
    "version-user-metadata-empty-name": ("ObjectVersion",
                                         version(d(VER_OBJECT, user=[(b"color", b"blue"), (b"", b"v")])),
                                         "R3 (0.22) a user-metadata name is 1..=2,048 bytes; an empty name"),
    "version-content-type-1025": ("ObjectVersion", version(d(VER_OBJECT, ctype=bytes([0x74] * 1025))), "R3"),
    "version-public-version-3": ("ObjectVersion", version(d(VER_OBJECT, public=3)), "R2 unknown code"),
    "version-kind-unspecified": ("ObjectVersion", version(drop(VER_OBJECT, "kind")), "R2 kind 0"),
    "version-manifest-missing": ("ObjectVersion", version(drop(VER_OBJECT, "manifest")), "R8 Object needs it"),
    "version-manifest-on-delete-marker": ("ObjectVersion", version(d(VER_DM, manifest=MAN)), "R8 coupling"),
    "version-policy-generation-0": ("ObjectVersion", version(drop(VER_OBJECT, "policy")), "R3 INV-DM-22"),
    "version-seq-0": ("ObjectVersion", version(drop(VER_OBJECT, "seq")), "R3 VersionSeq is non-zero"),
    "version-representation-absent": ("ObjectVersion", version(drop(VER_OBJECT, "repr")), "R3/INV-MD-38"),
    "version-pipeline-digest-alg-2": ("ObjectVersion", version(d(VER_OBJECT, repr=d(REPR, alg=2))), "R3"),
    "version-checksums-9": ("ObjectVersion",
                            version(d(VER_OBJECT, checksums=[(1, 1, bytes([0x6A] * 4))] * 9)), "R3 > 8"),
    "version-checksum-scope-0": ("ObjectVersion", version(d(VER_OBJECT, checksums=[(1, 0, bytes([0x6A] * 4))])),
                                 "R2 scope 0"),
    "version-owner-zero": ("ObjectVersion", version(d(VER_OBJECT, owner=bytes(16))), "R1 zero id"),
    "version-manifest-page-count-0": ("ObjectVersion", version(d(VER_OBJECT, manifest=d(MAN, pages=0))), "R3"),
    "order-kind-3": ("ObjectVersionOrder", order(d(ORDER, kind=3)), "R2 unknown code"),
    "marker-outcome-unspecified": ("PublicationMarker", marker(drop(MARKER, "outcome")), "R2 outcome 0"),
    "marker-key-4097": ("PublicationMarker", marker(d(MARKER, key=bytes([0x6B] * 4097))), "R3 key bound"),
    "stripe-generation-0": ("PolicyStripe", stripe({}), "R3 INV-DM-22 (empty body)"),
    "release-state-0": ("VersionReleaseRow", release(drop(RELEASE, "state")), "R2 / 0.5 release rule"),
    "release-state-7": ("VersionReleaseRow", release(d(RELEASE, state=7)), "R2 unknown code"),
    "release-required-receipts": ("VersionReleaseRow", release(d(RELEASE, receipts=[bytes([0x52] * 16)])), "R6"),
    "noncanonical-unknown-field": ("VersionReleaseRow", release(RELEASE) + f_varint(99, 1), "R4 unknown field"),
    "noncanonical-field-order": ("ObjectVersionOrder", f_varint(2, 1) + f_bytes(1, G1), "R4 out of order"),
    "noncanonical-overlong-varint": ("PolicyStripe", key(1, 0) + b"\x85\x00", "R4 non-minimal varint"),
    "noncanonical-explicit-default": ("VersionReleaseRow", release(d(RELEASE, bindings=0))[:2] + key(3, 0) + b"\x00"
                                      + release(d(RELEASE, bindings=0))[2:],
                                      "R4 binding_set_generation 0 encoded explicitly"),
    "noncanonical-repeated-singular": ("PolicyStripe", f_varint(1, 5) + f_varint(1, 6), "R4 singular field twice"),
    # S3.5 slice 2: field 24 is absent or exactly one non-zero DerivedArtifactId, and only on kind OBJECT
    "version-lineage-15": ("ObjectVersion", version(d(VER_OBJECT, lineage=LINEAGE[:15])),
                           "S3.5 lineage_ref of 15 bytes (present means exactly 16)"),
    "version-lineage-zero": ("ObjectVersion", version(d(VER_OBJECT, lineage=bytes(16))),
                             "S3.5 lineage_ref of 16 zero bytes (an id is never all-zero)"),
    "version-lineage-on-delete-marker": ("ObjectVersion", version(d(VER_DM, lineage=LINEAGE)),
                                         "S3.5 lineage_ref on a delete marker (only an object is derived)"),
    # field 24 written with length 0 after field 19 (VER_OBJECT has no field 21 or 64, so tag order holds): R4
    "version-lineage-empty": ("ObjectVersion", version(VER_OBJECT) + key(24, 2) + varint(0),
                              "R4/S3.5 lineage_ref encoded explicitly empty"),
}


# ---- DerivedArtifact 0x17 (derived-artifact.v1.proto, schema 0x0335; S3.5 slice 2) ----

DA_MAX_SOURCES, DA_MAX_KEY_BYTES, DA_KEY_MAX = 64, 60 * 1024, 1024
MAX_VALUE_LEN, VALUE_OVERHEAD = 64 * 1024, 66  # SEAM-03 §3.5: 54 fixed header bytes + ext_len 4 + body_len 4 + CRC 4


def source(s):
    return f_bytes(1, s[0]) + f_bytes(2, s[1]) + f_bytes(3, s[2])


def derived(a):
    return (f_bytes(1, a.get("artifact", b"")) + f_rep_msg(2, [source(s) for s in a.get("sources", [])])
            + f_bytes(3, a.get("binding", b"")) + f_varint(4, a.get("bgen", 0)) + f_bytes(5, a.get("release", b""))
            + f_bytes(6, a.get("config", b"")) + f_varint(7, a.get("hop", 0)) + f_varint(8, a.get("policy", 0)))


BUCKET2, BINDING = bytes([0x6C] * 16), bytes([0x43] * 16)
RELEASE_D, CONFIG_D = bytes([0xD1] * 32), bytes([0xC0] * 32)
DA_ONE = {"artifact": LINEAGE, "sources": [(BUCKET, b"photos/a.jpg", G1)], "binding": BINDING, "bgen": 1,
          "release": RELEASE_D, "config": CONFIG_D, "hop": 1, "policy": 1}
# ascending by (bucket, key, generation): one key at two generations, then a key of a second bucket
DA_THREE = d(DA_ONE, sources=[(BUCKET, b"a", G1), (BUCKET, b"a", G2), (BUCKET2, b"b", G1)], bgen=7, hop=3)
# the max row: 64 sources whose 960-byte keys fill the 60 KiB bound exactly; the widest varints everywhere
DA_MAX = d(DA_ONE, sources=[(BUCKET, f"{i:04d}".encode() + b"k" * 956, G1) for i in range(DA_MAX_SOURCES)],
           bgen=(1 << 64) - 1, hop=255, config=bytes([0xFF] * 32))
assert sum(len(s[1]) for s in DA_MAX["sources"]) == DA_MAX_KEY_BYTES
assert len(derived(DA_MAX)) + VALUE_OVERHEAD <= MAX_VALUE_LEN, len(derived(DA_MAX))

DA_OK = {
    "derived-artifact-one-source": ("DerivedArtifact", derived(DA_ONE)),
    "derived-artifact-three-sources": ("DerivedArtifact", derived(DA_THREE)),
}
# The max row and the row one key byte over it are 64 KiB each, so they are not committed as hex; this oracle states
# their sizes (the asserts above and below) and the Rust max-row test builds the same rows and checks the codec and the
# value bound against them. Likewise 65 sources and a 1,025-byte source key (the count and key bounds) are built and
# refused by that test rather than committed.
DA_OVER = d(DA_MAX, sources=[(BUCKET, f"{i:04d}".encode() + b"k" * 956 + (b"k" if i == 0 else b""), G1)
                             for i in range(DA_MAX_SOURCES)])
assert sum(len(s[1]) for s in DA_OVER["sources"]) == DA_MAX_KEY_BYTES + 1
DA_MAX_BODY_LEN = len(derived(DA_MAX))

DA_BAD = {
    "da-artifact-zero": ("DerivedArtifact", derived(d(DA_ONE, artifact=bytes(16))), "R1 all-zero artifact_id"),
    "da-artifact-15": ("DerivedArtifact", derived(d(DA_ONE, artifact=LINEAGE[:15])), "R1 15-byte artifact_id"),
    "da-no-sources": ("DerivedArtifact", derived(d(DA_ONE, sources=[])), "sources are 1..=64"),
    "da-sources-unsorted": ("DerivedArtifact", derived(d(DA_ONE, sources=[(BUCKET, b"b", G1), (BUCKET, b"a", G1)])),
                            "sources strictly ascending"),
    "da-sources-duplicate": ("DerivedArtifact",
                             derived(d(DA_ONE, sources=[(BUCKET, b"a", G1), (BUCKET, b"a", G1)])),
                             "sources unique"),
    "da-source-key-absent": ("DerivedArtifact", derived(d(DA_ONE, sources=[(BUCKET, b"", G1)])),
                             "a source key is 1..=1,024 bytes (absent here)"),
    "da-source-key-not-utf8": ("DerivedArtifact", derived(d(DA_ONE, sources=[(BUCKET, b"\xff", G1)])),
                               "a source key is UTF-8"),
    "da-source-bucket-zero": ("DerivedArtifact", derived(d(DA_ONE, sources=[(bytes(16), b"a", G1)])),
                              "R1 all-zero source bucket"),
    "da-source-generation-15": ("DerivedArtifact", derived(d(DA_ONE, sources=[(BUCKET, b"a", G1[:15])])),
                                "R1 15-byte source generation"),
    "da-binding-absent": ("DerivedArtifact", derived(d(DA_ONE, binding=b"")), "R1 binding_id required"),
    "da-binding-generation-0": ("DerivedArtifact", derived(d(DA_ONE, bgen=0)), "binding_generation >= 1"),
    "da-release-zero": ("DerivedArtifact", derived(d(DA_ONE, release=bytes(32))), "release_digest non-zero"),
    "da-release-31": ("DerivedArtifact", derived(d(DA_ONE, release=RELEASE_D[:31])), "release_digest 32 bytes"),
    "da-config-31": ("DerivedArtifact", derived(d(DA_ONE, config=CONFIG_D[:31])), "config_digest 32 bytes"),
    "da-hop-0": ("DerivedArtifact", derived(d(DA_ONE, hop=0)), "hop_count 1..=255"),
    "da-hop-256": ("DerivedArtifact", derived(d(DA_ONE, hop=256)), "hop_count 1..=255"),
    "da-policy-independent": ("DerivedArtifact", derived(d(DA_ONE, policy=2)),
                              "IndependentlyReleased refused until the audited release exists"),
    "da-policy-0": ("DerivedArtifact", derived(d(DA_ONE, policy=0)), "policy unspecified"),
    "da-policy-3": ("DerivedArtifact", derived(d(DA_ONE, policy=3)), "policy unknown code"),
    "da-unknown-field": ("DerivedArtifact", derived(DA_ONE) + f_varint(15, 1), "R4 unknown field"),
}
# a source key written as a present field of length 0: laid by hand (f_bytes omits an empty value); the reader drops
# the empty default on re-encode, so R4 refuses it. The artifact field is the first 18 bytes (tag, length, 16 bytes)
DA_BAD["da-source-key-explicit-empty"] = (
    "DerivedArtifact",
    derived(d(DA_ONE, sources=[]))[:18]
    + f_rep_msg(2, [f_bytes(1, BUCKET) + key(2, 2) + varint(0) + f_bytes(3, G1)])
    + derived(d(DA_ONE, sources=[]))[18:],
    "R4 a source key encoded explicitly empty")


def render(name, message, expect, why, body):
    lines = [f"# name: {name}", f"# message: {message}", f"# expect: {expect}"]
    if why:
        lines.append(f"# why: {why}")
    lines += [body[i:i + 32].hex() for i in range(0, len(body), 32)] or ["-"]
    return "\n".join(lines) + "\n"


def want(ok, bad):
    out = {f"{n}.hex": render(n, m, "ok", "", b) for n, (m, b) in ok.items()}
    out.update({f"{n}.hex": render(n, m, "MD_VALUE_MALFORMED", w, b) for n, (m, b, w) in bad.items()})
    return out


SETS = ((FIX, OK, BAD), (FIX_DA, DA_OK, DA_BAD))


def main(mode):
    failed = False
    for fix, ok, neg in SETS:
        files = want(ok, neg)
        if mode == "--write":
            os.makedirs(fix, exist_ok=True)
            for n, text in files.items():
                open(os.path.join(fix, n), "w", encoding="utf-8").write(text)
            print(f"wrote {len(files)} fixtures ({len(ok)} ok, {len(neg)} negative) to {os.path.relpath(fix, ROOT)}")
            continue
        have = set(os.listdir(fix)) if os.path.isdir(fix) else set()
        bad = [n for n, t in files.items() if n not in have or open(os.path.join(fix, n), encoding="utf-8").read() != t]
        extra = sorted(have - set(files))
        for n in bad:
            print("DIFFERS:", n)
        for n in extra:
            print("UNEXPECTED:", n)
        print(f"check {os.path.relpath(fix, ROOT)}:", "FAIL" if bad or extra else f"ok ({len(files)} fixtures match)")
        failed = failed or bool(bad or extra)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "--check"))
