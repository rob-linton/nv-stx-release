#!/usr/bin/env python3
"""Independent reference for the SEAM-15 nvkms/1 ("NVKM") frames of WP-D3-14 slice 1: golden vectors for CT-KEY-04
(golden frames, header refusals) and CT-KEY-25 (unknown codes refused) in crates/nv-stx-kms-proto.

Written from SEAM-15 §3.12.3 (frame header), §3.12.4 (Hello/HelloAck), §3.13 (Request/Response, AcquireLease),
§3.11.1 (LeaseGrant) and the schemas schemas/rpc/kms/v1/session.proto and lease.proto, not from prost or the Rust
code:
- header: 24 bytes big-endian, magic "NVKM", frame_version 1, frame_type u8, flags u16 (0x0001 END_STREAM,
  0x0002 SECRET_BODY), stream_id u64, body_len u32, reserved u32 = 0; HELLO 0x01, HELLO_ACK 0x02, REQUEST 0x10,
  RESPONSE 0x11, SESSION_ERROR 0x41; session frames on stream 0 without flags; a request and its response on one odd
  stream with END_STREAM; SECRET_BODY exactly on a response whose lease grant carries material; body_len at most
  65 536 before negotiation;
- bodies: protobuf as a conforming encoder writes it: varint (wire type 0), fixed64 (1, little-endian), fixed32 (5),
  length-delimited (2) for bytes, string, nested messages and packed repeated uint32; fields in ascending tag order;
  proto3 scalars equal to zero or empty omitted; a present nested message written even when empty; each repeated
  bytes or message element its own field. The Rust side must decode every `ok` case and re-encode it byte for byte;
- values nv-stx-kms-proto already models travel as their canonical bytes: KeyDomain (50 B) and KeySelector (2 or
  26 B) per SEAM-15 §3.3 embedded forms, KeyRef v1 (96 B, struct 0x1501) per §3.3, and KeyTransportReport v2
  (struct 0x1502). The report bytes are the `v2-dedicated-dpu` vector of tools/fixture-ref/transport_report.py
  (crates/nv-stx-kms-proto/tests/vectors/transport-report-v2.txt); --check confirms they are still there.

Expectations: `ok` or `err <Label>`, Label as nv_stx_kms_proto::frame::FrameError::label(). Header rules are checked
in header order (magic, version, type, flags, reserved, body_len, stream and flag placement), then the body length,
then the body: field order and repeats, protobuf decode, canonical re-encode, then the field rules in field order,
then SECRET_BODY against the material. Key bytes here are fixed test patterns, never real keys.

Output: schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv, one case per line, tab-separated: name, frame hex, expectation.
S4.3 adds RewrapEnvelopes (method 0x0022, Request/Response field 50) and its answer, which carries wrapped DEKs only
and so never a SECRET_BODY flag.

Run: python3 -I tools/fixture-ref/nvkm_ref.py [--print | --check]
  --print: the file on stdout (commit it through the editor)
  --check: compare with the committed file
  (no flag: write that file directly)
"""

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas", "rpc", "kms", "v1", "fixtures", "nvkm.v1", "cases.tsv")
REPORT_VECTORS = os.path.join(ROOT, "crates", "nv-stx-kms-proto", "tests", "vectors", "transport-report-v2.txt")

# KeyTransportReport v2, case v2-dedicated-dpu: authority ...0a01, hybrid-kms@1, custody kms-custody-dedicated-dpu@1.
REPORT_HEX = ("1502000200000000000000000000000000000a010a6879627269642d6b6d73000100010304130211ec0001040304030001"
              "0000196b6d732d637573746f64792d6465646963617465642d647075000100000000000001")
REPORT = bytes.fromhex(REPORT_HEX)

# ---- protobuf encoding -----------------------------------------------------------------------------------------


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(tag, wire):
    return varint(tag << 3 | wire)


def f_varint(tag, v):
    return key(tag, 0) + varint(v) if v else b""


def f_bool(tag, v):
    return key(tag, 0) + b"\x01" if v else b""


def f_fixed64(tag, v):
    return key(tag, 1) + struct.pack("<Q", v) if v else b""


def f_fixed32(tag, v):
    return key(tag, 5) + struct.pack("<I", v) if v else b""


def f_len(tag, data):
    return key(tag, 2) + varint(len(data)) + data


def f_bytes(tag, v):
    return f_len(tag, v) if v else b""


def f_str(tag, s):
    return f_bytes(tag, s.encode("utf-8"))


def f_msg(tag, encoded):
    return b"" if encoded is None else f_len(tag, encoded)


def f_packed(tag, vals):
    return f_len(tag, b"".join(varint(v) for v in vals)) if vals else b""


# ---- values ----------------------------------------------------------------------------------------------------


def b16(n):
    return n.to_bytes(16, "big")


def u16(n):
    return struct.pack(">H", n)


def u64(n):
    return struct.pack(">Q", n)


TENANT, NAMESPACE, SECDOM = b16(0x0101), b16(0x0102), b16(0x0103)
AUTHORITY = b16(0x0A01)  # the report's authority
KEY_ID, LEASE, REQ, NODE = b16(0x0104), b16(0x0105), b16(0x0106), b16(0x0107)
INSTANCE, ADMISSION, MEMBER, AUDIT = b16(0x0108), b16(0x0109), b16(0x010A), b16(0x010B)
ZERO = bytes(16)
TRACE = bytes(range(0x20, 0x40))  # 32 bytes
KEY32, KEY48 = bytes([0x4B]) * 32, bytes([0x4C]) * 48
# purposes (§3.4)
OBJECT_RECORD, MANIFEST_AUTH, FINGERPRINT, KEY_RECORD_VERIFY = 1, 2, 3, 7
# KeyOps bits (§3.4)
WRAP, UNWRAP, MAC, MAC_VERIFY, FP, SEAL, VERIFY = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x80


def key_domain(purpose, sd, tenant=TENANT, namespace=NAMESPACE):
    return tenant + namespace + sd + u16(purpose)


def selector_current():
    return u16(1)


def selector_exact(key_id, version):
    return u16(2) + key_id + u64(version)


def keyref(purpose, sd, struct_code=0x1501, version=1):
    return (u16(struct_code) + u16(1) + AUTHORITY + TENANT + NAMESPACE + sd + u16(purpose) + u16(0) + KEY_ID
            + u64(version))


def protocol_version(major=1, minor=0):
    return f_varint(1, major) + f_varint(2, minor)


def profile_ref(pid, version=1):
    return f_str(1, pid) + f_varint(2, version)


def scope_ns(tenant=TENANT, namespace=NAMESPACE):
    return f_msg(2, f_bytes(1, tenant) + f_bytes(2, namespace))


def scope_infra():
    return f_msg(1, b"")


def stamp(term=3, index=41, member=MEMBER):
    return f_varint(1, term) + f_varint(2, index) + f_bytes(3, member)


# ---- messages --------------------------------------------------------------------------------------------------

HELLO = dict(version=protocol_version(), required=0, optional=0, scope=scope_ns(), role=1, node=NODE,
             instance=INSTANCE, generation=4, admission=bytes([0xAD]) * 40, profile=profile_ref("hybrid-kms"),
             mode=1, epoch=0, max_body=65536, digest=bytes([0x5D]) * 32, purposes=[OBJECT_RECORD, FINGERPRINT],
             last_seq=7)


def hello(**over):
    h = dict(HELLO, **over)
    return (f_msg(1, h["version"]) + f_fixed64(2, h["required"]) + f_fixed64(3, h["optional"]) + f_msg(4, h["scope"])
            + f_varint(5, h["role"]) + f_bytes(6, h["node"]) + f_bytes(7, h["instance"])
            + f_varint(8, h["generation"]) + f_bytes(9, h["admission"]) + f_msg(10, h["profile"])
            + f_varint(11, h["mode"]) + f_varint(12, h["epoch"]) + f_varint(13, h["max_body"])
            + f_bytes(14, h["digest"]) + f_packed(15, h["purposes"]) + f_varint(16, h["last_seq"]))


def limits(inflight=64, batch=64, unwrap=64, ttl=900000, max_body=65536):
    return f_varint(1, inflight) + f_varint(2, batch) + f_varint(3, unwrap) + f_varint(4, ttl) + f_varint(5, max_body)


def revocation(scope=None, leases=(), key_id=b"", key_version=0, purpose=0, admission=b"", reason=1):
    return (f_msg(1, scope) + b"".join(f_bytes(2, x) for x in leases) + f_bytes(3, key_id)
            + f_varint(4, key_version) + f_varint(5, purpose) + f_bytes(6, admission) + f_varint(7, reason))


ACK = dict(version=protocol_version(), accepted=0, authority=AUTHORITY, stamp=stamp(),
           transport=f_bytes(1, REPORT), custody=profile_ref("kms-custody-dedicated-dpu"), limits=limits(),
           seq=12, catch_up=[revocation(leases=[LEASE], reason=1)], resync=False, time=1_793_000_000_000)


def hello_ack(**over):
    a = dict(ACK, **over)
    return (f_msg(1, a["version"]) + f_fixed64(2, a["accepted"]) + f_bytes(3, a["authority"]) + f_msg(4, a["stamp"])
            + f_msg(5, a["transport"]) + f_msg(6, a["custody"]) + f_msg(7, a["limits"]) + f_varint(8, a["seq"])
            + b"".join(f_msg(9, i) for i in a["catch_up"]) + f_bool(10, a["resync"]) + f_varint(11, a["time"]))


ACQUIRE = dict(domain=key_domain(OBJECT_RECORD, SECDOM), selector=selector_current(), ops=WRAP | UNWRAP, mode=1,
               ttl=600000, reason="put")


def acquire(**over):
    a = dict(ACQUIRE, **over)
    return (f_bytes(1, a["domain"]) + f_bytes(2, a["selector"]) + f_varint(3, a["ops"]) + f_varint(4, a["mode"])
            + f_varint(5, a["ttl"]) + f_str(6, a["reason"]))


REQUEST = dict(method=0x0010, request_id=REQ, deadline=2000, trace=TRACE, scope=scope_ns(), body=acquire(), tag=32)


def request(**over):
    r = dict(REQUEST, **over)
    return (f_varint(1, r["method"]) + f_bytes(2, r["request_id"]) + f_varint(3, r["deadline"])
            + f_bytes(4, r["trace"]) + f_msg(5, r["scope"]) + f_msg(r["tag"], r["body"]))


# WP-M0-20 task 4c slice 2a: IssueDekBatch (0x0020, body field 48) and UnwrapDeks (0x0021, field 49), lease.proto.
BEP, RECORD = b16(0x010C), b16(0x010D)
DEK = bytes([0x4D]) * 32
ISSUE = dict(domain=key_domain(OBJECT_RECORD, SECDOM), bep=BEP, suite=0x0202, count=2)


def issue(**over):
    a = dict(ISSUE, **over)
    return f_bytes(1, a["domain"]) + f_bytes(2, a["bep"]) + f_varint(3, a["suite"]) + f_varint(4, a["count"])


def key_context(purpose=OBJECT_RECORD, bep=BEP):
    # SEAM-15 §3.7.1: envelope_version u16 = 1 | purpose u16 | reserved u32 | key_provider_id(16) | BEP(16)
    return u16(1) + u16(purpose) + bytes(4) + AUTHORITY + bep


def wrapped_dek(key_id=KEY_ID, version=1, alg=1, mode=2, wrapped=bytes([0x77]) * 40):
    # SEAM-15 §3.7.1, §3.7.4: wrap_alg u16 | len u16 | reserved u32 | key_id(16) | key_version u64 | wrapped |
    # sub-TLV RELEASE_MODE (0x0001, len 4, mode + 3 reserved bytes)
    return (u16(alg) + u16(len(wrapped)) + bytes(4) + key_id + u64(version) + wrapped
            + u16(1) + u16(4) + bytes([mode, 0, 0, 0]))


def unwrap_item(bep=BEP, kc=None, wd=None, record=RECORD):
    return (f_bytes(1, bep) + f_bytes(2, key_context() if kc is None else kc)
            + f_bytes(3, wrapped_dek() if wd is None else wd) + f_bytes(4, record))


def unwrap(domain=None, items=None):
    items = [unwrap_item()] if items is None else items
    return (f_bytes(1, key_domain(OBJECT_RECORD, SECDOM) if domain is None else domain)
            + b"".join(f_msg(2, i) for i in items))


# S4.3: RewrapEnvelopes (0x0022, body field 50), lease.proto: {domain, to_version, items{key_context,
# wrapped_dek_value}} and its answer {items{wrapped_dek_value | status}} (not secret: no DEK travels).
def rewrap_item(kc=None, wd=None):
    return f_bytes(1, key_context() if kc is None else kc) + f_bytes(2, wrapped_dek() if wd is None else wd)


def rewrap(domain=None, to=2, items=None):
    items = [rewrap_item()] if items is None else items
    return (f_bytes(1, key_domain(OBJECT_RECORD, SECDOM) if domain is None else domain) + f_varint(2, to)
            + b"".join(f_msg(3, i) for i in items))


def rewrapped(items):
    # each item: ("wd", bytes) or ("status", code)
    return b"".join(f_msg(1, f_bytes(1, v) if k == "wd" else f_varint(2, v)) for k, v in items)


def dek_item(dek=DEK, wd=None):
    return f_bytes(1, dek) + f_bytes(2, wrapped_dek() if wd is None else wd)


def batch_material(items=None, protection=1):
    items = [dek_item(), dek_item(dek=bytes([0x4E]) * 32)] if items is None else items
    return f_msg(2, b"".join(f_msg(1, i) for i in items)) + f_varint(4, protection)


def unwrapped(items):
    # each item: ("dek", bytes) or ("status", code)
    return b"".join(f_msg(1, f_bytes(1, v) if k == "dek" else f_varint(2, v)) for k, v in items)


def recipient(node=NODE, role=1, instance=INSTANCE, generation=4, admission=ADMISSION, spki=bytes([0x5B]) * 32):
    return (f_bytes(1, node) + f_varint(2, role) + f_bytes(3, instance) + f_varint(4, generation)
            + f_bytes(5, admission) + f_bytes(6, spki))


def material(key_bytes=KEY32, protection=1):
    return f_bytes(1, key_bytes) + f_varint(4, protection)


GRANT = dict(lease=LEASE, key=keyref(OBJECT_RECORD, SECDOM), ops=WRAP | UNWRAP, mode=1, recipient=recipient(),
             ttl=600000, renew=360000, confirm=0, max_wraps=0, stamp=stamp(), policy_generation=2,
             revocation_seq=12, version_state=1, material=material(), audit=AUDIT)


def grant(**over):
    g = dict(GRANT, **over)
    return (f_bytes(1, g["lease"]) + f_bytes(2, g["key"]) + f_varint(3, g["ops"]) + f_varint(4, g["mode"])
            + f_msg(5, g["recipient"]) + f_varint(6, g["ttl"]) + f_varint(7, g["renew"]) + f_varint(8, g["confirm"])
            + f_varint(9, g["max_wraps"]) + f_msg(10, g["stamp"]) + f_varint(11, g["policy_generation"])
            + f_varint(12, g["revocation_seq"]) + f_varint(13, g["version_state"]) + f_msg(14, g["material"])
            + f_bytes(15, g["audit"]))


def error_status(code=0x16000004, kind=27, retry=2, effect=1, retry_after_ms=250):
    return (f_fixed32(1, code) + f_varint(2, kind) + f_varint(3, retry) + f_varint(4, effect)
            + f_varint(6, retry_after_ms))


def response(status=0, error=None, body=None, tag=32):
    return f_varint(1, status) + f_msg(2, error) + f_msg(tag, body)


def batch_grant(**over):
    # the IssueDekBatch answer: a pool lease (mode 2, ops WRAP, Active) whose material is a DekBatch
    return grant(**dict(dict(mode=2, ops=WRAP, material=batch_material()), **over))


def session_error(status=22, detail="frame refused"):
    return f_varint(1, status) + f_str(2, detail)


# ---- frames ----------------------------------------------------------------------------------------------------

HELLO_T, ACK_T, REQUEST_T, RESPONSE_T, SESSION_ERROR_T = 0x01, 0x02, 0x10, 0x11, 0x41
END, SECRET = 0x0001, 0x0002


def frame(ftype, flags, stream, body, magic=b"NVKM", version=1, body_len=None, reserved=0):
    n = len(body) if body_len is None else body_len
    return magic + bytes([version, ftype]) + struct.pack(">HQII", flags, stream, n, reserved) + body


def cases():
    c = []

    def add(name, data, expect="ok"):
        c.append((name, data, expect))

    def hello_f(body, flags=0, stream=0):
        return frame(HELLO_T, flags, stream, body)

    def ack_f(body):
        return frame(ACK_T, 0, 0, body)

    def req_f(body, flags=END, stream=1):
        return frame(REQUEST_T, flags, stream, body)

    def resp_f(body, flags=END | SECRET, stream=1):
        return frame(RESPONSE_T, flags, stream, body)

    def err_f(body):
        return frame(SESSION_ERROR_T, 0, 0, body)

    # ---- valid frames (golden, CT-KEY-04) ----
    add("hello-namespace", hello_f(hello()))
    add("hello-infrastructure-development", hello_f(hello(
        scope=scope_infra(), role=2, mode=2, epoch=9, purposes=[KEY_RECORD_VERIFY], max_body=262144, last_seq=0)))
    add("hello-optional-feature-ignored", hello_f(hello(optional=1 << 63)))
    add("hello-ack", ack_f(hello_ack()))
    add("hello-ack-resync", ack_f(hello_ack(resync=True, catch_up=[])))
    add("hello-ack-catch-up-key", ack_f(hello_ack(catch_up=[
        revocation(scope=scope_ns(), key_id=KEY_ID, key_version=1, purpose=OBJECT_RECORD, reason=2),
        revocation(admission=ADMISSION, reason=3)])))
    add("request-acquire-object-record", req_f(request()))
    add("request-acquire-fingerprint-exact", req_f(request(body=acquire(
        domain=key_domain(FINGERPRINT, ZERO), selector=selector_exact(KEY_ID, 2), ops=FP, reason="")), stream=3))
    add("response-grant-object-record", resp_f(response(body=grant())))
    add("response-grant-manifest-decrypt-only", resp_f(response(body=grant(
        key=keyref(MANIFEST_AUTH, SECDOM), ops=MAC_VERIFY, version_state=2, confirm=30000,
        material=material(KEY48))), stream=7))
    add("response-grant-public-only", resp_f(response(body=grant(
        key=keyref(KEY_RECORD_VERIFY, SECDOM), ops=VERIFY, mode=3, material=None)), flags=END))
    add("response-refusal", resp_f(response(status=9, error=error_status()), flags=END, stream=5))
    add("session-error", err_f(session_error()))
    # slice 2a: pool batches and remote unwraps
    add("request-issue-dek-batch", req_f(request(method=0x0020, body=issue(), tag=48)))
    add("request-unwrap-deks", req_f(request(method=0x0021, body=unwrap(items=[
        unwrap_item(), unwrap_item(kc=key_context(bep=b16(0x0FFF)), wd=b"\x00", record=b16(0x010E))]), tag=49)))
    add("response-dek-batch-grant", resp_f(response(body=batch_grant(), tag=48)))
    add("response-unwrapped-deks", resp_f(response(body=unwrapped([("dek", DEK), ("status", 15)]), tag=49)))
    add("response-unwrapped-deks-all-refused", resp_f(response(body=unwrapped([("status", 6)]), tag=49),
                                                      flags=END))
    # S4.3: same-profile rewrap
    add("request-rewrap-envelopes", req_f(request(method=0x0022, body=rewrap(items=[
        rewrap_item(), rewrap_item(kc=key_context(bep=b16(0x0FFF)), wd=b"\x00")]), tag=50)))
    add("response-rewrapped-envelopes", resp_f(response(body=rewrapped([("wd", wrapped_dek(version=2)),
                                                                        ("status", 6)]), tag=50), flags=END))

    # ---- header refusals (CT-KEY-04) ----
    h = hello()
    add("bad-magic", frame(HELLO_T, 0, 0, h, magic=b"NVKX"), "err BadMagic")
    add("bad-version", frame(HELLO_T, 0, 0, h, version=2), "err BadVersion")
    add("undefined-flag", frame(HELLO_T, 0x0004, 0, h), "err UndefinedFlags")
    add("unknown-type-notice", frame(0x12, 0, 0, h), "err UnknownType")
    add("unknown-type-7f", frame(0x7F, 0, 0, h), "err UnknownType")
    add("reserved-nonzero", frame(HELLO_T, 0, 0, h, reserved=1), "err ReservedSet")
    add("oversize-body-len", frame(HELLO_T, 0, 0, b"", body_len=65537), "err Oversize")
    add("truncated-header", hello_f(h)[:23], "err Truncated")
    add("truncated-body", hello_f(h)[:-1], "err Truncated")
    add("trailing-byte", hello_f(h) + b"\x00", "err LengthMismatch")
    add("session-frame-on-stream-1", hello_f(h, stream=1), "err StreamId")
    add("request-on-stream-0", req_f(request(), stream=0), "err StreamId")
    add("request-on-even-stream", req_f(request(), stream=2), "err StreamId")
    add("request-without-end-stream", req_f(request(), flags=0), "err FlagPlacement")
    add("hello-with-end-stream", hello_f(h, flags=END), "err FlagPlacement")
    add("request-with-secret-body", req_f(request(), flags=END | SECRET), "err FlagPlacement")
    add("grant-without-secret-body", resp_f(response(body=grant()), flags=END), "err SecretFlag")
    add("public-grant-with-secret-body", resp_f(response(body=grant(
        key=keyref(KEY_RECORD_VERIFY, SECDOM), ops=VERIFY, mode=3, material=None))), "err SecretFlag")

    # ---- non-canonical and undecodable bodies ----
    in_order = f_msg(4, scope_ns()) + f_varint(5, 1)
    add("non-canonical-field-order",
        hello_f(hello().replace(in_order, f_varint(5, 1) + f_msg(4, scope_ns()))), "err NotCanonical")
    add("non-canonical-repeated-singular",
        req_f(request().replace(f_varint(3, 2000), f_varint(3, 2000) + f_varint(3, 2000))), "err NotCanonical")
    add("non-canonical-unknown-field", err_f(session_error() + f_varint(9, 1)), "err NotCanonical")
    add("non-canonical-explicit-zero", hello_f(hello().replace(f_varint(13, 65536), key(12, 0) + b"\x00"
                                                               + f_varint(13, 65536))), "err NotCanonical")
    add("non-canonical-non-minimal-varint",
        req_f(request().replace(f_varint(3, 2000), key(3, 0) + bytes([0xD0, 0x8F, 0x00]))), "err NotCanonical")
    add("non-canonical-unpacked-purposes", hello_f(hello().replace(
        f_packed(15, [OBJECT_RECORD, FINGERPRINT]), f_varint(15, OBJECT_RECORD) + f_varint(15, FINGERPRINT))),
        "err NotCanonical")
    add("non-canonical-duplicated-material", resp_f(response(body=grant().replace(
        f_msg(14, material()), f_msg(14, material()) + f_msg(14, material())))), "err NotCanonical")
    add("non-canonical-duplicated-working-key", resp_f(response(body=grant(
        material=f_bytes(1, KEY32) + f_bytes(1, KEY32) + f_varint(4, 1)))), "err NotCanonical")
    add("truncated-protobuf", err_f(bytes([0x12, 0x05, 0x61])), "err Undecodable")
    add("invalid-utf8-detail", err_f(bytes([0x08, 0x16, 0x12, 0x01, 0xFF])), "err Undecodable")

    # ---- field refusals (CT-KEY-25 and the field bounds) ----
    add("hello-major-2", hello_f(hello(version=protocol_version(2, 0))), "err VersionUnsupported")
    add("hello-minor-1", hello_f(hello(version=protocol_version(1, 1))), "err VersionUnsupported")
    add("hello-version-missing", hello_f(hello(version=None)), "err Field(version)")
    add("hello-required-feature", hello_f(hello(required=1)), "err RequiredFeatureUnknown")
    add("hello-scope-missing", hello_f(hello(scope=None)), "err Field(scope)")
    add("hello-scope-tenant-zero", hello_f(hello(scope=scope_ns(tenant=ZERO))), "err Field(scope)")
    add("hello-role-unknown", hello_f(hello(role=9)), "err Field(role)")
    add("hello-role-zero", hello_f(hello(role=0)), "err Field(role)")
    add("hello-node-id-zero", hello_f(hello(node=ZERO)), "err Field(node_id)")
    add("hello-instance-generation-0", hello_f(hello(generation=0)), "err Field(instance_generation)")
    add("hello-admission-empty", hello_f(hello(admission=b"")), "err Field(admission_result)")
    add("hello-profile-unknown-version", hello_f(hello(profile=profile_ref("hybrid-kms", 2))),
        "err Field(transport_profile)")
    add("hello-profile-uppercase", hello_f(hello(profile=profile_ref("Hybrid-kms", 1))),
        "err Field(transport_profile)")
    add("hello-node-mode-3", hello_f(hello(mode=3)), "err Field(node_mode)")
    add("hello-production-with-epoch", hello_f(hello(epoch=1)), "err Field(development_epoch)")
    add("hello-development-without-epoch", hello_f(hello(mode=2)), "err Field(development_epoch)")
    add("hello-max-body-below-default", hello_f(hello(max_body=65535)), "err Field(max_body)")
    add("hello-max-body-above-hard-cap", hello_f(hello(max_body=262145)), "err Field(max_body)")
    add("hello-digest-short", hello_f(hello(digest=bytes(31))), "err Field(software_digest)")
    add("hello-purposes-unordered", hello_f(hello(purposes=[FINGERPRINT, OBJECT_RECORD])), "err Field(purposes)")
    add("hello-purpose-not-implemented", hello_f(hello(purposes=[OBJECT_RECORD, 8])), "err Field(purposes)")
    add("ack-accepted-feature", ack_f(hello_ack(accepted=1)), "err Field(accepted_features)")
    add("ack-authority-zero", ack_f(hello_ack(authority=ZERO)), "err Field(authority_id)")
    add("ack-stamp-member-zero", ack_f(hello_ack(stamp=stamp(member=ZERO))), "err Field(stamp)")
    add("ack-transport-authority-mismatch", ack_f(hello_ack(authority=b16(0x0A02))), "err Field(transport)")
    add("ack-transport-not-a-report", ack_f(hello_ack(transport=f_bytes(1, REPORT[:-1]))), "err Field(transport)")
    add("ack-custody-mismatch", ack_f(hello_ack(custody=profile_ref("kms-custody-colocated-dev"))),
        "err Field(custody_profile)")
    add("ack-limits-unwrap-65", ack_f(hello_ack(limits=limits(unwrap=65))), "err Field(limits.max_unwrap_batch)")
    add("ack-revocation-no-selector", ack_f(hello_ack(catch_up=[revocation(reason=1)])),
        "err Field(revocation.selector)")
    add("ack-revocation-reason-0", ack_f(hello_ack(catch_up=[revocation(leases=[LEASE], reason=0)])),
        "err Field(revocation.reason)")
    add("ack-resync-with-catch-up", ack_f(hello_ack(resync=True)), "err Field(resync)")
    add("request-method-unknown", req_f(request(method=0x0099)), "err Method")
    add("request-method-not-carried", req_f(request(method=0x0001, body=None)), "err Method")
    add("request-id-zero", req_f(request(request_id=ZERO)), "err Field(request_id)")
    add("request-deadline-0", req_f(request(deadline=0)), "err Field(deadline_ms)")
    add("request-trace-short", req_f(request(trace=TRACE[:31])), "err Field(trace_context)")
    add("request-body-missing", req_f(request(body=None)), "err Field(body)")
    add("request-scope-infrastructure", req_f(request(scope=scope_infra())), "err Field(scope)")
    add("request-scope-other-namespace", req_f(request(scope=scope_ns(namespace=b16(0x0202)))), "err Field(scope)")
    add("acquire-purpose-not-implemented", req_f(request(body=acquire(domain=key_domain(8, SECDOM)))),
        "err Field(domain)")
    add("acquire-security-domain-on-namespace-wide", req_f(request(body=acquire(
        domain=key_domain(FINGERPRINT, SECDOM), ops=FP))), "err Field(domain)")
    add("acquire-selector-version-0", req_f(request(body=acquire(selector=selector_exact(KEY_ID, 0)))),
        "err Field(selector)")
    add("acquire-selector-unknown-variant", req_f(request(body=acquire(selector=u16(3)))), "err Field(selector)")
    add("acquire-ops-outside-purpose", req_f(request(body=acquire(ops=SEAL))), "err Field(ops)")
    add("acquire-ops-undefined-bit", req_f(request(body=acquire(ops=0x100))), "err Field(ops)")
    add("acquire-mode-public-for-object-record", req_f(request(body=acquire(mode=3))), "err Field(mode)")
    add("acquire-mode-unknown", req_f(request(body=acquire(mode=4))), "err Field(mode)")
    add("acquire-ttl-0", req_f(request(body=acquire(ttl=0))), "err Field(requested_ttl_ms)")
    add("acquire-reason-uppercase", req_f(request(body=acquire(reason="PUT"))), "err Field(reason)")
    add("response-status-unknown", resp_f(response(status=24, error=error_status()), flags=END), "err Field(status)")
    add("response-ok-with-error", resp_f(response(error=error_status(), body=grant())), "err Field(error)")
    add("response-refusal-without-error", resp_f(response(status=9), flags=END), "err Field(error)")
    add("response-refusal-error-code-0", resp_f(response(status=9, error=error_status(code=0)), flags=END),
        "err Field(error)")
    add("response-refusal-with-body", resp_f(response(status=9, error=error_status(), body=grant())),
        "err Field(body)")
    add("response-ok-without-body", resp_f(response(), flags=END), "err Field(body)")
    add("grant-lease-id-zero", resp_f(response(body=grant(lease=ZERO))), "err Field(lease_id)")
    add("grant-key-ref-wrong-struct", resp_f(response(body=grant(key=keyref(OBJECT_RECORD, SECDOM, 0x1502)))),
        "err Field(key)")
    add("grant-ops-outside-purpose", resp_f(response(body=grant(ops=SEAL))), "err Field(ops)")
    add("grant-recipient-missing", resp_f(response(body=grant(recipient=None))), "err Field(recipient)")
    add("grant-recipient-spki-short", resp_f(response(body=grant(recipient=recipient(spki=bytes(31))))),
        "err Field(recipient.client_spki_sha256)")
    add("grant-renew-after-ttl", resp_f(response(body=grant(renew=600000))), "err Field(renew_after_ms)")
    add("grant-confirm-after-ttl", resp_f(response(body=grant(confirm=600001))), "err Field(confirm_within_ms)")
    add("grant-policy-generation-0", resp_f(response(body=grant(policy_generation=0))),
        "err Field(policy_generation)")
    add("grant-decrypt-only-with-wrap", resp_f(response(body=grant(version_state=2))), "err Field(version_state)")
    add("grant-version-state-unknown", resp_f(response(body=grant(version_state=3))), "err Field(version_state)")
    add("grant-working-key-wrong-length", resp_f(response(body=grant(material=material(KEY32[:31])))),
        "err Field(material)")
    add("grant-manifest-key-32", resp_f(response(body=grant(key=keyref(MANIFEST_AUTH, SECDOM), ops=MAC))),
        "err Field(material)")
    add("grant-material-missing", resp_f(response(body=grant(material=None)), flags=END), "err Field(material)")
    add("grant-material-sealed-to-recipient", resp_f(response(body=grant(material=material(protection=2)))),
        "err Field(material_protection)")
    add("grant-material-in-pool-mode", resp_f(response(body=grant(mode=2))), "err Field(material)")
    add("grant-audit-ref-zero", resp_f(response(body=grant(audit=ZERO))), "err Field(audit_ref)")
    add("session-error-status-ok", err_f(session_error(status=0)), "err Field(status)")
    add("session-error-detail-257", err_f(session_error(detail="x" * 257)), "err Field(detail)")

    # ---- slice 2a: IssueDekBatch, UnwrapDeks and their answers ----
    def issue_f(**over):
        return req_f(request(method=0x0020, body=issue(**over), tag=48))

    def unwrap_f(scope=None, **over):
        return req_f(request(method=0x0021, scope=scope_ns() if scope is None else scope, body=unwrap(**over),
                             tag=49))

    add("issue-count-0", issue_f(count=0), "err Field(count)")
    add("issue-count-257", issue_f(count=257), "err Field(count)")
    add("issue-suite-none", issue_f(suite=0x0201), "err Field(suite)")
    add("issue-suite-0", issue_f(suite=0), "err Field(suite)")
    add("issue-suite-above-u16", issue_f(suite=0x10202), "err Field(suite)")
    add("issue-namespace-wide-purpose", issue_f(domain=key_domain(FINGERPRINT, ZERO)), "err Field(domain)")
    add("issue-bep-zero", issue_f(bep=ZERO), "err Field(bep)")
    add("issue-scope-other-namespace", req_f(request(method=0x0020, scope=scope_ns(namespace=b16(0x0202)),
                                                     body=issue(), tag=48)), "err Field(scope)")
    add("issue-in-acquire-slot", req_f(request(method=0x0020, body=acquire(), tag=32)), "err Field(body)")
    add("acquire-in-issue-slot", req_f(request(method=0x0010, body=issue(), tag=48)), "err Field(body)")
    add("unwrap-no-items", unwrap_f(items=[]), "err Field(items)")
    add("unwrap-65-items", unwrap_f(items=[unwrap_item()] * 65), "err Field(items)")
    add("unwrap-namespace-wide-purpose", unwrap_f(domain=key_domain(FINGERPRINT, ZERO)), "err Field(domain)")
    add("unwrap-scope-other-namespace", unwrap_f(scope=scope_ns(namespace=b16(0x0202))), "err Field(scope)")
    add("unwrap-bep-zero", unwrap_f(items=[unwrap_item(bep=ZERO)]), "err Field(item.bep)")
    add("unwrap-key-context-39", unwrap_f(items=[unwrap_item(kc=key_context()[:39])]),
        "err Field(item.key_context)")
    add("unwrap-wrapped-dek-513", unwrap_f(items=[unwrap_item(wd=bytes(513))]), "err Field(item.wrapped_dek_value)")
    add("unwrap-record-zero", unwrap_f(items=[unwrap_item(record=ZERO)]), "err Field(item.record_id)")
    add("batch-grant-in-lease-grant-slot", resp_f(response(body=batch_grant())), "err Field(material)")
    add("batch-grant-leased-mode", resp_f(response(body=batch_grant(mode=1), tag=48)), "err Field(mode)")
    add("batch-grant-unwrap-ops", resp_f(response(body=batch_grant(ops=WRAP | UNWRAP), tag=48)), "err Field(mode)")
    add("batch-grant-decrypt-only", resp_f(response(body=batch_grant(ops=UNWRAP, version_state=2), tag=48)),
        "err Field(mode)")
    add("batch-grant-working-key", resp_f(response(body=batch_grant(material=material()), tag=48)),
        "err Field(material)")
    add("batch-grant-material-missing", resp_f(response(body=batch_grant(material=None), tag=48), flags=END),
        "err Field(material)")
    add("batch-grant-sealed-to-recipient", resp_f(response(body=batch_grant(
        material=batch_material(protection=2)), tag=48)), "err Field(material_protection)")
    add("batch-grant-no-items", resp_f(response(body=batch_grant(material=batch_material(items=[])), tag=48)),
        "err Field(material.items)")
    add("batch-grant-dek-31", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(dek=DEK[:31])])), tag=48)), "err Field(material.item.dek)")
    add("batch-grant-wrap-other-version", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(wd=wrapped_dek(version=2))])), tag=48)),
        "err Field(material.item.wrapped_dek_value)")
    add("batch-grant-wrap-other-key", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(wd=wrapped_dek(key_id=b16(0x0999)))])), tag=48)),
        "err Field(material.item.wrapped_dek_value)")
    add("batch-grant-wrap-leased-mode", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(wd=wrapped_dek(mode=1))])), tag=48)),
        "err Field(material.item.wrapped_dek_value)")
    add("batch-grant-wrap-gcm", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(wd=wrapped_dek(alg=2, wrapped=bytes([0x77]) * 60))])), tag=48)),
        "err Field(material.item.wrapped_dek_value)")
    add("batch-grant-wrap-undecodable", resp_f(response(body=batch_grant(
        material=batch_material(items=[dek_item(wd=b"\x00\x01")])), tag=48)),
        "err Field(material.item.wrapped_dek_value)")
    add("batch-grant-without-secret-body", resp_f(response(body=batch_grant(), tag=48), flags=END),
        "err SecretFlag")
    add("non-canonical-duplicated-batch-dek", resp_f(response(body=batch_grant(material=batch_material(
        items=[f_bytes(1, DEK) + f_bytes(1, DEK) + f_bytes(2, wrapped_dek())])), tag=48)), "err NotCanonical")
    add("unwrapped-no-items", resp_f(response(body=b"", tag=49), flags=END), "err Field(items)")
    add("unwrapped-dek-31", resp_f(response(body=unwrapped([("dek", DEK[:31])]), tag=49)), "err Field(item.dek)")
    add("unwrapped-status-ok", resp_f(response(body=f_msg(1, key(2, 0) + b"\x00"), tag=49), flags=END),
        "err Field(item.status)")
    add("unwrapped-status-unknown", resp_f(response(body=unwrapped([("status", 99)]), tag=49), flags=END),
        "err Field(item.status)")
    add("unwrapped-outcome-missing", resp_f(response(body=f_msg(1, b""), tag=49), flags=END),
        "err Field(item.outcome)")
    add("unwrapped-dek-without-secret-body", resp_f(response(body=unwrapped([("dek", DEK)]), tag=49), flags=END),
        "err SecretFlag")
    add("unwrapped-refusals-with-secret-body", resp_f(response(body=unwrapped([("status", 6)]), tag=49)),
        "err SecretFlag")
    add("non-canonical-duplicated-unwrapped-dek", resp_f(response(
        body=f_msg(1, f_bytes(1, DEK) + f_bytes(1, DEK)), tag=49)), "err NotCanonical")

    # ---- S4.3: RewrapEnvelopes and its answer ----
    def rewrap_f(scope=None, **over):
        return req_f(request(method=0x0022, scope=scope_ns() if scope is None else scope, body=rewrap(**over),
                             tag=50))

    add("rewrap-no-items", rewrap_f(items=[]), "err Field(items)")
    add("rewrap-65-items", rewrap_f(items=[rewrap_item()] * 65), "err Field(items)")
    add("rewrap-to-version-0", rewrap_f(to=0), "err Field(to_version)")
    add("rewrap-namespace-wide-purpose", rewrap_f(domain=key_domain(FINGERPRINT, ZERO)), "err Field(domain)")
    add("rewrap-scope-other-namespace", rewrap_f(scope=scope_ns(namespace=b16(0x0202))), "err Field(scope)")
    add("rewrap-key-context-39", rewrap_f(items=[rewrap_item(kc=key_context()[:39])]),
        "err Field(item.key_context)")
    add("rewrap-wrapped-dek-empty", rewrap_f(items=[rewrap_item(wd=b"")]), "err Field(item.wrapped_dek_value)")
    add("rewrap-wrapped-dek-513", rewrap_f(items=[rewrap_item(wd=bytes(513))]), "err Field(item.wrapped_dek_value)")
    add("unwrap-in-rewrap-method", req_f(request(method=0x0022, body=unwrap(), tag=49)), "err Field(body)")
    add("rewrap-in-unwrap-method", req_f(request(method=0x0021, body=rewrap(), tag=50)), "err Field(body)")
    add("rewrapped-no-items", resp_f(response(body=b"", tag=50), flags=END), "err Field(items)")
    add("rewrapped-wrapped-dek-513", resp_f(response(body=rewrapped([("wd", bytes(513))]), tag=50), flags=END),
        "err Field(item.wrapped_dek_value)")
    add("rewrapped-status-ok", resp_f(response(body=f_msg(1, key(2, 0) + b"\x00"), tag=50), flags=END),
        "err Field(item.status)")
    add("rewrapped-outcome-missing", resp_f(response(body=f_msg(1, b""), tag=50), flags=END),
        "err Field(item.outcome)")
    add("rewrapped-with-secret-body", resp_f(response(body=rewrapped([("wd", wrapped_dek(version=2))]), tag=50)),
        "err SecretFlag")
    return c


def render():
    out = ["# name\tframe\texpect"]
    for name, data, expect in cases():
        out.append(f"{name}\t{data.hex()}\t{expect}")
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) == 2 and argv[1] == "--print":
        sys.stdout.write(render())
        return 0
    if len(argv) == 2 and argv[1] == "--check":
        with open(REPORT_VECTORS, encoding="utf-8") as f:
            if f"bytes={REPORT_HEX}" not in f.read():
                print("the v2-dedicated-dpu report vector is no longer in transport-report-v2.txt", file=sys.stderr)
                return 1
        with open(OUT, encoding="utf-8") as f:
            if f.read() != render():
                print("cases.tsv differs from the reference", file=sys.stderr)
                return 1
        print(f"ok: {len(cases())} cases")
        return 0
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
