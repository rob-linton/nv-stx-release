#!/usr/bin/env python3
"""Independent reference for the SEAM-08 0.5 nvrpc/1 request envelope and exec bodies (schemas/rpc/v1/envelope.proto
Envelope / ResponseEnvelope / RequestIds / EnvelopeScope, and schemas/rpc/v1/exec.proto): golden fixtures for CT-RPC-01
(exec half) in crates/nv-stx-rpc.

Written from the protobuf encoding rules and the two .proto files, not from prost or the Rust code. proto3: a scalar
equal to zero (or false, or empty bytes) is omitted; a field declared `optional` is written whenever present, even when
zero; a present nested message is written even when empty; each element of a repeated field is written, even an empty
one; fields go in ascending tag order. Values are chosen to expose mirror mistakes: uint64 fields carry values above
2^32, bytes fields carry non-UTF-8 bytes, optional fields carry a present zero.

Each case also states, by construction, the verdict the SEAM-08 0.5 structural rules give it: `ok`, or the one rule
it breaks (the error name). The verdict is part of the case design (one valid message, or that message with a single
defect), not computed from any implementation. The Rust side decodes every case, re-encodes it byte for byte, and runs
the matching validator under the fixed context below. A case whose name ends in `unknown-variant` carries a field
number this release does not know (a reserved oneof member): a decoder drops it, so its re-encoding is strictly
shorter, never byte-equal (§5).

Context (both sides): negotiated features {0 core.v1, 1 transport.local-owned, 5 permit.sha256}; scope tenant 11*16,
namespace 22*16; Accepted.exec = worker 99*16, instance generation 3, execution generation 2^40 + 41; commit C0*16;
StreamEnd.total_len 5; window size 1 MiB. SEAM-08 0.6: the session permit key (a fixed test vector, never a real key)
is 4B*32 (0.8; 4B*16 before), named 6B*16 at generation 2^33 + 3; a `permit` case is checked by validate_permit under that key, and its tag
is computed here with Python's hmac/hashlib over the §3.28 input written from the seam text, never by the Rust side.

Output: one case per line, tab-separated: name, message, body hex, verdict.
  message: envelope | response | accepted-put | accepted-read | event | permit | permit-binding | permit-mac-input |
           completed-put | completed-read | reconcile-fence | reconcile-nofence | credit-grant | cancel
  (permit-mac-input: the body is the raw §3.28 MAC input of permit-signed-ok, not a protobuf message.)
  SEAM-08 0.7 adds: meta-envelope (meta::validate_meta_envelope, negotiated {0, 1, 5, 15}), meta-envelope-base (the
  same with {0, 1, 5}), meta-response-<method> (meta::take_response_body for META method 1, 4 or 8). Their bodies are
  SEAM-03's own golden bodies from schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex; a verdict `ok:<name>` names the
  SEAM-03 case the carried body must equal byte for byte.
  SEAM-08 0.10 adds PutTarget field 4 `generation` (5A*16 in every valid put target) and four BadId cases for it.
  SEAM-08 0.14 adds Dispatch field 13 `policy_guards`: the decision's PolicyGuardSet, encoded here from SEAM-02
  §3.13b and §3.16 (never from the Rust code), a five-pair owner set in every valid dispatch, two more ok cases (one
  pair; 32 Folder pairs, exactly 33668 bytes) and the §3.28 refusals (Length, Malformed, BadCode).
  SEAM-08 0.14 revision 2 (nv-stx's #712 review) fixes the §3.28 order for every count: the byte bound (Length);
  fewer than 4 bytes (Malformed); the 4-byte big-endian count, 0 or above 32 (Length), before any decode; the strict
  decode (Malformed); the kinds (BadCode). It adds dispatch-guards-count-1025: a count of 1025 over a one-pair body,
  Length by the count step, which comes before the decode.
  S4.7 folder ACL slice B adds PutTarget's oneof expected_head (fields 9 expected_generation, 10 expected_none; feature
  bit 25 exec.put-pin): two ok cases and four refusals (BadId for an empty, all-zero or 15-byte generation;
  Inconsistent for expected_none = false). CompleteTarget carries the same oneof at fields 7 and 8, with the same
  rules: a Complete with no pin, three ok cases and three refusals (BadId for an empty, all-zero or 17-byte
  generation; Inconsistent for expected_none = false).
  S3 If-None-Match (feature bit 26 exec.put-if-none-match) adds PutTarget field 11 and CompleteTarget field 9
  if_none_match_any: three ok cases (a PUT, a pinned PUT, a Complete), each byte-identical to before when false.
  S4.25 adds BucketTarget field 9 grant_delete (CREATE_GRANT only): one ok grant create and one refusal (Unexpected on a
  DeleteBucket).
Regenerate: python3 -I tools/fixture-ref/nvrpc_exec.py schemas/rpc/v1/fixtures/exec.v1/cases.tsv
Check:      python3 -I tools/fixture-ref/nvrpc_exec.py --check schemas/rpc/v1/fixtures/exec.v1/cases.tsv
"""
import hashlib
import hmac
import struct
import sys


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


def key(tag, wt):
    return varint(tag << 3 | wt)


def u(tag, v):  # uint32 / uint64 / bool, proto3 implicit presence
    return key(tag, 0) + varint(int(v)) if v else b""


def opt_u(tag, v):  # `optional` scalar: written whenever present
    return b"" if v is None else key(tag, 0) + varint(int(v))


def f64(tag, v):
    return key(tag, 1) + struct.pack("<Q", v) if v else b""


def f32(tag, v):
    return key(tag, 5) + struct.pack("<I", v) if v else b""


def ld(tag, data):  # length-delimited, always written (nested message present, or repeated element)
    return key(tag, 2) + varint(len(data)) + data


def b(tag, data):  # bytes / string, implicit presence
    return ld(tag, data) if data else b""


def msg(tag, data):  # an optional nested message: None = absent
    return b"" if data is None else ld(tag, data)


def rep_b(tag, items):
    return b"".join(ld(tag, x) for x in items)


def rep_m(tag, items):
    return b"".join(ld(tag, x) for x in items)


# ------------------------------------------------------------------ the fixed context
TENANT = bytes([0x11] * 16)
NS = bytes([0x22] * 16)
COMMIT = bytes([0xC0] * 16)
WORKER = bytes([0x99] * 16)
EXEC_GEN = (1 << 40) + 41
FEATURES = (1 << 0) | (1 << 1) | (1 << 5)


# ------------------------------------------------------------------ messages (envelope.proto)
def feature_set(lo, hi=0):
    return f64(1, lo) + f64(2, hi)


def instance_ref(iid, gen):
    return b(1, iid) + u(2, gen)


def request_ids(rid=bytes([0x44] * 16), attempt=1, depth=1, commit=b""):
    return b(1, rid) + u(2, attempt) + u(3, depth) + b(4, commit)


def scope(tenant=TENANT, ns=NS, profile=bytes([0x33] * 16), pver=1 << 33, policy=4, epoch=(1 << 35) + 2, fmt=1):
    return b(1, tenant) + b(2, ns) + b(3, profile) + u(4, pver) + u(5, policy) + u(6, epoch) + u(7, fmt)


def envelope(body_tag, body, service=1, method=3, required=feature_set(FEATURES), ids=None, scope_=None,
             budget=2000, trace=bytes([0xAA] * 32), config=(1 << 34) + 7, ext=b""):
    ids = request_ids() if ids is None else ids
    scope_ = scope() if scope_ is None else scope_
    return (u(1, service) + u(2, method) + msg(3, required) + msg(4, ids) + msg(5, scope_) + u(6, budget)
            + b(7, trace) + u(8, config) + b(15, ext) + (b"" if body is None else ld(body_tag, body)))


def error_status(code, kind, retry, effect, message_id):  # SEAM-20 error-status.v1.proto fields used here
    return f32(1, code) + u(2, kind) + u(3, retry) + u(4, effect) + b(11, message_id)


def response(status, error=None, required=None, body_tag=None, body=None):
    return u(1, status) + msg(2, error) + msg(3, required) + (b"" if body is None else ld(body_tag, body))


# ------------------------------------------------------------------ messages (exec.proto)
def reserve_credits(op_class=2, est_bytes=(1 << 33) + 5, est_cpu=0, ns=NS):
    return u(1, op_class) + u(2, est_bytes) + u(3, est_cpu) + b(4, ns)


def credit_grant(gid=(1 << 40) + 9, credits=4, staging=(1 << 32) + 1, ttl=30000):
    return u(1, gid) + u(2, credits) + u(3, staging) + u(4, ttl)


def evidence(names=(b"host", b"x-amz-date", b"x-amz-meta-e"), values=(b"bk.s3.example", b"20261103T000000Z", b""),
             query=b""):
    return (b(1, b"PUT") + b(2, b"bk.s3.example") + b(3, b"/photos/a%20b.jpg") + b(4, query) + rep_b(5, names)
            + rep_b(6, values) + b(7, b"20261103/us-east-1/s3/aws4_request"))


def pins(lock=None, epoch=(1 << 35) + 2, fence=b""):
    return (u(1, 1) + u(2, 1 << 36) + u(3, 4) + u(4, 1) + u(5, 1) + u(6, 1) + u(7, (1 << 34) + 7) + u(8, epoch)
            + opt_u(9, lock) + b(10, fence))


def byte_range(start, end):
    return u(1, start) + u(2, end)


# Keys are raw bytes, exactly as signed: here valid UTF-8 with a space and a non-ASCII letter (U+00E9).
KEY = "photos/a bé.jpg".encode()


def read_target(generation=bytes([0x77] * 16), rng=None):
    return b(1, bytes([0x66] * 16)) + b(2, KEY) + b(3, generation) + msg(4, rng)


# SEAM-08 0.10 (INV-RPC-37): a put target carries field 4, the 16-byte InternalGenerationId the lb kernel minted with
# the PUT token. `generation=b""` writes nothing (proto3 implicit presence), which is also the 0.9 wire form.
PUT_GENERATION = bytes([0x5A] * 16)


def put_target(declared=None, k=KEY, generation=PUT_GENERATION, pin=None, inm=False):
    return (b(1, bytes([0x66] * 16)) + b(2, k) + opt_u(3, declared) + b(4, generation) + expected_head(pin)
            + if_none_match(inm, 11))


# S3 If-None-Match (feature bit 26 exec.put-if-none-match): PutTarget field 11 / CompleteTarget field 9, a proto3 bool
# (implicit presence: false writes nothing, so an unconditional target is byte-identical to before).
def if_none_match(inm, tag):
    return key(tag, 0) + varint(1) if inm else b""


# S4.7 folder ACL slice B: PutTarget's oneof expected_head. A oneof member has explicit presence, so a set member is
# written even when it holds its zero value (empty bytes, false): ("gen", bytes) is field 9, ("none", bool) field 10.
def expected_head(pin, tags=(9, 10)):
    if pin is None:
        return b""
    kind, value = pin
    if kind == "gen":
        return ld(tags[0], value)
    return key(tags[1], 0) + varint(int(value))


# S4.7 folder ACL slice B: a CompleteTarget (TargetIdentity field 5) of one part, with CompleteTarget's oneof
# expected_head at fields 7 (expected_generation) and 8 (expected_none), PutTarget's decode rules.
def complete_target(pin=None, inm=False):
    part = u(1, 1) + b(2, b'"a"')
    return (b(1, bytes([0x66] * 16)) + b(2, KEY) + b(3, bytes([0xAB] * 16)) + b(4, bytes([0x5B] * 16))
            + ld(5, part) + expected_head(pin, tags=(7, 8)) + if_none_match(inm, 9))


def target(kind_tag, body):
    return b"" if kind_tag is None else ld(kind_tag, body)


def credit_ref(gid=(1 << 40) + 9):
    return u(1, gid) if gid is not None else b""


def plan(read, kind=1, protection=1, window=1 << 20, credits=8, cls=0x0401, digest=1):
    token = bytes([0x55, 0xFF, 0xFE]) + bytes(29) if read else b""
    return (u(1, kind) + u(2, protection) + u(3, 0) + u(4, window) + u(5, credits) + u(6, cls) + u(7, digest)
            + b(8, token))


def route(attempt=1, reason=3, floor=(1 << 33), ceiling=(1 << 33) + 10, cands=1):
    return (u(1, attempt) + msg(2, instance_ref(WORKER, 3)) + u(3, reason) + u(4, floor) + u(5, ceiling) + u(6, cands)
            + u(7, 0))


# SEAM-08 0.14 (§3.28 "The policy guard set"): Dispatch field 13 carries the decision's PolicyGuardSet, written here
# from SEAM-02 §3.13b (variant codes and payloads) and §3.16 (TypedId: 16 raw bytes; FolderPrefix: 2-byte big-endian
# length then the bytes; u16 and u64 big-endian; a set: a 4-byte big-endian count, then the entries sorted by their own
# bytes). A pair is the key, then its generation as a u64.
def gk(code, payload=b""):
    return struct.pack(">H", code) + payload


def gk_ns(stripe):
    return gk(0x0001, struct.pack(">H", stripe))


def gk_bucket(bucket):
    return gk(0x0002, bucket)


def gk_folder(bucket, prefix):
    return gk(0x0003, bucket + struct.pack(">H", len(prefix)) + prefix)


def gk_credential(credential):
    return gk(0x0004, credential)


def gk_principal_mirror(principal):
    return gk(0x0005, principal)


def gk_tenant_mirror():
    return gk(0x0006)


def guard_set(pairs, sort=True):
    """The set form: `sort=False` keeps the given order (an unsorted, non-canonical set)."""
    enc = [k + struct.pack(">Q", g) for k, g in pairs]
    if sort:
        enc.sort()
    return struct.pack(">I", len(enc)) + b"".join(enc)


BUCKET = bytes([0x66] * 16)
# The owner set a plain owner-only decision binds: its namespace stripe, the bucket, the credential, the principal's
# and the tenant's mirrors (generations above 2^32 expose a width mistake).
OWNER_PAIRS = [(gk_ns(3), (1 << 33) + 1), (gk_bucket(BUCKET), 7), (gk_credential(bytes([0x8C] * 16)), (1 << 40) + 2),
               (gk_principal_mirror(bytes([0x9A] * 16)), 5), (gk_tenant_mirror(), 9)]
OWNER_GUARDS = guard_set(OWNER_PAIRS)


def max_guards():
    """32 Folder pairs with 1024-byte ASCII prefixes: 4 + 32 * (2 + 16 + 2 + 1024 + 8) = 33668 bytes, the bound."""
    s = guard_set([(gk_folder(BUCKET, b"p" * 1022 + b"%02d" % i), 1 + i) for i in range(32)])
    assert len(s) == 4 + 32 * 1052 == 33668
    return s


def dispatch(read=False, tgt=None, ev=None, pn=None, credit=None, pl=None, rt=None, cap_id=bytes([0x88] * 16),
             guards=OWNER_GUARDS, op=None, ctx=bytes([0xFF] * 300), cap=bytes([0x80] * 120)):
    if tgt is None:
        tgt = target(1, read_target(rng=byte_range(0, (1 << 33)))) if read else target(2, put_target(declared=0))
    if op is None:
        op = bytes([0xC3, 0x28]) + bytes(38)                     # a NormalizedOperation-shaped placeholder
    return (b(1, op) + b(2, ctx) + b(3, cap)
            + b(4, cap_id) + msg(5, evidence() if ev is None else ev) + msg(6, pins() if pn is None else pn)
            + msg(7, tgt) + msg(8, credit_ref() if credit is None else credit) + msg(9, plan(read) if pl is None else pl)
            + msg(10, route() if rt is None else rt) + b(13, guards))


def exec_ref(worker=WORKER, igen=3, egen=EXEC_GEN):
    return b(1, worker) + u(2, igen) + u(3, egen)


def grant_entry(seq, remote=b""):
    return u(1, seq) + b(2, remote)


def head_confirm():
    return b(1, bytes([0x77] * 16)) + u(2, 1 << 33) + b(3, bytes([0xFE])) + b(4, b'"5d41402abc4b2a76b9719d911017c592"')


def token(ns=NS, ttl=10000):
    return b(1, ns) + b(2, bytes([0xBB] * 32)) + u(3, ttl)


def accepted(put, windows=None, head=None, commit=None, tok=None):
    if windows is None:
        windows = [grant_entry(s) for s in range(8)] if put else []
    return (msg(1, exec_ref()) + b(2, (COMMIT if put else b"") if commit is None else commit) + rep_m(3, windows)
            + msg(4, (None if put else head_confirm()) if head is None else head)
            + msg(5, token() if tok is None else tok))


def window_posted(seq, offset, length, crc, window=b""):
    return u(1, seq) + u(2, offset) + u(3, length) + b(4, window) + u(5, crc)


def event(tag, body):
    return ld(tag, body)


# SEAM-08 0.6 §3.6 rule 14 / §3.28: the session's permit key (a fixed TEST VECTOR, never a real key), its name and its
# session epoch (above 2^32, to expose a width mistake).
PERMIT_KEY = bytes([0x4B] * 32)  # 0.8: 32 bytes, the SHA-256 output length (RFC 2104 §3)
PERMIT_KEY_REF = bytes([0x6B] * 16)
PERMIT_KEY_GEN = (1 << 33) + 3
MAC_LABEL = b"nv-stx/permit/v1\x00"
CHECKSUMS = [(b"CRC32C", bytes([1, 2, 3, 4])), (b"SHA256", bytes([0x5A] * 32))]


def mac_input(f, label=MAC_LABEL, swap_ids=False, checks=None):
    """The §3.28 MAC input, written from the seam text: every integer big-endian at its stated width. `swap_ids`
    exchanges tenant and namespace (a reordered field); `checks` overrides the checksum order (a moved checksum)."""
    tenant, ns = (f["ns"], f["tenant"]) if swap_ids else (f["tenant"], f["ns"])
    out = label + f["permit_id"] + tenant + ns + bytes([1]) + f["commit"]
    out += WORKER + struct.pack(">QQ", 3, f["egen"]) + struct.pack(">Q", f["actual"])
    out += struct.pack(">I", 1) + bytes([0xEE] * 32) + bytes([0x5D] * 16) + struct.pack(">I", f["validated"])
    cs = f["checks"] if checks is None else checks
    out += bytes([len(cs)])
    for alg_name, value in cs:
        out += bytes([len(alg_name)]) + alg_name + bytes([len(value)]) + value
    out += bytes([0x12] * 16) + struct.pack(">Q", 1) + f["key_ref"] + struct.pack(">Q", f["key_gen"])
    return out


def permit(commit=COMMIT, actual=5, egen=EXEC_GEN, alg=1, ns=NS, validated=0b11, key_ref=PERMIT_KEY_REF,
           key_gen=PERMIT_KEY_GEN, key=PERMIT_KEY, tag=None, **mac):
    """A permit signed under `key` over mac_input(**mac), unless `tag` gives the auth value outright."""
    f = {"permit_id": bytes([0xDD] * 16), "tenant": TENANT, "ns": ns, "commit": commit, "egen": egen, "actual": actual,
         "validated": validated, "checks": CHECKSUMS, "key_ref": key_ref, "key_gen": key_gen}
    if tag is None:
        tag = hmac.new(key, mac_input(f, **mac), hashlib.sha256).digest()
    tgt = ld(1, b(1, commit))
    checks = [b(1, a) + b(2, v) for a, v in CHECKSUMS]
    return (b(1, f["permit_id"]) + b(2, TENANT) + b(3, ns) + msg(4, tgt) + msg(5, exec_ref(egen=egen))
            + u(6, actual) + msg(7, u(1, 1) + b(2, bytes([0xEE] * 32))) + b(8, bytes([0x5D] * 16)) + rep_m(9, checks)
            + u(10, validated) + msg(11, instance_ref(bytes([0x12] * 16), 1))
            + msg(12, u(1, alg) + b(2, key_ref) + b(3, tag) + u(4, key_gen)))


def ok_mac_input():
    return mac_input({"permit_id": bytes([0xDD] * 16), "tenant": TENANT, "ns": NS, "commit": COMMIT, "egen": EXEC_GEN,
                      "actual": 5, "validated": 0b11, "checks": CHECKSUMS, "key_ref": PERMIT_KEY_REF,
                      "key_gen": PERMIT_KEY_GEN})


def flip_bit(tag):
    return bytes([tag[0] ^ 0x01]) + tag[1:]


def committed_outcome(commit=COMMIT, version=b"null"):
    return b(1, bytes([0x77] * 16)) + b(2, version) + b(3, b'"e"') + b(4, commit)


def completed(kind_tag, kind_body, required=False, persisted=b""):
    return msg(1, ld(kind_tag, kind_body)) + msg(2, u(1, required) + b(2, persisted))


PRINCIPAL_OP = struct.pack(">H", 55)                             # S1.14 task 3: CreateTenantPrincipal's S3OperationId
P_CTX, P_CAP = bytes([0xC7, 0x01, 0x5A]), bytes([0xCA, 0x9E, 0x13])  # short opaque placeholders (structure only)
AKID = b"NXABCDEFGHIJKLMNOP27"                                   # "NX" + 18 RFC 4648 base32 characters


def principal_target(op=1):
    return target(10, u(1, op))                                  # PrincipalTarget { op }; 1 CREATE


BUCKET_OP_CREATE, BUCKET_OP_DELETE = struct.pack(">H", 2), struct.pack(">H", 3)  # CreateBucket / DeleteBucket


def bucket_target(op, name=b"", bucket=b"", document=b"", lock=False, release=b"", grant_delete=False):
    # BucketTarget: op 1 (1 CREATE, 2 DELETE, 6 CREATE_GRANT, 11 GET_LOCK_CONFIG), name 2, bucket 3, document 4,
    # release_digest 5, object_lock_enabled 8, grant_delete 9 (S4.25) (field 7 is SEAM-21's expected_generation)
    return target(9, u(1, op) + b(2, name) + b(3, bucket) + b(4, document) + b(5, release) + u(8, lock)
                  + u(9, grant_delete))


def principal_done(principal=bytes([0x61] * 16), akid=AKID, secret=bytes([0x5E] * 30), commit=bytes([0x7C] * 16)):
    # PrincipalDone: principal_id 1, access_key_id 2, secret 3 (synthetic bytes, never a real secret), commit_id 4
    return b(1, principal) + b(2, akid) + b(3, secret) + b(4, commit)


IDM_OP = {op: struct.pack(">H", code) for op, code in ((1, 65), (2, 66), (3, 67), (4, 68))}  # S4.7: Put/Get/Delete/List
SID_544 = bytes([1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0])  # S-1-5-32-544, MS-DTYP binary (MS-DTYP 2.4.2.2)


def identity_target(op=1, kind=1, subject=bytes([0x0F] * 16), sid=SID_544, max_keys=0):
    # IdentityMappingTarget { op 1, subject_kind 2, subject 3, sid 4, max_keys 5 }
    return target(12, u(1, op) + u(2, kind) + b(3, subject) + b(4, sid) + u(5, max_keys))


def identity_entry(sid=SID_544, generation=1, kind=1):
    # IdentityMappingEntry { subject_kind 1, subject 2, sid 3, valid_from_ms 4, valid_until_ms 5, admin 6, generation 7 }
    return (u(1, kind) + b(2, bytes([0x0F] * 16)) + b(3, sid) + u(4, 1762905600123) + u(5, 0)
            + b(6, bytes([0x0A] * 16)) + u(7, generation))


def identity_done(entries=(), truncated=False, commit=bytes([0x7C] * 16)):
    # IdentityMappingDone { repeated mappings 1, truncated 2, commit_id 3 }
    return b"".join(ld(1, e) for e in entries) + u(2, truncated) + b(3, commit)


FS_OP = {op: struct.pack(">H", code) for op, code in ((1, 69), (2, 70), (3, 71))}  # S4.7 WP-D3-07: Put/Get/Delete
FS_SD = bytes([1, 0, 4, 0x80]) + bytes(16)  # the shortest self-relative header (revision 1, SE_SELF_RELATIVE), 20 B


def folder_target(op=1, bucket=b"own", prefix=b"a/b", descriptor=FS_SD):
    # FolderSecurityTarget { op 1, bucket 2, prefix 3, descriptor 4 }
    return target(13, u(1, op) + b(2, bucket) + b(3, prefix) + b(4, descriptor))


def folder_done(descriptor=b"", dg=1, gg=1, commit=bytes([0x7C] * 16)):
    # FolderSecurityDone { descriptor 1, descriptor_generation 2, guard_generation 3, commit_id 4 }
    return b(1, descriptor) + u(2, dg) + u(3, gg) + b(4, commit)


def cancel(reason, transport_reason=None, fence=0, detail=""):
    return u(1, reason) + opt_u(2, transport_reason) + u(3, fence) + b(4, detail.encode())


def cases():
    put_env = envelope(18, dispatch())
    c = [
        # --- envelopes (REQUEST bodies): verdicts of validate_envelope
        ("dispatch-put", "envelope", put_env, "ok"),
        ("dispatch-read-range", "envelope", envelope(18, dispatch(read=True)), "ok"),
        ("dispatch-put-no-required", "envelope", envelope(18, dispatch(), required=None), "ok"),
        ("dispatch-put-lock-policy", "envelope", envelope(18, dispatch(pn=pins(lock=1 << 37))), "ok"),
        ("dispatch-put-max-key", "envelope", envelope(18, dispatch(tgt=target(2, put_target(k=b"k" * 1024)))), "ok"),
        ("reserve-credits", "envelope", envelope(16, reserve_credits(), method=1), "ok"),
        ("release-credits", "envelope", envelope(17, u(1, (1 << 40) + 9), method=2), "ok"),
        ("reconcile-fence", "envelope",
         envelope(19, b(1, COMMIT) + u(2, True), method=4, ids=request_ids(commit=COMMIT)), "ok"),
        ("broker-service", "envelope", envelope(18, dispatch(), service=5), "MethodUnsupported"),
        # 5 is BindRelayPool since operator q44 R-E (feature bit 19); 6 is the first unknown EXEC method
        ("unknown-method", "envelope", envelope(18, dispatch(), method=6), "MethodUnsupported"),
        ("body-method-mismatch", "envelope", envelope(18, dispatch(), method=4), "BodyMismatch"),
        ("required-not-negotiated", "envelope", envelope(18, dispatch(), required=feature_set(FEATURES | 1 << 8)),
         "RequiredFeatureUnknown"),
        ("delegation-depth-2", "envelope", envelope(18, dispatch(), ids=request_ids(depth=2)), "DelegationDepth"),
        ("commit-id-on-dispatch", "envelope", envelope(18, dispatch(), ids=request_ids(commit=COMMIT)), "Unexpected"),
        ("zero-budget", "envelope", envelope(18, dispatch(), budget=0), "Zero"),
        ("ext-set", "envelope", envelope(18, dispatch(), ext=b"\x01"), "Unexpected"),
        ("reserve-other-namespace", "envelope", envelope(16, reserve_credits(ns=bytes([0x23] * 16)), method=1),
         "NamespaceMismatch"),
        # field 6 (copy) is still reserved; 3 delete, 4 part, 5 complete and 8 upload are the pilot's targets
        ("target-unknown-variant", "envelope", envelope(18, dispatch(tgt=ld(6, b""))), "UnknownVariant"),
        ("rdma-plan-no-substitute", "envelope", envelope(18, dispatch(pl=plan(False, kind=2, protection=2))),
         "TransportUnsupported"),
        ("authorization-in-evidence", "envelope",
         envelope(18, dispatch(ev=evidence(names=(b"host", b"Authorization"), values=(b"h", b"AWS4 x")))),
         "Unexpected"),
        ("pins-epoch-differs", "envelope", envelope(18, dispatch(pn=pins(epoch=3))), "Inconsistent"),
        ("zero-capability-id", "envelope", envelope(18, dispatch(cap_id=bytes(16))), "BadId"),
        # SEAM-08 0.10 (INV-RPC-37, CT-RPC-53 (a)): the PUT generation is exactly 16 bytes and not all zeros; absent is
        # also the decodable 0.9 form of a put target (no field 4), refused the same way
        ("dispatch-put-no-generation", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, generation=b"")))), "BadId"),
        ("dispatch-put-generation-zero", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, generation=bytes(16))))), "BadId"),
        ("dispatch-put-generation-15", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, generation=bytes([0x5A] * 15))))), "BadId"),
        ("dispatch-put-generation-17", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, generation=bytes([0x5A] * 17))))), "BadId"),
        # S4.7 folder ACL slice B: the oneof expected_head (fields 9/10). A pinned generation is exactly 16 bytes and not
        # all zeros (BadId, as field 4); "no version" is only true (a false member names nothing: Inconsistent)
        ("dispatch-put-pin-generation", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("gen", bytes([0x7E] * 16)))))), "ok"),
        ("dispatch-put-pin-none", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("none", True))))), "ok"),
        ("dispatch-put-pin-generation-empty", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("gen", b""))))), "BadId"),
        ("dispatch-put-pin-generation-zero", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("gen", bytes(16)))))), "BadId"),
        ("dispatch-put-pin-generation-15", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("gen", bytes([0x7E] * 15)))))), "BadId"),
        ("dispatch-put-pin-none-false", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("none", False))))), "Inconsistent"),
        # ... and CompleteTarget's (fields 7/8), the same rules
        ("dispatch-complete-no-pin", "envelope", envelope(18, dispatch(tgt=target(5, complete_target()))), "ok"),
        ("dispatch-complete-pin-generation", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("gen", bytes([0x7E] * 16)))))), "ok"),
        ("dispatch-complete-pin-none", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("none", True))))), "ok"),
        ("dispatch-complete-pin-generation-empty", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("gen", b""))))), "BadId"),
        ("dispatch-complete-pin-generation-zero", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("gen", bytes(16)))))), "BadId"),
        ("dispatch-complete-pin-generation-17", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("gen", bytes([0x7E] * 17)))))), "BadId"),
        ("dispatch-complete-pin-none-false", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(pin=("none", False))))), "Inconsistent"),
        # S3 If-None-Match (bit 26): PutTarget field 11 and CompleteTarget field 9 set, alone and beside a pin
        ("dispatch-put-if-none-match", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, inm=True)))), "ok"),
        ("dispatch-put-if-none-match-pinned", "envelope",
         envelope(18, dispatch(tgt=target(2, put_target(declared=0, pin=("none", True), inm=True)))), "ok"),
        ("dispatch-complete-if-none-match", "envelope",
         envelope(18, dispatch(tgt=target(5, complete_target(inm=True)))), "ok"),
        # SEAM-08 0.14 (§3.28 "The policy guard set"): 1-32 pairs, at most 33668 bytes, kinds 0x0001-0x0006, exactly
        # one canonical SEAM-02 set. Absent reads as empty (proto3), so "missing" and "empty" are one case.
        ("dispatch-guards-one", "envelope", envelope(18, dispatch(guards=guard_set([(gk_ns(0), 1)]))), "ok"),
        ("dispatch-guards-32-max-bytes", "envelope", envelope(18, dispatch(guards=max_guards())), "ok"),
        ("dispatch-guards-missing", "envelope", envelope(18, dispatch(guards=b"")), "Length"),
        ("dispatch-guards-count-0", "envelope", envelope(18, dispatch(guards=guard_set([]))), "Length"),
        ("dispatch-guards-33-pairs", "envelope",
         envelope(18, dispatch(guards=guard_set([(gk_bucket(bytes([0x40 + i] * 16)), 1) for i in range(33)]))),
         "Length"),
        ("dispatch-guards-33669-bytes", "envelope", envelope(18, dispatch(guards=max_guards() + b"\x00")), "Length"),
        # revision 2: the count (a 4-byte big-endian u32) is bounded before the strict decode, so a declared 1025 over
        # a body holding one NsPolicy pair is Length, never the decoder's Malformed
        ("dispatch-guards-count-1025", "envelope",
         envelope(18, dispatch(guards=struct.pack(">I", 1025) + gk_ns(0) + struct.pack(">Q", 1))), "Length"),
        # the "Absent" entry: OD-AUZ-28 (b) never binds one, so it can only arrive as a generation-0 pair
        ("dispatch-guards-generation-0", "envelope",
         envelope(18, dispatch(guards=guard_set(OWNER_PAIRS[:-1] + [(gk_tenant_mirror(), 0)]))), "Malformed"),
        ("dispatch-guards-unsorted", "envelope",
         envelope(18, dispatch(guards=guard_set(list(reversed(OWNER_PAIRS)), sort=False))), "Malformed"),
        # one key with two generations: the two pairs differ, so only the one-generation-per-key rule refuses it
        ("dispatch-guards-duplicate-key", "envelope",
         envelope(18, dispatch(guards=guard_set(OWNER_PAIRS + [(gk_ns(3), 2)]))), "Malformed"),
        ("dispatch-guards-variant-000b", "envelope",
         envelope(18, dispatch(guards=guard_set(OWNER_PAIRS + [(gk(0x000B), 1)]))), "Malformed"),
        ("dispatch-guards-trailing-byte", "envelope", envelope(18, dispatch(guards=OWNER_GUARDS + b"\x00")),
         "Malformed"),
        ("dispatch-guards-folder-1025", "envelope",
         envelope(18, dispatch(guards=guard_set([(gk_ns(0), 1), (gk_folder(BUCKET, b"p" * 1025), 1)]))), "Malformed"),
        # the administrative-domain kinds 0x0007 SystemMirror and 0x000A System decode, and are refused by kind
        ("dispatch-guards-kind-0007", "envelope",
         envelope(18, dispatch(guards=guard_set(OWNER_PAIRS + [(gk(0x0007), 1)]))), "BadCode"),
        ("dispatch-guards-kind-000a", "envelope",
         envelope(18, dispatch(guards=guard_set(OWNER_PAIRS + [(gk(0x000A), 1)]))), "BadCode"),
        # --- responses: decode and re-encode only (no validator: the status rules are the session's)
        ("response-credit-grant", "response", response(0, body_tag=16, body=credit_grant()), "-"),
        ("response-completed-committed", "response",
         response(0, body_tag=17, body=completed(1, committed_outcome(), required=True, persisted=bytes([0xA1] * 8))),
         "-"),
        ("response-reconcile-fenced", "response", response(0, body_tag=18, body=ld(2, b"")), "-"),
        ("response-declined-overload", "response",
         response(1, error=error_status(0x08000001, 30, 4, 1, b"rpc.declined_overload")), "-"),
        ("response-release-ok-empty", "response", response(0), "-"),
        # --- stream events and bodies: verdicts of the matching validator under the fixed context
        ("accepted-put", "accepted-put", accepted(True), "ok"),
        ("accepted-read", "accepted-read", accepted(False), "ok"),
        ("accepted-put-token-other-ns", "accepted-put", accepted(True, tok=token(ns=bytes([0x23] * 16))),
         "NamespaceMismatch"),
        ("accepted-read-commit-id", "accepted-read", accepted(False, commit=COMMIT), "Unexpected"),
        ("accepted-put-duplicate-window", "accepted-put", accepted(True, windows=[grant_entry(0), grant_entry(0)]),
         "Inconsistent"),
        ("event-window-grant", "event", event(2, rep_m(1, [grant_entry(8), grant_entry((1 << 32) - 1)])), "ok"),
        ("event-window-posted", "event", event(3, window_posted(7, (1 << 40) + 4096, 1 << 20, 0xFFFFFFFF)), "ok"),
        ("event-window-posted-crc-zero", "event", event(3, window_posted(0, 0, 1, 0)), "ok"),
        ("event-window-posted-over-window", "event", event(3, window_posted(0, 0, (1 << 20) + 1, 1)), "Length"),
        ("event-window-released", "event", event(4, u(1, 7)), "ok"),
        ("event-stream-end", "event", event(5, u(1, (1 << 36) + 5)), "ok"),
        ("event-stream-end-empty", "event", event(5, b""), "ok"),
        ("event-unknown-variant", "event", event(6, b""), "Missing"),
        ("permit-binding-ok", "permit-binding", permit(), "ok"),
        # --- 0.6 permit MAC (§3.28): verdicts of validate_permit under the session key above
        ("permit-signed-ok", "permit", permit(), "ok"),
        ("permit-mac-input", "permit-mac-input", ok_mac_input(), "-"),
        ("permit-alg-0", "permit", permit(alg=0), "PermitAuthUnsupported"),
        ("permit-alg-2", "permit", permit(alg=2), "PermitAuthUnsupported"),
        ("permit-reordered-field", "permit", permit(swap_ids=True), "PermitTagInvalid"),
        ("permit-moved-checksum", "permit", permit(checks=list(reversed(CHECKSUMS))), "PermitTagInvalid"),
        ("permit-key-generation-plus-1", "permit", permit(key_gen=PERMIT_KEY_GEN + 1), "PermitKeyUnknown"),
        ("permit-label-without-nul", "permit", permit(label=MAC_LABEL[:-1]), "PermitTagInvalid"),
        ("permit-tag-bit-flipped", "permit",
         permit(tag=flip_bit(hmac.new(PERMIT_KEY, ok_mac_input(), hashlib.sha256).digest())), "PermitTagInvalid"),
        ("permit-other-session-key", "permit", permit(key=bytes([0x4C] * 16)), "PermitTagInvalid"),
        ("permit-unknown-key-ref", "permit", permit(key_ref=bytes([0x6C] * 16)), "PermitKeyUnknown"),
        ("permit-key-ref-15", "permit", permit(key_ref=bytes([0x6B] * 15)), "PermitAuthMalformed"),
        ("permit-key-generation-0", "permit", permit(key_gen=0), "PermitAuthMalformed"),
        ("permit-tag-31-bytes", "permit", permit(tag=bytes([0x77] * 31)), "PermitAuthMalformed"),
        ("permit-other-commit", "permit-binding", permit(commit=bytes([0xC1] * 16)), "PermitBinding"),
        ("permit-stale-execution", "permit-binding", permit(egen=EXEC_GEN - 1), "PermitBinding"),
        ("permit-length-not-stream-end", "permit-binding", permit(actual=6), "PermitBinding"),
        ("permit-other-namespace", "permit-binding", permit(ns=bytes([0x23] * 16)), "NamespaceMismatch"),
        ("permit-unknown-validated-bit", "permit-binding", permit(validated=1 << 5), "BadCode"),
        ("completed-put", "completed-put", completed(1, committed_outcome(), required=True, persisted=b"\xA1" * 8), "ok"),
        ("completed-put-audit-missing", "completed-put", completed(1, committed_outcome(), required=True), "Missing"),
        ("completed-read", "completed-read", completed(2, u(1, (1 << 33) + 1) + u(2, True)), "ok"),
        ("completed-read-committed", "completed-read", completed(1, committed_outcome()), "BodyMismatch"),
        ("reconcile-committed", "reconcile-fence", ld(1, committed_outcome(version=b"1" + b"0" * 26)), "ok"),
        ("reconcile-fenced", "reconcile-fence", ld(2, b""), "ok"),
        ("reconcile-pending-after-fence", "reconcile-fence", ld(3, b""), "Inconsistent"),
        ("reconcile-pending-no-fence", "reconcile-nofence", ld(3, b""), "ok"),
        ("credit-grant", "credit-grant", credit_grant(), "ok"),
        ("credit-grant-zero-ttl", "credit-grant", credit_grant(ttl=0), "Zero"),
        ("cancel-client-abort", "cancel", cancel(1, detail="client closed"), "ok"),
        ("cancel-transport-zero-reason", "cancel", cancel(6, transport_reason=0, fence=(1 << 33) + 1), "ok"),
        ("cancel-transport-without-reason", "cancel", cancel(6), "Inconsistent"),
        ("cancel-unknown-reason", "cancel", cancel(99), "ok"),
        # S1.14 task 3 (pilot): CreateTenantPrincipal, TargetIdentity field 10, its Dispatch op the 2-byte
        # S3OperationId 55, answered by Outcome field 6 PrincipalDone
        ("dispatch-principal-create", "envelope",
         envelope(18, dispatch(tgt=principal_target(), op=PRINCIPAL_OP, ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-principal-op-0", "envelope",
         envelope(18, dispatch(tgt=principal_target(0), op=PRINCIPAL_OP, ctx=P_CTX, cap=P_CAP)), "BadCode"),
        ("dispatch-principal-normalized-op", "envelope",
         envelope(18, dispatch(tgt=principal_target(), op=bytes([0xC3, 0x28]) + bytes(4), ctx=P_CTX, cap=P_CAP)),
         "Inconsistent"),
        ("completed-principal", "completed-principal", completed(6, principal_done()), "ok"),
        ("completed-principal-secret-29", "completed-principal",
         completed(6, principal_done(secret=bytes([0x5E] * 29))), "Length"),
        ("completed-principal-akid-lowercase", "completed-principal",
         completed(6, principal_done(akid=b"NXabcdefghijklmnop27")), "Inconsistent"),
        ("completed-principal-zero-principal", "completed-principal",
         completed(6, principal_done(principal=bytes(16))), "BadId"),
        ("completed-principal-as-put", "completed-put", completed(6, principal_done()), "BodyMismatch"),
        # S4.7 (pilot): Put/Get/Delete/ListIdentityMappings, TargetIdentity field 12, the Dispatch op the 2-byte
        # S3OperationId 65-68, answered by Outcome field 10 IdentityMappingDone
        ("dispatch-identity-put", "envelope",
         envelope(18, dispatch(tgt=identity_target(), op=IDM_OP[1], ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-identity-get", "envelope",
         envelope(18, dispatch(tgt=identity_target(2, sid=b""), op=IDM_OP[2], ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-identity-list", "envelope",
         envelope(18, dispatch(tgt=identity_target(4, kind=0, subject=b"", sid=b"", max_keys=256), op=IDM_OP[4],
                               ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-identity-put-as-get-op", "envelope",
         envelope(18, dispatch(tgt=identity_target(), op=IDM_OP[2], ctx=P_CTX, cap=P_CAP)), "Inconsistent"),
        ("dispatch-identity-put-sid-short", "envelope",
         envelope(18, dispatch(tgt=identity_target(sid=SID_544[:12]), op=IDM_OP[1], ctx=P_CTX, cap=P_CAP)),
         "Inconsistent"),
        ("dispatch-identity-get-with-sid", "envelope",
         envelope(18, dispatch(tgt=identity_target(2), op=IDM_OP[2], ctx=P_CTX, cap=P_CAP)), "Unexpected"),
        ("dispatch-identity-list-257", "envelope",
         envelope(18, dispatch(tgt=identity_target(4, kind=0, subject=b"", sid=b"", max_keys=257), op=IDM_OP[4],
                               ctx=P_CTX, cap=P_CAP)), "BadCode"),
        ("dispatch-identity-op-0", "envelope",
         envelope(18, dispatch(tgt=identity_target(0), op=IDM_OP[1], ctx=P_CTX, cap=P_CAP)), "BadCode"),
        ("completed-identity-put", "completed-identity", completed(10, identity_done([identity_entry()])), "ok"),
        ("completed-identity-list", "completed-identity",
         completed(10, identity_done([identity_entry(), identity_entry(kind=2)], truncated=True, commit=b"")), "ok"),
        ("completed-identity-generation-0", "completed-identity",
         completed(10, identity_done([identity_entry(generation=0)])), "Zero"),
        ("completed-identity-sid-revision-2", "completed-identity",
         completed(10, identity_done([identity_entry(sid=bytes([2]) + SID_544[1:])])), "Inconsistent"),
        ("completed-identity-as-principal", "completed-principal",
         completed(10, identity_done([identity_entry()])), "BodyMismatch"),
        # S4.7 WP-D3-07 (pilot): Put/Get/DeleteFolderSecurity, TargetIdentity field 13, the Dispatch op the 2-byte
        # S3OperationId 69-71, answered by Outcome field 11 FolderSecurityDone
        ("dispatch-folder-put", "envelope",
         envelope(18, dispatch(tgt=folder_target(), op=FS_OP[1], ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-folder-get", "envelope",
         envelope(18, dispatch(tgt=folder_target(2, descriptor=b""), op=FS_OP[2], ctx=P_CTX, cap=P_CAP)), "ok"),
        ("dispatch-folder-delete", "envelope",
         envelope(18, dispatch(tgt=folder_target(3, prefix=b"a", descriptor=b""), op=FS_OP[3], ctx=P_CTX,
                               cap=P_CAP)), "ok"),
        ("dispatch-folder-put-as-get-op", "envelope",
         envelope(18, dispatch(tgt=folder_target(), op=FS_OP[2], ctx=P_CTX, cap=P_CAP)), "Inconsistent"),
        ("dispatch-folder-put-no-descriptor", "envelope",
         envelope(18, dispatch(tgt=folder_target(descriptor=b""), op=FS_OP[1], ctx=P_CTX, cap=P_CAP)), "Length"),
        ("dispatch-folder-get-with-descriptor", "envelope",
         envelope(18, dispatch(tgt=folder_target(2), op=FS_OP[2], ctx=P_CTX, cap=P_CAP)), "Unexpected"),
        ("dispatch-folder-prefix-empty", "envelope",
         envelope(18, dispatch(tgt=folder_target(2, prefix=b"", descriptor=b""), op=FS_OP[2], ctx=P_CTX, cap=P_CAP)),
         "Length"),
        ("dispatch-folder-op-0", "envelope",
         envelope(18, dispatch(tgt=folder_target(0), op=FS_OP[1], ctx=P_CTX, cap=P_CAP)), "BadCode"),
        ("completed-folder-get", "completed-folder",
         completed(11, folder_done(descriptor=FS_SD, dg=2, gg=3, commit=b"")), "ok"),
        ("completed-folder-delete", "completed-folder", completed(11, folder_done(dg=0, gg=0)), "ok"),
        ("completed-folder-guard-0", "completed-folder", completed(11, folder_done(gg=0)), "Inconsistent"),
        ("completed-folder-as-identity", "completed-identity", completed(11, folder_done()), "BodyMismatch"),
        # S4.6 Object Lock slice 2 (SEAM-08 co-owner ruling, lane nv-stx-8c, 10 November 2026): BucketTarget
        # (TargetIdentity field 9) field 8 `object_lock_enabled`, a CREATE-only flag (feature bit 23); `document` on a
        # CREATE stays refused (the withdrawn [1] overload); the Dispatch's op is the 2-byte S3OperationId
        ("dispatch-bucket-create", "envelope",
         envelope(18, dispatch(tgt=bucket_target(1, name=b"photos"), op=BUCKET_OP_CREATE)), "ok"),
        ("dispatch-bucket-create-lock-enabled", "envelope",
         envelope(18, dispatch(tgt=bucket_target(1, name=b"photos", lock=True), op=BUCKET_OP_CREATE)), "ok"),
        ("dispatch-bucket-create-document-1", "envelope",
         envelope(18, dispatch(tgt=bucket_target(1, name=b"photos", document=b"\x01"), op=BUCKET_OP_CREATE)),
         "Unexpected"),
        ("dispatch-bucket-delete-lock-enabled", "envelope",
         envelope(18, dispatch(tgt=bucket_target(2, bucket=BUCKET, lock=True), op=BUCKET_OP_DELETE)), "Unexpected"),
        ("dispatch-bucket-get-lock-config-lock-enabled", "envelope",
         envelope(18, dispatch(tgt=bucket_target(11, bucket=BUCKET, lock=True), op=struct.pack(">H", 41))),
         "Unexpected"),
        # S4.25: BucketTarget field 9 `grant_delete`, a CREATE_GRANT-only flag (the grant also names
        # nvstx:mutation.delete); the Dispatch's op is S3OperationId 56 (CreateDestinationGrant), 3 (DeleteBucket)
        ("dispatch-bucket-create-grant-delete", "envelope",
         envelope(18, dispatch(tgt=bucket_target(6, bucket=BUCKET, release=bytes([0xD1] * 32), grant_delete=True),
                               op=struct.pack(">H", 56))), "ok"),
        ("dispatch-bucket-delete-grant-delete", "envelope",
         envelope(18, dispatch(tgt=bucket_target(2, bucket=BUCKET, grant_delete=True), op=BUCKET_OP_DELETE)),
         "Unexpected"),
    ]
    c += meta_cases()
    return c


# --- SEAM-08 0.7 META bodies (§3.20, §3.28): SEAM-03's own golden bodies, read from its fixture file, embedded as the
# envelope members (wire-identical to the messages). An `ok:<name>` verdict names the SEAM-03 case whose bytes the
# carried body must equal byte for byte.
MD_CASES = "schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex"


def md_case(name):
    """The hex body of SEAM-03 golden case `name` (blocks: '# name:', '# op:', '# expect:', then hex lines)."""
    with open(MD_CASES, encoding="utf-8") as f:  # its comment header holds a non-ASCII section sign
        lines = f.read().split("\n")
    out, inside = [], False
    for line in lines:
        if line.startswith("# name: "):
            if inside:
                break
            inside = line[len("# name: "):] == name
            continue
        if inside and line and not line.startswith("#"):
            out.append(line.strip())
        elif inside and not line and out:
            break
    if not out:
        raise ValueError(f"SEAM-03 case {name} not found")
    return bytes.fromhex("".join(out))


PS = 1 << 15  # feature bit 15 meta.policy-state


def meta_cases():
    rr, lc, rp = md_case("resolve-read"), md_case("lookup-credential"), md_case("read-policy-state")
    lrp, ca, psa = md_case("lb-read-plan"), md_case("credential-answer-restricted"), md_case("policy-state-answer")
    with_ps = feature_set(FEATURES | PS)
    err = error_status(0x0E000025, 7, 1, 1, b"auz.service_not_assigned")
    return [
        # --- META request envelopes: verdicts of meta::validate_meta_envelope, negotiated {0, 1, 5, 15}
        ("meta-resolve-read", "meta-envelope", envelope(20, rr, service=2, method=1), "ok:resolve-read"),
        ("meta-lookup-credential", "meta-envelope", envelope(21, lc, service=2, method=4), "ok:lookup-credential"),
        ("meta-read-policy-state", "meta-envelope", envelope(22, rp, service=2, method=8, required=with_ps),
         "ok:read-policy-state"),
        ("meta-read-policy-state-not-required", "meta-envelope", envelope(22, rp, service=2, method=8),
         "RequiredFeatureUnknown"),
        ("meta-method-2", "meta-envelope", envelope(20, rr, service=2, method=2), "MethodUnsupported"),
        ("meta-method-9", "meta-envelope", envelope(20, rr, service=2, method=9), "MethodUnsupported"),
        ("meta-exec-envelope", "meta-envelope", envelope(18, dispatch()), "MethodUnsupported"),
        ("meta-body-mismatch", "meta-envelope", envelope(20, rr, service=2, method=4), "BodyMismatch"),
        ("meta-no-body", "meta-envelope", envelope(20, None, service=2, method=1), "Missing"),
        ("meta-commit-id", "meta-envelope",
         envelope(21, lc, service=2, method=4, ids=request_ids(commit=COMMIT)), "Unexpected"),
        ("meta-lookup-credential-513", "meta-envelope", envelope(21, bytes([0x0A]) * 513, service=2, method=4),
         "Length"),
        ("meta-budget-0", "meta-envelope", envelope(21, lc, service=2, method=4, budget=0), "Zero"),
        # The same META envelope given to EXEC's validator is refused there.
        ("meta-to-exec-validator", "envelope", envelope(21, lc, service=2, method=4), "MethodUnsupported"),
        # Without bit 15 negotiated (the base session {0, 1, 5}), method 8 is refused before its body.
        ("meta-read-policy-state-not-negotiated", "meta-envelope-base",
         envelope(22, rp, service=2, method=8, required=with_ps), "RequiredFeatureUnknown"),
        # --- META responses: verdicts of meta::take_response_body for the method in the message name
        ("meta-response-lb-read-plan", "meta-response-1", response(0, body_tag=19, body=lrp), "ok:lb-read-plan"),
        ("meta-response-credential-answer", "meta-response-4", response(0, body_tag=20, body=ca),
         "ok:credential-answer-restricted"),
        ("meta-response-policy-state-answer", "meta-response-8", response(0, body_tag=21, body=psa),
         "ok:policy-state-answer"),
        ("meta-response-other-method", "meta-response-1", response(0, body_tag=20, body=ca), "BodyMismatch"),
        ("meta-response-error-with-body", "meta-response-4", response(4, error=err, body_tag=20, body=ca),
         "Unexpected"),
        ("meta-response-error", "meta-response-4", response(4, error=err), "Inconsistent"),
        ("meta-response-empty-body", "meta-response-4", response(0, body_tag=20, body=b""), "Length"),
        ("meta-response-credential-16385", "meta-response-4", response(0, body_tag=20, body=bytes([1]) * 16385),
         "Length"),
    ]


def render():
    out = ["# name\tmessage\tbody\tverdict"]
    for name, message, body, verdict in cases():
        out.append(f"{name}\t{message}\t{body.hex()}\t{verdict}")
    return "\n".join(out) + "\n"


def main(argv):
    # A bare `--check`, or a path starting with `-`, is a usage error: it must never write a file named after a flag.
    if len(argv) == 3 and argv[1] == "--check" and not argv[2].startswith("-"):
        with open(argv[2], encoding="utf-8") as f:
            if f.read() != render():
                print("cases.tsv differs from the reference", file=sys.stderr)
                return 1
        print(f"ok: {len(cases())} cases")
        return 0
    if len(argv) != 2 or argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], "w", encoding="utf-8") as f:
        f.write(render())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
