#!/usr/bin/env python3
"""Independent reference for SEAM-14 0.12 CT-AUZ-62: the scoped-capability token (§3.15), its device context digest
and the §3.12 guard digest. Written from the seam text (SEAM-14 §3.15, §3.12; SEAM-02 §3.16, §3.16a) with its own
big-endian writer and Python's hashlib/hmac, not from the Rust code.

Token = DM-CBE(CapHeader, 0x1401 v1) || DM-CBE(CapBody, 0x1402 v1) || HMAC-SHA256(key, "NXCAP1" || header || body).
The key below is a PUBLISHED TEST VECTOR ONLY.

Lines: <name>=<hex>. Run: python3 -I tools/fixture-ref/capability_token_ref.py [--print | --check]
"""

import hashlib
import hmac
import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-kernel", "tests",
                   "vectors", "capability-token-v1.txt")


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def ident(n):
    return bytes(15) + bytes([n])


ROLE_STORAGE = 3
KEY_ID = 77
KEY = bytes([0x5A]) * 32
OPS = {"READ": 1 << 0, "STAGE": 1 << 1, "PUBLISH": 1 << 2}


def device_context_digest(node, device_admission, spki_sha256):
    return hashlib.sha256(b"nvstx-cap-device-v1" + node + device_admission + spki_sha256).digest()[:16]


def guard_set(pairs):
    # SEAM-02 §3.16 set: 4-byte count, then entries sorted by their own DM-CBE bytes
    entries = sorted(pairs)
    return u32(len(entries)) + b"".join(entries)


def ns_policy_pair(stripe, generation):
    return u16(0x0001) + u16(stripe) + u64(generation)          # PolicyGuardKey::NsPolicy, then the generation


def bucket_policy_pair(bucket, generation):
    return u16(0x0002) + bucket + u64(generation)               # PolicyGuardKey::BucketPolicy, then the generation


def guard_digest(set_bytes):
    return hashlib.sha256(set_bytes).digest()[:16]


def instance_ref(n, generation):
    return ident(n) + u64(generation)


def service_instance_ref(node_n, role):
    return ident(node_n) + u16(role)


def capability_binding(op, range_end=1024, fence=None):
    out = u16(0x0201) + u16(1)                                   # SEAM-02 0.22 CapabilityBinding v1
    out += ident(1) + ident(2) + ident(3)                        # BucketScope: tenant, namespace, bucket
    key = b"photos/cat.jpg"
    out += u16(len(key)) + key                                   # ObjectKey
    out += ident(4)                                              # InternalGenerationId
    out += u64(0) + u64(range_end)                               # ByteRange [0, range_end)
    out += u16(op)                                               # OperationCode
    out += service_instance_ref(5, ROLE_STORAGE)                 # worker
    if fence is None:
        out += u8(0)                                             # fence: None
    else:
        out += u8(1) + u64(fence)                                # fence: Some(FencingCounter), SEAM-02 §3.16 option
    out += u64(3)                                                # provider_profile
    out += u8(0)                                                 # binding: None
    out += u64(9)                                                # policy
    return out


BUCKET_ADMIN = 1 << 8                                            # CapOps bit 8 (bucket ops PR2b)


def bucket_admin_binding(op, name=None, bucket=None, namespace=2, policy=9, principal=False, identity=False,
                         folder=False):
    # BucketAdminBinding v1, SEAM-14 block struct 0x1403: scope, target, operation, worker, policy
    out = u16(0x1403) + u16(1)
    out += ident(1) + ident(namespace)                           # NamespaceScope: tenant, namespace
    if folder:
        out += u8(5)                                             # target FolderSecurity (S4.7, WP-D3-07), no payload
    elif identity:
        out += u8(4)                                             # target IdentityAdmin (S4.7), no payload
    elif principal:
        out += u8(3)                                             # target CreatePrincipal (S1.14 task 3), no payload
    elif name is not None:
        out += u8(1) + u16(len(name)) + name                     # target Create { name }, bytes16
    else:
        out += u8(2) + bucket                                    # target Delete { bucket }
    out += u16(op)                                               # OperationCode
    out += service_instance_ref(5, ROLE_STORAGE)                 # worker
    out += u64(policy)                                           # policy
    return out


def header_bytes(kind):
    device = device_context_digest(ident(5), ident(6), bytes([7]) * 32)
    header = u16(0x1401) + u16(1)
    header += u8(1) + u8(kind) + u16(0)                          # version, kind, flags
    header += ident(99) + u8(0)                                  # capability_id, parent: None
    header += instance_ref(41, 1)                                # issuer
    header += instance_ref(40, 3) + device                       # holder: instance, device context digest
    header += u32(KEY_ID) + u64(0) + u32(30000)                  # session_key_id, issued_at_ms, ttl_ms
    return header


def bucket_token(binding, guard=bytes([0x11]) * 16, kind=13, ops=BUCKET_ADMIN, io_flag=0):
    header = header_bytes(kind)
    body = u16(0x1402) + u16(1)
    body += binding
    body += ident(8)                                             # principal
    body += guard                                                # guard_digest
    body += ident(10) + u64(2) + service_instance_ref(5, ROLE_STORAGE)   # AdmissionRef
    body += u32(ops)
    body += u8(io_flag)                                          # io: None
    body += u32(0)                                               # ExtensionContext: no entries
    tag = hmac.new(KEY, b"NXCAP1" + header + body, hashlib.sha256).digest()
    return header + body + tag


def token(kind, ops, op, guard=bytes([0x11]) * 16, range_end=1024, fence=None):
    device = device_context_digest(ident(5), ident(6), bytes([7]) * 32)
    header = u16(0x1401) + u16(1)
    header += u8(1) + u8(kind) + u16(0)                          # version, kind, flags
    header += ident(99) + u8(0)                                  # capability_id, parent: None
    header += instance_ref(41, 1)                                # issuer
    header += instance_ref(40, 3) + device                       # holder: instance, device context digest
    header += u32(KEY_ID) + u64(0) + u32(30000)                  # session_key_id, issued_at_ms, ttl_ms
    body = u16(0x1402) + u16(1)
    body += capability_binding(op, range_end, fence)
    body += ident(8)                                             # principal
    body += guard                                                # guard_digest (as supplied by the minter)
    body += ident(10) + u64(2) + service_instance_ref(5, ROLE_STORAGE)   # AdmissionRef
    body += u32(ops)
    body += u8(0)                                                # io: None
    body += u32(0)                                               # ExtensionContext: no entries
    tag = hmac.new(KEY, b"NXCAP1" + header + body, hashlib.sha256).digest()
    return header + body + tag


def render():
    pairs = [ns_policy_pair(7, 5), bucket_policy_pair(ident(3), 2)]
    lines = [
        "# SEAM-14 0.12 CT-AUZ-62 vectors, written by tools/fixture-ref/capability_token_ref.py (independent of the code).",
        "device-context-digest=" + device_context_digest(ident(5), ident(6), bytes([7]) * 32).hex(),
        "guard-digest-empty=" + guard_digest(guard_set([])).hex(),
        "guard-digest-two=" + guard_digest(guard_set(pairs)).hex(),
        "token-put-stage=" + token(2, OPS["STAGE"] | OPS["PUBLISH"], 20).hex(),
        "token-get-read=" + token(1, OPS["READ"], 21).hex(),
        # SEAM-14 §3.15 "Issuer", CT-AUZ-68: what the kernel's `issue` must produce from a kernel-minted context in
        # namespace 2 (tenant 1, bucket 3, key photos/cat.jpg, principal 8, policy generation 9) for the holder above,
        # with the two-key guard set's real digest. The PUT context holds a writer fence (counter 7) and the caller's
        # write generation 4; the GET context is resolved to generation 4 and asks for [0, 512) of an authorized
        # [0, 1024).
        "token-kcap-put-stage-fenced=" + token(2, OPS["STAGE"] | OPS["PUBLISH"], 20,
                                               guard=guard_digest(guard_set(pairs)), fence=7).hex(),
        "token-kcap-get-read-ranged=" + token(1, OPS["READ"], 21,
                                              guard=guard_digest(guard_set(pairs)), range_end=512).hex(),
        # Bucket ops PR2b, kind 13 BucketAdmin: CreateBucket (op 2) of "new-bucket" in namespace 2 for the holder above.
        # The DENY twins differ in exactly one field: another name, namespace, operation or policy generation inside
        # the MACed binding; an object kind's ops (READ) on kind 13; an io field present; and kind 1 carrying a bucket
        # binding (which `verify` and `verify_bucket_admin` must both refuse).
        "token-bucket-create=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket")).hex(),
        "token-bucket-create-ns-other=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket",
                                                                            namespace=12)).hex(),
        "token-bucket-create-ops-read=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket"),
                                                       ops=OPS["READ"]).hex(),
        "token-bucket-create-io=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket"), io_flag=1).hex(),
        "token-bucket-create-as-kind1=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket"), kind=1,
                                                       ops=OPS["READ"]).hex(),
        "token-kcap-bucket-create=" + bucket_token(bucket_admin_binding(2, name=b"new-bucket"),
                                                   guard=guard_digest(guard_set([ns_policy_pair(7, 5)]))).hex(),
        # Bucket ops PR2c: DeleteBucket (op 3) of bucket 3 in namespace 2, issued from a context naming that bucket,
        # over the two-key guard set (the bucket decision's NsPolicy and BucketPolicy pairs)
        "token-kcap-bucket-delete=" + bucket_token(bucket_admin_binding(3, bucket=ident(3)),
                                                   guard=guard_digest(guard_set(pairs))).hex(),
        # S1.14 task 3: CreateTenantPrincipal (op 55) in namespace 2, target CreatePrincipal (tag 3, no payload),
        # issued from a namespace context over CreateBucket's one-key guard set
        "token-kcap-principal-create=" + bucket_token(bucket_admin_binding(55, principal=True),
                                                      guard=guard_digest(guard_set([ns_policy_pair(7, 5)]))).hex(),
        # S4.7 (WP-D3-07 task 2): the four identity-mapping operations (65 put, 66 get, 67 delete, 68 list) in
        # namespace 2, target IdentityAdmin (tag 4, no payload), issued from a namespace context over the same guard set
    ] + [
        f"token-kcap-identity-{name}=" + bucket_token(bucket_admin_binding(op, identity=True),
                                                      guard=guard_digest(guard_set([ns_policy_pair(7, 5)]))).hex()
        for name, op in (("put", 65), ("get", 66), ("delete", 67), ("list", 68))
    ] + [
        # S4.7 (WP-D3-07): the three folder-security operations (69 put, 70 get, 71 delete) in namespace 2, target
        # FolderSecurity (tag 5, no payload), issued from a namespace context over the same guard set
        f"token-kcap-folder-{name}=" + bucket_token(bucket_admin_binding(op, folder=True),
                                                    guard=guard_digest(guard_set([ns_policy_pair(7, 5)]))).hex()
        for name, op in (("put", 69), ("get", 70), ("delete", 71))
    ]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: capability_token_ref.py --print | --check", file=sys.stderr)
        return 2
    text = render()
    if argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    with open(OUT, encoding="utf-8") as f:
        have = f.read()
    if have != text:
        print(f"MISMATCH: {OUT} differs from the reference", file=sys.stderr)
        return 1
    print(f"ok: {OUT} reproduced ({text.count('=')} vectors)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
