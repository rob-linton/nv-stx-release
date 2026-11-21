#!/usr/bin/env python3
"""Independent reference for D36 D9-1 (Dispatch admission in nv-stx-storage): the scoped-capability tokens the storage
admission tests present. nv-stx-storage cannot mint (SEAM-01 [mint] "*/mint" = kernel; SEAM-02 `CapabilityBinding::new`
is kernel-only), so its tests take their tokens from this file, written from the seam text (SEAM-14 §3.15 token and
device context digest; SEAM-02 §3.13 `CapabilityBinding`, §3.16 / §3.16a DM-CBE) with its own big-endian writer and
Python's hashlib/hmac, not from the Rust code.

Token = DM-CBE(CapHeader, 0x1401 v1) || DM-CBE(CapBody, 0x1402 v1) || HMAC-SHA256(key, "NXCAP1" || header || body).
The session key below is a PUBLISHED TEST VECTOR ONLY (the same one CT-AUZ-62's reference uses).

The fixture (the Rust test in services/nv-stx-storage/src/exec/tests.rs builds its claims and live authority from the
same values):
  tenant 01, namespaces A = 02 and B = 03, bucket 14 in both, key "k", internal generation 30 (gen2: 31);
  range [0, 1024) (range-wide: [0, 2048)); operation 21 (op-other: 22; PUT stage: 20);
  worker = ServiceInstanceRef(node 05, Storage = 3) (worker-other: node 06); provider profile 3; no binding;
  policy 4 (policy-other: 5); no fence; capability_id 63 (cap2: 64); issuer InstanceRef(29, gen 1);
  holder InstanceRef(28, gen 3) with device_context_digest(node 05, device admission 06, spki_sha256 07*32);
  session_key_id 77, issued_at_ms 0, ttl_ms 30000; principal 08 (principal-other: 09); guard digest 11*16;
  holder admission AdmissionRef(0A, gen 2, ServiceInstanceRef(node 05, Storage)). An ID "nn" is 15 zero bytes then nn.

Lines: <name>=<hex>. Run: python3 -I tools/fixture-ref/d91_dispatch_admission_ref.py [--print | --check]
"""

import hashlib
import hmac
import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "services", "nv-stx-storage", "tests",
                   "vectors", "dispatch-admission-v1.txt")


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


ROLE_STORAGE = 3                      # SEAM-02 §3.7 ServiceRole::Storage
KEY_ID = 77
KEY = bytes([0x5A]) * 32              # published test vector only
OPS = {"READ": 1 << 0, "STAGE": 1 << 1, "PUBLISH": 1 << 2, "DELETE": 1 << 5, "TAG": 1 << 9, "LEGAL_HOLD": 1 << 11,
       "RETENTION": 1 << 12, "RETENTION_BYPASS": 1 << 13}  # bits 12-13: S4.6 Object Lock slice 2
KIND = {"ObjectRead": 1, "ObjectStage": 2, "ObjectPublish": 3, "ObjectDelete": 5, "ObjectMetadata": 14}

TENANT, NS_A, NS_B, BUCKET = ident(0x01), ident(0x02), ident(0x03), ident(0x14)
OBJECT_KEY = b"k"
GEN, GEN2 = ident(0x30), ident(0x31)
OP_GET, OP_OTHER, OP_PUT, OP_DELETE = 21, 22, 20, 23
# SEAM-07 §3.9 CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload (pilot multipart)
OP_CREATE_MPU, OP_UPLOAD_PART, OP_COMPLETE_MPU, OP_ABORT_MPU = 30, 31, 33, 34
# SEAM-07 §3.9 PutObjectTagging, DeleteObjectTagging (S4.6 tagging slice 2)
OP_PUT_TAGGING, OP_DELETE_TAGGING = 27, 28
OP_PUT_LEGAL_HOLD, OP_GET_LEGAL_HOLD = 44, 45  # S4.6 Object Lock slice 1
OP_PUT_RETENTION, OP_GET_RETENTION = 42, 43  # S4.6 Object Lock slice 2
WORKER_NODE, WORKER_OTHER_NODE = ident(0x05), ident(0x06)
POLICY, POLICY_OTHER = 4, 5
CAP_ID, CAP_ID2 = ident(0x63), ident(0x64)
PRINCIPAL, PRINCIPAL_OTHER = ident(0x08), ident(0x09)


def device_context_digest(node, device_admission, spki_sha256):
    # SEAM-14 §3.15 (0.12): SHA-256("nvstx-cap-device-v1" || node_id || device AdmissionId || spki_sha256)[:16]
    return hashlib.sha256(b"nvstx-cap-device-v1" + node + device_admission + spki_sha256).digest()[:16]


DEVICE = device_context_digest(WORKER_NODE, ident(0x06), bytes([7]) * 32)


def instance_ref(n, generation):
    return ident(n) + u64(generation)                            # SEAM-02 InstanceRef: id, then generation (u64)


def service_instance_ref(node, role):
    return node + u16(role)                                      # SEAM-02 ServiceInstanceRef: node, then role (u16)


def capability_binding(ns, generation, rng, op, worker_node, policy):
    out = u16(0x0201) + u16(1)                                   # SEAM-02 0.22 CapabilityBinding v1
    out += TENANT + ns + BUCKET                                  # BucketScope: tenant, namespace, bucket
    out += u16(len(OBJECT_KEY)) + OBJECT_KEY                     # ObjectKey: u16 length, raw bytes
    out += generation                                            # InternalGenerationId
    out += u64(rng[0]) + u64(rng[1])                             # ByteRange: start, end_exclusive
    out += u16(op)                                               # OperationCode
    out += service_instance_ref(worker_node, ROLE_STORAGE)       # worker
    out += u8(0)                                                 # fence: None
    out += u64(3)                                                # provider_profile
    out += u8(0)                                                 # binding: None
    out += u64(policy)                                           # policy
    return out


def io_fields(fp, version=1):
    # S4.6 slice 3: SEAM-05 IoCapabilityFields, DM-CBE struct 0x0501 (SEAM-02 §3.16a registry), one field
    # lock_token_fp: Option<[u8; 32]> = presence byte, then 32 raw bytes when present
    out = u16(0x0501) + u16(version)
    return out + (u8(0) if fp is None else u8(1) + fp)


# S4.6 slice 3: the holder's 210-byte lock token as PutTarget.lock_token carries it (opaque to admission, which only
# fingerprints it: SEAM-06 lock_token_fp = SHA-256 over the token bytes) and another one
PUT_LOCK_TOKEN = bytes(i % 251 for i in range(210))
PUT_LOCK_TOKEN_OTHER = bytes((i + 1) % 251 for i in range(210))
PUT_LOCK_FP = hashlib.sha256(PUT_LOCK_TOKEN).digest()


def token(kind="ObjectRead", ops=OPS["READ"], ns=NS_A, cap_id=CAP_ID, generation=GEN, rng=(0, 1024), op=OP_GET,
          worker_node=WORKER_NODE, policy=POLICY, principal=PRINCIPAL, ttl=30000, io=None):
    header = u16(0x1401) + u16(1)
    header += u8(1) + u8(KIND[kind]) + u16(0)                    # version, kind, flags (not renewable)
    header += cap_id + u8(0)                                     # capability_id, parent: None
    header += instance_ref(0x29, 1)                              # issuer (the lb kernel)
    header += instance_ref(0x28, 3) + DEVICE                     # holder: instance, device context digest
    header += u32(KEY_ID) + u64(0) + u32(ttl)                    # session_key_id, issued_at_ms, ttl_ms
    body = u16(0x1402) + u16(1)
    body += capability_binding(ns, generation, rng, op, worker_node, policy)
    body += principal                                            # principal
    body += bytes([0x11]) * 16                                   # guard digest
    body += ident(0x0A) + u64(2) + service_instance_ref(WORKER_NODE, ROLE_STORAGE)   # holder AdmissionRef
    body += u32(ops)
    if io is None:
        body += u8(0)                                            # io: None
    else:
        body += u8(1) + u16(len(io)) + io                        # io: Some, bytes16
    body += u32(0)                                               # ExtensionContext: no entries
    tag = hmac.new(KEY, b"NXCAP1" + header + body, hashlib.sha256).digest()
    return header + body + tag


OP_CREATE_BUCKET = 2                                            # SEAM-07 §3.9 CreateBucket
OP_DELETE_BUCKET = 3                                             # SEAM-07 §3.9 DeleteBucket (PR2c)
BUCKET_OTHER = ident(0x15)
BUCKET_ADMIN_OPS = 1 << 8                                        # CapOps bit 8 (bucket ops PR2b)
BUCKET_NAME = b"new-bucket"


OP_CREATE_PRINCIPAL = 55                                         # S1.14 task 3 (pilot): CreateTenantPrincipal
OP_PUT_IDENTITY_MAPPING, OP_LIST_IDENTITY_MAPPINGS = 65, 68      # S4.7 (pilot): two of the identity-mapping operations
OP_PUT_FOLDER_SECURITY, OP_GET_FOLDER_SECURITY = 69, 70          # S4.7 (WP-D3-07): two of the folder-security operations


def bucket_token(ns=NS_A, name=BUCKET_NAME, op=OP_CREATE_BUCKET, principal=PRINCIPAL, policy=POLICY, bucket=None,
                 create_principal=False, identity=False, folder=False):
    # Bucket ops PR2b: a kind 13 BucketAdmin token; its body binds BucketAdminBinding v1 (SEAM-14 block 0x1403):
    # NamespaceScope, target Create { name } (tag 1, bytes16) or, with `bucket` (PR2c), Delete { bucket } (tag 2,
    # BucketId), operation, worker, policy
    header = u16(0x1401) + u16(1)
    header += u8(1) + u8(13) + u16(0)                            # version, kind 13, flags
    header += CAP_ID + u8(0)                                     # capability_id, parent: None
    header += instance_ref(0x29, 1)                              # issuer (the lb kernel)
    header += instance_ref(0x28, 3) + DEVICE                     # holder: instance, device context digest
    header += u32(KEY_ID) + u64(0) + u32(30000)                  # session_key_id, issued_at_ms, ttl_ms
    binding = u16(0x1403) + u16(1) + TENANT + ns
    if identity:
        binding += u8(4)                                         # S4.7: target IdentityAdmin (no payload)
    elif folder:
        binding += u8(5)                                         # S4.7 (WP-D3-07): target FolderSecurity (no payload)
    elif create_principal:
        binding += u8(3)                                         # S1.14 task 3: target CreatePrincipal (no payload)
    elif bucket is None:
        binding += u8(1) + u16(len(name)) + name
    else:
        binding += u8(2) + bucket
    binding += u16(op) + service_instance_ref(WORKER_NODE, ROLE_STORAGE) + u64(policy)
    body = u16(0x1402) + u16(1) + binding
    body += principal
    body += bytes([0x11]) * 16                                   # guard digest
    body += ident(0x0A) + u64(2) + service_instance_ref(WORKER_NODE, ROLE_STORAGE)   # holder AdmissionRef
    body += u32(BUCKET_ADMIN_OPS)
    body += u8(0)                                                # io: None
    body += u32(0)                                               # ExtensionContext: no entries
    tag = hmac.new(KEY, b"NXCAP1" + header + body, hashlib.sha256).digest()
    return header + body + tag


def render():
    lines = [
        "# D36 D9-1 dispatch admission vectors, written by tools/fixture-ref/d91_dispatch_admission_ref.py "
        "(independent of the code).",
        "device-context-digest=" + DEVICE.hex(),
        "token-get-a=" + token().hex(),
        "token-get-b=" + token(ns=NS_B).hex(),
        "token-put-stage-a=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT).hex(),
        # the lb's 5 s object-token TTL (DATA_TOKEN_TTL_MS; SeenTable rate fix, 7 Nov 2026)
        "token-put-stage-a-ttl5s=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                            ttl=5000).hex(),
        "token-get-a-cap2=" + token(cap_id=CAP_ID2).hex(),
        "token-get-a-gen2=" + token(generation=GEN2).hex(),
        "token-get-a-worker-other=" + token(worker_node=WORKER_OTHER_NODE).hex(),
        "token-get-a-principal-other=" + token(principal=PRINCIPAL_OTHER).hex(),
        "token-get-a-range-wide=" + token(rng=(0, 2048)).hex(),
        "token-get-a-op-other=" + token(op=OP_OTHER).hex(),
        "token-get-a-policy-other=" + token(policy=POLICY_OTHER).hex(),
        # D9-3a (plan D36-D9-3 §13.1): namespace B's PUT token, presented in envelope A
        "token-put-stage-b=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                     ns=NS_B).hex(),
        # PILOT (XO ruling R2): namespace A's DELETE token for the resolved generation GEN
        "token-delete-a=" + token(kind="ObjectDelete", ops=OPS["DELETE"], op=OP_DELETE).hex(),
        # PILOT multipart: namespace A's stage tokens for UploadPart, Create and Abort, each bound to its own operation
        "token-part-stage-a=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                      op=OP_UPLOAD_PART).hex(),
        "token-create-stage-a=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                        op=OP_CREATE_MPU).hex(),
        "token-abort-stage-a=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                       op=OP_ABORT_MPU).hex(),
        # PILOT multipart S2: namespace A's Complete token, kind ObjectPublish with ops exactly PUBLISH (SEAM-14 §3.15
        # CapOps table), for CompleteTarget.generation GEN; and the same operation on an ObjectStage token (STAGE|PUBLISH,
        # which verify admits for PUBLISH), which storage must refuse by its kind
        "token-complete-publish-a=" + token(kind="ObjectPublish", ops=OPS["PUBLISH"], op=OP_COMPLETE_MPU).hex(),
        "token-complete-stage-a=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                          op=OP_COMPLETE_MPU).hex(),
        # Bucket ops PR2b: namespace A's (and B's) CreateBucket token for "new-bucket", and A's for principal 09
        "token-bucket-create-a=" + bucket_token().hex(),
        "token-bucket-create-b=" + bucket_token(ns=NS_B).hex(),
        "token-bucket-create-a-principal-other=" + bucket_token(principal=PRINCIPAL_OTHER).hex(),
        # Bucket ops PR2c: A's (and B's) DeleteBucket token for bucket 0x14; A's for bucket 0x15 and A's CreateBucket
        # token for another name (each presented against a target naming 0x14 / "new-bucket": the binding mismatch)
        "token-bucket-delete-a=" + bucket_token(op=OP_DELETE_BUCKET, bucket=BUCKET).hex(),
        "token-bucket-delete-b=" + bucket_token(ns=NS_B, op=OP_DELETE_BUCKET, bucket=BUCKET).hex(),
        "token-bucket-delete-a-other-bucket=" + bucket_token(op=OP_DELETE_BUCKET, bucket=BUCKET_OTHER).hex(),
        "token-bucket-create-a-other-name=" + bucket_token(name=b"other-bucket").hex(),
        # S1.14 task 3 (pilot): A's (and B's) CreateTenantPrincipal token, A's for principal 09
        "token-principal-create-a=" + bucket_token(op=OP_CREATE_PRINCIPAL, create_principal=True).hex(),
        "token-principal-create-b=" + bucket_token(ns=NS_B, op=OP_CREATE_PRINCIPAL, create_principal=True).hex(),
        "token-principal-create-a-principal-other="
        + bucket_token(op=OP_CREATE_PRINCIPAL, create_principal=True, principal=PRINCIPAL_OTHER).hex(),
        # S4.7 (pilot): A's (and B's) PutIdentityMapping token and A's ListIdentityMappings token, target IdentityAdmin
        "token-identity-put-a=" + bucket_token(op=OP_PUT_IDENTITY_MAPPING, identity=True).hex(),
        "token-identity-put-b=" + bucket_token(ns=NS_B, op=OP_PUT_IDENTITY_MAPPING, identity=True).hex(),
        "token-identity-list-a=" + bucket_token(op=OP_LIST_IDENTITY_MAPPINGS, identity=True).hex(),
        # S4.7 (WP-D3-07): A's (and B's) PutFolderSecurity token and A's GetFolderSecurity token, target FolderSecurity
        "token-folder-put-a=" + bucket_token(op=OP_PUT_FOLDER_SECURITY, folder=True).hex(),
        "token-folder-put-b=" + bucket_token(ns=NS_B, op=OP_PUT_FOLDER_SECURITY, folder=True).hex(),
        "token-folder-get-a=" + bucket_token(op=OP_GET_FOLDER_SECURITY, folder=True).hex(),
        # B3 (SEAM-02 §3.13): A's ObjectRead GET of the current version, unresolved (all-zero generation), range
        # [0, 2^64 - 1); and an ObjectDelete token carrying the same zero generation (S6.23 D2-3: the blind DELETE's
        # withdraw-only token; every other non-ObjectRead decoder refuses it)
        "token-get-a-unresolved=" + token(generation=bytes(16), rng=(0, 2**64 - 1)).hex(),
        "token-delete-a-unresolved=" + token(kind="ObjectDelete", ops=OPS["DELETE"], op=OP_DELETE,
                                             generation=bytes(16)).hex(),
        # S4.6 tagging slice 2: A's (and B's) ObjectMetadata tokens, ops exactly TAG, for GEN, one per operation
        "token-tag-put-a=" + token(kind="ObjectMetadata", ops=OPS["TAG"], op=OP_PUT_TAGGING).hex(),
        "token-tag-put-b=" + token(kind="ObjectMetadata", ops=OPS["TAG"], op=OP_PUT_TAGGING, ns=NS_B).hex(),
        "token-tag-delete-a=" + token(kind="ObjectMetadata", ops=OPS["TAG"], op=OP_DELETE_TAGGING).hex(),
        # S4.6 Object Lock slice 1: PutObjectLegalHold (kind 14, exactly LEGAL_HOLD) and GetObjectLegalHold (ObjectRead)
        "token-hold-put-a=" + token(kind="ObjectMetadata", ops=OPS["LEGAL_HOLD"], op=OP_PUT_LEGAL_HOLD).hex(),
        "token-hold-get-a=" + token(op=OP_GET_LEGAL_HOLD).hex(),
        # S4.6 Object Lock slice 2: PutObjectRetention (kind 14, RETENTION, or RETENTION | RETENTION_BYPASS) and
        # GetObjectRetention (ObjectRead)
        "token-ret-put-a=" + token(kind="ObjectMetadata", ops=OPS["RETENTION"], op=OP_PUT_RETENTION).hex(),
        "token-ret-bypass-a=" + token(kind="ObjectMetadata", ops=OPS["RETENTION"] | OPS["RETENTION_BYPASS"],
                                      op=OP_PUT_RETENTION).hex(),
        "token-ret-get-a=" + token(op=OP_GET_RETENTION).hex(),
        # S4.6 slice 3: the holder's lock token (and another), and A's PUT tokens whose io names its fingerprint, names
        # none, or is malformed (version 2; one trailing byte)
        "put-lock-token=" + PUT_LOCK_TOKEN.hex(),
        "put-lock-token-other=" + PUT_LOCK_TOKEN_OTHER.hex(),
        "token-put-stage-a-io-fp=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                           io=io_fields(PUT_LOCK_FP)).hex(),
        "token-put-stage-a-io-none=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                             io=io_fields(None)).hex(),
        "token-put-stage-a-io-v2=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                           io=io_fields(PUT_LOCK_FP, version=2)).hex(),
        "token-put-stage-a-io-trailing=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"], op=OP_PUT,
                                                 io=io_fields(PUT_LOCK_FP) + u8(0)).hex(),
        # S5.12 step 2b: A's multipart Create, UploadPart (ObjectStage) and Complete (ObjectPublish) tokens whose io names
        # the holder's lock-token fingerprint, as the PUT's (SEAM-08 UploadTarget 7, PartTarget 8, CompleteTarget 10)
        "token-create-stage-a-io-fp=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                              op=OP_CREATE_MPU, io=io_fields(PUT_LOCK_FP)).hex(),
        "token-part-stage-a-io-fp=" + token(kind="ObjectStage", ops=OPS["STAGE"] | OPS["PUBLISH"],
                                            op=OP_UPLOAD_PART, io=io_fields(PUT_LOCK_FP)).hex(),
        "token-complete-publish-a-io-fp=" + token(kind="ObjectPublish", ops=OPS["PUBLISH"], op=OP_COMPLETE_MPU,
                                                  io=io_fields(PUT_LOCK_FP)).hex(),
    ]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: d91_dispatch_admission_ref.py --print | --check", file=sys.stderr)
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
