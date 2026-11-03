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


def capability_binding(op):
    out = u16(0x0201) + u16(1)                                   # SEAM-02 0.22 CapabilityBinding v1
    out += ident(1) + ident(2) + ident(3)                        # BucketScope: tenant, namespace, bucket
    key = b"photos/cat.jpg"
    out += u16(len(key)) + key                                   # ObjectKey
    out += ident(4)                                              # InternalGenerationId
    out += u64(0) + u64(1024)                                    # ByteRange
    out += u16(op)                                               # OperationCode
    out += service_instance_ref(5, ROLE_STORAGE)                 # worker
    out += u8(0)                                                 # fence: None
    out += u64(3)                                                # provider_profile
    out += u8(0)                                                 # binding: None
    out += u64(9)                                                # policy
    return out


def token(kind, ops, op):
    device = device_context_digest(ident(5), ident(6), bytes([7]) * 32)
    header = u16(0x1401) + u16(1)
    header += u8(1) + u8(kind) + u16(0)                          # version, kind, flags
    header += ident(99) + u8(0)                                  # capability_id, parent: None
    header += instance_ref(41, 1)                                # issuer
    header += instance_ref(40, 3) + device                       # holder: instance, device context digest
    header += u32(KEY_ID) + u64(0) + u32(30000)                  # session_key_id, issued_at_ms, ttl_ms
    body = u16(0x1402) + u16(1)
    body += capability_binding(op)
    body += ident(8)                                             # principal
    body += bytes([0x11]) * 16                                   # guard_digest (as supplied by the minter)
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
