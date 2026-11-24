#!/usr/bin/env python3
"""Independent reference for S6.21 3f(i) B's sealed OBJECT_META (SEAM-15 owner condition 1, C6 goldens).

Built from the rulings' text alone, with the Python standard library (`hmac`, `hashlib`) for HKDF-SHA256 (RFC 5869) and
Python `cryptography` (OpenSSL) for AES-256-GCM, never with aws-lc-rs or any nv-stx code:

- K_meta = HKDF-SHA256(ikm = the record's DEK, salt = "nvstx-object-meta-seal-v1",
  info = KEY_CONTEXT value (40 B) || record_id (16 B)), 32 bytes, an AES-256-GCM key;
- the OBJECT_META_SEALED (0x000C) value is nonce[12] || ciphertext || tag[16], AES-256-GCM under K_meta;
- its AAD is the SEAM-04 §3.11 record AAD of the record's header (110 fixed bytes, then `type u16 || length u32 ||
  value` of each IN_AAD TLV in header order: PROFILE_CONTEXT 0x0001 and KEY_CONTEXT 0x0002 here), then the TLV type
  0x000C (u16 LE), then the KEY_CONTEXT value.

Every key, DEK and nonce here is a synthetic pattern (repeated bytes or a byte ramp), never a real key: a real DEK
comes from the KMS and a real nonce fresh from the OS generator for every record.

  object_meta_seal_ref.py            write schemas/records/fixtures/ext/cp-011/object-meta-sealed.v1.txt
  object_meta_seal_ref.py --check    re-derive every vector and compare with the committed file (exit 1 on a difference)
"""

import hashlib
import hmac
import os
import struct
import sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # HKDF-only goldens then; the Rust tests round-trip the seal through the codec itself
    AESGCM = None

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "schemas", "records", "fixtures", "ext", "cp-011", "object-meta-sealed.v1.txt")

SALT = b"nvstx-object-meta-seal-v1"
AAD_LABEL = b"NVSTX-AAD-v1"
AAD_FIXED_LEN = 110  # 12 + 3*2 + 4*16 + 2*8 + 6*2, counted from the SEAM-04 §3.11 field list
TLV_PROFILE_CONTEXT = 0x0001
TLV_KEY_CONTEXT = 0x0002
TLV_OBJECT_META_SEALED = 0x000C
RECORD_KIND_DATA_CHUNK = 1
CHUNKING_RAW_FRAMING = 0x0301
COMPRESSION_NONE = 0x0101
ENCRYPTION_AES_256_GCM = 0x0202


def hkdf_sha256(ikm, salt, info, n):
    """RFC 5869 HKDF-Extract then HKDF-Expand with HMAC-SHA256."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:n]


def key_context(provider_byte):
    # envelope_version u16 = 1, key_purpose u16 = 1 (object-record), reserved u32 = 0, key_provider_id[16], bep_id[16]
    v = struct.pack("<HHI", 1, 1, 0) + bytes([provider_byte]) * 16 + b"\xbe" * 16
    assert len(v) == 40
    return v


def profile_context():
    # profile_id[16] profile_version u64 trust_class u16 reserved u16 reserved u32 policy_generation u64 (40 B)
    v = b"\x55" * 16 + struct.pack("<QHHIQ", 7, 1, 0, 0, 3)
    assert len(v) == 40
    return v


# The header of the full-TLV vector (the fields the record AAD reads), as hex where they are IDs.
HEADER = {
    "tenant": b"\x11" * 16,
    "namespace": b"\x22" * 16,
    "security_domain": b"\x44" * 16,
    "record_id": b"\x66" * 16,
    "logical_length": 4096,
    "stored_length": 4096,
}


def record_aad(hdr, kc):
    fixed = (
        AAD_LABEL
        + struct.pack("<HHH", 1, 1, RECORD_KIND_DATA_CHUNK)  # header_format_version, representation_version, kind
        + hdr["tenant"]
        + hdr["namespace"]
        + hdr["security_domain"]
        + hdr["record_id"]
        + struct.pack("<QQ", hdr["logical_length"], hdr["stored_length"])
        + struct.pack("<HHHHHH", CHUNKING_RAW_FRAMING, 1, COMPRESSION_NONE, 1, ENCRYPTION_AES_256_GCM, 1)
    )
    assert len(fixed) == AAD_FIXED_LEN, len(fixed)
    tlvs = b""
    for t, v in ((TLV_PROFILE_CONTEXT, profile_context()), (TLV_KEY_CONTEXT, kc)):
        tlvs += struct.pack("<HI", t, len(v)) + v
    return fixed + tlvs


def ramp(start, n):
    return bytes((start + i) & 0xFF for i in range(n))


def plaintext(n):
    """n deterministic test bytes (SHA-256 counter mode over a label)."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"object-meta-sealed/plaintext" + struct.pack("<I", i)).digest()
        i += 1
    return out[:n]


# (case, DEK, KEY_CONTEXT provider byte, record_id): each later case changes exactly one input of the first
KDF_CASES = [
    ("pattern-dek", b"\x11" * 32, 0x4B, b"\x66" * 16),
    ("ramp-dek", ramp(0, 32), 0x4B, b"\x66" * 16),
    ("other-record", b"\x11" * 32, 0x4B, b"\x67" * 16),
    ("other-key-context", b"\x11" * 32, 0x4C, b"\x66" * 16),
]


def vectors():
    out = []
    for case, dek, provider, rid in KDF_CASES:
        kc = key_context(provider)
        k_meta = hkdf_sha256(dek, SALT, kc + rid, 32)
        out.append(
            [
                ("case", case),
                ("dek", dek.hex()),
                ("key_context", kc.hex()),
                ("record_id", rid.hex()),
                ("k_meta", k_meta.hex()),
            ]
        )
    # one full sealed TLV value under the first case's K_meta
    kc = key_context(0x4B)
    k_meta = hkdf_sha256(b"\x11" * 32, SALT, kc + HEADER["record_id"], 32)
    nonce = ramp(0x30, 12)
    pt = plaintext(300)
    aad = record_aad(HEADER, kc) + struct.pack("<H", TLV_OBJECT_META_SEALED) + kc
    block = [
        ("case", "sealed-tlv"),
        ("dek", (b"\x11" * 32).hex()),
        ("key_context", kc.hex()),
        ("profile_context", profile_context().hex()),
        ("tenant", HEADER["tenant"].hex()),
        ("namespace", HEADER["namespace"].hex()),
        ("security_domain", HEADER["security_domain"].hex()),
        ("record_id", HEADER["record_id"].hex()),
        ("logical_length", str(HEADER["logical_length"])),
        ("stored_length", str(HEADER["stored_length"])),
        ("k_meta", k_meta.hex()),
        ("nonce", nonce.hex()),
        ("aad", aad.hex()),
        ("plaintext", pt.hex()),
    ]
    if AESGCM is not None:
        sealed = AESGCM(k_meta).encrypt(nonce, pt, aad)
        assert AESGCM(k_meta).decrypt(nonce, sealed, aad) == pt
        block.append(("value", (nonce + sealed).hex()))
    out.append(block)
    return out


DOC = """# S6.21 3f(i) B sealed OBJECT_META vectors v1 (SEAM-15 owner condition 1, C6 goldens).
# Written by tools/fixture-ref/object_meta_seal_ref.py from the rulings' text with the Python standard library (HKDF)
# and `cryptography` (OpenSSL, AES-256-GCM); never edited by hand. Each `k_meta` is HKDF-SHA256(dek,
# "nvstx-object-meta-seal-v1", key_context || record_id). The sealed-tlv case's `value` (absent when `cryptography`
# was not installed) is nonce || AES-256-GCM(k_meta, nonce, aad, plaintext), its `aad` the SEAM-04 §3.11 record AAD
# of the header named by its fields (PROFILE_CONTEXT then KEY_CONTEXT in the AAD) || 0x000C (LE) || key_context.
# Synthetic patterns only, never a real key.
"""


def render(vs):
    blocks = ["\n".join(f"{k} = {v}" for k, v in block) for block in vs]
    return DOC + "\n" + "\n\n".join(blocks) + "\n"


def main():
    text = render(vectors())
    if sys.argv[1:] == ["--check"]:
        with open(OUT) as f:
            committed = f.read()
        if committed != text:
            print("object_meta_seal_ref: committed vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"object_meta_seal_ref: {len(KDF_CASES) + 1} vectors match")
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        f.write(text)
    print(f"object_meta_seal_ref: wrote {len(KDF_CASES) + 1} vectors to {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
