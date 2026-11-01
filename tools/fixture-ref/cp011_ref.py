#!/usr/bin/env python3
"""Independent reference for CP-011 AES-256-GCM record vectors (D35 item 3; SEAM-16 §3.32 interchangeable records).

Built from the seam text alone, with Python `cryptography` (OpenSSL backend) and the standard library, never with
aws-lc-rs or any nv-stx code, so the Rust software engine and the future DOCA engine are both checked against an
oracle that shares no implementation with either:

- the AAD is SEAM-04 §3.11 (`SEAM-04-persistence-format.md` "AAD = ..."), little-endian (SEAM-04 §3.1), with the
  PROFILE_CONTEXT (0x0001) and KEY_CONTEXT (0x0002) TLVs as the IN_AAD TLVs of an encrypted data-chunk record, each
  contributing `type u16 || length u32 || value`;
- the payload is the ciphertext without the tag (SEAM-04 `stored_length`: "for AES-GCM equals ciphertext without
  tag"), and the tag travels in the AEAD_PARAMS (0x0003) value `nonce[12] tag[16] reserved[4]` (reserved zero);
- AES-256-GCM, 96-bit nonce, 128-bit tag (SEAM-04 0x0003 row; SEAM-10 INV-FFI-25).

Keys, nonces and plaintexts are derived from SHA-256 of fixed labels, so the file is reproducible. These are test
values only: a real DEK and nonce come fresh from the OS generator for every record (SEAM-15 §3.8).

  cp011_ref.py            write schemas/records/fixtures/ext/cp-011/aes-256-gcm-records.v1.txt
  cp011_ref.py --check    re-derive every vector and compare with the committed file (exit 1 on any difference)
"""

import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "schemas", "records", "fixtures", "ext", "cp-011", "aes-256-gcm-records.v1.txt")

AAD_LABEL = b"NVSTX-AAD-v1"
AAD_FIXED_LEN = 110  # 12 + 3*2 + 4*16 + 2*8 + 6*2, counted from the SEAM-04 §3.11 field list
ENCRYPTION_AES_256_GCM = 0x0202
COMPRESSION_NONE = 0x0101
CHUNKING_FIXED_SIZE = 0x0302
TLV_PROFILE_CONTEXT = 0x0001
TLV_KEY_CONTEXT = 0x0002
RECORD_KIND_DATA_CHUNK = 1


def h(label, n):
    """n deterministic bytes from a label (SHA-256 counter mode)."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode() + struct.pack("<I", i)).digest()
        i += 1
    return out[:n]


def profile_context(case):
    # profile_id[16] profile_version u64 trust_class u16 reserved u16 reserved u32 policy_generation u64 (40 B)
    v = h(case + "/profile_id", 16) + struct.pack("<QHHIQ", 7, 1, 0, 0, 3)
    assert len(v) == 40
    return v


def key_context(case):
    # envelope_version u16 key_purpose u16 reserved u32 key_provider_id[16] bucket_encryption_profile_id[16] (40 B)
    v = struct.pack("<HHI", 1, 1, 0) + h(case + "/key_provider_id", 16) + h(case + "/bep_id", 16)
    assert len(v) == 40
    return v


def aad_for(case, length):
    fixed = (
        AAD_LABEL
        + struct.pack("<HHH", 1, 1, RECORD_KIND_DATA_CHUNK)  # header_format_version, representation_version, kind
        + h(case + "/tenant", 16)
        + h(case + "/namespace", 16)
        + h(case + "/security_domain", 16)
        + h(case + "/record_id", 16)
        + struct.pack("<QQ", length, length)  # logical_length, stored_length (no compression: equal)
        + struct.pack("<HHHHHH", CHUNKING_FIXED_SIZE, 1, COMPRESSION_NONE, 1, ENCRYPTION_AES_256_GCM, 1)
    )
    assert len(fixed) == AAD_FIXED_LEN, len(fixed)
    tlvs = b""
    for t, v in ((TLV_PROFILE_CONTEXT, profile_context(case)), (TLV_KEY_CONTEXT, key_context(case))):
        tlvs += struct.pack("<HI", t, len(v)) + v
    return fixed + tlvs


# (case, plaintext length, raw AAD length or None for a SEAM-04 record AAD)
CASES = [
    ("one-byte", 1, None),
    ("one-block", 16, None),
    ("odd-length", 1000, None),
    ("page", 4096, None),
    ("aad-at-engine-limit", 64, 1024),  # an engine-level vector at the shared 1024-byte AAD bound (SEAM-10 max_aad_len)
]


def vectors():
    out = []
    for case, n, raw_aad in CASES:
        key = h(case + "/key", 32)
        nonce = h(case + "/nonce", 12)
        pt = h(case + "/plaintext", n)
        aad = h(case + "/aad", raw_aad) if raw_aad is not None else aad_for(case, n)
        sealed = AESGCM(key).encrypt(nonce, pt, aad)
        ct, tag = sealed[:-16], sealed[-16:]
        assert len(ct) == len(pt)
        assert AESGCM(key).decrypt(nonce, ct + tag, aad) == pt
        out.append(
            [
                ("case", case),
                ("key", key.hex()),
                ("nonce", nonce.hex()),
                ("aad", aad.hex()),
                ("plaintext", pt.hex()),
                ("ciphertext", ct.hex()),
                ("tag", tag.hex()),
                ("aead_params", (nonce + tag + b"\x00" * 4).hex()),
            ]
        )
    return out


HEADER = """# CP-011 AES-256-GCM record vectors v1 (SEAM-16 §3.32 interchangeable records; D35 item 3).
# Written by tools/fixture-ref/cp011_ref.py from the seam text with Python `cryptography` (OpenSSL); never edited by
# hand. Every engine (software on aws-lc-rs, DOCA when qualified) must reproduce `ciphertext` and `aead_params` from
# (key, nonce, aad, plaintext) and open them back to `plaintext`. `aad` is SEAM-04 §3.11 for an encrypted data-chunk
# record (110 fixed bytes + PROFILE_CONTEXT + KEY_CONTEXT), except the case named aad-at-engine-limit, whose 1024-byte
# AAD is raw bytes at the shared engine bound. Test values only: real DEKs and nonces are fresh per record.
"""


def render(vs):
    blocks = ["\n".join(f"{k} = {v}" for k, v in block) for block in vs]
    return HEADER + "\n" + "\n\n".join(blocks) + "\n"


def main():
    text = render(vectors())
    if sys.argv[1:] == ["--check"]:
        with open(OUT) as f:
            committed = f.read()
        if committed != text:
            print("cp011_ref: committed vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"cp011_ref: {len(CASES)} vectors match")
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        f.write(text)
    print(f"cp011_ref: wrote {len(CASES)} vectors to {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
