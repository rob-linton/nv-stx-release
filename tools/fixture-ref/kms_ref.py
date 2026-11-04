#!/usr/bin/env python3
"""Independent reference vectors for nv-stx-kms-core (WP-M0-16 task 2a; SEAM-22 §3.6, CT-KMS-05, CT-KMS-14).

Written from the SEAM-22 §3.6 text and FIPS 197, not from the Rust code. Emits:

  crates/nv-stx-kms-core/tests/vectors/kms-kwp-ctx-v1.txt   NXK1 contexts, kms-kwp-ctx-v1 wraps, commitments
  crates/nv-stx-kms-core/tests/vectors/shamir-gf256-v1.txt   shamir-gf256-v1 shares (OD-KMS-26 default field)

Cryptography: HKDF-SHA-384 and AES-256-KWP (NIST SP 800-38F) from Python `cryptography` (OpenSSL-backed; workstation
tooling only, never a Rust dependency); HMAC-SHA-256 from the standard library. Shamir over GF(2^8) with the AES
polynomial 0x11B (FIPS 197 §4.2, `xtime`) is implemented here.

Every input is a fixed test value derived from SHA-256 of a label: these are published test vectors, not keys or
shares of any deployment. Run: python3 -I tools/fixture-ref/kms_ref.py [--check]
"""

import hashlib
import hmac
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors")
MAGIC = b"NXK1"


def h(label):
    return hashlib.sha256(label.encode()).digest()


def ctx(kind, *parts):
    return MAGIC + struct.pack(">H", kind) + b"".join(parts)


# Field values (the Rust in-module test uses the same documented values).
A, T, N = b"\xa1" * 16, b"\xb2" * 16, b"\xc3" * 16
HIER, KEYID, DOM, KEK, WKID = b"\xd4" * 16, b"\xe5" * 16, b"\xf6" * 16, b"\x17" * 16, b"\x28" * 16
BKID, MEMB, NODE = b"\x39" * 16, b"\x4a" * 16, b"\x5b" * 16
SKH = hashlib.sha256(b"kms_ref storage key").digest()
Z = b"\x00" * 16
u16 = lambda v: struct.pack(">H", v)
u32 = lambda v: struct.pack(">I", v)
u64 = lambda v: struct.pack(">Q", v)

# SEAM-22 §3.6 field lists, transcribed in order.
CONTEXTS = [
    # EscrowContext: authority_id, authority_epoch u32, secret_kind u16, tenant_id, namespace_id,
    # recovery_generation u64, secret_generation u64 (SekGeneration zero-extended for kind 1, else 8 zero bytes).
    # Authority-scoped secrets (SEK, canary) carry zero tenant and namespace.
    ("escrow-sek", ctx(0x0101, A, u32(7), u16(1), Z, Z, u64(3), u64(5)), 76),
    ("escrow-nsk", ctx(0x0101, A, u32(7), u16(2), T, N, u64(3), u64(0)), 76),
    ("escrow-canary", ctx(0x0101, A, u32(7), u16(3), Z, Z, u64(3), u64(0)), 76),
    # SealContext: authority_id, tenant_id, namespace_id, hierarchy_id, key_class u16, key_id, key_version u64,
    # recovery_generation u64.
    ("seal", ctx(0x0201, A, T, N, HIER, u16(4), KEYID, u64(9), u64(3)), 104),
    # KekWrapContext: authority_id, tenant_id, namespace_id, security_domain_id, purpose u16, kek_key_id,
    # kek_version u64, nrk_version u64.
    ("kek-wrap", ctx(0x0301, A, T, N, DOM, u16(0x0102), KEK, u64(11), u64(2)), 104),
    # WorkingKeyWrapContext: authority_id, tenant_id, namespace_id, security_domain_id, purpose u16, working_key_id,
    # working_version u64, kek_key_id, kek_version u64.
    ("working-key-wrap", ctx(0x0302, A, T, N, DOM, u16(0x0102), WKID, u64(13), KEK, u64(11)), 120),
    # StoreValueContext: authority_id, family u8, reserved u8 (0), storage_key_sha256[32], record_struct_code u16,
    # record_schema_version u16 (60 B, SEAM-22 OD-KMS-25 closed (a)).
    ("store-value", ctx(0x0401, A, bytes([0x15, 0]), SKH, u16(0x2205), u16(1)), 60),
    # BackupSectionContext: authority_id, backup_id, section_kind u16, tenant_id, namespace_id, recovery_generation u64.
    ("backup-section", ctx(0x0501, A, BKID, u16(2), T, N, u64(3)), 80),
    # SealedBundleContext (0x0601; Rust name neutral since SEAM-22 0.14, the case label and bytes unchanged):
    # authority_id, member_id, node_id, recovery_generation u64, sek_generation u32.
    ("tpm-bundle", ctx(0x0601, A, MEMB, NODE, u64(3), u32(5)), 66),
]

STORE_SALT = bytes(range(16))
STORE_NONCE = bytes(range(0xA0, 0xAC))


def store_gcm_v1_seal(sek, gen, context, plaintext, salt, nonce):
    # SEAM-22 §3.6: k = HKDF-SHA-384(ikm = SEK of generation gen, salt, info = StoreValueContext, 32);
    # AES-256-GCM with AAD = StoreValueContext; 0x01 || gen u32 || salt || nonce || ct || tag.
    k = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=context).derive(sek)
    return bytes([1]) + u32(gen) + salt + nonce + AESGCM(k).encrypt(nonce, plaintext, context)


def kwp_ctx_v1_wrap(wrapping_key, context, key):
    kprime = HKDF(algorithm=hashes.SHA384(), length=32, salt=b"NVSTX-KMS-WRAP-v1", info=context).derive(wrapping_key)
    return aes_key_wrap_with_padding(kprime, key)


def commitment(secret, context):
    return hmac.new(secret, b"nvstx-kms-commit-v1" + context, hashlib.sha256).digest()


def xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def gmul(a, b):
    # FIPS 197 §4.2.1: repeated xtime and xor.
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = xtime(a)
        b >>= 1
    return p


def shamir_shares(secret, coeffs, n):
    shares = []
    for x in range(1, n + 1):
        y = bytearray(32)
        for b in range(32):
            # f_b(x) = secret[b] + c1[b] x + c2[b] x^2 + ...  (direct power sum, not Horner, as a second method)
            acc, xp = secret[b], 1
            for c in coeffs:
                xp = gmul(xp, x)
                acc ^= gmul(c[b], xp)
            y[b] = acc
        shares.append(bytes([x]) + bytes(y))
    return shares


def render():
    kwp = ["# kms-kwp-ctx-v1 reference vectors (SEAM-22 §3.6), written by tools/fixture-ref/kms_ref.py.",
           "# Test inputs only: wrapping_key = SHA-256(\"kms_ref wrapping key <name>\"), key = SHA-256(\"kms_ref key <name>\")."]
    for name, c, size in CONTEXTS:
        assert len(c) == size, (name, len(c), size)
        wk, key = h("kms_ref wrapping key " + name), h("kms_ref key " + name)
        kwp += ["", f"[{name}]", f"wrapping_key={wk.hex()}", f"context={c.hex()}", f"key={key.hex()}",
                f"wrapped={kwp_ctx_v1_wrap(wk, c, key).hex()}", f"commitment={commitment(key, c).hex()}"]
    sh = ["# shamir-gf256-v1 reference vectors (SEAM-22 §3.6; field per OD-KMS-26 default: AES polynomial 0x11B),",
          "# written by tools/fixture-ref/kms_ref.py. coefficients = c1 || c2 || ... (32 bytes each); shares = x || y[32].",
          "# Test inputs only: secret = SHA-256(\"kms_ref secret <name>\"), c_j = SHA-256(\"kms_ref coeff <name> <j>\")."]
    for k, n in [(2, 3), (3, 5), (16, 16), (1, 1)]:
        name = f"k{k}-n{n}"
        secret = h("kms_ref secret " + name)
        coeffs = [h(f"kms_ref coeff {name} {j}") for j in range(1, k)]
        shares = shamir_shares(secret, coeffs, n)
        sh += ["", f"[{name}]", f"k={k}", f"n={n}", f"secret={secret.hex()}",
               f"coefficients={b''.join(coeffs).hex()}", f"shares={','.join(s.hex() for s in shares)}"]
    sv = dict((n, c) for n, c, _ in CONTEXTS)["store-value"]
    gcm = ["# kms-store-gcm-v1 reference vectors (SEAM-22 §3.6), written by tools/fixture-ref/kms_ref.py.",
           "# Test inputs only: sek = SHA-256(\"kms_ref sek <name>\"); salt = 00..0f and nonce = a0..ab are fixed here",
           "# (production draws both at random); plaintext = SHA-256(\"kms_ref store value <name>\") || name."]
    for name, gen, pt_extra in [("gen1", 1, b"record"), ("gen7-empty", 7, b""), ("gen1-long", 1, bytes(range(256)) * 3)]:
        sek = h("kms_ref sek " + name)
        pt = h("kms_ref store value " + name) + pt_extra
        gcm += ["", f"[{name}]", f"sek={sek.hex()}", f"generation={gen}", f"context={sv.hex()}", f"plaintext={pt.hex()}",
                f"sealed={store_gcm_v1_seal(sek, gen, sv, pt, STORE_SALT, STORE_NONCE).hex()}"]
    return {"kms-kwp-ctx-v1.txt": "\n".join(kwp) + "\n", "shamir-gf256-v1.txt": "\n".join(sh) + "\n",
            "kms-store-gcm-v1.txt": "\n".join(gcm) + "\n"}


def main(argv):
    # self-checks of the field arithmetic against FIPS 197 §4.2
    assert gmul(0x57, 0x83) == 0xC1 and gmul(0x57, 0x13) == 0xFE
    files = render()
    if "--check" in argv:
        bad = [f for f, body in files.items() if open(os.path.join(OUT, f)).read() != body]
        print("kms_ref: " + ("vectors up to date" if not bad else f"STALE {bad}"))
        return 1 if bad else 0
    os.makedirs(OUT, exist_ok=True)
    for f, body in files.items():
        with open(os.path.join(OUT, f), "w") as fh:
            fh.write(body)
        print(f"kms_ref: wrote {os.path.relpath(os.path.join(OUT, f), ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
