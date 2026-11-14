#!/usr/bin/env python3
"""Independent reference vectors for SEAM-15 `aes256-kwp-ctx-v1` (§3.7.3, OD-KEY-02 (a) condition C6).

Written from the SEAM-15 text, not from the Rust code:
- k' = HKDF-SHA-384(salt = "NVSTX-KEY-WRAP-v1", ikm = wrapping key, info = WrapContext v1, L = 32);
- wrapped = AES-256-KWP(k', DEK) (NIST SP 800-38F key wrap with padding, RFC 5649): 40 bytes for a 32-byte DEK;
- WrapContext v1 (§3.7.2, 104 bytes, big-endian): "NXA1" | kind u16 = 3 | tenant(16) | namespace(16) | BEP(16) |
  security_domain(16) | purpose u16 | key_version u64 | key_id(16) | suite_code u16 | suite_version u16 |
  wrap_alg u16 | envelope_version u16.

C6's cross-check is emitted too: for every case, `kms_kwp` is the SEAM-22 `kms-kwp-ctx-v1` wrap (salt
"NVSTX-KMS-WRAP-v1") of the same DEK under the same key with the same context bytes as `info`; it differs from the
SEAM-15 wrap, and the Rust test proves neither construction opens the other's output.

Cryptography: HKDF and KWP from Python `cryptography` (OpenSSL-backed; workstation tooling only). Every input is a
fixed test value derived from SHA-256 of a label: published test vectors, not keys of any deployment.

Line format (one case per block):
  [case <name>]  kek=<hex>  context=<hex>  dek=<hex>  wrapped=<hex>  kms_kwp=<hex>
Run: python3 -I tools/fixture-ref/key_wrap_ref.py [--print | --check]
"""

import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding, aes_key_wrap_with_padding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors", "aes256-kwp-ctx-v1.txt")

KEY_SALT = b"NVSTX-KEY-WRAP-v1"   # SEAM-15 §3.7.3
KMS_SALT = b"NVSTX-KMS-WRAP-v1"   # SEAM-22 §3.6 (the cross-check only)


def h(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def b16(n: int) -> bytes:
    return n.to_bytes(16, "big")


def wrap_context(tenant, namespace, bep, sd, purpose, version, key_id, suite, suite_version, wrap_alg=1, env=1):
    return (b"NXA1" + struct.pack(">H", 3) + tenant + namespace + bep + sd + struct.pack(">H", purpose)
            + struct.pack(">Q", version) + key_id + struct.pack(">HHHH", suite, suite_version, wrap_alg, env))


def kwp(salt: bytes, wrapping_key: bytes, context: bytes, dek: bytes) -> bytes:
    k = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=context).derive(wrapping_key)
    out = aes_key_wrap_with_padding(k, dek)
    if aes_key_unwrap_with_padding(k, out) != dek:
        raise SystemExit("key_wrap_ref: KWP self round trip FAILED; refusing to emit")
    return out


CASES = [
    # (name, tenant, namespace, bep, security_domain, purpose, key_version, key_id, suite, suite_version)
    ("object-record-v1", b16(0x7E01), b16(0x5501), b16(0xBE01), b16(0x5D01), 1, 1, b16(0x6B01), 0x0202, 1),
    ("object-record-v7", b16(0x7E01), b16(0x5501), b16(0xBE01), b16(0x5D01), 1, 7, b16(0x6B01), 0x0202, 1),
    ("other-namespace", b16(0x7E01), b16(0x5502), b16(0xBE01), b16(0x5D01), 1, 1, b16(0x6B01), 0x0202, 1),
    ("max-ids", b"\xff" * 16, b"\xfe" * 16, b"\xfd" * 16, b"\xfc" * 16, 1, 2**64 - 1, b"\xfb" * 16, 0x0202, 0xFFFF),
]


def render() -> str:
    lines = [
        "# SEAM-15 aes256-kwp-ctx-v1 reference vectors (OD-KEY-02 C6), written by tools/fixture-ref/key_wrap_ref.py",
        "# (Python `cryptography`, independent of the Rust code). Test inputs only: kek = SHA-256(\"key_wrap_ref kek",
        "# <name>\"), dek = SHA-256(\"key_wrap_ref dek <name>\"). kms_kwp is the SEAM-22 kms-kwp-ctx-v1 wrap of the",
        "# same dek under the same kek and context bytes (C6 cross-check).",
    ]
    for name, t, n, bep, sd, purpose, version, key_id, suite, sv in CASES:
        kek = h(f"key_wrap_ref kek {name}")
        dek = h(f"key_wrap_ref dek {name}")
        ctx = wrap_context(t, n, bep, sd, purpose, version, key_id, suite, sv)
        assert len(ctx) == 104
        wrapped = kwp(KEY_SALT, kek, ctx, dek)
        assert len(wrapped) == 40
        kms = kwp(KMS_SALT, kek, ctx, dek)
        assert kms != wrapped
        lines += [f"[case {name}]", f"kek={kek.hex()}", f"context={ctx.hex()}", f"dek={dek.hex()}",
                  f"wrapped={wrapped.hex()}", f"kms_kwp={kms.hex()}"]
    return "\n".join(lines) + "\n"


def main(argv) -> int:
    text = render()
    if "--print" in argv:
        sys.stdout.write(text)
        return 0
    if "--check" in argv:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                print(f"key_wrap_ref: {OUT} differs from the reference", file=sys.stderr)
                return 1
        return 0
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
