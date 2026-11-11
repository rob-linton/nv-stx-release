#!/usr/bin/env python3
"""Independent known-answer reference for `crypto-bench` (WP-M0-10 task 4).

1. The SigV4-shaped HMAC chain (AWS SigV4 documentation, "Calculate the signature"):

    k_date    = HMAC-SHA256("AWS4" + chain_key_input, date)
    k_region  = HMAC-SHA256(k_date, region)
    k_service = HMAC-SHA256(k_region, service)
    k_signing = HMAC-SHA256(k_service, "aws4_request")
    sts       = "AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n" + hex(SHA-256(canonical_request))
    signature = hex(HMAC-SHA256(k_signing, sts))

   All inputs are fixed public test strings (not AWS's documented example key and not a credential). The benchmark's
   case measures this chain's cost; the full nv-stx-s3 SigV4 cost belongs to SEAM-07's lane.

2. The bench-only primitives the driver takes from dev-dependencies, each computed here by an implementation that
   shares no code with the driver's crate:
   - Argon2id, RFC 9106 §5.3 inputs: Python `cryptography` (OpenSSL backend), versus RustCrypto `argon2` in the driver;
   - MD5, RFC 1321 §A.5: `hashlib`, versus `md-5`;
   - CRC-32C (iSCSI, polynomial 0x82F63B78 reflected): a bit-serial reference written here, versus `crc32c` and
     `crc-fast`. Check value "123456789" and RFC 3720 §B.4 (32 x 0x00, 32 x 0xFF, bytes 0x00..0x1F).

3. SEAM-15 OD-KEY-11 (S0.19): the `aes256-kwp-ctx-v1` wrap (§3.7.3 wrap alg 0x0001) of the bench DEK, with Python
   `cryptography` (OpenSSL HKDF-SHA-384 and AES key wrap with padding), versus the driver's aws-lc-rs composition:
   kek' = HKDF-SHA-384(salt "NVSTX-KEY-WRAP-v1", ikm 32 x 0x42, info bytes 0x00..0x67, L 32); wrapped =
   AES-256-KWP(kek', 32 x 0x5a). Public test inputs only.

Run: python3 -I tools/fixture-ref/crypto_bench_kat.py [--check]
  --check: every known-answer constant in crates/nv-stx-identity/examples/crypto-bench.rs (SIGV4_CHAIN_KAT, the
           ARGON2ID_/MD5_/CRC32C_ constants, KWP_CTX_V1_WRAPPED_KAT) must be present and equal the value computed here.
"""

import hashlib
import hmac
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "crates", "nv-stx-identity", "examples", "crypto-bench.rs")

CHAIN_KEY_INPUT = b"nv-stx-bench-chain-input-v1"
DATE = b"20261101"
REGION = b"nv-dev-1"
SERVICE = b"s3"
AMZ_DATE = "20261101T000000Z"
CANONICAL_REQUEST = (
    "GET\n/bench-bucket/object-0001\n\n"
    "host:s3.nv-dev-1.test\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:20261101T000000Z\n\n"
    "host;x-amz-content-sha256;x-amz-date\nUNSIGNED-PAYLOAD"
)


def h(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def chain() -> str:
    k = h(b"AWS4" + CHAIN_KEY_INPUT, DATE)
    k = h(k, REGION)
    k = h(k, SERVICE)
    k = h(k, b"aws4_request")
    scope = "20261101/nv-dev-1/s3/aws4_request"
    sts = "AWS4-HMAC-SHA256\n" + AMZ_DATE + "\n" + scope + "\n" + hashlib.sha256(CANONICAL_REQUEST.encode()).hexdigest()
    return h(k, sts.encode()).hex()


def argon2id_rfc9106() -> str:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    kdf = Argon2id(salt=b"\x02" * 16, length=32, iterations=3, lanes=4, memory_cost=32, ad=b"\x04" * 12,
                   secret=b"\x03" * 8)
    return kdf.derive(b"\x01" * 32).hex()


def kwp_ctx_v1_wrapped() -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding, aes_key_wrap_with_padding

    iwk, ctx, dek = b"\x42" * 32, bytes(range(104)), b"\x5a" * 32
    kek = HKDF(algorithm=hashes.SHA384(), length=32, salt=b"NVSTX-KEY-WRAP-v1", info=ctx).derive(iwk)
    wrapped = aes_key_wrap_with_padding(kek, dek)
    if len(wrapped) != 40 or aes_key_unwrap_with_padding(kek, wrapped) != dek:
        raise SystemExit("crypto_bench_kat: KWP self-check failed")
    return wrapped.hex()


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    return c ^ 0xFFFFFFFF


def expected() -> dict:
    """Constant name in the driver -> value (str for hex digests, int for CRC values)."""
    return {
        "SIGV4_CHAIN_KAT": chain(),
        "ARGON2ID_RFC9106_KAT": argon2id_rfc9106(),
        "MD5_EMPTY_KAT": hashlib.md5(b"").hexdigest(),
        "MD5_ABC_KAT": hashlib.md5(b"abc").hexdigest(),
        "MD5_MESSAGE_DIGEST_KAT": hashlib.md5(b"message digest").hexdigest(),
        "CRC32C_CHECK_KAT": crc32c(b"123456789"),
        "CRC32C_RFC3720_ZEROS_KAT": crc32c(b"\x00" * 32),
        "CRC32C_RFC3720_ONES_KAT": crc32c(b"\xff" * 32),
        "CRC32C_RFC3720_INC_KAT": crc32c(bytes(range(32))),
        "KWP_CTX_V1_WRAPPED_KAT": kwp_ctx_v1_wrapped(),
    }


def driver_value(src: str, name: str):
    m = re.search(rf'const {name}: &str =\s*"([0-9a-f]+)"', src)
    if m:
        return m.group(1)
    m = re.search(rf"const {name}: u32 =\s*0x([0-9a-fA-F_]+);", src)
    if m:
        return int(m.group(1).replace("_", ""), 16)
    return None


def main() -> int:
    want = expected()
    if "--check" in sys.argv[1:]:
        with open(DRIVER, encoding="utf-8") as f:
            src = f.read()
        bad = 0
        for name, value in want.items():
            got = driver_value(src, name)
            if got is None:
                print(f"{name} not found in crypto-bench.rs", file=sys.stderr)
                bad += 1
            elif got != value:
                show = (lambda v: v if isinstance(v, str) else f"0x{v:08x}")
                print(f"{name} mismatch: driver {show(got)} reference {show(value)}", file=sys.stderr)
                bad += 1
        return 1 if bad else 0
    for name, value in want.items():
        print(name, value if isinstance(value, str) else f"0x{value:08x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
