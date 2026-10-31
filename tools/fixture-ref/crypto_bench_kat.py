#!/usr/bin/env python3
"""Independent known-answer reference for the `crypto-bench` SigV4-shaped HMAC chain (WP-M0-10 task 4).

The chain has the AWS SigV4 shape (AWS SigV4 documentation, "Calculate the signature"):

    k_date    = HMAC-SHA256("AWS4" + chain_key_input, date)
    k_region  = HMAC-SHA256(k_date, region)
    k_service = HMAC-SHA256(k_region, service)
    k_signing = HMAC-SHA256(k_service, "aws4_request")
    sts       = "AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n" + hex(SHA-256(canonical_request))
    signature = hex(HMAC-SHA256(k_signing, sts))

All inputs are fixed public test strings (not AWS's documented example key and not a credential). The benchmark's
case measures this chain's cost; the full nv-stx-s3 SigV4 cost belongs to SEAM-07's lane.

Run: python3 -I tools/fixture-ref/crypto_bench_kat.py [--check]
  --check: the 64-hex constant `SIGV4_CHAIN_KAT` in crates/nv-stx-identity/examples/crypto-bench.rs must equal the
           value computed here.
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


def main() -> int:
    value = chain()
    if "--check" in sys.argv[1:]:
        with open(DRIVER, encoding="utf-8") as f:
            m = re.search(r'const SIGV4_CHAIN_KAT: &str =\s*"([0-9a-f]{64})"', f.read())
        if not m:
            print("SIGV4_CHAIN_KAT not found in crypto-bench.rs", file=sys.stderr)
            return 1
        if m.group(1) != value:
            print(f"SIGV4_CHAIN_KAT mismatch: driver {m.group(1)} reference {value}", file=sys.stderr)
            return 1
        return 0
    print(value)
    return 0


if __name__ == "__main__":
    sys.exit(main())
