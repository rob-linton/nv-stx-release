#!/usr/bin/env python3
"""Independent reference for the SEAM-14 §3.8 S3 credential derivation (crates/nv-stx-auth/src/s3cred.rs): the
secret's text form, the SigV4 signing key and the scope-date start. Golden vectors for
crates/nv-stx-auth/tests/ct_auz_s3cred.rs.

The oracle is the Python standard library (hmac/hashlib over OpenSSL, base64, datetime), not aws-lc-rs and not the
Rust code. Before it writes anything it checks itself against the published AWS SigV4 example (AWS General
Reference, "Create a signature for AWS Signature Version 4", example: secret
wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, date 20150830, region us-east-1, service iam). If that self-check fails it
refuses to emit: the published value is never edited to make it pass.

The 30-byte secrets are PUBLISHED TEST INPUTS ONLY: secret i = the first 30 bytes of SHA-256("sigv4_key_ref secret"
|| i).

Line formats:
  aws  <secret-text> <date> <region> <service> <k_signing-hex>        the published example, any service
  seed <secret-text> <date> <region> <string-to-sign-hex> <sig-hex>   the published S3 chunked seed signature
  key  <secret-hex> <secret-text> <date> <region> <k_signing-hex>     service s3, from the raw 30-byte secret
  date <yyyymmdd> <unix-ms at 00:00 UTC>
Run: python3 -I tools/fixture-ref/sigv4_key_ref.py [--print | --check]
"""

import base64
import datetime
import hashlib
import hmac
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-auth", "tests", "vectors", "sigv4-signing-key-v1.txt")

# AWS SigV4 published example (as published; never edit to make the self-check pass).
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
AWS_DATE, AWS_REGION, AWS_SERVICE = "20150830", "us-east-1", "iam"
AWS_K_SIGNING = "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"

# AWS S3 published example, "Signature Calculations for the Authorization Header: Transferring Payload in Multiple
# Chunks (Chunked Upload)": the seed signature over the published string to sign. It pins the key chain with service
# s3 and the per-request HMAC step (what CP-021 pays per request with a cached key). As published; never edited.
S3_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
S3_DATE, S3_REGION = "20130524", "us-east-1"
S3_STS = ("AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n"
          "cee3fed04b70f867d036f722359b0b1f2f0e5dc0efadbc082b76c4c60e316455")
S3_SEED_SIGNATURE = "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"

CASES = [  # (secret index, date, region)
    (0, "20260101", "us-east-1"),
    (1, "20261102", "nvstx-1"),
    (2, "20240229", "eu-west-2"),
    (3, "19700101", "r"),
    (4, "20991231", "a-very-long-region-name-32-bytes"),
]
DATES = ["19700101", "19700102", "19720229", "20000229", "20240229", "20261102", "20991231", "21000301"]


def k_signing(secret_text: bytes, date: str, region: str, service: str) -> bytes:
    k = hmac.new(b"AWS4" + secret_text, date.encode(), hashlib.sha256).digest()
    for msg in (region, service, "aws4_request"):
        k = hmac.new(k, msg.encode(), hashlib.sha256).digest()
    return k


def secret(i: int) -> bytes:
    return hashlib.sha256(b"sigv4_key_ref secret" + bytes([i])).digest()[:30]


def date_ms(d: str) -> int:
    t = datetime.datetime(int(d[:4]), int(d[4:6]), int(d[6:]), tzinfo=datetime.timezone.utc)
    return int(t.timestamp()) * 1000


def self_check() -> None:
    got = k_signing(AWS_SECRET.encode(), AWS_DATE, AWS_REGION, AWS_SERVICE).hex()
    if got != AWS_K_SIGNING:
        sys.exit(f"self-check FAILED: AWS example gives {got}, published {AWS_K_SIGNING}; refusing to emit")
    k = k_signing(S3_SECRET.encode(), S3_DATE, S3_REGION, "s3")
    seed = hmac.new(k, S3_STS.encode(), hashlib.sha256).hexdigest()
    if seed != S3_SEED_SIGNATURE:
        sys.exit(f"self-check FAILED: S3 chunked example gives {seed}, published {S3_SEED_SIGNATURE}; refusing to emit")


def render() -> str:
    lines = [
        "# SEAM-14 §3.8 SigV4 signing-key vectors, written by tools/fixture-ref/sigv4_key_ref.py (Python stdlib hmac",
        "# over OpenSSL), after its self-check against the published AWS SigV4 example. Test inputs only.",
        f"aws {AWS_SECRET} {AWS_DATE} {AWS_REGION} {AWS_SERVICE} {AWS_K_SIGNING}",
        f"seed {S3_SECRET} {S3_DATE} {S3_REGION} {S3_STS.encode().hex()} {S3_SEED_SIGNATURE}",
    ]
    for i, date, region in CASES:
        assert len(region) <= 32
        s = secret(i)
        text = base64.b64encode(s)
        assert len(text) == 40 and not text.endswith(b"=")
        lines.append(f"key {s.hex()} {text.decode()} {date} {region} {k_signing(text, date, region, 's3').hex()}")
    for d in DATES:
        lines.append(f"date {d} {date_ms(d)}")
    return "\n".join(lines) + "\n"


def main() -> None:
    self_check()
    body = render()
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--print":
        sys.stdout.write(body)
    elif mode == "--check":
        with open(OUT, encoding="utf-8") as f:
            if f.read() != body:
                sys.exit(f"{OUT} differs from the oracle")
        print("vectors match the oracle")
    else:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(body)
        print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
