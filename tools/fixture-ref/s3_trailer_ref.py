#!/usr/bin/env python3
"""Independent oracle for the aws-chunked trailer vectors of CT-S3-49 (SEAM-07 §3.6.1, the trailer form).

Python standard library only (hashlib, hmac, zlib, base64): a SigV4 signer written from the AWS SigV4 specification,
sharing no code with CP-021 (Rust) or nv-stx-scenarios' signer. It signs one STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER
PutObject with the AWS documentation example key, then the chunk chain and the trailer signature:

  seed  = SigV4 over the canonical request (payload line STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER)
  chunk = HMAC(kSigning, "AWS4-HMAC-SHA256-PAYLOAD\n" date "\n" scope "\n" prev "\n" sha256("") "\n" sha256(data))
  trail = HMAC(kSigning, "AWS4-HMAC-SHA256-TRAILER\n" date "\n" scope "\n" prev "\n" sha256("name:value\n"))

where `prev` is the previous signature (the final chunk's for the trailer). Two trailers are signed: the correct CRC32
of the payload, and a wrong CRC32 (AAAAAA==) with a valid signature, so a test can show the checksum compare refuses a
correctly signed wrong value.

Usage: python3 -I tools/fixture-ref/s3_trailer_ref.py --print   (prints the values CT-S3-49 pins)
"""

import base64
import hashlib
import hmac
import sys
import zlib

SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
AKID = "AKIAIOSFODNN7EXAMPLE"
DATE = "20130524T000000Z"
DAY = DATE[:8]
REGION = "us-east-1"
SCOPE = f"{DAY}/{REGION}/s3/aws4_request"
HOST = "s3.amazonaws.com"
PATH = "/examplebucket/trailer.txt"
MODE = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
TRAILER_NAME = "x-amz-checksum-crc32"
PAYLOAD = b"hello world"
EMPTY = hashlib.sha256(b"").hexdigest()


def h(key: bytes, msg: str | bytes) -> bytes:
    return hmac.new(key, msg.encode() if isinstance(msg, str) else msg, hashlib.sha256).digest()


def k_signing() -> bytes:
    k = h(("AWS4" + SECRET).encode(), DAY)
    k = h(k, REGION)
    k = h(k, "s3")
    return h(k, "aws4_request")


def trailer_lines(value: str, sig: str) -> str:
    return f"{TRAILER_NAME}:{value}\r\nx-amz-trailer-signature:{sig}\r\n\r\n"


def body(chunk_sigs: list[str], value: str, trailer_sig: str) -> bytes:
    out = f"{len(PAYLOAD):x};chunk-signature={chunk_sigs[0]}\r\n".encode() + PAYLOAD + b"\r\n"
    out += f"0;chunk-signature={chunk_sigs[1]}\r\n".encode()
    return out + trailer_lines(value, trailer_sig).encode()


def vectors() -> dict:
    good = base64.b64encode(zlib.crc32(PAYLOAD).to_bytes(4, "big")).decode()
    bad = "AAAAAA=="
    # the wire length does not depend on the signature values (each 64 hex)
    content_length = len(body(["0" * 64] * 2, good, "0" * 64))
    headers = [
        ("content-encoding", "aws-chunked"),
        ("content-length", str(content_length)),
        ("host", HOST),
        ("x-amz-content-sha256", MODE),
        ("x-amz-date", DATE),
        ("x-amz-decoded-content-length", str(len(PAYLOAD))),
        ("x-amz-trailer", TRAILER_NAME),
    ]
    signed = ";".join(n for n, _ in headers)
    canonical = "\n".join(
        ["PUT", PATH, ""] + [f"{n}:{v}" for n, v in headers] + ["", signed, MODE]
    )
    sts = "\n".join(
        ["AWS4-HMAC-SHA256", DATE, SCOPE, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    key = k_signing()
    seed = h(key, sts).hex()
    prev, chunk_sigs = seed, []
    for data in (PAYLOAD, b""):
        s = "\n".join(
            ["AWS4-HMAC-SHA256-PAYLOAD", DATE, SCOPE, prev, EMPTY, hashlib.sha256(data).hexdigest()]
        )
        prev = h(key, s).hex()
        chunk_sigs.append(prev)

    def trailer_sig(value: str) -> str:
        digest = hashlib.sha256(f"{TRAILER_NAME}:{value}\n".encode()).hexdigest()
        return h(key, "\n".join(["AWS4-HMAC-SHA256-TRAILER", DATE, SCOPE, chunk_sigs[1], digest])).hex()

    auth = f"AWS4-HMAC-SHA256 Credential={AKID}/{SCOPE}, SignedHeaders={signed}, Signature={seed}"
    return {
        "content_length": content_length,
        "authorization": auth,
        "seed": seed,
        "chunk_sigs": chunk_sigs,
        "good_crc32": good,
        "good_trailer_sig": trailer_sig(good),
        "bad_crc32": bad,
        "bad_trailer_sig": trailer_sig(bad),
    }


def aws_example_check() -> None:
    """The signer against AWS's published chunked-upload example (the S3 SigV4 streaming documentation): the seed
    signature 4f232c43... and the first chunk signature ad80c730... must come out, or no vector here means anything."""
    hd = [
        ("content-encoding", "aws-chunked"),
        ("content-length", "66824"),
        ("host", HOST),
        ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        ("x-amz-date", DATE),
        ("x-amz-decoded-content-length", "66560"),
        ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
    ]
    signed = ";".join(n for n, _ in hd)
    canonical = "\n".join(
        ["PUT", "/examplebucket/chunkObject.txt", ""]
        + [f"{n}:{v}" for n, v in hd]
        + ["", signed, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"]
    )
    sts = "\n".join(["AWS4-HMAC-SHA256", DATE, SCOPE, hashlib.sha256(canonical.encode()).hexdigest()])
    seed = h(k_signing(), sts).hex()
    assert seed == "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9", seed
    chunk = "\n".join(
        ["AWS4-HMAC-SHA256-PAYLOAD", DATE, SCOPE, seed, EMPTY, hashlib.sha256(b"a" * 65536).hexdigest()]
    )
    first = h(k_signing(), chunk).hex()
    assert first == "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648", first


def main() -> int:
    if sys.argv[1:] != ["--print"]:
        print(__doc__)
        return 2
    aws_example_check()
    print("aws_example_check = ok (published seed and first chunk signature reproduced)")
    for k, v in vectors().items():
        print(f"{k} = {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
