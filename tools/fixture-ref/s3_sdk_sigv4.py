#!/usr/bin/env python3
"""SDK SigV4 golden vectors for CP-021's header verifier (SEAM-07 §3.6 L682 "SDK golden vectors are pinned in M0";
CT-S3-01, the first SDK leg of CT-S3-29).

The requests are built and signed by the real AWS SDK for Python (boto3 + botocore), never by nv-stx code, so they are
an oracle independent of `providers/cp-021-s3/src/sigv4/`: each S3 call goes through the client's serializer,
handlers and `S3SigV4Auth`, and a `before-send` hook captures the prepared request instead of sending it. The SDK's
clock is fixed at 2013-05-24T00:00:00Z and the credential is AWS's published example key (the one in CT-S3-01's AWS
example), so every vector is deterministic and verifies at `EXAMPLE_TIME_MS`.

Each vector records the method, the raw path and query exactly as the SDK put them on the wire, every signed header
with its sent name and value (host included; botocore signs it from the URL), `authorization`, the body (hex) and the payload
mode the verifier must report. An empty query or body is the bare word (`query`, `body`). Unsigned headers (User-Agent, `amz-sdk-*`, Expect) are left out: they carry the local
Python and SDK versions and never enter the signature.

`--print` writes the vectors to stdout; `--check` rebuilds them and compares byte for byte with the committed file.
Run: python3 -I tools/fixture-ref/s3_sdk_sigv4.py [--print | --check]   (needs boto3/botocore; the header line pins
the version the file was generated with, and --check refuses another).
"""

import datetime
import os
import sys
from unittest import mock
from urllib.parse import urlsplit

import boto3
import botocore
import botocore.auth
from botocore.config import Config

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "providers", "cp-021-s3", "tests", "vectors", "sigv4-botocore-v1.txt")

ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS's published example key, not a secret
FIXED = datetime.datetime(2013, 5, 24, 0, 0, 0)
ENDPOINT = "https://s3.amazonaws.com"


class FixedClock(datetime.datetime):
    @classmethod
    def utcnow(cls):
        return FIXED

    @classmethod
    def now(cls, tz=None):
        return FIXED.replace(tzinfo=tz) if tz else FIXED


class Captured(Exception):
    pass


def client(**cfg):
    base = {"s3": {"addressing_style": "path"}, "retries": {"max_attempts": 1}}
    for k, v in cfg.items():
        if k == "s3":
            base["s3"].update(v)
        else:
            base[k] = v
    return boto3.session.Session().client(
        "s3",
        region_name="us-east-1",
        endpoint_url=ENDPOINT,
        aws_access_key_id=ACCESS_KEY,
        aws_secret_access_key=SECRET,
        config=Config(**base),
    )


def capture(c, op, **params):
    seen = {}

    def hook(request, **_):
        seen["r"] = request
        raise Captured()

    c.meta.events.register("before-send.s3", hook)
    try:
        with mock.patch.object(botocore.auth.datetime, "datetime", FixedClock):
            getattr(c, op)(**params)
    except Captured:
        pass
    finally:
        c.meta.events.unregister("before-send.s3", hook)
    return seen["r"]


def body_bytes(r):
    b = r.body
    if b is None:
        return b""
    if isinstance(b, (bytes, bytearray)):
        return bytes(b)
    if isinstance(b, str):
        return b.encode()
    return b.read()


def record(name, mode, r):
    u = urlsplit(r.url)
    sent = {k.lower(): (k, v.decode() if isinstance(v, bytes) else v) for k, v in r.headers.items()}
    # the HTTP layer adds Host from the URL, as botocore signs it
    sent.setdefault("host", ("Host", u.netloc))
    auth = sent["authorization"][1]
    signed = auth.split("SignedHeaders=", 1)[1].split(",", 1)[0].split(";")
    out = [f"vector {name}", f"mode {mode}", f"method {r.method}", f"path {u.path}", f"query {u.query}".rstrip()]
    for h in signed + ["authorization"]:
        n, v = sent[h]
        out.append(f"header {n}: {v}")
    out.append(f"body {body_bytes(r).hex()}".rstrip())
    out.append("end")
    return out


def vectors():
    req = client(request_checksum_calculation="when_required")
    dflt = client()
    unsigned = client(request_checksum_calculation="when_required", s3={"payload_signing_enabled": False})
    cases = [
        ("get-range-space-key", "signed",
         capture(req, "get_object", Bucket="examplebucket", Key="photos/a b.jpg", Range="bytes=0-9")),
        ("head-reserved-chars-key", "signed",
         capture(req, "head_object", Bucket="examplebucket", Key="dir/k+plus=eq&amp~tilde,c;s:@$!'()*.txt")),
        ("put-signed-body-metadata", "signed",
         capture(req, "put_object", Bucket="examplebucket", Key="key.txt", Body=b"hello world",
                 ContentType="text/plain", Metadata={"color": "deep  blue"})),
        ("list-v2-query", "signed",
         capture(req, "list_objects_v2", Bucket="examplebucket", Prefix="a/b c", MaxKeys=10, Delimiter="/")),
        ("create-multipart-empty-query-value", "signed",
         capture(req, "create_multipart_upload", Bucket="examplebucket", Key="big.bin")),
        ("upload-part-query", "signed",
         capture(req, "upload_part", Bucket="examplebucket", Key="big.bin", PartNumber=1, UploadId="u-1~x",
                 Body=b"part-one")),
        ("delete-object", "signed",
         capture(req, "delete_object", Bucket="examplebucket", Key="old.txt")),
        ("put-unsigned-payload", "unsigned",
         capture(unsigned, "put_object", Bucket="examplebucket", Key="u.bin", Body=b"xyz")),
        ("put-default-streaming-unsigned-trailer", "streaming-unsigned-trailer",
         capture(dflt, "put_object", Bucket="examplebucket", Key="t.bin", Body=b"hello trailer")),
    ]
    lines = [
        f"# SDK SigV4 golden vectors: boto3 {boto3.__version__} / botocore {botocore.__version__}, generated by",
        "# tools/fixture-ref/s3_sdk_sigv4.py; region us-east-1, service s3, x-amz-date 20130524T000000Z,",
        f"# access key {ACCESS_KEY} (AWS's published example key). Do not edit by hand.",
    ]
    for name, mode, r in cases:
        lines += record(name, mode, r)
    return "\n".join(lines) + "\n"


def main(argv) -> int:
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: s3_sdk_sigv4.py --print | --check", file=sys.stderr)
        return 2
    text = vectors()
    if argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    with open(OUT, encoding="utf-8") as f:
        have = f.read()
    if have.splitlines()[0] != text.splitlines()[0]:
        print(f"s3_sdk_sigv4: SDK version differs: file {have.splitlines()[0]!r}", file=sys.stderr)
        return 1
    if have != text:
        print("s3_sdk_sigv4: vectors differ from the committed file", file=sys.stderr)
        return 1
    print("s3_sdk_sigv4: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
