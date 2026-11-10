#!/usr/bin/env python3
"""Independent reference for the SEAM-03 OD-MD-09 broker protocol v1: `schemas/rpc/md-broker.v1.proto`.

Lays the protobuf wire bytes by hand (varints, length-delimited fields, proto3 defaults omitted, message fields written
when present, fields in tag order). It uses no protobuf library and shares no code with nv-stx-metadata, so a defect on
either side shows up as a golden mismatch. All cases go in one file, `schemas/rpc/fixtures/md-broker/v1/cases.hex`, as
blocks separated by a blank line.

    python3 -I tools/fixture-ref/md_broker.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/md_broker.py --check   fail if the committed file differs

Each block names its decoder (`op`: `request` or `answer`). `expect: ok` cases must decode in the Rust mirror
(`nv_stx_metadata::broker`) to the values the test builds and re-encode byte for byte. `expect: reject` cases break one
rule each (`why` names it) and must be refused by the decoder.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/md-broker/v1/cases.hex")

PRINCIPAL = bytes([0x41] * 16)
TENANT = bytes([0x11] * 16)
NAMESPACE = bytes([0x22] * 16)
TRACE = bytes([0x09] * 32)
# SEAM-20 ErrorCode wire form: domain << 24 | ordinal (reserved byte 0).
ERR_CONCEALED_NOT_FOUND = (0x14 << 24) | 30
MD_TOKEN_INVALID = (0x03 << 24) | 16


def varint(v):
    v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def key(field, wire):
    return varint((field << 3) | wire)


def f_varint(field, v):
    """A proto3 scalar: omitted when it is the default 0."""
    return b"" if v == 0 else key(field, 0) + varint(v)


def f_bytes(field, b):
    """A proto3 `bytes`: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, b):
    """A message field: written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def search(bucket=b"photos", prefix=b"a/", page=1000, cursor=b"", ct=b""):
    return f_bytes(1, bucket) + f_bytes(2, prefix) + f_varint(3, page) + f_bytes(4, cursor) + f_bytes(5, ct)


def request(principal=PRINCIPAL, tenant=TENANT, namespace=NAMESPACE, trace=b"", op=None, with_op=True):
    body = f_bytes(1, principal) + f_bytes(2, tenant) + f_bytes(3, namespace) + f_bytes(4, trace)
    if with_op:
        body += f_msg(10, search() if op is None else op)
    return body


def hit(k=b"a/1", length=7, etag=b'"abc"', lm=1_700_000_000_000):
    return f_bytes(1, k) + f_varint(2, length) + f_bytes(3, etag) + f_varint(4, lm)


def packed(field, vs):
    """A proto3 packed repeated uint64: omitted when empty."""
    body = b"".join(varint(v) for v in vs)
    return b"" if not vs else key(field, 2) + varint(len(body)) + body


def watermark(ts=7, frontier=(3, 0, 9)):
    return f_varint(1, ts) + packed(2, list(frontier))


def page(hits=None, nxt=b"", wm=None):
    hits = [hit()] if hits is None else hits
    return b"".join(f_msg(1, h) for h in hits) + f_bytes(2, nxt) + (b"" if wm is None else f_msg(3, wm))


def answer(pg=None, refused=0, with_page=True):
    body = f_msg(1, page() if pg is None else pg) if with_page else b""
    return body + f_varint(2, refused)


CASES = [
    # name, op, expect, why, bytes
    ("request-first-page", "request", "ok", "no trace, no cursor, prefix a/, page 1000", request()),
    ("request-traced-cursor", "request", "ok", "a 32-byte trace and a 40-byte cursor, page 5",
     request(trace=TRACE, op=search(page=5, cursor=bytes([7] * 40)))),
    ("request-empty-prefix", "request", "ok", "the empty prefix is every key; page 1",
     request(op=search(prefix=b"", page=1))),
    ("request-content-type", "request", "ok", "the content_type filter text/plain, prefix a/, page 10",
     request(op=search(page=10, ct=b"text/plain"))),
    ("request-zero-principal", "request", "reject", "principal all zero", request(principal=bytes(16))),
    ("request-short-tenant", "request", "reject", "tenant 15 bytes", request(tenant=bytes([0x11] * 15))),
    ("request-no-namespace", "request", "reject", "namespace absent", request(namespace=b"")),
    ("request-short-trace", "request", "reject", "trace 31 bytes", request(trace=bytes([9] * 31))),
    ("request-no-op", "request", "reject", "no operation", request(with_op=False)),
    ("request-page-zero", "request", "reject", "page_size 0", request(op=search(page=0))),
    ("request-page-1001", "request", "reject", "page_size 1001", request(op=search(page=1001))),
    ("request-bad-bucket", "request", "reject", "bucket_name not a bucket name",
     request(op=search(bucket=b"Not_A_Bucket"))),
    ("request-long-prefix", "request", "reject", "key_prefix 1,025 bytes",
     request(op=search(prefix=b"k" * 1025))),
    ("request-long-cursor", "request", "reject", "cursor 4,097 bytes", request(op=search(cursor=bytes(4097)))),
    ("request-content-type-not-utf8", "request", "reject", "content_type not UTF-8",
     request(op=search(ct=b"\xff\xfe"))),
    ("request-long-content-type", "request", "reject", "content_type 1,025 bytes",
     request(op=search(ct=b"t" * 1025))),
    ("answer-page", "answer", "ok", "one hit and a 20-byte next", answer(pg=page(nxt=bytes([3] * 20)))),
    ("answer-empty-page", "answer", "ok", "an empty last page: page present, no hits, no next", answer(pg=b"")),
    ("answer-refused", "answer", "ok", "ERR_CONCEALED_NOT_FOUND", answer(refused=ERR_CONCEALED_NOT_FOUND, with_page=False)),
    ("answer-refused-token", "answer", "ok", "MD_TOKEN_INVALID", answer(refused=MD_TOKEN_INVALID, with_page=False)),
    ("answer-indexed-page", "answer", "ok", "one hit and the index watermark (ts 7, frontier 3,0,9)",
     answer(pg=page(wm=watermark()))),
    ("answer-watermark-ts-zero", "answer", "reject", "watermark snapshot_ts 0", answer(pg=page(wm=watermark(ts=0)))),
    ("answer-watermark-no-frontier", "answer", "reject", "watermark frontier empty",
     answer(pg=page(wm=watermark(frontier=())))),
    ("answer-watermark-257", "answer", "reject", "watermark frontier 257 entries",
     answer(pg=page(wm=watermark(frontier=[1] * 257)))),
    ("answer-neither", "answer", "reject", "neither page nor refused", answer(with_page=False)),
    ("answer-both", "answer", "reject", "page and refused", answer(refused=ERR_CONCEALED_NOT_FOUND)),
    ("answer-odd-code", "answer", "reject", "refused has a domain >= 0x80", answer(refused=0x80000001, with_page=False)),
    ("answer-empty-key", "answer", "reject", "a hit with an empty key", answer(pg=page(hits=[hit(k=b"")]))),
    ("answer-long-etag", "answer", "reject", "a hit etag of 65 bytes", answer(pg=page(hits=[hit(etag=b"e" * 65)]))),
    ("answer-long-next", "answer", "reject", "next 4,097 bytes", answer(pg=page(nxt=bytes(4097)))),
]


def render():
    out = [
        "# SEAM-03 OD-MD-09 broker protocol v1, md-broker.v1.proto. Laid by tools/fixture-ref/md_broker.py;",
        "# do not edit by hand.",
    ]
    for name, op, expect, why, b in CASES:
        out.append("")
        out += [f"# name: {name}", f"# op: {op}", f"# expect: {expect}", f"# why: {why}"]
        h = b.hex()
        out += [h[i:i + 96] for i in range(0, len(h), 96)] if h else ["-"]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("--write", "--check"):
        print(__doc__)
        return 2
    text = render()
    if sys.argv[1] == "--write":
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {OUT} ({len(CASES)} cases)")
        return 0
    with open(OUT, encoding="utf-8") as f:
        if f.read() != text:
            print(f"FAIL {OUT} differs from the reference; rerun with --write and review the diff")
            return 1
    print(f"OK {OUT} ({len(CASES)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
