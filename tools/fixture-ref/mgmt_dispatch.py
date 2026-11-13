#!/usr/bin/env python3
"""Independent reference for the SEAM-17 §3.2.1 dispatch bodies: `schemas/rpc/mgmt/v1/dispatch.proto`.

Lays the protobuf wire bytes of `DispatchRequest` and `DispatchResponse` by hand (varints, length-delimited fields,
proto3 defaults omitted, `optional` fields written whenever present, fields in tag order). It uses no protobuf library
and shares no code with nv-stx-mgmt-api, so a defect on either side shows up as a golden mismatch. All cases go in one
file, `schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex`, as blocks separated by a blank line.

    python3 -I tools/fixture-ref/mgmt_dispatch.py --print   print the fixture file to stdout
    python3 -I tools/fixture-ref/mgmt_dispatch.py --write   regenerate the fixture file
    python3 -I tools/fixture-ref/mgmt_dispatch.py --check   fail if the committed file differs

Each block names its check (`op`):
- `request`: `nv_stx_mgmt_api::dispatch::decode_request`. `ok` cases decode to the value the Rust test builds (and,
  unless `why` says unknown fields are present, re-encode byte for byte); `reject` cases break one rule each (`why`
  names it) and are refused with the refusal the Rust test names.
- `response`: `nv_stx_mgmt_api::dispatch::decode_response`, the same way.

The size bounds (1 MiB request body, the encoded bounds) are exercised in the Rust test (CT-MGT-80); a case that size
would make this file megabytes long. All IDs are obviously fake fixed patterns, never secrets.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "schemas/rpc/fixtures/mgmt-dispatch/v1/cases.hex")

RID = bytes(range(0x41, 0x51))         # request_id 0x41..0x50
TENANT = bytes(range(0x61, 0x71))      # a tenant ID 0x61..0x70
NAMESPACE = bytes(range(0x81, 0x91))   # a namespace ID 0x81..0x90
KIND_UNSPECIFIED, KIND_TENANT, KIND_NAMESPACE = 0, 1, 2
OP = b"metadata.namespace_security_profile.update"
DEADLINE = 1_800_000_000_000           # Unix ms, 2027-01-15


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


def f_opt_varint(field, v):
    """A proto3 `optional` scalar: written whenever present (None = absent), even when 0."""
    return b"" if v is None else key(field, 0) + varint(v)


def f_bytes(field, b):
    """A proto3 `bytes`/`string`: omitted when empty."""
    return b"" if len(b) == 0 else key(field, 2) + varint(len(b)) + b


def f_msg(field, b):
    """A message field (a repeated entry): written whenever present, even when empty."""
    return key(field, 2) + varint(len(b)) + b


def scope(kind, sid):
    return f_msg(5, f_varint(1, kind) + f_bytes(2, sid))


def request(rid=RID, op=OP, chain=((KIND_TENANT, TENANT), (KIND_NAMESPACE, NAMESPACE)), if_match=7,
            body=b'{"x":1}', deadline=DEADLINE, extra=b""):
    """`extra` is spliced in after field 2 (fields 3 and 4 sit there in tag order)."""
    return (f_bytes(1, rid) + f_bytes(2, op) + extra + b"".join(scope(k, i) for k, i in chain)
            + f_opt_varint(8, if_match) + f_bytes(10, body) + f_varint(11, deadline))


def response(status=200, body=b'{"a":1}', etag=3):
    return f_varint(1, status) + f_bytes(2, body) + f_opt_varint(3, etag)


MIN = dict(op=b"a.b", chain=(), if_match=None, body=b"", deadline=1)

CASES = [
    # name, op, expect, why, bytes
    ("req-update", "request", "ok",
     "metadata.namespace_security_profile.update, tenant/namespace chain, If-Match 7, 7-byte body", request()),
    ("req-minimal", "request", "ok", "operation a.b, no chain, no If-Match, empty body, deadline 1", request(**MIN)),
    ("req-if-match-zero", "request", "ok", "If-Match present and 0 (an optional field, written)",
     request(if_match=0)),
    ("req-unknown-fields", "request", "ok",
     "req-minimal plus unknown fields 3 (bytes) and 12 (varint), skipped; does not re-encode byte for byte",
     request(**MIN, extra=f_bytes(3, b"\x01\x02")) + f_varint(12, 5)),
    ("req-op-128", "request", "ok", "a 128-byte operation (the limit)", request(op=b"a." + b"b" * 126)),
    ("req-chain-8", "request", "ok", "8 scopes (the limit)", request(chain=((KIND_TENANT, TENANT),) * 8)),
    ("req-no-request-id", "request", "reject", "request_id absent", request(rid=b"")),
    ("req-request-id-15", "request", "reject", "request_id of 15 bytes", request(rid=RID[:15])),
    ("req-request-id-zero", "request", "reject", "request_id all zero", request(rid=bytes(16))),
    ("req-op-empty", "request", "reject", "operation absent", request(op=b"")),
    ("req-op-one-segment", "request", "reject", "operation `metadata`: one segment", request(op=b"metadata")),
    ("req-op-upper", "request", "reject", "operation with an upper-case letter", request(op=b"Metadata.update")),
    ("req-op-empty-segment", "request", "reject", "operation `a..b`: an empty segment", request(op=b"a..b")),
    ("req-op-dash", "request", "reject", "operation with a `-`", request(op=b"metadata.ns-profile")),
    ("req-op-129", "request", "reject", "a 129-byte operation", request(op=b"a." + b"b" * 127)),
    ("req-chain-kind-0", "request", "reject", "a scope of kind 0", request(chain=((KIND_UNSPECIFIED, TENANT),))),
    ("req-chain-kind-9", "request", "reject", "a scope of unknown kind 9", request(chain=((9, TENANT),))),
    ("req-chain-id-15", "request", "reject", "a scope ID of 15 bytes", request(chain=((KIND_TENANT, TENANT[:15]),))),
    ("req-chain-id-zero", "request", "reject", "a scope ID all zero", request(chain=((KIND_NAMESPACE, bytes(16)),))),
    ("req-chain-9", "request", "reject", "9 scopes", request(chain=((KIND_TENANT, TENANT),) * 9)),
    ("req-deadline-zero", "request", "reject", "deadline absent (0)", request(deadline=0)),
    ("req-op-not-utf8", "request", "reject", "operation bytes that are not UTF-8: malformed",
     request(op=b"a.\xff")),
    ("req-truncated", "request", "reject", "operation's length prefix 42 with 3 bytes left: malformed",
     f_bytes(1, RID) + key(2, 2) + varint(42) + b"a.b"),
    ("resp-200", "response", "ok", "status 200, 7-byte body, revision 3", response()),
    ("resp-204", "response", "ok", "status 204, no body, no revision", response(status=204, body=b"", etag=None)),
    ("resp-100", "response", "ok", "status 100 (the lowest)", response(status=100, etag=None)),
    ("resp-599", "response", "ok", "status 599 (the highest)", response(status=599, etag=None)),
    ("resp-etag-zero", "response", "ok", "revision present and 0", response(etag=0)),
    ("resp-no-status", "response", "reject", "status absent (0)", response(status=0)),
    ("resp-99", "response", "reject", "status 99", response(status=99)),
    ("resp-600", "response", "reject", "status 600", response(status=600)),
    ("resp-truncated", "response", "reject", "body's length prefix 9 with 2 bytes left: malformed",
     f_varint(1, 200) + key(2, 2) + varint(9) + b"{}"),
]


def render():
    out = [
        "# SEAM-17 §3.2.1 dispatch bodies, dispatch.proto (nvstx.mgmt.dispatch.v1). Laid by",
        "# tools/fixture-ref/mgmt_dispatch.py; do not edit by hand.",
    ]
    for name, op, expect, why, b in CASES:
        out.append("")
        out += [f"# name: {name}", f"# op: {op}", f"# expect: {expect}", f"# why: {why}"]
        h = b.hex()
        out += [h[i:i + 96] for i in range(0, len(h), 96)] if h else ["-"]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("--print", "--write", "--check"):
        print(__doc__)
        return 2
    text = render()
    if sys.argv[1] == "--print":
        sys.stdout.write(text)
        return 0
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
