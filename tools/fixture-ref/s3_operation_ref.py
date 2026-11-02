#!/usr/bin/env python3
"""Independent reference for the SEAM-07 0.3 NormalizedOperation wire form v1 (§3.9.1; CT-S3-48).

Written from the specifications, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- the SEAM-07 §3.9.1 keys: top-level tags 1 schema_version, 2 op, 3 request_id, 4 evidence, 5 bucket, 6 key,
  7 version, 8 args, 10 body, 13 required_capabilities (9, 11, 12 reserved; 14 never encoded); evidence keys 1 adapter,
  2 endpoint, 3 credential, 4 principal, 5 auth_form, 6 payload, 7 signed_headers, 8 request_time_ms, 9 sni_host,
  10 authority, 11 addressing, 12 transport, 13 source; op codes 20 PutObject and 21 GetObject (§3.9);
- the SEAM-02 public version text (`1` + 26 lowercase Crockford base32, first digit 0-7) for a versioned selector.

The size-bound cases (a 1024- and a 1025-byte key, metadata past 2,048 bytes, an oversize operation) are built in the
Rust test by mutating a reference case, to keep this file small; they test limits, not the encoding.

Every case is deterministic: `--print` writes the vectors to stdout, `--check` rebuilds them and compares byte for byte
with the committed file. Run: python3 -I tools/fixture-ref/s3_operation_ref.py [--print | --check]
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-s3", "tests", "vectors", "normalized-operation-v1.txt")


def head(major: int, arg: int) -> bytes:
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < (1 << (8 * width)):
            return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")
    raise ValueError("argument too large")


def enc(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(type(v))


def idb(n: int) -> bytes:
    """A 16-byte identifier ending in n (never all zero for n > 0)."""
    return bytes(15) + bytes([n])


def evidence(over=None) -> dict:
    e = {
        1: [bytes([0xD1]) * 32, 3],
        2: [idb(0x15), 7, idb(0x0A), idb(0x0B)],
        3: [idb(0x18), 2],
        4: idb(0x0F),
        5: 1,
        6: 2,
        7: ["host", "x-amz-content-sha256", "x-amz-date"],
        8: 1_800_000_000_000,
        9: "s3.example.test",
        10: "s3.example.test",
        11: 1,
        12: [1, False],
        13: [bytes([192, 0, 2, 10]), 50123],
    }
    e.update(over or {})
    return e


def put(over=None) -> dict:
    o = {
        1: 1,
        2: 20,
        3: idb(0x16),
        4: evidence(),
        5: "examplebucket",
        6: b"photos/2026/cat.jpg",
        7: 1,
        8: [20, {1: 5}],
        10: [1, 5],
    }
    o.update(over or {})
    return o


def get(over=None) -> dict:
    o = put({2: 21, 8: [21, {}], 10: 0})
    o.update(over or {})
    return o


VERSION_TEXT = "1" + "0" * 25 + "1"   # the generation with value 1: the smallest valid versioned token


def cases():
    out = []
    # PRESERVE
    out.append(("ok-put-unsigned", put()))
    out.append(("ok-put-signed-full", put({
        4: evidence({6: [1, bytes(range(32))]}),
        8: [20, {1: 11, 2: bytes(range(16)), 3: "text/plain", 4: [["a-meta", "v1"], ["b", "x y"]]}],
        10: [1, 11],
        13: [3, 9],
    })))
    out.append(("ok-get-whole", get()))
    out.append(("ok-get-range-fromto-versioned", get({8: [21, {1: [1, 0, 99]}], 7: [3, VERSION_TEXT]})))
    out.append(("ok-get-range-from-null", get({8: [21, {1: [2, 100]}], 7: 2})))
    out.append(("ok-get-range-suffix", get({8: [21, {1: [3, 500]}]})))
    out.append(("ok-key-utf8-byte-exact", get({6: "fötö/ünïcode 文件 .txt".encode("utf-8")})))
    out.append(("ok-virtual-v6-presigned-streaming", put({4: evidence({
        5: [2, 1_800_000_600_000], 6: [3, True, False], 10: "examplebucket.s3.example.test", 11: 2,
        12: [1, True], 13: [bytes(range(1, 17)), 443]})})))
    # an empty metadata value is a value (S3 accepts `x-amz-meta-a:`), not an absent field
    out.append(("ok-put-metadata-empty-value", put({8: [20, {1: 5, 4: [["a", ""]]}]})))
    # DENY, one defect each
    out.append(("x-version-2", put({1: 2}), "UnsupportedVersion"))
    out.append(("x-unknown-key-15", put({15: 0}), "UnknownKey"))
    out.append(("x-deadline-14", put({14: 1000}), "Malformed"))
    out.append(("x-conditions-9", put({9: {}}), "UnsupportedField"))
    out.append(("x-op-head-22", put({2: 22}), "UnsupportedOperation"))
    out.append(("x-op-999", put({2: 999}), "Malformed"))
    out.append(("x-args-op-mismatch", put({8: [21, {}]}), "ArgsMismatch"))
    out.append(("x-put-body-length", put({10: [1, 6]}), "ArgsMismatch"))
    out.append(("x-get-relay-body", get({10: [1, 5]}), "ArgsMismatch"))
    out.append(("x-zero-request-id", put({3: bytes(16)}), "ZeroId"))
    out.append(("x-zero-endpoint-generation", put({4: evidence({2: [idb(0x15), 0, idb(0x0A), idb(0x0B)]})}), "ZeroId"))
    out.append(("x-zero-principal", put({4: evidence({4: bytes(16)})}), "ZeroId"))
    out.append(("x-key-invalid-utf8", get({6: b"\xff\xfe"}), "BadKey"))
    out.append(("x-key-empty", get({6: b""}), "BadKey"))
    out.append(("x-bucket-uppercase", put({5: "ExampleBucket"}), "BadBucket"))
    out.append(("x-bucket-short", put({5: "ab"}), "BadBucket"))
    out.append(("x-signed-headers-unsorted", put({4: evidence({7: ["x-amz-date", "host"]})}), "Malformed"))
    out.append(("x-signed-headers-no-host", put({4: evidence({7: ["x-amz-date"]})}), "Malformed"))
    out.append(("x-signed-headers-uppercase", put({4: evidence({7: ["X-Amz-Date", "host"]})}), "BadText"))
    out.append(("x-range-backwards", get({8: [21, {1: [1, 10, 5]}]}), "Malformed"))
    out.append(("x-range-suffix-0", get({8: [21, {1: [3, 0]}]}), "Malformed"))
    out.append(("x-metadata-unsorted", put({8: [20, {1: 5, 4: [["b", "1"], ["a", "2"]]}]}), "Malformed"))
    out.append(("x-tls12", put({4: evidence({12: [2, False]})}), "UnsupportedField"))
    out.append(("x-version-null-text", get({7: [3, "null"]}), "Malformed"))
    out.append(("x-not-a-map", [1, 20], "Malformed"))
    # one encoding per operation: an optional array is absent when empty, never present and empty
    out.append(("x-required-caps-empty", put({13: []}), "Malformed"))
    out.append(("x-metadata-empty", put({8: [20, {1: 5, 4: []}]}), "Malformed"))
    return out


def render() -> str:
    lines = [
        "# SEAM-07 0.3 NormalizedOperation wire form v1 (CT-S3-48), written by tools/fixture-ref/s3_operation_ref.py.",
        "# Each case: bytes=<the encoded operation>, then expect=ok op=<code> or expect=err=<S3WireError variant>.",
    ]
    for c in cases():
        name, value = c[0], c[1]
        b = enc(value)
        lines.append(f"[case {name}]")
        lines.append(f"bytes={b.hex()}")
        if len(c) == 2:
            lines.append(f"expect=ok op={value[2]}")
        else:
            lines.append(f"expect=err={c[2]}")
    return "\n".join(lines) + "\n"


def main(argv) -> int:
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: s3_operation_ref.py --print | --check", file=sys.stderr)
        return 2
    text = render()
    if argv[1] == "--print":
        sys.stdout.write(text)
        return 0
    with open(OUT, encoding="utf-8") as f:
        have = f.read()
    if have != text:
        print(f"MISMATCH: {OUT} differs from the reference", file=sys.stderr)
        return 1
    print(f"ok: {OUT} reproduced ({text.count('[case ')} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
