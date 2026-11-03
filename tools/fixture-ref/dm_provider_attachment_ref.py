#!/usr/bin/env python3
"""Independent reference for SEAM-02 0.26 CT-DM-36: the DM-CBE/1 encoding of `ProviderAttachment` (struct code
0x0203, version 1; §3.13d, §3.16, §3.16a). Written from the seam text with its own writer (struct.pack, big-endian),
not from the Rust code. Golden vectors for crates/nv-stx-types.

Encoding (§3.16 row `ProviderAttachment`, generic struct rule):
  struct code u16 (0x0203) | schema version u16 (1)
  provider: ProviderRef = package (16) | release (16) | release_digest (32)       -- no struct header
  schema u16 (non-zero)
  bytes: long byte string = u16 length (1..=1,024) | bytes
At most 4 + 64 + 2 + 2 + 1,024 = 1,096 bytes (PROVIDER_ATTACHMENT_CBE_MAX).

Error names: truncation and trailing bytes are `MalformedEncoding` (§3.16 decoding-failure rule); `schema` 0 and
`bytes` outside 1..=1,024 are `MalformedEncoding` (§3.13d constructor row); an unexpected struct code and a version
other than 1 are `UnsupportedSchema` (§3.16a "Unknown code", §5, and the parallel ContextClaim version rule).

Format of the vectors file:
  [case <name>]
  type=attachment
  bytes=<hex>
  expect=ok | expect=err=<DomainError variant name> | expect=err= (any refusal)

Run: python3 -I tools/fixture-ref/dm_provider_attachment_ref.py [--print | --check]
"""

import os
import struct
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "crates", "nv-stx-types", "tests",
                   "vectors", "provider-attachment-v1.txt")

STRUCT_CODE = 0x0203
VERSION = 1
BYTES_MAX = 1024
CBE_MAX = 1096

PACKAGE = bytes(15) + b"\x01"       # PackageId (TypedId, 16 raw bytes)
RELEASE = bytes(15) + b"\x02"       # ReleaseId (TypedId, 16 raw bytes)
DIGEST = b"\x5a" * 32               # ArtifactDigest (32 raw bytes)


def u16(v):
    return struct.pack(">H", v)


def provider_ref():
    return PACKAGE + RELEASE + DIGEST                     # ProviderRef: 64 bytes, no struct header


def attachment(payload, schema=1, code=STRUCT_CODE, version=VERSION, declared_len=None):
    n = len(payload) if declared_len is None else declared_len
    return u16(code) + u16(version) + provider_ref() + u16(schema) + u16(n) + payload


def pattern(n):
    return bytes(i % 251 for i in range(n))


def cases():
    ok_min = attachment(b"\x42", schema=1)
    ok_max = attachment(pattern(BYTES_MAX), schema=0xFFFF)
    assert len(ok_min) == 73, len(ok_min)
    assert len(ok_max) == CBE_MAX, len(ok_max)
    c = []
    # PRESERVE
    c.append(("ok-min", ok_min, "ok"))
    c.append(("ok-max", ok_max, "ok"))
    c.append(("ok-schema-7", attachment(b"\xa5" * 16, schema=7), "ok"))
    # DENY, one defect each
    c.append(("err-schema-0", attachment(b"\x42", schema=0), "err=MalformedEncoding"))
    c.append(("err-empty-bytes", attachment(b"", schema=1), "err=MalformedEncoding"))
    c.append(("err-1025-bytes", attachment(pattern(BYTES_MAX + 1), schema=1), "err=MalformedEncoding"))
    c.append(("err-length-past-end", attachment(b"\x42" * 9, schema=1, declared_len=10), "err=MalformedEncoding"))
    c.append(("err-wrong-code-0202", attachment(b"\x42", code=0x0202), "err=UnsupportedSchema"))
    c.append(("err-version-2", attachment(b"\x42", version=2), "err=UnsupportedSchema"))
    c.append(("err-version-0", attachment(b"\x42", version=0), "err=UnsupportedSchema"))
    c.append(("err-trailing-byte", ok_min + b"\x00", "err=MalformedEncoding"))
    c.append(("err-truncated-header", b"\x02\x03\x00", "err=MalformedEncoding"))
    return c


def render():
    lines = [
        "# SEAM-02 0.26 CT-DM-36: DM-CBE of ProviderAttachment (0x0203 v1),",
        "# written by tools/fixture-ref/dm_provider_attachment_ref.py. expect=err= with no name: any refusal.",
    ]
    for name, raw, expect in cases():
        lines += [f"[case {name}]", "type=attachment", f"bytes={raw.hex()}", f"expect={expect}"]
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) != 2 or argv[1] not in ("--print", "--check"):
        print("usage: dm_provider_attachment_ref.py --print | --check", file=sys.stderr)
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
