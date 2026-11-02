#!/usr/bin/env python3
"""Independent reference for the SEAM-03 §3.8 policy-stripe selection (OD-MD-07, S = 16).

    stripe = u16::from_be_bytes(SHA-256(bucket_id || esc(key))[0..2]) mod S

`esc` is re-implemented here from §3.4.2 (each 0x00 becomes 0x00 0xFF; terminator 0x00 0x01), not imported from the
Rust codec, so a defect in either side shows up as a golden mismatch.

Prints the golden vectors (tab-separated: bucket_id hex, key hex, stripe) for
schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv; `--check FILE` compares an existing file instead.
"""
import hashlib
import sys

S = 16


def esc(b: bytes) -> bytes:
    return b.replace(b"\x00", b"\x00\xff") + b"\x00\x01"


def stripe(bucket: bytes, key: bytes) -> int:
    d = hashlib.sha256(bucket + esc(key)).digest()
    return int.from_bytes(d[0:2], "big") % S


VECTORS = [
    (bytes([0x30] * 16), b""),
    (bytes([0x30] * 16), b"a"),
    (bytes([0x30] * 16), b"photos/2026/11/02/img_0001.jpg"),
    (bytes([0x30] * 16), b"a\x00b"),  # an embedded NUL is escaped
    (bytes([0x30] * 16), b"\x00"),
    (bytes([0x31] * 16), b"photos/2026/11/02/img_0001.jpg"),  # same key, another bucket
    (bytes(range(16)), "ключ/日本語".encode("utf-8")),
    (bytes([0xFF] * 16), b"x" * 1024),
]


def key_field(key: bytes) -> str:
    # a key of one repeated byte longer than 32 bytes is written `rep:<byte hex>:<count>` (the reader expands it)
    if len(key) > 32 and len(set(key)) == 1:
        return f"rep:{key[0]:02x}:{len(key)}"
    return key.hex()


def render() -> str:
    lines = ["# bucket_id_hex\tkey (hex, or rep:<byte>:<count>)\tstripe (SEAM-03 §3.8, S = 16; tools/fixture-ref/md_stripe.py)"]
    for bucket, key in VECTORS:
        lines.append(f"{bucket.hex()}\t{key_field(key)}\t{stripe(bucket, key)}")
    return "\n".join(lines) + "\n"


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            if f.read() != render():
                sys.exit("policy-stripe vectors differ from the reference")
        print(f"check: {len(VECTORS)} stripe vectors match")
        return
    sys.stdout.write(render())


if __name__ == "__main__":
    main()
