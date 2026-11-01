#!/usr/bin/env python3
"""Independent reference for the AES-256-KWP primitive under SEAM-15 `aes256-kwp-ctx-v1` and SEAM-22
`kms-kwp-ctx-v1` (NIST SP 800-38F KWP = RFC 5649). Golden vectors for
crates/nv-stx-kms-core/tests/ct_kms_05_kwp_primitive.rs.

The oracle is Python `cryptography` (OpenSSL), not aws-lc-rs. Before it writes anything it checks itself against
the two published RFC 5649 §6 vectors (192-bit KEK, which aws-lc-rs does not offer, so only the oracle can be
anchored there). If that self-check fails it refuses to emit: the RFC values are never edited to make it pass.

The 256-bit KEK and the plaintexts are PUBLISHED TEST INPUTS ONLY: KEK = SHA-256("kwp_ref kek"), plaintext of
length n = the first n bytes of the SHA-256 chain "kwp_ref plaintext" (block i = SHA-256(label || i)).

Line format:  kwp <len> <plaintext-hex> <wrapped-hex>
Run: python3 -I tools/fixture-ref/kwp_ref.py [--print | --check]
"""

import hashlib
import os
import sys

from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding, aes_key_wrap_with_padding

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-kms-core", "tests", "vectors", "aes256-kwp-primitive.txt")

# RFC 5649 §6 (Housley, Dworkin, 2009), "Padded Key Wrap Examples", as published.
RFC5649_KEK = bytes.fromhex("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
RFC5649 = [
    (bytes.fromhex("c37b7e6492584340bed12207808941155068f738"),
     bytes.fromhex("138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a")),
    (bytes.fromhex("466f7250617369"),
     bytes.fromhex("afbeb0f07dfbf5419200f2ccb50bb24f")),
]

LENGTHS = [1, 7, 8, 9, 15, 16, 31, 32, 33, 64, 255]   # the 4096 B maximum is round-tripped by the Rust test


def self_check() -> None:
    for key, wrapped in RFC5649:
        if aes_key_wrap_with_padding(RFC5649_KEK, key) != wrapped:
            raise SystemExit("kwp_ref: RFC 5649 §6 wrap self-check FAILED; refusing to emit vectors")
        if aes_key_unwrap_with_padding(RFC5649_KEK, wrapped) != key:
            raise SystemExit("kwp_ref: RFC 5649 §6 unwrap self-check FAILED; refusing to emit vectors")


def plaintext(n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(b"kwp_ref plaintext" + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


KEK = hashlib.sha256(b"kwp_ref kek").digest()


def render() -> str:
    self_check()
    lines = [
        "# AES-256-KWP (SP 800-38F / RFC 5649) vectors, written by tools/fixture-ref/kwp_ref.py (OpenSSL via Python",
        "# cryptography), after its self-check against the RFC 5649 §6 published vectors. Test inputs only.",
        f"kek {KEK.hex()}",
    ]
    for n in LENGTHS:
        p = plaintext(n)
        lines.append(f"kwp {n} {p.hex()} {aes_key_wrap_with_padding(KEK, p).hex()}")
    return "\n".join(lines) + "\n"


def main() -> int:
    text = render()
    if "--print" in sys.argv[1:]:
        sys.stdout.write(text)
        return 0
    if "--check" in sys.argv[1:]:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.stderr.write("aes256-kwp-primitive.txt differs from the reference output\n")
                return 1
        print(f"ok: RFC 5649 §6 self-check passed; {OUT} matches the reference ({text.count(chr(10))} lines)")
        return 0
    sys.stderr.write("use --print or --check\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
