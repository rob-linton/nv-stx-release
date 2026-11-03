#!/usr/bin/env python3
"""Independent reference for the SEAM-14 §3.7 / SEAM-17 §3.10.2 opaque management token form
(crates/nv-stx-auth/src/token.rs): prefix + unpadded base64url (RFC 4648 §5) of 32 bytes, stored as SHA-256 of the
full text. Golden vectors for the token codec's unit test (crates/nv-stx-auth/src/token.rs,
`encoder_and_hash_match_the_reference_vectors`).

The oracle is the Python standard library (base64, hashlib), not aws-lc-rs and not the Rust code. Before it writes
anything it checks base64.urlsafe_b64encode against the RFC 4648 §10 test vectors; if that fails it refuses to emit.
Python's decoder needs padding and ignores non-zero trailing bits, so a negative is judged here by the canonical
round trip: a body is valid only if it is 43 characters and urlsafe_b64encode(decode(body)).rstrip("=") == body.

The token bytes are PUBLISHED TEST INPUTS ONLY: token i = SHA-256("auz_token_ref token" || i).

Line formats:
  tok <prefix> <bytes-hex> <text> <sha256-of-text-hex>
  bad <text> <reason>
Run: python3 -I tools/fixture-ref/auz_token_ref.py [--print | --check]
"""

import base64
import binascii
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-auth", "tests", "vectors", "auz-token-v1.txt")
PREFIXES = ["nvx1a_", "nvx1r_", "nvx1s_", "nvx1v_"]

# RFC 4648 §10 (as published; never edited to make the self-check pass).
RFC4648 = [(b"", ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"foob", "Zm9vYg=="),
           (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy")]


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def canonical(body: str) -> bool:
    if len(body) != 43:
        return False
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return False
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in body):
        return False
    return len(raw) == 32 and b64u(raw) == body


def self_check() -> None:
    for plain, coded in RFC4648:
        if base64.urlsafe_b64encode(plain).decode("ascii") != coded:
            sys.exit(f"self-check failed on RFC 4648 vector {plain!r}; refusing to emit")


def lines() -> list:
    out = ["# SEAM-14 §3.7 / SEAM-17 §3.10.2 token vectors, written by tools/fixture-ref/auz_token_ref.py (Python",
           "# stdlib base64 + hashlib) after its RFC 4648 self-check. Test inputs only."]
    good = None
    for i in range(8):
        raw = hashlib.sha256(b"auz_token_ref token" + bytes([i])).digest()
        prefix = PREFIXES[i % len(PREFIXES)]
        text = prefix + b64u(raw)
        assert canonical(text[len(prefix):])
        out.append(f"tok {prefix} {raw.hex()} {text} {hashlib.sha256(text.encode('ascii')).hexdigest()}")
        good = good or text
    body = good[6:]
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(body[-1])
    noncanon = body[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last | 1]
    negatives = [
        (good[:6] + body[:-1], "42-chars"),
        (good[:6] + body + "A", "44-chars"),
        (good[:6] + body + "=", "padding"),
        (good[:6] + body[:-1] + "+", "standard-alphabet"),
        (good[:6] + noncanon, "unused-bits-set"),
        ("nvx1x_" + body, "unknown-prefix"),
        ("NVX1A_" + body, "prefix-case"),
        (good[:6] + body[:20] + " " + body[21:], "space"),
    ]
    for text, reason in negatives:
        if canonical(text[6:]) and text[:6] in PREFIXES:
            sys.exit(f"negative {reason} is canonical; refusing to emit")
        out.append(f"bad {text} {reason}")
    return out


def main() -> None:
    self_check()
    text = "\n".join(lines()) + "\n"
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--print":
        sys.stdout.write(text)
    elif mode == "--check":
        with open(OUT, encoding="utf-8") as f:
            if f.read() != text:
                sys.exit(f"{OUT} differs from the oracle")
        print(f"ok {OUT}")
    else:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
