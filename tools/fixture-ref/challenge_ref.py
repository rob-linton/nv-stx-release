#!/usr/bin/env python3
"""Independent reference for the SEAM-13 0.18 challenge wire form (§3.8; CT-ID-62).

Written from the specifications, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- the SEAM-13 §3.8 (0.18) keys: 1 version, 2 challenge_id, 3 nonce, 4 node_id, 5 purpose, 6 format, 7 request
  ([1, TPMS_PCR_SELECTION] for a TPM quote, absent otherwise), 8 issued_at_ms, 9 expires_at_ms, 10 verifier,
  11 policy_generation, 21 extensions; purpose codes 1-7, format codes 1-4; the identifiers (keys 2, 4, 10) are
  never all zero (SEAM-02 INV-DM-24);
- TPMS_PCR_SELECTION per TPM 2.0 Library Specification Part 2: u16 hash (TPM_ALG_SHA256 0x000B, big-endian),
  u8 sizeofSelect = 3, then pcrSelect with bit j of byte i selecting PCR 8i+j.

Every case is deterministic: `--print` writes the vectors, `--check` rebuilds them and compares byte for byte.
Run: python3 -I tools/fixture-ref/challenge_ref.py [--print | --check]
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors", "challenge-v1.txt")


class Nint:
    """The CBOR negative integer -1 - n."""

    def __init__(self, n: int):
        self.n = n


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
    if v is None:
        return b"\xf6"
    if isinstance(v, Nint):
        return head(1, v.n)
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


def tpms(pcrs, hash_alg=0x000B, size=3) -> bytes:
    bitmap = bytearray(size)
    for i in pcrs:
        bitmap[i // 8] |= 1 << (i % 8)
    return hash_alg.to_bytes(2, "big") + bytes([size]) + bytes(bitmap)


def base(purpose=2, fmt=1, request=None):
    c = {
        1: 1, 2: bytes(range(0x10, 0x20)), 3: bytes(range(0x40, 0x60)), 4: bytes(range(0x30, 0x40)), 5: purpose,
        6: fmt, 8: 1_800_000_000_000, 9: 1_800_000_120_000, 10: bytes(range(0xA0, 0xB0)), 11: 4,
    }
    if request is not None:
        c[7] = request
    return c


def cases():
    """(name, map, expect): `ok purpose=<p> format=<f> request=<none|tpm:<indices>>` or `err=<variant>`."""
    tpm = [1, tpms([0, 7, 8, 23])]
    out = [
        ("v-tpm", base(2, 4, tpm), "ok purpose=2 format=4 request=tpm:0,7,8,23"),
        ("v-bf3", base(1, 1), "ok purpose=1 format=1 request=none"),
        ("v-dev", base(7, 3), "ok purpose=7 format=3 request=none"),
    ]
    ext = base(3, 4, tpm)
    ext[21] = {9: "non-critical", "vendor": 1}
    out.append(("v-noncritical-extension", ext, "ok purpose=3 format=4 request=tpm:0,7,8,23"))
    # DENY, each one field away from a valid challenge
    v2 = base(2, 4, tpm)
    v2[1] = 2
    out.append(("x-version-2", v2, "err=UnsupportedVersion"))
    unk = base(2, 4, tpm)
    unk[12] = 0
    out.append(("x-unknown-key-12", unk, "err=UnknownKey"))
    out.append(("x-purpose-0", base(0, 1), "err=UnknownPurpose"))
    out.append(("x-purpose-8", base(8, 1), "err=UnknownPurpose"))
    out.append(("x-format-5", base(2, 5), "err=UnknownFormat"))
    out.append(("x-tpm-without-request", base(2, 4), "err=RequestMismatch"))
    out.append(("x-bf3-with-request", base(2, 1, tpm), "err=RequestMismatch"))
    out.append(("x-selection-sha1-bank", base(2, 4, [1, tpms([0], hash_alg=0x0004)]), "err=BadSelection"))
    out.append(("x-selection-size-4", base(2, 4, [1, tpms([0], size=4)]), "err=BadSelection"))
    out.append(("x-selection-empty", base(2, 4, [1, tpms([])]), "err=BadSelection"))
    short = base(2, 4, tpm)
    short[3] = bytes(31)
    out.append(("x-nonce-31", short, "err=Malformed"))
    # SEAM-02 INV-DM-24: an all-zero identifier is never valid (#467 review, nv-stx4)
    for key, name in ((2, "challenge-id"), (4, "node-id"), (10, "verifier")):
        zero = base(2, 4, tpm)
        zero[key] = bytes(16)
        out.append((f"x-zero-{name}", zero, "err=ZeroId"))
    bad_t = base(2, 4, tpm)
    bad_t[9] = bad_t[8]
    out.append(("x-expires-not-after-issued", bad_t, "err=BadValidity"))
    crit = base(2, 4, tpm)
    crit[21] = {Nint(0): "critical"}
    out.append(("x-critical-extension", crit, "err=CriticalExtension"))
    return out


def render() -> str:
    lines = [
        "# SEAM-13 0.18 challenge wire vectors (CT-ID-62), written by tools/fixture-ref/challenge_ref.py --print;",
        "# --check reproduces them byte for byte.",
    ]
    for name, m, expect in cases():
        lines += [f"[case {name}]", "bytes=" + enc(m).hex(), "expect=" + expect]
    return "\n".join(lines) + "\n"


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        with open(OUT, "w", encoding="utf-8") as fh:
            fh.write(render())
        print(f"wrote {OUT}")
        return 0
    if args == ["--check"]:
        with open(OUT, encoding="utf-8") as fh:
            current = fh.read()
        if render() != current:
            print("vectors differ from the reference", file=sys.stderr)
            return 1
        print(f"ok: {len(cases())} cases reproduced")
        return 0
    print("usage: challenge_ref.py --print | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
