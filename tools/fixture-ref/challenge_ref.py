#!/usr/bin/env python3
"""Independent reference for the SEAM-13 challenge wire form (§3.8; CT-ID-62): v2 (0.25) and the historic v1 (0.18).

Written from the specifications, not from the Rust code under test:
- deterministic CBOR per RFC 8949 §4.2.1 / SEAM-02 §3.16b `nvstx-dcbor-v1` (shortest heads, definite lengths, map keys
  sorted by their encoded bytes), with its own small encoder below;
- the SEAM-13 §3.8 keys: 1 version, 2 challenge_id, 3 nonce, 4 node_id, 5 purpose, 6 format, 7 request,
  8 issued_at_ms, 9 expires_at_ms, 10 verifier, 11 policy_generation, 21 extensions; purpose codes 1-7, format codes
  1-4; the identifiers (keys 2, 4, 10) are never all zero (SEAM-02 INV-DM-24);
- v2 (0.25): key 1 = 2; key 7 = [provider, selector], `provider` the evidence-format code (it must equal key 6) and
  `selector` 1-256 opaque bytes, present exactly when the format table row takes a selector (today only code 4). The
  reference never builds or parses a selector: the bytes below are opaque test values. A whole challenge is at most
  512 bytes;
- v1 (0.18, historic): key 1 = 1; key 7 = [1, TPMS_PCR_SELECTION] for format 4 (u16 hash 0x000B big-endian,
  u8 sizeofSelect = 3, then pcrSelect with bit j of byte i selecting PCR 8i+j). v1 maps are refused by a 0.25 decoder
  (`UnsupportedVersion`): CT-ID-62 reads `challenge-v1.txt` as negative cases. Its renderer stays here so `--check`
  proves the historic file is unchanged.

Every case is deterministic: `--print` writes both vector files into the crate, `--print-to DIR` writes them into DIR
(for a reviewed copy), and `--check` rebuilds both and compares them byte for byte with the committed files.
Run: python3 -I tools/fixture-ref/challenge_ref.py [--print | --print-to DIR | --check]
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VECTOR_DIR = os.path.join(ROOT, "crates", "nv-stx-identity", "tests", "vectors")
V1_NAME = "challenge-v1.txt"
V2_NAME = "challenge-v2.txt"
MAX_CHALLENGE_LEN = 512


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


def base(version, purpose=2, fmt=1, request=None):
    c = {
        1: version, 2: bytes(range(0x10, 0x20)), 3: bytes(range(0x40, 0x60)), 4: bytes(range(0x30, 0x40)),
        5: purpose, 6: fmt, 8: 1_800_000_000_000, 9: 1_800_000_120_000, 10: bytes(range(0xA0, 0xB0)), 11: 4,
    }
    if request is not None:
        c[7] = request
    return c


# ---- v1 (0.18), historic: unchanged so the committed challenge-v1.txt reproduces byte for byte --------------------

def tpms(pcrs, hash_alg=0x000B, size=3) -> bytes:
    bitmap = bytearray(size)
    for i in pcrs:
        bitmap[i // 8] |= 1 << (i % 8)
    return hash_alg.to_bytes(2, "big") + bytes([size]) + bytes(bitmap)


def cases_v1():
    """(name, map, expect) of the 0.18 file: `ok purpose=<p> format=<f> request=<none|tpm:<indices>>` or `err=<variant>`."""
    b1 = lambda purpose=2, fmt=1, request=None: base(1, purpose, fmt, request)  # noqa: E731
    tpm = [1, tpms([0, 7, 8, 23])]
    out = [
        ("v-tpm", b1(2, 4, tpm), "ok purpose=2 format=4 request=tpm:0,7,8,23"),
        ("v-bf3", b1(1, 1), "ok purpose=1 format=1 request=none"),
        ("v-dev", b1(7, 3), "ok purpose=7 format=3 request=none"),
    ]
    ext = b1(3, 4, tpm)
    ext[21] = {9: "non-critical", "vendor": 1}
    out.append(("v-noncritical-extension", ext, "ok purpose=3 format=4 request=tpm:0,7,8,23"))
    v2 = b1(2, 4, tpm)
    v2[1] = 2
    out.append(("x-version-2", v2, "err=UnsupportedVersion"))
    unk = b1(2, 4, tpm)
    unk[12] = 0
    out.append(("x-unknown-key-12", unk, "err=UnknownKey"))
    out.append(("x-purpose-0", b1(0, 1), "err=UnknownPurpose"))
    out.append(("x-purpose-8", b1(8, 1), "err=UnknownPurpose"))
    out.append(("x-format-5", b1(2, 5), "err=UnknownFormat"))
    out.append(("x-tpm-without-request", b1(2, 4), "err=RequestMismatch"))
    out.append(("x-bf3-with-request", b1(2, 1, tpm), "err=RequestMismatch"))
    out.append(("x-selection-sha1-bank", b1(2, 4, [1, tpms([0], hash_alg=0x0004)]), "err=BadSelection"))
    out.append(("x-selection-size-4", b1(2, 4, [1, tpms([0], size=4)]), "err=BadSelection"))
    out.append(("x-selection-empty", b1(2, 4, [1, tpms([])]), "err=BadSelection"))
    short = b1(2, 4, tpm)
    short[3] = bytes(31)
    out.append(("x-nonce-31", short, "err=Malformed"))
    for key, name in ((2, "challenge-id"), (4, "node-id"), (10, "verifier")):
        zero = b1(2, 4, tpm)
        zero[key] = bytes(16)
        out.append((f"x-zero-{name}", zero, "err=ZeroId"))
    bad_t = b1(2, 4, tpm)
    bad_t[9] = bad_t[8]
    out.append(("x-expires-not-after-issued", bad_t, "err=BadValidity"))
    crit = b1(2, 4, tpm)
    crit[21] = {Nint(0): "critical"}
    out.append(("x-critical-extension", crit, "err=CriticalExtension"))
    return out


def render_v1() -> str:
    lines = [
        "# SEAM-13 0.18 challenge wire vectors (CT-ID-62), written by tools/fixture-ref/challenge_ref.py --print;",
        "# --check reproduces them byte for byte.",
    ]
    for name, m, expect in cases_v1():
        lines += [f"[case {name}]", "bytes=" + enc(m).hex(), "expect=" + expect]
    return "\n".join(lines) + "\n"


# ---- v2 (0.25) ------------------------------------------------------------------------------------------------------

# Opaque selector test values. The six bytes happen to be what a code-4 provider would send for one selection, but the
# reference treats every selector as bytes only (the core never parses it).
SEL6 = bytes([0x00, 0x0B, 0x03, 0x81, 0x01, 0x80])
SEL256 = bytes(range(256))


def cases_v2():
    """(name, map, expect): `ok purpose=<p> format=<f> request=<none|provider:<code>:<hex>>` or `err=<variant>`."""
    b2 = lambda purpose=2, fmt=1, request=None: base(2, purpose, fmt, request)  # noqa: E731
    req4 = [4, SEL6]
    out = [
        ("v-provider-4", b2(2, 4, req4), f"ok purpose=2 format=4 request=provider:4:{SEL6.hex()}"),
        ("v-format-1", b2(1, 1), "ok purpose=1 format=1 request=none"),
        ("v-dev", b2(7, 3), "ok purpose=7 format=3 request=none"),
        ("v-selector-1", b2(6, 4, [4, b"\x01"]), "ok purpose=6 format=4 request=provider:4:01"),
        ("v-selector-256", b2(5, 4, [4, SEL256]), f"ok purpose=5 format=4 request=provider:4:{SEL256.hex()}"),
    ]
    ext = b2(3, 4, req4)
    ext[21] = {9: "non-critical", "vendor": 1}
    out.append(("v-noncritical-extension", ext, f"ok purpose=3 format=4 request=provider:4:{SEL6.hex()}"))
    # DENY, each one field away from a valid challenge
    v1 = base(1, 2, 4, [1, tpms([0, 7, 8, 23])])
    out.append(("x-version-1", v1, "err=UnsupportedVersion"))
    v1_none = base(1, 1, 1)
    out.append(("x-version-1-no-request", v1_none, "err=UnsupportedVersion"))
    v3 = b2(2, 4, req4)
    v3[1] = 3
    out.append(("x-version-3", v3, "err=UnsupportedVersion"))
    unk = b2(2, 4, req4)
    unk[12] = 0
    out.append(("x-unknown-key-12", unk, "err=UnknownKey"))
    out.append(("x-purpose-0", b2(0, 1), "err=UnknownPurpose"))
    out.append(("x-purpose-8", b2(8, 1), "err=UnknownPurpose"))
    out.append(("x-format-0", b2(2, 0), "err=UnknownFormat"))
    out.append(("x-format-5", b2(2, 5), "err=UnknownFormat"))
    out.append(("x-format-4-without-request", b2(2, 4), "err=RequestMismatch"))
    out.append(("x-format-1-with-request", b2(2, 1, [1, SEL6]), "err=RequestMismatch"))
    out.append(("x-dev-with-request", b2(2, 3, [3, SEL6]), "err=RequestMismatch"))
    out.append(("x-provider-not-format", b2(2, 4, [1, SEL6]), "err=ProviderMismatch"))
    out.append(("x-selector-0", b2(2, 4, [4, b""]), "err=SelectorLength"))
    out.append(("x-selector-257", b2(2, 4, [4, bytes(257)]), "err=SelectorLength"))
    out.append(("x-request-not-array", b2(2, 4, SEL6), "err=Malformed"))
    out.append(("x-request-three-items", b2(2, 4, [4, SEL6, 0]), "err=Malformed"))
    short = b2(2, 4, req4)
    short[3] = bytes(31)
    out.append(("x-nonce-31", short, "err=Malformed"))
    for key, name in ((2, "challenge-id"), (4, "node-id"), (10, "verifier")):
        zero = b2(2, 4, req4)
        zero[key] = bytes(16)
        out.append((f"x-zero-{name}", zero, "err=ZeroId"))
    bad_t = b2(2, 4, req4)
    bad_t[9] = bad_t[8]
    out.append(("x-expires-not-after-issued", bad_t, "err=BadValidity"))
    crit = b2(2, 4, req4)
    crit[21] = {Nint(0): "critical"}
    out.append(("x-critical-extension", crit, "err=CriticalExtension"))
    big = b2(2, 4, [4, SEL256])
    big[21] = {9: "x" * 200}
    out.append(("x-over-512-bytes", big, "err=TooLarge"))
    return out


def render_v2() -> str:
    lines = [
        "# SEAM-13 0.25 challenge wire v2 vectors (CT-ID-62), written by tools/fixture-ref/challenge_ref.py;",
        "# --check reproduces them byte for byte. Selectors are opaque bytes to the reference and to the core.",
    ]
    for name, m, expect in cases_v2():
        b = enc(m)
        ok = expect.startswith("ok")
        # the size rule the decoder holds: every valid case fits, the TooLarge case does not
        if ok and len(b) > MAX_CHALLENGE_LEN:
            raise ValueError(f"{name}: {len(b)} bytes exceeds {MAX_CHALLENGE_LEN}")
        if expect == "err=TooLarge" and len(b) <= MAX_CHALLENGE_LEN:
            raise ValueError(f"{name}: {len(b)} bytes does not exceed {MAX_CHALLENGE_LEN}")
        lines += [f"[case {name}]", "bytes=" + b.hex(), "expect=" + expect]
    return "\n".join(lines) + "\n"


def write_both(directory: str) -> None:
    for name, text in ((V1_NAME, render_v1()), (V2_NAME, render_v2())):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {path}")


def main() -> int:
    args = sys.argv[1:]
    if args == ["--print"]:
        write_both(VECTOR_DIR)
        return 0
    if len(args) == 2 and args[0] == "--print-to":
        write_both(args[1])
        return 0
    if args == ["--check"]:
        bad = 0
        for name, text, count in ((V1_NAME, render_v1(), len(cases_v1())), (V2_NAME, render_v2(), len(cases_v2()))):
            with open(os.path.join(VECTOR_DIR, name), encoding="utf-8") as fh:
                current = fh.read()
            if text != current:
                print(f"{name}: vectors differ from the reference", file=sys.stderr)
                bad += 1
            else:
                print(f"ok: {name}: {count} cases reproduced")
        return 1 if bad else 0
    print("usage: challenge_ref.py --print | --print-to DIR | --check", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
