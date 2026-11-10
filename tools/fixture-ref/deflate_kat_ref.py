#!/usr/bin/env python3
"""Raw DEFLATE (RFC 1951) KAT vectors for doca-kat (WP-M0-09 S0.9), written from Python's zlib, an implementation
independent of the shim's codec::inflate_raw and of DOCA. The plaintexts are the `case` blocks of the CP-010 LZ4
fixture, so both codecs run on the same inputs.

    python3 -I tools/fixture-ref/deflate_kat_ref.py            # (re)write the fixture
    python3 -I tools/fixture-ref/deflate_kat_ref.py --check    # exit 1 if the committed file differs

Forms: raw DEFLATE (wbits -15: no zlib or gzip wrapper) at levels 0 (stored blocks), 1, 6 and 9, one `vector` per
(level, case). zlib's output for a given level is deterministic for a fixed zlib version; the version is recorded.
doca-kat also derives one negative per vector (the stream cut 2 bytes short, which must never decode to the
plaintext)."""
import os
import sys
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt")
OUT = os.path.join(ROOT, "crates/nv-stx-nvidia/examples/doca-kat/deflate-vectors.v1.txt")
LEVELS = (0, 1, 6, 9)


def cases(path):
    out, case = [], None
    for line in open(path, encoding="utf-8"):
        k, _, v = line.strip().partition(" = ")
        if k == "case":
            case = v
        elif k == "plaintext" and case is not None:
            out.append((case, bytes.fromhex(v)))
            case = None
    return out


def raw_deflate(data, level):
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def render():
    cs = cases(SRC)
    if not cs:
        raise SystemExit(f"no cases in {SRC}")
    lines = [
        "# doca-kat raw DEFLATE vectors v1 (WP-M0-09 S0.9). Written by tools/fixture-ref/deflate_kat_ref.py; never",
        f"# edited by hand. Python zlib {zlib.ZLIB_RUNTIME_VERSION}, wbits -15 (raw RFC 1951), levels {', '.join(map(str, LEVELS))}.",
        "# Plaintexts: the case blocks of schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt.",
        "",
    ]
    for case, p in cs:
        assert zlib.decompress(raw_deflate(p, 6), -15) == p
        lines += [f"case = {case}", f"plaintext = {p.hex()}", ""]
    for level in LEVELS:
        for case, p in cs:
            blob = raw_deflate(p, level)
            assert zlib.decompress(blob, -15) == p, (level, case)
            lines += [f"vector = level-{level}/{case}", f"reference = {blob.hex()}", ""]
    return "\n".join(lines)


def main(argv):
    text = render()
    if "--check" in argv:
        have = open(OUT, encoding="ascii").read() if os.path.exists(OUT) else ""
        if have != text:
            print(f"deflate_kat_ref: {OUT} differs from the generator output", file=sys.stderr)
            return 1
        print("deflate_kat_ref: up to date")
        return 0
    with open(OUT, "w", encoding="ascii") as f:
        f.write(text)
    print(f"deflate_kat_ref: wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
