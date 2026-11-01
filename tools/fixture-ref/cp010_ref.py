#!/usr/bin/env python3
"""Independent reference for CP-010 LZ4 record vectors (D35 item 3b; SEAM-16 §3.32 interchangeable records).

The oracle is the system liblz4 (the canonical C implementation, reached through ctypes; nothing is installed), which
shares no code with lz4_flex, the pure-Rust codec CP-010 uses. LZ4 output is not unique, so the vectors prove
interchangeability in both directions instead of byte identity:

- decode direction: `reference` blobs are liblz4's output; CP-010 must decode each to its case's plaintext;
- encode direction: `software` blobs are CP-010's output (imported from the Rust test, below); liblz4 must decode each to
  the plaintext. `--check` re-proves this with liblz4 every time.

Forms (SEAM-10 OD-FFI-15 is open, so every form a BlueField answer may need is covered; its owner asked for these):
  block            LZ4 block format
  frame-plain      LZ4 frame: 64 KiB max blocks, independent blocks, content size, no dictionary, no checksums
  frame-checked    the same with a block checksum per block and a content checksum
Every frame this script writes is re-parsed against the LZ4 frame-format specification (FLG/BD bits, content size,
dictionary), so a ctypes layout mistake in LZ4F_preferences_t fails here instead of producing wrong vectors.

  cp010_ref.py                         write the vector file (software blobs "pending")
  cp010_ref.py --import-software FILE  fold the Rust test's software blobs (NVSTX_CP010_SOFTWARE_OUT) into the file
  cp010_ref.py --check                 re-derive the plaintexts; liblz4 must decode every reference and software blob
"""

import ctypes
import hashlib
import os
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "schemas", "records", "fixtures", "ext", "cp-010", "lz4-records.v1.txt")
LIB = ctypes.CDLL("liblz4.so.1")

FORMS = ["block", "frame-plain", "frame-checked"]


def h(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(label.encode() + struct.pack("<I", i)).digest()
        i += 1
    return out[:n]


def text(n):
    words = [b"object", b"record", b"segment", b"namespace", b"bucket", b"replica", b"stripe", b"manifest"]
    out = b""
    i = 0
    while len(out) < n:
        out += words[h(f"text/{i}", 1)[0] % len(words)] + b" "
        i += 1
    return out[:n]


CASES = [
    ("one-byte", lambda: b"A"),
    ("text-4k", lambda: text(4096)),
    ("zeros-66000", lambda: b"\x00" * 66000),  # spans two 64 KiB frame blocks
    ("mixed-5000", lambda: text(2000) + h("mixed/random", 1000) + text(2000)),
    ("random-4096", lambda: h("random", 4096)),  # incompressible
]


# --- liblz4 block API ---------------------------------------------------------------------------------------------
def block_compress(src):
    cap = LIB.LZ4_compressBound(len(src))
    dst = ctypes.create_string_buffer(cap)
    n = LIB.LZ4_compress_default(src, dst, len(src), cap)
    assert n > 0
    return dst.raw[:n]


def block_decompress(src, n):
    dst = ctypes.create_string_buffer(max(n, 1))
    r = LIB.LZ4_decompress_safe(src, dst, len(src), n)
    if r != n:
        raise ValueError(f"LZ4_decompress_safe returned {r}, want {n}")
    return dst.raw[:n]


# --- liblz4 frame API (lz4frame.h, LZ4F_VERSION 100) --------------------------------------------------------------
class FrameInfo(ctypes.Structure):
    _fields_ = [
        ("blockSizeID", ctypes.c_int),
        ("blockMode", ctypes.c_int),
        ("contentChecksumFlag", ctypes.c_int),
        ("frameType", ctypes.c_int),
        ("contentSize", ctypes.c_ulonglong),
        ("dictID", ctypes.c_uint),
        ("blockChecksumFlag", ctypes.c_int),
    ]


class Preferences(ctypes.Structure):
    _fields_ = [
        ("frameInfo", FrameInfo),
        ("compressionLevel", ctypes.c_int),
        ("autoFlush", ctypes.c_uint),
        ("favorDecSpeed", ctypes.c_uint),
        ("reserved", ctypes.c_uint * 3),
    ]


LZ4F_MAX64KB = 4
LZ4F_BLOCK_INDEPENDENT = 1
LIB.LZ4F_isError.restype = ctypes.c_uint
LIB.LZ4F_compressFrameBound.restype = ctypes.c_size_t
LIB.LZ4F_compressFrame.restype = ctypes.c_size_t
LIB.LZ4F_decompress.restype = ctypes.c_size_t


def frame_compress(src, checked):
    p = Preferences()
    p.frameInfo.blockSizeID = LZ4F_MAX64KB
    p.frameInfo.blockMode = LZ4F_BLOCK_INDEPENDENT
    p.frameInfo.contentChecksumFlag = 1 if checked else 0
    p.frameInfo.blockChecksumFlag = 1 if checked else 0
    p.frameInfo.contentSize = len(src)
    p.frameInfo.dictID = 0
    cap = LIB.LZ4F_compressFrameBound(ctypes.c_size_t(len(src)), ctypes.byref(p))
    dst = ctypes.create_string_buffer(cap)
    n = LIB.LZ4F_compressFrame(dst, ctypes.c_size_t(cap), src, ctypes.c_size_t(len(src)), ctypes.byref(p))
    assert not LIB.LZ4F_isError(ctypes.c_size_t(n)), "LZ4F_compressFrame failed"
    out = dst.raw[:n]
    check_frame_header(out, checked, len(src))
    return out


def check_frame_header(frame, checked, n):
    """The LZ4 frame-format header, from the specification: magic, FLG, BD, content size."""
    assert frame[:4] == bytes.fromhex("04224d18"), "frame magic"
    flg, bd = frame[4], frame[5]
    assert flg >> 6 == 1, "frame version 01"
    assert flg & 0x20, "block independence"
    assert bool(flg & 0x10) == checked, "block checksum flag"
    assert flg & 0x08, "content size present"
    assert bool(flg & 0x04) == checked, "content checksum flag"
    assert not flg & 0x01, "no dictionary ID"
    assert (bd >> 4) & 0x7 == 4, "block max size 64 KiB"
    assert struct.unpack("<Q", frame[6:14])[0] == n, "content size"


def frame_decompress(src, n):
    ctx = ctypes.c_void_p()
    err = LIB.LZ4F_createDecompressionContext(ctypes.byref(ctx), 100)
    assert err == 0
    try:
        dst = ctypes.create_string_buffer(n + 1)
        out = b""
        pos = 0
        r = 1  # LZ4F_decompress returns 0 only once the whole frame (end mark, content checksum) is consumed
        while pos < len(src):
            dst_size = ctypes.c_size_t(n + 1 - len(out))
            src_size = ctypes.c_size_t(len(src) - pos)
            chunk = ctypes.create_string_buffer(src[pos:], len(src) - pos)
            r = LIB.LZ4F_decompress(ctx, dst, ctypes.byref(dst_size), chunk, ctypes.byref(src_size), None)
            if LIB.LZ4F_isError(ctypes.c_size_t(r)):
                raise ValueError("LZ4F_decompress error")
            out += dst.raw[: dst_size.value]
            pos += src_size.value
            if r == 0:
                break
            if src_size.value == 0 and dst_size.value == 0:
                raise ValueError("LZ4F_decompress made no progress")
        if r != 0:
            raise ValueError("frame incomplete: liblz4 did not reach its end (truncated end mark or checksum)")
        if pos != len(src) or len(out) != n:
            raise ValueError(f"frame decoded to {len(out)} bytes using {pos} of {len(src)}; want {n}, all")
        return out
    finally:
        LIB.LZ4F_freeDecompressionContext(ctx)


def compress(form, data):
    return block_compress(data) if form == "block" else frame_compress(data, form == "frame-checked")


def decompress(form, blob, n):
    return block_decompress(blob, n) if form == "block" else frame_decompress(blob, n)


# --- file ---------------------------------------------------------------------------------------------------------
def header():
    v = LIB.LZ4_versionNumber()
    return (
        "# CP-010 LZ4 record vectors v1 (SEAM-16 §3.32 interchangeable records; D35 item 3b).\n"
        "# Written by tools/fixture-ref/cp010_ref.py; never edited by hand. `reference` = liblz4 "
        f"{v // 10000}.{v // 100 % 100}.{v % 100} output (CP-010 must\n"
        "# decode it); `software` = CP-010 output (liblz4 must decode it; `--check` re-proves it). Forms: block; "
        "frame-plain\n"
        "# (64 KiB max blocks, independent, content size, no dictionary, no checksums); frame-checked (the same plus "
        "block and\n"
        "# content checksums). one-byte and random-4096 are incompressible: CP-010 reports them so (software = "
        "incompressible;\n# liblz4 cannot shrink them either) but must still decode liblz4's (larger) blobs. SEAM-10 "
        "OD-FFI-15 decides which\n# form records use.\n"
    )


def parse(text_):
    blocks = []
    for blk in text_.split("\n\n"):
        fields = dict(
            line.split(" = ", 1) for line in blk.splitlines() if line and not line.startswith("#")
        )
        if fields:
            blocks.append(fields)
    return blocks


def render(software):
    out = [header()]
    for case, gen in CASES:
        out.append(f"case = {case}\nplaintext = {gen().hex()}")
    for form in FORMS:
        for case, gen in CASES:
            data = gen()
            ref = compress(form, data)
            assert decompress(form, ref, len(data)) == data
            sw = software.get(f"{form}/{case}", "pending")
            out.append(f"vector = {form}/{case}\nreference = {ref.hex()}\nsoftware = {sw}")
    return "\n\n".join(out) + "\n"


def load_software(path):
    sw = {}
    for blk in parse(open(path).read()):
        if "vector" in blk:
            sw[blk["vector"]] = blk["software"]
    return sw


def check():
    blocks = parse(open(OUT).read())
    plain = {b["case"]: bytes.fromhex(b["plaintext"]) for b in blocks if "case" in b}
    for case, gen in CASES:
        assert plain[case] == gen(), f"plaintext {case}"
    seen = 0
    for b in (b for b in blocks if "vector" in b):
        form, case = b["vector"].split("/")
        data = plain[case]
        assert decompress(form, bytes.fromhex(b["reference"]), len(data)) == data, f"reference {b['vector']}"
        sw = b["software"]
        if sw == "pending":
            raise SystemExit(f"cp010_ref: {b['vector']} software blob not imported yet")
        if sw == "incompressible":
            # only where liblz4 cannot shrink the input either (one byte; random data)
            assert case in ("one-byte", "random-4096"), f"{b['vector']}: unexpectedly incompressible"
            assert len(bytes.fromhex(b["reference"])) >= len(data), f"{b['vector']}: liblz4 shrinks it"
        else:
            blob = bytes.fromhex(sw)
            assert len(blob) < len(data), f"{b['vector']}: software blob not shorter than the input"
            assert decompress(form, blob, len(data)) == data, f"software {b['vector']}"
        seen += 1
    assert seen == len(FORMS) * len(CASES), seen
    print(f"cp010_ref: {seen} vectors decode with liblz4 (reference and software)")


def main():
    args = sys.argv[1:]
    if args == ["--check"]:
        try:
            check()
        except (AssertionError, ValueError) as e:
            print(f"cp010_ref: FAIL {e}", file=sys.stderr)
            return 1
        return 0
    software = {}
    if len(args) == 2 and args[0] == "--import-software":
        software = load_software(args[1])
    elif args:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        f.write(render(software))
    print(f"cp010_ref: wrote {os.path.relpath(OUT, ROOT)} ({len(software)} software blobs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
