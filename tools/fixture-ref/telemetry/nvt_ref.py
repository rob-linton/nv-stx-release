#!/usr/bin/env python3
"""Independent reference encoder/decoder for the SEAM-18 live telemetry frames (NVTB, NVTC, NVTA, NVTF).

It implements `schemas/telemetry/telemetry-frames.v1.layout.md` from the byte tables alone and shares no code with
the Rust crate `nv-stx-telemetry` (M0 rule F24: golden fixtures independent of the codec under test).

Usage (always `python3 -I`, standard library only):
  python3 -I tools/fixture-ref/telemetry/nvt_ref.py --write [--out DIR]  # (re)generate the fixtures (default
                                                               # schemas/telemetry/fixtures/)
  python3 -I tools/fixture-ref/telemetry/nvt_ref.py --check   # decode every fixture, compare with its
                                                               # .expect.txt, and require each byte flip to fail
Fixtures: `<case>.hex` (annotated hex, `#` comments, whitespace ignored) and `<case>.expect.txt` (flattened
`path=value` lines, or a single `reject=<Reason>` line for a negative case).
"""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FIX = ROOT / "schemas" / "telemetry" / "fixtures"

I64_MIN = -(1 << 63)


class Reject(Exception):
    """A frame the layout rejects; the message is the reason name shared with the Rust FrameError."""


# --------------------------------------------------------------------------- reader / writer
class R:
    def __init__(self, b):
        self.b, self.o = b, 0

    def take(self, n):
        if self.o + n > len(self.b):
            raise Reject("Truncated")
        s = self.b[self.o:self.o + n]
        self.o += n
        return s

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack(">H", self.take(2))[0]

    def u32(self):
        return struct.unpack(">I", self.take(4))[0]

    def u64(self):
        return struct.unpack(">Q", self.take(8))[0]

    def i64(self):
        return struct.unpack(">q", self.take(8))[0]

    def id16(self):
        return self.take(16).hex()

    def zero(self, n):
        if any(self.take(n)):
            raise Reject("ReservedNonZero")

    def remaining(self):
        return len(self.b) - self.o


# --------------------------------------------------------------------------- common blocks
def dec_key(r):
    k = {"src_ix": r.u16(), "dst_ix": r.u16(), "class": r.u8(), "purpose": r.u8(), "transport": r.u8()}
    bl = r.u8()
    k["basis"], k["level"] = bl >> 4, bl & 0x0F
    if not 1 <= k["class"] <= 8:
        raise Reject("UnknownCode")
    if not 0 <= k["purpose"] <= 5:
        raise Reject("UnknownCode")
    if not 1 <= k["basis"] <= 3 or k["level"] > 2:
        raise Reject("UnknownCode")
    return k


def enc_key(k):
    return struct.pack(">HHBBBB", k["src_ix"], k["dst_ix"], k["class"], k["purpose"], k["transport"],
                       (k["basis"] << 4) | k["level"])


def dec_entry(r):
    e = {"key": dec_key(r), "kind": r.u8(), "unit": r.u8(), "aux": r.u16()}
    r.zero(4)
    e["v1"], e["v2"] = r.u64(), r.u64()
    if e["kind"] > 4 or e["unit"] > 3:
        raise Reject("UnknownCode")
    return e


def enc_entry(e):
    return enc_key(e["key"]) + struct.pack(">BBH4xQQ", e["kind"], e["unit"], e["aux"], e["v1"], e["v2"])


def dec_block(r, checkpoint=False):
    b = {"producer_id": r.id16(), "boot_seq": r.u32(), "boot_nonce": r.u32(), "sample_seq": r.u64(),
         "interval_start_wall_ns": r.i64(), "interval_end_wall_ns": r.i64(), "interval_len_us": r.u32(),
         "clock_uncert_us": r.u32(), "coverage": r.u8(), "clock_state": r.u8()}
    n = r.u16()
    b["flags"], b["missed_ticks"] = r.u8(), r.u8()
    r.zero(2)
    if b["coverage"] > 3 or (checkpoint and b["coverage"] == 3):
        raise Reject("UnknownCode")
    if not 1 <= b["clock_state"] <= 5:
        raise Reject("UnknownCode")
    if b["flags"] & 0xE0:
        raise Reject("ReservedNonZero")
    if n * 32 > r.remaining():
        raise Reject("Truncated")
    b["entries"] = [dec_entry(r) for _ in range(n)]
    return b


def enc_block(b):
    head = bytes.fromhex(b["producer_id"]) + struct.pack(
        ">IIQqqIIBBHBB2x", b["boot_seq"], b["boot_nonce"], b["sample_seq"], b["interval_start_wall_ns"],
        b["interval_end_wall_ns"], b["interval_len_us"], b["clock_uncert_us"], b["coverage"], b["clock_state"],
        len(b["entries"]), b["flags"], b["missed_ticks"])
    assert len(head) == 64
    return head + b"".join(enc_entry(e) for e in b["entries"])


def dec_section(r, checkpoint=False):
    s = {"tenant_id": r.id16(), "namespace_id": r.id16()}
    n = r.u16()
    r.zero(6)
    if n * 64 > r.remaining():
        raise Reject("Truncated")
    s["blocks"] = [dec_block(r, checkpoint) for _ in range(n)]
    return s


def enc_section(s):
    return (bytes.fromhex(s["tenant_id"]) + bytes.fromhex(s["namespace_id"]) + struct.pack(">H6x", len(s["blocks"]))
            + b"".join(enc_block(b) for b in s["blocks"]))


def head(r, magic, hlen):
    if r.take(4) != magic:
        raise Reject("BadMagic")
    if r.u8() != 1:
        raise Reject("UnknownVersion")
    flags = r.u8()
    if r.u16() != hlen:
        raise Reject("BadHeaderLen")
    return flags


def done(r):
    if r.remaining():
        raise Reject("TrailingBytes")


# --------------------------------------------------------------------------- frames
def dec_nvtb(b):
    r = R(b)
    f = {"magic": "NVTB", "version": 1, "flags": head(r, b"NVTB", 88)}
    if f["flags"] & 0xFC:
        raise Reject("ReservedNonZero")
    f.update(collector_id=r.id16(), boot_seq=r.u32(), boot_nonce=r.u32(), batch_seq=r.u64(), shard_id=r.id16(),
             assignment_generation=r.u64(), topology_revision=r.u64(), tick_wall_ns=r.i64(),
             subset_index=r.u16(), subset_count=r.u16())
    n = r.u16()
    r.zero(2)
    if n * 40 > r.remaining():
        raise Reject("Truncated")
    f["sections"] = [dec_section(r) for _ in range(n)]
    done(r)
    return f


def enc_nvtb(f):
    return (b"NVTB" + struct.pack(">BBH", 1, f["flags"], 88) + bytes.fromhex(f["collector_id"])
            + struct.pack(">IIQ", f["boot_seq"], f["boot_nonce"], f["batch_seq"]) + bytes.fromhex(f["shard_id"])
            + struct.pack(">QQqHHH2x", f["assignment_generation"], f["topology_revision"], f["tick_wall_ns"],
                          f["subset_index"], f["subset_count"], len(f["sections"]))
            + b"".join(enc_section(s) for s in f["sections"]))


def dec_nvtc(b):
    r = R(b)
    f = {"magic": "NVTC", "version": 1, "flags": head(r, b"NVTC", 88)}
    if f["flags"] & 0xFD:
        raise Reject("ReservedNonZero")
    f.update(collector_id=r.id16(), boot_seq=r.u32(), boot_nonce=r.u32(), checkpoint_seq=r.u64(),
             topology_revision=r.u64(), interval_start_wall_ns=r.i64(), interval_end_wall_ns=r.i64(),
             interval_len_us=r.u32(), clock_uncert_us=r.u32(), tick_wall_ns=r.i64(), subset_index=r.u16(),
             subset_count=r.u16())
    n = r.u16()
    r.zero(2)
    if n * 40 > r.remaining():
        raise Reject("Truncated")
    f["sections"] = [dec_section(r, checkpoint=True) for _ in range(n)]
    done(r)
    return f


def enc_nvtc(f):
    return (b"NVTC" + struct.pack(">BBH", 1, f["flags"], 88) + bytes.fromhex(f["collector_id"])
            + struct.pack(">IIQQqqIIqHHH2x", f["boot_seq"], f["boot_nonce"], f["checkpoint_seq"],
                          f["topology_revision"], f["interval_start_wall_ns"], f["interval_end_wall_ns"],
                          f["interval_len_us"], f["clock_uncert_us"], f["tick_wall_ns"], f["subset_index"],
                          f["subset_count"], len(f["sections"]))
            + b"".join(enc_section(s) for s in f["sections"]))


def dec_nvta(b):
    r = R(b)
    f = {"magic": "NVTA", "version": 1, "flags": head(r, b"NVTA", 40)}
    if f["flags"]:
        raise Reject("ReservedNonZero")
    f.update(collector_id=r.id16(), boot_seq=r.u32(), boot_nonce=r.u32(), acked_checkpoint_seq=r.u64())
    done(r)
    return f


def enc_nvta(f):
    return (b"NVTA" + struct.pack(">BBH", 1, 0, 40) + bytes.fromhex(f["collector_id"])
            + struct.pack(">IIQ", f["boot_seq"], f["boot_nonce"], f["acked_checkpoint_seq"]))


def dec_nvtf(b):
    r = R(b)
    f = {"magic": "NVTF", "version": 1, "flags": head(r, b"NVTF", 120)}
    if f["flags"] & 0xF0:
        raise Reject("ReservedNonZero")
    f.update(view_id=r.u64(), publisher_id=r.id16(), publisher_boot_seq=r.u32(), publisher_boot_nonce=r.u32(),
             frame_seq=r.u64(), shard_id=r.id16(), assignment_generation=r.u64(), topology_revision=r.u64(),
             dictionary_revision=r.u64(), reporting_rack_ix=r.u32(), subset_index=r.u16(), subset_count=r.u16(),
             publish_wall_ns=r.i64(), publish_clock_uncert_us=r.u32())
    n = r.u16()
    f["pub_rate_chz"] = r.u16()
    r.zero(8)
    if n * 64 > r.remaining():
        raise Reject("Truncated")
    f["blocks"] = [dec_block(r) for _ in range(n)]
    done(r)
    return f


def enc_nvtf(f):
    return (b"NVTF" + struct.pack(">BBHQ", 1, f["flags"], 120, f["view_id"]) + bytes.fromhex(f["publisher_id"])
            + struct.pack(">IIQ", f["publisher_boot_seq"], f["publisher_boot_nonce"], f["frame_seq"])
            + bytes.fromhex(f["shard_id"])
            + struct.pack(">QQQIHHqIHH8x", f["assignment_generation"], f["topology_revision"],
                          f["dictionary_revision"], f["reporting_rack_ix"], f["subset_index"], f["subset_count"],
                          f["publish_wall_ns"], f["publish_clock_uncert_us"], len(f["blocks"]), f["pub_rate_chz"])
            + b"".join(enc_block(b) for b in f["blocks"]))


DECODERS = {b"NVTB": dec_nvtb, b"NVTC": dec_nvtc, b"NVTA": dec_nvta, b"NVTF": dec_nvtf}


def decode(b):
    d = DECODERS.get(bytes(b[:4]))
    if d is None:
        raise Reject("BadMagic")
    return d(b)


# --------------------------------------------------------------------------- flattening (shared format with Rust)
def flatten(v, p=""):
    out = []
    if isinstance(v, dict):
        for k in v:
            out += flatten(v[k], f"{p}.{k}" if p else k)
    elif isinstance(v, list):
        out.append(f"{p}.len={len(v)}")
        for i, x in enumerate(v):
            out += flatten(x, f"{p}[{i}]")
    else:
        out.append(f"{p}={v}")
    return out


# --------------------------------------------------------------------------- golden cases
def idb(c):
    return (bytes([c]) * 16).hex()


def key(src, dst, cls, purpose, transport, basis, level):
    return {"src_ix": src, "dst_ix": dst, "class": cls, "purpose": purpose, "transport": transport,
            "basis": basis, "level": level}


def block(pid, seq, entries, coverage=0, flags=0, missed=0, clock=1, start=I64_MIN, end=I64_MIN,
          uncert=0xFFFFFFFF):
    return {"producer_id": idb(pid), "boot_seq": 7, "boot_nonce": 0x1234ABCD, "sample_seq": seq,
            "interval_start_wall_ns": start, "interval_end_wall_ns": end, "interval_len_us": 33333,
            "clock_uncert_us": uncert, "coverage": coverage, "clock_state": clock, "flags": flags,
            "missed_ticks": missed, "entries": entries}


E_PAIR = {"key": key(0, 1, 3, 1, 2, 2, 0), "kind": 0, "unit": 0, "aux": 0, "v1": 9_000_000, "v2": 8_000_000}
E_DELTA = {"key": key(0xFFFD, 0xFFFD, 1, 0, 1, 1, 0), "kind": 1, "unit": 0, "aux": 0, "v1": 5_000, "v2": 250}
E_GAUGE = {"key": key(0, 0, 6, 0, 1, 2, 2), "kind": 2, "unit": 3, "aux": 1, "v1": 425_000, "v2": 0}

CASES = {
    "nvtb-basic": ("NVTB", lambda: enc_nvtb({
        "flags": 0b10, "collector_id": idb(0xC1), "boot_seq": 3, "boot_nonce": 0xDEADBEEF, "batch_seq": 42,
        "shard_id": idb(0x5A), "assignment_generation": 9, "topology_revision": 14, "tick_wall_ns": I64_MIN,
        "subset_index": 0, "subset_count": 1,
        "sections": [{"tenant_id": idb(0x11), "namespace_id": idb(0x22),
                      "blocks": [block(0xA1, 100, [E_PAIR, E_DELTA], flags=0b10000, missed=2),
                                 block(0xA2, 100, [], coverage=2)]}]})),
    "nvtc-basic": ("NVTC", lambda: enc_nvtc({
        "flags": 0b10, "collector_id": idb(0xC1), "boot_seq": 3, "boot_nonce": 0xDEADBEEF, "checkpoint_seq": 61,
        "topology_revision": 14, "interval_start_wall_ns": 1_793_451_000_000_000_000,
        "interval_end_wall_ns": 1_793_451_001_000_000_000, "interval_len_us": 1_000_000, "clock_uncert_us": 2_000,
        "tick_wall_ns": 1_793_451_001_000_000_000, "subset_index": 0, "subset_count": 1,
        "sections": [{"tenant_id": idb(0), "namespace_id": idb(0),
                      "blocks": [block(0xA1, 61, [E_PAIR, E_GAUGE], clock=3, start=1_793_451_000_000_000_000,
                                       end=1_793_451_001_000_000_000, uncert=2_000)]}]})),
    "nvta-basic": ("NVTA", lambda: enc_nvta({
        "collector_id": idb(0xC1), "boot_seq": 3, "boot_nonce": 0xDEADBEEF, "acked_checkpoint_seq": 61})),
    "nvtf-basic": ("NVTF", lambda: enc_nvtf({
        "flags": 0b1, "view_id": 0x0102030405060708, "publisher_id": idb(0xB1), "publisher_boot_seq": 2,
        "publisher_boot_nonce": 0x0BADF00D, "frame_seq": 3000, "shard_id": idb(0x5A), "assignment_generation": 9,
        "topology_revision": 14, "dictionary_revision": 3, "reporting_rack_ix": 0, "subset_index": 0,
        "subset_count": 1, "publish_wall_ns": I64_MIN, "publish_clock_uncert_us": 0xFFFFFFFF,
        "pub_rate_chz": 2998, "blocks": [block(0xA1, 100, [E_PAIR])]})),
}

# Negative fixtures: (base case, byte offset, new value, expected reject reason)
NEGATIVE = {
    "nvtb-unknown-version": ("nvtb-basic", 4, 2, "UnknownVersion"),
    "nvtf-unknown-version": ("nvtf-basic", 4, 2, "UnknownVersion"),
    "nvtc-sparse-coverage": ("nvtc-basic", 88 + 40 + 56, 3, "UnknownCode"),
    "nvtb-bad-entry-kind": ("nvtb-basic", 88 + 40 + 64 + 8, 9, "UnknownCode"),
}

ANNOT = {
    "NVTB": [(0, "magic NVTB"), (4, "version"), (5, "flags"), (6, "header_len"), (8, "collector producer id"),
             (24, "boot_seq"), (28, "boot_nonce"), (32, "batch_seq"), (40, "shard_id"), (56, "assignment generation"),
             (64, "topology revision"), (72, "tick_wall_ns"), (80, "subset_index"), (82, "subset_count"),
             (84, "section_count"), (86, "reserved"), (88, "section 0: tenant, namespace, block_count, reserved"),
             (128, "block 0 header (64 B)"), (192, "block 0 entry 0 (32 B)"), (224, "block 0 entry 1"),
             (256, "block 1 header (no entries)")],
    "NVTC": [(0, "magic NVTC"), (4, "version"), (5, "flags"), (6, "header_len"), (8, "collector producer id"),
             (24, "boot_seq"), (28, "boot_nonce"), (32, "checkpoint_seq"), (40, "topology revision"),
             (48, "interval_start_wall_ns"), (56, "interval_end_wall_ns"), (64, "interval_len_us"),
             (68, "clock_uncert_us"), (72, "tick_wall_ns"), (80, "subset_index"), (82, "subset_count"),
             (84, "section_count"), (86, "reserved"), (88, "section 0 (system scope)"), (128, "block 0 header"),
             (192, "entry 0"), (224, "entry 1")],
    "NVTA": [(0, "magic NVTA"), (4, "version"), (5, "flags"), (6, "header_len"), (8, "collector producer id"),
             (24, "boot_seq"), (28, "boot_nonce"), (32, "acked_checkpoint_seq")],
    "NVTF": [(0, "magic NVTF"), (4, "version"), (5, "flags"), (6, "header_len"), (8, "view_id"),
             (16, "publisher_id"), (32, "publisher_boot_seq"), (36, "publisher_boot_nonce"), (40, "frame_seq"),
             (48, "shard_id"), (64, "assignment_generation"), (72, "topology_revision"), (80, "dictionary_revision"),
             (88, "reporting_rack_ix"), (92, "subset_index"), (94, "subset_count"), (96, "publish_wall_ns"),
             (104, "publish_clock_uncert_us"), (108, "producer_block_count"), (110, "pub_rate_chz"),
             (112, "reserved"), (120, "block 0 header"), (184, "entry 0")],
}


def to_hex(kind, b, note=""):
    marks = dict(ANNOT[kind])
    lines = [f"# {kind} golden fixture, generated by tools/fixture-ref/telemetry/nvt_ref.py (independent reference)",
             "# layout: schemas/telemetry/telemetry-frames.v1.layout.md; offsets are decimal"]
    if note:
        lines.append(f"# NEGATIVE: {note}")
    offs = sorted(set(list(marks) + [len(b)]))
    for a, z in zip(offs, offs[1:]):
        chunk = b[a:z]
        for i in range(0, len(chunk), 16):
            label = f"  # @{a} {marks[a]}" if i == 0 else ""
            lines.append(chunk[i:i + 16].hex(" ") + label)
    return "\n".join(lines) + "\n"


def read_hex(path):
    out = []
    for line in path.read_text().splitlines():
        out.append(line.split("#", 1)[0])
    return bytes.fromhex("".join(out).replace(" ", ""))


def build():
    files = {}
    golden = {}
    for name, (kind, mk) in CASES.items():
        b = mk()
        golden[name] = (kind, b)
        files[f"{name}.hex"] = to_hex(kind, b)
        files[f"{name}.expect.txt"] = "\n".join(flatten(decode(b))) + "\n"
    for name, (base, off, val, reason) in NEGATIVE.items():
        kind, b = golden[base]
        bad = bytearray(b)
        bad[off] = val
        files[f"{name}.hex"] = to_hex(kind, bytes(bad), f"{base} with byte {off} set to {val}; must reject {reason}")
        files[f"{name}.expect.txt"] = f"reject={reason}\n"
    return files


def check():
    files = build()
    bad = 0
    for name, text in files.items():
        p = FIX / name
        if not p.exists() or p.read_text() != text:
            print(f"STALE {name}")
            bad += 1
    for p in sorted(FIX.glob("*.hex")):
        exp = (FIX / (p.stem + ".expect.txt")).read_text().splitlines()
        b = read_hex(p)
        try:
            got = flatten(decode(b))
        except Reject as e:
            got = [f"reject={e}"]
        if got != exp:
            print(f"MISMATCH {p.name}")
            bad += 1
        if exp[0].startswith("reject="):
            continue
        # one flip per class must reject: magic, version, header_len, a reserved byte, a count byte, truncation
        kind = b[:4]
        hlen = {b"NVTB": 88, b"NVTC": 88, b"NVTA": 40, b"NVTF": 120}[kind]
        reserved = {b"NVTB": 86, b"NVTC": 86, b"NVTA": None, b"NVTF": 112}[kind]
        count = {b"NVTB": 85, b"NVTC": 85, b"NVTA": None, b"NVTF": 109}[kind]
        flips = [(0, 0x00), (4, 0x02), (7, (hlen + 1) & 0xFF)]
        flips += [(reserved, 0x01)] if reserved is not None else []
        flips += [(count, b[count] + 1)] if count is not None else []
        for off, val in flips:
            m = bytearray(b)
            m[off] = val
            try:
                decode(bytes(m))
                print(f"ACCEPTED-FLIP {p.name} @{off}")
                bad += 1
            except Reject:
                pass
        for n in range(len(b)):
            try:
                decode(b[:n])
                print(f"ACCEPTED-TRUNCATION {p.name} len={n}")
                bad += 1
            except Reject:
                pass
    print("nvt_ref check:", "FAIL" if bad else "pass", f"({bad} problems)")
    return bad == 0


def main(argv):
    if "--write" in argv:
        out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else FIX
        out.mkdir(parents=True, exist_ok=True)
        files = build()
        for name, text in files.items():
            (out / name).write_text(text)
        print(f"wrote {len(files)} files to {out}")
        return 0
    if "--check" in argv:
        return 0 if check() else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
