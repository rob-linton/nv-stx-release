# Independent reference for SEAM-04 manifest page body (§3.13) and record locator (§3.14) golden fixtures
# (MASTER_PLAN §9.2.5 F24): bytes laid out from the SEAM-04 v0.1 tables, CRC32C and SHA-256 computed here (Python
# stdlib hashlib), never by the Rust codec under test. The page digest is SHA-256 over the complete stored page bytes
# (SEAM-03 §3.6.3 `root_digest`, "the root page body bytes", which SEAM-03 stores verbatim).
# Regenerate: python3 -I tools/fixture-ref/pf_manifest.py schemas/formats/fixtures/pf
# Fixture meta: `stage` decode (default) | child | part | segment; `policy` absent (default) | required;
# `parent`/`index` name the page and entry a child or part is verified against; `expect` ok or the error code.
import hashlib, os, struct, sys

def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF
assert crc32c(b"123456789") == 0xE3069283

out = sys.argv[1]
md = os.path.join(out, "manifest-page/v1"); ld = os.path.join(out, "record-locator/v1")

def h(b): return " ".join(f"{x:02X}" for x in b)

def write(path, meta, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for m in meta: f.write(f"# {m}\n")
        for b, c in rows:
            for i in range(0, len(b), 16):
                f.write(f"{h(b[i:i+16]):<50} # {c if i == 0 else '  (cont.)'}\n")

TEN, NS, MIB = 0x11, 0x22, 1 << 20

def leaf(off, length, rid, roff=0, rlen=None, kind=1, flags=0, reserved=bytes(12)):
    rlen = length if rlen is None else rlen
    return (struct.pack("<QQ", off, length) + bytes([rid] * 16) + struct.pack("<QQHH", roff, rlen, kind, flags) + reserved,
            f"leaf: logical [{off}, +{length}), record 0x{rid:02X}.., record offset {roff}, record length {rlen}, kind {kind}, flags {flags}"
            + ("" if reserved == bytes(12) else f", reserved {reserved.hex()}"))

def part(pid, start, end, digest):
    return (bytes([pid] * 16) + struct.pack("<QQ", start, end) + digest, f"part: manifest 0x{pid:02X}.., object [{start}, {end}), root SHA-256")

def interior(child, start, end, digest):
    return (struct.pack("<II", child, 0) + struct.pack("<QQ", start, end) + digest + bytes(8), f"interior: child page {child}, [{start}, {end}), child SHA-256")

def page(mid, number, level, flags, start, end, objlen, entries, tag=None, ten=TEN, ns=NS, version=1, count=None, corrupt=False):
    n = len(entries) if count is None else count
    rows = [(b"NVSTXMPG", "magic"),
            (struct.pack("<HBBI", version, level, flags | (2 if tag else 0), n), f"page_format_version {version}, page_level {level}, flags 0x{flags | (2 if tag else 0):02X}, entry_count {n}"),
            (bytes([mid] * 16), "manifest_id"),
            (struct.pack("<II", number, 0), f"page_number {number}, reserved 0"),
            (struct.pack("<QQQ", start, end, objlen), f"logical_start {start}, logical_end {end}, object_logical_length {objlen}"),
            (bytes([ten] * 16), "tenant_id"), (bytes([ns] * 16), "namespace_id"), (bytes(32), "reserved 32 B")] + entries
    if tag:
        rows.append((struct.pack("<I", len(tag)) + tag, f"auth_tag length {len(tag)} + tag (opaque to PF)"))
    body = b"".join(b for b, _ in rows)
    crc = crc32c(body) ^ (1 if corrupt else 0)
    rows.append((struct.pack("<I", crc), "crc32c over all preceding bytes" + (" (deliberately wrong)" if corrupt else "")))
    return rows

def raw(rows): return b"".join(b for b, _ in rows)
def sha(rows): return hashlib.sha256(raw(rows)).digest()
ROOT, ASM = 1, 4
L1, L2 = MIB, 500000

# ordinary and empty roots
small = page(0x30, 0, 0, ROOT, 0, L1 + L2, L1 + L2, [leaf(0, L1, 0x61), leaf(L1, L2, 0x62)])
write(f"{md}/leaf-root.hex", ["ordinary root page: two leaf extents tiling a 1,548,576-byte object", "expect: ok"], small)
write(f"{md}/empty-object-root.hex", ["empty object: one ROOT leaf page, zero entries, logical_end 0", "expect: ok"], page(0x30, 0, 0, ROOT, 0, 0, 0, []))
write(f"{md}/tagged-root.hex", ["root page with a 16-byte auth_tag in a domain that requires authenticated manifests", "policy: required", "expect: ok"],
      page(0x30, 0, 0, ROOT, 0, L1 + L2, L1 + L2, [leaf(0, L1, 0x61), leaf(L1, L2, 0x62)], tag=bytes([0xA5] * 16)))
# depth-2 tree
t1 = page(0x31, 1, 0, 0, 0, L1, L1 + L2, [leaf(0, L1, 0x61)])
t2 = page(0x31, 2, 0, 0, L1, L1 + L2, L1 + L2, [leaf(L1, L2, 0x62)])
troot = page(0x31, 0, 1, ROOT, 0, L1 + L2, L1 + L2, [interior(1, 0, L1, sha(t1)), interior(2, L1, L1 + L2, sha(t2))])
write(f"{md}/tree-root.hex", ["level-1 root of a depth-2 manifest over tree-leaf-1.hex and tree-leaf-2.hex", "expect: ok"], troot)
write(f"{md}/tree-leaf-1.hex", ["child page 1 of tree-root.hex", "stage: child", "parent: tree-root.hex", "index: 0", "expect: ok"], t1)
write(f"{md}/tree-leaf-2.hex", ["child page 2 of tree-root.hex", "stage: child", "parent: tree-root.hex", "index: 1", "expect: ok"], t2)
# assembly over two part manifests
p1 = page(0x41, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x71)])
p2 = page(0x42, 0, 0, ROOT, 0, L2, L2, [leaf(0, L2, 0x72)])
asm = page(0x40, 0, 0, ROOT | ASM, 0, L1 + L2, L1 + L2, [part(0x41, 0, L1, sha(p1)), part(0x42, L1, L1 + L2, sha(p2))])
write(f"{md}/assembly-root.hex", ["assembly root (ROOT | ASSEMBLY) over part manifests part-1-root.hex and part-2-root.hex", "expect: ok"], asm)
write(f"{md}/part-1-root.hex", ["root of part manifest 1", "stage: part", "parent: assembly-root.hex", "index: 0", "expect: ok"], p1)
write(f"{md}/part-2-root.hex", ["root of part manifest 2", "stage: part", "parent: assembly-root.hex", "index: 1", "expect: ok"], p2)

# decode negatives
write(f"{md}/bad-crc.hex", ["leaf-root.hex with its CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH"],
      page(0x30, 0, 0, ROOT, 0, L1 + L2, L1 + L2, [leaf(0, L1, 0x61), leaf(L1, L2, 0x62)], corrupt=True))
write(f"{md}/unknown-version.hex", ["page_format_version 2", "expect: PF_FORMAT_UNSUPPORTED"], page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61)], version=2))
# SEAM-04 0.2 §3.5 (rulings on #57): undefined flag bits in a CRC-valid structure are required bits, never torn
write(f"{md}/flag-bit-3.hex", ["flags bit 3 set (bits 3-7 are undefined), CRC-valid page", "expect: PF_FORMAT_UNSUPPORTED"], page(0x30, 0, 0, ROOT | 8, 0, L1, L1, [leaf(0, L1, 0x61)]))
write(f"{md}/leaf-flags-set.hex", ["leaf entry flags 1 (none defined), CRC-valid page", "expect: PF_FORMAT_UNSUPPORTED"], page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61, flags=1)]))
# SEAM-04 0.2 (review on #72): reserved bytes set in a digest- and CRC-valid page were written that way: malformed
write(f"{md}/leaf-reserved-set.hex", ["leaf entry reserved byte 0 set to 1, CRC-valid page", "expect: PF_FORMAT_UNSUPPORTED"], page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61, reserved=b"\x01" + bytes(11))]))
write(f"{md}/too-many-entries.hex", ["510 leaf entries: 32,772 bytes, above the 32 KiB page bound", "expect: PF_LENGTH_OVERFLOW"],
      page(0x30, 0, 0, ROOT, 0, 510 * 4096, 510 * 4096, [leaf(i * 4096, 4096, 0x61) for i in range(510)]))
write(f"{md}/max-entries.hex", ["509 leaf entries: 32,708 bytes, the largest page", "expect: ok"],
      page(0x30, 0, 0, ROOT, 0, 509 * 4096, 509 * 4096, [leaf(i * 4096, 4096, 0x61) for i in range(509)]))
write(f"{md}/tiling-gap.hex", ["second extent starts 4096 bytes after the first ends", "expect: PF_TORN_RECORD"],
      page(0x30, 0, 0, ROOT, 0, L1 + L2 + 4096, L1 + L2 + 4096, [leaf(0, L1, 0x61), leaf(L1 + 4096, L2, 0x62)]))
write(f"{md}/leaf-beyond-record.hex", ["extent of 1 MiB at record offset 4096 in a 1 MiB record", "expect: PF_TORN_RECORD"],
      page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61, roff=4096, rlen=L1)]))
write(f"{md}/ec-record-kind.hex", ["leaf references record kind 3 (EC fragment, M2)", "expect: PF_FORMAT_UNSUPPORTED"], page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61, kind=3)]))
write(f"{md}/root-flag-on-page-3.hex", ["ROOT flag on page 3", "expect: PF_TORN_RECORD"], page(0x30, 3, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61)]))
write(f"{md}/auth-tag-missing.hex", ["untagged page in a domain that requires authenticated manifests", "policy: required", "expect: PF_FORMAT_UNSUPPORTED"],
      page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61)]))
write(f"{md}/auth-tag-unexpected.hex", ["tagged page in a domain without authenticated manifests", "expect: PF_FORMAT_UNSUPPORTED"],
      page(0x30, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x61)], tag=bytes([0xA5] * 16)))

# chain negatives
t1b = page(0x31, 1, 0, 0, 0, L1, L1 + L2, [leaf(0, L1, 0x63)])
write(f"{md}/child-digest-mismatch.hex", ["valid page 1 whose record differs from what tree-root.hex committed to", "stage: child", "parent: tree-root.hex", "index: 0", "expect: PF_CHECKSUM_MISMATCH"], t1b)
xc = page(0x32, 1, 0, 0, 0, L1, L1, [leaf(0, L1, 0x61)], ns=0x23)
xroot = page(0x32, 0, 1, ROOT, 0, L1, L1, [interior(1, 0, L1, sha(xc))])
write(f"{md}/xns-root.hex", ["root whose only child (xns-leaf-1.hex) belongs to namespace 0x23..", "expect: ok"], xroot)
write(f"{md}/xns-leaf-1.hex", ["child page of namespace 0x23.. under a root of namespace 0x22..", "stage: child", "parent: xns-root.hex", "index: 0", "expect: PF_OWNERSHIP_MISMATCH"], xc)
xp = page(0x43, 0, 0, ROOT, 0, L1, L1, [leaf(0, L1, 0x71)], ten=0x12)
xasm = page(0x44, 0, 0, ROOT | ASM, 0, L1, L1, [part(0x43, 0, L1, sha(xp))])
write(f"{md}/xten-assembly-root.hex", ["assembly whose part (xten-part-root.hex) belongs to tenant 0x12..", "expect: ok"], xasm)
write(f"{md}/xten-part-root.hex", ["part root of tenant 0x12.. under an assembly of tenant 0x11..", "stage: part", "parent: xten-assembly-root.hex", "index: 0", "expect: PF_OWNERSHIP_MISMATCH"], xp)
inner = page(0x45, 0, 0, ROOT | ASM, 0, L1, L1, [part(0x41, 0, L1, sha(p1))])
outer = page(0x46, 0, 0, ROOT | ASM, 0, L1, L1, [part(0x45, 0, L1, sha(inner))])
write(f"{md}/nested-outer-root.hex", ["assembly whose part is itself an assembly (nested-inner-root.hex)", "expect: ok"], outer)
write(f"{md}/nested-inner-root.hex", ["assembly used as a part: nesting is not allowed", "stage: part", "parent: nested-outer-root.hex", "index: 0", "expect: PF_TORN_RECORD"], inner)
lasm = page(0x47, 0, 0, ROOT | ASM, 0, L1 + 600000, L1 + 600000, [part(0x41, 0, L1, sha(p1)), part(0x42, L1, L1 + 600000, sha(p2))])
write(f"{md}/length-mismatch-assembly-root.hex", ["assembly whose second entry spans 600,000 bytes over a 500,000-byte part", "expect: ok"], lasm)
write(f"{md}/length-mismatch-part-root.hex", ["copy of part-2-root.hex checked against entry 1 of length-mismatch-assembly-root.hex", "stage: part", "parent: length-mismatch-assembly-root.hex", "index: 1", "expect: PF_TORN_RECORD"], p2)

# ---- record locator (§3.14), checked against segment-header/v1/small-ingest.hex (segment 0x0A, gen 4) ----
def loc(version=1, kind=1, flags=0, span=4096, off=4096, gen=4, pool=0x03, alloc=0x07, seg=0x0A, corrupt=False):
    body = struct.pack("<BBHIQQ", version, kind, flags, span, off, gen) + bytes([pool] * 16) + bytes([alloc] * 16) + bytes([seg] * 16) + struct.pack("<I", 0x11111111)
    crc = crc32c(body) ^ (1 if corrupt else 0)
    return [(struct.pack("<BBHI", version, kind, flags, span), f"locator_version {version}, locator_kind {kind}, flags {flags}, span_len {span}"),
            (struct.pack("<QQ", off, gen), f"offset {off}, segment_generation {gen}"),
            (bytes([pool] * 16), "pool_id"), (bytes([alloc] * 16), "allocation_id"), (bytes([seg] * 16), "segment_id"),
            (struct.pack("<II", 0x11111111, crc), "prefix_crc32c 0x11111111, locator_crc32c over bytes 0..76" + (" (deliberately wrong)" if corrupt else ""))]

S = "stage: segment"
write(f"{ld}/segment-copy.hex", ["first record of segment small-ingest.hex", S, "expect: ok"], loc())
write(f"{ld}/bad-crc.hex", ["segment-copy.hex with its CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH"], loc(corrupt=True))
write(f"{ld}/unknown-version.hex", ["locator_version 2", "expect: PF_FORMAT_UNSUPPORTED"], loc(version=2))
write(f"{ld}/stripe-member.hex", ["locator_kind 2 stripe member (M2)", "expect: PF_FORMAT_UNSUPPORTED"], loc(kind=2))
write(f"{ld}/flags-set.hex", ["flags 1 (no flag is defined), CRC-valid locator", "expect: PF_FORMAT_UNSUPPORTED"], loc(flags=1))
write(f"{ld}/offset-in-header.hex", ["offset 0, inside the segment header block", "expect: PF_TORN_RECORD"], loc(off=0))
write(f"{ld}/stale-generation.hex", ["segment_generation 3, older than the segment on disk (4)", S, "expect: PF_STALE_GENERATION"], loc(gen=3))
write(f"{ld}/newer-generation.hex", ["segment_generation 5, newer than the segment on disk (4)", S, "expect: PF_OWNERSHIP_MISMATCH"], loc(gen=5))
write(f"{ld}/other-segment.hex", ["names segment 0x0B.., checked against segment 0x0A..", S, "expect: PF_OWNERSHIP_MISMATCH"], loc(seg=0x0B))
write(f"{ld}/misaligned.hex", ["offset 4608 is not aligned to the segment's 4096-byte record alignment", S, "expect: PF_TORN_RECORD"], loc(off=4608))
print("ok")
