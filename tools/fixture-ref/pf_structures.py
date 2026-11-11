# Independent reference for SEAM-04 pool/allocation descriptor and segment golden fixtures (MASTER_PLAN §9.2.5 F24):
# bytes laid out from the SEAM-04 v0.1 §3.5, §3.6, §3.7 and §3.9 tables, CRC32C and SHA-256 computed here (Python
# stdlib hashlib), never by the Rust codec under test.
# Regenerate: python3 -I tools/fixture-ref/pf_structures.py schemas/formats/fixtures/pf
# A fixture rewritten together with its codec is rejected unless the seam document version changes too (F24).
import hashlib, os, struct, sys

def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF
assert crc32c(b"123456789") == 0xE3069283
assert hashlib.sha256(b"abc").hexdigest().startswith("ba7816bf")

out = sys.argv[1]

def h(b): return " ".join(f"{x:02X}" for x in b)

def write(path, meta, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for m in meta: f.write(f"# {m}\n")
        for b, c in rows:
            for i in range(0, len(b), 16):
                f.write(f"{h(b[i:i+16]):<50} # {c if i == 0 else '  (cont.)'}\n")

def tlv(t, flags, value, name):
    pad = (-len(value)) % 8
    return [(struct.pack("<HHI", t, flags, len(value)), f"TLV {name}: type 0x{t:04X}, flags 0x{flags:04X}, length {len(value)}"),
            (value + bytes(pad), f"  {name} value ({len(value)} B) + {pad} B zero pad")]

def profile(trust=1):
    v = bytes([0x55] * 16) + struct.pack("<QHHIQ", 1, trust, 0, 0, 9)
    return tlv(0x0001, 0x0003, v, "PROFILE_CONTEXT (critical, in AAD)")

def image(rows, corrupt_crc=False, stray=None):
    """Zero-fill the rows to byte 4092 and append the CRC32C over bytes 0..4092 (§3.5)."""
    body = b"".join(b for b, _ in rows)
    assert len(body) <= 4092, len(body)
    fill = bytearray(4092 - len(body))
    if stray is not None:
        fill[stray - len(body)] = 0x01
    rows = rows + [(bytes(fill), f"zero fill to byte 4092 ({len(fill)} B)" + (f", byte {stray} = 0x01 (stray)" if stray is not None else ""))]
    crc = crc32c(body + bytes(fill)) ^ (1 if corrupt_crc else 0)
    rows.append((struct.pack("<I", crc), "crc32c over bytes 0..4092" + (" (deliberately wrong)" if corrupt_crc else "")))
    assert sum(len(b) for b, _ in rows) == 4096
    return rows

# ---- POOL.desc (§3.5) ----
POOL = dict(req=0, cluster=0x01, node=0x02, pool=0x03, fs=0x04, media=1, qual=2, align=4096, cbs=65536, flush=1,
            clone=1, gen=1, dkind=1, dident=bytes([0xD1] * 16), policy=0x05, seq=7, tlvs=())

def pairs(d, name, what, rows_fn, extra=()):
    """SEAM-04 0.3 (the principle ruled on #72): a CRC-valid image that breaks a field rule is PF_FORMAT_UNSUPPORTED;
    the same bytes with the CRC off by one bit are what a torn write looks like (PF_CHECKSUM_MISMATCH)."""
    write(f"{d}/{name}.hex", [f"{what}, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED", *extra], image(rows_fn()))
    write(f"{d}/torn-tail-{name}.hex", [f"{name}.hex with its CRC off by one bit (a torn write)", "expect: PF_CHECKSUM_MISMATCH", *extra],
          image(rows_fn(), corrupt_crc=True))

def pool(**kw):
    p = dict(POOL, **kw)
    dev = p["dident"] + bytes(60 - len(p["dident"]))
    dev = dev[:len(p["dident"])] + p.get("dfill", dev[len(p["dident"]):])
    rows = [(p.get("magic", b"NVSTXPOL"), "magic"),
            (struct.pack("<HHIII", 1, 256, p["req"], 0, p.get("r20", 0)), f"pool_format_version 1, fixed_len 256, required_features 0x{p['req']:08X}, optional_features 0, reserved {p.get('r20', 0)}"),
            (bytes([p["cluster"]] * 16), "cluster_id"), (bytes([p["node"]] * 16), "node_id"),
            (bytes([p["pool"]] * 16), "pool_id"), (bytes([p["fs"]] * 16), "fs_uuid"),
            (struct.pack("<HHII", p["media"], p["qual"], p["align"], p["cbs"]), f"media_class {p['media']}, qualification {p['qual']}, record_alignment {p['align']}, check_block_size {p['cbs']}"),
            (struct.pack("<HHQ", p["flush"], p["clone"], p["gen"]), f"flush_profile_code {p['flush']}, clone_policy {p['clone']}, pool_generation {p['gen']}"),
            (struct.pack("<HH", p["dkind"], len(p["dident"])) + dev, f"device_identity_kind {p['dkind']}, length {len(p['dident'])}, device_identity (60 B, zero after length)"),
            (bytes([p["policy"]] * 16), "provisioning_policy_id"),
            (struct.pack("<Q", p["seq"]) + p.get("r200", bytes(56)), f"descriptor_seq {p['seq']}, reserved 56 B" + (" zero" if p.get("r200", bytes(56)) == bytes(56) else " (byte 0 = 0x01)"))]
    for t in p["tlvs"]:
        rows += t
    return rows

pd = os.path.join(out, "pool-desc/v1")
ext = tlv(0x1000, 0x0000, b"ext", "unknown non-critical extension")
write(f"{pd}/dev-pool.hex", ["POOL.desc of a development-only NVMe pool, flush profile 1, no TLVs", "expect: ok"], image(pool()))
write(f"{pd}/dev-pool-noncritical-tlv.hex", ["development pool with one unknown non-critical TLV (kept, not interpreted)", "expect: ok"], image(pool(tlvs=[ext])))
write(f"{pd}/dev-pool-flush-99.hex", ["development-only pool on flush profile 99 development-unqualified, no device identity", "expect: ok"], image(pool(flush=99, dkind=0, dident=b"")))
write(f"{pd}/bad-crc.hex", ["valid development pool with its CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH"], image(pool(), corrupt_crc=True))
write(f"{pd}/unknown-required-bit.hex", ["required_features bit 0: no descriptor bit is defined in v1", "expect: PF_FORMAT_UNSUPPORTED"], image(pool(req=1)))
write(f"{pd}/qualification-zero.hex", ["qualification 0 is invalid (INV-PF-03)", "expect: PF_FORMAT_UNSUPPORTED"], image(pool(qual=0)))
write(f"{pd}/alignment-not-power-of-two.hex", ["record_alignment 3000", "expect: PF_FORMAT_UNSUPPORTED"], image(pool(align=3000)))
# SEAM-04 0.3 (the principle ruled on #72): every field rule after the image CRC is unsupported, each with its torn pair
pairs(pd, "device-kind-without-identity", "device_identity_kind 1 with length 0", lambda: pool(dident=b""))
pairs(pd, "flush-99-on-production", "flush profile 99 on a production-qualified pool", lambda: pool(flush=99, qual=1))
pairs(pd, "reserved-u32-20-set", "reserved u32 at 20 is 1", lambda: pool(r20=1))
pairs(pd, "reserved-200-256-set", "reserved byte 200 is 1", lambda: pool(r200=b"\x01" + bytes(55)))
pairs(pd, "device-identity-fill-nonzero", "a non-zero byte after the 16-byte device_identity", lambda: pool(dfill=b"\x01" + bytes(43)))
pairs(pd, "zero-cluster-id", "cluster_id all zero", lambda: pool(cluster=0))
# lane nv-stx's ruling on #113: POOL.desc is found by path and its CRC span does not depend on the magic, so a wrong
# magic in a CRC-valid image was written that way (never "absent")
pairs(pd, "bad-magic", "magic NVSTXPOX instead of NVSTXPOL", lambda: pool(magic=b"NVSTXPOX"))
# SEAM-04 0.2 §3.5 (rulings on #57): the image CRC is valid, so a broken TLV-area rule is malformed, not torn
write(f"{pd}/stray-byte-after-tlv-area.hex", ["one non-zero byte after the (empty) TLV area, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED"], image(pool(), stray=4000))
write(f"{pd}/tlv-type-zero.hex", ["TLV header with type 0 and length 8, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED"],
      image(pool(tlvs=[[(struct.pack("<HHI", 0, 0, 8), "TLV type 0 (never a TLV), flags 0, length 8"), (bytes([0xEE] * 8), "  value")]])))
write(f"{pd}/tlv-padding-nonzero.hex", ["unknown non-critical TLV whose zero pad holds 0x07, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED"],
      image(pool(tlvs=[[(struct.pack("<HHI", 0x1000, 0, 3), "TLV 0x1000, flags 0, length 3"), (b"ext" + bytes(4) + b"\x07", "  value 'ext' + pad with a non-zero last byte")]])))
write(f"{pd}/tlv-reserved-flag.hex", ["unknown non-critical TLV with reserved flag bit 2 set, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED"],
      image(pool(tlvs=[tlv(0x1000, 0x0004, b"ext", "flag bit 2 (undefined)")])))
write(f"{pd}/unknown-critical-tlv.hex", ["unknown TLV 0x1000 with the CRITICAL flag", "expect: PF_FORMAT_UNSUPPORTED"], image(pool(tlvs=[tlv(0x1000, 0x0001, b"ext", "unknown critical")])))
write(f"{pd}/confidential-critical-tlv.hex", ["critical confidential-layer TLV 0x8001", "expect: PF_PROFILE_UNSUPPORTED"], image(pool(tlvs=[tlv(0x8001, 0x0001, bytes(8), "confidential-layer context")])))

# ---- ALLOC.desc (§3.6) ----
ALLOC = dict(proj=0, alloc=0x07, pool=0x03, tenant=0x11, ns=0x22, gen=3, reserved_to=1024, state=1, res=0, cap=0x09, seq=2)

def alloc(**kw):
    a = dict(ALLOC, **kw)
    return [(b"NVSTXALC", "magic"),
            (struct.pack("<HHIII", 1, 160, 0, 0, a["proj"]), f"alloc_format_version 1, fixed_len 160, required_features 0, optional_features 0, xfs_project_id {a['proj']}"),
            (bytes([a["alloc"]] * 16), "allocation_id"), (bytes([a["pool"]] * 16), "pool_id"),
            (bytes([a["tenant"]] * 16), "tenant_id"), (bytes([a["ns"]] * 16), "namespace_id"),
            (struct.pack("<QQ", a["gen"], a["reserved_to"]), f"allocation_generation {a['gen']}, segment_generation_reserved_to {a['reserved_to']}"),
            (struct.pack("<HHI", a["state"], a["res"], 0), f"state {a['state']}, reserved u16 {a['res']}, reserved u32 0"),
            (bytes([a["cap"]] * 16), "granted_by_capability"),
            (struct.pack("<Q", a["seq"]) + a.get("r136", bytes(24)), f"descriptor_seq {a['seq']}, reserved 24 B" + (" zero" if a.get("r136", bytes(24)) == bytes(24) else " (byte 136 = 0x01)"))]

ad = os.path.join(out, "alloc-desc/v1")
write(f"{ad}/active.hex", ["active allocation of tenant 0x11.., namespace 0x22.. on pool 0x03..", "expect: ok"], image(alloc()))
write(f"{ad}/state-zero.hex", ["state 0 is invalid (INV-PF-03)", "expect: PF_FORMAT_UNSUPPORTED"], image(alloc(state=0)))
pairs(ad, "reserved-set", "reserved u16 at 106 is 1", lambda: alloc(res=1))
pairs(ad, "reserved-136-160-set", "reserved byte 136 is 1", lambda: alloc(r136=b"\x01" + bytes(23)))
pairs(ad, "zero-tenant-id", "tenant_id all zero", lambda: alloc(tenant=0))
write(f"{ad}/other-pool.hex", ["well-formed allocation naming pool 0x0C.., checked against POOL.desc dev-pool.hex", "stage: owner", "expect: PF_OWNERSHIP_MISMATCH"], image(alloc(pool=0x0C)))

# ---- segment header block (§3.7) ----
SEG = dict(req=0, seg=0x0A, pool=0x03, alloc=0x07, tenant=0x11, ns=0x22, dom=0x44, sgen=4, agen=3, target=256 << 20,
           media=1, lane=1, node=0x02, epoch=5, tlvs=None)

def seg(**kw):
    s = dict(SEG, **kw)
    r28, r156, r184 = s.get("r28", 0), s.get("r156", 0), s.get("r184", 0)
    rows = [(s.get("magic", b"NVSTXSEG"), "magic"),
            (struct.pack("<HHII", 1, 192, s["req"], 0), f"segment_format_version 1, fixed_len 192, required_features 0x{s['req']:08X}, optional_features 0"),
            (struct.pack("<III", 4096, 65536, r28), f"record_alignment 4096, check_block_size 65536, reserved {r28}"),
            (bytes([s["seg"]] * 16), "segment_id"), (bytes([s["pool"]] * 16), "pool_id"), (bytes([s["alloc"]] * 16), "allocation_id"),
            (bytes([s["tenant"]] * 16), "tenant_id"), (bytes([s["ns"]] * 16), "namespace_id"), (bytes([s["dom"]] * 16), "security_domain_id"),
            (struct.pack("<QQQ", s["sgen"], s["agen"], s["target"]), f"segment_generation {s['sgen']}, allocation_generation {s['agen']}, target_size_bytes {s['target']}"),
            (struct.pack("<HHI", s["media"], s["lane"], r156), f"media_class {s['media']}, lane_class {s['lane']}, reserved {r156}"),
            (bytes([s["node"]] * 16), "created_by_node_id"),
            (struct.pack("<QQ", s["epoch"], r184), f"writer_epoch {s['epoch']}, reserved u64 {r184}")]
    for t in (profile() if s["tlvs"] is None else s["tlvs"]):
        rows.append(t)
    return rows

sd = os.path.join(out, "segment-header/v1")
write(f"{sd}/small-ingest.hex", ["segment of allocation active.hex, lane 1, PROFILE_CONTEXT only", "expect: ok"], image(seg()))
write(f"{sd}/bad-crc.hex", ["valid segment header with its CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH"], image(seg(), corrupt_crc=True))
pairs(sd, "no-profile-context", "segment header without PROFILE_CONTEXT", lambda: seg(tlvs=[]))
pairs(sd, "reserved-u32-28-set", "reserved u32 at 28 is 1", lambda: seg(r28=1))
pairs(sd, "reserved-u32-156-set", "reserved u32 at 156 is 1", lambda: seg(r156=1))
pairs(sd, "reserved-u64-184-set", "reserved u64 at 184 is 1", lambda: seg(r184=1))
pairs(sd, "zero-segment-id", "segment_id all zero", lambda: seg(seg=0))
pairs(sd, "target-size-zero", "target_size_bytes 0", lambda: seg(target=0))
pv = lambda pid=bytes([0x55] * 16), trust=1, res=0: pid + struct.pack("<QHHIQ", 1, trust, res, 0, 9)
pairs(sd, "profile-flags-critical-only", "PROFILE_CONTEXT with flags CRITICAL only (IN_AAD missing)", lambda: seg(tlvs=tlv(0x0001, 0x0001, pv(), "PROFILE_CONTEXT (critical only)")))
pairs(sd, "two-profile-contexts", "two PROFILE_CONTEXT TLVs", lambda: seg(tlvs=profile() + profile()))
pairs(sd, "profile-length-32", "PROFILE_CONTEXT value of 32 bytes (40 required)", lambda: seg(tlvs=tlv(0x0001, 0x0003, pv()[:32], "PROFILE_CONTEXT (32 B)")))
pairs(sd, "profile-id-zero", "PROFILE_CONTEXT profile_id all zero", lambda: seg(tlvs=tlv(0x0001, 0x0003, pv(pid=bytes(16)), "PROFILE_CONTEXT (zero profile_id)")))
pairs(sd, "profile-trust-class-3", "PROFILE_CONTEXT trust_class 3 (undefined)", lambda: seg(tlvs=tlv(0x0001, 0x0003, pv(trust=3), "PROFILE_CONTEXT (trust_class 3)")))
pairs(sd, "profile-reserved-set", "PROFILE_CONTEXT reserved u16 at value byte 26 is 1", lambda: seg(tlvs=tlv(0x0001, 0x0003, pv(res=1), "PROFILE_CONTEXT (reserved set)")))
pairs(sd, "bad-magic", "magic NVSTXSEX instead of NVSTXSEG (ruling on #113)", lambda: seg(magic=b"NVSTXSEX"))
write(f"{sd}/confidential-trust-class.hex", ["PROFILE_CONTEXT trust_class 2 in a baseline reader", "expect: PF_PROFILE_UNSUPPORTED"], image(seg(tlvs=profile(trust=2))))
write(f"{sd}/ec-lane.hex", ["lane_class 4 EC fragments (M2)", "expect: PF_FORMAT_UNSUPPORTED"], image(seg(lane=4)))
write(f"{sd}/unknown-required-bit.hex", ["required_features bit 1: bit 0 (RECYCLED) is the only segment bit defined", "expect: PF_FORMAT_UNSUPPORTED"], image(seg(req=2)))
write(f"{sd}/other-namespace.hex", ["well-formed segment naming namespace 0x23.., checked against active.hex", "stage: owner", "expect: PF_OWNERSHIP_MISMATCH"], image(seg(ns=0x23)))
write(f"{sd}/generation-above-reserved.hex", ["segment_generation 2000 above the allocation's reserved high-water 1024", "stage: owner", "expect: PF_OWNERSHIP_MISMATCH"], image(seg(sgen=2000)))

# ---- seal index payload (record kind 5) and seal block (§3.7) ----
ENTRIES = [(0x61, 4096, 4096), (0x62, 8192, 8192)]
SEALED = 16384; IX_SPAN = 4096; FILE_LEN = SEALED + IX_SPAN + 4096

def seal_index(entries=ENTRIES, count=None, corrupt_digest=False, res=0, kinds=None):
    kinds = kinds or [1] * len(entries)
    body_rows = [(bytes([rid] * 16) + struct.pack("<QIHHII", off, span, kinds[i], 0, 0x11111111 * (i + 1), 0x22222222 * (i + 1)),
                  f"entry {i}: record_id 0x{rid:02X}.., offset {off}, span {span}, kind {kinds[i]}, flags 0, prefix_crc32c, payload_crc32c")
                 for i, (rid, off, span) in enumerate(entries)]
    body = b"".join(b for b, _ in body_rows)
    d = bytearray(hashlib.sha256(body).digest())
    if corrupt_digest:
        d[0] ^= 1
    n = len(entries) if count is None else count
    return [(b"NVSTXSIX", "magic"), (struct.pack("<HHI", 1, res, n), f"version 1, reserved {res}, entry_count {n}"),
            (bytes([0x0A] * 16), "segment_id"), (struct.pack("<QQ", 4, SEALED), f"segment_generation 4, sealed_length {SEALED}"),
            (bytes(d), "digest: SHA-256 over the entry array" + (" (first bit flipped)" if corrupt_digest else ""))] + body_rows

xd = os.path.join(out, "seal-index/v1")
write(f"{xd}/two-records.hex", ["seal index of segment small-ingest.hex: two data records", "expect: ok"], seal_index())
write(f"{xd}/digest-mismatch.hex", ["digest with one bit flipped", "expect: PF_CHECKSUM_MISMATCH"], seal_index(corrupt_digest=True))
# entry_count sits inside a payload the kind-5 record already verified and locates nothing a check depends on: a
# disagreement is PF_FORMAT_UNSUPPORTED (SEAM-04 0.3 §3.7, lane nv-stx's review on #113). Its torn pair exists only at
# the record level (seal-index-record/v1, generated by pf.py).
write(f"{xd}/count-mismatch.hex", ["entry_count 3 with two entries (payload of a verified kind-5 record)", "expect: PF_FORMAT_UNSUPPORTED"], seal_index(count=3))
# SEAM-04 0.3 (the principle ruled on #72): the seal index is the payload of a complete kind-5 record (§3.8), so a
# broken rule in it, or between it and the verified header and seal block, is PF_FORMAT_UNSUPPORTED. Its torn half
# is a broken digest (the entry array); the header bytes are covered by the record framing (record-prefix pairs).
V = "stage: verify"
def ix_pair(name, what, verify=True, **kw):
    write(f"{xd}/{name}.hex", [f"{what}" + (", checked with seal-block sealed.hex" if verify else ""), *([V] if verify else []), "expect: PF_FORMAT_UNSUPPORTED"], seal_index(**kw))
    if verify:
        write(f"{xd}/torn-tail-{name}.hex", [f"{name}.hex with its digest off by one bit", "expect: PF_CHECKSUM_MISMATCH"], seal_index(corrupt_digest=True, **kw))
write(f"{xd}/reserved-set.hex", ["reserved u16 is 1 (payload of a complete kind-5 record)", "expect: PF_FORMAT_UNSUPPORTED"], seal_index(res=1))
ix_pair("overlapping-entries", "well-formed index whose second record overlaps the first", entries=[(0x61, 4096, 8192), (0x62, 8192, 4096)])
ix_pair("lists-seal-index-record", "entry 1 has record kind 5 (a seal index listing a seal index)", kinds=[1, 5])
ix_pair("zero-entry-record-id", "entry 0 has an all-zero record_id", entries=[(0x00, 4096, 4096), (0x62, 8192, 8192)])
ix_pair("entry-beyond-sealed-length", "entry 1 ends at 20480, beyond sealed_length 16384", entries=[(0x61, 4096, 4096), (0x62, 8192, 12288)])

def seal_block(off=SEALED, span=IX_SPAN, sealed=SEALED, r16=0, r32a=0, r32b=0, seg=0x0A, gen=4):
    return [(b"NVSTXEND", "magic"), (struct.pack("<HHI", 1, r16, r32a), f"version 1, reserved u16 {r16}, reserved u32 {r32a}"),
            (struct.pack("<QII", off, span, r32b), f"seal_index_offset {off}, seal_index_span {span}, reserved {r32b}"),
            (struct.pack("<Q", sealed), f"sealed_length {sealed}"), (bytes([seg] * 16), "segment_id"),
            (struct.pack("<Q", gen), f"segment_generation {gen}")]

bd = os.path.join(out, "seal-block/v1")
fl = f"file_len: {FILE_LEN}"
write(f"{bd}/sealed.hex", ["seal block of small-ingest.hex with seal index two-records.hex", "stage: verify", "expect: ok", fl], image(seal_block()))
write(f"{bd}/bad-crc.hex", ["valid seal block with its CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH", fl], image(seal_block(), corrupt_crc=True))
# SEAM-04 0.3: CRC and magic decide whether the last 4 KiB is a seal block (bad-crc above: the segment is open); once
# both hold, a broken rule, in the block or against the verified header and seal index, is unsupported (stop and
# report, never reseal). Each pair's torn half is the same image with its CRC off by one bit.
pairs(bd, "offset-not-sealed-length", "seal_index_offset 20480 differs from sealed_length 16384", lambda: seal_block(off=20480), ["stage: verify", fl])
pairs(bd, "file-too-long", "valid seal block checked against a file 4096 B longer than the seal ends", lambda: seal_block(), ["stage: verify", f"file_len: {FILE_LEN + 4096}"])
pairs(bd, "reserved-u16-set", "reserved u16 is 1", lambda: seal_block(r16=1), [fl])
pairs(bd, "reserved-u32-set", "reserved u32 after seal_index_span is 1", lambda: seal_block(r32b=1), [fl])
write(f"{bd}/fill-nonzero.hex", ["byte 2000 of the zero fill is 0x01, CRC-valid image", "expect: PF_FORMAT_UNSUPPORTED", fl], image(seal_block(), stray=2000))
write(f"{bd}/torn-tail-fill-nonzero.hex", ["fill-nonzero.hex with its CRC off by one bit (a torn write)", "expect: PF_CHECKSUM_MISMATCH", fl], image(seal_block(), corrupt_crc=True, stray=2000))
pairs(bd, "names-other-segment", "seal block naming segment 0x0B.. under segment small-ingest.hex (0x0A..)", lambda: seal_block(seg=0x0B), ["stage: verify", fl])
pairs(bd, "names-other-generation", "seal block naming segment_generation 5 under a generation-4 segment", lambda: seal_block(gen=5), ["stage: verify", fl])
pairs(bd, "index-span-misaligned", "seal_index_span 4608, not 4096-aligned", lambda: seal_block(span=4608), ["stage: verify", fl])
print("ok")
