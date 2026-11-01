# Independent reference for SEAM-04 record-framing golden fixtures (MASTER_PLAN §9.2.5 F24): bytes laid out from the
# SEAM-04 §3.8/§3.9 tables, CRC32C computed here, never by the Rust codec under test.
# Regenerate: python3 -I tools/fixture-ref/pf.py schemas/formats/fixtures/pf
# A fixture rewritten together with its codec is rejected unless the seam document version changes too (F24).
import sys, os, struct, hashlib
def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF
assert crc32c(b"123456789") == 0xE3069283
out = sys.argv[1]
PAYLOAD = b"payload!"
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
    v = bytes([0x55]*16) + struct.pack("<QHHIQ", 1, trust, 0, 0, 9)
    return tlv(0x0001, 0x0003, v, "PROFILE_CONTEXT (critical, in AAD)")
KIND_NAMES = {1: "data chunk", 2: "manifest page", 5: "segment seal index"}
def prefix(req=0, comp=0x0101, enc=0x0201, extra_tlvs=(), trust=1, corrupt=False, r158=0, r188=0,
           stored=None, cbs=4096, rid=bytes([0x66]*16), pc=None, kind=1, payload=PAYLOAD):
    stored = len(payload) if stored is None else stored
    tl = (profile(trust) if pc is None else list(pc)) + list(extra_tlvs)
    total = 192 + sum(len(b) for b, _ in tl)
    fixed = [(b"NVSTXREC", "magic"), (struct.pack("<HHI", 1, 192, total), f"header_format_version 1, fixed_header_len 192, total_header_len {total}"),
             (struct.pack("<II", req, 0), f"required_features 0x{req:08X}, optional_features 0"),
             (struct.pack("<HHHH", kind, 1, 0x0301, 1), f"record_kind {kind} {KIND_NAMES[kind]}, representation_version 1, chunking_code 0x0301 raw-framing, checksum_code 1 crc32c-blocked"),
             (bytes([0x11]*16), "tenant_id"), (bytes([0x22]*16), "namespace_id"), (bytes([0x44]*16), "security_domain_id"),
             (rid, "record_id"), (bytes([0x77]*16), "allocation_id"),
             (struct.pack("<QQQQ", 3, 4, len(payload), stored), f"allocation_generation 3, segment_generation 4, logical_length {len(payload)}, stored_length {stored}"),
             (struct.pack("<HHHH", comp, 1, enc, 1), f"compression_code 0x{comp:04X} v1, encryption_code 0x{enc:04X} v1"),
             (struct.pack("<IHH", cbs, 1, r158), f"check_block_size {cbs}, chunking_version 1, reserved u16 {r158}"),
             (struct.pack("<Q", 1), "record_sequence 1"), (bytes([0x88]*16), "staging_lease_id")]
    assert len(payload) <= cbs, "one-block payloads only"
    blocks = [(struct.pack("<I", crc32c(payload)) + bytes(4), "block table: CRC32C of block 0 + 4 B pad to 8")]
    body_wo_crc = b"".join(b for b, _ in fixed) + bytes(4) + struct.pack("<I", r188) + b"".join(b for b, _ in tl) + b"".join(b for b, _ in blocks)
    pcrc = crc32c(body_wo_crc) ^ (1 if corrupt else 0)
    rows = fixed + [(struct.pack("<II", pcrc, r188), f"prefix_crc32c 0x{pcrc:08X} (over the prefix with this field zeroed" + (", deliberately wrong" if corrupt else "") + f"), reserved u32 {r188}")] + tl + blocks
    return rows, pcrc
pd = os.path.join(out, "record-prefix/v1"); td = os.path.join(out, "record-trailer/v1")
pl = "payload: " + PAYLOAD.hex()
rows, pcrc = prefix()
write(f"{pd}/raw-data-chunk.hex", ["Raw data chunk, explicit none compression/encryption, PROFILE_CONTEXT only", "expect: ok", pl], rows)
write(f"{pd}/unknown-required-bit.hex", ["required_features bit 3 (never set in v1)", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(req=1 << 3)[0])
write(f"{pd}/encryption-code-in-compression-field.hex", ["compression_code holds 0x0201, a family-0x02 code", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(comp=0x0201)[0])
write(f"{pd}/zero-encryption-code.hex", ["encryption_code 0x0000 is invalid, never none", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(enc=0)[0])
kc = tlv(0x0002, 0x0003, bytes(40), "KEY_CONTEXT (critical, in AAD)")
write(f"{pd}/key-context-on-raw-record.hex", ["KEY_CONTEXT on an unencrypted record (CRC-valid: malformed, never torn; SEAM-04 0.2, review on #72)", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(extra_tlvs=kc)[0])
# SEAM-04 0.2 (review on #72): a CRC-valid prefix that breaks a field rule (reserved fields, zero IDs, flag/code
# consistency, out-of-range values) is PF_FORMAT_UNSUPPORTED, reported and never truncated; the same bytes with the
# CRC broken are a torn tail (PF_CHECKSUM_MISMATCH, treated as absent).
for name, kw, what in [("reserved-u16-158-set", {"r158": 1}, "reserved u16 at 158 set to 1"),
                       ("reserved-u32-188-set", {"r188": 1}, "reserved u32 at 188 set to 1")]:
    write(f"{pd}/{name}.hex", [f"CRC-valid prefix with {what}", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(**kw)[0])
    write(f"{pd}/torn-tail-{name}.hex", [f"{name}.hex with its prefix CRC off by one bit (a torn tail)", "expect: PF_CHECKSUM_MISMATCH", pl], prefix(corrupt=True, **kw)[0])
write(f"{pd}/zero-record-id.hex", ["CRC-valid prefix with an all-zero record_id (a writer defect, INV-PF-34)", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(rid=bytes(16))[0])
write(f"{pd}/encrypted-bit-without-encryption.hex", ["CRC-valid prefix with required ENCRYPTED (bit 0) and encryption none (INV-PF-25)", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(req=1)[0])
write(f"{pd}/check-block-size-512.hex", ["CRC-valid prefix with check_block_size 512 (outside 4 KiB..1 MiB; n_blocks still 1)", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(cbs=512)[0])
# Item 4: before the CRC nothing but the span's own length evidence may fail. 33 TLVs (PROFILE_CONTEXT + 32 empty
# non-critical ones) inside a valid total_header_len are locatable, so a CRC-valid prefix breaks the 32-TLV rule
# (PF_LENGTH_OVERFLOW) and the same bytes torn fail the CRC. An overflowing n_blocks cannot locate the span: torn.
many = [r for i in range(32) for r in tlv(0x1000 + i, 0x0000, b"", f"unknown non-critical #{i + 1}")]
write(f"{pd}/tlv-count-33.hex", ["CRC-valid prefix with 33 TLVs (MAX_TLVS is 32)", "expect: PF_LENGTH_OVERFLOW", pl], prefix(extra_tlvs=many)[0])
write(f"{pd}/torn-tail-tlv-count-33.hex", ["tlv-count-33.hex with its prefix CRC off by one bit (a garbage tail that walks past 32 TLVs)", "expect: PF_CHECKSUM_MISMATCH", pl], prefix(extra_tlvs=many, corrupt=True)[0])
# SEAM-04 0.3 (the principle ruled on #72): the TLV value and presence rules run after the prefix CRC, so a CRC-valid
# prefix that breaks one is PF_FORMAT_UNSUPPORTED; the same bytes with the CRC broken are a torn tail.
def rp_pair(name, what, **kw):
    write(f"{pd}/{name}.hex", [f"CRC-valid prefix: {what}", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(**kw)[0])
    write(f"{pd}/torn-tail-{name}.hex", [f"{name}.hex with its prefix CRC off by one bit (a torn tail)", "expect: PF_CHECKSUM_MISMATCH", pl], prefix(corrupt=True, **kw)[0])
pcv = lambda pid=bytes([0x55]*16), trust=1, res=0: pid + struct.pack("<QHHIQ", 1, trust, res, 0, 9)
rp_pair("profile-flags-critical-only", "PROFILE_CONTEXT with flags CRITICAL only (a known TLV with the wrong flags)", pc=tlv(0x0001, 0x0001, pcv(), "PROFILE_CONTEXT (critical only)"))
rp_pair("duplicate-profile-context", "two PROFILE_CONTEXT TLVs", pc=profile() + profile())
rp_pair("no-profile-context", "no PROFILE_CONTEXT", pc=[])
rp_pair("profile-id-zero", "PROFILE_CONTEXT profile_id all zero", pc=tlv(0x0001, 0x0003, pcv(pid=bytes(16)), "PROFILE_CONTEXT (zero profile_id)"))
rp_pair("profile-trust-class-3", "PROFILE_CONTEXT trust_class 3 (undefined)", pc=tlv(0x0001, 0x0003, pcv(trust=3), "PROFILE_CONTEXT (trust_class 3)"))
rp_pair("profile-reserved-set", "PROFILE_CONTEXT reserved u16 at value byte 26 is 1", pc=tlv(0x0001, 0x0003, pcv(res=1), "PROFILE_CONTEXT (reserved set)"))
enc_tlvs = lambda aead_res=bytes(4): (tlv(0x0002, 0x0003, bytes([0x5A] * 40), "KEY_CONTEXT (critical, in AAD)")
                                     + tlv(0x0003, 0x0001, bytes([0x3C] * 28) + aead_res, "AEAD_PARAMS (critical)")
                                     + tlv(0x0007, 0x0001, bytes([0x7E] * 40), "WRAPPED_DEK (critical)"))
rp_pair("aead-reserved-set", "encrypted record whose AEAD_PARAMS reserved bytes 28..32 are set", req=1, enc=0x0202, extra_tlvs=enc_tlvs(b"\x01" + bytes(3)))
mb = lambda mid=bytes([0x99] * 16): tlv(0x0006, 0x0003, mid + struct.pack("<I", 1) + bytes(4) + b"\x01" + bytes(7), "MANIFEST_BINDING (critical, in AAD)")
rp_pair("manifest-binding-on-data-chunk", "MANIFEST_BINDING on a data-chunk record (present exactly for manifest pages)", extra_tlvs=mb())
rp_pair("manifest-binding-zero-id", "manifest-page record whose MANIFEST_BINDING manifest_id is all zero", kind=2, extra_tlvs=mb(bytes(16)))
write(f"{pd}/torn-tail-n-blocks-overflow.hex", ["broken-CRC prefix whose stored_length 2^64-1 overflows n_blocks (span not locatable)", "expect: PF_TORN_RECORD", pl], prefix(stored=2**64 - 1, corrupt=True)[0])
# SEAM-04 0.2 §3.8/§3.9 (rulings on #57): the prefix CRC is verified before any field rule. A CRC-valid prefix with an
# undefined TLV flag bit was written that way (a newer writer): PF_FORMAT_UNSUPPORTED. The same bytes with the CRC
# broken are what a torn tail looks like: PF_CHECKSUM_MISMATCH, never "unsupported".
rf = tlv(0x1000, 0x0004, b"ext", "unknown non-critical, reserved flag bit 2")
write(f"{pd}/reserved-tlv-flag-bit.hex", ["CRC-valid prefix with a TLV whose reserved flag bit 2 is set", "expect: PF_FORMAT_UNSUPPORTED", pl], prefix(extra_tlvs=rf)[0])
write(f"{pd}/torn-tail-reserved-flag.hex", ["reserved-tlv-flag-bit.hex with its prefix CRC off by one bit (a torn tail)", "expect: PF_CHECKSUM_MISMATCH", pl], prefix(extra_tlvs=rf, corrupt=True)[0])
write(f"{pd}/confidential-trust-class.hex",["PROFILE_CONTEXT trust_class 2 (confidential-namespace) in a baseline reader", "expect: PF_PROFILE_UNSUPPORTED", pl], prefix(trust=2)[0])
def trailer(pcrc, corrupt=False, payload=PAYLOAD):
    body = b"NVXT" + struct.pack("<I", 1) + bytes([0x66]*16) + struct.pack("<QIII", 1, pcrc, crc32c(payload), 0)
    tc = crc32c(body) ^ (1 if corrupt else 0)
    return [(b"NVXT", "magic"), (struct.pack("<I", 1), "n_blocks 1"), (bytes([0x66]*16), "record_id (= header)"),
            (struct.pack("<Q", 1), "record_sequence 1 (= header)"), (struct.pack("<I", pcrc), "prefix_crc32c copy"),
            (struct.pack("<I", crc32c(payload)), "payload_crc32c"), (bytes(4), "reserved"),
            (struct.pack("<I", tc), "trailer_crc32c over bytes 0..44" + (" (deliberately wrong)" if corrupt else ""))]
tm = "prefix-fixture: raw-data-chunk.hex"
write(f"{td}/raw-data-chunk.hex", ["Trailer of the raw data chunk", "expect: ok", tm, pl], trailer(pcrc))
write(f"{td}/trailer-crc-mismatch.hex", ["Trailer CRC off by one bit", "expect: PF_CHECKSUM_MISMATCH", tm, pl], trailer(pcrc, corrupt=True))
# SEAM-04 0.3 (lane nv-stx's review on #113): the seal index is decoded only from a complete kind-5 record, so its pairs
# are whole records: a CRC-valid record whose seal-index payload breaks a rule (PF_FORMAT_UNSUPPORTED) and the same
# record with its prefix CRC off by one bit, which fails the record framing before the seal index is ever decoded.
def seal_index_payload(magic=b"NVSTXSIX", count=None):
    entries = [(0x61, 4096, 4096), (0x62, 8192, 8192)]
    body = b"".join(bytes([rid] * 16) + struct.pack("<QIHHII", off, span, 1, 0, 0x11111111 * (i + 1), 0x22222222 * (i + 1))
                    for i, (rid, off, span) in enumerate(entries))
    n = len(entries) if count is None else count
    return magic + struct.pack("<HHI", 1, 0, n) + bytes([0x0A] * 16) + struct.pack("<QQ", 4, 16384) + hashlib.sha256(body).digest() + body
def kind5_record(payload, corrupt=False):
    rows, pcrc = prefix(kind=5, payload=payload, corrupt=corrupt)
    prefix_len = sum(len(b) for b, _ in rows)
    span = (prefix_len + len(payload) + 48 + 4095) // 4096 * 4096
    pad = span - prefix_len - len(payload) - 48
    return rows + [(payload, f"payload: seal index ({len(payload)} B)"), (bytes(pad), f"zero pad to span - 48 ({pad} B)")] + trailer(pcrc, payload=payload)
sd = os.path.join(out, "seal-index-record/v1")
write(f"{sd}/sealed-index.hex", ["complete kind-5 record carrying the seal index of segment 0x0A.. (two data records)", "expect: ok"], kind5_record(seal_index_payload()))
for name, what, p in [("bad-magic", "seal-index magic NVSTXSIY inside a CRC-valid kind-5 record", seal_index_payload(magic=b"NVSTXSIY")),
                      ("count-mismatch", "seal-index entry_count 3 with two entries inside a CRC-valid kind-5 record", seal_index_payload(count=3))]:
    write(f"{sd}/{name}.hex", [what, "expect: PF_FORMAT_UNSUPPORTED"], kind5_record(p))
    write(f"{sd}/torn-tail-{name}.hex", [f"{name}.hex with its prefix CRC off by one bit (a torn record)", "expect: PF_CHECKSUM_MISMATCH"], kind5_record(p, corrupt=True))
print("ok")
