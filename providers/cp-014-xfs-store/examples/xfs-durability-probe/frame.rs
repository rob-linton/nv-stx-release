//! The probe's SEAM-04 v1 framing (WP-M0-12 task 1, F30): every record, segment header and seal the probe writes is
//! encoded by `nv-stx-format`, so each variant measures the real §3.15 boundary (block CRCs, payload CRC, prefix,
//! trailer, the §3.7 seal). Also the read-back that checks every receipted record decodes from the synced bytes.
//! Pure functions over byte slices; the file I/O stays in `main.rs`.

use nv_stx_format::crc32c::crc32c;
use nv_stx_format::desc::{IMAGE_LEN, MediaClass};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, DEFAULT_RECORD_ALIGNMENT, DecodeOptions,
    ENCRYPTION_NONE, RecordHeaderV1, RecordKind, ReprField, ReprRegistry, TLV_CRITICAL, TLV_IN_AAD,
    TLV_PROFILE_CONTEXT, TRAILER_LEN, Tlv, block_crcs, decode_record_prefix, encode_record_prefix,
    encode_trailer, n_blocks, span_len, verify_payload, verify_trailer,
};
use nv_stx_format::segment::{
    LaneClass, SealBlockV1, SealIndexEntry, SegmentHeaderV1, decode_seal_block, decode_seal_index,
    decode_segment_header, encode_seal_block, encode_seal_index, encode_segment_header,
    first_record_offset, verify_seal,
};

/// `check_block_size` the probe writes: the SEAM-04 §3.5 pool default (65536).
pub(crate) const CHECK_BLOCK: u32 = 65536;
/// Record alignment: the §3.8 default.
pub(crate) const ALIGN: u32 = DEFAULT_RECORD_ALIGNMENT;
/// Raw chunking (`raw-framing`).
const CHUNKING_RAW: u16 = 0x0301;
/// Every structure of one probe run carries generation 1 (no reuse inside a run).
const GENERATION: u64 = 1;

/// Probe-only representation registry: exactly the raw baseline codes the probe writes. Test tooling, never a
/// PF-local production copy of SEAM-02's registry (SEAM-04 INV-PF-02).
pub(crate) struct RawCodes;

impl ReprRegistry for RawCodes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => code == COMPRESSION_NONE,
                ReprField::Encryption => code == ENCRYPTION_NONE,
                ReprField::Chunking => code == CHUNKING_RAW,
            }
    }
}

/// The probe's fixed, non-zero ownership IDs (one probe "namespace"; SEAM-04 INV-PF-06: one namespace per segment).
#[derive(Clone, Copy)]
pub(crate) struct Owner {
    pub(crate) pool: [u8; 16],
    pub(crate) allocation: [u8; 16],
    pub(crate) tenant: [u8; 16],
    pub(crate) namespace: [u8; 16],
    pub(crate) security_domain: [u8; 16],
    pub(crate) node: [u8; 16],
    pub(crate) profile: [u8; 16],
    /// One staging lease covers the whole probe run (SEAM-02 kind 0x0020; never zero, INV-PF-34).
    pub(crate) staging_lease: [u8; 16],
}

pub(crate) const OWNER: Owner = Owner {
    pool: [0xB1; 16],
    allocation: [0xB2; 16],
    tenant: [0xB3; 16],
    namespace: [0xB4; 16],
    security_domain: [0xB5; 16],
    node: [0xB6; 16],
    profile: [0xB7; 16],
    staging_lease: [0xB8; 16],
};

/// SEAM-04 INV-PF-34: record and segment IDs are random, from the OS CSPRNG, never content hashes or counters.
pub(crate) fn random_id() -> Result<[u8; 16], String> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    loop {
        let mut id = [0u8; 16];
        aws_lc_rs::rand::SecureRandom::fill(&rng, &mut id)
            .map_err(|_| "OS CSPRNG failed".to_string())?;
        if id.iter().any(|b| *b != 0) {
            return Ok(id);
        }
    }
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// PROFILE_CONTEXT (§3.9): profile_id, profile version 1, trust class 1 (baseline), reserved zero; 40 bytes.
fn profile_context(o: &Owner) -> Tlv {
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(&o.profile);
    v[16..24].copy_from_slice(&1u64.to_le_bytes());
    v[24..26].copy_from_slice(&1u16.to_le_bytes());
    Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    }
}

/// The header of one raw record.
pub(crate) fn record_header(
    o: &Owner,
    kind: RecordKind,
    stored: u64,
    record_id: [u8; 16],
    sequence: u64,
) -> RecordHeaderV1 {
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind,
        representation_version: 1,
        chunking_code: CHUNKING_RAW,
        chunking_version: 1,
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression_code: COMPRESSION_NONE,
        compression_version: 1,
        encryption_code: ENCRYPTION_NONE,
        encryption_version: 1,
        tenant: o.tenant,
        namespace: o.namespace,
        security_domain: o.security_domain,
        record_id,
        allocation_id: o.allocation,
        allocation_generation: GENERATION,
        segment_generation: GENERATION,
        logical_length: stored,
        stored_length: stored,
        check_block_size: CHECK_BLOCK,
        record_sequence: sequence,
        staging_lease_id: o.staging_lease,
        tlvs: vec![profile_context(o)],
    }
}

/// Prefix length and span of a record carrying `stored` payload bytes (constant for a run's record size).
pub(crate) fn layout(o: &Owner, stored: u64) -> Result<(usize, u64), String> {
    let h = record_header(o, RecordKind::DataChunk, stored, [1; 16], 1);
    let n = n_blocks(stored, CHECK_BLOCK).map_err(|e| format!("n_blocks: {e}"))?;
    let crcs = vec![0u32; usize::try_from(n).map_err(|_| "n_blocks")?];
    let (p, _) = encode_record_prefix(&h, &crcs, &RawCodes).map_err(|e| format!("prefix: {e}"))?;
    let span = span_len(p.len() as u64, stored, ALIGN).map_err(|e| format!("span: {e}"))?;
    Ok((p.len(), span))
}

/// What a framed record contributes to its segment's seal index.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Framed {
    pub(crate) record_id: [u8; 16],
    pub(crate) span: u32,
    pub(crate) prefix_crc: u32,
    pub(crate) payload_crc: u32,
}

/// §3.15 steps 2-3 over a store-owned buffer laid out `[prefix_len reserved][payload][trailer][zero pad]`: block CRCs
/// and payload CRC over the payload already in place, then the prefix and trailer written around it.
pub(crate) fn frame_in_place(
    o: &Owner,
    buf: &mut [u8],
    prefix_len: usize,
    payload_len: usize,
    record_id: [u8; 16],
    sequence: u64,
) -> Result<Framed, String> {
    let end = prefix_len + payload_len;
    let span = buf.len();
    let payload = buf
        .get(prefix_len..end)
        .ok_or("payload outside the buffer")?;
    // SEAM-04 INV-PF-11: checksums come from the buffer the store writes, never a peer's copy (§3.15 step 2)
    let crcs = block_crcs(payload, CHECK_BLOCK).map_err(|e| format!("block crcs: {e}"))?;
    let payload_crc = crc32c(payload);
    let h = record_header(
        o,
        RecordKind::DataChunk,
        payload_len as u64,
        record_id,
        sequence,
    );
    let (prefix, prefix_crc) =
        encode_record_prefix(&h, &crcs, &RawCodes).map_err(|e| format!("prefix: {e}"))?;
    if prefix.len() != prefix_len {
        return Err(format!(
            "prefix length {} differs from the run's {prefix_len}",
            prefix.len()
        ));
    }
    buf[..prefix_len].copy_from_slice(&prefix);
    let n = u32::try_from(crcs.len()).map_err(|_| "n_blocks")?;
    let t = encode_trailer(&h, prefix_crc, payload_crc, n);
    buf[end..end + TRAILER_LEN].copy_from_slice(&t);
    buf[end + TRAILER_LEN..].fill(0);
    Ok(Framed {
        record_id,
        span: u32::try_from(span).map_err(|_| "span above u32")?,
        prefix_crc,
        payload_crc,
    })
}

/// The 4096-byte segment header image (§3.7).
pub(crate) fn segment_header(
    o: &Owner,
    segment_id: [u8; 16],
    target: u64,
) -> Result<Vec<u8>, String> {
    encode_segment_header(&SegmentHeaderV1 {
        required_features: 0,
        optional_features: 0,
        record_alignment: ALIGN,
        check_block_size: CHECK_BLOCK,
        segment_id,
        pool_id: o.pool,
        allocation_id: o.allocation,
        tenant_id: o.tenant,
        namespace_id: o.namespace,
        security_domain_id: o.security_domain,
        segment_generation: GENERATION,
        allocation_generation: GENERATION,
        target_size_bytes: target,
        media_class: MediaClass::Nvme,
        lane_class: LaneClass::LargeSequential,
        created_by_node_id: o.node,
        writer_epoch: 1,
        tlvs: vec![profile_context(o)],
    })
    .map_err(|e| format!("segment header: {e}"))
}

/// The §3.7 seal of a segment whose receipted records end at `sealed_length`: the seal-index record (kind 5) image,
/// padded to its aligned span, then the 4096-byte seal block. Both start at aligned offsets and are whole aligned
/// lengths, so they can be written through an O_DIRECT descriptor.
pub(crate) fn seal_images(
    o: &Owner,
    segment_id: [u8; 16],
    sealed_length: u64,
    records: &[(u64, Framed)],
    sequence: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let entries: Vec<SealIndexEntry> = records
        .iter()
        .map(|(off, f)| SealIndexEntry {
            record_id: f.record_id,
            offset: *off,
            span: f.span,
            kind: RecordKind::DataChunk.code(),
            flags: 0,
            prefix_crc: f.prefix_crc,
            payload_crc: f.payload_crc,
        })
        .collect();
    let payload = encode_seal_index(segment_id, GENERATION, sealed_length, &entries, &sha256)
        .map_err(|e| format!("seal index: {e}"))?;
    let stored = payload.len() as u64;
    let h = record_header(
        o,
        RecordKind::SegmentSealIndex,
        stored,
        random_id()?,
        sequence,
    );
    let crcs = block_crcs(&payload, CHECK_BLOCK).map_err(|e| format!("seal crcs: {e}"))?;
    let (prefix, prefix_crc) =
        encode_record_prefix(&h, &crcs, &RawCodes).map_err(|e| format!("seal prefix: {e}"))?;
    let span =
        span_len(prefix.len() as u64, stored, ALIGN).map_err(|e| format!("seal span: {e}"))?;
    let n = u32::try_from(crcs.len()).map_err(|_| "n_blocks")?;
    let mut rec = Vec::with_capacity(usize::try_from(span).map_err(|_| "span")?);
    rec.extend_from_slice(&prefix);
    rec.extend_from_slice(&payload);
    rec.extend_from_slice(&encode_trailer(&h, prefix_crc, crc32c(&payload), n));
    rec.resize(usize::try_from(span).map_err(|_| "span")?, 0);
    let block = encode_seal_block(&SealBlockV1 {
        seal_index_offset: sealed_length,
        seal_index_span: u32::try_from(span).map_err(|_| "seal span above u32")?,
        sealed_length,
        segment_id,
        segment_generation: GENERATION,
    })
    .map_err(|e| format!("seal block: {e}"))?;
    Ok((rec, block))
}

/// One decoded record at `off` in `file`, fully checked (prefix, trailer, payload). Returns its prefix and the
/// trailer's payload CRC.
fn read_record(file: &[u8], off: u64, span: u64) -> Result<(RecordHeaderV1, u32, u32), String> {
    let from = usize::try_from(off).map_err(|_| "offset")?;
    let to = usize::try_from(off + span).map_err(|_| "span")?;
    let b = file
        .get(from..to)
        .ok_or("record beyond the end of the file")?;
    let d = decode_record_prefix(b, &RawCodes, DecodeOptions::default())
        .map_err(|e| format!("prefix: {e}"))?;
    let pend = d.prefix_len + usize::try_from(d.header.stored_length).map_err(|_| "stored")?;
    let t: &[u8; TRAILER_LEN] = b
        .get(pend..pend + TRAILER_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or("trailer beyond the span")?;
    let tr = verify_trailer(&d.header, d.prefix_crc, t).map_err(|e| format!("trailer: {e}"))?;
    let payload = &b[d.prefix_len..pend];
    verify_payload(&d, &tr, payload).map_err(|e| format!("payload: {e}"))?;
    Ok((d.header, d.prefix_crc, tr.payload_crc))
}

/// The read-back of one sealed segment (C4): header, seal block, seal index record and `verify_seal`, then every
/// entry decoded and matched to its index entry. Returns the number of data records verified. Reads only bytes whose
/// `fdatasync` returned success (SEAM-04 INV-PF-12).
pub(crate) fn verify_segment(file: &[u8]) -> Result<u64, String> {
    let len = file.len() as u64;
    let hdr = file
        .get(..IMAGE_LEN)
        .ok_or("shorter than the header block")?;
    let h = decode_segment_header(hdr, DecodeOptions::default())
        .map_err(|e| format!("segment header: {e}"))?;
    let tail = file
        .len()
        .checked_sub(IMAGE_LEN)
        .and_then(|s| file.get(s..))
        .ok_or("shorter than a seal block")?;
    let b = decode_seal_block(tail).map_err(|e| format!("seal block (segment not sealed): {e}"))?;
    let (ixh, _, _) = read_record(file, b.seal_index_offset, u64::from(b.seal_index_span))
        .map_err(|e| format!("seal index record: {e}"))?;
    if ixh.kind != RecordKind::SegmentSealIndex {
        return Err("seal index record has another kind".into());
    }
    let from = usize::try_from(b.seal_index_offset).map_err(|_| "offset")?;
    let d = decode_record_prefix(&file[from..], &RawCodes, DecodeOptions::default())
        .map_err(|e| format!("seal index prefix: {e}"))?;
    let payload = &file[from + d.prefix_len..from + d.prefix_len + d.header.stored_length as usize];
    let ix = decode_seal_index(payload, &sha256).map_err(|e| format!("seal index: {e}"))?;
    verify_seal(&h, &b, &ix, len).map_err(|e| format!("verify_seal: {e}"))?;
    if b.seal_index_offset < first_record_offset(h.record_alignment) {
        return Err("seal index before the first record".into());
    }
    let mut n = 0u64;
    for e in &ix.entries {
        let (rh, prefix_crc, payload_crc) = read_record(file, e.offset, u64::from(e.span))
            .map_err(|x| format!("record at {}: {x}", e.offset))?;
        if rh.record_id != e.record_id || prefix_crc != e.prefix_crc || payload_crc != e.payload_crc
        {
            return Err(format!(
                "record at {} differs from its seal index entry",
                e.offset
            ));
        }
        if rh.tenant != h.tenant_id
            || rh.namespace != h.namespace_id
            || rh.allocation_id != h.allocation_id
        {
            return Err(format!(
                "record at {} names another owner than its segment",
                e.offset
            ));
        }
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T1 (d): the §3.8 layout by hand: prefix = 192 fixed + 48 (PROFILE_CONTEXT TLV: 8-byte TLV header + 40) +
    /// 4 x n_blocks (pad8); span = align_up(prefix + payload + 48, 4096). An oracle independent of `span_len`; the
    /// 1 MiB row is SEAM-04 §8 "Framing overhead" (352 B, span 1 MiB + 4 KiB).
    #[test]
    fn layout_matches_the_hand_computed_table() {
        // 1 MiB payload: 16 blocks of 64 KiB, table 64 bytes
        assert_eq!(layout(&OWNER, 1 << 20).unwrap(), (304, 1_052_672));
        // 64 KiB: one block, table 4 bytes padded to 8: prefix 248; 248 + 65536 + 48 = 65832 -> 69632
        assert_eq!(layout(&OWNER, 65536).unwrap(), (248, 69_632));
        // 4 KiB: one block: 248 + 4096 + 48 = 4392 -> 8192
        assert_eq!(layout(&OWNER, 4096).unwrap(), (248, 8192));
    }

    fn segment_with(records: usize, payload: usize) -> (Vec<u8>, Vec<u8>) {
        let sid = random_id().unwrap();
        let (pl, span) = layout(&OWNER, payload as u64).unwrap();
        let mut file = segment_header(&OWNER, sid, 1 << 28).unwrap();
        let mut framed = Vec::new();
        for i in 0..records {
            let mut buf = vec![0u8; span as usize];
            buf[pl..pl + payload].fill(i as u8 + 1);
            let off = file.len() as u64;
            framed.push((
                off,
                frame_in_place(
                    &OWNER,
                    &mut buf,
                    pl,
                    payload,
                    random_id().unwrap(),
                    i as u64 + 1,
                )
                .unwrap(),
            ));
            file.extend_from_slice(&buf);
        }
        let sealed = file.len() as u64;
        let (ix, blk) = seal_images(&OWNER, sid, sealed, &framed, records as u64 + 1).unwrap();
        assert_eq!(ix.len() % 4096, 0);
        assert_eq!(blk.len(), 4096);
        file.extend_from_slice(&ix);
        file.extend_from_slice(&blk);
        (file, ix)
    }

    #[test]
    fn a_sealed_segment_verifies_and_every_record_is_counted() {
        let (file, _) = segment_with(5, 70_000);
        assert_eq!(verify_segment(&file).unwrap(), 5);
        let (empty, _) = segment_with(0, 4096);
        assert_eq!(verify_segment(&empty).unwrap(), 0);
    }

    /// T1 (c) falsification: one flipped byte in a payload, in a prefix, or in the seal block is reported.
    #[test]
    fn a_flipped_payload_prefix_or_seal_byte_is_reported() {
        let (file, _) = segment_with(3, 70_000);
        let (pl, span) = layout(&OWNER, 70_000).unwrap();
        let second = 4096 + span as usize;
        let mut p = file.clone();
        p[second + pl + 100] ^= 1;
        let e = verify_segment(&p).unwrap_err();
        assert!(e.contains("payload"), "{e}");
        let mut q = file.clone();
        q[second + 40] ^= 1;
        assert!(verify_segment(&q).unwrap_err().contains("prefix"));
        let mut s = file.clone();
        let last = s.len() - 10;
        s[last] ^= 1;
        assert!(verify_segment(&s).unwrap_err().contains("not sealed"));
    }

    /// The codec refuses what the probe must never write: a zero record ID.
    #[test]
    fn a_zero_record_id_is_refused_when_framing() {
        let (pl, span) = layout(&OWNER, 4096).unwrap();
        let mut buf = vec![0u8; span as usize];
        assert!(frame_in_place(&OWNER, &mut buf, pl, 4096, [0; 16], 1).is_err());
    }
}
