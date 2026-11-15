//! Segment files (SEAM-04 §3.7): the 4096-byte segment header block, the seal index record payload (record kind 5)
//! and the 4096-byte seal block that ends a sealed segment, plus the ownership and seal consistency checks.
//!
//! The seal index digest is SHA-256 over the entry array (OD-PF-02 default, D20). The caller supplies the hash
//! function, so this pure L1 codec takes no crypto dependency; production code passes the aws-lc-rs digest.

use crate::desc::{
    AllocationDescriptorV1, IMAGE_LEN, MediaClass, PoolDescriptorV1, check_geometry,
    check_image_tlvs, close_image, decode_tlv_area, encode_tlv_area, open_image,
};
use crate::error::FormatError;
use crate::record::{
    Cur, DecodeOptions, MAX_RECORD_PAYLOAD, RecordHeaderV1, TLV_CRITICAL, TLV_SEGMENT_BINDING, Tlv,
    malformed, torn, zero,
};

pub const SEGMENT_MAGIC: [u8; 8] = *b"NVSTXSEG";
pub const SEGMENT_FORMAT_V1: u16 = 1;
pub const SEGMENT_FIXED_LEN: u16 = 192;
pub const SEAL_INDEX_MAGIC: [u8; 8] = *b"NVSTXSIX";
pub const SEAL_INDEX_V1: u16 = 1;
/// Seal index payload header: magic 8, version 2, reserved 2, entry_count 4, segment_id 16, segment_generation 8,
/// sealed_length 8, digest 32.
pub const SEAL_INDEX_HEADER_LEN: usize = 80;
pub const SEAL_INDEX_ENTRY_LEN: usize = 40;
pub const SEAL_BLOCK_MAGIC: [u8; 8] = *b"NVSTXEND";
pub const SEAL_BLOCK_V1: u16 = 1;
/// The segment header block occupies bytes `0..4096`. No record starts below this; the first record span starts at
/// [`first_record_offset`], which equals this for every alignment up to 4096.
pub const FIRST_RECORD_OFFSET: u64 = 4096;
/// Segment-header required feature bit 0, `RECYCLED` (XO format approval of 10 November 2026; plan
/// segment-recycling, nv-stx7 C1-C4, nv-stx R1-R2): the segment file is a reclaimed file of the same allocation,
/// allocation generation and security domain, so bytes of its earlier life lie past this life's records. Every
/// record of this life carries [`crate::record::TLV_SEGMENT_BINDING`] equal to the header's `segment_id`, and the log
/// ends at the first offset that is not a complete record so bound ([`SegmentHeaderV1::owns_record`]). A reader
/// without the bit refuses the segment (`PF_FORMAT_UNSUPPORTED`, INV-PF-04), never misreads it.
pub const SEG_REQ_RECYCLED: u32 = 1 << 0;
/// Every segment-header required feature bit this reader knows.
const SEG_REQ_KNOWN: u32 = SEG_REQ_RECYCLED;

/// §3.7 (0.9) `first_record_offset = max(4096, record_alignment)`: the smallest multiple of the segment's
/// `record_alignment` outside the header block. For an alignment above 4096, `[4096, first_record_offset)` is an
/// unused gap that is never written or read.
pub fn first_record_offset(record_alignment: u32) -> u64 {
    // SEAM-04 OD-PF-03: alignments 512..65536; one definition shared by the writer, `verify_seal`, locators, recovery
    FIRST_RECORD_OFFSET.max(u64::from(record_alignment))
}

/// A caller-supplied SHA-256 (OD-PF-02).
pub type Sha256<'a> = &'a dyn Fn(&[u8]) -> [u8; 32];

/// §3.7 / §3.10 `lane_class`. Code 4 (EC fragments) is M2 and rejected by this reader, like EC record kinds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaneClass {
    SmallActiveIngest,
    LargeSequential,
    ManifestDescriptor,
    CompactionOutput,
}

impl LaneClass {
    pub fn code(self) -> u16 {
        match self {
            Self::SmallActiveIngest => 1,
            Self::LargeSequential => 2,
            Self::ManifestDescriptor => 3,
            Self::CompactionOutput => 5,
        }
    }

    // SEAM-04 INV-PF-03: code 0 and every unregistered value are rejected
    pub fn from_code(c: u16) -> Result<Self, FormatError> {
        match c {
            1 => Ok(Self::SmallActiveIngest),
            2 => Ok(Self::LargeSequential),
            3 => Ok(Self::ManifestDescriptor),
            5 => Ok(Self::CompactionOutput),
            4 => Err(FormatError::Unsupported(
                "EC fragment lanes (M2) are not supported by this reader",
            )),
            _ => Err(FormatError::Unsupported("unknown lane_class")),
        }
    }
}

/// Segment header block (§3.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentHeaderV1 {
    /// Required feature bits: 0, or [`SEG_REQ_RECYCLED`]. Any other bit is refused.
    pub required_features: u32,
    pub optional_features: u32,
    /// Copies of the pool values at creation; a later pool change does not alter an existing segment.
    pub record_alignment: u32,
    pub check_block_size: u32,
    pub segment_id: [u8; 16],
    pub pool_id: [u8; 16],
    pub allocation_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub namespace_id: [u8; 16],
    pub security_domain_id: [u8; 16],
    pub segment_generation: u64,
    pub allocation_generation: u64,
    pub target_size_bytes: u64,
    pub media_class: MediaClass,
    pub lane_class: LaneClass,
    pub created_by_node_id: [u8; 16],
    /// The writing node's placement epoch at creation (SEAM-11 row of the SEAM-06 §3.3 registry).
    pub writer_epoch: u64,
    /// Exactly one PROFILE_CONTEXT, plus any non-critical TLVs.
    pub tlvs: Vec<Tlv>,
}

impl SegmentHeaderV1 {
    /// SEAM-04 INV-PF-09: the segment's pool, allocation, tenant, namespace and generations agree with the
    /// descriptors of the pool and allocation it was opened under. Any disagreement is an isolation alarm.
    pub fn check_owner(
        &self,
        pool: &PoolDescriptorV1,
        alloc: &AllocationDescriptorV1,
    ) -> Result<(), FormatError> {
        alloc.check_pool(pool)?;
        let mismatch = FormatError::OwnershipMismatch;
        if self.pool_id != pool.pool_id {
            return Err(mismatch("segment pool_id differs from POOL.desc"));
        }
        if self.allocation_id != alloc.allocation_id {
            return Err(mismatch("segment allocation_id differs from ALLOC.desc"));
        }
        if self.tenant_id != alloc.tenant_id || self.namespace_id != alloc.namespace_id {
            return Err(mismatch(
                "segment tenant or namespace differs from ALLOC.desc",
            ));
        }
        if self.segment_generation > alloc.segment_generation_reserved_to {
            return Err(mismatch(
                "segment_generation above the allocation's reserved high-water",
            ));
        }
        if self.allocation_generation > alloc.allocation_generation {
            return Err(mismatch(
                "segment allocation_generation newer than ALLOC.desc",
            ));
        }
        Ok(())
    }

    /// Whether the segment is a recycled file ([`SEG_REQ_RECYCLED`]).
    pub fn is_recycled(&self) -> bool {
        self.required_features & SEG_REQ_RECYCLED != 0
    }

    /// The `SEGMENT_BINDING` TLV every record of a recycled segment carries: this segment's `segment_id`.
    pub fn binding_tlv(&self) -> Tlv {
        Tlv {
            typ: TLV_SEGMENT_BINDING,
            flags: TLV_CRITICAL,
            value: self.segment_id.to_vec(),
        }
    }

    /// SEAM-04 INV-PF-09 and INV-PF-18: whether a decoded record prefix is one of this segment's records: its tenant,
    /// namespace, security domain, allocation and segment generation are the header's, and its `SEGMENT_BINDING` is
    /// this header's `segment_id` in a recycled segment and absent otherwise. A prefix CRC authenticates nothing
    /// (INV-PF-46) and the generation is predictable, so in a recycled file only the binding (a CSPRNG ID drawn after
    /// any earlier payload was written, INV-PF-34) tells this life's records from bytes of the earlier one shaped
    /// like a record.
    pub fn owns_record(&self, h: &RecordHeaderV1) -> bool {
        let mut bindings = h.tlvs.iter().filter(|t| t.typ == TLV_SEGMENT_BINDING);
        let bound = match (bindings.next(), bindings.next()) {
            (None, _) => !self.is_recycled(),
            (Some(b), None) => self.is_recycled() && b.value == self.segment_id,
            (Some(_), Some(_)) => false,
        };
        bound
            && h.tenant == self.tenant_id
            && h.namespace == self.namespace_id
            && h.security_domain == self.security_domain_id
            && h.allocation_id == self.allocation_id
            && h.segment_generation == self.segment_generation
    }
}

fn validate_segment(h: &SegmentHeaderV1, opts: DecodeOptions) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-04: a required bit this reader does not know is never written or accepted
    if h.required_features & !SEG_REQ_KNOWN != 0 {
        return Err(FormatError::Unsupported("unknown required feature bit"));
    }
    // SEAM-04 INV-PF-07 OD-PF-04: one namespace and one security domain per segment, all named explicitly
    if [
        &h.segment_id,
        &h.pool_id,
        &h.allocation_id,
        &h.tenant_id,
        &h.namespace_id,
        &h.security_domain_id,
        &h.created_by_node_id,
    ]
    .iter()
    .any(|id| zero(id))
    {
        // validate runs after the image CRC (decode) or before writing (encode): a broken rule is unsupported
        return Err(malformed("segment header identity field is zero"));
    }
    check_geometry(h.record_alignment, h.check_block_size)?;
    if h.target_size_bytes == 0 {
        return Err(malformed("segment target_size_bytes is zero"));
    }
    check_image_tlvs(&h.tlvs, opts, true, false)
}

/// Encodes the segment header block (4096 bytes, CRC at 4092).
pub fn encode_segment_header(h: &SegmentHeaderV1) -> Result<Vec<u8>, FormatError> {
    validate_segment(h, DecodeOptions::default())?;
    let mut v = Vec::with_capacity(IMAGE_LEN);
    v.extend_from_slice(&SEGMENT_MAGIC);
    v.extend_from_slice(&SEGMENT_FORMAT_V1.to_le_bytes());
    v.extend_from_slice(&SEGMENT_FIXED_LEN.to_le_bytes());
    v.extend_from_slice(&h.required_features.to_le_bytes());
    v.extend_from_slice(&h.optional_features.to_le_bytes());
    v.extend_from_slice(&h.record_alignment.to_le_bytes());
    v.extend_from_slice(&h.check_block_size.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved @28
    for id in [
        &h.segment_id,
        &h.pool_id,
        &h.allocation_id,
        &h.tenant_id,
        &h.namespace_id,
        &h.security_domain_id,
    ] {
        v.extend_from_slice(id);
    }
    for x in [
        h.segment_generation,
        h.allocation_generation,
        h.target_size_bytes,
    ] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&h.media_class.code().to_le_bytes());
    v.extend_from_slice(&h.lane_class.code().to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved @156
    v.extend_from_slice(&h.created_by_node_id);
    v.extend_from_slice(&h.writer_epoch.to_le_bytes());
    v.extend_from_slice(&0u64.to_le_bytes()); // reserved @184
    encode_tlv_area(&mut v, &h.tlvs)?;
    close_image(v)
}

/// Decodes and fully checks a segment header block. Call [`SegmentHeaderV1::check_owner`] before trusting it.
pub fn decode_segment_header(
    buf: &[u8],
    opts: DecodeOptions,
) -> Result<SegmentHeaderV1, FormatError> {
    let body = open_image(buf)?;
    let mut c = Cur { b: body, at: 0 };
    if c.arr::<8>()? != SEGMENT_MAGIC {
        // after the image CRC; the header sits at offset 0 of a segment file named by the record directory: a wrong
        // magic is a rule break, never a torn tail that recovery would truncate (ruling on #113)
        return Err(malformed("bad segment magic"));
    }
    if c.u16()? != SEGMENT_FORMAT_V1 {
        return Err(FormatError::Unsupported("unknown segment_format_version"));
    }
    if c.u16()? != SEGMENT_FIXED_LEN {
        return Err(FormatError::Unsupported("unknown fixed_len"));
    }
    // SEAM-04 INV-PF-04: RECYCLED is the one known required bit; any other set bit is unknown and rejects
    let required_features = c.u32()?;
    if required_features & !SEG_REQ_KNOWN != 0 {
        return Err(FormatError::Unsupported("unknown required feature bit"));
    }
    let optional_features = c.u32()?;
    let record_alignment = c.u32()?;
    let check_block_size = c.u32()?;
    if c.u32()? != 0 {
        return Err(malformed("segment reserved u32 at 28 set"));
    }
    let segment_id = c.arr::<16>()?;
    let pool_id = c.arr::<16>()?;
    let allocation_id = c.arr::<16>()?;
    let tenant_id = c.arr::<16>()?;
    let namespace_id = c.arr::<16>()?;
    let security_domain_id = c.arr::<16>()?;
    let segment_generation = c.u64()?;
    let allocation_generation = c.u64()?;
    let target_size_bytes = c.u64()?;
    let media_class = MediaClass::from_code(c.u16()?)?;
    let lane_class = LaneClass::from_code(c.u16()?)?;
    if c.u32()? != 0 {
        return Err(malformed("segment reserved u32 at 156 set"));
    }
    let created_by_node_id = c.arr::<16>()?;
    let writer_epoch = c.u64()?;
    if c.u64()? != 0 {
        return Err(malformed("segment reserved u64 at 184 set"));
    }
    let h = SegmentHeaderV1 {
        required_features,
        optional_features,
        record_alignment,
        check_block_size,
        segment_id,
        pool_id,
        allocation_id,
        tenant_id,
        namespace_id,
        security_domain_id,
        segment_generation,
        allocation_generation,
        target_size_bytes,
        media_class,
        lane_class,
        created_by_node_id,
        writer_epoch,
        tlvs: decode_tlv_area(body, usize::from(SEGMENT_FIXED_LEN))?,
    };
    validate_segment(&h, opts)?;
    Ok(h)
}

/// One 40-byte seal index entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealIndexEntry {
    pub record_id: [u8; 16],
    pub offset: u64,
    pub span: u32,
    pub kind: u16,
    /// No flag is defined in SEAM-04 v0.1; v1 writes 0 and the reader rejects any set bit (working assumption).
    pub flags: u16,
    pub prefix_crc: u32,
    pub payload_crc: u32,
}

/// The seal index record payload (record kind 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealIndexV1 {
    pub segment_id: [u8; 16],
    pub segment_generation: u64,
    /// Offset where the seal index record starts.
    pub sealed_length: u64,
    pub digest: [u8; 32],
    pub entries: Vec<SealIndexEntry>,
}

fn entry_bytes(entries: &[SealIndexEntry]) -> Vec<u8> {
    let mut v = Vec::with_capacity(entries.len().saturating_mul(SEAL_INDEX_ENTRY_LEN));
    for e in entries {
        v.extend_from_slice(&e.record_id);
        v.extend_from_slice(&e.offset.to_le_bytes());
        v.extend_from_slice(&e.span.to_le_bytes());
        v.extend_from_slice(&e.kind.to_le_bytes());
        v.extend_from_slice(&e.flags.to_le_bytes());
        v.extend_from_slice(&e.prefix_crc.to_le_bytes());
        v.extend_from_slice(&e.payload_crc.to_le_bytes());
    }
    v
}

/// Encodes the seal index payload; the digest is computed here over the entry array.
pub fn encode_seal_index(
    segment_id: [u8; 16],
    segment_generation: u64,
    sealed_length: u64,
    entries: &[SealIndexEntry],
    sha256: Sha256<'_>,
) -> Result<Vec<u8>, FormatError> {
    let count = u32::try_from(entries.len())
        .map_err(|_| FormatError::LengthOverflow("seal index entry_count"))?;
    let body = entry_bytes(entries);
    let total = SEAL_INDEX_HEADER_LEN
        .checked_add(body.len())
        .ok_or(FormatError::LengthOverflow("seal index"))?;
    if u64::try_from(total)
        .ok()
        .is_none_or(|t| t > MAX_RECORD_PAYLOAD)
    {
        return Err(FormatError::LengthOverflow(
            "seal index above the record payload bound",
        ));
    }
    let mut v = Vec::with_capacity(total);
    v.extend_from_slice(&SEAL_INDEX_MAGIC);
    v.extend_from_slice(&SEAL_INDEX_V1.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&count.to_le_bytes());
    v.extend_from_slice(&segment_id);
    v.extend_from_slice(&segment_generation.to_le_bytes());
    v.extend_from_slice(&sealed_length.to_le_bytes());
    v.extend_from_slice(&sha256(&body));
    v.extend_from_slice(&body);
    Ok(v)
}

/// Decodes the seal index payload and verifies its SHA-256 over the entry array.
///
/// Precondition: `payload` is the payload of a complete kind-5 record (§3.8: prefix CRC, block table and trailer
/// verified). Its bytes were therefore written as they are, so every broken rule is `PF_FORMAT_UNSUPPORTED`. That
/// includes the magic and the `entry_count`/length agreement: neither locates nor identifies bytes a check depends on
/// (SEAM-04 0.3 §3.7, lane nv-stx's review on #113). A torn record never reaches this function.
pub fn decode_seal_index(payload: &[u8], sha256: Sha256<'_>) -> Result<SealIndexV1, FormatError> {
    if u64::try_from(payload.len())
        .ok()
        .is_none_or(|l| l > MAX_RECORD_PAYLOAD)
    {
        return Err(FormatError::LengthOverflow(
            "seal index above the record payload bound",
        ));
    }
    let mut c = Cur { b: payload, at: 0 };
    if c.arr::<8>()? != SEAL_INDEX_MAGIC {
        // inside a payload the kind-5 record already verified: a wrong magic was written that way (review on #113)
        return Err(malformed("bad seal index magic"));
    }
    if c.u16()? != SEAL_INDEX_V1 {
        return Err(FormatError::Unsupported("unknown seal index version"));
    }
    if c.u16()? != 0 {
        return Err(malformed("seal index reserved u16 set"));
    }
    let count =
        usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("entry_count"))?;
    let segment_id = c.arr::<16>()?;
    let segment_generation = c.u64()?;
    let sealed_length = c.u64()?;
    let digest = c.arr::<32>()?;
    let want = count
        .checked_mul(SEAL_INDEX_ENTRY_LEN)
        .and_then(|n| n.checked_add(SEAL_INDEX_HEADER_LEN))
        .ok_or(FormatError::LengthOverflow("entry_count"))?;
    if want != payload.len() {
        // the payload length is the verified record's; `entry_count` locates nothing a check depends on (review on
        // #113), so a disagreement is a rule break in verified bytes, never length evidence
        return Err(malformed("seal index length differs from entry_count"));
    }
    let body = payload
        .get(SEAL_INDEX_HEADER_LEN..)
        .ok_or(torn("seal index"))?;
    // SEAM-04 INV-PF-13 OD-PF-02: the entry array is bound by its SHA-256; a mismatch is never trusted
    if sha256(body) != digest {
        return Err(FormatError::ChecksumMismatch("seal index digest"));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(SealIndexEntry {
            record_id: c.arr::<16>()?,
            offset: c.u64()?,
            span: c.u32()?,
            kind: c.u16()?,
            flags: c.u16()?,
            prefix_crc: c.u32()?,
            payload_crc: c.u32()?,
        });
    }
    Ok(SealIndexV1 {
        segment_id,
        segment_generation,
        sealed_length,
        digest,
        entries,
    })
}

/// The seal block, the last 4096 bytes of a sealed segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealBlockV1 {
    pub seal_index_offset: u64,
    pub seal_index_span: u32,
    pub sealed_length: u64,
    pub segment_id: [u8; 16],
    pub segment_generation: u64,
}

/// Encodes the seal block image.
pub fn encode_seal_block(b: &SealBlockV1) -> Result<Vec<u8>, FormatError> {
    let mut v = Vec::with_capacity(IMAGE_LEN);
    v.extend_from_slice(&SEAL_BLOCK_MAGIC);
    v.extend_from_slice(&SEAL_BLOCK_V1.to_le_bytes());
    v.extend_from_slice(&[0; 6]); // reserved u16 + u32
    v.extend_from_slice(&b.seal_index_offset.to_le_bytes());
    v.extend_from_slice(&b.seal_index_span.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&b.sealed_length.to_le_bytes());
    v.extend_from_slice(&b.segment_id);
    v.extend_from_slice(&b.segment_generation.to_le_bytes());
    close_image(v)
}

/// Decodes a seal block image (CRC, magic, version, reserved and zero fill).
///
/// The CRC and the magic decide whether the last 4 KiB of a segment is a seal block at all: if either fails, the
/// segment is open (§3.7) and recovery scans it, so both stay torn. Once both hold, the block was written by a
/// sealing writer, and a set reserved byte or a non-zero fill is `PF_FORMAT_UNSUPPORTED`. Recovery stops with a report
/// and never reseals (SEAM-04 0.3 §3.7, §3.19).
pub fn decode_seal_block(buf: &[u8]) -> Result<SealBlockV1, FormatError> {
    let body = open_image(buf)?;
    let mut c = Cur { b: body, at: 0 };
    if c.arr::<8>()? != SEAL_BLOCK_MAGIC {
        return Err(torn("bad seal block magic"));
    }
    if c.u16()? != SEAL_BLOCK_V1 {
        return Err(FormatError::Unsupported("unknown seal block version"));
    }
    if c.take(6)?.iter().any(|x| *x != 0) {
        return Err(malformed("seal block reserved bytes set"));
    }
    let seal_index_offset = c.u64()?;
    let seal_index_span = c.u32()?;
    if c.u32()? != 0 {
        return Err(malformed("seal block reserved u32 set"));
    }
    let sealed_length = c.u64()?;
    let segment_id = c.arr::<16>()?;
    let segment_generation = c.u64()?;
    if body
        .get(c.at..)
        .ok_or(torn("seal block"))?
        .iter()
        .any(|x| *x != 0)
    {
        return Err(malformed("seal block zero fill not zero"));
    }
    Ok(SealBlockV1 {
        seal_index_offset,
        seal_index_span,
        sealed_length,
        segment_id,
        segment_generation,
    })
}

fn aligned(x: u64, align: u32) -> bool {
    x.checked_rem(u64::from(align)) == Some(0)
}

/// Cross-checks a sealed segment: the header, the seal block, the decoded seal index and the file length agree,
/// and every entry is a v1 record kind, aligned, non-overlapping and inside `[first_record_offset, sealed_length)`.
pub fn verify_seal(
    h: &SegmentHeaderV1,
    b: &SealBlockV1,
    ix: &SealIndexV1,
    file_len: u64,
) -> Result<(), FormatError> {
    if b.segment_id != h.segment_id || ix.segment_id != h.segment_id {
        // header, seal block and seal index each verified their own CRC or digest, so a disagreement between them
        // was written that way: unsupported, which stops recovery with a report and never reseals (SEAM-04 0.3 §3.19)
        return Err(malformed("seal names another segment_id"));
    }
    if b.segment_generation != h.segment_generation || ix.segment_generation != h.segment_generation
    {
        return Err(malformed("seal names another segment_generation"));
    }
    if b.sealed_length != ix.sealed_length || b.seal_index_offset != b.sealed_length {
        return Err(malformed("sealed_length and seal_index_offset disagree"));
    }
    let align = h.record_alignment;
    let first = first_record_offset(align);
    if b.seal_index_offset < first
        || !aligned(b.seal_index_offset, align)
        || b.seal_index_span == 0
        || !aligned(u64::from(b.seal_index_span), align)
    {
        return Err(malformed("seal index offset or span not aligned"));
    }
    let end = b
        .seal_index_offset
        .checked_add(u64::from(b.seal_index_span))
        .and_then(|x| x.checked_add(u64::try_from(IMAGE_LEN).ok()?))
        .ok_or(FormatError::LengthOverflow("seal end"))?;
    if end != file_len {
        return Err(malformed("seal block does not end the file"));
    }
    // no entry starts below the segment's first record offset (§3.7, 0.9)
    let mut next = first;
    for e in &ix.entries {
        match e.kind {
            1 | 2 => {}
            // S4.12b C0: a kind-3 parity record sits in an ordinary data lane beside the stripe's data members; a build
            // that reads EC_FRAGMENT accepts it in the seal index too (the record itself is decoded by the codec)
            3 if cfg!(feature = "ec-provisional") => {}
            3 | 4 => {
                return Err(FormatError::Unsupported(
                    "EC record kinds are not supported by this reader",
                ));
            }
            5 => return Err(malformed("seal index lists a seal index record")),
            _ => {
                return Err(FormatError::Unsupported(
                    "unknown record_kind in seal index",
                ));
            }
        }
        // SEAM-04 INV-PF-04: entry `flags` (none defined) carries required bits only; the payload is digest-verified
        if e.flags != 0 {
            return Err(FormatError::Unsupported("seal index entry flags set"));
        }
        if zero(&e.record_id) {
            return Err(malformed("seal index entry record_id is zero"));
        }
        if e.offset < next
            || !aligned(e.offset, align)
            || e.span == 0
            || !aligned(u64::from(e.span), align)
        {
            return Err(malformed(
                "seal index entry misaligned, empty or overlapping",
            ));
        }
        next = e
            .offset
            .checked_add(u64::from(e.span))
            .ok_or(FormatError::LengthOverflow("entry end"))?;
    }
    if next > b.sealed_length {
        return Err(malformed("seal index entry beyond sealed_length"));
    }
    Ok(())
}
