//! Record framing v1, SEAM-04 §3.8-§3.10: 192-byte fixed header, 8-byte-aligned TLV area, block checksum table
//! (the prefix), payload, zero padding, 48-byte trailer. Little-endian, field by field (§3.1); pure, no I/O.
//!
//! Representation codes (compression, encryption, chunking) are SEAM-02's `ReprTag` values; PF keeps no copy of that
//! registry (INV-PF-02/03, OD-PF-08): the caller passes a [`ReprRegistry`]. The two `none` codes below are named here
//! only because the §3.10 consistency rules are stated in terms of them.

use crate::crc32c::{crc32c, crc32c_append};
use crate::error::FormatError;

pub const RECORD_MAGIC: [u8; 8] = *b"NVSTXREC";
pub const HEADER_FORMAT_V1: u16 = 1;
pub const FIXED_HEADER_LEN: usize = 192;
pub const TRAILER_MAGIC: [u8; 4] = *b"NVXT";
pub const TRAILER_LEN: usize = 48;
/// `total_header_len ≤ 8192` (§3.8 size bounds).
pub const MAX_TOTAL_HEADER_LEN: usize = 8192;
/// Hard ceiling of `max_record_payload` (default 4 MiB, ≤ 16 MiB per pool; §3.8, §3.22). Bounds a record, never an
/// object (INV-PF-17).
pub const MAX_RECORD_PAYLOAD: u64 = 16 << 20;
/// Where the fixed header carries `record_id` (§3.8: magic 8, header format and fixed length 2 + 2, total length 4,
/// features 4 + 4, kind/representation/chunking/checksum 2 x 4, then tenant, namespace and security domain 16 each).
pub const RECORD_ID_OFFSET: usize = 80;

/// The `record_id` a TORN record prefix still carries (SEAM-04 §3.19 "Torn tail as absent": recovery checks a torn
/// offset against the RecordDirectory before it truncates it): the 16 bytes at [`RECORD_ID_OFFSET`] when `prefix`
/// starts with [`RECORD_MAGIC`], holds them whole and they are not zero. UNVERIFIED (no CRC covers a torn prefix): a
/// lookup key only, never an identity a reader trusts.
#[must_use]
pub fn torn_record_id(prefix: &[u8]) -> Option<[u8; 16]> {
    if prefix.get(..RECORD_MAGIC.len())? != RECORD_MAGIC {
        return None;
    }
    let id: [u8; 16] = prefix
        .get(RECORD_ID_OFFSET..RECORD_ID_OFFSET.checked_add(16)?)?
        .try_into()
        .ok()?;
    (id != [0; 16]).then_some(id)
}
/// At most 32 TLVs per header (§3.8 `RecordHeaderV1`).
pub const MAX_TLVS: usize = 32;
/// PF-local `checksum_code` 1 = `crc32c-blocked` (§3.10).
pub const CHECKSUM_CRC32C_BLOCKED: u16 = 1;

/// SEAM-04 OD-PF-08: SEAM-02 `none` codes, named by the §3.10 consistency rules (SEAM-02 is authoritative).
pub const COMPRESSION_NONE: u16 = 0x0101;
pub const ENCRYPTION_NONE: u16 = 0x0201;

pub const REQ_ENCRYPTED: u32 = 1 << 0;
pub const REQ_COMPRESSED: u32 = 1 << 1;
pub const REQ_EC_FRAGMENT: u32 = 1 << 2;
/// q79 C10 (XO must-fix, 14 November 2026): the record belongs to a chained body, a `CHUNK_LINK` link record or the
/// version 6 `OBJECT_META` carrier ending the chain. A reader that does not know the bit (every build before C10, and
/// any build without `object-meta`) refuses the record as an unknown required feature bit, so a rollback neither
/// replays nor serves part of a chained body.
pub const REQ_CHAINED: u32 = 1 << 3;
pub const REQ_CONFIDENTIAL_PROFILE: u32 = 1 << 31;
pub const OPT_DEDUP_ELIGIBLE: u32 = 1 << 0;

pub const TLV_CRITICAL: u16 = 1 << 0;
pub const TLV_IN_AAD: u16 = 1 << 1;

pub const TLV_PROFILE_CONTEXT: u16 = 0x0001;
pub const TLV_KEY_CONTEXT: u16 = 0x0002;
pub const TLV_AEAD_PARAMS: u16 = 0x0003;
pub const TLV_EC_FRAGMENT: u16 = 0x0004;
pub const TLV_DEDUP_FINGERPRINT: u16 = 0x0005;
pub const TLV_MANIFEST_BINDING: u16 = 0x0006;
pub const TLV_WRAPPED_DEK: u16 = 0x0007;
/// `SEGMENT_BINDING` (critical, not in the AAD, 16 bytes): the `segment_id` of the `RECYCLED` segment the record was
/// written into ([`crate::segment::SEG_REQ_RECYCLED`]). Present exactly on records of a recycled segment, checked by
/// [`crate::segment::SegmentHeaderV1::owns_record`]. Not in the AAD: it names a physical place, like the locator.
pub const TLV_SEGMENT_BINDING: u16 = 0x0009;
/// `EC_ESCROW` (critical, not in the AAD; S4.12b C0, the SEAM-04 owner's q125 ruling 1(a)): the sealed data members'
/// headers a kind-3 parity record carries ([`crate::ec_fragment`]). Read only with `ec-provisional`; without it an
/// unknown critical TLV.
pub const TLV_EC_ESCROW: u16 = 0x000B;

/// `record_kind` (§3.10 PF-local codes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    DataChunk,
    ManifestPage,
    /// Kind 3 (§3.12): an EC parity fragment, read only with `ec-provisional` (S4.12b C0, `StorageFormatVersion` 2).
    EcFragment,
    SegmentSealIndex,
}

impl RecordKind {
    pub fn code(self) -> u16 {
        match self {
            Self::DataChunk => 1,
            Self::ManifestPage => 2,
            Self::EcFragment => 3,
            Self::SegmentSealIndex => 5,
        }
    }

    fn from_code(c: u16) -> Result<Self, FormatError> {
        match c {
            1 => Ok(Self::DataChunk),
            2 => Ok(Self::ManifestPage),
            // S4.12b C0: kind 3 is read by a build that reads EC_FRAGMENT; without it the kind stays unsupported, so a
            // rollback below the format advance refuses the record and never reads parity as data (INV-PF-04)
            3 if cfg!(feature = "ec-provisional") => Ok(Self::EcFragment),
            5 => Ok(Self::SegmentSealIndex),
            // the stripe descriptor record (kind 4) is M2 (§3.12); it lives in metadata (SEAM-03 0x25) here
            3 | 4 => Err(FormatError::Unsupported(
                "EC record kinds are not supported by this reader",
            )),
            _ => Err(FormatError::Unsupported("unknown record_kind")),
        }
    }
}

/// Which representation field a code sits in; the SEAM-02 family is the code's high byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReprField {
    Compression,
    Encryption,
    Chunking,
}

impl ReprField {
    fn family(self) -> u8 {
        match self {
            Self::Compression => 0x01,
            Self::Encryption => 0x02,
            Self::Chunking => 0x03,
        }
    }
}

/// The SEAM-02 representation-code registry as the reader knows it (`nv_stx_types::repr` once it lands).
pub trait ReprRegistry {
    /// Whether `(code, version)` is a known, readable code of `field`'s family.
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool;
}

/// One extension TLV (§3.9). `value` excludes padding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    pub typ: u16,
    pub flags: u16,
    pub value: Vec<u8>,
}

/// The 192-byte fixed header plus its TLVs (§3.8). IDs are SEAM-02 canonical bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordHeaderV1 {
    pub required_features: u32,
    pub optional_features: u32,
    pub kind: RecordKind,
    pub representation_version: u16,
    pub chunking_code: u16,
    pub chunking_version: u16,
    pub checksum_code: u16,
    pub compression_code: u16,
    pub compression_version: u16,
    pub encryption_code: u16,
    pub encryption_version: u16,
    pub tenant: [u8; 16],
    pub namespace: [u8; 16],
    pub security_domain: [u8; 16],
    pub record_id: [u8; 16],
    pub allocation_id: [u8; 16],
    pub allocation_generation: u64,
    pub segment_generation: u64,
    pub logical_length: u64,
    pub stored_length: u64,
    pub check_block_size: u32,
    pub record_sequence: u64,
    pub staging_lease_id: [u8; 16],
    pub tlvs: Vec<Tlv>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DecodeOptions {
    /// Test-only TLVs `0xF000-0xFFFF` are accepted only in fixtures, never on production-qualified pools (§3.9).
    pub allow_test_tlvs: bool,
}

/// A decoded prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPrefix {
    pub header: RecordHeaderV1,
    pub block_crcs: Vec<u32>,
    pub prefix_len: usize,
    pub prefix_crc: u32,
}

/// Evidence of an incomplete write only: a CRC, length or trailer mismatch. Recovery treats the bytes as absent.
pub(crate) fn torn(w: &'static str) -> FormatError {
    FormatError::Torn(w)
}

/// A field rule broken in a structure whose CRC or digest verified: the bytes were written that way, so they are
/// rejected explicitly (`PF_FORMAT_UNSUPPORTED`) and never discarded or truncated (SEAM-04 0.3 §3.8, the principle
/// lane nv-stx ruled on #72).
pub(crate) fn malformed(w: &'static str) -> FormatError {
    FormatError::Unsupported(w)
}

pub(crate) fn zero(id: &[u8; 16]) -> bool {
    id.iter().all(|b| *b == 0)
}

pub(crate) fn pad8(n: usize) -> Result<usize, FormatError> {
    n.checked_add(7)
        .map(|x| x & !7)
        .ok_or(FormatError::LengthOverflow("pad"))
}

/// `n_blocks = ceil(stored_length / check_block_size)`, 0 for an empty payload.
pub fn n_blocks(stored_length: u64, check_block_size: u32) -> Result<u32, FormatError> {
    let b = u64::from(check_block_size);
    let n = stored_length
        .checked_add(b.checked_sub(1).ok_or(torn("check_block_size 0"))?)
        .ok_or(FormatError::LengthOverflow("n_blocks"))?;
    let n = n.checked_div(b).ok_or(torn("check_block_size 0"))?;
    u32::try_from(n).map_err(|_| FormatError::LengthOverflow("n_blocks"))
}

/// CRC32C of each `check_block_size` block of `payload` (last block short).
pub fn block_crcs(payload: &[u8], check_block_size: u32) -> Result<Vec<u32>, FormatError> {
    let mut v = Vec::new();
    block_crcs_into(payload, check_block_size, &mut v)?;
    Ok(v)
}

/// [`block_crcs`] into a caller-owned table: `out` is cleared and refilled, reusing its capacity, so a warm table
/// allocates nothing (D36 WP-D0-15 S4a).
pub fn block_crcs_into(
    payload: &[u8],
    check_block_size: u32,
    out: &mut Vec<u32>,
) -> Result<(), FormatError> {
    let b = usize::try_from(check_block_size).map_err(|_| FormatError::LengthOverflow("block"))?;
    if b == 0 {
        return Err(torn("check_block_size 0"));
    }
    out.clear();
    out.extend(payload.chunks(b).map(crc32c));
    Ok(())
}

// SEAM-04 OD-PF-03: record_alignment 4096 in v1 (recommended default, D20; §3.22 range 512..65536)
pub const DEFAULT_RECORD_ALIGNMENT: u32 = 4096;

/// `span_len = align_up(prefix_len + stored_length + 48, align)`, checked, `≤ 2^32 - 1` (§3.8).
pub fn span_len(prefix_len: u64, stored_length: u64, align: u32) -> Result<u64, FormatError> {
    if !(512..=65536).contains(&align) || !align.is_power_of_two() {
        return Err(FormatError::Unsupported(
            "record_alignment must be a power of two in 512..=65536",
        ));
    }
    let mask = u64::from(align)
        .checked_sub(1)
        .ok_or(FormatError::LengthOverflow("align"))?;
    let raw = prefix_len
        .checked_add(stored_length)
        .and_then(|x| x.checked_add(48))
        .and_then(|x| x.checked_add(mask))
        .ok_or(FormatError::LengthOverflow("span"))?;
    let span = raw & !mask;
    if span > u64::from(u32::MAX) {
        return Err(FormatError::LengthOverflow("span above 2^32 - 1"));
    }
    Ok(span)
}

// No collected Vec: validation runs on every encode and decode, and those paths stay allocation-free (D36 S4a).
fn first(h: &RecordHeaderV1, typ: u16) -> Option<&Tlv> {
    h.tlvs.iter().find(|t| t.typ == typ)
}

fn count(h: &RecordHeaderV1, typ: u16) -> usize {
    h.tlvs.iter().filter(|t| t.typ == typ).count()
}

pub(crate) fn le_u16(b: &[u8], at: usize) -> Result<u16, FormatError> {
    let s = b
        .get(at..at.checked_add(2).ok_or(torn("offset"))?)
        .ok_or(torn("TLV value truncated"))?;
    Ok(u16::from_le_bytes(
        <[u8; 2]>::try_from(s).map_err(|_| torn("TLV value truncated"))?,
    ))
}

pub(crate) fn all_zero(b: &[u8], from: usize, to: usize) -> Result<bool, FormatError> {
    Ok(b.get(from..to)
        .ok_or(torn("TLV value truncated"))?
        .iter()
        .all(|x| *x == 0))
}

/// PROFILE_CONTEXT value rules (§3.9): non-zero profile_id, baseline trust class 1, reserved bytes zero. Shared by
/// record headers and segment headers.
pub(crate) fn check_profile_context(v: &[u8]) -> Result<(), FormatError> {
    // Both callers verified their structure's CRC first (record prefix, segment header image), so every rule broken
    // here was written that way: unsupported, never torn (SEAM-04 0.3 §3.9)
    if v.len() != 40 {
        return Err(malformed("PROFILE_CONTEXT length is not 40"));
    }
    if all_zero(v, 0, 16)? {
        return Err(malformed("PROFILE_CONTEXT profile_id is zero"));
    }
    match le_u16(v, 24)? {
        1 => {}
        2 => {
            return Err(FormatError::ProfileUnsupported(
                "trust_class confidential-namespace in a baseline reader",
            ));
        }
        _ => return Err(malformed("PROFILE_CONTEXT trust_class invalid")),
    }
    if !all_zero(v, 26, 32)? {
        return Err(malformed("PROFILE_CONTEXT reserved bytes set"));
    }
    Ok(())
}

/// AEAD_PARAMS value rules (§3.9): 32 bytes, reserved bytes 28..32 zero. Shared by record headers and the EC escrow.
pub(crate) fn check_aead_params(v: &[u8]) -> Result<(), FormatError> {
    if v.len() != 32 || !all_zero(v, 28, 32)? {
        return Err(malformed("AEAD_PARAMS reserved bytes set"));
    }
    Ok(())
}

/// §3.9 table: every known TLV's flags, size and value rules, and the presence rules of §3.10.
fn check_tlvs(h: &RecordHeaderV1, encrypted: bool, opts: DecodeOptions) -> Result<(), FormatError> {
    if h.tlvs.len() > MAX_TLVS {
        return Err(FormatError::LengthOverflow("more than 32 TLVs"));
    }
    for t in &h.tlvs {
        // SEAM-04 INV-PF-04: undefined TLV flag bits are required bits of a newer writer; on decode this runs only
        // after the prefix CRC verified, so it is never a torn tail (SEAM-04 0.2 §3.9)
        if t.flags & !(TLV_CRITICAL | TLV_IN_AAD) != 0 {
            return Err(FormatError::Unsupported("reserved TLV flag bits set"));
        }
        let critical = t.flags & TLV_CRITICAL != 0;
        let (want_critical, want_aad, len_ok) = match t.typ {
            TLV_PROFILE_CONTEXT => (true, true, t.value.len() == 40),
            TLV_KEY_CONTEXT => (true, true, t.value.len() == 40),
            TLV_AEAD_PARAMS => (true, false, t.value.len() == 32),
            // S4.12b C0: the §3.12 value, checked field by field; without `ec-provisional` an unsupported TLV
            #[cfg(feature = "ec-provisional")]
            TLV_EC_FRAGMENT => (
                true,
                false,
                t.value.len() == crate::ec_fragment::EC_FRAGMENT_LEN,
            ),
            #[cfg(not(feature = "ec-provisional"))]
            TLV_EC_FRAGMENT => {
                return Err(FormatError::Unsupported(
                    "EC_FRAGMENT (M2) is not supported by this reader",
                ));
            }
            // S4.12b C0 (the SEAM-04 owner's q125 ruling 1(a)): the sealed members' escrow on a parity record
            #[cfg(feature = "ec-provisional")]
            TLV_EC_ESCROW => (
                true,
                false,
                t.value.len() >= crate::ec_fragment::ESCROW_HEADER_LEN,
            ),
            TLV_DEDUP_FINGERPRINT => (false, false, (8..=72).contains(&t.value.len())),
            TLV_MANIFEST_BINDING => (true, true, t.value.len() == 32),
            TLV_WRAPPED_DEK => (true, false, t.value.len() >= 32),
            // SEAM-04 INV-PF-18: a recycled segment's binding names one segment, never the zero ID
            TLV_SEGMENT_BINDING => (
                true,
                false,
                t.value.len() == 16 && t.value.iter().any(|b| *b != 0),
            ),
            // option (A) (small-put-parity.md): without the feature this is an unknown critical TLV
            #[cfg(feature = "object-meta")]
            crate::object_meta::TLV_OBJECT_META => (
                true,
                true,
                (1..=crate::object_meta::MAX_OBJECT_META_LEN).contains(&t.value.len()),
            ),
            // q79 C1: a chunked one-sync body's link record; without the feature an unknown critical TLV, so an old
            // reader never reads a link record as plain data
            #[cfg(feature = "object-meta")]
            crate::object_meta::TLV_CHUNK_LINK => (
                true,
                true,
                (crate::object_meta::CHUNK_LINK_FIXED..=crate::object_meta::MAX_CHUNK_LINK_LEN)
                    .contains(&t.value.len()),
            ),
            // S6.21 3f(i) B: an encrypted record's sealed OBJECT_META; critical and NOT in the AAD (its value carries its
            // own AEAD); without the feature an unknown critical TLV, so an older reader refuses it, never ignores it
            #[cfg(feature = "object-meta")]
            crate::object_meta_sealed::TLV_OBJECT_META_SEALED => (
                true,
                false,
                crate::object_meta_sealed::value_len_ok(t.value.len()),
            ),
            0x8000..=0x8FFF if critical => {
                // SEAM-04 INV-PF-26: confidential-layer context is never stripped or ignored by a baseline reader
                return Err(FormatError::ProfileUnsupported(
                    "critical confidential-layer TLV",
                ));
            }
            0xF000..=0xFFFF if !opts.allow_test_tlvs => {
                return Err(FormatError::Unsupported("test-only TLV"));
            }
            _ if critical => return Err(FormatError::Unsupported("unknown critical TLV")),
            _ => continue, // unknown non-critical TLV: ignored (INV-PF-04)
        };
        // SEAM-04 INV-PF-04: the TLV area was located and CRC-verified before these rules, so a known TLV with the
        // wrong flags or value length, or a duplicate, was written that way (SEAM-04 0.3 §3.9)
        if critical != want_critical || (t.flags & TLV_IN_AAD != 0) != want_aad || !len_ok {
            return Err(malformed("known TLV with wrong flags or length"));
        }
        if [
            TLV_PROFILE_CONTEXT,
            TLV_KEY_CONTEXT,
            TLV_AEAD_PARAMS,
            TLV_EC_FRAGMENT,
            TLV_MANIFEST_BINDING,
            TLV_WRAPPED_DEK,
            TLV_SEGMENT_BINDING,
            TLV_EC_ESCROW,
        ]
        .contains(&t.typ)
            && count(h, t.typ) > 1
        {
            return Err(malformed("duplicate TLV"));
        }
    }
    #[cfg(feature = "ec-provisional")]
    check_ec_tlvs(h, encrypted)?;
    // option (A): at most one OBJECT_META, and only on a data record
    #[cfg(feature = "object-meta")]
    if first(h, crate::object_meta::TLV_OBJECT_META).is_some()
        && (count(h, crate::object_meta::TLV_OBJECT_META) > 1 || h.kind != RecordKind::DataChunk)
    {
        return Err(malformed("OBJECT_META duplicated or on a non-data record"));
    }
    // q79 C1: at most one CHUNK_LINK, only on a data record, never beside OBJECT_META (a link record is not an object)
    #[cfg(feature = "object-meta")]
    if first(h, crate::object_meta::TLV_CHUNK_LINK).is_some()
        && (count(h, crate::object_meta::TLV_CHUNK_LINK) > 1
            || h.kind != RecordKind::DataChunk
            || first(h, crate::object_meta::TLV_OBJECT_META).is_some())
    {
        return Err(malformed(
            "CHUNK_LINK duplicated, on a non-data record or beside OBJECT_META",
        ));
    }
    #[cfg(feature = "object-meta")]
    check_sealed_meta(h, encrypted)?;
    // PROFILE_CONTEXT: every record (OD-PF-11 default)
    let pc = first(h, TLV_PROFILE_CONTEXT).ok_or(malformed("PROFILE_CONTEXT missing"))?;
    check_profile_context(&pc.value)?;
    // SEAM-04 INV-PF-05: key and envelope TLVs exactly when the record is encrypted (flag consistency: INV-PF-25)
    for typ in [TLV_KEY_CONTEXT, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK] {
        if first(h, typ).is_none() == encrypted {
            // a flag/code consistency rule on a CRC-valid prefix: unsupported, never torn (review on #72 item 3)
            return Err(malformed(
                "key/envelope TLVs present without encryption, or missing with it",
            ));
        }
    }
    if let Some(a) = first(h, TLV_AEAD_PARAMS) {
        check_aead_params(&a.value)?;
    }
    let mb = first(h, TLV_MANIFEST_BINDING);
    if mb.is_none() == (h.kind == RecordKind::ManifestPage) {
        return Err(malformed(
            "MANIFEST_BINDING present exactly for manifest-page records",
        ));
    }
    if let Some(m) = mb
        && (all_zero(&m.value, 0, 16)?
            || !all_zero(&m.value, 20, 24)?
            || !all_zero(&m.value, 25, 32)?)
    {
        return Err(malformed(
            "MANIFEST_BINDING manifest_id zero or reserved bytes set",
        ));
    }
    Ok(())
}

/// S6.21 3f(i) B (the SEAM-05 owner's condition B(1), 23 November 2026): `OBJECT_META_SEALED` is the only meta form of an
/// encrypted record. The sealed TLV sits at most once, on an encrypted `DataChunk` record only (KEY_CONTEXT,
/// AEAD_PARAMS and WRAPPED_DEK all present), never beside a plain `OBJECT_META` or a `CHUNK_LINK`; and a plain
/// `OBJECT_META`, which IN_AAD only authenticates, never sits on an encrypted record, where it would be plaintext on disk.
#[cfg(feature = "object-meta")]
fn check_sealed_meta(h: &RecordHeaderV1, encrypted: bool) -> Result<(), FormatError> {
    use crate::object_meta::{TLV_CHUNK_LINK, TLV_OBJECT_META};
    use crate::object_meta_sealed::TLV_OBJECT_META_SEALED;
    let plain = first(h, TLV_OBJECT_META).is_some();
    // SEAM-04 INV-PF-05: an encrypted record's metadata is sealed, never a plaintext OBJECT_META beside its ciphertext
    if encrypted && plain {
        return Err(malformed("plain OBJECT_META on an encrypted record"));
    }
    if first(h, TLV_OBJECT_META_SEALED).is_none() {
        return Ok(());
    }
    if count(h, TLV_OBJECT_META_SEALED) > 1 || h.kind != RecordKind::DataChunk {
        return Err(malformed(
            "OBJECT_META_SEALED duplicated or on a non-data record",
        ));
    }
    // SEAM-04 INV-PF-25: the sealed form needs the record's envelope (its K_meta derives from the record's DEK)
    if !encrypted
        || [TLV_KEY_CONTEXT, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK]
            .iter()
            .any(|t| first(h, *t).is_none())
    {
        return Err(malformed(
            "OBJECT_META_SEALED on a record that is not encrypted",
        ));
    }
    if plain || first(h, TLV_CHUNK_LINK).is_some() {
        return Err(malformed(
            "OBJECT_META_SEALED beside OBJECT_META or CHUNK_LINK",
        ));
    }
    Ok(())
}

/// S4.12b C0 (§3.12; the SEAM-04 owner's q125 and format-advance rulings, 15 November 2026): a kind-3 record is a raw,
/// uncompressed parity fragment with exactly one `EC_FRAGMENT`, whose payload is one whole fragment; `EC_FRAGMENT` sits
/// on kind 3 only; `EC_ESCROW` sits on kind 3 only and escrows exactly the stripe's `k` data members.
#[cfg(feature = "ec-provisional")]
fn check_ec_tlvs(h: &RecordHeaderV1, encrypted: bool) -> Result<(), FormatError> {
    let ec = first(h, TLV_EC_FRAGMENT);
    let escrow = first(h, TLV_EC_ESCROW);
    if ec.is_some() != (h.kind == RecordKind::EcFragment) {
        return Err(malformed("EC_FRAGMENT present exactly on kind-3 records"));
    }
    let Some(ec) = ec else {
        if escrow.is_some() {
            return Err(malformed("EC_ESCROW on a record that is not kind 3"));
        }
        return Ok(());
    };
    // SEAM-04 INV-PF-05: parity is computed over the members' ciphertext and needs no key, so it is raw and plain
    if encrypted || h.compression_code != COMPRESSION_NONE {
        return Err(malformed("kind-3 parity is not raw and uncompressed"));
    }
    let frag = crate::ec_fragment::EcFragment::decode(&ec.value)?;
    if h.stored_length != frag.fragment_length || h.logical_length != frag.fragment_length {
        return Err(malformed("kind-3 parity length is not its fragment_length"));
    }
    if let Some(e) = escrow
        && crate::ec_fragment::decode_escrow(&e.value)?.len() != usize::from(frag.k)
    {
        return Err(malformed("EC_ESCROW member count is not k"));
    }
    Ok(())
}

/// Every §3.8/§3.10 rule a complete record header must satisfy. Shared by encode and decode so a writer can never
/// produce bytes the reader rejects.
fn validate(
    h: &RecordHeaderV1,
    reg: &dyn ReprRegistry,
    opts: DecodeOptions,
) -> Result<(), FormatError> {
    // On decode every rule below runs only after the prefix CRC verified, so a broken rule was written that way and
    // is PF_FORMAT_UNSUPPORTED, never torn: recovery must not truncate it (SEAM-04 0.2 §3.8, review on #72)
    let req = h.required_features;
    if req & REQ_CONFIDENTIAL_PROFILE != 0 {
        if h.encryption_code == ENCRYPTION_NONE {
            // a raw record cannot become confidential by a flag ([ARCH] MVP §4 L339)
            return Err(FormatError::Unsupported(
                "CONFIDENTIAL_PROFILE on an unencrypted record",
            ));
        }
        return Err(FormatError::ProfileUnsupported("CONFIDENTIAL_PROFILE"));
    }
    // q79 C10: REQ_CHAINED is known only with `object-meta`, the feature that reads the chained TLVs
    let known = REQ_ENCRYPTED
        | REQ_COMPRESSED
        | REQ_EC_FRAGMENT
        | if cfg!(feature = "object-meta") {
            REQ_CHAINED
        } else {
            0
        };
    if req & !known != 0 {
        return Err(FormatError::Unsupported("unknown required feature bit"));
    }
    // SEAM-04 INV-PF-25: the CHAINED bit and the record's TLVs agree, or the record is refused (q79 C10)
    #[cfg(feature = "object-meta")]
    if (req & REQ_CHAINED != 0) != crate::object_meta::chained_tlvs(&h.tlvs) {
        return Err(FormatError::Unsupported(
            "CHAINED bit disagrees with the record's TLVs",
        ));
    }
    // SEAM-04 INV-PF-25: the EC_FRAGMENT bit is set exactly on a kind-3 record (S4.12b C0)
    #[cfg(feature = "ec-provisional")]
    if (req & REQ_EC_FRAGMENT != 0) != (h.kind == RecordKind::EcFragment) {
        return Err(FormatError::Unsupported(
            "EC_FRAGMENT bit disagrees with record_kind",
        ));
    }
    #[cfg(not(feature = "ec-provisional"))]
    if req & REQ_EC_FRAGMENT != 0 {
        return Err(FormatError::Unsupported(
            "EC_FRAGMENT (M2) is not supported by this reader",
        ));
    }
    if h.checksum_code != CHECKSUM_CRC32C_BLOCKED {
        return Err(FormatError::Unsupported("unknown checksum_code"));
    }
    for (field, code, version) in [
        (
            ReprField::Compression,
            h.compression_code,
            h.compression_version,
        ),
        (
            ReprField::Encryption,
            h.encryption_code,
            h.encryption_version,
        ),
        (ReprField::Chunking, h.chunking_code, h.chunking_version),
    ] {
        // SEAM-04 INV-PF-02 OD-PF-08: code 0 or a code from another SEAM-02 family is rejected, never read as none
        let [family, _] = code.to_be_bytes();
        if code & 0x00FF == 0 || family != field.family() || !reg.accepts(field, code, version) {
            return Err(FormatError::Unsupported(
                "representation code not readable in this field",
            ));
        }
    }
    let encrypted = h.encryption_code != ENCRYPTION_NONE;
    // SEAM-04 INV-PF-25: flags and codes agree, or the record is rejected (a CRC-valid disagreement is unsupported)
    if (req & REQ_ENCRYPTED != 0) != encrypted {
        return Err(FormatError::Unsupported(
            "ENCRYPTED bit disagrees with encryption_code",
        ));
    }
    if (req & REQ_COMPRESSED != 0) != (h.compression_code != COMPRESSION_NONE) {
        return Err(FormatError::Unsupported(
            "COMPRESSED bit disagrees with compression_code",
        ));
    }
    for id in [
        &h.tenant,
        &h.namespace,
        &h.security_domain,
        &h.record_id,
        &h.allocation_id,
        &h.staging_lease_id,
    ] {
        // SEAM-04 INV-PF-34: no writer of any version issues a zero ID, so a CRC-valid zero is a writer defect,
        // reported and never truncated (truncation could take valid records after it)
        if zero(id) {
            return Err(FormatError::Unsupported("all-zero identity field"));
        }
    }
    if h.stored_length > MAX_RECORD_PAYLOAD {
        return Err(FormatError::LengthOverflow(
            "stored_length above max_record_payload",
        ));
    }
    // the CRC covered a block table sized from this value, so the layout is self-consistent and the value deliberate
    if !(4096..=1 << 20).contains(&h.check_block_size) {
        return Err(FormatError::Unsupported(
            "check_block_size outside 4 KiB..1 MiB",
        ));
    }
    check_tlvs(h, encrypted, opts)
}

fn tlv_area_len(tlvs: &[Tlv]) -> Result<usize, FormatError> {
    tlvs.iter().try_fold(0usize, |acc, t| {
        pad8(t.value.len()).and_then(|v| {
            acc.checked_add(8)
                .and_then(|x| x.checked_add(v))
                .ok_or(FormatError::LengthOverflow("TLV area"))
        })
    })
}

/// Encodes the prefix (fixed header, TLVs, block table) and returns it with its `prefix_crc32c`.
pub fn encode_record_prefix(
    h: &RecordHeaderV1,
    block_crcs: &[u32],
    reg: &dyn ReprRegistry,
) -> Result<(Vec<u8>, u32), FormatError> {
    let mut v = Vec::new();
    let crc = encode_record_prefix_into(h, block_crcs, reg, &mut v)?;
    Ok((v, crc))
}

/// [`encode_record_prefix`] into a caller-owned buffer: `out` is cleared and refilled, reusing its capacity, so a warm
/// buffer allocates nothing (D36 WP-D0-15 S4a). Returns the `prefix_crc32c`; the bytes are those of
/// `encode_record_prefix`.
pub fn encode_record_prefix_into(
    h: &RecordHeaderV1,
    block_crcs: &[u32],
    reg: &dyn ReprRegistry,
    out: &mut Vec<u8>,
) -> Result<u32, FormatError> {
    validate(h, reg, DecodeOptions::default())?;
    let n = n_blocks(h.stored_length, h.check_block_size)?;
    if usize::try_from(n).ok() != Some(block_crcs.len()) {
        return Err(torn("block table length differs from n_blocks"));
    }
    let total_header = total_header_len(h)?;
    let v = out;
    v.clear();
    v.reserve(
        total_header
            .saturating_add(block_crcs.len().saturating_mul(4))
            .saturating_add(8),
    );
    push_header(h, total_header, v)?;
    for c in block_crcs {
        v.extend_from_slice(&c.to_le_bytes());
    }
    v.resize(pad8(v.len())?, 0);
    let crc = crc32c(v);
    v.get_mut(184..188)
        .ok_or(torn("prefix"))?
        .copy_from_slice(&crc.to_le_bytes());
    Ok(crc)
}

/// `total_header_len` of `h`: the fixed header and its TLV area, at most [`MAX_TOTAL_HEADER_LEN`].
fn total_header_len(h: &RecordHeaderV1) -> Result<usize, FormatError> {
    let total_header = FIXED_HEADER_LEN
        .checked_add(tlv_area_len(&h.tlvs)?)
        .ok_or(FormatError::LengthOverflow("header"))?;
    if total_header > MAX_TOTAL_HEADER_LEN {
        return Err(FormatError::LengthOverflow("total_header_len above 8192"));
    }
    Ok(total_header)
}

/// Appends `h`'s fixed header (its `prefix_crc32c` zero) and TLV area, `total_header` bytes, to `v`.
fn push_header(
    h: &RecordHeaderV1,
    total_header: usize,
    v: &mut Vec<u8>,
) -> Result<(), FormatError> {
    let total_u32 =
        u32::try_from(total_header).map_err(|_| FormatError::LengthOverflow("header"))?;
    v.extend_from_slice(&RECORD_MAGIC);
    v.extend_from_slice(&HEADER_FORMAT_V1.to_le_bytes());
    v.extend_from_slice(&192u16.to_le_bytes());
    v.extend_from_slice(&total_u32.to_le_bytes());
    v.extend_from_slice(&h.required_features.to_le_bytes());
    v.extend_from_slice(&h.optional_features.to_le_bytes());
    v.extend_from_slice(&h.kind.code().to_le_bytes());
    v.extend_from_slice(&h.representation_version.to_le_bytes());
    v.extend_from_slice(&h.chunking_code.to_le_bytes());
    v.extend_from_slice(&h.checksum_code.to_le_bytes());
    for id in [
        &h.tenant,
        &h.namespace,
        &h.security_domain,
        &h.record_id,
        &h.allocation_id,
    ] {
        v.extend_from_slice(id);
    }
    for x in [
        h.allocation_generation,
        h.segment_generation,
        h.logical_length,
        h.stored_length,
    ] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    for x in [
        h.compression_code,
        h.compression_version,
        h.encryption_code,
        h.encryption_version,
    ] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&h.check_block_size.to_le_bytes());
    v.extend_from_slice(&h.chunking_version.to_le_bytes());
    v.extend_from_slice(&[0, 0]); // reserved u16 @158
    v.extend_from_slice(&h.record_sequence.to_le_bytes());
    v.extend_from_slice(&h.staging_lease_id);
    v.extend_from_slice(&[0; 4]); // prefix_crc32c @184, zero while computing
    v.extend_from_slice(&[0; 4]); // reserved u32 @188
    for t in &h.tlvs {
        let len = u32::try_from(t.value.len()).map_err(|_| FormatError::LengthOverflow("TLV"))?;
        v.extend_from_slice(&t.typ.to_le_bytes());
        v.extend_from_slice(&t.flags.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&t.value);
        v.resize(pad8(v.len())?, 0);
    }
    Ok(())
}

/// The fields relocation rewrites (§3.18): a record image carries them zero.
fn zero_physical(h: &mut RecordHeaderV1) {
    h.allocation_id = [0; 16];
    h.allocation_generation = 0;
    h.segment_generation = 0;
    h.record_sequence = 0;
    h.staging_lease_id = [0; 16];
}

/// The TLVs whose value relocation or segment recycling may change (§3.18), which [`record_image_v1`] leaves out:
/// `SEGMENT_BINDING` names the recycled segment the copy was written into, and relocation may replace `WRAPPED_DEK`
/// with the superseding envelope (INV-PF-19). Every other TLV is identical in every copy of a record.
pub const RELOCATION_VARIANT_TLVS: [u16; 2] = [TLV_SEGMENT_BINDING, TLV_WRAPPED_DEK];

/// S4.18 T2-1e (the SEAM-04 owner's ruling (b) of 17 November 2026): `record_image_v1`, the bytes a backup copies for
/// one stored record (SEAM-24 kind 6 DataRecord): the record's fixed header with `allocation_id`,
/// `allocation_generation`, `segment_generation`, `record_sequence` and `staging_lease_id` zero (and `prefix_crc32c`
/// zero, as while it is computed), its TLV area as stored less the [`RELOCATION_VARIANT_TLVS`] (amended ruling of 17
/// November 2026), then the stored payload, never decoded. `h` and `payload` are a record the store has read and
/// verified (§3.17); the image is pure bytes, no I/O, and its SHA-256 is the record's backup digest. Two copies of one
/// record (relocated, rewrapped, or written into a recycled segment, or not) give one image; another record ID,
/// representation, length, kept TLV or payload byte gives another.
///
/// # Errors
/// `LengthOverflow` for a payload that is not `h.stored_length` long or a header area over 8192 bytes.
pub fn record_image_v1(h: &RecordHeaderV1, payload: &[u8]) -> Result<Vec<u8>, FormatError> {
    // SEAM-04 INV-PF-19: relocation changes only physical fields, so the image leaves every one of them out
    if u64::try_from(payload.len()).ok() != Some(h.stored_length) {
        return Err(FormatError::LengthOverflow(
            "payload length is not stored_length",
        ));
    }
    let mut z = h.clone();
    zero_physical(&mut z);
    // SEAM-04 INV-PF-20: a TLV relocation or segment recycling may rewrite is no part of the record's backup identity
    z.tlvs.retain(|t| !RELOCATION_VARIANT_TLVS.contains(&t.typ));
    let total_header = total_header_len(&z)?;
    let mut v = Vec::with_capacity(total_header.saturating_add(payload.len()));
    push_header(&z, total_header, &mut v)?;
    v.extend_from_slice(payload);
    Ok(v)
}

/// S4.18 T2-1e-2 (the SEAM-04 owner's ruling of 17 November 2026, envelope option (D)): the record's envelope, the one
/// TLV value a backup carries beside its [`record_image_v1`]: the `WRAPPED_DEK` value of an encrypted record, `None`
/// for a record whose `encryption_code` is `none`. Pure; the value is copied by the caller verbatim, never decoded here.
///
/// # Errors
/// `Unsupported` for an encrypted header without exactly one `WRAPPED_DEK`, or an unencrypted one with any.
pub fn record_envelope_v1(h: &RecordHeaderV1) -> Result<Option<&[u8]>, FormatError> {
    let encrypted = h.encryption_code != ENCRYPTION_NONE;
    // SEAM-04 INV-PF-25: the envelope exists exactly when the record says encrypted, once, never guessed
    match (encrypted, count(h, TLV_WRAPPED_DEK)) {
        (true, 1) => Ok(first(h, TLV_WRAPPED_DEK).map(|t| t.value.as_slice())),
        (false, 0) => Ok(None),
        _ => Err(malformed(
            "WRAPPED_DEK missing, duplicated or on an unencrypted record",
        )),
    }
}

/// S4.18 T2-1e-2 (the SEAM-04 owner's ruling of 17 November 2026): the inverse of [`record_image_v1`] and
/// [`record_envelope_v1`]. From a record's image and its envelope it rebuilds the record's header, its physical
/// fields zero (the restoring writer sets them, and its encoder validates the whole header), with `WRAPPED_DEK`
/// (`CRITICAL`, never `IN_AAD`) re-inserted at the position the canonical TLV order gives it: before the first TLV of a
/// higher type (ascending TLV type, §3.9). Returns the header and the payload, a slice of `image`. The rebuilt header
/// has the original's AAD (§3.11) and IN_AAD TLVs, so the stored ciphertext opens unchanged.
///
/// # Errors
/// `Unsupported` for an image that is not one [`record_image_v1`] writes (magic, versions, a non-zero physical field,
/// `prefix_crc32c` or reserved field, non-zero padding, a relocation-variant TLV, an envelope given for an
/// unencrypted record or missing for an encrypted one, a TLV rule of §3.9); `LengthOverflow` or `Torn` for an image
/// whose lengths do not add up.
pub fn record_from_image_v1<'a>(
    image: &'a [u8],
    env: Option<&[u8]>,
) -> Result<(RecordHeaderV1, &'a [u8]), FormatError> {
    let mut c = Cur { b: image, at: 0 };
    if c.arr::<8>()? != RECORD_MAGIC {
        return Err(malformed("image magic"));
    }
    if c.u16()? != HEADER_FORMAT_V1 || c.u16()? != 192 {
        return Err(malformed("image header version"));
    }
    let total_header =
        usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("header"))?;
    if !(FIXED_HEADER_LEN..=MAX_TOTAL_HEADER_LEN).contains(&total_header) || total_header % 8 != 0 {
        return Err(malformed("image total_header_len"));
    }
    let required_features = c.u32()?;
    let optional_features = c.u32()?;
    let kind = RecordKind::from_code(c.u16()?)?;
    let representation_version = c.u16()?;
    let chunking_code = c.u16()?;
    let checksum_code = c.u16()?;
    let tenant = c.arr::<16>()?;
    let namespace = c.arr::<16>()?;
    let security_domain = c.arr::<16>()?;
    let record_id = c.arr::<16>()?;
    let allocation_id = c.arr::<16>()?;
    let allocation_generation = c.u64()?;
    let segment_generation = c.u64()?;
    let logical_length = c.u64()?;
    let stored_length = c.u64()?;
    let compression_code = c.u16()?;
    let compression_version = c.u16()?;
    let encryption_code = c.u16()?;
    let encryption_version = c.u16()?;
    let check_block_size = c.u32()?;
    let chunking_version = c.u16()?;
    let reserved_158 = c.u16()?;
    let record_sequence = c.u64()?;
    let staging_lease_id = c.arr::<16>()?;
    let prefix_crc = c.u32()?;
    let reserved_188 = c.u32()?;
    // SEAM-04 INV-PF-19: an image carries no physical field, CRC or reserved bit; one that does is not an image
    if !zero(&allocation_id)
        || allocation_generation != 0
        || segment_generation != 0
        || record_sequence != 0
        || !zero(&staging_lease_id)
        || prefix_crc != 0
        || reserved_158 != 0
        || reserved_188 != 0
    {
        return Err(malformed("image physical, CRC or reserved field set"));
    }
    let mut tlvs = Vec::new();
    while c.at < total_header {
        let typ = c.u16()?;
        let flags = c.u16()?;
        let len = usize::try_from(c.u32()?).map_err(|_| torn("TLV length"))?;
        if len > total_header.saturating_sub(c.at) {
            return Err(torn("TLV area overruns total_header_len"));
        }
        let value = c.take(len)?.to_vec();
        let pad = c.take(pad8(len)?.checked_sub(len).ok_or(torn("pad"))?)?;
        if pad.iter().any(|b| *b != 0) {
            return Err(malformed("non-zero TLV padding"));
        }
        // SEAM-04 INV-PF-20: an image never holds a TLV relocation rewrites; the envelope travels beside it
        if RELOCATION_VARIANT_TLVS.contains(&typ) {
            return Err(malformed("relocation-variant TLV in an image"));
        }
        tlvs.push(Tlv { typ, flags, value });
    }
    if c.at != total_header {
        return Err(torn("TLV area overruns total_header_len"));
    }
    let payload = image.get(total_header..).ok_or(torn("image truncated"))?;
    if u64::try_from(payload.len()).ok() != Some(stored_length) {
        return Err(FormatError::LengthOverflow(
            "image payload is not stored_length",
        ));
    }
    let encrypted = encryption_code != ENCRYPTION_NONE;
    match (encrypted, env) {
        (true, Some(v)) => {
            // SEAM-04 INV-PF-19: the canonical position is ascending TLV type (§3.9, the owner's ruling of 17 November)
            let at = tlvs
                .iter()
                .position(|t| t.typ > TLV_WRAPPED_DEK)
                .unwrap_or(tlvs.len());
            tlvs.insert(
                at,
                Tlv {
                    typ: TLV_WRAPPED_DEK,
                    flags: TLV_CRITICAL,
                    value: v.to_vec(),
                },
            );
        }
        (false, None) => {}
        // SEAM-04 INV-PF-05: an unencrypted record takes no envelope, and an encrypted one is never rebuilt without
        _ => {
            return Err(malformed(
                "envelope given for an unencrypted record or missing for an encrypted one",
            ));
        }
    }
    let header = RecordHeaderV1 {
        required_features,
        optional_features,
        kind,
        representation_version,
        chunking_code,
        chunking_version,
        checksum_code,
        compression_code,
        compression_version,
        encryption_code,
        encryption_version,
        tenant,
        namespace,
        security_domain,
        record_id,
        allocation_id,
        allocation_generation,
        segment_generation,
        logical_length,
        stored_length,
        check_block_size,
        record_sequence,
        staging_lease_id,
        tlvs,
    };
    check_tlvs(&header, encrypted, DecodeOptions::default())?;
    Ok((header, payload))
}

/// The label every record AAD starts with (SEAM-04 §3.11).
pub const AAD_LABEL: [u8; 12] = *b"NVSTX-AAD-v1";
/// The AAD's fixed part: the label and the twelve fields before the IN_AAD TLVs (SEAM-04 §3.11).
pub const AAD_FIXED_LEN: usize = 110;

/// The canonical associated data of an encrypted record (SEAM-04 §3.11), from its header, into `out` (cleared and
/// refilled, so a warm buffer allocates nothing): the label, `header_format_version`, `representation_version`,
/// `record_kind`, the tenant, namespace, security domain and record IDs, `logical_length`, `stored_length`, the six
/// representation codes and versions, then `type u16 ‖ length u32 ‖ value` of every TLV with IN_AAD, in header order.
/// The physical fields (allocation, segment generation, record sequence, staging lease) and every TLV without IN_AAD
/// (AEAD_PARAMS, WRAPPED_DEK, SEGMENT_BINDING) are left out, so relocation and same-profile rewrap keep the
/// ciphertext. The writer builds it from the header it is about to write and the reader from the header it decoded,
/// so both sides compute it with this one function. Pure: no key, nonce or payload byte is read.
///
/// # Errors
/// `LengthOverflow` for a TLV value longer than `u32::MAX`.
pub fn record_aad_into(h: &RecordHeaderV1, out: &mut Vec<u8>) -> Result<(), FormatError> {
    // SEAM-04 INV-PF-19: physical fields and WRAPPED_DEK stay out of the AAD; record identity and lengths are in it
    out.clear();
    out.extend_from_slice(&AAD_LABEL);
    for x in [HEADER_FORMAT_V1, h.representation_version, h.kind.code()] {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for id in [&h.tenant, &h.namespace, &h.security_domain, &h.record_id] {
        out.extend_from_slice(id);
    }
    out.extend_from_slice(&h.logical_length.to_le_bytes());
    out.extend_from_slice(&h.stored_length.to_le_bytes());
    for x in [
        h.chunking_code,
        h.chunking_version,
        h.compression_code,
        h.compression_version,
        h.encryption_code,
        h.encryption_version,
    ] {
        out.extend_from_slice(&x.to_le_bytes());
    }
    for t in h.tlvs.iter().filter(|t| t.flags & TLV_IN_AAD != 0) {
        let len = u32::try_from(t.value.len()).map_err(|_| FormatError::LengthOverflow("TLV"))?;
        out.extend_from_slice(&t.typ.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&t.value);
    }
    Ok(())
}

pub(crate) struct Cur<'a> {
    pub(crate) b: &'a [u8],
    pub(crate) at: usize,
}

impl<'a> Cur<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(FormatError::LengthOverflow("offset"))?;
        let s = self.b.get(self.at..end).ok_or(torn("prefix truncated"))?;
        self.at = end;
        Ok(s)
    }
    pub(crate) fn arr<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| torn("prefix truncated"))
    }
    pub(crate) fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
}

/// Decodes and fully checks a record prefix starting at `buf[0]` (CT-PF-01, CT-PF-04, CT-PF-12 unit half).
pub fn decode_record_prefix(
    buf: &[u8],
    reg: &dyn ReprRegistry,
    opts: DecodeOptions,
) -> Result<DecodedPrefix, FormatError> {
    decode_with(buf, reg, opts, Vec::new(), Vec::new())
}

/// [`decode_record_prefix`] reusing the TLV and block-table buffers of the prefix previously decoded into `scratch`
/// (D36 WP-D0-15 S4a): once warm, a prefix with the same TLV count and value capacities decodes without allocating.
/// The checks and the result are those of `decode_record_prefix`. On error `scratch` is left empty.
pub fn decode_record_prefix_into<'s>(
    buf: &[u8],
    reg: &dyn ReprRegistry,
    opts: DecodeOptions,
    scratch: &'s mut Option<DecodedPrefix>,
) -> Result<&'s DecodedPrefix, FormatError> {
    let (tlvs, crcs) = match scratch.take() {
        Some(d) => (d.header.tlvs, d.block_crcs),
        None => (Vec::new(), Vec::new()),
    };
    let d = decode_with(buf, reg, opts, tlvs, crcs)?;
    Ok(scratch.insert(d))
}

fn decode_with(
    buf: &[u8],
    reg: &dyn ReprRegistry,
    opts: DecodeOptions,
    mut tlvs: Vec<Tlv>,
    mut block_crcs: Vec<u32>,
) -> Result<DecodedPrefix, FormatError> {
    let mut c = Cur { b: buf, at: 0 };
    if c.arr::<8>()? != RECORD_MAGIC {
        return Err(torn("bad record magic"));
    }
    if c.u16()? != HEADER_FORMAT_V1 {
        return Err(FormatError::Unsupported("unknown header_format_version"));
    }
    if c.u16()? != 192 {
        return Err(FormatError::Unsupported("unknown fixed_header_len"));
    }
    let total_header =
        usize::try_from(c.u32()?).map_err(|_| FormatError::LengthOverflow("header"))?;
    if !(FIXED_HEADER_LEN..=MAX_TOTAL_HEADER_LEN).contains(&total_header) || total_header % 8 != 0 {
        return Err(torn(
            "total_header_len out of bounds or not a multiple of 8",
        ));
    }
    let required_features = c.u32()?;
    let optional_features = c.u32()?;
    // interpreted only after the prefix CRC verifies (below)
    let kind_code = c.u16()?;
    let representation_version = c.u16()?;
    let chunking_code = c.u16()?;
    let checksum_code = c.u16()?;
    let tenant = c.arr::<16>()?;
    let namespace = c.arr::<16>()?;
    let security_domain = c.arr::<16>()?;
    let record_id = c.arr::<16>()?;
    let allocation_id = c.arr::<16>()?;
    let allocation_generation = c.u64()?;
    let segment_generation = c.u64()?;
    let logical_length = c.u64()?;
    let stored_length = c.u64()?;
    let compression_code = c.u16()?;
    let compression_version = c.u16()?;
    let encryption_code = c.u16()?;
    let encryption_version = c.u16()?;
    let check_block_size = c.u32()?;
    let chunking_version = c.u16()?;
    // reserved fields are read raw and checked after the CRC (below)
    let reserved_158 = c.u16()?;
    let record_sequence = c.u64()?;
    let staging_lease_id = c.arr::<16>()?;
    let prefix_crc = c.u32()?;
    let reserved_188 = c.u32()?;
    let mut used: usize = 0;
    let mut nonzero_tlv_pad = false;
    // No TLV-count exit here: before the CRC a count is not evidence of anything, and a garbage tail must reach the
    // CRC check (treated as absent) rather than stall recovery on a length error. The walk is bounded by
    // total_header_len ≤ 8192 (at most 1000 TLV headers); the 32-TLV rule runs after the CRC in `check_tlvs`
    // (PF_LENGTH_OVERFLOW). SEAM-04 0.2 §3.8, review on #72 item 4
    while c.at < total_header {
        let typ = c.u16()?;
        let flags = c.u16()?;
        let len = usize::try_from(c.u32()?).map_err(|_| torn("TLV length not locatable"))?;
        // a TLV running past total_header_len is length evidence (torn); checked before the copy, so a garbage
        // length never allocates more than the 8 KiB header bound
        if len > total_header.saturating_sub(c.at) {
            return Err(torn("TLV area overruns total_header_len"));
        }
        let value = c.take(len)?;
        let padded = pad8(len)?;
        let pad = c.take(padded.checked_sub(len).ok_or(torn("pad"))?)?;
        nonzero_tlv_pad |= pad.iter().any(|b| *b != 0);
        // reuse the scratch entry's value buffer when there is one (no allocation once warm)
        if let Some(t) = tlvs.get_mut(used) {
            t.typ = typ;
            t.flags = flags;
            t.value.clear();
            t.value.extend_from_slice(value);
        } else {
            tlvs.push(Tlv {
                typ,
                flags,
                value: value.to_vec(),
            });
        }
        used = used.checked_add(1).ok_or(torn("TLV count"))?;
    }
    tlvs.truncate(used);
    if c.at != total_header {
        return Err(torn("TLV area overruns total_header_len"));
    }
    // n_blocks locates the end of the CRC'd span: before the CRC an overflow means the span cannot be located, which
    // is length evidence of an incomplete write (torn), never a length error that would stall recovery (review on
    // #72 item 4). check_block_size 0 is already torn inside n_blocks
    let n = n_blocks(stored_length, check_block_size).map_err(|e| match e {
        FormatError::LengthOverflow(_) => torn("n_blocks overflows: span not locatable"),
        e => e,
    })?;
    let n = usize::try_from(n).map_err(|_| torn("n_blocks overflows: span not locatable"))?;
    block_crcs.clear();
    block_crcs.reserve(n.min(4096));
    for _ in 0..n {
        block_crcs.push(c.u32()?);
    }
    let table_end = pad8(c.at)?;
    let pad_len = table_end.checked_sub(c.at).ok_or(torn("pad"))?;
    let nonzero_table_pad = c.take(pad_len)?.iter().any(|b| *b != 0);
    let prefix = buf.get(..table_end).ok_or(torn("prefix truncated"))?;
    // the CRC covers the prefix with its own field (184..188) taken as zero, computed across the three slices so no
    // zeroed copy is made
    let crc = crc32c_append(
        crc32c_append(crc32c(prefix.get(..184).ok_or(torn("prefix"))?), &[0; 4]),
        prefix.get(188..).ok_or(torn("prefix"))?,
    );
    // SEAM-04 INV-PF-13: a torn or corrupt prefix is detected by its CRC and never returned as a record. The CRC is
    // checked before any field rule (SEAM-04 0.2 §3.8), so a rule broken below was written on purpose and is
    // malformed (PF_FORMAT_UNSUPPORTED), while an incomplete write stays a checksum or length failure
    if crc != prefix_crc {
        return Err(FormatError::ChecksumMismatch("prefix_crc32c"));
    }
    if reserved_158 != 0 {
        return Err(FormatError::Unsupported("reserved u16 at 158 set"));
    }
    if reserved_188 != 0 {
        return Err(FormatError::Unsupported("reserved u32 at 188 set"));
    }
    if nonzero_tlv_pad {
        return Err(FormatError::Unsupported("non-zero TLV padding"));
    }
    if nonzero_table_pad {
        return Err(FormatError::Unsupported("non-zero block-table padding"));
    }
    let kind = RecordKind::from_code(kind_code)?;
    let header = RecordHeaderV1 {
        required_features,
        optional_features,
        kind,
        representation_version,
        chunking_code,
        chunking_version,
        checksum_code,
        compression_code,
        compression_version,
        encryption_code,
        encryption_version,
        tenant,
        namespace,
        security_domain,
        record_id,
        allocation_id,
        allocation_generation,
        segment_generation,
        logical_length,
        stored_length,
        check_block_size,
        record_sequence,
        staging_lease_id,
        tlvs,
    };
    validate(&header, reg, opts)?;
    Ok(DecodedPrefix {
        header,
        block_crcs,
        prefix_len: table_end,
        prefix_crc,
    })
}

/// The 48-byte trailer (§3.8).
pub fn encode_trailer(
    h: &RecordHeaderV1,
    prefix_crc: u32,
    payload_crc: u32,
    n_blocks: u32,
) -> [u8; TRAILER_LEN] {
    // laid into the fixed array directly, with no intermediate Vec (D36 WP-D0-15 S4a: allocation-free framing)
    let mut t = [0u8; TRAILER_LEN];
    let fields: [&[u8]; 7] = [
        &TRAILER_MAGIC,
        &n_blocks.to_le_bytes(),
        &h.record_id,
        &h.record_sequence.to_le_bytes(),
        &prefix_crc.to_le_bytes(),
        &payload_crc.to_le_bytes(),
        &[0; 4],
    ];
    for (dst, src) in t.iter_mut().zip(fields.iter().flat_map(|f| f.iter())) {
        *dst = *src;
    }
    let crc = crc32c(t.get(..44).unwrap_or(&[]));
    if let Some(dst) = t.get_mut(44..) {
        dst.copy_from_slice(&crc.to_le_bytes());
    }
    t
}

/// Verified trailer fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trailer {
    pub n_blocks: u32,
    pub payload_crc: u32,
}

/// Verifies the trailer against the decoded header: magic, its own CRC, and that it repeats `record_id`,
/// `record_sequence` and `prefix_crc32c` (a trailer from another record or a torn tail never verifies).
pub fn verify_trailer(
    h: &RecordHeaderV1,
    prefix_crc: u32,
    t: &[u8; TRAILER_LEN],
) -> Result<Trailer, FormatError> {
    let mut c = Cur { b: t, at: 0 };
    if c.arr::<4>()? != TRAILER_MAGIC {
        return Err(torn("bad trailer magic"));
    }
    let n = c.u32()?;
    let rid = c.arr::<16>()?;
    let seq = c.u64()?;
    let pcrc = c.u32()?;
    let payload_crc = c.u32()?;
    let reserved = c.u32()?;
    let own = c.u32()?;
    // SEAM-04 INV-PF-13: a record is complete only when its trailer verifies and repeats the header (§3.8)
    if crc32c(t.get(..44).ok_or(torn("trailer"))?) != own {
        return Err(FormatError::ChecksumMismatch("trailer_crc32c"));
    }
    if rid != h.record_id || seq != h.record_sequence || pcrc != prefix_crc || reserved != 0 {
        return Err(torn("trailer does not repeat this record's header"));
    }
    if n != n_blocks(h.stored_length, h.check_block_size)? {
        return Err(torn("trailer n_blocks disagrees with the header"));
    }
    Ok(Trailer {
        n_blocks: n,
        payload_crc,
    })
}

/// Full-read payload check: the whole-payload CRC from the trailer and every block CRC (§3.8 "complete").
pub fn verify_payload(d: &DecodedPrefix, t: &Trailer, payload: &[u8]) -> Result<(), FormatError> {
    if u64::try_from(payload.len()).ok() != Some(d.header.stored_length) {
        return Err(torn("payload length differs from stored_length"));
    }
    if crc32c(payload) != t.payload_crc {
        return Err(FormatError::ChecksumMismatch("payload_crc32c"));
    }
    verify_blocks(d, 0, payload)
}

/// Range-read check (§3.17 step 4): `window` holds whole check blocks of the payload starting at block `first_block`
/// (only the payload's last block may be short). Every block in it must match its entry in the prefix's block table.
/// Allocation-free (D36 WP-D0-15 S4a).
pub fn verify_blocks(
    d: &DecodedPrefix,
    first_block: u32,
    window: &[u8],
) -> Result<(), FormatError> {
    let b = usize::try_from(d.header.check_block_size)
        .map_err(|_| FormatError::LengthOverflow("block"))?;
    if b == 0 {
        return Err(torn("check_block_size 0"));
    }
    let first = usize::try_from(first_block).map_err(|_| FormatError::LengthOverflow("block"))?;
    let n = window.len().div_ceil(b);
    let end = first
        .checked_add(n)
        .ok_or(FormatError::LengthOverflow("block"))?;
    let table = d
        .block_crcs
        .get(first..end)
        .ok_or(torn("block window beyond the block table"))?;
    // a short block is valid only as the payload's last block
    let last_full = window.len().is_multiple_of(b);
    if !last_full && end != d.block_crcs.len() {
        return Err(torn("short block before the end of the payload"));
    }
    // SEAM-04 INV-PF-13: bytes that fail their block CRC are never returned (§3.17 step 6)
    for (chunk, want) in window.chunks(b).zip(table) {
        if crc32c(chunk) != *want {
            return Err(FormatError::ChecksumMismatch("block checksum table"));
        }
    }
    Ok(())
}
