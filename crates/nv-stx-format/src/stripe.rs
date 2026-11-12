//! The stripe descriptor body (SEAM-04 §3.12), cargo feature `ec-provisional` (S4.12 slice 1, XO approval of 12 November
//! 2026, option (a)). Stored by SEAM-03 as the StripeDescriptor `0x25` value, verbatim.
//!
//! Layout, little-endian, encoded and decoded field by field: `magic b"NVSTXSTR" version u16 k u8 m u8 coding_scheme u16
//! coding_matrix_version u16 stripe_id[16] tenant_id[16] namespace_id[16] security_domain_id[16] stripe_generation u64
//! topology_generation u64 stripe_data_length u64 fragment_length u64 member_count u32 reserved u32`, then
//! `member_count` members `record_id[16] group_offset u64 span u32 reserved u32`, then `member_count` fragments
//! `fragment_index u8 reserved[3] fragment_crc32c u32`, then `group_sha256[32]`, then a CRC32C over every preceding byte.
//! No authentication tag: this slice writes raw (unencrypted) security domains only.
//!
//! Slice 1 writes the stripe's fragments as ordinary data records (kind 1, kind-1 locators) found through their
//! RecordDirectory rows; the kind-3 EC_FRAGMENT records, their TLV and the lane-class-4 segments of §3.12 are the next
//! slice. The one coding scheme this codec knows is [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`] (OD-PF-14
//! provisional): any other code is `PF_FORMAT_UNSUPPORTED` (INV-PF-04).

use crate::crc32c::crc32c;
use crate::error::FormatError;
use crate::record::{Cur, malformed, torn, zero};

/// The descriptor's magic.
pub const STRIPE_MAGIC: [u8; 8] = *b"NVSTXSTR";
/// The descriptor format version this codec reads and writes.
pub const STRIPE_FORMAT_V1: u16 = 1;
/// OD-PF-14 provisional (XO, 12 November 2026): software Cauchy over GF(2^8)/0x11D, CP-012's `ParityMatrix::cauchy`;
/// generic-host only, replaceable at M2 when OD-PF-14 registers the qualified scheme.
pub const CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL: u16 = 0x8001;
/// The one `coding_matrix_version` of [`CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL`].
pub const CODING_MATRIX_VERSION_1: u16 = 1;
/// Bytes before the members.
pub const STRIPE_FIXED_LEN: usize = 120;
/// Bytes of one member entry.
pub const STRIPE_MEMBER_LEN: usize = 32;
/// Bytes of one fragment entry.
pub const STRIPE_FRAGMENT_LEN: usize = 8;
/// Bytes after the fragments: `group_sha256` and the CRC32C.
pub const STRIPE_TAIL_LEN: usize = 36;
/// The most members (`k + m`) of a GF(2^8) stripe.
pub const MAX_STRIPE_MEMBERS: usize = 255;

/// One member: a fragment's record and where its bytes sit in the stripe's group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripeMember {
    /// The fragment's RecordId (SEAM-02, canonical bytes).
    pub record_id: [u8; 16],
    /// `index × fragment_length`.
    pub group_offset: u64,
    /// The fragment record's stored length: a data fragment's unpadded bytes, a parity fragment's `fragment_length`.
    pub span: u32,
}

/// One fragment's checksum, in member order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripeFragment {
    /// The member index, `0..k + m`.
    pub fragment_index: u8,
    /// CRC32C of the fragment's bytes as written (`span` bytes; never the zero padding).
    pub fragment_crc32c: u32,
}

/// A decoded stripe descriptor v1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeDescriptorV1 {
    pub k: u8,
    pub m: u8,
    pub coding_scheme: u16,
    pub coding_matrix_version: u16,
    /// SEAM-02 `EcGroupId` (kind 0x000B), from the OS CSPRNG (INV-PF-34).
    pub stripe_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub namespace_id: [u8; 16],
    pub security_domain_id: [u8; 16],
    pub stripe_generation: u64,
    pub topology_generation: u64,
    /// The data bytes the stripe protects (the sum of the data members' spans).
    pub stripe_data_length: u64,
    pub fragment_length: u64,
    /// `k + m` members: the data fragments `0..k`, then the parity fragments `k..k + m`.
    pub members: Vec<StripeMember>,
    /// One per member, in member order.
    pub fragments: Vec<StripeFragment>,
    /// SHA-256 of the `stripe_data_length` data bytes.
    pub group_sha256: [u8; 32],
}

impl StripeDescriptorV1 {
    /// `k + m`.
    pub fn member_count(&self) -> usize {
        usize::from(self.k).saturating_add(usize::from(self.m))
    }
}

/// The encoded length of a descriptor of `n` members.
fn encoded_len(n: usize) -> Option<usize> {
    let per = STRIPE_MEMBER_LEN.checked_add(STRIPE_FRAGMENT_LEN)?;
    STRIPE_FIXED_LEN
        .checked_add(per.checked_mul(n)?)?
        .checked_add(STRIPE_TAIL_LEN)
}

/// The field rules of a descriptor (§3.12), for the writer before it encodes and the reader after the CRC verified.
fn validate(d: &StripeDescriptorV1) -> Result<(), FormatError> {
    let n = d.member_count();
    if d.k == 0 || d.m == 0 || n > MAX_STRIPE_MEMBERS {
        return Err(malformed(
            "stripe k and m must be at least 1, k + m at most 255",
        ));
    }
    // SEAM-04 INV-PF-04: an unregistered coding scheme or matrix version is refused, never defaulted
    if d.coding_scheme != CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL
        || d.coding_matrix_version != CODING_MATRIX_VERSION_1
    {
        return Err(FormatError::Unsupported("unknown stripe coding scheme"));
    }
    // SEAM-04 INV-PF-34: every ID is a non-zero random value
    if zero(&d.stripe_id)
        || zero(&d.tenant_id)
        || zero(&d.namespace_id)
        || zero(&d.security_domain_id)
    {
        return Err(malformed("zero ID in stripe descriptor"));
    }
    if d.stripe_generation == 0 || d.topology_generation == 0 {
        return Err(malformed("stripe generation is 0"));
    }
    if d.members.len() != n || d.fragments.len() != n {
        return Err(malformed("stripe member count is not k + m"));
    }
    if d.fragment_length == 0 {
        return Err(malformed("stripe fragment_length is 0"));
    }
    let k = usize::from(d.k);
    let mut data = 0u64;
    for (i, (mem, frag)) in d.members.iter().zip(&d.fragments).enumerate() {
        let index = u8::try_from(i).map_err(|_| malformed("stripe member index"))?;
        if frag.fragment_index != index {
            return Err(malformed("stripe fragments out of member order"));
        }
        if zero(&mem.record_id) {
            return Err(malformed("zero stripe member record_id"));
        }
        let offset = u64::from(index)
            .checked_mul(d.fragment_length)
            .ok_or(FormatError::LengthOverflow("stripe group_offset"))?;
        let span = u64::from(mem.span);
        if mem.group_offset != offset || span == 0 || span > d.fragment_length {
            return Err(malformed("stripe member offset or span"));
        }
        if i < k {
            data = data
                .checked_add(span)
                .ok_or(FormatError::LengthOverflow("stripe data length"))?;
        } else if span != d.fragment_length {
            return Err(malformed("a parity member's span is not fragment_length"));
        }
    }
    // the data members carry exactly the protected bytes, which fit k fragments
    let capacity = u64::from(d.k)
        .checked_mul(d.fragment_length)
        .ok_or(FormatError::LengthOverflow("stripe capacity"))?;
    if data != d.stripe_data_length || d.stripe_data_length > capacity {
        return Err(malformed(
            "stripe_data_length disagrees with the data members",
        ));
    }
    // every data member but the last is a whole fragment: the group is cut into fragment_length pieces in order
    if d.members
        .iter()
        .take(k.saturating_sub(1))
        .any(|m| u64::from(m.span) != d.fragment_length)
    {
        return Err(malformed(
            "a data member before the last is not a whole fragment",
        ));
    }
    if d.members.iter().enumerate().any(|(i, a)| {
        d.members
            .iter()
            .skip(i.saturating_add(1))
            .any(|b| a.record_id == b.record_id)
    }) {
        return Err(malformed("a record is a member twice"));
    }
    Ok(())
}

/// Encodes `d` (§3.12), after the same field rules a reader applies.
///
/// # Errors
/// `PF_FORMAT_UNSUPPORTED` for a descriptor a reader would refuse; `PF_LENGTH_OVERFLOW` for an overflowing length.
pub fn encode_stripe_descriptor(d: &StripeDescriptorV1) -> Result<Vec<u8>, FormatError> {
    validate(d)?;
    let n = d.member_count();
    let len = encoded_len(n).ok_or(FormatError::LengthOverflow("stripe descriptor"))?;
    let count = u32::try_from(n).map_err(|_| FormatError::LengthOverflow("member_count"))?;
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&STRIPE_MAGIC);
    v.extend_from_slice(&STRIPE_FORMAT_V1.to_le_bytes());
    v.push(d.k);
    v.push(d.m);
    v.extend_from_slice(&d.coding_scheme.to_le_bytes());
    v.extend_from_slice(&d.coding_matrix_version.to_le_bytes());
    for id in [
        &d.stripe_id,
        &d.tenant_id,
        &d.namespace_id,
        &d.security_domain_id,
    ] {
        v.extend_from_slice(id);
    }
    for x in [
        d.stripe_generation,
        d.topology_generation,
        d.stripe_data_length,
        d.fragment_length,
    ] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.extend_from_slice(&count.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    for m in &d.members {
        v.extend_from_slice(&m.record_id);
        v.extend_from_slice(&m.group_offset.to_le_bytes());
        v.extend_from_slice(&m.span.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
    }
    for f in &d.fragments {
        v.push(f.fragment_index);
        v.extend_from_slice(&[0u8; 3]);
        v.extend_from_slice(&f.fragment_crc32c.to_le_bytes());
    }
    v.extend_from_slice(&d.group_sha256);
    let crc = crc32c(&v);
    v.extend_from_slice(&crc.to_le_bytes());
    if v.len() != len {
        return Err(torn("stripe descriptor length"));
    }
    Ok(v)
}

/// Decodes and fully checks a stripe descriptor (§3.12): the length its `member_count` implies (torn otherwise), the
/// CRC32C (`PF_CHECKSUM_MISMATCH`), then every field rule (`PF_FORMAT_UNSUPPORTED`).
///
/// # Errors
/// As above.
pub fn decode_stripe_descriptor(b: &[u8]) -> Result<StripeDescriptorV1, FormatError> {
    // only the length evidence that locates the checksummed span precedes the CRC (SEAM-04 0.2 §3.8)
    let count = b
        .get(112..116)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
        .ok_or(torn("stripe descriptor truncated"))?;
    let n = usize::try_from(count).map_err(|_| torn("stripe member_count"))?;
    if n > MAX_STRIPE_MEMBERS {
        return Err(torn("stripe member_count above 255"));
    }
    let want = encoded_len(n).ok_or(torn("stripe descriptor length"))?;
    if b.len() != want {
        return Err(torn("stripe descriptor length disagrees with member_count"));
    }
    let body_len = want
        .checked_sub(4)
        .ok_or(torn("stripe descriptor length"))?;
    let (body, crc) = b.split_at(body_len);
    let crc = <[u8; 4]>::try_from(crc).map_err(|_| torn("stripe descriptor crc"))?;
    if crc32c(body) != u32::from_le_bytes(crc) {
        return Err(FormatError::ChecksumMismatch("stripe descriptor crc32c"));
    }
    let mut c = Cur { b: body, at: 0 };
    // inside verified bytes: a wrong magic or version was written that way (SEAM-04 0.3 §3.5)
    if c.arr::<8>()? != STRIPE_MAGIC {
        return Err(malformed("bad stripe descriptor magic"));
    }
    if c.u16()? != STRIPE_FORMAT_V1 {
        return Err(FormatError::Unsupported(
            "unknown stripe descriptor version",
        ));
    }
    let [k, m] = c.arr::<2>()?;
    let coding_scheme = c.u16()?;
    let coding_matrix_version = c.u16()?;
    let stripe_id = c.arr()?;
    let tenant_id = c.arr()?;
    let namespace_id = c.arr()?;
    let security_domain_id = c.arr()?;
    let stripe_generation = c.u64()?;
    let topology_generation = c.u64()?;
    let stripe_data_length = c.u64()?;
    let fragment_length = c.u64()?;
    let _count = c.u32()?;
    if c.u32()? != 0 {
        return Err(malformed("stripe descriptor reserved bytes set"));
    }
    let mut members = Vec::with_capacity(n);
    for _ in 0..n {
        let record_id = c.arr()?;
        let group_offset = c.u64()?;
        let span = c.u32()?;
        if c.u32()? != 0 {
            return Err(malformed("stripe member reserved bytes set"));
        }
        members.push(StripeMember {
            record_id,
            group_offset,
            span,
        });
    }
    let mut fragments = Vec::with_capacity(n);
    for _ in 0..n {
        let [fragment_index, r0, r1, r2] = c.arr::<4>()?;
        if [r0, r1, r2] != [0u8; 3] {
            return Err(malformed("stripe fragment reserved bytes set"));
        }
        fragments.push(StripeFragment {
            fragment_index,
            fragment_crc32c: c.u32()?,
        });
    }
    let group_sha256 = c.arr()?;
    if c.at != body.len() {
        return Err(torn("stripe descriptor trailing bytes"));
    }
    let d = StripeDescriptorV1 {
        k,
        m,
        coding_scheme,
        coding_matrix_version,
        stripe_id,
        tenant_id,
        namespace_id,
        security_domain_id,
        stripe_generation,
        topology_generation,
        stripe_data_length,
        fragment_length,
        members,
        fragments,
        group_sha256,
    };
    validate(&d)?;
    Ok(d)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// A 4+2 descriptor over 10 bytes of data in fragments of 3: data spans 3, 3, 3, 1.
    fn sample() -> StripeDescriptorV1 {
        let spans = [3u32, 3, 3, 1, 3, 3];
        StripeDescriptorV1 {
            k: 4,
            m: 2,
            coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            coding_matrix_version: CODING_MATRIX_VERSION_1,
            stripe_id: [0x0B; 16],
            tenant_id: [1; 16],
            namespace_id: [2; 16],
            security_domain_id: [3; 16],
            stripe_generation: 1,
            topology_generation: 7,
            stripe_data_length: 10,
            fragment_length: 3,
            members: spans
                .iter()
                .enumerate()
                .map(|(i, &span)| StripeMember {
                    record_id: [0x40 + i as u8; 16],
                    group_offset: 3 * i as u64,
                    span,
                })
                .collect(),
            fragments: (0..6)
                .map(|i| StripeFragment {
                    fragment_index: i,
                    fragment_crc32c: 0x1000 + u32::from(i),
                })
                .collect(),
            group_sha256: [0x5A; 32],
        }
    }

    /// Re-seals `b` after an edit, so the field rule (not the CRC) is what refuses it.
    fn reseal(mut b: Vec<u8>) -> Vec<u8> {
        let n = b.len() - 4;
        let crc = crc32c(&b[..n]);
        b[n..].copy_from_slice(&crc.to_le_bytes());
        b
    }

    #[test]
    fn a_descriptor_round_trips_at_its_documented_offsets() {
        let d = sample();
        let b = encode_stripe_descriptor(&d).unwrap();
        // 120 fixed + 6 × (32 + 8) + 36
        assert_eq!(b.len(), 396);
        assert_eq!(&b[..8], b"NVSTXSTR");
        assert_eq!(&b[8..10], &1u16.to_le_bytes());
        assert_eq!((b[10], b[11]), (4, 2));
        assert_eq!(&b[12..14], &0x8001u16.to_le_bytes());
        assert_eq!(&b[16..32], &[0x0B; 16]);
        assert_eq!(&b[112..116], &6u32.to_le_bytes());
        // member 1's record_id and group_offset
        assert_eq!(&b[152..168], &[0x41; 16]);
        assert_eq!(&b[168..176], &3u64.to_le_bytes());
        assert_eq!(decode_stripe_descriptor(&b).unwrap(), d);
    }

    #[test]
    fn a_flipped_byte_is_a_checksum_mismatch() {
        let mut b = encode_stripe_descriptor(&sample()).unwrap();
        b[200] ^= 1;
        assert!(matches!(
            decode_stripe_descriptor(&b),
            Err(FormatError::ChecksumMismatch(_))
        ));
    }

    #[test]
    fn a_short_or_long_value_is_torn() {
        let b = encode_stripe_descriptor(&sample()).unwrap();
        for bad in [&b[..b.len() - 1], &b[..100]] {
            assert!(matches!(
                decode_stripe_descriptor(bad),
                Err(FormatError::Torn(_))
            ));
        }
        let mut long = b.clone();
        long.push(0);
        assert!(matches!(
            decode_stripe_descriptor(&long),
            Err(FormatError::Torn(_))
        ));
    }

    /// One named edit of an encoded descriptor.
    type Edit = (&'static str, fn(&mut Vec<u8>));

    /// DENY: each field rule refuses a CRC-valid descriptor that breaks it (`PF_FORMAT_UNSUPPORTED`, never torn).
    #[test]
    fn crc_valid_rule_breaks_are_unsupported() {
        let b = encode_stripe_descriptor(&sample()).unwrap();
        let edits: [Edit; 7] = [
            ("magic", |b| b[0] = b'X'),
            ("version", |b| b[8] = 2),
            ("coding scheme", |b| b[12] = 0x02),
            ("matrix version", |b| b[14] = 2),
            ("reserved", |b| b[116] = 1),
            ("fragment order", |b| b[120 + 6 * 32] = 1),
            ("member offset", |b| b[136] = 9),
        ];
        for (what, edit) in edits {
            let mut e = b.clone();
            edit(&mut e);
            assert!(
                matches!(
                    decode_stripe_descriptor(&reseal(e)),
                    Err(FormatError::Unsupported(_))
                ),
                "{what}"
            );
        }
    }

    /// DENY: the writer refuses what a reader would refuse; ALLOW: the sample encodes.
    #[test]
    fn the_writer_applies_the_reader_rules() {
        assert!(encode_stripe_descriptor(&sample()).is_ok());
        let mut d = sample();
        d.stripe_data_length = 11;
        assert!(encode_stripe_descriptor(&d).is_err(), "data length");
        let mut d = sample();
        d.members[5].span = 2;
        assert!(encode_stripe_descriptor(&d).is_err(), "short parity");
        let mut d = sample();
        d.members[1].record_id = d.members[0].record_id;
        assert!(encode_stripe_descriptor(&d).is_err(), "duplicate member");
        let mut d = sample();
        d.m = 0;
        d.members.truncate(4);
        d.fragments.truncate(4);
        assert!(encode_stripe_descriptor(&d).is_err(), "m = 0");
        let mut d = sample();
        d.coding_scheme = 0x0001;
        assert!(encode_stripe_descriptor(&d).is_err(), "unregistered scheme");
        let mut d = sample();
        d.stripe_id = [0; 16];
        assert!(encode_stripe_descriptor(&d).is_err(), "zero stripe id");
    }
}
