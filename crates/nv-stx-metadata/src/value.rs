//! Value header codec, SEAM-03 §3.5: `"MD"`, version 1, domain/family (equal to the key), explicit
//! `value_protection`, `schema_id`/`schema_version`, flags, the ownership stamp, `record_revision`, required
//! capabilities, extension TLVs, body, CRC32C over every preceding byte. Big-endian, never native layout ([ARCH] CONF
//! §7 L316). Body encoding (protobuf, OD-MD-03) is the caller's; this codec carries the bytes.

use crate::crc32c::crc32c;
use crate::error::MdCodecError;
use crate::key::{AdminScope, DomainClass, KeyHeader};

pub const VALUE_MAGIC: [u8; 2] = *b"MD";
pub const VALUE_HEADER_VERSION: u8 = 1;
/// Maximum value size including the header (§3.5 rules), subject to M0 qualification against TiKV limits.
pub const MAX_VALUE_LEN: usize = 64 * 1024;
/// B4 (MinIO parity, operator directive of 7 November 2026): the largest object whose bytes an ObjectVersion `0x11`
/// carries inline (field 22), so a small GET reads its metadata and its data in one snapshot with no file open.
pub const INLINE_PAYLOAD_MAX: usize = 128 * 1024;
/// Namespace-domain family ObjectVersion, the one family whose value may exceed [`MAX_VALUE_LEN`] (by an inline
/// payload).
pub const FAMILY_OBJECT_VERSION: u8 = 0x11;
/// The largest ObjectVersion value: the store-wide bound plus an inline payload.
pub const MAX_VERSION_VALUE_LEN: usize = MAX_VALUE_LEN + INLINE_PAYLOAD_MAX;
/// The largest value of any family (batch reads size their answers by it).
pub const MAX_STORED_VALUE_LEN: usize = MAX_VERSION_VALUE_LEN;

/// The value bound of the family `key` names: [`MAX_VERSION_VALUE_LEN`] for a namespace (or restore-staging)
/// ObjectVersion, [`MAX_VALUE_LEN`] for every other family.
pub fn max_value_len(key: &KeyHeader) -> usize {
    // a grouped ObjectVersion (K-6) keeps its bound: the record family, not the 0xE7 key family
    match (key.domain, key.record_family) {
        (DomainClass::Namespace | DomainClass::NamespaceStaging, FAMILY_OBJECT_VERSION) => {
            MAX_VERSION_VALUE_LEN
        }
        _ => MAX_VALUE_LEN,
    }
}
/// Namespace-domain family ManifestPage, the only family that may set the external-body flag (§3.5 flags bit 2).
pub const FAMILY_MANIFEST_PAGE: u8 = 0x20;
/// Highest catalogued seam number usable as a `schema_id` high byte (SEAM-26 = 0x1A); 0x00 is never valid.
pub const MAX_SEAM_NUMBER: u8 = 0x1A;

pub const FLAG_TOMBSTONE: u16 = 1 << 0;
pub const FLAG_REBUILDABLE: u16 = 1 << 1;
pub const FLAG_EXTERNAL_BODY: u16 = 1 << 2;
const FLAGS_KNOWN: u16 = FLAG_TOMBSTONE | FLAG_REBUILDABLE | FLAG_EXTERNAL_BODY;

/// Fixed bytes before `required_caps`: magic 2, version 1, domain 1, family 1, protection 1, schema_id 2,
/// schema_version 2, flags 2, owner_tenant 16, owner_namespace 16, record_revision 8, required_caps_count 2.
const FIXED_LEN: usize = 54;

/// `value_protection` (§3.5 offset 5). `0x00` and unknown codes are rejected, never read as none (INV-MD-38).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueProtection {
    /// `0x01`: explicit none.
    None,
    /// `0x02`: sealed by a selected metadata-value provider (§3.22).
    Sealed,
}

impl ValueProtection {
    fn byte(self) -> u8 {
        match self {
            Self::None => 0x01,
            Self::Sealed => 0x02,
        }
    }
}

/// The decoded fixed part of a value header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValueHeader {
    pub domain: DomainClass,
    pub family: u8,
    pub protection: ValueProtection,
    pub schema_id: u16,
    pub schema_version: u16,
    pub flags: u16,
    pub owner_tenant: [u8; 16],
    pub owner_namespace: [u8; 16],
    pub record_revision: u64,
    /// SEAM-02 §3.12 capability `compact_code`s (never 0).
    pub required_caps: Vec<u16>,
    /// Extension TLV bytes; the baseline writes none (CONF §1.3 L74 reservation).
    pub ext: Vec<u8>,
}

/// A decoded value: header plus body bytes (plain protobuf, a SEAM-04 verbatim body, or sealed bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub header: ValueHeader,
    pub body: Vec<u8>,
}

fn malformed(why: &'static str) -> MdCodecError {
    MdCodecError::ValueMalformed(why)
}

fn zero(id: &[u8; 16]) -> bool {
    id.iter().all(|b| *b == 0)
}

/// SEAM-03 INV-MD-03 INV-MD-05: the ownership stamp must agree with the key header and the domain.
fn check_ownership(key: &KeyHeader, h: &ValueHeader) -> Result<(), MdCodecError> {
    // SEAM-03 INV-MD-05: owner_tenant/owner_namespace equal the key header before any record is released
    let (t, n) = (&h.owner_tenant, &h.owner_namespace);
    match key.domain {
        DomainClass::Namespace | DomainClass::NamespaceStaging => {
            if key.tenant.as_ref() != Some(t) || key.namespace.as_ref() != Some(n) {
                return Err(MdCodecError::OwnershipMismatch);
            }
        }
        DomainClass::Infrastructure | DomainClass::Deployment => {
            if !zero(t) || !zero(n) {
                return Err(malformed(
                    "owner set on an infrastructure or deployment record",
                ));
            }
        }
        DomainClass::Administrative => {
            if !zero(n) {
                return Err(malformed("owner_namespace set on an administrative record"));
            }
            match key.admin_scope {
                Some(AdminScope::System) if !zero(t) => {
                    return Err(malformed(
                        "owner_tenant set on a system-scope administrative record",
                    ));
                }
                Some(AdminScope::Tenant(kt)) if &kt != t => {
                    return Err(MdCodecError::OwnershipMismatch);
                }
                None => return Err(malformed("administrative key without a scope")),
                _ => {}
            }
        }
    }
    Ok(())
}

/// The value-header domain a key of `key_domain` requires: its own, except that a NamespaceStaging `0x31` key holds a
/// staged value with its source Namespace `0x30` header kept verbatim (S4.18 T4-3a; the SEAM-24 owner's ruling Q1 (a)
/// with nv-stx2's SEAM-03 condition (1): only this test relaxes, and only to Namespace exactly).
fn value_domain_of(key_domain: DomainClass) -> DomainClass {
    match key_domain {
        // SEAM-24 INV-BAK-29: staged bytes are the backup's verbatim, so promotion moves them untouched
        DomainClass::NamespaceStaging => DomainClass::Namespace,
        d => d,
    }
}

fn check_header(key: &KeyHeader, h: &ValueHeader) -> Result<(), MdCodecError> {
    // D37 K-6: a grouped key's value carries its record's logical family, never 0xE7
    // SEAM-03 INV-MD-38: (nv-stx2's condition (3)) a 0x30 key with a NamespaceStaging header is still refused here
    if h.domain != value_domain_of(key.domain) || h.family != key.record_family {
        return Err(malformed("domain_class or family differs from the key"));
    }
    let [seam, _] = h.schema_id.to_be_bytes();
    if seam == 0 || seam > MAX_SEAM_NUMBER {
        return Err(malformed(
            "schema_id high byte is not a catalogued seam number",
        ));
    }
    if h.flags & !FLAGS_KNOWN != 0 {
        return Err(malformed("reserved flag bits set"));
    }
    let ns_domain = matches!(
        key.domain,
        DomainClass::Namespace | DomainClass::NamespaceStaging
    );
    if h.flags & FLAG_EXTERNAL_BODY != 0
        && !(ns_domain && key.record_family == FAMILY_MANIFEST_PAGE)
    {
        return Err(malformed("external-body flag outside ManifestPage 0x20"));
    }
    if h.required_caps.contains(&0) {
        return Err(malformed("required capability code 0"));
    }
    check_ownership(key, h)
}

/// Encodes a value for the record keyed by `key`; refuses to write anything the decoder would reject.
pub fn encode_value(
    key: &KeyHeader,
    h: &ValueHeader,
    body: &[u8],
) -> Result<Vec<u8>, MdCodecError> {
    check_header(key, h)?;
    let n = u16::try_from(h.required_caps.len())
        .map_err(|_| malformed("too many required capabilities"))?;
    let ext_len =
        u32::try_from(h.ext.len()).map_err(|_| MdCodecError::BoundExceeded("ext too long"))?;
    let body_len =
        u32::try_from(body.len()).map_err(|_| MdCodecError::BoundExceeded("body too long"))?;
    let mut v = Vec::with_capacity(FIXED_LEN.saturating_add(body.len()).saturating_add(64));
    v.extend_from_slice(&VALUE_MAGIC);
    v.extend_from_slice(&[
        VALUE_HEADER_VERSION,
        h.domain.byte(),
        h.family,
        h.protection.byte(),
    ]);
    v.extend_from_slice(&h.schema_id.to_be_bytes());
    v.extend_from_slice(&h.schema_version.to_be_bytes());
    v.extend_from_slice(&h.flags.to_be_bytes());
    v.extend_from_slice(&h.owner_tenant);
    v.extend_from_slice(&h.owner_namespace);
    v.extend_from_slice(&h.record_revision.to_be_bytes());
    v.extend_from_slice(&n.to_be_bytes());
    for c in &h.required_caps {
        v.extend_from_slice(&c.to_be_bytes());
    }
    v.extend_from_slice(&ext_len.to_be_bytes());
    v.extend_from_slice(&h.ext);
    v.extend_from_slice(&body_len.to_be_bytes());
    v.extend_from_slice(body);
    let crc = crc32c(&v);
    v.extend_from_slice(&crc.to_be_bytes());
    if v.len() > max_value_len(key) {
        return Err(MdCodecError::BoundExceeded(
            "value above its family's bound",
        ));
    }
    Ok(v)
}

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MdCodecError> {
        let (h, r) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| malformed("value truncated"))?;
        self.0 = r;
        Ok(h)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], MdCodecError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| malformed("value truncated"))
    }
    fn u8(&mut self) -> Result<u8, MdCodecError> {
        let [b] = self.arr::<1>()?;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16, MdCodecError> {
        Ok(u16::from_be_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Result<u32, MdCodecError> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
}

/// Decodes `bytes` stored under `key` and checks every §3.5 rule before anything is released. `known_caps` are the
/// capability codes this broker implements; any other required capability makes the record unreadable
/// (`MD_UNKNOWN_REQUIRED_CAPABILITY`, INV-MD-39); the baseline knows none.
pub fn decode_value(
    key: &KeyHeader,
    bytes: &[u8],
    known_caps: &[u16],
) -> Result<Value, MdCodecError> {
    // SEAM-03 INV-MD-08: every value is bounded; only an ObjectVersion's inline payload lifts its family's bound
    if bytes.len() > max_value_len(key) {
        return Err(MdCodecError::BoundExceeded(
            "value above its family's bound",
        ));
    }
    // SEAM-03 OD-MD-17: the CRC is verified before any field is trusted
    let crc_at = bytes
        .len()
        .checked_sub(4)
        .ok_or_else(|| malformed("value shorter than its CRC"))?;
    let (covered, crc) = bytes
        .split_at_checked(crc_at)
        .ok_or_else(|| malformed("value truncated"))?;
    let crc =
        u32::from_be_bytes(<[u8; 4]>::try_from(crc).map_err(|_| malformed("value truncated"))?);
    if crc32c(covered) != crc {
        return Err(malformed("CRC32C mismatch"));
    }
    let mut c = Cur(covered);
    if c.arr::<2>()? != VALUE_MAGIC {
        return Err(malformed("bad magic"));
    }
    if c.u8()? != VALUE_HEADER_VERSION {
        return Err(malformed("unknown header_version"));
    }
    let domain =
        DomainClass::from_byte(c.u8()?).ok_or_else(|| malformed("unknown domain_class"))?;
    let family = c.u8()?;
    // SEAM-03 INV-MD-38: 0x00 (zeroed or truncated) and unknown codes are never read as none
    let protection = match c.u8()? {
        0x01 => ValueProtection::None,
        0x02 => ValueProtection::Sealed,
        _ => return Err(malformed("value_protection is not 0x01 or 0x02")),
    };
    let schema_id = c.u16()?;
    let schema_version = c.u16()?;
    let flags = c.u16()?;
    let owner_tenant = c.arr::<16>()?;
    let owner_namespace = c.arr::<16>()?;
    let record_revision = u64::from_be_bytes(c.arr()?);
    let n = c.u16()?;
    let mut required_caps = Vec::with_capacity(usize::from(n.min(64)));
    for _ in 0..n {
        required_caps.push(c.u16()?);
    }
    let ext_len = usize::try_from(c.u32()?).map_err(|_| malformed("ext_len"))?;
    let ext = c.take(ext_len)?.to_vec();
    let body_len = usize::try_from(c.u32()?).map_err(|_| malformed("body_len"))?;
    let body = c.take(body_len)?.to_vec();
    if !c.0.is_empty() {
        return Err(malformed("bytes between the body and the CRC"));
    }
    let header = ValueHeader {
        domain,
        family,
        protection,
        schema_id,
        schema_version,
        flags,
        owner_tenant,
        owner_namespace,
        record_revision,
        required_caps,
        ext,
    };
    check_header(key, &header)?;
    // SEAM-03 INV-MD-39: an unknown required capability makes the record unreadable, never stripped
    if let Some(cap) = header
        .required_caps
        .iter()
        .find(|c| !known_caps.contains(c))
    {
        return Err(MdCodecError::UnknownRequiredCapability(*cap));
    }
    Ok(Value { header, body })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::key::{KeyBuf, read_header};

    const T: [u8; 16] = [0x11; 16];
    const N: [u8; 16] = [0x22; 16];

    fn ns_key() -> KeyHeader {
        read_header(KeyBuf::namespace(&T, &N, 0x10).unwrap().as_bytes())
            .unwrap()
            .0
    }

    fn header() -> ValueHeader {
        ValueHeader {
            domain: DomainClass::Namespace,
            family: 0x10,
            protection: ValueProtection::None,
            schema_id: 0x0301,
            schema_version: 1,
            flags: 0,
            owner_tenant: T,
            owner_namespace: N,
            record_revision: 7,
            required_caps: vec![],
            ext: vec![],
        }
    }

    #[test]
    fn round_trip() {
        let v = encode_value(&ns_key(), &header(), b"body").unwrap();
        let d = decode_value(&ns_key(), &v, &[]).unwrap();
        assert_eq!((d.header, d.body), (header(), b"body".to_vec()));
    }

    #[test]
    fn every_corruption_class_is_rejected() {
        let k = ns_key();
        let good = encode_value(&k, &header(), b"body").unwrap();
        // flipping any single byte fails (CRC, or a field check when the flip hits the CRC itself)
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0x01;
            assert!(decode_value(&k, &b, &[]).is_err(), "byte {i}");
        }
        for cut in 0..good.len() {
            assert!(
                decode_value(&k, &good[..cut], &[]).is_err(),
                "truncated at {cut}"
            );
        }
    }

    #[test]
    fn protection_zero_is_never_none() {
        let k = ns_key();
        let mut b = encode_value(&k, &header(), b"").unwrap();
        b[5] = 0x00;
        let crc_at = b.len() - 4;
        let crc = crc32c(&b[..crc_at]).to_be_bytes();
        b[crc_at..].copy_from_slice(&crc);
        assert_eq!(
            decode_value(&k, &b, &[]).unwrap_err().code(),
            "MD_VALUE_MALFORMED"
        );
    }

    #[test]
    fn ownership_rules() {
        let k = ns_key();
        let mut h = header();
        h.owner_namespace = [0x23; 16];
        assert_eq!(
            encode_value(&k, &h, b"").unwrap_err(),
            MdCodecError::OwnershipMismatch
        );
        // the same bytes are refused on decode too
        let other = read_header(KeyBuf::namespace(&T, &[0x23; 16], 0x10).unwrap().as_bytes())
            .unwrap()
            .0;
        let v = encode_value(&other, &h, b"").unwrap();
        assert_eq!(
            decode_value(&k, &v, &[]).unwrap_err(),
            MdCodecError::OwnershipMismatch
        );
        let infra = read_header(KeyBuf::infrastructure(0x19).as_bytes())
            .unwrap()
            .0;
        let mut ih = header();
        ih.domain = DomainClass::Infrastructure;
        ih.family = 0x19;
        assert!(encode_value(&infra, &ih, b"").is_err()); // owner set on infrastructure
        ih.owner_tenant = [0; 16];
        ih.owner_namespace = [0; 16];
        assert!(encode_value(&infra, &ih, b"").is_ok());
        let adm = read_header(
            KeyBuf::administrative(AdminScope::Tenant(T), 0x05)
                .unwrap()
                .as_bytes(),
        )
        .unwrap()
        .0;
        let mut ah = ih.clone();
        ah.domain = DomainClass::Administrative;
        ah.family = 0x05;
        ah.owner_tenant = T;
        assert!(encode_value(&adm, &ah, b"").is_ok());
        ah.owner_tenant = [0x12; 16];
        assert_eq!(
            encode_value(&adm, &ah, b"").unwrap_err(),
            MdCodecError::OwnershipMismatch
        );
    }

    #[test]
    fn header_field_rules() {
        let k = ns_key();
        let mut h = header();
        h.family = 0x11;
        assert!(encode_value(&k, &h, b"").is_err());
        let mut h = header();
        h.schema_id = 0x0001;
        assert!(encode_value(&k, &h, b"").is_err());
        h.schema_id = 0x1B00;
        assert!(encode_value(&k, &h, b"").is_err());
        let mut h = header();
        h.flags = 1 << 3;
        assert!(encode_value(&k, &h, b"").is_err());
        h.flags = FLAG_EXTERNAL_BODY;
        assert!(encode_value(&k, &h, b"").is_err()); // family 0x10, not ManifestPage
        let mk = read_header(
            KeyBuf::namespace(&T, &N, FAMILY_MANIFEST_PAGE)
                .unwrap()
                .as_bytes(),
        )
        .unwrap()
        .0;
        h.family = FAMILY_MANIFEST_PAGE;
        assert!(encode_value(&mk, &h, b"").is_ok());
        let mut h = header();
        h.required_caps = vec![0];
        assert!(encode_value(&k, &h, b"").is_err());
        h.required_caps = vec![0x0042];
        let v = encode_value(&k, &h, b"").unwrap();
        assert_eq!(
            decode_value(&k, &v, &[]).unwrap_err(),
            MdCodecError::UnknownRequiredCapability(0x0042)
        );
        assert!(decode_value(&k, &v, &[0x0042]).is_ok());
        assert!(encode_value(&k, &header(), &vec![0u8; MAX_VALUE_LEN]).is_err());
    }

    /// D37 K-6: a grouped key's value carries the record's logical family (never 0xE7); a grouped ObjectVersion keeps
    /// its inline bound and a grouped ManifestPage may still be external.
    #[test]
    fn a_grouped_value_carries_its_record_family() {
        let grouped = |family: u8, id: bool, page: bool| {
            let mut b = KeyBuf::object_group(&T, &N, &[0x5A; 16], b"k", family).unwrap();
            if id {
                b.id(&[0x5A; 16]).unwrap();
            }
            if page {
                b.u32(0);
            }
            read_header(b.as_bytes()).unwrap().0
        };
        let vk = grouped(0x11, true, false);
        assert_eq!((vk.family, vk.record_family), (0xE7, 0x11));
        let mut h = header();
        h.family = 0x11;
        h.schema_id = 0x0302;
        // ALLOW: logical family; DENY: the key's 0xE7 byte, or another family
        assert!(encode_value(&vk, &h, b"").is_ok());
        h.family = 0xE7;
        assert!(encode_value(&vk, &h, b"").is_err());
        h.family = 0x10;
        assert!(encode_value(&vk, &h, b"").is_err());
        assert_eq!(max_value_len(&vk), MAX_VERSION_VALUE_LEN);
        let pk = grouped(FAMILY_MANIFEST_PAGE, true, true);
        let mut h = header();
        h.family = FAMILY_MANIFEST_PAGE;
        h.flags = FLAG_EXTERNAL_BODY;
        assert!(encode_value(&pk, &h, b"").is_ok());
        let lk = grouped(0x12, false, false);
        let mut h = header();
        h.family = 0x12;
        h.flags = FLAG_EXTERNAL_BODY;
        assert!(encode_value(&lk, &h, b"").is_err());
        assert_eq!(max_value_len(&lk), MAX_VALUE_LEN);
    }

    /// B4: only a namespace ObjectVersion `0x11` value may exceed 64 KiB, by at most the 128 KiB inline payload;
    /// every other family keeps the 64 KiB bound on write and on read.
    #[test]
    fn only_an_object_version_carries_an_inline_payload_past_64_kib() {
        let vk = read_header(
            KeyBuf::namespace(&T, &N, FAMILY_OBJECT_VERSION)
                .unwrap()
                .as_bytes(),
        )
        .unwrap()
        .0;
        let mut vh = header();
        vh.family = FAMILY_OBJECT_VERSION;
        vh.schema_id = 0x0302;
        // PRESERVE: a 64 KiB + 4 KiB version value encodes and decodes
        let big = encode_value(&vk, &vh, &vec![7u8; MAX_VALUE_LEN + 4096]).unwrap();
        assert!(big.len() > MAX_VALUE_LEN && big.len() <= MAX_VERSION_VALUE_LEN);
        assert!(decode_value(&vk, &big, &[]).is_ok());
        // DENY: past its own bound
        assert!(encode_value(&vk, &vh, &vec![7u8; MAX_VERSION_VALUE_LEN]).is_err());
        // DENY: the same bytes under another family (ObjectHead) are refused on write and on read
        let hk = ns_key();
        assert!(encode_value(&hk, &header(), &vec![7u8; MAX_VALUE_LEN + 4096]).is_err());
        assert!(matches!(
            decode_value(&hk, &big, &[]),
            Err(MdCodecError::BoundExceeded(_))
        ));
        assert_eq!(max_value_len(&hk), MAX_VALUE_LEN);
        assert_eq!(max_value_len(&vk), MAX_VERSION_VALUE_LEN);
    }

    fn staging_key(tenant: [u8; 16], namespace: [u8; 16], family: u8) -> KeyHeader {
        let mut b = KeyBuf::staging(&tenant, &namespace, &[0x44; 16], family).unwrap();
        b.u32(9);
        read_header(b.as_bytes()).unwrap().0
    }

    /// S4.18 T4-3a (the SEAM-24 owner's ruling Q1 (a); nv-stx2's SEAM-03 conditions (1)-(4)): a 0x31 key holds its
    /// source's 0x30 Namespace header verbatim; only the domain test relaxes, and only to Namespace exactly.
    #[test]
    fn t43a_a_staging_key_takes_its_sources_namespace_header_only() {
        let sk = staging_key(T, N, 0x10);
        // ALLOW: the 0x30 header of the same tenant, namespace and family decodes under the 0x31 key, byte for byte
        let staged = encode_value(&ns_key(), &header(), b"body").unwrap();
        let d = decode_value(&sk, &staged, &[]).unwrap();
        assert_eq!((d.header, d.body), (header(), b"body".to_vec()));
        assert_eq!(encode_value(&sk, &header(), b"body").unwrap(), staged);
        // DENY (condition 1): any other header domain, NamespaceStaging itself included
        for domain in [
            DomainClass::NamespaceStaging,
            DomainClass::Administrative,
            DomainClass::Infrastructure,
            DomainClass::Deployment,
        ] {
            let mut h = header();
            h.domain = domain;
            assert!(encode_value(&sk, &h, b"").is_err(), "{domain:?}");
            let mut bytes = staged.clone();
            bytes[3] = domain.byte();
            let crc_at = bytes.len() - 4;
            let crc = crc32c(&bytes[..crc_at]);
            bytes[crc_at..].copy_from_slice(&crc.to_be_bytes());
            assert!(decode_value(&sk, &bytes, &[]).is_err(), "{domain:?}");
        }
        // DENY (condition 1): a family other than the key's
        let mut h = header();
        h.family = 0x11;
        assert!(encode_value(&sk, &h, b"").is_err());
        assert!(decode_value(&staging_key(T, N, 0x11), &staged, &[]).is_err());
        // DENY (condition 1): the external-body, flag and capability checks stay strict
        let mut h = header();
        h.flags = FLAG_EXTERNAL_BODY;
        assert!(encode_value(&sk, &h, b"").is_err());
        h.flags = 1 << 9;
        assert!(encode_value(&sk, &h, b"").is_err());
        let mut h = header();
        h.required_caps = vec![0];
        assert!(encode_value(&sk, &h, b"").is_err());
        let mut h = header();
        h.schema_id = 0;
        assert!(encode_value(&sk, &h, b"").is_err());
        // DENY (condition 2): the ownership stamp still equals the key's tenant and namespace
        assert_eq!(
            decode_value(&staging_key([0x99; 16], N, 0x10), &staged, &[]).unwrap_err(),
            MdCodecError::OwnershipMismatch
        );
        assert_eq!(
            decode_value(&staging_key(T, [0x98; 16], 0x10), &staged, &[]).unwrap_err(),
            MdCodecError::OwnershipMismatch
        );
        // DENY (condition 3): a 0x30 key with a NamespaceStaging header stays refused
        let mut h = header();
        h.domain = DomainClass::NamespaceStaging;
        assert!(encode_value(&ns_key(), &h, b"").is_err());
    }
}
