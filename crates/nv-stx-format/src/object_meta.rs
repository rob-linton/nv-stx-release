//! Option (A) (cargo feature `object-meta`, enabled by storage's data path; XO, 8 and 9 November 2026; `PLANS/architecture/proposals/small-put-parity.md`
//! option (A) = F2): the `OBJECT_META` TLV, a PUT's object metadata written into the data segment after its verdict,
//! with the commit mark, so the blocks hold what a recovery would replay into the index. It is not part of SEAM-04 v1:
//! a reader built without the feature refuses the TLV as an unknown critical TLV (`PF_FORMAT_UNSUPPORTED`, INV-PF-04),
//! so a pool holding one never reaches a product reader as anything but unsupported. The [ARCH] decision on (A) is
//! the operator's, with the A/B data.
//!
//! Value layout v1 (little-endian, fixed-width fields, then the variable parts in this order, no padding):
//!
//! | Bytes | Field |
//! |---|---|
//! | 8 | magic `NVXOMETA` |
//! | 2 | `version` = 1 |
//! | 1 | `state`: 1 = committed (the commit mark: written only after the PUT's verdict) |
//! | 1 | `carrier`: 0 = a separate commit record (the 2-sync form: `records` lists every data record, ≥ 1); 1 = the record carrying this TLV is the whole object (the 1-sync form: the mark rides the data's own `fdatasync`; `records` is empty) |
//! | 4 | reserved, zero |
//! | 16 × 4 | `bucket`, `generation`, `commit_id`, `manifest_id` (SEAM-02 canonical bytes) |
//! | 8 × 4 | `policy_generation`, `placement_generation`, `committed_at_ns` (i64), `logical_length` |
//! | 32 | `sha256` of the payload |
//! | 2 × 6 | `etag_len` (≤ 64), `key_len` (1..=1024), `content_type_len` (≤ 1024), `metadata_count`, `record_count`, `principal_len` (1..=128) |
//! | … | `etag`, `key`, `content_type`, `principal` (the PUT's SEAM-02 DM-CBE `PrincipalContext`, opaque here: the principal crash replay mints its recovery context for), then per metadata entry `name_len u16, value_len u16, name, value`, then per record `record_id[16], locator[80]` |

use crate::error::FormatError;
use crate::locator::{LOCATOR_LEN, RecordLocatorV1, decode_locator, encode_locator};

/// The TLV type (§3.9 "reserved baseline" range; bench arm only, never registered in v1).
pub const TLV_OBJECT_META: u16 = 0x0008;
const MAGIC: &[u8; 8] = b"NVXOMETA";
const VERSION: u16 = 1;
const STATE_COMMITTED: u8 = 1;
/// The fixed part of a value (156 bytes); a value is at least this long.
pub const FIXED: usize = 8 + 2 + 1 + 5 + 16 * 4 + 8 * 4 + 32 + 2 * 6;
/// The largest `principal` (a DM-CBE `PrincipalContext` is 59..=75 bytes today).
pub const MAX_PRINCIPAL: usize = 128;
/// The largest value: the 8,192-byte header less the 192-byte fixed header, PROFILE_CONTEXT (48) and this TLV's own
/// 8-byte header, rounded down to 8.
pub const MAX_OBJECT_META_LEN: usize = 7936;
const MAX_ETAG: usize = 64;
const MAX_KEY: usize = 1024;
const MAX_CONTENT_TYPE: usize = 1024;

/// One data record of the object, in object order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaRecordRef {
    pub record_id: [u8; 16],
    pub locator: RecordLocatorV1,
}

/// The decoded `OBJECT_META` value. Its presence in a CRC-verified header is the commit mark.
#[derive(Clone, PartialEq, Eq)]
pub struct ObjectMetaV1 {
    pub bucket: [u8; 16],
    pub generation: [u8; 16],
    pub commit_id: [u8; 16],
    pub manifest_id: [u8; 16],
    pub policy_generation: u64,
    pub placement_generation: u64,
    pub committed_at_ns: i64,
    pub logical_length: u64,
    pub sha256: [u8; 32],
    pub etag: Vec<u8>,
    pub key: Vec<u8>,
    pub content_type: Vec<u8>,
    /// The PUT's `PrincipalContext`, SEAM-02 DM-CBE bytes (1..=[`MAX_PRINCIPAL`]); decoded by the replay, never here.
    pub principal: Vec<u8>,
    pub user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    pub records: Vec<MetaRecordRef>,
    /// The 1-sync form: the record carrying this TLV is the whole object (`records` empty).
    pub carrier_is_object: bool,
}

impl core::fmt::Debug for ObjectMetaV1 {
    // the key and the metadata are the tenant's: lengths only
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ObjectMetaV1")
            .field("logical_length", &self.logical_length)
            .field("key_len", &self.key.len())
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

fn len16(n: usize, what: &'static str) -> Result<[u8; 2], FormatError> {
    u16::try_from(n)
        .map(u16::to_le_bytes)
        .map_err(|_| FormatError::LengthOverflow(what))
}

impl ObjectMetaV1 {
    /// The TLV value bytes.
    ///
    /// # Errors
    /// `LengthOverflow` for a field past its bound or a value over [`MAX_OBJECT_META_LEN`] (the caller then keeps
    /// the synchronous publication); the locator codec's errors.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.etag.len() > MAX_ETAG
            || self.key.is_empty()
            || self.key.len() > MAX_KEY
            || self.content_type.len() > MAX_CONTENT_TYPE
            || self.principal.is_empty()
            || self.principal.len() > MAX_PRINCIPAL
            || self.records.is_empty() != self.carrier_is_object
        {
            return Err(FormatError::LengthOverflow("OBJECT_META field bound"));
        }
        let mut v = Vec::with_capacity(FIXED + 256);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&VERSION.to_le_bytes());
        v.push(STATE_COMMITTED);
        v.push(u8::from(self.carrier_is_object));
        v.extend_from_slice(&[0; 4]);
        for id in [
            &self.bucket,
            &self.generation,
            &self.commit_id,
            &self.manifest_id,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.policy_generation.to_le_bytes());
        v.extend_from_slice(&self.placement_generation.to_le_bytes());
        v.extend_from_slice(&self.committed_at_ns.to_le_bytes());
        v.extend_from_slice(&self.logical_length.to_le_bytes());
        v.extend_from_slice(&self.sha256);
        v.extend_from_slice(&len16(self.etag.len(), "etag")?);
        v.extend_from_slice(&len16(self.key.len(), "key")?);
        v.extend_from_slice(&len16(self.content_type.len(), "content type")?);
        v.extend_from_slice(&len16(self.user_metadata.len(), "metadata count")?);
        v.extend_from_slice(&len16(self.records.len(), "record count")?);
        v.extend_from_slice(&len16(self.principal.len(), "principal")?);
        v.extend_from_slice(&self.etag);
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.content_type);
        v.extend_from_slice(&self.principal);
        for (n, val) in &self.user_metadata {
            v.extend_from_slice(&len16(n.len(), "metadata name")?);
            v.extend_from_slice(&len16(val.len(), "metadata value")?);
            v.extend_from_slice(n);
            v.extend_from_slice(val);
        }
        for r in &self.records {
            v.extend_from_slice(&r.record_id);
            v.extend_from_slice(&encode_locator(&r.locator)?);
        }
        if v.len() > MAX_OBJECT_META_LEN {
            return Err(FormatError::LengthOverflow("OBJECT_META over its bound"));
        }
        Ok(v)
    }

    /// Decodes a value from a CRC-verified header: every rule broken here was written that way (unsupported, never
    /// torn; SEAM-04 0.3 §3.9).
    ///
    /// # Errors
    /// `Unsupported` for a wrong magic, version or state, reserved bytes set, a bound broken, a length that does not
    /// account for every byte; the locator codec's errors.
    pub fn decode(b: &[u8]) -> Result<Self, FormatError> {
        let bad = FormatError::Unsupported("malformed OBJECT_META");
        if b.len() < FIXED || b.len() > MAX_OBJECT_META_LEN {
            return Err(bad);
        }
        let mut r = Reader { b, at: 0 };
        if r.take(8)? != MAGIC || r.u16()? != VERSION || r.take(1)? != [STATE_COMMITTED] {
            return Err(bad);
        }
        let carrier_is_object = match r.take(1)? {
            [0] => false,
            [1] => true,
            _ => return Err(bad),
        };
        if r.take(4)?.iter().any(|&x| x != 0) {
            return Err(bad);
        }
        let bucket = r.id()?;
        let generation = r.id()?;
        let commit_id = r.id()?;
        let manifest_id = r.id()?;
        let policy_generation = r.u64()?;
        let placement_generation = r.u64()?;
        let committed_at_ns = i64::from_le_bytes(r.arr::<8>()?);
        let logical_length = r.u64()?;
        let sha256 = r.arr::<32>()?;
        let (etag_len, key_len, ct_len) = (r.u16()?, r.u16()?, r.u16()?);
        let (meta_count, record_count, principal_len) = (r.u16()?, r.u16()?, r.u16()?);
        if principal_len == 0
            || usize::from(principal_len) > MAX_PRINCIPAL
            || usize::from(etag_len) > MAX_ETAG
            || key_len == 0
            || usize::from(key_len) > MAX_KEY
            || usize::from(ct_len) > MAX_CONTENT_TYPE
            || (record_count == 0) != carrier_is_object
        {
            return Err(bad);
        }
        let etag = r.take(usize::from(etag_len))?.to_vec();
        let key = r.take(usize::from(key_len))?.to_vec();
        let content_type = r.take(usize::from(ct_len))?.to_vec();
        let principal = r.take(usize::from(principal_len))?.to_vec();
        let mut user_metadata = Vec::with_capacity(usize::from(meta_count));
        for _ in 0..meta_count {
            let (n, v) = (r.u16()?, r.u16()?);
            let name = r.take(usize::from(n))?.to_vec();
            user_metadata.push((name, r.take(usize::from(v))?.to_vec()));
        }
        let mut records = Vec::with_capacity(usize::from(record_count));
        for _ in 0..record_count {
            let record_id = r.id()?;
            let locator = decode_locator(r.take(LOCATOR_LEN)?)?;
            records.push(MetaRecordRef { record_id, locator });
        }
        if r.at != b.len() {
            return Err(bad);
        }
        Ok(Self {
            bucket,
            generation,
            commit_id,
            manifest_id,
            policy_generation,
            placement_generation,
            committed_at_ns,
            logical_length,
            sha256,
            etag,
            key,
            content_type,
            principal,
            user_metadata,
            records,
            carrier_is_object,
        })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(FormatError::Unsupported("malformed OBJECT_META"))?;
        let s = self
            .b
            .get(self.at..end)
            .ok_or(FormatError::Unsupported("malformed OBJECT_META"))?;
        self.at = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], FormatError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn id(&mut self) -> Result<[u8; 16], FormatError> {
        self.arr::<16>()
    }
    fn u16(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.arr::<2>()?))
    }
    fn u64(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.arr::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loc() -> RecordLocatorV1 {
        RecordLocatorV1 {
            span_len: 4096,
            offset: 65536,
            segment_generation: 1,
            pool_id: [1; 16],
            allocation_id: [2; 16],
            segment_id: [3; 16],
            prefix_crc: 7,
        }
    }

    fn meta() -> ObjectMetaV1 {
        ObjectMetaV1 {
            bucket: [4; 16],
            generation: [5; 16],
            commit_id: [6; 16],
            manifest_id: [7; 16],
            policy_generation: 3,
            placement_generation: 1,
            committed_at_ns: 1_794_000_000_000_000_000,
            logical_length: 65536,
            sha256: [8; 32],
            etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
            key: b"warp/obj-1".to_vec(),
            content_type: b"application/octet-stream".to_vec(),
            principal: vec![10; 59],
            user_metadata: vec![(b"a".to_vec(), b"1".to_vec())],
            records: vec![MetaRecordRef {
                record_id: [9; 16],
                locator: loc(),
            }],
            carrier_is_object: false,
        }
    }

    #[test]
    fn object_meta_round_trips_and_refuses_every_trailing_or_missing_byte() {
        let m = meta();
        let v = m.encode().expect("encode");
        assert_eq!(ObjectMetaV1::decode(&v).expect("decode"), m);
        // the paired negatives: one byte more, one byte less, a cleared commit mark, a reserved byte set
        let mut long = v.clone();
        long.push(0);
        assert!(ObjectMetaV1::decode(&long).is_err());
        let short = v.split_last().map(|(_, s)| s).expect("non-empty");
        assert!(ObjectMetaV1::decode(short).is_err());
        let mut unmarked = v.clone();
        *unmarked.get_mut(10).expect("state byte") = 0;
        assert!(ObjectMetaV1::decode(&unmarked).is_err());
        let mut reserved = v.clone();
        *reserved.get_mut(12).expect("reserved byte") = 1;
        assert!(ObjectMetaV1::decode(&reserved).is_err());
        // no principal: replay could mint no context for it
        let mut nobody = v.clone();
        nobody
            .get_mut(FIXED - 2..FIXED)
            .expect("principal_len")
            .copy_from_slice(&[0, 0]);
        assert!(ObjectMetaV1::decode(&nobody).is_err());
        let mut m0 = meta();
        m0.principal.clear();
        assert!(m0.encode().is_err());
        // a carrier flag that disagrees with the record list (the 2-sync form lists its records)
        let mut carrier = v;
        *carrier.get_mut(11).expect("carrier byte") = 1;
        assert!(ObjectMetaV1::decode(&carrier).is_err());
    }

    /// The 1-sync form: the carrier is the object, no record list; round-trips, and the carrier byte cleared (a
    /// 2-sync value with no records) or out of range is refused.
    #[test]
    fn the_one_sync_form_names_its_carrier_and_lists_no_record() {
        let mut m = meta();
        m.records.clear();
        m.carrier_is_object = true;
        let v = m.encode().expect("encode");
        assert_eq!(ObjectMetaV1::decode(&v).expect("decode"), m);
        for bad in [0u8, 2] {
            let mut w = v.clone();
            *w.get_mut(11).expect("carrier byte") = bad;
            assert!(ObjectMetaV1::decode(&w).is_err(), "carrier {bad}");
        }
        m.carrier_is_object = false;
        assert!(m.encode().is_err(), "a 2-sync value must list its records");
    }

    #[test]
    fn object_meta_over_its_bound_is_refused_at_encode() {
        let mut m = meta();
        m.user_metadata = (0..40u8)
            .map(|i| (vec![b'a' + i % 26; 100], vec![0; 100]))
            .collect();
        assert!(matches!(m.encode(), Err(FormatError::LengthOverflow(_))));
        m.key.clear();
        assert!(m.encode().is_err());
    }
}
