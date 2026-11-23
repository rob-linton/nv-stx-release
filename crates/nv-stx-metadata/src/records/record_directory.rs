//! SEAM-03 §3.6.3 / §3.6.11 (0.13): the RecordDirectory `0x22` body v1 (`schema_id` 0x0307), mirroring
//! `schemas/records/md/record-directory.v1.proto`, and the ManifestPage `0x20` inline body (`schema_id` 0x0401, the
//! SEAM-04 §3.13 page bytes verbatim).
//!
//! Hand-written from the `.proto`, held to it by the golden fixtures in `schemas/records/md/fixtures/record-bodies/v1/`
//! (laid without a protobuf library by `tools/fixture-ref/md_record_bodies.py`). Decoding and encoding use
//! [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode, the canonical re-encode
//! check (R4), then [`Body::check`] (R1-R2, R9-R11, and the S4.32 coverage rule for field 16). The key half of R9
//! (`record_id` equals the key's) is `Record::self_key`, which CP-019 checks against the stored key.
//!
//! Field 16 stays at `schema_version` 1 behind the ClusterMembership protocol floor (S4.32 S5a, the SEAM-03 grant of
//! 21 November 2026): R4 makes a decoder from before it refuse a row carrying it (`MD_VALUE_MALFORMED`), so it is
//! written only under [`coverage_writable`], and only nv-stx-storage, which joins the membership record, decodes 0x22
//! bodies (`tests/s432_coverage_oracle.rs`).

use super::publication::{Body, at_most, bad, id, in_range, required_enum};
use crate::error::MdCodecError;
use nv_stx_types::name::ObjectKey;

/// `schema_id` of RecordDirectoryEntry v1.
pub const RECORD_DIRECTORY_SCHEMA_ID: u16 = 0x0307;
/// `schema_version` of RecordDirectoryEntry (its own, not the publication bodies').
pub const RECORD_DIRECTORY_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of the SEAM-04 manifest page body (assigned by SEAM-04 0.11 §3.13); `schema_version` =
/// `page_format_version`.
pub const MANIFEST_PAGE_SCHEMA_ID: u16 = 0x0401;
/// SEAM-04 `page_format_version` 1, the only one this subset stores.
pub const MANIFEST_PAGE_FORMAT_V1: u16 = 1;
/// SEAM-04 §3.13 `max_page_bytes` (OD-PF-07, closed).
pub const MAX_MANIFEST_PAGE_BYTES: usize = 32 * 1024;
/// R11 bounds.
pub const MAX_PLACEMENTS: usize = 8;
pub const LOCATOR_LEN: usize = 80;
pub const KEY_REF_LEN: usize = 96;
pub const MAX_FINGERPRINT_LEN: usize = 64;

/// SEAM-02 §3.11 representation tag.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct ReprTag {
    #[prost(uint32, tag = "1")]
    pub code: u32,
    #[prost(uint32, tag = "2")]
    pub version: u32,
}

impl ReprTag {
    /// R10: a non-zero u16 code of `family` (its high byte) and a u16 version.
    fn check(&self, family: u32, what: &'static str) -> Result<(), MdCodecError> {
        in_range(self.code, 1, 0xFFFF, what)?;
        in_range(self.version, 0, 0xFFFF, what)?;
        if self.code >> 8 != family || self.code & 0xFF == 0 {
            return Err(bad(what));
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RecordRepresentation {
    #[prost(message, optional, tag = "1")]
    pub compression: Option<ReprTag>,
    #[prost(message, optional, tag = "2")]
    pub encryption: Option<ReprTag>,
    #[prost(message, optional, tag = "3")]
    pub chunking: Option<ReprTag>,
    #[prost(uint32, tag = "4")]
    pub representation_version: u32,
    #[prost(uint32, tag = "5")]
    pub checksum_code: u32,
}

impl RecordRepresentation {
    fn check(&self) -> Result<(), MdCodecError> {
        let tag = |t: &Option<ReprTag>, family, what| {
            t.as_ref().ok_or_else(|| bad(what))?.check(family, what)
        };
        tag(
            &self.compression,
            0x01,
            "compression is not a 0x01xx ReprTag",
        )?;
        tag(&self.encryption, 0x02, "encryption is not a 0x02xx ReprTag")?;
        tag(&self.chunking, 0x03, "chunking is not a 0x03xx ReprTag")?;
        in_range(
            self.representation_version,
            1,
            0xFFFF,
            "representation_version",
        )?;
        in_range(self.checksum_code, 1, 0xFFFF, "checksum_code")
    }
}

/// §3.6.3 `protection_state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ProtectionState {
    Unspecified = 0,
    Staged = 1,
    Protected = 2,
    UnderProtected = 3,
    Retiring = 4,
    Retired = 5,
}

/// One physical copy (kind-1 segment-copy locator in v1).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Placement {
    #[prost(bytes = "vec", tag = "1")]
    pub node_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub pool_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub locator: Vec<u8>,
    /// The namespace placement-policy generation at placement (SEAM-05 INV-IO-35 reading of 16 November 2026). A
    /// relocation, compaction or repair swap keeps it: the swap's new generation is the row's `put_if_revision`
    /// revision and the copy's new `allocation_generation`, with the old copy released only after commit and grace.
    #[prost(uint64, tag = "4")]
    pub placement_generation: u64,
    #[prost(uint64, tag = "5")]
    pub allocation_generation: u64,
    #[prost(uint32, tag = "6")]
    pub flush_profile: u32,
    #[prost(uint32, tag = "7")]
    pub qualification: u32,
    #[prost(uint64, tag = "8")]
    pub writer_epoch: u64,
}

impl Placement {
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.node_id,
            "placement node_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.pool_id,
            "placement pool_id is not a 16-byte non-zero id",
        )?;
        // SEAM-03 INV-MD-38: R10, the SEAM-04 locator is exactly 80 bytes; MD never interprets it (SEAM-04 §3.14)
        if self.locator.len() != LOCATOR_LEN {
            return Err(bad("placement locator is not 80 bytes"));
        }
        if self.allocation_generation == 0 || self.writer_epoch == 0 {
            return Err(bad("placement allocation_generation or writer_epoch is 0"));
        }
        in_range(self.flush_profile, 1, 0xFFFF, "placement flush_profile")?;
        in_range(self.qualification, 1, 0xFFFF, "placement qualification")
    }
}

/// Reserved for EC (M2); absent in v1 (R11).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct StripeRef {
    #[prost(bytes = "vec", tag = "1")]
    pub stripe_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub member_index: u32,
}

/// `0x0307`, family `0x22`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct RecordDirectoryEntry {
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub security_domain: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub representation: Option<RecordRepresentation>,
    #[prost(uint64, tag = "4")]
    pub logical_length: u64,
    #[prost(uint64, tag = "5")]
    pub stored_length: u64,
    #[prost(message, repeated, tag = "6")]
    pub placements: Vec<Placement>,
    #[prost(enumeration = "ProtectionState", tag = "7")]
    pub protection_state: i32,
    #[prost(uint64, tag = "8")]
    pub live_generation: u64,
    #[prost(uint64, optional, tag = "9")]
    pub retiring_since_ts: Option<u64>,
    #[prost(uint32, tag = "10")]
    pub pin_count_hint: u32,
    #[prost(bytes = "vec", tag = "11")]
    pub key_ref: Vec<u8>,
    #[prost(bytes = "vec", tag = "12")]
    pub fingerprint: Vec<u8>,
    #[prost(message, optional, tag = "13")]
    pub stripe: Option<StripeRef>,
    #[prost(uint64, tag = "14")]
    pub protection_receipt_generation: u64,
    #[prost(uint32, tag = "15")]
    pub payload_crc32c: u32,
    /// S4.32 S5a: the record's cross-server coverage; `None` before S4.32 and on a 1-member `local-dev` cluster. Decoded
    /// only: a writer sets it only where [`coverage_writable`] holds for the record's floor (S5).
    #[prost(message, optional, tag = "16")]
    pub coverage: Option<ProtectionCoverage>,
}

/// S4.32 §3.6: SEAM-11 §3.12 `DomainLevel`, in its order (`record-directory.v1.proto` `CoverageLevel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum CoverageLevel {
    Unspecified = 0,
    Pool = 1,
    Node = 2,
    Server = 3,
    Rack = 4,
    Site = 5,
}

/// S4.32 §3.6 field 16: the coverage a record really has, beside (never instead of) `protection_state`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ProtectionCoverage {
    /// Below the policy's target layout (cases D2, D1 and U).
    #[prost(bool, tag = "1")]
    pub below_policy: bool,
    /// Distinct servers holding a placement; 0 when unbound.
    #[prost(uint32, tag = "2")]
    pub distinct_servers: u32,
    /// Whole-server losses the data survives.
    #[prost(uint32, tag = "3")]
    pub tolerated_servers: u32,
    #[prost(enumeration = "CoverageLevel", tag = "4")]
    pub level: i32,
}

impl ProtectionCoverage {
    /// The S4.32 coverage rule (S5a; the docs PR numbers it in §3.6.11): `level` required and known; `distinct_servers`
    /// at most `placements`; `tolerated_servers` below `distinct_servers` (0 when that is 0).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the rule broken.
    fn check(&self, placements: usize) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: an absent or unknown level is refused, never read as some level
        required_enum::<CoverageLevel>(self.level, "coverage level unspecified or unknown")?;
        if !usize::try_from(self.distinct_servers).is_ok_and(|d| d <= placements) {
            return Err(bad("coverage distinct_servers above the placements"));
        }
        if self.tolerated_servers >= self.distinct_servers.max(1) {
            return Err(bad("coverage tolerated_servers not below distinct_servers"));
        }
        Ok(())
    }
}

/// S4.32 S5a: whether a record write may set [`RecordDirectoryEntry::coverage`] under a ClusterMembership record whose
/// `protocol_floor` is `floor`, read in the writing transaction (never this binary's own protocol): only at
/// [`super::cluster_membership::COVERAGE_PROTOCOL`] or above, where every member that may hold an ack decodes field 16.
/// Below it a protocol-4 binary writes the row byte-identical to a protocol-3 binary's.
#[must_use]
pub fn coverage_writable(floor: u32) -> bool {
    floor >= super::cluster_membership::COVERAGE_PROTOCOL
}

impl RecordDirectoryEntry {
    /// The decoded `protection_state`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for code 0 or an unknown code.
    pub fn state(&self) -> Result<ProtectionState, MdCodecError> {
        required_enum(
            self.protection_state,
            "protection_state unspecified or unknown",
        )
    }

    /// (S4.18 T2-1e, SEAM-24 §3.7.4 and the SEAM-24 owner's ruling R-e6) The body a backup snapshot carries for this
    /// row: identity, representation, lengths, state and `key_ref` as stored, with `placements` empty and no `stripe`
    /// (a restore re-places the record under its RecordId). Canonical protobuf, but never a storable value: it breaks
    /// R11 (placements 1..=8) on purpose, so it is only ever framed into a snapshot part, never written to the store.
    #[must_use]
    pub fn snapshot_body(&self) -> Vec<u8> {
        use prost::Message as _;
        // never a locator or stripe (a place on a pool) in a backup: only what restore keeps
        Self {
            placements: Vec::new(),
            stripe: None,
            ..self.clone()
        }
        .encode_to_vec()
    }
}

/// (S4.18 T4-3f-2a) One RecordDirectory `0x22` row of a backup snapshot batch ([`snapshot_records`]): where it sits in
/// the batch, its record, its §3.5 value header as stored at the source (kept verbatim at the fill, ruling Q1) and its
/// [`RecordDirectoryEntry::decode_snapshot`] body.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotRecordRow {
    /// The row's position in the batch, `0..`.
    pub index: usize,
    /// The record ID the key names (and the body, R9).
    pub record_id: [u8; 16],
    /// The stored value header.
    pub header: crate::value::ValueHeader,
    /// The snapshot body.
    pub entry: RecordDirectoryEntry,
    /// (item 4, `reserve_record`) The key the row would have in the live namespace domain (an ObjectGroup `0xE7` row's
    /// bucket, object key and record), for a point get of exactly it; `None` for a top-level `0x22` row, which no
    /// writer on main produces since D37 K2.
    pub live_key: Option<crate::authority::RecordDirectoryKey>,
}

/// (S4.18 T4-3f-2a) The RecordDirectory `0x22` rows among one snapshot batch's `rows` (`family`, key tuple after the
/// family byte, §3.5 value) of `tenant`/`namespace`, top-level or under an ObjectGroup `0xE7` key, found by SEAM-03's
/// own key validation (`record_family`), each value decoded under its namespace key and its body by
/// [`RecordDirectoryEntry::decode_snapshot`]. Rows of other families are skipped, never decoded here.
///
/// # Errors
/// `MD_KEY_MALFORMED` for a key the registry refuses; the value decode's error (`MD_OWNERSHIP_MISMATCH` for another
/// owner's stamp); `MD_VALUE_MALFORMED` for a body that is not a snapshot body of the key's record.
pub fn snapshot_records(
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    rows: &[(u8, &[u8], &[u8])],
) -> Result<Vec<SnapshotRecordRow>, MdCodecError> {
    use crate::key::{FAMILY_OBJECT_GROUP, KeyBuf};
    let mut out = Vec::new();
    for (index, &(family, tuple, value)) in rows.iter().enumerate() {
        let mut key = KeyBuf::namespace(tenant, namespace, family)?.finish()?;
        key.extend_from_slice(tuple);
        // SEAM-03 INV-MD-06: the record family comes from the registry's key validation, never an ad-hoc parse
        let (kh, _) = crate::families::validate_key(&key)?;
        if kh.record_family != FAMILY_RECORD_DIRECTORY {
            continue;
        }
        let (_, mut r) = crate::key::read_header(&key)?;
        let group = if kh.family == FAMILY_OBJECT_GROUP {
            let bucket = r.id()?;
            let object = r.esc()?;
            r.byte()?;
            Some((bucket, object))
        } else {
            None
        };
        let record_id = r.id()?;
        r.finish()?;
        let live_key = match group {
            Some((bucket, object)) => Some(crate::authority::RecordDirectoryKey {
                bucket: nv_stx_types::id::BucketId::from_bytes(bucket)
                    .map_err(|_| bad("RecordDirectory key names no bucket"))?,
                key: nv_stx_types::name::ObjectKey::from_wire_bytes(&object)
                    .map_err(|_| bad("RecordDirectory key names no object key"))?,
                record: nv_stx_types::id::RecordId::from_bytes(record_id)
                    .map_err(|_| bad("RecordDirectory key names no record"))?,
            }),
            None => None,
        };
        // SEAM-03 INV-MD-05: the value decodes under the namespace key it was backed up from, its owner that key's
        let v = crate::value::decode_value(&kh, value, &[])?;
        if v.header.schema_id != RECORD_DIRECTORY_SCHEMA_ID {
            return Err(bad("RecordDirectory value of another schema"));
        }
        let entry = RecordDirectoryEntry::decode_snapshot(&record_id, &v.body)?;
        out.push(SnapshotRecordRow {
            index,
            record_id,
            header: v.header,
            entry,
            live_key,
        });
    }
    Ok(out)
}

/// The RecordDirectory family byte.
const FAMILY_RECORD_DIRECTORY: u8 = 0x22;

impl RecordDirectoryEntry {
    /// (S4.18 T4-3f-2a) Decodes a backup snapshot body ([`Self::snapshot_body`]) of record `record_id`: wire decode,
    /// the canonical re-encode check (R4), then every [`Body::check`] rule EXCEPT R11's placement count, which a
    /// snapshot body breaks on purpose. It must hold no placement and no stripe (a striped record is never backed
    /// up). A coverage it carries describes the SOURCE's placements: its level must be known, and the fill drops it.
    /// The stored-row decode ([`super::publication::decode_body`]) keeps refusing an empty placement list.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for bytes that do not decode, are not canonical, break a rule, name another record, or
    /// hold a placement or a stripe.
    pub fn decode_snapshot(record_id: &[u8; 16], body: &[u8]) -> Result<Self, MdCodecError> {
        use prost::Message as _;
        let e = Self::decode(body).map_err(|_| bad("body does not decode"))?;
        // SEAM-03 INV-MD-38: R4, one encoding per body; an unknown field is refused, never stripped
        if e.encode_to_vec() != body {
            return Err(bad("body is not in canonical form"));
        }
        if e.record_id.as_slice() != record_id.as_slice() {
            return Err(bad("record_id differs from the key's"));
        }
        // SEAM-03 INV-MD-38: a snapshot body carries no place on a pool: no placement, no stripe (R11, snapshot half)
        if !e.placements.is_empty() || e.stripe.is_some() {
            return Err(bad("a snapshot body holds a placement or a stripe"));
        }
        e.check_fields(true)?;
        Ok(e)
    }

    /// (S4.18 T4-3f-2a, the SEAM-24 owner's rulings Q-S24-2 and Q-S03-1) The row a restore stages for this snapshot
    /// body: `placements` exactly as given (the restored copies' receipts placed by object-io's `placement`, the one
    /// PUT uses, under the namespace's current placement generation: nv-stx's Q-S05-2 ruling), `stripe` none and
    /// `coverage` ALWAYS none (the carried value describes the source's placements; none means not covered, the S4.32
    /// pre-S5 meaning, to every reader). Every other field is kept, then the full [`Body::check`] (R11 included) runs.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a result that breaks a rule (no placement, more than 8, a malformed placement).
    pub fn fill(&self, placements: Vec<Placement>) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-38: coverage is never carried across clusters: unknown until the destination proves its own
        let filled = Self {
            placements,
            stripe: None,
            coverage: None,
            ..self.clone()
        };
        filled.check()?;
        Ok(filled)
    }

    /// The [`Body::check`] rules; `snapshot` skips R11's placement count and holds a coverage only to its level.
    fn check_fields(&self, snapshot: bool) -> Result<(), MdCodecError> {
        // R9 (body half): ids; the key half is Record::self_key, checked by the store against the stored key
        id(&self.record_id, "record_id is not a 16-byte non-zero id")?;
        id(
            &self.security_domain,
            "security_domain is not a 16-byte non-zero id",
        )?;
        // R10
        self.representation
            .as_ref()
            .ok_or_else(|| bad("representation is absent"))?
            .check()?;
        let state = self.state()?;
        if self.live_generation == 0 {
            return Err(bad("live_generation is 0"));
        }
        if self.stored_length == 0 {
            return Err(bad("stored_length is 0"));
        }
        // R11
        if !snapshot && (self.placements.is_empty() || self.placements.len() > MAX_PLACEMENTS) {
            return Err(bad("placements outside 1..=8"));
        }
        for p in &self.placements {
            p.check()?;
        }
        if !(self.key_ref.is_empty() || self.key_ref.len() == KEY_REF_LEN) {
            return Err(bad("key_ref is not 96 bytes"));
        }
        at_most(
            &self.fingerprint,
            MAX_FINGERPRINT_LEN,
            "fingerprint above 64 bytes",
        )?;
        let retiring = matches!(state, ProtectionState::Retiring | ProtectionState::Retired);
        if retiring != self.retiring_since_ts.is_some() {
            return Err(bad(
                "retiring_since_ts present exactly for Retiring or Retired",
            ));
        }
        if let Some(s) = &self.stripe {
            check_stripe(s)?;
        }
        // the S4.32 coverage rule (S5a): field 16, when present; a snapshot's names the source's placements (≤ 8)
        if let Some(c) = &self.coverage {
            c.check(if snapshot {
                MAX_PLACEMENTS
            } else {
                self.placements.len()
            })?;
        }
        Ok(())
    }
}

impl Body for RecordDirectoryEntry {
    const SCHEMA_ID: u16 = RECORD_DIRECTORY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.check_fields(false)
    }
}

/// R11's stripe rule without `ec-provisional`: a stripe reference is not part of v1 (EC is M2).
#[cfg(not(feature = "ec-provisional"))]
fn check_stripe(_s: &StripeRef) -> Result<(), MdCodecError> {
    Err(bad("stripe is not part of v1 (EC is M2)"))
}

/// R11's stripe rule under `ec-provisional` (S4.12 slice 1, XO approval of 12 November 2026; scheme 0x8001 registered,
/// SEAM-04 owner ruling 21 Nov): a SEAM-02 `EcGroupId` (16 bytes, non-zero) and a member index of a GF(2^8) stripe
/// (below 255). The layout itself is the StripeDescriptor `0x25` row.
#[cfg(feature = "ec-provisional")]
fn check_stripe(s: &StripeRef) -> Result<(), MdCodecError> {
    id(&s.stripe_id, "stripe_id is not a 16-byte non-zero id")?;
    in_range(s.member_index, 0, 254, "stripe member_index")
}

/// `schema_id` of the StripeDescriptor `0x25` body: the SEAM-04 §3.12 descriptor bytes verbatim (S4.12 slice 1, in
/// SEAM-04's `0x04xx` range beside the manifest page's 0x0401; `schema_version` = the descriptor's format version).
#[cfg(feature = "ec-provisional")]
pub const STRIPE_DESCRIPTOR_SCHEMA_ID: u16 = 0x0402;
/// The descriptor format version this subset stores (SEAM-04 §3.12 v1).
#[cfg(feature = "ec-provisional")]
pub const STRIPE_DESCRIPTOR_FORMAT_V1: u16 = 1;
/// The largest descriptor of 255 members: 120 + 255 × 40 + 36 bytes (SEAM-04 §3.12).
#[cfg(feature = "ec-provisional")]
pub const MAX_STRIPE_DESCRIPTOR_BYTES: usize = 120 + 255 * 40 + 36;

/// The StripeDescriptor `0x25` body (S4.12 slice 1): the SEAM-04 §3.12 descriptor bytes, stored and returned verbatim,
/// as ManifestPage's page bytes are. MD checks only the bound and the magic; the reader decodes the descriptor with
/// SEAM-04 and checks it against the directory rows that name it.
#[cfg(feature = "ec-provisional")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeDescriptorBody(Vec<u8>);

#[cfg(feature = "ec-provisional")]
impl StripeDescriptorBody {
    /// Wraps descriptor bytes after the bound and magic check.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an empty or over-long value, or one that does not start with `b"NVSTXSTR"`.
    pub fn new(bytes: Vec<u8>) -> Result<Self, MdCodecError> {
        if bytes.len() > MAX_STRIPE_DESCRIPTOR_BYTES || !bytes.starts_with(b"NVSTXSTR") {
            return Err(bad(
                "stripe descriptor is not a SEAM-04 descriptor within its bound",
            ));
        }
        Ok(Self(bytes))
    }

    /// The descriptor bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// `schema_id` of RecordOwner v1 (D37 K2; 0x0318/0x0319 are PluginBinding's, 0x031A DeploymentDescriptor's).
pub const RECORD_OWNER_SCHEMA_ID: u16 = 0x031B;
/// `schema_version` of RecordOwner.
pub const RECORD_OWNER_SCHEMA_VERSION: u16 = 1;

/// RecordOwner `0x2B` v1 (D37 key layout K-2): the intent row `0x2B ‖ record_id → {bucket, key, generation,
/// staging_lease}`, written in its own transaction before the record's grouped RecordDirectory `0x22` entry, so a
/// reader holding only the record ID (the segment sweep) finds the object group the entry lives in. It outlives every
/// directory entry of its record: retire and flip never delete it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RecordOwner {
    /// RecordId; equals the key's record_id (R9).
    #[prost(bytes = "vec", tag = "1")]
    pub record_id: Vec<u8>,
    /// BucketId of the object whose group holds the directory entry.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket_id: Vec<u8>,
    /// The object key, as SEAM-02 `ObjectKey` bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    /// InternalGenerationId of the attempt that wrote the record.
    #[prost(bytes = "vec", tag = "4")]
    pub generation: Vec<u8>,
    /// StagingLeaseId of that attempt.
    #[prost(bytes = "vec", tag = "5")]
    pub staging_lease: Vec<u8>,
}

impl Body for RecordOwner {
    const SCHEMA_ID: u16 = RECORD_OWNER_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.record_id, "record_id is not a 16-byte non-zero id")?;
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        // SEAM-03 INV-MD-09: the key is the exact SEAM-02 ObjectKey bytes, never normalized or truncated
        ObjectKey::from_wire_bytes(&self.key).map_err(|_| bad("key is not a SEAM-02 ObjectKey"))?;
        id(&self.generation, "generation is not a 16-byte non-zero id")?;
        id(
            &self.staging_lease,
            "staging_lease is not a 16-byte non-zero id",
        )
    }
}

/// `schema_id` of RecordPin v1 (S4.2 task 4; 0x032A/0x032B are FolderSecurity's, S4.7).
pub const RECORD_PIN_SCHEMA_ID: u16 = 0x032C;
/// `schema_version` of RecordPin.
pub const RECORD_PIN_SCHEMA_VERSION: u16 = 1;

/// RecordPin `0x23` `pin_kind` (SEAM-03 §3.6.3 L841): what holds the pin, and so what its `holder` ID names. The key
/// carries the code as one byte; 0 and any other code are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum PinKind {
    /// A published version reuses the record; holder = its `InternalGenerationId`.
    Version = 1,
    /// A multipart upload's part reuses it; holder = the `UploadId`.
    Upload = 2,
    /// A staging attempt reuses it before publication; holder = the `StagingLeaseId`.
    Staging = 3,
    /// A backup checkpoint holds it; holder = the checkpoint ID.
    Backup = 4,
    /// A snapshot reader holds it; holder = the `MvccLeaseId`.
    Snapshot = 5,
}

impl TryFrom<u8> for PinKind {
    type Error = MdCodecError;
    fn try_from(v: u8) -> Result<Self, MdCodecError> {
        Ok(match v {
            1 => Self::Version,
            2 => Self::Upload,
            3 => Self::Staging,
            4 => Self::Backup,
            5 => Self::Snapshot,
            _ => return Err(bad("pin_kind unspecified or unknown")),
        })
    }
}

/// RecordPin `0x23` v1 (SEAM-03 §3.15): one holder's reuse pin on a record, key `0x23 ‖ record_id ‖ pin_kind ‖
/// holder`. Written beside the RecordDirectory entry's `pin_count_hint + 1` under `Guard::RecordLive`, in the pin
/// transaction, so it never outlives a retire it lost to. Reclamation waits for every pin of the record.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RecordPin {
    /// The entry's `live_generation` the pin was admitted against (≥ 1).
    #[prost(uint64, tag = "1")]
    pub live_generation_at_pin: u64,
    /// When the pin was taken, ns since the Unix epoch, from the writer's clock (informational; never ordering).
    #[prost(int64, tag = "2")]
    pub created_ns: i64,
    /// When an abandoned pin may be swept, ns; absent = held until its holder releases it.
    #[prost(int64, optional, tag = "3")]
    pub expires_ns: Option<i64>,
}

impl Body for RecordPin {
    const SCHEMA_ID: u16 = RECORD_PIN_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.live_generation_at_pin == 0 {
            return Err(bad("live_generation_at_pin is 0"));
        }
        if self.created_ns < 0 {
            return Err(bad("created_ns is negative"));
        }
        match self.expires_ns {
            Some(e) if e <= self.created_ns => Err(bad("expires_ns is not after created_ns")),
            _ => Ok(()),
        }
    }
}

/// `schema_id` of SupersedingEnvelope v1 (S4.3 PR-B; pilot allocation, nv-stx5 (SEAM-03 owner), 15 November 2026:
/// 0x033A is MemberLease, 0x033B ClusterMembership, 0x033C TenantInstallation).
pub const SUPERSEDING_ENVELOPE_SCHEMA_ID: u16 = 0x033D;
/// `schema_version` of SupersedingEnvelope.
pub const SUPERSEDING_ENVELOPE_SCHEMA_VERSION: u16 = 1;
/// The SEAM-04 KEY_CONTEXT TLV value length (SEAM-15 §3.7.1).
pub const KEY_CONTEXT_LEN: usize = 40;
/// The largest WRAPPED_DEK value SEAM-15 §3.13 carries (`UnwrapDeks`/`RewrapEnvelopes` items, 1..=512 bytes).
pub const MAX_WRAPPED_DEK_LEN: usize = 512;
/// The `key_id` and `key_version` of a SEAM-15 `KeyRef v1` (96 bytes: struct code, schema version, authority, tenant,
/// namespace, security domain, purpose, reserved, then `key_id` at 72..88 and `version` big-endian at 88..96).
const KEY_REF_KEY_ID: core::ops::Range<usize> = 72..88;
const KEY_REF_VERSION: core::ops::Range<usize> = 88..96;

/// SupersedingEnvelope `0x26` v1 (SEAM-03 §3.6.3 L817; SEAM-04 OD-PF-18 (b), INV-PF-19/-20; S4.3 PR-B): a same-profile
/// rewrap's new envelope of one record, key `0x26 ‖ record_id ‖ key_id ‖ inv_u64(key_version)`, so a record's newest
/// rewrap sorts first. A rewrap writes only this row; the record and its segment are never rewritten (CT-PF-45). A
/// reader takes the newest row whose `key_context` equals the record's KEY_CONTEXT byte for byte, else the record's
/// own envelope (SEAM-15 §3.7).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SupersedingEnvelope {
    /// The record's KEY_CONTEXT TLV value (40 bytes), unchanged by a rewrap.
    #[prost(bytes = "vec", tag = "1")]
    pub key_context: Vec<u8>,
    /// The new WRAPPED_DEK TLV value (1..=512 bytes), under `key_ref`.
    #[prost(bytes = "vec", tag = "2")]
    pub wrapped_dek_value: Vec<u8>,
    /// The SEAM-15 `KeyRef v1` (96 bytes) the envelope is wrapped under; its `key_id` and `version` are the key's.
    #[prost(bytes = "vec", tag = "3")]
    pub key_ref: Vec<u8>,
    /// `created_stamp.commit_ts`: the writing transaction's start timestamp (a lower bound of its commit; never 0).
    #[prost(uint64, tag = "4")]
    pub commit_ts: u64,
    /// `created_stamp.at_ms`: the writer's clock, Unix ms (informational; never ordering).
    #[prost(uint64, tag = "5")]
    pub at_ms: u64,
}

impl SupersedingEnvelope {
    /// The `key_id` and `key_version` the body's `key_ref` names (`None` for a `key_ref` that is not 96 bytes).
    #[must_use]
    pub fn key_of_ref(&self) -> Option<([u8; 16], u64)> {
        let id = <[u8; 16]>::try_from(self.key_ref.get(KEY_REF_KEY_ID)?).ok()?;
        let v = <[u8; 8]>::try_from(self.key_ref.get(KEY_REF_VERSION)?).ok()?;
        Some((id, u64::from_be_bytes(v)))
    }
}

impl Body for SupersedingEnvelope {
    const SCHEMA_ID: u16 = SUPERSEDING_ENVELOPE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-04 INV-PF-20: the record's own KEY_CONTEXT, exactly; a reader compares it byte for byte
        if self.key_context.len() != KEY_CONTEXT_LEN {
            return Err(bad("key_context is not 40 bytes"));
        }
        if self.wrapped_dek_value.is_empty() || self.wrapped_dek_value.len() > MAX_WRAPPED_DEK_LEN {
            return Err(bad("wrapped_dek_value outside 1..=512 bytes"));
        }
        if self.key_ref.len() != KEY_REF_LEN {
            return Err(bad("key_ref is not 96 bytes"));
        }
        match self.key_of_ref() {
            Some((id, v)) if id != [0; 16] && v != 0 => {}
            _ => return Err(bad("key_ref names no key id or version")),
        }
        if self.commit_ts == 0 {
            return Err(bad("commit_ts is 0"));
        }
        Ok(())
    }
}

/// The ManifestPage `0x20` inline body: the SEAM-04 §3.13 page bytes, stored and returned verbatim (R12). MD checks
/// only the bound; the reader decodes the page with SEAM-04 and checks its owner and digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestPageBody(Vec<u8>);

impl ManifestPageBody {
    /// Wraps page bytes after the R12 bound check.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an empty page or one above 32 KiB.
    pub fn new(bytes: Vec<u8>) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-38: R12, a SEAM-04 page is 1..=32 KiB (OD-PF-07); never stored truncated or empty
        if bytes.is_empty() || bytes.len() > MAX_MANIFEST_PAGE_BYTES {
            return Err(bad("manifest page outside 1..=32 KiB"));
        }
        Ok(Self(bytes))
    }

    /// The page bytes, exactly as written.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The page bytes, exactly as written.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
#[path = "record_directory_tests.rs"]
mod tests;
