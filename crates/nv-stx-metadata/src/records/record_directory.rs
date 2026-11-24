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
    /// S4.32 S5e part 3 (the SEAM-03 owner's ruling and nv-stx7's condition (1), 24 November 2026): the stripe's
    /// member count `k + m`, the bound of a striped row's field-16 `distinct_servers`. Written only beside field 16,
    /// so only at a floor of [`super::cluster_membership::STRIPE_COVERAGE_PROTOCOL`] (a protocol-4 decoder refuses the
    /// unknown tag, R4); 0 (absent) on every other row, which then encodes byte-identical to before.
    #[prost(uint32, tag = "3")]
    pub member_count: u32,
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
    /// The S4.32 coverage rule (S5a; the docs PR numbers it in §3.6.11), over the row's own shape: `level` required and
    /// known; `distinct_servers` at most the row's bound ([`RecordDirectoryEntry::coverage_bound`]: its stripe's member
    /// count `k + m` for a row whose stripe names one, else its placements); `tolerated_servers` below
    /// `distinct_servers` (0 when that is 0). One function serves writer and reader (the codec's `Body::check`).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the rule broken.
    fn check(&self, bound: usize) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: an absent or unknown level is refused, never read as some level
        required_enum::<CoverageLevel>(self.level, "coverage level unspecified or unknown")?;
        if !usize::try_from(self.distinct_servers).is_ok_and(|d| d <= bound) {
            return Err(bad(
                "coverage distinct_servers above the row's placements or stripe members",
            ));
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

/// The most members one stripe has (a GF(2^8) stripe, `member_index` below 255; SEAM-04 §3.12's 255-member
/// descriptor): the most a row's [`StripeRef::member_count`] may say.
pub const STRIPE_MEMBERS_MAX: u32 = 255;

/// S4.32 S5e part 3 (the SEAM-03 owner's ruling of 24 November 2026): whether a write may set
/// [`RecordDirectoryEntry::coverage`] on a row WITH a stripe (an erasure-coded member, whose coverage is its stripe's and
/// so may name more servers than the row's one placement), under a ClusterMembership `protocol_floor` of `floor`: only
/// at [`super::cluster_membership::STRIPE_COVERAGE_PROTOCOL`] or above. A protocol-4 decoder holds every row to its
/// placements and would refuse such a row, so below 5 a stripe row carries no field 16 (byte-identical to before). A
/// row without a stripe keeps [`coverage_writable`].
#[must_use]
pub fn stripe_coverage_writable(floor: u32) -> bool {
    floor >= super::cluster_membership::STRIPE_COVERAGE_PROTOCOL
}

impl RecordDirectoryEntry {
    /// (S4.32 S5e part 3, nv-stx7 condition (1)) The most servers this row's field 16 may name, from the row's OWN
    /// fields, never a caller's: its stripe's member count `k + m` when its stripe carries one
    /// ([`StripeRef::member_count`], within [`STRIPE_MEMBERS_MAX`]); otherwise (no stripe, or a stripe naming no or an
    /// out-of-range count) its placements, the S5a bound.
    #[must_use]
    pub fn coverage_bound(&self) -> usize {
        match self.stripe.as_ref().map(|s| s.member_count) {
            // SEAM-03 INV-MD-38: an erasure-coded member's coverage is its stripe's, bounded by the stripe's members
            Some(n) if (1..=STRIPE_MEMBERS_MAX).contains(&n) => usize::try_from(n).unwrap_or(0),
            _ => self.placements.len(),
        }
    }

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

impl Body for RecordDirectoryEntry {
    const SCHEMA_ID: u16 = RECORD_DIRECTORY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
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
        if self.placements.is_empty() || self.placements.len() > MAX_PLACEMENTS {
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
        // the S4.32 coverage rule (S5a): field 16, when present
        if let Some(c) = &self.coverage {
            c.check(self.coverage_bound())?;
        }
        Ok(())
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
    in_range(s.member_index, 0, 254, "stripe member_index")?;
    // (S4.32 S5e part 3) a member count, when present, names this member among at most 255
    if s.member_count != 0 {
        in_range(
            s.member_count,
            s.member_index.saturating_add(1),
            STRIPE_MEMBERS_MAX,
            "stripe member_count",
        )?;
    }
    Ok(())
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
