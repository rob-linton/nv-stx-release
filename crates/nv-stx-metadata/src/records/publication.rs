//! SEAM-03 §3.6.11 (0.9): body schemas v1 of the publication key set, mirroring `schemas/records/md/publication.v1.proto`.
//!
//! Hand-written from the `.proto` (no xtask protobuf generator exists yet; the nv-stx-extension `rpc::proto` precedent),
//! held to it by the golden fixtures in `schemas/records/md/fixtures/publication-bodies/v1/`, which the independent
//! reference `tools/fixture-ref/md_bodies.py` lays without a protobuf library.
//!
//! [`decode_body`] decodes, then refuses any body that does not re-encode byte for byte (R4), then applies the
//! message's own rules (R1-R3, R5-R8). [`encode_body`] applies the same rules before encoding, so a writer can never
//! store a body a reader would refuse. Every refusal is `MD_VALUE_MALFORMED`.

use crate::error::MdCodecError;
use crate::lb_adapter::release_state_from_code;
pub use crate::value::INLINE_PAYLOAD_MAX;
use nv_stx_types::Cbe;
use nv_stx_types::ProviderAttachment;
use nv_stx_types::processing::{EvidenceState, ReceiptRef, ReleaseState};
use prost::Message;

/// `schema_version` of every v1 body (§3.6.11).
pub const SCHEMA_VERSION: u16 = 1;

/// R5 (0.20): ObjectVersion field 64 is absent or one SEAM-02 `ProviderAttachment`, at most this many bytes.
pub const MAX_PROVIDER_ATTACHMENT_LEN: usize =
    nv_stx_types::attachment::PROVIDER_ATTACHMENT_CBE_MAX;
/// R3 bounds.
pub const MAX_ETAG_LEN: usize = 64;
pub const MAX_USER_METADATA: usize = 2048;
/// R3 (0.22): a user-metadata name is 1..=2,048 bytes, so a version holds at most 2,048 entries.
pub const MAX_USER_METADATA_NAME: usize = 2048;
pub const MAX_SYSTEM_METADATA: usize = 2048;
pub const MAX_CONTENT_TYPE_LEN: usize = 1024;
pub const MAX_CHECKSUMS: usize = 8;
pub const MAX_CHECKSUM_LEN: usize = 64;
pub const MAX_MARKER_KEY_LEN: usize = 4096;
/// `pipeline_digest_alg` 0x01: SHA-256 (§3.4.2 `digest`).
pub const DIGEST_ALG_SHA256: u32 = 0x01;
/// R19 (0.24): ObjectVersion `payload_sha256` is absent or exactly this many bytes (one SHA-256).
pub const PAYLOAD_SHA256_LEN: usize = 32;
/// R6 (S3.3): a release row's `required_receipts` holds at most this many `ReceiptRef`s.
pub const MAX_REQUIRED_RECEIPTS: usize = 32;

pub(crate) fn bad(why: &'static str) -> MdCodecError {
    MdCodecError::ValueMalformed(why)
}

/// R1: exactly 16 bytes, not all zero.
pub(crate) fn id(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if b.len() == 16 && b.iter().any(|x| *x != 0) {
        Ok(())
    } else {
        Err(bad(what))
    }
}

/// R1: absent (empty), or a valid id.
pub(crate) fn opt_id(b: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if b.is_empty() { Ok(()) } else { id(b, what) }
}

pub(crate) fn at_most(b: &[u8], max: usize, what: &'static str) -> Result<(), MdCodecError> {
    if b.len() <= max {
        Ok(())
    } else {
        Err(bad(what))
    }
}

pub(crate) fn in_range(v: u32, lo: u32, hi: u32, what: &'static str) -> Result<(), MdCodecError> {
    if (lo..=hi).contains(&v) {
        Ok(())
    } else {
        Err(bad(what))
    }
}

/// R2: a required enum is a listed, non-zero code.
pub(crate) fn required_enum<E: TryFrom<i32>>(
    v: i32,
    what: &'static str,
) -> Result<E, MdCodecError> {
    if v == 0 {
        return Err(bad(what));
    }
    E::try_from(v).map_err(|_| bad(what))
}

/// §3.6.2 `current_kind` / `kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum EntryKind {
    Unspecified = 0,
    Object = 1,
    DeleteMarker = 2,
}

/// R7: the SEAM-02 `PublicVersionId` variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum PublicVersionKind {
    Unspecified = 0,
    Null = 1,
    Versioned = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ChecksumScope {
    Unspecified = 0,
    Full = 1,
    Composite = 2,
}

/// PublicationMarker `outcome` (SEAM-05 INV-IO-44).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum MarkerOutcome {
    Unspecified = 0,
    Committed = 1,
    Abandoned = 2,
}

/// §3.6.3.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ManifestRootRef {
    #[prost(bytes = "vec", tag = "1")]
    pub manifest_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub page_count: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub root_digest: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub page_format_version: u32,
}

impl ManifestRootRef {
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.manifest_id,
            "manifest_id is not a 16-byte non-zero id",
        )?;
        if self.page_count == 0 {
            return Err(bad("manifest page_count is 0"));
        }
        if self.root_digest.len() != 32 {
            return Err(bad("manifest root_digest is not 32 bytes"));
        }
        in_range(
            self.page_format_version,
            1,
            0xFFFF,
            "page_format_version outside 1..=65535",
        )
    }
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct HeadSummary {
    #[prost(uint64, tag = "1")]
    pub logical_length: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub etag: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub last_modified_ns: i64,
    #[prost(uint32, tag = "4")]
    pub storage_class: u32,
    /// S6.23 A2 (S6.22 v5 §4): `last_modified_ns` is this commit's raw PD TSO stamp. Set only by the PUT publication
    /// under option (A); `false` (absent, every pre-A2 head) is pre-TSO, so the key's next one-sync PUT takes two-sync.
    #[prost(bool, tag = "5")]
    pub tso_ordered: bool,
}

/// `0x0301`, family `0x10`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObjectHead {
    #[prost(bytes = "vec", tag = "1")]
    pub current: Vec<u8>,
    #[prost(enumeration = "EntryKind", tag = "2")]
    pub current_kind: i32,
    #[prost(uint64, tag = "3")]
    pub last_version_seq: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub null_version: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    pub manifest_root: Option<ManifestRootRef>,
    #[prost(message, optional, tag = "6")]
    pub summary: Option<HeadSummary>,
    #[prost(uint64, tag = "7")]
    pub head_revision: u64,
    #[prost(bytes = "vec", tag = "8")]
    pub last_commit_id: Vec<u8>,
    /// B4: the current version carries its bytes inline (ObjectVersion field 22), so it has no manifest root.
    #[prost(bool, tag = "9")]
    pub payload_inline: bool,
    /// S6.23 (XO ruling on Q4, the SEAM-03 owner's shape): the PD TSO (the DELETE transaction's start timestamp) of the
    /// last unversioned DELETE that left this head without a current version, so a late publication of an answered
    /// one-sync PUT is ordered against it (G3 `HeadOlderThan`/`HeadOrderedBefore`). Non-zero only while `current` is
    /// empty; the PUT publication that sets `current` writes 0. 0 (absent: every head an older binary wrote) is no
    /// stamp. A stamped head's value header requires `md.cleared_at` ([`Self::required_caps`]; the SEAM-03 owner's
    /// ruling), so an older binary refuses it `MD_UNKNOWN_REQUIRED_CAPABILITY` before its body is decoded; a stamp is
    /// written only once every cluster member advertises that capability (`NodeMdCapabilities`). The same head with
    /// the field stripped passes the older rules.
    #[prost(uint64, tag = "10")]
    pub cleared_at_tso: u64,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Checksum {
    #[prost(uint32, tag = "1")]
    pub alg: u32,
    #[prost(enumeration = "ChecksumScope", tag = "2")]
    pub scope: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MetadataEntry {
    #[prost(bytes = "vec", tag = "1")]
    pub name: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Representation {
    #[prost(bytes = "vec", tag = "1")]
    pub encryption_profile: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub pipeline_digest_alg: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub pipeline_digest: Vec<u8>,
    #[prost(uint32, tag = "4")]
    pub record_format_version: u32,
}

/// `0x0302`, family `0x11`. Fields 1-19 are the immutable core section; 20 is reserved for the core
/// `published_under` and refused until defined; 21 is the optional core `payload_sha256` (R19, 0.24); 22 the inline
/// payload (B4); 23 the optional upload link (q87 MP2); 24 the optional lineage link of a derived output (S3.5 slice 2);
/// 64 is the optional provider attachment (R5, 0.20).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObjectVersion {
    #[prost(bytes = "vec", tag = "1")]
    pub generation: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub version_seq: u64,
    #[prost(enumeration = "PublicVersionKind", tag = "3")]
    pub public_version: i32,
    #[prost(enumeration = "EntryKind", tag = "4")]
    pub kind: i32,
    #[prost(bytes = "vec", tag = "5")]
    pub commit_id: Vec<u8>,
    #[prost(int64, tag = "6")]
    pub committed_at_ns: i64,
    #[prost(uint64, tag = "7")]
    pub logical_length: u64,
    #[prost(bytes = "vec", tag = "8")]
    pub etag: Vec<u8>,
    #[prost(message, repeated, tag = "9")]
    pub checksums: Vec<Checksum>,
    #[prost(bytes = "vec", tag = "10")]
    pub content_type: Vec<u8>,
    #[prost(message, repeated, tag = "11")]
    pub system_metadata: Vec<MetadataEntry>,
    #[prost(message, repeated, tag = "12")]
    pub user_metadata: Vec<MetadataEntry>,
    #[prost(message, optional, tag = "13")]
    pub manifest_root: Option<ManifestRootRef>,
    #[prost(message, optional, tag = "14")]
    pub representation: Option<Representation>,
    #[prost(uint64, tag = "15")]
    pub policy_generation: u64,
    #[prost(uint64, tag = "16")]
    pub pipeline_generation: u64,
    #[prost(uint64, tag = "17")]
    pub placement_generation: u64,
    #[prost(uint64, tag = "18")]
    pub binding_set_generation: u64,
    #[prost(bytes = "vec", tag = "19")]
    pub owner_principal: Vec<u8>,
    /// Empty = absent (no whole-object digest recorded); otherwise exactly 32 bytes, the SHA-256 of the logical object
    /// bytes (R19). Read it through [`ObjectVersion::payload_digest`], which never turns absence into zeros. Internal:
    /// never an S3 checksum (those are `checksums`).
    #[prost(bytes = "vec", tag = "21")]
    pub payload_sha256: Vec<u8>,
    /// B4: empty = absent (the bytes are in records the manifest names); otherwise the whole object, 1..=
    /// [`INLINE_PAYLOAD_MAX`] bytes, exactly `logical_length` of them, with `manifest_root` absent and
    /// `payload_sha256` present. Read it through [`ObjectVersion::inline`].
    #[prost(bytes = "vec", tag = "22")]
    pub inline_payload: Vec<u8>,
    /// q87 MP2: empty = absent (not a Complete, or one published before MP2); otherwise the 16-byte `UploadId` whose
    /// Complete published this ASSEMBLY version, only with `manifest_root`. A linked version's part records belong to
    /// its upload (retired by the upload-level gate), never to the version. Read it through
    /// [`ObjectVersion::upload_link`].
    #[prost(bytes = "vec", tag = "23")]
    pub upload_id: Vec<u8>,
    /// S3.5 slice 2 (SEAM-16 §3.17): empty = absent (an ordinary version); otherwise the 16-byte `DerivedArtifactId`
    /// (SEAM-02 kind 0x0047) of this derived output's DerivedArtifact `0x17` lineage row, only on kind OBJECT. The value
    /// header requires `md.lineage` exactly when it is present (INV-MD-39). Read it through [`ObjectVersion::lineage`].
    #[prost(bytes = "vec", tag = "24")]
    pub lineage_ref: Vec<u8>,
    /// Empty = absent (no versioning/lock provider bound); otherwise the DM-CBE of one `ProviderAttachment`, whose
    /// provider bytes MD never interprets (R5).
    #[prost(bytes = "vec", tag = "64")]
    pub provider_attachment: Vec<u8>,
}

/// `0x0303`, family `0x19`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ObjectVersionOrder {
    #[prost(bytes = "vec", tag = "1")]
    pub generation: Vec<u8>,
    #[prost(enumeration = "EntryKind", tag = "2")]
    pub kind: i32,
}

/// `0x0304`, family `0x16`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PublicationMarker {
    #[prost(bytes = "vec", tag = "1")]
    pub commit_id: Vec<u8>,
    #[prost(enumeration = "MarkerOutcome", tag = "2")]
    pub outcome: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    pub generation: Vec<u8>,
    #[prost(int64, tag = "6")]
    pub expires_after_ns: i64,
}

/// `0x0305`, family `0x05`.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct PolicyStripe {
    #[prost(uint64, tag = "1")]
    pub policy_generation: u64,
}

/// `0x0306`, family `0x81`, the version release row only.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct VersionReleaseRow {
    #[prost(enumeration = "ReleaseStateCode", tag = "1")]
    pub release_state: i32,
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub required_receipts: Vec<Vec<u8>>,
    #[prost(uint64, tag = "3")]
    pub binding_set_generation: u64,
    #[prost(int64, tag = "4")]
    pub changed_at_ns: i64,
}

/// The proto3 codes of the release row's `ReleaseState` (§3.6.7, 0.5); mapped to `nv_stx_types::processing` by
/// [`VersionReleaseRow::state`] through `lb_adapter::release_state_from_code`, the one mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ReleaseStateCode {
    Unspecified = 0,
    Released = 1,
    Pending = 2,
    Denied = 3,
    Indeterminate = 4,
    Error = 5,
    Expired = 6,
}

/// A v1 body: its `schema_id` and its §3.6.11 rules.
pub trait Body: Message + Default {
    const SCHEMA_ID: u16;
    /// The message's own rules (R1-R3, R5-R8 except the header-coupled head revision).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the first rule broken.
    fn check(&self) -> Result<(), MdCodecError>;
}

impl Body for ObjectHead {
    const SCHEMA_ID: u16 = 0x0301;
    fn check(&self) -> Result<(), MdCodecError> {
        opt_id(&self.current, "current is not a 16-byte non-zero id")?;
        opt_id(
            &self.null_version,
            "null_version is not a 16-byte non-zero id",
        )?;
        id(
            &self.last_commit_id,
            "last_commit_id is not a 16-byte non-zero id",
        )?;
        if self.last_version_seq == 0 {
            return Err(bad("last_version_seq is 0"));
        }
        // SEAM-03 INV-MD-38: R8 presence couplings, never a defaulted current version
        if self.current.is_empty() {
            if self.current_kind != 0
                || self.summary.is_some()
                || self.manifest_root.is_some()
                || self.payload_inline
            {
                return Err(bad(
                    "head without current carries a kind, summary, manifest or inline flag",
                ));
            }
            return Ok(());
        }
        // SEAM-03 INV-MD-38: S6.23, a DELETE's order stamp exists only on a head without a current version
        if self.cleared_at_tso != 0 {
            return Err(bad("head with current carries cleared_at_tso"));
        }
        let kind: EntryKind =
            required_enum(self.current_kind, "current_kind unspecified or unknown")?;
        let s = self
            .summary
            .as_ref()
            .ok_or_else(|| bad("head with current has no summary"))?;
        at_most(&s.etag, MAX_ETAG_LEN, "summary etag above 64 bytes")?;
        in_range(s.storage_class, 0, 255, "storage_class above 255")?;
        // SEAM-03 INV-MD-38: B4, an inline current version has no manifest; every other object has one
        match (kind, self.payload_inline, &self.manifest_root) {
            (EntryKind::Object, false, Some(m)) => m.check(),
            (EntryKind::Object, true, None) | (EntryKind::DeleteMarker, false, None) => Ok(()),
            _ => Err(bad(
                "manifest_root present exactly for a non-inline kind Object",
            )),
        }
    }
}

impl Body for ObjectVersion {
    const SCHEMA_ID: u16 = 0x0302;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.generation, "generation is not a 16-byte non-zero id")?;
        id(&self.commit_id, "commit_id is not a 16-byte non-zero id")?;
        id(
            &self.owner_principal,
            "owner_principal is not a 16-byte non-zero id",
        )?;
        if self.version_seq == 0 {
            return Err(bad("version_seq is 0"));
        }
        if self.policy_generation == 0 {
            return Err(bad("policy_generation is 0"));
        }
        let _: PublicVersionKind =
            required_enum(self.public_version, "public_version unspecified or unknown")?;
        let kind: EntryKind = required_enum(self.kind, "kind unspecified or unknown")?;
        at_most(&self.etag, MAX_ETAG_LEN, "etag above 64 bytes")?;
        at_most(
            &self.content_type,
            MAX_CONTENT_TYPE_LEN,
            "content_type above 1 KiB",
        )?;
        if self.checksums.len() > MAX_CHECKSUMS {
            return Err(bad("more than 8 checksums"));
        }
        for c in &self.checksums {
            in_range(c.alg, 1, 255, "checksum alg outside 1..=255")?;
            let _: ChecksumScope = required_enum(c.scope, "checksum scope unspecified or unknown")?;
            if c.value.is_empty() || c.value.len() > MAX_CHECKSUM_LEN {
                return Err(bad("checksum value outside 1..=64 bytes"));
            }
        }
        user_metadata_rule(
            self.user_metadata
                .iter()
                .map(|e| (e.name.as_slice(), e.value.as_slice())),
        )
        .map_err(bad)?;
        if metadata_len(&self.system_metadata) > MAX_SYSTEM_METADATA {
            return Err(bad("system metadata above 2 KiB"));
        }
        // SEAM-03 INV-MD-38: the representation is always present; explicit none is a profile mode, never absence
        let r = self
            .representation
            .as_ref()
            .ok_or_else(|| bad("representation absent"))?;
        id(
            &r.encryption_profile,
            "encryption_profile is not a 16-byte non-zero id",
        )?;
        if r.pipeline_digest_alg != DIGEST_ALG_SHA256 || r.pipeline_digest.len() != 32 {
            return Err(bad("pipeline_digest is not SHA-256 (alg 0x01, 32 bytes)"));
        }
        in_range(
            r.record_format_version,
            1,
            0xFFFF,
            "record_format_version outside 1..=65535",
        )?;
        // SEAM-03 INV-MD-38: B4, an inline object (field 22) carries its whole payload and no manifest; it records
        // its whole-object SHA-256 (field 21), which a reader checks the bytes against
        let inline = !self.inline_payload.is_empty();
        match (kind, inline, &self.manifest_root) {
            (EntryKind::Object, false, Some(m)) => m.check()?,
            (EntryKind::Object, true, None) => {
                if self.inline_payload.len() > INLINE_PAYLOAD_MAX
                    || u64::try_from(self.inline_payload.len()).ok() != Some(self.logical_length)
                {
                    return Err(bad("inline_payload is not the whole object of 1..=128 KiB"));
                }
                if self.payload_sha256.is_empty() {
                    return Err(bad("inline_payload without payload_sha256"));
                }
            }
            (EntryKind::DeleteMarker, false, None) => {}
            _ => {
                return Err(bad(
                    "manifest_root present exactly for a non-inline kind Object",
                ));
            }
        }
        // SEAM-03 INV-MD-38: R5, field 64 is absent or exactly one structurally valid attachment, never filler;
        // the provider's own bytes are not interpreted here (SEAM-02 §3.13d).
        if !self.provider_attachment.is_empty()
            && (self.provider_attachment.len() > MAX_PROVIDER_ATTACHMENT_LEN
                || ProviderAttachment::from_cbe_slice(&self.provider_attachment).is_err())
        {
            return Err(bad(
                "provider_attachment is not one SEAM-02 ProviderAttachment",
            ));
        }
        // SEAM-03 INV-MD-38: R19, payload_sha256 is absent or one whole SHA-256, and only an object has bytes to hash
        if !self.payload_sha256.is_empty() {
            if self.payload_sha256.len() != PAYLOAD_SHA256_LEN {
                return Err(bad("payload_sha256 is not 32 bytes"));
            }
            if kind != EntryKind::Object {
                return Err(bad("payload_sha256 on a delete marker"));
            }
        }
        // SEAM-03 INV-MD-38: q87 MP2, the upload link is absent or one non-zero id, and only a manifest version has one
        if !self.upload_id.is_empty() {
            id(&self.upload_id, "upload_id is not a 16-byte non-zero id")?;
            if self.manifest_root.is_none() {
                return Err(bad("upload_id without manifest_root"));
            }
        }
        // SEAM-03 INV-MD-38: S3.5 slice 2, the lineage link is absent or one non-zero id, and only an object has one
        if !self.lineage_ref.is_empty() {
            id(
                &self.lineage_ref,
                "lineage_ref is not a 16-byte non-zero id",
            )?;
            if kind != EntryKind::Object {
                return Err(bad("lineage_ref on a delete marker"));
            }
        }
        Ok(())
    }
}

/// ObjectVersion's `lineage_ref` field number (S3.5 slice 2).
const LINEAGE_REF_FIELD: u64 = 24;
/// ObjectHead's `cleared_at_tso` field number (S6.23).
const CLEARED_AT_TSO_FIELD: u64 = 10;

/// Whether the encoded ObjectVersion `body` carries field 24 `lineage_ref`, found by walking its top-level fields
/// without decoding them (an inline payload is skipped by its length, never copied). For the value-header rule
/// (`binding_settings::check_lineage_caps`) on every store write and read, before or without a typed decode.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes that are not a sequence of protobuf fields.
pub fn lineage_field_present(body: &[u8]) -> Result<bool, MdCodecError> {
    field_present(body, LINEAGE_REF_FIELD, 2)
}

/// S6.23: whether the encoded ObjectHead `body` carries a non-zero field 10 `cleared_at_tso`, found by walking its
/// top-level fields as [`lineage_field_present`] does. For the value-header rule
/// (`binding_settings::check_cleared_at_caps`) on every store write and read, before or without a typed decode.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes that are not a sequence of protobuf fields.
pub fn cleared_at_field_present(body: &[u8]) -> Result<bool, MdCodecError> {
    field_present(body, CLEARED_AT_TSO_FIELD, 0)
}

/// Whether top-level field `field`, of protobuf wire type `wire` (2 length-delimited, 0 varint), is present with a
/// non-empty value (a length > 0, or a varint != 0: proto3 never encodes a default, so either is the field's presence).
/// The field under another wire type is not counted (the typed decode refuses it).
fn field_present(body: &[u8], field: u64, wire: u64) -> Result<bool, MdCodecError> {
    fn varint(b: &[u8], at: &mut usize) -> Result<u64, MdCodecError> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *b.get(*at).ok_or_else(|| bad("body does not decode"))?;
            *at = at.saturating_add(1);
            v |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("body does not decode"))
    }
    let mut at = 0usize;
    let mut found = false;
    while at < body.len() {
        let key = varint(body, &mut at)?;
        let skip = match key & 7 {
            0 => {
                if varint(body, &mut at)? != 0 && key == (field << 3) | wire {
                    found = true;
                }
                0
            }
            1 => 8,
            2 => {
                let n = usize::try_from(varint(body, &mut at)?)
                    .map_err(|_| bad("body does not decode"))?;
                if key == (field << 3) | wire && n > 0 {
                    found = true;
                }
                n
            }
            5 => 4,
            _ => return Err(bad("body does not decode")),
        };
        at = at
            .checked_add(skip)
            .filter(|end| *end <= body.len())
            .ok_or_else(|| bad("body does not decode"))?;
    }
    Ok(found)
}

impl ObjectHead {
    /// S6.23: the SEAM-02 §3.12 capability codes this head's value header must name (INV-MD-39): `md.cleared_at`
    /// exactly when field 10 `cleared_at_tso` is non-zero, none otherwise (an unstamped head's header is unchanged).
    pub fn required_caps(&self) -> Vec<u16> {
        if self.cleared_at_tso == 0 {
            Vec::new()
        } else {
            vec![super::binding_settings::CLEARED_AT_CAP]
        }
    }
}

impl ObjectVersion {
    /// R19: the recorded whole-object SHA-256, or `None` when the version records none (never 32 zero bytes in place
    /// of absence). A body that passed [`decode_body`] has an empty or a 32-byte field; any other length (a body built
    /// in memory and never checked) is `None` too, never a truncated or padded digest.
    pub fn payload_digest(&self) -> Option<[u8; PAYLOAD_SHA256_LEN]> {
        <[u8; PAYLOAD_SHA256_LEN]>::try_from(self.payload_sha256.as_slice()).ok()
    }

    /// B4: the object's bytes when the version carries them inline (field 22), else `None`.
    pub fn inline(&self) -> Option<&[u8]> {
        (!self.inline_payload.is_empty()).then_some(self.inline_payload.as_slice())
    }

    /// q87 MP2: the upload whose Complete published this version (field 23), or `None` (never 16 zero bytes in place
    /// of absence; a body that never passed [`decode_body`] with another length is `None` too).
    pub fn upload_link(&self) -> Option<[u8; 16]> {
        <[u8; 16]>::try_from(self.upload_id.as_slice()).ok()
    }

    /// S3.5 slice 2: the `DerivedArtifactId` of this derived output's lineage row (field 24), or `None` for an ordinary
    /// version (never 16 zero bytes in place of absence; any other length, from a body never checked, is `None` too).
    pub fn lineage(&self) -> Option<nv_stx_types::id::DerivedArtifactId> {
        <[u8; 16]>::try_from(self.lineage_ref.as_slice())
            .ok()
            .and_then(|b| nv_stx_types::id::DerivedArtifactId::from_bytes(b).ok())
    }

    /// The SEAM-02 §3.12 capability codes this version's value header must name (INV-MD-39): `md.lineage` exactly when
    /// field 24 is present, none otherwise (an ordinary version's header is unchanged).
    pub fn required_caps(&self) -> Vec<u16> {
        if self.lineage_ref.is_empty() {
            Vec::new()
        } else {
            vec![super::binding_settings::LINEAGE_CAP]
        }
    }
}

impl Body for ObjectVersionOrder {
    const SCHEMA_ID: u16 = 0x0303;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.generation, "generation is not a 16-byte non-zero id")?;
        let _: EntryKind = required_enum(self.kind, "kind unspecified or unknown")?;
        Ok(())
    }
}

impl Body for PublicationMarker {
    const SCHEMA_ID: u16 = 0x0304;
    fn check(&self) -> Result<(), MdCodecError> {
        id(&self.commit_id, "commit_id is not a 16-byte non-zero id")?;
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        id(&self.generation, "generation is not a 16-byte non-zero id")?;
        let _: MarkerOutcome = required_enum(self.outcome, "outcome unspecified or unknown")?;
        at_most(
            &self.key,
            MAX_MARKER_KEY_LEN,
            "marker key above 4,096 bytes",
        )
    }
}

impl Body for PolicyStripe {
    const SCHEMA_ID: u16 = 0x0305;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.policy_generation == 0 {
            return Err(bad("policy_generation is 0"));
        }
        Ok(())
    }
}

impl Body for VersionReleaseRow {
    const SCHEMA_ID: u16 = 0x0306;
    fn check(&self) -> Result<(), MdCodecError> {
        let state = self.state()?;
        // SEAM-03 INV-MD-38: §3.6.7 R6 (S3.3, WP-D2-03; SEAM-16 OD-EXT-02 default (a)), every entry is one strict v1
        // ReceiptRef, on the write and the read path alike; a bad entry refuses the row, never read as absent or skipped
        if self.required_receipts.len() > MAX_REQUIRED_RECEIPTS {
            return Err(bad("required_receipts above 32 entries"));
        }
        let refs = self.receipt_refs()?;
        // R6 canonical form: one set order, ascending by receipt ID bytes; a duplicate or an unsorted pair is refused
        if refs
            .iter()
            .zip(refs.iter().skip(1))
            .any(|(a, b)| a.receipt.as_bytes() >= b.receipt.as_bytes())
        {
            return Err(bad(
                "required_receipts unsorted or with a duplicate receipt",
            ));
        }
        if !refs.is_empty() && self.binding_set_generation == 0 {
            return Err(bad("required_receipts without a binding_set_generation"));
        }
        // SEAM-16 INV-EXT-18: a released version's every counted receipt is clean
        if state == ReleaseState::Released
            && refs.iter().any(|r| r.evidence != EvidenceState::Clean)
        {
            return Err(bad("Released with a required receipt that is not Clean"));
        }
        Ok(())
    }
}

impl VersionReleaseRow {
    /// The row's `required_receipts`, each decoded as a SEAM-16 [`ReceiptRef`] v1, in stored order. Only the row's own
    /// `MetadataScope` may look the receipts up (a ref names no namespace).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for any entry that is not a strict v1 `ReceiptRef`; never a partial list.
    pub fn receipt_refs(&self) -> Result<Vec<ReceiptRef>, MdCodecError> {
        self.required_receipts
            .iter()
            .map(|b| {
                ReceiptRef::from_bytes(b)
                    .map_err(|_| bad("a required_receipts entry is not a v1 ReceiptRef"))
            })
            .collect()
    }

    /// The row's `ReleaseState`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for code 0 or an unknown code.
    pub fn state(&self) -> Result<ReleaseState, MdCodecError> {
        let code = u32::try_from(self.release_state).map_err(|_| bad("release_state negative"))?;
        release_state_from_code(code)
    }
}

/// R3 for user metadata: every name 1..=2,048 bytes (0.22) and names plus values at most 2,048 bytes in total. The
/// one rule for the stored ObjectVersion and for `LbReadPlan.user_metadata` (§3.16), so a writer never stores what
/// `ResolveRead` refuses.
///
/// # Errors
/// The reason, for the caller's own error type.
pub(crate) fn user_metadata_rule<'a, I>(entries: I) -> Result<(), &'static str>
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    let mut total = 0usize;
    for (name, value) in entries {
        // SEAM-03 INV-MD-34: R3 (0.22) is the adapter answer's rule too; an empty name would let empty entries
        // outgrow every bound that counts only bytes
        if name.is_empty() || name.len() > MAX_USER_METADATA_NAME {
            return Err("a user-metadata name outside 1..=2,048 bytes");
        }
        total = total.saturating_add(name.len()).saturating_add(value.len());
        if total > MAX_USER_METADATA {
            return Err("user metadata above 2 KiB");
        }
    }
    Ok(())
}

fn metadata_len(entries: &[MetadataEntry]) -> usize {
    entries.iter().fold(0usize, |acc, e| {
        acc.saturating_add(e.name.len())
            .saturating_add(e.value.len())
    })
}

/// Encodes `b` after applying its rules.
///
/// # Errors
/// `MD_VALUE_MALFORMED` if `b` breaks a §3.6.11 rule.
pub fn encode_body<B: Body>(b: &B) -> Result<Vec<u8>, MdCodecError> {
    b.check()?;
    Ok(b.encode_to_vec())
}

/// Decodes a v1 body: wire decode, the canonical re-encode check (R4), then the message's rules.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes that do not decode, are not canonical or break a rule.
pub fn decode_body<B: Body>(bytes: &[u8]) -> Result<B, MdCodecError> {
    let b = B::decode(bytes).map_err(|_| bad("body does not decode"))?;
    // SEAM-03 INV-MD-38: R4, one encoding per body; an unknown field is refused, never stripped
    if b.encode_to_vec() != bytes {
        return Err(bad("body is not in canonical form"));
    }
    b.check()?;
    Ok(b)
}

/// Decodes an ObjectHead and checks R8's `head_revision` against the value header's `record_revision` (§3.5).
///
/// # Errors
/// As [`decode_body`], or `MD_VALUE_MALFORMED` when the two revisions differ.
pub fn decode_object_head(bytes: &[u8], record_revision: u64) -> Result<ObjectHead, MdCodecError> {
    let h: ObjectHead = decode_body(bytes)?;
    if h.head_revision != record_revision {
        return Err(bad("head_revision differs from the header record_revision"));
    }
    Ok(h)
}
