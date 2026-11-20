//! SEAM-03 §3.6.1 / §3.6.11 (0.16): the value bodies v1 of the `ReadPolicyState` read set (§3.16), mirroring
//! `schemas/records/md/policy-state.v1.proto`:
//! - BucketNameCatalog `0x02` ([`BucketNameEntry`], `schema_id` 0x0308);
//! - BucketRecord `0x03` ([`BucketRecord`], 0x0309);
//! - PolicyDocument `0x06`, bucket policy only ([`PolicyDocument`], 0x030A);
//! - S3CredentialById `0x45` ([`S3CredentialById`], 0x030B).
//!
//! Hand-written from the `.proto` and held to it by the golden fixtures in
//! `schemas/records/md/fixtures/policy-state-bodies/v1/` (laid without a protobuf library by
//! `tools/fixture-ref/md_policy_bodies.py`). Decoding and encoding use [`super::publication::decode_body`] /
//! [`super::publication::encode_body`]: wire decode, the canonical re-encode check (R4), then [`Body::check`] (R1-R2,
//! R13-R16).
//!
//! [`assemble_bucket`] is the read-time oracle of §3.6.1 / §3.16: it builds the `BucketContext` an answer carries from
//! the catalog entry and the record read at one timestamp, and refuses a pair that disagrees.

use super::publication::{Body, MAX_PROVIDER_ATTACHMENT_LEN, bad, id, in_range, required_enum};
use crate::error::MdCodecError;
use nv_stx_types::canon::Cbe;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::{BucketContext, ProviderAttachment};
use std::fmt;

/// `schema_version` of each body here (their own, not the publication bodies').
pub const POLICY_STATE_SCHEMA_VERSION: u16 = 1;
/// R14: a bucket name is at most 63 bytes (SEAM-02 `BucketName`; §3.16 `ReadPolicyState.bucket`).
pub const MAX_BUCKET_NAME_LEN: usize = 63;
/// R15: a policy document is at most 20,480 bytes (SEAM-14 §3.13).
pub const MAX_POLICY_DOCUMENT_LEN: usize = 20_480;
/// R16: an access key ID is at most 128 bytes (SEAM-07 §3.6.4 `AccessKeyId`).
pub const MAX_ACCESS_KEY_ID_LEN: usize = 128;
/// PolicyDocument key `scope_kind` 0x02: a bucket (R15; the PolicyStripe code).
pub const POLICY_DOC_SCOPE_BUCKET: u8 = 0x02;
/// PolicyDocument key `doc_kind` 0x01: SEAM-14 `bucket-policy.v1` (assigned by SEAM-03 0.16, R15).
pub const POLICY_DOC_KIND_BUCKET_POLICY: u8 = 0x01;

/// §3.6.1 BucketRecord `versioning`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum Versioning {
    Unspecified = 0,
    Unversioned = 1,
    Enabled = 2,
    Suspended = 3,
}

/// §3.6.1 BucketRecord `state` (SEAM-02 §3.15 bucket lifecycle).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum BucketState {
    Unspecified = 0,
    Active = 1,
    Deleting = 2,
    Tombstoned = 3,
}

/// BucketNameCatalog `0x02` v1 (R13).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketNameEntry {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub owner_principal: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub generation: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub encryption_profile: Vec<u8>,
}

/// BucketRecord `0x03` v1 (R14).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BucketRecord {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub name: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub owner_principal: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub created_at_ns: i64,
    #[prost(enumeration = "Versioning", tag = "5")]
    pub versioning: i32,
    #[prost(bytes = "vec", tag = "6")]
    pub encryption_profile: Vec<u8>,
    #[prost(uint64, tag = "7")]
    pub pipeline_generation: u64,
    #[prost(uint64, tag = "8")]
    pub bucket_policy_generation: u64,
    #[prost(enumeration = "BucketState", tag = "9")]
    pub state: i32,
    #[prost(bytes = "vec", tag = "10")]
    pub context: Vec<u8>,
    /// S4.7 (XO ruling with the SEAM-03 owner, 13 November 2026): the bucket has had a FolderSecurity `0x40` record.
    /// Absent is false. Set true in the same CP-019 transaction as the bucket's first folder create, never cleared in
    /// v1 (deleting the last folder leaves it true). `ReadPolicyState` reads folders only when it is true, so a bucket
    /// that never had a folder pays no folder read. Not a BucketContext input.
    #[prost(bool, tag = "11")]
    pub folders_ever: bool,
    /// q143 PR 3 (SEAM-03 owners nv-stx and nv-stx5, 17 November 2026): every PUT into the bucket gets a SHA-256 permit
    /// from nv-stx-lb, so storage computes and stores the whole-body SHA-256 even for an `UNSIGNED-PAYLOAD` client.
    /// Absent is false. Written only when true and cleared by removing the field, never by encoding false (an encoded
    /// false is non-canonical: R4 refuses it), so a cleared record is byte-identical to one written before the field
    /// existed. Only CP-019's bucket-integrity stage changes it, bumping `bucket_policy_generation` and every bucket
    /// PolicyStripe in the same transaction. `ReadPolicyState` answers it (wire field 16). Not a BucketContext input.
    #[prost(bool, tag = "12")]
    pub require_whole_sha256: bool,
    /// S4.6 Object Lock slice 2 (owner rulings of nv-stx5 and nv-stx, 10 November 2026): empty (absent), or exactly one
    /// SEAM-02 `ProviderAttachment`, the version-lifecycle provider's Object Lock configuration, which MD never
    /// interprets. Present means the bucket is lock-enabled. Not a BucketContext input (R14's context checks ignore it).
    #[prost(bytes = "vec", tag = "64")]
    pub provider_attachment: Vec<u8>,
}

impl BucketRecord {
    /// Whether the bucket is Object Lock enabled: field 64 is present (owner ruling D2). Presence is all core reads;
    /// the configuration inside belongs to the provider.
    #[must_use]
    pub fn lock_enabled(&self) -> bool {
        !self.provider_attachment.is_empty()
    }
}

/// PolicyDocument `0x06` v1, bucket policy (R15). `Debug` shows the length only: the document is never rendered.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct PolicyDocument {
    #[prost(bytes = "vec", tag = "1")]
    pub document: Vec<u8>,
}

impl fmt::Debug for PolicyDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-03 INV-MD-38: R15, MD never logs or renders a policy document (owner ruling C3)
        f.debug_struct("PolicyDocument")
            .field("document_len", &self.document.len())
            .finish()
    }
}

/// S3CredentialById `0x45` v1 (R16). `Debug` shows the length only: the access key ID is never rendered.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct S3CredentialById {
    #[prost(bytes = "vec", tag = "1")]
    pub access_key_id: Vec<u8>,
}

impl fmt::Debug for S3CredentialById {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-03 INV-MD-38: R16, MD never renders an access key ID
        f.debug_struct("S3CredentialById")
            .field("access_key_id_len", &self.access_key_id.len())
            .finish()
    }
}

fn generation(v: u64, what: &'static str) -> Result<(), MdCodecError> {
    if v == 0 { Err(bad(what)) } else { Ok(()) }
}

fn length(b: &[u8], lo: usize, hi: usize, what: &'static str) -> Result<(), MdCodecError> {
    if (lo..=hi).contains(&b.len()) {
        Ok(())
    } else {
        Err(bad(what))
    }
}

impl Body for BucketNameEntry {
    const SCHEMA_ID: u16 = 0x0308;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R13
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        id(
            &self.owner_principal,
            "owner_principal is not a 16-byte non-zero id",
        )?;
        generation(self.generation, "catalog generation is 0")?;
        id(
            &self.encryption_profile,
            "encryption_profile is not a 16-byte non-zero id",
        )
    }
}

impl BucketRecord {
    /// The record's `context`, decoded whole as SEAM-02 `BucketContext`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for bytes that are not exactly one `BucketContext`.
    pub fn bucket_context(&self) -> Result<BucketContext, MdCodecError> {
        BucketContext::from_cbe_slice(&self.context)
            .map_err(|_| bad("context is not a BucketContext"))
    }
}

impl Body for BucketRecord {
    const SCHEMA_ID: u16 = 0x0309;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R14
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        length(
            &self.name,
            1,
            MAX_BUCKET_NAME_LEN,
            "name is not 1..=63 bytes",
        )?;
        id(
            &self.owner_principal,
            "owner_principal is not a 16-byte non-zero id",
        )?;
        required_enum::<Versioning>(self.versioning, "versioning is not 1..=3")?;
        id(
            &self.encryption_profile,
            "encryption_profile is not a 16-byte non-zero id",
        )?;
        generation(self.pipeline_generation, "pipeline_generation is 0")?;
        generation(
            self.bucket_policy_generation,
            "bucket_policy_generation is 0",
        )?;
        required_enum::<BucketState>(self.state, "state is not 1..=3")?;
        // SEAM-03 INV-MD-38: R14, the denormalised context belongs to this record (§3.6.1, owner ruling C2)
        let ctx = self.bucket_context()?;
        if ctx.bucket.as_bytes().as_slice() != self.bucket_id.as_slice() {
            return Err(bad("context names another bucket"));
        }
        if ctx.pipeline_generation.get() != self.pipeline_generation {
            return Err(bad("context pipeline_generation differs from the record"));
        }
        if ctx.encryption.id.as_bytes().as_slice() != self.encryption_profile.as_slice() {
            return Err(bad("context encryption profile differs from the record"));
        }
        // SEAM-03 INV-MD-38: field 64 is absent or exactly one structurally valid attachment (the R5 rule of
        // ObjectVersion), never filler; the provider's bytes are not interpreted (SEAM-02 §3.13d)
        if self.lock_enabled()
            && (self.provider_attachment.len() > MAX_PROVIDER_ATTACHMENT_LEN
                || ProviderAttachment::from_cbe_slice(&self.provider_attachment).is_err())
        {
            return Err(bad(
                "provider_attachment is not one SEAM-02 ProviderAttachment",
            ));
        }
        // SEAM-03 INV-MD-38: a lock-enabled bucket stays versioned (MVP §7 L548), checked on presence alone, on write
        // and on read
        if self.lock_enabled() && self.versioning != Versioning::Enabled as i32 {
            return Err(bad("a lock-enabled bucket's versioning is not Enabled"));
        }
        Ok(())
    }
}

impl Body for PolicyDocument {
    const SCHEMA_ID: u16 = 0x030A;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R15, bounded and never parsed (SEAM-14 owns the grammar)
        length(
            &self.document,
            1,
            MAX_POLICY_DOCUMENT_LEN,
            "policy document is not 1..=20,480 bytes",
        )
    }
}

impl Body for S3CredentialById {
    const SCHEMA_ID: u16 = 0x030B;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: R16
        length(
            &self.access_key_id,
            1,
            MAX_ACCESS_KEY_ID_LEN,
            "access_key_id is not 1..=128 bytes",
        )?;
        for b in &self.access_key_id {
            in_range(
                u32::from(*b),
                0x21,
                0x7E,
                "access_key_id is not printable ASCII",
            )?;
        }
        Ok(())
    }
}

/// What `ReadPolicyState` answers for an owned bucket (§3.16): its `BucketContext` and, since SEAM-03 0.18, its owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssembledBucket {
    pub context: BucketContext,
    /// The `owner_principal` the catalog entry and the record agree on (R14, 0.18).
    pub owner: PrincipalId,
}

/// The `BucketContext` and owner a `ReadPolicyState` answer carries for `requested_name`, from the catalog entry and
/// the record read at one timestamp (§3.6.1 / §3.16, owner ruling C2). It refuses, with `MD_VALUE_MALFORMED`, a pair
/// that disagrees: a record of another bucket ID or name, another owner (0.18), another encryption profile, a
/// `context.bucket_generation` other than the catalog `generation`, or a record that is not `Active` (a catalog entry
/// exists only while its bucket is; SEAM-02 §3.15 releases the name at the `Deleting` commit, so this is corruption,
/// never a race).
///
/// # Errors
/// `MD_VALUE_MALFORMED` naming the first disagreement, or a body that breaks R13/R14.
pub fn assemble_bucket(
    requested_name: &[u8],
    catalog: &BucketNameEntry,
    record: &BucketRecord,
) -> Result<AssembledBucket, MdCodecError> {
    catalog.check()?;
    record.check()?;
    // SEAM-03 INV-MD-05: the catalog entry and the record describe one bucket
    if record.bucket_id != catalog.bucket_id {
        return Err(bad("record bucket_id differs from the catalog entry"));
    }
    if record.name != requested_name {
        return Err(bad("record name differs from the catalog key"));
    }
    // SEAM-03 INV-MD-38: (0.18) the owner the LB's owner-only evaluator acts on is one both records name
    if record.owner_principal != catalog.owner_principal {
        return Err(bad("record owner_principal differs from the catalog entry"));
    }
    if record.encryption_profile != catalog.encryption_profile {
        return Err(bad(
            "record encryption_profile differs from the catalog entry",
        ));
    }
    if record.state != BucketState::Active as i32 {
        return Err(bad("catalog entry for a bucket that is not Active"));
    }
    let ctx = record.bucket_context()?;
    // SEAM-03 INV-MD-38: a context written before the name was rebound is stale, never served (owner ruling C2)
    if ctx.bucket_generation.get() != catalog.generation {
        return Err(bad(
            "context bucket_generation differs from the catalog generation",
        ));
    }
    // R1 (checked above) makes it 16 non-zero bytes; the conversion cannot fail on a checked body
    let owner: [u8; 16] = catalog
        .owner_principal
        .as_slice()
        .try_into()
        .map_err(|_| bad("owner_principal is not a 16-byte non-zero id"))?;
    let owner = PrincipalId::from_bytes(owner)
        .map_err(|_| bad("owner_principal is not a 16-byte non-zero id"))?;
    Ok(AssembledBucket {
        context: ctx,
        owner,
    })
}

#[cfg(test)]
#[path = "policy_state_tests.rs"]
mod tests;
