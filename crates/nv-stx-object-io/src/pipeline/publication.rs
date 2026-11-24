//! The PUT publication (WP-D0-13 X5-b2; SEAM-05 W6, §3.12, §3.14; SEAM-03 §3.7a): the record set one object
//! publication writes, and the one guarded transaction that writes it.
//!
//! [`build`] is pure: from the request, its permit verdict, the records' durability receipts and the current head it
//! builds the version (with the SEAM-05 pipeline digest; field 21 `payload_sha256` (SEAM-03 0.24 R19) the verdict's
//! digest, which is the engine's own SHA-256 of the bytes it received and never a client checksum; field 64
//! `provider_attachment` absent; field 20 never written), the head (revision rule R8), the order row, the release row, the inline manifest page, one
//! RecordDirectory entry per record and the PublicationMarker. [`publish`] runs the SEAM-05 §3.14 loop: each attempt
//! reads the head, then the version key, for update inside one CP-019 transaction, refuses an existing version at the
//! PUT's generation (E2 expected absent), evaluates G3 on the locked head, writes the set with every new row expected
//! absent and the head at the revision it read, and commits with the marker. A conflict (`MD_CONFLICT`) rolls back,
//! waits with full jitter outside any transaction and re-evaluates everything, at most [`PUBLISH_CONFLICT_RETRIES`]
//! times (INV-IO-52); a publication is acknowledged only after `commit` returns (INV-IO-01); an ambiguous commit is
//! `IO_COMMIT_AMBIGUOUS`, reconciled by `CommitId`, never retried here (INV-IO-21).
//!
//! The walking skeleton (S2b-2 plan B7) publishes unversioned (`Null`) versions with no transforms, in one inline
//! manifest page (OD-IO-03 (a)). Guards, as SEAM-05 §3.14 numbers them:
//! - evaluated: G3 (this module, on the head read for update; never through SEAM-03 `Guard::HeadCondition`, whose
//!   failure is a retryable `MD_CONFLICT`) and G12 (by construction: only a [`PermitVerdict`] from
//!   [`super::put::PutReady::verdict`] reaches [`PublishRequest`], and its commit and length must be this request's);
//! - partial: G13 (the marker is written expected absent; no StagingLease body or abandonment path yet) and G8 (each
//!   receipt's tenant, namespace, security domain and staging lease; the qualification policy is deferred, SEAM-04
//!   INV-PF-32);
//! - trivial: G6 and G7 (the zero-plugin plan's required set is empty and the release row is `Released`); not
//!   applicable: G9 (no reuse) and G11 (no versioning or lock provider bound);
//! - partial (WP-D0-13 task 5, [`fenced_bucket`]): G1's namespace epoch (the NamespaceFence record present, `Active`
//!   and at the admitted epoch, a snapshot read; `LK_NAMESPACE_EPOCH_STALE`, SEAM-06 §3.9 row 1, where SEAM-05 §3.14
//!   names the held `IO_FENCED`) and G4's lock-record read (no WriterLock record for the key; a present one refuses
//!   with `ERR_FEATURE_DISABLED`, as no lock can be honoured yet);
//! - partial (SEAM-21 slice 2, [`super::quota`]): G10, on a bucket with a finite `logical_total_bytes` ceiling and a
//!   durable reservation only (`Guard::QuotaReservation`);
//! - deferred, never stood in for: G2 and G5 (CP-019 refuses their guards, SEAM-03 §3.7a) and G4's held-lock check (no
//!   `Guard::WriterLock` in §3.7a).
//!
//! Effects written: E1, E2 (expected absent), E3, E5, E9; E10 (the head moves, the old version stays). E4: none
//! declared. E11 (WP-D0-11 (e)): the `io.object.published` T1 audit record, the transaction's `audit.required`
//! outbox event ([`super::published_audit`]), emitted last before the commit. E6 (S6.25 item 1(b)), with metering
//! enabled only: the version's `metering.evidence` event ([`super::metering_event`]), in the same `emit_all` as the
//! audit event (the object's partition), so evidence commits exactly when the version does. E8 (SEAM-21 slice 2): a
//! limited bucket's usage shard converted by [`super::quota::convert_in`] when the request carries a `QuotaCommit`.
//! Deferred: E7 (no StagingLease body). The SEAM-20
//! `RetryBudget` of this loop is deferred with the rest of the SEAM-20 backoff code; attempts and the deadline bound
//! it until then.

use core::future::Future;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{GuardId, NvStxError, err, io, md};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, InteriorEntry, LEAF_RECORD_KIND_DATA, LeafEntry, MAX_PAGE_ENTRIES,
    ManifestPageV1, PartEntry, encode_manifest_page,
};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_kernel::resources::metering::{self, LifecycleDelta, Metering, PutFacts};
use nv_stx_metadata::authority::{
    BucketRecordKey, CommitOutcome, Guard, GuardedTxn, ManifestPageKey, MarkerPut,
    MetadataAuthority, MetadataScope, ObjectHeadKey, ObjectTagsKey, ObjectVersionKey,
    ObjectVersionOrderKey, OutboxPartitionHeadKey, OutboxPosition, PolicyStripeKey,
    PublicationMarkerKey, RecordDirectoryKey, RecordOwnerKey, ScopePurpose, StripeScope,
    TxnOptions, VersionReleaseRowKey, Versioned, commit_placed,
};
use nv_stx_metadata::lb_adapter::release_state_code;
use nv_stx_metadata::records::object_tags::{ObjectTags, Tag};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, MarkerOutcome, MetadataEntry, ObjectHead,
    ObjectVersion, ObjectVersionOrder, PolicyStripe, PublicVersionKind, PublicationMarker,
    ReleaseStateCode, Representation, VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionCoverage, ProtectionState, RecordDirectoryEntry,
    RecordOwner, RecordRepresentation, ReprTag,
};
use nv_stx_types::context::{BucketContext, EncryptionSummary, RequestContext};
use nv_stx_types::generation::{BindingSetGeneration, NamespaceEpoch};
use nv_stx_types::id::{
    AuditEventId, CommitId, InternalGenerationId, ManifestId, OutboxEventId, RecordId, UploadId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::processing::{ReceiptRef, ReleaseState};

use super::digest::{PIPELINE_DIGEST_ALG, pipeline_digest};
use super::engine::{ExpectedHead, MAX_INLINE_RECORDS, PutCondition, PutMetadata, PutRequest};
use super::gc_handoff::{self, Handoff};
use super::lease_guard::{LeaseGuard, guarded_commit};
use super::put::{InlineBody, PermitVerdict, RAW};
use super::versioning::{PublicVersion, PublishDisposition, Supersede};
use super::write::LostAt;

/// The record format version of the skeleton's raw records (SEAM-04 v1).
pub const RECORD_FORMAT_VERSION: u16 = 1;
/// The SEAM-04 manifest page format version.
pub const PAGE_FORMAT_VERSION: u32 = 1;
/// SEAM-05 §3.14: a conflicted publication is retried this many times, every guard re-evaluated each time.
// SEAM-05 OD-IO-14: the recommended default of 3 retries (SEAM-20 §3.12 `io.publish_conflict`, 4 attempts)
pub const PUBLISH_CONFLICT_RETRIES: u32 = 3;

/// SEAM-20 §3.12 `io.publish_conflict`: initial 1 ms, cap 8 ms, multiplier 2, full jitter.
const BACKOFF_INITIAL_US: u64 = 1_000;
const BACKOFF_CAP_US: u64 = 8_000;
/// The static origin of this module's errors and its security event (operator audience only).
const ORIGIN: &str = "nv-stx-object-io/pipeline.publication";

/// What one PUT publishes. The IDs are kernel-minted by the caller (object-io mints nothing, SEAM-02 INV-DM-32); the
/// receipts are the records' durability receipts in object order (each follows its `fdatasync`, SEAM-04 INV-PF-11).
/// The key, the generation and the precondition come only from `put`, the payload length and digest only from
/// `verdict`; there is no other digest or checksum input.
#[derive(Clone, Debug)]
pub struct PublishRequest<'a> {
    /// The kernel-minted request context; scope, bucket, principal and policy come from it, never from a field.
    pub ctx: &'a RequestContext,
    /// The admitted PUT: bucket, key, declared length, precondition and the generation to adopt.
    pub put: &'a PutRequest,
    /// The permit verdict the engine matched for this commit (G12).
    pub verdict: &'a PermitVerdict,
    /// The commit identity, reconciled through the marker (INV-IO-21).
    pub commit_id: CommitId,
    /// The manifest of this version.
    pub manifest_id: ManifestId,
    /// The records, in object order.
    pub receipts: &'a [DurabilityReceipt],
    /// (S4.3 PR-B) Each sealed record's `KeyRef v1` ([`super::put::PutReady::key_refs`]), written as its RecordDirectory
    /// entry's `key_ref` (SEAM-03 §3.6.3 L809); empty for a raw body. A key ref naming no record of `receipts` is
    /// refused.
    pub key_refs: &'a [(RecordId, [u8; super::seal::KEY_REF_LEN])],
    /// B4: the body carried inline in the version (`PutReady::inline`), with no records (`receipts` and `chunks` are
    /// empty); `None` for a body written as records.
    pub inline: Option<&'a InlineBody>,
    /// The S3 ETag bytes (at most 64), computed by the engine, never a client or plugin value: an over-long one is a
    /// wiring fault (`ERR_INTERNAL`). A caller that ever takes an ETag from elsewhere validates it first.
    pub etag: Vec<u8>,
    /// When the publication commits, for `Last-Modified`; informational, never a decision (SEAM-06 INV-LK-31).
    pub committed_at_ns: i64,
    /// S6.23 A2: `committed_at_ns` is this write's raw PD TSO stamp (option (A)'s order stamp). It becomes the head's
    /// `HeadSummary.tso_ordered`; `false` for any other time source (a wall clock), never copied from an earlier head.
    pub tso_ordered: bool,
    /// (q79 C3b, lane nv-stx's SEAM-05 ruling of 13 November 2026) The PUT was answered before this publication (a
    /// one-sync or background publication, or its replay). A chunked PUT's first chunk transaction then emits
    /// [`Handoff::AnsweredStagedChunks`] (its chunks retire only under its own `Abandoned` marker) instead of
    /// [`Handoff::StagedChunks`] (retired once its lease is gone and no version exists). (S4.3 C2, R-S43C1-c) It also
    /// exempts the publication from [`Self::lease_guard`]: the guard refuses only a publication whose client answer has
    /// not been sent ([`super::lease_guard::guard_of`]).
    pub answered: bool,
    /// (S4.3 C2, SEAM-03 ruling R-S43C1-c) The publication guard of its sealed records' DEK leases
    /// ([`super::lease_guard`]): checked inside the publication transaction just before its commit, which then runs
    /// within D. `None` for a body with no lease deadline (raw, or a sealer without leases). Never applied when
    /// [`Self::answered`] is set: an acknowledged write is never refused for its lease.
    pub lease_guard: Option<LeaseGuard<'a>>,
    /// The placement generation the records were written under (SEAM-11; supplied by the exec layer, D9-3); never 0.
    pub placement_generation: u64,
    /// (SEAM-21 slice 2) What the PUT's W1 decided for a bucket with a finite `logical_total_bytes` ceiling, converted
    /// at E8 inside this transaction ([`super::quota::convert_in`]); `None` for an unlimited bucket, a part or any
    /// publication with no W1, which then writes no usage (owner ruling R1).
    pub quota: Option<QuotaCommit>,
    /// A PUT of more than [`MAX_INLINE_RECORDS`] records: one identity pair per chunk of that many records, in object
    /// order ([`chunk_count`]), kernel-minted by the caller. Empty for every other publication, and for a multipart
    /// part, which stays one page.
    pub chunks: &'a [ChunkIds],
    /// The `io.object.published` event's ID (SEAM-02 0x00A3), kernel-minted by the caller (WP-D0-11 (e)).
    pub audit_event_id: AuditEventId,
    /// The ID of the `audit.required` outbox event carrying it (SEAM-02 0x0022), kernel-minted by the caller.
    pub outbox_event_id: OutboxEventId,
    /// (WP-D0-13 task 6) The ID of the `gc.handoff` outbox event an unversioned overwrite (or a Suspended bucket's PUT
    /// replacing the previous null version) writes with its version (SEAM-02 0x0022), kernel-minted by the caller;
    /// unused when nothing is superseded. A part commit, which commits no version, uses it for a re-upload's
    /// `PartReplaced` handoff (q79 C8a).
    pub handoff_event_id: OutboxEventId,
    /// (WP-D0-13 task 6) The ID of the `gc.handoff` event the first chunk-staging transaction of a chunked PUT writes,
    /// kernel-minted by the caller: required exactly when [`PublishRequest::chunks`] is not empty (`ERR_INTERNAL`
    /// otherwise, before any transaction).
    pub staged_event_id: Option<OutboxEventId>,
    /// (WP-D1-07 task 5 slice 2) The ID of the `object.committed` outbox event the version transaction writes
    /// ([`super::committed_event`]), kernel-minted by the caller; `None` writes none (a node with no `object.committed`
    /// consumer).
    pub committed_event_id: Option<OutboxEventId>,
    /// (S6.25 item 1(b), SEAM-25 §3.8) The ID of the `metering.evidence` outbox event the version transaction writes
    /// when metering is [`Metering::Enabled`] (SEAM-02 0x0022), kernel-minted by the caller: required then
    /// (`ERR_INTERNAL` before any transaction otherwise) and unused when metering is disabled.
    pub metering_event_id: Option<OutboxEventId>,
    /// The D36 permit-view fold: the caller's pre-write check, run inside every attempt over that attempt's own reads
    /// ([`PublishGate`]); `None` runs none and reads nothing more (every caller but the bed's PUT permit).
    pub gate: Option<&'a dyn PublishGate>,
    /// (WP-D2-05 slice 1; SEAM-16 INV-EXT-33) The extension job a derived-output publication (`PublishDerivedOutput`)
    /// runs under: its row joins the attempt's lock request, is checked by [`PublishJob::admit`] before the first
    /// write, and is rewritten in the same transaction. Required exactly when `verdict` is a
    /// [`super::put::PutReady::kernel_verdict`] (`ERR_INTERNAL` otherwise, before any transaction); `None` for every
    /// client publication. It also marks the version's `object.committed` event as derived.
    pub job: Option<&'a dyn PublishJob>,
    /// (S4.18 T2-1c-1) The backup ticket a backup writer's repository publication runs under ([`PublishBackup`]): its
    /// rows join the attempt's lock request and are admitted before the first write. Like `job`, required exactly when
    /// `verdict` is a kernel verdict, and never with a job, a gate or chunks (`ERR_INTERNAL` before any transaction).
    pub backup: Option<&'a dyn PublishBackup>,
    /// S4.6 slice 2: the bound version-lifecycle provider, asked inside each attempt on the BucketRecord it read
    /// ([`super::versioning`]); `None` serves only an unversioned bucket, as before.
    pub versioning: Option<&'a dyn super::versioning::VersionPolicy>,
    /// S4.6 Object Lock slice 2 step 2d: how G11 judges the bucket's default retention rule ([`RetentionJudgement`]).
    pub retention: RetentionJudgement,
    /// S4.6 slice 3 (nv-stx5's ruling): the writer lock this PUT holds, from the token the storage kernel opened after
    /// its fingerprint matched the capability's io; `None` for a PUT that presented no token. `Some` declares
    /// SEAM-03 `Guard::WriterLockHeld` in place of `Guard::NoWriterLock`, in the same lock request (SEAM-06 §3.9).
    pub writer: Option<HeldWriter>,
    /// S4.12 slice 1: an erasure-coded PUT's stripes ([`super::put::PutReady::ec`]; S4.12b A1: one per `k` data records):
    /// each stripe's StripeDescriptor `0x25` row and its parity records' RecordDirectory `0x22` and RecordOwner `0x2B`
    /// rows commit in the version transaction (one page of records) or, S4.12b A2, with `chunks`, in the transaction of
    /// the chunk that holds the stripe's last data record; every data record's entry names its own stripe. `None` for
    /// every other publication; `Some` without the cargo feature `ec-provisional`, inline, under a job or for a part is
    /// `ERR_INTERNAL` before any transaction.
    pub ec: Option<&'a super::ec::EcRows>,
    /// Rob q125: a PUT or part written as `m + 1` full copies under an EC layout ([`super::put::PutReady::copies`]):
    /// each record's RecordDirectory `0x22` entry gets one `Placement` per copy, its receipt's first and then its
    /// copies' in pool order, all at `placement_generation`. `None` for every other publication; `Some` with `ec`,
    /// inline or a job, or copies that are not exactly the receipts' records, is `ERR_INTERNAL` before any transaction.
    pub copies: Option<&'a super::ec::CopyRows>,
    /// S3.3 (WP-D2-03): the kernel's release decision on a gated publication, written into the version release row
    /// ([`ReleaseRecord`]); `None` (every ungated publication) writes `Released`, no receipts and generation 0.
    pub release: Option<&'a ReleaseRecord>,
    /// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes of 18 November 2026, item 3): the version transaction also deletes the
    /// key's HeldKeyMarker `0x1D` row (absent: a no-op delete), so the key a returning node held stops answering 503 in
    /// the same commit that resolves it. Set by a restart replay's publication only; `false` for every client PUT.
    pub held_marker: bool,
    /// S4.32 S5e part 3 (nv-stx7 condition (i), the SEAM-03 owner's ruling of 24 November 2026): field 16 of every
    /// RecordDirectory `0x22` row this publication writes, BUILT by the storage EC write path (`exec::ec`, behind the
    /// record floor, only after the W6 re-check of the stripe's durably staged pieces) and passed through here
    /// unchanged: this module never computes a coverage. `None` (every copies, plain, part and non-EC publication)
    /// writes the rows exactly as before.
    pub coverage: Option<ProtectionCoverage>,
    /// S4.9 slice 1: a dedup PUT's records ([`super::put::PutReady::dedup`]): its reused records take their positions
    /// in the manifest with no directory row of their own and are held by this version's `Version` pin, converted from
    /// the PUT's `Staging` pin in the version transaction (G9); its fresh records are published with their fingerprint
    /// and this version's self-pin. `None` for every other publication; `Some` with chunks, inline, EC or copies is
    /// `ERR_INTERNAL` before any transaction.
    pub dedup: Option<&'a super::dedup::DedupRows>,
}

#[cfg(test)]
impl<'a> PublishRequest<'a> {
    /// The one full literal of a request in the tests: fixed non-zero test IDs, no records, `None` and `false` for
    /// every optional input. A test overrides only the fields it is about with `..PublishRequest::test_default(..)`,
    /// so a new field breaks this function and nothing else.
    pub(crate) fn test_default(
        ctx: &'a RequestContext,
        put: &'a PutRequest,
        verdict: &'a PermitVerdict,
    ) -> Self {
        Self {
            ctx,
            put,
            verdict,
            commit_id: CommitId::from_bytes([0x61; 16]).unwrap(),
            manifest_id: ManifestId::from_bytes([0x71; 16]).unwrap(),
            receipts: &[],
            key_refs: &[],
            inline: None,
            etag: Vec::new(),
            committed_at_ns: 0,
            lease_guard: None,
            tso_ordered: false,
            answered: false,
            placement_generation: 1,
            quota: None,
            chunks: &[],
            audit_event_id: AuditEventId::from_bytes([0xA3; 16]).unwrap(),
            outbox_event_id: OutboxEventId::from_bytes([0x22; 16]).unwrap(),
            handoff_event_id: OutboxEventId::from_bytes([0x23; 16]).unwrap(),
            staged_event_id: Some(OutboxEventId::from_bytes([0x24; 16]).unwrap()),
            committed_event_id: None,
            metering_event_id: None,
            gate: None,
            job: None,
            backup: None,
            versioning: None,
            retention: RetentionJudgement::default(),
            writer: None,
            ec: None,
            copies: None,
            release: None,
            held_marker: false,
            coverage: None,
            dedup: None,
        }
    }
}

/// S3.3 (WP-D2-03; SEAM-05 §3.13 `ReleaseDecision`, E5): what a gated publication writes into its version release row
/// (SEAM-03 ProcessingState `0x81`), taken from the kernel's release decision by the caller. object-io writes it as
/// given, sorted; SEAM-03 R6 refuses the row, so nothing commits, unless the refs are unique, at most 32, under a
/// non-zero generation, and all `Clean` when the state is `Released`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRecord {
    /// The decision's release state.
    pub state: ReleaseState,
    /// The receipts the decision counted, in any order (the row stores them sorted by receipt ID).
    pub receipts: Vec<ReceiptRef>,
    /// The binding-set generation the decision was taken at.
    pub binding_set_generation: BindingSetGeneration,
}

/// The version release row of a publication committed at `changed_at_ns` under `release` (E5).
fn release_row(release: Option<&ReleaseRecord>, changed_at_ns: i64) -> VersionReleaseRow {
    let Some(r) = release else {
        // no gate: exactly the row every ungated publication has written since X5-b2
        return VersionReleaseRow {
            release_state: ReleaseStateCode::Released as i32,
            changed_at_ns,
            ..Default::default()
        };
    };
    // SEAM-03 INV-MD-38: §3.6.7 R6 canonical form, one order, ascending by receipt ID bytes
    let mut refs = r.receipts.clone();
    refs.sort_unstable_by(|a, b| a.receipt.as_bytes().cmp(b.receipt.as_bytes()));
    VersionReleaseRow {
        release_state: i32::try_from(release_state_code(r.state)).unwrap_or(0),
        required_receipts: refs.iter().map(ReceiptRef::to_bytes).collect(),
        binding_set_generation: r.binding_set_generation.get(),
        changed_at_ns,
    }
}

/// (WP-D2-05 slice 1) The job a derived-output publication runs under (SEAM-16 §3.18.2: the job fence is checked in
/// the publication's own transaction). Kernel code under SEAM-05 INV-IO-05: [`PublishJob::admit`] reads nothing and
/// does bounded CPU work; it runs on every attempt, conflict retries included, so a fence that moved or a grant that
/// was removed refuses the attempt it is seen in.
pub trait PublishJob: Send + Sync + core::fmt::Debug {
    /// The job's row key.
    fn key(&self) -> nv_stx_metadata::authority::JobKey;

    /// (WP-D2-05 slice D; SEAM-14 §3.16) The DestinationGrant `0x44` row that authorises this output. Every attempt
    /// reads it with `get_for_update` under the publication's namespace scope, after the job row, so a revoke committed
    /// before the read is seen and one racing it conflicts: a revoked grant never publishes.
    fn grant(&self) -> nv_stx_metadata::authority::DestinationGrantKey;

    /// Admits this attempt for the job row and the grant row as the attempt read them (both locked; `None` when absent)
    /// and returns the job row to write in its place: the caller's fence and grant checks, and the output `generation`
    /// recorded on the job.
    ///
    /// # Errors
    /// The refusal; nothing is written and the publication ends with it (never `MD_CONFLICT`).
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
        generation: InternalGenerationId,
    ) -> Result<nv_stx_metadata::records::job::Job, NvStxError>;

    /// (S3.9 1a on 1b; SEAM-14 INV-AUZ-30, nv-stx7's live-grantee rule) The grantee whose namespace membership this
    /// output still needs: when `Some`, every attempt reads that principal's mirror (the PolicyStripe `0x05` principal
    /// row) with `get_for_update` under the publication's namespace scope, after the grant row, and
    /// [`PublishJob::admit_grantee`] decides on it before the first write, so a grantee disabled before the read refuses
    /// and one racing it conflicts. `None` (the default) reads none. Built once by the caller; no I/O (SEAM-05
    /// INV-IO-05).
    fn grantee(&self) -> Option<nv_stx_metadata::authority::PrincipalMirrorKey> {
        None
    }

    /// Admits this attempt on the grantee's mirror as it read it (locked; `None` when absent), only when
    /// [`PublishJob::grantee`] named one. The default admits.
    ///
    /// # Errors
    /// The refusal; nothing is written and the publication ends with it (never `MD_CONFLICT`).
    fn admit_grantee(
        &self,
        _mirror: Option<&nv_stx_metadata::records::principal_mirror::PrincipalMirror>,
    ) -> Result<(), NvStxError> {
        Ok(())
    }

    /// (S3.5 slice 2; SEAM-16 §3.17) The lineage of this output: when `Some`, the version carries the row's artifact as
    /// ObjectVersion field 24 `lineage_ref` and the DerivedArtifact `0x17` row is written expected-absent in the same
    /// transaction, so the version and its row commit together or not at all. `None` (the default) publishes an
    /// ordinary version with no lineage. Built once by the caller; no I/O (SEAM-05 INV-IO-05).
    fn lineage(&self) -> Option<nv_stx_metadata::records::derived_artifact::DerivedArtifact> {
        None
    }

    /// (S3.5 key-on item 7; SEAM-05 G2, SEAM-14 INV-AUZ-28) The policy guards the output's lineage decision was made
    /// on, with their SEAM-14 §3.12 digest: when `Some`, every attempt declares SEAM-03 `Guard::PolicyGuards` for them
    /// beside the writer guard, before its lock request (key-on M2: the guard keys are locked in that request, ahead
    /// of the outbox partition head), and the store checks them before the commit, so a guard that moved since the
    /// decision refuses the publication with nothing written. `None` (the default) declares none. Built once by the caller; no
    /// I/O (SEAM-05 INV-IO-05).
    fn policy_guards(&self) -> Option<(nv_stx_types::PolicyGuardSet, [u8; 16])> {
        None
    }

    /// (S3.9, CT-EXT-38) The bucket of the PluginBinding the job runs under (the source event's bucket): when `Some` and
    /// the locked job row names a binding (Job fields 20/21), every attempt reads that binding's rows locked, after the
    /// job and grant rows, and admits the attempt only by [`admit_binding_rows`], so a cancel committed before the read
    /// refuses it and one racing it conflicts. `None` (the default) rechecks no binding.
    fn binding_bucket(&self) -> Option<nv_stx_types::id::BucketId> {
        None
    }

    /// (S3.9) The refusal of an attempt [`admit_binding_rows`] refused: the job fence's own code (default
    /// `EXT_LEASE_FENCED`, the code the publication answers for a moved fence). Nothing is written.
    fn binding_fenced(&self) -> NvStxError {
        NvStxError::builder(nv_stx_errors::ext::EXT_LEASE_FENCED).build()
    }
}

/// (S3.9, CT-EXT-38; SEAM-16 §3.7.3, owner nv-stx6's ruling) The binding-generation rule of a job's publication, over
/// the binding's row at the job's generation (`at`, Job field 21) and at the next one (`next`), both read locked in the
/// publication transaction (`None` when absent). A binding keeps one live row, so:
/// - `at` present: the job's generation is the binding's live one; admitted unless it is disabled with cancel;
/// - `at` absent, `next` disabled with drain: the drain transition that moved it permits recorded old-generation work
///   (SEAM-16 §3.7.3 "Drain permits only recorded old-generation work");
/// - anything else (a cancel, a re-enable, any later generation, a removed binding): refused, so once a cancel has
///   committed no output of an earlier generation can commit.
///
/// # Errors
/// [`JobRowRefusal::Fenced`].
pub fn admit_binding_rows(
    at: Option<&nv_stx_metadata::records::plugin_binding::PluginBinding>,
    next: Option<&nv_stx_metadata::records::plugin_binding::PluginBinding>,
) -> Result<(), JobRowRefusal> {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode};
    let disabled_with = |b: &nv_stx_metadata::records::plugin_binding::PluginBinding,
                         mode: DisableMode| {
        b.desired_state == DesiredState::Disabled as i32 && b.disable_mode == mode as i32
    };
    match (at, next) {
        (Some(b), _) if !disabled_with(b, DisableMode::Cancel) => Ok(()),
        (None, Some(n)) if disabled_with(n, DisableMode::Drain) => Ok(()),
        _ => Err(JobRowRefusal::Fenced),
    }
}

/// (S3.9, CT-EXT-38) The binding rows [`admit_binding_rows`] judges `job` on, read in `txn` (locked when `lock`, as a
/// publication reads them) in `bucket`: `None` when the job names no binding (Job field 20 empty or field 21 zero: a
/// feed without PluginBinding records), which is not rechecked.
///
/// # Errors
/// The store's failure; `MD_KEY_MALFORMED` for a job row whose binding ID is not a `BindingId`.
pub async fn job_binding_rows<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: nv_stx_types::id::BucketId,
    job: &nv_stx_metadata::records::job::Job,
    lock: bool,
) -> Result<Option<BindingRows>, NvStxError> {
    use nv_stx_metadata::authority::PluginBindingKey;
    use nv_stx_metadata::records::plugin_binding::PluginBinding;
    if job.binding_id.is_empty() || job.binding_generation == 0 {
        return Ok(None);
    }
    let binding = <[u8; 16]>::try_from(job.binding_id.as_slice())
        .ok()
        .and_then(|b| nv_stx_types::id::BindingId::from_bytes(b).ok())
        .ok_or_else(|| NvStxError::builder(md::MD_KEY_MALFORMED).build())?;
    let at_key = PluginBindingKey::binding(bucket, binding, job.binding_generation)?;
    let at = if lock {
        txn.get_for_update::<PluginBinding>(&at_key).await?
    } else {
        txn.get::<PluginBinding>(&at_key).await?
    };
    // the next generation is read only when the job's is gone (the drain case); an exhausted generation has none
    let next = match (&at, job.binding_generation.checked_add(1)) {
        (None, Some(g)) => {
            let k = PluginBindingKey::binding(bucket, binding, g)?;
            if lock {
                txn.get_for_update::<PluginBinding>(&k).await?
            } else {
                txn.get::<PluginBinding>(&k).await?
            }
        }
        _ => None,
    };
    Ok(Some(BindingRows {
        at: at.map(|v| v.record),
        next: next.map(|v| v.record),
    }))
}

/// (S3.9) A job's binding rows as [`job_binding_rows`] read them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BindingRows {
    /// The binding's row at the job's generation.
    pub at: Option<nv_stx_metadata::records::plugin_binding::PluginBinding>,
    /// Its row at the next generation, read only when `at` is absent.
    pub next: Option<nv_stx_metadata::records::plugin_binding::PluginBinding>,
}

impl BindingRows {
    /// [`admit_binding_rows`] over these rows.
    ///
    /// # Errors
    /// [`JobRowRefusal::Fenced`].
    pub fn admit(&self) -> Result<(), JobRowRefusal> {
        admit_binding_rows(self.at.as_ref(), self.next.as_ref())
    }
}

/// (S4.18 T2-1c-1; SEAM-05 ruling of 16 November 2026, nv-stx, conditions 1-9) The rows a backup writer's repository
/// publication (recovery host method 0x0219) re-reads locked in its own transaction, as one attempt read them (`None`
/// when absent).
#[derive(Clone, Copy, Debug)]
pub struct BackupRows<'a> {
    /// The policy's BackupState `0xB0` kind `0x03`: its `open` ticket must be the writer's.
    pub state: Option<&'a nv_stx_metadata::records::backup_state::BackupState>,
    /// The BackupPolicy `0xB0` kind `0x01` row.
    pub policy: Option<&'a nv_stx_metadata::records::backup_policy::BackupPolicy>,
    /// The Destination `0x0E` row the policy names.
    pub destination: Option<&'a nv_stx_metadata::records::destination::Destination>,
    /// The destination bucket's binding-set head row (PluginBinding `0x80`, R23): present means a binding set exists.
    pub binding_head: Option<&'a nv_stx_metadata::records::plugin_binding::BindingSetHead>,
    /// The attempt's start timestamp (PD TSO), for the ticket's expiry.
    pub start_ts: u64,
    /// (S4.18 T2-1d) The Checkpoint `0xB0` kind `0x04` row [`PublishBackup::checkpoint`] names, read locked; `None`
    /// when it names none or the row is absent.
    pub checkpoint: Option<&'a nv_stx_metadata::records::backup_state::Checkpoint>,
}

/// (S4.18 T2-1c-1) The backup ticket a repository publication runs under (SEAM-24 §3.6; SEAM-14 YES, nv-stx7): the
/// ticket, its policy and the policy's Destination are read with `get_for_update` in every attempt, beside the bucket's
/// binding-set head row, and [`PublishBackup::admit`] decides on them before the first write. A ticket closed or
/// expired before the read refuses; a close racing it conflicts (the rows are locked), and the retry re-reads it.
/// Kernel code under SEAM-05 INV-IO-05: `admit` reads nothing and does bounded CPU work.
pub trait PublishBackup: Send + Sync + core::fmt::Debug {
    /// The policy's BackupState row key.
    fn state(&self) -> nv_stx_metadata::authority::BackupStateKey;
    /// The BackupPolicy row key.
    fn policy(&self) -> nv_stx_metadata::authority::BackupPolicyKey;
    /// The Destination row key.
    fn destination(&self) -> nv_stx_metadata::authority::DestinationKey;
    /// (S4.18 T2-1d) A Checkpoint row to read locked with the others and admit on ([`BackupRows::checkpoint`]): the
    /// kernel's seal of an accepted checkpoint is admitted on that row, the ticket being closed by then. `None` (the
    /// default) reads none.
    fn checkpoint(&self) -> Option<nv_stx_metadata::authority::CheckpointKey> {
        None
    }
    /// Admits this attempt on the rows it read.
    ///
    /// # Errors
    /// The refusal; nothing is written and the publication ends with it (never `MD_CONFLICT`).
    fn admit(&self, rows: &BackupRows<'_>) -> Result<(), NvStxError>;
}

/// (WP-D2-05 slice D) Why [`admit_grant_row`] refused an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRefusal {
    /// No grant row under the output's namespace scope: never created, or another tenant's or namespace's (the scoped
    /// read conceals it, SEAM-03 INV-MD-02).
    Absent,
    /// The grant row does not cover the output ([`DestinationGrant::covers`]).
    ///
    /// [`DestinationGrant::covers`]: nv_stx_metadata::records::destination_grant::DestinationGrant::covers
    Denied(nv_stx_metadata::records::destination_grant::GrantDenied),
}

/// (WP-D2-05 slice D; SEAM-14 §3.16, INV-AUZ-36) The grant rule of a derived publication, for a [`PublishJob::admit`]:
/// the grant row this attempt read (locked) must exist and cover an output of `release_digest` into `bucket` at
/// `now_ms`. Fail closed: absent, revoked, expired, another bucket or release, or no `nvstx:derived.create`.
///
/// # Errors
/// The refusal; the caller refuses the attempt with `EXT_CAPABILITY_DENIED`.
pub fn admit_grant_row(
    grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
    bucket: nv_stx_types::id::BucketId,
    release_digest: &[u8; 32],
    now_ms: u64,
) -> Result<(), GrantRefusal> {
    let grant = grant.ok_or(GrantRefusal::Absent)?;
    grant
        .covers(bucket.as_bytes(), release_digest, now_ms)
        .map_err(GrantRefusal::Denied)
}

/// (WP-D2-05 slice 1) Why [`admit_job_row`] refused an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobRowRefusal {
    /// The job row is gone, not leased or running, or at another fence: cancelled or taken over.
    Fenced,
    /// The job already recorded this generation as its output (Job field 19): nothing is published again.
    Published([u8; 16]),
}

/// (WP-D2-05 slice 1) The fence and replay rule of a derived publication's job row, for a [`PublishJob::admit`]:
/// only the lease at `fence` of a leased or running job publishes (SEAM-16 INV-EXT-33), and a job that recorded its
/// output never publishes again (MKT §10 L499: two deliveries, one version). Otherwise the row to write, with
/// `generation` recorded as the job's output. A takeover's claim keeps field 19, so a redelivery under a new fence is
/// still a replay.
///
/// # Errors
/// The refusal; the caller refuses the attempt with it.
pub fn admit_job_row(
    row: Option<&nv_stx_metadata::records::job::Job>,
    fence: u64,
    generation: InternalGenerationId,
) -> Result<nv_stx_metadata::records::job::Job, JobRowRefusal> {
    use nv_stx_metadata::records::job::JobState;
    let Some(row) = row.filter(|r| {
        r.fence == fence && matches!(r.job_state(), Some(JobState::Leased | JobState::Running))
    }) else {
        return Err(JobRowRefusal::Fenced);
    };
    if let Ok(done) = <[u8; 16]>::try_from(row.output_generation.as_slice()) {
        return Err(JobRowRefusal::Published(done));
    }
    let mut next = row.clone();
    next.output_generation = generation.as_bytes().to_vec();
    Ok(next)
}

/// How a publication's SEAM-05 G11 judges its bucket's default retention rule (S4.6 Object Lock slice 2 step 2d; owner
/// rulings nv-stx-8c 7 and the reconciled D1 of 10 November 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionJudgement {
    /// In every attempt, on the BucketRecord field 64 that attempt read (a configuration write committed before it is
    /// seen there), with the time sample the caller took once before the transaction (`None`: unqualified, every
    /// build today). A refusal fails the publication: nothing is written and the candidate is abandoned by its caller.
    InTransaction(Option<super::versioning::QualifiedTime>),
    /// A one-sync PUT answered before its publication: judged at its order stamp, on the permit view that admitted it
    /// one-sync, which held no field 64 (lock-enabled buckets never take one-sync). Never re-judged after the answer: a
    /// rule added after the stamp does not refuse an acknowledged PUT (nv-stx5's D1 condition: refusing it would lose it).
    DecidedAtStamp,
}

impl Default for RetentionJudgement {
    /// In the transaction, with no qualified time.
    fn default() -> Self {
        Self::InTransaction(None)
    }
}

/// The writer lock a publication holds (S4.6 slice 3; SEAM-06 §3.9 rows 4-13): the opened token's fence (its counter,
/// session and namespace epoch) and the publishing principal, which must be the lock's owner (row 6). `Debug` shows the
/// counter only (SEAM-06 INV-LK-40: no token, fingerprint or session in a log).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeldWriter {
    /// The token's writer fence (SEAM-02 §3.8).
    pub fence: nv_stx_types::generation::WriterFenceRef,
    /// The request's principal (`RequestContext::principal`), never the token's own claim.
    pub owner: nv_stx_types::id::PrincipalId,
}

impl core::fmt::Debug for HeldWriter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldWriter")
            .field("fencing_counter", &self.fence.fencing_counter)
            .finish_non_exhaustive()
    }
}

impl HeldWriter {
    /// The holding as the lock record stores it, what `WriterLock::held_refusal` compares (S5.12 step 2b: a multipart
    /// step's double use, and the held `WriterFencePin` its Create pins).
    #[must_use]
    pub fn holder(&self) -> nv_stx_metadata::records::writer_lock::LockHolder {
        nv_stx_metadata::records::writer_lock::LockHolder {
            fencing_counter: self.fence.fencing_counter.get(),
            session: *self.fence.session.as_bytes(),
            owner: *self.owner.as_bytes(),
            namespace_epoch: self.fence.namespace_epoch.get(),
        }
    }

    /// The guard that checks this holding inside the publication transaction.
    pub(crate) fn guard(&self, bucket: nv_stx_types::id::BucketId, key: ObjectKey) -> Guard {
        Guard::WriterLockHeld {
            bucket,
            key,
            holder: self.holder(),
        }
    }
}

/// What a publication attempt read at its start timestamp that a [`PublishGate`] decides on: the bucket's BucketRecord
/// (read with the namespace fence, as every attempt reads it) and the namespace's NsPolicy stripe 0 (read in the same
/// batch, only when a gate is set). Each was decoded through the SEAM-03 §3.5 owner check.
#[derive(Clone, Copy, Debug)]
pub struct GateFacts<'a> {
    /// The bucket's record, `None` when absent.
    pub bucket: Option<&'a BucketRecord>,
    /// NsPolicy stripe 0 (`StripeScope::Namespace`), `None` when absent.
    pub policy_stripe0: Option<&'a PolicyStripe>,
}

/// The D36 permit-view fold (SEAM-05 owner ruling (b), nv-stx, 7 November 2026; SEAM-14 owner ruling (i), nv-stx7): a
/// check the publication runs inside each attempt after its first read round and before its first write, on that
/// attempt's own reads at its start timestamp. The storage kernel's is the SEAM-14 `PUBLISH` re-run.
///
/// Kernel code under SEAM-05 INV-IO-05: an implementor reads nothing (no TSO, RPC or KMS call) and does bounded CPU work
/// only. A refusal ends the publication with the refusal's error; the attempt is rolled back with nothing written, and
/// it is never retried. A conflict on a later key retries the attempt and runs the gate again, at the retry's start
/// timestamp. G1..G13 are unchanged.
pub trait PublishGate: Send + Sync + core::fmt::Debug {
    /// Admits this attempt, or refuses the publication.
    ///
    /// # Errors
    /// The refusal; never `MD_CONFLICT` (a gate never asks for a retry).
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError>;
}

/// The kernel-minted identities of one chunk sub-manifest of a chunked PUT: its own staging commit (the marker its
/// transaction writes) and its manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkIds {
    /// The chunk transaction's commit identity; never the PUT's own.
    pub commit_id: CommitId,
    /// The chunk's manifest; its page 0 is the chunk's root leaf.
    pub manifest_id: ManifestId,
}

/// How many chunks a PUT of `records` records is published in: 0 for one inline page (at most
/// [`MAX_INLINE_RECORDS`]), otherwise one per [`MAX_INLINE_RECORDS`] records, the last possibly shorter.
#[must_use]
pub fn chunk_count(records: usize) -> usize {
    let width = MAX_INLINE_RECORDS as usize;
    if records <= width {
        0
    } else {
        records.div_ceil(width)
    }
}

/// The result of a committed publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishOutcome {
    /// The published generation.
    pub generation: InternalGenerationId,
    /// Its commit-order sequence.
    pub version_seq: u64,
    /// The commit identity.
    pub commit_id: CommitId,
    /// The metadata commit timestamp.
    pub commit_ts: u64,
    /// The generation this publication replaced as the head's current version (an unversioned overwrite), for CP-017's
    /// reclamation after the commit (WP-D0-13 task 6). `None` for a new key, and for an outcome settled by the reconcile
    /// (the attempt's head read is not known there).
    pub superseded: Option<InternalGenerationId>,
    /// Where the publication's T1 `io.object.published` record sits in the namespace outbox (WP-D0-11 (e)); the T1
    /// `AuditRef` names it. `None` only for an outcome settled by the reconcile.
    pub audit: Option<OutboxPosition>,
    /// How many outbox events the committed transaction emitted, every class counted (the audit event, a
    /// `gc.handoff`, an `object.committed`, a `metering.evidence`): 1 to 4. For an outbox reserve's in-memory
    /// accounting, which must count every event an outbox consumer has to pass (S6.25 item 1(b)).
    pub outbox_events: u32,
    /// S4.6 slice 2: the version has a version ID of its own (the provider's `Versioned`); `false` is `null`.
    pub versioned: bool,
    /// The bucket record the committing attempt read (fenced, in the transaction) said Unversioned: the bucket was
    /// never versioned, so the PUT's answer names no version (AWS sends no `x-amz-version-id` there). `false` for an
    /// outcome settled by the reconcile, which read no bucket record.
    pub unversioned: bool,
}

/// Every record one publication writes, with the head revision it expects (R8).
#[derive(Debug, Clone)]
pub struct PublicationSet {
    /// ObjectHead `0x10`.
    pub head_key: ObjectHeadKey,
    /// The new head.
    pub head: ObjectHead,
    /// The head revision read for update (`None`: absent).
    pub base_revision: Option<u64>,
    /// ObjectVersion `0x11`.
    pub version_key: ObjectVersionKey,
    /// The version.
    pub version: ObjectVersion,
    /// ObjectVersionOrder `0x19`.
    pub order_key: ObjectVersionOrderKey,
    /// The order row.
    pub order: ObjectVersionOrder,
    /// The version release row `0x81`.
    pub release_key: VersionReleaseRowKey,
    /// The release row.
    pub release: VersionReleaseRow,
    /// ObjectTags `0x15` and its body (S4.6), written expected-absent with the version; `None` for an untagged
    /// version, which has no row.
    pub tags: Option<(ObjectTagsKey, ObjectTags)>,
    /// ManifestPage `0x20`, the root page.
    pub page_key: ManifestPageKey,
    /// The SEAM-04 page bytes; `None` for an inline version (B4), which has no manifest.
    pub page: Option<ManifestPageBody>,
    /// RecordDirectory `0x22`, one per record (none for an inline version).
    pub directory: Vec<(RecordDirectoryKey, RecordDirectoryEntry)>,
    /// D37 K2: RecordOwner `0x2B`, one per directory entry, written in the same transaction (none for an inline
    /// version).
    pub owners: Vec<(RecordOwnerKey, RecordOwner)>,
    /// The marker the commit writes.
    pub marker: PublicationMarker,
}

#[track_caller]
fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    // s629rf3 attempt 3: 3-server PUTs refused at Publish with a plain ERR_INTERNAL, which over 60 sites raise (each a
    // wiring fault); the raise site names which. Source location only, never a key, bucket or request byte (INV-TEL-10)
    if code == err::ERR_INTERNAL {
        let at = core::panic::Location::caller();
        tracing::warn!(
            origin = ORIGIN,
            at.file = at.file(),
            at.line = at.line(),
            "io.publish: an internal refusal raised"
        );
    }
    NvStxError::builder(code).build()
}

pub(crate) fn sha256(b: &[u8]) -> Vec<u8> {
    let mut c = Context::new(&SHA256);
    c.update(b);
    c.finish().as_ref().to_vec()
}

fn tag(t: nv_stx_types::repr::ReprTag) -> ReprTag {
    ReprTag {
        code: u32::from(t.code),
        version: u32::from(t.version),
    }
}

/// `IO_PRECONDITION_FAILED` for guard G3: never retried, never a conflict (SEAM-05 §3.14).
pub(crate) fn precondition_failed() -> NvStxError {
    let b = NvStxError::builder(io::IO_PRECONDITION_FAILED).origin(ORIGIN);
    match GuardId::new("io.g3") {
        Some(g) => b.guard(g).build(),
        None => b.build(),
    }
}

/// (S4.7 folder ACL slice B) `IO_SELECTION_MOVED` for guard G3's `HeadIs` arm: never retried, never a conflict and
/// never 412 (SEAM-05 §6 row 31, INV-IO-52).
pub(crate) fn selection_moved() -> NvStxError {
    // SEAM-18 INV-TEL-10: the code only; never the key, the pinned generation or the one found
    tracing::info!(
        code = ?io::IO_SELECTION_MOVED,
        origin = ORIGIN,
        "io.publish: G3 HeadIs found the head moved since the decision; nothing is published"
    );
    let b = NvStxError::builder(io::IO_SELECTION_MOVED).origin(ORIGIN);
    match GuardId::new("io.g3") {
        Some(g) => b.guard(g).build(),
        None => b.build(),
    }
}

/// `IO_COMMIT_AMBIGUOUS`: the outcome is unknown and carries this publication's `CommitId` (SEAM-20 INV-ERR-13).
pub(crate) fn commit_ambiguous(commit: CommitId) -> NvStxError {
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .effect(nv_stx_errors::Effect::Unknown)
        .reconcile(nv_stx_errors::ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit.as_bytes()),
        })
        .origin(ORIGIN)
        .build()
}

/// What a PUT object carries through the write path as its key (`start_write_path`'s `key_of`): what its [`put_lost`]
/// answer needs. More fields arrive with the PUT exec path (E5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutKey {
    /// The object's publication attempt.
    pub commit_id: CommitId,
}

/// A PUT write path's `lost` answer ([`LostFn`](super::write::LostFn)): the failure an object is answered with when a
/// stage worker panicked while holding it, or its stage ended with it queued.
///
/// - [`LostAt::Staging`] and [`LostAt::Durability`]: `ERR_PANIC_CONTAINED`, effect `none`. Nothing of the object was
///   published, so it is a definite failure.
/// - [`LostAt::Publish`]: `IO_COMMIT_AMBIGUOUS`, effect `unknown`, with `ReconcileRef::Commit` naming the key's
///   `CommitId`. The publication may have committed, so it is never answered as a definite failure that a client
///   would retry as if nothing had happened. This is the same form `publish` returns for an undetermined commit.
///
/// **Unreconciled; the caller reconciles by CommitId (D9-3).** SEAM-05 §6 defines `IO_COMMIT_AMBIGUOUS` as the outcome
/// still unknown *after* the reconcile deadline. This answer comes before any reconcile, so it must never reach a
/// response directly. D9-3b's caller is `nv-stx-storage`'s `exec::put::PutExec`: an unknown publication outcome goes
/// to its marker reconcile (`Publish::reconcile`, D9-3 plan §7.2 step 5a), and only an absent marker or a failed read
/// is answered `IO_COMMIT_AMBIGUOUS`, as status 11 with this `ReconcileRef`. No PUT reaches the write path from the
/// exec server: `PutExec` is `#[cfg(test)]` until the slice that serves a PUT (E5/S8 or D9-4) flips it (D9-3 plan
/// §21.8), and only then drives it from the session.
///
/// It never panics (it runs in a ticket's `Drop`, possibly while a worker unwinds).
pub fn put_lost(at: LostAt, key: &PutKey) -> NvStxError {
    match at {
        LostAt::Staging | LostAt::Durability => NvStxError::builder(err::ERR_PANIC_CONTAINED)
            .origin(ORIGIN)
            .build(),
        // SEAM-20 INV-ERR-13: an unknown outcome carries the reference that resolves it (CT-ERR-19)
        // D9-3 seam: reconcile this CommitId within the request deadline before any response (lane nv-stx's D9-3)
        LostAt::Publish => commit_ambiguous(key.commit_id),
    }
}

/// `IO_GENERATION_EXISTS`, with the SEAM-05 §6 security event logged first. Every path that refuses with this code
/// goes through here. The event names the request, the generation and the error; never the object key, the bucket
/// name or any body byte (SEAM-18 class S3 stays out of the log).
fn generation_exists(ctx: &RequestContext, generation: InternalGenerationId) -> NvStxError {
    let e = NvStxError::builder(io::IO_GENERATION_EXISTS)
        .origin(ORIGIN)
        .build();
    // SEAM-05 INV-IO-54: a PUT whose generation names another commit's version is refused, logged as a security event
    tracing::error!(
        request_id = %ctx.request_id(),
        generation = %generation,
        err.code = %e.code(),
        err.kind = e.kind().public_code(),
        err.retry = e.retry().name(),
        err.effect = e.effect().name(),
        origin = ORIGIN,
        "io.publish: the PUT's generation already names another commit's version; refused (security event)"
    );
    e
}

/// One copy's `Placement` (SEAM-03 §3.6.3, from its SEAM-04 receipt).
fn placement(r: &DurabilityReceipt, placement_generation: u64) -> Result<Placement, NvStxError> {
    let locator = nv_stx_format::locator::encode_locator(&r.locator)
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(Placement {
        node_id: r.node.as_bytes().to_vec(),
        pool_id: r.locator.pool_id.to_vec(),
        locator: locator.to_vec(),
        placement_generation,
        allocation_generation: r.allocation_generation,
        flush_profile: u32::from(r.flush_profile.code()),
        qualification: u32::from(r.qualification.code()),
        writer_epoch: r.writer_epoch,
    })
}

/// The most placements one RecordDirectory entry holds (SEAM-03 `repeated Placement`, 1..=8).
const MAX_PLACEMENTS: usize = 8;

/// Rob q125: a copied publication's copies agree with its records: none with a stripe, an inline body or a job; one
/// set per receipt, each copy the same record as its receipt (ID, owner, security domain, representation, lengths and
/// payload CRC), every copy of a record on its own pool, and at most [`MAX_PLACEMENTS`] placements per entry.
///
/// # Errors
/// `ERR_INTERNAL` for any disagreement (a wiring fault, never a client's input).
fn check_copies(req: &PublishRequest<'_>) -> Result<(), NvStxError> {
    let Some(c) = req.copies else {
        return Ok(());
    };
    let bad = || refuse(err::ERR_INTERNAL);
    if req.ec.is_some()
        || req.inline.is_some()
        || req.job.is_some()
        || c.extra.len() != req.receipts.len()
    {
        return Err(bad());
    }
    for (r, copies) in req.receipts.iter().zip(&c.extra) {
        if copies.is_empty() || copies.len() >= MAX_PLACEMENTS {
            return Err(bad());
        }
        for (i, x) in copies.iter().enumerate() {
            if x.record_id != r.record_id
                || x.tenant != r.tenant
                || x.namespace != r.namespace
                || x.security_domain != r.security_domain
                || x.representation != r.representation
                || x.logical_length != r.logical_length
                || x.stored_length != r.stored_length
                || x.payload_crc32c != r.payload_crc32c
                // SEAM-05 INV-IO-16: each copy on its own pool
                || x.locator.pool_id == r.locator.pool_id
                || copies[..i]
                    .iter()
                    .any(|y| y.locator.pool_id == x.locator.pool_id)
            {
                return Err(bad());
            }
        }
        if c.of(&r.record_id).as_ptr() != copies.as_ptr() {
            return Err(bad());
        }
    }
    Ok(())
}

/// The RecordDirectory entry of one durable record (SEAM-03 §3.6.3, from the SEAM-04 receipt), with one placement for
/// the receipt and (Rob q125) one more for each of its `copies` on other pools, in order (each the same record,
/// checked by [`check_copies`]). (S4.32 S5e part 3) `coverage` is [`PublishRequest::coverage`], written as field 16
/// unchanged; the row's codec checks it against the row's shape.
fn directory_entry(
    r: &DurabilityReceipt,
    copies: &[DurabilityReceipt],
    placement_generation: u64,
    coverage: Option<&ProtectionCoverage>,
) -> Result<RecordDirectoryEntry, NvStxError> {
    let placements = core::iter::once(r)
        .chain(copies)
        .map(|c| placement(c, placement_generation))
        .collect::<Result<Vec<_>, NvStxError>>()?;
    Ok(RecordDirectoryEntry {
        record_id: r.record_id.as_bytes().to_vec(),
        security_domain: r.security_domain.as_bytes().to_vec(),
        representation: Some(RecordRepresentation {
            compression: Some(tag(r.representation.compression)),
            encryption: Some(tag(r.representation.encryption)),
            chunking: Some(tag(r.representation.chunking)),
            representation_version: u32::from(r.representation.representation_version),
            checksum_code: u32::from(r.representation.checksum_code),
        }),
        logical_length: r.logical_length,
        stored_length: r.stored_length,
        // SEAM-05 INV-IO-01: every durable copy is a placement of the one entry (SEAM-03 `repeated Placement`, 1..=8)
        placements,
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: r.payload_crc32c,
        // SEAM-03 INV-MD-38: (S4.32 S5e part 3, nv-stx7 condition (i)) field 16 as the caller built it, never computed here
        coverage: coverage.cloned(),
        ..Default::default()
    })
}

/// The checks that need no metadata read, run once before the first `begin` (so a refusal here opens no transaction)
/// and again by [`build`]. Returns the context's bucket. The multipart part commit runs the same checks over its
/// staged candidate (`super::multipart::commit_part`).
pub(crate) fn precheck<'c>(req: &PublishRequest<'c>) -> Result<&'c BucketContext, NvStxError> {
    precheck_with(req, None)
}

/// q79 C7: [`precheck`] for a multipart part of more than [`MAX_INLINE_RECORDS`] records, staged as `leaves` leaf pages
/// of its own manifest under one Interior root (nv-stx's SEAM-05 ruling, 13 November 2026). It carries no chunk
/// identities (`chunks` empty), and `leaves` is exactly its [`chunk_count`].
///
/// # Errors
/// As [`precheck`]; `ERR_INTERNAL` when `leaves` is not the part's leaf count or the part carries chunk identities.
pub(crate) fn precheck_part<'c>(
    req: &PublishRequest<'c>,
    leaves: usize,
) -> Result<&'c BucketContext, NvStxError> {
    precheck_with(req, Some(leaves))
}

/// q79 C7: the leaf pages one Interior root of a part holds (a SEAM-04 page's entry bound).
pub const MAX_PART_LEAVES: usize = MAX_PAGE_ENTRIES;

// q79 C7 (nv-stx's amended ruling Q1(b)): every legal part (at most S3's 5 GiB, the PUT bound) fits one Interior root of
// leaf pages at the product's record size, so the leaf bound is an invariant, never a client-facing refusal
const _: () = assert!(
    super::engine::MAX_PUT_SIZE.div_ceil(super::engine::EngineLimits::DEFAULT.record_size)
        <= (MAX_PART_LEAVES as u64) * (MAX_INLINE_RECORDS as u64)
);

/// q79 C7: whether a part of `leaves` leaf pages fits one Interior root (the invariant guard of nv-stx's amended ruling
/// Q1(b): a part over it is a configuration fault, `ERR_INTERNAL`, never a client refusal).
pub(crate) const fn part_leaves_fit(leaves: usize) -> bool {
    leaves <= MAX_PART_LEAVES
}

fn precheck_with<'c>(
    req: &PublishRequest<'c>,
    part_leaves: Option<usize>,
) -> Result<&'c BucketContext, NvStxError> {
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C3) an export-read context publishes nothing (a PUT, a part or a
    // derived or repository object alike), before any chunk is staged or any transaction opens
    super::engine::refuse_export_read(req.ctx)?;
    let bucket = req
        .ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    // SEAM-05 INV-IO-14: the publication never leaves the context's bucket, so never its namespace
    if req.put.bucket != bucket.bucket {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // the ETag is the engine's own value, so an over-long one is a wiring fault, never a peer's bad message
    if req.etag.len() > 64 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-05 INV-IO-19: G12, the verdict matched for this commit covers exactly the declared length
    if req.verdict.commit_id() != req.commit_id || req.verdict.actual_len() != req.put.len {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // WP-D2-05 slice 1: a kernel verdict (bytes no permit covered) publishes only under a job, and a job only with one,
    // so a client PUT can never skip its permit match, and a derived output never borrows a client's permit
    // (S4.18 T2-1c-1) a backup writer's repository object is the other kernel-verdict publication: never with a job
    if req.verdict.is_kernel() != (req.job.is_some() || req.backup.is_some())
        || (req.job.is_some() && req.backup.is_some())
    {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // a derived publication (or a repository object) writes no chunk sub-manifest (its output is at most one inline
    // page). (S4.7) A derived publication may run a gate: storage's folder decision rechecks, on this attempt's NsPolicy
    // stripe 0, the policy generation it was decided at (SEAM-14 §3.16), as the bed PUT's permit fold does. A repository
    // object (S4.18 T2-1c-1) runs none
    if (req.job.is_some() || req.backup.is_some()) && !req.chunks.is_empty() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    if req.backup.is_some() && req.gate.is_some() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // (S4.18 T2-1c-1) a repository object is never striped or copied (storage publishes it inline only, within B4)
    if req.backup.is_some() && (req.ec.is_some() || req.copies.is_some()) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-02 INV-DM-22: a generation is never 0
    if req.placement_generation == 0 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // S4.12 slice 1: a stripe's rows agree with this publication's records before any transaction
    #[cfg(feature = "ec-provisional")]
    stripe::check(req)?;
    #[cfg(not(feature = "ec-provisional"))]
    if req.ec.is_some() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // Rob q125: a copied body's copies are exactly its records, each on distinct pools, before any transaction
    check_copies(req)?;
    // SEAM-05 OD-IO-03: one inline manifest page of at most 16 extents, or, for a PUT the caller gave chunk identities
    // (PILOT, the XO's GO of 6 November 2026), one chunk sub-manifest per 16 records under one ASSEMBLY root of at most
    // 509 entries. A caller with no chunk identities (the multipart part commit) keeps the one-page bound
    // S4.9 slice 1: a dedup PUT's records are its receipts and the records it reuses
    super::dedup::check_rows(req)?;
    let reused = req.dedup.map_or(0, |d| d.reused.len());
    let want = chunk_count(
        req.receipts
            .len()
            .checked_add(reused)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
    );
    if let Some(leaves) = part_leaves {
        // q79 C7: a part over one page is leaf pages of its own manifest, never chunk sub-manifests; more leaves than
        // one Interior root holds is a configuration fault (the const assert above), never a client's refusal
        if !req.chunks.is_empty() || leaves != want || !part_leaves_fit(want) {
            return Err(refuse(err::ERR_INTERNAL));
        }
    } else if want > 0 && req.chunks.is_empty() {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    if part_leaves.is_none() && req.chunks.len() != want {
        return Err(refuse(err::ERR_INTERNAL));
    }
    if want > MAX_PAGE_ENTRIES {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    // SEAM-05 INV-IO-03: every chunk has its own fresh commit and manifest, never the PUT's or another chunk's
    for (i, c) in req.chunks.iter().enumerate() {
        if c.commit_id == req.commit_id
            || c.manifest_id == req.manifest_id
            || req.chunks[..i]
                .iter()
                .any(|p| p.commit_id == c.commit_id || p.manifest_id == c.manifest_id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
    }
    if let Some(body) = req.inline {
        // SEAM-05 INV-IO-19: B4, an inline body is the engine's own bytes (only `PutSession::finish` builds one), and
        // the verdict matched exactly them: the same SHA-256 and the declared length; it has no record of its own.
        // q143 = B rule 2: an inline body always has its digest, so a verdict without one never publishes it
        if req.verdict.digest() != Some(body.sha256())
            || u64::try_from(body.bytes().len()).ok() != Some(req.put.len)
            || body.bytes().is_empty()
            || body.bytes().len() > nv_stx_metadata::value::INLINE_PAYLOAD_MAX
            || !req.receipts.is_empty()
            || !req.chunks.is_empty()
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        return Ok(bucket);
    }
    let scope = req.ctx.scope();
    let lease = req.receipts.first().map(|r| r.staging_lease_id);
    // WP-M0-20 4c slice 2b (SEAM-05 INV-IO-09): an encrypted bucket's records are each sealed under its suite (and
    // nothing else); every other bucket's are raw
    let expected = match bucket.encryption.mode {
        EncryptionSummary::None => RAW,
        EncryptionSummary::Encrypted { suite } => nv_stx_encoded_store::store::Representation {
            encryption: suite.tag(),
            ..RAW
        },
    };
    // S4.8 task 3: a compressed bucket's records are each either compressed under its selected codec, with fewer stored
    // than logical bytes, or raw (the codec could not shrink it); never compressed in any other bucket
    let compressed = match &bucket.compression {
        nv_stx_types::profile::Selection::Selected(c) => {
            Some(nv_stx_encoded_store::store::Representation {
                compression: c.codec(),
                ..expected
            })
        }
        nv_stx_types::profile::Selection::None => None,
    };
    for (i, r) in req.receipts.iter().enumerate() {
        // SEAM-05 INV-IO-14: every record lives in the context's own namespace
        if r.tenant != scope.tenant || r.namespace != scope.namespace {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // SEAM-05 INV-IO-13: every record is in the bucket's own security domain (SEAM-04 INV-PF-07)
        if r.security_domain != bucket.encryption.security_domain {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // G8/G13 (partial): one candidate is staged under one staging lease, and names each record once
        if Some(r.staging_lease_id) != lease {
            return Err(refuse(err::ERR_INTERNAL));
        }
        if req.receipts[..i].iter().any(|p| p.record_id == r.record_id) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // SEAM-05 INV-IO-11: the reader decodes by the recorded representation; the GET serves raw, and a sealed
        // record of its bucket's suite through its opener, both with logical bytes as long as stored bytes (the tag is
        // in AEAD_PARAMS), and (S4.8 task 3) a compressed record of its bucket's codec through its decoder, with fewer
        // stored than logical bytes; anything else would publish a version no GET can serve
        let as_applied = (r.representation == expected && r.stored_length == r.logical_length)
            || (Some(r.representation) == compressed && r.stored_length < r.logical_length);
        if !as_applied {
            return Err(refuse(err::ERR_INTERNAL));
        }
    }
    // the leaf entries tile [0, len) in order, checked u64 (SEAM-05 §3.12, INV-IO-40). The receipts are the engine's
    // own and a client body of the wrong length was already refused by the PUT session, so a mismatch is a wiring
    // fault
    let mut total = 0u64;
    for r in req.receipts {
        total = total
            .checked_add(r.logical_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    }
    for (_, r) in req.dedup.map_or(&[][..], |d| &d.reused) {
        total = total
            .checked_add(r.logical_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    }
    if total != req.put.len {
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(bucket)
}

/// Builds the record set of one publication over `current`, the head read for update, as an unversioned bucket's
/// (pure): the new generation becomes the head's null version. `publish` builds over the provider's disposition for
/// the versioning its transaction read instead.
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names no bucket, or the PUT names another bucket.
/// - `ERR_UNSUPPORTED`: more than 16 records.
/// - `ERR_INTERNAL`: a wiring fault no client can cause: an ETag longer than 64 bytes, receipts that do not tile the
///   PUT's length or whose lengths overflow u64, a verdict for another commit or length, placement generation 0, a
///   receipt of another tenant, namespace, security domain or staging lease, a duplicate record, a representation
///   other than raw (or stored ≠ logical length), a page or locator that cannot be encoded, or an overflowing
///   sequence.
pub fn build(
    req: &PublishRequest<'_>,
    current: Option<&Versioned<ObjectHead>>,
) -> Result<PublicationSet, NvStxError> {
    precheck(req)?;
    // the unversioned row: `build` reads no BucketRecord, so a versioned disposition comes only from `attempt`
    build_over(
        req,
        current,
        version_body(req)?,
        super::versioning::UNVERSIONED_PUBLISH,
    )
}

/// What a version publishes its bytes as: the manifest of its records, or (B4) the bytes themselves.
#[derive(Debug, Clone)]
pub(crate) enum VersionBody<'a> {
    /// A root manifest page and its RecordDirectory entries.
    Staged(StagedManifest),
    /// The whole object, carried in the ObjectVersion (field 22), with no manifest and no record.
    Inline(&'a [u8]),
}

/// The body of a PUT that stages no chunks: its inline bytes, or its one leaf page (pure).
fn version_body<'a>(req: &PublishRequest<'a>) -> Result<VersionBody<'a>, NvStxError> {
    Ok(match req.inline {
        Some(b) => VersionBody::Inline(b.bytes()),
        None => VersionBody::Staged(staged_manifest(req)?),
    })
}

/// [`build`] over the version's root manifest: a PUT's one leaf page ([`staged_manifest`]) or a chunked PUT's ASSEMBLY
/// root, whose chunks were staged before, versioned by the provider's `disposition` (pure).
fn build_over(
    req: &PublishRequest<'_>,
    current: Option<&Versioned<ObjectHead>>,
    body: VersionBody<'_>,
    disposition: PublishDisposition,
) -> Result<PublicationSet, NvStxError> {
    let bucket = precheck(req)?;
    let facts = VersionFacts {
        ctx: req.ctx,
        bucket,
        key: &req.put.key,
        // SEAM-05 INV-IO-54: the generation the PUT token binds is adopted unchanged; object-io never mints or
        // substitutes one
        generation: req.put.generation,
        commit_id: req.commit_id,
        manifest_id: req.manifest_id,
        len: req.put.len,
        etag: &req.etag,
        committed_at_ns: req.committed_at_ns,
        tso_ordered: req.tso_ordered,
        placement_generation: req.placement_generation,
        // SEAM-05 INV-IO-19: R19 field 21 is the engine's own SHA-256, from the only PermitVerdict constructor
        // (PutReady::verdict, which copies PutReady::sha256 after the permit matched); never the permit's or a
        // client's checksum, which PublishRequest cannot carry. q143 = B: a verdict with no digest leaves it empty (no
        // whole-object digest, as a multipart Complete writes), never 32 zero bytes
        payload_sha256: req.verdict.digest().map_or_else(Vec::new, |d| d.to_vec()),
        metadata: &req.put.metadata,
        version: disposition.version,
        prior_null: current
            .map(|h| h.record.null_version.clone())
            .unwrap_or_default(),
        upload: None,
        release: req.release,
    };
    // W6 (SEAM-05 §3.14): the null version follows the provider's disposition for the bucket's versioning as this
    // transaction read it (`version_rows`: a `Null` version becomes the key's null version, a `Versioned` one keeps it)
    version_rows(&facts, body, head_sequence(current)?)
}

/// The generation a publication of `generation` over `current` hands to CP-017 by the provider's `supersede` (pure):
/// the previous current version (`Previous`), the previous null version only (`NullOnly`), or none (`Nothing`); never
/// `generation` itself (a replay), and none for no head or an empty or malformed slot.
pub(crate) fn superseded_by(
    supersede: Supersede,
    current: Option<&Versioned<ObjectHead>>,
    generation: InternalGenerationId,
) -> Option<InternalGenerationId> {
    let h = current?;
    let slot = match supersede {
        Supersede::Previous => &h.record.current,
        Supersede::NullOnly => &h.record.null_version,
        Supersede::Nothing => return None,
    };
    <[u8; 16]>::try_from(slot.as_slice())
        .ok()
        .and_then(|g| InternalGenerationId::from_bytes(g).ok())
        .filter(|g| *g != generation)
}

/// R8: the version sequence the publication takes, the head revision it read (`None`: absent) and the revision the
/// commit assigns (the stored revision + 1, or 1 when absent).
pub(crate) fn head_sequence(
    current: Option<&Versioned<ObjectHead>>,
) -> Result<(u64, Option<u64>, u64), NvStxError> {
    Ok(match current {
        Some(v) => (
            v.record
                .last_version_seq
                .checked_add(1)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
            Some(v.revision),
            v.revision
                .checked_add(1)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        ),
        None => (1, None, 1),
    })
}

/// What one unversioned version publication writes, whatever built its manifest: a PUT's leaf page ([`build`]) or a
/// multipart assembly page (`super::multipart::complete_upload`).
pub(crate) struct VersionFacts<'a> {
    /// The kernel-minted context; the owner, the policy generation and the bucket come from it.
    pub(crate) ctx: &'a RequestContext,
    /// The context's bucket.
    pub(crate) bucket: &'a BucketContext,
    /// The object key.
    pub(crate) key: &'a ObjectKey,
    /// The token-bound generation the version is published under.
    pub(crate) generation: InternalGenerationId,
    /// The publication's commit identity.
    pub(crate) commit_id: CommitId,
    /// The version's manifest (its page 0 is `page`).
    pub(crate) manifest_id: ManifestId,
    /// The version's logical length.
    pub(crate) len: u64,
    /// The S3 ETag bytes (at most 64).
    pub(crate) etag: &'a [u8],
    /// `committed_at_ns` (informational).
    pub(crate) committed_at_ns: i64,
    /// S6.23 A2: `committed_at_ns` is this commit's raw TSO stamp (`HeadSummary.tso_ordered`).
    pub(crate) tso_ordered: bool,
    /// The placement generation; never 0.
    pub(crate) placement_generation: u64,
    /// R19 field 21: 32 bytes, or empty for "no whole-object digest".
    pub(crate) payload_sha256: Vec<u8>,
    /// Fields 10 and 12: the PUT's `Content-Type` and user metadata (empty for none, and for a multipart assembly,
    /// whose upload stores none yet).
    pub(crate) metadata: &'a PutMetadata,
    /// S4.6 slice 2: the public version the provider's disposition gave this version (`Null` with no provider).
    pub(crate) version: PublicVersion,
    /// The head's `null_version` before this publication (empty: none, or no head); a `Versioned` publication keeps it.
    pub(crate) prior_null: Vec<u8>,
    /// q87 MP2 field 23: the upload a Complete publishes (its part records then belong to the upload), else `None`.
    pub(crate) upload: Option<UploadId>,
    /// S3.3: the gated publication's release decision for the release row; `None` for no gate.
    pub(crate) release: Option<&'a ReleaseRecord>,
}

/// The manifest of one staged candidate: its one inline root page (OD-IO-03 (a)) and one RecordDirectory entry per
/// record. A publication writes it with its version; a multipart part writes it with its part record, and the part's
/// `staged_manifest_id` names the page's `manifest_id`, so Complete finds the part's records through ManifestPage
/// (`manifest_id`, page 0).
#[derive(Debug, Clone)]
pub(crate) struct StagedManifest {
    /// The root reference a version (or an assembly) carries.
    pub(crate) root: ManifestRootRef,
    /// The SEAM-04 page bytes of ManifestPage `0x20` (manifest `req.manifest_id`, page 0).
    pub(crate) page: ManifestPageBody,
    /// RecordDirectory `0x22`, one per record.
    pub(crate) directory: Vec<(RecordDirectoryKey, RecordDirectoryEntry)>,
    /// D37 K2: each record's RecordOwner `0x2B` intent, which every transaction that writes `directory` writes with
    /// it, expected absent: no `0x22` entry ever commits without its `0x2B` (the segment sweep finds the entry through
    /// it). At most [`MAX_INLINE_RECORDS`] each, as `directory` (SEAM-05 INV-IO-04).
    pub(crate) owners: Vec<(RecordOwnerKey, RecordOwner)>,
}

/// Builds the [`StagedManifest`] of `req` (pure). The caller has run [`precheck`] on `req`.
///
/// # Errors
/// `ERR_INTERNAL`: an overflowing length, or a page or locator that cannot be encoded.
pub(crate) fn staged_manifest(req: &PublishRequest<'_>) -> Result<StagedManifest, NvStxError> {
    #[cfg(feature = "ec-provisional")]
    {
        let mut staged = leaf_manifest(req, req.manifest_id, req.receipts)?;
        stripe::stamp(req, &mut staged)?;
        Ok(staged)
    }
    #[cfg(not(feature = "ec-provisional"))]
    leaf_manifest(req, req.manifest_id, req.receipts)
}

/// S4.12 slice 1: the stripe rows of an erasure-coded PUT's publication (S4.12b: crate-visible, so a part commit
/// writes its stripes' rows with the same builders).
#[cfg(feature = "ec-provisional")]
#[path = "publication_ec.rs"]
pub(crate) mod stripe;

/// D37 K2: the RecordOwner `0x2B` intent of one record of `req`: its object, generation and staging lease, so the
/// segment sweep, holding only the record ID, finds the record's grouped `0x22` entry.
fn owner_row(req: &PublishRequest<'_>, r: &DurabilityReceipt) -> (RecordOwnerKey, RecordOwner) {
    (
        RecordOwnerKey {
            record: r.record_id,
        },
        RecordOwner {
            record_id: r.record_id.as_bytes().to_vec(),
            bucket_id: req.put.bucket.as_bytes().to_vec(),
            key: req.put.key.as_bytes().to_vec(),
            generation: req.put.generation.as_bytes().to_vec(),
            staging_lease: r.staging_lease_id.as_bytes().to_vec(),
        },
    )
}

/// The one root leaf page of `receipts` under `manifest_id`, covering `[0, their total length)`, and their
/// RecordDirectory entries (pure): a PUT's or a part's whole manifest, or one chunk of a chunked PUT.
fn leaf_manifest(
    req: &PublishRequest<'_>,
    manifest_id: ManifestId,
    receipts: &[DurabilityReceipt],
) -> Result<StagedManifest, NvStxError> {
    leaf_page(req, manifest_id, receipts, 0, 0)
}

/// q79 C7: leaf page `page_number` of a part manifest over `receipts`, starting at part offset `start` (pure): level 0,
/// not the root, its entries at part offsets, covering `[start, start + their length)` of the part's `put.len`; with
/// its records' RecordDirectory entries and owners. Its `root` is the page's own reference (its SHA-256 is the digest
/// the Interior root's entry carries).
///
/// # Errors
/// `ERR_INTERNAL`: an overflowing length, or a page that cannot be encoded.
pub(crate) fn part_leaf(
    req: &PublishRequest<'_>,
    page_number: u32,
    start: u64,
    receipts: &[DurabilityReceipt],
) -> Result<StagedManifest, NvStxError> {
    if page_number == 0 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    leaf_page(req, req.manifest_id, receipts, page_number, start)
}

/// q79 C7: a part's Interior root (page 0, level 1) over its leaf pages' `entries` (pure). It writes no RecordDirectory
/// entry: the records' entries were written with their leaves.
///
/// # Errors
/// `ERR_INTERNAL`: a page that cannot be encoded.
pub(crate) fn part_root(
    req: &PublishRequest<'_>,
    entries: Vec<InteriorEntry>,
) -> Result<StagedManifest, NvStxError> {
    let scope = req.ctx.scope();
    let len = req.put.len;
    let pages = u32::try_from(entries.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let page_bytes = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 1,
            root: true,
            assembly: false,
            manifest_id: *req.manifest_id.as_bytes(),
            page_number: 0,
            logical_start: 0,
            logical_end: len,
            object_logical_length: len,
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            entries: Entries::Interior(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    let root = ManifestRootRef {
        manifest_id: req.manifest_id.as_bytes().to_vec(),
        page_count: pages,
        root_digest: sha256(&page_bytes),
        page_format_version: PAGE_FORMAT_VERSION,
    };
    let page = ManifestPageBody::new(page_bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(StagedManifest {
        root,
        page,
        directory: Vec::new(),
        owners: Vec::new(),
    })
}

/// A level-0 page `page_number` of `manifest_id` over `receipts` from object offset `start`: the root leaf of a whole
/// manifest (page 0, start 0, covering the receipts' total), or (q79 C7) a part's non-root leaf page.
fn leaf_page(
    req: &PublishRequest<'_>,
    manifest_id: ManifestId,
    receipts: &[DurabilityReceipt],
    page_number: u32,
    start: u64,
) -> Result<StagedManifest, NvStxError> {
    let scope = req.ctx.scope();
    let root = page_number == 0;
    // S4.9 slice 1: a dedup PUT's reused records take their positions in the one root page (`precheck` held a dedup
    // publication to one page of a whole PUT)
    let reused = match req.dedup {
        Some(d) if root && start == 0 => &d.reused[..],
        _ => &[][..],
    };
    let mut entries = Vec::with_capacity(receipts.len().saturating_add(reused.len()));
    let mut offset = start;
    let mut fresh = receipts.iter();
    let mut taken = reused.iter().peekable();
    let total = receipts.len().saturating_add(reused.len());
    for position in 0..total {
        let (record_id, logical_length) = match taken.peek() {
            Some((p, r)) if *p == position => {
                let _ = taken.next();
                (r.record_id, r.logical_length)
            }
            _ => {
                let r = fresh.next().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                (r.record_id, r.logical_length)
            }
        };
        entries.push(LeafEntry {
            logical_offset: offset,
            logical_length,
            record_id: *record_id.as_bytes(),
            record_logical_offset: 0,
            record_logical_length: logical_length,
            record_kind: LEAF_RECORD_KIND_DATA,
        });
        // `precheck` refused an overflowing sum already; kept checked (INV-IO-40)
        offset = offset
            .checked_add(logical_length)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    }
    // the receipts' total: for a whole PUT `precheck` made it the PUT's length; a part's leaf covers its own range of
    // the part's length
    let end = offset;
    let object_len = if root { end } else { req.put.len };
    let page_bytes = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root,
            assembly: false,
            manifest_id: *manifest_id.as_bytes(),
            page_number,
            logical_start: start,
            logical_end: end,
            object_logical_length: object_len,
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            entries: Entries::Leaf(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    let manifest_root = ManifestRootRef {
        manifest_id: manifest_id.as_bytes().to_vec(),
        page_count: 1,
        root_digest: sha256(&page_bytes),
        page_format_version: PAGE_FORMAT_VERSION,
    };
    let page = ManifestPageBody::new(page_bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let directory = receipts
        .iter()
        .map(|r| {
            Ok((
                // D37 K2: the entry sits in its object's group; `precheck` held `put.bucket` to the context's
                RecordDirectoryKey {
                    bucket: req.put.bucket,
                    key: req.put.key.clone(),
                    record: r.record_id,
                },
                {
                    let mut entry = directory_entry(
                        r,
                        req.copies.map_or(&[][..], |c| c.of(&r.record_id)),
                        req.placement_generation,
                        req.coverage.as_ref(),
                    )?;
                    // S4.3 PR-B (SEAM-03 §3.6.3 L809): the creation envelope's key, for a sealed record only
                    if let Some((_, k)) = req.key_refs.iter().find(|(id, _)| *id == r.record_id) {
                        entry.key_ref = k.to_vec();
                    }
                    // S4.9 slice 1: a fresh record of a dedup PUT carries its fingerprint and its version's self-pin
                    // (written by `dedup::publish_pins` in the same transaction), so it may later be a candidate
                    if let Some(fp) = req.dedup.and_then(|d| d.fresh_fingerprint(&r.record_id)) {
                        entry.fingerprint = fp.entry_bytes();
                        entry.pin_count_hint = 1;
                    }
                    entry
                },
            ))
        })
        .collect::<Result<Vec<_>, NvStxError>>()?;
    // S4.3 PR-B: every key ref names a record of this publication, never a stray one
    if req
        .key_refs
        .iter()
        .any(|(id, _)| !req.receipts.iter().any(|r| r.record_id == *id))
    {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let owners = receipts.iter().map(|r| owner_row(req, r)).collect();
    Ok(StagedManifest {
        root: manifest_root,
        page,
        directory,
        owners,
    })
}

/// One chunk of a chunked PUT: its identities, its leaf manifest and the ASSEMBLY root's entry naming it.
struct Chunk {
    ids: ChunkIds,
    manifest: StagedManifest,
    entry: PartEntry,
    /// S4.12b A2: the StripeDescriptor `0x25` rows of the stripes whose last data record is in this chunk (their parity
    /// entries and owners are in `manifest`); empty for a PUT that is not erasure-coded.
    #[cfg(feature = "ec-provisional")]
    stripes: Vec<(
        nv_stx_metadata::authority::StripeDescriptorKey,
        nv_stx_metadata::records::record_directory::StripeDescriptorBody,
    )>,
}

/// The chunks of a chunked PUT (pure): [`MAX_INLINE_RECORDS`] receipts each, in object order, each a root leaf page of
/// its own manifest, and the entry that binds its range and its page's SHA-256 into the ASSEMBLY root. The caller ran
/// [`precheck`], so there is one identity pair per chunk.
fn chunks_of(req: &PublishRequest<'_>) -> Result<Vec<Chunk>, NvStxError> {
    let mut out = Vec::with_capacity(req.chunks.len());
    let mut offset = 0u64;
    let width = MAX_INLINE_RECORDS as usize;
    for (index, (ids, receipts)) in req
        .chunks
        .iter()
        .zip(req.receipts.chunks(width))
        .enumerate()
    {
        #[cfg_attr(not(feature = "ec-provisional"), allow(unused_mut))]
        let mut manifest = leaf_manifest(req, ids.manifest_id, receipts)?;
        // S4.12b A2: the chunk's data entries name their stripes, and the stripes that close in it (their last data
        // record is one of its records) commit their parity rows and descriptors with it (SEAM-05 INV-IO-04: at most the
        // chunk's 16 records' stripes per transaction). The page bytes hold no stripe, so its root digest is unchanged
        #[cfg(feature = "ec-provisional")]
        let stripes = {
            let first = index
                .checked_mul(width)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            stripe::stamp_records(req, first, &mut manifest)?;
            stripe::descriptor_rows_closing(req, first, first.saturating_add(receipts.len()))?
        };
        #[cfg(not(feature = "ec-provisional"))]
        let _ = index;
        let mut len = 0u64;
        for r in receipts {
            // SEAM-05 INV-IO-40: checked u64
            len = len
                .checked_add(r.logical_length)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let digest: [u8; 32] = manifest
            .root
            .root_digest
            .as_slice()
            .try_into()
            .map_err(|_| refuse(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-24: the root references each chunk's manifest by identity and root digest, as a multipart
        // assembly references a part's; no payload or extent is copied
        let entry = PartEntry {
            part_manifest_id: *ids.manifest_id.as_bytes(),
            logical_start: offset,
            logical_end: end,
            part_root_sha256: digest,
        };
        out.push(Chunk {
            ids: *ids,
            manifest,
            entry,
            #[cfg(feature = "ec-provisional")]
            stripes,
        });
        offset = end;
    }
    Ok(out)
}

/// The ASSEMBLY root page of a chunked PUT over its chunks' entries (pure). It writes no RecordDirectory entry: the
/// records' entries were written with their chunks.
fn assembly_manifest(
    req: &PublishRequest<'_>,
    entries: Vec<PartEntry>,
) -> Result<StagedManifest, NvStxError> {
    let scope = req.ctx.scope();
    let len = req.put.len;
    let page_bytes = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: true,
            manifest_id: *req.manifest_id.as_bytes(),
            page_number: 0,
            logical_start: 0,
            logical_end: len,
            object_logical_length: len,
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            entries: Entries::Part(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    let root = ManifestRootRef {
        manifest_id: req.manifest_id.as_bytes().to_vec(),
        page_count: 1,
        root_digest: sha256(&page_bytes),
        page_format_version: PAGE_FORMAT_VERSION,
    };
    let page = ManifestPageBody::new(page_bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(StagedManifest {
        root,
        page,
        directory: Vec::new(),
        owners: Vec::new(),
    })
}

/// A chunk that could not be staged: the PUT is abandoned with nothing published (the version transaction never
/// began), so the error is a definite one, never an unknown outcome to reconcile.
fn chunk_failed(req: &PublishRequest<'_>, index: usize, e: &NvStxError) -> NvStxError {
    tracing::warn!(
        request_id = %req.ctx.request_id(),
        origin = ORIGIN,
        chunk = index,
        store.code = ?e.code(),
        "io.publish: a chunk sub-manifest was not staged; the PUT is abandoned, nothing published"
    );
    NvStxError::builder(io::IO_CANDIDATE_ABANDONED)
        .origin(ORIGIN)
        .build()
}

/// Stages a chunked PUT's chunks, one CP-019 transaction each (the chunk's page and its at most 16 RecordDirectory
/// entries, every row expected absent, and the chunk's own marker; S4.12b A2: for an erasure-coded PUT also the parity
/// entries, owners and descriptors of the stripes closing in the chunk), then returns the ASSEMBLY root over them. Each
/// transaction's key count is bounded by the chunk width, never by the object's size (INV-IO-04). Until the version
/// transaction commits, the staged chunks are unreferenced staging: nothing reaches them from a head or version
/// (INV-IO-02); their reclaim is CP-017's (a gap in the pilot, as for an abandoned upload's parts).
///
/// q79 C3 (design note S6.19-q79-design-chunked, "resumable staging"): a chunk whose own marker already reads
/// Committed was staged under these same identities by an earlier attempt (a replay resuming an answered chunked PUT);
/// it is not staged again, its root entry is the same pure function of its receipts, and its RecordDirectory keys are
/// returned so the version transaction re-reads them locked ([`check_skipped`]). A fresh PUT's identities are fresh, so
/// every marker reads absent and nothing changes for it.
async fn stage_chunks<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &PublishRequest<'_>,
    bucket: nv_stx_types::id::BucketId,
) -> Result<(StagedManifest, Vec<RecordDirectoryKey>), NvStxError> {
    let chunks = chunks_of(req)?;
    // WP-D0-13 task 6 (XO ruling, 7 November 2026): the first chunk transaction also commits the PUT's durable handoff
    // of every chunk it will stage, so a PUT that fails or crashes after a chunk committed and before its version
    // leaves CP-017 the event; a chunk no version of this generation references is unreferenced staging
    let staged = {
        let lease = req
            .receipts
            .first()
            .map(|r| r.staging_lease_id)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let chunks = req.chunks.iter().map(|c| c.manifest_id).collect();
        // q79 C3b: an answered PUT may still publish after its lease is gone (a replay), so its chunks wait for its
        // own Abandoned marker, never for the lease alone
        let h = if req.answered {
            Handoff::AnsweredStagedChunks {
                bucket,
                key: req.put.key.clone(),
                generation: req.put.generation,
                lease,
                chunks,
                commit: req.commit_id,
            }
        } else {
            Handoff::StagedChunks {
                bucket,
                key: req.put.key.clone(),
                generation: req.put.generation,
                lease,
                chunks,
            }
        };
        let event_id = req
            .staged_event_id
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // a handoff that does not encode is a wiring fault, refused before any transaction
        h.encode().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        (h, event_id)
    };
    let mut staged = Some(staged);
    let mut entries = Vec::with_capacity(chunks.len());
    let mut skipped = Vec::new();
    for (index, c) in chunks.into_iter().enumerate() {
        let marker =
            super::multipart::marker(bucket, &req.put.key, req.put.generation, c.ids.commit_id);
        let mut txn = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        // q79 C3: a chunk already staged under its own identities is not staged again (chunk 0's handoff with it)
        match chunk_staged(&mut txn, req, bucket, c.ids.commit_id).await {
            Ok(false) => {}
            Ok(true) => {
                let _ = txn.rollback().await;
                // q79 C4 (C3 review M1): an answered PUT's handoff rides the first chunk this call stages, so chunks a late
                // resume stages after its withdrawal was consumed retire too (a second kind-6 flip is a no-op); an
                // unanswered PUT is never resumed, and its staged chunk 0 already carries kind 4
                if index == 0 && !req.answered {
                    staged = None;
                }
                skipped.extend(c.manifest.directory.into_iter().map(|(k, _)| k));
                entries.push(c.entry);
                continue;
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(chunk_failed(req, index, &e));
            }
        }
        let page_key = ManifestPageKey {
            bucket,
            key: req.put.key.clone(),
            manifest: c.ids.manifest_id,
            page: 0,
        };
        let mut wrote = txn.put_if_revision(&page_key, &c.manifest.page, None);
        for (k, v) in &c.manifest.directory {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        // D37 K2: the chunk's RecordOwner intents commit with its directory entries
        for (k, v) in &c.manifest.owners {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        // S4.12b A2: the descriptors of the stripes closing in this chunk, expected absent (fresh EcGroupIds), next to
        // their parity rows
        #[cfg(feature = "ec-provisional")]
        for (k, v) in &c.stripes {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        if let (Ok(()), Some((h, event_id))) = (&wrote, staged.take()) {
            // the partition head is locked last (SEAM-03 §3.12, OD-MD-06); the event names the chunk transaction that
            // carries it
            wrote = match gc_handoff::draft(
                req.ctx,
                event_id,
                c.ids.commit_id,
                req.committed_at_ns,
                &h,
            ) {
                Some(ev) => txn.emit(ev).await.map(|_| ()),
                None => Err(refuse(err::ERR_INTERNAL)),
            };
        }
        if let Err(e) = wrote {
            let _ = txn.rollback().await;
            return Err(chunk_failed(req, index, &e));
        }
        // S4.3 C2 (R-S43C1-c): a chunk's directory rows name its sealed records, so its commit is guarded as the
        // version's is
        let guard = super::lease_guard::guard_of(req);
        match guarded_commit(guard, txn, c.ids.commit_id, |t| t.commit(Some(marker))).await {
            Ok(CommitOutcome::Committed { .. }) => {}
            // the guard's refusal stays retryable (503 SlowDown); the chunks staged before it are unreferenced staging,
            // handed to CP-017 by the first chunk's event
            Err(e) if e.code() == io::IO_ADMISSION_REJECTED => return Err(e),
            // a conflict on fresh keys, or an undetermined chunk commit: either way no version references the chunk,
            // so the PUT ends definitely, with nothing published
            Err(e) => return Err(chunk_failed(req, index, &e)),
        }
        entries.push(c.entry);
    }
    Ok((assembly_manifest(req, entries)?, skipped))
}

/// q79 C3: whether the chunk committing as `commit_id` is already staged (its marker reads Committed for this PUT's
/// bucket, key and generation). Absent is `false`; an Abandoned chunk marker, or one naming another object, is refused
/// (SEAM-05 INV-IO-44: one CommitId names one candidate), never read as either.
async fn chunk_staged<T: GuardedTxn>(
    txn: &mut T,
    req: &PublishRequest<'_>,
    bucket: nv_stx_types::id::BucketId,
    commit_id: CommitId,
) -> Result<bool, NvStxError> {
    let m = txn
        .get::<PublicationMarker>(&PublicationMarkerKey::Object {
            bucket,
            key: req.put.key.clone(),
            commit: commit_id,
        })
        .await?;
    match m {
        None => Ok(false),
        Some(m)
            if m.record.outcome == MarkerOutcome::Committed as i32
                && m.record.bucket_id.as_slice() == bucket.as_bytes()
                && m.record.key.as_slice() == req.put.key.as_bytes()
                && m.record.generation.as_slice() == req.put.generation.as_bytes() =>
        {
            Ok(true)
        }
        Some(_) => Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE)
            .origin(ORIGIN)
            .build()),
    }
}

/// q79 C3 backstop (design note 2, after review H1 on #2200): inside the version transaction, every RecordDirectory row
/// of a chunk [`stage_chunks`] skipped is re-read locked and must be Protected. A row that is Retiring or gone means
/// CP-017 reclaimed what this version would name, so the publication is refused (the caller holds its carrier; never a
/// version over retired rows). The lock makes a concurrent retire flip and this version exclude each other.
async fn check_skipped<T: GuardedTxn>(
    txn: &mut T,
    req: &PublishRequest<'_>,
    skipped: &[RecordDirectoryKey],
) -> Result<(), NvStxError> {
    if skipped.is_empty() {
        return Ok(());
    }
    let rows = txn.get_many::<RecordDirectoryEntry>(skipped, true).await?;
    let bad = rows
        .iter()
        .filter(|r| {
            r.as_ref()
                .is_none_or(|v| v.record.protection_state != ProtectionState::Protected as i32)
        })
        .count();
    if bad > 0 {
        tracing::error!(
            request_id = %req.ctx.request_id(),
            origin = ORIGIN,
            rows = bad,
            "io.publish: a resumed chunked PUT's staged rows are no longer Protected; the version is not written"
        );
        return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE)
            .origin(ORIGIN)
            .build());
    }
    Ok(())
}

/// The version, head, order, release and marker rows of one publication over its manifest (`page`, `directory`) and
/// [`head_sequence`]'s values (pure).
pub(crate) fn version_rows(
    f: &VersionFacts<'_>,
    body: VersionBody<'_>,
    (version_seq, base_revision, head_revision): (u64, Option<u64>, u64),
) -> Result<PublicationSet, NvStxError> {
    let bucket = f.bucket;
    let len = f.len;
    let generation = f.generation.as_bytes().to_vec();
    let commit_id = f.commit_id.as_bytes().to_vec();
    // SEAM-03 INV-MD-38: B4, an inline version carries its bytes and its whole-object digest, and no manifest
    let (manifest_root, page, directory, owners, inline_payload) = match body {
        VersionBody::Staged(StagedManifest {
            root,
            page,
            directory,
            owners,
        }) => (Some(root), Some(page), directory, owners, Vec::new()),
        VersionBody::Inline(bytes) => {
            if f.payload_sha256.len() != 32 || u64::try_from(bytes.len()).ok() != Some(len) {
                return Err(refuse(err::ERR_INTERNAL));
            }
            (None, None, Vec::new(), Vec::new(), bytes.to_vec())
        }
    };
    let payload_inline = !inline_payload.is_empty();

    // S4.6 slice 2: the provider's disposition names the public version; a Null one becomes the key's null version, a
    // Versioned one leaves the previous null version where it is
    let (public_version, null_version) = match f.version {
        PublicVersion::Null => (PublicVersionKind::Null, generation.clone()),
        PublicVersion::Versioned => (PublicVersionKind::Versioned, f.prior_null.clone()),
    };
    let version = ObjectVersion {
        generation: generation.clone(),
        version_seq,
        public_version: public_version as i32,
        kind: EntryKind::Object as i32,
        commit_id: commit_id.clone(),
        committed_at_ns: f.committed_at_ns,
        logical_length: len,
        etag: f.etag.to_vec(),
        manifest_root: manifest_root.clone(),
        representation: Some(Representation {
            encryption_profile: bucket.encryption.id.as_bytes().to_vec(),
            pipeline_digest_alg: PIPELINE_DIGEST_ALG,
            // SEAM-05 INV-IO-53: the one producer of the pipeline digest
            pipeline_digest: pipeline_digest(bucket, RECORD_FORMAT_VERSION).to_vec(),
            record_format_version: u32::from(RECORD_FORMAT_VERSION),
        }),
        policy_generation: f.ctx.policy_generation().get(),
        pipeline_generation: bucket.pipeline_generation.get(),
        placement_generation: f.placement_generation,
        // SEAM-16 OD-EXT-35: no binding-set generation reaches the zero-plugin path yet; 0 until OD-EXT-35 decides
        binding_set_generation: 0,
        owner_principal: f.ctx.principal().principal.as_bytes().to_vec(),
        payload_sha256: f.payload_sha256.clone(),
        // SEAM-07 INV-S3-36: fields 10 and 12 as the PUT carried them (user metadata ≤ 2 KiB); encode_body applies the
        // read plan's rule (SEAM-03 R3) again, so a version ResolveRead would refuse is never written
        content_type: f.metadata.content_type.clone(),
        user_metadata: f
            .metadata
            .user_metadata
            .iter()
            .map(|(name, value)| MetadataEntry {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        inline_payload,
        upload_id: f.upload.map(|u| u.as_bytes().to_vec()).unwrap_or_default(),
        // SEAM-03 INV-MD-38: R5, field 64 absent: no provider bound, or one that declares no attachment (a declaring
        // one is refused before this, `versioning::publish_disposition`); never filler
        provider_attachment: Vec::new(),
        ..Default::default()
    };
    // R5 both directions (nv-stx5's ruling): what is written matches what a provider declared (none reaches here)
    super::versioning::check_attachment(false, &version.provider_attachment)?;
    let head = ObjectHead {
        current: generation.clone(),
        current_kind: EntryKind::Object as i32,
        last_version_seq: version_seq,
        null_version,
        manifest_root,
        payload_inline,
        summary: Some(HeadSummary {
            logical_length: len,
            etag: f.etag.to_vec(),
            last_modified_ns: f.committed_at_ns,
            storage_class: 1,
            // S6.23 A2: from this write's own time source only, never carried over from the head it replaces
            tso_ordered: f.tso_ordered,
        }),
        head_revision,
        last_commit_id: commit_id.clone(),
        // SEAM-03 INV-MD-38: S6.23, a head with a current version carries no DELETE order stamp
        cleared_at_tso: 0,
    };
    let key = f.key;
    Ok(PublicationSet {
        head_key: ObjectHeadKey {
            bucket: bucket.bucket,
            key: key.clone(),
        },
        head,
        base_revision,
        version_key: ObjectVersionKey {
            bucket: bucket.bucket,
            key: key.clone(),
            generation: f.generation,
        },
        version,
        order_key: ObjectVersionOrderKey {
            bucket: bucket.bucket,
            key: key.clone(),
            version_seq,
        },
        order: ObjectVersionOrder {
            generation: generation.clone(),
            kind: EntryKind::Object as i32,
        },
        release_key: VersionReleaseRowKey {
            bucket: bucket.bucket,
            key: key.clone(),
            generation: f.generation,
        },
        // SEAM-05 INV-IO-26: E5, the release decision's state, receipts and binding-set generation; none, no gate
        release: release_row(f.release, f.committed_at_ns),
        // SEAM-07 INV-S3-11: the PUT's tag set as its own row, under the version's tail; encode_body applies the
        // tag-set rule again, so a set GetObjectTagging would refuse is never written
        tags: (!f.metadata.tags.is_empty()).then(|| {
            (
                ObjectTagsKey {
                    bucket: bucket.bucket,
                    key: key.clone(),
                    generation: f.generation,
                },
                ObjectTags {
                    bucket: bucket.bucket.as_bytes().to_vec(),
                    key: key.as_bytes().to_vec(),
                    generation: f.generation.as_bytes().to_vec(),
                    tags: f
                        .metadata
                        .tags
                        .iter()
                        .map(|(k, v)| Tag {
                            key: k.clone(),
                            value: v.clone(),
                        })
                        .collect(),
                },
            )
        }),
        page_key: ManifestPageKey {
            bucket: bucket.bucket,
            key: key.clone(),
            manifest: f.manifest_id,
            page: 0,
        },
        page,
        directory,
        owners,
        marker: PublicationMarker {
            commit_id,
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket.bucket.as_bytes().to_vec(),
            key: key.as_bytes().to_vec(),
            generation,
            expires_after_ns: 0,
        },
    })
}

/// Whether `head`'s current version is a delete marker (an empty `current` is no version at all).
fn current_is_delete_marker(head: &Versioned<ObjectHead>) -> bool {
    !head.record.current.is_empty() && head.record.current_kind == EntryKind::DeleteMarker as i32
}

/// Guard G3 on the head read for update (SEAM-05 §3.14; MVP §9 L601). `IfNoneMatchAny` holds when there is no head or
/// no current version; `IfMatch` holds only for a current object whose stored ETag equals the bytes exactly (an
/// absent head or a delete marker never matches; how S3 renders that is SEAM-07's).
pub(crate) fn g3_holds(cond: &PutCondition, head: Option<&Versioned<ObjectHead>>) -> bool {
    match cond {
        PutCondition::None => true,
        // S4.6 slice 3a (2a's M1): a key whose current version is a delete marker has no object, as S3 answers it, so
        // `If-None-Match: *` writes there; only a current object version makes it fail
        PutCondition::IfNoneMatchAny => head.is_none_or(|h| {
            h.record.current.is_empty() || h.record.current_kind == EntryKind::DeleteMarker as i32
        }),
        PutCondition::IfMatch(etag) => head.is_some_and(|h| {
            !h.record.current.is_empty()
                && h.record.current_kind == EntryKind::Object as i32
                && h.record.summary.as_ref().is_some_and(|s| s.etag == *etag)
        }),
        // BENCH ARM (A): a current version of unknown age is never replaced; S6.23 (XO ruling on Q4): an emptied head
        // is ordered by its DELETE's stamp when it carries one (a strict `<`, as the head's own time)
        // S6.21 3e: the order half here; the If-None-Match half is checked first, apart (`g3_moved`)
        #[cfg(feature = "object-meta")]
        PutCondition::HeadOlderThan(at)
        | PutCondition::HeadOrderedBefore { at, .. }
        | PutCondition::IfNoneMatchAnyOlderThan(at) => head.is_none_or(|h| {
            if h.record.current.is_empty() {
                return h.record.cleared_at_tso == 0 || tso_order_ns(h.record.cleared_at_tso) < *at;
            }
            h.record
                .summary
                .as_ref()
                .is_some_and(|s| s.last_modified_ns < *at)
        }),
    }
}

/// S6.21 3e: whether `cond` is [`PutCondition::IfNoneMatchAnyOlderThan`] over a head with a current object version: the
/// key was decided absent at the answer, so the head moved since (a fence hole). Refused `IO_SELECTION_MOVED`, never
/// 412, so the caller tells it from a later DELETE's supersession (the order half, `g3_holds`).
pub(crate) fn g3_moved(cond: &PutCondition, head: Option<&Versioned<ObjectHead>>) -> bool {
    #[cfg(feature = "object-meta")]
    if matches!(cond, PutCondition::IfNoneMatchAnyOlderThan(_)) {
        return !g3_holds(&PutCondition::IfNoneMatchAny, head);
    }
    let _ = (cond, head);
    false
}

/// S6.23 (XO design B): whether `cond` is [`PutCondition::HeadOrderedBefore`] over a head it cannot order against a
/// DELETE, which that publication refuses rather than publish over the DELETE: an emptied head with no DELETE order
/// stamp (`cleared_at_tso` 0: an older binary's DELETE, or one written while the md.cleared_at gate was closed), and
/// (the SEAM-03 owner's gate ruling (c)) an absent head unless the answer is later than `absent_after` (before then a
/// member may have deleted the never-published key without writing a stamped head).
pub(crate) fn g3_unordered(cond: &PutCondition, head: Option<&Versioned<ObjectHead>>) -> bool {
    #[cfg(feature = "object-meta")]
    if let PutCondition::HeadOrderedBefore {
        at, absent_after, ..
    } = cond
    {
        return match head {
            None => at <= absent_after,
            Some(h) => h.record.current.is_empty() && h.record.cleared_at_tso == 0,
        };
    }
    let _ = (cond, head);
    false
}

/// S6.23 (b2): whether `bucket`'s UnstampedDeleteMark, read locked in `txn`, holds a late publication answered at
/// `at` (`mark + window > at`, both as order times; `mark_holds`). No mark holds nothing; a mark that does not decode
/// is the read's error (the publication fails and its record is kept, never published over an unread mark).
///
/// # Errors
/// The read's.
#[cfg(feature = "object-meta")]
async fn unstamped_delete_holds<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: nv_stx_types::id::BucketId,
    at: i64,
    window: i64,
) -> Result<bool, NvStxError> {
    use nv_stx_metadata::authority::UnstampedDeleteMarkKey;
    use nv_stx_metadata::records::delete_mark::{UnstampedDeleteMark, mark_holds};
    let mark = txn
        .get_for_update::<UnstampedDeleteMark>(&UnstampedDeleteMarkKey { bucket })
        .await?;
    let held = mark
        .is_some_and(|m| mark_holds(tso_order_ns(m.record.unstamped_delete_at_tso), window, at));
    if held {
        tracing::info!(
            "S6.23 (b2): a released node's late publication over a key with no current version is held: its bucket \
             marks a DELETE with no order stamp within the window of the answer"
        );
    }
    Ok(held)
}

/// S6.23: a PD TSO as an order time in ns, the same mapping as storage's commit stamps (`route_put::tso_ns`): its
/// physical milliseconds (the TSO's high bits, above the 18-bit logical count) × 10⁶ plus its logical count, saturating.
#[must_use]
pub fn tso_order_ns(ts: u64) -> i64 {
    let ms = ts >> 18;
    let logical = ts & ((1u64 << 18) - 1);
    i64::try_from(ms)
        .ok()
        .and_then(|ms| ms.checked_mul(1_000_000))
        .zip(i64::try_from(logical).ok())
        .and_then(|(ns, l)| ns.checked_add(l))
        .unwrap_or(i64::MAX)
}

/// (S4.7 folder ACL slice B) Guard G3's `HeadIs(Selection)` arm on the head read for update: whether the head still
/// selects what the decision saw, exactly as SEAM-03's `ReadPolicyState` selected it for the current version (the
/// head's `current`, an object or a delete marker; empty or no head: nothing).
pub(crate) fn head_is(pin: &ExpectedHead, head: Option<&Versioned<ObjectHead>>) -> bool {
    let current = head.map_or(&[][..], |h| h.record.current.as_slice());
    match pin {
        ExpectedHead::NoVersion => current.is_empty(),
        ExpectedHead::Version(g) => current == g.as_bytes().as_slice(),
    }
}

/// E2 expected absent (SEAM-05 0.5 INV-IO-54, CT-IO-59; SEAM-03 OD-MD-34): no version may exist at the PUT's
/// generation. The same `CommitId` there means this publication already committed: INV-IO-54 sends it to the
/// INV-IO-21/22 reconcile, never to `IO_GENERATION_EXISTS`. It is reachable only when publish runs again after a commit,
/// which INV-IO-21 forbids (reconcile first), so the branch is a defence, never a second commit.
fn check_version_absent(
    req: &PublishRequest<'_>,
    existing: Option<&Versioned<ObjectVersion>>,
) -> Result<(), NvStxError> {
    version_absent(req.ctx, req.put.generation, req.commit_id, existing)
}

/// [`check_version_absent`] for any publication of `generation` under `commit_id` (a PUT, or a multipart Complete).
pub(crate) fn version_absent(
    ctx: &RequestContext,
    generation: InternalGenerationId,
    commit_id: CommitId,
    existing: Option<&Versioned<ObjectVersion>>,
) -> Result<(), NvStxError> {
    match existing {
        None => Ok(()),
        // SEAM-05 INV-IO-21: an own committed version is reconciled by CommitId, never published twice
        Some(v) if v.record.commit_id.as_slice() == commit_id.as_bytes() => {
            Err(commit_ambiguous(commit_id))
        }
        Some(_) => Err(generation_exists(ctx, generation)),
    }
}

/// The bucket still takes writes: its BucketRecord, when present, is `Active`. A `Deleting` (or later) bucket is the
/// concealed not-found, as SEAM-03 §3.16 answers it to nv-stx-lb (only an `Active` record answers its context), so a
/// write whose lb decision came before a DeleteBucket commit never publishes into the deleted bucket (cp-019
/// `bucket_admin.rs`'s recorded race). Read on every attempt, never locked: locking the bucket's one record would
/// serialize every write in it (#836). Residuals: a write whose commit overlaps DeleteBucket's commit is not caught (a
/// plain read is not validated at commit); an absent record passes, since no writer removes a BucketRecord today (the
/// `Tombstoned` reclaim, SEAM-03 §3.20, must refuse it when it comes) and the PUT path's callers predate this read.
pub(crate) fn bucket_accepts_writes(
    bucket: Option<&Versioned<BucketRecord>>,
) -> Result<(), NvStxError> {
    match bucket {
        Some(b) if b.record.state != BucketState::Active as i32 => {
            tracing::debug!(
                origin = ORIGIN,
                "io.publish: the bucket is no longer Active; the write is refused as not found"
            );
            Err(refuse(err::ERR_CONCEALED_NOT_FOUND))
        }
        _ => Ok(()),
    }
}

/// The namespace fence and the writer-lock family read of a publication transaction (WP-D0-13 task 5; the SEAM-06 §9
/// DEV-0 row): the NamespaceFence `0x0F` record must be present, `Active` and at the epoch the request was admitted
/// under (`LK_NAMESPACE_EPOCH_STALE` otherwise, SEAM-06 §3.9 row 1), and no WriterLock `0x12` record may exist for the
/// key (`ERR_FEATURE_DISABLED`: no lock can be honoured yet). The fence is a snapshot read and the lock key joins the
/// transaction's next `lock_ahead` request (D37 cut 4; the PUT path's), or else the commit's one locking batch, so
/// neither serialises the namespace's publications nor costs a lock request of its own. The fence is read with the
/// bucket's BucketRecord, which every publication path reads (never locked) anyway, so it adds no round trip (the D36
/// fold): the record is returned for the caller's own checks.
pub(crate) async fn fenced_bucket<T: GuardedTxn>(
    txn: &mut T,
    epoch: NamespaceEpoch,
    bucket: nv_stx_types::id::BucketId,
    key: &ObjectKey,
) -> Result<Option<Versioned<BucketRecord>>, NvStxError> {
    fenced_bucket_as(txn, epoch, bucket, key, None).await
}

/// [`fenced_bucket`], declaring the lock holder's `Guard::WriterLockHeld` in place of `Guard::NoWriterLock` when
/// `writer` names the holding (S5.12 step 2b: the holder's own CompleteMultipartUpload, as a held PUT declares it).
pub(crate) async fn fenced_bucket_as<T: GuardedTxn>(
    txn: &mut T,
    epoch: NamespaceEpoch,
    bucket: nv_stx_types::id::BucketId,
    key: &ObjectKey,
    writer: Option<&HeldWriter>,
) -> Result<Option<Versioned<BucketRecord>>, NvStxError> {
    // SEAM-06 INV-LK-04: the namespace epoch is rechecked inside the publication transaction
    let record = txn
        .get_fenced::<BucketRecord>(&BucketRecordKey { bucket }, epoch)
        .await?;
    // SEAM-06 INV-LK-05: the holder's own publication is checked against its exact holding, every other one against no
    // lock, inside the transaction
    let guard = match writer {
        Some(w) => w.guard(bucket, key.clone()),
        None => Guard::NoWriterLock {
            bucket,
            key: key.clone(),
        },
    };
    txn.guard(guard).await?;
    Ok(record)
}

/// A [`PublishGate`]'s refusal as the publication's answer; a gate never asks for a retry, so a conflict code from one
/// is a wiring fault, refused rather than retried.
pub(crate) fn gate_refused(e: NvStxError) -> NvStxError {
    if e.code() == md::MD_CONFLICT {
        return refuse(err::ERR_INTERNAL);
    }
    e
}

/// (WP-D2-03 task 4) The records a [`PublishGate`] decides on, the bucket's BucketRecord (with the namespace fence) and
/// NsPolicy stripe 0, read now in a read-only transaction that is rolled back. For a publication that cannot take a
/// gate inside its own transaction (a chunked PUT stages its chunks first): its caller runs the gate on these just
/// before publishing, which narrows the window to this read and the commit, never closes it (the same class as the G2
/// snapshot reads, SEAM-05 OD-IO-05).
///
/// # Errors
/// The transaction's or the reads' (`LK_NAMESPACE_EPOCH_STALE` for a moved namespace epoch).
pub async fn gate_facts<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: nv_stx_types::id::BucketId,
) -> Result<(Option<BucketRecord>, Option<PolicyStripe>), NvStxError> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = async {
        let b = txn
            .get_fenced::<BucketRecord>(&BucketRecordKey { bucket }, ctx.fencing().namespace_epoch)
            .await?;
        let s = txn
            .get::<PolicyStripe>(&PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            })
            .await?;
        Ok::<_, NvStxError>((b.map(|v| v.record), s.map(|v| v.record)))
    }
    .await;
    // read only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    read
}

/// One attempt's reads, checks and buffered writes. Lock order: the head, then the version key, on every path.
async fn attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &PublishRequest<'_>,
    head_key: &ObjectHeadKey,
    version_key: &ObjectVersionKey,
    body: &VersionBody<'_>,
    metering: Metering,
) -> Result<
    (
        PublicationSet,
        Option<LifecycleDelta>,
        Option<InternalGenerationId>,
        OutboxPosition,
        u32,
        bool,
    ),
    NvStxError,
> {
    // D37 (XO GO, 7 November 2026): the keys this attempt locks, in one request and in the lock order (the
    // head, then the version key, then the audit event's outbox partition head), so the locking reads below and
    // `emit_all`'s head read cost no round trip of their own. The outbox head is locked earlier than `emit_all`
    // would, but the work between is this attempt's own CPU work, and the head is now held for one lock request
    // less before the commit (SEAM-03 OD-MD-06). The reads still check everything they read
    // D37 cut 3: the leased keys this attempt writes join the same request too (the release row, and a staged body's
    // root page and directory entries: keys `build_over` derives from the request alone), so CP-019 locks their S6 B1
    // lease rows here and the commit has nothing left to lock (the order key, the outbox event and the marker are
    // unleased, expected-absent inserts that TiKV checks at prewrite). A leased key left out costs one lock request
    // at commit, never correctness
    let release_key = VersionReleaseRowKey {
        bucket: head_key.bucket,
        key: head_key.key.clone(),
        generation: version_key.generation,
    };
    let page_key = ManifestPageKey {
        bucket: head_key.bucket,
        key: head_key.key.clone(),
        manifest: req.manifest_id,
        page: 0,
    };
    let outbox_head = OutboxPartitionHeadKey {
        partition: super::published_audit::partition_of(req),
    };
    let mut ahead: Vec<&dyn nv_stx_metadata::authority::RecordKey> =
        vec![head_key, version_key, &release_key];
    if let VersionBody::Staged(staged) = body {
        ahead.push(&page_key);
        ahead.extend(
            staged
                .directory
                .iter()
                .map(|(k, _)| k as &dyn nv_stx_metadata::authority::RecordKey),
        );
    }
    // WP-D2-05 slice 1 (SEAM-16 INV-EXT-33): a derived publication's job row joins the same lock request
    let job_key = req.job.map(|j| j.key());
    if let Some(k) = &job_key {
        ahead.push(k);
    }
    // WP-D2-05 slice D (SEAM-14 §3.16): and so does the grant row that authorises its output
    let grant_key = req.job.map(|j| j.grant());
    if let Some(k) = &grant_key {
        ahead.push(k);
    }
    // S4.18 T2-1c-1 (SEAM-05 ruling, condition 4): a repository object's ticket, policy, Destination and the bucket's
    // binding-set head row join the same lock request
    let backup_keys = req.backup.map(|b| {
        (
            b.state(),
            b.policy(),
            b.destination(),
            nv_stx_metadata::authority::PluginBindingKey::head(req.put.bucket),
        )
    });
    if let Some((s, p, d, h)) = &backup_keys {
        ahead.push(s);
        ahead.push(p);
        ahead.push(d);
        ahead.push(h);
    }
    // S4.18 T2-1d: and the Checkpoint row a seal is admitted on
    let checkpoint_key = req.backup.and_then(|b| b.checkpoint());
    if let Some(k) = &checkpoint_key {
        ahead.push(k);
    }
    // SEAM-21 INV-ADM-03: (owner ruling R4) a limited bucket's shard (and its reservation) lock just before the outbox
    // head, which stays last
    let quota_keys = req
        .quota
        .as_ref()
        .map(|q| super::quota::ahead_keys(req.put.bucket, q));
    if let Some((shard, reservation)) = &quota_keys {
        ahead.push(shard);
        if let Some(r) = reservation {
            ahead.push(r);
        }
    }
    // SEAM-21 INV-ADM-03: (S4.19 metering-on follow-up) with metering on and no W1 decision, an unlimited bucket's growth
    // is the commit's own insert-if-absent UsageDelta row, so no usage key is locked ahead (two publications of one
    // bucket never meet on a counter); with metering off nothing is counted (the D36 default path reads and writes no
    // usage)
    let metered_count = metering == Metering::Enabled && req.quota.is_none();
    // SEAM-03 OD-MD-06: the outbox partition head stays last in the lock order
    ahead.push(&outbox_head);
    // WP-D0-13 task 5 (G1's epoch, G4's lock-record read), as `fenced_bucket`: the writer-lock guard is declared first,
    // so its key joins the lock request (D37 cut 4). D37 cut 5a: the fenced BucketRecord read goes with the lock request,
    // concurrently (one round trip, not two); a refused fence or bucket fails this attempt after the locks were taken,
    // and the caller rolls them back, as after any error
    // S4.6 slice 3 (nv-stx5's ruling): the holder's own PUT declares WriterLockHeld instead, on the same key, joining
    // the same lock request; CP-019 answers it from the value that lock read, never a snapshot
    // SEAM-06 INV-LK-04: the lock record is checked inside the publication transaction
    let writer_guard = match &req.writer {
        Some(w) => w.guard(head_key.bucket, head_key.key.clone()),
        None => Guard::NoWriterLock {
            bucket: head_key.bucket,
            key: head_key.key.clone(),
        },
    };
    txn.guard(writer_guard).await?;
    // SEAM-14 INV-AUZ-28: (S3.5 key-on item 7) the lineage decision's guard set is re-checked inside this transaction,
    // before the first write and before the commit; a refusal ends the publication with nothing written
    // SEAM-03 OD-MD-06: (key-on M2, the SEAM-03 co-owner's #2342 M2) declared beside the writer guard, before the lock
    // request, so its keys join that request ahead of the outbox partition head, which stays last
    if let Some((set, expected_digest)) = req.job.and_then(|j| j.policy_guards()) {
        txn.guard(Guard::PolicyGuards {
            set,
            expected_digest,
        })
        .await?;
    }
    // SEAM-06 INV-LK-04: the namespace epoch is rechecked inside the publication transaction
    let bucket_key = BucketRecordKey {
        bucket: head_key.bucket,
    };
    let epoch = req.ctx.fencing().namespace_epoch;
    let bucket = match req.gate {
        None => {
            txn.get_fenced_lock_ahead::<BucketRecord>(&bucket_key, epoch, &ahead)
                .await?
        }
        // (S4.7, SEAM-14 §3.16) a derived output's gate too: its product decision pins stripe 0 in every bucket
        Some(gate) => {
            // the D36 permit-view fold: NsPolicy stripe 0 joins the fenced read's batch, at this attempt's start
            // timestamp; the gate runs on what this attempt read, before its first write (SEAM-05 INV-IO-05: kernel
            // code, no read of its own), and again on every conflict retry
            let (bucket, stripe0) = txn
                .get_fenced_lock_ahead_also::<BucketRecord, PolicyStripe>(
                    &bucket_key,
                    epoch,
                    &ahead,
                    &PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe: 0,
                    },
                )
                .await?;
            gate.admit(&GateFacts {
                bucket: bucket.as_ref().map(|b| &b.record),
                policy_stripe0: stripe0.as_ref().map(|s| &s.record),
            })
            .map_err(gate_refused)?;
            bucket
        }
    };
    bucket_accepts_writes(bucket.as_ref())?;
    // S6.25 item 1(b): with metering on, the bucket facts the evidence needs come from the record read above (no second
    // read), checked before this attempt's first write
    let metered = metered_bucket(bucket.as_ref(), metering)?;
    // S4.6 slice 2 (SEAM-05 destructive_gate): the bound provider decides on the state this attempt read, before any
    // write; with none, a versioned record fails closed (501). Pure: no read, no I/O (SEAM-16 INV-EXT-17)
    let disposition = super::versioning::publish_disposition(
        req.versioning,
        bucket
            .as_ref()
            .map_or(Versioning::Unversioned as i32, |b| b.record.versioning),
    )?;
    // SEAM-05 INV-IO-32: G11 (S4.6 Object Lock slice 2 step 2d, owner ruling nv-stx-8c 7(ii)), the bucket's default
    // rule, judged on the field 64 this attempt read, before any write; a refusal rolls the attempt back and the caller
    // abandons the candidate, never publishing it unprotected. SEAM-06 INV-LK-22 OD-LK-07: no qualified time, no rule
    if let RetentionJudgement::InTransaction(now) = req.retention {
        super::versioning::default_retention_gate(
            req.versioning,
            bucket
                .as_ref()
                .map_or(&[][..], |b| b.record.provider_attachment.as_slice()),
            now,
        )?;
    }
    // WP-D2-05 slice 1 (SEAM-16 §3.18.2, INV-EXT-33): the job fence (and the caller's grant) is checked on the locked
    // job row inside this transaction, before the first write, and the row commits with the version or not at all
    if let (Some(job), Some(k), Some(g)) = (req.job, &job_key, &grant_key) {
        let row = txn
            .get_for_update::<nv_stx_metadata::records::job::Job>(k)
            .await?;
        // SEAM-14 INV-AUZ-36: the destination grant row is read locked in this attempt, under the output's own namespace
        // scope, and checked with the job row before the first write: a revoke committed before this read refuses, one
        // racing it conflicts, so a revoked grant never publishes (WP-D2-05 slice D, §3.16)
        let grant = txn
            .get_for_update::<nv_stx_metadata::records::destination_grant::DestinationGrant>(g)
            .await?;
        let next = job
            .admit(
                row.as_ref().map(|r| &r.record),
                grant.as_ref().map(|r| &r.record),
                req.put.generation,
            )
            .map_err(gate_refused)?;
        // SEAM-14 INV-AUZ-30: (S3.9 1a on 1b) a cross-bucket output's grantee is still an active member, read locked in
        // this attempt beside the grant, before the first write
        if let Some(m) = job.grantee() {
            let mirror = txn
                .get_for_update::<nv_stx_metadata::records::principal_mirror::PrincipalMirror>(&m)
                .await?;
            job.admit_grantee(mirror.as_ref().map(|r| &r.record))
                .map_err(gate_refused)?;
        }
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the binding's generation is rechecked on its rows read locked in this
        // transaction, against the locked job row's field 21: a cancel committed before the read refuses the attempt
        // and one racing it conflicts, so no output of the old generation commits once the cancel has
        if let (Some(bb), Some(r)) = (job.binding_bucket(), row.as_ref())
            && let Some(rows) = job_binding_rows(&mut *txn, bb, &r.record, true).await?
            && rows.admit().is_err()
        {
            tracing::warn!(
                binding_generation = r.record.binding_generation,
                "derived publication refused: the job's binding moved past its generation (cancelled)"
            );
            return Err(gate_refused(job.binding_fenced()));
        }
        txn.put_if_revision(k, &next, row.as_ref().map(|r| r.revision))?;
    }
    // SEAM-05 INV-IO-31: (S4.18 T2-1c-1) a repository object publishes only under the live ticket, re-read locked in this
    // attempt with its policy, Destination and the bucket's binding-set head row: a ticket closed, expired or moved before
    // the read refuses, and a close racing it conflicts (SEAM-14 YES, nv-stx7: the ticket is the revocation point)
    if let (Some(b), Some((s, p, d, h))) = (req.backup, &backup_keys) {
        let state = txn
            .get_for_update::<nv_stx_metadata::records::backup_state::BackupState>(s)
            .await?;
        let policy = txn
            .get_for_update::<nv_stx_metadata::records::backup_policy::BackupPolicy>(p)
            .await?;
        let destination = txn
            .get_for_update::<nv_stx_metadata::records::destination::Destination>(d)
            .await?;
        let binding_head = txn
            .get_for_update::<nv_stx_metadata::records::plugin_binding::BindingSetHead>(h)
            .await?;
        let checkpoint = match &checkpoint_key {
            Some(k) => {
                txn.get_for_update::<nv_stx_metadata::records::backup_state::Checkpoint>(k)
                    .await?
            }
            None => None,
        };
        b.admit(&BackupRows {
            state: state.as_ref().map(|r| &r.record),
            policy: policy.as_ref().map(|r| &r.record),
            destination: destination.as_ref().map(|r| &r.record),
            binding_head: binding_head.as_ref().map(|r| &r.record),
            start_ts: txn.start_ts(),
            checkpoint: checkpoint.as_ref().map(|r| &r.record),
        })
        .map_err(gate_refused)?;
    }
    let current = txn.get_for_update::<ObjectHead>(head_key).await?;
    let existing = txn.get_for_update::<ObjectVersion>(version_key).await?;
    // R3 before G3 (plan §14 M-1): a replay of a committed attempt reconciles, never fails its own precondition
    check_version_absent(req, existing.as_ref())?;
    // SEAM-05 INV-IO-07: G3 is checked on the locked head inside the transaction, and the head write below commits
    // only at the revision read here, so a concurrent head change conflicts and is re-evaluated
    // S6.23 (XO design B): a held late publication never lands over a DELETE it cannot order (no stamp): refused,
    // never 412 and never retried as a guard-key conflict, nothing written (the caller keeps its record)
    if g3_unordered(&req.put.conditional, current.as_ref()) {
        return Err(selection_moved());
    }
    // SEAM-05 INV-IO-07: S6.21 3e, a conditional answered PUT decided against an absent key never publishes over a
    // current object version (the head moved since its answer): refused, never 412, nothing written
    if g3_moved(&req.put.conditional, current.as_ref()) {
        return Err(selection_moved());
    }
    // SEAM-05 INV-IO-45: S6.23 (b2), the SEAM-03 owner's mark rule: a held late publication over a head with no current
    // version is also held while its bucket's UnstampedDeleteMark is within the window of its answer (a DELETE with no
    // order stamp ran then, which no head records). Read locked here, so a DELETE marking concurrently conflicts
    #[cfg(feature = "object-meta")]
    if let PutCondition::HeadOrderedBefore {
        at, mark_window, ..
    } = &req.put.conditional
        && current.as_ref().is_none_or(|h| h.record.current.is_empty())
        && unstamped_delete_holds(txn, req.put.bucket, *at, *mark_window).await?
    {
        return Err(selection_moved());
    }
    if !g3_holds(&req.put.conditional, current.as_ref()) {
        return Err(precondition_failed());
    }
    // SEAM-05 INV-IO-07: (S4.7 folder ACL slice B) G3 HeadIs(Selection), after the client's condition (a failing
    // If-None-Match/If-Match stays 412), on the same head read for update: a writer that moves the head after this read
    // conflicts at commit, and the retry's re-evaluation refuses here; a miss is never a guard-key conflict (INV-IO-52),
    // so it ends the loop and the caller abandons the candidate through its marker
    if let Some(pin) = &req.put.expected_head
        && !head_is(pin, current.as_ref())
    {
        return Err(selection_moved());
    }
    // SEAM-24 INV-BAK-22: (S4.18 T2-1c-2; nv-stx's SEAM-05 ruling, condition 5) a repository key whose current version
    // is a delete marker is an integrity failure, never silently recreated: G3's IfNoneMatchAny alone would write there
    if req.backup.is_some() && current.as_ref().is_some_and(current_is_delete_marker) {
        return Err(
            NvStxError::builder(nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY)
                .origin(ORIGIN)
                .build(),
        );
    }
    // SEAM-21 INV-ADM-02: (SEAM-05 G10/E8, owner ruling R4) the W1 decision converted on the head read above, in this
    // transaction; the ceiling is the one W1 carried, never re-read (R2)
    if let Some(q) = &req.quota {
        let unversioned = bucket
            .as_ref()
            .is_some_and(|b| b.record.versioning == Versioning::Unversioned as i32);
        let d = super::quota::net_delta(req.put.len, unversioned, current.as_ref());
        super::quota::convert_in(txn, req.put.bucket, q, d).await?;
    } else if metered_count && metered.is_some() {
        // SEAM-21 INV-ADM-02: (S4.19 PR-A, XO ruling Q1) metering on, no W1 decision: an unlimited bucket's net change
        // is counted at W6 on the head read above, in this transaction; never reached with metering off
        let unversioned = bucket
            .as_ref()
            .is_some_and(|b| b.record.versioning == Versioning::Unversioned as i32);
        let d = super::quota::net_delta(req.put.len, unversioned, current.as_ref());
        super::quota::count_in(txn, req.put.bucket, req.commit_id, d).await?;
    }
    let mut set = build_over(req, current.as_ref(), body.clone(), disposition)?;
    // S3.5 slice 2 (SEAM-16 §3.17, INV-EXT-27): a derived output's lineage. The version names the artifact (field 24,
    // which makes CP-019 require md.lineage in its header) and the DerivedArtifact 0x17 row under the version's own
    // (bucket, key, generation) is written expected-absent in this transaction: the two commit together or not at all
    if let Some(lineage) = req.job.and_then(|j| j.lineage()) {
        let artifact = lineage
            .artifact()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        set.version.lineage_ref = artifact.as_bytes().to_vec();
        txn.put_if_revision(
            &nv_stx_metadata::authority::DerivedArtifactKey {
                bucket: version_key.bucket,
                key: version_key.key.clone(),
                generation: version_key.generation,
                artifact,
            },
            &lineage,
            None,
        )?;
    }
    txn.put_if_revision(&set.head_key, &set.head, set.base_revision)?;
    // SEAM-05 INV-IO-54: the version is written only where none exists (E2 expected absent), so a concurrent insert at
    // the generation conflicts and is refused on the retry, never overwritten
    txn.put_if_revision(&set.version_key, &set.version, None)?;
    txn.put_if_revision(&set.order_key, &set.order, None)?;
    txn.put_if_revision(&set.release_key, &set.release, None)?;
    if let Some((k, v)) = &set.tags {
        txn.put_if_revision(k, v, None)?;
    }
    // B4: an inline version writes no page and no directory entry; its bytes commit in the version row above
    if let Some(page) = &set.page {
        txn.put_if_revision(&set.page_key, page, None)?;
    }
    for (k, v) in &set.directory {
        txn.put_if_revision(k, v, None)?;
    }
    // D37 K2: each entry's RecordOwner intent in the same transaction, expected absent (a present one is a reused
    // record ID: the publication conflicts and nothing commits)
    for (k, v) in &set.owners {
        txn.put_if_revision(k, v, None)?;
    }
    // S4.9 slice 1: the dedup pins: each fresh record's self-pin, and each reused record's Staging pin converted to
    // this version's Version pin under Guard::RecordLive (G9)
    if let Some(rows) = req.dedup {
        super::dedup::publish_pins(txn, rows, &version_key.generation, req.committed_at_ns).await?;
    }
    // S4.12 slice 1: each stripe's descriptor, expected absent (a fresh EcGroupId), next to its members' rows
    #[cfg(feature = "ec-provisional")]
    for (k, v) in stripe::descriptor_rows(req)? {
        txn.put_if_revision(&k, &v, None)?;
    }
    let evidence = capture(req, current.as_ref(), metered, metering)?;
    // WP-D0-13 task 6: the generation this commit hands to CP-017, from the head read above (no extra read). S4.6
    // slice 2: the disposition says which: the previous current (unversioned), the previous null version only
    // (Suspended: a Versioned one stays noncurrent), or none (Enabled keeps every version readable)
    // An absent bucket record hands nothing over (#1760's PRESERVE: the rule before the versioning disposition)
    let superseded = if bucket.is_some() {
        superseded_by(disposition.supersede, current.as_ref(), req.put.generation)
    } else {
        None
    };
    // SEAM-05 INV-IO-33: (S4.6 Object Lock slice 1, SEAM-03 R5 condition 3) a Suspended publication displaces the
    // key's null version, which passes the destructive gate in this transaction first (a held one refuses the PUT). An
    // unversioned overwrite (`Previous`) is not gated: a hold is admitted only in an Enabled bucket, which never
    // returns to unversioned, and CP-017's recheck is the backstop
    if let (Some(prior), Supersede::NullOnly) = (superseded, disposition.supersede) {
        super::delete::null_version_gate(txn, req.versioning, req.put.bucket, &req.put.key, prior)
            .await?;
    }
    // E11 (SEAM-05, WP-D0-11 (e)): the T1 audit record commits with the version, its partition head locked last
    // (SEAM-03 §3.12, OD-MD-06); a refused event fails the publication, so no version is published unaudited
    let mut events = vec![super::published_audit::draft(req, set.version.version_seq)?];
    // WP-D0-13 task 6 (XO ruling, 7 November 2026): the superseded version's durable handoff commits with it, in the
    // same emit as the audit event (one partition, one head read: one extra key, no extra round trip)
    if let Some(generation) = superseded {
        let h = Handoff::Superseded {
            bucket: req.put.bucket,
            key: req.put.key.clone(),
            generation,
        };
        events.push(
            gc_handoff::draft(
                req.ctx,
                req.handoff_event_id,
                req.commit_id,
                req.committed_at_ns,
                &h,
            )
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        );
    }
    // WP-D1-07 task 5 slice 2 (SEAM-05 §3.28, W6): the version's `object.committed` event commits with it, in the same
    // emit (the object's partition, as the audit event's), only when a consumer exists to read it
    if let Some(event_id) = req.committed_event_id {
        let c = super::committed_event::Committed {
            bucket: req.put.bucket,
            key: req.put.key.clone(),
            generation: req.put.generation,
            commit_id: req.commit_id,
            version_seq: set.version.version_seq,
            length: req.put.len,
        };
        events.push(
            super::committed_event::draft(
                req.ctx,
                event_id,
                req.committed_at_ns,
                &c,
                // WP-D2-05 slice 1: the origin marker is set from the job alone, which only the derived path presents
                req.job.is_some(),
            )
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        );
    }
    // E6 (S6.25 item 1(b); SEAM-05 §3.14, SEAM-03 §3.6.6 emitter row): the version's lifecycle evidence commits with
    // it, in the same emit (the object's partition, as SEAM-25 §3.10 places lifecycle evidence; one more key, no extra
    // round trip). The audit event stays first, so `at[0]` below is still its position
    if let Some(d) = &evidence {
        // SEAM-25 INV-BIL-05: one bounded evidence record of values already held, inside the committing transaction
        let id = req
            .metering_event_id
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        events.push(
            super::metering_event::draft(
                req.ctx,
                id,
                partition_of_audit(req),
                req.committed_at_ns,
                d,
            )
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        );
    }
    // S6.23 MAJOR-B (nv-stx5's yes, item 3): a replayed publication resolves its key: the key's HeldKeyMarker goes in
    // this same transaction, so no reader answers the published key 503 and no marker outlives its key's resolution
    if req.held_marker {
        txn.delete::<nv_stx_metadata::records::held_key_marker::HeldKeyMarker>(
            &nv_stx_metadata::authority::HeldKeyMarkerKey {
                bucket: head_key.bucket,
                key: head_key.key.clone(),
            },
        )?;
    }
    let emitted = u32::try_from(events.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let mut at = txn.emit_all(events).await?;
    at.truncate(1);
    let audit = at.pop().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // the answer names no version only for a bucket record read as Unversioned (an absent record is not one)
    let unversioned = bucket
        .as_ref()
        .is_some_and(|b| b.record.versioning == Versioning::Unversioned as i32);
    Ok((set, evidence, superseded, audit, emitted, unversioned))
}

/// The object's outbox partition, the audit event's (SEAM-03 §3.12; SEAM-25 §3.10 for lifecycle evidence).
fn partition_of_audit(req: &PublishRequest<'_>) -> u16 {
    super::published_audit::partition_of(req)
}

/// What a metered publication takes from the BucketRecord its attempt read with the namespace fence: the owner and
/// whether a superseded current version stays retained (versioning Enabled).
///
/// That read (`get_fenced_lock_ahead`, `_also`) is an unlocked read at the attempt's snapshot: the record is not
/// locked and joins no write set, so a concurrent change to it does NOT conflict with this publication. The owner and
/// versioning are therefore the ones at the attempt's snapshot. Nothing writes them today (no ownership transfer
/// exists, and PutBucketVersioning is refused before any write while no build installs a version-lifecycle
/// provider). A future transfer or versioning slice must lock the BucketRecord here (`lock_ahead` /
/// `get_for_update`) or bump a guard this publication holds, so that attribution moves at one instant (SEAM-25
/// INV-BIL-22).
#[derive(Clone, Copy, Debug)]
struct MeteredBucket<'a> {
    owner: &'a [u8],
    keeps_old_version: bool,
}

/// SEAM-25 §3.8, checked before an attempt's first write. Disabled: nothing is checked or read (`None`). Enabled:
/// - an absent record, or one whose owner is not a principal, refuses the publication (`ERR_INTERNAL`): usage is never
///   published unattributed;
/// - a Suspended bucket refuses it (`ERR_FEATURE_DISABLED`, `Effect::None`, nothing written; owner ruling STOP-5);
/// - Enabled or Unversioned: the owner, and whether the old version is retained.
fn metered_bucket<'a>(
    bucket: Option<&'a Versioned<BucketRecord>>,
    metering: Metering,
) -> Result<Option<MeteredBucket<'a>>, NvStxError> {
    if metering == Metering::Disabled {
        return Ok(None);
    }
    let record = &bucket.ok_or_else(|| refuse(err::ERR_INTERNAL))?.record;
    // SEAM-25 INV-BIL-23: the bucket owner pays, as read at this attempt's snapshot (an unlocked read: see
    // `MeteredBucket` for why that holds only while nothing writes the owner, INV-BIL-22); a record that names no
    // principal is never billed to a guess
    <[u8; 16]>::try_from(record.owner_principal.as_slice())
        .ok()
        .and_then(|b| nv_stx_types::id::PrincipalId::from_bytes(b).ok())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let keeps_old_version = match Versioning::try_from(record.versioning) {
        Ok(Versioning::Unversioned) => false,
        Ok(Versioning::Enabled) => true,
        // SEAM-25 INV-BIL-23: a Suspended bucket's PUT overwrites the null version only when the current head IS the
        // null version, which publication cannot tell today: `ObjectHead.null_version` is set to the new generation on
        // every PUT whatever the versioning (`build_over`), so comparing `current` with it would give a wrong answer.
        // So the delta is never guessed: the PUT is refused before any write (owner ruling STOP-5, nv-stx3, 9 November
        // 2026; accepted by the SEAM-05 owner, nv-stx). Proper null-version tracking is nv-stx's SEAM-05 follow-up
        Ok(Versioning::Suspended) => {
            tracing::debug!(
                origin = ORIGIN,
                "io.publish: metering is on and the bucket's versioning is Suspended; the PUT is refused"
            );
            return Err(refuse(err::ERR_FEATURE_DISABLED));
        }
        // an unspecified or unknown versioning code (SEAM-03 decode refuses both): never a guessed delta either
        Ok(Versioning::Unspecified) | Err(_) => return Err(refuse(err::ERR_INTERNAL)),
    };
    Ok(Some(MeteredBucket {
        owner: &record.owner_principal,
        keeps_old_version,
    }))
}

/// SEAM-25 §3.8: the metering capture point of this publication transaction. Disabled (the default), it captures
/// nothing. Enabled, it copies only values the attempt holds: the owner from the BucketRecord the attempt already read
/// with its fence, at its snapshot and unlocked ([`metered_bucket`], [`MeteredBucket`]; no second read), the head read
/// for update, the request. Versioning-aware: a
/// versioning-Enabled bucket, or a key with no current version, publishes a new version (`+L`, versions `+1`); an
/// unversioned overwrite replaces the null version (`+L_new − L_old`, a delete marker counting `L_old = 0`).
fn capture(
    req: &PublishRequest<'_>,
    current: Option<&Versioned<ObjectHead>>,
    metered: Option<MeteredBucket<'_>>,
    metering: Metering,
) -> Result<Option<LifecycleDelta>, NvStxError> {
    let Some(bucket) = metered else {
        return Ok(None);
    };
    let replaced_length = current
        .filter(|h| !h.record.current.is_empty() && !bucket.keeps_old_version)
        .map(|h| {
            if h.record.current_kind == EntryKind::Object as i32 {
                h.record.summary.as_ref().map_or(0, |s| s.logical_length)
            } else {
                0
            }
        });
    let facts = PutFacts {
        bucket: req.put.bucket,
        owner_principal: bucket.owner,
        actor: req.ctx.principal().principal,
        logical_length: req.put.len,
        replaced_length,
        commit_id: req.commit_id,
        committed_at_ns: req.committed_at_ns,
    };
    metering::capture_put(metering, &facts)
        .map(Some)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))
}

/// How the retry loop tells time and waits; injected so that tests run on a virtual clock.
pub(crate) trait Pacer: Sync {
    /// The current monotonic instant.
    fn now(&self) -> Instant;
    /// Waits `d`; called only with no transaction open (INV-IO-05).
    fn pause(&self, d: Duration) -> impl Future<Output = ()> + Send;
}

/// The product pacer: the monotonic clock and a tokio timer.
pub(crate) struct TokioPacer;

impl Pacer for TokioPacer {
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn pause(&self, d: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(d)
    }
}

/// SEAM-20 §3.12 `io.publish_conflict` before retry `n` (1-based): uniform in `[0, min(8 ms, 1 ms × 2^(n-1))]`, from
/// the workspace's one crypto API (SEAM-01 INV-WS-10); an RNG failure is an error, never an unjittered retry.
pub(crate) fn backoff(n: u32) -> Result<Duration, NvStxError> {
    let ceiling = BACKOFF_INITIAL_US
        .checked_shl(n.saturating_sub(1))
        .map_or(BACKOFF_CAP_US, |c| c.min(BACKOFF_CAP_US));
    let mut b = [0u8; 8];
    aws_lc_rs::rand::fill(&mut b).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(Duration::from_micros(u64::from_le_bytes(b) % (ceiling + 1)))
}

pub(crate) fn deadline_exceeded() -> NvStxError {
    NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
        .origin(ORIGIN)
        .build()
}

/// After the last conflict (plan §15 M-9): one read of the version key, so that a version another commit inserted at
/// this generation ends as `IO_GENERATION_EXISTS` (E2), not as `IO_PUBLISH_CONFLICT`. Read only; rolled back.
async fn after_last_conflict<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &PublishRequest<'_>,
    version_key: &ObjectVersionKey,
) -> NvStxError {
    let mut txn = match md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await
    {
        Ok(t) => t,
        Err(e) => return e,
    };
    let read = txn.get::<ObjectVersion>(version_key).await;
    let _ = txn.rollback().await;
    match read {
        Ok(v) => match check_version_absent(req, v.as_ref()) {
            // SEAM-05 INV-IO-52: a conflict after the bounded retries is never a precondition failure
            Ok(()) => NvStxError::builder(io::IO_PUBLISH_CONFLICT)
                .origin(ORIGIN)
                .build(),
            Err(e) => e,
        },
        // SEAM-03 INV-MD-19: the store's failure class unchanged, never a guess
        Err(e) => e,
    }
}

/// Publishes one PUT (SEAM-05 W6-W7): the §3.14 attempt loop over one CP-019 transaction per attempt.
///
/// # Errors
/// - [`build`]'s errors, before any transaction is opened.
/// - `IO_PRECONDITION_FAILED`: G3 does not hold on the current head (never retried).
/// - `IO_SELECTION_MOVED`: (S4.7 folder ACL slice B) the client's condition held, but G3's `HeadIs` pin
///   ([`PutRequest::expected_head`]) does not (never retried, never 412).
/// - `IO_GENERATION_EXISTS`: another commit's version exists at the PUT's generation (never retried; logged as a
///   security event).
/// - `IO_COMMIT_AMBIGUOUS` (`Effect::Unknown`, `ReconcileRef::Commit`): the store could not determine the commit; the
///   caller reconciles by `CommitId` through the marker, never by a replay. The engine reports the store's
///   undetermined commit as is, with no marker read: SEAM-05 §6 defines this code as the outcome still unknown after
///   the reconcile deadline, and the deadline is the caller's. So the D9-3 caller reconciles within the request
///   deadline before the code reaches a client: a `Committed` marker means success (the version supplies
///   `commit_ts`, which the marker does not hold), an `Abandoned` one means a definite failure with nothing
///   published, and an absent one at the deadline stays `IO_COMMIT_AMBIGUOUS`, since absence never proves a commit
///   failed (SEAM-03 INV-MD-60). That caller is `nv-stx-storage`'s `exec::put::PutExec::publish_prepared` (D9-3b),
///   which also requires the reconciled version's `commit_id` to be its own (`IO_INTEGRITY_FAILURE` otherwise);
///   `#[cfg(test)]` until the slice that serves a PUT flips it (D9-3 plan §21.8).
/// - `IO_PUBLISH_CONFLICT`: still conflicting after [`PUBLISH_CONFLICT_RETRIES`] retries.
/// - `ERR_DEADLINE_EXCEEDED`: the request deadline leaves no room for the next retry.
/// - Any other store error, unchanged (SEAM-03 INV-MD-19).
///
/// On every error the transaction is rolled back or was never committed, and no outcome exists.
pub async fn publish<Md: MetadataAuthority>(
    md: &Md,
    req: &PublishRequest<'_>,
) -> Result<PublishOutcome, NvStxError> {
    publish_paced(md, req, &TokioPacer).await
}

/// [`publish`] under `scope`, within `scope`'s deadline: for a publication owed after its request answered (option
/// (A): the request's own deadline is spent), with a scope the caller derived from that request's kernel-minted context
/// (`MetadataScope::for_maintenance`: the same namespace, principal and generations, a fresh deadline).
///
/// # Errors
/// As [`publish`].
pub async fn publish_in<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &PublishRequest<'_>,
) -> Result<PublishOutcome, NvStxError> {
    publish_scoped(md, scope, req, &TokioPacer, Metering::Disabled)
        .await
        .map(|(outcome, _none)| outcome)
}

/// [`publish_metered`] under `scope`, within `scope`'s deadline, as [`publish_in`] is [`publish`]: the option (A)
/// publication owed after its request answered is metered as a two-sync PUT's own would be (S6.25 item 1(b);
/// `publish_metered_in(.., Metering::Disabled)` is [`publish_in`]).
///
/// # Errors
/// As [`publish_metered`].
pub async fn publish_metered_in<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &PublishRequest<'_>,
    metering: Metering,
) -> Result<(PublishOutcome, Option<LifecycleDelta>), NvStxError> {
    publish_scoped(md, scope, req, &TokioPacer, metering).await
}

/// [`publish`] with the metering capture point set (SEAM-25 §3.8, §3.22.4): the outcome, and with
/// [`Metering::Enabled`] the version's `LifecycleDelta`, captured inside the publication transaction that committed and
/// written in it as the version's `metering.evidence` outbox event (`None`, and no event, when disabled:
/// `publish_metered(.., Metering::Disabled)` is [`publish`]).
///
/// # Errors
/// [`publish`]'s, and with metering enabled:
/// - `ERR_INTERNAL` before any transaction when [`PublishRequest::metering_event_id`] is `None`;
/// - `ERR_INTERNAL` when the bucket record is absent or names no owner principal (never unattributed usage);
/// - `ERR_FEATURE_DISABLED` (`Effect::None`, nothing written) when the bucket's versioning is Suspended (owner ruling
///   STOP-5: the delta is never guessed).
pub async fn publish_metered<Md: MetadataAuthority>(
    md: &Md,
    req: &PublishRequest<'_>,
    metering: Metering,
) -> Result<(PublishOutcome, Option<LifecycleDelta>), NvStxError> {
    publish_metered_paced(md, req, &TokioPacer, metering).await
}

pub(crate) async fn publish_paced<Md: MetadataAuthority, P: Pacer>(
    md: &Md,
    req: &PublishRequest<'_>,
    pacer: &P,
) -> Result<PublishOutcome, NvStxError> {
    publish_metered_paced(md, req, pacer, Metering::Disabled)
        .await
        .map(|(outcome, _none)| outcome)
}

async fn publish_metered_paced<Md: MetadataAuthority, P: Pacer>(
    md: &Md,
    req: &PublishRequest<'_>,
    pacer: &P,
    metering: Metering,
) -> Result<(PublishOutcome, Option<LifecycleDelta>), NvStxError> {
    // a gate refuses before any write, and a chunked PUT writes its chunks before the first attempt: the two together
    // are a wiring fault, refused before any transaction (the caller runs a chunked PUT's check before publication)
    if req.gate.is_some() && !req.chunks.is_empty() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    publish_scoped(md, &scope, req, pacer, metering).await
}

/// The publication under `scope`, within `scope.deadline()` (a `from_verified` scope carries its context's).
async fn publish_scoped<Md: MetadataAuthority, P: Pacer>(
    md: &Md,
    scope: &MetadataScope,
    req: &PublishRequest<'_>,
    pacer: &P,
    metering: Metering,
) -> Result<(PublishOutcome, Option<LifecycleDelta>), NvStxError> {
    // SEAM-25 INV-BIL-05: an enabled publication's evidence event is minted by the caller; without one it would commit
    // the version unmetered, so it is refused before any transaction (a chunked PUT's chunks included), on every
    // entry (`publish_metered` and the renewed-deadline `publish_metered_in` alike)
    if metering == Metering::Enabled && req.metering_event_id.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let bucket = precheck(req)?.bucket;
    // S4.3 C2 (R-S43C1-c): a publication already past its lease deadline + G stages no chunk and opens no transaction
    super::lease_guard::precheck(req)?;
    let guard = super::lease_guard::guard_of(req);
    let deadline = scope.deadline();
    let head_key = ObjectHeadKey {
        bucket,
        key: req.put.key.clone(),
    };
    let version_key = ObjectVersionKey {
        bucket,
        key: req.put.key.clone(),
        generation: req.put.generation,
    };
    // the version's root manifest, built once: one leaf page, or (a chunked PUT) the ASSEMBLY root over chunks staged
    // here, each in its own transaction, before the version transaction begins
    let (manifest, skipped) = if req.chunks.is_empty() {
        (version_body(req)?, Vec::new())
    } else {
        let (m, skipped) = stage_chunks(md, scope, req, bucket).await?;
        (VersionBody::Staged(m), skipped)
    };
    let mut retries = 0u32;
    loop {
        let mut txn = md.begin(scope, TxnOptions::publication(deadline)).await?;
        // q79 C3: a resumed PUT's skipped chunks must still be Protected, read locked in this transaction
        if let Err(e) = check_skipped(&mut txn, req, &skipped).await {
            let _ = txn.rollback().await;
            return Err(e);
        }
        match attempt(&mut txn, req, &head_key, &version_key, &manifest, metering).await {
            Ok((set, evidence, superseded, audit, outbox_events, unversioned)) => {
                // D37 K1: the publication's marker is grouped under its object. S4.3 C2 (R-S43C1-c): the lease guard's
                // check, here inside the transaction just before its commit, and the commit within D of it
                let marker = set.marker.clone();
                let committed = guarded_commit(guard, txn, req.commit_id, |t| {
                    commit_placed(t, MarkerPut::object, marker)
                })
                .await;
                match committed {
                    // SEAM-05 INV-IO-01: the outcome exists only after the commit (with its marker) returned
                    Ok(CommitOutcome::Committed { commit_ts }) => {
                        let outcome = PublishOutcome {
                            generation: req.put.generation,
                            version_seq: set.version.version_seq,
                            commit_id: req.commit_id,
                            commit_ts,
                            superseded,
                            audit: Some(audit),
                            outbox_events,
                            versioned: set.version.public_version
                                == PublicVersionKind::Versioned as i32,
                            unversioned,
                        };
                        return Ok((outcome, evidence));
                    }
                    Err(e) if e.code() == md::MD_CONFLICT => {}
                    // SEAM-05 INV-IO-21: an undetermined commit is reconciled by CommitId, never retried or replayed; the
                    // reconcile within the deadline is the D9-3 caller's (`publish`'s errors), so no marker is read here
                    Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
                        return Err(commit_ambiguous(req.commit_id));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => {
                // nothing was committed; the candidate is abandoned by the caller (SEAM-05 §3.25)
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        // SEAM-05 INV-IO-52: a conflict on any guard key is retried with every guard re-evaluated, then refused
        // as IO_PUBLISH_CONFLICT, never as a precondition failure
        if retries >= PUBLISH_CONFLICT_RETRIES {
            let e = after_last_conflict(md, scope, req, &version_key).await;
            // one line per exhausted PUT: the client's 503 SlowDown is otherwise in no storage log
            tracing::warn!(
                request_id = %req.ctx.request_id(),
                origin = ORIGIN,
                f.retries = retries,
                f.code = e.code().name().unwrap_or("?"),
                "io.publish: still conflicting after the bounded retries; nothing was published"
            );
            return Err(e);
        }
        retries += 1;
        let delay = backoff(retries)?;
        // SEAM-20 INV-ERR-19: a retry never outlives the request; SEAM-05 INV-IO-05: no wait inside a transaction
        match deadline.remaining(pacer.now()) {
            Some(left) if left > delay => {}
            _ => return Err(deadline_exceeded()),
        }
        pacer.pause(delay).await;
        if deadline.expired(pacer.now()) {
            return Err(deadline_exceeded());
        }
    }
}

/// S6.28 L1: the most publications one group transaction carries. A publication writes about 10 to 16 rows with its
/// lease rows, so 8 stay well under SEAM-03's 256-mutation bound and the 1 MiB write budget (INV-MD-08).
pub const MAX_GROUP: usize = 8;

/// S6.28 L1: how a group publication ([`publish_group_in`]) ended.
#[derive(Debug)]
pub enum GroupOutcome {
    /// One transaction committed every member, each with its own marker; the outcomes are in the members' order.
    Committed(Vec<PublishOutcome>),
    /// Member `.0` failed on its own (its precheck, a guard, G3, a writer lock, its version already present): nothing
    /// committed. The caller publishes that member alone (its own error then decides it) and may group the rest again.
    Member(usize, NvStxError),
    /// The group did not commit, or its outcome is unknown (`IO_COMMIT_AMBIGUOUS` under the first member's CommitId):
    /// the caller publishes each member alone, whose marker read settles one an ambiguous group commit landed
    /// (SEAM-05 INV-IO-21: never a replay over a committed marker, which is expected absent).
    Failed(NvStxError),
}

/// S6.28 L1: whether `a` and `b` may share a group transaction: distinct keys and distinct outbox partitions. A
/// member's rows and its events' partition head are then its own; a key two members wrote would be checked against
/// the stored value twice (CP-019 `apply` locks through TiKV, not its buffer), which CP-019 refuses.
#[must_use]
pub fn may_group(a: &PublishRequest<'_>, b: &PublishRequest<'_>) -> bool {
    (a.put.bucket, &a.put.key) != (b.put.bucket, &b.put.key)
        && super::published_audit::partition_of(a) != super::published_audit::partition_of(b)
}

/// S6.28 L1 (group publication): publishes `reqs` in ONE transaction under `scope` (INV-MD-04: the caller groups only
/// requests whose contexts give this one scope), within `scope.deadline()`, as [`publish_metered_in`] publishes each:
/// every member's attempt runs unchanged in the shared transaction (its guards, G3, its version expected absent, its
/// T1 audit event and handoff), and the commit writes every member's marker (INV-MD-60 per member). A conflict
/// retries the whole group, at most [`PUBLISH_CONFLICT_RETRIES`] times. At most [`MAX_GROUP`] members, pairwise
/// [`may_group`], none chunked or gated (those publish alone).
pub async fn publish_group_in<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    reqs: &[PublishRequest<'_>],
    metering: Metering,
) -> GroupOutcome {
    publish_group_paced(md, scope, reqs, &TokioPacer, metering).await
}

pub(crate) async fn publish_group_paced<Md: MetadataAuthority, P: Pacer>(
    md: &Md,
    scope: &MetadataScope,
    reqs: &[PublishRequest<'_>],
    pacer: &P,
    metering: Metering,
) -> GroupOutcome {
    if reqs.is_empty() || reqs.len() > MAX_GROUP {
        return GroupOutcome::Failed(refuse(err::ERR_INTERNAL));
    }
    // SEAM-03 INV-MD-04: one scope per transaction, and (INV-MD-02) the scope comes from the kernel-minted context only:
    // every member's context gives the same authority as the first one's, and `scope` is that authority (built for a
    // renewed deadline or from the context itself); otherwise no member shares this transaction (refused before it begins)
    let d = scope.deadline();
    let first = MetadataScope::for_maintenance(reqs[0].ctx, d);
    let own = MetadataScope::from_verified(reqs[0].ctx, ScopePurpose::ObjectIo)
        .is_ok_and(|s| scope.same_authority(&s));
    if !(own || scope.same_authority(&first))
        || !reqs[1..]
            .iter()
            .all(|r| MetadataScope::for_maintenance(r.ctx, d).same_authority(&first))
    {
        return GroupOutcome::Failed(refuse(err::ERR_INTERNAL));
    }
    let mut members = Vec::with_capacity(reqs.len());
    for (i, req) in reqs.iter().enumerate() {
        // as `publish_scoped` and `publish_metered_paced` refuse them, before any transaction
        // S4.3 C2: a lease-guarded member too, so its guard is checked in its own transaction (`publish_scoped`)
        if !req.chunks.is_empty()
            || req.gate.is_some()
            || super::lease_guard::guard_of(req).is_some()
            || (metering == Metering::Enabled && req.metering_event_id.is_none())
        {
            return GroupOutcome::Member(i, refuse(err::ERR_INTERNAL));
        }
        if reqs[..i].iter().any(|other| !may_group(other, req)) {
            return GroupOutcome::Failed(refuse(err::ERR_INTERNAL));
        }
        let bucket = match precheck(req) {
            Ok(b) => b.bucket,
            Err(e) => return GroupOutcome::Member(i, e),
        };
        let body = match version_body(req) {
            Ok(b) => b,
            Err(e) => return GroupOutcome::Member(i, e),
        };
        let head_key = ObjectHeadKey {
            bucket,
            key: req.put.key.clone(),
        };
        let version_key = ObjectVersionKey {
            bucket,
            key: req.put.key.clone(),
            generation: req.put.generation,
        };
        members.push((head_key, version_key, body));
    }
    let deadline = scope.deadline();
    let mut retries = 0u32;
    loop {
        let mut txn = match md.begin(scope, TxnOptions::publication(deadline)).await {
            Ok(t) => t,
            Err(e) => return GroupOutcome::Failed(e),
        };
        let mut done = Vec::with_capacity(reqs.len());
        let mut failed = None;
        for (i, (req, (head_key, version_key, body))) in reqs.iter().zip(&members).enumerate() {
            match attempt(&mut txn, req, head_key, version_key, body, metering).await {
                Ok(d) => done.push(d),
                Err(e) => {
                    failed = Some((i, e));
                    break;
                }
            }
        }
        if let Some((i, e)) = failed {
            // nothing was committed (SEAM-05 §3.25)
            let _ = txn.rollback().await;
            if e.code() != md::MD_CONFLICT {
                return GroupOutcome::Member(i, e);
            }
        } else {
            // D37 K1: each marker is grouped under its own object
            let markers = match done
                .iter()
                .map(|d| MarkerPut::object(d.0.marker.clone()))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(m) => m,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return GroupOutcome::Failed(e);
                }
            };
            match txn.commit_many(markers).await {
                // SEAM-05 INV-IO-01: every member's outcome exists only after the commit (with its marker) returned
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    let outcomes = reqs
                        .iter()
                        .zip(done)
                        .map(
                            |(
                                req,
                                (set, _evidence, superseded, audit, outbox_events, unversioned),
                            )| {
                                PublishOutcome {
                                    generation: req.put.generation,
                                    version_seq: set.version.version_seq,
                                    commit_id: req.commit_id,
                                    commit_ts,
                                    superseded,
                                    audit: Some(audit),
                                    outbox_events,
                                    versioned: set.version.public_version
                                        == PublicVersionKind::Versioned as i32,
                                    unversioned,
                                }
                            },
                        )
                        .collect();
                    return GroupOutcome::Committed(outcomes);
                }
                Err(e) if e.code() == md::MD_CONFLICT => {}
                // SEAM-05 INV-IO-21: settled per member by its own CommitId, never retried as a group
                Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
                    return GroupOutcome::Failed(commit_ambiguous(reqs[0].commit_id));
                }
                Err(e) => return GroupOutcome::Failed(e),
            }
        }
        // SEAM-05 INV-IO-52: a conflict is retried with every member's guards re-evaluated, then given back
        if retries >= PUBLISH_CONFLICT_RETRIES {
            return GroupOutcome::Failed(
                NvStxError::builder(io::IO_PUBLISH_CONFLICT)
                    .origin(ORIGIN)
                    .build(),
            );
        }
        retries += 1;
        let delay = match backoff(retries) {
            Ok(d) => d,
            Err(e) => return GroupOutcome::Failed(e),
        };
        // SEAM-20 INV-ERR-19: a retry never outlives the deadline; SEAM-05 INV-IO-05: no wait inside a transaction
        match deadline.remaining(pacer.now()) {
            Some(left) if left > delay => {}
            _ => return GroupOutcome::Failed(deadline_exceeded()),
        }
        pacer.pause(delay).await;
        if deadline.expired(pacer.now()) {
            return GroupOutcome::Failed(deadline_exceeded());
        }
    }
}

#[cfg(test)]
#[path = "publication_tests.rs"]
pub(crate) mod tests;
