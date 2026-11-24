//! The SEAM-03 §3.7 `MetadataAuthority` surface: the §3.8/§3.9 publication key set and stripe selection (D36 S1a),
//! and the §3.7a publication-path subset (S1c, SEAM-03 0.10): `MetadataScope`, `Record`/`RecordKey`, `Guard`,
//! `TxnOptions`, `ObjectSelector`, `VersionRecordView` and the `MetadataAuthority`/`GuardedTxn` traits.
//!
//! Deferred by §3.7a and never stood in for: `Guard::WriterLock` (SEAM-06 `LockOwnerRef`), `TxnOptions.idempotency`
//! (SEAM-20 `IdempotencyRef`), `MetadataScope.capability`, the purposes other than `ObjectIo` and (0.32)
//! `BucketAdmin`, `scan`/`emit`, and the query,
//! snapshot, outbox, metering and health methods. Trace context is not a scope field (§3.7a, 0.11): in process it is
//! the current `tracing` span (SEAM-18 §3.13).
//!
//! Pure and crypto-free (INV-MD-59): the stripe selection takes the SHA-256 digest from the caller, as the token codec
//! does (CP-019 computes it with aws-lc-rs). No mint feature (INV-WS-40): a product scope is built only from a
//! kernel-minted `RequestContext`. The sealed, dev-dependency-only `test-doubles` feature adds `for_test` (§3.7a, 0.12).

use core::future::Future;

use nv_stx_errors::{Deadline, NvStxError, md};
// One name per `use`, so that two changes importing a new name touch different lines.
use nv_stx_types::context::BackupPolicyGrant;
use nv_stx_types::context::BucketBindingGrant;
use nv_stx_types::context::BudgetGrantAdminGrant;
use nv_stx_types::context::ClusterAccountLookupGrant;
use nv_stx_types::context::ClusterBootstrapGrant;
use nv_stx_types::context::ClusterSessionIssueGrant;
use nv_stx_types::context::ClusterSessionReadGrant;
use nv_stx_types::context::ClusterSessionRevokeGrant;
use nv_stx_types::context::CredentialResetIssueGrant;
use nv_stx_types::context::CredentialResetRedeemGrant;
use nv_stx_types::context::IngressGroupReadGrant;
use nv_stx_types::context::IngressGroupWriteGrant;
use nv_stx_types::context::LimitsAdminGrant;
use nv_stx_types::context::NamespaceAdminOp;
use nv_stx_types::context::NamespaceAuthzReadGrant;
use nv_stx_types::context::NamespaceCreateGrant;
use nv_stx_types::context::NamespaceProfileGrant;
use nv_stx_types::context::OperationCode;
use nv_stx_types::context::OutboxConsumerRegisterGrant;
use nv_stx_types::context::OutboxScanGrant;
use nv_stx_types::context::OutboxScanPass;
use nv_stx_types::context::ProviderOwnedReadGrant;
use nv_stx_types::context::ProviderOwnedRecordsGrant;
use nv_stx_types::context::RequestContext;
use nv_stx_types::context::RoleBindingReadGrant;
use nv_stx_types::context::SystemInventoryReadGrant;
use nv_stx_types::context::SystemRoleBindingGrant;
use nv_stx_types::context::TenantCreateGrant;
use nv_stx_types::context::TenantInstallationGrant;
use nv_stx_types::context::TenantInventoryReadGrant;
use nv_stx_types::context::TenantUserCreateGrant;
use nv_stx_types::context::TenantUserGrantOp;
use nv_stx_types::context::TimePolicyWriteGrant;
use nv_stx_types::context::{ProtectionAuditGrant, ProtectionCensusGrant, RetireCensusGrant};
use nv_stx_types::generation::{NamespaceEpoch, PolicyGeneration};
use nv_stx_types::id::BindingId;
use nv_stx_types::id::BucketId;
use nv_stx_types::id::CommitId;
use nv_stx_types::id::CredentialId;
use nv_stx_types::id::InternalGenerationId;
use nv_stx_types::id::ManifestId;
use nv_stx_types::id::NamespaceId;
use nv_stx_types::id::OutboxEventId;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::id::ProducerId;
use nv_stx_types::id::RecordId;
use nv_stx_types::id::ReservationId;
use nv_stx_types::id::RoleBindingId;
use nv_stx_types::id::StagingLeaseId;
use nv_stx_types::id::TenantId;
use nv_stx_types::id::UploadId;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::PrincipalContext;
use nv_stx_types::{NamespaceScope, PolicyGuardSet, PublicVersionSelector, VersionKind};

use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, esc_into};
use crate::outbox::EventClass;
use crate::records::audit_batch::{
    AUDIT_BATCH_SCHEMA_ID, AUDIT_BATCH_SCHEMA_VERSION, AuditBatchBody,
};
use crate::records::backup;
use crate::records::bucket_encryption_profile::{
    BUCKET_ENCRYPTION_PROFILE_SCHEMA_ID, BUCKET_ENCRYPTION_PROFILE_SCHEMA_VERSION,
};
use crate::records::credential;
use crate::records::multipart;
use crate::records::namespace_fence;
use crate::records::object_tags;
use crate::records::outbox;
use crate::records::policy_state;
use crate::records::publication::{
    self as bodies, Body, ManifestRootRef, ObjectHead, ObjectVersion, ObjectVersionOrder,
    PolicyStripe, PublicVersionKind, PublicationMarker, VersionReleaseRow,
};
use crate::records::record_directory::{
    MANIFEST_PAGE_FORMAT_V1, MANIFEST_PAGE_SCHEMA_ID, ManifestPageBody,
    RECORD_DIRECTORY_SCHEMA_VERSION, RECORD_OWNER_SCHEMA_ID, RECORD_OWNER_SCHEMA_VERSION,
    RecordDirectoryEntry, RecordOwner,
};
use crate::value::FAMILY_MANIFEST_PAGE;

/// Policy stripes per scope, S = K = 16 (§3.8; SEAM-14 §3.12).
// SEAM-03 OD-MD-07: the recommended default S = 16, benchmarked in M1
pub const STRIPES: u16 = 16;

/// §3.7 `TxnOptions` bounds (§3.23): at most 256 mutations, 1 MiB of writes, a 30 s lifetime.
pub const MAX_MUTATIONS: u16 = 256;
pub const MAX_WRITE_BYTES: u32 = 1 << 20;
pub const MAX_TXN_LIFETIME_MS: u32 = 30_000;

/// The family tags of the §3.9 publication key set (§3.4.4 registry).
pub const FAMILY_POLICY_STRIPE: u8 = 0x05;
pub const FAMILY_OBJECT_HEAD: u8 = 0x10;
pub const FAMILY_OBJECT_VERSION: u8 = 0x11;
pub const FAMILY_OBJECT_VERSION_ORDER: u8 = 0x19;
pub const FAMILY_PROCESSING_STATE: u8 = 0x81;
pub const FAMILY_PLUGIN_BINDING: u8 = 0x80;

/// PolicyStripe `scope_kind` values (§3.4.4 `0x05`): `0x01` namespace (`scope_id` zero), `0x02` bucket.
pub const STRIPE_SCOPE_NAMESPACE: u8 = 0x01;
pub const STRIPE_SCOPE_BUCKET: u8 = 0x02;
/// `0x03`: the namespace's principal mirror (OD-MD-24 (a)), `scope_id` = the principal, stripe 0 only.
pub const STRIPE_SCOPE_PRINCIPAL: u8 = 0x03;

/// §3.7 `TxnMode`: which TiKV transaction model a builder uses.
// SEAM-05 OD-IO-05: publication uses pessimistic locks on the head and policy-generation keys
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxnMode {
    Optimistic,
    Pessimistic,
}

/// §3.7 `CommitOutcome`: a commit either committed at a timestamp or failed with an `MdError` (conflict, ambiguous).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
    Committed { commit_ts: u64 },
}

/// §3.7 `Versioned<R>`: a record with the revision it was read at.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Versioned<R> {
    pub record: R,
    pub revision: u64,
}

/// The SHA-256 input of §3.8 stripe selection: `bucket_id ‖ esc(key)`, `esc` with its terminator, the same bytes the
/// key codec writes for an object key.
pub fn stripe_hash_input(bucket: &[u8; 16], key: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bucket.len().saturating_add(key.len()).saturating_add(2));
    v.extend_from_slice(bucket);
    esc_into(&mut v, key, true);
    v
}

/// §3.8: `stripe = u16::from_be_bytes(SHA-256(bucket_id ‖ esc(key))[0..2]) mod S`, from the caller's digest.
pub fn stripe_from_digest(digest: &[u8; 32]) -> u16 {
    let [a, b, ..] = *digest;
    u16::from_be_bytes([a, b]) % STRIPES
}

/// What a `PrincipalMirror` or `TenantMirror` write (PolicyStripe `0x05` kinds `0x03`/`0x04`) carries (§3.8 (b1)).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MirrorWrite {
    /// A change of the principal's facts in this namespace: kind, home or membership state.
    FactsChange,
    /// Step 2 of a §3.13 propagation (suspend, delete, reactivate, or a pending creation), carrying the
    /// administrative generation its step 1 read.
    Propagation {
        administrative: core::num::NonZeroU64,
    },
}

/// §3.8 (b1): the generation a mirror write stores. Every write strictly advances the stored generation, so a write
/// always moves the guard that decisions bound: a facts change writes stored + 1, and a propagation writes
/// max(stored + 1, administrative), or the administrative generation when no row exists yet. `None` means the write
/// is refused: a facts change with no row to advance (the first membership is a creation, a propagation), or a stored
/// generation of `u64::MAX`.
pub fn mirror_generation_after(
    stored: Option<core::num::NonZeroU64>,
    write: MirrorWrite,
) -> Option<core::num::NonZeroU64> {
    // SEAM-03 INV-MD-16 OD-MD-24: strictly advancing, never max(stored, administrative), which leaves a mirror that a
    // membership change moved past the administrative generation unmoved by a later suspend
    match (stored, write) {
        (None, MirrorWrite::FactsChange) => None,
        (None, MirrorWrite::Propagation { administrative }) => Some(administrative),
        (Some(s), MirrorWrite::FactsChange) => s.checked_add(1),
        (Some(s), MirrorWrite::Propagation { administrative }) => {
            s.checked_add(1).map(|next| next.max(administrative))
        }
    }
}

/// The keys of one simple publication (§3.8, §3.9): the guard stripes it locks and the records it writes. Every key is
/// built by this crate's codec (INV-MD-06) under one namespace header, so a publication never touches another
/// namespace (INV-MD-04).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationKeys {
    /// PolicyStripe `0x05`, namespace scope, stripe `s`.
    pub policy_stripe_ns: Vec<u8>,
    /// PolicyStripe `0x05`, bucket scope, stripe `s`.
    pub policy_stripe_bucket: Vec<u8>,
    /// ObjectHead `0x10` (bucket, key).
    pub head: Vec<u8>,
    /// ObjectVersion `0x11` in the object's group (D37 K1): `0xE7 ‖ bucket ‖ esc(key) ‖ 0x11 ‖ generation`.
    pub version: Vec<u8>,
    /// ObjectVersionOrder `0x19` in the object's group: `… ‖ 0x19 ‖ inv_u64(version_seq)`.
    pub order: Vec<u8>,
    /// The version release row, ProcessingState `0x81` with the all-zero binding (§3.6), in the object's group:
    /// `… ‖ 0x81 ‖ zero binding ‖ 0 ‖ generation`.
    pub release_row: Vec<u8>,
}

/// One object publication's identity, as the kernel minted it (the IDs are SEAM-02 kernel-minted bytes; this crate
/// mints nothing, INV-WS-40).
#[derive(Clone, Copy, Debug)]
pub struct PublicationTarget<'a> {
    pub tenant: &'a [u8; 16],
    pub namespace: &'a [u8; 16],
    pub bucket: &'a [u8; 16],
    pub key: &'a [u8],
    pub generation: &'a [u8; 16],
    pub version_seq: u64,
}

/// Builds the §3.9 publication key set for `t`, with the stripe the caller computed by [`stripe_from_digest`].
///
/// # Errors
/// An `MdCodecError` for an all-zero ID where none is allowed, or a stripe outside `0..S`.
pub fn publication_keys(
    t: &PublicationTarget<'_>,
    stripe: u16,
) -> Result<PublicationKeys, MdCodecError> {
    if stripe >= STRIPES {
        return Err(MdCodecError::KeyMalformed("policy stripe outside 0..S"));
    }
    let ns = |family: u8| KeyBuf::namespace(t.tenant, t.namespace, family);
    let mut policy_stripe_ns = ns(FAMILY_POLICY_STRIPE)?;
    policy_stripe_ns
        .u8(STRIPE_SCOPE_NAMESPACE)
        .id_or_zero(None)?
        .u16(stripe);
    let mut policy_stripe_bucket = ns(FAMILY_POLICY_STRIPE)?;
    policy_stripe_bucket
        .u8(STRIPE_SCOPE_BUCKET)
        .id(t.bucket)?
        .u16(stripe);
    let mut head = ns(FAMILY_OBJECT_HEAD)?;
    head.id(t.bucket)?.esc(t.key);
    // D37 K1 (K-6): the version, order and release row live in the object's group
    let group = |family: u8| KeyBuf::object_group(t.tenant, t.namespace, t.bucket, t.key, family);
    let mut version = group(FAMILY_OBJECT_VERSION)?;
    version.id(t.generation)?;
    let mut order = group(FAMILY_OBJECT_VERSION_ORDER)?;
    order.inv_u64(t.version_seq);
    let mut release_row = group(FAMILY_PROCESSING_STATE)?;
    release_row.id_or_zero(None)?.u64(0).id(t.generation)?;
    Ok(PublicationKeys {
        policy_stripe_ns: policy_stripe_ns.finish()?,
        policy_stripe_bucket: policy_stripe_bucket.finish()?,
        head: head.finish()?,
        version: version.finish()?,
        order: order.finish()?,
        release_row: release_row.finish()?,
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// §3.7a publication-path subset v1 (SEAM-03 0.10)
// ---------------------------------------------------------------------------------------------------------------------

/// §3.7a: `MdError` is SEAM-20 `NvStxError` with a registered `MD_*` code; there is no separate error type.
pub type MdError = NvStxError;

/// §3.7a `MD_CONFLICT`: a guard or write-write conflict (retryable; the kernel re-evaluates every guard).
pub fn conflict() -> MdError {
    NvStxError::builder(md::MD_CONFLICT).build()
}

/// §3.7a `MD_AMBIGUOUS_COMMIT`: the outcome is unknown and carries the `CommitId` to reconcile through the
/// PublicationMarker. It is never read as a failure, and commit is never inferred from absence (INV-MD-60).
pub fn ambiguous_commit(commit: &CommitId) -> MdError {
    NvStxError::builder(md::MD_AMBIGUOUS_COMMIT)
        .effect(nv_stx_errors::Effect::Unknown)
        .reconcile(nv_stx_errors::ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit.as_bytes()),
        })
        .build()
}

/// §3.3 `ScopePurpose`: why a scope was built. The §3.7a subset builds `ObjectIo`
/// ([`MetadataScope::from_verified`]) and, since 0.32, `BucketAdmin` ([`MetadataScope::for_bucket_admin`]: CP-019's
/// CreateBucket and DeleteBucket transactions only, per SEAM-03 §3.6.1).
///
/// The numbers are in-process tags: no wire message and no stored record carries a `ScopePurpose`. Each variant's number
/// is explicit, so rustc refuses two variants with the same number (E0081), and a retired number is never reused.
/// Variants are listed by name, one per entry, so that two changes adding a purpose touch different lines.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopePurpose {
    /// (S1.18 (C) slice 1; SEAM-03 owner nv-stx5's yes of 14 November 2026, code first under the pilot) The T2
    /// administrative audit append in a mutator's transaction ([`MetadataScope::for_test_admin_audit`]; the product
    /// constructor arrives with the first wired mutator): an Administrative scope, a tenant's or the system's, that
    /// reaches only its own AuditEvent `0x20` (insert-if-absent), AuditHead `0x21` (get, get for update, put) and the
    /// newest AuditBatch `0x22` (reverse range read only); every other family and domain is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]).
    AdminAudit = 29,
    /// (S1.18 (C) slice 1; nv-stx5's yes) The T2 sealer's scope ([`MetadataScope::for_test_admin_audit_seal`]): range
    /// reads of its own AuditEvent `0x20` rows and get and insert-if-absent of its own AuditBatch `0x22` rows; it never
    /// writes the AuditHead `0x21` ([`crate::scope_gate`]).
    AdminAuditSeal = 30,
    /// (S4.18 B4; SEAM-03 owner nv-stx5, one purpose per mutator) One
    /// relayed `metadata.backup_policy.create` under a kernel-minted [`BackupPolicyGrant`]
    /// ([`MetadataScope::for_backup_policy`]): its own namespace's BackupPolicy `0xB0` kind `0x01` and Destination
    /// `0x0E` rows, point gets and insert-if-absent writes only, plus the mutation's own idempotency record, its outbox
    /// partition 0 emit and the owner check's two exact administrative point gets, as `NamespaceProfileAdmin`; every
    /// other family, kind, overwrite, delete and range read is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    BackupPolicyAdmin = 23,
    BackupRead = 5,
    /// (S4.18 T2-1b; SEAM-03 owner nv-stx5's ledger, XO renumber of 16 November 2026: 32 and 34 held, 33 is nv-stx8's
    /// RetireCensus, so 35) CP-019's backup ticket and acceptance
    /// transactions for one namespace (`backup_ticket`, `backup_accept`; the test constructor
    /// [`MetadataScope::for_test_backup_ticket`]; the kernel-minted product constructor arrives with T2-1c's storage
    /// methods): its own namespace's BackupRecord `0xB0` rows of kinds `0x01` (point get), `0x03` and `0x04` (point get,
    /// insert-if-absent or compare-and-set), `0x0B` and `0x0C` (point get, insert-if-absent or compare-and-set; owner
    /// ruling of 17 November 2026: the acceptance's key-dependency rows, SEAM-24 INV-BAK-28), its Destination `0x0E`
    /// rows (point get), its actor's Idempotency `0x0B` rows and outbox partition 0 as `emit` writes it; every other
    /// family, kind, range read, plain overwrite, delete and marker is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    /// Self-marked.
    BackupTicket = 35,
    /// (S4.18 T5-2; SEAM-03 owner nv-stx5's number of 21 November 2026, 55 being RestoreAdmin on an open branch) One
    /// forwarded `metadata.import.admit` under a kernel-minted [`BackupPolicyGrant`] ([`MetadataScope::for_import_admit`]):
    /// the destination namespace's ImportRecord `0xB0` kind `0x08` rows (point get, insert-if-absent only), its
    /// NamespaceFence `0x0F` row (the scope's own exact point get), its Destination `0x0E` rows and BucketRecord `0x03`
    /// and BucketName `0x02` rows (point gets), its actor's Idempotency `0x0B` rows and outbox partition 0 as `emit`
    /// writes it; every other family, kind, range read, overwrite, compare-and-set, delete and marker is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Self-marked.
    ImportAdmit = 56,
    /// (S2.7 task 3; nv-stx5's SEAM-03 ruling of 14 November 2026, conditions 1-5) One forwarded
    /// `metadata.plugin_bindings.*` mutation under a kernel-minted [`BucketBindingGrant`]
    /// ([`MetadataScope::for_binding_admin`]): its one bucket's PluginBinding `0x80` rows and head row (point gets,
    /// range reads inside that bucket's prefix, writes and deletes), a point get of exactly that bucket's BucketRecord
    /// `0x03`, its own actor's Idempotency `0x0B` rows (get, insert-if-absent), outbox partition 0 (append only) and
    /// (S3.5 (b)) a point get of one DestinationGrant `0x44` row of its namespace (the create's output grant).
    /// Every other family, bucket, actor or partition, and any call past the deadline, is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]). 27, not 19: `LimitsAdmin` holds 19 and 23-26 are given out (BackupPolicyAdmin,
    /// TenantCreate, RoleBindingRead, RoleBindingAdmin), SEAM-03 owner nv-stx5's allocation of 14 November 2026; no
    /// purpose code is stored.
    BindingAdmin = 27,
    /// (S85; nv-stx5's SEAM-03 owner ruling of 19 November 2026, purpose 53) One plugin binding's private state call
    /// (SEAM-16 §3.12.4 `state_get` / `state_compare_exchange`), built from the broker session's verified binding
    /// ([`MetadataScope::for_binding_state`]; the worker never names a binding): self-marked, naming its bucket and
    /// binding. It reaches, in its own namespace only, that binding's BindingState `0x85` rows by point get and by a
    /// write that is insert-if-absent or a compare-and-set at a read revision (no range read, no delete, no plain put),
    /// and the binding's own PluginBinding `0x80` rows of its bucket by point get and bounded range read, for the
    /// Active check; every other family, binding, bucket or namespace, and any call past the deadline, is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). An in-process tag, not a wire value.
    BindingState = 53,
    /// (S4.19, WP-D3-19 task 3; SEAM-21 §3.8.2 two-step, number 41 allocated by nv-stx5) One forwarded BudgetGrant
    /// issue or accept under a kernel-minted [`BudgetGrantAdminGrant`] ([`MetadataScope::for_budget_grant_admin`]): an
    /// infrastructure scope of the grant's tenant that reaches its tenant's BudgetGrant `0x0A` rows (the grant's own
    /// namespace grant and the tenant envelope by exact key, insert-if-absent or compare-and-set at a read revision; the
    /// tenant's one prefix range, bounded), the infrastructure audit `0x12`/`0x13` partition 0 rows, and exact point
    /// gets of its tenant's LimitsConfig `0x09` document, TenantRecord `0x01` and its actor's Principal `0x04`; every
    /// delete, other family, key or domain is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked.
    BudgetGrantAdmin = 41,
    BucketAdmin = 10,
    /// (q143 PR 3; SEAM-03 owners nv-stx and nv-stx5, one purpose per mutator; 22, 27 and 33-35 are held by open PRs,
    /// so 36) One forwarded `metadata.bucket_integrity.get` or `.update` under a kernel-minted [`NamespaceProfileGrant`]
    /// of [`NamespaceAdminOp::BucketIntegrity`] ([`MetadataScope::for_bucket_integrity`]): its own namespace's
    /// BucketRecord `0x03` rows (point get, and a write only as a compare-and-set at the revision read), its own
    /// namespace's bucket PolicyStripes (put, never a namespace stripe), its actor's Idempotency `0x0B` rows, outbox
    /// partition 0, and the owner check's two exact administrative point gets; every delete, insert of a record, range
    /// read and other family is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked.
    BucketIntegrityAdmin = 36,
    Catalog = 3,
    /// (S1.18 cluster session issuer; nv-stx5's SEAM-03 ruling Q2 of 13 November 2026: a new purpose, never a widened
    /// `ClusterSessionRead`) One `internal.auz.account_lookup` dispatch's read-only lookup under a kernel-minted
    /// [`ClusterAccountLookupGrant`] ([`MetadataScope::for_cluster_account_lookup`]): exact-key point gets of the
    /// administrative ProductRealm `0x03` and PrincipalByLoginName `0x05` rows (system scope) and the Principal `0x04`
    /// and LocalCredential `0x25` rows (the principal's home) only; every range read, write, delete, marker, other family
    /// or namespace key is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Never cached.
    ClusterAccountLookup = 20,
    /// (P9 9b-1) The first-tenant bootstrap's system-scope administrative step: in 9b-1 it reads and writes only the
    /// ClusterBootstrap `0x2B` latch ([`crate::scope_gate`]). It has no tenant or namespace, and its product
    /// constructor arrives with 9b-2's kernel bootstrap context (nv-stx5's SEAM-03 ruling, Q1).
    ClusterBootstrap = 14,
    /// (S1.18 cluster session issuer; nv-stx5's SEAM-03 ruling Q3 of 13 November 2026) One `internal.auz.session_issue`
    /// dispatch's write under a kernel-minted [`ClusterSessionIssueGrant`]
    /// ([`MetadataScope::for_cluster_session_issue`]): point reads of the LocalCredential `0x25` and Principal `0x04`
    /// rows (CP-019 reads them for update) and insert-if-absent writes of the Session `0x28` and CredentialHashIndex
    /// `0x29` rows (system scope) only; every range read, overwrite, delete, marker, other family or namespace key is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked with the dispatch's CommitId.
    ClusterSessionIssue = 21,
    /// (S1.18 cluster session verifier, step 3; nv-stx5's SEAM-03 ruling of 13 November 2026, conditions 1-4) One
    /// `internal.auz.session_resolve` dispatch's read-only lookup under a kernel-minted [`ClusterSessionReadGrant`]
    /// ([`MetadataScope::for_cluster_session_read`]): exact-key point gets of the administrative CredentialHashIndex
    /// `0x29` (system scope, credential kind 1), Session `0x28` (system scope) and Principal `0x04` (any administrative
    /// scope) rows only; every range read, write, delete, other family, namespace or staging key is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    ClusterSessionRead = 18,
    /// (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026) One
    /// `internal.auz.session_revoke` dispatch's write under a kernel-minted [`ClusterSessionRevokeGrant`]
    /// ([`MetadataScope::for_cluster_session_revoke`]): a point get of the CredentialHashIndex `0x29` row, a point get
    /// (CP-019 takes it for update) of the Session `0x28` row, and a compare-and-set of that `0x28` row at the revision
    /// read (system scope) only; every insert, plain put, delete, range read, marker, `0x29` write, other family or
    /// namespace key is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked with the dispatch's
    /// CommitId, which the row never records (field 24 is the issue's identity): an undetermined revoke is settled by
    /// re-reading the row's state.
    ClusterSessionRevoke = 34,
    Export = 6,
    /// (S6.25 (F), ruling D2 = R1) The delivery step of one page under an [`OutboxScan`](Self::OutboxScan) grant
    /// ([`MetadataScope::for_feed_delivery`]): the scan's reads, the job rows and the feed's own cursor, written
    /// forward only by compare-and-set ([`crate::scope_gate`]).
    FeedDelivery = 13,
    /// (S4.7, WP-D3-07) CP-019's folder-security administration: the FolderSecurity `0x40` and SecurityDescriptor
    /// `0x41` reads and writes, the (b2) guard bump of the nearest explicit ancestor's `0x40` record or of
    /// `BucketPolicy(bucket)`, and the `NsPolicy` guard bump ([`MetadataScope::for_folder_security_admin`]).
    FolderSecurityAdmin = 16,
    GcPlanning = 8,
    /// (S6.23 MAJOR-B, H2 ruled (A); the SEAM-03 owner nv-stx5's yes of 18 November 2026, item 2) A returning storage
    /// node's HeldKeyMarker write before its rejoin ([`MetadataScope::for_held_key_marker`]): the narrow exemption of
    /// its membership fence. It admits ONLY puts of its own namespace's HeldKeyMarker `0x1D` rows: no read, range read,
    /// delete, marker or other family ([`crate::scope_gate`]). Its commit is self-marked (an upsert, re-run after a
    /// crash). CP-019's writer refuses a marker naming another node or another process instance.
    HeldKeyMarker = 39,
    /// (S4.7, WP-D3-07 task 2) CP-019's namespace SID-realm administration: the IdentityMapping `0x07` reads and
    /// writes and the `NsPolicy` guard bump ([`MetadataScope::for_identity_admin`]).
    IdentityAdmin = 15,
    /// (S5.8 slice 1, `GET S/ingress-groups/{ig}` and `.../frontend-config`; nv-stx5's SEAM-03 ruling of 15 November
    /// 2026, item 3) CP-023's read-only ingress-group read under a kernel-minted
    /// [`IngressGroupReadGrant`] ([`MetadataScope::for_ingress_groups`]): exact point gets of infrastructure
    /// IngressGroup `0x0B` rows only; every range read, write, delete, marker, other family or other domain is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    IngressGroups = 32,
    /// (S5.8 slice 2, `PUT S/ingress-groups/{ig}`; nv-stx5's SEAM-03 rulings (A), (C), (D) and the 0x04 guard, with
    /// nv-stx7's binding-lock ruling; 46 (SEAM-03 owner nv-stx5's ledger): 33-44 are held on main or by open branches
    /// on 19 November 2026, the ruling's 33 by #2873's NamespaceAuditSeal, and 45 by nv-stx6's JobRequestMint) CP-023's ingress-group write under a kernel-minted [`IngressGroupWriteGrant`]
    /// ([`MetadataScope::for_ingress_groups_write`]): a point get (for update) and a compare-and-put of infrastructure
    /// IngressGroup `0x0B` rows, and point gets of exactly two administrative rows, the grant principal's system-home
    /// Principal `0x04` and the System RoleBinding `0x06` row the evaluation decided on; never the audit families
    /// `0x20`-`0x22` (its T2 event goes under a second, `AdminAudit` scope joined to the same transaction,
    /// [`MetadataScope::for_admin_audit`], [`GuardedTxn::join_admin_audit`]). Every other family, key, range read,
    /// delete and marker is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Self-marked.
    IngressGroupsWrite = 46,
    /// (SEAM-06 §3.15.5 `PATCH S/time-policy`; SEAM-03 owner nv-stx5's ruling of 20 November 2026, condition 4; 54: 47-53
    /// are held by open branches on 20 November 2026; 54 confirmed by nv-stx5 the same day) CP-023's TimePolicy change under
    /// a kernel-minted [`TimePolicyWriteGrant`] ([`MetadataScope::for_time_policy_write`]), minted only on the storage
    /// path that has already decided `mgmt:system.time_policy.update`. It is the authority of CP-019's
    /// `time_state::update_time_policy` (a CP-019-internal raw-key transaction on infrastructure `0x0F` and the
    /// infrastructure audit stream, nv-stx's ruling (b) of 10 November 2026), which refuses every other purpose before any
    /// transaction. Through the scope gate it reaches nothing: every family, key, range read, write, delete and marker is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its key encoders name exactly two administrative rows (XO ruling
    /// M1): the grant principal's system-home `0x04` and the granting System `0x06`, which that transaction locks and
    /// re-checks ([`MetadataScope::time_policy_write`]).
    TimePolicyWrite = 54,
    /// (S2.7 task 3 slice 1; SEAM-03 owner nv-stx5's ruling of 14 November 2026) A tenant root's tenant installation
    /// create ([`MetadataScope::for_installation_admin`], from a kernel-minted `TenantInstallationGrant`): an
    /// Administrative scope of the grant's tenant that reaches only one TenantInstallation `0x07` row of that tenant
    /// (get, insert-if-absent), its own actor's AdminIdempotency `0x0B` rows (get, insert-if-absent), exact locked gets of
    /// the tenant's TenantRecord `0x01` and the actor's Principal `0x04` (read only), and the T2 administrative audit
    /// append's rows (as [`ScopePurpose::AdminAudit`]); the deadline is checked at every call. Every other family,
    /// tenant, actor or operation is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    InstallationAdmin = 22,
    /// (S3.9 slice 5; nv-stx5's SEAM-03 option (a) of 18 November 2026, purpose 43) One forwarded job request
    /// (`metadata.namespace_job.create`) under a kernel-minted [`NamespaceProfileGrant`]
    /// ([`MetadataScope::for_job_request_admin`]): its actor's Idempotency `0x0B` rows (point get, insert-if-absent),
    /// outbox partition 0 (events inserted, the head moved by compare-and-set) and exact point gets of its tenant's
    /// `0x01` and its actor's `0x04`. It is the only purpose that may append an outbox event of class `job.requested`
    /// (nv-stx7's condition 2); every delete, overwrite and other family is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]).
    JobRequestAdmin = 43,
    /// (S3.9 slice 5b B2; nv-stx5's SEAM-03 ruling of 18 November 2026, purpose 45; 44 is SystemInventoryRead) The mint
    /// of one `job.requested` job's source context, built only by [`MetadataScope::for_job_requested_mint`] from the
    /// requested feed's own page scope and the pins of the event that page revalidated ([`JobMintPins`]). Exact point gets
    /// only, every key pinned at construction: the event's OutboxEvent `0x70` row, its Job `0x82` row, the
    /// DestinationGrant `0x44` row the event names, its requester's Principal `0x04` and its tenant's TenantRecord `0x01`
    /// (the owner check's exact keys, as `LimitsAdmin`'s), and the Session `0x28` row of the requester's credential. Its
    /// one write is the mint's audit: an `audit.required` event inserted in outbox partition 0 (head moved by
    /// compare-and-set) and its dedupe marker, an Idempotency `0x0B` row inserted if absent under a key derived from the
    /// event ([`job_mint_marker_key`]). No range read, no delete, no other write, family or key: `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]). Its commit is self-marked.
    JobRequestedMint = 45,
    LbAdapter = 2,
    /// (WP-D3-19 task 2, S4.19 slice (b)) One forwarded tenant or namespace limits read or write under a kernel-minted
    /// [`LimitsAdminGrant`] ([`MetadataScope::for_limits_admin`]): an administrative scope of the grant's tenant that
    /// reaches the LimitsConfig `0x09` documents of that tenant and of the grant's namespace, plus, for a namespace
    /// write, the owner check's two exact rows (the tenant's TenantRecord `0x01` and the actor's Principal `0x04`);
    /// reads by point get and writes only by compare-and-set; every other family, key, scan, delete and marker is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked (the document records the CommitId).
    LimitsAdmin = 19,
    Management = 4,
    MeteringReconcile = 9,
    /// (B5-18 M1, design S1; SEAM-03 owner nv-stx5's and SEAM-14 owner nv-stx7's yes of 17 November 2026) The namespace
    /// T1 audit sealer's scope ([`MetadataScope::for_audit_seal`]), built only from a kernel-minted audit-seal context
    /// ([`OP_AUDIT_SEAL`]) and self-marked with its own CommitId. It reaches exactly the rows today's seal transaction
    /// touches, in its own namespace: OutboxEvent `0x70` range reads inside one partition, the `audit-sealer`
    /// OutboxConsumer `0x72` rows (get, and a compare-and-set forward at the revision this transaction read) and the T1
    /// AuditBatch `0x90` rows (a range read inside one `(T1, partition)` and insert-if-absent). Every other family
    /// (AuditStreamHead `0x91` included), every delete, overwrite, marker, unbounded or cross-partition range and
    /// unchecked operation is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    NamespaceAuditSeal = 33,
    /// (S4.21 `internal.auz.evaluate`; nv-stx5's SEAM-03 ruling of 14 November 2026, items 1-6; `RoleBindingRead`
    /// stays the admin `0x06` read) One evaluate dispatch's read-only namespace authorization read
    /// under a kernel-minted [`NamespaceAuthzReadGrant`] ([`MetadataScope::for_namespace_authz_read`]): its own
    /// namespace's NamespaceRoleBinding `0x43` rows (point get and one bounded range read), that namespace's NsPolicy
    /// stripe 0, and exact point gets of its subject's Principal `0x04` row under the scope's tenant or the system
    /// home; every write, delete, other family, other namespace, other principal or staging key is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Only storage's Authorization role builds it.
    NamespaceAuthzRead = 28,
    /// (KMS slice 2e (ii-a1); nv-stx5's SEAM-03 ruling of 13 November 2026) One forwarded NamespaceSecurityProfile
    /// update under a kernel-minted [`NamespaceProfileGrant`] ([`MetadataScope::for_namespace_profile`]): its own
    /// namespace's `0xC0` rows only, read by point get or range, written only insert-if-absent; every other family,
    /// overwrite and delete is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    NamespaceProfileAdmin = 17,
    ObjectIo = 1,
    /// (S4.20 P1b-2a; SEAM-03 owner nv-stx5's R1 of 19 November 2026) The product start's registration of ONE
    /// statically pinned outbox consumer in ONE namespace of the node's signed catalog assignment, under a kernel-minted
    /// [`OutboxConsumerRegisterGrant`] ([`MetadataScope::for_outbox_consumer_register`]): a point get of the scope's own
    /// consumer's OutboxConsumer `0x72` rows and an insert-if-absent of a fresh row of that consumer (`acked_order` 0);
    /// a plain put, a compare-and-set (an overwrite, a cursor advance), another consumer's row and every other family
    /// are `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Its commit is self-marked. 49 is nv-stx5's allocation; an
    /// in-process tag, not a wire value.
    OutboxConsumerRegister = 49,
    /// (S6.25 (F), SEAM-14 ruling of 9 November 2026, item 3) A storage instance's read-only scan of one idle
    /// namespace's outbox under its sealed grant ([`MetadataScope::for_outbox_scan`]): reads of the outbox events and
    /// the cursor rows only; every other family and every write is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    OutboxScan = 12,
    /// (S4.12b M3; SEAM-14 owner nv-stx7's ruling M1 of 16 November 2026) The
    /// maintenance scope of a kernel-minted scrub context (`OP_PARITY_SCRUB`, [`MetadataScope::for_maintenance`]): its
    /// own namespace's rows read by point get or range, and only RecordDirectory `0x22` and PublicationMarker `0x16`
    /// written (a repair's placement switch and its marker); every delete, other write and other domain is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]), and the reclaimer's retire, sweep, compaction and outbox trim refuse
    /// it outright.
    ParityScrub = 31,
    /// (S1.14 task 3) CP-019's principal-and-credential create ([`MetadataScope::for_principal_admin`]).
    PrincipalAdmin = 11,
    /// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's YES of 19 November 2026, C1-C6) One forwarded provider dispatch's READ of
    /// its own rows under a kernel-minted [`ProviderOwnedReadGrant`] ([`MetadataScope::for_provider_owned_read`]): a
    /// namespace scope (one tenant, one namespace) that point-gets and range-reads only the administrative families the
    /// storage's static table gives the dispatch's (provider, origin), under its tenant's header; a point get names its
    /// own namespace, and a range read lies under `header ‖ family ‖ lead`, the lead running through the family's
    /// `namespace_id`, which must be its own. Every write, delete, marker and other family is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`], C6). 50 is nv-stx5's allocation (the next free is 51); an in-process tag, not a wire value.
    ProviderOwnedRead = 50,
    /// (S4.20 P1b-1; SEAM-03 owner nv-stx5's ruling B1-B6 of 18 November 2026) One forwarded provider dispatch's write of
    /// its own rows under a kernel-minted [`ProviderOwnedRecordsGrant`] ([`MetadataScope::for_provider_owned_records`]):
    /// a namespace scope (one tenant, one namespace) that writes only the administrative families the storage's static
    /// table gives the provider, under its tenant's header and naming its own namespace, by insert-if-absent or
    /// compare-and-set only (a plain put, a delete and a range read are refused; no read of those families, B5), and
    /// moves only its own consumer's OutboxConsumer `0x72` cursors forward by compare-and-set, after a point get of the
    /// cursor and of the partition's OutboxPartitionHead `0x71`. Everything else is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]). Its commit is self-marked. 47 is nv-stx5's allocation (45 and 46 are
    /// held by other branches); an in-process tag, not a wire value.
    ProviderOwnedRecords = 47,
    Restore = 7,
    /// (S4.18 T4-1b; the SEAM-03/SEAM-24 owner nv-stx5's ruling R4 of 21 November 2026: the next free number of the
    /// ledger; 54 is the highest on main and every open branch on 21 November 2026, and the holes 24, 40, 43, 45, 47 and
    /// 49-53 are held by open branches, so 55) CP-019's restore create and abort transactions for one namespace
    /// ([`MetadataScope::for_restore_admin`] from a kernel-minted [`BackupPolicyGrant`]; the test constructor
    /// [`MetadataScope::for_test_restore_admin`]): its own namespace's BackupRecord `0xB0` rows of kinds `0x06`
    /// RestoreRecord and `0x0D` RestoreHead (point get, insert-if-absent or compare-and-set at the revision read) and
    /// of kinds `0x01`, `0x03` and `0x04` (point get only), its Destination `0x0E` rows (point get), its actor's
    /// Idempotency `0x0B` rows and outbox partition 0 as `emit` writes it; (S4.18 T4-3e, V7) and its own namespace's
    /// namespace-scope quota rows: the QuotaReservation `0x60` (point get, insert-if-absent or compare-and-set, delete,
    /// and the one range read [`ScopedRange::namespace_reservations`]) and the dimension `0x0004` shard 0
    /// UsageCounterShard `0x61` (point get, compare-and-set); every other family, kind, range read, plain overwrite,
    /// delete and marker is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Self-marked.
    RestoreAdmin = 55,
    /// (S4.3 PR-C slice C1; SEAM-03 owner nv-stx5's ruling R-S43C1 of 16 November 2026) A key-retirement census of one
    /// namespace under a kernel-minted [`RetireCensusGrant`] ([`MetadataScope::for_retire_census`]): read only, through
    /// a read snapshot ([`ReadSnapshot::scan_directory_census`], [`ReadSnapshot::scan_staging_leases`]), of its own
    /// namespace's RecordDirectory `0x22` rows (plain and in the ObjectGroup `0xE7` form), StagingLease `0x24` rows
    /// and SupersedingEnvelope `0x26` rows only (point get and range read); every write, delete, marker, other family
    /// or domain is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). 37 (XO, 17 November 2026): 30-36 are held on main or
    /// by open branches (30 AdminAuditSeal, 31 ParityScrub, 32 IngressGroups, 33 NamespaceAuditSeal, 34
    /// ClusterSessionRevoke, 35 BackupTicket, 36 BucketIntegrityAdmin); an in-process tag, not a wire value.
    RetireCensus = 37,
    /// (S4.3 slices (a)+(b); SEAM-03 owner nv-stx5's allocation, the XO's decided value 48) One key-rewrap step's admit
    /// and finish under a kernel-minted [`NamespaceProfileGrant`] of operation `KeyRewrap`
    /// ([`MetadataScope::for_key_rewrap_admin`]): the owner check's rows as `NamespaceProfileAdmin` reads them (its
    /// tenant's `0x01` and its actor's `0x04`, exact locked point gets), its own namespace's NamespaceRoleBinding `0x43`
    /// rows (point get and range read, never written), its actor's own Idempotency `0x0B` rows (point get,
    /// insert-if-absent, and the finish's compare-and-set at a read revision) and outbox partition 0 (the T1 audit
    /// row). Every other family, overwrite, delete and marker is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]); its
    /// commit is self-marked. It writes no record and no SupersedingEnvelope row.
    KeyRewrapAdmin = 48,
    /// (S4.7 slice 5; nv-stx5's SEAM-03 ruling of 14 November 2026, purpose 26) One forwarded NamespaceRoleBinding
    /// create or revoke under a kernel-minted [`NamespaceProfileGrant`] ([`MetadataScope::for_role_binding_admin`]):
    /// its own namespace's `0x43` rows (point get, range read, insert-if-absent, and a compare-and-set of exactly
    /// `Active` → `Revoked` at `generation + 1`), the namespace `NsPolicy` stripes, its actor's Idempotency `0x0B` rows,
    /// outbox partition 0, and exact point gets of its tenant's `0x01`, its actor's `0x04` and its subject's `0x04`;
    /// every delete, overwrite and other family is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    RoleBindingAdmin = 26,
    /// (S5.8 slice 1; nv-stx5's SEAM-03 ruling of 15 November 2026, item 4: the number reserved since 14 November, its
    /// gate rule added here) One dispatch's read-only System role-binding read under a kernel-minted
    /// [`RoleBindingReadGrant`] ([`MetadataScope::for_role_binding_read`]): administrative, System scope only. It reaches
    /// the System administrative RoleBinding `0x06` rows by exact point get and by one bounded, paged range read (never a
    /// tenant's `0x06`), and the exact Principal `0x04` row of its subject at the system home; every write, delete,
    /// marker, other family, other scope or staging key is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Which bindings
    /// are `Active` is the reader's question, not the gate's.
    RoleBindingRead = 25,
    /// (S4.19 T1 slice 3, `GET /v1/tenants/{tenant_id}/users[/{user_id}]`; SEAM-03 owner nv-stx5's yes of 18
    /// November 2026, purpose 42, C1-C5; 35-41 are allocated to other queued changes) One forwarded
    /// `metadata.tenant_users.get` / `.list` dispatch's read-only tenant inventory read under a kernel-minted
    /// [`TenantInventoryReadGrant`] ([`MetadataScope::for_tenant_inventory_read`]): an Administrative scope of the
    /// grant's tenant, no namespace, that reaches only its own tenant's TenantRecord `0x01` (exact point get) and the
    /// Principal `0x04` rows homed in that tenant (exact point gets, and one range read confined to the tenant-home
    /// `0x04` prefix). Never a put, delete, audit or T2 row, LocalCredential `0x25`, the `0x05` login index, a
    /// system-home principal or another tenant's row: every other family, op or key is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]). It writes nothing, so it is not self-marked.
    TenantInventoryRead = 42,
    /// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, item 2, with the SEAM-03 owner's approval: 38, free on
    /// main and every origin branch on 18 November 2026) One forwarded System super-admin grant under a kernel-minted
    /// [`SystemRoleBindingGrant`] ([`MetadataScope::for_system_role_binding_admin`]): administrative, System scope only,
    /// self-marked, naming its actor and the grant's subject. It reaches, under the System header only and each by its
    /// exact key: the actor's and the subject's system-home Principal `0x04` (point get), the System RoleBinding `0x06`
    /// rows (point get, the one bounded range read, insert-if-absent), the SystemFirstGrant `0x2C` marker (point get,
    /// insert-if-absent), its actor's AdminIdempotency `0x0B` rows (point get, insert-if-absent) and the system's T2
    /// append rows (`0x20` insert-if-absent, `0x21` compare-and-set, the `0x22` newest-batch range); every delete,
    /// overwrite, other family, other scope or tenant key is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    SystemRoleBindingAdmin = 38,
    /// (S4.19 T3; the XO's ruling (b) of 18 November 2026 with nv-stx5's SEAM-03 conditions C1-C6; 40, allocated by nv-stx5
    /// from the SEAM-03 purpose ledger on 18 November 2026: 35 is #2790's BackupTicket) One forwarded bucket ownership transfer under a kernel-minted
    /// [`NamespaceProfileGrant`] ([`MetadataScope::for_bucket_ownership_admin`]): its one bucket's BucketRecord `0x03`
    /// and BucketNameCatalog `0x02` entry (point get, and a compare-and-set that changes only `owner_principal`, plus the
    /// record's `bucket_policy_generation + 1`), that bucket's policy stripes, its target's principal mirror (point get),
    /// the namespace's `0x43` rows (read only), its actor's Idempotency `0x0B` rows, outbox partition 0, and exact point
    /// gets of its tenant's `0x01`, its actor's `0x04` and its target's `0x04`; every delete, insert, other bucket and
    /// other family is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    BucketOwnershipAdmin = 40,
    /// (S3.6 slice 1a, EN-D2-07; XO SEAM-03 ruling of 19 November 2026: 51, 47-50 held by open branches and #3138's 48,
    /// 52 reserved for slice 1b; the 14 November allocation of 24 named this purpose but was never coded) One forwarded
    /// `metadata.tenant.create` under a kernel-minted [`TenantCreateGrant`] ([`MetadataScope::for_tenant_create`]):
    /// administrative, the grant's NEW tenant as its tenant, self-marked, naming its actor and the tenant's root. It
    /// reaches, each by its exact key: the actor's system-home Principal `0x04` (point get) and the System RoleBinding
    /// `0x06` rows (point get, the one bounded range read) for the super-admin decision; the new tenant's TenantRecord
    /// `0x01` and its root's Principal `0x04` under that tenant's header and the system TenantNameIndex `0x02` (point get,
    /// insert-if-absent: CP-019's `insert_tenant`); its actor's AdminIdempotency `0x0B` rows under the System header
    /// (point get, insert-if-absent); and the system's T2 append rows (`0x20` insert-if-absent, `0x21` compare-and-set,
    /// the `0x22` newest-batch range). Every delete, overwrite, other family, other tenant or principal is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    TenantCreate = 51,
    /// (S3.6 slice 1b, EN-D2-07; 52 reserved for this slice by the XO's SEAM-03 ruling of 19 November 2026; 53 is
    /// nv-stx6's BindingState) One forwarded `metadata.tenant.namespace.create` under a kernel-minted
    /// [`NamespaceCreateGrant`] ([`MetadataScope::for_namespace_create`]): namespace domain, the grant's tenant (the
    /// route's path) and NEW namespace, self-marked, naming its actor. It reaches, each by its exact key: the actor's
    /// system-home Principal `0x04` (point get) and the System RoleBinding `0x06` rows (point get, the one bounded range
    /// read) for the super-admin decision; the tenant's TenantRecord `0x01` (point get: the tenant must exist and be
    /// Active); the tenant's NamespaceNameIndex `0x2E` row (point get, insert-if-absent; the name-index write runs under
    /// this purpose, so 54 stays unused); the infrastructure NamespaceOwnership `0x02` row of (tenant, namespace) (point
    /// get, insert-if-absent); the new namespace's NamespaceFence `0x0F`, NamespaceSecurityProfile `0xC0` version 1 and
    /// namespace PolicyStripe `0x05` rows (point get, insert-if-absent); its actor's AdminIdempotency `0x0B` rows under
    /// the System header (point get, insert-if-absent); and the system's T2 append rows (`0x20` insert-if-absent, `0x21`
    /// compare-and-set, the `0x22` newest-batch range). Every delete, overwrite, other family, other tenant, namespace or
    /// principal is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]).
    NamespaceCreate = 52,
    /// (S4.19 T1 slice 5, `GET /v1/tenants[/{tenant_id}]` for a system caller; SEAM-03 owner nv-stx5, purpose 44; 43 is
    /// held by nv-stx6) One forwarded `metadata.system_tenants.get` / `.list` dispatch's read-only SYSTEM tenant
    /// inventory read under a kernel-minted [`SystemInventoryReadGrant`] ([`MetadataScope::for_system_inventory_read`]):
    /// an Administrative scope of no tenant and no namespace that reaches only the System header's TenantNameIndex `0x02`
    /// rows (one range read confined to `01 20 00 02`) and TenantRecord `0x01` rows (exact point gets). Never a put,
    /// delete, audit or T2 row, a tenant-home Principal `0x04`, a `0x01` range read or any other family: every other
    /// family, op or key is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Who may read was decided before the
    /// transaction (the agent's System evaluate); it names no principal and writes nothing, so it is not self-marked.
    SystemInventoryRead = 44,
    /// (S4.32 S6r, the lost-rows census; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P1-P5) One
    /// protection census of one namespace under a kernel-minted [`ProtectionCensusGrant`]
    /// ([`MetadataScope::for_protection_census`]; never from a [`RetireCensusGrant`], P4): read only, through a read
    /// snapshot ([`ReadSnapshot::scan_directory_census`]), of its own namespace's RecordDirectory `0x22` rows (plain
    /// and in the ObjectGroup `0xE7` form), point get and range read; never StagingLease `0x24`, SupersedingEnvelope
    /// `0x26` or RecordOwner `0x2B`, never the census pin check, and every write, delete, marker, other family or domain
    /// is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). An in-process tag, not a wire value.
    ProtectionCensus = 57,
    /// (S4.32 S6r PR C, the lost-rows census's per-transition audit record; XO ruling option 1 of 22 November 2026; 58:
    /// 56 is held by an open branch, 57 is `ProtectionCensus`) The census owner's one audit write under a kernel-minted
    /// [`ProtectionAuditGrant`] ([`MetadataScope::for_protection_audit`]; never from a [`ProtectionCensusGrant`]): in
    /// its own namespace, exactly ONE OutboxEvent `0x70` insert into partition 0, which must be an `audit.required`
    /// event of kind `top.protection.rows_lost` by the system actor `storage`, plus partition 0's head as `emit` reads it
    /// and moves it by compare-and-set (once). Every other read, write, delete, range read, family, partition, second
    /// event and marker is `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Self-marked (its commit writes no `0x16`
    /// row). An in-process tag, not a wire value.
    ProtectionAudit = 58,
    /// (S4.10b2-1; SEAM-03 owner nv-stx's ruling of 22 November 2026, Q1: 59, since 58 is `ProtectionAudit` and 59 was
    /// free on main and every origin branch) One verified key-domain registration's record write under a kernel-minted
    /// [`NamespaceProfileGrant`] of operation `SecurityDomainRegister` only
    /// ([`MetadataScope::for_security_domain_registration`]): its own namespace's SecurityDomainRegistration `0xC3` rows
    /// by exact key (point get, insert-if-absent), and outbox partition 0 (OutboxEvent `0x70` insert-if-absent, its
    /// OutboxPartitionHead `0x71` get and compare-and-set) only after this transaction inserted a `0xC3` row: the
    /// record's T1 audit row. Every scan, delete, overwrite, marker, other family, partition or namespace is
    /// `MD_SCOPE_VIOLATION` ([`crate::scope_gate`]). Self-marked. An in-process tag, not a wire value.
    SecurityDomainRegistrationAdmin = 59,
    /// (S4.18 T4-3a; the SEAM-24/SEAM-03 owner nv-stx5's ruling Q2 of 22 November 2026, with nv-stx2's SEAM-03
    /// conditions: 60, the next free number on main and every open branch on 23 November 2026, 56 being held by an open
    /// branch) CP-019's staging transactions for ONE restore of one namespace ([`MetadataScope::for_restore_stage`] from a
    /// kernel-minted [`BackupPolicyGrant`]; the test constructor [`MetadataScope::for_test_restore_stage`]): that
    /// restore's own RestoreRecord `0xB0` kind `0x06` and its namespace's RestoreHead kind `0x0D` (point get and
    /// compare-and-set at the revision read), outbox partition 0 as `emit` writes it, and the NamespaceStaging `0x31`
    /// rows under that restore's own header `0x31 ‖ tenant ‖ namespace ‖ restore_id` only, through the gate's raw staged
    /// path ([`crate::scope_gate::ScopeGate::staged_write`], [`crate::scope_gate::ScopeGate::staged_range`]): insert,
    /// range read and delete; (S4.18 T4-3e, V7) and RestoreAdmin's own-namespace quota rows. Every other family, kind,
    /// restore, domain, plain overwrite and marker is `MD_SCOPE_VIOLATION`. Self-marked. `Restore` (7) is untouched. An
    /// in-process tag, not a wire value.
    RestoreStage = 60,
    /// (S4.10 P2 (a); SEAM-14 §3.4 "Administrative reset", the XO's rulings of 23 November 2026 and nv-stx7's SEAM-14
    /// conditions (a1)-(a3); 61, the next free number on main) CP-019's `credential_reset` issue and redeem
    /// transactions for ONE tenant principal ([`MetadataScope::for_test_credential_reset`]; the product constructor
    /// from a kernel-minted grant arrives with the routes, parts (b) and (c)): an Administrative scope of that
    /// principal's home tenant, naming the principal as its target. It reaches that principal's Principal `0x04` row
    /// (point get), its LocalCredential `0x25` rows (point get, the one range read of that principal's `0x25` prefix,
    /// insert-if-absent or compare-and-set at the revision read), the tenant's CredentialReset `0x27` rows (point get,
    /// insert-if-absent or compare-and-set) and System PrincipalByLoginName `0x05` rows (point get, insert-if-absent);
    /// every other family, principal, home, plain put, delete and marker is `MD_SCOPE_VIOLATION`
    /// ([`crate::scope_gate`]). Self-marked. An in-process tag, not a wire value. (S4.10 P2 (b), nv-stx7's condition
    /// M2) REDEEM ONLY: CP-019's `issue` refuses it, and its gate moves a reset only Outstanding -> Consumed by
    /// compare-and-set, never inserts one.
    CredentialReset = 61,
    /// (S4.10 P2 (b); granted by the XO, 24 November 2026; nv-stx7's condition M2) CP-019's credential-reset ISSUE for
    /// ONE tenant principal, from a kernel-minted [`CredentialResetIssueGrant`]
    /// ([`MetadataScope::for_credential_reset_issue`]): the target's reads as purpose 61's (its `0x04`, its `0x25`
    /// prefix, a `0x05` point get), the tenant's `0x27` rows (point get, an Outstanding row inserted or replaced by
    /// compare-and-set), the actor's system-home `0x04` and the System `0x06` rows read for the super-admin decision,
    /// its actor's AdminIdempotency `0x0B` and the System T2 append. No `0x25` or `0x05` write, no Consumed reset: a
    /// redeem never runs under it. Self-marked. An in-process tag, not a wire value.
    CredentialResetIssue = 62,
}

/// (S1.14 task 3, pilot allocation) The nv-stx operation CreatePrincipal: a principal of the context's tenant, its
/// mirror in the context's namespace and its first S3 credential. An nv-stx extension of the S3 surface, SEAM-07 §3.9
/// `S3OperationId::CreateTenantPrincipal` (55, the next ordinal; `POST /?x-nv-stx-principals`), served by nv-stx-lb to
/// the namespace owner only. Equal to the kernel's `op::CREATE_PRINCIPAL` (nv-stx-kernel's authority tests compare the
/// two). The SEAM-07 §3.9 row is owed in lane nv-stx's docs PR.
pub const OP_CREATE_PRINCIPAL: OperationCode = OperationCode(55);

/// SEAM-07 §3.9 `CreateBucket`, the operation a `BucketAdmin` scope may carry for a create.
pub const OP_CREATE_BUCKET: OperationCode = OperationCode(2);
/// SEAM-07 §3.9 `DeleteBucket`, the operation a `BucketAdmin` scope may carry for a delete.
pub const OP_DELETE_BUCKET: OperationCode = OperationCode(3);
/// SEAM-07 §3.9 `PutBucketPolicy` (WP-D0-17 PR-2), the operation a `BucketAdmin` scope may carry for a policy write.
pub const OP_PUT_BUCKET_POLICY: OperationCode = OperationCode(8);
/// SEAM-07 §3.9 `DeleteBucketPolicy` (WP-D0-17 PR-2).
pub const OP_DELETE_BUCKET_POLICY: OperationCode = OperationCode(13);
/// SEAM-07 §3.9 `PutBucketVersioning` (S4.6 slice 1): the operation a `BucketAdmin` scope carries for a versioning
/// write, which the versioning provider admits.
pub const OP_PUT_BUCKET_VERSIONING: OperationCode = OperationCode(7);
/// SEAM-07 §3.9 `PutObjectLockConfiguration` (40; S4.6 Object Lock slice 2): the operation a `BucketAdmin` scope
/// carries for a write of BucketRecord field 64, which the version-lifecycle provider admits and encodes. Equal to the
/// kernel's `op::PUT_OBJECT_LOCK_CONFIGURATION`.
pub const OP_PUT_OBJECT_LOCK_CONFIGURATION: OperationCode = OperationCode(40);
/// SEAM-07 §3.9 `GetObjectLockConfiguration` (41): the operation a `BucketAdmin` scope carries for the read of field 64
/// (no write).
pub const OP_GET_OBJECT_LOCK_CONFIGURATION: OperationCode = OperationCode(41);
/// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `CreateDestinationGrant` (56; `POST
/// /{bucket}?x-nv-stx-destination-grants`): the operation a `BucketAdmin` scope carries for a DestinationGrant `0x44`
/// create. Equal to the kernel's `op::CREATE_DESTINATION_GRANT`; the SEAM-07 §3.9 row is owed in lane nv-stx's docs PR.
pub const OP_CREATE_DESTINATION_GRANT: OperationCode = OperationCode(56);
/// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `RevokeDestinationGrant` (57; `DELETE
/// /{bucket}?x-nv-stx-destination-grant`): likewise, for its revoke.
pub const OP_REVOKE_DESTINATION_GRANT: OperationCode = OperationCode(57);
/// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `GetBucketLimits` (63; `GET /{bucket}?x-nv-stx-limits`): the
/// operation a `BucketAdmin` scope carries for a read of the bucket's BucketConfigDocument `0x0A`/`0x0100`. Equal to the
/// kernel's `op::GET_BUCKET_LIMITS`; the SEAM-07 §3.9 row is owed in lane nv-stx's docs PR.
pub const OP_GET_BUCKET_LIMITS: OperationCode = OperationCode(63);
/// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `PutBucketLimits` (64; `PUT /{bucket}?x-nv-stx-limits`): likewise,
/// for its write.
pub const OP_PUT_BUCKET_LIMITS: OperationCode = OperationCode(64);
/// (S4.7, WP-D3-07 task 2, pilot allocation; 58-62 are the writer-lock operations, 63-64 the bucket limits) SEAM-07
/// §3.9 `PutIdentityMapping` (65; `PUT /?x-nv-stx-identity-mapping`): an nv-stx extension of the S3 surface, served by
/// nv-stx-lb to the namespace owner only, the operation an `IdentityAdmin` scope carries for a mapping create or change.
/// Equal to the kernel's `op::PUT_IDENTITY_MAPPING`; the SEAM-07 §3.9 row is owed in the daily docs PR.
pub const OP_PUT_IDENTITY_MAPPING: OperationCode = OperationCode(65);
/// (S4.7) `GetIdentityMapping` (66; `GET /?x-nv-stx-identity-mapping`): likewise, one subject's mapping.
pub const OP_GET_IDENTITY_MAPPING: OperationCode = OperationCode(66);
/// (S4.7) `DeleteIdentityMapping` (67; `DELETE /?x-nv-stx-identity-mapping`): likewise, for its delete.
pub const OP_DELETE_IDENTITY_MAPPING: OperationCode = OperationCode(67);
/// (S4.7) `ListIdentityMappings` (68; `GET /?x-nv-stx-identity-mappings`): likewise, the namespace's subject rows.
pub const OP_LIST_IDENTITY_MAPPINGS: OperationCode = OperationCode(68);
/// The four identity-mapping operations an `IdentityAdmin` scope may carry.
pub const IDENTITY_ADMIN_OPS: [OperationCode; 4] = [
    OP_PUT_IDENTITY_MAPPING,
    OP_GET_IDENTITY_MAPPING,
    OP_DELETE_IDENTITY_MAPPING,
    OP_LIST_IDENTITY_MAPPINGS,
];
/// (S4.7, WP-D3-07, pilot allocation; 65-68 are the identity-mapping operations) SEAM-07 §3.9 `PutFolderSecurity`
/// (69; `PUT /{bucket}?x-nv-stx-folder-security=<prefix>`): an nv-stx extension of the S3 surface, served by nv-stx-lb
/// to the namespace owner only, the operation a `FolderSecurityAdmin` scope carries for a folder-security create or
/// replace. Equal to the kernel's `op::PUT_FOLDER_SECURITY`; the SEAM-07 §3.9 row is owed in the daily docs PR.
pub const OP_PUT_FOLDER_SECURITY: OperationCode = OperationCode(69);
/// (S4.7) `GetFolderSecurity` (70; `GET /{bucket}?x-nv-stx-folder-security=<prefix>`): likewise, one exact prefix's
/// record and descriptor.
pub const OP_GET_FOLDER_SECURITY: OperationCode = OperationCode(70);
/// (S4.7) `DeleteFolderSecurity` (71; `DELETE /{bucket}?x-nv-stx-folder-security=<prefix>`): likewise, for its delete.
pub const OP_DELETE_FOLDER_SECURITY: OperationCode = OperationCode(71);
/// (S4.12b M3, SEAM-14 owner nv-stx7's ruling of 16 November 2026, pilot allocation) `ParityScrub` (0x7F01): internal,
/// no `S3OperationId`; the operation of the kernel's storage-minted scrub context (`mint_scrub_context`). Equal to the
/// kernel's `op::PARITY_SCRUB`; the SEAM-07 §3.9 row is owed in the daily docs PR. A context of this operation opens
/// only the maintenance scope ([`MetadataScope::for_maintenance`]): [`MetadataScope::from_verified`] refuses it, so it
/// never publishes, deletes or reads as a request.
pub const OP_PARITY_SCRUB: OperationCode = OperationCode(0x7F01);
/// (B5-18 M1, SEAM-14 owner nv-stx7's yes of 17 November 2026, condition 2, pilot allocation) `AuditSeal` (0x7F02):
/// internal, no `S3OperationId`; the operation of the kernel's storage-minted namespace audit-seal context
/// (`mint_audit_seal_context`). Equal to the kernel's `op::AUDIT_SEAL`; the SEAM-07 §3.9 row is owed in the daily docs
/// PR. A context of this operation opens only [`ScopePurpose::NamespaceAuditSeal`] ([`MetadataScope::for_audit_seal`],
/// and [`MetadataScope::for_maintenance`] maps it there), and no other purpose opens for it (the gate checks the pair
/// both ways).
pub const OP_AUDIT_SEAL: OperationCode = OperationCode(0x7F02);
/// (S4.12b part (b), SEAM-14/SEAM-15 owner nv-stx7's yes of 17 November 2026, condition 1, pilot allocation; 0x7F02 is
/// held by #2873) `ScrubOpen` (0x7F03): internal, no `S3OperationId`; the operation of the kernel's storage-minted
/// scrub-open context (`mint_scrub_open_context`), under which the parity scrub opens one sealed stripe member to verify
/// it before repair. Equal to the kernel's `op::SCRUB_OPEN`; the SEAM-07 §3.9 row is owed in the daily docs PR. Like
/// [`OP_PARITY_SCRUB`] it opens only [`ScopePurpose::ParityScrub`] ([`MetadataScope::for_maintenance`]), which stays
/// read-only but for a repair's switch; [`MetadataScope::from_verified`] refuses it, and the gate pairs the purpose
/// with these two operations both ways.
pub const OP_SCRUB_OPEN: OperationCode = OperationCode(0x7F03);
/// (S4.3 slices (a)+(b); SEAM-14 owner nv-stx7's condition 3, pilot allocation; 0x7F01-0x7F03 are taken) `KeyRewrap`
/// (0x7F04): internal, no `S3OperationId`; the operation of the kernel's storage-minted rewrap context
/// (`mint_rewrap_context`), one per object version of a key-rewrap step. Equal to the kernel's `op::KEY_REWRAP`; its
/// row in the SEAM-07 internal-operation table is owed in the daily docs PR. Unlike the scrub operations it opens the request scope
/// ([`MetadataScope::from_verified`], `ObjectIo`): the step's SupersedingEnvelope `0x26` writes run under it, guarded as
/// every rewrap's are (object-io `write_superseding`).
pub const OP_KEY_REWRAP: OperationCode = OperationCode(0x7F04);
/// (S4.18 T5-1b; SEAM-14 owner nv-stx7's OK of 21 November 2026, SEAM-03 owner nv-stx's OK, C1-C6, pilot allocation;
/// 0x7F01-0x7F04 are taken) `ExportRead` (0x7F05): internal, no `S3OperationId`; the operation of the kernel's
/// storage-minted export-read context (`mint_export_read_context`), one per object a held namespace export reads through
/// the GET engine. Equal to the kernel's `op::EXPORT_READ`; its row in the SEAM-07 internal-operation table is owed in the
/// daily docs PR. It opens the request scope ([`MetadataScope::from_verified`], `ObjectIo`) and nothing else, and that
/// scope is read-only by enforcement ([`crate::scope_gate`]): only a read-only transaction opens under it, and every
/// mutation through one is `MD_SCOPE_VIOLATION`.
pub const OP_EXPORT_READ: OperationCode = OperationCode(0x7F05);
/// The three folder-security operations a `FolderSecurityAdmin` scope may carry.
pub const FOLDER_SECURITY_OPS: [OperationCode; 3] = [
    OP_PUT_FOLDER_SECURITY,
    OP_GET_FOLDER_SECURITY,
    OP_DELETE_FOLDER_SECURITY,
];

/// §3.3 `AuthorityKind`. The subset builds only `Kernel` scopes; the other kinds arrive with their purposes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    Kernel,
}

/// §3.7a `QueryBudget`: the §3.23 limits a scope's reads run under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryBudget {
    pub max_examined: u32,
    pub max_millis: u32,
}

/// §3.23 for an `ObjectIo` scope: a LIST page examines at most 10,000 keys or runs 200 ms.
pub const OBJECT_IO_BUDGET: QueryBudget = QueryBudget {
    max_examined: 10_000,
    max_millis: 200,
};

/// §3.3 `MetadataScope`, the §3.7a subset: a namespace-domain `ObjectIo` scope, or (0.32) a `BucketAdmin` scope for
/// CreateBucket and DeleteBucket ([`MetadataScope::for_bucket_admin`]). The fields are private: a scope is
/// built only from a kernel-minted `RequestContext` ([`MetadataScope::from_verified`]), never from a request field
/// (INV-MD-02). `capability` and `restore_id` are deferred (§3.7a). There is no `trace` field: CP-019 parents its spans
/// from the current `tracing` span, because the kernel → CP-019 hop is in-process (§3.7a 0.11; SEAM-18 §3.13).
///
/// (P9 9b-1) A `ClusterBootstrap` scope is the system-scope administrative variant §3.3 sketches: domain
/// `Administrative`, no tenant and no namespace. Every namespace key path refuses it with `MD_SCOPE_VIOLATION` (the
/// header is a fallible accessor, so nothing builds a key from a zero ID), and it carries its own reconcile identity
/// ([`MetadataScope::self_marked_commit`]): the latch it writes records that CommitId, so its commit needs no marker row.
#[derive(Clone, Debug)]
pub struct MetadataScope {
    domain: DomainClass,
    tenant: Option<TenantId>,
    namespace: Option<NamespaceId>,
    /// The context's principal; `None` only for a scope built from an outbox grant (S6.25 (F)), which names none.
    principal: Option<PrincipalContext>,
    /// (S6.25 (F)) A `FeedDelivery` scope's own consumer ID: the only cursor rows it may read or write.
    delivery_consumer: Option<String>,
    authority: AuthorityKind,
    purpose: ScopePurpose,
    policy_generation: PolicyGeneration,
    namespace_epoch: NamespaceEpoch,
    budget: QueryBudget,
    deadline: Deadline,
    /// The context's SEAM-07 §3.9 operation (`None` only for a `for_test` `ObjectIo` scope, which no context made).
    operation: Option<OperationCode>,
    /// (P9 9b-1) A `ClusterBootstrap` scope's CommitId, recorded in the row it writes (that row is its marker); `None`
    /// for every other scope.
    self_marked: Option<CommitId>,
    /// (KMS 2e (ii-a2)) A `NamespaceProfileAdmin` scope's actor: the only actor whose Idempotency `0x0B` rows it may
    /// read and insert (`None`: no `0x0B` row at all). (S2.7 task 3) Also a `BindingAdmin` scope's actor, with the same
    /// meaning. `None` for every other scope.
    profile_actor: Option<PrincipalId>,
    /// (S2.7 task 3) A `BindingAdmin` scope's one bucket, the grant's claim: the only bucket whose `0x80` and `0x03` rows
    /// it reaches. `None` for every other scope. (S85) Also a `BindingState` scope's bucket, the one whose `0x80` rows
    /// its Active check reads.
    binding_bucket: Option<BucketId>,
    /// (S4.7 slice 5) A `RoleBindingAdmin` create scope's subject: the one other Principal `0x04` row (under the
    /// scope's tenant) it may point-get. `None` for every other scope, and for a revoke.
    binding_subject: Option<PrincipalId>,
    /// (WP-D3-19 task 2) A `LimitsAdmin` scope's namespace target: `Some(n)` when the grant was for namespace `n`'s
    /// document (the scope may then also read its tenant's), `None` for the tenant's own and for every other scope.
    limits_namespace: Option<NamespaceId>,
    /// (S4.20 slice 1) An `LbAdapter` meter-append scope's producer: the only actor whose Idempotency `0x0B` rows it may
    /// read and insert. `None` for every other scope.
    meter_producer: Option<ProducerId>,
    /// (S3.9 slice 5b B2) A `JobRequestedMint` scope's pinned keys; `None` for every other scope. Boxed, so every other
    /// scope (and every future holding one) stays its size.
    job_mint: Option<Box<JobMintPins>>,
    /// (S4.19 T3) A `BudgetGrantAdmin` scope's grant: the namespace(s) and SEAM-21 `grant_kind` whose BudgetGrant
    /// `0x0A` rows it may write (beside its tenant's envelope). Exactly one namespace, except (S4.19 T3 multi-namespace
    /// user grant) a kind-0x02 issue scope of up to [`MAX_USER_GRANT_BATCH`] distinct namespaces of one user, each from
    /// its own kernel grant ([`MetadataScope::for_user_budget_grant_issue`]). `None` for every other scope.
    budget_grant: Option<(Vec<NamespaceId>, u8)>,
    /// (S4.19 T3 user grant) The user a scope acts on, from its kernel-minted grant: a `LimitsAdmin` TenantUser target
    /// (Administrative, no namespace) or a namespace target's install of the user's grant, or a `BudgetGrantAdmin` scope
    /// of `grant_kind` 0x02. `None` for every other scope.
    target_user: Option<PrincipalId>,
    /// The facts only one purpose carries: (S5.8 slice 2) an `IngressGroupsWrite` scope's evaluated facts, the two
    /// administrative rows it reaches and the values its transaction re-checks, and (S3.6 slice 2, the M2 re-check) a
    /// grant-built tenant-user `PrincipalAdmin` scope's System allow with the same meaning (each read only through its
    /// purpose-checked accessor, [`MetadataScope::ingress_write`] or [`MetadataScope::tenant_user_allow`], so one scope's
    /// facts never answer for the other's), with (S3.6 slices 3-4) an add-credential scope's one principal or a
    /// revoke-credential scope's one principal and credential beside that allow; (S85) a `BindingState` scope's binding, the broker session's verified
    /// binding, the only binding whose `0x85` and `0x80` rows it reaches; (S4.20 P1b-1) a `ProviderOwnedRecords` or
    /// `ProviderOwnedRead` scope's administrative families, the storage's static table row for the grant's provider,
    /// the only families it may reach (read only through the purpose-checked [`MetadataScope::owned_families`]);
    /// (SEAM-06 §3.15.5, XO ruling M1 of 20 November 2026) a `TimePolicyWrite` scope's evaluated facts, the two
    /// administrative rows CP-019's change transaction locks and the values it re-checks (read only through
    /// [`MetadataScope::time_policy_write`]); (S4.19 T3) a `BucketOwnershipAdmin` scope's bucket, the only BucketRecord
    /// `0x03`, BucketNameCatalog `0x02` entry and bucket policy stripes it may reach (read only through
    /// [`MetadataScope::ownership_bucket`]). `None` for every other scope (the S3 CreatePrincipal's included). One
    /// field, the families boxed, so the scope (held across many awaits) does not grow (clippy large_futures).
    facts: PurposeFacts,
}

/// [`MetadataScope`]'s per-purpose facts (one at most). Not `Copy`: the families variant holds a `Box`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PurposeFacts {
    None,
    IngressWrite(IngressWriteFacts),
    /// (S3.6 slice 3; SEAM-03 owner nv-stx's rulings Q1 and Q2' of 20 November 2026) A grant-built add-credential
    /// `PrincipalAdmin` scope: its System allow (as [`PurposeFacts::IngressWrite`]'s, for the M2 re-check) and its one
    /// existing principal ([`MetadataScope::tenant_user_credential_principal`]): the only principal whose mirror it
    /// point-reads, and the one the new credential names.
    TenantUserCredential(IngressWriteFacts, PrincipalId),
    /// (S3.6 slice 4; SEAM-03 owner nv-stx's ruling 14a Q1-Q2 of 20 November 2026) A grant-built revoke-credential
    /// `PrincipalAdmin` scope: its System allow (as [`PurposeFacts::IngressWrite`]'s, for the M2 re-check), its one
    /// principal and its one credential ([`MetadataScope::tenant_user_credential_revoke`]): the only `0x45`, `0x08`
    /// (the one that `0x45` names) and mirror it point-reads, and the one `0x08` (plus its unchanged R18 `0x45` re-put)
    /// it writes.
    TenantUserCredentialRevoke(IngressWriteFacts, PrincipalId, CredentialId),
    BindingState(BindingId),
    TimePolicyWrite(TimePolicyWriteFacts),
    ProviderOwnedRecords(Box<OwnedFamilies>),
    /// (S4.19 T3) A `BucketOwnershipAdmin` scope's one bucket ([`MetadataScope::ownership_bucket`]): the only
    /// BucketRecord `0x03`, BucketNameCatalog `0x02` entry and bucket policy stripes it may reach.
    BucketOwnership(BucketId),
    /// (S4.18 T4-3a) A `RestoreStage` scope's one restore ([`MetadataScope::stage_restore`]): the only RestoreRecord
    /// `0x06` and `0x31` header it reaches.
    RestoreStage(nv_stx_types::id::RestoreId),
}

/// (S3.9 slice 5b B2; nv-stx5's SEAM-03 ruling, purpose 45) What one `job.requested` mint may read, every key taken
/// from the event the requested feed's page revalidated (never a caller's choice): the event's own outbox key, the job
/// it backs (its ID is the request's CommitId), the requester and the requester's credential the event's binding
/// names, and the DestinationGrant it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobMintPins {
    /// The `job.requested` event's exact outbox key.
    pub event: OutboxEventKey,
    /// The job the event backs.
    pub job: nv_stx_types::id::JobId,
    /// The requester (the POST's verified principal), homed in the scope's tenant.
    pub principal: PrincipalId,
    /// The requester's credential: for a cluster session the session ID (its Session `0x28` row, system scope).
    pub session: CredentialId,
    /// The DestinationGrant the event's binding names.
    pub grant: nv_stx_types::id::DestinationGrantId,
}

/// (S3.9 slice 5b B2; nv-stx5's SEAM-03 ruling 2 of 19 November 2026) The key fingerprint of a mint's dedupe marker:
/// one marker per event, keyed by the event alone (its actor is the event's own ID), never by the outcome.
pub const JOB_MINT_FINGERPRINT: [u8; 8] = *b"jobmint1";
/// The `operation` prefix a mint's dedupe marker records; the outcome follows it ([`job_mint_operation`]).
pub const JOB_MINT_OPERATION: &str = "ext.job.requested_mint";

/// (S3.9 slice 5b B2) What a mint's dedupe marker records: the outcome the first attempt committed. A retry that finds
/// the marker answers this and writes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobMintRecorded {
    /// The context was minted.
    Minted,
    /// The mint was refused, for this SEAM-18 `ExtJobMintRefusal` code (never 0).
    Refused(u8),
}

/// The marker's `operation` for `outcome`: `ext.job.requested_mint.minted` or `ext.job.requested_mint.refused.<code>`.
#[must_use]
pub fn job_mint_operation(outcome: JobMintRecorded) -> String {
    match outcome {
        JobMintRecorded::Minted => format!("{JOB_MINT_OPERATION}.minted"),
        JobMintRecorded::Refused(code) => format!("{JOB_MINT_OPERATION}.refused.{code}"),
    }
}

/// The outcome a marker's `operation` records (`None`: not a mint marker's, or a refusal code of 0).
#[must_use]
pub fn job_mint_recorded(operation: &str) -> Option<JobMintRecorded> {
    let rest = operation
        .strip_prefix(JOB_MINT_OPERATION)?
        .strip_prefix('.')?;
    if rest == "minted" {
        return Some(JobMintRecorded::Minted);
    }
    let code: u8 = rest.strip_prefix("refused.")?.parse().ok()?;
    (code != 0).then_some(JobMintRecorded::Refused(code))
}

/// (S3.9 slice 5b B2; nv-stx5's rulings (3) and 2: insert-if-absent under one deterministic key derived from the event
/// alone, so a retried mint never writes a second audit record) The Idempotency `0x0B` key of `pins`' event's dedupe
/// marker: `(event_id, hex(JOB_MINT_FINGERPRINT))`.
#[must_use]
pub fn job_mint_marker_key(pins: &JobMintPins) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *pins.event.event.as_bytes(),
        idem_key: crate::records::idempotency::idem_key_of(&JOB_MINT_FINGERPRINT),
    }
}

/// (SEAM-06 §3.15.5, XO ruling M1 of 20 November 2026) What a `TimePolicyWrite` scope carries from its kernel-minted
/// grant: the same four facts as [`IngressWriteFacts`] (the principal, its state generation, the granting System
/// binding and that row's record revision). CP-019's `update_time_policy` locks exactly that principal's system-home
/// `0x04` and that `0x06` row in its one transaction and writes nothing unless both still stand as evaluated.
pub type TimePolicyWriteFacts = IngressWriteFacts;

/// (S5.8 slice 2; nv-stx5's 0x04 guard and nv-stx7's binding-lock ruling) What an `IngressGroupsWrite` scope carries from
/// its kernel-minted grant: the principal the System evaluation allowed, its state generation, and the System
/// RoleBinding `0x06` row (with its record revision) that granted. The write's transaction locks exactly that
/// principal's system-home `0x04` and that `0x06` row and writes nothing unless both still stand as evaluated.
/// (S3.6 slice 2) A grant-built tenant-user `PrincipalAdmin` scope carries the same facts of its own System allow
/// ([`MetadataScope::tenant_user_allow`]), re-checked the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngressWriteFacts {
    /// The principal allowed.
    pub principal: PrincipalId,
    /// Its state generation at the evaluation (never 0).
    pub principal_state_generation: u64,
    /// The System binding that granted.
    pub binding: RoleBindingId,
    /// That row's record revision as the evaluation read it (never 0).
    pub binding_revision: u64,
}

/// (S4.20 P1b-1) A `ProviderOwnedRecords` scope's administrative families ([`MetadataScope::owned_families`]).
#[derive(Clone, Debug, PartialEq, Eq)]
struct OwnedFamilies(Vec<u8>);

/// What a scope is built from, all taken from one `RequestContext`.
struct ScopeParts {
    tenant: TenantId,
    namespace: NamespaceId,
    principal: Option<PrincipalContext>,
    policy_generation: PolicyGeneration,
    namespace_epoch: NamespaceEpoch,
    deadline: Deadline,
}

/// The fields of a `MetadataScope::for_test` scope (`test-doubles` only).
#[cfg(feature = "test-doubles")]
#[derive(Clone, Debug)]
pub struct TestScopeParts {
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub principal: PrincipalContext,
    pub policy_generation: PolicyGeneration,
    pub namespace_epoch: NamespaceEpoch,
    pub deadline: Deadline,
    /// `None`: an `ObjectIo` scope with no operation (every test scope before 0.32). `Some(op)`: a `BucketAdmin` scope
    /// carrying `op` unchecked, so CP-019's tests can also forge a `BucketAdmin` scope with a wrong operation and
    /// prove its own refusal (a product scope checks the operation in [`MetadataScope::for_bucket_admin`]).
    pub bucket_admin: Option<OperationCode>,
}

/// (S3.6 slice 2-3, the M2 re-check) The System allow a tenant-user grant was minted from, as its scope carries it.
// SEAM-14 INV-AUZ-30: the allow's own facts, set by the kernel from the decision, never a request field
fn allow_of(grant: &TenantUserCreateGrant) -> IngressWriteFacts {
    IngressWriteFacts {
        principal: grant.actor(),
        principal_state_generation: grant.actor_state_generation(),
        binding: grant.binding(),
        binding_revision: grant.binding_revision(),
    }
}

impl MetadataScope {
    /// The scope of a kernel-minted request context (SEAM-02 §3.13). Every field comes from `ctx`: its namespace scope,
    /// principal, policy generation, namespace epoch (its fencing), deadline and operation.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for any purpose other than `ObjectIo` (`BucketAdmin` is built only by
    /// [`MetadataScope::for_bucket_admin`]; the other purposes are deferred, §3.7a), and for a scrub context
    /// ([`OP_PARITY_SCRUB`]) or a scrub-open context ([`OP_SCRUB_OPEN`]), each of which opens only the maintenance scope,
    /// or an audit-seal context ([`OP_AUDIT_SEAL`]), which opens only [`ScopePurpose::NamespaceAuditSeal`].
    pub fn from_verified(ctx: &RequestContext, purpose: ScopePurpose) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (SEAM-14 owner nv-stx7's condition 2, 16 November 2026) the scrub context is read-only by enforcement: it never
        // opens a request scope, so no publication, delete or write guard runs under it
        // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's condition 1) a scrub-open context opens no request scope either
        // SEAM-14 INV-AUZ-13: (B5-18 M1, nv-stx7's condition 3) an audit-seal context opens no other purpose
        if ctx.operation() == OP_PARITY_SCRUB
            || ctx.operation() == OP_SCRUB_OPEN
            || ctx.operation() == OP_AUDIT_SEAL
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        // SEAM-03 INV-MD-02: scope comes from the kernel-minted context only, never from a request field
        let mut scope = Self::from_parts(Self::parts_of(ctx), purpose)?;
        scope.operation = Some(ctx.operation());
        Ok(scope)
    }

    /// The `BucketAdmin` scope of a kernel-minted CreateBucket or DeleteBucket context (SEAM-03 §3.6.1, 0.32): every
    /// field from `ctx` exactly as [`MetadataScope::from_verified`] takes them, purpose `BucketAdmin`. The context may
    /// name no bucket (a CreateBucket context names none yet); the scope never needs one.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` unless `ctx.operation()` is SEAM-07 §3.9 `CreateBucket` ([`OP_CREATE_BUCKET`], 2) or
    /// `DeleteBucket` ([`OP_DELETE_BUCKET`], 3).
    pub fn for_bucket_admin(ctx: &RequestContext) -> Result<Self, MdError> {
        let op = ctx.operation();
        // SEAM-03 INV-MD-02: a BucketAdmin scope exists only for the bucket-admin operations of a kernel-minted
        // context (create, delete, the two policy writes, the versioning write, the two destination-grant writes and,
        // slice 1 of SEAM-21, the bucket-limits read and write, and S4.6 Object Lock slice 2, the Object Lock
        // configuration's write and read); any other operation's context never opens one
        if ![
            OP_CREATE_BUCKET,
            OP_DELETE_BUCKET,
            OP_PUT_BUCKET_POLICY,
            OP_DELETE_BUCKET_POLICY,
            OP_PUT_BUCKET_VERSIONING,
            OP_CREATE_DESTINATION_GRANT,
            OP_REVOKE_DESTINATION_GRANT,
            OP_GET_BUCKET_LIMITS,
            OP_PUT_BUCKET_LIMITS,
            OP_PUT_OBJECT_LOCK_CONFIGURATION,
            OP_GET_OBJECT_LOCK_CONFIGURATION,
        ]
        .contains(&op)
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::build(
            Self::parts_of(ctx),
            ScopePurpose::BucketAdmin,
            Some(op),
        ))
    }

    /// (S1.14 task 3) The `PrincipalAdmin` scope of a CreatePrincipal: every field from the kernel-minted `ctx`, as
    /// [`MetadataScope::for_bucket_admin`] takes them. The kernel mints such a context only after the namespace
    /// decision allowed the caller to administer the namespace (lb, owner-only).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` unless `ctx.operation()` is [`OP_CREATE_PRINCIPAL`].
    pub fn for_principal_admin(ctx: &RequestContext) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: a PrincipalAdmin scope exists only for the CreatePrincipal operation of a kernel-minted
        // context; any other operation's context never opens one
        if ctx.operation() != OP_CREATE_PRINCIPAL {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::build(
            Self::parts_of(ctx),
            ScopePurpose::PrincipalAdmin,
            Some(OP_CREATE_PRINCIPAL),
        ))
    }

    /// (S3.6 slice 2, `POST /v1/tenants/{tenant_id}/users`; SEAM-03 owner nv-stx's ruling Q1 option (b) of 20 November
    /// 2026: no new purpose, no family or key change) The `PrincipalAdmin` scope of a kernel-minted
    /// [`TenantUserCreateGrant`] (consumed: one grant, one scope), the scope [`MetadataScope::for_principal_admin`]
    /// gives the S3 CreatePrincipal, built from the grant alone: its tenant and namespace, operation
    /// [`OP_CREATE_PRINCIPAL`], its actor (the System evaluation's allowed principal) as the one actor whose
    /// Idempotency `0x0B` rows it reaches, its CommitId as its reconcile identity (self-marked: the `0x0B` record
    /// records it), its deadline, and no principal context (the actor is the grant's). The namespace epoch and policy
    /// generation are the floors, read by nothing under this purpose. Which tenant the namespace belongs to is not
    /// decided here: CP-019 point-reads the namespace's own NamespaceFence `0x0F` row (the one read
    /// [`crate::scope_gate`] admits for it) in the write's transaction and refuses, concealed, a namespace that is not
    /// the grant's tenant's or not Active. It also carries the allow's facts ([`MetadataScope::tenant_user_allow`]): the
    /// actor's system-home `0x04` and the deciding System `0x06` are the two administrative rows it reaches, each by
    /// its exact point get, and CP-019 writes nothing unless both still stand as decided.
    ///
    /// # Errors
    /// (S3.6 slice 3; SEAM-03 owner nv-stx's ruling Q1) `MD_SCOPE_VIOLATION` for a grant minted for another op (an
    /// add-credential grant, [`TenantUserGrantOp::AddS3Credential`]): it is consumed and no scope exists.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_tenant_user_create(grant: TenantUserCreateGrant) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx's Q1) the op variant is checked at consumption: never an add-credential grant
        if grant.op() != TenantUserGrantOp::CreateUser {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::tenant_user_create(
            NamespaceScope {
                tenant: grant.tenant(),
                namespace: grant.namespace(),
            },
            allow_of(&grant),
            grant.commit(),
            grant.deadline(),
        ))
    }

    /// (S3.6 slice 3, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`; SEAM-03 owner nv-stx's rulings Q1
    /// and Q2' of 20 November 2026: no new purpose, family or key change) The `PrincipalAdmin` scope of a kernel-minted
    /// add-credential [`TenantUserCreateGrant`] (consumed: one grant, one scope): everything
    /// [`MetadataScope::for_tenant_user_create`] builds from its grant (tenant, namespace, operation
    /// [`OP_CREATE_PRINCIPAL`], the actor as its one `0x0B` actor, self-marked with the CommitId, the deadline, the
    /// allow's facts for the M2 re-check), plus the grant's existing principal
    /// ([`MetadataScope::tenant_user_credential_principal`]). Under it [`crate::scope_gate`] admits, in the namespace
    /// domain, exactly ONE more read than its own fence, the point get of that principal's mirror (PolicyStripe `0x05`
    /// `scope_kind` `0x03`, stripe 0), and of the credential families only point gets and insert-if-absent puts: no
    /// `0x08` range read, no other principal's mirror or stripe, no mirror write.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another op (a create-user grant): it is consumed and no scope exists.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_tenant_user_s3_credential_create(
        grant: TenantUserCreateGrant,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx's Q1) the op variant is checked at consumption: never a create-user grant
        let TenantUserGrantOp::AddS3Credential { user } = grant.op() else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let mut s = Self::tenant_user_create(
            NamespaceScope {
                tenant: grant.tenant(),
                namespace: grant.namespace(),
            },
            allow_of(&grant),
            grant.commit(),
            grant.deadline(),
        );
        s.facts = PurposeFacts::TenantUserCredential(allow_of(&grant), user);
        Ok(s)
    }

    /// (S3.6 slice 3) A test add-credential `PrincipalAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_tenant_user_s3_credential_create`] builds one: `allow.principal` is its actor, `user` its one
    /// credential principal. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_tenant_user_s3_credential_create(
        scope: NamespaceScope,
        allow: IngressWriteFacts,
        user: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::tenant_user_create(scope, allow, commit, deadline);
        s.facts = PurposeFacts::TenantUserCredential(allow, user);
        s
    }

    /// (S3.6 slice 3) A grant-built add-credential `PrincipalAdmin` scope's existing principal: the one mirror it
    /// reads and the one principal the new credential names. `None` for every other scope (the user create's and the
    /// S3 CreatePrincipal's included).
    pub fn tenant_user_credential_principal(&self) -> Option<PrincipalId> {
        match &self.facts {
            PurposeFacts::TenantUserCredential(_, user)
                if self.purpose == ScopePurpose::PrincipalAdmin =>
            {
                Some(*user)
            }
            _ => None,
        }
    }

    /// (S3.6 slice 4, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`; SEAM-03
    /// owner nv-stx's rulings 14a Q1-Q3 of 20 November 2026: no new purpose, family or key change) The `PrincipalAdmin`
    /// scope of a kernel-minted revoke-credential [`TenantUserCreateGrant`] (consumed: one grant, one scope): everything
    /// [`MetadataScope::for_tenant_user_create`] builds from its grant (tenant, namespace, operation
    /// [`OP_CREATE_PRINCIPAL`], the actor as its one `0x0B` actor, self-marked with the CommitId, the deadline, the
    /// allow's facts for the M2 re-check), plus the grant's principal and credential
    /// ([`MetadataScope::tenant_user_credential_revoke`]). Under it [`crate::scope_gate`] admits, in the namespace
    /// domain, exactly three point reads besides its own fence: the credential's `0x45`, the `0x08` at the access key ID
    /// that `0x45` named, and the principal's mirror (PolicyStripe `0x05` `scope_kind` `0x03`, stripe 0); and exactly
    /// one compare-and-set of that `0x08` plus (nv-stx's 14d A1, SEAM-03 §3.6.11 R18) one compare-and-set re-put of that
    /// `0x45` with its body unchanged (plus its audit row's outbox head and event). No range read, no other credential,
    /// principal, stripe or family, no insert, no delete, never a changed `0x45` body or a mirror write.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another op (a create-user or add-credential grant): it is consumed
    /// and no scope exists.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_tenant_user_s3_credential_revoke(
        grant: TenantUserCreateGrant,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx's 14a Q1) the op variant is checked at consumption: a revoke grant only
        let TenantUserGrantOp::RevokeS3Credential { user, credential } = grant.op() else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let mut s = Self::tenant_user_create(
            NamespaceScope {
                tenant: grant.tenant(),
                namespace: grant.namespace(),
            },
            allow_of(&grant),
            grant.commit(),
            grant.deadline(),
        );
        s.facts = PurposeFacts::TenantUserCredentialRevoke(allow_of(&grant), user, credential);
        Ok(s)
    }

    /// (S3.6 slice 4) A test revoke-credential `PrincipalAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_tenant_user_s3_credential_revoke`] builds one: `allow.principal` is its actor, `user` and
    /// `credential` its one revoke target. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_tenant_user_s3_credential_revoke(
        scope: NamespaceScope,
        allow: IngressWriteFacts,
        user: PrincipalId,
        credential: CredentialId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::tenant_user_create(scope, allow, commit, deadline);
        s.facts = PurposeFacts::TenantUserCredentialRevoke(allow, user, credential);
        s
    }

    /// (S3.6 slice 4) A grant-built revoke-credential `PrincipalAdmin` scope's principal and credential: the one
    /// `0x45`, mirror and (through that `0x45`) `0x08` it reads, and the one `0x08` (plus its unchanged R18 `0x45`
    /// re-put) it writes. `None` for every other scope (the user create's, the add-credential's and the S3
    /// CreatePrincipal's included).
    pub fn tenant_user_credential_revoke(&self) -> Option<(PrincipalId, CredentialId)> {
        match &self.facts {
            PurposeFacts::TenantUserCredentialRevoke(_, user, credential)
                if self.purpose == ScopePurpose::PrincipalAdmin =>
            {
                Some((*user, *credential))
            }
            _ => None,
        }
    }

    /// (S3.6 slice 2) A test `PrincipalAdmin` scope that no kernel minted, as [`MetadataScope::for_tenant_user_create`]
    /// builds one: `allow.principal` is its actor. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_tenant_user_create(
        scope: NamespaceScope,
        allow: IngressWriteFacts,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::tenant_user_create(scope, allow, commit, deadline)
    }

    fn tenant_user_create(
        scope: NamespaceScope,
        allow: IngressWriteFacts,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant: scope.tenant,
                namespace: scope.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::PrincipalAdmin,
            Some(OP_CREATE_PRINCIPAL),
        );
        s.self_marked = Some(commit);
        s.profile_actor = Some(allow.principal);
        s.facts = PurposeFacts::IngressWrite(allow);
        s
    }

    /// (S3.6 slice 2, the M2 re-check) A grant-built tenant-user `PrincipalAdmin` scope's System allow: the actor, its
    /// state generation, the deciding System binding and that row's record revision. `None` for every other scope (the
    /// S3 CreatePrincipal's included).
    pub fn tenant_user_allow(&self) -> Option<&IngressWriteFacts> {
        match &self.facts {
            PurposeFacts::IngressWrite(f)
            | PurposeFacts::TenantUserCredential(f, _)
            | PurposeFacts::TenantUserCredentialRevoke(f, _, _)
                if self.purpose == ScopePurpose::PrincipalAdmin =>
            {
                Some(f)
            }
            _ => None,
        }
    }

    /// (S4.7, WP-D3-07 task 2) The `IdentityAdmin` scope of an identity-mapping operation: every field from the
    /// kernel-minted `ctx`, as [`MetadataScope::for_principal_admin`] takes them. The kernel mints such a context only
    /// after the namespace decision allowed the caller to administer the namespace (lb, owner-only; interim: owner;
    /// `namespace.security-admin` replaces it when namespace role bindings land).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` unless `ctx.operation()` is one of [`IDENTITY_ADMIN_OPS`].
    pub fn for_identity_admin(ctx: &RequestContext) -> Result<Self, MdError> {
        let op = ctx.operation();
        // SEAM-03 INV-MD-02: an IdentityAdmin scope exists only for the four identity-mapping operations of a
        // kernel-minted context; any other operation's context never opens one
        if !IDENTITY_ADMIN_OPS.contains(&op) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::build(
            Self::parts_of(ctx),
            ScopePurpose::IdentityAdmin,
            Some(op),
        ))
    }

    /// (S4.7, WP-D3-07) The `FolderSecurityAdmin` scope of a folder-security operation: every field from the
    /// kernel-minted `ctx`, as [`MetadataScope::for_identity_admin`] takes them. The kernel mints such a context only
    /// after the namespace decision allowed the caller to administer the namespace (lb, owner-only; interim: owner;
    /// `namespace.security-admin` replaces it when namespace role bindings land). The bucket and the exact prefix are
    /// the request's, resolved by CP-019 inside this scope's namespace only.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` unless `ctx.operation()` is one of [`FOLDER_SECURITY_OPS`].
    pub fn for_folder_security_admin(ctx: &RequestContext) -> Result<Self, MdError> {
        let op = ctx.operation();
        // SEAM-03 INV-MD-02: a FolderSecurityAdmin scope exists only for the three folder-security operations of a
        // kernel-minted context; any other operation's context never opens one
        if !FOLDER_SECURITY_OPS.contains(&op) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::build(
            Self::parts_of(ctx),
            ScopePurpose::FolderSecurityAdmin,
            Some(op),
        ))
    }

    /// (WP-D0-13 task 6, basic CP-017) The `GcPlanning` scope of the reclamation that follows a committed overwrite or
    /// DELETE: every field from that request's kernel-minted `ctx`, exactly as [`MetadataScope::from_verified`] takes
    /// them, except the deadline, which is `deadline` (the reclamation runs after a delay, past the request's own). It
    /// never widens the request's namespace, principal or generations, so it reaches only records the request could.
    /// (S4.12b M3) A scrub context's (`OP_PARITY_SCRUB`) is the restricted [`ScopePurpose::ParityScrub`] instead.
    /// (B5-18 M1) An audit-seal context's (`OP_AUDIT_SEAL`) is the restricted [`ScopePurpose::NamespaceAuditSeal`],
    /// with no CommitId, so it commits no write ([`MetadataScope::for_audit_seal`] is the sealer's constructor).
    pub fn for_maintenance(ctx: &RequestContext, deadline: Deadline) -> Self {
        // SEAM-03 INV-MD-02: scope comes from the kernel-minted context only; only the deadline is the maintainer's
        let mut parts = Self::parts_of(ctx);
        parts.deadline = deadline;
        // SEAM-03 INV-MD-02: (SEAM-14 owner nv-stx7's rulings M1 and L2, 16 November 2026) the scrub context is told
        // apart by its operation alone; that is sound because only the kernel's `mint_scrub_context` mints a context
        // of `OP_PARITY_SCRUB` (every other kernel mint refuses it, L2), so no request context reaches this purpose
        // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's condition 1) a scrub-open context, minted only by
        // `mint_scrub_open_context`, opens ParityScrub too and nothing else
        // SEAM-14 INV-AUZ-13: (B5-18 M1, nv-stx7's condition 3) likewise an audit-seal context, minted only by
        // `mint_audit_seal_context`, opens only its own restricted purpose here, never GcPlanning
        let purpose = match ctx.operation() {
            OP_PARITY_SCRUB | OP_SCRUB_OPEN => ScopePurpose::ParityScrub,
            OP_AUDIT_SEAL => ScopePurpose::NamespaceAuditSeal,
            _ => ScopePurpose::GcPlanning,
        };
        Self::build(parts, purpose, Some(ctx.operation()))
    }

    /// (B5-18 M1, design S1; SEAM-03 owner nv-stx5's and SEAM-14 owner nv-stx7's yes of 17 November 2026) The
    /// [`ScopePurpose::NamespaceAuditSeal`] scope of one seal transaction: every field from the kernel-minted audit-seal
    /// context `ctx` (its namespace, the storage instance's own service principal, policy generation and epoch), the
    /// earlier of `deadline` and the context's, and `commit` its reconcile identity (self-marked: no PublicationMarker,
    /// so no bucket is named). The store admits under it only the sealer's own rows ([`crate::scope_gate`]).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` unless `ctx.operation()` is [`OP_AUDIT_SEAL`]: no other context opens this purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's audit-seal context), never from a request field
    pub fn for_audit_seal(
        ctx: &RequestContext,
        commit: CommitId,
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        // SEAM-14 INV-AUZ-13: (nv-stx7's condition 3) NamespaceAuditSeal opens only for an audit-seal context
        if ctx.operation() != OP_AUDIT_SEAL {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut parts = Self::parts_of(ctx);
        parts.deadline = deadline.earliest(ctx.deadline());
        let mut scope = Self::build(parts, ScopePurpose::NamespaceAuditSeal, Some(OP_AUDIT_SEAL));
        scope.self_marked = Some(commit);
        Ok(scope)
    }

    /// (B5-18 M1) A test scope of `purpose` carrying `operation`, self-marked with `commit`, in `tenant`'s `namespace`:
    /// the gate's tests pair `NamespaceAuditSeal` with another operation and another purpose with [`OP_AUDIT_SEAL`],
    /// which no product constructor builds; CP-019's tests (`test-doubles`) build the sealer's scope with it to prove
    /// the value-ownership check of its decode site. Never a product path and never evidence of authority.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_paired(
        purpose: ScopePurpose,
        operation: Option<OperationCode>,
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            purpose,
            operation,
        );
        s.self_marked = Some(commit);
        s
    }

    /// (S6.23 MAJOR-B, H2 ruled (A); nv-stx5's yes of 18 November 2026, item 2) The `HeldKeyMarker` scope of a
    /// returning node's marker write before its rejoin: every field from the kernel-minted context of one of its held
    /// carriers in that namespace (as [`MetadataScope::for_maintenance`] takes them, so it never widens the namespace),
    /// self-marked with `commit` (storage-minted per transaction: a marker write is an upsert, re-run after a crash, so
    /// an undetermined commit is settled by writing again). The store admits under it ONLY puts of the namespace's own
    /// HeldKeyMarker `0x1D` rows ([`crate::scope_gate`]); CP-019's writer refuses a marker naming another node or
    /// process instance. The deadline is `deadline` (as [`MetadataScope::for_maintenance`]'s): the carrier's context
    /// was minted by an earlier pass, and its own deadline may have run out before the write (pilot review HIGH-2).
    // SEAM-03 INV-MD-02: scope comes from the kernel-minted context only; the purpose narrows it, never widens it
    pub fn for_held_key_marker(ctx: &RequestContext, deadline: Deadline, commit: CommitId) -> Self {
        let mut parts = Self::parts_of(ctx);
        parts.deadline = deadline;
        Self {
            self_marked: Some(commit),
            ..Self::build(parts, ScopePurpose::HeldKeyMarker, Some(ctx.operation()))
        }
    }

    /// (S6.23 MAJOR-B, pilot review HIGH-1) The scope of a returning node's clean-up of its own HeldKeyMarker rows for
    /// held keys that resolved with no write of their own (found current or superseded, or settled), after its rejoin
    /// (unfenced): [`MetadataScope::for_maintenance`]'s scope of the carrier's kernel-minted context with `deadline`,
    /// self-marked with `commit` (storage-minted per transaction: the clean-up only deletes, so an undetermined commit
    /// is settled by running it again). It is not the `HeldKeyMarker` scope, which stays put-only.
    // SEAM-03 INV-MD-02: scope comes from the kernel-minted context only; only the deadline is the maintainer's
    pub fn for_held_key_marker_clear(
        ctx: &RequestContext,
        deadline: Deadline,
        commit: CommitId,
    ) -> Self {
        Self {
            self_marked: Some(commit),
            ..Self::for_maintenance(ctx, deadline)
        }
    }

    /// (S6.23 MAJOR-B) A test `HeldKeyMarker` scope that no kernel minted, every field from `p`, self-marked with
    /// `commit`, as [`MetadataScope::for_held_key_marker`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(feature = "test-doubles")]
    pub fn for_test_held_key_marker(p: TestScopeParts, commit: CommitId) -> Self {
        Self {
            self_marked: Some(commit),
            ..Self::build(
                ScopeParts {
                    tenant: p.tenant,
                    namespace: p.namespace,
                    principal: Some(p.principal),
                    policy_generation: p.policy_generation,
                    namespace_epoch: p.namespace_epoch,
                    deadline: p.deadline,
                },
                ScopePurpose::HeldKeyMarker,
                None,
            )
        }
    }

    /// (S4.12b part (b)) A test scope of `purpose` carrying `operation`, in `tenant`'s `namespace`: the gate's tests pair
    /// `ParityScrub` with each operation and each scrub operation with another purpose, which no product constructor
    /// builds. Never a product path and never evidence of authority.
    #[cfg(test)]
    pub(crate) fn for_test_operation(
        purpose: ScopePurpose,
        operation: Option<OperationCode>,
        tenant: TenantId,
        namespace: NamespaceId,
        deadline: Deadline,
    ) -> Self {
        Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            purpose,
            operation,
        )
    }

    /// (S4.18 T5-1b) This test scope reshaped to `domain`, `tenant` and `namespace`: the gate's tests give an
    /// [`OP_EXPORT_READ`] scope a namespace-free or administrative shape, which no product constructor builds. Never a
    /// product path and never evidence of authority.
    #[cfg(test)]
    pub(crate) fn with_test_shape(
        mut self,
        domain: DomainClass,
        tenant: Option<TenantId>,
        namespace: Option<NamespaceId>,
    ) -> Self {
        self.domain = domain;
        self.tenant = tenant;
        self.namespace = namespace;
        self
    }

    /// S6.28 L1: whether `other` names the same authority as this scope (domain, tenant, namespace, principal, purpose,
    /// operation, generations and epoch: everything but the deadline and the budget), so the publications of both
    /// may share one transaction under this scope (INV-MD-04: one scope per transaction).
    #[must_use]
    pub fn same_authority(&self, other: &Self) -> bool {
        self.domain == other.domain
            && self.tenant == other.tenant
            && self.namespace == other.namespace
            && self.principal == other.principal
            && self.delivery_consumer == other.delivery_consumer
            && self.authority == other.authority
            && self.purpose == other.purpose
            && self.policy_generation == other.policy_generation
            && self.namespace_epoch == other.namespace_epoch
            && self.operation == other.operation
            && self.self_marked == other.self_marked
            && self.job_mint == other.job_mint
            // (S3.6 slices 3-4) a credential scope's one principal or revoke target is part of its authority (in facts)
            && self.facts == other.facts
    }

    /// (S6.25 (F), SEAM-14 ruling item 3) The `OutboxScan` scope of a kernel-minted [`OutboxScanGrant`]: the grant's
    /// tenant, namespace, epoch and policy generation, no principal (an event carries its own), the earlier of
    /// `deadline` and the grant's. The store admits under it reads of the namespace's outbox events and cursor rows
    /// only ([`crate::scope_gate`]); every other family and every write is `MD_SCOPE_VIOLATION` (INV-MD-02).
    // SEAM-03 INV-MD-02: scope comes from the kernel-minted grant only; SEAM-14: never a principal's authority
    pub fn for_outbox_scan(grant: &OutboxScanGrant, deadline: Deadline) -> Self {
        Self::build(
            Self::parts_of_grant(grant, deadline),
            ScopePurpose::OutboxScan,
            None,
        )
    }

    /// (S6.25 (F), ruling D2 = R1, condition 1) The `FeedDelivery` scope of ONE page: built only from the
    /// [`OutboxScanPass`] the kernel's revalidation of the grant answered for that page, which it consumes, so each
    /// page's delivery scope follows that page's own revalidation. `consumer` is the feed's own consumer ID, the only
    /// cursor rows it reaches. The store admits under it exactly the ruled set ([`crate::scope_gate`]).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when `consumer` is not a valid consumer ID (1..=64 printable ASCII bytes).
    // SEAM-03 INV-MD-02: scope comes from the kernel's per-page pass only; SEAM-14 (S6.25 (F) condition 1)
    pub fn for_feed_delivery(
        pass: OutboxScanPass<'_>,
        consumer: &str,
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        if !outbox::consumer_id_ok(consumer) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut s = Self::build(
            Self::parts_of_grant(pass.grant(), deadline),
            ScopePurpose::FeedDelivery,
            None,
        );
        s.delivery_consumer = Some(consumer.to_owned());
        Ok(s)
    }

    /// The fields a grant-built scope takes from the grant: no principal.
    fn parts_of_grant(grant: &OutboxScanGrant, deadline: Deadline) -> ScopeParts {
        ScopeParts {
            tenant: grant.tenant(),
            namespace: grant.namespace(),
            principal: None,
            policy_generation: grant.policy_generation(),
            namespace_epoch: grant.namespace_epoch(),
            deadline: deadline.earliest(grant.deadline()),
        }
    }

    /// The fields every product scope takes from a kernel-minted context.
    fn parts_of(ctx: &RequestContext) -> ScopeParts {
        let s = ctx.scope();
        ScopeParts {
            tenant: s.tenant,
            namespace: s.namespace,
            principal: Some(*ctx.principal()),
            policy_generation: ctx.policy_generation(),
            namespace_epoch: ctx.fencing().namespace_epoch,
            deadline: ctx.deadline(),
        }
    }

    /// A test scope that no kernel minted, with every field from `p` (§3.7a, 0.12): `ObjectIo` when
    /// `p.bucket_admin` is `None`, else (0.32) `BucketAdmin` carrying that operation unchecked.
    ///
    /// Exists only with the `test-doubles` feature, for CP-019's real-TiKV test (a provider cannot reach the kernel's
    /// `mint_request_context`, SEAM-01 §3.3). Never a product path and never evidence of authority.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only);
    // `xtask dist` refuses it in any artifact graph (INV-WS-15)
    #[cfg(feature = "test-doubles")]
    pub fn for_test(p: TestScopeParts) -> Self {
        let purpose = match p.bucket_admin {
            None => ScopePurpose::ObjectIo,
            Some(OP_CREATE_PRINCIPAL) => ScopePurpose::PrincipalAdmin,
            Some(op) if IDENTITY_ADMIN_OPS.contains(&op) => ScopePurpose::IdentityAdmin,
            Some(op) if FOLDER_SECURITY_OPS.contains(&op) => ScopePurpose::FolderSecurityAdmin,
            Some(_) => ScopePurpose::BucketAdmin,
        };
        Self::build(
            ScopeParts {
                tenant: p.tenant,
                namespace: p.namespace,
                principal: Some(p.principal),
                policy_generation: p.policy_generation,
                namespace_epoch: p.namespace_epoch,
                deadline: p.deadline,
            },
            purpose,
            p.bucket_admin,
        )
    }

    /// (S6.25 (F)) This crate's and CP-019's tests: a grant-purpose scope with no grant and no principal (neither crate
    /// can reach the kernel's seal); the kernel's and nv-stx-storage's tests build the real ones from a minted grant.
    /// Never a product path and never evidence of authority.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_grant_test(
        tenant: TenantId,
        namespace: NamespaceId,
        purpose: ScopePurpose,
        consumer: Option<&str>,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            purpose,
            None,
        );
        s.delivery_consumer = consumer.map(str::to_owned);
        s
    }

    /// (P9 9b-1) A test `ClusterBootstrap` scope that no kernel minted: system-scope administrative, no tenant or
    /// namespace, `commit` its reconcile identity. `test-doubles` only, like [`MetadataScope::for_test`]; the product
    /// constructor takes 9b-2's kernel bootstrap context (nv-stx5's SEAM-03 ruling, Q1). The generations are their
    /// first values: a system-scope write reads no namespace policy or fence.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_bootstrap(
        principal: PrincipalContext,
        deadline: Deadline,
        commit: CommitId,
    ) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant: None,
            namespace: None,
            principal: Some(principal),
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::ClusterBootstrap,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: Some(commit),
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (P9 9b-3) A test tenant-rows `ClusterBootstrap` scope that no kernel minted: as
    /// [`MetadataScope::for_test_cluster_bootstrap`], carrying the latched `tenant` (the product form is
    /// `for_cluster_bootstrap` over the kernel's `mint_first_tenant_rows_grant`). `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_bootstrap_tenant(
        principal: PrincipalContext,
        deadline: Deadline,
        commit: CommitId,
        tenant: TenantId,
    ) -> Self {
        Self {
            tenant: Some(tenant),
            ..Self::for_test_cluster_bootstrap(principal, deadline, commit)
        }
    }

    /// (KMS 2e (ii-a1)) A test `NamespaceProfileAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_namespace_profile`] builds one from a grant: `tenant`/`namespace`, no principal, the first
    /// epoch, `commit` its reconcile identity. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_namespace_profile(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::NamespaceProfileAdmin,
            None,
        );
        s.self_marked = Some(commit);
        s
    }

    /// (KMS 2e (ii-a2)) [`MetadataScope::for_test_namespace_profile`] with `actor` as its profile actor, as
    /// [`MetadataScope::for_namespace_profile`] builds one: it may also read and insert `actor`'s Idempotency `0x0B`
    /// rows and emit into the outbox ([`crate::scope_gate`]). `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_namespace_profile_as(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile(tenant, namespace, commit, deadline);
        s.profile_actor = Some(actor);
        s
    }

    /// (S1.18 (C) slice 1) A test `AdminAudit` scope that no kernel minted: Administrative, `tenant`'s scope (`None`:
    /// the system scope), no namespace or principal, `commit` its reconcile identity (self-marked: an Administrative
    /// scope has no namespace to hold a PublicationMarker row). `test-doubles` only, like
    /// [`MetadataScope::for_test`]; the product constructor arrives with the first mutator wired through the T2 append.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_admin_audit(
        tenant: Option<TenantId>,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::admin_audit(ScopePurpose::AdminAudit, tenant, commit, deadline)
    }

    /// (S1.18 (C) slice 1) A test `AdminAuditSeal` scope, as [`MetadataScope::for_test_admin_audit`] builds an
    /// `AdminAudit` one. `test-doubles` only; the product constructor arrives with the T2 sealer.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_admin_audit_seal(
        tenant: Option<TenantId>,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::admin_audit(ScopePurpose::AdminAuditSeal, tenant, commit, deadline)
    }

    // SEAM-03 INV-MD-02: an Administrative scope of one tenant (or the system), never a namespace's; (S5.8 slice 2) the
    // product door is `for_admin_audit`, the system's scope of a system-authority mutation only
    fn admin_audit(
        purpose: ScopePurpose,
        tenant: Option<TenantId>,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant,
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: Some(commit),
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S1.18 verifier step 3) A test `ClusterSessionRead` scope that no kernel minted, as
    /// [`MetadataScope::for_cluster_session_read`] builds one from a grant. `test-doubles` only, like
    /// [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_session_read(deadline: Deadline) -> Self {
        Self::cluster_session_read(deadline)
    }

    /// (S1.18 cluster session verifier, step 3; nv-stx5's SEAM-03 ruling of 13 November 2026, conditions 1-4) The
    /// read-only `ClusterSessionRead` scope of a kernel-minted [`ClusterSessionReadGrant`] (consumed: one grant, one
    /// dispatch): administrative, no tenant, namespace or principal (the actor is the grant's storage instance), the
    /// grant's deadline (the dispatch's own, capped by the kernel), not self-marked (it writes nothing). The store admits
    /// under it only exact-key point gets of the CredentialHashIndex `0x29`, Session `0x28` and Principal `0x04` rows
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_cluster_session_read(grant: ClusterSessionReadGrant) -> Self {
        Self::cluster_session_read(grant.deadline())
    }

    /// (S1.18 issuer) A test `ClusterAccountLookup` scope that no kernel minted, as
    /// [`MetadataScope::for_cluster_account_lookup`] builds one from a grant. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_account_lookup(deadline: Deadline) -> Self {
        Self::cluster_admin(ScopePurpose::ClusterAccountLookup, deadline, None)
    }

    /// (S1.18 issuer) A test `ClusterSessionIssue` scope that no kernel minted, self-marked with `commit`, as
    /// [`MetadataScope::for_cluster_session_issue`] builds one from a grant. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_session_issue(deadline: Deadline, commit: CommitId) -> Self {
        Self::cluster_admin(ScopePurpose::ClusterSessionIssue, deadline, Some(commit))
    }

    /// (S1.18 cluster session issuer; nv-stx5's SEAM-03 ruling Q2 of 13 November 2026) The read-only
    /// `ClusterAccountLookup` scope of a kernel-minted [`ClusterAccountLookupGrant`] (consumed: one grant, one dispatch):
    /// administrative, no tenant, namespace or principal (the actor is the grant's storage instance), the grant's
    /// deadline, not self-marked (it writes nothing). The store admits under it only exact-key point gets of the
    /// ProductRealm `0x03`, PrincipalByLoginName `0x05`, Principal `0x04` and LocalCredential `0x25` rows
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_cluster_account_lookup(grant: ClusterAccountLookupGrant) -> Self {
        Self::cluster_admin(ScopePurpose::ClusterAccountLookup, grant.deadline(), None)
    }

    /// (S1.18 cluster session issuer; nv-stx5's SEAM-03 ruling Q3 of 13 November 2026) The `ClusterSessionIssue` scope
    /// of a kernel-minted [`ClusterSessionIssueGrant`] (consumed: one grant, one dispatch): administrative, no tenant,
    /// namespace or principal, the grant's deadline, and `commit` (storage-minted for the dispatch) as its reconcile
    /// identity. The commit is self-marked, as the bootstrap scope's: a standalone PublicationMarker `0x16` is keyed
    /// under a namespace header, which an administrative system scope does not have. The store admits under it only point
    /// reads of `0x25` and `0x04` and insert-if-absent writes of `0x28` and `0x29` ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_cluster_session_issue(grant: ClusterSessionIssueGrant, commit: CommitId) -> Self {
        Self::cluster_admin(
            ScopePurpose::ClusterSessionIssue,
            grant.deadline(),
            Some(commit),
        )
    }

    /// (S4.21 cluster logout) A test `ClusterSessionRevoke` scope that no kernel minted, self-marked with `commit`, as
    /// [`MetadataScope::for_cluster_session_revoke`] builds one from a grant. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_cluster_session_revoke(deadline: Deadline, commit: CommitId) -> Self {
        Self::cluster_admin(ScopePurpose::ClusterSessionRevoke, deadline, Some(commit))
    }

    /// (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026) The `ClusterSessionRevoke`
    /// scope of a kernel-minted [`ClusterSessionRevokeGrant`] (consumed: one grant, one dispatch): administrative, no
    /// tenant, namespace or principal, the grant's deadline, and `commit` (storage-minted for the dispatch) as the
    /// commit's self-mark. A non-publication write commit needs one (CP-019's `commit_many`), and an administrative
    /// system scope has no namespace header for a standalone PublicationMarker `0x16`. The revoked row never records it:
    /// field 24 `commit_id` stays the issue's, and an undetermined revoke is settled by re-reading the row's state. The
    /// store admits under it only point gets of `0x29` and `0x28` and a compare-and-set of `0x28` at a revision
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_cluster_session_revoke(grant: ClusterSessionRevokeGrant, commit: CommitId) -> Self {
        Self::cluster_admin(
            ScopePurpose::ClusterSessionRevoke,
            grant.deadline(),
            Some(commit),
        )
    }

    /// An administrative system-level scope of one of the S1.18 cluster purposes: no tenant, namespace or principal.
    fn cluster_admin(purpose: ScopePurpose, deadline: Deadline, commit: Option<CommitId>) -> Self {
        Self {
            self_marked: commit,
            ..Self::cluster_session_read(deadline)
        }
        .with_purpose(purpose)
    }

    fn with_purpose(mut self, purpose: ScopePurpose) -> Self {
        self.purpose = purpose;
        self
    }

    fn cluster_session_read(deadline: Deadline) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant: None,
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::ClusterSessionRead,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: None,
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (P9 9b-2) The product `ClusterBootstrap` scope, from a kernel-minted [`ClusterBootstrapGrant`] (consumed):
    /// system-scope administrative, no tenant, namespace or principal (the actor is the grant's storage instance), the
    /// grant's CommitId as its reconcile identity, its deadline the earlier of the grant's and `deadline`. It reaches
    /// the ClusterBootstrap `0x2B` latch, and (P9 9b-3) under a grant that carries the latched tenant that tenant's
    /// TenantRecord `0x01` and root Principal `0x04` and the system TenantNameIndex `0x02`, read and insert-if-absent
    /// only ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field; the
    // tenant is the grant's (nv-stx5's ruling of 13 November 2026: from the scope, never from a row)
    pub fn for_cluster_bootstrap(grant: ClusterBootstrapGrant, deadline: Deadline) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant: grant.tenant(),
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::ClusterBootstrap,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline: deadline.earliest(grant.deadline()),
            operation: None,
            self_marked: Some(grant.commit()),
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (KMS slice 2e (ii-a1); nv-stx5's SEAM-03 ruling, conditions 1-3 and 5) The `NamespaceProfileAdmin` scope of a
    /// kernel-minted [`NamespaceProfileGrant`] (consumed: one grant, one scope): the grant's tenant, namespace and
    /// epoch, no principal (the actor is the grant's storage instance), the grant's deadline (the dispatch's own, never
    /// later), and `commit` as its reconcile identity (the commit is self-marked, as the bootstrap scope's). The store
    /// admits under it only the namespace's own `0xC0` rows (point gets, range reads and insert-if-absent writes), and
    /// (KMS 2e (ii-a2)) the mutation's own idempotency record and T1 audit row: `actor`'s Idempotency `0x0B` rows (get,
    /// insert-if-absent) and the outbox partition 0 an `emit` writes ([`crate::scope_gate`]). `actor` is the
    /// dispatch's principal, which the agent derived from the authenticated session (SEAM-17 §3.2.1 field 4); it only
    /// narrows which `0x0B` rows the scope reaches, never what the grant admits.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation (S4.7 slice 5: a role-binding grant).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_namespace_profile(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx5's condition (3), 14 November 2026) a grant authorises its own operation only
        if grant.op() != NamespaceAdminOp::SecurityProfileUpdate {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::namespace_admin(grant, commit, actor))
    }

    /// The scope both namespace-admin purposes start from: the grant's tenant, namespace, epoch and deadline,
    /// self-marked with `commit`, acting as `actor`, purpose `NamespaceProfileAdmin`.
    fn namespace_admin(grant: NamespaceProfileGrant, commit: CommitId, actor: PrincipalId) -> Self {
        let mut scope = Self::namespace_admin_reads(grant, actor);
        scope.self_marked = Some(commit);
        scope
    }

    /// [`MetadataScope::namespace_admin`] with no `CommitId` (not self-marked): (S4.10b2-1b) the base of the read-only
    /// purpose-59 check scope.
    fn namespace_admin_reads(grant: NamespaceProfileGrant, actor: PrincipalId) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::NamespaceProfileAdmin,
            None,
        );
        scope.profile_actor = Some(actor);
        scope
    }

    /// (S4.18 B4) The `BackupPolicyAdmin` scope of a kernel-minted [`BackupPolicyGrant`] (consumed: one grant, one
    /// scope), built as [`MetadataScope::for_namespace_profile`] builds its own: the grant's tenant, namespace, epoch
    /// and deadline, no principal, `commit` its reconcile identity (self-marked), and `actor` (the dispatch's
    /// principal, which the agent derived from the authenticated session) narrowing only which `0x0B` rows and which
    /// administrative `0x04` row the scope reaches. The store admits under it only what
    /// [`ScopePurpose::BackupPolicyAdmin`] names ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_backup_policy(
        grant: BackupPolicyGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::BackupPolicyAdmin,
            None,
        );
        scope.self_marked = Some(commit);
        scope.profile_actor = Some(actor);
        scope
    }

    /// (S4.18 T2-1c-2; SEAM-03 owner nv-stx5, 17 November 2026) The `BackupTicket` scope (purpose 35) of a kernel-minted
    /// [`BackupPolicyGrant`] (consumed: one grant, one scope): the namespace's backup grant, the same live-view checks
    /// and deadline cap as a policy create, so no second grant type exists for the ticket. The grant's tenant,
    /// namespace, epoch and deadline, no principal, `commit` its reconcile identity (self-marked), and `actor` the
    /// ticket open's caller (`None` for an adopt, a snapshot read, an acceptance or an abandon, which write no `0x0B`
    /// row). The store admits under it only what [`ScopePurpose::BackupTicket`] names ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_backup_ticket(
        grant: BackupPolicyGrant,
        commit: CommitId,
        actor: Option<PrincipalId>,
    ) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::BackupTicket,
            None,
        );
        scope.self_marked = Some(commit);
        scope.profile_actor = actor;
        scope
    }

    /// (S4.18 T5-2; SEAM-03 owner nv-stx5, 21 November 2026) The `ImportAdmit` scope (purpose 56) of a kernel-minted
    /// [`BackupPolicyGrant`] (consumed: one grant, one scope): the destination namespace's backup grant, whose mint
    /// already refuses a namespace that is not Active, the grant's tenant, namespace, epoch and deadline, no principal,
    /// `commit` its reconcile identity (self-marked), and `actor` the `POST N/imports` caller whose `0x0B` rows the admit
    /// writes. The store admits under it only what [`ScopePurpose::ImportAdmit`] names ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_import_admit(
        grant: BackupPolicyGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::ImportAdmit,
            None,
        );
        scope.self_marked = Some(commit);
        scope.profile_actor = Some(actor);
        scope
    }

    /// (S4.18 T5-2) A test `ImportAdmit` scope that no kernel minted, as [`MetadataScope::for_import_admit`] builds one
    /// from a grant. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_import_admit(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::ImportAdmit,
            None,
        );
        s.self_marked = Some(commit);
        s.profile_actor = Some(actor);
        s
    }

    /// (S4.18 T4-1b; SEAM-03 owner nv-stx5, ruling R4 of 21 November 2026) The `RestoreAdmin` scope (purpose 55) of a
    /// kernel-minted [`BackupPolicyGrant`] (consumed: one grant, one scope), built as [`MetadataScope::for_backup_ticket`]
    /// builds its own: the namespace's backup grant (`mint_backup_policy_grant` on the live view), so no second grant
    /// type exists for a restore. The grant's tenant, namespace, epoch and deadline, no principal, `commit` its reconcile
    /// identity (self-marked), and `actor` the create's or abort's caller, which narrows only which `0x0B` rows it
    /// reaches (`None`: no `0x0B` row). The store admits under it only what [`ScopePurpose::RestoreAdmin`] names
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_restore_admin(
        grant: BackupPolicyGrant,
        commit: CommitId,
        actor: Option<PrincipalId>,
    ) -> Self {
        let mut scope = Self::for_backup_ticket(grant, commit, actor);
        scope.purpose = ScopePurpose::RestoreAdmin;
        scope
    }

    /// (S4.18 T4-1b) A test `RestoreAdmin` scope that no kernel minted, as [`MetadataScope::for_restore_admin`] builds
    /// one from a grant. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_restore_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: Option<PrincipalId>,
    ) -> Self {
        let mut s = Self::for_test_backup_ticket(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::RestoreAdmin;
        s
    }

    /// (S4.18 T4-3a; ruling Q2) The `RestoreStage` scope (purpose 60) of ONE restore, from a kernel-minted
    /// [`BackupPolicyGrant`] (consumed), built as [`MetadataScope::for_restore_admin`] builds its own: the grant's tenant,
    /// namespace, epoch and deadline, no principal and no actor (so no `0x0B` row), `commit` its reconcile identity
    /// (self-marked), and `restore` the only restore whose record and `0x31` rows it reaches ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant) and the restore the kernel stages
    pub fn for_restore_stage(
        grant: BackupPolicyGrant,
        restore: nv_stx_types::id::RestoreId,
        commit: CommitId,
    ) -> Self {
        let mut scope = Self::for_backup_ticket(grant, commit, None);
        scope.purpose = ScopePurpose::RestoreStage;
        scope.facts = PurposeFacts::RestoreStage(restore);
        scope
    }

    /// (S4.18 T4-3a) A test `RestoreStage` scope that no kernel minted, as [`MetadataScope::for_restore_stage`] builds
    /// one from a grant. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_restore_stage(
        tenant: TenantId,
        namespace: NamespaceId,
        restore: nv_stx_types::id::RestoreId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::for_test_backup_ticket(tenant, namespace, commit, deadline, None);
        s.purpose = ScopePurpose::RestoreStage;
        s.facts = PurposeFacts::RestoreStage(restore);
        s
    }

    /// (S4.18 B4) A test `BackupPolicyAdmin` scope that no kernel minted, as [`MetadataScope::for_backup_policy`]
    /// builds one from a grant. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_backup_policy_as(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::BackupPolicyAdmin;
        s
    }

    /// (S4.18 T2-1b) A test `BackupTicket` scope that no kernel minted: `tenant`/`namespace`, self-marked with `commit`,
    /// acting as `actor` (the `POST N/backups` caller whose `0x0B` rows a ticket open writes; `None` for an acceptance,
    /// which writes none). `test-doubles` only, like [`MetadataScope::for_test`]; the product constructor arrives with
    /// T2-1c's storage methods, from a kernel-minted grant.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_backup_ticket(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: Option<PrincipalId>,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::BackupTicket,
            None,
        );
        s.self_marked = Some(commit);
        s.profile_actor = actor;
        s
    }

    /// (S2.7 task 3; nv-stx5's SEAM-03 ruling and nv-stx's SEAM-02 ruling of 14 November 2026) The `BindingAdmin` scope of
    /// a kernel-minted [`BucketBindingGrant`] (consumed: one grant, one scope): the grant's tenant, namespace, epoch and
    /// bucket, no principal, `actor` (the dispatch's verified principal, SEAM-17 §3.2.1 field 4) as the only actor whose
    /// `0x0B` rows it reaches, `commit` as its reconcile identity (self-marked), and the earlier of the grant's deadline
    /// and `deadline` (the dispatch's). The bucket is the grant's claim: the CP-019 op resolves it under the namespace
    /// with the owner check before any `0x80` access. The store admits under it only the rows
    /// [`ScopePurpose::BindingAdmin`] lists ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_binding_admin(
        grant: BucketBindingGrant,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline().earliest(deadline),
            },
            ScopePurpose::BindingAdmin,
            None,
        );
        scope.self_marked = Some(commit);
        scope.profile_actor = Some(actor);
        scope.binding_bucket = Some(grant.bucket_named());
        scope
    }

    /// (S2.7 task 3) A test `BindingAdmin` scope that no kernel minted, as [`MetadataScope::for_binding_admin`] builds
    /// one from a grant. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_binding_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        bucket: BucketId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::BindingAdmin,
            None,
        );
        s.self_marked = Some(commit);
        s.profile_actor = Some(actor);
        s.binding_bucket = Some(bucket);
        s
    }

    /// (S85; nv-stx5's SEAM-03 owner ruling of 19 November 2026) The `BindingState` scope of one state call of the plugin
    /// binding `binding` (SEAM-16 §3.12.4): the namespace `(tenant, namespace)` and `bucket` the binding was read under
    /// by the request scope that resolved it, no principal, `commit` as its reconcile identity (self-marked; a fresh
    /// CommitId per call), and `deadline`. The store admits under it only the rows [`ScopePurpose::BindingState`] lists
    /// ([`crate::scope_gate`]). The caller is the broker session's store for that binding, which the worker never
    /// names: the one product caller is storage's binding state store, sealed by a call-site scan (`cargo xtask ci
    /// --only layers`).
    // SEAM-03 INV-MD-02: built only from the verified binding the broker session serves, never from a worker's field
    pub fn for_binding_state(
        tenant: TenantId,
        namespace: NamespaceId,
        bucket: BucketId,
        binding: BindingId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut scope = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::BindingState,
            None,
        );
        scope.self_marked = Some(commit);
        scope.binding_bucket = Some(bucket);
        scope.facts = PurposeFacts::BindingState(binding);
        scope
    }

    /// (S2.7 task 3 slice 1; nv-stx5's SEAM-03 ruling of 14 November 2026) The `InstallationAdmin` scope of a
    /// kernel-minted [`TenantInstallationGrant`] (consumed): Administrative, the grant's tenant, no namespace or
    /// principal, `actor` (the dispatch's verified principal, SEAM-17 §3.2.1 field 4) as the only actor whose `0x0B` and
    /// `0x04` rows it reaches, `commit` as its reconcile identity (self-marked), and the earlier of the grant's deadline
    /// and `deadline`. The store admits under it only the rows [`ScopePurpose::InstallationAdmin`] lists
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_installation_admin(
        grant: TenantInstallationGrant,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::installation_admin(
            grant.tenant(),
            commit,
            grant.deadline().earliest(deadline),
            actor,
        )
    }

    /// (S2.7 task 3 slice 1) A test `InstallationAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_installation_admin`] builds one. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_installation_admin(
        tenant: TenantId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        Self::installation_admin(tenant, commit, deadline, actor)
    }

    fn installation_admin(
        tenant: TenantId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant: Some(tenant),
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::InstallationAdmin,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: Some(commit),
            profile_actor: Some(actor),
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S4.7 slice 5; nv-stx5's SEAM-03 ruling of 14 November 2026) The `RoleBindingAdmin` scope (purpose 26) of a
    /// kernel-minted [`NamespaceProfileGrant`] (consumed: one grant, one scope), built as
    /// [`MetadataScope::for_namespace_profile`] builds its own: the grant's tenant, namespace, epoch and deadline,
    /// `commit` as its reconcile identity (self-marked), `actor` the dispatch's principal. `subject` is a create's
    /// subject, the one other Principal `0x04` row the scope may point-get (`None` for a revoke). What the store admits
    /// under it is [`crate::scope_gate`]'s (purpose 26).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation (a security-profile update's).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field; the
    // subject only narrows which 0x04 row is reachable
    pub fn for_role_binding_admin(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
        subject: Option<PrincipalId>,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx5's condition (3)) a profile grant never writes a role binding
        if grant.op() != NamespaceAdminOp::RoleBindingWrite {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::RoleBindingAdmin;
        scope.binding_subject = subject;
        Ok(scope)
    }

    /// (S4.3 slices (a)+(b); the XO's purpose 48) The `KeyRewrapAdmin` scope of a kernel-minted
    /// [`NamespaceProfileGrant`] (consumed: one grant, one scope), built as [`MetadataScope::for_namespace_profile`]
    /// builds its own: the grant's tenant, namespace, epoch and deadline, `commit` as its reconcile identity
    /// (self-marked), `actor` the dispatch's principal. What the store admits under it is [`crate::scope_gate`]'s
    /// (purpose 48).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation (a security-profile update's or a role-binding
    /// write's).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_key_rewrap_admin(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (the SEAM-02 owner's condition) a rewrap grant admits only the rewrap step, and no other
        // grant admits it
        if grant.op() != NamespaceAdminOp::KeyRewrap {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::KeyRewrapAdmin;
        Ok(scope)
    }

    /// (S4.3 slices (a)+(b)) A test `KeyRewrapAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_key_rewrap_admin`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_key_rewrap_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::KeyRewrapAdmin;
        s
    }

    /// (q143 PR 3) The `BucketIntegrityAdmin` scope (purpose 36) of a kernel-minted [`NamespaceProfileGrant`] (consumed:
    /// one grant, one scope), built as [`MetadataScope::for_namespace_profile`] builds its own: the grant's tenant,
    /// namespace, epoch and deadline, `commit` as its reconcile identity (self-marked), `actor` the dispatch's principal,
    /// which only narrows which `0x0B` and administrative `0x04` rows the scope reaches. What the store admits under it
    /// is [`crate::scope_gate`]'s (purpose 36).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_bucket_integrity(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx5's condition (3) of 14 November 2026) a grant authorises its own operation only
        if grant.op() != NamespaceAdminOp::BucketIntegrity {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::BucketIntegrityAdmin;
        Ok(scope)
    }

    /// (S4.10b2-1; nv-stx's SEAM-03 ruling of 22 November 2026) The `SecurityDomainRegistrationAdmin` scope (purpose 59)
    /// of a kernel-minted [`NamespaceProfileGrant`] (consumed: one grant, one scope), built as
    /// [`MetadataScope::for_namespace_profile`] builds its own: the grant's tenant, namespace, epoch and deadline,
    /// `commit` as its reconcile identity (self-marked), `actor` the verified assertion's principal. What the store
    /// admits under it is [`crate::scope_gate`]'s (purpose 59).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for any other operation.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_security_domain_registration(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx's condition 7) only a SecurityDomainRegister grant builds purpose 59, and that
        // grant builds no other scope
        if grant.op() != NamespaceAdminOp::SecurityDomainRegister {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::SecurityDomainRegistrationAdmin;
        Ok(scope)
    }

    /// (S4.10b2-1b; nv-stx's SEAM-03 ruling of 22 November 2026 (b)) The READ-ONLY purpose-59 scope of the route's
    /// pre-KMS check (`metadata.security_domain_registration.check`), built from the same kernel-minted grant as
    /// [`MetadataScope::for_security_domain_registration`] but with no `CommitId`: it is not self-marked, so
    /// [`crate::scope_gate`] refuses every write under it (point gets of `0xC3` and of the actor's own `0x0B` only).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for any other operation.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_security_domain_registration_check(
        grant: NamespaceProfileGrant,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: (S4.10b2-1b) the check and the record share the one grant operation; only the record's
        // scope carries the CommitId that lets the gate admit a write
        if grant.op() != NamespaceAdminOp::SecurityDomainRegister {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin_reads(grant, actor);
        scope.purpose = ScopePurpose::SecurityDomainRegistrationAdmin;
        Ok(scope)
    }

    /// (S4.10b2-1) A test `SecurityDomainRegistrationAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_security_domain_registration`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_security_domain_registration(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::SecurityDomainRegistrationAdmin;
        s
    }

    /// (S4.10b2-1b) A test READ-ONLY purpose-59 scope that no kernel minted, as
    /// [`MetadataScope::for_security_domain_registration_check`] builds one: `commit` is dropped, so the scope is not
    /// self-marked. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_security_domain_registration_check(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s =
            Self::for_test_security_domain_registration(tenant, namespace, commit, deadline, actor);
        s.self_marked = None;
        s
    }

    /// (q143 PR 3) A test `BucketIntegrityAdmin` scope that no kernel minted, as [`MetadataScope::for_bucket_integrity`]
    /// builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_bucket_integrity(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::BucketIntegrityAdmin;
        s
    }

    /// (S4.7 slice 5) A test `RoleBindingAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_role_binding_admin`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_role_binding_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
        subject: Option<PrincipalId>,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::RoleBindingAdmin;
        s.binding_subject = subject;
        s
    }

    /// (S3.9 slice 5; nv-stx5's SEAM-03 option (a) of 18 November 2026) The `JobRequestAdmin` scope (purpose 43) of a
    /// kernel-minted [`NamespaceProfileGrant`] (consumed: one grant, one scope), built as
    /// [`MetadataScope::for_role_binding_admin`] builds its own: the grant's tenant, namespace, epoch and deadline,
    /// `commit` as its reconcile identity (self-marked; the request's own CommitId, which the `job.requested` event
    /// carries), `actor` the dispatch's principal.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_job_request_admin(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: a grant for another namespace-admin operation never appends a job request
        if grant.op() != NamespaceAdminOp::JobRequest {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::JobRequestAdmin;
        Ok(scope)
    }

    /// (S3.9 slice 5) A test `JobRequestAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_job_request_admin`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_job_request_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::JobRequestAdmin;
        s
    }

    /// (S4.19 T3; nv-stx5's SEAM-03 conditions of 18 November 2026) The scope of one forwarded bucket ownership
    /// transfer, built from a kernel-minted [`NamespaceProfileGrant`] as [`MetadataScope::for_role_binding_admin`] builds
    /// its own: the grant's tenant, namespace, epoch and deadline, `commit` as its reconcile identity (self-marked),
    /// `actor` the dispatch's principal, `target` the one other Principal `0x04` row (and principal mirror) it may
    /// point-get, `bucket` the one bucket whose rows it may reach. What the store admits under it is
    /// [`crate::scope_gate`]'s (purpose 40).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a grant minted for another operation.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field; the target
    // and the bucket only narrow which rows are reachable
    pub fn for_bucket_ownership_admin(
        grant: NamespaceProfileGrant,
        commit: CommitId,
        actor: PrincipalId,
        target: PrincipalId,
        bucket: BucketId,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-02: a grant for any other operation never transfers a bucket
        if grant.op() != NamespaceAdminOp::BucketOwnershipTransfer {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut scope = Self::namespace_admin(grant, commit, actor);
        scope.purpose = ScopePurpose::BucketOwnershipAdmin;
        scope.binding_subject = Some(target);
        scope.facts = PurposeFacts::BucketOwnership(bucket);
        Ok(scope)
    }

    /// (S4.19 T3) A test `BucketOwnershipAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_bucket_ownership_admin`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_bucket_ownership_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
        actor: PrincipalId,
        target: PrincipalId,
        bucket: BucketId,
    ) -> Self {
        let mut s = Self::for_test_namespace_profile_as(tenant, namespace, commit, deadline, actor);
        s.purpose = ScopePurpose::BucketOwnershipAdmin;
        s.binding_subject = Some(target);
        s.facts = PurposeFacts::BucketOwnership(bucket);
        s
    }

    /// (S3.9 slice 5b B2; nv-stx5's SEAM-03 ruling of 18 November 2026, purpose 45) The `JobRequestedMint` scope of one
    /// `job.requested` mint: built only from the requested feed's own page scope `page` (its `FeedDelivery` scope under an
    /// outbox grant, or the maintenance scope of a kernel-minted context), whose tenant, namespace, epoch, policy
    /// generation and deadline it takes, and from `pins`, the keys of the event that page revalidated. `commit` is its
    /// reconcile identity (self-marked). The store admits under it only what [`ScopePurpose::JobRequestedMint`] names
    /// ([`crate::scope_gate`]); check-layers pins its one product caller to the requested feed's mint module.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when `page` is not a namespace feed page scope (any other purpose, domain or a scope with no
    /// tenant or namespace), or when the event key is not in outbox partition 0 (the requests' partition).
    // SEAM-03 INV-MD-02: built only from the feed's verified page scope and the revalidated event, never a request field
    pub fn for_job_requested_mint(
        page: &MetadataScope,
        pins: JobMintPins,
        commit: CommitId,
    ) -> Result<Self, MdError> {
        let violation = || NvStxError::builder(md::MD_SCOPE_VIOLATION).build();
        // SEAM-03 INV-MD-02: (nv-stx5's ruling) the feed path only: a page scope of the requested feed, never a request's
        if !matches!(
            page.purpose,
            ScopePurpose::FeedDelivery | ScopePurpose::GcPlanning
        ) || page.domain != DomainClass::Namespace
            || pins.event.partition != 0
        {
            return Err(violation());
        }
        let (Some(tenant), Some(namespace)) = (page.tenant, page.namespace) else {
            return Err(violation());
        };
        let mut s = Self::build(
            ScopeParts {
                tenant,
                namespace,
                principal: None,
                policy_generation: page.policy_generation,
                namespace_epoch: page.namespace_epoch,
                deadline: page.deadline,
            },
            ScopePurpose::JobRequestedMint,
            None,
        );
        s.self_marked = Some(commit);
        // the owner check's exact keys (TenantRecord 0x01, the requester's Principal 0x04) name this principal
        s.profile_actor = Some(pins.principal);
        s.job_mint = Some(Box::new(pins));
        Ok(s)
    }

    /// (S3.9 slice 5b B2) A `JobRequestedMint` scope's pinned keys; `None` for every other scope.
    pub fn job_mint(&self) -> Option<&JobMintPins> {
        self.job_mint.as_deref()
    }

    /// (S4.21 evaluate; nv-stx5's SEAM-03 ruling of 14 November 2026, item 1) The read-only `NamespaceAuthzRead` scope
    /// of a kernel-minted [`NamespaceAuthzReadGrant`] (consumed: one grant, one dispatch): the grant's namespace, its
    /// subject as the one principal whose rows it reaches, the grant's deadline, not self-marked (it writes nothing).
    /// The store admits under it only what [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_namespace_authz_read(grant: NamespaceAuthzReadGrant) -> Self {
        let scope = grant.scope();
        Self::namespace_authz_read(
            scope.tenant,
            scope.namespace,
            grant.subject(),
            grant.deadline(),
        )
    }

    /// (S4.21) A test `NamespaceAuthzRead` scope that no kernel minted, as
    /// [`MetadataScope::for_namespace_authz_read`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_namespace_authz_read(
        tenant: TenantId,
        namespace: NamespaceId,
        subject: PrincipalId,
        deadline: Deadline,
    ) -> Self {
        Self::namespace_authz_read(tenant, namespace, subject, deadline)
    }

    fn namespace_authz_read(
        tenant: TenantId,
        namespace: NamespaceId,
        subject: PrincipalId,
        deadline: Deadline,
    ) -> Self {
        Self {
            domain: DomainClass::Namespace,
            tenant: Some(tenant),
            namespace: Some(namespace),
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::NamespaceAuthzRead,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: None,
            profile_actor: None,
            binding_subject: Some(subject),
            binding_bucket: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S4.3 PR-C C1; nv-stx5's ruling R-S43C1) The read-only `RetireCensus` scope of a kernel-minted
    /// [`RetireCensusGrant`] (consumed): the grant's tenant, namespace, epoch and policy generation, no principal, the
    /// grant's deadline. It opens read snapshots only ([`snapshot_scope`]), whose reads [`crate::scope_gate`] narrows to
    /// the purpose's three families.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_retire_census(grant: RetireCensusGrant) -> Self {
        let s = grant.scope();
        Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::RetireCensus,
            None,
        )
    }

    /// (S4.3 PR-C C1) A test `RetireCensus` scope that no kernel minted, as [`MetadataScope::for_retire_census`]
    /// builds one, at the first epoch and policy generation. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_retire_census(
        tenant: TenantId,
        namespace: NamespaceId,
        deadline: Deadline,
    ) -> Self {
        Self::for_grant_test(
            tenant,
            namespace,
            ScopePurpose::RetireCensus,
            None,
            deadline,
        )
    }

    /// (S4.32 S6r; nv-stx-6e's P3) The read-only `ProtectionCensus` scope of a kernel-minted [`ProtectionCensusGrant`]
    /// (consumed): the grant's tenant, namespace, epoch and policy generation, no principal, the grant's deadline. It
    /// opens read snapshots only ([`snapshot_scope`]), whose reads [`crate::scope_gate`] narrows to RecordDirectory
    /// `0x22`. Only this grant builds it (P4: never a [`RetireCensusGrant`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_protection_census(grant: ProtectionCensusGrant) -> Self {
        let s = grant.scope();
        Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::ProtectionCensus,
            None,
        )
    }

    /// (S4.32 S6r) A test `ProtectionCensus` scope that no kernel minted, as [`MetadataScope::for_protection_census`]
    /// builds one, at the first epoch and policy generation. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_protection_census(
        tenant: TenantId,
        namespace: NamespaceId,
        deadline: Deadline,
    ) -> Self {
        Self::for_grant_test(
            tenant,
            namespace,
            ScopePurpose::ProtectionCensus,
            None,
            deadline,
        )
    }

    /// (S4.32 S6r PR C; XO ruling option 1) The `ProtectionAudit` scope of a kernel-minted [`ProtectionAuditGrant`]
    /// (consumed): the grant's tenant, namespace, epoch and policy generation, no principal, the grant's deadline, and
    /// `commit` its reconcile identity (self-marked: no PublicationMarker, so no bucket is named). The store admits under
    /// it one `top.protection.rows_lost` event in outbox partition 0 and nothing else ([`crate::scope_gate`]). Only this
    /// grant builds it (never a [`ProtectionCensusGrant`], which reads only).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_protection_audit(grant: ProtectionAuditGrant, commit: CommitId) -> Self {
        let s = grant.scope();
        let mut scope = Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::ProtectionAudit,
            None,
        );
        scope.self_marked = Some(commit);
        scope
    }

    /// (S4.32 S6r PR C) A test `ProtectionAudit` scope that no kernel minted, as [`MetadataScope::for_protection_audit`]
    /// builds one, at the first epoch and policy generation, self-marked with `commit`. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_protection_audit(
        tenant: TenantId,
        namespace: NamespaceId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::for_grant_test(
            tenant,
            namespace,
            ScopePurpose::ProtectionAudit,
            None,
            deadline,
        );
        s.self_marked = Some(commit);
        s
    }

    /// (S5.8 slice 1; nv-stx5's SEAM-03 ruling of 15 November 2026, item 3) The read-only `IngressGroups` scope of a
    /// kernel-minted [`IngressGroupReadGrant`] (consumed: one grant, one dispatch): infrastructure domain, no tenant,
    /// namespace or principal (the actor is the grant's minting instance), the grant's deadline, not self-marked (it
    /// writes nothing). The store admits under it only exact point gets of IngressGroup `0x0B` rows
    /// ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_ingress_groups(grant: IngressGroupReadGrant) -> Self {
        Self::ingress_groups(grant.deadline())
    }

    /// (S5.8 slice 1) A test `IngressGroups` scope that no kernel minted, as [`MetadataScope::for_ingress_groups`]
    /// builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_ingress_groups(deadline: Deadline) -> Self {
        Self::ingress_groups(deadline)
    }

    fn ingress_groups(deadline: Deadline) -> Self {
        Self {
            domain: DomainClass::Infrastructure,
            purpose: ScopePurpose::IngressGroups,
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (S5.8 slice 2; nv-stx5's SEAM-03 rulings (A), (D) and the 0x04 guard) The `IngressGroupsWrite` scope of a
    /// kernel-minted [`IngressGroupWriteGrant`] (consumed: one grant, one dispatch): infrastructure domain, no tenant or
    /// namespace, the grant's principal as the one principal whose system-home `0x04` it reaches, the grant's binding as
    /// the one System `0x06` row it reaches, the grant's deadline, and `commit` (the dispatch's CommitId, drawn by the
    /// storage kernel) as its reconcile identity: the commit is self-marked. The store admits under it only what
    /// [`crate::scope_gate`] lists for the purpose; its T2 audit event goes under [`MetadataScope::for_admin_audit`].
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_ingress_groups_write(grant: IngressGroupWriteGrant, commit: CommitId) -> Self {
        Self::ingress_groups_write(
            IngressWriteFacts {
                principal: grant.principal(),
                principal_state_generation: grant.principal_state_generation(),
                binding: grant.binding(),
                binding_revision: grant.binding_revision(),
            },
            commit,
            grant.deadline(),
        )
    }

    /// (S5.8 slice 2) A test `IngressGroupsWrite` scope that no kernel minted, as
    /// [`MetadataScope::for_ingress_groups_write`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_ingress_groups_write(
        facts: IngressWriteFacts,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::ingress_groups_write(facts, commit, deadline)
    }

    fn ingress_groups_write(
        facts: IngressWriteFacts,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            domain: DomainClass::Infrastructure,
            purpose: ScopePurpose::IngressGroupsWrite,
            binding_subject: Some(facts.principal),
            self_marked: Some(commit),
            facts: PurposeFacts::IngressWrite(facts),
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (SEAM-06 §3.15.5; nv-stx5's SEAM-03 ruling of 20 November 2026, condition 4) The `TimePolicyWrite` scope of a
    /// kernel-minted [`TimePolicyWriteGrant`] (consumed: one grant, one dispatch): infrastructure domain, no tenant or
    /// namespace, the grant's principal as the change's actor ([`MetadataScope::time_policy_writer`]), the grant's
    /// evaluated facts (principal, state generation, binding and its record revision; XO ruling M1) that the change's
    /// transaction locks and re-checks ([`MetadataScope::time_policy_write`]) and the grant's deadline. CP-019's
    /// `update_time_policy` takes it; the scope gate admits nothing under it.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_time_policy_write(grant: TimePolicyWriteGrant) -> Self {
        Self::time_policy_write_of(
            TimePolicyWriteFacts {
                principal: grant.principal(),
                principal_state_generation: grant.principal_state_generation(),
                binding: grant.binding(),
                binding_revision: grant.binding_revision(),
            },
            grant.deadline(),
        )
    }

    /// A test `TimePolicyWrite` scope that no kernel minted, as [`MetadataScope::for_time_policy_write`] builds one.
    /// `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_time_policy_write(facts: TimePolicyWriteFacts, deadline: Deadline) -> Self {
        Self::time_policy_write_of(facts, deadline)
    }

    fn time_policy_write_of(facts: TimePolicyWriteFacts, deadline: Deadline) -> Self {
        Self {
            domain: DomainClass::Infrastructure,
            purpose: ScopePurpose::TimePolicyWrite,
            binding_subject: Some(facts.principal),
            facts: PurposeFacts::TimePolicyWrite(facts),
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (SEAM-06 §3.15.5) A `TimePolicyWrite` scope's actor, the principal whose System write was allowed: `Some` only for
    /// an infrastructure `TimePolicyWrite` scope with no tenant or namespace (every product one); `None` for every other
    /// scope.
    pub fn time_policy_writer(&self) -> Option<PrincipalId> {
        self.time_policy_write().map(|f| f.principal)
    }

    /// (SEAM-06 §3.15.5, XO ruling M1) A `TimePolicyWrite` scope's evaluated facts: `Some` only for an infrastructure
    /// `TimePolicyWrite` scope with no tenant or namespace (every product one); `None` for every other scope.
    pub fn time_policy_write(&self) -> Option<&TimePolicyWriteFacts> {
        let ok = self.purpose == ScopePurpose::TimePolicyWrite
            && self.domain == DomainClass::Infrastructure
            && self.tenant.is_none()
            && self.namespace.is_none();
        match &self.facts {
            PurposeFacts::TimePolicyWrite(f) if ok => Some(f),
            _ => None,
        }
    }

    /// (S5.8 slice 2; nv-stx5's SEAM-03 ruling (B), "the first wired mutator") The product `AdminAudit` scope of the
    /// SYSTEM's administrative stream, for the T2 event of the system-authority mutation `of`: Administrative, no tenant,
    /// no namespace, `of`'s CommitId and deadline. Only a system-authority mutator's scope builds it: today exactly an
    /// `IngressGroupsWrite` scope (itself built only from a kernel-minted grant). The audit rows then stay under this
    /// scope, joined to `of`'s transaction ([`GuardedTxn::join_admin_audit`]): two scopes, one transaction.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for any other scope: every tenant or namespace scope, every other purpose, and a scope with
    /// no CommitId.
    // SEAM-03 INV-MD-02: (ruling (B)) buildable only from system authority; no tenant or namespace authority reaches it
    pub fn for_admin_audit(of: &MetadataScope) -> Result<Self, MdError> {
        let system_mutator = of.purpose == ScopePurpose::IngressGroupsWrite
            && of.domain == DomainClass::Infrastructure
            && of.tenant.is_none()
            && of.namespace.is_none()
            && of.ingress_write().is_some();
        // (S4.10 P2 (c)) and a credential-reset redeem's scope (purpose 61, built from the kernel's redeem grant): the
        // redeem's event goes to the SYSTEM's T2 stream beside the issue's, in the redeem's own transaction; the scope
        // reaches nothing of any tenant's audit
        let reset_redeem = of.purpose == ScopePurpose::CredentialReset
            && of.domain == DomainClass::Administrative
            && of.tenant.is_some()
            && of.namespace.is_none()
            && of.target_user.is_some();
        let system_mutator = system_mutator || reset_redeem;
        let Some(commit) = of.self_marked.filter(|_| system_mutator) else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        Ok(Self::admin_audit(
            ScopePurpose::AdminAudit,
            None,
            commit,
            of.deadline,
        ))
    }

    /// (S5.8 slice 2, ruling (A): two scopes in the SAME transaction) Whether `audit` may join `primary`'s transaction
    /// as its administrative audit scope: `audit` must be the `AdminAudit` scope [`MetadataScope::for_admin_audit`]
    /// builds of `primary` (the system's stream, `primary`'s CommitId), and `primary` a system-authority mutator's scope.
    /// Both stores (`TikvTxn` and the test doubles) ask this one rule.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` otherwise.
    // SEAM-03 INV-MD-02: an audit scope joins only the system mutation it was built for
    pub fn check_admin_audit_join(
        primary: &MetadataScope,
        audit: &MetadataScope,
    ) -> Result<(), MdError> {
        let expected = Self::for_admin_audit(primary)?;
        let same = audit.purpose == ScopePurpose::AdminAudit
            && audit.domain == DomainClass::Administrative
            && audit.tenant.is_none()
            && audit.namespace.is_none()
            && audit.self_marked == expected.self_marked;
        if same {
            Ok(())
        } else {
            Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
        }
    }

    /// (S5.8 slice 2) An `IngressGroupsWrite` scope's evaluated facts; `None` for every other scope.
    pub fn ingress_write(&self) -> Option<&IngressWriteFacts> {
        match &self.facts {
            PurposeFacts::IngressWrite(f) if self.purpose == ScopePurpose::IngressGroupsWrite => {
                Some(f)
            }
            _ => None,
        }
    }

    /// (S5.8 slice 1; nv-stx5's SEAM-03 ruling of 15 November 2026, item 4) The read-only `RoleBindingRead` scope of a
    /// kernel-minted [`RoleBindingReadGrant`] (consumed: one grant, one dispatch): administrative System scope, no
    /// tenant or namespace, the grant's subject as the one principal whose `0x04` row it reaches (at the system home),
    /// the grant's deadline, not self-marked (it writes nothing). The store admits under it only what
    /// [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_role_binding_read(grant: RoleBindingReadGrant) -> Self {
        Self::role_binding_read(grant.subject(), grant.deadline())
    }

    /// (S5.8 slice 1) A test `RoleBindingRead` scope that no kernel minted, as
    /// [`MetadataScope::for_role_binding_read`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_role_binding_read(subject: PrincipalId, deadline: Deadline) -> Self {
        Self::role_binding_read(subject, deadline)
    }

    fn role_binding_read(subject: PrincipalId, deadline: Deadline) -> Self {
        Self {
            purpose: ScopePurpose::RoleBindingRead,
            binding_subject: Some(subject),
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (S4.2-C) The `SystemRoleBindingAdmin` scope of a kernel-minted [`SystemRoleBindingGrant`] (consumed: one grant,
    /// one dispatch): administrative System scope, no tenant or namespace, `actor` (the dispatch's verified principal) as
    /// the one actor whose `0x04` and AdminIdempotency `0x0B` rows it reaches, the grant's subject as the one principal
    /// granted (its `0x04` at the system home), `commit` its reconcile identity (self-marked: the binding records it),
    /// the grant's deadline. The store admits under it only what [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant and the dispatch's verified principal),
    // never from a request field
    pub fn for_system_role_binding_admin(
        grant: SystemRoleBindingGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        Self::system_role_binding_admin(grant.subject(), actor, commit, grant.deadline())
    }

    /// (S4.2-C) A test `SystemRoleBindingAdmin` scope that no kernel minted, as
    /// [`MetadataScope::for_system_role_binding_admin`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_system_role_binding_admin(
        subject: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::system_role_binding_admin(subject, actor, commit, deadline)
    }

    fn system_role_binding_admin(
        subject: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            purpose: ScopePurpose::SystemRoleBindingAdmin,
            binding_subject: Some(subject),
            profile_actor: Some(actor),
            self_marked: Some(commit),
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (S3.6 slice 1a) The `TenantCreate` scope of a kernel-minted [`TenantCreateGrant`] (consumed: one grant, one
    /// dispatch): administrative, the grant's NEW tenant as its tenant (so `insert_tenant` and the tenant rows' key
    /// encoders take it from the scope, never from a row), no namespace, `actor` (the dispatch's verified principal) as
    /// the one actor whose system-home `0x04` and AdminIdempotency `0x0B` rows it reaches, the grant's root as the one
    /// principal it creates (its `0x04` under the new tenant), `commit` its reconcile identity (self-marked: the
    /// idempotency record names it), the grant's deadline. The store admits under it only what [`crate::scope_gate`]
    /// lists for the purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant, whose IDs the kernel drew, and the
    // dispatch's verified principal), never from a request field
    pub fn for_tenant_create(
        grant: TenantCreateGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        Self::tenant_create(
            grant.tenant(),
            grant.root(),
            actor,
            commit,
            grant.deadline(),
        )
    }

    /// (S3.6 slice 1a) A test `TenantCreate` scope that no kernel minted, as [`MetadataScope::for_tenant_create`] builds
    /// one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_tenant_create(
        tenant: TenantId,
        root: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::tenant_create(tenant, root, actor, commit, deadline)
    }

    fn tenant_create(
        tenant: TenantId,
        root: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            tenant: Some(tenant),
            purpose: ScopePurpose::TenantCreate,
            binding_subject: Some(root),
            profile_actor: Some(actor),
            self_marked: Some(commit),
            ..Self::cluster_session_read(deadline)
        }
    }

    /// (S3.6 slice 1b) The `NamespaceCreate` scope of a kernel-minted [`NamespaceCreateGrant`] (consumed: one grant, one
    /// dispatch): namespace domain, the grant's tenant (the dispatch's chain) and NEW namespace (so the namespace rows'
    /// key encoders take both from the scope, never from a row), `actor` (the dispatch's verified principal) as the one
    /// actor whose system-home `0x04` and AdminIdempotency `0x0B` rows it reaches, `commit` its reconcile identity
    /// (self-marked: the idempotency record names it), the grant's deadline. The store admits under it only what
    /// [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant, whose namespace the kernel drew, and the
    // dispatch's verified principal), never from a request field
    pub fn for_namespace_create(
        grant: NamespaceCreateGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        Self::namespace_create(grant.scope(), actor, commit, grant.deadline())
    }

    /// (S3.6 slice 1b) A test `NamespaceCreate` scope that no kernel minted, as [`MetadataScope::for_namespace_create`]
    /// builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_namespace_create(
        scope: NamespaceScope,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::namespace_create(scope, actor, commit, deadline)
    }

    fn namespace_create(
        scope: NamespaceScope,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            domain: DomainClass::Namespace,
            tenant: Some(scope.tenant),
            namespace: Some(scope.namespace),
            purpose: ScopePurpose::NamespaceCreate,
            profile_actor: Some(actor),
            self_marked: Some(commit),
            ..Self::cluster_session_read(deadline)
        }
    }

    fn from_parts(p: ScopeParts, purpose: ScopePurpose) -> Result<Self, MdError> {
        if purpose != ScopePurpose::ObjectIo {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(Self::build(p, purpose, None))
    }

    fn build(p: ScopeParts, purpose: ScopePurpose, operation: Option<OperationCode>) -> Self {
        Self {
            domain: DomainClass::Namespace,
            tenant: Some(p.tenant),
            namespace: Some(p.namespace),
            principal: p.principal,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose,
            policy_generation: p.policy_generation,
            namespace_epoch: p.namespace_epoch,
            budget: OBJECT_IO_BUDGET,
            deadline: p.deadline,
            operation,
            self_marked: None,
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// The context's SEAM-07 §3.9 operation (`None` only for a test `ObjectIo` scope that no context made).
    pub fn operation(&self) -> Option<OperationCode> {
        self.operation
    }

    pub fn domain(&self) -> DomainClass {
        self.domain
    }
    pub fn tenant_id(&self) -> Option<TenantId> {
        self.tenant
    }
    pub fn namespace_id(&self) -> Option<NamespaceId> {
        self.namespace
    }
    /// (P9 9b-1) A `ClusterBootstrap` scope's CommitId, which the row it writes records; `None` for every other scope.
    pub fn self_marked_commit(&self) -> Option<&CommitId> {
        self.self_marked.as_ref()
    }
    /// (KMS 2e (ii-a2)) A `NamespaceProfileAdmin` scope's actor, whose Idempotency `0x0B` rows alone it reaches; `None`
    /// for every other scope.
    pub fn profile_actor(&self) -> Option<&PrincipalId> {
        self.profile_actor.as_ref()
    }
    /// (S4.18 T4-3a) A `RestoreStage` scope's one restore; `None` for every other scope.
    pub fn stage_restore(&self) -> Option<&nv_stx_types::id::RestoreId> {
        match &self.facts {
            PurposeFacts::RestoreStage(r) if self.purpose == ScopePurpose::RestoreStage => Some(r),
            _ => None,
        }
    }
    /// (S4.19 T3) A `BucketOwnershipAdmin` scope's one bucket; `None` for every other scope.
    pub fn ownership_bucket(&self) -> Option<&BucketId> {
        match &self.facts {
            PurposeFacts::BucketOwnership(b) => Some(b),
            _ => None,
        }
    }
    /// (S2.7 task 3) A `BindingAdmin` scope's one bucket; (S85) a `BindingState` scope's bucket; `None` for every other
    /// scope.
    pub fn binding_bucket(&self) -> Option<&BucketId> {
        self.binding_bucket.as_ref()
    }
    /// (S85) A `BindingState` scope's binding; `None` for every other scope.
    pub fn state_binding(&self) -> Option<&BindingId> {
        match &self.facts {
            PurposeFacts::BindingState(b) => Some(b),
            _ => None,
        }
    }

    /// (S4.7 slice 5) A `RoleBindingAdmin` create scope's subject (the one other `0x04` row it reaches); `None` for
    /// every other scope.
    pub fn binding_subject(&self) -> Option<&PrincipalId> {
        self.binding_subject.as_ref()
    }

    /// (WP-D3-19 task 2) A `LimitsAdmin` scope's namespace target (`None`: the tenant's own document, or not a
    /// `LimitsAdmin` scope).
    pub fn limits_namespace(&self) -> Option<NamespaceId> {
        self.limits_namespace
    }

    /// (S4.20 slice 1) An `LbAdapter` meter-append scope's producer, whose Idempotency `0x0B` rows alone it reaches;
    /// `None` for every other scope.
    pub fn meter_producer(&self) -> Option<&ProducerId> {
        self.meter_producer.as_ref()
    }

    /// (S4.20 slice 1; SEAM-03 owner nv-stx5's ruling Q2) The `LbAdapter` scope of one accepted `AppendMeterCheckpoint`
    /// (§3.16): `scope` is the namespace the peer's ServiceAssignment names, `producer` the `ProducerId` recorded for
    /// the authenticated peer's node, kind and index (never the request's own field, unchecked), `commit` its reconcile
    /// identity (self-marked: the idempotency record names it). The store admits under it only what
    /// [`ScopePurpose::LbAdapter`] names ([`crate::scope_gate`]): outbox partition 0 (event insert-if-absent, head get
    /// and compare-and-set), `producer`'s own `0x0B` rows (get, insert-if-absent; and (S4.21 task 5) the retention
    /// bound's guarded point delete of one such meter row read in the same transaction, beside its own insert) and the
    /// NsPolicy stripe 0 get.
    ///
    /// **Sealed door.** Compiled only with the `mint-lb-meter` feature, which `layers.toml` `[mint]` grants to CP-019
    /// alone (`check-layers`, SEAM-01 INV-WS-40); CP-019 calls it only inside its adapter's meter path, after the §3.16
    /// acceptance rule, and exposes no way to build one.
    // SEAM-03 INV-MD-61: the adapter's one write runs under this narrow scope, built from the acceptance rule's facts
    #[cfg(any(test, feature = "mint-lb-meter"))]
    #[doc(hidden)]
    pub fn for_lb_meter_append(
        scope: NamespaceScope,
        producer: ProducerId,
        deadline: Deadline,
        commit: CommitId,
    ) -> Self {
        let mut s = Self::build(
            ScopeParts {
                tenant: scope.tenant,
                namespace: scope.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::LbAdapter,
            None,
        );
        s.self_marked = Some(commit);
        s.meter_producer = Some(producer);
        s
    }

    /// (S4.20 P1b-1; SEAM-03 owner nv-stx5's ruling B1-B5) The `ProviderOwnedRecords` scope (purpose 47) of a
    /// kernel-minted [`ProviderOwnedRecordsGrant`] (consumed: one grant, one dispatch): the grant's tenant, namespace,
    /// epoch and policy generation, no principal (the actor is the grant's minting instance), the grant's deadline,
    /// `commit` its reconcile identity (self-marked). `consumer` is the provider's own outbox consumer and `families` its
    /// administrative families, both the minting storage's static table row for [`ProviderOwnedRecordsGrant::provider`]:
    /// the only cursor rows and the only families the store admits a write of ([`crate::scope_gate`]).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when `consumer` is not a valid consumer ID (1..=64 printable ASCII bytes) or `families` is
    /// empty.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant) and the storage's static table, never
    // from a request field
    pub fn for_provider_owned_records(
        grant: ProviderOwnedRecordsGrant,
        commit: CommitId,
        consumer: &str,
        families: &[u8],
    ) -> Result<Self, MdError> {
        let s = grant.scope();
        Self::provider_owned_records(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            commit,
            consumer,
            families,
        )
    }

    /// (S4.20 P1b-1) A test `ProviderOwnedRecords` scope that no kernel minted, as
    /// [`MetadataScope::for_provider_owned_records`] builds one, at the first epoch and policy generation.
    /// `test-doubles` only.
    ///
    /// # Errors
    /// As [`MetadataScope::for_provider_owned_records`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_provider_owned_records(
        ns: NamespaceScope,
        commit: CommitId,
        consumer: &str,
        families: &[u8],
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        Self::provider_owned_records(
            ScopeParts {
                tenant: ns.tenant,
                namespace: ns.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            commit,
            consumer,
            families,
        )
    }

    fn provider_owned_records(
        p: ScopeParts,
        commit: CommitId,
        consumer: &str,
        families: &[u8],
    ) -> Result<Self, MdError> {
        if !outbox::consumer_id_ok(consumer) || families.is_empty() {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut s = Self::build(p, ScopePurpose::ProviderOwnedRecords, None);
        s.delivery_consumer = Some(consumer.to_owned());
        s.self_marked = Some(commit);
        s.facts = PurposeFacts::ProviderOwnedRecords(Box::new(OwnedFamilies(families.to_vec())));
        Ok(s)
    }

    /// (S4.20 P3) A `ProviderOwnedRecords` scope ([`Self::for_provider_owned_records`]) for a provider's ROUTE commit,
    /// naming `actor`, the dispatch's verified principal (field 4, checked by the minting storage against the dispatch
    /// chain): it may then also read and insert `actor`'s own namespace Idempotency `0x0B` rows and append one T1
    /// `audit.required` event on outbox partition 0 in the same transaction (the route's idempotency record and audit
    /// row, SEAM-17 §3.6 "Storage"; [`crate::scope_gate`]). A tick scope names no actor and writes none of them.
    ///
    /// # Errors
    /// As [`Self::for_provider_owned_records`].
    // SEAM-03 INV-MD-02: the actor is the dispatch's verified principal, never a body field
    pub fn for_provider_owned_route_records(
        grant: ProviderOwnedRecordsGrant,
        commit: CommitId,
        consumer: &str,
        families: &[u8],
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        let mut s = Self::for_provider_owned_records(grant, commit, consumer, families)?;
        s.profile_actor = Some(actor);
        Ok(s)
    }

    /// (S4.20 P3) [`Self::for_provider_owned_route_records`] over a test scope no kernel minted
    /// ([`Self::for_test_provider_owned_records`]). `test-doubles` only.
    ///
    /// # Errors
    /// As [`Self::for_test_provider_owned_records`].
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_provider_owned_route_records(
        ns: NamespaceScope,
        commit: CommitId,
        consumer: &str,
        families: &[u8],
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Result<Self, MdError> {
        let mut s =
            Self::for_test_provider_owned_records(ns, commit, consumer, families, deadline)?;
        s.profile_actor = Some(actor);
        Ok(s)
    }

    /// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C1-C6) The `ProviderOwnedRead` scope (purpose 50) of a kernel-minted
    /// [`ProviderOwnedReadGrant`] (consumed: one grant, one dispatch): the grant's tenant, namespace, epoch and policy
    /// generation, no principal (the actor is the grant's minting instance), the grant's deadline. `families` is the
    /// minting storage's static (provider, origin) table row: the only administrative families the store admits a
    /// read of ([`crate::scope_gate`]). It writes nothing, so it carries no commit identity.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when `families` is empty.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant) and the storage's static table, never
    // from a request field
    pub fn for_provider_owned_read(
        grant: ProviderOwnedReadGrant,
        families: &[u8],
    ) -> Result<Self, MdError> {
        let s = grant.scope();
        Self::provider_owned_read(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            families,
        )
    }

    /// (S4.20 P4b2; SEAM-03 §3.3, CT-MD-61) The `MeteringReconcile` scope (purpose 9) of a kernel-minted
    /// [`ProviderOwnedReadGrant`] (consumed: one grant, one dispatch), built exactly as
    /// [`MetadataScope::for_provider_owned_read`] builds its scope (the grant's tenant, namespace, epoch, policy
    /// generation and deadline, no principal): the reconciliation create's read of its one namespace's
    /// UsageCounterShard `0x61` rows. The gate admits it a get or range read of `0x61` and `0x63` only, and no write.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    #[must_use]
    pub fn for_metering_reconcile_read(grant: ProviderOwnedReadGrant) -> Self {
        let s = grant.scope();
        Self::build(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            ScopePurpose::MeteringReconcile,
            None,
        )
    }

    /// (S4.20 P4b2) A test `MeteringReconcile` scope that no kernel minted, at the first epoch and policy generation.
    /// `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    #[must_use]
    pub fn for_test_metering_reconcile_read(ns: NamespaceScope, deadline: Deadline) -> Self {
        Self::build(
            ScopeParts {
                tenant: ns.tenant,
                namespace: ns.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            ScopePurpose::MeteringReconcile,
            None,
        )
    }

    /// (S4.20 P1b-3a) A test `ProviderOwnedRead` scope that no kernel minted, as
    /// [`MetadataScope::for_provider_owned_read`] builds one, at the first epoch and policy generation. `test-doubles`
    /// only.
    ///
    /// # Errors
    /// As [`MetadataScope::for_provider_owned_read`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_provider_owned_read(
        ns: NamespaceScope,
        families: &[u8],
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        Self::provider_owned_read(
            ScopeParts {
                tenant: ns.tenant,
                namespace: ns.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            families,
        )
    }

    fn provider_owned_read(p: ScopeParts, families: &[u8]) -> Result<Self, MdError> {
        if families.is_empty() {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut s = Self::build(p, ScopePurpose::ProviderOwnedRead, None);
        s.facts = PurposeFacts::ProviderOwnedRecords(Box::new(OwnedFamilies(families.to_vec())));
        Ok(s)
    }

    /// (S4.20 P1b-1) A `ProviderOwnedRecords` scope's administrative families (its storage's table row), and (P1b-3a) a
    /// `ProviderOwnedRead` scope's; empty for every other scope.
    // SEAM-03 INV-MD-02: purpose-checked, so no other scope's facts answer as families
    pub fn owned_families(&self) -> &[u8] {
        match &self.facts {
            PurposeFacts::ProviderOwnedRecords(f)
                if matches!(
                    self.purpose,
                    ScopePurpose::ProviderOwnedRecords | ScopePurpose::ProviderOwnedRead
                ) =>
            {
                f.0.as_slice()
            }
            _ => &[],
        }
    }

    /// (S4.20 P1b-2a; SEAM-03 owner nv-stx5's R1) The `OutboxConsumerRegister` scope (purpose 49) of a kernel-minted
    /// [`OutboxConsumerRegisterGrant`] (consumed: one grant, one registration): the grant's tenant, namespace, epoch and
    /// policy generation, no principal (the actor is the grant's minting instance), the grant's deadline, `commit` its
    /// reconcile identity (self-marked), and the grant's pinned consumer, the only one whose absent rows the store
    /// admits an insert of ([`crate::scope_gate`]).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` when the grant's consumer is not a valid consumer ID (1..=64 printable ASCII bytes).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_outbox_consumer_register(
        grant: OutboxConsumerRegisterGrant,
        commit: CommitId,
    ) -> Result<Self, MdError> {
        let s = grant.scope();
        Self::outbox_consumer_register(
            ScopeParts {
                tenant: s.tenant,
                namespace: s.namespace,
                principal: None,
                policy_generation: grant.policy_generation(),
                namespace_epoch: grant.namespace_epoch(),
                deadline: grant.deadline(),
            },
            commit,
            grant.consumer(),
        )
    }

    /// (S4.20 P1b-2a) A test `OutboxConsumerRegister` scope that no kernel minted, as
    /// [`MetadataScope::for_outbox_consumer_register`] builds one, at the first epoch and policy generation.
    /// `test-doubles` only.
    ///
    /// # Errors
    /// As [`MetadataScope::for_outbox_consumer_register`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_outbox_consumer_register(
        ns: NamespaceScope,
        commit: CommitId,
        consumer: &str,
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        Self::outbox_consumer_register(
            ScopeParts {
                tenant: ns.tenant,
                namespace: ns.namespace,
                principal: None,
                policy_generation: PolicyGeneration::FIRST,
                namespace_epoch: NamespaceEpoch::FIRST,
                deadline,
            },
            commit,
            consumer,
        )
    }

    fn outbox_consumer_register(
        p: ScopeParts,
        commit: CommitId,
        consumer: &str,
    ) -> Result<Self, MdError> {
        if !outbox::consumer_id_ok(consumer) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut s = Self::build(p, ScopePurpose::OutboxConsumerRegister, None);
        s.delivery_consumer = Some(consumer.to_owned());
        s.self_marked = Some(commit);
        Ok(s)
    }

    /// (WP-D3-19 task 2, S4.19 slice (b)) The `LimitsAdmin` scope of a kernel-minted [`LimitsAdminGrant`] (consumed):
    /// the grant's tenant, no principal (the actor of the write is the grant's storage instance), the grant's deadline,
    /// and `commit` as its reconcile identity (the document records it). The LimitsConfig `0x09` documents live under
    /// the tenant's administrative scope (SEAM-03 §3.4.6), whatever the target.
    /// - A namespace target: a scope of that namespace (its header), reaching the namespace's document and its tenant's,
    ///   and, as `NamespaceProfileAdmin` does, `actor`'s Idempotency `0x0B` rows and outbox partition 0, so the change,
    ///   its idempotency record and its T1 audit row commit together (SEAM-17 §3.6 "Storage", INV-MGT-12).
    /// - A tenant target: an administrative scope with no namespace, reaching the tenant's document only; no outbox
    ///   exists there, so it reads and writes nothing else.
    ///
    /// The gate admits nothing more ([`crate::scope_gate`]). `actor` is the dispatch's principal (SEAM-17 §3.2.1 field
    /// 4); it only narrows which `0x0B` rows the scope reaches, never what the grant admits.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_limits_admin(grant: LimitsAdminGrant, commit: CommitId, actor: PrincipalId) -> Self {
        let mut s = Self::limits_admin(
            grant.tenant(),
            grant.namespace(),
            grant.deadline(),
            commit,
            Some(actor),
        );
        // (S4.19 T3 user grant) the grant's user, if any: the TenantUser target or a user install (gate pins below)
        s.target_user = grant.user();
        s
    }

    /// (WP-D3-19 task 2) A test `LimitsAdmin` scope that no kernel minted, as [`MetadataScope::for_limits_admin`]
    /// builds one (`actor` `None`: no `0x0B` row is reachable). `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_limits_admin(
        tenant: TenantId,
        namespace: Option<NamespaceId>,
        commit: CommitId,
        deadline: Deadline,
        actor: Option<PrincipalId>,
    ) -> Self {
        Self::limits_admin(tenant, namespace, deadline, commit, actor)
    }

    /// (S4.19 T3 user grant) A test `LimitsAdmin` scope of a user target that no kernel minted, as
    /// [`MetadataScope::for_limits_admin`] builds one from a user grant: `namespace` `None` for the TenantUser writer,
    /// `Some` for a namespace's install of `user`'s grant. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_user_limits_admin(
        tenant: TenantId,
        namespace: Option<NamespaceId>,
        user: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
        actor: Option<PrincipalId>,
    ) -> Self {
        let mut s = Self::limits_admin(tenant, namespace, deadline, commit, actor);
        s.target_user = Some(user);
        s
    }

    /// (S4.19 T3 user grant) The user a `LimitsAdmin` user target or a `BudgetGrantAdmin` 0x02 scope acts on; `None`
    /// for every other scope.
    pub fn target_user(&self) -> Option<PrincipalId> {
        self.target_user
    }

    fn limits_admin(
        tenant: TenantId,
        namespace: Option<NamespaceId>,
        deadline: Deadline,
        commit: CommitId,
        actor: Option<PrincipalId>,
    ) -> Self {
        Self {
            domain: if namespace.is_some() {
                DomainClass::Namespace
            } else {
                DomainClass::Administrative
            },
            tenant: Some(tenant),
            namespace,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::LimitsAdmin,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: Some(commit),
            profile_actor: actor,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: namespace,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S4.19, WP-D3-19 task 3) The `BudgetGrantAdmin` scope of a kernel-minted [`BudgetGrantAdminGrant`] (consumed:
    /// one grant, one dispatch): infrastructure domain, the grant's tenant, no namespace header (BudgetGrant `0x0A` rows
    /// are infrastructure records under the tenant, SEAM-21 §3.8.1), no principal (the actor of the write is the grant's
    /// storage instance), the grant's deadline, `actor` as the one principal whose `0x04` row (homed in the tenant) the
    /// owner check reads, and `commit` as its reconcile identity, so its commit is self-marked (no marker row exists in
    /// the infrastructure domain). The gate admits nothing more ([`crate::scope_gate`]).
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_budget_grant_admin(
        grant: BudgetGrantAdminGrant,
        actor: PrincipalId,
        commit: CommitId,
    ) -> Self {
        let mut s = Self::budget_grant_admin(
            grant.tenant(),
            grant.namespace(),
            grant.grant_kind(),
            actor,
            commit,
            grant.deadline(),
        );
        // (S4.19 T3 user grant) a 0x02 grant's principal (the kernel paired kind and user)
        s.target_user = grant.user();
        s
    }

    /// (S4.19 T3) A test `BudgetGrantAdmin` scope that no kernel minted, as [`MetadataScope::for_budget_grant_admin`]
    /// builds one. `test-doubles` only, like [`MetadataScope::for_test`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_budget_grant_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        grant_kind: u8,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::budget_grant_admin(tenant, namespace, grant_kind, actor, commit, deadline)
    }

    /// (S4.19 T3 user grant) A test `BudgetGrantAdmin` scope of a 0x02 grant of `user`, as
    /// [`MetadataScope::for_budget_grant_admin`] builds one from a kernel grant of kind 0x02. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_principal_budget_grant_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        user: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        let mut s = Self::budget_grant_admin(
            tenant,
            namespace,
            crate::records::budget_grant::GRANT_KIND_PRINCIPAL_NAMESPACE,
            actor,
            commit,
            deadline,
        );
        s.target_user = Some(user);
        s
    }

    fn budget_grant_admin(
        tenant: TenantId,
        namespace: NamespaceId,
        grant_kind: u8,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            domain: DomainClass::Infrastructure,
            tenant: Some(tenant),
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::BudgetGrantAdmin,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: Some(commit),
            profile_actor: Some(actor),
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: Some((vec![namespace], grant_kind)),
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S4.19 T1 slice 3; SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C2-C5) The read-only
    /// `TenantInventoryRead` scope of a kernel-minted [`TenantInventoryReadGrant`] (consumed: one grant, one dispatch):
    /// Administrative, the grant's tenant, no namespace, no principal context, the grant's deadline, not self-marked (it
    /// writes nothing). `actor` is the dispatch's principal (SEAM-17 §3.2.1 field 4): the owner check reads its `0x04`
    /// under the tenant. The store admits under it only what [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C5) built only from verified authority
    // (the kernel's grant), never from a request field
    pub fn for_tenant_inventory_read(grant: TenantInventoryReadGrant, actor: PrincipalId) -> Self {
        Self::tenant_inventory_read(Some(grant.tenant()), grant.deadline(), actor)
    }

    /// (S4.19 T1 slice 3) A test `TenantInventoryRead` scope that no kernel minted, as
    /// [`MetadataScope::for_tenant_inventory_read`] builds one; `tenant` `None` builds the tenantless shape no product
    /// constructor builds, so the gate's refusal of it can be shown. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_tenant_inventory_read(
        tenant: Option<TenantId>,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        Self::tenant_inventory_read(tenant, deadline, actor)
    }

    /// (S4.10 P2 (a)) A test `CredentialReset` scope that no kernel minted: Administrative, of `tenant` (`None` builds
    /// the tenantless shape the gate refuses), naming `target` and self-marked with `commit`. The product constructor
    /// arrives with parts (b) and (c) from a kernel-minted grant. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_credential_reset(
        tenant: Option<TenantId>,
        target: PrincipalId,
        deadline: Deadline,
        commit: CommitId,
    ) -> Self {
        Self::credential_reset(tenant, target, deadline, commit)
    }

    /// (S4.10 P2 (c)) The `CredentialReset` scope of a kernel-minted [`CredentialResetRedeemGrant`] (consumed: one
    /// grant, one redeem): Administrative, of the grant's tenant, naming its target, self-marked with `commit`.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grant), never from a request field
    pub fn for_credential_reset(grant: CredentialResetRedeemGrant, commit: CommitId) -> Self {
        Self::credential_reset(
            Some(grant.tenant()),
            grant.target(),
            grant.deadline(),
            commit,
        )
    }

    fn credential_reset(
        tenant: Option<TenantId>,
        target: PrincipalId,
        deadline: Deadline,
        commit: CommitId,
    ) -> Self {
        Self {
            purpose: ScopePurpose::CredentialReset,
            profile_actor: None,
            self_marked: Some(commit),
            target_user: Some(target),
            ..Self::tenant_inventory_read(tenant, deadline, target)
        }
    }

    /// (S4.10 P2 (b)) The `CredentialResetIssue` scope of a kernel-minted [`CredentialResetIssueGrant`] (consumed: one
    /// grant, one scope): Administrative, of the grant's tenant, naming its target, the dispatch's `actor` (its
    /// AdminIdempotency actor and the principal CP-019 decides on) and self-marked with `commit`.
    pub fn for_credential_reset_issue(
        grant: CredentialResetIssueGrant,
        commit: CommitId,
        actor: PrincipalId,
    ) -> Self {
        Self::credential_reset_issue(
            grant.tenant(),
            grant.target(),
            actor,
            commit,
            grant.deadline(),
        )
    }

    /// (S4.10 P2 (b)) A test `CredentialResetIssue` scope that no kernel minted, as
    /// [`MetadataScope::for_credential_reset_issue`] builds one. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_credential_reset_issue(
        tenant: TenantId,
        target: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self::credential_reset_issue(tenant, target, actor, commit, deadline)
    }

    fn credential_reset_issue(
        tenant: TenantId,
        target: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Self {
        Self {
            purpose: ScopePurpose::CredentialResetIssue,
            self_marked: Some(commit),
            target_user: Some(target),
            ..Self::tenant_inventory_read(Some(tenant), deadline, actor)
        }
    }

    fn tenant_inventory_read(
        tenant: Option<TenantId>,
        deadline: Deadline,
        actor: PrincipalId,
    ) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant,
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::TenantInventoryRead,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: None,
            profile_actor: Some(actor),
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// (S4.19 T3) A `BudgetGrantAdmin` scope's grant: the namespace and SEAM-21 `grant_kind` it may write; `None` for
    /// every other scope and (S4.19 T3 multi-namespace user grant) for a batch issue scope of several namespaces, so a
    /// caller that expects one grant never mistakes a batch scope for one.
    pub fn budget_grant(&self) -> Option<(NamespaceId, u8)> {
        match &self.budget_grant {
            Some((namespaces, kind)) => match namespaces.as_slice() {
                [one] => Some((*one, *kind)),
                _ => None,
            },
            None => None,
        }
    }

    /// (S4.19 T3 multi-namespace user grant) A `BudgetGrantAdmin` scope's namespaces, in its grants' order, and its
    /// `grant_kind`; `None` for every other scope.
    pub fn budget_grant_namespaces(&self) -> Option<(&[NamespaceId], u8)> {
        self.budget_grant
            .as_ref()
            .map(|(namespaces, kind)| (namespaces.as_slice(), *kind))
    }

    /// (S4.19 T1 slice 5; SEAM-03 owner nv-stx5, purpose 44) The read-only `SystemInventoryRead` scope of a
    /// kernel-minted [`SystemInventoryReadGrant`] (consumed: one grant, one dispatch): Administrative, no tenant, no
    /// namespace, no principal context and no actor (the decision was the agent's System evaluate, before the
    /// transaction), the grant's deadline, not self-marked (it writes nothing). The store admits under it only what
    /// [`crate::scope_gate`] lists for the purpose.
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) built only from verified authority (the kernel's grant), never
    // from a request field
    pub fn for_system_inventory_read(grant: SystemInventoryReadGrant) -> Self {
        Self::system_inventory_read(None, grant.deadline())
    }

    /// (S4.19 T1 slice 5) A test `SystemInventoryRead` scope that no kernel minted, as
    /// [`MetadataScope::for_system_inventory_read`] builds one; `tenant` `Some` builds a tenant-carrying shape no product
    /// constructor builds, so the gate's refusal of it can be shown. `test-doubles` only.
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_system_inventory_read(tenant: Option<TenantId>, deadline: Deadline) -> Self {
        Self::system_inventory_read(tenant, deadline)
    }

    fn system_inventory_read(tenant: Option<TenantId>, deadline: Deadline) -> Self {
        Self {
            domain: DomainClass::Administrative,
            tenant,
            namespace: None,
            principal: None,
            delivery_consumer: None,
            authority: AuthorityKind::Kernel,
            purpose: ScopePurpose::SystemInventoryRead,
            policy_generation: PolicyGeneration::FIRST,
            namespace_epoch: NamespaceEpoch::FIRST,
            budget: OBJECT_IO_BUDGET,
            deadline,
            operation: None,
            self_marked: None,
            profile_actor: None,
            binding_bucket: None,
            binding_subject: None,
            limits_namespace: None,
            meter_producer: None,
            job_mint: None,
            budget_grant: None,
            target_user: None,
            facts: PurposeFacts::None,
        }
    }

    /// The `(tenant, namespace)` header of a namespace scope.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a scope with no namespace (a system-scope administrative scope): no key is ever built
    /// from a zero ID.
    fn ns_header(&self) -> Result<(&TenantId, &NamespaceId), MdCodecError> {
        match (self.domain, &self.tenant, &self.namespace) {
            (DomainClass::Namespace, Some(t), Some(n)) => Ok((t, n)),
            _ => Err(MdCodecError::ScopeViolation("not a namespace scope")),
        }
    }
    /// The context's principal; `None` for a scope built from an outbox grant (S6.25 (F)), which names none.
    pub fn principal(&self) -> Option<&PrincipalContext> {
        self.principal.as_ref()
    }
    /// (S6.25 (F)) A `FeedDelivery` scope's own consumer ID; `None` for every other scope.
    pub fn delivery_consumer(&self) -> Option<&str> {
        self.delivery_consumer.as_deref()
    }
    pub fn authority(&self) -> AuthorityKind {
        self.authority
    }
    pub fn purpose(&self) -> ScopePurpose {
        self.purpose
    }
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
    pub fn namespace_epoch(&self) -> NamespaceEpoch {
        self.namespace_epoch
    }
    pub fn budget(&self) -> QueryBudget {
        self.budget
    }
    pub fn deadline(&self) -> Deadline {
        self.deadline
    }

    /// A key builder under this scope's `(tenant, namespace)` header (INV-MD-02, -04, -06).
    fn key(&self, family: u8) -> Result<KeyBuf, MdCodecError> {
        let (t, n) = self.ns_header()?;
        KeyBuf::namespace(t.as_bytes(), n.as_bytes(), family)
    }
}

/// §3.7a `RecordKey`: a typed key encoded through `KeyBuf` under the scope's header, so every key is built by this
/// crate (INV-MD-06) and its tenant and namespace come only from the scope (INV-MD-02).
pub trait RecordKey: Send + Sync {
    /// The encoded key bytes under `scope`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` or `MD_BOUND_EXCEEDED` from the key codec.
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError>;
}

/// ObjectHead `0x10` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHeadKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
}

/// ObjectVersion `0x11` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersionKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
}

/// ObjectVersionOrder `0x19` key (newest first by `inv_u64(version_seq)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersionOrderKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub version_seq: u64,
}

/// PublicationMarker `0x16` key. Where it lives is the caller's typed choice (D37 K1, K-6), never derived from the
/// marker body: an object publication's marker is grouped under its object (`0xE7 ‖ bucket ‖ esc(key) ‖ 0x16 ‖
/// commit_id`); a commit of no object (bucket and principal admin, the audit sealer, the committed feed, the reclaim
/// cursor) keeps `0x16 ‖ commit_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicationMarkerKey {
    Object {
        bucket: BucketId,
        key: ObjectKey,
        commit: CommitId,
    },
    Standalone {
        commit: CommitId,
    },
}

impl PublicationMarkerKey {
    /// The commit the marker settles.
    #[must_use]
    pub fn commit(&self) -> CommitId {
        match self {
            Self::Object { commit, .. } | Self::Standalone { commit } => *commit,
        }
    }
}

/// The marker a writing commit puts (INV-MD-60), with the placement its caller chose (D37 K1, K-6):
/// [`MarkerPut::object`] for an object publication, [`MarkerPut::standalone`] for a commit of no object. The key's
/// commit is always the body's `commit_id`; an object marker's bucket and key are the body's own, checked here.
#[derive(Clone, Debug, PartialEq)]
pub struct MarkerPut {
    key: PublicationMarkerKey,
    body: PublicationMarker,
}

impl MarkerPut {
    /// An object publication's marker, grouped under the object the body names.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when the body's `commit_id`, `bucket_id` or `key` is not a valid ID or object key.
    pub fn object(body: PublicationMarker) -> Result<Self, MdError> {
        let commit = marker_commit(&body)?;
        let bucket = <[u8; 16]>::try_from(body.bucket_id.as_slice())
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok())
            .ok_or(MdCodecError::ValueMalformed(
                "object marker names no bucket",
            ))?;
        let key = ObjectKey::from_wire_bytes(&body.key)
            .map_err(|_| MdCodecError::ValueMalformed("object marker names no object key"))?;
        Ok(Self {
            key: PublicationMarkerKey::Object {
                bucket,
                key,
                commit,
            },
            body,
        })
    }

    /// [`Self::object`] from typed parts: the body's `commit_id`, `bucket_id` and `key` are set from them, so they
    /// always agree with the key.
    #[must_use]
    pub fn object_of(
        bucket: BucketId,
        key: ObjectKey,
        commit: CommitId,
        mut body: PublicationMarker,
    ) -> Self {
        body.commit_id = commit.as_bytes().to_vec();
        body.bucket_id = bucket.as_bytes().to_vec();
        body.key = key.as_bytes().to_vec();
        Self {
            key: PublicationMarkerKey::Object {
                bucket,
                key,
                commit,
            },
            body,
        }
    }

    /// S6.23 slice D2-1 (Z′): the `Abandoned` marker that withdraws `commit`, an answered PUT of `key` at `generation`
    /// whose publication was given up, queued by a later DELETE of the key in its own transaction
    /// ([`GuardedTxn::withdraw`]).
    #[must_use]
    pub fn withdrawal_of(
        bucket: BucketId,
        key: ObjectKey,
        commit: CommitId,
        generation: InternalGenerationId,
    ) -> Self {
        Self::object_of(
            bucket,
            key,
            commit,
            PublicationMarker {
                commit_id: Vec::new(),
                outcome: bodies::MarkerOutcome::Abandoned as i32,
                bucket_id: Vec::new(),
                key: Vec::new(),
                generation: generation.as_bytes().to_vec(),
                expires_after_ns: 0,
            },
        )
    }

    /// The marker of a commit that publishes no object (bucket and principal admin, the audit sealer, the committed
    /// feed, the reclaim cursor): `0x16 ‖ commit_id`, whatever the body's bucket and key say.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when the body's `commit_id` is not a valid `CommitId`.
    pub fn standalone(body: PublicationMarker) -> Result<Self, MdError> {
        Ok(Self {
            key: PublicationMarkerKey::Standalone {
                commit: marker_commit(&body)?,
            },
            body,
        })
    }

    #[must_use]
    pub fn key(&self) -> &PublicationMarkerKey {
        &self.key
    }

    #[must_use]
    pub fn body(&self) -> &PublicationMarker {
        &self.body
    }
}

/// Commits `txn` with `marker` at the placement `place` gives ([`MarkerPut::object`] or [`MarkerPut::standalone`]),
/// the caller's explicit choice; a marker that does not form rolls the transaction back and nothing commits.
///
/// # Errors
/// `place`'s refusal (after the rollback) or [`GuardedTxn::commit`]'s.
pub async fn commit_placed<T: GuardedTxn>(
    txn: T,
    place: fn(PublicationMarker) -> Result<MarkerPut, MdError>,
    marker: PublicationMarker,
) -> Result<CommitOutcome, MdError> {
    match place(marker) {
        Ok(m) => txn.commit(Some(m)).await,
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// S6.23 slice D2-1: what [`GuardedTxn::withdraw`] accepts, an object marker whose outcome is `Abandoned`; a
/// `Committed` one is written only by its own publication (SEAM-03 INV-MD-60).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for any other outcome or a standalone placement.
pub fn check_withdrawal(m: &MarkerPut) -> Result<(), MdError> {
    if m.body.outcome != bodies::MarkerOutcome::Abandoned as i32 {
        return Err(MdCodecError::ValueMalformed("a withdrawal marker is not Abandoned").into());
    }
    if !matches!(m.key, PublicationMarkerKey::Object { .. }) {
        return Err(MdCodecError::ValueMalformed("a withdrawal marker names no object").into());
    }
    Ok(())
}

fn marker_commit(body: &PublicationMarker) -> Result<CommitId, MdError> {
    <[u8; 16]>::try_from(body.commit_id.as_slice())
        .ok()
        .and_then(|b| CommitId::from_bytes(b).ok())
        .ok_or_else(|| MdCodecError::ValueMalformed("marker commit_id is not a CommitId").into())
}

/// The scope of a PolicyStripe `0x05` row (§3.4.4): the namespace (zero `scope_id`) or one bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripeScope {
    Namespace,
    Bucket(BucketId),
}

/// PolicyStripe `0x05` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyStripeKey {
    pub scope: StripeScope,
    pub stripe: u16,
}

/// The version release row: ProcessingState `0x81` with the all-zero binding (§3.6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionReleaseRowKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
}

impl ReadSetKey for ObjectHeadKey {
    const FAMILY: u8 = FAMILY_OBJECT_HEAD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?.esc(self.key.as_bytes());
        Ok(())
    }
}

/// The ObjectGroup `0xE7` prefix of `(bucket, key)` followed by the logical `family` (D37 K1, K-6): the one builder of
/// every grouped key, so an object's version, order, release row, lock and marker share one key range.
fn group_start(
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    bucket: &BucketId,
    key: &ObjectKey,
    family: u8,
) -> Result<KeyBuf, MdError> {
    Ok(KeyBuf::object_group(
        tenant,
        namespace,
        bucket.as_bytes(),
        key.as_bytes(),
        family,
    )?)
}

impl ReadSetKey for ObjectVersionKey {
    const FAMILY: u8 = FAMILY_OBJECT_VERSION;
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        group_start(tenant, namespace, &self.bucket, &self.key, Self::FAMILY)
    }
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.generation.as_bytes())?;
        Ok(())
    }
}

impl RecordKey for ObjectVersionOrderKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        let (t, n) = scope.ns_header()?;
        let mut k = group_start(
            t.as_bytes(),
            n.as_bytes(),
            &self.bucket,
            &self.key,
            FAMILY_OBJECT_VERSION_ORDER,
        )?;
        k.inv_u64(self.version_seq);
        Ok(k.finish()?)
    }
}

impl RecordKey for PublicationMarkerKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        let k = match self {
            // D37 K1 (K-6): an object publication's marker lives in its object's group, so it shares the publication's
            // region; a marker of no object stays at `0x16 commit_id`
            Self::Object {
                bucket,
                key,
                commit,
            } => {
                let (t, n) = scope.ns_header()?;
                let mut k = group_start(
                    t.as_bytes(),
                    n.as_bytes(),
                    bucket,
                    key,
                    FAMILY_PUBLICATION_MARKER,
                )?;
                k.id(commit.as_bytes())?;
                k
            }
            Self::Standalone { commit } => {
                let mut k = scope.key(FAMILY_PUBLICATION_MARKER)?;
                k.id(commit.as_bytes())?;
                k
            }
        };
        Ok(k.finish()?)
    }
}

impl ReadSetKey for PolicyStripeKey {
    const FAMILY: u8 = FAMILY_POLICY_STRIPE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if self.stripe >= STRIPES {
            return Err(MdCodecError::KeyMalformed("policy stripe outside 0..S").into());
        }
        match self.scope {
            StripeScope::Namespace => k.u8(STRIPE_SCOPE_NAMESPACE).id_or_zero(None)?,
            StripeScope::Bucket(b) => k.u8(STRIPE_SCOPE_BUCKET).id(b.as_bytes())?,
        }
        .u16(self.stripe);
        Ok(())
    }
}

/// A namespace-domain key of the `ReadPolicyState` read set: one tail writer behind both [`RecordKey::encode`] (under
/// a `MetadataScope`) and [`NamespaceKey::encode_in`] (under an endpoint's `NamespaceScope`), so the two give the same
/// bytes by construction.
trait ReadSetKey {
    const FAMILY: u8;
    /// The key up to the family's tuple: `header ‖ FAMILY`, or, for a family grouped under its object (D37 K1, K-6),
    /// the ObjectGroup prefix `header ‖ 0xE7 ‖ bucket_id ‖ esc(key) ‖ FAMILY`.
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        Ok(KeyBuf::namespace(tenant, namespace, Self::FAMILY)?)
    }
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError>;
}

/// SEAM-03 0.17 (§3.16 skeleton item (d), OD-MD-30): a typed key CP-019's LB adapter builds under the endpoint's
/// `(tenant, namespace)` after the §3.16 acceptance rule, with no `MetadataScope`. A key confers no authority (only
/// CP-019 holds TiKV credentials), and every value read under it still passes the §3.5 owner check (INV-MD-05).
pub trait NamespaceKey: RecordKey {
    /// The key bytes under `ns`: exactly what [`RecordKey::encode`] gives under a scope of `ns`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` or `MD_BOUND_EXCEEDED` from the key codec.
    fn encode_in(&self, ns: &NamespaceScope) -> Result<Vec<u8>, MdError>;
}

macro_rules! read_set_key {
    ($($key:ty),* $(,)?) => {$(
        impl RecordKey for $key {
            fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
                let (t, n) = scope.ns_header()?;
                let mut k = self.start(t.as_bytes(), n.as_bytes())?;
                self.tail(&mut k)?;
                Ok(k.finish()?)
            }
        }
        impl NamespaceKey for $key {
            fn encode_in(&self, ns: &NamespaceScope) -> Result<Vec<u8>, MdError> {
                // SEAM-03 INV-MD-06 OD-MD-30: the same typed builder; the namespace comes from the caller's endpoint
                let mut k = self.start(ns.tenant.as_bytes(), ns.namespace.as_bytes())?;
                self.tail(&mut k)?;
                Ok(k.finish()?)
            }
        }
    )*};
}

read_set_key!(
    PolicyStripeKey,
    BucketNameKey,
    BucketRecordKey,
    BucketPolicyDocumentKey,
    S3CredentialByIdKey,
    S3CredentialKey,
    // the ResolveRead read set (§3.16 skeleton item (f))
    ObjectHeadKey,
    ObjectVersionKey,
    VersionReleaseRowKey,
    ManifestPageKey,
    RecordDirectoryKey,
    RecordOwnerKey,
    RecordPinKey,
);

impl ReadSetKey for VersionReleaseRowKey {
    const FAMILY: u8 = FAMILY_PROCESSING_STATE;
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        group_start(tenant, namespace, &self.bucket, &self.key, Self::FAMILY)
    }
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // the zero binding at binding_gen 0, then the generation (the ProcessingState tuple without bucket and key)
        k.id_or_zero(None)?.u64(0).id(self.generation.as_bytes())?;
        Ok(())
    }
}

/// PublicationMarker family tag (§3.4.4 `0x16`).
pub const FAMILY_PUBLICATION_MARKER: u8 = 0x16;
/// RecordDirectory family tag (§3.4.4 `0x22`).
pub const FAMILY_RECORD_DIRECTORY: u8 = 0x22;

/// ManifestPage `0x20` key (§3.6.3): `(manifest_id, page)`, page 0 the root (0.13), in the object's group (D37 K2):
/// `0xE7 ‖ bucket ‖ esc(key) ‖ 0x20 ‖ manifest_id ‖ page`. The object is the one the manifest belongs to (a version's
/// root and chunk pages, a multipart part's pages under the upload's object), so a publication's pages share its
/// region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestPageKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub manifest: ManifestId,
    pub page: u32,
}

impl ReadSetKey for ManifestPageKey {
    const FAMILY: u8 = FAMILY_MANIFEST_PAGE;
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        group_start(tenant, namespace, &self.bucket, &self.key, Self::FAMILY)
    }
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.manifest.as_bytes())?.u32(self.page);
        Ok(())
    }
}

/// RecordDirectory `0x22` key (§3.6.3): `record_id` (0.13), in the object's group (D37 K2): `0xE7 ‖ bucket ‖
/// esc(key) ‖ 0x22 ‖ record_id`. A reader with only the record ID (the segment sweep) finds the object through the
/// record's RecordOwner `0x2B` intent row ([`RecordOwnerKey`], K-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDirectoryKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub record: RecordId,
}

impl ReadSetKey for RecordDirectoryKey {
    const FAMILY: u8 = FAMILY_RECORD_DIRECTORY;
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        group_start(tenant, namespace, &self.bucket, &self.key, Self::FAMILY)
    }
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.record.as_bytes())?;
        Ok(())
    }
}

impl Record for RecordDirectoryEntry {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_RECORD_DIRECTORY;
    const SCHEMA_ID: u16 = <RecordDirectoryEntry as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = RECORD_DIRECTORY_SCHEMA_VERSION;
    type Key = RecordDirectoryKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, RECORD_DIRECTORY_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        // SEAM-03 INV-MD-38: R9, the entry names the record it is stored under. Since D37 K2 the key is grouped under
        // the entry's object, which the body does not name, so R9 checks the key's tail: the logical family 0x22
        // followed by exactly the body's record_id
        let b = *record_id_of(&self.record_id)?.as_bytes();
        Ok(key
            .strip_suffix(&b)
            .and_then(<[u8]>::last)
            .is_some_and(|f| *f == FAMILY_RECORD_DIRECTORY))
    }
}

/// RecordOwner family tag (D37 K-2 `0x2B`).
pub const FAMILY_RECORD_OWNER: u8 = 0x2B;

/// RecordOwner `0x2B` key: `0x2B ‖ record_id`, plain (not grouped): the record's intent row, which names the object
/// group its RecordDirectory entry lives in (D37 K-2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordOwnerKey {
    pub record: RecordId,
}

impl ReadSetKey for RecordOwnerKey {
    const FAMILY: u8 = FAMILY_RECORD_OWNER;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.record.as_bytes())?;
        Ok(())
    }
}

impl Record for RecordOwner {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_RECORD_OWNER;
    const SCHEMA_ID: u16 = RECORD_OWNER_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = RECORD_OWNER_SCHEMA_VERSION;
    type Key = RecordOwnerKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, RECORD_OWNER_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<RecordOwnerKey>, MdError> {
        // SEAM-03 INV-MD-38: R9, the intent names the record it is stored under
        Ok(Some(RecordOwnerKey {
            record: record_id_of(&self.record_id)?,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(
            RecordOwnerKey {
                record: record_id_of(&self.record_id)?,
            }
            .encode_in(ns)?,
        ))
    }
}

/// RecordPin family tag (§3.4.4 `0x23`).
pub const FAMILY_RECORD_PIN: u8 = 0x23;

/// RecordPin `0x23` key (§3.4.4, §3.15; S4.2 task 4): `0x23 ‖ record_id ‖ pin_kind ‖ holder`, plain (not grouped), so a
/// sweep holding only the record ID finds every pin of the record under one prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordPinKey {
    pub record: RecordId,
    pub kind: crate::records::record_directory::PinKind,
    /// The holder's 16-byte ID, of the kind `kind` names (never all zero).
    pub holder: [u8; 16],
}

impl ReadSetKey for RecordPinKey {
    const FAMILY: u8 = FAMILY_RECORD_PIN;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.record.as_bytes())?;
        k.u8(self.kind as u8);
        k.id(&self.holder)?;
        Ok(())
    }
}

impl Record for crate::records::record_directory::RecordPin {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_RECORD_PIN;
    const SCHEMA_ID: u16 = crate::records::record_directory::RECORD_PIN_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::record_directory::RECORD_PIN_SCHEMA_VERSION;
    type Key = RecordPinKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::record_directory::RECORD_PIN_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

impl ScanKey for RecordPinKey {
    const FAMILY: u8 = FAMILY_RECORD_PIN;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let record =
            RecordId::from_bytes(r.id()?).map_err(|_| MdCodecError::KeyMalformed("record_id"))?;
        let kind = crate::records::record_directory::PinKind::try_from(r.byte()?)
            .map_err(|_| MdCodecError::KeyMalformed("pin_kind"))?;
        let holder = r.id()?;
        Ok(Self {
            record,
            kind,
            holder,
        })
    }
}

/// (S4.9 slice 1) The most RecordPin `0x23` rows one [`GuardedTxn::record_pins_locked`] read answers.
pub const MAX_RECORD_PIN_READ: u32 = 16;

/// The [`GuardedTxn::record_pins_locked`] limit rule: 1..=[`MAX_RECORD_PIN_READ`] (INV-MD-08).
///
/// # Errors
/// `MD_KEY_MALFORMED` outside it.
pub fn check_record_pin_limit(limit: u32) -> Result<(), MdError> {
    if limit == 0 || limit > MAX_RECORD_PIN_READ {
        return Err(MdCodecError::KeyMalformed("record pin read limit outside 1..=16").into());
    }
    Ok(())
}

/// The key range of every RecordPin `0x23` row of `record` under `scope`: `[0x23 ‖ record_id, strinc)`, the record's
/// own prefix and nothing else (S4.9 slice 1, SEAM-03 co-owner nv-stx2's ruling: bounded, own-record prefix only).
///
/// # Errors
/// The key codec's.
pub fn record_pin_range(
    scope: &MetadataScope,
    record: RecordId,
) -> Result<crate::key::KeyRange, MdError> {
    let (t, n) = scope.ns_header()?;
    let mut k = crate::key::KeyBuf::namespace(t.as_bytes(), n.as_bytes(), FAMILY_RECORD_PIN)?;
    k.id(record.as_bytes())?;
    let start = k.finish()?;
    let end = crate::key::strinc(&start)?;
    Ok(crate::key::KeyRange { start, end })
}

/// FingerprintIndex family tag (§3.4.4 `0x21`, optional: only when CP-009 deduplication is selected).
pub const FAMILY_FINGERPRINT_INDEX: u8 = 0x21;

/// FingerprintIndex `0x21` key (§3.4.4; S4.9 slice 1): `0x21 ‖ security_domain ‖ digest ‖ encoding_version`, plain.
/// `digest` is the keyed CP-009 fingerprint (HMAC-SHA-256 under the namespace's SEAM-15 `fingerprint` key, 32 bytes,
/// laid as the §3.4.1 `digest` component), never a plain content hash; `encoding_version` names its algorithm (SEAM-02
/// §3.11 `nvstx-cp009-fp-v1`, 0x0601).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FingerprintIndexKey {
    pub security_domain: nv_stx_types::id::SecurityDomainId,
    pub digest: [u8; 32],
    pub encoding_version: u16,
}

impl ReadSetKey for FingerprintIndexKey {
    const FAMILY: u8 = FAMILY_FINGERPRINT_INDEX;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if self.encoding_version == 0 {
            return Err(MdCodecError::KeyMalformed("encoding_version is 0").into());
        }
        k.id(self.security_domain.as_bytes())?;
        k.digest_sha256(&self.digest);
        k.u16(self.encoding_version);
        Ok(())
    }
}

read_set_key!(FingerprintIndexKey);

impl Record for crate::records::fingerprint_index::FingerprintIndexEntry {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_FINGERPRINT_INDEX;
    const SCHEMA_ID: u16 = crate::records::fingerprint_index::FINGERPRINT_INDEX_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::fingerprint_index::FINGERPRINT_INDEX_SCHEMA_VERSION;
    type Key = FingerprintIndexKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::fingerprint_index::FINGERPRINT_INDEX_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// SupersedingEnvelope family tag (§3.4.4 `0x26`; SEAM-04 OD-PF-18 (b)).
pub const FAMILY_SUPERSEDING_ENVELOPE: u8 = 0x26;

/// SupersedingEnvelope `0x26` key (§3.4.4, §3.6.3 L817; S4.3 PR-B): `0x26 ‖ record_id ‖ key_id ‖ inv_u64(key_version)`,
/// plain (not grouped), so every rewrap of a record lies under one prefix with the newest key version first. It is
/// keyed by the record's own ID: a stripe member's escrow copy (its creation envelope, byte for byte) resolves through
/// the member's rows exactly as the record does (nv-stx7's SEAM-15 escrow condition, 15 November 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SupersedingEnvelopeKey {
    pub record: RecordId,
    /// The SEAM-15 `KeyId` (16 bytes, never all zero).
    pub key_id: [u8; 16],
    /// The key version (never 0).
    pub key_version: u64,
}

impl ReadSetKey for SupersedingEnvelopeKey {
    const FAMILY: u8 = FAMILY_SUPERSEDING_ENVELOPE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if self.key_version == 0 {
            return Err(MdCodecError::KeyMalformed("key_version is 0").into());
        }
        k.id(self.record.as_bytes())?;
        k.id(&self.key_id)?;
        k.inv_u64(self.key_version);
        Ok(())
    }
}

read_set_key!(SupersedingEnvelopeKey);

impl ScanKey for SupersedingEnvelopeKey {
    const FAMILY: u8 = FAMILY_SUPERSEDING_ENVELOPE;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let record =
            RecordId::from_bytes(r.id()?).map_err(|_| MdCodecError::KeyMalformed("record_id"))?;
        let key_id = r.id()?;
        let key_version = r.inv_u64()?;
        if key_version == 0 {
            return Err(MdCodecError::KeyMalformed("key_version is 0").into());
        }
        Ok(Self {
            record,
            key_id,
            key_version,
        })
    }
}

impl Record for crate::records::record_directory::SupersedingEnvelope {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_SUPERSEDING_ENVELOPE;
    const SCHEMA_ID: u16 = crate::records::record_directory::SUPERSEDING_ENVELOPE_SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::record_directory::SUPERSEDING_ENVELOPE_SCHEMA_VERSION;
    type Key = SupersedingEnvelopeKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::record_directory::SUPERSEDING_ENVELOPE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        // SEAM-03 INV-MD-38: R9, the row's key names the key ID and version its `key_ref` wraps under (the key's
        // `key_id ‖ inv_u64(key_version)` tail); the record ID is the key's alone
        let (id, v) = self
            .key_of_ref()
            .ok_or(MdCodecError::ValueMalformed("key_ref"))?;
        let mut tail = id.to_vec();
        tail.extend_from_slice(&(!v).to_be_bytes());
        Ok(key.ends_with(&tail))
    }
}

impl ScopedRange<crate::records::record_directory::SupersedingEnvelope> {
    /// (S4.3 PR-B) The SupersedingEnvelope `0x26` rows of one record, in key order: by key ID, newest version first.
    #[must_use]
    pub fn of_record(record: &RecordId) -> Self {
        Self {
            lead: Some(Some(*record.as_bytes())),
            ..Self::family()
        }
    }
}

/// StripeDescriptor family tag (§3.4.4 `0x25`).
#[cfg(feature = "ec-provisional")]
pub const FAMILY_STRIPE_DESCRIPTOR: u8 = 0x25;

/// StripeDescriptor `0x25` key (§3.4.4): `0x25 ‖ stripe_id`, plain (S4.12 slice 1, cargo feature `ec-provisional`;
/// scheme 0x8001 registered, SEAM-04 owner ruling 21 Nov). The stripe ID is a SEAM-02 `EcGroupId`.
#[cfg(feature = "ec-provisional")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripeDescriptorKey {
    pub stripe: nv_stx_types::id::EcGroupId,
}

#[cfg(feature = "ec-provisional")]
impl ReadSetKey for StripeDescriptorKey {
    const FAMILY: u8 = FAMILY_STRIPE_DESCRIPTOR;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.stripe.as_bytes())?;
        Ok(())
    }
}

#[cfg(feature = "ec-provisional")]
read_set_key!(StripeDescriptorKey);

#[cfg(feature = "ec-provisional")]
impl Record for crate::records::record_directory::StripeDescriptorBody {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_STRIPE_DESCRIPTOR;
    const SCHEMA_ID: u16 = crate::records::record_directory::STRIPE_DESCRIPTOR_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::record_directory::STRIPE_DESCRIPTOR_FORMAT_V1;
    type Key = StripeDescriptorKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-38: the SEAM-04 descriptor bytes verbatim; MD never re-encodes them (§3.6.3 StripeDescriptor)
        out.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::record_directory::STRIPE_DESCRIPTOR_FORMAT_V1,
        )?;
        Ok(crate::records::record_directory::StripeDescriptorBody::new(
            body.to_vec(),
        )?)
    }
}

/// A body's 16-byte `record_id` field as a [`RecordId`].
fn record_id_of(b: &[u8]) -> Result<RecordId, MdError> {
    let b: [u8; 16] = b
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed("record_id is not 16 bytes"))?;
    Ok(RecordId::from_bytes(b)
        .map_err(|_| MdCodecError::ValueMalformed("record_id is not a RecordId"))?)
}

impl Record for ManifestPageBody {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_MANIFEST_PAGE;
    const SCHEMA_ID: u16 = MANIFEST_PAGE_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = MANIFEST_PAGE_FORMAT_V1;
    type Key = ManifestPageKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-38: R12, the SEAM-04 page bytes verbatim; MD never re-encodes them
        out.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, MANIFEST_PAGE_FORMAT_V1)?;
        Ok(ManifestPageBody::new(body.to_vec())?)
    }
}

/// §3.7 `Record`, with §3.7a's fallible `encode_body`: a typed body of one family and schema.
pub trait Record: Sized + Send + Sync {
    const DOMAIN: DomainClass;
    const FAMILY: u8;
    const SCHEMA_ID: u16;
    const SCHEMA_VERSION: u16;
    type Key: RecordKey;
    /// Appends the body bytes to `out`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a body that breaks a §3.6.11 rule; a writer never stores what a reader refuses.
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError>;
    /// Decodes a body written under `schema_version`.
    ///
    /// # Errors
    /// `MD_SCHEMA_TOO_NEW` for a newer schema version (never rewritten, INV-MD-39), `MD_VALUE_MALFORMED` otherwise.
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError>;
    /// The key a body names for itself, if any (§3.7a, 0.13; R9): RecordDirectoryEntry's `record_id`. The store
    /// compares its encoding with the key it writes to or reads from, and refuses a mismatch (`MD_VALUE_MALFORMED`).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when the body's own key field cannot form a key.
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        Ok(None)
    }
    /// Whether the encoded `key` a body is written to or read from is one the body names for itself, for a body whose
    /// own key cannot be rebuilt from its fields alone (R9 since D37 K2: RecordDirectoryEntry's key is grouped under
    /// an object the body does not name, so the check is the key's `0x22 ‖ record_id` tail). The store refuses
    /// `false` (`MD_VALUE_MALFORMED`). `true` by default.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when the body's own key field is malformed.
    fn owns_key(&self, _key: &[u8]) -> Result<bool, MdError> {
        Ok(true)
    }
    /// The encoded key a body names for itself under `ns`, for a reader with no `MetadataScope` (0.21, R17; CP-019's
    /// `decode_record`, which serves the LB adapter's `ReadPolicyState` reads, OD-MD-30). `Some` exactly for a body
    /// whose own key is a [`NamespaceKey`] built from its fields (S3CredentialBody); the reader compares it with the key
    /// it read under and refuses a mismatch (`MD_VALUE_MALFORMED`).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` or `MD_KEY_MALFORMED` when the body's own key fields cannot form a key.
    fn self_key_in(&self, _ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(None)
    }
    /// The SEAM-02 §3.12 capability codes this body's value header must name in `required_caps` (§3.5; INV-MD-39):
    /// the store writes them with the body, so a reader that does not know one refuses the record. None by default;
    /// PluginBinding names `md.binding-settings` exactly when it carries settings (C2).
    fn required_caps(&self) -> Vec<u16> {
        Vec::new()
    }
    /// The `schema_version` the store writes in this body's value header (§3.5): [`Record::SCHEMA_VERSION`] by
    /// default. (S4.19 PR-A) A body whose newer version only adds fields may name the older version when it sets none
    /// of them, so a node that reads only the older version still reads it during a rolling upgrade: UsageCounterShard
    /// writes v1 unless a v2 field is needed. [`Record::decode_body`] must read every version this answers.
    fn schema_version(&self) -> u16 {
        Self::SCHEMA_VERSION
    }
}

pub(crate) fn check_schema_version(found: u16, known: u16) -> Result<(), MdError> {
    if found > known {
        return Err(NvStxError::builder(md::MD_SCHEMA_TOO_NEW).build());
    }
    if found != known {
        return Err(MdCodecError::ValueMalformed("unknown body schema_version").into());
    }
    Ok(())
}

macro_rules! publication_record {
    ($body:ty, $key:ty, $family:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = $family;
            const SCHEMA_ID: u16 = <$body as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = bodies::SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(schema_version, bodies::SCHEMA_VERSION)?;
                Ok(bodies::decode_body(body)?)
            }
        }
    };
}

impl Record for ObjectHead {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_OBJECT_HEAD;
    const SCHEMA_ID: u16 = <ObjectHead as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = bodies::SCHEMA_VERSION;
    type Key = ObjectHeadKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, bodies::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn required_caps(&self) -> Vec<u16> {
        // SEAM-03 INV-MD-39: S6.23, md.cleared_at travels with a non-zero field 10, so a reader that predates the stamp
        // refuses the head naming the capability it lacks; an unstamped head's header is unchanged
        ObjectHead::required_caps(self)
    }
}
impl Record for ObjectVersion {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_OBJECT_VERSION;
    const SCHEMA_ID: u16 = <ObjectVersion as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = bodies::SCHEMA_VERSION;
    type Key = ObjectVersionKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, bodies::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn required_caps(&self) -> Vec<u16> {
        // SEAM-03 INV-MD-39: S3.5 slice 2, md.lineage travels with field 24, so a reader that predates the field refuses
        // a derived version instead of serving it as an ordinary one; an ordinary version's header is unchanged
        ObjectVersion::required_caps(self)
    }
}

publication_record!(
    ObjectVersionOrder,
    ObjectVersionOrderKey,
    FAMILY_OBJECT_VERSION_ORDER
);
publication_record!(
    PublicationMarker,
    PublicationMarkerKey,
    FAMILY_PUBLICATION_MARKER
);
publication_record!(PolicyStripe, PolicyStripeKey, FAMILY_POLICY_STRIPE);
publication_record!(
    VersionReleaseRow,
    VersionReleaseRowKey,
    FAMILY_PROCESSING_STATE
);

/// The `ReadPolicyState` read-set family tags (§3.4.4; 0.16).
pub const FAMILY_BUCKET_NAME_CATALOG: u8 = 0x02;
pub const FAMILY_BUCKET_RECORD: u8 = 0x03;
pub const FAMILY_POLICY_DOCUMENT: u8 = 0x06;
pub const FAMILY_S3_CREDENTIAL_BY_ID: u8 = 0x45;

/// BucketNameCatalog `0x02` key (§3.4.4): `bucket_name:esc`. `Debug` shows the name's length only (a bucket name is
/// customer data, SEAM-18 INV-TEL-10).
#[derive(Clone, PartialEq, Eq)]
pub struct BucketNameKey {
    pub name: Vec<u8>,
}

impl core::fmt::Debug for BucketNameKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BucketNameKey")
            .field("name_len", &self.name.len())
            .finish()
    }
}

impl ReadSetKey for BucketNameKey {
    const FAMILY: u8 = FAMILY_BUCKET_NAME_CATALOG;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: R14's name bound holds for the key too; an empty or long name never forms a key
        if self.name.is_empty() || self.name.len() > policy_state::MAX_BUCKET_NAME_LEN {
            return Err(MdCodecError::KeyMalformed("bucket name is not 1..=63 bytes").into());
        }
        k.esc(&self.name);
        Ok(())
    }
}

/// BucketRecord `0x03` key (§3.4.4): `bucket_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketRecordKey {
    pub bucket: BucketId,
}

impl ReadSetKey for BucketRecordKey {
    const FAMILY: u8 = FAMILY_BUCKET_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?;
        Ok(())
    }
}

// SEAM-03 INV-MD-07: (S4.19 slice (c)) a namespace's own BucketRecord rows are range-read for `/usage`, under the
// transaction's scope only
impl ScanKey for BucketRecordKey {
    const FAMILY: u8 = FAMILY_BUCKET_RECORD;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Ok(Self {
            bucket: BucketId::from_bytes(r.id()?)
                .map_err(|_| MdCodecError::KeyMalformed("bucket_id is not a BucketId"))?,
        })
    }
}

/// PolicyDocument `0x06` key of a bucket's policy (§3.4.4; R15): `scope_kind` `0x02`, `scope_id` = `bucket_id`,
/// `doc_kind` `0x01` (SEAM-14 `bucket-policy.v1`). The only PolicyDocument key v1 builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketPolicyDocumentKey {
    pub bucket: BucketId,
}

impl ReadSetKey for BucketPolicyDocumentKey {
    const FAMILY: u8 = FAMILY_POLICY_DOCUMENT;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(policy_state::POLICY_DOC_SCOPE_BUCKET)
            .id(self.bucket.as_bytes())?
            .u8(policy_state::POLICY_DOC_KIND_BUCKET_POLICY);
        Ok(())
    }
}

/// S3CredentialById `0x45` key (§3.4.4, 0.16): `credential_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3CredentialByIdKey {
    pub credential: CredentialId,
}

impl ReadSetKey for S3CredentialByIdKey {
    const FAMILY: u8 = FAMILY_S3_CREDENTIAL_BY_ID;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.credential.as_bytes())?;
        Ok(())
    }
}

macro_rules! policy_state_record {
    ($body:ty, $key:ty, $family:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = $family;
            const SCHEMA_ID: u16 = <$body as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = policy_state::POLICY_STATE_SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(schema_version, policy_state::POLICY_STATE_SCHEMA_VERSION)?;
                Ok(bodies::decode_body(body)?)
            }
        }
    };
}

policy_state_record!(
    policy_state::BucketNameEntry,
    BucketNameKey,
    FAMILY_BUCKET_NAME_CATALOG
);
policy_state_record!(
    policy_state::BucketRecord,
    BucketRecordKey,
    FAMILY_BUCKET_RECORD
);
policy_state_record!(
    policy_state::PolicyDocument,
    BucketPolicyDocumentKey,
    FAMILY_POLICY_DOCUMENT
);
policy_state_record!(
    policy_state::S3CredentialById,
    S3CredentialByIdKey,
    FAMILY_S3_CREDENTIAL_BY_ID
);

/// S3Credential family tag (§3.4.4 `0x08`; body since 0.21, §3.6.11 R17).
pub const FAMILY_S3_CREDENTIAL: u8 = 0x08;

/// S3Credential `0x08` key (§3.4.4): `access_key_id:esc`. Only the SEAM-14 §3.8 form (`NX` and 18 base32 characters,
/// R17) forms a key. `Debug` shows the length only: MD never renders an access key ID.
#[derive(Clone, PartialEq, Eq)]
pub struct S3CredentialKey {
    pub access_key_id: Vec<u8>,
}

impl core::fmt::Debug for S3CredentialKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("S3CredentialKey")
            .field("access_key_id_len", &self.access_key_id.len())
            .finish()
    }
}

impl ReadSetKey for S3CredentialKey {
    const FAMILY: u8 = FAMILY_S3_CREDENTIAL;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: R17, an access key ID outside the SEAM-14 §3.8 form never forms a key
        if !credential::is_access_key_id(&self.access_key_id) {
            return Err(MdCodecError::KeyMalformed(
                "access_key_id is not NX and 18 base32 characters",
            )
            .into());
        }
        k.esc(&self.access_key_id);
        Ok(())
    }
}

impl Record for credential::S3CredentialBody {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_S3_CREDENTIAL;
    const SCHEMA_ID: u16 = <credential::S3CredentialBody as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = credential::S3_CREDENTIAL_SCHEMA_VERSION;
    type Key = S3CredentialKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, credential::S3_CREDENTIAL_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<S3CredentialKey>, MdError> {
        // SEAM-03 INV-MD-38: R17, the body's access_key_id is the key it is stored under (as R9)
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: R17, the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl credential::S3CredentialBody {
    fn own_key(&self) -> Result<S3CredentialKey, MdError> {
        if !credential::is_access_key_id(&self.access_key_id) {
            return Err(MdCodecError::ValueMalformed(
                "access_key_id is not NX and 18 base32 characters",
            )
            .into());
        }
        Ok(S3CredentialKey {
            access_key_id: self.access_key_id.clone(),
        })
    }
}

/// The multipart family tags (§3.4.4; §3.6.4).
pub const FAMILY_MULTIPART_UPLOAD: u8 = 0x30;
pub const FAMILY_MULTIPART_PART: u8 = 0x31;

/// MultipartUpload `0x30` key (§3.4.4): `(bucket_id, upload_id)`. The upload is looked up only under its bucket in the
/// scope's namespace, so a replayed upload ID from elsewhere finds nothing (SEAM-02 §3.4 `UploadId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultipartUploadKey {
    pub bucket: BucketId,
    pub upload: UploadId,
}

impl ReadSetKey for MultipartUploadKey {
    const FAMILY: u8 = FAMILY_MULTIPART_UPLOAD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?.id(self.upload.as_bytes())?;
        Ok(())
    }
}

/// MultipartPart `0x31` key (§3.4.4): `(bucket_id, upload_id, part:u16)`, so one upload's parts are one range ordered
/// by part number. `part` is a SEAM-02 `PartNumber` (1..=10,000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultipartPartKey {
    pub bucket: BucketId,
    pub upload: UploadId,
    pub part: u16,
}

impl ReadSetKey for MultipartPartKey {
    const FAMILY: u8 = FAMILY_MULTIPART_PART;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: a part number outside SEAM-02 PartNumber never forms a key
        if !multipart::is_part_number(u32::from(self.part)) {
            return Err(MdCodecError::KeyMalformed("part outside 1..=10,000").into());
        }
        k.id(self.bucket.as_bytes())?
            .id(self.upload.as_bytes())?
            .u16(self.part);
        Ok(())
    }
}

read_set_key!(MultipartUploadKey, MultipartPartKey);

/// The DeleteBucket emptiness probe ranges (§3.6.1, 0.32): every ObjectHead `0x10` and every MultipartUpload `0x30`
/// row of `bucket` under `scope`, each `[H, strinc(H))` where `H` is the scope's family header and the bucket, so
/// both ends lie inside the scope's namespace (INV-MD-07) and a foreign namespace's rows are never in range.
///
/// # Errors
/// `MD_KEY_MALFORMED` from the codec.
pub fn bucket_content_ranges(
    scope: &MetadataScope,
    bucket: &BucketId,
) -> Result<[crate::key::KeyRange; 2], MdError> {
    let range = |family: u8| -> Result<crate::key::KeyRange, MdError> {
        // SEAM-03 INV-MD-07: the probe's bounds are built by the codec under the scope's header, never open-ended
        let mut k = scope.key(family)?;
        k.id(bucket.as_bytes())?;
        let start = k.finish()?;
        let end = crate::key::strinc(&start)?;
        Ok(crate::key::KeyRange { start, end })
    };
    Ok([range(FAMILY_OBJECT_HEAD)?, range(FAMILY_MULTIPART_UPLOAD)?])
}

macro_rules! multipart_record {
    ($body:ty, $key:ty, $family:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = $family;
            const SCHEMA_ID: u16 = <$body as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = multipart::MULTIPART_SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(schema_version, multipart::MULTIPART_SCHEMA_VERSION)?;
                Ok(bodies::decode_body(body)?)
            }
        }
    };
}

multipart_record!(
    multipart::MultipartUpload,
    MultipartUploadKey,
    FAMILY_MULTIPART_UPLOAD
);
multipart_record!(
    multipart::MultipartPart,
    MultipartPartKey,
    FAMILY_MULTIPART_PART
);

/// The ObjectTags family tag (§3.4.1).
pub const FAMILY_OBJECT_TAGS: u8 = 0x15;

/// ObjectTags `0x15` key (§3.4.1): `(bucket_id, key:esc, generation)`, one row per tagged version, next to its
/// ObjectVersion `0x11` row under the same tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectTagsKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
}

impl ReadSetKey for ObjectTagsKey {
    const FAMILY: u8 = FAMILY_OBJECT_TAGS;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?
            .esc(self.key.as_bytes())
            .id(self.generation.as_bytes())?;
        Ok(())
    }
}

read_set_key!(ObjectTagsKey);

impl Record for object_tags::ObjectTags {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_OBJECT_TAGS;
    const SCHEMA_ID: u16 = object_tags::OBJECT_TAGS_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = object_tags::OBJECT_TAGS_SCHEMA_VERSION;
    type Key = ObjectTagsKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, object_tags::OBJECT_TAGS_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<ObjectTagsKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the version it is stored under (R9's rule), never another version's
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl object_tags::ObjectTags {
    fn own_key(&self) -> Result<ObjectTagsKey, MdError> {
        let id16 = |v: &[u8]| -> Result<[u8; 16], MdCodecError> {
            v.try_into()
                .map_err(|_| MdCodecError::ValueMalformed("an id is not 16 bytes"))
        };
        Ok(ObjectTagsKey {
            bucket: BucketId::from_bytes(id16(&self.bucket)?)
                .map_err(|_| MdCodecError::ValueMalformed("bucket is not a BucketId"))?,
            key: ObjectKey::from_wire_bytes(&self.key)
                .map_err(|_| MdCodecError::ValueMalformed("key is not an ObjectKey"))?,
            generation: InternalGenerationId::from_bytes(id16(&self.generation)?)
                .map_err(|_| MdCodecError::ValueMalformed("generation is not an id"))?,
        })
    }

    /// The tag set as `(key, value)` pairs, in stored (ascending) order.
    #[must_use]
    pub fn pairs(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.tags
            .iter()
            .map(|t| (t.key.clone(), t.value.clone()))
            .collect()
    }
}

/// The BackupRecord family tag (§3.4.4; SEAM-24 §3.3 kinds).
pub const FAMILY_BACKUP_RECORD: u8 = 0xB0;
/// BackupRecord kind `0x0B` BackupKeyDependency (SEAM-24 §3.12.1).
pub const BACKUP_KIND_KEY_DEPENDENCY: u8 = 0x0B;
/// BackupRecord kind `0x0C` BackupCoverage (XO ruling (ii), 9 November 2026; pilot, owed to the SEAM-24 kind table).
pub const BACKUP_KIND_COVERAGE: u8 = 0x0C;

/// BackupCoverage key: `(kind 0x0C, id = the namespace's own NamespaceId)`, one row per namespace. A row stored under
/// another namespace's id is refused on read and write ([`Record::self_key_in`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupCoverageKey {
    pub namespace: nv_stx_types::id::NamespaceId,
}

impl ReadSetKey for BackupCoverageKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_COVERAGE).id(self.namespace.as_bytes())?;
        Ok(())
    }
}

/// BackupKeyDependency key (SEAM-24 §3.3): `(kind 0x0B, id = key_id, sub:u64 = key_version)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupKeyDependencyKey {
    /// The SEAM-15 `KeyId` (16 bytes, non-zero).
    pub key_id: [u8; 16],
    pub key_version: u64,
}

impl ReadSetKey for BackupKeyDependencyKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_KEY_DEPENDENCY)
            .id(&self.key_id)?
            .u64(self.key_version);
        Ok(())
    }
}

/// BackupRecord kind `0x01` BackupPolicy (SEAM-24 §3.3, §3.5.1; S4.18 B4).
pub const BACKUP_KIND_POLICY: u8 = 0x01;

/// BackupPolicy key (SEAM-24 §3.3): `(kind 0x01, id = policy_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupPolicyKey {
    pub policy: nv_stx_types::id::BackupPolicyId,
}

impl ReadSetKey for BackupPolicyKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_POLICY).id(self.policy.as_bytes())?;
        Ok(())
    }
}

/// BackupRecord kind `0x03` BackupState (SEAM-24 §3.3; S4.18 T2-1b).
pub const BACKUP_KIND_STATE: u8 = 0x03;
/// BackupRecord kind `0x04` Checkpoint (SEAM-24 §3.3; S4.18 T2-1b).
pub const BACKUP_KIND_CHECKPOINT: u8 = 0x04;

/// BackupState key (SEAM-24 §3.3): `(kind 0x03, id = policy_id)`, one row per policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupStateKey {
    pub policy: nv_stx_types::id::BackupPolicyId,
}

impl ReadSetKey for BackupStateKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_STATE).id(self.policy.as_bytes())?;
        Ok(())
    }
}

/// (S4.18 reclaim floor) A namespace's BackupState rows are read as one range, `ScopedRange::lead_byte(0x03)`: the
/// reclaimer's floor (SEAM-24 §3.12) is over every policy of the namespace.
impl ScanKey for BackupStateKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-07: a row of another 0xB0 kind is never parsed as a BackupState key
        if r.byte()? != BACKUP_KIND_STATE {
            return Err(MdCodecError::KeyMalformed("not a BackupState 0x03 key").into());
        }
        let policy = nv_stx_types::id::BackupPolicyId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("policy_id is not a BackupPolicyId"))?;
        Ok(Self { policy })
    }
}

/// Checkpoint key (SEAM-24 §3.3): `(kind 0x04, id = checkpoint_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointKey {
    pub checkpoint: nv_stx_types::id::CheckpointId,
}

impl ReadSetKey for CheckpointKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_CHECKPOINT)
            .id(self.checkpoint.as_bytes())?;
        Ok(())
    }
}

/// BackupRecord kind `0x06` RestoreRecord (SEAM-24 §3.3, §3.14.2; S4.18 T4-1b).
pub const BACKUP_KIND_RESTORE: u8 = 0x06;
/// BackupRecord kind `0x0D` RestoreHead (S4.18 T4-1b; nv-stx5's ruling R4 of 21 November 2026, pilot, owed to the
/// SEAM-24 kind table): the namespace's one open restore (SEAM-24 INV-BAK-12).
pub const BACKUP_KIND_RESTORE_HEAD: u8 = 0x0D;

/// RestoreRecord key (SEAM-24 §3.3): `(kind 0x06, id = restore_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreRecordKey {
    pub restore: nv_stx_types::id::RestoreId,
}

impl ReadSetKey for RestoreRecordKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_RESTORE).id(self.restore.as_bytes())?;
        Ok(())
    }
}

/// RestoreHead key: `(kind 0x0D, id = the namespace's own NamespaceId)`, one row per namespace. A row stored under
/// another namespace's id is refused on read and write ([`Record::self_key_in`]), as BackupCoverage's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreHeadKey {
    pub namespace: nv_stx_types::id::NamespaceId,
}

impl ReadSetKey for RestoreHeadKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_RESTORE_HEAD)
            .id(self.namespace.as_bytes())?;
        Ok(())
    }
}

/// BackupRecord kind `0x07` ExportRecord (SEAM-24 §3.3, §3.16; S4.18 T5-1).
pub const BACKUP_KIND_EXPORT: u8 = 0x07;

/// ExportRecord key (SEAM-24 §3.3): `(kind 0x07, id = export_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportRecordKey {
    pub export: nv_stx_types::id::ExportId,
}

impl ReadSetKey for ExportRecordKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_EXPORT).id(self.export.as_bytes())?;
        Ok(())
    }
}

/// BackupRecord kind `0x08` ImportRecord (SEAM-24 §3.3, §3.16; S4.18 T5-2).
pub const BACKUP_KIND_IMPORT: u8 = 0x08;

/// ImportRecord key (SEAM-24 §3.3): `(kind 0x08, id = import_id)`, in the destination namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportRecordKey {
    pub import: nv_stx_types::id::ImportId,
}

impl ReadSetKey for ImportRecordKey {
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(BACKUP_KIND_IMPORT).id(self.import.as_bytes())?;
        Ok(())
    }
}

read_set_key!(
    BackupCoverageKey,
    BackupKeyDependencyKey,
    BackupPolicyKey,
    BackupStateKey,
    CheckpointKey,
    RestoreRecordKey,
    RestoreHeadKey,
    ExportRecordKey,
    ImportRecordKey
);

/// The 16-byte id field `b` of a body as a typed id, refused `MD_VALUE_MALFORMED` (SEAM-03 INV-MD-38's self-key reads).
fn body_id<K: nv_stx_types::id::IdKind>(
    b: &[u8],
    what: &'static str,
) -> Result<nv_stx_types::id::TypedId<K>, MdError> {
    let id: [u8; 16] = b
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed(what))?;
    Ok(nv_stx_types::id::TypedId::<K>::from_bytes(id)
        .map_err(|_| MdCodecError::ValueMalformed(what))?)
}

macro_rules! backup_state_record {
    ($body:ty, $key:ident, $field:ident, $kind:ty, $what:literal, $make:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = FAMILY_BACKUP_RECORD;
            const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = crate::records::backup_state::BACKUP_STATE_SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(
                    schema_version,
                    crate::records::backup_state::BACKUP_STATE_SCHEMA_VERSION,
                )?;
                Ok(bodies::decode_body(body)?)
            }
            fn self_key(&self) -> Result<Option<$key>, MdError> {
                // SEAM-03 INV-MD-38: the body names the id it is stored under; a row naming another is refused
                let make: fn(nv_stx_types::id::TypedId<$kind>) -> $key = $make;
                Ok(Some(make(body_id::<$kind>(&self.$field, $what)?)))
            }
            fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
                // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
                match self.self_key()? {
                    Some(k) => Ok(Some(k.encode_in(ns)?)),
                    None => Ok(None),
                }
            }
        }
    };
}

backup_state_record!(
    crate::records::backup_state::BackupState,
    BackupStateKey,
    policy_id,
    nv_stx_types::id::BackupPolicyKind,
    "state policy_id is not a BackupPolicyId",
    |policy| BackupStateKey { policy }
);
backup_state_record!(
    crate::records::backup_state::Checkpoint,
    CheckpointKey,
    checkpoint_id,
    nv_stx_types::id::CheckpointKind,
    "checkpoint_id is not a CheckpointId",
    |checkpoint| CheckpointKey { checkpoint }
);
backup_state_record!(
    crate::records::backup_state::ExportRecord,
    ExportRecordKey,
    export_id,
    nv_stx_types::id::ExportKind,
    "export_id is not an ExportId",
    |export| ExportRecordKey { export }
);

impl Record for crate::records::restore::RestoreRecord {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::restore::RESTORE_SCHEMA_VERSION;
    type Key = RestoreRecordKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::restore::RESTORE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<RestoreRecordKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the restore it is stored under; a row naming another is refused
        Ok(Some(RestoreRecordKey {
            restore: body_id::<nv_stx_types::id::RestoreKind>(
                &self.restore_id,
                "restore_id is not a RestoreId",
            )?,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        match self.self_key()? {
            Some(k) => Ok(Some(k.encode_in(ns)?)),
            None => Ok(None),
        }
    }
}

impl Record for crate::records::restore::RestoreHead {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::restore::RESTORE_SCHEMA_VERSION;
    type Key = RestoreHeadKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::restore::RESTORE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<RestoreHeadKey>, MdError> {
        // the body names nothing; the key's own namespace is checked where the namespace is known (self_key_in)
        Ok(None)
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-24 INV-BAK-12: one head per namespace, stored under that namespace's own id; a head under another
        // namespace's id never names this namespace's open restore
        Ok(Some(
            RestoreHeadKey {
                namespace: ns.namespace,
            }
            .encode_in(ns)?,
        ))
    }
}

impl Record for crate::records::backup_policy::BackupPolicy {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::backup_policy::BACKUP_POLICY_SCHEMA_VERSION;
    type Key = BackupPolicyKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::backup_policy::BACKUP_POLICY_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<BackupPolicyKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the policy it is stored under; a row naming another is refused
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::backup_policy::BackupPolicy {
    fn own_key(&self) -> Result<BackupPolicyKey, MdError> {
        let id: [u8; 16] = self
            .policy_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("policy_id is not 16 bytes"))?;
        Ok(BackupPolicyKey {
            policy: nv_stx_types::id::BackupPolicyId::from_bytes(id)
                .map_err(|_| MdCodecError::ValueMalformed("policy_id is not a BackupPolicyId"))?,
        })
    }
}

impl Record for crate::records::backup_import::ImportRecord {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::backup_import::IMPORT_RECORD_SCHEMA_VERSION;
    type Key = ImportRecordKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::backup_import::IMPORT_RECORD_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<ImportRecordKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the import it is stored under; a row naming another is refused
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::backup_import::ImportRecord {
    fn own_key(&self) -> Result<ImportRecordKey, MdError> {
        let id: [u8; 16] = self
            .import_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("import_id is not 16 bytes"))?;
        Ok(ImportRecordKey {
            import: nv_stx_types::id::ImportId::from_bytes(id)
                .map_err(|_| MdCodecError::ValueMalformed("import_id is not an ImportId"))?,
        })
    }
}

impl Record for backup::BackupCoverage {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = backup::BACKUP_COVERAGE_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = backup::BACKUP_SCHEMA_VERSION;
    type Key = BackupCoverageKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, backup::BACKUP_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<BackupCoverageKey>, MdError> {
        // the body names nothing; the key's own namespace is checked where the namespace is known (self_key_in)
        Ok(None)
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: one row per namespace, stored under that namespace's own id (R9's rule)
        Ok(Some(
            BackupCoverageKey {
                namespace: ns.namespace,
            }
            .encode_in(ns)?,
        ))
    }
}

impl Record for backup::BackupKeyDependency {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BACKUP_RECORD;
    const SCHEMA_ID: u16 = backup::BACKUP_KEY_DEPENDENCY_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = backup::BACKUP_SCHEMA_VERSION;
    type Key = BackupKeyDependencyKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, backup::BACKUP_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
}

/// (P9 9b-1) The administrative ClusterBootstrap family tag: the system-scope first-tenant bootstrap latch (tag
/// cleared with nv-stx5 and nv-stx, 10 Nov 2026; the §3.4.6 row follows in the daily docs PR).
pub const FAMILY_CLUSTER_BOOTSTRAP: u8 = 0x2B;

/// (P9 9b-1) ClusterBootstrap `0x2B` key: system scope, tuple none, so exactly `01 20 00 2B`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterBootstrapKey;

/// Whether `scope` is a `ClusterBootstrap` scope: administrative, no namespace (P9 9b-1), with or without the
/// latched tenant its grant carries (9b-3).
fn bootstrap_scope(scope: &MetadataScope) -> bool {
    scope.purpose == ScopePurpose::ClusterBootstrap
        && scope.domain == DomainClass::Administrative
        && scope.namespace.is_none()
}

/// (P9 9b-3; nv-stx5's SEAM-03 ruling of 13 November 2026) The latched tenant of a `ClusterBootstrap` scope whose
/// grant carries one: the one tenant whose rows T1 may write. The key encoders build from it, never from a row.
pub(crate) fn bootstrap_tenant(scope: &MetadataScope) -> Option<&TenantId> {
    if bootstrap_scope(scope) {
        scope.tenant.as_ref()
    } else {
        None
    }
}

impl RecordKey for ClusterBootstrapKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: only the system-scope bootstrap scope reaches the latch; a namespace scope never builds
        // a system administrative key (nv-stx5, Q1); (9b-3) the tenant-rows scope reads it as T1's second guard
        if !bootstrap_scope(scope) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(
            KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_CLUSTER_BOOTSTRAP)?
                .finish()?,
        )
    }
}

impl Record for crate::records::cluster_bootstrap::ClusterBootstrap {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_CLUSTER_BOOTSTRAP;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::cluster_bootstrap::CLUSTER_BOOTSTRAP_SCHEMA_VERSION;
    type Key = ClusterBootstrapKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::cluster_bootstrap::CLUSTER_BOOTSTRAP_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, item 2, with the SEAM-03 owner's approval) The
/// administrative SystemFirstGrant family tag: the system root's single-use first super-admin grant marker (tag free on
/// main and every origin branch, 18 November 2026; the §3.4.6 row follows in the daily docs PR).
pub const FAMILY_SYSTEM_FIRST_GRANT: u8 = 0x2C;

/// (S4.2-C) SystemFirstGrant `0x2C` key: system scope, tuple none, so exactly `01 20 00 2C`. Only a
/// `SystemRoleBindingAdmin` scope builds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemFirstGrantKey;

impl RecordKey for SystemFirstGrantKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.2-C) only the System grant's scope reaches the marker
        if !crate::admin_audit::is_system_role_binding_admin(scope) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(
            KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_SYSTEM_FIRST_GRANT)?
                .finish()?,
        )
    }
}

impl Record for crate::records::system_first_grant::SystemFirstGrant {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_SYSTEM_FIRST_GRANT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::system_first_grant::SYSTEM_FIRST_GRANT_SCHEMA_VERSION;
    type Key = SystemFirstGrantKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::system_first_grant::SYSTEM_FIRST_GRANT_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// (S4.2-D; the XO's and nv-stx7's SEAM-14 rulings of 18 November 2026, with the SEAM-03 owner's approval) The
/// administrative SystemRoot family tag: the cluster's one system-home root, written at bootstrap (tag free on main and
/// every origin branch, 18 November 2026; the §3.4.6 row follows in the daily docs PR).
pub const FAMILY_SYSTEM_ROOT: u8 = 0x2D;

/// Whether `scope` is the system-scope `ClusterBootstrap` scope with no latched tenant (the latch's own scope, and
/// S4.2-D's system-root step T1s): the one scope that writes the system root's rows.
pub(crate) fn system_root_scope(scope: &MetadataScope) -> bool {
    bootstrap_scope(scope) && scope.tenant.is_none()
}

/// (S4.2-D) SystemRoot `0x2D` key: system scope, tuple none, so exactly `01 20 00 2D`. Only the system-scope
/// `ClusterBootstrap` scope with no latched tenant builds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemRootKey;

impl RecordKey for SystemRootKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.2-D) only the system-root step's scope (the latch scope, no tenant) reaches the record;
        // the tenant-rows scope, a namespace scope and every other purpose never build it
        if !system_root_scope(scope) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_SYSTEM_ROOT)?.finish()?)
    }
}

impl Record for crate::records::system_root::SystemRoot {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_SYSTEM_ROOT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::system_root::SYSTEM_ROOT_SCHEMA_VERSION;
    type Key = SystemRootKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::system_root::SYSTEM_ROOT_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// (S1.18 verifier step 2) The administrative Principal family tag (§3.4.6 row `0x04`, tuple `principal_id`).
pub const FAMILY_PRINCIPAL: u8 = 0x04;
/// (S1.18 verifier step 2) The administrative Session family tag (§3.4.6 row `0x28`, tuple `session_id`).
pub const FAMILY_SESSION: u8 = 0x28;
/// (S1.18 verifier step 2) The administrative CredentialHashIndex family tag (§3.4.6 row `0x29`, tuple
/// `credential_kind ‖ token_hash`).
pub const FAMILY_CREDENTIAL_HASH_INDEX: u8 = 0x29;

/// (KMS 2e (ii-a2)) The administrative TenantRecord family tag (§3.4.6 row `0x01`, empty tuple, tenant scope).
pub const FAMILY_TENANT_RECORD: u8 = 0x01;

/// Whether `scope` is a `NamespaceProfileAdmin` scope of `tenant` (KMS 2e (ii-a2); nv-stx5's grant widening of 14
/// November 2026): the scopes that read their own tenant's TenantRecord `0x01` and their own actor's Principal `0x04`.
/// (S4.7 slice 5) A `RoleBindingAdmin` scope is the same kind of namespace-admin scope and reads the same rows, plus
/// its subject's `0x04`. (S4.18 B4) A `BackupPolicyAdmin` scope makes the same owner check, so it builds the same two
/// keys. (WP-D3-19 task 2) A `LimitsAdmin` scope of either target runs the same owner check.
fn profile_admin_of(scope: &MetadataScope, tenant: &TenantId) -> bool {
    let shape = match scope.purpose {
        // (S3.9 slice 5b review HIGH, nv-stx5's ruling of 19 November 2026) and a job request's owner check
        ScopePurpose::NamespaceProfileAdmin
        | ScopePurpose::RoleBindingAdmin
        | ScopePurpose::BackupPolicyAdmin
        | ScopePurpose::JobRequestAdmin
        | ScopePurpose::BucketOwnershipAdmin
        // (S4.3) the key-rewrap step's admit makes the same owner check
        | ScopePurpose::KeyRewrapAdmin
        // (q143 PR 3) the bucket-integrity read and update make the same owner check
        | ScopePurpose::BucketIntegrityAdmin => {
            scope.domain == DomainClass::Namespace && scope.namespace.is_some()
        }
        // (S3.9 slice 5b B2, nv-stx5's ruling (1)) a job.requested mint reads the same two exact rows: its tenant's and
        // its requester's (the scope's actor), by the same mechanism
        ScopePurpose::JobRequestedMint => {
            scope.domain == DomainClass::Namespace
                && scope.namespace.is_some()
                && scope.job_mint.is_some()
        }
        // (S2.7 task 3 slice 1, nv-stx5's ruling) the tenant installation create's owner check reads the same two rows
        ScopePurpose::InstallationAdmin => {
            scope.domain == DomainClass::Administrative && scope.namespace.is_none()
        }
        // (WP-D3-19 task 2, XO ruling of 14 November 2026) either target: a namespace's scope, or the tenant's own
        // administrative one (the reads run the owner check too)
        ScopePurpose::LimitsAdmin => match scope.domain {
            DomainClass::Namespace => scope.namespace.is_some(),
            DomainClass::Administrative => scope.namespace.is_none(),
            _ => false,
        },
        // SEAM-03 INV-MD-02: (S4.19 T3) a BudgetGrantAdmin scope's owner check reads its tenant's 0x01 and its actor's
        // 0x04 (homed in the tenant): the infrastructure scope of one grant, with no namespace header
        ScopePurpose::BudgetGrantAdmin => {
            scope.domain == DomainClass::Infrastructure
                && scope.namespace.is_none()
                && scope.budget_grant.is_some()
        }
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C3) the inventory read's owner check
        // reads its own tenant's 0x01 and its actor's 0x04, from the tenant's Administrative scope only
        ScopePurpose::TenantInventoryRead => {
            scope.domain == DomainClass::Administrative && scope.namespace.is_none()
        }
        _ => false,
    };
    shape && scope.tenant.as_ref() == Some(tenant)
}

/// (S4.19 T1 slice 3; nv-stx5's yes, purpose 42, C2/C3) The tenant whose home `0x04` rows a `TenantInventoryRead` scope
/// reaches: its own (Administrative, no namespace); `None` for every other scope and for a tenantless one.
fn inventory_tenant(scope: &MetadataScope) -> Option<TenantId> {
    scope.tenant.filter(|_| {
        scope.purpose == ScopePurpose::TenantInventoryRead
            && scope.domain == DomainClass::Administrative
            && scope.namespace.is_none()
    })
}

/// (S4.19 T1 slice 5; SEAM-03 owner nv-stx5, purpose 44) Whether `scope` is the system tenant inventory read's exact
/// shape: `SystemInventoryRead`, Administrative, no tenant, no namespace. Every other scope, and a tenant-carrying one
/// of that purpose (only a test builds one), is `false`.
pub(crate) fn system_inventory_of(scope: &MetadataScope) -> bool {
    scope.purpose == ScopePurpose::SystemInventoryRead
        && scope.domain == DomainClass::Administrative
        && scope.tenant.is_none()
        && scope.namespace.is_none()
}

/// TenantRecord `0x01` key: the tenant's administrative scope, family `0x01`, empty tuple, `01 20 01 ‖ tenant ‖ 01`.
/// Only a `NamespaceProfileAdmin` or a `LimitsAdmin` scope of that same tenant builds it:
/// the tenant comes from the verified scope, never from a request (nv-stx5's ruling B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantRecordKey {
    pub tenant: TenantId,
}

impl TenantRecordKey {
    /// The key bytes, with no scope check: a store read or write goes through [`RecordKey::encode`] (the bed seed
    /// tools write raw rows with these bytes).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        Ok(KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*self.tenant.as_bytes()),
            FAMILY_TENANT_RECORD,
        )?
        .finish()?)
    }
}

impl RecordKey for TenantRecordKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (KMS 2e (ii-a2), nv-stx5's ruling B) one exact get of the scope's own tenant's 0x01 row;
        // (P9 9b-3) or the bootstrap scope's latched tenant's, the tenant taken from the scope
        // (S3.6 slice 1a) or the TenantCreate scope's own new tenant's, the tenant taken from the scope
        // (S3.6 slice 1b) or the NamespaceCreate scope's tenant's (read only: the tenant must exist and be Active)
        // (S4.19 T1 slice 5, purpose 44) or the system inventory read's, any tenant's 0x01 by its exact key (the read
        // reaches every tenant by design; its gate pins the key shape)
        // (S2.x-M2) or an add-credential scope's own tenant's (read only: the root backfill's root check)
        if !profile_admin_of(scope, &self.tenant)
            && bootstrap_tenant(scope) != Some(&self.tenant)
            && crate::admin_audit::created_tenant(scope) != Some(self.tenant)
            && crate::admin_audit::created_namespace(scope).map(|s| s.tenant) != Some(self.tenant)
            && !system_inventory_of(scope)
            && !(scope.purpose() == ScopePurpose::PrincipalAdmin
                && scope.tenant_user_credential_principal().is_some()
                && scope.tenant_id() == Some(self.tenant))
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

impl Record for crate::records::tenant_record::TenantRecord {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_TENANT_RECORD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::tenant_record::TENANT_RECORD_SCHEMA_VERSION;
    type Key = TenantRecordKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, a tenant row is read only under its own tenant's key
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let tenant = TenantId::from_bytes(body_id16(&self.tenant_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("tenant_id"))?;
        Ok(Some(TenantRecordKey { tenant }))
    }
}

/// (S2.7 task 3) The administrative TenantInstallation family tag (§3.4.6 row `0x07`, tuple `install_id`, tenant scope).
pub const FAMILY_TENANT_INSTALLATION: u8 = 0x07;

/// (S2.7 task 3; nv-stx5's SEAM-03 ruling of 14 November 2026, item 3) TenantInstallation `0x07` key:
/// `01 20 01 ‖ tenant ‖ 07 ‖ install_id`. It names no tenant: the tenant is always the verified scope's own (a
/// `BindingAdmin` scope's, from its grant's chain), never a request's, so another tenant's installation cannot be named
/// (INV-MD-02). Every other purpose is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantInstallationKey {
    pub install: nv_stx_types::id::InstallationId,
}

impl RecordKey for TenantInstallationKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: the tenant comes from the verified scope only, and only the purposes that read or write an
        // installation build the key
        let Some(tenant) = scope.tenant.filter(|_| {
            matches!(
                scope.purpose,
                ScopePurpose::BindingAdmin | ScopePurpose::InstallationAdmin
            )
        }) else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let mut k = KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*tenant.as_bytes()),
            FAMILY_TENANT_INSTALLATION,
        )?;
        k.id(self.install.as_bytes())?;
        Ok(k.finish()?)
    }
}

/// (S3.6 task 1 list) An `InstallationAdmin` scope's own tenant, the one tenant its installation range may cover.
fn installation_list_tenant(scope: &MetadataScope) -> Option<TenantId> {
    scope
        .tenant
        .filter(|_| scope.purpose == ScopePurpose::InstallationAdmin)
}

impl ScanKey for TenantInstallationKey {
    const FAMILY: u8 = FAMILY_TENANT_INSTALLATION;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Ok(Self {
            install: nv_stx_types::id::InstallationId::from_bytes(r.id()?)
                .map_err(|_| MdCodecError::KeyMalformed("install_id is not an InstallationId"))?,
        })
    }
    // SEAM-03 INV-MD-07: (S3.6 task 1 list) a scanned key is parsed only after its header is proven to be the scope
    // tenant's own 0x07 header (the default `decode_under` reads namespace headers only)
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        let own = installation_list_tenant(scope)
            .is_some_and(|t| h.admin_scope == Some(crate::key::AdminScope::Tenant(*t.as_bytes())));
        if !own
            || h.domain != DomainClass::Administrative
            || h.family != FAMILY_TENANT_INSTALLATION
            || h.record_family != FAMILY_TENANT_INSTALLATION
        {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the scope tenant's installation header",
            )
            .into());
        }
        let k = Self::decode_tail(&mut r)?;
        r.finish()?;
        Ok(k)
    }
}

/// Whether `scope` is an administrative system-level scope (no tenant, no namespace) of one of `purposes`: the S1.18
/// cluster scopes, built only from their kernel-minted grants.
fn cluster_admin_of(scope: &MetadataScope, purposes: &[ScopePurpose]) -> bool {
    purposes.contains(&scope.purpose)
        && scope.domain == DomainClass::Administrative
        && scope.tenant.is_none()
        && scope.namespace.is_none()
}

/// (P9 9b-3) The administrative TenantNameIndex family tag (§3.4.6 row `0x02`, tuple `name:esc`, system scope).
pub const FAMILY_TENANT_NAME_INDEX: u8 = 0x02;

/// TenantNameIndex `0x02` key: system scope, family `0x02`, the canonical SEAM-02 `TenantName` escaped,
/// `01 20 00 02 ‖ esc(name)`. The name is the type, so an unchecked or folded spelling cannot reach a key. Only a
/// `ClusterBootstrap` scope that carries its latched tenant builds it (nv-stx5's ruling of 13 November 2026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantNameIndexKey {
    pub name: nv_stx_types::name::TenantName,
}

impl TenantNameIndexKey {
    /// The key bytes, with no scope check: a store read or write goes through [`RecordKey::encode`] (the bed seed
    /// tools write raw rows with these bytes).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        let mut k =
            KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_TENANT_NAME_INDEX)?;
        k.esc(self.name.as_str().as_bytes());
        Ok(k.finish()?)
    }
}

impl RecordKey for TenantNameIndexKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (P9 9b-3) the tenant-rows bootstrap scope names a tenant-name row, and (S3.6 slice 1a) the
        // TenantCreate scope; (S4.19 T1 slice 5, purpose 44) the system inventory read names one only as its list's
        // resume bound (its gate admits no point read or write of the family); nothing else
        if bootstrap_tenant(scope).is_none()
            && crate::admin_audit::created_tenant(scope).is_none()
            && !system_inventory_of(scope)
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

impl ScanKey for TenantNameIndexKey {
    const FAMILY: u8 = FAMILY_TENANT_NAME_INDEX;
    /// A `0x02` key's scope is the System header, which only [`Self::decode_under`] can prove: refused here.
    fn decode_tail(_: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Err(MdCodecError::KeyMalformed("a tenant name key's header is the system's").into())
    }
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) a scanned key is parsed only under the system inventory read's
    // scope and only after its header is proven to be the System TenantNameIndex header; the name is a canonical
    // TenantName (SEAM-02) or the row does not read
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        if !system_inventory_of(scope)
            || h.admin_scope != Some(crate::key::AdminScope::System)
            || h.domain != DomainClass::Administrative
            || h.family != FAMILY_TENANT_NAME_INDEX
            || h.record_family != FAMILY_TENANT_NAME_INDEX
        {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the system tenant-name header",
            )
            .into());
        }
        let raw = r.esc()?;
        r.finish()?;
        let text = core::str::from_utf8(&raw)
            .map_err(|_| MdCodecError::KeyMalformed("tenant name is not UTF-8"))?;
        let name = nv_stx_types::name::TenantName::parse(text)
            .map_err(|_| MdCodecError::KeyMalformed("tenant name is not a TenantName"))?;
        Ok(Self { name })
    }
}

impl Record for crate::records::tenant_installation::TenantInstallation {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_TENANT_INSTALLATION;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::tenant_installation::TENANT_INSTALLATION_SCHEMA_VERSION;
    type Key = TenantInstallationKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: (nv-stx5's ruling, item 1) the body names its own install_id, equal to the key's
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let install = nv_stx_types::id::InstallationId::from_bytes(body_id16(&self.install_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("install_id"))?;
        Ok(Some(TenantInstallationKey { install }))
    }
}

impl Record for crate::records::tenant_name_index::TenantNameIndex {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_TENANT_NAME_INDEX;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::tenant_name_index::TENANT_NAME_INDEX_SCHEMA_VERSION;
    type Key = TenantNameIndexKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // the key's name is not in the body: no self-key check (the TenantRecord's field 5 is the other half)
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        Ok(None)
    }
}

/// (S3.6 slice 1b) The administrative NamespaceNameIndex family tag (pending §3.4.6 row `0x2E`, tuple `name:esc`,
/// tenant scope; the row follows in the daily docs PR).
pub const FAMILY_NAMESPACE_NAME_INDEX: u8 = 0x2E;

/// (S3.6 slice 1b; SEAM-03 owner nv-stx5's condition (iii)) NamespaceNameIndex `0x2E` key: `01 20 01 ‖ tenant ‖ 2E ‖
/// esc(name)`, the canonical SEAM-02 `NamespaceName` escaped. It names no tenant: the tenant is always the verified
/// scope's own (a `NamespaceCreate` scope's, from its grant's chain), so another tenant's name row cannot be named; the
/// name is the type, so an unchecked or folded spelling never reaches a key. Every other purpose is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceNameIndexKey {
    pub name: nv_stx_types::name::NamespaceName,
}

impl RecordKey for NamespaceNameIndexKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) only the NamespaceCreate scope, under its own tenant's header
        let Some(ns) = crate::admin_audit::created_namespace(scope) else {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        };
        let mut k = KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*ns.tenant.as_bytes()),
            FAMILY_NAMESPACE_NAME_INDEX,
        )?;
        k.esc(self.name.as_str().as_bytes());
        Ok(k.finish()?)
    }
}

impl Record for crate::records::namespace_create::NamespaceNameIndex {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_NAMESPACE_NAME_INDEX;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::namespace_create::NAMESPACE_NAME_INDEX_SCHEMA_VERSION;
    type Key = NamespaceNameIndexKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // the key's name is not in the body: no self-key check (the namespace is the value, the name the key)
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        Ok(None)
    }
}

/// (S3.6 slice 1b) The infrastructure NamespaceOwnership family tag (§3.4.5 row `0x02`, tuple `tenant_id,
/// namespace_id`).
pub const FAMILY_NAMESPACE_OWNERSHIP: u8 = 0x02;

/// (S3.6 slice 1b; SEAM-03 owner nv-stx5's condition (i)) NamespaceOwnership `0x02` key, the registered tuple
/// `(tenant_id, namespace_id)` under the infrastructure header. The pair must be the verified scope's own: only the
/// `NamespaceCreate` scope (its own new namespace, insert-if-absent) and the `NamespaceAuthzRead` scope (its own
/// namespace, read only: the namespace-authority lookup) build it, and a pair other than the scope's is refused, so a
/// caller can never name another tenant's or namespace's row. Every other purpose is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceOwnershipKey {
    pub scope: NamespaceScope,
}

impl RecordKey for NamespaceOwnershipKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: the pair is the verified scope's only, of the two purposes above
        let own = match (scope.purpose, scope.tenant, scope.namespace) {
            (ScopePurpose::NamespaceCreate, ..) => crate::admin_audit::created_namespace(scope),
            (ScopePurpose::NamespaceAuthzRead, Some(tenant), Some(namespace)) => {
                Some(NamespaceScope { tenant, namespace })
            }
            _ => None,
        };
        if own != Some(self.scope) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut k = KeyBuf::infrastructure(FAMILY_NAMESPACE_OWNERSHIP);
        k.id(self.scope.tenant.as_bytes())?
            .id(self.scope.namespace.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl Record for crate::records::namespace_create::NamespaceOwnership {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_NAMESPACE_OWNERSHIP;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::namespace_create::NAMESPACE_OWNERSHIP_SCHEMA_VERSION;
    type Key = NamespaceOwnershipKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, the body names its own key: a row is stored and read only under its own (tenant, namespace)
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let tenant = TenantId::from_bytes(body_id16(&self.tenant_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("tenant_id"))?;
        let namespace = NamespaceId::from_bytes(body_id16(&self.namespace_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("namespace_id"))?;
        Ok(Some(NamespaceOwnershipKey {
            scope: NamespaceScope { tenant, namespace },
        }))
    }
}

/// Only the `ClusterSessionRead` scope and (S1.18 issuer, nv-stx5's ruling Q3) the `ClusterSessionIssue` scope, both
/// administrative with no tenant or namespace, build a cluster session key.
fn cluster_session_scope(scope: &MetadataScope) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's ruling, condition 3) the read-only verifier scope and the issuer's write scope alone
    // name these rows; a namespace scope never builds an administrative key
    if !cluster_admin_of(
        scope,
        &[
            ScopePurpose::ClusterSessionRead,
            ScopePurpose::ClusterSessionIssue,
        ],
    ) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(())
}

/// The scopes that build a Session `0x28` or CredentialHashIndex `0x29` key: [`cluster_session_scope`]'s two, and (S4.21
/// cluster logout) the `ClusterSessionRevoke` scope, which names these two rows and no other (never a `0x04` or `0x25`).
fn session_row_scope(scope: &MetadataScope) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's conditions of 16 November 2026) the revoke scope builds the session and its index
    // only; the gate pins each to one exact key and admits the 0x28 write as a compare-and-set alone
    if cluster_admin_of(scope, &[ScopePurpose::ClusterSessionRevoke]) {
        return Ok(());
    }
    cluster_session_scope(scope)
}

/// (S1.18 issuer, nv-stx5's rulings Q1-Q3) The scopes that name a product-realm account row beyond the bootstrap's
/// tenant-rows scope: the account lookup (all four rows) and, for the `0x25` row only, the session issue.
fn account_lookup_scope(scope: &MetadataScope) -> bool {
    cluster_admin_of(scope, &[ScopePurpose::ClusterAccountLookup])
}

/// A 16-byte ID field of a cluster session body.
fn body_id16(b: &[u8]) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b)
        .map_err(|_| MdCodecError::ValueMalformed("cluster session body id is not 16 bytes").into())
}

/// Session `0x28` key: system administrative scope, `01 20 00 28 ‖ session_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterSessionKey {
    pub session_id: CredentialId,
}

impl RecordKey for ClusterSessionKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S3.9 slice 5b B2) a job.requested mint names exactly its pinned session, the requester's
        // credential the event's binding records; any other session is refused
        let mint_session = scope.purpose == ScopePurpose::JobRequestedMint
            && scope
                .job_mint
                .as_ref()
                .is_some_and(|p| p.session == self.session_id);
        if !mint_session {
            session_row_scope(scope)?;
        }
        let mut k = KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_SESSION)?;
        k.id(self.session_id.as_bytes())?;
        Ok(k.finish()?)
    }
}

/// CredentialHashIndex `0x29` key: system administrative scope, `01 20 00 29 ‖ credential_kind ‖ 0x01 ‖ token_hash`.
/// The hash is an index key and a credential: never logged (this type has no `Debug`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CredentialHashIndexKey {
    pub credential_kind: u8,
    pub token_hash: [u8; 32],
}

impl RecordKey for CredentialHashIndexKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        session_row_scope(scope)?;
        let mut k =
            KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_CREDENTIAL_HASH_INDEX)?;
        k.u8(self.credential_kind).digest_sha256(&self.token_hash);
        Ok(k.finish()?)
    }
}

/// Principal `0x04` key: under the principal's home, system (`home` `None`) or a tenant's administrative scope,
/// `01 20 00 04 ‖ principal_id` or `01 20 01 ‖ tenant ‖ 04 ‖ principal_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalKey {
    pub home: Option<TenantId>,
    pub principal: PrincipalId,
}

impl RecordKey for PrincipalKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (KMS 2e (ii-a2)) a NamespaceProfileAdmin scope names exactly one Principal row: its own
        // actor's, under its own tenant (a principal homed anywhere else is never read, so it never passes the check)
        let own_actor = self
            .home
            .as_ref()
            .is_some_and(|t| profile_admin_of(scope, t))
            && (scope.profile_actor() == Some(&self.principal)
                // SEAM-03 INV-MD-02: (S4.7 slice 5, nv-stx5's ruling) a RoleBindingAdmin create also names its
                // subject's row, under the same tenant: one exact key, never a range
                || (scope.purpose == ScopePurpose::RoleBindingAdmin
                    && scope.binding_subject() == Some(&self.principal))
                // SEAM-03 INV-MD-02: (S4.19 T3) a BucketOwnershipAdmin transfer names its target's row, under the same
                // tenant: one exact key, never a range
                || (scope.purpose == ScopePurpose::BucketOwnershipAdmin
                    && scope.binding_subject() == Some(&self.principal))
                // SEAM-03 INV-MD-02: (S4.19 T3 user grant) a LimitsAdmin TenantUser or a kind-0x02 BudgetGrantAdmin
                // scope also names its target user's row, under its own tenant: one exact key, never another principal
                || (matches!(
                    scope.purpose,
                    ScopePurpose::LimitsAdmin | ScopePurpose::BudgetGrantAdmin
                ) && scope.target_user.as_ref() == Some(&self.principal)));
        // SEAM-03 INV-MD-02: (P9 9b-3) the bootstrap scope names a Principal homed in its latched tenant only (the root
        // is homed Tenant(t), nv-stx8, 13 November 2026)
        let bootstrap_root = (self.home.is_some() && bootstrap_tenant(scope) == self.home.as_ref())
            // SEAM-03 INV-MD-02: (S4.2-D) the system-root step's scope (no latched tenant) names a system-home
            // Principal only; the tenant-rows scope never names one, nor this scope a tenant's
            || (self.home.is_none() && system_root_scope(scope));
        // SEAM-03 INV-MD-02: (S4.21, nv-stx5's ruling of 14 November 2026, item 3) a NamespaceAuthzRead scope names
        // exactly its subject's row, under its own tenant or the system home: one exact key, never another principal
        let authz_subject = scope.purpose == ScopePurpose::NamespaceAuthzRead
            && scope.domain == DomainClass::Namespace
            && scope.binding_subject() == Some(&self.principal)
            && (self.home.is_none() || self.home == scope.tenant);
        // SEAM-03 INV-MD-02: (S5.8 slice 1, nv-stx5's ruling of 15 November 2026, item 4 (c)) a RoleBindingRead scope
        // names exactly its subject's row at the system home: one exact key, never another principal or home
        let system_subject = self.home.is_none()
            && cluster_admin_of(scope, &[ScopePurpose::RoleBindingRead])
            && scope.binding_subject() == Some(&self.principal);
        // SEAM-03 INV-MD-02: (S4.19 PR-A, /usage owners[]; SEAM-17 co-owner nv-stx3's condition) a namespace target's
        // LimitsAdmin scope names a bucket owner's row homed in its own tenant only (never the system home or another
        // tenant's), so an owner of another tenant is never resolved, only concealed
        let usage_owner = scope.purpose == ScopePurpose::LimitsAdmin
            && scope.domain == DomainClass::Namespace
            && scope.namespace.is_some()
            && self.home.is_some()
            && self.home == scope.tenant;
        // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's LimitsAdmin scope names its own actor's row at the system home,
        // the role check's one System 0x04 read (SEAM-21 INV-ADM-19): one exact key, never another principal
        let limits_actor_system = self.home.is_none()
            && crate::admin_audit::is_tenant_limits_admin(scope)
            && scope.profile_actor() == Some(&self.principal);
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2/C3) a TenantInventoryRead scope
        // names a principal homed in its own tenant only: never the system home, never another tenant's home
        let inventory_user = self.home.is_some() && self.home == inventory_tenant(scope);
        // SEAM-03 INV-MD-02: (S5.8 slice 2, nv-stx5's 0x04 guard) an IngressGroupsWrite scope names exactly its grant
        // principal's row at the system home, the one 0x04 its transaction locks: never another principal or home
        let ingress_write_principal = self.home.is_none()
            && scope.purpose == ScopePurpose::IngressGroupsWrite
            && scope
                .ingress_write()
                .is_some_and(|f| f.principal == self.principal);
        // SEAM-03 INV-MD-02: (S3.6 slice 2, the M2 re-check) a grant-built tenant-user PrincipalAdmin scope names exactly
        // its allow's actor's row at the system home, the one 0x04 its transaction re-reads: never another principal or
        // home, and the S3 CreatePrincipal scope (no allow) names none
        let tenant_user_actor = self.home.is_none()
            && scope.purpose == ScopePurpose::PrincipalAdmin
            && scope
                .tenant_user_allow()
                .is_some_and(|f| f.principal == self.principal);
        // SEAM-03 INV-MD-02: (SEAM-06 §3.15.5, XO ruling M1) a TimePolicyWrite scope names exactly its grant principal's
        // row at the system home, the one 0x04 CP-019's change transaction locks: never another principal or home
        let time_policy_principal = self.home.is_none()
            && scope
                .time_policy_write()
                .is_some_and(|f| f.principal == self.principal);
        // SEAM-03 INV-MD-02: (S4.2-C) a SystemRoleBindingAdmin scope names its own actor's and its subject's rows at the
        // system home (the grant's role check and its subject check): two exact keys, never another principal or home
        let system_grant = self.home.is_none()
            && crate::admin_audit::is_system_role_binding_admin(scope)
            && (scope.profile_actor() == Some(&self.principal)
                || scope.binding_subject() == Some(&self.principal));
        // SEAM-03 INV-MD-02: (S3.6 slice 1a) a TenantCreate scope names exactly two rows: its actor's at the system home
        // (the super-admin decision) and its new root's under its new tenant (the root it inserts)
        let tenant_create = crate::admin_audit::created_tenant(scope).is_some_and(|t| {
            (self.home.is_none() && scope.profile_actor() == Some(&self.principal))
                || (self.home == Some(t) && scope.binding_subject() == Some(&self.principal))
        });
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) a NamespaceCreate scope names exactly one row: its actor's at the system home
        // (the super-admin decision)
        let namespace_create = crate::admin_audit::created_namespace(scope).is_some()
            && self.home.is_none()
            && scope.profile_actor() == Some(&self.principal);
        // SEAM-03 INV-MD-02: (S1.18 issuer, nv-stx5's rulings Q2 and Q3) the account lookup and the session issue read
        // the principal's 0x04 row under the home the 0x05 entry names; the gate pins each read to one exact key
        if !own_actor
            && !bootstrap_root
            && !account_lookup_scope(scope)
            && !authz_subject
            && !system_subject
            && !usage_owner
            && !limits_actor_system
            && !inventory_user
            && !ingress_write_principal
            && !tenant_user_actor
            && !time_policy_principal
            && !system_grant
            && !tenant_create
            && !namespace_create
            // SEAM-03 INV-MD-02: (S4.10 P2 (a)) a CredentialReset scope names exactly its target's row, under its own
            // tenant: never another principal or home
            && !self.home.zip(Some(self.principal)).is_some_and(|k| reset_target(scope) == Some(k))
            // SEAM-03 INV-MD-02: (S4.10 P2 (b)) and an issue scope its actor's row at the system home (its decision)
            && !(self.home.is_none()
                && crate::admin_audit::reset_issuer(scope) == Some(self.principal))
        {
            cluster_session_scope(scope)?;
        }
        self.key_bytes()
    }
}

/// (S4.10 P2 (a)) The `(home tenant, target principal)` of a `CredentialReset` scope of its one exact shape:
/// Administrative, a tenant, no namespace, a target and a self-marked commit; (P2 (b)) and of a `CredentialResetIssue`
/// scope of that shape. `None` for every other scope.
pub(crate) fn reset_target(scope: &MetadataScope) -> Option<(TenantId, PrincipalId)> {
    (matches!(
        scope.purpose,
        ScopePurpose::CredentialReset | ScopePurpose::CredentialResetIssue
    ) && scope.domain == DomainClass::Administrative
        && scope.namespace.is_none()
        && scope.self_marked.is_some())
    .then_some(scope.tenant.zip(scope.target_user))
    .flatten()
}

impl PrincipalKey {
    /// The key bytes, `01 20 01 ‖ tenant ‖ 04 ‖ principal_id` (or `01 20 00 04 ‖ …` for a System home), with no scope
    /// check: a store read or write goes through [`RecordKey::encode`] (the bed seed tools write raw rows with these
    /// bytes).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        let admin = match self.home {
            None => crate::key::AdminScope::System,
            Some(t) => crate::key::AdminScope::Tenant(*t.as_bytes()),
        };
        let mut k = KeyBuf::administrative(admin, FAMILY_PRINCIPAL)?;
        k.id(self.principal.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl ScanKey for PrincipalKey {
    const FAMILY: u8 = FAMILY_PRINCIPAL;
    /// A `0x04` key's home is its header's, which only [`Self::decode_under`] can prove against the scope: the tuple
    /// alone never names one, so it is refused here.
    fn decode_tail(_: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Err(MdCodecError::KeyMalformed("a principal key's home is its header's").into())
    }
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) a scanned key is parsed only after its
    // header is proven to be the inventory scope's own tenant's 0x04 header; the home is that tenant, never the system's
    // or another tenant's (the default `decode_under` reads namespace headers only)
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        let Some(tenant) = inventory_tenant(scope).filter(|t| {
            h.admin_scope == Some(crate::key::AdminScope::Tenant(*t.as_bytes()))
                && h.domain == DomainClass::Administrative
                && h.family == FAMILY_PRINCIPAL
                && h.record_family == FAMILY_PRINCIPAL
        }) else {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the scope tenant's principal header",
            )
            .into());
        };
        let principal = PrincipalId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("principal_id is not a PrincipalId"))?;
        r.finish()?;
        Ok(Self {
            home: Some(tenant),
            principal,
        })
    }
}

impl Record for crate::records::cluster_session::ClusterSessionRecord {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_SESSION;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::cluster_session::CLUSTER_SESSION_SCHEMA_VERSION;
    type Key = ClusterSessionKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, a session row is read only under its own session_id
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let session_id = CredentialId::from_bytes(body_id16(&self.session_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("session_id"))?;
        Ok(Some(ClusterSessionKey { session_id }))
    }
}

impl Record for crate::records::cluster_session::CredentialHashIndexRecord {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_CREDENTIAL_HASH_INDEX;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::cluster_session::CLUSTER_SESSION_SCHEMA_VERSION;
    type Key = CredentialHashIndexKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, an index row is read only under its own kind and hash
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let credential_kind = u8::try_from(self.credential_kind)
            .map_err(|_| MdCodecError::ValueMalformed("credential_kind"))?;
        let token_hash = <[u8; 32]>::try_from(self.token_hash.as_slice())
            .map_err(|_| MdCodecError::ValueMalformed("token_hash"))?;
        Ok(Some(CredentialHashIndexKey {
            credential_kind,
            token_hash,
        }))
    }
}

impl Record for crate::records::cluster_session::PrincipalRecord {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_PRINCIPAL;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::cluster_session::CLUSTER_SESSION_SCHEMA_VERSION;
    type Key = PrincipalKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, a principal row is read only under its own home scope and principal_id
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let principal = PrincipalId::from_bytes(body_id16(&self.principal_id)?)
            .map_err(|_| MdCodecError::ValueMalformed("principal_id"))?;
        let home = if self.home_tenant_id.is_empty() {
            None
        } else {
            Some(
                TenantId::from_bytes(body_id16(&self.home_tenant_id)?)
                    .map_err(|_| MdCodecError::ValueMalformed("home_tenant_id"))?,
            )
        };
        Ok(Some(PrincipalKey { home, principal }))
    }
}

/// (S1.18 issuer codecs) The administrative ProductRealm family tag (§3.4.6 row `0x03`, tuple `realm_id`, System).
pub const FAMILY_PRODUCT_REALM: u8 = 0x03;
/// (S1.18 issuer codecs) The administrative PrincipalByLoginName family tag (§3.4.6 row `0x05`, tuple
/// `realm_id ‖ login_name:esc`, System; nv-stx5's SEAM-03 ruling Q1 of 13 November 2026).
pub const FAMILY_PRINCIPAL_BY_LOGIN_NAME: u8 = 0x05;
/// (S1.18 issuer codecs) The administrative LocalCredential family tag (§3.4.6 row `0x25`, tuple
/// `principal_id ‖ credential_id`, under the principal's home).
pub const FAMILY_LOCAL_CREDENTIAL: u8 = 0x25;

/// The latched tenant of a `ClusterBootstrap` scope whose grant carries one (P9 9b-3's tenant-rows scope): the one
/// scope that builds a local account key in this slice. nv-stx5's SEAM-03 ruling Q1 and the XO's of 13 November 2026:
/// 9b-3 writes the root's `0x03` and `0x05` at System and its `0x25` at `Tenant(t)`, `t` the latched tenant. The S1.18
/// account lookup and session issue purposes reach these keys through their own checks (`account_lookup_scope`,
/// `cluster_admin_of`), never through this one.
fn account_rows_tenant(scope: &MetadataScope) -> Option<&TenantId> {
    // (P9 9b-3b) one rule with the tenant rows' key encoders: 9b-3's `bootstrap_tenant`
    bootstrap_tenant(scope)
}

/// ProductRealm `0x03` key: System administrative scope, `01 20 00 03 ‖ realm_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProductRealmKey {
    pub realm_id: [u8; 16],
}

impl ProductRealmKey {
    /// The key bytes, with no scope check: a store read or write goes through [`RecordKey::encode`].
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for an all-zero realm.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        let mut k = KeyBuf::administrative(crate::key::AdminScope::System, FAMILY_PRODUCT_REALM)?;
        k.id(&self.realm_id)?;
        Ok(k.finish()?)
    }
}

impl RecordKey for ProductRealmKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S1.18, nv-stx5's ruling Q1) only the tenant-rows bootstrap scope and (Q2) the account
        // lookup's scope name a realm row here, and (S4.2-D) the system-root step's scope, which the gate lets read it
        // only (the root's step requires the realm Active, never writes it)
        if account_rows_tenant(scope).is_none()
            && !account_lookup_scope(scope)
            && !system_root_scope(scope)
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

/// PrincipalByLoginName `0x05` key: System administrative scope, `01 20 00 05 ‖ realm_id ‖ esc(login)`. `login` is the
/// canonical login name's bytes (`nv_stx_auth::local::canonical_login`, the node realm's normaliser, applied before
/// this key is built), stored byte for byte. A login name is never logged: `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginNameKey {
    pub realm_id: [u8; 16],
    pub login: Vec<u8>,
}

impl core::fmt::Debug for LoginNameKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-14 INV-AUZ-41: (nv-stx5's ruling Q1) a login name never reaches a log
        f.debug_struct("LoginNameKey")
            .field("realm_id", &self.realm_id)
            .field("login_len", &self.login.len())
            .finish()
    }
}

impl LoginNameKey {
    /// The key bytes (key-layout.v1.toml family `0x05`, `realm_id:id128`, `login_name:esc`), with no scope check: a
    /// store read or write goes through [`RecordKey::encode`]. The error names no login byte.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for an all-zero realm or an empty login; `MD_BOUND_EXCEEDED` above the key bound.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        if self.login.is_empty() {
            return Err(MdCodecError::KeyMalformed("login name is empty").into());
        }
        let mut k = KeyBuf::administrative(
            crate::key::AdminScope::System,
            FAMILY_PRINCIPAL_BY_LOGIN_NAME,
        )?;
        k.id(&self.realm_id)?.esc(&self.login);
        Ok(k.finish()?)
    }

    /// The key [`LoginNameKey::key_bytes`] encoded: a System-scope `0x05` key, a non-zero realm and a non-empty,
    /// terminated login, with no trailing byte.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for any other bytes.
    pub fn decode(key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        if h.domain != DomainClass::Administrative
            || h.admin_scope != Some(crate::key::AdminScope::System)
            || h.family != FAMILY_PRINCIPAL_BY_LOGIN_NAME
        {
            return Err(MdCodecError::KeyMalformed("not a system PrincipalByLoginName key").into());
        }
        let realm_id = r.id()?;
        let login = r.esc()?;
        r.finish()?;
        if login.is_empty() {
            return Err(MdCodecError::KeyMalformed("login name is empty").into());
        }
        Ok(Self { realm_id, login })
    }
}

impl RecordKey for LoginNameKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S1.18, nv-stx5's ruling Q1: 9b-3 writes 0x05 at System) only the tenant-rows bootstrap
        // scope and (Q2) the account lookup's scope name a login-name row here, and (S4.2-D) the system-root step's
        // scope (the system root's own login, insert-if-absent)
        // SEAM-03 INV-MD-02: (S4.10 P2 (a), nv-stx7's condition (a1)) and a CredentialReset scope: the login's
        // uniqueness read at issue, and at redeem that read plus the first credential's insert-if-absent
        if account_rows_tenant(scope).is_none()
            && !account_lookup_scope(scope)
            && !system_root_scope(scope)
            && reset_target(scope).is_none()
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

/// LocalCredential `0x25` key: under the principal's home, `01 20 01 ‖ tenant ‖ 25 ‖ principal_id ‖ credential_id`
/// (or `01 20 00 25 ‖ …` for a System home).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalCredentialKey {
    pub home: Option<TenantId>,
    pub principal: PrincipalId,
    pub credential: CredentialId,
}

impl LocalCredentialKey {
    /// The key bytes, with no scope check: a store read or write goes through [`RecordKey::encode`].
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        let admin = match self.home {
            None => crate::key::AdminScope::System,
            Some(t) => crate::key::AdminScope::Tenant(*t.as_bytes()),
        };
        let mut k = KeyBuf::administrative(admin, FAMILY_LOCAL_CREDENTIAL)?;
        k.id(self.principal.as_bytes())?
            .id(self.credential.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl RecordKey for LocalCredentialKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S1.18; the XO's ruling: the root's 0x25 at Tenant(t)) the tenant-rows bootstrap scope
        // names a credential row only under its own latched tenant, taken from the scope. (nv-stx5's rulings Q2 and Q3)
        // the account lookup and the session issue name it under the home the System 0x05 entry names; the gate pins
        // each read to one exact key, and CP-019 binds the row to that entry (principal, credential, realm)
        let bootstrap = account_rows_tenant(scope).is_some_and(|t| self.home.as_ref() == Some(t))
            // SEAM-03 INV-MD-02: (S4.2-D) the system-root step's scope names a system-home credential row only
            || (self.home.is_none() && system_root_scope(scope));
        let issuer = cluster_admin_of(
            scope,
            &[
                ScopePurpose::ClusterAccountLookup,
                ScopePurpose::ClusterSessionIssue,
            ],
        );
        // SEAM-03 INV-MD-02: (S4.10 P2 (a)) a CredentialReset scope names its target's credential rows only, under its
        // own tenant
        let reset = self
            .home
            .is_some_and(|h| reset_target(scope) == Some((h, self.principal)));
        if !bootstrap && !issuer && !reset {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

// SEAM-03 INV-MD-02: (S4.10 P2 (a), nv-stx7's condition (a2)) a scanned credential key is parsed only after its header is
// proven to be the CredentialReset scope's own tenant's 0x25 header and its principal the scope's target; the default
// `decode_under` reads namespace headers only
impl ScanKey for LocalCredentialKey {
    const FAMILY: u8 = FAMILY_LOCAL_CREDENTIAL;
    /// A `0x25` key's home is its header's, which only [`Self::decode_under`] can prove against the scope.
    fn decode_tail(_: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Err(MdCodecError::KeyMalformed("a credential key's home is its header's").into())
    }
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        let Some((home, target)) = reset_target(scope).filter(|(t, _)| {
            h.admin_scope == Some(crate::key::AdminScope::Tenant(*t.as_bytes()))
                && h.domain == DomainClass::Administrative
                && h.family == FAMILY_LOCAL_CREDENTIAL
                && h.record_family == FAMILY_LOCAL_CREDENTIAL
        }) else {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the reset target's 0x25 header",
            )
            .into());
        };
        let principal = PrincipalId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("principal_id is not a PrincipalId"))?;
        let credential = CredentialId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("credential_id is not a CredentialId"))?;
        r.finish()?;
        if principal != target {
            return Err(MdCodecError::KeyMalformed("scanned key of another principal").into());
        }
        Ok(Self {
            home: Some(home),
            principal,
            credential,
        })
    }
}

/// (S4.10 P2 (a)) The administrative CredentialReset family tag (§3.4.6 row `0x27`, tuple `credential_id:id128`,
/// tenant or system scope).
pub const FAMILY_CREDENTIAL_RESET: u8 = 0x27;

/// CredentialReset `0x27` key: under the target's home, `01 20 01 ‖ tenant ‖ 27 ‖ credential_id`. Only a
/// `CredentialReset` scope of that same tenant builds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialResetKey {
    pub home: TenantId,
    pub credential: CredentialId,
}

impl CredentialResetKey {
    /// The key bytes, with no scope check: a store read or write goes through [`RecordKey::encode`].
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn key_bytes(&self) -> Result<Vec<u8>, MdError> {
        let mut k = KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*self.home.as_bytes()),
            FAMILY_CREDENTIAL_RESET,
        )?;
        k.id(self.credential.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl RecordKey for CredentialResetKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.10 P2 (a)) only a CredentialReset scope names a reset row, under its own tenant
        if reset_target(scope).is_none_or(|(t, _)| t != self.home) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        self.key_bytes()
    }
}

impl ScanKey for CredentialResetKey {
    const FAMILY: u8 = FAMILY_CREDENTIAL_RESET;
    /// A `0x27` key's home is its header's, which only [`Self::decode_under`] can prove against the scope.
    fn decode_tail(_: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Err(MdCodecError::KeyMalformed("a credential reset key's home is its header's").into())
    }
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        // SEAM-03 INV-MD-02: (S4.10 P2 (b)) a scanned reset key is under the scope's own tenant's 0x27 header only
        let Some((home, _)) = reset_target(scope).filter(|(t, _)| {
            h.admin_scope == Some(crate::key::AdminScope::Tenant(*t.as_bytes()))
                && h.domain == DomainClass::Administrative
                && h.family == FAMILY_CREDENTIAL_RESET
                && h.record_family == FAMILY_CREDENTIAL_RESET
        }) else {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the reset tenant's 0x27 header",
            )
            .into());
        };
        let credential = CredentialId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("credential_id is not a CredentialId"))?;
        r.finish()?;
        Ok(Self { home, credential })
    }
}

impl Record for crate::records::credential_reset::CredentialReset {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_CREDENTIAL_RESET;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::credential_reset::CREDENTIAL_RESET_SCHEMA_VERSION;
    type Key = CredentialResetKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a reset row is read only under its own home and credential_id
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        let home = <[u8; 16]>::try_from(self.home_tenant_id.as_slice()).ok();
        if h.domain != DomainClass::Administrative
            || h.family != FAMILY_CREDENTIAL_RESET
            || home.is_none_or(|t| h.admin_scope != Some(crate::key::AdminScope::Tenant(t)))
        {
            return Ok(false);
        }
        let credential = r.id()?;
        r.finish()?;
        Ok(credential.as_slice() == self.credential_id.as_slice())
    }
}

impl Record for crate::records::local_account::ProductRealmBody {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_PRODUCT_REALM;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::local_account::LOCAL_ACCOUNT_SCHEMA_VERSION;
    type Key = ProductRealmKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-05: R9, a realm row is read only under its own realm_id
    fn self_key(&self) -> Result<Option<Self::Key>, MdError> {
        let realm_id = <[u8; 16]>::try_from(self.realm_id.as_slice())
            .map_err(|_| MdCodecError::ValueMalformed("realm_id"))?;
        Ok(Some(ProductRealmKey { realm_id }))
    }
}

impl Record for crate::records::local_account::LoginNameEntry {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_PRINCIPAL_BY_LOGIN_NAME;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::local_account::LOCAL_ACCOUNT_SCHEMA_VERSION;
    type Key = LoginNameKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: the body names neither its realm nor its login, so R9 is the key's form: a System-scope 0x05
    // key with a realm and a login; the value binds its principal, which the account lookup checks against the 0x25 row
    // (nv-stx5's ruling Q1: 0x25.principal_id == entry.principal_id and 0x04.home == entry.home)
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        Ok(LoginNameKey::decode(key).is_ok())
    }
}

impl Record for crate::records::local_account::LocalCredentialBody {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_LOCAL_CREDENTIAL;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::local_account::LOCAL_ACCOUNT_SCHEMA_VERSION;
    type Key = LocalCredentialKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a credential row is read only under its own principal_id and credential_id; the body does
    // not name the home, which the §3.5 owner stamp binds to the key's scope (INV-MD-05)
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        if h.domain != DomainClass::Administrative || h.family != FAMILY_LOCAL_CREDENTIAL {
            return Ok(false);
        }
        let principal = r.id()?;
        let credential = r.id()?;
        r.finish()?;
        Ok(principal.as_slice() == self.principal_id.as_slice()
            && credential.as_slice() == self.credential_id.as_slice())
    }
}

/// SEAM-24 §3.12.1 (XO ruling (ii) condition 2, 9 November 2026): the one typed writer of a BackupKeyDependency `0x0B`
/// row. It writes `dep` at `k` and, in the same transaction, puts the namespace's BackupCoverage as accepted: a row
/// already accepted keeps its `first_accepted_seq` (the first stays the first, never lowered), and an absent or
/// never-accepted row becomes `accepted_seq`. CP-019's commit refuses a `0x0B` put without that coverage put, so a
/// writer that bypasses this function cannot commit either.
///
/// Both rows are written by compare-and-set: the coverage at the revision this function reads, `dep` at
/// `dep_revision`, the revision of `k` the caller read in this transaction (`None`: absent, so insert-if-absent).
///
/// # Errors
/// The transaction's read and write errors.
pub async fn upsert_key_dependency<T: GuardedTxn>(
    txn: &mut T,
    namespace: nv_stx_types::id::NamespaceId,
    k: &BackupKeyDependencyKey,
    dep: &backup::BackupKeyDependency,
    dep_revision: Option<u64>,
    accepted_seq: core::num::NonZeroU64,
) -> Result<(), MdError> {
    upsert_key_dependencies(txn, namespace, &[(*k, dep, dep_revision)], accepted_seq).await
}

/// (S4.18 T2-1e-2b, F3) [`upsert_key_dependency`] for every row of `deps` (key, row, the revision of the key the caller
/// read in this transaction) in one acceptance: the namespace's BackupCoverage is read and put ONCE, as accepted, then
/// each `0x0B` row by compare-and-set. An empty `deps` writes the coverage only.
///
/// # Errors
/// The transaction's read and write errors.
pub async fn upsert_key_dependencies<T: GuardedTxn>(
    txn: &mut T,
    namespace: nv_stx_types::id::NamespaceId,
    deps: &[(
        BackupKeyDependencyKey,
        &backup::BackupKeyDependency,
        Option<u64>,
    )],
    accepted_seq: core::num::NonZeroU64,
) -> Result<(), MdError> {
    let ck = BackupCoverageKey { namespace };
    let held = txn.get_for_update::<backup::BackupCoverage>(&ck).await?;
    let first = held
        .as_ref()
        .and_then(|v| v.record.first_accepted_seq)
        .unwrap_or(accepted_seq.get());
    // SEAM-03 INV-MD-02: a ticket scope writes a 0xB0 row only by insert-if-absent or compare-and-set at the revision
    // this transaction read, never a plain put (owner ruling of 17 November 2026: 0x0B under the 0x0C rules)
    txn.put_if_revision(
        &ck,
        &backup::BackupCoverage {
            first_accepted_seq: Some(first),
        },
        held.map(|v| v.revision),
    )?;
    for (k, dep, dep_revision) in deps {
        txn.put_if_revision(k, *dep, *dep_revision)?;
    }
    Ok(())
}

/// The DestinationGrant family tag (§3.4.4; SEAM-14 §3.16; WP-D2-05 task 2).
pub const FAMILY_DESTINATION_GRANT: u8 = 0x44;

/// DestinationGrant `0x44` key (§3.4.4): `(grant_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationGrantKey {
    pub grant: nv_stx_types::id::DestinationGrantId,
}

impl ReadSetKey for DestinationGrantKey {
    const FAMILY: u8 = FAMILY_DESTINATION_GRANT;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.grant.as_bytes())?;
        Ok(())
    }
}

read_set_key!(DestinationGrantKey);

impl Record for crate::records::destination_grant::DestinationGrant {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_DESTINATION_GRANT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::destination_grant::DESTINATION_GRANT_SCHEMA_VERSION;
    type Key = DestinationGrantKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::destination_grant::DESTINATION_GRANT_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<DestinationGrantKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the grant it is stored under, so a revoke by grant ID finds the row a
        // publish reads (fail closed: a row whose body names another grant is refused, never covered)
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::destination_grant::DestinationGrant {
    fn own_key(&self) -> Result<DestinationGrantKey, MdError> {
        let id: [u8; 16] = self
            .grant_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("grant_id is not 16 bytes"))?;
        Ok(DestinationGrantKey {
            grant: nv_stx_types::id::DestinationGrantId::from_bytes(id).map_err(|_| {
                MdCodecError::ValueMalformed("grant_id is not a DestinationGrantId")
            })?,
        })
    }
}

/// The Destination family tag (§3.4.4 `0x0E`; SEAM-16 §3.8, §3.24; S4.18 B3a).
pub const FAMILY_DESTINATION: u8 = 0x0E;

/// Destination `0x0E` key (§3.4.4): `(dest_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationKey {
    /// The destination ID (`id128`).
    pub dest_id: [u8; 16],
}

impl ReadSetKey for DestinationKey {
    const FAMILY: u8 = FAMILY_DESTINATION;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(&self.dest_id)?;
        Ok(())
    }
}

read_set_key!(DestinationKey);

impl Record for crate::records::destination::Destination {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_DESTINATION;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::destination::DESTINATION_SCHEMA_VERSION;
    type Key = DestinationKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::destination::DESTINATION_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<DestinationKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the destination it is stored under; a row naming another is refused
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::destination::Destination {
    fn own_key(&self) -> Result<DestinationKey, MdError> {
        let dest_id: [u8; 16] = self
            .dest_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("dest_id is not 16 bytes"))?;
        Ok(DestinationKey { dest_id })
    }
}

/// The DerivedArtifact family tag (§3.4.4 `0x17`; SEAM-16 §3.17; S3.5 slice 2).
pub const FAMILY_DERIVED_ARTIFACT: u8 = 0x17;

/// DerivedArtifact `0x17` key (§3.4.4): `(bucket_id, key:esc, generation, artifact_id)`, the derived output version's
/// own object and generation and the `DerivedArtifactId` its ObjectVersion field 24 names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedArtifactKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
    pub artifact: nv_stx_types::id::DerivedArtifactId,
}

impl ReadSetKey for DerivedArtifactKey {
    const FAMILY: u8 = FAMILY_DERIVED_ARTIFACT;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?
            .esc(self.key.as_bytes())
            .id(self.generation.as_bytes())?
            .id(self.artifact.as_bytes())?;
        Ok(())
    }
}

read_set_key!(DerivedArtifactKey);

impl Record for crate::records::derived_artifact::DerivedArtifact {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_DERIVED_ARTIFACT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::derived_artifact::DERIVED_ARTIFACT_SCHEMA_VERSION;
    type Key = DerivedArtifactKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::derived_artifact::DERIVED_ARTIFACT_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        // SEAM-03 INV-MD-38: R9's rule, the body names the artifact it is stored under (the key's last 16 bytes), so a
        // version's lineage_ref never finds another output's lineage row
        let id: [u8; 16] = self
            .artifact_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("artifact_id is not 16 bytes"))?;
        Ok(key.ends_with(&id))
    }
}

/// The NamespaceSecurityProfile family tag (§3.4.4 `0xC0`; SEAM-02 §3.9).
pub const FAMILY_NAMESPACE_SECURITY_PROFILE: u8 = 0xC0;

/// NamespaceSecurityProfile `0xC0` key (§3.4.4): `(profile_version)`. Every version is retained (§3.6 L688).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceSecurityProfileKey {
    pub profile_version: u64,
}

impl ReadSetKey for NamespaceSecurityProfileKey {
    const FAMILY: u8 = FAMILY_NAMESPACE_SECURITY_PROFILE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u64(self.profile_version);
        Ok(())
    }
}

read_set_key!(NamespaceSecurityProfileKey);

impl ScanKey for NamespaceSecurityProfileKey {
    const FAMILY: u8 = FAMILY_NAMESPACE_SECURITY_PROFILE;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Ok(Self {
            profile_version: r.u64()?,
        })
    }
}

impl Record for crate::records::namespace_security_profile::NamespaceSecurityProfile {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_NAMESPACE_SECURITY_PROFILE;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::namespace_security_profile::NAMESPACE_SECURITY_PROFILE_SCHEMA_VERSION;
    type Key = NamespaceSecurityProfileKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::namespace_security_profile::NAMESPACE_SECURITY_PROFILE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<NamespaceSecurityProfileKey>, MdError> {
        // SEAM-03 INV-MD-38: the body's profile_version is its key's (nv-stx5 condition 2), so a row stored under
        // another version is refused, never read as the current profile
        Ok(Some(NamespaceSecurityProfileKey {
            profile_version: self.profile_version,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(
            NamespaceSecurityProfileKey {
                profile_version: self.profile_version,
            }
            .encode_in(ns)?,
        ))
    }
}

/// (S4.10b2-1) The SecurityDomainRegistration family tag (§3.4.4 `0xC3`, pending the docs PR's row).
pub const FAMILY_SECURITY_DOMAIN_REGISTRATION: u8 =
    crate::records::security_domain_registration::SECURITY_DOMAIN_REGISTRATION_FAMILY;

/// (S4.10b2-1) SecurityDomainRegistration `0xC3` key: `(security_domain)`, one record per (namespace, security domain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityDomainRegistrationKey {
    pub security_domain: nv_stx_types::id::SecurityDomainId,
}

impl ReadSetKey for SecurityDomainRegistrationKey {
    const FAMILY: u8 = FAMILY_SECURITY_DOMAIN_REGISTRATION;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.security_domain.as_bytes())?;
        Ok(())
    }
}

read_set_key!(SecurityDomainRegistrationKey);

impl Record for crate::records::security_domain_registration::SecurityDomainRegistration {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_SECURITY_DOMAIN_REGISTRATION;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 =
        crate::records::security_domain_registration::SECURITY_DOMAIN_REGISTRATION_SCHEMA_VERSION;
    type Key = SecurityDomainRegistrationKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::security_domain_registration::SECURITY_DOMAIN_REGISTRATION_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<SecurityDomainRegistrationKey>, MdError> {
        // SEAM-03 INV-MD-38: (nv-stx's condition 3) field 1 is the key's security domain: the store refuses a row
        // written to or read from another key
        Ok(Some(SecurityDomainRegistrationKey {
            security_domain: self.security_domain()?,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(
            SecurityDomainRegistrationKey {
                security_domain: self.security_domain()?,
            }
            .encode_in(ns)?,
        ))
    }
}

/// The whole NamespaceSecurityProfile `0xC0` range of `scope`'s namespace: every version, in version order, so a
/// reverse scan of limit 1 reads the current one (nv-stx5 condition 4).
///
/// # Errors
/// The codec's error for a scope with no namespace.
pub fn namespace_security_profile_range(
    scope: &MetadataScope,
) -> Result<crate::key::KeyRange, MdError> {
    let start = scope.key(FAMILY_NAMESPACE_SECURITY_PROFILE)?.finish()?;
    let end = crate::key::strinc(&start)?;
    Ok(crate::key::KeyRange { start, end })
}

/// The BucketEncryptionProfile family tag (§3.4.4 `0xC1`; SEAM-02 §3.10).
pub const FAMILY_BUCKET_ENCRYPTION_PROFILE: u8 = 0xC1;

/// BucketEncryptionProfile `0xC1` key (§3.4.4): `bucket_id`. One row per bucket, written at creation and never updated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketEncryptionProfileKey {
    pub bucket: BucketId,
}

impl ReadSetKey for BucketEncryptionProfileKey {
    const FAMILY: u8 = FAMILY_BUCKET_ENCRYPTION_PROFILE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?;
        Ok(())
    }
}

read_set_key!(BucketEncryptionProfileKey);

impl Record for nv_stx_types::profile::BucketEncryptionProfile {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BUCKET_ENCRYPTION_PROFILE;
    const SCHEMA_ID: u16 = BUCKET_ENCRYPTION_PROFILE_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = BUCKET_ENCRYPTION_PROFILE_SCHEMA_VERSION;
    type Key = BucketEncryptionProfileKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-38: SEAM-02's canonical bytes, the one encoding the decoder below accepts
        out.extend_from_slice(&nv_stx_types::Cbe::to_cbe_vec(self));
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, Self::SCHEMA_VERSION)?;
        // SEAM-02 INV-DM-14: a truncated, trailing or zeroed body is refused, never read as mode `none`
        <Self as nv_stx_types::Cbe>::from_cbe_slice(body).map_err(|_| {
            MdCodecError::ValueMalformed("bucket encryption profile body does not decode").into()
        })
    }
    fn self_key(&self) -> Result<Option<BucketEncryptionProfileKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the bucket it is stored under; a row under another bucket is refused
        Ok(Some(BucketEncryptionProfileKey {
            bucket: self.bucket(),
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-05: the body's `owner` is checked against the value header's owner stamp (§3.5 neighbour
        // rule), so a profile naming another namespace is never released
        if self.owner() != ns {
            return Err(MdCodecError::OwnershipMismatch.into());
        }
        Ok(Some(
            BucketEncryptionProfileKey {
                bucket: self.bucket(),
            }
            .encode_in(ns)?,
        ))
    }
}

/// The namespace-domain Idempotency family tag (§3.4.4 `0x0B`; SEAM-17 §3.6, SEAM-20 §3.16).
pub const FAMILY_IDEMPOTENCY: u8 = 0x0B;

/// Idempotency `0x0B` key (§3.4.4): `(actor_id:id128, idem_key:esc)`. KMS 2e (ii-a2) writes `idem_key` as the lowercase
/// hex of the SEAM-20 key fingerprint ([`crate::records::idempotency::idem_key_of`]), never the key itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyRecordKey {
    pub actor_id: [u8; 16],
    pub idem_key: String,
}

impl ReadSetKey for IdempotencyRecordKey {
    const FAMILY: u8 = FAMILY_IDEMPOTENCY;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // the key is 16-128 bytes of [A-Za-z0-9._~-] (SEAM-17 §3.6, SEAM-20 §3.16), and a fingerprint's hex is 16
        if !(16..=128).contains(&self.idem_key.len())
            || !self
                .idem_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        {
            return Err(MdCodecError::KeyMalformed("idempotency idem_key is malformed").into());
        }
        k.id(&self.actor_id)?.esc(self.idem_key.as_bytes());
        Ok(())
    }
}

read_set_key!(IdempotencyRecordKey);

impl Record for crate::records::idempotency::IdempotencyRecord {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_IDEMPOTENCY;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::idempotency::IDEMPOTENCY_SCHEMA_VERSION;
    type Key = IdempotencyRecordKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::idempotency::IDEMPOTENCY_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<IdempotencyRecordKey>, MdError> {
        // SEAM-03 INV-MD-38: the body's actor and fingerprint are its key's, so a record stored under another actor or
        // key is refused, never replayed for this one
        let (actor_id, idem_key) = self.key_fields()?;
        Ok(Some(IdempotencyRecordKey { actor_id, idem_key }))
    }
}

/// The administrative AdminIdempotency family tag (§3.4.6 `0x0B`, tenant or system scope; ADMIN §3 L100).
pub const FAMILY_ADMIN_IDEMPOTENCY: u8 = 0x0B;

/// (S4.2-B, WP-D3-02 task 5) AdminIdempotency `0x0B` key (§3.4.6): `(actor_id:id128, idem_key:esc)` under a tenant's
/// administrative header `01 20 01 ‖ tenant`, the same tuple and `idem_key` text as the namespace family's
/// [`IdempotencyRecordKey`]. Only a tenant target's `LimitsAdmin` scope builds it, for its own actor only, under its own
/// tenant; (S2.7 task 3 slice 1, nv-stx5's SEAM-03 ruling of 14 November 2026) the verified `InstallationAdmin` scope
/// under its own tenant; and (S4.2-C) a `SystemRoleBindingAdmin` scope, for its own actor only, under the System header
/// (`01 20 00 0B`); and (S3.6 slice 2, nv-stx's M1 ruling) the grant-built tenant-user `PrincipalAdmin` scope
/// ([`MetadataScope::for_tenant_user_create`]), for its own actor only, under its own tenant. Any other scope, actor or
/// header answers `MD_SCOPE_VIOLATION`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminIdempotencyKey {
    pub actor_id: [u8; 16],
    pub idem_key: String,
}

impl RecordKey for AdminIdempotencyKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: the header comes from the verified scope only: the installation create's own tenant,
        // (S4.2-B) the tenant target's own actor under its own tenant, one exact key, or (S4.2-C) the System grant's own
        // actor under the System header
        let own_actor = scope.profile_actor.map(|a| *a.as_bytes()) == Some(self.actor_id);
        let admin = match scope.tenant {
            Some(t) if scope.purpose == ScopePurpose::InstallationAdmin => {
                crate::key::AdminScope::Tenant(*t.as_bytes())
            }
            // (S4.19 T3 user grant) a tenant user target's too, under the same rules
            Some(t)
                if (crate::admin_audit::is_tenant_limits_admin(scope)
                    || crate::admin_audit::is_tenant_user_limits_admin(scope))
                    && own_actor =>
            {
                crate::key::AdminScope::Tenant(*t.as_bytes())
            }
            None if crate::admin_audit::is_system_role_binding_admin(scope) && own_actor => {
                crate::key::AdminScope::System
            }
            // (S3.6 slice 1a) the TenantCreate scope's own actor under the System header, never its new tenant's: a
            // retried create (a new tenant drawn) finds the first one's record
            Some(_) if crate::admin_audit::created_tenant(scope).is_some() && own_actor => {
                crate::key::AdminScope::System
            }
            // (S4.10 P2 (b)) the CredentialResetIssue scope's own actor under the System header, never the tenant's
            Some(_) if crate::admin_audit::reset_issuer(scope).is_some() && own_actor => {
                crate::key::AdminScope::System
            }
            // (S3.6 slice 1b) the NamespaceCreate scope's own actor under the System header, never the tenant's or the new
            // namespace's: a retried create (a new namespace drawn) finds the first one's record
            Some(_) if crate::admin_audit::created_namespace(scope).is_some() && own_actor => {
                crate::key::AdminScope::System
            }
            // SEAM-03 INV-MD-02: (S3.6 slice 2, nv-stx's M1 ruling (i)) a grant-built tenant-user PrincipalAdmin scope's
            // own actor under its own tenant's header; the S3 CreatePrincipal scope (no allow) builds none
            Some(t)
                if scope.purpose == ScopePurpose::PrincipalAdmin
                    && scope.tenant_user_allow().is_some()
                    && own_actor =>
            {
                crate::key::AdminScope::Tenant(*t.as_bytes())
            }
            _ => return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
        };
        let mut k = KeyBuf::administrative(admin, FAMILY_ADMIN_IDEMPOTENCY)?;
        // the namespace family's tail rules: 16-128 bytes of [A-Za-z0-9._~-]
        IdempotencyRecordKey {
            actor_id: self.actor_id,
            idem_key: self.idem_key.clone(),
        }
        .tail(&mut k)?;
        Ok(k.finish()?)
    }
}

/// (S4.2-B) An AdminIdempotency `0x0B` record: the namespace family's [`IdempotencyRecord`] body, schema and rules
/// unchanged (the SEAM-03 1.0 D3-b ruling: "the existing 0x0B codec and replay and fingerprint rules"), stored under a
/// tenant's administrative header.
///
/// [`IdempotencyRecord`]: crate::records::idempotency::IdempotencyRecord
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminIdempotencyRecord(pub crate::records::idempotency::IdempotencyRecord);

impl Record for AdminIdempotencyRecord {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_ADMIN_IDEMPOTENCY;
    const SCHEMA_ID: u16 = <crate::records::idempotency::IdempotencyRecord as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::idempotency::IDEMPOTENCY_SCHEMA_VERSION;
    type Key = AdminIdempotencyKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(&self.0)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::idempotency::IDEMPOTENCY_SCHEMA_VERSION,
        )?;
        Ok(Self(bodies::decode_body(body)?))
    }
    fn self_key(&self) -> Result<Option<AdminIdempotencyKey>, MdError> {
        // SEAM-03 INV-MD-38: as the namespace family's, a record stored under another actor or key is refused
        let (actor_id, idem_key) = self.0.key_fields()?;
        Ok(Some(AdminIdempotencyKey { actor_id, idem_key }))
    }
}

/// The BucketConfigDocument family tag (§3.4.4 `0x0A`; SEAM-21 §3.8.3, OD-ADM-10).
pub const FAMILY_BUCKET_CONFIG_DOCUMENT: u8 = 0x0A;

/// BucketConfigDocument `0x0A` key of a bucket's limits (§3.4.4: `(bucket_id, config_kind)`, `config_kind` `0x0100`
/// reserved for SEAM-21 bucket limits). The only BucketConfigDocument key v1 builds (SEAM-21 slice 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BucketLimitsKey {
    pub bucket: BucketId,
}

impl ReadSetKey for BucketLimitsKey {
    const FAMILY: u8 = FAMILY_BUCKET_CONFIG_DOCUMENT;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?
            .u16(crate::records::bucket_limits::CONFIG_KIND_BUCKET_LIMITS);
        Ok(())
    }
}

read_set_key!(BucketLimitsKey);

impl Record for crate::records::bucket_limits::BucketLimitsDocument {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BUCKET_CONFIG_DOCUMENT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::bucket_limits::BUCKET_LIMITS_SCHEMA_VERSION;
    type Key = BucketLimitsKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::bucket_limits::BUCKET_LIMITS_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<BucketLimitsKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the bucket it is stored under, so another bucket's document is refused
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::bucket_limits::BucketLimitsDocument {
    fn own_key(&self) -> Result<BucketLimitsKey, MdError> {
        let id: [u8; 16] = self
            .bucket
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("limits bucket is not 16 bytes"))?;
        Ok(BucketLimitsKey {
            bucket: BucketId::from_bytes(id)
                .map_err(|_| MdCodecError::ValueMalformed("limits bucket is not a BucketId"))?,
        })
    }
}

/// The administrative LimitsConfig family tag (§3.4.6 `0x09`, tenant scope; SEAM-21 §3.8.3, OD-ADM-10).
pub const FAMILY_LIMITS_CONFIG: u8 = 0x09;

/// (WP-D3-19 task 2) LimitsConfig `0x09` key: `01 20 01 tenant 09 scope_kind scope_id` (§3.4.6 tuple
/// `scope_kind:u8, scope_id`), under the owning tenant's administrative scope. A tenant's document is keyed
/// `(0x02, tenant)`, a namespace's `(0x03, namespace)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsConfigKey {
    pub scope_kind: u8,
    pub scope_id: [u8; 16],
}

impl LimitsConfigKey {
    /// The tenant's own document.
    pub fn tenant(t: TenantId) -> Self {
        Self {
            scope_kind: crate::records::limits_config::LIMITS_SCOPE_TENANT,
            scope_id: *t.as_bytes(),
        }
    }
    /// A namespace's document.
    pub fn namespace(n: NamespaceId) -> Self {
        Self {
            scope_kind: crate::records::limits_config::LIMITS_SCOPE_NAMESPACE,
            scope_id: *n.as_bytes(),
        }
    }
}

impl RecordKey for LimitsConfigKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        use crate::records::limits_config::{LIMITS_SCOPE_NAMESPACE, LIMITS_SCOPE_TENANT};
        // SEAM-03 INV-MD-02: only a LimitsAdmin scope builds the key, under its own tenant, and names its tenant's
        // document or its grant's namespace's; any other document of the tenant answers MD_SCOPE_VIOLATION
        let tenant = match (scope.purpose, scope.domain, scope.tenant, scope.namespace) {
            (ScopePurpose::LimitsAdmin, DomainClass::Administrative, Some(t), None) => t,
            // a namespace target's scope is that namespace's: the documents are still under its tenant
            (ScopePurpose::LimitsAdmin, DomainClass::Namespace, Some(t), Some(n))
                if scope.limits_namespace == Some(n) =>
            {
                t
            }
            // SEAM-03 INV-MD-02: (S4.19 T3) a BudgetGrantAdmin scope reads its tenant's own document only (the issue's
            // ceiling); it has no `limits_namespace`, so a namespace document stays unreachable below
            (ScopePurpose::BudgetGrantAdmin, DomainClass::Infrastructure, Some(t), None)
                if scope.budget_grant.is_some() =>
            {
                t
            }
            _ => return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
        };
        let reachable = match self.scope_kind {
            LIMITS_SCOPE_TENANT => self.scope_id == *tenant.as_bytes(),
            LIMITS_SCOPE_NAMESPACE => scope
                .limits_namespace
                .is_some_and(|n| self.scope_id == *n.as_bytes()),
            _ => false,
        };
        if !reachable {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut k = KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*tenant.as_bytes()),
            FAMILY_LIMITS_CONFIG,
        )?;
        k.u8(self.scope_kind).id(&self.scope_id)?;
        Ok(k.finish()?)
    }
}

impl Record for crate::records::limits_config::LimitsConfigDocument {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_LIMITS_CONFIG;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::limits_config::LIMITS_CONFIG_SCHEMA_VERSION;
    type Key = LimitsConfigKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::limits_config::LIMITS_CONFIG_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<LimitsConfigKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the scope it is stored under, so another scope's document is refused
        let kind = u8::try_from(self.scope_kind)
            .map_err(|_| MdCodecError::ValueMalformed("limits scope_kind is not a u8"))?;
        let id: [u8; 16] = self
            .scope_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("limits scope_id is not 16 bytes"))?;
        Ok(Some(LimitsConfigKey {
            scope_kind: kind,
            scope_id: id,
        }))
    }
}

/// The QuotaReservation family tag (§3.4.4 `0x60`; SEAM-21 §3.7.3).
pub const FAMILY_QUOTA_RESERVATION: u8 = 0x60;
/// The UsageCounterShard family tag (§3.4.4 `0x61`; SEAM-21 §3.7.2).
pub const FAMILY_USAGE_COUNTER_SHARD: u8 = 0x61;
/// The UsageReconciliation family tag (§3.4.4 `0x63`; SEAM-25 OD-BIL-11).
pub const FAMILY_USAGE_RECONCILIATION: u8 = 0x63;
/// The UsageDelta family tag (S4.19 metering-on follow-up; the §3.4.4 row follows in the daily docs PR): one metered
/// change of an unlimited bucket (a growth, or (M32) a decrement), keyed by its commit.
pub const FAMILY_USAGE_DELTA: u8 = 0x64;

/// (S4.19 T3) The SEAM-21 §3.3 scope of an escrow key, inside the transaction's own namespace: the namespace itself
/// (`scope_kind` `0x03`, a namespace grant's shards) or one of its buckets (`0x04`). No other scope kind is keyed in
/// this release.
// SEAM-21 INV-ADM-03: every escrow shard and reservation names its one scope; the key bytes carry its scope_kind
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaScope {
    /// `scope_kind` `0x03`: the namespace (always the transaction's own; the gate checks it).
    Namespace(NamespaceId),
    /// `scope_kind` `0x04`: a bucket of the namespace.
    Bucket(BucketId),
    /// (S4.19 T3 user grant) `scope_kind` `0x06`: a principal in the transaction's own namespace (the namespace is the
    /// key header's, SEAM-21 §3.3), sized from its PrincipalNamespaceGrant's instance.
    PrincipalInNamespace(PrincipalId),
}

impl QuotaScope {
    /// The SEAM-21 §3.3 `scope_kind` byte ([`crate::records::scope_kind`]): `0x03` Namespace, `0x04` Bucket, `0x06`
    /// PrincipalInNamespace.
    #[must_use]
    pub const fn scope_kind(&self) -> u8 {
        match self {
            Self::Namespace(_) => QUOTA_SCOPE_NAMESPACE,
            Self::Bucket(_) => QUOTA_SCOPE_BUCKET,
            Self::PrincipalInNamespace(_) => QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE,
        }
    }

    /// The scope's 16-byte ID, the key's `scope_id`.
    #[must_use]
    pub fn id_bytes(&self) -> &[u8; 16] {
        match self {
            Self::Namespace(n) => n.as_bytes(),
            Self::Bucket(b) => b.as_bytes(),
            Self::PrincipalInNamespace(p) => p.as_bytes(),
        }
    }

    /// The scope a key or body names by `(scope_kind, scope_id)`; any other kind (or an ID of the wrong kind) is
    /// refused with the reason.
    fn from_parts(kind: u8, id: [u8; 16]) -> Result<Self, &'static str> {
        match kind {
            QUOTA_SCOPE_NAMESPACE => NamespaceId::from_bytes(id)
                .map(Self::Namespace)
                .map_err(|_| "quota scope_id is not a NamespaceId"),
            QUOTA_SCOPE_BUCKET => BucketId::from_bytes(id)
                .map(Self::Bucket)
                .map_err(|_| "quota scope_id is not a BucketId"),
            QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE => PrincipalId::from_bytes(id)
                .map(Self::PrincipalInNamespace)
                .map_err(|_| "quota scope_id is not a PrincipalId"),
            _ => Err("quota record of a scope this release does not key"),
        }
    }
}

/// QuotaReservation `0x60` key (§3.4.4: `(scope_kind, scope_id, reservation_id)`); bucket-scope reservations are the
/// ones SEAM-21 slice 2 writes ([`Self::bucket`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaReservationKey {
    pub scope: QuotaScope,
    pub reservation: ReservationId,
}

impl QuotaReservationKey {
    /// A bucket-scope reservation's key (`scope_kind` `0x04`).
    #[must_use]
    pub const fn bucket(bucket: BucketId, reservation: ReservationId) -> Self {
        Self {
            scope: QuotaScope::Bucket(bucket),
            reservation,
        }
    }

    /// The bucket of a bucket-scope reservation; `None` for any other scope.
    #[must_use]
    pub fn bucket_id(&self) -> Option<BucketId> {
        match self.scope {
            QuotaScope::Bucket(b) => Some(b),
            QuotaScope::Namespace(_) | QuotaScope::PrincipalInNamespace(_) => None,
        }
    }
}

impl ReadSetKey for QuotaReservationKey {
    const FAMILY: u8 = FAMILY_QUOTA_RESERVATION;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(self.scope.scope_kind())
            .id(self.scope.id_bytes())?
            .id(self.reservation.as_bytes())?;
        Ok(())
    }
}

/// UsageCounterShard `0x61` key (§3.4.4: `(scope_kind, scope_id, dimension, shard)`): a bucket's shard
/// ([`Self::bucket`]) or (S4.19 T3) a namespace grant's ([`Self::namespace`]).
// SEAM-21 INV-ADM-03: a shard is keyed by its scope, so a namespace shard and a bucket shard never share a key
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageCounterShardKey {
    pub scope: QuotaScope,
    pub dimension: u16,
    pub shard: u16,
}

impl UsageCounterShardKey {
    /// A bucket's shard (`scope_kind` `0x04`).
    #[must_use]
    pub const fn bucket(bucket: BucketId, dimension: u16, shard: u16) -> Self {
        Self {
            scope: QuotaScope::Bucket(bucket),
            dimension,
            shard,
        }
    }

    /// A namespace's shard (`scope_kind` `0x03`), sized from its active GrantInstance.
    #[must_use]
    pub const fn namespace(namespace: NamespaceId, dimension: u16, shard: u16) -> Self {
        Self {
            scope: QuotaScope::Namespace(namespace),
            dimension,
            shard,
        }
    }

    /// (S4.19 T3 user grant) A principal-in-namespace shard (`scope_kind` `0x06`, `scope_id` the principal; the
    /// namespace is the key header's), sized from the principal's PrincipalNamespaceGrant instance.
    #[must_use]
    pub const fn principal_in_namespace(
        principal: PrincipalId,
        dimension: u16,
        shard: u16,
    ) -> Self {
        Self {
            scope: QuotaScope::PrincipalInNamespace(principal),
            dimension,
            shard,
        }
    }
}

impl ReadSetKey for UsageCounterShardKey {
    const FAMILY: u8 = FAMILY_USAGE_COUNTER_SHARD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(self.scope.scope_kind())
            .id(self.scope.id_bytes())?
            .u16(self.dimension)
            .u16(self.shard);
        Ok(())
    }
}

/// UsageDelta `0x64` key of a bucket-scope delta (`(scope_kind, scope_id, dimension, commit_id)` with `scope_kind`
/// `0x04` Bucket): one row per metered commit, so two commits never write one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageDeltaKey {
    pub bucket: BucketId,
    pub dimension: u16,
    pub commit: CommitId,
}

impl ReadSetKey for UsageDeltaKey {
    const FAMILY: u8 = FAMILY_USAGE_DELTA;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(QUOTA_SCOPE_BUCKET)
            .id(self.bucket.as_bytes())?
            .u16(self.dimension)
            .id(self.commit.as_bytes())?;
        Ok(())
    }
}

/// SEAM-21 §3.3 `scope_kind` Bucket, a key byte of [`QuotaReservationKey`], [`UsageCounterShardKey`] and
/// [`UsageDeltaKey`].
const QUOTA_SCOPE_BUCKET: u8 = crate::records::scope_kind::SCOPE_KIND_BUCKET;
/// SEAM-21 §3.3 `scope_kind` Namespace (S4.19 T3).
const QUOTA_SCOPE_NAMESPACE: u8 = crate::records::scope_kind::SCOPE_KIND_NAMESPACE;
/// (S4.19 T3 user grant) SEAM-21 §3.3 `scope_kind` PrincipalInNamespace.
const QUOTA_SCOPE_PRINCIPAL_IN_NAMESPACE: u8 =
    crate::records::scope_kind::SCOPE_KIND_PRINCIPAL_IN_NAMESPACE;

read_set_key!(QuotaReservationKey, UsageCounterShardKey, UsageDeltaKey);

/// (S3.4, SEAM-21 F7) a scanned QuotaReservation `0x60` key read back, so storage's expiry sweep can range-read its
/// namespace's reservations (`ScopedRange::lead_byte(0x04)`); (S4.19 T3) a `0x03` key reads back as a namespace
/// scope; any other scope kind is `MD_KEY_MALFORMED`, never read as a bucket.
impl ScanKey for QuotaReservationKey {
    const FAMILY: u8 = FAMILY_QUOTA_RESERVATION;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let kind = r.byte()?;
        if kind != QUOTA_SCOPE_BUCKET && kind != QUOTA_SCOPE_NAMESPACE {
            return Err(MdCodecError::KeyMalformed(
                "quota reservation of a scope this release does not key",
            )
            .into());
        }
        let scope = QuotaScope::from_parts(kind, r.id()?).map_err(MdCodecError::KeyMalformed)?;
        let reservation = ReservationId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("reservation_id is not a ReservationId"))?;
        Ok(Self { scope, reservation })
    }
}

/// (S4.19 PR-A) a scanned UsageCounterShard `0x61` key read back, so a reader sums every shard present under one
/// bucket ([`ScopedRange::bucket_shards`]) instead of assuming a shard count; (S4.19 T3) a `0x03` key reads back as a
/// namespace grant's shard; any other scope kind is `MD_KEY_MALFORMED`, never read as a bucket.
impl ScanKey for UsageCounterShardKey {
    const FAMILY: u8 = FAMILY_USAGE_COUNTER_SHARD;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let kind = r.byte()?;
        if kind != QUOTA_SCOPE_BUCKET && kind != QUOTA_SCOPE_NAMESPACE {
            return Err(MdCodecError::KeyMalformed(
                "usage counter of a scope this release does not key",
            )
            .into());
        }
        let scope = QuotaScope::from_parts(kind, r.id()?).map_err(MdCodecError::KeyMalformed)?;
        Ok(Self {
            scope,
            dimension: r.u16()?,
            shard: r.u16()?,
        })
    }
}

/// The scope a quota body names: scope kind Namespace (`0x03`, S4.19 T3) or Bucket (`0x04`) and a 16-byte ID of that
/// kind; anything else is `MD_VALUE_MALFORMED`.
fn quota_scope(kind: u32, scope_id: &[u8]) -> Result<QuotaScope, MdError> {
    let kind = u8::try_from(kind).map_err(|_| {
        MdCodecError::ValueMalformed("quota record of a scope this release does not key")
    })?;
    let id: [u8; 16] = scope_id
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed("quota scope_id is not 16 bytes"))?;
    Ok(QuotaScope::from_parts(kind, id).map_err(MdCodecError::ValueMalformed)?)
}

/// The bucket a bucket-only quota body (UsageDelta `0x64`) names: scope kind Bucket (`0x04`) only; a namespace scope
/// (or a principal-in-namespace scope, or anything else) is `MD_VALUE_MALFORMED`.
fn quota_bucket(kind: u32, scope_id: &[u8]) -> Result<BucketId, MdError> {
    match quota_scope(kind, scope_id)? {
        QuotaScope::Bucket(bucket) => Ok(bucket),
        QuotaScope::Namespace(_) | QuotaScope::PrincipalInNamespace(_) => Err(
            MdCodecError::ValueMalformed("quota record of a scope this release does not key")
                .into(),
        ),
    }
}

impl Record for crate::records::quota::QuotaReservation {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_QUOTA_RESERVATION;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::quota::QUOTA_RESERVATION_SCHEMA_VERSION;
    type Key = QuotaReservationKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::quota::QUOTA_RESERVATION_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<QuotaReservationKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names its reservation and (first entry) its scope, so a record is only ever
        // stored under its own key
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::quota::QuotaReservation {
    fn own_key(&self) -> Result<QuotaReservationKey, MdError> {
        let first = self
            .entries
            .first()
            .ok_or(MdCodecError::ValueMalformed("reservation has no entry"))?;
        let id: [u8; 16] = self
            .reservation_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("reservation_id is not 16 bytes"))?;
        Ok(QuotaReservationKey {
            scope: quota_scope(first.scope_kind, &first.scope_id)?,
            reservation: ReservationId::from_bytes(id).map_err(|_| {
                MdCodecError::ValueMalformed("reservation_id is not a ReservationId")
            })?,
        })
    }
}

impl Record for crate::records::quota::UsageCounterShard {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_USAGE_COUNTER_SHARD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::quota::USAGE_COUNTER_SHARD_SCHEMA_VERSION;
    type Key = UsageCounterShardKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        // (S4.19 PR-A) v2 is written; v1 is still read, under its own rules
        if schema_version != crate::records::quota::USAGE_COUNTER_SHARD_SCHEMA_V1 {
            check_schema_version(
                schema_version,
                crate::records::quota::USAGE_COUNTER_SHARD_SCHEMA_VERSION,
            )?;
        }
        Ok(crate::records::quota::decode_usage_counter_shard(
            body,
            schema_version,
        )?)
    }
    fn schema_version(&self) -> u16 {
        // (S4.19 PR-A, MED-3) v1 whenever no v2 field is needed, byte-identical to the v1 writer's value
        self.write_schema_version()
    }
    fn self_key(&self) -> Result<Option<UsageCounterShardKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names its scope, dimension and shard
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::quota::UsageCounterShard {
    fn own_key(&self) -> Result<UsageCounterShardKey, MdError> {
        Ok(UsageCounterShardKey {
            scope: quota_scope(self.scope_kind, &self.scope_id)?,
            dimension: u16::try_from(self.dimension)
                .map_err(|_| MdCodecError::ValueMalformed("shard dimension above 0xFFFF"))?,
            shard: u16::try_from(self.shard)
                .map_err(|_| MdCodecError::ValueMalformed("shard index above 0xFFFF"))?,
        })
    }
}

/// A scanned UsageDelta `0x64` key read back, so a reader sums one bucket's deltas ([`ScopedRange::bucket_deltas`])
/// and storage's fold pages through its namespace's; any other scope kind is `MD_KEY_MALFORMED`, never read as a
/// bucket.
impl ScanKey for UsageDeltaKey {
    const FAMILY: u8 = FAMILY_USAGE_DELTA;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        if r.byte()? != QUOTA_SCOPE_BUCKET {
            return Err(MdCodecError::KeyMalformed(
                "usage delta of a scope this release does not key",
            )
            .into());
        }
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("bucket_id is not a BucketId"))?;
        let dimension = r.u16()?;
        let commit = CommitId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("commit_id is not a CommitId"))?;
        Ok(Self {
            bucket,
            dimension,
            commit,
        })
    }
}

impl Record for crate::records::usage_delta::UsageDelta {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_USAGE_DELTA;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::usage_delta::USAGE_DELTA_SCHEMA_VERSION;
    type Key = UsageDeltaKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::usage_delta::USAGE_DELTA_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<UsageDeltaKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names its scope, dimension and commit, so a delta is stored only under its own key
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::usage_delta::UsageDelta {
    fn own_key(&self) -> Result<UsageDeltaKey, MdError> {
        let commit: [u8; 16] = self
            .commit_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("delta commit_id is not 16 bytes"))?;
        Ok(UsageDeltaKey {
            bucket: quota_bucket(self.scope_kind, &self.scope_id)?,
            dimension: u16::try_from(self.dimension)
                .map_err(|_| MdCodecError::ValueMalformed("delta dimension above 0xFFFF"))?,
            commit: CommitId::from_bytes(commit)
                .map_err(|_| MdCodecError::ValueMalformed("delta commit_id is not a CommitId"))?,
        })
    }
}

/// The IdentityMapping family tag (§3.4.4; SEAM-14 §3.14; S4.7, WP-D3-07 task 2).
pub const FAMILY_IDENTITY_MAPPING: u8 = 0x07;
/// The leading key byte of a SID lookup row (§3.4.4), which no subject kind takes.
pub const SID_LOOKUP_KEY_BYTE: u8 = 0xFF;

/// IdentityMapping `0x07` subject-row key (§3.4.4): `(subject_kind, subject_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityMappingKey {
    pub kind: crate::records::identity_mapping::SubjectKind,
    pub subject: [u8; 16],
}

impl ReadSetKey for IdentityMappingKey {
    const FAMILY: u8 = FAMILY_IDENTITY_MAPPING;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(self.kind.code()).id(&self.subject)?;
        Ok(())
    }
}

read_set_key!(IdentityMappingKey);

impl ScanKey for IdentityMappingKey {
    const FAMILY: u8 = FAMILY_IDENTITY_MAPPING;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        // a SID row (0xFF) is never parsed as a subject row
        let kind = crate::records::identity_mapping::SubjectKind::from_code(u32::from(r.byte()?))
            .ok_or(MdCodecError::KeyMalformed(
            "not a subject row of IdentityMapping",
        ))?;
        Ok(Self {
            kind,
            subject: r.id()?,
        })
    }
}

/// IdentityMapping `0x07` SID lookup row key (§3.4.4): `(0xFF, sid:esc)`, the SID in its MS-DTYP binary form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidLookupKey {
    pub sid: Vec<u8>,
}

impl ReadSetKey for SidLookupKey {
    const FAMILY: u8 = FAMILY_IDENTITY_MAPPING;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // per SEAM-14 §3.14 (Sid), a key is never built for a SID that cannot exist (≤ 68 bytes, revision 1)
        if !crate::records::identity_mapping::is_binary_sid(&self.sid) {
            return Err(MdCodecError::KeyMalformed("not a binary SID").into());
        }
        k.u8(SID_LOOKUP_KEY_BYTE).esc(&self.sid);
        Ok(())
    }
}

read_set_key!(SidLookupKey);

impl Record for crate::records::identity_mapping::IdentityMapping {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_IDENTITY_MAPPING;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::identity_mapping::IDENTITY_MAPPING_SCHEMA_VERSION;
    type Key = IdentityMappingKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::identity_mapping::IDENTITY_MAPPING_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<IdentityMappingKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the subject it is stored under; a row naming another is refused
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::identity_mapping::IdentityMapping {
    fn own_key(&self) -> Result<IdentityMappingKey, MdError> {
        let kind = self.kind().ok_or(MdCodecError::ValueMalformed(
            "mapping subject_kind is unknown",
        ))?;
        let subject: [u8; 16] = self
            .subject_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("mapping subject_id is not 16 bytes"))?;
        Ok(IdentityMappingKey { kind, subject })
    }
}

impl Record for crate::records::identity_mapping::SidLookup {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_IDENTITY_MAPPING;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::identity_mapping::IDENTITY_MAPPING_SCHEMA_VERSION;
    type Key = SidLookupKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::identity_mapping::IDENTITY_MAPPING_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// The FolderSecurity family tag (§3.4.4, §3.6.10; SEAM-14 §3.14; S4.7, WP-D3-07).
pub const FAMILY_FOLDER_SECURITY: u8 = 0x40;
/// The SecurityDescriptor family tag (§3.4.4, §3.6.10; SEAM-14 §3.14; S4.7, WP-D3-07).
pub const FAMILY_SECURITY_DESCRIPTOR: u8 = 0x41;

/// FolderSecurity `0x40` key (§3.4.4): `(bucket_id, exact_prefix:esc)`. `a`, `a/` and `a/b` are three keys (MVP §13
/// L985). `Debug` shows the prefix's length only (a prefix is tenant data).
#[derive(Clone, PartialEq, Eq)]
pub struct FolderSecurityKey {
    pub bucket: BucketId,
    pub prefix: Vec<u8>,
}

impl core::fmt::Debug for FolderSecurityKey {
    // SEAM-18 INV-TEL-10: a folder prefix is tenant data; only its length shows
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FolderSecurityKey")
            .field("bucket", &self.bucket)
            .field("prefix_len", &self.prefix.len())
            .finish()
    }
}

impl ReadSetKey for FolderSecurityKey {
    const FAMILY: u8 = FAMILY_FOLDER_SECURITY;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: an empty or over-long exact prefix never forms a key (the bucket root is BucketPolicy's)
        if !crate::records::folder_security::is_exact_prefix(&self.prefix) {
            return Err(MdCodecError::KeyMalformed("folder prefix is not 1..=1024 bytes").into());
        }
        k.id(self.bucket.as_bytes())?.esc(&self.prefix);
        Ok(())
    }
}

read_set_key!(FolderSecurityKey);

/// SecurityDescriptor `0x41` key (§3.4.4): `(descriptor_id)`, a SEAM-02 `DescriptorId` (0x00D7) storage minted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityDescriptorKey {
    pub descriptor: nv_stx_types::id::DescriptorId,
}

impl ReadSetKey for SecurityDescriptorKey {
    const FAMILY: u8 = FAMILY_SECURITY_DESCRIPTOR;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.descriptor.as_bytes())?;
        Ok(())
    }
}

read_set_key!(SecurityDescriptorKey);

impl Record for crate::records::folder_security::FolderSecurity {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_FOLDER_SECURITY;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::folder_security::FOLDER_SECURITY_SCHEMA_VERSION;
    type Key = FolderSecurityKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::folder_security::FOLDER_SECURITY_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

impl Record for crate::records::folder_security::SecurityDescriptorBody {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_SECURITY_DESCRIPTOR;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::folder_security::FOLDER_SECURITY_SCHEMA_VERSION;
    type Key = SecurityDescriptorKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::folder_security::FOLDER_SECURITY_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<SecurityDescriptorKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the descriptor it is stored under; a row naming another is refused
        let id: [u8; 16] = self.descriptor_id.as_slice().try_into().map_err(|_| {
            MdCodecError::ValueMalformed("descriptor descriptor_id is not 16 bytes")
        })?;
        let descriptor = nv_stx_types::id::DescriptorId::from_bytes(id).map_err(|_| {
            MdCodecError::ValueMalformed("descriptor descriptor_id is not a DescriptorId")
        })?;
        Ok(Some(SecurityDescriptorKey { descriptor }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        match self.self_key()? {
            Some(k) => Ok(Some(k.encode_in(ns)?)),
            None => Ok(None),
        }
    }
}

/// The NodeWindow family tag (q90 Q1; the §3.4.4 row follows in the daily docs PR).
pub const FAMILY_NODE_WINDOW: u8 = 0x1B;

/// NodeWindow `0x1B` key: `(node_id)`, one row per storage node in the scope's namespace. A barrier reads them all
/// with [`GuardedTxn::scan`] over `ScopedRange::<NodeWindow>::family()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeWindowKey {
    pub node: nv_stx_types::id::NodeId,
}

impl ReadSetKey for NodeWindowKey {
    const FAMILY: u8 = FAMILY_NODE_WINDOW;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.node.as_bytes())?;
        Ok(())
    }
}

read_set_key!(NodeWindowKey);

impl ScanKey for NodeWindowKey {
    const FAMILY: u8 = FAMILY_NODE_WINDOW;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let node = nv_stx_types::id::NodeId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("node_id is not a NodeId"))?;
        Ok(Self { node })
    }
}

impl Record for crate::records::node_window::NodeWindow {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_NODE_WINDOW;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::node_window::NODE_WINDOW_SCHEMA_VERSION;
    type Key = NodeWindowKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::node_window::NODE_WINDOW_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<NodeWindowKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the node it is stored under, so one node's window is never read as
        // another's (a reader that lifted the wait on the wrong node's mark would serve stale data)
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::node_window::NodeWindow {
    fn own_key(&self) -> Result<NodeWindowKey, MdError> {
        let id: [u8; 16] = self
            .node
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("node is not 16 bytes"))?;
        Ok(NodeWindowKey {
            node: nv_stx_types::id::NodeId::from_bytes(id)
                .map_err(|_| MdCodecError::ValueMalformed("node is not a NodeId"))?,
        })
    }

    /// The row's key: the node it names.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a node that is not a 16-byte non-zero id.
    pub fn key(&self) -> Result<NodeWindowKey, MdError> {
        self.own_key()
    }
}

/// UnstampedDeleteMark `0x1C` key (S6.23 (b2); the §3.4.4 row follows in the daily docs PR): `(bucket_id)`, one row
/// per bucket in the scope's namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnstampedDeleteMarkKey {
    pub bucket: BucketId,
}

impl ReadSetKey for UnstampedDeleteMarkKey {
    const FAMILY: u8 = crate::records::delete_mark::FAMILY_UNSTAMPED_DELETE_MARK;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?;
        Ok(())
    }
}

read_set_key!(UnstampedDeleteMarkKey);

impl Record for crate::records::delete_mark::UnstampedDeleteMark {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = crate::records::delete_mark::FAMILY_UNSTAMPED_DELETE_MARK;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::delete_mark::UNSTAMPED_DELETE_MARK_SCHEMA_VERSION;
    type Key = UnstampedDeleteMarkKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::delete_mark::UNSTAMPED_DELETE_MARK_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<UnstampedDeleteMarkKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the bucket it is stored under, so one bucket's mark never holds or frees
        // another's late publications
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::delete_mark::UnstampedDeleteMark {
    fn own_key(&self) -> Result<UnstampedDeleteMarkKey, MdError> {
        let id: [u8; 16] = self
            .bucket
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("bucket is not 16 bytes"))?;
        Ok(UnstampedDeleteMarkKey {
            bucket: BucketId::from_bytes(id)
                .map_err(|_| MdCodecError::ValueMalformed("bucket is not a BucketId"))?,
        })
    }
}

/// The HeldKeyMarker family tag (S6.23 MAJOR-B, H2 ruled (A); the §3.4.4 row follows in the daily docs PR).
pub const FAMILY_HELD_KEY_MARKER: u8 = 0x1D;

/// HeldKeyMarker `0x1D` key: `(bucket_id, key)` in exactly the ObjectHead `0x10` key tail encoding, one row per key a
/// returning node holds unpublished ([`crate::records::held_key_marker`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldKeyMarkerKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
}

impl ReadSetKey for HeldKeyMarkerKey {
    const FAMILY: u8 = FAMILY_HELD_KEY_MARKER;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-06: the ObjectHead key tail, byte for byte (nv-stx5's yes, item 1)
        k.id(self.bucket.as_bytes())?.esc(self.key.as_bytes());
        Ok(())
    }
}

read_set_key!(HeldKeyMarkerKey);

impl ScanKey for HeldKeyMarkerKey {
    const FAMILY: u8 = FAMILY_HELD_KEY_MARKER;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("bucket_id is not a BucketId"))?;
        let key = ObjectKey::from_wire_bytes(&r.esc()?)
            .map_err(|_| MdCodecError::KeyMalformed("object key is not an ObjectKey"))?;
        Ok(Self { bucket, key })
    }
}

impl Record for crate::records::held_key_marker::HeldKeyMarker {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_HELD_KEY_MARKER;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::held_key_marker::HELD_KEY_MARKER_SCHEMA_VERSION;
    type Key = HeldKeyMarkerKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::held_key_marker::HELD_KEY_MARKER_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<HeldKeyMarkerKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the bucket and key it is stored under, so one key's marker never holds
        // another key's reads
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

impl crate::records::held_key_marker::HeldKeyMarker {
    fn own_key(&self) -> Result<HeldKeyMarkerKey, MdError> {
        let bucket: [u8; 16] = self
            .bucket
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("bucket is not 16 bytes"))?;
        Ok(HeldKeyMarkerKey {
            bucket: BucketId::from_bytes(bucket)
                .map_err(|_| MdCodecError::ValueMalformed("bucket is not a BucketId"))?,
            key: ObjectKey::from_wire_bytes(&self.key)
                .map_err(|_| MdCodecError::ValueMalformed("key is not an ObjectKey"))?,
        })
    }

    /// The row's key: the bucket and key it names.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a bucket or key that is not valid.
    pub fn row_key(&self) -> Result<HeldKeyMarkerKey, MdError> {
        self.own_key()
    }
}

/// The job family tags (§3.4.4; SEAM-16 §3.18; WP-D2-04 task 2).
pub const FAMILY_JOB: u8 = 0x82;
pub const FAMILY_JOB_QUEUE_INDEX: u8 = 0x83;

/// Job `0x82` key (§3.4.4): `(job_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobKey {
    pub job: nv_stx_types::id::JobId,
}

impl ReadSetKey for JobKey {
    const FAMILY: u8 = FAMILY_JOB;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.job.as_bytes())?;
        Ok(())
    }
}

/// JobQueueIndex `0x83` key (§3.4.4): `(state:u8, due_ns:u64, job_id)`, so due jobs of one state are one range in
/// due order (SEAM-16 §3.18.2). `state` is a [`crate::records::job::JobState`] code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobQueueIndexKey {
    pub state: u8,
    pub due_ns: u64,
    pub job: nv_stx_types::id::JobId,
}

impl ReadSetKey for JobQueueIndexKey {
    const FAMILY: u8 = FAMILY_JOB_QUEUE_INDEX;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if crate::records::job::JobState::from_code(u32::from(self.state)).is_none() {
            return Err(
                MdCodecError::KeyMalformed("job queue state is not a JobState code").into(),
            );
        }
        k.u8(self.state).u64(self.due_ns).id(self.job.as_bytes())?;
        Ok(())
    }
}

/// (WP-D2-04 task 2, slice 5) The JobIdempotencyIndex family tag: SEAM-16 §3.18.3, one row per `IdempotencyKey`
/// naming the job that holds it. Its §3.4.4 row and the regenerated registry are owed with the seam text (the daily
/// docs PR).
pub const FAMILY_JOB_IDEMPOTENCY_INDEX: u8 = 0x86;

/// JobIdempotencyIndex `0x86` key: `(idem_key:digest)`, the job's 32-B `IdempotencyKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobIdempotencyKey {
    pub key: [u8; 32],
}

impl ReadSetKey for JobIdempotencyKey {
    const FAMILY: u8 = FAMILY_JOB_IDEMPOTENCY_INDEX;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.digest_sha256(&self.key);
        Ok(())
    }
}

read_set_key!(JobKey, JobQueueIndexKey, JobIdempotencyKey);

impl JobQueueIndexKey {
    /// The key a JobQueueIndex `0x83` row of `scope`'s namespace was written under (WP-D2-04 task 2, slice 2).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x83` header, of another shape, or with a state that is not a
    /// `JobState` code.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, FAMILY_JOB_QUEUE_INDEX, key)?;
        let state = r.byte()?;
        let due_ns = r.u64()?;
        let job = nv_stx_types::id::JobId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("job queue job_id is not a JobId"))?;
        r.finish()?;
        if crate::records::job::JobState::from_code(u32::from(state)).is_none() {
            return Err(
                MdCodecError::KeyMalformed("job queue state is not a JobState code").into(),
            );
        }
        Ok(Self { state, due_ns, job })
    }
}

/// The scan range of [`GuardedTxn::job_queue_after`]: JobQueueIndex `0x83` keys of `state` in `scope`'s namespace,
/// strictly after `after` when it is given (the key bytes plus one zero byte, the next key in byte order), up to
/// `strinc(H ‖ u8(state))`; both bounds inside the one state's range (INV-MD-07).
///
/// # Errors
/// `MD_KEY_MALFORMED` for a state that is not a `JobState` code, or an `after` key of another state.
pub fn job_queue_range(
    scope: &MetadataScope,
    state: u8,
    after: Option<&JobQueueIndexKey>,
) -> Result<crate::key::KeyRange, MdError> {
    if crate::records::job::JobState::from_code(u32::from(state)).is_none() {
        return Err(MdCodecError::KeyMalformed("job queue state is not a JobState code").into());
    }
    let mut h = scope.key(FAMILY_JOB_QUEUE_INDEX)?;
    h.u8(state);
    let end = crate::key::strinc(h.as_bytes())?;
    let start = match after {
        None => h.finish()?,
        Some(k) if k.state == state => {
            let mut s = k.encode(scope)?;
            s.push(0);
            s
        }
        Some(_) => {
            return Err(MdCodecError::KeyMalformed("job queue cursor of another state").into());
        }
    };
    Ok(crate::key::KeyRange { start, end })
}

/// The most JobQueueIndex rows one [`GuardedTxn::job_queue_after`] returns.
pub const MAX_JOB_QUEUE_READ: u32 = 256;

macro_rules! job_record {
    ($body:ty, $key:ty, $family:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = $family;
            const SCHEMA_ID: u16 = <$body as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = crate::records::job::JOB_SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(schema_version, crate::records::job::JOB_SCHEMA_VERSION)?;
                Ok(bodies::decode_body(body)?)
            }
        }
    };
}

job_record!(crate::records::job::Job, JobKey, FAMILY_JOB);
job_record!(
    crate::records::job::JobQueueEntry,
    JobQueueIndexKey,
    FAMILY_JOB_QUEUE_INDEX
);
job_record!(
    crate::records::job::JobIdempotencyEntry,
    JobIdempotencyKey,
    FAMILY_JOB_IDEMPOTENCY_INDEX
);

/// (S85) The BindingState family tag (§3.4.4 `0x85`).
pub const FAMILY_BINDING_STATE: u8 = crate::records::binding_state::FAMILY_BINDING_STATE;

/// (S85; nv-stx5's SEAM-03 ruling of 19 November 2026) BindingState `0x85` key (§3.4.4): `(binding_id, binding_key)`,
/// one key of one plugin binding's private state under the binding's namespace. `binding_key` is the worker's key,
/// 1..=256 bytes ([`crate::records::binding_state::MAX_BINDING_STATE_KEY`]), stored byte for byte (`esc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingStateKey {
    pub binding: BindingId,
    pub binding_key: Vec<u8>,
}

impl ReadSetKey for BindingStateKey {
    const FAMILY: u8 = FAMILY_BINDING_STATE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-08: a binding key is 1..=256 bytes (SEAM-16 §3.12.4); any other length never forms a key
        if !(1..=crate::records::binding_state::MAX_BINDING_STATE_KEY)
            .contains(&self.binding_key.len())
        {
            return Err(
                MdCodecError::KeyMalformed("binding state key is not 1..=256 bytes").into(),
            );
        }
        k.id(self.binding.as_bytes())?.esc(&self.binding_key);
        Ok(())
    }
}

read_set_key!(BindingStateKey);

impl Record for crate::records::binding_state::BindingStateValue {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_BINDING_STATE;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::binding_state::BINDING_STATE_SCHEMA_VERSION;
    type Key = BindingStateKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::binding_state::BINDING_STATE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        // SEAM-03 INV-MD-02: ownership in both key and value: the body names the binding its key is stored under, so
        // one binding's value never answers for another's key
        let binding = *self.binding()?.as_bytes();
        let (h, mut r) = crate::key::read_header(key)?;
        Ok(h.record_family == FAMILY_BINDING_STATE && r.id()? == binding)
    }
}

/// The outbox family tags (§3.4.4; §3.6.6).
pub const FAMILY_OUTBOX_EVENT: u8 = 0x70;
pub const FAMILY_OUTBOX_PARTITION_HEAD: u8 = 0x71;

/// §3.12: a namespace's outbox partition count `P`, a stand-in for every namespace until the NamespaceDescriptor
/// carries `P` (OD-MD-36's stand-ins; XO ruling Q3, 7 November 2026). 256, the Frontier v1 maximum, not the §3.12
/// default 16 (D36, XO ruling of 7 November 2026): every PUT locks its partition's `OutboxPartitionHead` `0x71`, so with
/// 16 heads 32 concurrent PUTs of distinct keys retried about 1.4 locks each. An object event's partition is the first
/// two bytes of SHA-256(bucket_id ‖ esc(key)) mod 256, so its §3.8 policy stripe is still that partition mod 16.
pub const OUTBOX_PARTITIONS: u16 = 256;
// Frontier v1 holds 1..=MAX_PARTITIONS partitions (§3.12); a larger stand-in does not build
const _: () = assert!(OUTBOX_PARTITIONS >= 1 && OUTBOX_PARTITIONS <= crate::outbox::MAX_PARTITIONS);

/// §3.12: an object event's partition from the caller's SHA-256 of [`stripe_hash_input`] (the crate stays crypto-free,
/// INV-MD-59); namespace-level events use partition 0.
pub fn outbox_partition_from_digest(digest: &[u8; 32]) -> u16 {
    let [a, b, ..] = *digest;
    u16::from_be_bytes([a, b]) % OUTBOX_PARTITIONS
}

/// OutboxEvent `0x70` key (§3.4.4): `(partition:u16, commit_order:u64, event_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxEventKey {
    pub partition: u16,
    pub commit_order: u64,
    pub event: OutboxEventId,
}

impl ReadSetKey for OutboxEventKey {
    const FAMILY: u8 = FAMILY_OUTBOX_EVENT;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u16(self.partition)
            .u64(self.commit_order)
            .id(self.event.as_bytes())?;
        Ok(())
    }
}

/// OutboxPartitionHead `0x71` key (§3.4.4): `(partition:u16)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxPartitionHeadKey {
    pub partition: u16,
}

impl ReadSetKey for OutboxPartitionHeadKey {
    const FAMILY: u8 = FAMILY_OUTBOX_PARTITION_HEAD;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u16(self.partition);
        Ok(())
    }
}

read_set_key!(OutboxEventKey, OutboxPartitionHeadKey);

macro_rules! outbox_record {
    ($body:ty, $key:ty, $family:expr) => {
        impl Record for $body {
            const DOMAIN: DomainClass = DomainClass::Namespace;
            const FAMILY: u8 = $family;
            const SCHEMA_ID: u16 = <$body as Body>::SCHEMA_ID;
            const SCHEMA_VERSION: u16 = outbox::OUTBOX_SCHEMA_VERSION;
            type Key = $key;
            fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
                out.extend_from_slice(&bodies::encode_body(self)?);
                Ok(())
            }
            fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
                check_schema_version(schema_version, outbox::OUTBOX_SCHEMA_VERSION)?;
                Ok(bodies::decode_body(body)?)
            }
        }
    };
}

outbox_record!(outbox::OutboxEvent, OutboxEventKey, FAMILY_OUTBOX_EVENT);
outbox_record!(
    outbox::OutboxPartitionHead,
    OutboxPartitionHeadKey,
    FAMILY_OUTBOX_PARTITION_HEAD
);

/// The OutboxConsumer and AuditBatch family tags (§3.4.4; WP-D0-11 (e) slice 2c).
pub const FAMILY_OUTBOX_CONSUMER: u8 = 0x72;
pub const FAMILY_AUDIT_BATCH: u8 = 0x90;
/// The most events one [`GuardedTxn::outbox_after`] returns (the §3.23 deletion-batch size, 256).
pub const MAX_OUTBOX_READ: u32 = 256;

/// OutboxConsumer `0x72` key (§3.4.4): `(consumer_id:esc, partition:u16)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxConsumerKey {
    pub consumer_id: String,
    pub partition: u16,
}

impl ReadSetKey for OutboxConsumerKey {
    const FAMILY: u8 = FAMILY_OUTBOX_CONSUMER;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if !outbox::consumer_id_ok(&self.consumer_id) {
            return Err(MdCodecError::KeyMalformed(
                "outbox consumer_id is not 1..=64 printable ASCII bytes",
            )
            .into());
        }
        if self.partition >= OUTBOX_PARTITIONS {
            return Err(MdCodecError::KeyMalformed("outbox partition outside 0..P").into());
        }
        k.esc(self.consumer_id.as_bytes()).u16(self.partition);
        Ok(())
    }
}

/// AuditBatch `0x90` key (§3.4.4): `(stream_kind:u8, partition:u16, batch_seq:u64)`; SEAM-18 §3.8 numbers batches from
/// 1, and `stream_kind` 0 is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditBatchKey {
    pub stream_kind: u8,
    pub partition: u16,
    pub batch_seq: u64,
}

impl ReadSetKey for AuditBatchKey {
    const FAMILY: u8 = FAMILY_AUDIT_BATCH;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if self.stream_kind == 0 || self.batch_seq == 0 {
            return Err(
                MdCodecError::KeyMalformed("audit batch stream_kind or batch_seq is 0").into(),
            );
        }
        k.u8(self.stream_kind)
            .u16(self.partition)
            .u64(self.batch_seq);
        Ok(())
    }
}

read_set_key!(OutboxConsumerKey, AuditBatchKey);

/// IndexEntry and IndexDefinition family tags (§3.4.4; §3.6.5, §3.11).
pub const FAMILY_INDEX_ENTRY: u8 = 0x50;
pub const FAMILY_INDEX_DEFINITION: u8 = 0x51;

/// IndexEntry `0x50` key (§3.4.4): `(bucket_id, field_id:u32, typed_value, key:esc, generation)`. Ungrouped (not under
/// the D37 K1 ObjectGroup), so one index's entries for one value are one contiguous range of the bucket.
#[derive(Clone, Debug, PartialEq)]
pub struct IndexEntryKey {
    pub bucket: BucketId,
    pub field_id: u32,
    pub value: crate::key::IndexValue,
    pub key: ObjectKey,
    pub generation: InternalGenerationId,
}

impl ReadSetKey for IndexEntryKey {
    const FAMILY: u8 = FAMILY_INDEX_ENTRY;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: the typed value keeps its order-preserving encoding; the object key is escaped verbatim
        k.id(self.bucket.as_bytes())?
            .u32(self.field_id)
            .typed(self.value.as_typed())?
            .esc(self.key.as_bytes())
            .id(self.generation.as_bytes())?;
        Ok(())
    }
}

/// IndexDefinition `0x51` key (§3.4.4): `(bucket_id, field_id:u32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexDefinitionKey {
    pub bucket: BucketId,
    pub field_id: u32,
}

impl ReadSetKey for IndexDefinitionKey {
    const FAMILY: u8 = FAMILY_INDEX_DEFINITION;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.bucket.as_bytes())?.u32(self.field_id);
        Ok(())
    }
}

read_set_key!(IndexEntryKey, IndexDefinitionKey);

impl Record for crate::records::index::IndexDefinition {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_INDEX_DEFINITION;
    const SCHEMA_ID: u16 = crate::records::index::INDEX_DEFINITION_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::index::INDEX_SCHEMA_VERSION;
    type Key = IndexDefinitionKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, crate::records::index::INDEX_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<IndexDefinitionKey>, MdError> {
        // SEAM-03 INV-MD-38: the definition names the (bucket, field) it is stored under (R9's rule)
        let bucket = BucketId::from_bytes(self.bucket()?)
            .map_err(|_| MdCodecError::ValueMalformed("bucket_id is not a BucketId"))?;
        Ok(Some(IndexDefinitionKey {
            bucket,
            field_id: self.field_id,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        match self.self_key()? {
            Some(k) => Ok(Some(k.encode_in(ns)?)),
            None => Ok(None),
        }
    }
}

impl Record for crate::records::index::IndexEntry {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_INDEX_ENTRY;
    const SCHEMA_ID: u16 = crate::records::index::INDEX_ENTRY_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::index::INDEX_SCHEMA_VERSION;
    type Key = IndexEntryKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, crate::records::index::INDEX_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
}
outbox_record!(
    outbox::OutboxConsumer,
    OutboxConsumerKey,
    FAMILY_OUTBOX_CONSUMER
);

impl Record for AuditBatchBody {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_AUDIT_BATCH;
    const SCHEMA_ID: u16 = AUDIT_BATCH_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = AUDIT_BATCH_SCHEMA_VERSION;
    type Key = AuditBatchKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-59: SEAM-18's bytes verbatim; MD never decodes or re-encodes them
        out.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, AUDIT_BATCH_SCHEMA_VERSION)?;
        Ok(AuditBatchBody::new(body.to_vec())?)
    }
}

/// The tuple reader of `key` after checking that it is a namespace key of `family` under `scope`'s own header
/// (INV-MD-02): a scanned key is parsed only after its header is proven to be the scope's.
fn tail_under<'a>(
    scope: &MetadataScope,
    family: u8,
    key: &'a [u8],
) -> Result<crate::key::KeyReader<'a>, MdError> {
    let (t, n) = scope.ns_header()?;
    tail_in(t.as_bytes(), n.as_bytes(), family, key)
}

/// [`tail_under`] for a `(tenant, namespace)` with no `MetadataScope` (an endpoint's or a bed reader's
/// `NamespaceScope`, OD-MD-30).
fn tail_in<'a>(
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    family: u8,
    key: &'a [u8],
) -> Result<crate::key::KeyReader<'a>, MdError> {
    let (h, r) = crate::key::read_header(key)?;
    if h.domain != DomainClass::Namespace
        || h.family != family
        || h.tenant.as_ref() != Some(tenant)
        || h.namespace.as_ref() != Some(namespace)
    {
        return Err(
            MdCodecError::KeyMalformed("scanned key outside the scope's family header").into(),
        );
    }
    Ok(r)
}

impl ObjectHeadKey {
    /// Parses an ObjectHead `0x10` key read back under `scope` (a [`GuardedTxn::heads_after`] row).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x10` header or of another shape.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, FAMILY_OBJECT_HEAD, key)?;
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("head bucket id"))?;
        let k = ObjectKey::from_wire_bytes(&r.esc()?)
            .map_err(|_| MdCodecError::KeyMalformed("head object key"))?;
        r.finish()?;
        Ok(Self { bucket, key: k })
    }
}

/// The scan range of [`GuardedTxn::heads_after`]: the ObjectHead `0x10` keys of `bucket` strictly after object key
/// `after` (all of them for `None`), `[H ‖ esc(after) ‖ 0x00, strinc(H))` with `H` = the scope's `0x10` header +
/// bucket (INV-MD-07).
///
/// # Errors
/// `MD_KEY_MALFORMED` from the codec.
pub fn heads_after_range(
    scope: &MetadataScope,
    bucket: &BucketId,
    after: Option<&[u8]>,
) -> Result<crate::key::KeyRange, MdError> {
    let mut h = scope.key(FAMILY_OBJECT_HEAD)?;
    h.id(bucket.as_bytes())?;
    let h = h.as_bytes().to_vec();
    let end = crate::key::strinc(&h)?;
    let start = match after {
        Some(k) => crate::key::start_after_last(&h, k),
        None => h,
    };
    Ok(crate::key::KeyRange { start, end })
}

impl IndexDefinitionKey {
    /// Parses an IndexDefinition `0x51` key read back under `scope` (a [`GuardedTxn::index_definitions_after`] row).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x51` header or of another shape.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, FAMILY_INDEX_DEFINITION, key)?;
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("index definition bucket id"))?;
        let field_id = r.u32()?;
        r.finish()?;
        Ok(Self { bucket, field_id })
    }
}

/// The scan range of [`GuardedTxn::index_definitions_after`]: the IndexDefinition `0x51` keys of the scope's
/// namespace strictly after `after` (all of them for `None`), `[K(after) ‖ 0x00, strinc(H))` with `H` the scope's
/// `0x51` header (INV-MD-07). The key is fixed-width, so `K ‖ 0x00` is the first key past `K`.
///
/// # Errors
/// `MD_KEY_MALFORMED` from the codec.
pub fn index_definitions_after_range(
    scope: &MetadataScope,
    after: Option<&IndexDefinitionKey>,
) -> Result<crate::key::KeyRange, MdError> {
    let h = scope.key(FAMILY_INDEX_DEFINITION)?.as_bytes().to_vec();
    let end = crate::key::strinc(&h)?;
    let start = match after {
        Some(k) => {
            let mut s = k.encode(scope)?;
            s.push(0x00);
            s
        }
        None => h,
    };
    Ok(crate::key::KeyRange { start, end })
}

impl OutboxEventKey {
    /// Parses an OutboxEvent `0x70` key read back under `scope` (a scan's row).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x70` header or of another shape.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        Self::tail(tail_under(scope, FAMILY_OUTBOX_EVENT, key)?)
    }

    /// [`Self::decode_under`] under an endpoint's or a bed reader's `NamespaceScope` (OD-MD-30).
    ///
    /// # Errors
    /// As [`Self::decode_under`].
    pub fn decode_in(ns: &NamespaceScope, key: &[u8]) -> Result<Self, MdError> {
        Self::tail(tail_in(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            FAMILY_OUTBOX_EVENT,
            key,
        )?)
    }

    fn tail(mut r: crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let partition = r.u16()?;
        let commit_order = r.u64()?;
        let event = OutboxEventId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("outbox event_id is not an OutboxEventId"))?;
        r.finish()?;
        Ok(Self {
            partition,
            commit_order,
            event,
        })
    }
}

impl AuditBatchKey {
    /// Parses an AuditBatch `0x90` key read back under `scope` (a scan's row).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x90` header, of another shape, or with a zero component.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        Self::tail(tail_under(scope, FAMILY_AUDIT_BATCH, key)?)
    }

    /// [`Self::decode_under`] under an endpoint's or a bed reader's `NamespaceScope` (OD-MD-30).
    ///
    /// # Errors
    /// As [`Self::decode_under`].
    pub fn decode_in(ns: &NamespaceScope, key: &[u8]) -> Result<Self, MdError> {
        Self::tail(tail_in(
            ns.tenant.as_bytes(),
            ns.namespace.as_bytes(),
            FAMILY_AUDIT_BATCH,
            key,
        )?)
    }

    fn tail(mut r: crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let k = Self {
            stream_kind: r.byte()?,
            partition: r.u16()?,
            batch_seq: r.u64()?,
        };
        r.finish()?;
        if k.stream_kind == 0 || k.batch_seq == 0 {
            return Err(
                MdCodecError::KeyMalformed("audit batch stream_kind or batch_seq is 0").into(),
            );
        }
        Ok(k)
    }
}

/// The scan range of [`GuardedTxn::outbox_after`]: OutboxEvent `0x70` keys of `partition` with `commit_order > after`,
/// `[H ‖ u16(partition) ‖ u64(after + 1), strinc(H ‖ u16(partition)))` under `scope`'s header (INV-MD-07).
///
/// # Errors
/// `MD_KEY_MALFORMED` for a partition outside `0..OUTBOX_PARTITIONS` or `after` = `u64::MAX` (nothing can follow).
pub fn outbox_after_range(
    scope: &MetadataScope,
    partition: u16,
    after: u64,
) -> Result<crate::key::KeyRange, MdError> {
    outbox_after_from(scope.key(FAMILY_OUTBOX_EVENT)?, partition, after)
}

/// [`outbox_after_range`] under an endpoint's or a bed reader's `NamespaceScope` (OD-MD-30).
///
/// # Errors
/// As [`outbox_after_range`].
pub fn outbox_after_range_in(
    ns: &NamespaceScope,
    partition: u16,
    after: u64,
) -> Result<crate::key::KeyRange, MdError> {
    let h = KeyBuf::namespace(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
        FAMILY_OUTBOX_EVENT,
    )?;
    outbox_after_from(h, partition, after)
}

fn outbox_after_from(
    mut p: KeyBuf,
    partition: u16,
    after: u64,
) -> Result<crate::key::KeyRange, MdError> {
    // SEAM-03 INV-MD-07: both bounds lie inside one partition of the scope's 0x70 range, never open-ended
    if partition >= OUTBOX_PARTITIONS {
        return Err(MdCodecError::KeyMalformed("outbox partition outside 0..P").into());
    }
    let first = after
        .checked_add(1)
        .ok_or(MdCodecError::KeyMalformed("outbox order exhausted"))?;
    p.u16(partition);
    let end = crate::key::strinc(p.as_bytes())?;
    p.u64(first);
    Ok(crate::key::KeyRange {
        start: p.finish()?,
        end,
    })
}

/// The scan range of [`GuardedTxn::last_audit_batch`]: every AuditBatch `0x90` key of `(stream_kind, partition)`,
/// `[H ‖ u8 ‖ u16, strinc(H ‖ u8 ‖ u16))` under `scope`'s header (INV-MD-07); its last key is the highest `batch_seq`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for `stream_kind` 0.
pub fn audit_batch_range(
    scope: &MetadataScope,
    stream_kind: u8,
    partition: u16,
) -> Result<crate::key::KeyRange, MdError> {
    audit_batch_from(scope.key(FAMILY_AUDIT_BATCH)?, stream_kind, partition)
}

/// [`audit_batch_range`] under an endpoint's or a bed reader's `NamespaceScope` (OD-MD-30).
///
/// # Errors
/// As [`audit_batch_range`].
pub fn audit_batch_range_in(
    ns: &NamespaceScope,
    stream_kind: u8,
    partition: u16,
) -> Result<crate::key::KeyRange, MdError> {
    let h = KeyBuf::namespace(
        ns.tenant.as_bytes(),
        ns.namespace.as_bytes(),
        FAMILY_AUDIT_BATCH,
    )?;
    audit_batch_from(h, stream_kind, partition)
}

fn audit_batch_from(
    mut p: KeyBuf,
    stream_kind: u8,
    partition: u16,
) -> Result<crate::key::KeyRange, MdError> {
    if stream_kind == 0 {
        return Err(MdCodecError::KeyMalformed("audit batch stream_kind is 0").into());
    }
    p.u8(stream_kind).u16(partition);
    let start = p.finish()?;
    let end = crate::key::strinc(&start)?;
    Ok(crate::key::KeyRange { start, end })
}

/// Checks an [`GuardedTxn::outbox_after`] answer: at most `limit` events of `partition`, each body equal to its key,
/// with orders `after + 1, after + 2, ...` and no gap. The sequence is gap-free (INV-MD-31), and a transaction sees a
/// prefix of it, so a gap or a body that disagrees with its key is corruption (`MD_VALUE_MALFORMED`), never a skip.
///
/// # Errors
/// `MD_VALUE_MALFORMED` as above.
pub fn check_outbox_run(
    partition: u16,
    after: u64,
    limit: u32,
    run: &[(OutboxEventKey, outbox::OutboxEvent)],
) -> Result<(), MdError> {
    if run.len() > usize::try_from(limit).unwrap_or(usize::MAX) {
        return Err(MdCodecError::ValueMalformed("outbox read past its limit").into());
    }
    let mut want = after;
    for (k, e) in run {
        want = want
            .checked_add(1)
            .ok_or(MdCodecError::ValueMalformed("outbox order exhausted"))?;
        // SEAM-03 INV-MD-31: gap-free, in order, and the body repeats its key (§3.6.6)
        if k.partition != partition
            || k.commit_order != want
            || e.partition != u32::from(partition)
            || e.commit_order != want
            || e.id.as_slice() != k.event.as_bytes()
        {
            return Err(MdCodecError::ValueMalformed(
                "outbox read has a gap or a body that disagrees with its key",
            )
            .into());
        }
    }
    Ok(())
}

/// §3.12 retention: whether an [`GuardedTxn::outbox_after`] run skips `after + 1`. An implementor that sees this
/// checks whether any event of the partition at or below `after` is still retained. If none is, the events the
/// consumer still needed were trimmed: [`feed_gap`]. If one is, the skip is a hole in retained events: corruption,
/// left to [`check_outbox_run`]. A trim removes events from the front only, oldest first, so a trimmed prefix
/// never leaves an older event behind.
#[must_use]
pub fn outbox_leading_gap(after: u64, run: &[(OutboxEventKey, outbox::OutboxEvent)]) -> bool {
    run.first()
        .is_some_and(|(k, _)| k.commit_order > after.saturating_add(1))
}

/// `MD_FEED_GAP`: the consumer is behind the retained outbox history (FPC §4.1, §3.12 retention). An optional
/// consumer resets to the first retained event ([`GuardedTxn::outbox_from`]).
pub fn feed_gap() -> MdError {
    NvStxError::builder(nv_stx_errors::md::MD_FEED_GAP).build()
}

/// One [`GuardedTxn::outbox_class_after`] answer: the events of one class among those read, and how far the read went,
/// so a consumer's cursor moves past the events of other classes it never sees.
#[derive(Clone, Debug, PartialEq)]
pub struct OutboxClassPage {
    /// The events of the asked class, in commit order.
    pub events: Vec<(OutboxEventKey, outbox::OutboxEvent)>,
    /// The last commit order the read covered (`after` when it read nothing). Every event up to it that is not in
    /// `events` is of another class.
    pub through: u64,
    /// The read stopped at its limit: more events may follow `through`.
    pub more: bool,
}

/// The class filter of [`GuardedTxn::outbox_class_after`] over one checked [`GuardedTxn::outbox_after`] answer `run`
/// (gap-free from `after + 1`, [`check_outbox_run`]): only the events whose `type` names `class`; an unregistered type
/// never matches.
#[must_use]
pub fn outbox_class_page(
    run: Vec<(OutboxEventKey, outbox::OutboxEvent)>,
    after: u64,
    limit: u32,
    class: EventClass,
) -> OutboxClassPage {
    outbox_classes_page(run, after, limit, &[class])
}

/// [`outbox_class_page`] over a set of classes: only the events whose `type` names one of `classes`, every class when
/// `classes` is empty (a consumer registered for every class it is authorized for); an unregistered type never matches.
#[must_use]
pub fn outbox_classes_page(
    run: Vec<(OutboxEventKey, outbox::OutboxEvent)>,
    after: u64,
    limit: u32,
    classes: &[EventClass],
) -> OutboxClassPage {
    let more = run.len() >= usize::try_from(limit).unwrap_or(usize::MAX);
    let through = run.last().map_or(after, |(k, _)| k.commit_order);
    let events = run
        .into_iter()
        .filter(|(_, e)| {
            outbox::class_of(&e.r#type).is_some_and(|c| classes.is_empty() || classes.contains(&c))
        })
        .collect();
    OutboxClassPage {
        events,
        through,
        more,
    }
}

/// One [`GuardedTxn::outbox_consumer_after`] answer: the registered consumer's cursor and the page read after it.
#[derive(Clone, Debug, PartialEq)]
pub struct OutboxConsumerPage {
    /// The consumer's `acked_order` the page was read after.
    pub acked: u64,
    /// The events of the served classes after `acked`, and how far the read went.
    pub page: OutboxClassPage,
}

/// SEAM-03 §3.12 `read_outbox`'s class rule: the classes one read of a consumer registered for `registered` (its
/// OutboxConsumer `0x72` `class_filter`; empty = every class it is authorized for) may be served. An empty `requested`
/// is the registered set; otherwise every requested class must be registered.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a requested class outside a non-empty registration; `MD_VALUE_MALFORMED` for a stored name
/// outside the §3.6.6 registry (the body rules refuse it on decode, so only a bypassed decode reaches this).
pub fn consumer_read_classes(
    registered: &[String],
    requested: &[EventClass],
) -> Result<Vec<EventClass>, MdError> {
    let registered = registered
        .iter()
        .map(|c| {
            EventClass::parse(c).ok_or_else(|| NvStxError::builder(md::MD_VALUE_MALFORMED).build())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if requested.is_empty() {
        return Ok(registered);
    }
    // read_outbox serves a consumer only a subset of the classes it registered (section 3.12, CT-MD-57)
    if !registered.is_empty() && requested.iter().any(|c| !registered.contains(c)) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(requested.to_vec())
}

/// SEAM-03 §3.12 the registration rule of [`GuardedTxn::register_outbox_consumer`], shared with CP-019's start-time
/// pass: over `stored` (the consumer's OutboxConsumer `0x72` row in one partition, `None` when absent), the row to
/// write, or `None` when a registration of the same classes is already stored (it is kept: its cursor and fence stay).
/// A new row has `acked_order` 0, fence 1 and the class names sorted without duplicates.
///
/// # Errors
/// `MD_CONFLICT` for a stored registration of other classes (a consumer's classes never change in place).
pub fn consumer_registration(
    consumer_id: &str,
    stored: Option<&outbox::OutboxConsumer>,
    mandatory: bool,
    classes: &[EventClass],
    updated_ns: i64,
) -> Result<Option<outbox::OutboxConsumer>, MdError> {
    let mut class_filter: Vec<String> = classes.iter().map(|c| c.as_str().to_string()).collect();
    class_filter.sort_unstable();
    class_filter.dedup();
    match stored {
        Some(row) if row.class_filter == class_filter => Ok(None),
        Some(_) => Err(conflict()),
        None => Ok(Some(outbox::OutboxConsumer {
            consumer_id: consumer_id.to_string(),
            mandatory,
            class_filter,
            max_evidence_version: 0,
            acked_order: 0,
            consumer_fence: 1,
            updated_ns,
            bytes_acked: None,
        })),
    }
}

/// The most rows one [`GuardedTxn::scan`] returns (the §3.23 batch size; a longer read pages with
/// [`ScopedRange::after`]).
pub const MAX_SCAN_READ: u32 = 256;

/// One [`GuardedTxn::scan`] answer: each row's typed key with its decoded record, in key order.
pub type ScanRows<R> = Vec<(<R as Record>::Key, Versioned<R>)>;

/// The [`GuardedTxn::scan`] limit rule: 1..=[`MAX_SCAN_READ`] (INV-MD-08).
///
/// # Errors
/// `MD_KEY_MALFORMED` outside it.
pub fn check_scan_limit(limit: u32) -> Result<(), MdError> {
    if limit == 0 || limit > MAX_SCAN_READ {
        return Err(MdCodecError::KeyMalformed("scan limit outside 1..=256").into());
    }
    Ok(())
}

/// §3.7 `scan`: a typed key read back from a scanned row, the inverse of [`RecordKey::encode`] (INV-MD-06: only this
/// crate parses key bytes).
pub trait ScanKey: RecordKey + Sized {
    /// The family whose keys this type parses.
    const FAMILY: u8;
    /// Parses the tuple after the family header (the reader is finished by [`Self::decode_under`]).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a tuple of another shape.
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError>;
    /// Parses a key read back under `scope`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's family header, of another shape or with trailing bytes.
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, Self::FAMILY, key)?;
        let k = Self::decode_tail(&mut r)?;
        r.finish()?;
        Ok(k)
    }
}

impl ScanKey for ObjectHeadKey {
    const FAMILY: u8 = FAMILY_OBJECT_HEAD;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("bucket_id is not a BucketId"))?;
        let key = ObjectKey::from_wire_bytes(&r.esc()?)
            .map_err(|_| MdCodecError::KeyMalformed("object key is not an ObjectKey"))?;
        Ok(Self { bucket, key })
    }
}

/// A record whose key tuple starts with an `id128` a [`ScopedRange`] may name, so a scan can stay inside it: ObjectHead
/// `0x10` (its bucket).
///
/// The lead is a [`BucketId`] for every family that has one today, named directly: an associated `type Lead = BucketId`
/// is a type alias of an ID kind, which SEAM-01's mint scan refuses in a crate with no `[mint.kinds]` row (INV-WS-40).
pub trait LeadKeyed: Record {
    /// The lead's key bytes. `None` is the all-zero lead, only for a family whose §3.4.2 row marks its first component
    /// zero-when-absent (PluginBinding `0x80`'s namespace-level `scope_id`); a `Some` that is all-zero is refused.
    fn lead_id(lead: &BucketId) -> Option<[u8; 16]>;
}

impl LeadKeyed for ObjectHead {
    fn lead_id(lead: &BucketId) -> Option<[u8; 16]> {
        Some(*lead.as_bytes())
    }
}

// The version release row (0x81) is not a ScanKey: D37 K1 groups it under its object's 0xE7 prefix, so a namespace's
// release rows are no longer one 0x81 range; a reader reaches one through its object's head.

/// A PluginBinding `0x80` key (§3.6.11 R22, R23): `(scope_id, binding_id, inv_u64(generation))`. A binding key names a
/// bucket, a binding and a generation ≥ 1. The bucket's binding-set head row is the same family at the all-zero binding
/// and generation 0 ([`Self::head`]), so it sorts first under the bucket. A reader gets it by key and reads the bindings
/// with [`ScopedRange::after`] it. v1 has bucket scope only (R22), so the scope is never all-zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PluginBindingKey {
    bucket: BucketId,
    binding: Option<BindingId>,
    generation: u64,
}

impl PluginBindingKey {
    /// The key of `binding` at `generation` in `bucket`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for generation 0 (the head row's position).
    pub fn binding(bucket: BucketId, binding: BindingId, generation: u64) -> Result<Self, MdError> {
        if generation == 0 {
            return Err(MdCodecError::KeyMalformed("a binding generation is >= 1").into());
        }
        Ok(Self {
            bucket,
            binding: Some(binding),
            generation,
        })
    }

    /// The key of `bucket`'s binding-set head row (R23).
    #[must_use]
    pub fn head(bucket: BucketId) -> Self {
        Self {
            bucket,
            binding: None,
            generation: 0,
        }
    }

    /// The bucket.
    #[must_use]
    pub fn bucket(&self) -> BucketId {
        self.bucket
    }

    /// The binding, or `None` for the head row.
    #[must_use]
    pub fn binding_id(&self) -> Option<BindingId> {
        self.binding
    }

    /// The binding generation (0 for the head row).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this is the head row's key.
    #[must_use]
    pub fn is_head(&self) -> bool {
        self.binding.is_none()
    }
}

impl ReadSetKey for PluginBindingKey {
    const FAMILY: u8 = FAMILY_PLUGIN_BINDING;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 INV-MD-09: the head row is the zero-when-absent binding at generation 0 (§3.4.2)
        k.id(self.bucket.as_bytes())?
            .id_or_zero(self.binding.as_ref().map(BindingId::as_bytes))?
            .inv_u64(self.generation);
        Ok(())
    }
}

read_set_key!(PluginBindingKey);

impl ScanKey for PluginBindingKey {
    const FAMILY: u8 = FAMILY_PLUGIN_BINDING;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-07: v1 has bucket scope only (R22), and a scanned row is a binding, never the head row, which
        // a reader gets by key and scans after
        let bucket = BucketId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("scope_id is not a BucketId"))?;
        let binding = BindingId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("binding_id is not a BindingId"))?;
        Self::binding(bucket, binding, r.inv_u64()?)
    }
}

/// A bucket's bindings are the rows under its `scope_id`.
impl LeadKeyed for crate::records::plugin_binding::PluginBinding {
    fn lead_id(lead: &BucketId) -> Option<[u8; 16]> {
        Some(*lead.as_bytes())
    }
}

impl Record for crate::records::plugin_binding::PluginBinding {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_PLUGIN_BINDING;
    const SCHEMA_ID: u16 = crate::records::plugin_binding::PLUGIN_BINDING_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::plugin_binding::PLUGIN_BINDING_SCHEMA_VERSION;
    type Key = PluginBindingKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::plugin_binding::PLUGIN_BINDING_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<PluginBindingKey>, MdError> {
        // SEAM-03 INV-MD-38: the body names the bucket, binding and generation it is stored under (R22, R9's rule)
        Ok(Some(PluginBindingKey::binding(
            self.bucket()?,
            self.binding()?,
            self.generation,
        )?))
    }
    fn required_caps(&self) -> Vec<u16> {
        crate::records::plugin_binding::PluginBinding::required_caps(self)
    }
}

impl Record for crate::records::plugin_binding::BindingSetHead {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_PLUGIN_BINDING;
    const SCHEMA_ID: u16 = crate::records::plugin_binding::BINDING_SET_HEAD_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::plugin_binding::PLUGIN_BINDING_SCHEMA_VERSION;
    type Key = PluginBindingKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::plugin_binding::PLUGIN_BINDING_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// §3.7 `ScopedRange`: the rows of one family `R` in the transaction's own scope, optionally only those under one lead
/// ([`LeadKeyed`]), resumed after a typed key. It holds no key bytes: the bounds are built by this crate under the
/// scope [`GuardedTxn::scan`] runs in ([`Self::bounds`]), so a range can never name another namespace (INV-MD-02,
/// INV-MD-07).
pub struct ScopedRange<R: Record> {
    /// `Some(None)`: the zero-when-absent lead ([`LeadKeyed::lead_id`]).
    lead: Option<Option<[u8; 16]>>,
    /// (S4.7) A one-byte lead after the family header: IdentityMapping `0x07`'s `subject_kind`, so a listing reads
    /// one kind's subject rows and never the `0xFF` SID rows of the same family.
    lead_byte: Option<u8>,
    /// (S4.19 PR-A) A 16-byte ID after [`Self::lead_byte`]: the UsageCounterShard `0x61` rows of one bucket
    /// (`0x04 ‖ bucket_id`).
    byte_lead_id: Option<[u8; 16]>,
    /// (S4.20 P1b-3a) A `ProviderOwnedRead` range's family-relative tuple prefix (key bytes after `header ‖ family`),
    /// running at least through the family's `namespace_id`, which must be the scope's own ([`Self::bounds`]).
    owned_prefix: Option<Vec<u8>>,
    after: Option<R::Key>,
    /// (S4.19 T3) The one infrastructure range: a BudgetGrantAdmin scope's own tenant's BudgetGrant `0x0A` prefix
    /// ([`ScopedRange::tenant_budgets`]).
    tenant_budgets: bool,
    /// (S4.10 P2 (a)) A CredentialReset scope's one range: its target's LocalCredential `0x25` prefix
    /// ([`ScopedRange::reset_target_credentials`]).
    reset_credentials: bool,
    /// (S4.10 P2 (b), the XO's MED2 fix) A CredentialResetIssue scope's one reset range: its own tenant's
    /// CredentialReset `0x27` prefix ([`ScopedRange::issue_tenant_resets`]).
    issue_resets: bool,
    _record: core::marker::PhantomData<fn() -> R>,
}

impl ScopedRange<crate::records::local_account::LocalCredentialBody> {
    /// (S4.10 P2 (a), nv-stx7's condition (a2)) The LocalCredential `0x25` rows of a `CredentialReset` scope's target,
    /// `01 20 01 ‖ tenant ‖ 25 ‖ principal_id ‖ …`: the tenant and the principal are the scope's own, never a caller's
    /// ([`Self::bounds`]).
    #[must_use]
    pub fn reset_target_credentials() -> Self {
        Self {
            reset_credentials: true,
            ..Self::family()
        }
    }
}

impl ScopedRange<crate::records::credential_reset::CredentialReset> {
    /// (S4.10 P2 (b), the XO's MED2 fix) The CredentialReset `0x27` rows of a `CredentialResetIssue` scope's tenant,
    /// `01 20 01 ‖ tenant ‖ 27 ‖ …`, so an issue finds and supersedes its target's earlier Outstanding resets: the
    /// tenant is the scope's own, never a caller's; a resume point inside that prefix pages it ([`Self::bounds`]).
    #[must_use]
    pub fn issue_tenant_resets() -> Self {
        Self {
            issue_resets: true,
            ..Self::family()
        }
    }
}

impl<const F: u8, const S: u16>
    ScopedRange<crate::records::provider_owned::ProviderOwnedBody<F, S>>
{
    /// (S4.20 P1b-3a; SEAM-03 owner nv-stx5's C2) The rows of provider-owned administrative family `F` under a
    /// `ProviderOwnedRead` scope whose keys extend `header ‖ F ‖ prefix`: `prefix` is a family-relative tuple prefix,
    /// never key bytes with a header; [`Self::bounds`] refuses one that does not run through the family's
    /// `namespace_id` or names another namespace than the scope's.
    #[must_use]
    pub fn provider_owned(prefix: Vec<u8>) -> Self {
        Self {
            owned_prefix: Some(prefix),
            ..Self::family()
        }
    }
}

/// (S4.20 P1b-3a) The byte range of the `namespace_id` component inside administrative family `family`'s tuple (after
/// `header ‖ family`), when the components ahead of it have a fixed width: the lead a `ProviderOwnedRead` range read
/// must run through (SEAM-03 owner nv-stx5's C2).
#[must_use]
pub fn owned_namespace_lead(family: u8) -> Option<core::ops::Range<usize>> {
    let f = crate::families::lookup(crate::families::Domain::Administrative, family)?;
    let at = crate::families::fixed_id_offset(f, "namespace_id")?;
    Some(at..at.checked_add(16)?)
}

/// (S4.20 P3 prerequisite) SEAM-25 §3.24's SYSTEM-scope administrative families (`schemas/records/bil/families.v1.toml`
/// rows with `scope = "system"`): their keys sit under the system header `01 20 00`, never a tenant's.
pub const ADMIN_SYSTEM_FAMILIES: &[u8] = &[0x10, 0x11, 0x1F];

/// (S4.20 P3 prerequisite; XO ruling of 23 November 2026) How a provider-owned administrative family's keys are scoped,
/// from the registry: what [`crate::records::provider_owned::ProviderOwnedKey`] and the `ProviderOwnedRecords` /
/// `ProviderOwnedRead` gate check a key against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnedKeyScope {
    /// Under the scope's own tenant header, its `namespace_id` component (these tuple bytes) the scope's own namespace
    /// (nv-stx5's B3, C2).
    Namespace(core::ops::Range<usize>),
    /// Under the scope's own tenant header; the tuple names no namespace (a tenant-scope family, `0x1C` Invoice).
    Tenant,
    /// Under the system header `01 20 00` ([`ADMIN_SYSTEM_FAMILIES`], `0x1F` BillingSystem).
    System,
}

/// The [`OwnedKeyScope`] of registered administrative `family`; `None` for an unregistered one, or one whose
/// `namespace_id` sits behind a variable-width component (no provider-owned row of it is admitted).
#[must_use]
pub fn owned_key_scope(family: u8) -> Option<OwnedKeyScope> {
    let f = crate::families::lookup(crate::families::Domain::Administrative, family)?;
    let names_namespace = f.tuple.iter().any(|(n, _)| *n == "namespace_id");
    if ADMIN_SYSTEM_FAMILIES.contains(&family) {
        return (!names_namespace).then_some(OwnedKeyScope::System);
    }
    if let Some(lead) = owned_namespace_lead(family) {
        return Some(OwnedKeyScope::Namespace(lead));
    }
    (!names_namespace).then_some(OwnedKeyScope::Tenant)
}

impl ScopedRange<crate::records::quota::UsageCounterShard> {
    /// (S4.19 PR-A) Every UsageCounterShard `0x61` row of `bucket` in the scope (every dimension and shard present),
    /// so a reader sums the shards that exist instead of assuming a shard count.
    #[must_use]
    pub fn bucket_shards(bucket: &BucketId) -> Self {
        Self {
            lead_byte: Some(QUOTA_SCOPE_BUCKET),
            byte_lead_id: Some(*bucket.as_bytes()),
            ..Self::family()
        }
    }
}

impl ScopedRange<crate::records::quota::QuotaReservation> {
    /// (S4.18 T4-3e) Every namespace-scope QuotaReservation `0x60` row of `namespace` in the scope (`0x03 ‖
    /// namespace_id`), in key order: a restore's kind-12 reservation looked up by its anchor, paged with [`Self::after`].
    #[must_use]
    pub fn namespace_reservations(namespace: &NamespaceId) -> Self {
        Self {
            lead_byte: Some(QUOTA_SCOPE_NAMESPACE),
            byte_lead_id: Some(*namespace.as_bytes()),
            ..Self::family()
        }
    }
}

impl ScopedRange<crate::records::usage_delta::UsageDelta> {
    /// Every UsageDelta `0x64` row of `bucket` in the scope (every dimension and commit present), in key order: a
    /// bounded prefix scan (`0x04 ‖ bucket_id`), paged with [`Self::after`].
    #[must_use]
    pub fn bucket_deltas(bucket: &BucketId) -> Self {
        Self {
            lead_byte: Some(QUOTA_SCOPE_BUCKET),
            byte_lead_id: Some(*bucket.as_bytes()),
            ..Self::family()
        }
    }
}

impl<R: Record> ScopedRange<R> {
    /// Every row of `R`'s family in the scope.
    #[must_use]
    pub fn family() -> Self {
        Self {
            lead: None,
            lead_byte: None,
            byte_lead_id: None,
            owned_prefix: None,
            after: None,
            tenant_budgets: false,
            reset_credentials: false,
            issue_resets: false,
            _record: core::marker::PhantomData,
        }
    }

    /// (S4.7) The rows of `R`'s family in the scope whose key tuple starts with the byte `b`.
    #[must_use]
    pub fn lead_byte(b: u8) -> Self {
        Self {
            lead_byte: Some(b),
            ..Self::family()
        }
    }

    /// The rows of `R`'s family in the scope whose key starts with `lead`.
    #[must_use]
    pub fn lead(lead: &BucketId) -> Self
    where
        R: LeadKeyed,
    {
        Self {
            lead: Some(R::lead_id(lead)),
            ..Self::family()
        }
    }

    /// Resumes after `key` (exclusive): the last key of the previous page. It must lie inside this range.
    #[must_use]
    pub fn after(mut self, key: R::Key) -> Self {
        self.after = Some(key);
        self
    }

    /// The key bounds under `scope`: `[start, strinc(header ‖ lead))`, with `start` just past the resume key when one
    /// is named.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a family outside the namespace domain; `MD_KEY_MALFORMED` for an all-zero `Some` lead or a
    /// resume key outside the range (INV-MD-07: refused, never clamped).
    pub fn bounds(&self, scope: &MetadataScope) -> Result<crate::key::KeyRange, MdError> {
        if let Some(suffix) = &self.owned_prefix {
            return self.owned_bounds(scope, suffix);
        }
        // SEAM-03 INV-MD-07: (S4.19 T3) the one infrastructure exception: a BudgetGrantAdmin scope's own tenant's
        // BudgetGrant 0x0A prefix, built from the scope alone (`budget::tenant_budget_bounds` refuses every other shape)
        if self.tenant_budgets {
            return budget::tenant_budget_bounds(scope, self);
        }
        // SEAM-03 INV-MD-07: (S4.10 P2 (a)) a CredentialReset scope's one range, its target's 0x25 prefix, built from the
        // scope alone; any other scope, a lead or a resume point is refused
        if self.reset_credentials {
            let Some((t, p)) = reset_target(scope).filter(|_| {
                R::FAMILY == FAMILY_LOCAL_CREDENTIAL
                    && self.lead.is_none()
                    && self.lead_byte.is_none()
                    && self.after.is_none()
            }) else {
                return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
            };
            let mut k = KeyBuf::administrative(
                crate::key::AdminScope::Tenant(*t.as_bytes()),
                FAMILY_LOCAL_CREDENTIAL,
            )?;
            k.id(p.as_bytes())?;
            let start = k.as_bytes().to_vec();
            let end = crate::key::strinc(&start)?;
            return Ok(crate::key::KeyRange { start, end });
        }
        // SEAM-03 INV-MD-07: (S4.10 P2 (b), the XO's MED2 fix) a CredentialResetIssue scope's one reset range, its own
        // tenant's 0x27 prefix, built from the scope alone, paged by a resume key inside it; any other scope or a lead
        // is refused
        if self.issue_resets {
            let Some((t, _)) = reset_target(scope).filter(|_| {
                scope.purpose == ScopePurpose::CredentialResetIssue
                    && R::FAMILY == FAMILY_CREDENTIAL_RESET
                    && self.lead.is_none()
                    && self.lead_byte.is_none()
            }) else {
                return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
            };
            let prefix = KeyBuf::administrative(
                crate::key::AdminScope::Tenant(*t.as_bytes()),
                FAMILY_CREDENTIAL_RESET,
            )?
            .as_bytes()
            .to_vec();
            let end = crate::key::strinc(&prefix)?;
            let start = match &self.after {
                None => prefix,
                Some(k) => {
                    let mut s = k.encode(scope)?;
                    if !s.starts_with(&prefix) {
                        return Err(MdCodecError::KeyMalformed(
                            "scan resume key outside its range",
                        )
                        .into());
                    }
                    // the least key above `s`: `s` itself is the previous page's last row
                    s.push(0x00);
                    s
                }
            };
            return Ok(crate::key::KeyRange { start, end });
        }
        // SEAM-03 INV-MD-07: both bounds lie inside the scope's family header (and the lead when named); (S5.8 slice 1,
        // nv-stx5's ruling of 15 November 2026, item 4 (b)) the one administrative range: a RoleBindingRead scope's
        // System RoleBinding 0x06 rows, never a tenant's, with no lead
        // (S4.2-B) and a tenant target's LimitsAdmin scope's, its role check's one bounded range of the System rows
        let system_bindings = R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == crate::records::role_binding::FAMILY_ROLE_BINDING
            && (cluster_admin_of(scope, &[ScopePurpose::RoleBindingRead])
                || crate::admin_audit::is_tenant_limits_admin(scope)
                // (S4.2-C) and the System grant's: its decision's and its first-grant check's one bounded range
                || crate::admin_audit::is_system_role_binding_admin(scope)
                // (S3.6 slice 1a) and the tenant create's: its super-admin decision's one bounded range
                || crate::admin_audit::created_tenant(scope).is_some()
                // (S3.6 slice 1b) and the namespace create's, likewise
                || crate::admin_audit::created_namespace(scope).is_some()
                // (S4.10 P2 (b)) and the credential-reset issue's
                || crate::admin_audit::reset_issuer(scope).is_some())
            && self.lead.is_none()
            && self.lead_byte.is_none();
        // SEAM-03 INV-MD-02: (S3.6 task 1 list, nv-stx5's yes, 18 Nov) the one tenant administrative range: an
        // InstallationAdmin scope's own tenant's TenantInstallation 0x07 rows, with no lead
        let own_installations = (R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == FAMILY_TENANT_INSTALLATION
            && self.lead.is_none()
            && self.lead_byte.is_none())
        .then(|| installation_list_tenant(scope))
        .flatten();
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) the tenant inventory read's one
        // range: its own tenant's tenant-homed Principal 0x04 rows, with no lead; never the system home
        let own_principals = (R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == FAMILY_PRINCIPAL
            && self.lead.is_none()
            && self.lead_byte.is_none())
        .then(|| inventory_tenant(scope))
        .flatten();
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the system inventory read's one range: the System header's
        // TenantNameIndex 0x02 rows, with no lead
        let system_names = R::DOMAIN == DomainClass::Administrative
            && R::FAMILY == FAMILY_TENANT_NAME_INDEX
            && system_inventory_of(scope)
            && self.lead.is_none()
            && self.lead_byte.is_none();
        if R::DOMAIN != DomainClass::Namespace
            && !system_bindings
            && !system_names
            && own_installations.is_none()
            && own_principals.is_none()
        {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        let mut p = if system_bindings || system_names {
            KeyBuf::administrative(crate::key::AdminScope::System, R::FAMILY)?
        } else if let Some(t) = own_installations.or(own_principals) {
            KeyBuf::administrative(crate::key::AdminScope::Tenant(*t.as_bytes()), R::FAMILY)?
        } else {
            scope.key(R::FAMILY)?
        };
        if let Some(lead) = &self.lead {
            // a named lead is never all-zero; the zero lead only as its family's zero-when-absent value (§3.4.2)
            p.id_or_zero(lead.as_ref())?;
        }
        if let Some(b) = self.lead_byte {
            p.u8(b);
            if let Some(id) = &self.byte_lead_id {
                p.id(id)?;
            }
        }
        let prefix = p.as_bytes().to_vec();
        let end = crate::key::strinc(&prefix)?;
        let start = match &self.after {
            None => prefix,
            Some(k) => {
                let mut s = k.encode(scope)?;
                if !s.starts_with(&prefix) {
                    return Err(
                        MdCodecError::KeyMalformed("scan resume key outside its range").into(),
                    );
                }
                // the least key above `s`: `s` itself is the previous page's last row
                s.push(0x00);
                s
            }
        };
        Ok(crate::key::KeyRange { start, end })
    }

    /// (S4.20 P1b-3a) [`Self::bounds`] of a [`ScopedRange::provider_owned`] range: `[header ‖ F ‖ suffix,
    /// strinc(header ‖ F ‖ suffix))` under the scope's own tenant header, `start` just past the resume key when one is
    /// named. (S4.20 P3 prerequisite) A tenant-scope family's suffix need not run through a namespace; a system-scope
    /// family has no range.
    // SEAM-03 INV-MD-07: (nv-stx5's C2) the bounds extend the scope's own `header ‖ family ‖ lead`, the lead running
    // through its own namespace_id; a suffix or resume key leaving it is refused, never clamped
    fn owned_bounds(
        &self,
        scope: &MetadataScope,
        suffix: &[u8],
    ) -> Result<crate::key::KeyRange, MdError> {
        let violation = || NvStxError::builder(md::MD_SCOPE_VIOLATION).build();
        let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id()) else {
            return Err(violation());
        };
        if scope.purpose() != ScopePurpose::ProviderOwnedRead
            || R::DOMAIN != DomainClass::Administrative
            || !scope.owned_families().contains(&R::FAMILY)
        {
            return Err(violation());
        }
        match owned_key_scope(R::FAMILY) {
            Some(OwnedKeyScope::Namespace(lead)) => {
                if suffix.get(lead) != Some(namespace.as_bytes().as_slice()) {
                    return Err(violation());
                }
            }
            // SEAM-03 INV-MD-07: (S4.20 P3 prerequisite) a tenant-scope family's range is inside the scope's own tenant
            // header, whatever its suffix; a system-scope family is never range-read
            Some(OwnedKeyScope::Tenant) => {}
            _ => return Err(violation()),
        }
        let mut prefix = KeyBuf::administrative(
            crate::key::AdminScope::Tenant(*tenant.as_bytes()),
            R::FAMILY,
        )?
        .as_bytes()
        .to_vec();
        prefix.extend_from_slice(suffix);
        let end = crate::key::strinc(&prefix)?;
        let start = match &self.after {
            None => prefix,
            Some(k) => {
                let mut s = k.encode(scope)?;
                if !s.starts_with(&prefix) {
                    return Err(violation());
                }
                s.push(0x00);
                s
            }
        };
        Ok(crate::key::KeyRange { start, end })
    }
}

/// One event a mutation writes into its namespace's outbox, in its own transaction ([`GuardedTxn::emit`], §3.12). The
/// event ID is kernel-minted (SEAM-02 0x0022: "Kernel, inserted by CP-019"): MD inserts it and draws none (INV-MD-59).
#[derive(Clone)]
pub struct OutboxEventDraft {
    pub event_id: OutboxEventId,
    pub class: EventClass,
    /// `0..OUTBOX_PARTITIONS`: [`outbox_partition_from_digest`] for an object event, 0 for a namespace-level one.
    pub partition: u16,
    /// Advisory; ordering uses the commit order.
    pub time_ns: i64,
    /// Present for the events of a publication-class transaction.
    pub commit_id: Option<CommitId>,
    /// ≥ 1.
    pub policy_generation: u64,
    pub trace_id: Option<[u8; 16]>,
    /// The class's payload, at most 16 KiB, namespace-private.
    pub data: Vec<u8>,
}

impl core::fmt::Debug for OutboxEventDraft {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the payload may carry exact keys (§3.6.6): only its length is rendered
        f.debug_struct("OutboxEventDraft")
            .field("class", &self.class)
            .field("partition", &self.partition)
            .field("data_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Where an emitted event sits (§3.12): its partition and its gap-free commit order there. It holds only once the
/// transaction commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboxPosition {
    pub partition: u16,
    pub commit_order: u64,
}

/// NamespaceFence and WriterLock family tags (§3.4.4; SEAM-06 §3.17 and §3.9).
pub const FAMILY_NAMESPACE_FENCE: u8 = 0x0F;
pub const FAMILY_WRITER_LOCK: u8 = 0x12;

/// NamespaceFence `0x0F` key (§3.4.4): no tuple, one record per namespace, so the scope's header is the whole key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceFenceKey;

impl ReadSetKey for NamespaceFenceKey {
    const FAMILY: u8 = FAMILY_NAMESPACE_FENCE;
    fn tail(&self, _k: &mut KeyBuf) -> Result<(), MdError> {
        Ok(())
    }
}

/// WriterLock `0x12` key (§3.4.4): `(bucket_id, key:esc)`, the one lock record of an object key. Its body is
/// [`crate::records::writer_lock::WriterLock`] (S4.6); [`Guard::NoWriterLock`] decodes it when present.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterLockKey {
    pub bucket: BucketId,
    pub key: ObjectKey,
}

impl ReadSetKey for WriterLockKey {
    const FAMILY: u8 = FAMILY_WRITER_LOCK;
    fn start(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> Result<KeyBuf, MdError> {
        group_start(tenant, namespace, &self.bucket, &self.key, Self::FAMILY)
    }
    fn tail(&self, _k: &mut KeyBuf) -> Result<(), MdError> {
        // grouped (D37 K1): the group prefix carries the whole (bucket_id, key) tuple
        Ok(())
    }
}

/// The WriterLockStateIndex family tag (§3.4.4; SEAM-06 §3.6).
pub const FAMILY_WRITER_LOCK_STATE_INDEX: u8 = 0x18;

/// WriterLockStateIndex `0x18` key (§3.4.4): `(state:u8, bucket_id, key:esc)`, one row per lock record, under its
/// current state (S4.6; nv-stx5's condition (2)): every state change deletes the old row and puts the new one in the
/// same transaction as the `0x12` write; a heartbeat touches `0x12` only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterLockStateIndexKey {
    /// The SEAM-06 §3.6 state code, 1..=4.
    pub state: u8,
    pub bucket: BucketId,
    pub key: ObjectKey,
}

impl ReadSetKey for WriterLockStateIndexKey {
    const FAMILY: u8 = FAMILY_WRITER_LOCK_STATE_INDEX;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        if !(1..=4).contains(&self.state) {
            return Err(MdCodecError::KeyMalformed("writer-lock index state is not 1..=4").into());
        }
        k.u8(self.state)
            .id(self.bucket.as_bytes())?
            .esc(self.key.as_bytes());
        Ok(())
    }
}

read_set_key!(
    NamespaceFenceKey,
    WriterLockKey,
    WriterLockStateIndexKey,
    PrincipalMirrorKey
);

impl Record for crate::records::writer_lock::WriterLock {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_WRITER_LOCK;
    const SCHEMA_ID: u16 = crate::records::writer_lock::WRITER_LOCK_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::writer_lock::WRITER_LOCK_SCHEMA_VERSION;
    type Key = WriterLockKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::writer_lock::WRITER_LOCK_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

impl Record for crate::records::writer_lock::WriterLockStateIndexEntry {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_WRITER_LOCK_STATE_INDEX;
    const SCHEMA_ID: u16 = crate::records::writer_lock::WRITER_LOCK_STATE_INDEX_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::writer_lock::WRITER_LOCK_SCHEMA_VERSION;
    type Key = WriterLockStateIndexKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::writer_lock::WRITER_LOCK_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// The namespace's principal mirror row (SEAM-03 OD-MD-24 (a)): PolicyStripe `0x05` with `scope_kind` `0x03`,
/// `scope_id` = the principal, stripe 0. One row per (namespace, principal); its body is
/// [`crate::records::principal_mirror::PrincipalMirror`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalMirrorKey {
    pub principal: PrincipalId,
}

impl ReadSetKey for PrincipalMirrorKey {
    const FAMILY: u8 = FAMILY_POLICY_STRIPE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        // SEAM-03 OD-MD-24: the mirror kind on the default (a); one row, at stripe 0
        k.u8(STRIPE_SCOPE_PRINCIPAL)
            .id(self.principal.as_bytes())?
            .u16(0);
        Ok(())
    }
}

impl Record for crate::records::principal_mirror::PrincipalMirror {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_POLICY_STRIPE;
    const SCHEMA_ID: u16 = crate::records::principal_mirror::PRINCIPAL_MIRROR_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = crate::records::principal_mirror::PRINCIPAL_MIRROR_SCHEMA_VERSION;
    type Key = PrincipalMirrorKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            crate::records::principal_mirror::PRINCIPAL_MIRROR_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
    fn self_key(&self) -> Result<Option<PrincipalMirrorKey>, MdError> {
        // SEAM-03 INV-MD-38: the row names the principal it is stored under (R9's rule)
        Ok(Some(PrincipalMirrorKey {
            principal: self.principal()?,
        }))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        // SEAM-03 INV-MD-38: the same check for a scope-free reader (OD-MD-30)
        Ok(Some(
            PrincipalMirrorKey {
                principal: self.principal()?,
            }
            .encode_in(ns)?,
        ))
    }
}

impl Record for namespace_fence::NamespaceFence {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_NAMESPACE_FENCE;
    const SCHEMA_ID: u16 = namespace_fence::NAMESPACE_FENCE_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = namespace_fence::NAMESPACE_FENCE_SCHEMA_VERSION;
    type Key = NamespaceFenceKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(
            schema_version,
            namespace_fence::NAMESPACE_FENCE_SCHEMA_VERSION,
        )?;
        Ok(bodies::decode_body(body)?)
    }
}

/// §3.7a `HeadCondition`: MD's head-state check. The S3 `If-Match`/`If-None-Match` semantics are SEAM-07's and guard
/// G3 is SEAM-05's; the kernel maps a `Conditional` onto this, and MD compares stored head state only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadCondition {
    /// No head, or a head with no current version.
    Absent,
    /// The head's current version is this generation.
    CurrentGeneration(InternalGenerationId),
    /// The head's `record_revision` is this value.
    Revision(u64),
}

/// §3.8 `Guard`, the §3.7a subset. Every guard key enters the transaction's write set (INV-MD-16), except the
/// per-namespace fence (below). `WriterLock` (a held lock's `LockOwnerRef`) and `UploadState` are deferred (§3.7a).
#[derive(Clone, Debug)]
pub enum Guard {
    /// The NamespaceFence `0x0F` record is present, `Active` and at `expected` (SEAM-06 §3.9 decision table row 1);
    /// absent, another epoch or any other state refuses with `LK_NAMESPACE_EPOCH_STALE`. It is a snapshot read, never
    /// a lock: one key per namespace, which a lock would serialise every publication of the namespace on.
    NamespaceEpoch {
        expected: NamespaceEpoch,
    },
    /// No writer lock holds this object key (SEAM-06 §3.9 rows 9-13, S4.6). An absent WriterLock `0x12` record, or one
    /// in state `released`, passes. A present record is decoded in the same read (nv-stx5's condition 1): `active` is
    /// `LK_LOCK_HELD`, `orphaned` `LK_LOCK_ORPHANED`, `recovery-blocked` `LK_LOCK_RECOVERY_BLOCKED`, an unknown state,
    /// kind or format `LK_UNSUPPORTED_RECORD`; a header, owner or body fault keeps its MD class (condition 2). A
    /// mutation with no token is refused under any lock, its owner's included; since slice 3 an owner's PutObject that
    /// presents its token declares [`Guard::WriterLockHeld`] instead. The key enters the write set.
    NoWriterLock {
        bucket: BucketId,
        key: ObjectKey,
    },
    /// S4.6 slice 3 (nv-stx5's ruling of 9 November 2026): the publisher holds the writer lock on this object key, in
    /// place of [`Guard::NoWriterLock`] when the mutation presents the lock's token (opened and fingerprint-checked by
    /// the storage kernel before the transaction). The same WriterLock `0x12` key, evaluated where `NoWriterLock`'s is:
    /// locked and checked in the commit's one locking batch (CP-019's `apply`), never from a snapshot read, so a break,
    /// release or orphaning that commits in between conflicts this one. The answer is
    /// [`crate::records::writer_lock::WriterLock::held_refusal`] (absent: `held_absent_refusal`, `LK_FENCED`). The key
    /// enters the write set.
    WriterLockHeld {
        bucket: BucketId,
        key: ObjectKey,
        holder: crate::records::writer_lock::LockHolder,
    },
    PolicyGuards {
        set: PolicyGuardSet,
        expected_digest: [u8; 16],
    },
    HeadCondition {
        bucket: BucketId,
        key: ObjectKey,
        cond: HeadCondition,
    },
    BindingGeneration {
        binding: BindingId,
        expected: u64,
    },
    ProviderProfile {
        role: u16,
        expected: u64,
    },
    /// SEAM-05 G10 (SEAM-21 slice 2): the QuotaReservation `0x60` record at `key` is present in state `Reserved`, read
    /// locked, so its key enters the write set; an absent one was released (its holder fenced) and refuses with
    /// `ADM_RESERVATION_FENCED`. The guard carries the reservation's scope key (the key's tuple starts with the scope, so
    /// a bare `ReservationId` cannot name it).
    QuotaReservation {
        key: QuotaReservationKey,
    },
    RecordLive {
        record: RecordId,
        live_generation: u64,
    },
}

/// §3.7 `TxnOptions`, the §3.7a subset (`idempotency` is deferred to SEAM-20 `IdempotencyRef`).
#[derive(Clone, Copy, Debug)]
pub struct TxnOptions {
    pub mode: TxnMode,
    pub max_mutations: u16,
    pub max_write_bytes: u32,
    pub deadline: Deadline,
}

impl TxnOptions {
    /// A publication transaction: pessimistic (OD-IO-05), the §3.23 bounds, the request's deadline.
    // SEAM-05 OD-IO-05: publication uses pessimistic locks on the head and policy-generation keys
    pub fn publication(deadline: Deadline) -> Self {
        Self {
            mode: TxnMode::Pessimistic,
            max_mutations: MAX_MUTATIONS,
            max_write_bytes: MAX_WRITE_BYTES,
            deadline,
        }
    }

    /// The §3.23 bounds: a transaction never asks for more than 256 mutations or 1 MiB.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` above either bound.
    pub fn check(&self) -> Result<(), MdError> {
        // SEAM-03 INV-MD-08: every transaction is bounded
        if self.max_mutations > MAX_MUTATIONS || self.max_write_bytes > MAX_WRITE_BYTES {
            return Err(
                MdCodecError::BoundExceeded("transaction above 256 mutations or 1 MiB").into(),
            );
        }
        Ok(())
    }
}

/// §3.7a `ObjectSelector`: which version of `(bucket, key)` to resolve, in SEAM-02 types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSelector {
    pub bucket: BucketId,
    pub key: ObjectKey,
    pub version: PublicVersionSelector,
}

/// §3.7 `VersionRecordView`: an unminted view. The kernel checks the owner against its scope and only then mints
/// SEAM-02 `ResolvedVersion` (OD-DM-17 (c); no mint feature here, INV-WS-40).
#[derive(Clone, Debug, PartialEq)]
pub struct VersionRecordView {
    pub bucket_id: BucketId,
    pub key: ObjectKey,
    pub generation: [u8; 16],
    pub version_seq: u64,
    pub public_version: PublicVersionKind,
    pub kind: VersionKind,
    pub manifest_root: Option<ManifestRootRef>,
    pub logical_length: Option<u64>,
    /// ObjectVersion `payload_sha256` (§3.6.11 R19, 0.24): the recorded whole-object SHA-256, `None` when the version
    /// records none. The reader checks it on whole-object GETs only (SEAM-05).
    pub payload_sha256: Option<[u8; 32]>,
    /// B3: ObjectVersion `etag` (field 8), `content_type` (field 10) and `committed_at_ns` (field 6), the response
    /// headers a worker that resolves the version itself reports in SEAM-08 `HeadConfirm`; all `None` for a delete
    /// marker.
    pub etag: Option<Vec<u8>>,
    pub content_type: Option<Vec<u8>>,
    pub committed_at_ns: Option<i64>,
    /// ObjectVersion `user_metadata` (field 12) as `(name, value)` pairs, in stored order, R3-checked at decode: what
    /// the worker reports in SEAM-08 `HeadConfirm.user_metadata`; empty for none and for a delete marker.
    pub user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// B4: the object's whole bytes when the version carries them inline (ObjectVersion field 22; then
    /// `manifest_root` is `None` and `payload_sha256` is `Some`), else `None`.
    pub inline_payload: Option<Vec<u8>>,
    /// S3.5 slice 2: ObjectVersion field 24, the `DerivedArtifactId` of a derived output's lineage row; `None` for an
    /// ordinary version. A reader serves a version with `Some` only through its lineage check (SEAM-16 INV-EXT-27).
    pub lineage: Option<nv_stx_types::id::DerivedArtifactId>,
    pub owner_tenant: TenantId,
    pub owner_namespace: NamespaceId,
}

/// §3.7 `MetadataAuthority`, the §3.7a subset: begin a guarded transaction, resolve a version; and (§3.7b, 0.24) open
/// the read-only snapshot of one read.
pub trait MetadataAuthority: Send + Sync + 'static {
    type Txn<'a>: GuardedTxn + Send + 'a
    where
        Self: 'a;
    /// §3.7b: the read-only snapshot type.
    type Snapshot<'a>: ReadSnapshot + Send + 'a
    where
        Self: 'a;

    /// Opens a read-only snapshot under `scope` at one timestamp (§3.7b): a fresh one for `at = None` (one TSO), or
    /// the timestamp of `at = Some(ReadTs)` with no TSO taken. Every implementor builds the snapshot's scope with
    /// [`snapshot_scope`] first (and keeps that scope), builds every key with [`snapshot_key`] and decodes every value
    /// with the §3.5 checks before use.
    ///
    /// `at` is a [`ReadTs`], which only [`ReadSnapshot::read_ts`] mints: a pinned timestamp is always one an earlier
    /// snapshot read at, never a number from client data. It carries that snapshot's hold bound, so a pinned snapshot
    /// is held no longer than the first one could be ([`MAX_SNAPSHOT_HOLD`], below the GC `min_mvcc_history`).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a non-`ObjectIo` scope, `MD_DEADLINE` past the scope's deadline, `MD_SNAPSHOT_TOO_OLD`
    /// for an `at` past its hold bound (all before the store is asked), or the store's failure class.
    fn read_snapshot(
        &self,
        scope: &MetadataScope,
        at: Option<ReadTs>,
    ) -> impl Future<Output = Result<Self::Snapshot<'_>, MdError>> + Send;

    /// Begins a transaction under `scope` (one scope per transaction, INV-MD-04).
    fn begin(
        &self,
        scope: &MetadataScope,
        opts: TxnOptions,
    ) -> impl Future<Output = Result<Self::Txn<'_>, MdError>> + Send;

    /// Resolves a version at a fresh read timestamp into an unminted view.
    fn resolve(
        &self,
        scope: &MetadataScope,
        sel: &ObjectSelector,
    ) -> impl Future<Output = Result<VersionRecordView, MdError>> + Send;

    /// SEAM-05 OD-IO-05 (G2): the undetermined commit `commit` is now settled (a reconcile read its `Committed` or
    /// `Abandoned` marker, or wrote `Abandoned` by CAS on absence, INV-MD-60), so it can no longer commit later. A
    /// broker that held it for a policy writer's drain releases it. The default holds nothing.
    fn commit_settled(&self, commit: CommitId) {
        let _ = commit;
    }
}

/// [`GuardedTxn::get_fenced_lock_ahead_also`]'s answer: the fenced record and the extra one, each `None` when absent.
pub type FencedAlso<R, A> = (Option<Versioned<R>>, Option<Versioned<A>>);

/// [`GuardedTxn::last_infra_audit_batch`]'s answer: the newest AuditBatch `0x14` row's raw `(key, value)`, `None` with no
/// batch.
pub type InfraBatchRaw = Option<(Vec<u8>, Vec<u8>)>;

/// §3.7 `GuardedTxn`, the §3.7a subset plus §3.12 `emit` (WP-D0-11 (e)); `scan` is deferred.
pub trait GuardedTxn: Send {
    fn start_ts(&self) -> u64;
    fn get<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send;
    fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send;
    /// Reads every key of `ks`, answering one value per key in `ks` order (`None` for an absent key, a key asked twice
    /// answered twice). With `lock`, every key is read as [`GuardedTxn::get_for_update`] reads it, else as
    /// [`GuardedTxn::get`]. The answers are those of the per-key reads; only the round trips differ.
    ///
    /// An implementor that batches sends the distinct keys in ascending encoded-key order whatever the order of `ks`
    /// (a deterministic request order, not a deadlock guarantee: a store may lock one batch's regions concurrently, and
    /// its deadlock detector answers a lock-wait cycle as a conflict). The default reads one key at a time, in `ks`
    /// order.
    ///
    /// # Errors
    /// As the per-key reads; the first failure ends the read.
    fn get_many<R: Record>(
        &mut self,
        ks: &[R::Key],
        lock: bool,
    ) -> impl Future<Output = Result<Vec<Option<Versioned<R>>>, MdError>> + Send {
        async move {
            let mut out = Vec::with_capacity(ks.len());
            for k in ks {
                out.push(if lock {
                    self.get_for_update::<R>(k).await?
                } else {
                    self.get::<R>(k).await?
                });
            }
            Ok(out)
        }
    }
    /// Locks every key of `keys` (records of any family, each built by its typed key under this transaction's scope)
    /// in as few requests as the implementor can, ahead of the locking reads that need them (D37, the up-front lock
    /// batch). It is a round-trip optimisation only: callers still read each key with
    /// [`GuardedTxn::get_for_update`] or [`GuardedTxn::emit_all`] and check what they read, and an implementor may
    /// answer those reads from this batch, because a key this transaction holds locked cannot change under it. The
    /// keys are given in the caller's lock order (a publication: head, then version); a batching implementor sends
    /// them in one request. The default does nothing, so the later reads lock one key at a time, as before.
    ///
    /// # Errors
    /// The key codec's errors and the lock request's failure class, as [`GuardedTxn::get_for_update`].
    fn lock_ahead(
        &mut self,
        keys: &[&dyn RecordKey],
    ) -> impl Future<Output = Result<(), MdError>> + Send {
        let _ = keys;
        async { Ok(()) }
    }
    /// Queues a write.
    ///
    /// # Errors
    /// The record's encode errors, or `MD_BOUND_EXCEEDED` past the transaction's bounds.
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError>;
    /// Queues a write that commits only if the stored revision is `expected` (`None`: absent).
    ///
    /// # Errors
    /// As [`GuardedTxn::put`].
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError>;
    /// Queues a delete.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` past the transaction's bounds.
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError>;
    /// S6.23 slice D2-1 (Z′): queues `m`, the `Abandoned` marker of another commit (a given-up answered PUT of the
    /// key a DELETE removes, [`MarkerPut::withdrawal_of`]), expected absent, so it commits or fails with the rest of
    /// this transaction. INV-MD-60 still holds: an `Abandoned` marker is written only by compare-and-swap on absence,
    /// so a commit whose marker already exists fails the whole transaction (`MD_CONFLICT`). The default refuses.
    ///
    /// # Errors
    /// [`check_withdrawal`]'s refusal; `MD_BOUND_EXCEEDED` past the transaction's bounds; `ERR_UNSUPPORTED` from an
    /// implementor that writes no withdrawal.
    fn withdraw(&mut self, m: MarkerPut) -> Result<(), MdError> {
        let _ = m;
        Err(NvStxError::builder(nv_stx_errors::err::ERR_UNSUPPORTED).build())
    }
    /// S6.29-P4b: the infrastructure ClusterMembership `0x22` record, POINT-READ LOCKED inside this transaction (a
    /// locking read of [`crate::records::cluster_membership::cluster_membership_key`], decoded through its codec's
    /// checks), never a cached view: a member release or rejoin, which writes the record, and this transaction
    /// serialise on it. `None`: no record (membership off). A storage node's cross-node fences (DeleteBucket, a
    /// writer-lock change on a multi-holder product) read it after the bucket record's lock and before the fresh
    /// NodeWindow scan, and skip only the rows [`crate::records::cluster_membership::window_row_counts`] does not count.
    /// Nothing is written. The default refuses: an implementor that cannot read the record in its transaction never
    /// lets a fence skip a row.
    ///
    /// # Errors
    /// `ERR_UNSUPPORTED` (the default); `MD_VALUE_MALFORMED` for a record that does not decode; the store's failure
    /// class.
    fn cluster_membership_for_update(
        &mut self,
    ) -> impl Future<
        Output = Result<Option<crate::records::cluster_membership::ClusterMembership>, MdError>,
    > + Send {
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_UNSUPPORTED).build()) }
    }
    /// (S5.8 slice 2; nv-stx5's SEAM-03 ruling (A): two scopes, one transaction) Joins `audit`, the `AdminAudit` scope
    /// [`MetadataScope::for_admin_audit`] built of this transaction's own scope, as this transaction's administrative
    /// audit scope: from then on the AuditEvent `0x20`, AuditHead `0x21` and AuditBatch `0x22` reads and writes are
    /// built, gated and decoded under `audit` (its own `ScopeGate`), every other family still under the transaction's
    /// scope, and everything commits or aborts together. Asked before the first audit read; joined at most once. The
    /// default refuses.
    ///
    /// # Errors
    /// [`MetadataScope::check_admin_audit_join`]'s refusal; `MD_SCOPE_VIOLATION` for a second join; `ERR_UNSUPPORTED`
    /// from an implementor that joins no scope.
    fn join_admin_audit(&mut self, audit: &MetadataScope) -> Result<(), MdError> {
        let _ = audit;
        Err(NvStxError::builder(nv_stx_errors::err::ERR_UNSUPPORTED).build())
    }
    /// S6.23 (the SEAM-03 owner's condition C1 on the md.cleared_at gate): the record revision of the infrastructure
    /// ClusterMembership `0x22` row, one plain get in this transaction (at its start timestamp, never locked, so no
    /// DELETE serialises on the one row). `None`: no record, or an implementor that cannot read it; a DELETE then
    /// writes no order stamp (fail safe for older readers). Never a body: the revision only.
    ///
    /// # Errors
    /// A stored row that does not decode; the read's.
    fn cluster_membership_revision(
        &mut self,
    ) -> impl Future<Output = Result<Option<u64>, MdError>> + Send {
        async { Ok(None) }
    }
    /// Adds a guard; its key enters the write set (INV-MD-16).
    fn guard(&mut self, g: Guard) -> impl Future<Output = Result<(), MdError>> + Send;
    /// Reads `k` and evaluates [`Guard::NamespaceEpoch`] `{ expected }` from one snapshot read of both keys, so the
    /// fence costs no round trip of its own (WP-D0-13 task 5, the D36 fold). The NamespaceFence `0x0F` is never locked
    /// (D36), exactly as the guard. The fence is checked first, so a refused fence returns no record.
    ///
    /// # Errors
    /// As [`Guard::NamespaceEpoch`] (`LK_NAMESPACE_EPOCH_STALE`), then as [`GuardedTxn::get`].
    fn get_fenced<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send;
    /// [`GuardedTxn::get_fenced`] of `k` and [`GuardedTxn::lock_ahead`] of `keys` in one step (D37 cut 5a). The two are
    /// independent (the fenced read is a snapshot read at the start timestamp, the locks are taken at a lock
    /// timestamp), so an implementor may send them concurrently: one round trip instead of two. The answer is
    /// `get_fenced`'s, checked exactly as there; a refused fence or a failed read is returned even when the locks were
    /// taken, and the caller rolls the transaction back, as after any error. The default runs them one after the
    /// other.
    ///
    /// # Errors
    /// As [`GuardedTxn::get_fenced`], then as [`GuardedTxn::lock_ahead`].
    fn get_fenced_lock_ahead<R: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
        keys: &[&dyn RecordKey],
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send {
        async move {
            let r = self.get_fenced::<R>(k, expected).await?;
            self.lock_ahead(keys).await?;
            Ok(r)
        }
    }
    /// [`GuardedTxn::get_fenced_lock_ahead`] plus a plain read of `also` from the fenced read's snapshot at the start
    /// timestamp (the D36 permit-view fold: a publication's NsPolicy stripe 0, read with its BucketRecord). `also` is
    /// read as [`GuardedTxn::get`] reads it (never locked, through the §3.5 owner check); a batching implementor adds it
    /// to the fenced read's one request, so it costs no round trip. The fence is checked first, so a refused fence
    /// returns neither record. The default runs the three one after the other.
    ///
    /// # Errors
    /// As [`GuardedTxn::get_fenced_lock_ahead`], and as [`GuardedTxn::get`] for `also`.
    fn get_fenced_lock_ahead_also<R: Record, A: Record>(
        &mut self,
        k: &R::Key,
        expected: NamespaceEpoch,
        keys: &[&dyn RecordKey],
        also: &A::Key,
    ) -> impl Future<Output = Result<FencedAlso<R, A>, MdError>> + Send {
        async move {
            let r = self.get_fenced::<R>(k, expected).await?;
            let a = self.get::<A>(also).await?;
            self.lock_ahead(keys).await?;
            Ok((r, a))
        }
    }
    /// §3.12 `emit` (WP-D0-11 (e)): writes `ev` into this transaction's namespace outbox. The partition head is read
    /// for update, the event is written at the head's `next_order` (1 for a partition with no head yet), and the head
    /// advances, all in this transaction, so the event commits with its mutation and an aborted transaction consumes
    /// no number: each partition's sequence stays gap-free (INV-MD-30, INV-MD-31). Call it last before
    /// [`GuardedTxn::commit`], so the head is locked as late as possible (OD-MD-06). The position holds only once the
    /// commit returns.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a partition outside `0..OUTBOX_PARTITIONS`; `MD_VALUE_MALFORMED` for a body that breaks
    /// a §3.6.11 rule (a 0 policy generation, `data` over 16 KiB); the read and write errors of the transaction.
    fn emit(
        &mut self,
        ev: OutboxEventDraft,
    ) -> impl Future<Output = Result<OutboxPosition, MdError>> + Send
    where
        Self: Send,
    {
        async move {
            let mut at = self.emit_all(vec![ev]).await?;
            at.pop().ok_or_else(|| {
                MdError::from(MdCodecError::ValueMalformed("outbox emit gave no position"))
            })
        }
    }
    /// §3.12 `emit` for several events of one partition in this transaction (WP-D0-13 task 6: the PUT's
    /// `audit.required` event and its `gc.handoff`). The partition head is read once and written once, so the events
    /// take consecutive orders: a second [`GuardedTxn::emit`] in one transaction would read the head as stored, not
    /// as this transaction left it, and two events would claim one order. Positions are returned in `evs` order.
    ///
    /// # Errors
    /// [`GuardedTxn::emit`]'s; `MD_KEY_MALFORMED` for no event, or events of different partitions.
    fn emit_all(
        &mut self,
        evs: Vec<OutboxEventDraft>,
    ) -> impl Future<Output = Result<Vec<OutboxPosition>, MdError>> + Send
    where
        Self: Send,
    {
        async move {
            let partition = match evs.first() {
                Some(e) if evs.iter().all(|x| x.partition == e.partition) => e.partition,
                Some(_) => {
                    return Err(MdCodecError::KeyMalformed(
                        "outbox events of one emit span partitions",
                    )
                    .into());
                }
                None => return Err(MdCodecError::KeyMalformed("outbox emit of no event").into()),
            };
            // SEAM-03 INV-MD-30: the partition is one of the namespace's P (§3.12), never a caller's free choice
            if partition >= OUTBOX_PARTITIONS {
                return Err(MdCodecError::KeyMalformed("outbox partition outside 0..P").into());
            }
            let head_key = OutboxPartitionHeadKey { partition };
            let head = self
                .get_for_update::<outbox::OutboxPartitionHead>(&head_key)
                .await?;
            let (mut order, revision) = match &head {
                Some(h) => (h.record.next_order, Some(h.revision)),
                None => (1, None),
            };
            // outbox byte budget: the head's running count, and each event's count through itself (a pre-PR head
            // starts at 0 here, and every later event and consumer measures from that same origin)
            let mut bytes = head
                .as_ref()
                .and_then(|h| h.record.bytes_emitted)
                .unwrap_or(0);
            let mut out = Vec::with_capacity(evs.len());
            let mut last = None;
            for ev in evs {
                let mut body = outbox::OutboxEvent {
                    id: ev.event_id.as_bytes().to_vec(),
                    r#type: outbox::event_type(ev.class),
                    time_ns: ev.time_ns,
                    partition: u32::from(partition),
                    commit_order: order,
                    commit_id: ev
                        .commit_id
                        .map(|c| c.as_bytes().to_vec())
                        .unwrap_or_default(),
                    policy_generation: ev.policy_generation,
                    trace_id: ev.trace_id.map(|t| t.to_vec()).unwrap_or_default(),
                    data: ev.data,
                    bytes_through: None,
                };
                bytes = bytes.saturating_add(outbox::event_bytes(&body));
                body.bytes_through = Some(bytes);
                let key = OutboxEventKey {
                    partition,
                    commit_order: order,
                    event: ev.event_id,
                };
                // SEAM-03 INV-MD-31: each event at its own new order, consecutive, no gap
                self.put_if_revision(&key, &body, None)?;
                out.push(OutboxPosition {
                    partition,
                    commit_order: order,
                });
                last = Some(ev.event_id);
                order = order.checked_add(1).ok_or(MdCodecError::ValueMalformed(
                    "outbox head next_order exhausted",
                ))?;
            }
            let last = last.ok_or(MdCodecError::KeyMalformed("outbox emit of no event"))?;
            // SEAM-03 INV-MD-31: the head commits only at the revision read here
            self.put_if_revision(
                &head_key,
                &outbox::OutboxPartitionHead {
                    next_order: order,
                    last_event_id: last.as_bytes().to_vec(),
                    bytes_emitted: Some(bytes),
                },
                revision,
            )?;
            Ok(out)
        }
    }
    /// §3.12 `read_outbox`, the bounded subset for the audit sealer (WP-D0-11 (e) slice 2c): at most `limit` (≤
    /// [`MAX_OUTBOX_READ`]) events of this namespace's `partition` with `commit_order > after`, in order, read (not
    /// locked) at the transaction's read timestamp, over [`outbox_after_range`] only. Every row passes the §3.5 owner
    /// check and [`check_outbox_run`]. No class filter: the caller sees every class (a consumer of one class reads
    /// through [`outbox_class_after`](Self::outbox_class_after)), and the caller is storage's own code, never a facade
    /// (INV-MD-07). Implementors without a range read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a partition outside `0..P` or a `limit` of 0 or
    /// above [`MAX_OUTBOX_READ`]; the store's failure class (never a short answer, INV-MD-19); `MD_VALUE_MALFORMED` or
    /// `MD_OWNERSHIP_MISMATCH` for a row that fails decode; `MD_FEED_GAP` ([`feed_gap`]) when the events after
    /// `after` start past `after + 1` and no event at or below `after` is retained: the retention trim removed what
    /// the consumer still needed ([`outbox_leading_gap`]).
    fn outbox_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, outbox::OutboxEvent)>, MdError>> + Send
    {
        let _ = (partition, after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// §3.12 retention: the first `limit` (≤ [`MAX_OUTBOX_READ`]) retained events of this namespace's `partition` with
    /// `commit_order ≥ from` (≥ 1), in order, read (not locked) at the transaction's read timestamp. The run is
    /// gap-free from its own first event, which may lie past `from`: a trimmed prefix is not an error here. The retention
    /// trim reads the front of a partition through it, and an optional consumer answered `MD_FEED_GAP` resets to its
    /// first event. Implementors without a range read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a partition outside `0..P`, a `from` of 0 or a
    /// `limit` of 0 or above [`MAX_OUTBOX_READ`]; the store's failure class; `MD_VALUE_MALFORMED` or
    /// `MD_OWNERSHIP_MISMATCH` for a row that fails decode or a gap inside the run.
    fn outbox_from(
        &mut self,
        partition: u16,
        from: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(OutboxEventKey, outbox::OutboxEvent)>, MdError>> + Send
    {
        let _ = (partition, from, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// §3.12 `read_outbox` with its class filter: the [`outbox_after`](Self::outbox_after) read of `partition` after
    /// `after` (at most `limit` events), answered as only the events of `class`, plus how far the read went
    /// ([`OutboxClassPage::through`]), so a consumer advances its cursor past the other classes without receiving them
    /// (Frontier v1: class-filter skips are never gaps). The consumer passes the one class its OutboxConsumer `0x72`
    /// `class_filter` registers. The read, the owner check and [`check_outbox_run`] are `outbox_after`'s; the filter
    /// runs on the checked run, inside the implementor.
    ///
    /// # Errors
    /// As [`outbox_after`](Self::outbox_after).
    fn outbox_class_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
        class: EventClass,
    ) -> impl Future<Output = Result<OutboxClassPage, MdError>> + Send {
        let read = self.outbox_after(partition, after, limit);
        async move { Ok(outbox_class_page(read.await?, after, limit, class)) }
    }
    /// §3.12 `read_outbox` for a registered consumer (WP-D3-02 task 2): reads `consumer`'s OutboxConsumer `0x72` row
    /// (not locked), then the [`outbox_after`](Self::outbox_after) read of its partition after the row's
    /// `acked_order`, answered as only the events of `classes` ([`consumer_read_classes`]: empty = the registered
    /// set), plus how far the read went. The registration bounds the read, never the caller: a class it does not
    /// register is refused before any outbox read. `None`: the consumer is not registered (no row), so it registers
    /// first ([`register_outbox_consumer`](Self::register_outbox_consumer)) and is never served before.
    ///
    /// # Errors
    /// [`consumer_read_classes`]'s; the row read's; as [`outbox_after`](Self::outbox_after).
    fn outbox_consumer_after(
        &mut self,
        consumer: &OutboxConsumerKey,
        classes: &[EventClass],
        limit: u32,
    ) -> impl Future<Output = Result<Option<OutboxConsumerPage>, MdError>> + Send {
        async move {
            let Some(row) = self.get::<outbox::OutboxConsumer>(consumer).await? else {
                return Ok(None);
            };
            let served = consumer_read_classes(&row.record.class_filter, classes)?;
            let acked = row.record.acked_order;
            let run = self.outbox_after(consumer.partition, acked, limit).await?;
            Ok(Some(OutboxConsumerPage {
                acked,
                page: outbox_classes_page(run, acked, limit, &served),
            }))
        }
    }
    /// Queues `consumer`'s registration for `classes` (its OutboxConsumer `0x72` row: `acked_order` 0, fence 1, the
    /// class names sorted) when it has none; a registered consumer keeps its row. The registration is the consumer's
    /// own code's constant, written by storage, never a value a request carries. Commit the transaction to keep it.
    /// `true` when it queued the row.
    ///
    /// # Errors
    /// `MD_CONFLICT` for a stored registration of other classes (a consumer's classes never change in place); the row
    /// read's; as [`put_if_revision`](Self::put_if_revision).
    fn register_outbox_consumer(
        &mut self,
        consumer: &OutboxConsumerKey,
        mandatory: bool,
        classes: &[EventClass],
        updated_ns: i64,
    ) -> impl Future<Output = Result<bool, MdError>> + Send {
        async move {
            // SEAM-03 INV-MD-16: the row is locked before it is written
            let stored = self
                .get_for_update::<outbox::OutboxConsumer>(consumer)
                .await?;
            let Some(row) = consumer_registration(
                &consumer.consumer_id,
                stored.as_ref().map(|r| &r.record),
                mandatory,
                classes,
                updated_ns,
            )?
            else {
                return Ok(false);
            };
            self.put_if_revision(consumer, &row, None)?;
            Ok(true)
        }
    }
    /// §3.7 `scan`: at most `limit` (1..=[`MAX_SCAN_READ`]) rows of `r` in key order, read (not locked) at the
    /// transaction's read timestamp, over [`ScopedRange::bounds`] under this transaction's scope only (INV-MD-07).
    /// Every row passes the §3.5 owner check and its body's own rules before it is released (INV-MD-05), and its key
    /// is parsed back through [`ScanKey`]. A short answer means the range is exhausted; resume a full one with
    /// [`ScopedRange::after`]. Implementors without a range read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a `limit` of 0 or above [`MAX_SCAN_READ`] and as
    /// [`ScopedRange::bounds`]; `MD_SCOPE_VIOLATION` as [`ScopedRange::bounds`]; the store's failure class (never a
    /// short answer, INV-MD-19); `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn scan<R: Record>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<R>, MdError>> + Send
    where
        R::Key: ScanKey,
    {
        let _ = (r, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (S4.9 slice 1; SEAM-03 co-owner nv-stx2's ruling of 22 November 2026) At most `limit`
    /// (1..=[`MAX_RECORD_PIN_READ`]) RecordPin `0x23` rows of `record`, in key order, over [`record_pin_range`] only
    /// (the record's own prefix, INV-MD-07), read (not locked) at the transaction's LATEST lock timestamp: a caller
    /// takes the record's RecordDirectory `0x22` entry lock first, so every pin committed before that lock was granted
    /// is seen (a pin always writes the entry, so a later one conflicts), and none is missed by a read at the start
    /// timestamp. This read, not `pin_count_hint`, is the proof a record has no pin (SEAM-03 L808, L819). Rows this
    /// transaction has queued are not reflected: the caller discounts its own. Every row passes the §3.5 owner check.
    /// Implementors without the read refuse with `ERR_FEATURE_DISABLED`, so a retire there keeps the record.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a `limit` outside 1..=16; the store's failure
    /// class (never a short answer, INV-MD-19); `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails
    /// decode.
    fn record_pins_locked(
        &mut self,
        record: RecordId,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<crate::records::record_directory::RecordPin>, MdError>>
    + Send {
        let _ = (record, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (S4.10 P2 (a), review HIGH) At most `limit` (1..=[`MAX_SCAN_READ`]) LocalCredential `0x25` rows of a
    /// `CredentialReset` scope's target, over [`ScopedRange::reset_target_credentials`] only, read (not locked) at the
    /// transaction's LATEST lock timestamp, as [`Self::record_pins_locked`]: the caller takes the target's Principal
    /// `0x04` row for update first, so every credential a concurrent redeem committed before that lock was granted is
    /// seen (a read at the start timestamp would miss it, and that redeem's inserts are keys this one never writes).
    /// Rows this transaction has queued are not reflected. Implementors without the read refuse with
    /// `ERR_FEATURE_DISABLED`, so a redeem there writes nothing.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); the scan limit rule; `MD_SCOPE_VIOLATION` outside a `CredentialReset`
    /// scope; the store's failure class; `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn reset_target_credentials_locked(
        &mut self,
        limit: u32,
    ) -> impl Future<
        Output = Result<ScanRows<crate::records::local_account::LocalCredentialBody>, MdError>,
    > + Send {
        let _ = limit;
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (S4.10 P2 (c), nv-stx7's M1 of #4117) At most `limit` (1..=[`MAX_SCAN_READ`]) CredentialReset `0x27` rows of a
    /// `CredentialResetIssue` scope's tenant, over [`ScopedRange::issue_tenant_resets`] only (strictly after `after` when
    /// named), read (not locked) at the transaction's LATEST lock timestamp, as
    /// [`Self::reset_target_credentials_locked`]: the issue locks the target's Principal `0x04` row first, so a reset a
    /// concurrent issue of the same target committed before that lock was granted is seen and superseded (a read at the
    /// start timestamp would miss it, and that issue's insert is a key this one never writes). Implementors without the
    /// read refuse with `ERR_FEATURE_DISABLED`, so an issue there writes nothing.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); the scan limit rule; `MD_SCOPE_VIOLATION` outside a `CredentialResetIssue`
    /// scope; the store's failure class; `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn issue_tenant_resets_locked(
        &mut self,
        after: Option<CredentialResetKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<ScanRows<crate::records::credential_reset::CredentialReset>, MdError>,
    > + Send {
        let _ = (after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// S4.2 (d) backfill: at most `limit` (≤ [`MAX_OUTBOX_READ`]) ObjectHead `0x10` rows of `bucket` in this
    /// transaction's own namespace, in key order, strictly after object key `after` (from the first for `None`), read
    /// (not locked) at the transaction's read timestamp over [`heads_after_range`] only (INV-MD-07). Every row passes
    /// the §3.5 owner check. The caller is storage's own index backfill, never a facade. Implementors without a range
    /// read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a `limit` of 0 or above [`MAX_OUTBOX_READ`]; the
    /// store's failure class (never a short answer, INV-MD-19); `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a
    /// row that fails decode.
    fn heads_after(
        &mut self,
        bucket: BucketId,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(ObjectHeadKey, ObjectHead)>, MdError>> + Send {
        let _ = (bucket, after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// S4.2 (d) backfill pick-up: at most `limit` (≤ [`MAX_OUTBOX_READ`]) IndexDefinition `0x51` rows of this
    /// transaction's own namespace, in key order, strictly after `after` (from the first for `None`), read (not
    /// locked) at the transaction's read timestamp over [`index_definitions_after_range`] only (INV-MD-07). Every row
    /// passes the §3.5 owner check. The caller is storage's own index thread, which resumes a Building definition's
    /// backfill after a restart; never a facade. Implementors without a range read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a `limit` of 0 or above [`MAX_OUTBOX_READ`]; the
    /// store's failure class (never a short answer, INV-MD-19); `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a
    /// row that fails decode.
    fn index_definitions_after(
        &mut self,
        after: Option<IndexDefinitionKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<Vec<(IndexDefinitionKey, crate::records::index::IndexDefinition)>, MdError>,
    > + Send {
        let _ = (after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (WP-D2-04 task 2, slice 2; SEAM-16 §3.18.2) At most `limit` (≤ [`MAX_JOB_QUEUE_READ`]) JobQueueIndex `0x83`
    /// rows of `state` in this namespace, in `(due_ns, job_id)` order, strictly after `after` when given, read (not
    /// locked) at the transaction's read timestamp over [`job_queue_range`] only. Every row passes the §3.5 owner
    /// check. The job coordinator pages it to resume the jobs a restart left unfinished. Implementors without a range
    /// read refuse with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a state that is not a `JobState` code or a `limit`
    /// of 0 or above [`MAX_JOB_QUEUE_READ`]; the store's failure class (never a short answer); `MD_VALUE_MALFORMED` or
    /// `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn job_queue_after(
        &mut self,
        state: u8,
        after: Option<JobQueueIndexKey>,
        limit: u32,
    ) -> impl Future<
        Output = Result<Vec<(JobQueueIndexKey, crate::records::job::JobQueueEntry)>, MdError>,
    > + Send {
        let _ = (state, after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// The newest AuditBatch `0x90` of `(stream_kind, partition)` in this namespace (WP-D0-11 (e) slice 2c): one
    /// reverse read of limit 1 over [`audit_batch_range`], at the transaction's read timestamp, so the sealer learns the
    /// previous `batch_seq` and digest. `None`: no batch yet (the genesis). Implementors without a range read refuse.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for `stream_kind` 0; the store's failure class;
    /// `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn last_audit_batch(
        &mut self,
        stream_kind: u8,
        partition: u16,
    ) -> impl Future<Output = Result<Option<(AuditBatchKey, AuditBatchBody)>, MdError>> + Send {
        let _ = (stream_kind, partition);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (S1.18 (C) slice 1) T2: the newest Administrative AuditBatch `0x22` of `partition` in this transaction's own
    /// Administrative scope: one reverse read of limit 1 over [`crate::admin_audit::admin_audit_batch_range`], at the
    /// transaction's read timestamp (a snapshot read, never locked), so the T2 append learns `sealed_through`. A stale
    /// snapshot under-reports what is sealed, so the append's lag bound fails closed. `None`: no batch yet. Every row
    /// passes the §3.5 owner check and its key's parse under the scope. Implementors without a range read refuse.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_SCOPE_VIOLATION` outside an Administrative audit scope; the store's
    /// failure class; `MD_VALUE_MALFORMED`, `MD_KEY_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn last_admin_audit_batch(
        &mut self,
        partition: u16,
    ) -> impl Future<
        Output = Result<
            Option<(
                crate::admin_audit::AdminAuditBatchKey,
                crate::records::admin_audit::AdminAuditBatch,
            )>,
            MdError,
        >,
    > + Send {
        let _ = partition;
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// (OD-TEL-24 follow-up) The newest infrastructure AuditBatch `0x14` row of `partition`, raw `(key, value)`: one
    /// reverse read of limit 1 over [`infra_audit_batch_scope_range`], at the transaction's read timestamp (a snapshot
    /// read, never locked), so a `BudgetGrantAdmin` append to the infrastructure stream learns `sealed_through`. The row
    /// is answered undecoded: CP-019 parses it with its one `sealed_through` parser (`infra_seal::sealed_through`, the
    /// same one its raw membership paths use), which checks the key, the value header and the batch against the
    /// partition. A stale snapshot under-reports what is sealed, so the lag bound fails closed. `None`: no batch yet.
    ///
    /// The DEFAULT answers `Ok(None)`, never an error: an implementor without this read reports nothing sealed, so the
    /// appender takes `sealed_through` 0 and counts every event since seq 1 as unsealed. That over-reports the lag, so
    /// the reserve bound fails closed, exactly the behaviour before this read existed; it never weakens the bound.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside a `BudgetGrantAdmin` scope or for a range its gate does not pin (partition 0's
    /// only); the store's failure class.
    fn last_infra_audit_batch(
        &mut self,
        partition: u16,
    ) -> impl Future<Output = Result<InfraBatchRaw, MdError>> + Send {
        let _ = partition;
        async { Ok(None) }
    }
    /// (S1.18 (C) slice 1) T2 sealer: at most `limit` (≤ [`MAX_OUTBOX_READ`]) Administrative AuditEvent `0x20` rows of
    /// `partition` with `seq > after`, in order, read (not locked) at the transaction's read timestamp, over
    /// [`crate::admin_audit::admin_audit_event_range`] only. Implementors without a range read refuse.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_KEY_MALFORMED` for a `limit` of 0 or above [`MAX_OUTBOX_READ`] or
    /// `after` = `u64::MAX`; `MD_SCOPE_VIOLATION` outside the sealer's scope; the store's failure class; a row that
    /// fails decode.
    fn admin_audit_events_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> impl Future<
        Output = Result<
            Vec<(
                crate::admin_audit::AdminAuditEventKey,
                crate::records::admin_audit::AdminAuditEvent,
            )>,
            MdError,
        >,
    > + Send {
        let _ = (partition, after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }
    /// Commits, writing `marker` in the same transaction for a publication (INV-MD-60), at the placement the caller
    /// chose ([`MarkerPut`]).
    fn commit(
        self,
        marker: Option<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send
    where
        Self: Sized;
    /// S6.28 L1 (group publication): commits a transaction that carries several publications under its one scope
    /// (INV-MD-04), writing each one's marker in this same transaction, expected absent (INV-MD-60 holds per member:
    /// every member's marker is in the write set of its rows). An undetermined outcome is settled per member, by its own
    /// marker's CommitId. With at most one marker this is [`GuardedTxn::commit`]. An implementor that cannot group
    /// refuses more than one with `ERR_FEATURE_DISABLED` after rolling back (the default), so its callers publish each
    /// member on its own.
    ///
    /// # Errors
    /// As [`GuardedTxn::commit`]; `ERR_FEATURE_DISABLED` (the default) for more than one marker.
    fn commit_many(
        self,
        markers: Vec<MarkerPut>,
    ) -> impl Future<Output = Result<CommitOutcome, MdError>> + Send
    where
        Self: Sized,
    {
        async move {
            if markers.len() <= 1 {
                return self.commit(markers.into_iter().next()).await;
            }
            let _ = self.rollback().await;
            Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build())
        }
    }
    fn rollback(self) -> impl Future<Output = Result<(), MdError>> + Send
    where
        Self: Sized;
}

// ---------------------------------------------------------------------------------------------------------------------
// §3.7b read-only snapshot of one read (SEAM-03 0.24)
// ---------------------------------------------------------------------------------------------------------------------

mod sealed {
    /// Seals [`super::SnapshotRecord`]: only this crate decides which records a read snapshot serves (§3.7b).
    pub trait Sealed {}
}

/// §3.7b: a record a [`ReadSnapshot`] may read, sealed to the five records of a GET's read set: ObjectHead,
/// ObjectVersion, the version release row, the inline ManifestPage and RecordDirectory. Adding one is a seam change.
///
/// A type outside this crate cannot become one:
///
/// A foreign type that is a complete `Record` (this compiles, so the `Record` bound is met)...
///
/// ```
/// use nv_stx_metadata::authority::{MdError, ObjectHeadKey, Record};
/// use nv_stx_metadata::key::DomainClass;
/// struct Foreign;
/// impl Record for Foreign {
///     const DOMAIN: DomainClass = DomainClass::Namespace;
///     const FAMILY: u8 = 0x10;
///     const SCHEMA_ID: u16 = 0x0301;
///     const SCHEMA_VERSION: u16 = 1;
///     type Key = ObjectHeadKey;
///     fn encode_body(&self, _out: &mut Vec<u8>) -> Result<(), MdError> { Ok(()) }
///     fn decode_body(_body: &[u8], _version: u16) -> Result<Self, MdError> { Ok(Foreign) }
/// }
/// ```
///
/// ...still cannot become a `SnapshotRecord`: the only unmet bound is the private `Sealed` supertrait.
///
/// ```compile_fail,E0277
/// use nv_stx_metadata::authority::{MdError, ObjectHeadKey, Record, SnapshotRecord};
/// use nv_stx_metadata::key::DomainClass;
/// struct Foreign;
/// impl Record for Foreign {
///     const DOMAIN: DomainClass = DomainClass::Namespace;
///     const FAMILY: u8 = 0x10;
///     const SCHEMA_ID: u16 = 0x0301;
///     const SCHEMA_VERSION: u16 = 1;
///     type Key = ObjectHeadKey;
///     fn encode_body(&self, _out: &mut Vec<u8>) -> Result<(), MdError> { Ok(()) }
///     fn decode_body(_body: &[u8], _version: u16) -> Result<Self, MdError> { Ok(Foreign) }
/// }
/// impl SnapshotRecord for Foreign {}
/// ```
pub trait SnapshotRecord: Record + Clone + 'static + sealed::Sealed {}

macro_rules! snapshot_record {
    ($($r:ty),* $(,)?) => {$(
        impl sealed::Sealed for $r {}
        impl SnapshotRecord for $r {}
    )*};
}

snapshot_record!(
    ObjectHead,
    ObjectVersion,
    VersionReleaseRow,
    ManifestPageBody,
    RecordDirectoryEntry,
    object_tags::ObjectTags,
    // S3.5 slice 2: a GET of a derived version reads its lineage row in the version's snapshot (SEAM-16 INV-EXT-27)
    crate::records::derived_artifact::DerivedArtifact,
    // S4.3 PR-B: a GET of a sealed record reads its newest superseding envelope in the record's snapshot (SEAM-15
    // §3.7; SEAM-05 INV-IO-28)
    crate::records::record_directory::SupersedingEnvelope,
    // S4.3 slices (a)+(b): a key-rewrap step reads a selected record's RecordOwner intent row (its object and
    // generation) in the census snapshot (the RetireCensus widening to point gets of 0x2B)
    crate::records::record_directory::RecordOwner,
    // S4.9 slice 1 (CP-009 dedup): a GET of a record another key owns point-reads this version's own RecordPin 0x23
    // row (record, Version, generation) in its read snapshot before it serves the shared record's bytes
    crate::records::record_directory::RecordPin,
);

/// §3.7b (S4.3 PR-B) the key range of a [`ReadSnapshot::scan`] under `scope`, checked as [`snapshot_key`] checks a key:
/// the deadline at `now`, then the family's own header and the range's bounds ([`ScopedRange::bounds`]).
///
/// # Errors
/// `MD_DEADLINE` (before any read) when `scope`'s deadline has passed at `now`; the errors of
/// [`ScopedRange::bounds`]; `MD_KEY_MALFORMED` for a `limit` outside 1..=[`MAX_SCAN_READ`].
pub fn snapshot_range<R: SnapshotRecord>(
    scope: &MetadataScope,
    r: &ScopedRange<R>,
    limit: u32,
    now: std::time::Instant,
) -> Result<crate::key::KeyRange, MdError> {
    // SEAM-03 INV-MD-62: a snapshot is read only within its hold bound; past it, no store read
    if scope.deadline.expired(now) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    snapshot_family(
        scope,
        R::DOMAIN,
        R::FAMILY,
        crate::scope_gate::FamilyOp::Scan,
    )?;
    check_scan_limit(limit)?;
    // SEAM-03 INV-MD-07: both bounds lie inside the scope's family header (and the lead when named)
    r.bounds(scope)
}

/// (S4.3 PR-C C1) Whether a read snapshot under `scope` may read (`op`) `family` of `domain`: every family under
/// `ObjectIo` (which restricts nothing), only the purpose's own families under a restricted purpose (`RetireCensus`:
/// `0x22`, `0x24`, `0x26`, [`crate::scope_gate::family_admitted`]).
fn snapshot_family(
    scope: &MetadataScope,
    domain: DomainClass,
    family: u8,
    op: crate::scope_gate::FamilyOp,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (R-S43C1) a restricted purpose's snapshot reads only its ruled families, refused before a read
    if crate::scope_gate::family_admitted(scope.purpose, domain, family, op) {
        Ok(())
    } else {
        Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
    }
}

/// StagingLease family tag (§3.4.4 `0x24`; key `staging_id`).
pub const FAMILY_STAGING_LEASE: u8 = 0x24;

/// (S4.3 PR-C C1; nv-stx5's ruling R-S43C1) Which of a namespace's two RecordDirectory `0x22` key ranges a
/// [`ReadSnapshot::scan_directory_census`] page reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusPart {
    /// `ns ‖ 0x22 ‖ record_id`: the plain form (`key-layout.v1.toml` `0x22`).
    Plain,
    /// `ns ‖ 0xE7 ‖ bucket_id ‖ esc(key) ‖ 0x22 ‖ record_id`: the ObjectGroup form (D37 K2). The range holds every
    /// grouped family of every object; only the logical family `0x22` rows are returned, the others are counted.
    Grouped,
}

/// The range a [`CensusCursor`] was issued for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CensusRange {
    Directory(CensusPart),
    StagingLease,
}

impl CensusRange {
    /// The key family byte after the namespace header, and the logical family the purpose's gate checks.
    fn families(self) -> (u8, u8) {
        match self {
            Self::Directory(CensusPart::Plain) => {
                (FAMILY_RECORD_DIRECTORY, FAMILY_RECORD_DIRECTORY)
            }
            Self::Directory(CensusPart::Grouped) => {
                (crate::key::FAMILY_OBJECT_GROUP, FAMILY_RECORD_DIRECTORY)
            }
            Self::StagingLease => (FAMILY_STAGING_LEASE, FAMILY_STAGING_LEASE),
        }
    }
}

/// (S4.3 PR-C C1) Where the next census page resumes: the last raw key the previous page read, and the range it was
/// read from. Opaque: no public constructor or field; only [`directory_census_page`] and [`staging_lease_page`] mint
/// one. On resume it is re-checked against the snapshot's own scope and the requested range ([`census_range`]), so a
/// cursor of another namespace, another range or another part is refused, never clamped (INV-MD-07).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensusCursor {
    range: CensusRange,
    last: Vec<u8>,
}

/// (S4.3 PR-C C1) One [`ReadSnapshot::scan_directory_census`] page.
#[derive(Clone, Debug)]
pub struct CensusPage {
    /// The decoded RecordDirectory `0x22` rows of the page, in key order, each with its record ID (from the key).
    pub rows: Vec<(RecordId, Versioned<RecordDirectoryEntry>)>,
    /// The raw rows the page read, `rows` included: in the grouped range also every other grouped family's rows, which
    /// count toward the page's `limit` but are not returned.
    pub scanned: u32,
    /// `Some`: the page read `limit` raw rows and the range may hold more; `None`: the range is exhausted.
    pub next: Option<CensusCursor>,
}

/// (S4.3 PR-C C1) One StagingLease `0x24` row as a census reads it. The family has no registered value schema yet
/// (`key-layout.v1.toml` `0x24`: `schemas = []`), so only the §3.5 header is checked and exposed; the body is not
/// decoded, and no creation or commit time is available.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagingLeaseRow {
    /// The key's `staging_id`.
    pub staging: StagingLeaseId,
    /// The value header's `record_revision`.
    pub revision: u64,
    /// The value header's `schema_id` and `schema_version`.
    pub schema_id: u16,
    pub schema_version: u16,
}

/// (S4.3 PR-C C1) One [`ReadSnapshot::scan_staging_leases`] page.
#[derive(Clone, Debug)]
pub struct StagingLeasePage {
    /// The rows of the page, in key order.
    pub rows: Vec<StagingLeaseRow>,
    /// As [`CensusPage::next`].
    pub next: Option<CensusCursor>,
}

/// The key bounds of one census page under `scope`: the deadline at `now`, the purpose (`RetireCensus` only), the
/// limit, the purpose's family gate, then `[prefix, strinc(prefix))` with `prefix = ns header ‖ family`, started just
/// past the cursor's last key when one is named.
fn census_range(
    scope: &MetadataScope,
    range: CensusRange,
    after: Option<&CensusCursor>,
    limit: u32,
    now: std::time::Instant,
) -> Result<crate::key::KeyRange, MdError> {
    // SEAM-03 INV-MD-62: a snapshot is read only within its hold bound; past it, no store read
    if scope.deadline.expired(now) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    // SEAM-03 INV-MD-02: (R-S43C1) the census reads exist under the RetireCensus purpose only; (S4.32 S6r, nv-stx-6e's
    // P2) the directory census also under ProtectionCensus, decided per range, never a shared widening: the StagingLease
    // range stays RetireCensus-only
    let admitted = match range {
        CensusRange::Directory(_) => matches!(
            scope.purpose,
            ScopePurpose::RetireCensus | ScopePurpose::ProtectionCensus
        ),
        CensusRange::StagingLease => scope.purpose == ScopePurpose::RetireCensus,
    };
    if !admitted {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    check_scan_limit(limit)?;
    let (family, logical) = range.families();
    snapshot_family(
        scope,
        DomainClass::Namespace,
        logical,
        crate::scope_gate::FamilyOp::Scan,
    )?;
    // SEAM-03 INV-MD-07: both bounds lie inside the scope's own family header
    let prefix = scope.key(family)?.as_bytes().to_vec();
    let end = crate::key::strinc(&prefix)?;
    let start = match after {
        None => prefix,
        Some(c) => {
            if c.range != range
                || !c.last.starts_with(&prefix)
                || c.last.as_slice() >= end.as_slice()
            {
                return Err(
                    MdCodecError::KeyMalformed("census resume key outside its range").into(),
                );
            }
            // the least key above the previous page's last raw row
            let mut s = c.last.clone();
            s.push(0x00);
            s
        }
    };
    Ok(crate::key::KeyRange { start, end })
}

/// (S4.3 PR-C C1) The key range of one [`ReadSnapshot::scan_directory_census`] page of `part` under `scope`.
///
/// # Errors
/// `MD_DEADLINE` (before any read) past the scope's deadline; `MD_SCOPE_VIOLATION` for a purpose other than
/// `RetireCensus`; `MD_KEY_MALFORMED` for a `limit` outside 1..=[`MAX_SCAN_READ`] or a cursor issued for another range,
/// part or namespace.
pub fn directory_census_range(
    scope: &MetadataScope,
    part: CensusPart,
    after: Option<&CensusCursor>,
    limit: u32,
    now: std::time::Instant,
) -> Result<crate::key::KeyRange, MdError> {
    census_range(scope, CensusRange::Directory(part), after, limit, now)
}

/// (S4.3 PR-C C1) The key range of one [`ReadSnapshot::scan_staging_leases`] page under `scope`.
///
/// # Errors
/// As [`directory_census_range`].
pub fn staging_lease_range(
    scope: &MetadataScope,
    after: Option<&CensusCursor>,
    limit: u32,
    now: std::time::Instant,
) -> Result<crate::key::KeyRange, MdError> {
    census_range(scope, CensusRange::StagingLease, after, limit, now)
}

/// The cursor after a page of `limit` asked rows whose last raw key is `last` (`None`: a short page, the range is
/// exhausted).
fn census_next(
    range: CensusRange,
    read: usize,
    limit: u32,
    last: Option<&Vec<u8>>,
) -> Option<CensusCursor> {
    (read == usize::try_from(limit).unwrap_or(usize::MAX))
        .then(|| {
            last.map(|k| CensusCursor {
                range,
                last: k.clone(),
            })
        })
        .flatten()
}

/// The raw-row count of a page, refusing a store that answered more than asked (SEAM-03 INV-MD-19).
fn census_read(read: usize, limit: u32) -> Result<u32, MdError> {
    match u32::try_from(read) {
        Ok(n) if n <= limit => Ok(n),
        _ => Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build()),
    }
}

/// (S4.3 PR-C C1) A [`CensusPage`] from the raw `(key, value)` pairs one store scan of [`directory_census_range`]
/// answered, at most `limit`. Every key is proven to lie under the scope's own family header before it is parsed;
/// in the grouped range a row of another logical family is counted and skipped (its value is never read); every
/// `0x22` row goes through `decode` (the implementor's strict §3.5 decode with the owner check and R9) and must name the
/// record its key names. Any failure fails the whole page: a row stamped for another namespace is the decode's
/// `MD_OWNERSHIP_MISMATCH`, never a skipped row.
///
/// # Errors
/// `ERR_INTERNAL` for more pairs than `limit`; `MD_KEY_MALFORMED` for a key outside the range's header or of another
/// shape; `MD_VALUE_MALFORMED` for an entry naming another record; `decode`'s refusal.
pub fn directory_census_page(
    scope: &MetadataScope,
    part: CensusPart,
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    limit: u32,
    mut decode: impl FnMut(&[u8], &[u8]) -> Result<Versioned<RecordDirectoryEntry>, MdError>,
) -> Result<CensusPage, MdError> {
    let range = CensusRange::Directory(part);
    let scanned = census_read(pairs.len(), limit)?;
    let (family, _) = range.families();
    let mut rows = Vec::new();
    for (k, v) in &pairs {
        // SEAM-03 INV-MD-02: a scanned key is parsed only after its header is proven to be the scope's
        let mut r = tail_under(scope, family, k)?;
        if part == CensusPart::Grouped {
            r.id()?;
            r.esc()?;
            if r.byte()? != FAMILY_RECORD_DIRECTORY {
                // another grouped family of the object: counted in `scanned`, never decoded or returned
                continue;
            }
        }
        let record = RecordId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("record_id is not a RecordId"))?;
        r.finish()?;
        // SEAM-03 INV-MD-05: the strict decode (owner stamp, R9) before any field is used; a failure ends the page
        let row = decode(k, v)?;
        // SEAM-03 INV-MD-38: R9, the entry names the record its key names
        if record_id_of(&row.record.record_id)? != record {
            return Err(value_malformed());
        }
        rows.push((record, row));
    }
    Ok(CensusPage {
        rows,
        scanned,
        next: census_next(range, pairs.len(), limit, pairs.last().map(|(k, _)| k)),
    })
}

/// (S4.3 PR-C C1) A [`StagingLeasePage`] from the raw pairs one store scan of [`staging_lease_range`] answered, at
/// most `limit`. Every key is proven to be a StagingLease key of the scope's own namespace before it is parsed, and
/// every value's §3.5 header passes `header` (the implementor's header decode, which checks the owner stamp against
/// the key) and must name family `0x24`. Any failure fails the whole page.
///
/// # Errors
/// `ERR_INTERNAL` for more pairs than `limit`; `MD_KEY_MALFORMED` for a key outside the range's header or of another
/// shape; `MD_VALUE_MALFORMED` for a header of another family; `header`'s refusal (`MD_OWNERSHIP_MISMATCH`, …).
pub fn staging_lease_page(
    scope: &MetadataScope,
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    limit: u32,
    mut header: impl FnMut(&[u8], &[u8]) -> Result<crate::value::ValueHeader, MdError>,
) -> Result<StagingLeasePage, MdError> {
    census_read(pairs.len(), limit)?;
    let mut rows = Vec::with_capacity(pairs.len());
    for (k, v) in &pairs {
        // SEAM-03 INV-MD-02: a scanned key is parsed only after its header is proven to be the scope's
        let mut r = tail_under(scope, FAMILY_STAGING_LEASE, k)?;
        let staging = StagingLeaseId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("staging_id is not a StagingLeaseId"))?;
        r.finish()?;
        // SEAM-03 INV-MD-05: the §3.5 header (owner stamp against the key) before any field is used
        let h = header(k, v)?;
        if h.family != FAMILY_STAGING_LEASE {
            return Err(value_malformed());
        }
        rows.push(StagingLeaseRow {
            staging,
            revision: h.record_revision,
            schema_id: h.schema_id,
            schema_version: h.schema_version,
        });
    }
    Ok(StagingLeasePage {
        rows,
        next: census_next(
            CensusRange::StagingLease,
            pairs.len(),
            limit,
            pairs.last().map(|(k, _)| k),
        ),
    })
}

// S4.12 slice 1 (cargo feature `ec-provisional`; scheme 0x8001 registered, SEAM-04 owner ruling 21 Nov): a GET of an
// erasure-coded record reads its stripe's descriptor in the same snapshot as the record's directory entry (SEAM-05
// INV-IO-28), to rebuild a lost fragment from the others
#[cfg(feature = "ec-provisional")]
snapshot_record!(crate::records::record_directory::StripeDescriptorBody);

/// §3.7b: the key bytes of `k` under `scope`, for a read snapshot. Every implementor of [`ReadSnapshot::get`] builds its
/// key here, so the store is never asked for a key outside the snapshot's own scope.
///
/// It also rechecks the snapshot's deadline at `now`, so every read (and so every `resolve`) of a snapshot held past
/// its bound fails closed with no store read.
///
/// # Errors
/// `MD_DEADLINE` (before any read) when `scope`'s deadline has passed at `now`; the key codec's errors; or
/// `MD_SCOPE_VIOLATION` (before any read) for a key whose header is not the scope's domain, tenant and namespace, or
/// whose family is not `R`'s.
pub fn snapshot_key<R: SnapshotRecord>(
    scope: &MetadataScope,
    k: &R::Key,
    now: std::time::Instant,
) -> Result<Vec<u8>, MdError> {
    // SEAM-03 INV-MD-62: a snapshot is read only within its hold bound; past it, no store read
    if scope.deadline.expired(now) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    snapshot_family(
        scope,
        R::DOMAIN,
        R::FAMILY,
        crate::scope_gate::FamilyOp::Get,
    )?;
    let key = k.encode(scope)?;
    let (h, _) = crate::key::read_header(&key)?;
    // SEAM-03 INV-MD-62: a snapshot reads only keys of its own scope and of the record's family, refused before a read
    // (D37 K1: a grouped key's family is its logical family byte)
    let in_scope = R::DOMAIN == scope.domain
        && h.domain == scope.domain
        && h.record_family == R::FAMILY
        && h.tenant == scope.tenant.map(|t| *t.as_bytes())
        && h.namespace == scope.namespace.map(|n| *n.as_bytes());
    if !in_scope {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(key)
}

/// §3.7b: the longest a read snapshot (and every snapshot pinned to its timestamp) is held, from the moment the first
/// one opens. Below the GC coordinator's default `min_mvcc_history` (10 min, §3.23), so a holder bounded by it never
/// reads at a timestamp the SafePoint can pass (`SafePoint <= ts(now - min_mvcc_history)`, §3.14). A longer reader
/// needs a §3.14 snapshot lease.
// SEAM-03 INV-MD-62 OD-MD-35: the deadline bound stands in for the SafePoint check until the GC coordinator exists
pub const MAX_SNAPSHOT_HOLD: core::time::Duration = core::time::Duration::from_secs(300);

/// §3.7b: the timestamp a read snapshot reads at, as a value another snapshot can be pinned to.
///
/// Opaque: it has no public constructor, no `From<u64>`, no `Default` and no serde, so a pinned timestamp is never a
/// number from client data. Only [`ReadSnapshot::read_ts`] mints it (later, a transaction's `start_ts` or a §3.14
/// lease may as well, each a seam change). It carries the hold bound of the snapshot that minted it, so a snapshot
/// pinned to it is held no longer than that one ([`MAX_SNAPSHOT_HOLD`]).
///
/// Who mints (§3.7b): exactly the `ReadSnapshot` implementors, which must report the store timestamp they opened
/// at: the store (CP-019, from the TSO) and test doubles, in this crate or another (object-io's). They implement the
/// hidden `ReadSnapshot::snapshot_version`, and the provided `read_ts` builds the `ReadTs` from it. Request code that
/// does not implement the trait has no way from a `u64` to a `ReadTs`.
///
/// Rule (§3.7b): implementors of `ReadSnapshot` are CP-019's `src`, nv-stx-metadata, and test code (`tests/`,
/// `benches/`, `examples/` and `#[cfg(test)]`) only. A SEAM-01 check-layers call-site rule refusing
/// `impl … ReadSnapshot for` and a `snapshot_version` definition or call elsewhere follows (a SEAM-01 follow-up); until
/// then an impl elsewhere is a review finding. Even a forged `ReadTs` cannot extend a hold: [`snapshot_scope`] clamps a
/// pinned one to [`MAX_SNAPSHOT_HOLD`] from the open.
///
/// Request code cannot build one from a number:
///
/// ```compile_fail,E0451
/// use core::num::NonZeroU64;
/// use std::time::{Duration, Instant};
/// use nv_stx_errors::Deadline;
/// use nv_stx_metadata::authority::ReadTs;
/// let _ = ReadTs {
///     version: NonZeroU64::new(5).unwrap(),
///     hold_until: Deadline::after(Instant::now(), Duration::from_secs(1)),
/// };
/// ```
///
/// ```compile_fail,E0277
/// use nv_stx_metadata::authority::ReadTs;
/// let _: ReadTs = 5u64.into();
/// ```
///
/// Pinning another snapshot's timestamp compiles (the paired positive):
///
/// ```
/// use nv_stx_metadata::authority::{MdError, MetadataAuthority, MetadataScope, ReadSnapshot};
/// async fn pin<A: MetadataAuthority>(a: &A, scope: &MetadataScope) -> Result<(), MdError> {
///     let first = a.read_snapshot(scope, None).await?;
///     let _second = a.read_snapshot(scope, Some(first.read_ts())).await?;
///     Ok(())
/// }
/// ```
///
/// An implementor in another crate (a store, or a test double such as object-io's) mints its `ReadTs` from the
/// store timestamp it opened at, by implementing `snapshot_version` (the implementor's compiling twin):
///
/// ```
/// use core::num::NonZeroU64;
/// use nv_stx_metadata::authority::{
///     MdError, MetadataScope, ReadSnapshot, ReadTs, SnapshotRecord, Versioned,
/// };
/// struct Double {
///     scope: MetadataScope,
///     version: NonZeroU64,
/// }
/// impl ReadSnapshot for Double {
///     fn scope(&self) -> &MetadataScope {
///         &self.scope
///     }
///     fn snapshot_version(&self) -> NonZeroU64 {
///         self.version
///     }
///     async fn get<R: SnapshotRecord>(&mut self, _k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
///         Ok(None)
///     }
/// }
/// fn mint(d: &Double) -> ReadTs {
///     d.read_ts()
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct ReadTs {
    version: core::num::NonZeroU64,
    hold_until: Deadline,
}

impl ReadTs {
    /// The store timestamp, for the implementor that opens a snapshot at it (CP-019's `client.snapshot(ts, ..)`).
    /// Reading it confers nothing; there is no way back from the number to a `ReadTs`.
    #[doc(hidden)]
    pub fn store_version(&self) -> u64 {
        self.version.get()
    }
}

/// §3.7b: the checks every [`MetadataAuthority::read_snapshot`] makes before it asks the store for anything, and the
/// scope the snapshot keeps: `scope` with its deadline narrowed to the hold bound, the earliest of the scope's deadline,
/// now + [`MAX_SNAPSHOT_HOLD`] and (when pinned) the bound `at` carries. [`snapshot_key`] rechecks that deadline on
/// every read, and [`ReadSnapshot::read_ts`] passes it on to a pinned snapshot.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope whose purpose is neither `ObjectIo` nor (S4.3 PR-C C1) `RetireCensus` nor (S4.32
/// S6r) `ProtectionCensus`, `MD_DEADLINE` past the scope's deadline, `MD_SNAPSHOT_TOO_OLD` for an `at` past its hold bound.
pub fn snapshot_scope(
    scope: &MetadataScope,
    at: Option<ReadTs>,
    now: std::time::Instant,
) -> Result<MetadataScope, MdError> {
    // SEAM-03 INV-MD-62: a read snapshot serves object reads and (R-S43C1) the read-only retirement census only, whose
    // reads `snapshot_key`, `snapshot_range` and `census_range` narrow to its families; the deferred purposes get their
    // own read paths; (S4.32 S6r, nv-stx-6e's P2) the read-only protection census as the retirement census
    if !matches!(
        scope.purpose,
        ScopePurpose::ObjectIo | ScopePurpose::RetireCensus | ScopePurpose::ProtectionCensus
    ) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    if scope.deadline.expired(now) {
        return Err(NvStxError::builder(md::MD_DEADLINE).build());
    }
    // SEAM-03 INV-MD-62 OD-MD-35: a pinned timestamp is held no longer than the snapshot that read at it could be
    let open_bound = Deadline::after(now, MAX_SNAPSHOT_HOLD);
    let hold = match at {
        Some(t) if t.hold_until.expired(now) => {
            return Err(NvStxError::builder(md::MD_SNAPSHOT_TOO_OLD).build());
        }
        // SEAM-03 INV-MD-62 OD-MD-35: also clamped to MAX_SNAPSHOT_HOLD from this open, so no ReadTs (one a rogue
        // ReadSnapshot impl minted included) holds a snapshot longer
        Some(t) => t.hold_until.earliest(open_bound),
        None => open_bound,
    };
    let mut kept = scope.clone();
    kept.deadline = scope.deadline.earliest(hold);
    Ok(kept)
}

fn concealed_not_found() -> MdError {
    // a missing head, an empty `current` or a missing version: keys are built under the scope, so another namespace's
    // record and one that does not exist look the same (SEAM-20 §3.9); the kernel maps it to NoSuchKey/NoSuchVersion
    NvStxError::builder(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND).build()
}

fn value_malformed() -> MdError {
    NvStxError::builder(md::MD_VALUE_MALFORMED).build()
}

/// The unminted view of version `v`, read under `scope` at `(bucket, key, generation)`.
fn version_view(
    scope: &MetadataScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    v: ObjectVersion,
) -> Result<VersionRecordView, MdError> {
    // SEAM-03 INV-MD-38: the body names the generation it is stored under, never another version's
    if v.generation.as_slice() != generation.as_bytes() {
        return Err(value_malformed());
    }
    let kind = match bodies::EntryKind::try_from(v.kind) {
        Ok(bodies::EntryKind::Object) => VersionKind::Object,
        Ok(bodies::EntryKind::DeleteMarker) => VersionKind::DeleteMarker,
        _ => return Err(value_malformed()),
    };
    let public_version =
        PublicVersionKind::try_from(v.public_version).map_err(|_| value_malformed())?;
    let (owner_tenant, owner_namespace) = scope.ns_header()?;
    Ok(VersionRecordView {
        bucket_id: bucket,
        key: key.clone(),
        generation: *generation.as_bytes(),
        version_seq: v.version_seq,
        public_version,
        kind,
        logical_length: matches!(kind, VersionKind::Object).then_some(v.logical_length),
        payload_sha256: v.payload_digest(),
        etag: matches!(kind, VersionKind::Object).then(|| v.etag.clone()),
        content_type: matches!(kind, VersionKind::Object).then(|| v.content_type.clone()),
        committed_at_ns: matches!(kind, VersionKind::Object).then_some(v.committed_at_ns),
        user_metadata: metadata_pairs(kind, &v.user_metadata),
        lineage: v.lineage(),
        inline_payload: (!v.inline_payload.is_empty()).then_some(v.inline_payload),
        manifest_root: v.manifest_root,
        owner_tenant: *owner_tenant,
        owner_namespace: *owner_namespace,
    })
}

/// [`VersionRecordView::user_metadata`] of a decoded version: its field 12 pairs for an object, none for a delete marker
/// (which carries no response headers).
#[must_use]
pub fn metadata_pairs(
    kind: VersionKind,
    entries: &[bodies::MetadataEntry],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    if !matches!(kind, VersionKind::Object) {
        return Vec::new();
    }
    entries
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect()
}

/// §3.7b: a read-only snapshot of the metadata store under one scope, at one timestamp ([`ReadSnapshot::read_ts`]).
///
/// It reads typed [`SnapshotRecord`] keys only, encoded under its own scope by [`snapshot_key`] (never raw bytes from
/// the caller), and every value passes the §3.5 checks before it is returned. It takes no lock and has no write set: a
/// write committed after `read_ts` is never visible to it, and it has no write, guard, commit or rollback method.
/// Dropping it ends it. It is not a §3.14 snapshot lease (no protected timestamp), so it serves one short read only.
///
/// The read surface compiles (the paired positive of the six refusals below):
///
/// ```
/// use nv_stx_metadata::authority::{ObjectHeadKey, ObjectSelector, ReadSnapshot};
/// use nv_stx_metadata::records::publication::ObjectHead;
/// fn reads<S: ReadSnapshot>(s: &mut S, k: &ObjectHeadKey, sel: &ObjectSelector) {
///     let _ = s.read_ts();
///     let _ = s.scope();
///     let _ = s.get::<ObjectHead>(k);
///     let _ = s.resolve(sel);
/// }
/// ```
///
/// No write, delete, guard, commit, rollback or locking read exists, each called as `GuardedTxn` would take it:
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::{ObjectHeadKey, ReadSnapshot};
/// use nv_stx_metadata::records::publication::ObjectHead;
/// fn put<S: ReadSnapshot>(s: &mut S, k: &ObjectHeadKey, v: &ObjectHead) {
///     let _ = s.put(k, v);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::{ObjectHeadKey, ReadSnapshot};
/// use nv_stx_metadata::records::publication::ObjectHead;
/// fn delete<S: ReadSnapshot>(s: &mut S, k: &ObjectHeadKey) {
///     let _ = s.delete::<ObjectHead>(k);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::{Guard, ReadSnapshot};
/// fn guard<S: ReadSnapshot>(s: &mut S, g: Guard) {
///     let _ = s.guard(g);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::ReadSnapshot;
/// use nv_stx_metadata::records::publication::PublicationMarker;
/// fn commit<S: ReadSnapshot>(s: S, marker: Option<PublicationMarker>) {
///     let _ = s.commit(marker);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::ReadSnapshot;
/// fn rollback<S: ReadSnapshot>(s: S) {
///     let _ = s.rollback();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use nv_stx_metadata::authority::{ObjectHeadKey, ReadSnapshot};
/// use nv_stx_metadata::records::publication::ObjectHead;
/// fn get_for_update<S: ReadSnapshot>(s: &mut S, k: &ObjectHeadKey) {
///     let _ = s.get_for_update::<ObjectHead>(k);
/// }
/// ```
pub trait ReadSnapshot: Send {
    /// The scope every key is encoded under: the one [`snapshot_scope`] returned, with the snapshot's hold bound as
    /// its deadline.
    fn scope(&self) -> &MetadataScope;

    /// For implementors only: the store timestamp this snapshot reads at, from which [`ReadSnapshot::read_ts`] mints
    /// the opaque [`ReadTs`]. Never a caller's way to a `ReadTs` from a number. Implementors are CP-019's `src`,
    /// nv-stx-metadata and test code (`tests/`, `benches/`, `examples/`, `#[cfg(test)]`) only; a SEAM-01 follow-up
    /// check-layers rule refuses an `impl … ReadSnapshot for` and a `snapshot_version` definition or call elsewhere.
    #[doc(hidden)]
    fn snapshot_version(&self) -> core::num::NonZeroU64;

    /// The one timestamp every read of this snapshot sees, as the opaque [`ReadTs`] another snapshot can be pinned to
    /// (`read_snapshot(scope, Some(read_ts))`); it carries this snapshot's hold bound (its scope's deadline).
    fn read_ts(&self) -> ReadTs {
        ReadTs {
            version: self.snapshot_version(),
            hold_until: self.scope().deadline,
        }
    }

    /// The record at `k` as of [`ReadSnapshot::read_ts`]; `Ok(None)` when it has no record.
    ///
    /// # Errors
    /// `MD_DEADLINE` from [`snapshot_key`] once the snapshot's hold bound has passed (no read); `MD_SCOPE_VIOLATION`
    /// from [`snapshot_key`] (no read); a §3.5 refusal of the stored value
    /// (`MD_OWNERSHIP_MISMATCH`, `MD_VALUE_MALFORMED`, `MD_SCHEMA_TOO_NEW`, …); or the store's failure class
    /// (`MD_QUORUM_UNAVAILABLE`, …), never `Ok(None)` in place of a failure (INV-MD-19).
    fn get<R: SnapshotRecord>(
        &mut self,
        k: &R::Key,
    ) -> impl Future<Output = Result<Option<Versioned<R>>, MdError>> + Send;

    /// The records at every key of `ks` as of [`ReadSnapshot::read_ts`], one answer per key in `ks` order (`None` for
    /// a key with no record, a key asked twice answered twice). Each answer is exactly what [`ReadSnapshot::get`] of
    /// that key would answer, with the same checks; only the round trips differ. An implementor with a batch read
    /// overrides it (D36: a 64 MiB GET's plan read its 16 RecordDirectory entries one round trip each). The default
    /// reads one key at a time, in `ks` order.
    ///
    /// # Errors
    /// As [`ReadSnapshot::get`]; the first failure ends the read, never a short answer in place of it (INV-MD-19).
    fn get_many<R: SnapshotRecord>(
        &mut self,
        ks: &[R::Key],
    ) -> impl Future<Output = Result<Vec<Option<Versioned<R>>>, MdError>> + Send {
        async move {
            let mut out = Vec::with_capacity(ks.len());
            for k in ks {
                out.push(self.get::<R>(k).await?);
            }
            Ok(out)
        }
    }

    /// (S4.3 PR-B) At most `limit` (1..=[`MAX_SCAN_READ`]) rows of `r` in key order as of [`ReadSnapshot::read_ts`],
    /// over [`snapshot_range`] under this snapshot's scope only (INV-MD-07, INV-MD-62). Every row passes the §3.5 owner
    /// check and R9 against its key before it is released (INV-MD-05). A short answer means the range is exhausted.
    /// An implementor without a range read refuses with `ERR_FEATURE_DISABLED` (the default), never an empty answer
    /// in place of a read (INV-MD-19).
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); the errors of [`snapshot_range`]; the store's failure class;
    /// `MD_VALUE_MALFORMED` or `MD_OWNERSHIP_MISMATCH` for a row that fails decode.
    fn scan<R: SnapshotRecord>(
        &mut self,
        r: &ScopedRange<R>,
        limit: u32,
    ) -> impl Future<Output = Result<ScanRows<R>, MdError>> + Send
    where
        R::Key: ScanKey,
    {
        let _ = (r, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }

    /// (S4.3 PR-C C1; nv-stx5's ruling R-S43C1) One page of the namespace's RecordDirectory `0x22` rows in one of its
    /// two ranges (`part`), as of [`ReadSnapshot::read_ts`], under a `RetireCensus` scope only: at most `limit`
    /// (1..=[`MAX_SCAN_READ`]) raw rows in key order from [`directory_census_range`], resumed after `after`, assembled
    /// by [`directory_census_page`] (every returned row passes the strict §3.5 decode and R9; a row stamped for another
    /// namespace fails the page). A census pages each part until `next` is `None`. Read only: no format change, no lock.
    /// An implementor without a range read refuses with `ERR_FEATURE_DISABLED` (the default), never an empty page in
    /// place of a read (INV-MD-19).
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); the errors of [`directory_census_range`] and [`directory_census_page`];
    /// the store's failure class.
    fn scan_directory_census(
        &mut self,
        part: CensusPart,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<CensusPage, MdError>> + Send {
        let _ = (part, after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }

    /// (S4.3 PR-C C1) One page of the namespace's StagingLease `0x24` rows (`ns ‖ 0x24 ‖ staging_id`), as of
    /// [`ReadSnapshot::read_ts`], under a `RetireCensus` scope only: at most `limit` raw rows from
    /// [`staging_lease_range`], resumed after `after`, assembled by [`staging_lease_page`] (keys and §3.5 headers only:
    /// the family has no registered value schema). The default refuses with `ERR_FEATURE_DISABLED`.
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); the errors of [`staging_lease_range`] and [`staging_lease_page`]; the
    /// store's failure class.
    fn scan_staging_leases(
        &mut self,
        after: Option<CensusCursor>,
        limit: u32,
    ) -> impl Future<Output = Result<StagingLeasePage, MdError>> + Send {
        let _ = (after, limit);
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }

    /// (S4.3 C2; nv-stx5's ruling R-S43C1-d) Whether an MVCC pin of this snapshot's namespace blocks a retirement census
    /// taken at [`ReadSnapshot::read_ts`] (the census timestamp), under a `RetireCensus` scope only. The implementor
    /// reads its pins in this same snapshot, never below the GC safe point, and answers only the bool: no pin row, ID or
    /// timestamp leaves it. `true` when any pin that is not released, covers the namespace and protects a timestamp
    /// below the census timestamp exists, or when a pin's kind, state or owner scope is not one it knows. A pin row that
    /// fails its strict decode is an error, never `false` (INV-MD-19). The default refuses with `ERR_FEATURE_DISABLED`:
    /// a snapshot that cannot read its pins never answers "no pin".
    ///
    /// # Errors
    /// `ERR_FEATURE_DISABLED` (the default); `MD_DEADLINE` past the snapshot's hold bound and `MD_SCOPE_VIOLATION` for a
    /// purpose other than `RetireCensus`, both before any read; `MD_SNAPSHOT_TOO_OLD` for a snapshot at or below the GC
    /// safe point; `MD_VALUE_MALFORMED` (or the value codec's code) for a pin row that fails decode;
    /// `ERR_LIMIT_EXCEEDED` for more pin rows than the deployment bound; the store's failure class.
    fn census_pin_blocks(&mut self) -> impl Future<Output = Result<bool, MdError>> + Send {
        async { Err(NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build()) }
    }

    /// Resolves `sel` at [`ReadSnapshot::read_ts`]: the head, then the version, so the release row, the manifest and
    /// the directory entries the caller reads next come from the same timestamp (SEAM-05 R1). `Current` and `Null`
    /// only; `Id(VersionToken)` is `ERR_FEATURE_DISABLED` (§3.7a) before any read.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for a missing head, an empty selected version or a missing version; the errors of
    /// [`ReadSnapshot::get`].
    fn resolve(
        &mut self,
        sel: &ObjectSelector,
    ) -> impl Future<Output = Result<VersionRecordView, MdError>> + Send {
        async move {
            let null = match sel.version {
                PublicVersionSelector::Current => false,
                PublicVersionSelector::Null => true,
                PublicVersionSelector::Id(_) => {
                    return Err(
                        NvStxError::builder(nv_stx_errors::err::ERR_FEATURE_DISABLED).build(),
                    );
                }
            };
            let head_key = ObjectHeadKey {
                bucket: sel.bucket,
                key: sel.key.clone(),
            };
            let head = self
                .get::<ObjectHead>(&head_key)
                .await?
                .ok_or_else(concealed_not_found)?
                .record;
            let selected = if null {
                head.null_version
            } else {
                head.current
            };
            let generation: [u8; 16] = selected
                .as_slice()
                .try_into()
                .map_err(|_| concealed_not_found())?;
            let generation =
                InternalGenerationId::from_bytes(generation).map_err(|_| value_malformed())?;
            self.resolve_generation(sel.bucket, &sel.key, generation)
                .await
        }
    }

    /// Reads version `generation` of `(bucket, key)` at [`ReadSnapshot::read_ts`]: one point read of ObjectVersion, no
    /// head. A delete marker is returned as a view of kind `DeleteMarker`, for the caller to conceal.
    ///
    /// # Errors
    /// `ERR_CONCEALED_NOT_FOUND` for no such version; `MD_VALUE_MALFORMED` for a body naming another generation; the
    /// errors of [`ReadSnapshot::get`].
    fn resolve_generation(
        &mut self,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> impl Future<Output = Result<VersionRecordView, MdError>> + Send {
        async move {
            let version_key = ObjectVersionKey {
                bucket,
                key: key.clone(),
                generation,
            };
            let v = self
                .get::<ObjectVersion>(&version_key)
                .await?
                .ok_or_else(concealed_not_found)?
                .record;
            version_view(self.scope(), bucket, key, generation, v)
        }
    }
}

// S4.7 (WP-D3-07): the NamespaceRoleBinding 0x43 key and its Record impl
#[path = "authority_authz.rs"]
mod authz;
pub use authz::{NamespaceRoleBindingKey, RoleBindingKey};

// S5.8 slice 1: the infrastructure IngressGroup 0x0B key and its Record impl
#[path = "authority_ingress.rs"]
mod ingress;
pub use ingress::IngressGroupKey;

// S4.19 (WP-D3-19 task 3): the BudgetGrant 0x0A / GrantInstance 0x62 keys and Record impls, and the infrastructure
// audit rows a BudgetGrantAdmin transaction writes through the typed path
#[path = "authority_budget.rs"]
mod budget;
pub use budget::{
    BudgetGrantKey, FAMILY_BUDGET_GRANT, FAMILY_GRANT_INSTANCE, GrantInstanceKey,
    InfraAuditBatchKey, InfraAuditBatchRow, InfraAuditEventKey, InfraAuditEventRow,
    InfraAuditHeadKey, InfraAuditHeadRow, MAX_BUDGET_GRANT_SCAN, MAX_USER_GRANT_BATCH,
    infra_audit_batch_scope_range,
};

#[cfg(test)]
#[path = "authority_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "authority_local_account_tests.rs"]
mod local_account_tests;
