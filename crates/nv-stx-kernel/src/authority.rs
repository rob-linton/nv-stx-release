//! `kernel::authority` (SEAM-01 §3.5): minting the trusted `RequestContext` (SEAM-02 §3.13; WP-D0-13 task 1).
//!
//! A context is derived only from an [`AuthenticatedNamespaceAuthority`], never from request parts: the request can only
//! name what the authority already covers, so a request naming another namespace is refused (INV-DM-09). The
//! authority value has one product constructor, `AuthenticatedNamespaceAuthority::from_s3`, behind the feature
//! `capabilities` (SEAM-01 `[kernel-features]`: nv-stx-lb only). It takes an [`S3AuthorityInput`] that
//! [`S3AuthorityInput::bind`] cross-checked after SigV4 verification, and the kernel's acceptance of that request's
//! decision, for the same principal and namespace (SEAM-14 §3.8, §3.11, CP-021; D36 P5-3d-3a). The session path
//! arrives with its own constructor. Otherwise only tests can build one: this crate's
//! own, and the tests of nv-stx-storage and nv-stx-object-io through the sealed `test-doubles` feature (SEAM-01 §3.5
//! `[mint.dev-only]`), which `check-layers` admits only on their `[dev-dependencies]` and `xtask dist` refuses in every
//! artifact. So no product build can fabricate an authority from unchecked parts.
//!
//! `RequestContext::mint` and the other kernel-only constructors are compiled into every crate that links the kernel
//! (Cargo feature unification), but since SEAM-02 0.27 each takes a `&MintToken`, and only this crate can obtain one:
//! `nv_stx_mint_seal::token()` needs a direct dependency, which SEAM-01 `[first-party.confined]` grants only to
//! `nv-stx-types` and `nv-stx-kernel`. [`SEAL`] is `pub(crate)` and no public item of the kernel returns or holds a token
//! (check-layers). The `cargo xtask check-layers` call-site scan stays as a second fence (SEAM-02 INV-DM-32, CT-DM-12).
//! This function is the only path.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, ContextClaim, EndpointBinding, FencingRef,
    ObjectTarget, ObjectTargetClaim, OperationCode, RequestContext, RequestContextParts,
    StorageFormatVersion,
};
use nv_stx_types::generation::{
    CredentialGeneration, EndpointGeneration, NamespaceEpoch, PlacementGeneration,
    PolicyGeneration, WriterFenceRef,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, EndpointId, NamespaceId, PrincipalId, RequestId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

/// S6.25 (F) D1: the sealed read-only outbox grant and its per-page pass live in `nv_stx_types::context` (the
/// metadata crate names them and cannot depend on the kernel), minted only here with [`SEAL`].
// One name per `pub use`, so that two changes re-exporting a new grant touch different lines.
pub use nv_stx_types::context::BackupPolicyGrant;
pub use nv_stx_types::context::BucketBindingGrant;
pub use nv_stx_types::context::BudgetGrantAdminGrant;
pub use nv_stx_types::context::ClusterAccountLookupGrant;
pub use nv_stx_types::context::ClusterSessionIssueGrant;
pub use nv_stx_types::context::ClusterSessionReadGrant;
pub use nv_stx_types::context::ClusterSessionRevokeGrant;
pub use nv_stx_types::context::IngressGroupReadGrant;
pub use nv_stx_types::context::IngressGroupWriteGrant;
pub use nv_stx_types::context::LimitsAdminGrant;
pub use nv_stx_types::context::NamespaceAdminOp;
pub use nv_stx_types::context::NamespaceAuthzReadGrant;
pub use nv_stx_types::context::NamespaceProfileGrant;
pub use nv_stx_types::context::OutboxConsumerRegisterGrant;
pub use nv_stx_types::context::OutboxScanGrant;
pub use nv_stx_types::context::OutboxScanPass;
pub use nv_stx_types::context::ProtectionAuditGrant;
pub use nv_stx_types::context::ProtectionCensusGrant;
pub use nv_stx_types::context::ProviderOwnedReadGrant;
pub use nv_stx_types::context::ProviderOwnedRecordsGrant;
pub use nv_stx_types::context::RetireCensusGrant;
pub use nv_stx_types::context::RoleBindingReadGrant;
pub use nv_stx_types::context::SystemInventoryReadGrant;
pub use nv_stx_types::context::SystemRoleBindingGrant;
pub use nv_stx_types::context::SystemWriteAllow;
pub use nv_stx_types::context::SystemWriteAllowFacts;
pub use nv_stx_types::context::TenantInstallationGrant;
pub use nv_stx_types::context::TenantInventoryReadGrant;
pub use nv_stx_types::context::TenantUserCreateGrant;
pub use nv_stx_types::context::TenantUserGrantOp;
pub use nv_stx_types::context::TenantUserTarget;
pub use nv_stx_types::context::TimePolicyWriteGrant;

/// The kernel's mint token (SEAM-02 0.27 §3.13). Crate-private: no public kernel item returns or holds one.
// SEAM-02 INV-DM-32: the token is the seal of the kernel-only constructors
pub(crate) const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();

/// The lb kernel's scoped-capability issuer (SEAM-14 §3.15 "Issuer", INV-AUZ-68), behind the kernel feature
/// `capabilities` (SEAM-01 `[kernel-features]`: nv-stx-lb).
#[cfg(feature = "capabilities")]
pub mod capability;

/// S4.32 slice S2: the coordinator storage kernel's `ReplicaWrite` (kind 6) issuer, behind the kernel feature
/// `replica-write-mint` (SEAM-01 `[kernel-features]`: nv-stx-storage alone).
#[cfg(feature = "replica-write-mint")]
pub mod replica_write;

/// S4.32 slice S2f: the coordinator storage kernel's `PeerFetch` (kind 7) issuer, behind the kernel feature
/// `peer-fetch-mint` (SEAM-01 `[kernel-features]`: nv-stx-storage alone).
#[cfg(feature = "peer-fetch-mint")]
pub mod peer_fetch;

/// The SEAM-07 §3.9 operation codes the issuer admits (K2) and the storage worker binds a claim's operation to. The
/// registry is SEAM-07's (`nv_stx_s3::op`); the kernel has no `nv-stx-s3` edge, so CT-AUZ-68 compares these with
/// `S3OperationId::code()` through a dev-dependency. Ungated, so the storage worker (which never mints a capability)
/// reads the same constants the lb's issuer does; `capability::op` re-exports this module.
pub mod op {
    use nv_stx_types::context::OperationCode;

    /// SEAM-07 §3.9 `PutObject`.
    pub const PUT_OBJECT: OperationCode = OperationCode(20);
    /// SEAM-07 §3.9 `GetObject`.
    pub const GET_OBJECT: OperationCode = OperationCode(21);
    /// SEAM-07 §3.9 `HeadObject`.
    pub const HEAD_OBJECT: OperationCode = OperationCode(22);
    /// SEAM-07 §3.9 `DeleteObject`.
    pub const DELETE_OBJECT: OperationCode = OperationCode(23);
    /// SEAM-07 §3.9 `PutObjectTagging` (S4.6 tagging slice 2: a kind 14 `ObjectMetadata` token).
    pub const PUT_OBJECT_TAGGING: OperationCode = OperationCode(27);
    /// SEAM-07 §3.9 `DeleteObjectTagging` (S4.6 tagging slice 2).
    pub const DELETE_OBJECT_TAGGING: OperationCode = OperationCode(28);
    /// SEAM-07 §3.9 `PutObjectLegalHold` (S4.6 Object Lock slice 1: a kind 14 `ObjectMetadata` token of exactly
    /// `LEGAL_HOLD`, which may name a version; the SEAM-14 owner's OK of 10 November 2026).
    pub const PUT_OBJECT_LEGAL_HOLD: OperationCode = OperationCode(44);
    /// SEAM-07 §3.9 `GetObjectLegalHold` (S4.6 Object Lock slice 1): an `ObjectRead` token, the read authority, never
    /// a `LEGAL_HOLD` one (the SEAM-14 owner's condition 3).
    pub const GET_OBJECT_LEGAL_HOLD: OperationCode = OperationCode(45);
    /// SEAM-07 §3.9 `PutObjectRetention` (S4.6 Object Lock slice 2, route A): a kind 14 `ObjectMetadata` token of
    /// `RETENTION`, plus `RETENTION_BYPASS` only for an authorized GOVERNANCE bypass; it may name a version.
    pub const PUT_OBJECT_RETENTION: OperationCode = OperationCode(42);
    /// SEAM-07 §3.9 `GetObjectRetention` (S4.6 Object Lock slice 2): an `ObjectRead` token, never a `RETENTION` one.
    pub const GET_OBJECT_RETENTION: OperationCode = OperationCode(43);
    /// SEAM-07 §3.9 `CreateMultipartUpload` (pilot multipart; nv-stx-lb's issue rows land with L).
    pub const CREATE_MULTIPART_UPLOAD: OperationCode = OperationCode(30);
    /// SEAM-07 §3.9 `UploadPart`.
    pub const UPLOAD_PART: OperationCode = OperationCode(31);
    /// SEAM-07 §3.9 `CompleteMultipartUpload`.
    pub const COMPLETE_MULTIPART_UPLOAD: OperationCode = OperationCode(33);
    /// SEAM-07 §3.9 `AbortMultipartUpload`.
    pub const ABORT_MULTIPART_UPLOAD: OperationCode = OperationCode(34);
    /// SEAM-07 §3.9 `CreateBucket` (bucket ops PR2b: a SEAM-14 kind 13 `BucketAdmin` token).
    pub const CREATE_BUCKET: OperationCode = OperationCode(2);
    /// SEAM-07 §3.9 `DeleteBucket` (bucket ops PR2c).
    pub const DELETE_BUCKET: OperationCode = OperationCode(3);
    /// SEAM-07 §3.9 `PutBucketPolicy` (WP-D0-17 PR-2: a kind 13 `BucketAdmin` token naming its bucket).
    pub const PUT_BUCKET_POLICY: OperationCode = OperationCode(8);
    /// SEAM-07 §3.9 `DeleteBucketPolicy` (WP-D0-17 PR-2).
    pub const DELETE_BUCKET_POLICY: OperationCode = OperationCode(13);
    /// SEAM-07 §3.9 `PutBucketVersioning` (S4.6 slice 1: a kind 13 `BucketAdmin` token naming its bucket; the change
    /// is the versioning provider's to admit).
    pub const PUT_BUCKET_VERSIONING: OperationCode = OperationCode(7);
    /// SEAM-07 §3.9 `PutObjectLockConfiguration` (S4.6 Object Lock slice 2): a kind 13 `BucketAdmin` token naming its
    /// bucket; the version-lifecycle provider admits and encodes the configuration. Equal to nv-stx-metadata's
    /// `OP_PUT_OBJECT_LOCK_CONFIGURATION`.
    pub const PUT_OBJECT_LOCK_CONFIGURATION: OperationCode = OperationCode(40);
    /// SEAM-07 §3.9 `GetObjectLockConfiguration` (S4.6 Object Lock slice 2): a kind 13 `BucketAdmin` token naming its
    /// bucket, as the write's (storage reads BucketRecord field 64, which the lb never sees; nv-stx-8c condition 3).
    pub const GET_OBJECT_LOCK_CONFIGURATION: OperationCode = OperationCode(41);
    /// (S1.14 task 3, pilot allocation) SEAM-07 §3.9 `CreateTenantPrincipal` (55; SEAM-07 row owed in nv-stx's docs
    /// PR): a kind 13 `BucketAdmin` token whose target is `CreatePrincipal`. Equal to nv-stx-metadata's
    /// `OP_CREATE_PRINCIPAL`, the operation a `PrincipalAdmin` scope carries.
    pub const CREATE_PRINCIPAL: OperationCode = OperationCode(55);
    /// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `CreateDestinationGrant` (56; SEAM-07 row owed in nv-stx's
    /// docs PR): a kind 13 `BucketAdmin` token naming its bucket. Equal to nv-stx-metadata's
    /// `OP_CREATE_DESTINATION_GRANT`.
    pub const CREATE_DESTINATION_GRANT: OperationCode = OperationCode(56);
    /// (WP-D2-05 task 2 PR-2, pilot allocation) SEAM-07 §3.9 `RevokeDestinationGrant` (57): likewise.
    pub const REVOKE_DESTINATION_GRANT: OperationCode = OperationCode(57);
    /// (S4.6 writer locks, pilot allocation; SEAM-07 row owed in the docs PR) `WriterLockAcquire` (58; 56 and 57 are
    /// nv-stx's DestinationGrant operations): a kind 15 `WriterLock` token with no token fingerprint.
    pub const WRITER_LOCK_ACQUIRE: OperationCode = OperationCode(58);
    /// `WriterLockHeartbeat` (59): a kind 15 token binding the presented lock token's fingerprint.
    pub const WRITER_LOCK_HEARTBEAT: OperationCode = OperationCode(59);
    /// `WriterLockRelease` (60): a kind 15 token binding the presented lock token's fingerprint.
    pub const WRITER_LOCK_RELEASE: OperationCode = OperationCode(60);
    /// (S4.6 slice 3, pilot allocation) `WriterLockReconcile` (61): a kind 15 token binding the fingerprint of the old
    /// lock token the owner presents.
    pub const WRITER_LOCK_RECONCILE: OperationCode = OperationCode(61);
    /// (S4.6 slice 3) `WriterLockBreak` (62): a kind 15 token with no token fingerprint, binding the break's expected
    /// fencing counter.
    pub const WRITER_LOCK_BREAK: OperationCode = OperationCode(62);
    /// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `GetBucketLimits` (63; SEAM-07 row owed in nv-stx's docs PR):
    /// a kind 13 `BucketAdmin` token naming its bucket. Equal to nv-stx-metadata's `OP_GET_BUCKET_LIMITS`.
    pub const GET_BUCKET_LIMITS: OperationCode = OperationCode(63);
    /// (SEAM-21 slice 1, pilot allocation) SEAM-07 §3.9 `PutBucketLimits` (64): likewise.
    pub const PUT_BUCKET_LIMITS: OperationCode = OperationCode(64);
    /// (S4.7, WP-D3-07 task 2, pilot allocation; SEAM-07 row owed in the docs PR) `PutIdentityMapping` (65): a kind 13
    /// `BucketAdmin` token whose target is `IdentityAdmin`. Each identity-mapping code equals nv-stx-metadata's
    /// `OP_*_IDENTITY_MAPPING(S)`, the operation an `IdentityAdmin` scope carries.
    pub const PUT_IDENTITY_MAPPING: OperationCode = OperationCode(65);
    /// (S4.7) `GetIdentityMapping` (66): likewise.
    pub const GET_IDENTITY_MAPPING: OperationCode = OperationCode(66);
    /// (S4.7) `DeleteIdentityMapping` (67): likewise.
    pub const DELETE_IDENTITY_MAPPING: OperationCode = OperationCode(67);
    /// (S4.7) `ListIdentityMappings` (68): likewise.
    pub const LIST_IDENTITY_MAPPINGS: OperationCode = OperationCode(68);
    /// (S4.7, WP-D3-07, pilot allocation; SEAM-07 row owed in the docs PR) `PutFolderSecurity` (69): a kind 13
    /// `BucketAdmin` token whose target is `FolderSecurity`. Each folder-security code equals nv-stx-metadata's
    /// `OP_*_FOLDER_SECURITY`, the operation a `FolderSecurityAdmin` scope carries.
    pub const PUT_FOLDER_SECURITY: OperationCode = OperationCode(69);
    /// (S4.7) `GetFolderSecurity` (70): likewise.
    pub const GET_FOLDER_SECURITY: OperationCode = OperationCode(70);
    /// (S4.7) `DeleteFolderSecurity` (71): likewise.
    pub const DELETE_FOLDER_SECURITY: OperationCode = OperationCode(71);
    /// (S4.12b M3, SEAM-14 owner nv-stx7's ruling of 16 November 2026, pilot allocation) internal, no
    /// `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of [`super::mint_scrub_context`] only: the
    /// lb's issuer never admits it (it is no SEAM-07 code), and `nv-stx-metadata`'s request scope refuses it.
    pub const PARITY_SCRUB: OperationCode = OperationCode(0x7F01);
    /// (B5-18 M1, SEAM-14 owner nv-stx7's yes of 17 November 2026, condition 2, pilot allocation) internal, no
    /// `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of `mint_audit_seal_context` only
    /// (never `PARITY_SCRUB` reused): the lb's issuer never admits it, no other mint mints it, a claim naming it is
    /// refused, and `nv-stx-metadata` opens only the namespace audit-seal scope for it. No authorization, bucket-policy
    /// or ACL decision is ever taken on it, and it never stands in for a tenant principal or an audit event's actor.
    pub const AUDIT_SEAL: OperationCode = OperationCode(0x7F02);
    /// (S4.12b part (b), SEAM-14/SEAM-15 owner nv-stx7's yes of 17 November 2026, condition 1, pilot allocation; 0x7F02
    /// is held by #2873) internal, no `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of
    /// [`super::mint_scrub_open_context`] only, its one minter: the scrub's open of one sealed stripe member of the
    /// context's bucket, to verify it before repair. A request (`mint_request_context`) or a claim (`revalidate`)
    /// naming it is refused, and `nv-stx-metadata` opens only its read-only `ParityScrub` purpose for it.
    pub const SCRUB_OPEN: OperationCode = OperationCode(0x7F03);
    /// (S4.3 slices (a)+(b); SEAM-14 owner nv-stx7's condition 3, pilot allocation; 0x7F01-0x7F03 are taken) internal,
    /// no `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of [`super::mint_rewrap_context`] only,
    /// its one minter: one key-rewrap step's rewrap of one object version of the context's bucket (its SupersedingEnvelope
    /// `0x26` rows). A request (`mint_request_context`) or a claim (`revalidate`) naming it is refused. Equal to
    /// `nv-stx-metadata`'s `OP_KEY_REWRAP`.
    pub const KEY_REWRAP: OperationCode = OperationCode(0x7F04);
    /// (S4.18 T5-1b; SEAM-14 owner nv-stx7's OK of 21 November 2026, C1-C7, pilot allocation; 0x7F01-0x7F04 are taken)
    /// internal, no `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of
    /// `mint_export_read_context` only, its one minter: a namespace export's read of one current object version of the
    /// context's bucket through the GET engine. A request (`mint_request_context`) or a claim (`revalidate`) naming it is
    /// refused; `nv-stx-metadata` opens only its read-only `ObjectIo` request scope for it, and every object-io write,
    /// delete and publication path refuses it. Equal to `nv-stx-metadata`'s `OP_EXPORT_READ`.
    pub const EXPORT_READ: OperationCode = OperationCode(0x7F05);
    /// (S4.32 S6r part 2; SEAM-14 owner nv-stx7's ruling of 23 November 2026, pilot allocation; 0x7F01-0x7F05 are taken)
    /// internal, no `S3OperationId`; SEAM-07 §3.9 row owed in the docs PR. The operation of
    /// [`super::mint_repair_write_context`] only, its one minter: a protection re-protect pass's background write of one
    /// namespace (stage one more copy of a record on a peer, then CAS its RecordDirectory row). A request
    /// (`mint_request_context`) or a claim (`revalidate`) naming it is refused. It is none of `PARITY_SCRUB`,
    /// `SCRUB_OPEN` and `AUDIT_SEAL`, so `nv-stx-metadata`'s maintenance scope opens `GcPlanning` for it (SEAM-03 owner
    /// nv-stx's Q1 (a)).
    pub const PROTECTION_REPAIR: OperationCode = OperationCode(0x7F06);
}

/// What authentication and the credential binding established for one request: the namespace the credential and the
/// endpoint both belong to, the principal, and the namespace's current profile, policy generation and epoch.
///
/// CT-DM-03 (SEAM-02 INV-DM-03, constructor half): no constructor takes a namespace from a header or host string.
/// The type is readable:
///
/// ```
/// use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority;
/// use nv_stx_types::scope::NamespaceScope;
/// fn scope(a: &AuthenticatedNamespaceAuthority) -> NamespaceScope {
///     *a.scope()
/// }
/// ```
///
/// but it is never parsed from text:
///
/// ```compile_fail
/// // SEAM-02 INV-DM-03: a host or header value never becomes namespace authority
/// let _: nv_stx_kernel::authority::AuthenticatedNamespaceAuthority = "ns_0123".parse().unwrap();
/// ```
///
/// ```compile_fail
/// // SEAM-02 INV-DM-03: no conversion from a string
/// let _ = nv_stx_kernel::authority::AuthenticatedNamespaceAuthority::from("tenant.example.com");
/// ```
///
/// ```compile_fail
/// // SEAM-02 INV-DM-03: no conversion from a string
/// use core::convert::TryFrom;
/// let _ = nv_stx_kernel::authority::AuthenticatedNamespaceAuthority::try_from("ns_0123");
/// ```
///
/// ```compile_fail
/// // SEAM-02 INV-DM-03: private fields; no struct literal outside the kernel
/// let _ = nv_stx_kernel::authority::AuthenticatedNamespaceAuthority {
///     scope: unreachable!(),
///     endpoint: unreachable!(),
///     principal: unreachable!(),
///     profile: unreachable!(),
///     policy_generation: unreachable!(),
///     storage_format: unreachable!(),
///     namespace_epoch: unreachable!(),
///     credential: unreachable!(),
/// };
/// ```
#[derive(Clone, Debug)]
pub struct AuthenticatedNamespaceAuthority {
    scope: NamespaceScope,
    endpoint: Option<EndpointBinding>,
    principal: PrincipalContext,
    profile: NamespaceProfileRef,
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,
    namespace_epoch: NamespaceEpoch,
    /// The credential the request was verified with, at the generation verified; `None` for a test authority, which no
    /// credential verified.
    credential: Option<(CredentialId, CredentialGeneration)>,
}

impl AuthenticatedNamespaceAuthority {
    /// The authenticated namespace.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The authenticated principal.
    pub fn principal(&self) -> &PrincipalContext {
        &self.principal
    }

    /// The namespace policy generation the authority was established at.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }

    /// The credential the request was verified with, and the generation verified. `None` for a test authority.
    pub fn credential(&self) -> Option<(CredentialId, CredentialGeneration)> {
        self.credential
    }

    /// The authority of one SigV4-verified, authorized S3 request (SEAM-14 §3.8, §3.11; D36 P5-3d-3a K-AUTH). It is the
    /// only product constructor, and it exists only with the feature `capabilities`, which SEAM-01 `[kernel-features]`
    /// grants to nv-stx-lb alone. The input is built only by [`S3AuthorityInput::bind`], which runs the cross-checks,
    /// and `accepted` only by [`accept_decision`], so the type enforces the order bind → accept → authority. The
    /// principal acts under the cluster's authority, never a node's (INV-AUZ-13).
    ///
    /// ```
    /// // the compiling twin of the refusal below: the bound input and the acceptance of the same request
    /// use nv_stx_kernel::authority::{
    ///     AcceptedDecision, AuthenticatedNamespaceAuthority, AuthorityRefusal, S3AuthorityInput,
    /// };
    /// fn authority(
    ///     input: &S3AuthorityInput,
    ///     accepted: &AcceptedDecision,
    /// ) -> Result<AuthenticatedNamespaceAuthority, AuthorityRefusal> {
    ///     AuthenticatedNamespaceAuthority::from_s3(input, accepted)
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// // SEAM-14 INV-AUZ-21: no authority without the kernel's acceptance of the request's decision
    /// use nv_stx_kernel::authority::{
    ///     AuthenticatedNamespaceAuthority, AuthorityRefusal, S3AuthorityInput,
    /// };
    /// fn authority(
    ///     input: &S3AuthorityInput,
    /// ) -> Result<AuthenticatedNamespaceAuthority, AuthorityRefusal> {
    ///     AuthenticatedNamespaceAuthority::from_s3(input)
    /// }
    /// ```
    ///
    /// # Errors
    /// The first failing check, in this order:
    /// 1. [`AuthorityRefusal::DecisionMismatch`] when `accepted` is for another principal or namespace than `input`:
    ///    an acceptance of another request never authorizes this one.
    /// 2. [`AuthorityRefusal::PrincipalFactsMissing`] when the principal's kind or home was not served: a
    ///    `PrincipalContext` needs both, and neither is ever defaulted, so no authority (and no request context)
    ///    exists.
    #[cfg(feature = "capabilities")]
    pub fn from_s3(
        input: &S3AuthorityInput,
        accepted: &AcceptedDecision,
    ) -> Result<Self, AuthorityRefusal> {
        // SEAM-14 INV-AUZ-21: the acceptance is of this request's decision: the same principal, in the same namespace
        if accepted.principal() != input.principal || *accepted.scope() != input.scope {
            return Err(AuthorityRefusal::DecisionMismatch);
        }
        // SEAM-02 INV-DM-09: the context's principal is authenticated fact; a missing kind or home is never a default
        let (Some(kind), Some(home)) = (input.kind, input.home) else {
            return Err(AuthorityRefusal::PrincipalFactsMissing);
        };
        Ok(Self {
            scope: input.scope,
            endpoint: Some(input.endpoint),
            principal: PrincipalContext {
                principal: input.principal,
                kind,
                home,
                credential: input.credential,
                authority: input.authority,
            },
            profile: input.profile,
            policy_generation: input.policy_generation,
            storage_format: input.storage_format,
            namespace_epoch: input.namespace_epoch,
            credential: Some((input.credential.id, input.credential.generation)),
        })
    }

    /// A test authority, built from parts no credential verified. Only tests can reach it: this crate's own, and those
    /// of the packages that SEAM-01 `layers.toml` `[mint.dev-only]` lets enable `test-doubles` on a
    /// `[dev-dependencies]` edge (nv-stx-storage, nv-stx-object-io). Every check of [`mint_request_context`] still
    /// applies to it.
    // SEAM-01 INV-WS-40: sealed to listed dev edges; INV-WS-15: never in an artifact
    #[cfg(any(test, feature = "test-doubles"))]
    #[allow(clippy::too_many_arguments)]
    pub fn for_test(
        scope: NamespaceScope,
        endpoint: Option<EndpointBinding>,
        principal: PrincipalContext,
        profile: NamespaceProfileRef,
        policy_generation: PolicyGeneration,
        storage_format: StorageFormatVersion,
        namespace_epoch: NamespaceEpoch,
    ) -> Self {
        Self {
            scope,
            endpoint,
            principal,
            profile,
            policy_generation,
            storage_format,
            namespace_epoch,
            credential: None,
        }
    }
}

/// The minting service instance and its admission.
#[derive(Clone, Copy, Debug)]
pub struct LocalService {
    /// This instance (node and role).
    pub issuer: ServiceInstanceRef,
    /// Its current admission.
    pub admission: AdmissionRef,
}

/// A bucket as the metadata store answered for it: its owning scope (from the ownership-checked record) together with
/// the request-time bucket context. The kernel checks the owner against the authority, because a bucket ID alone never
/// proves ownership (SEAM-02 INV-DM-03, INV-DM-18).
#[derive(Clone, Debug)]
pub struct OwnedBucket {
    /// The owning tenant, namespace and bucket, from the bucket record's ownership stamp.
    pub scope: BucketScope,
    /// The bucket context for this request.
    pub context: BucketContext,
}

/// What the request itself names. None of it can widen the authority: the namespace and the bucket owner are checked
/// against it.
#[derive(Clone, Debug)]
pub struct RequestParts {
    /// The request.
    pub request_id: RequestId,
    /// The namespace the request addresses; must be the authority's.
    pub target_scope: NamespaceScope,
    /// The operation.
    pub operation: OperationCode,
    /// The access class.
    pub access: AccessClass,
    /// The bucket, with its owner, as the metadata store returned it.
    pub bucket: Option<OwnedBucket>,
    /// The object, as named.
    pub object: Option<ObjectTarget>,
    /// The authorized range, when ranged.
    pub authorized_range: Option<ByteRange>,
    /// The writer fence, when the operation holds a writer lock.
    pub writer: Option<WriterFenceRef>,
    /// The pinned placement generation, if any.
    pub placement: Option<PlacementGeneration>,
    /// The request deadline.
    pub deadline: Deadline,
}

/// Mint the trusted request context (SEAM-02 §3.13; INV-DM-09).
///
/// # Errors
/// - `ScopeMismatch` (concealed, INV-DM-18) when the request addresses a namespace other than the authority's, the
///   bucket's owner is not the authority's namespace (or its ID disagrees with its context), the principal acts under
///   node authority, the admission belongs to another instance, or an object is named without a bucket.
/// - `StaleGeneration` when a writer fence was granted under another namespace epoch.
// SEAM-02 INV-DM-09: the context comes from authenticated namespace authority only; request parts only narrow
pub fn mint_request_context(
    auth: &AuthenticatedNamespaceAuthority,
    local: &LocalService,
    req: RequestParts,
) -> Result<Arc<RequestContext>, DomainError> {
    if req.target_scope != auth.scope {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: (S4.12b M3, owner nv-stx7's ruling L2) only `mint_scrub_context` mints the internal scrub
    // operation; `nv-stx-metadata`'s maintenance scope tells a scrub context apart by that operation alone
    // SEAM-14 INV-AUZ-13: (B5-18 M1, nv-stx7's conditions 2 and 3) likewise only `mint_audit_seal_context` mints the
    // internal audit-seal operation; a request never carries it
    // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's condition 1) nor the scrub-open operation, whose one minter is
    // `mint_scrub_open_context`
    // SEAM-14 INV-AUZ-13: (S4.3, nv-stx7's condition 3) nor the key-rewrap operation, whose one minter is
    // `mint_rewrap_context`
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C6) nor the export-read operation, whose one minter is
    // `mint_export_read_context`
    // SEAM-14 INV-AUZ-13: (S4.32 S6r part 2) nor the protection-repair operation, whose one minter is
    // `mint_repair_write_context`
    if req.operation == op::PARITY_SCRUB
        || req.operation == op::AUDIT_SEAL
        || req.operation == op::SCRUB_OPEN
        || req.operation == op::KEY_REWRAP
        || req.operation == op::EXPORT_READ
        || req.operation == op::PROTECTION_REPAIR
    {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: a node-maintenance (node authority) session never acts at tenant or namespace scope
    if matches!(auth.principal.authority, AuthorityScope::Node(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-02 INV-DM-18: a bucket is bound to the context only when its owner is the authority's namespace
    if req
        .bucket
        .as_ref()
        .is_some_and(|b| b.scope.ns != auth.scope || b.scope.bucket != b.context.bucket)
    {
        return Err(DomainError::ScopeMismatch);
    }
    if local.admission.service != local.issuer {
        return Err(DomainError::ScopeMismatch);
    }
    if req
        .writer
        .as_ref()
        .is_some_and(|w| w.namespace_epoch != auth.namespace_epoch)
    {
        return Err(DomainError::StaleGeneration);
    }
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id: req.request_id,
            issuer: local.issuer,
            scope: auth.scope,
            endpoint: auth.endpoint,
            profile: auth.profile,
            policy_generation: auth.policy_generation,
            storage_format: auth.storage_format,
            principal: auth.principal,
            operation: req.operation,
            access: req.access,
            bucket: req.bucket.map(|b| b.context),
            object: req.object,
            authorized_range: req.authorized_range,
            fencing: FencingRef {
                namespace_epoch: auth.namespace_epoch,
                writer: req.writer,
                placement: req.placement,
            },
            admission: local.admission,
            deadline: req.deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

// ---------------------------------------------------------------------------------------------------------------
// K-JOB: the context of an extension job's derived-output publication (WP-D2-05 slice 1; XO ruling, 9 November 2026).
// ---------------------------------------------------------------------------------------------------------------
//
// A derived output skips nv-stx-lb, so nothing authenticated it there: the job's authority is its grant alone, and
// none of the requester's is inherited. From the source event's kernel-minted context only the tenant, the namespace
// and its epoch carry over; the profile, policy generation, storage format and bucket context come from the caller's
// fresh read, and the principal is the extension job's own. SEAM-14 (nv-stx7, 9 November 2026): a PrincipalKind is the
// actor; the permission is the grant, a bed-config stand-in until InvocationGrant (PluginInvocation ∩ DestinationGrant).
//
// Revocation: the job principal's pseudo-credential is generation 1 forever and cannot be revoked as a credential. Its
// revocation point is the grant check the caller makes inside every publication attempt (never only at job start), so
// removing the grant or binding refuses the next attempt; a job context is built per publication and never cached
// beyond it.

/// The extension a job runs for, as the job principal is keyed (SEAM-02 `PrincipalKind::ExtensionJob`, interim). The
/// caller derives `principal` (it holds the hash; the kernel takes no crypto edge) as the first 16 bytes of
/// SHA-256("nvstx-ext-job-principal-v1" ‖ tenant ‖ namespace ‖ release digest ‖ provider uid u32be ‖ binding), every
/// field fixed-width, so the same release in two tenants is two principals; the kernel only builds the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionJobPrincipal {
    /// The job principal's ID, derived as above.
    pub principal: PrincipalId,
}

/// The namespace and bucket state a job context is built from, read fresh by the caller for this publication (never
/// taken from the requester's context).
#[derive(Clone, Debug)]
pub struct JobAuthorityRead {
    /// The namespace profile at the read.
    pub profile: NamespaceProfileRef,
    /// NsPolicy stripe 0's generation at the read.
    pub policy_generation: PolicyGeneration,
    /// The storage format version at the read.
    pub storage_format: StorageFormatVersion,
    /// The namespace epoch at the read; must equal the source event's.
    pub namespace_epoch: NamespaceEpoch,
    /// The output's bucket, with its owner, as the read answered it.
    pub bucket: OwnedBucket,
}

/// The context an extension job publishes its output under: the source event's tenant and namespace, the fresh read's
/// state, the output bucket, the job principal and a fresh `deadline`, operation `PutObject`, access `Write`.
///
/// # Errors
/// Nothing is minted when:
/// - `ScopeMismatch`: the output bucket's owner is not the source namespace (or its ID disagrees with its context),
///   the source principal acts under node authority, or this instance's admission is not its own;
/// - `StaleGeneration`: the namespace epoch moved since the source event (a revocation or rotation in between).
// SEAM-02 INV-DM-09: the job context comes from kernel authority (the source's minted scope and a fresh read) only
pub fn mint_job_context(
    local: &LocalService,
    source: &RequestContext,
    job: ExtensionJobPrincipal,
    fresh: JobAuthorityRead,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    mint_job_context_as(
        local,
        source,
        job,
        fresh,
        request_id,
        deadline,
        (op::PUT_OBJECT, AccessClass::Write, None),
    )
}

/// (S4.25 task 2; SEAM-16 §3.15 `MutationProposal::Delete`) The context an extension job's proposed version delete runs
/// under: as [`mint_job_context`] (the source event's tenant and namespace, the fresh read's state, the job's own
/// bucket, the job principal, a fresh `deadline`), operation `DeleteObject`, access `Delete`, and the object `key` with
/// the version `selector` the host resolved (`Null` or a version token; never `Current`, which names no version).
///
/// # Errors
/// As [`mint_job_context`]; `InvalidId` for a `Current` selector.
// SEAM-02 INV-DM-09: as mint_job_context, the context comes from kernel authority only
pub fn mint_job_delete_context(
    local: &LocalService,
    source: &RequestContext,
    job: ExtensionJobPrincipal,
    fresh: JobAuthorityRead,
    request_id: RequestId,
    deadline: Deadline,
    target: (ObjectKey, PublicVersionSelector),
) -> Result<Arc<RequestContext>, DomainError> {
    let (key, selector) = target;
    if selector == PublicVersionSelector::Current {
        return Err(DomainError::InvalidId);
    }
    mint_job_context_as(
        local,
        source,
        job,
        fresh,
        request_id,
        deadline,
        (
            op::DELETE_OBJECT,
            AccessClass::Delete,
            Some(ObjectTarget::Unresolved { key, selector }),
        ),
    )
}

fn mint_job_context_as(
    local: &LocalService,
    source: &RequestContext,
    job: ExtensionJobPrincipal,
    fresh: JobAuthorityRead,
    request_id: RequestId,
    deadline: Deadline,
    what: (OperationCode, AccessClass, Option<ObjectTarget>),
) -> Result<Arc<RequestContext>, DomainError> {
    let (operation, access, object) = what;
    let scope = *source.scope();
    // SEAM-02 INV-DM-18: the output bucket is bound only when its owner is the source namespace
    if fresh.bucket.scope.ns != scope || fresh.bucket.scope.bucket != fresh.bucket.context.bucket {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: never a node authority at namespace scope; the job acts under the source's cluster authority
    let authority = source.principal().authority;
    if matches!(authority, AuthorityScope::Node(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    if local.admission.service != local.issuer {
        return Err(DomainError::ScopeMismatch);
    }
    // a revocation or rotation between the source event and this publication refuses it
    if fresh.namespace_epoch != source.fencing().namespace_epoch {
        return Err(DomainError::StaleGeneration);
    }
    let generation = CredentialGeneration::new(1).ok_or(DomainError::InvalidId)?;
    let principal = PrincipalContext {
        principal: job.principal,
        kind: PrincipalKind::ExtensionJob,
        home: PrincipalHome::Tenant(scope.tenant),
        // an extension job holds no credential: the reference names the job principal itself, at generation 1
        credential: CredentialRef {
            id: CredentialId::from_bytes(*job.principal.as_bytes())?,
            generation,
        },
        authority,
    };
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: fresh.profile,
            policy_generation: fresh.policy_generation,
            storage_format: fresh.storage_format,
            principal,
            operation,
            access,
            bucket: Some(fresh.bucket.context),
            object,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: fresh.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

// ---------------------------------------------------------------------------------------------------------------
// K-AUTH: the authority of one SigV4-verified S3 request (SEAM-14 §3.8 credential binding; D36 P5-3d-3a).
// ---------------------------------------------------------------------------------------------------------------
//
// The kernel names no nv-stx-s3 or nv-stx-metadata type, so no new kernel edge is added (SEAM-01 §3.3). nv-stx-lb
// copies the SEAM-07 evidence, the SEAM-03 credential answer and the SEAM-03 namespace authority view into the plain
// facts below. Only `S3AuthorityInput::bind` turns them into an input, and `from_s3` turns only that into an authority.
// Types cannot prove that the evidence is the output of `verify` (SEAM-07's evidence type is constructible by anyone);
// the lb's tests drive a real `verify` for that.

/// Why S3 facts do not bind into an authority. Nothing is built. Each variant names the code nv-stx-lb renders; none
/// is new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorityRefusal {
    /// The evidence, the credential answer or the policy view names another namespace or endpoint than the endpoint
    /// binding, or the principal's home is another tenant. Rendered `AUZ_NAMESPACE_MISMATCH` (SEAM-07 INV-S3-03).
    NamespaceMismatch,
    /// The credential answer names another credential or principal than the evidence. Both come from the grant the
    /// signature was verified with, so this is an lb fault: rendered `ERR_INTERNAL` and logged at error level.
    CredentialMismatch,
    /// The credential answer's generation is not the evidence's: the credential changed between the two. Rendered
    /// `AUZ_POLICY_CHANGED` (retryable).
    CredentialGenerationMismatch,
    /// The namespace authority view is not one a baseline broker answers: a trust class other than trusted
    /// infrastructure, or storage format 0. SEAM-03's decode already refuses both, so this is a second fence:
    /// rendered `ERR_INTERNAL`.
    PolicyViewInvalid,
    /// `AuthenticatedNamespaceAuthority::from_s3` only: the principal's kind or home was not served (SEAM-03
    /// `CredentialAnswer` carries neither yet), so no authority and no request context is built. Rendered
    /// `DEP_NOT_READY` (503); never a default kind or home.
    PrincipalFactsMissing,
    /// `AuthenticatedNamespaceAuthority::from_s3` only: the accepted decision is for another principal or namespace
    /// than the bound input. The lb accepts the decision of the same request it bound, so this is an lb fault:
    /// rendered `ERR_INTERNAL` and logged at error level.
    DecisionMismatch,
}

/// What CP-021's SigV4 verification established, copied field for field from SEAM-07 `VerifiedRequestEvidence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3EvidenceFacts {
    /// The endpoint's tenant.
    pub tenant: TenantId,
    /// The endpoint's namespace.
    pub namespace: NamespaceId,
    /// The endpoint the request arrived on.
    pub endpoint: EndpointId,
    /// Its generation.
    pub endpoint_generation: EndpointGeneration,
    /// The credential the signature was verified with.
    pub credential: CredentialId,
    /// Its generation.
    pub credential_generation: CredentialGeneration,
    /// The credential's owner.
    pub principal: PrincipalId,
}

/// The C2 `LookupCredential` answer the signature was verified with (SEAM-03 `CredentialAnswer`), plus the owner's
/// kind and home, which a `PrincipalContext` needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialFacts {
    /// `CredentialAnswer.credential.id`.
    pub credential: CredentialId,
    /// `CredentialAnswer.credential.generation`.
    pub generation: CredentialGeneration,
    /// `CredentialAnswer.principal`.
    pub principal: PrincipalId,
    /// `CredentialAnswer.namespace_id`.
    pub namespace: NamespaceId,
    /// The owner's kind (SEAM-02 §3.6). SEAM-03 `CredentialAnswer` does not carry it yet; `None` when the caller has no
    /// served value, and then `AuthenticatedNamespaceAuthority::from_s3` refuses (never a default).
    pub principal_kind: Option<PrincipalKind>,
    /// The owner's home (SEAM-02 §3.6). A tenant home must be the endpoint's tenant (INV-DM-30); `None` as for the
    /// kind.
    pub principal_home: Option<PrincipalHome>,
}

/// The endpoint the request arrived on, as nv-stx-lb's endpoint directory binds it (SEAM-07 `EndpointBindingRef`). Its
/// scope is the namespace authority of every request it resolves (SEAM-07 INV-S3-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointFacts {
    /// The endpoint and its generation.
    pub binding: EndpointBinding,
    /// Its tenant and namespace.
    pub scope: NamespaceScope,
    /// The cluster that serves the endpoint (the lb's own). An S3 request acts under its authority, never a node's.
    pub cluster: ClusterId,
}

/// The parts of one `ReadPolicyState` answer that the authority takes. They come from the answer's namespace authority
/// view (SEAM-03 0.25 `NamespaceAuthorityView`) and from the request it answered. Only [`CheckedPolicyFacts::check`]
/// turns them into facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyViewParts {
    /// The namespace the read was made for.
    pub scope: NamespaceScope,
    /// The endpoint and generation the `ReadPolicyState` request named.
    pub endpoint: EndpointBinding,
    /// `profile_id`, `profile_version` and `trust_class`.
    pub profile: NamespaceProfileRef,
    /// `policy_generation`: NsPolicy stripe 0 at the read timestamp.
    pub policy_generation: PolicyGeneration,
    /// `storage_format_version`.
    pub storage_format: StorageFormatVersion,
    /// `namespace_epoch`.
    pub namespace_epoch: NamespaceEpoch,
}

/// A namespace authority view checked against the endpoint binding. [`CheckedPolicyFacts::check`] is the only
/// constructor, so an unchecked view cannot become one:
///
/// ```compile_fail
/// // SEAM-14 INV-AUZ-18: private fields; no struct literal outside the kernel
/// let _ = nv_stx_kernel::authority::CheckedPolicyFacts {
///     scope: unreachable!(),
///     endpoint: unreachable!(),
///     profile: unreachable!(),
///     policy_generation: unreachable!(),
///     storage_format: unreachable!(),
///     namespace_epoch: unreachable!(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedPolicyFacts {
    scope: NamespaceScope,
    endpoint: EndpointBinding,
    profile: NamespaceProfileRef,
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,
    namespace_epoch: NamespaceEpoch,
}

impl CheckedPolicyFacts {
    /// Checks a view against the endpoint the request arrived on.
    ///
    /// # Errors
    /// - [`AuthorityRefusal::NamespaceMismatch`]: the read was made for another namespace, or through another endpoint
    ///   or endpoint generation.
    /// - [`AuthorityRefusal::PolicyViewInvalid`]: the trust class is not trusted infrastructure, or the storage format
    ///   is 0.
    pub fn check(
        view: PolicyViewParts,
        endpoint: &EndpointFacts,
    ) -> Result<Self, AuthorityRefusal> {
        // SEAM-14 INV-AUZ-18: the view is the endpoint's namespace, read through that endpoint at its generation
        if view.scope != endpoint.scope || view.endpoint != endpoint.binding {
            return Err(AuthorityRefusal::NamespaceMismatch);
        }
        // SEAM-02 INV-DM-11: a baseline node serves only trusted-infrastructure namespaces
        if view.profile.trust_class != TrustClass::TrustedInfrastructure
            || view.storage_format.0 == 0
        {
            return Err(AuthorityRefusal::PolicyViewInvalid);
        }
        Ok(Self {
            scope: view.scope,
            endpoint: view.endpoint,
            profile: view.profile,
            policy_generation: view.policy_generation,
            storage_format: view.storage_format,
            namespace_epoch: view.namespace_epoch,
        })
    }

    /// The namespace the view was read for.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The namespace policy generation at the read timestamp.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
}

/// The cross-checked input of `AuthenticatedNamespaceAuthority::from_s3`. Only [`S3AuthorityInput::bind`] builds
/// one. It has private fields and implements neither `Default` nor `Clone`.
///
/// ```
/// // the compiling twin of the refusals below: the only way in is `bind` (the way out, `from_s3`, also takes the
/// // kernel's acceptance and exists only with the feature `capabilities`)
/// use nv_stx_kernel::authority::{
///     AuthorityRefusal, CheckedPolicyFacts, CredentialFacts, EndpointFacts, S3AuthorityInput,
///     S3EvidenceFacts,
/// };
/// fn input(
///     e: S3EvidenceFacts,
///     c: CredentialFacts,
///     p: CheckedPolicyFacts,
///     f: EndpointFacts,
/// ) -> Result<S3AuthorityInput, AuthorityRefusal> {
///     S3AuthorityInput::bind(e, c, p, f)
/// }
/// ```
///
/// ```compile_fail
/// // SEAM-14 INV-AUZ-18: private fields; no struct literal outside the kernel
/// let _ = nv_stx_kernel::authority::S3AuthorityInput {
///     scope: unreachable!(),
///     endpoint: unreachable!(),
///     principal: unreachable!(),
///     kind: unreachable!(),
///     home: unreachable!(),
///     credential: unreachable!(),
///     authority: unreachable!(),
///     profile: unreachable!(),
///     policy_generation: unreachable!(),
///     storage_format: unreachable!(),
///     namespace_epoch: unreachable!(),
/// };
/// ```
///
/// ```compile_fail
/// // SEAM-14 INV-AUZ-18: no default input
/// let _: nv_stx_kernel::authority::S3AuthorityInput = Default::default();
/// ```
///
/// ```compile_fail
/// // SEAM-14 INV-AUZ-18: no copy of a bound input
/// fn copy(
///     input: &nv_stx_kernel::authority::S3AuthorityInput,
/// ) -> nv_stx_kernel::authority::S3AuthorityInput {
///     input.clone()
/// }
/// ```
#[derive(Debug)]
#[cfg_attr(
    not(feature = "capabilities"),
    expect(
        dead_code,
        reason = "read only by `AuthenticatedNamespaceAuthority::from_s3`, which exists with the kernel feature \
                  `capabilities` (SEAM-01 `[kernel-features]`: nv-stx-lb); a build without it binds the input only"
    )
)]
pub struct S3AuthorityInput {
    scope: NamespaceScope,
    endpoint: EndpointBinding,
    principal: PrincipalId,
    /// The principal's kind and home as served; `None` is carried, never defaulted (`AuthenticatedNamespaceAuthority::from_s3`
    /// refuses it).
    kind: Option<PrincipalKind>,
    home: Option<PrincipalHome>,
    /// The credential the signature was verified with, at the generation verified.
    credential: CredentialRef,
    authority: AuthorityScope,
    profile: NamespaceProfileRef,
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,
    namespace_epoch: NamespaceEpoch,
}

impl S3AuthorityInput {
    /// Binds the three answers of one S3 request to the endpoint it arrived on (K-AUTH conditions 2-4).
    ///
    /// The checks run in this order, and the first failure is returned:
    /// 1. The namespace is the endpoint binding's. The evidence names that tenant, namespace, endpoint and endpoint
    ///    generation. The credential answer names that namespace. The checked policy view was read for that namespace
    ///    through that endpoint. A served tenant home is that tenant (a `System` home passes on any tenant's endpoint;
    ///    membership is binding check 4's, outside this function). An unserved kind or home binds (logged: the
    ///    process's first occurrence at warn, later ones at debug), and `AuthenticatedNamespaceAuthority::from_s3` then
    ///    refuses it.
    /// 2. The credential answer is the one the evidence was verified with: the same credential and principal, then the
    ///    same generation.
    /// 3. The policy view is a [`CheckedPolicyFacts`]. The type enforces this: an unchecked view cannot be passed.
    ///
    /// The principal acts under the cluster's authority (`endpoint.cluster`), never a node's.
    ///
    /// # Errors
    /// [`AuthorityRefusal::NamespaceMismatch`], [`AuthorityRefusal::CredentialMismatch`] or
    /// [`AuthorityRefusal::CredentialGenerationMismatch`].
    pub fn bind(
        evidence: S3EvidenceFacts,
        credential: CredentialFacts,
        policy: CheckedPolicyFacts,
        endpoint: EndpointFacts,
    ) -> Result<Self, AuthorityRefusal> {
        let scope = endpoint.scope;
        // SEAM-14 INV-AUZ-18: the namespace comes from the endpoint binding; the evidence must name it
        if evidence.tenant != scope.tenant
            || evidence.namespace != scope.namespace
            || evidence.endpoint != endpoint.binding.endpoint
            || evidence.endpoint_generation != endpoint.binding.generation
        {
            return Err(AuthorityRefusal::NamespaceMismatch);
        }
        // SEAM-14 INV-AUZ-18: the credential belongs to the endpoint's namespace
        if credential.namespace != scope.namespace {
            return Err(AuthorityRefusal::NamespaceMismatch);
        }
        // SEAM-14 INV-AUZ-18: the policy state was read for the endpoint's namespace, through that endpoint
        if policy.scope != scope || policy.endpoint != endpoint.binding {
            return Err(AuthorityRefusal::NamespaceMismatch);
        }
        // SEAM-02 INV-DM-30: a served tenant home is the endpoint's tenant; a System home is no tenant's
        if matches!(credential.principal_home, Some(PrincipalHome::Tenant(t)) if t != scope.tenant)
        {
            return Err(AuthorityRefusal::NamespaceMismatch);
        }
        // SEAM-14 INV-AUZ-18: the credential answer is the one the evidence was verified with
        if credential.credential != evidence.credential
            || credential.principal != evidence.principal
        {
            return Err(AuthorityRefusal::CredentialMismatch);
        }
        if credential.generation != evidence.credential_generation {
            return Err(AuthorityRefusal::CredentialGenerationMismatch);
        }
        if credential.principal_kind.is_none() || credential.principal_home.is_none() {
            // SEAM-02 INV-DM-09: an unserved kind or home is carried as unserved, never defaulted; from_s3 refuses it.
            // Until SEAM-03 serves them every request lands here, so only the process's first one warns (SEAM-18)
            if first_unserved_principal_facts() {
                tracing::warn!(
                    principal = %evidence.principal,
                    namespace = %scope.namespace,
                    "principal kind/home not served; no request context can be minted (later occurrences at debug)"
                );
            } else {
                tracing::debug!(
                    principal = %evidence.principal,
                    namespace = %scope.namespace,
                    "principal kind/home not served; no request context can be minted"
                );
            }
        }
        Ok(Self {
            scope,
            endpoint: endpoint.binding,
            principal: evidence.principal,
            kind: credential.principal_kind,
            home: credential.principal_home,
            credential: CredentialRef {
                id: evidence.credential,
                generation: evidence.credential_generation,
            },
            // SEAM-14 INV-AUZ-13: an S3 request acts under the cluster's authority, never a node's
            authority: AuthorityScope::Cluster(endpoint.cluster),
            profile: policy.profile,
            policy_generation: policy.policy_generation,
            storage_format: policy.storage_format,
            namespace_epoch: policy.namespace_epoch,
        })
    }

    /// The bound namespace.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The bound principal (the evidence's).
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The credential the signature was verified with, at the generation verified.
    pub fn credential(&self) -> CredentialRef {
        self.credential
    }

    /// The namespace policy generation of the checked view.
    pub fn policy_generation(&self) -> PolicyGeneration {
        self.policy_generation
    }
}

/// Whether [`S3AuthorityInput::bind`] has already logged unserved principal facts in this process.
static UNSERVED_PRINCIPAL_FACTS_LOGGED: AtomicBool = AtomicBool::new(false);

/// True for the process's first unserved-principal-facts occurrence only: that one is logged at warn, every later one
/// at debug, so the interim (every request unserved until SEAM-03 serves the facts) logs one warning, not one per
/// request, and the fact is still never silent (nv-stx7's condition).
fn first_unserved_principal_facts() -> bool {
    !UNSERVED_PRINCIPAL_FACTS_LOGGED.swap(true, Ordering::Relaxed)
}

/// Kernel acceptance of an authorization decision (SEAM-14 §3.11; D36 P5-3d-3a G1), behind the feature
/// `capabilities` like every other nv-stx-auth use in the kernel; (S4.18 B3a) the owner-read acceptance and the
/// accepted type itself also behind `backup-read-mint` (nv-stx-storage's), which links nv-stx-auth without its
/// `mint` half.
#[cfg(any(feature = "capabilities", feature = "backup-read-mint"))]
mod accept;
#[cfg(feature = "capabilities")]
pub use accept::accept_decision;
#[cfg(feature = "backup-read-mint")]
pub use accept::accept_owner_read_decision;
#[cfg(any(feature = "capabilities", feature = "backup-read-mint"))]
pub use accept::{AcceptRefusal, AcceptedDecision};

/// (S4.18 B3a) The backup read mint: the context storage's `repository.get` (0x0102) handler reads one repository
/// object under (kernel feature `backup-read-mint`, nv-stx-storage's `dev-gate` alone).
#[cfg(feature = "backup-read-mint")]
mod backup_read;
#[cfg(feature = "backup-read-mint")]
pub use backup_read::{
    ACTION_GET_OBJECT, ACTION_GET_OBJECT_VERSION, BackupReadTarget, ExportReadTarget,
    backup_export_root, backup_repository_root, mint_backup_read_context, mint_import_read_context,
};

/// (S3.9 slice 5b B2) The requested job's source-context mint: the read-only context a `job.requested` job's source is
/// read under (kernel feature `job-source-mint`, nv-stx-storage's `dev-gate` alone).
#[cfg(feature = "job-source-mint")]
mod job_source;
#[cfg(feature = "job-source-mint")]
pub use job_source::{
    JobMintError, JobMintRefusal, RequestedBinding, RequestedGrantRow, RequestedJobFacts,
    RequestedJobRow, RequestedPrincipalRow, RequestedSessionRow, RequestedSource,
    mint_requested_job_source_context,
};

/// (S4.18 T2-1c-1) The backup write mint: the context storage's recovery host method 0x0219 publishes one repository
/// object under, for one live checkpoint ticket (a sibling of [`mint_job_context`]).
mod backup_write;
pub use backup_write::{BackupTicketAuthority, mint_backup_write_context};

#[cfg(test)]
mod s3_input_tests;

// ---------------------------------------------------------------------------------------------------------------
// Re-validation of a received ContextClaim (SEAM-02 §3.13 `ContextAuthority::revalidate`; D36 D9-0).
// ---------------------------------------------------------------------------------------------------------------

/// The authenticated peer of an `nvrpc/1` session (SEAM-08 §3.8 row 1): its instance and the namespaces it is
/// authorized to act in. It has no public constructor: the session-verification path (HELLO over mTLS or a checked
/// local socket, SEAM-13) builds it, and until that exists only tests can, through the sealed `test-doubles` feature
/// (SEAM-01 0.49 `DEV_ONLY_CONSTRUCTORS` row).
///
/// The namespaces are namespace IDs, as the peer's SEAM-13 service decision carries them (key 36
/// `ServiceScope.namespaces`): the decision names no tenant. The tenant is proven by the receiver's live authority,
/// which answers a namespace only under the scope that owns it ([`LiveAuthority::namespace`]), so an authorized
/// namespace ID named under another tenant is refused in [`revalidate`] (D36 D9-1 plan §2.2).
#[derive(Clone, Debug)]
pub struct AuthenticatedPeer {
    instance: ServiceInstanceRef,
    namespaces: BTreeSet<NamespaceId>,
}

impl AuthenticatedPeer {
    /// The peer instance.
    pub fn instance(&self) -> ServiceInstanceRef {
        self.instance
    }

    /// Whether the peer is authorized to act in `namespace` (SEAM-08 §3.8 row 1). Read before anything about the
    /// namespace is: the receiver answers a namespace outside this set with the concealed refusal, never its state.
    // SEAM-08 INV-RPC-01: the envelope namespace must be one the session peer is authorized for
    pub fn authorizes(&self, namespace: &NamespaceId) -> bool {
        self.namespaces.contains(namespace)
    }

    /// The peer of a session whose HELLO verified it: `instance` and `namespaces` come from the peer's verified SEAM-13
    /// service decision (key 36 `ServiceScope.namespaces`, a `pool` scope expanded by the receiver's own registration
    /// source), never from a HELLO field or a request. Only a session-verification path calls it (D9-4 pilot: the
    /// storage acceptor after `verify_lb`).
    // SEAM-08 INV-RPC-01: the authorized set is the verified decision's, so row 1 refuses every other namespace
    pub fn from_verified_session(
        instance: ServiceInstanceRef,
        namespaces: impl IntoIterator<Item = NamespaceId>,
    ) -> Self {
        Self {
            instance,
            namespaces: namespaces.into_iter().collect(),
        }
    }

    /// A test peer no session verified. Only tests can reach it (the same seal as
    /// [`AuthenticatedNamespaceAuthority::for_test`]); every check of [`revalidate`] still applies to it. It keeps the
    /// namespace ID of each scope, as a verified session would (the decision carries IDs only).
    // SEAM-01 INV-WS-40: sealed to listed dev edges; INV-WS-15: never in an artifact
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test(instance: ServiceInstanceRef, namespaces: BTreeSet<NamespaceScope>) -> Self {
        Self {
            instance,
            namespaces: namespaces.into_iter().map(|s| s.namespace).collect(),
        }
    }
}

/// The namespace values a claim is re-checked against (SEAM-02 §3.13 (b)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveNamespace {
    /// The namespace's current security profile.
    pub profile: NamespaceProfileRef,
    /// Its current policy generation.
    pub policy_generation: PolicyGeneration,
    /// Its storage format version.
    pub storage_format: StorageFormatVersion,
    /// Its current namespace epoch.
    pub namespace_epoch: NamespaceEpoch,
}

/// The receiver's current authority (SEAM-02 §3.13 (a), (b)). nv-stx-storage implements it over CP-019 reads.
/// Every getter answers `None` for anything the asked scope does not own, so an answer never crosses namespaces.
pub trait LiveAuthority {
    /// The current admission of a service instance, if it holds one.
    fn admission(&self, service: &ServiceInstanceRef) -> Option<AdmissionRef>;
    /// The current values of a namespace, if it exists and is active.
    fn namespace(&self, scope: &NamespaceScope) -> Option<LiveNamespace>;
    /// The current generation of an endpoint of that namespace.
    fn endpoint(&self, scope: &NamespaceScope, endpoint: EndpointId) -> Option<EndpointGeneration>;
    /// The current bucket context of a bucket that namespace owns (never another namespace's bucket).
    fn bucket(&self, scope: &NamespaceScope, bucket: BucketId) -> Option<BucketContext>;
    /// (B5-18 M1) Whether this node serves `scope` now (holds an allocation of it on an open pool). Only
    /// `mint_audit_seal_context` (feature `audit-seal-mint`) asks. `false` unless the view says so, so a view that does not know refuses the mint
    /// (fail closed).
    fn serves(&self, scope: &NamespaceScope) -> bool {
        let _ = scope;
        false
    }
}

/// Re-validate a received [`ContextClaim`] and mint a fresh local context (SEAM-02 §3.13; D36 D9-0). A claim is never
/// converted into a context: its issuer must be the authenticated peer and currently admitted, its scope must be one
/// the peer is authorized for, and every generation and the epoch must equal the receiver's current authority. Only
/// then is a context minted, with this service as issuer and the deadline from the SEAM-08 envelope budget, never from
/// the claim.
///
/// # Errors
/// - `ScopeMismatch` (concealed, INV-DM-18): the peer is not the issuer, the admission names another instance, the
///   issuer role is not `Lb` or `Storage`, the issuer holds no admission, the scope is not the peer's, the namespace,
///   endpoint or bucket is unknown to the scope, the principal acts under node authority or has another tenant as
///   home.
/// - `StaleGeneration`: the admission, profile, policy generation, storage format, namespace epoch, writer-fence epoch,
///   endpoint generation or bucket context differs from current authority.
/// - `UnsupportedSchema`: a resolved object target (the receiver resolves for itself; peer-hop resolved claims arrive
///   with D9-4).
/// - `MalformedEncoding`: an extension entry (decode already refuses it).
// SEAM-02 INV-DM-09: a received claim is re-validated against authenticated authority, never converted
pub fn revalidate(
    claim: &ContextClaim,
    peer: &AuthenticatedPeer,
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // (a) the issuer is the authenticated peer, admitted now
    if peer.instance != claim.issuer || claim.admission.service != claim.issuer {
        return Err(DomainError::ScopeMismatch);
    }
    if !matches!(claim.issuer.role, ServiceRole::Lb | ServiceRole::Storage) {
        return Err(DomainError::ScopeMismatch);
    }
    match live.admission(&claim.issuer) {
        None => return Err(DomainError::ScopeMismatch),
        Some(a) if a != claim.admission => return Err(DomainError::StaleGeneration),
        Some(_) => {}
    }
    // SEAM-08 INV-RPC-01: the scope is one the peer is authorized for, checked before anything about the scope is read.
    // The peer holds namespace IDs (its decision names no tenant); the tenant is proven below, because `live`
    // answers a namespace only under the scope that owns it (SEAM-02 INV-DM-18)
    if !peer.authorizes(&claim.scope.namespace) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: a node-authority principal never acts at namespace scope
    if matches!(claim.principal.authority, AuthorityScope::Node(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-13: (S4.12b M3, owner nv-stx7's ruling L2) the internal scrub operation is minted only by
    // `mint_scrub_context`, on the node that scrubs; it never crosses a hop, so a claim naming it is refused
    // SEAM-14 INV-AUZ-13: (B5-18 M1, nv-stx7's condition 2) the internal audit-seal operation likewise never crosses a
    // hop: it is minted on the node that seals, for one sealer pass
    // SEAM-14 INV-AUZ-13: (S4.12b part (b), nv-stx7's condition 1) likewise the scrub-open operation: minted only by
    // `mint_scrub_open_context` on the node that scrubs, so a claim naming it is refused
    // SEAM-14 INV-AUZ-13: (S4.3, nv-stx7's condition 3) likewise the key-rewrap operation, minted only by
    // `mint_rewrap_context` on the node that runs the step
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C6) likewise the export-read operation, minted only by
    // `mint_export_read_context` on the node that runs the export
    // SEAM-14 INV-AUZ-13: (S4.32 S6r part 2) likewise the protection-repair operation, minted only by
    // `mint_repair_write_context` on the node that runs the pass
    if claim.operation == op::PARITY_SCRUB
        || claim.operation == op::AUDIT_SEAL
        || claim.operation == op::SCRUB_OPEN
        || claim.operation == op::KEY_REWRAP
        || claim.operation == op::EXPORT_READ
        || claim.operation == op::PROTECTION_REPAIR
    {
        return Err(DomainError::ScopeMismatch);
    }
    // WP-D2-05 slice 1 (SEAM-14, nv-stx7): an extension job's principal is minted only by [`mint_job_context`], on the
    // node that publishes its output; it never crosses a hop, so a claim naming one is refused
    // (S4.18 T2-1c) so is a backup writer's, minted only by `mint_backup_write_context` (no code decodes to it)
    if matches!(
        claim.principal.kind,
        PrincipalKind::ExtensionJob | PrincipalKind::BackupWriter
    ) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-02 INV-DM-30: a tenant principal's home is the claim's own tenant
    if matches!(claim.principal.home, PrincipalHome::Tenant(t) if t != claim.scope.tenant) {
        return Err(DomainError::ScopeMismatch);
    }
    // (b) every re-checked value equals current authority
    let ns = live
        .namespace(&claim.scope)
        .ok_or(DomainError::ScopeMismatch)?;
    let current = LiveNamespace {
        profile: claim.profile,
        policy_generation: claim.policy_generation,
        storage_format: claim.storage_format,
        namespace_epoch: claim.fencing.namespace_epoch,
    };
    if ns != current {
        return Err(DomainError::StaleGeneration);
    }
    if claim
        .fencing
        .writer
        .as_ref()
        .is_some_and(|w| w.namespace_epoch != ns.namespace_epoch)
    {
        return Err(DomainError::StaleGeneration);
    }
    if let Some(e) = &claim.endpoint {
        match live.endpoint(&claim.scope, e.endpoint) {
            None => return Err(DomainError::ScopeMismatch),
            Some(g) if g != e.generation => return Err(DomainError::StaleGeneration),
            Some(_) => {}
        }
    }
    if let Some(b) = &claim.bucket {
        match live.bucket(&claim.scope, b.bucket) {
            None => return Err(DomainError::ScopeMismatch),
            Some(current) if &current != b => return Err(DomainError::StaleGeneration),
            Some(_) => {}
        }
    }
    // (c) no extension entry is carried (decode refuses one; checked again here)
    if !claim.extensions.is_empty() {
        return Err(DomainError::MalformedEncoding);
    }
    // the receiver resolves for itself: a resolution is never taken from bytes
    let object = match &claim.object {
        None => None,
        Some(ObjectTargetClaim::Unresolved { key, selector }) => Some(ObjectTarget::Unresolved {
            key: key.clone(),
            selector: *selector,
        }),
        Some(ObjectTargetClaim::Resolved { .. }) => return Err(DomainError::UnsupportedSchema),
    };
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id: claim.request_id,
            issuer: local.issuer,
            scope: claim.scope,
            endpoint: claim.endpoint,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal: claim.principal,
            operation: claim.operation,
            access: claim.access,
            bucket: claim.bucket.clone(),
            object,
            authorized_range: claim.authorized_range,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: claim.fencing.writer,
                placement: claim.fencing.placement,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// Option (A) (kernel feature `recovery-mint`, enabled only by nv-stx-storage's data path `bed-config-source`;
/// `PLANS/architecture/proposals/small-put-parity-replay.md` §4): the context a crash replay publishes an
/// acknowledged PUT under, minted with no request. Like [`revalidate`], every authority value comes from the live
/// view, never from the caller: the profile, policy generation, storage format and namespace epoch from the
/// namespace, the bucket context from the bucket, which must be the namespace's own. The principal is the PUT's,
/// recorded beside the object; the same principal rules as a claim apply. The operation is `PutObject`, with no
/// endpoint, range, writer fence or placement pin.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance admitted now, the namespace is not active,
///   the bucket is not the namespace's, the principal acts under node authority or has another tenant as home.
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: a recovery context takes its authority from the live view only; the caller names, never grants
#[cfg(feature = "recovery-mint")]
#[allow(clippy::too_many_arguments)]
pub fn mint_recovery_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    bucket: BucketId,
    key: nv_stx_types::name::ObjectKey,
    principal: PrincipalContext,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    if local.admission.service != local.issuer || local.issuer.role != ServiceRole::Storage {
        return Err(DomainError::ScopeMismatch);
    }
    match live.admission(&local.issuer) {
        None => return Err(DomainError::ScopeMismatch),
        Some(a) if a != local.admission => return Err(DomainError::StaleGeneration),
        Some(_) => {}
    }
    // SEAM-14 INV-AUZ-13: a node-authority principal never acts at namespace scope
    if matches!(principal.authority, AuthorityScope::Node(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-02 INV-DM-30: a tenant principal's home is the scope's own tenant
    if matches!(principal.home, PrincipalHome::Tenant(t) if t != scope.tenant) {
        return Err(DomainError::ScopeMismatch);
    }
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    // SEAM-02 INV-DM-18: the live view answers only a bucket this namespace owns
    let bucket = live
        .bucket(&scope, bucket)
        .ok_or(DomainError::ScopeMismatch)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::PUT_OBJECT,
            access: AccessClass::Write,
            bucket: Some(bucket),
            object: Some(ObjectTarget::Unresolved {
                key,
                selector: nv_stx_types::version::PublicVersionSelector::Current,
            }),
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// S4.12b M3 (XO ruling option A; SEAM-14 owner nv-stx7's ruling of 16 November 2026; kernel feature `recovery-mint`,
/// enabled only by nv-stx-storage's data path): the context the storage reclaimer scrubs one namespace's erasure-coded
/// parity under when no request has handed it one (an archival namespace, a GET-only one after a restart). Like
/// [`mint_recovery_context`], every value comes from the live view or this instance's own admission, never from the
/// caller, who names only the namespace and `cluster`, this instance's own admitted cluster. The principal is this
/// storage instance's admitted identity (its admission's ID and generation), kind `ServiceIdentity`, authority the
/// cluster's (never a node's, INV-AUZ-13), homed in the scope's tenant; the operation is the internal
/// [`op::PARITY_SCRUB`], access `Read`, with no bucket, endpoint, object, range, writer fence or placement pin. It is a
/// kernel-internal context: it never stands in for a tenant principal (no authorization, bucket policy or folder ACL
/// decision is taken on it), and its reads never leave storage (parity verify and rewrite only).
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view or not `Active` (the view keys by tenant and namespace
///   and answers only an active one).
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: a scrub context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "recovery-mint")]
pub fn mint_scrub_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    let (ns, principal) = scrub_authority(live, local, scope, cluster)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::PARITY_SCRUB,
            access: AccessClass::Read,
            bucket: None,
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// The checks and principal both scrub mints share ([`mint_scrub_context`], [`mint_scrub_open_context`]): `local` is a
/// storage instance whose admission names it, admitted now at that admission; the namespace is `Active` in the live
/// view; and the principal is this instance's own admitted identity, kind `ServiceIdentity`, under `cluster`'s
/// authority (never a node's), homed in the scope's tenant.
#[cfg(any(
    feature = "recovery-mint",
    feature = "scrub-open-mint",
    feature = "export-read-mint",
    feature = "replica-write-mint"
))]
fn scrub_authority(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
) -> Result<(LiveNamespace, PrincipalContext), DomainError> {
    if local.admission.service != local.issuer || local.issuer.role != ServiceRole::Storage {
        return Err(DomainError::ScopeMismatch);
    }
    match live.admission(&local.issuer) {
        None => return Err(DomainError::ScopeMismatch),
        Some(a) if a != local.admission => return Err(DomainError::StaleGeneration),
        Some(_) => {}
    }
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    // SEAM-02 INV-DM-09: (SEAM-14 owner nv-stx7's condition 1) the principal is this instance's own admitted identity, never a record's or a
    // request's
    let identity = *local.admission.admission.as_bytes();
    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes(identity)?,
        kind: PrincipalKind::ServiceIdentity,
        home: PrincipalHome::Tenant(scope.tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes(identity)?,
            generation: CredentialGeneration::new(local.admission.generation.get())
                .ok_or(DomainError::InvalidId)?,
        },
        authority: AuthorityScope::Cluster(cluster),
    };
    Ok((ns, principal))
}

/// (S4.12b part (b)) The longest deadline a scrub-open context may carry: one stripe's open, never a pass's.
#[cfg(feature = "scrub-open-mint")]
pub const SCRUB_OPEN_MAX_DEADLINE: core::time::Duration = core::time::Duration::from_secs(60);

/// S4.12b part (b) (XO MAJOR, durability; SEAM-14/SEAM-15 owner nv-stx7's yes of 17 November 2026, conditions 1-3;
/// kernel feature `scrub-open-mint`, enabled only by nv-stx-storage's data path): the context the storage parity scrub
/// opens ONE sealed member of a stripe of `bucket` under, to verify its rebuilt ciphertext before it offers it for
/// repair. Its only minter (condition 1): `mint_request_context` and `revalidate` refuse [`op::SCRUB_OPEN`]. Every
/// value comes from the live view or this instance's own admission, exactly as for [`mint_scrub_context`] (admitted
/// storage, live admission, `StaleGeneration`, an `Active` namespace, this instance's own identity under the cluster's
/// authority, INV-AUZ-13), plus the bucket context the live view answers for a bucket this namespace owns (never
/// another's, INV-DM-18). The operation is [`op::SCRUB_OPEN`], access `Read`, no endpoint, object, range, writer fence
/// or placement pin. The caller draws a fresh `request_id` per stripe, and `deadline` is bounded by
/// [`SCRUB_OPEN_MAX_DEADLINE`]. It is a kernel-internal context: no authorization, bucket policy or folder ACL decision
/// is taken on it, it opens only the read-only `ParityScrub` metadata purpose, and the plaintext an open under it
/// produces never leaves the scrub's private buffer.
///
/// # Errors
/// - `ScopeMismatch` (concealed): as [`mint_scrub_context`]; a bucket the namespace does not own or the live view does
///   not know; a deadline already passed or further than [`SCRUB_OPEN_MAX_DEADLINE`].
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: a scrub-open context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "scrub-open-mint")]
pub fn mint_scrub_open_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    bucket: BucketId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // SEAM-14 INV-AUZ-13: (nv-stx7's condition 3) a bounded deadline per stripe, never a standing context
    match deadline.remaining(std::time::Instant::now()) {
        Some(left) if left <= SCRUB_OPEN_MAX_DEADLINE => {}
        _ => return Err(DomainError::ScopeMismatch),
    }
    let (ns, principal) = scrub_authority(live, local, scope, cluster)?;
    // SEAM-02 INV-DM-18: (nv-stx7's condition 3) the live view answers only a bucket this namespace owns
    let bucket = live
        .bucket(&scope, bucket)
        .ok_or(DomainError::ScopeMismatch)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::SCRUB_OPEN,
            access: AccessClass::Read,
            bucket: Some(bucket),
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// (S4.18 T5-1b) The longest deadline an export-read context may carry: one object's read, never an export's.
#[cfg(feature = "export-read-mint")]
pub const EXPORT_READ_MAX_DEADLINE: core::time::Duration = core::time::Duration::from_secs(30);

/// S4.18 T5-1b (SEAM-14 owner nv-stx7's OK of 21 November 2026, C1-C7; SEAM-03 owner nv-stx's OK, C1-C6; kernel feature
/// `export-read-mint`, enabled only by nv-stx-storage's data path and called only from its export product,
/// `src/recovery_methods/export/product.rs`): the context a held namespace export reads ONE current object version of
/// `bucket` under, through the object-io GET engine. Its only minter (C6): `mint_request_context` and `revalidate`
/// refuse [`op::EXPORT_READ`]. Every value comes from the live view or this instance's own admission, exactly as for
/// [`mint_scrub_open_context`] (admitted storage at its live admission, `StaleGeneration`, an `Active` namespace, this
/// instance's own identity, kind `ServiceIdentity`, under the cluster's authority, INV-AUZ-13), plus the bucket context
/// the live view answers for a bucket this namespace owns (never another's, INV-DM-18, C5). The operation is
/// [`op::EXPORT_READ`], access `Read` (C3), with no endpoint, object, range, writer fence or placement pin. The caller
/// draws a fresh `request_id` per object, and `deadline` is bounded by [`EXPORT_READ_MAX_DEADLINE`] (C5). It is a
/// kernel-internal context: no authorization, bucket policy, grant or capability decision is taken on it (C3); it opens
/// only the read-only `ObjectIo` metadata scope, every object-io write, delete and publication path refuses it, and
/// CP-011's opener refuses it before any key call (C1: an encrypted record is never opened under it).
///
/// # Errors
/// - `ScopeMismatch` (concealed): as [`mint_scrub_open_context`]; a bucket the namespace does not own or the live view
///   does not know; a deadline already passed or further than [`EXPORT_READ_MAX_DEADLINE`].
/// - `StaleGeneration`: this instance's admission is not the live one.
///
/// Each refusal is logged (C7: `tracing::warn!` with the namespace and `request_id`, never a key).
// SEAM-02 INV-DM-09: an export-read context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "export-read-mint")]
pub fn mint_export_read_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    bucket: BucketId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    let minted = export_read_context(live, local, scope, cluster, bucket, request_id, deadline);
    if let Err(e) = &minted {
        // SEAM-14 INV-AUZ-13: (nv-stx7's C7) every refused mint is audited by namespace and request, never by key
        tracing::warn!(
            namespace = ?scope.namespace,
            request_id = ?request_id,
            error = ?e,
            "kernel: export-read context refused"
        );
    }
    minted
}

#[cfg(feature = "export-read-mint")]
fn export_read_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    bucket: BucketId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // SEAM-14 INV-AUZ-13: (nv-stx7's C5) a bounded deadline per object, never a standing context, and never one passed
    match deadline.remaining(std::time::Instant::now()) {
        Some(left) if left <= EXPORT_READ_MAX_DEADLINE => {}
        _ => return Err(DomainError::ScopeMismatch),
    }
    let (ns, principal) = scrub_authority(live, local, scope, cluster)?;
    // SEAM-02 INV-DM-18: (nv-stx7's C5) the live view answers only a bucket this namespace owns
    let bucket = live
        .bucket(&scope, bucket)
        .ok_or(DomainError::ScopeMismatch)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::EXPORT_READ,
            access: AccessClass::Read,
            bucket: Some(bucket),
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// (S4.3 slices (a)+(b)) The longest deadline a rewrap context may carry: one object version's rewrap, never a step's.
#[cfg(feature = "retire-census-mint")]
pub const REWRAP_MAX_DEADLINE: core::time::Duration = core::time::Duration::from_secs(60);

/// S4.3 slices (a)+(b) (SEAM-14 owner nv-stx7's condition 3; kernel feature `retire-census-mint`, the S4.3 key-retirement
/// mints, enabled only by nv-stx-storage's `provider-cp-011`): the context one key-rewrap step rewraps ONE object version
/// of `bucket` under, minted per version and never cached. Its only minter: `mint_request_context` and `revalidate`
/// refuse [`op::KEY_REWRAP`]. Every authority value comes from the live view or this instance's own admission, as for
/// [`mint_recovery_context`]: an admitted storage instance at its live admission, an `Active` namespace, and the bucket
/// context the live view answers for a bucket this namespace owns (never another's, INV-DM-18). The principal is the
/// step's caller, which the agent verified and CP-019's owner check admitted in the step's admit transaction; it must
/// act under cluster authority (never a node's, INV-AUZ-13) and be homed in the scope's tenant. The operation is
/// [`op::KEY_REWRAP`], access `Write` (it writes SupersedingEnvelope `0x26` rows, never a record), with no endpoint,
/// object, range, writer fence or placement pin, and `deadline` is bounded by [`REWRAP_MAX_DEADLINE`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): not an admitted storage instance; the namespace unknown to the live view or not
///   `Active`; a bucket the namespace does not own or the live view does not know; a principal under node authority,
///   homed in another tenant or in the system; a deadline already passed or further than [`REWRAP_MAX_DEADLINE`].
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: a rewrap context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "retire-census-mint")]
pub fn mint_rewrap_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    bucket: BucketId,
    principal: PrincipalContext,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // SEAM-14 INV-AUZ-13: a bounded deadline per version, never a standing context
    match deadline.remaining(std::time::Instant::now()) {
        Some(left) if left <= REWRAP_MAX_DEADLINE => {}
        _ => return Err(DomainError::ScopeMismatch),
    }
    storage_admitted_now(live, local)?;
    // SEAM-14 INV-AUZ-13: the caller acts under the cluster's authority, never a node's
    if !matches!(principal.authority, AuthorityScope::Cluster(_)) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-02 INV-DM-30: the caller is homed in the scope's own tenant (a system principal never rewraps a tenant's key)
    if !matches!(principal.home, PrincipalHome::Tenant(t) if t == scope.tenant) {
        return Err(DomainError::ScopeMismatch);
    }
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    // SEAM-02 INV-DM-18: the live view answers only a bucket this namespace owns
    let bucket = live
        .bucket(&scope, bucket)
        .ok_or(DomainError::ScopeMismatch)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::KEY_REWRAP,
            access: AccessClass::Write,
            bucket: Some(bucket),
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// (S4.32 S6r part 2) The longest deadline a repair write context may carry: one re-protect unit's stage and its CAS
/// transaction, never a pass's.
#[cfg(feature = "replica-write-mint")]
pub const REPAIR_WRITE_MAX_DEADLINE: core::time::Duration = core::time::Duration::from_secs(60);

/// S4.32 S6r part 2 (SEAM-14 owner nv-stx7's ruling of 23 November 2026, the narrow background write context; kernel
/// feature `replica-write-mint`, the coordinator's ReplicaWrite issuer's, granted to nv-stx-storage alone): the context a
/// protection re-protect pass stages one more copy of ONE RecordDirectory row's records on a peer under, and commits
/// that row's add-placement CAS under (`MetadataScope::for_maintenance`, which opens `GcPlanning` for it), with no PUT
/// session. Shaped as [`mint_scrub_context`]: every value comes from the live view or this instance's own admission,
/// never from the caller, who names only the namespace and `cluster`, this instance's own admitted cluster. The
/// principal is this storage instance's admitted identity, kind `ServiceIdentity`, under the cluster's authority (never
/// a node's, INV-AUZ-13), homed in the scope's tenant; the operation is the internal [`op::PROTECTION_REPAIR`] (none of
/// `PARITY_SCRUB`, `SCRUB_OPEN`, `AUDIT_SEAL`), access `Write` (the class `issue_replica_write`'s R1 needs), with no
/// bucket, endpoint, object, range, writer fence or placement pin, and `deadline` bounded by
/// [`REPAIR_WRITE_MAX_DEADLINE`]. The context binds the namespace; the record IDs and the target node are bound by the
/// `ReplicaWrite` token `issue_replica_write` mints from it, which the target verifies against its own facts (another
/// namespace's envelope or another node is refused there). A kernel-internal context: no authorization, bucket-policy or
/// ACL decision is taken on it and it never stands in for a tenant principal. The caller mints one per unit and never
/// holds it past that unit.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, the namespace is unknown to the live view or not `Active`, or the deadline has passed or is further
///   than [`REPAIR_WRITE_MAX_DEADLINE`].
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: a repair context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "replica-write-mint")]
pub fn mint_repair_write_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // SEAM-14 INV-AUZ-13: a bounded deadline per unit, never a standing context
    match deadline.remaining(std::time::Instant::now()) {
        Some(left) if !left.is_zero() && left <= REPAIR_WRITE_MAX_DEADLINE => {}
        _ => return Err(DomainError::ScopeMismatch),
    }
    let (ns, principal) = scrub_authority(live, local, scope, cluster)?;
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::PROTECTION_REPAIR,
            access: AccessClass::Write,
            bucket: None,
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// B5-18 M1 (design S1, XO GO (B) of 17 November 2026; SEAM-14 owner nv-stx7's yes and conditions 1-6; kernel feature
/// `audit-seal-mint`, enabled only by nv-stx-storage's data path): the context the storage T1 audit sealer seals one
/// namespace's committed `audit.required` events under after a restart, when no PUT or replayed carrier has handed it
/// one (a versioned-only namespace, one whose carriers are below the replay floor or refused). Shaped as
/// [`mint_scrub_context`]: every value comes from the live view or this instance's own admission, never from the
/// caller, who names only the namespace and `cluster`, this instance's own admitted cluster. The principal is this
/// storage instance's admitted identity (its admission's ID and generation), kind `ServiceIdentity`, authority the
/// cluster's (never a node's, INV-AUZ-13), homed in the scope's tenant; the operation is the internal
/// [`op::AUDIT_SEAL`], access `Write` (the narrowest class that writes the AuditBatch `0x90` rows and the sealer's
/// cursor), with no bucket, endpoint, object, range, writer fence or placement pin. It is a kernel-internal context: no
/// authorization, bucket-policy or ACL decision is taken on it, it never stands in for a tenant principal, and it is
/// never an audit event's actor (the sealer only seals events other actors' commits wrote). The caller mints one per
/// sealer pass, with a fresh `request_id` and a bounded `deadline`, and never holds it past that pass.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, the namespace is unknown to the live view or not `Active` (the view keys by tenant and namespace and
///   answers only an active one), or this node does not serve it ([`LiveAuthority::serves`]).
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: an audit-seal context takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-13: the cluster's authority, never a node's, at namespace scope
#[cfg(feature = "audit-seal-mint")]
pub fn mint_audit_seal_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    cluster: ClusterId,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    // SEAM-14 INV-AUZ-34: (nv-stx7's condition 5) only an admitted storage instance, whose admission names it, mints one
    if local.admission.service != local.issuer || local.issuer.role != ServiceRole::Storage {
        return Err(DomainError::ScopeMismatch);
    }
    match live.admission(&local.issuer) {
        None => return Err(DomainError::ScopeMismatch),
        Some(a) if a != local.admission => return Err(DomainError::StaleGeneration),
        Some(_) => {}
    }
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    // SEAM-14 INV-AUZ-55: (nv-stx7's condition 5) a namespace this node does not serve is never sealed from here
    if !live.serves(&scope) {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-02 INV-DM-09: (SEAM-14 owner nv-stx7's condition 1) the principal is this instance's own admitted identity,
    // never a user's, a record's or a request's
    let identity = *local.admission.admission.as_bytes();
    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes(identity)?,
        kind: PrincipalKind::ServiceIdentity,
        home: PrincipalHome::Tenant(scope.tenant),
        credential: CredentialRef {
            id: CredentialId::from_bytes(identity)?,
            generation: CredentialGeneration::new(local.admission.generation.get())
                .ok_or(DomainError::InvalidId)?,
        },
        // SEAM-14 INV-AUZ-13: the cluster's authority, never a node's
        authority: AuthorityScope::Cluster(cluster),
    };
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::AUDIT_SEAL,
            access: AccessClass::Write,
            bucket: None,
            object: None,
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

/// The storage-instance checks every outbox-scan step starts with: `local` is a storage instance whose admission
/// names it, admitted now at that admission (also the first-tenant bootstrap grant's check, P9 9b-2).
#[cfg(any(
    feature = "outbox-scan-mint",
    feature = "bootstrap-mint",
    feature = "tenant-create-mint",
    feature = "namespace-profile-mint",
    feature = "cluster-session-mint",
    feature = "backup-policy-mint",
    feature = "backup-read-mint",
    feature = "job-source-mint",
    feature = "bucket-binding-mint",
    feature = "installation-admin-mint",
    feature = "retire-census-mint",
    feature = "consumer-register-mint",
    feature = "protection-census-mint",
    feature = "protection-audit-mint"
))]
pub(crate) fn storage_admitted_now(
    live: &dyn LiveAuthority,
    local: &LocalService,
) -> Result<(), DomainError> {
    if local.admission.service != local.issuer || local.issuer.role != ServiceRole::Storage {
        return Err(DomainError::ScopeMismatch);
    }
    match live.admission(&local.issuer) {
        None => Err(DomainError::ScopeMismatch),
        Some(a) if a != local.admission => Err(DomainError::StaleGeneration),
        Some(_) => Ok(()),
    }
}

/// S6.25 (F) (SEAM-14 ruling of 9 November 2026, item 2; kernel feature `outbox-scan-mint`, enabled only by
/// nv-stx-storage's data path): the read-only [`OutboxScanGrant`] a storage instance scans one idle namespace's outbox
/// under after a restart, when no commit hands its feeds a context. Modelled on [`mint_recovery_context`]: every value
/// comes from the live view, never from the caller; the caller only names the namespace. The grant names no
/// principal; its actor is this storage instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view or not `Active` (the view answers only an active one).
/// - `StaleGeneration`: this instance's admission is not the live one.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: S6.25 (F) ruling 2, an admitted storage instance, now, for an Active namespace; nothing else
#[cfg(feature = "outbox-scan-mint")]
pub fn mint_outbox_scan_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<OutboxScanGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    Ok(OutboxScanGrant::mint(
        &SEAL,
        nv_stx_types::context::OutboxScanGrantParts {
            scope,
            namespace_epoch: ns.namespace_epoch,
            policy_generation: ns.policy_generation,
            minted_by: local.issuer,
            deadline,
        },
    ))
}

/// The longest a [`NamespaceProfileGrant`] lives, whatever deadline its dispatch carries (nv-stx5's condition 3):
/// [`mint_namespace_profile_grant`] cuts a later deadline to this.
#[cfg(feature = "namespace-profile-mint")]
pub const NAMESPACE_PROFILE_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// KMS slice 2e (ii-a1) (SEAM-03 owner nv-stx5's ruling of 13 November 2026; kernel feature `namespace-profile-mint`,
/// enabled only by nv-stx-storage's CP-019 build): the [`NamespaceProfileGrant`] one forwarded
/// `metadata.namespace_security_profile.update` dispatch writes its namespace's next `0xC0` version under
/// (`MetadataScope::for_namespace_profile`). Its caller, storage's supervisor endpoint, mints only after the peer is
/// the agent, the dispatch's origin is the cp-023 provider under host method 0x0101, and the operation is on CP-019's
/// allowlist. Every value comes from the live view; the caller names only the namespace, and the deadline is the
/// dispatch's own (never later). The grant names no principal; its actor is this storage instance. (S4.7 slice 5) It
/// carries `op`, the dispatch's allowlisted operation, and each metadata scope built from it takes only its own.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view, owned by another tenant or not `Active` (the view keys by
///   tenant and namespace and answers only an active one).
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else (nv-stx5's ruling)
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_namespace_profile_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
    op: NamespaceAdminOp,
) -> Result<NamespaceProfileGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: (nv-stx5's condition 3) the grant lives no longer than the dispatch, and never more than
    // NAMESPACE_PROFILE_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(NamespaceProfileGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        local.issuer,
        deadline,
        op,
    ))
}

/// The longest a [`BackupPolicyGrant`] lives, whatever deadline its dispatch carries: [`mint_backup_policy_grant`]
/// cuts a later deadline to this.
#[cfg(feature = "backup-policy-mint")]
pub const BACKUP_POLICY_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// S4.18 B4 (SEAM-03 owner nv-stx5; kernel feature `backup-policy-mint`, enabled only by nv-stx-storage's CP-019
/// build): the [`BackupPolicyGrant`] one relayed `metadata.backup_policy.create` dispatch writes its namespace's first
/// BackupPolicy `0xB0` kind `0x01` and Destination `0x0E` rows under (`MetadataScope::for_backup_policy`). Its caller,
/// storage's supervisor endpoint, mints only after the peer is the agent, the dispatch's origin is the cp-005 provider
/// under host method 0x0101, and the operation is on CP-019's allowlist. Every value comes from the live view; the
/// caller names only the namespace, and the deadline is the dispatch's own (never later, never past the cap). The
/// grant names no principal; its actor is this storage instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance, or the namespace is unknown to the
///   live view, owned by another tenant or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else
#[cfg(feature = "backup-policy-mint")]
pub fn mint_backup_policy_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<BackupPolicyGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than BACKUP_POLICY_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, BACKUP_POLICY_GRANT_MAX));
    Ok(BackupPolicyGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`BucketBindingGrant`] lives, whatever deadline its dispatch carries (SEAM-02 owner nv-stx's ruling of
/// 14 November 2026): [`mint_bucket_binding_grant`] cuts a later deadline to this.
#[cfg(feature = "bucket-binding-mint")]
pub const BUCKET_BINDING_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// S2.7 task 3 (SEAM-02 owner nv-stx's and SEAM-03 owner nv-stx5's rulings of 14 November 2026; kernel feature
/// `bucket-binding-mint`, enabled only by nv-stx-storage's CP-019 build): the [`BucketBindingGrant`] one forwarded
/// `metadata.plugin_bindings.*` dispatch writes its bucket's PluginBinding `0x80` rows under
/// (`MetadataScope::for_binding_admin`). Its caller, storage's supervisor endpoint, mints only after the peer is the
/// agent, the dispatch's origin is the cp-023 provider under host method 0x0101, and the operation is on CP-019's
/// allowlist. The tenant, namespace and epoch come from the live view; the bucket is the dispatch's claim, which CP-019
/// resolves under the namespace with the owner check. The deadline is the dispatch's own (never later). The grant names
/// no principal.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view, owned by another tenant or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else (nv-stx's ruling)
#[cfg(feature = "bucket-binding-mint")]
pub fn mint_bucket_binding_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    bucket: BucketId,
    deadline: Deadline,
) -> Result<BucketBindingGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than BUCKET_BINDING_GRANT_MAX,
    // whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, BUCKET_BINDING_GRANT_MAX));
    Ok(BucketBindingGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        bucket,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`TenantInstallationGrant`] lives, whatever deadline its dispatch carries: [`mint_tenant_installation_grant`]
/// cuts a later deadline to this.
#[cfg(feature = "installation-admin-mint")]
pub const TENANT_INSTALLATION_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// S2.7 task 3 slice 1 (SEAM-03 owner nv-stx5's ruling of 14 November 2026; kernel feature `installation-admin-mint`,
/// enabled only by nv-stx-storage's CP-019 build): the [`TenantInstallationGrant`] one forwarded
/// `metadata.tenant_plugin_installations.create` dispatch writes its tenant's TenantInstallation `0x07` row under
/// (`MetadataScope::for_installation_admin`). Its caller, storage's supervisor endpoint, mints only after the peer is the
/// agent, the origin is the cp-023 provider under host method 0x0101 and the operation is on CP-019's allowlist. The
/// tenant is the dispatch's claim, which CP-019's owner check proves in the write transaction (the tenant Active, the
/// actor its Active root) or refuses, concealed. The deadline is the dispatch's own (never later). The grant names no
/// principal.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, or it holds no
///   live admission.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; the tenant's root is CP-019's check, never the caller's word
#[cfg(feature = "installation-admin-mint")]
pub fn mint_tenant_installation_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    tenant: TenantId,
    deadline: Deadline,
) -> Result<TenantInstallationGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, TENANT_INSTALLATION_GRANT_MAX));
    Ok(TenantInstallationGrant::mint(
        &SEAL,
        tenant,
        local.issuer,
        deadline,
    ))
}

/// WP-D3-19 task 2 (S4.19 slice (b); kernel feature `namespace-profile-mint`, the CP-023-forwarded metadata dispatch's
/// one mint feature, enabled only by nv-stx-storage's CP-019 build): the [`LimitsAdminGrant`] one forwarded
/// `metadata.tenant_limits.*` / `metadata.namespace_limits.*` dispatch reads or writes a configured limits document
/// under (`MetadataScope::for_limits_admin`). Its caller, storage's supervisor endpoint, mints only after the peer is the
/// agent, the origin is the cp-023 provider under host method 0x0101, and the operation is on CP-019's allowlist. For a
/// namespace the live view must hold it, `Active`, under `tenant`; a tenant's own document has no tenant record to
/// check on main yet (S1.18 adds it), so only this instance's admission is. The deadline is the dispatch's own, cut to
/// [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance, or the namespace is unknown,
///   another tenant's or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace of the tenant; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_limits_admin_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    tenant: TenantId,
    namespace: Option<NamespaceId>,
    deadline: Deadline,
) -> Result<LimitsAdminGrant, DomainError> {
    storage_admitted_now(live, local)?;
    if let Some(namespace) = namespace {
        live.namespace(&NamespaceScope { tenant, namespace })
            .ok_or(DomainError::ScopeMismatch)?;
    }
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(LimitsAdminGrant::mint(
        &SEAL,
        tenant,
        namespace,
        local.issuer,
        deadline,
    ))
}

/// (S4.19 T3 user grant) The [`LimitsAdminGrant`] of a user target: `namespace` `None` for the TenantUser writer of
/// `user`'s limits (the T2 audit, the idempotency record and the owner and principal checks under the tenant's
/// administrative header), `Some` for a namespace's install of `user`'s PrincipalNamespaceGrant (its GrantInstance,
/// its `0x06` shards and its `limits.changed`). Shaped like [`mint_limits_admin_grant`]: this instance must be an
/// admitted storage instance now and a named namespace live and `Active` under `tenant`. The user's tenancy is not the
/// kernel's to check (the live view holds no principal): CP-019 reads the user's Principal `0x04` by its exact key under
/// `tenant` before any write.
///
/// # Errors
/// As [`mint_limits_admin_grant`].
// SEAM-02 INV-DM-32: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace of the tenant; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_user_limits_admin_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    tenant: TenantId,
    namespace: Option<NamespaceId>,
    user: PrincipalId,
    deadline: Deadline,
) -> Result<LimitsAdminGrant, DomainError> {
    storage_admitted_now(live, local)?;
    if let Some(namespace) = namespace {
        live.namespace(&NamespaceScope { tenant, namespace })
            .ok_or(DomainError::ScopeMismatch)?;
    }
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(LimitsAdminGrant::mint_for_user(
        &SEAL,
        tenant,
        namespace,
        user,
        local.issuer,
        deadline,
    ))
}

/// SEAM-21 §3.8.1 `grant_kind` 0x01, NamespaceGrant (no principal).
#[cfg(feature = "namespace-profile-mint")]
const BUDGET_GRANT_KIND_NAMESPACE: u8 = 0x01;
/// (S4.19 T3 user grant) SEAM-21 §3.8.1 `grant_kind` 0x02, PrincipalNamespaceGrant (one principal).
#[cfg(feature = "namespace-profile-mint")]
const BUDGET_GRANT_KIND_PRINCIPAL_NAMESPACE: u8 = 0x02;

/// S4.19, WP-D3-19 task 3 (SEAM-21 §3.8.2 two-step; kernel feature `namespace-profile-mint`, the CP-023-forwarded
/// metadata dispatch's one mint feature): the [`BudgetGrantAdminGrant`] one forwarded BudgetGrant issue or accept
/// writes under (`MetadataScope::for_budget_grant_admin`). Shaped like [`mint_limits_admin_grant`]: this instance must
/// be an admitted storage instance now, the namespace live and `Active` under `tenant`, and `grant_kind` 0x01
/// (NamespaceGrant) with no `user`, or (S4.19 T3 user grant) 0x02 (PrincipalNamespaceGrant) with its `user`; no other
/// kind or pairing. The deadline is the dispatch's own, cut to [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance, the namespace is unknown, another
///   tenant's or not `Active`, or `(grant_kind, user)` is not `(0x01, None)` or `(0x02, Some(_))`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace of the tenant; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_budget_grant_admin_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    tenant: TenantId,
    namespace: NamespaceId,
    grant_kind: u8,
    user: Option<PrincipalId>,
    deadline: Deadline,
) -> Result<BudgetGrantAdminGrant, DomainError> {
    storage_admitted_now(live, local)?;
    // SEAM-21 INV-ADM-04: (fail closed) NamespaceGrant 0x01 without a principal or (S4.19 T3 user grant)
    // PrincipalNamespaceGrant 0x02 with one; the 0x03 and 0x04 envelopes are written only as a side of an issue,
    // never minted for directly
    let paired = matches!(
        (grant_kind, user),
        (BUDGET_GRANT_KIND_NAMESPACE, None) | (BUDGET_GRANT_KIND_PRINCIPAL_NAMESPACE, Some(_))
    );
    if !paired {
        return Err(DomainError::ScopeMismatch);
    }
    live.namespace(&NamespaceScope { tenant, namespace })
        .ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(BudgetGrantAdminGrant::mint(
        &SEAL,
        tenant,
        namespace,
        grant_kind,
        user,
        local.issuer,
        deadline,
    ))
}

/// S4.19 T1 slice 3 (SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C5; kernel feature
/// `namespace-profile-mint`, the CP-023-forwarded metadata dispatch's one mint feature, enabled only by nv-stx-storage's
/// CP-019 build, as [`mint_limits_admin_grant`]): the read-only [`TenantInventoryReadGrant`] one forwarded
/// `metadata.tenant_users.get` / `.list` dispatch reads its tenant's TenantRecord `0x01` and tenant-homed Principal
/// `0x04` rows under (`MetadataScope::for_tenant_inventory_read`). Its caller, storage's supervisor endpoint, mints only
/// after the peer is the agent, the origin is the cp-023 provider under host method 0x0101, and the operation is on
/// CP-019's allowlist. The tenant has no record the live view holds (as the tenant limits read's), so only this
/// instance's admission is checked here; who may read is CP-019's owner check. The deadline is the dispatch's own, cut
/// to [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C5) the grant mint is the kernel's alone
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_tenant_inventory_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    tenant: TenantId,
    deadline: Deadline,
) -> Result<TenantInventoryReadGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(TenantInventoryReadGrant::mint(
        &SEAL,
        tenant,
        local.issuer,
        deadline,
    ))
}

/// (S4.19 T1 slice 5; SEAM-03 owner nv-stx5, purpose 44; kernel feature `namespace-profile-mint`, the CP-023-forwarded
/// metadata dispatch's one mint feature, enabled only by nv-stx-storage's CP-019 build, as
/// [`mint_tenant_inventory_read_grant`]): the read-only [`SystemInventoryReadGrant`] one forwarded
/// `metadata.system_tenants.get` / `.list` dispatch reads the system's TenantNameIndex `0x02` and the TenantRecord `0x01`
/// rows under (`MetadataScope::for_system_inventory_read`). Its caller, storage's supervisor endpoint, mints only after
/// the peer is the agent, the origin is the cp-023 provider under host method 0x0101, and the operation is on CP-019's
/// allowlist; who may read was the agent's decision (storage's System evaluate, before it dispatched). Only this
/// instance's admission is checked here. The deadline is the dispatch's own, cut to [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) the grant mint is the kernel's alone
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_system_inventory_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<SystemInventoryReadGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(SystemInventoryReadGrant::mint(
        &SEAL,
        local.issuer,
        deadline,
    ))
}

/// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026; kernel feature `namespace-profile-mint`, the
/// CP-023-forwarded metadata dispatch's one mint feature): the [`SystemRoleBindingGrant`] one forwarded
/// `metadata.system_role_binding.create` dispatch writes its one System-scope binding of `subject` under
/// (`MetadataScope::for_system_role_binding_admin`). Its caller, storage's supervisor endpoint, mints only after the
/// peer is the agent, the origin is the cp-023 provider under host method 0x0101 and the operation is on CP-019's
/// allowlist; the kernel checks this instance is admitted now. The grant names `subject` so the scope built from it
/// reaches no other principal's row; it grants nothing (the decision is CP-019's, in the write's own transaction).
/// The deadline is the dispatch's own, cut to [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_system_role_binding_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    subject: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<SystemRoleBindingGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(SystemRoleBindingGrant::mint(
        &SEAL,
        subject,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`ClusterSessionReadGrant`] lives, whatever deadline its dispatch carries (nv-stx5's condition 1;
/// nv-stx7's SEAM-14 bound of at most 5 s for the resolve): [`mint_cluster_session_read_grant`] cuts a later deadline
/// to this. (S4.20 P1b-1) The provider dispatch grants are cut to it too ([`cluster_grant_deadline`]).
#[cfg(any(
    feature = "cluster-session-mint",
    feature = "namespace-profile-mint",
    feature = "consumer-register-mint"
))]
pub const CLUSTER_SESSION_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(5);

/// S1.18 cluster session verifier, step 3 (SEAM-03 owner nv-stx5's ruling of 13 November 2026, conditions 1-4; kernel
/// feature `cluster-session-mint`, granted to nv-stx-storage alone): the [`ClusterSessionReadGrant`] one
/// `internal.auz.session_resolve` dispatch reads its three administrative rows under
/// (`MetadataScope::for_cluster_session_read`). Its caller, storage's supervisor endpoint, mints only for a dispatch
/// from the agent role after the HelloAck instance-token match (condition 1; the kernel cannot see the origin), once per
/// dispatch, and never caches or reuses it. The grant names no principal, tenant or namespace; its actor is this
/// storage instance, admitted now.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, or it holds no
///   live admission.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (nv-stx5's ruling)
#[cfg(feature = "cluster-session-mint")]
pub fn mint_cluster_session_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<ClusterSessionReadGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: (nv-stx5's condition 1) the grant lives no longer than the dispatch, and never more than
    // CLUSTER_SESSION_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, CLUSTER_SESSION_GRANT_MAX));
    Ok(ClusterSessionReadGrant::mint(&SEAL, local.issuer, deadline))
}

/// The checks every `cluster-session-mint` grant shares: an admitted storage instance, now, and a deadline not yet
/// spent, cut to [`CLUSTER_SESSION_GRANT_MAX`] whatever the caller passes. (S4.20 P1b-1) The provider dispatch grants
/// of `namespace-profile-mint` share it too (nv-stx5's B1: capped by it).
#[cfg(any(
    feature = "cluster-session-mint",
    feature = "namespace-profile-mint",
    feature = "consumer-register-mint"
))]
fn cluster_grant_deadline(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<Deadline, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: (nv-stx5's rulings Q2 and Q3) the grant lives no longer than the dispatch, and never more than
    // CLUSTER_SESSION_GRANT_MAX (5 s), whatever deadline the caller passes
    Ok(deadline.earliest(Deadline::after(now, CLUSTER_SESSION_GRANT_MAX)))
}

/// S1.18 cluster session issuer (SEAM-03 owner nv-stx5's ruling Q2 of 13 November 2026; kernel feature
/// `cluster-session-mint`, granted to nv-stx-storage alone): the [`ClusterAccountLookupGrant`] one
/// `internal.auz.account_lookup` dispatch reads its four account rows under (`MetadataScope::for_cluster_account_lookup`).
/// Storage's supervisor endpoint mints it only for a dispatch from the agent role (host origin), once per dispatch,
/// and never caches or reuses it. It names no principal, tenant or namespace; its actor is this storage instance.
///
/// # Errors
/// As [`mint_cluster_session_read_grant`].
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (nv-stx5's ruling Q2)
#[cfg(feature = "cluster-session-mint")]
pub fn mint_cluster_account_lookup_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<ClusterAccountLookupGrant, DomainError> {
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(ClusterAccountLookupGrant::mint(
        &SEAL,
        local.issuer,
        deadline,
    ))
}

/// S1.18 cluster session issuer (SEAM-03 owner nv-stx5's ruling Q3 of 13 November 2026; kernel feature
/// `cluster-session-mint`, granted to nv-stx-storage alone): the [`ClusterSessionIssueGrant`] one
/// `internal.auz.session_issue` dispatch writes one cluster session under (`MetadataScope::for_cluster_session_issue`).
/// Storage's supervisor endpoint mints it only for a dispatch from the agent role (host origin) that is a real issue
/// (never for a probe), once per dispatch, and never caches or reuses it. It names no principal, tenant or namespace;
/// its actor is this storage instance.
///
/// # Errors
/// As [`mint_cluster_session_read_grant`].
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (nv-stx5's ruling Q3)
#[cfg(feature = "cluster-session-mint")]
pub fn mint_cluster_session_issue_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<ClusterSessionIssueGrant, DomainError> {
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(ClusterSessionIssueGrant::mint(
        &SEAL,
        local.issuer,
        deadline,
    ))
}

/// S4.21 cluster logout (the SEAM-03 co-owner nv-stx5's conditions of 16 November 2026; kernel feature
/// `cluster-session-mint`, granted to nv-stx-storage alone): the [`ClusterSessionRevokeGrant`] one
/// `internal.auz.session_revoke` dispatch revokes one cluster session under (`MetadataScope::for_cluster_session_revoke`).
/// Storage's supervisor endpoint mints it only for a dispatch from the agent role (host origin), once per dispatch, and
/// never caches or reuses it. It names no principal, tenant, namespace or session; its actor is this storage instance.
///
/// # Errors
/// As [`mint_cluster_session_read_grant`].
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else
#[cfg(feature = "cluster-session-mint")]
pub fn mint_cluster_session_revoke_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    deadline: Deadline,
) -> Result<ClusterSessionRevokeGrant, DomainError> {
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(ClusterSessionRevokeGrant::mint(
        &SEAL,
        local.issuer,
        deadline,
    ))
}

/// S4.21 `internal.auz.evaluate` (SEAM-03 owner nv-stx5's ruling of 14 November 2026, item 1; kernel feature
/// `cluster-session-mint`, granted to nv-stx-storage alone, shared with the session resolve's grant: both are the
/// Authorization role's single-dispatch reads): the [`NamespaceAuthzReadGrant`] one evaluate dispatch reads its
/// namespace's role bindings, NsPolicy stripe 0 and its subject's `0x04` row under
/// (`MetadataScope::for_namespace_authz_read`). Shaped like [`mint_cluster_session_read_grant`]: its caller, storage's
/// Authorization role, mints only for a dispatch from the agent role after the HelloAck instance-token match, once per
/// dispatch, and never caches or reuses it. The grant names the dispatch's `scope` and `subject` so the scope built from
/// it reaches nothing else; it grants nothing about them (the decision is made on the rows read).
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, or it holds no
///   live admission.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (nv-stx5's ruling, item 1)
#[cfg(feature = "cluster-session-mint")]
pub fn mint_namespace_authz_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    subject: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<NamespaceAuthzReadGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: (nv-stx5's item 1, a short TTL) the grant lives no longer than the dispatch, and never more
    // than CLUSTER_SESSION_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, CLUSTER_SESSION_GRANT_MAX));
    Ok(NamespaceAuthzReadGrant::mint(
        &SEAL,
        scope,
        subject,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`RetireCensusGrant`] lives, whatever deadline its caller passes: the read-snapshot hold bound
/// (SEAM-03 §3.7b `MAX_SNAPSHOT_HOLD`, 300 s), so one grant serves at most one snapshot's worth of census pages and a
/// longer census mints again (at the namespace's then-current epoch and policy generation).
#[cfg(feature = "retire-census-mint")]
pub const RETIRE_CENSUS_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// S4.3 PR-C slice C1 (SEAM-03 owner nv-stx5's ruling R-S43C1 of 16 November 2026; kernel feature
/// `retire-census-mint`, granted to nv-stx-storage alone): the read-only [`RetireCensusGrant`] a key-retirement census
/// reads one namespace's RecordDirectory `0x22`, StagingLease `0x24` and SupersedingEnvelope `0x26` rows under
/// (`MetadataScope::for_retire_census`). Shaped like [`mint_outbox_scan_grant`]: every value comes from the live view,
/// never from the caller; the caller only names the namespace. The grant names no principal; its actor is this storage
/// instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else (R-S43C1)
#[cfg(feature = "retire-census-mint")]
pub fn mint_retire_census_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<RetireCensusGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the caller's deadline, and never more than
    // RETIRE_CENSUS_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, RETIRE_CENSUS_GRANT_MAX));
    Ok(RetireCensusGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        ns.policy_generation,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`ProtectionCensusGrant`] lives, whatever deadline its caller passes: the read-snapshot hold bound
/// (SEAM-03 §3.7b `MAX_SNAPSHOT_HOLD`, 300 s; nv-stx-6e's P3), so a longer census mints again at a new read timestamp.
#[cfg(feature = "protection-census-mint")]
pub const PROTECTION_CENSUS_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// S4.32 S6r (the lost-rows census; SEAM-03 owner nv-stx-6e's yes of 22 November 2026, purpose 57, P3; kernel feature
/// `protection-census-mint`, granted to nv-stx-storage alone): the read-only [`ProtectionCensusGrant`] one protection
/// census reads one namespace's RecordDirectory `0x22` rows under (`MetadataScope::for_protection_census`). Shaped like
/// [`mint_retire_census_grant`], and never interchangeable with it (P4): every value comes from the live view, never
/// from the caller; the caller only names the namespace. The grant names no principal; its actor is this storage
/// instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else (P3)
#[cfg(feature = "protection-census-mint")]
pub fn mint_protection_census_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<ProtectionCensusGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the caller's deadline, and never more than
    // PROTECTION_CENSUS_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, PROTECTION_CENSUS_GRANT_MAX));
    Ok(ProtectionCensusGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        ns.policy_generation,
        local.issuer,
        deadline,
    ))
}

/// The longest a [`ProtectionAuditGrant`] lives, whatever deadline its caller passes: one short transaction that writes
/// one outbox event.
#[cfg(feature = "protection-audit-mint")]
pub const PROTECTION_AUDIT_GRANT_MAX: std::time::Duration = std::time::Duration::from_secs(30);

/// S4.32 S6r PR C (the lost-rows census's per-transition audit record; XO ruling option 1, 22 November 2026; kernel
/// feature `protection-audit-mint`, granted to nv-stx-storage alone): the [`ProtectionAuditGrant`] under which the census
/// owner writes ONE `top.protection.rows_lost` event into one namespace's outbox partition 0, in a transaction of its
/// own (`MetadataScope::for_protection_audit`, purpose `ProtectionAudit`). Shaped like [`mint_protection_census_grant`]
/// and [`mint_audit_seal_context`]: every value comes from the live view or this instance's own admission, never from
/// the caller, who names only the namespace; no bucket, no principal (the writer is this storage instance, the event's
/// actor the system service `storage`), and a deadline capped at [`PROTECTION_AUDIT_GRANT_MAX`]. It does not require
/// that this node serve the namespace: the census owner counts every listed namespace (M3), and records each
/// transition it counts.
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not a storage instance whose admission names it, it holds no live
///   admission, or the namespace is unknown to the live view or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an Active namespace; nothing else
#[cfg(feature = "protection-audit-mint")]
pub fn mint_protection_audit_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<ProtectionAuditGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the caller's deadline, and never more than
    // PROTECTION_AUDIT_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, PROTECTION_AUDIT_GRANT_MAX));
    Ok(ProtectionAuditGrant::mint(
        &SEAL,
        scope,
        ns.namespace_epoch,
        ns.policy_generation,
        local.issuer,
        deadline,
    ))
}

/// (S5.8 slice 1) Who caused the dispatch a grant is asked for, as storage's supervisor endpoint checked it
/// (`nv_stx_mgmt_api::scc::check_origin`, which the kernel does not link): the agent's own dispatch, or a forwarded
/// provider `REQUEST` with its host method's code and its admitted provider instance. It attests who caused the
/// dispatch; the mint functions that take it decide whether that origin may hold their grant, and refuse every other.
#[cfg(any(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchOriginRef<'a> {
    /// The agent's own dispatch.
    Host,
    /// A forwarded provider `REQUEST`.
    Provider {
        /// The host method's code (`0x0101` `metadata.dispatch`, SEAM-16 §3.19.5).
        code: u32,
        /// The admitted provider instance, for example `cp-023`.
        provider: &'a str,
    },
}

/// SEAM-16 §3.19.5 host method `metadata.dispatch`: the code a forwarded CP-023 `REQUEST` carries (the value of
/// `nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH`).
#[cfg(feature = "namespace-profile-mint")]
pub const METADATA_DISPATCH_HOST_METHOD: u32 = 0x0101;

/// The one provider instance an [`IngressGroupReadGrant`] is minted for (nv-stx5's SEAM-03 ruling of 15 November 2026,
/// item 3 (a)).
#[cfg(feature = "namespace-profile-mint")]
pub const INGRESS_GROUPS_READ_PROVIDER: &str = "cp-023";

/// S5.8 slice 1, `GET S/ingress-groups/{ig}` and `.../frontend-config` (SEAM-03 owner nv-stx5's ruling of 15 November
/// 2026, item 3; kernel feature `namespace-profile-mint`, the CP-023-forwarded metadata dispatch's one mint feature,
/// enabled only by nv-stx-storage's CP-019 build): the [`IngressGroupReadGrant`] one forwarded `ingress_groups.*`
/// dispatch reads infrastructure IngressGroup `0x0B` rows under (`MetadataScope::for_ingress_groups`), by exact point
/// get only. Shaped like [`mint_limits_admin_grant`]: its caller, storage's supervisor endpoint, mints once per dispatch
/// and never caches or reuses it. Condition (a): the dispatch's `origin` must be CP-023 under host method `0x0101`;
/// the agent's own dispatch and every other provider are refused here, whatever the endpoint's allowlist says. The
/// deadline is the dispatch's own, cut to [`NAMESPACE_PROFILE_GRANT_MAX`]. The grant names no principal, tenant or
/// namespace; its actor is this storage instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101`, or this instance is not an admitted storage
///   instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: CP-023's dispatch, through an admitted storage instance, now; nothing else (nv-stx5, item 3 (a))
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_ingress_groups_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    deadline: Deadline,
) -> Result<IngressGroupReadGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item 3 (a)) kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "ingress-groups read grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(IngressGroupReadGrant::mint(&SEAL, local.issuer, deadline))
}

/// The provider a forwarded provider dispatch names, when `origin` is one under host method `0x0101`; `None` for the
/// agent's own dispatch and any other host method.
#[cfg(feature = "namespace-profile-mint")]
fn metadata_dispatch_provider<'a>(origin: DispatchOriginRef<'a>) -> Option<&'a str> {
    match origin {
        DispatchOriginRef::Provider { code, provider }
            if code == METADATA_DISPATCH_HOST_METHOD && !provider.is_empty() =>
        {
            Some(provider)
        }
        _ => None,
    }
}

/// S4.20 P1b-1 `outbox.consumer_read` (SEAM-03 owner nv-stx5's ruling A1 of 18 November 2026; SEAM-16 owner nv-stx6's
/// (2)b; kernel feature `namespace-profile-mint`, the provider-forwarded metadata dispatch's mint feature, enabled only
/// by nv-stx-storage's CP-019 build): the read-only [`OutboxScanGrant`] ONE forwarded provider dispatch reads one
/// namespace's outbox events and its consumer's cursor rows under (`MetadataScope::for_outbox_scan`: no write of any
/// family). Its caller, storage's supervisor endpoint, mints it once per dispatch, after its static consumer table
/// named the dispatch's origin provider as the consumer's, and never caches or reuses it. The origin must be a provider
/// under host method `0x0101`; the namespace and its values come from the live view; the deadline is the dispatch's,
/// cut to [`CLUSTER_SESSION_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): the origin is the agent's own dispatch or another host method, this instance is not
///   an admitted storage instance, or the namespace is unknown, another tenant's or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: a provider's dispatch, through an admitted storage instance, now, for an Active namespace
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_provider_outbox_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<OutboxScanGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's A1) a forwarded provider dispatch only, never the agent's own
    if metadata_dispatch_provider(origin).is_none() {
        tracing::warn!(
            ?origin,
            "provider outbox read grant refused: not a provider dispatch"
        );
        return Err(DomainError::ScopeMismatch);
    }
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    Ok(OutboxScanGrant::mint(
        &SEAL,
        nv_stx_types::context::OutboxScanGrantParts {
            scope,
            namespace_epoch: ns.namespace_epoch,
            policy_generation: ns.policy_generation,
            minted_by: local.issuer,
            deadline,
        },
    ))
}

/// S4.20 P1b-1 `records.commit` and `outbox.consumer_ack` (SEAM-03 owner nv-stx5's ruling B1 of 18 November 2026,
/// purpose `ProviderOwnedRecords` 47; kernel feature `namespace-profile-mint`, enabled only by nv-stx-storage's CP-019
/// build): the [`ProviderOwnedRecordsGrant`] ONE forwarded provider dispatch writes one namespace's provider-owned rows
/// and moves its own consumer's cursor under (`MetadataScope::for_provider_owned_records`). Minted for the origin
/// provider only: the grant names the dispatch's own provider, which the caller cannot replace. Its caller, storage's
/// supervisor endpoint, mints it once per dispatch and never caches or reuses it. The namespace and its values come
/// from the live view; the deadline is the dispatch's, cut to [`CLUSTER_SESSION_GRANT_MAX`] (5 s).
///
/// # Errors
/// - `ScopeMismatch` (concealed): the origin is the agent's own dispatch or another host method, this instance is not
///   an admitted storage instance, or the namespace is unknown, another tenant's or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: the origin provider's dispatch, through an admitted storage instance, now, for an Active namespace
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_provider_owned_records_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<ProviderOwnedRecordsGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's B1) for the origin provider only, never the agent's own dispatch
    let Some(provider) = metadata_dispatch_provider(origin) else {
        tracing::warn!(
            ?origin,
            "provider-owned records grant refused: not a provider dispatch"
        );
        return Err(DomainError::ScopeMismatch);
    };
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    Ok(ProviderOwnedRecordsGrant::mint(
        &SEAL,
        nv_stx_types::context::ProviderOwnedRecordsGrantParts {
            scope,
            namespace_epoch: ns.namespace_epoch,
            policy_generation: ns.policy_generation,
            provider: provider.to_owned(),
            minted_by: local.issuer,
            deadline,
        },
    ))
}

/// S4.20 P1b-3a `records.read` (SEAM-03 owner nv-stx5's YES of 19 November 2026, purpose `ProviderOwnedRead` 50;
/// kernel feature `namespace-profile-mint`, enabled only by nv-stx-storage's CP-019 build, as purpose 47's grant): the
/// [`ProviderOwnedReadGrant`] ONE forwarded provider dispatch reads one namespace's provider-owned rows under
/// (`MetadataScope::for_provider_owned_read`: point gets and one bounded range read, no write). Minted for the origin
/// provider only. Its caller, storage's supervisor endpoint, mints it once per dispatch after its (provider, origin)
/// table and its origin checks, and never caches or reuses it. The namespace and its values come from the live view
/// (an unknown namespace, or one of another tenant, is no namespace of it); the deadline is the dispatch's, cut to
/// [`CLUSTER_SESSION_GRANT_MAX`] (5 s).
///
/// # Errors
/// - `ScopeMismatch` (concealed): the origin is the agent's own dispatch or another host method, this instance is not
///   an admitted storage instance, or the namespace is unknown, another tenant's or not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: the origin provider's dispatch, through an admitted storage instance, now, for an Active namespace
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_provider_owned_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<ProviderOwnedReadGrant, DomainError> {
    // SEAM-03 INV-MD-02: for the origin provider only, never the agent's own dispatch
    let Some(provider) = metadata_dispatch_provider(origin) else {
        tracing::warn!(
            ?origin,
            "provider-owned read grant refused: not a provider dispatch"
        );
        return Err(DomainError::ScopeMismatch);
    };
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    Ok(ProviderOwnedReadGrant::mint(
        &SEAL,
        nv_stx_types::context::ProviderOwnedReadGrantParts {
            scope,
            namespace_epoch: ns.namespace_epoch,
            policy_generation: ns.policy_generation,
            provider: provider.to_owned(),
            minted_by: local.issuer,
            deadline,
        },
    ))
}

/// S4.20 P1b-2a, the product start's registration of a pinned outbox consumer (SEAM-03 owner nv-stx5's R1 of 19
/// November 2026, purpose `OutboxConsumerRegister` 49; the XO's ruling of the same day; SEAM-01 owner nv-stx's YES;
/// kernel feature `consumer-register-mint`, enabled only by nv-stx-storage's `data-path` feature): the
/// [`OutboxConsumerRegisterGrant`] ONE registration of `consumer` in ONE namespace writes under
/// (`MetadataScope::for_outbox_consumer_register`: insert of the consumer's absent rows only). Its caller, storage's product start, mints it per namespace and per attempt, after
/// its static consumer table pinned `consumer`, and never caches or reuses it. `assigned` is the node's signed catalog
/// assignment; the namespace must be one of it. The namespace and its values come from the live view; the deadline is
/// the start's, cut to [`CLUSTER_SESSION_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): the namespace is not in `assigned`, `consumer` is not a consumer ID (1..=64 printable
///   ASCII bytes), this instance is not an admitted storage instance, or the namespace is unknown, another tenant's or
///   not `Active`.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view and the signed assignment only
// SEAM-14 INV-AUZ-34: an admitted storage instance, now, for an assigned Active namespace
#[cfg(feature = "consumer-register-mint")]
pub fn mint_outbox_consumer_register_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    assigned: &[NamespaceScope],
    consumer: &str,
    scope: NamespaceScope,
    deadline: Deadline,
) -> Result<OutboxConsumerRegisterGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's R1) a namespace of this node's signed catalog assignment only, never a wildcard
    if !assigned.contains(&scope) {
        tracing::warn!(
            "outbox consumer register grant refused: the namespace is not assigned to this node"
        );
        return Err(DomainError::ScopeMismatch);
    }
    let id_ok =
        (1..=64).contains(&consumer.len()) && consumer.bytes().all(|b| b.is_ascii_graphic());
    if !id_ok {
        tracing::warn!("outbox consumer register grant refused: not a consumer ID");
        return Err(DomainError::ScopeMismatch);
    }
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    Ok(OutboxConsumerRegisterGrant::mint(
        &SEAL,
        nv_stx_types::context::OutboxConsumerRegisterGrantParts {
            scope,
            namespace_epoch: ns.namespace_epoch,
            policy_generation: ns.policy_generation,
            consumer: consumer.to_owned(),
            minted_by: local.issuer,
            deadline,
        },
    ))
}

/// S5.8 slice 2: the one action an [`IngressGroupWriteGrant`] is minted for (SEAM-14 §3.9, `mgmt:` + SEAM-17's
/// `system.ingress_groups.update` family's write action, nv-stx7's ruling of 16 November 2026).
#[cfg(feature = "namespace-profile-mint")]
pub const INGRESS_GROUPS_WRITE_ACTION: &str = "mgmt:system.ingress_groups.write";

/// S5.8 slice 2, `PUT S/ingress-groups/{ig}` (SEAM-14 owner nv-stx7's write-mint ruling, conditions 1-3; SEAM-03 owner
/// nv-stx5's rulings (C), (D) and the 0x04 guard; kernel feature `namespace-profile-mint`, as the read grant's): the
/// [`IngressGroupWriteGrant`] one forwarded `metadata.ingress_group.put` dispatch writes one infrastructure IngressGroup
/// `0x0B` row under (`MetadataScope::for_ingress_groups_write`). It CONSUMES the System evaluator's sealed `allow`
/// ([`seal_system_write_allow`]): the allow's action must be [`INGRESS_GROUPS_WRITE_ACTION`], its target the cluster
/// this storage instance verified (`cluster`, the caller's verified catalog), and the dispatch's `origin` CP-023 under
/// host method `0x0101`. The grant carries the allow's principal, state generation and binding (with the binding row's
/// revision), so the write's transaction re-checks exactly what was decided. The deadline is the dispatch's own, cut to
/// [`NAMESPACE_PROFILE_GRANT_MAX`] (10 s, within condition 3's 30 s).
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101` (the host, another provider); the allow is for
///   another action (a read allow) or another cluster; this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-14 INV-AUZ-22: only an explicit, typed allow of this exact write grants; SEAM-14 INV-AUZ-34: CP-023, now
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_ingress_groups_write_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    allow: SystemWriteAllow,
    cluster: ClusterId,
    deadline: Deadline,
) -> Result<IngressGroupWriteGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's (C), nv-stx7's condition 2) kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "ingress-groups write grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-15: (nv-stx7's condition 1) the write action on this cluster's System target, nothing else
    if allow.action().as_str() != INGRESS_GROUPS_WRITE_ACTION || allow.cluster() != cluster {
        tracing::warn!(
            "ingress-groups write grant refused: the allow is for another action or cluster"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(IngressGroupWriteGrant::mint(
        &SEAL,
        allow,
        local.issuer,
        deadline,
    ))
}

/// SEAM-06 §3.15.5: the one action a [`TimePolicyWriteGrant`] is minted for (SEAM-14 §3.9, nv-stx7's ruling of 20
/// November 2026: `mgmt:system.time_policy.update`, held by `system.super-admin` alone).
#[cfg(feature = "namespace-profile-mint")]
pub const TIME_POLICY_UPDATE_ACTION: &str = "mgmt:system.time_policy.update";

/// SEAM-06 §3.15.5, `PATCH S/time-policy` (SEAM-03 owner nv-stx5's ruling of 20 November 2026, condition 4; kernel
/// feature `namespace-profile-mint`, as the ingress-group grants'): the [`TimePolicyWriteGrant`] one forwarded
/// `metadata.time_policy.put` dispatch replaces the infrastructure TimePolicy `0x0F` row under
/// (`MetadataScope::for_time_policy_write`). It CONSUMES the System evaluator's sealed `allow`
/// ([`seal_system_write_allow`]), so it exists only on the path that has already decided the SEAM-14 action: the allow's
/// action must be [`TIME_POLICY_UPDATE_ACTION`], its target the cluster this storage instance verified (`cluster`), and
/// the dispatch's `origin` CP-023 under host method `0x0101`. Nothing of the request names it. The deadline is the
/// dispatch's own, cut to [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101`; the allow is for another action (the read, an
///   ingress-group write) or another cluster; this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-14 INV-AUZ-22: only an explicit, typed allow of this exact write grants; SEAM-14 INV-AUZ-34: CP-023, now
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_time_policy_write_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    allow: SystemWriteAllow,
    cluster: ClusterId,
    deadline: Deadline,
) -> Result<TimePolicyWriteGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's condition 4) kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "time-policy write grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-15: the time policy's change on this cluster's System target, nothing else
    if allow.action().as_str() != TIME_POLICY_UPDATE_ACTION || allow.cluster() != cluster {
        tracing::warn!(
            "time-policy write grant refused: the allow is for another action or cluster"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(TimePolicyWriteGrant::mint(
        &SEAL,
        allow,
        local.issuer,
        deadline,
    ))
}

/// S5.8 slice 2 (SEAM-14 owner nv-stx7's write-mint ruling, condition 1 and the approved design: "constructible ONLY by
/// the evaluator (sealed ctor taking kernel MintToken)"; kernel feature `cluster-session-mint`, granted to nv-stx-storage
/// alone, whose System `internal.auz.evaluate` path is the one caller): seals the System evaluator's `ALLOW` of one write
/// as the typed [`SystemWriteAllow`] the write mints consume. The evaluator calls it only on its own `Allow` decided on
/// a binding (never the implicit root's, which names none). A fact of 0 (no generation, no row revision) is refused:
/// an allow that names no decided state is never sealed.
///
/// # Errors
/// `ScopeMismatch` (concealed): `principal_state_generation` or `binding_revision` is 0.
// SEAM-14 INV-AUZ-22: only an explicit allow is sealed, never a bool
#[cfg(feature = "cluster-session-mint")]
pub fn seal_system_write_allow(
    facts: SystemWriteAllowFacts,
) -> Result<SystemWriteAllow, DomainError> {
    if facts.principal_state_generation == 0 || facts.binding_revision == 0 {
        return Err(DomainError::ScopeMismatch);
    }
    Ok(SystemWriteAllow::mint(&SEAL, facts))
}

/// S5.8 slice 1, SEAM-14 part I (nv-stx7's ruling of 15 November 2026; SEAM-03 owner nv-stx5's ruling on
/// `RoleBindingRead` (25), item (a); kernel feature `cluster-session-mint`, granted to nv-stx-storage alone, shared with
/// [`mint_namespace_authz_read_grant`]): the [`RoleBindingReadGrant`] one `internal.auz.evaluate` dispatch over a
/// `[System]` target reads its subject's system-home Principal `0x04` row and the System administrative RoleBinding
/// `0x06` rows under (`MetadataScope::for_role_binding_read`). Shaped like [`mint_namespace_authz_read_grant`] (the same
/// feature, the same [`CLUSTER_SESSION_GRANT_MAX`] cap): its caller, storage's Authorization role, mints once per
/// dispatch and never caches or reuses it. Minted for the evaluate dispatcher path only: the dispatch's `origin` must be
/// the agent's own (the Authorization role serves no provider origin), so a forwarded provider dispatch is refused
/// here too. The grant names the dispatch's `subject` so the scope built from it reaches no other `0x04` row; it grants
/// nothing about it (the decision is made on the rows read).
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not the agent's own dispatch, or this instance is not an admitted storage
///   instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: the agent's evaluate dispatch, through an admitted storage instance, now; nothing else
#[cfg(feature = "cluster-session-mint")]
pub fn mint_system_authz_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    subject: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<RoleBindingReadGrant, DomainError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item (a)) the evaluate dispatcher's path only: the agent's own dispatch
    if origin != DispatchOriginRef::Host {
        tracing::warn!(
            ?origin,
            "system authz read grant refused: not the agent's evaluate dispatch"
        );
        return Err(DomainError::ScopeMismatch);
    }
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(RoleBindingReadGrant::mint(
        &SEAL,
        subject,
        local.issuer,
        deadline,
    ))
}

/// S5.8 slice 2 (nv-stx7's approved write-mint design: "storage's op runs the System evaluate itself (storage is the
/// evaluator) for the dispatch's principal, gets the sealed Allow, and hands it to the mint"): the
/// [`RoleBindingReadGrant`] that evaluate reads its subject's system-home `0x04` and the System `0x06` rows under, for
/// CP-023's forwarded `metadata.ingress_group.put` dispatch ONLY (the write arrives from CP-023 under `0x0101`, never
/// from the agent, so [`mint_system_authz_read_grant`]'s host-only door cannot serve it, and is left unchanged). The
/// same shape, feature and cap as that grant: one per dispatch, named for the dispatch's own principal (field 4), never
/// cached; it grants nothing (the decision is made on the rows read, and the write's own transaction re-reads and locks
/// the two rows the allow names).
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101` (the host, another provider), or this instance
///   is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-03 INV-MD-02: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: CP-023's forwarded write, through an admitted storage instance, now; nothing else
#[cfg(all(feature = "cluster-session-mint", feature = "namespace-profile-mint"))]
pub fn mint_ingress_write_authz_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    subject: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<RoleBindingReadGrant, DomainError> {
    // CP-023's provider id INGRESS_GROUPS_READ_PROVIDER serves both the read and the write dispatch: not a read-only door
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "ingress-groups write evaluate read grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(RoleBindingReadGrant::mint(
        &SEAL,
        subject,
        local.issuer,
        deadline,
    ))
}

/// (S3.6 slice 2) The one action a [`TenantUserCreateGrant`] is minted for: `mgmt:` + SEAM-17's `tenants.users.create`
/// (`nv_stx_auth::catalogue::ACTION_TENANTS_USERS_CREATE`; the kernel has no `nv-stx-auth` edge, a test compares them).
#[cfg(feature = "namespace-profile-mint")]
pub const TENANT_USERS_CREATE_ACTION: &str = "mgmt:tenants.users.create";

/// (S3.6 slice 2, `POST /v1/tenants/{tenant_id}/users`; SEAM-14 owner nv-stx7's rulings Q5/Q6 of 20 November 2026, the
/// S5.8 slice 2 write-mint design) The [`RoleBindingReadGrant`] storage's own System evaluate of
/// `mgmt:tenants.users.create` reads its subject's system-home `0x04` and the System `0x06` rows under, for CP-023's
/// forwarded `metadata.tenant_user.create` dispatch ONLY: the same shape, feature and cap as
/// [`mint_ingress_write_authz_read_grant`], one per dispatch, named for the dispatch's own principal (field 4), never
/// cached; it grants nothing (the decision is made on the rows read, and only its sealed allow mints the write's grant,
/// [`mint_tenant_user_create_grant`]). (S3.6 slice 3) The same read serves the evaluate of
/// `mgmt:tenants.users.s3_credentials.create` for CP-023's forwarded `metadata.tenant_user.s3_credential.create`, whose
/// allow mints [`mint_tenant_user_s3_credential_grant`]'s grant instead.
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101`, or this instance is not an admitted storage
///   instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-03 INV-MD-02: the grant takes its authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-34: CP-023's forwarded write, through an admitted storage instance, now; nothing else
#[cfg(all(feature = "cluster-session-mint", feature = "namespace-profile-mint"))]
pub fn mint_tenant_user_authz_read_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    subject: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<RoleBindingReadGrant, DomainError> {
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "tenant user create evaluate read grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    let deadline = cluster_grant_deadline(live, local, deadline)?;
    Ok(RoleBindingReadGrant::mint(
        &SEAL,
        subject,
        local.issuer,
        deadline,
    ))
}

/// (S3.6 slice 2, `POST /v1/tenants/{tenant_id}/users`; SEAM-03 owner nv-stx's ruling Q1 option (b) and Q4 of 20
/// November 2026; SEAM-14 owner nv-stx7's rulings Q5/Q6; kernel feature `namespace-profile-mint`, the CP-023-forwarded
/// metadata dispatch's one mint feature, enabled only by nv-stx-storage's CP-019 build) The one-use
/// [`TenantUserCreateGrant`] one forwarded `metadata.tenant_user.create` dispatch creates its principal and first S3
/// credential under (`MetadataScope::for_tenant_user_create`, purpose `PrincipalAdmin`). It CONSUMES the System
/// evaluator's sealed `allow` ([`seal_system_write_allow`]): the allow's action must be [`TENANT_USERS_CREATE_ACTION`],
/// its target the cluster this storage instance verified (`cluster`), and the dispatch's `origin` CP-023 under host
/// method `0x0101`; no allow, no grant. The grant carries the allow's principal (the write's actor), `target`'s tenant
/// (the path's) and namespace (the body's) and CommitId. Neither the tenant nor the namespace is read here (nv-stx's
/// Q4: no pre-mint read): CP-019 point-reads the namespace's own record in the write's transaction and refuses,
/// concealed, a namespace that is not the tenant's or not Active. The deadline is the dispatch's own, cut to
/// [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): `origin` is not CP-023 under `0x0101`; the allow is for another action or cluster;
///   this instance is not an admitted storage instance.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
// SEAM-14 INV-AUZ-22: only an explicit, typed allow of this exact write grants; SEAM-14 INV-AUZ-34: CP-023, now
#[cfg(feature = "namespace-profile-mint")]
pub fn mint_tenant_user_create_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    allow: SystemWriteAllow,
    cluster: ClusterId,
    target: TenantUserTarget,
    deadline: Deadline,
) -> Result<TenantUserCreateGrant, DomainError> {
    // SEAM-03 INV-MD-02: kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "tenant user create grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-15: the create action on this cluster's System target, nothing else
    if allow.action().as_str() != TENANT_USERS_CREATE_ACTION || allow.cluster() != cluster {
        tracing::warn!(
            "tenant user create grant refused: the allow is for another action or cluster"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(TenantUserCreateGrant::mint(
        &SEAL,
        allow,
        target,
        local.issuer,
        deadline,
    ))
}

/// (S3.6 slice 3) The one action an add-credential [`TenantUserCreateGrant`] is minted for: `mgmt:` + SEAM-17's
/// `tenants.users.s3_credentials.create` (`nv_stx_auth::catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE`; the
/// kernel has no `nv-stx-auth` edge, a test compares them).
#[cfg(feature = "namespace-profile-mint")]
pub const TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION: &str =
    "mgmt:tenants.users.s3_credentials.create";

/// (S3.6 slice 3, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`; SEAM-03 owner nv-stx's ruling Q1 of
/// 20 November 2026, SEAM-14 owner nv-stx7's ruling Q2) The one-use add-credential [`TenantUserCreateGrant`] (its op
/// [`TenantUserGrantOp::AddS3Credential`] naming `user`) one forwarded `metadata.tenant_user.s3_credential.create`
/// dispatch writes one more S3 credential of an existing principal under
/// (`MetadataScope::for_tenant_user_s3_credential_create`, purpose `PrincipalAdmin`). Exactly as
/// [`mint_tenant_user_create_grant`], but the allow's action must be [`TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION`]:
/// so a create-user allow never mints an add-credential grant, nor the reverse. `user` is the route's path parameter,
/// not read here: CP-019 point-reads, locked, that principal's mirror in the grant's namespace and refuses, concealed, a
/// user that is absent, not an Active member, or not homed in the grant's tenant.
///
/// # Errors
/// As [`mint_tenant_user_create_grant`].
// SEAM-14 INV-AUZ-22: only an explicit, typed allow of this exact write grants; SEAM-14 INV-AUZ-34: CP-023, now
#[cfg(feature = "namespace-profile-mint")]
#[allow(clippy::too_many_arguments)]
pub fn mint_tenant_user_s3_credential_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    allow: SystemWriteAllow,
    cluster: ClusterId,
    target: TenantUserTarget,
    user: nv_stx_types::id::PrincipalId,
    deadline: Deadline,
) -> Result<TenantUserCreateGrant, DomainError> {
    // SEAM-03 INV-MD-02: kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "tenant user credential grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-15: the add-credential action on this cluster's System target, nothing else (never the create's)
    if allow.action().as_str() != TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION
        || allow.cluster() != cluster
    {
        tracing::warn!(
            "tenant user credential grant refused: the allow is for another action or cluster"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(TenantUserCreateGrant::mint_s3_credential(
        &SEAL,
        allow,
        target,
        user,
        local.issuer,
        deadline,
    ))
}

/// (S3.6 slice 4) The one action a revoke-credential [`TenantUserCreateGrant`] is minted for: `mgmt:` + SEAM-17's
/// `tenants.users.s3_credentials.revoke` (`nv_stx_auth::catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE`; the
/// kernel has no `nv-stx-auth` edge, a test compares them).
#[cfg(feature = "namespace-profile-mint")]
pub const TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION: &str =
    "mgmt:tenants.users.s3_credentials.revoke";

/// (S3.6 slice 4, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`; SEAM-03 owner
/// nv-stx's ruling 14a Q1 of 20 November 2026, SEAM-14 owner nv-stx7's ruling 14b Q2) The one-use revoke-credential
/// [`TenantUserCreateGrant`] (its op [`TenantUserGrantOp::RevokeS3Credential`] naming `user` and `credential`) one
/// forwarded `metadata.tenant_user.s3_credential.revoke` dispatch revokes one S3 credential under
/// (`MetadataScope::for_tenant_user_s3_credential_revoke`, purpose `PrincipalAdmin`). Exactly as
/// [`mint_tenant_user_create_grant`], but the allow's action must be [`TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION`]: so
/// neither a create-user nor an add-credential allow mints a revoke grant, nor the reverse. `user` and `credential` are
/// the route's path parameters, not read here: CP-019 point-reads, locked, the credential's `0x45`, the `0x08` it names
/// and the user's mirror in the grant's namespace, and refuses, concealed, any that is absent or names another.
///
/// # Errors
/// As [`mint_tenant_user_create_grant`].
// SEAM-14 INV-AUZ-22: only an explicit, typed allow of this exact write grants; SEAM-14 INV-AUZ-34: CP-023, now
#[cfg(feature = "namespace-profile-mint")]
#[allow(clippy::too_many_arguments)]
pub fn mint_tenant_user_s3_credential_revoke_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    origin: DispatchOriginRef<'_>,
    allow: SystemWriteAllow,
    cluster: ClusterId,
    target: TenantUserTarget,
    user: nv_stx_types::id::PrincipalId,
    credential: nv_stx_types::id::CredentialId,
    deadline: Deadline,
) -> Result<TenantUserCreateGrant, DomainError> {
    // SEAM-03 INV-MD-02: kernel-minted for CP-023's forwarded dispatch only
    let cp_023 = DispatchOriginRef::Provider {
        code: METADATA_DISPATCH_HOST_METHOD,
        provider: INGRESS_GROUPS_READ_PROVIDER,
    };
    if origin != cp_023 {
        tracing::warn!(
            ?origin,
            "tenant user credential revoke grant refused: the dispatch is not CP-023's"
        );
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-15: the revoke action on this cluster's System target, nothing else (never the create's or add's)
    if allow.action().as_str() != TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION
        || allow.cluster() != cluster
    {
        tracing::warn!(
            "tenant user credential revoke grant refused: the allow is for another action or cluster"
        );
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let now = std::time::Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: the grant lives no longer than the dispatch, and never more than NAMESPACE_PROFILE_GRANT_MAX
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    Ok(TenantUserCreateGrant::mint_s3_credential_revoke(
        &SEAL,
        allow,
        target,
        user,
        credential,
        local.issuer,
        deadline,
    ))
}

/// S6.25 (F) (SEAM-14 ruling item 2 and condition 1): re-check `grant` against the live view before ONE page. It passes
/// only while the minting storage instance is still admitted at the same admission, the namespace is still present
/// and `Active`, and its namespace epoch and policy generation still equal the grant's; the answer is the
/// [`OutboxScanPass`] that page's delivery scope is built from (`MetadataScope::for_feed_delivery`), consumed by it.
/// On a refusal the caller drops the grant and stops scanning the namespace; a new grant is minted at the next start
/// or commit, never widened from this one.
///
/// # Errors
/// - `ScopeMismatch` (concealed): `local` is not the grant's minter or not an admitted storage instance, or the
///   namespace is no longer present or not `Active`.
/// - `StaleGeneration`: the admission moved, the namespace epoch or the policy generation advanced, or the grant's
///   deadline passed.
// SEAM-14 INV-AUZ-30: S6.25 (F) ruling 2, revalidated before every page, never widened
#[cfg(feature = "outbox-scan-mint")]
pub fn revalidate_outbox_scan<'g>(
    live: &dyn LiveAuthority,
    local: &LocalService,
    grant: &'g OutboxScanGrant,
) -> Result<OutboxScanPass<'g>, DomainError> {
    if local.issuer != grant.minted_by() {
        return Err(DomainError::ScopeMismatch);
    }
    storage_admitted_now(live, local)?;
    let ns = live
        .namespace(&grant.scope())
        .ok_or(DomainError::ScopeMismatch)?;
    if ns.namespace_epoch != grant.namespace_epoch()
        || ns.policy_generation != grant.policy_generation()
    {
        return Err(DomainError::StaleGeneration);
    }
    if grant.deadline().expired(std::time::Instant::now()) {
        return Err(DomainError::StaleGeneration);
    }
    Ok(OutboxScanPass::new(&SEAL, grant))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nv_stx_types::generation::{
        AdmissionGeneration, CredentialGeneration, EndpointGeneration, FencingCounter,
        ProfileVersion,
    };
    use nv_stx_types::id::{
        AdmissionId, ClusterId, CredentialId, EndpointId, LockSessionId, NamespaceId,
        NamespaceProfileId, NodeId, PrincipalId, TenantId,
    };
    use nv_stx_types::name::ObjectKey;
    use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalHome, PrincipalKind};
    use nv_stx_types::profile::TrustClass;
    use nv_stx_types::topology::ServiceRole;
    use nv_stx_types::version::PublicVersionSelector;
    use std::time::{Duration, Instant};

    fn ns(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes([1; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        }
    }

    fn authority(n: u8, epoch: u64) -> AuthenticatedNamespaceAuthority {
        authority_as(
            n,
            epoch,
            AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        )
    }

    fn authority_as(n: u8, epoch: u64, scope: AuthorityScope) -> AuthenticatedNamespaceAuthority {
        AuthenticatedNamespaceAuthority::for_test(
            ns(n),
            Some(EndpointBinding {
                endpoint: EndpointId::from_bytes([5; 16]).unwrap(),
                generation: EndpointGeneration::new(1).unwrap(),
            }),
            PrincipalContext {
                principal: PrincipalId::from_bytes([6; 16]).unwrap(),
                kind: PrincipalKind::LocalUser,
                home: PrincipalHome::Tenant(TenantId::from_bytes([1; 16]).unwrap()),
                credential: CredentialRef {
                    id: CredentialId::from_bytes([7; 16]).unwrap(),
                    generation: CredentialGeneration::new(1).unwrap(),
                },
                authority: scope,
            },
            NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
                profile_version: ProfileVersion::new(3).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            PolicyGeneration::new(4).unwrap(),
            StorageFormatVersion(1),
            NamespaceEpoch::new(epoch).unwrap(),
        )
    }

    fn local() -> LocalService {
        let issuer = ServiceInstanceRef {
            node: NodeId::from_bytes([8; 16]).unwrap(),
            role: ServiceRole::Storage,
        };
        LocalService {
            issuer,
            admission: AdmissionRef {
                admission: AdmissionId::from_bytes([10; 16]).unwrap(),
                generation: AdmissionGeneration::new(1).unwrap(),
                service: issuer,
            },
        }
    }

    fn parts(target: u8) -> RequestParts {
        RequestParts {
            request_id: RequestId::from_bytes([11; 16]).unwrap(),
            target_scope: ns(target),
            operation: OperationCode(1),
            access: AccessClass::Read,
            bucket: None,
            object: None,
            authorized_range: None,
            writer: None,
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        }
    }

    /// PRESERVE: the matching request yields a context whose scope, principal and profile are the authority's.
    #[test]
    fn ct_dm_09_context_comes_from_the_authority() {
        let a = authority(2, 1);
        let c = mint_request_context(&a, &local(), parts(2)).unwrap();
        assert_eq!(c.scope(), a.scope());
        assert_eq!(c.principal().principal, a.principal.principal);
        assert_eq!(c.profile().trust_class, TrustClass::TrustedInfrastructure);
        assert_eq!(c.fencing().namespace_epoch, NamespaceEpoch::new(1).unwrap());
        assert_eq!(c.issuer(), local().issuer);
    }

    /// DENY: a request addressing another namespace is refused with the concealed ownership error; nothing is minted.
    #[test]
    fn ct_dm_09_foreign_namespace_is_refused() {
        let e = mint_request_context(&authority(2, 1), &local(), parts(3)).unwrap_err();
        assert_eq!(e, DomainError::ScopeMismatch);
    }

    /// DENY: a writer fence from another namespace epoch is stale. PRESERVE: the current epoch's fence is carried.
    #[test]
    fn ct_dm_09_writer_fence_must_match_the_epoch() {
        let fence = |epoch| WriterFenceRef {
            identity_digest: [1; 32],
            fencing_counter: FencingCounter::new(1).unwrap(),
            session: LockSessionId::from_bytes([12; 16]).unwrap(),
            namespace_epoch: NamespaceEpoch::new(epoch).unwrap(),
        };
        let mut p = parts(2);
        p.writer = Some(fence(1));
        assert_eq!(
            mint_request_context(&authority(2, 2), &local(), p.clone()).unwrap_err(),
            DomainError::StaleGeneration
        );
        let c = mint_request_context(&authority(2, 1), &local(), p).unwrap();
        assert_eq!(c.fencing().writer, Some(fence(1)));
    }

    /// DENY: an object without a bucket is refused. Narrowing: a sub-range is kept, a wider range and another access
    /// class are `ContextWidening`.
    #[test]
    fn ct_dm_09_object_needs_bucket_and_context_only_narrows() {
        let mut p = parts(2);
        p.object = Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            selector: PublicVersionSelector::Current,
        });
        assert_eq!(
            mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
            DomainError::ScopeMismatch
        );
        let mut p = parts(2);
        p.authorized_range = ByteRange::new(0, 100);
        let c = mint_request_context(&authority(2, 1), &local(), p).unwrap();
        let sub = ByteRange::new(10, 20).unwrap();
        assert_eq!(
            c.narrowed(Some(sub), None).unwrap().authorized_range(),
            Some(&sub)
        );
        assert_eq!(
            c.narrowed(ByteRange::new(50, 200), None).unwrap_err(),
            DomainError::ContextWidening
        );
        assert_eq!(
            c.narrowed(None, Some(AccessClass::Write)).unwrap_err(),
            DomainError::ContextWidening
        );
        assert!(c.narrowed(None, Some(AccessClass::Read)).is_ok());
    }

    fn owned_bucket(n: u8, b: u8) -> OwnedBucket {
        use nv_stx_types::id::BucketId;
        OwnedBucket {
            scope: BucketScope {
                ns: ns(n),
                bucket: BucketId::from_bytes([b; 16]).unwrap(),
            },
            context: bucket_ctx(b),
        }
    }

    /// The fresh read a job context is built from: another profile and policy generation than the source's.
    fn fresh(n: u8, epoch: u64, b: u8) -> JobAuthorityRead {
        JobAuthorityRead {
            profile: NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([0x29; 16]).unwrap(),
                profile_version: ProfileVersion::new(8).unwrap(),
                trust_class: TrustClass::TrustedInfrastructure,
            },
            policy_generation: PolicyGeneration::new(9).unwrap(),
            storage_format: StorageFormatVersion(1),
            namespace_epoch: NamespaceEpoch::new(epoch).unwrap(),
            bucket: owned_bucket(n, b),
        }
    }

    fn job() -> ExtensionJobPrincipal {
        ExtensionJobPrincipal {
            principal: PrincipalId::from_bytes([0x3A; 16]).unwrap(),
        }
    }

    /// WP-D2-05 slice 1 (XO ruling, 9 November 2026). ALLOW: a job context keeps only the source's tenant, namespace
    /// and epoch; the profile, policy generation and bucket are the fresh read's, the principal is the job's own
    /// (never the requester's), there is no endpoint, and the request ID is the new one. DENY: an epoch that moved since
    /// the source and an output bucket of another namespace mint nothing. (A source under node authority cannot be
    /// minted at all, so that refusal is a second fence.)
    #[test]
    fn a_job_context_keeps_only_the_source_namespace_and_epoch() {
        let mut p = parts(2);
        p.bucket = Some(owned_bucket(2, 4));
        let source = mint_request_context(&authority(2, 5), &local(), p).unwrap();
        let rid = RequestId::from_bytes([0x44; 16]).unwrap();
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(30));
        let c = mint_job_context(&local(), &source, job(), fresh(2, 5, 4), rid, deadline).unwrap();
        assert_eq!(*c.scope(), ns(2));
        assert_eq!(c.fencing().namespace_epoch, NamespaceEpoch::new(5).unwrap());
        assert_eq!(c.profile().profile_id.as_bytes(), &[0x29; 16]);
        assert_eq!(c.policy_generation(), PolicyGeneration::new(9).unwrap());
        assert_eq!(c.principal().kind, PrincipalKind::ExtensionJob);
        assert_eq!(c.principal().principal.as_bytes(), &[0x3A; 16]);
        assert_ne!(c.principal().principal, source.principal().principal);
        assert_eq!(c.principal().home, PrincipalHome::Tenant(ns(2).tenant));
        assert!(c.endpoint().is_none());
        assert_eq!(c.request_id(), rid);
        assert_eq!(
            c.bucket().map(|b| b.bucket),
            Some(owned_bucket(2, 4).context.bucket)
        );
        // DENY: the namespace epoch moved (a revocation or rotation between the event and the publication)
        assert_eq!(
            mint_job_context(&local(), &source, job(), fresh(2, 6, 4), rid, deadline).unwrap_err(),
            DomainError::StaleGeneration
        );
        // DENY: an output bucket another namespace owns
        assert_eq!(
            mint_job_context(&local(), &source, job(), fresh(3, 5, 4), rid, deadline).unwrap_err(),
            DomainError::ScopeMismatch
        );
    }

    /// S4.18 T2-1c-1 (SEAM-02/05 rulings, nv-stx; SEAM-14, nv-stx7). ALLOW: a backup write context is the ticket's
    /// tenant, namespace and epoch, the fresh read's bucket, the backup writer principal homed in the tenant, PutObject
    /// and Write, no endpoint or object. DENY: a moved epoch, the loopback bucket of another namespace and a node
    /// authority mint nothing.
    #[test]
    fn a_backup_write_context_is_the_tickets_namespace_and_epoch_only() {
        use nv_stx_types::canon::Cbe as _;
        let ticket = |epoch: u64, authority: AuthorityScope| BackupTicketAuthority {
            scope: ns(2),
            namespace_epoch: NamespaceEpoch::new(epoch).unwrap(),
            authority,
            principal: PrincipalId::from_bytes([0x6B; 16]).unwrap(),
        };
        let cluster = AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap());
        let rid = RequestId::from_bytes([0x45; 16]).unwrap();
        let deadline = Deadline::after(Instant::now(), Duration::from_secs(30));
        let c =
            mint_backup_write_context(&local(), ticket(5, cluster), fresh(2, 5, 4), rid, deadline)
                .unwrap();
        assert_eq!(*c.scope(), ns(2));
        assert_eq!(c.fencing().namespace_epoch, NamespaceEpoch::new(5).unwrap());
        assert_eq!(c.principal().kind, PrincipalKind::BackupWriter);
        assert_eq!(c.principal().principal.as_bytes(), &[0x6B; 16]);
        assert_eq!(c.principal().home, PrincipalHome::Tenant(ns(2).tenant));
        assert_eq!(c.operation(), op::PUT_OBJECT);
        assert_eq!(c.access(), AccessClass::Write);
        assert!(c.endpoint().is_none() && c.object().is_none());
        assert_eq!(
            c.bucket().map(|b| b.bucket),
            Some(owned_bucket(2, 4).context.bucket)
        );
        // DENY: a moved epoch publishes nothing (nothing is minted)
        assert_eq!(
            mint_backup_write_context(&local(), ticket(5, cluster), fresh(2, 6, 4), rid, deadline)
                .unwrap_err(),
            DomainError::StaleGeneration
        );
        // DENY: a loopback bucket another namespace owns
        assert_eq!(
            mint_backup_write_context(&local(), ticket(5, cluster), fresh(3, 5, 4), rid, deadline)
                .unwrap_err(),
            DomainError::ScopeMismatch
        );
        // DENY: a node authority never acts at namespace scope
        let node = AuthorityScope::Node(NodeId::from_bytes([7; 16]).unwrap());
        assert_eq!(
            mint_backup_write_context(&local(), ticket(5, node), fresh(2, 5, 4), rid, deadline)
                .unwrap_err(),
            DomainError::ScopeMismatch
        );
        // DENY (SEAM-14 write-only): its context can never be carried to another hop
        let claim = c.to_claim();
        assert_eq!(
            ContextClaim::from_cbe_slice(&claim.to_cbe_vec()).map(|_| ()),
            Err(DomainError::MalformedEncoding)
        );
    }

    /// MEDIUM 1 of the #360 review. PRESERVE: a bucket owned by the authority's namespace binds. DENY: a bucket owned
    /// by another namespace, or whose context names another bucket ID, is the concealed `ScopeMismatch`, so a bucket
    /// ID alone never proves ownership (INV-DM-03, INV-DM-18).
    #[test]
    fn ct_dm_09_bucket_must_be_owned_by_the_authoritys_namespace() {
        let mint_with = |b: OwnedBucket| {
            let mut p = parts(2);
            p.bucket = Some(b);
            mint_request_context(&authority(2, 1), &local(), p)
        };
        let c = mint_with(owned_bucket(2, 20)).unwrap();
        assert_eq!(
            c.bucket().map(|b| b.bucket),
            Some(owned_bucket(2, 20).scope.bucket)
        );
        assert_eq!(
            mint_with(owned_bucket(3, 20)).unwrap_err(),
            DomainError::ScopeMismatch
        );
        let mut mismatched = owned_bucket(2, 20);
        mismatched.context = bucket_ctx(21);
        assert_eq!(
            mint_with(mismatched).unwrap_err(),
            DomainError::ScopeMismatch
        );
    }

    /// CT-DM-03 (SEAM-02 INV-DM-03, parent-chain half): IDs a request body names count only under the authority's own
    /// parent chain. DENY: the authority's namespace ID under another tenant, as the target or as a bucket's owner, is
    /// the concealed `ScopeMismatch`, so an ID that matches byte for byte never proves its chain. PRESERVE: the same
    /// IDs under the authority's own tenant mint.
    #[test]
    fn ct_dm_03_ids_under_another_parent_chain_are_refused() {
        let foreign_tenant = NamespaceScope {
            tenant: TenantId::from_bytes([2; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
        };
        let a = authority(2, 1);
        // DENY: the target namespace ID is the authority's, its tenant is not.
        let mut p = parts(2);
        p.target_scope = foreign_tenant;
        assert_eq!(
            mint_request_context(&a, &local(), p).unwrap_err(),
            DomainError::ScopeMismatch
        );
        // DENY: a bucket whose owner is the authority's namespace ID under another tenant.
        let mut b = owned_bucket(2, 20);
        b.scope.ns = foreign_tenant;
        let mut p = parts(2);
        p.bucket = Some(b);
        assert_eq!(
            mint_request_context(&a, &local(), p).unwrap_err(),
            DomainError::ScopeMismatch
        );
        // PRESERVE: the same IDs under the authority's own tenant.
        let mut p = parts(2);
        p.bucket = Some(owned_bucket(2, 20));
        let c = mint_request_context(&a, &local(), p).unwrap();
        assert_eq!(c.scope(), a.scope());
    }

    /// MEDIUM 2 of the #360 review, SEAM-14 INV-AUZ-13. DENY: a principal acting under node authority never gets a
    /// namespace context. PRESERVE: the same principal under cluster authority does.
    #[test]
    fn ct_dm_09_node_authority_never_acts_in_a_namespace() {
        let node = AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap());
        assert_eq!(
            mint_request_context(&authority_as(2, 1, node), &local(), parts(2)).unwrap_err(),
            DomainError::ScopeMismatch
        );
        assert!(mint_request_context(&authority(2, 1), &local(), parts(2)).is_ok());
    }

    fn bucket_ctx(b: u8) -> BucketContext {
        use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
        use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
        use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
        use nv_stx_types::profile::Selection;
        BucketContext {
            bucket: BucketId::from_bytes([b; 16]).unwrap(),
            bucket_generation: BucketGeneration::new(1).unwrap(),
            pipeline_generation: PipelineGeneration::new(1).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes([14; 16]).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes([15; 16]).unwrap(),
            },
        }
    }

    fn resolved(n: u8, b: u8, key: &[u8]) -> nv_stx_types::version::ResolvedVersion {
        resolved_as(n, b, key, nv_stx_types::version::PublicVersionId::Null)
    }

    fn resolved_as(
        n: u8,
        b: u8,
        key: &[u8],
        public: nv_stx_types::version::PublicVersionId,
    ) -> nv_stx_types::version::ResolvedVersion {
        use nv_stx_types::handle::LogicalLength;
        use nv_stx_types::id::{BucketId, InternalGenerationId, ManifestId};
        use nv_stx_types::scope::BucketScope;
        use nv_stx_types::version::{
            ObjectIdentity, ObjectVersionIdentity, ResolvedVersion, VersionKind, VersionSeq,
        };
        let id = ObjectVersionIdentity::new(
            &super::SEAL,
            ObjectIdentity {
                bucket: BucketScope {
                    ns: ns(n),
                    bucket: BucketId::from_bytes([b; 16]).unwrap(),
                },
                key: ObjectKey::from_wire_bytes(key).unwrap(),
            },
            InternalGenerationId::from_bytes([16; 16]).unwrap(),
        );
        ResolvedVersion::new(
            &super::SEAL,
            id,
            VersionSeq::new(1).unwrap(),
            public,
            VersionKind::Object,
            Some(ManifestId::from_bytes([17; 16]).unwrap()),
            Some(LogicalLength::new(10)),
        )
        .unwrap()
    }

    /// PRESERVE: a version of the context's own namespace, bucket and key binds, and `object_version` then names it.
    /// DENY: another namespace, bucket or key is the concealed `ScopeMismatch`; re-resolving is `ContextWidening`.
    #[test]
    fn ct_dm_09_with_resolved_binds_only_the_same_object() {
        let ctx = || {
            let mut p = parts(2);
            p.bucket = Some(owned_bucket(2, 20));
            p.object = Some(ObjectTarget::Unresolved {
                key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
                selector: PublicVersionSelector::Current,
            });
            Arc::unwrap_or_clone(mint_request_context(&authority(2, 1), &local(), p).unwrap())
        };
        let good = ctx()
            .with_resolved(&super::SEAL, resolved(2, 20, b"photos/a.jpg"))
            .unwrap();
        assert_eq!(
            good.object_version().map(|v| v.object().key.as_bytes()),
            Some(&b"photos/a.jpg"[..])
        );
        for (n, b, k) in [
            (3, 20, &b"photos/a.jpg"[..]),
            (2, 21, &b"photos/a.jpg"[..]),
            (2, 20, &b"photos/b.jpg"[..]),
        ] {
            assert_eq!(
                ctx()
                    .with_resolved(&super::SEAL, resolved(n, b, k))
                    .unwrap_err(),
                DomainError::ScopeMismatch,
                "{n} {b}"
            );
        }
        assert_eq!(
            good.with_resolved(&super::SEAL, resolved(2, 20, b"photos/a.jpg"))
                .unwrap_err(),
            DomainError::ContextWidening
        );
    }

    /// SEAM-02 0.33 (T3a, nv-stx's ruling; the K-CAP follow-up's plan-check H1): the request's selector must name the
    /// version it binds. DENY, the concealed `ScopeMismatch`: `Id(t)` resolved to `Versioned(u)`, `Id(t)` resolved to
    /// `Null`, and `Null` resolved to `Versioned(t)`. PRESERVE: `Id(t)` to `Versioned(t)`, `Null` to `Null`, and
    /// `Current` to either. Order (condition 2): a context already resolved stays `ContextWidening`, even when the second
    /// version would also mismatch its selector.
    #[test]
    fn ct_dm_09_the_selector_must_name_the_resolved_version() {
        use nv_stx_types::id::InternalGenerationId;
        use nv_stx_types::version::{PublicVersionId, VersionToken};
        let t = VersionToken::of(InternalGenerationId::from_bytes([16; 16]).unwrap());
        let u = VersionToken::of(InternalGenerationId::from_bytes([18; 16]).unwrap());
        let ctx = |selector: PublicVersionSelector| {
            let mut p = parts(2);
            p.bucket = Some(owned_bucket(2, 20));
            p.object = Some(ObjectTarget::Unresolved {
                key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
                selector,
            });
            Arc::unwrap_or_clone(mint_request_context(&authority(2, 1), &local(), p).unwrap())
        };
        let bind = |selector, public| {
            ctx(selector).with_resolved(&super::SEAL, resolved_as(2, 20, b"photos/a.jpg", public))
        };
        for (selector, public) in [
            (PublicVersionSelector::Id(t), PublicVersionId::Versioned(u)),
            (PublicVersionSelector::Id(t), PublicVersionId::Null),
            (PublicVersionSelector::Null, PublicVersionId::Versioned(t)),
        ] {
            assert_eq!(
                bind(selector, public).unwrap_err(),
                DomainError::ScopeMismatch,
                "{selector:?} resolved to {public:?}"
            );
        }
        for (selector, public) in [
            (PublicVersionSelector::Id(t), PublicVersionId::Versioned(t)),
            (PublicVersionSelector::Null, PublicVersionId::Null),
            (PublicVersionSelector::Current, PublicVersionId::Null),
            (
                PublicVersionSelector::Current,
                PublicVersionId::Versioned(t),
            ),
        ] {
            // R4: the request's selector is there before resolution and survives it unchanged
            assert_eq!(ctx(selector).selector(), Some(selector));
            let c = bind(selector, public).unwrap();
            assert!(c.object_version().is_some(), "{selector:?} to {public:?}");
            assert_eq!(c.selector(), Some(selector), "{selector:?} kept");
            // ... and in the context's claim (SEAM-02 0.33, code 0x0003)
            assert!(
                matches!(
                    c.to_claim().object,
                    Some(ObjectTargetClaim::Resolved { selector: s, .. }) if s == selector
                ),
                "{selector:?} in the claim"
            );
        }
        let once = bind(PublicVersionSelector::Id(t), PublicVersionId::Versioned(t)).unwrap();
        assert_eq!(
            once.with_resolved(
                &super::SEAL,
                resolved_as(2, 20, b"photos/a.jpg", PublicVersionId::Versioned(u))
            )
            .unwrap_err(),
            DomainError::ContextWidening
        );
    }

    /// DENY: an admission belonging to another instance is refused.
    #[test]
    fn ct_dm_09_admission_must_be_the_issuers() {
        let mut l = local();
        l.admission.service = ServiceInstanceRef {
            node: NodeId::from_bytes([13; 16]).unwrap(),
            role: ServiceRole::Storage,
        };
        assert_eq!(
            mint_request_context(&authority(2, 1), &l, parts(2)).unwrap_err(),
            DomainError::ScopeMismatch
        );
    }

    /// SEAM-03 §3.7a, kernel side (nv-stx-metadata cannot mint a context): `MetadataScope::from_verified` takes
    /// every field from the kernel-minted context, one to one. PRESERVE: tenant and namespace from `ctx.scope()`,
    /// principal, policy generation, the fencing's namespace epoch and the deadline; a `Kernel`, namespace-domain
    /// scope. Two namespaces' contexts give two scopes that differ in exactly the namespace.
    #[test]
    fn md_scope_from_verified_maps_the_context_field_for_field() {
        use nv_stx_metadata::authority::{AuthorityKind, MetadataScope, ScopePurpose};
        use nv_stx_metadata::key::DomainClass;
        let a = authority(2, 7);
        let ctx = mint_request_context(&a, &local(), parts(2)).unwrap();
        let s = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
        assert_eq!(s.tenant_id(), Some(ctx.scope().tenant));
        assert_eq!(s.namespace_id(), Some(ctx.scope().namespace));
        assert_eq!(s.principal(), Some(ctx.principal()));
        assert_eq!(s.policy_generation(), ctx.policy_generation());
        assert_eq!(s.namespace_epoch(), ctx.fencing().namespace_epoch);
        assert_eq!(s.namespace_epoch(), NamespaceEpoch::new(7).unwrap());
        assert_eq!(s.deadline(), ctx.deadline());
        assert_eq!(s.authority(), AuthorityKind::Kernel);
        assert_eq!(s.domain(), DomainClass::Namespace);
        assert_eq!(s.purpose(), ScopePurpose::ObjectIo);
        // another namespace's context: same tenant, another namespace, never the first one's
        let other = mint_request_context(&authority(3, 7), &local(), parts(3)).unwrap();
        let t = MetadataScope::from_verified(&other, ScopePurpose::ObjectIo).unwrap();
        assert_eq!(t.tenant_id(), s.tenant_id());
        assert_ne!(t.namespace_id(), s.namespace_id());
        assert_eq!(t.namespace_id(), Some(ns(3).namespace));
    }

    /// DENY (SEAM-03 §3.7a): every purpose other than `ObjectIo` is refused with `MD_SCOPE_VIOLATION`, from the
    /// same kernel-minted context that `ObjectIo` accepts.
    #[test]
    fn md_scope_from_verified_refuses_every_other_purpose() {
        use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
        let ctx = mint_request_context(&authority(2, 1), &local(), parts(2)).unwrap();
        assert!(MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).is_ok());
        for purpose in [
            ScopePurpose::LbAdapter,
            ScopePurpose::Catalog,
            ScopePurpose::Management,
            ScopePurpose::BackupRead,
            ScopePurpose::Export,
            ScopePurpose::Restore,
            ScopePurpose::GcPlanning,
            ScopePurpose::MeteringReconcile,
            // 0.32: BucketAdmin comes only from for_bucket_admin, which checks the operation
            ScopePurpose::BucketAdmin,
        ] {
            let e = MetadataScope::from_verified(&ctx, purpose).unwrap_err();
            assert_eq!(
                e.code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION,
                "{purpose:?}"
            );
        }
    }

    /// SEAM-03 0.32 §3.6.1, kernel side: `MetadataScope::for_bucket_admin` over kernel-minted contexts. PRESERVE: a
    /// CreateBucket (op 2, no bucket in the context) and a DeleteBucket (op 3) context each give a `BucketAdmin` scope
    /// that takes every field from the context as `from_verified` does, the operation included. DENY: the same
    /// context with PutObject (op 20) or ListBuckets (op 1) is refused with `MD_SCOPE_VIOLATION`.
    #[test]
    fn md_scope_for_bucket_admin_admits_create_and_delete_only() {
        use nv_stx_metadata::authority::{
            AuthorityKind, MetadataScope, OP_CREATE_BUCKET, OP_DELETE_BUCKET, ScopePurpose,
        };
        use nv_stx_metadata::key::DomainClass;
        let a = authority(2, 7);
        let with_op = |op: u16, access: AccessClass| {
            let mut p = parts(2);
            p.operation = OperationCode(op);
            p.access = access;
            mint_request_context(&a, &local(), p).unwrap()
        };
        // independent oracle: SEAM-07 §3.9's codes, written as literals
        assert_eq!(OP_CREATE_BUCKET, OperationCode(2));
        assert_eq!(OP_DELETE_BUCKET, OperationCode(3));
        for op in [2u16, 3] {
            let ctx = with_op(op, AccessClass::Write);
            assert!(ctx.bucket().is_none(), "the create context names no bucket");
            let s = MetadataScope::for_bucket_admin(&ctx).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::BucketAdmin, "op {op}");
            assert_eq!(s.operation(), Some(OperationCode(op)));
            assert_eq!(s.tenant_id(), Some(ctx.scope().tenant));
            assert_eq!(s.namespace_id(), Some(ctx.scope().namespace));
            assert_eq!(s.principal(), Some(ctx.principal()));
            assert_eq!(s.policy_generation(), ctx.policy_generation());
            assert_eq!(s.namespace_epoch(), ctx.fencing().namespace_epoch);
            assert_eq!(s.deadline(), ctx.deadline());
            assert_eq!(s.authority(), AuthorityKind::Kernel);
            assert_eq!(s.domain(), DomainClass::Namespace);
        }
        for op in [20u16, 1, 0, 4] {
            let ctx = with_op(op, AccessClass::Write);
            let e = MetadataScope::for_bucket_admin(&ctx).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION, "op {op}");
        }
        // from_verified carries the context's operation too (PRESERVE pair of the field)
        let put = with_op(20, AccessClass::Write);
        let s = MetadataScope::from_verified(&put, ScopePurpose::ObjectIo).unwrap();
        assert_eq!(s.operation(), Some(OperationCode(20)));
    }

    /// S1.14 task 3: the kernel's `op::CREATE_PRINCIPAL` and nv-stx-metadata's `OP_CREATE_PRINCIPAL` are one code, 55
    /// (the literal is the independent oracle; CT-AUZ-68 compares the kernel's with `S3OperationId` too). PRESERVE: a
    /// kernel-minted context of that operation gives a `PrincipalAdmin` scope carrying it. DENY: CreateBucket's context
    /// and the old management-range code 0x8001 never open one.
    #[test]
    fn md_scope_for_principal_admin_takes_the_kernels_create_principal_code() {
        use nv_stx_metadata::authority::{MetadataScope, OP_CREATE_PRINCIPAL, ScopePurpose};
        assert_eq!(op::CREATE_PRINCIPAL, OP_CREATE_PRINCIPAL);
        assert_eq!(op::CREATE_PRINCIPAL, OperationCode(55));
        let a = authority(2, 7);
        let with_op = |op: OperationCode| {
            let mut p = parts(2);
            p.operation = op;
            p.access = AccessClass::Admin;
            mint_request_context(&a, &local(), p).unwrap()
        };
        let s = MetadataScope::for_principal_admin(&with_op(op::CREATE_PRINCIPAL)).unwrap();
        assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
        assert_eq!(s.operation(), Some(op::CREATE_PRINCIPAL));
        for other in [op::CREATE_BUCKET, OperationCode(0x8001)] {
            let e = MetadataScope::for_principal_admin(&with_op(other)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION, "{other:?}");
        }
    }

    /// S4.7: the kernel's four identity-mapping codes are nv-stx-metadata's, 65-68 (literals as the independent
    /// oracle). PRESERVE: a kernel-minted context of each opens an `IdentityAdmin` scope carrying it. DENY: the
    /// principal create's and CreateBucket's contexts never open one, and an identity-mapping context never opens a
    /// `PrincipalAdmin` scope.
    #[test]
    fn md_scope_for_identity_admin_takes_the_kernels_identity_mapping_codes() {
        use nv_stx_metadata::authority::{
            MetadataScope, OP_DELETE_IDENTITY_MAPPING, OP_GET_IDENTITY_MAPPING,
            OP_LIST_IDENTITY_MAPPINGS, OP_PUT_IDENTITY_MAPPING, ScopePurpose,
        };
        let pairs = [
            (op::PUT_IDENTITY_MAPPING, OP_PUT_IDENTITY_MAPPING, 65),
            (op::GET_IDENTITY_MAPPING, OP_GET_IDENTITY_MAPPING, 66),
            (op::DELETE_IDENTITY_MAPPING, OP_DELETE_IDENTITY_MAPPING, 67),
            (op::LIST_IDENTITY_MAPPINGS, OP_LIST_IDENTITY_MAPPINGS, 68),
        ];
        let a = authority(2, 7);
        let with_op = |op: OperationCode| {
            let mut p = parts(2);
            p.operation = op;
            p.access = AccessClass::Admin;
            mint_request_context(&a, &local(), p).unwrap()
        };
        for (kernel, md, code) in pairs {
            assert_eq!(kernel, md);
            assert_eq!(kernel, OperationCode(code));
            let s = MetadataScope::for_identity_admin(&with_op(kernel)).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::IdentityAdmin);
            assert_eq!(s.operation(), Some(kernel));
            let e = MetadataScope::for_principal_admin(&with_op(kernel)).unwrap_err();
            assert_eq!(
                e.code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION,
                "{kernel:?}"
            );
        }
        for other in [op::CREATE_PRINCIPAL, op::CREATE_BUCKET] {
            let e = MetadataScope::for_identity_admin(&with_op(other)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION, "{other:?}");
        }
    }

    /// S4.7 (WP-D3-07): the kernel's three folder-security codes are nv-stx-metadata's, 69-71 (literals as the
    /// independent oracle). PRESERVE: a kernel-minted context of each opens a `FolderSecurityAdmin` scope carrying it.
    /// DENY: an identity-mapping and a principal create's contexts never open one, and a folder-security context never
    /// opens an `IdentityAdmin` or `PrincipalAdmin` scope.
    #[test]
    fn md_scope_for_folder_security_admin_takes_the_kernels_folder_codes() {
        use nv_stx_metadata::authority::{
            MetadataScope, OP_DELETE_FOLDER_SECURITY, OP_GET_FOLDER_SECURITY,
            OP_PUT_FOLDER_SECURITY, ScopePurpose,
        };
        let pairs = [
            (op::PUT_FOLDER_SECURITY, OP_PUT_FOLDER_SECURITY, 69),
            (op::GET_FOLDER_SECURITY, OP_GET_FOLDER_SECURITY, 70),
            (op::DELETE_FOLDER_SECURITY, OP_DELETE_FOLDER_SECURITY, 71),
        ];
        let a = authority(2, 7);
        let with_op = |op: OperationCode| {
            let mut p = parts(2);
            p.operation = op;
            p.access = AccessClass::Admin;
            mint_request_context(&a, &local(), p).unwrap()
        };
        for (kernel, md, code) in pairs {
            assert_eq!(kernel, md);
            assert_eq!(kernel, OperationCode(code));
            let s = MetadataScope::for_folder_security_admin(&with_op(kernel)).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::FolderSecurityAdmin);
            assert_eq!(s.operation(), Some(kernel));
            for e in [
                MetadataScope::for_identity_admin(&with_op(kernel)).unwrap_err(),
                MetadataScope::for_principal_admin(&with_op(kernel)).unwrap_err(),
            ] {
                assert_eq!(
                    e.code(),
                    nv_stx_errors::md::MD_SCOPE_VIOLATION,
                    "{kernel:?}"
                );
            }
        }
        for other in [op::PUT_IDENTITY_MAPPING, op::CREATE_PRINCIPAL] {
            let e = MetadataScope::for_folder_security_admin(&with_op(other)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION, "{other:?}");
        }
    }

    /// SEAM-02 CT-DM-13, the re-validation half (D36 D9-0): `revalidate` over claims that crossed the wire.
    mod revalidate_claims {
        use super::*;
        use nv_stx_types::Cbe;
        use nv_stx_types::context::ContextClaim;
        use std::collections::HashMap;

        /// A map-backed receiver authority; each getter answers only for the scope that owns the value.
        #[derive(Clone)]
        struct Live {
            admissions: HashMap<ServiceInstanceRef, AdmissionRef>,
            namespaces: HashMap<NamespaceScope, LiveNamespace>,
            endpoints: HashMap<(NamespaceScope, EndpointId), EndpointGeneration>,
            buckets: HashMap<(NamespaceScope, BucketId), BucketContext>,
        }

        impl LiveAuthority for Live {
            fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
                self.admissions.get(s).copied()
            }
            fn namespace(&self, s: &NamespaceScope) -> Option<LiveNamespace> {
                self.namespaces.get(s).copied()
            }
            fn endpoint(&self, s: &NamespaceScope, e: EndpointId) -> Option<EndpointGeneration> {
                self.endpoints.get(&(*s, e)).copied()
            }
            fn bucket(&self, s: &NamespaceScope, b: BucketId) -> Option<BucketContext> {
                self.buckets.get(&(*s, b)).cloned()
            }
        }

        fn lb() -> LocalService {
            let issuer = ServiceInstanceRef {
                node: NodeId::from_bytes([30; 16]).unwrap(),
                role: ServiceRole::Lb,
            };
            LocalService {
                issuer,
                admission: AdmissionRef {
                    admission: AdmissionId::from_bytes([31; 16]).unwrap(),
                    generation: AdmissionGeneration::new(2).unwrap(),
                    service: issuer,
                },
            }
        }

        /// The lb's claim for namespace 2: bucket 20, an unresolved key, epoch 1, as bytes then decoded.
        fn claim() -> ContextClaim {
            let mut p = parts(2);
            p.bucket = Some(owned_bucket(2, 20));
            p.object = Some(ObjectTarget::Unresolved {
                key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
                selector: PublicVersionSelector::Current,
            });
            let ctx = mint_request_context(&authority(2, 1), &lb(), p).unwrap();
            ContextClaim::from_cbe_slice(&ctx.to_claim().to_cbe_vec()).unwrap()
        }

        /// The storage receiver's current authority, matching the claim.
        fn live() -> Live {
            let a = authority(2, 1);
            let ep = a.endpoint.unwrap();
            let b = owned_bucket(2, 20);
            Live {
                admissions: HashMap::from([(lb().issuer, lb().admission)]),
                namespaces: HashMap::from([(
                    ns(2),
                    LiveNamespace {
                        profile: a.profile,
                        policy_generation: a.policy_generation,
                        storage_format: a.storage_format,
                        namespace_epoch: a.namespace_epoch,
                    },
                )]),
                endpoints: HashMap::from([((ns(2), ep.endpoint), ep.generation)]),
                buckets: HashMap::from([((ns(2), b.scope.bucket), b.context)]),
            }
        }

        fn peer() -> AuthenticatedPeer {
            AuthenticatedPeer::for_test(lb().issuer, BTreeSet::from([ns(2)]))
        }

        fn deadline() -> Deadline {
            Deadline::after(Instant::now(), Duration::from_millis(1234))
        }

        fn check(
            c: &ContextClaim,
            p: &AuthenticatedPeer,
            l: &Live,
        ) -> Result<Arc<RequestContext>, DomainError> {
            revalidate(c, p, l, &local(), deadline())
        }

        /// PRESERVE: lb mint, claim, bytes, decode, revalidate gives the lb's scope, principal, generations, bucket
        /// and object, with this storage instance as issuer and admission and the deadline it was given.
        #[test]
        fn ct_dm_13_a_current_claim_from_its_issuer_is_revalidated() {
            let c = claim();
            let d = deadline();
            let ctx = revalidate(&c, &peer(), &live(), &local(), d).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(*ctx.principal(), c.principal);
            assert_eq!(ctx.policy_generation(), c.policy_generation);
            assert_eq!(*ctx.profile(), c.profile);
            assert_eq!(ctx.bucket(), c.bucket.as_ref());
            assert_eq!(
                ctx.fencing().namespace_epoch,
                NamespaceEpoch::new(1).unwrap()
            );
            assert_eq!(ctx.request_id(), c.request_id);
            assert_eq!(ctx.issuer(), local().issuer);
            assert_eq!(*ctx.admission(), local().admission);
            assert_eq!(ctx.deadline(), d);
            assert!(
                matches!(ctx.object(), Some(ObjectTarget::Unresolved { key, .. }) if key.as_bytes() == b"photos/a.jpg")
            );
        }

        /// DENY, the issuer (a): another peer, another admission service, a role that never sends claims, no
        /// admission, and an admission at another generation.
        #[test]
        fn ct_dm_13_the_issuer_must_be_the_admitted_peer() {
            let other = ServiceInstanceRef {
                node: NodeId::from_bytes([40; 16]).unwrap(),
                role: ServiceRole::Lb,
            };
            assert_eq!(
                check(
                    &claim(),
                    &AuthenticatedPeer::for_test(other, BTreeSet::from([ns(2)])),
                    &live()
                )
                .unwrap_err(),
                DomainError::ScopeMismatch,
                "peer is not the issuer"
            );
            let mut c = claim();
            c.admission.service = other;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "admission of another instance"
            );
            let mut c = claim();
            let agent = ServiceInstanceRef {
                node: c.issuer.node,
                role: ServiceRole::Agent,
            };
            c.issuer = agent;
            c.admission.service = agent;
            assert_eq!(
                check(
                    &c,
                    &AuthenticatedPeer::for_test(agent, BTreeSet::from([ns(2)])),
                    &live()
                )
                .unwrap_err(),
                DomainError::ScopeMismatch,
                "an agent never sends a claim"
            );
            let mut l = live();
            l.admissions.clear();
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::ScopeMismatch,
                "not admitted"
            );
            let mut l = live();
            let mut a = lb().admission;
            a.generation = AdmissionGeneration::new(3).unwrap();
            l.admissions.insert(lb().issuer, a);
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::StaleGeneration,
                "re-admitted since"
            );
        }

        /// DENY, the scope (SEAM-08 §3.8 row 1): a scope outside the peer's set, and an unknown namespace, are the
        /// concealed `ScopeMismatch`; the peer's set is checked before the scope is read, so a foreign namespace's
        /// staleness is never answered.
        #[test]
        fn ct_dm_13_the_scope_must_be_the_peers_and_known() {
            let p3 = AuthenticatedPeer::for_test(lb().issuer, BTreeSet::from([ns(3)]));
            assert_eq!(
                check(&claim(), &p3, &live()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let mut l = live();
            l.namespaces.clear();
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::ScopeMismatch
            );
            // a peer not authorized for the scope learns nothing, even when the receiver's values are stale
            let mut stale = live();
            if let Some(n) = stale.namespaces.get_mut(&ns(2)) {
                n.policy_generation = PolicyGeneration::new(9).unwrap();
            }
            assert_eq!(
                check(&claim(), &p3, &stale).unwrap_err(),
                DomainError::ScopeMismatch
            );
        }

        /// D36 D9-1 plan §2.2. PRESERVE: `authorizes` answers the namespace IDs the peer holds. DENY: another ID, and the
        /// empty set (the kernel's form of a `Pool` decision until D9-4's pool source: it authorizes nothing).
        #[test]
        fn ct_dm_13_the_peer_authorizes_its_namespace_ids_only() {
            let p = AuthenticatedPeer::for_test(lb().issuer, BTreeSet::from([ns(2), ns(3)]));
            assert!(p.authorizes(&ns(2).namespace));
            assert!(p.authorizes(&ns(3).namespace));
            assert!(!p.authorizes(&ns(4).namespace));
            let none = AuthenticatedPeer::for_test(lb().issuer, BTreeSet::new());
            assert!(!none.authorizes(&ns(2).namespace));
            assert_eq!(
                check(&claim(), &none, &live()).unwrap_err(),
                DomainError::ScopeMismatch
            );
        }

        /// D36 D9-1 plan §2.2, the new kernel DENY: the peer holds namespace IDs only, so an authorized ID named under
        /// another tenant passes the peer check; the receiver's authority, which answers a namespace only under the
        /// scope that owns it, refuses it with the concealed `ScopeMismatch`, even with the principal's home moved to
        /// that tenant. PRESERVE: the same claim under its owning tenant is re-validated.
        #[test]
        fn ct_dm_13_an_authorized_namespace_id_under_another_tenant_is_refused() {
            let other = TenantId::from_bytes([2; 16]).unwrap();
            let mut c = claim();
            c.scope.tenant = other;
            c.principal.home = PrincipalHome::Tenant(other);
            assert!(peer().authorizes(&c.scope.namespace));
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            assert!(check(&claim(), &peer(), &live()).is_ok());
        }

        /// DENY, current values (b): each re-checked value one step off current authority is `StaleGeneration`; an
        /// endpoint or bucket the scope does not own is `ScopeMismatch`.
        #[test]
        fn ct_dm_13_every_rechecked_value_must_be_current() {
            let stale_ns = |f: &dyn Fn(&mut LiveNamespace)| {
                let mut l = live();
                if let Some(n) = l.namespaces.get_mut(&ns(2)) {
                    f(n);
                }
                check(&claim(), &peer(), &l).unwrap_err()
            };
            assert_eq!(
                stale_ns(&|n| n.profile.profile_version = ProfileVersion::new(4).unwrap()),
                DomainError::StaleGeneration,
                "profile"
            );
            assert_eq!(
                stale_ns(&|n| n.policy_generation = PolicyGeneration::new(5).unwrap()),
                DomainError::StaleGeneration,
                "policy"
            );
            assert_eq!(
                stale_ns(&|n| n.storage_format = StorageFormatVersion(2)),
                DomainError::StaleGeneration,
                "storage format"
            );
            assert_eq!(
                stale_ns(&|n| n.namespace_epoch = NamespaceEpoch::new(2).unwrap()),
                DomainError::StaleGeneration,
                "epoch"
            );

            let ep = authority(2, 1).endpoint.unwrap();
            let mut l = live();
            l.endpoints
                .insert((ns(2), ep.endpoint), EndpointGeneration::new(2).unwrap());
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::StaleGeneration,
                "endpoint"
            );
            let mut l = live();
            l.endpoints.clear();
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::ScopeMismatch,
                "unknown endpoint"
            );

            let b = owned_bucket(2, 20).scope.bucket;
            let mut l = live();
            if let Some(c) = l.buckets.get_mut(&(ns(2), b)) {
                c.bucket_generation = nv_stx_types::generation::BucketGeneration::new(2).unwrap();
            }
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::StaleGeneration,
                "bucket generation"
            );
            let mut l = live();
            if let Some(c) = l.buckets.get_mut(&(ns(2), b)) {
                c.pipeline_generation =
                    nv_stx_types::generation::PipelineGeneration::new(2).unwrap();
            }
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::StaleGeneration,
                "pipeline generation"
            );
            // another namespace's bucket with the same ID: the receiver answers only for the owning scope
            let mut l = live();
            let ctx = l.buckets.remove(&(ns(2), b)).unwrap();
            l.buckets.insert((ns(3), b), ctx);
            assert_eq!(
                check(&claim(), &peer(), &l).unwrap_err(),
                DomainError::ScopeMismatch,
                "foreign bucket"
            );

            // a writer fence granted under another epoch
            let mut c = claim();
            c.fencing.writer = Some(WriterFenceRef {
                identity_digest: [1; 32],
                fencing_counter: FencingCounter::new(1).unwrap(),
                session: LockSessionId::from_bytes([12; 16]).unwrap(),
                namespace_epoch: NamespaceEpoch::new(2).unwrap(),
            });
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::StaleGeneration,
                "writer fence epoch"
            );
        }

        /// DENY, the principal and the object: node authority, another tenant's principal, and a resolution taken
        /// from bytes are refused.
        #[test]
        fn ct_dm_13_principal_and_object_rules() {
            let mut c = claim();
            c.principal.authority = AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap());
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "node authority"
            );
            // WP-D2-05 slice 1: an extension job's principal never arrives in a claim (only `mint_job_context` mints
            // one, on the node that publishes)
            let mut c = claim();
            c.principal.kind = PrincipalKind::ExtensionJob;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "extension job principal"
            );
            // PRESERVE: the same claim with its own principal kind is still accepted
            assert!(check(&claim(), &peer(), &live()).is_ok());
            let mut c = claim();
            c.principal.home = PrincipalHome::Tenant(TenantId::from_bytes([2; 16]).unwrap());
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "foreign home tenant"
            );
            let mut c = claim();
            c.object = Some(ObjectTargetClaim::Resolved {
                selector: PublicVersionSelector::Current,
                resolved: nv_stx_types::context::ResolvedVersionClaim {
                    object: nv_stx_types::version::ObjectIdentity {
                        bucket: owned_bucket(2, 20).scope,
                        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
                    },
                    generation: nv_stx_types::id::InternalGenerationId::from_bytes([50; 16])
                        .unwrap(),
                    seq: nv_stx_types::version::VersionSeq::FIRST,
                    public: nv_stx_types::version::PublicVersionId::Null,
                    kind: nv_stx_types::version::VersionKind::DeleteMarker,
                    manifest: None,
                    logical_length: None,
                },
            });
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::UnsupportedSchema,
                "resolved target"
            );
            // PRESERVE on the same fixtures: the unmodified claim still passes
            assert!(check(&claim(), &peer(), &live()).is_ok());
        }

        /// The bench arm's recovery mint (small-put-parity-replay.md §4, T5) on the same live view, with this storage
        /// instance admitted.
        #[cfg(feature = "recovery-mint")]
        fn recover(
            l: &Live,
            local: &LocalService,
            n: u8,
            bucket: u8,
            principal: PrincipalContext,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_recovery_context(
                l,
                local,
                ns(n),
                BucketId::from_bytes([bucket; 16]).unwrap(),
                ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
                principal,
                RequestId::from_bytes([60; 16]).unwrap(),
                deadline(),
            )
        }

        #[cfg(any(
            feature = "recovery-mint",
            feature = "outbox-scan-mint",
            feature = "backup-policy-mint",
            feature = "bucket-binding-mint",
            feature = "installation-admin-mint",
            feature = "audit-seal-mint",
            feature = "scrub-open-mint",
            feature = "retire-census-mint",
            feature = "export-read-mint",
            feature = "replica-write-mint"
        ))]
        fn storage_live() -> Live {
            let mut l = live();
            l.admissions.insert(local().issuer, local().admission);
            l
        }

        /// ALLOW: the namespace's own bucket, the PUT's principal: a PutObject write context whose authority values
        /// are the live view's, with this storage instance as issuer, no endpoint and no writer fence.
        #[cfg(feature = "recovery-mint")]
        #[test]
        fn a_recovery_context_takes_its_authority_from_the_live_view() {
            let p = *authority(2, 1).principal();
            let ctx = recover(&storage_live(), &local(), 2, 20, p).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(*ctx.principal(), p);
            assert_eq!(ctx.policy_generation(), authority(2, 1).policy_generation);
            assert_eq!(ctx.bucket(), Some(&owned_bucket(2, 20).context));
            assert_eq!(ctx.operation(), op::PUT_OBJECT);
            assert_eq!(ctx.access(), AccessClass::Write);
            assert_eq!(ctx.issuer(), local().issuer);
            assert!(ctx.endpoint().is_none());
            assert!(ctx.fencing().writer.is_none());
            assert_eq!(
                ctx.fencing().namespace_epoch,
                NamespaceEpoch::new(1).unwrap()
            );
        }

        /// DENY: another namespace's bucket (T5), an unknown namespace, a node-authority principal, a principal of
        /// another tenant, an lb instance, and a storage instance not admitted now (absent or another generation).
        #[cfg(feature = "recovery-mint")]
        #[test]
        fn a_recovery_context_is_refused_outside_the_live_view() {
            let p = *authority(2, 1).principal();
            let l = storage_live();
            let mut other_ns = l.clone();
            other_ns
                .namespaces
                .insert(ns(3), *l.namespaces.get(&ns(2)).unwrap());
            other_ns.buckets.insert(
                (ns(3), owned_bucket(3, 21).scope.bucket),
                owned_bucket(3, 21).context,
            );
            // namespace 2 naming namespace 3's bucket: refused, concealed
            assert_eq!(
                recover(&other_ns, &local(), 2, 21, p).unwrap_err(),
                DomainError::ScopeMismatch,
                "foreign bucket"
            );
            assert_eq!(
                recover(&l, &local(), 9, 20, p).unwrap_err(),
                DomainError::ScopeMismatch,
                "unknown namespace"
            );
            let mut node = p;
            node.authority = AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap());
            assert_eq!(
                recover(&l, &local(), 2, 20, node).unwrap_err(),
                DomainError::ScopeMismatch,
                "node authority"
            );
            let mut foreign = p;
            foreign.home = PrincipalHome::Tenant(TenantId::from_bytes([2; 16]).unwrap());
            assert_eq!(
                recover(&l, &local(), 2, 20, foreign).unwrap_err(),
                DomainError::ScopeMismatch,
                "another tenant's principal"
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                recover(&lb_admitted, &lb(), 2, 20, p).unwrap_err(),
                DomainError::ScopeMismatch,
                "an lb never mints a recovery context"
            );
            assert_eq!(
                recover(&live(), &local(), 2, 20, p).unwrap_err(),
                DomainError::ScopeMismatch,
                "storage not admitted"
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                recover(&stale, &local(), 2, 20, p).unwrap_err(),
                DomainError::StaleGeneration,
                "another admission generation"
            );
            // PRESERVE on the same fixtures: namespace 3's own bucket from namespace 3
            assert!(recover(&other_ns, &local(), 3, 21, p).is_ok());
        }

        /// S4.12b M3: the scrub mint on the same live view, for this instance's cluster.
        #[cfg(feature = "recovery-mint")]
        fn scrub(
            l: &Live,
            local: &LocalService,
            scope: NamespaceScope,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_scrub_context(
                l,
                local,
                scope,
                ClusterId::from_bytes([18; 16]).unwrap(),
                RequestId::from_bytes([61; 16]).unwrap(),
                deadline(),
            )
        }

        /// S4.12b M3 ALLOW (SEAM-14 owner nv-stx7's ruling, 16 November 2026): an admitted storage instance mints a
        /// read-only scrub context for an Active namespace: its principal is this instance's admitted identity (kind
        /// ServiceIdentity, the cluster's authority, homed in the scope's tenant), its operation the internal
        /// PARITY_SCRUB (no SEAM-07 code), every authority value the live view's, and it names no bucket or object.
        #[cfg(feature = "recovery-mint")]
        #[test]
        fn s412b_m3_a_scrub_context_is_this_instances_own_read_only_identity() {
            use nv_stx_metadata::authority::{MetadataScope, OP_PARITY_SCRUB, ScopePurpose};
            // independent oracle: the pilot allocation written as a literal, and no S3 operation has it
            assert_eq!(op::PARITY_SCRUB, OperationCode(0x7F01));
            assert_eq!(op::PARITY_SCRUB, OP_PARITY_SCRUB);
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F01).is_none());
            let ctx = scrub(&storage_live(), &local(), ns(2)).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            let p = ctx.principal();
            assert_eq!(p.kind, PrincipalKind::ServiceIdentity);
            assert_eq!(
                *p.principal.as_bytes(),
                *local().admission.admission.as_bytes(),
                "the principal is this instance's admitted identity"
            );
            assert_eq!(p.home, PrincipalHome::Tenant(ns(2).tenant));
            assert_eq!(
                p.authority,
                AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap())
            );
            assert_eq!(ctx.operation(), op::PARITY_SCRUB);
            assert_eq!(ctx.access(), AccessClass::Read);
            assert_eq!(ctx.policy_generation(), authority(2, 1).policy_generation);
            assert_eq!(ctx.issuer(), local().issuer);
            assert!(ctx.bucket().is_none() && ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            // PRESERVE: the maintenance scope the scrub reads and repairs under opens, carrying the scrub's operation
            let m = MetadataScope::for_maintenance(&ctx, deadline());
            assert_eq!(
                m.purpose(),
                ScopePurpose::ParityScrub,
                "the restricted scrub purpose"
            );
            assert_eq!(m.operation(), Some(op::PARITY_SCRUB));
            assert_eq!(m.namespace_id(), Some(ns(2).namespace));
        }

        /// S4.12b M3 DENY: another tenant's namespace, an inactive namespace (the live view answers only an Active
        /// one), a stale admission, a storage instance not admitted now and an lb instance mint nothing; and (nv-stx7's
        /// condition 2) the scrub context is read-only by enforcement: it opens no request scope, so no publication,
        /// delete, bucket, principal, identity or folder-security write runs under it.
        #[cfg(feature = "recovery-mint")]
        #[test]
        fn s412b_m3_a_scrub_context_is_refused_outside_the_live_view_and_never_writes() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            let l = storage_live();
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            assert_eq!(
                scrub(&l, &local(), other_tenant).unwrap_err(),
                DomainError::ScopeMismatch,
                "another tenant's namespace of the same ID"
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            assert_eq!(
                scrub(&inactive, &local(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "an inactive namespace"
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                scrub(&stale, &local(), ns(2)).unwrap_err(),
                DomainError::StaleGeneration,
                "a stale admission"
            );
            assert_eq!(
                scrub(&live(), &local(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "storage not admitted"
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                scrub(&lb_admitted, &lb(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "an lb never mints a scrub context"
            );
            // the write refusal: every request scope a publication, delete or admin write opens refuses it
            let ctx = scrub(&l, &local(), ns(2)).unwrap();
            let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
            assert_eq!(
                MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo)
                    .unwrap_err()
                    .code(),
                violation,
                "a publication or delete"
            );
            assert_eq!(
                MetadataScope::for_bucket_admin(&ctx).unwrap_err().code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_principal_admin(&ctx).unwrap_err().code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_identity_admin(&ctx).unwrap_err().code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_folder_security_admin(&ctx)
                    .unwrap_err()
                    .code(),
                violation
            );
            // (nv-stx7's ruling L2) no other mint produces the scrub operation: a request context or a claim naming it is
            // refused, so the maintenance scope's test of the operation is sound
            let mut p = parts(2);
            p.operation = op::PARITY_SCRUB;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                DomainError::ScopeMismatch,
                "mint_request_context never mints the scrub operation"
            );
            let mut c = claim();
            c.operation = op::PARITY_SCRUB;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "a claim never carries the scrub operation"
            );
            // PRESERVE: the same request parts and claim with their own operations still mint
            assert!(mint_request_context(&authority(2, 1), &local(), parts(2)).is_ok());
            assert!(check(&claim(), &peer(), &live()).is_ok());
            // PRESERVE on the same fixtures: namespace 2's own scrub context, and a PutObject context's request scope
            assert!(scrub(&l, &local(), ns(2)).is_ok());
            let put = recover(&l, &local(), 2, 20, *authority(2, 1).principal()).unwrap();
            assert!(MetadataScope::from_verified(&put, ScopePurpose::ObjectIo).is_ok());
        }

        /// B5-18 M1: a live view that serves exactly `served` (the storage host's: the namespaces with allocations on
        /// its open pools), over `inner` for everything else.
        #[cfg(feature = "audit-seal-mint")]
        struct Served<'a> {
            inner: &'a Live,
            served: BTreeSet<NamespaceScope>,
        }

        #[cfg(feature = "audit-seal-mint")]
        impl LiveAuthority for Served<'_> {
            fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
                self.inner.admission(s)
            }
            fn namespace(&self, s: &NamespaceScope) -> Option<LiveNamespace> {
                self.inner.namespace(s)
            }
            fn endpoint(&self, s: &NamespaceScope, e: EndpointId) -> Option<EndpointGeneration> {
                self.inner.endpoint(s, e)
            }
            fn bucket(&self, s: &NamespaceScope, b: BucketId) -> Option<BucketContext> {
                self.inner.bucket(s, b)
            }
            fn serves(&self, s: &NamespaceScope) -> bool {
                self.served.contains(s)
            }
        }

        /// B5-18 M1: the audit-seal mint over `l`, serving `served`, for this instance's cluster.
        #[cfg(feature = "audit-seal-mint")]
        fn audit_seal(
            l: &Live,
            served: &[NamespaceScope],
            local: &LocalService,
            scope: NamespaceScope,
        ) -> Result<Arc<RequestContext>, DomainError> {
            let view = Served {
                inner: l,
                served: served.iter().copied().collect(),
            };
            mint_audit_seal_context(
                &view,
                local,
                scope,
                ClusterId::from_bytes([18; 16]).unwrap(),
                RequestId::from_bytes([62; 16]).unwrap(),
                deadline(),
            )
        }

        /// B5-18 M1 ALLOW (SEAM-14 owner nv-stx7's conditions 1 and 2, 17 November 2026): an admitted storage instance
        /// mints an audit-seal context for an Active namespace it serves: its principal is this instance's admitted
        /// identity (kind ServiceIdentity, the cluster's authority, homed in the scope's tenant), its operation the
        /// internal AUDIT_SEAL (0x7F02, no SEAM-07 code, never PARITY_SCRUB), access Write, every authority value the
        /// live view's, and it names no bucket, endpoint, object, range, writer fence or placement pin. Its scope is
        /// NamespaceAuditSeal, self-marked with the caller's CommitId.
        #[cfg(feature = "audit-seal-mint")]
        #[test]
        fn b518_an_audit_seal_context_is_this_instances_own_identity_for_a_served_namespace() {
            use nv_stx_metadata::authority::{MetadataScope, OP_AUDIT_SEAL, ScopePurpose};
            use nv_stx_types::id::CommitId;
            // independent oracle: the pilot allocation as a literal, and no S3 operation has it
            assert_eq!(op::AUDIT_SEAL, OperationCode(0x7F02));
            assert_eq!(op::AUDIT_SEAL, OP_AUDIT_SEAL);
            assert_ne!(op::AUDIT_SEAL, op::PARITY_SCRUB);
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F02).is_none());
            let ctx = audit_seal(&storage_live(), &[ns(2)], &local(), ns(2)).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            let p = ctx.principal();
            assert_eq!(p.kind, PrincipalKind::ServiceIdentity);
            assert_eq!(
                *p.principal.as_bytes(),
                *local().admission.admission.as_bytes(),
                "the principal is this instance's admitted identity"
            );
            assert_eq!(
                p.credential.generation.get(),
                local().admission.generation.get()
            );
            assert_eq!(p.home, PrincipalHome::Tenant(ns(2).tenant));
            assert_eq!(
                p.authority,
                AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
                "the cluster's authority, never a node's"
            );
            assert_eq!(ctx.operation(), op::AUDIT_SEAL);
            assert_eq!(ctx.access(), AccessClass::Write);
            assert_eq!(ctx.request_id(), RequestId::from_bytes([62; 16]).unwrap());
            assert_eq!(ctx.policy_generation(), authority(2, 1).policy_generation);
            assert_eq!(ctx.issuer(), local().issuer);
            assert_eq!(*ctx.admission(), local().admission);
            assert!(ctx.bucket().is_none() && ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.authorized_range().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            // the sealer's scope: NamespaceAuditSeal, self-marked, carrying the operation
            let commit = CommitId::from_bytes([0xC9; 16]).unwrap();
            let s = MetadataScope::for_audit_seal(&ctx, commit, deadline()).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::NamespaceAuditSeal);
            assert_eq!(s.operation(), Some(op::AUDIT_SEAL));
            assert_eq!(s.self_marked_commit(), Some(&commit));
            assert_eq!(s.namespace_id(), Some(ns(2).namespace));
            // the maintenance constructor maps the operation to the same restricted purpose, never GcPlanning
            assert_eq!(
                MetadataScope::for_maintenance(&ctx, deadline()).purpose(),
                ScopePurpose::NamespaceAuditSeal
            );
        }

        /// B5-18 M1 DENY (SEAM-14 owner nv-stx7's condition 5): a wrong role (an lb), an admission that names another
        /// instance, an unadmitted storage instance, a stale admission (StaleGeneration), an inactive namespace, another
        /// tenant's namespace of the same ID, and a namespace this node does not serve (or a view that does not say)
        /// mint nothing. PRESERVE on the same fixtures: the served, Active namespace mints.
        #[cfg(feature = "audit-seal-mint")]
        #[test]
        fn b518_an_audit_seal_context_is_refused_for_a_wrong_role_unadmitted_stale_inactive_or_unserved()
         {
            let l = storage_live();
            let both = [ns(2), ns(3)];
            // wrong role: an admitted lb instance
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                audit_seal(&lb_admitted, &both, &lb(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "an lb never mints an audit-seal context"
            );
            // an admission naming another instance
            let mut borrowed = local();
            borrowed.admission.service = lb().issuer;
            assert_eq!(
                audit_seal(&l, &both, &borrowed, ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "admission.service != issuer"
            );
            // unadmitted: the live view holds no admission of this instance
            assert_eq!(
                audit_seal(&live(), &both, &local(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "storage not admitted"
            );
            // stale: the live admission is another generation
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                audit_seal(&stale, &both, &local(), ns(2)).unwrap_err(),
                DomainError::StaleGeneration,
                "a stale admission"
            );
            // not Active: the live view answers only an active namespace
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            assert_eq!(
                audit_seal(&inactive, &both, &local(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "an inactive namespace"
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            assert_eq!(
                audit_seal(&l, &[other_tenant], &local(), other_tenant).unwrap_err(),
                DomainError::ScopeMismatch,
                "another tenant's namespace of the same ID"
            );
            // not served: Active, but this node holds no allocation of it, or the view does not say
            assert_eq!(
                audit_seal(&l, &[ns(3)], &local(), ns(2)).unwrap_err(),
                DomainError::ScopeMismatch,
                "a namespace this node does not serve"
            );
            assert_eq!(
                mint_audit_seal_context(
                    &l,
                    &local(),
                    ns(2),
                    ClusterId::from_bytes([18; 16]).unwrap(),
                    RequestId::from_bytes([62; 16]).unwrap(),
                    deadline(),
                )
                .unwrap_err(),
                DomainError::ScopeMismatch,
                "a view that does not answer `serves` refuses (fail closed)"
            );
            // PRESERVE
            assert!(audit_seal(&l, &both, &local(), ns(2)).is_ok());
            assert!(audit_seal(&l, &[ns(2)], &local(), ns(2)).is_ok());
        }

        /// B5-18 M1 DENY (SEAM-14 owner nv-stx7's conditions 2 and 3, both directions): an audit-seal context opens no
        /// other ScopePurpose (no request, bucket, principal, identity or folder-security scope; the maintenance
        /// constructor gives only NamespaceAuditSeal), and NamespaceAuditSeal opens for no other context (a PutObject
        /// context, the scrub's). No other mint produces the operation: a request naming it and a claim carrying it are
        /// refused. PRESERVE: the audit-seal context opens its own scope; the PutObject context its request scope.
        #[cfg(all(feature = "audit-seal-mint", feature = "recovery-mint"))]
        #[test]
        fn b518_the_audit_seal_operation_and_its_purpose_are_paired_both_ways() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_types::id::CommitId;
            let l = storage_live();
            let commit = CommitId::from_bytes([0xC9; 16]).unwrap();
            let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
            let ctx = audit_seal(&l, &[ns(2)], &local(), ns(2)).unwrap();
            // direction 1: the audit-seal context opens no other purpose
            assert_eq!(
                MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo)
                    .unwrap_err()
                    .code(),
                violation,
                "a publication or delete"
            );
            for e in [
                MetadataScope::for_bucket_admin(&ctx).map(|_| ()),
                MetadataScope::for_principal_admin(&ctx).map(|_| ()),
                MetadataScope::for_identity_admin(&ctx).map(|_| ()),
                MetadataScope::for_folder_security_admin(&ctx).map(|_| ()),
            ] {
                assert_eq!(e.unwrap_err().code(), violation);
            }
            assert_ne!(
                MetadataScope::for_maintenance(&ctx, deadline()).purpose(),
                ScopePurpose::GcPlanning
            );
            // direction 2: NamespaceAuditSeal opens for no other context
            let put = recover(&l, &local(), 2, 20, *authority(2, 1).principal()).unwrap();
            assert_eq!(
                MetadataScope::for_audit_seal(&put, commit, deadline())
                    .unwrap_err()
                    .code(),
                violation,
                "a PutObject context"
            );
            let scrub_ctx = scrub(&l, &local(), ns(2)).unwrap();
            assert_eq!(
                MetadataScope::for_audit_seal(&scrub_ctx, commit, deadline())
                    .unwrap_err()
                    .code(),
                violation,
                "the scrub's context"
            );
            // no other mint produces the operation
            let mut p = parts(2);
            p.operation = op::AUDIT_SEAL;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                DomainError::ScopeMismatch,
                "mint_request_context never mints the audit-seal operation"
            );
            let mut c = claim();
            c.operation = op::AUDIT_SEAL;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                DomainError::ScopeMismatch,
                "a claim never carries the audit-seal operation"
            );
            // PRESERVE on the same fixtures
            assert!(MetadataScope::for_audit_seal(&ctx, commit, deadline()).is_ok());
            assert!(MetadataScope::from_verified(&put, ScopePurpose::ObjectIo).is_ok());
            assert!(mint_request_context(&authority(2, 1), &local(), parts(2)).is_ok());
            assert!(check(&claim(), &peer(), &live()).is_ok());
        }

        /// S4.12b part (b): the scrub-open mint on the same live view, for this instance's cluster and bucket `bucket`.
        #[cfg(feature = "scrub-open-mint")]
        fn scrub_open(
            l: &Live,
            local: &LocalService,
            scope: NamespaceScope,
            bucket: u8,
            deadline: Deadline,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_scrub_open_context(
                l,
                local,
                scope,
                ClusterId::from_bytes([18; 16]).unwrap(),
                BucketId::from_bytes([bucket; 16]).unwrap(),
                RequestId::from_bytes([62; 16]).unwrap(),
                deadline,
            )
        }

        /// S4.12b part (b) ALLOW (SEAM-14/SEAM-15 owner nv-stx7's conditions 1 and 3): an admitted storage instance
        /// mints a scrub-open context for its Active namespace's own bucket: the operation is SCRUB_OPEN (0x7F03, no
        /// SEAM-07 code), the bucket context the live view's, the principal this instance's admitted identity under the
        /// cluster's authority, no endpoint, object or fence; its maintenance scope is the read-only ParityScrub
        /// carrying SCRUB_OPEN, and no request scope opens for it.
        #[cfg(feature = "scrub-open-mint")]
        #[test]
        fn s412b_scrub_open_context_is_this_instances_identity_bound_to_the_namespaces_own_bucket()
        {
            use nv_stx_metadata::authority::{MetadataScope, OP_SCRUB_OPEN, ScopePurpose};
            // independent oracle: the pilot allocation written as a literal; no S3 operation has it, nor #2873's 0x7F02
            assert_eq!(op::SCRUB_OPEN, OperationCode(0x7F03));
            assert_eq!(op::SCRUB_OPEN, OP_SCRUB_OPEN);
            assert_ne!(op::SCRUB_OPEN, op::PARITY_SCRUB);
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F03).is_none());
            let ctx = scrub_open(&storage_live(), &local(), ns(2), 20, deadline()).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(ctx.operation(), op::SCRUB_OPEN);
            assert_eq!(ctx.access(), AccessClass::Read);
            assert_eq!(ctx.bucket(), Some(&owned_bucket(2, 20).context));
            let p = ctx.principal();
            assert_eq!(p.kind, PrincipalKind::ServiceIdentity);
            assert_eq!(
                *p.principal.as_bytes(),
                *local().admission.admission.as_bytes()
            );
            assert_eq!(p.home, PrincipalHome::Tenant(ns(2).tenant));
            assert_eq!(
                p.authority,
                AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap())
            );
            assert!(ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            let m = MetadataScope::for_maintenance(&ctx, deadline());
            assert_eq!(m.purpose(), ScopePurpose::ParityScrub);
            assert_eq!(m.operation(), Some(op::SCRUB_OPEN));
            assert_eq!(
                MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo)
                    .unwrap_err()
                    .code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION,
                "a scrub-open context opens no request scope"
            );
        }

        /// S4.12b part (b) DENY (nv-stx7's conditions 1 and 3, the design's mint deny): a bucket the namespace does not
        /// own (namespace 2 naming namespace 3's bucket), a bucket unknown to the live view, a deadline past its bound
        /// or already passed, another tenant's namespace, an inactive namespace, a stale or absent admission and an lb
        /// mint nothing; and a request or a claim naming SCRUB_OPEN is refused. PRESERVE on the same fixtures: the
        /// namespace's own bucket, and the request parts and claim with their own operations.
        #[cfg(feature = "scrub-open-mint")]
        #[test]
        fn s412b_scrub_open_context_is_refused_for_a_bucket_the_namespace_does_not_own() {
            let l = storage_live();
            let mut other_ns = l.clone();
            other_ns
                .namespaces
                .insert(ns(3), *l.namespaces.get(&ns(2)).unwrap());
            other_ns.buckets.insert(
                (ns(3), owned_bucket(3, 21).scope.bucket),
                owned_bucket(3, 21).context,
            );
            let deny = |r: Result<Arc<RequestContext>, DomainError>, want, what: &str| {
                assert_eq!(r.unwrap_err(), want, "{what}");
            };
            let mismatch = DomainError::ScopeMismatch;
            deny(
                scrub_open(&other_ns, &local(), ns(2), 21, deadline()),
                mismatch,
                "another namespace's bucket",
            );
            deny(
                scrub_open(&l, &local(), ns(2), 22, deadline()),
                mismatch,
                "a bucket the live view does not know",
            );
            let now = Instant::now();
            deny(
                scrub_open(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    Deadline::after(now, SCRUB_OPEN_MAX_DEADLINE + Duration::from_secs(1)),
                ),
                mismatch,
                "an unbounded deadline",
            );
            deny(
                scrub_open(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    Deadline::after(now, Duration::ZERO),
                ),
                mismatch,
                "a deadline already passed",
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            deny(
                scrub_open(&l, &local(), other_tenant, 20, deadline()),
                mismatch,
                "another tenant's namespace of the same ID",
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            deny(
                scrub_open(&inactive, &local(), ns(2), 20, deadline()),
                mismatch,
                "an inactive namespace",
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            deny(
                scrub_open(&stale, &local(), ns(2), 20, deadline()),
                DomainError::StaleGeneration,
                "a stale admission",
            );
            deny(
                scrub_open(&live(), &local(), ns(2), 20, deadline()),
                mismatch,
                "storage not admitted",
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            deny(
                scrub_open(&lb_admitted, &lb(), ns(2), 20, deadline()),
                mismatch,
                "an lb never mints a scrub-open context",
            );
            // (nv-stx7's condition 1, test (d)) the mint is SCRUB_OPEN's only minter
            let mut p = parts(2);
            p.operation = op::SCRUB_OPEN;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                mismatch,
                "mint_request_context never mints SCRUB_OPEN"
            );
            let mut c = claim();
            c.operation = op::SCRUB_OPEN;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                mismatch,
                "a claim never carries SCRUB_OPEN"
            );
            // PRESERVE
            assert!(scrub_open(&l, &local(), ns(2), 20, deadline()).is_ok());
            assert!(scrub_open(&other_ns, &local(), ns(3), 21, deadline()).is_ok());
            assert!(mint_request_context(&authority(2, 1), &local(), parts(2)).is_ok());
            assert!(check(&claim(), &peer(), &live()).is_ok());
        }

        /// S4.18 T5-1b: the export-read mint on the same live view, for this instance's cluster and bucket `bucket`.
        #[cfg(feature = "export-read-mint")]
        fn export_read(
            l: &Live,
            local: &LocalService,
            scope: NamespaceScope,
            bucket: u8,
            deadline: Deadline,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_export_read_context(
                l,
                local,
                scope,
                ClusterId::from_bytes([18; 16]).unwrap(),
                BucketId::from_bytes([bucket; 16]).unwrap(),
                RequestId::from_bytes([64; 16]).unwrap(),
                deadline,
            )
        }

        /// S4.18 T5-1b ALLOW (SEAM-14 owner nv-stx7's C3, C5; SEAM-03 owner nv-stx's C1, C4): an admitted storage
        /// instance mints an export-read context for its Active namespace's own bucket: the operation is EXPORT_READ
        /// (0x7F05, no SEAM-07 code, equal to metadata's OP_EXPORT_READ), access Read, the bucket context the live view's,
        /// the principal this instance's admitted identity (ServiceIdentity) under the cluster's authority, no endpoint,
        /// object, range or fence. It opens the ObjectIo request scope (the GET engine's) and the store's gate admits it;
        /// its maintenance scope (GcPlanning) opens no gate.
        #[cfg(feature = "export-read-mint")]
        #[test]
        fn s418_t51b_export_read_context_is_this_instances_identity_bound_to_the_namespaces_own_bucket()
         {
            use nv_stx_metadata::authority::{MetadataScope, OP_EXPORT_READ, ScopePurpose};
            use nv_stx_metadata::scope_gate::ScopeGate;
            // independent oracle: the pilot allocation written as a literal; no S3 operation has it, nor 0x7F01-0x7F04
            assert_eq!(op::EXPORT_READ, OperationCode(0x7F05));
            assert_eq!(op::EXPORT_READ, OP_EXPORT_READ);
            for other in [
                op::PARITY_SCRUB,
                op::AUDIT_SEAL,
                op::SCRUB_OPEN,
                op::KEY_REWRAP,
            ] {
                assert_ne!(op::EXPORT_READ, other);
            }
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F05).is_none());
            let ctx = export_read(&storage_live(), &local(), ns(2), 20, deadline()).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(ctx.operation(), op::EXPORT_READ);
            assert_eq!(ctx.access(), AccessClass::Read);
            assert_eq!(ctx.bucket(), Some(&owned_bucket(2, 20).context));
            let p = ctx.principal();
            assert_eq!(p.kind, PrincipalKind::ServiceIdentity);
            assert_eq!(
                *p.principal.as_bytes(),
                *local().admission.admission.as_bytes()
            );
            assert_eq!(p.home, PrincipalHome::Tenant(ns(2).tenant));
            assert_eq!(
                p.authority,
                AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap())
            );
            assert!(ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.authorized_range().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            let s = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
            assert_eq!(s.operation(), Some(op::EXPORT_READ));
            assert!(ScopeGate::new(&s).is_ok(), "the GET engine's scope opens");
            let m = MetadataScope::for_maintenance(&ctx, deadline());
            assert_eq!(
                ScopeGate::new(&m).unwrap_err().code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION,
                "an export-read context opens no maintenance gate"
            );
        }

        /// S4.18 T5-1b DENY (nv-stx7's C5, C6): a bucket the namespace does not own (namespace 2 naming namespace 3's
        /// bucket), a bucket unknown to the live view, a deadline past EXPORT_READ_MAX_DEADLINE or already passed,
        /// another tenant's namespace, an inactive namespace, a stale or absent admission and an lb mint nothing; and a
        /// request or a claim naming EXPORT_READ is refused. PRESERVE on the same fixtures: the namespace's own bucket at
        /// exactly the bound, and the request parts and claim with their own operations.
        #[cfg(feature = "export-read-mint")]
        #[test]
        fn s418_t51b_export_read_context_is_refused_outside_its_namespace_bucket_and_deadline() {
            let l = storage_live();
            let mut other_ns = l.clone();
            other_ns
                .namespaces
                .insert(ns(3), *l.namespaces.get(&ns(2)).unwrap());
            other_ns.buckets.insert(
                (ns(3), owned_bucket(3, 21).scope.bucket),
                owned_bucket(3, 21).context,
            );
            let deny = |r: Result<Arc<RequestContext>, DomainError>, want, what: &str| {
                assert_eq!(r.unwrap_err(), want, "{what}");
            };
            let mismatch = DomainError::ScopeMismatch;
            deny(
                export_read(&other_ns, &local(), ns(2), 21, deadline()),
                mismatch,
                "another namespace's bucket",
            );
            deny(
                export_read(&l, &local(), ns(2), 22, deadline()),
                mismatch,
                "a bucket the live view does not know",
            );
            let now = Instant::now();
            deny(
                export_read(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    Deadline::after(now, EXPORT_READ_MAX_DEADLINE + Duration::from_secs(1)),
                ),
                mismatch,
                "a deadline past the 30 s bound",
            );
            deny(
                export_read(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    Deadline::after(now, Duration::ZERO),
                ),
                mismatch,
                "a deadline already passed",
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            deny(
                export_read(&l, &local(), other_tenant, 20, deadline()),
                mismatch,
                "another tenant's namespace of the same ID",
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            deny(
                export_read(&inactive, &local(), ns(2), 20, deadline()),
                mismatch,
                "an inactive namespace",
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            deny(
                export_read(&stale, &local(), ns(2), 20, deadline()),
                DomainError::StaleGeneration,
                "a stale admission",
            );
            deny(
                export_read(&live(), &local(), ns(2), 20, deadline()),
                mismatch,
                "storage not admitted",
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            deny(
                export_read(&lb_admitted, &lb(), ns(2), 20, deadline()),
                mismatch,
                "an lb never mints an export-read context",
            );
            // (nv-stx7's C6) the mint is EXPORT_READ's only minter
            let mut p = parts(2);
            p.operation = op::EXPORT_READ;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                mismatch,
                "mint_request_context never mints EXPORT_READ"
            );
            let mut c = claim();
            c.operation = op::EXPORT_READ;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                mismatch,
                "a claim never carries EXPORT_READ"
            );
            // PRESERVE
            assert!(export_read(&l, &local(), ns(2), 20, deadline()).is_ok());
            assert!(
                export_read(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    Deadline::after(Instant::now(), EXPORT_READ_MAX_DEADLINE),
                )
                .is_ok(),
                "a deadline at the bound"
            );
            assert!(export_read(&other_ns, &local(), ns(3), 21, deadline()).is_ok());
            assert!(mint_request_context(&authority(2, 1), &local(), parts(2)).is_ok());
            assert!(check(&claim(), &peer(), &live()).is_ok());
        }

        /// S4.3: the rewrap mint on the same live view, for bucket `bucket` and caller `principal`.
        #[cfg(feature = "retire-census-mint")]
        fn rewrap(
            l: &Live,
            local: &LocalService,
            scope: NamespaceScope,
            bucket: u8,
            principal: PrincipalContext,
            deadline: Deadline,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_rewrap_context(
                l,
                local,
                scope,
                BucketId::from_bytes([bucket; 16]).unwrap(),
                principal,
                RequestId::from_bytes([63; 16]).unwrap(),
                deadline,
            )
        }

        /// S4.3 slices (a)+(b) ALLOW (SEAM-14 owner nv-stx7's condition 3): an admitted storage instance mints a
        /// rewrap context for its Active namespace's own bucket and the step's caller: the operation is KEY_REWRAP, a
        /// literal 0x7F04 that is no SEAM-07 S3 operation and none of the other internal codes 0x7F01..0x7F03; access
        /// Write; the bucket context the live view's; no endpoint, object or fence. It opens the request scope the
        /// SupersedingEnvelope writes run under (ObjectIo), and nothing caches it (two mints, two contexts).
        #[cfg(feature = "retire-census-mint")]
        #[test]
        fn s43_rewrap_context_is_the_callers_bound_to_the_namespaces_own_bucket() {
            use nv_stx_metadata::authority::{MetadataScope, OP_KEY_REWRAP, ScopePurpose};
            // independent oracle: the pilot allocation written as a literal; no S3 operation has it, nor 0x7F01-0x7F03
            assert_eq!(op::KEY_REWRAP, OperationCode(0x7F04));
            assert_eq!(op::KEY_REWRAP, OP_KEY_REWRAP);
            for other in [0x7F01, 0x7F02, 0x7F03] {
                assert_ne!(op::KEY_REWRAP, OperationCode(other));
            }
            assert_ne!(op::KEY_REWRAP, op::PARITY_SCRUB);
            assert_ne!(op::KEY_REWRAP, op::SCRUB_OPEN);
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F04).is_none());
            let caller = *authority(2, 1).principal();
            let ctx = rewrap(&storage_live(), &local(), ns(2), 20, caller, deadline()).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(ctx.operation(), op::KEY_REWRAP);
            assert_eq!(ctx.access(), AccessClass::Write);
            assert_eq!(ctx.bucket(), Some(&owned_bucket(2, 20).context));
            assert_eq!(*ctx.principal(), caller);
            assert!(ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            let s = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
            assert_eq!(s.operation(), Some(op::KEY_REWRAP));
            let again = rewrap(&storage_live(), &local(), ns(2), 20, caller, deadline()).unwrap();
            assert!(
                !Arc::ptr_eq(&ctx, &again),
                "a rewrap context is never cached"
            );
        }

        /// S4.3 slices (a)+(b) DENY (nv-stx7's condition 3): a mint for another namespace's bucket (namespace 2 naming
        /// namespace 3's), a bucket the live view does not know, an unbounded or passed deadline, another tenant's
        /// namespace, an inactive namespace, a node-authority caller, a caller homed in another tenant or in the
        /// system, a stale or absent admission and an lb mint nothing; a request or a claim naming KEY_REWRAP is
        /// refused. PRESERVE on the same fixtures: the namespace's own bucket.
        #[cfg(feature = "retire-census-mint")]
        #[test]
        fn s43_rewrap_context_is_refused_for_another_namespaces_bucket() {
            let l = storage_live();
            let mut other_ns = l.clone();
            other_ns
                .namespaces
                .insert(ns(3), *l.namespaces.get(&ns(2)).unwrap());
            other_ns.buckets.insert(
                (ns(3), owned_bucket(3, 21).scope.bucket),
                owned_bucket(3, 21).context,
            );
            let caller = *authority(2, 1).principal();
            let mismatch = DomainError::ScopeMismatch;
            let deny = |r: Result<Arc<RequestContext>, DomainError>, want, what: &str| {
                assert_eq!(r.unwrap_err(), want, "{what}");
            };
            deny(
                rewrap(&other_ns, &local(), ns(2), 21, caller, deadline()),
                mismatch,
                "another namespace's bucket",
            );
            deny(
                rewrap(&l, &local(), ns(2), 22, caller, deadline()),
                mismatch,
                "a bucket the live view does not know",
            );
            let now = Instant::now();
            deny(
                rewrap(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    caller,
                    Deadline::after(now, REWRAP_MAX_DEADLINE + Duration::from_secs(1)),
                ),
                mismatch,
                "an unbounded deadline",
            );
            deny(
                rewrap(
                    &l,
                    &local(),
                    ns(2),
                    20,
                    caller,
                    Deadline::after(now, Duration::ZERO),
                ),
                mismatch,
                "a deadline already passed",
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            deny(
                rewrap(&l, &local(), other_tenant, 20, caller, deadline()),
                mismatch,
                "another tenant's namespace of the same ID",
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            deny(
                rewrap(&inactive, &local(), ns(2), 20, caller, deadline()),
                mismatch,
                "an inactive namespace",
            );
            let node = *authority_as(
                2,
                1,
                AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap()),
            )
            .principal();
            deny(
                rewrap(&l, &local(), ns(2), 20, node, deadline()),
                mismatch,
                "a node-authority caller",
            );
            for home in [
                PrincipalHome::Tenant(TenantId::from_bytes([2; 16]).unwrap()),
                PrincipalHome::System,
            ] {
                let mut p = caller;
                p.home = home;
                deny(
                    rewrap(&l, &local(), ns(2), 20, p, deadline()),
                    mismatch,
                    "a caller homed elsewhere",
                );
            }
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            deny(
                rewrap(&stale, &local(), ns(2), 20, caller, deadline()),
                DomainError::StaleGeneration,
                "a stale admission",
            );
            deny(
                rewrap(&live(), &local(), ns(2), 20, caller, deadline()),
                mismatch,
                "storage not admitted",
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            deny(
                rewrap(&lb_admitted, &lb(), ns(2), 20, caller, deadline()),
                mismatch,
                "an lb never mints a rewrap context",
            );
            let mut p = parts(2);
            p.operation = op::KEY_REWRAP;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                mismatch,
                "mint_request_context never mints KEY_REWRAP"
            );
            let mut c = claim();
            c.operation = op::KEY_REWRAP;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                mismatch,
                "a claim never carries KEY_REWRAP"
            );
            // PRESERVE
            assert!(rewrap(&l, &local(), ns(2), 20, caller, deadline()).is_ok());
            assert!(rewrap(&other_ns, &local(), ns(3), 21, caller, deadline()).is_ok());
        }

        /// S4.32 S6r part 2: the repair write mint on the same live view, for `scope`.
        #[cfg(feature = "replica-write-mint")]
        fn repair(
            l: &Live,
            local: &LocalService,
            scope: NamespaceScope,
            deadline: Deadline,
        ) -> Result<Arc<RequestContext>, DomainError> {
            mint_repair_write_context(
                l,
                local,
                scope,
                ClusterId::from_bytes([18; 16]).unwrap(),
                RequestId::from_bytes([64; 16]).unwrap(),
                deadline,
            )
        }

        /// S4.32 S6r part 2 ALLOW (SEAM-14 owner nv-stx7's ruling; SEAM-03 owner nv-stx's Q1 (a)): an admitted storage
        /// instance mints a repair write context for its Active namespace: the operation is PROTECTION_REPAIR, a
        /// literal 0x7F06 that is no SEAM-07 S3 operation and none of the internal codes 0x7F01..0x7F05; access Write
        /// (`issue_replica_write`'s R1); the principal this instance's own admitted identity under the cluster's
        /// authority, homed in the scope's tenant; every authority value the live view's; no bucket, endpoint, object or
        /// fence. Its maintenance scope's purpose is GcPlanning (never ParityScrub nor NamespaceAuditSeal), and nothing
        /// caches it (two mints, two contexts).
        #[cfg(feature = "replica-write-mint")]
        #[test]
        fn s432_s6r_repair_write_context_is_a_namespace_bound_write_under_gc_planning() {
            use nv_stx_metadata::authority::{
                MetadataScope, OP_AUDIT_SEAL, OP_PARITY_SCRUB, OP_SCRUB_OPEN, ScopePurpose,
            };
            // independent oracle: the pilot allocation written as a literal; no S3 operation has it, nor 0x7F01-0x7F05
            assert_eq!(op::PROTECTION_REPAIR, OperationCode(0x7F06));
            for other in 0x7F01..=0x7F05 {
                assert_ne!(op::PROTECTION_REPAIR, OperationCode(other));
            }
            assert!(nv_stx_s3::op::S3OperationId::from_code(0x7F06).is_none());
            let l = storage_live();
            let ctx = repair(&l, &local(), ns(2), deadline()).unwrap();
            assert_eq!(*ctx.scope(), ns(2));
            assert_eq!(ctx.operation(), op::PROTECTION_REPAIR);
            assert_eq!(ctx.access(), AccessClass::Write);
            assert_eq!(ctx.issuer(), local().issuer);
            assert!(ctx.bucket().is_none() && ctx.object().is_none() && ctx.endpoint().is_none());
            assert!(ctx.fencing().writer.is_none() && ctx.fencing().placement.is_none());
            let live_ns = *l.namespaces.get(&ns(2)).unwrap();
            assert_eq!(ctx.fencing().namespace_epoch, live_ns.namespace_epoch);
            assert_eq!(ctx.policy_generation(), live_ns.policy_generation);
            let p = ctx.principal();
            assert_eq!(p.kind, PrincipalKind::ServiceIdentity);
            assert_eq!(p.home, PrincipalHome::Tenant(ns(2).tenant));
            assert_eq!(
                p.authority,
                AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap())
            );
            assert_eq!(
                *p.principal.as_bytes(),
                *local().admission.admission.as_bytes()
            );
            // (the SEAM-03 owner's Q1 (a)) none of the three restricted operations, so the maintenance scope is GcPlanning
            for restricted in [OP_PARITY_SCRUB, OP_SCRUB_OPEN, OP_AUDIT_SEAL] {
                assert_ne!(ctx.operation(), restricted);
            }
            let s = MetadataScope::for_maintenance(&ctx, deadline());
            assert_eq!(s.purpose(), ScopePurpose::GcPlanning);
            assert_eq!(s.operation(), Some(op::PROTECTION_REPAIR));
            let again = repair(&l, &local(), ns(2), deadline()).unwrap();
            assert!(
                !Arc::ptr_eq(&ctx, &again),
                "a repair context is never cached"
            );
        }

        /// S4.32 S6r part 2 DENY (SEAM-14 owner nv-stx7's ruling): an unbounded or passed deadline, an unknown or
        /// inactive namespace, another tenant's namespace of the same ID, a stale or absent admission and an lb mint
        /// nothing; a request or a claim naming PROTECTION_REPAIR is refused. PRESERVE on the same fixtures: the
        /// namespace itself.
        #[cfg(feature = "replica-write-mint")]
        #[test]
        fn s432_s6r_repair_write_context_is_refused_outside_the_live_view() {
            let l = storage_live();
            let mismatch = DomainError::ScopeMismatch;
            let deny = |r: Result<Arc<RequestContext>, DomainError>, want, what: &str| {
                assert_eq!(r.unwrap_err(), want, "{what}");
            };
            let now = Instant::now();
            deny(
                repair(
                    &l,
                    &local(),
                    ns(2),
                    Deadline::after(now, REPAIR_WRITE_MAX_DEADLINE + Duration::from_secs(1)),
                ),
                mismatch,
                "an unbounded deadline",
            );
            deny(
                repair(&l, &local(), ns(2), Deadline::after(now, Duration::ZERO)),
                mismatch,
                "a deadline already passed",
            );
            deny(
                repair(&l, &local(), ns(9), deadline()),
                mismatch,
                "a namespace the live view does not know",
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([2; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            deny(
                repair(&l, &local(), other_tenant, deadline()),
                mismatch,
                "another tenant's namespace of the same ID",
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            deny(
                repair(&inactive, &local(), ns(2), deadline()),
                mismatch,
                "an inactive namespace",
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            deny(
                repair(&stale, &local(), ns(2), deadline()),
                DomainError::StaleGeneration,
                "a stale admission",
            );
            deny(
                repair(&live(), &local(), ns(2), deadline()),
                mismatch,
                "storage not admitted",
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            deny(
                repair(&lb_admitted, &lb(), ns(2), deadline()),
                mismatch,
                "an lb never mints a repair context",
            );
            let mut p = parts(2);
            p.operation = op::PROTECTION_REPAIR;
            assert_eq!(
                mint_request_context(&authority(2, 1), &local(), p).unwrap_err(),
                mismatch,
                "mint_request_context never mints PROTECTION_REPAIR"
            );
            let mut c = claim();
            c.operation = op::PROTECTION_REPAIR;
            assert_eq!(
                check(&c, &peer(), &live()).unwrap_err(),
                mismatch,
                "a claim never carries PROTECTION_REPAIR"
            );
            // PRESERVE
            assert!(repair(&l, &local(), ns(2), deadline()).is_ok());
        }

        /// S6.25 (F) ALLOW: an admitted storage instance mints a grant for an Active namespace; every value is the live
        /// view's, the minter is this instance, and the grant passes its first revalidation.
        #[cfg(feature = "outbox-scan-mint")]
        #[test]
        fn s625f_an_admitted_storage_instance_mints_an_outbox_scan_grant_from_the_live_view() {
            let l = storage_live();
            let g = mint_outbox_scan_grant(&l, &local(), ns(2), deadline()).unwrap();
            let live_ns = *l.namespaces.get(&ns(2)).unwrap();
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.namespace_epoch(), live_ns.namespace_epoch);
            assert_eq!(g.policy_generation(), live_ns.policy_generation);
            assert_eq!(g.minted_by(), local().issuer);
            // SEAM-03 INV-MD-02: the scopes take every field from the grant, and name no principal
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            let s = MetadataScope::for_outbox_scan(&g, deadline());
            assert_eq!(s.purpose(), ScopePurpose::OutboxScan);
            assert_eq!(s.tenant_id(), Some(ns(2).tenant));
            assert_eq!(s.namespace_id(), Some(ns(2).namespace));
            assert_eq!(s.namespace_epoch(), g.namespace_epoch());
            assert_eq!(s.policy_generation(), g.policy_generation());
            assert!(s.principal().is_none());
            let pass = revalidate_outbox_scan(&l, &local(), &g).unwrap();
            assert_eq!(pass.grant().scope(), ns(2));
            let d = MetadataScope::for_feed_delivery(pass, "dev-gate/object.committed", deadline())
                .unwrap();
            assert_eq!(d.purpose(), ScopePurpose::FeedDelivery);
            assert_eq!(d.delivery_consumer(), Some("dev-gate/object.committed"));
            assert!(d.principal().is_none());
            let pass = revalidate_outbox_scan(&l, &local(), &g).unwrap();
            assert_eq!(pass.grant().scope(), ns(2));
            assert!(
                MetadataScope::for_feed_delivery(pass, "", deadline()).is_err(),
                "a consumer ID outside 1..=64 printable ASCII"
            );
            // ruling 1: Debug names the namespace and the epoch only
            let shown = format!("{g:?}");
            assert!(shown.contains("namespace") && shown.contains("namespace_epoch"));
            assert!(!shown.contains("policy_generation") && !shown.contains("minted_by"));
        }

        /// S6.25 (F) DENY (d): a non-storage role (lb), a storage instance not admitted now, and an admission whose
        /// service is not the instance are each `ScopeMismatch`; a stale admission generation is `StaleGeneration`; an
        /// unknown (or not Active: the view answers only Active ones) namespace is `ScopeMismatch`.
        #[cfg(feature = "outbox-scan-mint")]
        #[test]
        fn s625f_d_an_outbox_scan_grant_is_refused_outside_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                mint_outbox_scan_grant(&lb_admitted, &lb(), ns(2), deadline()).unwrap_err(),
                DomainError::ScopeMismatch,
                "a non-storage role"
            );
            assert_eq!(
                mint_outbox_scan_grant(&live(), &local(), ns(2), deadline()).unwrap_err(),
                DomainError::ScopeMismatch,
                "a storage instance not admitted now"
            );
            let mut wrong = local();
            wrong.admission.service = lb().issuer;
            assert_eq!(
                mint_outbox_scan_grant(&l, &wrong, ns(2), deadline()).unwrap_err(),
                DomainError::ScopeMismatch,
                "an admission naming another instance"
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                mint_outbox_scan_grant(&stale, &local(), ns(2), deadline()).unwrap_err(),
                DomainError::StaleGeneration,
                "a stale admission"
            );
            assert_eq!(
                mint_outbox_scan_grant(&l, &local(), ns(9), deadline()).unwrap_err(),
                DomainError::ScopeMismatch,
                "a namespace the live view does not answer (unknown or not Active)"
            );
            // PRESERVE on the same fixtures
            assert!(mint_outbox_scan_grant(&l, &local(), ns(2), deadline()).is_ok());
        }

        /// KMS 2e (ii-a1) ALLOW: an admitted storage instance mints a namespace-profile grant for an Active namespace of
        /// the named tenant; the epoch is the live view's, the minter this instance, and no principal is named.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn kms2e_an_admitted_storage_instance_mints_a_namespace_profile_grant() {
            let l = storage_live();
            let g = mint_namespace_profile_grant(
                &l,
                &local(),
                ns(2),
                deadline(),
                NamespaceAdminOp::SecurityProfileUpdate,
            )
            .unwrap();
            assert_eq!(g.scope(), ns(2));
            assert_eq!(
                g.namespace_epoch(),
                l.namespaces.get(&ns(2)).unwrap().namespace_epoch
            );
            assert_eq!(g.minted_by(), local().issuer);
            let shown = format!("{g:?}");
            assert!(shown.contains("namespace") && !shown.contains("minted_by"));
        }

        /// KMS 2e (ii-a1) DENY (nv-stx5's conditions 1-3): a non-storage role, a storage instance not admitted now, a
        /// stale admission, an unknown namespace, another tenant's namespace (the live view keys by both, so it answers
        /// nothing; concealed as `ScopeMismatch`) and a spent deadline are each refused.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn kms2e_a_namespace_profile_grant_is_refused_outside_its_conditions() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let refused = |live: &Live, local: &LocalService, scope, d| {
                mint_namespace_profile_grant(
                    live,
                    local,
                    scope,
                    d,
                    NamespaceAdminOp::SecurityProfileUpdate,
                )
                .unwrap_err()
            };
            assert_eq!(
                refused(&lb_admitted, &lb(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                refused(&stale, &local(), ns(2), deadline()),
                DomainError::StaleGeneration
            );
            assert_eq!(
                refused(&l, &local(), ns(9), deadline()),
                DomainError::ScopeMismatch
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([7; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            assert_eq!(
                refused(&l, &local(), other_tenant, deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                refused(&l, &local(), ns(2), spent),
                DomainError::StaleGeneration
            );
            // PRESERVE on the same fixtures
            assert!(
                mint_namespace_profile_grant(
                    &l,
                    &local(),
                    ns(2),
                    deadline(),
                    NamespaceAdminOp::SecurityProfileUpdate
                )
                .is_ok()
            );
        }

        /// KMS 2e (ii-a1) DENY (nv-stx5's ask (b), the 10 s cap at the mint): a dispatch deadline a minute away mints a
        /// grant that is spent once NAMESPACE_PROFILE_GRANT_MAX has passed, so its writes are refused from then on.
        /// ALLOW: a deadline inside the cap is the grant's own, unchanged.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn kms2e_a_namespace_profile_grant_never_outlives_the_cap() {
            let l = storage_live();
            let before = Instant::now();
            let far = Deadline::after(before, Duration::from_secs(60));
            let g = mint_namespace_profile_grant(
                &l,
                &local(),
                ns(2),
                far,
                NamespaceAdminOp::SecurityProfileUpdate,
            )
            .unwrap();
            let after = Instant::now();
            assert!(g.deadline().expired(after + NAMESPACE_PROFILE_GRANT_MAX));
            assert!(
                !g.deadline()
                    .expired(before + NAMESPACE_PROFILE_GRANT_MAX / 2)
            );
            assert!(!far.expired(after + NAMESPACE_PROFILE_GRANT_MAX));
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_namespace_profile_grant(
                &l,
                &local(),
                ns(2),
                near,
                NamespaceAdminOp::SecurityProfileUpdate,
            )
            .unwrap();
            assert_eq!(g.deadline(), near);
        }

        /// S4.18 B4. DENY: an lb instance (admitted or not), a storage instance with no live admission, a stale
        /// admission, an unknown namespace, another tenant's namespace and a spent deadline are each refused; a
        /// deadline a minute away is cut to BACKUP_POLICY_GRANT_MAX. ALLOW: an admitted storage instance mints a grant
        /// for an Active namespace at the live epoch, minted by itself, naming no principal.
        #[cfg(feature = "backup-policy-mint")]
        #[test]
        fn s418_a_backup_policy_grant_is_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let refused = |live: &Live, local: &LocalService, scope, d| {
                mint_backup_policy_grant(live, local, scope, d).unwrap_err()
            };
            assert_eq!(
                refused(&lb_admitted, &lb(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                refused(&stale, &local(), ns(2), deadline()),
                DomainError::StaleGeneration
            );
            assert_eq!(
                refused(&l, &local(), ns(9), deadline()),
                DomainError::ScopeMismatch
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([7; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            assert_eq!(
                refused(&l, &local(), other_tenant, deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                refused(&l, &local(), ns(2), spent),
                DomainError::StaleGeneration
            );
            // ALLOW on the same fixtures
            let before = Instant::now();
            let far = Deadline::after(before, Duration::from_secs(60));
            let g = mint_backup_policy_grant(&l, &local(), ns(2), far).unwrap();
            assert_eq!(g.scope(), ns(2));
            assert_eq!(
                g.namespace_epoch(),
                l.namespaces.get(&ns(2)).unwrap().namespace_epoch
            );
            assert_eq!(g.minted_by(), local().issuer);
            assert!(
                g.deadline()
                    .expired(Instant::now() + BACKUP_POLICY_GRANT_MAX)
            );
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_backup_policy_grant(&l, &local(), ns(2), near).unwrap();
            assert_eq!(g.deadline(), near);
            let shown = format!("{g:?}");
            assert!(shown.contains("namespace") && !shown.contains("minted_by"));
        }

        /// S2.7 task 3 (nv-stx's SEAM-02/01 ruling). DENY: an lb instance, a storage instance not admitted now, a stale
        /// admission, an unknown namespace, another tenant's namespace and a spent deadline are each refused. ALLOW: an
        /// admitted storage instance mints a grant carrying the live epoch and the named bucket, with no principal, its
        /// deadline cut to BUCKET_BINDING_GRANT_MAX and a deadline inside the cap kept unchanged.
        #[cfg(feature = "bucket-binding-mint")]
        #[test]
        fn s27_a_bucket_binding_grant_is_minted_only_by_an_admitted_storage_instance() {
            let bk = BucketId::from_bytes([5; 16]).unwrap();
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let refused = |live: &Live, local: &LocalService, scope, d| {
                mint_bucket_binding_grant(live, local, scope, bk, d).unwrap_err()
            };
            assert_eq!(
                refused(&lb_admitted, &lb(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), ns(2), deadline()),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                refused(&stale, &local(), ns(2), deadline()),
                DomainError::StaleGeneration
            );
            assert_eq!(
                refused(&l, &local(), ns(9), deadline()),
                DomainError::ScopeMismatch
            );
            let other_tenant = NamespaceScope {
                tenant: TenantId::from_bytes([7; 16]).unwrap(),
                namespace: ns(2).namespace,
            };
            assert_eq!(
                refused(&l, &local(), other_tenant, deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                refused(&l, &local(), ns(2), spent),
                DomainError::StaleGeneration
            );
            // ALLOW on the same fixtures
            let before = Instant::now();
            let far = Deadline::after(before, Duration::from_secs(60));
            let g = mint_bucket_binding_grant(&l, &local(), ns(2), bk, far).unwrap();
            let after = Instant::now();
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.bucket_named(), bk);
            assert_eq!(
                g.namespace_epoch(),
                l.namespaces.get(&ns(2)).unwrap().namespace_epoch
            );
            assert_eq!(g.minted_by(), local().issuer);
            assert!(g.deadline().expired(after + BUCKET_BINDING_GRANT_MAX));
            assert!(!g.deadline().expired(before + BUCKET_BINDING_GRANT_MAX / 2));
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_bucket_binding_grant(&l, &local(), ns(2), bk, near).unwrap();
            assert_eq!(g.deadline(), near);
            let shown = format!("{g:?}");
            assert!(shown.contains("namespace") && !shown.contains("minted_by"));
        }

        /// WP-D3-19 task 2 ALLOW: an admitted storage instance mints a limits grant for an Active namespace of the
        /// named tenant and for the tenant's own document; the minter is this instance and the deadline is capped.
        /// DENY: a non-storage role, an instance not admitted now, a stale admission, an unknown namespace, another
        /// tenant's namespace and a spent deadline are each refused, for either target where it applies.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s419b_limits_admin_grant_allow_and_deny() {
            let l = storage_live();
            let t = ns(2).tenant;
            let n = Some(ns(2).namespace);
            let g = mint_limits_admin_grant(&l, &local(), t, n, deadline()).unwrap();
            assert_eq!((g.tenant(), g.namespace()), (t, n));
            assert_eq!(g.minted_by(), local().issuer);
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let own = mint_limits_admin_grant(&l, &local(), t, None, far).unwrap();
            assert_eq!(own.namespace(), None);
            assert!(
                own.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let refused = |live: &Live, local: &LocalService, t, n, d| {
                mint_limits_admin_grant(live, local, t, n, d).unwrap_err()
            };
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            for target in [n, None] {
                assert_eq!(
                    refused(&lb_admitted, &lb(), t, target, deadline()),
                    DomainError::ScopeMismatch
                );
                assert_eq!(
                    refused(&live(), &local(), t, target, deadline()),
                    DomainError::ScopeMismatch
                );
            }
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                refused(&stale, &local(), t, n, deadline()),
                DomainError::StaleGeneration
            );
            assert_eq!(
                refused(&l, &local(), t, Some(ns(9).namespace), deadline()),
                DomainError::ScopeMismatch
            );
            let other = TenantId::from_bytes([7; 16]).unwrap();
            assert_eq!(
                refused(&l, &local(), other, n, deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                refused(&l, &local(), t, None, spent),
                DomainError::StaleGeneration
            );
        }

        /// S4.19 T3 ALLOW: an admitted storage instance mints a BudgetGrant admin grant for an Active namespace of the
        /// named tenant and grant kind 0x01 with no user, and (S4.19 T3 user grant) kind 0x02 with its user; the minter
        /// is this instance, the deadline is capped and Debug redacts the minter. DENY: an unknown namespace, another
        /// tenant's namespace, kind 0x02 without a user, kind 0x01 with one, kinds 0x00, 0x03, 0x04 and 0xFF with or
        /// without one (the kernel mint accepts 0x01 | 0x02 only), an lb instance, an unadmitted instance and a spent
        /// deadline are each refused.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s419_t3_budget_grant_admin_grant_allow_and_deny() {
            let l = storage_live();
            let t = ns(2).tenant;
            let n = ns(2).namespace;
            let u = PrincipalId::from_bytes([0x55; 16]).unwrap();
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_budget_grant_admin_grant(&l, &local(), t, n, 0x01, None, far).unwrap();
            assert_eq!((g.tenant(), g.namespace(), g.grant_kind()), (t, n, 0x01));
            assert_eq!(g.user(), None);
            assert_eq!(g.minted_by(), local().issuer);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let shown = format!("{g:?}");
            assert!(shown.contains("grant_kind") && !shown.contains("minted_by"));
            // ALLOW (S4.19 T3 user grant): 0x02 with its principal
            let p = mint_budget_grant_admin_grant(&l, &local(), t, n, 0x02, Some(u), far).unwrap();
            assert_eq!((p.grant_kind(), p.user()), (0x02, Some(u)));
            let refused = |live: &Live, local: &LocalService, t, n, k, user, d| {
                mint_budget_grant_admin_grant(live, local, t, n, k, user, d).unwrap_err()
            };
            assert_eq!(
                refused(&l, &local(), t, ns(9).namespace, 0x01, None, deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&l, &local(), t, ns(9).namespace, 0x02, Some(u), deadline()),
                DomainError::ScopeMismatch
            );
            let other = TenantId::from_bytes([7; 16]).unwrap();
            assert_eq!(
                refused(&l, &local(), other, n, 0x01, None, deadline()),
                DomainError::ScopeMismatch
            );
            // SEAM-21 INV-ADM-04: the kernel mint accepts (0x01, none) and (0x02, one principal) only
            for (k, user) in [
                (0x00, None),
                (0x00, Some(u)),
                (0x01, Some(u)),
                (0x02, None),
                (0x03, None),
                (0x03, Some(u)),
                (0x04, None),
                (0x04, Some(u)),
                (0xFF, None),
            ] {
                assert_eq!(
                    refused(&l, &local(), t, n, k, user, deadline()),
                    DomainError::ScopeMismatch,
                    "kind {k:#04x} user {user:?}"
                );
            }
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                refused(&lb_admitted, &lb(), t, n, 0x01, None, deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), t, n, 0x01, None, deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                refused(&l, &local(), t, n, 0x01, None, spent),
                DomainError::StaleGeneration
            );
        }

        /// S4.19 T3 user grant ALLOW: an admitted storage instance mints a user-target limits grant with no namespace
        /// (the TenantUser writer) and with an Active namespace of the tenant (the install), naming the user. DENY: an
        /// unknown or another tenant's namespace, an lb instance and an unadmitted instance.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s419_t3_user_limits_admin_grant_allow_and_deny() {
            let l = storage_live();
            let t = ns(2).tenant;
            let n = Some(ns(2).namespace);
            let u = PrincipalId::from_bytes([0x55; 16]).unwrap();
            let g = mint_user_limits_admin_grant(&l, &local(), t, None, u, deadline()).unwrap();
            assert_eq!((g.tenant(), g.namespace(), g.user()), (t, None, Some(u)));
            let i = mint_user_limits_admin_grant(&l, &local(), t, n, u, deadline()).unwrap();
            assert_eq!((i.namespace(), i.user()), (n, Some(u)));
            // a plain grant names no user
            let plain = mint_limits_admin_grant(&l, &local(), t, n, deadline()).unwrap();
            assert_eq!(plain.user(), None);
            let refused = |live: &Live, local: &LocalService, n| {
                mint_user_limits_admin_grant(live, local, t, n, u, deadline()).unwrap_err()
            };
            assert_eq!(
                refused(&l, &local(), Some(ns(9).namespace)),
                DomainError::ScopeMismatch
            );
            let other = TenantId::from_bytes([7; 16]).unwrap();
            assert_eq!(
                mint_user_limits_admin_grant(&l, &local(), other, n, u, deadline()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                refused(&lb_admitted, &lb(), None),
                DomainError::ScopeMismatch
            );
            assert_eq!(refused(&live(), &local(), None), DomainError::ScopeMismatch);
        }

        /// S4.19 T1 slice 5 (SEAM-03 owner nv-stx5, purpose 44). ALLOW: an admitted storage instance mints a system
        /// inventory read grant, minted by itself, its deadline capped at NAMESPACE_PROFILE_GRANT_MAX;
        /// `MetadataScope::for_system_inventory_read` takes it as an Administrative scope of no tenant and no namespace,
        /// purpose 44, naming no actor and self-marked by nothing (it writes nothing). DENY: an lb instance (admitted or
        /// not), a storage instance with no live admission, a stale admission and a spent deadline are each refused.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s419_t1e_a_system_inventory_read_grant_is_minted_only_by_an_admitted_storage_instance() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_metadata::key::DomainClass;
            let l = storage_live();
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_system_inventory_read_grant(&l, &local(), far).unwrap();
            assert_eq!(g.minted_by(), local().issuer);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_system_inventory_read(g);
            assert_eq!(s.purpose(), ScopePurpose::SystemInventoryRead);
            assert_eq!(ScopePurpose::SystemInventoryRead as u8, 44);
            assert_eq!(s.domain(), DomainClass::Administrative);
            assert_eq!((s.tenant_id(), s.namespace_id()), (None, None));
            assert_eq!(s.profile_actor(), None);
            assert!(s.self_marked_commit().is_none());
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_system_inventory_read_grant(&l, &local(), near).unwrap();
            assert_eq!(g.deadline(), near);
            let shown = format!("{g:?}");
            assert!(shown.contains("SystemInventoryReadGrant") && !shown.contains("minted_by"));
            // DENY
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                mint_system_inventory_read_grant(&lb_admitted, &lb(), deadline()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                mint_system_inventory_read_grant(&live(), &local(), deadline()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                mint_system_inventory_read_grant(&stale, &local(), deadline()).unwrap_err(),
                DomainError::StaleGeneration
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                mint_system_inventory_read_grant(&l, &local(), spent).unwrap_err(),
                DomainError::StaleGeneration
            );
        }

        /// S4.19 T1 slice 3 (SEAM-03 owner nv-stx5's yes, purpose 42, C5). ALLOW: an admitted storage instance mints a
        /// tenant inventory read grant for the named tenant, minted by itself, its deadline capped at
        /// NAMESPACE_PROFILE_GRANT_MAX; `MetadataScope::for_tenant_inventory_read` takes it as an Administrative scope of
        /// that tenant, no namespace, purpose 42, naming the actor and self-marked by nothing (it writes nothing). DENY:
        /// an lb instance (admitted or not), a storage instance with no live admission, a stale admission and a spent
        /// deadline are each refused.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s419_t1c_a_tenant_inventory_read_grant_is_minted_only_by_an_admitted_storage_instance() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_metadata::key::DomainClass;
            let l = storage_live();
            let t = ns(2).tenant;
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_tenant_inventory_read_grant(&l, &local(), t, far).unwrap();
            assert_eq!(g.tenant(), t);
            assert_eq!(g.minted_by(), local().issuer);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let actor = PrincipalId::from_bytes([0x5A; 16]).unwrap();
            let s = MetadataScope::for_tenant_inventory_read(g, actor);
            assert_eq!(s.purpose(), ScopePurpose::TenantInventoryRead);
            assert_eq!(ScopePurpose::TenantInventoryRead as u8, 42);
            assert_eq!(s.domain(), DomainClass::Administrative);
            assert_eq!((s.tenant_id(), s.namespace_id()), (Some(t), None));
            assert_eq!(s.profile_actor(), Some(&actor));
            assert!(s.self_marked_commit().is_none());
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_tenant_inventory_read_grant(&l, &local(), t, near).unwrap();
            assert_eq!(g.deadline(), near);
            let shown = format!("{g:?}");
            assert!(shown.contains("tenant") && !shown.contains("minted_by"));
            // DENY
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                mint_tenant_inventory_read_grant(&lb_admitted, &lb(), t, deadline()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                mint_tenant_inventory_read_grant(&live(), &local(), t, deadline()).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                mint_tenant_inventory_read_grant(&stale, &local(), t, deadline()).unwrap_err(),
                DomainError::StaleGeneration
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(
                mint_tenant_inventory_read_grant(&l, &local(), t, spent).unwrap_err(),
                DomainError::StaleGeneration
            );
        }

        /// S1.18 step 3 (nv-stx5's conditions 1 and 4). DENY: an lb instance (admitted or not), a storage instance with
        /// no live admission, one at a stale admission, and a spent deadline are each refused; a deadline a minute away
        /// is cut to CLUSTER_SESSION_GRANT_MAX. ALLOW: an admitted storage instance mints a grant whose actor is itself
        /// and whose deadline inside the cap is the dispatch's own.
        #[cfg(feature = "cluster-session-mint")]
        #[test]
        fn s118_a_cluster_session_read_grant_is_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let refused = |live: &Live, local: &LocalService, d| {
                mint_cluster_session_read_grant(live, local, d).unwrap_err()
            };
            assert_eq!(
                refused(&lb_admitted, &lb(), deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), deadline()),
                DomainError::ScopeMismatch
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                refused(&stale, &local(), deadline()),
                DomainError::StaleGeneration
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(refused(&l, &local(), spent), DomainError::StaleGeneration);
            // the cap
            let before = Instant::now();
            let far = Deadline::after(before, Duration::from_secs(60));
            let g = mint_cluster_session_read_grant(&l, &local(), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            // PRESERVE on the same fixtures
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_cluster_session_read_grant(&l, &local(), near).unwrap();
            assert_eq!(g.deadline(), near);
            assert_eq!(g.minted_by(), local().issuer);
        }

        /// S1.18 issuer (nv-stx5's rulings Q2 and Q3): the account lookup's and the session issue's grants are minted
        /// under the same checks as the read grant. DENY: an lb instance and a storage instance with no live admission
        /// are refused, a stale admission and a spent deadline too, and a minute's deadline is cut to the 5 s cap.
        /// ALLOW: an admitted storage instance mints both, actor itself, the dispatch's own deadline inside the cap.
        #[cfg(feature = "cluster-session-mint")]
        #[test]
        fn s118_issuer_grants_are_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&live(), local(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_cluster_account_lookup_grant(live, &who, d).unwrap_err(),
                    want
                );
                assert_eq!(
                    mint_cluster_session_issue_grant(live, &who, d).unwrap_err(),
                    want
                );
                // S4.21 cluster logout: the revoke grant under the same checks
                assert_eq!(
                    mint_cluster_session_revoke_grant(live, &who, d).unwrap_err(),
                    want
                );
            }
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_cluster_account_lookup_grant(&l, &local(), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            let g = mint_cluster_session_issue_grant(&l, &local(), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            // PRESERVE on the same fixtures
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_cluster_account_lookup_grant(&l, &local(), near).unwrap();
            assert_eq!((g.deadline(), g.minted_by()), (near, local().issuer));
            let g = mint_cluster_session_issue_grant(&l, &local(), near).unwrap();
            assert_eq!((g.deadline(), g.minted_by()), (near, local().issuer));
            let g = mint_cluster_session_revoke_grant(&l, &local(), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            let g = mint_cluster_session_revoke_grant(&l, &local(), near).unwrap();
            assert_eq!((g.deadline(), g.minted_by()), (near, local().issuer));
        }

        /// S4.21 evaluate (nv-stx5's SEAM-03 ruling, item 1). DENY: an lb instance, a storage instance with no live
        /// admission and a spent deadline are refused; a deadline a minute away is cut to CLUSTER_SESSION_GRANT_MAX.
        /// ALLOW: an admitted storage instance mints a grant naming the dispatch's namespace and subject, its actor
        /// itself.
        #[cfg(feature = "cluster-session-mint")]
        #[test]
        fn s421_a_namespace_authz_read_grant_is_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let subject = nv_stx_types::id::PrincipalId::from_bytes([0xA1; 16]).unwrap();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let refused = |live: &Live, local: &LocalService, d| {
                mint_namespace_authz_read_grant(live, local, ns(2), subject, d).unwrap_err()
            };
            assert_eq!(
                refused(&lb_admitted, &lb(), deadline()),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                refused(&live(), &local(), deadline()),
                DomainError::ScopeMismatch
            );
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            assert_eq!(refused(&l, &local(), spent), DomainError::StaleGeneration);
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_namespace_authz_read_grant(&l, &local(), ns(2), subject, far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_namespace_authz_read_grant(&l, &local(), ns(2), subject, near).unwrap();
            assert_eq!(g.deadline(), near);
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.subject(), subject);
        }

        /// S4.3 PR-C C1 (R-S43C1). DENY: an lb instance (admitted), a storage instance with no live admission, one at
        /// a stale admission, a namespace the live view does not answer (unknown or not Active) and a spent deadline
        /// are each refused; a deadline an hour away is cut to RETIRE_CENSUS_GRANT_MAX. ALLOW: an admitted storage
        /// instance mints a grant for the Active namespace at its live epoch and policy generation, actor itself.
        #[cfg(feature = "retire-census-mint")]
        #[test]
        fn s43c1_a_retire_census_grant_is_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, n, d, want) in [
                (
                    &lb_admitted,
                    lb(),
                    2,
                    deadline(),
                    DomainError::ScopeMismatch,
                ),
                (&live(), local(), 2, deadline(), DomainError::ScopeMismatch),
                (&stale, local(), 2, deadline(), DomainError::StaleGeneration),
                (&l, local(), 3, deadline(), DomainError::ScopeMismatch),
                (&l, local(), 2, spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_retire_census_grant(live, &who, ns(n), d).unwrap_err(),
                    want
                );
            }
            let far = Deadline::after(Instant::now(), Duration::from_secs(3600));
            let g = mint_retire_census_grant(&l, &local(), ns(2), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + RETIRE_CENSUS_GRANT_MAX)
            );
            // PRESERVE on the same fixtures
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_retire_census_grant(&l, &local(), ns(2), near).unwrap();
            let live_ns = l.namespaces[&ns(2)];
            assert_eq!(g.deadline(), near);
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.namespace_epoch(), live_ns.namespace_epoch);
            assert_eq!(g.policy_generation(), live_ns.policy_generation);
        }

        /// S4.32 S6r (nv-stx-6e's P3). DENY: an lb instance (admitted), a storage instance with no live admission, one
        /// at a stale admission, a namespace the live view does not answer (unknown or not Active) and a spent deadline
        /// are each refused; a deadline an hour away is cut to PROTECTION_CENSUS_GRANT_MAX. ALLOW: an admitted storage
        /// instance mints a grant for the Active namespace at its live epoch and policy generation, actor itself.
        #[cfg(feature = "protection-census-mint")]
        #[test]
        fn s432_s6r_protection_census_grant_is_minted_only_by_an_admitted_storage_instance() {
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, n, d, want) in [
                (
                    &lb_admitted,
                    lb(),
                    2,
                    deadline(),
                    DomainError::ScopeMismatch,
                ),
                (&live(), local(), 2, deadline(), DomainError::ScopeMismatch),
                (&stale, local(), 2, deadline(), DomainError::StaleGeneration),
                (&l, local(), 3, deadline(), DomainError::ScopeMismatch),
                (&l, local(), 2, spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_protection_census_grant(live, &who, ns(n), d).unwrap_err(),
                    want
                );
            }
            let far = Deadline::after(Instant::now(), Duration::from_secs(3600));
            let g = mint_protection_census_grant(&l, &local(), ns(2), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + PROTECTION_CENSUS_GRANT_MAX)
            );
            // PRESERVE on the same fixtures
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_protection_census_grant(&l, &local(), ns(2), near).unwrap();
            let live_ns = l.namespaces[&ns(2)];
            assert_eq!(g.deadline(), near);
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.namespace_epoch(), live_ns.namespace_epoch);
            assert_eq!(g.policy_generation(), live_ns.policy_generation);
        }

        /// S4.32 S6r PR C (XO ruling option 1). DENY: an lb instance (admitted), a storage instance with no live
        /// admission, one at a stale admission, a namespace the live view does not answer (unknown or not Active) and a
        /// spent deadline are each refused; a deadline an hour away is cut to PROTECTION_AUDIT_GRANT_MAX. ALLOW: an
        /// admitted storage instance mints a grant for the Active namespace at its live epoch and policy generation,
        /// writer itself, and its scope is the self-marked ProtectionAudit scope of that namespace with no principal.
        #[cfg(feature = "protection-audit-mint")]
        #[test]
        fn s432_s6r_protection_audit_grant_is_minted_only_by_an_admitted_storage_instance() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_types::id::CommitId;
            let l = storage_live();
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, n, d, want) in [
                (
                    &lb_admitted,
                    lb(),
                    2,
                    deadline(),
                    DomainError::ScopeMismatch,
                ),
                (&live(), local(), 2, deadline(), DomainError::ScopeMismatch),
                (&stale, local(), 2, deadline(), DomainError::StaleGeneration),
                (&l, local(), 3, deadline(), DomainError::ScopeMismatch),
                (&l, local(), 2, spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_protection_audit_grant(live, &who, ns(n), d).unwrap_err(),
                    want
                );
            }
            let far = Deadline::after(Instant::now(), Duration::from_secs(3600));
            let g = mint_protection_audit_grant(&l, &local(), ns(2), far).unwrap();
            assert!(
                g.deadline()
                    .expired(Instant::now() + PROTECTION_AUDIT_GRANT_MAX)
            );
            // PRESERVE on the same fixtures
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_protection_audit_grant(&l, &local(), ns(2), near).unwrap();
            let live_ns = l.namespaces[&ns(2)];
            assert_eq!(g.deadline(), near);
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.scope(), ns(2));
            assert_eq!(g.namespace_epoch(), live_ns.namespace_epoch);
            assert_eq!(g.policy_generation(), live_ns.policy_generation);
            let commit = CommitId::from_bytes([0x58; 16]).unwrap();
            let s = MetadataScope::for_protection_audit(g, commit);
            assert_eq!(s.purpose(), ScopePurpose::ProtectionAudit);
            assert_eq!(s.self_marked_commit(), Some(&commit));
            assert!(s.principal().is_none());
            assert_eq!(s.namespace_id(), Some(ns(2).namespace));
        }

        /// S5.8 slice 1 (nv-stx5's SEAM-03 ruling of 15 November 2026, item 3 (a)). ALLOW: CP-023's forwarded dispatch
        /// (host method 0x0101) through an admitted storage instance mints a grant whose actor is this instance and
        /// whose deadline is capped, and `MetadataScope::for_ingress_groups` takes it: an infrastructure IngressGroups
        /// scope that builds a group's `0x0B` key. DENY: the agent's own dispatch, any other provider, CP-023 under
        /// another host method or a look-alike name, an lb instance, a storage instance with no live admission, a stale
        /// admission and a spent deadline are each refused.
        #[cfg(feature = "namespace-profile-mint")]
        #[test]
        fn s58_an_ingress_groups_read_grant_is_minted_only_for_cp_023() {
            use nv_stx_metadata::authority::{
                IngressGroupKey, MetadataScope, RecordKey as _, ScopePurpose,
            };
            use nv_stx_metadata::key::DomainClass;
            let l = storage_live();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            // ALLOW
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_ingress_groups_read_grant(&l, &local(), cp_023, far).unwrap();
            assert_eq!(g.minted_by(), local().issuer);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_ingress_groups(g);
            assert_eq!(s.purpose(), ScopePurpose::IngressGroups);
            assert_eq!(s.domain(), DomainClass::Infrastructure);
            assert!(s.tenant_id().is_none() && s.namespace_id().is_none());
            let group = nv_stx_types::id::IngressGroupId::from_bytes([0x16; 16]).unwrap();
            assert!(IngressGroupKey { group }.encode(&s).is_ok());
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g = mint_ingress_groups_read_grant(&l, &local(), cp_023, near).unwrap();
            assert_eq!(g.deadline(), near);
            // DENY: every origin but CP-023 under 0x0101
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-019",
                },
                DispatchOriginRef::Provider {
                    code: 0x0102,
                    provider: "cp-023",
                },
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "CP-023",
                },
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-0230",
                },
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "",
                },
            ] {
                assert_eq!(
                    mint_ingress_groups_read_grant(&l, &local(), origin, deadline()).unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: CP-023's dispatch through the wrong instance, a stale admission or a spent deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&live(), local(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_ingress_groups_read_grant(live, &who, cp_023, d).unwrap_err(),
                    want
                );
            }
            // PRESERVE on the same fixtures
            assert!(mint_ingress_groups_read_grant(&l, &local(), cp_023, deadline()).is_ok());
        }

        /// S5.8 slice 2 (nv-stx7's write-mint ruling, conditions 1-4; nv-stx5's rulings (C), (D)). ALLOW: CP-023's
        /// forwarded dispatch with the evaluator's sealed write allow for this cluster mints a grant carrying the allow's
        /// principal, state generation, binding and row revision, its actor this instance and its deadline capped
        /// (within 30 s); `MetadataScope::for_ingress_groups_write` takes it. DENY: the host, another provider, a READ
        /// allow, another action, another cluster's allow, a spent deadline, an lb instance, a stale admission; and the
        /// seal refuses an allow naming generation 0 or row revision 0.
        #[cfg(all(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
        #[test]
        fn s58_an_ingress_groups_write_grant_consumes_a_write_allow_for_cp_023_only() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_types::id::{ClusterId, CommitId, RoleBindingId};
            let l = storage_live();
            let here = ClusterId::from_bytes([0xC1; 16]).unwrap();
            let elsewhere = ClusterId::from_bytes([0xC2; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let facts = |action: &str, cluster: ClusterId| SystemWriteAllowFacts {
                action: action.parse().unwrap(),
                cluster,
                principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
                principal_state_generation: 3,
                binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
                binding_revision: 2,
            };
            let allow =
                |action: &str, cluster| seal_system_write_allow(facts(action, cluster)).unwrap();
            // independent oracle: the action text as SEAM-14's catalogue spells it
            assert_eq!(
                INGRESS_GROUPS_WRITE_ACTION,
                "mgmt:system.ingress_groups.write"
            );
            assert!(NAMESPACE_PROFILE_GRANT_MAX <= Duration::from_secs(30));
            // ALLOW
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_ingress_groups_write_grant(
                &l,
                &local(),
                cp_023,
                allow(INGRESS_GROUPS_WRITE_ACTION, here),
                here,
                far,
            )
            .unwrap();
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.principal().as_bytes(), &[0xA1; 16]);
            assert_eq!(g.principal_state_generation(), 3);
            assert_eq!(g.binding().as_bytes(), &[0xB6; 16]);
            assert_eq!(g.binding_revision(), 2);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_ingress_groups_write(
                g,
                CommitId::from_bytes([0xC9; 16]).unwrap(),
            );
            assert_eq!(s.purpose(), ScopePurpose::IngressGroupsWrite);
            let f = s.ingress_write().unwrap();
            assert_eq!((f.principal_state_generation, f.binding_revision), (3, 2));
            assert!(MetadataScope::for_admin_audit(&s).is_ok());
            // DENY: the origin
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
                DispatchOriginRef::Provider {
                    code: 0x0102,
                    provider: "cp-023",
                },
            ] {
                assert_eq!(
                    mint_ingress_groups_write_grant(
                        &l,
                        &local(),
                        origin,
                        allow(INGRESS_GROUPS_WRITE_ACTION, here),
                        here,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: a read allow, another action, another cluster's allow
            for (action, cluster) in [
                ("mgmt:system.ingress_groups.read", here),
                ("mgmt:tenants.limits.update", here),
                (INGRESS_GROUPS_WRITE_ACTION, elsewhere),
            ] {
                assert_eq!(
                    mint_ingress_groups_write_grant(
                        &l,
                        &local(),
                        cp_023,
                        allow(action, cluster),
                        here,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{action} {cluster:?}"
                );
            }
            // DENY: the instance, its admission, the deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_ingress_groups_write_grant(
                        live,
                        &who,
                        cp_023,
                        allow(INGRESS_GROUPS_WRITE_ACTION, here),
                        here,
                        d
                    )
                    .unwrap_err(),
                    want
                );
            }
            // DENY: the seal names a decided state or nothing
            let mut f0 = facts(INGRESS_GROUPS_WRITE_ACTION, here);
            f0.principal_state_generation = 0;
            assert_eq!(
                seal_system_write_allow(f0).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let mut r0 = facts(INGRESS_GROUPS_WRITE_ACTION, here);
            r0.binding_revision = 0;
            assert_eq!(
                seal_system_write_allow(r0).unwrap_err(),
                DomainError::ScopeMismatch
            );
            // PRESERVE on the same fixtures
            assert!(
                mint_ingress_groups_write_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(INGRESS_GROUPS_WRITE_ACTION, here),
                    here,
                    deadline()
                )
                .is_ok()
            );
        }

        /// SEAM-06 §3.15.5 (nv-stx5's condition 4, nv-stx7's ruling of 20 November 2026). ALLOW: CP-023's forwarded
        /// dispatch with the evaluator's sealed `mgmt:system.time_policy.update` allow for this cluster mints a grant
        /// carrying the allow's principal, generation and binding, its actor this instance, its deadline capped; the
        /// scope built from it is `TimePolicyWrite`. DENY: the host, another provider, the READ allow, an ingress-group
        /// write allow, another cluster's allow, a stale admission and a spent deadline.
        #[cfg(all(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
        #[test]
        fn ttp_a_time_policy_write_grant_consumes_an_update_allow_for_cp_023_only() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            use nv_stx_types::id::{ClusterId, RoleBindingId};
            let l = storage_live();
            let here = ClusterId::from_bytes([0xC1; 16]).unwrap();
            let elsewhere = ClusterId::from_bytes([0xC2; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let allow = |action: &str, cluster: ClusterId| {
                seal_system_write_allow(SystemWriteAllowFacts {
                    action: action.parse().unwrap(),
                    cluster,
                    principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
                    principal_state_generation: 3,
                    binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
                    binding_revision: 2,
                })
                .unwrap()
            };
            // independent oracle: the action text as SEAM-14's catalogue spells it
            assert_eq!(TIME_POLICY_UPDATE_ACTION, "mgmt:system.time_policy.update");
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_time_policy_write_grant(
                &l,
                &local(),
                cp_023,
                allow(TIME_POLICY_UPDATE_ACTION, here),
                here,
                far,
            )
            .unwrap();
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(g.principal().as_bytes(), &[0xA1; 16]);
            assert_eq!(g.principal_state_generation(), 3);
            assert_eq!(g.binding().as_bytes(), &[0xB6; 16]);
            // XO ruling M1: the binding's record revision travels with the grant for CP-019's in-transaction re-check
            assert_eq!(g.binding_revision(), 2);
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_time_policy_write(g);
            assert_eq!(s.purpose(), ScopePurpose::TimePolicyWrite);
            assert_eq!(
                s.time_policy_writer().map(|p| *p.as_bytes()),
                Some([0xA1; 16])
            );
            let f = s.time_policy_write().unwrap();
            assert_eq!(
                (
                    f.principal_state_generation,
                    *f.binding.as_bytes(),
                    f.binding_revision
                ),
                (3, [0xB6; 16], 2)
            );
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
                DispatchOriginRef::Provider {
                    code: 0x0102,
                    provider: "cp-023",
                },
            ] {
                assert_eq!(
                    mint_time_policy_write_grant(
                        &l,
                        &local(),
                        origin,
                        allow(TIME_POLICY_UPDATE_ACTION, here),
                        here,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            for (action, cluster) in [
                ("mgmt:system.time_policy.read", here),
                (INGRESS_GROUPS_WRITE_ACTION, here),
                (TIME_POLICY_UPDATE_ACTION, elsewhere),
            ] {
                assert_eq!(
                    mint_time_policy_write_grant(
                        &l,
                        &local(),
                        cp_023,
                        allow(action, cluster),
                        here,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{action} {cluster:?}"
                );
            }
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, d) in [(&stale, deadline()), (&l, spent)] {
                assert_eq!(
                    mint_time_policy_write_grant(
                        live,
                        &local(),
                        cp_023,
                        allow(TIME_POLICY_UPDATE_ACTION, here),
                        here,
                        d
                    )
                    .unwrap_err(),
                    DomainError::StaleGeneration
                );
            }
        }

        /// S5.8 slice 1, SEAM-14 part I (nv-stx5's ruling on RoleBindingRead (25), item (a)). ALLOW: the agent's own
        /// evaluate dispatch through an admitted storage instance mints a grant naming the subject, its actor this
        /// instance and its deadline cut to CLUSTER_SESSION_GRANT_MAX, and `MetadataScope::for_role_binding_read`
        /// takes it (a RoleBindingRead scope bound to that subject). DENY: any provider's forwarded dispatch (CP-023
        /// included), an lb instance, a storage instance with no live admission, a stale admission and a spent deadline.
        #[cfg(feature = "cluster-session-mint")]
        #[test]
        fn s58_a_system_authz_read_grant_is_minted_only_for_the_evaluate_dispatch() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            let l = storage_live();
            let subject = nv_stx_types::id::PrincipalId::from_bytes([0xA2; 16]).unwrap();
            // ALLOW
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g =
                mint_system_authz_read_grant(&l, &local(), DispatchOriginRef::Host, subject, far)
                    .unwrap();
            assert_eq!((g.subject(), g.minted_by()), (subject, local().issuer));
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            let s = MetadataScope::for_role_binding_read(g);
            assert_eq!(s.purpose(), ScopePurpose::RoleBindingRead);
            assert_eq!(s.binding_subject(), Some(&subject));
            assert!(s.tenant_id().is_none() && s.namespace_id().is_none());
            let near = Deadline::after(Instant::now(), Duration::from_secs(2));
            let g =
                mint_system_authz_read_grant(&l, &local(), DispatchOriginRef::Host, subject, near)
                    .unwrap();
            assert_eq!(g.deadline(), near);
            // DENY: a forwarded provider dispatch, whoever forwards it
            for (code, provider) in [(0x0101, "cp-023"), (0x0101, "cp-018"), (0x0102, "cp-019")] {
                let origin = DispatchOriginRef::Provider { code, provider };
                assert_eq!(
                    mint_system_authz_read_grant(&l, &local(), origin, subject, deadline())
                        .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: the wrong instance, a stale admission, a spent deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&live(), local(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_system_authz_read_grant(live, &who, DispatchOriginRef::Host, subject, d)
                        .unwrap_err(),
                    want
                );
            }
        }

        /// S5.8 slice 2: the write's evaluate read grant. ALLOW: CP-023's forwarded dispatch under 0x0101 through an
        /// admitted storage instance mints a RoleBindingRead grant naming the subject, cut to CLUSTER_SESSION_GRANT_MAX.
        /// DENY: the host (the agent's own evaluate keeps its own door), another provider or method, an lb instance,
        /// a stale admission and a spent deadline.
        #[cfg(all(feature = "cluster-session-mint", feature = "namespace-profile-mint"))]
        #[test]
        fn s58w_the_write_evaluate_read_grant_is_minted_for_cp_023_only() {
            use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
            let l = storage_live();
            let subject = nv_stx_types::id::PrincipalId::from_bytes([0xA3; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g =
                mint_ingress_write_authz_read_grant(&l, &local(), cp_023, subject, far).unwrap();
            assert_eq!((g.subject(), g.minted_by()), (subject, local().issuer));
            assert!(
                g.deadline()
                    .expired(Instant::now() + CLUSTER_SESSION_GRANT_MAX)
            );
            let s = MetadataScope::for_role_binding_read(g);
            assert_eq!(s.purpose(), ScopePurpose::RoleBindingRead);
            assert_eq!(s.binding_subject(), Some(&subject));
            let others = [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
                DispatchOriginRef::Provider {
                    code: 0x0102,
                    provider: "cp-023",
                },
            ];
            for origin in others {
                assert_eq!(
                    mint_ingress_write_authz_read_grant(&l, &local(), origin, subject, deadline())
                        .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_ingress_write_authz_read_grant(live, &who, cp_023, subject, d)
                        .unwrap_err(),
                    want
                );
            }
        }

        /// (S3.6 slice 2; SEAM-03 owner nv-stx's ruling Q1 (b), SEAM-14 owner nv-stx7's Q5) ALLOW: CP-023's forwarded
        /// dispatch with the evaluator's sealed allow of `mgmt:tenants.users.create` for this cluster mints a grant
        /// carrying the allow's principal as its actor, the target's tenant, namespace and CommitId, its deadline
        /// capped; `MetadataScope::for_tenant_user_create` takes it: a `PrincipalAdmin` scope of CreatePrincipal,
        /// self-marked, the actor its one `0x0B` actor. Its evaluate read grant is minted for CP-023 only. DENY: the host,
        /// another provider or method, another action's allow (the ingress write's, the tenant limits'), another
        /// cluster's allow, an lb instance, a stale admission and a spent deadline; no allow, no grant (the type).
        #[cfg(all(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
        #[test]
        fn s36u_a_tenant_user_create_grant_consumes_its_allow_for_cp_023_only() {
            use nv_stx_metadata::authority::{MetadataScope, OP_CREATE_PRINCIPAL, ScopePurpose};
            use nv_stx_types::id::{ClusterId, CommitId, RoleBindingId};
            let l = storage_live();
            let here = ClusterId::from_bytes([0xC1; 16]).unwrap();
            let elsewhere = ClusterId::from_bytes([0xC2; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let actor = PrincipalId::from_bytes([0xA1; 16]).unwrap();
            let allow = |action: &str, cluster: ClusterId| {
                seal_system_write_allow(SystemWriteAllowFacts {
                    action: action.parse().unwrap(),
                    cluster,
                    principal: actor,
                    principal_state_generation: 3,
                    binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
                    binding_revision: 2,
                })
                .unwrap()
            };
            let target = TenantUserTarget {
                tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
                commit: CommitId::from_bytes([0xC9; 16]).unwrap(),
            };
            // independent oracle: the action text as SEAM-14's catalogue spells it
            assert_eq!(TENANT_USERS_CREATE_ACTION, "mgmt:tenants.users.create");
            // ALLOW
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let g = mint_tenant_user_create_grant(
                &l,
                &local(),
                cp_023,
                allow(TENANT_USERS_CREATE_ACTION, here),
                here,
                target,
                far,
            )
            .unwrap();
            assert_eq!(g.minted_by(), local().issuer);
            assert_eq!(
                (g.actor(), g.tenant(), g.namespace(), g.commit()),
                (actor, target.tenant, target.namespace, target.commit)
            );
            // (the M2 re-check) the decision's own state generation, binding and binding revision, from the allow
            let decided = RoleBindingId::from_bytes([0xB6; 16]).unwrap();
            assert_eq!(
                (
                    g.actor_state_generation(),
                    g.binding(),
                    g.binding_revision()
                ),
                (3, decided, 2)
            );
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_tenant_user_create(g).unwrap();
            let f = s.tenant_user_allow().unwrap();
            assert_eq!(
                (
                    f.principal,
                    f.principal_state_generation,
                    f.binding,
                    f.binding_revision
                ),
                (actor, 3, decided, 2)
            );
            assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
            assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
            assert_eq!(
                (s.tenant_id(), s.namespace_id()),
                (Some(target.tenant), Some(target.namespace))
            );
            assert_eq!(s.profile_actor(), Some(&actor));
            assert_eq!(s.self_marked_commit(), Some(&target.commit));
            // the evaluate's read grant: CP-023 only
            let r = mint_tenant_user_authz_read_grant(&l, &local(), cp_023, actor, far).unwrap();
            assert_eq!(r.subject(), actor);
            // DENY: the origin, for both
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
                DispatchOriginRef::Provider {
                    code: 0x0102,
                    provider: "cp-023",
                },
            ] {
                assert_eq!(
                    mint_tenant_user_create_grant(
                        &l,
                        &local(),
                        origin,
                        allow(TENANT_USERS_CREATE_ACTION, here),
                        here,
                        target,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
                assert_eq!(
                    mint_tenant_user_authz_read_grant(&l, &local(), origin, actor, deadline())
                        .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: another action's allow, another cluster's allow
            for (action, cluster) in [
                (INGRESS_GROUPS_WRITE_ACTION, here),
                ("mgmt:tenants.limits.update", here),
                (TENANT_USERS_CREATE_ACTION, elsewhere),
            ] {
                assert_eq!(
                    mint_tenant_user_create_grant(
                        &l,
                        &local(),
                        cp_023,
                        allow(action, cluster),
                        here,
                        target,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{action} {cluster:?}"
                );
            }
            // DENY: the instance, its admission, the deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_tenant_user_create_grant(
                        live,
                        &who,
                        cp_023,
                        allow(TENANT_USERS_CREATE_ACTION, here),
                        here,
                        target,
                        d
                    )
                    .unwrap_err(),
                    want
                );
            }
        }

        /// (S3.6 slice 3; SEAM-03 owner nv-stx's ruling Q1 of 20 November 2026) The op variant is in the kernel-minted
        /// grant and checked at consumption. ALLOW: the allow of `mgmt:tenants.users.s3_credentials.create` mints an
        /// add-credential grant naming the path's user, and `MetadataScope::for_tenant_user_s3_credential_create`
        /// takes it (a `PrincipalAdmin` scope of CreatePrincipal, self-marked, the actor its one `0x0B` actor, the user
        /// its one credential principal); a create-user grant is still taken by `for_tenant_user_create`. DENY: a
        /// create-user grant consumed as add-credential, and an add-credential grant consumed as create-user
        /// (`MD_SCOPE_VIOLATION`, no scope); at mint, the create's allow never mints an add-credential grant, nor the
        /// reverse; the origin, another cluster, an lb instance, a stale admission and a spent deadline.
        #[cfg(all(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
        #[test]
        fn s36c_the_grant_op_is_checked_at_consumption_both_ways() {
            use nv_stx_metadata::authority::{MetadataScope, OP_CREATE_PRINCIPAL, ScopePurpose};
            use nv_stx_types::id::{ClusterId, CommitId, RoleBindingId};
            let l = storage_live();
            let here = ClusterId::from_bytes([0xC1; 16]).unwrap();
            let elsewhere = ClusterId::from_bytes([0xC2; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let actor = PrincipalId::from_bytes([0xA1; 16]).unwrap();
            let user = PrincipalId::from_bytes([0x62; 16]).unwrap();
            let allow = |action: &str, cluster: ClusterId| {
                seal_system_write_allow(SystemWriteAllowFacts {
                    action: action.parse().unwrap(),
                    cluster,
                    principal: actor,
                    principal_state_generation: 3,
                    binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
                    binding_revision: 2,
                })
                .unwrap()
            };
            let target = TenantUserTarget {
                tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
                commit: CommitId::from_bytes([0xC9; 16]).unwrap(),
            };
            // independent oracle: the action text as SEAM-14's catalogue spells it
            assert_eq!(
                TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION,
                "mgmt:tenants.users.s3_credentials.create"
            );
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let add = || {
                mint_tenant_user_s3_credential_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                    here,
                    target,
                    user,
                    far,
                )
                .unwrap()
            };
            let create = || {
                mint_tenant_user_create_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_CREATE_ACTION, here),
                    here,
                    target,
                    far,
                )
                .unwrap()
            };
            // ALLOW: the matching grant, both ways
            let g = add();
            assert_eq!(g.op(), TenantUserGrantOp::AddS3Credential { user });
            assert_eq!(
                (g.actor(), g.tenant(), g.namespace(), g.commit()),
                (actor, target.tenant, target.namespace, target.commit)
            );
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_tenant_user_s3_credential_create(g).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
            assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
            assert_eq!(s.tenant_user_credential_principal(), Some(user));
            assert_eq!(s.profile_actor(), Some(&actor));
            assert_eq!(s.self_marked_commit(), Some(&target.commit));
            assert_eq!(
                (s.tenant_id(), s.namespace_id()),
                (Some(target.tenant), Some(target.namespace))
            );
            assert_eq!(s.tenant_user_allow().map(|f| f.principal), Some(actor));
            assert_eq!(create().op(), TenantUserGrantOp::CreateUser);
            let c = MetadataScope::for_tenant_user_create(create()).unwrap();
            assert_eq!(c.tenant_user_credential_principal(), None);
            // DENY: a create-user grant consumed as add-credential, and the reverse
            assert_eq!(
                MetadataScope::for_tenant_user_s3_credential_create(create())
                    .unwrap_err()
                    .code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION
            );
            assert_eq!(
                MetadataScope::for_tenant_user_create(add())
                    .unwrap_err()
                    .code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION
            );
            // DENY at mint: the other route's allow, another action's, another cluster's
            for (action, cluster) in [
                (TENANT_USERS_CREATE_ACTION, here),
                (INGRESS_GROUPS_WRITE_ACTION, here),
                (TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, elsewhere),
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_grant(
                        &l,
                        &local(),
                        cp_023,
                        allow(action, cluster),
                        here,
                        target,
                        user,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{action} {cluster:?}"
                );
            }
            assert_eq!(
                mint_tenant_user_create_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                    here,
                    target,
                    deadline()
                )
                .unwrap_err(),
                DomainError::ScopeMismatch
            );
            // DENY: the origin
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_grant(
                        &l,
                        &local(),
                        origin,
                        allow(TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                        here,
                        target,
                        user,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: the instance, its admission, the deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_grant(
                        live,
                        &who,
                        cp_023,
                        allow(TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                        here,
                        target,
                        user,
                        d
                    )
                    .unwrap_err(),
                    want
                );
            }
        }

        /// (S3.6 slice 4; SEAM-03 owner nv-stx's ruling 14a Q1 of 20 November 2026) The third op variant is in the
        /// kernel-minted grant and checked at consumption by every constructor. ALLOW: the allow of
        /// `mgmt:tenants.users.s3_credentials.revoke` mints a revoke grant naming the path's user and credential, and
        /// `MetadataScope::for_tenant_user_s3_credential_revoke` takes it (a `PrincipalAdmin` scope, self-marked, the
        /// actor its one `0x0B` actor, the user and credential its one revoke target, no add-credential principal).
        /// DENY: each op variant is refused by the other two constructors (`MD_SCOPE_VIOLATION`, no scope); at mint,
        /// the create's and the add's allows never mint a revoke grant, nor the revoke's theirs; the origin, another
        /// cluster, an lb instance, a stale admission and a spent deadline.
        #[cfg(all(feature = "namespace-profile-mint", feature = "cluster-session-mint"))]
        #[test]
        fn s36r_each_op_variant_is_refused_by_the_other_two_ctors() {
            use nv_stx_metadata::authority::{MetadataScope, OP_CREATE_PRINCIPAL, ScopePurpose};
            use nv_stx_types::id::{ClusterId, CommitId, CredentialId, RoleBindingId};
            let l = storage_live();
            let here = ClusterId::from_bytes([0xC1; 16]).unwrap();
            let elsewhere = ClusterId::from_bytes([0xC2; 16]).unwrap();
            let cp_023 = DispatchOriginRef::Provider {
                code: 0x0101,
                provider: "cp-023",
            };
            let actor = PrincipalId::from_bytes([0xA1; 16]).unwrap();
            let user = PrincipalId::from_bytes([0x62; 16]).unwrap();
            let credential = CredentialId::from_bytes([0x73; 16]).unwrap();
            let allow = |action: &str, cluster: ClusterId| {
                seal_system_write_allow(SystemWriteAllowFacts {
                    action: action.parse().unwrap(),
                    cluster,
                    principal: actor,
                    principal_state_generation: 3,
                    binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
                    binding_revision: 2,
                })
                .unwrap()
            };
            let target = TenantUserTarget {
                tenant: TenantId::from_bytes([0x0A; 16]).unwrap(),
                namespace: NamespaceId::from_bytes([0x0B; 16]).unwrap(),
                commit: CommitId::from_bytes([0xC9; 16]).unwrap(),
            };
            // independent oracle: the action text as SEAM-14's catalogue spells it
            assert_eq!(
                TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION,
                "mgmt:tenants.users.s3_credentials.revoke"
            );
            let far = Deadline::after(Instant::now(), Duration::from_secs(60));
            let revoke = || {
                mint_tenant_user_s3_credential_revoke_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, here),
                    here,
                    target,
                    user,
                    credential,
                    far,
                )
                .unwrap()
            };
            let add = || {
                mint_tenant_user_s3_credential_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                    here,
                    target,
                    user,
                    far,
                )
                .unwrap()
            };
            let create = || {
                mint_tenant_user_create_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_CREATE_ACTION, here),
                    here,
                    target,
                    far,
                )
                .unwrap()
            };
            // ALLOW: the revoke grant, consumed by its own constructor
            let g = revoke();
            assert_eq!(
                g.op(),
                TenantUserGrantOp::RevokeS3Credential { user, credential }
            );
            assert_eq!(
                (g.actor(), g.tenant(), g.namespace(), g.commit()),
                (actor, target.tenant, target.namespace, target.commit)
            );
            assert!(
                g.deadline()
                    .expired(Instant::now() + NAMESPACE_PROFILE_GRANT_MAX)
            );
            let s = MetadataScope::for_tenant_user_s3_credential_revoke(g).unwrap();
            assert_eq!(s.purpose(), ScopePurpose::PrincipalAdmin);
            assert_eq!(s.operation(), Some(OP_CREATE_PRINCIPAL));
            assert_eq!(s.tenant_user_credential_revoke(), Some((user, credential)));
            assert_eq!(s.tenant_user_credential_principal(), None);
            assert_eq!(s.profile_actor(), Some(&actor));
            assert_eq!(s.self_marked_commit(), Some(&target.commit));
            assert_eq!(
                (s.tenant_id(), s.namespace_id()),
                (Some(target.tenant), Some(target.namespace))
            );
            assert_eq!(s.tenant_user_allow().map(|f| f.principal), Some(actor));
            // the other two scopes carry no revoke target
            let a = MetadataScope::for_tenant_user_s3_credential_create(add()).unwrap();
            assert_eq!(a.tenant_user_credential_revoke(), None);
            let c = MetadataScope::for_tenant_user_create(create()).unwrap();
            assert_eq!(c.tenant_user_credential_revoke(), None);
            // DENY: each op variant refused by the other two constructors
            let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
            assert_eq!(
                MetadataScope::for_tenant_user_create(revoke())
                    .unwrap_err()
                    .code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_tenant_user_s3_credential_create(revoke())
                    .unwrap_err()
                    .code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_tenant_user_s3_credential_revoke(create())
                    .unwrap_err()
                    .code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_tenant_user_s3_credential_revoke(add())
                    .unwrap_err()
                    .code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_tenant_user_create(add())
                    .unwrap_err()
                    .code(),
                violation
            );
            assert_eq!(
                MetadataScope::for_tenant_user_s3_credential_create(create())
                    .unwrap_err()
                    .code(),
                violation
            );
            // DENY at mint: the other routes' allows, another action's, another cluster's
            for (action, cluster) in [
                (TENANT_USERS_CREATE_ACTION, here),
                (TENANT_USERS_S3_CREDENTIALS_CREATE_ACTION, here),
                (INGRESS_GROUPS_WRITE_ACTION, here),
                (TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, elsewhere),
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_revoke_grant(
                        &l,
                        &local(),
                        cp_023,
                        allow(action, cluster),
                        here,
                        target,
                        user,
                        credential,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{action} {cluster:?}"
                );
            }
            assert_eq!(
                mint_tenant_user_s3_credential_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, here),
                    here,
                    target,
                    user,
                    deadline()
                )
                .unwrap_err(),
                DomainError::ScopeMismatch
            );
            assert_eq!(
                mint_tenant_user_create_grant(
                    &l,
                    &local(),
                    cp_023,
                    allow(TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, here),
                    here,
                    target,
                    deadline()
                )
                .unwrap_err(),
                DomainError::ScopeMismatch
            );
            // DENY: the origin
            for origin in [
                DispatchOriginRef::Host,
                DispatchOriginRef::Provider {
                    code: 0x0101,
                    provider: "cp-018",
                },
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_revoke_grant(
                        &l,
                        &local(),
                        origin,
                        allow(TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, here),
                        here,
                        target,
                        user,
                        credential,
                        deadline()
                    )
                    .unwrap_err(),
                    DomainError::ScopeMismatch,
                    "{origin:?}"
                );
            }
            // DENY: the instance, its admission, the deadline
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            let spent = Deadline::after(Instant::now(), Duration::ZERO);
            std::thread::sleep(Duration::from_millis(2));
            for (live, who, d, want) in [
                (&lb_admitted, lb(), deadline(), DomainError::ScopeMismatch),
                (&stale, local(), deadline(), DomainError::StaleGeneration),
                (&l, local(), spent, DomainError::StaleGeneration),
            ] {
                assert_eq!(
                    mint_tenant_user_s3_credential_revoke_grant(
                        live,
                        &who,
                        cp_023,
                        allow(TENANT_USERS_S3_CREDENTIALS_REVOKE_ACTION, here),
                        here,
                        target,
                        user,
                        credential,
                        d
                    )
                    .unwrap_err(),
                    want
                );
            }
        }

        /// S6.25 (F) DENY (e): a grant is refused at revalidation once the namespace epoch or the policy generation
        /// advanced, once the namespace is no longer Active (absent from the live view), once the minter's admission
        /// moved or is gone, when another instance presents it, and past its deadline.
        #[cfg(feature = "outbox-scan-mint")]
        #[test]
        fn s625f_e_revalidation_refuses_a_grant_after_the_namespace_moved() {
            let l = storage_live();
            let g = mint_outbox_scan_grant(&l, &local(), ns(2), deadline()).unwrap();
            let bumped = |f: &dyn Fn(&mut LiveNamespace)| {
                let mut m = l.clone();
                f(m.namespaces.get_mut(&ns(2)).unwrap());
                m
            };
            let epoch = bumped(&|n| n.namespace_epoch = n.namespace_epoch.next().unwrap());
            assert_eq!(
                revalidate_outbox_scan(&epoch, &local(), &g).unwrap_err(),
                DomainError::StaleGeneration,
                "namespace epoch advanced"
            );
            let policy = bumped(&|n| n.policy_generation = n.policy_generation.next().unwrap());
            assert_eq!(
                revalidate_outbox_scan(&policy, &local(), &g).unwrap_err(),
                DomainError::StaleGeneration,
                "policy generation advanced"
            );
            let mut inactive = l.clone();
            inactive.namespaces.remove(&ns(2));
            assert_eq!(
                revalidate_outbox_scan(&inactive, &local(), &g).unwrap_err(),
                DomainError::ScopeMismatch,
                "namespace not Active"
            );
            let mut stale = l.clone();
            let mut a = local().admission;
            a.generation = AdmissionGeneration::new(9).unwrap();
            stale.admissions.insert(local().issuer, a);
            assert_eq!(
                revalidate_outbox_scan(&stale, &local(), &g).unwrap_err(),
                DomainError::StaleGeneration,
                "the minter's admission moved"
            );
            assert_eq!(
                revalidate_outbox_scan(&live(), &local(), &g).unwrap_err(),
                DomainError::ScopeMismatch,
                "the minter is no longer admitted"
            );
            let mut lb_admitted = l.clone();
            lb_admitted.admissions.insert(lb().issuer, lb().admission);
            assert_eq!(
                revalidate_outbox_scan(&lb_admitted, &lb(), &g).unwrap_err(),
                DomainError::ScopeMismatch,
                "presented by another instance"
            );
            let past = mint_outbox_scan_grant(
                &l,
                &local(),
                ns(2),
                Deadline::after(Instant::now(), Duration::ZERO),
            )
            .unwrap();
            assert_eq!(
                revalidate_outbox_scan(&l, &local(), &past).unwrap_err(),
                DomainError::StaleGeneration,
                "past its deadline"
            );
            // PRESERVE on the same fixtures: the unmoved view still passes
            assert!(revalidate_outbox_scan(&l, &local(), &g).is_ok());
        }
    }
}
