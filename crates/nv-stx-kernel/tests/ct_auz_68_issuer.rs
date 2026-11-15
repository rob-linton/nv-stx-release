//! SEAM-14 CT-AUZ-68: the lb kernel's capability issuer (`authority::capability::issue`, §3.15 "Issuer", INV-AUZ-68),
//! both halves of every rule K1-K8. Every context is minted by the kernel's own `mint_request_context` (from the
//! sealed test authority) and, for a resolved kind, bound with `RequestContext::with_resolved`, as the lb does. Every
//! PRESERVE token is verified at its holder through `nv_stx_auth::capability::verify`, and two are compared byte for
//! byte with the independent `tools/fixture-ref/capability_token_ref.py`. Runs with `--features
//! capabilities,test-doubles` and `--all-features` (Cargo.toml `[[test]] required-features`).
#![cfg(all(feature = "capabilities", feature = "test-doubles"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]

use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use nv_stx_auth::capability::{
    CapBodyClaim, CapHeader, CapKind, CapOps, CurrencyCheck, HolderContext, Refusal, RequestFacts,
    SeenTable, SessionCapKey, VerifiedCapability, WriterLockBodyClaim, WriterLockCurrencyCheck,
    WriterLockRequestFacts, device_context_digest, guard_digest, verify, verify_writer_lock,
};
use nv_stx_auth::decision::{AuthzTarget, target_digest};
use nv_stx_auth::error::AuthError;
use nv_stx_errors::Deadline;
use nv_stx_kernel::authority::capability::{
    BucketIssueRequest, HolderFacts, ISSUE_TABLE, IssueRequest, IssuedCapability, TargetForm,
    WriterLockIssue, issue, issue_bucket_admin, issue_governance_bypass, issue_writer_lock, op,
};
use nv_stx_kernel::authority::{
    AcceptedDecision, AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts,
    mint_request_context,
};
use nv_stx_s3::op::S3OperationId;
use nv_stx_types::ActionId;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BoundGeneration, BucketContext, BucketEncryptionSummary,
    EncryptionSummary, EndpointBinding, ObjectTarget, OperationCode, RequestContext,
    StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    FencingCounter, InstanceGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration,
    ProfileVersion, ProviderProfileGeneration, WriterFenceRef,
};
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::handle::{ByteRange, LogicalLength};
use nv_stx_types::id::{IdKind, InternalGenerationId, ScopedCapabilityId, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::{
    ObjectIdentity, ObjectVersionIdentity, PublicVersionId, PublicVersionSelector, ResolvedVersion,
    VersionKind, VersionSeq, VersionToken,
};

// ---- fixtures: the same field values as tools/fixture-ref/capability_token_ref.py ----

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

const NS: u8 = 2;
const OTHER_NS: u8 = 7;
const KEY: &[u8] = b"photos/cat.jpg";

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid(1),
        namespace: tid(n),
    }
}

fn object(n: u8) -> ObjectIdentity {
    ObjectIdentity {
        bucket: BucketScope {
            ns: ns(n),
            bucket: tid(3),
        },
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
    }
}

fn generation() -> InternalGenerationId {
    tid(4)
}

fn range(start: u64, end: u64) -> ByteRange {
    ByteRange::new(start, end).unwrap()
}

fn authority(n: u8) -> AuthenticatedNamespaceAuthority {
    authority_in(ns(n))
}

fn authority_in(scope: NamespaceScope) -> AuthenticatedNamespaceAuthority {
    AuthenticatedNamespaceAuthority::for_test(
        scope,
        Some(EndpointBinding {
            endpoint: tid(12),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: tid(8),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tid(1)),
            credential: CredentialRef {
                id: tid(13),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(tid(18)),
        },
        NamespaceProfileRef {
            profile_id: tid(14),
            profile_version: ProfileVersion::new(1).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(9).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    )
}

fn local(role: ServiceRole) -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(41),
        role,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(42),
            generation: AdmissionGeneration::new(1).unwrap(),
            service: issuer,
        },
    }
}

fn bucket_ctx() -> BucketContext {
    BucketContext {
        bucket: tid(3),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: tid(19),
            mode: EncryptionSummary::None,
            security_domain: tid(20),
        },
    }
}

/// What the lb's request pipeline put into the context.
#[derive(Clone)]
struct Spec {
    ns: u8,
    operation: OperationCode,
    access: AccessClass,
    authorized: Option<ByteRange>,
    fence: Option<u64>,
    minter: ServiceRole,
    object: bool,
    /// The request's version selector (`Current` unless a test names a version).
    selector: PublicVersionSelector,
}

/// The selector of a request that names this fixture's version: `versionId` = the token of `generation()`.
fn version_selector() -> PublicVersionSelector {
    PublicVersionSelector::Id(VersionToken::of(generation()))
}

impl Spec {
    fn new(operation: OperationCode, access: AccessClass) -> Self {
        Self {
            ns: NS,
            operation,
            access,
            authorized: None,
            fence: None,
            minter: ServiceRole::Lb,
            object: true,
            selector: PublicVersionSelector::Current,
        }
    }
    fn get() -> Self {
        Self {
            authorized: Some(range(0, 1024)),
            ..Self::new(op::GET_OBJECT, AccessClass::Read)
        }
    }
    fn head() -> Self {
        Self::new(op::HEAD_OBJECT, AccessClass::Read)
    }
    fn put() -> Self {
        Self::new(op::PUT_OBJECT, AccessClass::Write)
    }
    fn delete() -> Self {
        Self::new(op::DELETE_OBJECT, AccessClass::Delete)
    }
    /// A DELETE that names this fixture's version (`versionId` = its token): a version delete (SEAM-05 §3.19).
    fn delete_version() -> Self {
        Self {
            selector: version_selector(),
            ..Self::delete()
        }
    }
    /// A DELETE with `versionId=null`: a version delete of the null version, never a marker (SEAM-05 §3.19).
    fn delete_null() -> Self {
        Self {
            selector: PublicVersionSelector::Null,
            ..Self::delete()
        }
    }

    /// The kernel-minted context with the object as the request named it: `{key, selector}`.
    fn unresolved(&self) -> RequestContext {
        let parts = RequestParts {
            request_id: tid(11),
            target_scope: ns(self.ns),
            operation: self.operation,
            access: self.access,
            bucket: Some(OwnedBucket {
                scope: BucketScope {
                    ns: ns(self.ns),
                    bucket: tid(3),
                },
                context: bucket_ctx(),
            }),
            object: self.object.then(|| ObjectTarget::Unresolved {
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                selector: self.selector,
            }),
            authorized_range: self.authorized,
            writer: self.fence.map(|c| WriterFenceRef {
                identity_digest: [0x33; 32],
                fencing_counter: FencingCounter::new(c).unwrap(),
                session: tid(15),
                namespace_epoch: NamespaceEpoch::new(1).unwrap(),
            }),
            placement: None,
            deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        };
        (*mint_request_context(&authority(self.ns), &local(self.minter), parts).unwrap()).clone()
    }

    /// The same context bound to generation 4 of its own key, as the lb kernel resolves it. Its public id follows the
    /// request's selector, as a correct resolver's does: `Id(t)` resolves to `Versioned(t)`; `Null` and `Current`
    /// resolve to the null version (an unversioned bucket's current version).
    fn resolved(&self) -> RequestContext {
        // SEAM-02 INV-DM-32: this crate's own test takes the token (nv-stx-kernel is a confined dependent of the seal)
        let seal = nv_stx_mint_seal::token();
        let public = match self.selector {
            PublicVersionSelector::Id(t) => PublicVersionId::Versioned(t),
            PublicVersionSelector::Null | PublicVersionSelector::Current => PublicVersionId::Null,
        };
        let version = ResolvedVersion::new(
            &seal,
            ObjectVersionIdentity::new(&seal, object(self.ns), generation()),
            VersionSeq::new(1).unwrap(),
            public,
            VersionKind::Object,
            Some(tid(17)),
            Some(LogicalLength::new(4096)),
        )
        .unwrap();
        self.unresolved().with_resolved(&seal, version).unwrap()
    }
}

fn storage() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid(5),
        role: ServiceRole::Storage,
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid(5), &tid(6), &[7u8; 32])
}

fn holder() -> HolderFacts {
    HolderFacts {
        instance: InstanceRef {
            id: tid(40),
            generation: InstanceGeneration::new(3).unwrap(),
        },
        service: storage(),
        admission: AdmissionRef {
            admission: tid(10),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: storage(),
        },
        device_context_digest: device(),
    }
}

fn guards() -> PolicyGuardSet {
    PolicyGuardSet::new(vec![
        (
            PolicyGuardKey::NsPolicy { stripe: 7 },
            NonZeroU64::new(5).unwrap(),
        ),
        (
            PolicyGuardKey::BucketPolicy { bucket: tid(3) },
            NonZeroU64::new(2).unwrap(),
        ),
    ])
    .unwrap()
}

fn session_key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

/// The target an accepted decision names for `ctx`: its bucket and key (the lb's `AuthzTarget` of the request).
fn target_of(ctx: &RequestContext) -> AuthzTarget {
    let bucket = ctx.bucket().map(|b| b.bucket);
    match (bucket, ctx.object()) {
        (Some(b), Some(ObjectTarget::Unresolved { key, .. })) => {
            AuthzTarget::Object(b, key.clone())
        }
        (Some(b), Some(ObjectTarget::Resolved { version, .. })) => {
            AuthzTarget::Object(b, version.identity().object().key.clone())
        }
        (Some(b), None) => AuthzTarget::Bucket(b),
        _ => AuthzTarget::Namespace,
    }
}

/// The SEAM-14 §3.10 action an lb decision for `operation` names (the lb's `action_of`, written out here on its own:
/// the test's table, never the kernel's).
fn action_for(operation: OperationCode) -> ActionId {
    let text = match operation {
        op::GET_OBJECT | op::HEAD_OBJECT => "s3:GetObject",
        op::PUT_OBJECT
        | op::CREATE_MULTIPART_UPLOAD
        | op::UPLOAD_PART
        | op::COMPLETE_MULTIPART_UPLOAD => "s3:PutObject",
        op::DELETE_OBJECT => "s3:DeleteObject",
        op::PUT_OBJECT_TAGGING => "s3:PutObjectTagging",
        op::DELETE_OBJECT_TAGGING => "s3:DeleteObjectTagging",
        op::PUT_OBJECT_LEGAL_HOLD => "s3:PutObjectLegalHold",
        op::GET_OBJECT_LEGAL_HOLD => "s3:GetObjectLegalHold",
        op::PUT_OBJECT_RETENTION => "s3:PutObjectRetention",
        op::GET_OBJECT_RETENTION => "s3:GetObjectRetention",
        op::ABORT_MULTIPART_UPLOAD => "s3:AbortMultipartUpload",
        op::CREATE_BUCKET => "s3:CreateBucket",
        op::CREATE_PRINCIPAL => "nvstx:CreateTenantPrincipal",
        op::DELETE_BUCKET => "s3:DeleteBucket",
        op::PUT_BUCKET_POLICY => "s3:PutBucketPolicy",
        op::DELETE_BUCKET_POLICY => "s3:DeleteBucketPolicy",
        op::PUT_BUCKET_VERSIONING => "s3:PutBucketVersioning",
        op::PUT_OBJECT_LOCK_CONFIGURATION => "s3:PutBucketObjectLockConfiguration",
        op::GET_OBJECT_LOCK_CONFIGURATION => "s3:GetBucketObjectLockConfiguration",
        op::CREATE_DESTINATION_GRANT => "nvstx:CreateDestinationGrant",
        op::REVOKE_DESTINATION_GRANT => "nvstx:RevokeDestinationGrant",
        op::GET_BUCKET_LIMITS => "nvstx:GetBucketLimits",
        op::PUT_BUCKET_LIMITS => "nvstx:PutBucketLimits",
        op::PUT_IDENTITY_MAPPING => "nvstx:PutIdentityMapping",
        op::GET_IDENTITY_MAPPING => "nvstx:GetIdentityMapping",
        op::DELETE_IDENTITY_MAPPING => "nvstx:DeleteIdentityMapping",
        op::LIST_IDENTITY_MAPPINGS => "nvstx:ListIdentityMappings",
        op::PUT_FOLDER_SECURITY => "nvstx:PutFolderSecurity",
        op::GET_FOLDER_SECURITY => "nvstx:GetFolderSecurity",
        op::DELETE_FOLDER_SECURITY => "nvstx:DeleteFolderSecurity",
        // ListObjectsV2, the one other operation these tests name
        _ => "s3:ListBucket",
    };
    text.parse().unwrap()
}

/// The kernel's acceptance of a decision for `ctx` over `guards`, for the action of the context's operation (the
/// sealed test constructor; the product path is `accept_decision`, CT-AUZ-19).
fn accepted_for(ctx: &RequestContext, guards: &PolicyGuardSet) -> AcceptedDecision {
    AcceptedDecision::for_test(
        guards.clone(),
        ctx.principal().principal,
        *ctx.scope(),
        target_digest(ctx.scope(), &target_of(ctx)),
        action_for(ctx.operation()),
    )
}

/// The request for `ctx` with the acceptance over `guards` and the authority `ctx` was minted from. Both are leaked so
/// the request can borrow them for the whole test (a test process only; every test body keeps its shape).
fn request<'a>(
    ctx: &'a RequestContext,
    guards: &'a PolicyGuardSet,
    kind: CapKind,
    ops: CapOps,
    range: ByteRange,
    write_generation: Option<InternalGenerationId>,
) -> IssueRequest<'a> {
    let accepted: &'static AcceptedDecision = Box::leak(Box::new(accepted_for(ctx, guards)));
    let authority: &'static AuthenticatedNamespaceAuthority =
        Box::leak(Box::new(authority_in(*ctx.scope())));
    IssueRequest {
        ctx,
        accepted,
        authority,
        write_generation,
        read_generation: None,
        range,
        kind,
        ops,
        holder: holder(),
        issuer: InstanceRef {
            id: tid(41),
            generation: InstanceGeneration::new(1).unwrap(),
        },
        provider_profile: ProviderProfileGeneration::new(3).unwrap(),
        plugin_binding: None,
        issued_at_ms: 0,
        ttl_ms: None,
        io: None,
    }
}

/// The kernel's acceptance of the second decision a GOVERNANCE bypass needs (S4.6 Object Lock slice 2): the action
/// `s3:BypassGovernanceRetention` (written out here, never the kernel's constant), on `ctx`'s principal, namespace and
/// target, over `guards`.
fn bypass_decision(ctx: &RequestContext, guards: &PolicyGuardSet) -> AcceptedDecision {
    AcceptedDecision::for_test(
        guards.clone(),
        ctx.principal().principal,
        *ctx.scope(),
        target_digest(ctx.scope(), &target_of(ctx)),
        "s3:BypassGovernanceRetention".parse().unwrap(),
    )
}

fn issued(r: &IssueRequest<'_>) -> IssuedCapability {
    issue(r, tid(99), &session_key()).unwrap()
}

/// DENY: `AUZ_CAPABILITY_INVALID` and no token.
fn refused(r: &IssueRequest<'_>, why: &str) {
    assert_eq!(
        issue(r, tid(99), &session_key()).unwrap_err(),
        AuthError::CapabilityInvalid,
        "{why}"
    );
}

struct Current;

impl CurrencyCheck for Current {
    fn is_current(&self, _: &CapHeader, _: &CapBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

/// The holder's checks (steps 1-7) for a request naming `object`, `generation`, `range`, `operation` and `ops`.
fn at_holder(
    token: &[u8],
    key: &SessionCapKey,
    holder_generation: u64,
    object: &ObjectIdentity,
    generation: impl Into<BoundGeneration>,
    range: ByteRange,
    operation: OperationCode,
    ops: CapOps,
) -> Result<VerifiedCapability, Refusal> {
    let generation = generation.into();
    verify(
        token,
        &HolderContext {
            key,
            instance: InstanceRef {
                id: tid(40),
                generation: InstanceGeneration::new(holder_generation).unwrap(),
            },
            device_context_digest: device(),
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &RequestFacts {
            object,
            generation,
            range,
            operation,
            ops,
        },
        &Current,
        &mut SeenTable::new(16),
    )
}

const VECTORS: &str = include_str!("vectors/capability-token-v1.txt");

fn vector(name: &str) -> Vec<u8> {
    let hex = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no vector {name}"));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// ---- K2: the operation codes are SEAM-07's ----

/// PRESERVE against SEAM-07's own registry (`nv_stx_s3::op`, an independent oracle through a dev-dependency): the
/// issuer's codes are `S3OperationId::code()` of the four operations, each row names the code of its kind's operation,
/// and v1 has no `ObjectPublish` row and no LIST row (OD-AUZ-33).
#[test]
fn ct_auz_68_operation_codes_are_seam_07s() {
    assert_eq!(op::PUT_OBJECT.0, S3OperationId::PutObject.code());
    assert_eq!(op::GET_OBJECT.0, S3OperationId::GetObject.code());
    assert_eq!(op::HEAD_OBJECT.0, S3OperationId::HeadObject.code());
    assert_eq!(op::DELETE_OBJECT.0, S3OperationId::DeleteObject.code());
    assert_eq!(
        op::PUT_OBJECT_TAGGING.0,
        S3OperationId::PutObjectTagging.code()
    );
    assert_eq!(
        op::DELETE_OBJECT_TAGGING.0,
        S3OperationId::DeleteObjectTagging.code()
    );
    assert_eq!(
        op::PUT_OBJECT_LEGAL_HOLD.0,
        S3OperationId::PutObjectLegalHold.code()
    );
    assert_eq!(
        op::GET_OBJECT_LEGAL_HOLD.0,
        S3OperationId::GetObjectLegalHold.code()
    );
    assert_eq!(
        op::PUT_OBJECT_RETENTION.0,
        S3OperationId::PutObjectRetention.code()
    );
    assert_eq!(
        op::GET_OBJECT_RETENTION.0,
        S3OperationId::GetObjectRetention.code()
    );
    // pilot multipart: the codes storage binds the claim's operation to (the lb's issue rows land with L)
    assert_eq!(
        op::CREATE_MULTIPART_UPLOAD.0,
        S3OperationId::CreateMultipartUpload.code()
    );
    assert_eq!(op::UPLOAD_PART.0, S3OperationId::UploadPart.code());
    assert_eq!(
        op::COMPLETE_MULTIPART_UPLOAD.0,
        S3OperationId::CompleteMultipartUpload.code()
    );
    assert_eq!(
        op::ABORT_MULTIPART_UPLOAD.0,
        S3OperationId::AbortMultipartUpload.code()
    );
    let expected = [
        (CapKind::ObjectRead, S3OperationId::GetObject, CapOps::READ),
        (
            CapKind::MetadataRead,
            S3OperationId::HeadObject,
            CapOps::HEAD,
        ),
        (
            CapKind::ObjectStage,
            S3OperationId::PutObject,
            CapOps::STAGE.with(CapOps::PUBLISH),
        ),
        (
            CapKind::ObjectDelete,
            S3OperationId::DeleteObject,
            CapOps::DELETE,
        ),
        (
            CapKind::ObjectStage,
            S3OperationId::UploadPart,
            CapOps::STAGE.with(CapOps::PUBLISH),
        ),
        (
            CapKind::ObjectStage,
            S3OperationId::CreateMultipartUpload,
            CapOps::STAGE.with(CapOps::PUBLISH),
        ),
        (
            CapKind::ObjectStage,
            S3OperationId::AbortMultipartUpload,
            CapOps::STAGE.with(CapOps::PUBLISH),
        ),
        (
            CapKind::ObjectPublish,
            S3OperationId::CompleteMultipartUpload,
            CapOps::PUBLISH,
        ),
        // S4.6 tagging slice 2: exactly TAG, the two tagging writes only
        (
            CapKind::ObjectMetadata,
            S3OperationId::PutObjectTagging,
            CapOps::TAG,
        ),
        (
            CapKind::ObjectMetadata,
            S3OperationId::DeleteObjectTagging,
            CapOps::TAG,
        ),
        // S4.6 Object Lock slice 1: exactly LEGAL_HOLD for the write, the read authority for the read
        (
            CapKind::ObjectMetadata,
            S3OperationId::PutObjectLegalHold,
            CapOps::LEGAL_HOLD,
        ),
        (
            CapKind::ObjectRead,
            S3OperationId::GetObjectLegalHold,
            CapOps::READ,
        ),
        // S4.6 Object Lock slice 2: exactly RETENTION for the write (K2 widens to RETENTION_BYPASS), READ for the read
        (
            CapKind::ObjectMetadata,
            S3OperationId::PutObjectRetention,
            CapOps::RETENTION,
        ),
        (
            CapKind::ObjectRead,
            S3OperationId::GetObjectRetention,
            CapOps::READ,
        ),
    ];
    assert_eq!(ISSUE_TABLE.len(), expected.len());
    for (kind, s3, ops) in expected {
        let row = ISSUE_TABLE
            .iter()
            .find(|r| r.kind == kind && r.operation.0 == s3.code())
            .unwrap();
        assert_eq!(row.ops, ops, "{kind:?}");
    }
    // ObjectPublish serves only CompleteMultipartUpload
    assert!(
        ISSUE_TABLE
            .iter()
            .filter(|r| r.kind == CapKind::ObjectPublish)
            .all(|r| r.operation == op::COMPLETE_MULTIPART_UPLOAD)
    );
    assert!(ISSUE_TABLE.iter().all(|r| !r.ops.contains(CapOps::LIST)));
    let list = [
        S3OperationId::ListObjectsV2.code(),
        S3OperationId::ListObjects.code(),
        S3OperationId::ListObjectVersions.code(),
    ];
    assert!(ISSUE_TABLE.iter().all(|r| !list.contains(&r.operation.0)));
    assert_eq!(
        ISSUE_TABLE
            .iter()
            .filter(|r| r.target == TargetForm::Unresolved)
            .map(|r| r.kind)
            .collect::<Vec<_>>(),
        vec![
            CapKind::ObjectStage,
            CapKind::ObjectStage,
            CapKind::ObjectStage,
            CapKind::ObjectStage,
            CapKind::ObjectPublish
        ]
    );
}

// ---- PRESERVE: issued tokens verify at their holder and bind exactly the context ----

/// PRESERVE: a resolved GET context issues an `ObjectRead` token that verifies at its holder (steps 1-7), and the
/// decoded body names exactly the context's tenant, namespace, bucket and key, its resolved generation, the range, the
/// context's operation, principal and policy generation, the holder, the guard digest and the caller's provider
/// profile. Paired negatives at verify: another session's key fails step 2; the holder's next instance generation
/// fails step 3b.
#[test]
fn ct_auz_68_a_get_token_verifies_at_its_holder_and_binds_the_context() {
    let ctx = Spec::get().resolved();
    let g = guards();
    let c = issued(&request(
        &ctx,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        range(0, 512),
        None,
    ));
    assert_eq!(c.id(), tid::<_>(99));
    let v = at_holder(
        c.token(),
        &session_key(),
        3,
        &object(NS),
        generation(),
        range(0, 512),
        op::GET_OBJECT,
        CapOps::READ,
    )
    .unwrap();
    let (h, b) = (v.header(), v.body());
    assert_eq!(h.kind, CapKind::ObjectRead);
    assert_eq!(h.capability_id, tid::<_>(99));
    assert_eq!(h.issuer.id, tid::<_>(41));
    assert_eq!(h.holder.instance, holder().instance);
    assert_eq!(h.holder.device_context_digest, device());
    assert_eq!((h.ttl_ms, h.issued_at_ms, h.renewable), (30_000, 0, false));
    assert_eq!(b.binding.object, object(NS));
    assert_eq!(b.binding.object.bucket.ns, *ctx.scope());
    assert_eq!(b.binding.generation, generation().into());
    assert_eq!(b.binding.range, range(0, 512));
    assert_eq!(b.binding.operation, ctx.operation());
    assert_eq!(b.binding.worker, storage());
    assert_eq!(b.binding.fence, None);
    assert_eq!(
        b.binding.provider_profile,
        ProviderProfileGeneration::new(3).unwrap()
    );
    assert_eq!(b.binding.binding, None);
    assert_eq!(b.binding.policy, ctx.policy_generation());
    assert_eq!(b.principal, ctx.principal().principal);
    assert_eq!(b.guard_digest, guard_digest(&g));
    assert_eq!(b.admission, holder().admission);
    assert_eq!(b.ops, CapOps::READ);
    let other_key = SessionCapKey::new(77, [0x5B; 32]);
    let step = |key: &SessionCapKey, holder_generation: u64| {
        at_holder(
            c.token(),
            key,
            holder_generation,
            &object(NS),
            generation(),
            range(0, 512),
            op::GET_OBJECT,
            CapOps::READ,
        )
        .unwrap_err()
        .error
    };
    assert_eq!(step(&other_key, 3), AuthError::CapabilityInvalid, "step 2");
    assert_eq!(
        step(&session_key(), 4),
        AuthError::StaleGeneration,
        "step 3b"
    );
}

/// PRESERVE against the independent reference: the kernel-issued PUT (fenced, the caller's write generation) and GET
/// (a sub-range of the authorized range) tokens equal `capability_token_ref.py`'s vectors byte for byte. `Debug` of
/// the issued value shows the id and the token length, never token bytes.
#[test]
fn ct_auz_68_issued_tokens_equal_the_independent_reference() {
    let g = guards();
    let put_ctx = Spec {
        fence: Some(7),
        ..Spec::put()
    }
    .unresolved();
    let put = issued(&request(
        &put_ctx,
        &g,
        CapKind::ObjectStage,
        CapOps::STAGE.with(CapOps::PUBLISH),
        range(0, 1024),
        Some(generation()),
    ));
    assert_eq!(put.token(), vector("token-kcap-put-stage-fenced"));
    let get_ctx = Spec::get().resolved();
    let get = issued(&request(
        &get_ctx,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        range(0, 512),
        None,
    ));
    assert_eq!(get.token(), vector("token-kcap-get-read-ranged"));
    let shown = format!("{get:?}");
    assert!(shown.contains(&format!("token_len: {}", get.token().len())));
    let tail: String = get.token()[get.token().len() - 8..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!shown.contains(&tail), "{shown}");
    assert_eq!(get.into_token(), vector("token-kcap-get-read-ranged"));
}

/// PRESERVE (X7, INV-AUZ-64): a single-shot PUT context issues `ObjectStage` with `STAGE | PUBLISH` bound to the
/// caller's write generation, byte for byte (the bytes the caller puts in SEAM-08 `PutTarget.generation`); the token
/// verifies at the holder for `STAGE` and for `PUBLISH` with that generation and is refused for another one (step 5).
/// DENY pair: the same PUT context with no write generation is refused.
#[test]
fn ct_auz_68_a_put_token_binds_the_write_generation() {
    let ctx = Spec::put().unresolved();
    let g = guards();
    let ops = CapOps::STAGE.with(CapOps::PUBLISH);
    let c = issued(&request(
        &ctx,
        &g,
        CapKind::ObjectStage,
        ops,
        range(0, 1024),
        Some(generation()),
    ));
    let at = |named: InternalGenerationId, need: CapOps| {
        at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            named,
            range(0, 1024),
            op::PUT_OBJECT,
            need,
        )
    };
    for need in [CapOps::STAGE, CapOps::PUBLISH] {
        let v = at(generation(), need).unwrap();
        assert_eq!(v.body().binding.generation, generation().into());
        assert_eq!(v.body().binding.object, object(NS));
    }
    assert_eq!(
        at(tid(5), CapOps::STAGE).unwrap_err().error,
        AuthError::CapabilityInvalid,
        "another generation (step 5)"
    );
    refused(
        &request(&ctx, &g, CapKind::ObjectStage, ops, range(0, 1024), None),
        "a PUT without a write generation",
    );
}

// ---- K1: the object and version come only from the context ----

/// DENY: a read kind from an unresolved context with a write generation (the caller cannot pick the version a read
/// token names), and a read kind with a write generation on a resolved context. PRESERVE: the resolved context's token
/// binds `ctx.object_version()` exactly. (An unresolved `Current` GET with no generation at all is B3's unbound form,
/// `ct_auz_68_b3_an_unresolved_current_get_binds_no_generation`.)
#[test]
fn ct_auz_68_reads_bind_only_the_resolved_version() {
    let g = guards();
    let unresolved = Spec::get().unresolved();
    for wg in [Some(generation()), Some(tid(5))] {
        refused(
            &request(
                &unresolved,
                &g,
                CapKind::ObjectRead,
                CapOps::READ,
                range(0, 512),
                wg,
            ),
            "a read from an unresolved context",
        );
    }
    let resolved = Spec::get().resolved();
    refused(
        &request(
            &resolved,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            Some(tid(5)),
        ),
        "a write generation for a resolved kind",
    );
    let c = issued(&request(
        &resolved,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        range(0, 512),
        None,
    ));
    let version = resolved.object_version().unwrap();
    let v = at_holder(
        c.token(),
        &session_key(),
        3,
        version.object(),
        version.generation(),
        range(0, 512),
        op::GET_OBJECT,
        CapOps::READ,
    )
    .unwrap();
    assert_eq!(&v.body().binding.object, version.object());
    assert_eq!(v.body().binding.generation, version.generation().into());
}

/// B3 (XO GO, SEAM-02 row; conditions (1), (2) and (4)). PRESERVE: an unresolved `Current` GET with no read generation
/// issues an `ObjectRead` that binds the context's object, `UnresolvedCurrent` and the requested range [0, u64::MAX),
/// and the holder admits it for an unresolved request of any range of that object. DENY (1): the same token presented
/// for a named generation, and an unresolved GET of a named version (no generation, a versionId selector). DENY (2): a
/// HEAD and a DELETE without a generation, and a resolved token presented for an unresolved request. DENY (4): the
/// unbound token for another key or another operation.
#[test]
fn ct_auz_68_b3_an_unresolved_current_get_binds_no_generation() {
    let g = guards();
    let all = range(0, u64::MAX);
    // (4): K8 still holds, so the unbound token never widens a context's authorized range
    let bounded = Spec::get().unresolved();
    refused(
        &IssueRequest {
            range: all,
            ..read_request(&bounded, &g, CapKind::ObjectRead, CapOps::READ, None)
        },
        "an unbound range wider than the context's",
    );
    let unresolved = Spec {
        authorized: None,
        ..Spec::get()
    }
    .unresolved();
    let c = issued(&IssueRequest {
        range: all,
        ..read_request(&unresolved, &g, CapKind::ObjectRead, CapOps::READ, None)
    });
    let at = |obj: &ObjectIdentity, named: BoundGeneration, r: ByteRange, operation| {
        at_holder(
            c.token(),
            &session_key(),
            3,
            obj,
            named,
            r,
            operation,
            CapOps::READ,
        )
    };
    let v = at(
        &object(NS),
        BoundGeneration::UnresolvedCurrent,
        range(100, 200),
        op::GET_OBJECT,
    )
    .unwrap();
    assert_eq!(v.body().binding.object, object(NS));
    assert_eq!(
        v.body().binding.generation,
        BoundGeneration::UnresolvedCurrent
    );
    assert_eq!(v.body().binding.range, all);
    // (1): the unbound claim never reads a named version
    assert_eq!(
        at(
            &object(NS),
            generation().into(),
            range(0, 512),
            op::GET_OBJECT
        )
        .unwrap_err()
        .error,
        AuthError::CapabilityInvalid,
        "an unbound claim presented for a named generation"
    );
    let named = Spec {
        selector: version_selector(),
        ..Spec::get()
    }
    .unresolved();
    refused(
        &read_request(&named, &g, CapKind::ObjectRead, CapOps::READ, None),
        "an unresolved read of a named version",
    );
    // (4): the unbound claim is this key's GET only
    let mut other = object(NS);
    other.key = ObjectKey::from_wire_bytes(b"another-key").unwrap();
    assert!(
        at(
            &other,
            BoundGeneration::UnresolvedCurrent,
            range(0, 1),
            op::GET_OBJECT
        )
        .is_err(),
        "another key"
    );
    assert!(
        at(
            &object(NS),
            BoundGeneration::UnresolvedCurrent,
            range(0, 1),
            op::HEAD_OBJECT
        )
        .is_err(),
        "another operation"
    );
    // (2): no other kind or operation is issued without a generation (S6.23 D2-3's withdraw-only DELETE excepted:
    // ct_auz_68_d23_a_blind_current_delete_binds_no_generation_and_never_a_version)
    let head = Spec::head().unresolved();
    refused(
        &read_request(&head, &g, CapKind::ObjectRead, CapOps::READ, None),
        "a HEAD without a generation",
    );
    let delete = Spec::delete().unresolved();
    refused(
        &read_request(&delete, &g, CapKind::ObjectRead, CapOps::READ, None),
        "an unbound ObjectRead for a DELETE context",
    );
    // (2): a resolved token never admits an unresolved request
    let bound = issued(&read_request(
        &unresolved,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        Some(generation()),
    ));
    assert_eq!(
        at_holder(
            bound.token(),
            &session_key(),
            3,
            &object(NS),
            BoundGeneration::UnresolvedCurrent,
            range(0, 512),
            op::GET_OBJECT,
            CapOps::READ,
        )
        .unwrap_err()
        .error,
        AuthError::CapabilityInvalid,
        "a resolved claim presented for an unresolved request"
    );
}

/// `request` with a read generation (the lb's C2 `ResolveRead` answer) and no write generation.
fn read_request<'a>(
    ctx: &'a RequestContext,
    guards: &'a PolicyGuardSet,
    kind: CapKind,
    ops: CapOps,
    read_generation: Option<InternalGenerationId>,
) -> IssueRequest<'a> {
    IssueRequest {
        read_generation,
        ..request(ctx, guards, kind, ops, range(0, 512), None)
    }
}

/// PRESERVE (pilot goal 1): a GET from an unresolved `Current` context, with the generation the lb resolved through C2
/// `ResolveRead`, issues an `ObjectRead` bound to the context's object at that generation, and the holder refuses
/// another generation (step 5). DENY: the same read generation with a resolved context, with a write kind, and with a
/// named version selector whose token names another generation.
#[test]
fn ct_auz_68_a_get_binds_the_read_generation_it_resolved() {
    let g = guards();
    let unresolved = Spec::get().unresolved();
    let c = issued(&read_request(
        &unresolved,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        Some(generation()),
    ));
    let at = |named: InternalGenerationId| {
        at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            named,
            range(0, 512),
            op::GET_OBJECT,
            CapOps::READ,
        )
    };
    let v = at(generation()).unwrap();
    assert_eq!(v.body().binding.object, object(NS));
    assert_eq!(v.body().binding.generation, generation().into());
    assert_eq!(
        at(tid(5)).unwrap_err().error,
        AuthError::CapabilityInvalid,
        "another generation (step 5)"
    );

    let resolved = Spec::get().resolved();
    refused(
        &read_request(
            &resolved,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            Some(generation()),
        ),
        "a read generation with a resolved context",
    );
    let put = Spec::put().unresolved();
    refused(
        &read_request(
            &put,
            &g,
            CapKind::ObjectStage,
            CapOps::STAGE.with(CapOps::PUBLISH),
            Some(generation()),
        ),
        "a read generation for a write kind",
    );
    // S4.6 slice 3a: a named version binds only its own generation. DENY: another generation than the token names (a
    // named DELETE likewise, slice 3c's test). ALLOW: the token's own generation, and `null`'s
    // resolved generation (below)
    let named = Spec {
        selector: version_selector(),
        ..Spec::get()
    }
    .unresolved();
    refused(
        &read_request(&named, &g, CapKind::ObjectRead, CapOps::READ, Some(tid(5))),
        "a read generation other than the named version's",
    );
}

/// S4.6 slice 3a, ALLOW half: a GET naming a version (`Id(t)`) issues an `ObjectRead` bound to `t`'s own generation, and
/// one naming `null` issues one bound to the generation C2 resolved for it; each token names exactly that version.
#[test]
fn ct_auz_68_a_named_version_read_binds_its_own_generation() {
    let g = guards();
    for (selector, bound) in [
        (version_selector(), generation()),
        (PublicVersionSelector::Null, tid(5)),
    ] {
        let named = Spec {
            selector,
            ..Spec::get()
        }
        .unresolved();
        let c = issued(&read_request(
            &named,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            Some(bound),
        ));
        let at = |named: InternalGenerationId| {
            at_holder(
                c.token(),
                &session_key(),
                3,
                &object(NS),
                named,
                range(0, 512),
                op::GET_OBJECT,
                CapOps::READ,
            )
        };
        let v = at(bound).unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectRead, "{selector:?}");
        assert_eq!(v.body().binding.object, object(NS), "{selector:?}");
        assert_eq!(v.body().binding.generation, bound.into(), "{selector:?}");
        let other = if bound == generation() {
            tid(5)
        } else {
            generation()
        };
        assert_eq!(
            at(other).unwrap_err().error,
            AuthError::CapabilityInvalid,
            "{selector:?}: another generation (step 5)"
        );
    }
}

/// DENY: a write kind from a resolved context, and from an unresolved one without a write generation. PRESERVE: the
/// unresolved one with a generation issues (and see the PUT test).
#[test]
fn ct_auz_68_a_write_needs_an_unresolved_context_and_a_generation() {
    let g = guards();
    let ops = CapOps::STAGE.with(CapOps::PUBLISH);
    let resolved = Spec::put().resolved();
    refused(
        &request(
            &resolved,
            &g,
            CapKind::ObjectStage,
            ops,
            range(0, 1024),
            Some(generation()),
        ),
        "a write from a resolved context",
    );
    let unresolved = Spec::put().unresolved();
    refused(
        &request(
            &unresolved,
            &g,
            CapKind::ObjectStage,
            ops,
            range(0, 1024),
            None,
        ),
        "a write without a generation",
    );
    assert!(
        issue(
            &request(
                &unresolved,
                &g,
                CapKind::ObjectStage,
                ops,
                range(0, 1024),
                Some(generation())
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

/// DENY: a context that names no object (a bucket-level GET context). PRESERVE: the same context with the object.
#[test]
fn ct_auz_68_a_context_without_an_object_is_refused() {
    let g = guards();
    let no_object = Spec {
        object: false,
        ..Spec::get()
    }
    .unresolved();
    assert!(no_object.object().is_none());
    refused(
        &request(
            &no_object,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        ),
        "no object",
    );
    let with_object = Spec::get().resolved();
    assert!(
        issue(
            &request(
                &with_object,
                &g,
                CapKind::ObjectRead,
                CapOps::READ,
                range(0, 512),
                None
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

/// OD-AUZ-34, XO ruling R2 (6 November 2026) ALLOW: a DELETE with no `versionId` (selector `Current`) resolved to the
/// current version issues a token that verifies at the holder and binds exactly that version, with or without a writer
/// fence in the context. The holder, not the issuer, keeps it from creating a marker: storage refuses a key DELETE on
/// any bucket that is not unversioned and commits only while the head's current generation is the bound one (SEAM-05
/// §3.19). DENY (same fixture, unresolved): `ct_auz_68_a_delete_marker_is_refused_and_a_version_delete_verifies`.
#[test]
fn ct_auz_68_a_resolved_current_delete_issues_for_the_resolved_version() {
    let g = guards();
    for spec in [
        Spec::delete(),
        Spec {
            fence: Some(7),
            ..Spec::delete()
        },
    ] {
        let ctx = spec.resolved();
        assert_eq!(ctx.selector(), Some(PublicVersionSelector::Current));
        let c = issued(&request(
            &ctx,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        ));
        let v = at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 0),
            op::DELETE_OBJECT,
            CapOps::DELETE,
        )
        .unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectDelete);
        assert_eq!(
            &v.body().binding.object,
            ctx.object_version().unwrap().object()
        );
        assert_eq!(v.body().binding.generation, generation().into());
    }
}

/// OD-AUZ-34 DENY: an `ObjectDelete` from an unresolved context (selector `Current`, as the lb holds a DELETE before
/// resolving it; on a versioned bucket that is the marker-creating DELETE) carrying a write generation is refused,
/// nothing minted (S6.23 D2-3: with no generation at all it is the withdraw-only blind DELETE, below). PRESERVE: a
/// version DELETE (`versionId` = the version's token, and `versionId=null`) resolved to that version issues a token
/// that verifies at the holder and binds exactly that version.
#[test]
fn ct_auz_68_a_delete_marker_is_refused_and_a_version_delete_verifies() {
    let g = guards();
    let unresolved = Spec::delete().unresolved();
    assert!(matches!(
        unresolved.object(),
        Some(ObjectTarget::Unresolved {
            selector: PublicVersionSelector::Current,
            ..
        })
    ));
    refused(
        &request(
            &unresolved,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            Some(tid(5)),
        ),
        "an unresolved DELETE with a write generation",
    );
    for (spec, public) in [
        (
            Spec::delete_version(),
            PublicVersionId::Versioned(VersionToken::of(generation())),
        ),
        (Spec::delete_null(), PublicVersionId::Null),
    ] {
        let resolved = spec.resolved();
        assert_eq!(
            resolved.object_version().map(|_| ()),
            Some(()),
            "the context is resolved"
        );
        let c = issued(&request(
            &resolved,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        ));
        let v = at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 0),
            op::DELETE_OBJECT,
            CapOps::DELETE,
        )
        .unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectDelete);
        assert_eq!(
            &v.body().binding.object,
            resolved.object_version().unwrap().object()
        );
        assert_eq!(v.body().binding.generation, generation().into());
        // the fixture resolved the version the request named
        let Some(ObjectTarget::Resolved { version, .. }) = resolved.object() else {
            panic!("resolved")
        };
        assert_eq!(version.public(), &public);
        // the request's selector is kept on the resolved target (SEAM-02 0.33)
        assert_eq!(resolved.selector(), Some(spec.selector));
    }
}

/// S6.23 D2-3 (shape A; XO GO and the SEAM-14 owner's OK with conditions, 10 November 2026). ALLOW: a `Current` DELETE
/// from an unresolved context with no generation (the lb resolved the key as absent or as a delete marker) issues an
/// `ObjectDelete` that binds the context's object and `UnresolvedCurrent`, and the holder admits it for an unresolved
/// request of that object; storage admits it only to withdraw the key's given-up records. DENY: the same token presented
/// for a named generation (it never removes a version), for another key, or for a GET; and (condition 3) a DELETE
/// naming a `versionId` with no generation is refused by the issuer, nothing minted.
#[test]
fn ct_auz_68_d23_a_blind_current_delete_binds_no_generation_and_never_a_version() {
    let g = guards();
    let blind = Spec::delete().unresolved();
    let c = issued(&request(
        &blind,
        &g,
        CapKind::ObjectDelete,
        CapOps::DELETE,
        range(0, 0),
        None,
    ));
    let at = |obj: &ObjectIdentity, named: BoundGeneration, operation, ops| {
        at_holder(
            c.token(),
            &session_key(),
            3,
            obj,
            named,
            range(0, 0),
            operation,
            ops,
        )
    };
    let v = at(
        &object(NS),
        BoundGeneration::UnresolvedCurrent,
        op::DELETE_OBJECT,
        CapOps::DELETE,
    )
    .unwrap();
    assert_eq!(v.header().kind, CapKind::ObjectDelete);
    assert_eq!(v.body().binding.object, object(NS));
    assert_eq!(
        v.body().binding.generation,
        BoundGeneration::UnresolvedCurrent
    );
    assert_eq!(
        at(
            &object(NS),
            generation().into(),
            op::DELETE_OBJECT,
            CapOps::DELETE
        )
        .unwrap_err()
        .error,
        AuthError::CapabilityInvalid,
        "the unbound DELETE presented for a named generation"
    );
    let mut other = object(NS);
    other.key = ObjectKey::from_wire_bytes(b"another-key").unwrap();
    assert!(
        at(
            &other,
            BoundGeneration::UnresolvedCurrent,
            op::DELETE_OBJECT,
            CapOps::DELETE
        )
        .is_err(),
        "another key"
    );
    assert!(
        at(
            &object(NS),
            BoundGeneration::UnresolvedCurrent,
            op::GET_OBJECT,
            CapOps::READ
        )
        .is_err(),
        "a GET"
    );
    let named = Spec {
        selector: version_selector(),
        ..Spec::delete()
    }
    .unresolved();
    refused(
        &request(
            &named,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        ),
        "an unresolved DELETE naming a versionId",
    );
}

/// XO ruling R2 PRESERVE: a `Current` DELETE from an unresolved context, with the generation the lb resolved through C2
/// `ResolveRead` (the same bytes as SEAM-08 `DeleteTarget.generation`), issues an `ObjectDelete` bound to the context's
/// object at that generation, and the holder refuses another generation (step 5). Without a generation, above. A
/// version-naming DELETE (S4.6 slice 3c) is the next test.
#[test]
fn ct_auz_68_a_current_delete_binds_the_generation_it_resolved() {
    let g = guards();
    let with_generation = |ctx| IssueRequest {
        read_generation: Some(generation()),
        ..request(
            ctx,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        )
    };
    let unresolved = Spec::delete().unresolved();
    let c = issued(&with_generation(&unresolved));
    let at = |named: InternalGenerationId| {
        at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            named,
            range(0, 0),
            op::DELETE_OBJECT,
            CapOps::DELETE,
        )
    };
    let v = at(generation()).unwrap();
    assert_eq!(v.header().kind, CapKind::ObjectDelete);
    assert_eq!(v.body().binding.object, object(NS));
    assert_eq!(v.body().binding.generation, generation().into());
    assert_eq!(
        at(tid(5)).unwrap_err().error,
        AuthError::CapabilityInvalid,
        "another generation (step 5)"
    );
}

/// S4.6 slice 3c (SEAM-05 §3.19 "Permanent version deletion"), security-relevant. ALLOW: a DELETE naming `Id(t)` with
/// `t`'s own generation, and one naming `null` with the generation C2 resolved for it, each issue an `ObjectDelete`
/// bound to exactly that version, and the holder refuses another generation (step 5). DENY: a DELETE naming `Id(t)`
/// with any other generation is refused at issue (SEAM-02 INV-DM-06: the caller never picks the version a token names).
#[test]
fn ct_auz_68_a_named_version_delete_binds_its_own_generation() {
    let g = guards();
    let named = Spec::delete_version().unresolved();
    let null = Spec::delete_null().unresolved();
    let with = |ctx, generation| IssueRequest {
        read_generation: Some(generation),
        ..request(
            ctx,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        )
    };
    for (ctx, bound) in [(&named, generation()), (&null, tid(5))] {
        let c = issued(&with(ctx, bound));
        let at = |named: InternalGenerationId| {
            at_holder(
                c.token(),
                &session_key(),
                3,
                &object(NS),
                named,
                range(0, 0),
                op::DELETE_OBJECT,
                CapOps::DELETE,
            )
        };
        let v = at(bound).unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectDelete);
        assert_eq!(v.body().binding.object, object(NS));
        assert_eq!(v.body().binding.generation, bound.into());
        let other = if bound == generation() {
            tid(5)
        } else {
            generation()
        };
        assert_eq!(
            at(other).unwrap_err().error,
            AuthError::CapabilityInvalid,
            "another generation (step 5)"
        );
    }
    refused(
        &with(&named, tid(5)),
        "a read generation for a named version",
    );
}

/// S4.6 tagging slice 2 (the SEAM-14 owner's OK of 8 November 2026) PRESERVE: a PutObjectTagging or
/// DeleteObjectTagging context at `Current`, with the generation the lb resolved, issues an `ObjectMetadata` (14) token
/// with exactly `TAG`, bound to the context's object at that generation; it verifies at the holder for its own
/// operation. DENY: another generation and the other tagging operation at the holder (steps 5 and the claim's
/// operation); at the issuer, a named version (condition 2: nothing minted, never the current version instead), no
/// generation, another op set, and kind 14 for an operation it has no row for.
#[test]
fn ct_auz_68_an_object_metadata_token_binds_the_current_version_and_tag_only() {
    let g = guards();
    for (operation, other) in [
        (op::PUT_OBJECT_TAGGING, op::DELETE_OBJECT_TAGGING),
        (op::DELETE_OBJECT_TAGGING, op::PUT_OBJECT_TAGGING),
    ] {
        let spec = Spec::new(operation, AccessClass::Write);
        let unresolved = spec.unresolved();
        let with = |ctx, ops| IssueRequest {
            read_generation: Some(generation()),
            ..request(ctx, &g, CapKind::ObjectMetadata, ops, range(0, 0), None)
        };
        let c = issued(&with(&unresolved, CapOps::TAG));
        let at = |named: InternalGenerationId, op: OperationCode| {
            at_holder(
                c.token(),
                &session_key(),
                3,
                &object(NS),
                named,
                range(0, 0),
                op,
                CapOps::TAG,
            )
        };
        let v = at(generation(), operation).unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectMetadata);
        assert_eq!(v.body().ops, CapOps::TAG);
        assert_eq!(v.body().binding.object, object(NS));
        assert_eq!(v.body().binding.generation, generation().into());
        assert_eq!(
            at(tid(5), operation).unwrap_err().error,
            AuthError::CapabilityInvalid,
            "another generation (step 5)"
        );
        assert_eq!(
            at(generation(), other).unwrap_err().error,
            AuthError::CapabilityInvalid,
            "the other tagging operation"
        );
        // a named version is refused with nothing minted
        let named = Spec {
            selector: version_selector(),
            ..Spec::new(operation, AccessClass::Write)
        }
        .unresolved();
        refused(&with(&named, CapOps::TAG), "a named version");
        // the resolved path holds condition 2 too: a resolved context at `Current` issues, and one whose selector
        // names a version or `null` is refused with nothing minted, never bound to the version it resolved to
        let resolved = spec.resolved();
        let _ = issued(&request(
            &resolved,
            &g,
            CapKind::ObjectMetadata,
            CapOps::TAG,
            range(0, 0),
            None,
        ));
        for selector in [version_selector(), PublicVersionSelector::Null] {
            let named = Spec {
                selector,
                ..Spec::new(operation, AccessClass::Write)
            }
            .resolved();
            refused(
                &request(
                    &named,
                    &g,
                    CapKind::ObjectMetadata,
                    CapOps::TAG,
                    range(0, 0),
                    None,
                ),
                "a resolved named version",
            );
        }
        // no resolved generation
        refused(
            &request(
                &unresolved,
                &g,
                CapKind::ObjectMetadata,
                CapOps::TAG,
                range(0, 0),
                None,
            ),
            "no generation",
        );
        // any op set but exactly TAG
        refused(&with(&unresolved, CapOps::DELETE), "DELETE on kind 14");
        refused(
            &with(&unresolved, CapOps::TAG.with(CapOps::READ)),
            "TAG with READ",
        );
    }
    // kind 14 serves only the two tagging operations
    let delete = Spec::delete().unresolved();
    refused(
        &IssueRequest {
            read_generation: Some(generation()),
            ..request(
                &delete,
                &g,
                CapKind::ObjectMetadata,
                CapOps::TAG,
                range(0, 0),
                None,
            )
        },
        "kind 14 for DeleteObject",
    );
}

/// S4.6 Object Lock slice 1 (the SEAM-14 owner's OK of 10 November 2026). ALLOW: a PutObjectLegalHold context at
/// `Current`, at `Id(t)` with t's own generation, and at `Null`, unresolved or resolved, issues an `ObjectMetadata`
/// token of exactly `LEGAL_HOLD` bound to that version, which verifies at the holder for PutObjectLegalHold. DENY:
/// `Id(t)` with another generation; `TAG | LEGAL_HOLD` and `TAG` on the legal-hold operation; a named `TAG` token; a
/// `LEGAL_HOLD` token for PutObjectTagging (at the issuer) and presented to PutObjectTagging (at the holder).
#[test]
fn ct_auz_68_a_legal_hold_token_names_a_version_by_k1() {
    let g = guards();
    fn with<'a>(
        ctx: &'a RequestContext,
        g: &'a PolicyGuardSet,
        ops: CapOps,
        read: InternalGenerationId,
    ) -> IssueRequest<'a> {
        IssueRequest {
            read_generation: Some(read),
            ..request(ctx, g, CapKind::ObjectMetadata, ops, range(0, 0), None)
        }
    }
    let spec = |selector, operation| Spec {
        selector,
        ..Spec::new(operation, AccessClass::Write)
    };
    for selector in [
        PublicVersionSelector::Current,
        version_selector(),
        PublicVersionSelector::Null,
    ] {
        let ctx = spec(selector, op::PUT_OBJECT_LEGAL_HOLD).unresolved();
        let c = issued(&with(&ctx, &g, CapOps::LEGAL_HOLD, generation()));
        let at = |op: OperationCode, ops: CapOps| {
            at_holder(
                c.token(),
                &session_key(),
                3,
                &object(NS),
                generation(),
                range(0, 0),
                op,
                ops,
            )
        };
        let v = at(op::PUT_OBJECT_LEGAL_HOLD, CapOps::LEGAL_HOLD).unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectMetadata, "{selector:?}");
        assert_eq!(v.body().ops, CapOps::LEGAL_HOLD);
        assert_eq!(v.body().binding.generation, generation().into());
        assert!(
            at(op::PUT_OBJECT_TAGGING, CapOps::TAG).is_err(),
            "a legal-hold token presented to PutObjectTagging"
        );
        let resolved = spec(selector, op::PUT_OBJECT_LEGAL_HOLD).resolved();
        let r = issued(&request(
            &resolved,
            &g,
            CapKind::ObjectMetadata,
            CapOps::LEGAL_HOLD,
            range(0, 0),
            None,
        ));
        let _ = r;
    }
    let named = spec(version_selector(), op::PUT_OBJECT_LEGAL_HOLD).unresolved();
    refused(
        &with(&named, &g, CapOps::LEGAL_HOLD, tid(5)),
        "Id(t) at another generation",
    );
    refused(
        &with(
            &named,
            &g,
            CapOps::TAG.with(CapOps::LEGAL_HOLD),
            generation(),
        ),
        "TAG | LEGAL_HOLD",
    );
    refused(
        &with(&named, &g, CapOps::TAG, generation()),
        "TAG on the legal-hold operation",
    );
    let tag_named = spec(version_selector(), op::PUT_OBJECT_TAGGING).unresolved();
    refused(
        &with(&tag_named, &g, CapOps::TAG, generation()),
        "TAG at Id",
    );
    let tag = spec(PublicVersionSelector::Current, op::PUT_OBJECT_TAGGING).unresolved();
    refused(
        &with(&tag, &g, CapOps::LEGAL_HOLD, generation()),
        "LEGAL_HOLD for PutObjectTagging",
    );
}

/// S4.6 Object Lock slice 2 (route A). ALLOW: a PutObjectRetention context at `Current` and at `Id(t)` issues an
/// `ObjectMetadata` token of `RETENTION`, and (with the accepted second decision) of `RETENTION | RETENTION_BYPASS`,
/// bound to that version; the bypass token
/// verifies at the holder for a bypass request, the plain one only for a plain request. DENY: the bypass bit alone,
/// `LEGAL_HOLD | RETENTION`, `RETENTION` on the legal-hold operation and on PutObjectTagging, and a plain `RETENTION`
/// token presented for a bypass.
#[test]
fn ct_auz_68_a_retention_token_carries_the_bypass_only_when_issued_with_it() {
    let g = guards();
    fn with<'a>(
        ctx: &'a RequestContext,
        g: &'a PolicyGuardSet,
        ops: CapOps,
        read: InternalGenerationId,
    ) -> IssueRequest<'a> {
        IssueRequest {
            read_generation: Some(read),
            ..request(ctx, g, CapKind::ObjectMetadata, ops, range(0, 0), None)
        }
    }
    let spec = |selector, operation| Spec {
        selector,
        ..Spec::new(operation, AccessClass::Write)
    };
    let bypass = CapOps::RETENTION.with(CapOps::RETENTION_BYPASS);
    for selector in [PublicVersionSelector::Current, version_selector()] {
        let ctx = spec(selector, op::PUT_OBJECT_RETENTION).unresolved();
        let at = |token: &[u8], ops: CapOps| {
            at_holder(
                token,
                &session_key(),
                3,
                &object(NS),
                generation(),
                range(0, 0),
                op::PUT_OBJECT_RETENTION,
                ops,
            )
        };
        let plain = issued(&with(&ctx, &g, CapOps::RETENTION, generation()));
        let v = at(plain.token(), CapOps::RETENTION).unwrap();
        assert_eq!(v.body().ops, CapOps::RETENTION, "{selector:?}");
        assert!(
            at(plain.token(), bypass).is_err(),
            "a plain retention token presented for a bypass"
        );
        let b = issue_governance_bypass(
            &with(&ctx, &g, bypass, generation()),
            &bypass_decision(&ctx, &g),
            tid(99),
            &session_key(),
        )
        .unwrap();
        let v = at(b.token(), bypass).unwrap();
        assert_eq!(v.body().ops, bypass, "{selector:?}");
        assert_eq!(v.body().binding.generation, generation().into());
    }
    let ctx = spec(PublicVersionSelector::Current, op::PUT_OBJECT_RETENTION).unresolved();
    refused(
        &with(&ctx, &g, CapOps::RETENTION_BYPASS, generation()),
        "the bypass bit alone",
    );
    refused(
        &with(
            &ctx,
            &g,
            CapOps::LEGAL_HOLD.with(CapOps::RETENTION),
            generation(),
        ),
        "LEGAL_HOLD | RETENTION",
    );
    let hold = spec(PublicVersionSelector::Current, op::PUT_OBJECT_LEGAL_HOLD).unresolved();
    refused(
        &with(&hold, &g, CapOps::RETENTION, generation()),
        "RETENTION on the legal-hold operation",
    );
    refused(
        &with(&hold, &g, bypass, generation()),
        "a bypass token on the legal-hold operation",
    );
    let tag = spec(PublicVersionSelector::Current, op::PUT_OBJECT_TAGGING).unresolved();
    refused(
        &with(&tag, &g, CapOps::RETENTION, generation()),
        "RETENTION for PutObjectTagging",
    );
}

/// S4.6 Object Lock slice 2, M1 (XO, 11 November 2026). DENY: a PutObjectRetention context without the second SEAM-14
/// decision cannot get the bypass bit at the kernel, even when the lb's check is skipped: `issue` refuses
/// `RETENTION | RETENTION_BYPASS` at `Current` and at `Id(t)`, with nothing minted.
#[test]
fn ct_auz_68_the_bypass_bit_is_refused_without_the_second_decision() {
    let g = guards();
    let bypass = CapOps::RETENTION.with(CapOps::RETENTION_BYPASS);
    for selector in [PublicVersionSelector::Current, version_selector()] {
        let ctx = Spec {
            selector,
            ..Spec::new(op::PUT_OBJECT_RETENTION, AccessClass::Write)
        }
        .unresolved();
        refused(
            &IssueRequest {
                read_generation: Some(generation()),
                ..request(&ctx, &g, CapKind::ObjectMetadata, bypass, range(0, 0), None)
            },
            "RETENTION | RETENTION_BYPASS without the second decision",
        );
    }
}

/// S4.6 Object Lock slice 2, M1. DENY: `issue_governance_bypass` refuses a second decision that is not the bypass's
/// for this request: the primary decision itself (another action), one over another guard set, one for another key,
/// one for another principal; and a bypass decision beside plain `RETENTION`, or on the legal-hold operation. ALLOW
/// (same fixture): the matching decision issues `RETENTION | RETENTION_BYPASS`, which verifies at the holder.
#[test]
fn ct_auz_68_the_bypass_bit_needs_the_bypass_decision_of_this_request() {
    let g = guards();
    let bypass = CapOps::RETENTION.with(CapOps::RETENTION_BYPASS);
    let ctx = Spec {
        selector: PublicVersionSelector::Current,
        ..Spec::new(op::PUT_OBJECT_RETENTION, AccessClass::Write)
    }
    .unresolved();
    fn with<'a>(ctx: &'a RequestContext, g: &'a PolicyGuardSet, ops: CapOps) -> IssueRequest<'a> {
        IssueRequest {
            read_generation: Some(generation()),
            ..request(ctx, g, CapKind::ObjectMetadata, ops, range(0, 0), None)
        }
    }
    let deny = |r: &IssueRequest<'_>, d: &AcceptedDecision, why: &str| {
        assert_eq!(
            issue_governance_bypass(r, d, tid(99), &session_key()).unwrap_err(),
            AuthError::CapabilityInvalid,
            "{why}"
        );
    };
    let right = bypass_decision(&ctx, &g);
    deny(
        &with(&ctx, &g, bypass),
        &accepted_for(&ctx, &g),
        "the primary decision (s3:PutObjectRetention) as the bypass",
    );
    let other_guards = PolicyGuardSet::new(vec![(
        PolicyGuardKey::NsPolicy { stripe: 7 },
        NonZeroU64::new(6).unwrap(),
    )])
    .unwrap();
    deny(
        &with(&ctx, &g, bypass),
        &bypass_decision(&ctx, &other_guards),
        "a bypass decision over another guard set",
    );
    let bucket = ctx.bucket().map(|b| b.bucket).unwrap();
    let other_key = AcceptedDecision::for_test(
        g.clone(),
        ctx.principal().principal,
        *ctx.scope(),
        target_digest(
            ctx.scope(),
            &AuthzTarget::Object(bucket, ObjectKey::from_wire_bytes(b"other/key").unwrap()),
        ),
        "s3:BypassGovernanceRetention".parse().unwrap(),
    );
    deny(
        &with(&ctx, &g, bypass),
        &other_key,
        "a bypass decision for another key",
    );
    let other_principal = AcceptedDecision::for_test(
        g.clone(),
        tid(88),
        *ctx.scope(),
        target_digest(ctx.scope(), &target_of(&ctx)),
        "s3:BypassGovernanceRetention".parse().unwrap(),
    );
    deny(
        &with(&ctx, &g, bypass),
        &other_principal,
        "a bypass decision for another principal",
    );
    deny(
        &with(&ctx, &g, CapOps::RETENTION),
        &right,
        "a bypass decision beside plain RETENTION",
    );
    let hold = Spec {
        selector: PublicVersionSelector::Current,
        ..Spec::new(op::PUT_OBJECT_LEGAL_HOLD, AccessClass::Write)
    }
    .unresolved();
    deny(
        &with(&hold, &g, bypass),
        &bypass_decision(&hold, &g),
        "a bypass decision on the legal-hold operation",
    );
    // ALLOW: the matching second decision
    let b =
        issue_governance_bypass(&with(&ctx, &g, bypass), &right, tid(99), &session_key()).unwrap();
    let v = at_holder(
        b.token(),
        &session_key(),
        3,
        &object(NS),
        generation(),
        range(0, 0),
        op::PUT_OBJECT_RETENTION,
        bypass,
    )
    .unwrap();
    assert_eq!(v.body().ops, bypass);
}

/// OD-AUZ-33 DENY: a LIST context (`ListObjectsV2`, access `List`, no object) asking for `MetadataRead` with `LIST`,
/// and `LIST` asked on a resolved HEAD context, are refused. PRESERVE on the same fixture: a single-object `ObjectRead`
/// (GET) and a `MetadataRead` with `HEAD` issue.
#[test]
fn ct_auz_68_list_is_refused_and_a_single_object_read_issues() {
    let g = guards();
    let list = Spec {
        object: false,
        ..Spec::new(
            OperationCode(S3OperationId::ListObjectsV2.code()),
            AccessClass::List,
        )
    }
    .unresolved();
    refused(
        &request(
            &list,
            &g,
            CapKind::MetadataRead,
            CapOps::LIST,
            range(0, 0),
            None,
        ),
        "a LIST page",
    );
    let head = Spec::head().resolved();
    refused(
        &request(
            &head,
            &g,
            CapKind::MetadataRead,
            CapOps::LIST,
            range(0, 0),
            None,
        ),
        "LIST on a HEAD context",
    );
    refused(
        &request(
            &head,
            &g,
            CapKind::MetadataRead,
            CapOps::HEAD.with(CapOps::LIST),
            range(0, 0),
            None,
        ),
        "HEAD and LIST",
    );
    let h = issued(&request(
        &head,
        &g,
        CapKind::MetadataRead,
        CapOps::HEAD,
        range(0, 0),
        None,
    ));
    assert!(
        at_holder(
            h.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 0),
            op::HEAD_OBJECT,
            CapOps::HEAD
        )
        .is_ok()
    );
    let get = Spec::get().resolved();
    let r = issued(&request(
        &get,
        &g,
        CapKind::ObjectRead,
        CapOps::READ,
        range(0, 512),
        None,
    ));
    assert!(
        at_holder(
            r.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 512),
            op::GET_OBJECT,
            CapOps::READ
        )
        .is_ok()
    );
}

/// PILOT multipart: each step's token is found by kind and operation together. ALLOW: an UploadPart, Create or Abort
/// context issues `ObjectStage`, a Complete context `ObjectPublish` (`PUBLISH` only), each bound to the caller's write
/// generation and the context's operation. DENY: `ObjectStage` from a Complete context, `ObjectPublish` from an
/// UploadPart context, `ObjectPublish` with `STAGE | PUBLISH`, and a multipart step with no write generation.
#[test]
fn ct_auz_68_multipart_tokens_are_found_by_kind_and_operation() {
    let g = guards();
    let stage = CapOps::STAGE.with(CapOps::PUBLISH);
    for operation in [
        op::UPLOAD_PART,
        op::CREATE_MULTIPART_UPLOAD,
        op::ABORT_MULTIPART_UPLOAD,
    ] {
        let ctx = Spec::new(operation, AccessClass::Write).unresolved();
        let t = issued(&request(
            &ctx,
            &g,
            CapKind::ObjectStage,
            stage,
            range(0, 1024),
            Some(generation()),
        ));
        // the storage worker's own check of a staging step: ops STAGE, the context's operation
        let v = at_holder(
            t.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 1024),
            operation,
            CapOps::STAGE,
        )
        .unwrap();
        assert_eq!(v.header().kind, CapKind::ObjectStage);
        assert_eq!(v.body().binding.operation, operation);
        assert_eq!(v.body().binding.generation, generation().into());
        refused(
            &request(
                &ctx,
                &g,
                CapKind::ObjectPublish,
                CapOps::PUBLISH,
                range(0, 0),
                Some(generation()),
            ),
            "ObjectPublish for a staging step",
        );
        refused(
            &request(&ctx, &g, CapKind::ObjectStage, stage, range(0, 0), None),
            "no write generation",
        );
    }
    let complete = Spec::new(op::COMPLETE_MULTIPART_UPLOAD, AccessClass::Write).unresolved();
    let t = issued(&request(
        &complete,
        &g,
        CapKind::ObjectPublish,
        CapOps::PUBLISH,
        range(0, 0),
        Some(generation()),
    ));
    let v = at_holder(
        t.token(),
        &session_key(),
        3,
        &object(NS),
        generation(),
        range(0, 0),
        op::COMPLETE_MULTIPART_UPLOAD,
        CapOps::PUBLISH,
    )
    .unwrap();
    assert_eq!(v.header().kind, CapKind::ObjectPublish);
    assert_eq!(v.body().binding.operation, op::COMPLETE_MULTIPART_UPLOAD);
    refused(
        &request(
            &complete,
            &g,
            CapKind::ObjectStage,
            stage,
            range(0, 0),
            Some(generation()),
        ),
        "ObjectStage for a Complete",
    );
    refused(
        &request(
            &complete,
            &g,
            CapKind::ObjectPublish,
            stage,
            range(0, 0),
            Some(generation()),
        ),
        "ObjectPublish with STAGE",
    );
}

/// DENY (R9): `ObjectPublish` is refused from any context but a Complete. PRESERVE: the single-shot PUT is
/// `ObjectStage`.
#[test]
fn ct_auz_68_object_publish_is_refused() {
    let g = guards();
    let put = Spec::put().unresolved();
    refused(
        &request(
            &put,
            &g,
            CapKind::ObjectPublish,
            CapOps::PUBLISH,
            range(0, 1024),
            Some(generation()),
        ),
        "ObjectPublish",
    );
    assert!(
        issue(
            &request(
                &put,
                &g,
                CapKind::ObjectStage,
                CapOps::STAGE.with(CapOps::PUBLISH),
                range(0, 1024),
                Some(generation())
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

// ---- K2: ops are the kind's and match the context's operation ----

/// DENY: ops outside the kind (`DELETE` on `ObjectRead`); ops the kind allows but its row does not (`READ | DECODE`);
/// a GET context asking for a DELETE token; and, isolated from the access check, a context whose access class is
/// `Delete` but whose operation is GET asking for `ObjectDelete`. PRESERVE on the same fixture: the DELETE operation.
#[test]
fn ct_auz_68_ops_are_the_kinds_and_match_the_operation() {
    let g = guards();
    let get = Spec::get().resolved();
    for ops in [CapOps::DELETE, CapOps::READ.with(CapOps::DECODE)] {
        refused(
            &request(&get, &g, CapKind::ObjectRead, ops, range(0, 512), None),
            "ops not the kind's row",
        );
    }
    refused(
        &request(
            &get,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 512),
            None,
        ),
        "a GET context asking for DELETE",
    );
    // a version-naming selector, so only the operation mismatch can refuse it (never OD-AUZ-34's `Current` rule)
    let get_op_delete_access = Spec {
        selector: version_selector(),
        ..Spec::new(op::GET_OBJECT, AccessClass::Delete)
    }
    .resolved();
    refused(
        &request(
            &get_op_delete_access,
            &g,
            CapKind::ObjectDelete,
            CapOps::DELETE,
            range(0, 0),
            None,
        ),
        "a GET operation on a DELETE token",
    );
    let delete = Spec::delete_version().resolved();
    assert!(
        issue(
            &request(
                &delete,
                &g,
                CapKind::ObjectDelete,
                CapOps::DELETE,
                range(0, 0),
                None
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

// ---- K8: access class, issuer, range and fence come from the context ----

/// DENY: a context whose access class is `Read` asking for `ObjectStage` on a PUT operation. PRESERVE: `Write`.
#[test]
fn ct_auz_68_the_access_class_must_be_the_kinds() {
    let g = guards();
    let ops = CapOps::STAGE.with(CapOps::PUBLISH);
    let read = Spec::new(op::PUT_OBJECT, AccessClass::Read).unresolved();
    refused(
        &request(
            &read,
            &g,
            CapKind::ObjectStage,
            ops,
            range(0, 1024),
            Some(generation()),
        ),
        "a Read context asking for ObjectStage",
    );
    let write = Spec::new(op::PUT_OBJECT, AccessClass::Write).unresolved();
    assert!(
        issue(
            &request(
                &write,
                &g,
                CapKind::ObjectStage,
                ops,
                range(0, 1024),
                Some(generation())
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

/// DENY: a context minted by a storage kernel. PRESERVE: the same context minted by an lb kernel.
#[test]
fn ct_auz_68_only_an_lb_minted_context_issues() {
    let g = guards();
    let by_storage = Spec {
        minter: ServiceRole::Storage,
        ..Spec::get()
    }
    .resolved();
    refused(
        &request(
            &by_storage,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        ),
        "minted by storage",
    );
    let by_lb = Spec::get().resolved();
    assert_eq!(by_lb.issuer().role, ServiceRole::Lb);
    assert!(
        issue(
            &request(
                &by_lb,
                &g,
                CapKind::ObjectRead,
                CapOps::READ,
                range(0, 512),
                None
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

/// DENY: [0, 2048) against an authorized [0, 1024), and [512, 1025). PRESERVE: [0, 1024) and [512, 1024) issue and the
/// binding carries exactly that range; with no authorized range any range issues.
#[test]
fn ct_auz_68_the_range_lies_within_the_authorized_range() {
    let g = guards();
    let ctx = Spec::get().resolved();
    assert_eq!(ctx.authorized_range(), Some(&range(0, 1024)));
    for wide in [range(0, 2048), range(512, 1025)] {
        refused(
            &request(&ctx, &g, CapKind::ObjectRead, CapOps::READ, wide, None),
            "wider than authorized",
        );
    }
    for inside in [range(0, 1024), range(512, 1024)] {
        let c = issued(&request(
            &ctx,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            inside,
            None,
        ));
        let v = at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            inside,
            op::GET_OBJECT,
            CapOps::READ,
        )
        .unwrap();
        assert_eq!(v.body().binding.range, inside);
    }
    let unbounded = Spec {
        authorized: None,
        ..Spec::get()
    }
    .resolved();
    assert!(
        issue(
            &request(
                &unbounded,
                &g,
                CapKind::ObjectRead,
                CapOps::READ,
                range(0, 1 << 40),
                None
            ),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

/// PRESERVE both ways: a context holding a writer fence issues a token whose binding carries its fencing counter, and
/// the same context without a writer fence carries none (no caller field can set either).
#[test]
fn ct_auz_68_the_fence_is_the_contexts() {
    let g = guards();
    let ops = CapOps::STAGE.with(CapOps::PUBLISH);
    for (fence, want) in [(Some(7), FencingCounter::new(7)), (None, None)] {
        let ctx = Spec {
            fence,
            ..Spec::put()
        }
        .unresolved();
        assert_eq!(
            ctx.fencing().writer.map(|w| w.fencing_counter),
            want,
            "fixture"
        );
        let c = issued(&request(
            &ctx,
            &g,
            CapKind::ObjectStage,
            ops,
            range(0, 1024),
            Some(generation()),
        ));
        let v = at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 1024),
            op::PUT_OBJECT,
            CapOps::STAGE,
        )
        .unwrap();
        assert_eq!(v.body().binding.fence, want);
    }
}

// ---- K3: the holder ----

/// DENY: a holder whose admission names another storage service; a holder that is not a storage worker (an lb, with a
/// consistent admission); an all-zero device digest. PRESERVE: the consistent storage holder.
#[test]
fn ct_auz_68_the_holder_is_one_admitted_storage_worker() {
    let g = guards();
    let ctx = Spec::get().resolved();
    let base = || {
        request(
            &ctx,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        )
    };
    let mut other_admission = base();
    other_admission.holder.admission.service = ServiceInstanceRef {
        node: tid(6),
        role: ServiceRole::Storage,
    };
    refused(&other_admission, "admission of another service");
    let lb = ServiceInstanceRef {
        node: tid(5),
        role: ServiceRole::Lb,
    };
    let mut not_storage = base();
    not_storage.holder.service = lb;
    not_storage.holder.admission.service = lb;
    refused(&not_storage, "not a storage worker");
    let mut zero = base();
    zero.holder.device_context_digest = [0; 16];
    refused(&zero, "all-zero device digest");
    assert!(issue(&base(), tid(99), &session_key()).is_ok());
}

// ---- K4: the lifetime ----

/// DENY: ttl 0 and 300,001 ms. PRESERVE: 1 and 300,000 ms are carried as given; none is the default 30,000 ms.
#[test]
fn ct_auz_68_the_lifetime_is_bounded() {
    let g = guards();
    let ctx = Spec::get().resolved();
    let with_ttl = |ttl| IssueRequest {
        ttl_ms: ttl,
        ..request(
            &ctx,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        )
    };
    refused(&with_ttl(Some(0)), "ttl 0");
    refused(&with_ttl(Some(300_001)), "ttl 300,001");
    for (ttl, want) in [(Some(1), 1), (Some(300_000), 300_000), (None, 30_000)] {
        let c = issued(&with_ttl(ttl));
        let v = at_holder(
            c.token(),
            &session_key(),
            3,
            &object(NS),
            generation(),
            range(0, 512),
            op::GET_OBJECT,
            CapOps::READ,
        )
        .unwrap();
        assert_eq!(v.header().ttl_ms, want);
    }
}

/// DENY: SEAM-05 `io` above 1,024 bytes (mint's bound, which `issue` keeps). PRESERVE: exactly 1,024 bytes.
#[test]
fn ct_auz_68_mint_bounds_still_apply() {
    let g = guards();
    let ctx = Spec::get().resolved();
    let big = [0u8; 1025];
    let ok = [0u8; 1024];
    let with_io = |io| IssueRequest {
        io,
        ..request(
            &ctx,
            &g,
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        )
    };
    refused(&with_io(Some(&big[..])), "io over 1,024 bytes");
    assert!(issue(&with_io(Some(&ok[..])), tid(99), &session_key()).is_ok());
}

// ---- isolation, both halves ----

/// Two contexts in two namespaces holding the same bucket ID and key: each GET and PUT token names its own namespace
/// (PRESERVE), and a namespace-A token presented with namespace B's request facts is refused at step 5 (DENY), while
/// its own facts verify.
#[test]
fn ct_auz_68_namespaces_stay_apart() {
    let g = guards();
    for (a, b) in [(NS, OTHER_NS), (OTHER_NS, NS)] {
        let get = Spec {
            ns: a,
            ..Spec::get()
        }
        .resolved();
        let put = Spec {
            ns: a,
            ..Spec::put()
        }
        .unresolved();
        let tokens = [
            (
                issued(&request(
                    &get,
                    &g,
                    CapKind::ObjectRead,
                    CapOps::READ,
                    range(0, 512),
                    None,
                )),
                range(0, 512),
                op::GET_OBJECT,
                CapOps::READ,
            ),
            (
                issued(&request(
                    &put,
                    &g,
                    CapKind::ObjectStage,
                    CapOps::STAGE.with(CapOps::PUBLISH),
                    range(0, 1024),
                    Some(generation()),
                )),
                range(0, 1024),
                op::PUT_OBJECT,
                CapOps::STAGE,
            ),
        ];
        for (c, r, operation, ops) in &tokens {
            let own = at_holder(
                c.token(),
                &session_key(),
                3,
                &object(a),
                generation(),
                *r,
                *operation,
                *ops,
            )
            .unwrap();
            assert_eq!(own.body().binding.object.bucket.ns, ns(a));
            let foreign = at_holder(
                c.token(),
                &session_key(),
                3,
                &object(b),
                generation(),
                *r,
                *operation,
                *ops,
            );
            assert_eq!(
                foreign.unwrap_err().error,
                AuthError::CapabilityInvalid,
                "namespace {a} token with namespace {b} facts"
            );
        }
    }
}

// ---- the acceptance (P5-3d-3a, SEAM-14 §3.11; R4-M2): issue() takes only an AcceptedDecision and its authority ----

/// A GET request for `ctx` with an explicit acceptance and authority.
fn with_acceptance<'a>(
    ctx: &'a RequestContext,
    accepted: &'a AcceptedDecision,
    authority: &'a AuthenticatedNamespaceAuthority,
) -> IssueRequest<'a> {
    IssueRequest {
        accepted,
        authority,
        ..request(
            ctx,
            Box::leak(Box::new(guards())),
            CapKind::ObjectRead,
            CapOps::READ,
            range(0, 512),
            None,
        )
    }
}

/// DENY: an `AcceptedDecision` for another principal, for another namespace, and for another target (another key,
/// the bucket only); each refused with nothing minted. The target digest the issuer recomputes is compared with
/// `target_digest` over an independently written target here, never the issuer's own derivation. PRESERVE on the same
/// fixture: the acceptance for exactly this request issues, and the token carries the acceptance's digest.
#[test]
fn ct_auz_68_issue_refuses_an_acceptance_for_another_principal_scope_or_target() {
    let ctx = Spec::get().resolved();
    let auth = authority(NS);
    let own_target = AuthzTarget::Object(tid(3), ObjectKey::from_wire_bytes(KEY).unwrap());
    let acc = |principal, scope: NamespaceScope, target: &AuthzTarget| {
        AcceptedDecision::for_test(
            guards(),
            principal,
            scope,
            target_digest(&scope, target),
            action_for(ctx.operation()),
        )
    };
    let p = ctx.principal().principal;
    let other_principal = acc(tid(9), ns(NS), &own_target);
    refused(
        &with_acceptance(&ctx, &other_principal, &auth),
        "accepted for another principal",
    );
    let other_scope = acc(p, ns(OTHER_NS), &own_target);
    refused(
        &with_acceptance(&ctx, &other_scope, &auth),
        "accepted in another namespace",
    );
    for (target, what) in [
        (
            AuthzTarget::Object(
                tid(3),
                ObjectKey::from_wire_bytes(b"photos/dog.jpg").unwrap(),
            ),
            "another key",
        ),
        (AuthzTarget::Bucket(tid(3)), "the bucket only"),
        (
            AuthzTarget::Object(tid(23), ObjectKey::from_wire_bytes(KEY).unwrap()),
            "another bucket",
        ),
    ] {
        refused(
            &with_acceptance(&ctx, &acc(p, ns(NS), &target), &auth),
            what,
        );
    }
    let own = acc(p, ns(NS), &own_target);
    let c = issued(&with_acceptance(&ctx, &own, &auth));
    let v = at_holder(
        c.token(),
        &session_key(),
        3,
        &object(NS),
        generation(),
        range(0, 512),
        op::GET_OBJECT,
        CapOps::READ,
    )
    .unwrap();
    assert_eq!(v.body().guard_digest, own.guard_digest());
    assert_eq!(own.guard_digest(), guard_digest(&guards()));
}

/// DENY: an acceptance that matches the context, presented with the authority of another namespace (so only the
/// authority check can refuse it). PRESERVE: the context's own authority issues.
#[test]
fn ct_auz_68_issue_refuses_an_acceptance_with_another_authority() {
    let ctx = Spec::get().resolved();
    let own_target = AuthzTarget::Object(tid(3), ObjectKey::from_wire_bytes(KEY).unwrap());
    let acc = AcceptedDecision::for_test(
        guards(),
        ctx.principal().principal,
        ns(NS),
        target_digest(&ns(NS), &own_target),
        action_for(ctx.operation()),
    );
    refused(
        &with_acceptance(&ctx, &acc, &authority(OTHER_NS)),
        "the authority of another namespace",
    );
    assert!(
        issue(
            &with_acceptance(&ctx, &acc, &authority(NS)),
            tid(99),
            &session_key()
        )
        .is_ok()
    );
}

// ---- bucket ops PR2b: kind 13 BucketAdmin (CreateBucket) ----------------------------------------------------------

/// A kernel-minted CreateBucket context in namespace `n`: `access`, `operation`, and a bucket only when `with_bucket`.
fn create_ctx(
    n: u8,
    operation: OperationCode,
    access: AccessClass,
    with_bucket: bool,
) -> RequestContext {
    let parts = RequestParts {
        request_id: tid(11),
        target_scope: ns(n),
        operation,
        access,
        bucket: with_bucket.then(|| OwnedBucket {
            scope: BucketScope {
                ns: ns(n),
                bucket: tid(3),
            },
            context: bucket_ctx(),
        }),
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    (*mint_request_context(&authority(n), &local(ServiceRole::Lb), parts).unwrap()).clone()
}

fn ns_guards() -> PolicyGuardSet {
    PolicyGuardSet::new(vec![(
        PolicyGuardKey::NsPolicy { stripe: 7 },
        NonZeroU64::new(5).unwrap(),
    )])
    .unwrap()
}

fn issue_create(
    ctx: &RequestContext,
    acc: &AcceptedDecision,
    auth: &AuthenticatedNamespaceAuthority,
    h: HolderFacts,
) -> Result<IssuedCapability, AuthError> {
    issue_bucket_admin(
        &BucketIssueRequest {
            ctx,
            accepted: acc,
            authority: auth,
            name: b"new-bucket",
            holder: h,
            issuer: InstanceRef {
                id: tid(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(99),
        &session_key(),
    )
}

/// PRESERVE: the CreateBucket token issued from a kernel-minted namespace context equals the independent reference
/// (`token-kcap-bucket-create`), and the operation code is SEAM-07's.
#[test]
fn ct_auz_68_bucket_admin_create_token_equals_the_independent_reference() {
    assert_eq!(op::CREATE_BUCKET.0, S3OperationId::CreateBucket.code());
    assert_eq!(op::DELETE_BUCKET.0, S3OperationId::DeleteBucket.code());
    let ctx = create_ctx(NS, op::CREATE_BUCKET, AccessClass::Admin, false);
    let acc = accepted_for(&ctx, &ns_guards());
    let t = issue_create(&ctx, &acc, &authority(NS), holder()).unwrap();
    assert_eq!(t.token(), vector("token-kcap-bucket-create"));
}

/// DENY, each against the PRESERVE above: another operation, another access class, a context naming a bucket, an
/// acceptance for a bucket target or for another namespace's authority, and a holder that is not a storage worker.
#[test]
fn ct_auz_68_bucket_admin_refuses_what_is_not_a_namespace_create() {
    let refuse = |ctx: &RequestContext,
                  acc: &AcceptedDecision,
                  auth: &AuthenticatedNamespaceAuthority,
                  h: HolderFacts,
                  why: &str| {
        assert_eq!(
            issue_create(ctx, acc, auth, h).map(|_| ()),
            Err(AuthError::CapabilityInvalid),
            "{why}"
        );
    };
    let put = create_ctx(NS, op::PUT_OBJECT, AccessClass::Admin, false);
    refuse(
        &put,
        &accepted_for(&put, &ns_guards()),
        &authority(NS),
        holder(),
        "PutObject",
    );
    let write = create_ctx(NS, op::CREATE_BUCKET, AccessClass::Write, false);
    refuse(
        &write,
        &accepted_for(&write, &ns_guards()),
        &authority(NS),
        holder(),
        "Write access",
    );
    let bucketed = create_ctx(NS, op::CREATE_BUCKET, AccessClass::Admin, true);
    refuse(
        &bucketed,
        &accepted_for(&bucketed, &ns_guards()),
        &authority(NS),
        holder(),
        "a context naming a bucket",
    );
    let ctx = create_ctx(NS, op::CREATE_BUCKET, AccessClass::Admin, false);
    let for_bucket = AcceptedDecision::for_test(
        ns_guards(),
        ctx.principal().principal,
        ns(NS),
        target_digest(&ns(NS), &AuthzTarget::Bucket(tid(3))),
        action_for(ctx.operation()),
    );
    refuse(
        &ctx,
        &for_bucket,
        &authority(NS),
        holder(),
        "an acceptance for a bucket target",
    );
    let acc = accepted_for(&ctx, &ns_guards());
    refuse(
        &ctx,
        &acc,
        &authority(OTHER_NS),
        holder(),
        "another namespace's authority",
    );
    let mut lb = holder();
    lb.service.role = ServiceRole::Lb;
    lb.admission.service = lb.service;
    refuse(&ctx, &acc, &authority(NS), lb, "an lb holder");
    // the paired PRESERVE on the same fixture
    assert!(issue_create(&ctx, &acc, &authority(NS), holder()).is_ok());
}

// ---- bucket ops PR2c: kind 13 BucketAdmin (DeleteBucket) ----------------------------------------------------------

fn issue_delete(
    ctx: &RequestContext,
    acc: &AcceptedDecision,
    name: &[u8],
) -> Result<IssuedCapability, AuthError> {
    issue_bucket_admin(
        &BucketIssueRequest {
            ctx,
            accepted: acc,
            authority: &authority(NS),
            name,
            holder: holder(),
            issuer: InstanceRef {
                id: tid(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(99),
        &session_key(),
    )
}

/// PRESERVE: the DeleteBucket token issued from a kernel-minted context naming bucket 3 equals the independent reference
/// (`token-kcap-bucket-delete`): its target is the context's bucket, never a caller's value.
#[test]
fn ct_auz_68_bucket_admin_delete_token_equals_the_independent_reference() {
    let ctx = create_ctx(NS, op::DELETE_BUCKET, AccessClass::Admin, true);
    let acc = accepted_for(&ctx, &guards());
    let t = issue_delete(&ctx, &acc, b"").unwrap();
    assert_eq!(t.token(), vector("token-kcap-bucket-delete"));
}

/// DENY, each against the PRESERVE above: a delete context naming no bucket, a delete request carrying a name, another
/// access class, and an acceptance for the namespace target instead of the bucket.
#[test]
fn ct_auz_68_bucket_admin_refuses_what_is_not_a_bucket_delete() {
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    let unbucketed = create_ctx(NS, op::DELETE_BUCKET, AccessClass::Admin, false);
    refuse(
        issue_delete(&unbucketed, &accepted_for(&unbucketed, &ns_guards()), b""),
        "a delete context naming no bucket",
    );
    let ctx = create_ctx(NS, op::DELETE_BUCKET, AccessClass::Admin, true);
    let acc = accepted_for(&ctx, &guards());
    refuse(
        issue_delete(&ctx, &acc, b"new-bucket"),
        "a delete request carrying a name",
    );
    let delete_access = create_ctx(NS, op::DELETE_BUCKET, AccessClass::Delete, true);
    refuse(
        issue_delete(
            &delete_access,
            &accepted_for(&delete_access, &guards()),
            b"",
        ),
        "Delete access instead of Admin",
    );
    let for_namespace = AcceptedDecision::for_test(
        guards(),
        ctx.principal().principal,
        ns(NS),
        target_digest(&ns(NS), &AuthzTarget::Namespace),
        action_for(ctx.operation()),
    );
    refuse(
        issue_delete(&ctx, &for_namespace, b""),
        "an acceptance for the namespace target",
    );
    // the paired PRESERVE on the same fixture
    assert!(issue_delete(&ctx, &acc, b"").is_ok());
}

// ---- S1.14 task 3: kind 13 BucketAdmin, target CreatePrincipal (CreateTenantPrincipal) ----------------------------

/// PRESERVE: the kernel's CreateTenantPrincipal code is SEAM-07's (the pilot ordinal 55, `S3OperationId` through the
/// dev-dependency), and the token issued from a kernel-minted namespace context (no bucket, no object, no name) equals
/// the independent reference (`token-kcap-principal-create`, target tag 3).
#[test]
fn ct_auz_68_create_principal_token_equals_the_independent_reference() {
    assert_eq!(
        op::CREATE_PRINCIPAL.0,
        S3OperationId::CreateTenantPrincipal.code()
    );
    assert_eq!(op::CREATE_PRINCIPAL.0, 55);
    let ctx = create_ctx(NS, op::CREATE_PRINCIPAL, AccessClass::Admin, false);
    let acc = accepted_for(&ctx, &ns_guards());
    let t = issue_principal(&ctx, &acc, &authority(NS), b"").unwrap();
    assert_eq!(t.token(), vector("token-kcap-principal-create"));
}

/// One kind 13 issuance from `ctx` with the request's `name` (a CreateTenantPrincipal carries none).
fn issue_principal(
    ctx: &RequestContext,
    acc: &AcceptedDecision,
    auth: &AuthenticatedNamespaceAuthority,
    name: &[u8],
) -> Result<IssuedCapability, AuthError> {
    issue_bucket_admin(
        &BucketIssueRequest {
            ctx,
            accepted: acc,
            authority: auth,
            name,
            holder: holder(),
            issuer: InstanceRef {
                id: tid(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(99),
        &session_key(),
    )
}

/// DENY, each against the PRESERVE above: a request carrying a name, a context naming a bucket, `Write` access instead
/// of `Admin`, an acceptance for a bucket target, and another namespace's authority. Nothing is minted for any.
#[test]
fn ct_auz_68_create_principal_refuses_what_is_not_a_namespace_principal_create() {
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    let ctx = create_ctx(NS, op::CREATE_PRINCIPAL, AccessClass::Admin, false);
    let acc = accepted_for(&ctx, &ns_guards());
    refuse(
        issue_principal(&ctx, &acc, &authority(NS), b"pi-name"),
        "a request carrying a name",
    );
    let bucketed = create_ctx(NS, op::CREATE_PRINCIPAL, AccessClass::Admin, true);
    refuse(
        issue_principal(
            &bucketed,
            &accepted_for(&bucketed, &ns_guards()),
            &authority(NS),
            b"",
        ),
        "a context naming a bucket",
    );
    let write = create_ctx(NS, op::CREATE_PRINCIPAL, AccessClass::Write, false);
    refuse(
        issue_principal(
            &write,
            &accepted_for(&write, &ns_guards()),
            &authority(NS),
            b"",
        ),
        "Write access",
    );
    let for_bucket = AcceptedDecision::for_test(
        ns_guards(),
        ctx.principal().principal,
        ns(NS),
        target_digest(&ns(NS), &AuthzTarget::Bucket(tid(3))),
        action_for(ctx.operation()),
    );
    refuse(
        issue_principal(&ctx, &for_bucket, &authority(NS), b""),
        "an acceptance for a bucket target",
    );
    refuse(
        issue_principal(&ctx, &acc, &authority(OTHER_NS), b""),
        "another namespace's authority",
    );
    // the paired PRESERVE on the same fixture
    assert!(issue_principal(&ctx, &acc, &authority(NS), b"").is_ok());
}

/// #1020 review M1 (S1.14 task 3), CT-AUZ-68 DENY: CreateBucket and CreateTenantPrincipal both act on the namespace
/// target, so their acceptances have equal target digests. An acceptance for one never issues the other's token: a
/// CreateBucket acceptance with a CreateTenantPrincipal context, and a CreateTenantPrincipal acceptance with a
/// CreateBucket context, are both refused; so are a DeleteBucket acceptance with a CreateTenantPrincipal context and
/// an `s3:GetObject` acceptance. ALLOW on the same fixtures: each acceptance issues for its own operation.
#[test]
fn ct_auz_68_a_namespace_acceptance_issues_only_for_its_own_action() {
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    let principal_ctx = create_ctx(NS, op::CREATE_PRINCIPAL, AccessClass::Admin, false);
    let bucket_ctx = create_ctx(NS, op::CREATE_BUCKET, AccessClass::Admin, false);
    // one target digest for both: the action is the only difference
    assert_eq!(
        target_of(&principal_ctx),
        target_of(&bucket_ctx),
        "both are on the namespace target"
    );
    let as_action = |ctx: &RequestContext, action: &str| {
        AcceptedDecision::for_test(
            ns_guards(),
            ctx.principal().principal,
            ns(NS),
            target_digest(&ns(NS), &AuthzTarget::Namespace),
            action.parse().unwrap(),
        )
    };
    let create_bucket = as_action(&principal_ctx, "s3:CreateBucket");
    let create_principal = as_action(&principal_ctx, "nvstx:CreateTenantPrincipal");
    refuse(
        issue_principal(&principal_ctx, &create_bucket, &authority(NS), b""),
        "a CreateBucket acceptance for a CreateTenantPrincipal context",
    );
    refuse(
        issue_create(&bucket_ctx, &create_principal, &authority(NS), holder()),
        "a CreateTenantPrincipal acceptance for a CreateBucket context",
    );
    refuse(
        issue_principal(
            &principal_ctx,
            &as_action(&principal_ctx, "s3:DeleteBucket"),
            &authority(NS),
            b"",
        ),
        "a DeleteBucket acceptance for a CreateTenantPrincipal context",
    );
    refuse(
        issue_principal(
            &principal_ctx,
            &as_action(&principal_ctx, "s3:GetObject"),
            &authority(NS),
            b"",
        ),
        "an s3:GetObject acceptance for a CreateTenantPrincipal context",
    );
    // ALLOW: each acceptance issues for its own operation, on the same fixtures
    assert!(issue_principal(&principal_ctx, &create_principal, &authority(NS), b"").is_ok());
    assert!(issue_create(&bucket_ctx, &create_bucket, &authority(NS), holder()).is_ok());
}

/// S4.7 (WP-D3-07 task 2): the four identity-mapping operations. PRESERVE: each kernel code is SEAM-07's (65-68,
/// `S3OperationId` through the dev-dependency), and the token issued from a kernel-minted namespace context (no bucket,
/// no object, no name) equals the independent reference (`token-kcap-identity-*`, target tag 4).
#[test]
fn ct_auz_68_identity_mapping_tokens_equal_the_independent_reference() {
    for (operation, s3, name) in [
        (
            op::PUT_IDENTITY_MAPPING,
            S3OperationId::PutIdentityMapping,
            "put",
        ),
        (
            op::GET_IDENTITY_MAPPING,
            S3OperationId::GetIdentityMapping,
            "get",
        ),
        (
            op::DELETE_IDENTITY_MAPPING,
            S3OperationId::DeleteIdentityMapping,
            "delete",
        ),
        (
            op::LIST_IDENTITY_MAPPINGS,
            S3OperationId::ListIdentityMappings,
            "list",
        ),
    ] {
        assert_eq!(operation.0, s3.code(), "{name}");
        let ctx = create_ctx(NS, operation, AccessClass::Admin, false);
        let acc = accepted_for(&ctx, &ns_guards());
        let t = issue_principal(&ctx, &acc, &authority(NS), b"").unwrap();
        assert_eq!(
            t.token(),
            vector(&format!("token-kcap-identity-{name}")),
            "{name}"
        );
    }
}

/// S4.7, DENY against the PRESERVE above (same fixtures): a request carrying a name, a context naming a bucket, `Write`
/// access, another namespace's authority, and an acceptance for any other namespace action (another identity-mapping
/// operation, CreateTenantPrincipal, CreateBucket), in both directions. Nothing is minted for any.
#[test]
fn ct_auz_68_identity_mapping_refuses_what_is_not_its_own_namespace_operation() {
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    let ops = [
        (op::PUT_IDENTITY_MAPPING, "nvstx:PutIdentityMapping"),
        (op::GET_IDENTITY_MAPPING, "nvstx:GetIdentityMapping"),
        (op::DELETE_IDENTITY_MAPPING, "nvstx:DeleteIdentityMapping"),
        (op::LIST_IDENTITY_MAPPINGS, "nvstx:ListIdentityMappings"),
        (op::CREATE_PRINCIPAL, "nvstx:CreateTenantPrincipal"),
        (op::CREATE_BUCKET, "s3:CreateBucket"),
    ];
    for (operation, own) in ops.iter().take(4).copied() {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, false);
        let acc = accepted_for(&ctx, &ns_guards());
        refuse(
            issue_principal(&ctx, &acc, &authority(NS), b"a-name"),
            "a request carrying a name",
        );
        let bucketed = create_ctx(NS, operation, AccessClass::Admin, true);
        refuse(
            issue_principal(
                &bucketed,
                &accepted_for(&bucketed, &ns_guards()),
                &authority(NS),
                b"",
            ),
            "a context naming a bucket",
        );
        let write = create_ctx(NS, operation, AccessClass::Write, false);
        refuse(
            issue_principal(
                &write,
                &accepted_for(&write, &ns_guards()),
                &authority(NS),
                b"",
            ),
            "Write access",
        );
        refuse(
            issue_principal(&ctx, &acc, &authority(OTHER_NS), b""),
            "another namespace's authority",
        );
        let as_action = |c: &RequestContext, action: &str| {
            AcceptedDecision::for_test(
                ns_guards(),
                c.principal().principal,
                ns(NS),
                target_digest(&ns(NS), &AuthzTarget::Namespace),
                action.parse().unwrap(),
            )
        };
        for (other_op, other) in ops.iter().copied().filter(|(o, _)| *o != operation) {
            refuse(
                issue_principal(&ctx, &as_action(&ctx, other), &authority(NS), b""),
                &format!("an {other} acceptance for a {own} context"),
            );
            // and the reverse: this operation's acceptance never issues the other's token
            let other_ctx = create_ctx(NS, other_op, AccessClass::Admin, false);
            refuse(
                issue_principal(&other_ctx, &as_action(&other_ctx, own), &authority(NS), b""),
                &format!("a {own} acceptance for an {other} context"),
            );
        }
        // the paired PRESERVE on the same fixture
        assert!(issue_principal(&ctx, &as_action(&ctx, own), &authority(NS), b"").is_ok());
    }
}

/// S4.7 (WP-D3-07): the three folder-security operations. PRESERVE: each kernel code is SEAM-07's (69-71,
/// `S3OperationId` through the dev-dependency), and the token issued from a kernel-minted namespace context (no bucket,
/// no object, no name) equals the independent reference (`token-kcap-folder-*`, target tag 5).
#[test]
fn ct_auz_68_folder_security_tokens_equal_the_independent_reference() {
    for (operation, s3, name) in [
        (
            op::PUT_FOLDER_SECURITY,
            S3OperationId::PutFolderSecurity,
            "put",
        ),
        (
            op::GET_FOLDER_SECURITY,
            S3OperationId::GetFolderSecurity,
            "get",
        ),
        (
            op::DELETE_FOLDER_SECURITY,
            S3OperationId::DeleteFolderSecurity,
            "delete",
        ),
    ] {
        assert_eq!(operation.0, s3.code(), "{name}");
        let ctx = create_ctx(NS, operation, AccessClass::Admin, false);
        let acc = accepted_for(&ctx, &ns_guards());
        let t = issue_principal(&ctx, &acc, &authority(NS), b"").unwrap();
        assert_eq!(
            t.token(),
            vector(&format!("token-kcap-folder-{name}")),
            "{name}"
        );
    }
}

/// S4.7, DENY against the PRESERVE above (same fixtures): a request carrying a name, a context naming a bucket, `Write`
/// access, another namespace's authority, and an acceptance for any other namespace action (another folder-security
/// operation, an identity-mapping one, CreateTenantPrincipal, CreateBucket), in both directions. Nothing is minted.
#[test]
fn ct_auz_68_folder_security_refuses_what_is_not_its_own_namespace_operation() {
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    let ops = [
        (op::PUT_FOLDER_SECURITY, "nvstx:PutFolderSecurity"),
        (op::GET_FOLDER_SECURITY, "nvstx:GetFolderSecurity"),
        (op::DELETE_FOLDER_SECURITY, "nvstx:DeleteFolderSecurity"),
        (op::PUT_IDENTITY_MAPPING, "nvstx:PutIdentityMapping"),
        (op::CREATE_PRINCIPAL, "nvstx:CreateTenantPrincipal"),
        (op::CREATE_BUCKET, "s3:CreateBucket"),
    ];
    for (operation, own) in ops.iter().take(3).copied() {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, false);
        let acc = accepted_for(&ctx, &ns_guards());
        refuse(
            issue_principal(&ctx, &acc, &authority(NS), b"a-name"),
            "a request carrying a name",
        );
        let bucketed = create_ctx(NS, operation, AccessClass::Admin, true);
        refuse(
            issue_principal(
                &bucketed,
                &accepted_for(&bucketed, &ns_guards()),
                &authority(NS),
                b"",
            ),
            "a context naming a bucket",
        );
        let write = create_ctx(NS, operation, AccessClass::Write, false);
        refuse(
            issue_principal(
                &write,
                &accepted_for(&write, &ns_guards()),
                &authority(NS),
                b"",
            ),
            "Write access",
        );
        refuse(
            issue_principal(&ctx, &acc, &authority(OTHER_NS), b""),
            "another namespace's authority",
        );
        let as_action = |c: &RequestContext, action: &str| {
            AcceptedDecision::for_test(
                ns_guards(),
                c.principal().principal,
                ns(NS),
                target_digest(&ns(NS), &AuthzTarget::Namespace),
                action.parse().unwrap(),
            )
        };
        for (other_op, other) in ops.iter().copied().filter(|(o, _)| *o != operation) {
            refuse(
                issue_principal(&ctx, &as_action(&ctx, other), &authority(NS), b""),
                &format!("an {other} acceptance for a {own} context"),
            );
            let other_ctx = create_ctx(NS, other_op, AccessClass::Admin, false);
            refuse(
                issue_principal(&other_ctx, &as_action(&other_ctx, own), &authority(NS), b""),
                &format!("a {own} acceptance for an {other} context"),
            );
        }
        // the paired PRESERVE on the same fixture
        assert!(issue_principal(&ctx, &as_action(&ctx, own), &authority(NS), b"").is_ok());
    }
}

/// #1020 review M1, the bucket target (PR-B2 review MED-1), CT-AUZ-68: DeleteBucket, PutBucketPolicy and
/// DeleteBucketPolicy all act on the bucket, so their acceptances have equal target digests. DENY: for each of the
/// three contexts, an acceptance for either of the other two actions is refused. ALLOW on the same fixture: the
/// context's own action issues.
#[test]
fn ct_auz_68_a_bucket_acceptance_issues_only_for_its_own_action() {
    let ops = [
        (op::DELETE_BUCKET, "s3:DeleteBucket"),
        (op::PUT_BUCKET_POLICY, "s3:PutBucketPolicy"),
        (op::DELETE_BUCKET_POLICY, "s3:DeleteBucketPolicy"),
        // S4.6 slice 1: the versioning write acts on the bucket too
        (op::PUT_BUCKET_VERSIONING, "s3:PutBucketVersioning"),
        // S4.6 Object Lock slice 2: the configuration's write and read act on the bucket too
        (
            op::PUT_OBJECT_LOCK_CONFIGURATION,
            "s3:PutBucketObjectLockConfiguration",
        ),
        (
            op::GET_OBJECT_LOCK_CONFIGURATION,
            "s3:GetBucketObjectLockConfiguration",
        ),
        // WP-D2-05 task 2 PR-2: so do the two destination-grant writes, so neither acceptance issues for the other
        (op::CREATE_DESTINATION_GRANT, "nvstx:CreateDestinationGrant"),
        (op::REVOKE_DESTINATION_GRANT, "nvstx:RevokeDestinationGrant"),
        // Slice 1 of SEAM-21: the limits read and write too, so a read acceptance never issues a write token
        (op::GET_BUCKET_LIMITS, "nvstx:GetBucketLimits"),
        (op::PUT_BUCKET_LIMITS, "nvstx:PutBucketLimits"),
    ];
    for (operation, own) in ops {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, true);
        assert_eq!(target_of(&ctx), AuthzTarget::Bucket(tid(3)), "{own}");
        let as_action = |action: &str| {
            AcceptedDecision::for_test(
                guards(),
                ctx.principal().principal,
                ns(NS),
                target_digest(&ns(NS), &AuthzTarget::Bucket(tid(3))),
                action.parse().unwrap(),
            )
        };
        for (_, other) in ops.iter().filter(|(o, _)| *o != operation) {
            assert_eq!(
                issue_delete(&ctx, &as_action(other), b"").map(|_| ()),
                Err(AuthError::CapabilityInvalid),
                "an {other} acceptance for a {own} context"
            );
        }
        // ALLOW: the context's own action, on the same fixture
        assert!(
            issue_delete(&ctx, &as_action(own), b"").is_ok(),
            "the {own} acceptance for its own context"
        );
    }
}

// ---- S4.6 slice 3: kind 15 issuance for WriterLockReconcile (61) and WriterLockBreak (62) ----

const FP_OLD: [u8; 32] = [0xA1; 32];

/// Issues a kind 15 token for `ctx` under an acceptance of `action` (the sealed test constructor stands in for the
/// decision of an evaluator: for a break, a selected evaluator that grants `nvstx:WriterLockBreak` at bucket scope; the
/// owner-only evaluator never does, CT-AUZ-64 in nv-stx-auth's `decision` tests).
fn lock_issue(
    ctx: &RequestContext,
    action: &str,
    token_fp: Option<[u8; 32]>,
    expected: Option<u64>,
) -> Result<IssuedCapability, AuthError> {
    let accepted = AcceptedDecision::for_test(
        guards(),
        ctx.principal().principal,
        *ctx.scope(),
        target_digest(ctx.scope(), &target_of(ctx)),
        action.parse().unwrap(),
    );
    let authority = authority_in(*ctx.scope());
    issue_writer_lock(
        &WriterLockIssue {
            ctx,
            accepted: &accepted,
            authority: &authority,
            token_fp,
            expected_fencing_counter: expected,
            holder: holder(),
            issuer: InstanceRef {
                id: tid(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(99),
        &session_key(),
    )
}

struct LockCurrent;

impl WriterLockCurrencyCheck for LockCurrent {
    fn is_current(&self, _: &CapHeader, _: &WriterLockBodyClaim) -> Result<bool, AuthError> {
        Ok(true)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

/// The holder's steps 1-7 for a lock request on this fixture's bucket and key.
fn lock_at_holder(
    token: &[u8],
    operation: OperationCode,
    token_fp: Option<&[u8; 32]>,
    expected: Option<u64>,
) -> Result<WriterLockBodyClaim, Refusal> {
    let key = session_key();
    verify_writer_lock(
        token,
        &HolderContext {
            key: &key,
            instance: InstanceRef {
                id: tid(40),
                generation: InstanceGeneration::new(3).unwrap(),
            },
            device_context_digest: device(),
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &WriterLockRequestFacts {
            scope: &ns(NS),
            bucket: &tid(3),
            key: KEY,
            operation,
            token_fp,
            expected_fencing_counter: expected,
        },
        &LockCurrent,
        &mut SeenTable::new(16),
    )
    .map(|v| v.body().clone())
}

/// ALLOW: a break granted by a selected evaluator (`nvstx:WriterLockBreak`) issues a token binding no fingerprint and
/// the expected counter, and it verifies at its holder for exactly that counter. DENY: the holder with a stale counter;
/// issuance without a counter, with 0, with a fingerprint, or under an acceptance of another action (a reconcile's).
#[test]
fn ct_auz_68_a_break_token_needs_the_break_grant_and_binds_its_expected_counter() {
    let ctx = Spec::new(op::WRITER_LOCK_BREAK, AccessClass::Write).unresolved();
    let t = lock_issue(&ctx, "nvstx:WriterLockBreak", None, Some(5)).unwrap();
    let body = lock_at_holder(t.token(), op::WRITER_LOCK_BREAK, None, Some(5)).unwrap();
    assert_eq!(body.binding.expected_fencing_counter, Some(5));
    assert_eq!(body.binding.token_fp, None);
    assert_eq!(body.binding.key, KEY);
    assert_eq!(body.principal, ctx.principal().principal);
    assert_eq!(
        lock_at_holder(t.token(), op::WRITER_LOCK_BREAK, None, Some(4))
            .unwrap_err()
            .error,
        AuthError::CapabilityInvalid,
        "a stale expected counter"
    );
    for (action, fp, expected, why) in [
        ("nvstx:WriterLockBreak", None, None, "no counter"),
        ("nvstx:WriterLockBreak", None, Some(0), "counter 0"),
        (
            "nvstx:WriterLockBreak",
            Some(FP_OLD),
            Some(5),
            "a fingerprint",
        ),
        (
            "nvstx:WriterLockReconcile",
            None,
            Some(5),
            "a reconcile acceptance",
        ),
    ] {
        assert_eq!(
            lock_issue(&ctx, action, fp, expected).map(|_| ()),
            Err(AuthError::CapabilityInvalid),
            "{why}"
        );
    }
}

/// ALLOW: an owner's reconcile (`nvstx:WriterLockReconcile`) issues a token binding the old token's fingerprint and no
/// counter, verifying for exactly that token. DENY: issuance without the fingerprint, with a counter, or under an
/// acceptance of another action (a heartbeat's); the holder presenting another token.
#[test]
fn ct_auz_68_a_reconcile_token_binds_the_old_tokens_fingerprint() {
    let ctx = Spec::new(op::WRITER_LOCK_RECONCILE, AccessClass::Write).unresolved();
    let t = lock_issue(&ctx, "nvstx:WriterLockReconcile", Some(FP_OLD), None).unwrap();
    let body = lock_at_holder(t.token(), op::WRITER_LOCK_RECONCILE, Some(&FP_OLD), None).unwrap();
    assert_eq!(body.binding.token_fp, Some(FP_OLD));
    assert_eq!(body.binding.expected_fencing_counter, None);
    assert_eq!(
        lock_at_holder(
            t.token(),
            op::WRITER_LOCK_RECONCILE,
            Some(&[0xB2; 32]),
            None
        )
        .unwrap_err()
        .error,
        AuthError::CapabilityInvalid,
        "another token's fingerprint"
    );
    for (action, fp, expected, why) in [
        ("nvstx:WriterLockReconcile", None, None, "no fingerprint"),
        (
            "nvstx:WriterLockReconcile",
            Some(FP_OLD),
            Some(5),
            "a counter",
        ),
        (
            "nvstx:WriterLockHeartbeat",
            Some(FP_OLD),
            None,
            "a heartbeat acceptance",
        ),
    ] {
        assert_eq!(
            lock_issue(&ctx, action, fp, expected).map(|_| ()),
            Err(AuthError::CapabilityInvalid),
            "{why}"
        );
    }
}

/// WP-D2-05 task 2 PR-2 (pilot ordinals 56 and 57), CT-AUZ-68: the kernel's destination-grant codes are SEAM-07's
/// (`S3OperationId` through the dev-dependency) and nv-stx-metadata's `BucketAdmin` operations. ALLOW: each issues a kind
/// 13 token on the bucket target from a context naming its bucket, with its own acceptance. DENY, on the same fixtures:
/// a context naming no bucket (the namespace target), a request carrying a name, and Write access instead of Admin.
#[test]
fn ct_auz_68_destination_grant_writes_issue_only_on_their_bucket() {
    use nv_stx_metadata::authority::{OP_CREATE_DESTINATION_GRANT, OP_REVOKE_DESTINATION_GRANT};
    assert_eq!(
        op::CREATE_DESTINATION_GRANT.0,
        S3OperationId::CreateDestinationGrant.code()
    );
    assert_eq!(
        op::REVOKE_DESTINATION_GRANT.0,
        S3OperationId::RevokeDestinationGrant.code()
    );
    assert_eq!(
        (op::CREATE_DESTINATION_GRANT, op::REVOKE_DESTINATION_GRANT),
        (OP_CREATE_DESTINATION_GRANT, OP_REVOKE_DESTINATION_GRANT)
    );
    assert_eq!(
        (
            op::CREATE_DESTINATION_GRANT.0,
            op::REVOKE_DESTINATION_GRANT.0
        ),
        (56, 57)
    );
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    for operation in [op::CREATE_DESTINATION_GRANT, op::REVOKE_DESTINATION_GRANT] {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, true);
        assert_eq!(target_of(&ctx), AuthzTarget::Bucket(tid(3)));
        let acc = accepted_for(&ctx, &guards());
        let unbucketed = create_ctx(NS, operation, AccessClass::Admin, false);
        refuse(
            issue_delete(&unbucketed, &accepted_for(&unbucketed, &ns_guards()), b""),
            "a destination-grant context naming no bucket",
        );
        refuse(
            issue_delete(&ctx, &acc, b"new-bucket"),
            "a destination-grant request carrying a name",
        );
        let write = create_ctx(NS, operation, AccessClass::Write, true);
        refuse(
            issue_delete(&write, &accepted_for(&write, &guards()), b""),
            "Write access instead of Admin",
        );
        // the paired PRESERVE on the same fixture
        let t = issue_delete(&ctx, &acc, b"").expect("its own bucket");
        assert!(!t.token().is_empty());
    }
}

/// SEAM-21 slice 1 (pilot ordinals 63 and 64), CT-AUZ-68: the kernel's bucket-limits codes are SEAM-07's and
/// nv-stx-metadata's `BucketAdmin` operations. ALLOW: each issues a kind 13 token on the bucket target from a context
/// naming its bucket, with its own acceptance. DENY, on the same fixtures: a context naming no bucket, a request
/// carrying a name, Read or Write access instead of Admin.
#[test]
fn ct_auz_68_bucket_limits_issue_only_on_their_bucket() {
    use nv_stx_metadata::authority::{OP_GET_BUCKET_LIMITS, OP_PUT_BUCKET_LIMITS};
    assert_eq!(
        op::GET_BUCKET_LIMITS.0,
        S3OperationId::GetBucketLimits.code()
    );
    assert_eq!(
        op::PUT_BUCKET_LIMITS.0,
        S3OperationId::PutBucketLimits.code()
    );
    assert_eq!(
        (op::GET_BUCKET_LIMITS, op::PUT_BUCKET_LIMITS),
        (OP_GET_BUCKET_LIMITS, OP_PUT_BUCKET_LIMITS)
    );
    assert_eq!((op::GET_BUCKET_LIMITS.0, op::PUT_BUCKET_LIMITS.0), (63, 64));
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    for operation in [op::GET_BUCKET_LIMITS, op::PUT_BUCKET_LIMITS] {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, true);
        assert_eq!(target_of(&ctx), AuthzTarget::Bucket(tid(3)));
        let acc = accepted_for(&ctx, &guards());
        let unbucketed = create_ctx(NS, operation, AccessClass::Admin, false);
        refuse(
            issue_delete(&unbucketed, &accepted_for(&unbucketed, &ns_guards()), b""),
            "a limits context naming no bucket",
        );
        refuse(
            issue_delete(&ctx, &acc, b"new-bucket"),
            "a limits request carrying a name",
        );
        for access in [AccessClass::Read, AccessClass::Write] {
            let weaker = create_ctx(NS, operation, access, true);
            refuse(
                issue_delete(&weaker, &accepted_for(&weaker, &guards()), b""),
                "a weaker access class than Admin",
            );
        }
        // the paired PRESERVE on the same fixture
        let t = issue_delete(&ctx, &acc, b"").expect("its own bucket");
        assert!(!t.token().is_empty());
    }
}

/// S4.6 Object Lock slice 2 step 2c, CT-AUZ-68: the kernel's Object Lock configuration codes are SEAM-07's 40 and 41
/// (`S3OperationId` through the dev-dependency) and nv-stx-metadata's `BucketAdmin` operations. ALLOW: each issues a
/// kind 13 token on the bucket target from a context naming its bucket, with its own acceptance. DENY, on the same
/// fixtures: a context naming no bucket, a request carrying a name, and Write access instead of Admin.
#[test]
fn ct_auz_68_object_lock_configuration_issues_only_on_its_bucket() {
    use nv_stx_metadata::authority::{
        OP_GET_OBJECT_LOCK_CONFIGURATION, OP_PUT_OBJECT_LOCK_CONFIGURATION,
    };
    assert_eq!(
        (
            op::PUT_OBJECT_LOCK_CONFIGURATION.0,
            op::GET_OBJECT_LOCK_CONFIGURATION.0
        ),
        (
            S3OperationId::PutObjectLockConfiguration.code(),
            S3OperationId::GetObjectLockConfiguration.code()
        )
    );
    assert_eq!(
        (
            op::PUT_OBJECT_LOCK_CONFIGURATION,
            op::GET_OBJECT_LOCK_CONFIGURATION
        ),
        (
            OP_PUT_OBJECT_LOCK_CONFIGURATION,
            OP_GET_OBJECT_LOCK_CONFIGURATION
        )
    );
    assert_eq!(op::PUT_OBJECT_LOCK_CONFIGURATION.0, 40);
    assert_eq!(op::GET_OBJECT_LOCK_CONFIGURATION.0, 41);
    let refuse = |r: Result<IssuedCapability, AuthError>, why: &str| {
        assert_eq!(r.map(|_| ()), Err(AuthError::CapabilityInvalid), "{why}");
    };
    for operation in [
        op::PUT_OBJECT_LOCK_CONFIGURATION,
        op::GET_OBJECT_LOCK_CONFIGURATION,
    ] {
        let ctx = create_ctx(NS, operation, AccessClass::Admin, true);
        assert_eq!(target_of(&ctx), AuthzTarget::Bucket(tid(3)));
        let acc = accepted_for(&ctx, &guards());
        let unbucketed = create_ctx(NS, operation, AccessClass::Admin, false);
        refuse(
            issue_delete(&unbucketed, &accepted_for(&unbucketed, &ns_guards()), b""),
            "an Object Lock configuration context naming no bucket",
        );
        refuse(
            issue_delete(&ctx, &acc, b"new-bucket"),
            "an Object Lock configuration request carrying a name",
        );
        let write = create_ctx(NS, operation, AccessClass::Write, true);
        refuse(
            issue_delete(&write, &accepted_for(&write, &guards()), b""),
            "Write access instead of Admin",
        );
        let t = issue_delete(&ctx, &acc, b"").expect("its own bucket");
        assert!(!t.token().is_empty());
    }
}

/// S4.6 (SEAM-06 §3.14.2), security-relevant. ALLOW: a DELETE naming `Id(t)` or `null`, with the accepted second
/// decision, issues an `ObjectDelete` of `DELETE | RETENTION_BYPASS` that verifies at the holder for a DELETE request
/// (storage reads the bit from the verified body); a plain DELETE token never holds it. DENY: those ops without the
/// second decision, the bypass bit alone, and a key DELETE (`Current`) even with the decision.
#[test]
fn ct_auz_68_a_version_delete_carries_the_bypass_only_with_the_second_decision() {
    let g = guards();
    let bypass = CapOps::DELETE.with(CapOps::RETENTION_BYPASS);
    let with = |ctx, ops, generation| IssueRequest {
        read_generation: Some(generation),
        ..request(ctx, &g, CapKind::ObjectDelete, ops, range(0, 0), None)
    };
    let at = |token: &[u8], bound: InternalGenerationId| {
        at_holder(
            token,
            &session_key(),
            3,
            &object(NS),
            bound,
            range(0, 0),
            op::DELETE_OBJECT,
            CapOps::DELETE,
        )
    };
    let named = Spec::delete_version().unresolved();
    let null = Spec::delete_null().unresolved();
    for (ctx, bound) in [(&named, generation()), (&null, tid(5))] {
        let b = issue_governance_bypass(
            &with(ctx, bypass, bound),
            &bypass_decision(ctx, &g),
            tid(99),
            &session_key(),
        )
        .unwrap();
        assert_eq!(at(b.token(), bound).unwrap().body().ops, bypass);
        let plain = issued(&with(ctx, CapOps::DELETE, bound));
        assert_eq!(at(plain.token(), bound).unwrap().body().ops, CapOps::DELETE);
        refused(
            &with(ctx, bypass, bound),
            "DELETE | RETENTION_BYPASS without the second decision",
        );
        refused(
            &with(ctx, CapOps::RETENTION_BYPASS, bound),
            "the bypass bit alone",
        );
    }
    let key = Spec::delete().unresolved();
    assert_eq!(
        issue_governance_bypass(
            &with(&key, bypass, generation()),
            &bypass_decision(&key, &g),
            tid(99),
            &session_key(),
        )
        .unwrap_err(),
        AuthError::CapabilityInvalid,
        "a key DELETE never carries the bypass"
    );
}
