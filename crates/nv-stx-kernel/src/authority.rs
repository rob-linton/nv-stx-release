//! `kernel::authority` (SEAM-01 §3.5): minting the trusted `RequestContext` (SEAM-02 §3.13; WP-D0-13 task 1).
//!
//! A context is derived only from an [`AuthenticatedNamespaceAuthority`], never from request parts: the request can only
//! name what the authority already covers, so a request naming another namespace is refused (INV-DM-09). The
//! authority value has no public constructor. The credential-binding path builds it after SigV4 or session
//! verification (SEAM-14, CP-021). Until that path exists, only tests can build one: this crate's own, and the tests of
//! nv-stx-storage and nv-stx-object-io through the sealed `test-doubles` feature (SEAM-01 §3.5 `[mint.dev-only]`), which
//! `check-layers` admits only on their `[dev-dependencies]` and `xtask dist` refuses in every artifact. So no product
//! build can fabricate an authority.
//!
//! `RequestContext::mint` itself is reachable from any crate that links the kernel (Cargo feature unification), so
//! `cargo xtask check-layers` refuses a call to it, or to the other kernel-only constructors, in every other package
//! (SEAM-02 INV-DM-32, CT-DM-12). This function is the only path.

use std::sync::Arc;

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, EndpointBinding, FencingRef, ObjectTarget,
    OperationCode, RequestContext, RequestContextParts, StorageFormatVersion,
};
use nv_stx_types::generation::{
    NamespaceEpoch, PlacementGeneration, PolicyGeneration, WriterFenceRef,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::RequestId;
use nv_stx_types::principal::{AuthorityScope, PrincipalContext};
use nv_stx_types::profile::NamespaceProfileRef;
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::ServiceInstanceRef;

/// What authentication and the credential binding established for one request: the namespace the credential and the
/// endpoint both belong to, the principal, and the namespace's current profile, policy generation and epoch.
#[derive(Clone, Debug)]
pub struct AuthenticatedNamespaceAuthority {
    scope: NamespaceScope,
    endpoint: Option<EndpointBinding>,
    principal: PrincipalContext,
    profile: NamespaceProfileRef,
    policy_generation: PolicyGeneration,
    storage_format: StorageFormatVersion,
    namespace_epoch: NamespaceEpoch,
}

impl AuthenticatedNamespaceAuthority {
    /// The authenticated namespace.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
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
    let ctx = RequestContext::mint(RequestContextParts {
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
    })?;
    Ok(Arc::new(ctx))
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
        use nv_stx_types::handle::LogicalLength;
        use nv_stx_types::id::{BucketId, InternalGenerationId, ManifestId};
        use nv_stx_types::scope::BucketScope;
        use nv_stx_types::version::{
            ObjectIdentity, ObjectVersionIdentity, PublicVersionId, ResolvedVersion, VersionKind,
            VersionSeq,
        };
        let id = ObjectVersionIdentity::new(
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
            id,
            VersionSeq::new(1).unwrap(),
            PublicVersionId::Null,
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
            .with_resolved(resolved(2, 20, b"photos/a.jpg"))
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
                ctx().with_resolved(resolved(n, b, k)).unwrap_err(),
                DomainError::ScopeMismatch,
                "{n} {b}"
            );
        }
        assert_eq!(
            good.with_resolved(resolved(2, 20, b"photos/a.jpg"))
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
        assert_eq!(s.principal(), ctx.principal());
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
        ] {
            let e = MetadataScope::from_verified(&ctx, purpose).unwrap_err();
            assert_eq!(
                e.code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION,
                "{purpose:?}"
            );
        }
    }
}
