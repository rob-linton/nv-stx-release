//! S3.9 slice 5b B2: the requested job's source-context mint. ALLOW: a matching mint, read-only, at exactly the pinned
//! version, under the POST's principal and credential. DENY, one per B2 condition and ruling, each its own refusal:
//! the event trimmed, the job row missing, ended or naming another event, a node or extension principal, a grant of
//! another ID or bucket, a suspended tenant, a namespace not live, a moved epoch, a moved policy generation, a disabled
//! principal or one homed elsewhere, the session gone (absent, revoked, another principal's: a forged binding), the
//! session's or the principal's generation moved (EQUAL, never newer), the grant gone or the bucket gone; and an
//! instance not admitted now is unavailable, never refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    ObjectTarget, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, DestinationGrantId,
    EndpointId, InternalGenerationId, JobId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId,
    RequestId, SecurityDomainId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalHome, PrincipalKind};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::{PublicVersionSelector, VersionToken};

use super::super::{LiveAuthority, LiveNamespace, LocalService, op};
use super::*;

const BUCKET: u8 = 20;
const PSG: u64 = 7;

fn tenant(t: u8) -> TenantId {
    TenantId::from_bytes([t; 16]).unwrap()
}
fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tenant(1),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}
fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}
fn requester() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn grant_id(g: u8) -> DestinationGrantId {
    DestinationGrantId::from_bytes([g; 16]).unwrap()
}
fn generation() -> InternalGenerationId {
    InternalGenerationId::from_bytes([0x61; 16]).unwrap()
}
fn credential() -> CredentialRef {
    CredentialRef {
        id: CredentialId::from_bytes([0x5E; 16]).unwrap(),
        generation: CredentialGeneration::new(1).unwrap(),
    }
}
fn bucket_ctx(b: u8) -> BucketContext {
    BucketContext {
        bucket: bucket(b),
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

#[derive(Clone, Default)]
struct Live {
    admissions: HashMap<ServiceInstanceRef, AdmissionRef>,
    namespaces: HashMap<NamespaceScope, LiveNamespace>,
    buckets: HashMap<(NamespaceScope, BucketId), BucketContext>,
}

impl LiveAuthority for Live {
    fn admission(&self, s: &ServiceInstanceRef) -> Option<AdmissionRef> {
        self.admissions.get(s).copied()
    }
    fn namespace(&self, s: &NamespaceScope) -> Option<LiveNamespace> {
        self.namespaces.get(s).copied()
    }
    fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
        None
    }
    fn bucket(&self, s: &NamespaceScope, b: BucketId) -> Option<BucketContext> {
        self.buckets.get(&(*s, b)).cloned()
    }
}

fn live_ns() -> LiveNamespace {
    LiveNamespace {
        profile: NamespaceProfileRef {
            profile_id: NamespaceProfileId::from_bytes([9; 16]).unwrap(),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
    }
}

fn live() -> Live {
    let mut l = Live::default();
    let local = local();
    l.admissions.insert(local.issuer, local.admission);
    l.namespaces.insert(ns(), live_ns());
    l.buckets.insert((ns(), bucket(BUCKET)), bucket_ctx(BUCKET));
    l
}

/// A matching request: every row as the POST recorded it.
fn facts() -> RequestedJobFacts {
    RequestedJobFacts {
        scope: ns(),
        job: JobId::from_bytes([0x77; 16]).unwrap(),
        event_present: true,
        source: RequestedSource {
            bucket: bucket(BUCKET),
            key: ObjectKey::from_wire_bytes(b"src/a.bin").unwrap(),
            generation: generation(),
            null_version: false,
        },
        binding: RequestedBinding {
            principal: requester(),
            policy_generation: 4,
            namespace_epoch: 2,
            credential: credential(),
            principal_state_generation: PSG,
            grant: grant_id(0x44),
        },
        job_row: Some(RequestedJobRow {
            names_event: true,
            open: true,
        }),
        tenant_active: Some(true),
        principal: Some(RequestedPrincipalRow {
            kind: PrincipalKind::LocalUser,
            home: Some(tenant(1)),
            active: true,
            state_generation: PSG,
        }),
        session: Some(RequestedSessionRow {
            principal: requester(),
            active: true,
            principal_state_generation: PSG,
        }),
        grant: Some(RequestedGrantRow {
            grant: grant_id(0x44),
            bucket: bucket(BUCKET),
            covers: true,
        }),
    }
}

fn mint_with(l: &Live, f: RequestedJobFacts) -> Result<Arc<RequestContext>, JobMintError> {
    mint_requested_job_source_context(
        l,
        &local(),
        f,
        ClusterId::from_bytes([0xC1; 16]).unwrap(),
        RequestId::from_bytes([0x33; 16]).unwrap(),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn denied(l: &Live, f: RequestedJobFacts, want: JobMintRefusal, what: &str) {
    assert_eq!(
        mint_with(l, f).err(),
        Some(JobMintError::Refused(want)),
        "{what}"
    );
}

/// The refusal codes are SEAM-18's `ExtJobMintRefusal` values (independent oracle: the proto's numbers as literals).
#[test]
fn s39b2_refusal_codes_are_the_audit_enums() {
    use JobMintRefusal as R;
    let want = [
        (R::PrincipalInactive, 1),
        (R::ScopeSuspended, 2),
        (R::PolicyChanged, 3),
        (R::EventTrimmed, 4),
        (R::BindingMismatch, 5),
        (R::CapabilityGone, 6),
        (R::CredentialGone, 7),
        (R::CredentialChanged, 8),
    ];
    for (r, code) in want {
        assert_eq!(r.code(), code, "{r:?}");
    }
}

/// ALLOW: a matching mint is read-only, at exactly the pinned version, under the POST's principal and credential and
/// the cluster's authority, with the live view's (equal) generations.
#[test]
fn s39b2_allow_a_matching_mint_is_read_only_at_the_pinned_version() {
    let ctx = mint_with(&live(), facts()).unwrap();
    assert_eq!(*ctx.scope(), ns());
    assert_eq!(ctx.operation(), op::GET_OBJECT);
    assert_eq!(ctx.access(), AccessClass::Read);
    assert_eq!(ctx.bucket().map(|b| b.bucket), Some(bucket(BUCKET)));
    let p = ctx.principal();
    assert_eq!(p.principal, requester());
    assert_eq!(p.kind, PrincipalKind::LocalUser);
    assert_eq!(p.home, PrincipalHome::Tenant(tenant(1)));
    assert_eq!(p.credential, credential());
    assert_eq!(
        p.authority,
        AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap())
    );
    assert_eq!(ctx.policy_generation(), PolicyGeneration::new(4).unwrap());
    assert_eq!(
        ctx.fencing().namespace_epoch,
        NamespaceEpoch::new(2).unwrap()
    );
    assert!(ctx.fencing().writer.is_none());
    assert!(ctx.endpoint().is_none());
    match ctx.object() {
        Some(ObjectTarget::Unresolved { key, selector }) => {
            assert_eq!(key.as_bytes(), b"src/a.bin");
            assert_eq!(
                *selector,
                PublicVersionSelector::Id(VersionToken::of(generation()))
            );
        }
        other => panic!("not the pinned version: {other:?}"),
    }
    // the null version is named as null, never the latest
    let mut null = facts();
    null.source.null_version = true;
    let ctx = mint_with(&live(), null).unwrap();
    assert!(matches!(
        ctx.object(),
        Some(ObjectTarget::Unresolved {
            selector: PublicVersionSelector::Null,
            ..
        })
    ));
}

/// DENY, nothing minted: the event, the job row and the binding (nv-stx7's conditions 3 and 5, nv-stx5's ruling (2)).
#[test]
fn s39b2_deny_trimmed_event_row_mismatch_and_foreign_grant() {
    use JobMintRefusal as R;
    let l = live();
    let mut f = facts();
    f.event_present = false;
    denied(&l, f, R::EventTrimmed, "the event trimmed");
    let mut f = facts();
    f.job_row = None;
    denied(&l, f, R::BindingMismatch, "no job row");
    for row in [
        RequestedJobRow {
            names_event: false,
            open: true,
        },
        RequestedJobRow {
            names_event: true,
            open: false,
        },
    ] {
        let mut f = facts();
        f.job_row = Some(row);
        denied(&l, f, R::BindingMismatch, &format!("job row {row:?}"));
    }
    for kind in [
        PrincipalKind::NodeMaintenance,
        PrincipalKind::ServiceIdentity,
        PrincipalKind::ExtensionJob,
    ] {
        let mut f = facts();
        f.principal = f.principal.map(|p| RequestedPrincipalRow { kind, ..p });
        denied(&l, f, R::BindingMismatch, &format!("{kind:?}"));
    }
    // a grant row of another ID, or for another bucket (another namespace's source)
    let mut f = facts();
    f.grant = f.grant.map(|g| RequestedGrantRow {
        grant: grant_id(0x45),
        ..g
    });
    denied(&l, f, R::BindingMismatch, "another grant");
    let mut f = facts();
    f.grant = f.grant.map(|g| RequestedGrantRow {
        bucket: bucket(21),
        ..g
    });
    denied(&l, f, R::BindingMismatch, "a grant for another bucket");
}

/// DENY: the scope (tenant suspended, namespace not live), the epoch moved, the policy generation moved (B2).
#[test]
fn s39b2_deny_suspended_scope_moved_epoch_and_moved_policy_generation() {
    use JobMintRefusal as R;
    let l = live();
    for t in [None, Some(false)] {
        let mut f = facts();
        f.tenant_active = t;
        denied(&l, f, R::ScopeSuspended, &format!("tenant {t:?}"));
    }
    let mut gone = live();
    gone.namespaces.clear();
    denied(&gone, facts(), R::ScopeSuspended, "the namespace not live");
    let mut f = facts();
    f.scope = NamespaceScope {
        tenant: tenant(1),
        namespace: NamespaceId::from_bytes([3; 16]).unwrap(),
    };
    denied(&l, f, R::ScopeSuspended, "another namespace's event");
    let mut f = facts();
    f.binding.namespace_epoch = 1;
    denied(&l, f, R::PolicyChanged, "the epoch moved");
    let mut f = facts();
    f.binding.policy_generation = 3;
    denied(&l, f, R::PolicyChanged, "the policy generation moved");
    // equal, never newer: a recorded generation above the live one is refused too
    let mut f = facts();
    f.binding.policy_generation = 5;
    denied(
        &l,
        f,
        R::PolicyChanged,
        "a newer recorded policy generation",
    );
}

/// DENY: the principal disabled or homed elsewhere; the credential gone (revoked, absent, another principal's: a forged
/// binding naming another principal's session); the credential changed (the session's or the principal's generation
/// moved, either way).
#[test]
fn s39b2_deny_principal_disabled_credential_gone_and_credential_changed() {
    use JobMintRefusal as R;
    let l = live();
    let mut f = facts();
    f.principal = None;
    denied(&l, f, R::PrincipalInactive, "no principal row");
    let mut f = facts();
    f.principal = f
        .principal
        .map(|p| RequestedPrincipalRow { active: false, ..p });
    denied(&l, f, R::PrincipalInactive, "the principal disabled");
    for home in [None, Some(tenant(2))] {
        let mut f = facts();
        f.principal = f.principal.map(|p| RequestedPrincipalRow { home, ..p });
        denied(&l, f, R::PrincipalInactive, &format!("homed {home:?}"));
    }
    let mut f = facts();
    f.session = None;
    denied(&l, f, R::CredentialGone, "the session deleted");
    let mut f = facts();
    f.session = f
        .session
        .map(|s| RequestedSessionRow { active: false, ..s });
    denied(&l, f, R::CredentialGone, "the session revoked");
    let mut f = facts();
    f.session = f.session.map(|s| RequestedSessionRow {
        principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        ..s
    });
    denied(&l, f, R::CredentialGone, "another principal's session");
    for (session_gen, principal_gen) in [
        (PSG + 1, PSG + 1),
        (PSG, PSG + 1),
        (PSG + 1, PSG),
        (PSG - 1, PSG),
    ] {
        let mut f = facts();
        f.session = f.session.map(|s| RequestedSessionRow {
            principal_state_generation: session_gen,
            ..s
        });
        f.principal = f.principal.map(|p| RequestedPrincipalRow {
            state_generation: principal_gen,
            ..p
        });
        denied(
            &l,
            f,
            R::CredentialChanged,
            &format!("session {session_gen}, principal {principal_gen}"),
        );
    }
}

/// DENY: the grant gone or no longer covering; the source's bucket gone. And an instance not admitted now is
/// unavailable (nothing refused, nothing minted).
#[test]
fn s39b2_deny_grant_gone_bucket_gone_and_not_admitted_is_unavailable() {
    use JobMintRefusal as R;
    let l = live();
    let mut f = facts();
    f.grant = None;
    denied(&l, f, R::CapabilityGone, "the grant gone");
    let mut f = facts();
    f.grant = f.grant.map(|g| RequestedGrantRow { covers: false, ..g });
    denied(&l, f, R::CapabilityGone, "the grant no longer covering");
    let mut no_bucket = live();
    no_bucket.buckets.clear();
    denied(&no_bucket, facts(), R::CapabilityGone, "the bucket gone");
    let mut unadmitted = live();
    unadmitted.admissions.clear();
    assert_eq!(
        mint_with(&unadmitted, facts()).err(),
        Some(JobMintError::Unavailable(DomainError::ScopeMismatch))
    );
}
