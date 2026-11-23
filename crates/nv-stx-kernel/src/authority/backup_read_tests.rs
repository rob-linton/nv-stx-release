//! S4.18 B3a: the backup read mint and the owner-read acceptance (nv-stx conditions 1, 6, (a), (b); nv-stx7 R1, R2,
//! R4, R5, R7). Each DENY names the ruling it holds.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use nv_stx_auth::decision::{
    AuthzDecision, AuthzTarget, DecisionBinding, DecisionEffect, DenyReason, EvaluatorIdentity,
    target_digest,
};
use nv_stx_errors::Deadline;
use nv_stx_types::ActionId;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, BucketId, ClusterId, CredentialId, EndpointId,
    NamespaceId, NamespaceProfileId, NodeId, PrincipalId, RepositoryId, RequestId,
    SecurityDomainId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;

use super::super::{
    AcceptRefusal, AcceptedDecision, LiveAuthority, LiveNamespace, LocalService,
    accept_owner_read_decision, op,
};
use super::*;

const PREFIX: &str = "site-a";
const BUCKET: u8 = 20;
const OWNER: u8 = 6;

fn tenant(t: u8) -> TenantId {
    TenantId::from_bytes([t; 16]).unwrap()
}

fn ns_of(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tenant(t),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn ns() -> NamespaceScope {
    ns_of(1, 2)
}

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn repo(r: u8) -> RepositoryId {
    RepositoryId::from_bytes([r; 16]).unwrap()
}

fn gen1() -> PolicyGeneration {
    PolicyGeneration::new(4).unwrap()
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
        policy_generation: gen1(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(1).unwrap(),
    }
}

/// This storage instance admitted; namespace (1, 2) active with bucket 20; namespace (1, 3) with bucket 21.
fn live() -> Live {
    let mut l = Live::default();
    l.admissions.insert(local().issuer, local().admission);
    l.namespaces.insert(ns(), live_ns());
    l.namespaces.insert(ns_of(1, 3), live_ns());
    l.buckets.insert((ns(), bucket(BUCKET)), bucket_ctx(BUCKET));
    l.buckets.insert((ns_of(1, 3), bucket(21)), bucket_ctx(21));
    l
}

/// The verified dispatch owner: a local user of tenant 1 under cluster authority (its credential is the session).
fn owner() -> PrincipalContext {
    PrincipalContext {
        principal: PrincipalId::from_bytes([OWNER; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant(1)),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    }
}

fn root() -> String {
    backup_repository_root(PREFIX, repo(0xB2))
}

fn key(rel: &str) -> ObjectKey {
    ObjectKey::from_wire_bytes(format!("{}{rel}", root()).as_bytes()).unwrap()
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

/// The R4 guard pairs of the owner's read of bucket `b`, as the snapshot read them.
fn r4_pairs(b: u8) -> Vec<(PolicyGuardKey, NonZeroU64)> {
    vec![
        (PolicyGuardKey::NsPolicy { stripe: 3 }, nz(4)),
        (
            PolicyGuardKey::PrincipalMirror {
                principal: owner().principal,
            },
            nz(2),
        ),
        (PolicyGuardKey::TenantMirror, nz(5)),
        (PolicyGuardKey::BucketPolicy { bucket: bucket(b) }, nz(7)),
    ]
}

fn accepted_for(
    scope: NamespaceScope,
    principal: PrincipalId,
    b: u8,
    k: &ObjectKey,
    action: &str,
    pairs: Vec<(PolicyGuardKey, NonZeroU64)>,
) -> AcceptedDecision {
    AcceptedDecision::for_test(
        PolicyGuardSet::new(pairs).unwrap(),
        principal,
        scope,
        target_digest(&scope, &AuthzTarget::Object(bucket(b), k.clone())),
        action.parse().unwrap(),
    )
    .with_policy_generation(gen1())
}

fn accepted(k: &ObjectKey) -> AcceptedDecision {
    accepted_for(
        ns(),
        owner().principal,
        BUCKET,
        k,
        "s3:GetObject",
        r4_pairs(BUCKET),
    )
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_millis(1234))
}

fn target(scope: NamespaceScope, b: u8, k: ObjectKey) -> BackupReadTarget<'static> {
    BackupReadTarget {
        scope,
        bucket: bucket(b),
        key: k,
        selector: PublicVersionSelector::Current,
        prefix: PREFIX,
        repository: repo(0xB2),
    }
}

fn mint(
    l: &Live,
    local: &LocalService,
    t: BackupReadTarget<'_>,
    p: PrincipalContext,
    a: &AcceptedDecision,
) -> Result<std::sync::Arc<nv_stx_types::context::RequestContext>, DomainError> {
    mint_backup_read_context(
        l,
        local,
        t,
        p,
        a,
        RequestId::from_bytes([60; 16]).unwrap(),
        deadline(),
    )
}

/// ALLOW (nv-stx 6, R7): the owner's read of its own namespace's bucket, under the repository root: a GetObject Read
/// context whose authority values are the live view's, with this storage instance as issuer, the current version,
/// and no endpoint, writer fence, placement pin or range.
#[test]
fn s418_b3a_allow_the_owner_reads_its_own_repository_object() {
    let k = key("ckpt/0000000000000001.mf");
    let ctx = mint(
        &live(),
        &local(),
        target(ns(), BUCKET, k.clone()),
        owner(),
        &accepted(&k),
    )
    .unwrap();
    assert_eq!(*ctx.scope(), ns());
    assert_eq!(*ctx.principal(), owner());
    assert_eq!(ctx.operation(), op::GET_OBJECT);
    assert_eq!(ctx.access(), AccessClass::Read);
    assert_eq!(ctx.bucket(), Some(&bucket_ctx(BUCKET)));
    assert_eq!(ctx.policy_generation(), gen1());
    assert_eq!(ctx.issuer(), local().issuer);
    assert!(ctx.endpoint().is_none());
    assert!(ctx.fencing().writer.is_none());
    assert!(ctx.fencing().placement.is_none());
    assert!(ctx.authorized_range().is_none());
}

/// DENY (nv-stx 1/6, INV-DM-18, concealed): another namespace's bucket (named from this namespace, and its own
/// namespace's decision), the same namespace ID under another tenant, an unknown namespace.
#[test]
fn s418_b3a_deny_another_namespaces_bucket_is_concealed() {
    let k = key("repository");
    let l = live();
    // bucket 21 is namespace (1, 3)'s: from (1, 2) the live view answers nothing
    let a = accepted_for(
        ns(),
        owner().principal,
        21,
        &k,
        "s3:GetObject",
        r4_pairs(21),
    );
    assert_eq!(
        mint(&l, &local(), target(ns(), 21, k.clone()), owner(), &a).unwrap_err(),
        DomainError::ScopeMismatch
    );
    // the same namespace ID under tenant 9, with a principal homed there
    let other = ns_of(9, 2);
    let mut p = owner();
    p.home = PrincipalHome::Tenant(tenant(9));
    let a = accepted_for(
        other,
        p.principal,
        BUCKET,
        &k,
        "s3:GetObject",
        r4_pairs(BUCKET),
    );
    assert_eq!(
        mint(&l, &local(), target(other, BUCKET, k.clone()), p, &a).unwrap_err(),
        DomainError::ScopeMismatch
    );
    let unknown = ns_of(1, 4);
    let a = accepted_for(
        unknown,
        owner().principal,
        BUCKET,
        &k,
        "s3:GetObject",
        r4_pairs(BUCKET),
    );
    assert_eq!(
        mint(&l, &local(), target(unknown, BUCKET, k), owner(), &a).unwrap_err(),
        DomainError::ScopeMismatch
    );
}

/// DENY (nv-stx 1/6, INV-AUZ-13, INV-DM-30; R1, R7 "node/cp-005 principal no mint"): a node-authority principal; a
/// node-maintenance, provider service identity (cp-005 itself) or extension-job principal; a principal homed in
/// another tenant; a system principal.
#[test]
fn s418_b3a_deny_principals_other_than_the_verified_owner() {
    let k = key("repository");
    let a = accepted(&k);
    let mut node = owner();
    node.authority = AuthorityScope::Node(NodeId::from_bytes([8; 16]).unwrap());
    let kinds = [
        PrincipalKind::NodeMaintenance,
        PrincipalKind::ServiceIdentity,
        PrincipalKind::ExtensionJob,
    ];
    let mut cases = vec![("node authority", node)];
    for kind in kinds {
        let mut p = owner();
        p.kind = kind;
        cases.push(("non-owner kind", p));
    }
    let mut foreign = owner();
    foreign.home = PrincipalHome::Tenant(tenant(9));
    cases.push(("other tenant's home", foreign));
    let mut system = owner();
    system.home = PrincipalHome::System;
    cases.push(("system principal", system));
    for (why, p) in cases {
        assert_eq!(
            mint(&live(), &local(), target(ns(), BUCKET, k.clone()), p, &a).unwrap_err(),
            DomainError::ScopeMismatch,
            "{why}"
        );
    }
}

/// DENY (nv-stx 1/6 "stale admission"): this storage instance not admitted now (absent: concealed; another
/// generation: stale); an lb instance as issuer.
#[test]
fn s418_b3a_deny_an_issuer_not_admitted_now() {
    let k = key("repository");
    let a = accepted(&k);
    let mut absent = live();
    absent.admissions.clear();
    assert_eq!(
        mint(
            &absent,
            &local(),
            target(ns(), BUCKET, k.clone()),
            owner(),
            &a
        )
        .unwrap_err(),
        DomainError::ScopeMismatch
    );
    let mut stale = live();
    let mut newer = local().admission;
    newer.generation = AdmissionGeneration::new(2).unwrap();
    stale.admissions.insert(local().issuer, newer);
    assert_eq!(
        mint(
            &stale,
            &local(),
            target(ns(), BUCKET, k.clone()),
            owner(),
            &a
        )
        .unwrap_err(),
        DomainError::StaleGeneration
    );
    let mut lb = local();
    lb.issuer.role = ServiceRole::Lb;
    lb.admission.service = lb.issuer;
    let mut l = live();
    l.admissions.insert(lb.issuer, lb.admission);
    assert_eq!(
        mint(&l, &lb, target(ns(), BUCKET, k), owner(), &a).unwrap_err(),
        DomainError::ScopeMismatch
    );
}

/// DENY (nv-stx (a), one each): an accepted decision for another principal, another namespace, another bucket,
/// another key, or another operation than GetObject; all the concealed `ScopeMismatch`.
#[test]
fn s418_b3a_deny_a_decision_accepted_for_another_read() {
    let k = key("repository");
    let other_key = key("ckpt/0000000000000001.mf");
    let other_principal = PrincipalId::from_bytes([0x66; 16]).unwrap();
    let cases = [
        (
            "principal",
            accepted_for(
                ns(),
                other_principal,
                BUCKET,
                &k,
                "s3:GetObject",
                r4_pairs(BUCKET),
            ),
        ),
        (
            "namespace",
            accepted_for(
                ns_of(1, 3),
                owner().principal,
                BUCKET,
                &k,
                "s3:GetObject",
                r4_pairs(BUCKET),
            ),
        ),
        (
            "bucket",
            accepted_for(
                ns(),
                owner().principal,
                21,
                &k,
                "s3:GetObject",
                r4_pairs(BUCKET),
            ),
        ),
        (
            "key",
            accepted_for(
                ns(),
                owner().principal,
                BUCKET,
                &other_key,
                "s3:GetObject",
                r4_pairs(BUCKET),
            ),
        ),
        (
            "operation",
            accepted_for(
                ns(),
                owner().principal,
                BUCKET,
                &k,
                "s3:PutObject",
                r4_pairs(BUCKET),
            ),
        ),
    ];
    for (why, a) in cases {
        assert_eq!(
            mint(
                &live(),
                &local(),
                target(ns(), BUCKET, k.clone()),
                owner(),
                &a
            )
            .unwrap_err(),
            DomainError::ScopeMismatch,
            "{why}"
        );
    }
}

/// DENY (R4, R7 "PrincipalMirror/BucketPolicy bump"): a decision accepted at another policy generation than the
/// live one is stale (rendered `AUZ_POLICY_CHANGED`); a decision whose guard set lacks an R4 pair is refused.
#[test]
fn s418_b3a_deny_a_stale_or_unguarded_decision() {
    let k = key("repository");
    let bumped = AcceptedDecision::for_test(
        PolicyGuardSet::new(r4_pairs(BUCKET)).unwrap(),
        owner().principal,
        ns(),
        target_digest(&ns(), &AuthzTarget::Object(bucket(BUCKET), k.clone())),
        "s3:GetObject".parse().unwrap(),
    )
    .with_policy_generation(PolicyGeneration::new(5).unwrap());
    assert_eq!(
        mint(
            &live(),
            &local(),
            target(ns(), BUCKET, k.clone()),
            owner(),
            &bumped
        )
        .unwrap_err(),
        DomainError::StaleGeneration
    );
    for drop in 0..4 {
        let mut pairs = r4_pairs(BUCKET);
        pairs.remove(drop);
        let a = accepted_for(ns(), owner().principal, BUCKET, &k, "s3:GetObject", pairs);
        assert_eq!(
            mint(
                &live(),
                &local(),
                target(ns(), BUCKET, k.clone()),
                owner(),
                &a
            )
            .unwrap_err(),
            DomainError::ScopeMismatch,
            "R4 pair {drop} missing"
        );
    }
}

/// DENY (nv-stx (b), R5 "key outside prefix refused at mint", R7): byte-exact on the ObjectKey: another repository,
/// the root itself, a prefix look-alike, a case change, `./` and `//` forms, a percent-encoded `/`; a `Null` selector.
/// ALLOW: a `..` segment after the root is a key under it, compared as bytes, never decoded.
#[test]
fn s418_b3a_deny_keys_outside_the_repository_root() {
    let other_repo = backup_repository_root(PREFIX, repo(0xB3));
    let r = repo(0xB2);
    let outside = [
        format!("{other_repo}repository"),
        root(),
        format!("site-a2/nvstx-bak/v1/{r}/repository"),
        format!("Site-a/nvstx-bak/v1/{r}/repository"),
        format!("site-a/./nvstx-bak/v1/{r}/repository"),
        format!("site-a//nvstx-bak/v1/{r}/repository"),
        format!("site-a%2Fnvstx-bak/v1/{r}/repository"),
        format!("nvstx-bak/v1/{r}/repository"),
    ];
    for raw in outside {
        let k = ObjectKey::from_wire_bytes(raw.as_bytes()).unwrap();
        let a = accepted(&k);
        assert_eq!(
            mint(&live(), &local(), target(ns(), BUCKET, k), owner(), &a).unwrap_err(),
            DomainError::ScopeMismatch,
            "{raw}"
        );
    }
    let dotdot = key("../x");
    assert!(
        mint(
            &live(),
            &local(),
            target(ns(), BUCKET, dotdot.clone()),
            owner(),
            &accepted(&dotdot)
        )
        .is_ok()
    );
    let k = key("repository");
    let mut t = target(ns(), BUCKET, k.clone());
    t.selector = PublicVersionSelector::Null;
    assert_eq!(
        mint(&live(), &local(), t, owner(), &accepted(&k)).unwrap_err(),
        DomainError::ScopeMismatch
    );
}

/// An evaluator's decision for the owner's read of `k`, binding `pairs`.
fn decision(
    effect: DecisionEffect,
    principal: PrincipalId,
    generation: PolicyGeneration,
    k: &ObjectKey,
    pairs: Vec<(PolicyGuardKey, NonZeroU64)>,
) -> AuthzDecision {
    AuthzDecision {
        effect,
        binding: DecisionBinding {
            evaluator: EvaluatorIdentity {
                name: "core.owner-only".into(),
                generation: 1,
            },
            principal,
            action: "s3:GetObject".parse().unwrap(),
            target_digest: target_digest(&ns(), &AuthzTarget::Object(bucket(BUCKET), k.clone())),
            policy_generation: generation,
            guards: PolicyGuardSet::new(pairs).unwrap(),
        },
    }
}

fn accept_owner(
    snapshot: Vec<(PolicyGuardKey, NonZeroU64)>,
    d: &AuthzDecision,
    k: &ObjectKey,
) -> Result<AcceptedDecision, AcceptRefusal> {
    let action: ActionId = "s3:GetObject".parse().unwrap();
    accept_owner_read_decision(
        &owner(),
        &ns(),
        gen1(),
        &PolicyGuardSet::new(snapshot).unwrap(),
        &AuthzTarget::Object(bucket(BUCKET), k.clone()),
        &action,
        d,
    )
}

/// ALLOW (R4): an allow that bound the NsPolicy pair is accepted with the full R4 set bound at the snapshot's
/// generations, at the live policy generation; the mint then takes it.
#[test]
fn s418_b3a_allow_the_owner_decision_binds_the_r4_set() {
    let k = key("ckpt/0000000000000001.seal");
    let bound = vec![r4_pairs(BUCKET)[0].clone()];
    let d = decision(DecisionEffect::Allow, owner().principal, gen1(), &k, bound);
    let a = accept_owner(r4_pairs(BUCKET), &d, &k).unwrap();
    assert_eq!(a.guards(), &PolicyGuardSet::new(r4_pairs(BUCKET)).unwrap());
    assert_eq!(a.policy_generation(), Some(gen1()));
    assert!(mint(&live(), &local(), target(ns(), BUCKET, k), owner(), &a).is_ok());
}

/// DENY (R2, R4, R7): a bucket-policy deny stays a deny; a decision for another principal or at another policy
/// generation; one binding a credential (the session is never `Credential(c)`) or a pair the snapshot did not read;
/// a snapshot lacking an R4 pair or holding two NsPolicy pairs.
#[test]
fn s418_b3a_deny_owner_decisions_the_kernel_does_not_accept() {
    let k = key("repository");
    let ns0 = vec![r4_pairs(BUCKET)[0].clone()];
    let deny = decision(
        DecisionEffect::Deny(DenyReason::NotOwner),
        owner().principal,
        gen1(),
        &k,
        ns0.clone(),
    );
    assert!(matches!(
        accept_owner(r4_pairs(BUCKET), &deny, &k).unwrap_err(),
        AcceptRefusal::NotAllowed(_)
    ));
    let other = decision(
        DecisionEffect::Allow,
        PrincipalId::from_bytes([0x66; 16]).unwrap(),
        gen1(),
        &k,
        ns0.clone(),
    );
    assert_eq!(
        accept_owner(r4_pairs(BUCKET), &other, &k).unwrap_err(),
        AcceptRefusal::PrincipalMismatch
    );
    let old = decision(
        DecisionEffect::Allow,
        owner().principal,
        PolicyGeneration::new(3).unwrap(),
        &k,
        ns0.clone(),
    );
    assert_eq!(
        accept_owner(r4_pairs(BUCKET), &old, &k).unwrap_err(),
        AcceptRefusal::PolicyGenerationMismatch
    );
    let cred = (
        PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes([7; 16]).unwrap(),
        },
        nz(1),
    );
    let mut with_cred = r4_pairs(BUCKET);
    with_cred.push(cred.clone());
    let binds_cred = decision(
        DecisionEffect::Allow,
        owner().principal,
        gen1(),
        &k,
        vec![cred],
    );
    assert_eq!(
        accept_owner(with_cred, &binds_cred, &k).unwrap_err(),
        AcceptRefusal::GuardNotRead
    );
    let invented = decision(
        DecisionEffect::Allow,
        owner().principal,
        gen1(),
        &k,
        vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, nz(9))],
    );
    assert_eq!(
        accept_owner(r4_pairs(BUCKET), &invented, &k).unwrap_err(),
        AcceptRefusal::GuardNotRead
    );
    let ok = decision(DecisionEffect::Allow, owner().principal, gen1(), &k, ns0);
    for drop in 1..4 {
        let mut snap = r4_pairs(BUCKET);
        snap.remove(drop);
        assert_eq!(
            accept_owner(snap, &ok, &k).unwrap_err(),
            AcceptRefusal::GuardNotRead,
            "R4 pair {drop} unread"
        );
    }
    let mut two_ns = r4_pairs(BUCKET);
    two_ns.push((PolicyGuardKey::NsPolicy { stripe: 4 }, nz(4)));
    assert_eq!(
        accept_owner(two_ns, &ok, &k).unwrap_err(),
        AcceptRefusal::GuardNotRead
    );
}

// S4.18 T5-2: the import package mint, over the same live view and helpers (no test above is edited)
#[path = "backup_read_export_tests.rs"]
mod export;
