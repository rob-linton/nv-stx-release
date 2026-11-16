//! CT-KMS-06 (unit): `decide_lease` table tests for every apply-time row of SEAM-22 §3.10 (0.2), each refusal paired
//! with the granted baseline it differs from in one fact, plus renewal, row order and determinism across members.
//! Rows 2 (signature), 2b, 7, 10, 11 and 13 are not decided by `decide_lease` and are not claimed here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_kms_core::policy::{
    AuditIndex, AuditReserveTier, BepView, DenyDetail, DenyRow, DomainState, DomainView, KeyClass,
    KeyVersionState, LeaseDecision, LeaseKind, LeaseProposal, LeaseRecord, LeaseState, PolicyView,
    PoolInfo, Recipient, RestorePhase, RevocationSeq, RewrapGrant, RewrapItem, RewrapRefusal,
    RewrapStep, SessionFacts, StateView, UnwrapGrant, UnwrapItem, UnwrapRefusal, UnwrapStep,
    VersionView, decide_lease, renew_after,
};
use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeySelector, KeyTransportReport, KeyTransportReportParts, KxClass,
    Separation, TransportKind,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_kms_proto::wrap_context::{WrapAlg, WrapContext, WrapContextFields};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{InstanceGeneration, KeyPolicyGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyId, KeyRequestId,
    KmsMemberId, LeaseId, NamespaceId, NodeId, RecordId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

// ---- fixtures -----------------------------------------------------------------------------------------------

fn id16(b: u8) -> [u8; 16] {
    [b; 16]
}
fn profile(id: &str) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version: 1,
    }
}
fn scope_a() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x55)).unwrap(),
    }
}
fn scope_b() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7f)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x56)).unwrap(),
    }
}
fn authority() -> KeyAuthorityId {
    KeyAuthorityId::from_bytes(id16(0x0a)).unwrap()
}
fn sd() -> SecurityDomainId {
    SecurityDomainId::from_bytes(id16(0x5d)).unwrap()
}
fn domain(scope: NamespaceScope, purpose: KeyPurpose) -> KeyDomain {
    let sec = if purpose.is_namespace_wide() {
        None
    } else {
        Some(sd())
    };
    KeyDomain::new(scope, sec, purpose).unwrap()
}
fn key_id() -> KeyId {
    KeyId::from_bytes(id16(0x6b)).unwrap()
}
fn kref(scope: NamespaceScope, purpose: KeyPurpose, kid: KeyId, v: u64) -> KeyRef {
    KeyRef::new(
        authority(),
        domain(scope, purpose),
        kid,
        KeyVersion::new(v).unwrap(),
    )
}
fn node() -> NodeId {
    NodeId::from_bytes(id16(0x11)).unwrap()
}
fn lease_id() -> LeaseId {
    LeaseId::from_bytes(id16(0x22)).unwrap()
}
fn recipient() -> Recipient {
    Recipient {
        node_id: node(),
        admitted_role: ServiceRole::Storage,
        role: KmsClientRole::Storage,
        instance_id: InstanceId::from_bytes(id16(0x2b)).unwrap(),
        instance_generation: InstanceGeneration::new(1).unwrap(),
        admission_id: AdmissionId::from_bytes(id16(0x19)).unwrap(),
        client_spki_sha256: [0x5a; 32],
    }
}
fn transport(tls_version: u16, kx_group: u16, kx_class: KxClass) -> KeyTransportReport {
    KeyTransportReport::new(KeyTransportReportParts {
        authority: authority(),
        profile: profile("hybrid-kms"),
        transport: TransportKind::Tcp,
        tls_version,
        cipher_suite: 0x1302,
        kx_group,
        kx_class,
        server_auth_alg: 0x0403,
        client_auth_alg: 0x0403,
        auth_class: AuthClass::Classical,
        resumed: false,
        fresh_kx_on_resumption: false,
        custody: profile("kms-custody-dedicated-dpu"),
        downstream_hops: Vec::new(),
        development_boundary: false,
        separation: Some(Separation::Dpu),
    })
    .unwrap()
}
const T0: i64 = 1_793_577_600_000; // the leader's interval: [T0, T0 + 1500]
fn now(lower: i64, upper: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(upper),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(42).unwrap(),
        node(),
    )
    .unwrap()
}
fn upper() -> i64 {
    T0 + 1500
}

/// The baseline proposal: storage acquires an object-record WRAP|UNWRAP working-key lease, granted by the baseline.
fn proposal() -> LeaseProposal {
    LeaseProposal {
        request_id: KeyRequestId::from_bytes(id16(0x63)).unwrap(),
        body_digest: [0xbd; 32],
        lease_id: lease_id(),
        session: SessionFacts {
            recipient: recipient(),
            admission_expires: UnixMillis::from_millis(upper() + 3_600_000),
            evidence_expires: UnixMillis::from_millis(upper() + 7_200_000),
            admission_feed_generation: 9,
            scope: scope_a(),
            transport: transport(0x0304, 0x11EC, KxClass::HybridPq),
        },
        kind: LeaseKind::Acquire,
        domain: domain(scope_a(), KeyPurpose::ObjectRecord),
        selector: KeySelector::Exact {
            key_id: key_id(),
            version: KeyVersion::new(1).unwrap(),
        },
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        requested_ttl_ms: 600_000,
        leader_received_at: now(T0, upper()),
    }
}

/// An in-memory applied state; every collection is ordered, so two instances built alike are identical.
#[derive(Clone)]
struct TestState {
    floored: BTreeSet<AdmissionId>,
    feed_valid_until: Option<UnixMillis>,
    tier: AuditReserveTier,
    domains: BTreeMap<NamespaceScope, DomainView>,
    policies: Vec<(KeyDomain, PolicyView)>,
    current: Vec<(KeyDomain, VersionView)>,
    /// (S4.15 MV-a) A domain's current working-key version, beside its KEK in `current`: what `current_version`
    /// answers for class `WorkingKey` when it has an entry for the domain.
    current_working: Vec<(KeyDomain, VersionView)>,
    versions: Vec<(NamespaceScope, VersionView)>,
    leases: Vec<(NamespaceScope, LeaseRecord)>,
    assigned: bool,
    lb_configured: Vec<KeyPurpose>,
    restore_target: bool,
    beps: Vec<(NamespaceScope, BucketEncryptionProfileId, BepView)>,
    /// A read of the view failed (what a store-backed view reports after an I/O or integrity error).
    fault: bool,
}

fn policy_view() -> PolicyView {
    PolicyView {
        policy_generation: KeyPolicyGeneration::new(3).unwrap(),
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
        modes: vec![ReleaseMode::LeasedWorkingKey],
        export_permitted: true,
        max_ttl_ms: 900_000,
        required_transport: profile("hybrid-kms"),
        pool_max_batch: 256,
    }
}
fn bep_a() -> BucketEncryptionProfileId {
    BucketEncryptionProfileId::from_bytes(id16(0xbe)).unwrap()
}
/// aes-256-gcm (SEAM-02 §3.11).
const SUITE_AES_256_GCM: u16 = 0x0202;
fn version_view(r: KeyRef, state: KeyVersionState) -> VersionView {
    VersionView {
        key: r,
        state,
        export_permitted: true,
    }
}
fn baseline() -> TestState {
    let a = scope_a();
    let obj = kref(a, KeyPurpose::ObjectRecord, key_id(), 1);
    let mut domains = BTreeMap::new();
    domains.insert(
        a,
        DomainView {
            state: DomainState::Active,
            restore_phase: None,
            security_domains: [sd()].into_iter().collect(),
            required_transport: profile("hybrid-kms"),
        },
    );
    TestState {
        floored: BTreeSet::new(),
        feed_valid_until: Some(UnixMillis::from_millis(upper() + 120_000)),
        tier: AuditReserveTier::Normal,
        domains,
        policies: vec![(*obj.domain(), policy_view())],
        current: vec![(*obj.domain(), version_view(obj, KeyVersionState::Active))],
        current_working: Vec::new(),
        versions: vec![(a, version_view(obj, KeyVersionState::Active))],
        leases: Vec::new(),
        assigned: true,
        lb_configured: Vec::new(),
        restore_target: false,
        beps: vec![(
            a,
            bep_a(),
            BepView {
                security_domain: sd(),
                suite_code: SUITE_AES_256_GCM,
                suite_version: 1,
            },
        )],
        fault: false,
    }
}

impl StateView for TestState {
    fn authority_id(&self) -> KeyAuthorityId {
        authority()
    }
    fn applying(&self) -> (AuthorityStamp, AuditIndex) {
        (
            AuthorityStamp::new(7, 1234, KmsMemberId::from_bytes(id16(0x70)).unwrap()),
            AuditIndex(99),
        )
    }
    fn revocation_seq(&self) -> RevocationSeq {
        RevocationSeq(17)
    }
    fn audit_tier(&self) -> AuditReserveTier {
        self.tier
    }
    fn admission_floored(&self, admission: AdmissionId) -> bool {
        self.floored.contains(&admission)
    }
    fn admission_feed_valid_until(&self) -> Option<UnixMillis> {
        self.feed_valid_until
    }
    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView> {
        self.domains.get(scope).cloned()
    }
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        self.policies
            .iter()
            .find(|(d, _)| d == domain)
            .map(|(_, p)| p.clone())
    }
    fn current_version(&self, domain: &KeyDomain, class: KeyClass) -> Option<VersionView> {
        // a working-key entry answers for its class; otherwise one version per domain, whatever its class
        let working = (class == KeyClass::WorkingKey)
            .then(|| self.current_working.iter().find(|(d, _)| d == domain))
            .flatten();
        working
            .or_else(|| self.current.iter().find(|(d, _)| d == domain))
            .map(|(_, v)| *v)
    }
    fn version(&self, scope: &NamespaceScope, kid: KeyId, v: KeyVersion) -> Option<VersionView> {
        // Namespace-scoped lookup, as SEAM-22 §3.10 row 6 requires.
        self.versions
            .iter()
            .find(|(s, vv)| s == scope && *vv.key.key_id() == kid && vv.key.version() == v)
            .map(|(_, vv)| *vv)
    }
    fn lease(&self, scope: &NamespaceScope, id: LeaseId) -> Option<LeaseRecord> {
        self.leases
            .iter()
            .find(|(s, l)| s == scope && l.lease_id == id)
            .map(|(_, l)| l.clone())
    }
    fn instance_assigned(&self, _scope: &NamespaceScope, _r: &Recipient) -> bool {
        self.assigned
    }
    fn lb_configured(&self, _scope: &NamespaceScope) -> Vec<KeyPurpose> {
        self.lb_configured.clone()
    }
    fn is_restore_target(&self, _scope: &NamespaceScope, _r: &Recipient) -> bool {
        self.restore_target
    }
    fn bep(&self, scope: &NamespaceScope, bep: BucketEncryptionProfileId) -> Option<BepView> {
        // Namespace-scoped lookup, as SEAM-22 §3.10 "Pool batches" requires.
        self.beps
            .iter()
            .find(|(s, b, _)| s == scope && *b == bep)
            .map(|(_, _, v)| *v)
    }
    fn read_fault(&self) -> bool {
        self.fault
    }
}

fn granted(view: &TestState, p: &LeaseProposal) -> (LeaseRecord, u32) {
    match decide_lease(view, p) {
        LeaseDecision::Granted {
            record,
            renew_after_ms,
        } => (*record, renew_after_ms),
        LeaseDecision::Denied(s, d) => panic!("expected a grant, got {s:?} {d:?}"),
        other @ (LeaseDecision::Unwrapped { .. } | LeaseDecision::Rewrapped { .. }) => {
            panic!("expected a lease grant, got {other:?}")
        }
    }
}
#[track_caller]
fn denied(view: &TestState, p: &LeaseProposal, status: KeyStatus, row: DenyRow) {
    assert_eq!(
        decide_lease(view, p),
        LeaseDecision::Denied(status, DenyDetail { row, code: None })
    );
}

// ---- baseline ------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_baseline_is_granted_with_the_committed_facts() {
    let (rec, renew) = granted(&baseline(), &proposal());
    assert_eq!(rec.lease_id, lease_id());
    assert_eq!(
        rec.key,
        kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 1)
    );
    assert_eq!(rec.ops, KeyOps::WRAP.union(KeyOps::UNWRAP));
    assert_eq!(rec.mode, ReleaseMode::LeasedWorkingKey);
    assert_eq!(rec.recipient, recipient());
    assert_eq!(rec.ttl_ms, 600_000);
    assert_eq!(rec.renewals, 0);
    assert_eq!(rec.state, LeaseState::Active);
    assert_eq!(rec.revocation_seq_at_issue, RevocationSeq(17));
    assert_eq!(rec.policy_generation, KeyPolicyGeneration::new(3).unwrap());
    assert_eq!(rec.audit, AuditIndex(99));
    assert_eq!(rec.issued, baseline().applying().0);
    assert_eq!(rec.issued_at, now(T0, upper()));
    assert!(rec.pool.is_none());
    // transport_digest = SHA-256 of the KeyTransportReport v1 bytes (SEAM-15 §3.19).
    let want = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA256,
        &nv_stx_types::canon::Cbe::to_cbe_vec(&proposal().session.transport),
    );
    assert_eq!(rec.transport_digest.as_slice(), want.as_ref());
    assert!((300_000..=420_000).contains(&renew));
}

#[test]
fn ct_kms_06_a_faulted_view_refuses_whatever_the_rows_say() {
    // ALLOW: the baseline grants.
    granted(&baseline(), &proposal());
    // DENY: the same state and proposal over a view whose reads faulted: UNAVAILABLE with KMS_STATE_CORRUPT.
    let mut faulted = baseline();
    faulted.fault = true;
    let want = LeaseDecision::Denied(
        KeyStatus::Unavailable,
        DenyDetail {
            row: DenyRow::StateFault,
            code: Some("KMS_STATE_CORRUPT"),
        },
    );
    assert_eq!(decide_lease(&faulted, &proposal()), want);
    // DENY: a refusal by a row is also reported as the fault, so the member's quarantine is not masked.
    faulted.assigned = false;
    assert_eq!(decide_lease(&faulted, &proposal()), want);
}

// ---- proposal pre-checks -------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_malformed_proposals_are_refused() {
    let v = baseline();
    for p in [
        LeaseProposal {
            requested_ttl_ms: 0,
            ..proposal()
        },
        LeaseProposal {
            ops: KeyOps::EMPTY,
            ..proposal()
        },
        LeaseProposal {
            ops: KeyOps::SEAL,
            ..proposal()
        },
    ] {
        denied(&v, &p, KeyStatus::ProtocolViolation, DenyRow::Proposal);
    }
    let foreign = LeaseProposal {
        domain: domain(scope_b(), KeyPurpose::ObjectRecord),
        ..proposal()
    };
    denied(
        &v,
        &foreign,
        KeyStatus::NamespaceMismatch,
        DenyRow::Proposal,
    );
    // An Acquire may not reuse the ID of an existing lease.
    let mut v2 = baseline();
    let (rec, _) = granted(&v, &proposal());
    v2.leases.push((scope_a(), rec));
    denied(
        &v2,
        &proposal(),
        KeyStatus::ProtocolViolation,
        DenyRow::Proposal,
    );
}

// ---- row 1 ---------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_1_transport_profile() {
    let mut p = proposal();
    p.session.transport = transport(0x0303, 0x001D, KxClass::Classical);
    denied(
        &baseline(),
        &p,
        KeyStatus::TransportProfileMismatch,
        DenyRow::Transport,
    );
    // A required profile without pins in this build (or unregistered) is refused, never relaxed.
    for req in [profile("pqc-authenticated-kms"), profile("no-such-profile")] {
        let mut v = baseline();
        v.domains.get_mut(&scope_a()).unwrap().required_transport = req.clone();
        denied(
            &v,
            &proposal(),
            KeyStatus::TransportProfileMismatch,
            DenyRow::Transport,
        );
        let mut v = baseline();
        v.policies[0].1.required_transport = req;
        denied(
            &v,
            &proposal(),
            KeyStatus::TransportProfileMismatch,
            DenyRow::Transport,
        );
    }
}

// ---- rows 2 and 2a -------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_2_admission_expiry_uses_the_upper_bound() {
    let mut p = proposal();
    p.session.admission_expires = UnixMillis::from_millis(upper()); // reached at the upper bound
    denied(
        &baseline(),
        &p,
        KeyStatus::DeniedAdmission,
        DenyRow::AdmissionExpiry,
    );
    p.session.admission_expires = UnixMillis::from_millis(upper() + 1);
    let (rec, _) = granted(&baseline(), &p);
    assert_eq!(rec.ttl_ms, 1, "the lease never outlives admission");
}

#[test]
fn ct_kms_06_row_2a_floor_and_feed_staleness() {
    let mut v = baseline();
    v.floored.insert(recipient().admission_id);
    denied(
        &v,
        &proposal(),
        KeyStatus::DeniedAdmission,
        DenyRow::AdmissionFloor,
    );
    let mut v = baseline();
    v.feed_valid_until = None;
    denied(
        &v,
        &proposal(),
        KeyStatus::DeniedAdmission,
        DenyRow::AdmissionFloor,
    );
    let mut v = baseline();
    v.feed_valid_until = Some(UnixMillis::from_millis(upper()));
    denied(
        &v,
        &proposal(),
        KeyStatus::DeniedAdmission,
        DenyRow::AdmissionFloor,
    );
    // Another admission in the floor does not affect this one.
    let mut v = baseline();
    v.floored
        .insert(AdmissionId::from_bytes(id16(0x18)).unwrap());
    granted(&v, &proposal());
}

// ---- row 3 ---------------------------------------------------------------------------------------------------

fn with_domain(state: DomainState, phase: Option<RestorePhase>) -> TestState {
    let mut v = baseline();
    let d = v.domains.get_mut(&scope_a()).unwrap();
    d.state = state;
    d.restore_phase = phase;
    v
}

#[test]
fn ct_kms_06_row_3_domain_state() {
    let mut v = baseline();
    v.domains.clear();
    denied(
        &v,
        &proposal(),
        KeyStatus::NamespaceInactive,
        DenyRow::DomainState,
    );
    for (state, phase) in [
        (DomainState::Suspended, None),
        (DomainState::Deleting, None),
        (DomainState::Tombstoned, None),
        (DomainState::Restoring, Some(RestorePhase::Promoting)),
        // A data-path lease in Staging is refused even for the restore target.
        (DomainState::Restoring, Some(RestorePhase::Staging)),
    ] {
        let mut v = with_domain(state, phase);
        v.restore_target = true;
        denied(
            &v,
            &proposal(),
            KeyStatus::NamespaceInactive,
            DenyRow::DomainState,
        );
    }
}

#[test]
fn ct_kms_06_row_3_restore_staging_lease_only_for_the_target() {
    // BackupWorker backup-wrap UNWRAP: the restore-scoped staging lease (SEAM-22 §3.8).
    let mut v = with_domain(DomainState::Restoring, Some(RestorePhase::Staging));
    let bw = kref(scope_a(), KeyPurpose::BackupWrap, key_id(), 1);
    v.policies.push((
        *bw.domain(),
        PolicyView {
            allowed_roles: vec![(KmsClientRole::BackupWorker, KeyOps::ALL)],
            ..policy_view()
        },
    ));
    v.versions = vec![(scope_a(), version_view(bw, KeyVersionState::Active))];
    let mut p = proposal();
    p.session.recipient.role = KmsClientRole::BackupWorker;
    p.domain = *bw.domain();
    p.ops = KeyOps::UNWRAP;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState); // not the admitted target
    v.restore_target = true;
    granted(&v, &p);
    // WRAP on the same key is not a staging operation.
    p.ops = KeyOps::WRAP;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
    // Promoting refuses even the staging lease.
    let d = v.domains.get_mut(&scope_a()).unwrap();
    d.restore_phase = Some(RestorePhase::Promoting);
    p.ops = KeyOps::UNWRAP;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
}

// ---- row 4 ---------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_4_roles() {
    // An admitted agent may not declare a storage key role (SEAM-15 §3.4).
    let mut p = proposal();
    p.session.recipient.admitted_role = ServiceRole::Agent;
    denied(&baseline(), &p, KeyStatus::DeniedRole, DenyRow::Role);
    // An admitted LB declaring Lb never gets object-record (SEAM-15 INV-KEY-09).
    let mut p = proposal();
    p.session.recipient.admitted_role = ServiceRole::Lb;
    p.session.recipient.role = KmsClientRole::Lb;
    let mut v = baseline();
    v.lb_configured = vec![KeyPurpose::AuditSeal];
    v.policies[0]
        .1
        .allowed_roles
        .push((KmsClientRole::Lb, KeyOps::ALL));
    denied(&v, &p, KeyStatus::DeniedRole, DenyRow::Role);
    // The policy's allowed_roles must list the role with the ops asked for.
    let mut v = baseline();
    v.policies[0].1.allowed_roles = vec![(KmsClientRole::Storage, KeyOps::UNWRAP)];
    denied(&v, &proposal(), KeyStatus::DeniedRole, DenyRow::Role);
    // No policy for the domain.
    let mut v = baseline();
    v.policies.clear();
    denied(&v, &proposal(), KeyStatus::DeniedRole, DenyRow::Role);
    // The instance must be assigned to the namespace.
    let mut v = baseline();
    v.assigned = false;
    denied(&v, &proposal(), KeyStatus::DeniedRole, DenyRow::Role);
}

// ---- row 5 ---------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_5_security_domain_belongs_to_the_namespace() {
    let mut v = baseline();
    v.domains.get_mut(&scope_a()).unwrap().security_domains =
        [SecurityDomainId::from_bytes(id16(0x5e)).unwrap()]
            .into_iter()
            .collect();
    denied(
        &v,
        &proposal(),
        KeyStatus::NamespaceMismatch,
        DenyRow::Namespace,
    );
}

// ---- row 6 ---------------------------------------------------------------------------------------------------

fn with_version_state(state: KeyVersionState) -> TestState {
    let mut v = baseline();
    v.versions[0].1.state = state;
    v
}

#[test]
fn ct_kms_06_row_6_key_version_state() {
    denied(
        &with_version_state(KeyVersionState::Revoked),
        &proposal(),
        KeyStatus::KeyRevoked,
        DenyRow::KeyVersion,
    );
    for s in [
        KeyVersionState::Retired,
        KeyVersionState::DestroyPending,
        KeyVersionState::Destroyed,
    ] {
        denied(
            &with_version_state(s),
            &proposal(),
            KeyStatus::KeyUnavailable,
            DenyRow::KeyVersion,
        );
    }
    // DecryptOnly: WRAP refused, UNWRAP granted (SEAM-22 §3.7 table).
    let v = with_version_state(KeyVersionState::DecryptOnly);
    denied(
        &v,
        &proposal(),
        KeyStatus::KeyUnavailable,
        DenyRow::KeyVersion,
    );
    granted(
        &v,
        &LeaseProposal {
            ops: KeyOps::UNWRAP,
            ..proposal()
        },
    );
}

#[test]
fn ct_kms_06_row_6_selector_and_namespace_scoping() {
    // Missing version.
    let p = LeaseProposal {
        selector: KeySelector::Exact {
            key_id: key_id(),
            version: KeyVersion::new(2).unwrap(),
        },
        ..proposal()
    };
    let missing = decide_lease(&baseline(), &p);
    assert_eq!(
        missing,
        LeaseDecision::Denied(
            KeyStatus::KeyUnavailable,
            DenyDetail {
                row: DenyRow::KeyVersion,
                code: None
            }
        )
    );
    // Another namespace's key (the same key ID and version exist in namespace B) reads exactly like a missing key.
    let mut v = baseline();
    let foreign = kref(
        scope_b(),
        KeyPurpose::ObjectRecord,
        KeyId::from_bytes(id16(0x6c)).unwrap(),
        1,
    );
    v.versions
        .push((scope_b(), version_view(foreign, KeyVersionState::Active)));
    let probe = LeaseProposal {
        selector: KeySelector::Exact {
            key_id: *foreign.key_id(),
            version: foreign.version(),
        },
        ..proposal()
    };
    let none = LeaseProposal {
        selector: KeySelector::Exact {
            key_id: KeyId::from_bytes(id16(0x6d)).unwrap(),
            version: KeyVersion::new(1).unwrap(),
        },
        ..proposal()
    };
    assert_eq!(decide_lease(&v, &probe), decide_lease(&v, &none));
    assert_eq!(decide_lease(&v, &probe), missing);
    // A version of the same namespace but another purpose is a mismatch.
    let mut v = baseline();
    let fp = kref(scope_a(), KeyPurpose::Fingerprint, key_id(), 1);
    v.versions = vec![(scope_a(), version_view(fp, KeyVersionState::Active))];
    denied(
        &v,
        &proposal(),
        KeyStatus::NamespaceMismatch,
        DenyRow::KeyVersion,
    );
    // CurrentForWrite uses the domain's current version; none is unavailable.
    let cur = LeaseProposal {
        selector: KeySelector::CurrentForWrite,
        ..proposal()
    };
    granted(&baseline(), &cur);
    let mut v = baseline();
    v.current.clear();
    denied(&v, &cur, KeyStatus::KeyUnavailable, DenyRow::KeyVersion);
}

// ---- row 8 ---------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_8_mode() {
    let p = LeaseProposal {
        mode: ReleaseMode::PrewrappedPool,
        ..proposal()
    };
    denied(&baseline(), &p, KeyStatus::ModeNotPermitted, DenyRow::Mode);
    let mut v = baseline();
    v.policies[0].1.export_permitted = false;
    denied(&v, &proposal(), KeyStatus::ModeNotPermitted, DenyRow::Mode);
    let mut v = baseline();
    v.versions[0].1.export_permitted = false;
    denied(&v, &proposal(), KeyStatus::ModeNotPermitted, DenyRow::Mode);
}

// ---- row 9 ---------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_9_ttl_is_the_minimum_of_its_four_bounds() {
    // requested
    assert_eq!(granted(&baseline(), &proposal()).0.ttl_ms, 600_000);
    // policy.max_ttl
    let mut v = baseline();
    v.policies[0].1.max_ttl_ms = 300_000;
    assert_eq!(granted(&v, &proposal()).0.ttl_ms, 300_000);
    // admission remaining, from the upper bound
    let mut p = proposal();
    p.session.admission_expires = UnixMillis::from_millis(upper() + 120_000);
    assert_eq!(granted(&baseline(), &p).0.ttl_ms, 120_000);
    // evidence remaining, from the upper bound
    let mut p = proposal();
    p.session.evidence_expires = UnixMillis::from_millis(upper() + 90_000);
    assert_eq!(granted(&baseline(), &p).0.ttl_ms, 90_000);
    // no time left: refused, never a zero-length grant
    let mut p = proposal();
    p.session.evidence_expires = UnixMillis::from_millis(upper());
    denied(&baseline(), &p, KeyStatus::DeniedAdmission, DenyRow::Ttl);
    let mut v = baseline();
    v.policies[0].1.max_ttl_ms = 0;
    denied(&v, &proposal(), KeyStatus::DeniedPolicy, DenyRow::Ttl);
}

#[test]
fn ct_kms_06_row_9_renew_after_matches_the_independent_reference() {
    // Values from Python hashlib with the SEAM-22 §3.10 formula (independent of this crate):
    //   x = int.from_bytes(sha256(b"nvkms-renew-v1" + node + lease).digest()[:8], "big")
    //   renew_after = ttl * (5000 + (2000 * x >> 64)) // 10000
    let n = NodeId::from_bytes(id16(0x11)).unwrap();
    assert_eq!(
        renew_after(900_000, n, LeaseId::from_bytes(id16(0x22)).unwrap()),
        550_440
    );
    assert_eq!(
        renew_after(300_000, n, LeaseId::from_bytes(id16(0x33)).unwrap()),
        176_670
    );
    assert_eq!(
        renew_after(
            1,
            NodeId::from_bytes(id16(0xab)).unwrap(),
            LeaseId::from_bytes(id16(0x01)).unwrap()
        ),
        0
    );
    // The grant uses it with the clamped ttl, inside [0.5, 0.7] × ttl.
    let (rec, renew) = granted(&baseline(), &proposal());
    assert_eq!(renew, renew_after(rec.ttl_ms, node(), lease_id()));
    assert!(
        u64::from(renew) * 10 >= u64::from(rec.ttl_ms) * 5
            && u64::from(renew) * 10 <= u64::from(rec.ttl_ms) * 7
    );
}

// ---- row 12 --------------------------------------------------------------------------------------------------

#[test]
fn ct_kms_06_row_12_audit_reserve() {
    for tier in [
        AuditReserveTier::MutationFloor,
        AuditReserveTier::RecoveryFloor,
    ] {
        let mut v = baseline();
        v.tier = tier;
        assert_eq!(
            decide_lease(&v, &proposal()),
            LeaseDecision::Denied(
                KeyStatus::Unavailable,
                DenyDetail {
                    row: DenyRow::AuditReserve,
                    code: Some("TEL_AUDIT_RESERVE_FULL")
                }
            )
        );
    }
    let mut v = baseline();
    v.tier = AuditReserveTier::Warn;
    granted(&v, &proposal());
}

// ---- renewal -------------------------------------------------------------------------------------------------

fn with_lease() -> (TestState, LeaseRecord) {
    let mut v = baseline();
    let (rec, _) = granted(&v, &proposal());
    v.leases.push((scope_a(), rec.clone()));
    // Renewals arrive minutes later; the verifier feed has been re-ingested since (fresh at the renewal's time).
    v.feed_valid_until = Some(UnixMillis::from_millis(T0 + 900_000));
    (v, rec)
}
fn renewal(lower: i64, upper_ms: i64) -> LeaseProposal {
    LeaseProposal {
        kind: LeaseKind::Renew,
        leader_received_at: now(lower, upper_ms),
        ..proposal()
    }
}

#[test]
fn ct_kms_06_renewal_keeps_the_id_and_counts() {
    let (v, rec) = with_lease();
    let p = renewal(T0 + 300_000, T0 + 301_000);
    let (renewed, _) = granted(&v, &p);
    assert_eq!(renewed.lease_id, rec.lease_id);
    assert_eq!(renewed.renewals, 1);
    assert_eq!(renewed.issued_at, now(T0 + 300_000, T0 + 301_000));
}

#[test]
fn ct_kms_06_renewal_refusals() {
    let (v, _) = with_lease();
    // Unknown lease.
    let mut empty = v.clone();
    empty.leases.clear();
    denied(
        &empty,
        &renewal(T0 + 300_000, T0 + 301_000),
        KeyStatus::LeaseUnknown,
        DenyRow::Renewal,
    );
    // A stale verifier feed at renewal time refuses the renewal too (row 2a re-runs).
    let mut stale = v.clone();
    stale.feed_valid_until = Some(UnixMillis::from_millis(T0 + 301_000));
    denied(
        &stale,
        &renewal(T0 + 300_000, T0 + 301_000),
        KeyStatus::DeniedAdmission,
        DenyRow::AdmissionFloor,
    );
    // Not Active.
    let mut released = v.clone();
    released.leases[0].1.state = LeaseState::Released;
    denied(
        &released,
        &renewal(T0 + 300_000, T0 + 301_000),
        KeyStatus::LeaseUnknown,
        DenyRow::Renewal,
    );
    // Another recipient's lease reads as unknown.
    let mut other = renewal(T0 + 300_000, T0 + 301_000);
    other.session.recipient.instance_id = InstanceId::from_bytes(id16(0x2c)).unwrap();
    denied(&v, &other, KeyStatus::LeaseUnknown, DenyRow::Renewal);
    // Possibly expired: issued_at.lower (T0) + ttl (600 000) reached at the renewal's upper bound.
    denied(
        &v,
        &renewal(T0 + 599_000, T0 + 600_000),
        KeyStatus::LeaseUnknown,
        DenyRow::Renewal,
    );
    granted(&v, &renewal(T0 + 598_000, T0 + 599_999));
    // Changed fields.
    let changed = LeaseProposal {
        ops: KeyOps::UNWRAP,
        ..renewal(T0 + 300_000, T0 + 301_000)
    };
    denied(&v, &changed, KeyStatus::ProtocolViolation, DenyRow::Renewal);
    // A renewal re-runs every row: a key revoked since the grant is refused.
    let mut revoked = v.clone();
    revoked.versions[0].1.state = KeyVersionState::Revoked;
    denied(
        &revoked,
        &renewal(T0 + 300_000, T0 + 301_000),
        KeyStatus::KeyRevoked,
        DenyRow::KeyVersion,
    );
}

// ---- order and determinism -----------------------------------------------------------------------------------

#[test]
fn ct_kms_06_rows_are_evaluated_in_table_order() {
    // Fails row 2 (admission reached) and row 6 (revoked key): row 2 is reported.
    let mut v = with_version_state(KeyVersionState::Revoked);
    let mut p = proposal();
    p.session.admission_expires = UnixMillis::from_millis(T0);
    denied(&v, &p, KeyStatus::DeniedAdmission, DenyRow::AdmissionExpiry);
    // Fails row 4 (unassigned instance) and row 12 (audit floor): row 4 is reported.
    v = baseline();
    v.assigned = false;
    v.tier = AuditReserveTier::RecoveryFloor;
    denied(&v, &proposal(), KeyStatus::DeniedRole, DenyRow::Role);
}

#[test]
fn ct_kms_06_same_state_and_entry_give_the_same_decision_on_every_member() {
    // Three members build their applied state independently from the same log; every decision matches.
    let members = [pool_state(), pool_state(), pool_state()];
    let proposals = [
        proposal(),
        LeaseProposal {
            ops: KeyOps::UNWRAP,
            ..proposal()
        },
        LeaseProposal {
            requested_ttl_ms: 0,
            ..proposal()
        },
        renewal(T0 + 300_000, T0 + 301_000),
        batch(64),
        batch(0),
        unwrap(vec![
            item(kc_ok(), wd_ok()),
            item(
                kc_ok(),
                wd_bytes(&WrappedDek {
                    key_id: kid(0x99),
                    ..wd()
                }),
            ),
        ]),
        unwrap(Vec::new()),
        rewrap(
            2,
            vec![
                rw_item(kc_ok(), wd_ok()),
                rw_item(
                    kc_ok(),
                    wd_bytes(&WrappedDek {
                        key_id: kid(0x99),
                        ..wd()
                    }),
                ),
            ],
        ),
        rewrap(1, vec![rw_item(kc_ok(), wd_ok())]),
    ];
    for _ in 0..100 {
        for p in &proposals {
            let first = decide_lease(&members[0], p);
            for m in &members[1..] {
                assert_eq!(decide_lease(m, p), first);
            }
        }
    }
}

// ---- pool batches (SEAM-22 0.3 §3.10 "Pool batches") -----------------------------------------------------------

const DIGEST: [u8; 32] = [0xd1; 32];

/// The baseline state with pool mode allowed by the policy.
fn pool_state() -> TestState {
    let mut v = baseline();
    v.policies[0].1.modes = vec![ReleaseMode::LeasedWorkingKey, ReleaseMode::PrewrappedPool];
    v
}
/// A pool batch proposal wrapped by the leader under version 1 of the object-record key.
fn batch(count: u16) -> LeaseProposal {
    LeaseProposal {
        kind: LeaseKind::DekBatch {
            count,
            bep: bep_a(),
            suite_code: SUITE_AES_256_GCM,
            wrapped_digest: DIGEST,
        },
        ops: KeyOps::WRAP,
        mode: ReleaseMode::PrewrappedPool,
        ..proposal()
    }
}
fn with_batch_kind(count: u16, bep: BucketEncryptionProfileId, suite_code: u16) -> LeaseProposal {
    LeaseProposal {
        kind: LeaseKind::DekBatch {
            count,
            bep,
            suite_code,
            wrapped_digest: DIGEST,
        },
        ..batch(count)
    }
}

#[test]
fn ct_kms_06_dek_batch_is_granted_with_its_pool_record() {
    let (rec, _) = granted(&pool_state(), &batch(64));
    assert_eq!(
        rec.pool,
        Some(PoolInfo {
            count: 64,
            wrapped_digest: DIGEST
        })
    );
    assert_eq!(rec.ops, KeyOps::WRAP);
    assert_eq!(rec.mode, ReleaseMode::PrewrappedPool);
    assert_eq!(
        rec.key,
        kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 1)
    );
    // The largest batch the policy allows is granted; the policy cap, not 256, bounds it.
    let mut v = pool_state();
    v.policies[0].1.pool_max_batch = 16;
    assert_eq!(granted(&v, &batch(16)).0.pool.unwrap().count, 16);
    granted(&pool_state(), &batch(256));
}

#[test]
fn ct_kms_06_dek_batch_shape() {
    let v = pool_state();
    for p in [
        LeaseProposal {
            ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
            ..batch(8)
        },
        LeaseProposal {
            mode: ReleaseMode::LeasedWorkingKey,
            ..batch(8)
        },
        LeaseProposal {
            selector: KeySelector::CurrentForWrite,
            ..batch(8)
        },
        batch(0),
    ] {
        denied(&v, &p, KeyStatus::ProtocolViolation, DenyRow::Proposal);
    }
    // Over the policy's max_batch, and over the protocol cap even when the policy says more.
    let mut capped = pool_state();
    capped.policies[0].1.pool_max_batch = 16;
    denied(
        &capped,
        &batch(17),
        KeyStatus::ProtocolViolation,
        DenyRow::PoolBatch,
    );
    let mut wide = pool_state();
    wide.policies[0].1.pool_max_batch = 1000;
    denied(
        &wide,
        &batch(257),
        KeyStatus::ProtocolViolation,
        DenyRow::PoolBatch,
    );
    granted(&wide, &batch(256));
    // Pool mode must be allowed by the policy (row 8).
    denied(
        &baseline(),
        &batch(8),
        KeyStatus::ModeNotPermitted,
        DenyRow::Mode,
    );
}

#[test]
fn ct_kms_06_dek_batch_bep_belongs_to_the_namespace_and_domain() {
    let v = pool_state();
    // Missing BEP, and another namespace's BEP: both read the same.
    let missing = BucketEncryptionProfileId::from_bytes(id16(0xbf)).unwrap();
    let mut with_foreign = pool_state();
    let foreign = BucketEncryptionProfileId::from_bytes(id16(0xb0)).unwrap();
    with_foreign.beps.push((
        scope_b(),
        foreign,
        BepView {
            security_domain: sd(),
            suite_code: SUITE_AES_256_GCM,
            suite_version: 1,
        },
    ));
    let a = decide_lease(
        &with_foreign,
        &with_batch_kind(8, foreign, SUITE_AES_256_GCM),
    );
    let b = decide_lease(
        &with_foreign,
        &with_batch_kind(8, missing, SUITE_AES_256_GCM),
    );
    assert_eq!(a, b);
    denied(
        &v,
        &with_batch_kind(8, missing, SUITE_AES_256_GCM),
        KeyStatus::NamespaceMismatch,
        DenyRow::Namespace,
    );
    // A BEP bound to another security domain.
    let mut other_sd = pool_state();
    other_sd.beps[0].2.security_domain = SecurityDomainId::from_bytes(id16(0x5e)).unwrap();
    denied(
        &other_sd,
        &batch(8),
        KeyStatus::NamespaceMismatch,
        DenyRow::Namespace,
    );
    // A suite other than the BEP's.
    denied(
        &v,
        &with_batch_kind(8, bep_a(), 0x0203),
        KeyStatus::EnvelopeInvalid,
        DenyRow::Namespace,
    );
}

#[test]
fn ct_kms_06_dek_batch_never_for_a_none_or_invalid_suite_bep() {
    // PRESERVE: the aes-256-gcm BEP with a matching proposal is granted.
    granted(&pool_state(), &batch(8));
    // DENY: a BEP whose own suite is `none` (0x0201) or the invalid 0x0000 is refused even when the proposal carries
    // the same code (SEAM-02 INV-DM-13, INV-DM-14: a `none` bucket never receives payload keys).
    for suite in [0x0201, 0x0000] {
        let mut v = pool_state();
        v.beps[0].2.suite_code = suite;
        denied(
            &v,
            &with_batch_kind(8, bep_a(), suite),
            KeyStatus::EnvelopeInvalid,
            DenyRow::Namespace,
        );
    }
}

#[test]
fn ct_kms_06_dek_batch_needs_an_active_version_and_an_active_domain() {
    // §3.7: no IssueDekBatch on DecryptOnly (a rotation between wrapping and apply refuses the batch).
    let mut v = pool_state();
    v.versions[0].1.state = KeyVersionState::DecryptOnly;
    denied(
        &v,
        &batch(8),
        KeyStatus::KeyUnavailable,
        DenyRow::KeyVersion,
    );
    // Never a restore-staging lease, even for the restore target.
    let mut v = pool_state();
    let d = v.domains.get_mut(&scope_a()).unwrap();
    d.state = DomainState::Restoring;
    d.restore_phase = Some(RestorePhase::Staging);
    v.restore_target = true;
    denied(
        &v,
        &batch(8),
        KeyStatus::NamespaceInactive,
        DenyRow::DomainState,
    );
}

#[test]
fn ct_kms_06_pool_lease_is_not_renewed() {
    let mut v = pool_state();
    let (rec, _) = granted(&v, &batch(8));
    v.leases.push((scope_a(), rec));
    v.feed_valid_until = Some(UnixMillis::from_millis(T0 + 900_000));
    let renew = LeaseProposal {
        kind: LeaseKind::Renew,
        leader_received_at: now(T0 + 300_000, T0 + 301_000),
        ..batch(8)
    };
    denied(&v, &renew, KeyStatus::ProtocolViolation, DenyRow::Renewal);
    // A working-key lease of the same state still renews.
    let (wk, _) = granted(
        &v,
        &LeaseProposal {
            lease_id: LeaseId::from_bytes(id16(0x23)).unwrap(),
            ..proposal()
        },
    );
    v.leases.push((scope_a(), wk));
    granted(
        &v,
        &LeaseProposal {
            kind: LeaseKind::Renew,
            lease_id: LeaseId::from_bytes(id16(0x23)).unwrap(),
            leader_received_at: now(T0 + 300_000, T0 + 301_000),
            ..proposal()
        },
    );
}

// ---- remote unwrap (SEAM-22 0.4 §3.10 "Remote unwrap") ---------------------------------------------------------
//
// Valid envelopes are built with the `nv-stx-kms-proto` codecs, whose bytes #225's independent golden vectors pin
// (`tools/fixture-ref/envelope_ref.py`). The expected wrap contexts are built field by field from the test's own
// facts with `WrapContext::new` (pinned by `tools/fixture-ref/wrap_context.py`), not by calling the derivation that
// `decide_lease` uses.

fn kid(b: u8) -> KeyId {
    KeyId::from_bytes(id16(b)).unwrap()
}
fn record(b: u8) -> RecordId {
    RecordId::from_bytes(id16(b)).unwrap()
}
fn kc() -> KeyContext {
    KeyContext {
        purpose: KeyPurpose::ObjectRecord,
        key_provider: authority(),
        bep: bep_a(),
    }
}
fn kc_ok() -> [u8; 40] {
    kc().to_bytes()
}
/// A mode-2 KWP envelope under version 1 of the baseline object-record key.
fn wd() -> WrappedDek {
    WrappedDek {
        wrap_alg: WrapAlg::Aes256KwpCtxV1,
        key_id: key_id(),
        key_version: KeyVersion::new(1).unwrap(),
        wrapped: vec![0xa5; 40],
        release_mode: ReleaseMode::PrewrappedPool,
        sig_alg: None,
        release_transport: None,
    }
}
fn wd_bytes(w: &WrappedDek) -> Vec<u8> {
    w.to_bytes().unwrap()
}
fn wd_ok() -> Vec<u8> {
    wd_bytes(&wd())
}
fn item(key_context: [u8; 40], wrapped_dek_value: Vec<u8>) -> UnwrapItem {
    UnwrapItem {
        bep: bep_a(),
        key_context,
        wrapped_dek_value,
        record_id: record(0xc1),
    }
}
/// A remote unwrap by storage of object-record DEKs in pool mode; `requested_ttl_ms` 0 because it is not read.
fn unwrap(items: Vec<UnwrapItem>) -> LeaseProposal {
    LeaseProposal {
        kind: LeaseKind::Unwrap { items },
        ops: KeyOps::UNWRAP,
        mode: ReleaseMode::PrewrappedPool,
        requested_ttl_ms: 0,
        ..proposal()
    }
}
/// The context the KMS must bind for a baseline-namespace item, built from the test's facts.
fn expected_context(key: KeyId, version: u64, suite_version: u16) -> WrapContext {
    WrapContext::new(WrapContextFields {
        scope: scope_a(),
        bep: bep_a(),
        security_domain: Some(sd()),
        purpose: KeyPurpose::ObjectRecord,
        key_version: KeyVersion::new(version).unwrap(),
        key_id: key,
        suite_code: SUITE_AES_256_GCM,
        suite_version,
        wrap_alg: WrapAlg::Aes256KwpCtxV1,
    })
    .unwrap()
}
#[track_caller]
fn unwrapped(view: &TestState, p: &LeaseProposal) -> Vec<Result<UnwrapGrant, UnwrapRefusal>> {
    match decide_lease(view, p) {
        LeaseDecision::Unwrapped {
            items,
            issued,
            audit,
        } => {
            assert_eq!(issued, view.applying().0);
            assert_eq!(audit, AuditIndex(99));
            items
        }
        other => panic!("expected an unwrap decision, got {other:?}"),
    }
}
fn refused(status: KeyStatus, step: UnwrapStep) -> Result<UnwrapGrant, UnwrapRefusal> {
    Err(UnwrapRefusal { status, step })
}
/// The bad item is decided beside a valid one in the same request: the valid one must still be granted, so every
/// per-item refusal is paired with a grant from the same entry.
#[track_caller]
fn item_refused(view: &TestState, bad: UnwrapItem, status: KeyStatus, step: UnwrapStep) {
    let out = unwrapped(view, &unwrap(vec![item(kc_ok(), wd_ok()), bad]));
    assert_eq!(out.len(), 2);
    assert!(
        out[0].is_ok(),
        "the valid item must still be granted: {:?}",
        out[0]
    );
    assert_eq!(out[1], refused(status, step));
}

#[test]
fn ct_kms_06_unwrap_grants_carry_the_namespace_key_and_the_kms_derived_context() {
    let v = pool_state();
    let mut second = item(kc_ok(), wd_ok());
    second.record_id = record(0xc2);
    let out = unwrapped(&v, &unwrap(vec![item(kc_ok(), wd_ok()), second]));
    let want = kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 1);
    for (got, rec) in out.iter().zip([record(0xc1), record(0xc2)]) {
        let g = got.as_ref().unwrap();
        assert_eq!(g.key, want);
        assert_eq!(g.record_id, rec);
        assert_eq!(
            g.wrap_context.to_bytes(),
            expected_context(key_id(), 1, 1).to_bytes()
        );
    }
    // `lease_id` is not read: a lease with the proposal's ID in the scope does not refuse an unwrap.
    let mut with_lease = pool_state();
    let (rec, _) = granted(&with_lease, &proposal());
    with_lease.leases.push((scope_a(), rec));
    assert!(unwrapped(&with_lease, &unwrap(vec![item(kc_ok(), wd_ok())]))[0].is_ok());
}

#[test]
fn ct_kms_06_unwrap_context_takes_the_suite_from_the_bep_record() {
    // The client sends no suite: the BEP record's suite version (2 here) is what the context binds.
    let mut v = pool_state();
    v.beps[0].2.suite_version = 2;
    let out = unwrapped(&v, &unwrap(vec![item(kc_ok(), wd_ok())]));
    let ctx = out[0].as_ref().unwrap().wrap_context;
    assert_eq!(ctx.to_bytes(), expected_context(key_id(), 1, 2).to_bytes());
    assert_ne!(ctx.to_bytes(), expected_context(key_id(), 1, 1).to_bytes());
}

#[test]
fn ct_kms_06_unwrap_whole_entry_shape() {
    let v = pool_state();
    let one = || vec![item(kc_ok(), wd_ok())];
    let over: Vec<UnwrapItem> = (0..65).map(|_| item(kc_ok(), wd_ok())).collect();
    let full: Vec<UnwrapItem> = (0..64).map(|_| item(kc_ok(), wd_ok())).collect();
    for p in [
        LeaseProposal {
            ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
            ..unwrap(one())
        },
        LeaseProposal {
            ops: KeyOps::WRAP,
            ..unwrap(one())
        },
        LeaseProposal {
            mode: ReleaseMode::LeasedWorkingKey,
            ..unwrap(one())
        },
        unwrap(Vec::new()),
        unwrap(over),
        // A namespace-wide purpose uses a leased working key, never a remote unwrap.
        LeaseProposal {
            domain: domain(scope_a(), KeyPurpose::BackupWrap),
            ..unwrap(one())
        },
    ] {
        denied(&v, &p, KeyStatus::ProtocolViolation, DenyRow::Proposal);
    }
    // PRESERVE: 64 items, and `requested_ttl_ms` 0 (not read for this kind) are accepted.
    let out = unwrapped(&v, &unwrap(full));
    assert_eq!(out.len(), 64);
    assert!(out.iter().all(Result::is_ok));
}

#[test]
fn ct_kms_06_unwrap_whole_entry_rows() {
    let p = unwrap(vec![item(kc_ok(), wd_ok())]);
    // Row 8: pool mode not allowed by the policy.
    denied(&baseline(), &p, KeyStatus::ModeNotPermitted, DenyRow::Mode);
    // Row 3: a suspended domain.
    let mut v = pool_state();
    v.domains.get_mut(&scope_a()).unwrap().state = DomainState::Suspended;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
    // Row 3: never a restore-staging grant, even for the admitted restore target and a storage role.
    let mut v = pool_state();
    let d = v.domains.get_mut(&scope_a()).unwrap();
    d.state = DomainState::Restoring;
    d.restore_phase = Some(RestorePhase::Staging);
    v.restore_target = true;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
    // Row 9, evidence term: possibly expired at the leader's upper bound refuses; one millisecond later is granted.
    let mut expired = p.clone();
    expired.session.evidence_expires = UnixMillis::from_millis(upper());
    denied(
        &pool_state(),
        &expired,
        KeyStatus::DeniedAdmission,
        DenyRow::Ttl,
    );
    let mut live = p.clone();
    live.session.evidence_expires = UnixMillis::from_millis(upper() + 1);
    assert!(unwrapped(&pool_state(), &live)[0].is_ok());
    // Row 12: the audit floor.
    let mut v = pool_state();
    v.tier = AuditReserveTier::MutationFloor;
    assert_eq!(
        decide_lease(&v, &p),
        LeaseDecision::Denied(
            KeyStatus::Unavailable,
            DenyDetail {
                row: DenyRow::AuditReserve,
                code: Some("TEL_AUDIT_RESERVE_FULL")
            }
        )
    );
    // PRESERVE: the same request in the active pool state.
    assert!(unwrapped(&pool_state(), &p)[0].is_ok());
}

#[test]
fn ct_kms_06_unwrap_key_context_items() {
    let v = pool_state();
    // (a) a KEY_CONTEXT that does not decode (envelope version 2).
    let mut bad = kc_ok();
    bad[1] = 2;
    item_refused(
        &v,
        item(bad, wd_ok()),
        KeyStatus::EnvelopeInvalid,
        UnwrapStep::KeyContext,
    );
    // (b) the KEY_CONTEXT names another BEP than the item.
    let mut b = item(kc_ok(), wd_ok());
    b.bep = BucketEncryptionProfileId::from_bytes(id16(0xb3)).unwrap();
    item_refused(&v, b, KeyStatus::EnvelopeInvalid, UnwrapStep::Bep);
    // (c) another purpose.
    let other_purpose = KeyContext {
        purpose: KeyPurpose::ManifestAuth,
        ..kc()
    };
    item_refused(
        &v,
        item(other_purpose.to_bytes(), wd_ok()),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::Purpose,
    );
    // (d) another key authority.
    let other_authority = KeyContext {
        key_provider: KeyAuthorityId::from_bytes(id16(0x0b)).unwrap(),
        ..kc()
    };
    item_refused(
        &v,
        item(other_authority.to_bytes(), wd_ok()),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::Authority,
    );
}

/// An item naming `bep` consistently in the item and its KEY_CONTEXT.
fn item_for_bep(bep: BucketEncryptionProfileId) -> UnwrapItem {
    UnwrapItem {
        bep,
        ..item(KeyContext { bep, ..kc() }.to_bytes(), wd_ok())
    }
}

#[test]
fn ct_kms_06_unwrap_bep_items() {
    let mut v = pool_state();
    let foreign = BucketEncryptionProfileId::from_bytes(id16(0xb0)).unwrap();
    let missing = BucketEncryptionProfileId::from_bytes(id16(0xbf)).unwrap();
    let other_sd = BucketEncryptionProfileId::from_bytes(id16(0xb1)).unwrap();
    let none_suite = BucketEncryptionProfileId::from_bytes(id16(0xb2)).unwrap();
    let invalid_suite = BucketEncryptionProfileId::from_bytes(id16(0xb4)).unwrap();
    let view = |security_domain, suite_code| BepView {
        security_domain,
        suite_code,
        suite_version: 1,
    };
    v.beps
        .push((scope_b(), foreign, view(sd(), SUITE_AES_256_GCM)));
    v.beps.push((
        scope_a(),
        other_sd,
        view(
            SecurityDomainId::from_bytes(id16(0x5e)).unwrap(),
            SUITE_AES_256_GCM,
        ),
    ));
    v.beps.push((scope_a(), none_suite, view(sd(), 0x0201)));
    v.beps.push((scope_a(), invalid_suite, view(sd(), 0x0000)));
    // (e) missing, and another namespace's BEP: the same status and step.
    item_refused(
        &v,
        item_for_bep(missing),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::Profile,
    );
    item_refused(
        &v,
        item_for_bep(foreign),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::Profile,
    );
    // (e) a BEP of this namespace bound to another security domain.
    item_refused(
        &v,
        item_for_bep(other_sd),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::Profile,
    );
    // (e) a `none` or invalid suite never receives payload keys (SEAM-02 INV-DM-13, INV-DM-14).
    for bep in [none_suite, invalid_suite] {
        item_refused(
            &v,
            item_for_bep(bep),
            KeyStatus::EnvelopeInvalid,
            UnwrapStep::Profile,
        );
    }
}

#[test]
fn ct_kms_06_unwrap_wrapped_dek_items() {
    let v = pool_state();
    // (f) a WRAPPED_DEK that does not decode (truncated).
    let mut truncated = wd_ok();
    truncated.truncate(50);
    item_refused(
        &v,
        item(kc_ok(), truncated),
        KeyStatus::EnvelopeInvalid,
        UnwrapStep::WrappedDek,
    );
    // (f) an unknown sub-TLV after RELEASE_MODE is refused, never skipped (SEAM-15 §3.7.4, INV-KEY-25).
    let mut unknown = wd_ok();
    unknown.extend_from_slice(&[0x00, 0x04, 0x00, 0x00]);
    item_refused(
        &v,
        item(kc_ok(), unknown),
        KeyStatus::EnvelopeInvalid,
        UnwrapStep::WrappedDek,
    );
    // (f) a mode-1 envelope is unwrapped locally, never by the KMS.
    let mode1 = WrappedDek {
        release_mode: ReleaseMode::LeasedWorkingKey,
        ..wd()
    };
    item_refused(
        &v,
        item(kc_ok(), wd_bytes(&mode1)),
        KeyStatus::ModeNotPermitted,
        UnwrapStep::ReleaseMode,
    );
}

/// An item whose WRAPPED_DEK names `key` at version 1.
fn item_for_key(key: KeyId) -> UnwrapItem {
    item(
        kc_ok(),
        wd_bytes(&WrappedDek {
            key_id: key,
            ..wd()
        }),
    )
}

#[test]
fn ct_kms_06_unwrap_key_version_items() {
    let mut v = pool_state();
    let a = scope_a();
    // Another namespace holds a key with this ID; this namespace does not.
    v.versions.push((
        scope_b(),
        version_view(
            kref(scope_b(), KeyPurpose::ObjectRecord, kid(0x91), 1),
            KeyVersionState::Active,
        ),
    ));
    let same_ns_other_purpose = kref(a, KeyPurpose::Fingerprint, kid(0x92), 1);
    v.versions.push((
        a,
        version_view(same_ns_other_purpose, KeyVersionState::Active),
    ));
    for (b, state) in [
        (0x93, KeyVersionState::Revoked),
        (0x94, KeyVersionState::Retired),
        (0x95, KeyVersionState::DecryptOnly),
        (0x96, KeyVersionState::DestroyPending),
    ] {
        v.versions.push((
            a,
            version_view(kref(a, KeyPurpose::ObjectRecord, kid(b), 1), state),
        ));
    }
    // (g) CT-KEY-09 unit part: another namespace's key ID is indistinguishable from a missing one.
    let foreign = unwrapped(&v, &unwrap(vec![item_for_key(kid(0x91))]));
    let missing = unwrapped(&v, &unwrap(vec![item_for_key(kid(0x90))]));
    assert_eq!(foreign, missing);
    item_refused(
        &v,
        item_for_key(kid(0x91)),
        KeyStatus::KeyUnavailable,
        UnwrapStep::KeyVersion,
    );
    // (g) a key of this namespace with another purpose.
    item_refused(
        &v,
        item_for_key(kid(0x92)),
        KeyStatus::NamespaceMismatch,
        UnwrapStep::KeyVersion,
    );
    // (g) refusing states.
    item_refused(
        &v,
        item_for_key(kid(0x93)),
        KeyStatus::KeyRevoked,
        UnwrapStep::KeyVersion,
    );
    for b in [0x94, 0x96] {
        item_refused(
            &v,
            item_for_key(kid(b)),
            KeyStatus::KeyUnavailable,
            UnwrapStep::KeyVersion,
        );
    }
    // PRESERVE: a DecryptOnly version still unwraps (SEAM-22 §3.7), bound to that version's key.
    let out = unwrapped(&v, &unwrap(vec![item_for_key(kid(0x95))]));
    let g = out[0].as_ref().unwrap();
    assert_eq!(g.key, kref(a, KeyPurpose::ObjectRecord, kid(0x95), 1));
    assert_eq!(
        g.wrap_context.to_bytes(),
        expected_context(kid(0x95), 1, 1).to_bytes()
    );
}

// ---- same-profile rewrap (SEAM-22 0.5 §3.10 "Same-profile rewrap") --------------------------------------------

/// After a rotation: version 1 of the baseline key is `DecryptOnly` (the rewrap source) and version 2 is `Active`
/// (the target); the policy allows both release modes.
fn rewrap_state() -> TestState {
    let mut v = pool_state();
    v.versions[0].1.state = KeyVersionState::DecryptOnly;
    v.versions.push((
        scope_a(),
        version_view(
            kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 2),
            KeyVersionState::Active,
        ),
    ));
    v
}
fn rw_item(key_context: [u8; 40], wrapped_dek_value: Vec<u8>) -> RewrapItem {
    RewrapItem {
        key_context,
        wrapped_dek_value,
    }
}
fn rw_ok() -> RewrapItem {
    rw_item(kc_ok(), wd_ok())
}
/// A rewrap by storage to version `to`; `mode` is set to a value the item does not use, because it is not read.
fn rewrap(to: u64, items: Vec<RewrapItem>) -> LeaseProposal {
    LeaseProposal {
        kind: LeaseKind::Rewrap {
            to: KeyVersion::new(to).unwrap(),
            items,
        },
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        requested_ttl_ms: 0,
        ..proposal()
    }
}
/// The context the KMS must bind, built field by field from the test's facts.
fn ctx(key: KeyId, version: u64, wrap_alg: WrapAlg) -> WrapContext {
    WrapContext::new(WrapContextFields {
        scope: scope_a(),
        bep: bep_a(),
        security_domain: Some(sd()),
        purpose: KeyPurpose::ObjectRecord,
        key_version: KeyVersion::new(version).unwrap(),
        key_id: key,
        suite_code: SUITE_AES_256_GCM,
        suite_version: 1,
        wrap_alg,
    })
    .unwrap()
}
#[track_caller]
fn rewrapped(view: &TestState, p: &LeaseProposal) -> Vec<Result<RewrapGrant, RewrapRefusal>> {
    match decide_lease(view, p) {
        LeaseDecision::Rewrapped {
            items,
            issued,
            audit,
        } => {
            assert_eq!(issued, view.applying().0);
            assert_eq!(audit, AuditIndex(99));
            items
        }
        other => panic!("expected a rewrap decision, got {other:?}"),
    }
}
/// The bad item is decided beside a valid one in the same request, which must still be granted.
#[track_caller]
fn rw_refused(view: &TestState, to: u64, bad: RewrapItem, status: KeyStatus, step: RewrapStep) {
    let out = rewrapped(view, &rewrap(to, vec![rw_ok(), bad]));
    assert_eq!(out.len(), 2);
    assert!(
        out[0].is_ok(),
        "the valid item must still be granted: {:?}",
        out[0]
    );
    assert_eq!(out[1], Err(RewrapRefusal { status, step }));
}
/// A rewrap item whose WRAPPED_DEK names `key` at `version`.
fn rw_for_key(key: KeyId, version: u64) -> RewrapItem {
    rw_item(
        kc_ok(),
        wd_bytes(&WrappedDek {
            key_id: key,
            key_version: KeyVersion::new(version).unwrap(),
            ..wd()
        }),
    )
}

#[test]
fn ct_kms_06_rewrap_grants_move_each_dek_from_the_source_to_the_target_version() {
    let v = rewrap_state();
    let gcm = WrappedDek {
        wrap_alg: WrapAlg::Aes256GcmWrapV1,
        wrapped: vec![0x5c; 60],
        ..wd()
    };
    let out = rewrapped(
        &v,
        &rewrap(2, vec![rw_ok(), rw_item(kc_ok(), wd_bytes(&gcm))]),
    );
    for (got, alg) in out
        .iter()
        .zip([WrapAlg::Aes256KwpCtxV1, WrapAlg::Aes256GcmWrapV1])
    {
        let g = got.as_ref().unwrap();
        assert_eq!(
            g.source,
            kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 1)
        );
        assert_eq!(
            g.target,
            kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 2)
        );
        // The same lineage and construction: only the key version differs between the two contexts.
        assert_eq!(
            g.source_context.to_bytes(),
            ctx(key_id(), 1, alg).to_bytes()
        );
        assert_eq!(
            g.target_context.to_bytes(),
            ctx(key_id(), 2, alg).to_bytes()
        );
        assert_eq!(g.release_mode, ReleaseMode::PrewrappedPool);
    }
    // A mode-1 envelope is rewrapped too while the policy permits mode 1, and keeps its mode.
    let mode1 = WrappedDek {
        release_mode: ReleaseMode::LeasedWorkingKey,
        ..wd()
    };
    let out = rewrapped(&v, &rewrap(2, vec![rw_item(kc_ok(), wd_bytes(&mode1))]));
    assert_eq!(
        out[0].as_ref().unwrap().release_mode,
        ReleaseMode::LeasedWorkingKey
    );
}

#[test]
fn ct_kms_06_rewrap_whole_entry_shape() {
    let v = rewrap_state();
    let over: Vec<RewrapItem> = (0..65).map(|_| rw_ok()).collect();
    let full: Vec<RewrapItem> = (0..64).map(|_| rw_ok()).collect();
    for p in [
        LeaseProposal {
            ops: KeyOps::UNWRAP,
            ..rewrap(2, vec![rw_ok()])
        },
        LeaseProposal {
            ops: KeyOps::WRAP,
            ..rewrap(2, vec![rw_ok()])
        },
        rewrap(2, Vec::new()),
        rewrap(2, over),
        // A namespace-wide purpose holds no BEP-bound envelopes.
        LeaseProposal {
            domain: domain(scope_a(), KeyPurpose::BackupWrap),
            ..rewrap(2, vec![rw_ok()])
        },
    ] {
        denied(&v, &p, KeyStatus::ProtocolViolation, DenyRow::Proposal);
    }
    // PRESERVE: 64 items; `requested_ttl_ms` 0 and the proposal's `mode` are not read (the policy here allows only
    // pool mode, the proposal says mode 1, and the pool items are granted).
    let mut pool_only = rewrap_state();
    pool_only.policies[0].1.modes = vec![ReleaseMode::PrewrappedPool];
    let out = rewrapped(&pool_only, &rewrap(2, full));
    assert_eq!(out.len(), 64);
    assert!(out.iter().all(Result::is_ok));
}

#[test]
fn ct_kms_06_rewrap_whole_entry_rows() {
    let p = rewrap(2, vec![rw_ok()]);
    // Row 3: a suspended domain, and restore staging even for the admitted target.
    let mut v = rewrap_state();
    v.domains.get_mut(&scope_a()).unwrap().state = DomainState::Suspended;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
    let mut v = rewrap_state();
    let d = v.domains.get_mut(&scope_a()).unwrap();
    d.state = DomainState::Restoring;
    d.restore_phase = Some(RestorePhase::Staging);
    v.restore_target = true;
    denied(&v, &p, KeyStatus::NamespaceInactive, DenyRow::DomainState);
    // Row 4: a role whose allowed ops lack WRAP | UNWRAP.
    let mut v = rewrap_state();
    v.policies[0].1.allowed_roles = vec![(KmsClientRole::Storage, KeyOps::UNWRAP)];
    denied(&v, &p, KeyStatus::DeniedRole, DenyRow::Role);
    // Row 9, evidence term: possibly expired at `upper` refuses; one millisecond later is granted.
    let mut expired = p.clone();
    expired.session.evidence_expires = UnixMillis::from_millis(upper());
    denied(
        &rewrap_state(),
        &expired,
        KeyStatus::DeniedAdmission,
        DenyRow::Ttl,
    );
    let mut live = p.clone();
    live.session.evidence_expires = UnixMillis::from_millis(upper() + 1);
    assert!(rewrapped(&rewrap_state(), &live)[0].is_ok());
    // Row 12: the audit floor.
    let mut v = rewrap_state();
    v.tier = AuditReserveTier::RecoveryFloor;
    assert_eq!(
        decide_lease(&v, &p),
        LeaseDecision::Denied(
            KeyStatus::Unavailable,
            DenyDetail {
                row: DenyRow::AuditReserve,
                code: Some("TEL_AUDIT_RESERVE_FULL")
            }
        )
    );
    // PRESERVE: the same request in the rotated state.
    assert!(rewrapped(&rewrap_state(), &p)[0].is_ok());
}

#[test]
fn ct_kms_06_rewrap_key_context_and_bep_items() {
    let mut v = rewrap_state();
    let mut bad = kc_ok();
    bad[1] = 2;
    rw_refused(
        &v,
        2,
        rw_item(bad, wd_ok()),
        KeyStatus::EnvelopeInvalid,
        RewrapStep::KeyContext,
    );
    let other_purpose = KeyContext {
        purpose: KeyPurpose::ManifestAuth,
        ..kc()
    };
    rw_refused(
        &v,
        2,
        rw_item(other_purpose.to_bytes(), wd_ok()),
        KeyStatus::NamespaceMismatch,
        RewrapStep::Purpose,
    );
    let other_authority = KeyContext {
        key_provider: KeyAuthorityId::from_bytes(id16(0x0b)).unwrap(),
        ..kc()
    };
    rw_refused(
        &v,
        2,
        rw_item(other_authority.to_bytes(), wd_ok()),
        KeyStatus::NamespaceMismatch,
        RewrapStep::Authority,
    );
    // (d) the BEP named by the KEY_CONTEXT: missing and another namespace's read the same.
    let foreign = BucketEncryptionProfileId::from_bytes(id16(0xb0)).unwrap();
    let other_sd = BucketEncryptionProfileId::from_bytes(id16(0xb1)).unwrap();
    let none_suite = BucketEncryptionProfileId::from_bytes(id16(0xb2)).unwrap();
    let view = |security_domain, suite_code| BepView {
        security_domain,
        suite_code,
        suite_version: 1,
    };
    v.beps
        .push((scope_b(), foreign, view(sd(), SUITE_AES_256_GCM)));
    v.beps.push((
        scope_a(),
        other_sd,
        view(
            SecurityDomainId::from_bytes(id16(0x5e)).unwrap(),
            SUITE_AES_256_GCM,
        ),
    ));
    v.beps.push((scope_a(), none_suite, view(sd(), 0x0201)));
    let for_bep = |bep| rw_item(KeyContext { bep, ..kc() }.to_bytes(), wd_ok());
    let missing = BucketEncryptionProfileId::from_bytes(id16(0xbf)).unwrap();
    for bep in [missing, foreign, other_sd] {
        rw_refused(
            &v,
            2,
            for_bep(bep),
            KeyStatus::NamespaceMismatch,
            RewrapStep::Profile,
        );
    }
    rw_refused(
        &v,
        2,
        for_bep(none_suite),
        KeyStatus::EnvelopeInvalid,
        RewrapStep::Profile,
    );
}

#[test]
fn ct_kms_06_rewrap_wrapped_dek_items() {
    let v = rewrap_state();
    let mut truncated = wd_ok();
    truncated.truncate(50);
    rw_refused(
        &v,
        2,
        rw_item(kc_ok(), truncated),
        KeyStatus::EnvelopeInvalid,
        RewrapStep::WrappedDek,
    );
    let mut unknown = wd_ok();
    unknown.extend_from_slice(&[0x00, 0x04, 0x00, 0x00]);
    rw_refused(
        &v,
        2,
        rw_item(kc_ok(), unknown),
        KeyStatus::EnvelopeInvalid,
        RewrapStep::WrappedDek,
    );
    // (f) row 8: a mode-1 envelope when the policy no longer permits mode 1 (granted above when it does).
    let mut pool_only = rewrap_state();
    pool_only.policies[0].1.modes = vec![ReleaseMode::PrewrappedPool];
    let mode1 = WrappedDek {
        release_mode: ReleaseMode::LeasedWorkingKey,
        ..wd()
    };
    rw_refused(
        &pool_only,
        2,
        rw_item(kc_ok(), wd_bytes(&mode1)),
        KeyStatus::ModeNotPermitted,
        RewrapStep::ReleaseMode,
    );
}

#[test]
fn ct_kms_06_rewrap_moves_only_forward() {
    let mut v = rewrap_state();
    // Version 3 Active too, so `to = 3` is a valid target for the v2 item below if direction allowed it.
    v.versions.push((
        scope_a(),
        version_view(
            kref(scope_a(), KeyPurpose::ObjectRecord, key_id(), 3),
            KeyVersionState::Active,
        ),
    ));
    // `to` equal to the source version, and earlier than it.
    let out = rewrapped(&v, &rewrap(1, vec![rw_for_key(key_id(), 1)]));
    assert_eq!(
        out[0],
        Err(RewrapRefusal {
            status: KeyStatus::ProtocolViolation,
            step: RewrapStep::Direction
        })
    );
    let out = rewrapped(&v, &rewrap(1, vec![rw_for_key(key_id(), 2)]));
    assert_eq!(
        out[0],
        Err(RewrapRefusal {
            status: KeyStatus::ProtocolViolation,
            step: RewrapStep::Direction
        })
    );
}

#[test]
fn ct_kms_06_rewrap_source_and_target_versions() {
    let mut v = rewrap_state();
    let a = scope_a();
    let push = |v: &mut TestState, scope: NamespaceScope, purpose, b: u8, n: u64, state| {
        v.versions
            .push((scope, version_view(kref(scope, purpose, kid(b), n), state)));
    };
    let obj = KeyPurpose::ObjectRecord;
    // Another namespace holds key 0x91 (v1 DecryptOnly, v2 Active); this namespace does not.
    push(
        &mut v,
        scope_b(),
        obj,
        0x91,
        1,
        KeyVersionState::DecryptOnly,
    );
    push(&mut v, scope_b(), obj, 0x91, 2, KeyVersionState::Active);
    // A key of this namespace with another purpose.
    push(
        &mut v,
        a,
        KeyPurpose::Fingerprint,
        0x92,
        1,
        KeyVersionState::DecryptOnly,
    );
    // Sources in refusing states, each with an Active v2.
    for (b, state) in [
        (0x93, KeyVersionState::Revoked),
        (0x94, KeyVersionState::Retired),
        (0x97, KeyVersionState::Active),
    ] {
        push(&mut v, a, obj, b, 1, state);
        push(&mut v, a, obj, b, 2, KeyVersionState::Active);
    }
    // Targets: missing (0x98), DecryptOnly (0x99), Revoked (0x9a); each source is a valid DecryptOnly v1.
    push(&mut v, a, obj, 0x98, 1, KeyVersionState::DecryptOnly);
    for (b, state) in [
        (0x99, KeyVersionState::DecryptOnly),
        (0x9a, KeyVersionState::Revoked),
    ] {
        push(&mut v, a, obj, b, 1, KeyVersionState::DecryptOnly);
        push(&mut v, a, obj, b, 2, state);
    }
    let src = RewrapStep::Source;
    let tgt = RewrapStep::Target;
    // (h) CT-KEY-09 unit part: another namespace's source key reads exactly like a missing one.
    let foreign = rewrapped(&v, &rewrap(2, vec![rw_for_key(kid(0x91), 1)]));
    let missing = rewrapped(&v, &rewrap(2, vec![rw_for_key(kid(0x90), 1)]));
    assert_eq!(foreign, missing);
    for (b, status, step) in [
        (0x91, KeyStatus::KeyUnavailable, src),
        (0x92, KeyStatus::NamespaceMismatch, src),
        (0x93, KeyStatus::KeyRevoked, src),
        (0x94, KeyStatus::KeyUnavailable, src),
        // §3.7: an Active version is not a rewrap source.
        (0x97, KeyStatus::KeyUnavailable, src),
        (0x98, KeyStatus::KeyUnavailable, tgt),
        (0x99, KeyStatus::KeyUnavailable, tgt),
        (0x9a, KeyStatus::KeyRevoked, tgt),
    ] {
        rw_refused(&v, 2, rw_for_key(kid(b), 1), status, step);
    }
}

// ---- S4.15 MV-a: the metadata-value working key -----------------------------------------------------------------

/// S4.15 MV-a (SEAM-22 §3.10 rows 4, 6, 8). A `metadata-value` domain holds a KEK and a working-key lineage. ALLOW: a
/// storage `leased-working-key` proposal for the current version is granted on the working key, never the KEK.
/// DENY: an admitted lb declaring `lb` (configured with an ingress purpose, and listed by the policy) is refused at row 4
/// (SEAM-15 INV-KEY-09: `metadata-value` is never an lb purpose); a `prewrapped-pool` proposal on the domain is refused
/// at row 8 (its policy admits only `leased-working-key`).
#[test]
fn ct_kms_06_metadata_value_working_key_by_class_and_role() {
    let a = scope_a();
    let mv = domain(a, KeyPurpose::MetadataValue);
    let kek = kref(
        a,
        KeyPurpose::MetadataValue,
        KeyId::from_bytes(id16(0x6c)).unwrap(),
        1,
    );
    let wk = kref(
        a,
        KeyPurpose::MetadataValue,
        KeyId::from_bytes(id16(0x6d)).unwrap(),
        1,
    );
    let seal_open = KeyOps::SEAL.union(KeyOps::OPEN);
    let mut v = baseline();
    v.policies.push((
        mv,
        PolicyView {
            allowed_roles: vec![
                (KmsClientRole::Storage, seal_open),
                (KmsClientRole::Lb, seal_open),
            ],
            ..policy_view()
        },
    ));
    v.current
        .push((mv, version_view(kek, KeyVersionState::Active)));
    v.current_working
        .push((mv, version_view(wk, KeyVersionState::Active)));
    v.versions
        .push((a, version_view(kek, KeyVersionState::Active)));
    v.versions
        .push((a, version_view(wk, KeyVersionState::Active)));
    let p = |mode| LeaseProposal {
        domain: mv,
        selector: KeySelector::CurrentForWrite,
        ops: KeyOps::SEAL,
        mode,
        ..proposal()
    };
    // ALLOW
    let (rec, _) = granted(&v, &p(ReleaseMode::LeasedWorkingKey));
    assert_eq!(rec.key, wk, "the working key, not the KEK");
    assert_eq!(rec.mode, ReleaseMode::LeasedWorkingKey);
    // DENY: the lb
    let mut lb = p(ReleaseMode::LeasedWorkingKey);
    lb.session.recipient.admitted_role = ServiceRole::Lb;
    lb.session.recipient.role = KmsClientRole::Lb;
    let mut vl = v.clone();
    vl.lb_configured = vec![KeyPurpose::AuditSeal];
    denied(&vl, &lb, KeyStatus::DeniedRole, DenyRow::Role);
    // DENY: pool mode on the working-key domain
    denied(
        &v,
        &p(ReleaseMode::PrewrappedPool),
        KeyStatus::ModeNotPermitted,
        DenyRow::Mode,
    );
}
