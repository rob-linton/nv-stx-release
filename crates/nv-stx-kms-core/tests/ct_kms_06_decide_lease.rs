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
    AuditIndex, AuditReserveTier, BepView, DenyDetail, DenyRow, DomainState, DomainView,
    KeyVersionState, LeaseDecision, LeaseKind, LeaseProposal, LeaseRecord, LeaseState, PolicyView,
    PoolInfo, Recipient, RestorePhase, RevocationSeq, SessionFacts, StateView, VersionView,
    decide_lease, renew_after,
};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeySelector, KeyTransportReport, KeyTransportReportParts, KxClass,
    TransportKind,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{InstanceGeneration, KeyPolicyGeneration, TimePolicyGeneration};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyId, KeyRequestId,
    KmsMemberId, LeaseId, NamespaceId, NodeId, SecurityDomainId, TenantId,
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
    versions: Vec<(NamespaceScope, VersionView)>,
    leases: Vec<(NamespaceScope, LeaseRecord)>,
    assigned: bool,
    lb_configured: Vec<KeyPurpose>,
    restore_target: bool,
    beps: Vec<(NamespaceScope, BucketEncryptionProfileId, BepView)>,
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
            },
        )],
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
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        self.current
            .iter()
            .find(|(d, _)| d == domain)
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
}

fn granted(view: &TestState, p: &LeaseProposal) -> (LeaseRecord, u32) {
    match decide_lease(view, p) {
        LeaseDecision::Granted {
            record,
            renew_after_ms,
        } => (*record, renew_after_ms),
        LeaseDecision::Denied(s, d) => panic!("expected a grant, got {s:?} {d:?}"),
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
