//! Tests of the op 0x0225 handler through [`handle_destroy`] on a real redb store (SEAM-22 §3.19, §3.20; WP-D3-14
//! task 6 slice 2; CT-KMS-19 unit part): the allow walk to `Destroyed` and back from a reopened store, both cancels,
//! one deny per guard through the handler, the tenancy and role denies, and every deny leaves the record unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode, SigAlg};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{
    InstanceGeneration, KeyPolicyGeneration, RecoveryGeneration, TimePolicyGeneration,
};
use nv_stx_types::id::{
    AdmissionId, CustodyProviderId, InstanceId, KeyAuthorityId, KeyHierarchyId, KeyId,
    KeyRequestId, KmsApprovalId, KmsBackupId, KmsMemberId, LeaseId, NamespaceId, NodeId,
    PrincipalId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

use super::*;
use crate::destroy::{
    COOLING_DAYS_DEFAULT, DestroyReason, DestroyRefusal, KeyRetentionClearanceView,
};
use crate::hierarchy::{Id16, KEY_LEN};
use crate::policy::{
    AuditIndex, AuditReserveTier, DomainState, KeyVersionState, LeaseRecord, LeaseState, Recipient,
    RevocationSeq,
};
use crate::seal::manifest::{PinnedKey, ReleaseFloor};
use crate::secret_memory::SecretArena;
use crate::state::ausk::{AUSK_SLOT_LEN, AuskSigner, AuthoritySigner};
use crate::state::records::{
    AuthorityRecord, DestroyStage, KeyClass, KeyMaterialRef, KeyPolicyRecord, KeyVersionRecord,
    MAX_SEAL_NONCES, NamespaceKeyDomainRecord, OfficerPolicy, PolicyPool, PolicyRate,
    RevocationClass, RevocationReason, RevocationRecord, TrustDomain, VersionSealLog,
    WRAP_ALG_KMS_KWP_CTX_V1,
};
use crate::state::store::{
    AdmittedNonce, EntryContext, LineageCreate, OpenOptions, STORE_FILE, SekSource, Store,
    StoreError, VersionCreate, ViewContext, WithFirstUseBep, destroy_commitment,
};

// ---- fixtures -----------------------------------------------------------------------------------------------

const T0: i64 = 1_793_577_600_000;
const DAY: i64 = 86_400_000;
/// Every entry's interval is `[lower, lower + WIDTH]`.
const WIDTH: i64 = 1500;
/// A distinctive wrapped-key blob for each version.
const BLOB: [u8; 40] = [0xa5; 40];

fn id16(b: u8) -> [u8; 16] {
    [b; 16]
}
fn profile(id: &str) -> ProfileRef {
    ProfileRef {
        id: id.parse().unwrap(),
        version: 1,
    }
}
/// The caller's namespace.
fn scope_a() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x55)).unwrap(),
    }
}
/// Another tenant's namespace.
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
fn kdomain(s: NamespaceScope) -> KeyDomain {
    KeyDomain::new(s, Some(sd()), KeyPurpose::ObjectRecord).unwrap()
}
/// The caller's lineage.
fn kid_a() -> KeyId {
    KeyId::from_bytes(id16(0x6b)).unwrap()
}
/// The other tenant's lineage.
fn kid_b() -> KeyId {
    KeyId::from_bytes(id16(0x6c)).unwrap()
}
fn v(n: u64) -> KeyVersion {
    KeyVersion::new(n).unwrap()
}
fn kref(s: NamespaceScope, kid: KeyId, n: u64) -> KeyRef {
    KeyRef::new(authority(), kdomain(s), kid, v(n))
}
fn target(kid: KeyId, n: u64) -> KeyVersionTarget {
    KeyVersionTarget {
        key_id: kid,
        version: v(n),
    }
}
fn member() -> KmsMemberId {
    KmsMemberId::from_bytes(id16(0x70)).unwrap()
}
fn provider() -> CustodyProviderId {
    CustodyProviderId::from_bytes(id16(0x71)).unwrap()
}
fn node() -> NodeId {
    NodeId::from_bytes(id16(0x11)).unwrap()
}
fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(b)).unwrap()
}
fn requester() -> PrincipalId {
    principal(0xa0)
}
fn admin(n: u8) -> PrincipalId {
    principal(0xb0 + n)
}
fn now(lower: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(lower + WIDTH),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(42).unwrap(),
        node(),
    )
    .unwrap()
}
fn software(sv: u32) -> ReleaseFloor {
    ReleaseFloor {
        artifact_name: "nv-stx-kms".to_owned(),
        security_version: sv,
    }
}
fn opts() -> OpenOptions {
    OpenOptions::new(authority(), software(5))
}

struct TestSek([u8; KEY_LEN]);
impl SekSource for TestSek {
    fn with_current(&self, f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool {
        f(1, &self.0);
        true
    }
    fn with_generation(&self, generation: u32, f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool {
        if generation != 1 {
            return false;
        }
        f(&self.0);
        true
    }
}
fn sek() -> Arc<dyn SekSource> {
    Arc::new(TestSek([0x3c; KEY_LEN]))
}
fn ausk() -> &'static Arc<AuskSigner> {
    static A: OnceLock<Arc<AuskSigner>> = OnceLock::new();
    A.get_or_init(|| {
        let arena = SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap();
        Arc::new(AuskSigner::generate(&arena, Id16([0xa5; 16])).unwrap())
    })
}
fn pin() -> PinnedKey<'static> {
    PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk().key_id(),
        public_key: ausk().public_key(),
    }
}
fn signer() -> Arc<dyn AuthoritySigner> {
    ausk().clone()
}

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-admin-{}-{tag}-{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn authority_rec() -> AuthorityRecord {
    AuthorityRecord {
        authority_id: authority(),
        epoch: 1,
        trust_domain: TrustDomain::new("dev-fsp01").unwrap(),
        custody: profile("kms-custody-colocated-dev"),
        admitted_transport: [profile("hybrid-kms")].into_iter().collect(),
        officers: OfficerPolicy {
            share_count: 1,
            threshold: 1,
            recovery_generation: RecoveryGeneration::new(1).unwrap(),
        },
        sek_generation: 1,
        min_software: software(5),
        ausk_public: vec![vec![0x30; 8]],
        genesis_approval: KmsApprovalId::from_bytes(id16(0x74)).unwrap(),
    }
}
fn domain_rec(s: NamespaceScope) -> NamespaceKeyDomainRecord {
    NamespaceKeyDomainRecord {
        scope: s,
        hierarchy_id: KeyHierarchyId::from_bytes(id16(0x64)).unwrap(),
        state: DomainState::Active,
        custody: profile("kms-custody-colocated-dev"),
        required_transport: profile("hybrid-kms"),
        revocation_class: RevocationClass::Standard,
        recovery_generation: RecoveryGeneration::new(1).unwrap(),
        nrk: kref(s, KeyId::from_bytes(id16(0x01)).unwrap(), 1),
        nrsk: kref(s, KeyId::from_bytes(id16(0x02)).unwrap(), 1),
        security_domains: [sd()].into_iter().collect(),
        provider: provider(),
        restore: None,
        created: AuditIndex(1),
        state_stamp: AuthorityStamp::new(1, 1, member()),
    }
}
fn policy_rec(s: NamespaceScope, generation: u64, destroy_approvals: u8) -> KeyPolicyRecord {
    KeyPolicyRecord {
        domain: kdomain(s),
        policy_generation: KeyPolicyGeneration::new(generation).unwrap(),
        allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
        modes: vec![ReleaseMode::LeasedWorkingKey],
        export_permitted: true,
        all_secrets_in_hsm: false,
        max_ttl_ms: 900_000,
        revocation_class: RevocationClass::Standard,
        confirm_within_ms: 0,
        rate: PolicyRate {
            leases_per_s: 200,
            unwraps_per_s: 2000,
            burst: 800,
        },
        pool: PolicyPool {
            target: 64,
            refill_at: 16,
            max_batch: 256,
        },
        required_transport: profile("hybrid-kms"),
        wrap_algs: [0x0001].into_iter().collect(),
        destroy_approvals,
        not_before: UnixMillis::from_millis(T0 - 1),
        not_after: UnixMillis::from_millis(T0 + 365 * DAY),
        signatures: Vec::new(),
    }
}
fn lease_on(key: KeyRef, id: u8, lower: i64, ttl_ms: u32) -> LeaseRecord {
    LeaseRecord {
        lease_id: LeaseId::from_bytes(id16(id)).unwrap(),
        key,
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        recipient: Recipient {
            node_id: node(),
            admitted_role: ServiceRole::Storage,
            role: KmsClientRole::Storage,
            instance_id: InstanceId::from_bytes(id16(0x2b)).unwrap(),
            instance_generation: InstanceGeneration::new(1).unwrap(),
            admission_id: AdmissionId::from_bytes(id16(0x19)).unwrap(),
            client_spki_sha256: [0x5a; 32],
        },
        request_id: KeyRequestId::from_bytes(id16(0x63)).unwrap(),
        issued: AuthorityStamp::new(1, 9, member()),
        issued_at: now(lower),
        ttl_ms,
        renewals: 0,
        state: LeaseState::Active,
        revocation_seq_at_issue: RevocationSeq(0),
        policy_generation: KeyPolicyGeneration::new(1).unwrap(),
        transport_digest: [0x0d; 32],
        pool: None,
        audit: AuditIndex(9),
    }
}

/// A store with, in the caller's namespace A: v1 `Retired`, v2 `Revoked`, v3 `Active` (policy `destroy_approvals`
/// 2); and in another tenant's namespace B: lineage `kid_b` with v1 `Retired`.
struct Bed {
    dir: TempDir,
    store: Option<Store>,
    seq: Cell<u64>,
}

impl Bed {
    fn new(tag: &str) -> Bed {
        let dir = TempDir::new(tag);
        let store = Store::genesis(dir.path(), &opts(), &[pin()], sek(), signer()).unwrap();
        let bed = Bed {
            dir,
            store: Some(store),
            seq: Cell::new(0),
        };
        let s = bed.store();
        s.init_authority(&bed.entry(T0 - DAY), &authority_rec())
            .unwrap();
        for (scope, kid, versions) in [(scope_a(), kid_a(), 3), (scope_b(), kid_b(), 2)] {
            s.ensure_domain(&bed.entry(T0 - DAY), &domain_rec(scope))
                .unwrap();
            s.put_policy(&bed.entry(T0 - DAY), &policy_rec(scope, 1, 2))
                .unwrap();
            s.create_lineage(
                &bed.entry(T0 - DAY),
                &LineageCreate {
                    key_id: kid,
                    domain: kdomain(scope),
                    class: KeyClass::Kek,
                    parent: None,
                    provider: provider(),
                    rotation: None,
                },
            )
            .unwrap();
            for _ in 0..versions {
                s.add_version(
                    &bed.entry(T0 - DAY),
                    &scope,
                    &kid,
                    &VersionCreate {
                        material: KeyMaterialRef::Software {
                            blob: BLOB.to_vec(),
                        },
                        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                        wrapped_under: None,
                        export_permitted: true,
                    },
                )
                .unwrap();
            }
            s.transition_version(
                &bed.entry(T0 - DAY),
                &scope,
                &kid,
                v(1),
                KeyVersionState::Retired,
                None,
            )
            .unwrap();
        }
        s.transition_version(
            &bed.entry(T0 - DAY),
            &scope_a(),
            &kid_a(),
            v(2),
            KeyVersionState::Revoked,
            Some(RevocationReason::KeyCompromised),
        )
        .unwrap();
        bed
    }

    fn store(&self) -> &Store {
        self.store.as_ref().unwrap()
    }

    /// The next entry, its interval starting at `lower`.
    fn entry(&self, lower: i64) -> EntryContext {
        let i = self.seq.get() + 1;
        self.seq.set(i);
        EntryContext {
            stamp: AuthorityStamp::new(1, i, member()),
            audit: AuditIndex(i),
            now: now(lower),
        }
    }

    fn rec_in(&self, scope: NamespaceScope, kid: KeyId, n: u64) -> KeyVersionRecord {
        let view = self
            .store()
            .view(ViewContext {
                entry: self.entry(T0),
                audit_tier: AuditReserveTier::Normal,
            })
            .unwrap();
        view.version_record(&scope, &kid, v(n)).unwrap().unwrap()
    }

    fn rec(&self, n: u64) -> KeyVersionRecord {
        self.rec_in(scope_a(), kid_a(), n)
    }

    /// A key admin of namespace A acting at `lower`, with every external fact passing for `kref(A, kid_a, n)`.
    fn ctx(&self, who: PrincipalId, n: u64, lower: i64) -> AdminContext {
        AdminContext {
            principal: who,
            roles: [AdminRole::NamespaceKeyAdmin].into_iter().collect(),
            scope: scope_a(),
            entry: self.entry(lower),
            clearance: Ok(KeyRetentionClearanceView {
                namespace: scope_a(),
                key_version: kref(scope_a(), kid_a(), n),
                checked_protection_generation_watermark: 17,
                data_backups: crate::destroy::BackupDependencyRead::None,
            }),
            backup_key_dependencies: 0,
            retained_kms_backups: 0,
            leader_change_lease_floor: None,
            retention_strict: false,
        }
    }

    /// Handles `op` for `ctx` through the public entry point, sealed as `verify_admin_request` would seal it, with an
    /// expiry no entry of these tests reaches (the expiry itself is tested in `wire`).
    fn run(&mut self, ctx: &AdminContext, op: DestroyOp) -> Result<DestroyOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let verified = VerifiedAdminRequest::seal(ctx.clone(), op, u64::MAX, nonce);
        handle_destroy(self.store.as_mut().unwrap(), verified)
    }

    /// The admitted nonce of `ctx` (as `verify_admin_request` makes one; one per entry, so one per context) judged at
    /// `ctx`'s entry time, live until `until`.
    fn admitted(&self, ctx: &AdminContext, until: u64) -> AdmittedNonce {
        let n = ctx.entry.audit.0;
        let mut nonce = [0x6e; 16];
        nonce[8..].copy_from_slice(&n.to_be_bytes());
        AdmittedNonce {
            nonce,
            expires_ms: until,
            high_water_ms: u64::try_from(ctx.entry.now.upper().as_millis()).unwrap(),
        }
    }

    /// The seal-nonce log of v`n` in namespace A.
    fn log(&self, n: u64) -> Option<VersionSealLog> {
        self.store().seal_log(&scope_a(), &kid_a(), v(n))
    }

    /// Which logged nonces of v`n` the raw file still holds.
    fn nonces_present(&self, log: &VersionSealLog) -> Vec<bool> {
        log.nonces.iter().map(|n| self.file_has(n)).collect()
    }

    /// The oracle of H3: a raw read of the redb file (not the store API) searched for `needle`.
    fn file_has(&self, needle: &[u8]) -> bool {
        let file = std::fs::read(self.dir.path().join(STORE_FILE)).unwrap();
        file.windows(needle.len()).any(|w| w == needle)
    }

    /// Asserts `op` is refused with `code` and changes neither the version record nor any other version.
    #[track_caller]
    fn denied(&mut self, ctx: &AdminContext, op: DestroyOp, n: u64, code: &str) -> AdminRefusal {
        let before: Vec<_> = (1..=3).map(|k| self.rec(k)).collect();
        let foreign = self.rec_in(scope_b(), kid_b(), 1);
        let err = self.run(ctx, op).unwrap_err();
        assert_eq!(err.code(), Some(code), "{err:?}");
        let after: Vec<_> = (1..=3).map(|k| self.rec(k)).collect();
        assert_eq!(before, after, "a refusal writes nothing (v{n})");
        assert_eq!(foreign, self.rec_in(scope_b(), kid_b(), 1));
        err
    }

    fn reopen(&mut self) {
        drop(self.store.take());
        self.store =
            Some(Store::open(self.dir.path(), &opts(), &[pin()], sek(), signer()).unwrap());
        assert!(self.dir.path().join(STORE_FILE).exists());
    }

    /// Request (pending), approvals by admins 1 and 2, then Request again: v`n` is `DestroyPending` at `T0`.
    fn commit(&mut self, n: u64) {
        let req = request_op(n, COOLING_DAYS_DEFAULT);
        assert!(matches!(
            self.run(&self.ctx(requester(), n, T0), req),
            Ok(DestroyOutcome::ApprovalPending { .. })
        ));
        for a in [admin(1), admin(2)] {
            self.run(&self.ctx(a, n, T0), approve_op(n, COOLING_DAYS_DEFAULT))
                .unwrap();
        }
        assert!(matches!(
            self.run(&self.ctx(requester(), n, T0), req),
            Ok(DestroyOutcome::DestroyPending { .. })
        ));
    }
}

fn reason() -> DestroyReason {
    DestroyReason::Stated(RevocationReason::KeyCompromised)
}
fn request_op(n: u64, cooling_days: u32) -> DestroyOp {
    DestroyOp::Request {
        key: target(kid_a(), n),
        reason: reason(),
        cooling_days,
    }
}
fn approve_op(n: u64, cooling_days: u32) -> DestroyOp {
    DestroyOp::Approve {
        key: target(kid_a(), n),
        reason: reason(),
        cooling_days,
    }
}
fn complete_op(n: u64) -> DestroyOp {
    DestroyOp::Complete {
        key: target(kid_a(), n),
    }
}
fn cancel_op(n: u64) -> DestroyOp {
    DestroyOp::Cancel {
        key: target(kid_a(), n),
    }
}
/// Trusted time whose lower bound is just past the end of a default cooling period that committed at `T0`
/// (`requested_at` is that entry's upper bound, `T0 + WIDTH`).
const AFTER_COOLING: i64 = T0 + WIDTH + 7 * DAY + 1;

// ---- allow ----------------------------------------------------------------------------------------------------

#[test]
fn allow_walk_request_approve_commit_complete_and_reopen() {
    let mut bed = Bed::new("walk");
    let before = bed.rec(1);
    assert_eq!(before.state, KeyVersionState::Retired);

    // Request #1: every guard but guard 5 passes, so the request waits for approvals; the state is unchanged.
    let out = bed
        .run(
            &bed.ctx(requester(), 1, T0),
            request_op(1, COOLING_DAYS_DEFAULT),
        )
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::ApprovalPending {
            counted: 0,
            required: 2
        }
    );
    let r = bed.rec(1);
    assert_eq!(r.state, KeyVersionState::Retired);
    assert_eq!(r.state_generation, before.state_generation);
    let intent = r.destroy.clone().unwrap();
    assert_eq!(intent.stage, DestroyStage::AwaitingApprovals);
    assert_eq!(intent.requester, requester());
    // A version awaiting destruction approvals changes state only by its cancel.
    assert_eq!(
        bed.store().transition_version(
            &bed.entry(T0),
            &scope_a(),
            &kid_a(),
            v(1),
            KeyVersionState::DecryptOnly,
            None
        ),
        Err(StoreError::Conflict("destroy intent"))
    );

    // Approvals by two distinct key admins.
    for (i, a) in [admin(1), admin(2)].into_iter().enumerate() {
        let out = bed
            .run(&bed.ctx(a, 1, T0), approve_op(1, COOLING_DAYS_DEFAULT))
            .unwrap();
        assert_eq!(
            out,
            DestroyOutcome::Approved {
                counted: u32::try_from(i).unwrap() + 1,
                required: 2,
                added: true
            }
        );
    }

    // Request #2 executes: DestroyPending, cooling from the entry's trusted-time upper bound.
    let out = bed
        .run(
            &bed.ctx(requester(), 1, T0),
            request_op(1, COOLING_DAYS_DEFAULT),
        )
        .unwrap();
    let requested_at = UnixMillis::from_millis(T0 + WIDTH);
    assert_eq!(
        out,
        DestroyOutcome::DestroyPending {
            requested_at,
            cooling_ends: UnixMillis::from_millis(T0 + WIDTH + 7 * DAY),
        }
    );
    let r = bed.rec(1);
    assert_eq!(r.state, KeyVersionState::DestroyPending);
    assert_eq!(r.state_generation, before.state_generation + 1);
    let intent = r.destroy.clone().unwrap();
    assert_eq!(
        intent.stage,
        DestroyStage::Cooling {
            prior: KeyVersionState::Retired,
            requested_at,
        }
    );
    assert_eq!(
        intent.approvers.keys().copied().collect::<Vec<_>>(),
        vec![admin(1), admin(2)]
    );

    // The seal-nonce log lists every write of v1 since its creation: created Active, DecryptOnly (rotation), Retired,
    // the intent, the two approvals, the commit.
    let log = bed.log(1).unwrap();
    assert!(log.complete);
    assert_eq!(log.nonces.len(), 7);
    // Positive control of the raw-file oracle: before compaction an EARLIER copy (an approval write, not the last
    // write) is still in the file, found by its nonce.
    let earlier = bed.nonces_present(&log);
    assert!(
        earlier[4] || earlier[5],
        "an approval-write copy is in the raw file before compaction: {earlier:?}"
    );
    assert!(earlier[6], "the live copy is in the raw file");

    // Complete after cooling: Destroyed, the blob replaced by its commitment, the intent cleared.
    let out = bed
        .run(&bed.ctx(requester(), 1, AFTER_COOLING), complete_op(1))
        .unwrap();
    let commitment = destroy_commitment(&kref(scope_a(), kid_a(), 1), &BLOB);
    let DestroyOutcome::Destroyed {
        commitment: got,
        erasure,
    } = out
    else {
        panic!("not destroyed: {out:?}");
    };
    assert_eq!(got, commitment);
    // The destroyed record's own write holds no material and is not logged; the log is kept for a later re-check.
    assert_eq!(bed.log(1), Some(log.clone()));
    // LiveDestroyed only when no logged nonce is left in the raw file; otherwise PendingCompaction and the raw scan
    // still finds one. Whichever the file shows, never both.
    let left = bed.nonces_present(&log);
    match erasure {
        ErasureState::LiveDestroyed => {
            assert!(
                left.iter().all(|p| !p),
                "LiveDestroyed with a copy in the file: {left:?}"
            );
        }
        ErasureState::PendingCompaction { kms_backup_ids } => {
            assert!(
                left.iter().any(|p| *p),
                "PendingCompaction over a clean file"
            );
            assert!(kms_backup_ids.is_empty());
        }
        other => panic!("unexpected erasure state {other:?}"),
    }
    assert_ne!(commitment, [0; 32]);
    let destroyed = bed.rec(1);
    assert_eq!(destroyed.state, KeyVersionState::Destroyed);
    assert_eq!(destroyed.material, KeyMaterialRef::Destroyed { commitment });
    assert_eq!(destroyed.destroy, None);
    assert_eq!(destroyed.state_generation, before.state_generation + 2);

    // The record reads back from a reopened store; the other versions are untouched.
    bed.reopen();
    assert_eq!(bed.rec(1), destroyed);
    assert_eq!(bed.store().verify_records().map(|n| n > 0), Ok(true));
    assert_eq!(bed.rec(2).state, KeyVersionState::Revoked);
    assert_eq!(bed.rec(3).state, KeyVersionState::Active);
    // Destroyed is final: a new request and a second completion are refused by guard 1.
    let err = bed.denied(
        &bed.ctx(requester(), 1, AFTER_COOLING),
        complete_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
    assert_eq!(
        err,
        AdminRefusal::Guard(DestroyRefusal::VersionState(KeyVersionState::Destroyed))
    );
}

/// Commits and completes v1 (the cooling of `Bed::commit`), returning the erasure state.
fn destroy_v1(bed: &mut Bed) -> ErasureState {
    bed.commit(1);
    match bed
        .run(&bed.ctx(requester(), 1, AFTER_COOLING), complete_op(1))
        .unwrap()
    {
        DestroyOutcome::Destroyed { erasure, .. } => erasure,
        other => panic!("not destroyed: {other:?}"),
    }
}

#[test]
fn deny_an_incomplete_seal_log_is_never_reported_erased() {
    // A log whose flag is cleared (as for a version that lived before the log): PendingCompaction even though no
    // listed nonce is left in the file after compaction.
    let mut bed = Bed::new("log-incomplete");
    bed.commit(1);
    let mut log = bed.log(1).unwrap();
    log.complete = false;
    bed.store()
        .set_seal_log(&bed.entry(T0 + DAY), &scope_a(), &kid_a(), v(1), Some(&log))
        .unwrap();
    let erasure = match bed
        .run(&bed.ctx(requester(), 1, AFTER_COOLING), complete_op(1))
        .unwrap()
    {
        DestroyOutcome::Destroyed { erasure, .. } => erasure,
        other => panic!("not destroyed: {other:?}"),
    };
    assert_eq!(
        bed.nonces_present(&log),
        vec![false; log.nonces.len()],
        "every listed nonce is gone"
    );
    assert_eq!(
        erasure,
        ErasureState::PendingCompaction {
            kms_backup_ids: vec![]
        }
    );
}

#[test]
fn deny_a_version_from_before_the_seal_log_is_never_reported_erased() {
    // No log at all for v1 (its earlier writes were never logged): the next write starts an incomplete log.
    let mut bed = Bed::new("log-legacy");
    bed.store()
        .set_seal_log(&bed.entry(T0 - DAY), &scope_a(), &kid_a(), v(1), None)
        .unwrap();
    assert_eq!(bed.log(1), None);
    let erasure = destroy_v1(&mut bed);
    let log = bed.log(1).unwrap();
    assert!(!log.complete);
    assert_eq!(log.nonces.len(), 4, "intent, two approvals, commit");
    assert_eq!(
        erasure,
        ErasureState::PendingCompaction {
            kms_backup_ids: vec![]
        }
    );
}

#[test]
fn deny_an_overflowing_seal_log_is_never_reported_erased() {
    let mut bed = Bed::new("log-overflow");
    let full = VersionSealLog {
        complete: true,
        nonces: vec![[0x5a; 12]; MAX_SEAL_NONCES],
    };
    bed.store()
        .set_seal_log(
            &bed.entry(T0 - DAY),
            &scope_a(),
            &kid_a(),
            v(1),
            Some(&full),
        )
        .unwrap();
    let erasure = destroy_v1(&mut bed);
    let log = bed.log(1).unwrap();
    assert!(
        !log.complete,
        "the write past the bound marks it incomplete"
    );
    assert_eq!(log.nonces, full.nonces, "nothing listed is dropped");
    assert_eq!(
        erasure,
        ErasureState::PendingCompaction {
            kms_backup_ids: vec![]
        }
    );
}

#[test]
fn allow_cancel_returns_to_the_prior_state() {
    let mut bed = Bed::new("cancel");
    // From Cooling, a Retired version returns to Retired.
    bed.commit(1);
    let out = bed
        .run(&bed.ctx(admin(3), 1, T0 + DAY), cancel_op(1))
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Cancelled {
            state: KeyVersionState::Retired
        }
    );
    let r = bed.rec(1);
    assert_eq!(
        (r.state, r.destroy.clone()),
        (KeyVersionState::Retired, None)
    );
    // A Revoked version returns to Revoked, never to Retired.
    bed.commit(2);
    assert_eq!(bed.rec(2).state, KeyVersionState::DestroyPending);
    let out = bed
        .run(&bed.ctx(requester(), 2, T0 + DAY), cancel_op(2))
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Cancelled {
            state: KeyVersionState::Revoked
        }
    );
    let r = bed.rec(2);
    assert_eq!(
        (r.state, r.destroy.clone()),
        (KeyVersionState::Revoked, None)
    );
    // From AwaitingApprovals the intent is dropped and the record is as before the request.
    let before = bed.rec(1);
    bed.run(&bed.ctx(requester(), 1, T0), request_op(1, 3))
        .unwrap();
    bed.run(&bed.ctx(admin(1), 1, T0), approve_op(1, 3))
        .unwrap();
    assert!(bed.rec(1).destroy.is_some());
    let out = bed.run(&bed.ctx(admin(2), 1, T0), cancel_op(1)).unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Cancelled {
            state: KeyVersionState::Retired
        }
    );
    assert_eq!(bed.rec(1), before);
}

const HOUR: i64 = 3_600_000;

/// The lower bound of an entry whose trusted-time upper bound is `upper`.
fn lower_for_upper(upper: i64) -> i64 {
    upper - WIDTH
}

#[test]
fn approval_expiry_is_measured_on_the_upper_bound_with_checked_arithmetic() {
    let at = UnixMillis::from_millis(T0);
    let day = 24 * HOUR;
    assert!(approvals::approval_counts(
        at,
        &now(lower_for_upper(T0 + day - 1))
    ));
    assert!(!approvals::approval_counts(
        at,
        &now(lower_for_upper(T0 + day))
    ));
    // the lower bound is still inside the day, the upper bound is not: expired (never late)
    assert!(!approvals::approval_counts(at, &now(T0 + day - 1)));
    // an end that overflows never counts
    assert!(!approvals::approval_counts(
        UnixMillis::from_millis(i64::MAX - 10),
        &now(T0)
    ));
}

#[test]
fn deny_expired_approvals_do_not_count() {
    let mut bed = Bed::new("expiry");
    let req = request_op(1, COOLING_DAYS_DEFAULT);
    bed.run(&bed.ctx(requester(), 1, T0), req).unwrap();
    for a in [admin(1), admin(2)] {
        bed.run(&bed.ctx(a, 1, T0), approve_op(1, COOLING_DAYS_DEFAULT))
            .unwrap();
    }
    // approved_at is the approving entry's trusted-time lower bound
    let intent = bed.rec(1).destroy.unwrap();
    assert_eq!(
        intent.approvers.get(&admin(1)),
        Some(&UnixMillis::from_millis(T0))
    );
    // Request #2 whose upper bound is approved_at + 24 h + 1 s: both approvals expired; no commit, nothing written
    let late = lower_for_upper(T0 + 24 * HOUR + 1000);
    let before = bed.rec(1);
    let out = bed.run(&bed.ctx(requester(), 1, late), req).unwrap();
    assert_eq!(
        out,
        DestroyOutcome::ApprovalPending {
            counted: 0,
            required: 2
        }
    );
    assert_eq!(bed.rec(1), before);
    // one fresh approval (admin 3, 23 h after T0) and two expired ones count as 1
    bed.run(
        &bed.ctx(admin(3), 1, T0 + 23 * HOUR),
        approve_op(1, COOLING_DAYS_DEFAULT),
    )
    .unwrap();
    let before = bed.rec(1);
    let out = bed.run(&bed.ctx(requester(), 1, late), req).unwrap();
    assert_eq!(
        out,
        DestroyOutcome::ApprovalPending {
            counted: 1,
            required: 2
        }
    );
    assert_eq!(bed.rec(1), before);
    assert_eq!(bed.rec(1).state, KeyVersionState::Retired);
    // the expired approvals are kept, not deleted
    assert_eq!(bed.rec(1).destroy.unwrap().approvers.len(), 3);
}

#[test]
fn allow_reapproval_after_expiry_refreshes_and_frozen_approvals_complete() {
    let mut bed = Bed::new("refresh");
    let req = request_op(1, COOLING_DAYS_DEFAULT);
    bed.run(&bed.ctx(requester(), 1, T0), req).unwrap();
    for a in [admin(1), admin(2)] {
        bed.run(&bed.ctx(a, 1, T0), approve_op(1, COOLING_DAYS_DEFAULT))
            .unwrap();
    }
    let late = lower_for_upper(T0 + 24 * HOUR + 1000);
    // admin 1 approves again after expiry: a refresh, not a duplicate no-op
    let out = bed
        .run(
            &bed.ctx(admin(1), 1, late),
            approve_op(1, COOLING_DAYS_DEFAULT),
        )
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Approved {
            counted: 1,
            required: 2,
            added: true
        }
    );
    let refreshed = bed.rec(1).destroy.unwrap();
    assert_eq!(
        refreshed.approvers.get(&admin(1)),
        Some(&UnixMillis::from_millis(late))
    );
    // a second approval while it counts is the idempotent duplicate
    let before = bed.rec(1);
    let out = bed
        .run(
            &bed.ctx(admin(1), 1, late),
            approve_op(1, COOLING_DAYS_DEFAULT),
        )
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Approved {
            counted: 1,
            required: 2,
            added: false
        }
    );
    assert_eq!(bed.rec(1), before);
    // admin 3 approves fresh; admin 2's approval stays expired
    bed.run(
        &bed.ctx(admin(3), 1, late),
        approve_op(1, COOLING_DAYS_DEFAULT),
    )
    .unwrap();
    // Request #2 commits with the two counting approvals, frozen into the Cooling intent (admin 2's is dropped)
    let out = bed.run(&bed.ctx(requester(), 1, late), req).unwrap();
    assert!(
        matches!(out, DestroyOutcome::DestroyPending { .. }),
        "{out:?}"
    );
    let cooling = bed.rec(1).destroy.unwrap();
    assert_eq!(
        cooling.approvers.keys().copied().collect::<Vec<_>>(),
        vec![admin(1), admin(3)]
    );
    // Complete after 7 days of cooling: the frozen approvals are over 7 days old and still count (no expiry there)
    let done = late + WIDTH + 7 * 24 * HOUR + 1;
    let out = bed
        .run(&bed.ctx(requester(), 1, done), complete_op(1))
        .unwrap();
    assert!(matches!(out, DestroyOutcome::Destroyed { .. }), "{out:?}");
    assert_eq!(bed.rec(1).state, KeyVersionState::Destroyed);
}

#[test]
fn erasure_state_never_claims_more_than_is_proven() {
    let b = KmsBackupId::from_bytes(id16(0x73)).unwrap();
    assert_eq!(
        ErasureState::of(false, vec![]),
        ErasureState::PendingCompaction {
            kms_backup_ids: vec![]
        }
    );
    assert_eq!(
        ErasureState::of(false, vec![b]),
        ErasureState::PendingCompaction {
            kms_backup_ids: vec![b]
        }
    );
    assert_eq!(
        ErasureState::of(true, vec![b]),
        ErasureState::PendingBackupExpiry {
            kms_backup_ids: vec![b]
        }
    );
    assert_eq!(ErasureState::of(true, vec![]), ErasureState::LiveDestroyed);
}

#[test]
fn deny_cancel_once_the_cooling_period_has_certainly_ended() {
    let mut bed = Bed::new("cancel-late");
    bed.commit(1);
    bed.denied(
        &bed.ctx(requester(), 1, AFTER_COOLING),
        cancel_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
    // still within the period on the lower bound: allowed
    bed.run(&bed.ctx(requester(), 1, AFTER_COOLING - 2), cancel_op(1))
        .unwrap();
    assert_eq!(bed.rec(1).state, KeyVersionState::Retired);
    // nothing to cancel
    bed.denied(
        &bed.ctx(requester(), 1, T0),
        cancel_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
}

// ---- deny: one per guard, through the handler ------------------------------------------------------------------

#[track_caller]
fn assert_guard(err: &AdminRefusal, guard: u8) {
    match err {
        AdminRefusal::Guard(g) => assert_eq!(g.guard(), guard, "{g:?}"),
        other => panic!("not a guard refusal: {other:?}"),
    }
}

#[test]
fn deny_guard_1_version_state() {
    let mut bed = Bed::new("g1");
    // a request on an Active version
    let err = bed.denied(
        &bed.ctx(requester(), 3, T0),
        request_op(3, COOLING_DAYS_DEFAULT),
        3,
        "KMS_STATE_CONFLICT",
    );
    assert_eq!(
        err,
        AdminRefusal::Guard(DestroyRefusal::VersionState(KeyVersionState::Active))
    );
    // completion of a cancelled destruction
    bed.commit(1);
    bed.run(&bed.ctx(requester(), 1, T0 + DAY), cancel_op(1))
        .unwrap();
    let err = bed.denied(
        &bed.ctx(requester(), 1, AFTER_COOLING),
        complete_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
    assert_guard(&err, 1);
    // completion of a request still awaiting approvals
    bed.run(
        &bed.ctx(requester(), 1, T0),
        request_op(1, COOLING_DAYS_DEFAULT),
    )
    .unwrap();
    let err = bed.denied(
        &bed.ctx(requester(), 1, AFTER_COOLING),
        complete_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
    assert_guard(&err, 1);
}

#[test]
fn deny_guard_2_clearance() {
    let mut bed = Bed::new("g2");
    let mut none = bed.ctx(requester(), 1, T0);
    none.clearance = Err(crate::destroy::ClearanceRefusal::NotIssued);
    let err = bed.denied(&none, request_op(1, 7), 1, "KMS_RETENTION_BLOCKED");
    assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::NoClearance));
    // a clearance for another KeyRef (v2) covers nothing here
    let mut other = bed.ctx(requester(), 1, T0);
    other.clearance = bed.ctx(requester(), 2, T0).clearance;
    let err = bed.denied(&other, request_op(1, 7), 1, "KMS_RETENTION_BLOCKED");
    assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::ClearanceMismatch));
    // and at completion: the kernel's clearance is checked again
    bed.commit(1);
    let mut late = bed.ctx(requester(), 1, AFTER_COOLING);
    late.clearance = Err(crate::destroy::ClearanceRefusal::NotIssued);
    let err = bed.denied(&late, complete_op(1), 1, "KMS_RETENTION_BLOCKED");
    assert_guard(&err, 2);
}

#[test]
fn deny_guard_3_backup_dependency() {
    let mut bed = Bed::new("g3");
    let mut c = bed.ctx(requester(), 1, T0);
    c.backup_key_dependencies = 1;
    let err = bed.denied(&c, request_op(1, 7), 1, "KMS_BACKUP_DEPENDENCY");
    assert_guard(&err, 3);
    let mut c = bed.ctx(requester(), 1, T0);
    c.retained_kms_backups = 1;
    let err = bed.denied(&c, request_op(1, 7), 1, "KMS_BACKUP_DEPENDENCY");
    assert_guard(&err, 3);
}

#[test]
fn deny_guard_4_possibly_live_lease() {
    let mut bed = Bed::new("g4");
    // a lease record on v1 from the store's lease family, live until T0 + 60 s + WIDTH
    bed.store()
        .record_lease(
            &bed.entry(T0),
            &lease_on(kref(scope_a(), kid_a(), 1), 0x22, T0, 60_000),
        )
        .unwrap();
    let err = bed.denied(
        &bed.ctx(requester(), 1, T0 + 1000),
        request_op(1, 7),
        1,
        "KMS_LIVE_LEASES",
    );
    assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::LiveLeases));
    // a lease on another version (v3) does not count; once v1's bound has certainly passed, the request may proceed
    bed.store()
        .record_lease(
            &bed.entry(T0),
            &lease_on(kref(scope_a(), kid_a(), 3), 0x23, T0, 900_000),
        )
        .unwrap();
    assert!(matches!(
        bed.run(&bed.ctx(requester(), 1, T0 + 62_000), request_op(1, 7)),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
    // the caller's leader-change floor (a stand-in until consensus) is honoured too
    let mut c = bed.ctx(requester(), 2, T0 + 62_000);
    c.leader_change_lease_floor = Some(UnixMillis::from_millis(T0 + 100_000));
    let err = bed.denied(&c, request_op(2, 7), 2, "KMS_LIVE_LEASES");
    assert_guard(&err, 4);
}

#[test]
fn deny_guard_5_approvals() {
    let mut bed = Bed::new("g5");
    let req = request_op(1, COOLING_DAYS_DEFAULT);
    bed.run(&bed.ctx(requester(), 1, T0), req).unwrap();
    // self-approval is refused
    let err = bed.denied(
        &bed.ctx(requester(), 1, T0),
        approve_op(1, COOLING_DAYS_DEFAULT),
        1,
        "KMS_APPROVAL_SELF",
    );
    assert_eq!(err, AdminRefusal::ApprovalSelf);
    // one approval, and its duplicate is idempotent and does not count twice
    bed.run(
        &bed.ctx(admin(1), 1, T0),
        approve_op(1, COOLING_DAYS_DEFAULT),
    )
    .unwrap();
    let before = bed.rec(1);
    let out = bed
        .run(
            &bed.ctx(admin(1), 1, T0),
            approve_op(1, COOLING_DAYS_DEFAULT),
        )
        .unwrap();
    assert_eq!(
        out,
        DestroyOutcome::Approved {
            counted: 1,
            required: 2,
            added: false
        }
    );
    assert_eq!(bed.rec(1), before);
    // Request #2 with one approval stays pending and writes no DestroyPending
    let out = bed.run(&bed.ctx(requester(), 1, T0), req).unwrap();
    assert_eq!(
        out,
        DestroyOutcome::ApprovalPending {
            counted: 1,
            required: 2
        }
    );
    assert_eq!(bed.rec(1), before);
    assert_eq!(bed.rec(1).state, KeyVersionState::Retired);
    // an approval of another request (another cooling period) is refused
    bed.denied(
        &bed.ctx(admin(2), 1, T0),
        approve_op(1, 30),
        1,
        "KMS_STATE_CONFLICT",
    );
    // Request #2 with another reason, or by another requester, is another op
    let other_reason = DestroyOp::Request {
        key: target(kid_a(), 1),
        reason: DestroyReason::Stated(RevocationReason::OperatorRequest),
        cooling_days: COOLING_DAYS_DEFAULT,
    };
    bed.denied(
        &bed.ctx(requester(), 1, T0),
        other_reason,
        1,
        "KMS_STATE_CONFLICT",
    );
    bed.denied(&bed.ctx(admin(3), 1, T0), req, 1, "KMS_STATE_CONFLICT");
    // too few approvals at completion: the policy now requires three
    bed.run(
        &bed.ctx(admin(2), 1, T0),
        approve_op(1, COOLING_DAYS_DEFAULT),
    )
    .unwrap();
    bed.run(&bed.ctx(requester(), 1, T0), req).unwrap();
    assert_eq!(bed.rec(1).state, KeyVersionState::DestroyPending);
    bed.store()
        .put_policy(&bed.entry(T0 + DAY), &policy_rec(scope_a(), 2, 3))
        .unwrap();
    let err = bed.denied(
        &bed.ctx(requester(), 1, AFTER_COOLING),
        complete_op(1),
        1,
        "KMS_APPROVAL_REQUIRED",
    );
    assert_eq!(
        err,
        AdminRefusal::Guard(DestroyRefusal::ApprovalRequired {
            counted: 2,
            required: 3
        })
    );
}

#[test]
fn deny_guard_6_retention_strict() {
    let mut bed = Bed::new("g6");
    let mut c = bed.ctx(requester(), 1, T0);
    c.retention_strict = true;
    let err = bed.denied(&c, request_op(1, 7), 1, "KMS_RETENTION_BLOCKED");
    assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::RetentionStrict));
}

#[test]
fn deny_guard_7_cooling() {
    let mut bed = Bed::new("g7");
    // a period outside 1-90 days at request
    let err = bed.denied(
        &bed.ctx(requester(), 1, T0),
        request_op(1, 0),
        1,
        "KMS_STATE_CONFLICT",
    );
    assert_eq!(
        err,
        AdminRefusal::Guard(DestroyRefusal::CoolingOutOfRange { days: 0 })
    );
    // completion before the period ends. The lower bound T0 + 7 d has passed the end measured from the commit's
    // lower bound, but not the end measured from its upper bound, which is the one the intent records.
    bed.commit(1);
    let err = bed.denied(
        &bed.ctx(requester(), 1, T0 + 7 * DAY),
        complete_op(1),
        1,
        "KMS_STATE_CONFLICT",
    );
    assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::CoolingPending));
}

#[test]
fn deny_guard_8_billing_reason() {
    let mut bed = Bed::new("g8");
    for r in [DestroyReason::Billing, DestroyReason::Licensing] {
        let op = DestroyOp::Request {
            key: target(kid_a(), 1),
            reason: r,
            cooling_days: 7,
        };
        let err = bed.denied(&bed.ctx(requester(), 1, T0), op, 1, "KMS_REASON_REJECTED");
        assert_eq!(err, AdminRefusal::Guard(DestroyRefusal::ReasonRejected(r)));
    }
}

// ---- deny: tenancy and role -----------------------------------------------------------------------------------

#[test]
fn deny_another_tenants_key_is_indistinguishable_from_an_unknown_key() {
    let mut bed = Bed::new("tenancy");
    let foreign_before = bed.rec_in(scope_b(), kid_b(), 1);
    assert_eq!(foreign_before.state, KeyVersionState::Retired);
    let unknown = KeyId::from_bytes(id16(0x99)).unwrap();
    let ops = |kid: KeyId, n: u64| {
        [
            DestroyOp::Request {
                key: target(kid, n),
                reason: reason(),
                cooling_days: 7,
            },
            DestroyOp::Approve {
                key: target(kid, n),
                reason: reason(),
                cooling_days: 7,
            },
            DestroyOp::Cancel {
                key: target(kid, n),
            },
            DestroyOp::Complete {
                key: target(kid, n),
            },
        ]
    };
    for (foreign, missing) in ops(kid_b(), 1).into_iter().zip(ops(unknown, 1)) {
        // The caller is a key admin of namespace A; even a clearance naming B's version does not reveal it.
        let mut c = bed.ctx(requester(), 1, T0);
        c.clearance = Ok(KeyRetentionClearanceView {
            namespace: scope_b(),
            key_version: kref(scope_b(), kid_b(), 1),
            checked_protection_generation_watermark: 1,
            data_backups: crate::destroy::BackupDependencyRead::None,
        });
        let f = bed.denied(&c, foreign, 1, "AUZ_NOT_FOUND");
        let m = bed.denied(&bed.ctx(requester(), 1, T0), missing, 1, "AUZ_NOT_FOUND");
        assert_eq!(f, m);
        assert_eq!((f.code(), f.detail()), (m.code(), m.detail()));
        assert_eq!(f, AdminRefusal::NotFound);
    }
    // a version number that does not exist in the caller's own lineage answers the same
    let m = bed.denied(
        &bed.ctx(requester(), 9, T0),
        request_op(9, 7),
        1,
        "AUZ_NOT_FOUND",
    );
    assert_eq!(m, AdminRefusal::NotFound);
    assert_eq!(bed.rec_in(scope_b(), kid_b(), 1), foreign_before);
    // PRESERVE: B's own key admin reaches B's version.
    let mut own = bed.ctx(requester(), 1, T0);
    own.scope = scope_b();
    own.clearance = Ok(KeyRetentionClearanceView {
        namespace: scope_b(),
        key_version: kref(scope_b(), kid_b(), 1),
        checked_protection_generation_watermark: 1,
        data_backups: crate::destroy::BackupDependencyRead::None,
    });
    let op = DestroyOp::Request {
        key: target(kid_b(), 1),
        reason: reason(),
        cooling_days: 7,
    };
    assert!(matches!(
        bed.run(&own, op),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
}

#[test]
fn deny_a_principal_without_namespace_key_admin() {
    let mut bed = Bed::new("role");
    for roles in [
        BTreeSet::new(),
        [AdminRole::ReadOnly].into_iter().collect(),
        [AdminRole::SystemKmsAdmin].into_iter().collect(),
    ] {
        let mut c = bed.ctx(requester(), 1, T0);
        c.roles = roles;
        let err = bed.denied(&c, request_op(1, 7), 1, "AUZ_DENIED");
        assert_eq!(err, AdminRefusal::Denied);
    }
    // nor may such a principal approve a pending request
    bed.run(&bed.ctx(requester(), 1, T0), request_op(1, 7))
        .unwrap();
    let mut c = bed.ctx(admin(1), 1, T0);
    c.roles = [AdminRole::SystemKmsAdmin].into_iter().collect();
    bed.denied(&c, approve_op(1, 7), 1, "AUZ_DENIED");
    // PRESERVE: the same principal as a key admin may
    assert!(matches!(
        bed.run(&bed.ctx(admin(1), 1, T0), approve_op(1, 7)),
        Ok(DestroyOutcome::Approved { added: true, .. })
    ));
}

/// The two SEAM-14 code names this module spells by hand are the registered ones (`schemas/errors/auz.v1.toml`:
/// `AUZ_DENIED` ordinal 16, `AUZ_NOT_FOUND` ordinal 17), read from the registry file itself.
#[test]
fn concealed_and_role_codes_are_the_registered_auz_codes() {
    let registry = include_str!("../../../../schemas/errors/auz.v1.toml");
    for (name, ordinal) in [("AUZ_DENIED", 16), ("AUZ_NOT_FOUND", 17)] {
        let at = registry
            .find(&format!("name           = \"{name}\""))
            .unwrap_or_else(|| panic!("{name} not registered"));
        let next = registry[at..]
            .lines()
            .find(|l| l.starts_with("ordinal"))
            .unwrap();
        assert_eq!(next.split('=').nth(1).unwrap().trim(), ordinal.to_string());
    }
    assert_eq!(AdminRefusal::NotFound.code(), Some("AUZ_NOT_FOUND"));
    assert_eq!(AdminRefusal::Denied.code(), Some("AUZ_DENIED"));
    assert_eq!(OP_KEY_DESTRUCTION, 0x0225);
}

// ---- the admitted nonce (in-process layer, slice 3b) -------------------------------------------------------------

/// The persisted replay state as a set, with its high-water time.
fn replay_state(bed: &Bed) -> (u64, BTreeSet<([u8; 16], u64)>) {
    let (hw, live) = bed.store().admin_replay_state().unwrap();
    (hw, live.into_iter().collect())
}

/// In-process layer (kms-core; SEAM-14 owner decision, 9 Nov 2026, amended): a refused op writes its admitted nonce and
/// nothing else, and the write is the same for another namespace's key and an unknown key (one nonce more, the same
/// high-water time); an admitted op carries its nonce in its own transaction.
#[test]
fn inproc_a_refused_op_writes_only_its_nonce_the_same_for_a_foreign_and_an_unknown_key() {
    let mut bed = Bed::new("nonce-refused");
    let unknown = KeyId::from_bytes(id16(0x99)).unwrap();
    let (hw0, set0) = replay_state(&bed);
    assert_eq!((hw0, set0.len()), (0, 0));

    let mut written = Vec::new();
    for kid in [kid_b(), unknown] {
        let c = bed.ctx(requester(), 1, T0);
        let nonce = bed.admitted(&c, u64::MAX);
        let (_, before) = replay_state(&bed);
        let op = DestroyOp::Request {
            key: target(kid, 1),
            reason: reason(),
            cooling_days: 7,
        };
        let err = bed.denied(&c, op, 1, "AUZ_NOT_FOUND");
        let (hw, after) = replay_state(&bed);
        let added: Vec<_> = after.difference(&before).copied().collect();
        assert_eq!(added, vec![(nonce.nonce, u64::MAX)], "exactly its nonce");
        assert!(before.is_subset(&after));
        written.push((err, hw, added.len()));
    }
    assert_eq!(written[0], written[1], "the same answer and the same write");
    assert_eq!(written[0].1, u64::try_from(T0 + WIDTH).unwrap());

    // an expired verification is refused before the store is read, and its nonce is written the same way
    let c = bed.ctx(requester(), 1, T0);
    let nonce = bed.admitted(&c, u64::try_from(T0).unwrap());
    let before: Vec<_> = (1..=3).map(|k| bed.rec(k)).collect();
    let verified =
        VerifiedAdminRequest::seal(c, request_op(1, 7), u64::try_from(T0).unwrap(), nonce);
    let err = handle_destroy(bed.store.as_mut().unwrap(), verified).unwrap_err();
    assert_eq!(err.code(), Some("AUZ_TOKEN_EXPIRED"));
    assert_eq!(before, (1..=3).map(|k| bed.rec(k)).collect::<Vec<_>>());
    // (its expiry is not after the high-water time, so the write is the mark alone: it can never be replayed)
    assert_eq!(replay_state(&bed).1.len(), 2);

    // PRESERVE: an admitted op writes its record and its nonce in one transaction
    let c = bed.ctx(requester(), 1, T0);
    let nonce = bed.admitted(&c, u64::MAX);
    assert!(matches!(
        bed.run(&c, request_op(1, 7)),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
    assert!(bed.rec(1).destroy.is_some());
    assert!(replay_state(&bed).1.contains(&(nonce.nonce, u64::MAX)));
}

/// In-process layer: when the nonce cannot be written the answer is `AUZ_DEPENDENCY_UNAVAILABLE`, the op is not
/// applied (an admitted op and a refused one alike), and a replay cache cannot be seeded from that store (fail closed).
#[test]
fn inproc_a_nonce_that_cannot_be_written_refuses_dependency_unavailable_and_applies_nothing() {
    let mut bed = Bed::new("nonce-fail");
    // PRESERVE first: the same op is admitted on a healthy store
    let mut healthy = Bed::new("nonce-fail-ok");
    assert!(matches!(
        healthy.run(&healthy.ctx(requester(), 1, T0), request_op(1, 7)),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));

    bed.store()
        .corrupt_admin_replay_mark(&bed.entry(T0))
        .unwrap();
    let before: Vec<_> = (1..=3).map(|k| bed.rec(k)).collect();
    for op in [request_op(1, 7), request_op(9, 7)] {
        let err = bed.run(&bed.ctx(requester(), 1, T0), op).unwrap_err();
        assert_eq!(err, AdminRefusal::NonceUnavailable);
        assert_eq!(err.code(), Some("AUZ_DEPENDENCY_UNAVAILABLE"));
    }
    assert_eq!(before, (1..=3).map(|k| bed.rec(k)).collect::<Vec<_>>());
    assert!(bed.rec(1).destroy.is_none());
    assert_eq!(
        crate::admin::open_admin_replay(bed.store()).unwrap_err(),
        AdminRefusal::NonceUnavailable
    );
}

// ---- op 0x0222 RevokeKey -------------------------------------------------------------------------------------

/// A custody rule that makes no rotation successor.
fn no_successor(_: &KeyVersionRecord, _: &KeyRef) -> Option<VersionCreate> {
    None
}

/// The successor's material in the rotation tests: a software blob distinct from the bed's [`BLOB`].
const ROTATED_BLOB: [u8; 40] = [0x5a; 40];

/// A custody rule that makes a fresh software successor (the oracle: its blob is [`ROTATED_BLOB`], never the
/// current version's).
fn fresh_software(cur: &KeyVersionRecord, _next: &KeyRef) -> Option<VersionCreate> {
    Some(VersionCreate {
        material: KeyMaterialRef::Software {
            blob: ROTATED_BLOB.to_vec(),
        },
        wrap_alg: cur.wrap_alg,
        wrapped_under: None,
        export_permitted: cur.export_permitted,
    })
}

impl Bed {
    /// Handles a `RevokeKey` of v`n` of `kid` for `ctx`, sealed as `verify_admin_request` would seal it.
    fn revoke(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        n: u64,
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let op = RevokeOp {
            key: KeyVersionTarget {
                key_id: kid,
                version: v(n),
            },
            reason: RevocationReason::KeyCompromised,
        };
        let verified = VerifiedAdminRequest::seal(ctx.clone(), op, u64::MAX, nonce);
        handle_admin(self.store.as_mut().unwrap(), verified, &no_successor)
    }

    /// Handles a `RetireKey` of v`n` of `kid` for `ctx`, with storage's census proving the campaign complete or not.
    fn retire(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        n: u64,
        census: Option<CompleteCensus>,
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let op = RetireOp {
            key: KeyVersionTarget {
                key_id: kid,
                version: v(n),
            },
            census,
        };
        let verified = VerifiedAdminRequest::seal(ctx.clone(), op, u64::MAX, nonce);
        handle_admin(self.store.as_mut().unwrap(), verified, &no_successor)
    }

    /// Handles a `RotateKey` of `kid` for `ctx` with the custody rule `rotation`.
    fn rotate(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        rotation: RotationMaterial<'_>,
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let verified =
            VerifiedAdminRequest::seal(ctx.clone(), RotateOp { key_id: kid }, u64::MAX, nonce);
        handle_admin(self.store.as_mut().unwrap(), verified, rotation)
    }

    /// [`Bed::rotate`] carrying the `RequestDedup` identity of `request_id` and `body` (as `verify_admin_request`
    /// binds it).
    fn rotate_dedup(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        request_id: u8,
        body: &[u8],
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let d = super::verify::admin_dedup(&id16(request_id), 0x0220, body).unwrap();
        let verified =
            VerifiedAdminRequest::seal(ctx.clone(), RotateOp { key_id: kid }, u64::MAX, nonce)
                .with_dedup(d);
        handle_admin(self.store.as_mut().unwrap(), verified, &fresh_software)
    }

    /// [`Bed::revoke`] carrying the `RequestDedup` identity of `request_id` and `body`.
    fn revoke_dedup(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        n: u64,
        request_id: u8,
        body: &[u8],
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let op = RevokeOp {
            key: KeyVersionTarget {
                key_id: kid,
                version: v(n),
            },
            reason: RevocationReason::KeyCompromised,
        };
        let d = super::verify::admin_dedup(&id16(request_id), 0x0222, body).unwrap();
        let verified = VerifiedAdminRequest::seal(ctx.clone(), op, u64::MAX, nonce).with_dedup(d);
        handle_admin(self.store.as_mut().unwrap(), verified, &no_successor)
    }

    /// v`n` of `kid` in `scope`, or `None` when the store holds no such version.
    fn rec_opt(&self, scope: NamespaceScope, kid: KeyId, n: u64) -> Option<KeyVersionRecord> {
        self.store()
            .view(ViewContext {
                entry: self.entry(T0),
                audit_tier: AuditReserveTier::Normal,
            })
            .unwrap()
            .version_record(&scope, &kid, v(n))
            .unwrap()
    }

    fn revocation(&self, seq: u64) -> Option<RevocationRecord> {
        self.store()
            .view(ViewContext {
                entry: self.entry(T0),
                audit_tier: AuditReserveTier::Normal,
            })
            .unwrap()
            .revocation(seq)
            .unwrap()
    }
}

/// ALLOW (SEAM-22 §3.7 "Revoke", INV-KMS-06): a key admin of namespace A revokes its active v3. The version is
/// `Revoked`, its state generation moved, and the `RevocationRecord` at `RevocationSeq + 1` (the bed's revocation of v2
/// is seq 1) names exactly that version, its namespace and the reason; no approval was asked for.
#[test]
fn inproc_revoke_a_key_admin_revokes_the_active_version_with_its_revocation_record() {
    let mut bed = Bed::new("revoke-allow");
    let before = bed.rec(3);
    assert_eq!(before.state, KeyVersionState::Active);
    assert_eq!(bed.revocation(2), None);
    let ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(
        bed.revoke(&ctx, kid_a(), 3).unwrap(),
        AdminOutcome::Revoked {
            revocation_seq: RevocationSeq(2)
        }
    );
    let after = bed.rec(3);
    assert_eq!(after.state, KeyVersionState::Revoked);
    assert_eq!(after.state_generation, before.state_generation + 1);
    let rev = bed.revocation(2).unwrap();
    assert_eq!(rev.key, Some(kref(scope_a(), kid_a(), 3)));
    assert_eq!(rev.scope, Some(scope_a()));
    assert_eq!(rev.reason, RevocationReason::KeyCompromised);
    // namespace B's active version is untouched
    assert_eq!(
        bed.rec_in(scope_b(), kid_b(), 2).state,
        KeyVersionState::Active
    );
}

/// DENY (SEAM-22 INV-KMS-22; SEAM-14 INV-AUZ-15), each paired with the PRESERVE revoke that follows on the same bed:
/// - a caller without `namespace.key-admin` is `AUZ_DENIED`;
/// - namespace B's active version, named from namespace A, is `AUZ_NOT_FOUND`, the same refusal as an unknown key;
/// - a `Retired` and an already `Revoked` version are `KMS_STATE_CONFLICT` (no second `RevocationSeq`).
///
/// No refusal changes a version or commits a revocation record.
#[test]
fn inproc_revoke_deny_role_foreign_unknown_and_wrong_state_then_preserve() {
    let mut bed = Bed::new("revoke-deny");
    let mut read_only = bed.ctx(requester(), 3, T0);
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    assert_eq!(
        bed.revoke(&read_only, kid_a(), 3),
        Err(AdminRefusal::Denied)
    );

    let ctx = bed.ctx(requester(), 2, T0);
    let foreign = bed.revoke(&ctx, kid_b(), 2).unwrap_err();
    let ctx = bed.ctx(requester(), 2, T0);
    let unknown = bed
        .revoke(&ctx, KeyId::from_bytes(id16(0x5e)).unwrap(), 2)
        .unwrap_err();
    assert_eq!(foreign, AdminRefusal::NotFound);
    assert_eq!(foreign, unknown);
    assert_eq!(
        bed.rec_in(scope_b(), kid_b(), 2).state,
        KeyVersionState::Active
    );

    for n in [1, 2] {
        let ctx = bed.ctx(requester(), n, T0);
        let err = bed.revoke(&ctx, kid_a(), n).unwrap_err();
        assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "v{n}: {err:?}");
    }
    assert_eq!(bed.rec(1).state, KeyVersionState::Retired);
    assert_eq!(bed.rec(3).state, KeyVersionState::Active);
    assert_eq!(bed.revocation(2), None, "no refusal committed a revocation");

    // PRESERVE: the legitimate revoke on the same bed
    let ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(
        bed.revoke(&ctx, kid_a(), 3).unwrap(),
        AdminOutcome::Revoked {
            revocation_seq: RevocationSeq(2)
        }
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Revoked);
}

// ---- op 0x0223 RetireKey (S4.3 PR-C) --------------------------------------------------------------------------

/// ALLOW (SEAM-22 §3.7 "Retire"; S4.3): after a rotation leaves v3 `DecryptOnly`, a key admin retires it with
/// storage's census proving the rewrap campaign complete. v3 is `Retired`, v4 stays `Active`, namespace B untouched.
#[test]
fn inproc_retire_a_complete_campaign_retires_the_decrypt_only_version() {
    let mut bed = Bed::new("retire-allow");
    let ctx = bed.ctx(requester(), 3, T0);
    bed.rotate(&ctx, kid_a(), &fresh_software).unwrap();
    let before = bed.rec(3);
    assert_eq!(before.state, KeyVersionState::DecryptOnly);
    assert_eq!(
        before.decrypt_only_since_ms,
        Some(STOP),
        "the rotation's stop time"
    );
    let ctx = bed.ctx(requester(), 3, RETIRE_AT);
    assert_eq!(
        bed.retire(&ctx, kid_a(), 3, quiet_census()).unwrap(),
        AdminOutcome::Retired
    );
    let after = bed.rec(3);
    assert_eq!(after.state, KeyVersionState::Retired);
    assert_eq!(after.state_generation, before.state_generation + 1);
    assert_eq!(bed.rec(4).state, KeyVersionState::Active);
    assert_eq!(
        bed.rec_in(scope_b(), kid_b(), 2).state,
        KeyVersionState::Active
    );
}

/// DENY (SEAM-22 §3.7, INV-KMS-22; SEAM-14 INV-AUZ-15), each followed on the same bed by the PRESERVE retire:
/// - no census proving the campaign complete (absent, or a record still outstanding) is `KMS_APPROVAL_REQUIRED`: a
///   record still under v3 would be unreadable once v3 is retired;
/// - a caller without `namespace.key-admin` is `AUZ_DENIED`;
/// - namespace B's version named from A is `AUZ_NOT_FOUND`, like an unknown key;
/// - the `Active` v4, the `Retired` v1 and the `Revoked` v2 are `KMS_STATE_CONFLICT`, even with a complete census.
///
/// No refusal changes a version.
#[test]
fn inproc_retire_deny_incomplete_campaign_role_foreign_and_state_then_preserve() {
    let mut bed = Bed::new("retire-deny");
    let ctx = bed.ctx(requester(), 3, T0);
    bed.rotate(&ctx, kid_a(), &fresh_software).unwrap();
    let before = bed.rec(3);

    let ctx = bed.ctx(requester(), 3, RETIRE_AT);
    let err = bed.retire(&ctx, kid_a(), 3, None).unwrap_err();
    assert_eq!(err, AdminRefusal::ApprovalRequired);
    assert_eq!(err.code(), Some("KMS_APPROVAL_REQUIRED"));
    assert_eq!(bed.rec(3), before, "an incomplete campaign changes nothing");

    let mut read_only = bed.ctx(requester(), 3, RETIRE_AT);
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    assert_eq!(
        bed.retire(&read_only, kid_a(), 3, quiet_census()),
        Err(AdminRefusal::Denied)
    );

    let ctx = bed.ctx(requester(), 2, RETIRE_AT);
    let foreign = bed.retire(&ctx, kid_b(), 2, quiet_census()).unwrap_err();
    let ctx = bed.ctx(requester(), 2, RETIRE_AT);
    let unknown = bed
        .retire(
            &ctx,
            KeyId::from_bytes(id16(0x5e)).unwrap(),
            2,
            quiet_census(),
        )
        .unwrap_err();
    assert_eq!(foreign, AdminRefusal::NotFound);
    assert_eq!(foreign, unknown);
    assert_eq!(
        bed.rec_in(scope_b(), kid_b(), 2).state,
        KeyVersionState::Active
    );

    for n in [4, 1, 2] {
        let ctx = bed.ctx(requester(), n, RETIRE_AT);
        let err = bed.retire(&ctx, kid_a(), n, quiet_census()).unwrap_err();
        assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "v{n}: {err:?}");
    }
    assert_eq!(bed.rec(4).state, KeyVersionState::Active);
    assert_eq!(bed.rec(3), before);

    // PRESERVE: the legitimate retire on the same bed
    let ctx = bed.ctx(requester(), 3, RETIRE_AT);
    assert_eq!(
        bed.retire(&ctx, kid_a(), 3, quiet_census()).unwrap(),
        AdminOutcome::Retired
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Retired);
}

/// A rotation at `T0` stops the old version at the entry's upper bound.
const STOP: u64 = (T0 + WIDTH) as u64;
/// `STOP` + `RETIRE_QUIET_AFTER_MS`: the first time a census may prove the version quiet.
const QUIET: i64 = T0 + WIDTH + RETIRE_QUIET_AFTER_MS as i64;
/// A census read at `QUIET` takes effect once every snapshot opened before it has ended (R-S43C1-e): the KMS's time for
/// the allowed retires.
const RETIRE_AT: i64 = QUIET + (RETIRE_SNAPSHOT_HOLD_MS + TSO_TRUSTED_SKEW_MS) as i64;

/// A complete census read at `at` (Unix ms), with the oldest open staging lease created at `staging`.
fn census_at(at: i64, staging: Option<i64>) -> Option<CompleteCensus> {
    Some(CompleteCensus {
        census_at_ms: u64::try_from(at).unwrap(),
        oldest_open_staging_ms: staging.map(|t| u64::try_from(t).unwrap()),
        census_until_ms: u64::try_from(at).unwrap(),
    })
}

/// A complete census read at `QUIET`, no staging lease open.
fn quiet_census() -> Option<CompleteCensus> {
    census_at(QUIET, None)
}

/// DENY (S4.3 C1, SEAM-22 owner ruling of 16 Nov 2026): a complete census that could predate the version's last
/// seal is refused `KMS_APPROVAL_REQUIRED`, the version unchanged:
/// - read 1 s before the quiet bound (with the KMS's own time past it);
/// - read at the quiet bound, but with a staging lease created at stop + 10 s still open;
/// - read at the quiet bound, the KMS's own time still 1 s short of it;
/// - read at the quiet bound, the KMS's own time 1 s short of the snapshot hold after the census (R-S43C1-e);
/// - stamped after the KMS's own time (a census from the future).
///
/// Then ALLOW at the quiet bound (stop + 900 + 3600 + 30 + 61 + 1 s) with every staging lease closed, or open ones
/// created after stop + 900 s.
#[test]
fn inproc_retire_deny_a_census_before_the_version_went_quiet_then_allow() {
    let mut bed = Bed::new("retire-quiet");
    let ctx = bed.ctx(requester(), 3, T0);
    bed.rotate(&ctx, kid_a(), &fresh_software).unwrap();
    let before = bed.rec(3);
    let stop = i64::try_from(STOP).unwrap();
    for (now, census, why) in [
        (
            RETIRE_AT,
            census_at(QUIET - 1_000, None),
            "census 1 s before the bound",
        ),
        (
            RETIRE_AT,
            census_at(QUIET, Some(stop + 10_000)),
            "staging lease from stop + 10 s still open",
        ),
        (QUIET - 1_000, census_at(QUIET, None), "KMS time 1 s short"),
        (
            RETIRE_AT - 1_000,
            census_at(QUIET, None),
            "KMS time 1 s short of the snapshot hold after the census",
        ),
        (
            RETIRE_AT,
            census_at(RETIRE_AT + 60_000, None),
            "census in the KMS's future",
        ),
        (
            RETIRE_AT,
            census_at(QUIET, None).map(|c| CompleteCensus {
                census_until_ms: c.census_at_ms + 5_000,
                ..c
            }),
            "the census's upper bound 5 s later: the hold counts from it",
        ),
        (
            RETIRE_AT,
            census_at(QUIET, None).map(|c| CompleteCensus {
                census_until_ms: c.census_at_ms - 1,
                ..c
            }),
            "an upper bound below the lower one",
        ),
    ] {
        let ctx = bed.ctx(requester(), 3, now);
        let err = bed.retire(&ctx, kid_a(), 3, census).unwrap_err();
        assert_eq!(err, AdminRefusal::ApprovalRequired, "{why}");
        assert_eq!(err.code(), Some("KMS_APPROVAL_REQUIRED"), "{why}");
        assert_eq!(bed.rec(3), before, "{why}: nothing changes");
    }
    // ALLOW: an open staging lease created at stop + 900 s cannot hold a DEK under the version
    let ctx = bed.ctx(requester(), 3, RETIRE_AT);
    assert_eq!(
        bed.retire(&ctx, kid_a(), 3, census_at(QUIET, Some(stop + 900_000)))
            .unwrap(),
        AdminOutcome::Retired
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Retired);
}

/// DENY (S4.3 C1): a version with no recorded stop (never `Active` → `DecryptOnly`, or read from schema 1) is never
/// quiet, whatever the census; ALLOW the same census with a stop.
#[test]
fn retire_issuance_stopped_needs_a_recorded_stop() {
    let census = quiet_census().unwrap();
    let at = now(RETIRE_AT);
    assert!(!issuance_stopped(None, &census, &at));
    assert!(issuance_stopped(Some(STOP), &census, &at));
    assert!(
        !issuance_stopped(Some(STOP + 1), &census, &at),
        "one ms short"
    );
    assert!(
        !issuance_stopped(Some(u64::MAX), &census, &at),
        "no overflow"
    );
    assert_eq!(
        RETIRE_QUIET_AFTER_MS, 4_592_000,
        "stop + 900 + 3600 + 30 + 61 + 1 s"
    );
}

// ---- op 0x0220 RotateKey -------------------------------------------------------------------------------------

/// ALLOW (SEAM-22 §3.7 "Generate / Rotate"; INV-KMS-20): a key admin of namespace A rotates `kid_a` (active v3). v4
/// is `Active` with the custody rule's fresh material, v3 is `DecryptOnly` (still readable, its material unchanged),
/// and namespace B's lineage is untouched.
#[test]
fn inproc_rotate_a_key_admin_rotates_and_the_old_version_is_decrypt_only() {
    let mut bed = Bed::new("rotate-allow");
    let v3_before = bed.rec(3);
    assert_eq!(v3_before.state, KeyVersionState::Active);
    let ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(
        bed.rotate(&ctx, kid_a(), &fresh_software).unwrap(),
        AdminOutcome::Rotated {
            active: kref(scope_a(), kid_a(), 4),
            previous: v(3),
        }
    );
    let v4 = bed.rec(4);
    assert_eq!(v4.state, KeyVersionState::Active);
    assert_eq!(
        v4.material,
        KeyMaterialRef::Software {
            blob: ROTATED_BLOB.to_vec()
        }
    );
    let v3 = bed.rec(3);
    assert_eq!(v3.state, KeyVersionState::DecryptOnly);
    assert_eq!(v3.material, v3_before.material);
    assert_eq!(v3.state_generation, v3_before.state_generation + 1);
    assert_eq!(bed.rec_opt(scope_b(), kid_b(), 3), None);
    assert_eq!(
        bed.rec_in(scope_b(), kid_b(), 2).state,
        KeyVersionState::Active
    );
}

/// SEAM-22 §3.10 `RequestDedup` on the admin path (S4.14, family 0x22): a rotate retried with the same `request_id`
/// and op body answers the rotation it committed and adds no version; the same ID with another body is
/// `KMS_STATE_CONFLICT` and changes nothing; a fresh ID rotates again. A revoke retried likewise answers its
/// `RevocationSeq` and commits no second revocation record (a revoke without the ID is refused: v4 is no longer
/// `Active` or `DecryptOnly`). The store's record check opens the rows.
#[test]
fn inproc_admin_dedup_a_retried_rotate_or_revoke_answers_what_it_committed() {
    let mut bed = Bed::new("admin-dedup");
    let ctx = bed.ctx(requester(), 3, T0);
    let rotated = AdminOutcome::Rotated {
        active: kref(scope_a(), kid_a(), 4),
        previous: v(3),
    };
    assert_eq!(
        bed.rotate_dedup(&ctx, kid_a(), 0x71, b"r1").unwrap(),
        rotated
    );
    // the retry: same ID, same body -> the committed answer, no v5
    assert_eq!(
        bed.rotate_dedup(&ctx, kid_a(), 0x71, b"r1").unwrap(),
        rotated
    );
    assert_eq!(bed.rec_opt(scope_a(), kid_a(), 5), None);
    assert_eq!(bed.rec(4).state, KeyVersionState::Active);
    // the same ID with another body: a conflict, nothing written
    assert_eq!(
        bed.rotate_dedup(&ctx, kid_a(), 0x71, b"r2"),
        Err(AdminRefusal::IdempotencyReused)
    );
    assert_eq!(
        AdminRefusal::IdempotencyReused.code(),
        Some("ERR_IDEMPOTENCY_KEY_REUSED")
    );
    assert_eq!(bed.rec_opt(scope_a(), kid_a(), 5), None);
    // a fresh ID is a new rotation
    assert_eq!(
        bed.rotate_dedup(&ctx, kid_a(), 0x72, b"r1").unwrap(),
        AdminOutcome::Rotated {
            active: kref(scope_a(), kid_a(), 5),
            previous: v(4),
        }
    );
    // revoke v4 (DecryptOnly now) once, then its retry answers the same RevocationSeq with no second record
    let ctx4 = bed.ctx(requester(), 4, T0);
    let first = bed.revoke_dedup(&ctx4, kid_a(), 4, 0x73, b"k1").unwrap();
    let AdminOutcome::Revoked { revocation_seq } = first.clone() else {
        panic!("{first:?}");
    };
    assert_eq!(
        bed.revoke_dedup(&ctx4, kid_a(), 4, 0x73, b"k1").unwrap(),
        first
    );
    assert_eq!(bed.revocation(revocation_seq.0 + 1), None);
    assert!(matches!(
        bed.revoke(&ctx4, kid_a(), 4),
        Err(AdminRefusal::StateConflict(_))
    ));
    // the same ID under the revoke op's digest never matches the rotate row of 0x71
    assert_eq!(
        bed.revoke_dedup(&ctx4, kid_a(), 5, 0x71, b"r1"),
        Err(AdminRefusal::IdempotencyReused)
    );
    assert_eq!(bed.rec(5).state, KeyVersionState::Active);
    assert!(bed.store().verify_records().unwrap() > 0);
}

/// DENY (SEAM-22 INV-KMS-22; SEAM-14 INV-AUZ-15), each paired with the PRESERVE rotate that follows on the same bed:
/// - a caller without `namespace.key-admin` is `AUZ_DENIED`;
/// - namespace B's lineage, named from namespace A, is `AUZ_NOT_FOUND`, the same refusal as an unknown lineage;
/// - a custody rule that makes no successor is `ERR_UNSUPPORTED`.
///
/// No refusal adds a version or changes v3. Then a lineage with no `Active` version (v3 revoked) is
/// `KMS_STATE_CONFLICT`, and on a second bed the legitimate rotate succeeds.
#[test]
fn inproc_rotate_deny_role_foreign_unknown_no_successor_and_no_active_then_preserve() {
    let mut bed = Bed::new("rotate-deny");
    let mut read_only = bed.ctx(requester(), 3, T0);
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    assert_eq!(
        bed.rotate(&read_only, kid_a(), &fresh_software),
        Err(AdminRefusal::Denied)
    );
    let ctx = bed.ctx(requester(), 3, T0);
    let foreign = bed.rotate(&ctx, kid_b(), &fresh_software).unwrap_err();
    let ctx = bed.ctx(requester(), 3, T0);
    let unknown = bed
        .rotate(
            &ctx,
            KeyId::from_bytes(id16(0x5e)).unwrap(),
            &fresh_software,
        )
        .unwrap_err();
    assert_eq!(foreign, AdminRefusal::NotFound);
    assert_eq!(foreign, unknown);
    let ctx = bed.ctx(requester(), 3, T0);
    let err = bed.rotate(&ctx, kid_a(), &no_successor).unwrap_err();
    assert_eq!(err.code(), Some("ERR_UNSUPPORTED"), "{err:?}");
    assert_eq!(
        bed.rec_opt(scope_a(), kid_a(), 4),
        None,
        "no refusal added a version"
    );
    assert_eq!(bed.rec_opt(scope_b(), kid_b(), 3), None);
    assert_eq!(bed.rec(3).state, KeyVersionState::Active);

    // PRESERVE: the legitimate rotate on the same bed
    let ctx = bed.ctx(requester(), 3, T0);
    assert!(matches!(
        bed.rotate(&ctx, kid_a(), &fresh_software),
        Ok(AdminOutcome::Rotated { .. })
    ));

    // no Active version: v3 revoked on a fresh bed, then the rotate is a state conflict and adds nothing
    let mut bed = Bed::new("rotate-no-active");
    let ctx = bed.ctx(requester(), 3, T0);
    bed.revoke(&ctx, kid_a(), 3).unwrap();
    let ctx = bed.ctx(requester(), 3, T0);
    let err = bed.rotate(&ctx, kid_a(), &fresh_software).unwrap_err();
    assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{err:?}");
    assert_eq!(bed.rec_opt(scope_a(), kid_a(), 4), None);
}

// ---- op 0x0228 GetKey ----------------------------------------------------------------------------------------

impl Bed {
    /// Handles a `GetKey` of `kid` above `after` for `ctx`, sealed as `verify_admin_request` would seal it.
    fn get_key(
        &mut self,
        ctx: &AdminContext,
        kid: KeyId,
        after: u64,
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let op = GetKeyOp {
            key_id: kid,
            after_version: after,
        };
        let verified = VerifiedAdminRequest::seal(ctx.clone(), op, u64::MAX, nonce);
        handle_admin(self.store.as_mut().unwrap(), verified, &no_successor)
    }

    /// Every version record of both lineages, the oracle that a read changed nothing.
    fn all_versions(&self) -> Vec<Option<KeyVersionRecord>> {
        (1..=4)
            .map(|n| self.rec_opt(scope_a(), kid_a(), n))
            .chain((1..=3).map(|n| self.rec_opt(scope_b(), kid_b(), n)))
            .collect()
    }
}

/// ALLOW (SEAM-22 §3.19 op 0x0228, read-only): a key admin of namespace A reads `kid_a` (v1 `Retired`, v2 `Revoked`,
/// v3 `Active`), whole and from `after_version` 2. No version record changes; the read's admitted nonce is persisted
/// (SEAM-14 OD-AUZ-27). The wire answer carries the §3.7 codes and passes the strict decode.
#[test]
fn inproc_get_key_a_key_admin_reads_the_lineage_and_writes_only_its_nonce() {
    let mut bed = Bed::new("get-key-allow");
    let before = bed.all_versions();
    let ctx = bed.ctx(requester(), 3, T0);
    let nonce = bed.admitted(&ctx, u64::MAX);
    let AdminOutcome::Key(view) = bed.get_key(&ctx, kid_a(), 0).unwrap() else {
        panic!("not a key view");
    };
    let stopped = u64::try_from(T0 - DAY + WIDTH).unwrap();
    assert_eq!(
        view,
        KeyView {
            key_id: kid_a(),
            current_active: Some(v(3)),
            next_version: v(4),
            // v1 and v2 stopped issuing when the next version was added, at T0 - DAY (the interval's upper bound)
            versions: vec![
                (v(1), KeyVersionState::Retired, Some(stopped)),
                (v(2), KeyVersionState::Revoked, Some(stopped)),
                (v(3), KeyVersionState::Active, None),
            ],
            more: false,
        }
    );
    let (_, live) = replay_state(&bed);
    assert!(
        live.contains(&(nonce.nonce, u64::MAX)),
        "its nonce is on disk"
    );
    let answer = view.answer();
    let states: Vec<u32> = answer.versions.iter().map(|i| i.state).collect();
    assert_eq!(states, vec![3, 4, 1]);
    let since: Vec<u64> = answer
        .versions
        .iter()
        .map(|i| i.decrypt_only_since_ms)
        .collect();
    assert_eq!(since, vec![stopped, stopped, 0]);
    use nv_stx_kms_proto::admin::{Body as _, GetKeyAnswer};
    let bytes = answer.encode_body().unwrap();
    assert_eq!(GetKeyAnswer::decode_body(&bytes).unwrap(), answer);

    let ctx = bed.ctx(requester(), 3, T0);
    let AdminOutcome::Key(page) = bed.get_key(&ctx, kid_a(), 2).unwrap() else {
        panic!("not a key view");
    };
    assert_eq!(page.versions, vec![(v(3), KeyVersionState::Active, None)]);
    assert!(!page.more);
    assert_eq!(bed.all_versions(), before, "a read changes no version");
}

/// DENY (SEAM-22 INV-KMS-22; SEAM-14 INV-AUZ-15), each paired with the PRESERVE read that follows on the same bed:
/// - a caller without `namespace.key-admin` (here `read-only`) is `AUZ_DENIED`;
/// - namespace B's lineage, named from namespace A, is `AUZ_NOT_FOUND`, the same refusal as an unknown lineage.
#[test]
fn inproc_get_key_deny_role_foreign_and_unknown_then_preserve() {
    let mut bed = Bed::new("get-key-deny");
    let before = bed.all_versions();
    let mut read_only = bed.ctx(requester(), 3, T0);
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    assert_eq!(
        bed.get_key(&read_only, kid_a(), 0),
        Err(AdminRefusal::Denied)
    );
    let ctx = bed.ctx(requester(), 3, T0);
    let foreign = bed.get_key(&ctx, kid_b(), 0).unwrap_err();
    let ctx = bed.ctx(requester(), 3, T0);
    let unknown = bed
        .get_key(&ctx, KeyId::from_bytes(id16(0x5e)).unwrap(), 0)
        .unwrap_err();
    assert_eq!(foreign, AdminRefusal::NotFound);
    assert_eq!(foreign, unknown);
    assert_eq!(bed.all_versions(), before);

    // PRESERVE: the legitimate read on the same bed
    let ctx = bed.ctx(requester(), 3, T0);
    assert!(matches!(
        bed.get_key(&ctx, kid_a(), 0),
        Ok(AdminOutcome::Key(KeyView { versions, .. })) if versions.len() == 3
    ));
}

/// Paging (the store read under a small page): two versions and `more`, then the rest from the last one listed, and
/// an `after_version` at or past the end lists nothing (`u64::MAX` included, no overflow).
#[test]
fn inproc_get_key_pages_by_after_version() {
    let bed = Bed::new("get-key-page");
    let read = |after: u64| {
        let ctx = bed.ctx(requester(), 3, T0);
        let nonce = bed.admitted(&ctx, u64::MAX);
        bed.store()
            .read_key_admitted::<AdminRefusal>(&ctx.entry, &scope_a(), &kid_a(), after, 2, &nonce)
            .unwrap()
    };
    let first = read(0);
    let got: Vec<u64> = first
        .versions
        .iter()
        .map(|r| r.key.version().get())
        .collect();
    assert_eq!((got, first.more), (vec![1, 2], true));
    let rest = read(2);
    let got: Vec<u64> = rest
        .versions
        .iter()
        .map(|r| r.key.version().get())
        .collect();
    assert_eq!((got, rest.more), (vec![3], false));
    for after in [3, 4, u64::MAX] {
        let past = read(after);
        assert!(past.versions.is_empty() && !past.more, "after {after}");
    }
}

// ---- op 0x0228 ListKeys --------------------------------------------------------------------------------------

impl Bed {
    /// Handles a `ListKeys` after `after` for `ctx`, sealed as `verify_admin_request` would seal it.
    fn list_keys(
        &mut self,
        ctx: &AdminContext,
        after: Option<KeyId>,
    ) -> Result<AdminOutcome, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let verified =
            VerifiedAdminRequest::seal(ctx.clone(), ListKeysOp { after }, u64::MAX, nonce);
        handle_admin(self.store.as_mut().unwrap(), verified, &no_successor)
    }

    /// A version-less KEK lineage `id` in `scope` for `purpose`: the store holds one lineage per key domain, and the
    /// bed's lineages hold `ObjectRecord`, so each added one takes another purpose of the bed's security domain.
    fn add_lineage(&self, scope: NamespaceScope, id: u8, purpose: KeyPurpose) -> KeyId {
        let key_id = KeyId::from_bytes(id16(id)).unwrap();
        self.store()
            .create_lineage(
                &self.entry(T0 - DAY),
                &LineageCreate {
                    key_id,
                    domain: KeyDomain::new(scope, Some(sd()), purpose).unwrap(),
                    class: KeyClass::Kek,
                    parent: None,
                    provider: provider(),
                    rotation: None,
                },
            )
            .unwrap();
        key_id
    }

    /// The listed key IDs, or the refusal.
    fn listed(&mut self, ctx: &AdminContext, after: Option<KeyId>) -> (Vec<KeyId>, bool) {
        let AdminOutcome::Keys(list) = self.list_keys(ctx, after).unwrap() else {
            panic!("not a key list");
        };
        (list.keys.iter().map(|k| k.key_id).collect(), list.more)
    }
}

/// ALLOW (SEAM-22 §3.19 op 0x0228 `ListKeys`, read-only): a key admin of namespace A lists A's lineages in `KeyId`
/// byte order with their version counters (`kid_a`: `Active` v3, next v4; a new lineage: none, next v1), and its nonce
/// is persisted. DENY (SEAM-14 INV-AUZ-15): namespace B's lineages are never listed to A, and B's admin sees only B's;
/// a cursor naming B's lineage lists only A's lineages after those bytes. No version record changes.
#[test]
fn inproc_list_keys_lists_only_the_callers_namespace_in_key_order() {
    let mut bed = Bed::new("list-keys-allow");
    let low = bed.add_lineage(scope_a(), 0x10, KeyPurpose::ManifestAuth);
    let high = bed.add_lineage(scope_a(), 0x80, KeyPurpose::KeyRecordVerify);
    let b_extra = bed.add_lineage(scope_b(), 0x6d, KeyPurpose::ManifestAuth);
    let before = bed.all_versions();

    let ctx = bed.ctx(requester(), 3, T0);
    let nonce = bed.admitted(&ctx, u64::MAX);
    let AdminOutcome::Keys(list) = bed.list_keys(&ctx, None).unwrap() else {
        panic!("not a key list");
    };
    assert_eq!(
        list,
        KeyList {
            keys: vec![
                KeySummaryView {
                    key_id: low,
                    current_active: None,
                    next_version: v(1),
                },
                KeySummaryView {
                    key_id: kid_a(),
                    current_active: Some(v(3)),
                    next_version: v(4),
                },
                KeySummaryView {
                    key_id: high,
                    current_active: None,
                    next_version: v(1),
                },
            ],
            more: false,
        }
    );
    let (_, live) = replay_state(&bed);
    assert!(
        live.contains(&(nonce.nonce, u64::MAX)),
        "its nonce is on disk"
    );
    use nv_stx_kms_proto::admin::{Body as _, ListKeysAnswer};
    let answer = list.answer();
    let bytes = answer.encode_body().unwrap();
    assert_eq!(ListKeysAnswer::decode_body(&bytes).unwrap(), answer);

    // DENY: a cursor naming namespace B's lineage lists A's lineages after its bytes, never B's
    let ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(bed.listed(&ctx, Some(kid_b())), (vec![high], false));
    // namespace B's admin sees only B's lineages
    let mut in_b = bed.ctx(requester(), 3, T0);
    in_b.scope = scope_b();
    assert_eq!(bed.listed(&in_b, None), (vec![kid_b(), b_extra], false));
    assert_eq!(bed.all_versions(), before, "a list changes no version");
}

/// DENY (SEAM-22 INV-KMS-22): a caller without `namespace.key-admin` (here `read-only`) is `AUZ_DENIED`; PRESERVE: the
/// key admin's list on the same bed. A namespace with no lineages lists none.
#[test]
fn inproc_list_keys_deny_role_then_preserve_and_an_empty_namespace() {
    let mut bed = Bed::new("list-keys-deny");
    let mut read_only = bed.ctx(requester(), 3, T0);
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    assert_eq!(bed.list_keys(&read_only, None), Err(AdminRefusal::Denied));
    let ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(bed.listed(&ctx, None), (vec![kid_a()], false));
    let mut empty = bed.ctx(requester(), 3, T0);
    empty.scope = NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x57)).unwrap(),
    };
    assert_eq!(bed.listed(&empty, None), (vec![], false));
}

/// Paging (the store read under a small page): two lineages and `more`, then the rest from the last one listed.
#[test]
fn inproc_list_keys_pages_by_cursor() {
    let bed = Bed::new("list-keys-page");
    let low = bed.add_lineage(scope_a(), 0x10, KeyPurpose::ManifestAuth);
    let high = bed.add_lineage(scope_a(), 0x80, KeyPurpose::KeyRecordVerify);
    let read = |after: Option<KeyId>| {
        let ctx = bed.ctx(requester(), 3, T0);
        let nonce = bed.admitted(&ctx, u64::MAX);
        let r = bed
            .store()
            .list_keys_admitted::<AdminRefusal>(&ctx.entry, &scope_a(), after.as_ref(), 2, &nonce)
            .unwrap();
        (
            r.lineages.iter().map(|l| l.key_id).collect::<Vec<_>>(),
            r.more,
        )
    };
    assert_eq!(read(None), (vec![low, kid_a()], true));
    assert_eq!(read(Some(kid_a())), (vec![high], false));
    assert_eq!(read(Some(high)), (vec![], false));
}

// ---- op 0x0201 RegisterSecurityDomain and the first-use BEP (WP-M0-20 task 4c slice 2c) ----------------------------

/// The bed's pool suite (`aes-256-gcm` v1, `ReprTag` 0x0202).
const SUITE: (u16, u16) = (0x0202, 1);

/// A security domain namespace A does not hold yet.
fn sd2() -> SecurityDomainId {
    SecurityDomainId::from_bytes(id16(0x5f)).unwrap()
}
fn bep_id(b: u8) -> nv_stx_types::id::BucketEncryptionProfileId {
    nv_stx_types::id::BucketEncryptionProfileId::from_bytes(id16(b)).unwrap()
}
/// A namespace with no key domain in the bed.
fn scope_c() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7d)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x57)).unwrap(),
    }
}
fn reg(
    security_domain: SecurityDomainId,
    bep: Option<nv_stx_types::id::BucketEncryptionProfileId>,
    (suite_code, suite_version): (u16, u16),
) -> SecurityDomainRegistration {
    SecurityDomainRegistration {
        security_domain,
        bep,
        suite_code,
        suite_version,
    }
}
/// The first key version's material in these tests: a distinct software blob (the oracle: it is stored as version 1
/// of the new lineage, never [`BLOB`]).
const FIRST_BLOB: [u8; 40] = [0x1f; 40];
/// A first-key rule that makes version 1 from [`FIRST_BLOB`].
fn first_key(_: &NamespaceKeyDomainRecord, _: &KeyRef) -> Option<VersionCreate> {
    Some(VersionCreate {
        material: KeyMaterialRef::Software {
            blob: FIRST_BLOB.to_vec(),
        },
        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
        wrapped_under: None,
        export_permitted: false,
    })
}
/// A first-key rule that makes nothing (a member without roots for the namespace).
fn no_key(_: &NamespaceKeyDomainRecord, _: &KeyRef) -> Option<VersionCreate> {
    None
}
/// The `object-record` key domain of `(scope, sd)`.
fn pool_domain(scope: NamespaceScope, sd: SecurityDomainId) -> KeyDomain {
    KeyDomain::new(scope, Some(sd), KeyPurpose::ObjectRecord).unwrap()
}
/// The record families op 0x0201 can write, in this order: domain, policy, lineage, version, security domain, BEP.
const OP_FAMILIES: [crate::state::families::Family; 6] = [
    crate::state::families::Family::Domain,
    crate::state::families::Family::Policy,
    crate::state::families::Family::Lineage,
    crate::state::families::Family::Version,
    crate::state::families::Family::SecurityDomain,
    crate::state::families::Family::BucketProfile,
];
const ALL_FALSE: Registered = Registered {
    domain_created: false,
    security_domain_added: false,
    bep_created: false,
    default_recorded: false,
};

impl Bed {
    /// The CP-023 service principal (role `namespace.key-domain-registrar` only) acting for `scope` at `T0`.
    fn registrar(&self, scope: NamespaceScope) -> AdminContext {
        let mut ctx = self.ctx(principal(0xc3), 3, T0);
        ctx.roles = [AdminRole::KeyDomainRegistrar].into_iter().collect();
        ctx.scope = scope;
        ctx
    }

    /// Handles op 0x0201 for `ctx`, sealed as `verify_admin_request` would seal it.
    fn register(
        &self,
        ctx: &AdminContext,
        r: SecurityDomainRegistration,
        key: FirstKeyMaterial<'_>,
    ) -> Result<Registered, AdminRefusal> {
        let nonce = self.admitted(ctx, u64::MAX);
        let verified = VerifiedAdminRequest::seal(ctx.clone(), r, u64::MAX, nonce);
        handle_register_security_domain(self.store(), verified, key)
    }

    /// The row count of each of [`OP_FAMILIES`].
    fn rows(&self) -> Vec<u64> {
        let view = self.view_now();
        OP_FAMILIES
            .iter()
            .map(|f| view.row_count(*f).unwrap())
            .collect()
    }

    /// The key policy of `(scope, sd)`'s `object-record` key domain.
    fn policy_of(&self, scope: NamespaceScope, sd: SecurityDomainId) -> Option<KeyPolicyRecord> {
        self.view_now()
            .policy_record(&pool_domain(scope, sd))
            .unwrap()
    }

    /// The current (`Active`) version record of `(scope, sd)`'s `object-record` key domain and its lineage.
    fn current_of(
        &self,
        scope: NamespaceScope,
        sd: SecurityDomainId,
    ) -> Option<(crate::state::records::KeyLineageRecord, KeyVersionRecord)> {
        use crate::policy::StateView as _;
        let view = self.view_now();
        let v = view.current_version(&pool_domain(scope, sd))?;
        let lineage = view.lineage(&scope, v.key.key_id()).unwrap().unwrap();
        let rec = view
            .version_record(&scope, v.key.key_id(), v.key.version())
            .unwrap()
            .unwrap();
        Some((lineage, rec))
    }

    fn view_now(&self) -> crate::state::store::StoreView<'_> {
        self.store()
            .view(ViewContext {
                entry: self.entry(T0),
                audit_tier: AuditReserveTier::Normal,
            })
            .unwrap()
    }

    /// The registered default of `(scope, sd)`.
    fn sd_default(&self, scope: NamespaceScope, sd: SecurityDomainId) -> Option<(u16, u16)> {
        self.store()
            .security_domain_record(&scope, &sd)
            .unwrap()
            .map(|r| (r.suite_code, r.suite_version))
    }

    /// The stored BEP projection of `(scope, bep)`.
    fn bep_of(
        &self,
        scope: NamespaceScope,
        bep: nv_stx_types::id::BucketEncryptionProfileId,
    ) -> Option<crate::policy::BepView> {
        use crate::policy::StateView as _;
        self.view_now().bep(&scope, bep)
    }

    /// The security domains of `scope`'s key domain, `None` without one.
    fn sds(&self, scope: NamespaceScope) -> Option<BTreeSet<SecurityDomainId>> {
        use crate::policy::StateView as _;
        self.view_now().domain(&scope).map(|d| d.security_domains)
    }

    /// Everything op 0x0201 can write for `scopes`, as one comparable value (the oracle of "a refusal writes nothing").
    #[allow(clippy::type_complexity)]
    fn registration_state(
        &self,
        scopes: &[NamespaceScope],
        beps: &[u8],
    ) -> (
        Vec<u64>,
        Vec<(
            Option<BTreeSet<SecurityDomainId>>,
            Vec<Option<(u16, u16)>>,
            Vec<Option<crate::policy::BepView>>,
            Vec<Option<KeyPolicyRecord>>,
        )>,
    ) {
        let per_scope = scopes
            .iter()
            .map(|s| {
                (
                    self.sds(*s),
                    [sd(), sd2()]
                        .iter()
                        .map(|d| self.sd_default(*s, *d))
                        .collect(),
                    beps.iter().map(|b| self.bep_of(*s, bep_id(*b))).collect(),
                    [sd(), sd2()]
                        .iter()
                        .map(|d| self.policy_of(*s, *d))
                        .collect(),
                )
            })
            .collect();
        (self.rows(), per_scope)
    }
}

/// ALLOW (SEAM-22 §3.19 row 0x0201, option (B)): the CP-023 service principal registers namespace A's existing
/// security domain without a BEP (the default alone is recorded), then a new security domain with a BEP (added,
/// default recorded, BEP written at that default); each equal replay answers all-false and writes nothing but its
/// nonce. A key admin may register too. The wire answer carries the same four flags.
#[test]
fn inproc_register_allow_with_and_without_a_bep_and_an_equal_replay_changes_nothing() {
    let bed = Bed::new("register-allow");
    let c = bed.registrar(scope_a());
    assert_eq!(bed.sd_default(scope_a(), sd()), None);
    let rows0 = bed.rows();
    let first = bed.register(&c, reg(sd(), None, SUITE), &no_key).unwrap();
    // an existing security domain is not provisioned again: only its default (family 0x11) is written
    let mut want = rows0.clone();
    want[4] += 1;
    assert_eq!(bed.rows(), want);
    assert_eq!(
        first,
        Registered {
            default_recorded: true,
            ..ALL_FALSE
        }
    );
    assert_eq!(bed.sd_default(scope_a(), sd()), Some(SUITE));
    assert_eq!(bed.bep_of(scope_a(), bep_id(0x41)), None);
    // the wire answer
    let answer = first.answer();
    assert!(
        answer.default_recorded
            && !answer.domain_created
            && !answer.security_domain_added
            && !answer.bep_created
    );

    // an equal replay: all false, only its nonce written
    let (_, nonces) = replay_state(&bed);
    let state = bed.registration_state(&[scope_a(), scope_b()], &[0x41]);
    let c = bed.registrar(scope_a());
    assert_eq!(
        bed.register(&c, reg(sd(), None, SUITE), &first_key),
        Ok(ALL_FALSE)
    );
    assert_eq!(
        bed.registration_state(&[scope_a(), scope_b()], &[0x41]),
        state
    );
    assert_eq!(replay_state(&bed).1.len(), nonces.len() + 1);

    // a new security domain with a BEP
    let c = bed.registrar(scope_a());
    let rows1 = bed.rows();
    assert_eq!(bed.policy_of(scope_a(), sd2()), None);
    assert!(bed.current_of(scope_a(), sd2()).is_none());
    assert_eq!(
        bed.register(&c, reg(sd2(), Some(bep_id(0x41)), SUITE), &first_key),
        Ok(Registered {
            security_domain_added: true,
            bep_created: true,
            default_recorded: true,
            ..ALL_FALSE
        })
    );
    assert_eq!(bed.sds(scope_a()), Some(BTreeSet::from([sd(), sd2()])));
    // provisioned in the same transaction: one policy, one lineage, one version, one default, one BEP
    let want: Vec<u64> = rows1
        .iter()
        .zip([0, 1, 1, 1, 1, 1])
        .map(|(r, d)| r + d)
        .collect();
    assert_eq!(bed.rows(), want);
    let policy = bed.policy_of(scope_a(), sd2()).unwrap();
    assert_eq!(policy.policy_generation.get(), 1);
    assert_eq!(policy.domain, pool_domain(scope_a(), sd2()));
    assert_eq!(
        policy.allowed_roles,
        vec![(KmsClientRole::Storage, KeyOps::WRAP.union(KeyOps::UNWRAP))]
    );
    assert_eq!(policy.modes, vec![ReleaseMode::PrewrappedPool]);
    assert!(!policy.export_permitted);
    let (lineage, v1) = bed.current_of(scope_a(), sd2()).unwrap();
    assert_eq!(lineage.domain, pool_domain(scope_a(), sd2()));
    assert_eq!(lineage.next_version.get(), 2);
    assert_eq!(v1.key.version().get(), 1);
    assert_eq!(v1.state, KeyVersionState::Active);
    assert_eq!(v1.state_generation, 1);
    assert_eq!(
        v1.material,
        KeyMaterialRef::Software {
            blob: FIRST_BLOB.to_vec()
        }
    );
    let provisioned = (
        bed.rows(),
        bed.policy_of(scope_a(), sd2()),
        bed.current_of(scope_a(), sd2()),
    );
    assert_eq!(bed.sd_default(scope_a(), sd2()), Some(SUITE));
    assert_eq!(
        bed.bep_of(scope_a(), bep_id(0x41)),
        Some(crate::policy::BepView {
            security_domain: sd2(),
            suite_code: SUITE.0,
            suite_version: SUITE.1,
        })
    );
    // namespace B is untouched
    assert_eq!(bed.bep_of(scope_b(), bep_id(0x41)), None);
    assert_eq!(bed.sd_default(scope_b(), sd2()), None);

    // its equal replays (with and without the BEP), and a key admin's equal registration: no second policy or
    // lineage, no version or generation moved, and the first-key rule is never asked (`no_key` would refuse)
    for bep in [Some(bep_id(0x41)), None] {
        let c = bed.registrar(scope_a());
        let answer = bed.register(&c, reg(sd2(), bep, SUITE), &no_key);
        assert_eq!(answer, Ok(ALL_FALSE));
        assert_eq!(
            nv_stx_kms_proto::admin::Body::encode_body(&answer.unwrap().answer())
                .unwrap()
                .len(),
            0,
            "every replay answers the same (empty) body"
        );
    }
    let admin_ctx = bed.ctx(requester(), 3, T0);
    assert_eq!(
        bed.register(&admin_ctx, reg(sd(), None, SUITE), &first_key),
        Ok(ALL_FALSE)
    );
    assert_eq!(
        (
            bed.rows(),
            bed.policy_of(scope_a(), sd2()),
            bed.current_of(scope_a(), sd2()),
        ),
        provisioned
    );
}

/// DENY (SEAM-22 INV-KMS-22, SEAM-02 INV-DM-13), each with nothing of the op written:
/// - a caller with neither the registrar nor the key-admin role is `AUZ_DENIED`;
/// - re-registering a security domain at another suite code or version is `KMS_STATE_CONFLICT`;
/// - naming an existing BEP ID for another security domain (altering it) is `KMS_STATE_CONFLICT`, and the new security
///   domain is not added either (one transaction);
/// - naming a BEP ID namespace A holds from namespace B (a collision) is `KMS_STATE_CONFLICT`.
///
/// Each refusal writes its admitted nonce only. PRESERVE: namespace B registers its own BEP.
#[test]
fn inproc_register_deny_role_other_suite_altered_bep_and_collision_then_preserve() {
    let bed = Bed::new("register-deny");
    let scopes = [scope_a(), scope_b()];
    let beps = [0x41, 0x42];

    let mut read_only = bed.registrar(scope_a());
    read_only.roles = [AdminRole::ReadOnly].into_iter().collect();
    let before = bed.registration_state(&scopes, &beps);
    let (_, nonces) = replay_state(&bed);
    assert_eq!(
        bed.register(&read_only, reg(sd(), Some(bep_id(0x41)), SUITE), &first_key),
        Err(AdminRefusal::Denied)
    );
    assert_eq!(bed.registration_state(&scopes, &beps), before);
    assert_eq!(replay_state(&bed).1.len(), nonces.len() + 1, "its nonce");

    // namespace A: sd() at SUITE with BEP 0x41
    let c = bed.registrar(scope_a());
    bed.register(&c, reg(sd(), Some(bep_id(0x41)), SUITE), &first_key)
        .unwrap();
    let before = bed.registration_state(&scopes, &beps);

    for other in [(0x0203, 1), (0x0202, 2)] {
        let c = bed.registrar(scope_a());
        let err = bed
            .register(&c, reg(sd(), None, other), &first_key)
            .unwrap_err();
        assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{other:?}: {err:?}");
    }
    assert_eq!(bed.registration_state(&scopes, &beps), before);

    // altering BEP 0x41: another security domain, and another suite under the same one
    let c = bed.registrar(scope_a());
    let err = bed
        .register(&c, reg(sd2(), Some(bep_id(0x41)), SUITE), &first_key)
        .unwrap_err();
    assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{err:?}");
    assert_eq!(bed.registration_state(&scopes, &beps), before);
    assert_eq!(bed.sds(scope_a()), Some(BTreeSet::from([sd()])));

    // the collision: namespace B (which holds sd() too) names namespace A's BEP ID
    let c = bed.registrar(scope_b());
    let err = bed
        .register(&c, reg(sd(), Some(bep_id(0x41)), SUITE), &first_key)
        .unwrap_err();
    assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{err:?}");
    assert_eq!(bed.registration_state(&scopes, &beps), before);
    assert_eq!(bed.sd_default(scope_b(), sd()), None);

    // PRESERVE: namespace B registers with a BEP ID of its own
    let c = bed.registrar(scope_b());
    assert_eq!(
        bed.register(&c, reg(sd(), Some(bep_id(0x42)), SUITE), &first_key),
        Ok(Registered {
            bep_created: true,
            default_recorded: true,
            ..ALL_FALSE
        })
    );
    assert_eq!(
        bed.bep_of(scope_a(), bep_id(0x41))
            .map(|b| b.security_domain),
        Some(sd())
    );
}

/// DENY (XO rulings of 13 Nov 2026, 2 and 3): a namespace with no key domain is `ERR_UNSUPPORTED` with nothing written,
/// whatever the first-key rule (no run-time key domain: a `local-software` domain's roots need ARR, genesis only); a
/// new security domain whose first key version the member cannot make is `ERR_UNSUPPORTED` with no security domain,
/// policy, lineage, version, default or BEP written. Each writes its admitted nonce only. An expired verification is
/// `AUZ_TOKEN_EXPIRED` before the store is read. PRESERVE: with a first key, the same new security domain registers.
#[test]
fn inproc_register_without_a_key_domain_or_a_first_key_and_past_expiry() {
    let bed = Bed::new("register-domain");
    let scopes = [scope_a(), scope_b(), scope_c()];
    let before = bed.registration_state(&scopes, &[0x43]);
    let (_, nonces) = replay_state(&bed);
    let c = bed.registrar(scope_c());
    let err = bed
        .register(&c, reg(sd(), Some(bep_id(0x43)), SUITE), &first_key)
        .unwrap_err();
    assert_eq!(
        err,
        AdminRefusal::Unsupported("a run-time key domain with root material is not made here")
    );
    assert_eq!(err.code(), Some("ERR_UNSUPPORTED"), "{err:?}");
    assert_eq!(bed.sds(scope_c()), None);
    assert_eq!(bed.sd_default(scope_c(), sd()), None);
    assert_eq!(bed.bep_of(scope_c(), bep_id(0x43)), None);
    assert_eq!(bed.registration_state(&scopes, &[0x43]), before);
    assert_eq!(
        replay_state(&bed).1.len(),
        nonces.len() + 1,
        "its nonce only"
    );

    // a new security domain with no first key version
    let c = bed.registrar(scope_a());
    let err = bed
        .register(&c, reg(sd2(), Some(bep_id(0x43)), SUITE), &no_key)
        .unwrap_err();
    assert_eq!(
        err,
        AdminRefusal::Unsupported(crate::state::store::NO_FIRST_KEY)
    );
    assert_eq!(err.code(), Some("ERR_UNSUPPORTED"));
    assert_eq!(bed.registration_state(&scopes, &[0x43]), before);
    assert_eq!(bed.sds(scope_a()), Some(BTreeSet::from([sd()])));
    assert!(bed.current_of(scope_a(), sd2()).is_none());
    // PRESERVE
    let c = bed.registrar(scope_a());
    assert_eq!(
        bed.register(&c, reg(sd2(), Some(bep_id(0x43)), SUITE), &first_key),
        Ok(Registered {
            security_domain_added: true,
            bep_created: true,
            default_recorded: true,
            ..ALL_FALSE
        })
    );
    assert!(bed.current_of(scope_a(), sd2()).is_some());

    // expired: the entry's upper bound is past the assertion's expiry
    let c = bed.registrar(scope_a());
    let nonce = bed.admitted(&c, u64::try_from(T0).unwrap());
    let verified =
        VerifiedAdminRequest::seal(c, reg(sd(), None, SUITE), u64::try_from(T0).unwrap(), nonce);
    let err = handle_register_security_domain(bed.store(), verified, &first_key).unwrap_err();
    assert_eq!(err.code(), Some("AUZ_TOKEN_EXPIRED"));
    assert_eq!(bed.sd_default(scope_a(), sd()), None);
}

/// First use (option (B)), the store half: [`StoreView::first_use_bep`] offers a BEP only for a security domain
/// registered to the session's own namespace at the batch's suite, and never for (a) an unregistered security
/// domain, (b) another suite, (d) another namespace's registered security domain, (e) a BEP ID another namespace
/// holds. ALLOW: [`Store::record_pool_lease`] writes it with the lease at the registered default; the next batch finds
/// it stored (no second create, `Ok(false)`).
#[test]
fn first_use_bep_only_for_the_sessions_registered_security_domain_at_its_default() {
    use crate::policy::StateView as _;
    let bed = Bed::new("first-use");
    let ka = kdomain(scope_a());
    let fresh = bep_id(0x50);
    // (a) not registered yet
    assert_eq!(
        bed.view_now()
            .first_use_bep(&scope_a(), &ka, fresh, SUITE.0),
        None
    );
    let c = bed.registrar(scope_a());
    bed.register(&c, reg(sd(), None, SUITE), &first_key)
        .unwrap();
    // namespace B: sd() registered with its own BEP 0x51
    let c = bed.registrar(scope_b());
    bed.register(&c, reg(sd(), Some(bep_id(0x51)), SUITE), &first_key)
        .unwrap();
    let view = bed.view_now();
    // (b) another suite
    assert_eq!(view.first_use_bep(&scope_a(), &ka, fresh, 0x0203), None);
    // (d) a session of namespace B naming namespace A's domain, and the reverse
    assert_eq!(view.first_use_bep(&scope_b(), &ka, fresh, SUITE.0), None);
    assert_eq!(
        view.first_use_bep(&scope_a(), &kdomain(scope_b()), fresh, SUITE.0),
        None
    );
    // (e) namespace B's BEP ID from namespace A
    assert_eq!(
        view.first_use_bep(&scope_a(), &ka, bep_id(0x51), SUITE.0),
        None
    );
    // a security domain the namespace does not hold
    let other_sd = KeyDomain::new(scope_a(), Some(sd2()), KeyPurpose::ObjectRecord).unwrap();
    assert_eq!(
        view.first_use_bep(&scope_a(), &other_sd, fresh, SUITE.0),
        None
    );
    assert!(view.fault().is_none());

    // ALLOW
    let first = view.first_use_bep(&scope_a(), &ka, fresh, SUITE.0).unwrap();
    assert_eq!(first.scope(), &scope_a());
    assert_eq!(first.bep(), fresh);
    let pending = crate::policy::BepView {
        security_domain: sd(),
        suite_code: SUITE.0,
        suite_version: SUITE.1,
    };
    // the decision sees the pending BEP for its own (namespace, BEP) only
    let with = WithFirstUseBep::new(&view, Some(&first));
    assert_eq!(with.bep(&scope_a(), fresh), Some(pending));
    assert_eq!(with.bep(&scope_b(), fresh), None);
    assert_eq!(with.bep(&scope_a(), bep_id(0x52)), None);
    drop(view);

    let lease = lease_on(kref(scope_a(), kid_a(), 3), 0x31, T0, 60_000);
    assert_eq!(
        bed.store()
            .record_pool_lease(&bed.entry(T0), &lease, Some(&first)),
        Ok(true)
    );
    assert_eq!(bed.bep_of(scope_a(), fresh), Some(pending));
    assert_eq!(
        bed.view_now().lease(&scope_a(), lease.lease_id),
        Some(lease.clone())
    );
    // the second batch: the BEP is stored, nothing is offered, and the lease records with no create
    assert_eq!(
        bed.view_now()
            .first_use_bep(&scope_a(), &ka, fresh, SUITE.0),
        None
    );
    let second = lease_on(kref(scope_a(), kid_a(), 3), 0x32, T0, 60_000);
    assert_eq!(
        bed.store().record_pool_lease(&bed.entry(T0), &second, None),
        Ok(false)
    );
    assert_eq!(bed.bep_of(scope_a(), fresh), Some(pending));
}

/// First use, inside the transaction: a first-use BEP whose ID another namespace took after the decision is refused
/// `Conflict` and the lease is not recorded (the other BEP unchanged); a lease outside the first-use BEP's namespace
/// is `Invalid` and writes neither. PRESERVE: the same first use commits with a lease of its own namespace.
#[test]
fn first_use_bep_rules_are_checked_again_when_the_lease_commits() {
    use crate::policy::StateView as _;
    let bed = Bed::new("first-use-race");
    let ka = kdomain(scope_a());
    let c = bed.registrar(scope_a());
    bed.register(&c, reg(sd(), None, SUITE), &first_key)
        .unwrap();
    let first = bed
        .view_now()
        .first_use_bep(&scope_a(), &ka, bep_id(0x60), SUITE.0)
        .unwrap();

    // namespace B takes the ID first
    let c = bed.registrar(scope_b());
    bed.register(&c, reg(sd(), Some(bep_id(0x60)), SUITE), &first_key)
        .unwrap();
    let theirs = bed.bep_of(scope_b(), bep_id(0x60));
    let lease = lease_on(kref(scope_a(), kid_a(), 3), 0x33, T0, 60_000);
    assert_eq!(
        bed.store()
            .record_pool_lease(&bed.entry(T0), &lease, Some(&first)),
        Err(StoreError::Conflict("bep"))
    );
    assert_eq!(bed.bep_of(scope_a(), bep_id(0x60)), None);
    assert_eq!(bed.bep_of(scope_b(), bep_id(0x60)), theirs);
    assert_eq!(bed.view_now().lease(&scope_a(), lease.lease_id), None);

    // a lease in namespace B carrying namespace A's first-use BEP
    let first = bed
        .view_now()
        .first_use_bep(&scope_a(), &ka, bep_id(0x61), SUITE.0)
        .unwrap();
    let foreign = lease_on(kref(scope_b(), kid_b(), 2), 0x34, T0, 60_000);
    assert_eq!(
        bed.store()
            .record_pool_lease(&bed.entry(T0), &foreign, Some(&first)),
        Err(StoreError::Invalid("first-use bep scope"))
    );
    assert_eq!(bed.view_now().lease(&scope_b(), foreign.lease_id), None);
    assert_eq!(bed.bep_of(scope_a(), bep_id(0x61)), None);

    // PRESERVE: the same first use commits with a lease of its own namespace
    assert_eq!(
        bed.store()
            .record_pool_lease(&bed.entry(T0), &lease, Some(&first)),
        Ok(true)
    );
    assert!(bed.bep_of(scope_a(), bep_id(0x61)).is_some());
}

/// `verify_admin_request` (slice 3a), on this module's store fixtures.
mod wire;
