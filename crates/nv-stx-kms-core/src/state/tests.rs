//! Unit tests of the state store (WP-D3-14 task 2): every record codec round-trips and refuses its malformed forms;
//! the store persists across reopen and seals its values; the format guard refuses (CT-KMS-29 unit part) and
//! admits; `decide_lease` runs on persisted state (CT-KMS-06 over the store); the lease cap and expiry.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::{
    AuthClass, AuthorityStamp, KeySelector, KeyTransportReport, KeyTransportReportParts, KxClass,
    Separation, TransportKind,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, KmsClientRole, ReleaseMode};
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::{
    InstanceGeneration, KeyPolicyGeneration, RecoveryGeneration, TimePolicyGeneration,
};
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, CustodyProviderId, InstanceId, KeyAuthorityId,
    KeyHierarchyId, KeyId, KeyRequestId, KmsApprovalId, KmsMemberId, LeaseId, NamespaceId, NodeId,
    PrincipalId, RestoreId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair};
use nv_stx_kms_proto::registry::SigAlg;

use crate::hierarchy::{Id16, KEY_LEN};
use crate::policy::{
    AuditIndex, AuditReserveTier, DenyDetail, DenyRow, DomainState, KeyVersionState, LeaseDecision,
    LeaseKind, LeaseProposal, LeaseRecord, LeaseState, Recipient, RestorePhase, RevocationSeq,
    SessionFacts, StateView, decide_lease,
};
use crate::seal::manifest::{PinnedKey, RecordSignature, ReleaseFloor};
use crate::secret_memory::SecretArena;
use crate::state::ausk::{
    AUSK_SLOT_LEN, AuskRecord, AuskSigner, AuthoritySigner, MetaSigFault, decode_meta_signatures,
    encode_meta_signatures, meta_signing_input, verify_meta,
};
use crate::state::codec::{Record, RecordError};
use crate::state::families::{
    Family, META_STORE, META_STORE_FORMAT, META_STORE_SIG, ausk_key, i64_from_ordered, meta_key,
    ordered_i64,
};
use crate::state::records::{
    AdminNonceRecord, AdminReplayMark, AdmissionFeedRecord, AdmissionFloorRecord, AssignmentRecord,
    AuthorityRecord, BepRecord, DestroyIntent, DestroyStage, KeyClass, KeyLineageRecord,
    KeyMaterialRef, KeyPolicyRecord, KeyVersionRecord, MAX_SEAL_NONCES, NamespaceKeyDomainRecord,
    OfficerPolicy, PolicyPool, PolicyRate, PolicySignature, RevocationClass, RevocationReason,
    RevocationRecord, SecurityDomainRecord, StoreMetaRecord, TrustDomain, VersionSealLog,
    WRAP_ALG_KMS_KWP_CTX_V1,
};
use crate::state::store::{
    EntryContext, FormatRefusal, LEASE_RECORD_RETENTION_MS, LineageCreate, OpenOptions, STORE_FILE,
    STORE_FORMAT, SekSource, Store, StoreError, VersionCreate, ViewContext,
};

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
fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x55)).unwrap(),
    }
}
fn authority() -> KeyAuthorityId {
    KeyAuthorityId::from_bytes(id16(0x0a)).unwrap()
}
fn sd() -> SecurityDomainId {
    SecurityDomainId::from_bytes(id16(0x5d)).unwrap()
}
fn kdomain() -> KeyDomain {
    KeyDomain::new(scope(), Some(sd()), KeyPurpose::ObjectRecord).unwrap()
}
fn key_id() -> KeyId {
    KeyId::from_bytes(id16(0x6b)).unwrap()
}
fn kref(kid: KeyId, v: u64) -> KeyRef {
    KeyRef::new(authority(), kdomain(), kid, KeyVersion::new(v).unwrap())
}
fn node() -> NodeId {
    NodeId::from_bytes(id16(0x11)).unwrap()
}
fn member() -> KmsMemberId {
    KmsMemberId::from_bytes(id16(0x70)).unwrap()
}
fn provider() -> CustodyProviderId {
    CustodyProviderId::from_bytes(id16(0x71)).unwrap()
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
fn transport() -> KeyTransportReport {
    KeyTransportReport::new(KeyTransportReportParts {
        authority: authority(),
        profile: profile("hybrid-kms"),
        transport: TransportKind::Tcp,
        tls_version: 0x0304,
        cipher_suite: 0x1302,
        kx_group: 0x11EC,
        kx_class: KxClass::HybridPq,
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
const T0: i64 = 1_793_577_600_000;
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
fn stamp(index: u64) -> AuthorityStamp {
    AuthorityStamp::new(1, index, member())
}
/// The entry at commit index `index`, with the leader's interval starting at `lower`.
fn entry(index: u64, lower: i64) -> EntryContext {
    EntryContext {
        stamp: stamp(index),
        audit: AuditIndex(index),
        now: now(lower, lower + 1500),
    }
}
fn view_ctx(e: EntryContext) -> ViewContext {
    ViewContext {
        entry: e,
        audit_tier: AuditReserveTier::Normal,
    }
}
fn software(sv: u32) -> ReleaseFloor {
    ReleaseFloor {
        artifact_name: "nv-stx-kms".to_owned(),
        security_version: sv,
    }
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

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "nvstx-kms-state-{}-{tag}-{}",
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

fn opts(sv: u32) -> OpenOptions {
    OpenOptions::new(authority(), software(sv))
}

/// A test AuSK: its signer (PKCS#8 in a locked arena slot) and the test's own copy of the PKCS#8, to scan for.
struct TestAusk {
    pkcs8: Vec<u8>,
    signer: Arc<AuskSigner>,
}
fn ausk_arena() -> SecretArena {
    SecretArena::new(rustix::param::page_size(), AUSK_SLOT_LEN).unwrap()
}
fn make_ausk(id: u8) -> TestAusk {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let signer = AuskSigner::from_pkcs8(&ausk_arena(), Id16([id; 16]), doc.as_ref()).unwrap();
    TestAusk {
        pkcs8: doc.as_ref().to_vec(),
        signer: Arc::new(signer),
    }
}
/// The authority's AuSK every store of these tests is signed by (one per test process).
fn ausk_a() -> &'static TestAusk {
    static A: OnceLock<TestAusk> = OnceLock::new();
    A.get_or_init(|| make_ausk(0xa5))
}
/// Another authority's AuSK, never pinned beside A.
fn ausk_b() -> &'static TestAusk {
    static B: OnceLock<TestAusk> = OnceLock::new();
    B.get_or_init(|| make_ausk(0xb6))
}
fn pin(t: &TestAusk) -> PinnedKey<'_> {
    PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: t.signer.key_id(),
        public_key: t.signer.public_key(),
    }
}
fn signer_of(t: &TestAusk) -> Arc<dyn AuthoritySigner> {
    t.signer.clone()
}
/// Opens the test store under A; a directory with no store file yet gets the explicit genesis first (fixture setup).
fn open(dir: &TempDir, o: &OpenOptions) -> Result<Store, StoreError> {
    if dir.path().join(STORE_FILE).exists() {
        Store::open(dir.path(), o, &[pin(ausk_a())], sek(), signer_of(ausk_a()))
    } else {
        Store::genesis(dir.path(), o, &[pin(ausk_a())], sek(), signer_of(ausk_a()))
    }
}

/// Writes one raw value into a table of a closed store (the tests' way to plant a bumped format or a tampered value).
fn raw_put(dir: &TempDir, table_name: &str, key: &[u8], value: Option<&[u8]>) {
    let db = redb::Database::create(dir.path().join(STORE_FILE)).unwrap();
    let txn = db.begin_write().unwrap();
    {
        let def: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new(table_name);
        let mut t = txn.open_table(def).unwrap();
        match value {
            Some(v) => {
                t.insert(key, v).unwrap();
            }
            None => {
                t.remove(key).unwrap();
            }
        }
    }
    txn.commit().unwrap();
}

// ---- record samples -----------------------------------------------------------------------------------------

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
fn domain_rec() -> NamespaceKeyDomainRecord {
    NamespaceKeyDomainRecord {
        scope: scope(),
        hierarchy_id: KeyHierarchyId::from_bytes(id16(0x64)).unwrap(),
        state: DomainState::Active,
        custody: profile("kms-custody-colocated-dev"),
        required_transport: profile("hybrid-kms"),
        revocation_class: RevocationClass::Standard,
        recovery_generation: RecoveryGeneration::new(1).unwrap(),
        nrk: kref(KeyId::from_bytes(id16(0x01)).unwrap(), 1),
        nrsk: kref(KeyId::from_bytes(id16(0x02)).unwrap(), 1),
        security_domains: [sd()].into_iter().collect(),
        provider: provider(),
        restore: None,
        created: AuditIndex(1),
        state_stamp: stamp(1),
    }
}
fn policy_rec(generation: u64) -> KeyPolicyRecord {
    KeyPolicyRecord {
        domain: kdomain(),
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
        destroy_approvals: 2,
        not_before: UnixMillis::from_millis(T0 - 1),
        not_after: UnixMillis::from_millis(T0 + 31_536_000_000),
        signatures: Vec::new(),
    }
}
fn lineage_rec() -> KeyLineageRecord {
    KeyLineageRecord {
        key_id: key_id(),
        domain: kdomain(),
        class: KeyClass::Kek,
        parent: None,
        provider: provider(),
        current_active: Some(KeyVersion::new(1).unwrap()),
        next_version: KeyVersion::new(2).unwrap(),
        rotation: Some(86_400_000),
        created: AuditIndex(3),
    }
}
/// A distinctive "wrapped key" blob: the plaintext scan looks for it in the store file.
const BLOB: [u8; 40] = [0xa5; 40];
fn version_rec() -> KeyVersionRecord {
    KeyVersionRecord {
        key: kref(key_id(), 1),
        state: KeyVersionState::Active,
        state_generation: 1,
        material: KeyMaterialRef::Software {
            blob: BLOB.to_vec(),
        },
        wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
        wrapped_under: Some(kref(KeyId::from_bytes(id16(0x01)).unwrap(), 1)),
        created_stamp: stamp(4),
        state_stamp: stamp(4),
        export_permitted: true,
        backup_coverage: None,
        destroy: None,
        decrypt_only_since_ms: None,
    }
}
fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(b)).unwrap()
}
/// A Revoked version with a committed (Cooling) intent: requester 0xa0, approvers 0xb1 and 0xb2.
fn cooling_rec() -> KeyVersionRecord {
    let mut rec = version_rec();
    rec.state = KeyVersionState::DestroyPending;
    rec.destroy = Some(DestroyIntent {
        requester: principal(0xa0),
        reason: RevocationReason::KeyCompromised,
        cooling_days: 7,
        approvers: [
            (principal(0xb2), UnixMillis::from_millis(T0 + 60_000)),
            (principal(0xb1), UnixMillis::from_millis(T0)),
        ]
        .into_iter()
        .collect(),
        stage: DestroyStage::Cooling {
            prior: KeyVersionState::Revoked,
            requested_at: UnixMillis::from_millis(T0 + 1500),
        },
    });
    rec
}
fn revocation_rec() -> RevocationRecord {
    RevocationRecord {
        revocation_seq: 7,
        reason: RevocationReason::KeyCompromised,
        scope: Some(scope()),
        lease_ids: [LeaseId::from_bytes(id16(0x22)).unwrap()]
            .into_iter()
            .collect(),
        key: Some(kref(key_id(), 1)),
        purpose: Some(KeyPurpose::ObjectRecord),
        admission_id: Some(recipient().admission_id),
        recipient: Some((node(), recipient().instance_id)),
    }
}
fn bep_id() -> BucketEncryptionProfileId {
    BucketEncryptionProfileId::from_bytes(id16(0xbe)).unwrap()
}
fn bep_rec() -> BepRecord {
    BepRecord {
        security_domain: sd(),
        suite_code: 0x0202,
        suite_version: 1,
    }
}
fn storage_assignment() -> AssignmentRecord {
    AssignmentRecord {
        admitted_role: ServiceRole::Storage,
        lb_purposes: BTreeSet::new(),
    }
}
/// A lease of `kref(key_id(), 1)` issued at `[lower, lower + 1500]` for `ttl_ms`.
fn lease_rec(id: u8, lower: i64, ttl_ms: u32) -> LeaseRecord {
    LeaseRecord {
        lease_id: LeaseId::from_bytes(id16(id)).unwrap(),
        key: kref(key_id(), 1),
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        recipient: recipient(),
        request_id: KeyRequestId::from_bytes(id16(0x63)).unwrap(),
        issued: stamp(9),
        issued_at: now(lower, lower + 1500),
        ttl_ms,
        renewals: 0,
        state: LeaseState::Active,
        revocation_seq_at_issue: RevocationSeq(0),
        policy_generation: KeyPolicyGeneration::new(3).unwrap(),
        transport_digest: [0x0d; 32],
        pool: None,
        audit: AuditIndex(9),
    }
}

// ---- codec: round trips and refusals ------------------------------------------------------------------------

#[track_caller]
fn round_trip<R: Record + PartialEq + Debug>(rec: &R) -> Vec<u8> {
    let bytes = rec.to_record_bytes().unwrap();
    let back = R::from_record_bytes(&bytes).unwrap();
    assert_eq!(&back, rec);
    assert_eq!(
        back.to_record_bytes().unwrap(),
        bytes,
        "one encoding per value"
    );
    bytes
}

/// The refusals every record shares: struct code, schema version, truncation at every length, trailing bytes.
#[track_caller]
fn common_refusals<R: Record + Debug>(bytes: &[u8]) {
    let mut b = bytes.to_vec();
    b[1] ^= 0x01;
    assert_eq!(
        R::from_record_bytes(&b).unwrap_err(),
        RecordError::StructCode(u16::from_be_bytes([b[0], b[1]]))
    );
    let mut b = bytes.to_vec();
    b[3] = 0x7f;
    assert_eq!(
        R::from_record_bytes(&b).unwrap_err(),
        RecordError::SchemaVersion(0x7f)
    );
    for n in 0..bytes.len() {
        assert!(
            R::from_record_bytes(&bytes[..n]).is_err(),
            "truncated to {n}"
        );
    }
    let mut b = bytes.to_vec();
    b.push(0);
    assert_eq!(
        R::from_record_bytes(&b).unwrap_err(),
        RecordError::Malformed
    );
}

#[track_caller]
fn refused_at<R: Record + Debug>(bytes: &[u8], at: usize, patch: &[u8], want: RecordError) {
    let mut b = bytes.to_vec();
    b[at..at + patch.len()].copy_from_slice(patch);
    assert_eq!(R::from_record_bytes(&b).unwrap_err(), want);
}

#[test]
fn authority_record_codec() {
    let bytes = round_trip(&authority_rec());
    common_refusals::<AuthorityRecord>(&bytes);
    // epoch at 4 + 16: 2^24 would overflow the AuthorityStamp term.
    refused_at::<AuthorityRecord>(&bytes, 20, &[1, 0, 0, 0], RecordError::Invalid("epoch"));
    let mut bad = authority_rec();
    bad.officers.threshold = 2;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("officers")
    );
    let mut bad = authority_rec();
    bad.sek_generation = 0;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("sek_generation")
    );
    for td in ["", "dev-", "Prod", "staging", "dev-UPPER"] {
        assert_eq!(
            TrustDomain::new(td).unwrap_err(),
            RecordError::Invalid("trust_domain")
        );
    }
    assert!(TrustDomain::new("prod").is_ok());
}

#[test]
fn domain_record_codec() {
    let bytes = round_trip(&domain_rec());
    let mut restoring = domain_rec();
    restoring.state = DomainState::Restoring;
    restoring.restore = Some((
        RestoreId::from_bytes(id16(0x83)).unwrap(),
        RestorePhase::Staging,
    ));
    round_trip(&restoring);
    common_refusals::<NamespaceKeyDomainRecord>(&bytes);
    // state at 4 + 32 + 16.
    refused_at::<NamespaceKeyDomainRecord>(
        &bytes,
        52,
        &[0, 9],
        RecordError::UnknownVariant {
            kind: "DomainState",
            code: 9,
        },
    );
    refused_at::<NamespaceKeyDomainRecord>(&bytes, 52, &[0, 4], RecordError::Invalid("restore"));
    let mut bad = domain_rec();
    bad.nrk = KeyRef::new(
        authority(),
        KeyDomain::new(
            NamespaceScope {
                tenant: TenantId::from_bytes(id16(0x01)).unwrap(),
                namespace: NamespaceId::from_bytes(id16(0x02)).unwrap(),
            },
            Some(sd()),
            KeyPurpose::ObjectRecord,
        )
        .unwrap(),
        key_id(),
        KeyVersion::new(1).unwrap(),
    );
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("nrk")
    );
}

#[test]
fn policy_record_codec() {
    let bytes = round_trip(&policy_rec(3));
    let mut signed = policy_rec(4);
    signed.signatures = vec![PolicySignature {
        sig_alg: 0x0001,
        signer_key_id: key_id(),
        signature: vec![0x51; 96],
    }];
    round_trip(&signed);
    common_refusals::<KeyPolicyRecord>(&bytes);
    let mut bad = policy_rec(3);
    bad.export_permitted = false;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("modes")
    );
    let mut bad = policy_rec(3);
    bad.revocation_class = RevocationClass::Strict;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("confirm_within_ms")
    );
    let mut bad = policy_rec(3);
    bad.pool.max_batch = 257;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("pool.max_batch")
    );
    let mut bad = policy_rec(3);
    bad.allowed_roles = vec![
        (KmsClientRole::Storage, KeyOps::WRAP),
        (KmsClientRole::Storage, KeyOps::UNWRAP),
    ];
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("allowed_roles")
    );
    // policy_generation at 4 + 50: zero is not a generation.
    refused_at::<KeyPolicyRecord>(
        &bytes,
        54,
        &[0; 8],
        RecordError::Invalid("policy_generation"),
    );
}

#[test]
fn lineage_record_codec() {
    let bytes = round_trip(&lineage_rec());
    let mut working = lineage_rec();
    working.class = KeyClass::WorkingKey;
    working.parent = Some(KeyId::from_bytes(id16(0x6c)).unwrap());
    working.current_active = None;
    working.rotation = None;
    round_trip(&working);
    common_refusals::<KeyLineageRecord>(&bytes);
    // class at 4 + 16 + 50.
    refused_at::<KeyLineageRecord>(
        &bytes,
        70,
        &[0, 0],
        RecordError::UnknownVariant {
            kind: "KeyClass",
            code: 0,
        },
    );
    let mut bad = lineage_rec();
    bad.parent = Some(key_id());
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("parent")
    );
    let mut bad = lineage_rec();
    bad.current_active = Some(KeyVersion::new(2).unwrap());
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("current_active")
    );
}

#[test]
fn version_record_codec() {
    let bytes = round_trip(&version_rec());
    let mut provider_held = version_rec();
    provider_held.material = KeyMaterialRef::Provider {
        provider: provider(),
        handle: vec![0x48; 12],
    };
    provider_held.backup_coverage =
        Some(nv_stx_types::id::KmsBackupId::from_bytes(id16(0x73)).unwrap());
    round_trip(&provider_held);
    let mut destroyed = version_rec();
    destroyed.state = KeyVersionState::Destroyed;
    destroyed.material = KeyMaterialRef::Destroyed {
        commitment: [0xcc; 32],
    };
    round_trip(&destroyed);
    common_refusals::<KeyVersionRecord>(&bytes);
    // state at 4 + 96; material code at 4 + 96 + 2 + 8.
    refused_at::<KeyVersionRecord>(
        &bytes,
        100,
        &[0, 7],
        RecordError::UnknownVariant {
            kind: "KeyVersionState",
            code: 7,
        },
    );
    refused_at::<KeyVersionRecord>(
        &bytes,
        110,
        &[0, 4],
        RecordError::UnknownVariant {
            kind: "KeyMaterialRef",
            code: 4,
        },
    );
    // the `destroy` tag, then the trailing `decrypt_only_since_ms` tag (schema 2): 0x01 must be followed by its value;
    // 0x02 is no tag.
    let destroy_tag = bytes.len() - 2;
    refused_at::<KeyVersionRecord>(
        &bytes,
        destroy_tag,
        &[1],
        RecordError::Invalid("destroy.requester"),
    );
    refused_at::<KeyVersionRecord>(&bytes, destroy_tag, &[2], RecordError::Malformed);
    let last = bytes.len() - 1;
    refused_at::<KeyVersionRecord>(&bytes, last, &[1], RecordError::Malformed);
    refused_at::<KeyVersionRecord>(&bytes, last, &[2], RecordError::Malformed);
    let mut bad = version_rec();
    bad.wrap_alg = 0x0102;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("wrap_alg")
    );
    let mut bad = version_rec();
    bad.state = KeyVersionState::Destroyed;
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("material")
    );
}

/// `decrypt_only_since_ms` (schema 2, S4.3 C1): the trailing option, a schema-1 value read with no stop time, and the
/// refusals.
#[test]
fn version_record_decrypt_only_since() {
    let mut rec = version_rec();
    rec.state = KeyVersionState::DecryptOnly;
    rec.decrypt_only_since_ms = Some(0x0102_0304_0506_0708);
    let bytes = round_trip(&rec);
    assert_eq!(&bytes[2..4], &[0, 2], "schema 2");
    assert_eq!(
        &bytes[bytes.len() - 9..],
        &[1, 1, 2, 3, 4, 5, 6, 7, 8],
        "the tag, then the u64"
    );
    common_refusals::<KeyVersionRecord>(&bytes);
    // ALLOW: a schema-1 value (no trailing field) still decodes, with no stop time
    let mut v1 = version_rec();
    v1.state = KeyVersionState::DecryptOnly;
    let mut old = v1.to_record_bytes().unwrap();
    old.pop();
    old[3] = 1;
    assert_eq!(KeyVersionRecord::from_record_bytes(&old).unwrap(), v1);
    // DENY: a schema-1 header over schema-2 bytes leaves the field as trailing bytes
    let mut mislabelled = bytes.clone();
    mislabelled[3] = 1;
    assert_eq!(
        KeyVersionRecord::from_record_bytes(&mislabelled).unwrap_err(),
        RecordError::Malformed
    );
    // DENY: a stop at 0, and a stop on a version that is still Active
    let mut zero = bytes.clone();
    let n = zero.len();
    zero[n - 8..].copy_from_slice(&[0; 8]);
    assert_eq!(
        KeyVersionRecord::from_record_bytes(&zero).unwrap_err(),
        RecordError::Invalid("decrypt_only_since_ms")
    );
    let mut active = rec.clone();
    active.state = KeyVersionState::Active;
    assert_eq!(
        active.to_record_bytes().unwrap_err(),
        RecordError::Invalid("decrypt_only_since_ms")
    );
}

/// A `KeyVersionRecord` sealed in the store before schema 2 (S4.3 C1): its value authenticates under the schema-1
/// context and opens with no stop time (ALLOW); a schema-2 value opens with its stop (ALLOW); bytes whose header
/// names another schema than the context that sealed them are refused as corrupt (DENY), both ways.
#[test]
fn a_schema_1_version_value_in_the_store_still_opens() {
    use crate::hierarchy::store_seal;
    use crate::state::store::{open_value_with, value_context_at};
    let key = b"kms.f14 schema test key".to_vec();
    let keys = sek();
    let seal = |schema: u16, plain: &[u8]| {
        let ctx = value_context_at::<KeyVersionRecord>(&authority(), &key, schema);
        store_seal(&[0x3c; KEY_LEN], 1, &ctx, plain, &SystemRandom::new()).unwrap()
    };
    let open = |value: &[u8]| {
        open_value_with::<KeyVersionRecord>(&authority(), keys.as_ref(), &key, value)
    };
    let mut legacy = version_rec();
    legacy.state = KeyVersionState::DecryptOnly;
    let mut v1 = legacy.to_record_bytes().unwrap();
    v1.pop();
    v1[3] = 1;
    assert_eq!(open(&seal(1, &v1)).unwrap(), legacy);
    let mut current = legacy.clone();
    current.decrypt_only_since_ms = Some(T0 as u64);
    let v2 = current.to_record_bytes().unwrap();
    assert_eq!(open(&seal(2, &v2)).unwrap(), current);
    assert_eq!(
        open(&seal(2, &v1)).unwrap_err(),
        StoreError::Corrupt { family: 0x14 }
    );
    assert_eq!(
        open(&seal(1, &v2)).unwrap_err(),
        StoreError::Corrupt { family: 0x14 }
    );
}

/// The `DestroyIntent` bytes (WP-D3-14 task 6 slice 2): the layout spelled from the `records::DestroyIntent`
/// documentation, the round trip of both stages, and every refusal.
#[test]
fn destroy_intent_codec() {
    // the intent starts where the plain record's trailing `decrypt_only_since_ms` tag stood
    let start = version_rec().to_record_bytes().unwrap().len() - 1;
    let bytes = round_trip(&cooling_rec());
    common_refusals::<KeyVersionRecord>(&bytes);
    assert_eq!(bytes[start - 1], 1, "the Option tag");
    assert_eq!(bytes[bytes.len() - 1], 0, "no decrypt_only_since_ms");
    let mut want = Vec::new();
    want.extend_from_slice(&[0xa0; 16]); // requester
    want.extend_from_slice(&[0, 2]); // reason key_compromised
    want.extend_from_slice(&[0, 0, 0, 7]); // cooling_days
    want.extend_from_slice(&[0, 0, 0, 2]); // approvers: count, then (id, approved_at) ascending by id
    want.extend_from_slice(&[0xb1; 16]);
    want.extend_from_slice(&T0.to_be_bytes());
    want.extend_from_slice(&[0xb2; 16]);
    want.extend_from_slice(&(T0 + 60_000).to_be_bytes());
    want.extend_from_slice(&[0, 2]); // stage Cooling
    want.extend_from_slice(&[0, 4]); // prior Revoked
    want.extend_from_slice(&(T0 + 1500).to_be_bytes()); // requested_at
    assert_eq!(&bytes[start..bytes.len() - 1], want.as_slice());

    // ALLOW: an intent awaiting approvals on a Retired version, no approvers yet.
    let mut awaiting = version_rec();
    awaiting.state = KeyVersionState::Retired;
    awaiting.destroy = Some(DestroyIntent {
        requester: principal(0xa0),
        reason: RevocationReason::OperatorRequest,
        cooling_days: 1,
        approvers: BTreeMap::new(),
        stage: DestroyStage::AwaitingApprovals,
    });
    let aw = round_trip(&awaiting);
    assert_eq!(
        &aw[aw.len() - 3..aw.len() - 1],
        &[0, 1],
        "stage AwaitingApprovals"
    );

    // DENY at decode: unknown codes, out-of-range values, a non-canonical approver set, the requester approving.
    let i = start;
    let unknown = |kind, code| RecordError::UnknownVariant { kind, code };
    refused_at::<KeyVersionRecord>(&bytes, i + 16, &[0, 9], unknown("RevocationReason", 9));
    refused_at::<KeyVersionRecord>(&bytes, i + 16, &[0, 0], unknown("RevocationReason", 0));
    for days in [0u32, 91] {
        refused_at::<KeyVersionRecord>(
            &bytes,
            i + 18,
            &days.to_be_bytes(),
            RecordError::Invalid("destroy.cooling_days"),
        );
    }
    // the approver entries: (id 16, approved_at 8) at i + 26 and i + 50; stage at i + 74, prior at i + 76
    refused_at::<KeyVersionRecord>(&bytes, i + 22, &[0, 0, 0, 9], RecordError::Malformed);
    let mut swapped = bytes.clone();
    let (first, second) = (
        bytes[i + 26..i + 50].to_vec(),
        bytes[i + 50..i + 74].to_vec(),
    );
    swapped[i + 26..i + 50].copy_from_slice(&second);
    swapped[i + 50..i + 74].copy_from_slice(&first);
    assert_eq!(
        KeyVersionRecord::from_record_bytes(&swapped).unwrap_err(),
        RecordError::Malformed,
        "approvers out of order"
    );
    refused_at::<KeyVersionRecord>(&bytes, i + 50, &[0xb1; 16], RecordError::Malformed);
    refused_at::<KeyVersionRecord>(
        &bytes,
        i + 26,
        &[0; 16],
        RecordError::Invalid("destroy.approvers"),
    );
    refused_at::<KeyVersionRecord>(
        &bytes,
        i,
        &[0xb1; 16],
        RecordError::Invalid("destroy.approvers"),
    );
    refused_at::<KeyVersionRecord>(&bytes, i + 74, &[0, 3], unknown("DestroyStage", 3));
    refused_at::<KeyVersionRecord>(&bytes, i + 74, &[0, 0], unknown("DestroyStage", 0));
    refused_at::<KeyVersionRecord>(&bytes, i + 76, &[0, 9], unknown("KeyVersionState", 9));
    refused_at::<KeyVersionRecord>(
        &bytes,
        i + 76,
        &[0, 1],
        RecordError::Invalid("destroy.prior"),
    );
    // the state and the stage must agree
    refused_at::<KeyVersionRecord>(&bytes, 100, &[0, 3], RecordError::Invalid("destroy"));

    // DENY at encode: every inconsistent state/intent pair, and the requester among its own approvers.
    let destroy_refused = |bad: KeyVersionRecord| {
        assert_eq!(
            bad.to_record_bytes().unwrap_err(),
            RecordError::Invalid("destroy")
        );
    };
    let mut bad = cooling_rec();
    bad.destroy = None;
    destroy_refused(bad);
    let mut bad = awaiting.clone();
    bad.state = KeyVersionState::DestroyPending;
    destroy_refused(bad);
    let mut bad = awaiting.clone();
    bad.state = KeyVersionState::DecryptOnly;
    destroy_refused(bad);
    let mut bad = cooling_rec();
    bad.state = KeyVersionState::Destroyed;
    bad.material = KeyMaterialRef::Destroyed {
        commitment: [0xcc; 32],
    };
    destroy_refused(bad);
    let mut bad = cooling_rec();
    if let Some(i) = bad.destroy.as_mut() {
        i.approvers
            .insert(principal(0xa0), UnixMillis::from_millis(T0));
    }
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("destroy.approvers")
    );
}

/// The seal-nonce log (struct 0x221A): the round trip, the refusals, and the overflow that marks it incomplete.
#[test]
fn version_seal_log_codec() {
    let log = VersionSealLog {
        complete: true,
        nonces: vec![[0x11; 12], [0x22; 12], [0x11; 12]],
    };
    let bytes = round_trip(&log);
    common_refusals::<VersionSealLog>(&bytes);
    // layout: header, complete, u32 count, the nonces in write order
    let mut want = vec![0x22, 0x1A, 0, 1, 1, 0, 0, 0, 3];
    for n in &log.nonces {
        want.extend_from_slice(n);
    }
    assert_eq!(bytes, want);
    round_trip(&VersionSealLog::created());
    round_trip(&VersionSealLog::legacy());
    // a bad bool tag; a count beyond the bound, and beyond the bytes left
    refused_at::<VersionSealLog>(&bytes, 4, &[2], RecordError::Malformed);
    refused_at::<VersionSealLog>(&bytes, 5, &[0, 0, 4, 1], RecordError::Malformed);
    refused_at::<VersionSealLog>(&bytes, 5, &[0, 0, 0, 4], RecordError::Malformed);
    let mut oversized = vec![0x22, 0x1A, 0, 1, 1];
    oversized.extend_from_slice(&1025u32.to_be_bytes());
    oversized.extend(std::iter::repeat_n(0x33, 1025 * 12));
    assert_eq!(
        VersionSealLog::from_record_bytes(&oversized).unwrap_err(),
        RecordError::Malformed
    );
    // overflow: at the bound a write marks the log incomplete and drops nothing already listed
    let mut full = VersionSealLog {
        complete: true,
        nonces: vec![[0x44; 12]; MAX_SEAL_NONCES],
    };
    round_trip(&full);
    full.record([0x55; 12]);
    assert!(!full.complete);
    assert_eq!(full.nonces.len(), MAX_SEAL_NONCES);
    let mut too_many = full.clone();
    too_many.nonces.push([0x55; 12]);
    assert_eq!(
        too_many.to_record_bytes().unwrap_err(),
        RecordError::Invalid("nonces")
    );
}

#[test]
fn small_record_codecs() {
    let bytes = round_trip(&bep_rec());
    common_refusals::<BepRecord>(&bytes);
    refused_at::<BepRecord>(&bytes, 20, &[0, 0], RecordError::Invalid("suite_code"));

    // 0x2211 (slice 2c): golden bytes (struct code, schema 1, the security domain, suite code and version), the
    // shared refusals, and suite 0x0000 and `none` refused on both sides
    let sdr = SecurityDomainRecord {
        security_domain: sd(),
        suite_code: 0x0202,
        suite_version: 1,
    };
    let bytes = round_trip(&sdr);
    let mut want = vec![0x22, 0x11, 0x00, 0x01];
    want.extend_from_slice(sd().as_bytes());
    want.extend([0x02, 0x02, 0x00, 0x01]);
    assert_eq!(bytes, want);
    common_refusals::<SecurityDomainRecord>(&bytes);
    refused_at::<SecurityDomainRecord>(&bytes, 20, &[0, 0], RecordError::Invalid("suite_code"));
    refused_at::<SecurityDomainRecord>(
        &bytes,
        20,
        &[0x02, 0x01],
        RecordError::Invalid("suite_code"),
    );
    for suite_code in [0, 0x0201] {
        let bad = SecurityDomainRecord { suite_code, ..sdr };
        assert_eq!(
            bad.to_record_bytes().unwrap_err(),
            RecordError::Invalid("suite_code")
        );
    }

    let lb = AssignmentRecord {
        admitted_role: ServiceRole::Lb,
        lb_purposes: [KeyPurpose::ObjectRecord].into_iter().collect(),
    };
    let bytes = round_trip(&lb);
    round_trip(&storage_assignment());
    common_refusals::<AssignmentRecord>(&bytes);
    refused_at::<AssignmentRecord>(&bytes, 4, &[0, 1], RecordError::Invalid("lb_purposes"));

    let bytes = round_trip(&revocation_rec());
    common_refusals::<RevocationRecord>(&bytes);
    refused_at::<RevocationRecord>(&bytes, 4, &[0; 8], RecordError::Invalid("revocation_seq"));
    refused_at::<RevocationRecord>(
        &bytes,
        12,
        &[0, 8],
        RecordError::UnknownVariant {
            kind: "RevocationReason",
            code: 8,
        },
    );
    let mut bad = revocation_rec();
    bad.scope = None;
    bad.key = None;
    bad.admission_id = None;
    bad.recipient = None;
    bad.lease_ids.clear();
    assert_eq!(
        bad.to_record_bytes().unwrap_err(),
        RecordError::Invalid("target")
    );

    let floor = AdmissionFloorRecord {
        reason: RevocationReason::AdmissionRevoked,
        feed_generation: 4,
    };
    let bytes = round_trip(&floor);
    common_refusals::<AdmissionFloorRecord>(&bytes);
    refused_at::<AdmissionFloorRecord>(
        &bytes,
        4,
        &[0, 0],
        RecordError::UnknownVariant {
            kind: "RevocationReason",
            code: 0,
        },
    );

    let feed = AdmissionFeedRecord {
        feed_generation: 4,
        valid_until: UnixMillis::from_millis(T0),
    };
    common_refusals::<AdmissionFeedRecord>(&round_trip(&feed));

    // family 0x41 (slice 3b): the admitted nonce and the replay high-water mark
    let nonce = AdminNonceRecord {
        nonce: [0x6e; 16],
        expires_ms: 1_793_577_660_000,
    };
    let bytes = round_trip(&nonce);
    assert_eq!(&bytes[..2], &[0x22, 0x41]);
    common_refusals::<AdminNonceRecord>(&bytes);
    let mark = AdminReplayMark {
        high_water_ms: 1_793_577_601_500,
    };
    let bytes = round_trip(&mark);
    assert_eq!(&bytes[..2], &[0x22, 0x42]);
    common_refusals::<AdminReplayMark>(&bytes);

    let meta = StoreMetaRecord {
        min_software: software(5),
        applied: Some(stamp(3)),
    };
    let bytes = round_trip(&meta);
    common_refusals::<StoreMetaRecord>(&bytes);
    // artifact name byte 5 ('n') → an upper-case letter.
    refused_at::<StoreMetaRecord>(
        &bytes,
        5,
        b"N",
        RecordError::Invalid("min_software.artifact_name"),
    );

    let bytes = round_trip(&lease_rec(0x22, T0, 600_000));
    common_refusals::<LeaseRecord>(&bytes);
}

#[test]
fn ordered_time_keys_sort_numerically() {
    let ts = [i64::MIN, -1, 0, 1, T0, i64::MAX];
    for w in ts.windows(2) {
        assert!(ordered_i64(w[0]) < ordered_i64(w[1]));
    }
    for t in ts {
        assert_eq!(i64_from_ordered(ordered_i64(t)), t);
    }
}

// ---- store: persistence, sealing, the format guard ----------------------------------------------------------

/// Authority, domain, policy, lineage, the first version, the storage instance's assignment and a fresh feed.
fn populate(store: &Store) -> KeyRef {
    store
        .init_authority(&entry(1, T0), &authority_rec())
        .unwrap();
    assert!(store.ensure_domain(&entry(2, T0), &domain_rec()).unwrap());
    assert!(
        !store.ensure_domain(&entry(2, T0), &domain_rec()).unwrap(),
        "idempotent"
    );
    store.put_policy(&entry(3, T0), &policy_rec(3)).unwrap();
    store
        .create_lineage(
            &entry(4, T0),
            &LineageCreate {
                key_id: key_id(),
                domain: kdomain(),
                class: KeyClass::Kek,
                parent: None,
                provider: provider(),
                rotation: None,
            },
        )
        .unwrap();
    let k = store
        .add_version(
            &entry(5, T0),
            &scope(),
            &key_id(),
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
    let r = recipient();
    store
        .put_assignment(
            &entry(6, T0),
            &scope(),
            &r.node_id,
            &r.instance_id,
            &storage_assignment(),
        )
        .unwrap();
    store
        .ingest_admission_feed(
            &entry(7, T0),
            &AdmissionFeedRecord {
                feed_generation: 1,
                valid_until: UnixMillis::from_millis(T0 + 1500 + 120_000),
            },
            &[],
        )
        .unwrap();
    store
        .put_bep(&entry(8, T0), &scope(), &bep_id(), &bep_rec())
        .unwrap();
    k
}

#[test]
fn store_persists_across_reopen_and_seals_values() {
    let dir = TempDir::new("persist");
    let k = {
        let store = open(&dir, &opts(5)).unwrap();
        let k = populate(&store);
        store
            .record_lease(&entry(9, T0), &lease_rec(0x22, T0, 600_000))
            .unwrap();
        k
    };
    assert_eq!(k, kref(key_id(), 1));

    let store = open(&dir, &opts(5)).unwrap();
    let view = store.view(view_ctx(entry(10, T0))).unwrap();
    assert_eq!(view.authority_record().unwrap().unwrap(), authority_rec());
    assert_eq!(view.domain_record(&scope()).unwrap().unwrap(), domain_rec());
    let lineage = view.lineage(&scope(), &key_id()).unwrap().unwrap();
    assert_eq!(lineage.current_active, Some(KeyVersion::new(1).unwrap()));
    assert_eq!(lineage.next_version, KeyVersion::new(2).unwrap());
    let v = view
        .version_record(&scope(), &key_id(), KeyVersion::new(1).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(v.state, KeyVersionState::Active);
    assert_eq!(
        v.material,
        KeyMaterialRef::Software {
            blob: BLOB.to_vec()
        }
    );
    assert_eq!(
        view.policy(&kdomain()).unwrap().policy_generation,
        KeyPolicyGeneration::new(3).unwrap()
    );
    assert_eq!(
        view.lease(&scope(), LeaseId::from_bytes(id16(0x22)).unwrap()),
        Some(lease_rec(0x22, T0, 600_000))
    );
    assert_eq!(view.bep(&scope(), bep_id()).unwrap().suite_code, 0x0202);
    assert!(view.instance_assigned(&scope(), &recipient()));
    assert!(view.fault().is_none());
    // Every value opens and decodes; the file holds no plaintext record (the material blob is SEK-sealed).
    assert!(store.verify_records().unwrap() >= 11);
    drop(view);
    drop(store);
    let file = std::fs::read(dir.path().join(STORE_FILE)).unwrap();
    assert!(
        !file.windows(BLOB.len()).any(|w| w == BLOB),
        "plaintext material in the store file"
    );

    // Another namespace's scope reads as missing (row 6: no cross-namespace lookup).
    let store = open(&dir, &opts(5)).unwrap();
    let view = store.view(view_ctx(entry(10, T0))).unwrap();
    let other = NamespaceScope {
        tenant: TenantId::from_bytes(id16(0x7f)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x56)).unwrap(),
    };
    assert!(
        view.version(&other, key_id(), KeyVersion::new(1).unwrap())
            .is_none()
    );
}

#[test]
fn store_write_rules() {
    let dir = TempDir::new("rules");
    let store = open(&dir, &opts(5)).unwrap();
    // DENY: a domain before genesis; ALLOW after.
    assert_eq!(
        store.ensure_domain(&entry(1, T0), &domain_rec()),
        Err(StoreError::NotFound("authority"))
    );
    populate(&store);
    // DENY: a stale entry (below the last applied stamp) writes nothing.
    assert_eq!(
        store.put_policy(&entry(2, T0), &policy_rec(9)),
        Err(StoreError::StaleEntry)
    );
    // DENY: a policy generation that does not increase; ALLOW the next one.
    assert_eq!(
        store.put_policy(&entry(20, T0), &policy_rec(3)),
        Err(StoreError::Invalid("policy_generation"))
    );
    store.put_policy(&entry(21, T0), &policy_rec(4)).unwrap();
    // DENY: a second lineage in the same key domain.
    let second = LineageCreate {
        key_id: KeyId::from_bytes(id16(0x6c)).unwrap(),
        domain: kdomain(),
        class: KeyClass::Kek,
        parent: None,
        provider: provider(),
        rotation: None,
    };
    assert_eq!(
        store.create_lineage(&entry(22, T0), &second),
        Err(StoreError::Conflict("one lineage per key domain"))
    );
    // DENY: a direct Active → DecryptOnly (rotation only), reinstatement and destruction in this slice.
    let v1 = KeyVersion::new(1).unwrap();
    assert_eq!(
        store.transition_version(
            &entry(23, T0),
            &scope(),
            &key_id(),
            v1,
            KeyVersionState::DecryptOnly,
            None
        ),
        Err(StoreError::IllegalTransition {
            from: KeyVersionState::Active,
            to: KeyVersionState::DecryptOnly
        })
    );
    // ALLOW: rotation moves v1 to DecryptOnly and makes v2 current.
    let v2 = store
        .add_version(
            &entry(24, T0),
            &scope(),
            &key_id(),
            &VersionCreate {
                material: KeyMaterialRef::Software {
                    blob: vec![0x5b; 40],
                },
                wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                wrapped_under: None,
                export_permitted: true,
            },
        )
        .unwrap();
    assert_eq!(v2.version(), KeyVersion::new(2).unwrap());
    let view = store.view(view_ctx(entry(25, T0))).unwrap();
    assert_eq!(
        view.version(&scope(), key_id(), v1).unwrap().state,
        KeyVersionState::DecryptOnly
    );
    assert_eq!(view.current_version(&kdomain()).unwrap().key, v2);
    drop(view);
    // DENY: a revoke needs a reason; reinstatement is not in this slice.
    assert_eq!(
        store.transition_version(
            &entry(26, T0),
            &scope(),
            &key_id(),
            v1,
            KeyVersionState::Revoked,
            None
        ),
        Err(StoreError::Invalid("reason"))
    );
    store
        .transition_version(
            &entry(27, T0),
            &scope(),
            &key_id(),
            v1,
            KeyVersionState::Revoked,
            Some(RevocationReason::OperatorRequest),
        )
        .unwrap();
    assert!(matches!(
        store.transition_version(
            &entry(28, T0),
            &scope(),
            &key_id(),
            v1,
            KeyVersionState::DecryptOnly,
            None
        ),
        Err(StoreError::Unsupported(_))
    ));
    // DENY: a BEP never changes.
    let mut other = bep_rec();
    other.suite_version = 2;
    assert_eq!(
        store.put_bep(&entry(29, T0), &scope(), &bep_id(), &other),
        Err(StoreError::Conflict("bep"))
    );
}

#[test]
fn format_guard_refuses_and_admits() {
    // ALLOW: a new store, then the same binary reopening it.
    let dir = TempDir::new("guard");
    {
        let store = open(&dir, &opts(5)).unwrap();
        store
            .init_authority(&entry(10, T0), &authority_rec())
            .unwrap();
    }
    drop(open(&dir, &opts(5)).unwrap());

    // DENY: a binary below min_software (KMS_ROLLBACK_DETECTED); ALLOW at and above it.
    let err = open(&dir, &opts(4)).unwrap_err();
    assert_eq!(
        err,
        StoreError::Quarantine(FormatRefusal::BinaryBelowFloor { floor: 5, ours: 4 })
    );
    assert_eq!(err.code(), Some("KMS_ROLLBACK_DETECTED"));
    drop(open(&dir, &opts(6)).unwrap());

    // DENY: another artifact's floor.
    let mut foreign = opts(9);
    foreign.software.artifact_name = "nv-stx-agent".to_owned();
    assert_eq!(
        open(&dir, &foreign).unwrap_err(),
        StoreError::Quarantine(FormatRefusal::ArtifactMismatch)
    );

    // DENY: a store older than what peers say this member persisted; ALLOW at that stamp.
    let mut behind = opts(5);
    behind.persisted_floor = Some(stamp(11));
    assert_eq!(
        open(&dir, &behind).unwrap_err(),
        StoreError::Quarantine(FormatRefusal::StoreBehindPeers)
    );
    behind.persisted_floor = Some(stamp(10));
    drop(open(&dir, &behind).unwrap());

    // DENY: a bumped (unknown) format and an invalid one (KMS_STATE_FORMAT_UNKNOWN).
    let format_key = meta_key(META_STORE_FORMAT);
    raw_put(&dir, "kms.f7f", &format_key, Some(&2u16.to_be_bytes()));
    let err = open(&dir, &opts(5)).unwrap_err();
    assert_eq!(
        err,
        StoreError::Quarantine(FormatRefusal::FormatUnknown { found: 2 })
    );
    assert_eq!(err.code(), Some("KMS_STATE_FORMAT_UNKNOWN"));
    raw_put(&dir, "kms.f7f", &format_key, Some(&0u16.to_be_bytes()));
    assert_eq!(
        open(&dir, &opts(5)).unwrap_err(),
        StoreError::Quarantine(FormatRefusal::FormatUnknown { found: 0 })
    );
    // DENY: a store with data and no format.
    raw_put(&dir, "kms.f7f", &format_key, None);
    assert_eq!(
        open(&dir, &opts(5)).unwrap_err(),
        StoreError::Quarantine(FormatRefusal::FormatMissing)
    );
    // ALLOW again once the format is the one this binary reads.
    raw_put(&dir, "kms.f7f", &format_key, Some(&1u16.to_be_bytes()));
    drop(open(&dir, &opts(5)).unwrap());
}

#[test]
fn verify_records_refuses_a_tampered_or_moved_value() {
    let dir = TempDir::new("tamper");
    {
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        assert!(store.verify_records().is_ok());
    }
    // Copy the domain value under another namespace's key: its context binds the key, so it does not open.
    let db = redb::Database::create(dir.path().join(STORE_FILE)).unwrap();
    let domain_value = {
        let rtx = redb::ReadableDatabase::begin_read(&db).unwrap();
        let def: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new("kms.f10");
        let t = rtx.open_table(def).unwrap();
        let mut k = vec![0x10];
        k.extend_from_slice(scope().tenant.as_bytes());
        k.extend_from_slice(scope().namespace.as_bytes());
        redb::ReadableTable::get(&t, k.as_slice())
            .unwrap()
            .unwrap()
            .value()
            .to_vec()
    };
    drop(db);
    let mut moved = vec![0x10];
    moved.extend_from_slice(&[0x01; 32]);
    raw_put(&dir, "kms.f10", &moved, Some(&domain_value));
    let store = open(&dir, &opts(5)).unwrap();
    assert_eq!(
        store.verify_records(),
        Err(StoreError::Corrupt { family: 0x10 })
    );
    drop(store);
    // A value with an unknown kms-store-gcm version byte is a format refusal.
    let mut unknown = domain_value.clone();
    unknown[0] = 0x02;
    raw_put(&dir, "kms.f10", &moved, Some(&unknown));
    let store = open(&dir, &opts(5)).unwrap();
    assert_eq!(
        store.verify_records(),
        Err(StoreError::Quarantine(FormatRefusal::RecordRefused {
            family: 0x10
        }))
    );
}

// ---- decide_lease over the store ----------------------------------------------------------------------------

fn proposal(lease: u8, lower: i64) -> LeaseProposal {
    LeaseProposal {
        request_id: KeyRequestId::from_bytes(id16(0x63)).unwrap(),
        body_digest: [0xbd; 32],
        lease_id: LeaseId::from_bytes(id16(lease)).unwrap(),
        session: SessionFacts {
            recipient: recipient(),
            admission_expires: UnixMillis::from_millis(T0 + 3_600_000),
            evidence_expires: UnixMillis::from_millis(T0 + 7_200_000),
            admission_feed_generation: 1,
            scope: scope(),
            transport: transport(),
        },
        kind: LeaseKind::Acquire,
        domain: kdomain(),
        selector: KeySelector::Exact {
            key_id: key_id(),
            version: KeyVersion::new(1).unwrap(),
        },
        ops: KeyOps::WRAP.union(KeyOps::UNWRAP),
        mode: ReleaseMode::LeasedWorkingKey,
        requested_ttl_ms: 600_000,
        leader_received_at: now(lower, lower + 1500),
    }
}

#[test]
fn decide_lease_over_the_store_grants_then_refuses_after_a_persisted_revoke() {
    let dir = TempDir::new("decide");
    {
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        // ALLOW: an Active version, on persisted state.
        let e = entry(9, T0);
        let view = store.view(view_ctx(e)).unwrap();
        let record = match decide_lease(&view, &proposal(0x22, T0)) {
            LeaseDecision::Granted { record, .. } => *record,
            other => panic!("expected a grant, got {other:?}"),
        };
        assert!(view.fault().is_none());
        assert_eq!(view.revocation_seq(), RevocationSeq(0));
        drop(view);
        assert_eq!(record.key, kref(key_id(), 1));
        assert_eq!(record.revocation_seq_at_issue, RevocationSeq(0));
        assert_eq!(record.issued, stamp(9));
        store.record_lease(&e, &record).unwrap();
        // The committed lease is visible to the next entry, so the same lease ID cannot be acquired twice.
        let view = store.view(view_ctx(entry(10, T0))).unwrap();
        assert_eq!(
            decide_lease(&view, &proposal(0x22, T0)),
            LeaseDecision::Denied(
                KeyStatus::ProtocolViolation,
                DenyDetail {
                    row: DenyRow::Proposal,
                    code: None
                }
            )
        );
        drop(view);
        // The revoke commits RevocationSeq + 1 with the version change.
        let seq = store
            .transition_version(
                &entry(11, T0),
                &scope(),
                &key_id(),
                KeyVersion::new(1).unwrap(),
                KeyVersionState::Revoked,
                Some(RevocationReason::KeyCompromised),
            )
            .unwrap();
        assert_eq!(seq, Some(RevocationSeq(1)));
    }
    // DENY after reopen: the revoke persisted, the sequence advanced, and a new grant is KEY_REVOKED (row 6).
    let store = open(&dir, &opts(5)).unwrap();
    let view = store.view(view_ctx(entry(12, T0 + 10))).unwrap();
    assert_eq!(view.revocation_seq(), RevocationSeq(1));
    let rev = view.revocation(1).unwrap().unwrap();
    assert_eq!(rev.key, Some(kref(key_id(), 1)));
    assert_eq!(rev.reason, RevocationReason::KeyCompromised);
    assert_eq!(
        decide_lease(&view, &proposal(0x23, T0 + 10)),
        LeaseDecision::Denied(
            KeyStatus::KeyRevoked,
            DenyDetail {
                row: DenyRow::KeyVersion,
                code: None
            }
        )
    );
    assert!(
        view.current_version(&kdomain()).is_none(),
        "a revoked version is no longer current"
    );
    assert!(view.fault().is_none());
}

#[test]
fn decide_lease_over_the_store_honours_admission_floor_and_feed() {
    let dir = TempDir::new("floor");
    let store = open(&dir, &opts(5)).unwrap();
    populate(&store);
    // DENY: a stale feed (valid_until before the leader's upper bound); ALLOW once refreshed.
    let late = T0 + 200_000;
    let view = store.view(view_ctx(entry(9, late))).unwrap();
    assert_eq!(
        decide_lease(&view, &proposal(0x22, late)),
        LeaseDecision::Denied(
            KeyStatus::DeniedAdmission,
            DenyDetail {
                row: DenyRow::AdmissionFloor,
                code: None
            }
        )
    );
    drop(view);
    let fresh = AdmissionFeedRecord {
        feed_generation: 2,
        valid_until: UnixMillis::from_millis(late + 1500 + 120_000),
    };
    store
        .ingest_admission_feed(&entry(10, late), &fresh, &[])
        .unwrap();
    let view = store.view(view_ctx(entry(11, late))).unwrap();
    assert!(matches!(
        decide_lease(&view, &proposal(0x22, late)),
        LeaseDecision::Granted { .. }
    ));
    drop(view);
    // DENY: the recipient's admission floored by the feed (and the floor is a revocation).
    let seq = store
        .ingest_admission_feed(
            &entry(12, late),
            &AdmissionFeedRecord {
                feed_generation: 3,
                valid_until: fresh.valid_until,
            },
            &[(recipient().admission_id, RevocationReason::AdmissionRevoked)],
        )
        .unwrap();
    assert_eq!(seq, RevocationSeq(1));
    let view = store.view(view_ctx(entry(13, late))).unwrap();
    assert_eq!(
        decide_lease(&view, &proposal(0x22, late)),
        LeaseDecision::Denied(
            KeyStatus::DeniedAdmission,
            DenyDetail {
                row: DenyRow::AdmissionFloor,
                code: None
            }
        )
    );
    drop(view);
    // DENY: an older feed generation does not roll the watermark back.
    assert_eq!(
        store.ingest_admission_feed(&entry(14, late), &fresh, &[]),
        Err(StoreError::Invalid("feed_generation"))
    );
}

// ---- leases: the cap, removal and expiry --------------------------------------------------------------------

/// Past the removal time of a lease issued at `[T0, T0 + 1500]` with `ttl_ms`.
fn after_removal(ttl_ms: u32) -> i64 {
    T0 + 1500 + i64::from(ttl_ms) + i64::try_from(LEASE_RECORD_RETENTION_MS).unwrap() + 1
}

#[test]
fn lease_cap_refuses_at_the_cap_and_admits_after_removal() {
    let dir = TempDir::new("cap");
    let mut o = opts(5);
    o.max_live_leases = 3;
    let store = open(&dir, &o).unwrap();
    populate(&store);
    for (i, id) in [0x31u8, 0x32, 0x33].into_iter().enumerate() {
        store
            .record_lease(&entry(10 + i as u64, T0), &lease_rec(id, T0, 1000))
            .unwrap();
    }
    assert_eq!(store.lease_count().unwrap(), 3);
    // DENY: a fourth lease at the cap, with a typed error (OVERLOADED on the wire).
    let err = store
        .record_lease(&entry(13, T0), &lease_rec(0x34, T0, 1000))
        .unwrap_err();
    assert_eq!(err, StoreError::LeaseCapReached { cap: 3 });
    assert_eq!(err.key_status(), Some(KeyStatus::Overloaded));
    assert_eq!(store.lease_count().unwrap(), 3);
    // ALLOW: a renewal of a stored lease is not a new record.
    let mut renewed = lease_rec(0x31, T0, 1000);
    renewed.renewals = 1;
    store.record_lease(&entry(14, T0), &renewed).unwrap();
    // DENY still before the removal time (records stay an hour past their bound).
    let before = after_removal(1000) - 2;
    assert!(
        store
            .record_lease(&entry(15, before), &lease_rec(0x34, before, 1000))
            .is_err()
    );
    // ALLOW: after the removal time, the write removes the expired records first, then admits.
    let later = after_removal(1000);
    store
        .record_lease(&entry(16, later), &lease_rec(0x34, later, 1000))
        .unwrap();
    assert_eq!(store.lease_count().unwrap(), 1);
}

#[test]
fn sweep_removes_every_expired_lease_and_only_those() {
    let dir = TempDir::new("sweep");
    let store = open(&dir, &opts(5)).unwrap();
    populate(&store);
    store
        .record_lease(&entry(10, T0), &lease_rec(0x31, T0, 1000))
        .unwrap();
    store
        .record_lease(&entry(11, T0), &lease_rec(0x32, T0, 1000))
        .unwrap();
    // Live past the others' removal time: its bound is T0 + 1500 + 3 700 000.
    store
        .record_lease(&entry(12, T0), &lease_rec(0x33, T0, 3_700_000))
        .unwrap();
    assert_eq!(store.sweep_leases(&entry(13, T0 + 10)).unwrap(), 0);
    assert_eq!(
        store.sweep_leases(&entry(14, after_removal(1000))).unwrap(),
        2
    );
    assert_eq!(store.lease_count().unwrap(), 1);
    let view = store
        .view(view_ctx(entry(15, after_removal(1000))))
        .unwrap();
    assert!(
        view.lease(&scope(), LeaseId::from_bytes(id16(0x33)).unwrap())
            .is_some()
    );
    assert!(
        view.lease(&scope(), LeaseId::from_bytes(id16(0x31)).unwrap())
            .is_none()
    );
}

#[test]
fn expired_leases_are_not_returned_by_the_view() {
    let dir = TempDir::new("expiry");
    let store = open(&dir, &opts(5)).unwrap();
    populate(&store);
    let id = LeaseId::from_bytes(id16(0x31)).unwrap();
    store
        .record_lease(&entry(10, T0), &lease_rec(0x31, T0, 1000))
        .unwrap();
    // The bound is issued_at.upper + ttl = T0 + 2500. ALLOW while the entry's lower bound has not passed it.
    let bound = T0 + 2500;
    let view = store.view(view_ctx(entry(11, bound))).unwrap();
    assert_eq!(view.lease(&scope(), id), Some(lease_rec(0x31, T0, 1000)));
    drop(view);
    // DENY once it has: not returned, though the record stays until its removal time.
    let view = store.view(view_ctx(entry(12, bound + 1))).unwrap();
    assert_eq!(view.lease(&scope(), id), None);
    assert_eq!(store.lease_count().unwrap(), 1);
    // So a renewal of the expired lease is LEASE_UNKNOWN.
    let mut renew = proposal(0x31, bound + 1);
    renew.kind = LeaseKind::Renew;
    assert_eq!(
        decide_lease(&view, &renew),
        LeaseDecision::Denied(
            KeyStatus::LeaseUnknown,
            DenyDetail {
                row: DenyRow::Renewal,
                code: None
            }
        )
    );
}

// ---- fail-closed reads (pilot review M2) --------------------------------------------------------------------

const STATE_FAULT: LeaseDecision = LeaseDecision::Denied(
    KeyStatus::Unavailable,
    DenyDetail {
        row: DenyRow::StateFault,
        code: Some("KMS_STATE_CORRUPT"),
    },
);

#[test]
fn decide_lease_refuses_over_a_faulted_store_view() {
    let dir = TempDir::new("fault");
    let store = open(&dir, &opts(5)).unwrap();
    populate(&store);
    let held = lease_rec(0x22, T0, 600_000);
    store.record_lease(&entry(9, T0), &held).unwrap();

    // ALLOW: without a fault a new lease ID is granted, and the held one fails the duplicate check.
    let view = store.view(view_ctx(entry(10, T0))).unwrap();
    assert!(matches!(
        decide_lease(&view, &proposal(0x23, T0)),
        LeaseDecision::Granted { .. }
    ));
    assert_eq!(
        decide_lease(&view, &proposal(0x22, T0)),
        LeaseDecision::Denied(
            KeyStatus::ProtocolViolation,
            DenyDetail {
                row: DenyRow::Proposal,
                code: None
            }
        )
    );
    assert!(!view.read_fault());
    drop(view);

    // DENY: the lease family faults. The held lease reads as absent, so the duplicate check alone would pass the
    // Acquire; the fault refuses it, and a new lease ID too.
    let mut view = store.view(view_ctx(entry(10, T0))).unwrap();
    view.inject_read_fault(Family::Lease);
    assert_eq!(decide_lease(&view, &proposal(0x22, T0)), STATE_FAULT);
    assert!(view.read_fault());
    assert!(matches!(view.fault(), Some(StoreError::Io(_))));
    assert_eq!(view.lease(&scope(), held.lease_id), None, "the stand-in");
    assert_eq!(decide_lease(&view, &proposal(0x23, T0)), STATE_FAULT);
    drop(view);

    // DENY: the revocation family faults (read only for the grant's revocation_seq_at_issue). Its stand-in is 0, never
    // u64::MAX, and the entry is refused.
    let mut view = store.view(view_ctx(entry(10, T0))).unwrap();
    view.inject_read_fault(Family::Revocation);
    assert_eq!(decide_lease(&view, &proposal(0x23, T0)), STATE_FAULT);
    assert_eq!(view.revocation_seq(), RevocationSeq(0));
    drop(view);

    // DENY: a fault on any other family read by the rows (here the key version) is refused the same way.
    let mut view = store.view(view_ctx(entry(10, T0))).unwrap();
    view.inject_read_fault(Family::Version);
    assert_eq!(decide_lease(&view, &proposal(0x23, T0)), STATE_FAULT);
    drop(view);

    // ALLOW again: the same request over a fresh view without a fault.
    let view = store.view(view_ctx(entry(10, T0))).unwrap();
    assert!(matches!(
        decide_lease(&view, &proposal(0x23, T0)),
        LeaseDecision::Granted { .. }
    ));
    assert!(view.fault().is_none());
}

// ---- authenticated Meta (pilot review M1) -------------------------------------------------------------------

/// Reads one raw value from a table of a closed store.
fn raw_get(dir: &TempDir, table_name: &str, key: &[u8]) -> Option<Vec<u8>> {
    let db = redb::Database::create(dir.path().join(STORE_FILE)).unwrap();
    let rtx = redb::ReadableDatabase::begin_read(&db).unwrap();
    let def: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new(table_name);
    let t = rtx.open_table(def).unwrap();
    redb::ReadableTable::get(&t, key)
        .unwrap()
        .map(|v| v.value().to_vec())
}

/// A SEK source that fails the test if it is used: a check that passes with it ran before unseal.
struct NoSek;
impl SekSource for NoSek {
    fn with_current(&self, _f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool {
        panic!("the SEK was used by a pre-unseal check")
    }
    fn with_generation(&self, _generation: u32, _f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool {
        panic!("the SEK was used by a pre-unseal check")
    }
}
/// `Store::open` as a sealed member would run it: pinned A, signer A, and no SEK.
fn open_without_sek(dir: &TempDir, o: &OpenOptions) -> Result<Store, StoreError> {
    Store::open(
        dir.path(),
        o,
        &[pin(ausk_a())],
        Arc::new(NoSek),
        signer_of(ausk_a()),
    )
}
fn verify_sealed(dir: &TempDir, o: &OpenOptions) -> Result<StoreMetaRecord, StoreError> {
    Store::verify_sealed(dir.path(), o, &[pin(ausk_a())])
}
/// A populated store signed by A, closed; returns its `Meta/store` and `Meta/store_sig` bytes.
fn signed_store(tag: &str) -> (TempDir, Vec<u8>, Vec<u8>) {
    let dir = TempDir::new(tag);
    {
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
    }
    let meta = raw_get(&dir, "kms.f7f", &meta_key(META_STORE)).unwrap();
    let sig = raw_get(&dir, "kms.f7f", &meta_key(META_STORE_SIG)).unwrap();
    (dir, meta, sig)
}

#[test]
fn signed_meta_opens_before_unseal_and_writes_resign() {
    let (dir, meta, sig) = signed_store("sig-allow");
    let sigs = decode_meta_signatures(&sig).unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].sig_alg, SigAlg::EcdsaP384Sha384);
    assert_eq!(sigs[0].signer_key_id, ausk_a().signer.key_id());
    assert_eq!(encode_meta_signatures(&sigs).unwrap(), sig);
    // The signing input is the prefix, the format and the record bytes; it verifies with A's pinned key.
    let input = meta_signing_input(STORE_FORMAT, &meta);
    assert!(input.starts_with(b"nvstx-kms-store-meta-v1\x00\x01"));
    assert_eq!(
        verify_meta(STORE_FORMAT, &meta, Some(&sig), &[pin(ausk_a())]),
        Ok(())
    );

    // ALLOW before unseal: the guard authenticates Meta with no SEK at all, and Store::open never touches the SEK.
    let mut at_floor = opts(5);
    at_floor.persisted_floor = Some(stamp(8));
    let m = verify_sealed(&dir, &at_floor).unwrap();
    assert_eq!(m.applied, Some(stamp(8)));
    assert_eq!(m.min_software, software(5));
    drop(open_without_sek(&dir, &at_floor).unwrap());

    // ALLOW: a write re-signs Meta in its own transaction; the new signature covers the new stamp, the old one does not.
    let store = open(&dir, &at_floor).unwrap();
    store
        .record_lease(&entry(9, T0), &lease_rec(0x22, T0, 600_000))
        .unwrap();
    assert!(store.verify_records().is_ok());
    drop(store);
    let meta2 = raw_get(&dir, "kms.f7f", &meta_key(META_STORE)).unwrap();
    let sig2 = raw_get(&dir, "kms.f7f", &meta_key(META_STORE_SIG)).unwrap();
    assert_ne!(meta2, meta);
    assert_ne!(sig2, sig);
    assert_eq!(
        StoreMetaRecord::from_record_bytes(&meta2).unwrap().applied,
        Some(stamp(9))
    );
    assert_eq!(
        verify_meta(STORE_FORMAT, &meta2, Some(&sig2), &[pin(ausk_a())]),
        Ok(())
    );
    assert_eq!(
        verify_meta(STORE_FORMAT, &meta2, Some(&sig), &[pin(ausk_a())]),
        Err(MetaSigFault::BadSignature)
    );
    let mut later = opts(5);
    later.persisted_floor = Some(stamp(9));
    verify_sealed(&dir, &later).unwrap();
    drop(open_without_sek(&dir, &later).unwrap());
}

#[test]
fn tampered_meta_is_refused_before_unseal() {
    let (dir, original, _) = signed_store("sig-tamper");
    let meta_store = meta_key(META_STORE);
    let rec = StoreMetaRecord::from_record_bytes(&original).unwrap();
    assert_eq!(rec.applied, Some(stamp(8)));
    let refused = StoreError::MetaSignature(MetaSigFault::BadSignature);

    // DENY: a raised applied stamp (to pass a peer floor the store does not meet), refused before unseal.
    let mut raised = rec.clone();
    raised.applied = Some(stamp(1000));
    raw_put(
        &dir,
        "kms.f7f",
        &meta_store,
        Some(&raised.to_record_bytes().unwrap()),
    );
    let mut ahead = opts(5);
    ahead.persisted_floor = Some(stamp(1000));
    let err = open_without_sek(&dir, &ahead).unwrap_err();
    assert_eq!(err, refused);
    assert_eq!(err.code(), Some("KMS_STATE_CORRUPT"));
    assert_eq!(verify_sealed(&dir, &ahead).unwrap_err(), refused);
    assert_eq!(open(&dir, &opts(5)).unwrap_err(), refused);

    // DENY: a lowered min_software (to let an older binary open the store), for that binary and the current one.
    let mut lowered = rec.clone();
    lowered.min_software = software(1);
    raw_put(
        &dir,
        "kms.f7f",
        &meta_store,
        Some(&lowered.to_record_bytes().unwrap()),
    );
    assert_eq!(open_without_sek(&dir, &opts(3)).unwrap_err(), refused);
    assert_eq!(verify_sealed(&dir, &opts(3)).unwrap_err(), refused);
    assert_eq!(open(&dir, &opts(5)).unwrap_err(), refused);

    // ALLOW again once Meta is the store's own.
    raw_put(&dir, "kms.f7f", &meta_store, Some(&original));
    drop(open(&dir, &opts(5)).unwrap());
}

#[test]
fn missing_or_malformed_meta_signature_is_refused() {
    let (dir, _, sig) = signed_store("sig-missing");
    let sig_key = meta_key(META_STORE_SIG);

    // DENY: no signature beside Meta.
    raw_put(&dir, "kms.f7f", &sig_key, None);
    let missing = StoreError::MetaSignature(MetaSigFault::Missing);
    assert_eq!(open_without_sek(&dir, &opts(5)).unwrap_err(), missing);
    assert_eq!(verify_sealed(&dir, &opts(5)).unwrap_err(), missing);

    // DENY: an empty list, a truncated one, trailing bytes.
    let malformed = StoreError::MetaSignature(MetaSigFault::Malformed);
    for bad in [
        vec![0u8; 4],
        sig[..sig.len() - 1].to_vec(),
        [sig.as_slice(), &[0]].concat(),
    ] {
        raw_put(&dir, "kms.f7f", &sig_key, Some(&bad));
        assert_eq!(open_without_sek(&dir, &opts(5)).unwrap_err(), malformed);
    }

    // DENY (room for M2): an ml-dsa-65 entry beside the valid ECDSA one is refused as not implemented, even with a
    // pinned ML-DSA key; without one it names no pinned key.
    let mut both = decode_meta_signatures(&sig).unwrap();
    both.push(RecordSignature {
        sig_alg: SigAlg::MlDsa65,
        signer_key_id: ausk_a().signer.key_id(),
        signature: vec![0x5e; 64],
    });
    raw_put(
        &dir,
        "kms.f7f",
        &sig_key,
        Some(&encode_meta_signatures(&both).unwrap()),
    );
    let ml_dsa_pin = PinnedKey {
        sig_alg: SigAlg::MlDsa65,
        signer_key_id: ausk_a().signer.key_id(),
        public_key: &[0x01; 32],
    };
    assert_eq!(
        Store::verify_sealed(dir.path(), &opts(5), &[pin(ausk_a()), ml_dsa_pin]).unwrap_err(),
        StoreError::MetaSignature(MetaSigFault::Unsupported)
    );
    assert_eq!(
        open_without_sek(&dir, &opts(5)).unwrap_err(),
        StoreError::MetaSignature(MetaSigFault::NotPinned)
    );

    // ALLOW again with the store's own signature.
    raw_put(&dir, "kms.f7f", &sig_key, Some(&sig));
    drop(open_without_sek(&dir, &opts(5)).unwrap());
}

#[test]
fn meta_signed_by_an_unpinned_ausk_is_refused() {
    // A store of another authority's AuSK B: B pinned, B signing.
    let dir = TempDir::new("sig-unpinned");
    {
        let store = Store::genesis(
            dir.path(),
            &opts(5),
            &[pin(ausk_b())],
            sek(),
            signer_of(ausk_b()),
        )
        .unwrap();
        populate(&store);
    }
    // ALLOW: it opens where B is pinned.
    Store::verify_sealed(dir.path(), &opts(5), &[pin(ausk_b())]).unwrap();

    // DENY: where only A is pinned, B's signature names no pinned key, before unseal and at open.
    let not_pinned = StoreError::MetaSignature(MetaSigFault::NotPinned);
    assert_eq!(verify_sealed(&dir, &opts(5)).unwrap_err(), not_pinned);
    assert_eq!(open_without_sek(&dir, &opts(5)).unwrap_err(), not_pinned);
    assert_eq!(open(&dir, &opts(5)).unwrap_err(), not_pinned);

    // DENY: a different AuSK pinned under B's key_id (A's public key) does not verify B's signature.
    let forged = PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk_b().signer.key_id(),
        public_key: ausk_a().signer.public_key(),
    };
    assert_eq!(
        Store::verify_sealed(dir.path(), &opts(5), &[forged]).unwrap_err(),
        StoreError::MetaSignature(MetaSigFault::BadSignature)
    );

    // DENY: a signer outside the pinned set may not open a store (the next open would refuse what it writes).
    assert_eq!(
        Store::open(
            dir.path(),
            &opts(5),
            &[pin(ausk_b())],
            sek(),
            signer_of(ausk_a())
        )
        .unwrap_err(),
        StoreError::Invalid("signer")
    );
}

#[test]
fn empty_pinned_set_is_refused() {
    let (dir, _, _) = signed_store("sig-empty");
    let none = StoreError::MetaSignature(MetaSigFault::NotPinned);
    // DENY: an existing store, before unseal and at open; and the AuSK is not unsealed either.
    assert_eq!(
        Store::open(
            dir.path(),
            &opts(5),
            &[],
            Arc::new(NoSek),
            signer_of(ausk_a())
        )
        .unwrap_err(),
        none
    );
    assert_eq!(
        Store::verify_sealed(dir.path(), &opts(5), &[]).unwrap_err(),
        none
    );
    assert_eq!(
        Store::unseal_ausk(dir.path(), &opts(5), &[], &NoSek, &ausk_arena()).unwrap_err(),
        none
    );
    // DENY: a new store is not created under an empty pinned set.
    let fresh = TempDir::new("sig-empty-new");
    assert_eq!(
        Store::genesis(fresh.path(), &opts(5), &[], sek(), signer_of(ausk_a())).unwrap_err(),
        none
    );
    assert!(!fresh.path().join(STORE_FILE).exists());
    // ALLOW: the same store with A pinned.
    drop(open(&dir, &opts(5)).unwrap());
}

#[test]
fn sealed_ausk_record_holds_no_plaintext_key_and_unseals() {
    let ausk = make_ausk(0xc7);
    let pinned = [pin(&ausk)];
    let dir = TempDir::new("ausk");
    {
        let store = Store::genesis(dir.path(), &opts(5), &pinned, sek(), signer_of(&ausk)).unwrap();
        populate(&store);
        assert!(store.put_ausk(&entry(9, T0), &ausk.signer).unwrap());
        // Idempotent for the same key.
        assert!(!store.put_ausk(&entry(10, T0), &ausk.signer).unwrap());
        // DENY: an AuSK that is not pinned is not stored.
        assert_eq!(
            store.put_ausk(&entry(10, T0), &ausk_a().signer),
            Err(StoreError::Invalid("ausk"))
        );
        // The record is a family-0x01 value beside the authority record, and it verifies.
        let view = store.view(view_ctx(entry(11, T0))).unwrap();
        assert_eq!(view.authority_record().unwrap().unwrap(), authority_rec());
        drop(view);
        assert!(store.verify_records().unwrap() >= 12);
    }

    // The store file holds neither the PKCS#8 nor the private scalar (nor its first half), anywhere.
    let scalar = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &ausk.pkcs8)
        .unwrap()
        .private_key()
        .as_be_bytes()
        .unwrap()
        .as_ref()
        .to_vec();
    assert_eq!(scalar.len(), 48);
    let file = std::fs::read(dir.path().join(STORE_FILE)).unwrap();
    for needle in [&ausk.pkcs8[..], &scalar[..], &scalar[..24]] {
        assert!(
            !file.windows(needle.len()).any(|w| w == needle),
            "plaintext AuSK bytes in the store file"
        );
    }
    // The raw value is a sealed AuskRecord, not its plaintext encoding.
    let raw = raw_get(&dir, "kms.f01", &ausk_key(&ausk.signer.key_id())).unwrap();
    assert!(AuskRecord::from_record_bytes(&raw).is_err());

    // ALLOW: after unseal the record opens into the locked arena as the pinned key, which opens the store and signs.
    let arena = ausk_arena();
    let back = Store::unseal_ausk(dir.path(), &opts(5), &pinned, sek().as_ref(), &arena).unwrap();
    assert_eq!(back.key_id(), ausk.signer.key_id());
    assert_eq!(back.public_key(), ausk.signer.public_key());
    {
        let store = Store::open(dir.path(), &opts(5), &pinned, sek(), Arc::new(back)).unwrap();
        store
            .record_lease(&entry(12, T0), &lease_rec(0x22, T0, 600_000))
            .unwrap();
    }
    let mut later = opts(5);
    later.persisted_floor = Some(stamp(12));
    Store::verify_sealed(dir.path(), &later, &pinned).unwrap();

    // DENY: under another SEK the record does not open; with no record for the pinned key there is nothing to unseal.
    assert_eq!(
        Store::unseal_ausk(
            dir.path(),
            &opts(5),
            &pinned,
            &TestSek([0x99; KEY_LEN]),
            &arena
        )
        .unwrap_err(),
        StoreError::Corrupt { family: 0x01 }
    );
    let (bare, _, _) = signed_store("ausk-none");
    assert_eq!(
        Store::unseal_ausk(
            bare.path(),
            &opts(5),
            &[pin(ausk_a())],
            sek().as_ref(),
            &arena
        )
        .unwrap_err(),
        StoreError::NotFound("ausk")
    );
}

#[test]
fn ausk_record_codec() {
    let rec = AuskRecord {
        key_id: Id16([0xc7; 16]),
        sig_alg: SigAlg::EcdsaP384Sha384,
        sek_generation: 1,
        public_key: [&[0x04u8][..], &[0x11; 96]].concat(),
        wrapped: vec![0x22; 200],
    };
    let bytes = round_trip(&rec);
    common_refusals::<AuskRecord>(&bytes);
    // key_id zero, SigAlg 0, sek_generation zero, a public key that is not a SEC1 P-384 point.
    refused_at::<AuskRecord>(&bytes, 4, &[0; 16], RecordError::Invalid("key_id"));
    refused_at::<AuskRecord>(
        &bytes,
        20,
        &[0, 0],
        RecordError::UnknownVariant {
            kind: "SigAlg",
            code: 0,
        },
    );
    refused_at::<AuskRecord>(&bytes, 22, &[0; 4], RecordError::Invalid("sek_generation"));
    refused_at::<AuskRecord>(&bytes, 28, &[0x02], RecordError::Invalid("public_key"));
}

/// Opens `dir`'s store under A with `Store::open` (never genesis).
fn open_only(dir: &TempDir) -> Result<Store, StoreError> {
    Store::open(
        dir.path(),
        &opts(5),
        &[pin(ausk_a())],
        sek(),
        signer_of(ausk_a()),
    )
}
fn genesis_a(dir: &TempDir) -> Result<Store, StoreError> {
    Store::genesis(
        dir.path(),
        &opts(5),
        &[pin(ausk_a())],
        sek(),
        signer_of(ausk_a()),
    )
}

#[test]
fn deleted_or_emptied_store_is_refused_and_only_genesis_creates() {
    // DENY: `open` on a directory with no store is refused with KMS_STATE_CORRUPT and creates nothing.
    let none = TempDir::new("gen-none");
    let err = open_only(&none).unwrap_err();
    assert_eq!(err, StoreError::Uninitialized);
    assert_eq!(err.code(), Some("KMS_STATE_CORRUPT"));
    assert!(!none.path().join(STORE_FILE).exists());

    // ALLOW: explicit genesis creates a store, which then opens with its state.
    let dir = TempDir::new("gen-allow");
    {
        let store = genesis_a(&dir).unwrap();
        populate(&store);
    }
    {
        let store = open_only(&dir).unwrap();
        let view = store.view(view_ctx(entry(20, T0))).unwrap();
        assert_eq!(view.authority_record().unwrap().unwrap(), authority_rec());
        drop(view);
        assert!(store.verify_records().unwrap() > 0);
    }

    // DENY: genesis never re-initialises an existing store.
    assert_eq!(
        genesis_a(&dir).unwrap_err(),
        StoreError::AlreadyExists("store")
    );
    drop(open_only(&dir).unwrap());

    // DENY: the store emptied in place (every table dropped, Meta included) is refused, and stays empty.
    {
        use redb::TableHandle;
        let db = redb::Database::open(dir.path().join(STORE_FILE)).unwrap();
        let txn = db.begin_write().unwrap();
        let names: Vec<String> = txn
            .list_tables()
            .unwrap()
            .map(|h| h.name().to_string())
            .collect();
        assert!(!names.is_empty());
        for n in &names {
            let def: redb::TableDefinition<'_, &[u8], &[u8]> = redb::TableDefinition::new(n);
            assert!(txn.delete_table(def).unwrap());
        }
        txn.commit().unwrap();
    }
    let err = open_only(&dir).unwrap_err();
    assert_eq!(err, StoreError::Uninitialized);
    assert_eq!(err.code(), Some("KMS_STATE_CORRUPT"));
    assert_eq!(
        verify_sealed(&dir, &opts(5)).unwrap_err(),
        StoreError::NotFound("store")
    );
    // DENY: genesis does not take over the emptied file either (leftover state).
    assert_eq!(
        genesis_a(&dir).unwrap_err(),
        StoreError::AlreadyExists("store")
    );

    // DENY: a deleted store file is refused, not re-created.
    std::fs::remove_file(dir.path().join(STORE_FILE)).unwrap();
    assert_eq!(open_only(&dir).unwrap_err(), StoreError::Uninitialized);
    assert!(!dir.path().join(STORE_FILE).exists());
    // ALLOW: only an explicit genesis starts it again.
    drop(genesis_a(&dir).unwrap());
    drop(open_only(&dir).unwrap());
}

/// S4.15 MV-a over the S4.12b C2b-1 lineage rule (SEAM-22 §3.4: a key domain holds its KEK lineage and at most one
/// working-key lineage below it). ALLOW: a working-key lineage beside its domain's KEK lineage, its parent that KEK;
/// once it has a version, the domain's current version is the working key's while the KEK stays `Active` in its own
/// lineage. DENY: a second lineage of either class in the domain is still `Conflict`; a working key whose parent KEK is
/// of another key domain is refused (`NotFound("parent")`).
#[test]
fn one_lineage_per_key_domain_and_class() {
    let dir = TempDir::new("lineage-class");
    let store = open(&dir, &opts(5)).unwrap();
    let kek = populate(&store);
    let wk_id = KeyId::from_bytes(id16(0x6d)).unwrap();
    let working = |key_id, domain, parent| LineageCreate {
        key_id,
        domain,
        class: KeyClass::WorkingKey,
        parent: Some(parent),
        provider: provider(),
        rotation: None,
    };
    // DENY: a working key under a KEK of another key domain (here the namespace-wide metadata-value domain).
    let mv = KeyDomain::new(scope(), None, KeyPurpose::MetadataValue).unwrap();
    assert_eq!(
        store.create_lineage(
            &entry(30, T0),
            &working(KeyId::from_bytes(id16(0x6e)).unwrap(), mv, key_id())
        ),
        Err(StoreError::NotFound("parent"))
    );
    // ALLOW: the domain's working-key lineage beside its KEK lineage.
    store
        .create_lineage(&entry(31, T0), &working(wk_id, kdomain(), key_id()))
        .unwrap();
    // DENY: a second lineage of either class in the same domain.
    assert_eq!(
        store.create_lineage(
            &entry(32, T0),
            &working(KeyId::from_bytes(id16(0x6f)).unwrap(), kdomain(), key_id())
        ),
        Err(StoreError::Conflict("one lineage per key domain"))
    );
    assert_eq!(
        store.create_lineage(
            &entry(32, T0),
            &LineageCreate {
                key_id: KeyId::from_bytes(id16(0x6c)).unwrap(),
                domain: kdomain(),
                class: KeyClass::Kek,
                parent: None,
                provider: provider(),
                rotation: None,
            }
        ),
        Err(StoreError::Conflict("one lineage per key domain"))
    );
    let wk = store
        .add_version(
            &entry(33, T0),
            &scope(),
            &wk_id,
            &VersionCreate {
                material: KeyMaterialRef::Software {
                    blob: BLOB.to_vec(),
                },
                wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                wrapped_under: Some(kek),
                export_permitted: true,
            },
        )
        .unwrap();
    let view = store.view(view_ctx(entry(34, T0))).unwrap();
    assert_eq!(view.current_version(&kdomain()).unwrap().key, wk);
    let kek_lineage = view.lineage(&scope(), kek.key_id()).unwrap().unwrap();
    assert_eq!(kek_lineage.class, KeyClass::Kek);
    assert_eq!(kek_lineage.current_active, Some(kek.version()));
    assert!(view.current_version(&mv).is_none());
    assert!(view.fault().is_none());
}

// ---- first use of the fingerprint key (S4.9 slice 1, SEAM-22 FirstUse-Fingerprint) -----------------------------

mod first_use_fingerprint {
    use std::cell::Cell;

    use super::*;
    use crate::state::store::{
        FirstFingerprintKeys, FirstUseFingerprint, NO_FIRST_KEY, WithFirstUseFingerprint,
        first_use_fingerprint_policy,
    };

    const KEK_BLOB: [u8; 40] = [0xf1; 40];
    const WK_BLOB: [u8; 40] = [0xf2; 40];

    fn fp_domain_in(s: NamespaceScope) -> KeyDomain {
        KeyDomain::new(s, None, KeyPurpose::Fingerprint).unwrap()
    }
    fn fp_domain() -> KeyDomain {
        fp_domain_in(scope())
    }
    /// A namespace whose key domain is `Restoring` (`Staging`).
    fn scope_r() -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(0x56)).unwrap(),
        }
    }
    /// A namespace with no key domain.
    fn scope_none() -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(id16(0x7e)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(0x57)).unwrap(),
        }
    }
    fn restoring_domain() -> NamespaceKeyDomainRecord {
        let root = |b| {
            KeyRef::new(
                authority(),
                KeyDomain::new(scope_r(), Some(sd()), KeyPurpose::ObjectRecord).unwrap(),
                KeyId::from_bytes(id16(b)).unwrap(),
                KeyVersion::new(1).unwrap(),
            )
        };
        NamespaceKeyDomainRecord {
            scope: scope_r(),
            state: DomainState::Restoring,
            restore: Some((
                RestoreId::from_bytes(id16(0x83)).unwrap(),
                RestorePhase::Staging,
            )),
            nrk: root(0x03),
            nrsk: root(0x04),
            ..domain_rec()
        }
    }
    /// The `AcquireLease` storage sends for the fingerprint key (SEAM-15 mode 1, `FINGERPRINT`), from a session of
    /// `session` for `domain` with `selector`.
    fn fp_proposal(
        lease: u8,
        session: NamespaceScope,
        domain: KeyDomain,
        selector: KeySelector,
    ) -> LeaseProposal {
        let mut p = proposal(lease, T0);
        p.session.scope = session;
        p.domain = domain;
        p.selector = selector;
        p.ops = KeyOps::FINGERPRINT;
        p.mode = ReleaseMode::LeasedWorkingKey;
        p
    }
    fn current(lease: u8) -> LeaseProposal {
        fp_proposal(lease, scope(), fp_domain(), KeySelector::CurrentForWrite)
    }
    /// A material rule that counts its calls and makes the two test versions.
    fn counted(
        calls: &Cell<u32>,
    ) -> impl Fn(&NamespaceKeyDomainRecord, &KeyRef, &KeyRef) -> Option<FirstFingerprintKeys> + '_
    {
        move |_: &NamespaceKeyDomainRecord, kek: &KeyRef, _: &KeyRef| {
            calls.set(calls.get() + 1);
            Some(FirstFingerprintKeys {
                kek: VersionCreate {
                    material: KeyMaterialRef::Software {
                        blob: KEK_BLOB.to_vec(),
                    },
                    wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                    wrapped_under: None,
                    export_permitted: false,
                },
                working: VersionCreate {
                    material: KeyMaterialRef::Software {
                        blob: WK_BLOB.to_vec(),
                    },
                    wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                    wrapped_under: Some(*kek),
                    export_permitted: true,
                },
            })
        }
    }
    /// The rows of every family a first use can write: policy, lineage, version, lease.
    fn rows(store: &Store, index: u64) -> [u64; 4] {
        let view = store.view(view_ctx(entry(index, T0))).unwrap();
        [
            Family::Policy,
            Family::Lineage,
            Family::Version,
            Family::Lease,
        ]
        .map(|f| view.row_count(f).unwrap())
    }
    fn granted(d: LeaseDecision) -> LeaseRecord {
        match d {
            LeaseDecision::Granted { record, .. } => *record,
            other => panic!("expected a grant, got {other:?}"),
        }
    }
    fn denied(row: DenyRow, status: KeyStatus) -> LeaseDecision {
        LeaseDecision::Denied(status, DenyDetail { row, code: None })
    }
    /// The store after `populate`, with its first-use offer for the fingerprint key at entry 9.
    fn offer(store: &Store) -> FirstUseFingerprint {
        let view = store.view(view_ctx(entry(9, T0))).unwrap();
        let f = view
            .first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT,
            )
            .unwrap();
        assert!(view.fault().is_none());
        f
    }

    /// ALLOW: the first CurrentForWrite `FINGERPRINT` lease of the session's own namespace is granted on working-key
    /// version 1, decided as if it were stored, and commits it with its KEK, the key policy and the lease in one entry
    /// (lineages and versions carry the lease's stamp and K1 audit index).
    #[test]
    fn allow_the_first_lease_creates_version_1_and_is_granted() {
        let dir = TempDir::new("fp-first");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let first = offer(&store);
        assert!(first.creates_policy());
        assert_eq!(first.working().version().get(), 1);
        assert_eq!(first.kek().version().get(), 1);
        let e = entry(9, T0);
        let view = store.view(view_ctx(e)).unwrap();
        assert!(
            view.current_version(&fp_domain()).is_none(),
            "nothing stored yet"
        );
        let with = WithFirstUseFingerprint::new(&view, Some(&first));
        let record = granted(decide_lease(&with, &current(0x41)));
        drop(view);
        assert_eq!(record.key, *first.working());
        assert_eq!(record.ops, KeyOps::FINGERPRINT);
        let calls = Cell::new(0);
        store
            .record_first_use_fingerprint_lease(&e, &record, &first, &counted(&calls))
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            rows(&store, 10),
            [before[0] + 1, before[1] + 2, before[2] + 2, before[3] + 1]
        );

        let view = store.view(view_ctx(entry(10, T0))).unwrap();
        let v = view.current_version(&fp_domain()).unwrap();
        assert_eq!(
            (v.key, v.state, v.export_permitted),
            (*first.working(), KeyVersionState::Active, true)
        );
        let wk = view
            .lineage(&scope(), first.working().key_id())
            .unwrap()
            .unwrap();
        let kek = view
            .lineage(&scope(), first.kek().key_id())
            .unwrap()
            .unwrap();
        assert_eq!(
            (wk.class, wk.parent),
            (KeyClass::WorkingKey, Some(*first.kek().key_id()))
        );
        assert_eq!((kek.class, kek.parent), (KeyClass::Kek, None));
        assert_eq!((wk.created, kek.created), (record.audit, record.audit));
        let wv = view
            .version_record(
                &scope(),
                first.working().key_id(),
                first.working().version(),
            )
            .unwrap()
            .unwrap();
        let kv = view
            .version_record(&scope(), first.kek().key_id(), first.kek().version())
            .unwrap()
            .unwrap();
        assert_eq!(
            (wv.created_stamp, kv.created_stamp),
            (record.issued, record.issued)
        );
        assert_eq!(wv.wrapped_under, Some(*first.kek()));
        assert!(!kv.export_permitted, "the KEK never leaves custody");
        assert_eq!(
            view.policy_record(&fp_domain()).unwrap(),
            Some(first_use_fingerprint_policy(
                &domain_rec(),
                fp_domain(),
                &e.now
            ))
        );
        assert_eq!(view.lease(&scope(), record.lease_id), Some(record));
        assert!(view.fault().is_none());
    }

    /// ALLOW: a second lease finds version 1 stored: nothing is offered, it is granted on the same version as an
    /// ordinary lease, and no second version, lineage or policy is written (the material rule is not asked again).
    #[test]
    fn allow_the_second_lease_reuses_version_1() {
        let dir = TempDir::new("fp-second");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let first = offer(&store);
        let e = entry(9, T0);
        let view = store.view(view_ctx(e)).unwrap();
        let record = granted(decide_lease(
            &WithFirstUseFingerprint::new(&view, Some(&first)),
            &current(0x41),
        ));
        drop(view);
        let calls = Cell::new(0);
        store
            .record_first_use_fingerprint_lease(&e, &record, &first, &counted(&calls))
            .unwrap();
        let after_first = rows(&store, 10);

        let e = entry(10, T0);
        let view = store.view(view_ctx(e)).unwrap();
        assert_eq!(
            view.first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        let second = granted(decide_lease(
            &WithFirstUseFingerprint::new(&view, None),
            &current(0x42),
        ));
        drop(view);
        assert_eq!(second.key, *first.working());
        store.record_lease(&e, &second).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            rows(&store, 11),
            [
                after_first[0],
                after_first[1],
                after_first[2],
                after_first[3] + 1
            ]
        );
    }

    /// DENY: a namespace with no key domain is offered nothing (none is made at run time) and its lease is refused at
    /// row 3, with nothing written.
    #[test]
    fn deny_no_key_domain_writes_nothing() {
        let dir = TempDir::new("fp-none");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let view = store.view(view_ctx(entry(9, T0))).unwrap();
        let fp = fp_domain_in(scope_none());
        assert_eq!(
            view.first_use_fingerprint(
                &scope_none(),
                &fp,
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        assert_eq!(
            decide_lease(
                &WithFirstUseFingerprint::new(&view, None),
                &fp_proposal(0x43, scope_none(), fp, KeySelector::CurrentForWrite)
            ),
            denied(DenyRow::DomainState, KeyStatus::NamespaceInactive)
        );
        assert!(view.fault().is_none());
        drop(view);
        assert_eq!(rows(&store, 10), before);
    }

    /// DENY: a `Restoring` (`Staging`) key domain is offered nothing and the lease is refused at row 3; PRESERVE: the
    /// `Active` namespace beside it is still offered its first use.
    #[test]
    fn deny_a_restoring_key_domain_writes_nothing() {
        let dir = TempDir::new("fp-restoring");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        assert!(
            store
                .ensure_domain(&entry(9, T0), &restoring_domain())
                .unwrap()
        );
        let before = rows(&store, 10);
        let view = store.view(view_ctx(entry(10, T0))).unwrap();
        let fp = fp_domain_in(scope_r());
        assert_eq!(
            view.first_use_fingerprint(
                &scope_r(),
                &fp,
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        assert_eq!(
            decide_lease(
                &WithFirstUseFingerprint::new(&view, None),
                &fp_proposal(0x44, scope_r(), fp, KeySelector::CurrentForWrite)
            ),
            denied(DenyRow::DomainState, KeyStatus::NamespaceInactive)
        );
        assert!(
            view.first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            )
            .is_some()
        );
        drop(view);
        assert_eq!(rows(&store, 11), before);
    }

    /// DENY: a session of one namespace is never offered another namespace's fingerprint key (either way round), and
    /// its proposal for it is refused before any row; nothing is written.
    #[test]
    fn deny_a_foreign_namespace_creates_nothing() {
        let dir = TempDir::new("fp-foreign");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let view = store.view(view_ctx(entry(9, T0))).unwrap();
        let theirs = fp_domain_in(scope_none());
        assert_eq!(
            view.first_use_fingerprint(
                &scope_none(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        assert_eq!(
            view.first_use_fingerprint(
                &scope(),
                &theirs,
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        assert_eq!(
            decide_lease(
                &WithFirstUseFingerprint::new(&view, None),
                &fp_proposal(
                    0x45,
                    scope_none(),
                    fp_domain(),
                    KeySelector::CurrentForWrite
                )
            ),
            denied(DenyRow::Proposal, KeyStatus::NamespaceMismatch)
        );
        // a first use offered to namespace A answers nothing for another namespace's key domain
        let first = view
            .first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT,
            )
            .unwrap();
        let with = WithFirstUseFingerprint::new(&view, Some(&first));
        assert!(with.current_version(&theirs).is_none());
        assert!(with.policy(&theirs).is_none());
        assert!(
            with.version(
                &scope_none(),
                *first.working().key_id(),
                first.working().version()
            )
            .is_none()
        );
        drop(view);
        assert_eq!(rows(&store, 10), before);
    }

    /// DENY: an `Exact` (by-version) selector, another purpose or other ops are never offered a first use, and the
    /// by-version lease is refused `KEY_UNAVAILABLE` at row 6 with nothing written.
    #[test]
    fn deny_a_by_version_selector_creates_nothing() {
        let dir = TempDir::new("fp-exact");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let view = store.view(view_ctx(entry(9, T0))).unwrap();
        let exact = KeySelector::Exact {
            key_id: KeyId::from_bytes(id16(0x6c)).unwrap(),
            version: KeyVersion::new(1).unwrap(),
        };
        assert_eq!(
            view.first_use_fingerprint(&scope(), &fp_domain(), exact, KeyOps::FINGERPRINT),
            None
        );
        let mv = KeyDomain::new(scope(), None, KeyPurpose::MetadataValue).unwrap();
        assert_eq!(
            view.first_use_fingerprint(&scope(), &mv, KeySelector::CurrentForWrite, KeyOps::SEAL),
            None
        );
        assert_eq!(
            view.first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::UNWRAP
            ),
            None
        );
        assert_eq!(
            decide_lease(
                &WithFirstUseFingerprint::new(&view, None),
                &fp_proposal(0x46, scope(), fp_domain(), exact)
            ),
            denied(DenyRow::Role, KeyStatus::DeniedRole),
            "no fingerprint policy is stored, so the exact lease never reaches a version"
        );
        assert!(view.fault().is_none());
        drop(view);
        assert_eq!(rows(&store, 10), before);
    }

    /// DENY: a member whose custody cannot make the key refuses the granted first use `NO_FIRST_KEY` with nothing
    /// written (no policy, lineage, version or lease); PRESERVE: the same first use commits with a rule that makes it.
    #[test]
    fn deny_no_first_key_custody_writes_nothing() {
        let dir = TempDir::new("fp-nokey");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let first = offer(&store);
        let e = entry(9, T0);
        let view = store.view(view_ctx(e)).unwrap();
        let record = granted(decide_lease(
            &WithFirstUseFingerprint::new(&view, Some(&first)),
            &current(0x47),
        ));
        drop(view);
        assert_eq!(
            store.record_first_use_fingerprint_lease(&e, &record, &first, &|_, _, _| None),
            Err(StoreError::Unsupported(NO_FIRST_KEY))
        );
        assert_eq!(rows(&store, 10), before);
        let view = store.view(view_ctx(entry(10, T0))).unwrap();
        assert!(view.current_version(&fp_domain()).is_none());
        assert_eq!(view.policy_record(&fp_domain()).unwrap(), None);
        assert_eq!(view.lease(&scope(), record.lease_id), None);
        drop(view);
        // PRESERVE
        let calls = Cell::new(0);
        store
            .record_first_use_fingerprint_lease(&e, &record, &first, &counted(&calls))
            .unwrap();
        assert!(
            store
                .view(view_ctx(entry(10, T0)))
                .unwrap()
                .current_version(&fp_domain())
                .is_some()
        );
    }

    /// DENY (SEAM-22 owner review of S4.9 slice 1): `first_use_fingerprint` does not look at the role, so a session of
    /// another role is offered the pending key too; only `decide_lease`, through the synthesised policy (storage only),
    /// refuses it. A CurrentForWrite `FINGERPRINT` lease of an nv-stx-lb session (and of the other storage-hosted
    /// roles) on a fresh key domain is refused `DENIED_ROLE` at row 4, so no grant reaches the write, and the store holds
    /// no policy, lineage, version or lease of the key domain afterwards. PRESERVE: the storage session's same lease on
    /// the same offer is granted.
    #[test]
    fn deny_a_non_storage_role_first_use_creates_nothing() {
        let dir = TempDir::new("fp-role");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let first = offer(&store);
        let e = entry(9, T0);
        assert_eq!(
            first_use_fingerprint_policy(&domain_rec(), fp_domain(), &e.now).allowed_roles,
            vec![(KmsClientRole::Storage, KeyOps::FINGERPRINT)],
            "the synthesised policy admits storage alone"
        );
        let view = store.view(view_ctx(e)).unwrap();
        let with = WithFirstUseFingerprint::new(&view, Some(&first));
        for (admitted, role) in [
            (ServiceRole::Lb, KmsClientRole::Lb),
            (ServiceRole::Storage, KmsClientRole::BackupWorker),
            (ServiceRole::Storage, KmsClientRole::AuditReader),
        ] {
            let mut p = current(0x48);
            p.session.recipient.admitted_role = admitted;
            p.session.recipient.role = role;
            assert_eq!(
                decide_lease(&with, &p),
                denied(DenyRow::Role, KeyStatus::DeniedRole),
                "{role:?}"
            );
        }
        // PRESERVE: the storage role on the same offer
        assert_eq!(
            granted(decide_lease(&with, &current(0x49))).key,
            *first.working()
        );
        assert!(view.fault().is_none());
        drop(view);
        assert_eq!(rows(&store, 10), before, "nothing written");
        let view = store.view(view_ctx(entry(10, T0))).unwrap();
        assert!(view.current_version(&fp_domain()).is_none());
        assert_eq!(view.policy_record(&fp_domain()).unwrap(), None);
        assert!(
            view.lineage(&scope(), first.working().key_id())
                .unwrap()
                .is_none()
        );
        assert!(
            view.lineage(&scope(), first.kek().key_id())
                .unwrap()
                .is_none()
        );
        assert!(view.fault().is_none());
    }

    /// Race: two first uses decided on the same snapshot. The first commits version 1; the second finds its lineage
    /// inside the transaction and is refused `Conflict` with nothing written (never a second version 1, never a version
    /// 2); decided again as an ordinary lease it is offered nothing and granted on the winner's version 1.
    #[test]
    fn race_two_first_uses_make_exactly_one_version() {
        let dir = TempDir::new("fp-race");
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
        let before = rows(&store, 9);
        let (e1, e2) = (entry(9, T0), entry(10, T0));
        let v1 = store.view(view_ctx(e1)).unwrap();
        let v2 = store.view(view_ctx(e2)).unwrap();
        let ask = |v: &crate::state::store::StoreView<'_>| {
            v.first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT,
            )
            .unwrap()
        };
        let (f1, f2) = (ask(&v1), ask(&v2));
        assert_ne!(
            f1.working().key_id(),
            f2.working().key_id(),
            "fresh key IDs per offer"
        );
        let r1 = granted(decide_lease(
            &WithFirstUseFingerprint::new(&v1, Some(&f1)),
            &current(0x48),
        ));
        let r2 = granted(decide_lease(
            &WithFirstUseFingerprint::new(&v2, Some(&f2)),
            &current(0x49),
        ));
        drop((v1, v2));
        let calls = Cell::new(0);
        store
            .record_first_use_fingerprint_lease(&e1, &r1, &f1, &counted(&calls))
            .unwrap();
        assert_eq!(
            store.record_first_use_fingerprint_lease(&e2, &r2, &f2, &counted(&calls)),
            Err(StoreError::Conflict(
                "first-use fingerprint: a version exists"
            ))
        );
        assert_eq!(calls.get(), 1, "the loser's material is never made");
        assert_eq!(
            rows(&store, 11),
            [before[0] + 1, before[1] + 2, before[2] + 2, before[3] + 1]
        );
        let view = store.view(view_ctx(e2)).unwrap();
        assert!(
            view.lineage(&scope(), f2.working().key_id())
                .unwrap()
                .is_none()
        );
        assert!(view.lineage(&scope(), f2.kek().key_id()).unwrap().is_none());
        assert_eq!(view.lease(&scope(), r2.lease_id), None);

        // the loser retries as an ordinary lease
        assert_eq!(
            view.first_use_fingerprint(
                &scope(),
                &fp_domain(),
                KeySelector::CurrentForWrite,
                KeyOps::FINGERPRINT
            ),
            None
        );
        let retry = granted(decide_lease(
            &WithFirstUseFingerprint::new(&view, None),
            &current(0x49),
        ));
        drop(view);
        assert_eq!(retry.key, *f1.working());
        store.record_lease(&e2, &retry).unwrap();
        let after = rows(&store, 11);
        assert_eq!(
            after,
            [before[0] + 1, before[1] + 2, before[2] + 2, before[3] + 2]
        );
    }
}
