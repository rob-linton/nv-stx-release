//! Unit tests of the state store (WP-D3-14 task 2): every record codec round-trips and refuses its malformed forms;
//! the store persists across reopen and seals its values; the format guard refuses (CT-KMS-29 unit part) and
//! admits; `decide_lease` runs on persisted state (CT-KMS-06 over the store); the lease cap and expiry.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
    RestoreId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::ServiceRole;

use crate::hierarchy::KEY_LEN;
use crate::policy::{
    AuditIndex, AuditReserveTier, DenyDetail, DenyRow, DomainState, KeyVersionState, LeaseDecision,
    LeaseKind, LeaseProposal, LeaseRecord, LeaseState, Recipient, RestorePhase, RevocationSeq,
    SessionFacts, StateView, decide_lease,
};
use crate::seal::manifest::ReleaseFloor;
use crate::state::codec::{Record, RecordError};
use crate::state::families::{
    Family, META_STORE, META_STORE_FORMAT, META_STORE_SEALED, i64_from_ordered, meta_key,
    ordered_i64,
};
use crate::state::records::{
    AdmissionFeedRecord, AdmissionFloorRecord, AssignmentRecord, AuthorityRecord, BepRecord,
    KeyClass, KeyLineageRecord, KeyMaterialRef, KeyPolicyRecord, KeyVersionRecord,
    NamespaceKeyDomainRecord, OfficerPolicy, PolicyPool, PolicyRate, PolicySignature,
    RevocationClass, RevocationReason, RevocationRecord, StoreMetaRecord, TrustDomain,
    WRAP_ALG_KMS_KWP_CTX_V1,
};
use crate::state::store::{
    EntryContext, FormatRefusal, LEASE_RECORD_RETENTION_MS, LineageCreate, MetaSealFault,
    OpenOptions, STORE_FILE, SekSource, Store, StoreError, VersionCreate, ViewContext,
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
    fn current(&self) -> (u32, &[u8; KEY_LEN]) {
        (1, &self.0)
    }
    fn by_generation(&self, generation: u32) -> Option<&[u8; KEY_LEN]> {
        (generation == 1).then_some(&self.0)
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
fn open(dir: &TempDir, o: &OpenOptions) -> Result<Store, StoreError> {
    Store::open(dir.path(), o, sek())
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
    }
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
    b[3] = 2;
    assert_eq!(
        R::from_record_bytes(&b).unwrap_err(),
        RecordError::SchemaVersion(2)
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
    // the trailing `destroy` tag: no DestroyIntent bytes in v1.
    let last = bytes.len() - 1;
    refused_at::<KeyVersionRecord>(&bytes, last, &[1], RecordError::Invalid("destroy"));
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

#[test]
fn small_record_codecs() {
    let bytes = round_trip(&bep_rec());
    common_refusals::<BepRecord>(&bytes);
    refused_at::<BepRecord>(&bytes, 20, &[0, 0], RecordError::Invalid("suite_code"));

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

#[test]
fn tampered_plaintext_meta_is_refused_at_open() {
    let dir = TempDir::new("meta");
    {
        let store = open(&dir, &opts(5)).unwrap();
        populate(&store);
    }
    let meta_store = meta_key(META_STORE);
    let meta_sealed = meta_key(META_STORE_SEALED);
    let original = raw_get(&dir, "kms.f7f", &meta_store).unwrap();
    let sealed = raw_get(&dir, "kms.f7f", &meta_sealed).unwrap();
    let rec = StoreMetaRecord::from_record_bytes(&original).unwrap();
    assert_eq!(rec.applied, Some(stamp(8)));
    assert_eq!(rec.min_software, software(5));
    assert_ne!(sealed, original, "the copy is sealed, not plaintext");

    // ALLOW: an untouched store opens, with peers' floor at its stamp, and its records verify.
    let mut at_floor = opts(5);
    at_floor.persisted_floor = Some(stamp(8));
    let store = open(&dir, &at_floor).unwrap();
    assert!(store.verify_records().is_ok());
    drop(store);

    let refused = StoreError::MetaUnauthenticated(MetaSealFault::Mismatch);

    // DENY: a raised applied stamp (to pass a peer floor the store does not meet).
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
    let err = open(&dir, &ahead).unwrap_err();
    assert_eq!(err, refused);
    assert_eq!(err.code(), Some("KMS_STATE_CORRUPT"));
    assert_eq!(open(&dir, &opts(5)).unwrap_err(), refused);

    // DENY: a lowered min_software (to let an older binary open the store), for that binary and for the current one.
    let mut lowered = rec.clone();
    lowered.min_software = software(1);
    raw_put(
        &dir,
        "kms.f7f",
        &meta_store,
        Some(&lowered.to_record_bytes().unwrap()),
    );
    assert_eq!(open(&dir, &opts(3)).unwrap_err(), refused);
    assert_eq!(open(&dir, &opts(5)).unwrap_err(), refused);

    // DENY: the sealed copy missing, or not opening under the SEK and its context.
    raw_put(&dir, "kms.f7f", &meta_store, Some(&original));
    raw_put(&dir, "kms.f7f", &meta_sealed, None);
    assert_eq!(
        open(&dir, &opts(5)).unwrap_err(),
        StoreError::MetaUnauthenticated(MetaSealFault::Missing)
    );
    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    raw_put(&dir, "kms.f7f", &meta_sealed, Some(&flipped));
    assert_eq!(
        open(&dir, &opts(5)).unwrap_err(),
        StoreError::MetaUnauthenticated(MetaSealFault::Unopenable)
    );

    // ALLOW again once both values are the store's own; a write keeps them in step.
    raw_put(&dir, "kms.f7f", &meta_sealed, Some(&sealed));
    let store = open(&dir, &at_floor).unwrap();
    store
        .record_lease(&entry(9, T0), &lease_rec(0x22, T0, 600_000))
        .unwrap();
    drop(store);
    let mut later = opts(5);
    later.persisted_floor = Some(stamp(9));
    drop(open(&dir, &later).unwrap());
}
