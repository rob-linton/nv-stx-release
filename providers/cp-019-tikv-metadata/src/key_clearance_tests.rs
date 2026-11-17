//! SEAM-06 §3.18 `KeyRetentionClearance` issuer (INV-LK-45, CT-LK-37): one DENY per dependency kind and the ALLOW of
//! a thinned dependency, each against an in-memory store of real encoded values.

#![allow(clippy::unwrap_used)]

use super::*;
use crate::lb_adapter::PolicyStateStore as _;
use crate::test_doubles::MemPolicyStore;
use nv_stx_metadata::authority::{
    BackupCoverageKey, Record, RecordDirectoryKey, SupersedingEnvelopeKey,
};
use nv_stx_metadata::records::backup::{
    BackupCoverage, BackupKeyDependency, RepositoryDependency, RepositoryState,
};
use nv_stx_metadata::records::deployment_gc::InstanceRef;
use nv_stx_metadata::records::record_directory::{Placement, RecordRepresentation, ReprTag};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{BucketId, NamespaceId, NodeId, RecordId, TenantId};
use nv_stx_types::name::ObjectKey;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

/// The futures here never wait (the store is in memory), so one poll completes them.
fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0xA1; 16]).unwrap(),
    }
}

const KEY_ID: [u8; 16] = [0x4B; 16];

/// A SEAM-15 `KeyRef v1` of `ns()` naming `KEY_ID` at `version` (struct `0x1501` v1, tenant at 20..36, namespace at
/// 36..52, key ID at 72..88, version big-endian at 88..96).
fn key_ref(version: u64) -> [u8; KEY_REF_V1_LEN] {
    let mut k = [0x0Fu8; KEY_REF_V1_LEN];
    k[0..4].copy_from_slice(&[0x15, 0x01, 0x00, 0x01]);
    k[20..36].copy_from_slice(ns().tenant.as_bytes());
    k[36..52].copy_from_slice(ns().namespace.as_bytes());
    k[72..88].copy_from_slice(&KEY_ID);
    k[88..96].copy_from_slice(&version.to_be_bytes());
    k
}

fn issuer() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: NodeId::from_bytes([0x4E; 16]).unwrap(),
        role: ServiceRole::Storage,
    }
}

fn owned<R: Record>(s: &NamespaceScope, k: &[u8], r: &R) -> Vec<u8> {
    crate::record_value::encode_owned(s, k, r).unwrap()
}

fn dep_key(version: u64) -> Vec<u8> {
    BackupKeyDependencyKey {
        key_id: KEY_ID,
        key_version: version,
    }
    .encode_in(&ns())
    .unwrap()
}

/// A namespace with a reconciled fence and accepted backup coverage, and nothing under any key.
fn store() -> MemPolicyStore {
    let s = ns();
    let mut m = MemPolicyStore::default();
    let fk = NamespaceFenceKey.encode_in(&s).unwrap();
    m.insert(fk.clone(), owned(&s, &fk, &NamespaceFence::active(1)));
    let ck = BackupCoverageKey {
        namespace: s.namespace,
    }
    .encode_in(&s)
    .unwrap();
    let accepted = BackupCoverage {
        first_accepted_seq: Some(1),
    };
    m.insert(ck.clone(), owned(&s, &ck, &accepted));
    m
}

fn put_dependency(m: &mut MemPolicyStore, version: u64) {
    let s = ns();
    let dk = dep_key(version);
    let row = BackupKeyDependency {
        security_domain: vec![0x0F; 16],
        purpose: 1,
        provider: b"kms-1".to_vec(),
        repositories: vec![RepositoryDependency {
            repository_id: vec![0x22; 16],
            first_seq: 1,
            last_seq: 1,
            state: RepositoryState::Live as i32,
        }],
    };
    m.insert(dk.clone(), owned(&s, &dk, &row));
}

/// The RecordDirectory entry of record `[0x22; 16]` in `state` whose `key_ref` is `kr`.
fn put_record(m: &mut MemPolicyStore, kr: &[u8; KEY_REF_V1_LEN], state: RecordState) {
    let s = ns();
    let tag = |code| Some(ReprTag { code, version: 1 });
    let e = RecordDirectoryEntry {
        record_id: vec![0x22; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: state as i32,
        live_generation: 1,
        // R-rule: present exactly for Retiring or Retired
        retiring_since_ts: (state == RecordState::Retired).then_some(7),
        key_ref: kr.to_vec(),
        ..Default::default()
    };
    let k = RecordDirectoryKey {
        bucket: BucketId::from_bytes([0x03; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([0x22; 16]).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    m.insert(k.clone(), owned(&s, &k, &e));
}

/// A SupersedingEnvelope of record `[0x31; 16]` wrapped under `version` of `KEY_ID`.
fn put_envelope(m: &mut MemPolicyStore, version: u64) {
    let s = ns();
    let k = SupersedingEnvelopeKey {
        record: RecordId::from_bytes([0x31; 16]).unwrap(),
        key_id: KEY_ID,
        key_version: version,
    }
    .encode_in(&s)
    .unwrap();
    let body = SupersedingEnvelope {
        key_context: vec![0x4B; 40],
        wrapped_dek_value: vec![0xA2; 72],
        key_ref: key_ref(version).to_vec(),
        commit_ts: 9,
        at_ms: 1,
    };
    m.insert(k.clone(), owned(&s, &k, &body));
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

/// The clearance for `kr` in one snapshot of `m`, and that snapshot's read timestamp.
fn clear(
    m: &MemPolicyStore,
    kr: &[u8; KEY_REF_V1_LEN],
) -> (Result<KeyRetentionClearance, ClearanceRefusal>, u64) {
    let mut snap = run(m.snapshot()).unwrap();
    let at = snap.read_ts().unwrap();
    let got = run(key_retention_clearance(
        &mut snap,
        &ns(),
        kr,
        issuer(),
        deadline(),
    ));
    (got, at)
}

/// CT-LK-37 DENY: coverage accepted and a BackupKeyDependency `0x0B` row for (key_id, version) → no clearance.
#[test]
fn a_backup_dependency_row_refuses_with_backup_dependency() {
    let mut m = store();
    put_dependency(&mut m, 3);
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::BackupDependency)
    );
}

/// CT-LK-37 ALLOW: the same dependency row deleted (kernel-verified thinning), no records → the clearance names the
/// exact KeyRef and the snapshot's timestamp.
#[test]
fn a_thinned_dependency_row_issues_the_clearance() {
    let mut m = store();
    put_dependency(&mut m, 3);
    m.remove(&dep_key(3));
    let (got, at) = clear(&m, &key_ref(3));
    let c = got.unwrap();
    assert_eq!(c.key_ref, key_ref(3));
    assert_eq!(c.computed_at_commit_ts, at);
    assert_eq!(c.issued_by, issuer());
    assert_eq!(c.checked_protection_generation_watermark, 0);
}

/// DENY (pilot-review H1): the same clean store, but the KeyRef belongs to another namespace or tenant, or is not a
/// `KeyRef v1`: the checks ran in the wrong namespace, so no clearance.
#[test]
fn a_key_ref_of_another_namespace_refuses_with_uncertain() {
    let mut m = store();
    put_dependency(&mut m, 3);
    m.remove(&dep_key(3));
    assert!(
        clear(&m, &key_ref(3)).0.is_ok(),
        "the clean store clears its own KeyRef"
    );
    for (at, byte) in [(36usize, 0xA2u8), (20, 0x12), (0, 0x16), (3, 0x02)] {
        let mut other = key_ref(3);
        other[at] = byte;
        assert_eq!(
            clear(&m, &other).0,
            Err(ClearanceRefusal::Uncertain),
            "byte {at} changed"
        );
    }
}

/// The BackupState `0xB0`/`0x03` row of the committed fixture `state-open.hex` (policy `0xB1…`, an open ticket), with
/// its ticket kept or closed.
fn put_backup_state(m: &mut MemPolicyStore, ticket_open: bool) {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/backup-state-bodies/v1/state-open.hex");
    let hex = std::fs::read_to_string(p).unwrap();
    let bytes: Vec<u8> = hex
        .trim()
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect();
    let mut state =
        nv_stx_metadata::records::publication::decode_body::<BackupState>(&bytes).unwrap();
    assert!(state.open.is_some(), "the fixture holds an open ticket");
    if !ticket_open {
        state.open = None;
    }
    let s = ns();
    let k = BackupStateKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode_in(&s)
    .unwrap();
    m.insert(k.clone(), owned(&s, &k, &state));
}

/// DENY (XO keys condition, e-2 review L4): an open backup ticket and no `0x0B` row yet (the A-commit has not
/// written it) → no clearance, `BackupCoverageUnknown`.
#[test]
fn an_open_backup_ticket_without_a_dependency_row_refuses() {
    let mut m = store();
    put_backup_state(&mut m, true);
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::BackupCoverageUnknown)
    );
}

/// ALLOW: the policy's BackupState with no open ticket and no `0x0B` row → the clearance is issued.
#[test]
fn no_open_backup_ticket_and_no_dependency_row_issues_the_clearance() {
    let mut m = store();
    put_backup_state(&mut m, false);
    assert!(clear(&m, &key_ref(3)).0.is_ok());
}

/// A ProtectedTimestampLease row (deployment-GC `0x05`) of `scope`, `kind`, `state`, protecting `protected_ts`, built by
/// CP-019's own `namespace_lease` (the row `register_namespace` writes) and then moved to `state`.
fn put_lease(
    m: &mut MemPolicyStore,
    id: u8,
    scope: &NamespaceScope,
    kind: LeaseKind,
    state: LeaseState,
    protected_ts: u64,
) {
    let mut row = crate::gc_safepoint::namespace_lease(
        [id; 16],
        scope.tenant.as_bytes(),
        scope.namespace.as_bytes(),
        kind,
        protected_ts,
        0,
        60_000,
        InstanceRef {
            instance_id: vec![0x1E; 16],
            generation: 1,
        },
    )
    .unwrap();
    row.state = state as i32;
    let k = dg::lease_key(&[id; 16]).unwrap();
    let v = dg::encode_record(&k, &row, 1).unwrap();
    m.insert(k, v);
}

/// The issuing snapshot's read timestamp over `m` (the `S` of the lease rule).
fn snapshot_ts(m: &MemPolicyStore) -> u64 {
    run(m.snapshot()).unwrap().read_ts().unwrap()
}

/// DENY (XO ruling on nv-stx5's T-gap, 17 Nov 2026): a backup ticket's read point T is taken with its namespace
/// BackupReader lease BEFORE the ticket row commits, so an Active (or Expired, not yet Fenced) lease of this namespace
/// with `protected_ts <= S` and no BackupState row refuses `BackupCoverageUnknown`.
#[test]
fn a_held_backup_reader_lease_without_a_ticket_row_refuses() {
    for state in [LeaseState::Active, LeaseState::Expired] {
        let mut m = store();
        let s = snapshot_ts(&m);
        put_lease(
            &mut m,
            0x31,
            &ns(),
            LeaseKind::BackupReader,
            state,
            s.saturating_sub(5).max(1),
        );
        assert_eq!(
            clear(&m, &key_ref(3)).0,
            Err(ClearanceRefusal::BackupCoverageUnknown),
            "{state:?}"
        );
    }
}

/// ALLOW: no lease, no ticket, no `0x0B` row → issued; and leases that cannot hold a backup read point for this
/// namespace at or before S (Released, another namespace's, another kind) do not refuse.
#[test]
fn no_held_backup_reader_lease_issues_the_clearance() {
    let m = store();
    assert!(clear(&m, &key_ref(3)).0.is_ok(), "no lease");
    let other = NamespaceScope {
        tenant: ns().tenant,
        namespace: NamespaceId::from_bytes([0xA2; 16]).unwrap(),
    };
    let mut m = store();
    let s = snapshot_ts(&m);
    let t = s.saturating_sub(5).max(1);
    put_lease(
        &mut m,
        0x31,
        &ns(),
        LeaseKind::BackupReader,
        LeaseState::Released,
        t,
    );
    put_lease(
        &mut m,
        0x32,
        &other,
        LeaseKind::BackupReader,
        LeaseState::Active,
        t,
    );
    put_lease(
        &mut m,
        0x33,
        &ns(),
        LeaseKind::IndexBuild,
        LeaseState::Active,
        t,
    );
    assert!(
        clear(&m, &key_ref(3)).0.is_ok(),
        "released / foreign / other kind"
    );
}

/// DENY: a namespace without a coverage row cannot trust an empty `0x0B` range.
#[test]
fn no_coverage_row_refuses_with_backup_coverage_unknown() {
    let mut m = store();
    m.remove(
        &BackupCoverageKey {
            namespace: ns().namespace,
        }
        .encode_in(&ns())
        .unwrap(),
    );
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::BackupCoverageUnknown)
    );
}

/// DENY: a live RecordDirectory entry under the key; ALLOW: the same entry `Retired`, or under another version.
#[test]
fn a_live_record_directory_entry_refuses_with_retained_records() {
    let mut m = store();
    put_record(&mut m, &key_ref(3), RecordState::Protected);
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::RetainedRecords)
    );
    assert!(clear(&m, &key_ref(4)).0.is_ok(), "another key version");
    put_record(&mut m, &key_ref(3), RecordState::Retired);
    assert!(clear(&m, &key_ref(3)).0.is_ok(), "a retired entry");
}

/// DENY: a SupersedingEnvelope wrapped under the key; ALLOW: one under another version does not refuse.
#[test]
fn a_superseding_envelope_refuses_with_retained_records() {
    let mut m = store();
    put_envelope(&mut m, 3);
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::RetainedRecords)
    );
    assert!(clear(&m, &key_ref(2)).0.is_ok(), "another key version");
}

/// ALLOW: another key version's `0x0B` row never refuses this version.
#[test]
fn another_versions_dependency_row_does_not_refuse() {
    let mut m = store();
    put_dependency(&mut m, 4);
    assert!(clear(&m, &key_ref(3)).0.is_ok());
    assert_eq!(
        clear(&m, &key_ref(4)).0,
        Err(ClearanceRefusal::BackupDependency)
    );
}

/// DENY (fail-closed): an `uncertain` namespace, a missing fence, a snapshot without a timestamp and a zero key
/// version each refuse `Uncertain`.
#[test]
fn doubt_refuses_with_uncertain() {
    use nv_stx_metadata::records::namespace_fence::ProtectionState as Ns;
    let s = ns();
    let fk = NamespaceFenceKey.encode_in(&s).unwrap();
    let mut m = store();
    let uncertain = NamespaceFence {
        protection_state: Ns::Uncertain as i32,
        uncertain_since_ms: 1,
        uncertain_restore_id: vec![0x5E; 16],
        ..NamespaceFence::active(1)
    };
    m.insert(fk.clone(), owned(&s, &fk, &uncertain));
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::Uncertain),
        "uncertain"
    );
    m.remove(&fk);
    assert_eq!(
        clear(&m, &key_ref(3)).0,
        Err(ClearanceRefusal::Uncertain),
        "no fence"
    );
    let mut m = store();
    assert_eq!(
        clear(&m, &key_ref(0)).0,
        Err(ClearanceRefusal::Uncertain),
        "version 0"
    );
    m.set_no_tso(true);
    let mut snap = run(m.snapshot()).unwrap();
    let got = run(key_retention_clearance(
        &mut snap,
        &s,
        &key_ref(3),
        issuer(),
        deadline(),
    ));
    assert_eq!(got, Err(ClearanceRefusal::Uncertain), "no read timestamp");
}
