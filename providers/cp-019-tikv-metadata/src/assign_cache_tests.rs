//! S4.21 5a: [`RecordAcceptance`] over records the step-2 writers put into an in-memory [`AssignmentStore`]
//! (`infra_assign::tests::MemAssignments`). The oracle is what the writers stored, read back through the cache.
//!
//! - ALLOW: after one refresh, an ACTIVE ingress row assigns its namespace to its member with the key's tenant, and the
//!   TelemetryAssignment record maps (node, LbRelay, 7) to its ProducerId; `is_assigned` agrees.
//! - DENY, each `None` / `false`: never loaded; another member, another namespace, a DRAINING row, a row of another
//!   role; another index or kind; a refresh whose scan fails (the earlier snapshot is dropped, not kept); a snapshot past
//!   its age bound; a record that does not decode and a producer recorded in two records (each refuses the load).
//! - (S4.21 5b-2, pilot review HIGH) a TelemetryAssignment half that fails keeps the ServiceAssignment half for
//!   `is_ingress_member` only (every method-7 fact still answers nothing), within the same age bound.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::sync::atomic::Ordering;

use nv_stx_metadata::records::service_assignment::ServiceAssignmentKey;
use nv_stx_metadata::records::telemetry_assignment::{Producer, TelemetryAssignmentKey};
use nv_stx_types::id::ShardId;

use super::*;
use crate::infra_assign::tests::{MemAssignments, block};
use crate::infra_assign::{put_service_assignment, put_telemetry_assignment};
use crate::lb_adapter::MeterAcceptance;

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn scope(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
    }
}

fn lb(b: u8) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(b),
        role: ServiceRole::Lb,
    }
}

fn row(ns: u8, role: DeploymentRole, member: u8) -> ServiceAssignmentKey {
    ServiceAssignmentKey {
        scope: scope(ns),
        role,
        member: node(member),
    }
}

fn rack(shard: u8) -> TelemetryAssignmentKey {
    TelemetryAssignmentKey {
        site_rack: b"site-a/rack-1".to_vec(),
        shard: ShardId::from_bytes([shard; 16]).unwrap(),
    }
}

fn producer(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

/// lb 0x4C ACTIVE on namespace 0x22; DRAINING on 0x23; a storage-role row on 0x24; producer 0x4D at (0x4C, 1, 7).
fn seeded() -> Arc<MemAssignments> {
    let m = Arc::new(MemAssignments::default());
    let put = |k, s| block(put_service_assignment(&*m, &k, s, None)).unwrap();
    put(
        row(0x22, DeploymentRole::Ingress, 0x4C),
        AssignmentState::Active,
    );
    put(
        row(0x23, DeploymentRole::Ingress, 0x4C),
        AssignmentState::Draining,
    );
    put(
        row(0x24, DeploymentRole::Storage, 0x4C),
        AssignmentState::Active,
    );
    block(put_telemetry_assignment(
        &*m,
        &rack(0x5D),
        vec![Producer::new(&node(0x4C), 1, 7, &producer(0x4D))],
        None,
    ))
    .unwrap();
    m
}

#[test]
fn allow_the_records_answer_after_one_refresh() {
    let c = RecordAcceptance::new(seeded());
    block(c.refresh()).unwrap();
    assert_eq!(
        c.assigned_scope(&lb(0x4C), &scope(0x22).namespace),
        Some(scope(0x22))
    );
    assert_eq!(c.producer_of(&node(0x4C), 1, 7), Some(producer(0x4D)));
    assert!(c.is_assigned(&lb(0x4C), &scope(0x22)));
}

#[test]
fn deny_what_the_records_do_not_say() {
    let never = RecordAcceptance::new(seeded());
    // DENY: never loaded
    assert_eq!(
        never.assigned_scope(&lb(0x4C), &scope(0x22).namespace),
        None
    );
    assert_eq!(never.producer_of(&node(0x4C), 1, 7), None);
    assert!(!never.is_assigned(&lb(0x4C), &scope(0x22)));
    let c = RecordAcceptance::new(seeded());
    block(c.refresh()).unwrap();
    // DENY: another member, another namespace, a DRAINING row, a storage-role row
    assert_eq!(c.assigned_scope(&lb(0x4E), &scope(0x22).namespace), None);
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x25).namespace), None);
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x23).namespace), None);
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x24).namespace), None);
    // DENY: is_assigned for another tenant's scope of the namespace, and for a peer that is not nv-stx-lb
    let mut foreign = scope(0x22);
    foreign.tenant = TenantId::from_bytes([0x12; 16]).unwrap();
    assert!(!c.is_assigned(&lb(0x4C), &foreign));
    let storage = ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Storage,
    };
    assert!(!c.is_assigned(&storage, &scope(0x22)));
    // DENY: another index, another kind, another node
    assert_eq!(c.producer_of(&node(0x4C), 1, 8), None);
    assert_eq!(c.producer_of(&node(0x4C), 2, 7), None);
    assert_eq!(c.producer_of(&node(0x4E), 1, 7), None);
}

#[test]
fn deny_a_failed_or_expired_load_answers_nothing() {
    let m = seeded();
    let c = RecordAcceptance::new(Arc::clone(&m));
    block(c.refresh()).unwrap();
    assert!(c.producer_of(&node(0x4C), 1, 7).is_some());
    // DENY: a refresh whose scan fails drops the earlier snapshot instead of keeping it
    m.fail_scans.store(true, Ordering::SeqCst);
    assert_eq!(
        block(c.refresh()).unwrap_err().code(),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(c.producer_of(&node(0x4C), 1, 7), None);
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x22).namespace), None);
    m.fail_scans.store(false, Ordering::SeqCst);
    block(c.refresh()).unwrap();
    assert!(c.producer_of(&node(0x4C), 1, 7).is_some());
    // DENY: a snapshot past its age bound
    let short = RecordAcceptance::new(m).with_max_age(Duration::from_millis(1));
    block(short.refresh()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(short.producer_of(&node(0x4C), 1, 7), None);
    assert_eq!(
        short.assigned_scope(&lb(0x4C), &scope(0x22).namespace),
        None
    );
    // the age bound is never lengthened past MAX_AGE
    assert_eq!(
        RecordAcceptance::new(seeded())
            .with_max_age(Duration::from_secs(3600))
            .max_age,
        MAX_AGE
    );
}

#[test]
fn deny_a_bad_record_or_a_producer_recorded_twice_refuses_the_load() {
    // a second shard's record names the same producer (node, kind, index): two records answer for one producer
    let m = seeded();
    block(put_telemetry_assignment(
        &*m,
        &rack(0x5E),
        vec![Producer::new(&node(0x4C), 1, 7, &producer(0x4F))],
        None,
    ))
    .unwrap();
    let c = RecordAcceptance::new(Arc::clone(&m));
    assert_eq!(
        block(c.refresh()).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(c.producer_of(&node(0x4C), 1, 7), None);
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x22).namespace), None);
    assert!(!c.is_assigned(&lb(0x4C), &scope(0x22)));
    // (pilot review HIGH) PRESERVE: the ServiceAssignment half alone still answers membership, so OwnMeterProducer can
    // reach the records and converge them; a node with no ACTIVE ingress row still answers false
    assert!(c.is_ingress_member(&node(0x4C)));
    assert!(!c.is_ingress_member(&node(0x4E)));
    // a TelemetryAssignment record that does not decode: the same split
    let m = seeded();
    m.rows
        .lock()
        .unwrap()
        .insert(rack(0x5E).encode().unwrap(), vec![0xFF; 4]);
    let c = RecordAcceptance::new(Arc::clone(&m));
    assert_eq!(
        block(c.refresh()).unwrap_err().code(),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(c.producer_of(&node(0x4C), 1, 7), None);
    assert!(c.is_ingress_member(&node(0x4C)));
    // a ServiceAssignment row that does not decode drops everything, membership included
    let m = seeded();
    let key = row(0x22, DeploymentRole::Ingress, 0x4C).encode().unwrap();
    m.rows.lock().unwrap().insert(key, vec![0xFF; 4]);
    let c = RecordAcceptance::new(m);
    assert!(block(c.refresh()).is_err());
    assert_eq!(c.assigned_scope(&lb(0x4C), &scope(0x22).namespace), None);
    assert!(!c.is_ingress_member(&node(0x4C)));
}

/// (Pilot review HIGH) The ServiceAssignment half kept after a TelemetryAssignment failure still obeys the age bound,
/// and a refresh whose ServiceAssignment scan fails (the scan error drops everything) answers no membership.
#[test]
fn deny_a_kept_service_assignment_half_past_its_age_or_after_a_failed_scan() {
    let m = seeded();
    block(put_telemetry_assignment(
        &*m,
        &rack(0x5E),
        vec![Producer::new(&node(0x4C), 1, 7, &producer(0x4F))],
        None,
    ))
    .unwrap();
    let short = RecordAcceptance::new(Arc::clone(&m)).with_max_age(Duration::from_millis(1));
    assert!(block(short.refresh()).is_err());
    std::thread::sleep(Duration::from_millis(20));
    assert!(!short.is_ingress_member(&node(0x4C)));
    let c = RecordAcceptance::new(Arc::clone(&m));
    assert!(block(c.refresh()).is_err());
    assert!(c.is_ingress_member(&node(0x4C)));
    m.fail_scans.store(true, Ordering::SeqCst);
    assert!(block(c.refresh()).is_err());
    assert!(!c.is_ingress_member(&node(0x4C)));
}
