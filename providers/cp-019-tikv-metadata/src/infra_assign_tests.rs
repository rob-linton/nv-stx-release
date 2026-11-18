//! S4.21 5a: the assignment writers' compare-and-set over an in-memory [`AssignmentStore`] (one map under one lock, so
//! a `read_write` is one transaction). The oracle is the stored bytes, decoded by the record codecs.
//!
//! - ALLOW: a ServiceAssignment row is created at revision 1 (`None`), rewritten at 2 over 1; a TelemetryAssignment
//!   record likewise by generation.
//! - DENY, each `MD_CONFLICT` with the stored bytes unchanged: a create over an existing row, a stale or future expected
//!   revision, a rewrite of an absent row. A stored row that does not decode is `MD_VALUE_MALFORMED` and is not
//!   overwritten; a producer list the body rules refuse writes nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::sync::Mutex;

use nv_stx_types::id::{NamespaceId, NodeId, ProducerId, ShardId, TenantId};
use nv_stx_types::{DeploymentRole, NamespaceScope};

use super::*;

/// key -> stored value; every `read_write` holds the lock from its read to its write.
#[derive(Default)]
pub(crate) struct MemAssignments {
    pub(crate) rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    pub(crate) fail_scans: core::sync::atomic::AtomicBool,
}

impl AssignmentStore for MemAssignments {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        let mut rows = self.rows.lock().unwrap();
        let (write, answer) = decide(rows.get(&key).map(Vec::as_slice))?;
        if let Some(v) = write {
            rows.insert(key, v);
        }
        Ok(answer)
    }

    async fn scan(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Result<ScanPairs, MdError> {
        if self.fail_scans.load(core::sync::atomic::Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        Ok(self
            .rows
            .lock()
            .unwrap()
            .range(start..end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

pub(crate) fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn row() -> ServiceAssignmentKey {
    ServiceAssignmentKey {
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        },
        role: DeploymentRole::Ingress,
        member: NodeId::from_bytes([0x4C; 16]).unwrap(),
    }
}

fn rack() -> TelemetryAssignmentKey {
    TelemetryAssignmentKey {
        site_rack: b"site-a/rack-1".to_vec(),
        shard: ShardId::from_bytes([0x5D; 16]).unwrap(),
    }
}

fn lb7(id: u8) -> Producer {
    Producer::new(
        &NodeId::from_bytes([0x4C; 16]).unwrap(),
        1,
        7,
        &ProducerId::from_bytes([id; 16]).unwrap(),
    )
}

fn stored(m: &MemAssignments) -> BTreeMap<Vec<u8>, Vec<u8>> {
    m.rows.lock().unwrap().clone()
}

#[test]
fn a_service_assignment_is_written_only_over_the_revision_its_writer_read() {
    let m = MemAssignments::default();
    // ALLOW: create at 1, then 2 over 1 (draining)
    assert_eq!(
        block(put_service_assignment(
            &m,
            &row(),
            AssignmentState::Active,
            None
        ))
        .unwrap(),
        1
    );
    assert_eq!(
        block(put_service_assignment(
            &m,
            &row(),
            AssignmentState::Draining,
            Some(1)
        ))
        .unwrap(),
        2
    );
    let key = row().encode().unwrap();
    let (id, body) = decode_service_assignment(&key, &stored(&m)[&key]).unwrap();
    assert_eq!(id, row());
    assert_eq!(
        (body.revision, body.state()),
        (2, Some(AssignmentState::Draining))
    );
    // DENY: a create over the row, a stale revision, a future one: MD_CONFLICT, the row unchanged
    let before = stored(&m);
    for expected in [None, Some(1), Some(3)] {
        let e = block(put_service_assignment(
            &m,
            &row(),
            AssignmentState::Active,
            expected,
        ))
        .expect_err("conflict");
        assert_eq!(e.code(), md::MD_CONFLICT, "{expected:?}");
        assert_eq!(stored(&m), before, "{expected:?}: nothing written");
    }
    // DENY: a rewrite of a row that does not exist
    let mut other = row();
    other.member = NodeId::from_bytes([0x4E; 16]).unwrap();
    let e = block(put_service_assignment(
        &m,
        &other,
        AssignmentState::Active,
        Some(1),
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
    assert_eq!(stored(&m), before);
    // DENY: a stored row that does not decode is refused, never overwritten blindly
    m.rows.lock().unwrap().insert(key.clone(), vec![0xFF; 8]);
    let e = block(put_service_assignment(
        &m,
        &row(),
        AssignmentState::Active,
        Some(2),
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    assert_eq!(stored(&m)[&key], vec![0xFF; 8]);
}

#[test]
fn a_telemetry_assignment_is_written_only_over_the_generation_its_writer_read() {
    let m = MemAssignments::default();
    // ALLOW: create at 1, then 2 over 1 with a changed producer
    assert_eq!(
        block(put_telemetry_assignment(&m, &rack(), vec![lb7(0x4D)], None)).unwrap(),
        1
    );
    assert_eq!(
        block(put_telemetry_assignment(
            &m,
            &rack(),
            vec![lb7(0x4F)],
            Some(1)
        ))
        .unwrap(),
        2
    );
    let key = rack().encode().unwrap();
    let (_, body) = decode_telemetry_assignment(&key, &stored(&m)[&key]).unwrap();
    assert_eq!(body.assignment_generation, 2);
    assert_eq!(body.producers, vec![lb7(0x4F)]);
    // DENY: a stale generation and a create over the record: MD_CONFLICT, nothing written
    let before = stored(&m);
    for expected in [None, Some(1)] {
        let e = block(put_telemetry_assignment(
            &m,
            &rack(),
            vec![lb7(0x4D)],
            expected,
        ))
        .unwrap_err();
        assert_eq!(e.code(), md::MD_CONFLICT);
        assert_eq!(stored(&m), before);
    }
    // DENY: a producer list the body rules refuse (one (node, kind, index) twice) writes nothing
    let e = block(put_telemetry_assignment(
        &m,
        &rack(),
        vec![lb7(0x4D), lb7(0x4E)],
        Some(2),
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    assert_eq!(stored(&m), before);
}

/// Review HIGH (5a): the product store (`TikvAuthority`) refuses, before any transaction or read, every key and scan
/// range outside the ServiceAssignment (0x0E) and TelemetryAssignment (0x11) families.
/// - ALLOW: the two writers' keys and each family's full prefix scan (what `assign_cache` sends).
/// - DENY: a key of a neighbour infrastructure family (0x0F TimePolicy, 0x10, 0x06 RoleBinding), the empty key, a
///   bare family header of another family, and a scan that crosses families, runs past a family's upper bound, is
///   empty or reversed, or starts outside both families.
#[test]
fn product_store_reaches_only_the_assignment_families() {
    use nv_stx_metadata::key::{KeyBuf, strinc};
    use nv_stx_metadata::records::service_assignment::service_assignment_prefix;
    use nv_stx_metadata::records::telemetry_assignment::telemetry_assignment_prefix;
    let svc = service_assignment_prefix();
    let tel = telemetry_assignment_prefix();
    // ALLOW
    assert!(key_in_assignment_families(&row().encode().unwrap()));
    assert!(key_in_assignment_families(&rack().encode().unwrap()));
    assert!(range_in_assignment_families(&svc, &strinc(&svc).unwrap()));
    assert!(range_in_assignment_families(&tel, &strinc(&tel).unwrap()));
    // DENY: keys
    for family in [0x0F_u8, 0x10, 0x06] {
        let mut k = KeyBuf::infrastructure(family).as_bytes().to_vec();
        k.extend_from_slice(&[0x01; 16]);
        assert!(!key_in_assignment_families(&k), "family {family:#04x}");
    }
    assert!(!key_in_assignment_families(&[]));
    // DENY: ranges
    let past = {
        let mut u = strinc(&svc).unwrap();
        u.push(0);
        u
    };
    let other = KeyBuf::infrastructure(0x0F).as_bytes().to_vec();
    for (start, end) in [
        (svc.clone(), strinc(&tel).unwrap()),
        (svc.clone(), past),
        (svc.clone(), svc.clone()),
        (strinc(&svc).unwrap(), svc.clone()),
        (other.clone(), strinc(&other).unwrap()),
        (Vec::new(), vec![0xFF; 8]),
    ] {
        assert!(
            !range_in_assignment_families(&start, &end),
            "{start:02x?}..{end:02x?}"
        );
    }
}
