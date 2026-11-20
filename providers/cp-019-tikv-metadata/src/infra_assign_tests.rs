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

    async fn delete_if<F>(&self, key: Vec<u8>, decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        let mut rows = self.rows.lock().unwrap();
        if decide(rows.get(&key).map(Vec::as_slice))? {
            rows.remove(&key);
        }
        Ok(())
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

/// `row()`'s member and namespace, as one catalog `assignments[]` row.
fn catalog_row(member: u8, namespace: u8) -> (NodeId, NamespaceScope) {
    (
        NodeId::from_bytes([member; 16]).unwrap(),
        NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        },
    )
}

/// The decoded (revision, state) of the ingress row of `(member, namespace)`, `None` when absent.
fn ingress(m: &MemAssignments, member: u8, namespace: u8) -> Option<(u64, AssignmentState)> {
    let (node, scope) = catalog_row(member, namespace);
    let key = ServiceAssignmentKey {
        scope,
        role: DeploymentRole::Ingress,
        member: node,
    }
    .encode()
    .unwrap();
    let v = stored(m).get(&key).cloned()?;
    let (_, body) = decode_service_assignment(&key, &v).unwrap();
    Some((body.revision, body.state().unwrap()))
}

/// S4.21 5b-1: the catalog's rows become ACTIVE ingress rows, and nothing else is written.
/// - ALLOW: an absent row is created ACTIVE at revision 1; a DRAINING row is written ACTIVE over its revision; one member
///   in two namespaces gets both rows; a repeated input row is one row.
/// - PRESERVE: an ACTIVE row is left as stored (bytes equal, a second run writes nothing); a row not in the input (another
///   member's DRAINING row, and another role's row of an input member) is untouched.
/// - DENY: more rows than the reader's bound is `MD_BOUND_EXCEEDED`, nothing written.
#[test]
fn s421_ensure_writes_the_catalog_rows_active_and_nothing_else() {
    let m = MemAssignments::default();
    // a DRAINING row of an input member (0x4C in 0x22), and two rows not in the input
    let draining = ServiceAssignmentKey {
        scope: catalog_row(0x4C, 0x22).1,
        role: DeploymentRole::Ingress,
        member: catalog_row(0x4C, 0x22).0,
    };
    block(put_service_assignment(
        &m,
        &draining,
        AssignmentState::Active,
        None,
    ))
    .unwrap();
    block(put_service_assignment(
        &m,
        &draining,
        AssignmentState::Draining,
        Some(1),
    ))
    .unwrap();
    let outsider = ServiceAssignmentKey {
        scope: catalog_row(0x4E, 0x22).1,
        role: DeploymentRole::Ingress,
        member: catalog_row(0x4E, 0x22).0,
    };
    block(put_service_assignment(
        &m,
        &outsider,
        AssignmentState::Active,
        None,
    ))
    .unwrap();
    block(put_service_assignment(
        &m,
        &outsider,
        AssignmentState::Draining,
        Some(1),
    ))
    .unwrap();
    let other_role = ServiceAssignmentKey {
        role: DeploymentRole::Storage,
        ..draining
    };
    block(put_service_assignment(
        &m,
        &other_role,
        AssignmentState::Draining,
        None,
    ))
    .unwrap();
    let untouched = |m: &MemAssignments| {
        let s = stored(m);
        (
            s[&outsider.encode().unwrap()].clone(),
            s[&other_role.encode().unwrap()].clone(),
        )
    };
    let before = untouched(&m);
    // ALLOW: 0x4C in 0x22 (DRAINING → ACTIVE at 3), 0x4C in 0x23 (absent → ACTIVE at 1), 0x4D in 0x22 twice (one row)
    let rows = [
        catalog_row(0x4C, 0x22),
        catalog_row(0x4C, 0x23),
        catalog_row(0x4D, 0x22),
        catalog_row(0x4D, 0x22),
    ];
    assert_eq!(
        block(ensure_ingress_assignments(&m, &rows)).unwrap(),
        EnsureSummary {
            written: 3,
            unchanged: 0
        }
    );
    assert_eq!(ingress(&m, 0x4C, 0x22), Some((3, AssignmentState::Active)));
    assert_eq!(ingress(&m, 0x4C, 0x23), Some((1, AssignmentState::Active)));
    assert_eq!(ingress(&m, 0x4D, 0x22), Some((1, AssignmentState::Active)));
    assert_eq!(
        stored(&m).len(),
        5,
        "three input rows and the two outsiders"
    );
    assert_eq!(untouched(&m), before, "rows not in the input are untouched");
    // PRESERVE: a second run finds every row ACTIVE and writes nothing (stored bytes equal)
    let after = stored(&m);
    assert_eq!(
        block(ensure_ingress_assignments(&m, &rows)).unwrap(),
        EnsureSummary {
            written: 0,
            unchanged: 3
        }
    );
    assert_eq!(stored(&m), after);
    // DENY: past the reader's bound, refused before any write
    let n = usize::try_from(crate::assign_cache::MAX_SERVICE_ROWS).unwrap() + 1;
    let many: Vec<_> = (0..n).map(|_| catalog_row(0x50, 0x22)).collect();
    let e = block(ensure_ingress_assignments(&m, &many)).unwrap_err();
    assert_eq!(e.code(), md::MD_BOUND_EXCEEDED);
    assert_eq!(stored(&m), after, "nothing written");
    // DENY: a stored row that does not decode is refused, never overwritten
    let key = row().encode().unwrap();
    m.rows.lock().unwrap().insert(key.clone(), vec![0xFF; 8]);
    let e = block(ensure_ingress_assignments(&m, &[catalog_row(0x4C, 0x22)])).unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    assert_eq!(stored(&m)[&key], vec![0xFF; 8]);
}

/// A store where another writer writes the row `race` in `state` at the next revision between this writer's read and
/// its write, on the first `times` reads of that key.
struct Racing {
    inner: MemAssignments,
    race: Vec<u8>,
    state: AssignmentState,
    times: core::sync::atomic::AtomicU32,
}

impl AssignmentStore for Racing {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        let racing = key == self.race;
        let mut rows = self.inner.rows.lock().unwrap();
        let (write, answer) = decide(rows.get(&key).map(Vec::as_slice))?;
        match write {
            Some(v) => {
                rows.insert(key, v);
            }
            // a read that wrote nothing: the other writer writes the row now, if it still races
            None if racing
                && self
                    .times
                    .fetch_update(
                        core::sync::atomic::Ordering::SeqCst,
                        core::sync::atomic::Ordering::SeqCst,
                        |t| t.checked_sub(1),
                    )
                    .is_ok() =>
            {
                let revision = rows.get(&key).map_or(1, |v| {
                    decode_service_assignment(&key, v).unwrap().1.revision + 1
                });
                let body = ServiceAssignment {
                    revision,
                    state: self.state.code(),
                };
                rows.insert(key.clone(), encode_service_assignment(&key, &body).unwrap());
            }
            None => {}
        }
        Ok(answer)
    }

    async fn scan(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Result<ScanPairs, MdError> {
        self.inner.scan(start, end, limit).await
    }

    async fn delete_if<F>(&self, key: Vec<u8>, decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        self.inner.delete_if(key, decide).await
    }
}

/// S4.21 5b-1: two storage nodes ensuring one row at once converge. The other writer creates the ACTIVE row between
/// this run's read and write: the write is `MD_CONFLICT`, the re-read finds it ACTIVE and leaves it (unchanged 1, the
/// racer's bytes). A row that keeps racing past [`ENSURE_TRIES`] is returned as `MD_CONFLICT`.
#[test]
fn s421_ensure_rereads_after_a_racing_writer() {
    let key = row().encode().unwrap();
    let rows = [(row().member, row().scope)];
    let racing = |state, times| Racing {
        inner: MemAssignments::default(),
        race: key.clone(),
        state,
        times: core::sync::atomic::AtomicU32::new(times),
    };
    // the racer creates the row ACTIVE once: this run's create conflicts, the re-read leaves the racer's row
    let r = racing(AssignmentState::Active, 1);
    assert_eq!(
        block(ensure_ingress_assignments(&r, &rows)).unwrap(),
        EnsureSummary {
            written: 0,
            unchanged: 1
        }
    );
    let (_, body) = decode_service_assignment(&key, &stored(&r.inner)[&key]).unwrap();
    assert_eq!(
        (body.revision, body.state()),
        (1, Some(AssignmentState::Active))
    );
    // the racer writes DRAINING once: the re-read writes ACTIVE over the racer's revision
    let r = racing(AssignmentState::Draining, 1);
    assert_eq!(
        block(ensure_ingress_assignments(&r, &rows)).unwrap(),
        EnsureSummary {
            written: 1,
            unchanged: 0
        }
    );
    let (_, body) = decode_service_assignment(&key, &stored(&r.inner)[&key]).unwrap();
    assert_eq!(
        (body.revision, body.state()),
        (2, Some(AssignmentState::Active))
    );
    // DENY: the racer wins every one of the ENSURE_TRIES tries: MD_CONFLICT, the racer's row as it left it
    let r = racing(AssignmentState::Draining, ENSURE_TRIES);
    let e = block(ensure_ingress_assignments(&r, &rows)).unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
    let (_, body) = decode_service_assignment(&key, &stored(&r.inner)[&key]).unwrap();
    assert_eq!(
        (body.revision, body.state()),
        (u64::from(ENSURE_TRIES), Some(AssignmentState::Draining))
    );
}
