//! S4.21 task 5, slice 5a: the product META host's `AppendMeterCheckpoint` over the real assignment records. The
//! records are written through CP-019's writers (`infra_assign::put_service_assignment`, `put_telemetry_assignment`)
//! into the in-memory `MetadataAuthority` whose transactions run the real `ScopeGate` (`exec::audit_sealer::run_tests::
//! Mem`); CP-019's [`RecordAcceptance`] loads them from that same store (one synchronous refresh); and the pinned
//! method-7 golden `append-meter-checkpoint-lb-capture` (what a real lb seals, byte-compared by nv-stx-lb's pipeline
//! test) is replayed through the product wiring: [`adapter`] over no stand-ins, [`meter_ports`] with storage's
//! `StorageMeterLog`. No `test-doubles` type is on the acceptance path (the `MemPolicyStore` is the adapter's read
//! store, which method 7 never reads).
//!
//! - ALLOW: the golden (namespace 0x22 of tenant 0x11, lb node 0x4C, producer 0x4D, LbRelay, index 7) commits one
//!   partition-0 `metering.evidence` row carrying the golden's part byte for byte, answered `Committed` at order 1; the
//!   resend is `Duplicate` at order 1 and writes nothing.
//! - DENY, each `BIL_EVIDENCE_REJECTED` with no transaction begun and no row: (a) no ServiceAssignment row (and a
//!   DRAINING one); (b) the TelemetryAssignment record maps index 7 to another producer; (c) a cache never loaded, and
//!   one past its age bound.

use std::sync::Arc;
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::infra_assign::{put_service_assignment, put_telemetry_assignment};
use nv_stx_cp_019_tikv_metadata::lb_adapter::ScanPairs;
use nv_stx_metadata::authority::{MdError, Record};
use nv_stx_metadata::lb_adapter::AppendMeterCheckpointResult;
use nv_stx_metadata::lb_adapter::wire;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::service_assignment::{AssignmentState, ServiceAssignmentKey};
use nv_stx_metadata::records::telemetry_assignment::{Producer, TelemetryAssignmentKey};
use nv_stx_types::DeploymentRole;
use nv_stx_types::id::{ProducerId, ShardId};

use super::*;
use crate::acceptor::MetaServe;
use crate::exec::audit_sealer::run_tests::Mem as MdMem;

const GOLDEN: &str = include_str!("../../../../schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex");

/// The bytes of the golden case `name`: the hex lines after its `# name:` header, up to the blank line.
fn golden(name: &str) -> Vec<u8> {
    let header = format!("# name: {name}");
    let mut lines = GOLDEN.lines().skip_while(|l| *l != header);
    assert_eq!(lines.next(), Some(header.as_str()), "golden case {name}");
    let hex: String = lines
        .skip_while(|l| l.starts_with('#'))
        .take_while(|l| !l.is_empty())
        .collect();
    assert!(
        !hex.is_empty() && hex.len().is_multiple_of(2),
        "golden case {name}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// The in-memory authority's half of CP-019's `AssignmentStore` port: the infrastructure rows live in the same row map
/// as the namespace records (key → (revision, stored value)), and one lock spans a `read_write`.
impl nv_stx_cp_019_tikv_metadata::infra_assign::AssignmentStore for MdMem {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        let mut rows = self.rows.lock().unwrap();
        let (write, answer) = decide(rows.get(&key).map(|(_, v)| v.as_slice()))?;
        if let Some(v) = write {
            let revision = rows.get(&key).map_or(1, |(r, _)| r + 1);
            rows.insert(key, (revision, v));
        }
        Ok(answer)
    }

    async fn scan(&self, start: Vec<u8>, end: Vec<u8>, limit: u32) -> Result<ScanPairs, MdError> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .range(start..end)
            .take(usize::try_from(limit).unwrap())
            .map(|(k, (_, v))| (k.clone(), v.clone()))
            .collect())
    }

    async fn delete_if<F>(&self, key: Vec<u8>, decide: F) -> Result<(), MdError>
    where
        F: FnOnce(Option<&[u8]>) -> Result<bool, MdError> + Send,
    {
        let mut rows = self.rows.lock().unwrap();
        if decide(rows.get(&key).map(|(_, v)| v.as_slice()))? {
            rows.remove(&key);
        }
        Ok(())
    }
}

/// The meter log's store: namespace A's NsPolicy stripe 0 at generation 4, as CP-019 stores it.
fn md_store() -> Arc<MdMem> {
    let md = Arc::new(MdMem::default());
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&scope())
    .unwrap();
    let mut body = Vec::new();
    PolicyStripe {
        policy_generation: 4,
    }
    .encode_body(&mut body)
    .unwrap();
    md.rows.lock().unwrap().insert(key, (1, body));
    md
}

fn lb_node() -> NodeId {
    NodeId::from_bytes(LB_NODE).unwrap()
}

/// The lb's ServiceAssignment row for namespace A (role `ingress`).
fn assignment() -> ServiceAssignmentKey {
    ServiceAssignmentKey {
        scope: scope(),
        role: DeploymentRole::Ingress,
        member: lb_node(),
    }
}

fn rack() -> TelemetryAssignmentKey {
    TelemetryAssignmentKey {
        site_rack: b"site-a/rack-1".to_vec(),
        shard: ShardId::from_bytes([0x5D; 16]).unwrap(),
    }
}

/// Writes the records through CP-019's writers: the ServiceAssignment row in `state` (none for `None`) and the
/// TelemetryAssignment record mapping (lb node, LbRelay, 7) to `producer`.
fn seed_assignments(md: &MdMem, state: Option<AssignmentState>, producer: u8) {
    if let Some(s) = state {
        assert_eq!(
            block(put_service_assignment(md, &assignment(), s, None)).unwrap(),
            1
        );
    }
    let p = Producer::new(
        &lb_node(),
        1,
        7,
        &ProducerId::from_bytes([producer; 16]).unwrap(),
    );
    assert_eq!(
        block(put_telemetry_assignment(md, &rack(), vec![p], None)).unwrap(),
        1
    );
}

/// The product adapter over no stand-ins, with the product meter ports over `md` and `accept`.
fn product(
    md: &Arc<MdMem>,
    accept: Arc<RecordAcceptance<MdMem>>,
) -> ProductAdapter<MemPolicyStore> {
    adapter(
        ProductStandIns::None,
        store_of_a(),
        ClusterId::from_bytes(CLUSTER).unwrap(),
        Arc::new(delivered()),
        SyncedUpper::new(synced),
    )
    .with_meter(meter_ports(Arc::clone(md), accept))
}

fn metering_rows(md: &MdMem) -> Vec<OutboxEvent> {
    md.rows_of::<OutboxEvent>()
        .into_iter()
        .filter(|e| e.r#type == event_type(EventClass::MeteringEvidence))
        .collect()
}

fn append(
    a: &ProductAdapter<MemPolicyStore>,
    body: &[u8],
) -> Result<Vec<u8>, nv_stx_errors::NvStxError> {
    block(a.append_meter_checkpoint(&lb(), body))
}

#[test]
fn s421_allow_the_records_accept_the_pinned_golden_through_the_product_wiring() {
    let md = md_store();
    seed_assignments(&md, Some(AssignmentState::Active), 0x4D);
    let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
    block(accept.refresh()).unwrap();
    let a = product(&md, accept);
    // the product host offers META bit 14 because its adapter has meter ports
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let a = {
        let host = MetaHost::from_adapter(a, rt.handle().clone());
        assert!(
            MetaServe::serves_meter(&host),
            "the product host serves method 7"
        );
        host.adapter
    };
    let _ = md.counts();
    let body = golden("append-meter-checkpoint-lb-capture");
    let answer = append(&a, &body).unwrap();
    assert_eq!(
        wire::decode_append_meter_checkpoint_answer(&answer).unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    let rows = metering_rows(&md);
    assert_eq!(rows.len(), 1, "one part, one row");
    assert_eq!((rows[0].partition, rows[0].commit_order), (0, 1));
    assert_eq!(rows[0].policy_generation, 4);
    // the oracle is the golden itself: its one part, byte for byte
    let sent = wire::decode_append_meter_checkpoint(&body).unwrap();
    assert_eq!(rows[0].data, sent.parts[0]);
    assert_eq!(
        sent.producer_id,
        ProducerId::from_bytes([0x4D; 16]).unwrap()
    );
    assert_eq!((sent.producer_kind, sent.producer_index), (1, 7));
    // the resend is a duplicate of the first order, and writes nothing
    let answer = append(&a, &body).unwrap();
    assert_eq!(
        wire::decode_append_meter_checkpoint_answer(&answer).unwrap(),
        AppendMeterCheckpointResult::Duplicate { commit_order: 1 }
    );
    assert_eq!(metering_rows(&md).len(), 1);
}

/// One refused replay: `BIL_EVIDENCE_REJECTED`, no transaction begun (the acceptance refuses before the log), no row.
fn assert_rejected(md: &Arc<MdMem>, accept: Arc<RecordAcceptance<MdMem>>, what: &str) {
    let a = product(md, accept);
    let _ = md.counts();
    let r = append(&a, &golden("append-meter-checkpoint-lb-capture"));
    assert_eq!(
        r.expect_err(what).code(),
        nv_stx_errors::bil::BIL_EVIDENCE_REJECTED,
        "{what}"
    );
    assert_eq!(md.counts(), (0, 0, 0), "{what}: no transaction began");
    assert!(metering_rows(md).is_empty(), "{what}: nothing written");
}

#[test]
fn s421_deny_no_assignment_another_producer_or_no_current_snapshot() {
    // (a) no ServiceAssignment row for the lb's namespace, and a DRAINING one
    for (what, state) in [
        ("no ServiceAssignment row", None),
        ("a DRAINING row", Some(AssignmentState::Draining)),
    ] {
        let md = md_store();
        seed_assignments(&md, state, 0x4D);
        let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
        block(accept.refresh()).unwrap();
        assert_rejected(&md, accept, what);
    }
    // (b) the TelemetryAssignment record maps (lb node, LbRelay, 7) to another producer than the golden's 0x4D
    let md = md_store();
    seed_assignments(&md, Some(AssignmentState::Active), 0x4F);
    let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
    block(accept.refresh()).unwrap();
    assert_rejected(&md, accept, "index 7 is another producer");
    // (c) the records are right, but the cache was never loaded, or its one load is past the age bound
    let md = md_store();
    seed_assignments(&md, Some(AssignmentState::Active), 0x4D);
    assert_rejected(
        &md,
        Arc::new(RecordAcceptance::new(Arc::clone(&md))),
        "never loaded",
    );
    let expired = RecordAcceptance::new(Arc::clone(&md)).with_max_age(Duration::from_millis(1));
    block(expired.refresh()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert_rejected(&md, Arc::new(expired), "past the age bound");
    // PRESERVE: the same store and records, loaded now, accept (the denials above were the cache's, not the store's)
    let fresh = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
    block(fresh.refresh()).unwrap();
    let a = product(&md, fresh);
    assert!(append(&a, &golden("append-meter-checkpoint-lb-capture")).is_ok());
    assert_eq!(metering_rows(&md).len(), 1);
}

/// S4.21 5b-1: no operator step. The start's own stand-ins (a root-signed catalog whose `assignments[]` names the lb on
/// node 0x4C for namespace A, loaded by `catalog_source::stand_ins` as the product start does) are what the product
/// host writes: [`catalog_assignments`] then [`ensure_until_written`] (what [`build`]'s spawned task runs) over the
/// store, with only the TelemetryAssignment record seeded by hand. The oracle is CP-019's reader and the pinned golden.
/// - DENY (before): no ServiceAssignment row yet, the lb is not assigned and its append is refused.
/// - ALLOW (after): the catalog's row is ACTIVE ingress at revision 1; `RecordAcceptance` answers the lb as assigned to
///   namespace A (and to no other tenant's scope); the golden commits.
/// - PRESERVE: without a catalog there is nothing to write; a second run writes nothing.
#[test]
fn s421_5b1_the_product_host_writes_the_catalog_assignments() {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::ServiceAssignments;
    let w = World::new("assignw");
    let store = w.store("assignw", true, &w.meta_ca);
    let cfg = w.config("assignw", Some(w.root.sign_catalog(1, &doc()).unwrap()));
    let s = source(&cfg, &store, NOW_MS).unwrap();
    let rows = catalog_assignments(&s.stand_ins).expect("a catalog");
    assert_eq!(rows, vec![(lb_node(), scope())]);
    assert!(catalog_assignments(&ProductStandIns::None).is_none());
    let md = md_store();
    seed_assignments(&md, None, 0x4D);
    // DENY (before): no row, not assigned, the append refused
    let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
    block(accept.refresh()).unwrap();
    assert!(!accept.is_assigned(&lb(), &scope()));
    assert_rejected(
        &md,
        Arc::clone(&accept),
        "before the catalog rows are written",
    );
    // ALLOW: the host's run writes the catalog's row
    assert_eq!(
        block(ensure_until_written(&*md, &rows)),
        EnsureSummary {
            written: 1,
            unchanged: 0
        }
    );
    let key = assignment().encode().unwrap();
    let stored = md.rows.lock().unwrap()[&key].1.clone();
    let (id, body) =
        nv_stx_metadata::records::service_assignment::decode_service_assignment(&key, &stored)
            .unwrap();
    assert_eq!(id, assignment());
    assert_eq!(
        (body.revision, body.state()),
        (1, Some(AssignmentState::Active))
    );
    block(accept.refresh()).unwrap();
    assert!(accept.is_assigned(&lb(), &scope()));
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
        ..scope()
    };
    assert!(!accept.is_assigned(&lb(), &other_tenant));
    let a = product(&md, accept);
    assert_eq!(
        wire::decode_append_meter_checkpoint_answer(
            &append(&a, &golden("append-meter-checkpoint-lb-capture")).unwrap()
        )
        .unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    // PRESERVE: a second run finds the row ACTIVE and writes nothing
    assert_eq!(
        block(ensure_until_written(&*md, &rows)),
        EnsureSummary {
            written: 0,
            unchanged: 1
        }
    );
    assert_eq!(md.rows.lock().unwrap()[&key].1, stored);
    let _ = fs::remove_dir_all(&w.dir);
}

/// S4.21 5b-2: the product meter ports serve C2 `OwnMeterProducer` (method 15) with the storage kernel's minting
/// ([`StorageProducerIssuer`], the OS CSPRNG) and CP-019's record half over the same store. The oracle is CP-019's
/// reader: after one refresh, `RecordAcceptance::producer_of(lb node, LbRelay, 0)` is exactly the answered id, so the
/// lb's appends under it pass the acceptance rule.
/// - ALLOW: the ACTIVE lb asks: a non-zero `tp_` id at index 0, generation 1, recorded in the one cluster record;
///   asking again answers the same.
/// - DENY: before its ServiceAssignment row exists (and with only a DRAINING row) the lb is refused with the uniform
///   `BIL_EVIDENCE_REJECTED` and no TelemetryAssignment record is written.
#[test]
fn s421_5b2_the_product_ports_mint_and_record_the_lbs_own_producer() {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::MeterAcceptance;
    use nv_stx_metadata::records::telemetry_assignment::telemetry_assignment_prefix;
    let req = wire::encode_own_meter_producer();
    let telemetry = |md: &MdMem| {
        md.rows
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(&telemetry_assignment_prefix()))
            .count()
    };
    // DENY: no row, then a DRAINING row
    let md = md_store();
    for state in [None, Some(AssignmentState::Draining)] {
        if let Some(s) = state {
            block(put_service_assignment(&*md, &assignment(), s, None)).unwrap();
        }
        let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
        block(accept.refresh()).unwrap();
        let a = product(&md, accept);
        let e = block(a.own_meter_producer(&lb(), &req)).unwrap_err();
        assert_eq!(
            e.code(),
            nv_stx_errors::bil::BIL_EVIDENCE_REJECTED,
            "{state:?}"
        );
        assert_eq!(telemetry(&md), 0, "{state:?}: nothing recorded");
    }
    // ALLOW: the ACTIVE lb
    let md = md_store();
    block(put_service_assignment(
        &*md,
        &assignment(),
        AssignmentState::Active,
        None,
    ))
    .unwrap();
    let accept = Arc::new(RecordAcceptance::new(Arc::clone(&md)));
    block(accept.refresh()).unwrap();
    let a = product(&md, Arc::clone(&accept));
    let first =
        wire::decode_own_meter_producer_answer(&block(a.own_meter_producer(&lb(), &req)).unwrap())
            .unwrap();
    assert_ne!(first.producer_id.as_bytes(), &[0u8; 16]);
    assert!(first.producer_id.to_text().starts_with("tp_"));
    assert_eq!(
        (first.producer_index, first.assignment_generation.get()),
        (0, 1)
    );
    assert_eq!(telemetry(&md), 1, "the cluster's one record");
    let again =
        wire::decode_own_meter_producer_answer(&block(a.own_meter_producer(&lb(), &req)).unwrap())
            .unwrap();
    assert_eq!(again, first);
    // the reader now accepts that producer for (the lb's node, LbRelay, 0)
    assert_eq!(accept.producer_of(&lb_node(), 1, 0), None, "not loaded yet");
    block(accept.refresh()).unwrap();
    assert_eq!(
        accept.producer_of(&lb_node(), 1, 0),
        Some(first.producer_id)
    );
}
