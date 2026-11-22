//! S4.20 P1b-3c2 (XO, 19 November 2026: S4.20's tick needs one end-to-end test; SEAM-25 §3.8, §3.11, §3.25): a PUT on
//! a product storage with `[billing] metering_enabled = true` writes `metering.evidence`, CP-023's own intake tick reads
//! it through storage's own provider operations and commits IntervalUsage, and CP-023's `tenants.billing.usage.get`
//! answers it to the tenant's root.
//!
//! Product code on every storage step: the switch through `route_put::metering_at_start` (what the product start hands
//! `ExecHost::product`), the two-sync publisher `route_put::MdPublisher`, the product start's purpose-49 registration
//! and the product handler's operations (`scc_metadata::provider_records`, behind `scc_metadata::allowed` and the
//! kernel's mints), over the storage tests' in-memory store ([`Mem`], which enforces each purpose's gate). CP-023's
//! `billing::intake::tick` and `billing::usage_route::route` run unchanged; the forwarder between them is the agent's
//! relay reduced to its delivery (the relay's own checks are the agent's tests). One stand-in: the route's owner check
//! (`metadata.namespace_limits.get`, CP-019's Active-root decision, which needs TiKV's bucket-admin transaction) answers
//! 200 to the tenant's root and is counted. Test-only, never integration evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_billing::ledger::LedgerInterval;
use nv_stx_cp_023_admin::billing::intake::{self, Intake};
use nv_stx_cp_023_admin::billing::usage_route;
use nv_stx_cp_023_admin::security_profile::{Forwarded, MetadataForward};
use nv_stx_metadata::authority::{BucketRecordKey, MetadataScope, Record, RecordKey, ScopePurpose};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxConsumer, event_type};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, PathParam};
use nv_stx_mgmt_api::provider_records::{LentIds, TickBody, hex};

use super::*;
use crate::exec::audit_sealer::run_tests::Mem;
use crate::exec::bench_ack::publish_job;
use crate::exec::route_put::{MdPublisher, metering_at_start};
use crate::scc_metadata::provider_records::mem_ops::{
    self, DEADLINE_MS, MemOps, NOW_MS, OneNamespace,
};

/// The PUT's commit time: a minute before the clock the operations read.
const AT_NS: i64 = (NOW_MS as i64 - 60_000) * 1_000_000;

/// The ledger interval of this run: SEAM-25's release hour (CP-023's product intake, `Intake::new`).
const HOUR_MS: u64 = 3_600_000;

/// The route principal: the tenant's root (a local user homed in the tenant, at principal state generation 9).
const ROOT: [u8; 16] = [0x73; 16];

/// CP-023's `MetadataForward` over storage's operations (module docs), with the route's owner-check stand-in.
struct Relay<'a> {
    ops: &'a MemOps<'a>,
    owner_checks: AtomicUsize,
    /// Each forwarded call: its operation, status and (on a refusal) the problem body, for the assertion messages.
    calls: std::sync::Mutex<Vec<String>>,
}

impl MetadataForward for Relay<'_> {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        let r = self.answer(inner);
        if let Forwarded::Answered(a) = &r {
            let mut body = String::from_utf8_lossy(&a.body).into_owned();
            if inner.operation == "outbox.consumer_read" && a.status == 200 {
                let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
                let busy: Vec<_> = v["partitions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|p| p["events"].as_array().is_some_and(|e| !e.is_empty()))
                    .collect();
                body = format!(
                    "{} partitions, with events: {busy:?}",
                    v["partitions"].as_array().unwrap().len()
                );
            }
            body.truncate(600);
            self.calls
                .lock()
                .unwrap()
                .push(format!("{} {} {body}", inner.operation, a.status));
        }
        r
    }
}

impl Relay<'_> {
    fn answer(&self, inner: &DispatchRequest) -> Forwarded {
        if inner.operation == "metadata.namespace_limits.get" {
            // the stand-in: the owner check is CP-019's; here it serves the tenant's root on the namespace's chain
            let p = inner.principal.as_ref().unwrap();
            assert_eq!(p.principal_id, ROOT.to_vec());
            assert_eq!(inner.target_chain, mem_ops::chain(ns(NS)));
            self.owner_checks.fetch_add(1, Ordering::SeqCst);
            return Forwarded::Answered(DispatchResponse {
                status: 200,
                body: b"{}".to_vec(),
                etag_revision: Some(1),
                audit_ref: Vec::new(),
            });
        }
        Forwarded::Answered(self.ops.dispatch(inner))
    }
}

/// BUCKET's record (owner `[6; 16]`, `Active`, unversioned) in `job`'s namespace.
fn seed_bucket(mem: &Mem, job: &crate::exec::bench_ack::Job) {
    let b = bucket_ctx(BUCKET);
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"meter".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let scope = MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap();
    let key = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    mem.rows.lock().unwrap().insert(key, (1, body));
}

/// The tick request the agent sends CP-023: the tick's caller, two lent GapRecordIds, the deadline.
fn tick_request() -> DispatchRequest {
    let body = TickBody {
        lent_ids: vec![LentIds {
            kind: 0x009B,
            ids: vec![hex(&[0x9B; 16]), hex(&[0x9C; 16])],
        }],
    };
    DispatchRequest {
        request_id: vec![0x52; 16],
        operation: dispatch::OPERATION_PROVIDER_TICK.to_owned(),
        principal: Some(mem_ops::tick_principal()),
        body: serde_json::to_vec(&body).unwrap(),
        deadline_unix_ms: DEADLINE_MS,
        ..DispatchRequest::default()
    }
}

/// `GET /v1/tenants/{tenant}/billing/usage?namespace_id=…&from=…&to=…` as the agent dispatches it to CP-023: the chain
/// `[tenant, namespace]`, the root's principal at generation 9, the window as field 7.
fn usage_request(from: u64, to: u64) -> DispatchRequest {
    let word = |name: &str, value: u64| PathParam {
        name: name.into(),
        value: value.to_string(),
    };
    let cluster = dispatch::AuthorityScope {
        kind: dispatch::AuthorityKind::Cluster as i32,
        id: vec![0x12; 16],
    };
    DispatchRequest {
        request_id: vec![0x53; 16],
        operation: usage_route::OPERATION.to_owned(),
        // fields 3 and 4 as the agent fills them: the session's cluster authority, the root homed in the tenant
        authority: Some(cluster.clone()),
        principal: Some(dispatch::PrincipalContext {
            principal_id: ROOT.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: ns(NS).tenant.as_bytes().to_vec(),
            credential_id: vec![0x74; 16],
            credential_generation: 1,
            authority: Some(cluster),
        }),
        principal_state_generation: 9,
        target_chain: mem_ops::chain(ns(NS)),
        query: vec![word("from", from), word("to", to)],
        deadline_unix_ms: DEADLINE_MS,
        ..DispatchRequest::default()
    }
}

/// CT-BIL-06 / CT-BIL-08 end to end (module docs): one metered PUT is one evidence event, one tick applies it (its
/// IntervalUsage committed, the consumer's cursor acked to it) and the usage route answers it for the tenant's root.
#[test]
fn s420_a_product_put_is_read_by_cp023s_intake_and_answered_by_the_usage_route() {
    let mem = Mem::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    // the product start: the consumer registered (purpose 49) in the namespace the catalog assigns, before it serves
    let mut ops = MemOps::new(&mem, OneNamespace::active(ns(NS)));
    ops.register();

    // a PUT with `[billing] metering_enabled = true`, set explicitly: one metering.evidence event
    let job = job_of(meta(BUCKET, b"k", 1, AT_NS));
    seed_bucket(&mem, &job);
    let metering = metering_at_start(true);
    publish_job(
        &MdPublisher(&mem, None, None, None, None, None, metering),
        rt.handle(),
        &job,
    )
    .unwrap();
    let evidence: Vec<(u16, u64)> = mem
        .outbox
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, (_, e))| e.r#type == event_type(EventClass::MeteringEvidence))
        .map(|(k, _)| *k)
        .collect();
    assert_eq!(evidence.len(), 1, "one PUT, one metering.evidence event");
    let (partition, order) = evidence[0];
    let last = mem
        .outbox
        .lock()
        .unwrap()
        .keys()
        .filter(|(p, _)| *p == partition)
        .map(|(_, o)| *o)
        .max()
        .unwrap();
    ops.set_head(partition, last + 1);

    // CP-023's intake tick over storage's operations
    let relay = Relay {
        ops: &ops,
        owner_checks: AtomicUsize::new(0),
        calls: std::sync::Mutex::new(Vec::new()),
    };
    let mut state = Intake::new();
    let report = intake::tick(&mut state, &tick_request(), &relay);
    let calls = relay.calls.lock().unwrap().join("\n");
    assert_eq!(
        (
            report.namespaces,
            report.events,
            report.conflicts,
            report.stopped
        ),
        (1, 1, 0, 0),
        "{report:?}\nthe evidence at ({partition}, {order})\n{calls}"
    );
    assert!(report.committed >= 1, "{report:?}\n{calls}");
    // the consumer's cursor of that partition moved to the event: the trim may now take it
    let cursor = mem.get::<OutboxConsumer>(
        &MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap(),
        &nv_stx_metadata::authority::OutboxConsumerKey {
            consumer_id: intake::CONSUMER.into(),
            partition,
        },
    );
    assert_eq!(cursor.map(|c| c.acked_order), Some(order));

    // the usage route, for the tenant's root, over the hour the PUT committed in
    let effective_ms = u64::try_from(AT_NS / 1_000_000).unwrap();
    let from = effective_ms - effective_ms % HOUR_MS;
    let r = usage_route::route(
        &usage_request(from, from + HOUR_MS),
        &relay,
        LedgerInterval::RELEASE,
    );
    assert_eq!(
        r.status,
        200,
        "{}\n{}",
        String::from_utf8_lossy(&r.body),
        relay.calls.lock().unwrap().join("\n")
    );
    assert_eq!(relay.owner_checks.load(Ordering::SeqCst), 1);
    let view: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(view["namespace_id"], ns(NS).namespace.to_text());
    let usage = view["usage"].as_array().unwrap();
    assert!(!usage.is_empty(), "{view}");
    for u in usage {
        assert_eq!(u["interval_start_ms"], from, "{view}");
        assert_ne!(u["quantity"], "0", "{view}");
    }
    assert!(
        usage
            .iter()
            .any(|u| u["meter"].as_str().unwrap().starts_with("storage.")),
        "{view}"
    );
}
