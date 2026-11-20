//! `LbAdapter::append_meter_checkpoint` (C2 method 7; S4.20 slice 1), both halves, through `serve_meta`, with the
//! sealed `MeterFixture` acceptance facts and a test `MeterLog` that runs the real `MeterAppend::run` over CP-019's
//! in-memory authority (the bucket-admin double; never integration evidence, INV-MD-46).
//!
//! - ALLOW: lb node 0x4C, assigned to namespace 0x22 and recorded as producer 0x4D at index 0, appends a two-part
//!   checkpoint: `Committed` at order 1, two `metering.evidence` rows on partition 0.
//! - DUPLICATE: the same body again answers `Duplicate` at order 1 and writes nothing.
//! - DENY, each `BIL_EVIDENCE_REJECTED` with nothing written and (before the log) no append: an unassigned namespace
//!   and another member's namespace (byte-identical answers), a kind other than LbRelay, another producer ID, an index
//!   with no producer or another producer's, a peer that is not nv-stx-lb; a part whose header differs (refused by the
//!   transaction, nothing written).
//! - DENY: an oversized or malformed body is `ERR_MALFORMED_MESSAGE`; an adapter without meter ports answers
//!   `ERR_FEATURE_DISABLED` before reading the body, and says it serves no meter.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::bucket_admin::tests::{Mem, commit, scope};
use crate::lb_adapter::{AdapterPorts, ServeMetaError, method};
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore, MeterFixture};
use nv_stx_billing::evidence::{self, Body, CounterCheckpoint, MeteringEvidence, SeriesDelta};
use nv_stx_metadata::authority::{OutboxEventKey, PolicyStripeKey, Record, RecordKey, StripeScope};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::lb_adapter::wire::{
    decode_append_meter_checkpoint_answer, encode_append_meter_checkpoint,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{ClusterId, TenantId};

const NS: u8 = 0x22;
const EPOCH: u64 = (5 << 32) | 0x1234_ABCD;
const NOW_MS: i64 = 1_800_000_000_000;

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn producer(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

fn lb(b: u8) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(b),
        role: ServiceRole::Lb,
    }
}

/// The test's `MeterLog`: storage's half (a CommitId per call, an OutboxEventId per part) over the in-memory store.
struct MemLog {
    mem: Mem,
    calls: AtomicUsize,
    salt: AtomicU8,
}

impl MeterLog for MemLog {
    fn append(&self, append: MeterAppend) -> MeterFuture<'_> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let salt = self.salt.fetch_add(1, Ordering::SeqCst);
            let events: Vec<OutboxEventId> = (0..append.parts())
                .map(|i| {
                    let mut b = [0x0E; 16];
                    b[0] = salt;
                    b[1] = u8::try_from(i).unwrap();
                    OutboxEventId::from_bytes(b).unwrap()
                })
                .collect();
            append
                .run(&self.mem, commit(0x60 + salt), &events, NOW_MS)
                .await
        })
    }
}

/// NsPolicy stripe 0 of namespace `n` at generation 4, as CP-019 writes it.
fn plant_stripe(mem: &Mem, n: u8) {
    let s = scope(n, 1, None);
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    let header = ValueHeader {
        domain: <PolicyStripe as Record>::DOMAIN,
        family: <PolicyStripe as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <PolicyStripe as Record>::SCHEMA_ID,
        schema_version: <PolicyStripe as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: *s.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let mut body = Vec::new();
    PolicyStripe {
        policy_generation: 4,
    }
    .encode_body(&mut body)
    .unwrap();
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

/// lb 0x4C is assigned to 0x22 (producer 0x4D at index 0, producer 0x4F at index 7); lb 0x4B is assigned to 0x23
/// (the "foreign" namespace for 0x4C); 0x24 is assigned to nobody.
fn acceptance() -> MeterFixture {
    MeterFixture::for_test(
        vec![(node(0x4C), ns(NS)), (node(0x4B), ns(0x23))],
        vec![
            (node(0x4C), 0, producer(0x4D)),
            (node(0x4C), 7, producer(0x4F)),
            (node(0x4B), 0, producer(0x4E)),
        ],
    )
}

fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![],
        assignments: vec![],
        credentials: vec![],
        now_ms: 1_800_000_000_000,
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        namespace_authorities: vec![],
        token_root: vec![],
        token_root_active: None,
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap()
}

type Fx<'a> = LbAdapter<
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    MemPolicyStore,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
>;

fn bare(fx: &LbAdapterFixture) -> Fx<'_> {
    LbAdapter::new(AdapterPorts {
        endpoints: fx,
        assignments: fx,
        store: MemPolicyStore::default(),
        guards: fx,
        opener: fx,
        clock: fx,
        ring: fx,
        holders: fx,
        cluster: fx.cluster(),
    })
}

/// An adapter with meter ports over a fresh store (both namespaces' stripe 0 planted), and its log.
fn metered(fx: &LbAdapterFixture) -> (Fx<'_>, Arc<MemLog>) {
    let mem = Mem::default();
    plant_stripe(&mem, NS);
    plant_stripe(&mem, 0x23);
    let log = Arc::new(MemLog {
        mem,
        calls: AtomicUsize::new(0),
        salt: AtomicU8::new(1),
    });
    let a = bare(fx).with_meter(MeterPorts {
        log: log.clone(),
        accept: Arc::new(acceptance()),
        producers: None,
    });
    (a, log)
}

fn part(who: u8, index: u32, seq: u64, at: u32, of: u32) -> Vec<u8> {
    evidence::encode(&MeteringEvidence {
        schema_version: evidence::SCHEMA_VERSION,
        body: Some(Body::Counter(CounterCheckpoint {
            producer_id: vec![who; 16],
            producer_kind: 1,
            producer_index: index,
            boot_epoch: EPOCH,
            seq,
            interval_start_ms: NOW_MS - 60_000,
            interval_end_ms: NOW_MS,
            monotonic_elapsed_ms: 60_000,
            time_quality: 3,
            r#final: false,
            part: at,
            parts: of,
            topology_generation: 0,
            series: vec![SeriesDelta {
                bucket_id: vec![0x33; 16],
                principal_id: vec![0x50; 16],
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: 0x10,
                delta: 3,
                cumulative: 3,
            }],
        })),
    })
    .unwrap()
}

fn request(n: u8, who: u8, index: u16, parts: Vec<Vec<u8>>) -> AppendMeterCheckpoint {
    AppendMeterCheckpoint {
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
        producer_id: producer(who),
        producer_kind: 1,
        producer_index: index,
        boot_epoch: EPOCH,
        seq: 9,
        parts,
    }
}

/// The conforming two-part checkpoint of producer 0x4D at index 0 for namespace `n`.
fn body(n: u8) -> Vec<u8> {
    encode_append_meter_checkpoint(&request(
        n,
        0x4D,
        0,
        vec![part(0x4D, 0, 9, 0, 2), part(0x4D, 0, 9, 1, 2)],
    ))
    .unwrap()
}

fn serve(a: &Fx<'_>, peer: &ServiceInstanceRef, body: &[u8]) -> Result<Vec<u8>, NvStxError> {
    crate::bucket_admin::tests::block_on(a.serve_meta(peer, method::APPEND_METER_CHECKPOINT, body))
        .map(|z| z.to_vec())
        .map_err(|e| match e {
            ServeMetaError::Failed(e) => e,
            ServeMetaError::MethodUnsupported => panic!("method 7 is a C2 method"),
        })
}

fn answer(bytes: &[u8]) -> AppendMeterCheckpointResult {
    decode_append_meter_checkpoint_answer(bytes).unwrap()
}

#[test]
fn s420_allow_an_assigned_lb_appends_and_a_resend_is_a_duplicate() {
    let fx = fixture();
    let (a, log) = metered(&fx);
    assert!(a.serves_meter());
    assert_eq!(
        answer(&serve(&a, &lb(0x4C), &body(NS)).unwrap()),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    // the two parts, as sent, on partition 0 of the namespace, class metering.evidence
    let s = scope(NS, 1, None);
    for (i, order) in [(0u8, 1u64), (1, 2)] {
        let mut id = [0x0E; 16];
        id[0] = 1;
        id[1] = i;
        let ev = log
            .mem
            .get::<OutboxEvent>(
                &s,
                &OutboxEventKey {
                    partition: 0,
                    commit_order: order,
                    event: OutboxEventId::from_bytes(id).unwrap(),
                },
            )
            .unwrap()
            .record;
        assert_eq!(ev.r#type, event_type(EventClass::MeteringEvidence));
        assert_eq!(ev.data, part(0x4D, 0, 9, u32::from(i), 2));
    }
    let before = log.mem.snapshot();
    assert_eq!(
        answer(&serve(&a, &lb(0x4C), &body(NS)).unwrap()),
        AppendMeterCheckpointResult::Duplicate { commit_order: 1 }
    );
    assert_eq!(log.mem.snapshot(), before, "a duplicate writes nothing");
    // index 7's own producer is accepted too
    let seven = encode_append_meter_checkpoint(&AppendMeterCheckpoint {
        seq: 10,
        ..request(NS, 0x4F, 7, vec![part(0x4F, 7, 10, 0, 1)])
    })
    .unwrap();
    assert_eq!(
        answer(&serve(&a, &lb(0x4C), &seven).unwrap()),
        AppendMeterCheckpointResult::Committed { commit_order: 3 }
    );
}

#[test]
fn s420_deny_unassigned_and_foreign_namespaces_answer_byte_identically() {
    let fx = fixture();
    let (a, log) = metered(&fx);
    let before = log.mem.snapshot();
    // 0x23 is lb 0x4B's (foreign to 0x4C); 0x24 is nobody's
    let foreign = serve(&a, &lb(0x4C), &body(0x23)).unwrap_err();
    let unassigned = serve(&a, &lb(0x4C), &body(0x24)).unwrap_err();
    assert_eq!(foreign.code(), bil::BIL_EVIDENCE_REJECTED);
    assert_eq!(format!("{foreign:?}"), format!("{unassigned:?}"));
    assert_eq!(foreign.to_string(), unassigned.to_string());
    assert_eq!(
        log.calls.load(Ordering::SeqCst),
        0,
        "refused before the log"
    );
    assert_eq!(log.mem.snapshot(), before);
    // PRESERVE: the foreign namespace's own member is accepted
    let theirs =
        encode_append_meter_checkpoint(&request(0x23, 0x4E, 0, vec![part(0x4E, 0, 9, 0, 1)]))
            .unwrap();
    assert_eq!(
        answer(&serve(&a, &lb(0x4B), &theirs).unwrap()),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
}

#[test]
fn s420_deny_a_producer_that_is_not_the_peers_and_a_non_lb_peer() {
    let fx = fixture();
    let (a, log) = metered(&fx);
    let deny: Vec<(&str, ServiceInstanceRef, Vec<u8>)> = vec![
        (
            "an index with no producer",
            lb(0x4C),
            encode_append_meter_checkpoint(&request(NS, 0x4D, 1, vec![part(0x4D, 1, 9, 0, 1)]))
                .unwrap(),
        ),
        (
            "another producer's index",
            lb(0x4C),
            encode_append_meter_checkpoint(&request(NS, 0x4D, 7, vec![part(0x4D, 7, 9, 0, 1)]))
                .unwrap(),
        ),
        (
            "another lb's producer id at the peer's index",
            lb(0x4C),
            encode_append_meter_checkpoint(&request(NS, 0x4E, 0, vec![part(0x4E, 0, 9, 0, 1)]))
                .unwrap(),
        ),
        (
            "a storage peer on the lb's node",
            ServiceInstanceRef {
                node: node(0x4C),
                role: ServiceRole::Storage,
            },
            body(NS),
        ),
    ];
    for (what, peer, b) in deny {
        assert_eq!(
            serve(&a, &peer, &b).unwrap_err().code(),
            bil::BIL_EVIDENCE_REJECTED,
            "{what}"
        );
    }
    // a kind other than LbRelay: the writer refuses it, so the kind byte of a conforming body is changed (field 3
    // follows the two 18-byte ID fields)
    let mut kind = body(NS);
    assert_eq!(&kind[36..38], &[0x18, 0x01]);
    kind[37] = 0x02;
    assert_eq!(
        serve(&a, &lb(0x4C), &kind).unwrap_err().code(),
        bil::BIL_EVIDENCE_REJECTED
    );
    assert_eq!(
        log.calls.load(Ordering::SeqCst),
        0,
        "refused before the log"
    );
}

#[test]
fn s420_deny_a_part_header_mismatch_writes_nothing() {
    let fx = fixture();
    let (a, log) = metered(&fx);
    let before = log.mem.snapshot();
    for p in [
        part(0x4D, 0, 8, 0, 1), // another seq
        part(0x4E, 0, 9, 0, 1), // another producer
        part(0x4D, 7, 9, 0, 1), // another index
        part(0x4D, 0, 9, 0, 2), // another part count
        vec![0x08, 0x01],       // not a counter checkpoint
    ] {
        let b = encode_append_meter_checkpoint(&request(NS, 0x4D, 0, vec![p])).unwrap();
        assert_eq!(
            serve(&a, &lb(0x4C), &b).unwrap_err().code(),
            bil::BIL_EVIDENCE_REJECTED
        );
    }
    assert_eq!(log.mem.snapshot(), before);
}

/// Appends field 7 entries (`parts`) to an encoded request: a repeated field may be continued at the end.
fn with_parts(mut b: Vec<u8>, extra: &[Vec<u8>]) -> Vec<u8> {
    for p in extra {
        b.push(0x3A);
        let mut n = p.len();
        while n >= 0x80 {
            b.push(u8::try_from(n & 0x7F).unwrap() | 0x80);
            n >>= 7;
        }
        b.push(u8::try_from(n).unwrap());
        b.extend_from_slice(p);
    }
    b
}

#[test]
fn s420_deny_oversize_and_malformed_bodies() {
    let fx = fixture();
    let (a, log) = metered(&fx);
    let one = body(NS);
    let deny: Vec<(&str, Vec<u8>)> = vec![
        (
            "53 parts",
            with_parts(one.clone(), &vec![vec![0x08, 0x01]; 51]),
        ),
        (
            "a part of 16 KiB + 1",
            with_parts(one.clone(), &[vec![0xAB; 16 * 1024 + 1]]),
        ),
        ("not protobuf", vec![0xFF; 8]),
        (
            "no part",
            encode_append_meter_checkpoint(&request(NS, 0x4D, 0, Vec::new())).unwrap(),
        ),
    ];
    for (what, b) in deny {
        assert_eq!(
            serve(&a, &lb(0x4C), &b).unwrap_err().code(),
            err::ERR_MALFORMED_MESSAGE,
            "{what}"
        );
    }
    // only the empty checkpoint passes the acceptance rule and reaches the log, which refuses it before any write
    assert!(log.calls.load(Ordering::SeqCst) <= 1);
    assert_eq!(log.mem.begins(), 0);
}

#[test]
fn s420_deny_no_meter_ports_is_feature_disabled_before_the_body() {
    let fx = fixture();
    let a = bare(&fx);
    assert!(!a.serves_meter());
    for b in [body(NS), vec![0xFF; 4]] {
        assert_eq!(
            serve(&a, &lb(0x4C), &b).unwrap_err().code(),
            err::ERR_FEATURE_DISABLED
        );
    }
}

// ---- S4.21 5b-2: C2 OwnMeterProducer (method 15) through `serve_meta` ------------------------------------------------
//
// The acceptance facts are CP-019's `RecordAcceptance` over ServiceAssignment rows written by `put_service_assignment`
// into an in-memory assignment store; the record half is `RecordProducers` over the same store with a counting test
// issuer. The oracle is the stored TelemetryAssignment record, decoded.
// - ALLOW: lb 0x4C (ACTIVE ingress) asks: a producer is minted, recorded and answered (index 0, generation 1); asking
//   again answers the same id and generation, minting nothing; lb 0x41 (ACTIVE) gets a different id in the same record.
// - DENY, each the uniform `BIL_EVIDENCE_REJECTED` (byte-identical) with nothing minted or written: a storage peer on
//   0x4C's node, lb 0x4B whose only row is DRAINING, lb 0x4A with no row, and any lb while the cache is not loaded;
//   `ERR_FEATURE_DISABLED` with no meter ports or meter ports without the registry; `ERR_MALFORMED_MESSAGE` for a body
//   that is not protobuf.

mod own_meter_producer {
    use super::*;
    use crate::assign_cache::RecordAcceptance;
    use crate::infra_assign::put_service_assignment;
    use crate::infra_assign::tests::{MemAssignments, block};
    use crate::own_producer::{ProducerIssuer, RecordProducers};
    use nv_stx_metadata::lb_adapter::wire::{
        decode_own_meter_producer_answer, encode_own_meter_producer,
    };
    use nv_stx_metadata::records::service_assignment::{AssignmentState, ServiceAssignmentKey};
    use nv_stx_metadata::records::telemetry_assignment::{
        decode_telemetry_assignment, telemetry_assignment_prefix,
    };
    use nv_stx_types::DeploymentRole;
    use nv_stx_types::id::ShardId;

    /// Counts its draws; each draw is distinct.
    #[derive(Default)]
    struct Issuer {
        draws: AtomicU8,
    }

    impl ProducerIssuer for Issuer {
        fn producer(&self) -> Result<ProducerId, NvStxError> {
            let n = self.draws.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(ProducerId::from_bytes([0x70 + n; 16]).unwrap())
        }
        fn shard(&self) -> Result<ShardId, NvStxError> {
            let n = self.draws.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(ShardId::from_bytes([0x70 + n; 16]).unwrap())
        }
    }

    /// The assignment store with lb 0x4C and 0x41 ACTIVE, 0x4B DRAINING (all for namespace 0x22), and the cache over
    /// it, loaded when `load`.
    fn world(load: bool) -> (Arc<MemAssignments>, Arc<RecordAcceptance<MemAssignments>>) {
        let m = Arc::new(MemAssignments::default());
        for (n, state) in [
            (0x4C, AssignmentState::Active),
            (0x41, AssignmentState::Active),
            (0x4B, AssignmentState::Draining),
        ] {
            let id = ServiceAssignmentKey {
                scope: ns(NS),
                role: DeploymentRole::Ingress,
                member: node(n),
            };
            block(put_service_assignment(&*m, &id, state, None)).unwrap();
        }
        let accept = Arc::new(RecordAcceptance::new(Arc::clone(&m)));
        if load {
            block(accept.refresh()).unwrap();
        }
        (m, accept)
    }

    fn with_producers<'a>(
        fx: &'a LbAdapterFixture,
        m: &Arc<MemAssignments>,
        accept: Arc<RecordAcceptance<MemAssignments>>,
        issuer: &Arc<Issuer>,
    ) -> Fx<'a> {
        let mem = Mem::default();
        plant_stripe(&mem, NS);
        bare(fx).with_meter(MeterPorts {
            log: Arc::new(MemLog {
                mem,
                calls: AtomicUsize::new(0),
                salt: AtomicU8::new(1),
            }),
            accept,
            producers: Some(Arc::new(RecordProducers::new(
                Arc::clone(m),
                Arc::clone(issuer) as Arc<dyn ProducerIssuer>,
            ))),
        })
    }

    fn own(a: &Fx<'_>, peer: &ServiceInstanceRef, body: &[u8]) -> Result<Vec<u8>, NvStxError> {
        crate::bucket_admin::tests::block_on(a.serve_meta(peer, method::OWN_METER_PRODUCER, body))
            .map(|z| z.to_vec())
            .map_err(|e| match e {
                ServeMetaError::Failed(e) => e,
                ServeMetaError::MethodUnsupported => panic!("method 15 is a C2 method"),
            })
    }

    /// One stored TelemetryAssignment record: (site_rack, generation, producers as (node, kind, index, id)).
    type StoredRecord = (Vec<u8>, u64, Vec<(NodeId, u8, u16, ProducerId)>);

    /// The stored TelemetryAssignment records.
    fn records(m: &MemAssignments) -> Vec<StoredRecord> {
        m.rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(&telemetry_assignment_prefix()))
            .map(|(k, v)| {
                let (id, body) = decode_telemetry_assignment(k, v).unwrap();
                let ps = body.producers.iter().map(|p| p.parts().unwrap()).collect();
                (id.site_rack, body.assignment_generation, ps)
            })
            .collect()
    }

    #[test]
    fn s421_allow_an_assigned_lb_gets_its_producer_minted_recorded_and_answered() {
        let fx = fixture();
        let (m, accept) = world(true);
        let issuer = Arc::new(Issuer::default());
        let a = with_producers(&fx, &m, accept, &issuer);
        let req = encode_own_meter_producer();
        assert!(req.is_empty(), "the empty message");
        let first = decode_own_meter_producer_answer(&own(&a, &lb(0x4C), &req).unwrap()).unwrap();
        assert_eq!(
            (first.producer_index, first.assignment_generation.get()),
            (0, 1)
        );
        // the oracle: the stored record holds exactly that producer for the peer's node
        assert_eq!(
            records(&m),
            vec![(
                crate::own_producer::CLUSTER_SITE_RACK.to_vec(),
                1,
                vec![(node(0x4C), 1, 0, first.producer_id)]
            )]
        );
        let draws = issuer.draws.load(Ordering::SeqCst);
        assert_eq!(draws, 2, "one shard, one producer");
        // again: the same id and generation, nothing minted
        let again = decode_own_meter_producer_answer(&own(&a, &lb(0x4C), &req).unwrap()).unwrap();
        assert_eq!(again, first);
        assert_eq!(issuer.draws.load(Ordering::SeqCst), draws);
        // a second assigned lb: a different id in the same record
        let other = decode_own_meter_producer_answer(&own(&a, &lb(0x41), &req).unwrap()).unwrap();
        assert_ne!(other.producer_id, first.producer_id);
        assert_eq!(other.assignment_generation.get(), 2);
        let r = records(&m);
        assert_eq!(r.len(), 1, "one record");
        assert_eq!(
            r[0].2,
            vec![
                (node(0x4C), 1, 0, first.producer_id),
                (node(0x41), 1, 0, other.producer_id)
            ]
        );
    }

    #[test]
    fn s421_deny_a_non_lb_peer_an_unassigned_or_draining_lb_and_an_unloaded_cache() {
        let fx = fixture();
        let req = encode_own_meter_producer();
        let (m, accept) = world(true);
        let issuer = Arc::new(Issuer::default());
        let a = with_producers(&fx, &m, accept, &issuer);
        let before = m.rows.lock().unwrap().clone();
        let storage_peer = ServiceInstanceRef {
            node: node(0x4C),
            role: ServiceRole::Storage,
        };
        let refusals: Vec<NvStxError> = [
            ("a storage peer on an assigned node", storage_peer),
            ("an lb whose only row is DRAINING", lb(0x4B)),
            ("an lb with no row", lb(0x4A)),
        ]
        .into_iter()
        .map(|(what, peer)| {
            let e = own(&a, &peer, &req).expect_err(what);
            assert_eq!(e.code(), bil::BIL_EVIDENCE_REJECTED, "{what}");
            e
        })
        .collect();
        // the uniform refusal: byte-identical, no detail
        for e in &refusals[1..] {
            assert_eq!(format!("{e:?}"), format!("{:?}", refusals[0]));
        }
        // the cache not loaded: the assigned lb is refused too
        let (m2, cold) = world(false);
        let a2 = with_producers(&fx, &m2, cold, &issuer);
        let before2 = m2.rows.lock().unwrap().clone();
        assert_eq!(
            own(&a2, &lb(0x4C), &req).unwrap_err().code(),
            bil::BIL_EVIDENCE_REJECTED
        );
        assert_eq!(issuer.draws.load(Ordering::SeqCst), 0, "nothing minted");
        assert_eq!(*m.rows.lock().unwrap(), before, "nothing written");
        assert_eq!(*m2.rows.lock().unwrap(), before2, "nothing written");
        // a body that is not protobuf, before the acceptance rule
        assert_eq!(
            own(&a, &lb(0x4C), &[0x0A, 0x10, 0x22]).unwrap_err().code(),
            err::ERR_MALFORMED_MESSAGE
        );
        // PRESERVE: the same adapter answers the assigned lb
        assert!(own(&a, &lb(0x4C), &req).is_ok());
    }

    #[test]
    fn s421_deny_without_meter_ports_or_without_the_registry_is_feature_disabled() {
        let fx = fixture();
        let req = encode_own_meter_producer();
        // no meter ports at all
        assert_eq!(
            own(&bare(&fx), &lb(0x4C), &req).unwrap_err().code(),
            err::ERR_FEATURE_DISABLED
        );
        // the bed's shape: meter ports with no producer registry (method 7 is served, method 15 is not)
        let (a, _log) = metered(&fx);
        assert!(a.serves_meter());
        for b in [req.clone(), vec![0xFF; 4]] {
            assert_eq!(
                own(&a, &lb(0x4C), &b).unwrap_err().code(),
                err::ERR_FEATURE_DISABLED
            );
        }
    }

    /// One `CLUSTER_SITE_RACK` record under shard `shard` holding `producers` as (node, id) at (LbRelay, 0).
    fn seed_cluster(m: &MemAssignments, shard: u8, producers: &[(u8, u8)]) {
        let id = nv_stx_metadata::records::telemetry_assignment::TelemetryAssignmentKey {
            site_rack: crate::own_producer::CLUSTER_SITE_RACK.to_vec(),
            shard: ShardId::from_bytes([shard; 16]).unwrap(),
        };
        let ps = producers
            .iter()
            .map(|(n, p)| {
                nv_stx_metadata::records::telemetry_assignment::Producer::new(
                    &node(*n),
                    1,
                    0,
                    &producer(*p),
                )
            })
            .collect();
        block(crate::infra_assign::put_telemetry_assignment(
            m, &id, ps, None,
        ))
        .unwrap();
    }

    /// The method-7 append of lb 0x4C's checkpoint for namespace 0x22 under producer 0x4D at index 0.
    fn append_4d(a: &Fx<'_>) -> Result<Vec<u8>, NvStxError> {
        crate::bucket_admin::tests::block_on(a.serve_meta(
            &lb(0x4C),
            method::APPEND_METER_CHECKPOINT,
            &body(NS),
        ))
        .map(|z| z.to_vec())
        .map_err(|e| match e {
            ServeMetaError::Failed(e) => e,
            ServeMetaError::MethodUnsupported => panic!("method 7 is a C2 method"),
        })
    }

    /// (Pilot review HIGH) A convergence cut short between its move and its delete leaves producer 0x4D (lb 0x4C) in
    /// both cluster records, W (shard 0x10) and L (0x20). The cache refuses the producers (method 7 stays refused) but
    /// still answers membership, so the lb's next OwnMeterProducer ask converges the family: one record, W, still
    /// holding 0x4D; the next refresh loads and the append commits.
    #[test]
    fn s421_high_a_half_finished_convergence_is_finished_by_the_next_ask() {
        let fx = fixture();
        let (m, accept) = world(false);
        seed_cluster(&m, 0x10, &[(0x4C, 0x4D)]);
        seed_cluster(&m, 0x20, &[(0x4C, 0x4D)]);
        // the cache: producers not loaded, membership kept
        assert_eq!(
            block(accept.refresh()).unwrap_err().code(),
            nv_stx_errors::md::MD_VALUE_MALFORMED
        );
        assert!(accept.is_ingress_member(&node(0x4C)));
        assert_eq!(accept.producer_of(&node(0x4C), 1, 0), None);
        let issuer = Arc::new(Issuer::default());
        let a = with_producers(&fx, &m, Arc::clone(&accept), &issuer);
        // DENY: method 7 while the 0x11 half is not loaded
        assert_eq!(
            append_4d(&a).unwrap_err().code(),
            bil::BIL_EVIDENCE_REJECTED
        );
        // ALLOW: method 15 reaches the records and converges them, answering the producer it already has
        let answer = decode_own_meter_producer_answer(
            &own(&a, &lb(0x4C), &encode_own_meter_producer()).unwrap(),
        )
        .unwrap();
        assert_eq!(answer.producer_id, producer(0x4D));
        assert_eq!(issuer.draws.load(Ordering::SeqCst), 0, "nothing minted");
        let r = records(&m);
        assert_eq!(r.len(), 1, "the loser is deleted: {r:?}");
        assert_eq!(r[0].2, vec![(node(0x4C), 1, 0, producer(0x4D))]);
        // the next refresh loads both halves, and the append under 0x4D commits
        block(accept.refresh()).unwrap();
        assert_eq!(accept.producer_of(&node(0x4C), 1, 0), Some(producer(0x4D)));
        assert_eq!(
            super::answer(&append_4d(&a).unwrap()),
            AppendMeterCheckpointResult::Committed { commit_order: 1 }
        );
    }

    /// (Pilot review HIGH) The different-ids variant: two racing creates recorded lb 0x4C under 0x4D in W (shard 0x10,
    /// the smaller key) and under 0x63 in L (shard 0x20), and L also holds lb 0x41's 0x62. The next ask keeps W's id for
    /// 0x4C, drops L's, moves 0x41's producer into W and deletes L; the cache then loads and answers W's id.
    #[test]
    fn s421_high_different_ids_for_one_node_converge_on_the_winners() {
        let fx = fixture();
        let (m, accept) = world(false);
        seed_cluster(&m, 0x10, &[(0x4C, 0x4D)]);
        seed_cluster(&m, 0x20, &[(0x4C, 0x63), (0x41, 0x62)]);
        assert!(block(accept.refresh()).is_err());
        assert!(accept.is_ingress_member(&node(0x4C)));
        let issuer = Arc::new(Issuer::default());
        let a = with_producers(&fx, &m, Arc::clone(&accept), &issuer);
        let answer = decode_own_meter_producer_answer(
            &own(&a, &lb(0x4C), &encode_own_meter_producer()).unwrap(),
        )
        .unwrap();
        assert_eq!(answer.producer_id, producer(0x4D), "the winner record's id");
        let r = records(&m);
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].1, 2, "one move into W");
        assert_eq!(
            r[0].2,
            vec![
                (node(0x4C), 1, 0, producer(0x4D)),
                (node(0x41), 1, 0, producer(0x62))
            ]
        );
        block(accept.refresh()).unwrap();
        assert_eq!(accept.producer_of(&node(0x4C), 1, 0), Some(producer(0x4D)));
        assert_eq!(accept.producer_of(&node(0x41), 1, 0), Some(producer(0x62)));
        assert_eq!(issuer.draws.load(Ordering::SeqCst), 0, "nothing minted");
    }

    /// S3.4 (SEAM-25 owner condition (1), 19 November 2026): the storage plugin-work producer does not widen the lb
    /// gate. DENY: node 0x4A, with no ingress row, holds a storage node's ExtensionHost producer, recorded by its own
    /// start (`own_extension_host_producer`); an lb on 0x4A and a storage peer on 0x4A asking method 15 are still the
    /// uniform `BIL_EVIDENCE_REJECTED`, with nothing minted or written. PRESERVE: lb 0x4C (ACTIVE ingress) is answered an
    /// LbRelay producer (kind 1), never the ExtensionHost one.
    #[test]
    fn s34_deny_an_extension_host_producer_never_opens_the_lb_gate() {
        let fx = fixture();
        let req = encode_own_meter_producer();
        let (m, accept) = world(true);
        let issuer = Arc::new(Issuer::default());
        let own_host = block(crate::own_producer::own_extension_host_producer(
            &*m,
            &*issuer,
            &node(0x4A),
        ))
        .unwrap();
        let a = with_producers(&fx, &m, accept, &issuer);
        let before = m.rows.lock().unwrap().clone();
        let draws = issuer.draws.load(Ordering::SeqCst);
        let storage_peer = ServiceInstanceRef {
            node: node(0x4A),
            role: ServiceRole::Storage,
        };
        for (what, peer) in [
            ("an lb with no ingress row", lb(0x4A)),
            ("a storage peer", storage_peer),
        ] {
            let e = own(&a, &peer, &req).expect_err(what);
            assert_eq!(e.code(), bil::BIL_EVIDENCE_REJECTED, "{what}");
        }
        assert_eq!(issuer.draws.load(Ordering::SeqCst), draws, "nothing minted");
        assert_eq!(*m.rows.lock().unwrap(), before, "nothing written");
        // PRESERVE: the assigned lb gets its own LbRelay producer, distinct from the storage node's
        let answer = decode_own_meter_producer_answer(&own(&a, &lb(0x4C), &req).unwrap()).unwrap();
        assert_ne!(answer.producer_id, own_host.producer_id);
        let stored = records(&m);
        assert_eq!(stored.len(), 1);
        assert!(
            stored[0]
                .2
                .contains(&(node(0x4A), 6, 0, own_host.producer_id))
        );
        assert!(
            stored[0]
                .2
                .contains(&(node(0x4C), 1, 0, answer.producer_id))
        );
    }
}
