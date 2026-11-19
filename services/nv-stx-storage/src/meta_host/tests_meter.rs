//! S4.20 slice 1, the storage half of `AppendMeterCheckpoint` end to end: the pinned method-7 golden (laid by the
//! independent reference `tools/fixture-ref/md_lb_adapter.py`) replayed through the acceptor's `meta_response` into
//! CP-019's real `LbAdapter` with meter ports, storage's real `StorageMeterLog` (kernel-minted IDs) and the in-memory
//! `MetadataAuthority` whose transactions run the real `ScopeGate` (`exec::audit_sealer::run_tests::Mem`). The lb half
//! (S4.20 PR2, nv-stx-lb `pipeline/tests.rs` `s420_the_lb_appends_a_counted_request_as_the_pinned_golden`) counts a
//! real request, cuts and flushes it, and byte-compares the captured method-7 body with the same golden,
//! `append-meter-checkpoint-lb-capture` (re-pinned in PR2 from what a real lb seals; PR1's hand-built
//! `append-meter-checkpoint-index-7` differed in seq, time quality, topology generation and series).
//!
//! - ALLOW: the one-part golden commits ONE partition-0 `metering.evidence` event whose data decodes, with SEAM-25's
//!   decoder, to the golden's own CounterCheckpoint (producer 0x4D, LbRelay, index 7, its epoch, seq 1); the answer is
//!   `Committed` at order 1, and the resend is `Duplicate` at order 1 with still one row.
//! - DENY: the same golden without bit 14 negotiated is `REQUIRED_FEATURE_UNKNOWN` (7) and the host never begins a
//!   transaction; a host whose adapter has no meter ports answers it `ERR_FEATURE_DISABLED`.

use std::sync::Arc;

use super::*;
use crate::exec::audit_sealer::run_tests::Mem as MdMem;
use crate::meter_log::StorageMeterLog;
use nv_stx_billing::evidence::{self, Body as EvidenceBody};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{LbAdapter, MeterPorts};
use nv_stx_cp_019_tikv_metadata::test_doubles::MeterFixture;
use nv_stx_metadata::authority::Record;
use nv_stx_metadata::lb_adapter::AppendMeterCheckpointResult;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_types::id::ProducerId;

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

/// The fixture host with meter ports: lb node `ASSIGNED` is assigned namespace A and recorded as producer 0x4D at
/// index 7 (the golden's).
fn metered_host(
    fx: &'static LbAdapterFixture,
    md: Arc<MdMem>,
    rt: &tokio::runtime::Runtime,
) -> FxHost {
    let node = NodeId::from_bytes(ASSIGNED).unwrap();
    let accept = MeterFixture::for_test(
        vec![(node, scope())],
        vec![(node, 7, ProducerId::from_bytes([0x4D; 16]).unwrap())],
    );
    let adapter = LbAdapter::new(AdapterPorts {
        endpoints: fx,
        assignments: fx,
        store: store(fx),
        guards: fx,
        opener: fx,
        clock: fx,
        ring: fx,
        holders: fx,
        cluster: fx.cluster(),
    })
    .with_meter(MeterPorts {
        log: Arc::new(StorageMeterLog::new(md)),
        accept: Arc::new(accept),
        producers: None,
    });
    MetaHost::from_adapter(adapter, rt.handle().clone())
}

fn metering_rows(md: &MdMem) -> Vec<OutboxEvent> {
    md.rows_of::<OutboxEvent>()
        .into_iter()
        .filter(|e| e.r#type == event_type(EventClass::MeteringEvidence))
        .collect()
}

#[test]
fn s420_the_pinned_method_7_golden_appends_one_metering_evidence_row() {
    let rt = runtime();
    let fx = fixture(ASSIGNED);
    let md = md_store();
    let h = metered_host(fx, Arc::clone(&md), &rt);
    assert!(MetaServe::serves_meter(&h), "the host offers bit 14");
    let body = golden("append-meter-checkpoint-lb-capture");
    let neg = negotiated().with(Feature::META_METER_CHECKPOINT);
    let mut r = call(&h, envelope(7, body.clone()), neg, ASSIGNED);
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let answer = meta::take_response_body(&mut r, 7).unwrap();
    assert_eq!(
        wire::decode_append_meter_checkpoint_answer(&answer).unwrap(),
        AppendMeterCheckpointResult::Committed { commit_order: 1 }
    );
    let rows = metering_rows(&md);
    assert_eq!(rows.len(), 1, "one part, one row");
    let row = &rows[0];
    assert_eq!((row.partition, row.commit_order), (0, 1));
    assert_eq!(row.policy_generation, 4);
    // the oracle is the golden itself: its one part, byte for byte, and SEAM-25's decode of it
    let sent = wire::decode_append_meter_checkpoint(&body).unwrap();
    assert_eq!(row.data, sent.parts[0]);
    let Some(EvidenceBody::Counter(c)) = evidence::decode(&row.data).unwrap().body else {
        panic!("not a counter checkpoint");
    };
    assert_eq!(c.producer_id, vec![0x4D; 16]);
    assert_eq!((c.producer_kind, c.producer_index), (1, 7));
    assert_eq!((c.boot_epoch, c.seq), ((5 << 32) | 0x1234_ABCD, 1));
    assert_eq!((c.part, c.parts), (0, 1));
    // the resend (the lb's retry after a lost answer) is a duplicate of the first order, and writes nothing
    let mut r = call(&h, envelope(7, body), neg, ASSIGNED);
    assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{:?}", r.error);
    let answer = meta::take_response_body(&mut r, 7).unwrap();
    assert_eq!(
        wire::decode_append_meter_checkpoint_answer(&answer).unwrap(),
        AppendMeterCheckpointResult::Duplicate { commit_order: 1 }
    );
    assert_eq!(metering_rows(&md).len(), 1);
}

#[test]
fn s420_deny_method_7_without_bit_14_or_meter_ports() {
    let rt = runtime();
    let fx = fixture(ASSIGNED);
    let md = md_store();
    let h = metered_host(fx, Arc::clone(&md), &rt);
    let body = golden("append-meter-checkpoint-lb-capture");
    let _ = md.counts();
    // bit 14 not negotiated: refused by the envelope rule, before the host runs a transaction
    let r = call(&h, envelope(7, body.clone()), negotiated(), ASSIGNED);
    assert_eq!(r.status, RpcStatus::RequiredFeatureUnknown.to_wire());
    assert!(r.body.is_none());
    assert_eq!(md.counts(), (0, 0, 0), "no transaction began");
    assert!(metering_rows(&md).is_empty());
    // a host without meter ports (every product host): ERR_FEATURE_DISABLED, and it never offers bit 14
    let bare = host(fx, store(fx), &rt);
    assert!(!MetaServe::serves_meter(&bare));
    let r = call(
        &bare,
        envelope(7, body),
        negotiated().with(Feature::META_METER_CHECKPOINT),
        ASSIGNED,
    );
    assert_eq!(
        code(&r),
        Some(nv_stx_errors::err::ERR_FEATURE_DISABLED.get())
    );
    assert!(r.body.is_none());
}
