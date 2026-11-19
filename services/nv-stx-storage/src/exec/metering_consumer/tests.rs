//! WP-D3-02 task 2 over the audit sealer's in-memory metadata double (test-only, never integration evidence): the
//! start-time registration of `cp023.metering` and what it is served (CT-MD-57's class rule, as
//! `ct_md_57_a_consumer_is_served_only_classes_it_registered` in nv-stx-metadata, here through the registered row).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::authority::{
    GuardedTxn, MarkerPut, MetadataAuthority, OUTBOX_PARTITIONS, OutboxConsumerKey, OutboxEventKey,
    RecordKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent, event_type};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::id::OutboxEventId;

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope};

/// The double as the start-time store: each partition's row through `GuardedTxn::register_outbox_consumer` (the
/// rule CP-019's bed pass shares), 128 rows per transaction as the bed pass commits them.
struct OnMem<'a>(&'a Mem);

impl StartRegister for OnMem<'_> {
    async fn register_consumer(
        &self,
        ns: &NamespaceScope,
        consumer: &str,
        mandatory: bool,
        classes: &[EventClass],
        updated_ns: i64,
    ) -> Result<usize, NvStxError> {
        {
            let c = ctx();
            assert_eq!(
                c.scope(),
                ns,
                "the double serves the fixture namespace only"
            );
            let s = scope(&c);
            let mut written = 0usize;
            for half in [0..128u16, 128..OUTBOX_PARTITIONS] {
                let mut t = self
                    .0
                    .begin(&s, TxnOptions::publication(s.deadline()))
                    .await?;
                for partition in half {
                    let ck = OutboxConsumerKey {
                        consumer_id: consumer.into(),
                        partition,
                    };
                    if t.register_outbox_consumer(&ck, mandatory, classes, updated_ns)
                        .await?
                    {
                        written += 1;
                    }
                }
                let marker = PublicationMarker {
                    commit_id: vec![0x3C; 16],
                    outcome: MarkerOutcome::Committed as i32,
                    bucket_id: crate::exec::audit_sealer::run_tests::bucket()
                        .as_bytes()
                        .to_vec(),
                    key: b"metering-consumer-test".to_vec(),
                    generation: vec![0x3D; 16],
                    expires_after_ns: 0,
                };
                commit_placed(t, MarkerPut::standalone, marker).await?;
            }
            Ok(written)
        }
    }
}

fn row(mem: &Mem, partition: u16) -> Option<OutboxConsumer> {
    let c = ctx();
    mem.get::<OutboxConsumer>(
        &scope(&c),
        &OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition,
        },
    )
}

fn event_of(mem: &Mem, order: u64, class: EventClass) {
    let mut id = [0x51; 16];
    id[8..].copy_from_slice(&order.to_be_bytes());
    let id = OutboxEventId::from_bytes(id).unwrap();
    let k = OutboxEventKey {
        partition: 0,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        bytes_through: None,
        id: id.as_bytes().to_vec(),
        r#type: event_type(class),
        time_ns: 1,
        partition: 0,
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data: vec![2; 8],
    };
    mem.outbox.lock().unwrap().insert((0, order), (k, e));
}

/// The start registers `cp023.metering` (mandatory, `metering.evidence` only, cursor 0, fence 1) in every partition,
/// and a second start writes nothing and keeps a cursor that moved (a restart never replays CP-023's feed).
#[test]
fn the_start_registers_the_metering_consumer_in_every_partition_once() {
    let mem = Mem::default();
    let ns = *ctx().scope();
    let n = block_on(register_at_start(&OnMem(&mem), &[ns], 7)).unwrap();
    assert_eq!(n, usize::from(OUTBOX_PARTITIONS));
    for p in [0, 1, 127, 128, OUTBOX_PARTITIONS - 1] {
        let r = row(&mem, p).expect("every partition has its row");
        assert_eq!(
            (
                r.consumer_id.as_str(),
                r.mandatory,
                r.class_filter.clone(),
                r.acked_order,
                r.consumer_fence
            ),
            (CONSUMER, true, vec!["metering.evidence".to_string()], 0, 1)
        );
    }
    // CP-023 has read partition 0 through order 9; a restart keeps it
    let c = ctx();
    let s = scope(&c);
    let ck = OutboxConsumerKey {
        consumer_id: CONSUMER.into(),
        partition: 0,
    };
    let key = ck.encode(&s).unwrap();
    let mut body = Vec::new();
    nv_stx_metadata::authority::Record::encode_body(
        &OutboxConsumer {
            acked_order: 9,
            ..row(&mem, 0).unwrap()
        },
        &mut body,
    )
    .unwrap();
    mem.rows.lock().unwrap().insert(key, (2, body));
    assert_eq!(
        block_on(register_at_start(&OnMem(&mem), &[ns], 8)).unwrap(),
        0
    );
    assert_eq!(row(&mem, 0).unwrap().acked_order, 9);
}

/// CT-MD-57 through the registered row. ALLOW: `cp023.metering` reading by default is served only the
/// `metering.evidence` events of its partition, with the whole read as `through`. DENY: asking for an object event is
/// `MD_SCOPE_VIOLATION`, refused on the registration before the outbox is read.
#[test]
fn the_metering_consumer_is_served_only_metering_evidence() {
    let mem = Mem::default();
    block_on(register_at_start(&OnMem(&mem), &[*ctx().scope()], 7)).unwrap();
    event_of(&mem, 1, EventClass::ObjectCommitted);
    event_of(&mem, 2, EventClass::MeteringEvidence);
    event_of(&mem, 3, EventClass::AuditRequired);
    event_of(&mem, 4, EventClass::MeteringEvidence);
    event_of(&mem, 5, EventClass::GcHandoff);
    let c = ctx();
    let s = scope(&c);
    let ck = OutboxConsumerKey {
        consumer_id: CONSUMER.into(),
        partition: 0,
    };
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let page = t
            .outbox_consumer_after(&ck, &[], 10)
            .await
            .unwrap()
            .expect("registered");
        assert_eq!(page.acked, 0);
        let served: Vec<(u64, String)> = page
            .page
            .events
            .iter()
            .map(|(k, e)| (k.commit_order, e.r#type.clone()))
            .collect();
        let metering = event_type(EventClass::MeteringEvidence);
        assert_eq!(served, vec![(2, metering.clone()), (4, metering)]);
        assert_eq!(page.page.through, 5);
        for asked in [
            vec![EventClass::ObjectCommitted],
            vec![EventClass::MeteringEvidence, EventClass::AuditRequired],
        ] {
            assert_eq!(
                t.outbox_consumer_after(&ck, &asked, 10)
                    .await
                    .unwrap_err()
                    .code(),
                nv_stx_errors::md::MD_SCOPE_VIOLATION
            );
        }
        t.rollback().await.unwrap();
    });
}

/// The store a start cannot register with: every registration is refused.
struct Refuses;

impl StartRegister for Refuses {
    async fn register_consumer(
        &self,
        _ns: &NamespaceScope,
        _consumer: &str,
        _mandatory: bool,
        _classes: &[EventClass],
        _updated_ns: i64,
    ) -> Result<usize, NvStxError> {
        Err(NvStxError::builder(nv_stx_errors::md::MD_CONFLICT).build())
    }
}

/// S4.19 (the XO's ruling of 19 November 2026): with `metering_enabled = true` a start registers `cp023.metering`
/// through the one start helper both starts call. ALLOW: the store takes it, the start goes on and every partition has
/// the row. DENY: the store refuses it, the start is refused (exit 70), never served without the retention hold.
#[test]
fn s419_metering_on_registers_the_consumer_or_refuses_the_start() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mem = Mem::default();
    let ns = *ctx().scope();
    rt.block_on(crate::serve::register_metering_consumer_at_start(
        &OnMem(&mem),
        &[ns],
    ))
    .expect("the store takes the registration: the start goes on");
    assert!(row(&mem, 0).is_some() && row(&mem, OUTBOX_PARTITIONS - 1).is_some());
    let refused = rt.block_on(crate::serve::register_metering_consumer_at_start(
        &Refuses,
        &[ns],
    ));
    assert!(
        matches!(&refused, Err(crate::serve::StartError::Internal(s)) if s.contains("metering consumer")),
        "a refused registration must refuse the start: {refused:?}"
    );
}

/// S4.19: the product start registers `cp023.metering` only when `metering_enabled` is on (absent: on in a product
/// build since S4.20, the XO's ruling of 19 November 2026), and before it builds the exec host, so nothing is served before the hold; the `?`
/// refuses the start on a failure. Reads the start's source (the product start needs a live PD to run).
#[test]
fn s419_the_product_start_registers_only_with_metering_on_and_before_the_exec_host() {
    let src = include_str!("../../serve.rs");
    let host = src
        .find("crate::exec::serve::ExecHost::product(")
        .expect("the product start builds its exec host");
    let gate = src[..host]
        .rfind("if cfg.metering_enabled {")
        .expect("the product start gates the registration on the switch");
    let call = src[gate..host]
        .find("register_metering_consumer_at_start(authority.authority(), &namespaces).await?;")
        .expect("the registration runs inside the gate, before the exec host, and refuses the start on failure");
    assert!(gate + call < host);
}
