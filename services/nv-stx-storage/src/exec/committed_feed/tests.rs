//! The feed's run loop over the audit sealer's in-memory metadata double (test-only, never integration evidence; the
//! real-TiKV half is the bed). At least once: an event the observer did not take is delivered again on the next pass,
//! the cursor advances only past what was delivered, and other classes are consumed without a delivery.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;
use std::sync::Arc;

use nv_stx_metadata::authority::{OutboxEventKey, ambiguous_commit, conflict};
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_types::id::{CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope};

const P: u16 = 9;

/// The delivery port's double: answers from a script (then `Delivered`), and keeps what it was handed.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Delivery>>,
    seen: Mutex<Vec<CommittedEvent>>,
}

struct Port(Arc<Script>);

impl Deliver for Port {
    fn deliver(&self, ev: &CommittedEvent) -> Delivery {
        self.0.seen.lock().unwrap().push(ev.clone());
        self.0
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Delivery::Delivered)
    }
}

fn feed() -> (CommittedFeed, Arc<Script>) {
    let s = Arc::new(Script::default());
    (CommittedFeed::new(Box::new(Port(s.clone()))), s)
}

/// An outbox event of `class` at `order` of partition `p` carrying `data`, as `emit_all` writes it.
fn emitted(mem: &Mem, p: u16, order: u64, class: EventClass, data: Vec<u8>) {
    let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap() + 0x40; 16]).unwrap();
    let k = OutboxEventKey {
        partition: p,
        commit_order: order,
        event: id,
    };
    let e = OutboxEvent {
        id: id.as_bytes().to_vec(),
        r#type: event_type(class),
        time_ns: 1,
        partition: u32::from(p),
        commit_order: order,
        commit_id: Vec::new(),
        policy_generation: 1,
        trace_id: Vec::new(),
        data,
    };
    mem.outbox.lock().unwrap().insert((p, order), (k, e));
}

fn committed(key: &[u8], commit: u8, length: u64) -> Committed {
    Committed {
        bucket: bucket(),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        generation: InternalGenerationId::from_bytes([commit.wrapping_add(0x10); 16]).unwrap(),
        commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
        version_seq: 1,
        length,
    }
}

fn acked(mem: &Mem, c: &RequestContext) -> u64 {
    mem.get::<OutboxConsumer>(
        &scope(c),
        &OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition: P,
        },
    )
    .map_or(0, |r| r.acked_order)
}

fn keys(s: &Script) -> Vec<Vec<u8>> {
    s.seen
        .lock()
        .unwrap()
        .iter()
        .map(|e| e.key.clone())
        .collect()
}

#[test]
fn an_event_is_redelivered_until_taken_and_the_cursor_moves_only_past_delivered_events() {
    let (mem, c) = (Mem::default(), ctx());
    // the partition holds an audit event (consumed unseen), then two committed versions
    emitted(&mem, P, 1, EventClass::AuditRequired, vec![1; 8]);
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k1", 0x21, 5).encode().unwrap(),
    );
    emitted(
        &mem,
        P,
        3,
        EventClass::ObjectCommitted,
        committed(b"k2", 0x22, 7).encode().unwrap(),
    );
    let (f, s) = feed();
    // the first pass: k1 is taken, k2 is not (no provider, a timeout): the cursor stops after k1
    s.answers
        .lock()
        .unwrap()
        .extend([Delivery::Delivered, Delivery::Retry]);
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried, run.failed), (1, 1, 0));
    assert_eq!(keys(&s), vec![b"k1".to_vec(), b"k2".to_vec()]);
    assert_eq!(acked(&mem, &c), 2);
    // what the observer was handed: the event's own facts (no bucket record, no version row in the double: the
    // bucket ID in hex, no Content-Type or metadata), keyed by the commit
    let first = s.seen.lock().unwrap()[0].clone();
    assert_eq!(
        first,
        CommittedEvent {
            operation_id: u128::from_be_bytes([0x21; 16]),
            bucket: hex(bucket().as_bytes()),
            key: b"k1".to_vec(),
            size: 5,
            content_type: Vec::new(),
            user_metadata: Vec::new(),
        }
    );
    // the next pass (no new PUT): k2 again, now taken; k1 is never delivered twice
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
    assert_eq!(
        keys(&s),
        vec![b"k1".to_vec(), b"k2".to_vec(), b"k2".to_vec()]
    );
    assert_eq!(acked(&mem, &c), 3);
    // drained: a further note delivers nothing again
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!(run, FeedRun::default());
    assert_eq!(keys(&s).len(), 3);
}

#[test]
fn a_payload_that_does_not_decode_is_consumed_and_the_next_event_still_delivered() {
    let (mem, c) = (Mem::default(), ctx());
    emitted(&mem, P, 1, EventClass::ObjectCommitted, vec![0xFF; 3]);
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k", 0x23, 1).encode().unwrap(),
    );
    let (f, s) = feed();
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
    assert_eq!(keys(&s), vec![b"k".to_vec()]);
    assert_eq!(acked(&mem, &c), 2);
}

#[test]
fn a_publish_that_may_have_committed_queues_its_namespace_and_a_refused_one_queues_nothing() {
    let (mem, c) = (Mem::default(), ctx());
    let (f, s) = feed();
    // prime the namespace, then drain it
    f.committed(&c, bucket(), P);
    let _ = block_on(f.run_once(&mem));
    let _ = mem.counts();
    // a commit whose answer was lost (it names a reconcile): its event is delivered with no `committed` call
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"lost", 0x24, 2).encode().unwrap(),
    );
    f.publish_failed(
        &c,
        bucket(),
        &ambiguous_commit(&CommitId::from_bytes([0x24; 16]).unwrap()),
    );
    let run = block_on(f.run_once(&mem));
    assert_eq!(run.delivered, 1);
    assert_eq!(keys(&s), vec![b"lost".to_vec()]);
    let _ = mem.counts();
    // a refused publication committed nothing: nothing queued, nothing begun
    f.publish_failed(&c, bucket(), &conflict());
    assert_eq!(block_on(f.run_once(&mem)), FeedRun::default());
    assert_eq!(mem.counts(), (0, 0, 0));
}
