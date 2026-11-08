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
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_types::id::{CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope};

const P: u16 = 9;

/// The delivery port's double: answers from a script (then `Delivered`), and keeps what it was handed.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<(Delivery, &'static str)>>,
    seen: Mutex<Vec<CommittedEvent>>,
    /// The package the port names (`None`: the port records no span).
    package: Option<[u8; 32]>,
}

struct Port(Arc<Script>);

impl Deliver for Port {
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        self.0.seen.lock().unwrap().push(ev.clone());
        self.0
            .answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or((Delivery::Delivered, ACK))
    }

    fn package(&self) -> Option<[u8; 32]> {
        self.0.package
    }
}

const RETRY: (Delivery, &str) = (Delivery::Retry, "EXT_PROVIDER_UNAVAILABLE");
const TAKEN: (Delivery, &str) = (Delivery::Delivered, ACK);

fn feed() -> (CommittedFeed, Arc<Script>) {
    let s = Arc::new(Script::default());
    (
        CommittedFeed::new(Box::new(Port(s.clone())), Arc::default()),
        s,
    )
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
    s.answers.lock().unwrap().extend([TAKEN, RETRY]);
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

/// The broker-side class filter through the feed: the read answers only `object.committed`, and the cursor still
/// moves past every other class it skipped, before, between and after the delivered events.
#[test]
fn the_filtered_read_answers_only_object_committed_and_the_cursor_passes_what_it_skips() {
    let (mem, c) = (Mem::default(), ctx());
    let classes = [
        EventClass::AuditRequired,
        EventClass::ObjectCommitted,
        EventClass::GcHandoff,
        EventClass::AuditRequired,
        EventClass::ObjectCommitted,
        EventClass::ObjectCommitted,
        EventClass::AuditRequired,
        EventClass::GcHandoff,
    ];
    for (i, class) in classes.into_iter().enumerate() {
        let order = u64::try_from(i).unwrap() + 1;
        let data = if class == EventClass::ObjectCommitted {
            let commit = 0x30 + u8::try_from(order).unwrap();
            committed(format!("k{order}").as_bytes(), commit, order)
                .encode()
                .unwrap()
        } else {
            vec![0xAB; 4]
        };
        emitted(&mem, P, order, class, data);
    }
    let s0 = scope(&c);
    let read = |after: u64| {
        block_on(async {
            let mut t = mem
                .begin(&s0, TxnOptions::publication(s0.deadline()))
                .await
                .unwrap();
            t.outbox_class_after(P, after, MAX_OUTBOX_READ, EventClass::ObjectCommitted)
                .await
                .unwrap()
        })
    };
    // the read itself: only the committed events, and how far it went
    let page = read(0);
    let orders: Vec<u64> = page.events.iter().map(|(k, _)| k.commit_order).collect();
    assert_eq!((orders, page.through, page.more), (vec![2, 5, 6], 8, false));
    assert!(
        page.events
            .iter()
            .all(|(_, e)| e.r#type == event_type(EventClass::ObjectCommitted))
    );
    // a read of other classes only still reports how far it went (7 and 8 read, none answered)
    let other = read(6);
    assert_eq!((other.events.len(), other.through), (0, 8));
    // the feed: k5 is not taken, so the cursor stops right before it, past the skipped 3 and 4
    let (f, s) = feed();
    s.answers.lock().unwrap().extend([TAKEN, RETRY]);
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried), (1, 1));
    assert_eq!(keys(&s), vec![b"k2".to_vec(), b"k5".to_vec()]);
    assert_eq!(acked(&mem, &c), 4);
    // the next pass takes k5 and k6 and passes the trailing audit and gc.handoff events
    let run = block_on(f.run_once(&mem));
    assert_eq!(run.delivered, 2);
    assert_eq!(
        keys(&s),
        vec![
            b"k2".to_vec(),
            b"k5".to_vec(),
            b"k5".to_vec(),
            b"k6".to_vec()
        ]
    );
    assert_eq!(acked(&mem, &c), 8);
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

/// WP-D1-07 task 6 (SEAM-18 §3.14): each delivery through a provider is one `ext.hook` root line in the span spool,
/// naming hook `object.committed`, the package's release digest, a null binding generation, mode `async`, the outcome
/// and the commit as its correlation; a retried event writes a line per attempt, and nothing from the event's key,
/// bucket or metadata reaches a line. A port that names no package (no provider) writes none.
#[test]
fn each_delivery_through_a_provider_is_one_ext_hook_line_and_a_port_without_one_writes_none() {
    let mount = std::env::temp_dir().join(format!("nvstx-feed-spans-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mount);
    let file = crate::pools::spool::spool_dir(&mount).join(spans::SPAN_FILE);
    let (mem, c) = (Mem::default(), ctx());
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"secret-key", 0x31, 4).encode().unwrap(),
    );
    let s = Arc::new(Script {
        package: Some([0xd7; 32]),
        ..Script::default()
    });
    s.answers.lock().unwrap().extend([RETRY, TAKEN]);
    let sink = Arc::new(ExecSpans::default());
    sink.attach(&mount);
    let f = CommittedFeed::new(Box::new(Port(s.clone())), sink.clone());
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).retried, 1);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
    // the spool's writer thread writes queued lines; wait for it before reading the file
    sink.sync();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        !text.contains("secret-key") && !text.contains(&hex_str(b"secret-key")),
        "{text}"
    );
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    for (v, (outcome, status)) in lines
        .iter()
        .zip([("EXT_PROVIDER_UNAVAILABLE", "FAILED"), ("ack", "OK")])
    {
        assert_eq!(v["op"], "ext.hook");
        assert_eq!(v["status"], status);
        assert_eq!(v["correlation"], "31".repeat(16));
        assert_eq!(v["ext"]["hook"], "object.committed");
        assert_eq!(v["ext"]["package_digest"], "d7".repeat(32));
        assert!(v["ext"]["binding_generation"].is_null());
        assert_eq!(v["ext"]["mode"], "async");
        assert_eq!(v["ext"]["outcome"], outcome);
        assert!(v.get("request_id").is_none() && v.get("parent_span_id").is_none());
    }
    assert_ne!(lines[0]["span_id"], lines[1]["span_id"]);
    // a port with no provider: the event is delivered, and nothing is written
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k", 0x32, 1).encode().unwrap(),
    );
    let sink = Arc::new(ExecSpans::default());
    sink.attach(&mount);
    let bare = CommittedFeed::new(Box::new(Port(Arc::new(Script::default()))), sink.clone());
    bare.committed(&c, bucket(), P);
    assert_eq!(block_on(bare.run_once(&mem)).delivered, 1);
    sink.sync();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let _ = std::fs::remove_dir_all(&mount);
}

fn hex_str(b: &[u8]) -> String {
    String::from_utf8(hex(b)).unwrap()
}

/// WP-D1-07 task 3, interim (CT-EXT-43 functional half, the delivery side): with a bucket list, an unlisted bucket's
/// event is consumed with no provider call and no span (the empty plan, INV-EXT-38); a listed bucket's is delivered and
/// recorded as before.
#[test]
fn only_a_listed_bucket_s_events_reach_the_provider() {
    let mount = std::env::temp_dir().join(format!("nvstx-feed-only-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mount);
    let file = crate::pools::spool::spool_dir(&mount).join(spans::SPAN_FILE);
    let (mem, c) = (Mem::default(), ctx());
    // the double holds no bucket record, so the event names its bucket by the ID in hex (a valid bucket name)
    let name = hex_str(bucket().as_bytes());
    for (order, k) in [(1, b"k1"), (2, b"k2")] {
        emitted(
            &mem,
            P,
            order,
            EventClass::ObjectCommitted,
            committed(k, 0x40 + u8::try_from(order).unwrap(), 1)
                .encode()
                .unwrap(),
        );
    }
    let sink = Arc::new(ExecSpans::default());
    sink.attach(&mount);
    let feed_for = |names: &[&str]| {
        let port = Arc::new(Script {
            package: Some([0xd7; 32]),
            ..Script::default()
        });
        let only = GateBuckets::parse(&names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>())
            .unwrap();
        let f = CommittedFeed::new(Box::new(Port(port.clone())), sink.clone())
            .with_buckets(Some(Arc::new(only)));
        (f, port)
    };
    // unlisted: k1 is consumed, the provider is never called, nothing is written
    let (f, port) = feed_for(&["other-bucket"]);
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 2);
    assert!(port.seen.lock().unwrap().is_empty());
    assert_eq!(acked(&mem, &c), 2);
    sink.sync();
    assert!(
        std::fs::read_to_string(&file)
            .unwrap_or_default()
            .is_empty()
    );
    // listed: the next event reaches the provider, with its span
    emitted(
        &mem,
        P,
        3,
        EventClass::ObjectCommitted,
        committed(b"k3", 0x43, 1).encode().unwrap(),
    );
    let (f, port) = feed_for(&[name.as_str()]);
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
    assert_eq!(keys(&port), vec![b"k3".to_vec()]);
    assert_eq!(port.seen.lock().unwrap()[0].bucket, name.as_bytes());
    sink.sync();
    assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 1);
    let _ = std::fs::remove_dir_all(&mount);
}
