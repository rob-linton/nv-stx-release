//! The feed's run loop over the audit sealer's in-memory metadata double (test-only, never integration evidence; the
//! real-TiKV half is the bed). At least once: an event the observer did not take is delivered again on a pass after its `ext.job` backoff,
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
use crate::exec::jobs::test_audit_node;
use nv_stx_telemetry::audit::proto::{ExtJobFinished, audit_details::Details};

const P: u16 = 9;

/// The delivery port's double: answers from a script (then `Delivered`), and keeps what it was handed.
#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<(Delivery, &'static str)>>,
    seen: Mutex<Vec<CommittedEvent>>,
    /// The package the port names (`None`: the port records no span).
    package: Option<[u8; 32]>,
    /// Run once, inside the next delivery (while the delivery's job is `running`).
    during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// (WP-D2-05 slice 1) The output each next delivery answers with (none once empty).
    outputs: Mutex<VecDeque<DerivedOutput>>,
}

struct Port(Arc<Script>);

impl Deliver for Port {
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        self.0.seen.lock().unwrap().push(ev.clone());
        let during = self.0.during.lock().unwrap().take();
        if let Some(f) = during {
            f();
        }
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

    fn deliver_output(
        &self,
        ev: &CommittedEvent,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        let (d, o) = self.deliver(ev);
        (d, o, self.0.outputs.lock().unwrap().pop_front())
    }
}

const RETRY: (Delivery, &str) = (Delivery::Retry, "EXT_PROVIDER_UNAVAILABLE");
const TAKEN: (Delivery, &str) = (Delivery::Delivered, ACK);

fn feed() -> (CommittedFeed, Arc<Script>) {
    let s = Arc::new(Script::default());
    (
        CommittedFeed::new(
            Box::new(Port(s.clone())),
            Arc::default(),
            crate::stamp::tests::ANY,
        ),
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
        bytes_through: None,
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
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(80_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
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
    let f = f.with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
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
            generation: [0x31; 16],
            bucket_id: bucket(),
            binding: None,
            namespace: *c.scope().namespace.as_bytes(),
            // (S4.7) no version row in the double: no invoking principal
            invoker: None,
            // (S3.9 slice 2) no version row: the event's own sequence, kind unknown
            version_seq: 1,
            version_kind: 0,
        }
    );
    // the next pass (no new PUT), once k2's `ext.job` backoff (at most 1.2 s) is due: k2 again, now taken; k1 is
    // never delivered twice
    NOW.fetch_add(1_200, std::sync::atomic::Ordering::SeqCst);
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
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(85_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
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
    let f = f.with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    s.answers.lock().unwrap().extend([TAKEN, RETRY]);
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried), (1, 1));
    assert_eq!(keys(&s), vec![b"k2".to_vec(), b"k5".to_vec()]);
    assert_eq!(acked(&mem, &c), 4);
    // the next pass, once k5's `ext.job` backoff (at most 1.2 s) is due, takes k5 and k6 and passes the trailing audit
    // and gc.handoff events
    NOW.fetch_add(1_200, std::sync::atomic::Ordering::SeqCst);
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
#[cfg(feature = "bed-config-source")]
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
    sink.attach(&mount, crate::exec::spans::SPAN_FILE_CAP);
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(90_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    let f = CommittedFeed::new(
        Box::new(Port(s.clone())),
        sink.clone(),
        crate::stamp::tests::ANY,
    )
    .with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    f.committed(&c, bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).retried, 1);
    // the retry, once its `ext.job` backoff (at most 1.2 s) is due
    NOW.fetch_add(1_200, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
    // the spool is written by its writer thread (#1110): wait for the queued lines before reading the file
    sink.sync();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        !text.contains("secret-key") && !text.contains(&hex_str(b"secret-key")),
        "{text}"
    );
    let all: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect();
    // S3.7 (WP-D2-07 task 1): each attempt's lease steps are `ext.job.<step>` lines beside its delivery line
    let (lines, steps): (Vec<_>, Vec<_>) = all.into_iter().partition(|v| v["op"] == "ext.hook");
    assert_eq!(lines.len(), 2, "{text}");
    let ops: Vec<&str> = steps.iter().map(|v| v["op"].as_str().unwrap()).collect();
    let attempt_ops = [
        "ext.job.lease",
        "ext.job.heartbeat",
        "ext.job.checkpoint",
        "ext.job.finish",
    ];
    assert_eq!(ops, [attempt_ops, attempt_ops].concat(), "{text}");
    for (i, v) in steps.iter().enumerate() {
        // the step names the attempt's job and lease, as its delivery line does, and was asked for by the feed
        let hook = &lines[i / attempt_ops.len()]["ext"];
        assert_eq!(v["job"]["job_id"], hook["job_id"], "{v}");
        assert_eq!(v["job"]["lease_fence"], hook["lease_fence"], "{v}");
        assert_eq!(v["job"]["attempt"], hook["attempt"], "{v}");
        assert_eq!(v["job"]["by"], "feed");
        assert_eq!(v["status"], "OK");
        assert!(v.get("code").is_none(), "{v}");
        assert_eq!(v["version_generation"], "41".repeat(16));
        assert_eq!(v["correlation"], "31".repeat(16));
        assert!(
            v.get("request_id").is_none() && v.get("ext").is_none(),
            "{v}"
        );
    }
    for (v, (outcome, status)) in lines
        .iter()
        .zip([("EXT_PROVIDER_UNAVAILABLE", "FAILED"), ("ack", "OK")])
    {
        assert_eq!(v["op"], "ext.hook");
        assert_eq!(v["status"], status);
        assert_eq!(v["correlation"], "31".repeat(16));
        // S3.7: the delivered version (commit 0x31's generation, 0x41), the join to its PUT's publication line
        assert_eq!(v["version_generation"], "41".repeat(16));
        assert_eq!(v["ext"]["hook"], "object.committed");
        assert_eq!(v["ext"]["package_digest"], "d7".repeat(32));
        assert!(v["ext"]["binding_generation"].is_null());
        assert_eq!(v["ext"]["mode"], "async");
        assert_eq!(v["ext"]["outcome"], outcome);
        assert!(v.get("request_id").is_none() && v.get("parent_span_id").is_none());
        // S3.7 (WP-D2-07 task 4): the job and the lease the attempt ran under
        let job = v["ext"]["job_id"].as_str().unwrap();
        assert!(job.parse::<nv_stx_types::id::JobId>().is_ok(), "{job}");
        assert!(
            v["ext"]["lease_fence"].is_u64() && v["ext"]["attempt"].is_u64(),
            "{v}"
        );
    }
    assert_ne!(lines[0]["span_id"], lines[1]["span_id"]);
    // one event, one job: the retry is the same job under a later attempt
    assert_eq!(lines[0]["ext"]["job_id"], lines[1]["ext"]["job_id"]);
    assert!(
        lines[1]["ext"]["attempt"].as_u64() > lines[0]["ext"]["attempt"].as_u64(),
        "{text}"
    );
    // a port with no provider: the event is delivered, and nothing is written
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"k", 0x32, 1).encode().unwrap(),
    );
    let sink = Arc::new(ExecSpans::default());
    sink.attach(&mount, crate::exec::spans::SPAN_FILE_CAP);
    let bare = CommittedFeed::new(
        Box::new(Port(Arc::new(Script::default()))),
        sink.clone(),
        crate::stamp::tests::ANY,
    );
    bare.committed(&c, bucket(), P);
    assert_eq!(block_on(bare.run_once(&mem)).delivered, 1);
    // synced first, so "no new line" is not read before a line could land
    sink.sync();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let _ = std::fs::remove_dir_all(&mount);
}

/// S3.7 (WP-D2-07 task 3; SEAM-20 §3.28 `ext.outbox.duplicate`, CT-ERR-30 functional half): an armed event is
/// delivered a second time after the events behind it, and the job feed applies it once: the duplicate finds the
/// event's job ended and calls no provider. PRESERVE: an unarmed key is delivered once, and an unarmed feed delivers no
/// duplicate; the cursor moves past both events either way.
#[cfg(feature = "dev-failpoints")]
#[test]
fn an_armed_outbox_duplicate_is_delivered_again_and_applied_once() {
    let run = |armed: bool| {
        let (mem, c) = (Mem::default(), ctx());
        for (order, k) in [(1, &b"dup/a"[..]), (2, &b"k2"[..])] {
            emitted(
                &mem,
                P,
                order,
                EventClass::ObjectCommitted,
                committed(k, 0x50 + u8::try_from(order).unwrap(), 1)
                    .encode()
                    .unwrap(),
            );
        }
        let (f, s) = feed();
        let f = if armed {
            f.with_duplicates(crate::exec::failpoint::outbox_duplicates(
                "io.w7.after_ack=x/, ext.outbox.duplicate=dup/",
            ))
        } else {
            f
        };
        s.answers.lock().unwrap().extend([TAKEN, TAKEN, TAKEN]);
        f.committed(&c, bucket(), P);
        let r = block_on(f.run_once(&mem));
        (r, keys(&s), acked(&mem, &c))
    };
    let (r, seen, acked_to) = run(true);
    assert_eq!((r.delivered, r.duplicated), (2, 1), "{r:?}");
    // applied once: the provider saw each event once, in commit order
    assert_eq!(seen, [b"dup/a".to_vec(), b"k2".to_vec()]);
    assert_eq!(acked_to, 2);
    let (r, seen, acked_to) = run(false);
    assert_eq!((r.delivered, r.duplicated), (2, 0), "{r:?}");
    assert_eq!(seen, [b"dup/a".to_vec(), b"k2".to_vec()]);
    assert_eq!(acked_to, 2);
}

/// S3.7 (WP-D2-07 task 3): `ext.outbox.duplicate=<prefix>` items arm the feed, an empty prefix arms nothing, and the
/// W6/W7 parser leaves the feed's item alone (so it is never logged as an unknown point there).
#[cfg(feature = "dev-failpoints")]
#[test]
fn the_outbox_duplicate_failpoint_parses_its_own_items_only() {
    use crate::exec::failpoint::{Failpoints, outbox_duplicates};
    assert_eq!(
        outbox_duplicates("ext.outbox.duplicate=a/, io.w6.before_commit=x, ext.outbox.duplicate=b"),
        [b"a/".to_vec(), b"b".to_vec()]
    );
    assert!(outbox_duplicates("ext.outbox.duplicate=, ext.outbox.duplicate").is_empty());
    assert!(outbox_duplicates("io.w6.before_commit=x").is_empty());
    assert!(!Failpoints::parse("ext.outbox.duplicate=a/").armed());
}

fn hex_str(b: &[u8]) -> String {
    String::from_utf8(hex(b)).unwrap()
}

/// WP-D1-07 task 3, interim (CT-EXT-43 functional half, the delivery side): with a bucket list, an unlisted bucket's
/// event is consumed with no provider call and no span (the empty plan, INV-EXT-38); a listed bucket's is delivered and
/// recorded as before.
#[cfg(feature = "bed-config-source")]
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
    sink.attach(&mount, crate::exec::spans::SPAN_FILE_CAP);
    let feed_for = |names: &[&str]| {
        let port = Arc::new(Script {
            package: Some([0xd7; 32]),
            ..Script::default()
        });
        let only = GateBuckets::parse(&names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>())
            .unwrap();
        let f = CommittedFeed::new(
            Box::new(Port(port.clone())),
            sink.clone(),
            crate::stamp::tests::ANY,
        )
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
    // one delivery line, and (S3.7, WP-D2-07 task 1) its job's four lease steps: lease, heartbeat, checkpoint, finish
    let text = std::fs::read_to_string(&file).unwrap();
    let count = |op: &str| text.lines().filter(|l| l.contains(op)).count();
    assert_eq!(
        (
            count("\"op\":\"ext.hook\""),
            count("\"op\":\"ext.job."),
            text.lines().count()
        ),
        (1, 4, 5),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&mount);
}

/// WP-D1-07 task 3 part 2: a bucket's stored binding records decide its `object.committed` events before the list.
/// ALLOW: an active observer pinned to the feed's release receives an unlisted bucket's event; a disabled one consumes
/// the next event with no provider call. DENY: an observer pinned to another release holds the event (no call, the
/// cursor stays) until its binding changes; it is never dropped (SEAM-16 INV-EXT-18, INV-EXT-39).
#[test]
fn the_bucket_s_binding_records_decide_its_events_before_the_list() {
    use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        BindingSetHead, DesiredState, DisableMode, EffectiveState, HookMode, PluginBinding,
        Subscription,
    };
    use nv_stx_types::id::BindingId;
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(90_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    const DEV: [u8; 32] = [0xD1; 32];
    const OTHER: [u8; 32] = [0x07; 32];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let store = |k: Vec<u8>, body: Vec<u8>| {
        mem.rows.lock().unwrap().insert(k, (1, body));
    };
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 1,
    }
    .encode_body(&mut head)
    .unwrap();
    store(PluginBindingKey::head(bucket()).encode(&s).unwrap(), head);
    // the bucket's one binding: an `object.committed` observer pinned to `release`, in the given states
    let observe = |release: [u8; 32], (d, m): (DesiredState, i32), e: EffectiveState| {
        let b = PluginBinding {
            binding_id: vec![1; 16],
            generation: 1,
            bucket_id: bucket().as_bytes().to_vec(),
            installation_id: vec![0x55; 16],
            installation_generation: 1,
            release_digest: release.to_vec(),
            schema_digest: vec![0xCD; 32],
            desired_state: d as i32,
            disable_mode: m,
            effective_state: e as i32,
            reason: 0,
            subscriptions: vec![Subscription {
                hook: 8,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            }],
            order: 1,
            output: None,
            created_by: None,
            settings: None,
        };
        let mut body = Vec::new();
        b.encode_body(&mut body).unwrap();
        let k = PluginBindingKey::binding(bucket(), BindingId::from_bytes([1; 16]).unwrap(), 1)
            .unwrap();
        store(k.encode(&s).unwrap(), body);
    };
    let enabled = (DesiredState::Enabled, 0);
    let commit = |order: u64, k: &[u8]| {
        emitted(
            &mem,
            P,
            order,
            EventClass::ObjectCommitted,
            committed(k, 0x50 + u8::try_from(order).unwrap(), 1)
                .encode()
                .unwrap(),
        );
    };
    let port = Arc::new(Script {
        package: Some(DEV),
        ..Script::default()
    });
    // the list names another bucket only: without records, this bucket's events would be consumed undelivered
    let only = GateBuckets::parse(&["other-bucket".to_string()]).unwrap();
    let f = CommittedFeed::new(
        Box::new(Port(port.clone())),
        Arc::default(),
        crate::stamp::tests::ANY,
    )
    .with_buckets(Some(Arc::new(only)))
    .with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    // ALLOW: the records win over the list: an active observer on this release receives k1
    observe(DEV, enabled, EffectiveState::Active);
    commit(1, b"k1");
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.skipped, run.retried), (1, 0, 0));
    assert_eq!(keys(&port), vec![b"k1".to_vec()]);
    assert_eq!(acked(&mem, &c), 1);
    // DENY: the observer pinned to another release: k2 is held, with no provider call and no cursor move
    observe(OTHER, enabled, EffectiveState::Active);
    commit(2, b"k2");
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.skipped, run.retried), (0, 0, 1));
    assert_eq!(keys(&port).len(), 1);
    assert_eq!(acked(&mem, &c), 1);
    // ALLOW (consumed): the binding disabled, k2 is consumed with no provider call and the cursor passes it
    observe(
        OTHER,
        (DesiredState::Disabled, DisableMode::Drain as i32),
        EffectiveState::Disabled,
    );
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.skipped, run.retried), (0, 1, 0));
    assert_eq!(keys(&port).len(), 1);
    assert_eq!(acked(&mem, &c), 2);
}

/// CT-AUZ-34 (operator Q11), self-trigger across buckets (SEAM-16 INV-EXT-35): bucket B holds its own active
/// `object.committed` observer. DENY: a derived output another bucket's job published into B (a payload-v2 event, the
/// existing origin marker, whichever bucket's binding wrote it) never fires B's binding: no provider call, consumed.
/// ALLOW: a client's own object in B at the same key shape is delivered to B's binding.
#[test]
fn ct_auz_34_a_derived_output_in_a_second_bucket_never_fires_its_bindings() {
    use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    use nv_stx_types::id::BindingId;
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(90_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    const DEV: [u8; 32] = [0xD1; 32];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let store = |k: Vec<u8>, body: Vec<u8>| {
        mem.rows.lock().unwrap().insert(k, (1, body));
    };
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 1,
    }
    .encode_body(&mut head)
    .unwrap();
    store(PluginBindingKey::head(bucket()).encode(&s).unwrap(), head);
    // B's own binding: an active `object.committed` observer pinned to the feed's release
    let b = PluginBinding {
        binding_id: vec![2; 16],
        generation: 1,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: DEV.to_vec(),
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        output: None,
        created_by: None,
        settings: None,
    };
    let mut body = Vec::new();
    b.encode_body(&mut body).unwrap();
    let k =
        PluginBindingKey::binding(bucket(), BindingId::from_bytes([2; 16]).unwrap(), 1).unwrap();
    store(k.encode(&s).unwrap(), body);
    // the derived output another bucket's job published into B, then a client's own object in B
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b".nvstx-derived/src.jpg.json", 0x51, 5)
            .encode_derived()
            .unwrap(),
    );
    emitted(
        &mem,
        P,
        2,
        EventClass::ObjectCommitted,
        committed(b"photos/b.jpg", 0x52, 5).encode().unwrap(),
    );
    let port = Arc::new(Script {
        package: Some(DEV),
        ..Script::default()
    });
    let f = CommittedFeed::new(
        Box::new(Port(port.clone())),
        Arc::default(),
        crate::stamp::tests::ANY,
    )
    .with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!(
        run.delivered, 1,
        "only the client's object fires B's binding"
    );
    assert_eq!(
        keys(&port),
        vec![b"photos/b.jpg".to_vec()],
        "DENY: the derived output reached no worker"
    );
    assert_eq!(
        acked(&mem, &c),
        2,
        "the derived event is consumed, never held"
    );
}

/// S4.23 slice 1b, the product path: the feed's worker port (`WorkerDeliver` over the supervised gate) launches the
/// worker of the bucket's own binding with the binding's stored settings in `HELLO_ACK`, here CP-001's
/// `{"key_prefix":"in/"}`, and delivers `in/a` and `out/a` to that one worker (CP-001's own filter then builds the
/// event for `in/a` only, `plugins/cp-001-notifications`). The binding's next generation, with new settings, gets a
/// fresh worker launched with them (never the old one).
#[cfg(feature = "dev-worker")]
#[test]
fn s423_the_worker_port_launches_the_buckets_binding_with_its_settings() {
    use nv_stx_extension::supervisor::{
        BindingConfigOffer, LiveWorker, ObservedObject, SupervisedGate, WorkerKey, WorkerLauncher,
    };
    use nv_stx_extension_api::dispatch::MetadataView;
    use nv_stx_extension_api::hooks::{GateOutcome, HookId};
    use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    use nv_stx_types::id::BindingId;
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(95_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    const DEV: [u8; 32] = [0xD1; 32];
    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;
    struct W(Seen);
    impl LiveWorker for W {
        fn digest(&self) -> [u8; 32] {
            DEV
        }
        fn pid(&self) -> i32 {
            7
        }
        fn gate(
            &mut self,
            _: HookId,
            _: MetadataView<'_>,
            _: Duration,
        ) -> Result<GateOutcome, ExtError> {
            Ok(GateOutcome::Continue)
        }
        fn observe(
            &mut self,
            _: HookId,
            object: ObservedObject<'_>,
            _: Duration,
            _: Option<&dyn JobLease>,
        ) -> Result<(), ExtError> {
            self.0.lock().unwrap().push(object.key.to_vec());
            Ok(())
        }
        fn kill(&mut self) {}
    }
    /// Records each launch's key and settings; refuses settings the broker would refuse, as the real launchers do.
    struct L {
        launches: Mutex<Vec<(WorkerKey, Vec<u8>)>>,
        seen: Seen,
    }
    struct H(Arc<L>);
    impl WorkerLauncher for H {
        fn launch(
            &self,
            key: &WorkerKey,
            config: &BindingConfigOffer,
        ) -> Result<Box<dyn LiveWorker>, ExtError> {
            config.check().map_err(|_| ExtError::ProviderUnavailable)?;
            self.0
                .launches
                .lock()
                .unwrap()
                .push((*key, config.settings_json.clone()));
            Ok(Box::new(W(self.0.seen.clone())))
        }
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let store = |k: Vec<u8>, body: Vec<u8>| {
        mem.rows.lock().unwrap().insert(k, (1, body));
    };
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 1,
    }
    .encode_body(&mut head)
    .unwrap();
    store(PluginBindingKey::head(bucket()).encode(&s).unwrap(), head);
    let bind = |generation: u64, settings: &[u8]| {
        let b = PluginBinding {
            binding_id: vec![1; 16],
            generation,
            bucket_id: bucket().as_bytes().to_vec(),
            installation_id: vec![0x55; 16],
            installation_generation: 1,
            release_digest: DEV.to_vec(),
            schema_digest: vec![0xCD; 32],
            desired_state: DesiredState::Enabled as i32,
            disable_mode: 0,
            effective_state: EffectiveState::Active as i32,
            reason: 0,
            subscriptions: vec![Subscription {
                hook: 8,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            }],
            order: 1,
            output: None,
            created_by: None,
            settings: Some(settings.to_vec()),
        };
        let mut body = Vec::new();
        b.encode_body(&mut body).unwrap();
        // one binding at a time: the previous generation's row goes
        if generation > 1 {
            let old = PluginBindingKey::binding(
                bucket(),
                BindingId::from_bytes([1; 16]).unwrap(),
                generation - 1,
            )
            .unwrap();
            mem.rows.lock().unwrap().remove(&old.encode(&s).unwrap());
        }
        let k = PluginBindingKey::binding(
            bucket(),
            BindingId::from_bytes([1; 16]).unwrap(),
            generation,
        )
        .unwrap();
        store(k.encode(&s).unwrap(), body);
    };
    let commit = |order: u64, k: &[u8]| {
        emitted(
            &mem,
            P,
            order,
            EventClass::ObjectCommitted,
            committed(k, 0x60 + u8::try_from(order).unwrap(), 1)
                .encode()
                .unwrap(),
        );
    };
    let launcher = Arc::new(L {
        launches: Mutex::default(),
        seen: Arc::default(),
    });
    // the port's own key: the fixed dev binding, which a bucket with records never uses
    let gate = Arc::new(SupervisedGate::new(
        H(launcher.clone()),
        WorkerKey {
            binding: [0; 16],
            generation: 1,
            digest: DEV,
            namespace: None,
        },
    ));
    let port = WorkerDeliver::new(gate, DEV).unwrap();
    // S3.7 (WP-D2-07 task 4): a spool, so each delivery's `ext.hook` line can be read for its binding generation
    let mount = std::env::temp_dir().join(format!("nvstx-feed-bound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&mount);
    let file = crate::pools::spool::spool_dir(&mount).join(spans::SPAN_FILE);
    let sink = Arc::new(ExecSpans::default());
    sink.attach(&mount, crate::exec::spans::SPAN_FILE_CAP);
    let f = CommittedFeed::new(Box::new(port), sink.clone(), crate::stamp::tests::ANY)
        .with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    // ALLOW: the binding's settings reach the one launch, under the binding's own key
    bind(1, br#"{"key_prefix":"in/"}"#);
    commit(1, b"in/a");
    commit(2, b"out/a");
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried), (2, 0));
    assert_eq!(
        *launcher.launches.lock().unwrap(),
        vec![(
            WorkerKey {
                binding: [1; 16],
                generation: 1,
                digest: DEV,
                // S4.23 piece B: the namespace whose outbox the event came from reaches the launch
                namespace: Some(*c.scope().namespace.as_bytes()),
            },
            br#"{"key_prefix":"in/"}"#.to_vec()
        )]
    );
    assert_eq!(
        *launcher.seen.lock().unwrap(),
        vec![b"in/a".to_vec(), b"out/a".to_vec()]
    );
    assert_eq!(acked(&mem, &c), 2);
    // the binding's next generation with new settings: a fresh worker under the new key, with the new settings (the
    // first worker never serves them). Settings that are not one canonical JSON object never reach here: the record
    // codec refuses them (MD_VALUE_MALFORMED), so the page fails and its events are held
    bind(2, br#"{"key_suffix":".jpg"}"#);
    commit(3, b"in/b.jpg");
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried), (1, 0));
    assert_eq!(
        launcher.launches.lock().unwrap().last(),
        Some(&(
            WorkerKey {
                binding: [1; 16],
                generation: 2,
                digest: DEV,
                namespace: Some(*c.scope().namespace.as_bytes()),
            },
            br#"{"key_suffix":".jpg"}"#.to_vec()
        ))
    );
    assert_eq!(launcher.launches.lock().unwrap().len(), 2);
    assert_eq!(acked(&mem, &c), 3);
    // S3.7 (WP-D2-07 task 4): each delivery's line names the generation of the binding its worker ran under (the
    // event's, never the lease's, which the feed's jobs never carry): 1, 1, then 2 after the rebind
    sink.sync();
    let text = std::fs::read_to_string(&file).unwrap();
    let generations: Vec<_> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["op"] == "ext.hook")
        .map(|v| v["ext"]["binding_generation"].clone())
        .collect();
    assert_eq!(
        generations,
        [
            serde_json::json!(1),
            serde_json::json!(1),
            serde_json::json!(2)
        ],
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&mount);
}

/// S4.23 slice 1c (the XO's promoted M2 on #2288): DENY a recorded job whose binding was removed while it waited is
/// never delivered again (the port is not called) and never stops its partition: it is cancelled durably and
/// recorded, and the cursor moves past it.
#[test]
fn s423_a_recorded_job_whose_binding_was_removed_is_cancelled_not_held() {
    use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    use nv_stx_types::id::BindingId;
    static NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(97_000_000);
    fn now() -> u64 {
        NOW.load(std::sync::atomic::Ordering::SeqCst)
    }
    const DEV: [u8; 32] = [0xD1; 32];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 1,
    }
    .encode_body(&mut head)
    .unwrap();
    mem.rows.lock().unwrap().insert(
        PluginBindingKey::head(bucket()).encode(&s).unwrap(),
        (1, head),
    );
    let b = PluginBinding {
        binding_id: vec![1; 16],
        generation: 1,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: DEV.to_vec(),
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        output: None,
        created_by: None,
        settings: Some(br#"{"key_prefix":"in/"}"#.to_vec()),
    };
    let mut body = Vec::new();
    b.encode_body(&mut body).unwrap();
    let bk = PluginBindingKey::binding(bucket(), BindingId::from_bytes([1; 16]).unwrap(), 1)
        .unwrap()
        .encode(&s)
        .unwrap();
    mem.rows.lock().unwrap().insert(bk.clone(), (1, body));
    emitted(
        &mem,
        P,
        1,
        EventClass::ObjectCommitted,
        committed(b"in/a", 0x71, 1).encode().unwrap(),
    );
    let port = Arc::new(Script {
        package: Some(DEV),
        answers: Mutex::new(VecDeque::from([RETRY])),
        ..Script::default()
    });
    let f = CommittedFeed::new(
        Box::new(Port(port.clone())),
        Arc::default(),
        crate::stamp::tests::ANY,
    )
    .with_jobs(crate::exec::jobs::Jobs::with_holder([0xA1; 16], now));
    // the binding's delivery fails once: its job is recorded and waits
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried), (0, 1));
    assert_eq!(keys(&port).len(), 1);
    // the binding is removed while the job waits; once its backoff is due, the job is cancelled, not delivered or held
    mem.rows.lock().unwrap().remove(&bk);
    NOW.fetch_add(1_200, std::sync::atomic::Ordering::SeqCst);
    f.committed(&c, bucket(), P);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.retried, run.recorded), (0, 0, 1));
    assert_eq!(keys(&port).len(), 1, "never delivered again");
    assert_eq!(acked(&mem, &c), 1, "the partition moves on");
}

// =====================================================================================================================
// WP-D2-04 task 2, slice 1: each delivery is one HookDelivery job (Job 0x82, JobQueueIndex 0x83)
// =====================================================================================================================

mod jobs {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::job::Job;

    use super::*;
    use crate::exec::jobs::{LEASE_MS, SKEW_MS};

    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];

    fn ns_of(c: &RequestContext) -> NsKey {
        let s = c.scope();
        (*s.tenant.as_bytes(), *s.namespace.as_bytes())
    }

    fn job(mem: &Mem, c: &RequestContext, j: nv_stx_types::id::JobId) -> Job {
        mem.get::<Job>(&scope(c), &JobKey { job: j })
            .expect("the job row")
    }

    /// The idempotency key the feed computes for `one_event`'s k1 (generation `[0x31; 16]`, `committed(.., 0x21, ..)`).
    fn k1_key(c: &RequestContext) -> [u8; 32] {
        crate::exec::jobs::idempotency_key(
            &ns_of(c).1,
            None,
            Some(&[0x31; 16]),
            0,
            "object.committed",
        )
        .unwrap()
    }

    fn one_event(mem: &Mem) {
        emitted(
            mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(b"k1", 0x21, 5).encode().unwrap(),
        );
    }

    /// WP-D2-04 task 6, SEAM-16 INV-EXT-24 (CT-EXT-29's unit half): whatever the delivery came to (delivered, retried,
    /// dead-lettered, cancelled, refused, replayed), the feed wrote only its own records: every row the double holds is
    /// an outbox cursor, a job, a job queue or idempotency entry, or a step's publication marker, by the generated
    /// registry (an oracle independent of the feed). Nothing of an object (head, version, order, index, release row,
    /// tags, quota) is ever written, so an after-commit outcome cannot alter or reverse the acknowledged PUT.
    fn only_feed_records(mem: &Mem) {
        const ALLOWED: [&str; 5] = [
            "OutboxConsumer",
            "Job",
            "JobQueueIndex",
            "JobIdempotencyIndex",
            "PublicationMarker",
        ];
        let rows = mem.rows.lock().unwrap();
        let names: Vec<&str> = rows
            .keys()
            .map(|k| nv_stx_metadata::families::validate_key(k).unwrap().1.name)
            .collect();
        assert!(
            names.contains(&"Job"),
            "the scenario wrote its job: {names:?}"
        );
        // (S3.7 task 4a) the one outbox write a job step makes: an ext.job.finished audit event in partition 0, decoded
        // by the SEAM-18 codec; (ruling R45) or the ext.job.replayed event of the revive's replay; any other event the
        // feed wrote is refused below
        let audited: Vec<Vec<u8>> = mem
            .outbox
            .lock()
            .unwrap()
            .values()
            .filter(|(_, e)| {
                e.r#type == event_type(nv_stx_metadata::outbox::EventClass::AuditRequired)
            })
            .map(|(_, e)| {
                use nv_stx_telemetry::audit::kinds::{EXT_JOB_FINISHED, EXT_JOB_REPLAYED};
                assert_eq!(e.partition, 0, "an audit event outside partition 0");
                let d = nv_stx_telemetry::audit::decode(&e.data).expect("a SEAM-18 event");
                assert!(
                    [EXT_JOB_FINISHED, EXT_JOB_REPLAYED].contains(&d.event().kind_code),
                    "the feed's only audit kinds: {}",
                    d.kind()
                );
                e.id.clone()
            })
            .collect();
        for (k, name) in rows.keys().zip(&names) {
            if *name == "OutboxEvent" && audited.iter().any(|id| k.ends_with(id)) {
                continue;
            }
            assert!(
                ALLOWED.contains(name),
                "the feed wrote a {name} row: {k:02x?}"
            );
        }
    }

    fn enqueued(f: &CommittedFeed) -> Vec<nv_stx_types::id::JobId> {
        f.jobs.as_ref().unwrap().enqueued.lock().unwrap().clone()
    }

    /// ALLOW: a committed object's event becomes one job, claimed, heartbeated and checkpointed by the feed and
    /// finished `succeeded` (fence 1, attempt 1, the observer's answer as its checkpoint) before the cursor moves past
    /// it; the observer is called once.
    #[test]
    fn a_committed_object_is_delivered_as_one_job_that_succeeds_under_its_lease() {
        static NOW: AtomicU64 = AtomicU64::new(10_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
        assert_eq!(keys(&s), vec![b"k1".to_vec()]);
        let jobs = enqueued(&f);
        assert_eq!(jobs.len(), 1);
        let j = job(&mem, &c, jobs[0]);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (1, 1));
        assert_eq!(j.lease_holder, A.to_vec());
        assert_eq!(j.progress, ACK.as_bytes().to_vec());
        assert_eq!(j.hook, "object.committed");
        assert_eq!((j.input_partition, j.input_order), (u32::from(P), 1));
        assert_eq!(j.input_commit_id, vec![0x21; 16]);
        assert_eq!(acked(&mem, &c), 1);
        assert_eq!(
            f.pending_job(ns_of(&c), P, 1),
            None,
            "a succeeded job is forgotten"
        );
        only_feed_records(&mem);
    }

    /// Each `ext.job.finished` audit event in the double's outbox: its partition, its order, its details and its bytes.
    fn job_audits(mem: &Mem) -> Vec<(u16, u64, ExtJobFinished, Vec<u8>)> {
        mem.outbox
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (_, e))| e.r#type == event_type(EventClass::AuditRequired))
            .map(|(&(p, o), (_, e))| {
                let d = nv_stx_telemetry::audit::decode(&e.data).expect("a SEAM-18 event");
                let Some(Details::ExtJobFinished(x)) =
                    d.event().details.as_ref().and_then(|x| x.details.clone())
                else {
                    panic!("an audit event other than ext.job.finished: {}", d.kind());
                };
                (p, o, x, e.data.clone())
            })
            .collect()
    }

    /// S3.7 task 4a, ALLOW (SEAM-18 conditions 1 and 3; SEAM-14 condition 5): a delivered event's job ends with exactly
    /// one `ext.job.finished` event in partition 0 (the job's ID, `succeeded`, fence and attempt, its event's commit;
    /// the system actor `storage` and this storage node as its source, the bucket its target; no byte of the object
    /// key). DENY (hook loop): a later pass over partition 0, where that event sits, consumes it with no job enqueued
    /// and no provider called, and writes no second audit event.
    #[test]
    fn s37_4a_a_finished_job_writes_one_audit_event_that_never_triggers_a_hook() {
        use nv_stx_telemetry::audit::proto::{ExtJobOutcome, actor::Actor, audit_source::Source};
        static NOW: AtomicU64 = AtomicU64::new(10_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        const KEY: &[u8] = b"s37-4a/private/object-key-0001";
        let (mem, c) = (Mem::default(), ctx());
        emitted(
            &mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(KEY, 0x21, 5).encode().unwrap(),
        );
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
        let jobs = enqueued(&f);
        assert_eq!(jobs.len(), 1);
        let audits = job_audits(&mem);
        assert_eq!(audits.len(), 1, "one event per job end");
        let (p, order, x, data) = &audits[0];
        assert_eq!(*p, 0, "the namespace-level partition");
        assert_eq!(x.job_id, jobs[0].as_bytes().to_vec());
        assert_eq!(x.outcome, ExtJobOutcome::Succeeded as i32);
        assert_eq!(
            (x.outcome_code.as_str(), x.lease_fence, x.attempts),
            ("", 1, 1)
        );
        assert_eq!(x.hook, "object.committed");
        assert_eq!(x.input_commit_id, vec![0x21; 16]);
        let ev = nv_stx_telemetry::audit::decode(data).unwrap();
        let ev = ev.event();
        assert!(matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(Actor::System(s)) if s.service == "storage"
        ));
        assert!(matches!(
            ev.source.as_ref().and_then(|s| s.source.as_ref()),
            Some(Source::Live(l)) if l.node_id == c.issuer().node.as_bytes().to_vec()
        ));
        let target = ev.target.as_ref().unwrap();
        assert_eq!(
            (target.resource_kind.as_str(), target.resource_id.clone()),
            ("bucket", bucket().as_bytes().to_vec())
        );
        assert!(
            !data.windows(KEY.len()).any(|w| w == KEY),
            "CT-TEL-12: no object key byte in the audit event"
        );
        // the hook loop: partition 0, where the audit event sits, is drained like any other
        f.committed(&c, bucket(), 0);
        let _ = block_on(f.run_once(&mem));
        assert_eq!(enqueued(&f).len(), 1, "an audit event enqueues no job");
        assert_eq!(keys(&s), vec![KEY.to_vec()], "and calls no provider");
        assert_eq!(job_audits(&mem).len(), 1, "and writes no second event");
        let acked0 = mem
            .get::<OutboxConsumer>(
                &scope(&c),
                &OutboxConsumerKey {
                    consumer_id: CONSUMER.into(),
                    partition: 0,
                },
            )
            .map_or(0, |r| r.acked_order);
        assert!(acked0 >= *order, "the feed consumed partition 0 past it");
        only_feed_records(&mem);
    }

    /// DENY: a second claimer (another storage instance's coordinator) is refused while the feed's job runs, with
    /// nothing written; the feed's own attempt then finishes `succeeded` under fence 1.
    #[test]
    fn a_second_claimer_is_refused_while_the_feed_s_job_runs() {
        static NOW: AtomicU64 = AtomicU64::new(20_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = Arc::new(f.with_jobs(Jobs::with_holder(A, now)));
        let refused = Arc::new(Mutex::new(None));
        {
            let (mem, c, f, refused) = (mem.clone(), c.clone(), f.clone(), refused.clone());
            *s.during.lock().unwrap() = Some(Box::new(move || {
                let j = f
                    .pending_job(ns_of(&c), P, 1)
                    .expect("the running delivery's job");
                let before = job(&mem, &c, j);
                let other = Jobs::with_holder(B, now);
                let r = block_on(other.claim(&*mem, &scope(&c), bucket(), j));
                assert_eq!(job(&mem, &c, j), before, "a refused claim writes nothing");
                *refused.lock().unwrap() = Some(r.map(|_| ()).map_err(|e| e.code()));
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!(
            *refused.lock().unwrap(),
            Some(Err(nv_stx_errors::md::MD_LEASE_FENCED))
        );
        assert_eq!((run.delivered, run.retried), (1, 0));
        let j = job(&mem, &c, enqueued(&f)[0]);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (1, 1));
        assert_eq!(acked(&mem, &c), 1);
    }

    /// DENY: the lease expires while the observer runs, so the resumed job's checkpoint is refused explicitly: nothing
    /// more is written, the event is not counted delivered and the cursor stays. ALLOW (the retry): after the skew
    /// allowance the next pass takes the same job over (fence 2, attempt 2), delivers again and finishes it.
    #[test]
    fn a_lease_that_expired_during_the_delivery_fails_its_resume_and_the_job_is_taken_over() {
        static NOW: AtomicU64 = AtomicU64::new(30_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        *s.during.lock().unwrap() = Some(Box::new(|| {
            NOW.fetch_add(LEASE_MS, Ordering::SeqCst);
        }));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (0, 1));
        let jid = f
            .pending_job(ns_of(&c), P, 1)
            .expect("the job is kept for its retry");
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Running));
        assert!(
            j.progress.is_empty(),
            "the refused checkpoint wrote nothing"
        );
        assert_eq!(acked(&mem, &c), 0);
        // the retry: the same job, taken over once the lapsed lease's skew allowance passed
        NOW.fetch_add(SKEW_MS, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        assert_eq!(
            keys(&s),
            vec![b"k1".to_vec(), b"k1".to_vec()],
            "delivered at least once"
        );
        assert_eq!(enqueued(&f), vec![jid], "no second job for the event");
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (2, 2));
        assert_eq!(acked(&mem, &c), 1);
        only_feed_records(&mem);
    }

    /// HIGH fix (review M1): a job that finished `succeeded` while the feed did not learn it (its finish commit
    /// answered an error) is not claimable again; the feed reads it, counts the event delivered without calling the
    /// observer again, and moves the cursor on.
    #[test]
    fn a_job_that_already_succeeded_is_delivered_without_a_second_call() {
        static NOW: AtomicU64 = AtomicU64::new(40_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        // the job as the lost finish left it: succeeded, and still remembered for the event
        let jobs = f.jobs.as_ref().unwrap();
        let sc = scope(&c);
        let input = crate::exec::jobs::JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x21; 16]),
            idempotency: k1_key(&c),
        };
        let j = block_on(jobs.enqueue(&mem, &sc, bucket(), input)).unwrap();
        let l = block_on(jobs.claim(&mem, &sc, bucket(), j)).unwrap();
        block_on(jobs.heartbeat(&mem, &sc, bucket(), &l)).unwrap();
        block_on(jobs.finish(&mem, &sc, bucket(), &l, Finish::Done, test_audit_node())).unwrap();
        f.pending.lock().unwrap().insert((ns_of(&c), P, 1), j);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        assert!(keys(&s).is_empty(), "the observer is not called again");
        assert_eq!(acked(&mem, &c), 1);
        assert_eq!(f.pending_job(ns_of(&c), P, 1), None);
    }

    /// Slice 2, ALLOW: a process that left a delivery's job `retryable` stops; a new process (another holder, nothing
    /// in memory) resumes that same job from the queue instead of enqueuing the event again, and finishes it.
    #[test]
    fn a_restarted_feed_resumes_the_unfinished_job_instead_of_enqueuing_again() {
        static NOW: AtomicU64 = AtomicU64::new(50_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (a, sa) = feed();
        let a = a.with_jobs(Jobs::with_holder(A, now));
        sa.answers.lock().unwrap().push_back(RETRY);
        a.committed(&c, bucket(), P);
        assert_eq!(block_on(a.run_once(&mem)).retried, 1);
        let left = enqueued(&a);
        assert_eq!(left.len(), 1);
        assert_eq!(
            job(&mem, &c, left[0]).job_state(),
            Some(JobState::Retryable)
        );
        drop(a);
        // the restart, once the retry's `ext.job` backoff (at most 1.2 s after attempt 1) is due
        NOW.fetch_add(1_200, Ordering::SeqCst);
        let (b, sb) = feed();
        let b = b.with_jobs(Jobs::with_holder(B, now));
        b.committed(&c, bucket(), P);
        let run = block_on(b.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
        assert!(enqueued(&b).is_empty(), "no second job for the event");
        assert_eq!(keys(&sb), vec![b"k1".to_vec()]);
        let j = job(&mem, &c, left[0]);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (2, 2));
        assert_eq!(j.lease_holder, B.to_vec());
        assert_eq!(acked(&mem, &c), 1);
        only_feed_records(&mem);
    }

    /// Slice 2, DENY: a process died holding a live lease on a delivery's job. The restarted feed resumes that job but
    /// may not claim it while the lease runs: nothing is delivered and no second job is enqueued. ALLOW: once the lease
    /// and the skew allowance passed, it takes the job over (fence 2) and delivers it.
    #[test]
    fn a_dead_holder_s_live_lease_blocks_the_resumed_job_until_it_lapses() {
        static NOW: AtomicU64 = AtomicU64::new(60_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        // the dead process: it enqueued, claimed and started the event's job, then stopped
        let dead = Jobs::with_holder(A, now);
        let sc = scope(&c);
        let input = crate::exec::jobs::JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x21; 16]),
            idempotency: k1_key(&c),
        };
        let jid = block_on(dead.enqueue(&mem, &sc, bucket(), input)).unwrap();
        let l = block_on(dead.claim(&mem, &sc, bucket(), jid)).unwrap();
        block_on(dead.heartbeat(&mem, &sc, bucket(), &l)).unwrap();
        let (b, sb) = feed();
        let b = b.with_jobs(Jobs::with_holder(B, now));
        b.committed(&c, bucket(), P);
        let run = block_on(b.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (0, 1));
        assert!(
            keys(&sb).is_empty(),
            "nothing delivered under another holder's live lease"
        );
        assert!(
            enqueued(&b).is_empty(),
            "the event's job is resumed, not enqueued again"
        );
        assert_eq!(b.pending_job(ns_of(&c), P, 1), Some(jid));
        assert_eq!(job(&mem, &c, jid).lease_holder, A.to_vec());
        assert_eq!(acked(&mem, &c), 0);
        // the lease and its skew allowance pass
        NOW.fetch_add(LEASE_MS + SKEW_MS, Ordering::SeqCst);
        let run = block_on(b.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.lease_holder.clone()), (2, B.to_vec()));
        assert_eq!(acked(&mem, &c), 1);
    }

    /// Slice 3 (SEAM-20 §3.12 `ext.job`): a delivery the observer answers "retry" leaves its job `retryable`, due 1 s
    /// ±20 % later. DENY: before that, neither the feed's next pass nor another holder claims it, and the observer is
    /// not called again. ALLOW: once due, the next pass claims the same job (fence 2, attempt 2); a second "retry"
    /// waits 2 s ±20 %, and the third attempt delivers it and moves the cursor.
    #[test]
    fn a_retried_delivery_waits_out_its_ext_job_backoff_before_it_is_claimed_again() {
        static NOW: AtomicU64 = AtomicU64::new(70_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().extend([RETRY, RETRY]);
        f.committed(&c, bucket(), P);
        let t0 = now();
        assert_eq!(block_on(f.run_once(&mem)).retried, 1);
        let jid = enqueued(&f)[0];
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Retryable));
        assert_eq!((j.fence, j.attempts), (1, 1));
        let due = j.next_due_ms;
        assert!(
            (t0 + 800..=t0 + 1_200).contains(&due),
            "attempt 1 waits 1 s ±20 %: {}",
            due - t0
        );
        // DENY: not due yet: the feed's next pass and another holder are both refused, and nothing is written
        NOW.store(due - 1, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (0, 1));
        assert_eq!(
            keys(&s).len(),
            1,
            "the observer is not called before the backoff"
        );
        let other = Jobs::with_holder(B, now);
        let r = block_on(other.claim(&mem, &scope(&c), bucket(), jid));
        assert_eq!(
            r.map(|_| ()).map_err(|e| e.code()),
            Err(nv_stx_errors::md::MD_LEASE_FENCED)
        );
        assert_eq!(job(&mem, &c, jid), j, "a refused claim writes nothing");
        assert_eq!(acked(&mem, &c), 0);
        // ALLOW: due: the same job, attempt 2, answered "retry" again: 2 s ±20 %
        NOW.store(due, Ordering::SeqCst);
        let t1 = now();
        assert_eq!(block_on(f.run_once(&mem)).retried, 1);
        let j = job(&mem, &c, jid);
        assert_eq!((j.fence, j.attempts), (2, 2));
        assert!(
            (t1 + 1_600..=t1 + 2_400).contains(&j.next_due_ms),
            "attempt 2 waits 2 s ±20 %: {}",
            j.next_due_ms - t1
        );
        NOW.store(j.next_due_ms, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        assert_eq!(keys(&s).len(), 3);
        assert_eq!(enqueued(&f), vec![jid], "no second job for the event");
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (3, 3));
        assert_eq!(acked(&mem, &c), 1);
        only_feed_records(&mem);
    }
    fn two_events(mem: &Mem) {
        one_event(mem);
        emitted(
            mem,
            P,
            2,
            EventClass::ObjectCommitted,
            committed(b"k2", 0x22, 7).encode().unwrap(),
        );
    }

    /// Slice 4, DENY: an event the observer answers "retry" five times is not retried a sixth time: its job ends
    /// `dead-letter` with the last failure's code as its outcome, nobody may claim it, and later passes never call the
    /// observer for it again. ALLOW: the dead-letter is a recorded outcome, so the cursor moves past it and the next
    /// event of the partition is delivered instead of waiting behind it.
    #[test]
    fn an_event_whose_attempts_are_spent_is_dead_lettered_and_the_partition_moves_on() {
        static NOW: AtomicU64 = AtomicU64::new(100_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().extend([RETRY; 5]);
        f.committed(&c, bucket(), P);
        for attempt in 1..=4u32 {
            let run = block_on(f.run_once(&mem));
            assert_eq!(
                (run.delivered, run.retried, run.recorded),
                (0, 1, 0),
                "attempt {attempt}"
            );
            let j = job(&mem, &c, enqueued(&f)[0]);
            NOW.store(j.next_due_ms, Ordering::SeqCst);
        }
        // attempt 5: dead-letter; the cursor moves past it and k2 is delivered in the same pass
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 1));
        let jobs = enqueued(&f);
        assert_eq!(jobs.len(), 2);
        let j = job(&mem, &c, jobs[0]);
        assert_eq!(j.job_state(), Some(JobState::DeadLetter));
        assert_eq!(
            (j.attempts, j.outcome.as_str()),
            (5, "EXT_PROVIDER_UNAVAILABLE")
        );
        assert_eq!(acked(&mem, &c), 2);
        assert_eq!(f.pending_job(ns_of(&c), P, 1), None);
        let other = Jobs::with_holder(B, now);
        assert_eq!(
            block_on(other.claim(&mem, &scope(&c), bucket(), jobs[0]))
                .map(|_| ())
                .map_err(|e| e.code()),
            Err(nv_stx_errors::md::MD_LEASE_FENCED)
        );
        assert_eq!(
            keys(&s),
            [vec![b"k1".to_vec(); 5], vec![b"k2".to_vec()]].concat(),
            "k1 five times, never a sixth; k2 once"
        );
        // later passes before its revive time (slice 5 replays it a minute after it was dead-lettered) never call it
        NOW.fetch_add(crate::exec::jobs::REVIVE_BASE_MS - 1, Ordering::SeqCst);
        f.committed(&c, bucket(), P);
        assert_eq!(block_on(f.run_once(&mem)), FeedRun::default());
        assert_eq!(keys(&s).len(), 6);
        only_feed_records(&mem);
    }

    /// Slice 4, DENY: a job cancelled while its observer runs is fenced: its holder's checkpoint is refused and nothing
    /// it learnt is written, and the observer is never called for it again. ALLOW: the cancel is a recorded outcome,
    /// so the next pass moves the cursor past the event and delivers the next one.
    #[test]
    fn a_job_cancelled_during_its_delivery_is_fenced_and_recorded_and_the_partition_moves_on() {
        static NOW: AtomicU64 = AtomicU64::new(110_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = Arc::new(f.with_jobs(Jobs::with_holder(A, now)));
        {
            let (mem, c, f) = (mem.clone(), c.clone(), f.clone());
            *s.during.lock().unwrap() = Some(Box::new(move || {
                if let Some(j) = f.pending_job(ns_of(&c), P, 1) {
                    let other = Jobs::with_holder(B, now);
                    block_on(other.cancel(&*mem, &scope(&c), bucket(), j, test_audit_node()))
                        .unwrap();
                }
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (0, 1, 0));
        let jid = enqueued(&f)[0];
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Cancelled));
        assert_eq!(j.fence, 2, "the cancel fenced the running holder");
        assert!(j.progress.is_empty(), "the fenced checkpoint wrote nothing");
        assert_eq!(acked(&mem, &c), 0);
        *s.during.lock().unwrap() = None;
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 1));
        assert_eq!(
            keys(&s),
            vec![b"k1".to_vec(), b"k2".to_vec()],
            "k1 never again"
        );
        assert_eq!(acked(&mem, &c), 2);
        only_feed_records(&mem);
    }

    /// Slice 4 (one-sync, nv-stx5's point): a refusal that comes after the PUT's ack is recorded on the event's job, not
    /// lost: the job ends `dead-letter` with the refusal's code. DENY: the feed never delivers that event. ALLOW: the
    /// cursor moves past it as a recorded outcome, and the job stays readable with its outcome.
    #[test]
    fn a_refusal_after_the_ack_is_the_job_s_recorded_outcome_and_never_delivered() {
        static NOW: AtomicU64 = AtomicU64::new(120_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        let jobs = f.jobs.as_ref().unwrap();
        let sc = scope(&c);
        let input = crate::exec::jobs::JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x21; 16]),
            idempotency: k1_key(&c),
        };
        let jid = block_on(jobs.enqueue(&mem, &sc, bucket(), input)).unwrap();
        let l = block_on(jobs.claim(&mem, &sc, bucket(), jid)).unwrap();
        block_on(jobs.heartbeat(&mem, &sc, bucket(), &l)).unwrap();
        let st = block_on(jobs.finish(
            &mem,
            &sc,
            bucket(),
            &l,
            Finish::Refused("EXT_HOOK_DENIED"),
            test_audit_node(),
        ))
        .unwrap();
        assert_eq!(st, JobState::DeadLetter);
        f.pending.lock().unwrap().insert((ns_of(&c), P, 1), jid);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (0, 0, 1));
        assert!(keys(&s).is_empty(), "a refused event is never delivered");
        assert_eq!(acked(&mem, &c), 1);
        let j = block_on(jobs.read(&mem, &sc, jid)).unwrap().unwrap();
        assert_eq!(
            (j.job_state(), j.outcome.as_str()),
            (Some(JobState::DeadLetter), "EXT_HOOK_DENIED")
        );
        only_feed_records(&mem);
    }
    /// The partition's cursor row, written as another writer would (so the feed's advance finds it moved).
    fn set_cursor(mem: &Mem, c: &RequestContext, acked_order: u64) {
        let sc = scope(c);
        let mut t = block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline()))).unwrap();
        let ck = OutboxConsumerKey {
            consumer_id: CONSUMER.into(),
            partition: P,
        };
        t.put(
            &ck,
            &OutboxConsumer {
                bytes_acked: None,
                consumer_id: CONSUMER.into(),
                mandatory: false,
                class_filter: vec![EventClass::ObjectCommitted.as_str().into()],
                max_evidence_version: 0,
                acked_order,
                consumer_fence: 1,
                updated_ns: 1,
            },
        )
        .unwrap();
        let marker = PublicationMarker {
            commit_id: mint_bytes::<CommitKind>().unwrap().to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket().as_bytes().to_vec(),
            key: MARKER_KEY.to_vec(),
            generation: mint_bytes::<InternalGenerationKind>().unwrap().to_vec(),
            expires_after_ns: 0,
        };
        block_on(commit_placed(t, MarkerPut::standalone, marker)).unwrap();
    }

    /// Slice 4 review M4 (fail closed): the cursor commit fails after a pass settled a refused event and delivered the
    /// next one. DENY: the next pass enqueues no second job for either event and never hands the refused event (or the
    /// delivered one) to the observer again. ALLOW: both settle from their durable jobs and the cursor moves past them.
    #[test]
    fn a_failed_cursor_commit_settles_its_events_again_from_their_jobs_without_a_second_job() {
        static NOW: AtomicU64 = AtomicU64::new(130_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        let jobs = f.jobs.as_ref().unwrap();
        let sc = scope(&c);
        let input = crate::exec::jobs::JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x21; 16]),
            idempotency: k1_key(&c),
        };
        let refused = block_on(jobs.enqueue(&*mem, &sc, bucket(), input)).unwrap();
        let l = block_on(jobs.claim(&*mem, &sc, bucket(), refused)).unwrap();
        block_on(jobs.heartbeat(&*mem, &sc, bucket(), &l)).unwrap();
        block_on(jobs.finish(
            &*mem,
            &sc,
            bucket(),
            &l,
            Finish::Refused("EXT_HOOK_DENIED"),
            test_audit_node(),
        ))
        .unwrap();
        f.pending.lock().unwrap().insert((ns_of(&c), P, 1), refused);
        {
            let (mem, c) = (mem.clone(), c.clone());
            // while k2 is delivered, another writer moves the cursor: this pass's advance is refused
            *s.during.lock().unwrap() = Some(Box::new(move || set_cursor(&mem, &c, 7)));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.recorded, run.failed), (1, 1, 1));
        assert_eq!(acked(&mem, &c), 7, "the advance was refused");
        assert_eq!(enqueued(&f).len(), 2);
        assert_eq!(
            f.pending_job(ns_of(&c), P, 1),
            Some(refused),
            "kept until the cursor moves"
        );
        *s.during.lock().unwrap() = None;
        set_cursor(&mem, &c, 0);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.recorded, run.failed), (1, 1, 0));
        assert_eq!(enqueued(&f).len(), 2, "no second job for either event");
        assert_eq!(
            keys(&s),
            vec![b"k2".to_vec()],
            "the observer saw k2 once and the refused k1 never"
        );
        assert_eq!(acked(&mem, &c), 2);
        assert_eq!(f.pending_job(ns_of(&c), P, 1), None);
        assert_eq!(f.pending_job(ns_of(&c), P, 2), None);
        only_feed_records(&mem);
    }
    /// Slice 5 (nv-stx5, one-sync crash replay): two outbox events with different event IDs and commit orders but the
    /// same version (source generation) are one delivery. ALLOW: the first is delivered as its job. DENY: the second
    /// resolves by its idempotency key to that job: no second job, and the observer is not called again.
    #[test]
    fn two_events_of_one_version_resolve_to_one_job_and_one_delivery() {
        static NOW: AtomicU64 = AtomicU64::new(140_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        for order in [1, 2] {
            emitted(
                &mem,
                P,
                order,
                EventClass::ObjectCommitted,
                committed(b"k1", 0x21, 5).encode().unwrap(),
            );
        }
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (2, 0, 0));
        assert_eq!(enqueued(&f).len(), 1, "one job for the version");
        assert_eq!(keys(&s), vec![b"k1".to_vec()], "delivered once");
        let j = job(&mem, &c, enqueued(&f)[0]);
        assert_eq!(j.idempotency_key, k1_key(&c).to_vec());
        assert_eq!(acked(&mem, &c), 2);
    }

    /// Slice 5 (slice 4's M4, the crash half): a process refused an event's job after the ack and stopped before its
    /// cursor moved. DENY: a new process (nothing in memory) reads the event again, and its enqueue resolves by the
    /// key to the refused job: no second job, and the refused event never reaches the observer. ALLOW: it is recorded
    /// and the cursor moves past it.
    #[test]
    fn after_a_restart_a_refused_event_resolves_to_its_job_and_is_never_delivered() {
        static NOW: AtomicU64 = AtomicU64::new(150_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let dead = Jobs::with_holder(A, now);
        let sc = scope(&c);
        let input = crate::exec::jobs::JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x21; 16]),
            idempotency: k1_key(&c),
        };
        let jid = block_on(dead.enqueue(&mem, &sc, bucket(), input)).unwrap();
        let l = block_on(dead.claim(&mem, &sc, bucket(), jid)).unwrap();
        block_on(dead.heartbeat(&mem, &sc, bucket(), &l)).unwrap();
        block_on(dead.finish(
            &mem,
            &sc,
            bucket(),
            &l,
            Finish::Refused("EXT_HOOK_DENIED"),
            test_audit_node(),
        ))
        .unwrap();
        let (b, sb) = feed();
        let b = b.with_jobs(Jobs::with_holder(B, now));
        b.committed(&c, bucket(), P);
        let run = block_on(b.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (0, 0, 1));
        assert!(
            enqueued(&b).is_empty(),
            "the key resolves to the refused job"
        );
        assert!(keys(&sb).is_empty(), "the refused event is never delivered");
        assert_eq!(acked(&mem, &c), 1);
        // DENY: a refusal is never replayed automatically, however long it waits
        NOW.fetch_add(48 * 3_600_000, Ordering::SeqCst);
        let run = block_on(b.run_once(&mem));
        assert_eq!(run.revived, 0);
        b.committed(&c, bucket(), P);
        assert_eq!(block_on(b.run_once(&mem)).revived, 0);
        assert!(keys(&sb).is_empty());
        assert_eq!(job(&mem, &c, jid).job_state(), Some(JobState::DeadLetter));
        only_feed_records(&mem);
    }

    /// Slice 5 (XO, slice 4's M1): an event dead-lettered while its provider was down is replayed once the provider is
    /// back. DENY: nothing is replayed before its revive time (a minute after it was dead-lettered). ALLOW: then its
    /// partition's cursor moves back to it and its job is queued again; the next pass delivers it once, and the event
    /// after it, already delivered, resolves by its key and is not delivered again.
    #[test]
    fn a_dead_lettered_event_is_replayed_after_its_revive_time_and_delivered_once() {
        static NOW: AtomicU64 = AtomicU64::new(160_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().extend([RETRY; 5]);
        f.committed(&c, bucket(), P);
        for _ in 1..=4u32 {
            assert_eq!(block_on(f.run_once(&mem)).retried, 1);
            let j = job(&mem, &c, enqueued(&f)[0]);
            NOW.store(j.next_due_ms, Ordering::SeqCst);
        }
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.recorded), (1, 1));
        let k1 = enqueued(&f)[0];
        let dead_at = job(&mem, &c, k1).next_due_ms;
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::DeadLetter));
        // DENY: not yet
        NOW.store(
            dead_at + crate::exec::jobs::REVIVE_BASE_MS - 1,
            Ordering::SeqCst,
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.revived, 0);
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::DeadLetter));
        // ALLOW: due: replayed, then delivered on the next pass
        NOW.store(
            dead_at + crate::exec::jobs::REVIVE_BASE_MS,
            Ordering::SeqCst,
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.revived, 1);
        assert_eq!(
            acked(&mem, &c),
            0,
            "the cursor moved back to the replayed event"
        );
        let j = job(&mem, &c, k1);
        assert_eq!(
            (j.job_state(), j.attempts, j.replays),
            (Some(JobState::Queued), 0, 1)
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (2, 0, 0));
        assert_eq!(
            keys(&s),
            [
                vec![b"k1".to_vec(); 5],
                vec![b"k2".to_vec(), b"k1".to_vec()]
            ]
            .concat(),
            "k1 once more, k2 not again"
        );
        assert_eq!(enqueued(&f).len(), 2, "no new job for either event");
        let j = job(&mem, &c, k1);
        assert_eq!(
            (j.job_state(), j.attempts, j.replays),
            (Some(JobState::Succeeded), 1, 1)
        );
        assert_eq!(acked(&mem, &c), 2);
        // (SEAM-18 ruling R45) k1's audit trail in partition 0's order: finished(0) as a dead-letter, replayed(1) by
        // the revive (the system actor, the fence kept, the last outcome's code name), finished(1) as succeeded
        let trail: Vec<(u32, u32, i32, String)> = mem
            .outbox
            .lock()
            .unwrap()
            .values()
            .filter(|(_, e)| e.r#type == event_type(EventClass::AuditRequired))
            .filter_map(|(_, e)| {
                let d = nv_stx_telemetry::audit::decode(&e.data).expect("a SEAM-18 event");
                match d.event().details.as_ref().and_then(|x| x.details.clone()) {
                    Some(Details::ExtJobFinished(x)) if x.job_id == j.job_id => {
                        Some((d.event().kind_code, x.replays, x.outcome, x.outcome_code))
                    }
                    Some(Details::ExtJobReplayed(x)) if x.job_id == j.job_id => {
                        assert_eq!(x.lease_fence, 5, "the dead-letter's fence, kept");
                        Some((d.event().kind_code, x.replays, 0, x.last_outcome_code))
                    }
                    _ => None,
                }
            })
            .collect();
        {
            use nv_stx_telemetry::audit::kinds::{EXT_JOB_FINISHED, EXT_JOB_REPLAYED};
            use nv_stx_telemetry::audit::proto::ExtJobOutcome;
            let unavailable = trail[0].3.clone();
            assert!(!unavailable.is_empty(), "the dead-letter's code name");
            assert_eq!(
                trail,
                [
                    (
                        EXT_JOB_FINISHED,
                        0,
                        ExtJobOutcome::DeadLetter as i32,
                        unavailable.clone()
                    ),
                    (EXT_JOB_REPLAYED, 1, 0, unavailable),
                    (
                        EXT_JOB_FINISHED,
                        1,
                        ExtJobOutcome::Succeeded as i32,
                        String::new()
                    ),
                ]
            );
        }
        only_feed_records(&mem);
    }
    /// Slice 5 (XO, slice 5 review M1): a provider that answers EXT_BINDING_REVOKED refuses the delivery for good.
    /// DENY: its job is dead-lettered at once (one attempt, outcome EXT_BINDING_REVOKED, not exhausted), is never
    /// retried, and is never replayed automatically, even two days later. ALLOW: the cursor moves past it as a recorded
    /// outcome, and the next event is delivered.
    #[test]
    fn a_revoked_binding_dead_letters_the_delivery_once_and_is_never_replayed() {
        static NOW: AtomicU64 = AtomicU64::new(170_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers
            .lock()
            .unwrap()
            .push_back((Delivery::Refused, "EXT_BINDING_REVOKED"));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 1));
        let k1 = enqueued(&f)[0];
        let j = job(&mem, &c, k1);
        assert_eq!(j.job_state(), Some(JobState::DeadLetter));
        assert_eq!(
            (j.attempts, j.outcome.as_str(), j.exhausted),
            (1, "EXT_BINDING_REVOKED", false)
        );
        assert_eq!(acked(&mem, &c), 2);
        for _ in 0..3 {
            NOW.fetch_add(16 * 3_600_000, Ordering::SeqCst);
            f.committed(&c, bucket(), P);
            assert_eq!(block_on(f.run_once(&mem)).revived, 0);
        }
        assert_eq!(
            keys(&s),
            vec![b"k1".to_vec(), b"k2".to_vec()],
            "k1 once, never again"
        );
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::DeadLetter));
        assert_eq!(acked(&mem, &c), 2);
        only_feed_records(&mem);
    }

    /// S4.23 piece C: what the feed records for a delivery the observer answered after a webhook it sent was not
    /// delivered.
    const WEBHOOK_FAILED: (Delivery, &str) = (Delivery::Retry, EGRESS_UNDELIVERED);

    /// S4.23 piece C: the undelivered-webhook outcome is a registered SEAM-20 code (the generated registry, an oracle
    /// beside the feed), retried on backoff, and never one the automatic dead-letter replay revives.
    #[test]
    fn s423c_the_undelivered_webhook_outcome_is_registered_and_never_replayable() {
        let entry = nv_stx_errors::registry::lookup(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE)
            .expect("registered");
        assert_eq!(entry.name(), EGRESS_UNDELIVERED);
        assert!(!crate::exec::jobs::REPLAYABLE.contains(&EGRESS_UNDELIVERED));
    }

    /// S4.23 piece C (the supervised worker's port, `dev-gate` builds): the session's `EXT_DEPENDENCY_UNAVAILABLE` (an
    /// answered delivery whose webhook was not delivered) is a retry recorded as [`EGRESS_UNDELIVERED`], never a
    /// consumed delivery or a replayable provider failure; the observer's ack and its own error stay consumed.
    #[cfg(feature = "dev-gate")]
    #[test]
    fn s423c_an_undelivered_webhook_is_a_retry_and_an_ack_is_consumed() {
        assert_eq!(
            super::super::delivered(Err(ExtError::DependencyUnavailable)),
            (WEBHOOK_FAILED.0, WEBHOOK_FAILED.1, None)
        );
        assert_eq!(
            super::super::delivered(Ok(None)),
            (Delivery::Delivered, ACK, None)
        );
        assert_eq!(
            super::super::delivered(Err(ExtError::HookError)),
            (Delivery::Delivered, OBSERVER_ERROR, None)
        );
    }

    /// A binding-state fault (the session answers `EXT_DEPENDENCY_UNAVAILABLE` for a delivery during which the
    /// binding's state failed a state call on the host side; `nv-stx-extension`'s `s85_state_fault_undelivered.rs`), as
    /// the port's real mapping makes it. DENY: the delivery is a retry recorded as [`EGRESS_UNDELIVERED`], never
    /// consumed: the cursor stays before k1 and its job waits its `ext.job` backoff. On the redelivery (a healthy store,
    /// the observer's ack) k1 is delivered and the partition catches up with k2 in the same pass. ALLOW: the
    /// observer's own error with a healthy store is consumed at its first delivery, never retried.
    #[test]
    fn a_state_fault_is_retried_on_backoff_and_redelivered_while_an_observer_error_is_consumed() {
        static NOW: AtomicU64 = AtomicU64::new(177_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let answer = |r: Result<Option<DerivedOutput>, ExtError>| {
            let (d, o, _) = super::super::delivered(r);
            (d, o)
        };
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().extend([
            answer(Err(ExtError::DependencyUnavailable)),
            answer(Ok(None)),
        ]);
        f.committed(&c, bucket(), P);
        let t = now();
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (0, 1, 0));
        assert_eq!(acked(&mem, &c), 0, "the faulted event is not consumed");
        let k1 = enqueued(&f)[0];
        let j = job(&mem, &c, k1);
        assert_eq!(
            (j.job_state(), j.attempts, j.outcome.as_str()),
            (Some(JobState::Retryable), 1, EGRESS_UNDELIVERED)
        );
        assert!(j.next_due_ms > t, "the redelivery waits its backoff");
        NOW.store(j.next_due_ms, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (2, 0));
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::Succeeded));
        assert_eq!(acked(&mem, &c), 2);
        assert_eq!(
            keys(&s),
            [b"k1".to_vec(), b"k1".to_vec(), b"k2".to_vec()],
            "k1 redelivered once, then k2"
        );
        only_feed_records(&mem);

        // ALLOW: an observer error with a healthy store is consumed at once
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers
            .lock()
            .unwrap()
            .push_back(answer(Err(ExtError::HookError)));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried), (2, 0));
        assert_eq!(
            job(&mem, &c, enqueued(&f)[0]).job_state(),
            Some(JobState::Succeeded)
        );
        assert_eq!(acked(&mem, &c), 2);
        assert_eq!(keys(&s), [b"k1".to_vec(), b"k2".to_vec()], "never again");
        only_feed_records(&mem);
    }

    /// S4.23 piece C (T1). DENY: an event whose webhook fails on every attempt is retried on the `ext.job` backoff and,
    /// at its fifth attempt, dead-lettered with [`EGRESS_UNDELIVERED`] as its outcome; it is never sent a sixth time.
    /// ALLOW: the partition moves past it, and the next event is delivered in the same pass.
    #[test]
    fn s423c_a_failing_webhook_is_retried_then_dead_lettered_after_five_attempts() {
        static NOW: AtomicU64 = AtomicU64::new(175_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().extend([WEBHOOK_FAILED; 5]);
        f.committed(&c, bucket(), P);
        for attempt in 1..=4u32 {
            let t = now();
            let run = block_on(f.run_once(&mem));
            assert_eq!(
                (run.delivered, run.retried, run.recorded),
                (0, 1, 0),
                "attempt {attempt}"
            );
            let j = job(&mem, &c, enqueued(&f)[0]);
            assert_eq!(
                (j.job_state(), j.attempts, j.outcome.as_str()),
                (Some(JobState::Retryable), attempt, EGRESS_UNDELIVERED)
            );
            assert!(j.next_due_ms > t, "attempt {attempt} waits its backoff");
            NOW.store(j.next_due_ms, Ordering::SeqCst);
        }
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 1));
        let j = job(&mem, &c, enqueued(&f)[0]);
        assert_eq!(
            (j.job_state(), j.attempts, j.outcome.as_str(), j.exhausted),
            (Some(JobState::DeadLetter), 5, EGRESS_UNDELIVERED, true)
        );
        assert_eq!(acked(&mem, &c), 2);
        assert_eq!(
            keys(&s),
            [vec![b"k1".to_vec(); 5], vec![b"k2".to_vec()]].concat(),
            "k1 five times, never a sixth; k2 once"
        );
        only_feed_records(&mem);
    }

    /// S4.23 piece C (T1, the restart rule). A process dead-lettered k1 (its webhook failed five times) and delivered k2,
    /// and its cursor commit was lost. DENY: a restarted feed (a new holder, nothing in memory) reads both events again
    /// and settles each from its durable job without calling the observer: the delivered event is not sent again, and
    /// the dead-letter is never replayed automatically, however long the feed runs (two days of passes past every revive
    /// time). ALLOW: the partition moves past both.
    #[test]
    fn s423c_after_a_restart_a_delivered_or_dead_lettered_webhook_event_is_never_sent_again() {
        static NOW: AtomicU64 = AtomicU64::new(176_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (a, sa) = feed();
        let a = a.with_jobs(Jobs::with_holder(A, now));
        sa.answers.lock().unwrap().extend([WEBHOOK_FAILED; 5]);
        a.committed(&c, bucket(), P);
        for _ in 1..=4u32 {
            assert_eq!(block_on(a.run_once(&mem)).retried, 1);
            let j = job(&mem, &c, enqueued(&a)[0]);
            NOW.store(j.next_due_ms, Ordering::SeqCst);
        }
        let run = block_on(a.run_once(&mem));
        assert_eq!((run.delivered, run.recorded), (1, 1));
        let jobs = enqueued(&a);
        let (k1, k2) = (jobs[0], jobs[1]);
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::DeadLetter));
        assert_eq!(job(&mem, &c, k2).job_state(), Some(JobState::Succeeded));
        assert_eq!(sa.seen.lock().unwrap().len(), 6);
        drop(a);
        // the crash lost the cursor commit: both events are read again after the restart
        set_cursor(&mem, &c, 0);
        let (b, sb) = feed();
        let b = b.with_jobs(Jobs::with_holder(B, now));
        b.committed(&c, bucket(), P);
        let run = block_on(b.run_once(&mem));
        assert_eq!(
            (run.delivered, run.retried, run.recorded, run.revived),
            (1, 0, 1, 0)
        );
        assert_eq!(acked(&mem, &c), 2);
        for _ in 0..4 {
            NOW.fetch_add(12 * 3_600_000, Ordering::SeqCst);
            b.committed(&c, bucket(), P);
            assert_eq!(block_on(b.run_once(&mem)).revived, 0);
        }
        assert!(
            keys(&sb).is_empty(),
            "the restarted feed never sends either event"
        );
        assert!(enqueued(&b).is_empty(), "no second job for either event");
        assert_eq!(job(&mem, &c, k1).job_state(), Some(JobState::DeadLetter));
        assert_eq!(job(&mem, &c, k2).job_state(), Some(JobState::Succeeded));
        assert_eq!(acked(&mem, &c), 2);
        only_feed_records(&mem);
    }

    /// Slice 6 (WP-D2-04 task 5, SEAM-16 §3.18.6 `report-lag`): a namespace whose feed is held behind an undelivered
    /// event reports its backlog. ALLOW: the stopped pass counts both events left behind (the stopped one and the one
    /// after it) with the oldest publication time, and logs one `ext.feed.lag` line with that count and the namespace's ID
    /// (the lines are also counted in `FeedRun`). DENY: passes within
    /// the next minute log no second line (no log flood at the 200 ms tick), and a namespace with nothing pending logs
    /// none. ALLOW: once the backlog is delivered, one `caught up` line, and the backlog is zero.
    #[test]
    fn a_held_partition_reports_its_backlog_once_a_minute_and_when_it_catches_up() {
        static NOW: AtomicU64 = AtomicU64::new(180_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().push_back(RETRY);
        f.committed(&c, bucket(), P);
        // the line itself, through the exec tests' process-wide capture (a scoped subscriber misses it under parallel
        // tests: tracing caches callsite interest globally)
        let (run, text) = crate::exec::tests::captured(|| block_on(f.run_once(&mem)));
        let ns = String::from_utf8(hex(&ns_of(&c).1)).unwrap();
        assert_eq!(text.matches("ext.feed.lag").count(), 1, "{text}");
        assert!(text.contains(&format!("namespace={ns}")), "{text}");
        assert!(text.contains("backlog_events=2"), "{text}");
        assert_eq!(
            (run.retried, run.backlog_events, run.backlog_more),
            (1, 2, false)
        );
        assert_eq!(
            run.backlog_oldest_ns,
            Some(1),
            "the stopped event's publication time"
        );
        assert_eq!(
            (run.lag_reported, run.caught_up),
            (1, 0),
            "one ext.feed.lag line"
        );
        // DENY: still held, within the minute: counted, not logged again
        NOW.fetch_add(500, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.backlog_events, 2);
        assert_eq!(
            (run.lag_reported, run.caught_up),
            (0, 0),
            "no second line within the minute"
        );
        // ALLOW: the retry is due and both deliver: caught up
        let due = job(&mem, &c, enqueued(&f)[0]).next_due_ms;
        NOW.store(due, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.backlog_events), (2, 0));
        assert_eq!(
            (run.lag_reported, run.caught_up),
            (0, 1),
            "one caught-up line"
        );
        // DENY: nothing pending: no line at all
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.backlog_events, 0);
        assert_eq!(
            (run.lag_reported, run.caught_up),
            (0, 0),
            "nothing pending: no line"
        );
        only_feed_records(&mem);
    }

    /// Slice 6, DENY (pilot review M1, raised to HIGH as a false-safe report): a pass that fails on a held namespace
    /// leaves its backlog unknown, so it is never reported caught up: here the held event is retried, the next one is
    /// held again and the cursor advance is refused (another writer moved it). PRESERVE: the first pass still reports.
    #[test]
    fn a_failed_pass_on_a_held_partition_is_never_reported_caught_up() {
        static NOW: AtomicU64 = AtomicU64::new(190_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        two_events(&mem);
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder(A, now));
        s.answers.lock().unwrap().push_back(RETRY);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.retried, run.backlog_events), (1, 2));
        assert_eq!((run.lag_reported, run.caught_up), (1, 0), "held: reported");
        let due = job(&mem, &c, enqueued(&f)[0]).next_due_ms;
        NOW.store(due, Ordering::SeqCst);
        s.answers.lock().unwrap().extend([TAKEN, RETRY]);
        {
            let (mem, c) = (mem.clone(), c.clone());
            *s.during.lock().unwrap() = Some(Box::new(move || set_cursor(&mem, &c, 7)));
        }
        let run = block_on(f.run_once(&*mem));
        assert_eq!(run.failed, 1, "the advance was refused");
        assert_eq!(
            (run.lag_reported, run.caught_up),
            (0, 0),
            "a failed pass is never caught up"
        );
    }

    /// The cursor `consumer` holds at partition [`P`].
    fn acked_by(mem: &Mem, c: &RequestContext, consumer: &str) -> u64 {
        mem.get::<OutboxConsumer>(
            &scope(c),
            &OutboxConsumerKey {
                consumer_id: consumer.into(),
                partition: P,
            },
        )
        .map_or(0, |r| r.acked_order)
    }

    /// An event of `class` at `order` carrying the `object.committed` data of `key`'s version `generation`, committed
    /// (or, for `job.requested`, requested) by the commit `commit`.
    fn shaped(mem: &Mem, order: u64, class: EventClass, key: &[u8], generation: u8, commit: u8) {
        let c = Committed {
            generation: InternalGenerationId::from_bytes([generation; 16]).unwrap(),
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            ..committed(key, commit, 5)
        };
        let data = if class == EventClass::JobRequested {
            requested_data(c)
        } else {
            c.encode().unwrap()
        };
        emitted(mem, P, order, class, data);
    }

    /// (S3.9 slice 5) A `job.requested` event's data: the source `c` and a POST decision's binding.
    pub(super) fn requested_data(c: Committed) -> Vec<u8> {
        crate::exec::requested_event::RequestedEvent {
            source: c,
            binding: crate::exec::requested_event::JobBinding {
                principal: nv_stx_types::id::PrincipalId::from_bytes([0x5A; 16]).unwrap(),
                policy_generation: 1,
                target_digest: [0x0D; 32],
                action: "s3:GetObjectVersion".into(),
                audit_event_id: [0xAE; 16],
                credential_id: nv_stx_types::id::CredentialId::from_bytes([0xCE; 16]).unwrap(),
                credential_generation: 1,
                principal_state_generation: 1,
                namespace_epoch: 1,
                null_version: false,
                grant: nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap(),
            },
        }
        .encode()
        .unwrap()
    }

    /// (S3.9 slice 5; nv-stx7's SEAM-14 condition 2) DENY: a `job.requested` event whose data carries no valid binding
    /// (the source alone, as an `object.committed` payload) is never delivered: no job, no hook call. ALLOW: the same
    /// source with its binding is delivered once.
    #[test]
    fn s39_5_a_requested_event_without_its_binding_is_never_delivered() {
        static NOW: AtomicU64 = AtomicU64::new(96_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        let plain = Committed {
            generation: InternalGenerationId::from_bytes([0x38; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0x48; 16]).unwrap(),
            ..committed(b"k8", 0x28, 5)
        };
        emitted(
            &mem,
            P,
            1,
            EventClass::JobRequested,
            plain.encode().unwrap(),
        );
        shaped(&mem, 2, EventClass::JobRequested, b"k9", 0x39, 0x49);
        let (f, s) = feed();
        let f = f
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder([0xA8; 16], now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
        assert_eq!(keys(&s), vec![b"k9".to_vec()]);
        assert_eq!(enqueued(&f).len(), 1);
    }

    /// (S3.9 slice 5a, the SEAM-03 owner's condition 2) DENY both ways: over one outbox holding both classes in the
    /// same data shape, the `object.committed` feed never delivers a `job.requested` event and the `job.requested` feed
    /// never delivers an `object.committed` one. Each passes the other's events unseen under its own cursor (both reach
    /// the end), and each job carries its own feed's hook. The class is checked before the shared shape is decoded
    /// (`of_class`), so this holds even for a read that did not filter.
    #[test]
    fn s39_5a_each_feed_delivers_only_its_own_class_under_its_own_cursor_and_hook() {
        static NOW: AtomicU64 = AtomicU64::new(95_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::ObjectCommitted, b"k1", 0x31, 0x21);
        shaped(&mem, 2, EventClass::JobRequested, b"k2", 0x32, 0x22);
        shaped(&mem, 3, EventClass::ObjectCommitted, b"k3", 0x33, 0x23);
        shaped(&mem, 4, EventClass::AuditRequired, b"k4", 0x34, 0x24);
        let (fc, sc) = feed();
        let fc = fc.with_jobs(Jobs::with_holder(A, now));
        let (fr, sr) = feed();
        let fr = fr
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder(B, now));
        fc.committed(&c, bucket(), P);
        fr.committed(&c, bucket(), P);
        let run = block_on(fc.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (2, 0, 0));
        let run = block_on(fr.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.failed), (1, 0, 0));
        assert_eq!(keys(&sc), vec![b"k1".to_vec(), b"k3".to_vec()]);
        assert_eq!(keys(&sr), vec![b"k2".to_vec()]);
        assert_eq!(acked_by(&mem, &c, "dev-gate/object.committed"), 4);
        assert_eq!(acked_by(&mem, &c, "dev-gate/job.requested"), 4);
        for j in enqueued(&fc) {
            assert_eq!(job(&mem, &c, j).hook, "object.committed");
        }
        let jr = enqueued(&fr);
        assert_eq!(jr.len(), 1);
        let j = job(&mem, &c, jr[0]);
        assert_eq!(
            (j.hook.as_str(), j.input_order, j.job_state()),
            ("job.requested", 2, Some(JobState::Succeeded))
        );
        // the planted audit-class event (order 4) is this test's fixture, never a feed write: `only_feed_records` decodes
        // every audit event it finds as the feed's own ext.job.* record
        mem.outbox.lock().unwrap().remove(&(P, 4));
        only_feed_records(&mem);
        // the class check before decode, without the filtered read
        let ev = |class| OutboxEvent {
            r#type: event_type(class),
            ..OutboxEvent::default()
        };
        assert!(of_class(
            &ev(EventClass::JobRequested),
            EventClass::JobRequested
        ));
        assert!(!of_class(
            &ev(EventClass::ObjectCommitted),
            EventClass::JobRequested
        ));
        assert!(!of_class(
            &ev(EventClass::JobRequested),
            EventClass::ObjectCommitted
        ));
        let unknown = OutboxEvent {
            r#type: "nvstx.some-later-class.v1".into(),
            ..OutboxEvent::default()
        };
        assert!(!of_class(&unknown, EventClass::ObjectCommitted));
    }

    /// (S3.9 slice 5a, SEAM-03 owner ruling (ii) point 2) DENY: a row of a class this binary does not register (here in
    /// the very data shape both feeds decode) is delivered by neither feed, and neither feed stalls on it: each passes it
    /// unseen and its cursor reaches the end.
    #[test]
    fn s39_5a_an_unknown_class_row_is_delivered_by_neither_feed() {
        static NOW: AtomicU64 = AtomicU64::new(97_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::ObjectCommitted, b"k1", 0x31, 0x21);
        shaped(&mem, 2, EventClass::ObjectCommitted, b"k2", 0x32, 0x22);
        shaped(&mem, 3, EventClass::JobRequested, b"k3", 0x33, 0x23);
        mem.outbox
            .lock()
            .unwrap()
            .get_mut(&(P, 2))
            .unwrap()
            .1
            .r#type = "nvstx.some-later-class.v1".into();
        let (fc, sc) = feed();
        let fc = fc.with_jobs(Jobs::with_holder(A, now));
        let (fr, sr) = feed();
        let fr = fr
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder(B, now));
        fc.committed(&c, bucket(), P);
        fr.committed(&c, bucket(), P);
        assert_eq!(block_on(fc.run_once(&mem)).delivered, 1);
        assert_eq!(block_on(fr.run_once(&mem)).delivered, 1);
        assert_eq!(keys(&sc), vec![b"k1".to_vec()]);
        assert_eq!(keys(&sr), vec![b"k3".to_vec()]);
        assert_eq!(acked_by(&mem, &c, "dev-gate/object.committed"), 3);
        assert_eq!(acked_by(&mem, &c, "dev-gate/job.requested"), 3);
    }

    /// (S3.9 slice 5a) A request is its own job: a `job.requested` event of a version whose `object.committed` job
    /// already ran is a second job (its key the request's, never the version's), so its rerun is delivered, never
    /// deduped to the original; a second request of the same version is a third; the same request event met again
    /// resolves to its own job and is not delivered twice. Keys by the §3.18.3 encoding (`jobs::idempotency_key` with
    /// literal inputs): the action is the hook and the processing revision the low 64 bits of the request's commit ID.
    #[test]
    fn s39_5a_a_request_is_its_own_job_never_the_versions_committed_job() {
        static NOW: AtomicU64 = AtomicU64::new(96_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        // one version (generation 0x31), committed by 0x21, then requested by 0x41, by 0x42, and 0x41's event again
        shaped(&mem, 1, EventClass::ObjectCommitted, b"k1", 0x31, 0x21);
        shaped(&mem, 2, EventClass::JobRequested, b"k1", 0x31, 0x41);
        shaped(&mem, 3, EventClass::JobRequested, b"k1", 0x31, 0x42);
        shaped(&mem, 4, EventClass::JobRequested, b"k1", 0x31, 0x41);
        let (fc, sc) = feed();
        let fc = fc.with_jobs(Jobs::with_holder(A, now));
        let (fr, sr) = feed();
        let fr = fr
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder(B, now));
        fc.committed(&c, bucket(), P);
        fr.committed(&c, bucket(), P);
        assert_eq!(block_on(fc.run_once(&mem)).delivered, 1);
        let run = block_on(fr.run_once(&mem));
        assert_eq!((run.retried, run.failed), (0, 0));
        assert_eq!(sc.seen.lock().unwrap().len(), 1);
        assert_eq!(
            sr.seen.lock().unwrap().len(),
            2,
            "two requests, two deliveries; the repeated event is not delivered again"
        );
        let committed_job = job(&mem, &c, enqueued(&fc)[0]);
        let mut requested = Vec::new();
        for j in enqueued(&fr) {
            if !requested.contains(&j) {
                requested.push(j);
            }
        }
        assert_eq!(requested.len(), 2);
        let keys: Vec<Vec<u8>> = requested
            .iter()
            .map(|j| job(&mem, &c, *j).idempotency_key)
            .collect();
        let ns = ns_of(&c).1;
        let key = |rev: u64, action: &str| {
            crate::exec::jobs::idempotency_key(&ns, None, Some(&[0x31; 16]), rev, action)
                .unwrap()
                .to_vec()
        };
        assert_eq!(committed_job.idempotency_key, key(0, "object.committed"));
        for want in [
            key(0x4141_4141_4141_4141, "job.requested"),
            key(0x4242_4242_4242_4242, "job.requested"),
        ] {
            assert!(keys.contains(&want), "{want:02x?} in {keys:02x?}");
        }
        assert!(!keys.contains(&committed_job.idempotency_key));
        assert_eq!(acked_by(&mem, &c, "dev-gate/job.requested"), 4);
    }

    /// The request's own CommitId as the JobId the POST answered (`shaped(.., commit)`).
    fn request_job(commit: u8) -> nv_stx_types::id::JobId {
        nv_stx_types::id::JobId::from_bytes([commit; 16]).unwrap()
    }

    fn requested_feed(holder: [u8; 16], now: fn() -> u64) -> (CommittedFeed, Arc<Script>) {
        let (f, s) = feed();
        (
            f.with_kind(FeedKind::REQUESTED)
                .with_requested_mint(RequestedMint::Pass)
                .with_jobs(Jobs::with_holder(holder, now)),
            s,
        )
    }

    /// (S3.9 slice 5b B2) DENY: a `job.requested` feed with no source mint (`RequestedMint::Off`, the default) enqueues
    /// and acknowledges the request but never delivers its job: no hook call, the job stays queued and owed. ALLOW (the
    /// harness mint): the same store and feed delivers it.
    #[test]
    fn s39b2_a_requested_job_is_never_delivered_without_its_source_mint() {
        static NOW: AtomicU64 = AtomicU64::new(181_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x52);
        let (f, s) = feed();
        let f = f
            .with_kind(FeedKind::REQUESTED)
            .with_jobs(Jobs::with_holder(A, now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.enqueued, run.delivered), (1, 0));
        assert!(keys(&s).is_empty(), "no hook call");
        assert_eq!(
            job(&mem, &c, request_job(0x52)).job_state(),
            Some(JobState::Queued)
        );
        assert_eq!(f.pending_job(ns_of(&c), P, 1), Some(request_job(0x52)));
        let f = f.with_requested_mint(RequestedMint::Pass);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.delivered, 1);
        assert_eq!(keys(&s), vec![b"k1".to_vec()]);
    }

    /// (S3.9 slice 5b; SEAM-03 nv-stx5's condition 2, nv-stx's ruling: the job ID is the request's CommitId) The
    /// `job.requested` feed acknowledges a request once its job row is committed, NOT when the job ends: a delivery that
    /// fails leaves the cursor past the event (acked) and the job `retryable`. ALLOW: the job, whose ID is the request's
    /// CommitId, is delivered from its row on a later pass once its backoff passed, and succeeds; no second job.
    #[test]
    fn s39_5b_a_request_is_acked_at_enqueue_and_its_job_delivered_from_its_row() {
        static NOW: AtomicU64 = AtomicU64::new(180_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x51);
        let (f, s) = requested_feed(A, now);
        s.answers.lock().unwrap().push_back(RETRY);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(
            (run.enqueued, run.delivered, run.retried),
            (1, 0, 1),
            "enqueued and acknowledged; the delivery failed"
        );
        assert_eq!(
            acked_by(&mem, &c, "dev-gate/job.requested"),
            1,
            "acked at enqueue, not at the job's end"
        );
        assert_eq!(enqueued(&f), vec![request_job(0x51)]);
        let j = job(&mem, &c, request_job(0x51));
        assert_eq!(j.job_state(), Some(JobState::Retryable));
        assert_eq!(
            (j.input_order, j.input_commit_id.as_slice(), j.hook.as_str()),
            (1, &[0x51; 16][..], "job.requested")
        );
        assert_eq!(f.pending_job(ns_of(&c), P, 1), Some(request_job(0x51)));
        // the backoff passes: delivered from its row (the page reads nothing new)
        NOW.store(j.next_due_ms, Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.enqueued, run.delivered, run.retried), (0, 1, 0));
        assert_eq!(keys(&s), vec![b"k1".to_vec(); 2]);
        assert_eq!(
            job(&mem, &c, request_job(0x51)).job_state(),
            Some(JobState::Succeeded)
        );
        assert_eq!(enqueued(&f).len(), 1, "no second job");
        assert_eq!(f.pending_job(ns_of(&c), P, 1), None, "settled, forgotten");
        only_feed_records(&mem);
    }

    /// (S3.9 slice 5b; SEAM-03 nv-stx5's condition 2 trim test) DENY: while the feed runs, an unacknowledged request
    /// event past the retention window is not trimmed: its consumer holds the trim of its class. ALLOW: once its job row
    /// is committed and the event acked (the job itself still failing), the trim passes it.
    #[test]
    fn s39_5b_an_unacked_request_survives_the_trim_and_after_its_enqueue_the_trim_passes_it() {
        use nv_stx_object_io::pipeline::reclaim::{OUTBOX_RETENTION_NS, trim_outbox};
        static NOW: AtomicU64 = AtomicU64::new(190_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x52);
        // every mandatory consumer (here one standing in for them) has passed the event
        set_cursor(&mem, &c, 1);
        let held = [crate::exec::reclaim::REQUESTED_HELD];
        let trim = |mem: &Mem| {
            block_on(trim_outbox(
                mem,
                &scope(&c),
                P,
                &[CONSUMER],
                &held,
                bucket(),
                OUTBOX_RETENTION_NS * 4,
                || {
                    mint_bytes::<CommitKind>()
                        .and_then(|b| CommitId::from_bytes(b).map_err(|_| internal("mint")))
                },
            ))
            .unwrap()
        };
        let t = trim(&mem);
        assert_eq!(t.trimmed, 0, "unacked: held");
        assert_eq!(t.held_by.as_deref(), Some("dev-gate/job.requested"));
        let (f, s) = requested_feed(A, now);
        s.answers.lock().unwrap().push_back(RETRY);
        f.committed(&c, bucket(), P);
        assert_eq!(block_on(f.run_once(&mem)).enqueued, 1);
        assert_eq!(
            job(&mem, &c, request_job(0x52)).job_state(),
            Some(JobState::Retryable)
        );
        let t = trim(&mem);
        assert_eq!(
            (t.trimmed, t.held_by),
            (1, None),
            "acked at enqueue: trimmed"
        );
    }

    /// (S3.9 slice 5b; SEAM-14 nv-stx7's condition 5, SEAM-03 nv-stx5's condition 3) DENY: a job whose request event
    /// was trimmed after its enqueue is never run without it: its next delivery refuses it for good (dead-letter
    /// `MD_FEED_GAP`, not exhausted, so never replayed automatically), and the observer is not called again.
    #[test]
    fn s39_5b_a_job_whose_request_event_was_trimmed_is_refused_never_run() {
        static NOW: AtomicU64 = AtomicU64::new(200_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x53);
        let (f, s) = requested_feed(A, now);
        s.answers.lock().unwrap().push_back(RETRY);
        f.committed(&c, bucket(), P);
        assert_eq!(block_on(f.run_once(&mem)).retried, 1);
        // the retention trim removes the acked event while the job waits out its backoff
        mem.outbox.lock().unwrap().remove(&(P, 1));
        NOW.store(
            job(&mem, &c, request_job(0x53)).next_due_ms,
            Ordering::SeqCst,
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (0, 0, 1));
        assert_eq!(keys(&s).len(), 1, "never called again");
        let j = job(&mem, &c, request_job(0x53));
        assert_eq!(
            (j.job_state(), j.outcome.as_str(), j.exhausted),
            (Some(JobState::DeadLetter), "MD_FEED_GAP", false)
        );
        assert_eq!(f.pending_job(ns_of(&c), P, 1), None);
    }

    /// (S3.9 slice 5b; SEAM-14 nv-stx7's condition 3: one event backs at most one job) DENY: a job row of another ID
    /// that names a request event's position (here a fresh-ID job a restarted coordinator resumes) is refused for good
    /// (`EXT_CAPABILITY_DENIED`) and never delivered: the event's job is only the one whose ID is its request CommitId.
    #[test]
    fn s39_5b_a_second_job_row_reaching_a_used_event_is_refused() {
        static NOW: AtomicU64 = AtomicU64::new(210_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x54);
        let jobs = Jobs::with_holder(B, now);
        let forged = block_on(jobs.enqueue(
            &mem,
            &scope(&c),
            bucket(),
            JobInput {
                binding: None,
                hook: "job.requested",
                partition: P,
                order: 1,
                commit_id: Some([0x54; 16]),
                idempotency: [0x77; 32],
            },
        ))
        .unwrap();
        assert_ne!(forged, request_job(0x54));
        let (f, s) = requested_feed(A, now);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.recorded, 1, "the forged row is refused");
        let j = job(&mem, &c, forged);
        assert_eq!(
            (j.job_state(), j.outcome.as_str()),
            (Some(JobState::DeadLetter), "EXT_CAPABILITY_DENIED")
        );
        assert!(keys(&s).is_empty(), "never delivered under the forged row");
    }

    /// (S3.9 slice 5b; SEAM-03 nv-stx5's condition 3) The replay of a dead-lettered request job. DENY: once its request
    /// event was trimmed, the replay fails explicitly (`MD_FEED_GAP`, counted, one WARN naming the job): the job stays
    /// dead-letter, nothing is rebuilt and the observer is not called; a later look does not try it again. ALLOW: a
    /// replay whose event is still retained queues the job again (no cursor moves back: it was acked at enqueue) and it
    /// is delivered once.
    #[test]
    fn s39_5b_a_requested_replay_after_its_event_was_trimmed_fails_explicitly() {
        static NOW: AtomicU64 = AtomicU64::new(220_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let dead_letter = |mem: &Mem, c: &RequestContext, f: &CommittedFeed, j| {
            for _ in 1..=5u32 {
                let r = block_on(f.run_once(mem));
                assert_eq!(r.retried + r.recorded, 1);
                NOW.store(job(mem, c, j).next_due_ms, Ordering::SeqCst);
            }
            let row = job(mem, c, j);
            assert_eq!(
                (row.job_state(), row.exhausted),
                (Some(JobState::DeadLetter), true)
            );
            row.next_due_ms
        };
        // ALLOW first: the event is retained
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x55);
        let (f, s) = requested_feed(A, now);
        s.answers.lock().unwrap().extend([RETRY; 5]);
        f.committed(&c, bucket(), P);
        let dead_at = dead_letter(&mem, &c, &f, request_job(0x55));
        NOW.store(
            dead_at + crate::exec::jobs::REVIVE_BASE_MS,
            Ordering::SeqCst,
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.revived, run.replay_refused), (1, 0));
        assert_eq!(acked_by(&mem, &c, "dev-gate/job.requested"), 1, "no rewind");
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.delivered, 1);
        assert_eq!(keys(&s).len(), 6);
        // DENY: the same, its event trimmed before the replay
        let (mem, c) = (Mem::default(), ctx());
        shaped(&mem, 1, EventClass::JobRequested, b"k1", 0x31, 0x56);
        let (f, s) = requested_feed(B, now);
        s.answers.lock().unwrap().extend([RETRY; 5]);
        f.committed(&c, bucket(), P);
        let dead_at = dead_letter(&mem, &c, &f, request_job(0x56));
        mem.outbox.lock().unwrap().remove(&(P, 1));
        NOW.store(
            dead_at + crate::exec::jobs::REVIVE_BASE_MS,
            Ordering::SeqCst,
        );
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.revived, run.replay_refused), (0, 1));
        let row = job(&mem, &c, request_job(0x56));
        assert_eq!(
            (row.job_state(), row.replays),
            (Some(JobState::DeadLetter), 0),
            "never replayed"
        );
        NOW.fetch_add(crate::exec::jobs::REVIVE_BASE_MS * 4, Ordering::SeqCst);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.revived, run.replay_refused), (0, 0), "not tried again");
        assert_eq!(keys(&s).len(), 5);
    }
}

/// WP-D2-05 slice 1: the feed's half of a derived output (SEAM-16 §3.15), over a stub sink; the publication itself is
/// object-io's `publication_tests` and the bed's.
mod derived_output {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::job::Job;

    use super::*;

    static NOW: AtomicU64 = AtomicU64::new(90_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }

    /// The sink's double: answers from a script (then a fresh version), and keeps every proposal.
    #[derive(Default)]
    struct Sink {
        answers: Mutex<VecDeque<Result<PublishedVersion, PublishFailure>>>,
        seen: Mutex<Vec<(NamespaceScope, DerivedOutputProposal)>>,
    }

    impl PublicationSink for Sink {
        fn publish_derived<'a>(
            &'a self,
            ctx: &'a RequestContext,
            p: &'a DerivedOutputProposal,
        ) -> nv_stx_extension_api::publication::PublishFuture<'a> {
            self.seen.lock().unwrap().push((*ctx.scope(), p.clone()));
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(PublishedVersion {
                    generation: [0x44; 16],
                    length: p.output.body.len() as u64,
                    etag: "\"e\"".into(),
                    replayed: false,
                }));
            Box::pin(async move { answer })
        }
    }

    use nv_stx_extension_api::publication::PublishedVersion;
    use nv_stx_types::scope::NamespaceScope;

    fn output() -> DerivedOutput {
        DerivedOutput {
            key: b".nvstx-derived/k1.txt".to_vec(),
            content_type: b"text/plain".to_vec(),
            body: b"hello".to_vec(),
        }
    }

    fn job_of(mem: &Mem, c: &RequestContext, p: &DerivedOutputProposal) -> Job {
        let j = nv_stx_types::id::JobId::from_bytes(p.job.job).unwrap();
        mem.get::<Job>(&scope(c), &JobKey { job: j })
            .expect("the job row")
    }

    fn one_event(mem: &Mem) {
        emitted(
            mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(b"k1", 0x21, 5).encode().unwrap(),
        );
    }

    /// ALLOW: an observer's output is proposed once, for the source version's bucket and key, under the job's own
    /// lease (its job ID and fence) and the source's namespace; once it is published the job succeeds and the cursor
    /// moves on.
    #[test]
    fn an_output_is_published_under_the_jobs_lease_and_its_job_succeeds() {
        let (mem, c) = (Mem::default(), ctx());
        one_event(&mem);
        let sink = Arc::new(Sink::default());
        let (f, s) = feed();
        let f = f
            .with_jobs(Jobs::with_holder([0xA1; 16], now))
            .with_sink(sink.clone());
        s.outputs.lock().unwrap().push_back(output());
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 0));
        let seen = sink.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let (ns, p) = &seen[0];
        assert_eq!(*ns, *c.scope());
        assert_eq!(
            (p.bucket, p.source_key.as_slice(), &p.output),
            (bucket(), &b"k1"[..], &output())
        );
        let j = job_of(&mem, &c, p);
        assert_eq!(j.fence, p.job.fence);
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!(acked(&mem, &c), 1);
    }

    /// (S4.7, SEAM-14 §3.16) The proposal names the invoking principal: the source version's own `owner_principal`,
    /// read with the page (never the context a later PUT handed the namespace, and never the provider's word); with no
    /// version row there is none, which a bucket with folders refuses.
    #[test]
    fn s47_folder_derived_the_proposal_names_the_source_versions_owner() {
        use nv_stx_metadata::authority::{ObjectVersionKey, Record, RecordKey};
        use nv_stx_metadata::records::publication::{
            EntryKind, ManifestRootRef, ObjectVersion, Representation,
        };
        for owner in [Some([0x0C; 16]), None] {
            let (mem, c) = (Mem::default(), ctx());
            one_event(&mem);
            if let Some(o) = owner {
                // the k1 version `one_event`'s event names, as its own publication wrote it
                let v = ObjectVersion {
                    generation: vec![0x31; 16],
                    version_seq: 1,
                    public_version: 2,
                    kind: EntryKind::Object as i32,
                    commit_id: vec![0x21; 16],
                    committed_at_ns: 1,
                    logical_length: 5,
                    etag: b"\"e\"".to_vec(),
                    manifest_root: Some(ManifestRootRef {
                        manifest_id: vec![0x34; 16],
                        page_count: 1,
                        root_digest: vec![0x35; 32],
                        page_format_version: 1,
                    }),
                    representation: Some(Representation {
                        encryption_profile: vec![0x36; 16],
                        pipeline_digest_alg: 1,
                        pipeline_digest: vec![0x37; 32],
                        record_format_version: 1,
                    }),
                    policy_generation: 4,
                    owner_principal: o.to_vec(),
                    ..ObjectVersion::default()
                };
                let mut body = Vec::new();
                v.encode_body(&mut body).unwrap();
                let k = ObjectVersionKey {
                    bucket: bucket(),
                    key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"k1").unwrap(),
                    generation: committed(b"k1", 0x21, 5).generation,
                };
                mem.rows
                    .lock()
                    .unwrap()
                    .insert(k.encode(&scope(&c)).unwrap(), (1, body));
            }
            let sink = Arc::new(Sink::default());
            let (f, s) = feed();
            let f = f
                .with_jobs(Jobs::with_holder([0xA1; 16], now))
                .with_sink(sink.clone());
            s.outputs.lock().unwrap().push_back(output());
            f.committed(&c, bucket(), P);
            block_on(f.run_once(&mem));
            let seen = sink.seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 1);
            assert_eq!(
                seen[0].1.invoker,
                owner.map(|o| nv_stx_types::id::PrincipalId::from_bytes(o).unwrap()),
                "{owner:?}"
            );
            // never the namespace's handed-over context's principal
            assert_ne!(seen[0].1.invoker, Some(c.principal().principal));
        }
    }

    /// (S3.9 P5, SEAM-16 owner nv-stx6's ruling) A VERSIONED source key's versions, delivered in reverse order: the feed
    /// fills each delivery's version from that version's own row (version 2 then version 1, both `versioned`), and each
    /// proposal names its own source generation and public versionId (the product's, never the worker's), so CP-008's
    /// per-version keys (`…/v2…`, `…/v1…`) each name their own source.
    /// - DENY: a delete marker on the key (`object.delete-marker`) is consumed and never delivered: no output.
    /// - DENY: a version whose row is gone when its event is read (deleted before the job) is proposed with no source
    ///   version, which the sink refuses (`IO_NOT_FOUND`, `derived::tests::s39p5_the_output_names_*`): never the key's
    ///   current version in its place.
    #[test]
    fn s39p5_a_versioned_keys_versions_each_name_their_own_source_in_reverse_order() {
        use nv_stx_metadata::authority::{ObjectVersionKey, Record, RecordKey};
        use nv_stx_metadata::records::publication::{
            EntryKind, ManifestRootRef, ObjectVersion, Representation,
        };
        use nv_stx_types::version::{PublicVersionId, VersionToken};
        let (mem, c) = (Mem::default(), ctx());
        let event = |commit: u8, seq: u64| Committed {
            version_seq: seq,
            ..committed(b"k1", commit, 5)
        };
        // two PUTs of k1 in an Enabled bucket, as their publications wrote them: version 1 (commit 0x21) and version 2
        // (commit 0x22), each `versioned` (public_version 2)
        for (commit, seq) in [(0x21, 1), (0x22, 2)] {
            let v = ObjectVersion {
                generation: event(commit, seq).generation.as_bytes().to_vec(),
                version_seq: seq,
                public_version: 2,
                kind: EntryKind::Object as i32,
                commit_id: vec![commit; 16],
                committed_at_ns: 1,
                logical_length: 5,
                etag: b"\"e\"".to_vec(),
                manifest_root: Some(ManifestRootRef {
                    manifest_id: vec![0x34; 16],
                    page_count: 1,
                    root_digest: vec![0x35; 32],
                    page_format_version: 1,
                }),
                representation: Some(Representation {
                    encryption_profile: vec![0x36; 16],
                    pipeline_digest_alg: 1,
                    pipeline_digest: vec![0x37; 32],
                    record_format_version: 1,
                }),
                policy_generation: 4,
                owner_principal: vec![0x0C; 16],
                ..ObjectVersion::default()
            };
            let mut body = Vec::new();
            v.encode_body(&mut body).unwrap();
            let k = ObjectVersionKey {
                bucket: bucket(),
                key: ObjectKey::from_wire_bytes(b"k1").unwrap(),
                generation: event(commit, seq).generation,
            };
            mem.rows
                .lock()
                .unwrap()
                .insert(k.encode(&scope(&c)).unwrap(), (1, body));
        }
        // delivered in REVERSE order: version 2's event, a delete marker on k1, version 1's event, then version 3's
        // (commit 0x23), whose row is gone (deleted before the job)
        let data = |commit: u8, seq: u64| event(commit, seq).encode().unwrap();
        emitted(&mem, P, 1, EventClass::ObjectCommitted, data(0x22, 2));
        emitted(&mem, P, 2, EventClass::ObjectDeleteMarker, vec![1; 8]);
        emitted(&mem, P, 3, EventClass::ObjectCommitted, data(0x21, 1));
        emitted(&mem, P, 4, EventClass::ObjectCommitted, data(0x23, 3));
        let sink = Arc::new(Sink::default());
        let (f, s) = feed();
        let f = f
            .with_jobs(Jobs::with_holder([0xA1; 16], now))
            .with_sink(sink.clone());
        s.outputs
            .lock()
            .unwrap()
            .extend([output(), output(), output()]);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.delivered, 3, "the delete marker is never delivered");
        assert_eq!(acked(&mem, &c), 4);
        // the feed filled each delivery from its own version row (the third: the event's sequence, kind unknown)
        let versions: Vec<(u64, u32)> = s
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|e| (e.version_seq, e.version_kind))
            .collect();
        assert_eq!(versions, vec![(2, 2), (1, 2), (3, 0)]);
        // ALLOW: each proposal names its own source version, in the order delivered
        let token =
            |commit: u8| PublicVersionId::Versioned(VersionToken::of(event(commit, 1).generation));
        let seen: Vec<([u8; 16], Option<PublicVersionId>)> = sink
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p)| (p.source_generation, p.source_version))
            .collect();
        assert_eq!(
            seen,
            vec![
                (*event(0x22, 2).generation.as_bytes(), Some(token(0x22))),
                (*event(0x21, 1).generation.as_bytes(), Some(token(0x21))),
                // DENY: deleted before the job: no source version, never another version's
                (*event(0x23, 3).generation.as_bytes(), None),
            ]
        );
    }

    /// DENY: an output the sink refuses (here the grant: `EXT_CAPABILITY_DENIED`) dead-letters its job with that code,
    /// never `Done`; with no sink at all every output is refused the same way.
    #[test]
    fn deny_a_refused_output_dead_letters_its_job() {
        for with_sink in [true, false] {
            let (mem, c) = (Mem::default(), ctx());
            one_event(&mem);
            let sink = Arc::new(Sink::default());
            sink.answers
                .lock()
                .unwrap()
                .push_back(Err(PublishFailure::Refused(
                    nv_stx_errors::ext::EXT_CAPABILITY_DENIED,
                )));
            let (f, s) = feed();
            let mut f = f.with_jobs(Jobs::with_holder([0xA1; 16], now));
            if with_sink {
                f = f.with_sink(sink.clone());
            }
            s.outputs.lock().unwrap().push_back(output());
            f.committed(&c, bucket(), P);
            let run = block_on(f.run_once(&mem));
            assert_eq!(
                (run.delivered, run.recorded),
                (0, 1),
                "with a sink: {with_sink}"
            );
            let ids = f.jobs.as_ref().unwrap().enqueued.lock().unwrap().clone();
            assert_eq!(ids.len(), 1);
            let j = mem
                .get::<Job>(&scope(&c), &JobKey { job: ids[0] })
                .expect("the job row");
            assert_eq!(j.job_state(), Some(JobState::DeadLetter));
            assert_eq!(j.outcome, "EXT_CAPABILITY_DENIED");
        }
    }

    /// SEAM-16 INV-EXT-35, the origin marker. DENY: an event a derived publication wrote (payload v2) is never
    /// dispatched, so an output cannot re-trigger the hook. ALLOW: a client's own object under the generated prefix is
    /// an ordinary v1 event and is delivered (the marker is the payload's, never the key's).
    #[test]
    fn a_derived_event_is_never_dispatched_and_a_clients_object_under_the_prefix_is() {
        let (mem, c) = (Mem::default(), ctx());
        emitted(
            &mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(b".nvstx-derived/x.txt", 0x21, 5)
                .encode_derived()
                .unwrap(),
        );
        emitted(
            &mem,
            P,
            2,
            EventClass::ObjectCommitted,
            committed(b".nvstx-derived/y.txt", 0x22, 5)
                .encode()
                .unwrap(),
        );
        let (f, s) = feed();
        let f = f.with_jobs(Jobs::with_holder([0xA1; 16], now));
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!(run.delivered, 1);
        assert_eq!(keys(&s), vec![b".nvstx-derived/y.txt".to_vec()]);
        assert_eq!(acked(&mem, &c), 2);
    }

    /// (S3.9 slice 5a, with the XO's lineage-on check) ALLOW: a `job.requested` job's output is proposed for exactly
    /// the pinned version the request names (its bucket, key and generation), under that job's own lease and the
    /// request's own idempotency key (never the version's `object.committed` key, so the sink publishes a new output
    /// version). With `[dev_gate] lineage` on, the DerivedSink's [`crate::exec::derived::lineage_of`] builds the
    /// output's DerivedArtifact from that proposal: its one source is the pinned generation. (The real-TiKV half,
    /// field 24 and the `0x17` row written in the publication, is `lineage_e2e_tests`.)
    #[cfg(feature = "dev-gate")]
    #[test]
    fn s39_5a_a_requested_output_names_the_pinned_generation_and_its_lineage_records_it() {
        let (mem, c) = (Mem::default(), ctx());
        let request = Committed {
            generation: InternalGenerationId::from_bytes([0x37; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0x47; 16]).unwrap(),
            ..committed(b"k7", 0x27, 5)
        };
        emitted(
            &mem,
            P,
            1,
            EventClass::JobRequested,
            super::jobs::requested_data(request),
        );
        let sink = Arc::new(Sink::default());
        let (f, s) = feed();
        let f = f
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder([0xA7; 16], now))
            .with_sink(sink.clone());
        s.outputs.lock().unwrap().push_back(output());
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.retried, run.recorded), (1, 0, 0));
        let seen = sink.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let (_, p) = &seen[0];
        assert_eq!(
            (p.bucket, p.source_key.as_slice(), p.source_generation),
            (bucket(), &b"k7"[..], [0x37; 16])
        );
        let j = job_of(&mem, &c, p);
        assert_eq!(j.hook, "job.requested");
        assert_eq!(j.idempotency_key, p.idempotency.to_vec());
        let ns = *c.scope().namespace.as_bytes();
        let committed_key =
            crate::exec::jobs::idempotency_key(&ns, None, Some(&[0x37; 16]), 0, "object.committed")
                .unwrap();
        assert_ne!(p.idempotency, committed_key);
        let lineage = crate::exec::derived::tests::lineage_on_for(
            p.bucket,
            &p.source_key,
            p.source_generation,
        );
        assert_eq!(lineage.sources.len(), 1);
        let src = &lineage.sources[0];
        assert_eq!(
            (
                src.bucket_id.as_slice(),
                src.key.as_slice(),
                src.generation.as_slice()
            ),
            (
                bucket().as_bytes().as_slice(),
                &b"k7"[..],
                &[0x37u8; 16][..]
            )
        );
    }

    // ---- S3.5 part (c): a product build's derived output, its grant pointer from the job's PluginBinding ------------

    use nv_stx_encoded_store::receipt::DurabilityReceipt;
    use nv_stx_encoded_store::store::{
        EncodedRecord, EncodedStore, PfError, ReadRequest, StoreOps, StoreScope, WriteBatch,
    };
    use nv_stx_metadata::authority::NamespaceKey as _;
    use nv_stx_metadata::records::destination_grant::{ACTION_DERIVED_CREATE, GrantState};
    use nv_stx_object_io::pipeline::engine::{EngineLimits, PutCondition, PutMetadata, PutRequest};
    use nv_stx_object_io::pipeline::publication::{PublishRequest, RetentionJudgement, publish};
    use nv_stx_types::id::{AllocationId, DestinationGrantId, ScopedCapabilityId, StagingLeaseId};

    /// The release the binding pins, the port serves and every grant here names.
    const RELEASE: [u8; 32] = [0xD1; 32];
    /// The grant the bucket's binding names in its field 17 `output`.
    const BOUND_GRANT: [u8; 16] = [0xB6; 16];
    /// The sink's own pointer (a bed's `[dev_gate] output_grant`), with a live row: it must never stand in for a binding.
    const HOST_GRANT: [u8; 16] = [0xB7; 16];
    /// The generation the product sink publishes the output at.
    const OUTPUT_GENERATION: [u8; 16] = [0x6E; 16];

    /// A store that writes and reads nothing: a derived output is published inline, so no record is ever written.
    struct NoRecords;

    impl EncodedStore for NoRecords {
        async fn write_records(
            &self,
            _: &StoreScope,
            _: WriteBatch<'_>,
        ) -> Result<Vec<DurabilityReceipt>, PfError> {
            Err(NvStxError::builder(err::ERR_UNSUPPORTED).build())
        }

        async fn read_record<'b>(
            &self,
            _: &StoreScope,
            _: ReadRequest,
            _: &'b mut [u8],
        ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
            Err(NvStxError::builder(err::ERR_UNSUPPORTED).build())
        }
    }

    /// The product sink's half over the feed's own store: `derived::precheck` chooses the DestinationGrant pointer
    /// exactly as `DerivedSink::publish` does (`host` being the sink's own pointer, `None` in a product start), then the
    /// output is ingested inline and published by the real SEAM-05 publication under the sink's own `StorageJob`: the
    /// job fence and the grant row read with `get_for_update` in the publication's transaction, under the output's
    /// namespace scope. (The job context, quota and folder steps before it are `DerivedSink`'s, unchanged by S3.5 (c).)
    struct ProductSink {
        mem: Arc<Mem>,
        host: Option<DestinationGrantId>,
        /// The pointer each proposal was published under (`None`: refused before any work).
        chosen: Mutex<Vec<Option<DestinationGrantId>>>,
        /// (S4.23 t5 slice 2) The extension each proposal was published as (`derived::job_extension`, as
        /// `DerivedSink::publish` decides it), or its refusal.
        exts: Mutex<Vec<Result<crate::exec::derived::ExtensionRef, PublishFailure>>>,
        /// (S3.9) The code of each publication the real SEAM-05 publication refused.
        refused: Mutex<Vec<nv_stx_errors::ErrorCode>>,
    }

    /// The sink's own extension: a bed's (its release, its real uid, no binding).
    fn host_ext() -> crate::exec::derived::ExtensionRef {
        crate::exec::derived::ExtensionRef {
            release_digest: RELEASE,
            provider_uid: 1000,
            binding: [0u8; 16],
        }
    }

    impl ProductSink {
        fn publish(
            &self,
            ctx: &RequestContext,
            p: &DerivedOutputProposal,
        ) -> Result<PublishedVersion, PublishFailure> {
            let limits = EngineLimits::DEFAULT;
            let grant = crate::exec::derived::precheck(self.host, &limits, p);
            self.chosen.lock().unwrap().push(grant.ok());
            let grant = grant?;
            // S4.23 t5 slice 2: the job's own extension, whose release the grant row must cover
            let ext = crate::exec::derived::job_extension(&host_ext(), p);
            self.exts.lock().unwrap().push(ext);
            let ext = ext?;
            let put = PutRequest {
                bucket: p.bucket,
                key: ObjectKey::from_wire_bytes(&p.output.key).unwrap(),
                len: p.output.body.len() as u64,
                conditional: PutCondition::IfNoneMatchAny,
                generation: InternalGenerationId::from_bytes(OUTPUT_GENERATION).unwrap(),
                metadata: PutMetadata {
                    content_type: p.output.content_type.clone(),
                    user_metadata: Vec::new(),
                    tags: Vec::new(),
                },
                expected_head: None,
            };
            let s = ctx.scope();
            let store_scope = StoreScope {
                capability: ScopedCapabilityId::from_bytes(p.job.job).unwrap(),
                tenant: s.tenant,
                namespace: s.namespace,
                allocation: AllocationId::from_bytes([0x21; 16]).unwrap(),
                allocation_generation: 1,
                ops: StoreOps::WRITE,
                writer_epoch: Some(1),
            };
            let ready = block_on(crate::exec::route_put::ingest_derived(
                ctx,
                &NoRecords,
                store_scope,
                &put,
                &limits,
                StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
                &p.output.body,
                &mut OsEntropy::new(),
            ))
            .unwrap();
            let verdict = ready.kernel_verdict(CommitId::from_bytes([0x61; 16]).unwrap());
            let job = crate::exec::derived::StorageJob::new(
                nv_stx_types::id::JobId::from_bytes(p.job.job).unwrap(),
                p.job.fence,
                p.bucket,
                grant,
                ext.release_digest,
                || 5_000,
                None,
            )
            // as `DerivedSink::publish` (S3.9, CT-EXT-38): the binding's generation is rechecked in the publication
            .with_binding_bucket(p.bucket);
            let req = PublishRequest {
                retention: RetentionJudgement::InTransaction(None),
                inline: ready.inline(),
                etag: ready.inline_etag().unwrap(),
                committed_at_ns: 1,
                staged_event_id: None,
                committed_event_id: Some(OutboxEventId::from_bytes([0x25; 16]).unwrap()),
                job: Some(&job),
                ..crate::exec::serve::drive_tests::publish_request_default(ctx, &put, &verdict)
            };
            match block_on(publish(&*self.mem, &req)) {
                Ok(_) => Ok(PublishedVersion {
                    generation: OUTPUT_GENERATION,
                    length: put.len,
                    etag: String::new(),
                    replayed: false,
                }),
                Err(e) => {
                    self.refused.lock().unwrap().push(e.code());
                    Err(PublishFailure::Refused(e.code()))
                }
            }
        }
    }

    impl PublicationSink for ProductSink {
        fn publish_derived<'a>(
            &'a self,
            ctx: &'a RequestContext,
            p: &'a DerivedOutputProposal,
        ) -> nv_stx_extension_api::publication::PublishFuture<'a> {
            let answer = self.publish(ctx, p);
            Box::pin(async move { answer })
        }
    }

    /// Stores the bucket's binding-set head and its one binding: an active `object.committed` observer pinned to
    /// [`RELEASE`], with field 17 `output` naming `output` (`None`: no output).
    fn bind(mem: &Mem, c: &RequestContext, output: Option<[u8; 16]>) {
        bind_hook(mem, c, output, 8);
    }

    /// [`bind`], the binding subscribed to `hook` (S3.9: 22, `job.requested`).
    fn bind_hook(mem: &Mem, c: &RequestContext, output: Option<[u8; 16]>, hook: u32) {
        use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
        use nv_stx_metadata::records::plugin_binding::{
            BindingOutput, BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding,
            Subscription,
        };
        let s = scope(c);
        let mut head = Vec::new();
        BindingSetHead {
            binding_set_generation: 1,
        }
        .encode_body(&mut head)
        .unwrap();
        let b = PluginBinding {
            binding_id: vec![1; 16],
            generation: 1,
            bucket_id: bucket().as_bytes().to_vec(),
            installation_id: vec![0x55; 16],
            installation_generation: 1,
            release_digest: RELEASE.to_vec(),
            schema_digest: vec![0xCD; 32],
            desired_state: DesiredState::Enabled as i32,
            disable_mode: 0,
            effective_state: EffectiveState::Active as i32,
            reason: 0,
            subscriptions: vec![Subscription {
                hook,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            }],
            order: 1,
            output: output.map(|g| BindingOutput::of(DestinationGrantId::from_bytes(g).unwrap())),
            settings: None,
            created_by: None,
        };
        let mut body = Vec::new();
        b.encode_body(&mut body).unwrap();
        let k = PluginBindingKey::binding(
            bucket(),
            nv_stx_types::id::BindingId::from_bytes([1; 16]).unwrap(),
            1,
        )
        .unwrap();
        let mut rows = mem.rows.lock().unwrap();
        rows.insert(
            PluginBindingKey::head(bucket()).encode(&s).unwrap(),
            (1, head),
        );
        rows.insert(k.encode(&s).unwrap(), (1, body));
    }

    /// Stores an active grant `grant` on `bucket` for [`RELEASE`] with `nvstx:derived.create`, under namespace `ns`, as
    /// CP-019's grant writer would.
    fn grant_row(mem: &Mem, ns: &NamespaceScope, grant: [u8; 16], bucket: BucketId) {
        use nv_stx_metadata::authority::Record as _;
        let g = DestinationGrant {
            grant_id: grant.to_vec(),
            bucket: bucket.as_bytes().to_vec(),
            release_digest: RELEASE.to_vec(),
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.into()],
            granted_by: vec![0x08; 16],
            created_ms: 1_000,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        };
        let mut body = Vec::new();
        g.encode_body(&mut body).unwrap();
        let k = DestinationGrantKey {
            grant: DestinationGrantId::from_bytes(grant).unwrap(),
        }
        .encode_in(ns)
        .unwrap();
        mem.rows.lock().unwrap().insert(k, (1, body));
    }

    /// One `object.committed` job of `k1` whose observer answers one output, through the product sink (its own pointer
    /// `host`) over `mem`: the job's run counts, its row, and the pointer the sink published under.
    fn run_product(
        mem: &Arc<Mem>,
        c: &RequestContext,
        host: Option<[u8; 16]>,
    ) -> ((usize, usize), Job, Vec<Option<DestinationGrantId>>) {
        run_product_exts(mem, c, host).0
    }

    /// [`run_product`], with the extension each proposal was published as.
    #[allow(clippy::type_complexity)]
    fn run_product_exts(
        mem: &Arc<Mem>,
        c: &RequestContext,
        host: Option<[u8; 16]>,
    ) -> (
        ((usize, usize), Job, Vec<Option<DestinationGrantId>>),
        Vec<Result<crate::exec::derived::ExtensionRef, PublishFailure>>,
    ) {
        one_event(mem);
        let sink = Arc::new(ProductSink {
            mem: mem.clone(),
            host: host.map(|g| DestinationGrantId::from_bytes(g).unwrap()),
            chosen: Mutex::default(),
            exts: Mutex::default(),
            refused: Mutex::default(),
        });
        let port = Arc::new(Script {
            package: Some(RELEASE),
            ..Script::default()
        });
        port.outputs.lock().unwrap().push_back(output());
        let f = CommittedFeed::new(
            Box::new(Port(port.clone())),
            Arc::default(),
            crate::stamp::tests::ANY,
        )
        .with_jobs(Jobs::with_holder([0xA1; 16], now))
        .with_sink(sink.clone());
        f.committed(c, bucket(), P);
        let run = block_on(f.run_once(&**mem));
        assert_eq!(keys(&port), vec![b"k1".to_vec()], "the bound observer ran");
        let ids = f.jobs.as_ref().unwrap().enqueued.lock().unwrap().clone();
        assert_eq!(ids.len(), 1);
        let j = mem
            .get::<Job>(&scope(c), &JobKey { job: ids[0] })
            .expect("the job row");
        let chosen = sink.chosen.lock().unwrap().clone();
        let exts = sink.exts.lock().unwrap().clone();
        (((run.delivered, run.recorded), j, chosen), exts)
    }

    /// S3.5 part (c) (SEAM-16 §3.8 `output`, §3.15; SEAM-14 §3.16 INV-AUZ-36), in a `data-path` build without
    /// `bed-config-source` (the product's `default` and `generic`): a derived output of a job under a PluginBinding is
    /// published under that binding's field 17 `output.destination_grant`, read by the feed with the event, and the
    /// publication's own grant-row read is the authority.
    /// ALLOW: the binding names grant B, whose row covers the source bucket and release in the job's namespace: the
    /// output is published under B (never the host's pointer H, though H's row is live too), and the job succeeds with
    /// the output's generation recorded.
    /// DENY (each `EXT_CAPABILITY_DENIED`, the job dead-lettered, nothing published): the binding names no output (the
    /// host's live H never stands in; refused before any work); it names B but B's row is for another bucket; it names
    /// B but B's row is another tenant's namespace's (the namespace-scoped read conceals it).
    /// PRESERVE: a job under no binding record still publishes under the host's own pointer (the bed's path).
    #[test]
    fn s35c_a_bound_output_publishes_under_its_bindings_grant_and_never_another() {
        let other_bucket = BucketId::from_bytes([0x44; 16]).unwrap();
        let other_tenant = NamespaceScope {
            tenant: nv_stx_types::id::TenantId::from_bytes([9; 16]).unwrap(),
            namespace: ctx().scope().namespace,
        };
        let bound = DestinationGrantId::from_bytes(BOUND_GRANT).unwrap();
        let host = DestinationGrantId::from_bytes(HOST_GRANT).unwrap();

        // ALLOW: the binding's grant, with the host's live pointer beside it
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        bind(&mem, &c, Some(BOUND_GRANT));
        grant_row(&mem, c.scope(), BOUND_GRANT, bucket());
        grant_row(&mem, c.scope(), HOST_GRANT, bucket());
        let ((delivered, recorded), j, chosen) = run_product(&mem, &c, Some(HOST_GRANT));
        assert_eq!((delivered, recorded), (1, 0), "published");
        assert_eq!(chosen, vec![Some(bound)], "under the binding's grant only");
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!(j.output_generation, OUTPUT_GENERATION.to_vec());

        // DENY: each case refused for good, nothing published
        let cases = [
            ("the binding names no output", None, None, None),
            (
                "the binding's grant is for another bucket",
                Some(BOUND_GRANT),
                Some((*c.scope(), other_bucket)),
                Some(bound),
            ),
            (
                "the binding's grant is another tenant's namespace's",
                Some(BOUND_GRANT),
                Some((other_tenant, bucket())),
                Some(bound),
            ),
        ];
        for (what, output, row, want) in cases {
            let (mem, c) = (Arc::new(Mem::default()), ctx());
            bind(&mem, &c, output);
            if let Some((ns, b)) = row {
                grant_row(&mem, &ns, BOUND_GRANT, b);
            }
            grant_row(&mem, c.scope(), HOST_GRANT, bucket());
            let ((delivered, recorded), j, chosen) = run_product(&mem, &c, Some(HOST_GRANT));
            assert_eq!((delivered, recorded), (0, 1), "{what}: refused for good");
            assert_eq!(chosen, vec![want], "{what}: the pointer");
            assert_eq!(j.job_state(), Some(JobState::DeadLetter), "{what}");
            assert_eq!(j.outcome, "EXT_CAPABILITY_DENIED", "{what}");
            assert!(j.output_generation.is_empty(), "{what}: nothing published");
        }

        // PRESERVE: no binding record: the host's own pointer (a product sink has none, so it would be refused)
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        grant_row(&mem, c.scope(), HOST_GRANT, bucket());
        let ((delivered, _), j, chosen) = run_product(&mem, &c, Some(HOST_GRANT));
        assert_eq!(delivered, 1);
        assert_eq!(chosen, vec![Some(host)]);
        assert_eq!(j.output_generation, OUTPUT_GENERATION.to_vec());
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        let ((_, recorded), j, chosen) = run_product(&mem, &c, None);
        assert_eq!(
            (recorded, chosen),
            (1, vec![None]),
            "a product sink names none"
        );
        assert_eq!(j.outcome, "EXT_CAPABILITY_DENIED");
    }

    /// (S3.9, CT-EXT-38) What CP-019's cancel transaction leaves of [`bind_hook`]'s binding, as raw rows: generation 1
    /// deleted, generation 2 desired Disabled with mode Cancel, the head at 2. Applied by the returned closure.
    fn cancel_rows(mem: &Arc<Mem>, c: &RequestContext) -> impl FnOnce() + Send + 'static {
        use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
        use nv_stx_metadata::records::plugin_binding::{
            BindingSetHead, DesiredState, DisableMode, EffectiveState, PluginBinding,
        };
        let s = scope(c);
        let key = |g| {
            PluginBindingKey::binding(
                bucket(),
                nv_stx_types::id::BindingId::from_bytes([1; 16]).unwrap(),
                g,
            )
            .unwrap()
        };
        let live = mem.get::<PluginBinding>(&s, &key(1)).expect("the binding");
        let cancelled = PluginBinding {
            generation: 2,
            desired_state: DesiredState::Disabled as i32,
            disable_mode: DisableMode::Cancel as i32,
            effective_state: EffectiveState::Disabled as i32,
            ..live
        };
        let (mut body, mut head) = (Vec::new(), Vec::new());
        cancelled.encode_body(&mut body).unwrap();
        BindingSetHead {
            binding_set_generation: 2,
        }
        .encode_body(&mut head)
        .unwrap();
        let (k1, k2) = (key(1).encode(&s).unwrap(), key(2).encode(&s).unwrap());
        let hk = PluginBindingKey::head(bucket()).encode(&s).unwrap();
        let mem = mem.clone();
        move || {
            let mut rows = mem.rows.lock().unwrap();
            rows.remove(&k1);
            rows.insert(k2, (1, body));
            rows.insert(hk, (2, head));
        }
    }

    /// (S3.9, CT-EXT-38; the pilot review's HIGH) A `job.requested` job (a client's POST) through the real feed and the
    /// real SEAM-05 publication. Its job row records the binding and generation the page read (Job fields 20/21).
    /// DENY: the owner disables the binding with cancel while the job's worker runs: the stale worker's output is refused
    /// `EXT_LEASE_FENCED` by the publication's recheck and the feed's checkpoint is refused too, so nothing is published
    /// (no version, no head, no output generation on the job) and the job is not settled. ALLOW: the same requested job on
    /// a live binding publishes.
    #[test]
    fn s39_a_requested_job_is_fenced_by_a_cancel_and_publishes_nothing() {
        let run = |cancel: bool| {
            let (mem, c) = (Arc::new(Mem::default()), ctx());
            bind_hook(&mem, &c, Some(BOUND_GRANT), 22);
            grant_row(&mem, c.scope(), BOUND_GRANT, bucket());
            let request = Committed {
                generation: InternalGenerationId::from_bytes([0x37; 16]).unwrap(),
                commit_id: CommitId::from_bytes([0x47; 16]).unwrap(),
                ..committed(b"k7", 0x27, 5)
            };
            emitted(
                &mem,
                P,
                1,
                EventClass::JobRequested,
                super::jobs::requested_data(request),
            );
            let sink = Arc::new(ProductSink {
                mem: mem.clone(),
                host: None,
                chosen: Mutex::default(),
                exts: Mutex::default(),
                refused: Mutex::default(),
            });
            let port = Arc::new(Script {
                package: Some(RELEASE),
                ..Script::default()
            });
            port.outputs.lock().unwrap().push_back(output());
            if cancel {
                *port.during.lock().unwrap() = Some(Box::new(cancel_rows(&mem, &c)));
            }
            let f = CommittedFeed::new(
                Box::new(Port(port.clone())),
                Arc::default(),
                crate::stamp::tests::ANY,
            )
            .with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass)
            .with_jobs(Jobs::with_holder([0xA9; 16], now))
            .with_sink(sink.clone());
            f.committed(&c, bucket(), P);
            let r = block_on(f.run_once(&*mem));
            assert_eq!(keys(&port), vec![b"k7".to_vec()], "the worker ran");
            let ids = f.jobs.as_ref().unwrap().enqueued.lock().unwrap().clone();
            assert_eq!(ids.len(), 1);
            let j = mem
                .get::<Job>(&scope(&c), &JobKey { job: ids[0] })
                .expect("the job row");
            let refused = sink.refused.lock().unwrap().clone();
            (r, j, mem, refused)
        };
        // DENY
        let (r, j, mem, refused) = run(true);
        assert_eq!(
            refused,
            vec![nv_stx_errors::ext::EXT_LEASE_FENCED],
            "the publication's recheck refused the stale output"
        );
        assert_eq!(j.hook, "job.requested");
        assert_eq!(
            (j.binding_id.as_slice(), j.binding_generation),
            (&[1u8; 16][..], 1),
            "the requested job carries its binding's fields 20/21"
        );
        assert_eq!(
            (r.delivered, r.recorded),
            (0, 0),
            "not published, not settled"
        );
        assert!(j.output_generation.is_empty(), "no output recorded");
        assert!(
            mem.rows_of::<nv_stx_metadata::records::publication::ObjectVersion>()
                .is_empty()
                && mem
                    .rows_of::<nv_stx_metadata::records::publication::ObjectHead>()
                    .is_empty(),
            "no object published"
        );
        // ALLOW
        let (r, j, mem, refused) = run(false);
        assert!(refused.is_empty());
        assert_eq!(r.delivered, 1, "published");
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!(j.output_generation, OUTPUT_GENERATION.to_vec());
        assert_eq!(
            mem.rows_of::<nv_stx_metadata::records::publication::ObjectVersion>()
                .len(),
            1
        );
    }

    /// S4.23 t5 slice 2 (nv-stx6's SEAM-16 ruling and nv-stx7's SEAM-14 ruling of 19 November 2026), through the real
    /// feed and publication: a job under a PluginBinding publishes as that binding's extension, which the host's feed read
    /// from the job's own record, never the sink's.
    /// ALLOW: the bound output is published as (its binding, the release it pins, uid 0), and that job principal is the
    /// job's namespace's: the same extension in another namespace or tenant is another principal, and never the bed's.
    /// PRESERVE: a job under no binding record publishes as the sink's own extension (the bed is unchanged).
    #[test]
    fn s423s2_a_bound_output_is_published_as_its_bindings_extension() {
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        bind(&mem, &c, Some(BOUND_GRANT));
        grant_row(&mem, c.scope(), BOUND_GRANT, bucket());
        let (((delivered, _), j, _), exts) = run_product_exts(&mem, &c, None);
        assert_eq!(delivered, 1, "published");
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        let bound = crate::exec::derived::ExtensionRef {
            release_digest: RELEASE,
            provider_uid: 0,
            binding: [1; 16],
        };
        assert_eq!(exts, vec![Ok(bound)], "as the binding's own extension");
        let mine = crate::exec::derived::job_principal(c.scope(), &bound).unwrap();
        let mut other_ns = *c.scope();
        other_ns.namespace = nv_stx_types::id::NamespaceId::from_bytes([0x4B; 16]).unwrap();
        let mut other_tenant = *c.scope();
        other_tenant.tenant = nv_stx_types::id::TenantId::from_bytes([9; 16]).unwrap();
        assert_ne!(
            crate::exec::derived::job_principal(&other_ns, &bound),
            Some(mine)
        );
        assert_ne!(
            crate::exec::derived::job_principal(&other_tenant, &bound),
            Some(mine)
        );
        assert_ne!(
            crate::exec::derived::job_principal(c.scope(), &host_ext()),
            Some(mine),
            "never the bed's principal"
        );

        // PRESERVE: no binding record: the sink's own extension
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        grant_row(&mem, c.scope(), HOST_GRANT, bucket());
        let (((delivered, _), _, _), exts) = run_product_exts(&mem, &c, Some(HOST_GRANT));
        assert_eq!(delivered, 1);
        assert_eq!(exts, vec![Ok(host_ext())]);
    }
}

/// S3.4 (WP-D2-04 slice 1): a port that delivers each event as a job, so its worker heartbeats and checkpoints through
/// the event's lease, against the real coordinator over the in-memory double. The coordinator's record answers every
/// step; the feed's own checkpoint and finish are checked against it again, whatever the worker asked or saw (owner
/// constraint of 12 November 2026).
mod job_lease {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::job::{Job, MAX_JOB_PROGRESS_LEN};

    use super::*;
    use crate::exec::jobs::{LEASE_MS, SKEW_MS};

    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];

    /// What the worker does during its invocation, with the lease the port was handed; it returns what each step
    /// answered.
    type Act = Box<dyn FnOnce(&dyn JobLease) -> Vec<Result<(), ExtError>> + Send>;

    #[derive(Default)]
    struct JobScript {
        act: Mutex<Option<Act>>,
        answered: Mutex<Vec<Result<(), ExtError>>>,
        calls: Mutex<u32>,
    }

    struct JobPort(Arc<JobScript>);

    impl Deliver for JobPort {
        fn deliver(&self, _ev: &CommittedEvent) -> (Delivery, &'static str) {
            panic!("a job port is called only through deliver_job")
        }

        fn takes_job(&self) -> bool {
            true
        }

        fn deliver_job(
            &self,
            _ev: &CommittedEvent,
            lease: &dyn FeedLease,
        ) -> (Delivery, &'static str, Option<DerivedOutput>) {
            *self.0.calls.lock().unwrap() += 1;
            let act = self.0.act.lock().unwrap().take();
            if let Some(act) = act {
                let r = act(lease);
                self.0.answered.lock().unwrap().extend(r);
            }
            // the worker acknowledges the event either way: its answer never decides what the job comes to
            (Delivery::Delivered, ACK, None)
        }
    }

    fn feed(now: fn() -> u64) -> (Arc<CommittedFeed>, Arc<JobScript>) {
        let s = Arc::new(JobScript::default());
        let f = CommittedFeed::new(
            Box::new(JobPort(s.clone())),
            Arc::default(),
            crate::stamp::tests::ANY,
        )
        .with_jobs(Jobs::with_holder(A, now));
        (Arc::new(f), s)
    }

    fn ns_of(c: &RequestContext) -> NsKey {
        let s = c.scope();
        (*s.tenant.as_bytes(), *s.namespace.as_bytes())
    }

    fn job(mem: &Mem, c: &RequestContext, j: nv_stx_types::id::JobId) -> Job {
        mem.get::<Job>(&scope(c), &JobKey { job: j })
            .expect("the job row")
    }

    fn one_event(mem: &Mem) {
        emitted(
            mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(b"k1", 0x21, 5).encode().unwrap(),
        );
    }

    /// Owner's point (nv-stx, #2109): the coordinator's own refusal stays SEAM-03's `MD_LEASE_FENCED` and is mapped at
    /// the port. It reaches the worker as `EXT_LEASE_FENCED`, registered with effect `none` (nothing written); every other
    /// coordinator failure is `EXT_DEPENDENCY_UNAVAILABLE`, so no `MD_*` code is passed to a worker raw.
    #[test]
    fn the_port_maps_the_coordinator_s_fence_to_ext_lease_fenced_and_no_md_code_passes_raw() {
        use nv_stx_errors::{Effect, ext, md, registry};
        let fenced = NvStxError::builder(md::MD_LEASE_FENCED).build();
        assert_eq!(lease_refusal(&fenced), ExtError::LeaseFenced);
        let entry = registry::lookup(ext::EXT_LEASE_FENCED).expect("registered");
        assert_eq!(entry.name(), ExtError::LeaseFenced.code_name());
        assert_eq!(entry.effect(), Effect::None);
        for code in registry::entries().filter(|c| c.name().starts_with("MD_")) {
            if code.code() == md::MD_LEASE_FENCED {
                continue;
            }
            // an `unknown`-effect code (MD_AMBIGUOUS_COMMIT) carries its reconcile identity, as a raise site gives it
            let e = NvStxError::builder(code.code())
                .reconcile(nv_stx_errors::ReconcileRef::Commit { commit_id: 1 })
                .build();
            assert_eq!(
                lease_refusal(&e),
                ExtError::DependencyUnavailable,
                "{}",
                code.name()
            );
        }
    }

    /// The broker refuses a checkpoint over its bound before the port is asked; the bound is the job record's.
    #[test]
    fn the_broker_s_checkpoint_bound_is_the_job_record_s() {
        assert_eq!(
            nv_stx_extension::broker::job::MAX_CHECKPOINT,
            MAX_JOB_PROGRESS_LEN
        );
    }

    /// ALLOW: a worker that heartbeats keeps its job `running` past one `LEASE_MS` from the claim: each heartbeat renews
    /// the lease in the coordinator's record, so a second holder's claim at that time is refused (nothing written), and
    /// the worker's checkpoint is the job's progress until the feed records the answer and finishes it `succeeded`.
    #[test]
    fn a_worker_s_heartbeats_keep_its_job_past_one_lease_and_refuse_a_second_claimer() {
        static NOW: AtomicU64 = AtomicU64::new(200_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let (f, s) = feed(now);
        let claimed = Arc::new(Mutex::new(None));
        {
            let (mem, c, f, claimed) = (mem.clone(), c.clone(), f.clone(), claimed.clone());
            *s.act.lock().unwrap() = Some(Box::new(move |lease| {
                let jid = f.pending_job(ns_of(&c), P, 1).expect("the running job");
                let mut r = Vec::new();
                NOW.fetch_add(LEASE_MS / 2, Ordering::SeqCst);
                r.push(lease.heartbeat());
                // past the claim's own lease end: only the heartbeat's renewal holds the job now
                NOW.fetch_add(LEASE_MS / 2 + SKEW_MS + 1, Ordering::SeqCst);
                r.push(lease.heartbeat());
                let before = job(&mem, &c, jid);
                assert_eq!(before.job_state(), Some(JobState::Running));
                let other = Jobs::with_holder(B, now);
                let refused = block_on(other.claim(&*mem, &scope(&c), bucket(), jid));
                assert_eq!(job(&mem, &c, jid), before, "a refused claim writes nothing");
                *claimed.lock().unwrap() = Some(refused.map(|_| ()).map_err(|e| e.code()));
                r.push(lease.checkpoint(b"half"));
                assert_eq!(job(&mem, &c, jid).progress, b"half".to_vec());
                r
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!(*s.answered.lock().unwrap(), vec![Ok(()), Ok(()), Ok(())]);
        assert_eq!(
            *claimed.lock().unwrap(),
            Some(Err(nv_stx_errors::md::MD_LEASE_FENCED))
        );
        assert_eq!((run.delivered, run.retried), (1, 0));
        let j = job(
            &mem,
            &c,
            f.jobs.as_ref().unwrap().enqueued.lock().unwrap()[0],
        );
        assert_eq!(j.job_state(), Some(JobState::Succeeded));
        assert_eq!((j.fence, j.attempts), (1, 1));
        assert_eq!(j.progress, ACK.as_bytes().to_vec());
        assert_eq!(acked(&mem, &c), 1);
    }

    /// Review H1: a job port's page settles one event, so each job's lease steps run under a fresh page scope; two
    /// events are still both delivered in one pass, in order, each as its own job.
    #[test]
    fn a_job_port_delivers_each_event_under_its_own_page() {
        static NOW: AtomicU64 = AtomicU64::new(205_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        emitted(
            &mem,
            P,
            2,
            EventClass::ObjectCommitted,
            committed(b"k2", 0x22, 7).encode().unwrap(),
        );
        let (f, s) = feed(now);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.retried), (2, 0));
        assert_eq!(*s.calls.lock().unwrap(), 2);
        assert_eq!(f.jobs.as_ref().unwrap().enqueued.lock().unwrap().len(), 2);
        assert_eq!(acked(&mem, &c), 2);
    }

    /// DENY: the job is cancelled (fence + 1) while its worker runs: the worker's next heartbeat and checkpoint answer
    /// `EXT_LEASE_FENCED` from the coordinator's record and write nothing; the worker still acknowledges, and the feed's
    /// own checkpoint and finish are refused by the same record, so nothing is written and the cancel is the job's
    /// recorded outcome. ALLOW: the next pass moves the cursor past it without delivering it again.
    #[test]
    fn a_cancel_during_the_invocation_fences_the_worker_and_the_feed_s_finish() {
        static NOW: AtomicU64 = AtomicU64::new(210_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let (f, s) = feed(now);
        {
            let (mem, c, f) = (mem.clone(), c.clone(), f.clone());
            *s.act.lock().unwrap() = Some(Box::new(move |lease| {
                let jid = f.pending_job(ns_of(&c), P, 1).expect("the running job");
                let mut r = vec![lease.heartbeat()];
                let other = Jobs::with_holder(B, now);
                block_on(other.cancel(&*mem, &scope(&c), bucket(), jid, test_audit_node()))
                    .unwrap();
                let cancelled = job(&mem, &c, jid);
                r.push(lease.heartbeat());
                r.push(lease.checkpoint(b"late"));
                assert_eq!(
                    job(&mem, &c, jid),
                    cancelled,
                    "a fenced step writes nothing"
                );
                r
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!(
            *s.answered.lock().unwrap(),
            vec![
                Ok(()),
                Err(ExtError::LeaseFenced),
                Err(ExtError::LeaseFenced)
            ]
        );
        assert_eq!((run.delivered, run.retried), (0, 1));
        let jid = f.jobs.as_ref().unwrap().enqueued.lock().unwrap()[0];
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Cancelled));
        assert_eq!(j.fence, 2);
        assert!(
            j.progress.is_empty(),
            "nothing the fenced attempt learnt is written"
        );
        assert_eq!(acked(&mem, &c), 0);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.recorded), (0, 1));
        assert_eq!(*s.calls.lock().unwrap(), 1, "never delivered again");
        assert_eq!(acked(&mem, &c), 1);
    }

    /// §1a (owner constraint): the coordinator's record is the check, not the worker. The lease lapses while a worker
    /// that never heartbeats runs, and another holder takes the job over (fence 2). The old worker never called, so it
    /// saw no fence, and still the feed's late checkpoint and finish under fence 1 are refused, nothing of the old
    /// attempt is written, and the job stays the new holder's.
    #[test]
    fn a_late_finish_after_a_takeover_is_refused_without_any_worker_heartbeat() {
        static NOW: AtomicU64 = AtomicU64::new(220_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let (f, s) = feed(now);
        {
            let (mem, c, f) = (mem.clone(), c.clone(), f.clone());
            *s.act.lock().unwrap() = Some(Box::new(move |_lease| {
                let jid = f.pending_job(ns_of(&c), P, 1).expect("the running job");
                NOW.fetch_add(LEASE_MS + SKEW_MS, Ordering::SeqCst);
                let other = Jobs::with_holder(B, now);
                let l = block_on(other.claim(&*mem, &scope(&c), bucket(), jid)).unwrap();
                assert_eq!(l.fence, 2, "taken over");
                Vec::new()
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert!(
            s.answered.lock().unwrap().is_empty(),
            "the worker never called"
        );
        assert_eq!((run.delivered, run.retried), (0, 1));
        let jid = f.jobs.as_ref().unwrap().enqueued.lock().unwrap()[0];
        let j = job(&mem, &c, jid);
        assert_eq!(j.job_state(), Some(JobState::Leased));
        assert_eq!(j.fence, 2);
        assert_eq!(j.lease_holder, B.to_vec());
        assert!(
            j.progress.is_empty(),
            "the late attempt's checkpoint wrote nothing"
        );
        assert_eq!(acked(&mem, &c), 0);
    }

    /// (S4.24 slice 2, #3174 review M1) A catalog host whose page 1 ends past its last row: row `a`, resume key `m`;
    /// after `m`, row `x` and the end.
    struct Resuming {
        mem: Mem,
        /// Each page's cursor, and how long its context was minted to live.
        asked: Mutex<Vec<(Option<Vec<u8>>, std::time::Duration)>>,
    }

    impl CatalogRead for Resuming {
        fn page<'a>(
            &'a self,
            _source: Option<&'a RequestContext>,
            _bucket: BucketId,
            _at: Option<nv_stx_metadata::authority::ReadTs>,
            after: Option<&'a [u8]>,
            bound: PageBound,
        ) -> core::pin::Pin<
            Box<
                dyn core::future::Future<
                        Output = Result<
                            (nv_stx_metadata::authority::ReadTs, HostPage),
                            CatalogReadError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            use nv_stx_metadata::authority::ReadSnapshot as _;
            Box::pin(async move {
                let live = bound
                    .until
                    .saturating_duration_since(std::time::Instant::now());
                self.asked
                    .lock()
                    .unwrap()
                    .push((after.map(<[u8]>::to_vec), live));
                let scope = MetadataScope::from_verified(
                    &ctx(),
                    nv_stx_metadata::authority::ScopePurpose::ObjectIo,
                )
                .map_err(|_| CatalogReadError::Refused)?;
                let at = self
                    .mem
                    .read_snapshot(&scope, None)
                    .await
                    .map_err(|_| CatalogReadError::Retry)?
                    .read_ts();
                let row = |k: &str| nv_stx_extension::broker::job::CatalogRow {
                    key: k.as_bytes().to_vec(),
                    logical_length: 1,
                    etag: b"\"e\"".to_vec(),
                    last_modified_ns: 1,
                    storage_class: 0,
                };
                let page = match after {
                    None => CatalogPage {
                        rows: vec![row("a")],
                        done: false,
                        resume: Some(b"m".to_vec()),
                    },
                    Some(_) => CatalogPage {
                        rows: vec![row("x")],
                        done: true,
                        resume: None,
                    },
                };
                let versions = vec![
                    RowVersion {
                        generation: [0x31; 16],
                        null_version: true,
                    };
                    page.rows.len()
                ];
                Ok((at, HostPage { page, versions }))
            })
        }
    }

    /// (S4.24 slice 2, #3174 review M1) The real feed keeps a page's resume key as its snapshot's cursor, through the
    /// job's lease port as the broker calls it. ALLOW: the next scan after the resume key `m` is served (row `x`, the
    /// end). DENY: a scan naming page 1's last row `a` (no longer the cursor) is `EXT_HANDLE_INVALID` and reads
    /// nothing. And each page's context lives for the snapshot's lease (min(hold, the job's lease): 55 s here), not the
    /// 10 s publication bound, so the snapshot's first timestamp is held as long as the worker was told.
    #[test]
    fn s424_a_resume_key_is_the_feeds_next_cursor() {
        static NOW: AtomicU64 = AtomicU64::new(230_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let s = Arc::new(JobScript::default());
        let cat = Arc::new(Resuming {
            mem: Mem::default(),
            asked: Mutex::new(Vec::new()),
        });
        let f = Arc::new(
            CommittedFeed::new(
                Box::new(JobPort(s.clone())),
                Arc::default(),
                crate::stamp::tests::ANY,
            )
            .with_jobs(Jobs::with_holder(A, now))
            .with_catalog(cat.clone()),
        );
        let pages = Arc::new(Mutex::new(Vec::new()));
        {
            let pages = pages.clone();
            *s.act.lock().unwrap() = Some(Box::new(move |lease| {
                let mut r = vec![lease.catalog_open().map(|_| ())];
                let mut scan = |after: Option<&[u8]>| {
                    let p = lease.catalog_scan(after, 256, 64 * 1024);
                    r.push(p.as_ref().map(|_| ()).map_err(|e| *e));
                    if let Ok(p) = p {
                        pages.lock().unwrap().push(p);
                    }
                };
                scan(None);
                scan(Some(b"a"));
                scan(Some(b"m"));
                lease.catalog_close();
                r
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        assert_eq!(
            *s.answered.lock().unwrap(),
            vec![Ok(()), Ok(()), Err(ExtError::HandleInvalid), Ok(())],
            "open; page 1; DENY the last row as a cursor; ALLOW the resume key"
        );
        let pages = pages.lock().unwrap();
        assert_eq!(pages[0].resume.as_deref(), Some(&b"m"[..]));
        assert_eq!(pages[1].rows[0].key, b"x".to_vec());
        assert!(pages[1].done);
        let asked = cat.asked.lock().unwrap();
        assert_eq!(
            asked.iter().map(|(a, _)| a.clone()).collect::<Vec<_>>(),
            vec![None, Some(b"m".to_vec())],
            "the refused scan read nothing; the next page was asked after the resume key"
        );
        assert!(
            asked
                .iter()
                .all(|(_, live)| *live > std::time::Duration::from_secs(50)),
            "each page's context lives for the snapshot's lease (55 s), not 10 s: {asked:?}"
        );
    }

    /// (S4.25 sweep) A catalog host whose one page serves rows `a` (generation 0x3A, the null version) and `b`
    /// (generation 0x3B, a versioned one), each with the version it read kept host-side.
    struct Served {
        mem: Mem,
    }

    const SERVED_A: [u8; 16] = [0x3A; 16];
    const SERVED_B: [u8; 16] = [0x3B; 16];

    impl CatalogRead for Served {
        fn page<'a>(
            &'a self,
            _source: Option<&'a RequestContext>,
            _bucket: BucketId,
            _at: Option<nv_stx_metadata::authority::ReadTs>,
            _after: Option<&'a [u8]>,
            _bound: PageBound,
        ) -> core::pin::Pin<
            Box<
                dyn core::future::Future<
                        Output = Result<
                            (nv_stx_metadata::authority::ReadTs, HostPage),
                            CatalogReadError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            use nv_stx_metadata::authority::ReadSnapshot as _;
            Box::pin(async move {
                let scope = MetadataScope::from_verified(
                    &ctx(),
                    nv_stx_metadata::authority::ScopePurpose::ObjectIo,
                )
                .map_err(|_| CatalogReadError::Refused)?;
                let at = self
                    .mem
                    .read_snapshot(&scope, None)
                    .await
                    .map_err(|_| CatalogReadError::Retry)?
                    .read_ts();
                let row = |k: &str| nv_stx_extension::broker::job::CatalogRow {
                    key: k.as_bytes().to_vec(),
                    logical_length: 1,
                    etag: b"\"e\"".to_vec(),
                    last_modified_ns: 1,
                    storage_class: 0,
                };
                let page = CatalogPage {
                    rows: vec![row("a"), row("b")],
                    done: true,
                    resume: None,
                };
                let versions = vec![
                    RowVersion {
                        generation: SERVED_A,
                        null_version: true,
                    },
                    RowVersion {
                        generation: SERVED_B,
                        null_version: false,
                    },
                ];
                Ok((at, HostPage { page, versions }))
            })
        }
    }

    /// (S4.25 sweep) The sink's double: keeps each delete proposal as (key, generation, null version) and answers from
    /// a script by key (default `Applied`).
    #[derive(Default)]
    struct DeleteSink {
        seen: Mutex<Vec<Proposed>>,
        answers: Mutex<Vec<(Vec<u8>, Answer)>>,
    }

    /// A delete proposal as the sink saw it: key, generation, null version.
    type Proposed = (Vec<u8>, [u8; 16], bool);
    /// The sink's scripted answer.
    type Answer = Result<MutationOutcome, PublishFailure>;

    use nv_stx_extension_api::publication::{MutationOutcome, MutationProposal};

    impl PublicationSink for DeleteSink {
        fn publish_derived<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            _p: &'a DerivedOutputProposal,
        ) -> nv_stx_extension_api::publication::PublishFuture<'a> {
            Box::pin(async { Err(PublishFailure::Refused(nv_stx_errors::ext::EXT_UNSUPPORTED)) })
        }

        fn apply_mutation<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            m: &'a nv_stx_extension_api::publication::MutationRequest,
        ) -> nv_stx_extension_api::publication::MutationFuture<'a> {
            let MutationProposal::Delete {
                key,
                generation,
                null_version,
                ..
            } = &m.proposal;
            self.seen
                .lock()
                .unwrap()
                .push((key.clone(), *generation, *null_version));
            let answer = self
                .answers
                .lock()
                .unwrap()
                .iter()
                .find(|(k, _)| k == key)
                .map_or(Ok(MutationOutcome::Applied), |(_, a)| *a);
            Box::pin(async move { answer })
        }
    }

    /// (S4.25 sweep, SEAM-03 owner's conditions) A job's delete proposal for a key other than its event's, through the
    /// real feed and its job lease port.
    /// - DENY: a key the snapshot never served is `Absent` and never reaches the sink (no live-head fallback); a
    ///   proposal before the first page is `ERR_SNAPSHOT_EXPIRED`, and one after the snapshot closed (its served
    ///   versions dropped with it) `EXT_HANDLE_INVALID`.
    /// - DENY: a served key whose head moved after the page (a client's write: the sink's in-transaction recheck finds
    ///   the served version no longer current, `IO_PRECONDITION_FAILED`) is `Absent`, never a delete of the newer
    ///   version; object-io's `s425_sweep_a_stale_fence_or_a_failed_delete_never_writes_the_cursor` shows that delete
    ///   leaves every row untouched.
    /// - ALLOW: a served unchanged key is proposed at exactly the version its page read (and its null flag) and applied.
    #[test]
    fn s425_sweep_a_served_key_deletes_at_its_served_version_and_nothing_else() {
        static NOW: AtomicU64 = AtomicU64::new(240_000_000);
        fn now() -> u64 {
            NOW.load(Ordering::SeqCst)
        }
        use nv_stx_extension::broker::job::ProposalAnswer;
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        one_event(&mem);
        let s = Arc::new(JobScript::default());
        let sink = Arc::new(DeleteSink::default());
        sink.answers.lock().unwrap().push((
            b"b".to_vec(),
            Err(PublishFailure::Refused(
                nv_stx_errors::io::IO_PRECONDITION_FAILED,
            )),
        ));
        let f = Arc::new(
            CommittedFeed::new(
                Box::new(JobPort(s.clone())),
                Arc::default(),
                crate::stamp::tests::ANY,
            )
            .with_jobs(Jobs::with_holder(A, now))
            .with_catalog(Arc::new(Served {
                mem: Mem::default(),
            }))
            .with_sink(sink.clone()),
        );
        let answers = Arc::new(Mutex::new(Vec::new()));
        {
            let answers = answers.clone();
            *s.act.lock().unwrap() = Some(Box::new(move |lease| {
                let mut a = answers.lock().unwrap();
                lease.catalog_open().unwrap();
                a.push(lease.propose_delete(b"a"));
                lease.catalog_scan(None, 256, 64 * 1024).unwrap();
                for k in [&b"zz"[..], &b"a"[..], &b"b"[..]] {
                    a.push(lease.propose_delete(k));
                }
                lease.catalog_close();
                // the served versions went with the snapshot
                a.push(lease.propose_delete(b"a"));
                Vec::new()
            }));
        }
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!((run.delivered, run.retried), (1, 0));
        assert_eq!(
            *answers.lock().unwrap(),
            vec![
                Err(ExtError::SnapshotExpired),
                Ok(ProposalAnswer::Absent),
                Ok(ProposalAnswer::Applied),
                Ok(ProposalAnswer::Absent),
                Err(ExtError::HandleInvalid),
            ],
            "before a page; DENY never served; ALLOW served unchanged; DENY served but moved since; DENY closed"
        );
        assert_eq!(
            *sink.seen.lock().unwrap(),
            vec![
                (b"a".to_vec(), SERVED_A, true),
                (b"b".to_vec(), SERVED_B, false),
            ],
            "only served keys reach the sink, each at the version its page read"
        );
    }

    /// (S4.25 sweep) A snapshot's served versions are bounded. ALLOW: it keeps the version of every row it served, up to
    /// `MAX_SERVED_ROWS`. DENY: past the bound the lowest keys (the earliest pages) go first, so a proposal for one of
    /// them is absent (nothing deleted).
    #[test]
    fn s425_sweep_a_snapshots_served_versions_are_bounded() {
        let mut snap = Snapshot {
            expires: std::time::Instant::now() + std::time::Duration::from_secs(60),
            at: None,
            last: None,
            served: BTreeMap::new(),
        };
        let v = |n: u8| RowVersion {
            generation: [n; 16],
            null_version: false,
        };
        let page = |keys: core::ops::Range<usize>| HostPage {
            page: CatalogPage {
                rows: keys
                    .clone()
                    .map(|i| nv_stx_extension::broker::job::CatalogRow {
                        key: format!("k/{i:05}").into_bytes(),
                        logical_length: 1,
                        etag: Vec::new(),
                        last_modified_ns: 1,
                        storage_class: 0,
                    })
                    .collect(),
                done: false,
                resume: None,
            },
            versions: keys.map(|_| v(7)).collect(),
        };
        snap.serve(&page(0..256));
        assert_eq!(snap.served.len(), 256);
        assert_eq!(snap.served.get(&b"k/00000"[..]), Some(&v(7)));
        for p in 1..17 {
            snap.serve(&page(p * 256..(p + 1) * 256));
        }
        assert_eq!(snap.served.len(), MAX_SERVED_ROWS);
        assert!(
            !snap.served.contains_key(&b"k/00255"[..]),
            "the lowest page went first"
        );
        assert!(snap.served.contains_key(&b"k/00256"[..]));
        assert!(snap.served.contains_key(&b"k/04351"[..]));
    }
}

/// S3.2 output methods: the worker port's `OutputLease`, the output port of the SEAM-16 owner's rulings of 16 November
/// 2026 (authz: the destination grant). The broker half (handles, the worker key's dedupe, the bound's enforcement) is
/// `nv-stx-extension`'s `rpc::session::output_tests`.
#[cfg(feature = "dev-worker")]
mod s32_output_port {
    use std::sync::atomic::{AtomicU64, Ordering};

    use nv_stx_extension::supervisor::{BindingConfigOffer, ObservedObject, WorkerKey};
    use nv_stx_extension_api::hooks::HookId;
    use nv_stx_extension_api::publication::PublishedVersion;
    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::destination_grant::{ACTION_DERIVED_CREATE, GrantState};
    use nv_stx_metadata::records::job::Job;
    use nv_stx_types::id::DestinationGrantId;

    use super::*;

    const DEV: [u8; 32] = [0xD1; 32];
    const GRANT: [u8; 16] = [0xD8; 16];
    const HOLDER: [u8; 16] = [0xA1; 16];

    fn now_ms() -> u64 {
        5_000
    }

    static NOW: AtomicU64 = AtomicU64::new(310_000_000);
    fn job_now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }

    fn output() -> DerivedOutput {
        DerivedOutput {
            key: b".nvstx-derived/k1.txt".to_vec(),
            content_type: b"text/plain".to_vec(),
            body: b"hello".to_vec(),
        }
    }

    /// The DestinationGrant record that covers the dev worker's outputs into `bucket()`, at `generation`.
    fn live(generation: u64) -> DestinationGrant {
        DestinationGrant {
            grant_id: GRANT.to_vec(),
            bucket: bucket().as_bytes().to_vec(),
            release_digest: DEV.to_vec(),
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.into()],
            granted_by: vec![0x0A; 16],
            created_ms: 1_000,
            expires_at_ms: 0,
            generation,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        }
    }

    fn revoked(mut g: DestinationGrant) -> DestinationGrant {
        g.state = u32::from(GrantState::Revoked.code());
        g.revoked_ms = 4_000;
        g
    }

    /// The feed's lease double: counts what reached it and answers grant reads from a script of records, one per
    /// read (the last repeated), so a test can revoke or reissue the grant between begin and finish. (S3.9 slice 3) It
    /// answers source reads from `body` (`None`: `EXT_UNSUPPORTED`, as the trait's default) and counts them, the
    /// stand-in for the feed's GET of the event's committed generation.
    #[derive(Default)]
    struct Feed {
        steps: Mutex<Vec<String>>,
        grants: Mutex<VecDeque<Option<DestinationGrant>>>,
        reads: AtomicU64,
        body: Option<Vec<u8>>,
        source_reads: AtomicU64,
        /// (S4.24 slice 1) The job's bucket's current objects a catalog snapshot answers (`None`: `EXT_UNSUPPORTED`).
        catalog: Option<Vec<nv_stx_extension::broker::job::CatalogRow>>,
        catalog_reads: AtomicU64,
        /// (S4.25 slice 3) The scans answered before every later one is `ERR_SNAPSHOT_EXPIRED` (`None`: never).
        catalog_expires_after: Option<u64>,
        /// (S3.9, CT-EXT-38) Once set, the coordinator's record no longer serves the lease (a cancel committed): every
        /// `fence` is `EXT_LEASE_FENCED`. Shared, so a test can set it between a worker's begin and finish.
        fenced: Arc<std::sync::atomic::AtomicBool>,
        /// (S3.9) The `fence` checks that reached the lease.
        fences: AtomicU64,
    }

    impl Feed {
        fn with(grants: impl IntoIterator<Item = Option<DestinationGrant>>) -> Feed {
            Feed {
                grants: Mutex::new(grants.into_iter().collect()),
                ..Feed::default()
            }
        }

        fn reads(&self) -> u64 {
            self.reads.load(Ordering::SeqCst)
        }

        fn source_reads(&self) -> u64 {
            self.source_reads.load(Ordering::SeqCst)
        }
    }

    impl JobLease for Feed {
        fn heartbeat(&self) -> Result<(), ExtError> {
            self.steps.lock().unwrap().push("heartbeat".to_owned());
            Ok(())
        }
        fn checkpoint(&self, p: &[u8]) -> Result<(), ExtError> {
            self.steps
                .lock()
                .unwrap()
                .push(format!("checkpoint {}", String::from_utf8_lossy(p)));
            Ok(())
        }
        fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
            self.source_reads.fetch_add(1, Ordering::SeqCst);
            let body = self.body.as_ref().ok_or(ExtError::Unsupported)?;
            let start = usize::try_from(offset).unwrap();
            let end = start + usize::try_from(len).unwrap();
            body.get(start..end)
                .map(<[u8]>::to_vec)
                .ok_or(ExtError::DependencyUnavailable)
        }
        fn catalog_open(&self) -> Result<std::time::Duration, ExtError> {
            self.catalog.as_ref().ok_or(ExtError::Unsupported)?;
            self.steps.lock().unwrap().push("catalog open".to_owned());
            Ok(super::snapshot_ttl())
        }
        fn catalog_scan(
            &self,
            after: Option<&[u8]>,
            limit: u32,
            max_bytes: usize,
        ) -> Result<nv_stx_extension::broker::job::CatalogPage, ExtError> {
            let rows = self.catalog.as_ref().ok_or(ExtError::Unsupported)?;
            let before = self.catalog_reads.fetch_add(1, Ordering::SeqCst);
            if self.catalog_expires_after.is_some_and(|n| before >= n) {
                return Err(ExtError::SnapshotExpired);
            }
            let mut page = Vec::new();
            let mut bytes = 0;
            let mut rest = rows
                .iter()
                .filter(|r| after.is_none_or(|a| r.key.as_slice() > a))
                .peekable();
            while let Some(r) = rest.peek() {
                if page.len() == limit as usize || bytes + r.size() > max_bytes {
                    break;
                }
                bytes += r.size();
                page.push((*r).clone());
                rest.next();
            }
            let done = rest.peek().is_none();
            Ok(nv_stx_extension::broker::job::CatalogPage {
                rows: page,
                done,
                resume: None,
            })
        }
        fn catalog_close(&self) {
            self.steps.lock().unwrap().push("catalog close".to_owned());
        }
    }

    impl FeedLease for Feed {
        fn destination_grant(
            &self,
            grant: DestinationGrantId,
        ) -> Result<Option<DestinationGrant>, ExtError> {
            assert_eq!(
                *grant.as_bytes(),
                GRANT,
                "only the port's own grant is read"
            );
            self.reads.fetch_add(1, Ordering::SeqCst);
            let mut g = self.grants.lock().unwrap();
            if g.len() > 1 {
                Ok(g.pop_front().flatten())
            } else {
                Ok(g.front().cloned().flatten())
            }
        }
        fn fence(&self) -> Result<(), ExtError> {
            self.fences.fetch_add(1, Ordering::SeqCst);
            if self.fenced.load(Ordering::SeqCst) {
                return Err(ExtError::LeaseFenced);
            }
            Ok(())
        }
    }

    /// What the worker saw of its lease: the grant it names, `open_output`'s answer and each staging's answer.
    type Saw = (
        Option<[u8; 16]>,
        Result<usize, ExtError>,
        Vec<Result<(), ExtError>>,
    );

    /// A broker stand-in: heartbeats, checkpoints, opens its output under `GRANT` (as the broker does after matching
    /// the grant), runs `between`, stages the output twice and answers `answer`.
    struct Stager {
        answer: Result<(), ExtError>,
        saw: Mutex<Vec<Saw>>,
        between: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Stager {
        fn new(answer: Result<(), ExtError>) -> Arc<Stager> {
            Arc::new(Stager {
                answer,
                saw: Mutex::default(),
                between: Mutex::default(),
            })
        }
    }

    impl Observe for Stager {
        fn observe(
            &self,
            _: HookId,
            _: ObservedObject<'_>,
            _: Duration,
            lease: Option<&dyn JobLease>,
        ) -> Result<(), ExtError> {
            if let Some(l) = lease {
                l.heartbeat()?;
                l.checkpoint(b"half")?;
                let o = output();
                let opened = l.open_output(GRANT, &o.key, &o.content_type);
                if let Some(f) = self.between.lock().unwrap().take() {
                    f();
                }
                let staged = vec![l.stage_output(output()), l.stage_output(output())];
                self.saw
                    .lock()
                    .unwrap()
                    .push((l.output_grant(), opened, staged));
            }
            self.answer
        }
        fn observe_bound(
            &self,
            _: &WorkerKey,
            _: &BindingConfigOffer,
            _: &nv_stx_extension::supervisor::InvocationCharge,
            hook: HookId,
            object: ObservedObject<'_>,
            deadline: Duration,
            lease: Option<&dyn JobLease>,
        ) -> Result<(), ExtError> {
            self.observe(hook, object, deadline, lease)
        }
    }

    fn event(size: u64) -> CommittedEvent {
        CommittedEvent {
            operation_id: u128::from_be_bytes([0x21; 16]),
            bucket: hex(bucket().as_bytes()),
            key: b"k1".to_vec(),
            size,
            content_type: Vec::new(),
            user_metadata: Vec::new(),
            generation: [0x31; 16],
            bucket_id: bucket(),
            binding: None,
            namespace: [0x41; 16],
            // (S4.7) no version row in the double: no invoking principal
            invoker: None,
            // (S3.9 slice 2) the second version of a versioned key
            version_seq: 2,
            version_kind: 2,
        }
    }

    /// The port's output terms under `GRANT` with `inline_max`, the default ratio and the test clock.
    fn terms(inline_max: u64) -> OutputPort {
        OutputPort {
            now_ms,
            ..OutputPort::new(
                DestinationGrantId::from_bytes(GRANT).unwrap(),
                inline_max,
                now_ms,
            )
        }
    }

    fn port(w: &Arc<Stager>, output: Option<OutputPort>) -> WorkerDeliver {
        WorkerDeliver::new(w.clone(), DEV)
            .unwrap()
            .with_output(output)
    }

    // S3.10 (WP-D2-10 slice 1): the storage-side isolation scenarios, the hostile fixture beside CP-008 on this port
    #[cfg(feature = "data-path")]
    mod s310_isolation;

    // S3.9 product: CP-008 on a product start's shape (the binding resolver under the operator's grant)
    #[cfg(feature = "data-path")]
    mod s39_product;

    /// ALLOW: with `[dev_worker] output_grant`, the job's worker sees exactly that grant, the grant's record is read at
    /// begin and again at finish, the output's bound is answered, its heartbeat and checkpoint reach the feed's lease,
    /// its one staged output is answered after an acknowledged observe (so the feed publishes it through its sink), and
    /// a second staged output is refused (INV-EXT-35, [DESIGN] min(max_fanout, 1)) without another read. DENY: without
    /// a grant the worker sees none, begin and staging are `EXT_UNSUPPORTED` and nothing is answered; an observe that
    /// does not acknowledge answers no output, even one staged; a delivery that is not a job has no lease to stage
    /// through.
    #[test]
    fn s32_the_worker_port_answers_its_staged_output_under_its_grant_only() {
        let ev = event(5);
        // ALLOW
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let (d, o, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &feed);
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        assert!(out == Some(output()), "the staged output is answered");
        assert_eq!(
            *w.saw.lock().unwrap(),
            vec![(
                Some(GRANT),
                Ok(40),
                vec![Ok(()), Err(ExtError::WorkerResourceExceeded)]
            )]
        );
        assert_eq!(feed.reads(), 2, "read at begin and once more at finish");
        assert_eq!(
            *feed.steps.lock().unwrap(),
            ["heartbeat", "checkpoint half"]
        );
        // DENY: no grant: the worker sees none, nothing is opened, staged or answered, and no grant is read
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let (d, o, out) = port(&w, None).deliver_job(&ev, &feed);
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        assert!(out.is_none(), "no grant: no output");
        assert_eq!(
            *w.saw.lock().unwrap(),
            vec![(
                None,
                Err(ExtError::Unsupported),
                vec![Err(ExtError::Unsupported), Err(ExtError::Unsupported)]
            )]
        );
        assert_eq!(feed.reads(), 0);
        // DENY: an observe that does not acknowledge answers no output, though one was staged
        let w = Stager::new(Err(ExtError::HookError));
        let (d, o, out) =
            port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &Feed::with([Some(live(1))]));
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "an unacknowledged job publishes nothing");
        let w = Stager::new(Err(ExtError::DependencyUnavailable));
        let (d, _, out) =
            port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &Feed::with([Some(live(1))]));
        assert_eq!(d, Delivery::Retry);
        assert!(out.is_none());
        // a delivery that is not a job has no lease: nothing staged, nothing answered
        let w = Stager::new(Ok(()));
        assert_eq!(
            port(&w, Some(terms(128 * 1024))).deliver(&ev),
            (Delivery::Delivered, ACK)
        );
        assert!(w.saw.lock().unwrap().is_empty());
    }

    /// S3.9 (CT-EXT-38), DENY: a stale worker's `begin_output` and `finish_output` are refused `EXT_LEASE_FENCED` once
    /// the coordinator's record no longer serves its lease (a cancel committed): before begin, nothing is opened and no
    /// grant read; between begin and finish, nothing is staged and no output answered. ALLOW pair: the same worker under
    /// a served lease opens and answers its output, the fence asked at begin and at the finish that stages.
    #[test]
    fn s39_a_stale_workers_begin_and_finish_output_are_fenced() {
        let ev = event(5);
        // cancelled before begin
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        feed.fenced.store(true, Ordering::SeqCst);
        let (_, _, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &feed);
        assert!(out.is_none(), "a fenced worker answers no output");
        assert_eq!(
            *w.saw.lock().unwrap(),
            vec![(
                Some(GRANT),
                Err(ExtError::LeaseFenced),
                vec![
                    Err(ExtError::CapabilityDenied),
                    Err(ExtError::CapabilityDenied)
                ]
            )]
        );
        assert_eq!(feed.reads(), 0, "no grant read for a fenced lease");
        // cancelled between begin and finish
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let flag = feed.fenced.clone();
        *w.between.lock().unwrap() = Some(Box::new(move || flag.store(true, Ordering::SeqCst)));
        let (_, _, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &feed);
        assert!(out.is_none(), "nothing staged after the cancel");
        assert_eq!(
            *w.saw.lock().unwrap(),
            vec![(
                Some(GRANT),
                Ok(40),
                vec![Err(ExtError::LeaseFenced), Err(ExtError::LeaseFenced)]
            )]
        );
        assert_eq!(feed.reads(), 1, "the grant read at begin only");
        // ALLOW: a served lease is asked at begin and at each finish, and its output is answered
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let (_, _, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &feed);
        assert!(out == Some(output()));
        assert_eq!(
            feed.fences.load(Ordering::SeqCst),
            2,
            "at begin and at the finish that staged (the second is refused as a second output first)"
        );
    }

    /// S4.23 t5 slice 2 (nv-stx6's SEAM-16 condition 1): the job's binding record, as the feed read it, must pin the
    /// release of the worker delivering it. DENY: a binding pinned to another release than the worker's: `begin_output`
    /// and every staging are `EXT_CAPABILITY_DENIED`, no grant record is read and nothing is answered, so nothing can be
    /// published. ALLOW: a binding pinning the worker's own release opens and answers its output under its own grant.
    #[test]
    fn s423s2_a_binding_pinned_to_another_release_than_its_worker_stages_nothing() {
        let under = |release: [u8; 32]| {
            let mut ev = event(5);
            ev.binding = Some(Arc::new(crate::exec::binding_gate::Bound {
                binding: [1; 16],
                generation: 1,
                release,
                settings: None,
                output: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                set_generation: 0,
                namespace: Some([0x41; 16]),
                tenant: None,
                bucket: None,
            }));
            ev
        };
        // DENY
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let (d, o, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&under([0xE2; 32]), &feed);
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        assert!(out.is_none(), "nothing answered");
        assert_eq!(
            *w.saw.lock().unwrap(),
            vec![(
                Some(GRANT),
                Err(ExtError::CapabilityDenied),
                vec![
                    Err(ExtError::CapabilityDenied),
                    Err(ExtError::CapabilityDenied)
                ]
            )]
        );
        assert_eq!(feed.reads(), 0, "no grant record is read");
        // ALLOW
        let w = Stager::new(Ok(()));
        let feed = Feed::with([Some(live(1))]);
        let (d, o, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&under(DEV), &feed);
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        assert!(out == Some(output()), "the staged output is answered");
        assert_eq!(feed.reads(), 2);
    }

    /// DENY (SEAM-16 owner's ruling Q1, INV-EXT-14): the grant is live at begin and then revoked, reissued at another
    /// generation, or rebound to another binding before finish: every staging is `EXT_CAPABILITY_DENIED` and nothing
    /// is answered, so nothing can be published. A grant with no record, revoked, another bucket's or another
    /// release's at begin opens nothing, and nothing is staged without begin's check. ALLOW: unchanged at finish, the
    /// output is answered.
    #[test]
    fn s32_a_grant_revoked_between_begin_and_finish_stages_nothing() {
        let ev = event(5);
        let mut rebound = live(1);
        rebound.binding_id = vec![0x07; 16];
        rebound.binding_generation = 3;
        for (why, finish) in [
            ("revoked", Some(revoked(live(1)))),
            ("reissued at generation 2", Some(live(2))),
            ("rebound", Some(rebound)),
            ("deleted", None),
        ] {
            let w = Stager::new(Ok(()));
            let feed = Feed::with([Some(live(1)), finish]);
            let (d, o, out) = port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &feed);
            assert_eq!((d, o), (Delivery::Delivered, ACK), "{why}");
            assert!(out.is_none(), "{why}: nothing staged, nothing to publish");
            let saw = w.saw.lock().unwrap();
            assert_eq!(saw[0].1, Ok(40), "{why}: live at begin");
            assert_eq!(
                saw[0].2,
                vec![
                    Err(ExtError::CapabilityDenied),
                    Err(ExtError::CapabilityDenied)
                ],
                "{why}"
            );
        }
        let mut other_bucket = live(1);
        other_bucket.bucket = vec![0x5B; 16];
        let mut other_release = live(1);
        other_release.release_digest = vec![0xD2; 32];
        for (why, begin) in [
            ("no record", None),
            ("revoked", Some(revoked(live(1)))),
            ("another bucket", Some(other_bucket)),
            ("another release", Some(other_release)),
        ] {
            let w = Stager::new(Ok(()));
            let (_, _, out) =
                port(&w, Some(terms(128 * 1024))).deliver_job(&ev, &Feed::with([begin]));
            assert!(out.is_none(), "{why}");
            assert_eq!(
                *w.saw.lock().unwrap(),
                vec![(
                    Some(GRANT),
                    Err(ExtError::CapabilityDenied),
                    vec![
                        Err(ExtError::CapabilityDenied),
                        Err(ExtError::CapabilityDenied)
                    ]
                )],
                "{why}"
            );
        }
        // ALLOW: the same grant at finish
        let w = Stager::new(Ok(()));
        let (_, _, out) = port(&w, Some(terms(128 * 1024)))
            .deliver_job(&ev, &Feed::with([Some(live(1)), Some(live(1))]));
        assert!(out == Some(output()));
    }

    /// SEAM-16 §3.12.4 (owner's ruling Q4): the output's bound is min(sink inline bound, 1 MiB, max_output_ratio ×
    /// input), here with the default ratio 8 (8000 permille). ALLOW: within it, staged. DENY: an output past the bound
    /// the port answered at begin is refused at staging even without the broker's check.
    #[test]
    fn s32_the_output_bound_is_the_least_of_inline_ratio_and_one_mib() {
        let mib = nv_stx_extension_api::publication::MAX_OUTPUT_BODY;
        let t = terms(128 * 1024);
        assert_eq!(t.ratio_permille, DEFAULT_OUTPUT_RATIO_PERMILLE);
        assert_eq!(t.bound(5), 40, "the ratio binds a small source");
        assert_eq!(t.bound(0), 0, "an empty source allows only an empty output");
        assert_eq!(t.bound(1_000_000), 128 * 1024, "the inline bound binds");
        assert_eq!(terms(u64::MAX).bound(u64::MAX), mib, "1 MiB binds");
        assert_eq!(
            OutputPort {
                ratio_permille: 500,
                ..t
            }
            .bound(11),
            5,
            "rounded down"
        );
        // through the port: the bound answered at begin, and a 5-byte output of a 0-byte source refused at staging
        let w = Stager::new(Ok(()));
        let (_, _, out) =
            port(&w, Some(terms(3))).deliver_job(&event(5), &Feed::with([Some(live(1))]));
        assert!(out.is_none(), "5 bytes past the inline bound 3");
        assert_eq!(w.saw.lock().unwrap()[0].1, Ok(3));
        assert_eq!(
            w.saw.lock().unwrap()[0].2[0],
            Err(ExtError::WorkerResourceExceeded)
        );
        let w = Stager::new(Ok(()));
        let (_, _, out) =
            port(&w, Some(terms(128 * 1024))).deliver_job(&event(0), &Feed::with([Some(live(1))]));
        assert!(out.is_none());
        assert_eq!(w.saw.lock().unwrap()[0].1, Ok(0));
    }

    /// The sink's double: keeps every proposal and answers a fresh version.
    #[derive(Default)]
    struct Sink {
        seen: Mutex<Vec<DerivedOutputProposal>>,
    }

    impl PublicationSink for Sink {
        fn publish_derived<'a>(
            &'a self,
            _ctx: &'a RequestContext,
            p: &'a DerivedOutputProposal,
        ) -> nv_stx_extension_api::publication::PublishFuture<'a> {
            self.seen.lock().unwrap().push(p.clone());
            let answer = Ok(PublishedVersion {
                generation: [0x44; 16],
                length: p.output.body.len() as u64,
                etag: "\"e\"".into(),
                replayed: false,
            });
            Box::pin(async move { answer })
        }
    }

    fn put_grant(mem: &Mem, c: &RequestContext, g: &DestinationGrant) {
        let sc = scope(c);
        let mut t = block_on(mem.begin(&sc, TxnOptions::publication(sc.deadline()))).unwrap();
        t.put(
            &DestinationGrantKey {
                grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
            },
            g,
        )
        .unwrap();
        // the in-memory double's commit carries a marker, as CP-019's does (`set_cursor`'s pattern)
        let marker = PublicationMarker {
            commit_id: mint_bytes::<CommitKind>().unwrap().to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket().as_bytes().to_vec(),
            key: b"s32-grant".to_vec(),
            generation: mint_bytes::<InternalGenerationKind>().unwrap().to_vec(),
            expires_after_ns: 0,
        };
        block_on(commit_placed(t, MarkerPut::standalone, marker)).unwrap();
    }

    /// The committed feed over `mem` with the dev worker's port, its jobs and `sink`.
    fn feed_of(w: &Arc<Stager>, sink: &Arc<Sink>) -> CommittedFeed {
        let sink: Arc<dyn PublicationSink> = sink.clone();
        CommittedFeed::new(
            Box::new(port(w, Some(terms(128 * 1024)))),
            Arc::default(),
            crate::stamp::tests::ANY,
        )
        .with_jobs(Jobs::with_holder(HOLDER, job_now))
        .with_sink(sink)
    }

    /// SEAM-16 owner's ruling Q2 (INV-EXT-34), through the real feed, its job coordinator and the grant read over the
    /// job's lease: two committed events of different source generations whose worker sends the same 32-byte key
    /// (which the broker consumes; it never reaches the port) publish two proposals whose idempotency keys differ,
    /// each the kernel's §3.18.3 key of its own source version, never the worker's.
    #[test]
    fn s32_two_events_with_one_worker_key_publish_under_different_kernel_keys() {
        let (mem, c) = (Arc::new(Mem::default()), ctx());
        put_grant(&mem, &c, &live(1));
        emitted(
            &mem,
            P,
            1,
            EventClass::ObjectCommitted,
            committed(b"k1", 0x21, 5).encode().unwrap(),
        );
        emitted(
            &mem,
            P,
            2,
            EventClass::ObjectCommitted,
            committed(b"k2", 0x22, 7).encode().unwrap(),
        );
        let (w, sink) = (Stager::new(Ok(())), Arc::new(Sink::default()));
        let f = feed_of(&w, &sink);
        f.committed(&c, bucket(), P);
        let run = block_on(f.run_once(&*mem));
        assert_eq!(run.delivered, 2);
        let seen = sink.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "one proposal per event");
        let ns = *c.scope().namespace.as_bytes();
        let kernel = |generation: u8| {
            crate::exec::jobs::idempotency_key(
                &ns,
                None,
                Some(&[generation; 16]),
                0,
                "object.committed",
            )
            .unwrap()
        };
        assert_eq!(seen[0].idempotency, kernel(0x31));
        assert_eq!(seen[1].idempotency, kernel(0x32));
        assert_ne!(seen[0].idempotency, seen[1].idempotency);
        assert!(seen.iter().all(|p| p.idempotency != [0x1D; 32]));
        // the grant was read through the job's lease at begin and at finish of each event
        assert!(
            w.saw
                .lock()
                .unwrap()
                .iter()
                .all(|s| s.1 == Ok(40) || s.1 == Ok(56))
        );
    }

    /// DENY (SEAM-16 owner's ruling Q1), through the real feed: the grant is live when the worker begins its output
    /// and revoked in the metadata store before it finishes: staging is `EXT_CAPABILITY_DENIED`, the sink is never
    /// asked, and nothing is published. ALLOW: the same event with the grant left live is published.
    #[test]
    fn s32_a_grant_revoked_in_the_store_between_begin_and_finish_publishes_nothing() {
        for revoke in [true, false] {
            let (mem, c) = (Arc::new(Mem::default()), ctx());
            put_grant(&mem, &c, &live(1));
            emitted(
                &mem,
                P,
                1,
                EventClass::ObjectCommitted,
                committed(b"k1", 0x21, 5).encode().unwrap(),
            );
            let (w, sink) = (Stager::new(Ok(())), Arc::new(Sink::default()));
            if revoke {
                let (mem, c) = (mem.clone(), c.clone());
                *w.between.lock().unwrap() =
                    Some(Box::new(move || put_grant(&mem, &c, &revoked(live(1)))));
            }
            let f = feed_of(&w, &sink);
            f.committed(&c, bucket(), P);
            let run = block_on(f.run_once(&*mem));
            assert_eq!(run.delivered, 1, "revoke {revoke}: the worker acknowledged");
            let saw = w.saw.lock().unwrap().clone();
            assert_eq!(saw[0].1, Ok(40), "live at begin");
            let seen = sink.seen.lock().unwrap().len();
            if revoke {
                assert_eq!(saw[0].2[0], Err(ExtError::CapabilityDenied));
                assert_eq!(seen, 0, "nothing proposed, nothing published");
            } else {
                assert_eq!(saw[0].2[0], Ok(()));
                assert_eq!(seen, 1);
            }
            let jid = f.jobs.as_ref().unwrap().enqueued.lock().unwrap()[0];
            let j = mem
                .get::<Job>(&scope(&c), &JobKey { job: jid })
                .expect("the job row");
            assert_eq!(j.job_state(), Some(JobState::Succeeded));
        }
    }

    /// (S3.9 slice 3) A source that answers a job's first chunk and fails the second with `fail`: a store failure part-way
    /// through the read.
    struct MidStream {
        fail: SourceReadError,
        calls: Mutex<u32>,
    }

    impl SourceRead for MidStream {
        fn read<'a>(
            &'a self,
            _: Option<&'a RequestContext>,
            _: &'a CommittedEvent,
            _: u64,
            len: u32,
        ) -> core::pin::Pin<
            Box<dyn core::future::Future<Output = Result<Vec<u8>, SourceReadError>> + Send + 'a>,
        > {
            let n = {
                let mut c = self.calls.lock().unwrap();
                *c += 1;
                *c
            };
            let fail = self.fail;
            Box::pin(async move {
                if n == 1 {
                    Ok(vec![0xAB; len as usize])
                } else {
                    Err(fail)
                }
            })
        }
    }

    /// A job worker that reads its source in two chunks, as CP-008 does, and answers an author error (no output) when a
    /// read fails.
    struct TwoChunks;

    impl Observe for TwoChunks {
        fn observe(
            &self,
            _: HookId,
            _: ObservedObject<'_>,
            _: Duration,
            lease: Option<&dyn JobLease>,
        ) -> Result<(), ExtError> {
            let l = lease.ok_or(ExtError::HookError)?;
            l.read_source(0, 4).map_err(|_| ExtError::HookError)?;
            l.read_source(4, 4).map_err(|_| ExtError::HookError)?;
            Ok(())
        }
        fn observe_bound(
            &self,
            _: &WorkerKey,
            _: &BindingConfigOffer,
            _: &nv_stx_extension::supervisor::InvocationCharge,
            hook: HookId,
            object: ObservedObject<'_>,
            deadline: Duration,
            lease: Option<&dyn JobLease>,
        ) -> Result<(), ExtError> {
            self.observe(hook, object, deadline, lease)
        }
    }

    /// (S3.9 slice 3; #2987 pilot review M2, XO MAJOR) Through the real feed and its job coordinator: a store failure
    /// part-way through a job's source read never ends the job `succeeded` with its summary missing. A transient failure
    /// leaves it `retryable` (delivered again); a permanent one dead-letters it. Either way the source was read part-way
    /// (two reads) and nothing was proposed to the sink.
    #[test]
    fn s39_a_store_failure_mid_read_never_ends_the_job_succeeded_without_its_summary() {
        for (fail, want) in [
            (SourceReadError::Retry, JobState::Retryable),
            (SourceReadError::Refused, JobState::DeadLetter),
        ] {
            let (mem, c) = (Arc::new(Mem::default()), ctx());
            put_grant(&mem, &c, &live(1));
            emitted(
                &mem,
                P,
                1,
                EventClass::ObjectCommitted,
                committed(b"k1", 0x21, 5).encode().unwrap(),
            );
            let sink = Arc::new(Sink::default());
            let src = Arc::new(MidStream {
                fail,
                calls: Mutex::new(0),
            });
            let as_sink: Arc<dyn PublicationSink> = sink.clone();
            let worker: Arc<dyn Observe> = Arc::new(TwoChunks);
            let f = CommittedFeed::new(
                Box::new(
                    WorkerDeliver::new(worker, DEV)
                        .unwrap()
                        .with_output(Some(terms(128 * 1024))),
                ),
                Arc::default(),
                crate::stamp::tests::ANY,
            )
            .with_jobs(Jobs::with_holder(HOLDER, job_now))
            .with_sink(as_sink)
            .with_source(src.clone());
            f.committed(&c, bucket(), P);
            let _ = block_on(f.run_once(&*mem));
            assert_eq!(
                *src.calls.lock().unwrap(),
                2,
                "{fail:?}: read part-way, then the store failed"
            );
            assert!(
                sink.seen.lock().unwrap().is_empty(),
                "{fail:?}: no summary written"
            );
            let jid = f.jobs.as_ref().unwrap().enqueued.lock().unwrap()[0];
            let j = mem
                .get::<Job>(&scope(&c), &JobKey { job: jid })
                .expect("the job row");
            assert_ne!(j.job_state(), Some(JobState::Succeeded), "{fail:?}");
            assert_eq!(j.job_state(), Some(want), "{fail:?}");
        }
    }

    /// WP-D2-09 slice 1 (S3.9): the reference plugin CP-008, built from the checked-in `plugins/cp-008-derived-output`
    /// (`--offline --locked`) and run as storage's own supervised `[dev_worker]` (the local launch), stages its JSON
    /// summary of a committed object as the job's one derived output, under the grant the host names
    /// (`CommittedInput.output_grant`); the feed then publishes the answered output through its sink
    /// (`an_output_is_published_under_the_jobs_lease_and_its_job_succeeds`).
    /// - ALLOW: with `derived.create` and `source.read` granted and the port's grant live, the output is the canonical
    ///   summary byte for byte (written here by hand from the CP-008 summary format, not computed by the plugin), at
    ///   `.nvstx-derived/cp-008/k1/v2.summary.json` with `application/json`, and the grant's record is read at begin
    ///   and at finish. (Slice 2) the older version 1 (null), delivered after version 2, gets its own key
    ///   `…/k1/v1.summary.json` and its own members: out-of-order delivery never overwrites the newer summary.
    ///   (Slice 3) the summary's `sha256` is the source body's hash as aws-lc computes it here (an oracle independent
    ///   of the plugin SDK's digest), the body read through the job's lease in two sequential reads (1 MiB and the
    ///   rest).
    /// - DENY (SEAM-16 INV-EXT-14): the same worker without `derived.create` is refused at `begin_output`
    ///   (`EXT_CAPABILITY_DENIED`), answers an author error and stages nothing; with no output grant on the port the
    ///   worker is named none and stages nothing, and no grant is read. (Slice 2) an event naming no committed version
    ///   (`version_seq` 0) is an author error that stages nothing. (Slice 3, the XO's condition) without `source.read`
    ///   the worker gets no Source handle, answers an author error and stages nothing, and the lease's source read (the
    ///   feed's GET) is never asked: count 0; a lease whose source read fails stages nothing either.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "data-path")]
    #[test]
    fn s3_9_cp008_stages_its_summary_under_the_jobs_grant() {
        const SIZE: u64 = (1 << 20) + 4096;
        let (exe, digest) =
            crate::exec::tests::put_admit_gate::build_plugin("cp-008-derived-output", "s3-9-cp008");
        let ev = event(SIZE);
        // a body no chunk of which repeats another
        let body: Vec<u8> = (0..SIZE)
            .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
            .collect();
        let oracle: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let bucket_text = String::from_utf8(hex(bucket().as_bytes())).unwrap();
        let expected = |kind: &str, seq: u64| {
            format!(
                "{{\"bucket\":\"{bucket_text}\",\"content_type\":\"\",\"format\":\"cp-008.summary.v4\",\"key\":\"k1\",\"sha256\":\"{oracle}\",\"size\":{SIZE},\"version_kind\":\"{kind}\",\"version_seq\":{seq}}}"
            )
        };
        let mut grant = live(1);
        grant.release_digest = digest.to_vec();
        let run_with = |tag: &str,
                        ev: &CommittedEvent,
                        capabilities: Vec<String>,
                        output: Option<OutputPort>,
                        body: Option<Vec<u8>>| {
            let scratch = std::env::temp_dir()
                .join(format!("nvstx-storage-s3-9-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let s = crate::exec::put_admit::supervised(
                &crate::config::DevWorkerConfig {
                    exe: exe.clone(),
                    scratch: scratch.clone(),
                    release_digest: digest,
                    slot: None,
                    committed: true,
                    output_grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                    capabilities,
                    webhooks: None,
                    pre_publish: false,
                    get_admit: false,
                    put_inspect: false,
                },
                None,
            )
            .unwrap();
            let feed = Feed {
                body,
                ..Feed::with([Some(grant.clone())])
            };
            let got = WorkerDeliver::new(s.observe, digest)
                .unwrap()
                .with_output(output)
                .deliver_job(ev, &feed);
            let _ = std::fs::remove_dir_all(&scratch);
            (got, feed.reads(), feed.source_reads())
        };
        let run = |tag: &str,
                   ev: &CommittedEvent,
                   capabilities: Vec<String>,
                   output: Option<OutputPort>| {
            run_with(tag, ev, capabilities, output, Some(body.clone()))
        };
        let allowed = || vec!["derived.create".to_owned(), "source.read".to_owned()];
        // ALLOW: version 2 (versioned), its sha256 the body's, read in two sequential chunks (1 MiB, then the rest)
        let ((d, o, out), reads, sourced) = run("allow", &ev, allowed(), Some(terms(128 * 1024)));
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        let v2 = out.expect("the summary is staged");
        assert_eq!(v2.key, b".nvstx-derived/cp-008/k1/v2.summary.json");
        assert_eq!(v2.content_type, b"application/json");
        assert_eq!(
            String::from_utf8(v2.body).unwrap(),
            expected("versioned", 2)
        );
        assert_eq!(reads, 2, "read at begin and once more at finish");
        assert_eq!(sourced, 2, "the source read through the job's lease");
        // ALLOW: the older version 1 (null) delivered after it gets its own key and members
        let older = CommittedEvent {
            version_seq: 1,
            version_kind: 1,
            ..event(SIZE)
        };
        let ((d, o, out), _, _) = run("older", &older, allowed(), Some(terms(128 * 1024)));
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        let v1 = out.expect("the older version's summary is staged");
        assert_eq!(v1.key, b".nvstx-derived/cp-008/k1/v1.summary.json");
        assert_ne!(v1.key, v2.key, "out of order never overwrites");
        assert_eq!(String::from_utf8(v1.body).unwrap(), expected("null", 1));
        // DENY: no derived.create, so begin_output is refused (after the hash) and nothing is staged
        let ((d, o, out), reads, _) = run(
            "nocap",
            &ev,
            vec!["source.read".to_owned()],
            Some(terms(128 * 1024)),
        );
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no capability: no output");
        assert_eq!(reads, 0, "refused before the grant is read");
        // DENY (slice 3, the XO's condition): no source.read, so no Source handle, an author error, nothing staged,
        // and the lease's source read (the feed's GET) is never asked
        let ((d, o, out), reads, sourced) = run(
            "nosource",
            &ev,
            vec!["derived.create".to_owned()],
            Some(terms(128 * 1024)),
        );
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no source.read: no summary");
        assert_eq!(sourced, 0, "no source read is asked without source.read");
        assert_eq!(reads, 0, "nothing begun");
        // DENY (slice 3): a source read the host refuses (here: no bytes for the job) stages nothing, never a summary
        // without its hash
        let ((d, o, out), reads, sourced) = run_with(
            "noread",
            &ev,
            allowed(),
            Some(terms(128 * 1024)),
            Some(Vec::new()),
        );
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "a refused read: no summary");
        assert_eq!((reads, sourced), (0, 1));
        // DENY: no output grant on the port, so the worker is named none
        let ((d, o, out), reads, sourced) = run("nogrant", &ev, allowed(), None);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no grant: no output");
        assert_eq!((reads, sourced), (0, 0));
        // DENY: an event naming no committed version has no per-version key
        let unknown = CommittedEvent {
            version_seq: 0,
            version_kind: 0,
            ..event(SIZE)
        };
        let ((d, o, out), reads, sourced) =
            run("nover", &unknown, allowed(), Some(terms(128 * 1024)));
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no version: no output");
        assert_eq!((reads, sourced), (0, 0));
    }

    /// (S4.24 slice 1) The real CP-002 worker answers a `job.requested` job with its bucket's inventory: one snapshot
    /// paged to its end through 0x0010 (300 objects: two pages of at most 256), written as the job's one JSON Lines
    /// output under the job's grant, the snapshot closed.
    /// - ALLOW: the staged output is exactly one line per object in key order (an oracle built here, not by the worker).
    /// - DENY (SEAM-16 INV-EXT-14): without `catalog.snapshot` the job reads no catalog, answers an author error and
    ///   stages nothing; without `derived.create` it stages nothing.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "data-path")]
    #[test]
    fn s424_cp002_writes_the_buckets_inventory_from_one_snapshot() {
        use nv_stx_extension::broker::job::CatalogRow;
        let (exe, digest) =
            crate::exec::tests::put_admit_gate::build_plugin("cp-002-inventory", "s424-cp002");
        let rows: Vec<CatalogRow> = (0..300u64)
            .map(|i| CatalogRow {
                key: format!("obj-{i:03}").into_bytes(),
                logical_length: i * 10,
                // the stored S3 ETag text (`put::etag_of`): `"` + 32 lower-case hex + `"`
                etag: format!("\"{i:032x}\"").into_bytes(),
                last_modified_ns: 1_700_000_000_000_000_000 + i64::try_from(i).unwrap(),
                storage_class: 0,
            })
            .collect();
        let oracle: String = (0..300u64)
            .map(|i| {
                format!(
                    "{{\"etag\":\"{i:032x}\",\"key\":\"obj-{i:03}\",\"last_modified_ns\":{},\"size\":{},\"storage_class\":0}}\n",
                    1_700_000_000_000_000_000i64 + i64::try_from(i).unwrap(),
                    i * 10
                )
            })
            .collect();
        let mut grant = live(1);
        grant.release_digest = digest.to_vec();
        // the request's source version is 64 KiB: the output's bound is min(1 MiB, max_output_ratio × its length)
        // (SEAM-16 ruling Q4), above this inventory's ~33 KB
        let ev = event(64 * 1024);
        let run = |tag: &str, capabilities: Vec<String>| {
            let scratch = std::env::temp_dir()
                .join(format!("nvstx-storage-s424-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let s = crate::exec::put_admit::supervised(
                &crate::config::DevWorkerConfig {
                    exe: exe.clone(),
                    scratch: scratch.clone(),
                    release_digest: digest,
                    slot: None,
                    committed: true,
                    output_grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                    capabilities,
                    webhooks: None,
                    pre_publish: false,
                    get_admit: false,
                    put_inspect: false,
                },
                None,
            )
            .unwrap();
            let feed = Feed {
                catalog: Some(rows.clone()),
                ..Feed::with([Some(grant.clone())])
            };
            let got = WorkerDeliver::new(s.observe, digest)
                .unwrap()
                .for_kind(FeedKind::REQUESTED)
                .expect("job.requested is catalogued")
                .with_output(Some(terms(1024 * 1024)))
                .deliver_job(&ev, &feed);
            let _ = std::fs::remove_dir_all(&scratch);
            let steps = feed.steps.lock().unwrap().clone();
            (got, feed.catalog_reads.load(Ordering::SeqCst), steps)
        };
        // ALLOW
        let ((d, o, out), reads, steps) = run(
            "allow",
            vec!["catalog.snapshot".to_owned(), "derived.create".to_owned()],
        );
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        let inv = out.expect("the inventory is staged");
        assert_eq!(inv.key, b".nvstx-derived/cp-002/k1/v2.inventory.jsonl");
        assert_eq!(String::from_utf8(inv.body).unwrap(), oracle);
        assert!(reads >= 2, "paged: {reads} reads");
        assert_eq!(
            steps
                .iter()
                .filter(|s| s.starts_with("catalog"))
                .cloned()
                .collect::<Vec<_>>(),
            ["catalog open", "catalog close"]
        );
        // DENY: no catalog.snapshot
        let ((d, o, out), reads, _) = run("nocat", vec!["derived.create".to_owned()]);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no catalog: no inventory");
        assert_eq!(reads, 0, "no catalog read without the capability");
        // DENY: no derived.create
        let ((d, o, out), _, _) = run("noout", vec!["catalog.snapshot".to_owned()]);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no output capability: nothing staged");
    }

    /// (S4.25 slice 3 part 1) The real CP-004 worker answers a `job.requested` job under its binding (settings: one
    /// expiry rule; output: the binding's grant) with the bucket's candidate report: one snapshot paged to its end
    /// through 0x0010 (300 objects: two pages of at most 256), written as the job's one JSON output.
    /// - ALLOW: the staged report is exactly the oracle built here (200 matches under `logs/`, the earliest due, the
    ///   newest Last-Modified, the generation from the SHA-256 of the binding's settings), the snapshot closed.
    /// - DENY: a snapshot that expires after its first page, and settings the worker cannot use, stage nothing (the
    ///   second reads no catalog); without `catalog.snapshot` nothing is read or staged.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "data-path")]
    #[test]
    fn s425_cp004_writes_the_candidate_report_from_one_snapshot() {
        use nv_stx_extension::broker::job::CatalogRow;
        const T0: i64 = 1_767_225_600_000_000_000;
        const DAY: i64 = 86_400 * 1_000_000_000;
        const RULE: &[u8] = br#"{"expire_after_days":30,"prefix":"logs/","rule_id":"logs-30d"}"#;
        let (exe, digest) =
            crate::exec::tests::put_admit_gate::build_plugin("cp-004-lifecycle", "s425-cp004");
        // data/000..099, then logs/100..299 (key order); Last-Modified T0 - (i % 50) days
        let rows: Vec<CatalogRow> = (0..300u64)
            .map(|i| CatalogRow {
                key: format!("{}/{i:03}", if i < 100 { "data" } else { "logs" }).into_bytes(),
                logical_length: 1,
                etag: format!("\"{i:032x}\"").into_bytes(),
                last_modified_ns: T0 - i64::try_from(i % 50).unwrap() * DAY,
                storage_class: 0,
            })
            .collect();
        let generation: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, RULE)
            .as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let oracle = format!(
            "{{\"earliest_due_key\":\"logs/149\",\"earliest_due_ns\":{},\"expire_after_days\":30,\
             \"format\":\"cp-004.report.v1\",\"generation\":\"{generation}\",\"latest_modified_ns\":{T0},\
             \"matched\":200,\"prefix\":\"logs/\",\"rule_id\":\"logs-30d\",\"scanned\":300}}",
            T0 - 49 * DAY + 30 * DAY
        );
        let mut grant = live(1);
        grant.release_digest = digest.to_vec();
        let run = |tag: &str, settings: &[u8], capabilities: Vec<String>, expires: Option<u64>| {
            let scratch = std::env::temp_dir()
                .join(format!("nvstx-storage-s425-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let s = crate::exec::put_admit::supervised(
                &crate::config::DevWorkerConfig {
                    exe: exe.clone(),
                    scratch: scratch.clone(),
                    release_digest: digest,
                    slot: None,
                    committed: true,
                    output_grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                    capabilities,
                    webhooks: None,
                    pre_publish: false,
                    get_admit: false,
                    put_inspect: false,
                },
                None,
            )
            .unwrap();
            let feed = Feed {
                catalog: Some(rows.clone()),
                catalog_expires_after: expires,
                ..Feed::with([Some(grant.clone())])
            };
            // the bucket's own binding: its settings reach the worker, and its output grant is the job's
            let mut ev = event(64 * 1024);
            ev.binding = Some(Arc::new(crate::exec::binding_gate::Bound {
                binding: [1; 16],
                generation: 1,
                release: digest,
                settings: Some(settings.to_vec()),
                output: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                set_generation: 0,
                namespace: Some([0x41; 16]),
                tenant: None,
                bucket: None,
            }));
            let got = WorkerDeliver::new(s.observe, digest)
                .unwrap()
                .for_kind(FeedKind::REQUESTED)
                .expect("job.requested is catalogued")
                .with_output(Some(terms(1024 * 1024)))
                .deliver_job(&ev, &feed);
            let _ = std::fs::remove_dir_all(&scratch);
            let steps = feed.steps.lock().unwrap().clone();
            (got, feed.catalog_reads.load(Ordering::SeqCst), steps)
        };
        let both = || vec!["catalog.snapshot".to_owned(), "derived.create".to_owned()];
        // ALLOW
        let ((d, o, out), reads, steps) = run("allow", RULE, both(), None);
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        let report = out.expect("the report is staged");
        assert_eq!(
            report.key,
            b".nvstx-derived/cp-004/k1/v2.lifecycle-report.json"
        );
        assert_eq!(report.content_type, b"application/json");
        assert_eq!(String::from_utf8(report.body).unwrap(), oracle);
        assert!(reads >= 2, "paged: {reads} reads");
        assert_eq!(
            steps
                .iter()
                .filter(|s| s.starts_with("catalog"))
                .cloned()
                .collect::<Vec<_>>(),
            ["catalog open", "catalog close"]
        );
        // DENY: the snapshot expires after its first page: no report, never a partial one
        let ((d, o, out), reads, _) = run("expired", RULE, both(), Some(1));
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "an expired snapshot: no report");
        assert_eq!(reads, 2, "the second page is the one refused");
        // DENY: settings the worker cannot use: no snapshot is read, nothing staged
        let ((d, o, out), reads, _) = run("unusable", br#"{"expire_after_days":0}"#, both(), None);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "unusable settings: no report");
        assert_eq!(reads, 0);
        // DENY: no catalog.snapshot
        let ((d, o, out), reads, _) = run("nocat", RULE, vec!["derived.create".to_owned()], None);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no catalog: no report");
        assert_eq!(reads, 0, "no catalog read without the capability");
    }

    /// (S3.9 slice 5a) The real CP-008 worker answers a `job.requested` job (hook 0x0016) with the same summary of the
    /// pinned version, under the job's grant, its hash read through the job's lease.
    /// - ALLOW: version 2's v4 summary is staged at its per-version key.
    /// - DENY (SEAM-16 INV-EXT-14): without `derived.create` the request's job is refused at `begin_output`, answers an
    ///   author error and stages nothing.
    ///
    /// Local development launch, never isolation evidence (SEAM-16 §3.21).
    #[cfg(feature = "data-path")]
    #[test]
    fn s39_5a_cp008_answers_a_job_requested_job_under_the_jobs_grant() {
        const SIZE: u64 = 8192;
        let (exe, digest) = crate::exec::tests::put_admit_gate::build_plugin(
            "cp-008-derived-output",
            "s39-5a-cp008",
        );
        let ev = event(SIZE);
        let body: Vec<u8> = (0..SIZE)
            .map(|i| u8::try_from((i * 13 + i / 7) % 256).unwrap())
            .collect();
        let oracle: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let bucket_text = String::from_utf8(hex(bucket().as_bytes())).unwrap();
        let mut grant = live(1);
        grant.release_digest = digest.to_vec();
        let run = |tag: &str, capabilities: Vec<String>| {
            let scratch = std::env::temp_dir()
                .join(format!("nvstx-storage-s39-5a-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch);
            std::fs::create_dir(&scratch).unwrap();
            let s = crate::exec::put_admit::supervised(
                &crate::config::DevWorkerConfig {
                    exe: exe.clone(),
                    scratch: scratch.clone(),
                    release_digest: digest,
                    slot: None,
                    committed: true,
                    output_grant: Some(DestinationGrantId::from_bytes(GRANT).unwrap()),
                    capabilities,
                    webhooks: None,
                    pre_publish: false,
                    get_admit: false,
                    put_inspect: false,
                },
                None,
            )
            .unwrap();
            let feed = Feed {
                body: Some(body.clone()),
                ..Feed::with([Some(grant.clone())])
            };
            let got = WorkerDeliver::new(s.observe, digest)
                .unwrap()
                .for_kind(FeedKind::REQUESTED)
                .expect("job.requested is catalogued")
                .with_output(Some(terms(128 * 1024)))
                .deliver_job(&ev, &feed);
            let _ = std::fs::remove_dir_all(&scratch);
            (got, feed.source_reads())
        };
        // ALLOW
        let ((d, o, out), sourced) = run(
            "allow",
            vec!["derived.create".to_owned(), "source.read".to_owned()],
        );
        assert_eq!((d, o), (Delivery::Delivered, ACK));
        let v2 = out.expect("the request's summary is staged");
        assert_eq!(v2.key, b".nvstx-derived/cp-008/k1/v2.summary.json");
        assert_eq!(
            String::from_utf8(v2.body).unwrap(),
            format!(
                "{{\"bucket\":\"{bucket_text}\",\"content_type\":\"\",\"format\":\"cp-008.summary.v4\",\"key\":\"k1\",\"sha256\":\"{oracle}\",\"size\":{SIZE},\"version_kind\":\"versioned\",\"version_seq\":2}}"
            )
        );
        assert_eq!(sourced, 1, "the source read through the job's lease");
        // DENY: no derived.create
        let ((d, o, out), _) = run("nocap", vec!["source.read".to_owned()]);
        assert_eq!((d, o), (Delivery::Delivered, OBSERVER_ERROR));
        assert!(out.is_none(), "no capability: no output");
    }
}
