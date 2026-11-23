//! The bench ceiling's gate, order and read barrier (`exec::bench_ack`). Every DENY has its PRESERVE on the same state.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::BucketId;

use super::bench_ack::{
    BenchAck, MAX_PENDING, MetaRead, OneSyncFallback, READ_BARRIER, Ticket, catalog_fallback,
    cluster_window, meta_bucket, object_meta_gate, policy_drain, read_barrier, versioned_buckets,
    versioning_drain,
};
#[cfg(feature = "bench-ack-before-publish")]
use super::bench_ack::{MARKER, MARKER_ENV, gate};
#[cfg(feature = "bed-config-source")]
use super::bench_ack::{lock_window, reader_only, starts_window};

fn scope() -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap(),
    }
}

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

/// How long a test lets a waiter run to show that it is still waiting.
const STILL: Duration = Duration::from_millis(200);

/// DENY: the config key without the marker, or with another value, refuses the start with a message naming the key and
/// the marker. PRESERVE: the key with the marker starts it; no key is no ceiling, whatever the environment says.
#[cfg(feature = "bench-ack-before-publish")]
#[test]
fn the_key_without_the_marker_refuses_the_start() {
    for marker in [
        None,
        Some(""),
        Some("ceiling"),
        Some("CEILING-NOT-CRASH-SAFE"),
    ] {
        let e = gate(true, marker).expect_err("refused");
        assert!(
            e.contains(crate::config::BENCH_ACK_KEY)
                && e.contains(MARKER_ENV)
                && e.contains(MARKER),
            "{e}"
        );
    }
    assert!(gate(true, Some(MARKER)).unwrap().is_some());
    assert!(gate(false, None).unwrap().is_none());
    assert!(gate(false, Some(MARKER)).unwrap().is_none());
}

/// A q90 window port with no rows (this test file never reads them).
#[cfg(feature = "bed-config-source")]
struct NoRows;

#[cfg(feature = "bed-config-source")]
impl super::node_window::WindowPort for NoRows {
    fn tso(&self) -> Result<u64, nv_stx_errors::NvStxError> {
        Ok(1)
    }
    fn read(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::NodeId,
    ) -> Result<
        Option<(nv_stx_metadata::records::node_window::NodeWindow, u64)>,
        nv_stx_errors::NvStxError,
    > {
        Ok(None)
    }
    fn rows(
        &self,
        _: &nv_stx_types::NamespaceScope,
    ) -> Result<
        (u64, Vec<nv_stx_metadata::records::node_window::NodeWindow>),
        nv_stx_errors::NvStxError,
    > {
        Ok((1, Vec::new()))
    }
    fn write(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: &nv_stx_metadata::records::node_window::NodeWindow,
        _: Option<u64>,
    ) -> Result<u64, nv_stx_errors::NvStxError> {
        Ok(1)
    }
}

/// S6.25 slice 2b lifts slice 1's process-wide fallback (writer-lock acquire on with more than one storage node sent
/// every PUT to two-sync): a lock change now drains every storage node itself (`writer_lock::lock_change`, driven over
/// the in-memory store by `put_tests`' `s625_2b_*`). PRESERVE: with more than one storage node the q90 window applies,
/// a lock change drains every other holder (`lock_window` names exactly them) and an eligible PUT still takes an early
/// place (one-sync kept). One storage node (no window), or a window whose only holder is this node: no drain.
// a bed's rule (the window is bed-only)
#[cfg(feature = "bed-config-source")]
#[test]
fn s625_writer_lock_acquire_on_more_than_one_node_keeps_one_sync() {
    let node = |n: u8| nv_stx_types::id::NodeId::from_bytes([n; 16]).unwrap();
    let windowed = || {
        let ack = object_meta_gate(None, true).expect("on");
        ack.set_window(Arc::new(super::node_window::NodeWindows::new(
            node(1),
            Arc::new(NoRows),
        )));
        ack
    };
    // S6.23 M3: the drain set is every other node with a row, read from the rows, never holders[]
    let row = |n: u8| nv_stx_metadata::records::node_window::NodeWindow {
        node: vec![n; 16],
        s: 1,
        mark: 1,
        buckets: Vec::new(),
        epoch: 1,
        seen: 0,
        features: 0,
    };
    for n in [2u8, 3, 64] {
        assert!(cluster_window(true, usize::from(n)));
        let ack = windowed();
        let rows: Vec<_> = (1..=n).map(row).collect();
        let (own, others) = lock_window(node(1), &rows);
        assert_eq!(own, node(1));
        assert_eq!(others, (2..=n).map(node).collect::<Vec<_>>());
        assert!(
            ack.admit(bucket(1), b"k").is_some(),
            "{n} rows: one-sync kept"
        );
    }
    // DENY (review HIGH-1): the drain set is the node's identity against the rows, never its window, so a node with no
    // window of its own (two-sync at its start, or one-sync off) still drains the others
    let (own, others) = lock_window(node(1), &[row(1), row(2)]);
    assert_eq!((own, others), (node(1), vec![node(2)]));
    // a node outside any holders[] (a joiner) with a row is drained; only this node's row: no other
    assert_eq!(lock_window(node(1), &[row(9)]).1, vec![node(9)]);
    assert!(
        lock_window(node(1), &[row(1)]).1.is_empty(),
        "only this node"
    );
}

/// q90 Q3 (XO ruling under the operator's standing order, 10 November 2026; amends S6.19's multi-node fallback): with
/// more than one storage node the switch keeps one-sync under the cross-node window; one node needs none, and with the
/// switch off nothing applies. ALLOW: a process with no fallback set takes an early place. DENY (kept): a process
/// fallback for another reason (unreadable versioning) still sends every PUT to two-sync.
#[test]
fn q90_a_multi_node_bed_keeps_one_sync_under_the_window() {
    for holders in [2, 3, 16] {
        assert!(cluster_window(true, holders));
        assert!(!cluster_window(false, holders));
    }
    assert!(!cluster_window(true, 1));
    let ack = object_meta_gate(None, true).expect("on");
    assert!(ack.admit(bucket(1), b"k").is_some());
    ack.two_sync_process("test: another reason");
    assert!(ack.admit(bucket(2), b"other").is_none());
}

/// q90 (nv-stx8's finding, 10 November 2026). DENY: a node whose own PUTs all take two-sync still starts its window on
/// a bed, so its reads and DeleteBucket wait on the other nodes' answered, unpublished PUTs and never pass them. The
/// cases are the start's automatic fallback (versioning unread within the PD timeout, writer-lock acquire) and one-sync
/// off (a reader-only BenchAck). S6.23 M1 (universal participation): on every bed, whatever `holders[]` counts, ONE
/// node included (another may join at any time); a product start (no bed) gets no reader-only BenchAck. Red with the
/// old start condition (`object_meta() && !two_sync_everywhere()`), red without `reader_only` (no BenchAck, no
/// barrier), and red with the single-node exemption (`holders > 1`) put back.
// a bed's rule (the window and the multi-node writer-lock fallback are bed-only)
#[cfg(feature = "bed-config-source")]
#[test]
fn q90_a_two_sync_node_of_a_multi_node_bed_still_waits_on_the_others() {
    let fallback = object_meta_gate(None, true).expect("on");
    fallback.two_sync_process("test: versioning unread within the PD timeout");
    // one-sync off: the start's gate gives no BenchAck; a bed gets a reader-only one (review HIGH; S6.23 M1: any count)
    assert!(object_meta_gate(None, false).is_none());
    let off = reader_only(None, true).expect("a reader-only BenchAck on a bed");
    assert!(reader_only(None, false).is_none(), "a product start");
    assert!(Arc::ptr_eq(
        &reader_only(Some(Arc::clone(&fallback)), true).unwrap(),
        &fallback
    ));
    for ack in [&*fallback, &*off] {
        for holders in [0, 1, 2, 3, 16] {
            assert!(starts_window(ack, holders), "{holders} holders");
        }
    }
    // its own row never lists a bucket and nothing is answered early: neither node takes a place
    assert!(fallback.admit(bucket(1), b"k").is_none());
    assert!(off.admit(bucket(1), b"k").is_none());
}

/// A writer-lock transaction's deadline `secs` from now.
fn lock_deadline(secs: u64) -> nv_stx_errors::Deadline {
    nv_stx_errors::Deadline::after(Instant::now(), Duration::from_secs(secs))
}

/// The object key `k` of the fenced lock transactions below.
fn object_key(k: &[u8]) -> nv_stx_types::name::ObjectKey {
    nv_stx_types::name::ObjectKey::from_wire_bytes(k).unwrap()
}

/// S6.25 slice 1 item 2 (SEAM-06 INV-LK-04), PRESERVE: a lock transaction of a key with no answered PUT pending runs at
/// once (the fence waits for nothing), and while it runs the key is marked (a one-sync PUT of it gets no early place:
/// it would take two-sync and be checked in its own transaction) and other keys are not (their PUTs stay one-sync).
/// Once the transaction ended the mark is gone. With no one-sync start at all (`None`) the transaction runs unfenced.
#[test]
fn s625_a_lock_txn_with_no_pending_put_of_its_key_is_immediate_and_marks_only_its_key() {
    use super::serve::fenced_lock_txn;
    let ack = object_meta_gate(None, true).expect("on");
    let started = Instant::now();
    let inside = fenced_lock_txn(
        Some(&ack),
        bucket(1),
        &object_key(b"k"),
        lock_deadline(30),
        || {
            Ok((
                started.elapsed(),
                ack.admit(bucket(1), b"k").is_none(),
                ack.admit(bucket(1), b"other").is_some(),
            ))
        },
    )
    .expect("fence granted")
    .expect("the transaction's own Ok");
    let (waited, marked, other_free) = inside;
    assert!(
        waited < Duration::from_millis(500),
        "no pending PUT: immediate ({waited:?})"
    );
    assert!(marked, "the key is marked while its lock transaction runs");
    assert!(other_free, "another key of the bucket is not marked");
    assert!(
        ack.admit(bucket(1), b"k").is_some(),
        "the mark is gone after the transaction"
    );
    let ran = fenced_lock_txn(
        None,
        bucket(1),
        &object_key(b"k"),
        lock_deadline(30),
        || Ok(7),
    )
    .expect("no start: no fence")
    .expect("ran");
    assert_eq!(ran, 7);
}

/// S6.25 slice 1 item 2, PRESERVE: another key's answered PUT, still pending, is never waited for: the lock
/// transaction of `k` runs at once beside it (and its place stays queued).
#[test]
fn s625_a_lock_txn_never_waits_for_another_keys_pending_put() {
    use super::serve::fenced_lock_txn;
    let ack = object_meta_gate(None, true).expect("on");
    let other = ack.admit(bucket(1), b"other").expect("a place");
    let elsewhere = ack
        .admit(bucket(2), b"k")
        .expect("the same key in another bucket");
    let started = Instant::now();
    fenced_lock_txn(
        Some(&ack),
        bucket(1),
        &object_key(b"k"),
        lock_deadline(30),
        || Ok(()),
    )
    .expect("fence granted")
    .expect("ran");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "never waits for another key's place ({:?})",
        started.elapsed()
    );
    assert_eq!(
        ack.pending(bucket(1)),
        1,
        "the other key's place is untouched"
    );
    ack.finish(&other);
    ack.finish(&elsewhere);
}

/// S6.25 slice 1 item 2 (plan DENY: "a pending ticket held past READ_BARRIER: the acquire is 503 and no lock record is
/// written"). An answered PUT of the key whose publication never settles holds its place past [`READ_BARRIER`]: the
/// lock transaction is refused `MD_AUTHORITY_UNAVAILABLE` (retryable, effect none) after the full barrier, and never
/// ran, so no lock record was written (the transaction is the record's only writer). The mark is cleared on that exit:
/// once the publication settled, the key takes places again and its next lock transaction runs.
#[test]
fn s625_a_lock_txn_behind_a_pending_put_past_the_read_barrier_is_503_and_writes_nothing() {
    use super::serve::fenced_lock_txn;
    use nv_stx_errors::{Effect, RetryClass, md};
    let ack = object_meta_gate(None, true).expect("on");
    let pending = ack.admit(bucket(1), b"k").expect("an answered PUT's place");
    let ran = AtomicBool::new(false);
    let started = Instant::now();
    let refused = fenced_lock_txn(
        Some(&ack),
        bucket(1),
        &object_key(b"k"),
        lock_deadline(30),
        || {
            ran.store(true, Ordering::SeqCst);
            Ok(())
        },
    )
    .expect_err("refused while the answered PUT is pending");
    assert!(
        started.elapsed() >= READ_BARRIER,
        "waited the whole barrier"
    );
    assert_eq!(refused.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(refused.retry(), RetryClass::Backoff);
    assert_eq!(refused.effect(), Effect::None);
    assert!(
        !ran.load(Ordering::SeqCst),
        "the lock transaction never ran: no lock record"
    );
    assert_eq!(
        ack.pending(bucket(1)),
        1,
        "the answered PUT's place is intact"
    );
    ack.finish(&pending);
    assert!(
        ack.admit(bucket(1), b"k").is_some(),
        "the mark was cleared on the refusal"
    );
}

/// ALLOW: the switch on with one storage node (or none named) needs no cross-node window, and `object_meta_gate` then sets the
/// 1-sync form with no ceiling and no marker: an eligible PUT takes an early place.
#[test]
fn option_a_on_a_single_node_bed_starts() {
    for holders in [0, 1] {
        assert!(!cluster_window(true, holders));
    }
    let ack = object_meta_gate(None, true).expect("on");
    assert!(ack.object_meta() && ack.one_sync());
    assert!(ack.admit(bucket(1), b"k").is_some());
}

/// ALLOW: the switch off needs no window on a multi-node bed, and `object_meta_gate` leaves no early answer.
#[test]
fn option_a_off_on_a_multi_node_bed_starts() {
    for holders in [2, 16] {
        assert!(!cluster_window(false, holders));
    }
    assert!(object_meta_gate(None, false).is_none());
}

/// SEAM-21 slice 2 R6: an in-process admission's hold counts its bytes in its own bucket's pending total until it is
/// dropped (its publication ended, or its PUT did); another bucket's total never moves (isolation).
#[test]
fn a_quota_hold_counts_its_bytes_in_its_bucket_until_dropped() {
    use super::bench_ack::QuotaHold;
    let ack = BenchAck::default();
    let g1 = ack.quota_gate(bucket(1));
    let hold = {
        let mut p = g1.lock().unwrap();
        let h = QuotaHold::take(&g1, &mut p, 30);
        assert_eq!(*p, 30);
        h
    };
    let second = QuotaHold::take(&g1, &mut g1.lock().unwrap(), 5);
    assert_eq!(
        *ack.quota_gate(bucket(1)).lock().unwrap(),
        35,
        "the same gate"
    );
    assert_eq!(
        *ack.quota_gate(bucket(2)).lock().unwrap(),
        0,
        "another bucket"
    );
    drop(hold);
    assert_eq!(*g1.lock().unwrap(), 5);
    drop(second);
    assert_eq!(*g1.lock().unwrap(), 0);
}

/// The read barrier waits for the bucket's pending publication and ends when it finishes; another bucket never waits;
/// a bound that runs out answers `false` (refused as unavailable), and the count returns to 0 after the finish.
#[test]
fn the_read_barrier_waits_for_the_buckets_publication() {
    let ack = BenchAck::default();
    let t = ack.admit(bucket(1), b"k").unwrap();
    assert_eq!(ack.pending(bucket(1)), 1);
    // PRESERVE: another bucket does not wait
    assert!(ack.wait_bucket(bucket(2), Duration::ZERO));
    // DENY: the bound runs out while the publication is pending
    assert!(!ack.wait_bucket(bucket(1), Duration::from_millis(20)));
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| {
            let ok = ack.wait_bucket(bucket(1), READ_BARRIER);
            done.store(true, Ordering::SeqCst);
            ok
        });
        std::thread::sleep(STILL);
        assert!(
            !done.load(Ordering::SeqCst),
            "the read went ahead of the publication"
        );
        ack.finish(&t);
        assert!(waiter.join().unwrap(), "the read went on once it finished");
    });
    assert_eq!(ack.pending(bucket(1)), 0);
    assert!(ack.wait_bucket(bucket(1), Duration::ZERO));
}

/// A key's publications take their turns in answer order: the second waits for the first; another key of the same
/// bucket does not (keys publish concurrently); the normal path's key wait sees both.
#[test]
fn a_keys_publications_run_in_answer_order() {
    let ack = BenchAck::default();
    let first = ack.admit(bucket(1), b"k").unwrap();
    let second = ack.admit(bucket(1), b"k").unwrap();
    let other = ack.admit(bucket(1), b"other").unwrap();
    // PRESERVE: the first and another key's go at once
    ack.wait_turn(&first);
    ack.wait_turn(&other);
    assert!(!ack.wait_key(bucket(1), b"k", Duration::from_millis(20)));
    let went = AtomicBool::new(false);
    std::thread::scope(|s| {
        let h = s.spawn(|| {
            ack.wait_turn(&second);
            went.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(STILL);
        // DENY: the second does not overtake the first
        assert!(!went.load(Ordering::SeqCst));
        ack.finish(&first);
        h.join().unwrap();
    });
    assert!(went.load(Ordering::SeqCst));
    ack.finish(&second);
    assert!(ack.wait_key(bucket(1), b"k", Duration::ZERO));
    assert_eq!(
        ack.pending(bucket(1)),
        1,
        "the other key's is still pending"
    );
    ack.finish(&other);
    assert_eq!(ack.pending(bucket(1)), 0);
}

/// DENY: past `MAX_PENDING` no place is given (the PUT takes the normal path). PRESERVE: one finish frees one place.
#[test]
fn the_pending_publications_are_bounded() {
    let ack = BenchAck::default();
    let held: Vec<Ticket> = (0..MAX_PENDING)
        .map(|i| ack.admit(bucket(1), &i.to_be_bytes()).unwrap())
        .collect();
    assert!(ack.admit(bucket(2), b"k").is_none());
    ack.finish(&held[0]);
    assert!(ack.admit(bucket(2), b"k").is_some());
}

/// The async barrier (the META host's) waits on a task without blocking the runtime, and ends at the finish; its bound
/// running out answers `false`.
#[test]
fn the_async_barrier_waits_on_the_runtime() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let ack = Arc::new(BenchAck::default());
    let t = ack.admit(bucket(1), b"k").unwrap();
    assert!(!rt.block_on(ack.wait_bucket_async(bucket(1), Duration::from_millis(20))));
    let a2 = Arc::clone(&ack);
    let waiter = rt.spawn(async move { a2.wait_bucket_async(bucket(1), READ_BARRIER).await });
    std::thread::sleep(STILL);
    assert!(
        !waiter.is_finished(),
        "the META read went ahead of the publication"
    );
    ack.finish(&t);
    assert!(rt.block_on(waiter).unwrap());
    // PRESERVE: another bucket never waits
    assert!(rt.block_on(ack.wait_bucket_async(bucket(2), Duration::ZERO)));
}

/// S6.25 (q77, MASTER_PLAN §9.12.4 item 3): the META read barrier is per key. DENY: a `ResolveRead` (GET, HEAD) waits
/// for its own key's earlier publication, a listing for a pending key under its prefix after its `start-after`, and a
/// `ListUploads`/`ListParts` for the bucket's. PRESERVE: none waits for another key's (another key of the bucket, the
/// same key in another bucket, a key outside the prefix or not after `start-after`), and a held read goes on at the
/// finish.
#[test]
fn a_meta_read_waits_only_for_the_keys_it_reads() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let b = bucket(1);
    let key = |k: &[u8]| MetaRead::Key((b, k.to_vec()));
    let list = |prefix: &[u8], start_after: &[u8]| MetaRead::Listing {
        bucket: b,
        prefix: prefix.to_vec(),
        start_after: start_after.to_vec(),
    };
    let ack = Arc::new(BenchAck::default());
    let t = ack.admit(b, b"logs/b").unwrap();
    for r in [
        key(b"logs/a"),
        key(b"logs/bb"),
        MetaRead::Key((bucket(2), b"logs/b".to_vec())),
        list(b"data/", b""),
        list(b"logs/", b"logs/b"),
        list(b"logs/", b"logs/c"),
        list(b"logs/bb", b""),
        MetaRead::Bucket(bucket(2)),
    ] {
        assert!(
            rt.block_on(ack.wait_read_async(&r, Duration::ZERO)),
            "held by another key's publication: {r:?}"
        );
    }
    for r in [
        key(b"logs/b"),
        list(b"", b""),
        list(b"logs/", b""),
        list(b"logs/", b"logs/a"),
        list(b"logs/b", b""),
        MetaRead::Bucket(b),
    ] {
        assert!(
            !rt.block_on(ack.wait_read_async(&r, Duration::from_millis(20))),
            "went ahead of its key's publication: {r:?}"
        );
    }
    let (a2, own) = (Arc::clone(&ack), key(b"logs/b"));
    let waiter = rt.spawn(async move { a2.wait_read_async(&own, READ_BARRIER).await });
    std::thread::sleep(STILL);
    assert!(
        !waiter.is_finished(),
        "the GET went ahead of its key's publication"
    );
    ack.finish(&t);
    assert!(rt.block_on(waiter).unwrap());
}

/// S6.25 (q77): steady ingest never starves a LIST. DENY: a listing waits for the publication under its prefix answered
/// before it. PRESERVE: once that finished it goes on, though PUTs under the same prefix answered after it arrived are
/// still pending (E4).
#[test]
fn steady_ingest_never_starves_a_listing() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let b = bucket(1);
    let ack = Arc::new(BenchAck::default());
    let old = ack.admit(b, b"logs/old").unwrap();
    let a2 = Arc::clone(&ack);
    let waiter = rt.spawn(async move {
        let r = MetaRead::Listing {
            bucket: b,
            prefix: b"logs/".to_vec(),
            start_after: Vec::new(),
        };
        a2.wait_read_async(&r, READ_BARRIER).await
    });
    std::thread::sleep(STILL);
    let newer: Vec<Ticket> = (0..32u8)
        .map(|i| {
            ack.admit(b, &[b"logs/n".as_slice(), &[i]].concat())
                .unwrap()
        })
        .collect();
    assert!(
        !waiter.is_finished(),
        "the LIST went ahead of the earlier publication"
    );
    ack.finish(&old);
    assert!(
        rt.block_on(waiter).unwrap(),
        "the LIST was held by PUTs answered after it"
    );
    assert_eq!(ack.pending(b), 32);
    for t in &newer {
        ack.finish(t);
    }
}

/// G2 (XO, 9 November 2026): a one-sync PUT answered before a policy revoke, whose publication is still held, keeps
/// the revoke from reporting a complete drain until the publication lands. DENY: its deadline running out answers
/// `MD_DEADLINE` with effect `committed`, never "drained". PRESERVE: another bucket's publication, and no background
/// publications at all, do not hold it.
#[test]
fn a_policy_revoke_waits_for_puts_answered_under_the_old_policy() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let soon = || nv_stx_errors::Deadline::after(Instant::now(), Duration::from_millis(20));
    let later = || nv_stx_errors::Deadline::after(Instant::now(), READ_BARRIER);
    let ack = Arc::new(BenchAck::default());
    // the PUT was answered (its ticket admitted); its background publication has not landed
    let t = ack.admit(bucket(3), b"k").unwrap();
    // DENY: the revoke's deadline runs out first: committed, not drained
    let e = rt
        .block_on(policy_drain(Some(&ack), bucket(3), soon()))
        .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_DEADLINE);
    assert_eq!(e.effect(), nv_stx_errors::Effect::Committed);
    // the revoke waits while the publication is held, and completes once it lands
    let a2 = Arc::clone(&ack);
    let revoke = rt.spawn(async move { policy_drain(Some(&a2), bucket(3), later()).await });
    std::thread::sleep(STILL);
    assert!(
        !revoke.is_finished(),
        "the revoke reported a complete drain while a PUT answered under the old policy was unpublished"
    );
    ack.finish(&t);
    assert!(rt.block_on(revoke).unwrap().is_ok());
    // PRESERVE: another bucket's pending publication does not hold it, nor does a build with no background publication
    let _other = ack.admit(bucket(4), b"k").unwrap();
    assert!(
        rt.block_on(policy_drain(Some(&ack), bucket(3), soon()))
            .is_ok()
    );
    assert!(rt.block_on(policy_drain(None, bucket(3), soon())).is_ok());
}

/// S6.25 slice 1 (XO MAJOR, 15 November 2026): a PutBucketVersioning is gated BEFORE its commit on the bucket's one-sync
/// PUTs answered while it was unversioned. DENY: with an answered PUT still publishing, the gate refuses uncommitted at
/// its deadline (`MD_DEADLINE`, effect `none`), so the change cannot commit ahead of that publication and no later PUT
/// can supersede it; from the first call the bucket's PUTs take two-sync (no new early answer); before the start's replay
/// the gate refuses as unavailable. ALLOW: once the publication lands the gate passes, and an idle bucket (or a build
/// with no background publications) passes at once.
#[test]
fn a_versioning_change_waits_for_puts_answered_while_unversioned_and_ends_one_sync() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let soon = || nv_stx_errors::Deadline::after(Instant::now(), Duration::from_millis(20));
    let later = || nv_stx_errors::Deadline::after(Instant::now(), READ_BARRIER);
    let ack = Arc::new(BenchAck::default());
    // DENY: before the start's crash replay finished, refused as unavailable, nothing committed
    let e = rt
        .block_on(versioning_drain(Some(&ack), false, bucket(6), soon()))
        .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
    // the PUT was answered one-sync (its ticket admitted); its background publication has not landed
    let t = ack.admit(bucket(6), b"k").unwrap();
    // DENY: the deadline runs out first: refused, effect none (the change never committed ahead of the publication)
    let e = rt
        .block_on(versioning_drain(Some(&ack), true, bucket(6), soon()))
        .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_DEADLINE);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
    // DENY: from the gate on, the bucket's PUTs take two-sync: no new early answer for any key
    assert!(
        ack.admit(bucket(6), b"k2").is_none(),
        "a PUT was answered one-sync after a versioning change began"
    );
    // the gate holds while the publication is pending, and passes once it lands
    let a2 = Arc::clone(&ack);
    let change =
        rt.spawn(async move { versioning_drain(Some(&a2), true, bucket(6), later()).await });
    std::thread::sleep(STILL);
    assert!(
        !change.is_finished(),
        "the versioning change passed its gate while a PUT answered under the unversioned bucket was unpublished"
    );
    ack.finish(&t);
    assert!(rt.block_on(change).unwrap().is_ok());
    // ALLOW: an idle bucket's change passes at once (and still ends one-sync there); another bucket keeps one-sync
    assert!(
        rt.block_on(versioning_drain(Some(&ack), true, bucket(7), soon()))
            .is_ok()
    );
    assert!(ack.admit(bucket(7), b"k").is_none());
    let other = ack.admit(bucket(8), b"k");
    assert!(other.is_some(), "an unrelated bucket lost one-sync");
    // ALLOW: a build with no background publications passes, replayed or not
    assert!(
        rt.block_on(versioning_drain(None, false, bucket(6), soon()))
            .is_ok()
    );
}

/// S6.24 V4 (found by nv-stx5): a PutBucketVersioning takes DeleteBucket's cross-node barrier before its drain. DENY:
/// while another member may hold one-sync acks this node cannot see (the windowless peer gate Unread, then Blocked),
/// the change is refused uncommitted as unavailable (retryable, effect `none`), and its drain never ran: the bucket
/// still answers one-sync. ALLOW: with the gate Clear (no other holder) it passes as before (the drain ran: the bucket's
/// later PUTs take two-sync), and a build with no background publications passes.
#[test]
fn s624_v4_a_versioning_change_takes_the_cross_node_barrier_before_its_drain() {
    use super::bench_ack::versioning_gates;
    use super::membership::{GateState, PeerGate, Windowless};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let later = || nv_stx_errors::Deadline::after(Instant::now(), READ_BARRIER);
    let ack = Arc::new(BenchAck::default());
    let w = Arc::new(Windowless {
        gate: PeerGate::unread(),
        flaggable: true,
        settled: Arc::new(|| true),
        list: super::membership::PendingList::default(),
    });
    ack.set_windowless(Arc::clone(&w));
    for (state, blocking) in [(GateState::Unread, vec![]), (GateState::Blocked, vec![])] {
        w.gate.set(state, &blocking);
        let e = versioning_gates(rt.handle(), Some(&ack), true, &scope(), bucket(10), later())
            .unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
        assert_eq!(e.effect(), nv_stx_errors::Effect::None);
        assert_eq!(
            super::put::engine_status(&e),
            nv_stx_rpc::status::RpcStatus::AuthorityUnavailable,
            "refused as DeleteBucket refuses"
        );
        // the drain never ran: the bucket still answers one-sync (a drain would have switched it to two-sync)
        let t = ack.admit(bucket(10), b"probe");
        assert!(
            t.is_some(),
            "the barrier's refusal ran the drain: the bucket lost one-sync"
        );
        ack.finish(&t.unwrap());
    }
    // ALLOW: no other holder; the change passes its gates as before, and the drain ran
    w.gate.set(GateState::Clear, &[]);
    assert!(versioning_gates(rt.handle(), Some(&ack), true, &scope(), bucket(10), later()).is_ok());
    assert!(
        ack.admit(bucket(10), b"k").is_none(),
        "the drain did not run"
    );
    assert!(versioning_gates(rt.handle(), None, true, &scope(), bucket(11), later()).is_ok());
}

/// Whether `read_barrier` held a Dispatch of kind `k` back while its bucket had a pending publication (it is released
/// after [`STILL`] either way, so a held one then goes on).
fn held_back(k: &px::target_identity::Kind) -> bool {
    let ack = BenchAck::default();
    let t = ack.admit(bucket(9), b"k").unwrap();
    std::thread::scope(|s| {
        let h = s.spawn(|| read_barrier(&ack, Some(k), Some(bucket(9)), &scope()));
        std::thread::sleep(STILL);
        let held = !h.is_finished();
        ack.finish(&t);
        assert!(
            h.join().unwrap(),
            "it goes on once the publication finished"
        );
        held
    })
}

/// DENY: a GET, DELETE and Complete of a bucket with a pending publication wait for it (the exec read barrier).
/// PRESERVE: a PUT, UploadPart and multipart Create or Abort do not, and neither does a Dispatch naming no bucket.
#[test]
fn the_exec_barrier_holds_reads_deletes_and_completes_only() {
    use px::target_identity::Kind;
    // the pending publication is of key "k" (held_back): a Dispatch of that key waits
    let key = b"k".to_vec();
    for k in [
        Kind::Read(px::ReadTarget {
            key: key.clone(),
            ..Default::default()
        }),
        Kind::Delete(px::DeleteTarget {
            key: key.clone(),
            ..Default::default()
        }),
        Kind::Complete(px::CompleteTarget {
            key: key.clone(),
            ..Default::default()
        }),
    ] {
        assert!(held_back(&k), "{k:?} went ahead of the publication");
    }
    // E4 PRESERVE: a GET of another key of the bucket does not wait for "k"
    assert!(!held_back(&Kind::Read(px::ReadTarget {
        key: b"other".to_vec(),
        ..Default::default()
    })));
    for k in [
        Kind::Put(px::PutTarget::default()),
        Kind::Part(px::PartTarget::default()),
        Kind::Upload(px::UploadTarget::default()),
    ] {
        assert!(!held_back(&k), "{k:?} waited");
    }
    let ack = BenchAck::default();
    let _t = ack.admit(bucket(1), b"k").unwrap();
    assert!(read_barrier(
        &ack,
        Some(&Kind::Read(px::ReadTarget::default())),
        None,
        &scope()
    ));
}

/// E4 DENY of starvation: under steady ingest (a new PUT of the bucket and of the key answered every few ms, so neither
/// ever drains to zero) the bucket barrier and the key barrier still return, once the publications answered before
/// them finished. ALLOW: the reader still waited for those earlier publications.
#[test]
fn e4_steady_ingest_never_starves_a_reader() {
    /// On any exit (a failed assert included) the ingest stops and the held tickets finish, so the scope never hangs.
    struct Cleanup<'a> {
        ack: &'a BenchAck,
        stop: &'a AtomicBool,
        held: std::sync::Mutex<Vec<Ticket>>,
    }
    impl Cleanup<'_> {
        fn release(&self) {
            for t in self.held.lock().unwrap().drain(..) {
                self.ack.finish(&t);
            }
        }
    }
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            self.release();
        }
    }
    let ack = BenchAck::default();
    let first_b = ack.admit(bucket(4), b"x").unwrap();
    let first_k = ack.admit(bucket(4), b"k").unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let cleanup = Cleanup {
            ack: &ack,
            stop: &stop,
            held: std::sync::Mutex::new(vec![first_b, first_k]),
        };
        // the ingest: every 2 ms one more PUT of the key and one of another key, each finishing 20 ms later
        let ingest = s.spawn(|| {
            let mut live = VecDeque::new();
            while !stop.load(Ordering::Relaxed) {
                live.push_back((Instant::now(), ack.admit(bucket(4), b"k").unwrap()));
                live.push_back((Instant::now(), ack.admit(bucket(4), b"y").unwrap()));
                while live
                    .front()
                    .is_some_and(|(at, _)| at.elapsed() >= Duration::from_millis(20))
                {
                    let (_, t) = live.pop_front().unwrap();
                    ack.wait_turn(&t);
                    ack.finish(&t);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            for (_, t) in live {
                ack.wait_turn(&t);
                ack.finish(&t);
            }
        });
        let bucket_reader = s.spawn(|| ack.wait_bucket(bucket(4), Duration::from_secs(10)));
        let key_reader = s.spawn(|| ack.wait_key(bucket(4), b"k", Duration::from_secs(10)));
        std::thread::sleep(STILL);
        // ALLOW half: both still wait for the publications answered before them
        assert!(!bucket_reader.is_finished());
        assert!(!key_reader.is_finished());
        assert!(ack.pending(bucket(4)) > 2, "the ingest is running");
        cleanup.release();
        let t = Instant::now();
        assert!(
            bucket_reader.join().unwrap(),
            "the bucket reader was starved"
        );
        assert!(key_reader.join().unwrap(), "the key reader was starved");
        // bounded by the ingest's 20 ms publications, never by the 10 s bound
        assert!(t.elapsed() < Duration::from_secs(2));
        drop(cleanup);
        ingest.join().unwrap();
    });
}

/// E4: the async (META) barrier is epoch-bound too: a publication answered after the read arrived is not waited for.
#[test]
fn e4_the_meta_barrier_does_not_wait_for_later_puts() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let ack = Arc::new(BenchAck::default());
    let earlier = ack.admit(bucket(5), b"a").unwrap();
    // DENY: the earlier publication is still pending, so the bound runs out
    assert!(!rt.block_on(ack.wait_bucket_async(bucket(5), Duration::from_millis(50))));
    // a reader arrives while `earlier` is pending ...
    let a2 = ack.clone();
    let reader = rt.spawn(async move {
        a2.wait_bucket_async(bucket(5), Duration::from_secs(10))
            .await
    });
    std::thread::sleep(Duration::from_millis(50));
    // ... then a later PUT is answered, and `earlier` finishes
    let later = ack.admit(bucket(5), b"b").unwrap();
    ack.finish(&earlier);
    // ALLOW: the reader goes on, though `later` is still pending
    let t = Instant::now();
    assert!(rt.block_on(reader).unwrap());
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(ack.pending(bucket(5)), 1);
    ack.finish(&later);
}

/// `meta_bucket` has no bucket for a method that reads no object of one (ListBuckets, LookupCredential) or for a body
/// that does not decode: those never wait. Its positive half (a ResolveRead's bucket, and the META host waiting on it)
/// is `meta_host::tests::bench::a_resolve_read_waits_for_its_keys_background_publication_only`.
#[test]
fn the_meta_barrier_ignores_other_methods_and_garbage() {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    for method in [
        m::RESOLVE_READ,
        m::LIST_OBJECTS,
        m::LIST_UPLOADS,
        m::LIST_PARTS,
        m::LIST_BUCKETS,
        m::LOOKUP_CREDENTIAL,
    ] {
        assert_eq!(meta_bucket(method, b"\xff\xff\xff"), None, "{method}");
    }
}

/// Option (A)'s versioning rule (XO, 9 November 2026) as S6.19's automatic fallback. DENY: with any bucket Suspended or
/// of an unknown state, that bucket's PUTs take two-sync (no early place). ALLOW: an Unversioned bucket's PUTs keep
/// one-sync; the start is never refused. An Enabled bucket (one-sync on a single holder since S6.24 slice 2) is
/// `s624_an_enabled_bucket_keeps_one_sync_at_a_single_holder_start`.
#[test]
fn option_a_sends_a_versioned_buckets_puts_to_two_sync_and_keeps_unversioned_ones() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let un = (vec![1u8; 16], Versioning::Unversioned as i32);
    for v in [
        Versioning::Suspended as i32,
        Versioning::Unspecified as i32,
        9,
    ] {
        let states = [un.clone(), (vec![2u8; 16], v)];
        // S6.19: the versioned bucket is named for two-sync, the unversioned one is not; nothing refuses the start
        assert_eq!(versioned_buckets(&states), Some(vec![bucket(2)]));
        let ack = BenchAck::default();
        for b in versioned_buckets(&states).unwrap() {
            ack.two_sync_bucket(b);
        }
        // DENY: a PUT of the versioned bucket takes no early place (two-sync)
        assert!(ack.admit(bucket(2), b"k").is_none());
        // ALLOW: a PUT of the unversioned bucket still does (one-sync)
        assert!(ack.admit(bucket(1), b"k").is_some());
    }
    assert_eq!(
        versioned_buckets(&[un.clone(), (vec![3u8; 16], Versioning::Unversioned as i32)]),
        Some(vec![])
    );
    assert_eq!(versioned_buckets(&[]), Some(vec![]));
    // a bucket ID that does not parse: `None` (the caller turns one-sync off for the whole process, fail-safe)
    assert_eq!(
        versioned_buckets(&[(vec![2u8; 3], Versioning::Enabled as i32)]),
        None
    );
}

/// E1 (promotion, XO HIGH): while a DeleteBucket of a bucket is in flight (its fence held), DENY: no PUT of that bucket
/// takes an early place (it takes the normal path, answered only after its own publication), so nothing can be answered
/// between the gate's pending check and CP-019's commit. PRESERVE: another bucket's PUTs still do, and the bucket's own
/// do again once every fence of it has ended (two DeleteBuckets of one bucket each hold one).
#[test]
fn a_delete_bucket_in_flight_closes_its_buckets_early_places_only() {
    use super::bench_ack::delete_bucket_gate;
    let ack = Arc::new(BenchAck::default());
    let first = delete_bucket_gate(Some(&ack), true, bucket(1))
        .unwrap()
        .expect("a fence");
    let second = delete_bucket_gate(Some(&ack), true, bucket(1))
        .unwrap()
        .expect("a fence");
    assert!(ack.admit(bucket(1), b"k").is_none());
    let other = ack.admit(bucket(2), b"k").expect("another bucket's place");
    drop(first);
    assert!(
        ack.admit(bucket(1), b"k").is_none(),
        "the second DeleteBucket still holds it"
    );
    drop(second);
    let own = ack.admit(bucket(1), b"k").expect("open again");
    // and a pending publication of the bucket refuses the next DeleteBucket (bucket 2's does not touch bucket 3)
    assert_eq!(
        delete_bucket_gate(Some(&ack), true, bucket(1))
            .unwrap_err()
            .code(),
        nv_stx_errors::md::MD_BUCKET_NOT_EMPTY
    );
    assert!(delete_bucket_gate(Some(&ack), true, bucket(3)).is_ok());
    ack.finish(&own);
    ack.finish(&other);
    assert_eq!(ack.pending(bucket(1)), 0);
}

/// S6.22 slice A (XO MED 7: the skew guard retired). A commit time is the PUT's order TSO (`route_put::tso_ns`): strictly
/// increasing with the TSO, its milliseconds PD's physical time (`Last-Modified`), whatever this host's wall clock says.
/// DENY (the inversion the skew guard used to cover): a PUT answered first, ordered at TSO A, and a later one at TSO B,
/// with the host clock stepped back between them: B's commit time is still later, and the replay's §3 rule keeps B
/// (A's late publication is superseded, never resurrected over B). PRESERVE: no clock reading turns one-sync off; every
/// eligible PUT still takes an early place.
#[test]
fn order_and_last_modified_come_from_the_tso_never_the_wall_clock() {
    use super::bench_replay::{Decision, Head, decide};
    use super::route_put::{CommitClock, tso_ns};
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::{physical_ms, ts_at_ms};
    const PD_MS: u64 = 1_762_646_400_000;
    let a = ts_at_ms(PD_MS) + 7;
    // the same millisecond, a later logical count: still strictly later
    let b = ts_at_ms(PD_MS) + 8;
    let c = ts_at_ms(PD_MS + 1);
    assert!(tso_ns(a) < tso_ns(b) && tso_ns(b) < tso_ns(c));
    for ts in [a, b, c] {
        let ms = u64::try_from(tso_ns(ts) / 1_000_000).unwrap();
        assert_eq!(
            ms,
            physical_ms(ts),
            "Last-Modified is the TSO's physical time"
        );
    }
    let clock = CommitClock::new();
    // the host clock is irrelevant: the clock is fed TSOs only, so a wall step (back or forward) has no input
    let at_a = clock.issue(tso_ns(a));
    let at_b = clock.issue(tso_ns(b));
    assert!(at_a < at_b);
    let gen_a = [0xA; 16];
    let gen_b = [0xB; 16];
    // B published; A's (earlier-ordered) late publication is not resurrected over it
    let head_b = Head {
        generation: gen_b,
        committed_at_ns: Some(at_b),
    };
    assert_eq!(decide(gen_a, at_a, Some(head_b)), Decision::Superseded);
    // and the converse: A's head is older than B's meta, so B publishes over it
    let head_a = Head {
        generation: gen_a,
        committed_at_ns: Some(at_a),
    };
    assert_eq!(decide(gen_b, at_b, Some(head_a)), Decision::Publish);
    // PRESERVE: one-sync stays on; a PUT takes its early place
    let ack = object_meta_gate(None, true).expect("one-sync");
    let t = ack.admit(bucket(1), b"k").expect("an early place");
    ack.finish(&t);
}

/// Option (A), S6.20 E5: the replay floor's settle barrier. DENY: a publication whose ticket was taken before the
/// floor's epoch (its record may sit in a segment the floor would list) holds the barrier, whatever its bucket, until it
/// finishes; a bound that runs out answers `false` (the pass lists nothing). PRESERVE: a ticket taken after the epoch
/// (its record is written after the segments the pass took) never holds it, and with nothing earlier pending it passes
/// at once.
#[cfg(feature = "data-path")]
#[test]
fn e5_the_floor_waits_for_every_publication_answered_before_its_epoch_only() {
    let ack = BenchAck::default();
    // PRESERVE: nothing pending
    assert!(ack.settled_before(ack.floor_epoch(), Duration::ZERO));
    let early = ack.admit(bucket(1), b"k").unwrap();
    let early_other = ack.admit(bucket(2), b"j").unwrap();
    let epoch = ack.floor_epoch();
    let later = ack.admit(bucket(1), b"k2").unwrap();
    // DENY: the earlier tickets hold it (both buckets)
    assert!(!ack.settled_before(epoch, Duration::from_millis(20)));
    ack.finish(&early);
    assert!(
        !ack.settled_before(epoch, Duration::from_millis(20)),
        "another bucket's earlier publication still holds it"
    );
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| {
            let ok = ack.settled_before(epoch, READ_BARRIER);
            done.store(true, Ordering::SeqCst);
            ok
        });
        std::thread::sleep(STILL);
        assert!(
            !done.load(Ordering::SeqCst),
            "the floor went ahead of a publication"
        );
        ack.finish(&early_other);
        assert!(waiter.join().unwrap(), "the floor went on once it settled");
    });
    // PRESERVE: the later ticket (still pending) never holds this epoch, only a later one
    assert!(ack.settled_before(epoch, Duration::ZERO));
    assert!(!ack.settled_before(ack.floor_epoch(), Duration::ZERO));
    ack.finish(&later);
    assert!(ack.settled_before(ack.floor_epoch(), Duration::ZERO));
}

/// q87 MP2b (XO, on #1793's F3): the local window's floor, CP-017's low-water mark. DENY: an answered write still
/// unpublished holds the mark at the floor its ticket took (the last TSO a pass saw before it was admitted), so a later
/// pass's TSO never passes its order stamp; a ticket admitted before any pass floors at 0 (nothing due). ALLOW: with no
/// unfinished ticket the mark is the pass's own TSO, and it rises once the ticket finishes.
#[test]
fn mp2b_the_window_floor_holds_below_an_unpublished_answer_and_rises_when_it_finishes() {
    let ack = BenchAck::default();
    let early = ack.admit(bucket(1), b"k").unwrap();
    assert_eq!(
        ack.window_floor(100),
        0,
        "admitted before any pass: nothing due"
    );
    ack.finish(&early);
    assert_eq!(
        ack.window_floor(150),
        150,
        "no unfinished ticket: the pass's TSO"
    );
    let t = ack.admit(bucket(1), b"k").unwrap();
    assert_eq!(ack.window_floor(200), 150, "held at the ticket's floor");
    assert_eq!(
        ack.window_floor(300),
        150,
        "still held while it is unpublished"
    );
    ack.finish(&t);
    assert_eq!(ack.window_floor(310), 310, "released once it finishes");
}

/// S6.23 (q81): the publication lag's quantiles are bucket upper bounds (never below the true value, at most 2x
/// above), capped at the largest lag; nothing counted answers none; an absurd lag lands in the last bucket.
#[test]
fn the_publication_lag_answers_bounded_quantiles() {
    use super::bench_ack::PublicationLag;
    let lag = PublicationLag::default();
    assert_eq!(lag.quantile_us(500), None);
    assert_eq!(lag.count(), 0);
    for _ in 0..99 {
        lag.record(Duration::from_micros(1_000));
    }
    lag.record(Duration::from_secs(1));
    assert_eq!(lag.count(), 100);
    // 1,000 µs is in [512, 1024): its upper bound 1,023
    assert_eq!(lag.quantile_us(500), Some(1_023));
    assert_eq!(lag.quantile_us(990), Some(1_023));
    // the slowest one: its bucket's bound capped at the max
    assert_eq!(lag.quantile_us(1000), Some(1_000_000));
    assert_eq!(lag.max_us(), 1_000_000);
    // never below the true value, at most 2x above
    for us in [0u64, 1, 2, 3, 1_000, 65_536, 999_999] {
        let one = PublicationLag::default();
        one.record(Duration::from_micros(us));
        let q = one.quantile_us(500).unwrap();
        assert!(q >= us && q <= us.max(1) * 2, "{us} µs answered {q}");
    }
    lag.record(Duration::MAX);
    assert_eq!(lag.count(), 101);
    assert_eq!(lag.max_us(), u64::MAX);
}

/// A versioning read a fallback test must never make.
fn no_read(why: &str) -> Result<Vec<(Vec<u8>, i32)>, nv_stx_errors::NvStxError> {
    panic!("{why}")
}

/// The namespace a versioning read is asked for in the fallback tests.
fn ns(b: u8) -> nv_stx_types::NamespaceScope {
    nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([b; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([b.wrapping_add(1); 16]).unwrap(),
    }
}

/// S1.23 P3b-2 S6, DENY (the shared versioning rule, `OneSyncFallback::read_versioning`, which the bed's and the product
/// start's fallbacks both run): one-sync on and a bucket versioning that cannot be read, because the metadata store
/// refuses the read, the read does not answer within its bound, or a bucket record's ID does not parse, sends every PUT
/// of the process to two-sync (no early place for any bucket), never a refused start. PRESERVE on the same inputs: a
/// readable, all-unversioned answer keeps one-sync for every bucket; a versioned bucket takes two-sync alone; one-sync
/// off reads nothing.
#[test]
fn one_sync_falls_back_when_versioning_is_unreadable() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let bound = Duration::from_millis(50);
    let unversioned = Versioning::Unversioned as i32;
    let run = |answer: u8| {
        let mut f = OneSyncFallback::default();
        rt.block_on(
            f.read_versioning(true, &[ns(1), ns(2)], bound, |n| async move {
                match (answer, n == ns(2)) {
                    // the store refuses the second namespace's read
                    (0, true) => Err(nv_stx_errors::NvStxError::builder(
                        nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE,
                    )
                    .build()),
                    // the second namespace's read never answers
                    (1, true) => std::future::pending().await,
                    // a versioned bucket record whose ID is not 16 bytes (an unversioned one is never named)
                    (2, true) => Ok(vec![(vec![2u8; 3], Versioning::Enabled as i32)]),
                    // PRESERVE: an Enabled and a Suspended bucket in the second namespace
                    (3, true) => Ok(vec![
                        (vec![2u8; 16], Versioning::Enabled as i32),
                        (vec![4u8; 16], Versioning::Suspended as i32),
                    ]),
                    _ => Ok(vec![(vec![n.tenant.as_bytes()[0]; 16], unversioned)]),
                }
            }),
        );
        let ack = object_meta_gate(None, true).expect("on");
        f.apply(&ack);
        (f, ack)
    };
    for (answer, why) in [
        (0u8, "could not be read (MD_AUTHORITY_UNAVAILABLE)"),
        (1, "was not read within"),
        (2, "did not parse"),
    ] {
        let (f, ack) = run(answer);
        let got = f
            .process
            .as_deref()
            .unwrap_or_else(|| panic!("{answer}: two-sync for the process"));
        assert!(got.contains(why), "{answer}: {got}");
        for b in [1, 2, 3] {
            assert!(
                ack.admit(bucket(b), b"k").is_none(),
                "{answer}: bucket {b} took an early place"
            );
        }
    }
    // PRESERVE: every namespace read, every bucket unversioned: one-sync for all
    let (f, ack) = run(9);
    assert_eq!((f.process.as_deref(), f.buckets.len()), (None, 0));
    assert!(ack.admit(bucket(1), b"k").is_some() && ack.admit(bucket(2), b"k").is_some());
    // PRESERVE: a readable Suspended bucket takes two-sync alone (S6.24: an Enabled one keeps one-sync for its PUTs on a
    // single holder, in every build)
    let (f, ack) = run(3);
    assert_eq!(
        (f.process.as_deref(), f.buckets.clone(), f.puts_only.clone()),
        (None, vec![bucket(4)], vec![bucket(2)])
    );
    assert!(
        ack.admit(bucket(4), b"k").is_none(),
        "Suspended took an early place"
    );
    assert!(ack.admit(bucket(2), b"k").is_some() && ack.admit(bucket(1), b"k").is_some());
    // PRESERVE: one-sync off reads nothing and falls back to nothing
    let mut off = OneSyncFallback::default();
    rt.block_on(off.read_versioning(false, &[ns(1)], bound, |_| async {
        no_read("read with one-sync off")
    }));
    assert!(off.process.is_none() && off.buckets.is_empty());
}

/// S1.23 P3b-2 S6, DENY: a product start with no signed catalog (no `holders[]`, so no exec server either) sends every
/// PUT to two-sync with one-sync on, and reads nothing; with one-sync off nothing falls back. The multi-holder catalog
/// (q150 P3-2: no process fallback over a real signed catalog; the membership record decides) is
/// `catalog_source::tests::q150_p3_2_a_multi_holder_catalog_is_no_process_fallback_and_no_catalog_still_is`. PRESERVE
/// (the bed's rule, `meta_host::build`): the holders rule through `OneSyncFallback::of_holders`: a start that keeps no
/// NodeWindow rows (a product's) falls back with more than one holder; q90 Q3: a bed's start, which keeps them, stays
/// one-sync under the cross-node window; one holder, or one-sync off, never falls back.
#[test]
fn one_sync_falls_back_without_a_catalog_and_on_more_than_one_holder() {
    use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let f = rt.block_on(catalog_fallback(
        true,
        &ProductStandIns::None,
        Duration::from_millis(50),
        |_| async { no_read("read without a catalog") },
    ));
    assert!(f.process.as_deref().is_some_and(|w| w.contains("catalog")));
    let f = rt.block_on(catalog_fallback(
        false,
        &ProductStandIns::None,
        Duration::from_millis(50),
        |_| async { no_read("read with one-sync off") },
    ));
    assert!(f.process.is_none());
    let two = OneSyncFallback::of_holders(true, 2, "the signed catalog", false);
    assert!(
        two.process
            .as_deref()
            .is_some_and(|w| w.contains("2 storage nodes") && w.contains("NodeWindow"))
    );
    // q90 Q3: the bed keeps its window, so more than one holder is no fallback there
    assert!(
        OneSyncFallback::of_holders(true, 2, "the bed source", true)
            .process
            .is_none()
    );
    for window in [false, true] {
        assert!(
            OneSyncFallback::of_holders(true, 1, "the signed catalog", window)
                .process
                .is_none()
        );
        assert!(
            OneSyncFallback::of_holders(false, 2, "the signed catalog", window)
                .process
                .is_none()
        );
    }
}

/// A request deadline `d` from now.
fn deadline_in(d: Duration) -> nv_stx_errors::Deadline {
    nv_stx_errors::Deadline::after(Instant::now(), d)
}

/// E3b-2 HIGH fix, test 2 (starvation; SEAM-05 INV-IO-45). DENY: once a key writer has fenced a key, a stream of one-sync
/// PUTs of that key takes no early place (`admit` answers `None` for every one of them), so the writer's wait, for the
/// one answered PUT the key held before the fence, never grows: it completes as soon as that PUT settles, well within
/// READ_BARRIER. PRESERVE: another key of the bucket keeps taking early places throughout, and the key's own do again
/// once the fence is dropped (the writer's commit ended).
#[test]
fn e3b2_a_key_writer_closes_its_keys_early_places_and_is_never_starved() {
    use super::bench_ack::fence_key_writer;
    let ack = Arc::new(BenchAck::default());
    let answered = ack
        .admit(bucket(1), b"k")
        .expect("an answered PUT, unpublished");
    let writer_done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let t0 = Instant::now();
            let fence = fence_key_writer(
                Some(&ack),
                bucket(1),
                b"k",
                deadline_in(Duration::from_secs(60)),
            );
            writer_done.store(true, Ordering::SeqCst);
            (fence, t0.elapsed())
        });
        // the mark is set once the writer runs: from then on no place for the key (a place taken before it is the
        // writer's to wait for, released here at once)
        let set_by = Instant::now() + READ_BARRIER;
        while let Some(t) = ack.admit(bucket(1), b"k") {
            ack.finish(&t);
            assert!(
                Instant::now() < set_by,
                "harness: the writer never marked the key"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // DENY: a stream of one-sync PUTs of the key, none placed; PRESERVE: another key's are
        let storm_until = Instant::now() + STILL;
        let (mut tried, mut other) = (0u32, 0u32);
        while Instant::now() < storm_until {
            assert!(
                ack.admit(bucket(1), b"k").is_none(),
                "a one-sync PUT of a fenced key took an early place"
            );
            let o = ack
                .admit(bucket(1), b"other")
                .expect("another key keeps its early places");
            ack.finish(&o);
            tried += 1;
            other += 1;
        }
        assert!(
            tried > 10 && other == tried,
            "harness: a stream ran ({tried})"
        );
        assert!(
            !writer_done.load(Ordering::SeqCst),
            "the writer went ahead of the key's answered PUT"
        );
        // the answered PUT settles: the writer completes at once, never starved by the stream
        let settled_at = Instant::now();
        ack.finish(&answered);
        let (fence, waited) = writer.join().unwrap();
        let fence = fence.expect("granted").expect("a fence");
        assert!(
            settled_at.elapsed() < READ_BARRIER && waited < READ_BARRIER,
            "the writer completed within READ_BARRIER ({waited:?})"
        );
        // while the fence lives (the writer's commit), still no early place for the key
        assert!(ack.admit(bucket(1), b"k").is_none());
        drop(fence);
    });
    // PRESERVE: the writer's commit ended; the key takes early places again
    let again = ack.admit(bucket(1), b"k").expect("open again");
    ack.finish(&again);
    assert_eq!(ack.pending(bucket(1)), 0);
}

/// E3b-2 HIGH fix, test 3 (timeout; owner condition 1). DENY: behind an answered PUT whose publication never settles,
/// the key writer is refused with the retryable 503 code the read barrier uses (`MD_AUTHORITY_UNAVAILABLE`, retry
/// backoff, effect none: nothing written), after `min(READ_BARRIER, its request deadline)`: its own short deadline
/// when that is shorter, READ_BARRIER when the deadline is longer. Its mark is cleared on that refusal (the Drop
/// guard), and also when a granted writer panics. PRESERVE: with nothing pending, even an expired deadline is granted at
/// once.
#[test]
fn e3b2_a_writer_behind_a_place_that_never_settles_is_refused_retryable_and_its_mark_cleared() {
    use super::bench_ack::fence_key_writer;
    use nv_stx_errors::{Effect, RetryClass};
    let ack = Arc::new(BenchAck::default());
    let stuck = ack
        .admit(bucket(1), b"k")
        .expect("an answered PUT that never settles");
    // the writer's own deadline is the bound when it is shorter than READ_BARRIER
    let t0 = Instant::now();
    let e = fence_key_writer(
        Some(&ack),
        bucket(1),
        b"k",
        deadline_in(Duration::from_millis(150)),
    )
    .unwrap_err();
    let waited = t0.elapsed();
    assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(e.retry(), RetryClass::Backoff, "retryable");
    assert_eq!(e.effect(), Effect::None, "nothing written");
    assert!(
        waited >= Duration::from_millis(140) && waited < READ_BARRIER,
        "bounded by its deadline ({waited:?})"
    );
    // the mark was cleared by the refusal: a PUT of the key takes an early place again
    let placed = ack.admit(bucket(1), b"k").expect("the mark cleared");
    ack.finish(&placed);
    // READ_BARRIER is the bound when the deadline is longer
    let t0 = Instant::now();
    let e = fence_key_writer(
        Some(&ack),
        bucket(1),
        b"k",
        deadline_in(Duration::from_secs(60)),
    )
    .unwrap_err();
    let waited = t0.elapsed();
    assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert!(
        waited >= READ_BARRIER && waited < READ_BARRIER + Duration::from_secs(2),
        "bounded by READ_BARRIER ({waited:?})"
    );
    let placed = ack.admit(bucket(1), b"k").expect("the mark cleared");
    ack.finish(&placed);
    ack.finish(&stuck);
    // a granted writer that panics before its commit ends clears its mark too
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _fence = fence_key_writer(
            Some(&ack),
            bucket(1),
            b"k",
            deadline_in(Duration::from_secs(1)),
        )
        .unwrap()
        .expect("granted");
        assert!(ack.admit(bucket(1), b"k").is_none(), "harness: marked");
        panic!("a writer's commit panicked");
    }));
    assert!(panicked.is_err());
    let placed = ack
        .admit(bucket(1), b"k")
        .expect("the mark cleared by the unwind");
    ack.finish(&placed);
    // PRESERVE: nothing pending, an expired deadline is still granted at once; no BenchAck, no fence
    assert!(
        fence_key_writer(Some(&ack), bucket(1), b"k", deadline_in(Duration::ZERO))
            .unwrap()
            .is_some()
    );
    assert!(
        fence_key_writer(None, bucket(1), b"k", deadline_in(Duration::ZERO))
            .unwrap()
            .is_none()
    );
}

/// S6.23 (the SEAM-03 owner's condition 1 on the own-row exclusion of the md.cleared_at gate; SEAM-05 INV-IO-45): node
/// X's DELETE of a key whose one-sync ack is unsettled never commits before that ack settles. DENY: with an answered
/// PUT of `k` unsettled, the DELETE's key writer fence (the first step of both exec DELETE arms, the key DELETE and the
/// blind DELETE) waits and is refused retryable, nothing written; PRESERVE: the fence is granted once the ack settled.
/// Pin: in `serve.rs` both arms take `fence_key_writer` before their commit (`delete_commit_ordered`) and their order
/// stamp (`stamp_cleared`), so no DELETE of X writes before its own unsettled acks of the key.
#[test]
fn s623_a_delete_of_a_key_with_an_unsettled_ack_waits_for_it_and_is_refused() {
    use super::bench_ack::fence_key_writer;
    let ack = Arc::new(BenchAck::default());
    let unsettled = ack
        .admit(bucket(1), b"k")
        .expect("X's answered one-sync PUT of k, unsettled");
    let t0 = Instant::now();
    let e = fence_key_writer(
        Some(&ack),
        bucket(1),
        b"k",
        deadline_in(Duration::from_millis(120)),
    )
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None, "nothing written");
    assert!(t0.elapsed() >= Duration::from_millis(110), "it waited");
    ack.finish(&unsettled);
    assert!(
        fence_key_writer(
            Some(&ack),
            bucket(1),
            b"k",
            deadline_in(Duration::from_secs(1))
        )
        .unwrap()
        .is_some(),
        "granted once the ack settled"
    );
    // the pin: each DELETE arm fences the key before it writes
    let src = include_str!("serve.rs");
    for (arm, writes) in [
        ("fn delete(", "delete_commit_ordered("),
        ("fn withdraw_only(", "stamp_cleared(a, bucket, &key)"),
    ] {
        let body = &src[src.find(arm).unwrap_or_else(|| panic!("{arm} not found"))..];
        let fence = body.find("fence_key_writer(").expect("fenced");
        let write = body.find(writes).expect("writes");
        assert!(fence < write, "{arm} fences the key before {writes}");
    }
}

/// E3b-2 HIGH-2 fix, the order the fence gives (SEAM-05 INV-IO-45; SEAM-05 owner ruling (b): raw TSO stamps): a
/// one-sync PUT takes its place before its view and its commit time after it (`admit`, then `issue`). A key's
/// publications run in commit-time order, never place order; a key writer's time, issued through its fence after the
/// key's places settled, lands later than every one of them when its TSO is later (ALLOW), and an older or equal TSO is
/// refused, never lifted (DENY; bug-only: PD's TSO is strictly increasing and the fence's is read after the grant).
#[test]
fn e3b2_publication_order_is_commit_time_order_and_a_fenced_writer_is_later() {
    use super::bench_ack::{CommitAt, KeyWriterTimeRefused, fence_key_writer};
    use super::route_put::tso_ns;
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::ts_at_ms;
    let ack = Arc::new(BenchAck::default());
    let late_ts = ts_at_ms(1_762_646_400_000);
    let early_ts = ts_at_ms(1_762_646_399_000);
    let writer_ts = ts_at_ms(1_762_646_401_000);
    let after_ts = ts_at_ms(1_762_646_402_000);
    // two places of the key, first then second; the second issues first (its view returned first)
    let first = ack.admit(bucket(1), b"k").unwrap();
    let second = ack.admit(bucket(1), b"k").unwrap();
    let t2 = ack.issue(&second, early_ts);
    assert!(t2 >= tso_ns(early_ts));
    // the unissued first place is still the front: the issued second waits for it to issue (or be released)
    assert!(ack.is_turn(&first) && !ack.is_turn(&second));
    let t1 = ack.issue(&first, late_ts);
    assert!(t1 > t2, "issue order is commit-time order");
    // DENY: publication order follows the commit times, second (t2) before first (t1), never place order
    assert!(
        ack.is_turn(&second) && !ack.is_turn(&first),
        "the PUT with the later commit time would publish before the earlier one"
    );
    // the first's publication thread waits for the second's to finish
    let first_done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| {
            ack.wait_turn(&first);
            first_done.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(STILL);
        assert!(!first_done.load(Ordering::SeqCst));
        ack.finish(&second);
        waiter.join().unwrap();
    });
    assert!(first_done.load(Ordering::SeqCst));
    ack.finish(&first);
    let fence = fence_key_writer(
        Some(&ack),
        bucket(1),
        b"k",
        deadline_in(Duration::from_secs(1)),
    )
    .unwrap()
    .unwrap();
    // DENY: an older TSO than the key's last answered stamp is refused, never lifted
    assert_eq!(
        fence.issue(CommitAt::Tso(early_ts)),
        Err(KeyWriterTimeRefused {
            at: tso_ns(early_ts),
            answered: t1
        }),
        "an older TSO is refused"
    );
    // DENY: an equal one too (strictly later only)
    assert_eq!(
        fence.issue(CommitAt::Tso(late_ts)),
        Err(KeyWriterTimeRefused {
            at: t1,
            answered: t1
        }),
        "an equal TSO is refused"
    );
    // ALLOW: a later TSO lands later, as its raw stamp
    let tc = fence
        .issue(CommitAt::Tso(writer_ts))
        .expect("a later TSO is granted");
    assert_eq!(tc, tso_ns(writer_ts), "the writer's stamp is its raw TSO");
    assert!(
        tc > t1 && tc > t2,
        "the writer's time is later than every answered PUT's"
    );
    // DENY while it lives: no one-sync place for the key, so no time either
    assert!(ack.admit(bucket(1), b"k").is_none());
    drop(fence);
    let t = ack.admit(bucket(1), b"k").unwrap();
    let t3 = ack.issue(&t, after_ts);
    assert!(t3 > tc);
    ack.finish(&t);
}

/// SEAM-05 owner ruling (b), item 2 (SEAM-18 INV-TEL-02, SEAM-05 INV-IO-45): two one-sync PUTs of a key issued out of
/// stamp order publish in stamp order. The first place reads the earlier TSO but issues last; it still publishes first,
/// so the later-stamped PUT is never superseded by a lower-stamped later publication. PRESERVE: a PUT of another key is
/// not held behind them.
#[test]
fn ruling_b_one_sync_puts_issued_out_of_stamp_order_publish_in_stamp_order() {
    use super::route_put::tso_ns;
    use nv_stx_cp_019_tikv_metadata::gc_safepoint::ts_at_ms;
    let ack = Arc::new(BenchAck::default());
    let early_ts = ts_at_ms(1_762_646_500_000);
    let late_ts = ts_at_ms(1_762_646_501_000);
    let first = ack.admit(bucket(1), b"k").unwrap();
    let second = ack.admit(bucket(1), b"k").unwrap();
    let other = ack.admit(bucket(1), b"other").unwrap();
    // the second issues first, with the later TSO; the unissued first place stays ahead of it
    let t_late = ack.issue(&second, late_ts);
    assert_eq!(t_late, tso_ns(late_ts), "a raw stamp, never lifted");
    assert!(ack.is_turn(&first) && !ack.is_turn(&second));
    // the first issues last, with the earlier TSO: its raw stamp, lower than the second's
    let t_early = ack.issue(&first, early_ts);
    assert_eq!(t_early, tso_ns(early_ts), "a raw stamp, never lifted");
    assert!(t_early < t_late);
    // stamp order, not issue order: the first (earlier stamp) publishes first
    assert!(
        ack.is_turn(&first) && !ack.is_turn(&second),
        "a lower-stamped publication would run after the higher-stamped one"
    );
    // PRESERVE: another key's PUT is not ordered behind this key's
    assert!(ack.is_turn(&other));
    let second_done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let waiter = s.spawn(|| {
            ack.wait_turn(&second);
            second_done.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(STILL);
        assert!(
            !second_done.load(Ordering::SeqCst),
            "the later stamp waits for the earlier"
        );
        ack.finish(&first);
        waiter.join().unwrap();
    });
    assert!(second_done.load(Ordering::SeqCst));
    ack.finish(&second);
    ack.finish(&other);
}

/// E5b tail run (XO ruling 3, 12 November 2026), the product half: with no hold file set (every product build, which
/// has no setter and refuses the key, and a bed start without the key) a publication never waits.
#[test]
fn e5b_no_hold_file_never_holds_a_publication() {
    let ack = BenchAck::default();
    let t0 = Instant::now();
    assert!(!ack.hold());
    assert!(t0.elapsed() < Duration::from_secs(1));
}

/// E5b tail run, bed half: a set hold file holds a publication while it exists (DENY: no return while it is there)
/// and lets it go once it is removed; a set file that is absent holds nothing (PRESERVE).
#[cfg(feature = "bed-config-source")]
#[test]
fn e5b_a_hold_file_holds_a_publication_while_it_exists() {
    let dir = std::env::temp_dir().join(format!("nvstx-e5b-hold-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("publication-hold");
    let _ = std::fs::remove_file(&file);
    let ack = Arc::new(BenchAck::default());
    ack.set_publication_hold(Some(file.clone()));
    // PRESERVE: set but absent, nothing waits
    assert!(!ack.hold());
    std::fs::write(&file, b"").unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let h = {
        let (ack, done) = (Arc::clone(&ack), Arc::clone(&done));
        std::thread::spawn(move || {
            let held = ack.hold();
            done.store(true, Ordering::SeqCst);
            held
        })
    };
    std::thread::sleep(Duration::from_millis(300));
    // DENY: the file is there, the publication has not gone on
    assert!(!done.load(Ordering::SeqCst));
    std::fs::remove_file(&file).unwrap();
    assert!(h.join().unwrap(), "it waited, then went on");
    assert!(done.load(Ordering::SeqCst));
    let _ = std::fs::remove_dir(&dir);
}

/// S6.24 (slice 1's rule, flipped by slice 2's gate: ALLOW/DENY in every data-path build), the start's fallback and the
/// PUT's decision at `T`:
/// - ALLOW: on a single-holder start, an Enabled bucket keeps one-sync for its PUTs (its place is taken; its answer is
///   versioned by the provider at `T`), while its Completes take two-sync (`BenchAck::puts_only`: a one-sync Complete
///   names no version) (the two-holder DENY is `s624_med3_a_two_holder_bed_keeps_the_enabled_fallback`);
/// - DENY: a Suspended bucket is two-sync; a bucket whose versioning change has not committed (the drain's hold
///   dropped: a refusal or an unknown outcome) stays two-sync (the run-time lift is
///   `s624_slice2_only_a_lone_known_commit_to_enabled_on_a_single_holder_lifts_two_sync`);
/// - PRESERVE: an Unversioned bucket keeps one-sync and its answer names no version.
#[test]
fn s624_an_enabled_bucket_keeps_one_sync_at_a_single_holder_start() {
    use super::bench_ack::enabled_one_sync;
    use super::put::early_disposition;
    use nv_stx_metadata::records::policy_state::Versioning;
    use nv_stx_object_io::pipeline::versioning::{PublicVersion, UNVERSIONED_PUBLISH};
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (un, en, su) = (
        Versioning::Unversioned as i32,
        Versioning::Enabled as i32,
        Versioning::Suspended as i32,
    );
    let mut f = OneSyncFallback::default();
    rt.block_on(
        f.read_versioning(true, &[ns(1)], Duration::from_secs(1), |_| async move {
            Ok(vec![
                (vec![1u8; 16], un),
                (vec![2u8; 16], en),
                (vec![3u8; 16], su),
            ])
        }),
    );
    let ack = object_meta_gate(None, true).expect("on");
    f.apply(&ack);
    assert!(
        f.process.is_none(),
        "never a refused start or a process fallback"
    );
    assert_eq!(
        (f.buckets.clone(), f.puts_only.clone()),
        (vec![bucket(3)], vec![bucket(2)])
    );
    let place = |b: u8| {
        ack.admit(bucket(b), b"k").map(|t| {
            ack.finish(&t);
        })
    };
    // PRESERVE: Unversioned keeps one-sync
    assert!(place(1).is_some());
    // DENY: Suspended takes two-sync
    assert!(place(3).is_none());
    // ALLOW: Enabled is one-sync in every build; its Completes are two-sync
    assert!(place(2).is_some(), "Enabled took two-sync");
    assert!(ack.puts_only(bucket(2)));
    assert!(!ack.puts_only(bucket(1)) && !ack.puts_only(bucket(3)));
    // the decision at T, on the state the permit view read
    assert!(enabled_one_sync(en));
    assert!(!enabled_one_sync(su) && !enabled_one_sync(un));
    assert_eq!(early_disposition(un), Some(UNVERSIONED_PUBLISH));
    assert!(early_disposition(su).is_none(), "Suspended: two-sync");
    let d = early_disposition(en).expect("an Enabled bucket's PUT refused one-sync");
    assert_eq!(d.version, PublicVersion::Versioned, "its own version ID");
    // DENY: a change to Enabled at run time drains the bucket; with no known commit it stays two-sync
    let soon = || nv_stx_errors::Deadline::after(Instant::now(), Duration::from_millis(200));
    drop(
        rt.block_on(versioning_drain(Some(&ack), true, bucket(1), soon()))
            .unwrap(),
    );
    assert!(
        place(1).is_none(),
        "two-sync after an uncommitted versioning change"
    );
}

/// S6.24 slice 2 (XO V2 and the SEAM-05 owner's V2 rulings, 19 November 2026), the run-time lift
/// (`VersioningChange::lift`), ALLOW/DENY:
/// - ALLOW: on a single-holder start, a change to Enabled whose commit outcome is known lifts its bucket's two-sync when
///   this build answers Enabled one-sync (every data-path build); the lifted bucket's Completes take
///   two-sync (`puts_only`);
/// - DENY: a change to Suspended (its commit never lifts); a change whose hold is dropped with no lift (an error
///   outcome, an unknown outcome), after which a fresh change of the same bucket still lifts (the hold was released);
/// - DENY: the cancellation (V2 (1)): a handler future dropped between its commit and its lift leaves the bucket
///   two-sync, and its hold is released;
/// - DENY: any overlapping change of the bucket: one still in flight at the lift, one begun after this change (ended
///   first), and one begun BEFORE this change and ended before its lift (its Suspended may have committed last);
/// - DENY: a two-holder start, a process fallback, and a process whose start applied no fallback;
/// - DENY (V2 (2), V3 (a)): the membership's demotion (`demote_hook`, the SKEW pass) puts every lifted bucket, and
///   every Enabled bucket the start kept one-sync, back on two-sync and no later change lifts; a writer lease that
///   turned one-sync off refuses the lift.
#[test]
fn s624_slice2_only_a_lone_known_commit_to_enabled_on_a_single_holder_lifts_two_sync() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let soon = || nv_stx_errors::Deadline::after(Instant::now(), Duration::from_millis(200));
    let drain = |ack: &Arc<BenchAck>, b: u8| {
        rt.block_on(versioning_drain(Some(ack), true, bucket(b), soon()))
            .unwrap()
            .expect("a change to hold")
    };
    let place = |ack: &Arc<BenchAck>, b: u8| {
        ack.admit(bucket(b), b"k").map(|t| {
            ack.finish(&t);
        })
    };
    let single = |f: OneSyncFallback| {
        let ack = object_meta_gate(None, true).expect("on");
        f.apply(&ack);
        ack
    };
    // a single-holder start whose read kept Enabled bucket 9 one-sync
    let ack = single(OneSyncFallback {
        puts_only: vec![bucket(9)],
        ..OneSyncFallback::default()
    });
    assert!(place(&ack, 9).is_some(), "harness: 9 one-sync at the start");
    // ALLOW: a lone, known commit to Enabled
    let change = drain(&ack, 1);
    assert!(
        place(&ack, 1).is_none(),
        "two-sync while the change is in flight"
    );
    assert!(
        change.lift(Versioning::Enabled),
        "a lone known commit to Enabled"
    );
    assert!(place(&ack, 1).is_some(), "not lifted");
    assert!(ack.puts_only(bucket(1)), "its Completes stay two-sync");
    // DENY: Suspended
    assert!(!drain(&ack, 2).lift(Versioning::Suspended));
    assert!(place(&ack, 2).is_none() && !ack.puts_only(bucket(2)));
    // DENY: an error outcome (CP-019 refused the commit: the handler returns without the lift)
    drop(drain(&ack, 3));
    assert!(place(&ack, 3).is_none(), "an error outcome lifted two-sync");
    // DENY: an unknown outcome (MD_AMBIGUOUS_COMMIT: the same, no lift); a later lone change still lifts
    drop(drain(&ack, 3));
    assert!(
        place(&ack, 3).is_none(),
        "an unknown outcome lifted two-sync"
    );
    assert!(drain(&ack, 3).lift(Versioning::Enabled));
    assert!(place(&ack, 3).is_some());
    // DENY: the cancellation, a handler future dropped after its commit and before its lift
    rt.block_on(async {
        let a = Arc::clone(&ack);
        let h = tokio::spawn(async move {
            let change = versioning_drain(Some(&a), true, bucket(7), soon()).await;
            // the commit returned; the future is cancelled here, before the lift
            std::future::pending::<()>().await;
            drop(change);
        });
        while !ack.two_sync_listed(bucket(7)) {
            tokio::task::yield_now().await;
        }
        h.abort();
        assert!(h.await.unwrap_err().is_cancelled());
    });
    assert!(
        place(&ack, 7).is_none(),
        "a cancelled change lifted two-sync"
    );
    assert!(
        drain(&ack, 7).lift(Versioning::Enabled),
        "the cancelled change's hold was released"
    );
    // DENY: another change still in flight at the lift (neither lifts)
    let (a, b) = (drain(&ack, 4), drain(&ack, 4));
    assert!(
        !a.lift(Versioning::Enabled),
        "lifted over an in-flight change"
    );
    assert!(
        !b.lift(Versioning::Enabled),
        "lifted over an overlapped change"
    );
    assert!(place(&ack, 4).is_none());
    // DENY: a change begun after this one, ended before its lift
    let a = drain(&ack, 5);
    drop(drain(&ack, 5));
    assert!(!a.lift(Versioning::Enabled), "lifted over a later change");
    assert!(place(&ack, 5).is_none());
    // DENY: a change begun before this one (its Enabled -> Suspended may commit last), ended before its lift
    let b = drain(&ack, 6);
    let a = drain(&ack, 6);
    drop(b);
    assert!(
        !a.lift(Versioning::Enabled),
        "lifted over an earlier, overlapping change"
    );
    assert!(place(&ack, 6).is_none());
    // DENY: a two-holder start; a process fallback; a start that applied no fallback
    let two = single(OneSyncFallback::of_holders(true, 2, "the bed source", true));
    assert!(
        !drain(&two, 1).lift(Versioning::Enabled),
        "two holders lifted"
    );
    assert!(place(&two, 1).is_none() && !two.puts_only(bucket(1)));
    let process = single(OneSyncFallback {
        process: Some("test".to_owned()),
        ..OneSyncFallback::default()
    });
    assert!(!drain(&process, 1).lift(Versioning::Enabled));
    let unapplied = object_meta_gate(None, true).expect("on");
    assert!(
        !drain(&unapplied, 1).lift(Versioning::Enabled),
        "no start fallback lifted"
    );
    assert!(place(&unapplied, 1).is_none());
    // DENY: the membership's demotion re-demotes every lifted bucket (1, 3 and 7 above) and the start's Enabled one
    // (9), and ends the lifts
    super::bench_ack::demote_hook(&ack)("test: another member joined");
    for b in [1, 3, 7, 9] {
        assert!(
            ack.two_sync_listed(bucket(b)),
            "{b}: still lifted after a demotion"
        );
        assert!(place(&ack, b).is_none());
    }
    assert!(
        !drain(&ack, 8).lift(Versioning::Enabled),
        "a lift after a demotion"
    );
    // DENY: a writer lease that turned one-sync off (the SKEW pass's sticky demotion) refuses the lift
    let leased = single(OneSyncFallback::default());
    let lease = Arc::new(super::writer_lease::WriterLease::new(
        true,
        nv_stx_types::id::NodeId::from_bytes([0x4C; 16]).unwrap(),
        [7; 16],
        20_000,
        5_000,
    ));
    lease.note_one_sync_off("test: another member that may hold an ack");
    leased.set_lease(lease);
    assert!(
        !drain(&leased, 1).lift(Versioning::Enabled),
        "lifted under a demoted lease"
    );
    assert!(leased.two_sync_listed(bucket(1)));
}

/// S6.24 V3 (c): the STATUS part that shows a replay floor held by a kept versioned PUT. DENY: nothing kept, no part
/// (what the fault kit asserts). ALLOW: a live or a replay-kept version names both counts and the held floor, and
/// never a key.
#[test]
fn s624_v3_the_status_line_shows_a_floor_held_by_a_kept_version() {
    use super::bench_ack::kept_floor_part;
    assert_eq!(kept_floor_part(0, 0), "");
    assert_eq!(
        kept_floor_part(1, 0),
        "; answered_versioned_kept=1 replay_kept_versioned=0 replay_floor=held"
    );
    assert_eq!(
        kept_floor_part(0, 2),
        "; answered_versioned_kept=0 replay_kept_versioned=2 replay_floor=held"
    );
}

/// S6.24 slice 1, review MED-3 (XO, 17 November 2026: single node only): on a bed whose `holders[]` names two storage
/// nodes (q90's window keeps one-sync on), an Enabled bucket keeps the two-sync fallback in every build, because the
/// other node may commit Enabled -> Suspended while this one holds an answered version ID.
/// - DENY, both builds: two holders, Enabled is two-sync and nothing is puts-only;
/// - ALLOW (PRESERVE): the same bed keeps one-sync for an Unversioned bucket, with no process fallback.
#[test]
fn s624_med3_a_two_holder_bed_keeps_the_enabled_fallback() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut f = OneSyncFallback::of_holders(true, 2, "the bed source", true);
    assert!(f.process.is_none() && f.multi_holder);
    rt.block_on(
        f.read_versioning(true, &[ns(1)], Duration::from_secs(1), |_| async move {
            Ok(vec![
                (vec![1u8; 16], Versioning::Unversioned as i32),
                (vec![2u8; 16], Versioning::Enabled as i32),
            ])
        }),
    );
    assert!(f.process.is_none(), "never a process fallback");
    assert_eq!(f.buckets, vec![bucket(2)]);
    assert!(f.puts_only.is_empty(), "no puts-only bucket on two holders");
    let ack = object_meta_gate(None, true).expect("on");
    f.apply(&ack);
    let place = |b: u8| {
        ack.admit(bucket(b), b"k").map(|t| {
            ack.finish(&t);
        })
    };
    assert!(place(2).is_none(), "Enabled on two holders: two-sync");
    assert!(!ack.puts_only(bucket(2)));
    assert!(place(1).is_some(), "Unversioned keeps one-sync");
}

/// S4.32 S9 (DESIGN §3.8, §7 Q11; nv-stx7's rulings (1)-(2)): the ack-mode rule over every input. `two-sync` (the
/// default, and a fresh process's value) changes nothing. `one-sync-holders` sends an EC write to two-sync whatever
/// else holds; a write that is not over bound copies (a single node, or case U) is unchanged, so it keeps q90
/// one-sync; a write over bound copies takes two-sync while the S6.26 cross-server gate is closed (it is). Only the
/// gate-closed fallback is counted, one per write. The ERROR is logged at the change to `one-sync-holders`, once per
/// change, never per write, and never at a change to `two-sync`.
#[test]
fn s432_s9_the_ack_mode_rule() {
    use super::bench_ack::{AckModeEffect, ack_mode_effect, cross_server_one_sync_open};
    use nv_stx_metadata::catalog::AckMode;
    assert!(
        !cross_server_one_sync_open(),
        "S6.26's cross-server gate stays closed in S9's pure part"
    );
    assert_eq!(
        BenchAck::default().ack_mode(),
        AckMode::TwoSync,
        "a process starts at the default"
    );
    for ec in [false, true] {
        for bound in [false, true] {
            for below in [false, true] {
                for open in [false, true] {
                    let want = |mode| match mode {
                        // S4.32 S5 (nv-stx5 MED-2): the q90 single-copy one-sync ends for bound copies
                        AckMode::TwoSync if bound && !ec => AckModeEffect::BoundTwoSync,
                        AckMode::TwoSync => AckModeEffect::Unchanged,
                        AckMode::OneSyncHolders if ec => AckModeEffect::EcTwoSync,
                        // S4.32 S5 (ruling (1)): below policy is decided before the gate
                        AckMode::OneSyncHolders if bound && below => AckModeEffect::BelowPolicy,
                        AckMode::OneSyncHolders if bound && !open => AckModeEffect::GateClosed,
                        AckMode::OneSyncHolders => AckModeEffect::Unchanged,
                    };
                    for mode in [AckMode::TwoSync, AckMode::OneSyncHolders] {
                        // S6.23 slice G: three holders, unversioned (C3 into an unversioned bucket) keeps S5's rows
                        assert_eq!(
                            ack_mode_effect(mode, ec, bound, below, 3, false, open),
                            want(mode),
                            "{mode:?} ec {ec} bound {bound} below {below} open {open}"
                        );
                    }
                }
            }
        }
    }
    // the rows the rulings name, spelled out
    assert_eq!(
        ack_mode_effect(
            AckMode::OneSyncHolders,
            false,
            false,
            false,
            1,
            false,
            false
        ),
        AckModeEffect::Unchanged,
        "case U under one-sync-holders keeps q90 one-sync"
    );
    assert_eq!(
        ack_mode_effect(AckMode::TwoSync, false, false, true, 1, false, false),
        AckModeEffect::Unchanged,
        "case U under two-sync keeps q90 one-sync"
    );
    assert_eq!(
        ack_mode_effect(AckMode::OneSyncHolders, false, true, false, 3, false, false),
        AckModeEffect::GateClosed
    );
    assert_eq!(
        ack_mode_effect(AckMode::TwoSync, false, true, false, 3, false, false),
        AckModeEffect::BoundTwoSync,
        "S5: bound copies under the default take two-sync, not q90's one-sync"
    );
    assert_eq!(
        ack_mode_effect(AckMode::OneSyncHolders, false, true, true, 2, false, true),
        AckModeEffect::BelowPolicy,
        "S5: D2 under one-sync-holders is two-sync even with the gate open"
    );
    assert_eq!(
        ack_mode_effect(AckMode::OneSyncHolders, true, true, true, 3, false, true),
        AckModeEffect::EcTwoSync
    );
    let ack = BenchAck::default();
    let (_, log) = logged_all(|| {
        assert!(!ack.ack_mode_two_sync(false, false) && !ack.ack_mode_two_sync(true, false));
        ack.set_ack_mode(AckMode::OneSyncHolders);
        ack.set_ack_mode(AckMode::OneSyncHolders);
        assert!(
            !ack.ack_mode_two_sync(false, false),
            "not bound: q90 one-sync unchanged"
        );
        assert!(ack.ack_mode_two_sync(true, false), "EC: two-sync");
        assert_eq!(
            ack.ack_mode_two_sync_count(),
            0,
            "neither is the gate-closed fallback"
        );
        ack.set_bound_copies(true);
        assert!(ack.ack_mode_two_sync(false, false) && ack.ack_mode_two_sync(false, false));
        assert_eq!(ack.ack_mode_two_sync_count(), 2, "one per write");
        // S4.32 S5 (ruling (1)): a bound write below policy (D2) is two-sync, counted apart from the gate fallback
        assert!(
            ack.ack_mode_two_sync_at(false, true, true, 2, false),
            "D2: two-sync"
        );
        assert_eq!(
            (
                ack.ack_mode_two_sync_count(),
                ack.below_policy_two_sync_count()
            ),
            (2, 1),
            "below policy is counted apart from the gate-closed fallback"
        );
        ack.set_ack_mode(AckMode::TwoSync);
        assert!(
            ack.ack_mode_two_sync(false, false),
            "S5: bound copies under the default two-sync take two-sync (q90 one-sync ends for bound clusters)"
        );
        assert!(
            !ack.ack_mode_two_sync_at(false, false, false, 1, false),
            "a live change applies to the next write: an unbound write keeps q90 one-sync"
        );
        assert_eq!(
            ack.ack_mode_two_sync_count(),
            2,
            "the default counts nothing"
        );
    });
    assert_eq!(
        log.matches("ERROR").count(),
        1,
        "one ERROR for one change: {log}"
    );
    assert!(
        log.contains("protection.ack_mode") && log.contains("two-sync is used"),
        "{log}"
    );
    let (_, log) = logged_all(|| ack.set_ack_mode(AckMode::OneSyncHolders));
    assert_eq!(
        log.matches("ERROR").count(),
        1,
        "a new change logs again: {log}"
    );
}

/// S6.23 slice G (G1, H5; nv-stx7's order of 22 Nov): the decision over a bound write under `one-sync-holders`, in
/// order EC, not bound, below policy, gate closed, fewer than two holders, versioned; only a write past all of them
/// keeps its own one-sync decision. DENY: holders 1 (synthetic), D2 (below policy), holders 3 + versioned, EC, gate
/// closed with holders 3. ALLOW: gate open + holders 3 + unversioned + at policy; gate open + synthetic holders 2 +
/// below_policy false. Each two-sync case asserts its own reason counter and no other.
#[test]
fn s623_g_the_cross_server_one_sync_decision() {
    use super::bench_ack::{AckModeEffect, ack_mode_effect};
    use nv_stx_metadata::catalog::AckMode::OneSyncHolders as Osh;
    // the pure rule (ec, bound, below, holders, versioned, gate open)
    for (ec, below, holders, versioned, open, want, what) in [
        (
            false,
            false,
            1,
            false,
            true,
            AckModeEffect::TooFewHolders,
            "holders 1",
        ),
        (
            false,
            false,
            0,
            false,
            true,
            AckModeEffect::TooFewHolders,
            "holders unresolved",
        ),
        (
            false,
            true,
            2,
            false,
            true,
            AckModeEffect::BelowPolicy,
            "D2: below policy",
        ),
        (
            false,
            false,
            3,
            true,
            true,
            AckModeEffect::Versioned,
            "holders 3 + versioned",
        ),
        (true, false, 3, false, true, AckModeEffect::EcTwoSync, "EC"),
        (
            false,
            false,
            3,
            false,
            false,
            AckModeEffect::GateClosed,
            "gate closed, holders 3",
        ),
        (
            false,
            true,
            3,
            true,
            false,
            AckModeEffect::BelowPolicy,
            "below policy before the gate",
        ),
        (
            false,
            false,
            1,
            true,
            false,
            AckModeEffect::GateClosed,
            "the gate before holders",
        ),
        (
            false,
            false,
            1,
            true,
            true,
            AckModeEffect::TooFewHolders,
            "holders before versioned",
        ),
        (
            false,
            false,
            3,
            false,
            true,
            AckModeEffect::Unchanged,
            "ALLOW: C3, unversioned",
        ),
        (
            false,
            false,
            2,
            false,
            true,
            AckModeEffect::Unchanged,
            "ALLOW: holders 2 at policy",
        ),
    ] {
        assert_eq!(
            ack_mode_effect(Osh, ec, true, below, holders, versioned, open),
            want,
            "{what}"
        );
    }
    // not bound (single node, case U) keeps q90 one-sync whatever the holders and versioning say
    assert_eq!(
        ack_mode_effect(Osh, false, false, false, 1, true, true),
        AckModeEffect::Unchanged
    );
    // the counted read: each two-sync reason counts on its own counter, one per write
    let counts = |a: &BenchAck| {
        (
            a.ack_mode_two_sync_count(),
            a.below_policy_two_sync_count(),
            a.too_few_holders_two_sync_count(),
            a.versioned_holders_two_sync_count(),
        )
    };
    let ack = BenchAck::default();
    ack.set_ack_mode(Osh);
    assert!(
        !ack.cross_server_gate_open(),
        "a fresh process: closed (production closed, nothing bed-opened)"
    );
    assert_eq!(ack.cross_server_gate_source(), "production-closed");
    assert!(
        ack.ack_mode_two_sync_at(false, true, false, 3, false),
        "gate closed, C3: two-sync"
    );
    assert_eq!(counts(&ack), (1, 0, 0, 0), "gate closed: ack_mode_two_sync");
    assert!(
        ack.ack_mode_two_sync_at(false, true, true, 2, false),
        "D2: two-sync"
    );
    assert_eq!(counts(&ack), (1, 1, 0, 0), "D2: below_policy");
    assert!(
        ack.ack_mode_two_sync_at(true, false, false, 3, false),
        "EC: two-sync"
    );
    assert_eq!(counts(&ack), (1, 1, 0, 0), "EC: not a counted fallback");
    // with the gate open (the bed opener, below), the holders and versioning reasons
    #[cfg(feature = "bed-config-source")]
    {
        let ack = BenchAck::default();
        ack.set_ack_mode(Osh);
        ack.open_cross_server_gate_on_bed();
        assert!(ack.cross_server_gate_open());
        assert_eq!(ack.cross_server_gate_source(), "bed-opened");
        assert!(
            ack.ack_mode_two_sync_at(false, true, false, 1, false),
            "holders 1: two-sync"
        );
        assert_eq!(counts(&ack), (0, 0, 1, 0), "holders 1: too_few_holders");
        ack.set_bound_copies(true);
        assert!(
            ack.ack_mode_two_sync(false, false),
            "no W1 placement resolved: holders unknown, two-sync"
        );
        assert_eq!(counts(&ack), (0, 0, 2, 0), "unresolved: too_few_holders");
        assert!(
            ack.ack_mode_two_sync_at(false, true, false, 3, true),
            "holders 3 + versioned: two-sync"
        );
        assert_eq!(counts(&ack), (0, 0, 2, 1), "versioned: versioned_holders");
        assert!(
            ack.ack_mode_two_sync_at(false, true, true, 2, false),
            "D2 with the gate open: two-sync"
        );
        assert_eq!(counts(&ack), (0, 1, 2, 1), "D2: below_policy");
        assert!(
            !ack.ack_mode_two_sync_at(false, true, false, 3, false),
            "ALLOW: C3, unversioned, at policy: one-sync"
        );
        assert!(
            !ack.ack_mode_two_sync_at(false, true, false, 2, false),
            "ALLOW: holders 2, at policy: one-sync"
        );
        assert_eq!(counts(&ack), (0, 1, 2, 1), "the ALLOW cases count nothing");
    }
}

/// S6.23 slice G: the bucket versioning W1 passes is the state this process already holds (no metadata read): a
/// bucket the start or a run-time change listed two-sync, or an Enabled bucket kept one-sync, is versioned; any other
/// is not.
#[test]
fn s623_g_bucket_versioned_is_the_held_state() {
    let ack = BenchAck::default();
    assert!(!ack.bucket_versioned(bucket(1)));
    ack.two_sync_bucket(bucket(1));
    ack.puts_only_bucket(bucket(2));
    assert!(ack.bucket_versioned(bucket(1)), "listed two-sync");
    assert!(ack.bucket_versioned(bucket(2)), "Enabled, PUTs one-sync");
    assert!(!ack.bucket_versioned(bucket(3)), "unversioned");
}

/// S6.23 slice G (H5): the bed opener's ERROR names its source. A bed-opened process logs `bed-opened` at the change to
/// `one-sync-holders`; the opener is set once and never closes.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_g_the_bed_opener_names_its_source() {
    use nv_stx_metadata::catalog::AckMode;
    let ack = BenchAck::default();
    let (_, log) = logged_all(|| {
        ack.open_cross_server_gate_on_bed();
        ack.open_cross_server_gate_on_bed();
        ack.set_ack_mode(AckMode::OneSyncHolders);
    });
    assert_eq!(log.matches("ERROR").count(), 1, "{log}");
    assert_eq!(
        log.matches("WARN").count(),
        1,
        "the opener logs once: {log}"
    );
    assert!(log.contains("bed-opened"), "{log}");
    assert!(ack.cross_server_gate_open(), "never closed again");
}

/// S6.23 slice G (H5) DENY: a build without `bed-config-source` has no opener (`open_cross_server_gate_on_bed` is not
/// compiled), so the gate is the production constant, closed, for every process; the ERROR names production-closed.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s623_g_a_product_build_cannot_open_the_gate() {
    use super::bench_ack::{PRODUCTION_OPEN, cross_server_one_sync_open};
    use nv_stx_metadata::catalog::AckMode;
    assert!(!PRODUCTION_OPEN && !cross_server_one_sync_open());
    let ack = BenchAck::default();
    assert!(!ack.cross_server_gate_open());
    assert_eq!(ack.cross_server_gate_source(), "production-closed");
    let (_, log) = logged_all(|| ack.set_ack_mode(AckMode::OneSyncHolders));
    assert!(log.contains("production-closed"), "{log}");
    assert!(
        ack.ack_mode_two_sync_at(false, true, false, 3, false),
        "C3, unversioned: still two-sync"
    );
    assert_eq!(ack.ack_mode_two_sync_count(), 1);
}

/// `f`'s result and what it logged on this thread at WARN or above, as plain text (a scoped subscriber, so the
/// callsites it reaches never cache "no interest").
fn logged_all<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let w = log.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let out = tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// S6.21 gap 3e, the SEAM-05 owner's condition 1: `object_meta_one_sync_conditional` is AND-ed with one-sync and with a
/// single-holder start. DENY: the key on with one-sync off; one-sync on before any fallback applied (fail-safe: not
/// single-holder); a cluster start (two holders); a single-holder start demoted by a membership change. ALLOW: the key
/// on, one-sync on, a single-holder start. PRESERVE: the key is off by default.
#[test]
fn s621_3e_the_conditional_key_is_anded_with_one_sync_and_a_single_holder_start() {
    let no_one_sync = BenchAck::default();
    no_one_sync.set_conditional(true);
    assert!(!no_one_sync.conditional() && !no_one_sync.conditional_one_sync());
    let ack = object_meta_gate(None, true).expect("on");
    assert!(!ack.conditional(), "off by default");
    ack.set_conditional(true);
    assert!(ack.conditional());
    assert!(
        !ack.conditional_one_sync(),
        "no fallback applied: not single-holder"
    );
    OneSyncFallback::of_membership(1).apply(&ack);
    assert!(ack.conditional_one_sync(), "ALLOW");
    ack.demote_lifted("a second member");
    assert!(!ack.conditional_one_sync(), "demoted");
    let cluster = object_meta_gate(None, true).expect("on");
    cluster.set_conditional(true);
    OneSyncFallback::of_membership(2).apply(&cluster);
    assert!(!cluster.conditional_one_sync(), "a cluster start");
    let off = object_meta_gate(None, true).expect("on");
    OneSyncFallback::of_membership(1).apply(&off);
    assert!(!off.conditional_one_sync(), "the key off");
}

/// S6.21 gap 3e, the SEAM-05 owner's condition 2 (pending counts as head). DENY: a conditional PUT's fence
/// (`fence_conditional`) is not granted while its key holds an answered PUT whose publication has not settled, so the
/// view it decides on is read only after that write is published; meanwhile the key takes no other early place.
/// ALLOW: once it settled the fence is granted at once (within READ_BARRIER), and the one place taken for the key while it
/// lives is the fence's own (`admit_fenced`); a fence of another process's `BenchAck` admits nothing here. A wait past
/// the request's deadline is `None` (the PUT takes two-sync) with every mark cleared. PRESERVE: another key keeps its
/// early places throughout, and the key's own come back once the fence is dropped.
#[test]
fn s621_3e_a_conditional_put_decides_only_after_its_keys_pending_answered_write_settled() {
    use super::bench_ack::fence_conditional;
    let ack = Arc::new(BenchAck::default());
    let answered = ack
        .admit(bucket(1), b"k")
        .expect("an answered PUT, unpublished");
    std::thread::scope(|s| {
        let h = s.spawn(|| {
            fence_conditional(&ack, bucket(1), b"k", deadline_in(Duration::from_secs(60)))
        });
        // the key is marked once the conditional PUT claimed it (a place taken before that is finished here)
        let set_by = Instant::now() + READ_BARRIER;
        while let Some(t) = ack.admit(bucket(1), b"k") {
            ack.finish(&t);
            assert!(
                Instant::now() < set_by,
                "harness: the conditional PUT never marked the key"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(STILL);
        assert!(
            !h.is_finished(),
            "DENY: decided beside the key's pending answered write"
        );
        let o = ack
            .admit(bucket(1), b"other")
            .expect("PRESERVE: another key's place");
        ack.finish(&o);
        let settled_at = Instant::now();
        ack.finish(&answered);
        let fence = h.join().unwrap().expect("granted once it settled");
        assert!(settled_at.elapsed() < READ_BARRIER);
        assert!(
            ack.admit(bucket(1), b"k").is_none(),
            "no other place while it decides"
        );
        let own = ack.admit_fenced(&fence).expect("its own place");
        let elsewhere = Arc::new(BenchAck::default());
        let foreign = fence_conditional(
            &elsewhere,
            bucket(1),
            b"k",
            deadline_in(Duration::from_secs(1)),
        )
        .expect("nothing pending there");
        assert!(
            ack.admit_fenced(&foreign).is_none(),
            "another BenchAck's fence"
        );
        drop(fence);
        ack.finish(&own);
    });
    let again = ack.admit(bucket(1), b"k").expect("open again");
    ack.finish(&again);
    // DENY (bounded): behind a place that never settles, `None` after the request's deadline, marks cleared
    let stuck = ack.admit(bucket(1), b"k").expect("a place");
    let t0 = Instant::now();
    assert!(
        fence_conditional(
            &ack,
            bucket(1),
            b"k",
            deadline_in(Duration::from_millis(150))
        )
        .is_none()
    );
    let waited = t0.elapsed();
    assert!(
        waited >= Duration::from_millis(140) && waited < READ_BARRIER,
        "bounded by its deadline ({waited:?})"
    );
    let placed = ack.admit(bucket(1), b"k").expect("its marks cleared");
    ack.finish(&placed);
    ack.finish(&stuck);
    assert_eq!(ack.pending(bucket(1)), 0);
}

/// S6.21 gap 3e, the SEAM-05 owner's condition 3 (every mutation goes through the fence or waits for the pending
/// write). DENY, for each writer of the key: the key writer's fence (`fence_key_writer`: a DELETE, both exec arms in
/// `serve.rs`; a CompleteMultipartUpload, `complete_commit_time`; an unconditional or conditional PUT on the normal path,
/// `route_put::bench_permit`; a derived output, a repository write and an export package since 3e) and a writer-lock
/// transaction's (`fence_lock_op`) never pass while a conditional PUT of the key decides, and after it took its place
/// and dropped its fence they still wait for that place to settle; then they are granted. PRESERVE: a writer of
/// another key passes at once.
#[test]
fn s621_3e_every_key_writer_waits_for_a_deciding_conditional_put_and_then_its_place() {
    use super::bench_ack::{fence_conditional, fence_key_writer, fence_lock_op};
    for lock_op in [false, true] {
        let ack = Arc::new(BenchAck::default());
        let fence = fence_conditional(&ack, bucket(1), b"k", deadline_in(Duration::from_secs(5)))
            .expect("nothing pending: at once");
        let passed = AtomicBool::new(false);
        std::thread::scope(|s| {
            let w = s.spawn(|| {
                let d = deadline_in(Duration::from_secs(60));
                let f = if lock_op {
                    fence_lock_op(Some(&ack), bucket(1), b"k", d)
                } else {
                    fence_key_writer(Some(&ack), bucket(1), b"k", d)
                };
                passed.store(true, Ordering::SeqCst);
                f
            });
            std::thread::sleep(STILL);
            assert!(
                !passed.load(Ordering::SeqCst),
                "lock_op {lock_op}: passed a deciding conditional PUT"
            );
            // PRESERVE: another key's writer
            let other =
                fence_key_writer(Some(&ack), bucket(1), b"other", deadline_in(Duration::ZERO))
                    .unwrap()
                    .expect("another key: at once");
            drop(other);
            // the conditional PUT took its place, decided and issued: it drops its fence
            let place = ack.admit_fenced(&fence).expect("its place");
            drop(fence);
            std::thread::sleep(STILL);
            assert!(
                !passed.load(Ordering::SeqCst),
                "lock_op {lock_op}: passed the conditional PUT's unsettled place"
            );
            ack.finish(&place);
            let granted = w.join().unwrap().expect("granted").expect("a fence");
            drop(granted);
        });
    }
}

/// S6.21 gap 3e fence audit, the three HIGH fixes (the SEAM-05 owner's condition 3: every mutation goes through the
/// fence). A derived output (`DerivedSink::publish`), a repository object (`repository_write`) and an export package
/// object (`export::product`) each write the head of an object key; each now takes `fence_key_writer` for its bucket and
/// key, binds it to a named guard (`let _fence`: `let _ =` would drop it at once) held to the end of the function that
/// publishes, and takes it BEFORE its commit time (`let ordered`, the TSO read) and its publication. The behaviour of
/// that fence (it waits for a deciding conditional PUT and then its place) is the test above; this pins that each writer
/// calls it in that order. PRESERVE: the client PUT's normal path still fences before its commit time.
#[test]
fn s621_3e_the_derived_repository_and_export_writers_fence_their_key_before_their_commit_time() {
    for (file, src) in [
        ("exec/derived.rs", include_str!("derived.rs")),
        (
            "exec/repository_write.rs",
            include_str!("repository_write.rs"),
        ),
        (
            "recovery_methods/export/product.rs",
            include_str!("../recovery_methods/export/product.rs"),
        ),
    ] {
        let at = src
            .find("(S6.21 gap 3e fence audit, HIGH)")
            .unwrap_or_else(|| panic!("{file}: the fence's comment"));
        let rest = &src[at..];
        let fence = rest
            .find("let _fence = ")
            .unwrap_or_else(|| panic!("{file}: the fence bound to a named guard"));
        let call = rest[fence..]
            .find("bench_ack::fence_key_writer(")
            .unwrap_or_else(|| panic!("{file}: fence_key_writer"));
        assert!(call < 40, "{file}: the guard is the fence's own");
        let refused = rest[fence..]
            .find(")?;")
            .unwrap_or_else(|| panic!("{file}: a refused fence ends the write"));
        let ordered = rest
            .find("let ordered = ")
            .unwrap_or_else(|| panic!("{file}: the commit time"));
        let publish = [rest.find(".publish(&req)"), rest.find("publish_object(")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or_else(|| panic!("{file}: the publication"));
        assert!(
            fence + refused < ordered && ordered < publish,
            "{file}: fence, then commit time, then publication"
        );
        // no function ends between the fence and the publication (the guard is held through it)
        assert!(
            !rest[fence..publish].contains("\n    }\n"),
            "{file}: the fence is held through the publication"
        );
    }
    let route = include_str!("route_put.rs");
    assert!(route.contains("super::bench_ack::fence_key_writer("));
}

/// S6.21 gap 3e, the SEAM-05 owner's conditions 2 and 3: a conditional PUT never decides beside a granted key writer
/// (whose commit may not be visible yet) nor beside another conditional PUT of the key. DENY: behind a granted writer
/// it is not granted within its deadline (`None`, its marks cleared: the writer's own mark stays); ALLOW: it is granted
/// once the writer's fence is dropped. DENY: a second conditional PUT of the key is not granted while the first decides,
/// and its giving up leaves the first's fence intact. PRESERVE: every mark is gone at the end.
#[test]
fn s621_3e_a_conditional_put_never_decides_beside_a_granted_writer_or_another_conditional_put() {
    use super::bench_ack::{fence_conditional, fence_key_writer};
    let ack = Arc::new(BenchAck::default());
    let writer = fence_key_writer(
        Some(&ack),
        bucket(1),
        b"k",
        deadline_in(Duration::from_secs(5)),
    )
    .unwrap()
    .expect("granted");
    assert!(
        fence_conditional(
            &ack,
            bucket(1),
            b"k",
            deadline_in(Duration::from_millis(150))
        )
        .is_none(),
        "DENY: beside a granted writer"
    );
    assert!(
        ack.admit(bucket(1), b"k").is_none(),
        "the writer's own mark stays"
    );
    std::thread::scope(|s| {
        let h = s.spawn(|| {
            fence_conditional(&ack, bucket(1), b"k", deadline_in(Duration::from_secs(60)))
        });
        std::thread::sleep(STILL);
        assert!(!h.is_finished(), "DENY: decided beside a granted writer");
        drop(writer);
        let first = h
            .join()
            .unwrap()
            .expect("ALLOW: granted once the writer ended");
        assert!(
            fence_conditional(
                &ack,
                bucket(1),
                b"k",
                deadline_in(Duration::from_millis(150))
            )
            .is_none(),
            "DENY: a second conditional PUT beside the first"
        );
        let own = ack.admit_fenced(&first).expect("the first's fence intact");
        drop(first);
        ack.finish(&own);
    });
    let placed = ack.admit(bucket(1), b"k").expect("every mark cleared");
    ack.finish(&placed);
    assert_eq!(ack.pending(bucket(1)), 0);
}
