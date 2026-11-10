//! The bench ceiling's gate, order and read barrier (`exec::bench_ack`). Every DENY has its PRESERVE on the same state.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::BucketId;

use super::bench_ack::{
    BenchAck, MAX_PENDING, OneSyncFallback, READ_BARRIER, Ticket, catalog_fallback, cluster_window,
    meta_bucket, object_meta_gate, read_barrier, versioned_buckets, writer_lock_fallback,
};
#[cfg(feature = "bench-ack-before-publish")]
use super::bench_ack::{MARKER, MARKER_ENV, gate};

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

/// q90 Q3 (XO ruling under the operator's standing order, 10 November 2026; amends S6.19's multi-node fallback): with
/// more than one storage node the switch keeps one-sync under the cross-node window; one node needs none, and with the
/// switch off nothing applies. ALLOW: a process with no fallback set takes an early place. DENY (kept): a process
/// fallback for another reason (writer-lock acquire, unreadable versioning) still sends every PUT to two-sync.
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

/// S6.25 interim (XO ruling, 9 November 2026). DENY: writer-lock acquire on with one-sync on sends every PUT of the
/// process to two-sync (no early place for any bucket or key), so no acknowledged write can meet a lock; the start is
/// never refused. ALLOW: acquire off (the default) keeps one-sync's early place; with one-sync off nothing applies.
#[test]
fn s625_writer_lock_acquire_on_falls_back_to_two_sync() {
    assert!(writer_lock_fallback(true, true));
    assert!(!writer_lock_fallback(true, false));
    assert!(!writer_lock_fallback(false, true));
    assert!(!writer_lock_fallback(false, false));
    let ack = object_meta_gate(None, true).expect("on");
    ack.two_sync_process("test: writer-lock acquire on");
    assert!(ack.admit(bucket(1), b"k").is_none());
    assert!(ack.admit(bucket(2), b"other").is_none());
    let default = object_meta_gate(None, true).expect("on");
    assert!(default.admit(bucket(1), b"k").is_some());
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
/// is `meta_host::tests::bench::a_resolve_read_waits_for_the_buckets_background_publication`.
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

/// Option (A)'s versioning rule (XO, 9 November 2026) as S6.19's automatic fallback. DENY: with any bucket Enabled,
/// Suspended or of an unknown state, that bucket's PUTs take two-sync (no early place). ALLOW: an Unversioned bucket's
/// PUTs keep one-sync; the start is never refused.
#[test]
fn option_a_sends_a_versioned_buckets_puts_to_two_sync_and_keeps_unversioned_ones() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let un = (vec![1u8; 16], Versioning::Unversioned as i32);
    for v in [
        Versioning::Enabled as i32,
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
                    // PRESERVE: a versioned bucket in the second namespace
                    (3, true) => Ok(vec![(vec![2u8; 16], Versioning::Enabled as i32)]),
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
    // PRESERVE: a readable versioned bucket takes two-sync alone
    let (f, ack) = run(3);
    assert_eq!(
        (f.process.as_deref(), f.buckets.clone()),
        (None, vec![bucket(2)])
    );
    assert!(ack.admit(bucket(2), b"k").is_none() && ack.admit(bucket(1), b"k").is_some());
    // PRESERVE: one-sync off reads nothing and falls back to nothing
    let mut off = OneSyncFallback::default();
    rt.block_on(off.read_versioning(false, &[ns(1)], bound, |_| async {
        no_read("read with one-sync off")
    }));
    assert!(off.process.is_none() && off.buckets.is_empty());
}

/// S1.23 P3b-2 S6, DENY: a product start with no signed catalog (no `holders[]`, so no exec server either) sends every
/// PUT to two-sync with one-sync on, and reads nothing; with one-sync off nothing falls back. The multi-holder catalog
/// (the single-node rule over a real signed catalog) is `catalog_source::tests::one_sync_falls_back_to_two_sync_on_a_
/// multi_holder_catalog`. PRESERVE: the holders rule through `OneSyncFallback::of_holders`: a start that keeps no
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
