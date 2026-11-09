//! The bench ceiling's gate, order and read barrier (`exec::bench_ack`). Every DENY has its PRESERVE on the same state.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_rpc::proto::exec as px;
use nv_stx_types::id::BucketId;

use super::bench_ack::{
    BenchAck, MAX_PENDING, READ_BARRIER, Ticket, meta_bucket, object_meta_gate, read_barrier,
    single_node_gate, versioning_gate,
};
#[cfg(feature = "bench-ack-before-publish")]
use super::bench_ack::{MARKER, MARKER_ENV, gate};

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

/// Option (A)'s single-node rule (XO, 9 November 2026), DENY: the switch on with more than one storage node in the bed
/// source refuses the start, naming the key.
#[test]
fn option_a_on_a_multi_node_bed_is_refused() {
    for holders in [2, 3, 16] {
        let e = single_node_gate(true, holders).expect_err("refused");
        assert!(
            e.contains(crate::config::OBJECT_META_ONE_SYNC_KEY) && e.contains("holders[]"),
            "{e}"
        );
    }
}

/// ALLOW: the switch on with one storage node (or none named) passes the gate, and `object_meta_gate` then sets the
/// 1-sync form with no ceiling and no marker.
#[test]
fn option_a_on_a_single_node_bed_starts() {
    for holders in [0, 1] {
        assert!(single_node_gate(true, holders).is_ok());
    }
    let ack = object_meta_gate(None, true).expect("on");
    assert!(ack.object_meta() && ack.one_sync());
}

/// ALLOW: the switch off passes on a multi-node bed, and `object_meta_gate` leaves no early answer.
#[test]
fn option_a_off_on_a_multi_node_bed_starts() {
    for holders in [2, 16] {
        assert!(single_node_gate(false, holders).is_ok());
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
        let h = s.spawn(|| read_barrier(&ack, Some(k), Some(bucket(9))));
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
    for k in [
        Kind::Read(px::ReadTarget::default()),
        Kind::Delete(px::DeleteTarget::default()),
        Kind::Complete(px::CompleteTarget::default()),
    ] {
        assert!(held_back(&k), "{k:?} went ahead of the publication");
    }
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
        None
    ));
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

/// Option (A)'s versioning rule (XO, 9 November 2026). DENY: the switch on with any bucket Enabled, Suspended or of an
/// unknown state refuses the start, naming the key. ALLOW: the switch on with every bucket Unversioned (or none), and
/// the switch off with versioned buckets, start.
#[test]
fn option_a_refuses_a_versioned_bucket_and_starts_on_unversioned_ones() {
    use nv_stx_metadata::records::policy_state::Versioning;
    let un = (vec![1u8; 16], Versioning::Unversioned as i32);
    for v in [
        Versioning::Enabled as i32,
        Versioning::Suspended as i32,
        Versioning::Unspecified as i32,
        9,
    ] {
        let states = [un.clone(), (vec![2u8; 16], v)];
        let e = versioning_gate(true, &states).expect_err("refused");
        assert!(
            e.contains(crate::config::OBJECT_META_ONE_SYNC_KEY)
                && e.contains("1 bucket(s)")
                && e.contains("set `object_meta_one_sync = false`"),
            "{e}"
        );
        assert!(versioning_gate(false, &states).is_ok());
    }
    assert!(
        versioning_gate(
            true,
            &[un.clone(), (vec![3u8; 16], Versioning::Unversioned as i32)]
        )
        .is_ok()
    );
    assert!(versioning_gate(true, &[]).is_ok());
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

/// Residual (a) (XO HIGH, promotion), the skew guard. DENY: storage's wall clock behind the TSO's physical time by more
/// than the margin (or no TSO at all) turns one-sync off for the process: no PUT takes an early place, so an eligible
/// PUT takes the normal path, which publishes before its answer and after every earlier answered PUT of its key
/// (`wait_key`), so the later PUT wins by order, not by clock. One count per transition. PRESERVE: within the margin,
/// or a wall clock ahead of the TSO (the start's seed covers it), one-sync is on, and it comes back on when the skew is
/// back inside.
#[test]
fn a_wall_clock_behind_the_tso_past_the_margin_turns_one_sync_off_until_it_is_back() {
    use super::bench_ack::TSO_SKEW_MARGIN;
    const PD: u64 = 1_762_646_400_000;
    let margin = u64::try_from(TSO_SKEW_MARGIN.as_millis()).unwrap();
    let ack = object_meta_gate(None, true).expect("one-sync");
    ack.observe_skew(PD - margin, PD);
    assert!(ack.early_open(), "at the margin");
    // an answered PUT of k before the skew: its publication still pending
    let earlier = ack.admit(bucket(1), b"k").expect("an early place");
    ack.observe_skew(PD - margin - 1, PD);
    assert!(!ack.early_open());
    assert_eq!(ack.skew_suspensions(), 1);
    // the next PUT of k finds no early place: the normal path, which first waits for the earlier answered PUT
    assert!(ack.admit(bucket(1), b"k").is_none());
    assert!(!ack.wait_key(bucket(1), b"k", STILL));
    ack.finish(&earlier);
    assert!(ack.wait_key(bucket(1), b"k", STILL));
    // still skewed: no second count
    ack.observe_skew(PD - margin - 500, PD);
    assert_eq!(ack.skew_suspensions(), 1);
    assert!(ack.admit(bucket(2), b"j").is_none());
    // back inside the margin: one-sync on again
    ack.observe_skew(PD - 10, PD);
    assert!(ack.early_open());
    let t = ack.admit(bucket(2), b"j").expect("on again");
    ack.finish(&t);
    // ahead of the TSO is never refused
    ack.observe_skew(PD + 60_000, PD);
    assert!(ack.early_open());
    // no TSO could be read: fail closed, counted
    ack.tso_unavailable();
    assert!(!ack.early_open());
    assert_eq!(ack.skew_suspensions(), 2);
}
