//! The bounded wait for the one shared storage SCC session (storage launch token PR, item 3; nv-stx3's MED): a wait on
//! the monotonic clock of at most `SCC_TIMEOUT`, past which the request is answered `SccFailure::Busy` (503) with
//! nothing sent, as a full queue is. The oracle is a dial counter: nothing is dialled or sent while the session is held.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

use super::*;

/// A storage SCC holding a launch whose dial counts each call and fails (no storage behind it), waiting at most
/// `bound` for the shared session.
fn counting(bound: Duration) -> (SupervisorStorageScc, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&dials);
    let mut scc = SupervisorStorageScc::launched(InstanceToken::generate().unwrap(), move || {
        d.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("no storage in this test"))
    });
    scc.lock_wait = bound;
    (scc, dials)
}

fn resolve() -> DispatchRequest {
    DispatchRequest {
        request_id: vec![0x11; 16],
        operation: OP_SESSION_RESOLVE.to_owned(),
        body: vec![0; 32],
        deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    }
}

/// DENY: with the shared session held by another request past the bound, a dispatch answers `Busy` once the bound
/// has passed and well before the holder lets go, and dials and sends nothing. ALLOW: with it free, the same dispatch
/// passes the wait at once and dials (here the dial fails: not sent).
#[test]
fn shared_session_wait_held_past_the_bound_is_busy_with_nothing_sent_and_a_free_lock_passes() {
    let bound = Duration::from_millis(200);
    let (scc, dials) = counting(bound);
    let scc = Arc::new(scc);
    let (held_tx, held_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let s = Arc::clone(&scc);
    let holder = std::thread::spawn(move || {
        let _g = s.shared.lock().unwrap();
        held_tx.send(()).unwrap();
        let _ = go_rx.recv_timeout(Duration::from_secs(10));
    });
    held_rx.recv().unwrap();
    let t0 = Instant::now();
    let out = scc.dispatch(HandlerRole::Authorization, &resolve());
    let waited = t0.elapsed();
    go_tx.send(()).unwrap();
    holder.join().unwrap();
    assert!(matches!(out, Err(SccFailure::Busy)), "{out:?}");
    assert!(waited >= bound, "answered before the bound: {waited:?}");
    assert!(
        waited < Duration::from_secs(5),
        "waited for the holder: {waited:?}"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 0, "dialled while held");
    // the queue place was given back
    assert_eq!(scc.queued.load(Ordering::SeqCst), 0);
    // ALLOW: free, the wait passes at once and the dial is tried
    let t0 = Instant::now();
    let out = scc.dispatch(HandlerRole::Authorization, &resolve());
    assert!(t0.elapsed() < bound, "a free lock waited");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert!(matches!(out, Err(SccFailure::NotSent)), "{out:?}");
    // the production bound is the per-packet SCC bound
    assert_eq!(
        SupervisorStorageScc::new("/nonexistent".into()).lock_wait,
        SCC_TIMEOUT
    );
}

/// `lock_within`: a poisoned lock is taken as it is; a free one at once; a held one gives `None` after the bound.
#[test]
fn lock_within_takes_free_and_poisoned_locks_and_bounds_a_held_one() {
    let m = Arc::new(Mutex::new(7u8));
    assert_eq!(*lock_within(&*m, Duration::ZERO).unwrap(), 7);
    let p = Arc::clone(&m);
    let _ = std::thread::spawn(move || {
        let _g = p.lock().unwrap();
        panic!("poison the lock");
    })
    .join();
    assert!(m.is_poisoned());
    assert_eq!(*lock_within(&*m, Duration::from_millis(50)).unwrap(), 7);
    let g = m.lock().unwrap_or_else(PoisonError::into_inner);
    let t0 = Instant::now();
    assert!(lock_within(&*m, Duration::from_millis(30)).is_none());
    assert!(t0.elapsed() >= Duration::from_millis(30));
    drop(g);
}
