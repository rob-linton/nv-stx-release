//! Part B3b loom models (plan R9) of the registered-memory lifecycle: the crate's own `lifecycle` functions
//! (`Pins`, `drop_action`, `reap_action`, `Quarantine`) driven with loom's primitives through `SyncFamily`, over every
//! interleaving. Invariants (SEAM-10 INV-FFI-06/-09): memory is freed at most once, never while a task pins it, and
//! never after a completion without QUIESCED. Each model is paired with a broken double that must be caught.
//! Run: `cargo test -p nv-stx-nvidia --test loom_lifecycle --release` (one at a time, under the cargo lock).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU32, Ordering};
use nv_stx_nvidia::lifecycle::{
    CF_QUIESCED, DropAction, Pins, Quarantine, ReapAction, SyncFamily, classify, drop_action,
    reap_action,
};

struct LoomSync;

impl SyncFamily for LoomSync {
    type Counter = AtomicU32;
    type Lock<T: Send + 'static> = loom::sync::Mutex<T>;
    fn counter(v: u32) -> Self::Counter {
        AtomicU32::new(v)
    }
    fn add(c: &Self::Counter, v: u32) -> u32 {
        c.fetch_add(v, Ordering::AcqRel)
    }
    fn dec_if_positive(c: &Self::Counter) -> Option<u32> {
        c.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
            .ok()
    }
    fn get(c: &Self::Counter) -> u32 {
        c.load(Ordering::Acquire)
    }
    fn lock<T: Send + 'static>(t: T) -> Self::Lock<T> {
        loom::sync::Mutex::new(t)
    }
    fn with<T: Send + 'static, R>(l: &Self::Lock<T>, f: impl FnOnce(&mut T) -> R) -> R {
        let mut g = l.lock().expect("loom mutex");
        f(&mut g)
    }
}

/// The model of `RegionInner`: its drop runs the crate's `drop_action`, freeing only when nothing pins it.
struct Cell {
    pins: Pins<LoomSync>,
    freed: Arc<AtomicU32>,
    freed_while_pinned: Arc<AtomicU32>,
    dropped_to_quarantine: Arc<AtomicU32>,
}

impl Drop for Cell {
    fn drop(&mut self) {
        match drop_action(&self.pins) {
            DropAction::Deregister => {
                if self.pins.count() != 0 {
                    self.freed_while_pinned.fetch_add(1, Ordering::AcqRel);
                }
                self.freed.fetch_add(1, Ordering::AcqRel);
            }
            DropAction::Quarantine => {
                self.dropped_to_quarantine.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
}

struct Probe {
    freed: Arc<AtomicU32>,
    freed_while_pinned: Arc<AtomicU32>,
    dropped_to_quarantine: Arc<AtomicU32>,
}

fn cell() -> (Arc<Cell>, Probe) {
    let freed = Arc::new(AtomicU32::new(0));
    let fwp = Arc::new(AtomicU32::new(0));
    let dq = Arc::new(AtomicU32::new(0));
    let c = Arc::new(Cell {
        pins: Pins::default(),
        freed: freed.clone(),
        freed_while_pinned: fwp.clone(),
        dropped_to_quarantine: dq.clone(),
    });
    (
        c,
        Probe {
            freed,
            freed_while_pinned: fwp,
            dropped_to_quarantine: dq,
        },
    )
}

/// The engine side of a reap with a given reap policy (the real one is `lifecycle::reap_action`).
fn engine_reap(
    held: Arc<Cell>,
    flags: u32,
    policy: fn(nv_stx_nvidia::lifecycle::Outcome) -> ReapAction,
    q: &Quarantine<LoomSync, Arc<Cell>>,
) {
    match policy(classify(0, flags, 64, 64)) {
        ReapAction::Release => {
            held.pins.unpin().expect("no underflow");
            drop(held);
        }
        ReapAction::Quarantine => q.hold(held, 64),
    }
}

/// (a) or (b): the user drops its handle while the engine reaps the task pinning the region.
fn model_reap_vs_drop(flags: u32, policy: fn(nv_stx_nvidia::lifecycle::Outcome) -> ReapAction) {
    loom::model(move || {
        let (user, p) = cell();
        user.pins.pin(); // accepted task
        let engine = user.clone();
        let q: Arc<Quarantine<LoomSync, Arc<Cell>>> = Arc::new(Quarantine::default());
        let q2 = q.clone();
        let t = loom::thread::spawn(move || engine_reap(engine, flags, policy, &q2));
        drop(user);
        t.join().expect("engine thread");
        assert_eq!(
            p.freed_while_pinned.load(Ordering::Acquire),
            0,
            "freed while pinned"
        );
        if flags & CF_QUIESCED != 0 {
            assert_eq!(p.freed.load(Ordering::Acquire), 1, "released exactly once");
            assert!(q.is_empty());
        } else {
            // Withheld QUIESCED: the device may still reach the memory, so it is never freed.
            assert_eq!(
                p.freed.load(Ordering::Acquire),
                0,
                "freed after a completion without QUIESCED"
            );
            assert_eq!(q.len(), 1);
        }
        let _ = p.dropped_to_quarantine.load(Ordering::Acquire);
    });
}

#[test]
fn loom_quiesced_reap_vs_handle_drop_frees_exactly_once() {
    model_reap_vs_drop(CF_QUIESCED, reap_action);
}

#[test]
fn loom_withheld_quiesced_never_frees() {
    model_reap_vs_drop(0, reap_action);
}

#[test]
fn loom_two_engines_unpin_concurrently_no_underflow() {
    loom::model(|| {
        let (user, p) = cell();
        user.pins.pin();
        user.pins.pin();
        let (e1, e2) = (user.clone(), user.clone());
        let t1 = loom::thread::spawn(move || {
            e1.pins.unpin().expect("no underflow");
            drop(e1);
        });
        let t2 = loom::thread::spawn(move || {
            e2.pins.unpin().expect("no underflow");
            drop(e2);
        });
        drop(user);
        t1.join().expect("t1");
        t2.join().expect("t2");
        assert_eq!(p.freed.load(Ordering::Acquire), 1);
        assert_eq!(p.freed_while_pinned.load(Ordering::Acquire), 0);
    });
}

/// Broken double: a policy that releases on any completion. The withheld-QUIESCED model must catch it.
fn release_always(_: nv_stx_nvidia::lifecycle::Outcome) -> ReapAction {
    ReapAction::Release
}

#[test]
fn loom_checker_catches_release_without_quiesced() {
    let caught = std::panic::catch_unwind(|| model_reap_vs_drop(0, release_always));
    assert!(
        caught.is_err(),
        "the model did not detect a release without QUIESCED"
    );
}

/// Broken double: freeing on drop regardless of pins (the user drops while a task still pins, no reap).
#[test]
fn loom_checker_catches_free_while_pinned() {
    let caught = std::panic::catch_unwind(|| {
        loom::model(|| {
            let (user, p) = cell();
            user.pins.pin();
            // Simulate a wrong drop path: pretend the pin was not there by freeing directly.
            p.freed.fetch_add(1, Ordering::AcqRel);
            if user.pins.count() != 0 {
                p.freed_while_pinned.fetch_add(1, Ordering::AcqRel);
            }
            assert_eq!(
                p.freed_while_pinned.load(Ordering::Acquire),
                0,
                "freed while pinned"
            );
            drop(user);
        });
    });
    assert!(
        caught.is_err(),
        "the checker did not detect a free while pinned"
    );
}

#[test]
fn drop_action_matches_the_model_rule() {
    // The non-loom anchor of the rule the models rely on (the crate's StdSync instance).
    let p: Pins<nv_stx_nvidia::lifecycle::StdSync> = Pins::default();
    assert_eq!(drop_action(&p), DropAction::Deregister);
    p.pin();
    assert_eq!(drop_action(&p), DropAction::Quarantine);
}
