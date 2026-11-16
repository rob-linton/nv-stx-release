//! `native_mem` off card (S4.13 slice 4): a [`NativeSlot`] over a heap test window that records its drop (its slot
//! would return to its pool). The reap tests drive nv-stx-nvidia's own completion decision (`lifecycle::classify`,
//! `reap_action`) and quarantine type, the ones its `Engine` applies to every task's memory holders (engine.rs), with a
//! real `NativeSlot` as the holder. SIMULATED: no shim and no device; CT-FFI-08/-09 on real DOCA engines stay owed to a
//! card run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

use nv_stx_nvidia::lifecycle::{
    CF_QUIESCED, Quarantine, ReapAction, StdSync, classify, reap_action,
};

/// A heap block holding a window of `pages` pages at a page-aligned offset (plus `skew` bytes), that records its drop.
struct TestWindow {
    block: Vec<u8>,
    off: usize,
    len: usize,
    dropped: Arc<AtomicBool>,
}

impl TestWindow {
    fn new(pages: usize, skew: usize, dropped: Arc<AtomicBool>) -> Self {
        let page = page_size();
        let block = vec![0u8; (pages + 1) * page + skew];
        let off = block.as_ptr().align_offset(page) + skew;
        Self {
            block,
            off,
            len: pages * page,
            dropped,
        }
    }
}

impl DeviceWindow for TestWindow {
    fn window(&mut self) -> NonNull<[u8]> {
        NonNull::from(&mut self.block[self.off..self.off + self.len])
    }
}

impl Drop for TestWindow {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

/// ALLOW: a page-aligned window of whole pages is registrable at its own address and length, and it is dropped (its
/// slot would return to its pool) only when the last `Arc` clone goes.
#[test]
fn a_page_aligned_window_is_registrable_and_lives_until_the_last_clone() {
    let dropped = Arc::new(AtomicBool::new(false));
    let w = TestWindow::new(2, 0, dropped.clone());
    let expect = (w.block.as_ptr() as usize + w.off, w.len);
    let slot = NativeSlot::new(w).unwrap();
    assert_eq!(
        (
            slot.as_ptr().as_ptr() as usize,
            RegistrableMemory::len(&*slot)
        ),
        expect
    );
    let held = Arc::clone(&slot) as Arc<dyn RegistrableMemory>;
    drop(slot);
    assert!(!dropped.load(Ordering::SeqCst), "a clone still holds it");
    drop(held);
    assert!(dropped.load(Ordering::SeqCst));
}

/// DENY: a window that does not start on a page, or is not a whole number of pages, is refused and dropped.
#[test]
fn an_unaligned_window_is_refused() {
    let page = page_size();
    for (pages, skew) in [(1, 64), (0, 0)] {
        let dropped = Arc::new(AtomicBool::new(false));
        let w = TestWindow::new(pages, skew, dropped.clone());
        assert_eq!(
            NativeSlot::new(w).err(),
            Some(NativeSlotError::NotPageAligned { page })
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the refused window is dropped"
        );
    }
}

/// What the engine does with a task's memory holders when the task's completion is reaped (engine.rs: `reap_action`;
/// `Release` drops the holders, `Quarantine` gives them to the context's quarantine, which never drops them).
fn reap(
    status: i32,
    flags: u32,
    holders: Vec<Arc<dyn RegistrableMemory>>,
    q: &Quarantine<StdSync, Box<dyn Send + 'static>>,
) {
    let bytes = holders.iter().map(|h| h.len() as u64).sum();
    match reap_action(classify(status, flags, 64, 64)) {
        ReapAction::Release => drop(holders),
        ReapAction::Quarantine => q.hold(Box::new(holders), bytes),
    }
}

/// SEAM-09 INV-TR-03, INV-TR-35; SEAM-10 INV-FFI-06/-09 (CT-FFI-09 simulated). DENY: a completion without QUIESCED
/// (withheld, or synthesized by an unproven fence) quarantines the task's holders: after the Region's own reference is
/// gone too, the window is never dropped, so its kernel slot never returns to its pool. ALLOW: a QUIESCED completion
/// releases them, and the window is dropped when the Region's reference goes.
#[test]
fn deny_without_quiesced_the_window_never_returns_allow_with_quiesced() {
    let q = Quarantine::<StdSync, Box<dyn Send + 'static>>::default();
    for (flags, returns) in [(0, false), (CF_QUIESCED, true)] {
        let dropped = Arc::new(AtomicBool::new(false));
        let slot = NativeSlot::new(TestWindow::new(1, 0, dropped.clone())).unwrap();
        let region_ref = Arc::clone(&slot) as Arc<dyn RegistrableMemory>;
        let task_ref = slot as Arc<dyn RegistrableMemory>;
        reap(0, flags, vec![task_ref], &q);
        drop(region_ref); // the Region is dropped (deregistered)
        assert_eq!(dropped.load(Ordering::SeqCst), returns, "flags {flags:#x}");
    }
    assert_eq!(q.len(), 1);
    assert_eq!(q.bytes(), page_size() as u64);
}

/// DENY: a failed task without QUIESCED (a cancel or timeout the device never confirmed) is quarantined too; ALLOW: a
/// failed task with QUIESCED (the device is done with the memory) releases it.
#[test]
fn a_failure_returns_the_window_only_with_quiesced() {
    let q = Quarantine::<StdSync, Box<dyn Send + 'static>>::default();
    for (flags, returns) in [(0, false), (CF_QUIESCED, true)] {
        let dropped = Arc::new(AtomicBool::new(false));
        let slot = NativeSlot::new(TestWindow::new(1, 0, dropped.clone())).unwrap();
        reap(-9, flags, vec![slot as Arc<dyn RegistrableMemory>], &q);
        assert_eq!(dropped.load(Ordering::SeqCst), returns, "flags {flags:#x}");
    }
    assert_eq!(q.len(), 1);
}
