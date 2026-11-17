//! `native_mem` off card (S4.13 slice 4): a [`NativeSlot`] over nv-stx-transport's [`HeapWindow`] (an owned, page-
//! aligned heap window; `DeviceWindow` is sealed, so a test cannot bring its own), whose drop (its slot would return to
//! its pool) is observed through a `Weak`. The reap tests drive nv-stx-nvidia's own completion decision
//! (`lifecycle::classify`, `reap_action`) and quarantine type, the ones its `Engine` applies to every task's memory
//! holders (engine.rs), with a real `NativeSlot` as the holder. SIMULATED: no shim and no device; CT-FFI-08/-09 on real
//! DOCA engines stay owed to a card run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use std::sync::Weak;

use nv_stx_nvidia::lifecycle::{
    CF_QUIESCED, Quarantine, ReapAction, StdSync, classify, reap_action,
};
use nv_stx_transport::device::HeapWindow;

/// A window of `pages` pages at a page-aligned address plus `skew` bytes.
fn window(pages: usize, skew: usize) -> HeapWindow {
    let page = page_size();
    HeapWindow::new(pages * page, page, skew).unwrap()
}

/// ALLOW: a page-aligned window of whole pages is registrable at its own address and length, and it is dropped (its
/// slot would return to its pool) only when the last `Arc` clone goes.
#[test]
fn a_page_aligned_window_is_registrable_and_lives_until_the_last_clone() {
    let mut w = window(2, 0);
    let expect = w.window();
    let slot = NativeSlot::new(w).unwrap();
    assert_eq!(
        (slot.as_ptr(), RegistrableMemory::len(&*slot)),
        (expect.cast::<u8>(), expect.len())
    );
    let gone: Weak<NativeSlot<HeapWindow>> = Arc::downgrade(&slot);
    let held = Arc::clone(&slot) as Arc<dyn RegistrableMemory>;
    drop(slot);
    assert_eq!(gone.strong_count(), 1, "a clone still holds it");
    drop(held);
    assert_eq!(gone.strong_count(), 0, "dropped with the last clone");
}

/// DENY: a window that does not start on a page, or is not a whole, nonzero number of pages, is refused (and, taken by
/// value, dropped: never registered).
#[test]
fn an_unaligned_window_is_refused() {
    let page = page_size();
    for (pages, skew) in [(1, 64), (0, 0)] {
        assert_eq!(
            NativeSlot::new(window(pages, skew)).err(),
            Some(NativeSlotError::NotPageAligned { page })
        );
    }
    let odd = HeapWindow::new(page + 512, page, 0).unwrap();
    assert_eq!(
        NativeSlot::new(odd).err(),
        Some(NativeSlotError::NotPageAligned { page })
    );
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
        let slot = NativeSlot::new(window(1, 0)).unwrap();
        let gone = Arc::downgrade(&slot);
        let region_ref = Arc::clone(&slot) as Arc<dyn RegistrableMemory>;
        let task_ref = slot as Arc<dyn RegistrableMemory>;
        reap(0, flags, vec![task_ref], &q);
        drop(region_ref); // the Region is dropped (deregistered)
        assert_eq!(gone.strong_count() == 0, returns, "flags {flags:#x}");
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
        let slot = NativeSlot::new(window(1, 0)).unwrap();
        let gone = Arc::downgrade(&slot);
        reap(-9, flags, vec![slot as Arc<dyn RegistrableMemory>], &q);
        assert_eq!(gone.strong_count() == 0, returns, "flags {flags:#x}");
    }
    assert_eq!(q.len(), 1);
}
