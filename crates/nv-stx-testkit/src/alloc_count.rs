//! Test-only counting allocator (SEAM-01 0.18, CT-WS-56; WP-D0-13 slice S0).
//!
//! [`CountingAlloc`] is a [`GlobalAlloc`] that delegates every call to [`System`] and counts, per thread, the
//! allocations made while [`count`] runs. Nothing is counted until a test binary installs it as its own allocator:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOC: nv_stx_testkit::alloc_count::CountingAlloc = nv_stx_testkit::alloc_count::CountingAlloc;
//!
//! let (_, stats) = nv_stx_testkit::alloc_count::count(|| encode_into(&mut buf));
//! assert_eq!(stats.allocs, 0);
//! ```
//!
//! This module is the only `unsafe` in `nv-stx-testkit` (allowlist row, SEAM-01 §3.10). The crate is T layer and a
//! dev-dependency only, so no release artifact links it.
//!
//! **Counts are per thread.** Another thread's allocations are never counted, so the parallel test harness stays
//! quiet. A multi-threaded async runtime that moves a task between threads therefore undercounts: measure a
//! synchronous closure, or run inside a `current_thread` runtime.
//!
//! The counters are `const`-initialised thread-locals of `Cell` types, which have no destructor. They register
//! nothing, so the allocator never allocates or recurses through them, and they are read with `try_with`, so
//! thread teardown never panics inside an allocation.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

/// What [`count`] observed on the calling thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocStats {
    /// `alloc` and `alloc_zeroed` calls.
    pub allocs: u64,
    /// `realloc` calls.
    pub reallocs: u64,
    /// Bytes requested by those calls (a `realloc` counts its new size).
    pub bytes: u64,
}

/// The counting allocator. Install it with `#[global_allocator]` in a test binary.
#[derive(Debug, Clone, Copy, Default)]
pub struct CountingAlloc;

fn bump(calls: &'static std::thread::LocalKey<Cell<u64>>, size: usize) {
    let active = ACTIVE.try_with(Cell::get).unwrap_or(false);
    if !active {
        return;
    }
    let _ = calls.try_with(|c| c.set(c.get().saturating_add(1)));
    let _ = BYTES.try_with(|b| b.set(b.get().saturating_add(size as u64)));
}

fn snapshot() -> AllocStats {
    AllocStats {
        allocs: ALLOCS.try_with(Cell::get).unwrap_or(0),
        reallocs: REALLOCS.try_with(Cell::get).unwrap_or(0),
        bytes: BYTES.try_with(Cell::get).unwrap_or(0),
    }
}

fn restore(s: AllocStats) {
    let _ = ALLOCS.try_with(|c| c.set(s.allocs));
    let _ = REALLOCS.try_with(|c| c.set(s.reallocs));
    let _ = BYTES.try_with(|c| c.set(s.bytes));
}

/// Runs `f` and returns its result with the allocations the calling thread made while it ran.
///
/// Nesting is supported: an inner `count` reports only its own allocations, and the outer one includes them. If no
/// [`CountingAlloc`] is installed as the global allocator, every count is zero, so a caller asserting "zero
/// allocations" must also assert a positive control in the same binary (CT-WS-56 does).
pub fn count<R>(f: impl FnOnce() -> R) -> (R, AllocStats) {
    let was_active = ACTIVE.try_with(Cell::get).unwrap_or(false);
    let outer = snapshot();
    restore(AllocStats::default());
    let _ = ACTIVE.try_with(|a| a.set(true));
    let r = f();
    let _ = ACTIVE.try_with(|a| a.set(was_active));
    let inner = snapshot();
    restore(AllocStats {
        allocs: outer.allocs.saturating_add(inner.allocs),
        reallocs: outer.reallocs.saturating_add(inner.reallocs),
        bytes: outer.bytes.saturating_add(inner.bytes),
    });
    (r, inner)
}

// SAFETY:
//   ownership: every method forwards its pointer and layout unchanged to `System`, which owns the memory; this
//     type keeps no pointer and frees nothing itself.
//   bounds: the layout `System` receives is exactly the caller's, so `System` meets the `GlobalAlloc` size and
//     alignment contract; the counters read only `layout.size()` / `new_size`.
//   aliasing: no memory is read or written here; the counters are thread-local `Cell`s, touched only by their thread.
//   lifetime: the counters are `const`-initialised with no destructor, so they never allocate or register a TLS
//     destructor (no recursion into the allocator), and `try_with` makes them safe to touch during thread teardown.
unsafe impl GlobalAlloc for CountingAlloc {
    /// # Safety
    /// As [`GlobalAlloc::alloc`]: `layout` has a non-zero size.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump(&ALLOCS, layout.size());
        // SAFETY:
        //   ownership: the returned block belongs to the caller, as `System::alloc` defines.
        //   bounds: `layout` is the caller's, forwarded unchanged, so its non-zero-size precondition carries over.
        //   aliasing: a fresh allocation aliases nothing.
        //   lifetime: valid until the caller passes it to `dealloc` with the same layout.
        unsafe { System.alloc(layout) }
    }

    /// # Safety
    /// As [`GlobalAlloc::alloc_zeroed`]: `layout` has a non-zero size.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        bump(&ALLOCS, layout.size());
        // SAFETY:
        //   ownership: the returned block belongs to the caller, as `System::alloc_zeroed` defines.
        //   bounds: `layout` is the caller's, forwarded unchanged, so its non-zero-size precondition carries over.
        //   aliasing: a fresh allocation aliases nothing.
        //   lifetime: valid until the caller passes it to `dealloc` with the same layout.
        unsafe { System.alloc_zeroed(layout) }
    }

    /// # Safety
    /// As [`GlobalAlloc::dealloc`]: `ptr` came from this allocator with this `layout`.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY:
        //   ownership: every block this allocator hands out comes from `System`, so `System` may free it.
        //   bounds: `ptr` and `layout` are the caller's, forwarded unchanged; the caller guarantees they match the
        //     allocation.
        //   aliasing: the caller guarantees no live reference into the block remains.
        //   lifetime: the block ends here; nothing in this module keeps the pointer.
        unsafe { System.dealloc(ptr, layout) }
    }

    /// # Safety
    /// As [`GlobalAlloc::realloc`]: `ptr` came from this allocator with `layout`, and `new_size` is valid for it.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        bump(&REALLOCS, new_size);
        // SAFETY:
        //   ownership: the block came from `System` (every allocation here does), so `System` may resize it; the
        //     result belongs to the caller.
        //   bounds: `ptr`, `layout` and `new_size` are the caller's, forwarded unchanged, so the caller's
        //     `GlobalAlloc::realloc` preconditions carry over.
        //   aliasing: the caller guarantees no live reference into the old block remains.
        //   lifetime: the old block ends on success; the new one lives until it is passed to `dealloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}
