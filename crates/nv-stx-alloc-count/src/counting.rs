//! The counting allocator and its per-thread counters (SEAM-01 0.18, CT-WS-56). The crate's only `unsafe`.
//!
//! **Counts are per thread.** Another thread's allocations are never counted, so the parallel test harness stays
//! quiet. A multi-threaded async runtime that moves a task between threads therefore undercounts: measure a
//! synchronous closure, or run inside a `current_thread` runtime.
//!
//! The counters are `const`-initialised thread-locals of `Cell` types, which have no destructor. They register
//! nothing, so the allocator never allocates or recurses through them, and they are read with `try_with`, so
//! thread teardown never panics inside an allocation. This relies on the platform's native thread-local storage
//! (Linux, the only target), where a `const`-initialised, destructor-free thread-local is a plain TLS slot; on a
//! target that emulates TLS with a heap-allocated key, the first access could allocate.
//!
//! A panic inside `count`'s closure restores the enclosing scope (a drop guard), so counting is not left on and an
//! outer `count` keeps its totals.
//!
//! **The peak (`peak_bytes`, SEAM-01 0.59)** is the high-water mark of the calling thread's *requested* live bytes
//! during the scope: `alloc` and `alloc_zeroed` add their size, `dealloc` subtracts it, and `realloc` adds the new
//! size, takes the peak, then subtracts the old size (a moving `realloc` holds both blocks at once, so this is an
//! upper bound for it). It is an upper bound on requested bytes, not the allocator's real footprint: size classes,
//! allocator metadata, other threads, foreign heaps (a C library's `malloc`) and kernel buffers are not measured, and
//! it is never RSS. The live count starts at 0 when the scope opens and never goes below 0: freeing a block the
//! scope inherited lowers the live count to at most 0, so it cannot push the peak below what the scope itself
//! reached (free 8 KiB inherited, then allocate 4 KiB: the peak is 4096). A scope that frees inherited blocks while
//! its own are live can therefore under-count; a measurement keeps every object allocated before the scope alive
//! past it. A nested scope rolls up as `outer.peak = max(outer.peak, outer live at the inner open + inner.peak)`.
//!
//! **Attribution (SEAM-01 0.59).** Inside a `count` scope, [`attribute`] marks the code it runs as one owner, such
//! as a third-party library a test calls into, so a peak can be split by owner, not guessed as total minus the rest.
//! Every block is charged to the side that allocated it: `attributed_peak_bytes` is the high-water mark of the
//! attributed side's live bytes and `other_peak_bytes` that of the rest, each an upper bound like `peak_bytes`. The
//! two peaks need not fall at the same instant, so `peak_bytes ≤ attributed_peak_bytes + other_peak_bytes`. The
//! allocator keeps no per-block owner, so a free is charged to the side running when it happens. The split is exact
//! only when every block is freed on the side that allocated it. The evidence for that is
//! `attributed_live_bytes == 0` at the end (no attributed block outlived the scope or was freed on the other side)
//! with `attribution_underflows == 0` (no attributed free exceeded the attributed live bytes). A measurement asserts
//! both, or its split is NO DATA.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<u64> = const { Cell::new(0) };
    static PEAK: Cell<u64> = const { Cell::new(0) };
    // attribution (SEAM-01 0.59): which side runs now, and each side's live bytes and peak
    static MARK: Cell<bool> = const { Cell::new(false) };
    static LIVE_A: Cell<u64> = const { Cell::new(0) };
    static PEAK_A: Cell<u64> = const { Cell::new(0) };
    static LIVE_O: Cell<u64> = const { Cell::new(0) };
    static PEAK_O: Cell<u64> = const { Cell::new(0) };
    static UNDER: Cell<u64> = const { Cell::new(0) };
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
    /// The high-water mark of requested live bytes during the scope (module docs: an upper bound on requested
    /// bytes, never the allocator's footprint or RSS).
    pub peak_bytes: u64,
    /// The high-water mark of the live bytes allocated inside [`attribute`] (module docs, "Attribution").
    pub attributed_peak_bytes: u64,
    /// The high-water mark of the live bytes allocated outside [`attribute`].
    pub other_peak_bytes: u64,
    /// Attributed bytes still live when the scope ended; 0 when every attributed block was freed inside
    /// [`attribute`].
    pub attributed_live_bytes: u64,
    /// Frees inside [`attribute`] that exceeded the attributed live bytes, which means a block allocated outside was
    /// freed inside.
    pub attribution_underflows: u64,
}

/// Adds `size` to the live count and raises the peak to it, when counting is on.
fn grow(size: usize) {
    if !ACTIVE.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    let live = LIVE
        .try_with(|l| {
            let v = l.get().saturating_add(size as u64);
            l.set(v);
            v
        })
        .unwrap_or(0);
    let _ = PEAK.try_with(|p| p.set(p.get().max(live)));
    let (side, peak) = if marked() {
        (&LIVE_A, &PEAK_A)
    } else {
        (&LIVE_O, &PEAK_O)
    };
    let side_live = side
        .try_with(|l| {
            let v = l.get().saturating_add(size as u64);
            l.set(v);
            v
        })
        .unwrap_or(0);
    let _ = peak.try_with(|p| p.set(p.get().max(side_live)));
}

/// Subtracts `size` from the live count, never below 0, when counting is on.
fn shrink(size: usize) {
    if !ACTIVE.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    let _ = LIVE.try_with(|l| l.set(l.get().saturating_sub(size as u64)));
    if marked() {
        let _ = LIVE_A.try_with(|l| {
            if l.get() < size as u64 {
                // a block the attributed side did not allocate is freed inside `attribute`
                let _ = UNDER.try_with(|u| u.set(u.get().saturating_add(1)));
            }
            l.set(l.get().saturating_sub(size as u64));
        });
    } else {
        // the other side also frees blocks the scope inherited, as the total does
        let _ = LIVE_O.try_with(|l| l.set(l.get().saturating_sub(size as u64)));
    }
}

fn marked() -> bool {
    MARK.try_with(Cell::get).unwrap_or(false)
}

/// Runs `f` with its allocations charged to the attributed side of every enclosing [`count`] scope (module docs,
/// "Attribution"). Outside a `count` scope it only runs `f`. Nesting `attribute` calls is allowed. A panic in `f`
/// restores the previous side.
pub fn attribute<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = MARK.try_with(|m| m.set(self.0));
        }
    }
    let _restore = Restore(marked());
    let _ = MARK.try_with(|m| m.set(true));
    f()
}

/// The counting allocator. Install it with `#[global_allocator]` in a test or benchmark binary.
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
        peak_bytes: PEAK.try_with(Cell::get).unwrap_or(0),
        attributed_peak_bytes: PEAK_A.try_with(Cell::get).unwrap_or(0),
        other_peak_bytes: PEAK_O.try_with(Cell::get).unwrap_or(0),
        attributed_live_bytes: LIVE_A.try_with(Cell::get).unwrap_or(0),
        attribution_underflows: UNDER.try_with(Cell::get).unwrap_or(0),
    }
}

/// The live counts: the total, the attributed side and the other side.
#[derive(Clone, Copy, Default)]
struct Live {
    total: u64,
    attributed: u64,
    other: u64,
}

fn live() -> Live {
    Live {
        total: LIVE.try_with(Cell::get).unwrap_or(0),
        attributed: LIVE_A.try_with(Cell::get).unwrap_or(0),
        other: LIVE_O.try_with(Cell::get).unwrap_or(0),
    }
}

/// Sets every counter; the live counts come from `live` (`s.attributed_live_bytes` is read back from `LIVE_A`).
fn restore(s: AllocStats, live: Live) {
    let _ = ALLOCS.try_with(|c| c.set(s.allocs));
    let _ = REALLOCS.try_with(|c| c.set(s.reallocs));
    let _ = BYTES.try_with(|c| c.set(s.bytes));
    let _ = PEAK.try_with(|c| c.set(s.peak_bytes));
    let _ = PEAK_A.try_with(|c| c.set(s.attributed_peak_bytes));
    let _ = PEAK_O.try_with(|c| c.set(s.other_peak_bytes));
    let _ = UNDER.try_with(|c| c.set(s.attribution_underflows));
    let _ = LIVE.try_with(|c| c.set(live.total));
    let _ = LIVE_A.try_with(|c| c.set(live.attributed));
    let _ = LIVE_O.try_with(|c| c.set(live.other));
}

/// Runs `f` and returns its result with the allocations the calling thread made while it ran.
///
/// Nesting is supported: an inner `count` reports only its own allocations, and the outer one includes them. If no
/// [`CountingAlloc`] is installed as the global allocator, every count is zero, so a caller asserting "zero
/// allocations" must also assert a positive control in the same binary (CT-WS-56 does).
pub fn count<R>(f: impl FnOnce() -> R) -> (R, AllocStats) {
    let guard = Scope::enter();
    let r = f();
    let inner = guard.exit();
    (r, inner)
}

/// Restores the enclosing scope's flag and counts when dropped, so a panic inside `count`'s closure neither leaves
/// counting switched on nor loses an outer `count`'s totals.
struct Scope {
    was_active: bool,
    outer: AllocStats,
    outer_live: Live,
    done: bool,
}

impl Scope {
    fn enter() -> Self {
        let was_active = ACTIVE.try_with(Cell::get).unwrap_or(false);
        let outer = snapshot();
        let outer_live = live();
        restore(AllocStats::default(), Live::default());
        let _ = ACTIVE.try_with(|a| a.set(true));
        Self {
            was_active,
            outer,
            outer_live,
            done: false,
        }
    }

    /// Ends the scope and returns what it counted; the outer scope's totals then include it.
    fn exit(mut self) -> AllocStats {
        self.done = true;
        self.close()
    }

    fn close(&self) -> AllocStats {
        let _ = ACTIVE.try_with(|a| a.set(self.was_active));
        let inner = snapshot();
        let inner_live = live();
        restore(
            AllocStats {
                allocs: self.outer.allocs.saturating_add(inner.allocs),
                reallocs: self.outer.reallocs.saturating_add(inner.reallocs),
                bytes: self.outer.bytes.saturating_add(inner.bytes),
                // the inner scope's peak sits on top of what the outer scope held when the inner one opened
                peak_bytes: self
                    .outer
                    .peak_bytes
                    .max(self.outer_live.total.saturating_add(inner.peak_bytes)),
                // each side rolls up the same way, on its own live bytes
                attributed_peak_bytes: self.outer.attributed_peak_bytes.max(
                    self.outer_live
                        .attributed
                        .saturating_add(inner.attributed_peak_bytes),
                ),
                other_peak_bytes: self
                    .outer
                    .other_peak_bytes
                    .max(self.outer_live.other.saturating_add(inner.other_peak_bytes)),
                attributed_live_bytes: 0,
                attribution_underflows: self
                    .outer
                    .attribution_underflows
                    .saturating_add(inner.attribution_underflows),
            },
            Live {
                total: self.outer_live.total.saturating_add(inner_live.total),
                attributed: self
                    .outer_live
                    .attributed
                    .saturating_add(inner_live.attributed),
                other: self.outer_live.other.saturating_add(inner_live.other),
            },
        );
        inner
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if !self.done {
            // unwinding out of the closure: restore the enclosing scope, discarding nothing it had counted
            let _ = self.close();
        }
    }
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
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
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
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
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
        unsafe { System.dealloc(ptr, layout) };
        shrink(layout.size());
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
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            // the new size first, then the peak, then the old size: a moving realloc holds both blocks at once
            grow(new_size);
            shrink(layout.size());
        }
        p
    }
}
