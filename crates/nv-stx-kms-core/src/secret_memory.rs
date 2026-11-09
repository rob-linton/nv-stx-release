//! Locked, non-dumpable secret arena (SEAM-22 §3.1 `secret_memory.rs`, INV-KMS-31; SEAM-15 INV-KEY-12, §3.16).
//!
//! The only module of `nv-stx-kms-core` allowed to use `unsafe` (`schemas/workspace/unsafe-allowlist.toml`). Every
//! `unsafe` block states its ownership, bounds, aliasing and lifetime argument (SEAM-01 §3.10).
//!
//! * One anonymous private mapping per arena, `mlock`ed and marked `MADV_DONTDUMP`. Either call failing makes
//!   [`SecretArena::new`] fail: there is never an unlocked or dumpable fallback (fail closed).
//! * Fixed-size slots. A [`SecretSlot`] owns exactly one slot; it is `!Clone`, its `Debug` is redacted and it has no
//!   `as_bytes()`: bytes are reached only inside [`SecretSlot::fill`] and [`SecretSlot::expose`] closures.
//! * Slots are zeroized (volatile, `zeroize`) when a handle drops and again before reuse; the whole region is
//!   zeroized, unlocked and unmapped when the arena and its last slot are gone.
//!
//! SEAM-15 OD-KEY-07 (open, default (b)) would move this module into a shared restricted `nv-stx-secret-mem` crate used
//! by `nv-stx-kms-core` and `nv-stx-kms-client`; until that SEAM-01 change lands, the arena lives here, the home SEAM-01
//! allowlists today. Linux only: on other targets [`SecretArena::new`] returns [`ArenaError::Unsupported`].

use core::fmt;
use std::sync::{Arc, Mutex};

/// Arena errors. None carries secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArenaError {
    /// Zero slot length, or a capacity smaller than one slot.
    BadSize,
    /// The anonymous mapping could not be created.
    MapFailed,
    /// `mlock` failed (for example `RLIMIT_MEMLOCK`); the arena is refused rather than left swappable.
    LockFailed,
    /// `madvise(MADV_DONTDUMP)` failed; the arena is refused rather than left in core dumps.
    DontDumpFailed,
    /// The target has no locked, non-dumpable memory support in this module.
    Unsupported,
    /// Every slot is in use.
    Exhausted,
    /// The free list's lock was poisoned by a panic elsewhere.
    Poisoned,
}

impl fmt::Display for ArenaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ArenaError::BadSize => "secret arena: bad size",
            ArenaError::MapFailed => "secret arena: mapping failed",
            ArenaError::LockFailed => {
                "secret arena: mlock failed (memlock limit?); refusing unlocked memory"
            }
            ArenaError::DontDumpFailed => {
                "secret arena: MADV_DONTDUMP failed; refusing dumpable memory"
            }
            ArenaError::Unsupported => "secret arena: unsupported on this target",
            ArenaError::Exhausted => "secret arena: no free slot",
            ArenaError::Poisoned => "secret arena: free list poisoned",
        })
    }
}

impl std::error::Error for ArenaError {}

#[cfg(target_os = "linux")]
mod region {
    use core::ffi::c_void;
    use core::ptr::NonNull;

    use rustix::mm::{Advice, MapFlags, ProtFlags};
    use zeroize::Zeroize;

    use super::ArenaError;

    /// An owned, page-aligned anonymous mapping. Only [`Region`] maps, unmaps and hands out slices of it.
    pub(super) struct Region {
        base: NonNull<u8>,
        len: usize,
        locked: bool,
        /// Set once `new` returns the region: from then on slots can be filled, so `Drop` must zeroize it. A region
        /// refused inside `new` (mlock or madvise failed) never left `new`, never held a byte and is not zeroized:
        /// writing it would fault in every page of a mapping the kernel just refused to lock.
        handed_out: bool,
    }

    /// Test hook: what the last `Region::drop` on this thread did.
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct DropTrace {
        pub(super) len: usize,
        pub(super) zeroized: bool,
        /// Whether every byte read zero just before the unmap (checked only when `zeroized`).
        pub(super) zero_at_unmap: bool,
    }

    #[cfg(test)]
    thread_local! {
        pub(super) static LAST_DROP: core::cell::Cell<Option<DropTrace>> =
            const { core::cell::Cell::new(None) };
    }

    // SAFETY:
    //   ownership: `Region` exclusively owns the mapping `base..base+len`; nothing else maps or unmaps it.
    //   bounds: no access happens here; slice accessors below check bounds.
    //   aliasing: sending the owner to another thread moves the only handle; no thread-local state is involved.
    //   lifetime: the mapping lives until `Region::drop`, which runs exactly once.
    unsafe impl Send for Region {}
    // SAFETY:
    //   ownership: shared references to `Region` only read `base`/`len`; mutation of bytes goes through `slice_mut`,
    //     whose callers own disjoint slot ranges (one `SecretSlot` per slot index).
    //   bounds: `slice`/`slice_mut` reject ranges outside `0..len`.
    //   aliasing: disjoint slot ranges are never borrowed mutably by two handles at once (slot ownership).
    //   lifetime: shared references cannot outlive the `Region` that `Drop` unmaps.
    unsafe impl Sync for Region {}

    impl Region {
        /// Maps `len` bytes (a multiple of the page size), then locks it and excludes it from core dumps.
        pub(super) fn new(len: usize) -> Result<Region, ArenaError> {
            // SAFETY:
            //   ownership: a fresh anonymous private mapping is created and owned by the returned `Region`.
            //   bounds: `len` is a non-zero multiple of the page size (checked by the caller).
            //   aliasing: the kernel returns new pages no other mapping refers to (null hint, no MAP_FIXED).
            //   lifetime: the mapping is released only by `Region::drop`.
            let ptr = unsafe {
                rustix::mm::mmap_anonymous(
                    core::ptr::null_mut(),
                    len,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
            }
            .map_err(|_| ArenaError::MapFailed)?;
            let base = NonNull::new(ptr.cast::<u8>()).ok_or(ArenaError::MapFailed)?;
            let mut region = Region {
                base,
                len,
                locked: false,
                handed_out: false,
            };
            // SEAM-22 INV-KMS-31: locked or refused; never an unlocked fallback.
            // SAFETY:
            //   ownership: `region` owns `base..base+len`, freshly mapped above.
            //   bounds: exactly the mapped range is locked.
            //   aliasing: `mlock` only changes page residency; no Rust reference to the bytes exists yet.
            //   lifetime: the range stays mapped until `region` drops, which also unlocks it.
            unsafe { rustix::mm::mlock(region.base.as_ptr().cast::<c_void>(), len) }
                .map_err(|_| ArenaError::LockFailed)?;
            region.locked = true;
            // SEAM-22 INV-KMS-31: excluded from core dumps or refused.
            // SAFETY:
            //   ownership: `region` owns the advised range.
            //   bounds: exactly the mapped range is advised.
            //   aliasing: `madvise` changes only the dump flag of the pages; no reference exists yet.
            //   lifetime: the range stays mapped until `region` drops.
            unsafe {
                rustix::mm::madvise(
                    region.base.as_ptr().cast::<c_void>(),
                    len,
                    Advice::LinuxDontDump,
                )
            }
            .map_err(|_| ArenaError::DontDumpFailed)?;
            // SEAM-22 INV-KMS-31: every region that leaves `new` can hold secrets and is zeroized on drop.
            region.handed_out = true;
            Ok(region)
        }

        /// Runs `f` on bytes `off..off+n` as a mutable slice that cannot escape the call; `None` when out of range.
        ///
        /// Callers own the range exclusively: one `SecretSlot` per slot index, or the region's own `Drop`.
        pub(super) fn with_mut<R>(
            &self,
            off: usize,
            n: usize,
            f: impl FnOnce(&mut [u8]) -> R,
        ) -> Option<R> {
            let end = off.checked_add(n)?;
            if end > self.len {
                return None;
            }
            let ptr = self.base.as_ptr().wrapping_add(off);
            // SAFETY:
            //   ownership: the range belongs to this mapping, and the caller owns that slot exclusively.
            //   bounds: `off + n <= len` was checked above; the mapping is readable and writable.
            //   aliasing: slot ownership guarantees no other live reference to this range during the call.
            //   lifetime: the slice exists only for the duration of `f` and cannot escape it.
            let slice = unsafe { core::slice::from_raw_parts_mut(ptr, n) };
            Some(f(slice))
        }

        /// Runs `f` on bytes `off..off+n` as a shared slice that cannot escape the call; `None` when out of range.
        pub(super) fn with<R>(
            &self,
            off: usize,
            n: usize,
            f: impl FnOnce(&[u8]) -> R,
        ) -> Option<R> {
            let end = off.checked_add(n)?;
            if end > self.len {
                return None;
            }
            let ptr = self.base.as_ptr().wrapping_add(off).cast_const();
            // SAFETY:
            //   ownership: the range belongs to this mapping.
            //   bounds: `off + n <= len` was checked above; the mapping is readable.
            //   aliasing: shared reads of an owned or free slot while no mutable access to it runs (slot ownership).
            //   lifetime: the slice exists only for the duration of `f` and cannot escape it.
            let slice = unsafe { core::slice::from_raw_parts(ptr, n) };
            Some(f(slice))
        }

        /// Address range `[start, end)` of the mapping (tests read `/proc/self/smaps` for it).
        #[cfg(test)]
        pub(super) fn range(&self) -> (usize, usize) {
            let start = self.base.as_ptr() as usize;
            (start, start.saturating_add(self.len))
        }
    }

    impl Drop for Region {
        fn drop(&mut self) {
            // SEAM-22 INV-KMS-31: a handed-out region is zeroized whole before it is released.
            if self.handed_out {
                let _ = self.with_mut(0, self.len, |all| all.zeroize());
            }
            #[cfg(test)]
            {
                let zero_at_unmap = self.handed_out
                    && self.with(0, self.len, |all| all.iter().all(|&b| b == 0)) == Some(true);
                LAST_DROP.with(|t| {
                    t.set(Some(DropTrace {
                        len: self.len,
                        zeroized: self.handed_out,
                        zero_at_unmap,
                    }))
                });
            }
            if self.locked {
                let base = self.base.as_ptr().cast::<c_void>();
                // SAFETY:
                //   ownership: `self` owns the locked range, locked once in `new`.
                //   bounds: exactly the mapped range.
                //   aliasing: the zeroizing borrow above has ended; no reference remains.
                //   lifetime: the mapping still exists; it is unmapped right after.
                let _unlocked = unsafe { rustix::mm::munlock(base, self.len) };
            }
            // SAFETY:
            //   ownership: `self` owns the mapping and this is its only release (drop runs once).
            //   bounds: exactly the range returned by `mmap_anonymous`.
            //   aliasing: no reference into the mapping remains (all slices borrowed `self`).
            //   lifetime: the mapping ends here; `self` is never used again.
            let _ = unsafe { rustix::mm::munmap(self.base.as_ptr().cast::<c_void>(), self.len) };
        }
    }
}

#[cfg(target_os = "linux")]
struct Inner {
    region: region::Region,
    slot_len: usize,
    slots: usize,
    free: Mutex<Vec<usize>>,
}

/// A locked, non-dumpable arena of fixed-size secret slots.
pub struct SecretArena {
    #[cfg(target_os = "linux")]
    inner: Arc<Inner>,
}

impl fmt::Debug for SecretArena {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("SecretArena");
        #[cfg(target_os = "linux")]
        d.field("slot_len", &self.inner.slot_len)
            .field("slots", &self.inner.slots);
        d.finish_non_exhaustive()
    }
}

/// One owned secret slot. `!Clone`; `Debug` is redacted; zeroized on drop.
pub struct SecretSlot {
    #[cfg(target_os = "linux")]
    inner: Arc<Inner>,
    #[cfg(target_os = "linux")]
    index: usize,
}

impl fmt::Debug for SecretSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-15 INV-KEY-12: secret bytes are never printed.
        f.write_str("SecretSlot(<redacted>)")
    }
}

// SEAM-18 INV-TEL-07: arena key bytes have no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for SecretSlot {}

#[cfg(target_os = "linux")]
impl SecretArena {
    /// Creates an arena of `capacity` bytes divided into slots of `slot_len` bytes (the mapping is rounded up to whole
    /// pages). Fails closed if the memory cannot be locked or excluded from dumps.
    pub fn new(capacity: usize, slot_len: usize) -> Result<SecretArena, ArenaError> {
        if slot_len == 0 || capacity < slot_len {
            return Err(ArenaError::BadSize);
        }
        let slots = capacity / slot_len;
        let used = slots.checked_mul(slot_len).ok_or(ArenaError::BadSize)?;
        let page = rustix::param::page_size();
        let len = used.checked_add(page - 1).ok_or(ArenaError::BadSize)? / page * page;
        let region = region::Region::new(len)?;
        Ok(SecretArena {
            inner: Arc::new(Inner {
                region,
                slot_len,
                slots,
                free: Mutex::new((0..slots).rev().collect()),
            }),
        })
    }

    /// Takes a free slot, zeroized before it is handed out.
    pub fn alloc(&self) -> Result<SecretSlot, ArenaError> {
        let index = self
            .inner
            .free
            .lock()
            .map_err(|_| ArenaError::Poisoned)?
            .pop()
            .ok_or(ArenaError::Exhausted)?;
        let slot = SecretSlot {
            inner: Arc::clone(&self.inner),
            index,
        };
        // SEAM-15 INV-KEY-12: zeroized again before reuse.
        slot.zeroize_in_place();
        Ok(slot)
    }

    /// Slot length in bytes.
    pub fn slot_len(&self) -> usize {
        self.inner.slot_len
    }

    /// Number of slots.
    pub fn slots(&self) -> usize {
        self.inner.slots
    }

    /// Free slots right now.
    pub fn available(&self) -> Result<usize, ArenaError> {
        Ok(self
            .inner
            .free
            .lock()
            .map_err(|_| ArenaError::Poisoned)?
            .len())
    }

    /// Test hook: the raw bytes of slot `index` (only meaningful for a free slot).
    #[cfg(test)]
    fn raw_slot(&self, index: usize) -> Vec<u8> {
        let off = index.saturating_mul(self.inner.slot_len);
        self.inner
            .region
            .with(off, self.inner.slot_len, <[u8]>::to_vec)
            .unwrap_or_default()
    }
}

#[cfg(not(target_os = "linux"))]
impl SecretArena {
    /// Unsupported off Linux: no locked, non-dumpable memory here.
    pub fn new(_capacity: usize, _slot_len: usize) -> Result<SecretArena, ArenaError> {
        Err(ArenaError::Unsupported)
    }
    /// Unsupported off Linux.
    pub fn alloc(&self) -> Result<SecretSlot, ArenaError> {
        Err(ArenaError::Unsupported)
    }
}

#[cfg(target_os = "linux")]
impl SecretSlot {
    fn offset(&self) -> usize {
        self.index.saturating_mul(self.inner.slot_len)
    }

    fn zeroize_in_place(&self) {
        use zeroize::Zeroize;
        let _ = self
            .inner
            .region
            .with_mut(self.offset(), self.inner.slot_len, |s| s.zeroize());
    }

    /// Writes into the slot: `f` receives exactly `slot_len` bytes (zeroed on allocation).
    pub fn fill<R>(&mut self, f: impl FnOnce(&mut [u8]) -> R) -> Option<R> {
        self.inner
            .region
            .with_mut(self.offset(), self.inner.slot_len, f)
    }

    /// Reads the slot: `f` receives exactly `slot_len` bytes; nothing else exposes them.
    pub fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.inner
            .region
            .with(self.offset(), self.inner.slot_len, f)
    }
}

#[cfg(target_os = "linux")]
impl Drop for SecretSlot {
    fn drop(&mut self) {
        // SEAM-22 INV-KMS-31: zeroized on evict/removal before the slot returns to the free list.
        self.zeroize_in_place();
        if let Ok(mut free) = self.inner.free.lock() {
            free.push(self.index);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// VmFlags of the smaps entry starting at `start`.
    /// VmFlags of the smaps entry that contains `addr` (the kernel may merge the mapping with an adjacent one that has
    /// identical flags, so the entry need not start at `addr`).
    fn vm_flags(addr: usize) -> Option<String> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
        let mut in_entry = false;
        for line in smaps.lines() {
            if let Some((range, _)) = line.split_once(' ')
                && let Some((a, b)) = range.split_once('-')
                && !a.is_empty()
                && a.chars().all(|c| c.is_ascii_hexdigit())
                && b.chars().all(|c| c.is_ascii_hexdigit())
            {
                in_entry = match (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) {
                    (Ok(s), Ok(e)) => s <= addr && addr < e,
                    _ => false,
                };
                continue;
            }
            if in_entry && let Some(flags) = line.strip_prefix("VmFlags:") {
                return Some(flags.to_string());
            }
        }
        None
    }

    #[test]
    fn arena_pages_locked_and_not_dumpable() {
        let arena = SecretArena::new(64 * 1024, 64).unwrap();
        let (start, end) = arena.inner.region.range();
        let flags =
            vm_flags(start).unwrap_or_else(|| panic!("arena {start:#x}-{end:#x} not in smaps"));
        let words: Vec<&str> = flags.split_whitespace().collect();
        assert!(words.contains(&"lo"), "arena not locked: {flags}");
        assert!(words.contains(&"dd"), "arena dumpable: {flags}");
        // Falsification: a plain anonymous mapping (no mlock, no madvise) shows neither flag.
        // SAFETY:
        //   ownership: a fresh private mapping owned by this test and released below.
        //   bounds: one page.
        //   aliasing: no reference into it is created.
        //   lifetime: unmapped before the test returns.
        let plain = unsafe {
            rustix::mm::mmap_anonymous(
                core::ptr::null_mut(),
                4096,
                rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
                rustix::mm::MapFlags::PRIVATE,
            )
        }
        .unwrap();
        let pf = vm_flags(plain as usize).expect("plain mapping in smaps");
        let pw: Vec<&str> = pf.split_whitespace().collect();
        assert!(
            !pw.contains(&"dd") && !pw.contains(&"lo"),
            "control mapping flags: {pf}"
        );
        // SAFETY:
        //   ownership: the test's own mapping from above, released exactly once.
        //   bounds: the same one page.
        //   aliasing: no reference into it exists.
        //   lifetime: not used after this call.
        unsafe { rustix::mm::munmap(plain, 4096) }.unwrap();
    }

    #[test]
    #[allow(clippy::print_stderr)] // reports why the refusal half could not run on a host without a memlock limit
    fn arena_refuses_beyond_memlock_limit() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        // Plan §7d item 2: the case runs against a soft limit of at most 8 MiB, lowered for this process and restored
        // on drop (lowering the soft limit needs no privilege). The refused arena's drop zeroizes the whole unlocked
        // mapping, so at the x86 builder's 15.5 GiB limit this one test spent 81 s faulting in pages. The other arenas
        // in this crate are at most 64 KiB, so a concurrent test in the same process still fits.
        struct Restore(Rlimit);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = setrlimit(Resource::Memlock, self.0);
            }
        }
        let host = getrlimit(Resource::Memlock);
        let _restore = Restore(host);
        if host.current.is_some_and(|c| c > 8 << 20) {
            setrlimit(
                Resource::Memlock,
                Rlimit {
                    current: Some(8 << 20),
                    maximum: host.maximum,
                },
            )
            .expect("HARNESS: lowering the soft memlock limit needs no privilege");
        }
        let lim = getrlimit(Resource::Memlock);
        let Some(soft) = lim.current else {
            eprintln!("memlock limit unlimited here; the refusal half cannot be exercised");
            return;
        };
        // DENY: an arena larger than the soft limit is refused, not left unlocked.
        let too_big = usize::try_from(soft).unwrap() + 2 * rustix::param::page_size();
        region::LAST_DROP.with(|t| t.set(None));
        assert_eq!(
            SecretArena::new(too_big, 64).map(|_| ()),
            Err(ArenaError::LockFailed)
        );
        // The refused region never held a byte: it is unmapped without being written (zeroizing it faulted in the
        // whole mapping, 82 s on a 15.5 GiB memlock limit).
        let trace = region::LAST_DROP
            .with(std::cell::Cell::get)
            .expect("refused region dropped");
        assert!(trace.len >= too_big - 64, "{trace:?}");
        assert!(!trace.zeroized, "refused region was zeroized: {trace:?}");
        // PRESERVE: an arena well within the limit succeeds (64 KiB: hosts with multi-GB limits must not lock and
        // zeroize gigabytes in a unit test).
        assert!(
            usize::try_from(soft).unwrap() > 128 * 1024,
            "memlock limit {soft} too small for the case"
        );
        assert!(SecretArena::new(64 * 1024, 64).is_ok());
    }

    #[test]
    fn slot_zeroized_on_drop_and_before_reuse() {
        let arena = SecretArena::new(4096, 64).unwrap();
        let mut s = arena.alloc().unwrap();
        let idx = s.index;
        s.fill(|b| b.copy_from_slice(&[0xA5; 64])).unwrap();
        assert_eq!(s.expose(|b| b.to_vec()).unwrap(), vec![0xA5; 64]);
        drop(s);
        assert_eq!(
            arena.raw_slot(idx),
            vec![0; 64],
            "slot not zeroized on drop"
        );
        // The freed slot is the next one handed out, and it starts zeroed.
        let again = arena.alloc().unwrap();
        assert_eq!(again.index, idx);
        assert_eq!(again.expose(|b| b.iter().all(|&x| x == 0)), Some(true));
    }

    #[test]
    fn handed_out_region_zeroized_on_drop() {
        let arena = SecretArena::new(8192, 64).unwrap();
        let slot = arena.alloc().unwrap();
        // Secret bytes in slots no live handle owns (the second page), which no slot drop wipes, so only the
        // region's own drop can clear them.
        assert_eq!(
            arena
                .inner
                .region
                .with_mut(4096, 4096, |b| b.fill(0xA5))
                .map(|()| arena.raw_slot(64)),
            Some(vec![0xA5; 64])
        );
        drop(slot);
        region::LAST_DROP.with(|t| t.set(None));
        drop(arena);
        let trace = region::LAST_DROP
            .with(std::cell::Cell::get)
            .expect("region dropped with the arena");
        assert_eq!(
            trace,
            region::DropTrace {
                len: 8192,
                zeroized: true,
                zero_at_unmap: true
            }
        );
    }

    #[test]
    fn arena_capacity_and_slot_bounds() {
        assert_eq!(
            SecretArena::new(0, 64).map(|_| ()),
            Err(ArenaError::BadSize)
        );
        assert_eq!(
            SecretArena::new(64, 0).map(|_| ()),
            Err(ArenaError::BadSize)
        );
        let arena = SecretArena::new(256, 64).unwrap();
        assert_eq!(arena.slots(), 4);
        let held: Vec<SecretSlot> = (0..4).map(|_| arena.alloc().unwrap()).collect();
        assert_eq!(arena.alloc().map(|_| ()), Err(ArenaError::Exhausted));
        assert_eq!(arena.available().unwrap(), 0);
        drop(held);
        assert_eq!(arena.available().unwrap(), 4);
        let mut s = arena.alloc().unwrap();
        assert_eq!(s.fill(|b| b.len()), Some(64));
    }

    #[test]
    fn debug_is_redacted() {
        let arena = SecretArena::new(4096, 32).unwrap();
        let mut s = arena.alloc().unwrap();
        s.fill(|b| b.copy_from_slice(&[0x42; 32])).unwrap();
        let d = format!("{s:?} {arena:?}");
        assert!(d.contains("redacted"));
        assert!(!d.contains("42, 42") && !d.contains("0x42"));
    }
}
