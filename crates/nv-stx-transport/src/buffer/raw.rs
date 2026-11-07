//! Allowlisted `unsafe` module `buffer::raw` (schemas/workspace/unsafe-allowlist.toml). Every unsafe block here
//! needs a `// SAFETY:` comment covering ownership, bounds, aliasing and lifetime (INV-WS-04).
//!
//! Behind feature `ipc-relay`: the shared mapping of the lb-owned GET relay pool (operator q44 R-E; SEAM-09 TL-01 on
//! one machine, `local_ipc::relay`). [`PoolMap`] checks the descriptor itself (a regular file, sealed against shrink,
//! grow and seal changes, a whole number of slots within the bound), so no caller can map a pool that could shrink
//! under the mapping (no SIGBUS) or one of a size it did not agree to.

#[cfg(feature = "ipc-relay")]
pub use pool::SlotRead;
#[cfg(feature = "ipc-relay")]
pub(crate) use pool::{POOL_SEALS, PoolMap};

#[cfg(feature = "ipc-relay")]
mod pool {
    use core::ffi::c_void;
    use core::ptr::NonNull;
    use core::sync::atomic::{AtomicU32, Ordering};
    use std::os::fd::BorrowedFd;

    use rustix::fs::{FileType, SealFlags, fcntl_get_seals, fstat};
    use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

    /// The seals a relay pool carries: no shrink, no grow, no seal change. Not `WRITE`: storage writes the slots it is
    /// granted.
    pub(crate) const POOL_SEALS: SealFlags = SealFlags::SHRINK
        .union(SealFlags::GROW)
        .union(SealFlags::SEAL);

    /// A shared read-write mapping of a whole relay pool of `slots` slots of `slot_size` bytes; unmapped on drop. Only
    /// [`PoolMap::map`] builds one.
    ///
    /// **In this process** each slot has a turn ([`PoolMap::read`] hands out a [`SlotRead`] guard; [`PoolMap::write`] and
    /// [`PoolMap::clear`] take the slot exclusively and refuse while any guard of it is alive), so no `&[u8]` this
    /// module hands out is ever written through by this process: the safe API is sound in-process (nv-stx4's review M4,
    /// 7 November 2026).
    ///
    /// **Across processes** the mapping is shared with the peer, which Rust cannot see. The relay protocol
    /// (`local_ipc::relay`, SEAM-09 INV-TR-05/31) gives each slot to one writer at a time: storage writes a slot only
    /// between its grant and its post, and the lb reads it only between that post and the slot's next grant. The lb
    /// trusts storage, its admitted session peer, to keep those turns; a storage that broke them could tear the bytes
    /// of its own windows (plain `u8`, sealed length: never a fault, never another stream's slot), and a post outside its
    /// grant fences the relay.
    pub(crate) struct PoolMap {
        ptr: NonNull<u8>,
        len: usize,
        slot_size: usize,
        /// Per slot: the count of live [`SlotRead`] guards, or [`WRITING`] while `write` or `clear` holds it.
        turns: Box<[AtomicU32]>,
    }

    /// A slot's turn while this process writes it.
    const WRITING: u32 = u32::MAX;

    /// The first `n` bytes of one slot, read in place; the slot cannot be written by this process while this lives.
    pub struct SlotRead<'a> {
        bytes: &'a [u8],
        turn: &'a AtomicU32,
    }

    impl core::ops::Deref for SlotRead<'_> {
        type Target = [u8];
        fn deref(&self) -> &[u8] {
            self.bytes
        }
    }

    impl Drop for SlotRead<'_> {
        fn drop(&mut self) {
            self.turn.fetch_sub(1, Ordering::Release);
        }
    }

    impl core::fmt::Debug for SlotRead<'_> {
        // object payload: the length only
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("SlotRead")
                .field("len", &self.bytes.len())
                .finish()
        }
    }

    // SAFETY:
    //   ownership: `PoolMap` exclusively owns the mapping `ptr..ptr+len`; nothing else in this process maps or unmaps
    //     it.
    //   bounds: every access goes through `slot_ptr`, which keeps it inside `0..len`.
    //   aliasing: the bytes are plain memory written through raw pointers only (`write`, `clear`); the slot protocol
    //     gives each slot one writer at a time, so moving the owner to another thread adds no race.
    //   lifetime: the mapping lives until `PoolMap::drop`, which runs exactly once.
    unsafe impl Send for PoolMap {}
    // SAFETY:
    //   ownership: shared references read `ptr`/`len` and touch only the slot a caller names.
    //   bounds: `slot_ptr` keeps every access inside one slot and inside `0..len`.
    //   aliasing: two threads touch the same slot only if the slot protocol is broken; distinct slots never overlap.
    //   lifetime: shared references cannot outlive the `PoolMap` that `drop` unmaps.
    unsafe impl Sync for PoolMap {}

    impl PoolMap {
        /// Maps all of `fd`, shared and read-write, after checking that it is a regular file carrying every seal of
        /// [`POOL_SEALS`] and exactly `slots × slot_size` bytes for some `slots` in 1..=`max_slots`. `populate`
        /// faults every page in up front (the pool's creator: the pages are allocated once, here, and reused).
        ///
        /// # Errors
        /// `InvalidData` for a descriptor that is not a regular file, lacks those seals or has another size; the OS
        /// error of a failed `fstat`, `fcntl` or `mmap`.
        pub(crate) fn map(
            fd: BorrowedFd<'_>,
            slot_size: usize,
            max_slots: usize,
            populate: bool,
        ) -> std::io::Result<PoolMap> {
            let st = fstat(fd)?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            // SEAM-09 INV-TR-30: the pool can no longer shrink or grow, so no access within it can fault
            if !fcntl_get_seals(fd)?.contains(POOL_SEALS) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let len = usize::try_from(st.st_size)
                .ok()
                .filter(|n| slot_size > 0 && n % slot_size == 0)
                .filter(|n| (1..=max_slots).contains(&(n / slot_size)))
                .ok_or(std::io::ErrorKind::InvalidData)?;
            let flags = if populate {
                MapFlags::SHARED | MapFlags::POPULATE
            } else {
                MapFlags::SHARED
            };
            // SAFETY:
            //   ownership: a fresh shared mapping is created and owned by the returned `PoolMap`.
            //   bounds: `len` is the file's size, a whole number of slots (checked above), and the shrink and grow
            //     seals keep it so, so no access within `len` can fault with SIGBUS.
            //   aliasing: the kernel picks the address (null hint, no MAP_FIXED), so it overlaps no mapping of ours.
            //   lifetime: the mapping is released only by `PoolMap::drop`.
            let p = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    len,
                    ProtFlags::READ | ProtFlags::WRITE,
                    flags,
                    fd,
                    0,
                )
            }?;
            let ptr = NonNull::new(p.cast::<u8>()).ok_or(std::io::ErrorKind::InvalidData)?;
            let turns = (0..len / slot_size).map(|_| AtomicU32::new(0)).collect();
            Ok(PoolMap {
                ptr,
                len,
                slot_size,
                turns,
            })
        }

        /// The slot count.
        pub(crate) fn slots(&self) -> usize {
            self.len / self.slot_size
        }

        /// The slot size.
        pub(crate) fn slot_size(&self) -> usize {
            self.slot_size
        }

        /// The start of `slot`'s first `n` bytes, when the slot exists and `n` fits in it.
        fn slot_ptr(&self, slot: u32, n: usize) -> Option<*mut u8> {
            let i = usize::try_from(slot).ok().filter(|i| *i < self.slots())?;
            if n > self.slot_size {
                return None;
            }
            let at = i.checked_mul(self.slot_size)?;
            // SAFETY:
            //   ownership: pointer arithmetic only, inside the mapping `self` owns.
            //   bounds: `at + n <= (i + 1) × slot_size <= len`, so the result and `n` bytes after it are in the mapping.
            //   aliasing: no access happens here.
            //   lifetime: the pointer is used only while `self` (and so the mapping) lives.
            Some(unsafe { self.ptr.as_ptr().add(at) })
        }

        /// `slot`'s turn.
        fn turn(&self, slot: u32) -> Option<&AtomicU32> {
            self.turns.get(usize::try_from(slot).ok()?)
        }

        /// The first `n` bytes of `slot`, held as a [`SlotRead`]; `None` when the slot does not exist, `n` is over the
        /// slot size, or this process is writing the slot right now.
        pub(crate) fn read(&self, slot: u32, n: usize) -> Option<SlotRead<'_>> {
            let p = self.slot_ptr(slot, n)?;
            let turn = self.turn(slot)?;
            turn.fetch_update(Ordering::Acquire, Ordering::Relaxed, |t| {
                (t < WRITING - 1).then_some(t + 1)
            })
            .ok()?;
            // SAFETY:
            //   ownership: the bytes are inside the one live mapping `self` owns.
            //   bounds: `slot_ptr` checked `n` against the slot; the memory is initialised (a memfd reads as zeros).
            //   aliasing: in this process, the reader count just taken keeps `write` and `clear` off the slot until the
            //     guard drops; across processes, the relay protocol keeps storage off it until the lb grants it again
            //     (the trust in storage is stated on `PoolMap`).
            //   lifetime: the slice borrows `self`; `drop` (which unmaps) needs `&mut self`, so none outlives it.
            let bytes = unsafe { core::slice::from_raw_parts(p, n) };
            Some(SlotRead { bytes, turn })
        }

        /// Takes `slot` exclusively for this process, runs `f` on its start, and gives it back; `false` (nothing run)
        /// when the slot does not exist, `n` is over it, or a [`SlotRead`] of it is alive.
        fn exclusive(&self, slot: u32, n: usize, f: impl FnOnce(*mut u8)) -> bool {
            let (Some(p), Some(turn)) = (self.slot_ptr(slot, n), self.turn(slot)) else {
                return false;
            };
            if turn
                .compare_exchange(0, WRITING, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                return false;
            }
            f(p);
            turn.store(0, Ordering::Release);
            true
        }

        /// Copies `bytes` to the start of `slot`; `false` when the slot does not exist, `bytes` is over the slot, or a
        /// [`SlotRead`] of it is alive.
        pub(crate) fn write(&self, slot: u32, bytes: &[u8]) -> bool {
            self.exclusive(slot, bytes.len(), |p| {
                // SAFETY:
                //   ownership: the destination is inside the mapping `self` owns; `bytes` is the caller's own slice.
                //   bounds: `exclusive` checked `bytes.len()` against the slot (`slot_ptr`).
                //   aliasing: `bytes` is process memory outside the mapping (no overlap); `exclusive` holds the slot's
                //     turn, so no `SlotRead` of it is alive in this process.
                //   lifetime: the copy completes before the turn is given back.
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
            })
        }

        /// Zeroes all of `slot`; `false` when the slot does not exist or a [`SlotRead`] of it is alive.
        pub(crate) fn clear(&self, slot: u32) -> bool {
            let n = self.slot_size;
            self.exclusive(slot, n, |p| {
                // SAFETY:
                //   ownership: the slot is inside the mapping `self` owns.
                //   bounds: one whole slot, checked by `exclusive` (`slot_ptr`).
                //   aliasing: `exclusive` holds the slot's turn, so no `SlotRead` of it is alive in this process.
                //   lifetime: the write completes before the turn is given back.
                unsafe { core::ptr::write_bytes(p, 0, n) };
            })
        }
    }

    impl Drop for PoolMap {
        fn drop(&mut self) {
            // SAFETY:
            //   ownership: the exact range `map` created, owned by `self` and unmapped here once.
            //   bounds: `ptr` and `len` are `mmap`'s own result and argument, unchanged.
            //   aliasing: no slice of the mapping is alive (`SlotRead` borrows `self`, and this is `&mut self`).
            //   lifetime: after this call nothing refers to the range; `self` is being dropped.
            let _ = unsafe { munmap(self.ptr.as_ptr().cast::<c_void>(), self.len) };
        }
    }

    impl core::fmt::Debug for PoolMap {
        // object payload: the geometry only
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("PoolMap")
                .field("slots", &self.slots())
                .field("slot_size", &self.slot_size)
                .finish()
        }
    }
}
