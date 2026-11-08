//! The lb-owned GET relay pool on one machine (operator q44 R-E, 7 Nov 20:07; SEAM-09 TL-01 local, O3; behind feature
//! `ipc-relay`), over rustix's safe wrappers and [`crate::buffer::raw::PoolMap`].
//!
//! The lb creates one pool per exec session ([`RelayPool::create`]): a memfd of `slots ×` [`SLOT_SIZE`] bytes, sealed
//! against shrink, grow and seal changes (not write: storage writes the slots it is granted), mapped once and kept for
//! the session's life, so its pages are allocated once and reused (no per-window page allocation or zeroing). It binds
//! the pool to storage after the session is Ready (SEAM-08 `BindRelayPool`, with the descriptor as the packet's one
//! `SCM_RIGHTS`); storage takes it only through [`RelayPool::adopt`], which checks the descriptor itself.
//!
//! A slot is named on the wire by a [`LocalSlotRef`] (`slot`, `owner_gen`), 12 bytes little-endian, in
//! `WindowGrantEntry.remote_window` (the lb's grant) and echoed in `WindowPosted.window` (storage's post). The lb holds
//! the generations: every grant of a slot carries a generation strictly above the slot's last one, so a post naming an
//! older one is stale (SEAM-09 INV-TR-31). Dropping a [`RelayPool`] unmaps and closes it; a pool is never re-mapped
//! after its session closed (INV-TR-04: a closed session's pool is fenced by being discarded).

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    MemfdFlags, SealFlags, fcntl_add_seals, fcntl_get_seals, ftruncate, memfd_create,
};

/// A slot read in place ([`RelayPool::read`]).
pub use crate::buffer::raw::SlotRead;
use crate::buffer::raw::{POOL_SEALS, PoolMap};

/// One slot by default: the lb's GET plan window (256 KiB, #1137's `PLAN_WINDOW`).
pub const SLOT_SIZE: usize = 256 * 1024;
/// (operator q44 R-E, the slot-size knob; XO, 8 November 2026) The slot sizes a pool may have: [`SLOT_SIZE`] and 1 MiB.
/// Mirrored by `nv_stx_rpc::exec::RELAY_SLOT_SIZES`, which the bind is checked against.
pub const SLOT_SIZES: [usize; 2] = [SLOT_SIZE, 1024 * 1024];
/// The most slots a pool may have (1 GiB of relay memory per session at most, at 1 MiB slots).
pub const MAX_SLOTS: usize = 1024;
/// The encoded length of a [`LocalSlotRef`].
pub const SLOT_REF_LEN: usize = 12;

/// Why a pool could not be made or taken.
#[derive(Debug)]
pub enum RelayError {
    /// The OS refused a step (memfd, size, seal, map).
    Io(std::io::Error),
    /// A slot count outside 1..=[`MAX_SLOTS`].
    Slots,
    /// A slot size outside [`SLOT_SIZES`].
    SlotSize,
    /// The descriptor is not a regular file sealed against shrink, grow and seal changes and open to writes, or its
    /// size is not a whole number of slots within the bound.
    NotAPool,
}

impl core::fmt::Display for RelayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "relay pool: {e}"),
            Self::Slots => f.write_str("relay pool: a slot count outside the bound"),
            Self::SlotSize => f.write_str("relay pool: a slot size outside the knob's sizes"),
            Self::NotAPool => {
                f.write_str("relay pool: the descriptor is not a sealed pool within the bound")
            }
        }
    }
}

impl std::error::Error for RelayError {}

impl From<rustix::io::Errno> for RelayError {
    fn from(e: rustix::io::Errno) -> Self {
        Self::Io(e.into())
    }
}

/// A slot reference on the wire: the slot index and the generation the lb granted it at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalSlotRef {
    /// The slot index, `0..slots`.
    pub slot: u32,
    /// The generation of this grant of the slot.
    pub owner_gen: u64,
}

impl LocalSlotRef {
    /// The 12-byte little-endian form: `slot` (u32), then `owner_gen` (u64).
    pub fn encode(self) -> [u8; SLOT_REF_LEN] {
        let mut b = [0u8; SLOT_REF_LEN];
        let (s, g) = b.split_at_mut(4);
        s.copy_from_slice(&self.slot.to_le_bytes());
        g.copy_from_slice(&self.owner_gen.to_le_bytes());
        b
    }

    /// Decodes exactly [`SLOT_REF_LEN`] bytes; `None` for any other length.
    pub fn decode(b: &[u8]) -> Option<LocalSlotRef> {
        let b: &[u8; SLOT_REF_LEN] = b.try_into().ok()?;
        let (s, g) = b.split_at(4);
        Some(LocalSlotRef {
            slot: u32::from_le_bytes(s.try_into().ok()?),
            owner_gen: u64::from_le_bytes(g.try_into().ok()?),
        })
    }
}

/// A relay pool, mapped shared and read-write; unmapped and closed on drop.
#[derive(Debug)]
pub struct RelayPool {
    // field order is drop order: the mapping is unmapped before the descriptor closes
    map: PoolMap,
    fd: OwnedFd,
}

impl RelayPool {
    /// The lb's pool of `slots` slots of `slot_size` bytes (one of [`SLOT_SIZES`]): a fresh memfd, sized, sealed with
    /// shrink, grow and seal seals, and mapped with every page faulted in once.
    ///
    /// # Errors
    /// [`RelayError::Slots`] for a count outside 1..=[`MAX_SLOTS`]; [`RelayError::SlotSize`] for a size outside
    /// [`SLOT_SIZES`]; the OS error of a failed step.
    pub fn create(slots: usize, slot_size: usize) -> Result<RelayPool, RelayError> {
        if !(1..=MAX_SLOTS).contains(&slots) {
            return Err(RelayError::Slots);
        }
        if !SLOT_SIZES.contains(&slot_size) {
            return Err(RelayError::SlotSize);
        }
        let len = slots.checked_mul(slot_size).ok_or(RelayError::Slots)?;
        let fd = memfd_create(
            c"nvstx-relay",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )?;
        ftruncate(&fd, u64::try_from(len).map_err(|_| RelayError::Slots)?)?;
        // SEAM-09 INV-TR-30: sealed before it is passed, so storage cannot shrink it under the lb's mapping
        fcntl_add_seals(&fd, POOL_SEALS)?;
        let map = PoolMap::map(fd.as_fd(), slot_size, MAX_SLOTS, true).map_err(RelayError::Io)?;
        Ok(RelayPool { map, fd })
    }

    /// Storage's side: takes `fd` as a pool of exactly `slots` slots of `slot_size` bytes (one of [`SLOT_SIZES`], the
    /// bind's). It must be a regular file whose seals include shrink, grow and seal and exclude write, of exactly that
    /// size; then it is mapped shared and read-write. `fd` is closed on any refusal.
    ///
    /// # Errors
    /// [`RelayError::Slots`] for a count outside 1..=[`MAX_SLOTS`]; [`RelayError::SlotSize`] for a size outside
    /// [`SLOT_SIZES`]; [`RelayError::NotAPool`] for a descriptor that fails a check; the OS error of a failed check or
    /// map.
    pub fn adopt(fd: OwnedFd, slots: usize, slot_size: usize) -> Result<RelayPool, RelayError> {
        if !(1..=MAX_SLOTS).contains(&slots) {
            return Err(RelayError::Slots);
        }
        if !SLOT_SIZES.contains(&slot_size) {
            return Err(RelayError::SlotSize);
        }
        // a write-sealed pool could not take storage's writes: refused here, before the map
        let seals = match fcntl_get_seals(&fd) {
            Ok(s) => s,
            Err(_) => return Err(RelayError::NotAPool),
        };
        if seals.contains(SealFlags::WRITE) || seals.contains(SealFlags::FUTURE_WRITE) {
            return Err(RelayError::NotAPool);
        }
        let map = PoolMap::map(fd.as_fd(), slot_size, MAX_SLOTS, false).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                RelayError::NotAPool
            } else {
                RelayError::Io(e)
            }
        })?;
        if map.slots() != slots {
            return Err(RelayError::NotAPool);
        }
        Ok(RelayPool { map, fd })
    }

    /// The pool's descriptor, to pass by `SCM_RIGHTS`.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// The slot count.
    pub fn slots(&self) -> usize {
        self.map.slots()
    }

    /// The slot size (one of [`SLOT_SIZES`]).
    pub fn slot_size(&self) -> usize {
        self.map.slot_size()
    }

    /// The first `len` bytes of `slot` (the lb, after storage posted it), read in place and held as a [`SlotRead`]:
    /// this process cannot write or clear the slot while it lives. `None` for a slot that does not exist, a `len` over
    /// the slot, or a slot this process is writing right now.
    pub fn read(&self, slot: u32, len: usize) -> Option<SlotRead<'_>> {
        self.map.read(slot, len)
    }

    /// Writes `bytes` to the start of `slot` (storage, under a grant); `false` for a slot that does not exist, bytes
    /// over the slot, or a slot this process holds a [`SlotRead`] of.
    pub fn write(&self, slot: u32, bytes: &[u8]) -> bool {
        self.map.write(slot, bytes)
    }

    /// Zeroes `slot` (the lb, before the slot is granted to another namespace); `false` for a slot that does not exist
    /// or one this process holds a [`SlotRead`] of.
    pub fn clear(&self, slot: u32) -> bool {
        self.map.clear(slot)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test harness")]
mod tests {
    use super::*;

    // SEAM-09 INV-TR-30: what storage writes into a granted slot is what the lb reads from its own mapping
    #[test]
    fn a_slot_written_through_the_adopted_mapping_reads_back_in_the_creators() {
        let lb = RelayPool::create(4, SLOT_SIZE).unwrap();
        let fd = rustix::io::fcntl_dupfd_cloexec(lb.fd(), 0).unwrap();
        let storage = RelayPool::adopt(fd, 4, SLOT_SIZE).unwrap();
        let bytes: Vec<u8> = (0..SLOT_SIZE as u32).map(|i| (i % 251) as u8).collect();
        assert!(storage.write(3, &bytes));
        assert_eq!(&*lb.read(3, SLOT_SIZE).unwrap(), &bytes[..]);
        // the neighbours are untouched (each slot is its own range)
        assert!(lb.read(2, SLOT_SIZE).unwrap().iter().all(|b| *b == 0));
        // clear: the next owner reads zeros where the last one wrote
        assert!(lb.clear(3));
        assert!(storage.read(3, SLOT_SIZE).unwrap().iter().all(|b| *b == 0));
        // the shrink and grow seals hold for both sides
        assert!(ftruncate(lb.fd(), 1).is_err());
        assert!(ftruncate(storage.fd(), (5 * SLOT_SIZE) as u64).is_err());
    }

    // DENY: a slot past the pool, or bytes over a slot, are refused (no access outside a slot's range)
    #[test]
    fn a_slot_or_length_out_of_bounds_is_refused() {
        let p = RelayPool::create(2, SLOT_SIZE).unwrap();
        assert!(p.read(2, 1).is_none());
        assert!(p.read(0, SLOT_SIZE + 1).is_none());
        assert!(!p.write(2, b"x"));
        assert!(!p.write(1, &vec![0u8; SLOT_SIZE + 1]));
        assert!(!p.clear(2));
        assert!(p.read(1, SLOT_SIZE).is_some());
    }

    // nv-stx4's review M4: DENY: while a read of a slot is held, this process can neither write nor clear it (no
    // `&[u8]` it handed out is written through); ALLOW: once the read drops, both work, and other slots never wait
    #[test]
    fn a_held_read_keeps_this_process_from_writing_its_slot() {
        let p = RelayPool::create(2, SLOT_SIZE).unwrap();
        assert!(p.write(0, b"first"));
        let held = p.read(0, 5).unwrap();
        assert!(!p.write(0, b"other"), "a write under a live read");
        assert!(!p.clear(0), "a clear under a live read");
        assert!(p.write(1, b"slot 1 is free"), "another slot");
        let again = p.read(0, 5).unwrap();
        assert_eq!(&*held, b"first");
        drop(held);
        assert!(!p.write(0, b"other"), "one read still held");
        drop(again);
        assert!(p.write(0, b"other"));
        assert_eq!(&*p.read(0, 5).unwrap(), b"other");
        assert!(p.clear(0));
        assert!(matches!(
            RelayPool::create(0, SLOT_SIZE),
            Err(RelayError::Slots)
        ));
        assert!(matches!(
            RelayPool::create(MAX_SLOTS + 1, SLOT_SIZE),
            Err(RelayError::Slots)
        ));
    }

    // DENY: storage refuses a descriptor that is not a pool it can safely map and write: unsealed (it could shrink
    // under the mapping), write-sealed, of another size than agreed, not a whole number of slots, or not a file
    #[test]
    fn a_pool_has_one_of_the_knob_sizes_and_storage_adopts_only_the_bound_one() {
        let mib = 1024 * 1024;
        // ALLOW: a 1 MiB pool, adopted at its bound size, writes a whole slot through
        let lb = RelayPool::create(2, mib).unwrap();
        let fd = lb.fd().try_clone_to_owned().unwrap();
        let storage = RelayPool::adopt(fd, 2, mib).unwrap();
        assert_eq!((storage.slots(), storage.slot_size()), (2, mib));
        assert!(storage.write(1, &vec![7u8; mib]));
        assert!(lb.read(1, mib).unwrap().iter().all(|b| *b == 7));
        // DENY: a size outside the knob, and an adopt at another size than the pool's
        assert!(matches!(
            RelayPool::create(2, 512 * 1024),
            Err(RelayError::SlotSize)
        ));
        let fd = lb.fd().try_clone_to_owned().unwrap();
        assert!(matches!(
            RelayPool::adopt(fd, 2, SLOT_SIZE),
            Err(RelayError::NotAPool)
        ));
        let fd = lb.fd().try_clone_to_owned().unwrap();
        assert!(matches!(
            RelayPool::adopt(fd, 2, 3 * mib),
            Err(RelayError::SlotSize)
        ));
    }

    #[test]
    fn adopt_refuses_anything_but_the_agreed_sealed_pool() {
        let unsealed = memfd_create(c"t", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).unwrap();
        ftruncate(&unsealed, (2 * SLOT_SIZE) as u64).unwrap();
        assert!(matches!(
            RelayPool::adopt(unsealed, 2, SLOT_SIZE),
            Err(RelayError::NotAPool)
        ));

        let write_sealed =
            memfd_create(c"t", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).unwrap();
        ftruncate(&write_sealed, (2 * SLOT_SIZE) as u64).unwrap();
        fcntl_add_seals(&write_sealed, POOL_SEALS.union(SealFlags::WRITE)).unwrap();
        assert!(matches!(
            RelayPool::adopt(write_sealed, 2, SLOT_SIZE),
            Err(RelayError::NotAPool)
        ));

        let lb = RelayPool::create(2, SLOT_SIZE).unwrap();
        let other_size = rustix::io::fcntl_dupfd_cloexec(lb.fd(), 0).unwrap();
        assert!(matches!(
            RelayPool::adopt(other_size, 3, SLOT_SIZE),
            Err(RelayError::NotAPool)
        ));

        let ragged = memfd_create(c"t", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING).unwrap();
        ftruncate(&ragged, (SLOT_SIZE + 1) as u64).unwrap();
        fcntl_add_seals(&ragged, POOL_SEALS).unwrap();
        assert!(matches!(
            RelayPool::adopt(ragged, 1, SLOT_SIZE),
            Err(RelayError::NotAPool)
        ));

        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(RelayPool::adopt(OwnedFd::from(a), 1, SLOT_SIZE).is_err());

        // ALLOW: the agreed pool is taken
        let ok = rustix::io::fcntl_dupfd_cloexec(lb.fd(), 0).unwrap();
        assert_eq!(RelayPool::adopt(ok, 2, SLOT_SIZE).unwrap().slots(), 2);
    }

    #[test]
    fn a_slot_ref_is_12_bytes_little_endian_and_nothing_else_decodes() {
        let r = LocalSlotRef {
            slot: 0x0102_0304,
            owner_gen: 0x1112_1314_1516_1718,
        };
        let b = r.encode();
        assert_eq!(
            b,
            [4, 3, 2, 1, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]
        );
        assert_eq!(LocalSlotRef::decode(&b), Some(r));
        assert_eq!(LocalSlotRef::decode(&b[..11]), None);
        assert_eq!(LocalSlotRef::decode(&[0u8; 13]), None);
        assert_eq!(LocalSlotRef::decode(&[]), None);
    }
}
