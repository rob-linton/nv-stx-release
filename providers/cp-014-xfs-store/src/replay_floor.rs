//! Option (A) (cargo feature `object-meta`; MASTER_PLAN S6.20 item E5): the I/O of the replay floor
//! (`a/<aa>/<allocation>/REPLAY.floor`, codec `nv_stx_format::replay_floor`), beneath the verified pool root.
//!
//! - [`read_floor`] never fails the caller: a missing file is [`FloorState::Absent`], and a file that cannot be read
//!   or decoded, or belongs to another allocation or allocation generation, is [`FloorState::Invalid`] or
//!   [`FloorState::OtherGeneration`]. The scan treats every one of them as "no floor": a full scan, never a skip.
//! - [`write_floor`] replaces the file atomically by the SEAM-04 §3.5 descriptor protocol: the new image into a fresh
//!   file in `t/`, `fdatasync`, `renameat` over the target, `fsync` of the allocation directory, then `fsync(t/)`. A
//!   crash anywhere in it leaves the old floor or the new one, both of which are sound (each lists only settled
//!   segments); a torn temporary file is never read.

use std::os::fd::{AsFd, BorrowedFd};

use nv_stx_errors::{ErrorCode, NvStxError, pf};
use nv_stx_format::replay_floor::{FLOOR_FILE, MAX_FLOOR_LEN, ReplayFloorV1};
use rustix::fs::{Mode, OFlags, fdatasync, fstat, fsync, openat2, renameat};
use rustix::io::Errno;

use crate::lane::{
    allocation_dir, err, hex, open_dir, open_err, read_exact_at, resolve, write_all_at,
};

/// What [`read_floor`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FloorState {
    /// No floor file: every segment is scanned (a first start, or a pool that never wrote one).
    Absent,
    /// A valid floor of this allocation at this allocation generation.
    Loaded(ReplayFloorV1),
    /// A floor that could not be read or did not decode (`code`): every segment is scanned.
    Invalid { code: ErrorCode },
    /// A valid floor of another allocation or allocation generation: every segment is scanned.
    OtherGeneration { allocation_generation: u64 },
}

impl FloorState {
    /// The floor the scan may skip by, if any.
    pub fn loaded(&self) -> Option<&ReplayFloorV1> {
        match self {
            Self::Loaded(f) => Some(f),
            _ => None,
        }
    }
}

fn floor_path(allocation: &[u8; 16]) -> String {
    format!("{}/{FLOOR_FILE}", allocation_dir(allocation))
}

/// Reads the floor of `allocation`, expected at `allocation_generation`. Never an error (module doc).
pub fn read_floor(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
    allocation_generation: u64,
) -> FloorState {
    // SEAM-04 INV-PF-10: resolved beneath the verified root, never through a symlink or another mount
    let fd = match openat2(
        pool_root,
        floor_path(allocation).as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return FloorState::Absent,
        Err(e) => {
            return FloorState::Invalid {
                code: open_err(e).code(),
            };
        }
    };
    let len = match fstat(&fd).map(|s| u64::try_from(s.st_size)) {
        Ok(Ok(n)) => n,
        _ => return FloorState::Invalid { code: pf::PF_IO },
    };
    // the bound before any read: a larger file is not a floor this reader wrote
    let Some(n) = usize::try_from(len).ok().filter(|n| *n <= MAX_FLOOR_LEN) else {
        return FloorState::Invalid {
            code: pf::PF_LENGTH_OVERFLOW,
        };
    };
    let mut bytes = vec![0u8; n];
    if let Err(e) = read_exact_at(fd.as_fd(), &mut bytes, 0) {
        return FloorState::Invalid { code: e.code() };
    }
    match ReplayFloorV1::decode(&bytes) {
        Ok(f)
            if f.allocation_id != *allocation
                || f.allocation_generation != allocation_generation =>
        {
            FloorState::OtherGeneration {
                allocation_generation: f.allocation_generation,
            }
        }
        Ok(f) => FloorState::Loaded(f),
        Err(e) => FloorState::Invalid {
            code: e.error_code(),
        },
    }
}

/// Atomically replaces the floor of `floor.allocation_id` (module doc).
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing allocation directory or `t/`, or a symlinked path; the codec's errors;
/// `PF_IO`; `PF_FLUSH_FAILED` when a sync fails (the old or the new floor is then in place, both sound).
pub fn write_floor(pool_root: BorrowedFd<'_>, floor: &ReplayFloorV1) -> Result<(), NvStxError> {
    let image = floor.encode()?;
    let alloc = open_dir(pool_root, &allocation_dir(&floor.allocation_id))?;
    let t = open_dir(pool_root, "t")?;
    let tmp = format!("{}.rfl", hex(&floor.allocation_id));
    // SEAM-04 INV-PF-10: the temporary file is created beneath the verified root's `t/` (descriptor writes only, §3.4)
    let f = openat2(
        &t,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
        resolve(),
    )
    .map_err(open_err)?;
    write_all_at(f.as_fd(), &image, 0).map_err(|e| err(pf::PF_IO, e))?;
    // SEAM-04 INV-PF-11: the image is durable before it replaces the old floor, and the rename before the caller goes on
    fdatasync(&f).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    drop(f);
    renameat(&t, tmp.as_str(), &alloc, FLOOR_FILE).map_err(|e| err(pf::PF_IO, e))?;
    fsync(&alloc).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    fsync(&t).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    Ok(())
}
