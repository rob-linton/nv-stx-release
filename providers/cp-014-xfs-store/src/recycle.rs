//! Segment recycling: a dead segment's file is kept and reused by the next new segment of the same allocation and
//! security domain, so its extents are written once per file life, not once per segment (plan segment-recycling;
//! XO format approval of 10 November 2026; nv-stx7 C1-C4, nv-stx R1-R2).
//!
//! Why: zero-ahead writes every byte a record lands on twice (zeros, then the record): 2.15 device bytes per object
//! byte at 64 KiB one-sync PUT c32 on ext4 on EBS, which bounds throughput at the volume's write rate (run 13). A
//! recycled file is already written to its old length, so a record overwrites written extents and its `fdatasync`
//! stays at pre-zeroed cost with no zero pass.
//!
//! - **Free list.** `a/<aa>/<allocation>/f/<security-domain>/<old segment>.seg`, opaque hex IDs only (INV-PF-15). A
//!   segment enters it only from [`crate::store::XfsStore::reclaim_dead_blocking`], after every reclaim check
//!   (RECLAIM scope, exact generation, exactly the records the kernel's pins found dead: no StagingLease,
//!   unreconciled marker or unpublished one-sync carrier holds one; INV-PF-14, INV-PF-21, nv-stx R2). Past the list's
//!   bound it is unlinked as before. A free file is never read for data, never scanned and never named by a locator.
//! - **Take** ([`take`]). The file's own header must name the new segment's pool, tenant, namespace, allocation,
//!   allocation generation and security domain (nv-stx7 C1: the header decides, never the path). An unreadable header
//!   or any difference unlinks the file, never reuses it; so after an `allocation_generation` bump no older free file
//!   is taken (C3). The new header, with the `RECYCLED` required bit, is written over the old one and made durable,
//!   then the file is renamed into `s/` with `RENAME_NOREPLACE` and both directories synced, before any record
//!   (INV-PF-11).
//! - **Identity.** Every record of the new life carries `SEGMENT_BINDING` = the new segment's CSPRNG `segment_id` in its
//!   CRC'd prefix (C2), and every reader checks it ([`nv_stx_format::segment::SegmentHeaderV1::owns_record`]). The
//!   log of a recycled segment ends at the first bytes that are not a record of this life (plan item 5), so an
//!   earlier life's bytes, forged or not, are never read as a record or published. An old locator names the old
//!   `segment_id`, whose path no longer exists: its read is refused before any byte (INV-PF-18).
//!
//! Residual (accepted by nv-stx7): stale bytes of the same namespace and security domain live in a recycled file past
//! its new records, longer than they would after an unlink. Nothing reads them: inspection does not exist yet in CP-014,
//! and every read path verifies a bound prefix first.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::record::DecodeOptions;
use nv_stx_format::segment::{SegmentHeaderV1, decode_segment_header};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, fdatasync, fstat, fsync, openat2, renameat_with,
    unlinkat,
};

use crate::lane::{
    SegmentOwner, SegmentReader, allocation_dir, ensure_dir, err, hex, open_dir, read_exact_at,
    resolve, write_all_at,
};

/// The segment header block (§3.7).
const HEADER_LEN: usize = 4096;

/// `a/<aa>/<allocation>/f/<security-domain>`: the free list of one allocation and security domain.
pub fn free_dir(allocation: &[u8; 16], security_domain: &[u8; 16]) -> String {
    format!("{}/f/{}", allocation_dir(allocation), hex(security_domain))
}

/// A free file [`take`] made the new segment's: open read-write, already renamed into `ss` as `name`.
pub(crate) struct Taken {
    pub seg: OwnedFd,
    pub ss: OwnedFd,
    pub name: String,
    /// The file's length before the take: every byte below it was written by the earlier life.
    pub old_len: u64,
}

/// The `<32 lowercase hex>.seg` names in `dir`.
fn seg_names(dir: &OwnedFd) -> Result<Vec<String>, NvStxError> {
    let io = |_| NvStxError::builder(pf::PF_IO).build();
    // `read_from` opens `.` for its own descriptor: at the fd limit the store's internal fd-limit error (`fd_err`; the
    // PUT path's lane create reaches this through `take`, and its write runs once more after idle lanes close)
    let mut d = rustix::fs::Dir::read_from(dir).map_err(crate::lane::fd_err)?;
    let mut out = Vec::new();
    while let Some(e) = d.read() {
        let e = e.map_err(io)?;
        let Ok(name) = e.file_name().to_str() else {
            continue;
        };
        let Some(id) = name.strip_suffix(".seg") else {
            continue;
        };
        if id.len() == 32
            && id
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            out.push(name.to_owned());
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// nv-stx7 C1: the free file's own header names exactly the new segment's pool, tenant, namespace, allocation,
/// allocation generation and security domain.
fn fits(old: &SegmentHeaderV1, new: &SegmentHeaderV1) -> bool {
    old.pool_id == new.pool_id
        && old.tenant_id == new.tenant_id
        && old.namespace_id == new.namespace_id
        && old.allocation_id == new.allocation_id
        && old.allocation_generation == new.allocation_generation
        && old.security_domain_id == new.security_domain_id
}

/// Unlinks a free file that may not be reused (best effort: one that stays is tried, and refused, again).
fn discard(dir: &OwnedFd, name: &str) {
    if unlinkat(dir, name, AtFlags::empty()).is_ok() {
        let _ = fsync(dir);
    }
}

/// Takes one file from the free list of `header`'s allocation and security domain, writes `image` (the new segment
/// header, `RECYCLED` set) over its header block, makes it durable and renames it into `s/<ss>/<new segment>.seg`.
/// `Ok(None)` when no free file fits (every unfit one is unlinked).
///
/// # Errors
/// `PF_IO`, `PF_FLUSH_FAILED` after a file was chosen; `PF_OWNERSHIP_MISMATCH` for a missing allocation directory.
pub(crate) fn take(
    pool_root: BorrowedFd<'_>,
    header: &SegmentHeaderV1,
    image: &[u8],
) -> Result<Option<Taken>, NvStxError> {
    // no free list (or one that is not a plain directory beneath the root): nothing to take
    let Ok(free) = open_dir(
        pool_root,
        &free_dir(&header.allocation_id, &header.security_domain_id),
    ) else {
        return Ok(None);
    };
    for name in seg_names(&free)? {
        // SEAM-04 INV-PF-10: beneath the verified root, never through a symlink
        let Ok(fd) = openat2(
            &free,
            name.as_str(),
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            resolve(),
        ) else {
            discard(&free, &name);
            continue;
        };
        let Ok(st) = fstat(&fd) else {
            discard(&free, &name);
            continue;
        };
        let mut old = vec![0u8; HEADER_LEN];
        // SEAM-04 INV-PF-07: (nv-stx7 C1, C3; INV-PF-06) the scope comes from the file's own header; anything else
        // (unreadable, another owner, an older allocation generation) is unlinked, never reused
        let ok = FileType::from_raw_mode(st.st_mode).is_file()
            && read_exact_at(fd.as_fd(), &mut old, 0).is_ok()
            && decode_segment_header(&old, DecodeOptions::default())
                .is_ok_and(|o| fits(&o, header));
        if !ok {
            discard(&free, &name);
            continue;
        }
        let old_len = u64::try_from(st.st_size).unwrap_or(0);
        // SEAM-04 INV-PF-11: the new header is durable before the file is a segment, and before any record
        write_all_at(fd.as_fd(), image, 0).map_err(|e| err(pf::PF_IO, e))?;
        fdatasync(&fd).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        let alloc = open_dir(pool_root, &allocation_dir(&header.allocation_id))?;
        let (s, s_created) = ensure_dir(&alloc, "s")?;
        let [ss_byte, ..] = header.segment_id;
        let (ss, ss_created) = ensure_dir(&s, &format!("{ss_byte:02x}"))?;
        let new_name = format!("{}.seg", hex(&header.segment_id));
        // a fresh segment ID never names an existing file
        renameat_with(
            &free,
            name.as_str(),
            &ss,
            new_name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(|e| err(pf::PF_IO, e))?;
        fsync(&ss).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        if ss_created {
            fsync(&s).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        }
        if s_created {
            fsync(&alloc).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        }
        fsync(&free).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        return Ok(Some(Taken {
            seg: fd,
            ss,
            name: new_name,
            old_len,
        }));
    }
    Ok(None)
}

/// Moves dead segment `segment_id` of `owner`'s allocation into its security domain's free list instead of unlinking
/// it, after [`crate::lane::reclaim_segment`]'s checks (the file is the segment, of `owner`, at exactly `generation`).
/// `Ok(false)`, moving nothing, when the list already holds `bound` files: the caller unlinks it.
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing segment, an owner disagreement or another generation (nothing is moved);
/// `PF_IO`; `PF_FLUSH_FAILED` if a directory sync fails after the move.
pub(crate) fn free_segment(
    pool_root: BorrowedFd<'_>,
    segment_id: &[u8; 16],
    owner: &SegmentOwner,
    generation: u64,
    bound: usize,
) -> Result<bool, NvStxError> {
    let r = SegmentReader::open(pool_root, segment_id, owner)?;
    // SEAM-04 INV-PF-21: the generation the scope names is rechecked on disk before the move
    if r.header().segment_generation != generation {
        return Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build());
    }
    drop(r);
    let alloc = open_dir(pool_root, &allocation_dir(&owner.allocation_id))?;
    let (f, f_created) = ensure_dir(&alloc, "f")?;
    let (domain, d_created) = ensure_dir(&f, &hex(&owner.security_domain_id))?;
    if seg_names(&domain)?.len() >= bound {
        return Ok(false);
    }
    let [ss_byte, ..] = *segment_id;
    let ss = open_dir(
        pool_root,
        &format!("{}/s/{ss_byte:02x}", allocation_dir(&owner.allocation_id)),
    )?;
    let name = format!("{}.seg", hex(segment_id));
    renameat_with(
        &ss,
        name.as_str(),
        &domain,
        name.as_str(),
        RenameFlags::NOREPLACE,
    )
    .map_err(|e| err(pf::PF_IO, e))?;
    fsync(&domain).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    fsync(&ss).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    if d_created {
        fsync(&f).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    }
    if f_created {
        fsync(&alloc).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    }
    Ok(true)
}
