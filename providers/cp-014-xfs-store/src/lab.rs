//! LAB ONLY (q121 single-stream large-GET A/B, lane nv-stx6, 13 November 2026; Rob's "ship whatever is fastest"):
//! one `posix_fadvise` on every segment reader's descriptor, named by the environment variable
//! `NVSTX_LAB_READ_ADVICE` (`sequential`, `random` or `noreuse`; absent or empty = none, the shipped behaviour). Linux
//! applies SEQUENTIAL (twice the readahead window) and RANDOM (no readahead) to the open file, so one call at open
//! covers every read of that reader. Never in a PR to main: the branch is a bench build only. Nothing here changes a
//! byte on disk, an order, a sync or a receipt; a failed advice is ignored (the read path is unchanged).

use std::os::fd::BorrowedFd;
use std::sync::OnceLock;

use rustix::fs::{Advice, fadvise};

fn advice() -> Option<Advice> {
    static A: OnceLock<Option<Advice>> = OnceLock::new();
    *A.get_or_init(|| {
        let a = match std::env::var("NVSTX_LAB_READ_ADVICE").as_deref() {
            Ok("sequential") => Some(Advice::Sequential),
            Ok("random") => Some(Advice::Random),
            Ok("noreuse") => Some(Advice::NoReuse),
            _ => None,
        };
        tracing::info!(target: "nvstx_lab_read_advice", advice = ?a, "LAB reader advice");
        a
    })
}

/// Advises `fd` (a segment just opened for reading) as the arm names; no-op when unset.
pub(crate) fn advise_reader(fd: BorrowedFd<'_>) {
    if let Some(a) = advice() {
        let _ = fadvise(fd, 0, None, a);
    }
}
