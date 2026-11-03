//! The agent's side of the core upgrade (SEAM-19 §3.18, WP-D1-03). Task 3b-1: reading the core updater's step journal
//! (§3.18.3) into the progress §3.18.2's reconciliation takes; the file I/O shell (`openat` with `O_NOFOLLOW`, `fstat`)
//! is task 3b-2, after the SEAM-01 ruling on its `rustix` edge. Nothing outside the tests calls this module yet.

pub(crate) mod updater_journal;
