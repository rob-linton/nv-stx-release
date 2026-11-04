//! Reading the core updater's step journal (SEAM-19 §3.18.3, INV-DEP-65; WP-D1-03 tasks 3b and 3c).
//!
//! The reader, its open path and its tests live in `nv-stx-journal` (SEAM-01 0.48, INV-WS-61), beside the root
//! updater's writer `append_step`, so that reader and writer share one scan and one codec. The agent calls it at
//! SEAM-19's directory.

use nv_stx_config::updater_journal::{JOURNAL_DIR, UpdaterProgress};
use nv_stx_journal::updater::{self, ReadError};
use nv_stx_types::id::OperationId;

/// The progress of `upgrade_id` from the core updater's journal in `JOURNAL_DIR`, trusted only when the opened
/// directory and file pass U1 (`nv_stx_journal::updater::read_progress`).
///
/// # Errors
/// [`ReadError::Corrupt`] for an untrusted, symlinked or corrupt journal; [`ReadError::Io`] for any other failure.
pub(crate) fn read_progress(upgrade_id: OperationId) -> Result<UpdaterProgress, ReadError> {
    updater::read_progress(JOURNAL_DIR, upgrade_id)
}
