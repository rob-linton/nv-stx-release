//! S4.18 T2-1c-1: storage's [`RecoveryMethods`], the host side of `nv-stx.recovery.v1`'s `REQUEST`s (SEAM-24 §3.6).
//! It serves only `PutRepositoryObject` (0x0219, [`crate::exec::repository_write`]) now; every other declared method is
//! answered `ERR_FEATURE_PLANNED` until S4.18 T2-1c-2 serves it (`OpenCheckpoint`, which fills the open attempts this
//! method writes for, `ReadSnapshot`, `ProposeCheckpoint`, `AbandonCheckpoint`). The session start still takes
//! [`crate::recovery_host::PlannedMethods`]; T2-1c-2 wires this one with `OpenCheckpoint`.
//!
//! Rule (SEAM-16 body exception, recovery 0x0219, interim until SEAM-09 Backup purpose)

use std::sync::Arc;

use nv_stx_backup::recovery_family::PUT_REPOSITORY_OBJECT;
use nv_stx_backup::wire::Receipt;
use nv_stx_errors::{ErrorCode, err};
use prost::Message as _;

use crate::exec::repository_write::{
    AttemptBinding, OpenAttempts, PutInput, RepositoryWriter, check_request,
};
use crate::recovery_host::RecoveryMethods;

/// One repository object's write, as the session thread calls it (blocking).
pub(crate) trait RepositoryPut: Send + Sync {
    /// The engine's inline bound (B4), which bounds the object with 960 KiB.
    fn inline_max(&self) -> u64;
    /// Stores `input` for the open `binding`.
    ///
    /// # Errors
    /// The answer's registered code.
    fn put(&self, binding: &AttemptBinding, input: &PutInput) -> Result<Receipt, ErrorCode>;
}

/// The host methods storage serves.
#[derive(Debug)]
pub(crate) struct StorageRecoveryMethods<W> {
    pub(crate) attempts: Arc<OpenAttempts>,
    pub(crate) writer: W,
}

impl<W: RepositoryPut> StorageRecoveryMethods<W> {
    /// 0x0219 (`crate::exec::repository_write` module docs steps 1-2 here, the rest in the writer).
    fn put_object(&self, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        let input = check_request(body, self.writer.inline_max())?;
        // SEAM-24 INV-BAK-07: CP-005 names no namespace or bucket; the open attempt names both, and a key of another
        // checkpoint's sequence (another attempt's prefix) is concealed like an unknown attempt
        let binding = self
            .attempts
            .get(&input.attempt)
            .filter(|b| b.seq == input.seq)
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        Ok(self.writer.put(&binding, &input)?.encode_to_vec())
    }
}

impl<W: RepositoryPut> RecoveryMethods for StorageRecoveryMethods<W> {
    fn handle(&self, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
        if method == PUT_REPOSITORY_OBJECT {
            self.put_object(body)
        } else {
            Err(err::ERR_FEATURE_PLANNED)
        }
    }
}

/// The product writer on the session thread, which is not a runtime thread: each write blocks on `rt`.
pub(crate) struct BlockingWriter<S, G> {
    pub(crate) rt: tokio::runtime::Handle,
    pub(crate) writer: Arc<RepositoryWriter<S, G>>,
}

impl<S, G> core::fmt::Debug for BlockingWriter<S, G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockingWriter").finish_non_exhaustive()
    }
}

impl<S, G> RepositoryPut for BlockingWriter<S, G>
where
    S: nv_stx_cp_019_tikv_metadata::lb_adapter::PolicyStateStore + Send + Sync,
    G: nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns + Send + Sync,
{
    fn inline_max(&self) -> u64 {
        self.writer.limits.inline_max
    }
    fn put(&self, binding: &AttemptBinding, input: &PutInput) -> Result<Receipt, ErrorCode> {
        self.rt.block_on(self.writer.put(binding, input))
    }
}

#[cfg(test)]
mod tests;
