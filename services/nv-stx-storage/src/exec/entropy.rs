//! The exec path's `IdEntropy` (D36 D9-3 plan §5): the OS CSPRNG (aws-lc-rs `SystemRandom`), from which the storage
//! kernel mints a PUT's `CommitId`, `ManifestId`, `StagingLeaseId` and record IDs (`ids::mint::<Storage, K>`). It
//! follows the lb's `Entropy`: an RNG failure is `DomainError::InvalidId`, never a substitute ID.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_types::DomainError;
use nv_stx_types::id::IdEntropy;

/// The OS CSPRNG; holds no state of its own.
pub(crate) struct OsEntropy(SystemRandom);

impl OsEntropy {
    /// The OS CSPRNG.
    pub(crate) fn new() -> Self {
        Self(SystemRandom::new())
    }
}

impl IdEntropy for OsEntropy {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        // SEAM-02 INV-DM-24: an unavailable CSPRNG yields no ID (SEAM-20 §3.6 `DM_INVALID_ID`), never zeros
        self.0.fill(out).map_err(|_| DomainError::InvalidId)
    }
}
