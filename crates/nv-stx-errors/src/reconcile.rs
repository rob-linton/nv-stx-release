//! `ReconcileRef` and `Reconciled` (SEAM-20 §3.17). IDs are raw integers so this L0 crate stays free of
//! `nv-stx-types` (OD-ERR-01 (a)); the owning seams convert their typed IDs at the raise site.

/// The identity by which an ambiguous outcome is reconciled before any replay (SEAM-20 §3.17, INV-ERR-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReconcileRef {
    /// A publication or metadata commit: SEAM-05/SEAM-08 `CommitId`, also `MD_AMBIGUOUS_COMMIT` (operator audience).
    Commit {
        /// SEAM-02 `CommitId` (ID kind 0x0006) as raw bytes.
        commit_id: u128,
    },
    /// A multipart upload or one of its parts (own scope).
    Upload {
        /// Upload ID.
        upload_id: u128,
        /// Part number, when the ambiguity concerns one part.
        part: Option<u32>,
    },
    /// A management or console operation (SEAM-17/SEAM-23; own scope).
    Operation {
        /// Operation ID.
        operation_id: u128,
    },
    /// Replay with the same idempotency key; only the 8-byte fingerprint is carried.
    Idempotency {
        /// Key fingerprint (never the key itself).
        key_fingerprint: [u8; 8],
    },
    /// A SEAM-16 job attempt.
    Job {
        /// Job ID.
        job_id: u128,
        /// Attempt number.
        attempt: u32,
    },
    /// A SEAM-23 console channel request, keyed by its `operation_key` fingerprint.
    ChannelOperation {
        /// `operation_key` fingerprint.
        key_fingerprint: [u8; 8],
        /// Artifact digest of a transfer, when one is involved.
        artifact_digest: Option<[u8; 32]>,
    },
    /// A SEAM-15 key lease.
    KeyLease {
        /// Lease ID.
        lease_id: u128,
    },
    /// A SEAM-26 vendor or platform task, reconciled with its owning controller.
    VendorTask {
        /// Owner code.
        owner: u16,
        /// Task identity.
        task: [u8; 16],
    },
    /// A SEAM-24 checkpoint.
    Checkpoint {
        /// Checkpoint ID.
        checkpoint_id: u128,
    },
}

/// Result of reconciling an ambiguous outcome (SEAM-20 §3.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reconciled<T> {
    /// The original effect happened; return its result.
    Committed(T),
    /// Proven absent and fenced, so it can never commit later; safe to retry as a new request.
    NotCommitted,
    /// The reconcile deadline was reached; surface `outcome_unknown` again, never success.
    StillUnknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconcile_ref_stays_within_64_bytes() {
        // §3.7 field table: `reconcile` is at most 64 B.
        assert!(core::mem::size_of::<ReconcileRef>() <= 64);
    }
}
