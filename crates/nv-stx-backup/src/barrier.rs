//! SEAM-24 §3.7.2: the barrier a checkpoint covers, the per-partition `commit_order` vector the kernel read from the
//! outbox partition heads at the protected timestamp `barrier_ts`, its canonical digest and dominance. Pure: the
//! SHA-256 is the caller's, as in [`crate::container`].

/// The digest's domain (SEAM-24 §3.7.2: `"NXBV" ‖ barrier_ts ‖ partitions ‖ last_order[]`, big-endian).
pub const DOMAIN: [u8; 4] = *b"NXBV";

/// A barrier: `last_order[p]` is the last `commit_order` of partition `p` at or before `barrier_ts` (0: none yet).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarrierVector {
    /// PD TSO of the protected snapshot (SEAM-03 §3.14).
    pub barrier_ts: u64,
    /// P, fixed at namespace creation (SEAM-03).
    pub partitions: u16,
    /// One entry per partition.
    pub last_order: Vec<u64>,
}

impl BarrierVector {
    /// Whether the vector has exactly `partitions` (at least one) entries and a non-zero timestamp.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.partitions > 0
            && self.last_order.len() == usize::from(self.partitions)
            && self.barrier_ts > 0
    }

    /// The digest's input: [`DOMAIN`] ‖ `barrier_ts` u64 ‖ `partitions` u16 ‖ each `last_order` u64, big-endian.
    #[must_use]
    pub fn digest_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + 8 * self.last_order.len());
        out.extend_from_slice(&DOMAIN);
        out.extend_from_slice(&self.barrier_ts.to_be_bytes());
        out.extend_from_slice(&self.partitions.to_be_bytes());
        for o in &self.last_order {
            out.extend_from_slice(&o.to_be_bytes());
        }
        out
    }

    /// The canonical digest, SHA-256 (`sha256`) of [`Self::digest_input`].
    #[must_use]
    pub fn digest(&self, sha256: &dyn Fn(&[u8]) -> [u8; 32]) -> [u8; 32] {
        sha256(&self.digest_input())
    }

    /// Whether `self` strictly dominates `prev` (SEAM-24 §3.7.2): both well formed over the same partitions, a later
    /// `barrier_ts`, and no partition behind. An equal barrier does not dominate; another partition count never does
    /// (it forces a new chain, §3.7.3).
    #[must_use]
    pub fn dominates(&self, prev: &BarrierVector) -> bool {
        self.is_well_formed()
            && prev.is_well_formed()
            && self.partitions == prev.partitions
            && self.barrier_ts > prev.barrier_ts
            && self
                .last_order
                .iter()
                .zip(&prev.last_order)
                .all(|(now, then)| now >= then)
    }
}
