//! What a PUT's W1 admission decided about its quota, carried to its publication's E8 (SEAM-21 slice 2; SEAM-05 G10,
//! E8). Plain values only, as the metering capture point (`super::metering`): the arithmetic is nv-stx-admission's
//! `escrow`, the records nv-stx-metadata's, the transactions nv-stx-object-io's `pipeline::quota`.
//!
//! Owner rulings: only a bucket whose limits document holds a finite `logical_total_bytes` ceiling gets a
//! [`QuotaCommit`] (R1); E8 never re-reads the document, so the ceiling W1 read travels here (R2); a PUT admitted in
//! process (the one-sync hold) commits as [`QuotaMode::AdmittedLocal`] (R6).

use nv_stx_types::id::ReservationId;

/// How the commit converts the PUT's charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaMode {
    /// A durable reservation (mode T, OD-ADM-02). `reservation` is the QuotaReservation `0x60` record the commit's
    /// guard G10 requires and E8 deletes; `None` when W1 found a net change at or below zero and wrote none
    /// (OD-ADM-06). `amount` is what W1 reserved (0 with no record).
    Reserved {
        reservation: Option<ReservationId>,
        amount: u64,
    },
    /// Admitted in process under the one-sync hold, or replayed after a crash (R6): E8 adds the net change and never
    /// refuses.
    AdmittedLocal,
}

/// A limited bucket's quota decision for one PUT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaCommit {
    /// The bucket's `logical_total_bytes` `Max(n)` as W1 read it.
    pub ceiling: u64,
    /// How E8 converts it.
    pub mode: QuotaMode,
}
