//! Kernel audit admission, S1 half (SEAM-18 §3.7 "S1, the node protected spool", "Integrity alarms", "Rejection
//! folding"; §3.8 "The spool segment"; §3.9). Feature `audit-spool`, granted to nv-stx-storage alone (SEAM-01 0.77,
//! `[kernel-features]`); it carries the kernel's only edges to `nv-stx-journal` (the NVJ1 codec), `rustix` (`fs`) and
//! `nv-stx-telemetry`.
//!
//! - [`spool`]: the spool's files: open and recovery, the boot, the one segment per boot, group-commit append.
//! - [`writer`]: the writer thread: the after-the-answer queue, the fold and dedupe tables, event building and the
//!   reserve tiers.
//!
//! Not in this slice (owed): segment rolling, the T1/T2 forwarder (OD-TEL-24), `AuditAdmission::admit` futures for
//! acknowledged mutations, the `forged_peer` producer, and `auz.credential.seal_integrity_failed` (its details
//! message is SEAM-14's and owed).

pub mod spool;
pub mod writer;

#[cfg(test)]
mod tests;
