//! Record body schemas (SEAM-03 §3.6). Bodies are proto3 messages hand-written from `schemas/records/md/*.proto` and
//! held to them by golden fixtures; every decode applies the §3.6.11 rules before a body is used.

// SEAM-03 §3.6.11 (0.9): the six bodies one simple publication writes.
pub mod publication;
