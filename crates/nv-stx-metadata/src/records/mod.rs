//! Record body schemas (SEAM-03 §3.6). Bodies are proto3 messages hand-written from `schemas/records/md/*.proto` and
//! held to them by golden fixtures; every decode applies the §3.6.11 rules before a body is used.

// The six bodies one simple publication writes (SEAM-03 0.9 §3.6.11).
pub mod publication;
// RecordDirectory 0x22 and the inline ManifestPage 0x20 body (SEAM-03 0.13 §3.6.11, R9-R12).
pub mod record_directory;
