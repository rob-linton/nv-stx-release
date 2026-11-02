//! The NVJ1 host installation journal (SEAM-19 §3.20, the only definition of its bytes; WP-D0-04 task 3).
//!
//! Slice 1: the frame codec ([`frame`]), its CRC-32C ([`crc32c`]) and the recovery scan ([`recover`]), pure and off
//! card. The durable store (one `fdatasync` per batch before any acknowledgement, segment roll by temp file, `fsync`,
//! rename and directory `fsync`, the budgets, `MGT_LOCAL_PERSIST_FAILED`) is the next slice; until then nothing
//! outside the tests calls this module.
//!
//! SEAM-19 INV-DEP-09: a mutation whose state or audit record cannot be persisted is rejected, and read-only
//! diagnosis remains. Recovery never resets state: a damaged journal becomes `ReadOnly`, never empty.
// On-disk journal bytes are untrusted at recovery: the parser must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub(crate) mod crc32c;
pub(crate) mod frame;
pub(crate) mod recover;
pub(crate) mod store;
