//! The NVJ1 host installation journal (SEAM-19 §3.20, the only definition of its bytes; WP-D0-04 task 3).
//!
//! The frame codec, its CRC-32C, the recovery scan and the `JournalHeader` payload are `nv-stx-journal`'s, the one
//! NVJ1 codec of the agent and the root core updater (SEAM-01 0.48, INV-WS-61); this module keeps no copy. Here is the
//! durable store ([`store`]: one `fdatasync` per batch before any acknowledgement, segment roll by temp file, `fsync`,
//! rename and directory `fsync`, the budgets, `MGT_LOCAL_PERSIST_FAILED` before a write and `ERR_OUTCOME_UNKNOWN`
//! after a failed write or sync); its first caller is the bootstrap store (`bootstrap_store`, WP-D0-05 S4b).
//!
//! SEAM-19 INV-DEP-09: a mutation whose state or audit record cannot be persisted is rejected, and read-only
//! diagnosis remains. Recovery never resets state: a damaged journal becomes `ReadOnly`, never empty.
// On-disk journal bytes are untrusted at recovery: the parser must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub(crate) mod store;
