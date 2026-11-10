//! nv-stx-kernel-clock: the kernel's view of the realtime clock, read with one read-only `adjtimex(2)` call.
//!
//! The input of nv-stx-lb's product `QualifiedNow` producer (SEAM-06 OD-LK-25 widened, XO ruling on q89 option A, 10
//! November 2026) and of nv-stx-storage's start-up identity checks (OD-LK-25 widened again, XO ruling of 10 November
//! 2026 under the operator's standing order). The decision (synchronised, error bound) is the consumer's; this crate
//! only reads. It is its own
//! crate so that its unsafe block never enters a core-only graph (SEAM-01 INV-WS-09).
#![deny(unsafe_code)]

// the allowlisted module (schemas/workspace/unsafe-allowlist.toml): one read-only adjtimex(2) call
#[allow(unsafe_code)]
mod adjtimex;

pub use adjtimex::{KernelClockReading, STA_NANO, STA_UNSYNC, TIME_ERROR, read};
