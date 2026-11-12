//! Kernel resource lifetimes (SEAM-01 §3.5: the kernel owns buffer and resource lifetimes, no product algorithm).
//!
//! - [`buffers`]: the host-memory buffer broker, the authority and lifetime ledger for every pooled host slot
//!   (SEAM-09 L77, §3.4-§3.6; WP-D0-13 S1.2).
//! - [`metering`]: the metering capture point of a publication transaction, disabled by default (SEAM-25 §3.8,
//!   §3.22.4; WP-D0-13 task 8).
//! - [`admission`]: what a PUT's W1 quota admission decided, carried to its E8 (SEAM-21 slice 2).
//! - [`audit`] (feature `audit-spool`, storage only): the S1 node spool and its after-the-answer writer (SEAM-18
//!   §3.7-§3.9).

pub mod admission;
#[cfg(feature = "audit-spool")]
pub mod audit;
pub mod buffers;
pub mod metering;
