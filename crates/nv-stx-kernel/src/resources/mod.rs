//! Kernel resource lifetimes (SEAM-01 §3.5: the kernel owns buffer and resource lifetimes, no product algorithm).
//!
//! - [`buffers`]: the host-memory buffer broker, the authority and lifetime ledger for every pooled host slot
//!   (SEAM-09 L77, §3.4-§3.6; WP-D0-13 S1.2).

pub mod buffers;
