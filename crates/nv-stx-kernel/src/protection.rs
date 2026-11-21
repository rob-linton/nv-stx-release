//! Protection guards (SEAM-01 §3.5 kernel). So far only [`recovery`]: the SEAM-24 checkpoint ticket IDs and the
//! acceptance decision (S4.18 T2-1b), behind the kernel feature `object` (storage's kernel).

pub mod recovery;
