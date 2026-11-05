//! Surface mappings of the error model (SEAM-20 §3.20-§3.26). Each renderer is pure: no I/O and no success
//! branch (INV-ERR-01). Only `rpc` allocates, because the `ErrorStatus` it builds and decodes carries owned strings.

pub mod cli;
#[cfg(feature = "serde")]
pub mod problem;
pub mod rpc;
pub mod s3;
