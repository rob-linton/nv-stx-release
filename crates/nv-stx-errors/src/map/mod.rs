//! Surface mappings of the error model (SEAM-20 §3.20-§3.26). Each renderer is pure: no I/O, no allocation, and
//! no success branch (INV-ERR-01).

pub mod cli;
#[cfg(feature = "serde")]
pub mod problem;
