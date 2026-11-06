//! The pure billing model (SEAM-25 §3.15-§3.16): pricing and rating, with no I/O, clock, randomness, environment,
//! locale, hash-map iteration or floating point (INV-BIL-07).

pub mod pricing;
pub mod rating;
