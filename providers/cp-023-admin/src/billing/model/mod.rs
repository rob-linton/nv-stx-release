//! The pure billing model (SEAM-25 §3.15-§3.17): pricing, rating and invoices, with no I/O, clock, randomness,
//! environment, locale, hash-map iteration or floating point (INV-BIL-07).

pub mod documents;
pub mod invoice;
pub mod pricing;
pub mod rating;
