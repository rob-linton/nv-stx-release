//! Seal states, unseal and escrow (SEAM-22 §3.14): `shamir-gf256-v1`, the canonical bytes of the escrow
//! record and the unseal manifest, and the unseal step that opens the state store.

pub mod manifest;
pub mod shamir;
pub mod unseal;
