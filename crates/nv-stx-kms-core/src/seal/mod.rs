//! Seal states, unseal and escrow (SEAM-22 §3.14): `shamir-gf256-v1`, the canonical bytes of the escrow
//! record and the unseal manifest, the unseal step that opens the state store, and U1 peer unseal.

pub mod manifest;
pub mod peer_unseal;
pub mod shamir;
pub mod unseal;
