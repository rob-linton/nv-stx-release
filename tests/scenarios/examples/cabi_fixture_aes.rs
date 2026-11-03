//! CT-EXT-46 fixture (S0.15 PR-3; test tooling, never packaged): the CP-011 AES-256-GCM provider of
//! `support/providers.rs`, exported as a cdylib through the provisional provider C ABI (SEAM-16 0.19 §3.19.4).
// the export_provider! expansion (#[unsafe(no_mangle)] and one unsafe block); test tooling, outside every artifact
#![allow(unsafe_code)]

#[path = "support/providers.rs"]
mod providers;

nv_stx_provider_abi::export_provider!(providers::Aes);
