//! `nv-stx-fabric`: the safe wrapper of the fabric shim (SEAM-10 §3.24; D35 item 4).
//!
//! `FabricShim::load` admits a shim artifact the way SEAM-10 §3.2 admits the NVIDIA shim (open, refuse a writable
//! file, re-hash the open descriptor, `dlopen("/proc/self/fd/N")`, never `dlclose`), checks its ABI and build flags
//! (production refuses a null-backend build, as INV-FFI-24), and `probe` returns an owned, validated
//! `FabricReport`. The qualification rule that turns a report into a registration lives in the provider
//! (`providers/fabric-transport`), the only `[fabric-providers]` package (SEAM-01 §3.3, CT-WS-54).
//!
//! This crate may depend only on L0 (SEAM-01 §3.3 L2n), so it does not share `nv-stx-nvidia`'s admission code: the
//! generic-host graph audit forbids `nv-stx-nvidia*`, and both copies are SEAM-10's.
#![deny(unsafe_code)]
#![deny(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-10-native-ffi.md`).
pub const SEAM_VERSION: &str = "0.7";

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod ffi;

mod admit;
mod report;
mod shim;

pub use admit::{
    AdmissionError, FabricArtifact, NodeMode, REQUIRED_ABI_MINOR, SignatureState, build_flags,
    check_build,
};
/// The loader's error, carried by `FabricError::Load`; re-exported so callers never depend on `nv-stx-fabric-sys`.
pub use nv_stx_fabric_sys::LoadError;
pub use report::{Emulation, FabricReport};
pub use shim::{FabricBuildInfo, FabricError, FabricShim, FabricStatus};
