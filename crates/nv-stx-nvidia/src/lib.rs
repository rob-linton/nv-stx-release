//! `nv-stx-nvidia`: safe wrappers over nv-stx-nvidia-sys and capability discovery (SEAM-10).
//!
//! Contract: `PLANS/architecture/seams/SEAM-10-native-ffi.md` §3.14. WP-M0-09 task 1 part B1 provides the loader
//! surface: `AdmittedArtifact`, `ShimLibrary::load` with the §3.2 admission checks, `ShimStatus`, `NativeContext`
//! and discovery. `Region`, `RegistrableMemory`, `Engine` and the in-flight/quarantine machinery are part B2.
#![deny(unsafe_code)]
#![deny(
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-10-native-ffi.md`).
pub const SEAM_VERSION: &str = "0.1";

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod ffi;

mod admit;
mod context;
mod status;

pub use admit::{
    AdmissionError, AdmittedArtifact, NodeMode, REQUIRED_ABI_MINOR, SignatureState, build_flags,
    check_build,
};
pub use context::{
    ContextConfig, DeviceObservation, EngineObservation, NativeContext, NativeError, ShimBuildInfo,
    ShimLibrary, Support,
};
pub use ffi::CallError;
pub use status::ShimStatus;
