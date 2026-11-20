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
pub const SEAM_VERSION: &str = "1.0";

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod ffi;

mod admit;
// WP-M0-09 task 2 (S0.9): the registration budget against RLIMIT_MEMLOCK, parsed from /proc texts the caller reads.
pub mod budget;
mod context;
mod device;
mod engine;
pub mod lifecycle;
mod region;
// Task 2a part ii (SEAM-10 §3.12): the capability report.
pub mod report;
mod status;

// Part B3b (SEAM-10 §3.14): devices, regions, engines and tasks over the shim.
pub use budget::{PoolUnfit, RegistrationBudget};
pub use device::Device;
pub use engine::{
    CUOBJ_ABI_MINOR, CUOBJ_MAX_SGE, CUOBJ_MAX_TASK_BYTES, CUOBJ_MAX_TOKEN_LEN, Codec, Completion,
    CuObjToken, EC_MATRIX_CAUCHY_GF256, Engine, EngineConfig, EngineKind, FenceMode, FenceOutcome,
    Op, TaskId, check_cuobj,
};
pub use ffi::{OwnedBuffer, RegistrableMemory};
// S0.9 task 5: what a context's fail-stop does (latch, or exit for a supervised restart) and the dedicated status.
pub use lifecycle::{FAIL_STOP_EXIT_STATUS, FailStopPolicy};
pub use region::{Access, OwnerTag, RangeRef, Region, check_range};

pub use admit::{
    AdmissionError, AdmittedArtifact, NodeMode, REQUIRED_ABI_MINOR, SignatureState, build_flags,
    check_build,
};
pub use context::{
    ContextConfig, DeviceObservation, EngineObservation, NativeContext, NativeError, ShimBuildInfo,
    ShimLibrary, Support,
};
pub use ffi::CallError;
pub use report::{
    AdmissionPolicy, CAPABILITY_REPORT_SCHEMA, CapabilityReport, Effective, QualificationManifest,
    ReportContext, ReportSource, ServiceKind,
};
pub use status::ShimStatus;
