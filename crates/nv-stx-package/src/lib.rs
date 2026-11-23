//! `nv-stx-package`: artifact container, digests, signature envelope, manifest types and PackageVerifier (SEAM-19, SEAM-16).
//!
//! Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md` §3.14-§3.15 and
//! `schemas/formats/artifact-container.v1.md`; `PLANS/architecture/seams/SEAM-16-plugin-extension.md` owns the
//! `extension` object and the extension checks V8-V12 that step 8 runs ([`extension`]; V9 calls SEAM-17's
//! `nv_stx_mgmt_api::pcfg` lint). A `plugin`/`provider` artifact passes step 8 only when all of them pass, under the
//! installing authority and ceilings its [`VerificationPolicy`] names.
//!
//! - [`verify_stream`] / [`verify_slice`]: SEAM-19 §3.15 steps 2-14 with bounded memory.
//! - [`ArtifactWriter`]: the `.nvx` v1 writer (two-pass, streaming).
//! - [`TrustPolicy`]: the package trust policy with the F83 fixture-key rule.
//! - [`assemble::dev_package_from_dist`]: unsigned `dev-local` manifests from `cargo xtask dist` outputs (WP-D1-05).
//!
//! Golden fixtures (`schemas/formats/fixtures/artifact/`) come from the independent reference
//! `tools/fixture-ref/nvx.py`; `tests/ct_dep_11_nvx_golden.rs` requires this crate to reproduce every verdict.
//!
//! The artifact identity is [`ArtifactDigest`] from `nv-stx-types` (SEAM-02 §3.7b), re-exported here. Errors carry
//! [`DepCode`], whose names are the `schemas/errors/dep.v1.toml` codes.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// S4.13 slice 2: the facts of an installed `nvidia-shim` release for the agent's admitted-native document.
pub mod admitted_native;
pub mod assemble;
pub mod core_deb;
pub mod digest;
pub mod dsse;
mod elf;
pub mod error;
pub mod extension;
mod generated;
pub mod json;
pub mod manifest;
pub mod pinned;
pub mod signing_request;
pub mod tar;
pub mod trust;
/// OQ-D0-17 (B) slice 2: the interim upstream build record of a `third-party-runtime` entrypoint (OD-DEP-30 open).
pub mod upstream_build;
pub mod verify;
pub mod writer;

pub use digest::{ArtifactDigest, Sha256Bytes, artifact_digest, sha256};
pub use error::{DepCode, Rejection, VerifyError};
pub use extension::ceilings::{
    CapabilityRegistry, CeilingSet, Ceilings, InstallAuthority, SANDBOX_MAXIMA, WorkerMaxima,
};
pub use manifest::{ArtifactManifest, DeploymentProfile, TargetTriple};
pub use trust::{PolicyClass, PolicyInvalid, TrustPolicy};
pub use verify::{
    AbiBasis, AdmissionMode, BUILD_TYPE_NATIVE_CMAKE, BUILD_TYPE_XTASK_DIST, DiscardSink,
    PlatformFacts, Precheck, PrecheckPolicy, ProvenanceStatus, SignatureStatus, StagingSink,
    StepResult, TARGET_STEPS, VerificationPolicy, Verified, files_vendor_linked, vendor_pins_apply,
    verify_slice, verify_stream, verify_target_independent,
};
pub use writer::{ArtifactWriter, FileSource, WriteError, WriterFile};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "1.0";

/// Every seam this crate owns, with the document version it implements (SEAM-01 §3.8).
pub const SEAM_VERSIONS: &[(&str, &str)] = &[("SEAM-16", "1.0"), ("SEAM-19", "1.0")];
