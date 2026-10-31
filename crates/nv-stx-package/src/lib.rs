//! `nv-stx-package`: artifact container, digests, signature envelope, manifest types and PackageVerifier (SEAM-19, SEAM-16).
//!
//! Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md` §3.14-§3.15 and
//! `schemas/formats/artifact-container.v1.md`; `PLANS/architecture/seams/SEAM-16-plugin-extension.md` owns the
//! `extension` object and V8-V12, which are not implemented yet (step 8 refuses `plugin`/`provider` artifacts).
//!
//! - [`verify_stream`] / [`verify_slice`]: SEAM-19 §3.15 steps 2-14 with bounded memory.
//! - [`ArtifactWriter`]: the `.nvx` v1 writer (two-pass, streaming).
//! - [`TrustPolicy`]: the package trust policy with the F83 fixture-key rule.
//!
//! Golden fixtures (`schemas/formats/fixtures/artifact/`) come from the independent reference
//! `tools/fixture-ref/nvx.py`; `tests/ct_dep_11_nvx_golden.rs` requires this crate to reproduce every verdict.
//!
//! Interim (WP-M0-07): `ArtifactDigest` (SEAM-02 §3.7b) and the `DEP_*` registry fragment do not exist yet, so
//! digests are `[u8; 32]` and errors carry [`DepCode`]; see `digest` and `error`.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub mod digest;
pub mod dsse;
pub mod error;
pub mod json;
pub mod manifest;
pub mod tar;
pub mod trust;
pub mod verify;
pub mod writer;

pub use digest::{Sha256Bytes, digest_text, parse_digest_text, sha256};
pub use error::{DepCode, Rejection, VerifyError};
pub use manifest::ArtifactManifest;
pub use trust::{PolicyClass, PolicyInvalid, TrustPolicy};
pub use verify::{
    AdmissionMode, DiscardSink, PlatformFacts, ProvenanceStatus, SignatureStatus, StagingSink,
    VerificationPolicy, Verified, verify_slice, verify_stream,
};
pub use writer::{ArtifactWriter, FileSource, WriteError, WriterFile};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "0.4";

/// Every seam this crate owns, with the document version it implements (SEAM-01 §3.8).
pub const SEAM_VERSIONS: &[(&str, &str)] = &[("SEAM-16", "0.2"), ("SEAM-19", "0.4")];
