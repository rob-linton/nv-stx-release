//! `nv-stx-build`: the one build pipeline of `cargo xtask dist` and `nv-stx-plugin pack`, and the build record
//! (SEAM-01 §3.16, 0.15; INV-WS-56).
//!
//! Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md` §3.16. [`pipeline::build`] runs the policy-free
//! half of an artifact build: the resolved graph, one locked fetch, the scrubbed offline `unshare -rn` build, the ELF
//! checks, the debug split, the SBOM and the record, written last by atomic rename. The caller's policy (which
//! workspace gates run, how the toolchain pin and the unsafe/FFI inventory are checked, where a crate comes from) is
//! the [`pipeline::Gates`] trait: `xtask dist` implements it with the workspace gates, `nv-stx-plugin pack` with a
//! plugin project's. [`record`] holds the build-record types (`nv-stx.workspace.build-record.v1`), re-exported by
//! `nv-stx-testkit::build_record`. [`deb`] writes the core-only `.deb` in the SEAM-19 §3.16 dialect for
//! `cargo xtask package-core` (SEAM-19 0.21).
#![forbid(unsafe_code)]

pub mod deb;
pub mod elf;
pub mod graph;
pub mod pipeline;
pub mod record;
mod util;

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.78";
