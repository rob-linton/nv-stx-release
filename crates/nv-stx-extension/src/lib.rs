//! `nv-stx-extension`: ExtensionHost, BindingResolver, ProcessingBroker, JobCoordinator and sandbox (SEAM-16).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-16-plugin-extension.md`.
//! WP-M0-15 slice 1 adds the `nvwk/1` frame codec and `HELLO` negotiation (`rpc`), the plan cache with the shared
//! empty plan (`resolver`), broker handle tables and host-call allowlists (`broker`) and the sandbox policy
//! (`sandbox::policy`). Interim prototypes until the Gate B2 freeze (SEAM-16 §9 M0).
#![deny(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod broker;
pub mod gate;
pub mod providers;
pub mod resolver;
pub mod rpc;
pub mod sandbox;
// WP-D1-07 task 2: the host's worker supervisor (SEAM-16 §3.21)
pub mod supervisor;
pub mod zero_plugin;
