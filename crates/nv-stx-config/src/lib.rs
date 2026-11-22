//! `nv-stx-config`: config schema, paths, resource presets, devmode::NodeMode and readiness records (SEAM-19).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-19-deployment-runtime.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-19-deployment-runtime.md`).
pub const SEAM_VERSION: &str = "1.0";

/// The admitted native-shim document `nv-stx.admitted-native.v1` the agent writes for storage (S4.13 slice 2, R34).
pub mod admitted_native;
pub mod advisory;
pub mod audit_export_cursor_record;
pub mod bom;
pub mod bootstrap;
pub mod core_layout;
pub mod core_update;
/// The node's desired configuration document and its `0x8081` `NodeDesiredConfig` record (SEAM-17 §3.22 interim).
pub mod desired_config;
/// Controlled development dumps (S2.11 slice 2): the writer's request file, the capture label, the dumpable-unit rule.
pub mod dev_dump;
pub mod devmode;
pub mod devmode_record;
pub mod effective;
pub mod helper;
pub mod installation_record;
/// The per-launch supervisor-channel instance token (SEAM-19 §3.6 `UnitControl`, §3.7; SEAM-17 §3.21.1 `HelloAck`).
pub mod instance_token;
pub mod ip_accounting;
pub mod layering;
pub mod observability_record;
pub mod placement;
pub mod preset;
pub mod provider_desired;
pub mod provider_run;
pub mod readiness;
pub mod role_activation;
pub mod staged_artifact;
pub(crate) mod strict_json;
pub mod supervision;
pub mod trust_record;
pub mod updater_journal;
/// The `0x0044 CoreUpgradeFromFingerprint` record: the running agent's executable SHA-256 at a start from the bootstrap
/// core (non-critical; XO ruling on #3905's MAJOR).
pub mod upgrade_from_fingerprint;
pub mod upgrade_record;
pub mod upload_progress;
/// The storage service's webhook files and the host-journal type `0x0045` `WebhookFileDelivery` payload (CP-001 /
/// S4.23 T2 (b) P1).
pub mod webhook_file;
pub mod worker_slots;
