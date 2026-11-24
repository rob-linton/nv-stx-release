//! `nv-stx-mgmt-api`: management and /dev/v1 API types, OpenAPI generation and the generated client (SEAM-17).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: `PLANS/architecture/seams/SEAM-17-management-api.md`.
//! Bodies arrive with the work packages that own this crate.
#![forbid(unsafe_code)]
// Parsers of untrusted bytes must not panic (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

/// The node's accelerator view (SEAM-17 §3.12, §3.20; S4.13 slice 1): `GET /v1/system/nodes/{node_id}/accelerators`.
pub mod accelerators;
/// Node-local accounts a node administrator creates, lists and disables (S0.7 WP-M0-07 task 7).
pub mod accounts;
/// The node's audit events (SEAM-17 §3.12 Evidence row; SEAM-18 §3.10): `GET /v1/system/audit`.
pub mod audit;
pub mod auth;
/// The node's configuration state (SEAM-17 §3.22): `GET /v1/system/config`.
pub mod config;
pub mod console;
#[cfg(feature = "dev")]
pub mod dev;
/// The node's diagnostics, one bounded list of facts the agent already reports (SEAM-17 §3.12; S1.6 task 5):
/// `GET /v1/system/diagnostics`.
pub mod diagnostics;
/// Discovery bodies (SEAM-17 §3.11, §3.25): capabilities, readiness and the served OpenAPI document.
pub mod discovery;
/// The `nv-stx.mgmt-handler.v1` dispatch bodies (SEAM-17 §3.2.1): `DispatchRequest` and `DispatchResponse`.
pub mod dispatch;
/// The node's administrative event stream (SEAM-17 §3.12 Evidence row): `GET /v1/events`, `text/event-stream`.
pub mod events;
/// The `0x0043` ExternalEvidence host-journal payload codec (S2.12; SEAM-17 §3.18.7, §3.13.1).
pub mod external_evidence;
pub mod footprint;
pub mod generated;
pub mod health;
/// The `0x0042` IdempotencyRecord host-journal payload codec (SEAM-17 §3.6; SEAM-20 §3.16 record fields).
pub mod idempotency;
/// The status of one bucket's typed indexes (SEAM-17 API-B09; SEAM-03 §3.11): ADMIN `GET B/metadata-indexes`,
/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes`.
pub mod indexes;
/// `POST /v1/system/plugin-installations` (SEAM-17 §3.14.3, S1.7 PR-2): the v1 request and its 202 answer.
pub mod installation;
/// A system installation's `system`-scope settings (EX-D0-04 configure, the storage half): `ConfigChanges` and the
/// pure check against the release descriptor.
pub mod installation_config;
/// The node's inventory view (SEAM-17 §3.12; SEAM-11 §3.5 `NodeInventoryReport`):
/// `GET /v1/system/nodes/{node_id}/inventory`.
pub mod inventory;
pub mod jcs;
/// One user-callable `job.requested` job (S3.9 slice 5, API-P04): `POST /v1/namespaces/{namespace_id}/jobs`.
pub mod jobs;
/// One officer unseal share for the card's own sealed nv-stx-kms (SEAM-22 §3.14 U2; WP-D3-14 task 5):
/// `POST /v1/system/kms/unseal-shares`, and its progress read `GET /v1/system/kms/status`.
pub mod kms;
/// The node agent's own `nvstx.log.v1` log (SEAM-17 §3.12 Evidence row; SEAM-18 §3.4): `GET /v1/system/logs`.
pub mod logs;
pub mod meta;
/// The node's system-scope metrics (SEAM-17 §3.12, the M1 row; SEAM-18 §3.11, §3.29): `GET /v1/system/metrics`.
pub mod metrics;
/// The node view (SEAM-17 §3.12 node routes, self only): `GET /v1/system/nodes/{node_id}`.
pub mod node;
/// The node's observability configuration (SEAM-17 §3.12 Observability row; SEAM-18 §3.29):
/// `POST /v1/system/observability/config/validate`.
pub mod observability;
/// The `0x0040` OperationRecord host-journal payload codec, its fold and the wire `Operation` (SEAM-17 operations).
pub mod operation;
/// The node's platform resource-ownership view (SEAM-17 §3.12; SEAM-26 §3.26):
/// `GET /v1/system/nodes/{node_id}/resource-ownership`.
pub mod ownership;
pub mod package;
/// The bounded, fail-closed descriptor admission lint SEAM-16 V9 runs (SEAM-17 §3.16 subset; SEAM-16 §3.22.6).
pub mod pcfg;
/// The node's platform baseline as the admitted preset states it (SEAM-17 §3.12 node routes; SEAM-26 §3.10, §3.26):
/// `GET /v1/system/nodes/{node_id}/platform-baseline`.
pub mod platform_baseline;
/// (S4.20 P1b-1) The bodies of the generic provider operations a provider forwards to storage over `0x0101`:
/// `outbox.consumer_read`, `outbox.consumer_ack` and `records.commit`.
pub mod provider_records;
/// The node's package staging reservations (SEAM-17 §3.12 node routes):
/// `GET /v1/system/nodes/{node_id}/reservations`.
pub mod reservations;
// WP-D1-18 slice 1a: the 0x8012 RecoveryPolicy payload and the policy route's wire types (SEAM-17 §3.19)
pub mod recovery;
/// The node's resource policy view (SEAM-17 §3.12; SEAM-19 §3.10 `[resources]`):
/// `GET /v1/system/nodes/{node_id}/resource-policy`.
pub mod resource_policy;
/// The compiled route registry (SEAM-17 §3.2): the hand-written row types and the generated [`ROUTES`].
pub mod route;
/// The supervisor-channel (SCC) messages of `schemas/rpc/mgmt/v1/service-control.proto` (SEAM-17 §3.21.1), first
/// slice: `Hello`/`HelloAck` with the per-launch instance-token check, and the `KmsAdmin`/`KmsAdminResult` relay.
pub mod scc;
/// Typed metadata search (SEAM-17 API-B09; SEAM-03 §3.11): `POST /v1/search`.
pub mod search;
/// Role and provider upgrades, served for `native-dependency` only (SEAM-17 §3.12; SEAM-19 §3.19; S2.2 task 7b):
/// `/v1/system/service-upgrades`.
pub mod service_upgrade;
/// The node's storage discoveries (SEAM-17 §3.12 node routes; SEAM-04 §3.2 `StorageDiscovery`):
/// `GET /v1/system/nodes/{node_id}/storage-discoveries`.
pub mod storage_discoveries;
/// The node-local support bundle (SEAM-17 §3.12 Evidence row; SEAM-18 §3.21): `POST /v1/system/support-bundles`.
pub mod support_bundle;
/// The node's topology view (SEAM-17 §3.12; SEAM-11 §3.6 tags): `GET /v1/system/nodes/{node_id}/topology`.
pub mod topology;
/// The package trust policy view (SEAM-19 §3.15; S1.6 S6-R20): `GET /v1/system/trust`.
pub mod trust;
pub mod upgrade;
/// One bucket's whole version counts (SEAM-17 API-B09; SEAM-03 §3.7 `count_bucket_versions`):
/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts`.
pub mod version_counts;
/// The structured plugin-change warning (SEAM-17 §3.9, INV-MGT-21): the fixed MVP §20 L1456 text.
pub mod warning;
/// The storage service's webhook files (CP-001 / S4.23 T2 (b) P1): `PUT /v1/system/config/webhook-files/{name}`.
pub mod webhook_files;

pub use route::{REGISTRY_VERSION, ROUTES};

/// The management API ABI the agent implements: the `major.minor` that an artifact manifest's `abi.mgmt_api`
/// (SEAM-19 §3.14) must name for step 6 to pass (SEAM-17 §5); the routes are served under `/v1`. It is NOT
/// [`SEAM_VERSION`], so editing the seam document never changes which artifacts a node admits.
pub const MGMT_API_ABI: &str = "1.0";

/// The management problem document (SEAM-17 §3.8 uses SEAM-20 §3.21 unchanged). Defined once, in `nv-stx-errors`
/// (SEAM-20 §3.1 `map/problem.rs`), and re-exported here so management code has one import path.
pub use nv_stx_errors::map::problem::{
    FieldError, ParamValue, Problem, ProblemReconcile, ProblemReconcileKind, ProblemRetry,
    ProblemRuleViolation,
};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-17-management-api.md`).
pub const SEAM_VERSION: &str = "1.0";
