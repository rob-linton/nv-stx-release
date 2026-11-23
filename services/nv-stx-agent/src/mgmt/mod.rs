//! The built-in management host (SEAM-17; WP-D0-05 PR-1): the node identity it serves ([`identity`]) and the
//! `agent.mgmt` listener ([`listener`]). Routes, sessions and the local sockets arrive with local accounts and node
//! bootstrap (PR-2, PR-3).

pub(crate) mod accounts;
pub(crate) mod admin;
// S4.13 slice 2 (R34 (2)): the admitted native-shim document written at each storage launch
pub(crate) mod admitted_native;
// S4.22 S6: GET /v1/system/observability/alerts, the built-in alerts
pub(crate) mod alerts;
pub(crate) mod audit_read;
// WP-D3-07 slice 4b: the node realm's provider-mechanism login broker (POST /v1/auth/challenges)
pub(crate) mod authn;
pub(crate) mod claim_audit;
// KMS 2e (ii-a2) pieces 4 and 5: a verified cluster session's ProductDispatch route to CP-023, and the relay of its
// 0x0101 metadata.dispatch to storage
pub(crate) mod cluster_dispatch;
// S1.18 issuer (P4): agent.mgmt.cluster's password login, verified here and issued by storage over the SCC; attached
// by the start-time realm confirm below
pub(crate) mod cluster_login;
// S1.18 step 5: agent.mgmt.cluster's cluster bearer check over storage's internal.auz.session_resolve (SCC)
pub(crate) mod cluster_session;
pub(crate) mod console;
pub(crate) mod console_audit;
pub(crate) mod console_channel;
pub(crate) mod console_contact;
#[cfg(test)]
pub(crate) mod console_double;
pub(crate) mod console_poll;
pub(crate) mod console_seal;
pub(crate) mod core_audit;
// WP-D1-04 task 3: HELLO key 20.2 from the data-stack role units
pub(crate) mod data_stack;
// S1.6 part 3: POST /v1/system/config/apply, the 0x8081 NodeDesiredConfig record and the role configuration files
pub(crate) mod desired_config;
// GET /v1/events: the audit records as server-sent events (SEAM-17 owner rulings G1-R6..R9)
pub(crate) mod events;
pub(crate) mod idempotency;
pub(crate) mod identity;
// S4.2 g: a bucket's typed indexes through the CP-019 broker (the search's client)
pub(crate) mod indexes;
// S4.14: GET N/keys: storage's internal.auz.evaluate with kms_op first, then CP-023 with the KMS hop
pub(crate) mod keys_dispatch;
// S4.2 (XO ruling A, 17 November 2026): the CP-019 broker rows of agent.mgmt.cluster, ProductDispatch(Metadata)
pub(crate) mod broker_dispatch;
// S4.21: GET N/observability/racks/snapshot: storage's internal.auz.evaluate first, then CP-020's mgmt session
pub(crate) mod racks_dispatch;
pub(crate) mod racks_stream;
// S4.21 tasks 3-4: POST N/observability/racks/sessions: the per-start ticket issuer key and the ticket encoding
pub(crate) mod racks_ticket;
// S4.2 C2: a bucket's version counts through the CP-019 broker (the search's client)
pub(crate) mod version_counts;
// S2.13 PR-4: dev.bundles.capture, the card's typed repro-bundle contribution (a read)
pub(crate) mod dev_bundles;
// WP-D0-07 S1.7 PR-2: POST /v1/system/plugin-installations, SEAM-19 §3.17 steps 1-4 through the helper
pub(crate) mod dev_dumps;
pub(crate) mod installations;
// S4.28 slice 1: node /capabilities integrations[] from the agent's own state (SEAM-26 §3.12; no vendor call)
pub(crate) mod integrations;
// KMS launch token slice (b): the KMS card launches nv-stx-kms and holds each launch's instance token (SEAM-19 §3.7)
pub(crate) mod kms_launch;
// WP-M0-20 task 4c slice 2d: POST /v1/system/kms/admin-requests, the KMS card's SCC relay (SEAM-17 §3.21.3)
pub(crate) mod kms_relay;
// WP-D3-14 task 5: POST /v1/system/kms/unseal-shares, one officer share to this KMS card's sealed nv-stx-kms
pub(crate) mod kms_unseal;
// Ruling R14 (SEAM-19 §3.11 step 8): the agent's copy of each role launch's token, so its restart adopts the role
pub(crate) mod launch_copy;
// XO MAJOR 18 Nov 2026: the agent.mgmt leaf re-minted in-process when it no longer fits the clock
pub(crate) mod leaf_renew;
// R40 (SEAM-17, 18 Nov 2026): readiness `management.clock`, the agent's own observations of its wall clock
pub(crate) mod clock_watch;
pub(crate) mod listener;
pub(crate) mod local;
// S2.19 slice 8: the node real stack (the shipping nv-stxctl against agent.mgmt in process over TLS), tests only
#[cfg(test)]
mod node_e2e;
// S4.22 (the XO's option (b)): the lb card launches nv-stx-lb, an activated role, bound to its RoleActivation records
pub(crate) mod lb_launch;
// The activated roles' shared RoleActivation bookkeeping (kms, storage and lb): fold, reconcile, journal-first activation
pub(crate) mod role_launch;
// Storage launch token: the storage card launches nv-stx-storage and holds each launch's instance token (SEAM-19 §3.7)
pub(crate) mod storage_launch;
// q192 G5 PR2: POST /v1/system/nodes/{node_id}/storage-pools/adopt, host-journal type 0x0046 and the storage SCC adopt
pub(crate) mod storage_pools;
// GET /v1/system/nodes/{node_id}/inventory and the support bundle (SEAM-17 owner rulings G2-R1..R5)
pub(crate) mod inventory;
// S4.13 slice 1: GET /v1/system/nodes/{node_id}/accelerators, storage's capability answer over the SCC (R32/R32a)
pub(crate) mod accelerators;
// GET /v1/system/logs: the agent's own nvstx.log.v1 file (SEAM-17 owner rulings G1-R3..R5)
pub(crate) mod log_read;
// S4.22 step 2: GET /v1/system/metrics, the system-scope exposition
pub(crate) mod metrics_read;
// S4.22 task 2 slice 1b: the lb's per-namespace S3 request metrics, fetched over its SCC (never system scope)
pub(crate) mod ns_metrics;
// S4.22 task 2 slices 2-3: GET N/observability/metrics on agent.mgmt.cluster, the racks route's membership check first
pub(crate) mod ns_metrics_route;
// WP-D3-22 task 3: POST /v1/system/observability/config/validate, the export-sink document check
pub(crate) mod observability;
// S4.22 S1: the stored export-sink configuration, its 0x80B0 record and PUT/GET /v1/system/observability/config
pub(crate) mod observability_store;
// S4.22 S4: R2 audit delivery, the host's side: J1 batches for CP-006 and the 0x80B1 R2 cursor
pub(crate) mod audit_export;
pub(crate) mod operations;
pub(crate) mod package;
pub(crate) mod package_audit;
// S1.18 slice 1: the CP-023 provider supervisor behind the services list
// S4.20 P1b-2b: the host-driven provider tick (scheduler, grant, relay)
pub(crate) mod provider_tick;
pub(crate) mod providers;
// S1.18 wiring: the start-time product realm confirm that attaches cluster_login's ProductLogin
pub(crate) mod realm_confirm;
pub(crate) mod search;
pub(crate) mod session;
pub(crate) mod session_audit;
// S4.19 T1 slice 5: the J1 records of a system-role caller's tenant reads (auz.system_read.allowed / .denied)
pub(crate) mod system_read_audit;
pub(crate) mod trust_record;
pub(crate) mod unit_requests;
// WP-D0-10 task 2: the J1 audit records of the core-upgrade plan and start (dep.upgrade.planned, dep.upgrade.started)
pub(crate) mod upgrade_audit;
// WP-D1-03 T6a: the core-upgrade routes (plan, start, view) on agent.mgmt and over the console channel
pub(crate) mod upgrades;
// CP-001 / S4.23 T2 (b) P1: PUT /v1/system/config/webhook-files/{webhook_file_name}, host-journal type 0x0045 and the
// helper's install_webhook_file
pub(crate) mod webhook_files;
