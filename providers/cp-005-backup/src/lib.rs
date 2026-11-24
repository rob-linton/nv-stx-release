//! `nv-stx-cp-005-backup`: CP-005 provider (process); implements SEAM-24.
//!
//! S4.18 B1: the process and its two sockets ([`provider`]): `nv-stx.recovery.v1` with its host nv-stx-storage, and
//! `nv-stx.mgmt-handler.v1` with nv-stx-agent. Object verification is `nv_stx_backup::verify::verify_object`, the
//! function `nv-stxctl backup verify-object` calls; the verify job that calls it here arrives in S4.18 B3.
//!
//! S4.18 B4 step 7: the management session routes the agent's `ProductDispatch(Backup)` rows ([`route`]):
//! `namespaces.backup_policies.create` ([`backup_policies`]).
//!
//! S4.18 B3a: `namespaces.backup_policies.verify` ([`backup_verify`]) verifies one checkpoint of the policy's repository
//! against the caller's trust anchor ([`trust_anchor`]), reading through the agent and storage.
//!
//! S4.18 B5: `namespaces.backup_policies.get` ([`backup_policy_get`]) answers one policy's public fields to its owner,
//! through storage's owner-checked policy read.
//! S4.18 T2-1d-2: the kernel's `BuildCheckpoint` on `nvpv` runs the checkpoint builder ([`builder`]).
//!
//! S4.18 T2-1d-3b: `POST N/backups` and `GET N/backups/{checkpoint_id}` ([`backups`]): the owner opens a checkpoint
//! (storage's kernel opens the ticket and starts the build) and reads its state.
//!
//! S4.18 T4-1c: `POST N/restores`, `GET N/restores/{restore_id}` and `POST N/restores/{restore_id}/abort`
//! ([`restores`]): the owner plans a restore (storage reads, the kernel plans, CP-019 writes it), reads it and aborts it.
//! S4.18 T5-1: `POST N/backups/{checkpoint_id}/export` and `GET .../exports/{export_id}` ([`exports`]); the kernel's
//! `Export` runs the export builder ([`export_builder`]). S4.18 T4-3d d2: the kernel's `StageRestore` runs the restore
//! stager ([`stager`]).
#![forbid(unsafe_code)]

pub mod backup_policies;
pub mod backup_policy_get;
pub mod backup_verify;
pub mod backups;
pub mod builder;
pub mod export_builder;
pub mod exports;
/// S4.18 T6-1: the builder's fault points (development builds only).
#[cfg(feature = "failpoints")]
pub mod failpoints;
pub mod imports;
pub mod provider;
pub mod restores;
pub mod route;
pub mod stager;
pub mod trust_anchor;
