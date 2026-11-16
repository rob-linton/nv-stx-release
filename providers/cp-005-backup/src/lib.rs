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
//! S4.18 T2-1d-2: the kernel's `BuildCheckpoint` on `nvpv` runs the checkpoint builder ([`builder`]).
#![forbid(unsafe_code)]

pub mod backup_policies;
pub mod backup_verify;
pub mod builder;
pub mod provider;
pub mod route;
pub mod trust_anchor;
