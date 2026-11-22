//! The node's recovery surface (SEAM-17 §3.19; WP-D1-18). Slice 1a provisions the recovery policy ([`policy`]):
//! `POST|GET /local/v1/recovery/policy` on `agent.mgmt.local`, node-root only, and the `0x8012` record. Slice 1b
//! (rulings D118b-R1..R10) adds the recovery socket `agent.recovery.local` ([`socket`]) and the login and status over
//! it ([`login`]): `POST /v1/recovery/challenges`, `POST /v1/recovery/sessions` and `GET /v1/recovery`. Slice 2
//! (rulings D118c-E1..E9) adds `GET /v1/recovery/evidence` ([`evidence`]). Slice 3 adds `POST /v1/recovery/resume`
//! ([`resume`]). Slice 4 adds `POST /v1/recovery/providers` ([`providers`]), the node's installation create for the
//! recovery session. Slice 5 adds `POST /v1/recovery/bundles` ([`bundles`]), the import's re-verification of a staged
//! bundle under the node's policy now; it stages only. S2.18 adds `POST /v1/recovery/journal/rebuild`
//! ([`journal_rebuild`]), the in-place rebuild of a journal read-only after an I/O error (a restart is the first remedy). S2.12 N1 adds the run marker and the
//! `mgt.recovery.reconciled` record of a restart after a recovery ([`reconciled`]).

pub(crate) mod bundles;
pub(crate) mod evidence;
pub(crate) mod journal_rebuild;
pub(crate) mod login;
pub(crate) mod policy;
pub(crate) mod providers;
pub(crate) mod reconciled;
pub(crate) mod resume;
pub(crate) mod socket;

#[cfg(test)]
mod bundles_tests;
#[cfg(test)]
mod evidence_tests;
#[cfg(test)]
mod journal_rebuild_tests;
#[cfg(test)]
mod login_tests;
#[cfg(test)]
mod providers_tests;
#[cfg(test)]
mod reconciled_tests;
#[cfg(test)]
mod resume_tests;
#[cfg(test)]
mod tests;
