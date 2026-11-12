//! `POST /v1/recovery/providers` on `agent.recovery.local` (SEAM-17 §3.19 "Reinstall provider" row: "Installs an
//! operator-supplied admitted provider (e.g. CP-019, CP-023) at node authority; no tenant state written"; WP-D1-18
//! slice 4). It is the node's own installation create, [`crate::mgmt::installations::create`], called for the recovery
//! session; there is no second installer. [`super::socket`] verifies the recovery session and reads the JSON body and
//! the head; then:
//!
//! 1. [`prepare`] (on the blocking pool, as every recovery handler): the standing check of `GET /v1/recovery`
//!    ([`super::login::standing_session`]); no packages store is 503 `ERR_DEPENDENCY_UNAVAILABLE`, never a success;
//!    the `Idempotency-Key` is required (400 `ERR_IDEMPOTENCY_KEY_REQUIRED`), as on `POST
//!    /v1/system/plugin-installations`;
//! 2. [`install`] (on the runtime: the create waits on the blocking pool itself): the create with the recovery
//!    principal as the owner, origin [`Origin::Recovery`] and this route's audit_code, 84. The create's own order holds:
//!    the strict v1 `InstallationCreate` body and its checks, then one journal batch of the `0x8032` `activating`
//!    record, the `plugin_installation` operation and its `ext.installation.activating` audit record (action 84,
//!    `origin_flags` bit 1, recovery-role), `fdatasync`ed before the 202 and before any helper request is queued
//!    (SEAM-17 INV-MGT-07, SEAM-19 INV-DEP-09). A journal that cannot persist the batch (the audit reserve full,
//!    read-only) refuses the request and queues nothing (WP-D1-18 task 5).
//!
//! The answer is the system route's: 202 `InstallationAccepted` with `Location` (or the replay of the same key and body,
//! with `Idempotent-Replayed: true`). No provider callback, broker, TiKV or CP-023 call: only the agent's packages
//! store, journal and helper queue (WP-D1-18 tasks 3, 4).

use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::err;
use nv_stx_mgmt_api::operation::Origin;
use nv_stx_types::id::PrincipalId;

use super::login::{Reply, standing_session};
use crate::mgmt::installations;
use crate::mgmt::local::{ClaimHost, Headers, Refusal};
use crate::mgmt::package::{PackageHost, idempotency_key_of};
use crate::mgmt::session::Answer;

/// SEAM-17's MGT audit_code of `recovery.providers.create` (the registry row's `audit_code`).
pub(crate) const ACTION_RECOVERY_PROVIDERS: u32 = 84;

/// A request [`prepare`] admitted: what [`install`] hands the create.
pub(crate) struct Prepared {
    packages: Arc<PackageHost>,
    owner: PrincipalId,
    key: String,
    body: Vec<u8>,
}

/// Step 1 for the verified recovery session `v` (module doc): `Err` is the answer.
pub(crate) fn prepare(
    host: &ClaimHost,
    v: &VerifiedSession,
    headers: &Headers,
    body: Vec<u8>,
) -> Result<Prepared, Reply> {
    standing_session(host, v)?;
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Err(Reply::Refused(Refusal::problem(
            err::ERR_DEPENDENCY_UNAVAILABLE,
        )));
    };
    // SEAM-17 INV-MGT-10: the key is read from the head, as on the system route
    let key = idempotency_key_of(headers).map_err(Reply::Refused)?;
    Ok(Prepared {
        packages: Arc::clone(p),
        owner: v.principal_id,
        key,
        body,
    })
}

/// Step 2 (module doc): the installation create for the recovery principal, its answer as a recovery reply.
pub(crate) async fn install(a: Prepared) -> Reply {
    let answer = installations::create(
        &a.packages,
        a.owner,
        Origin::Recovery,
        ACTION_RECOVERY_PROVIDERS,
        &a.key,
        &a.body,
    )
    .await;
    match answer {
        Answer::Located(status, body, location) => {
            tracing::info!(
                f.principal_id = %a.owner.to_text(),
                f.location = %location,
                "recovery providers: installation accepted"
            );
            Reply::Headed(status, body, format!("location: {location}\r\n"))
        }
        Answer::Replayed(status, body) => {
            Reply::Headed(status, body, "idempotent-replayed: true\r\n".to_owned())
        }
        Answer::Refused(r) => {
            if let Refusal::Problem { code, .. } = &r {
                tracing::warn!(
                    f.principal_id = %a.owner.to_text(),
                    error = code.name().unwrap_or("unregistered"),
                    "recovery providers: installation refused"
                );
            }
            Reply::Refused(r)
        }
        // the create answers only the three forms above
        _ => Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}
