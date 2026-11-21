//! S4.18 T5-1: CP-005's handlers for `POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export` (SEAM-17
//! registry row `namespaces.backups.export`, audit code 151) and
//! `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/exports/{export_id}` (`namespaces.backups.exports.get`, a
//! read), both `ProductDispatch(Backup)` at cluster authority (SEAM-24 §3.16, §3.18).
//!
//! CP-005 judges the request; the export, its snapshot and its state are the storage kernel's. Each route forwards
//! exactly one inner request through the agent (SEAM-16 host method 0x0101), which relays it only inside its own route
//! (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`):
//! - **export** → `metadata.backup.export` with `{"checkpoint_id"}`: storage checks the owner and that the checkpoint
//!   is accepted, opens the export (an `Export` snapshot lease of the namespace, the ExportRecord, its T1 audit row and
//!   idempotency record in one transaction) and starts the export on its recovery session without waiting. Its
//!   `202 {export_id, checkpoint_id, state, snapshot_ts}` passes through with its `audit_ref`; the agent adds the
//!   `Location`.
//! - **get** → `metadata.backup.export_get` with `{"checkpoint_id", "export_id"}`: storage's owner-checked read; its
//!   `200` passes through.
//!
//! Order (each refusal forwards nothing): the checks of [`crate::backups`] (target chain, caller fields, the tenant
//! pre-check, concealed as an unknown checkpoint); a `checkpoint_id` (and for the get an `export_id`) path parameter that
//! is no ID of its kind is concealed (SEAM-20 INV-ERR-06), a missing one `ERR_MALFORMED_MESSAGE`; the export carries
//! no body.
//!
//! An export 202 without this namespace's T1 audit reference (INV-MGT-12), or whose body names no export, is
//! `ERR_OUTCOME_UNKNOWN`, never a success; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE` (nothing opened); one with
//! no answer is `ERR_OUTCOME_UNKNOWN` for the export (it may have opened) and `ERR_DEPENDENCY_UNAVAILABLE` for the get.

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{CheckpointId, ExportId};
use serde::Deserialize;

use crate::backups::{Admitted, admitted, inner, refuse, unknown};
use crate::route::{Forwarded, MetadataForward};

/// The export route's operation.
pub const OPERATION_EXPORT: &str = dispatch::OPERATION_BACKUPS_EXPORT;
/// The get route's operation.
pub const OPERATION_GET: &str = dispatch::OPERATION_BACKUPS_EXPORTS_GET;

#[derive(Deserialize)]
struct Opened {
    export_id: String,
}

/// The path parameter `name` as an ID of its kind: `Err` is the response (missing: malformed; another kind: concealed).
fn path_id<T>(
    request: &DispatchRequest,
    id: &[u8; 16],
    name: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, DispatchResponse> {
    let Some(text) = request.path_param(name) else {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE, id));
    };
    parse(text).ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND, id))
}

fn checkpoint(text: &str) -> Option<CheckpointId> {
    CheckpointId::parse_text(text).ok()
}

fn export_id(text: &str) -> Option<ExportId> {
    ExportId::parse_text(text).ok()
}

/// Handles one `POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export` (module docs).
pub fn export(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted {
        id,
        tenant,
        namespace,
    } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // the route carries no body (BodyKind::None); anything else is a host defect
    if !request.body.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    let ck = match path_id(request, &id, "checkpoint_id", checkpoint) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let open = inner(
        request,
        dispatch::OPERATION_BACKUP_EXPORT,
        &serde_json::json!({ "checkpoint_id": ck.to_text() }),
    );
    let r = match forward.forward(&open) {
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => {
            tracing::warn!("cp-005: backup export not forwarded; nothing opened");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-005: backup export forwarded with no answer; outcome unknown");
            return unknown(&id, &fp);
        }
    };
    if r.status != 202 {
        return r;
    }
    // SEAM-17 INV-MGT-12: the open's T1 audit row, in this namespace, committed with it; anything else is not a success
    if let Err(why) = dispatch::check_route_audit(&r, &tenant, &namespace) {
        tracing::error!(
            ?why,
            "cp-005: storage answered the export 202 without this namespace's T1 audit reference"
        );
        return unknown(&id, &fp);
    }
    let named = serde_json::from_slice::<Opened>(&r.body)
        .ok()
        .is_some_and(|o| ExportId::parse_text(&o.export_id).is_ok());
    if !named {
        tracing::error!("cp-005: storage answered the export 202 naming no export");
        return unknown(&id, &fp);
    }
    r
}

/// Handles one `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/exports/{export_id}` (module docs).
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted { id, .. } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (ck, xp) = match (
        path_id(request, &id, "checkpoint_id", checkpoint),
        path_id(request, &id, "export_id", export_id),
    ) {
        (Ok(c), Ok(x)) => (c, x),
        (Err(r), _) | (_, Err(r)) => return r,
    };
    let read = inner(
        request,
        dispatch::OPERATION_BACKUP_EXPORT_GET,
        &serde_json::json!({ "checkpoint_id": ck.to_text(), "export_id": xp.to_text() }),
    );
    match forward.forward(&read) {
        Forwarded::Answered(r) => r,
        // a read changes nothing, so a lost answer is the read not done
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: backup export get: the read did not complete; refused");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

#[cfg(test)]
#[path = "exports_tests.rs"]
mod tests;
