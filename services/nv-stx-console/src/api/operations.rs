//! `GET /v1/operations/{op}` (WP-D3-29 task 2 slice 3a; SEAM-23 §11's row, the caller's own operation; nv-stx3's
//! rulings D329g-R4 of 8 November 2026): the view of one package import operation ([`super::import`]).
//!
//! - Only the creating principal sees it. Anyone else's operation, an unknown `op` and a malformed one are the same
//!   concealed 404, as a `D/…` session another administrator owns (SEAM-17 INV-MGT-09).
//! - The route's action is `console:packages.import` (not a read), the only producer of console operations so far.
//! - The view is console-local, not SEAM-17's `Operation`: `nv_stx_mgmt_api::operation` has no import kind (its
//!   `OperationKind` is `upload_complete` only), its states are `queued`/`running`/`succeeded`/… where SEAM-23 §3.16.2
//!   names `pending`/`downloading`/`verifying`/`cached`/`failed`, and its `development_epoch` is a node's. Adding the
//!   kind or the states would be a SEAM-17 contract change this slice does not make.
//! - `downloading` and `verifying` live only in this process's memory ([`set_live`]); the journal holds `pending` until
//!   the terminal state.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{auz, err};
use nv_stx_types::id::OperationId;
use serde::Serialize;

use super::enroll::json;
use super::{Answer, Console};
use crate::store::Enrollment;
use crate::store::import_op::{ImportFailure, ImportOperation, ImportResult, ImportState};

/// The collection prefix (SEAM-17 §3.6 `/v1/operations/{op}`).
pub(crate) const OPERATIONS_PATH: &str = "/v1/operations";
/// The view's `kind`.
pub(crate) const KIND_PACKAGE_IMPORT: &str = "package_import";

/// The in-memory states of running imports (`downloading`, `verifying`), by `op`.
static LIVE: LazyLock<Mutex<HashMap<String, ImportState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Records that the running import `op` is now in `state`.
pub(crate) fn set_live(op: &str, state: ImportState) {
    if let Ok(mut m) = LIVE.lock() {
        m.insert(op.to_owned(), state);
    }
}

/// Forgets `op`'s in-memory state (its terminal state is journaled).
pub(crate) fn clear_live(op: &str) {
    if let Ok(mut m) = LIVE.lock() {
        m.remove(op);
    }
}

/// The view of one import operation.
#[derive(Debug, Serialize)]
pub(crate) struct OperationView {
    pub(crate) operation_id: String,
    pub(crate) kind: &'static str,
    pub(crate) state: ImportState,
    pub(crate) source_id: String,
    pub(crate) reference: String,
    pub(crate) expected_artifact_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected_size: Option<u64>,
    pub(crate) created_at_unix_ms: u64,
    pub(crate) updated_at_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) result: Option<ImportResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failure: Option<ImportFailure>,
}

/// `o`'s view: a journaled `pending` shows the running import's in-memory state. Never the owner, the key digest or
/// the body digest.
pub(crate) fn view(o: &ImportOperation) -> OperationView {
    let state = if o.state == ImportState::Pending {
        LIVE.lock()
            .ok()
            .and_then(|m| m.get(&o.op).copied())
            .unwrap_or(o.state)
    } else {
        o.state
    };
    OperationView {
        operation_id: o.op.clone(),
        kind: KIND_PACKAGE_IMPORT,
        state,
        source_id: o.source_id.clone(),
        reference: o.reference.clone(),
        expected_artifact_digest: o.expected_artifact_digest.clone(),
        expected_size: o.expected_size,
        created_at_unix_ms: o.created_at_unix_ms,
        updated_at_unix_ms: o.updated_at_unix_ms,
        result: o.result.clone(),
        failure: o.failure.clone(),
    }
}

/// The `op` segment of `target` (`/v1/operations/{op}`, one non-empty segment, no query).
pub(crate) fn item(target: &str) -> Option<&str> {
    target
        .strip_prefix(OPERATIONS_PATH)?
        .strip_prefix('/')
        .filter(|op| !op.is_empty() && !op.contains('/') && !op.contains('?'))
}

/// `GET /v1/operations/{op}`.
pub(crate) fn get(op: &str, session: &VerifiedSession, console: &Arc<Console>) -> Answer {
    // a malformed ID is as unknown as an absent one
    if OperationId::parse_text(op).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let me = session.principal_id.to_text();
    // SEAM-17 INV-MGT-09: another principal's operation and an absent one answer identically
    match console
        .store
        .read(|e: &Enrollment| e.import_operation(op).filter(|o| o.owner == me).map(view))
    {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
