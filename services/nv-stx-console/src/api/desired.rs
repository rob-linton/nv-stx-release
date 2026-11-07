//! WP-D1-01 T5 (the rest): a registered card's desired state, `GET` and `PUT
//! /v1/system/registered-devices/{device_id}/desired-state` (SEAM-23 §3.15.2 and §11, `console:devices.admin`;
//! ADMIN §1.3 L64 "desired state is revision-checked"; OD-CON-10 default: the node-authority items only).
//!
//! - **View.** `{device_id, revision, source, core?, staged, installations, node_config?}`; `If-Match` takes
//!   `"r<revision>"`.
//!   A device never `PUT` answers revision 0 and no items. `source` is `manual` (a job's write, `Job(dj)`, is a later
//!   slice).
//! - **PUT.** `If-Match: "r<revision>"` is required: missing gives 428 `ERR_PRECONDITION_REQUIRED`, any other value 412
//!   `ERR_REVISION_CONFLICT`. The body replaces the whole document. Digests are `sha256:` + 64 lowercase hex,
//!   `package_id` is a package manifest name, at most 64 `staged` and 64 `installations`, one installation per
//!   package, and unknown fields are refused (INV-CON-29: no item can carry a development-mode change). A revoked or
//!   removed device is 409 `CON_CREDENTIAL_REVOKED`. A re-registration of the node keeps the document at its
//!   revision, as it keeps the labels and groups, so an `If-Match` taken before it never matches again.
//! - **Durability and audit.** The record at revision + 1 and its C1 record `con.desired_state.updated` (action 21,
//!   details `from_revision`/`to_revision`; nv-stx3's ruling, 8 November 2026) are one durable batch before the answer.
//! - **Delivery.** Nothing is sent to the card and nothing executes: the items are applied by ordinary node operations
//!   (jobs, later slices). Receipts (§3.15.3, `con.desired_state.put`, feature bit 5 `channel.desired-state-receipt`)
//!   are stage M1: the console signs and sends none, and a PUT asking for one (`"receipt": true`) is
//!   `ERR_FEATURE_PLANNED` with nothing written, never a silent no-op.

use std::str::FromStr;
use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_telemetry::audit::kinds::CON_DESIRED_STATE_UPDATED;
use nv_stx_telemetry::audit::proto::ConDesiredStateUpdated;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, NodeId};
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse, store_answer};
use super::{Answer, Console, audit, channel, grants};
use crate::store::{
    DesiredInstallation, DesiredNodeConfig, DesiredState, Enrollment, Rec, RegisteredDevice,
};

/// The route's suffix after `…/registered-devices/{device_id}`.
pub(crate) const SUFFIX: &str = "/desired-state";
/// At most this many `staged` artifacts, and this many `installations`.
const MAX_ITEMS: usize = 64;

/// The PUT body: the whole desired state.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DesiredPut {
    #[serde(default)]
    core: Option<String>,
    #[serde(default)]
    staged: Vec<String>,
    #[serde(default)]
    installations: Vec<DesiredInstallation>,
    #[serde(default)]
    node_config: Option<DesiredNodeConfig>,
    /// §3.15.3 receipts: stage M1.
    #[serde(default)]
    receipt: bool,
}

/// The view.
#[derive(Debug, Serialize)]
struct DesiredView<'a> {
    device_id: &'a str,
    revision: u64,
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    core: Option<&'a str>,
    staged: &'a [String],
    installations: &'a [DesiredInstallation],
    #[serde(skip_serializing_if = "Option::is_none")]
    node_config: Option<&'a DesiredNodeConfig>,
}

fn view(d: &RegisteredDevice) -> Answer {
    let empty = DesiredState::default();
    let s = d.desired.as_deref().unwrap_or(&empty);
    json(
        200,
        &DesiredView {
            device_id: &d.node_id,
            revision: s.revision,
            source: "manual",
            core: s.core.as_deref(),
            staged: &s.staged,
            installations: &s.installations,
            node_config: s.node_config.as_ref(),
        },
    )
}

/// A `sha256:` + 64 lowercase hex digest (SEAM-02 §3.16).
fn digest_ok(s: &str) -> bool {
    ArtifactDigest::from_str(s).is_ok()
}

/// A package manifest name, `^[a-z0-9-]{1,64}$` (nv-stx-package `manifest::name_ok`).
fn package_id_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// The checked, canonical document (sorted, without repeats), or `None`.
fn checked(req: DesiredPut) -> Option<DesiredState> {
    if req.staged.len() > MAX_ITEMS || req.installations.len() > MAX_ITEMS {
        return None;
    }
    if !req.core.as_deref().is_none_or(digest_ok) || !req.staged.iter().all(|s| digest_ok(s)) {
        return None;
    }
    if !req.installations.iter().all(|i| {
        package_id_ok(&i.package_id)
            && digest_ok(&i.artifact_digest)
            && matches!(i.desired_state.as_str(), "enabled" | "disabled" | "absent")
    }) {
        return None;
    }
    if req
        .node_config
        .as_ref()
        .is_some_and(|n| !digest_ok(&n.document_digest) || n.revision == 0)
    {
        return None;
    }
    let mut staged = req.staged;
    staged.sort();
    staged.dedup();
    let mut installations = req.installations;
    installations.sort_by(|a, b| a.package_id.cmp(&b.package_id));
    // one installation per package: a repeat is ambiguous, never merged
    if installations
        .windows(2)
        .any(|w| w.first().map(|a| &a.package_id) == w.get(1).map(|b| &b.package_id))
    {
        return None;
    }
    Some(DesiredState {
        revision: 0,
        core: req.core,
        staged,
        installations,
        node_config: req.node_config,
    })
}

/// `GET …/{device_id}/desired-state`.
pub(crate) fn get(node_id: &str, session: &VerifiedSession, console: &Console) -> Answer {
    if let Err(code) = grants::admit(session, console) {
        return Answer::Problem(code, None);
    }
    match console.store.read(|e| e.device(node_id).map(view)) {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `PUT …/{device_id}/desired-state` (see the module documentation).
pub(crate) async fn put(
    node_id: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = grants::admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    let Some(req) = parse::<DesiredPut>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if req.receipt {
        return Answer::Problem(err::ERR_FEATURE_PLANNED, None);
    }
    let Some(doc) = checked(req) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, node_id, if_match, now) = (
        Arc::clone(console),
        node_id.to_owned(),
        if_match.to_owned(),
        now_ms(),
    );
    let who = audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(d) = e.device(&node_id) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            let from = d.desired.as_ref().map_or(0, |s| s.revision);
            if if_match != format!("\"r{from}\"") {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            if !channel::not_revoked(d, d.credential_generation) {
                return Err(con::CON_CREDENTIAL_REVOKED);
            }
            let to = from.checked_add(1).ok_or(err::ERR_REVISION_CONFLICT)?;
            let next = RegisteredDevice {
                desired: Some(Box::new(DesiredState {
                    revision: to,
                    ..doc
                })),
                ..d.clone()
            };
            let node = NodeId::parse_text(&next.node_id).map_err(|_| err::ERR_INTERNAL)?;
            let binding = next
                .binding_id
                .as_deref()
                .map(ConsoleBindingId::parse_text)
                .transpose()
                .map_err(|_| err::ERR_INTERNAL)?;
            let record = audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &audit::Draft {
                    kind: CON_DESIRED_STATE_UPDATED,
                    action: audit::ACTION_DESIRED_STATE_UPDATE,
                    who,
                    what: audit::What::Device {
                        node: *node.as_bytes(),
                        binding: binding.map(|b| *b.as_bytes()),
                    },
                    refused: None,
                    details: Some(Details::ConDesiredStateUpdated(ConDesiredStateUpdated {
                        from_revision: from,
                        to_revision: to,
                    })),
                },
            )?;
            Ok((vec![Rec::Device(next.clone()), record], next))
        })
    })
    .await;
    match done {
        Ok(Ok(d)) => {
            tracing::info!(
                f.node_id = %d.node_id,
                f.principal_id = %session.principal_id.to_text(),
                f.revision = d.desired.as_ref().map_or(0, |s| s.revision),
                "console: desired state replaced"
            );
            view(&d)
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
