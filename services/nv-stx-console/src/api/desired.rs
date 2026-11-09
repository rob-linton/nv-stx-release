//! WP-D1-01 T5 (the rest): a registered card's desired state, `GET` and `PUT
//! /v1/system/registered-devices/{device_id}/desired-state` (SEAM-23 §3.15.2 and §11, `console:devices.admin`;
//! ADMIN §1.3 L64 "desired state is revision-checked"; OD-CON-10 default: the node-authority items only).
//!
//! - **View.** `{node_id, revision, source, core?, staged, installations, node_config?, receipt?,
//!   desired_state_revision_seen?}`; `If-Match` takes `"r<revision>"`.
//!   A device never `PUT` answers revision 0 and no items. `source` is `manual` (a job's write, `Job(dj)`, is a later
//!   slice). `receipt` (from revision 1) is `{revision, state, code?}` for the current revision: `pending` (signed or
//!   to be signed, not yet answered), `delivered` (the card's 200, or a HELLO reporting the revision) or `refused`
//!   with the card's code. `desired_state_revision_seen` is the card's last accepted revision as its last admitted
//!   HELLO reported it (key 24). Both members are additions the seam's §3.15.2/§11 text owes a row for.
//! - **PUT.** `If-Match: "r<revision>"` is required: missing gives 428 `ERR_PRECONDITION_REQUIRED`, any other value 412
//!   `ERR_REVISION_CONFLICT`. The body replaces the whole document. Digests are `sha256:` + 64 lowercase hex,
//!   `package_id` is a package manifest name, at most 64 `staged` and 64 `installations`, one installation per
//!   package, and unknown fields are refused (INV-CON-29: no item can carry a development-mode change; the planned
//!   `receipt` opt-in is gone: every revision is receipted). A revoked or removed device is 409
//!   `CON_CREDENTIAL_REVOKED`. A re-registration of the node keeps the document at its revision, as it keeps the labels
//!   and groups, so an `If-Match` taken before it never matches again.
//! - **Durability and audit.** The record at revision + 1, its receipt `pending`, and its C1 record
//!   `con.desired_state.updated` (action 21, details `from_revision`/`to_revision`; nv-stx3's ruling, 8 November 2026)
//!   are one durable batch before the answer.
//! - **Receipts** (§3.15.3, WP-D1-01 T5). After the batch, the revision's receipt ([`receipt_for`]: COSE_Sign1 by the
//!   desired-state key over `{console_id, node_id, binding_generation, revision, issued_at_ms, digest, alg}`, the
//!   digest SHA-256 of [`desired_cbor`]) goes to the device's live session as `con.desired_state.put`, when that
//!   session negotiated `channel.desired-state-receipt`; the PUT waits for the card's answer up to half the request
//!   deadline and then answers the view with the receipt's state. With no live session (or a busy one) it stays
//!   `pending` and the session sends it when it next opens; a HELLO whose key 24 already holds the revision settles it
//!   `delivered` without a send. Nothing executes on either end: the items are applied by ordinary node operations
//!   (jobs, later slices).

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

use nv_stx_console_proto::receipt::{DesiredStateReceipt, ReceiptError};
use nv_stx_dcbor::DValue;
use nv_stx_types::id::ConsoleId;

use super::enroll::{json, now_ms, parse, store_answer};
use super::{Answer, Console, audit, channel, grants};
use crate::store::{
    DesiredInstallation, DesiredNodeConfig, DesiredReceipt, DesiredState, Enrollment, Rec,
    ReceiptState, RegisteredDevice,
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
}

/// The view's `receipt` member.
#[derive(Debug, Serialize)]
struct ReceiptView<'a> {
    revision: u64,
    state: ReceiptState,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
}

/// The view.
#[derive(Debug, Serialize)]
struct DesiredView<'a> {
    node_id: &'a str,
    revision: u64,
    source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    core: Option<&'a str>,
    staged: &'a [String],
    installations: &'a [DesiredInstallation],
    #[serde(skip_serializing_if = "Option::is_none")]
    node_config: Option<&'a DesiredNodeConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<ReceiptView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desired_state_revision_seen: Option<u64>,
}

/// The settled receipt of `d`'s current revision at its current binding generation, if one is stored.
fn settled(d: &RegisteredDevice) -> Option<&DesiredReceipt> {
    let revision = d.desired.as_ref()?.revision;
    d.desired_receipt.as_ref().filter(|r| {
        r.revision == revision
            && r.binding_generation == d.binding_generation
            && r.state != ReceiptState::Pending
    })
}

/// Whether `d`'s current revision still needs its receipt sent: a revision ≥ 1 with no settled receipt at this
/// binding generation.
pub(crate) fn receipt_due(d: &RegisteredDevice) -> bool {
    d.desired.as_ref().is_some_and(|s| s.revision > 0) && settled(d).is_none()
}

fn view(d: &RegisteredDevice) -> Answer {
    let empty = DesiredState::default();
    let s = d.desired.as_deref().unwrap_or(&empty);
    let receipt = (s.revision > 0).then(|| match settled(d) {
        Some(r) => ReceiptView {
            revision: r.revision,
            state: r.state,
            code: r.code.as_deref(),
        },
        None => ReceiptView {
            revision: s.revision,
            state: ReceiptState::Pending,
            code: None,
        },
    });
    json(
        200,
        &DesiredView {
            node_id: &d.node_id,
            revision: s.revision,
            source: "manual",
            core: s.core.as_deref(),
            staged: &s.staged,
            installations: &s.installations,
            node_config: s.node_config.as_ref(),
            receipt,
            desired_state_revision_seen: d.desired_state_revision_seen,
        },
    )
}

/// The deterministic CBOR (`nvstx-dcbor-v1`) of a `DeviceDesiredState` whose SHA-256 a receipt signs (§3.15.3 "digest
/// of the DeviceDesiredState CBOR"). This console's key numbering (owed a §3.15.2 row): `{1: revision uint, 2: source
/// tstr "manual", ? 3: core tstr, 4: staged [* tstr], 5: installations [* {1: package_id tstr, 2: artifact_digest
/// tstr, 3: desired_state tstr}], ? 6: node_config {1: document_digest tstr, 2: revision uint}}`, digests in their
/// checked `sha256:` text form, lists in the stored (canonical) order.
pub(crate) fn desired_cbor(s: &DesiredState) -> DValue {
    let u = DValue::Uint;
    let mut m = vec![(u(1), u(s.revision)), (u(2), DValue::text("manual"))];
    if let Some(c) = &s.core {
        m.push((u(3), DValue::text(c)));
    }
    m.push((
        u(4),
        DValue::Array(s.staged.iter().map(|x| DValue::text(x)).collect()),
    ));
    m.push((
        u(5),
        DValue::Array(
            s.installations
                .iter()
                .map(|i| {
                    DValue::Map(vec![
                        (u(1), DValue::text(&i.package_id)),
                        (u(2), DValue::text(&i.artifact_digest)),
                        (u(3), DValue::text(&i.desired_state)),
                    ])
                })
                .collect(),
        ),
    ));
    if let Some(n) = &s.node_config {
        m.push((
            u(6),
            DValue::Map(vec![
                (u(1), DValue::text(&n.document_digest)),
                (u(2), u(n.revision)),
            ]),
        ));
    }
    DValue::Map(m)
}

/// The receipt of `d`'s current desired-state revision for `console_id`, signed now (`issued_at_ms`), or `None` when it
/// has no revision ≥ 1.
///
/// # Errors
/// The encoder's or the signer's failure (nothing is sent).
pub(crate) fn receipt_for(
    d: &RegisteredDevice,
    console_id: ConsoleId,
    issued_at_ms: u64,
    sign: impl FnOnce(&DesiredStateReceipt) -> Result<Vec<u8>, ReceiptError>,
) -> Result<Option<(u64, Vec<u8>)>, ErrorCode> {
    let Some(s) = d.desired.as_deref().filter(|s| s.revision > 0) else {
        return Ok(None);
    };
    let (Some(revision), Some(binding_generation), Ok(node_id)) = (
        std::num::NonZeroU64::new(s.revision),
        std::num::NonZeroU64::new(d.binding_generation),
        NodeId::parse_text(&d.node_id),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let cbor = nv_stx_dcbor::encode(&desired_cbor(s)).map_err(|_| err::ERR_INTERNAL)?;
    let digest =
        <[u8; 32]>::try_from(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cbor).as_ref())
            .map_err(|_| err::ERR_INTERNAL)?;
    let r = DesiredStateReceipt {
        console_id,
        node_id,
        binding_generation,
        revision,
        issued_at_ms,
        digest,
    };
    let signed = sign(&r).map_err(|_| err::ERR_INTERNAL)?;
    Ok(Some((s.revision, signed)))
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
                // §3.15.3: the new revision's receipt is due, in the same batch
                desired_receipt: Some(DesiredReceipt {
                    revision: to,
                    binding_generation: d.binding_generation,
                    state: ReceiptState::Pending,
                    code: None,
                }),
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
            deliver(&d.node_id, console).await
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// How long the PUT waits for the card's answer to the receipt: half the HTTP request deadline, as the delegation
/// PATCH does, so the administrator always gets the view (the receipt `pending`) rather than a dropped connection.
const RECEIPT_REPLY_WAIT: std::time::Duration =
    std::time::Duration::from_secs(super::REQUEST_DEADLINE.as_secs() / 2);

/// Hands the device's due receipt to its live session (when it negotiated receipts) and waits for the outcome up to
/// [`RECEIPT_REPLY_WAIT`]; then answers the stored view, whatever became of the receipt (the PUT itself succeeded).
async fn deliver(node_id: &str, console: &Arc<Console>) -> Answer {
    if let Ok(rx) = console.channels.send_receipt(node_id) {
        let _ = tokio::time::timeout(RECEIPT_REPLY_WAIT, rx).await;
    }
    match console.store.read(|e| e.device(node_id).map(view)) {
        Ok(Some(a)) => a,
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
