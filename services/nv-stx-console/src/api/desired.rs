//! `/v1/system/registered-devices/{node_id}/desired-state` (WP-D3-29 desired state; SEAM-23 §3.15.2
//! `DeviceDesiredState`, node-authority items only per OD-CON-10 (a), §11 route row GET and PUT under
//! `console:devices.admin`; nv-stx3's owner rulings D329d-R1..R8 of 8 November 2026). Intent only: nothing here is sent
//! to the card, no channel op, receipt or signature (M1).
//!
//! - `GET` answers the view. A device that never had a PUT answers revision 0, etag `"r0"` and empty items; a record
//!   from an earlier binding generation answers empty items at its revision plus the generations since
//!   ([`effective_revision`]), so a rebind always moves the etag.
//! - `PUT` replaces the whole document under `If-Match: "r<revision>"` (the first PUT uses `"r0"`): missing is 428
//!   `ERR_PRECONDITION_REQUIRED`, any other value 412 `ERR_REVISION_CONFLICT`, with nothing written. It needs an
//!   unrestricted session not under `must_change` ([`super::grants::admit`]). A device whose credential is revoked or
//!   which was removed is refused with `CON_CREDENTIAL_REVOKED`, the device PATCH path's code; its GET still answers.
//! - An unknown or malformed `node_id` is the concealed 404 on both methods.
//! - The document (`deny_unknown_fields`): `core` (an optional `sha256:` digest), `staged` (at most 64 digests, stored
//!   sorted and deduplicated), `installations` (at most 64 `{package_id, artifact_digest, desired_state}`, unique
//!   `package_id`, stored sorted by it, no `config`), `node_config` (an optional `{document_digest, revision}`, the
//!   revision a decimal string ≥ 1). Every refusal is `ERR_MALFORMED_MESSAGE` with nothing written.
//! - Each PUT is one store batch with its interim `con.desired_state.changed` audit record (R5).

use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{NodeId, PackageId};
use serde::{Deserialize, Serialize};

use super::channel::not_revoked;
use super::enroll::{REGISTERED_DEVICES_PATH, json, now_ms, parse, store_answer};
use super::grants::admit;
use super::{Answer, Console};
use crate::store::desired::{DesiredState, Installation, NodeConfigRef};
use crate::store::{AuditRecord, Enrollment, Rec, TxnError};

/// The item suffix.
pub(crate) const DESIRED_STATE_SUFFIX: &str = "/desired-state";
/// The audit kind of every accepted PUT. Interim: written through the console store's `0xC00C` audit family until the
/// console's SEAM-18 C1 path exists; reserved as kind 0x000B0014 for that move, with no `audit-kinds.v1.yaml` row yet.
pub(crate) const AUDIT_DESIRED_STATE_CHANGED: &str = "con.desired_state.changed";
/// Its shared audit action code.
pub(crate) const AUDIT_DESIRED_STATE_CHANGED_ACTION: u16 = 35;
/// The most staged artifacts and the most installations (R6).
pub(crate) const MAX_STAGED: usize = 64;
pub(crate) const MAX_INSTALLATIONS: usize = 64;
/// The view's `source`: an administrator's PUT is the only source in this slice.
const SOURCE_MANUAL: &str = "manual";

/// The `{node_id}` of a desired-state target, `None` for anything else (an empty or nested segment, a query).
pub(crate) fn item(target: &str) -> Option<&str> {
    target
        .strip_prefix(REGISTERED_DEVICES_PATH)?
        .strip_prefix('/')?
        .strip_suffix(DESIRED_STATE_SUFFIX)
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('?'))
}

/// The submitted document. A member such as `mode`, `development_mode` or `development_epoch` is unknown here, so
/// `deny_unknown_fields` refuses it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    core: Option<String>,
    #[serde(default)]
    staged: Vec<String>,
    #[serde(default)]
    installations: Vec<Installation>,
    #[serde(default)]
    node_config: Option<NodeConfigRef>,
}

/// Whether `s` is an `ArtifactDigest` in its canonical text form (the only form `FromStr` accepts).
fn digest_ok(s: &str) -> bool {
    s.parse::<ArtifactDigest>().is_ok()
}

/// A canonical decimal `u64` of at least 1: digits only, no leading zero.
fn revision_text_ok(s: &str) -> bool {
    !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok()
}

/// The normalised items of a valid document, or `None` (any rule of R2 broken).
type Items = (
    Option<String>,
    Vec<String>,
    Vec<Installation>,
    Option<NodeConfigRef>,
);

fn normalise(d: Document) -> Option<Items> {
    if d.core.as_deref().is_some_and(|c| !digest_ok(c))
        || d.staged.len() > MAX_STAGED
        || !d.staged.iter().all(|s| digest_ok(s))
        || d.installations.len() > MAX_INSTALLATIONS
        || !d
            .installations
            .iter()
            .all(|i| PackageId::parse_text(&i.package_id).is_ok() && digest_ok(&i.artifact_digest))
        || d.node_config
            .as_ref()
            .is_some_and(|n| !digest_ok(&n.document_digest) || !revision_text_ok(&n.revision))
    {
        return None;
    }
    let mut staged = d.staged;
    staged.sort();
    staged.dedup();
    let mut installations = d.installations;
    installations.sort_by(|a, b| a.package_id.cmp(&b.package_id));
    // a package appears once
    if installations
        .windows(2)
        .any(|w| w[0].package_id == w[1].package_id)
    {
        return None;
    }
    Some((d.core, staged, installations, d.node_config))
}

/// R3's view. The etag travels in the body: the console has no response-header path.
#[derive(Serialize)]
struct DesiredView {
    node_id: String,
    core: Option<String>,
    staged: Vec<String>,
    installations: Vec<Installation>,
    node_config: Option<NodeConfigRef>,
    source: &'static str,
    revision: u64,
    /// `"r<revision>"`, the value `If-Match` takes.
    etag: String,
}

fn etag(revision: u64) -> String {
    format!("\"r{revision}\"")
}

/// The revision `node_id`'s desired state has at binding generation `binding_generation`: the record's own when it
/// was written for that generation, else the record's plus the number of generations the binding moved since (#1434
/// review MED). Binding generations only grow, so the revision only grows, and once a record exists a rebind always
/// moves the etag: a PUT prepared against the old binding's items is 412, never written onto the new binding. With no
/// record the answer is 0 at every generation (R1's first PUT is `"r0"`); both bindings then show the same empty items,
/// so nothing a client saw is overwritten (owner ruling on the slice review's MED: an accepted residual).
fn effective_revision(binding_generation: u64, s: Option<&DesiredState>) -> u64 {
    s.map_or(0, |s| {
        s.revision
            .saturating_add(binding_generation.saturating_sub(s.binding_generation))
    })
}

/// The view of `node_id` at binding generation `binding_generation`: the record's items if it was written for that
/// generation, else empty items; at `effective_revision` either way.
fn view(node_id: &str, binding_generation: u64, s: Option<&DesiredState>) -> DesiredView {
    let revision = effective_revision(binding_generation, s);
    let current = s.filter(|s| s.binding_generation == binding_generation);
    DesiredView {
        node_id: node_id.to_owned(),
        core: current.and_then(|s| s.core.clone()),
        staged: current.map(|s| s.staged.clone()).unwrap_or_default(),
        installations: current.map(|s| s.installations.clone()).unwrap_or_default(),
        node_config: current.and_then(|s| s.node_config.clone()),
        source: SOURCE_MANUAL,
        revision,
        etag: etag(revision),
    }
}

/// `GET …/{node_id}/desired-state`; GET answers for a revoked or removed device too.
pub(crate) fn get(node_id: &str, console: &Console) -> Answer {
    if NodeId::parse_text(node_id).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    match console.store.read(|e| {
        e.device(node_id)
            .map(|d| view(node_id, d.binding_generation, e.desired_state(node_id)))
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// The interim audit record of an accepted PUT: the actor, the card and `updated:<node_id>:r<revision>`.
fn audit(actor: &str, node_id: &str, revision: u64, at_unix_ms: u64) -> Rec {
    Rec::Audit(AuditRecord {
        kind: AUDIT_DESIRED_STATE_CHANGED.to_owned(),
        at_unix_ms,
        principal: Some(actor.to_owned()),
        grant: None,
        device_authorization: None,
        node_id: Some(node_id.to_owned()),
        outcome: format!("updated:{node_id}:r{revision}"),
        target_principal: None,
        action: Some(AUDIT_DESIRED_STATE_CHANGED_ACTION),
    })
}

/// `PUT …/{node_id}/desired-state`: the whole document, at the current revision.
pub(crate) async fn put(
    node_id: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    if NodeId::parse_text(node_id).is_err() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    // SEAM-17 INV-MGT-11: a change to an existing resource needs its current revision ("r0" before the first PUT)
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    // SEAM-23 INV-CON-29: the document has no mode or development member, so no desired-state item changes the mode
    let Some((core, staged, installations, node_config)) =
        parse::<Document>(body).and_then(normalise)
    else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (c, node_id, if_match) = (Arc::clone(console), node_id.to_owned(), if_match.to_owned());
    let (actor, now) = (session.principal_id.to_text(), now_ms());
    let done: Result<Result<DesiredState, TxnError<ErrorCode>>, tokio::task::JoinError> =
        tokio::task::spawn_blocking(move || {
            c.store.transact(|e: &Enrollment| {
                let Some(d) = e.device(&node_id) else {
                    return Err(err::ERR_CONCEALED_NOT_FOUND);
                };
                let current = effective_revision(d.binding_generation, e.desired_state(&node_id));
                if if_match != etag(current) {
                    return Err(err::ERR_REVISION_CONFLICT);
                }
                if !not_revoked(d, d.credential_generation) {
                    return Err(con::CON_CREDENTIAL_REVOKED);
                }
                let revision = current.checked_add(1).ok_or(err::ERR_INTERNAL)?;
                // SEAM-23 INV-CON-16: the console records desired state; nothing is queued for the card
                let next = DesiredState {
                    node_id: node_id.clone(),
                    binding_generation: d.binding_generation,
                    revision,
                    core,
                    staged,
                    installations,
                    node_config,
                    updated_unix_ms: now,
                };
                // SEAM-17 INV-MGT-07: the state and its audit record are one durable batch before the answer
                Ok((
                    vec![
                        Rec::Desired(next.clone()),
                        audit(&actor, &node_id, revision, now),
                    ],
                    next,
                ))
            })
        })
        .await;
    match done {
        Ok(Ok(s)) => {
            tracing::info!(
                f.node_id = %s.node_id,
                f.revision = s.revision,
                "console: device desired state changed"
            );
            json(200, &view(&s.node_id, s.binding_generation, Some(&s)))
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

#[cfg(test)]
mod tests {
    use super::{item, revision_text_ok};

    #[test]
    fn the_item_target_and_the_revision_text_follow_r1_and_r2() {
        // ALLOW
        assert_eq!(
            item("/v1/system/registered-devices/nd_x/desired-state"),
            Some("nd_x")
        );
        assert!(revision_text_ok("1") && revision_text_ok("18446744073709551615"));
        // DENY
        for bad in [
            "/v1/system/registered-devices//desired-state",
            "/v1/system/registered-devices/a/b/desired-state",
            "/v1/system/registered-devices/nd_x/desired-state?x=1",
            "/v1/system/registered-devices/nd_x",
            "/v1/system/registered-devicesnd_x/desired-state",
        ] {
            assert_eq!(item(bad), None, "{bad}");
        }
        for bad in ["", "0", "01", "-1", "1.0", " 1", "18446744073709551616"] {
            assert!(!revision_text_ok(bad), "{bad}");
        }
    }
}
