//! SEAM-23 §3.12 step 10 on the card (WP-D1-02 E1): a console channel request that passed checks 1-9 as a
//! channel-delegable node route ([`super::delegation::HttpCall`]) is served by that route's own handler, as the
//! binding's console delegate (SEAM-14 §3.19 `node.console-delegate`: the action set the binding delegates, a subset
//! of `node.admin`). The route applies its own checks (its body bounds, `Idempotency-Key`, chunk digests, package
//! verification); its answer goes back as the RESPONSE.
//!
//! - **Routes.** The package upload routes, the core-upgrade plan, start and view (`crate::mgmt::upgrades`, group
//!   `core_upgrade`), the service-upgrade plan, start and view (group `core_upgrade`), `GET /v1/system/config` (group `observe`; WP-D1-03 T6a) and `GET /v1/system/trust`
//!   (`system.trust.get`, group `observe`; nv-stx3's SEAM-17/23 ruling C1-C4) are delegable (SEAM-17 registry); a
//!   row the registry marks delegable with no dispatcher here is `ERR_UNSUPPORTED`, never served some other way.
//!   `PUT /v1/system/trust` is never delegable, so check 6 refuses it before this module.
//! - **Trust.** `system.trust.get` answers with the local route's body ([`package::trust_body`]): 200, the
//!   `TrustView`, `content-type` and, when a policy is in force, its generation as the ETag. Without a packages store
//!   that is the view with `source` `none`, as on the local route.
//! - **Group by kind** (SEAM-17 §3.14 `ByArtifactKind`; nv-stx3's ruling of 8 November 2026): an upload's channel group
//!   is `core_upgrade` for a `core` artifact and `packages` for every other kind. The reserve takes it from the body's
//!   `artifact_kind`, the other four routes from the session's stored kind; a request whose group is not that one is
//!   `CON_ACTION_NOT_DELEGATED` with nothing written. Checks 6 and 7 already put the request's group in the binding's
//!   effective set, so a binding without `core_upgrade` can never reserve or drive a `core` upload.
//! - **Principal.** The console delegate of a binding is [`delegate_principal`]: a `PrincipalId` derived from the
//!   binding ID under a domain separator. It is never a node account and never another binding's. Upload sessions are
//!   principal-bound (another principal's session is the concealed 404, SEAM-17 INV-MGT-09): one the console opens is
//!   visible to that binding's requests only, never to a node administrator or to a later binding, and the reverse.
//! - **Installations** (S2.2 task 5b): `POST /v1/system/plugin-installations` and `PATCH …/{installation_id}` (group
//!   `installations`) are served by `installations::serve`, the local routes' own handler, as the delegate, with
//!   origin `console_channel`; the update's `If-Match` is request key 10 ([`super::delegation`]). S2.2 task 5d-a:
//!   so is `DELETE …/{installation_id}` (group `installations`; check 6 refuses any query, so its teardown is the
//!   default `drain`). The revoke writer: so is `POST …/{installation_id}/revoke` (group `installations`).
//!   `GET …/{installation_id}` (group `observe`) answers `installations::view`'s body and ETag. The delegate reads
//!   and updates only an installation its own binding created, checked before the installation is read: another
//!   binding's or an unknown one is the same concealed 404 (SEAM-17 INV-MGT-09).
//! - **Staged removal** (S2.2 task 5c): `DELETE /v1/system/plugin-packages/staged/{artifact_digest}` (group
//!   `installations`, or `core_upgrade` for a `core` artifact: the group its upload chose by kind, nv-stx6's ruling
//!   5c-2) is served by `package::staged_remove::serve`, the local route's own handler, as the delegate
//!   (origin `console_channel`, initiator the binding ID): only an artifact its own delegate uploaded, checked before
//!   the artifact is looked up; any other is the concealed 404. A refusal carries its code only, so the
//!   `EXT_PACKAGE_REFERENCED` problem's `installations` param does not cross the channel.
//! - **Service upgrades** (S1.10, SEAM-17 §3.12): `POST /v1/system/service-upgrades`, `POST …/{upgrade_id}/start`
//!   and `GET …/{upgrade_id}` (group `core_upgrade`; the list and `/cancel` are not delegable) are served by
//!   `package::service_upgrades::serve`, the local routes' own handler, as the delegate (origin `console_channel`,
//!   audited as the console channel). The delegate reads and starts only an upgrade its own binding planned: another
//!   principal's (a node administrator's or another binding's) or an unknown one is the same concealed 404 (SEAM-17
//!   INV-MGT-09).
//! - **Operations** (S2.2 task 5b): `GET /v1/operations/{operation_id}` (group `observe`) answers the local route's
//!   body for the delegate only, never as a node administrator: a binding reads only the operations its own console
//!   delegate initiated; any other is the concealed 404.
//! - **Bodies.** The request's inline body (at most `MAX_INLINE_BODY`); the answer's body must fit one inline body
//!   too, else `ERR_INTERNAL` (an upload session view is far smaller).
//! - **Refusals** (nv-stx3's SEAM-23 ruling R33): every route's refusal leaves through one place, `response_for` →
//!   `delegation::route_refusal`. An unknown outcome whose route answered with its idempotency reference (the key is
//!   the request's `operation_key`) carries `ReconcileRef::ChannelOperation` with that same fingerprint, and, for an
//!   installation create, its release's artifact digest; every other refusal carries its code's fields only.

use std::sync::Arc;

use aws_lc_rs::digest;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelResponse, MAX_INLINE_BODY, ResponseHeader,
};
use nv_stx_errors::{ErrorCode, auz, con, err};
use nv_stx_mgmt_api::config::CONFIG_PATH;
use nv_stx_mgmt_api::installation::InstallationCreate;
use nv_stx_mgmt_api::operation::Origin;
use nv_stx_mgmt_api::package::{STAGED_PATH, UPLOADS_PATH, UploadReservation};
use nv_stx_mgmt_api::trust::TRUST_PATH;
use nv_stx_telemetry::audit::proto::ExtRemovalOrigin;
use nv_stx_types::id::{ConsoleBindingId, OperationId, PrincipalId, RequestId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::delegation::{HttpCall, refusal, route_refusal};
use crate::mgmt::installations;
use crate::mgmt::local::{Headers, Refusal};
use crate::mgmt::operations::OPERATIONS_PATH;
use crate::mgmt::package::{self, PackageHost, service_upgrades, staged_remove};
use crate::mgmt::session::{Answer, Head};
use crate::mgmt::upgrade_audit::{Origin as UpgradeOrigin, UpgradeActor};

/// The domain separator of [`delegate_principal`].
const DELEGATE_DOMAIN: &[u8] = b"nv-stx/con/console-delegate/v1\0";

/// The console delegate of `binding`: the first 16 bytes of SHA-256(domain ‖ binding ID). `None` only if those bytes
/// are not a valid `PrincipalId` (all zero).
pub(crate) fn delegate_principal(binding: ConsoleBindingId) -> Option<PrincipalId> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(DELEGATE_DOMAIN);
    ctx.update(binding.as_bytes());
    let d = ctx.finish();
    let b: [u8; 16] = d.as_ref().get(..16)?.try_into().ok()?;
    PrincipalId::from_bytes(b).ok()
}

/// Serves `call` for `binding` (module doc) and answers `request_id`.
pub(crate) async fn http(
    call: HttpCall,
    request_id: RequestId,
    binding: ConsoleBindingId,
    packages: Option<&Arc<PackageHost>>,
) -> ChannelResponse {
    // SEAM-23 INV-CON-14: checks 6 and 7 admitted the registry's observe row; the local route's own body answers it
    if call.method == "GET" && call.path == TRUST_PATH {
        return trust(request_id, packages.map(Arc::as_ref));
    }
    let uploads = call.path == UPLOADS_PATH || call.path.starts_with(&format!("{UPLOADS_PATH}/"));
    let upgrades = crate::mgmt::upgrades::is_route(call.method, &call.path);
    // S1.10: the native-dependency service-upgrade plan, start and view (group core_upgrade)
    let service_upgrades = service_upgrades::is_route(call.method, &call.path);
    let config = call.method == "GET" && call.path == CONFIG_PATH;
    // S2.2 task 5b: the installation create and update (group installations) and one operation's view (observe)
    let installs = installations::is_route(call.method, &call.path)
        || installations::is_item_route(call.method, &call.path)
        // S2.2 task 5d-a: the removal (group installations; check 6 refused any query, so always drain)
        || installations::is_delete_route(call.method, &call.path)
        // the revoke writer: the revoke (group installations)
        || installations::is_revoke_route(call.method, &call.path);
    let operation = (call.method == "GET")
        .then(|| call.path.strip_prefix(&format!("{OPERATIONS_PATH}/")))
        .flatten()
        .map(str::to_owned);
    let install_view = installations::view_id(call.method, &call.path).map(str::to_owned);
    // S2.2 task 5c: the staged-artifact removal (group installations)
    let staged = staged_remove::is_route(call.method, &call.path);
    if !uploads
        && !upgrades
        && !service_upgrades
        && !config
        && !installs
        && !staged
        && operation.is_none()
        && install_view.is_none()
    {
        return refusal(request_id, err::ERR_UNSUPPORTED);
    }
    // SEAM-17 INV-MGT-34: no packages store on this card is an error, never a silent success
    let Some(p) = packages else {
        return refusal(request_id, err::ERR_DEPENDENCY_UNAVAILABLE);
    };
    // WP-D1-03 T6a: the configuration view (group observe), the agent.mgmt route's own builder
    if config {
        let Some(c) = p.channel_config() else {
            return refusal(request_id, err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let answer = crate::mgmt::session::config_view(
            c.node,
            c.footprint.as_ref(),
            p.devmode(),
            Some(p),
            c.desired.as_deref(),
        )
        .await;
        return response(request_id, answer);
    }
    let Some(owner) = delegate_principal(binding) else {
        return refusal(request_id, err::ERR_INTERNAL);
    };
    // S2.2 task 5b: one operation, through the binding: only one its own console delegate initiated is visible
    // (never admin), so another binding's, a node administrator's or an unknown one is the same concealed 404
    if let Some(id) = operation {
        if call.group != ActionGroup::Observe {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        // SEAM-17 INV-MGT-09: the local route's own body, for the delegate alone
        let answer =
            crate::mgmt::session::operation_answer(Some(p.as_ref()), owner, false, Some(&id));
        return response(request_id, answer);
    }
    // S2.2 task 5b: one installation and its revision as the ETag (group observe), for the delegate alone: only an
    // installation its own binding created, checked before it is read; any other is the same concealed 404
    if let Some(id) = install_view {
        if call.group != ActionGroup::Observe {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        // SEAM-17 INV-MGT-09: the local route's own body, never as a node administrator
        let answer = installations::view(p.as_ref(), owner, false, Some(&id));
        return response(request_id, answer);
    }
    // S2.2 task 5b: the installation create and update as the console delegate, through the local routes' own serve
    // (key, If-Match from request key 10, body, one journal batch with its audit record); group installations only
    if installs {
        if call.group != ActionGroup::Installations {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        // R33 rule 3: a create names one artifact digest, its release's (the route parses the same bytes with the same
        // type, so an unknown outcome, which comes after that parse, names this digest); the other routes name none
        let artifact = installations::is_route(call.method, &call.path)
            .then(|| serde_json::from_slice::<InstallationCreate>(&call.body).ok())
            .flatten()
            .map(|c| c.release.artifact_digest);
        let (head, body) = channel_head(call);
        let mut reader: &[u8] = &body;
        // never admin: the delegate updates only an installation its own binding created
        let answer =
            installations::serve(&mut reader, head, owner, Origin::ConsoleChannel, false, p).await;
        return response_for(request_id, answer, artifact.as_ref());
    }
    // S2.2 task 5c: the staged-artifact removal as the console delegate, through the local route's own serve; group
    // installations only. Never admin: the delegate removes only an artifact its own delegate uploaded, and its
    // initiator is the binding
    if staged {
        // nv-stx6's ruling 5c-2: the group follows the kind of the delegate's own artifact (core → core_upgrade, any
        // other → installations); another binding's, an unknown or a malformed digest is left to the route, whose
        // answer is the same concealed 404 under either group
        let digest = call
            .path
            .strip_prefix(STAGED_PATH)
            .and_then(|r| r.strip_prefix('/'))
            .unwrap_or_default();
        let group_ok = match p.staged_kind(owner, digest) {
            Some(ArtifactKind::Core) => call.group == ActionGroup::CoreUpgrade,
            Some(_) => call.group == ActionGroup::Installations,
            None => matches!(
                call.group,
                ActionGroup::Installations | ActionGroup::CoreUpgrade
            ),
        };
        if !group_ok {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        let caller = staged_remove::Caller {
            principal: owner,
            admin: false,
            origin: ExtRemovalOrigin::ConsoleChannel,
            initiator: *binding.as_bytes(),
        };
        let (head, body) = channel_head(call);
        let mut reader: &[u8] = &body;
        let answer = staged_remove::serve(&mut reader, head, caller, p).await;
        return response(request_id, answer);
    }
    // WP-D1-03 T6a: the core-upgrade plan, start and view (group core_upgrade only: check 6 put the request's group
    // on the registry row's; checked again here, fail closed)
    if upgrades {
        if call.group != ActionGroup::CoreUpgrade {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        let (head, body) = channel_head(call);
        let mut reader: &[u8] = &body;
        // WP-D0-10 task 2: audited as the binding's console delegate, origin console_channel
        let answer = crate::mgmt::upgrades::serve(
            &mut reader,
            head,
            owner,
            crate::mgmt::upgrades::Origin::Channel,
            p,
            &request_id,
        )
        .await;
        return response(request_id, answer);
    }
    // S1.10: the native-dependency service-upgrade plan, start and view as the console delegate, through the local
    // routes' own serve (group core_upgrade only, checked again here, fail closed). Never admin: the delegate sees and
    // starts only an upgrade its own binding planned; another principal's is the absent one's concealed 404
    if service_upgrades {
        if call.group != ActionGroup::CoreUpgrade {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
        let by = UpgradeActor {
            principal: owner,
            origin: UpgradeOrigin::Channel,
            request: request_id,
        };
        let (head, body) = channel_head(call);
        let mut reader: &[u8] = &body;
        let answer = service_upgrades::serve(&mut reader, head, &by, false, p).await;
        return response(request_id, answer);
    }
    // the kind's group: the reserve's body, else the owner's session (a foreign or absent one is left to the route,
    // whose answer is the concealed 404)
    let kind = if call.path == UPLOADS_PATH {
        // fail closed: a reserve whose kind cannot be read never reaches the route unchecked
        match serde_json::from_slice::<UploadReservation>(&call.body) {
            Ok(r) => Some(r.artifact_kind),
            Err(_) => return refusal(request_id, err::ERR_MALFORMED_MESSAGE),
        }
    } else {
        call.path
            .strip_prefix(UPLOADS_PATH)
            .and_then(|r| r.strip_prefix('/'))
            .and_then(|r| r.split('/').next())
            .and_then(|id| p.session_kind(owner, id))
    };
    if let Some(k) = kind {
        let group = if k == ArtifactKind::Core {
            ActionGroup::CoreUpgrade
        } else {
            ActionGroup::Packages
        };
        if group != call.group {
            return refusal(request_id, con::CON_ACTION_NOT_DELEGATED);
        }
    }
    let (head, body) = channel_head(call);
    let mut reader: &[u8] = &body;
    let answer = package::serve(&mut reader, head, owner, p).await;
    response(request_id, answer)
}

/// The route's head for `call` (its body follows from the returned bytes): the request's headers, its length and its
/// `operation_key` as the `Idempotency-Key`.
fn channel_head(call: HttpCall) -> (Head, Vec<u8>) {
    let mut headers = call.headers;
    headers.push(("content-length".to_owned(), call.body.len().to_string()));
    if let Some(k) = &call.operation_key {
        headers.push(("idempotency-key".to_owned(), k.clone()));
    }
    let head = Head::for_channel(
        call.method,
        call.path,
        Headers::from_pairs(headers),
        call.body.len(),
    );
    (head, call.body)
}

/// The RESPONSE of `system.trust.get` over `packages` (module doc, "Trust").
fn trust(request_id: RequestId, packages: Option<&PackageHost>) -> ChannelResponse {
    match package::trust_body(packages) {
        Ok((body, generation)) if body.len() <= MAX_INLINE_BODY => {
            let mut headers = vec![(ResponseHeader::ContentType, "application/json".to_owned())];
            if let Some(g) = generation {
                headers.push((ResponseHeader::Etag, format!("\"{g}\"")));
            }
            ChannelResponse {
                request_id,
                http_status: 200,
                error: None,
                headers,
                operation_id: None,
                body: BodyDescriptor::Inline(body),
                critical_keys: Vec::new(),
            }
        }
        Ok(_) => refusal(request_id, err::ERR_INTERNAL),
        Err(code) => refusal(request_id, code),
    }
}

/// The RESPONSE of a route's answer, for a request that names no artifact digest.
fn response(request_id: RequestId, a: Answer) -> ChannelResponse {
    response_for(request_id, a, None)
}

/// The RESPONSE of a route's answer; `artifact` is the one artifact digest the request names, if any. A refusal keeps
/// the route's reconcile reference for [`route_refusal`] (nv-stx3's SEAM-23 ruling R33): the one place every delegated
/// route's refusal crosses into the channel's `ErrorStatus`.
fn response_for(
    request_id: RequestId,
    a: Answer,
    artifact: Option<&ArtifactDigest>,
) -> ChannelResponse {
    let ok = |status: u16, body: Vec<u8>, headers: Vec<(ResponseHeader, String)>| {
        if body.len() > MAX_INLINE_BODY {
            return refusal(request_id, err::ERR_INTERNAL);
        }
        // the route's operation, when its Location names one (`…/operations/op_…`)
        let operation_id = headers
            .iter()
            .find(|(h, _)| *h == ResponseHeader::Location)
            .and_then(|(_, l)| l.rsplit('/').next())
            .and_then(|id| OperationId::parse_text(id).ok());
        ChannelResponse {
            request_id,
            http_status: status,
            error: None,
            headers,
            operation_id,
            body: if body.is_empty() {
                BodyDescriptor::Empty
            } else {
                BodyDescriptor::Inline(body)
            },
            critical_keys: Vec::new(),
        }
    };
    let code = |c: ErrorCode| refusal(request_id, c);
    match a {
        Answer::Json(s, b) => ok(s, b, Vec::new()),
        // S4.22 step 2: a non-JSON body keeps its media type (the metrics route is not channel-delegable, so this is
        // reached only if a row is later delegated)
        Answer::Text(s, ct, b) => ok(s, b, vec![(ResponseHeader::ContentType, ct.to_owned())]),
        Answer::Replayed(s, b) => ok(
            s,
            b,
            vec![(ResponseHeader::IdempotentReplayed, "true".to_owned())],
        ),
        Answer::Located(s, b, l) => ok(s, b, vec![(ResponseHeader::Location, l)]),
        Answer::Tagged(s, b, t) => ok(s, b, vec![(ResponseHeader::Etag, t)]),
        Answer::ReplayedTagged(s, b, t) => ok(
            s,
            b,
            vec![
                (ResponseHeader::Etag, t),
                (ResponseHeader::IdempotentReplayed, "true".to_owned()),
            ],
        ),
        Answer::NoContent => ok(204, Vec::new(), Vec::new()),
        // SEAM-20 INV-ERR-13: an unknown outcome keeps the route's reference, as the channel's ChannelOperation
        Answer::Refused(Refusal::Problem {
            code: c, reconcile, ..
        }) => route_refusal(request_id, c, reconcile.as_ref(), artifact),
        Answer::RefusedWith(c, _) => code(c),
        Answer::Refused(Refusal::Close) => code(err::ERR_MALFORMED_MESSAGE),
        Answer::Throttled(_) => code(auz::AUZ_RATE_LIMITED),
        Answer::Unauthenticated(c) => code(c),
        // GET /v1/events is not channel-delegable, so no channel request reaches one; fail closed if one ever does
        Answer::Stream(_) => code(err::ERR_INTERNAL),
    }
}
