//! `GET /v1/system/audit` (S6m; SEAM-17 §3.12 Evidence row, SEAM-18 §3.10 reader): this node's SEAM-18 audit events
//! from its host journal, oldest first, mapped into `nv_stx_mgmt_api::audit`'s view v1.
//!
//! - Scope: every `0x0100` record the journal holds, the compacted `audit-` files and the live log, each seq once
//!   ([`crate::bootstrap_store::JournalBootstrapStore::audit_records`]). `position` is the record's journal seq; time
//!   is advisory.
//! - A record that does not decode is an item `{position, unreadable: true}`: never skipped, never a failed page.
//! - The cursor is lowercase hex (the agent has no base64url codec, and no dependency is added for one) of version
//!   byte 1, the last returned position (u64 big-endian) and the first 16 bytes of SHA-256 over the domain
//!   `nv-stx.audit-cursor.v1`, the caller's principal ID bytes, this node's ID bytes and the canonical filter (empty
//!   in v1). Every way a cursor can be wrong is one refusal, `MGT_INVALID_CURSOR`; it is a position, never
//!   authorization. `GET /v1/system/plugin-installations` reuses this cursor form and these query words under its own
//!   domain ([`cursor_in`], [`parse_query_in`]), so neither list's cursor resolves on the other.
//! - The host journal never removes an audit record (compaction moves `0x0100` frames to `audit-` files, it never
//!   drops them), so it reports no retention floor and `truncated_before` is null; [`page`] takes the floor so the gap
//!   rule is exercised where a floor exists.

use std::fmt::Write as _;

use aws_lc_rs::digest;
use nv_stx_mgmt_api::audit::{
    ACTOR_ANONYMOUS, ACTOR_LOCAL_PEER, ACTOR_NODE_ROOT, ACTOR_PRINCIPAL, ACTOR_SYSTEM,
    AuditActorView, AuditEventView, AuditItemView, AuditListView, AuditModeView, AuditOutcomeView,
    AuditSourceView, AuditTargetView, CLAIM_ADMINISTRATOR_AUTHORIZED, CLAIM_HARDWARE_MEASURED,
    CLAIM_RUNTIME_OBSERVED, CURSOR_DOMAIN, CURSOR_VERSION, FIELD_QUERY, INDEPENDENT_COPY_NONE,
    MODE_DEVELOPMENT, MODE_PRODUCTION, PAGE_SIZE_DEFAULT, PAGE_SIZE_MAX, PAGE_SIZE_MIN,
    PARAM_CURSOR, PARAM_PAGE_SIZE, RESULT_AMBIGUOUS, RESULT_DENIED, RESULT_FAILED,
    RESULT_INTERRUPTED, RESULT_SUCCEEDED, UNSPECIFIED, UnreadableItemView,
};
use nv_stx_mgmt_api::meta::{AuthorityScopeWire, Rfc3339Millis};
use nv_stx_telemetry::audit::proto::{
    AuditEvent, ClaimClass, ScopeKind, actor::Actor as ActorForm, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{decode, kinds};
use nv_stx_types::id::{
    AuditEventId, ConsoleBindingId, CredentialId, NodeId, OperationId, PrincipalId, RequestId,
};

/// The cursor's length in bytes: version, position, binding.
const CURSOR_LEN: usize = 1 + 8 + 16;

/// Why a query is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryError {
    /// `validation_failed` on this field (`MGT_FIELD_INVALID`).
    Field(&'static str),
    /// `MGT_INVALID_CURSOR`, identical for every cause.
    Cursor,
}

/// A validated query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Query {
    /// The page size, `1..=500`.
    pub(crate) page_size: usize,
    /// The last position the caller has seen, from its cursor.
    pub(crate) after: Option<u64>,
}

/// The cursor binding: the first 16 bytes of SHA-256(domain ‖ principal ‖ node ‖ canonical filter), the filter empty
/// in v1. `domain` is the list's own ([`CURSOR_DOMAIN`] for the audit list), so one list's cursor never resolves on
/// another.
fn binding(domain: &[u8], principal: &[u8; 16], node: &[u8; 16]) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(domain);
    ctx.update(principal);
    ctx.update(node);
    let d = ctx.finish();
    d.as_ref()
        .get(..16)
        .and_then(|s| <[u8; 16]>::try_from(s).ok())
        .unwrap_or([0; 16])
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// The audit list's cursor after `position` for `principal` on `node`.
pub(crate) fn cursor(position: u64, principal: &[u8; 16], node: &[u8; 16]) -> String {
    cursor_in(CURSOR_DOMAIN, position, principal, node)
}

/// The cursor after `position` for `principal` on `node`, bound to the list `domain` names: the one cursor form of
/// the agent's journal-position lists (the audit list's, and `GET /v1/system/plugin-installations`'s).
pub(crate) fn cursor_in(
    domain: &[u8],
    position: u64,
    principal: &[u8; 16],
    node: &[u8; 16],
) -> String {
    let mut b = Vec::with_capacity(CURSOR_LEN);
    b.push(CURSOR_VERSION);
    b.extend_from_slice(&position.to_be_bytes());
    b.extend_from_slice(&binding(domain, principal, node));
    hex(&b)
}

/// The position a cursor carries, when it is exactly one this node issued to `principal` for the list `domain` names.
fn position_of(
    domain: &[u8],
    c: &str,
    principal: &[u8; 16],
    node: &[u8; 16],
) -> Result<u64, QueryError> {
    // SEAM-17 INV-MGT-09: undecodable, wrong length, wrong version and another binding are one refusal
    if c.len() != CURSOR_LEN * 2 || !c.bytes().all(|x| matches!(x, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(QueryError::Cursor);
    }
    let bytes: Vec<u8> = (0..CURSOR_LEN)
        .filter_map(|i| c.get(2 * i..2 * i + 2))
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    match bytes.as_slice() {
        [v, rest @ ..] if *v == CURSOR_VERSION && rest.len() == CURSOR_LEN - 1 => {
            let (pos, bind) = rest.split_at(8);
            let pos = <[u8; 8]>::try_from(pos).map_err(|_| QueryError::Cursor)?;
            if bind != binding(domain, principal, node) {
                return Err(QueryError::Cursor);
            }
            Ok(u64::from_be_bytes(pos))
        }
        _ => Err(QueryError::Cursor),
    }
}

/// Parses the query string (without `?`) of `GET /v1/system/audit` for `principal` on `node`: `page_size` and
/// `cursor` at most once each; any other parameter, a malformed one or a page size outside `1..=500` is refused,
/// never clamped (S6m-R2).
pub(crate) fn parse_query(
    query: Option<&str>,
    principal: &[u8; 16],
    node: &[u8; 16],
) -> Result<Query, QueryError> {
    parse_query_in(CURSOR_DOMAIN, query, principal, node)
}

/// [`parse_query`] for the list `domain` names: the same query words, bounds and cursor rules, its cursor bound to
/// that list.
pub(crate) fn parse_query_in(
    domain: &[u8],
    query: Option<&str>,
    principal: &[u8; 16],
    node: &[u8; 16],
) -> Result<Query, QueryError> {
    let (mut size, mut cur) = (None, None);
    for seg in query
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let Some((k, v)) = seg.split_once('=') else {
            return Err(QueryError::Field(FIELD_QUERY));
        };
        match k {
            PARAM_PAGE_SIZE if size.is_none() => size = Some(v),
            PARAM_CURSOR if cur.is_none() => cur = Some(v),
            _ => return Err(QueryError::Field(FIELD_QUERY)),
        }
    }
    let page_size = match size {
        None => PAGE_SIZE_DEFAULT,
        Some(v) if !v.is_empty() && v.bytes().all(|x| x.is_ascii_digit()) => v
            .parse::<u32>()
            .ok()
            .filter(|n| (PAGE_SIZE_MIN..=PAGE_SIZE_MAX).contains(n))
            .ok_or(QueryError::Field(PARAM_PAGE_SIZE))?,
        Some(_) => return Err(QueryError::Field(PARAM_PAGE_SIZE)),
    };
    let after = cur
        .map(|c| position_of(domain, c, principal, node))
        .transpose()?;
    Ok(Query {
        page_size: usize::try_from(page_size).map_err(|_| QueryError::Field(PARAM_PAGE_SIZE))?,
        after,
    })
}

/// [`page_on`] for a node that no test event names (so an empty target kind renders [`UNSPECIFIED`]).
#[cfg(test)]
pub(crate) fn page(
    records: &[(u64, Vec<u8>)],
    q: Query,
    retained_from: Option<u64>,
) -> (Vec<AuditItemView>, Option<u64>, Option<u64>) {
    page_on(records, q, retained_from, &[0; 16])
}

/// One page of `records` (ascending seq) after `q.after` on `node`: the items, the position the next cursor carries
/// when more records follow, and `truncated_before` when `retained_from` (the first retained position, records below
/// it removed) lies beyond the page's start. `records` may be the store's window (`page_size + 1` records after
/// `q.after`) or more; the page is the same.
pub(crate) fn page_on(
    records: &[(u64, Vec<u8>)],
    q: Query,
    retained_from: Option<u64>,
    node: &[u8; 16],
) -> (Vec<AuditItemView>, Option<u64>, Option<u64>) {
    let start = records.partition_point(|(s, _)| q.after.is_some_and(|a| *s <= a));
    let rest = records.get(start..).unwrap_or_default();
    let taken = rest.get(..q.page_size.min(rest.len())).unwrap_or_default();
    let items = taken.iter().map(|(s, p)| item_on(*s, p, node)).collect();
    let next = if rest.len() > taken.len() {
        taken.last().map(|(s, _)| *s)
    } else {
        None
    };
    // A gap is reported, never a silently shorter result (SEAM-18 §3.10).
    let first_wanted = q.after.map_or(1, |a| a.saturating_add(1));
    let truncated = retained_from.filter(|f| *f > first_wanted);
    (items, next, truncated)
}

/// The response for `principal` on `node` over `records`.
pub(crate) fn list_view(
    records: &[(u64, Vec<u8>)],
    q: Query,
    principal: &[u8; 16],
    node: &NodeId,
) -> AuditListView {
    let (items, next, truncated) = page_on(records, q, None, node.as_bytes());
    AuditListView {
        node_id: node.to_text(),
        authority_scope: AuthorityScopeWire::Node,
        items,
        next_cursor: next.map(|p| cursor(p, principal, node.as_bytes())),
        truncated_before: truncated.map(|p| p.to_string()),
        independent_copy: INDEPENDENT_COPY_NONE.to_owned(),
    }
}

/// [`item_on`] for a node that no test event names.
#[cfg(test)]
pub(crate) fn item(position: u64, payload: &[u8]) -> AuditItemView {
    item_on(position, payload, &[0; 16])
}

/// The item of the record at `position` on `node`: its view, or unreadable when it does not decode (S6m-R5).
pub(crate) fn item_on(position: u64, payload: &[u8], node: &[u8; 16]) -> AuditItemView {
    match decode(payload) {
        Ok(ev) => AuditItemView::Event(Box::new(event_view_on(position, ev.event(), node))),
        Err(_) => AuditItemView::Unreadable(UnreadableItemView::at(position)),
    }
}

/// The target kind word for a target that names none: [`TARGET_KIND_NODE`] when its scope is this node, otherwise
/// [`UNSPECIFIED`]; never an empty word (#1310 LOW-1).
const TARGET_KIND_NODE: &str = "node";

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

/// A typed ID's SEAM-02 text, else lowercase hex; `None` for no bytes.
macro_rules! id_text {
    ($t:ty, $b:expr) => {{
        let b: &[u8] = $b;
        if b.is_empty() {
            None
        } else {
            Some(
                id16(b)
                    .and_then(|x| <$t>::from_bytes(x).ok())
                    .map_or_else(|| hex(b), |i| i.to_text()),
            )
        }
    }};
}

fn non_empty(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_owned())
}

/// [`event_view_on`] for a node that no test event names.
#[cfg(test)]
pub(crate) fn event_view(position: u64, e: &AuditEvent) -> AuditEventView {
    event_view_on(position, e, &[0; 16])
}

/// The view v1 of event `e` at `position`, read on `node` (S6m-R6). The actor carries only its form and IDs: never a
/// realm, issuer, login name or source key; `details` are not rendered, only flagged.
pub(crate) fn event_view_on(position: u64, e: &AuditEvent, node: &[u8; 16]) -> AuditEventView {
    let (result, code) = match e.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Succeeded(_)) => (RESULT_SUCCEEDED, None),
        Some(Outcome::Denied(d)) => (RESULT_DENIED, non_empty(&d.reason)),
        Some(Outcome::Failed(f)) => (RESULT_FAILED, non_empty(&f.error_code)),
        Some(Outcome::Ambiguous(_)) => (RESULT_AMBIGUOUS, None),
        Some(Outcome::Interrupted(_)) => (RESULT_INTERRUPTED, None),
        None => (UNSPECIFIED, None),
    };
    let actor = match e.actor.as_ref().and_then(|a| a.actor.as_ref()) {
        Some(ActorForm::Principal(p)) => AuditActorView {
            form: ACTOR_PRINCIPAL.to_owned(),
            principal_id: id_text!(PrincipalId, &p.principal_id),
            session_id: id_text!(CredentialId, &p.session_id),
        },
        other => AuditActorView {
            form: match other {
                Some(ActorForm::NodeRoot(_)) => ACTOR_NODE_ROOT,
                Some(ActorForm::LocalPeer(_)) => ACTOR_LOCAL_PEER,
                Some(ActorForm::System(_)) => ACTOR_SYSTEM,
                Some(ActorForm::Anonymous(_)) => ACTOR_ANONYMOUS,
                Some(ActorForm::Principal(_)) | None => UNSPECIFIED,
            }
            .to_owned(),
            principal_id: None,
            session_id: None,
        },
    };
    let target = e.target.as_ref().map_or_else(
        || AuditTargetView {
            kind: UNSPECIFIED.to_owned(),
            id: None,
        },
        |t| {
            let kind = if t.resource_kind.is_empty() {
                let this_node = t.scope.as_ref().is_some_and(|s| {
                    s.kind == ScopeKind::Node as i32 && s.node_id.as_slice() == node.as_slice()
                });
                if this_node {
                    TARGET_KIND_NODE
                } else {
                    UNSPECIFIED
                }
                .to_owned()
            } else {
                t.resource_kind.clone()
            };
            AuditTargetView {
                id: match kind.as_str() {
                    "node_session" => id_text!(CredentialId, &t.resource_id),
                    TARGET_KIND_NODE => id_text!(NodeId, &t.resource_id),
                    "console_binding" => id_text!(ConsoleBindingId, &t.resource_id),
                    // WP-D0-10 task 2: a core upgrade is named by its OperationId (op_)
                    crate::mgmt::upgrade_audit::RESOURCE_KIND => {
                        id_text!(OperationId, &t.resource_id)
                    }
                    _ => (!t.resource_id.is_empty()).then(|| hex(&t.resource_id)),
                },
                kind,
            }
        },
    );
    let live = match e.source.as_ref().and_then(|s| s.source.as_ref()) {
        Some(Source::Live(l)) => Some(l),
        Some(Source::Reconciled(r)) => r.importer.as_ref(),
        None => None,
    };
    let source = AuditSourceView {
        service: live.and_then(|l| non_empty(&l.service)),
        node_id: live.and_then(|l| id_text!(NodeId, &l.node_id)),
    };
    let mode = match e.mode.as_ref().and_then(|m| m.mode.as_ref()) {
        Some(Mode::Production(_)) => (MODE_PRODUCTION, None),
        Some(Mode::Development(d)) => (MODE_DEVELOPMENT, Some(d.epoch.to_string())),
        None => (UNSPECIFIED, None),
    };
    let claim_class = match ClaimClass::try_from(e.claim_class) {
        Ok(ClaimClass::HardwareMeasured) => CLAIM_HARDWARE_MEASURED,
        Ok(ClaimClass::AdministratorAuthorized) => CLAIM_ADMINISTRATOR_AUTHORIZED,
        Ok(ClaimClass::RuntimeObserved) => CLAIM_RUNTIME_OBSERVED,
        Ok(ClaimClass::Unspecified) | Err(_) => UNSPECIFIED,
    };
    AuditEventView {
        position: position.to_string(),
        event_id: id_text!(AuditEventId, &e.event_id).unwrap_or_default(),
        kind: kinds::lookup(e.kind_code).map(|r| r.name.to_owned()),
        kind_code: e.kind_code,
        occurred_at: u64::try_from(e.occurred_unix_ns)
            .ok()
            .and_then(|ns| Rfc3339Millis::from_unix_millis(ns / 1_000_000))
            .map(String::from),
        action: e.action,
        outcome: AuditOutcomeView {
            result: result.to_owned(),
            code,
        },
        actor,
        target,
        source,
        request_id: id_text!(RequestId, &e.request_id),
        operation_id: id_text!(OperationId, &e.operation_id),
        reason: non_empty(&e.reason),
        mode: AuditModeView {
            mode: mode.0.to_owned(),
            development_epoch: mode.1,
        },
        claim_class: claim_class.to_owned(),
        // the host journal has no sealed batches yet: never implied (SEAM-18 INV-TEL-06)
        sealed: false,
        verified: false,
        details_omitted: e.details.as_ref().is_some_and(|d| d.details.is_some()),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::mgmt::session_audit::{SessionEvent, event};

    const P: [u8; 16] = [0x11; 16];
    const N: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2e];

    fn q(after: Option<u64>, n: usize) -> Query {
        Query {
            page_size: n,
            after,
        }
    }

    #[test]
    fn the_audit_cursor_round_trips_and_every_bad_cursor_is_one_refusal() {
        let c = cursor(7, &P, &N);
        assert_eq!(c.len(), 50);
        assert!(c.starts_with("010000000000000007"), "{c}");
        assert_eq!(position_of(CURSOR_DOMAIN, &c, &P, &N), Ok(7));
        assert_eq!(
            parse_query(Some(&format!("cursor={c}&page_size=2")), &P, &N),
            Ok(q(Some(7), 2))
        );
        let other_principal = cursor(7, &[0x12; 16], &N);
        let other_node = cursor(7, &P, &[0x41; 16]);
        // another list's cursor (the installations list's) never resolves here, nor this one there
        let other_list = cursor_in(nv_stx_mgmt_api::installation::LIST_CURSOR_DOMAIN, 7, &P, &N);
        assert_eq!(
            parse_query_in(
                nv_stx_mgmt_api::installation::LIST_CURSOR_DOMAIN,
                Some(&format!("cursor={c}")),
                &P,
                &N
            ),
            Err(QueryError::Cursor)
        );
        let v2 = format!("02{}", &c[2..]);
        for bad in [
            other_principal.as_str(),
            other_node.as_str(),
            other_list.as_str(),
            v2.as_str(),
            &c[..48],
            &format!("{c}00"),
            &c.to_ascii_uppercase(),
            "garbage",
            "",
            "zz",
        ] {
            assert_eq!(
                position_of(CURSOR_DOMAIN, bad, &P, &N),
                Err(QueryError::Cursor),
                "{bad}"
            );
            assert_eq!(
                parse_query(Some(&format!("cursor={bad}")), &P, &N),
                Err(QueryError::Cursor),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_audit_query_refuses_rather_than_clamps() {
        assert_eq!(parse_query(None, &P, &N), Ok(q(None, 100)));
        assert_eq!(parse_query(Some(""), &P, &N), Ok(q(None, 100)));
        for (s, n) in [("1", 1), ("500", 500), ("0100", 100)] {
            assert_eq!(
                parse_query(Some(&format!("page_size={s}")), &P, &N),
                Ok(q(None, n))
            );
        }
        for s in ["0", "501", "", "-1", "+5", "1.0", "99999999999", "ten"] {
            assert_eq!(
                parse_query(Some(&format!("page_size={s}")), &P, &N),
                Err(QueryError::Field("page_size")),
                "{s}"
            );
        }
        for s in [
            "kind=x",
            "page_size",
            "page_size=1&page_size=2",
            "a=1&page_size=1",
            "&",
            "cursor=a&cursor=b",
        ] {
            assert_eq!(
                parse_query(Some(s), &P, &N),
                Err(QueryError::Field("query")),
                "{s}"
            );
        }
    }

    #[test]
    fn the_audit_page_walks_forward_and_reports_a_gap() {
        let recs: Vec<(u64, Vec<u8>)> = [3u64, 5, 9].iter().map(|s| (*s, vec![0xff])).collect();
        let pos = |items: &[AuditItemView]| -> Vec<String> {
            items
                .iter()
                .map(|i| match i {
                    AuditItemView::Unreadable(u) => u.position.clone(),
                    AuditItemView::Event(e) => e.position.clone(),
                })
                .collect()
        };
        let (a, n, t) = page(&recs, q(None, 1), None);
        assert_eq!((pos(&a), n, t), (vec!["3".to_owned()], Some(3), None));
        let (a, n, _) = page(&recs, q(Some(3), 1), None);
        assert_eq!((pos(&a), n), (vec!["5".to_owned()], Some(5)));
        let (a, n, _) = page(&recs, q(Some(5), 1), None);
        assert_eq!((pos(&a), n), (vec!["9".to_owned()], None));
        let (a, n, _) = page(&recs, q(Some(9), 1), None);
        assert_eq!((a.len(), n), (0, None));
        let (a, n, _) = page(&recs, q(None, 3), None);
        assert_eq!(
            (a.len(), n),
            (3, None),
            "a full last page has no next cursor"
        );
        // a retention floor beyond the page's start is reported; at or below it, nothing is
        assert_eq!(page(&recs, q(None, 1), Some(3)).2, Some(3));
        assert_eq!(page(&recs, q(Some(1), 1), Some(3)).2, Some(3));
        assert_eq!(page(&recs, q(Some(2), 1), Some(3)).2, None);
        assert_eq!(page(&recs, q(None, 1), Some(1)).2, None);
    }

    #[test]
    fn the_audit_event_view_maps_a_session_event() {
        let principal = [0x22; 16];
        let session = [0x33; 16];
        let ev = event(
            [0x44; 16],
            N,
            1_762_400_000_123_456_789,
            principal,
            session,
            SessionEvent::Created,
        );
        let v = serde_json::to_value(event_view(12, &ev)).unwrap();
        let text = |b: [u8; 16]| PrincipalId::from_bytes(b).unwrap().to_text();
        let cr = CredentialId::from_bytes(session).unwrap().to_text();
        assert_eq!(
            v,
            serde_json::json!({
                "position": "12",
                "event_id": AuditEventId::from_bytes([0x44; 16]).unwrap().to_text(),
                "kind": "mgt.session.created",
                "kind_code": 0x0007_0004,
                "occurred_at": "2025-11-06T03:33:20.123Z",
                "action": 8,
                "outcome": {"result": "succeeded", "code": null},
                "actor": {"form": "principal", "principal_id": text(principal), "session_id": cr},
                "target": {"kind": "node_session", "id": cr},
                "source": {"service": "agent", "node_id": NodeId::from_bytes(N).unwrap().to_text()},
                "request_id": null,
                "operation_id": null,
                "reason": null,
                "mode": {"mode": "production", "development_epoch": null},
                "claim_class": "runtime_observed",
                "sealed": false,
                "verified": false,
                "details_omitted": false
            })
        );
        // an unregistered kind is null with its code; a record that does not decode is unreadable
        let mut odd = ev.clone();
        odd.kind_code = 0x7fff_0001;
        let v = serde_json::to_value(event_view(1, &odd)).unwrap();
        assert!(v["kind"].is_null());
        assert_eq!(v["kind_code"], 0x7fff_0001u32);
        assert_eq!(
            serde_json::to_value(item(4, &[0xde, 0xad])).unwrap(),
            serde_json::json!({"position": "4", "unreadable": true})
        );
    }

    /// #1310 LOW-1: a target that names no kind renders `node` when its scope is the reading node, `unspecified`
    /// otherwise (another node's scope, no scope), never an empty word; a named kind is kept as written.
    #[test]
    fn an_empty_target_kind_renders_node_or_unspecified_never_empty() {
        use crate::mgmt::session_audit::{LoginRefusal, refused_event};
        let ev = refused_event([0x44; 16], N, 1, LoginRefusal::Failed, &[4, 1, 2, 3, 4], 0);
        assert_eq!(ev.target.as_ref().unwrap().resource_kind, "");
        let target = |e: &AuditEvent, node: &[u8; 16]| {
            serde_json::to_value(event_view_on(1, e, node)).unwrap()["target"].clone()
        };
        assert_eq!(
            target(&ev, &N),
            serde_json::json!({"kind": "node", "id": null})
        );
        assert_eq!(
            target(&ev, &[0x41; 16]),
            serde_json::json!({"kind": "unspecified", "id": null})
        );
        let mut unscoped = ev.clone();
        unscoped.target.as_mut().unwrap().scope = None;
        assert_eq!(target(&unscoped, &N)["kind"], "unspecified");
        let mut named = ev.clone();
        named.target.as_mut().unwrap().resource_kind = "console_binding".into();
        assert_eq!(target(&named, &N)["kind"], "console_binding");
    }
}
