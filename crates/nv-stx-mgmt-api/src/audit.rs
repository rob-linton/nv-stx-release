//! The node's audit events (SEAM-17 §3.12 Evidence row; SEAM-18 §3.10 reader): `GET /v1/system/audit`, operation
//! `system.audit.list`, view v1 (the first cut of the `nvstx.audit.v1` JSON mapping; members are append-only).
//!
//! The agent maps each SEAM-18 `AuditEvent` its host journal holds into [`AuditEventView`] (this crate never depends on
//! nv-stx-telemetry). Every JSON word and query word the route emits or reads is a const here, and nowhere else; each
//! view has its exact v1 member list (`*_MEMBERS`).
//!
//! These are RESPONSE views: they tolerate unknown members when read (XO ruling, 8 November 2026), so a newer agent's
//! additions never break an older `nv-stxctl`. The server-side tests pin the exact member sets instead.

use serde::{Deserialize, Serialize};

use crate::meta::AuthorityScopeWire;

/// `GET /v1/system/audit` (SEAM-17 §3.12 Evidence row).
pub const AUDIT_PATH: &str = "/v1/system/audit";
/// The route's operation name.
pub const OPERATION: &str = "system.audit.list";

/// Query word `page_size`: `1..=500`, default 100; anything else is refused, never clamped (SEAM-17 §3.5).
pub const PARAM_PAGE_SIZE: &str = "page_size";
/// Query word `cursor`: the opaque `next_cursor` of an earlier page.
pub const PARAM_CURSOR: &str = "cursor";
/// The query words v1 accepts; any other parameter is refused.
pub const PARAMS: [&str; 2] = [PARAM_PAGE_SIZE, PARAM_CURSOR];
/// The problem's field for a query that names a parameter v1 does not know, or one twice.
pub const FIELD_QUERY: &str = "query";
/// Smallest `page_size`.
pub const PAGE_SIZE_MIN: u32 = 1;
/// Largest `page_size`.
pub const PAGE_SIZE_MAX: u32 = 500;
/// `page_size` when the query names none.
pub const PAGE_SIZE_DEFAULT: u32 = 100;

/// The cursor's version byte (S6m-R4).
pub const CURSOR_VERSION: u8 = 1;
/// The domain string the cursor binding hashes first (S6m-R4).
pub const CURSOR_DOMAIN: &[u8] = b"nv-stx.audit-cursor.v1";

/// `independent_copy`: the host journal has no R2 copy (SEAM-18 INV-TEL-06).
pub const INDEPENDENT_COPY_NONE: &str = "none";

/// `outcome.result` words.
pub const RESULT_SUCCEEDED: &str = "succeeded";
/// `outcome.result`: denied.
pub const RESULT_DENIED: &str = "denied";
/// `outcome.result`: failed.
pub const RESULT_FAILED: &str = "failed";
/// `outcome.result`: ambiguous.
pub const RESULT_AMBIGUOUS: &str = "ambiguous";
/// `outcome.result`: interrupted.
pub const RESULT_INTERRUPTED: &str = "interrupted";
/// `outcome.result`, `actor.form`, `mode.mode` and `claim_class` when the event leaves it unset.
pub const UNSPECIFIED: &str = "unspecified";

/// `actor.form`: a verified principal.
pub const ACTOR_PRINCIPAL: &str = "principal";
/// `actor.form`: uid 0 on a local socket.
pub const ACTOR_NODE_ROOT: &str = "node_root";
/// `actor.form`: another local peer.
pub const ACTOR_LOCAL_PEER: &str = "local_peer";
/// `actor.form`: an nv-stx service.
pub const ACTOR_SYSTEM: &str = "system";
/// `actor.form`: nothing was verified.
pub const ACTOR_ANONYMOUS: &str = "anonymous";

/// `mode.mode`: production.
pub const MODE_PRODUCTION: &str = "production";
/// `mode.mode`: development.
pub const MODE_DEVELOPMENT: &str = "development";

/// `claim_class`: hardware measured.
pub const CLAIM_HARDWARE_MEASURED: &str = "hardware_measured";
/// `claim_class`: administrator authorized.
pub const CLAIM_ADMINISTRATOR_AUTHORIZED: &str = "administrator_authorized";
/// `claim_class`: runtime observed.
pub const CLAIM_RUNTIME_OBSERVED: &str = "runtime_observed";

/// The response's members, in wire order.
pub const LIST_MEMBERS: [&str; 6] = [
    "node_id",
    "authority_scope",
    "items",
    "next_cursor",
    "truncated_before",
    "independent_copy",
];
/// An event item's members, in wire order.
pub const EVENT_MEMBERS: [&str; 18] = [
    "position",
    "event_id",
    "kind",
    "kind_code",
    "occurred_at",
    "action",
    "outcome",
    "actor",
    "target",
    "source",
    "request_id",
    "operation_id",
    "reason",
    "mode",
    "claim_class",
    "sealed",
    "verified",
    "details_omitted",
];
/// An unreadable item's members (S6m-R5).
pub const UNREADABLE_MEMBERS: [&str; 2] = ["position", "unreadable"];
/// `outcome`'s members.
pub const OUTCOME_MEMBERS: [&str; 2] = ["result", "code"];
/// `actor`'s members; `principal_id` and `session_id` only when the event carries them.
pub const ACTOR_MEMBERS: [&str; 3] = ["form", "principal_id", "session_id"];
/// `target`'s members.
pub const TARGET_MEMBERS: [&str; 2] = ["kind", "id"];
/// `source`'s members.
pub const SOURCE_MEMBERS: [&str; 2] = ["service", "node_id"];
/// `mode`'s members.
pub const MODE_MEMBERS: [&str; 2] = ["mode", "development_epoch"];

/// `GET /v1/system/audit`: one page of this node's audit events, oldest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditListView {
    /// This node's ID text.
    pub node_id: String,
    /// Always `node`.
    pub authority_scope: AuthorityScopeWire,
    /// The page, in ascending journal position.
    pub items: Vec<AuditItemView>,
    /// The cursor of the next page; null when nothing followed at the time of reading.
    pub next_cursor: Option<String>,
    /// The first retained position, when records before it were removed and the page starts after that gap.
    pub truncated_before: Option<String>,
    /// [`INDEPENDENT_COPY_NONE`] in v1.
    pub independent_copy: String,
}

/// One item: a decoded event, or a record that does not decode (never skipped, S6m-R5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuditItemView {
    /// A decoded event.
    Event(Box<AuditEventView>),
    /// A record at `position` that does not decode.
    Unreadable(UnreadableItemView),
}

/// An audit record that does not decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableItemView {
    /// The record's journal position, a decimal string.
    pub position: String,
    /// Always `true`.
    pub unreadable: bool,
}

impl UnreadableItemView {
    /// The unreadable record at `position`.
    #[must_use]
    pub fn at(position: u64) -> Self {
        Self {
            position: position.to_string(),
            unreadable: true,
        }
    }
}

/// `AuditEventView` v1 (S6m-R6). Every u64 is a decimal string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventView {
    /// The record's journal sequence number.
    pub position: String,
    /// SEAM-02 text form of the AuditEventId (0x00A3), else lowercase hex.
    pub event_id: String,
    /// The audit-kinds registry name; null when the code is not registered.
    pub kind: Option<String>,
    /// The kind code.
    pub kind_code: u32,
    /// RFC 3339 UTC with milliseconds; null when the event's time is not representable.
    pub occurred_at: Option<String>,
    /// The emitting registry's action code.
    pub action: u32,
    /// The outcome.
    pub outcome: AuditOutcomeView,
    /// Who acted; never a secret, a login name or a source key.
    pub actor: AuditActorView,
    /// What was acted on.
    pub target: AuditTargetView,
    /// Where the event was recorded.
    pub source: AuditSourceView,
    /// The request ID text, or null.
    pub request_id: Option<String>,
    /// The operation ID text, or null.
    pub operation_id: Option<String>,
    /// The reason, or null.
    pub reason: Option<String>,
    /// The mode stamp.
    pub mode: AuditModeView,
    /// The claim class word.
    pub claim_class: String,
    /// Always `false` in v1: the host journal has no sealed batches yet.
    pub sealed: bool,
    /// Always `false` in v1.
    pub verified: bool,
    /// Whether the event carries `details`, which v1 does not render.
    pub details_omitted: bool,
}

/// `outcome`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOutcomeView {
    /// The result word ([`RESULT_SUCCEEDED`] ...).
    pub result: String,
    /// The denial reason or failure code, or null.
    pub code: Option<String>,
}

/// `actor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActorView {
    /// The actor form word ([`ACTOR_PRINCIPAL`] ...).
    pub form: String,
    /// The principal's ID text, when the event carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    /// The session's ID text, when the event carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

/// `target`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTargetView {
    /// The resource kind word, as the emitter wrote it.
    pub kind: String,
    /// The resource ID text, lowercase hex when the kind has no TypedId; null when the event names none.
    pub id: Option<String>,
}

/// `source`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSourceView {
    /// The recording service, or null.
    pub service: Option<String>,
    /// The recording node's ID text, or null.
    pub node_id: Option<String>,
}

/// `mode`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditModeView {
    /// [`MODE_PRODUCTION`], [`MODE_DEVELOPMENT`] or [`UNSPECIFIED`].
    pub mode: String,
    /// The development epoch, a decimal string; null outside development.
    pub development_epoch: Option<String>,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// #1310 MED-2: the registry row of `GET /v1/system/audit` bounds `page_size` exactly as this module does, and the
    /// generated OpenAPI document declares both query words with those bounds and the default.
    #[test]
    fn the_audit_route_declares_this_modules_page_bounds_and_query_words() {
        let rows: Vec<_> = crate::route::ROUTES
            .iter()
            .filter(|r| r.path_template == AUDIT_PATH)
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].method, crate::route::Method::Get);
        assert_eq!(
            rows[0].page_bounds,
            Some(crate::route::PageBounds {
                min: PAGE_SIZE_MIN,
                max: PAGE_SIZE_MAX
            })
        );
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/openapi/nv-stx-management.v1.openapi.json"
        ))
        .unwrap();
        let op = &doc["paths"][AUDIT_PATH]["get"];
        assert_eq!(op["operationId"], OPERATION);
        let query: Vec<&serde_json::Value> = op["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["in"] == "query")
            .collect();
        let names: Vec<&str> = query.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, PARAMS);
        let size = &query[0]["schema"];
        assert_eq!(size["type"], "integer");
        assert_eq!(
            (&size["minimum"], &size["maximum"], &size["default"]),
            (
                &serde_json::json!(PAGE_SIZE_MIN),
                &serde_json::json!(PAGE_SIZE_MAX),
                &serde_json::json!(PAGE_SIZE_DEFAULT)
            )
        );
        assert_eq!(query[1]["schema"], serde_json::json!({"type": "string"}));
        assert!(query.iter().all(|p| p["required"] == false));
    }

    const EVENT: &str = r#"{"position":"7","event_id":"au_x","kind":"mgt.session.created","kind_code":458756,"occurred_at":"2025-11-06T03:33:20.000Z","action":8,"outcome":{"result":"succeeded","code":null},"actor":{"form":"principal","principal_id":"pr_x","session_id":"cr_x"},"target":{"kind":"node_session","id":"cr_x"},"source":{"service":"agent","node_id":"nd_x"},"request_id":null,"operation_id":null,"reason":null,"mode":{"mode":"production","development_epoch":null},"claim_class":"runtime_observed","sealed":false,"verified":false,"details_omitted":false}"#;

    fn event() -> AuditEventView {
        AuditEventView {
            position: "7".into(),
            event_id: "au_x".into(),
            kind: Some("mgt.session.created".into()),
            kind_code: 0x0007_0004,
            occurred_at: Some("2025-11-06T03:33:20.000Z".into()),
            action: 8,
            outcome: AuditOutcomeView {
                result: RESULT_SUCCEEDED.into(),
                code: None,
            },
            actor: AuditActorView {
                form: ACTOR_PRINCIPAL.into(),
                principal_id: Some("pr_x".into()),
                session_id: Some("cr_x".into()),
            },
            target: AuditTargetView {
                kind: "node_session".into(),
                id: Some("cr_x".into()),
            },
            source: AuditSourceView {
                service: Some("agent".into()),
                node_id: Some("nd_x".into()),
            },
            request_id: None,
            operation_id: None,
            reason: None,
            mode: AuditModeView {
                mode: MODE_PRODUCTION.into(),
                development_epoch: None,
            },
            claim_class: CLAIM_RUNTIME_OBSERVED.into(),
            sealed: false,
            verified: false,
            details_omitted: false,
        }
    }

    fn list() -> AuditListView {
        AuditListView {
            node_id: "nd_x".into(),
            authority_scope: AuthorityScopeWire::Node,
            items: vec![
                AuditItemView::Event(Box::new(event())),
                AuditItemView::Unreadable(UnreadableItemView::at(9)),
            ],
            next_cursor: Some("01ab".into()),
            truncated_before: None,
            independent_copy: INDEPENDENT_COPY_NONE.into(),
        }
    }

    fn keys(v: &serde_json::Value) -> Vec<String> {
        v.as_object().unwrap().keys().cloned().collect()
    }

    fn sorted(m: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = m.iter().map(|s| (*s).to_owned()).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn the_audit_view_round_trips_in_its_wire_form() {
        assert_eq!(serde_json::to_string(&event()).unwrap(), EVENT);
        let full = format!(
            r#"{{"node_id":"nd_x","authority_scope":"node","items":[{EVENT},{{"position":"9","unreadable":true}}],"next_cursor":"01ab","truncated_before":null,"independent_copy":"none"}}"#
        );
        assert_eq!(serde_json::to_string(&list()).unwrap(), full);
        assert_eq!(
            serde_json::from_str::<AuditListView>(&full).unwrap(),
            list()
        );
        // a response view tolerates unknown members, at every level
        let extra = full
            .replacen(r#""node_id":"nd_x","a"#, r#""x":1,"node_id":"nd_x","a"#, 1)
            .replacen(r#""position":"7""#, r#""y":[1],"position":"7""#, 1)
            .replacen(r#""form":"principal""#, r#""z":null,"form":"principal""#, 1);
        assert_ne!(extra, full);
        assert_eq!(
            serde_json::from_str::<AuditListView>(&extra).unwrap(),
            list()
        );
        // an actor without a principal omits the member rather than writing null
        let anon = AuditActorView {
            form: ACTOR_ANONYMOUS.into(),
            principal_id: None,
            session_id: None,
        };
        assert_eq!(
            serde_json::to_string(&anon).unwrap(),
            r#"{"form":"anonymous"}"#
        );
    }

    #[test]
    fn the_audit_words_and_members_are_pinned() {
        assert_eq!(AUDIT_PATH, "/v1/system/audit");
        assert_eq!(OPERATION, "system.audit.list");
        assert_eq!(PARAMS, ["page_size", "cursor"]);
        assert_eq!(FIELD_QUERY, "query");
        assert_eq!(
            (PAGE_SIZE_MIN, PAGE_SIZE_DEFAULT, PAGE_SIZE_MAX),
            (1, 100, 500)
        );
        assert_eq!(
            (CURSOR_VERSION, CURSOR_DOMAIN),
            (1, &b"nv-stx.audit-cursor.v1"[..])
        );
        assert_eq!(INDEPENDENT_COPY_NONE, "none");
        assert_eq!(
            [
                RESULT_SUCCEEDED,
                RESULT_DENIED,
                RESULT_FAILED,
                RESULT_AMBIGUOUS,
                RESULT_INTERRUPTED,
                UNSPECIFIED
            ],
            [
                "succeeded",
                "denied",
                "failed",
                "ambiguous",
                "interrupted",
                "unspecified"
            ]
        );
        assert_eq!(
            [
                ACTOR_PRINCIPAL,
                ACTOR_NODE_ROOT,
                ACTOR_LOCAL_PEER,
                ACTOR_SYSTEM,
                ACTOR_ANONYMOUS
            ],
            [
                "principal",
                "node_root",
                "local_peer",
                "system",
                "anonymous"
            ]
        );
        assert_eq!(
            [MODE_PRODUCTION, MODE_DEVELOPMENT],
            ["production", "development"]
        );
        assert_eq!(
            [
                CLAIM_HARDWARE_MEASURED,
                CLAIM_ADMINISTRATOR_AUTHORIZED,
                CLAIM_RUNTIME_OBSERVED
            ],
            [
                "hardware_measured",
                "administrator_authorized",
                "runtime_observed"
            ]
        );
        // the exact member sets, in wire order
        let l = serde_json::to_value(list()).unwrap();
        assert_eq!(keys(&l), sorted(&LIST_MEMBERS));
        let e = &l["items"][0];
        assert_eq!(keys(e), sorted(&EVENT_MEMBERS));
        assert_eq!(keys(&l["items"][1]), sorted(&UNREADABLE_MEMBERS));
        assert_eq!(keys(&e["outcome"]), sorted(&OUTCOME_MEMBERS));
        assert_eq!(keys(&e["actor"]), sorted(&ACTOR_MEMBERS));
        assert_eq!(keys(&e["target"]), sorted(&TARGET_MEMBERS));
        assert_eq!(keys(&e["source"]), sorted(&SOURCE_MEMBERS));
        assert_eq!(keys(&e["mode"]), sorted(&MODE_MEMBERS));
        // the wire order of the struct is the MEMBERS order
        let pos = |m: &str| EVENT.find(&format!("\"{m}\":")).unwrap();
        assert!(EVENT_MEMBERS.windows(2).all(|w| pos(w[0]) < pos(w[1])));
        // sealed and verified never claim more than the journal has
        assert_eq!(
            (e["sealed"].clone(), e["verified"].clone()),
            (false.into(), false.into())
        );
    }
}
