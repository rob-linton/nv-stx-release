//! `POST /local/v1/audit/external-evidence` on `agent.admin.local` (S2.12, WP-D1-12 task 5): node-root imports the
//! SSH/OS evidence of actions taken while the core was unavailable into host audit (S2.12, per SEAM-17 §3.18.7 at
//! PLANS/architecture/seams/SEAM-17-management-api.md:3093-3099 and its record row at :1720; per SEAM-19 §3.22 at
//! PLANS/architecture/seams/SEAM-19-deployment-runtime.md:3229-3235; per the sequencing rule of SEAM-18 §3.7 at
//! PLANS/architecture/seams/SEAM-18-telemetry-audit.md:695, the 0x000Axxxx block at :528 and OD-TEL-18 at :2583).
//!
//! - **Request.** One JSON object `{"items": [...]}` (no unknown member at any level), 1..=[`MAX_ITEMS`] items, each
//!   `{original_source: "os"|"ssh", original_time: RFC 3339 UTC millis, dev_session: "ds_…", card: "nd_…", action:
//!   "inspect"|"restart", command: 1-256 printable ASCII, exit: i32 or null, body: 1-16,384 bytes of text}`. The whole
//!   body is at most [`MAX_REQUEST_BYTES`]. Every item is checked before anything is written, so a malformed item, a
//!   `card` that is not this node or an `original_time` ahead of the agent's clock by more than
//!   [`MAX_FUTURE_SKEW_MS`] writes nothing (`MGT_FIELD_INVALID`, the field, `params.item` its index).
//! - **Admission.** Each item, in request order, is one `LocalOnly` batch: the `0x0043` `ExternalEvidence` record (its
//!   body, [`nv_stx_mgmt_api::external_evidence`]) and then the `dev.os_action.reconciled` event (record `0x0100`, path
//!   J1) naming the body by SHA-256 and length, one `fdatasync`. The journal seq is the import order and the event is
//!   never backdated: `occurred_unix_ns` is the import time, the action's own time is the source's
//!   `Reconciled.original_unix_ns` (SEAM-18 §3.5 field 7) with the agent as the importer. `origin_flags` stays 0: none
//!   of SEAM-18 §3.5 field 24's bits (break-glass, recovery-role, bypass-used, log-export-origin) applies to node-root
//!   importing evidence. The development session is the target and is in the details.
//! - **Answer.** 201 with `{"items": [{"audit_seq", "evidence_seq", "audit_event_id", "sha256"}]}` in request order. A
//!   failed batch answers its persistence code; items before it stay durable and `params.imported` counts them, so a
//!   caller resends only the rest (the `Idempotency-Key` is required but not replayed, as on the other routes of this
//!   socket: no `0x0042` record yet).
//! - **Never** a change of installation state and never a read or write outside the host journal.

use std::collections::BTreeMap;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::devmode::NodeMode;
use nv_stx_errors::map::problem::ParamValue;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_mgmt_api::external_evidence::{self, ExternalEvidenceRecord};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_telemetry::audit::kinds::DEV_OS_ACTION_RECONCILED;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{
    MAX_EVIDENCE_BYTES, MAX_EVIDENCE_COMMAND_BYTES, SCHEMA_VERSION, encode,
};
use nv_stx_types::id::{AuditEventId, DevSessionId, NodeId};
use serde::Deserialize;

use crate::devmode::{DevMode, ModeState, Peer};
use crate::journal::store::{AUDIT_RECORD, PersistPhase};
use crate::mgmt::listener::OsEntropy;

/// The route.
pub(crate) const EVIDENCE_PATH: &str = "/local/v1/audit/external-evidence";
/// The route's SEAM-17 MGT audit_code, 110 `local.audit.external_evidence.create` (XO 15 Nov 22:1x; not a route-registry
/// row, as `local.core.update`).
pub(crate) const ACTION_EXTERNAL_EVIDENCE: u32 = 110;
/// The operation name in the details' common block.
pub(crate) const OPERATION: &str = "local.audit.external_evidence.create";
/// The most items in one request: an outage's handful of inspect and restart actions, and at most 16 batches (16
/// `fdatasync`s) inside the socket's 10 s request deadline.
pub(crate) const MAX_ITEMS: usize = 16;
/// The request-body cap: [`MAX_ITEMS`] bodies at [`MAX_EVIDENCE_BYTES`] with room for JSON escapes (a newline is two
/// bytes) and the other members.
pub(crate) const MAX_REQUEST_BYTES: usize = 512 * 1024;
/// How far ahead of the agent's clock an `original_time` may be: evidence can only describe the past, and a later time
/// would put the action after its own import. A card whose clock is behind (fsp01 after a reboot) refuses current
/// evidence until its clock is set.
pub(crate) const MAX_FUTURE_SKEW_MS: u64 = 5_000;
/// The target's `resource_kind`, as the console's development-session events name it.
const RESOURCE_KIND: &str = "development_session";
/// The importer's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";
/// `MgtOrigin::LocalSocket`.
const ORIGIN_LOCAL_SOCKET: i32 = proto::MgtOrigin::LocalSocket as i32;

/// The request body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestBody {
    items: Vec<ItemBody>,
}

/// One item as sent.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemBody {
    original_source: String,
    original_time: String,
    dev_session: String,
    card: String,
    action: String,
    command: String,
    #[serde(default)]
    exit: Option<i32>,
    body: String,
}

/// One checked item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// `OriginalSource::Os` or `::Ssh`.
    pub(crate) original_source: proto::OriginalSource,
    /// The action's own time, Unix nanoseconds, > 0.
    pub(crate) original_unix_ns: i64,
    /// The development session the action was taken in.
    pub(crate) dev_session: [u8; 16],
    /// 1 inspect, 2 restart.
    pub(crate) action: u32,
    /// The command as reported.
    pub(crate) command: String,
    /// Its exit status.
    pub(crate) exit: Option<i32>,
    /// The evidence text.
    pub(crate) body: String,
}

/// One admitted item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Imported {
    /// The `0x0100` frame's seq.
    pub(crate) audit_seq: u64,
    /// The `0x0043` frame's seq (`audit_seq` - 1: the batch's first record).
    pub(crate) evidence_seq: u64,
    /// The event's ID.
    pub(crate) audit_event: AuditEventId,
    /// SHA-256 of the body.
    pub(crate) sha256: [u8; 32],
}

/// A refused request: the code, the field and `params`; nothing written unless `params.imported` says so.
pub(crate) type Refusal = (
    ErrorCode,
    Option<&'static str>,
    Option<BTreeMap<String, ParamValue>>,
);

fn at(item: usize, field: &'static str) -> Refusal {
    let mut p = BTreeMap::new();
    p.insert(
        "item".to_owned(),
        ParamValue::Unsigned(u64::try_from(item).unwrap_or(u64::MAX)),
    );
    (mgt::MGT_FIELD_INVALID, Some(field), Some(p))
}

/// Text an evidence body may hold: UTF-8 (the JSON string already is) without C0 controls other than tab, line feed
/// and carriage return, and without DEL.
fn evidence_text(s: &str) -> bool {
    (1..=MAX_EVIDENCE_BYTES).contains(&s.len())
        && s.chars()
            .all(|c| matches!(c, '\t' | '\n' | '\r') || !c.is_ascii_control())
}

fn command_text(s: &str) -> bool {
    (1..=MAX_EVIDENCE_COMMAND_BYTES).contains(&s.len())
        && s.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Checks every item of `body` for `node` at the agent's `now_ms`, in order; the first failure refuses the request.
///
/// # Errors
/// `MGT_FIELD_INVALID` with the field and `params.item`; `items` itself for an empty or oversized list.
pub(crate) fn check(body: RequestBody, node: [u8; 16], now_ms: u64) -> Result<Vec<Item>, Refusal> {
    if !(1..=MAX_ITEMS).contains(&body.items.len()) {
        return Err((mgt::MGT_FIELD_INVALID, Some("items"), None));
    }
    let latest = now_ms.saturating_add(MAX_FUTURE_SKEW_MS);
    let mut out = Vec::with_capacity(body.items.len());
    for (i, it) in body.items.into_iter().enumerate() {
        let original_source = match it.original_source.as_str() {
            "os" => proto::OriginalSource::Os,
            "ssh" => proto::OriginalSource::Ssh,
            _ => return Err(at(i, "items.original_source")),
        };
        // S2.12, per SEAM-18 §3.7 (SEAM-18-telemetry-audit.md:695): the original time is the action's, in the past
        let original_unix_ns = Rfc3339Millis::parse(it.original_time)
            .ok()
            .and_then(|t| t.to_unix_millis())
            .filter(|ms| (1..=latest).contains(ms))
            .and_then(crate::mgmt::claim_audit::unix_ns)
            .ok_or_else(|| at(i, "items.original_time"))?;
        let dev_session =
            DevSessionId::parse_text(&it.dev_session).map_err(|_| at(i, "items.dev_session"))?;
        // the evidence is this card's: an item naming another node is refused, never filed under this one
        let card = NodeId::parse_text(&it.card).map_err(|_| at(i, "items.card"))?;
        if *card.as_bytes() != node {
            return Err(at(i, "items.card"));
        }
        let action = match it.action.as_str() {
            "inspect" => 1,
            "restart" => 2,
            _ => return Err(at(i, "items.action")),
        };
        if !command_text(&it.command) {
            return Err(at(i, "items.command"));
        }
        if !evidence_text(&it.body) {
            return Err(at(i, "items.body"));
        }
        out.push(Item {
            original_source,
            original_unix_ns,
            dev_session: *dev_session.as_bytes(),
            action,
            command: it.command,
            exit: it.exit,
            body: it.body,
        });
    }
    Ok(out)
}

/// The `dev.os_action.reconciled` event of `item` imported by `peer` (uid 0) on `node` at `occurred_unix_ns`, with the
/// mode in force and the body's `sha256`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    peer: Peer,
    state: ModeState,
    item: &Item,
    sha256: [u8; 32],
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let mode = if state.mode == NodeMode::Development {
        Mode::Development(proto::Development {
            epoch: state.epoch.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })
    } else {
        Mode::Production(proto::Production {})
    };
    let details = proto::DevOsActionReconciled {
        common: Some(proto::MgtCommon {
            origin: ORIGIN_LOCAL_SOCKET,
            operation_name: OPERATION.into(),
            route_registry_version: 1,
            accepted_async: false,
        }),
        dev_session: item.dev_session.to_vec(),
        action: item.action,
        command: item.command.clone(),
        exit_code: item.exit.map(i64::from),
        evidence_sha256: sha256.to_vec(),
        // the body was bounded by `check` (at most 16,384 bytes)
        evidence_len: u32::try_from(item.body.len()).unwrap_or(u32::MAX),
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: DEV_OS_ACTION_RECONCILED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        // S2.12, per SEAM-17 §3.18.7: source = Reconciled{original_source, original_time, importer}
        source: Some(proto::AuditSource {
            source: Some(Source::Reconciled(proto::ReconciledSource {
                original_source: item.original_source as i32,
                original_unix_ns: item.original_unix_ns,
                importer: Some(proto::LiveSource {
                    node_id: node.to_vec(),
                    service: SOURCE_SERVICE.into(),
                    boot_epoch: 0,
                    console_id: Vec::new(),
                }),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::NodeRoot(proto::NodeRootActor {
                uid: 0,
                gid: peer.gid,
                pid: peer.pid,
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: item.dev_session.to_vec(),
        }),
        action: ACTION_EXTERNAL_EVIDENCE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp { mode: Some(mode) }),
        details: Some(proto::AuditDetails {
            details: Some(Details::DevOsActionReconciled(details)),
        }),
        // S2.12, per SEAM-18 §3.5 field 24: no defined flag applies
        origin_flags: 0,
        ..Default::default()
    }
}

/// Admits `items` for `peer` (uid 0), one `LocalOnly` batch each, in order (module doc, "Admission").
///
/// # Errors
/// The first failed item's code (`MGT_LOCAL_PERSIST_FAILED`, `TEL_AUDIT_RESERVE_FULL`, `ERR_OUTCOME_UNKNOWN`, or
/// `ERR_INTERNAL` for an event the codec refuses), with `params.imported` = the items before it, which are durable.
pub(crate) fn import(dev: &DevMode, peer: Peer, items: &[Item]) -> Result<Vec<Imported>, Refusal> {
    // the mode stamp holds for the whole import: a transition waits for this read lock (state, then journal)
    let state = dev.read();
    let node = dev.node();
    let version = u16::try_from(SCHEMA_VERSION).unwrap_or(1);
    let mut done = Vec::with_capacity(items.len());
    let partial = |code: ErrorCode, done: &[Imported]| -> Refusal {
        let mut p = BTreeMap::new();
        p.insert(
            "imported".to_owned(),
            ParamValue::Unsigned(u64::try_from(done.len()).unwrap_or(u64::MAX)),
        );
        (code, None, Some(p))
    };
    for item in items {
        let sha256: [u8; 32] = digest::digest(&digest::SHA256, item.body.as_bytes())
            .as_ref()
            .try_into()
            .map_err(|_| partial(err::ERR_INTERNAL, &done))?;
        let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
            .map_err(|_| partial(err::ERR_INTERNAL, &done))?;
        let ev = event(
            *id.as_bytes(),
            node,
            dev.now_ns(),
            peer,
            *state,
            item,
            sha256,
        );
        let ev_bytes = encode(&ev).map_err(|e| {
            tracing::warn!(error = %e, "agent.admin.local: evidence event refused by the codec; nothing written");
            partial(err::ERR_INTERNAL, &done)
        })?;
        let rec = external_evidence::encode_external_evidence(&ExternalEvidenceRecord {
            body: item.body.clone(),
            audit_event: id,
        })
        .map_err(|_| partial(err::ERR_INTERNAL, &done))?;
        let batch = [
            (
                external_evidence::RECORD_TYPE,
                external_evidence::PAYLOAD_VERSION,
                rec,
            ),
            (AUDIT_RECORD, version, ev_bytes),
        ];
        // S2.12, per SEAM-17 §3.18.7: the body and its event are one batch, one fdatasync; seq = import order
        let appended = match dev.journal().lock() {
            Ok(mut j) => j.append_local_only(&batch),
            Err(_) => Err(crate::journal::store::PersistError::Locked),
        };
        match appended {
            Ok(seq) => done.push(Imported {
                audit_seq: seq,
                evidence_seq: seq.saturating_sub(1),
                audit_event: id,
                sha256,
            }),
            Err(e) => {
                tracing::warn!(
                    f.imported = done.len(),
                    error = %e,
                    "agent.admin.local: an evidence batch was not persisted; the items before it are durable"
                );
                return Err(partial(e.code(PersistPhase::Append), &done));
            }
        }
    }
    tracing::info!(
        f.imported = done.len(),
        f.uid = peer.uid,
        "agent.admin.local: SSH/OS evidence imported into host audit"
    );
    Ok(done)
}

/// The 201 body.
pub(crate) fn answer(done: &[Imported]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = done
        .iter()
        .map(|d| {
            serde_json::json!({
                "audit_seq": d.audit_seq,
                "evidence_seq": d.evidence_seq,
                "audit_event_id": d.audit_event.to_text(),
                "sha256": d.sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            })
        })
        .collect();
    serde_json::json!({ "items": items })
}

#[cfg(test)]
mod tests;
