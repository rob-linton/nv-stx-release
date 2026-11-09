//! The J1 records of the local claim route, `POST /local/v1/node/claim` (WP-D0-11 (S1.11), the claim and management
//! audit of the routes on main; SEAM-18 OD-TEL-23, the agent's interim J1 admission):
//!
//! - **`mgt.session.bootstrap_consumed`** (0x00070001): the claim was consumed and the first node administrator
//!   created. Written by [`crate::bootstrap_store::JournalBootstrapStore`] in the consume batch, beside the consumed
//!   `0x8023` claim and the `0x8060` account, so the activation of the first administrator and its audit record are
//!   committed together, by one `fdatasync`, or not at all. Actor node-root (only the uid-0 path of the route reaches
//!   the consume, SEAM-17 OD-MGT-13); target the claim; no details (SEAM-14's `MgtBootstrapConsumed` is owed).
//! - **`mgt.local_only.refused`** (0x00070003): a non-root peer refused with `MGT_LOCAL_ONLY_OPERATION`, folded per
//!   uid (SEAM-18 §3.7 "Refusal folding", [`RefusalFold`]): at most one record per uid per 60 s window, written at the
//!   window's first refusal after the answer, carrying in `suppressed` the earlier window's folded count. Actor the
//!   refused `local_peer`.
//!
//! - **`mgt.claim.renewed`** (0x00070002): `POST /local/v1/node/claim-info` replaced the claim secret. Written by
//!   [`crate::bootstrap_store::JournalBootstrapStore`] in the renewal's batch, beside the renewed `0x8023` claim. Actor
//!   node-root; target the claim; details `MgtClaimRenewed` `{claim_id, secret_generation}`, never the secret.
//!
//! All: stream and target scope `Node(<this node>)`, J1; source the agent; claim class RuntimeObserved; `action` the
//! route's SEAM-17 MGT code (2 `local.node.claim`, 3 `local.node.claim_info`); route registry version 1. The event ID
//! is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_mgmt_api::auth::{LOCAL_CLAIM_INFO_PATH, LOCAL_CLAIM_PATH};
use nv_stx_telemetry::audit::kinds::{
    MGT_CLAIM_RENEWED, MGT_LOCAL_ONLY_REFUSED, MGT_SESSION_BOOTSTRAP_CONSUMED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action`: the SEAM-17 MGT operation code of `local.node.claim` (§3.2 "MGT operation codes").
pub(crate) const ACTION_LOCAL_NODE_CLAIM: u32 = 2;
/// `action`: the SEAM-17 MGT operation code of `local.node.claim_info`.
pub(crate) const ACTION_LOCAL_NODE_CLAIM_INFO: u32 = 3;
/// `action`: the SEAM-17 MGT operation code of `local.recovery.policy.update` (WP-D1-18 slice 1a: the register's next
/// free code above main's 29 and the 34 and 37 of nv-stx3's open slice 3a).
pub(crate) const ACTION_LOCAL_RECOVERY_POLICY_UPDATE: u32 = 38;

/// A route of `agent.mgmt.local`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalRoute {
    /// `POST /local/v1/node/claim`.
    Claim,
    /// `POST /local/v1/node/claim-info`.
    ClaimInfo,
    /// `POST /local/v1/recovery/policy` (any method but the unaudited `GET`).
    RecoveryPolicy,
}

impl LocalRoute {
    /// Its SEAM-17 MGT operation code.
    pub(crate) const fn action(self) -> u32 {
        match self {
            Self::Claim => ACTION_LOCAL_NODE_CLAIM,
            Self::ClaimInfo => ACTION_LOCAL_NODE_CLAIM_INFO,
            Self::RecoveryPolicy => ACTION_LOCAL_RECOVERY_POLICY_UPDATE,
        }
    }
    /// Its SEAM-17 MGT operation name.
    pub(crate) const fn operation(self) -> &'static str {
        match self {
            Self::Claim => "local.node.claim",
            Self::ClaimInfo => "local.node.claim_info",
            Self::RecoveryPolicy => "local.recovery.policy.update",
        }
    }
    /// Its route template.
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Claim => LOCAL_CLAIM_PATH,
            Self::ClaimInfo => LOCAL_CLAIM_INFO_PATH,
            Self::RecoveryPolicy => nv_stx_mgmt_api::recovery::LOCAL_RECOVERY_POLICY_PATH,
        }
    }
}
/// The route registry's version.
const ROUTE_REGISTRY_VERSION: u32 = 1;
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";
/// A fold window (SEAM-18 §3.7).
pub(crate) const FOLD_WINDOW_MS: u64 = 60_000;
/// Keys the fold table holds; a refusal from any other uid folds into the one overflow key.
pub(crate) const FOLD_KEYS: usize = 1024;

/// What an event records.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ClaimEvent {
    /// Claim `claim_id` consumed (the first administrator created).
    Consumed {
        /// The claim's 16 ID bytes.
        claim_id: [u8; 16],
    },
    /// A peer of `uid` (never 0) refused on `route`, with `suppressed` refusals folded into this record.
    Refused {
        /// The peer's uid.
        uid: u32,
        /// The earlier window's folded count.
        suppressed: u32,
        /// The route refused (each route has its own fold).
        route: LocalRoute,
    },
    /// Claim `claim_id`'s secret replaced; the new one is generation `secret_generation`.
    Renewed {
        /// The claim's 16 ID bytes.
        claim_id: [u8; 16],
        /// The new secret's generation (at least 2).
        secret_generation: u64,
    },
}

/// The event `e` on `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    e: ClaimEvent,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let common = |route: LocalRoute| proto::MgtCommon {
        origin: proto::MgtOrigin::LocalSocket as i32,
        operation_name: route.operation().into(),
        route_registry_version: ROUTE_REGISTRY_VERSION,
        accepted_async: false,
    };
    let action = match e {
        ClaimEvent::Consumed { .. } => LocalRoute::Claim.action(),
        ClaimEvent::Refused { route, .. } => route.action(),
        ClaimEvent::Renewed { .. } => LocalRoute::ClaimInfo.action(),
    };
    let (kind_code, actor, target, outcome, details) = match e {
        ClaimEvent::Consumed { claim_id } => (
            MGT_SESSION_BOOTSTRAP_CONSUMED,
            ActorForm::NodeRoot(proto::NodeRootActor::default()),
            proto::AuditTarget {
                scope: Some(scope.clone()),
                resource_kind: "node_claim".into(),
                resource_id: claim_id.to_vec(),
            },
            Outcome::Succeeded(proto::Succeeded {}),
            None,
        ),
        ClaimEvent::Renewed {
            claim_id,
            secret_generation,
        } => (
            MGT_CLAIM_RENEWED,
            ActorForm::NodeRoot(proto::NodeRootActor::default()),
            proto::AuditTarget {
                scope: Some(scope.clone()),
                resource_kind: "node_claim".into(),
                resource_id: claim_id.to_vec(),
            },
            Outcome::Succeeded(proto::Succeeded {}),
            Some(proto::AuditDetails {
                details: Some(Details::MgtClaimRenewed(proto::MgtClaimRenewed {
                    common: Some(common(LocalRoute::ClaimInfo)),
                    claim_id: claim_id.to_vec(),
                    secret_generation,
                })),
            }),
        ),
        ClaimEvent::Refused {
            uid,
            suppressed,
            route,
        } => (
            MGT_LOCAL_ONLY_REFUSED,
            ActorForm::LocalPeer(proto::LocalPeerActor {
                uid,
                ..Default::default()
            }),
            proto::AuditTarget {
                scope: Some(scope.clone()),
                resource_kind: "route".into(),
                resource_id: vec![],
            },
            Outcome::Denied(proto::Denied {
                reason: "MGT_LOCAL_ONLY_OPERATION".into(),
            }),
            Some(proto::AuditDetails {
                details: Some(Details::MgtLocalOnlyRefused(proto::MgtLocalOnlyRefused {
                    common: Some(common(route)),
                    route: route.path().into(),
                    transport: proto::LocalOnlyTransport::LocalSocket as i32,
                    suppressed,
                })),
            }),
        ),
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor { actor: Some(actor) }),
        target: Some(target),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details,
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of `e` on `node` at
/// `occurred_unix_ns`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    e: ClaimEvent,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = event(*id.as_bytes(), node, occurred_unix_ns, e);
    stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

thread_local! {
    /// The request whose handler is running on this thread inside [`in_request`].
    static REQUEST: std::cell::Cell<Option<[u8; 16]>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with `rq` as the request every [`record`] built on this thread carries (`request_id`, SEAM-18 field 12).
/// The bootstrap store builds the claim's batch records synchronously on the caller's thread, inside
/// `nv_stx_auth`'s `Bootstrap`, whose API carries no request; the scope ends with `f`, also when it unwinds.
pub(crate) fn in_request<T>(rq: &nv_stx_types::id::RequestId, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<[u8; 16]>);
    impl Drop for Restore {
        fn drop(&mut self) {
            REQUEST.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(REQUEST.with(|c| c.replace(Some(*rq.as_bytes()))));
    f()
}

/// Sets `ev.request_id` (field 12) to the request of the enclosing [`in_request`] scope, if any.
pub(crate) fn stamp_request(ev: &mut AuditEvent) {
    // SEAM-20 INV-ERR-13: the request this batch answers, so an unknown outcome reconciles by request ID
    if let Some(rq) = REQUEST.with(std::cell::Cell::get) {
        ev.request_id = rq.to_vec();
    }
}

/// `unix_ms` as Unix nanoseconds, `None` past `i64`.
pub(crate) fn unix_ns(unix_ms: u64) -> Option<i64> {
    i64::try_from(unix_ms).ok()?.checked_mul(1_000_000)
}

/// One key's window: its start and the refusals after the first.
#[derive(Debug, Clone, Copy)]
struct Window {
    start_ms: u64,
    folded: u32,
}

/// A refusal fold (SEAM-18 §3.7): per key (the local socket's uid; a TCP listener's `SourceKey`, [`K`] = its bytes), at
/// most one record per [`FOLD_WINDOW_MS`]; at most [`FOLD_KEYS`] keys, then one overflow key, so one transport writes at
/// most `FOLD_KEYS + 1` records per window.
#[derive(Debug, Default)]
pub(crate) struct RefusalFold<K = u32> {
    keys: HashMap<K, Window>,
    spill: Option<Window>,
    /// The key whose refusal last opened the spill key's window: the one its records name.
    spill_uid: K,
}

impl<K: Eq + Hash + Ord + Clone> RefusalFold<K> {
    /// Notes a refusal of `uid` at `now_ms` (monotonic). `Some(suppressed)` when it opens a window, so a record is
    /// written carrying the earlier window's folded count; `None` when it folds into the open window.
    pub(crate) fn note(&mut self, uid: K, now_ms: u64) -> Option<u32> {
        if !self.keys.contains_key(&uid) && self.keys.len() >= FOLD_KEYS {
            // a window with nothing folded holds nothing to lose: its key's place is free once it has closed
            self.keys
                .retain(|_, w| w.folded > 0 || now_ms.saturating_sub(w.start_ms) < FOLD_WINDOW_MS);
        }
        let fresh = Window {
            start_ms: now_ms,
            folded: 0,
        };
        let w = if self.keys.contains_key(&uid) || self.keys.len() < FOLD_KEYS {
            match self.keys.entry(uid.clone()) {
                Entry::Occupied(o) => o.into_mut(),
                Entry::Vacant(v) => {
                    // a new key: its first window opens with this refusal
                    v.insert(fresh);
                    return Some(0);
                }
            }
        } else {
            if self.spill.is_none() {
                self.spill = Some(fresh);
                self.spill_uid = uid;
                return Some(0);
            }
            let Some(w) = self.spill.as_mut() else {
                return Some(0);
            };
            w
        };
        if now_ms.saturating_sub(w.start_ms) >= FOLD_WINDOW_MS {
            let suppressed = w.folded;
            *w = fresh;
            if !self.keys.contains_key(&uid) {
                self.spill_uid = uid;
            }
            Some(suppressed)
        } else {
            w.folded = w.folded.saturating_add(1);
            None
        }
    }

    /// Every key's outstanding count, `(uid, folded)` for each key (the spill key under the uid that opened its window)
    /// with refusals folded since its last record, each set back to 0: what a clean stop writes (SEAM-18 §3.7, "a
    /// clean stop writes the outstanding counts, which can be a key's second record in one window").
    pub(crate) fn drain(&mut self) -> Vec<(K, u32)> {
        let mut out: Vec<(K, u32)> = self
            .keys
            .iter_mut()
            .filter(|(_, w)| w.folded > 0)
            .map(|(uid, w)| (uid.clone(), std::mem::take(&mut w.folded)))
            .collect();
        if let Some(w) = self.spill.as_mut().filter(|w| w.folded > 0) {
            out.push((self.spill_uid.clone(), std::mem::take(&mut w.folded)));
        }
        out.sort_unstable();
        out
    }

    /// The record [`Self::note`] asked for was not written: this refusal and the count it carried fold back into
    /// `uid`'s open window (or the spill key's), so the key's next record carries them and none is dropped uncounted
    /// (SEAM-18 §3.7, "Visible loss").
    pub(crate) fn unwritten(&mut self, uid: &K, suppressed: u32) {
        let w = match self.keys.get_mut(uid) {
            Some(w) => Some(w),
            None => self.spill.as_mut(),
        };
        if let Some(w) = w {
            w.folded = w.folded.saturating_add(suppressed).saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests;
