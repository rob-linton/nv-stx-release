//! The recovery policy (SEAM-17 §3.19; WP-D1-18 slice 1a, rulings D118a-R1..R5): the folded `0x8012` state of this
//! node and the two `agent.mgmt.local` routes over it. `local.rs` only dispatches here.
//!
//! - **State.** Folded from every `0x8012` frame when the host opens ([`nv_stx_mgmt_api::recovery::fold`]), then kept
//!   in step with each committed batch. A damaged history (a generation gap, a carried key whose `key_generation` or
//!   `principal_id` changed, a principal on another key, an undecodable record) makes the policy unusable: both routes
//!   answer 503 `ERR_DEPENDENCY_UNAVAILABLE` and nothing is written over it; every other route keeps serving.
//! - **`POST`** (after `local.rs`'s head, peer, method, framing and Idempotency-Key refusals): If-Match (INV-MGT-11),
//!   then the body, then one `LocalOnlyMutation` batch [`0x8012`, `0x0100` `mgt.recovery.policy_set`] with one
//!   `fdatasync`, then 200 with the view and `ETag: "<generation>"`.
//! - **`GET`**: the view; `generation` `"0"` and no keys when no policy is set (no ETag then: no If-Match can name it).
//!   Reads are not audited; public keys are not secrets.
//!
//! Residuals (in the PR body): replay storage for `Idempotency-Key` (the claim route's residual, no `0x0042` yet); the
//! read row has no audit_code, so a non-root peer's refused read is not audited (as `GET /local/v1/development`).

use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::recovery::{
    self as rp, RecoveryPolicy, RecoveryPolicyRequest, RecoveryPolicyView,
};
use nv_stx_telemetry::audit::proto::{
    self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, NodeId, PrincipalId, RequestId};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::bootstrap_store::Journal;
use crate::journal::store::{AUDIT_RECORD, PersistPhase, RebuildError, RebuildPlan};
use crate::mgmt::claim_audit::ACTION_LOCAL_RECOVERY_POLICY_UPDATE;
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{
    Headers, MAX_BODY_BYTES, Refusal, request_reconcile, valid_idempotency_key,
};
use crate::recovery::journal_rebuild::JournalRebuild;

/// The update route's operation name (`details.common.operation_name`).
const OPERATION: &str = "local.recovery.policy.update";

/// What the journal says about the policy.
#[derive(Debug, Clone)]
enum State {
    /// No `0x8012` record.
    Absent,
    /// The folded current policy.
    Policy(RecoveryPolicy),
    /// The history is damaged: no policy, and nothing is written over it.
    Damaged,
}

/// A route's answer that is not a refusal.
#[derive(Debug)]
pub(crate) enum Answer {
    /// 200 with this view body; `generation` 0 means no policy (no ETag).
    View { body: Vec<u8>, generation: u64 },
    /// 428 or 412 with `params.current_generation` (node-root may read the policy, so it is no oracle).
    Precondition {
        code: ErrorCode,
        current_generation: u64,
    },
}

/// The journal's own state, read under its lock in one go ([`RecoveryHost::journal_facts`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalFacts {
    pub(crate) writable: bool,
    pub(crate) audit_tier: Option<nv_stx_telemetry::audit::proto::ReserveTier>,
    pub(crate) last_seq: u64,
    pub(crate) live_records: usize,
    pub(crate) state_share: Option<(u64, u64)>,
}

/// The recovery policy over the host journal.
pub(crate) struct RecoveryHost {
    journal: Arc<Mutex<dyn Journal>>,
    node: NodeId,
    state: Mutex<State>,
    /// The login state of `agent.recovery.local` (slice 1b): challenges, the throttle, the refusal folds.
    pub(crate) login: crate::recovery::login::LoginState,
}

impl std::fmt::Debug for RecoveryHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryHost")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    <[u8; 32]>::try_from(d.as_ref()).unwrap_or([0; 32])
}

fn fold_state(frames: &[Frame]) -> State {
    let records = frames
        .iter()
        .filter(|f| f.record_type == rp::RECORD_TYPE)
        .map(|f| (f.payload_version, f.payload.as_slice()));
    match rp::fold(records) {
        Ok(None) => State::Absent,
        Ok(Some(p)) => State::Policy(p),
        Err(e) => {
            // SEAM-19 INV-DEP-44: only the recovery policy is unusable; the rest of the agent keeps serving
            tracing::error!(
                f.record_type = rp::RECORD_TYPE,
                error = %e,
                "recovery policy: the 0x8012 history is damaged; the policy routes answer 503 and nothing is written"
            );
            State::Damaged
        }
    }
}

fn unavailable() -> Refusal {
    Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)
}

/// `"<n>"` with `n` a canonical decimal >= 1; `None` for anything else (weak, `*`, a list).
fn etag_generation(v: &str) -> Option<u64> {
    let digits = v.strip_prefix('"')?.strip_suffix('"')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

impl RecoveryHost {
    /// The host over `journal`, its state folded from the journal's `0x8012` frames. Never fails: a damaged history
    /// or an unreadable journal is the `Damaged` state, not a refused start.
    pub(crate) fn open(journal: Arc<Mutex<dyn Journal>>, node: NodeId) -> Self {
        let state = match journal.lock() {
            Ok(j) => fold_state(j.frames()),
            Err(_) => State::Damaged,
        };
        Self {
            journal,
            node,
            state: Mutex::new(state),
            login: crate::recovery::login::LoginState::new(),
        }
    }

    /// The current policy for the login and status paths: `Ok(None)` when none is set; `Err` for a damaged history (or
    /// a poisoned lock), which those paths answer 503.
    pub(crate) fn current(&self) -> Result<Option<RecoveryPolicy>, ()> {
        match &*self.state.lock().map_err(|_| ())? {
            State::Damaged => Err(()),
            State::Absent => Ok(None),
            State::Policy(p) => Ok(Some(p.clone())),
        }
    }

    /// Whether the journal takes appends, and its audit share's tier (`None` when it cannot say), for the status route.
    /// Reads only the journal's own state (SEAM-19 INV-DEP-44: no provider, broker or metadata call).
    /// The host journal (tests read the records a live host wrote; the store's file lock forbids a second open).
    #[cfg(test)]
    pub(crate) fn journal(&self) -> &Arc<Mutex<dyn Journal>> {
        &self.journal
    }

    pub(crate) fn journal_state(
        &self,
    ) -> (bool, Option<nv_stx_telemetry::audit::proto::ReserveTier>) {
        match self.journal.lock() {
            Ok(j) => (!j.read_only(), j.audit_tier()),
            Err(_) => (false, None),
        }
    }

    /// What `GET /v1/recovery/evidence` reports of the journal: [`Self::journal_state`] plus the last committed frame's
    /// seq, the live frame count and the state share, all from the journal's in-memory state (no scan, no file read).
    /// `None` when the journal's lock is poisoned.
    pub(crate) fn journal_facts(&self) -> Option<JournalFacts> {
        let j = self.journal.lock().ok()?;
        let frames = j.frames();
        Some(JournalFacts {
            writable: !j.read_only(),
            audit_tier: j.audit_tier(),
            last_seq: frames.last().map_or(0, |f| f.seq),
            live_records: frames.len(),
            state_share: j.state_share(),
        })
    }

    /// `POST /v1/recovery/journal/rebuild` under the journal's lock, held throughout so nothing appends between the plan
    /// and the rebuild's own audit record: the plan (Phase A, nothing written) and, when `apply` and the plan allows it,
    /// the rebuild with the event `make` builds from that plan as its first append (SEAM-19 owner rulings Q2 (a)-(f)).
    /// `None` when the journal cannot rebuild (a test double) or its lock is poisoned.
    pub(crate) fn rebuild_journal(
        &self,
        apply: bool,
        make: impl FnOnce(&RebuildPlan) -> Option<nv_stx_telemetry::audit::DecodedAuditEvent>,
    ) -> Option<JournalRebuild> {
        let mut j = self.journal.lock().ok()?;
        let plan = j.rebuild_plan()?;
        if !apply || plan.refusal.is_some() {
            return Some(JournalRebuild::Planned(plan));
        }
        let Some(ev) = make(&plan) else {
            return Some(JournalRebuild::Failed(
                plan,
                RebuildError::Verify("the audit record could not be built"),
            ));
        };
        Some(match j.rebuild(&ev) {
            Ok(r) => JournalRebuild::Rebuilt(r),
            Err(e) => JournalRebuild::Failed(plan, e),
        })
    }

    fn view(p: Option<&RecoveryPolicy>) -> Result<Answer, Refusal> {
        let body = serde_json::to_vec(&RecoveryPolicyView::of(p, sha256))
            .map_err(|_| Refusal::problem(err::ERR_INTERNAL))?;
        Ok(Answer::View {
            body,
            generation: p.map_or(0, |p| p.policy_generation),
        })
    }

    /// `GET /local/v1/recovery/policy`.
    ///
    /// # Errors
    /// 503 `ERR_DEPENDENCY_UNAVAILABLE` for a damaged history.
    pub(crate) fn get(&self) -> Result<Answer, Refusal> {
        let st = self.state.lock().map_err(|_| unavailable())?;
        match &*st {
            State::Damaged => Err(unavailable()),
            State::Absent => Self::view(None),
            State::Policy(p) => Self::view(Some(p)),
        }
    }

    /// `POST /local/v1/recovery/policy` from node-root: `if_match` the request's If-Match values, `body` its bytes,
    /// `now_unix_ns` the wall clock (display only). Blocking: one `fdatasync`.
    ///
    /// # Errors
    /// 503 for a damaged history; 400 for a body that is not the request object; 422 `MGT_FIELD_INVALID` (`keys`); the
    /// journal's persistence code (`MGT_LOCAL_PERSIST_FAILED`, `TEL_AUDIT_RESERVE_FULL`, or `ERR_OUTCOME_UNKNOWN` with
    /// the request to reconcile by).
    pub(crate) fn set(
        &self,
        if_match: &[String],
        body: &[u8],
        rq: &RequestId,
        now_unix_ns: Option<i64>,
    ) -> Result<Answer, Refusal> {
        let mut st = self.state.lock().map_err(|_| unavailable())?;
        let current = match &*st {
            State::Damaged => return Err(unavailable()),
            State::Absent => None,
            State::Policy(p) => Some(p.clone()),
        };
        let generation = current.as_ref().map_or(0, |p| p.policy_generation);
        // 6. SEAM-17 INV-MGT-11: a policy exists, so If-Match is required and must name its generation; with none, no
        // If-Match creates generation 1 and any If-Match is stale
        let precondition = |code| {
            Ok(Answer::Precondition {
                code,
                current_generation: generation,
            })
        };
        match (current.is_some(), if_match) {
            (true, []) => return precondition(err::ERR_PRECONDITION_REQUIRED),
            (false, []) => {}
            (true, [one]) if etag_generation(one) == Some(generation) => {}
            _ => return precondition(err::ERR_REVISION_CONFLICT),
        }
        // 7. one JSON object of the request's shape, then the keys' rules
        let malformed = || Refusal::problem(err::ERR_MALFORMED_MESSAGE);
        let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| malformed())?;
        if !value.is_object() {
            return Err(malformed());
        }
        let req: RecoveryPolicyRequest = serde_json::from_value(value).map_err(|_| malformed())?;
        let keys = req.public_keys().ok_or_else(|| Refusal::field("keys"))?;
        // SEAM-14 INV-AUZ-48: a small-order or non-canonical key would let anyone sign a recovery login; refused here
        if !keys
            .iter()
            .all(nv_stx_auth::ed25519::ed25519_point_acceptable)
        {
            return Err(Refusal::field("keys"));
        }
        let at = now_unix_ns.ok_or_else(|| Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED))?;
        let set_unix_ms = u64::try_from(at / 1_000_000).unwrap_or(0);
        let next = rp::next_policy(current.as_ref(), &keys, set_unix_ms)
            .map_err(|_| Refusal::field("keys"))?;
        // ruling D118b-R1: the writer sets principal_id, minted once per key from the CSPRNG (never derived from the
        // key); a carried key keeps its own, and a re-added key is new to next_policy, so it never gets a removed one's
        let next = rp::with_principals(next, || {
            PrincipalId::generate(&mut OsEntropy(SystemRandom::new())).ok()
        })
        .ok_or_else(|| Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED))?;
        let payload = rp::encode_recovery_policy(&next).map_err(|_| Refusal::field("keys"))?;
        let audit = audit_record(*self.node.as_bytes(), at, generation, &next, rq)
            .ok_or_else(|| Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED))?;
        // 8. SEAM-17 INV-MGT-07: the record and its audit event share one batch and one fdatasync, before the 200
        let mut j = self
            .journal
            .lock()
            .map_err(|_| Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED))?;
        match j.append_local_only(&[(rp::RECORD_TYPE, rp::PAYLOAD_VERSION, payload), audit]) {
            Ok(_) => {
                *st = State::Policy(next.clone());
                Self::view(Some(&next))
            }
            Err(e) => {
                let code = e.code(PersistPhase::Append);
                // the journal decides: a batch that may be durable is never shadowed by the state held before it
                *st = fold_state(j.frames());
                tracing::warn!(error = %e, "recovery policy: the batch was not acknowledged");
                if code == err::ERR_OUTCOME_UNKNOWN {
                    Err(Refusal::outcome_unknown(request_reconcile(rq)))
                } else {
                    Err(Refusal::problem(code))
                }
            }
        }
    }
}

/// Reads a `POST`'s body after its head (`buf` holds what was read, the head ending at `head_end`), in SEAM-17
/// §3.10.5's order: `Content-Length` framing only, at most [`MAX_BODY_BYTES`], then the `Idempotency-Key`.
///
/// # Errors
/// 400 `ERR_MALFORMED_MESSAGE`, 413 `ERR_LIMIT_EXCEEDED`, `ERR_IDEMPOTENCY_KEY_REQUIRED`/`_INVALID`, or a close.
pub(crate) async fn read_post_body<S: AsyncRead + Unpin>(
    s: &mut S,
    headers: &Headers,
    buf: &[u8],
    head_end: usize,
) -> Result<Vec<u8>, Refusal> {
    let malformed = || Refusal::problem(err::ERR_MALFORMED_MESSAGE);
    if headers.has("transfer-encoding") || headers.has("expect") {
        return Err(malformed());
    }
    let declared = match headers.all("content-length").as_slice() {
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))?,
        _ => return Err(malformed()),
    };
    if declared > MAX_BODY_BYTES {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    match headers.all("idempotency-key").as_slice() {
        [] => return Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_REQUIRED)),
        [k] if valid_idempotency_key(k) => {}
        _ => return Err(Refusal::problem(err::ERR_IDEMPOTENCY_KEY_INVALID)),
    }
    let mut body: Vec<u8> = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or_default()
        .to_vec();
    let mut chunk = [0u8; 4096];
    while body.len() < declared {
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    }
    if body.len() != declared {
        return Err(malformed());
    }
    Ok(body)
}

/// The `0x0100` record of the `mgt.recovery.policy_set` event: node-root replaced generation `from` (0: none) with
/// `to` on `node` at `occurred_unix_ns`, answering `rq`. Never key bytes: only the keys' SHA-256 digests. `None` when no
/// event ID can be drawn or the codec refuses the event.
fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    from: u64,
    to: &RecoveryPolicy,
    rq: &RequestId,
) -> Option<(u16, u16, Vec<u8>)> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new())).ok()?;
    let ev = event(*id.as_bytes(), node, occurred_unix_ns, from, to, rq);
    let bytes = nv_stx_telemetry::audit::encode(&ev).ok()?;
    let version = u16::try_from(nv_stx_telemetry::audit::SCHEMA_VERSION).ok()?;
    Some((AUDIT_RECORD, version, bytes))
}

/// The `mgt.recovery.policy_set` event, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    from: u64,
    to: &RecoveryPolicy,
    rq: &RequestId,
) -> proto::AuditEvent {
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    // SEAM-18 INV-TEL-07: the keys appear as their digests only
    let key_ids: Vec<u8> = to.keys.iter().flat_map(|k| sha256(&k.public_key)).collect();
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::MGT_RECOVERY_POLICY_SET,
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
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // SEAM-17 OD-MGT-13: only the uid-0 peer reaches the handler
        actor: Some(proto::Actor {
            actor: Some(ActorForm::NodeRoot(proto::NodeRootActor::default())),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "recovery_policy".into(),
            resource_id: vec![],
        }),
        action: ACTION_LOCAL_RECOVERY_POLICY_UPDATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        // SEAM-20 INV-ERR-13: the request this batch answers, so an unknown outcome reconciles by request ID
        request_id: rq.as_bytes().to_vec(),
        details: Some(proto::AuditDetails {
            details: Some(Details::MgtRecoveryPolicySet(proto::MgtRecoveryPolicySet {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::LocalSocket as i32,
                    operation_name: OPERATION.into(),
                    route_registry_version: 1,
                    accepted_async: false,
                }),
                from_generation: from,
                to_generation: to.policy_generation,
                key_ids,
            })),
        }),
        ..Default::default()
    }
}
