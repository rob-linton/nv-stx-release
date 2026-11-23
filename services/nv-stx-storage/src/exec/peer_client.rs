//! S4.32 slice S4: the COORDINATOR side of the storage-to-storage write path, SEAM-08 §3.23 C4 `PEER` (the target is
//! S2's [`super::peer_stage`]). It is a callable API only: no product write path calls it in this slice (S5 does), so
//! one-member and today's multi-member PUTs are unchanged.
//!
//! - [`stage_once`] sends one `StageProtected` for one slot over a Ready C4 session ([`PeerCall`]), awaits the
//!   `StageReceipt` and checks it with S2's [`nv_stx_rpc::peer::validate_stage_receipt`] against what it sent: the
//!   stage, the generations, the node of the session's VERIFIED peer (the node the coordinator dialled from its bed
//!   source or catalog, never a field of the answer), one receipt per record in order, and each record's synced
//!   digest equal to the SHA-256 the coordinator computed over the payload it sent. On any failure (a refusal, a
//!   transport error, a deadline, a receipt that does not check) it sends `AbandonStage` for that stage.
//! - [`stage_peer_slots`] runs a [`plan::CopyPlan`]'s peer slots under the slot deadline and the per-peer breaker of
//!   [`breaker::PeerHealth`] (design §3.7 step 1), and re-places a failed slot once (design §3.5).
//!
//! The `ReplicaWrite` (kind 6) token for each target is minted by the caller through the coordinator kernel's issuer
//! (`nv_stx_kernel::authority::replica_write`), under the target session's capability key ([`PeerCall::cap_key`]);
//! this module never mints.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S4: a callable API; S5's replica3-server1 PUT is the first product caller"
    )
)]

pub(crate) mod breaker;
// S4.32 S4e: an EC stripe's peer members (role Fragment), mirroring `plan` and `stage_peer_slots` for copies
pub(crate) mod ec;
// S4.32 S4f: the FetchSource client (S2f's holder is `peer_stage::fetch`): a cross-server stripe's GET
pub(crate) mod fetch;
pub(crate) mod plan;

#[cfg(test)]
mod breaker_tests;
#[cfg(test)]
mod ec_tests;
#[cfg(test)]
mod plan_tests;

use aws_lc_rs::digest;
use nv_stx_auth::capability::SessionCapKey;
use nv_stx_kernel::authority::replica_write::ReplicaTarget;
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::peer::{self, ReceiptExpect, method};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::envelope::Body as Req;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::id::NodeId;

use breaker::{PeerHealth, Transition};
use plan::{CopyPlan, Replace};

/// Why one C4 call did not answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    /// No session to the peer could be opened (dial, TLS or HELLO refused; or no directory row for it).
    Unreachable,
    /// The answer did not arrive within the deadline.
    Deadline,
    /// The session failed mid-call (reset, SESSION_ERROR, GOAWAY, a frame the machine refused).
    Transport,
    /// The node asked for is the coordinator's own: never a peer, never dialled (S4.32 M1).
    OwnNode,
    /// (S4.32 S5) The peer is not, or no longer, an admitted C4 peer: it is not in the admitted set or left it (its
    /// `0x22` entry Fenced, Removed or gone), or this node's or the peer's admission decision expired or was revoked.
    /// The session is ended; the SEAM-13 wire code says which (`ID_ADMISSION_MISSING`, `ID_ADMISSION_REVOKED`,
    /// `ID_ADMISSION_EXPIRED`, `ID_TIME_UNTRUSTED`). Never a success, even for a stage that was in flight.
    NotAdmitted(u32),
}

/// One Ready C4 session to a peer storage node (the initiator's end).
pub(crate) trait PeerCall {
    /// The peer's node, from its VERIFIED admission decision, which the session checked equals the node dialled.
    fn peer_node(&self) -> NodeId;
    /// The session's capability key (SEAM-14 §3.15), which the coordinator kernel's `ReplicaWrite` issuer MACs under.
    fn cap_key(&self) -> &SessionCapKey;
    /// The negotiated features (bit 6 `peer.protect-v1` on every C4 session).
    fn negotiated(&self) -> FeatureSet;
    /// (S4.32 S5 copier) The peer's `ReplicaWrite` holder facts (instance, service, admission, device context digest),
    /// each from the HELLO_ACK and decision the session VERIFIED, never from a later answer; `None` (the default) when
    /// the session has none, and then the coordinator mints nothing for it.
    fn replica_target(&self) -> Option<ReplicaTarget> {
        None
    }
    /// Sends `env` as one REQUEST and returns its RESPONSE, within `deadline_ms`.
    ///
    /// # Errors
    /// [`CallError`] when no answer arrived.
    fn call(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError>;
    /// (S4.32 S5) Whether this session carries S2b windowed stages ([`Self::call_windowed`]). A session that does not
    /// refuses a stage over the inline bound ([`StageError::NeedsS2b`]), nothing sent.
    fn carries_windows(&self) -> bool {
        false
    }
    /// (S4.32 S5, S2b over the real C4 session) Sends `env`, a windowed `StageProtected` (its records carry lengths and
    /// digests only), leaving the stream open; on `StageAccepted` posts `payloads` (the records' payloads, request
    /// order) in the target's granted windows, each inside one record and at most `MAX_WINDOW_POST` bytes, then
    /// `StreamEnd` with END_STREAM; returns the stream's terminal answer, all within `deadline_ms`. Any other first
    /// answer is returned as it is.
    ///
    /// # Errors
    /// [`CallError`] when no terminal answer arrived.
    fn call_windowed(
        &mut self,
        env: &proto::Envelope,
        payloads: &[&[u8]],
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        let _ = (env, payloads, deadline_ms);
        Err(CallError::Transport)
    }
}

/// The coordinator's C4 sessions, one per peer node, dialled at the address the bed source or catalog gives for that
/// node.
pub(crate) trait PeerConnector {
    /// The Ready session to `node`, opened if needed; (S4.32 S5, #3900 M2) a dial takes at most `within_ms` (the
    /// slot's time left), never its own full connect bound past the PUT deadline.
    ///
    /// # Errors
    /// [`CallError::OwnNode`] when `node` is the coordinator's own; [`CallError::Unreachable`] when it cannot be
    /// opened.
    fn session(&mut self, node: NodeId, within_ms: u64) -> Result<&mut dyn PeerCall, CallError>;
    /// Forgets the session to `node` (after a transport failure), so the next use dials again.
    fn drop_session(&mut self, node: &NodeId);
}

/// The request scope every PEER envelope of one commit carries (SEAM-08 §3.4): the namespace and its authority view,
/// from the coordinator's verified request context, never from a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerScope {
    pub(crate) tenant: [u8; 16],
    pub(crate) namespace: [u8; 16],
    pub(crate) profile_id: [u8; 16],
    pub(crate) profile_version: u64,
    pub(crate) policy_generation: u64,
    pub(crate) namespace_epoch: u64,
    pub(crate) storage_format_version: u32,
    pub(crate) request_id: [u8; 16],
    pub(crate) commit_id: [u8; 16],
    /// The W3C trace context bytes (SEAM-08 `TRACE_LEN`).
    pub(crate) trace: Vec<u8>,
    pub(crate) config_generation: u64,
}

/// One stage for one target: what the coordinator kernel minted for it, and the records.
#[derive(Clone, Debug)]
pub(crate) struct StageInput<'a> {
    pub(crate) scope: &'a PeerScope,
    /// A fresh stage ID for this target (never reused across a re-place).
    pub(crate) stage_id: [u8; 16],
    /// The target's own allocation of the namespace (the catalog's), which the token binds.
    pub(crate) allocation: [u8; 16],
    /// `StageProtected.role` ([`nv_stx_rpc::peer::role`]): 1 Replica (a whole copy, every S4 caller) or 2 Fragment
    /// (an EC member, for a later slice).
    pub(crate) role: u32,
    /// The slot index (0 = the coordinator's own copy, so a peer slot is ≥ 1).
    pub(crate) index: u32,
    pub(crate) placement_generation: u64,
    pub(crate) topology_generation: u64,
    /// The `ReplicaWrite` token the coordinator kernel minted for this target and stage.
    pub(crate) capability: Vec<u8>,
    /// The SEAM-04 `RecordWrite` wire forms, in object order.
    pub(crate) records: &'a [pp::StagedRecord],
}

/// Why one stage did not give a held receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StageError {
    /// The call did not answer.
    Call(CallError),
    /// The target refused (its status and SEAM-20 code).
    Refused(RpcStatus, u32),
    /// The target answered OK without a `StageReceipt`.
    NoReceipt,
    /// The receipt failed [`nv_stx_rpc::peer::validate_stage_receipt`] (a digest mismatch, another node, another stage).
    BadReceipt(&'static str),
    /// The coordinator's own input is unusable (a record whose stated digest is not its payload's); nothing was sent.
    Input(&'static str),
    /// The stage does not fit one inline `StageProtected` frame (SEAM-08 §3.3, 64 KiB) and the session carries no
    /// windowed stage (S2b, [`PeerCall::carries_windows`]). Refused, fail closed; nothing was sent and nothing may be
    /// acked on it.
    NeedsS2b,
    /// No ReplicaWrite token could be minted for the target.
    Mint,
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// A PEER envelope of `scope`'s commit (SEAM-08 §3.4 header, bit 6 required).
pub(crate) fn envelope(
    scope: &PeerScope,
    method: u32,
    budget_ms: u64,
    body: Req,
) -> proto::Envelope {
    proto::Envelope {
        service: service::PEER,
        method,
        required: Some(
            FeatureSet::EMPTY
                .with(Feature::CORE_V1)
                .with(Feature::PEER_PROTECT_V1)
                .into(),
        ),
        ids: Some(proto::RequestIds {
            request_id: scope.request_id.to_vec(),
            route_attempt: 1,
            // SEAM-08 INV-RPC-31: fan-out is direct, never chained
            delegation_depth: 1,
            commit_id: scope.commit_id.to_vec(),
        }),
        scope: Some(proto::EnvelopeScope {
            tenant: scope.tenant.to_vec(),
            namespace: scope.namespace.to_vec(),
            profile_id: scope.profile_id.to_vec(),
            profile_version: scope.profile_version,
            policy_generation: scope.policy_generation,
            namespace_epoch: scope.namespace_epoch,
            storage_format_version: scope.storage_format_version,
        }),
        // SEAM-08 INV-RPC-27: the deadline crosses the wire as a relative budget, never a wall-clock time
        budget_ms: u32::try_from(budget_ms.max(1)).unwrap_or(u32::MAX),
        trace: scope.trace.clone(),
        config_generation: scope.config_generation,
        ext: Vec::new(),
        body: Some(body),
    }
}

/// (S4.32 S5 prerequisite MED-3, design §3.5) What is left of one PUT's deadline, on the caller's injected monotonic
/// clock: every PEER call of the PUT (each slot, each re-place and each `AbandonStage`) runs inside it, so slots that
/// run one after another never add up past the PUT deadline, and an abandon never gets a fresh budget of its own.
pub(crate) struct PutBudget<'a> {
    now_ms: &'a mut dyn FnMut() -> u64,
    end_ms: u64,
}

impl<'a> PutBudget<'a> {
    /// `budget_ms` from now on `now_ms`.
    pub(crate) fn new(now_ms: &'a mut dyn FnMut() -> u64, budget_ms: u64) -> Self {
        let end_ms = now_ms().saturating_add(budget_ms);
        Self { now_ms, end_ms }
    }

    /// The clock's reading now.
    pub(crate) fn now(&mut self) -> u64 {
        (self.now_ms)()
    }

    /// The milliseconds left before the PUT deadline (0 once it has passed).
    pub(crate) fn left_ms(&mut self) -> u64 {
        let now = self.now();
        self.end_ms.saturating_sub(now)
    }
}

/// Sends `AbandonStage` for `stage_id` (best effort: the target also abandons a stage whose write failed, and an
/// unanswered abandon leaves the records orphans under the expired staging lease, SEAM-05 §3.25).
pub(crate) fn abandon(
    call: &mut dyn PeerCall,
    scope: &PeerScope,
    stage_id: [u8; 16],
    budget_ms: u64,
) {
    let env = envelope(
        scope,
        method::ABANDON_STAGE,
        budget_ms,
        Req::AbandonStage(pp::AbandonStage {
            stage_id: stage_id.to_vec(),
        }),
    );
    match call.call(&env, budget_ms) {
        Ok(r) if r.status == RpcStatus::Ok.to_wire() => {}
        Ok(r) => tracing::warn!(
            status = r.status,
            code = r.error.as_ref().map_or(0, |e| e.code),
            "C4 AbandonStage refused by the target; its records stay orphans for the reclaimer"
        ),
        Err(e) => tracing::warn!(
            error = ?e,
            "C4 AbandonStage unanswered; the records stay orphans for the reclaimer"
        ),
    }
}

/// (S4.32 S5e part 3, stage 2) Sends `StageStatus` of `scope`'s commit (the envelope's `commit_id`: a target answers
/// every stage of that commit this coordinator node opened, by `stage_id`) once, within `budget_ms`, and returns the
/// answer as it came. Never retried here: a target holds a stage's pin [`crate::exec::peer_stage::PROBE_HOLD`] from its
/// FIRST probe only (#4068 review M1), so the caller probes each stage exactly once, at commit time.
///
/// # Errors
/// [`CallError`] when no answer arrived within `budget_ms`.
pub(crate) fn stage_status(
    call: &mut dyn PeerCall,
    scope: &PeerScope,
    budget_ms: u64,
) -> Result<proto::ResponseEnvelope, CallError> {
    let env = envelope(
        scope,
        method::STAGE_STATUS,
        budget_ms,
        Req::StageStatus(pp::StageStatus {}),
    );
    call.call(&env, budget_ms)
}

/// (MED-3) `AbandonStage` inside what is left of the PUT's budget, never a fresh one; with nothing left it is not sent
/// and the records stay orphans under the expired staging lease (design §3.5: the abandon happens inside the PUT
/// deadline; SEAM-05 §3.25). (S4.32 S5, #3900 M1) It gets at most `slot_ms` (the slot's own deadline), so a hung
/// peer that ignores the abandon never uses up the rest of the PUT.
fn abandon_within(
    call: &mut dyn PeerCall,
    scope: &PeerScope,
    stage_id: [u8; 16],
    slot_ms: u64,
    budget: &mut PutBudget<'_>,
) {
    let left = budget.left_ms().min(slot_ms);
    if left == 0 {
        tracing::warn!(
            "C4 AbandonStage not sent: the PUT deadline has passed; the records stay orphans for the reclaimer"
        );
        return;
    }
    abandon(call, scope, stage_id, left);
}

/// One `StageProtected` to the session's peer, its receipt checked; `AbandonStage` on any failure, inside the same
/// `deadline_ms` (the stage and its abandon together never take longer).
///
/// # Errors
/// [`StageError`] for every outcome that is not a receipt the coordinator may count.
pub(crate) fn stage_once(
    call: &mut dyn PeerCall,
    s: &StageInput<'_>,
    deadline_ms: u64,
) -> Result<pp::StageReceipt, StageError> {
    let started = std::time::Instant::now();
    let mut now = move || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut budget = PutBudget::new(&mut now, deadline_ms);
    stage_within(call, s, deadline_ms, &mut budget)
}

/// [`stage_once`] inside a PUT's [`PutBudget`] (MED-3): the stage's deadline is min(`deadline_ms`, the PUT's time
/// left), and its `AbandonStage` runs inside what is left after it. With no time left nothing is sent
/// ([`CallError::Deadline`]).
///
/// # Errors
/// [`StageError`] for every outcome that is not a receipt the coordinator may count.
pub(crate) fn stage_within(
    call: &mut dyn PeerCall,
    s: &StageInput<'_>,
    deadline_ms: u64,
    budget: &mut PutBudget<'_>,
) -> Result<pp::StageReceipt, StageError> {
    // the coordinator's own oracle: the digest of the bytes it sends, never the record's stated one alone
    // S2 M1 (SEAM-08 §3.3): a record over the derived inline payload bound needs the windowed path (S2b); (S4.32 S5) a
    // session that carries windows sends the whole stage windowed (a record is never split across the two forms), any
    // other refuses it, fail closed, never sent inline
    let over = s
        .records
        .iter()
        .any(|r| r.payload.len() > peer::MAX_STAGED_PAYLOAD);
    if over && !call.carries_windows() {
        tracing::warn!(
            bound = peer::MAX_STAGED_PAYLOAD,
            "C4 record over the inline payload bound refused: this session carries no windowed stage (S2b)"
        );
        return Err(StageError::NeedsS2b);
    }
    let mut expect = Vec::with_capacity(s.records.len());
    for r in s.records {
        let sent = sha256(&r.payload);
        if r.payload_sha256.as_slice() != sent.as_slice() {
            return Err(StageError::Input(
                "a record's stated digest is not its payload's",
            ));
        }
        let id = <[u8; 16]>::try_from(r.record_id.as_slice())
            .map_err(|_| StageError::Input("a record id is not 16 bytes"))?;
        expect.push((id, sent));
    }
    // (MED-3, design §3.5) the stage runs inside the PUT's time left, never past it (the target sees that capped
    // budget, SEAM-08 INV-RPC-27); with none left nothing is sent
    let deadline_ms = deadline_ms.min(budget.left_ms());
    if deadline_ms == 0 {
        tracing::warn!("C4 stage not sent: no time left before the PUT deadline");
        return Err(StageError::Call(CallError::Deadline));
    }
    let stage_env = |records: Vec<pp::StagedRecord>| {
        envelope(
            s.scope,
            method::STAGE_PROTECTED,
            deadline_ms,
            Req::StageProtected(pp::StageProtected {
                stage_id: s.stage_id.to_vec(),
                allocation: s.allocation.to_vec(),
                role: s.role,
                index: s.index,
                placement_generation: s.placement_generation,
                topology_generation: s.topology_generation,
                capability: s.capability.clone(),
                records,
            }),
        )
    };
    let inline = stage_env(s.records.to_vec());
    let fits = nv_stx_rpc::exec::body_within_bound(
        nv_stx_rpc::frame::FrameType::Request,
        &prost::Message::encode_to_vec(&inline),
    );
    // (S4.32 S5, design §3.8a) above the inline bound the request carries per-record lengths and digests only, and the
    // payload rides the target's granted windows on the same C4 stream
    let windowed = (over || !fits) && call.carries_windows();
    let env = if windowed {
        stage_env(
            s.records
                .iter()
                .map(|r| pp::StagedRecord {
                    payload: Vec::new(),
                    payload_len: u64::try_from(r.payload.len()).unwrap_or(u64::MAX),
                    ..r.clone()
                })
                .collect(),
        )
    } else {
        inline
    };
    // SEAM-08 INV-RPC-28: a REQUEST over the 64 KiB bound is refused by the target's machine; never sent
    if !nv_stx_rpc::exec::body_within_bound(
        nv_stx_rpc::frame::FrameType::Request,
        &prost::Message::encode_to_vec(&env),
    ) {
        tracing::warn!(
            records = s.records.len(),
            "C4 stage over the inline frame bound refused: this session carries no windowed stage (S2b)"
        );
        return Err(StageError::NeedsS2b);
    }
    let node = *call.peer_node().as_bytes();
    let sent = if windowed {
        let payloads: Vec<&[u8]> = s.records.iter().map(|r| r.payload.as_slice()).collect();
        call.call_windowed(&env, &payloads, deadline_ms)
    } else {
        call.call(&env, deadline_ms)
    };
    let outcome = match sent {
        Err(e) => Err(StageError::Call(e)),
        Ok(r) if r.status != RpcStatus::Ok.to_wire() => Err(StageError::Refused(
            RpcStatus::from_wire(r.status).unwrap_or(RpcStatus::Internal),
            r.error.as_ref().map_or(0, |e| e.code),
        )),
        Ok(r) => match r.body.as_ref() {
            Some(Resp::StageReceipt(receipt)) => {
                let x = ReceiptExpect {
                    stage_id: &s.stage_id,
                    // SEAM-08 INV-RPC-05: the expected node is the session's verified peer, never the answer's claim
                    target_node: &node,
                    placement_generation: s.placement_generation,
                    topology_generation: s.topology_generation,
                    records: &expect,
                };
                match peer::validate_stage_receipt(receipt, &x) {
                    Ok(()) => Ok(receipt.clone()),
                    Err(e) => Err(StageError::BadReceipt(match e {
                        nv_stx_rpc::exec::ExecError::Inconsistent { rule } => rule,
                        _ => "the receipt is malformed",
                    })),
                }
            }
            _ => Err(StageError::NoReceipt),
        },
    };
    if let Err(e) = &outcome {
        tracing::warn!(error = ?e, "C4 stage failed; abandoning it");
        // a session that is gone (or, S4.32 S5, ended for admission) carries no abandon
        if !matches!(
            e,
            StageError::Call(
                CallError::Transport | CallError::Unreachable | CallError::NotAdmitted(_)
            )
        ) {
            // (MED-3) inside what is left of the PUT's budget, never a fresh deadline (#3672 review L1)
            abandon_within(call, s.scope, s.stage_id, deadline_ms, budget);
        }
    }
    outcome
}

/// What the coordinator kernel must mint for one target: the caller's issuer (`authority::replica_write`) runs under
/// the session's key.
pub(crate) struct MintFor<'a> {
    pub(crate) node: NodeId,
    pub(crate) slot: usize,
    pub(crate) cap_key: &'a SessionCapKey,
    /// (S4.32 S5 copier) The session's verified holder facts ([`PeerCall::replica_target`]): the token's target.
    pub(crate) replica_target: Option<ReplicaTarget>,
}

/// What the caller minted for one target.
pub(crate) struct Minted {
    pub(crate) stage_id: [u8; 16],
    pub(crate) allocation: [u8; 16],
    pub(crate) capability: Vec<u8>,
}

/// The fixed part of every stage of one PUT.
pub(crate) struct SlotRequest<'a> {
    pub(crate) scope: &'a PeerScope,
    pub(crate) placement_generation: u64,
    pub(crate) topology_generation: u64,
    pub(crate) records: &'a [pp::StagedRecord],
    /// The PUT's remaining budget when [`stage_peer_slots`] is called. (MED-3) It is carried across every slot, re-place
    /// and `AbandonStage` of the call: each slot's deadline is min(its slot deadline, what is left of it).
    pub(crate) put_deadline_ms: u64,
}

/// One peer slot's result.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SlotOutcome {
    /// A receipt the coordinator holds, from `node`.
    Held {
        slot: usize,
        node: NodeId,
        receipt: pp::StageReceipt,
    },
    /// No receipt: the last error, after at most one re-place.
    Failed { slot: usize, error: StageError },
}

fn log_transition(node: &NodeId, t: Option<Transition>, health: &PeerHealth) {
    if let Some(t) = t {
        tracing::warn!(
            peer = ?node,
            transition = ?t,
            open_breakers = health.open_count(),
            "C4 peer breaker transition"
        );
    }
}

/// Stages `req`'s records on each peer slot of `plan` (local slots are the local PUT session's), under the slot
/// deadline and breaker of `health` on the injected clock `now_ms`, re-placing a failed slot once on the next peer of
/// `eligible` (the W4 snapshot) the breaker admits. Each slot ends held or failed; nothing here acks a PUT.
///
/// (S4.32 S5 prerequisite MED-3, design §3.5) The slots run one after another inside ONE budget, `req.put_deadline_ms`
/// from the call: each attempt's deadline is min(its slot deadline, the time left), its `AbandonStage` runs inside what
/// is left after it, and once nothing is left every remaining slot fails [`CallError::Deadline`] with nothing sent.
pub(crate) fn stage_peer_slots(
    plan: &mut CopyPlan,
    eligible: &[NodeId],
    health: &mut PeerHealth,
    now_ms: &mut dyn FnMut() -> u64,
    connector: &mut dyn PeerConnector,
    mint: &mut dyn FnMut(&MintFor<'_>) -> Option<Minted>,
    req: &SlotRequest<'_>,
) -> Vec<SlotOutcome> {
    let bytes: u64 = req
        .records
        .iter()
        .map(|r| u64::try_from(r.payload.len()).unwrap_or(u64::MAX))
        .fold(0, u64::saturating_add);
    let mut budget = PutBudget::new(now_ms, req.put_deadline_ms);
    let mut out = Vec::new();
    for (slot, first) in plan.peer_slots() {
        let mut node = first;
        loop {
            // (MED-3) the PUT deadline passed: no attempt, no probe taken, no failure charged to the peer
            if budget.left_ms() == 0 {
                tracing::warn!(
                    slot,
                    "C4 slot failed: the PUT deadline passed before it could be staged"
                );
                out.push(SlotOutcome::Failed {
                    slot,
                    error: StageError::Call(CallError::Deadline),
                });
                break;
            }
            let now = budget.now();
            let (admitted, t) = health.admit(&node, now);
            log_transition(&node, t, health);
            let result = if admitted {
                attempt(
                    health,
                    &mut budget,
                    connector,
                    mint,
                    req,
                    (slot, peer::role::REPLICA),
                    node,
                    bytes,
                )
            } else {
                // an open breaker: not a target (no failure counted), re-placed like a failed slot
                Err(StageError::Call(CallError::Unreachable))
            };
            match result {
                Ok(receipt) => {
                    out.push(SlotOutcome::Held {
                        slot,
                        node,
                        receipt,
                    });
                    break;
                }
                // the coordinator's own input, or a stage that needs S2b, fails on every peer alike: no re-place
                Err(error @ (StageError::Input(_) | StageError::NeedsS2b | StageError::Mint)) => {
                    out.push(SlotOutcome::Failed { slot, error });
                    break;
                }
                Err(error) => {
                    let now = budget.now();
                    let live: Vec<NodeId> = eligible
                        .iter()
                        .copied()
                        .filter(|n| health.eligible(n, now))
                        .collect();
                    match plan.replace(slot, &live) {
                        Replace::Replaced(n) => {
                            tracing::warn!(slot, from = ?node, to = ?n, "C4 slot re-placed once");
                            node = n;
                        }
                        Replace::NoneLeft | Replace::AlreadyReplaced | Replace::NotPeer => {
                            out.push(SlotOutcome::Failed { slot, error });
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

/// One slot's stage on `node` under the slot deadline and breaker of `health`, inside the PUT's `budget`. `(slot,
/// role)`: the slot index the stage names and its `StageProtected.role` (Replica for a copy; S4.32 S4e: Fragment for an
/// EC member, `slot` its member index).
#[allow(
    clippy::too_many_arguments,
    reason = "one slot attempt's inputs, all borrowed from the caller"
)]
pub(super) fn attempt(
    health: &mut PeerHealth,
    budget: &mut PutBudget<'_>,
    connector: &mut dyn PeerConnector,
    mint: &mut dyn FnMut(&MintFor<'_>) -> Option<Minted>,
    req: &SlotRequest<'_>,
    (slot, role): (usize, u32),
    node: NodeId,
    bytes: u64,
) -> Result<pp::StageReceipt, StageError> {
    // (MED-3) the slot deadline is capped at the PUT's time left, not at the budget the PUT started with
    let left = budget.left_ms();
    let deadline = health.slot_deadline_ms(bytes, left);
    // a deadline the PUT's own budget cut short says nothing about the peer (below)
    let cut_short = deadline < health.slot_deadline_ms(bytes, u64::MAX);
    let started = budget.now();
    // (#3900 M2) the dial spends the slot's deadline, never more
    let result = match connector.session(node, deadline) {
        Err(e) => Err(StageError::Call(e)),
        Ok(call) => match mint(&MintFor {
            node,
            slot,
            cap_key: call.cap_key(),
            replica_target: call.replica_target(),
        }) {
            None => Err(StageError::Mint),
            Some(m) => {
                // the dial (or a redial) spends the slot's deadline too
                let spent = budget.now().saturating_sub(started);
                stage_within(
                    call,
                    &StageInput {
                        scope: req.scope,
                        stage_id: m.stage_id,
                        allocation: m.allocation,
                        // a whole copy (S4), or an EC member (S4.32 S4e)
                        role,
                        index: u32::try_from(slot).unwrap_or(u32::MAX),
                        placement_generation: req.placement_generation,
                        topology_generation: req.topology_generation,
                        capability: m.capability,
                        records: req.records,
                    },
                    deadline.saturating_sub(spent),
                    budget,
                )
            }
        },
    };
    let now = budget.now();
    let elapsed = now.saturating_sub(started);
    let t = match &result {
        Ok(_) => health.on_complete(&node, bytes, elapsed, deadline, now),
        // the coordinator's own input or its kernel's refusal is no fault of the peer, and nothing was sent: a probe
        // the admit took goes back (#3672 review H1), so a half-open breaker never wedges with its probe out. (S4.32
        // S5) An admission refusal is no health signal either: the peer is re-placed, never counted as failing.
        // (MED-3) Nor is a deadline the PUT's own remaining budget made shorter than the peer's slot deadline
        Err(
            StageError::Input(_)
            | StageError::NeedsS2b
            | StageError::Mint
            | StageError::Call(CallError::OwnNode | CallError::NotAdmitted(_)),
        ) => {
            health.release_probe(&node);
            None
        }
        // (S4.32 S5, #3900 L1) unless the cut deadline still gave the peer at least the base slot deadline of an
        // empty stage: then the peer had a fair chance and is charged, so a blackholed peer under tight PUT budgets
        // still trips its breaker
        Err(StageError::Call(CallError::Deadline))
            if cut_short && deadline < health.slot_deadline_ms(0, u64::MAX) =>
        {
            health.release_probe(&node);
            None
        }
        Err(_) => health.on_failure(&node, now),
    };
    log_transition(&node, t, health);
    if matches!(
        result,
        Err(StageError::Call(
            CallError::Transport | CallError::Deadline | CallError::NotAdmitted(_)
        ))
    ) {
        connector.drop_session(&node);
    }
    // a receipt that arrived after its deadline is not counted (design §3.5 rule 1)
    match result {
        Ok(_) if elapsed > deadline => {
            // (MED-3) the abandon runs inside what is left of the PUT's budget, never a second full slot deadline
            let left = budget.left_ms();
            if let Ok(call) = connector.session(node, left) {
                abandon_within(call, req.scope, stage_of(&result), deadline, budget);
            }
            Err(StageError::Call(CallError::Deadline))
        }
        r => r,
    }
}

fn stage_of(r: &Result<pp::StageReceipt, StageError>) -> [u8; 16] {
    r.as_ref()
        .ok()
        .and_then(|x| <[u8; 16]>::try_from(x.stage_id.as_slice()).ok())
        .unwrap_or([0; 16])
}
