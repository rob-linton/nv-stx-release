//! The card end of console-originated requests over `nvcc/1` (WP-D1-01 C3; SEAM-23 §3.12, §3.13; nv-stx3's rulings
//! R-C3-1..R-C3-9 of 8 November 2026): the §3.12 checks of one session ([`SessionAuth`]) and the one operation served,
//! `con.delegation.update` ([`update_delegation`]). Testable without h2; the channel task
//! ([`super::super::console_channel`]) calls it for every console `REQUEST`.
//!
//! - **Protocol** ([`SessionAuth::stream`], [`SessionAuth::seq`]): a console `REQUEST` opens an odd stream (the frame
//!   reader's `check_stream`), strictly increasing per session, and its `seq` strictly increases from 1. Anything else,
//!   or an envelope that does not decode, is `SESSION_ERROR(ERR_MALFORMED_MESSAGE)`, then close.
//! - **§3.12 checks, in order** ([`SessionAuth::authorize`]); the first failure is a RESPONSE refusal with its code and
//!   nothing is dispatched:
//!   1. the binding is active (the session exists only for an active binding; [`update_delegation`] re-reads it);
//!   2. `target` is this card (`CON_TARGET_MISMATCH`);
//!   3. the generations and `delegation_revision` are the session's current ones (`CON_BINDING_STALE`) and the
//!      credential generation is above the revoked floor (`CON_CREDENTIAL_REVOKED`);
//!   4. `request_id` not among the session's last 4 096 (`CON_REPLAY_REJECTED`);
//!   5. the local deadline (receipt + `ttl_ms`) has not passed (`CON_REQUEST_EXPIRED`);
//!   6. the op is a §3.13 console-originated named operation carrying its fixed group (`CON_ACTION_NOT_DELEGATED`);
//!      node routes and `dev.*` are not dispatched by this card yet and get the same code;
//!   7. the group is in the effective delegated set (`CON_ACTION_NOT_DELEGATED`), except `con.delegation.update`, the
//!      op that sets that set (R-C3-1);
//!   9. an `operation_key` is present (`ERR_IDEMPOTENCY_KEY_REQUIRED`; every §3.13 op is a mutation).
//!
//!   Check 8 (group `dev`) has no op here. `con.desired_state.put` and `con.transfer.offer` pass the checks and are
//!   answered `ERR_UNSUPPORTED`: their handlers are later work.
//! - **`con.delegation.update`** ([`update_delegation`], under the journal lock, the binding re-read): `proposed` =
//!   current + 1 journals the `0x8021` update (key 11 = approval ∩ the key-12 ceiling, key 13 = proposed, every other
//!   key kept) and the `con.delegation.updated` audit record in ONE batch (R-C3-8; no audit record, nothing journalled);
//!   `proposed` = current with approval ∩ ceiling equal to the stored key 11 is the exact replay of R-C3-7: the same
//!   answer, nothing journalled; anything else is `CON_BINDING_STALE` (R-C3-4, R-C3-7).
//! - **Effect** (R-C3-9): the session's own checks use the new set and revision only after the batch is durable, from
//!   the next request on.
//!
//! Logs: one info per applied update (binding, revisions, the two sets); never a key or a token.

use std::collections::{HashSet, VecDeque};
use std::num::NonZeroU64;

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{
    self, BINDING_RECORD_TYPE, BindingState, ConsoleBinding, Established, PAYLOAD_VERSION,
};
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, DELEGATION_UPDATE_OP,
    DelegationAnswer, DelegationUpdate, HttpMethod, console_op_group,
};
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, con, err, registry};
use nv_stx_mgmt_api::route;
use nv_stx_types::id::{ConsoleBindingId, NodeId, RequestId};
use tokio::time::Instant;

use super::fold;
use super::renew::RenewStore;
use crate::journal::store::PersistPhase;
use crate::mgmt::console_audit::{self, DelegationUpdated};
use crate::mgmt::console_channel::ChannelTarget;

/// §3.12 check 4: the request IDs a session remembers.
pub(crate) const SEEN_REQUEST_IDS: usize = 4096;

/// What a console request that passed the §3.12 checks asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConsoleOp {
    /// `con.delegation.update` with its decoded body.
    DelegationUpdate(DelegationUpdate),
    /// A §3.13 operation this card has no handler for yet (`ERR_UNSUPPORTED`).
    Unimplemented,
    /// A card route (`ChannelOp::Http`) whose compiled registry row is node authority, `channel_delegable`, and
    /// tagged with the request's group: its operation name, dispatched by [`super::channel_routes::ChannelRoutes`].
    Route(&'static str),
}

/// One session's view for the §3.12 checks: the binding's identity and generations, the effective set and the
/// replay state. Built from the session's [`ChannelTarget`]; [`SessionAuth::delegated`] moves it after an applied
/// update (R-C3-9).
#[derive(Debug)]
pub(crate) struct SessionAuth {
    node: NodeId,
    binding_generation: u64,
    credential_generation: u64,
    revoked_floor: Option<u64>,
    /// Key 13 as the session knows it.
    pub(crate) delegation_revision: u64,
    /// Key 11 as the session knows it.
    pub(crate) effective: Vec<ActionGroup>,
    last_stream: u64,
    last_seq: u64,
    seen: VecDeque<[u8; 16]>,
    seen_set: HashSet<[u8; 16]>,
}

impl SessionAuth {
    /// The view of the session over `t`.
    pub(crate) fn new(t: &ChannelTarget) -> Self {
        Self {
            node: t.node_id,
            binding_generation: t.g.get(),
            credential_generation: t.credential_generation.get(),
            revoked_floor: t.revoked_credential_floor,
            delegation_revision: t.delegation_revision,
            effective: t.delegated_actions.clone(),
            last_stream: 0,
            last_seq: 0,
            seen: VecDeque::new(),
            seen_set: HashSet::new(),
        }
    }

    /// A console `REQUEST` on `stream_id` (odd, the reader checked): strictly increasing per session.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE`: a protocol violation (`SESSION_ERROR`, then close).
    pub(crate) fn stream(&mut self, stream_id: u64) -> Result<(), ErrorCode> {
        if stream_id <= self.last_stream {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        self.last_stream = stream_id;
        Ok(())
    }

    /// The decoded request's `seq`: strictly increasing from 1 per session.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE`: a protocol violation (`SESSION_ERROR`, then close).
    pub(crate) fn seq(&mut self, req: &ChannelRequest) -> Result<(), ErrorCode> {
        if req.seq.get() <= self.last_seq {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        self.last_seq = req.seq.get();
        Ok(())
    }

    /// The §3.12 checks of `req`, received at `received`, at `now` (module doc).
    ///
    /// # Errors
    /// The refusal's code; nothing is dispatched.
    pub(crate) fn authorize(
        &mut self,
        req: &ChannelRequest,
        received: Instant,
        now: Instant,
    ) -> Result<ConsoleOp, ErrorCode> {
        // 2. target
        if req.target != self.node {
            return Err(con::CON_TARGET_MISMATCH);
        }
        // 3. generations, revision, revoked floor
        if req.binding_generation.get() != self.binding_generation
            || req.credential_generation.get() != self.credential_generation
            || req.delegation_revision != self.delegation_revision
        {
            return Err(con::CON_BINDING_STALE);
        }
        if self
            .revoked_floor
            .is_some_and(|f| self.credential_generation <= f)
        {
            return Err(con::CON_CREDENTIAL_REVOKED);
        }
        // 4. replay: the request ID is remembered once this check passes
        let id = *req.request_id.as_bytes();
        if !self.seen_set.insert(id) {
            return Err(con::CON_REPLAY_REJECTED);
        }
        self.seen.push_back(id);
        if self.seen.len() > SEEN_REQUEST_IDS
            && let Some(old) = self.seen.pop_front()
        {
            self.seen_set.remove(&old);
        }
        // 5. the local deadline
        if now > received + std::time::Duration::from_millis(req.ttl_ms) {
            return Err(con::CON_REQUEST_EXPIRED);
        }
        // 6. a card route by its compiled registry row, or a §3.13 console-originated op with its fixed group
        let name = match &req.op {
            ChannelOp::Named(name) => name,
            ChannelOp::Http { method, path, .. } => return self.route(req, *method, path),
        };
        if console_op_group(name) != Some(req.action_group) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 7. the effective set; R-C3-1: only con.delegation.update is exempt
        if name != DELEGATION_UPDATE_OP && !self.effective.contains(&req.action_group) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 9. every §3.13 op is a mutation
        if req.operation_key.is_none() {
            return Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED);
        }
        if name != DELEGATION_UPDATE_OP {
            return Ok(ConsoleOp::Unimplemented);
        }
        let BodyDescriptor::Inline(body) = &req.body else {
            return Err(err::ERR_MALFORMED_MESSAGE);
        };
        DelegationUpdate::decode(body)
            .map(ConsoleOp::DelegationUpdate)
            .map_err(|_| err::ERR_MALFORMED_MESSAGE)
    }

    /// §3.12 checks 6, 7 and 9 for a card route. The decision reads only the compiled `RouteSpec` the method and path
    /// resolve to, never anything else in the frame: a row that is node authority, `channel_delegable` and tagged with
    /// the request's group, in the effective set, passes; a cluster-authority row is `CON_AUTHORITY_MISMATCH`; anything
    /// else (no such route, a row that is not delegable, `/local/v1` and `/v1/recovery` rows included, another group,
    /// a group outside the effective set) is `CON_ACTION_NOT_DELEGATED`. Nothing is dispatched on a refusal.
    fn route(
        &self,
        req: &ChannelRequest,
        method: HttpMethod,
        path: &str,
    ) -> Result<ConsoleOp, ErrorCode> {
        // SEAM-23 INV-CON-14: only a compiled, node-authority, delegable row tagged with this group is served
        let Some((row, _)) = route::resolve(http_method(method), path) else {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        };
        if !row.authorities.node {
            return Err(con::CON_AUTHORITY_MISMATCH);
        }
        if !row.channel_delegable
            || row.channel_group.map(group_code) != Some(req.action_group.code())
        {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 7. the effective set
        if !self.effective.contains(&req.action_group) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 9. a mutation the row keys needs an operation key
        if row.idempotency == route::IdempotencyRule::Required && req.operation_key.is_none() {
            return Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED);
        }
        Ok(ConsoleOp::Route(row.operation.0))
    }

    /// R-C3-9: the session's checks use `a` from the next request on (call only once its batch is durable).
    pub(crate) fn delegated(&mut self, a: &DelegationAnswer) {
        self.delegation_revision = a.delegation_revision.get();
        self.effective.clone_from(&a.effective);
    }
}

/// The refusal RESPONSE of `request_id`: the code's own status and SEAM-20 `ErrorStatus` fields 1-4, no body.
pub(crate) fn refusal(request_id: RequestId, code: ErrorCode) -> ChannelResponse {
    let (status, error) = registry::lookup(code).map_or((500, None), |entry| {
        (
            http_status_for(entry),
            Some(ErrorStatus {
                code: code.get(),
                kind: u32::from(entry.kind().to_wire()),
                retry: u32::from(entry.retry().to_wire()),
                effect: u32::from(entry.effect().to_wire()),
                ..ErrorStatus::default()
            }),
        )
    });
    ChannelResponse {
        request_id,
        http_status: status,
        error,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
}

/// The 200 RESPONSE of `request_id` carrying `a`; `None` if it cannot be encoded.
pub(crate) fn answered(request_id: RequestId, a: &DelegationAnswer) -> Option<ChannelResponse> {
    Some(ChannelResponse {
        request_id,
        http_status: 200,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Inline(a.encode().ok()?),
        critical_keys: Vec::new(),
    })
}

fn codes(g: &[ActionGroup]) -> Vec<u8> {
    g.iter().map(|a| a.code()).collect()
}

/// Applies `con.delegation.update` `u` to `binding_id`, whose revision the request named `current` (module doc).
///
/// # Errors
/// `CON_BINDING_STALE` (the binding is no longer active or established, its revision moved, `proposed` is neither
/// current + 1 nor an exact replay); `ERR_INTERNAL` when the journal read, the encoder or the audit record fails,
/// with nothing journalled; the append's own code when the batch fails (`ERR_OUTCOME_UNKNOWN` for an fsync-class
/// failure, which may have left it durable: SEAM-20 INV-ERR-13).
pub(crate) fn update_delegation(
    store: &RenewStore,
    binding_id: ConsoleBindingId,
    current: u64,
    u: &DelegationUpdate,
) -> Result<DelegationAnswer, ErrorCode> {
    let mut journal = store.journal().lock().map_err(|_| err::ERR_INTERNAL)?;
    let folded = fold(journal.frames()).map_err(|_| err::ERR_INTERNAL)?;
    let node = journal.node_id().ok_or(err::ERR_INTERNAL)?;
    // §3.12 check 1, again under the lock
    let b = folded
        .binding(binding_id)
        .filter(|b| b.state == BindingState::Active)
        .ok_or(con::CON_BINDING_STALE)?;
    let e = b.established.as_ref().ok_or(con::CON_BINDING_STALE)?;
    if e.delegation_revision != current {
        return Err(con::CON_BINDING_STALE);
    }
    // the card-side ceiling bounds the console's approval (§3.5.3; R-C3-1)
    let effective: Vec<ActionGroup> = u
        .approval
        .iter()
        .copied()
        .filter(|g| b.card_ceiling.contains(g))
        .collect();
    let proposed = u.proposed_revision.get();
    let answer = |rev: u64| -> Result<DelegationAnswer, ErrorCode> {
        Ok(DelegationAnswer {
            effective: effective.clone(),
            delegation_revision: NonZeroU64::new(rev).ok_or(err::ERR_INTERNAL)?,
            critical_keys: Vec::new(),
        })
    };
    // R-C3-7: the exact replay of the update that produced the stored key 11 journals nothing
    if proposed == current {
        return if effective == e.delegated_actions {
            answer(current)
        } else {
            Err(con::CON_BINDING_STALE)
        };
    }
    // R-C3-4: exactly current + 1
    if Some(proposed) != current.checked_add(1) {
        return Err(con::CON_BINDING_STALE);
    }
    let updated = ConsoleBinding {
        established: Some(Established {
            delegated_actions: effective.clone(),
            delegation_revision: proposed,
            ..e.clone()
        }),
        ..b.clone()
    };
    let bytes = binding::encode_binding(&updated).map_err(|_| err::ERR_INTERNAL)?;
    let occurred_ns =
        i64::try_from(store.now_unix_ms().saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    // R-C3-8: the record and its audit go in one batch, or nothing does
    let audit = console_audit::delegation_updated_record(
        node,
        occurred_ns,
        &DelegationUpdated {
            binding_id: *binding_id.as_bytes(),
            binding_generation: b.binding_generation,
            from_revision: current,
            approval: codes(&u.approval),
            effective: codes(&effective),
        },
    )
    .map_err(|_| err::ERR_INTERNAL)?;
    journal
        .append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, bytes), audit])
        .map_err(|e| {
            // SEAM-20 INV-ERR-13: an fsync-class failure may leave the batch durable, so its outcome is unknown
            // (ERR_OUTCOME_UNKNOWN), never "nothing happened"; the console keeps the change pending (R-C3-2)
            tracing::warn!(from_revision = current, error = %e, "nvcc/1 delegation update not journalled");
            e.code(PersistPhase::Append)
        })?;
    tracing::info!(
        binding_id = %binding_id.to_text(),
        from_revision = current,
        to_revision = proposed,
        approval = ?codes(&u.approval),
        effective = ?codes(&effective),
        "nvcc/1 delegation updated"
    );
    answer(proposed)
}

/// The registry's method name for a channel method.
fn http_method(m: HttpMethod) -> &'static str {
    match m {
        HttpMethod::Get => "GET",
        HttpMethod::Head => "HEAD",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
    }
}

/// A registry channel group's SEAM-23 §3.5.3 code, the same number as `ActionGroup::code`.
fn group_code(g: route::ChannelGroup) -> u8 {
    match g {
        route::ChannelGroup::Observe => 1,
        route::ChannelGroup::Packages => 2,
        route::ChannelGroup::Installations => 3,
        route::ChannelGroup::CoreUpgrade => 4,
        route::ChannelGroup::NodeConfig => 5,
        route::ChannelGroup::ServiceOps => 6,
        route::ChannelGroup::Dev => 7,
        route::ChannelGroup::Transfer => 8,
    }
}
