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
//!   6. the op is a §3.13 console-originated named operation, or a `dev.*` op this card serves, carrying its fixed
//!      group, or (WP-D1-02 E1) a node route the SEAM-17 registry marks `channel_delegable` with exactly the request's
//!      `action_group` and no query (`CON_ACTION_NOT_DELEGATED`; a cluster-only route is `CON_AUTHORITY_MISMATCH`). A
//!      `dev.*` op also needs `channel.dev` negotiated on this session AND the binding's own `console_role` (`0x8021`
//!      key 16) `pdk` (nv-stx3's T6c ruling; never the role a HELLO_ACK claims). A node route in the `dev` group needs
//!      the same gate (fail closed); a `dev_only` node route is never dispatched as a route
//!      (`CON_ACTION_NOT_DELEGATED`);
//!   7. the group is in the effective delegated set (`CON_ACTION_NOT_DELEGATED`), except `con.delegation.update`, the
//!      op that sets that set (R-C3-1);
//!   8. a `dev.*` op's development binding (key 14): `node_id` is this card (`CON_TARGET_MISMATCH`), its binding
//!      generation is the request's key 4 (`CON_BINDING_STALE`), the node is in `Development` at that
//!      `development_epoch` now (`CON_MODE_EPOCH_STALE`), and the deadline, receipt + min(key 12, key 14.7), has not
//!      passed (`CON_REQUEST_EXPIRED`); a grant is not needed by any op served yet. A node route in the `dev` group
//!      carries no key 14, so it needs the node in `Development` at the epoch its session's HELLO carried
//!      (`CON_MODE_EPOCH_STALE`);
//!   9. a mutation carries an `operation_key` (`ERR_IDEMPOTENCY_KEY_REQUIRED`): every §3.13 op, and every node route
//!      other than `GET` and `HEAD`; a `dev.*` read is exempt, and a key it carries is ignored.
//!
//!   A node route that passes is dispatched by [`super::dispatch`] (step 10) as the binding's console delegate. Its
//!   refusal is [`route_refusal`]: an unknown outcome carries `ReconcileRef::ChannelOperation`, converted from the
//!   route's own idempotency reference over the `operation_key` (nv-stx3's SEAM-23 ruling R33); no other refusal
//!   carries a reference.
//!
//!   `con.desired_state.put` (WP-D1-01 T5) also needs `channel.desired-state-receipt` negotiated on this session
//!   (check 6, `CON_ACTION_NOT_DELEGATED` otherwise) and is served by [`super::desired::accept_receipt`];
//!   `con.transfer.offer` passes the checks and is answered `ERR_UNSUPPORTED`: its handler is later work. The `dev.*`
//!   ops are [`super::dev::DEV_OPS`].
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
    AllowedHeader, BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse,
    DELEGATION_UPDATE_OP, DESIRED_STATE_PUT_OP, DEV_OP_PREFIX, DelegationAnswer, DelegationUpdate,
    HttpMethod, console_op_group,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_console_proto::receipt::DesiredStatePut;
use nv_stx_errors::map::problem::{ProblemReconcile, http_status_for};
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{Effect, ErrorCode, ReconcileRef, con, err, registry};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_mgmt_api::route::{self, ChannelGroup};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, NodeId, RequestId};
use tokio::time::Instant;

use super::dev::{self, DevOp};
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
    /// `con.desired_state.put` with its decoded body (the receipt is verified by its handler, WP-D1-01 T5).
    DesiredStatePut(DesiredStatePut),
    /// A listed `dev.*` operation (WP-D1-01 T6c).
    Dev(&'static DevOp),
    /// A §3.13 operation this card has no handler for yet (`ERR_UNSUPPORTED`).
    Unimplemented,
    /// A channel-delegable node route (WP-D1-02 E1), dispatched by [`super::dispatch::http`].
    Http(HttpCall),
}

/// A node route call that passed the §3.12 checks: the route's method and path, the request's `operation_key` (the
/// route's `Idempotency-Key`), its allowlisted headers (plus key 10 `expected_revision` as `if-match`, S2.2 task 5b)
/// and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpCall {
    pub(crate) method: &'static str,
    pub(crate) path: String,
    /// The request's `action_group` (checks 6 and 7 passed for it); dispatch checks that the route's own group
    /// (SEAM-17 §3.14 `ByArtifactKind` for the uploads) is this one.
    pub(crate) group: ActionGroup,
    pub(crate) operation_key: Option<String>,
    /// Lowercase names (the request's key-11 allowlist).
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// The console-proto group of a SEAM-17 registry group (the same §3.25 table).
const fn proto_group(g: ChannelGroup) -> ActionGroup {
    match g {
        ChannelGroup::Observe => ActionGroup::Observe,
        ChannelGroup::Packages => ActionGroup::Packages,
        ChannelGroup::Installations => ActionGroup::Installations,
        ChannelGroup::CoreUpgrade => ActionGroup::CoreUpgrade,
        ChannelGroup::NodeConfig => ActionGroup::NodeConfig,
        ChannelGroup::ServiceOps => ActionGroup::ServiceOps,
        ChannelGroup::Dev => ActionGroup::Dev,
        ChannelGroup::Transfer => ActionGroup::Transfer,
    }
}

/// Check 6 for a node route `row` requested under `group`. The row must be channel-delegable, not `dev_only`, and
/// under exactly that group. An upload or a staged-artifact removal (`uploads`: a route whose group follows the
/// artifact kind) may also go under `core_upgrade`. A `dev`-group row additionally
/// needs `dev`, meaning `channel.dev` negotiated on a `pdk` binding: the gate a `dev.*` named op passes, applied fail
/// closed.
pub(crate) fn node_route_delegable(
    row: &route::RouteSpec,
    group: ActionGroup,
    uploads: bool,
    dev: bool,
) -> bool {
    let group_ok = row.channel_group.map(proto_group) == Some(group)
        || (uploads && group == ActionGroup::CoreUpgrade);
    let dev_ok = dev || row.channel_group != Some(ChannelGroup::Dev);
    row.channel_delegable && !row.dev_only && group_ok && dev_ok
}

/// Check 8 for a `dev`-group node route. The node's `mode` must be `Development` at `session_epoch`, the epoch its
/// session's HELLO carried. An HTTP op carries no key 14 (the decoder refuses one), so the session's epoch stands in
/// for the binding's. Production, or a development epoch entered after the session opened, is
/// `CON_MODE_EPOCH_STALE`.
pub(crate) fn dev_route_mode_ok(mode: (ModeCode, u64), session_epoch: u64) -> bool {
    mode.0 == ModeCode::Development && mode.1 == session_epoch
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
    /// `channel.dev` negotiated on this session and the binding's own role `pdk` (check 6, T6c).
    dev: bool,
    /// `channel.desired-state-receipt` negotiated on this session (check 6, WP-D1-01 T5).
    receipts: bool,
    /// HELLO key 13, the development epoch this session was opened at. A dev-group node route carries no key 14,
    /// so this stands in for the binding's epoch at check 8.
    session_epoch: u64,
    last_stream: u64,
    last_seq: u64,
    seen: VecDeque<[u8; 16]>,
    seen_set: HashSet<[u8; 16]>,
}

impl SessionAuth {
    /// The view of the session over `t`; `dev_enabled` is whether its HELLO_ACK enabled `channel.dev`.
    pub(crate) fn new(t: &ChannelTarget, dev_enabled: bool) -> Self {
        Self {
            dev: dev_enabled && t.console_role == binding::ConsoleRole::Pdk,
            receipts: false,
            session_epoch: t.development_epoch.get(),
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

    /// The view with `channel.desired-state-receipt` negotiated (`true`) or not on this session (WP-D1-01 T5).
    pub(crate) fn with_receipts(mut self, negotiated: bool) -> Self {
        self.receipts = negotiated;
        self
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

    /// The §3.12 checks of `req`, received at `received`, at `now`, with the node's `mode` and development epoch as
    /// they are now (module doc).
    ///
    /// # Errors
    /// The refusal's code; nothing is dispatched.
    pub(crate) fn authorize(
        &mut self,
        req: &ChannelRequest,
        received: Instant,
        now: Instant,
        mode: (ModeCode, u64),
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
        // 6. a node route (WP-D1-02 E1): a registry row, node authority, channel-delegable under exactly this group
        if let ChannelOp::Http {
            method,
            path,
            query,
        } = &req.op
        {
            // no delegable route takes a query
            if query.is_some() {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let Some((row, _)) = route::resolve(method.name(), path) else {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            };
            if !row.authorities.node {
                return Err(con::CON_AUTHORITY_MISMATCH);
            }
            // the uploads' group follows the artifact kind (SEAM-17 §3.14 ByArtifactKind): `core` → core_upgrade and
            // every other kind → the registry's packages; dispatch checks the kind against the request's group. S2.2
            // task 5c (nv-stx6's ruling 5c-2): so does the staged-artifact removal's (`core` → core_upgrade, every
            // other kind → the registry's installations)
            let uploads = path == UPLOADS_PATH
                || path.starts_with(&format!("{UPLOADS_PATH}/"))
                || crate::mgmt::package::staged_remove::is_route(method.name(), path);
            if !node_route_delegable(row, req.action_group, uploads, self.dev) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // 7. the effective set
            if !self.effective.contains(&req.action_group) {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            // 8. a dev-group route: the node in development mode at this session's epoch (fail closed)
            if row.channel_group == Some(ChannelGroup::Dev)
                && !dev_route_mode_ok(mode, self.session_epoch)
            {
                return Err(con::CON_MODE_EPOCH_STALE);
            }
            // 9. a mutation needs its operation key
            let read = matches!(method, HttpMethod::Get | HttpMethod::Head);
            if !read && req.operation_key.is_none() {
                return Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED);
            }
            let mut headers: Vec<(String, String)> = req
                .headers
                .iter()
                .map(|(h, v)| (h.name().to_owned(), v.clone()))
                .collect();
            // S2.2 task 5b: key 10 is the route's If-Match (key 11's allowlist has no if-match, so it is the only one);
            // a route that takes a precondition compares it to its revision, every other route ignores it
            if let Some(r) = &req.expected_revision {
                headers.push(("if-match".to_owned(), r.clone()));
            }
            return Ok(ConsoleOp::Http(HttpCall {
                method: method.name(),
                path: path.clone(),
                group: req.action_group,
                operation_key: req.operation_key.clone(),
                headers,
                body: req.body.bytes().to_vec(),
            }));
        }
        // 6. a §3.13 console-originated op or a served dev.* op, with its fixed group; dev.* only with channel.dev on a
        //    pdk binding
        let ChannelOp::Named(name) = &req.op else {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        };
        if console_op_group(name) != Some(req.action_group) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        let dev_op = name.starts_with(DEV_OP_PREFIX);
        if dev_op && !self.dev {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // T5: a receipt only on a session that negotiated channel.desired-state-receipt
        if name == DESIRED_STATE_PUT_OP && !self.receipts {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 7. the effective set; R-C3-1: only con.delegation.update is exempt
        if name != DELEGATION_UPDATE_OP && !self.effective.contains(&req.action_group) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        // 8. a dev.* op's development binding (the decoder made key 14 present exactly for one)
        if dev_op {
            let Some(d) = &req.dev else {
                return Err(err::ERR_MALFORMED_MESSAGE);
            };
            if d.node_id != self.node {
                return Err(con::CON_TARGET_MISMATCH);
            }
            if d.binding_generation != req.binding_generation {
                return Err(con::CON_BINDING_STALE);
            }
            if mode.0 != ModeCode::Development || d.development_epoch.get() != mode.1 {
                return Err(con::CON_MODE_EPOCH_STALE);
            }
            if now > received + std::time::Duration::from_millis(req.ttl_ms.min(d.ttl_ms)) {
                return Err(con::CON_REQUEST_EXPIRED);
            }
        }
        let served = if dev_op { dev::lookup(name) } else { None };
        // 9. a mutation carries an operation_key; a dev.* read is exempt and a key it carries is ignored
        if !served.is_some_and(|o| o.read) && req.operation_key.is_none() {
            return Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED);
        }
        if let Some(op) = served {
            return Ok(ConsoleOp::Dev(op));
        }
        if name == DESIRED_STATE_PUT_OP {
            let BodyDescriptor::Inline(body) = &req.body else {
                return Err(err::ERR_MALFORMED_MESSAGE);
            };
            return DesiredStatePut::decode(body)
                .map(ConsoleOp::DesiredStatePut)
                .map_err(|_| err::ERR_MALFORMED_MESSAGE);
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

/// The refusal RESPONSE of `request_id` for a delegated node route's refusal (step 10, every route through
/// [`super::dispatch`]): [`refusal`]'s fields, plus the channel's reconcile reference when the outcome is unknown
/// (nv-stx3's SEAM-23 ruling R33, SEAM-20 co-owner agreeing): see [`channel_reconcile`].
pub(crate) fn route_refusal(
    request_id: RequestId,
    code: ErrorCode,
    reconcile: Option<&ProblemReconcile>,
    artifact: Option<&ArtifactDigest>,
) -> ChannelResponse {
    let mut r = refusal(request_id, code);
    if let Some(e) = r.error.as_mut() {
        e.reconcile = channel_reconcile(request_id, code, reconcile, artifact).map(|c| c.to_wire());
    }
    r
}

/// The channel's reconcile reference for a route's refusal `code` that carried `reconcile` (ruling R33):
///
/// - only when `code`'s effect is `unknown`; a known-outcome refusal carries none (rule 4);
/// - only from the route's own `idempotency` reference, whose key is the request's `operation_key` (dispatch passes
///   it as the route's `Idempotency-Key`): it becomes SEAM-20 `ReconcileRef::ChannelOperation` (wire kind 6) with
///   the SAME fingerprint, never recomputed and never rendered from the key alone (rules 1, 2);
/// - `artifact_digest` is the one artifact digest the request names, when it names one (rule 3).
///
/// Any other reference kind (a `request` one names the `request_id`, which R33 forbids as the channel identity) gives
/// none, logged.
fn channel_reconcile(
    request_id: RequestId,
    code: ErrorCode,
    reconcile: Option<&ProblemReconcile>,
    artifact: Option<&ArtifactDigest>,
) -> Option<ReconcileRef> {
    if registry::lookup(code)?.effect() != Effect::Unknown {
        return None;
    }
    let r = reconcile?;
    let Some(key_fingerprint) = r.idempotency_fingerprint() else {
        tracing::warn!(
            request_id = %request_id.to_text(),
            reconcile_kind = ?r.kind,
            "console channel: a delegated route's outcome is unknown and its reference has no channel form"
        );
        return None;
    };
    // SEAM-20 INV-ERR-13: the unknown effect travels with the operation_key's reference; the key itself is never logged
    tracing::warn!(
        request_id = %request_id.to_text(),
        idem_fp = %r.id,
        "console channel: a delegated route's outcome is unknown; reconcile by re-issuing the same operation_key"
    );
    Some(ReconcileRef::ChannelOperation {
        key_fingerprint,
        artifact_digest: artifact.map(|d| *d.as_bytes()),
    })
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

/// The 200 RESPONSE of `request_id` with no body: a `con.desired_state.put` the card accepted (§3.15.3, "an ordinary
/// `RESPONSE`").
pub(crate) fn receipt_accepted(request_id: RequestId) -> ChannelResponse {
    ChannelResponse {
        request_id,
        http_status: 200,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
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
