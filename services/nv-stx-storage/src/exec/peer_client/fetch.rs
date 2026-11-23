//! S4.32 slice S4f: the COORDINATOR side of SEAM-08 §3.23 C4 `PEER` method 2 `FetchSource` (the holder is S2f's
//! [`crate::exec::peer_stage::fetch`]), for the GET of an erasure-coded stripe whose members sit on peer servers
//! (design §3.6 item 2: purpose `Read`). It is a callable API: the GET engine reaches it through
//! [`PeerMemberFetcher`], its `nv_stx_object_io::pipeline::ec_fetch::MemberFetcher`, and no product GET injects one
//! while the EC gate is closed (no cross-server stripe can be written on a product path; S5e wires it with the
//! dialler's streaming side).
//!
//! - [`fetch_records`] drives one fetch on one C4 stream ([`FetchCall`]): the REQUEST, the holder's non-terminal
//!   `FetchAccepted` checked against the records asked for ([`nv_stx_rpc::peer::validate_fetch_accepted`]), then the
//!   windows: the coordinator grants from its own SEAM-09 [`GrantLedger`] (the C4 session's 8 credits of 1 MiB), checks
//!   each `WindowPosted` (structure, CRC-32C, granted and at the next offset, inside one record at that record's next
//!   byte), releases it, and takes the holder's `StreamEnd` only for the declared total. Each record's bytes must then
//!   hash to the SHA-256 its descriptor states. Any refusal, transport failure or answer that does not check gives no
//!   bytes at all (never a partial record).
//! - [`PeerMemberFetcher`] fetches one stripe member per call from the holder its placement names, under a SEAM-14
//!   `PeerFetch` (kind 7) token its caller's kernel mints for exactly that holder, record, read generation and object
//!   generation, from the GET's own verified context (the namespace is the context's, never a placement's; SEAM-14
//!   INV-AUZ-31). The holder verifies the token and its own RecordOwner row before it reads a byte (S2f), so a member of
//!   another namespace or another object generation is never returned.

use std::sync::{Arc, Mutex};

use nv_stx_auth::capability::{FetchPurpose, SessionCapKey};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_format::locator::encode_locator;
use nv_stx_format::record::Tlv;
use nv_stx_object_io::pipeline::ec_fetch::{
    FetchFuture, FetchRefused, FetchedMember, MemberFetch, MemberFetcher,
};
use nv_stx_rpc::peer::{
    self, PEER_WINDOW, PEER_WINDOW_CREDITS, StageWindow, method, validate_fetch_accepted,
};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::envelope::Body as Req;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::proto::peer as pp;
use nv_stx_rpc::proto::response_envelope::Body as Resp;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::window::GrantLedger;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{InternalGenerationId, NodeId, RecordId};

use super::{CallError, PeerScope, envelope, sha256};

/// S4f PILOT [PROPOSED]: the budget of one fetch exchange (the REQUEST, and each grant or release), as the slot deadline's
/// fixed part (design §3.7 step 1: 2 s). (S5e) Each exchange is also cut to what is left of the GET's own deadline.
pub(crate) const FETCH_EXCHANGE_MS: u64 = 2_000;

/// What the holder answered one coordinator `StreamEvent` of a fetch (the holder's `FetchStep`, as the wire carries it).
#[derive(Debug)]
pub(crate) enum FetchReply {
    /// The holder's EVENTs, in order; with `end` the last one carried END_STREAM.
    Events {
        events: Vec<px::StreamEvent>,
        end: bool,
    },
    /// A terminal refusal RESPONSE: the fetch is over and no further byte comes.
    Refused(Box<proto::ResponseEnvelope>),
}

/// One Ready C4 session to a holder, able to keep a REQUEST's stream open (the initiator's end).
pub(crate) trait FetchCall {
    /// The holder's node, from its VERIFIED admission decision.
    fn peer_node(&self) -> NodeId;
    /// The session's capability key (SEAM-14 §3.15), which the coordinator kernel's `PeerFetch` issuer MACs under.
    fn cap_key(&self) -> &SessionCapKey;
    /// Opens a PEER stream with `env` as its REQUEST, left open (no END_STREAM), and returns the holder's first
    /// RESPONSE, within `deadline_ms`.
    ///
    /// # Errors
    /// [`CallError`] when no answer arrived.
    fn open_fetch(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError>;
    /// Sends `ev` on the open fetch's stream (END_STREAM with `end`) and returns what the holder answered it.
    ///
    /// # Errors
    /// [`CallError`] when no answer arrived.
    fn exchange(
        &mut self,
        ev: &px::StreamEvent,
        end: bool,
        deadline_ms: u64,
    ) -> Result<FetchReply, CallError>;
}

/// The coordinator's fetch sessions to its holder nodes. (S4.32 S5e, S4f review M1) A fetch TAKES its session out of
/// the connector and holds it alone for the whole exchange, with no lock held, then gives it back: the connector's lock
/// is held only to take or return a session, never across I/O, so a slow holder delays no fetch from another holder.
pub(crate) trait FetchConnector {
    /// A Ready session to `node`, opened if needed, taken out of the connector for one fetch. A second fetch to the
    /// same holder while one is out gets its own session (or the dial's error).
    ///
    /// # Errors
    /// [`CallError::OwnNode`] for the coordinator's own node; [`CallError::Unreachable`] when it cannot be opened.
    fn take_session(&mut self, node: NodeId) -> Result<Box<dyn FetchCall + Send>, CallError>;
    /// Returns a session [`Self::take_session`] gave out, after a fetch that left it usable.
    fn give_back(&mut self, node: NodeId, call: Box<dyn FetchCall + Send>);
    /// Forgets the session to `node` (after a failed fetch; its taken session is dropped, not given back), so the
    /// next use dials again.
    fn drop_session(&mut self, node: &NodeId);
}

/// (S4.32 S5e, S4f review M2) One exchange's budget: `exchange_ms`, cut to what is left of `until` (the GET's own
/// deadline); 0 when it has passed, and then nothing is sent.
fn step_ms(exchange_ms: u64, until: nv_stx_errors::Deadline) -> u64 {
    let left = until
        .remaining(std::time::Instant::now())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    exchange_ms.min(left)
}

/// One record fetched: its descriptor and its stored bytes, whole.
#[derive(Debug)]
pub(crate) struct Fetched {
    pub(crate) desc: pp::FetchedRecord,
    pub(crate) payload: Vec<u8>,
}

/// Why one fetch gave no bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// The session did not answer.
    Call(CallError),
    /// The holder refused (its status and SEAM-20 code).
    Refused(RpcStatus, u32),
    /// The holder's answer did not check out (logged with what).
    BadAnswer(&'static str),
}

impl FetchError {
    /// The SEAM-20 code a GET logs for it (never released to a client).
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            Self::Call(CallError::Deadline) => err::ERR_DEADLINE_EXCEEDED,
            Self::Call(CallError::Transport) => err::ERR_TRANSPORT_LOST,
            Self::Call(_) => err::ERR_DEPENDENCY_UNAVAILABLE,
            Self::Refused(_, code) => ErrorCode::from_wire(*code).unwrap_or(err::ERR_UNKNOWN_CODE),
            Self::BadAnswer(_) => err::ERR_MALFORMED_MESSAGE,
        }
    }
}

fn refusal(r: &proto::ResponseEnvelope) -> FetchError {
    FetchError::Refused(
        RpcStatus::from_wire(r.status).unwrap_or(RpcStatus::Failed),
        r.error.as_ref().map_or(0, |e| e.code),
    )
}

/// One fetch on `call`: `env` (a PEER `FetchSource` naming `asked`, in order) and its windows, every check of the module
/// doc made; each record's descriptor and stored bytes, in request order. Each exchange (the REQUEST, each grant and
/// each release) has `exchange_ms`, cut to what is left of `until` (S4.32 S5e: the GET's own deadline); once that has
/// passed nothing more is sent and the fetch fails as a deadline.
///
/// # Errors
/// [`FetchError`] for every outcome that is not every asked record, whole and checked; no bytes are returned then.
pub(crate) fn fetch_records(
    call: &mut dyn FetchCall,
    env: &proto::Envelope,
    asked: &[[u8; 16]],
    exchange_ms: u64,
    until: nv_stx_errors::Deadline,
) -> Result<Vec<Fetched>, FetchError> {
    let budget = || match step_ms(exchange_ms, until) {
        0 => Err(FetchError::Call(CallError::Deadline)),
        ms => Ok(ms),
    };
    let bad = |why: &'static str| {
        tracing::warn!(
            why,
            "C4 fetch: the holder's answer does not check out; no byte of it is used"
        );
        FetchError::BadAnswer(why)
    };
    let r = call.open_fetch(env, budget()?).map_err(FetchError::Call)?;
    let acc = match r.body {
        Some(Resp::FetchAccepted(ref a)) if r.status == RpcStatus::Ok.to_wire() => a.clone(),
        _ if r.status != RpcStatus::Ok.to_wire() => return Err(refusal(&r)),
        _ => return Err(bad("an OK answer without FetchAccepted")),
    };
    // SEAM-08 INV-RPC-31: the descriptors are the records asked for, in order, stored (never decoded) and bounded
    let total = validate_fetch_accepted(&acc, asked).map_err(|_| bad("FetchAccepted"))?;
    let mut ends = Vec::with_capacity(acc.records.len());
    let mut at = 0u64;
    for d in &acc.records {
        at = at
            .checked_add(d.stored_length)
            .ok_or_else(|| bad("stored lengths overflow"))?;
        ends.push(at);
    }
    let mut bufs: Vec<Vec<u8>> = acc
        .records
        .iter()
        .map(|d| Vec::with_capacity(usize::try_from(d.stored_length).unwrap_or(0)))
        .collect();
    // SEAM-09 INV-TR-15: the coordinator grants only from its own ledger, the C4 session's credits
    let mut ledger =
        GrantLedger::new(PEER_WINDOW, PEER_WINDOW_CREDITS).map_err(|_| bad("credit ledger"))?;
    let (mut received, mut unposted) = (0u64, 0u64);
    loop {
        let mut grants = Vec::new();
        while received.saturating_add(unposted) < total {
            let Ok(seq) = ledger.grant() else { break };
            unposted = unposted.saturating_add(1);
            grants.push(px::WindowGrantEntry {
                window_seq: seq,
                remote_window: Vec::new(),
            });
        }
        if grants.is_empty() {
            return Err(bad("the holder posts nothing for the windows granted"));
        }
        let grant = px::StreamEvent {
            event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
                grants,
            })),
        };
        let events = match call
            .exchange(&grant, false, budget()?)
            .map_err(FetchError::Call)?
        {
            FetchReply::Events { events, end: false } if !events.is_empty() => events,
            FetchReply::Refused(r) => return Err(refusal(&r)),
            FetchReply::Events { .. } => return Err(bad("no post for a grant, or an early end")),
        };
        let n = events.len();
        for (i, e) in events.iter().enumerate() {
            let Ok(StageWindow::Posted {
                seq,
                offset,
                bytes,
                crc32c,
            }) = peer::stage_window(e)
            else {
                return Err(bad("an event that is not a window post"));
            };
            if nv_stx_format::crc32c::crc32c(bytes) != crc32c {
                return Err(bad("a window's CRC-32C"));
            }
            let len = u32::try_from(bytes.len()).map_err(|_| bad("a window's length"))?;
            // SEAM-09 INV-TR-15: a granted, unposted window, at the next offset
            ledger
                .posted(seq, offset, len)
                .map_err(|_| bad("a window not granted, or not at the next offset"))?;
            // a window lies inside one record, at that record's next byte
            let rec = ends
                .iter()
                .position(|e| *e > offset)
                .ok_or_else(|| bad("a window past the declared records"))?;
            let (end, buf) = (
                ends.get(rec).copied().unwrap_or(0),
                bufs.get_mut(rec).ok_or_else(|| bad("record index"))?,
            );
            let stored = acc.records.get(rec).map_or(0, |d| d.stored_length);
            let start = end.saturating_sub(stored);
            if offset.saturating_add(u64::from(len)) > end
                || u64::try_from(buf.len()).ok() != Some(offset.saturating_sub(start))
            {
                return Err(bad("a window spans two records or skips bytes"));
            }
            buf.extend_from_slice(bytes);
            received = received.saturating_add(u64::from(len));
            unposted = unposted.saturating_sub(1);
            ledger
                .released(seq)
                .map_err(|_| bad("a window released twice"))?;
            let last = received == total && i.saturating_add(1) == n;
            let rel = px::StreamEvent {
                event: Some(px::stream_event::Event::WindowReleased(
                    px::WindowReleased { seq },
                )),
            };
            match call
                .exchange(&rel, last, budget()?)
                .map_err(FetchError::Call)?
            {
                FetchReply::Events { events, end: false } if events.is_empty() && !last => {}
                FetchReply::Events { events, end: true } if last => {
                    let [fin] = events.as_slice() else {
                        return Err(bad("the holder's end is not one StreamEnd"));
                    };
                    match peer::stage_window(fin) {
                        Ok(StageWindow::End { total_len }) if total_len == total => {}
                        _ => return Err(bad("the holder's StreamEnd total")),
                    }
                    let mut out = Vec::with_capacity(bufs.len());
                    for (desc, payload) in acc.records.iter().zip(bufs) {
                        // the coordinator's own oracle: the bytes received hash to the digest the holder stated
                        if u64::try_from(payload.len()).ok() != Some(desc.stored_length)
                            || sha256(&payload).as_slice() != desc.payload_sha256.as_slice()
                        {
                            return Err(bad("a record's bytes do not hash to its stated digest"));
                        }
                        out.push(Fetched {
                            desc: desc.clone(),
                            payload,
                        });
                    }
                    return Ok(out);
                }
                FetchReply::Refused(r) => return Err(refusal(&r)),
                FetchReply::Events { .. } => {
                    return Err(bad("the holder ended early, or not after the last release"));
                }
            }
        }
    }
}

/// What the coordinator kernel binds in one member's `PeerFetch` token (SEAM-14 kind 7): purpose `Read` for a GET,
/// (S4.32 S6e (a)) `Repair` for an EC rebuild's input.
pub(crate) struct FetchMint<'a> {
    /// The fetch's purpose, the one the envelope's `FetchSource` names (the holder verifies the two agree).
    pub(crate) purpose: FetchPurpose,
    /// The GET's kernel-minted context (its namespace is the token's).
    pub(crate) ctx: &'a RequestContext,
    /// The holder, and its C4 session's capability key.
    pub(crate) node: NodeId,
    pub(crate) cap_key: &'a SessionCapKey,
    /// The placement generation the holder was resolved under.
    pub(crate) read_generation: u64,
    /// The object generation the record was written under (the GET's pinned one).
    pub(crate) generation: InternalGenerationId,
    /// The one record.
    pub(crate) record_id: RecordId,
}

/// The host's issuer of one member's token: its kernel's `issue_peer_fetch`; `None` refuses (nothing is sent).
pub(crate) type FetchMinter = dyn Fn(&FetchMint<'_>) -> Option<Vec<u8>> + Send + Sync;
/// The PEER envelope scope of a GET's fetches, from the GET's verified context and its namespace authority view (the
/// context's type is never aliased: SEAM-01 INV-WS-40 checks its kernel-only constructors by name).
pub(crate) struct FetchScopeOf(pub(crate) Box<dyn Fn(&RequestContext) -> PeerScope + Send + Sync>);

/// The GET engine's [`MemberFetcher`] over a [`FetchConnector`]: one member per fetch.
///
/// (S4.32 S5e, S4f review M1) A fetch's blocking C4 exchange runs on the runtime's blocking threads
/// (`tokio::task::spawn_blocking`), never on the worker thread that polls the GET, and its session is taken out of the
/// connector for the exchange ([`FetchConnector::take_session`]), so no `std::sync` lock is held across I/O and a slow
/// holder holds up neither another GET nor a fetch from another holder.
pub(crate) struct PeerMemberFetcher<C> {
    shared: Arc<Shared<C>>,
}

struct Shared<C> {
    me: NodeId,
    conn: Mutex<C>,
    /// The placement generation every holder is resolved under (S4e's `PieceScope` reading; per holder in S5e).
    read_generation: u64,
    scope_of: FetchScopeOf,
    mint: Box<FetchMinter>,
    /// One exchange's budget before the GET's own deadline cuts it ([`FETCH_EXCHANGE_MS`]).
    exchange_ms: u64,
    /// (S4.32 S6e (a)) The purpose every fetch names: `Read` (a GET's, the default), or `Repair` (a rebuild's input,
    /// which the holder charges to its re-protection fetch budget, never a client GET's).
    purpose: FetchPurpose,
}

impl<C: FetchConnector + Send + 'static> PeerMemberFetcher<C> {
    /// A fetcher of node `me` over `conn`.
    pub(crate) fn new(
        me: NodeId,
        conn: C,
        read_generation: u64,
        scope_of: FetchScopeOf,
        mint: Box<FetchMinter>,
    ) -> Self {
        Self::with_exchange_ms(me, conn, read_generation, scope_of, mint, FETCH_EXCHANGE_MS)
    }

    /// [`Self::new`] with one exchange's budget `exchange_ms` in place of [`FETCH_EXCHANGE_MS`].
    pub(crate) fn with_exchange_ms(
        me: NodeId,
        conn: C,
        read_generation: u64,
        scope_of: FetchScopeOf,
        mint: Box<FetchMinter>,
        exchange_ms: u64,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                me,
                conn: Mutex::new(conn),
                read_generation,
                scope_of,
                mint,
                exchange_ms,
                purpose: FetchPurpose::Read,
            }),
        }
    }

    /// (S4.32 S6e (a)) This fetcher with every fetch naming `purpose` (`Repair` for an EC rebuild's input), in its
    /// envelope and in the token its minter is asked for. Called on a fresh fetcher, before any fetch shares it; one
    /// already shared keeps its purpose.
    pub(crate) fn with_purpose(mut self, purpose: FetchPurpose) -> Self {
        if let Some(s) = Arc::get_mut(&mut self.shared) {
            s.purpose = purpose;
        }
        self
    }
}

impl<C: FetchConnector> Shared<C> {
    /// Takes the session to `node` out of the connector (the lock is held for that only).
    fn take(&self, node: NodeId) -> Result<Box<dyn FetchCall + Send>, FetchError> {
        self.conn
            .lock()
            .map_err(|_| FetchError::BadAnswer("fetcher lock"))?
            .take_session(node)
            .map_err(FetchError::Call)
    }

    /// Ends a fetch on `call`: a session still usable (the fetch succeeded, or the holder refused it cleanly) goes
    /// back to the connector; any other is dropped and forgotten.
    fn end(&self, node: NodeId, call: Box<dyn FetchCall + Send>, usable: bool) {
        if let Ok(mut conn) = self.conn.lock() {
            if usable {
                conn.give_back(node, call);
            } else {
                drop(call);
                conn.drop_session(&node);
            }
        }
    }

    fn fetch_now(
        &self,
        ctx: &RequestContext,
        generation: &InternalGenerationId,
        m: &MemberFetch,
    ) -> Result<FetchedMember, FetchError> {
        // S4.32 S5e (S4f review M2): the fetch's budget respects the GET's own deadline; past it nothing is sent
        let until = ctx.deadline();
        if step_ms(self.exchange_ms, until) == 0 {
            return Err(FetchError::Call(CallError::Deadline));
        }
        let mut call = self.take(m.node)?;
        let out = self.fetch_on(&mut *call, ctx, generation, m, until);
        let usable = matches!(out, Ok(_) | Err(FetchError::Refused(..)));
        self.end(m.node, call, usable);
        out
    }

    fn fetch_on(
        &self,
        call: &mut dyn FetchCall,
        ctx: &RequestContext,
        generation: &InternalGenerationId,
        m: &MemberFetch,
        until: nv_stx_errors::Deadline,
    ) -> Result<FetchedMember, FetchError> {
        // the fetch is answered only by the node dialled (its verified admission, SEAM-08 §3.4), never another
        if call.peer_node() != m.node {
            return Err(FetchError::Call(CallError::Unreachable));
        }
        let token = (self.mint)(&FetchMint {
            purpose: self.purpose,
            ctx,
            node: m.node,
            cap_key: call.cap_key(),
            read_generation: self.read_generation,
            generation: *generation,
            record_id: m.record_id,
        })
        .ok_or(FetchError::BadAnswer("no PeerFetch token could be minted"))?;
        let locator = encode_locator(&m.locator)
            .map_err(|_| FetchError::BadAnswer("the placement's locator"))?;
        let mut scope = (self.scope_of.0)(ctx);
        // SEAM-14 INV-AUZ-31: the envelope names the GET context's namespace, the one the token binds
        let own = ctx.scope();
        scope.tenant = *own.tenant.as_bytes();
        scope.namespace = *own.namespace.as_bytes();
        // SEAM-08 INV-RPC-27: the envelope's relative budget is what the fetch may still spend, never a wall-clock time
        let budget_ms = step_ms(self.exchange_ms, until).max(1);
        let mut env = envelope(
            &scope,
            method::FETCH_SOURCE,
            budget_ms,
            Req::FetchSource(pp::FetchSource {
                // SEAM-08 INV-RPC-36: the purpose the token binds; a rebuild's (`Repair`) is charged to the holder's
                // re-protection fetch budget, never a client GET's
                purpose: u32::from(self.purpose.code()),
                read_generation: self.read_generation,
                capability: token,
                records: vec![pp::FetchRecordRef {
                    record_id: m.record_id.as_bytes().to_vec(),
                    security_domain: m.security_domain.as_bytes().to_vec(),
                    locator: locator.to_vec(),
                }],
                generation: generation.as_bytes().to_vec(),
            }),
        );
        // a fetch opens no commit (SEAM-08 §3.23)
        if let Some(ids) = env.ids.as_mut() {
            ids.commit_id.clear();
        }
        let got = fetch_records(
            call,
            &env,
            &[*m.record_id.as_bytes()],
            self.exchange_ms,
            until,
        )?;
        let [one] =
            <[Fetched; 1]>::try_from(got).map_err(|_| FetchError::BadAnswer("not one record"))?;
        if u64::try_from(one.payload.len()).ok() != Some(m.span) {
            return Err(FetchError::BadAnswer("the record's span"));
        }
        Ok(FetchedMember {
            record_id: <[u8; 16]>::try_from(one.desc.record_id.as_slice())
                .map_err(|_| FetchError::BadAnswer("record id"))?,
            kind: u16::try_from(one.desc.kind).map_err(|_| FetchError::BadAnswer("kind"))?,
            tlvs: one
                .desc
                .tlvs
                .iter()
                .map(|t| {
                    Some(Tlv {
                        typ: u16::try_from(t.typ).ok()?,
                        flags: u16::try_from(t.flags).ok()?,
                        value: t.value.clone(),
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(FetchError::BadAnswer("a TLV"))?,
            payload: one.payload,
        })
    }
}

impl<C: FetchConnector + Send + 'static> MemberFetcher for PeerMemberFetcher<C> {
    fn is_self(&self, node: &NodeId) -> bool {
        *node == self.shared.me
    }

    fn fetch<'a>(
        &'a self,
        ctx: &'a RequestContext,
        generation: &'a InternalGenerationId,
        member: &'a MemberFetch,
    ) -> FetchFuture<'a> {
        let (shared, ctx, generation, member) =
            (Arc::clone(&self.shared), ctx.clone(), *generation, *member);
        let refused = move |e: FetchError| {
            tracing::warn!(
                holder = ?member.node,
                error = ?e,
                "C4 fetch of a stripe member failed; the GET decodes it from the stripe or ends"
            );
            FetchRefused(e.code())
        };
        // S4.32 S5e (S4f review M1): the blocking exchange runs on a blocking thread, never on the worker polling the
        // GET; nothing is run at all until the future is polled
        Box::pin(async move {
            let run = move || shared.fetch_now(&ctx, &generation, &member);
            let out = match tokio::runtime::Handle::try_current() {
                Ok(h) => h
                    .spawn_blocking(run)
                    .await
                    .unwrap_or(Err(FetchError::BadAnswer(
                        "the fetch's blocking task ended",
                    ))),
                // no runtime (a caller outside tokio): its own thread is the only one to block
                Err(_) => run(),
            };
            out.map_err(refused)
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::time::{Duration, Instant};

    use nv_stx_errors::Deadline;

    use super::*;

    /// A session that must not be used: every call panics.
    struct NeverCalled;

    impl FetchCall for NeverCalled {
        fn peer_node(&self) -> NodeId {
            panic!("not asked")
        }
        fn cap_key(&self) -> &SessionCapKey {
            panic!("not asked")
        }
        fn open_fetch(
            &mut self,
            _: &proto::Envelope,
            _: u64,
        ) -> Result<proto::ResponseEnvelope, CallError> {
            panic!("a REQUEST sent past the GET's deadline")
        }
        fn exchange(
            &mut self,
            _: &px::StreamEvent,
            _: bool,
            _: u64,
        ) -> Result<FetchReply, CallError> {
            panic!("an exchange past the GET's deadline")
        }
    }

    /// S4.32 S5e, must-fix 4 (S4f review M2), the deadline half: each exchange's budget is [`FETCH_EXCHANGE_MS`] cut to
    /// what is left of the GET's own deadline; past that deadline a fetch sends nothing and fails as a deadline.
    #[test]
    fn s432_s5e_m4_the_fetch_budget_respects_the_gets_deadline() {
        let now = Instant::now();
        let gone = Deadline::after(now, Duration::ZERO);
        assert_eq!(step_ms(FETCH_EXCHANGE_MS, gone), 0);
        let short = step_ms(
            FETCH_EXCHANGE_MS,
            Deadline::after(now, Duration::from_millis(300)),
        );
        assert!(short > 0 && short <= 300, "{short}");
        let long = Deadline::after(now, Duration::from_secs(60));
        assert_eq!(step_ms(FETCH_EXCHANGE_MS, long), FETCH_EXCHANGE_MS);
        let env = proto::Envelope::default();
        assert_eq!(
            fetch_records(&mut NeverCalled, &env, &[[1; 16]], FETCH_EXCHANGE_MS, gone).unwrap_err(),
            FetchError::Call(CallError::Deadline)
        );
    }
}
