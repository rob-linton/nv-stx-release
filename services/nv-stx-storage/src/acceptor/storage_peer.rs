//! S4.32 slice S4: the Storage-role HELLO admission on `storage.rpc` (SEAM-08 §3.1 C4, SEAM-12 E-08), so a real
//! storage-to-storage session reaches S2's C4 target ([`crate::exec::peer_stage`]).
//!
//! A HELLO whose role is `Storage` opens a C4 session only when all of these hold, first failure wins:
//!
//! 1. the process was given its admitted storage peers ([`StoragePeers`], [`super::ProcessCtx::with_storage_peers`]);
//!    a product start sets none in this slice, so such a HELLO is refused `ID_ROLE_MISMATCH` exactly as before;
//! 2. it arrived over the mTLS listener (E-08 is a remote plane; `rpc.sock` is the local lb's);
//! 3. SEAM-13 §3.15a checks 1-4 as for an lb, with role `Storage`: the TLS chain to storage's own bundle (clientAuth),
//!    the decision under the bundle's admission members bound to that leaf, its role `Storage`, the HELLO
//!    `admission_ref` naming it; and the TLS leaf's identity and admission URIs naming that node and admission;
//! 4. the node the verified decision names is one of the admitted peers, which come from the bed source or catalog
//!    (`holders[]`), never from the peer's own claim (nv-stx3's §8 condition);
//! 5. the negotiation agrees bit 6 `peer.protect-v1`, which this side requires.
//!
//! The HELLO_ACK carries no permit key (SEAM-08 §3.6 rule 14: only an lb initiator gets one), no chain and no key
//! share (mTLS), and no payload transport (the records ride inline under the declared compat profile). The C4
//! capability key is the TLS exporter `EXPORTER-nv-stx-capability-v1` over both nonces, as on an lb mTLS session. The
//! Ready session serves PEER only; every other service is `METHOD_UNSUPPORTED`.
//!
//! **EVENT routing (S4.32 S2f round 2, item 5; the SEAM-08 owner's).** A PEER answer is terminal (END_STREAM) except
//! the two that open windows ([`crate::exec::peer_stage::opens_windows`]): a windowed stage's `StageAccepted` and a
//! fetch's `FetchAccepted` are sent with the stream left open. A coordinator `EVENT` the session machine accepted (its
//! stream open, its credit spent; an EVENT on a stream the session never opened ends the session in the machine) goes
//! to the target with THIS session's state and its own stream id ([`PeerServe::event`]), which routes it to the
//! fetch or windowed stage that stream opened, or refuses it touching nothing. Its credit goes back at once. The
//! target's EVENTs and its terminal RESPONSE go out on that stream, in order, through one per-session queue that
//! waits for event credit; a frame for a stream whose local half is already closed is dropped (logged), never sent.
//! REQUESTs of every method take the path they took before; only the two non-terminal answers leave the stream open.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S4: the product start wires StoragePeers with S5; until then only tests set them"
    )
)]

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::SessionCapKey;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{END_STREAM, FrameHeader, FrameType, HARD_MAX_FRAME_BODY};
use nv_stx_rpc::hello::{self, LocalHello, ValidHello};
use nv_stx_rpc::machine::{GoAwayReason, LocalError};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::session::{Limits, Offer, Versions};
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;
use prost::Message;

use super::session_budget::BudgetRole;
use super::tcp::TlsFacts;
use super::{
    Conn, INITIAL_EVENT_CREDITS, KEY_NAME, MAX_STREAMS, ProcessCtx, Recv, Refusal, STORAGE_ROLE,
    Wire, answer_unsupported, hello_refusal, id_refusal, internal, role_mismatch, send_meta,
    verify_role_credentials,
};
use crate::exec::peer_stage::{PeerSession, PeerStep, PeerTarget, StageHost, opens_windows};

/// This node's C4 target as the session thread calls it (one PEER request on its stream, its answer).
pub(crate) trait PeerServe: Send + Sync {
    fn serve(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope;
    /// S2f r2 (5): one coordinator `StreamEvent` on `stream` of `session` (the stream it arrived on, never one it
    /// names), routed to the fetch or windowed stage that stream of this session opened.
    fn event(&self, session: &mut PeerSession, stream: u64, ev: &px::StreamEvent) -> PeerStep;
    /// The session ended: a windowed stage it left in flight (S2b) is abandoned and its reservation freed, and
    /// (S5.6-3a-R1) its C4 peer budget charge is released at once, never twice (the session's drop then releases
    /// nothing).
    fn end(&self, session: &mut PeerSession);
}

/// S2's async target on a runtime the session thread blocks on (session threads are plain threads, never runtime
/// workers).
pub(crate) struct BlockingTarget<H> {
    pub(crate) target: PeerTarget<H>,
    pub(crate) rt: tokio::runtime::Handle,
}

impl<H: StageHost> PeerServe for BlockingTarget<H> {
    fn serve(
        &self,
        session: &mut PeerSession,
        stream: u64,
        env: &proto::Envelope,
    ) -> proto::ResponseEnvelope {
        self.rt.block_on(self.target.serve_on(session, stream, env))
    }

    fn event(&self, session: &mut PeerSession, stream: u64, ev: &px::StreamEvent) -> PeerStep {
        self.rt
            .block_on(self.target.on_stream_event(session, stream, ev))
    }

    fn end(&self, session: &mut PeerSession) {
        self.target.end_session(session);
    }
}

/// The storage peers this node admits to C4, and its target.
pub(crate) struct StoragePeers {
    /// The peer nodes the bed source or catalog names (`holders[]`), never a peer's claim.
    admitted: Vec<NodeId>,
    target: Arc<dyn PeerServe>,
}

impl StoragePeers {
    /// `admitted` from the bed source or catalog; `target` this node's C4 target.
    pub(crate) fn new(admitted: Vec<NodeId>, target: Arc<dyn PeerServe>) -> Self {
        Self { admitted, target }
    }

    /// Whether `node` is an admitted storage peer.
    pub(crate) fn admits(&self, node: &NodeId) -> bool {
        self.admitted.contains(node)
    }

    /// How many distinct storage peers are admitted (S5.6-3a-R1: the C4 session budget is 2 per peer, at most 16).
    pub(crate) fn admitted_count(&self) -> usize {
        let mut nodes: Vec<&NodeId> = Vec::with_capacity(self.admitted.len());
        for n in &self.admitted {
            if !nodes.contains(&n) {
                nodes.push(n);
            }
        }
        nodes.len()
    }
}

/// A Ready C4 session's state at the acceptor.
pub(super) struct ReadyPeer {
    /// S5.6-3a-R1: holds the session's C4 peer budget charge, released by [`PeerServe::end`].
    session: PeerSession,
    /// S2f r2 (5): the target's frames not yet sent, in order (an EVENT waits here for its stream's event credit).
    /// Empty, and never allocated, on a session that runs no windowed operation.
    out: VecDeque<Out>,
}

/// One frame the target asked to send on a C4 stream.
enum Out {
    /// An EVENT; `end` sends it with END_STREAM and closes our half.
    Event {
        stream: u64,
        ev: Box<px::StreamEvent>,
        end: bool,
    },
    /// A terminal RESPONSE (END_STREAM).
    Response {
        stream: u64,
        resp: Box<proto::ResponseEnvelope>,
    },
}

/// The offer on a C4 session, either side: core and bit 6, both required; the hard frame cap (the §3.3 bound keeps
/// each REQUEST at 64 KiB in the machine).
pub(crate) fn peer_hello() -> Option<LocalHello> {
    let both = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::PEER_PROTECT_V1);
    Some(LocalHello {
        role: ServiceRole::Storage,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(both, both).ok()?,
        limits: Limits {
            max_frame_body: HARD_MAX_FRAME_BODY,
            max_streams: MAX_STREAMS,
            initial_event_credits: INITIAL_EVENT_CREDITS,
        },
    })
}

/// A verified storage peer: its leaf's SPKI, its transcript endpoint and its node, all from the verified decision.
struct VerifiedStorage {
    spki: Vec<u8>,
    endpoint: Endpoint,
    node: NodeId,
}

/// Checks 3 and 4 of the module doc on a Storage-role HELLO over mTLS.
fn verify_storage(
    vh: &ValidHello,
    f: &TlsFacts,
    ctx: &ProcessCtx,
    peers: &StoragePeers,
) -> Result<VerifiedStorage, Refusal> {
    // SEAM-13 INV-ID-57: check 3's HELLO half, the HELLO role is Storage
    if vh.role != ServiceRole::Storage {
        return Err(role_mismatch());
    }
    let (spki, v) = verify_role_credentials(
        &ctx.ident,
        &f.peer_chain,
        &vh.admission_result,
        STORAGE_ROLE,
    )?;
    let c = &v.decision.common;
    let r = &vh.admission_ref;
    // SEAM-13 INV-ID-57: check 4, the HELLO admission_ref names that decision
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node.as_bytes() != &c.node_id
    {
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    let node = NodeId::from_bytes(c.node_id).map_err(|_| id_refusal(IdCode::AdmissionMissing))?;
    // S5.6-3a: the TLS leaf names the node and admission of the verified decision, role storage
    let leaf = f
        .peer_chain
        .first()
        .ok_or_else(|| id_refusal(IdCode::CertChainInvalid))?;
    let uri = names::svc_uri_of(leaf).map_err(id_refusal)?;
    let admission = names::admission_uri_of(leaf).map_err(id_refusal)?;
    if uri.node() != node
        || uri.role() != ServiceRole::Storage
        || admission.as_bytes() != &c.admission_id
    {
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    // SEAM-13 INV-ID-57: the peer is one the bed source or catalog admits, never a node by its own claim
    if !peers.admits(&node) {
        tracing::warn!(
            peer = ?node,
            "C4 storage peer refused: its node is not an admitted storage peer of this cluster"
        );
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    Ok(VerifiedStorage {
        spki,
        endpoint: Endpoint {
            node_id: c.node_id,
            role: STORAGE_ROLE,
            instance_generation: vh.instance.generation.get(),
        },
        node,
    })
}

/// HELLO (already validated) → HELLO_ACK → HELLO_FINISH for a storage peer over mTLS. `None` after a refusal (sent).
pub(super) fn handshake_storage<S: Wire>(
    conn: &mut Conn<S>,
    ctx: &ProcessCtx,
    vh: &ValidHello,
    f: &TlsFacts,
    peers: &StoragePeers,
    stop: &AtomicBool,
) -> Option<ReadyPeer> {
    let ident = &ctx.ident;
    let peer = match verify_storage(vh, f, ctx, peers) {
        Ok(p) => p,
        Err(r) => {
            conn.refuse(r, "storage peer identity");
            return None;
        }
    };
    // S5.6-3a-R1 (SEAM-08 INV-RPC-16): charged to the C4 peer budget (and its node's 2) by the verified role, before
    // HELLO_ACK; a full budget closes the session as the accept-level cap does, and never borrows an lb slot
    let charge = ctx.budget.admit(BudgetRole::Peer, peer.node)?;
    let Some(ours) = peer_hello() else {
        conn.refuse(internal(), "local offer");
        return None;
    };
    let negotiated = match hello::negotiate_hello(&ours, vh) {
        Ok(n) => n,
        Err(e) => {
            conn.refuse(hello_refusal(e), "negotiation");
            return None;
        }
    };
    let rng = SystemRandom::new();
    let mut nonce = [0u8; hello::NONCE_LEN];
    let mut id = [0u8; 4];
    if rng.fill(&mut nonce).is_err() || rng.fill(&mut id).is_err() {
        conn.refuse(internal(), "random");
        return None;
    }
    let cap_key_id = NonZeroU32::new(u32::from_be_bytes(id)).unwrap_or(NonZeroU32::MIN);
    let ours_fields = TranscriptFields {
        transport: BindingTransport::Mtls,
        initiator: peer.endpoint,
        acceptor: Endpoint {
            node_id: ident.node_id,
            role: STORAGE_ROLE,
            instance_generation: ctx.instance_generation,
        },
        initiator_nonce: vh.nonce,
        acceptor_nonce: nonce,
        transport_binding: f.binding,
        cap_key_shares_digest: peer_binding::MTLS_CAP_KEY_SHARES_DIGEST,
    };
    let Ok(proof) = peer_binding::sign_proof(
        &*ident.keystore,
        KEY_NAME,
        &ours_fields,
        SignerSide::Acceptor,
        ident.bundle_generation,
    ) else {
        conn.refuse(internal(), "own proof");
        return None;
    };
    // SEAM-14 INV-AUZ-42: the C4 key is the TLS capability exporter over both nonces, derived before the ack
    let Some(cap_key) = conn
        .sock
        .mtls()
        .and_then(|t| t.capability_exporter(&vh.nonce, &nonce))
        .map(|x| SessionCapKey::from_tls_exporter(x, cap_key_id.get()))
    else {
        conn.refuse(internal(), "capability key");
        return None;
    };
    let own = ident.held.current();
    let t = &ctx.topology;
    let ack = proto::HelloAck {
        hello: Some(proto::Hello {
            protocol_major_min: u32::from(ours.versions.major_min),
            protocol_major_max: u32::from(ours.versions.major_max),
            protocol_minor: u32::from(ours.versions.minor),
            schema_bundle_digest: vec![0u8; hello::DIGEST_LEN],
            features_supported: Some(ours.offer.supported().into()),
            features_required: Some(ours.offer.required().into()),
            role: u32::from(STORAGE_ROLE),
            instance: Some(proto::InstanceRef {
                instance_id: ctx.instance_id.to_vec(),
                generation: ctx.instance_generation,
            }),
            topology: Some(proto::Topology {
                site: t.site.clone(),
                rack: t.rack.clone(),
                server: t.server.clone(),
                topology_generation: 1,
            }),
            admission_result: own.bytes.clone(),
            admission_ref: Some(ident.admission_ref(&own)),
            authorized_namespaces_generation: 1,
            max_frame_body: ours.limits.max_frame_body,
            max_streams: ours.limits.max_streams,
            initial_event_credits: ours.limits.initial_event_credits,
            payload_transports: Vec::new(),
            nonce: nonce.to_vec(),
            channel_binding_proof: proof,
            trust_bundle_generation: ident.bundle_generation,
            service_cert_chain: Vec::new(),
            cap_key_share: Vec::new(),
            max_early_windows: 0,
        }),
        cap_key_id: cap_key_id.get(),
        // no permit key on a C4 session (SEAM-08 §3.6 rule 14)
        permit_key_ref: Vec::new(),
        permit_key: Vec::new(),
        permit_key_generation: 0,
    };
    let body = ack.encode_to_vec();
    let Ok(len) = u32::try_from(body.len()) else {
        conn.refuse(internal(), "ack size");
        return None;
    };
    let Ok(header) = FrameHeader::new(FrameType::HelloAck, 0, 0, len, conn.session.decode_limits())
    else {
        conn.refuse(internal(), "ack size");
        return None;
    };
    if !conn.send_frame(&header, &body) {
        return None;
    }
    if conn.session.hello_verified(negotiated, conn.now()).is_err() {
        conn.refuse(internal(), "hello order");
        return None;
    }
    let Recv::Frame(h, n) = conn.recv(stop) else {
        return None;
    };
    if conn.feed(h, n) {
        conn.wipe(n);
        return None;
    }
    if h.frame_type() != FrameType::HelloFinish {
        conn.wipe(n);
        conn.refuse(
            hello_refusal(hello::HelloError::Undecodable),
            "not a HELLO_FINISH",
        );
        return None;
    }
    let finish = hello::validate_hello_finish(conn.body(n));
    conn.wipe(n);
    let finish = match finish {
        Ok(f) => f,
        Err(hello::HelloError::MissingProof | hello::HelloError::ProofLength) => {
            conn.refuse(
                id_refusal(IdCode::KeyPossessionFailed),
                "storage peer proof",
            );
            return None;
        }
        Err(e) => {
            conn.refuse(hello_refusal(e), "HELLO_FINISH invalid");
            return None;
        }
    };
    // SEAM-13 INV-ID-55: rebuilt with the peer's side (Initiator), over this TLS session's one exporter value
    if peer_binding::verify_proof(
        &peer.spki,
        &ours_fields,
        SignerSide::Initiator,
        vh.trust_bundle_generation.get(),
        &finish.channel_binding_proof,
    )
    .is_err()
    {
        conn.refuse(
            id_refusal(IdCode::KeyPossessionFailed),
            "storage peer proof",
        );
        return None;
    }
    // SEAM-08 INV-RPC-18: Ready only after the initiator's proof verified
    if conn.session.finish_verified(conn.now()).is_err() {
        conn.refuse(internal(), "finish order");
        return None;
    }
    conn.size_buffer();
    tracing::info!(
        peer = ?peer.node,
        transport = "storage.rpc mTLS",
        "C4 storage peer session ready"
    );
    Some(ReadyPeer {
        session: PeerSession::new(
            ServiceRole::Storage,
            peer.node,
            cap_key,
            negotiated.features,
        )
        .with_charge(charge),
        out: VecDeque::new(),
    })
}

/// The Ready C4 session: PEER requests to the target, everything else `METHOD_UNSUPPORTED`.
pub(super) fn serve_peer<S: Wire>(
    conn: &mut Conn<S>,
    peers: &StoragePeers,
    mut ready: ReadyPeer,
    stop: &AtomicBool,
) {
    serve_peer_frames(conn, peers, &mut ready, stop);
    // S2b: whatever ended the session, a windowed stage it left in flight frees its buffers and reservation
    peers.target.end(&mut ready.session);
}

fn serve_peer_frames<S: Wire>(
    conn: &mut Conn<S>,
    peers: &StoragePeers,
    ready: &mut ReadyPeer,
    stop: &AtomicBool,
) {
    loop {
        match conn.recv_or_wake(stop, None, None) {
            Recv::Closed => return,
            Recv::Wake => {}
            Recv::Stop => {
                let now = conn.now();
                let goaway = conn.session.start_drain(GoAwayReason::Drain, now);
                let _ = conn.exec(goaway);
                return;
            }
            Recv::Frame(h, n) => {
                if conn.feed(h, n) {
                    conn.wipe(n);
                    return;
                }
                let id = h.stream_id();
                // S2f r2 (5): an EVENT the machine accepted goes to the operation its stream opened
                if h.frame_type() == FrameType::Event {
                    let ev = px::StreamEvent::decode(conn.body(n));
                    conn.wipe(n);
                    let end = h.flags() & END_STREAM != 0;
                    if !route_event(conn, peers, ready, id, ev, end) || !flush(conn, ready) {
                        return;
                    }
                    continue;
                }
                let opened = h.frame_type() == FrameType::Request
                    && conn.session.open_streams().contains(&id);
                let env = opened.then(|| proto::Envelope::decode(conn.body(n)));
                conn.wipe(n);
                let answered = match env {
                    // SEAM-08 §3.12: a frame the machine accepted that is not a REQUEST (a STREAM_CREDIT above all) may
                    // have returned the event credit a queued EVENT waits for, so the queue flushes here too
                    None => {
                        if !ready.out.is_empty() && !flush(conn, ready) {
                            return;
                        }
                        continue;
                    }
                    Some(Ok(env)) if env.service == service::PEER => {
                        let resp = peers.target.serve(&mut ready.session, id, &env);
                        if opens_windows(&resp) {
                            // S2f r2 (5): StageAccepted / FetchAccepted leave the stream open for its windows
                            send_open(conn, id, &resp)
                        } else {
                            send_meta(conn, id, &resp.encode_to_vec())
                        }
                    }
                    Some(_) => answer_unsupported(conn, id),
                };
                if !answered {
                    return;
                }
                // a frame that returned event credit lets a waiting EVENT go
                if !ready.out.is_empty() && !flush(conn, ready) {
                    return;
                }
            }
        }
    }
}

/// S2f r2 (5): one coordinator EVENT on stream `id` of this session to the target, its answer queued on the same
/// stream. `false` when the session ended.
fn route_event<S: Wire>(
    conn: &mut Conn<S>,
    peers: &StoragePeers,
    ready: &mut ReadyPeer,
    id: u64,
    ev: Result<px::StreamEvent, prost::DecodeError>,
    end: bool,
) -> bool {
    // SEAM-08 §3.12: the event is consumed, its credit goes back (none after the peer's END_STREAM: its half is closed)
    if !end
        && let Ok(a) = conn.session.grant_credit(id, 1)
        && conn.exec(vec![a])
    {
        return false;
    }
    // an undecodable event is an empty one: the operation on its stream refuses it (and ends), any other touches
    // nothing
    let ev = ev.unwrap_or_else(|_| {
        tracing::warn!(stream = id, "C4 EVENT refused: undecodable");
        px::StreamEvent::default()
    });
    // SEAM-09 INV-TR-28: the event binds to this session's operation on the stream it arrived on, never one it names
    match peers.target.event(&mut ready.session, id, &ev) {
        PeerStep::Events { events, end } => {
            let last = events.len();
            for (i, ev) in events.into_iter().enumerate() {
                ready.out.push_back(Out::Event {
                    stream: id,
                    ev: Box::new(ev),
                    end: end && i + 1 == last,
                });
            }
        }
        PeerStep::Done(resp) => ready.out.push_back(Out::Response { stream: id, resp }),
    }
    true
}

/// Sends the queued frames in order until one waits for event credit. A frame for a stream whose local half is
/// closed is dropped (logged), never sent. `false` when the session ended.
fn flush<S: Wire>(conn: &mut Conn<S>, ready: &mut ReadyPeer) -> bool {
    while let Some(next) = ready.out.front() {
        let sent = match next {
            Out::Event { stream, ev, end } => match conn.session.send_event(*stream) {
                Ok(()) => send_event(conn, *stream, ev, *end),
                // the coordinator returns credit as it reads: the loop flushes again after the next frame the machine
                // accepts (a STREAM_CREDIT, an EVENT or a REQUEST)
                Err(LocalError::NoCredit) => return true,
                Err(_) => {
                    tracing::warn!(
                        stream = *stream,
                        "C4 EVENT not sent: the stream's local half is closed"
                    );
                    true
                }
            },
            Out::Response { stream, resp } => {
                // our half closes with the terminal answer; a stream already closed here gets nothing
                if conn.session.local_end(*stream).is_ok() {
                    send_frame_on(conn, *stream, END_STREAM, &resp.encode_to_vec())
                } else {
                    tracing::warn!(
                        stream = *stream,
                        status = resp.status,
                        "C4 EVENT refused on a stream whose local half is closed; nothing applied, no answer sent"
                    );
                    true
                }
            }
        };
        ready.out.pop_front();
        if !sent {
            return false;
        }
    }
    true
}

/// One EVENT frame on `stream` (its credit already spent); with `end`, END_STREAM and our half closed.
fn send_event<S: Wire>(conn: &mut Conn<S>, stream: u64, ev: &px::StreamEvent, end: bool) -> bool {
    let body = ev.encode_to_vec();
    let Ok(len) = u32::try_from(body.len()) else {
        return false;
    };
    let flags = if end { END_STREAM } else { 0 };
    let Ok(h) = FrameHeader::new(
        FrameType::Event,
        flags,
        stream,
        len,
        conn.session.decode_limits(),
    ) else {
        return false;
    };
    if !conn.send_frame(&h, &body) {
        return false;
    }
    !end || conn.session.local_end(stream).is_ok()
}

/// A RESPONSE frame on `stream` with `flags` (our half's state is the caller's).
fn send_frame_on<S: Wire>(conn: &mut Conn<S>, stream: u64, flags: u16, body: &[u8]) -> bool {
    let Ok(len) = u32::try_from(body.len()) else {
        return false;
    };
    let Ok(h) = FrameHeader::new(
        FrameType::Response,
        flags,
        stream,
        len,
        conn.session.decode_limits(),
    ) else {
        return false;
    };
    conn.send_frame(&h, body)
}

/// A non-terminal answer (`StageAccepted`, `FetchAccepted`): sent with the stream left open.
fn send_open<S: Wire>(conn: &mut Conn<S>, stream: u64, resp: &proto::ResponseEnvelope) -> bool {
    send_frame_on(conn, stream, 0, &resp.encode_to_vec())
}
