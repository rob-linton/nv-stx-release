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
//!    (`holders[]`), never from the peer's own claim (nv-stx3's §8 condition); and (S4.32 S5, S5.6 3a-R2) it is in the
//!    admitted set ([`super::peer_admitted`]): its `0x22` member entry is neither Fenced nor Removed, otherwise the
//!    HELLO is refused `ID_ADMISSION_MISSING` with one warn naming the role and the node;
//! 5. the negotiation agrees bit 6 `peer.protect-v1`, which this side requires.
//!
//! (S4.32 S5, MED-4) A Ready C4 session is then held, on every receive turn and before each answer is sent
//! ([`PeerWatch`]), to the lb session's own checks (`ExecAdmission`): storage's own decision unexpired and unrevoked, and
//! the peer's decision as verified at HELLO unexpired and unrevoked by the feed; and to the admitted set. The first
//! failure closes the session (GOAWAY, then SESSION_ERROR with the SEAM-13 code), and a stage in flight is never
//! answered.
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
use nv_stx_rpc::machine::{Action, GoAwayReason, LocalError, Phase};
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::session::{Limits, Offer, Versions};
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;
use prost::Message;

use super::peer_admitted::{PeerAdmittedSet, PeerLink};
use super::session_budget::BudgetRole;
use super::tcp::TlsFacts;
use super::{
    Conn, ExecAdmission, ExecExpired, INITIAL_EVENT_CREDITS, KEY_NAME, MAX_STREAMS, ProcessCtx,
    Recv, Refusal, STORAGE_ROLE, Watch, Wire, answer_unsupported, hello_refusal, id_refusal,
    internal, role_mismatch, send_meta, verify_role_credentials,
};
use crate::exec::peer_stage::{
    PeerSession, PeerStep, PeerTarget, StageHost, StageStall, opens_windows,
};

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
    /// (S4.32 S5) The peer's CANCEL on `stream`: a windowed stage that stream opened is abandoned and its reservation
    /// freed ([`PeerTarget::on_cancel`]).
    fn cancel(&self, session: &mut PeerSession, stream: u64);
    /// (S4.32 S5) The peer half-closed `stream`: a windowed stage still in flight on it is abandoned and freed, and the
    /// answer to send is given ([`PeerTarget::on_half_close`]).
    fn half_close(&self, session: &mut PeerSession, stream: u64)
    -> Option<proto::ResponseEnvelope>;
    /// (S4.32 S5) The stall bound: a windowed stage with no window progress for the bound is aborted and freed, and its
    /// stream and typed answer are given ([`PeerTarget::expire_stalled`]).
    fn expire_stalled(&self, session: &mut PeerSession) -> Option<(u64, proto::ResponseEnvelope)>;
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

    fn cancel(&self, session: &mut PeerSession, stream: u64) {
        self.target.on_cancel(session, stream);
    }

    fn half_close(
        &self,
        session: &mut PeerSession,
        stream: u64,
    ) -> Option<proto::ResponseEnvelope> {
        self.target.on_half_close(session, stream)
    }

    fn expire_stalled(&self, session: &mut PeerSession) -> Option<(u64, proto::ResponseEnvelope)> {
        self.target.expire_stalled(session)
    }
}

/// The storage peers this node admits to C4, and its target.
pub(crate) struct StoragePeers {
    /// The peer nodes the bed source or catalog names (`holders[]`), never a peer's claim.
    admitted: Vec<NodeId>,
    /// (S4.32 S5, S5.6 3a-R2) The peers whose `0x22` member entry is neither Fenced nor Removed, shared with the
    /// dialler; it closes a departed peer's live sessions.
    set: Arc<PeerAdmittedSet>,
    target: Arc<dyn PeerServe>,
}

impl StoragePeers {
    /// `admitted` from the bed source or catalog; `set` the admitted set fed from the `0x22` record; `target` this
    /// node's C4 target.
    pub(crate) fn new(
        admitted: Vec<NodeId>,
        set: Arc<PeerAdmittedSet>,
        target: Arc<dyn PeerServe>,
    ) -> Self {
        Self {
            admitted,
            set,
            target,
        }
    }

    /// Whether `node` is an admitted storage peer.
    pub(crate) fn admits(&self, node: &NodeId) -> bool {
        self.admitted.contains(node)
    }

    /// (S4.32 S5, S5.6 3a-R2) The admitted set's link for a new C4 session from `node`, or the refusal of a node the set
    /// does not admit (its `0x22` entry Fenced, Removed or absent), logged once at warn with the role and the node.
    ///
    /// # Errors
    /// `ID_ADMISSION_MISSING` when the set does not admit `node`.
    pub(crate) fn link_admitted(&self, node: NodeId) -> Result<Arc<PeerLink>, Refusal> {
        // SEAM-13 INV-ID-57: a peer is admitted by the cluster's record, never by its own claim; a Fenced or Removed
        // member opens no C4 session
        self.set.link(node).ok_or_else(|| {
            tracing::warn!(
                role = "storage",
                peer_node = %node.to_text(),
                "C4 HELLO refused: the peer is not in the admitted set (its 0x22 member entry is Fenced, Removed or \
                 absent)"
            );
            id_refusal(IdCode::AdmissionMissing)
        })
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
    /// (S4.32 S5) What ends the session on its own.
    watch: PeerWatch,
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

/// Why a Ready C4 session must end now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerEnd {
    /// (MED-4) Storage's own or the peer's decision expired or was revoked, or there is no trusted time.
    Admission(ExecExpired),
    /// (S5.6 3a-R2) The peer left the admitted set (its `0x22` entry Fenced, Removed or gone).
    Left,
}

impl PeerEnd {
    /// The GOAWAY reason: `REVOKED` for a revocation or a departure, `ADMISSION_REFRESH_FAILED` for an expiry.
    fn goaway(self) -> GoAwayReason {
        match self {
            Self::Admission(ExecExpired::Own | ExecExpired::Peer | ExecExpired::NoTrustedTime) => {
                GoAwayReason::AdmissionRefreshFailed
            }
            Self::Admission(ExecExpired::PeerRevoked | ExecExpired::OwnRevoked) | Self::Left => {
                GoAwayReason::Revoked
            }
        }
    }

    /// The SEAM-13 code of the SESSION_ERROR.
    pub(crate) fn code(self) -> IdCode {
        match self {
            Self::Admission(e) => e.code(),
            Self::Left => IdCode::AdmissionMissing,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Admission(ExecExpired::Peer) => "the storage peer's admission decision expired",
            Self::Admission(ExecExpired::PeerRevoked) => {
                "the revocation feed revoked the storage peer's admission decision"
            }
            Self::Admission(e) => e.reason(),
            Self::Left => "the storage peer left the admitted set (0x22 Fenced, Removed or gone)",
        }
    }
}

/// (S4.32 S5) A Ready C4 session's checks, read in O(1) on every receive turn and before each answer: the lb session's
/// [`ExecAdmission`] over storage's own decision and the peer's verified one, then the peer's admitted-set link.
pub(crate) struct PeerWatch {
    node: NodeId,
    admission: ExecAdmission,
    link: Arc<PeerLink>,
    /// (S4.32 S5) The session's windowed-stage stall clock ([`PeerSession::stall`]).
    stall: Arc<StageStall>,
}

impl PeerWatch {
    /// (S4.32 S5) Whether the session's windowed stage in flight has passed its stall bound: the receive loop then wakes
    /// the session thread, which aborts it ([`PeerServe::expire_stalled`]).
    pub(crate) fn stall_due(&self) -> bool {
        self.stall.due()
    }

    /// Why the session must end now, if it must.
    pub(crate) fn ended(&self) -> Option<PeerEnd> {
        // SEAM-13 INV-ID-31: loads and a clock read, no signature check per request
        if let Err(e) = self.admission.check() {
            return Some(PeerEnd::Admission(e));
        }
        self.link.left().then_some(PeerEnd::Left)
    }
}

impl<S: Wire> Conn<S> {
    /// (S4.32 S5) When the C4 session's [`PeerWatch`] says it must end, closes it and returns `true`; otherwise `false`
    /// and nothing is sent. The close is the lb session's revocation close: GOAWAY (`REVOKED`, or
    /// `ADMISSION_REFRESH_FAILED` for an expiry; budget 0 for `REVOKED`) naming the last stream accepted, then the
    /// machine's SESSION_ERROR `FAILED` with the SEAM-13 code (`ID_ADMISSION_REVOKED`, `ID_ADMISSION_EXPIRED`,
    /// `ID_TIME_UNTRUSTED` or `ID_ADMISSION_MISSING`), logged once at warn with the peer node and the reason.
    pub(super) fn close_if_peer_ended(&mut self, w: &PeerWatch) -> bool {
        let Some(end) = w.ended() else {
            return false;
        };
        if self.session.phase() == Phase::Closed {
            return true;
        }
        let code = end.code();
        // SEAM-13 INV-ID-11: an expired or revoked side, or a departed peer, drains and fences the C4 session
        tracing::warn!(
            side = "storage",
            role = "storage",
            peer_node = %w.node.to_text(),
            reason = end.reason(),
            code = code.as_str(),
            "C4 storage peer session closed: GOAWAY and SESSION_ERROR"
        );
        let now = self.now();
        let goaway = self.session.start_drain(end.goaway(), now);
        let _ = self.exec(goaway);
        let (status, error) = id_refusal(code);
        for a in self.session.session_error(status, &error) {
            if let Action::Send { header, body } = a {
                let _ = self.send_frame(&header, &body);
            }
        }
        true
    }

    /// [`Conn::recv_or_wake`] for a Ready C4 session, closing it once `w` says so.
    fn recv_peer(&mut self, stop: &AtomicBool, w: &PeerWatch) -> Recv {
        self.recv_into(stop, None, true, None, Some(Watch::Peer(w)))
    }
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

/// A verified storage peer: its leaf's SPKI, its transcript endpoint and its node, all from the verified decision; the
/// decision itself (MED-4: the session's expiry and revocation check), and its admitted-set link.
struct VerifiedStorage {
    spki: Vec<u8>,
    endpoint: Endpoint,
    node: NodeId,
    decision: nv_stx_identity::decision::AdmissionDecision,
    link: Arc<PeerLink>,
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
    // S4.32 S5 (S5.6 3a-R2): and a member the 0x22 record neither fences nor removes
    let link = peers.link_admitted(node)?;
    Ok(VerifiedStorage {
        spki,
        endpoint: Endpoint {
            node_id: c.node_id,
            role: STORAGE_ROLE,
            instance_generation: vh.instance.generation.get(),
        },
        node,
        decision: v.decision.clone(),
        link,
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
    let session = PeerSession::new(
        ServiceRole::Storage,
        peer.node,
        cap_key,
        negotiated.features,
    )
    .with_charge(charge);
    // SEAM-13 INV-ID-11: (MED-4) the session is held to the lb session's own expiry and revocation source from here on
    let watch = PeerWatch {
        node: peer.node,
        admission: ExecAdmission::of_peer(
            Arc::clone(&ident.held),
            ident.clock,
            &peer.decision,
            ident.feed.clone(),
        ),
        link: peer.link,
        stall: session.stall(),
    };
    Some(ReadyPeer {
        session,
        watch,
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
        // SEAM-13 INV-ID-11: (MED-4, S5.6 3a-R2) every turn looks at both decisions and the admitted set
        match conn.recv_peer(stop, &ready.watch) {
            Recv::Closed => return,
            // SEAM-09 INV-TR-15: (S4.32 S5) the stall bound woke the loop: the stalled stage is aborted, abandoned and
            // freed. (S2f r2 (5)) `StageAccepted` left its stream open, so its typed answer (`DEADLINE_EXCEEDED`) goes
            // out on it through the session's queue, after any EVENT queued before it; a stream whose local half is
            // already closed gets nothing (`flush`)
            Recv::Wake => {
                if let Some((stream, resp)) = peers.target.expire_stalled(&mut ready.session) {
                    tracing::warn!(
                        stream,
                        "C4 stalled windowed stage or fetch released by the stall bound (or its REQUEST's budget)"
                    );
                    ready.out.push_back(Out::Response {
                        stream,
                        resp: Box::new(resp),
                    });
                    if !flush(conn, ready) {
                        return;
                    }
                }
            }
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
                    if !route_event(conn, peers, ready, id, ev, end) {
                        return;
                    }
                    // SEAM-08 INV-RPC-24: (S4.32 S5) an answer the event produced is never sent once either side's
                    // admission ended or the peer left; the session closes with the typed error instead
                    if conn.close_if_peer_ended(&ready.watch) || !flush(conn, ready) {
                        return;
                    }
                    continue;
                }
                let opened = h.frame_type() == FrameType::Request
                    && conn.session.open_streams().contains(&id);
                let env = opened.then(|| proto::Envelope::decode(conn.body(n)));
                conn.wipe(n);
                let half_closed = h.flags() & END_STREAM != 0;
                // SEAM-08 INV-RPC-16: (S4.32 S5) the peer's CANCEL, or its half-close of a stream, ends a windowed stage
                // that stream opened at once, so its node-budget reservation is never held for a stream no window can
                // follow on. A CANCEL is owed no answer; an EVENT's half-close is handled in `route_event`. (S4.32 S5,
                // #3910 M2) A fetch on that stream takes the same release, and the stall bound.
                if !opened {
                    if h.frame_type() == FrameType::Cancel {
                        peers.target.cancel(&mut ready.session, id);
                    } else if half_closed {
                        drop(peers.target.half_close(&mut ready.session, id));
                    }
                }
                let answered = match env {
                    // SEAM-08 INV-RPC-16: (§3.12) a frame the machine accepted that is not a REQUEST (a STREAM_CREDIT
                    // above all) may have returned the event credit a queued EVENT waits for, so the queue flushes here too
                    None => {
                        if !ready.out.is_empty() && !flush(conn, ready) {
                            return;
                        }
                        continue;
                    }
                    Some(Ok(env)) if env.service == service::PEER => {
                        let resp = peers.target.serve(&mut ready.session, id, &env);
                        // a REQUEST that half-closed its stream can carry no window: a windowed stage it opened is
                        // released here and answered as a short stream, never `StageAccepted` with nothing to follow
                        let resp = if half_closed {
                            peers
                                .target
                                .half_close(&mut ready.session, id)
                                .unwrap_or(resp)
                        } else {
                            resp
                        };
                        // SEAM-08 INV-RPC-24: a stage that was in flight when either side's admission ended or the peer
                        // left is never answered as a success; the session closes with the typed error instead
                        if conn.close_if_peer_ended(&ready.watch) {
                            return;
                        }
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
    // SEAM-08 INV-RPC-16: (§3.12) the event is consumed, its credit goes back (none after the peer's END_STREAM: its
    // half is closed)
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
        PeerStep::Events {
            events,
            end: last_end,
        } => {
            let last = events.len();
            for (i, ev) in events.into_iter().enumerate() {
                ready.out.push_back(Out::Event {
                    stream: id,
                    ev: Box::new(ev),
                    end: last_end && i + 1 == last,
                });
            }
            // SEAM-08 INV-RPC-16: (S4.32 S5) the peer half-closed the stream with a window and no `StreamEnd`: no
            // window can follow, so a windowed stage still in flight on it is released and answered as a short stream
            // (the window events just queued for it belong to the released stage and are not sent)
            if end && let Some(resp) = peers.target.half_close(&mut ready.session, id) {
                ready
                    .out
                    .retain(|o| !matches!(o, Out::Event { stream, .. } if *stream == id));
                ready.out.push_back(Out::Response {
                    stream: id,
                    resp: Box::new(resp),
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
