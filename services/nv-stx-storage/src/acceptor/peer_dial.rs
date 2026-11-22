//! S4.32 slice S4: the coordinator's end of a C4 session, `Side::Initiator` from storage over SEAM-12 E-08 (storage to
//! a peer's `storage.rpc`, `tls.service` mTLS), the mirror of [`super::storage_peer`].
//!
//! The coordinator dials the address its bed source or catalog gives for a peer NODE ([`PeerDirectory`]); the peer is
//! then held to that node, never to its own claim:
//!
//! 1. TLS: the peer's chain is judged by nv-stx-identity's `ServicePeerServerVerifier` (storage's svc anchors, trust
//!    domain and cluster, role `Storage`);
//! 2. HELLO (role `Storage`, bit 6 required, no chain, no key share), HELLO_ACK checked with
//!    [`nv_stx_rpc::hello::validate_hello_ack`] (no permit key on this pairing);
//! 3. the ack's decision verified under the bundle's admission members ([`DialTrust`]) bound to the peer's TLS leaf,
//!    role `Storage`, and naming the DIALLED node; its `admission_ref` naming it; the leaf's URIs naming that node and
//!    admission; the acceptor's proof over this TLS session's peer-binding exporter;
//! 4. HELLO_FINISH with this side's proof; Ready. The C4 capability key is the TLS capability exporter over both
//!    nonces, which the coordinator kernel's `ReplicaWrite` issuer MACs under.
//!
//! A [`PeerConn`] is a [`crate::exec::peer_client::PeerCall`]: one REQUEST at a time, each answered within its
//! deadline (the socket's read timeout).
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S4: S5's replica3-server1 PUT dials peers; until then only tests do"
    )
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{SessionCapKey, TLS_EXPORTER_LABEL, tls_exporter_context};
use nv_stx_identity::decision::VerifiedDecision;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType, HEADER_LEN};
use nv_stx_rpc::hello::{self, Transport};
use nv_stx_rpc::machine::{Action, Session, SessionConfig};
use nv_stx_rpc::proto;
use nv_stx_rpc::session::Side;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;
use prost::Message;

use super::storage_peer::peer_hello;
use super::{ProcessCtx, STORAGE_ROLE};
use crate::exec::peer_client::{CallError, PeerCall, PeerConnector};

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

// S4.32 S2f r2 (5): a test-only frame-level driver over a dialled session (PeerConn itself is unchanged)
#[cfg(test)]
pub(crate) mod open_stream;

/// The `storage.rpc` addresses of the cluster's storage nodes, from the bed source or catalog (never a peer's claim).
#[derive(Clone, Debug, Default)]
pub(crate) struct PeerDirectory {
    rows: Vec<(NodeId, SocketAddr)>,
}

impl PeerDirectory {
    #[cfg_attr(
        test,
        allow(
            dead_code,
            reason = "S4.32: S5 constructs it when it wires storage peers; no test does yet"
        )
    )]
    pub(crate) fn new(rows: Vec<(NodeId, SocketAddr)>) -> Self {
        Self { rows }
    }

    pub(crate) fn addr(&self, node: &NodeId) -> Option<SocketAddr> {
        self.rows.iter().find(|(n, _)| n == node).map(|(_, a)| *a)
    }
}

/// How the coordinator verifies a peer's admission decision: under its own bundle's admission members, bound to the
/// leaf the peer's TLS session proved, at its own trusted time.
pub(crate) trait DialTrust: Send + Sync {
    /// # Errors
    /// The SEAM-13 code of the refusal.
    fn verify_decision(
        &self,
        admission_result: &[u8],
        leaf_spki_sha256: Option<[u8; 32]>,
    ) -> Result<VerifiedDecision, IdCode>;
}

impl DialTrust for ProcessCtx {
    fn verify_decision(
        &self,
        admission_result: &[u8],
        leaf_spki_sha256: Option<[u8; 32]>,
    ) -> Result<VerifiedDecision, IdCode> {
        let (now_ms, _) = (self.ident.clock)();
        self.ident
            .verify_service_decision(admission_result, leaf_spki_sha256, now_ms)
    }
}

/// What the coordinator presents and checks when it dials.
pub(crate) struct DialIdentity {
    pub(crate) node_id: [u8; 16],
    pub(crate) instance_id: [u8; 16],
    pub(crate) instance_generation: u64,
    /// The coordinator's SEAM-11 labels (informational in the HELLO).
    pub(crate) topology: proto::Topology,
    pub(crate) keystore: Arc<dyn ServiceKeyStore + Send + Sync>,
    pub(crate) key_name: String,
    pub(crate) bundle_generation: u64,
    /// The coordinator's current service decision and the `admission_ref` naming it.
    pub(crate) decision: Vec<u8>,
    pub(crate) admission_ref: proto::AdmissionRef,
    /// `tls.service` client configuration: the coordinator's leaf, peers judged as role `Storage`.
    pub(crate) client: Arc<rustls::ClientConfig>,
    pub(crate) trust: Arc<dyn DialTrust>,
}

/// Why a dial did not reach Ready.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DialError {
    /// TCP or TLS failed (a refused chain included).
    Connect,
    /// The peer sent a SESSION_ERROR with this code, or closed.
    Refused(u32),
    /// The peer's HELLO_ACK, decision, leaf or proof failed a check (the SEAM-13 code).
    Identity(IdCode),
    /// The peer's HELLO_ACK was malformed or did not negotiate bit 6.
    Hello,
}

fn send(s: &mut Tls, h: &FrameHeader, body: &[u8]) -> std::io::Result<()> {
    let mut p = h.encode().to_vec();
    p.extend_from_slice(body);
    s.write_all(&p)?;
    s.flush()
}

fn recv(s: &mut Tls, limits: DecodeLimits) -> Option<(FrameHeader, Vec<u8>)> {
    let mut head = [0u8; HEADER_LEN];
    s.read_exact(&mut head).ok()?;
    let h = FrameHeader::decode(&head, limits).ok()?;
    let mut body = vec![0u8; usize::try_from(h.body_len()).ok()?];
    s.read_exact(&mut body).ok()?;
    Some((h, body))
}

/// A Ready C4 session to one peer.
pub(crate) struct PeerConn {
    s: Tls,
    session: Session,
    peer: NodeId,
    cap_key: SessionCapKey,
    negotiated: FeatureSet,
    started: Instant,
}

impl core::fmt::Debug for PeerConn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerConn")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Dials `node` at `addr` and runs the C4 handshake of the module doc. `connect_ms` bounds every wait.
///
/// # Errors
/// [`DialError`] for each refusal; the connection is dropped.
pub(crate) fn dial(
    me: &DialIdentity,
    node: NodeId,
    addr: SocketAddr,
    connect_ms: u64,
) -> Result<PeerConn, DialError> {
    let timeout = Duration::from_millis(connect_ms.max(1));
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|_| DialError::Connect)?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|()| tcp.set_write_timeout(Some(timeout)))
        .map_err(|_| DialError::Connect)?;
    let name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
    let conn = rustls::ClientConnection::new(Arc::clone(&me.client), name)
        .map_err(|_| DialError::Connect)?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|_| DialError::Connect)?;
    }
    let started = Instant::now();
    let mut session = Session::new(Side::Initiator, SessionConfig::default(), 0);
    let ours = peer_hello().ok_or(DialError::Hello)?;
    let mut nonce = [0u8; hello::NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| DialError::Hello)?;
    let hello_body = proto::Hello {
        protocol_major_min: u32::from(ours.versions.major_min),
        protocol_major_max: u32::from(ours.versions.major_max),
        protocol_minor: u32::from(ours.versions.minor),
        schema_bundle_digest: vec![0u8; hello::DIGEST_LEN],
        features_supported: Some(ours.offer.supported().into()),
        features_required: Some(ours.offer.required().into()),
        role: u32::from(STORAGE_ROLE),
        instance: Some(proto::InstanceRef {
            instance_id: me.instance_id.to_vec(),
            generation: me.instance_generation,
        }),
        topology: Some(me.topology.clone()),
        admission_result: me.decision.clone(),
        admission_ref: Some(me.admission_ref.clone()),
        authorized_namespaces_generation: 1,
        max_frame_body: ours.limits.max_frame_body,
        max_streams: ours.limits.max_streams,
        initial_event_credits: ours.limits.initial_event_credits,
        payload_transports: Vec::new(),
        nonce: nonce.to_vec(),
        channel_binding_proof: Vec::new(),
        trust_bundle_generation: me.bundle_generation,
        service_cert_chain: Vec::new(),
        cap_key_share: Vec::new(),
        max_early_windows: 0,
    }
    .encode_to_vec();
    let len = u32::try_from(hello_body.len()).map_err(|_| DialError::Hello)?;
    let h = FrameHeader::new(FrameType::Hello, 0, 0, len, DecodeLimits::PRE_HELLO)
        .map_err(|_| DialError::Hello)?;
    send(&mut s, &h, &hello_body).map_err(|_| DialError::Connect)?;
    let (h, body) = recv(&mut s, session.decode_limits()).ok_or(DialError::Refused(0))?;
    for a in session.on_frame(h, &body, now_ms(started)) {
        if let Action::PeerError { error, .. } = a {
            return Err(DialError::Refused(error.wire_code));
        }
    }
    if h.frame_type() != FrameType::HelloAck {
        return Err(DialError::Hello);
    }
    let ack = hello::decode_hello_ack(&body)
        .and_then(|a| hello::validate_hello_ack(a, Transport::Mtls, ServiceRole::Storage))
        .map_err(|_| DialError::Hello)?;
    let a = &ack.hello;
    let leaf = s
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or(DialError::Identity(IdCode::CertChainInvalid))?;
    let v = me
        .trust
        .verify_decision(&a.admission_result, peer_binding::leaf_spki_sha256(&leaf))
        .map_err(DialError::Identity)?;
    let c = &v.decision.common;
    let role = v
        .decision
        .service
        .as_ref()
        .map(|x| x.role)
        .ok_or(DialError::Identity(IdCode::AdmissionMissing))?;
    // SEAM-13 INV-ID-57: the acceptor is a storage admitted as the node dialled, never another node by its claim
    if role != u64::from(STORAGE_ROLE) || c.node_id != *node.as_bytes() {
        return Err(DialError::Identity(IdCode::AdmissionMissing));
    }
    let r = &a.admission_ref;
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node != node
    {
        return Err(DialError::Identity(IdCode::AdmissionMissing));
    }
    let uri = names::svc_uri_of(&leaf).map_err(DialError::Identity)?;
    let admission = names::admission_uri_of(&leaf).map_err(DialError::Identity)?;
    if uri.node() != node
        || uri.role() != ServiceRole::Storage
        || admission.as_bytes() != &c.admission_id
    {
        return Err(DialError::Identity(IdCode::AdmissionMissing));
    }
    let negotiated = hello::negotiate_hello(&ours, a).map_err(|_| DialError::Hello)?;
    if !negotiated.features.contains(Feature::PEER_PROTECT_V1) {
        return Err(DialError::Hello);
    }
    let binding = peer_binding::mtls_transport_binding(&s.conn)
        .map_err(|_| DialError::Identity(IdCode::KeyPossessionFailed))?;
    let fields = TranscriptFields {
        transport: BindingTransport::Mtls,
        initiator: Endpoint {
            node_id: me.node_id,
            role: STORAGE_ROLE,
            instance_generation: me.instance_generation,
        },
        acceptor: Endpoint {
            node_id: c.node_id,
            role: STORAGE_ROLE,
            instance_generation: a.instance.generation.get(),
        },
        initiator_nonce: nonce,
        acceptor_nonce: a.nonce,
        transport_binding: binding,
        cap_key_shares_digest: peer_binding::MTLS_CAP_KEY_SHARES_DIGEST,
    };
    let spki =
        peer_binding::leaf_spki(&leaf).ok_or(DialError::Identity(IdCode::CertChainInvalid))?;
    // SEAM-13 INV-ID-55: the acceptor's proof, rebuilt with its side, over this TLS session's exporter
    peer_binding::verify_proof(
        &spki,
        &fields,
        SignerSide::Acceptor,
        a.trust_bundle_generation.get(),
        &a.channel_binding_proof,
    )
    .map_err(|_| DialError::Identity(IdCode::KeyPossessionFailed))?;
    let proof = peer_binding::sign_proof(
        &*me.keystore,
        &me.key_name,
        &fields,
        SignerSide::Initiator,
        me.bundle_generation,
    )
    .map_err(|_| DialError::Hello)?;
    let x = s
        .conn
        .export_keying_material(
            [0u8; 32],
            TLS_EXPORTER_LABEL,
            Some(&tls_exporter_context(&nonce, &a.nonce)),
        )
        .map_err(|_| DialError::Identity(IdCode::KeyPossessionFailed))?;
    let cap_key = SessionCapKey::from_tls_exporter(x, ack.cap_key_id.get());
    let finish = session.send_finish(proof).map_err(|_| DialError::Hello)?;
    if let Action::Send { header, body } = finish {
        send(&mut s, &header, &body).map_err(|_| DialError::Connect)?;
    }
    session
        .hello_verified(negotiated, now_ms(started))
        .map_err(|_| DialError::Hello)?;
    tracing::info!(peer = ?node, "C4 session to a storage peer ready");
    Ok(PeerConn {
        s,
        session,
        peer: node,
        cap_key,
        negotiated: negotiated.features,
        started,
    })
}

impl PeerConn {
    fn run(&mut self, actions: Vec<Action>) -> Result<(), CallError> {
        for a in actions {
            match a {
                Action::Send { header, body } => {
                    send(&mut self.s, &header, &body).map_err(|_| CallError::Transport)?;
                }
                Action::Close { .. } | Action::PeerError { .. } | Action::Abandoned(_) => {
                    return Err(CallError::Transport);
                }
                Action::Unprocessed(_) => {}
            }
        }
        Ok(())
    }
}

impl PeerCall for PeerConn {
    fn peer_node(&self) -> NodeId {
        self.peer
    }

    fn cap_key(&self) -> &SessionCapKey {
        &self.cap_key
    }

    fn negotiated(&self) -> FeatureSet {
        self.negotiated
    }

    fn call(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        let deadline = Duration::from_millis(deadline_ms.max(1));
        let until = Instant::now() + deadline;
        let id = self
            .session
            .open_stream_for(service::PEER, env.method)
            .map_err(|_| CallError::Transport)?;
        let body = env.encode_to_vec();
        let len = u32::try_from(body.len()).map_err(|_| CallError::Transport)?;
        let h = FrameHeader::new(
            FrameType::Request,
            END_STREAM,
            id,
            len,
            self.session.decode_limits(),
        )
        .map_err(|_| CallError::Transport)?;
        send(&mut self.s, &h, &body).map_err(|_| CallError::Transport)?;
        self.session
            .local_end(id)
            .map_err(|_| CallError::Transport)?;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(CallError::Deadline);
            }
            self.s
                .sock
                .set_read_timeout(Some(left))
                .map_err(|_| CallError::Transport)?;
            let Some((h, body)) = recv(&mut self.s, self.session.decode_limits()) else {
                return Err(if Instant::now() >= until {
                    CallError::Deadline
                } else {
                    CallError::Transport
                });
            };
            let actions = self.session.on_frame(h, &body, now_ms(self.started));
            self.run(actions)?;
            if h.frame_type() == FrameType::Response && h.stream_id() == id {
                return proto::ResponseEnvelope::decode(body.as_slice())
                    .map_err(|_| CallError::Transport);
            }
        }
    }
}

/// The coordinator's C4 sessions, dialled from the directory on first use.
pub(crate) struct DialConnector {
    me: DialIdentity,
    directory: PeerDirectory,
    connect_ms: u64,
    open: Vec<PeerConn>,
}

impl DialConnector {
    #[cfg_attr(
        test,
        allow(
            dead_code,
            reason = "S4.32: S5 constructs it when it wires storage peers; no test does yet"
        )
    )]
    pub(crate) fn new(me: DialIdentity, directory: PeerDirectory, connect_ms: u64) -> Self {
        Self {
            me,
            directory,
            connect_ms,
            open: Vec::new(),
        }
    }
}

impl PeerConnector for DialConnector {
    fn session(&mut self, node: NodeId) -> Result<&mut dyn PeerCall, CallError> {
        if let Some(i) = self.open.iter().position(|c| c.peer == node) {
            return self
                .open
                .get_mut(i)
                .map(|c| c as &mut dyn PeerCall)
                .ok_or(CallError::Unreachable);
        }
        let addr = self.directory.addr(&node).ok_or(CallError::Unreachable)?;
        let c = dial(&self.me, node, addr, self.connect_ms).map_err(|e| {
            tracing::warn!(peer = ?node, error = ?e, "C4 dial to a storage peer failed");
            CallError::Unreachable
        })?;
        self.open.push(c);
        self.open
            .last_mut()
            .map(|c| c as &mut dyn PeerCall)
            .ok_or(CallError::Unreachable)
    }

    fn drop_session(&mut self, node: &NodeId) {
        self.open.retain(|c| c.peer != *node);
    }
}
