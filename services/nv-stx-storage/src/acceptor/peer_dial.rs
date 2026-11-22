//! S4.32 slice S4: the coordinator's end of a C4 session, `Side::Initiator` from storage over SEAM-12 E-08 (storage to
//! a peer's `storage.rpc`, `tls.service` mTLS), the mirror of [`super::storage_peer`].
//!
//! The coordinator dials the address its bed source or catalog gives for a peer NODE ([`PeerDirectory`]); the peer is
//! then held to that node, never to its own claim:
//!
//! 0. egress (S4.32 S5 prerequisite, the XO's ruling (b) on #3672): the node is never this coordinator's own (M1), and
//!    the TCP connection is made only through nv-stx-net's egress funnel ([`egress::connect_until`]) under the E-08
//!    grant of that node's directory row (owner nv-stx-storage, Control plane, exactly that row's address), judged by
//!    the connector's [`EgressPolicy`] (a product caller passes [`egress::ProductionPolicy`]); a node with no row, or
//!    an address outside the grant, is refused before any connect;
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
//! deadline (the socket's read timeout). An inline REQUEST ends its stream (END_STREAM); (S4.32 S5) a windowed
//! `StageProtected` (S2b) leaves it open and posts its payload in the target's granted windows on that stream
//! ([`PeerConn::call_windowed`]), its EVENTs spending and returning the machine's event credits.
//!
//! S4.32 S5 prerequisites:
//!
//! - (S5.6 3a-R2) the node is dialled only while the coordinator's admitted set ([`super::peer_admitted`], fed from the
//!   `0x22` record) admits it: a Fenced or Removed member is refused before any connect ([`DialError::NotAdmitted`]).
//!   The session's link is marked when the node leaves the set, and its TCP stream is shut down then, so a request in
//!   flight ends at once with [`CallError::NotAdmitted`], never a silent success;
//! - (MED-4) before each REQUEST the session is held to the acceptor's own checks ([`DialTrust::session_admission`]:
//!   the coordinator's own decision and the peer's verified one, each unexpired and unrevoked by the feed); a failure
//!   refuses the request and ends the session. A SESSION_ERROR of the peer's carrying a SEAM-13 admission code (its
//!   close on a revocation, an expiry or a departure) is the same typed error.
#![cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "S4.32 S4: S5's replica3-server1 PUT dials peers; until then only tests do"
    )
)]

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{SessionCapKey, TLS_EXPORTER_LABEL, tls_exporter_context};
use nv_stx_errors::{err, id, registry};
use nv_stx_identity::decision::{AdmissionDecision, VerifiedDecision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::ServiceKeyStore;
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_kernel::authority::replica_write::ReplicaTarget;
use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPolicy, EgressPurpose, ServerIdentity,
    SystemResolver, Target,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_rpc::exec::service;
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{DecodeLimits, END_STREAM, FrameHeader, FrameType, HEADER_LEN};
use nv_stx_rpc::hello::{self, Transport};
use nv_stx_rpc::machine::{Action, LocalError, Session, SessionConfig};
use nv_stx_rpc::peer::MAX_WINDOW_POST;
use nv_stx_rpc::proto;
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::session::Side;
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{AdmissionId, NodeId};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use prost::Message;

use super::peer_admitted::{PeerAdmittedSet, PeerLink};
use super::storage_peer::peer_hello;
use super::{ExecAdmission, ProcessCtx, STORAGE_ROLE};
use crate::exec::peer_client::{CallError, PeerCall, PeerConnector};

/// The registered wire code of SEAM-13 `code` (never a literal).
fn id_wire(code: IdCode) -> u32 {
    registry::lookup_name(code.as_str())
        .map(registry::CodeEntry::code)
        .unwrap_or(err::ERR_INTERNAL)
        .get()
}

/// Whether a peer's SESSION_ERROR code is a SEAM-13 admission refusal: its close on a revoked or expired decision, a
/// departure from the admitted set, or no trusted time.
fn admission_wire(code: u32) -> bool {
    [
        id::ID_ADMISSION_MISSING,
        id::ID_ADMISSION_EXPIRED,
        id::ID_ADMISSION_REVOKED,
        id::ID_TIME_UNTRUSTED,
    ]
    .iter()
    .any(|c| c.get() == code)
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

// S4.32 S2f r2 (5): a test-only frame-level driver over a dialled session (PeerConn itself is unchanged)
#[cfg(test)]
pub(crate) mod open_stream;

/// The `storage.rpc` addresses of the cluster's storage nodes, from the bed source or catalog (never a peer's claim),
/// and the configuration generation that gave them (each row's E-08 grant is enabled by it).
#[derive(Clone, Debug)]
pub(crate) struct PeerDirectory {
    rows: Vec<(NodeId, SocketAddr)>,
    enabled_by: ConfigGeneration,
}

impl PeerDirectory {
    pub(crate) fn new(rows: Vec<(NodeId, SocketAddr)>, enabled_by: ConfigGeneration) -> Self {
        Self { rows, enabled_by }
    }

    /// The E-08 grant of `node`'s row and the address it covers, or `None` when the directory has no row for it.
    ///
    /// SEAM-12 §3.5 row E-08: owner nv-stx-storage, to a peer's `storage.rpc` on the Control plane, enabled by
    /// protection placement; the destination is exactly the row's address (a literal `Addr`, never a name or a
    /// range), redirects `Deny`, one connection, never expiring. The server identity is the svc check's
    /// (`ServicePeerServerVerifier` and the HELLO_ACK's admission), never the address dialled.
    pub(crate) fn grant(&self, node: &NodeId) -> Option<(EgressGrant, SocketAddr)> {
        let addr = self.rows.iter().find(|(n, _)| n == node).map(|(_, a)| *a)?;
        let grant = EgressGrant::new(
            None,
            EgressOwner::Storage,
            EgressPurpose::E08,
            NetworkPlane::Control,
            Destination::Addr(addr),
            ServerIdentity {
                dns_name: addr.ip().to_string(),
                trust_anchor: "svc-plane".to_owned(),
            },
            self.enabled_by,
        );
        Some((grant, addr))
    }
}

/// The one log name of an egress refusal: the denial reason, never the address.
fn egress_reason(e: NetError) -> &'static str {
    match e {
        NetError::EgressDenied { reason } => reason.as_str(),
        NetError::EgressUnreachable => "unreachable",
        NetError::EgressRedirectDenied => "redirect_denied",
        _ => "other",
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

    /// (S4.32 S5, MED-4) The per-request check of a Ready session to the peer whose decision `peer` was verified at
    /// HELLO: the acceptor's own source ([`ExecAdmission`]), over the coordinator's own current decision and its clock,
    /// and the peer's decision with the coordinator's revocation feed.
    fn session_admission(&self, peer: &AdmissionDecision) -> ExecAdmission;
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

    fn session_admission(&self, peer: &AdmissionDecision) -> ExecAdmission {
        ExecAdmission::of_peer(
            Arc::clone(&self.ident.held),
            self.ident.clock,
            peer,
            self.ident.feed.clone(),
        )
    }
}

/// What the coordinator presents and checks when it dials. (S4.32 S5 part 3, MED-2) Cloned into each peer lane's own
/// dialler; every field is shared or cheap to copy.
#[derive(Clone)]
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
    /// (S4.32 S5, S5.6 3a-R2) The admitted C4 peers, fed from the `0x22` record (shared with this node's acceptor).
    pub(crate) admitted: Arc<PeerAdmittedSet>,
}

impl ProcessCtx {
    /// (S4.32 S5 part 3) This node's dial identity for its C4 coordinator, from the identity its acceptor serves: its
    /// node, instance and `[topology]` labels, its svc leaf and key-store key ([`super::Identity::rpc_client_config`]),
    /// its trust-bundle generation, its CURRENT own decision and the `admission_ref` naming it, this context as the
    /// [`DialTrust`] (the acceptor's own decision checks), and `admitted`, the 0x22-fed set its acceptor admits by.
    /// `None` when the client configuration cannot be built (logged): the start then wires no copier.
    pub(crate) fn dial_identity(
        self: &Arc<Self>,
        admitted: Arc<PeerAdmittedSet>,
    ) -> Option<DialIdentity> {
        let ident = &self.ident;
        let client = match ident.rpc_client_config() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = ?e, "S4.32 S5: no C4 client configuration; no copier is wired");
                return None;
            }
        };
        let own = ident.held.current();
        let t = &self.topology;
        Some(DialIdentity {
            node_id: ident.node_id,
            instance_id: self.instance_id,
            instance_generation: self.instance_generation,
            topology: proto::Topology {
                site: t.site.clone(),
                rack: t.rack.clone(),
                server: t.server.clone(),
                topology_generation: crate::exec::topology_generation().get(),
            },
            keystore: Arc::clone(&ident.keystore),
            key_name: super::KEY_NAME.into(),
            bundle_generation: ident.bundle_generation,
            decision: own.bytes.clone(),
            admission_ref: ident.admission_ref(&own),
            client,
            trust: Arc::clone(self) as Arc<dyn DialTrust>,
            admitted,
        })
    }
}

/// Why a dial did not reach Ready.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DialError {
    /// The egress funnel refused the dial (no E-08 grant covering the target, or the policy refused its address), or
    /// TCP or TLS failed (a refused chain included).
    Connect,
    /// The node dialled is this coordinator's own: never a peer, never dialled (S4.32 M1).
    OwnNode,
    /// (S5.6 3a-R2) The node is not in the admitted set (its `0x22` entry Fenced, Removed or absent), or left it during
    /// the dial: never connected, or the connection dropped before Ready.
    NotAdmitted,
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
    /// (S5.6 3a-R2) Marked when the peer leaves the admitted set (which then shuts the TCP stream down).
    link: Arc<PeerLink>,
    /// (MED-4) Both decisions' expiry and revocation, read before each REQUEST and after its RESPONSE.
    admission: ExecAdmission,
    /// (MED-2) When this side last sent a frame: the acceptor's liveness counts from the last frame it received.
    last_sent: Instant,
    /// (S4.32 S5 copier) The peer's `ReplicaWrite` holder facts, all from the HELLO_ACK and decision this dial
    /// verified ([`replica_target_of`]); `None` when they do not name a storage service of the dialled node.
    replica_target: Option<ReplicaTarget>,
}

/// (S4.32 S5 copier) The `ReplicaWrite` holder facts of the acceptor `node`, every one from what the dial verified: its
/// HELLO_ACK `instance` and `admission_ref` (the ref already checked to name the verified decision and `node`), its
/// service `{node, Storage}`, and SEAM-14's `device_context_digest(node, key 30's device admission, key 33's service
/// key SPKI digest)` over the VERIFIED decision's service terms, exactly as the target derives its own
/// (`exec::serve::local_service`). `None` when the decision carries no service terms, the ref names another role or
/// node, or the device admission is not a valid id: the coordinator then mints nothing for this peer.
pub(crate) fn replica_target_of(
    node: NodeId,
    instance: nv_stx_types::topology::InstanceRef,
    admission: nv_stx_types::context::AdmissionRef,
    decision: &AdmissionDecision,
) -> Option<ReplicaTarget> {
    let terms = decision.service.as_ref()?;
    let service = ServiceInstanceRef {
        node,
        role: ServiceRole::Storage,
    };
    // SEAM-14 INV-AUZ-34: the admission names this storage service of the dialled node, never another
    if admission.service != service || decision.common.node_id != *node.as_bytes() {
        return None;
    }
    let device = AdmissionId::from_bytes(terms.device_decision.0).ok()?;
    let device_context_digest = nv_stx_auth::capability::device_context_digest(
        &node,
        &device,
        &terms.service_key_spki_sha256,
    );
    Some(ReplicaTarget {
        instance,
        service,
        admission,
        device_context_digest,
    })
}

/// (S4.32 S5 prerequisite MED-2) How long a C4 session may sit idle before the coordinator redials it instead of using
/// it: `ping_interval_ms × ping_miss_limit` of the acceptor's [`SessionConfig`] (15 s under the §3.25 defaults).
///
/// The acceptor PINGs after one `ping_interval_ms` with no frame from this side and closes `ping_miss_limit` intervals
/// after that PING (`machine.rs` liveness), so no earlier than `(ping_miss_limit + 1) × ping_interval_ms` (20 s) after
/// this side's last frame. An idle coordinator reads nothing, so it never answers that PING; a session older than this
/// bound may already be closed, and staging on it would fail as a Transport error the breaker charges to a healthy
/// peer. Redialling it first costs one handshake and keeps one interval of margin; no thread is held per idle session.
pub(crate) fn c4_idle_redial_ms(acceptor: &SessionConfig) -> u64 {
    acceptor
        .ping_interval_ms
        .saturating_mul(u64::from(acceptor.ping_miss_limit))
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

/// Dials `node` at `addr` under `grant` (its directory row's E-08 grant, [`PeerDirectory::grant`]), each resolved
/// address judged by `policy`, and runs the C4 handshake of the module doc. `connect_ms` bounds every wait, the TCP
/// connect included (its deadline is now + `connect_ms`).
///
/// # Errors
/// [`DialError::OwnNode`] when `node` is this coordinator's own, [`DialError::NotAdmitted`] when the admitted set does
/// not admit it, [`DialError::Connect`] when the grant is not an E-08 grant, does not cover `addr` or the policy
/// refuses it (all before any connect), and [`DialError`] for each later refusal; the connection is dropped.
pub(crate) fn dial(
    me: &DialIdentity,
    node: NodeId,
    grant: &EgressGrant,
    addr: SocketAddr,
    policy: &dyn EgressPolicy,
    connect_ms: u64,
) -> Result<PeerConn, DialError> {
    // S4.32 M1: this node is never its own peer, so two copies on one server never count as cross-server through a
    // loopback C4
    if node.as_bytes() == &me.node_id {
        tracing::warn!(peer = ?node, "C4 dial to this node's own id refused");
        return Err(DialError::OwnNode);
    }
    // SEAM-13 INV-ID-57: (S5.6 3a-R2) a Fenced or Removed member is never dialled; the link is taken in the same lock
    let Some(link) = me.admitted.link(node) else {
        tracing::warn!(
            role = "storage",
            peer_node = %node.to_text(),
            "C4 dial refused before any connect: the peer is not in the admitted set (its 0x22 member entry is \
             Fenced, Removed or absent)"
        );
        return Err(DialError::NotAdmitted);
    };
    // SEAM-12 INV-NET-28: a C4 dial is made only under a storage-owned E-08 grant on the Control plane
    if grant.owner != EgressOwner::Storage
        || grant.purpose != EgressPurpose::E08
        || grant.plane != NetworkPlane::Control
    {
        tracing::warn!(
            peer = ?node,
            purpose = grant.purpose.as_str(),
            "C4 dial refused: not a storage E-08 grant"
        );
        return Err(DialError::Connect);
    }
    let timeout = Duration::from_millis(connect_ms.max(1));
    // SEAM-12 INV-NET-28: through the egress funnel only; a target outside the grant, or an address the policy
    // refuses, is refused before any connect; the grant never expires, so its clock is not read
    let (tcp, _permit) = egress::connect_until(
        grant,
        &Target::Addr(addr),
        policy,
        &SystemResolver,
        0,
        Instant::now() + timeout,
    )
    .map_err(|e| {
        tracing::warn!(
            peer = ?node,
            grant = %grant.log_id(),
            code = e.code().name().unwrap_or("NET_EGRESS_DENIED"),
            reason = egress_reason(e),
            "C4 dial refused by the egress funnel"
        );
        DialError::Connect
    })?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|()| tcp.set_write_timeout(Some(timeout)))
        .map_err(|_| DialError::Connect)?;
    // (S5.6 3a-R2) the close-on-leave hook shuts this stream down, so a read in flight ends at once
    link.attach(tcp.try_clone().map_err(|_| DialError::Connect)?);
    // the grant's own literal address (an IP identity), never a name the peer chose
    let name = grant
        .server_identity
        .server_name_for(&grant.destination)
        .map_err(|_| DialError::Connect)?;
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
    // (S5.6 3a-R2) a node that left the set during the handshake gets no Ready session
    if link.left() {
        return Err(DialError::NotAdmitted);
    }
    tracing::info!(peer = ?node, "C4 session to a storage peer ready");
    Ok(PeerConn {
        s,
        session,
        peer: node,
        cap_key,
        negotiated: negotiated.features,
        started,
        link,
        admission: me.trust.session_admission(&v.decision),
        // the HELLO_FINISH was this side's last frame
        last_sent: Instant::now(),
        replica_target: replica_target_of(node, a.instance, a.admission_ref, &v.decision),
    })
}

impl PeerConn {
    /// (S4.32 S5) Before each REQUEST, and again after its RESPONSE arrived (`when` says which): the peer still in the
    /// admitted set, and both decisions unexpired and unrevoked (MED-4). A failure ends the session (its TCP stream shut
    /// down) and is the typed [`CallError::NotAdmitted`], so an answer that arrived after the peer was revoked, expired
    /// or left is never returned as a success.
    fn check(&mut self, when: &'static str) -> Result<(), CallError> {
        let code = if self.link.left() {
            IdCode::AdmissionMissing
        } else {
            // SEAM-13 INV-ID-31: loads and a clock read, no signature check per request
            match self.admission.check() {
                Ok(()) => return Ok(()),
                Err(e) => e.code(),
            }
        };
        // SEAM-08 INV-RPC-24: no stage sent, or counted, on a session whose peer left or whose admission ended
        tracing::warn!(
            role = "storage",
            peer_node = %self.peer.to_text(),
            code = code.as_str(),
            when,
            "C4 request refused and the session ended: the peer left the admitted set, or this node's or the peer's \
             admission decision expired or was revoked"
        );
        let _ = self.s.sock.shutdown(Shutdown::Both);
        Err(CallError::NotAdmitted(id_wire(code)))
    }

    /// Sends one frame. (S5.6 3a-R2) A send that fails because the close-on-leave hook shut the stream down is the typed
    /// refusal, never a Transport fault the breaker would charge to the departed peer.
    fn send(&mut self, h: &FrameHeader, body: &[u8]) -> Result<(), CallError> {
        match send(&mut self.s, h, body) {
            Ok(()) => {
                self.last_sent = Instant::now();
                Ok(())
            }
            Err(_) if self.link.left() => {
                Err(CallError::NotAdmitted(id_wire(IdCode::AdmissionMissing)))
            }
            Err(_) => Err(CallError::Transport),
        }
    }

    /// (S4.32 S5) Opens a PEER stream for `env` and sends it as the REQUEST, END_STREAM only with `end`.
    fn open_with(&mut self, env: &proto::Envelope, end: bool) -> Result<u64, CallError> {
        let id = self
            .session
            .open_stream_for(service::PEER, env.method)
            .map_err(|_| CallError::Transport)?;
        let body = env.encode_to_vec();
        let len = u32::try_from(body.len()).map_err(|_| CallError::Transport)?;
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Request,
            flags,
            id,
            len,
            self.session.decode_limits(),
        )
        .map_err(|_| CallError::Transport)?;
        self.send(&h, &body)?;
        if end {
            self.session
                .local_end(id)
                .map_err(|_| CallError::Transport)?;
        }
        Ok(id)
    }

    /// (S4.32 S5) Reads one frame within `until` and feeds it to the machine. A RESPONSE on `id` is returned (held to
    /// [`Self::check`] first); an EVENT on `id` has its credit returned unless it ended the stream, and its grants are
    /// queued in `grants`; any other frame returns `None`.
    fn pump(
        &mut self,
        id: u64,
        until: Instant,
        grants: &mut VecDeque<u32>,
    ) -> Result<Option<(proto::ResponseEnvelope, bool)>, CallError> {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(CallError::Deadline);
        }
        self.s
            .sock
            .set_read_timeout(Some(left))
            .map_err(|_| CallError::Transport)?;
        let Some((h, body)) = recv(&mut self.s, self.session.decode_limits()) else {
            // (S5.6 3a-R2) the close-on-leave hook shut the stream down under this read: the typed refusal, never a
            // transport fault or a silent success
            if self.link.left() {
                return Err(CallError::NotAdmitted(id_wire(IdCode::AdmissionMissing)));
            }
            return Err(if Instant::now() >= until {
                CallError::Deadline
            } else {
                CallError::Transport
            });
        };
        let actions = self.session.on_frame(h, &body, now_ms(self.started));
        self.run(actions)?;
        if h.stream_id() != id {
            return Ok(None);
        }
        let end = h.flags() & END_STREAM != 0;
        match h.frame_type() {
            FrameType::Response => {
                let r = proto::ResponseEnvelope::decode(body.as_slice())
                    .map_err(|_| CallError::Transport)?;
                // SEAM-13 INV-ID-11: (MED-4) a peer revoked, expired or departed while the request was in flight: its
                // answer is never a success, whatever the target said
                self.check("after its response arrived")?;
                Ok(Some((r, end)))
            }
            FrameType::Event => {
                // SEAM-08 INV-RPC-12: the target's event credit goes back once its EVENT is taken
                if !end {
                    let a = self
                        .session
                        .grant_credit(id, 1)
                        .map_err(|_| CallError::Transport)?;
                    self.run(vec![a])?;
                }
                let ev =
                    px::StreamEvent::decode(body.as_slice()).map_err(|_| CallError::Transport)?;
                if let Some(px::stream_event::Event::WindowGrant(g)) = ev.event {
                    grants.extend(g.grants.iter().map(|x| x.window_seq));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// (S4.32 S5) Sends `ev` on `id` (END_STREAM with `end`), spending one event credit; while none is left, the
    /// target's frames are taken ([`Self::pump`]) until it returns one. A terminal RESPONSE meanwhile is returned.
    fn post_event(
        &mut self,
        id: u64,
        ev: &px::StreamEvent,
        end: bool,
        until: Instant,
        grants: &mut VecDeque<u32>,
    ) -> Result<Option<proto::ResponseEnvelope>, CallError> {
        loop {
            match self.session.send_event(id) {
                Ok(()) => break,
                Err(LocalError::NoCredit) => {
                    if let Some((r, _)) = self.pump(id, until, grants)? {
                        return Ok(Some(r));
                    }
                }
                Err(_) => return Err(CallError::Transport),
            }
        }
        let body = ev.encode_to_vec();
        let len = u32::try_from(body.len()).map_err(|_| CallError::Transport)?;
        let flags = if end { END_STREAM } else { 0 };
        let h = FrameHeader::new(
            FrameType::Event,
            flags,
            id,
            len,
            self.session.decode_limits(),
        )
        .map_err(|_| CallError::Transport)?;
        self.send(&h, &body)?;
        if end {
            self.session
                .local_end(id)
                .map_err(|_| CallError::Transport)?;
        }
        Ok(None)
    }

    /// (S4.32 S5) Ends this side's half of `id` with a CANCEL (END_STREAM) when it is still open: the target releases a
    /// windowed stage on it at once (`on_cancel`), never only at the stall bound. Best effort: the call already failed.
    fn cancel_open(&mut self, id: u64) {
        if self.session.local_end(id).is_err() {
            return;
        }
        if let Ok(h) = FrameHeader::new(
            FrameType::Cancel,
            END_STREAM,
            id,
            0,
            self.session.decode_limits(),
        ) {
            let _ = self.send(&h, &[]);
        }
    }

    /// (S4.32 S5) [`PeerCall::call_windowed`] once the REQUEST is sent on `id`.
    fn windowed_on(
        &mut self,
        id: u64,
        payloads: &[&[u8]],
        until: Instant,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        let mut grants = VecDeque::new();
        let accepted = loop {
            if let Some((r, end)) = self.pump(id, until, &mut grants)? {
                break (r, end);
            }
        };
        let (r, end) = accepted;
        let is_accepted = r.status == nv_stx_rpc::status::RpcStatus::Ok.to_wire()
            && matches!(
                r.body,
                Some(proto::response_envelope::Body::StageAccepted(_))
            );
        if !is_accepted || end {
            // a refusal (or a terminal answer): no window follows
            return Ok(r);
        }
        if let Some(proto::response_envelope::Body::StageAccepted(a)) = &r.body {
            grants.extend(a.windows.iter().map(|g| g.window_seq));
        }
        let post = usize::try_from(MAX_WINDOW_POST).map_err(|_| CallError::Transport)?;
        let mut offset = 0u64;
        // SEAM-09 INV-TR-15: each window is one granted seq, at the stage's next offset, inside one record
        for chunk in payloads.iter().flat_map(|p| p.chunks(post)) {
            while grants.is_empty() {
                if let Some((r, _)) = self.pump(id, until, &mut grants)? {
                    return Ok(r);
                }
            }
            let Some(seq) = grants.pop_front() else {
                return Err(CallError::Transport);
            };
            let len = u32::try_from(chunk.len()).map_err(|_| CallError::Transport)?;
            let ev = px::StreamEvent {
                event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                    seq,
                    logical_offset: offset,
                    len,
                    window: chunk.to_vec(),
                    crc32c: nv_stx_format::crc32c::crc32c(chunk),
                })),
            };
            if let Some(r) = self.post_event(id, &ev, false, until, &mut grants)? {
                return Ok(r);
            }
            offset = offset.saturating_add(u64::from(len));
        }
        let end = px::StreamEvent {
            event: Some(px::stream_event::Event::StreamEnd(px::StreamEnd {
                total_len: offset,
            })),
        };
        if let Some(r) = self.post_event(id, &end, true, until, &mut grants)? {
            return Ok(r);
        }
        // the receipt follows the fdatasync; a grant queued before it is taken and dropped
        loop {
            if let Some((r, _)) = self.pump(id, until, &mut grants)? {
                return Ok(r);
            }
        }
    }

    fn run(&mut self, actions: Vec<Action>) -> Result<(), CallError> {
        // a SESSION_ERROR carrying an admission code (the acceptor's close on a revocation, an expiry or a departure) is
        // the typed refusal, whatever stream it abandoned first
        for a in &actions {
            if let Action::PeerError { error, .. } = a
                && admission_wire(error.wire_code)
            {
                return Err(CallError::NotAdmitted(error.wire_code));
            }
        }
        for a in actions {
            match a {
                Action::Send { header, body } => {
                    self.send(&header, &body)?;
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

    fn replica_target(&self) -> Option<ReplicaTarget> {
        self.replica_target
    }

    fn call(
        &mut self,
        env: &proto::Envelope,
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        self.check("before the request was sent")?;
        let deadline = Duration::from_millis(deadline_ms.max(1));
        let until = Instant::now() + deadline;
        let id = self.open_with(env, true)?;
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
                // (S5.6 3a-R2) the close-on-leave hook shut the stream down under this read: the typed refusal, never
                // a transport fault or a silent success
                if self.link.left() {
                    return Err(CallError::NotAdmitted(id_wire(IdCode::AdmissionMissing)));
                }
                return Err(if Instant::now() >= until {
                    CallError::Deadline
                } else {
                    CallError::Transport
                });
            };
            let actions = self.session.on_frame(h, &body, now_ms(self.started));
            self.run(actions)?;
            if h.frame_type() == FrameType::Response && h.stream_id() == id {
                let r = proto::ResponseEnvelope::decode(body.as_slice())
                    .map_err(|_| CallError::Transport)?;
                // SEAM-13 INV-ID-11: (MED-4) a peer revoked, expired or departed while the request was in flight: its
                // answer is never a success, whatever the target said
                self.check("after its response arrived")?;
                return Ok(r);
            }
        }
    }

    fn carries_windows(&self) -> bool {
        true
    }

    fn call_windowed(
        &mut self,
        env: &proto::Envelope,
        payloads: &[&[u8]],
        deadline_ms: u64,
    ) -> Result<proto::ResponseEnvelope, CallError> {
        self.check("before the request was sent")?;
        let until = Instant::now() + Duration::from_millis(deadline_ms.max(1));
        let id = self.open_with(env, false)?;
        let r = self.windowed_on(id, payloads, until);
        // SEAM-08 INV-RPC-16: whatever ended the call (an early answer, the deadline, a fault), this side's half is
        // closed, so the target's stage and its node-budget reservation go now
        self.cancel_open(id);
        r
    }
}

/// The coordinator's C4 sessions, dialled from the directory on first use, each under its row's E-08 grant.
pub(crate) struct DialConnector {
    me: DialIdentity,
    directory: PeerDirectory,
    /// Judges every address dialled: a product caller passes [`egress::ProductionPolicy`] (no loopback, ever).
    policy: Arc<dyn EgressPolicy + Send + Sync>,
    connect_ms: u64,
    /// (MED-2) A cached session idle this long is redialled before use ([`c4_idle_redial_ms`]).
    idle_redial_ms: u64,
    open: Vec<PeerConn>,
}

impl DialConnector {
    pub(crate) fn new(
        me: DialIdentity,
        directory: PeerDirectory,
        policy: Arc<dyn EgressPolicy + Send + Sync>,
        connect_ms: u64,
    ) -> Self {
        Self {
            me,
            directory,
            policy,
            connect_ms,
            // every storage acceptor runs the §3.25 defaults (`tcp.rs`)
            idle_redial_ms: c4_idle_redial_ms(&SessionConfig::default()),
            open: Vec::new(),
        }
    }

    /// The idle bound for peers whose acceptors run `acceptor` (a test's short liveness).
    #[cfg(test)]
    pub(crate) fn with_acceptor_config(mut self, acceptor: &SessionConfig) -> Self {
        self.idle_redial_ms = c4_idle_redial_ms(acceptor);
        self
    }
}

impl PeerConnector for DialConnector {
    fn session(&mut self, node: NodeId, within_ms: u64) -> Result<&mut dyn PeerCall, CallError> {
        // S4.32 M1: refused before any lookup or connect
        if node.as_bytes() == &self.me.node_id {
            tracing::warn!(peer = ?node, "C4 session to this node's own id refused");
            return Err(CallError::OwnNode);
        }
        // (S5.6 3a-R2) a cached session whose peer left the admitted set is never reused
        self.open.retain(|c| !c.link.left());
        // (MED-2) nor one idle past the acceptor's keepalive bound: it may be closed already (its
        // PINGs went unanswered), and a stage on it would fail as a Transport fault charged to a healthy peer's
        // breaker. It is dropped (its TCP stream closed) and the node redialled below; a failed redial is the dial's
        // own Unreachable
        let idle = Duration::from_millis(self.idle_redial_ms);
        self.open.retain(|c| {
            let stale = c.peer == node && c.last_sent.elapsed() >= idle;
            if stale {
                tracing::info!(
                    peer = ?node,
                    idle_ms = u64::try_from(c.last_sent.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "C4 session idle past the acceptor's keepalive bound: redialled before use"
                );
            }
            !stale
        });
        if let Some(i) = self.open.iter().position(|c| c.peer == node) {
            return self
                .open
                .get_mut(i)
                .map(|c| c as &mut dyn PeerCall)
                .ok_or(CallError::Unreachable);
        }
        // SEAM-13 INV-ID-57: (S5.6 3a-R2) the admitted set is checked before the directory and any connect
        if !self.me.admitted.admits(&node) {
            tracing::warn!(
                role = "storage",
                peer_node = %node.to_text(),
                "C4 session refused before any connect: the peer is not in the admitted set (its 0x22 member entry \
                 is Fenced, Removed or absent)"
            );
            return Err(CallError::NotAdmitted(id_wire(IdCode::AdmissionMissing)));
        }
        // SEAM-12 INV-NET-28: a node with no directory row has no E-08 grant, and is never dialled
        let Some((grant, addr)) = self.directory.grant(&node) else {
            tracing::warn!(peer = ?node, "C4 dial refused: no directory row, so no E-08 grant");
            return Err(CallError::Unreachable);
        };
        let c =
            // SEAM-08 INV-RPC-27: (S4.32 S5, #3900 M2) the dial is bounded by min(connect_ms, the slot's time left)
            dial(&self.me, node, &grant, addr, &*self.policy, self.connect_ms.min(within_ms.max(1))).map_err(|e| {
                tracing::warn!(peer = ?node, error = ?e, "C4 dial to a storage peer failed");
                match e {
                    DialError::OwnNode => CallError::OwnNode,
                    DialError::NotAdmitted => {
                        CallError::NotAdmitted(id_wire(IdCode::AdmissionMissing))
                    }
                    _ => CallError::Unreachable,
                }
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
