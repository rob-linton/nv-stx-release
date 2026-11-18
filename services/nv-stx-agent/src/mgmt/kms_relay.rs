//! `POST /v1/system/kms/admin-requests` on `agent.mgmt` of a KMS card (SEAM-17 §3.21.3 path 2, OD-MGT-08; SEAM-22
//! §3.19, OD-KMS-01; SEAM-12 E-23; SEAM-13 §3.13.1): the relay hop of a cluster key route. CP-023 sends a SEAM-22
//! `KmsAdminRequest`; this agent carries it unchanged to its own card's nv-stx-kms over the supervisor channel (SCC)
//! as `KmsAdmin` and answers the `KmsAdminResult` unchanged. The agent adds no authority: nv-stx-kms verifies the
//! SEAM-14 `KmsAdminAssertion` inside the request itself.
//!
//! - **Where.** Only when this node runs the KMS role ([`KmsRelay`] attached to the host; at start, the KMS unit's
//!   account is installed, the precedent of `agent.svcadmit.local`). Off a KMS card no relay is attached and the
//!   registry row answers as an absent route: 401 without a session, the concealed 404 with one.
//! - **Who.** Only CP-023's provider process, by its `svc` leaf `plugin-worker/q/cp-023` over mutual TLS (SEAM-13
//!   §3.13.1 rule 2). The handshake ([`ServiceClientVerifier`], an optional client certificate) checks only the
//!   certificate's handshake signature (review L4: a stray certificate never fails the handshake for the other
//!   `agent.mgmt` routes). This route then checks, in order, before any byte of the body is read: the chain to the
//!   trust bundle's `svc` issuing CAs (retired ones excluded) at now with clientAuth, the bundle's trust domain and
//!   cluster, a `dev-*` bundle only while the node is in development (SEAM-13 INV-ID-17), and role `plugin-worker`
//!   with qualifier `cp-023`; any failure, no certificate, and every session or bearer caller is 403
//!   `ID_ROLE_MISMATCH`. Then the bundle against the `0x8013` `trust_bundle_generation` floor, read only
//!   (`ID_FLOOR_ROLLBACK`), and the revocation feed (§3.13.1 rule 1): no feed configured or started is
//!   `ID_REVOCATION_FEED_STALE`, a revoked serial, node or lineage `ID_ADMISSION_REVOKED`. WP-D3-17 L2b (operator ruling
//!   q122): a running feed that is stale relays on every entry it applied and raises the alert (readiness advisory
//!   `revocation_feed_stale`, [`KmsRelay::alert_advisory`]; the watch's WARN and age gauge). The route is never served
//!   with a session and never over the console channel (its registry row is not channel-delegable).
//! - **Trust sources** (S4.17, [`source`]): `node.toml`'s `[identity.store]` (the signed bundle under its pinned root)
//!   and `[identity.feed]` (the verifier members, read with SEAM-13's feed client presenting the node's `MK`
//!   certificate). Either missing or refused never fails the agent's start: the relay stays closed, with a WARN naming
//!   the key and a readiness reason ([`KmsRelay::closed_reason`]).
//! - **Body.** At most `nv_stx_kms_proto::admin::MAX_REQUEST` bytes by `Content-Length`; a larger one is 413
//!   `ERR_LIMIT_EXCEEDED` before a byte of it is read and before any SCC write. The bytes are never decoded, changed or
//!   logged.
//! - **Relay.** One fresh SCC session per request (`nv_stx_mgmt_api::scc::relay_kms_admin`): `Hello`, the role's
//!   `HelloAck` checked against the current launch's instance token, `KmsAdmin` only if the role offered
//!   `kms-admin.v1`, then its `KmsAdminResult` as the 200 body (`application/octet-stream`). A refusal inside the
//!   result (`KMS_NOT_LEADER` with its leader hint included) is the KMS's and passes through unchanged. No session, a
//!   refused or capability-less `HelloAck`, or no answer is 503 `ERR_DEPENDENCY_UNAVAILABLE` (retryable).
//!
//! **Interim sources, owed** (each fails closed): the instance token is the one the agent's KMS launch
//! (`super::kms_launch`) holds after the helper ran that launch, so with no release activated, or a launch the helper
//! did not run, none is held and the relay answers 503; validity and the feed's age are judged on the system clock
//! until the agent has SEAM-06 trusted time.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_errors::{ErrorCode, err, id};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf, is_dev_trust_domain, lineage_of};
use nv_stx_identity::signing::LeafRevocation;
use nv_stx_identity::trust::{Plane, VerifiedTrustBundle, cert_spki_sha256};
use nv_stx_kms_proto::admin::MAX_REQUEST;
use nv_stx_mgmt_api::scc::{self, RelayError, SccTransport};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::ClusterId;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use tokio::io::AsyncRead;

use super::local::Refusal;
use super::session::{Answer, Head, read_body};

/// The route's path (SEAM-17 §3.21.3 registry row `system.kms.admin_requests.create`).
pub(crate) const ADMIN_REQUESTS_PATH: &str = "/v1/system/kms/admin-requests";
/// The only qualifier accepted: CP-023's provider process (SEAM-13 §3.13.1 rule 2).
pub(crate) const CP023_QUALIFIER: &str = "cp-023";
/// The bound on each SCC send and receive: two exchanges stay inside the request deadline
/// (`listener::HEAD_TIMEOUT`, 10 s).
const SCC_TIMEOUT: Duration = Duration::from_secs(4);
/// The answer's media type: the `KmsAdminResult` protobuf, unchanged.
const RESULT_TYPE: &str = "application/octet-stream";

/// The `svc` issuing anchors, trust domain, cluster and generation of the verified trust bundle a service client's
/// leaf must chain to and name (SEAM-13 §3.13.1). Only [`ServiceClientTrust::from_bundle`] makes one: no unsigned CA.
#[derive(Debug, Clone)]
pub(crate) struct ServiceClientTrust {
    anchors: Vec<CertificateDer<'static>>,
    trust_domain: String,
    cluster: ClusterId,
    generation: u64,
}

/// What the route's revocation step reads of an admitted CP-023 leaf (§3.13.1 rule 1).
#[derive(Debug)]
pub(crate) struct AdmittedLeaf {
    serial: Vec<u8>,
    node: [u8; 16],
    lineage: Vec<[u8; 16]>,
}

impl ServiceClientTrust {
    /// The bundle's `svc` plane (every CA whose SPKI digest is not `retired`), trust domain, cluster and generation.
    ///
    /// # Errors
    /// The reason, when the plane leaves no CA or the cluster is not a `ClusterId`.
    pub(crate) fn from_bundle(b: &VerifiedTrustBundle) -> Result<Self, &'static str> {
        let retired = &b.content().retired;
        // SEAM-13 INV-ID-12: a retired CA anchors nothing
        let anchors: Vec<CertificateDer<'static>> = b
            .plane(Plane::Svc)
            .iter()
            .filter(|c| cert_spki_sha256(c).is_some_and(|d| !retired.contains(&d)))
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        if anchors.is_empty() {
            return Err("the bundle names no usable svc issuing CA");
        }
        let cluster =
            ClusterId::from_bytes(b.cluster_id()).map_err(|_| "the bundle's cluster_id")?;
        Ok(Self {
            anchors,
            trust_domain: b.trust_domain().to_owned(),
            cluster,
            generation: b.generation(),
        })
    }

    /// §3.15 checks 1-3 for a client: the chain to an anchor at `now` with clientAuth, one identity URI, the bundle's
    /// trust domain and cluster; a `dev-*` bundle only while `development`.
    fn verify(
        &self,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
        development: bool,
    ) -> Result<VerifiedLeaf, IdCode> {
        let leaf = VerifiedLeaf::verify(chain, &self.anchors, now, LeafUsage::ClientAuth)?;
        leaf.require_domain(&self.trust_domain, self.cluster)?;
        // SEAM-13 INV-ID-17: a production node never accepts a dev-* credential (§3.13.1 rule 1)
        if is_dev_trust_domain(&self.trust_domain) && !development {
            return Err(IdCode::TrustDomainMismatch);
        }
        Ok(leaf)
    }

    /// The whole caller check of this route: a verified leaf of role `plugin-worker` with qualifier `cp-023`, and what
    /// the revocation step reads of it.
    pub(crate) fn admit_cp023(
        &self,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
        development: bool,
    ) -> Result<AdmittedLeaf, IdCode> {
        let leaf = self.verify(chain, now, development)?;
        let uri = leaf.uri();
        // SEAM-17 OD-MGT-08: cluster KmsAdmin comes from CP-023 only, so on agent.mgmt only its leaf reaches the E-23
        // route; any other role or qualifier, the node's own agent leaf included, is ID_ROLE_MISMATCH (SEAM-13
        // §3.13.1 rule 2)
        if uri.role() != ServiceRole::PluginWorker || uri.qualifier() != Some(CP023_QUALIFIER) {
            return Err(IdCode::RoleMismatch);
        }
        let der = chain.first().ok_or(IdCode::CertChainInvalid)?;
        Ok(AdmittedLeaf {
            serial: nv_stx_identity::cert::leaf_serial(der).ok_or(IdCode::CertChainInvalid)?,
            node: *uri.node().as_bytes(),
            lineage: lineage_of(der),
        })
    }
}

/// The handshake half of the SEAM-13 §3.13.1 service-client sub-profile on `agent.mgmt`: an OPTIONAL client
/// certificate (human callers present none). Review L4 on #2233: the handshake checks only the certificate's
/// `CertificateVerify` signature (the caller holds the key), never its chain, so a certificate that does not chain
/// to the `svc` anchors (a browser's smartcard, a stray client) never fails the handshake for the other routes. The
/// relay route runs every identity check itself ([`ServiceClientTrust::admit_cp023`]); no other route reads a client
/// certificate.
#[derive(Debug)]
pub(crate) struct ServiceClientVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ServiceClientVerifier {
    pub(crate) fn new() -> Self {
        Self {
            algs: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for ServiceClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // review L4: the chain is the relay route's check (admit_cp023), never the handshake's; rustls still verifies
        // the CertificateVerify signature with this certificate's key (verify_tls13_signature below)
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // tls.mgmt is TLS 1.3 only (SEAM-12 §3.6)
        Err(Error::General("tls.mgmt is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// The relay's SCC end: one `KmsAdminRequest` in, the role's `KmsAdminResult` bytes out.
pub(crate) trait KmsScc: Send + Sync {
    /// Relays `request` unchanged over a fresh SCC session.
    ///
    /// # Errors
    /// [`RelayError`].
    fn relay(&self, request: &[u8]) -> Result<Vec<u8>, RelayError>;
}

/// The KMS role's supervisor socket (SEAM-12 0x0005, `<runtime>/supervisor/kms/supervisor.sock`) and the instance
/// token of its current launch, which the agent's KMS launch (`super::kms_launch`) holds once the helper ran that
/// launch (SEAM-19 §3.6); without one nothing is dialled.
///
/// The token sits behind an `Arc` (an `InstanceToken` has no `Clone`), so a relay takes its own reference under the
/// lock and drops the guard before it dials: a relay waiting on the role never blocks another relay or a launch
/// changing the token (nv-stx7's review L1 on #2233).
pub(crate) struct SupervisorScc {
    /// The socket (also the unseal end's, `super::kms_unseal`).
    pub(super) socket: PathBuf,
    launch: Mutex<Option<Arc<InstanceToken>>>,
}

impl SupervisorScc {
    pub(crate) fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            launch: Mutex::new(None),
        }
    }

    /// A test's launch: the role behind `socket` was started with `token`.
    #[cfg(test)]
    pub(crate) fn launched(socket: PathBuf, token: InstanceToken) -> Self {
        Self {
            socket,
            launch: Mutex::new(Some(Arc::new(token))),
        }
    }

    /// Holds `token` as the current launch's: only a role whose `HelloAck` returns it is managed from now on. Called
    /// only after the helper's result says the launch carrying it ran.
    pub(crate) fn hold(&self, token: InstanceToken) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(token));
    }

    /// Holds no launch: every relay answers unavailable, without a dial, until the next [`SupervisorScc::hold`].
    pub(crate) fn release(&self) {
        *self.launch.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Whether the role behind the socket is the launch carrying `token`: one fresh SCC session's `Hello`, its
    /// `HelloAck` checked against `token` as the KMS role (`scc::check_hello_ack`, constant-time token match), then
    /// closed. The agent's start adopts a running role only on `Ok` (`super::kms_launch`); nothing else is sent.
    ///
    /// # Errors
    /// The dial failed, the role did not answer, or its `HelloAck` was refused (the text names why, never a token).
    pub(crate) fn proves(&self, token: &InstanceToken) -> Result<(), String> {
        let conn = nv_stx_net::bind::connect_unix_seqpacket(&self.socket, SCC_TIMEOUT)
            .map_err(|e| format!("the supervisor socket was not reached: {e:?}"))?;
        scc::SccSession::open(Dialled(conn), token, scc::Role::Kms)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Whether a launch is held (the tests' view of the launch state).
    #[cfg(test)]
    pub(crate) fn holds_launch(&self) -> bool {
        self.current().is_some()
    }

    /// The current launch's token, cloned under the lock; the guard is dropped on return (also the unseal end's gate,
    /// `super::kms_unseal`).
    pub(super) fn current(&self) -> Option<Arc<InstanceToken>> {
        self.launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// [`SccTransport`] over the dialled supervisor socket (also the cluster session verifier's, `super::cluster_session`).
pub(crate) struct Dialled(pub(crate) nv_stx_net::bind::UnixSeqpacketConn);

impl SccTransport for Dialled {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.0.send(packet)
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; scc::MAX_PACKET_BYTES];
        let n = self.0.recv(&mut buf)?;
        buf.truncate(n);
        Ok((n > 0).then_some(buf))
    }
}

impl KmsScc for SupervisorScc {
    fn relay(&self, request: &[u8]) -> Result<Vec<u8>, RelayError> {
        // no launch this agent supervises: there is no token to hold the role to, so nothing is dialled. The guard is
        // already dropped here: the dial and the session run on this relay's own reference to the token
        let token = self.current().ok_or(RelayError::Unavailable)?;
        let conn = nv_stx_net::bind::connect_unix_seqpacket(&self.socket, SCC_TIMEOUT)
            .map_err(|_| RelayError::Unavailable)?;
        // the role is managed only when its HelloAck returns this launch's token (SEAM-17 §3.21.1)
        scc::relay_kms_admin(&mut Dialled(conn), &token, request)
    }
}

/// S2.13 PR-3 (`dev-failpoints` only): the same supervisor-socket end, on storage's socket, relays storage failpoints:
/// one fresh session per request, held to the launch's token like the KMS relay, and nothing dialled without a launch.
#[cfg(feature = "dev-failpoints")]
impl crate::mgmt::console::faults::StorageFaults for SupervisorScc {
    fn relay(
        &self,
        request: scc::FaultRequest,
        audit: &mut dyn FnMut() -> bool,
    ) -> Result<scc::FaultResult, scc::FaultRelayError> {
        let launch = self.launch.lock().unwrap_or_else(PoisonError::into_inner);
        let token = launch.as_ref().ok_or(scc::FaultRelayError::Unavailable)?;
        let conn = nv_stx_net::bind::connect_unix_seqpacket(&self.socket, SCC_TIMEOUT)
            .map_err(|_| scc::FaultRelayError::Unavailable)?;
        scc::relay_fault(&mut Dialled(conn), token, request, audit)
    }
}

/// The revocation knowledge the route reads ([`LeafRevocation`]: `RevocationView` behind the feed client in
/// production, [`source::HeldFeed`]).
pub(crate) type RelayFeed = Arc<dyn LeafRevocation + Send + Sync>;

/// The `0x8013` `trust_bundle_generation` floor, read only (the SEAM-19 owner's rule 2): `Some(0)` without a floor,
/// `None` when the floor store cannot be read.
pub(crate) type FloorRead = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// The relay this KMS card's agent serves: the service-client trust (`None`: no caller can be authenticated, so every
/// caller is refused), the revocation feed and its staleness bound (`None`: every caller is refused, stale), the floor
/// read and the SCC end.
pub(crate) struct KmsRelay {
    trust: Option<ServiceClientTrust>,
    feed: Option<RelayFeed>,
    max_staleness_ms: u64,
    floor: FloorRead,
    scc: Arc<dyn KmsScc>,
    /// The closed cause last logged ([`KmsRelay::closed_reason`] WARNs once per change).
    warned: Mutex<Option<&'static str>>,
}

/// The readiness reasons of a closed relay (`data.reasons`, the SEAM-19 owner's rule 1), one per cause.
pub(crate) mod reason {
    /// `[identity.store]` absent, refused or unverifiable.
    pub(crate) const STORE_UNAVAILABLE: &str = "kms_relay_identity_store_unavailable";
    /// A `dev-*` bundle while the node is not in development (SEAM-13 INV-ID-17).
    pub(crate) const DEV_BUNDLE_ON_PRODUCTION: &str = "kms_relay_dev_bundle_on_production_node";
    /// The `0x8013` floor cannot be read.
    pub(crate) const FLOOR_UNAVAILABLE: &str = "kms_relay_floor_unavailable";
    /// The `0x8013` floor rose above the loaded bundle's generation after start.
    pub(crate) const BUNDLE_BELOW_FLOOR: &str = "kms_relay_bundle_below_floor";
    /// `[identity.feed]` absent, refused or not started.
    pub(crate) const FEED_UNAVAILABLE: &str = "kms_relay_identity_feed_unavailable";
    // (WP-D3-17 L2b) `kms_relay_identity_feed_stale` is retired: a stale feed no longer closes the relay; it raises the
    // shared advisory `revocation_feed_stale` ([`super::KmsRelay::alert_advisory`]) while the relay keeps relaying
}

impl KmsRelay {
    /// A relay with `trust`, no feed and no floor; [`KmsRelay::with_feed`] and [`KmsRelay::with_floor`] add them.
    pub(crate) fn new(trust: Option<ServiceClientTrust>, scc: Arc<dyn KmsScc>) -> Self {
        Self {
            trust,
            feed: None,
            max_staleness_ms: 0,
            floor: Arc::new(|| Some(0)),
            scc,
            warned: Mutex::new(None),
        }
    }

    /// This relay reading `feed`, fresh while its last message is at most `max_staleness_ms` old (§3.16 rule 3).
    pub(crate) fn with_feed(mut self, feed: Option<RelayFeed>, max_staleness_ms: u64) -> Self {
        self.feed = feed;
        self.max_staleness_ms = max_staleness_ms;
        self
    }

    /// This relay holding its bundle to `floor`.
    pub(crate) fn with_floor(mut self, floor: FloorRead) -> Self {
        self.floor = floor;
        self
    }

    /// The handshake verifier `agent.mgmt` takes on this card; `None` without anchors (no client certificate is
    /// asked for).
    pub(crate) fn client_verifier(&self) -> Option<Arc<dyn ClientCertVerifier>> {
        self.trust
            .as_ref()
            .map(|_| Arc::new(ServiceClientVerifier::new()) as Arc<dyn ClientCertVerifier>)
    }

    /// Why the relay refuses every caller now, on a node in development or not, as a stable readiness reason
    /// ([`reason`]; `data.reasons`, the SEAM-19 owner's rule 1); `None` while it can admit CP-023. A change of cause is
    /// logged once: a WARN naming the new cause, or an INFO when the relay opens.
    pub(crate) fn closed_reason(&self, development: bool) -> Option<&'static str> {
        let now = self.cause(development);
        let mut last = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if *last != now {
            match now {
                Some(cause) => tracing::warn!(
                    cause,
                    route = ADMIN_REQUESTS_PATH,
                    "kms relay: closed, every caller is refused"
                ),
                None => tracing::info!(route = ADMIN_REQUESTS_PATH, "kms relay: open"),
            }
            *last = now;
        }
        now
    }

    /// [`KmsRelay::closed_reason`]'s cause, in the route's check order.
    fn cause(&self, development: bool) -> Option<&'static str> {
        let Some(trust) = &self.trust else {
            return Some(reason::STORE_UNAVAILABLE);
        };
        if is_dev_trust_domain(&trust.trust_domain) && !development {
            return Some(reason::DEV_BUNDLE_ON_PRODUCTION);
        }
        match (self.floor)() {
            None => return Some(reason::FLOOR_UNAVAILABLE),
            Some(f) if trust.generation < f => return Some(reason::BUNDLE_BELOW_FLOOR),
            Some(_) => {}
        }
        match &self.feed {
            None => Some(reason::FEED_UNAVAILABLE),
            // WP-D3-17 L2b: a stale feed never closes the relay ([`KmsRelay::alert_advisory`])
            Some(_) => None,
        }
    }

    /// WP-D3-17 L2b (operator ruling q122): the readiness advisory `revocation_feed_stale` while the running feed is
    /// stale or not read yet since the agent started; the relay keeps relaying meanwhile. An advisory, never a reason
    /// (the SEAM-19 key owner's condition (a)). The crossing's WARN, its reminder and the age gauge are the feed client's
    /// watch (`nv_stx_identity::revocation::watch`).
    pub(crate) fn alert_advisory(&self) -> Option<nv_stx_config::readiness::AdvisoryCode> {
        let f = self.feed.as_ref()?;
        (!f.is_fresh(source::wall_ms(), self.max_staleness_ms))
            .then_some(nv_stx_identity::revocation::watch::FEED_STALE_ADVISORY)
    }

    /// The floor and revocation steps on an admitted leaf, in that order.
    fn current(&self, trust: &ServiceClientTrust, leaf: &AdmittedLeaf) -> Result<(), ErrorCode> {
        // SEAM-13 INV-ID-12: a bundle below the held trust_bundle_generation floor anchors nothing; read, never advanced
        match (self.floor)() {
            // the floor store is a dependency that may come back: a retryable 503, never a 500
            None => return Err(err::ERR_DEPENDENCY_UNAVAILABLE),
            Some(f) if trust.generation < f => return Err(id::ID_FLOOR_ROLLBACK),
            Some(_) => {}
        }
        // SEAM-13 INV-ID-10: no feed configured or started refuses (fail closed: the relay was never given revocation
        // knowledge). WP-D3-17 L2b (operator ruling q122): a running feed that is stale, or not read yet since the
        // agent started, relays on every entry it applied; its age is the watch's alert ([`KmsRelay::alert_advisory`]),
        // never a refusal
        let feed = self.feed.as_ref().ok_or(id::ID_REVOCATION_FEED_STALE)?;
        // SEAM-13 INV-ID-11: a revoked serial, node or admission lineage never reaches the KMS (§3.13.1 rule 1), stale
        // feed or not
        if feed.revokes_leaf(&leaf.serial, &leaf.node, &leaf.lineage) {
            return Err(id::ID_ADMISSION_REVOKED);
        }
        Ok(())
    }
}

/// Whether `head` is this route's request: `POST` on exactly [`ADMIN_REQUESTS_PATH`].
pub(crate) fn is_route(head: &Head) -> bool {
    head.method == "POST" && head.target == ADMIN_REQUESTS_PATH
}

/// Serves one request of a caller whose TLS chain is `peer` on a node in development or not (module docs).
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    peer: Option<&[CertificateDer<'static>]>,
    development: bool,
    relay: &Arc<KmsRelay>,
) -> Answer {
    // a change of closed cause is logged once, whoever asks first (readiness or a caller)
    let _ = relay.closed_reason(development);
    // the caller first, before a byte of the body: CP-023's svc leaf only (SEAM-13 §3.13.1 rule 2)
    let now_ms = source::wall_ms();
    let now = UnixTime::since_unix_epoch(Duration::from_millis(now_ms));
    let admitted = match (&relay.trust, peer) {
        (Some(trust), Some(chain)) => trust
            .admit_cp023(chain, now, development)
            .map(|leaf| (trust, leaf)),
        // no anchors, or no client certificate (a session or token caller): never this route's caller
        _ => Err(IdCode::RoleMismatch),
    };
    let (trust, leaf) = match admitted {
        Ok(a) => a,
        Err(code) => {
            tracing::info!(
                route = ADMIN_REQUESTS_PATH,
                refusal = %code,
                "kms relay: caller refused"
            );
            return Answer::Refused(Refusal::problem(id::ID_ROLE_MISMATCH));
        }
    };
    // then the bundle's floor and the revocation feed, still before a byte of the body
    if let Err(code) = relay.current(trust, &leaf) {
        tracing::info!(
            route = ADMIN_REQUESTS_PATH,
            refusal = %code,
            "kms relay: caller refused"
        );
        return Answer::Refused(Refusal::problem(code));
    }
    // The KmsAdminRequest bound (SEAM-22 MAX_REQUEST), by Content-Length, before a byte is read or anything is relayed
    let body = match read_body(s, &head, MAX_REQUEST).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    let scc = Arc::clone(&relay.scc);
    let relayed = tokio::task::spawn_blocking(move || scc.relay(&body)).await;
    match relayed {
        Ok(Ok(result)) => Answer::Text(200, RESULT_TYPE, result),
        Ok(Err(RelayError::Oversize)) => {
            Answer::Refused(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))
        }
        Ok(Err(e)) => {
            tracing::warn!(
                route = ADMIN_REQUESTS_PATH,
                error = %e,
                "kms relay: the KMS role is unavailable over the SCC"
            );
            Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE))
        }
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

pub(crate) mod source;

#[cfg(test)]
mod tests;
