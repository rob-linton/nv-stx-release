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
//!   §3.13.1 rule 2). The handshake ([`ServiceClientVerifier`], an optional client certificate) checks the chain to the
//!   `svc` issuing anchors and the `prod` trust domain and cluster; this route then requires role `plugin-worker` with
//!   qualifier `cp-023`. Any other role or qualifier (the node's own `agent` leaf included), no certificate, and every
//!   session or bearer caller is 403 `ID_ROLE_MISMATCH`, before any byte of the body is read. The route is never
//!   served with a session and never over the console channel (its registry row is not channel-delegable).
//! - **Body.** At most `nv_stx_kms_proto::admin::MAX_REQUEST` bytes by `Content-Length`; a larger one is 413
//!   `ERR_LIMIT_EXCEEDED` before a byte of it is read and before any SCC write. The bytes are never decoded, changed or
//!   logged.
//! - **Relay.** One fresh SCC session per request (`nv_stx_mgmt_api::scc::relay_kms_admin`): `Hello`, the role's
//!   `HelloAck` checked against the current launch's instance token, `KmsAdmin` only if the role offered
//!   `kms-admin.v1`, then its `KmsAdminResult` as the 200 body (`application/octet-stream`). A refusal inside the
//!   result (`KMS_NOT_LEADER` with its leader hint included) is the KMS's and passes through unchanged. No session, a
//!   refused or capability-less `HelloAck`, or no answer is 503 `ERR_DEPENDENCY_UNAVAILABLE` (retryable).
//!
//! **Interim sources, owed** (each fails closed): the agent holds no `svc` trust bundle yet, so production starts
//! without anchors and refuses every caller; the revocation-feed check of SEAM-13 §3.13.1 rule 1 (serial and
//! admission lineage at the server's feed generation) needs that feed in the agent; the instance token is the one the
//! agent's KMS launch (`super::kms_launch`) holds after the helper ran that launch, so with no release activated, or a
//! launch the helper did not run, none is held and the relay answers 503; validity is judged on the system clock until
//! the agent has SEAM-06 trusted time.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_errors::{err, id};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_kms_proto::admin::MAX_REQUEST;
use nv_stx_mgmt_api::scc::{self, RelayError, SccTransport};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::ClusterId;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use tokio::io::AsyncRead;

use super::local::Refusal;
use super::session::{Answer, Head, read_body};

/// The route's path (SEAM-17 §3.21.3 registry row `system.kms.admin_requests.create`).
pub(crate) const ADMIN_REQUESTS_PATH: &str = "/v1/system/kms/admin-requests";
/// The only qualifier accepted: CP-023's provider process (SEAM-13 §3.13.1 rule 2).
pub(crate) const CP023_QUALIFIER: &str = "cp-023";
/// The only trust domain accepted (SEAM-13 §3.13.1 rule 1, INV-ID-17).
const PROD: &str = "prod";
/// The bound on each SCC send and receive: two exchanges stay inside the request deadline
/// (`listener::HEAD_TIMEOUT`, 10 s).
const SCC_TIMEOUT: Duration = Duration::from_secs(4);
/// The answer's media type: the `KmsAdminResult` protobuf, unchanged.
const RESULT_TYPE: &str = "application/octet-stream";

/// The `svc` issuing anchors and the cluster a service client's leaf must chain to and name (SEAM-13 §3.13.1).
#[derive(Debug, Clone)]
pub(crate) struct ServiceClientTrust {
    anchors: Vec<CertificateDer<'static>>,
    cluster: ClusterId,
}

impl ServiceClientTrust {
    /// The `svc` issuing CAs of the current trust bundle and this cluster; `None` without an anchor. Only tests build
    /// one until the agent receives the trust bundle (module docs, "Interim sources").
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(anchors: Vec<CertificateDer<'static>>, cluster: ClusterId) -> Option<Self> {
        (!anchors.is_empty()).then_some(Self { anchors, cluster })
    }

    /// §3.15 checks 1-3 for a client: the chain to an anchor at `now` with clientAuth, one identity URI, the `prod`
    /// trust domain and this cluster.
    fn verify(&self, chain: &[CertificateDer<'_>], now: UnixTime) -> Result<VerifiedLeaf, IdCode> {
        let leaf = VerifiedLeaf::verify(chain, &self.anchors, now, LeafUsage::ClientAuth)?;
        // SEAM-13 INV-ID-17: only the prod trust domain is accepted on agent.mgmt (§3.13.1 rule 1)
        leaf.require_domain(PROD, self.cluster)?;
        Ok(leaf)
    }

    /// The whole caller check of this route: a verified leaf of role `plugin-worker` with qualifier `cp-023`.
    pub(crate) fn admit_cp023(
        &self,
        chain: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), IdCode> {
        let leaf = self.verify(chain, now)?;
        let uri = leaf.uri();
        // SEAM-17 OD-MGT-08: cluster KmsAdmin comes from CP-023 only, so on agent.mgmt only its leaf reaches the E-23
        // route; any other role or qualifier, the node's own agent leaf included, is ID_ROLE_MISMATCH (SEAM-13
        // §3.13.1 rule 2)
        if uri.role() != ServiceRole::PluginWorker || uri.qualifier() != Some(CP023_QUALIFIER) {
            return Err(IdCode::RoleMismatch);
        }
        Ok(())
    }
}

/// The handshake half of the SEAM-13 §3.13.1 service-client sub-profile on `agent.mgmt`: an OPTIONAL client
/// certificate (human callers present none), which, when presented, must pass [`ServiceClientTrust`]'s checks 1-3.
/// The role is the route's check, so a well-chained leaf of another role connects and is answered `ID_ROLE_MISMATCH`.
#[derive(Debug)]
pub(crate) struct ServiceClientVerifier {
    trust: ServiceClientTrust,
    algs: WebPkiSupportedAlgorithms,
}

impl ServiceClientVerifier {
    pub(crate) fn new(trust: ServiceClientTrust) -> Self {
        Self {
            trust,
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
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let chain: Vec<CertificateDer<'_>> = std::iter::once(end_entity.clone())
            .chain(intermediates.iter().cloned())
            .collect();
        match self.trust.verify(&chain, now) {
            Ok(_) => Ok(ClientCertVerified::assertion()),
            Err(code) => {
                tracing::info!(
                    listener = "agent.mgmt",
                    refusal = %code,
                    "service client certificate refused at the handshake"
                );
                Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ))
            }
        }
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
    socket: PathBuf,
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

    /// Whether a launch is held (the tests' view of the launch state).
    #[cfg(test)]
    pub(crate) fn holds_launch(&self) -> bool {
        self.current().is_some()
    }

    /// The current launch's token, cloned under the lock; the guard is dropped on return.
    fn current(&self) -> Option<Arc<InstanceToken>> {
        self.launch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// [`SccTransport`] over the dialled supervisor socket.
struct Dialled(nv_stx_net::bind::UnixSeqpacketConn);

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

/// The relay this KMS card's agent serves: the service-client trust (`None`: no caller can be authenticated, so every
/// caller is refused) and the SCC end.
pub(crate) struct KmsRelay {
    trust: Option<ServiceClientTrust>,
    scc: Arc<dyn KmsScc>,
}

impl KmsRelay {
    pub(crate) fn new(trust: Option<ServiceClientTrust>, scc: Arc<dyn KmsScc>) -> Self {
        Self { trust, scc }
    }

    /// The handshake verifier `agent.mgmt` takes on this card; `None` without anchors (no client certificate is
    /// asked for).
    pub(crate) fn client_verifier(&self) -> Option<Arc<dyn ClientCertVerifier>> {
        self.trust
            .clone()
            .map(|t| Arc::new(ServiceClientVerifier::new(t)) as Arc<dyn ClientCertVerifier>)
    }
}

/// Whether `head` is this route's request: `POST` on exactly [`ADMIN_REQUESTS_PATH`].
pub(crate) fn is_route(head: &Head) -> bool {
    head.method == "POST" && head.target == ADMIN_REQUESTS_PATH
}

/// Serves one request of a caller whose TLS chain is `peer` (module docs).
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    peer: Option<&[CertificateDer<'static>]>,
    relay: &Arc<KmsRelay>,
) -> Answer {
    // the caller first, before a byte of the body: CP-023's svc leaf only (SEAM-13 §3.13.1 rule 2)
    let admitted = match (&relay.trust, peer) {
        (Some(trust), Some(chain)) => trust.admit_cp023(chain, UnixTime::now()),
        // no anchors, or no client certificate (a session or token caller): never this route's caller
        _ => Err(IdCode::RoleMismatch),
    };
    if let Err(code) = admitted {
        tracing::info!(
            route = ADMIN_REQUESTS_PATH,
            refusal = %code,
            "kms relay: caller refused"
        );
        return Answer::Refused(Refusal::problem(id::ID_ROLE_MISMATCH));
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

#[cfg(test)]
mod tests;
