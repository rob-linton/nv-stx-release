//! Service-peer admission at an mTLS acceptor of another service (SEAM-13 §3.15 checks 1-7 over `tls.service`,
//! `svc-mtls-v1`; S4.17 / WP-D3-17-17). The first consumer is CP-020's `cp020.telemetry.checkpoint` (SEAM-12 0x0004,
//! ALPN `nvtel-ckpt/1`), which admits a collector's `plugin-worker/q/cp-020` leaf; `lb.telemetry.ingest` (0x0014) is
//! the next. Nothing here is CP-020 specific: the accepted `(role, qualifier)` pairs are the policy's.
//!
//! **Two halves, one admitted type.**
//! * [`ServicePeerVerifier`] is the rustls `ClientCertVerifier` of the handshake: the client chain verifies to the
//!   policy's anchors with clientAuth at the handshake time (§3.15 checks 1 and 2), its identity URI names the
//!   policy's trust domain and cluster (check 3), it carries exactly one admission URI (§3.12 SAN URI 2), and its
//!   `(role, qualifier)` is accepted (check 4). Passing it yields a TLS session and nothing else: no type of this
//!   module says "admitted".
//! * [`admit_service_peer`] runs after the handshake on the peer's chain taken from the completed connection, with the
//!   service decision the peer sent in its first application record (the consumer's framing; at most 16 KiB on
//!   0x0004, the decision itself at most 4 KiB). It re-runs checks 1-4 at the caller's trusted time and then the
//!   feed and decision checks (5-7). Only it returns an [`AdmittedService`], whose fields are private and which has no
//!   other constructor.
//!
//! **Nothing in the section path may run before [`admit_service_peer`] returns `Ok`.** The acceptor reads the
//! decision bytes, calls it, and on any `Err` closes the connection without reading or acting on another byte. A
//! handshake that passed is not an admission: the decision, the feed and the trusted-time validity are judged only by
//! [`admit_service_peer`].
//!
//! **Why the pure check is crate-private.** A certificate chain is public, and so is a decision once sent. A public
//! function that admitted from `(chain, decision)` bytes alone would make the pair a bearer token (INV-ID-08). Proof of
//! possession of the leaf key is the TLS 1.3 `CertificateVerify` of a completed handshake, so the public entry takes the
//! `rustls::ServerConnection` and reads the chain from it.
//!
//! **Order and codes** (first failure wins; existing `IdCode`s only):
//!
//! | # | Check | Code |
//! |---|---|---|
//! | 1 | chain to the policy's anchors, clientAuth, ECDSA P-256/P-384 (an unattested peer: another CA) | `ID_CERT_CHAIN_INVALID` |
//! | 2 | every certificate of the chain valid at trusted `now` | `ID_CERT_EXPIRED` (past notAfter), `ID_TIME_UNTRUSTED` (before notBefore) |
//! | 3 | exactly one identity URI (else `ID_CERT_CHAIN_INVALID`) in the grammar, naming the policy's domain and cluster (`dev-*` under a `prod` policy included) | `ID_TRUST_DOMAIN_MISMATCH` |
//! | 3a | exactly one admission URI (§3.12 SAN URI 2) | `ID_CERT_CHAIN_INVALID` |
//! | 4 | `(role, qualifier)` of the identity URI is an accepted pair | `ID_ROLE_MISMATCH` |
//! | 5a | the feed: a snapshot held, of the policy's trust domain and of its configured feed cluster, and fresh at `now` (§3.16 rule 3, fail closed) | `ID_REVOCATION_FEED_STALE` |
//! | 5b | the decision under §3.10 rule 2 through the feed: exactly one member key, kind service, domain and cluster, audience `peers`, `now < not_after`, production when the policy is `prod` (check 7), not revoked by any installed entry (`Node`, `DeviceDecision` (check 6), `Service`, `Certificate`), key 33 equal to the TLS leaf's SPKI SHA-256 | the decision's codes (`ID_ADMISSION_MISSING`, `ID_TRUST_DOMAIN_MISMATCH`, `ID_AUDIENCE_MISMATCH`, `ID_ADMISSION_EXPIRED`, `ID_DEVELOPMENT_MODE_FORBIDDEN`, `ID_ADMISSION_REVOKED`, `ID_KEY_POSSESSION_FAILED`) |
//! | 5c | the leaf's own serial is not a `Certificate` entry (as the KMS signer check, §3.19.1) | `ID_ADMISSION_REVOKED` |
//! | 5d | the decision names this leaf: its role and qualifier are the URI's | `ID_ROLE_MISMATCH` |
//! | 5e | its node is the URI's node and its admission is SAN URI 2's | `ID_ADMISSION_MISSING` |
//!
//! Check 8 (a HELLO `channel_binding_proof`) has no counterpart: the decision rides the TLS session whose handshake
//! proved the key, and the consumer's protocol has no HELLO. Check 9 is `tls.service` itself (TLS 1.3 only, the
//! service groups, no 0-RTT), built by [`service_peer_server_config`] through SEAM-12's `service_server_config`.
//!
//! Feature-free: every acceptor of a service peer links it; it signs nothing and holds no private key.

use core::fmt;
use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    ServerConnection, SignatureScheme,
};

use crate::decision::codec::MAX_MEMBER_KEYS;
use crate::decision::{DecisionKind, MemberKey, VerifyContext};
use crate::evidence::IdCode;
use crate::names::{
    LeafUsage, VerifiedLeaf, admission_uri_of, is_prod_trust_domain, is_qualifier, is_trust_domain,
};
use crate::peer_binding::leaf_spki_sha256;
use crate::revocation::{RevocationView, Subject};
use crate::tls::TlsConfigError;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, service_server_config};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{AdmissionId, ClusterId, NodeId};

/// The decision audience of a service peer, as every peer consumer and the verifier's service decisions use it
/// (SEAM-13 §3.10 key 19, `peers`).
pub const PEER_AUDIENCE: &str = "peers";

/// The default of `identity.feed.max_staleness_s` (SEAM-13 §3.25, 120 s), in milliseconds.
pub const DEFAULT_MAX_STALENESS_MS: u64 = 120_000;

/// CertificateVerify signatures of `svc-mtls-v1` leaves: ECDSA P-256 with SHA-256 (§3.12, P-256 leaves).
static SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    )],
};

/// Why a [`ServicePeerPolicy`] could not be built (a configuration error of the acceptor, never a peer outcome).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The trust domain is not `prod` or `dev-<id>` (§3.12).
    TrustDomain,
    /// No trust anchor, or one webpki cannot read as an anchor.
    Anchors,
    /// No admission-signer member key, more than [`MAX_MEMBER_KEYS`], or one listed twice.
    MemberKeys,
    /// No accepted `(role, qualifier)` pair, or a qualifier outside the §3.12 grammar.
    Accepted,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PolicyError::TrustDomain => "trust domain is not prod or dev-<id>",
            PolicyError::Anchors => "no usable trust anchor",
            PolicyError::MemberKeys => {
                "admission-signer member keys missing, duplicated or too many"
            }
            PolicyError::Accepted => "no accepted role, or a qualifier outside the grammar",
        })
    }
}

impl std::error::Error for PolicyError {}

/// What a service-peer acceptor admits: its own trust domain and cluster, the cluster its revocation feed names, the
/// issuing-CA anchors of its current trust bundle, the current admission-signer member keys, the `(role, qualifier)`
/// pairs the listener accepts and the feed staleness bound. Production passes `prod`; a policy in `prod` also requires
/// production decisions (check 7).
///
/// **Two clusters.** `cluster_id` is the peer's: its leaf's SAN URIs (check 3) and its decision (check 5b) must name
/// it. `feed_cluster_id` is the one the installed revocation feed names (check 5a), configured separately because the
/// verifier's feed names the verifier's own cluster, which need not be the peer's (a development verifier on another
/// card: each development card is its own cluster, OD-ID-17 Q4). It is storage's `identity.feed.cluster_id`.
#[derive(Clone)]
pub struct ServicePeerPolicy {
    trust_domain: String,
    cluster_id: ClusterId,
    feed_cluster_id: ClusterId,
    anchors: Vec<CertificateDer<'static>>,
    member_keys: Vec<([u8; 16], Vec<u8>)>,
    accepted: Vec<(ServiceRole, Option<String>)>,
    max_staleness_ms: u64,
}

impl fmt::Debug for ServicePeerPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServicePeerPolicy")
            .field("trust_domain", &self.trust_domain)
            .field("cluster_id", &self.cluster_id)
            .field("feed_cluster_id", &self.feed_cluster_id)
            .field("anchors", &self.anchors.len())
            .field("member_keys", &self.member_keys.len())
            .field("accepted", &self.accepted)
            .field("max_staleness_ms", &self.max_staleness_ms)
            .finish()
    }
}

impl ServicePeerPolicy {
    /// A policy. `accepted` pairs match exactly: `(PluginWorker, Some("cp-020"))` accepts only
    /// `.../role/plugin-worker/q/cp-020`, never an unqualified `plugin-worker` leaf or another qualifier.
    /// `feed_cluster_id` is the cluster the revocation feed names (`identity.feed.cluster_id`), never defaulted to
    /// `cluster_id`: a caller whose feed names the peer's cluster passes it twice.
    /// `max_staleness_ms` is `identity.feed.max_staleness_s` × 1000 ([`DEFAULT_MAX_STALENESS_MS`]); its range is the
    /// configuration loader's.
    ///
    /// # Errors
    /// [`PolicyError`].
    pub fn new(
        trust_domain: &str,
        cluster_id: ClusterId,
        feed_cluster_id: ClusterId,
        anchors: Vec<CertificateDer<'static>>,
        member_keys: &[MemberKey<'_>],
        accepted: Vec<(ServiceRole, Option<String>)>,
        max_staleness_ms: u64,
    ) -> Result<Self, PolicyError> {
        if !is_trust_domain(trust_domain) {
            return Err(PolicyError::TrustDomain);
        }
        if anchors.is_empty()
            || anchors
                .iter()
                .any(|a| webpki::anchor_from_trusted_cert(a).is_err())
        {
            return Err(PolicyError::Anchors);
        }
        if member_keys.is_empty()
            || member_keys.len() > MAX_MEMBER_KEYS
            || member_keys.iter().enumerate().any(|(i, k)| {
                member_keys
                    .iter()
                    .skip(i.saturating_add(1))
                    .any(|o| o.member_id == k.member_id || o.public_key == k.public_key)
            })
        {
            return Err(PolicyError::MemberKeys);
        }
        if accepted.is_empty()
            || accepted
                .iter()
                .any(|(_, q)| q.as_deref().is_some_and(|q| !is_qualifier(q)))
        {
            return Err(PolicyError::Accepted);
        }
        Ok(Self {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            feed_cluster_id,
            anchors,
            member_keys: member_keys
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            accepted,
            max_staleness_ms,
        })
    }

    /// The trust domain.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The peer's cluster (its leaf and decision).
    pub fn cluster_id(&self) -> ClusterId {
        self.cluster_id
    }

    /// The cluster the revocation feed names.
    pub fn feed_cluster_id(&self) -> ClusterId {
        self.feed_cluster_id
    }

    /// The accepted `(role, qualifier)` pairs.
    pub fn accepted(&self) -> &[(ServiceRole, Option<String>)] {
        &self.accepted
    }

    /// Whether the policy requires production credentials and decisions (its domain is `prod`; INV-ID-17).
    pub fn requires_production(&self) -> bool {
        is_prod_trust_domain(&self.trust_domain)
    }

    fn accepts(&self, role: ServiceRole, qualifier: Option<&str>) -> bool {
        self.accepted
            .iter()
            .any(|(r, q)| *r == role && q.as_deref() == qualifier)
    }
}

/// A service peer admitted by [`admit_service_peer`]: the only constructor, so holding one means every check of the
/// module table passed at the caller's trusted time. It holds no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedService {
    node_id: NodeId,
    role: ServiceRole,
    qualifier: Option<String>,
    admission_id: AdmissionId,
    generation: u64,
    not_after_ms: u64,
    feed_generation: u64,
}

impl AdmittedService {
    /// The peer's node (SAN URI 1, equal to the decision's): a consumer checks every node or producer its records name
    /// against it.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// The peer's role.
    pub fn role(&self) -> ServiceRole {
        self.role
    }

    /// The peer's qualifier (for a CP-020 leaf, `cp-020`). The certificate does not say which in-process CP-020 role
    /// (collector, baseline, publisher) the peer runs: that is the consumer's check against its assignment.
    pub fn qualifier(&self) -> Option<&str> {
        self.qualifier.as_deref()
    }

    /// The admission lineage (SAN URI 2, equal to the decision's key 3).
    pub fn admission_id(&self) -> AdmissionId {
        self.admission_id
    }

    /// The service decision's generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The decision's `not_after_ms`: the session ends no later (INV-ID-09; nothing extends it). The leaf's own
    /// `notAfter` is at most this by profile (§3.12) and was checked at `now` only.
    pub fn not_after_ms(&self) -> u64 {
        self.not_after_ms
    }

    /// The feed generation the admission was judged at (§3.15 check 5).
    pub fn feed_generation(&self) -> u64 {
        self.feed_generation
    }
}

/// The handshake-time half (§3.15 checks 1-4) on `chain` at `now`; returns the verified leaf and its admission URI.
fn check_leaf(
    chain: &[CertificateDer<'_>],
    now: UnixTime,
    policy: &ServicePeerPolicy,
) -> Result<(VerifiedLeaf, AdmissionId), IdCode> {
    check_leaf_for(chain, now, policy, LeafUsage::ClientAuth)
}

/// [`check_leaf`] for a leaf of `usage` (serverAuth when the peer is the server: [`ServicePeerServerVerifier`]).
fn check_leaf_for(
    chain: &[CertificateDer<'_>],
    now: UnixTime,
    policy: &ServicePeerPolicy,
    usage: LeafUsage,
) -> Result<(VerifiedLeaf, AdmissionId), IdCode> {
    // SEAM-13 INV-ID-31: checks 1-4 in order, first failure wins (chain, validity, domain, role)
    let leaf = VerifiedLeaf::verify(chain, &policy.anchors, now, usage)?;
    // SEAM-13 INV-ID-17: a leaf of another domain (dev-* under prod included) or cluster is refused before any role
    leaf.require_domain(&policy.trust_domain, policy.cluster_id)?;
    let first = chain.first().ok_or(IdCode::CertChainInvalid)?;
    let admission = admission_uri_of(first.as_ref())?;
    let uri = leaf.uri();
    if !policy.accepts(uri.role(), uri.qualifier()) {
        return Err(IdCode::RoleMismatch);
    }
    Ok((leaf, admission))
}

/// The whole check of the module table on `chain` (leaf first) and `decision_bytes` at trusted `now_ms`.
///
/// Crate-private: the caller must have proven possession of the leaf key (a completed TLS 1.3 handshake), which only
/// [`admit_service_peer`] guarantees (INV-ID-08).
pub(crate) fn verify_service_peer(
    chain: &[CertificateDer<'_>],
    decision_bytes: &[u8],
    now_ms: u64,
    view: &RevocationView,
    policy: &ServicePeerPolicy,
) -> Result<AdmittedService, IdCode> {
    let now = UnixTime::since_unix_epoch(core::time::Duration::from_millis(now_ms));
    let (leaf, admission) = check_leaf(chain, now, policy)?;
    let leaf_der = chain.first().ok_or(IdCode::CertChainInvalid)?;
    // SEAM-13 INV-ID-10: no snapshot, another domain's feed, a feed of another cluster than the configured feed cluster
    // (the verifier's, not necessarily the peer's), or a feed older than max_staleness: no new admission
    let feed_generation = view
        .generation()
        .filter(|_| {
            view.trust_domain() == policy.trust_domain
                && view.cluster_id() == *policy.feed_cluster_id.as_bytes()
                && view.is_fresh(now_ms, policy.max_staleness_ms)
        })
        .ok_or(IdCode::RevocationFeedStale)?;
    let keys: Vec<MemberKey<'_>> = policy
        .member_keys
        .iter()
        .map(|(id, k)| MemberKey {
            member_id: *id,
            public_key: k,
        })
        .collect();
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: &policy.trust_domain,
        cluster_id: *policy.cluster_id.as_bytes(),
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        // SEAM-13 INV-ID-17: a prod acceptor never admits a development decision (check 7)
        require_production: policy.requires_production(),
        // the feed's entries are applied by the view at the same step
        is_revoked: &never,
        // SEAM-13 INV-ID-08: the decision must bind the key the TLS handshake proved
        presented_spki_sha256: Some(
            leaf_spki_sha256(leaf_der.as_ref()).ok_or(IdCode::CertChainInvalid)?,
        ),
    };
    let v = view
        .verify_decision(decision_bytes, &ctx)
        .map_err(|e| e.code())?;
    // SEAM-13 INV-ID-10: the presented leaf's own serial, whatever serial the decision names (as §3.19.1's check)
    let serial = webpki::EndEntityCert::try_from(leaf_der)
        .map_err(|_| IdCode::CertChainInvalid)?
        .serial()
        .to_vec();
    if view
        .entries()
        .iter()
        .any(|e| matches!(&e.subject, Subject::Certificate { serial: s } if *s == serial))
    {
        return Err(IdCode::AdmissionRevoked);
    }
    let svc = v
        .decision
        .service
        .as_ref()
        .ok_or(IdCode::AdmissionMissing)?;
    let c = &v.decision.common;
    let uri = leaf.uri();
    // SEAM-13 INV-ID-08: the decision is this leaf's: the same role and qualifier (key 31, 32) ...
    if svc.role != u64::from(uri.role().code()) || svc.qualifier.as_deref() != uri.qualifier() {
        return Err(IdCode::RoleMismatch);
    }
    // ... the same node (key 4) and the lineage SAN URI 2 names (key 3)
    if c.node_id != *uri.node().as_bytes() || c.admission_id != *admission.as_bytes() {
        return Err(IdCode::AdmissionMissing);
    }
    Ok(AdmittedService {
        node_id: uri.node(),
        role: uri.role(),
        qualifier: uri.qualifier().map(str::to_owned),
        admission_id: admission,
        generation: c.generation,
        not_after_ms: c.not_after_ms,
        feed_generation,
    })
}

/// Admits the client of a completed `tls.service` handshake: `decision_bytes` is the service decision the peer sent
/// in its first application record, `now_ms` trusted time (SEAM-06 `QualifiedNow.upper`; a caller without trusted time
/// refuses with `ID_TIME_UNTRUSTED` before calling), `view` the acceptor's installed revocation feed.
///
/// **Nothing in the section path may run before this returns `Ok`.** On `Err` the acceptor closes the connection
/// with the code and reads nothing further. Every check of the module table runs here, the handshake-time ones again
/// at `now_ms`, so the result does not depend on how the connection's verifier was configured.
///
/// # Errors
/// `ID_CERT_CHAIN_INVALID` while the handshake is still in progress or without a client certificate; otherwise the
/// codes of the module table.
pub fn admit_service_peer(
    conn: &ServerConnection,
    decision_bytes: &[u8],
    now_ms: u64,
    view: &RevocationView,
    policy: &ServicePeerPolicy,
) -> Result<AdmittedService, IdCode> {
    // SEAM-13 INV-ID-08: possession is the completed handshake's CertificateVerify; before it there is no peer
    if conn.is_handshaking() {
        return Err(IdCode::CertChainInvalid);
    }
    let chain = conn.peer_certificates().ok_or(IdCode::CertChainInvalid)?;
    verify_service_peer(chain, decision_bytes, now_ms, view, policy)
}

/// The rustls client-certificate verifier of a service-peer listener: §3.15 checks 1-4 on the client chain at the
/// handshake time (the time rustls passes), with the policy's anchors, domain, cluster and accepted pairs. A client
/// certificate is mandatory. Passing it admits nothing ([`admit_service_peer`] does).
#[derive(Debug, Clone)]
pub struct ServicePeerVerifier {
    policy: Arc<ServicePeerPolicy>,
}

impl ServicePeerVerifier {
    /// A verifier under `policy`.
    pub fn new(policy: Arc<ServicePeerPolicy>) -> Self {
        Self { policy }
    }

    /// The policy.
    pub fn policy(&self) -> &ServicePeerPolicy {
        &self.policy
    }
}

impl ClientCertVerifier for ServicePeerVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        // SEAM-13 INV-ID-31: an unattested chain, an expired leaf, another domain or an unaccepted role fails the
        // handshake; the decision and the feed are admit_service_peer's
        match check_leaf(&chain, now, &self.policy) {
            Ok(_) => Ok(ClientCertVerified::assertion()),
            Err(IdCode::CertExpired) => Err(Error::InvalidCertificate(CertificateError::Expired)),
            Err(IdCode::TimeUntrusted) => {
                Err(Error::InvalidCertificate(CertificateError::NotValidYet))
            }
            Err(IdCode::CertChainInvalid) => {
                Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
            }
            Err(_) => Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: tls.service is TLS 1.3 only
        Err(Error::General("tls.service is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-08: the client's proof that it holds the leaf key the decision must bind
        verify_tls13_signature(message, cert, dss, &SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// The server's one certificate.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The server configuration of a service-peer listener: `leaf` (the acceptor's own `svc` leaf and its key) under
/// SEAM-12 `tls.service` (`nv_stx_net::tls::service_server_config`: TLS 1.3, the service groups, no early data, no
/// resumption), the listener's `alpn` (for 0x0004, `nvtel-ckpt/1`), clients judged by `clients`.
///
/// # Errors
/// [`TlsConfigError::Rustls`] when the leaf and key do not match or SEAM-12's builder refuses.
pub fn service_peer_server_config(
    leaf: Arc<CertifiedKey>,
    clients: Arc<ServicePeerVerifier>,
    alpn: &'static [&'static [u8]],
) -> Result<ServerConfig, TlsConfigError> {
    leaf.keys_match().map_err(TlsConfigError::Rustls)?;
    service_server_config(ServerIdentity::Node(Arc::new(Fixed(leaf))), clients, alpn)
        .map_err(|e| TlsConfigError::Rustls(Error::General(e.to_string())))
}

/// The rustls `ServerCertVerifier` of a service client dialling another service's `tls.service` listener (E-07:
/// nv-stx-lb to `storage.rpc`; S5.6-3a): §3.15 checks 1-4 on the server's chain at handshake time, the mirror of
/// [`ServicePeerVerifier`] with serverAuth. The server is judged by its svc identity (the policy's anchors, domain,
/// cluster and accepted roles, and one admission URI), never by a DNS name: the address dialled names no identity.
/// Passing it admits nothing. Which node the server must be is the caller's later check, against the server's verified
/// admission decision (for nvrpc/1, at HELLO_ACK), never a configured pin.
#[derive(Debug, Clone)]
pub struct ServicePeerServerVerifier {
    policy: Arc<ServicePeerPolicy>,
}

impl ServicePeerServerVerifier {
    /// A verifier under `policy`.
    pub fn new(policy: Arc<ServicePeerPolicy>) -> Self {
        Self { policy }
    }
}

impl rustls::client::danger::ServerCertVerifier for ServicePeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        // SEAM-13 INV-ID-31: an unattested chain, an expired leaf, another domain or an unaccepted role fails the
        // handshake before any application byte is sent
        match check_leaf_for(&chain, now, &self.policy, LeafUsage::ServerAuth) {
            Ok(_) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(IdCode::CertExpired) => Err(Error::InvalidCertificate(CertificateError::Expired)),
            Err(IdCode::TimeUntrusted) => {
                Err(Error::InvalidCertificate(CertificateError::NotValidYet))
            }
            Err(IdCode::CertChainInvalid) => {
                Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
            }
            Err(_) => Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: tls.service is TLS 1.3 only
        Err(Error::General("tls.service is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// The client's one certificate.
#[derive(Debug)]
struct FixedClient(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedClient {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The client configuration of a service dialling a service-peer listener: `leaf` (the client's own admitted `svc`
/// leaf and its key) under SEAM-12 `tls.service` (`nv_stx_net::tls::service_client_config`: TLS 1.3, the service
/// groups, no early data, no resumption), the listener's `alpn`, the server judged by `servers`.
///
/// # Errors
/// [`TlsConfigError::Rustls`] when the leaf and key do not match or SEAM-12's builder refuses.
pub fn service_peer_client_config(
    leaf: Arc<CertifiedKey>,
    servers: Arc<ServicePeerServerVerifier>,
    alpn: &'static [&'static [u8]],
) -> Result<rustls::ClientConfig, TlsConfigError> {
    leaf.keys_match().map_err(TlsConfigError::Rustls)?;
    nv_stx_net::tls::service_client_config(servers, Arc::new(FixedClient(leaf)), alpn)
        .map_err(|e| TlsConfigError::Rustls(Error::General(e.to_string())))
}

/// The SEAM-12 §3.3 ALPN of `storage.rpc` (0x0020), SEAM-08 `nvrpc/1`.
pub const NVRPC_ALPN: &[&[u8]] = &[b"nvrpc/1"];

#[cfg(test)]
mod tests;
