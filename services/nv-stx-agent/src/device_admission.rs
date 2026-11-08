//! The card's development device admission (WP-D3-17 B1; SEAM-13 §3.8, §3.10 rule 2, §3.17 INV-ID-44).
//!
//! While the node is in `Development` with a usable development root, the agent asks the development verifier
//! (`nv-stx-verifier serve`, off-card) for its card's device `AdmissionDecision` and holds it in memory, for the
//! `RequestServiceAdmission` relay (B2) to present. Nothing here issues, signs or decides anything: the agent relays
//! `DevelopmentNone` evidence and keeps the verifier's answer (SEAM-13 INV-ID-03).
//!
//! * **Configuration.** node.toml's `[development] verifier_endpoint`, `verifier_member_id` and
//!   `verifier_member_public_key` (all three or none, [`nv_stx_config::bootstrap::DevVerifier`]); without them no
//!   verifier is contacted. The verifier's TLS identity is checked against the card's own development root
//!   ([`DevMode::dev_root`]): its leaf must chain to that root with serverAuth and name role `verifier` in the root's
//!   trust domain (`VerifierServerCheck`). The decision must verify under the configured member key.
//! * **Client identity** (INV-ID-44: before device admission only the `MK` session may open a challenge). The card's
//!   `MK` certificate alone, signed through the role key store (`KeyStoreTlsKey`; `MK` never leaves it, INV-ID-14).
//! * **Exchange.** `OpenChallenge` (this node, `DevelopmentNone` only), then a `DevelopmentNone` bundle for that
//!   challenge sealed with `MK`'s fixed `r || s` signature over the forwarder message, then `SubmitEvidence`. The
//!   challenge's node, format and request are checked; its times are never compared with the agent's clock.
//! * **Held only if** (each a refusal that holds nothing): the decision verifies under SEAM-13 §3.10 rule 2 with the
//!   configured member key, the root's trust domain and this node's development cluster, audience `svc-issuer`,
//!   kind device; it names this node and this `MK` key epoch; its mode is `Development`; it answers the challenge and
//!   the bundle digest this exchange sent; and its usable window (below) is longer than [`SKEW_MARGIN_MS`].
//! * **Usable window** (fail closed, INV-ID-09). A held decision is returned by [`DeviceAdmission::current`] only while
//!   `now < usable_until`, where `usable_until = min(not_after, sent_at + (not_after - issued_at)) - SKEW_MARGIN_MS`:
//!   the decision's own expiry, shortened (never lengthened) by the decision's lifetime counted from when this agent
//!   asked (so a card clock behind the verifier's cannot stretch it) and by [`SKEW_MARGIN_MS`]. Past it the decision
//!   is dropped. It is also dropped as soon as the node leaves `Development` or the root it was obtained under is no
//!   longer the node's root.
//! * **Refresh.** At 2/3 of the usable window a new exchange runs. A failed refresh never touches the held decision:
//!   it stays only until its own `usable_until`, then none is held; retries back off from 1 s doubling to 60 s
//!   (SEAM-13 §3.25 `identity.renew_backoff_*`; no jitter, one card per verifier in development).
//! * **Wakeups.** None outside `Development`: the task waits on the development root's change notification, never a
//!   timer. In `Development` it sleeps until the refresh point or the next retry.
//!
//! The time source is the agent's wall-clock origin advanced by the monotonic clock (as the development state
//! machine's audit stamps), injected so the tests drive it; SEAM-06 trusted time is owed. The
//! `RequestServiceAdmission` relay (B2) is [`crate::service_admission`]; it presents [`DeviceAdmission::current`] and
//! reuses [`DeviceAdmission::connect`]. Out of slice: the revocation feed (no feed exists in the development verifier),
//! and hardware evidence formats.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_config::bootstrap::DevVerifier;
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster};
use nv_stx_identity::decision::{
    DecisionError, DecisionKind, DecisionMode, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::decode_challenge;
use nv_stx_identity::evidence::{ChallengePurpose, EvidenceFormat, EvidenceRequest};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, decode_body, encode_frame,
};
use nv_stx_types::id::NodeId;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::devmode::DevMode;
use crate::identity_floors::Keys;

#[cfg(test)]
pub(crate) mod tests;

/// The device decision's audience (SEAM-13 §3.10 key 19): the service-identity issuer the agent relays it to.
pub(crate) const DEVICE_AUDIENCE: &str = "svc-issuer";
/// How long before a decision's own end the agent stops holding it: a relayed decision is never presented in its last
/// seconds, where the verifier's clock (fsp01's host, not this card) may already read it expired. It only shortens.
pub(crate) const SKEW_MARGIN_MS: u64 = 30_000;
/// The TCP connect and TLS handshake deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The deadline of one request and its response.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// SEAM-13 §3.25 `identity.renew_backoff_initial_ms` / `identity.renew_backoff_max_ms`.
const BACKOFF_INITIAL_MS: u64 = 1_000;
const BACKOFF_MAX_MS: u64 = 60_000;
/// The server name sent; the verifier's leaf has no DNS or IP name, so the root and the URI are its identity.
const SERVER_NAME: &str = "verifier.invalid";

/// The agent's clock in Unix milliseconds.
pub(crate) type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The agent's clock: `wall_origin_ms` (the system clock read once at start) advanced by the monotonic clock, so it
/// never steps backwards (the source the development state machine stamps with; SEAM-06 trusted time is owed).
pub(crate) fn agent_clock(wall_origin_ms: u64) -> Clock {
    let origin = Instant::now();
    Arc::new(move || {
        let elapsed = u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        wall_origin_ms.saturating_add(elapsed)
    })
}

/// What the agent presents and binds a decision to: this card.
pub(crate) struct Card {
    /// The node's `NodeId`.
    pub(crate) node: NodeId,
    /// The `MK` key epoch the identity floors record.
    pub(crate) key_epoch: u64,
    /// The `MK` certificate (the management chain's second certificate), presented alone.
    pub(crate) mk_certificate: CertificateDer<'static>,
    /// The role key store that holds `MK`.
    pub(crate) keys: Keys,
}

/// The held decision as [`DeviceAdmission::current`] hands it out.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CurrentDecision {
    /// The signed device decision, as the verifier returned it (at most 4 KiB): what the `RequestServiceAdmission`
    /// relay presents (B2).
    pub(crate) bytes: Arc<[u8]>,
    /// The decision's `admission_id`.
    pub(crate) admission_id: [u8; 16],
    /// When the agent stops holding it (module doc, "Usable window").
    pub(crate) usable_until_ms: u64,
}

impl fmt::Debug for CurrentDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CurrentDecision")
            .field("admission_id", &hex(&self.admission_id))
            .field("usable_until_ms", &self.usable_until_ms)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Why a decision was not held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reject {
    /// SEAM-13 §3.10 rule 2 refused it (signature, trust domain, cluster, audience, kind, expiry, malformed).
    Decision(DecisionError),
    /// It names another node.
    OtherNode,
    /// It names another `MK` key epoch.
    OtherKeyEpoch,
    /// It is not a development decision.
    NotDevelopment,
    /// It does not answer the challenge and bundle this exchange sent.
    NotThisExchange,
    /// Its usable window is already empty.
    NoWindow,
}

/// Why an exchange failed; the held decision is unchanged by every variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The node is not in `Development` with a usable root (or left it during the exchange).
    NotInDevelopment,
    /// No TCP connection, TLS handshake or response in time.
    Unreachable(&'static str),
    /// The verifier refused, with its code.
    Refused(String),
    /// The verifier answered something this protocol does not allow.
    Protocol(&'static str),
    /// The key store could not sign.
    Signing,
    /// The decision was not held.
    Rejected(Reject),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::NotInDevelopment => {
                f.write_str("the node is not in development with a usable root")
            }
            Failure::Unreachable(what) => write!(f, "verifier unreachable: {what}"),
            Failure::Refused(code) => write!(f, "verifier refused: {code}"),
            Failure::Protocol(what) => write!(f, "verifier protocol: {what}"),
            Failure::Signing => f.write_str("the MK signature failed"),
            Failure::Rejected(Reject::Decision(e)) => write!(f, "decision refused: {e}"),
            Failure::Rejected(r) => write!(f, "decision refused: {r:?}"),
        }
    }
}

/// The held decision.
struct Held {
    bytes: Arc<[u8]>,
    admission_id: [u8; 16],
    usable_until_ms: u64,
    refresh_at_ms: u64,
    /// The development root it was obtained under (its certificate's SHA-256).
    root_sha256: [u8; 32],
}

impl Held {
    fn current(&self) -> CurrentDecision {
        CurrentDecision {
            bytes: Arc::clone(&self.bytes),
            admission_id: self.admission_id,
            usable_until_ms: self.usable_until_ms,
        }
    }
}

/// What one exchange brought back, before verification.
struct Obtained {
    bytes: Vec<u8>,
    challenge_id: [u8; 16],
    evidence_digest: [u8; 32],
    /// The agent's time before it asked (the start of the decision's lifetime as this card counts it).
    sent_at_ms: u64,
}

/// What the runner does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    /// No usable root: wait for the root to change.
    Idle,
    /// Run an exchange now.
    Attempt,
    /// Sleep until this time (the refresh point).
    WaitUntil(u64),
}

/// The card's device admission (module doc).
pub(crate) struct DeviceAdmission {
    dev: Arc<DevMode>,
    card: Card,
    verifier: DevVerifier,
    clock: Clock,
    held: Mutex<Option<Held>>,
    rng: SystemRandom,
}

impl DeviceAdmission {
    /// The device admission of `card` under `dev`'s development root, from the verifier `verifier`, on `clock`.
    pub(crate) fn new(dev: Arc<DevMode>, card: Card, verifier: DevVerifier, clock: Clock) -> Self {
        Self {
            dev,
            card,
            verifier,
            clock,
            held: Mutex::new(None),
            rng: SystemRandom::new(),
        }
    }

    /// The agent's time, Unix milliseconds.
    pub(crate) fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    fn slot(&self) -> MutexGuard<'_, Option<Held>> {
        // the slot is replaced whole, never left half-written
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The development root the decision is bound to, if the node is in `Development` with one.
    fn root(&self) -> Option<Arc<DevRoot>> {
        self.dev.dev_root().ok()
    }

    /// The held device decision at `now_ms`, or `None`: the accessor the `RequestServiceAdmission` relay presents
    /// from (B2). `None` when nothing is held, when `now_ms` is at or past its usable window, when the node is not in
    /// `Development`, or when the root it was obtained under is no longer the node's; in each of those cases the
    /// held decision is dropped.
    pub(crate) fn current(&self, now_ms: u64) -> Option<CurrentDecision> {
        let root = self.root();
        let mut slot = self.slot();
        let why = match (&*slot, &root) {
            (None, _) => return None,
            // SEAM-13 INV-ID-17: the decision goes with the development root (leaving Development drops it)
            (Some(_), None) => "the node is not in development with a usable root",
            (Some(h), Some(r)) if h.root_sha256 != r.fingerprint_sha256() => {
                "the development root changed"
            }
            // SEAM-13 INV-ID-09: usable only before its own expiry less the margin; nothing extends it
            (Some(h), Some(_)) if now_ms >= h.usable_until_ms => "its usable window ended",
            (Some(h), Some(_)) => return Some(h.current()),
        };
        if let Some(h) = slot.take() {
            tracing::info!(
                f.admission_id = hex(&h.admission_id).as_str(),
                f.reason = why,
                "device admission: the development device decision was dropped; none is held"
            );
        }
        None
    }

    /// What the runner does at `now_ms`.
    pub(crate) fn plan(&self, now_ms: u64) -> Plan {
        if self.root().is_none() {
            // drops a held decision, if any
            let _ = self.current(now_ms);
            return Plan::Idle;
        }
        if self.current(now_ms).is_none() {
            return Plan::Attempt;
        }
        match &*self.slot() {
            Some(h) if now_ms < h.refresh_at_ms => Plan::WaitUntil(h.refresh_at_ms),
            _ => Plan::Attempt,
        }
    }

    /// One exchange with the verifier: on success the new decision replaces the held one. On any failure the held
    /// decision is left exactly as it was (it is never extended; [`DeviceAdmission::current`] drops it at its own
    /// end).
    ///
    /// # Errors
    /// [`Failure`].
    pub(crate) async fn refresh(&self) -> Result<CurrentDecision, Failure> {
        let root = self.root().ok_or(Failure::NotInDevelopment)?;
        let purpose = if self.current(self.now_ms()).is_some() {
            ChallengePurpose::Refresh
        } else {
            ChallengePurpose::Boot
        };
        let got = self.obtain(&root, purpose).await?;
        self.accept(&root, &got, self.now_ms())
    }

    /// Verifies `got` (module doc, "Held only if") and holds it.
    fn accept(
        &self,
        root: &DevRoot,
        got: &Obtained,
        now_ms: u64,
    ) -> Result<CurrentDecision, Failure> {
        let held = self.verify(root, got, now_ms).map_err(Failure::Rejected)?;
        // a disable or a re-entry during the exchange discards the answer
        match self.root() {
            Some(r) if r.fingerprint_sha256() == held.root_sha256 => {}
            _ => return Err(Failure::NotInDevelopment),
        }
        let current = held.current();
        tracing::info!(
            f.admission_id = hex(&held.admission_id).as_str(),
            f.usable_until_ms = held.usable_until_ms,
            f.refresh_at_ms = held.refresh_at_ms,
            f.trust_domain = root.trust_domain(),
            "device admission: development device decision held"
        );
        *self.slot() = Some(held);
        Ok(current)
    }

    fn verify(&self, root: &DevRoot, got: &Obtained, now_ms: u64) -> Result<Held, Reject> {
        let node = *self.card.node.as_bytes();
        let cluster = dev_cluster(&self.card.node).map_err(|_| Reject::OtherNode)?;
        let members = [MemberKey {
            member_id: self.verifier.member_id,
            public_key: &self.verifier.member_public_key,
        }];
        let never_revoked = |_: &[u8; 16], _: u64| false;
        // SEAM-13 INV-ID-08: the consumer rule 2 in full, under the one member key the operator configured and the card's
        // own development trust domain and cluster; no revocation feed exists in the development verifier yet
        let ctx = VerifyContext {
            trust_domain: root.trust_domain(),
            cluster_id: *cluster.as_bytes(),
            audience: DEVICE_AUDIENCE,
            expected_kind: DecisionKind::Device,
            now_ms,
            member_keys: &members,
            require_production: false,
            is_revoked: &never_revoked,
            presented_spki_sha256: None,
        };
        let v = verify_decision(&got.bytes, &ctx).map_err(Reject::Decision)?;
        let c = &v.decision.common;
        // SEAM-13 INV-ID-44: only this card's own decision is held
        if c.node_id != node {
            return Err(Reject::OtherNode);
        }
        if c.key_epoch != self.card.key_epoch {
            return Err(Reject::OtherKeyEpoch);
        }
        // SEAM-13 INV-ID-45: a development root's verifier answers a development decision only
        if c.mode != DecisionMode::Development {
            return Err(Reject::NotDevelopment);
        }
        if c.challenge_id != got.challenge_id || c.evidence_digest != got.evidence_digest {
            return Err(Reject::NotThisExchange);
        }
        // SEAM-13 INV-ID-09: the window is the decision's own, shortened by the lifetime counted from this card's ask
        // and by the margin; never longer than not_after
        let lifetime = c.not_after_ms.saturating_sub(c.issued_at_ms);
        let usable_until_ms = c
            .not_after_ms
            .min(got.sent_at_ms.saturating_add(lifetime))
            .saturating_sub(SKEW_MARGIN_MS);
        // a window shorter than the margin is not held: its refresh point would be now, and nothing is gained
        if usable_until_ms <= now_ms.saturating_add(SKEW_MARGIN_MS) {
            return Err(Reject::NoWindow);
        }
        let window = usable_until_ms.saturating_sub(now_ms);
        Ok(Held {
            bytes: got.bytes.clone().into(),
            admission_id: c.admission_id,
            usable_until_ms,
            refresh_at_ms: now_ms.saturating_add(window / 3 * 2),
            root_sha256: root.fingerprint_sha256(),
        })
    }

    /// The development state machine the decision is bound to.
    pub(crate) fn dev(&self) -> &Arc<DevMode> {
        &self.dev
    }

    /// This card.
    pub(crate) fn card(&self) -> &Card {
        &self.card
    }

    /// The configured development verifier.
    pub(crate) fn verifier(&self) -> &DevVerifier {
        &self.verifier
    }

    /// A `verifier.api` session to the configured verifier as `client`, the verifier's leaf checked against `root`
    /// (module doc, "Configuration"): the `MK` certificate for the device exchange, the `agent` leaf for the service
    /// admission relay (B2).
    ///
    /// # Errors
    /// [`Failure::Protocol`] for a root or configuration rustls refuses; [`Failure::Unreachable`] for no connection or
    /// handshake in time.
    pub(crate) async fn connect(
        &self,
        root: &DevRoot,
        client: Arc<CertifiedKey>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, Failure> {
        let check = VerifierServerCheck::from_root(&root.certificate(), root.trust_domain())
            .map_err(|_| Failure::Protocol("the development root is not a trust anchor"))?;
        let cfg = verifier_api_client_config(client, check)
            .map_err(|_| Failure::Protocol("client configuration"))?;
        let name =
            ServerName::try_from(SERVER_NAME).map_err(|_| Failure::Protocol("server name"))?;
        let tcp =
            match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(self.verifier.endpoint))
                .await
            {
                Ok(Ok(t)) => t,
                _ => return Err(Failure::Unreachable("connect")),
            };
        match tokio::time::timeout(
            CONNECT_TIMEOUT,
            TlsConnector::from(Arc::new(cfg)).connect(name, tcp),
        )
        .await
        {
            Ok(Ok(s)) => Ok(s),
            _ => Err(Failure::Unreachable("TLS handshake")),
        }
    }

    /// OpenChallenge, the `DevelopmentNone` bundle, SubmitEvidence (module doc, "Exchange").
    async fn obtain(&self, root: &DevRoot, purpose: ChallengePurpose) -> Result<Obtained, Failure> {
        // SEAM-13 INV-ID-14: the TLS signature is the key store's; MK never leaves it
        let signer = KeyStoreTlsKey::new(Arc::clone(&self.card.keys), MK_KEY_NAME)
            .map_err(|_| Failure::Signing)?;
        // SEAM-13 INV-ID-44: before device admission the card presents its MK certificate alone
        let mk = Arc::new(CertifiedKey::new(
            vec![self.card.mk_certificate.clone()],
            Arc::new(signer),
        ));
        let mut tls = self.connect(root, mk).await?;
        let sent_at_ms = self.now_ms();
        let node = *self.card.node.as_bytes();
        let open = Message::OpenChallenge(OpenChallengeRequest {
            node_id: node.to_vec(),
            purpose: purpose.code(),
            formats_supported: vec![EvidenceFormat::DevelopmentNone.code()],
        });
        let challenge = match call(&mut tls, 1, &open).await? {
            Message::Challenge(c) => c.challenge,
            Message::Refusal(r) => return Err(Failure::Refused(r.code)),
            _ => return Err(Failure::Protocol("not a challenge")),
        };
        let w = decode_challenge(&challenge).map_err(|_| Failure::Protocol("challenge"))?;
        // the collector checks the challenge's node and what it asks for, never its times against this clock
        if w.node_id != node {
            return Err(Failure::Protocol("a challenge for another node"));
        }
        if w.format != EvidenceFormat::DevelopmentNone || w.request != EvidenceRequest::None {
            return Err(Failure::Protocol("a challenge for another format"));
        }
        let m = BundleManifest {
            evidence_id: self.random_id().ok_or(Failure::Signing)?,
            challenge_id: w.challenge_id,
            node_id: node,
            format: EvidenceFormat::DevelopmentNone,
            format_version: 1,
            key_epoch: self.card.key_epoch,
            // DevelopmentNone collects nothing
            collection: Collection {
                elapsed_ms: 0,
                task_id: None,
                source: None,
            },
            observations: Vec::new(),
            extensions: Vec::new(),
        };
        let keys = &self.card.keys;
        // evidence row 9: MK's fixed r || s signature over the forwarder message
        let wire = seal_bundle(&m, Vec::new(), Vec::new(), |msg| {
            keys.sign(MK_KEY_NAME, msg)
                .ok()
                .and_then(|der| der_to_fixed(&der))
        })
        .map_err(|_| Failure::Signing)?;
        let evidence_digest = sha256(&wire.manifest);
        let bytes = match call(&mut tls, 2, &Message::SubmitEvidence(wire.into())).await? {
            Message::Decision(d) => d.decision,
            Message::Refusal(r) => return Err(Failure::Refused(r.code)),
            _ => return Err(Failure::Protocol("not a decision")),
        };
        let _ = tls.shutdown().await;
        Ok(Obtained {
            bytes,
            challenge_id: w.challenge_id,
            evidence_digest,
            sent_at_ms,
        })
    }

    /// A random non-zero 16-byte identifier (SEAM-02: no identifier is all zero).
    fn random_id(&self) -> Option<[u8; 16]> {
        for _ in 0..8 {
            let mut b = [0u8; 16];
            self.rng.fill(&mut b).ok()?;
            if b.iter().any(|x| *x != 0) {
                return Some(b);
            }
        }
        None
    }

    /// The runner (module doc, "Refresh", "Wakeups"): returns only if the development state machine goes away.
    pub(crate) async fn run(self: Arc<Self>) {
        let mut changes = self.dev.root_changes();
        let mut backoff_ms = 0u64;
        loop {
            let now = self.now_ms();
            match self.plan(now) {
                Plan::Idle => {
                    backoff_ms = 0;
                    if changes.changed().await.is_err() {
                        return;
                    }
                }
                Plan::WaitUntil(at) => {
                    let sleep = Duration::from_millis(at.saturating_sub(now));
                    tokio::select! {
                        () = tokio::time::sleep(sleep) => {}
                        r = changes.changed() => if r.is_err() { return; },
                    }
                }
                Plan::Attempt => match self.refresh().await {
                    Ok(_) => backoff_ms = 0,
                    Err(Failure::NotInDevelopment) => {}
                    Err(e) => {
                        backoff_ms = next_backoff(backoff_ms);
                        let held = self.current(self.now_ms());
                        tracing::warn!(
                            f.reason = %e,
                            f.retry_in_ms = backoff_ms,
                            f.held_until_ms = held.as_ref().map_or(0, |h| h.usable_until_ms),
                            "device admission: no new development device decision; the held one (if any) is kept \
                             only until its own end"
                        );
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                            r = changes.changed() => if r.is_err() { return; },
                        }
                    }
                },
            }
        }
    }
}

/// SEAM-13 §3.25: 1 s, doubling, at most 60 s.
pub(crate) fn next_backoff(prev_ms: u64) -> u64 {
    if prev_ms == 0 {
        BACKOFF_INITIAL_MS
    } else {
        prev_ms.saturating_mul(2).min(BACKOFF_MAX_MS)
    }
}

/// One request and its response on `s`.
pub(crate) async fn call<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    request_id: u64,
    msg: &Message,
) -> Result<Message, Failure> {
    let frame = encode_frame(request_id, msg).map_err(|_| Failure::Protocol("request encoding"))?;
    let exchange = async {
        s.write_all(&frame)
            .await
            .map_err(|_| Failure::Unreachable("write"))?;
        s.flush().await.map_err(|_| Failure::Unreachable("write"))?;
        let mut head = [0u8; HEADER_LEN];
        s.read_exact(&mut head)
            .await
            .map_err(|_| Failure::Unreachable("read"))?;
        // the header bounds the body (MAX_BODY) before it is read
        let h = FrameHeader::decode(&head).map_err(|_| Failure::Protocol("frame header"))?;
        if h.request_id != request_id || h.frame_type.is_request() {
            return Err(Failure::Protocol("not the response to this request"));
        }
        let mut body = vec![0u8; usize::try_from(h.body_len).unwrap_or(0)];
        s.read_exact(&mut body)
            .await
            .map_err(|_| Failure::Unreachable("read"))?;
        decode_body(&h, &body).map_err(|_| Failure::Protocol("response body"))
    };
    tokio::time::timeout(CALL_TIMEOUT, exchange)
        .await
        .map_err(|_| Failure::Unreachable("response timeout"))?
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

/// An ECDSA P-256 signature from ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`, short-form lengths) to the fixed
/// 64-byte `r || s` the forwarder signature takes. `None` for anything else.
fn der_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    let rest = der.strip_prefix(&[0x30])?;
    let (&len, rest) = rest.split_first()?;
    if usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = der_uint(rest)?;
    let (s, rest) = der_uint(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    out.get_mut(32usize.checked_sub(r.len())?..32)?
        .copy_from_slice(r);
    out.get_mut(64usize.checked_sub(s.len())?..64)?
        .copy_from_slice(s);
    Some(out)
}

/// One DER INTEGER of at most 32 value bytes (its sign byte dropped), and the bytes after it.
fn der_uint(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = b.strip_prefix(&[0x02])?;
    let (&len, rest) = rest.split_first()?;
    let (v, rest) = rest.split_at_checked(usize::from(len))?;
    let v = match v {
        [0, tail @ ..] if tail.first().is_some_and(|x| x & 0x80 != 0) => tail,
        _ => v,
    };
    (!v.is_empty() && v.len() <= 32).then_some((v, rest))
}
