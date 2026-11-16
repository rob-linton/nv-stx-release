//! The agent's device attestation loop (WP-D3-17 L1; SEAM-13 §3.7, §3.8, §3.10 rule 2, §3.17 `OpenChallenge` and
//! `SubmitEvidence`; INV-ID-03, INV-ID-44): the card's own device decision, held in memory for L2
//! (`RequestServiceAdmission` per hosted role), which is its only consumer.
//!
//! * **Dial.** The verifier members of `node.toml`'s `[identity.feed]` under the signed `[identity.store]` bundle, each
//!   over its own `verifier.api` session presenting the node's `MK` certificate: the feed client's dial
//!   (`kms_relay::source::voters`, `revocation::client::VerifierSession`). No listener and no configuration key of its
//!   own. A member that cannot be reached passes the attempt to the next one.
//! * **One attempt.** `OpenChallenge` for this node (purpose `Boot` until a decision was held, then `Refresh`), the
//!   evidence the challenge asks for from the [`EvidenceSource`] (the `DevelopmentNone` dev path today; L3's BF3 SPDM
//!   collector plugs in there), the bundle sealed with `MK`'s forwarder signature (`seal_bundle`), then
//!   `SubmitEvidence`. The agent relays evidence and never judges it (INV-ID-03).
//! * **Held decision.** Held only after §3.10 rule 2 passes here ([`DecisionTrust`]): exactly one current
//!   `admission-sign` member of the bundle signed it, the trust domain and cluster, audience `svc-issuer`, kind device,
//!   unexpired, `production` unless the bundle is `dev-*`; then this node and this `MK` key epoch.
//!   [`Attester::device_decision`] never answers an expired decision, whatever the loop is doing (fail closed).
//! * **Renewal** at [`Timing::renew_num`]/[`Timing::renew_den`] (2/3) of the decision's own lifetime.
//! * **Failures.** No member reachable, or a busy verifier (`ID_VERIFIER_OVERLOADED`, `ID_TIME_UNTRUSTED`): the held
//!   decision stays until its own expiry. Any other refusal, or a decision that fails the check above: the held
//!   decision is cleared at once. Both retry after a jittered, bounded backoff ([`Timing::backoff_min`] doubling up
//!   to [`Timing::backoff_max`]). `ID_ADMISSION_REVOKED`: cleared, logged at ERROR, and no retry until the `MK` key
//!   epoch changes (the verifier opens a new lineage only then).
//! * **Rate.** At most [`Timing::burst`] `OpenChallenge`s per [`Timing::window`]: the verifier's own per-node limit
//!   (SEAM-13 §3.25 `identity.verifier.challenge_burst_count`/`challenge_window_s`, 6 per 60 s), so the loop never
//!   provokes `ID_VERIFIER_OVERLOADED` itself.
//! * **Never fatal** (the SEAM-19 owner's rule 1): [`open`] always returns. An unusable input leaves the attester
//!   closed, with a WARN naming the key; readiness gets a reason while no decision is held ([`Attester::closed_reason`],
//!   [`reason`]). Without any `[identity]` table the node is not attested and nothing is attached.
//! * **Wakeups.** The loop sleeps until the next renewal, retry or expiry, and is woken early only by its stop. While
//!   revoked, or holding a `dev-*` bundle on a production node, it re-reads its gate every [`Timing::gate_poll`].
//! * **Time.** The system clock (`kms_relay::source::wall_ms`), as the relay, until the agent has SEAM-06 trusted time.
//! * **Revocation.** L1 does not re-check a held decision against the revocation feed between renewals (no feed client
//!   runs off a KMS card); a revocation reaches the loop as the verifier's `ID_ADMISSION_REVOKED` at the next attempt,
//!   and each consumer of the decision checks the feed itself (§3.10 rule 2).

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_config::bootstrap::{Identity, IdentityInput};
use nv_stx_identity::cert::dev_root::dev_cluster;
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, MemberKey, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::bundle::{BundleManifest, Collection, seal_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, decode_challenge};
use nv_stx_identity::evidence::{ChallengePurpose, EvidenceFormat, EvidenceRequest, IdCode};
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::revocation::client::{FeedVoter, VerifierSession};
use nv_stx_identity::trust::{Capability, VerifiedTrustBundle};
use nv_stx_identity::verifier_rpc::{Message, OpenChallengeRequest};
use nv_stx_types::id::NodeId;

use crate::identity_floors::Keys;
use crate::mgmt::kms_relay::source;

pub(crate) mod service;
#[cfg(test)]
mod tests;

/// The device decision's audience (SEAM-13 §3.10 key 19): the service-identity issuer, which L2 presents it to.
const DEVICE_AUDIENCE: &str = "svc-issuer";

/// The readiness reasons while no device decision is held (`data.reasons`, the SEAM-19 owner's rule 1; the style of
/// S4.17's `kms_relay_*`), one per cause.
pub(crate) mod reason {
    /// `[identity.store]` or `[identity.feed]` absent, refused or unverifiable, or no `MK` certificate.
    pub(crate) const IDENTITY_UNAVAILABLE: &str = "device_attestation_identity_unavailable";
    /// A `dev-*` bundle while the node is not in development (SEAM-13 INV-ID-17).
    pub(crate) const DEV_BUNDLE_ON_PRODUCTION: &str =
        "device_attestation_dev_bundle_on_production_node";
    /// No decision yet (the first attempt is pending, or the last one failed locally).
    pub(crate) const NO_DECISION: &str = "device_attestation_no_decision";
    /// No verifier member answered, or the one that did was busy; a held decision expired meanwhile.
    pub(crate) const VERIFIER_UNREACHABLE: &str = "device_attestation_verifier_unreachable";
    /// The verifier refused, or its decision failed the agent's check; the held decision was cleared.
    pub(crate) const REFUSED: &str = "device_attestation_refused";
    /// `ID_ADMISSION_REVOKED`: no retry until the `MK` key epoch changes.
    pub(crate) const REVOKED: &str = "device_attestation_revoked";
}

/// The loop's schedule.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    /// The first retry delay after a failure.
    pub(crate) backoff_min: Duration,
    /// The longest retry delay.
    pub(crate) backoff_max: Duration,
    /// Renewal at `renew_num / renew_den` of the decision's lifetime.
    pub(crate) renew_num: u64,
    /// See [`Timing::renew_num`].
    pub(crate) renew_den: u64,
    /// `OpenChallenge`s at most per [`Timing::window`].
    pub(crate) burst: usize,
    /// The rate window.
    pub(crate) window: Duration,
    /// How often a revoked or production-gated loop re-reads its gate.
    pub(crate) gate_poll: Duration,
}

impl Timing {
    /// The production schedule: retries from 1 s to 60 s, renewal at 2/3, the verifier's 6 per 60 s.
    pub(crate) const PRODUCTION: Timing = Timing {
        backoff_min: Duration::from_secs(1),
        backoff_max: Duration::from_secs(60),
        renew_num: 2,
        renew_den: 3,
        burst: 6,
        window: Duration::from_secs(60),
        gate_poll: Duration::from_secs(60),
    };
}

/// The evidence a collector returns for one challenge.
#[derive(Debug)]
pub(crate) struct Collected {
    /// Manifest key 6.
    pub(crate) format_version: u16,
    /// The vendor evidence blob.
    pub(crate) vendor_evidence: Vec<u8>,
    /// The DER device chain, leaf first.
    pub(crate) vendor_cert_chain: Vec<Vec<u8>>,
    /// Manifest key 10 (its `elapsed_ms` is filled by the loop).
    pub(crate) collection: Collection,
}

/// The evidence seam: what the card can produce for a challenge. L3's BF3 SPDM collector is a second implementation.
pub(crate) trait EvidenceSource: Send + Sync {
    /// The formats offered in `OpenChallenge`, most preferred first.
    fn formats(&self) -> Vec<EvidenceFormat>;
    /// The evidence answering `challenge`, whose node and format the loop has already checked.
    ///
    /// # Errors
    /// Why nothing could be collected (a static reason).
    fn collect(&self, challenge: &ChallengeWire) -> Result<Collected, &'static str>;
}

/// The development path the verifier accepts today: `DevelopmentNone`, no vendor evidence and no hardware claim
/// (SEAM-13 INV-ID-45: such a decision is never `production`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct DevelopmentNone;

impl EvidenceSource for DevelopmentNone {
    fn formats(&self) -> Vec<EvidenceFormat> {
        vec![EvidenceFormat::DevelopmentNone]
    }

    fn collect(&self, challenge: &ChallengeWire) -> Result<Collected, &'static str> {
        if challenge.format != EvidenceFormat::DevelopmentNone
            || !matches!(challenge.request, EvidenceRequest::None)
        {
            return Err("the challenge asks for evidence DevelopmentNone cannot give");
        }
        Ok(Collected {
            format_version: 1,
            vendor_evidence: Vec::new(),
            vendor_cert_chain: Vec::new(),
            collection: Collection {
                elapsed_ms: 0,
                task_id: None,
                source: None,
            },
        })
    }
}

/// One request session on a verifier member.
pub(crate) trait Exchange {
    /// Sends `m` and reads its answer.
    ///
    /// # Errors
    /// The session failed (a static reason).
    fn call(&mut self, m: &Message) -> Result<Message, &'static str>;
}

/// The verifier members the loop dials, by index.
pub(crate) trait Dial: Send + Sync {
    /// How many members there are.
    fn members(&self) -> usize;
    /// A session to member `i`.
    ///
    /// # Errors
    /// The member cannot be reached (a static reason).
    fn open(&self, i: usize) -> Result<Box<dyn Exchange>, &'static str>;
}

impl Exchange for VerifierSession {
    fn call(&mut self, m: &Message) -> Result<Message, &'static str> {
        VerifierSession::call(self, m)
    }
}

/// The feed's voters as the attestation dial.
struct VoterDial(Vec<FeedVoter>);

impl Dial for VoterDial {
    fn members(&self) -> usize {
        self.0.len()
    }

    fn open(&self, i: usize) -> Result<Box<dyn Exchange>, &'static str> {
        let voter = self.0.get(i).ok_or("no such member")?;
        Ok(Box::new(VerifierSession::connect(voter)?))
    }
}

/// The cluster `b` places `node` in: the bundle's, or on a development trust domain the node's development cluster.
/// The one rule for the device decisions' cluster ([`DecisionTrust::from_bundle`]) and the cluster login's
/// (`mgmt::realm_confirm`, S1.18 wiring).
///
/// # Errors
/// The reason, when the node's development cluster cannot be derived.
pub(crate) fn cluster_of(b: &VerifiedTrustBundle, node: &NodeId) -> Result<[u8; 16], &'static str> {
    // a development card is its own cluster (SEAM-13 OD-ID-17 Q4): the development verifier names the card's, never
    // the feed's
    if is_dev_trust_domain(b.trust_domain()) {
        Ok(*dev_cluster(node)
            .map_err(|_| "the node's development cluster")?
            .as_bytes())
    } else {
        Ok(b.cluster_id())
    }
}

/// (S1.18 wiring) The agent's cluster from `[identity.store]`'s verified trust bundle at or above `floor` (the held
/// `trust_bundle_generation`), by [`login_cluster`]: never from a request or a configuration literal.
///
/// # Errors
/// The reason: no usable `[identity.store]`, no floor, a bundle that does not verify, or a zero cluster.
pub(crate) fn agent_cluster(
    identity: &Identity,
    floor: Option<u64>,
) -> Result<nv_stx_types::id::ClusterId, String> {
    let IdentityInput::Set(store) = &identity.store else {
        return Err("identity.store is absent or refused".to_owned());
    };
    let floor = floor.ok_or("the trust_bundle_generation floor cannot be read")?;
    let (_, bundle) =
        source::load_trust(store, floor).map_err(|c| format!("{}: {}", c.key, c.reason))?;
    login_cluster(&bundle)
}

/// (S1.18; the SEAM-13 owner's ruling, 16 November 2026) The cluster the cluster login's realm confirm compares
/// storage's answer with: the cluster the VERIFIED trust bundle names, in every trust domain, exactly as a production
/// agent's ([`cluster_of`]'s non-development branch). OD-ID-17 Q4's `dev_cluster(node)` is how the on-card development
/// root mints its own leaves (`dev_svc_uri`); it never overrides a verified bundle that names a provisioned cluster
/// (the t1 bed's `dev-t1`). Device decisions keep [`cluster_of`]. A bundle naming another cluster than storage's verified
/// catalog is still refused by the confirm (`Refusal::OtherCluster`).
///
/// # Errors
/// The bundle names the zero cluster.
pub(crate) fn login_cluster(
    bundle: &VerifiedTrustBundle,
) -> Result<nv_stx_types::id::ClusterId, String> {
    nv_stx_types::id::ClusterId::from_bytes(bundle.cluster_id())
        .map_err(|_| "the trust bundle names no cluster".to_owned())
}

/// What a device decision must satisfy to be held: the bundle's trust domain, the decision's cluster and the
/// bundle's current `admission-sign` member keys (SEAM-13 §3.10 rule 2).
#[derive(Clone)]
pub(crate) struct DecisionTrust {
    trust_domain: String,
    cluster_id: [u8; 16],
    members: Vec<([u8; 16], Vec<u8>)>,
}

impl fmt::Debug for DecisionTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisionTrust")
            .field("trust_domain", &self.trust_domain)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

impl DecisionTrust {
    /// `b`'s domain and `admission-sign` members, for `node`'s decisions.
    ///
    /// # Errors
    /// The reason, when the bundle names no `admission-sign` member.
    pub(crate) fn from_bundle(
        b: &VerifiedTrustBundle,
        node: &NodeId,
    ) -> Result<Self, &'static str> {
        let members: Vec<([u8; 16], Vec<u8>)> = b
            .member_keys(Capability::AdmissionSign)
            .iter()
            .map(|k| (k.member_id, k.public_key.to_vec()))
            .collect();
        if members.is_empty() {
            return Err("the bundle names no admission-sign member");
        }
        let cluster_id = cluster_of(b, node)?;
        Ok(Self::new(b.trust_domain(), cluster_id, members))
    }

    /// A trust over explicit parts.
    pub(crate) fn new(
        trust_domain: &str,
        cluster_id: [u8; 16],
        members: Vec<([u8; 16], Vec<u8>)>,
    ) -> Self {
        Self {
            trust_domain: trust_domain.to_owned(),
            cluster_id,
            members,
        }
    }

    fn is_dev(&self) -> bool {
        is_dev_trust_domain(&self.trust_domain)
    }

    /// §3.10 rule 2 on `bytes` at `now_ms`, then this `node` and `key_epoch`.
    fn check(
        &self,
        bytes: &[u8],
        node: &NodeId,
        key_epoch: u64,
        now_ms: u64,
    ) -> Result<DeviceDecision, IdCode> {
        let keys: Vec<MemberKey<'_>> = self
            .members
            .iter()
            .map(|(id, k)| MemberKey {
                member_id: *id,
                public_key: k,
            })
            .collect();
        let ctx = VerifyContext {
            trust_domain: &self.trust_domain,
            cluster_id: self.cluster_id,
            audience: DEVICE_AUDIENCE,
            expected_kind: DecisionKind::Device,
            now_ms,
            member_keys: &keys,
            // SEAM-13 INV-ID-17: outside a dev-* domain only a production decision is held
            require_production: !self.is_dev(),
            // L1 holds no feed view (module docs, "Revocation"); the verifier refused a revoked node or lineage
            is_revoked: &|_, _| false,
            presented_spki_sha256: None,
        };
        // SEAM-13 INV-ID-08: exactly one current member key verifies it, under the full member set
        let v = verify_decision(bytes, &ctx).map_err(|e| e.code())?;
        let c = &v.decision.common;
        // SEAM-13 INV-ID-44: the decision is this card's, at its current MK key epoch
        if c.node_id != *node.as_bytes() || c.key_epoch != key_epoch {
            return Err(IdCode::DeviceAssociationMismatch);
        }
        Ok(DeviceDecision {
            bytes: bytes.to_vec(),
            admission_id: c.admission_id,
            generation: c.generation,
            issued_at_ms: c.issued_at_ms,
            not_after_ms: c.not_after_ms,
            signer: v.signer,
            key_epoch: c.key_epoch,
            production: c.mode == DecisionMode::Production,
        })
    }
}

/// The card's verified device decision as the loop holds it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DeviceDecision {
    /// The COSE_Sign1 bytes, as `RequestServiceAdmission.device_decision` carries them.
    pub(crate) bytes: Vec<u8>,
    /// The device lineage (§3.10 key 3).
    pub(crate) admission_id: [u8; 16],
    /// Its generation.
    pub(crate) generation: u64,
    /// Issued at, verifier clock, Unix ms.
    pub(crate) issued_at_ms: u64,
    /// Valid until, Unix ms.
    pub(crate) not_after_ms: u64,
    /// The member whose key verified it.
    pub(crate) signer: [u8; 16],
    /// The MK key epoch it was issued at (§3.10 key 8), checked at receipt against the floors' then.
    pub(crate) key_epoch: u64,
    /// A production decision (§3.10 key 20 `mode` = production); outside a `dev-*` domain every held one is.
    pub(crate) production: bool,
}

impl fmt::Debug for DeviceDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceDecision")
            .field("generation", &self.generation)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

impl DeviceDecision {
    /// When the loop renews it under `t`.
    fn renew_at(&self, t: &Timing) -> u64 {
        let life = self.not_after_ms.saturating_sub(self.issued_at_ms);
        let den = t.renew_den.max(1);
        let part =
            u64::try_from(u128::from(life) * u128::from(t.renew_num.min(den)) / u128::from(den))
                .unwrap_or(life);
        self.issued_at_ms.saturating_add(part)
    }
}

/// What the loop and the readers share.
struct State {
    held: Option<Arc<DeviceDecision>>,
    /// The last failure's reason; `None` after a success.
    cause: Option<&'static str>,
    stop: bool,
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    now_ms: fn() -> u64,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits `d` or until stopped; whether the loop must stop.
    fn wait(&self, d: Duration) -> bool {
        let g = self.lock();
        if g.stop {
            return true;
        }
        let (g, _) = self
            .wake
            .wait_timeout(g, d)
            .unwrap_or_else(PoisonError::into_inner);
        g.stop
    }

    fn set(&self, held: Option<Arc<DeviceDecision>>, cause: Option<&'static str>) {
        let mut g = self.lock();
        g.held = held;
        g.cause = cause;
    }

    fn fail(&self, cause: &'static str, clear: bool) {
        let mut g = self.lock();
        if clear {
            g.held = None;
        }
        g.cause = Some(cause);
    }
}

/// The node's attester: the loop's held decision and readiness, and the loop's stop on drop.
pub(crate) struct Attester {
    shared: Arc<Shared>,
    /// The cause last logged ([`Attester::closed_reason`] logs once per change).
    warned: Mutex<Option<&'static str>>,
}

impl fmt::Debug for Attester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attester").finish_non_exhaustive()
    }
}

impl Drop for Attester {
    fn drop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.wake.notify_all();
    }
}

impl Attester {
    fn with_state(cause: Option<&'static str>, now_ms: fn() -> u64) -> Attester {
        Attester {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    held: None,
                    cause,
                    stop: false,
                }),
                wake: Condvar::new(),
                now_ms,
            }),
            warned: Mutex::new(None),
        }
    }

    /// An attester that never attests: `[identity]` cannot be used.
    fn closed() -> Attester {
        Attester::with_state(Some(reason::IDENTITY_UNAVAILABLE), source::wall_ms)
    }

    /// The loop over `l`, on its own thread; a thread that cannot start leaves the attester without a decision.
    pub(crate) fn spawn(l: Loop) -> Attester {
        let a = Attester::with_state(None, l.now_ms);
        let shared = Arc::clone(&a.shared);
        let spawned = std::thread::Builder::new()
            .name("device-attest".into())
            .spawn(move || run(&l, &shared));
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "device attestation: the loop thread did not start; no device decision");
            a.shared.fail(reason::NO_DECISION, true);
        }
        a
    }

    /// The card's current device decision: verified when it was received and unexpired now, or `None` (fail closed).
    /// The input L2's `RequestServiceAdmission` per hosted role sends.
    pub(crate) fn device_decision(&self) -> Option<Arc<DeviceDecision>> {
        let now = (self.shared.now_ms)();
        self.shared
            .lock()
            .held
            .as_ref()
            .filter(|d| now < d.not_after_ms)
            .cloned()
    }

    /// Why the card holds no device decision now, as a stable readiness reason ([`reason`]); `None` while it holds one.
    /// A change of cause is logged once: a WARN naming the new cause, or an INFO when a decision is held again.
    pub(crate) fn closed_reason(&self) -> Option<&'static str> {
        let now = if self.device_decision().is_some() {
            None
        } else {
            Some(self.shared.lock().cause.unwrap_or(reason::NO_DECISION))
        };
        let mut last = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if *last != now {
            match now {
                Some(cause) => tracing::warn!(cause, "device attestation: no device decision held"),
                None => tracing::info!("device attestation: a device decision is held"),
            }
            *last = now;
        }
        now
    }
}

/// The current `MK` key epoch (from the `0x8013` floors), `None` when it cannot be read.
pub(crate) type EpochRead = Arc<dyn Fn() -> Option<u64> + Send + Sync>;
/// Whether the node is in development now.
pub(crate) type DevelopmentRead = Arc<dyn Fn() -> bool + Send + Sync>;

/// Everything the loop runs on.
pub(crate) struct Loop {
    /// This card.
    pub(crate) node: NodeId,
    /// Its `MK` key epoch.
    pub(crate) key_epoch: EpochRead,
    /// The role key store holding `MK` (every signature is the store's, SEAM-13 INV-ID-14).
    pub(crate) keys: Keys,
    /// The verifier members.
    pub(crate) dial: Box<dyn Dial>,
    /// The evidence seam.
    pub(crate) evidence: Box<dyn EvidenceSource>,
    /// What a decision must satisfy.
    pub(crate) trust: DecisionTrust,
    /// The node's mode.
    pub(crate) development: DevelopmentRead,
    /// The schedule.
    pub(crate) timing: Timing,
    /// Unix ms.
    pub(crate) now_ms: fn() -> u64,
}

/// Why one attempt held no decision.
#[derive(Debug)]
enum Failure {
    /// No session, or it broke.
    Unreachable(&'static str),
    /// The verifier answered with a transient refusal.
    Busy(String),
    /// The verifier refused, or its decision failed the check.
    Refused(String),
    /// `ID_ADMISSION_REVOKED`.
    Revoked,
    /// Nothing reached the verifier's judgement (a local step failed).
    Local(&'static str),
}

fn classify(code: &str) -> Failure {
    if code == IdCode::AdmissionRevoked.as_str() {
        Failure::Revoked
    } else if code == IdCode::VerifierOverloaded.as_str() || code == IdCode::TimeUntrusted.as_str()
    {
        Failure::Busy(code.to_owned())
    } else {
        Failure::Refused(code.to_owned())
    }
}

/// An ECDSA P-256 signature from ASN.1 DER (`SEQUENCE { INTEGER r, INTEGER s }`, short-form lengths) to the fixed
/// 64-byte `r || s` the forwarder signature takes (RFC 9053 §2.1); `None` for anything else.
fn der_to_fixed(der: &[u8]) -> Option<[u8; 64]> {
    fn uint(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let rest = b.strip_prefix(&[0x02])?;
        let (&len, rest) = rest.split_first()?;
        let (v, rest) = rest.split_at_checked(usize::from(len))?;
        let v = match v {
            [0, tail @ ..] if tail.first().is_some_and(|x| x & 0x80 != 0) => tail,
            _ => v,
        };
        (!v.is_empty() && v.len() <= 32).then_some((v, rest))
    }
    let rest = der.strip_prefix(&[0x30])?;
    let (&len, rest) = rest.split_first()?;
    if usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = uint(rest)?;
    let (s, rest) = uint(rest)?;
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

/// `d` with equal jitter: uniformly in `[d/2, d]`.
fn jitter(d: Duration, rng: &SystemRandom) -> Duration {
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let half = ms / 2;
    let mut b = [0u8; 8];
    let r = rng.fill(&mut b).map_or(0, |_| u64::from_le_bytes(b));
    let span = ms.saturating_sub(half);
    let extra = r.checked_rem(span.saturating_add(1)).unwrap_or(0);
    Duration::from_millis(half.saturating_add(extra))
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().fold(String::with_capacity(32), |mut s, x| {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// One attempt on member `member`: challenge, evidence, bundle, decision.
fn attempt(
    l: &Loop,
    member: usize,
    purpose: ChallengePurpose,
    opened: &mut VecDeque<u64>,
    rng: &SystemRandom,
) -> Result<DeviceDecision, Failure> {
    let mut x = l.dial.open(member).map_err(Failure::Unreachable)?;
    let formats = l.evidence.formats();
    opened.push_back((l.now_ms)());
    let reply = x
        .call(&Message::OpenChallenge(OpenChallengeRequest {
            node_id: l.node.as_bytes().to_vec(),
            purpose: purpose.code(),
            formats_supported: formats.iter().map(|f| f.code()).collect(),
        }))
        .map_err(Failure::Unreachable)?;
    let challenge = match reply {
        Message::Challenge(c) => decode_challenge(&c.challenge)
            .map_err(|_| Failure::Refused("challenge malformed".into()))?,
        Message::Refusal(r) => return Err(classify(&r.code)),
        _ => return Err(Failure::Refused("not a challenge".into())),
    };
    // SEAM-13 INV-ID-44: evidence only for this card's own challenge, in a format it offered (CT-ID-62: the collector
    // checks node_id and never compares the challenge's times with its own clock)
    if challenge.node_id != *l.node.as_bytes() || !formats.contains(&challenge.format) {
        return Err(Failure::Refused(
            "challenge for another node or format".into(),
        ));
    }
    let key_epoch = (l.key_epoch)().ok_or(Failure::Local("the MK key epoch cannot be read"))?;
    let started = Instant::now();
    let mut c = l.evidence.collect(&challenge).map_err(Failure::Local)?;
    c.collection.elapsed_ms = ms(started.elapsed());
    let mut evidence_id = [0u8; 16];
    rng.fill(&mut evidence_id)
        .map_err(|_| Failure::Local("random unavailable"))?;
    let m = BundleManifest {
        evidence_id,
        challenge_id: challenge.challenge_id,
        node_id: *l.node.as_bytes(),
        format: challenge.format,
        format_version: c.format_version,
        key_epoch,
        collection: c.collection,
        observations: Vec::new(),
        extensions: Vec::new(),
    };
    // SEAM-13 INV-ID-03: the agent forwards the evidence under MK's signature and judges none of it
    let wire = seal_bundle(&m, c.vendor_evidence, c.vendor_cert_chain, |msg| {
        der_to_fixed(&l.keys.sign(MK_KEY_NAME, msg).ok()?)
    })
    .map_err(|_| Failure::Local("the bundle cannot be sealed with MK"))?;
    let reply = x
        .call(&Message::SubmitEvidence(wire.into()))
        .map_err(Failure::Unreachable)?;
    match reply {
        Message::Decision(d) => l
            .trust
            .check(&d.decision, &l.node, key_epoch, (l.now_ms)())
            .map_err(|c| Failure::Refused(format!("decision refused here ({c})"))),
        Message::Refusal(r) => Err(classify(&r.code)),
        _ => Err(Failure::Refused("not a decision".into())),
    }
}

/// The loop (module docs).
fn run(l: &Loop, shared: &Shared) {
    let t = l.timing;
    let rng = SystemRandom::new();
    let mut backoff = t.backoff_min;
    let mut retry_at = 0u64;
    let mut next = 0usize;
    let mut opened: VecDeque<u64> = VecDeque::new();
    let mut purpose = ChallengePurpose::Boot;
    // the MK key epoch a revocation was received at; no retry while it is current
    let mut revoked_at: Option<Option<u64>> = None;
    loop {
        if shared.lock().stop {
            return;
        }
        let now = (l.now_ms)();
        if let Some(epoch) = revoked_at {
            let current = (l.key_epoch)();
            if current.is_none() || current == epoch {
                if shared.wait(t.gate_poll) {
                    return;
                }
                continue;
            }
            tracing::info!(
                key_epoch = current,
                "device attestation: the MK key epoch changed after a revocation; attesting again"
            );
            revoked_at = None;
            backoff = t.backoff_min;
            retry_at = 0;
        }
        // SEAM-13 INV-ID-17: a production node never holds a decision from a dev-* bundle
        if l.trust.is_dev() && !(l.development)() {
            shared.fail(reason::DEV_BUNDLE_ON_PRODUCTION, true);
            if shared.wait(t.gate_poll) {
                return;
            }
            continue;
        }
        // an expired decision is gone (the reader refuses it already; this keeps the cause right)
        let held = {
            let mut g = shared.lock();
            if g.held.as_ref().is_some_and(|d| now >= d.not_after_ms) {
                g.held = None;
                if g.cause.is_none() {
                    g.cause = Some(reason::NO_DECISION);
                }
                tracing::warn!(
                    "device attestation: the device decision expired before it was renewed"
                );
            }
            g.held.clone()
        };
        // the next attempt: at the renewal point of a held decision, after the backoff of a failure, inside the
        // verifier's challenge budget
        let window = ms(t.window);
        while opened
            .front()
            .is_some_and(|o| now.saturating_sub(*o) >= window)
        {
            opened.pop_front();
        }
        let mut due = retry_at;
        if let Some(d) = &held {
            due = due.max(d.renew_at(&t));
        }
        if opened.len() >= t.burst.max(1)
            && let Some(o) = opened.front()
        {
            due = due.max(o.saturating_add(window));
        }
        if now < due {
            // wake at expiry too, so the cause follows the decision
            let wake = held
                .as_ref()
                .map_or(due, |d| due.min(d.not_after_ms.max(now.saturating_add(1))));
            if shared.wait(Duration::from_millis(wake.saturating_sub(now))) {
                return;
            }
            continue;
        }
        // one pass over the members: an unreachable one passes the attempt to the next
        let members = l.dial.members().max(1);
        let mut outcome = Err(Failure::Unreachable("no member"));
        for _ in 0..members {
            let member = next;
            next = next.checked_add(1).filter(|n| *n < members).unwrap_or(0);
            outcome = attempt(l, member, purpose, &mut opened, &rng);
            if !matches!(outcome, Err(Failure::Unreachable(_))) {
                break;
            }
        }
        let now = (l.now_ms)();
        match outcome {
            Ok(d) => {
                tracing::info!(
                    generation = d.generation,
                    not_after_ms = d.not_after_ms,
                    signer = %hex16(&d.signer),
                    "device attestation: device decision held"
                );
                shared.set(Some(Arc::new(d)), None);
                purpose = ChallengePurpose::Refresh;
                backoff = t.backoff_min;
                retry_at = 0;
                continue;
            }
            Err(Failure::Revoked) => {
                // SEAM-13 INV-ID-11: a revoked node or lineage holds nothing and never re-admits itself in that lineage
                shared.fail(reason::REVOKED, true);
                let epoch = (l.key_epoch)();
                tracing::error!(
                    code = IdCode::AdmissionRevoked.as_str(),
                    key_epoch = epoch,
                    "device attestation: the verifier revoked this node or its device lineage; no retry until the MK \
                     key epoch changes"
                );
                revoked_at = Some(epoch);
                continue;
            }
            Err(Failure::Refused(code)) => {
                // SEAM-13 INV-ID-09: a refusal ends the held decision at once, never at its own expiry (fail closed)
                shared.fail(reason::REFUSED, true);
                tracing::warn!(code = %code, "device attestation: refused; the device decision is cleared");
            }
            Err(Failure::Unreachable(why)) => {
                shared.fail(reason::VERIFIER_UNREACHABLE, false);
                tracing::warn!(
                    reason = why,
                    "device attestation: no verifier member answered"
                );
            }
            Err(Failure::Busy(code)) => {
                shared.fail(reason::VERIFIER_UNREACHABLE, false);
                tracing::warn!(code = %code, "device attestation: the verifier is busy");
            }
            Err(Failure::Local(why)) => {
                shared.fail(reason::NO_DECISION, false);
                tracing::warn!(
                    reason = why,
                    "device attestation: the attempt failed on this card"
                );
            }
        }
        retry_at = now.saturating_add(ms(jitter(backoff, &rng)));
        backoff = backoff.saturating_mul(2).min(t.backoff_max);
    }
}

/// What [`open`] builds the attester from.
pub(crate) struct Inputs<'a> {
    /// `node.toml`'s `[identity]`.
    pub(crate) identity: &'a Identity,
    /// The `0x8013` `trust_bundle_generation` floor, read only.
    pub(crate) floor: crate::mgmt::kms_relay::FloorRead,
    /// The `MK` key epoch.
    pub(crate) key_epoch: EpochRead,
    /// The role key store holding `MK`.
    pub(crate) keys: Keys,
    /// The node's `MK` certificate, DER.
    pub(crate) mk_cert: Option<Vec<u8>>,
    /// This card.
    pub(crate) node: NodeId,
    /// The node's mode.
    pub(crate) development: DevelopmentRead,
    /// The schedule.
    pub(crate) timing: Timing,
}

/// The trust and the verifier members from `i`, or the key and reason that leave the attester closed.
fn load(i: &Inputs<'_>) -> Result<(DecisionTrust, Vec<FeedVoter>), (String, String)> {
    let refused =
        |e: &nv_stx_config::bootstrap::BootstrapError| (source::refused_key(e), e.to_string());
    let store = match &i.identity.store {
        IdentityInput::Absent => return Err(("identity.store".into(), "absent".into())),
        IdentityInput::Refused(e) => return Err(refused(e)),
        IdentityInput::Set(s) => s,
    };
    let feed = match &i.identity.feed {
        IdentityInput::Absent => return Err(("identity.feed".into(), "absent".into())),
        IdentityInput::Refused(e) => return Err(refused(e)),
        IdentityInput::Set(f) => f,
    };
    let floor = (i.floor)().ok_or_else(|| {
        (
            "identity.store.trust_bundle".to_owned(),
            "the trust_bundle_generation floor cannot be read".to_owned(),
        )
    })?;
    let closed = |c: source::Closed| (c.key.to_owned(), c.reason);
    let (_, bundle) = source::load_trust(store, floor).map_err(closed)?;
    let mk = i
        .mk_cert
        .as_deref()
        .ok_or_else(|| ("identity.feed".to_owned(), "no MK certificate".to_owned()))?;
    let voters = source::voters(feed, &bundle, &i.keys, mk).map_err(closed)?;
    let trust = DecisionTrust::from_bundle(&bundle, &i.node)
        .map_err(|r| ("identity.store.trust_bundle".to_owned(), r.to_owned()))?;
    Ok((trust, voters))
}

/// The node's attester from `i` (module docs, "Never fatal"): `None` when `node.toml` has no `[identity]` table at all
/// (the node is not attested), a closed attester when an input cannot be used, otherwise the running loop with the
/// `DevelopmentNone` collector.
pub(crate) fn open(i: Inputs<'_>) -> Option<Attester> {
    if matches!(
        (&i.identity.store, &i.identity.feed),
        (IdentityInput::Absent, IdentityInput::Absent)
    ) {
        tracing::info!(
            "device attestation: not configured (node.toml has no [identity]); no device decision"
        );
        return None;
    }
    match load(&i) {
        Err((input, why)) => {
            // every refused input gets its WARN, naming it (the field is `input`: the log sink redacts a field named
            // `key`), then the cause that closed the attester when it is not one of them
            let store = match &i.identity.store {
                IdentityInput::Refused(e) => Some(e),
                _ => None,
            };
            let feed = match &i.identity.feed {
                IdentityInput::Refused(e) => Some(e),
                _ => None,
            };
            let mut named = false;
            for e in [store, feed].into_iter().flatten() {
                let refused = source::refused_key(e);
                named |= refused == input;
                tracing::warn!(
                    input = %refused,
                    reason = %e,
                    "device attestation: node.toml [identity] refused; no device decision (WP-D3-17)"
                );
            }
            if !named {
                tracing::warn!(
                    input = %input,
                    reason = %why,
                    "device attestation: closed, no device decision (WP-D3-17; node.toml [identity])"
                );
            }
            Some(Attester::closed())
        }
        Ok((trust, voters)) => {
            tracing::info!(
                members = voters.len(),
                trust_domain = %trust.trust_domain,
                clock = "system-clock stand-in",
                "device attestation: loop started"
            );
            Some(Attester::spawn(Loop {
                node: i.node,
                key_epoch: i.key_epoch,
                keys: i.keys,
                dial: Box::new(VoterDial(voters)),
                evidence: Box::new(DevelopmentNone),
                trust,
                development: i.development,
                timing: i.timing,
                now_ms: source::wall_ms,
            }))
        }
    }
}
