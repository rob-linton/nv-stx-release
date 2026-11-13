//! The agent's service decisions per hosted role (WP-D3-17 L2a; SEAM-13 §3.10, §3.12 `RequestServiceAdmission`,
//! INV-ID-03, INV-ID-08, INV-ID-09, INV-ID-14; operator ruling q122): for each role the card hosts (storage and the lb;
//! the kms role has no consumer yet, a named residual), a kind-2 decision requested with L1's device decision, checked
//! here, held in memory and served to that role over `agent.svcadmit.local` (`crate::service_admission`); nothing is
//! written into a role's directory.
//!
//! * **Offer.** The role sends its public key and its proof over `svc_pop_message` once per key and parameters
//!   ([`ServiceDecisions::offer`], frame `ServicePop`). The agent relays both and never sees the role's private key
//!   (INV-ID-14), nor judges the proof (INV-ID-03): the verifier's keyless worker and its issuer do.
//! * **Request.** `RequestServiceAdmission` on the `verifier.api` session of the member that signed the held device
//!   decision (the verifier admits only its own device decisions), presenting the agent's `agent` identity
//!   ([`AgentKey`], the development root's leaf, so only in Development).
//! * **Check** before a decision is held ([`check`]): exactly one current `admission-sign` member of the bundle signed
//!   it (§3.10 rule 2, the full member set), the trust domain and cluster, audience `peers`, kind service, unexpired,
//!   production unless the bundle is `dev-*`, bound (key 33) to the SPKI of the returned leaf, which certifies exactly
//!   the role's offered key; then this role (key 31), this node (key 7), the held device lineage (key 30), and a
//!   `not_after` at most `decision::ttl::SERVICE_TTL_MAX_MS` + 5 s ahead of local time (the XO's skew ruling, the
//!   agent-served path only). A decision failing any check is never served.
//! * **Renewal** at 2/3 of the decision's lifetime, less up to a twelfth of it at random (jitter), with the bounded,
//!   jittered backoff of L1 after a failure. An outage keeps the held decision until its own expiry and the renewal
//!   resumes by itself when a member answers again (no operator step).
//! * **Refusal** clears the held decision (no new decision is served; the role keeps its own copy until it expires) and
//!   retries after the backoff. `ID_ADMISSION_REVOKED` clears it and stops the retries until the `MK` key epoch changes.
//! * **Readiness** ([`ServiceDecisions::reasons`]): `service_admission_<role>_{missing,refused,revoked,expired}`, and
//!   `_renewal_failing` while a held decision is past its renewal point and the last attempt failed. Never fatal (the
//!   SEAM-19 owner's rule 1): [`open`] always returns.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::bootstrap::{Identity, IdentityInput};
use nv_stx_identity::cert::dev_root::AgentIdentity;
use nv_stx_identity::cert::{P256_SPKI_LEN, P256_SPKI_PREFIX};
use nv_stx_identity::decision::ttl::served_not_after_ok;
use nv_stx_identity::decision::{DecisionKind, MemberKey, VerifyContext, verify_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::revocation::client::{FeedVoter, VerifierSession};
use nv_stx_identity::revocation::watch;
use nv_stx_identity::service_peer::PEER_AUDIENCE;
use nv_stx_identity::svcadmit::{AdmissionParams, RefusalCode, ServicePop};
use nv_stx_identity::tls::verifier_api::{VerifierServerCheck, verifier_api_client_config};
use nv_stx_identity::trust::Plane;
use nv_stx_identity::verifier_rpc::{Message, ServiceAdmissionRequest, ServiceAdmissionResponse};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, TrustAnchor};
use rustls::sign::CertifiedKey;

use super::{
    DecisionTrust, DeviceDecision, EpochRead, Exchange, Failure, Timing, classify, hex16, jitter,
    ms,
};
use crate::mgmt::kms_relay::{FloorRead, source};

#[cfg(test)]
pub(crate) mod tests;

/// The roles whose service decision the agent obtains and serves. kms has no consumer of its own decision yet (a named
/// residual: whoever builds the kms client adds it here and to `service_admission::ADMISSION_UNITS`).
pub(crate) const HOSTED_ROLES: [ServiceRole; 2] = [ServiceRole::Storage, ServiceRole::Lb];

/// The readiness reasons (`data.reasons`, the SEAM-19 owner's rule 1), one per role and cause.
pub(crate) mod reason {
    /// storage: no current decision (none yet, no device decision, or the offer is for an old device lineage).
    pub(crate) const STORAGE_MISSING: &str = "service_admission_storage_missing";
    /// storage: the verifier refused, or its decision failed the agent's check.
    pub(crate) const STORAGE_REFUSED: &str = "service_admission_storage_refused";
    /// storage: `ID_ADMISSION_REVOKED`.
    pub(crate) const STORAGE_REVOKED: &str = "service_admission_storage_revoked";
    /// storage: the held decision expired before it was renewed.
    pub(crate) const STORAGE_EXPIRED: &str = "service_admission_storage_expired";
    /// storage: a held decision is past its renewal point and the renewal is failing (verifier unreachable or busy).
    pub(crate) const STORAGE_RENEWAL_FAILING: &str = "service_admission_storage_renewal_failing";
    /// lb: as [`STORAGE_MISSING`].
    pub(crate) const LB_MISSING: &str = "service_admission_lb_missing";
    /// lb: as [`STORAGE_REFUSED`].
    pub(crate) const LB_REFUSED: &str = "service_admission_lb_refused";
    /// lb: as [`STORAGE_REVOKED`].
    pub(crate) const LB_REVOKED: &str = "service_admission_lb_revoked";
    /// lb: as [`STORAGE_EXPIRED`].
    pub(crate) const LB_EXPIRED: &str = "service_admission_lb_expired";
    /// lb: as [`STORAGE_RENEWAL_FAILING`].
    pub(crate) const LB_RENEWAL_FAILING: &str = "service_admission_lb_renewal_failing";
}

/// Why a role holds no current decision, or why its renewal is failing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    /// No decision yet.
    Missing,
    /// Refused (by the verifier or the agent's check).
    Refused,
    /// `ID_ADMISSION_REVOKED`.
    Revoked,
    /// The held decision expired.
    Expired,
    /// Past the renewal point, the last attempt failed; the held decision still serves.
    RenewalFailing,
}

/// The readiness reason of `role` for `cause`.
pub(crate) fn reason_of(role: ServiceRole, cause: Cause) -> Option<&'static str> {
    use reason::*;
    Some(match (role, cause) {
        (ServiceRole::Storage, Cause::Missing) => STORAGE_MISSING,
        (ServiceRole::Storage, Cause::Refused) => STORAGE_REFUSED,
        (ServiceRole::Storage, Cause::Revoked) => STORAGE_REVOKED,
        (ServiceRole::Storage, Cause::Expired) => STORAGE_EXPIRED,
        (ServiceRole::Storage, Cause::RenewalFailing) => STORAGE_RENEWAL_FAILING,
        (ServiceRole::Lb, Cause::Missing) => LB_MISSING,
        (ServiceRole::Lb, Cause::Refused) => LB_REFUSED,
        (ServiceRole::Lb, Cause::Revoked) => LB_REVOKED,
        (ServiceRole::Lb, Cause::Expired) => LB_EXPIRED,
        (ServiceRole::Lb, Cause::RenewalFailing) => LB_RENEWAL_FAILING,
        _ => return None,
    })
}

/// The agent's `agent` identity now (the development root's leaf), `None` outside Development.
pub(crate) type AgentKey = Arc<dyn Fn() -> Option<Arc<CertifiedKey>> + Send + Sync>;
/// L1's current device decision.
pub(crate) type DeviceRead = Arc<dyn Fn() -> Option<Arc<DeviceDecision>> + Send + Sync>;

/// `a` as a rustls client identity: the `agent` leaf alone, the key from its PKCS#8 (never logged, INV-ID-14).
pub(crate) fn agent_certified(a: &AgentIdentity) -> Option<Arc<CertifiedKey>> {
    let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(a.private_key_pkcs8().to_vec()),
    ))
    .ok()?;
    Some(Arc::new(CertifiedKey::new(
        vec![a.leaf().cert_der.clone()],
        key,
    )))
}

/// The verifier members by ID, each over a session presenting the agent identity.
pub(crate) trait MemberDial: Send + Sync {
    /// A session to member `member`, presenting `agent`.
    ///
    /// # Errors
    /// No such member, or it cannot be reached (a static reason).
    fn open(
        &self,
        member: &[u8; 16],
        agent: Arc<CertifiedKey>,
    ) -> Result<Box<dyn Exchange>, &'static str>;
}

/// The production dial: `[identity.feed]`'s members under the bundle's `svc` plane anchors.
struct AgentDial {
    trust_domain: String,
    anchors: Vec<TrustAnchor<'static>>,
    members: Vec<([u8; 16], NodeId, SocketAddr)>,
}

impl MemberDial for AgentDial {
    fn open(
        &self,
        member: &[u8; 16],
        agent: Arc<CertifiedKey>,
    ) -> Result<Box<dyn Exchange>, &'static str> {
        let (member_id, node, addr) = *self
            .members
            .iter()
            .find(|(id, _, _)| id == member)
            .ok_or("the device decision's signer is not an [identity.feed] member")?;
        // SEAM-13 INV-ID-44: the server's leaf must name that member's node under the bundle's svc plane
        let check = VerifierServerCheck::for_node(self.anchors.clone(), &self.trust_domain, node);
        let tls = verifier_api_client_config(agent, check)
            .map_err(|_| "verifier.api client configuration")?;
        let voter = FeedVoter {
            member_id,
            node,
            addr,
            public_key: Vec::new(),
            tls: Arc::new(tls),
        };
        Ok(Box::new(VerifierSession::connect(&voter)?))
    }
}

/// A role's offer: its key and proof, and the device lineage the proof signs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    public_key: Vec<u8>,
    pop: Vec<u8>,
    config_generation: u64,
    lineage: [u8; 16],
}

/// A decision the agent holds for a role.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Served {
    /// The COSE_Sign1 bytes.
    pub(crate) bytes: Vec<u8>,
    /// SHA-256 of the SPKI it binds (key 33).
    pub(crate) spki_sha256: [u8; 32],
    /// Its generation.
    pub(crate) generation: u64,
    /// Issued at, Unix ms.
    pub(crate) issued_at_ms: u64,
    /// Valid until, Unix ms.
    pub(crate) not_after_ms: u64,
    /// When the loop renews it (2/3 of its lifetime, less the jitter drawn when it was held).
    pub(crate) renew_at_ms: u64,
}

impl fmt::Debug for Served {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Served")
            .field("generation", &self.generation)
            .field("not_after_ms", &self.not_after_ms)
            .finish_non_exhaustive()
    }
}

/// One role's state.
#[derive(Default)]
struct Slot {
    offer: Option<Offer>,
    held: Option<Arc<Served>>,
    cause: Option<Cause>,
    /// The `MK` key epoch a revocation arrived at; no retry while it is current.
    revoked_at: Option<Option<u64>>,
    retry_at: u64,
    backoff: Option<Duration>,
    /// (WP-D3-17 L2b, the SEAM-19 key owner's condition 3) The held decision's issued lifetime is not above
    /// `identity.feed.max_staleness_s`.
    lifetime_short: bool,
}

struct Inner {
    slots: HashMap<u16, Slot>,
    stop: bool,
    /// A new offer since the loop last read the slots (the wake-up the loop checks before it sleeps, so a notify that
    /// lands while it runs a pass is never lost).
    kick: bool,
}

struct Shared {
    inner: Mutex<Inner>,
    wake: Condvar,
    now_ms: fn() -> u64,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Everything the loop runs on.
pub(crate) struct ServiceLoop {
    /// This card.
    pub(crate) node: NodeId,
    /// L1's device decision.
    pub(crate) device: DeviceRead,
    /// The `MK` key epoch.
    pub(crate) key_epoch: EpochRead,
    /// The agent's identity.
    pub(crate) agent: AgentKey,
    /// The verifier members.
    pub(crate) dial: Box<dyn MemberDial>,
    /// What a decision must satisfy (the bundle's domain, cluster and admission members).
    pub(crate) trust: DecisionTrust,
    /// The schedule (L1's: renewal point, backoff, gate poll).
    pub(crate) timing: Timing,
    /// Unix ms.
    pub(crate) now_ms: fn() -> u64,
    /// (WP-D3-17 L2b) `identity.feed.max_staleness_s` in milliseconds: each decision held is checked against it (the
    /// SEAM-19 key owner's condition 3).
    pub(crate) max_staleness_ms: u64,
}

/// The hosted roles' decisions: what `agent.svcadmit.local` serves and readiness reads; the loop stops on drop.
pub(crate) struct ServiceDecisions {
    shared: Arc<Shared>,
    device: DeviceRead,
    trust_domain: String,
    node: NodeId,
}

impl fmt::Debug for ServiceDecisions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceDecisions")
            .field("node", &self.node)
            .finish_non_exhaustive()
    }
}

impl Drop for ServiceDecisions {
    fn drop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.wake.notify_all();
    }
}

/// SHA-256 of the P-256 SPKI of uncompressed point `point`, `None` for any other length.
fn point_spki_sha256(point: &[u8]) -> Option<[u8; 32]> {
    if point.len() != P256_SPKI_LEN.checked_sub(P256_SPKI_PREFIX.len())? {
        return None;
    }
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend_from_slice(point);
    digest(&SHA256, &spki).as_ref().try_into().ok()
}

impl ServiceDecisions {
    /// The loop over `l`, on its own thread (a thread that cannot start leaves every role without a decision).
    pub(crate) fn spawn(l: ServiceLoop) -> ServiceDecisions {
        let d = ServiceDecisions {
            shared: Arc::new(Shared {
                inner: Mutex::new(Inner {
                    slots: HashMap::new(),
                    stop: false,
                    kick: false,
                }),
                wake: Condvar::new(),
                now_ms: l.now_ms,
            }),
            device: Arc::clone(&l.device),
            trust_domain: l.trust.trust_domain.clone(),
            node: l.node,
        };
        let shared = Arc::clone(&d.shared);
        let spawned = std::thread::Builder::new()
            .name("service-admit".into())
            .spawn(move || run(&l, &shared));
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "service admission: the loop thread did not start; no service decision");
        }
        d
    }

    /// `agent.svcadmit.local` step 1: what a role's proof signs besides its role and configuration generation, from the
    /// held device decision.
    ///
    /// # Errors
    /// [`RefusalCode::AdmissionMissing`] while no device decision is held.
    pub(crate) fn params(&self) -> Result<AdmissionParams, RefusalCode> {
        let d = (self.device)().ok_or(RefusalCode::AdmissionMissing)?;
        Ok(AdmissionParams::new(
            &self.trust_domain,
            &self.node,
            &d.admission_id,
        ))
    }

    /// `agent.svcadmit.local` step 2: `role`'s offer (the role is its supervised unit's, never the request's), and its
    /// current decision when the agent holds one bound to the offered key.
    ///
    /// # Errors
    /// [`RefusalCode::RoleMismatch`] for a role outside [`HOSTED_ROLES`] or a request naming another role;
    /// [`RefusalCode::Malformed`]; [`RefusalCode::AdmissionRevoked`] while revoked; otherwise
    /// [`RefusalCode::AdmissionMissing`] (none yet, refused, expired, or no device decision).
    pub(crate) fn offer(&self, role: ServiceRole, p: &ServicePop) -> Result<Vec<u8>, RefusalCode> {
        // SEAM-13 INV-ID-03: the role is the supervised unit's; a request naming another is refused, not overridden
        if !HOSTED_ROLES.contains(&role) || (p.role != 0 && p.role != u32::from(role.code())) {
            return Err(RefusalCode::RoleMismatch);
        }
        if !p.shape_ok() {
            return Err(RefusalCode::Malformed);
        }
        let spki = point_spki_sha256(&p.public_key).ok_or(RefusalCode::Malformed)?;
        let d = (self.device)().ok_or(RefusalCode::AdmissionMissing)?;
        let offer = Offer {
            public_key: p.public_key.clone(),
            pop: p.pop.clone(),
            config_generation: p.config_generation,
            lineage: d.admission_id,
        };
        let now = (self.shared.now_ms)();
        let mut g = self.shared.lock();
        let slot = g.slots.entry(role.code()).or_default();
        let new_offer = slot.offer.as_ref() != Some(&offer);
        if new_offer {
            // a new key or new parameters: a held decision for another key is never served for this one
            if slot.held.as_ref().is_some_and(|h| h.spki_sha256 != spki) {
                slot.held = None;
            }
            slot.offer = Some(offer);
            slot.retry_at = 0;
            slot.backoff = None;
            if slot.held.is_none() && slot.cause != Some(Cause::Revoked) {
                slot.cause = Some(Cause::Missing);
            }
        }
        let served = if slot.revoked_at.is_some() {
            Err(RefusalCode::AdmissionRevoked)
        } else {
            match &slot.held {
                Some(h) if now < h.not_after_ms && h.spki_sha256 == spki => Ok(h.bytes.clone()),
                _ => Err(RefusalCode::AdmissionMissing),
            }
        };
        if new_offer {
            g.kick = true;
            self.shared.wake.notify_all();
        }
        served
    }

    /// The decision held for `role` now, unexpired, or `None`.
    #[cfg_attr(not(test), allow(dead_code, reason = "the tests' oracle reads it"))]
    pub(crate) fn held(&self, role: ServiceRole) -> Option<Arc<Served>> {
        let now = (self.shared.now_ms)();
        self.shared
            .lock()
            .slots
            .get(&role.code())
            .and_then(|s| s.held.clone())
            .filter(|h| now < h.not_after_ms)
    }

    /// The readiness reasons of every role that made an offer, in [`HOSTED_ROLES`] order.
    pub(crate) fn reasons(&self) -> Vec<&'static str> {
        let g = self.shared.lock();
        HOSTED_ROLES
            .iter()
            .filter_map(|r| {
                let s = g.slots.get(&r.code())?;
                s.offer.as_ref()?;
                reason_of(*r, s.cause?)
            })
            .collect()
    }

    /// The readiness advisories (WP-D3-17 L2b, the SEAM-19 key owner's conditions 3 and (a): the lifetime check is an
    /// advisory, never a reason): once, whichever held decision it is.
    pub(crate) fn advisories(&self) -> Vec<nv_stx_config::readiness::AdvisoryCode> {
        let g = self.shared.lock();
        g.slots
            .values()
            .any(|s| s.lifetime_short && s.held.is_some())
            .then_some(watch::STALENESS_NOT_BELOW_LIFETIME_ADVISORY)
            .into_iter()
            .collect()
    }
}

/// SHA-256 of the SPKI of `leaf`, when that SPKI is a P-256 key whose point is `point`.
fn leaf_key_sha256(leaf: &[u8], point: &[u8]) -> Option<[u8; 32]> {
    let spki = leaf_spki(leaf)?;
    if spki.len() != P256_SPKI_LEN || !spki.starts_with(&P256_SPKI_PREFIX) || !spki.ends_with(point)
    {
        return None;
    }
    digest(&SHA256, &spki).as_ref().try_into().ok()
}

/// The agent's check of `r` for `role`'s `offer` on `device` at `now_ms` (module docs, "Check").
pub(crate) fn check(
    trust: &DecisionTrust,
    node: &NodeId,
    role: ServiceRole,
    offer: &Offer,
    device: &DeviceDecision,
    r: &ServiceAdmissionResponse,
    now_ms: u64,
) -> Result<Served, String> {
    // SEAM-13 INV-ID-08: the issued leaf certifies exactly the role's offered key, and the decision binds that leaf
    let spki_sha256 = r
        .chain
        .first()
        .and_then(|leaf| leaf_key_sha256(leaf, &offer.public_key))
        .ok_or("the leaf does not certify the role's key")?;
    let keys: Vec<MemberKey<'_>> = trust
        .members
        .iter()
        .map(|(id, k)| MemberKey {
            member_id: *id,
            public_key: k,
        })
        .collect();
    let ctx = VerifyContext {
        trust_domain: &trust.trust_domain,
        cluster_id: trust.cluster_id,
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        // SEAM-13 INV-ID-17: outside a dev-* domain only a production decision is served
        require_production: !trust.is_dev(),
        // the revocation feed watch is L2b; the verifier refused a revoked node or lineage
        is_revoked: &|_, _| false,
        presented_spki_sha256: Some(spki_sha256),
    };
    // SEAM-13 INV-ID-08: exactly one current admission-sign member verifies it, under the full member set
    let v = verify_decision(&r.decision, &ctx).map_err(|e| format!("{}", e.code()))?;
    let c = &v.decision.common;
    let s = v
        .decision
        .service
        .as_ref()
        .ok_or("not a service decision")?;
    // SEAM-13 INV-ID-03: the role the unit runs, this node, the held device lineage; never another's decision
    if s.role != u64::from(role.code()) {
        return Err("another role's decision".into());
    }
    if c.node_id != *node.as_bytes() {
        return Err("another node's decision".into());
    }
    if s.device_decision.0 != device.admission_id {
        return Err("another device lineage's decision".into());
    }
    // SEAM-13 INV-ID-09: the XO's skew ruling, on the agent-served path only
    if !served_not_after_ok(c.not_after_ms, now_ms) {
        return Err("not_after is further ahead than the service TTL allows".into());
    }
    Ok(Served {
        bytes: r.decision.clone(),
        spki_sha256,
        generation: c.generation,
        issued_at_ms: c.issued_at_ms,
        not_after_ms: c.not_after_ms,
        renew_at_ms: c.not_after_ms,
    })
}

/// The renewal point of `s` under `t`, less a jitter of up to a twelfth of its lifetime.
fn renew_at(s: &Served, t: &Timing, rng: &SystemRandom) -> u64 {
    let life = s.not_after_ms.saturating_sub(s.issued_at_ms);
    let den = t.renew_den.max(1);
    let part = u64::try_from(u128::from(life) * u128::from(t.renew_num.min(den)) / u128::from(den))
        .unwrap_or(life);
    let spread = jitter(Duration::from_millis(life / 12), rng);
    s.issued_at_ms
        .saturating_add(part)
        .saturating_sub(ms(spread))
        .max(s.issued_at_ms)
}

/// One request for `role` on the member that signed `device`.
fn attempt(
    l: &ServiceLoop,
    role: ServiceRole,
    offer: &Offer,
    device: &DeviceDecision,
) -> Result<Served, Failure> {
    let agent = (l.agent)().ok_or(Failure::Local("no agent identity (not in development)"))?;
    let mut x = l
        .dial
        .open(&device.signer, agent)
        .map_err(Failure::Unreachable)?;
    let reply = x
        .call(&Message::ServiceAdmission(ServiceAdmissionRequest {
            service_key: offer.public_key.clone(),
            pop: offer.pop.clone(),
            role: u64::from(role.code()),
            qualifier: String::new(),
            device_decision: device.bytes.clone(),
            config_generation: offer.config_generation,
        }))
        .map_err(Failure::Unreachable)?;
    match reply {
        Message::ServiceDecision(r) => {
            check(&l.trust, &l.node, role, offer, device, &r, (l.now_ms)())
                .map_err(|why| Failure::Refused(format!("decision refused here ({why})")))
        }
        Message::Refusal(r) => Err(classify(&r.code)),
        _ => Err(Failure::Refused("not a service decision".into())),
    }
}

/// Logs a change of `role`'s cause.
fn note(role: ServiceRole, was: Option<Cause>, now: Option<Cause>) {
    if was == now {
        return;
    }
    match now.and_then(|c| reason_of(role, c)) {
        Some(r) => tracing::warn!(
            role = role.code(),
            reason = r,
            "service admission: no current decision renewal"
        ),
        None => tracing::info!(
            role = role.code(),
            "service admission: a current decision is held"
        ),
    }
}

/// `s`'s cause after an attempt nobody answered: the renewal failing while a decision is held, still expired once the
/// held one ran out (an outage past the expiry keeps saying so), otherwise missing.
fn unanswered(s: &Slot) -> Cause {
    if s.held.is_some() {
        Cause::RenewalFailing
    } else if s.cause == Some(Cause::Expired) {
        Cause::Expired
    } else {
        Cause::Missing
    }
}

/// The loop (module docs).
fn run(l: &ServiceLoop, shared: &Shared) {
    let t = l.timing;
    let rng = SystemRandom::new();
    loop {
        let now = (l.now_ms)();
        let device = (l.device)();
        let epoch = (l.key_epoch)();
        let mut wake = now.saturating_add(ms(t.gate_poll));
        let due: Vec<(ServiceRole, Offer)> = {
            let mut g = shared.lock();
            if g.stop {
                return;
            }
            g.kick = false;
            let mut due = Vec::new();
            for role in HOSTED_ROLES {
                let Some(s) = g.slots.get_mut(&role.code()) else {
                    continue;
                };
                let Some(offer) = s.offer.clone() else {
                    continue;
                };
                let was = s.cause;
                if let Some(at) = s.revoked_at {
                    if epoch.is_none() || epoch == at {
                        continue;
                    }
                    tracing::info!(
                        role = role.code(),
                        "service admission: the MK key epoch changed after a revocation"
                    );
                    s.revoked_at = None;
                    s.retry_at = 0;
                    s.backoff = None;
                    s.cause = Some(Cause::Missing);
                }
                // an expired decision is gone (offer never serves it already; this keeps the cause right)
                if s.held.as_ref().is_some_and(|h| now >= h.not_after_ms) {
                    s.held = None;
                    s.cause = Some(Cause::Expired);
                    tracing::warn!(
                        role = role.code(),
                        "service admission: the decision expired before it was renewed"
                    );
                }
                match &device {
                    // the device lineage changed: the role's proof is for the old one; it offers again at its next poll
                    Some(d) if d.admission_id == offer.lineage => {
                        let at = s
                            .held
                            .as_ref()
                            .map_or(s.retry_at, |h| s.retry_at.max(h.renew_at_ms));
                        if now >= at {
                            due.push((role, offer));
                        } else {
                            wake = wake.min(at);
                        }
                    }
                    _ => {
                        if s.held.is_none() && s.cause.is_none() {
                            s.cause = Some(Cause::Missing);
                        }
                    }
                }
                if let Some(h) = &s.held {
                    wake = wake.min(h.not_after_ms.max(now.saturating_add(1)));
                }
                note(role, was, s.cause);
            }
            due
        };
        for (role, offer) in due {
            let Some(d) = device.as_ref() else { break };
            let outcome = attempt(l, role, &offer, d);
            let now = (l.now_ms)();
            let mut g = shared.lock();
            let Some(s) = g.slots.get_mut(&role.code()) else {
                continue;
            };
            // an offer replaced while the request ran is the next pass's
            if s.offer.as_ref() != Some(&offer) {
                continue;
            }
            let was = s.cause;
            let backoff = s.backoff.unwrap_or(t.backoff_min);
            match outcome {
                Ok(mut served) => {
                    served.renew_at_ms = renew_at(&served, &t, &rng);
                    tracing::info!(
                        role = role.code(),
                        generation = served.generation,
                        not_after_ms = served.not_after_ms,
                        signer = %hex16(&d.signer),
                        "service admission: service decision held"
                    );
                    // the next pass is at the renewal point, never later (the gate poll is minutes)
                    wake = wake.min(served.renew_at_ms);
                    // WP-D3-17 L2b, the SEAM-19 key owner's condition 3: on every decision held (load or renewal)
                    s.lifetime_short = watch::check_lifetime(
                        l.max_staleness_ms,
                        served.issued_at_ms,
                        served.not_after_ms,
                    )
                    .is_some();
                    s.held = Some(Arc::new(served));
                    s.cause = None;
                    s.retry_at = 0;
                    s.backoff = None;
                    note(role, was, s.cause);
                    continue;
                }
                Err(Failure::Revoked) => {
                    // SEAM-13 INV-ID-11: a revoked node or lineage is served nothing and never re-admits itself
                    s.held = None;
                    s.cause = Some(Cause::Revoked);
                    s.revoked_at = Some(epoch);
                    tracing::error!(
                        role = role.code(),
                        code = IdCode::AdmissionRevoked.as_str(),
                        "service admission: revoked; no retry until the MK key epoch changes"
                    );
                    note(role, was, s.cause);
                    continue;
                }
                Err(Failure::Refused(code)) => {
                    // SEAM-13 INV-ID-09: a refusal stops delivery at once; the role's own copy runs out on its own
                    s.held = None;
                    s.cause = Some(Cause::Refused);
                    tracing::warn!(role = role.code(), code = %code, "service admission: refused; nothing is served");
                }
                Err(Failure::Unreachable(why) | Failure::Local(why)) => {
                    s.cause = Some(unanswered(s));
                    tracing::warn!(
                        role = role.code(),
                        reason = why,
                        "service admission: no renewal this attempt"
                    );
                }
                Err(Failure::Busy(code)) => {
                    s.cause = Some(unanswered(s));
                    tracing::warn!(role = role.code(), code = %code, "service admission: the verifier is busy");
                }
            }
            note(role, was, s.cause);
            s.retry_at = now.saturating_add(ms(jitter(backoff, &rng)));
            s.backoff = Some(backoff.saturating_mul(2).min(t.backoff_max));
            wake = wake.min(s.retry_at);
        }
        let now = (l.now_ms)();
        let g = shared.lock();
        if g.stop {
            return;
        }
        if g.kick {
            continue;
        }
        let _ = shared
            .wake
            .wait_timeout(g, Duration::from_millis(wake.saturating_sub(now).max(1)))
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// The hosted roles' service decisions for this card (module docs, "Never fatal"): `None` when `node.toml` names no
/// `[identity.store]` and `[identity.feed]` or they cannot be used (logged; L1's attester carries that readiness
/// reason), otherwise the running loop.
pub(crate) fn open(
    identity: &Identity,
    floor: FloorRead,
    node: NodeId,
    device: DeviceRead,
    key_epoch: EpochRead,
    agent: AgentKey,
) -> Option<ServiceDecisions> {
    open_with(
        identity,
        floor,
        node,
        device,
        key_epoch,
        agent,
        Timing::PRODUCTION,
    )
}

/// [`open`] on schedule `timing` (production: [`Timing::PRODUCTION`]; a test shortens the backoff).
pub(crate) fn open_with(
    identity: &Identity,
    floor: FloorRead,
    node: NodeId,
    device: DeviceRead,
    key_epoch: EpochRead,
    agent: AgentKey,
    timing: Timing,
) -> Option<ServiceDecisions> {
    let (IdentityInput::Set(store), IdentityInput::Set(feed)) = (&identity.store, &identity.feed)
    else {
        return None;
    };
    let closed = |input: &str, why: &str| {
        tracing::warn!(input = %input, reason = %why, "service admission: closed, no service decision (WP-D3-17 L2a)");
    };
    let Some(floor) = floor() else {
        closed(
            "identity.store.trust_bundle",
            "the trust_bundle_generation floor cannot be read",
        );
        return None;
    };
    let bundle = match source::load_trust(store, floor) {
        Ok((_, b)) => b,
        Err(c) => {
            closed(c.key, &c.reason);
            return None;
        }
    };
    let anchors = match bundle.plane_anchors(Plane::Svc) {
        Ok(a) => a,
        Err(c) => {
            closed("identity.store.trust_bundle", &format!("svc plane ({c})"));
            return None;
        }
    };
    let trust = match DecisionTrust::from_bundle(&bundle, &node) {
        Ok(t) => t,
        Err(r) => {
            closed("identity.store.trust_bundle", r);
            return None;
        }
    };
    let members = feed
        .voters
        .iter()
        .map(|v| (v.member_id, v.node, v.addr))
        .collect();
    tracing::info!(
        trust_domain = %trust.trust_domain,
        roles = HOSTED_ROLES.len(),
        "service admission: loop started"
    );
    Some(ServiceDecisions::spawn(ServiceLoop {
        node,
        device,
        key_epoch,
        agent,
        dial: Box::new(AgentDial {
            trust_domain: bundle.trust_domain().to_owned(),
            anchors,
            members,
        }),
        trust,
        timing,
        now_ms: source::wall_ms,
        max_staleness_ms: feed.max_staleness_s.saturating_mul(1000),
    }))
}
