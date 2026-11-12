//! Recovery login and status on `agent.recovery.local` (SEAM-17 §3.19; WP-D1-18 slice 1b, rulings D118b-R4..R7 and
//! R9, with nv-stx7's SEAM-13/14 rulings of 8 November 2026). [`super::socket`] frames the requests and calls here.
//!
//! - **Challenge** (`POST /v1/recovery/challenges`, `{"key_id"}`): a 32-byte nonce from the CSPRNG, held in memory and
//!   bound to (key_id, the connection's `SO_PEERCRED` uid), alive [`CHALLENGE_TTL_MS`] on the host monotonic clock. At
//!   most [`MAX_CHALLENGES`] at once and [`MAX_CHALLENGES_PER_UID`] per uid (429 `AUZ_RATE_LIMITED` above). Any
//!   well-formed key_id gets one, known or not, policy or not, so the answer tells a group member nothing.
//! - **Session** (`POST /v1/recovery/sessions`): the throttle first, per (key_id, uid source) only; then the nonce is
//!   consumed on this first attempt whatever happens next; then the signature is always verified (with a fixed
//!   acceptable key when the key is unknown, so the work does not depend on what failed) through
//!   [`nv_stx_auth::ed25519::verify_recovery_login`]. Every refusal is one answer, 401 `AUZ_LOGIN_FAILED`;
//!   `AUZ_TXN_EXPIRED` and `AUZ_REPLAY` appear only in the log and the audit `reason`.
//! - **The session:** `issue_restricted` with `Audience::Recovery(this node)`, 10 minutes, no refresh, the key's
//!   principal in the node realm, factor bit 1 `public_key`; its standing is (key_generation, policy_generation), read
//!   from the current policy at every use ([`standing`]).
//! - **Audit** (SEAM-18): success is `mgt.session.created` with `action` 55 and `origin_flags` bit 1, written before the
//!   201 (a record that cannot be written revokes the session and fails closed); refusals are
//!   `mgt.session.login_failed` / `login_throttled`, folded per uid and written after the answer, `reason` the internal
//!   code. Never a nonce, signature, token or key byte.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::AuthError;
use nv_stx_auth::local::StoreError;
use nv_stx_auth::local::limiter::{Attempt, AttemptLimiter, LoginChannel};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{
    Assurance, PrincipalStanding, RECOVERY_MS, Restriction, RevokeReason, VerifiedSession,
};
use nv_stx_errors::{ErrorCode, auz, err, mgt};
use nv_stx_mgmt_api::auth::{PrincipalRef, Secret, SessionView};
use nv_stx_mgmt_api::recovery::{
    self as rp, FACTOR_PUBLIC_KEY, MECHANISM_RECOVERY_KEY, RecoveryChallenge,
    RecoveryChallengeRequest, RecoveryJournalView, RecoveryOperationView, RecoveryPolicy,
    RecoverySessionRef, RecoverySessionRequest, RecoverySessionResponse, RecoveryStatus,
};
use nv_stx_mgmt_api::route::RouteClass;
use nv_stx_telemetry::audit::proto::{
    self, ReserveTier, audit_details::Details, audit_outcome::Outcome,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{AuditEventId, CredentialId, PrincipalId, RequestId};

use crate::mgmt::claim_audit::RefusalFold;
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::local::{ClaimHost, Headers, Refusal};
use crate::mgmt::session_audit::{self, LoginRefusal, SessionEvent};

/// A challenge's life on the host monotonic clock (nv-stx7's ruling 3: at most 60 s).
pub(crate) const CHALLENGE_TTL_MS: u64 = 60_000;
/// Live challenges at once.
pub(crate) const MAX_CHALLENGES: usize = 64;
/// Live challenges of one uid.
pub(crate) const MAX_CHALLENGES_PER_UID: usize = 8;
/// SEAM-17's MGT audit_code of `recovery.sessions.create`: 55, the next free code after the register's held 40-54
/// (39 and 40 went to `system.accounts.create`/`.disable`, which merged first; SEAM-17 owner ruling, lane nv-stx3).
pub(crate) const ACTION_RECOVERY_SESSION_CREATE: u32 = 55;
/// SEAM-18 §3.5 `origin_flags` bit 1, recovery-role.
pub(crate) const ORIGIN_RECOVERY_ROLE: u32 = 1 << 1;
/// SEAM-14 §3.6 factor bit 1, `public_key`.
const FACTOR_PUBLIC_KEY_BIT: u16 = 1 << 1;
const OPERATION: &str = "recovery.sessions.create";
/// The key verified against when the requested key is unknown or has no principal: the RFC 8032 §7.1 test 1 public
/// key (acceptable, so the verify does the same work). Nothing it signs can log in: the attempt has already failed.
const STAND_IN_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// One issued challenge. Holds the nonce's digest only.
#[derive(Debug, Clone)]
struct Challenge {
    nonce_digest: [u8; 32],
    key_digest: [u8; 32],
    uid: u32,
    expires_ms: u64,
    consumed: bool,
}

/// The recovery socket's login state: in memory, gone at restart like the sessions (SEAM-14 OD-AUZ-05).
pub(crate) struct LoginState {
    challenges: Mutex<Vec<Challenge>>,
    /// The SEAM-14 §3.5.1 throttle; `None` when its key could not be drawn (sessions then answer 503).
    limiter: Option<AttemptLimiter>,
    failed: Mutex<RefusalFold<Vec<u8>>>,
    throttled: Mutex<RefusalFold<Vec<u8>>>,
    /// Whether `agent.recovery.local` is bound (readiness lists it).
    bound: AtomicBool,
    /// Added to the host clock: moved only by tests.
    skew_ms: AtomicU64,
    /// The throttle's monotonic instant when frozen (tests only; `None` reads the host clock), so a throttle test never
    /// depends on how long the test runs.
    #[cfg(test)]
    frozen: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for LoginState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginState")
            .field("bound", &self.bound.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl LoginState {
    pub(crate) fn new() -> Self {
        Self {
            challenges: Mutex::new(Vec::new()),
            limiter: AttemptLimiter::new().ok(),
            failed: Mutex::new(RefusalFold::default()),
            throttled: Mutex::new(RefusalFold::default()),
            bound: AtomicBool::new(false),
            skew_ms: AtomicU64::new(0),
            #[cfg(test)]
            frozen: Mutex::new(None),
        }
    }
    /// The throttle's monotonic instant: the host clock (in tests, the frozen instant when one is set).
    fn mono(&self) -> Instant {
        #[cfg(test)]
        if let Some(t) = self.frozen.lock().ok().and_then(|f| *f) {
            return t;
        }
        Instant::now()
    }
    /// Freezes the throttle's clock at `at` (tests only).
    #[cfg(test)]
    pub(crate) fn freeze_throttle_clock(&self, at: Instant) {
        if let Ok(mut f) = self.frozen.lock() {
            *f = Some(at);
        }
    }
    /// Records that the socket is bound.
    pub(crate) fn set_bound(&self) {
        self.bound.store(true, Ordering::Relaxed);
    }
    /// Whether the socket is bound.
    pub(crate) fn is_bound(&self) -> bool {
        self.bound.load(Ordering::Relaxed)
    }
    /// Moves the recovery clock forward (tests: challenge and session expiry).
    #[cfg(test)]
    pub(crate) fn advance(&self, ms: u64) {
        self.skew_ms.fetch_add(ms, Ordering::Relaxed);
    }
    /// The challenges of `uid` not yet consumed (tests: a throttled attempt consumes nothing).
    #[cfg(test)]
    pub(crate) fn unconsumed(&self, uid: u32) -> usize {
        self.challenges
            .lock()
            .map(|cs| cs.iter().filter(|c| c.uid == uid && !c.consumed).count())
            .unwrap_or(0)
    }
    /// Whether a session attempt naming `key_id` from `uid` would be throttled at monotonic instant `at`, keyed exactly
    /// as [`session`] keys it (tests: the throttle's state at a chosen instant, independent of how long the test ran).
    #[cfg(test)]
    pub(crate) fn throttled_at(&self, key_id: &str, uid: u32, at: Instant) -> bool {
        let (key, source) = (throttle_key(key_id), uid_source(uid));
        let Ok(attempt) = Attempt::recovery(&key, &source, LoginChannel::LocalSocket) else {
            return false;
        };
        self.limiter
            .as_ref()
            .is_some_and(|l| l.check(&attempt, at).is_err())
    }
}

/// A recovery route's answer.
#[derive(Debug)]
pub(crate) enum Reply {
    /// A JSON body with its status.
    Json(u16, Vec<u8>),
    /// A JSON body with its status and extra header lines, each ending `\r\n` (`POST /v1/recovery/providers`'s
    /// `Location` or `Idempotent-Replayed`).
    Headed(u16, Vec<u8>, String),
    /// A problem (or a close).
    Refused(Refusal),
    /// 429 `AUZ_RATE_LIMITED` with `Retry-After`; `audited` when it is a throttled login (folded after the answer).
    Throttled { after_s: u32, audited: bool },
    /// 401 with `www-authenticate: Bearer`.
    Unauthenticated(ErrorCode),
    /// The one login refusal, 401 `AUZ_LOGIN_FAILED`; `reason` is the internal code, for the log and audit only.
    LoginFailed { reason: ErrorCode },
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    <[u8; 32]>::try_from(d.as_ref()).unwrap_or([0; 32])
}

/// The recovery clock: the host's session clock (plus a test's skew).
pub(crate) fn now_ms(host: &ClaimHost) -> u64 {
    host.now_ms()
        .saturating_add(host.recovery.login.skew_ms.load(Ordering::Relaxed))
}

/// The throttle's and the fold's source key of a Unix peer: interim `[0x75, uid (4, big-endian)]` beside
/// [`crate::mgmt::session::source_key`]'s address forms (SEAM-21 `SourceKey` `UnixUid` is owed).
pub(crate) fn uid_source(uid: u32) -> Vec<u8> {
    [&[0x75u8][..], &uid.to_be_bytes()].concat()
}

/// The throttle's key of a session attempt naming `key_id`: the parsed key's digest, or, for a `key_id` that does not
/// parse (it matches no key), the digest of its text.
fn throttle_key(key_id: &str) -> [u8; 32] {
    rp::parse_key_id(key_id).unwrap_or_else(|| sha256(key_id.as_bytes()))
}

fn malformed() -> Reply {
    Reply::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE))
}

/// One JSON object of type `T` (serde would also take the array form of a struct).
fn parse_object<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

/// `POST /v1/recovery/challenges` from a peer of `uid`.
pub(crate) fn challenge(host: &ClaimHost, uid: u32, body: &[u8]) -> Reply {
    let Some(req) = parse_object::<RecoveryChallengeRequest>(body) else {
        return malformed();
    };
    let Some(key_digest) = rp::parse_key_id(&req.key_id) else {
        return malformed();
    };
    // SEAM-19 INV-DEP-44: a damaged history leaves the recovery host unusable, nothing else
    if host.recovery.current().is_err() {
        return Reply::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    }
    let now = now_ms(host);
    let mut nonce = [0u8; rp::NONCE_LEN];
    if SystemRandom::new().fill(&mut nonce).is_err() {
        return Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let Ok(mut cs) = host.recovery.login.challenges.lock() else {
        return Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    cs.retain(|c| c.expires_ms > now);
    // bounded state (the SEAM-14 §3.5.1 throttle's shape); over the bound the caller waits for the oldest it shares to lapse
    let mine: Vec<u64> = cs
        .iter()
        .filter(|c| c.uid == uid)
        .map(|c| c.expires_ms)
        .collect();
    let full = if mine.len() >= MAX_CHALLENGES_PER_UID {
        mine.iter().min().copied()
    } else if cs.len() >= MAX_CHALLENGES {
        cs.iter().map(|c| c.expires_ms).min()
    } else {
        None
    };
    if let Some(first) = full {
        let after_s = u32::try_from(first.saturating_sub(now).div_ceil(1000))
            .unwrap_or(u32::MAX)
            .max(1);
        return Reply::Throttled {
            after_s,
            audited: false,
        };
    }
    let expires_ms = now.saturating_add(CHALLENGE_TTL_MS);
    cs.push(Challenge {
        nonce_digest: sha256(&nonce),
        key_digest,
        uid,
        expires_ms,
        consumed: false,
    });
    drop(cs);
    let Ok(expires_at) = host.wall(expires_ms) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let answer = RecoveryChallenge {
        challenge: rp::b64url_encode(&nonce),
        key_id: req.key_id,
        node_id: host.node.to_text(),
        audience: Audience::Recovery(host.node).text(),
        expires_at,
    };
    serde_json::to_vec(&answer).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(201, b),
    )
}

/// The key of the current policy whose public key hashes to `digest`, with the policy.
fn key_of(
    policy: Option<&rp::RecoveryPolicy>,
    digest: &[u8; 32],
) -> Option<(rp::RecoveryKey, u64)> {
    let p = policy?;
    p.keys
        .iter()
        .find(|k| sha256(&k.public_key) == *digest)
        .map(|k| (k.clone(), p.policy_generation))
}

/// `POST /v1/recovery/sessions` from a peer of `uid`.
pub(crate) fn session(host: &ClaimHost, uid: u32, body: &[u8], rq: &RequestId) -> Reply {
    let Some(req) = parse_object::<RecoverySessionRequest>(body) else {
        return malformed();
    };
    let Ok(policy) = host.recovery.current() else {
        return Reply::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let Some(limiter) = host.recovery.login.limiter.as_ref() else {
        return Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    // a key_id that does not parse matches no key; its text still keys the throttle
    let parsed = rp::parse_key_id(&req.key_id);
    let key_digest = throttle_key(&req.key_id);
    let source = uid_source(uid);
    let Ok(attempt) = Attempt::recovery(&key_digest, &source, LoginChannel::LocalSocket) else {
        return Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    // the SEAM-14 §3.5.1 throttle: per (recovery key, source) only, checked before anything is consumed or verified
    if let Err(t) = limiter.check(&attempt, host.recovery.login.mono()) {
        tracing::info!(
            f.uid = uid,
            "recovery login throttled on agent.recovery.local"
        );
        return Reply::Throttled {
            after_s: t.retry_after_s,
            audited: true,
        };
    }
    let nonce = rp::b64url_decode(&req.challenge)
        .and_then(|v| <[u8; rp::NONCE_LEN]>::try_from(v.as_slice()).ok());
    let signature = rp::b64url_decode(&req.signature)
        .and_then(|v| <[u8; rp::SIGNATURE_LEN]>::try_from(v.as_slice()).ok());
    let now = now_ms(host);
    // the nonce is consumed by this first attempt, whatever the outcome (nv-stx7's ruling 3)
    // `counted`: this attempt consumed a live challenge issued to this uid. Only such an attempt adds a throttle entry,
    // so the challenge caps (8 per uid, 64 live) bound the entries a caller can add, and junk key_ids or nonces can
    // never flush the bounded table to evict a key's backoff
    let (nonce_ok, reason, counted) = {
        let Ok(mut cs) = host.recovery.login.challenges.lock() else {
            return Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
        };
        cs.retain(|c| c.expires_ms > now);
        let digest = nonce.map(|n| sha256(&n));
        match digest.and_then(|d| cs.iter_mut().find(|c| c.nonce_digest == d)) {
            None => (false, auz::AUZ_TXN_EXPIRED, false),
            Some(c) if c.consumed => (false, auz::AUZ_REPLAY, false),
            Some(c) => {
                c.consumed = true;
                // SEAM-14 INV-AUZ-13: issued for one key and one uid; the uid authorizes nothing, it only binds
                (
                    parsed == Some(c.key_digest) && c.uid == uid,
                    auz::AUZ_LOGIN_FAILED,
                    c.uid == uid,
                )
            }
        }
    };
    let key = parsed.and_then(|d| key_of(policy.as_ref(), &d));
    let audience = Audience::Recovery(host.node);
    // SEAM-14 INV-AUZ-41: the verify always runs, over a stand-in key when the key is unknown, so a refusal's work and
    // answer never tell which check failed
    let public_key = key
        .as_ref()
        .filter(|(k, _)| k.principal_id.is_some())
        .map_or(STAND_IN_KEY, |(k, _)| k.public_key);
    let verified = nv_stx_auth::ed25519::verify_recovery_login(
        &public_key,
        &audience.text(),
        &nonce.unwrap_or([0; rp::NONCE_LEN]),
        &signature.unwrap_or([0; rp::SIGNATURE_LEN]),
    );
    let granted = match &key {
        // nv-stx7: a key without principal_id is refused, never given one at login
        Some((k, generation))
            if nonce_ok && verified && signature.is_some() && k.principal_id.is_some() =>
        {
            k.principal_id.map(|p| (k.clone(), p, *generation))
        }
        _ => None,
    };
    let Some((k, principal, policy_generation)) = granted else {
        // SEAM-14 INV-AUZ-41: an attempt without a live challenge of this uid cannot succeed, so it is not counted;
        // counting it would let junk flush the bounded table
        if counted {
            let _ = limiter.record_failure(&attempt, host.recovery.login.mono());
        }
        tracing::info!(
            f.uid = uid,
            f.reason = reason.name().unwrap_or("AUZ_LOGIN_FAILED"),
            "recovery login refused on agent.recovery.local"
        );
        return Reply::LoginFailed { reason };
    };
    limiter.record_success(&attempt, host.recovery.login.mono());
    issue(host, &req.key_id, &k, principal, policy_generation, now, rq)
}

/// Issues the recovery session of `principal` (key `k`, `key_id`) and writes its audit before the 201.
fn issue(
    host: &ClaimHost,
    key_id: &str,
    k: &rp::RecoveryKey,
    principal: PrincipalId,
    policy_generation: u64,
    now: u64,
    rq: &RequestId,
) -> Reply {
    let unavailable = || Reply::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    let (Ok(sid), Some(generation), Ok(assurance)) = (
        CredentialId::generate(&mut OsEntropy(SystemRandom::new())),
        CredentialGeneration::new(k.key_generation),
        Assurance::new(1, FACTOR_PUBLIC_KEY_BIT),
    ) else {
        return unavailable();
    };
    let audience = Audience::Recovery(host.node);
    let Ok(issued) = host.sessions.issue_restricted(
        sid,
        principal,
        host.realm,
        audience,
        assurance,
        PrincipalStanding {
            credential_generation: generation,
            policy_generation,
        },
        now,
        Restriction::None,
    ) else {
        return unavailable();
    };
    // SEAM-17 INV-MGT-07: the session's audit record is durable before the 201; one that cannot be written revokes it
    if let Err(e) = write_created(host, &principal, &sid, rq) {
        let _ = host.sessions.revoke(sid, RevokeReason::Administrative);
        tracing::warn!(
            f.session_id = %sid.to_text(),
            error = ?e,
            "recovery login: the session's audit record was not written; the session is revoked"
        );
        return Reply::Refused(Refusal::problem(mgt::MGT_LOCAL_PERSIST_FAILED));
    }
    let end = now.saturating_add(RECOVERY_MS);
    let (Ok(created_at), Ok(expires_at)) = (host.wall(now), host.wall(end)) else {
        return Reply::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let answer = RecoverySessionResponse {
        recovery_token: Secret::new(issued.access.text()),
        session: SessionView {
            session_id: sid.to_text(),
            principal: PrincipalRef {
                principal_id: principal.to_text(),
                login: key_id.to_owned(),
            },
            issuer: format!("nv-stx-node:{}", host.node.to_text()),
            audience: audience.text(),
            mechanism: MECHANISM_RECOVERY_KEY.to_owned(),
            assurance: vec![FACTOR_PUBLIC_KEY.to_owned()],
            created_at,
            access_expires_at: expires_at.clone(),
            refresh_expires_at: expires_at,
            policy_generation,
            restricted_host_maintenance: false,
        },
    };
    tracing::info!(
        f.session_id = %sid.to_text(),
        f.principal_id = %principal.to_text(),
        "recovery session issued on agent.recovery.local"
    );
    serde_json::to_vec(&answer).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(201, b),
    )
}

/// The standing of a recovery principal, read from the current policy at every use (nv-stx7's ruling 4): its key's
/// `key_generation` and the `policy_generation`. No key holds it: inactive. A damaged history: unavailable.
pub(crate) fn standing(
    host: &ClaimHost,
) -> impl Fn(PrincipalId) -> Result<Option<PrincipalStanding>, StoreError> + '_ {
    move |p| {
        let policy = host
            .recovery
            .current()
            .map_err(|()| StoreError::Unavailable)?;
        Ok(policy.and_then(|pol| {
            pol.keys
                .iter()
                .find(|k| k.principal_id == Some(p))
                .and_then(|k| CredentialGeneration::new(k.key_generation))
                .map(|generation| PrincipalStanding {
                    credential_generation: generation,
                    policy_generation: pol.policy_generation,
                })
        }))
    }
}

/// The recovery session of the request's one `Authorization: Bearer` header, verified for this node's recovery
/// audience: anything else (no header, a node `nvx1a_`, a console token, a claim secret, another node's token) is
/// `AUZ_TOKEN_INVALID`.
///
/// # Errors
/// The SEAM-14 code of the refusal.
pub(crate) fn verify(host: &ClaimHost, headers: &Headers) -> Result<VerifiedSession, ErrorCode> {
    let token = match headers.all("authorization").as_slice() {
        [one] => match one.split_once(' ') {
            Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") && !t.is_empty() => t,
            _ => return Err(auz::AUZ_TOKEN_INVALID),
        },
        _ => return Err(auz::AUZ_TOKEN_INVALID),
    };
    let standing = standing(host);
    host.sessions
        .verify_access(
            token,
            &Audience::Recovery(host.node),
            &standing,
            now_ms(host),
        )
        .map_err(|e| match e {
            AuthError::TokenExpired => auz::AUZ_TOKEN_EXPIRED,
            AuthError::SessionRevoked => auz::AUZ_SESSION_REVOKED,
            AuthError::PrincipalInactive => auz::AUZ_PRINCIPAL_INACTIVE,
            AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
            _ => auz::AUZ_TOKEN_INVALID,
        })
}

pub(crate) const fn tier_name(t: Option<ReserveTier>) -> &'static str {
    match t {
        Some(ReserveTier::Normal) => "normal",
        Some(ReserveTier::Warn) => "warn",
        Some(ReserveTier::MutationFloor) => "mutation_floor",
        Some(ReserveTier::RecoveryFloor) => "recovery_floor",
        _ => "unknown",
    }
}

/// The standing check every route behind the recovery session runs after [`verify`] (`GET /v1/recovery` and
/// `GET /v1/recovery/evidence`, ruling D118c-E5): the current policy, re-read, and the session's reference with the
/// `key_id` of the policy key that holds its principal. A damaged or absent policy is 503; a key no longer in the
/// policy is `AUZ_PRINCIPAL_INACTIVE`.
///
/// # Errors
/// The refusal to answer.
pub(crate) fn standing_session(
    host: &ClaimHost,
    v: &VerifiedSession,
) -> Result<(RecoveryPolicy, RecoverySessionRef), Reply> {
    let Ok(Some(policy)) = host.recovery.current() else {
        return Err(Reply::Refused(Refusal::problem(
            err::ERR_DEPENDENCY_UNAVAILABLE,
        )));
    };
    // SEAM-17 INV-MGT-33: only a key the current policy holds is the recovery identity; a removed key's session is
    // refused at its next use, before any handler reads a source
    let Some(key) = policy
        .keys
        .iter()
        .find(|k| k.principal_id == Some(v.principal_id))
    else {
        return Err(Reply::Unauthenticated(auz::AUZ_PRINCIPAL_INACTIVE));
    };
    let Ok(expires_at) = host.wall(v.absolute_expires_at_ms) else {
        return Err(Reply::Refused(Refusal::problem(err::ERR_INTERNAL)));
    };
    let session = RecoverySessionRef {
        session_id: v.session_id.to_text(),
        key_id: rp::key_id(&sha256(&key.public_key)),
        expires_at,
    };
    Ok((policy, session))
}

/// `GET /v1/recovery` for the verified recovery session `v`: the policy and the journal state only (SEAM-19
/// INV-DEP-44), and the seven §3.19 operations, each possible or not with its reason. Not audited (a read).
pub(crate) fn status(host: &ClaimHost, v: &VerifiedSession) -> Reply {
    let (policy, session) = match standing_session(host, v) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (writable, tier) = host.recovery.journal_state();
    let operations = nv_stx_mgmt_api::ROUTES
        .iter()
        .filter(|r| matches!(r.class, RouteClass::Recovery { .. }))
        // the two login routes are how a session starts, not recovery operations
        .filter(|r| {
            ![rp::RECOVERY_CHALLENGES_PATH, rp::RECOVERY_SESSIONS_PATH].contains(&r.path_template)
        })
        .map(|r| {
            let planned = matches!(r.class, RouteClass::Recovery { stage: Some(_) });
            RecoveryOperationView {
                operation: r.operation.0.to_owned(),
                method: r.method.as_str().to_owned(),
                path: r.path_template.to_owned(),
                possible: !planned,
                reason: planned.then(|| {
                    err::ERR_FEATURE_PLANNED
                        .name()
                        .unwrap_or("ERR_FEATURE_PLANNED")
                        .to_owned()
                }),
            }
        })
        .collect();
    let body = RecoveryStatus {
        node_id: host.node.to_text(),
        audience: Audience::Recovery(host.node).text(),
        policy_generation: policy.policy_generation.to_string(),
        session,
        journal: RecoveryJournalView {
            writable,
            audit_tier: tier_name(tier).to_owned(),
        },
        operations,
    };
    serde_json::to_vec(&body).map_or_else(
        |_| Reply::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Reply::Json(200, b),
    )
}

/// The `mgt.session.created` event of recovery session `sid` of `principal`: the password login's event with `action`
/// 55 and `origin_flags` bit 1 (SEAM-14 §3.21: a recovery login is told apart by its origin).
pub(crate) fn created_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    sid: [u8; 16],
    rq: &RequestId,
) -> proto::AuditEvent {
    let mut ev = session_audit::event(
        event_id,
        node,
        occurred_unix_ns,
        principal,
        sid,
        SessionEvent::Created,
    );
    ev.action = ACTION_RECOVERY_SESSION_CREATE;
    ev.origin_flags = ORIGIN_RECOVERY_ROLE;
    ev.request_id = rq.as_bytes().to_vec();
    ev
}

fn write_created(
    host: &ClaimHost,
    principal: &PrincipalId,
    sid: &CredentialId,
    rq: &RequestId,
) -> Result<(), StoreError> {
    let at = host.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| StoreError::Unavailable)?;
    let ev = created_event(
        *id.as_bytes(),
        *host.node.as_bytes(),
        at,
        *principal.as_bytes(),
        *sid.as_bytes(),
        rq,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).map_err(|_| StoreError::Unavailable)?;
    host.store.append_audit_bytes(&bytes)
}

/// The refused-login event `r` of a recovery login from `source`, folding `suppressed`, `reason` the internal code.
pub(crate) fn refused_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: LoginRefusal,
    source: &[u8],
    suppressed: u32,
    reason: ErrorCode,
) -> proto::AuditEvent {
    let mut ev =
        session_audit::refused_event(event_id, node, occurred_unix_ns, r, source, suppressed);
    ev.action = ACTION_RECOVERY_SESSION_CREATE;
    ev.origin_flags = ORIGIN_RECOVERY_ROLE;
    if let Some(name) = reason.name() {
        ev.outcome = Some(proto::AuditOutcome {
            outcome: Some(Outcome::Denied(proto::Denied {
                reason: name.into(),
            })),
        });
    }
    if let Some(proto::AuditDetails {
        details: Some(Details::MgtSessionLoginFailed(m) | Details::MgtSessionLoginThrottled(m)),
    }) = ev.details.as_mut()
    {
        m.common = Some(proto::MgtCommon {
            origin: proto::MgtOrigin::LocalSocket as i32,
            operation_name: OPERATION.into(),
            route_registry_version: 1,
            accepted_async: false,
        });
    }
    ev
}

fn fold_of(host: &ClaimHost, r: LoginRefusal) -> &Mutex<RefusalFold<Vec<u8>>> {
    match r {
        // a recovery login never refuses with ProviderUnavailable (no sign-in provider on agent.recovery.local); if
        // it did, it is a failed login, as session_audit records it (MGT_SESSION_LOGIN_FAILED)
        LoginRefusal::Failed | LoginRefusal::ProviderUnavailable => &host.recovery.login.failed,
        LoginRefusal::Throttled => &host.recovery.login.throttled,
    }
}

fn write_refused(
    host: &ClaimHost,
    r: LoginRefusal,
    source: &[u8],
    suppressed: u32,
    reason: ErrorCode,
) -> Result<(), StoreError> {
    let at = host.store.now_unix_ns().ok_or(StoreError::Unavailable)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| StoreError::Unavailable)?;
    let ev = refused_event(
        *id.as_bytes(),
        *host.node.as_bytes(),
        at,
        r,
        source,
        suppressed,
        reason,
    );
    let bytes = nv_stx_telemetry::audit::encode(&ev).map_err(|_| StoreError::Unavailable)?;
    host.store.append_audit_bytes(&bytes)
}

/// Folds a refused recovery login of `uid` and writes its J1 record when it opens the uid's window (SEAM-18 §3.7).
/// Called after the answer was written. Blocking: at most one `fdatasync`.
pub(crate) fn refused(host: &ClaimHost, uid: u32, r: LoginRefusal, reason: ErrorCode) {
    let source = uid_source(uid);
    let fold = fold_of(host, r);
    let Some(suppressed) = fold
        .lock()
        .ok()
        .and_then(|mut f| f.note(source.clone(), host.now_ms()))
    else {
        return;
    };
    if let Err(e) = write_refused(host, r, &source, suppressed, reason) {
        // its count is carried into the uid's next record, never dropped uncounted
        if let Ok(mut f) = fold.lock() {
            f.unwritten(&source, suppressed);
        }
        tracing::warn!(
            f.uid = uid,
            f.suppressed = suppressed,
            error = ?e,
            "refused recovery login: the J1 audit record was not written; its count is carried forward"
        );
    }
}

/// Writes the folds' outstanding counts at a clean stop; returns the records written.
pub(crate) fn flush(host: &ClaimHost) -> usize {
    let mut written = 0usize;
    for r in [LoginRefusal::Failed, LoginRefusal::Throttled] {
        let held = fold_of(host, r)
            .lock()
            .map(|mut f| f.drain())
            .unwrap_or_default();
        let reason = match r {
            LoginRefusal::Failed => auz::AUZ_LOGIN_FAILED,
            LoginRefusal::Throttled => auz::AUZ_RATE_LIMITED,
            // not iterated: the failed fold holds it (fold_of)
            LoginRefusal::ProviderUnavailable => auz::AUZ_PROVIDER_UNAVAILABLE,
        };
        for (source, suppressed) in held {
            match write_refused(host, r, &source, suppressed, reason) {
                Ok(()) => written = written.saturating_add(1),
                Err(e) => tracing::warn!(
                    f.suppressed = suppressed,
                    error = ?e,
                    "refused recovery logins at stop: the J1 audit record was not written"
                ),
            }
        }
    }
    written
}
