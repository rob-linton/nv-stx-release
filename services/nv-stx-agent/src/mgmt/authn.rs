//! The node realm's provider-mechanism login (WP-D3-07 slice 4b; SEAM-14 §3.5, §3.6; SEAM-17 §3.10.1) on
//! `agent.mgmt`: `POST /v1/auth/challenges` begins a login transaction with the reference `AuthenticationProvider`
//! (`providers/authn-reference`, mechanism `ref-keypair`), and `POST /v1/auth/challenges/{challenge_id}/complete`
//! answers its one step and, when the broker's checks pass, issues a `NodeMgmt` session whose factor is `public_key`.
//!
//! - **Provider session** (nv-stx3's conditions). The broker owns one `nvpv/1` session to the provider under a mutex,
//!   outside the supervisor table ([`super::providers::AUTHN_REF`] is not in `HOSTED`). Every dial runs the full
//!   `HELLO` admission ([`super::providers::open`]: the admitted release by the shared rule, the provider account's
//!   uid, the family `nv-stx.authn.v1` alone). A dispatch's deadline runs inside the lock; a session that failed or
//!   timed out is dropped, never reused, and the next request dials again.
//! - **Transaction** (§3.5). `begin` pins the realm and audience from the accepting listener, a fresh
//!   `LoginTransactionId` and state nonce, and the SHA-256 of a client-held verifier; it holds at most
//!   [`MAX_OUTSTANDING`] transactions, [`MAX_PER_SOURCE`] per source, each for [`TXN_TTL_MS`], refused with
//!   `AUZ_RATE_LIMITED` before any dispatch (the pre-authentication budget; #1785's M2). A transaction counts until
//!   it expires, answered or not, as the provider may hold its challenge that long. `complete` consumes the
//!   transaction first, whatever the outcome: an unknown, expired or used `challenge_id`, or one that is not a
//!   `LoginTransactionId`, is one `AUZ_TXN_EXPIRED`.
//! - **Completion check** (§3.5, in order). The login throttle on the account key (`ref-keypair`, the submitted
//!   subject; the same `AttemptLimiter` as the password login), the step and the client verifier, the provider's
//!   `Verified` (anything else is never success, `Unsupported(false)` included), the result's realm, nonce echo,
//!   expiry, `public_key` factor and subject, the exact account mapping, and an `Active` account. Every credential
//!   failure is one `AUZ_LOGIN_FAILED`, counted by the throttle; a provider that cannot answer is
//!   `AUZ_PROVIDER_UNAVAILABLE`, never a fallback to another mechanism.
//! - **Mapping** (SEAM-14 §3.5 rule 5; SEAM-19 interim layout, nv-stx4's OK). `/etc/nv-stx/auth/account-mappings`:
//!   one `<instance> <issuer> <subject> <login>` per line, root-owned, writable by no group or other, at most 64 KiB,
//!   in a root-owned directory writable by no group or other, read without following a symlink. A file that breaks
//!   any rule, or has a malformed or repeated line, maps nothing; an absent file maps nothing.
//! - **Audit.** A session is `mgt.session.created` before the `201` (as the password login); a refused `complete` is
//!   folded as a refused login, `AUZ_PROVIDER_UNAVAILABLE` included (nv-stx3's SEAM-18 ruling). The challenge,
//!   response and verifier are never logged or audited.
//!
//! Interim: provider instance, provider generation and configuration generation are fixed (no provider
//! configuration record yet); multi-step mechanisms, cancellation and the cluster realm are not served.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use nv_stx_auth::local::{Attempt, LocalCredentialStore as _, LoginChannel, LoginName};
use nv_stx_auth::provider::{
    self as wire, AuthenticationResult, FACTOR_PUBLIC_KEY, FailureKind, Invocation, Outcome,
    REF_KEYPAIR, Request, Response, method,
};
use nv_stx_auth::realm::Audience;
use nv_stx_errors::{auz, err};
use nv_stx_extension_api::provider_channel::host::{DispatchIds, HostSession, ReconcileRef};
use nv_stx_mgmt_api::auth::{
    CHALLENGE_COMPLETE_SUFFIX, CHALLENGES_PATH, ChallengeCompleteRequest, ChallengeRequest,
    ChallengeResponse,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{LoginTransactionId, PrincipalId, RealmId};
use prost::Message as _;

use super::listener::OsEntropy;
use super::local::{ClaimHost, Factor, Refusal};
use super::providers::{AUTHN_REF, SupervisorConfig};
use super::session::{Answer, issue_audited};

/// The account-mapping file (SEAM-19 interim layout, nv-stx4's OK of 10 November 2026).
pub(crate) const MAPPINGS_PATH: &str = "/etc/nv-stx/auth/account-mappings";
/// The largest mapping file.
pub(crate) const MAX_MAPPINGS_FILE: u64 = 64 * 1024;
/// How long a transaction stays answerable: the provider's own challenge lifetime (SEAM-14 §3.5 allows up to 600 s).
pub(crate) const TXN_TTL_MS: u64 = 120_000;
/// The most transactions held at once (the provider holds up to 1,024).
pub(crate) const MAX_OUTSTANDING: usize = 256;
/// The most transactions one source holds at once.
pub(crate) const MAX_PER_SOURCE: usize = 8;
/// One refused-creation warning per source per this window (nv-stx3's SEAM-18 ruling).
const CREATE_WARN_WINDOW_MS: u64 = 60_000;
/// The most sources whose refused creations are counted at once.
const MAX_CREATE_WARN_SOURCES: usize = 1024;
/// A dispatch's deadline.
const DISPATCH_DEADLINE: Duration = Duration::from_secs(5);
/// Interim: no provider configuration record exists, so the generations the invocation pins are fixed.
const PROVIDER_GENERATION: u64 = 1;
const CONFIG_GENERATION: u64 = 1;
/// The longest issuer or subject in the mapping file (the provider's own bound).
const MAX_NAME: usize = 255;

/// The `complete` route's path prefix.
fn complete_prefix() -> String {
    format!("{CHALLENGES_PATH}/")
}

/// Which of the two routes `target` is, if either (exact paths; a query string is neither).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteKind {
    Create,
    Complete,
}

/// The route of a `POST` to `target`.
pub(crate) fn kind(target: &str) -> Option<RouteKind> {
    if target == CHALLENGES_PATH {
        return Some(RouteKind::Create);
    }
    let id = target
        .strip_prefix(&complete_prefix())?
        .strip_suffix(CHALLENGE_COMPLETE_SUFFIX)?;
    (!id.is_empty() && !id.contains(['/', '?'])).then_some(RouteKind::Complete)
}

/// Whether a `POST` to `target` is one of the two routes.
pub(crate) fn is_route(target: &str) -> bool {
    kind(target).is_some()
}

/// One begun transaction.
#[derive(Clone)]
struct Txn {
    source: Vec<u8>,
    client_binding: [u8; 32],
    state_nonce: [u8; 32],
    /// 0 while `BEGIN` is in flight, then the step `complete` must name.
    step: u32,
    expires_at_ms: u64,
    /// Answered, or its `BEGIN` failed. It still counts against the budget until it expires: the provider may hold its
    /// challenge that long whatever the broker decided (#1785 M2; review HIGH on 4b).
    consumed: bool,
}

/// The broker: the provider session and the transactions.
pub(crate) struct AuthnBroker {
    dial: SupervisorConfig,
    mappings: PathBuf,
    /// The owner the mapping file and its directory must have: 0, except in a bed.
    mappings_owner: u32,
    instance: [u8; 16],
    session: Mutex<Option<HostSession>>,
    txns: Mutex<HashMap<[u8; 16], Txn>>,
    /// Refused creations per source since its last warning: (when it last warned, how many since).
    create_refusals: Mutex<HashMap<Vec<u8>, (u64, u32)>>,
}

impl std::fmt::Debug for AuthnBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthnBroker")
            .field("instance", &AUTHN_REF.instance)
            .finish_non_exhaustive()
    }
}

/// The interim provider instance ID: SHA-256 of a domain tag and the instance name, first 16 bytes.
fn instance_id(name: &str) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"nv-stx/authn/provider-instance/v1\0");
    ctx.update(name.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(ctx.finish().as_ref().get(..16).unwrap_or(&[0; 16]));
    out
}

impl AuthnBroker {
    /// A card: the provider's socket below `runtime_dir`, its release and account as for a supervised instance, and
    /// the mapping file at [`MAPPINGS_PATH`] owned by root.
    pub(crate) fn production(runtime_dir: &Path) -> Self {
        Self::new(
            SupervisorConfig::production(runtime_dir, &AUTHN_REF),
            PathBuf::from(MAPPINGS_PATH),
            0,
        )
    }

    /// A bed: the provider below `<state>/run`, its release below `<state>`, `uid` as its account, and the mapping
    /// file `<state>/etc/nv-stx/auth/account-mappings` owned by `uid`.
    #[cfg(any(test, feature = "bed-probe-root"))]
    pub(crate) fn bed(state_root: &Path, uid: u32) -> Self {
        Self::new(
            SupervisorConfig::bed(state_root, uid, &AUTHN_REF),
            state_root.join("etc/nv-stx/auth/account-mappings"),
            uid,
        )
    }

    fn new(dial: SupervisorConfig, mappings: PathBuf, mappings_owner: u32) -> Self {
        Self {
            dial,
            mappings,
            mappings_owner,
            instance: instance_id(AUTHN_REF.instance),
            session: Mutex::new(None),
            txns: Mutex::new(HashMap::new()),
            create_refusals: Mutex::new(HashMap::new()),
        }
    }

    fn invocation(
        &self,
        txn: [u8; 16],
        nonce: [u8; 32],
        realm: RealmId,
        audience: &str,
        now_ms: u64,
    ) -> Invocation {
        Invocation {
            api_major: wire::AUTHN_PROVIDER_API.0,
            api_minor: wire::AUTHN_PROVIDER_API.1,
            provider_instance: self.instance.to_vec(),
            provider_generation: PROVIDER_GENERATION,
            realm: realm.as_bytes().to_vec(),
            audience: audience.to_owned(),
            transaction: txn.to_vec(),
            state_nonce: nonce.to_vec(),
            config_generation: CONFIG_GENERATION,
            deadline_ms: u32::try_from(DISPATCH_DEADLINE.as_millis()).unwrap_or(u32::MAX),
            now_ms,
        }
    }

    /// One dispatch of `m`, dialling first when no session is up. The lock is held across the dial and the
    /// dispatch, so its deadline runs inside it; a failed session is dropped (closed), never reused.
    fn call(&self, m: u16, req: &Request, txn: [u8; 16]) -> Option<Response> {
        let mut g = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if g.is_none() {
            match super::providers::open(&self.dial) {
                Ok((s, _watch, _digest)) => *g = Some(s),
                Err(why) => {
                    tracing::warn!(provider = AUTHN_REF.instance, reason = %why, "login broker: provider unavailable");
                    return None;
                }
            }
        }
        let s = g.as_mut()?;
        let ids = DispatchIds::new(
            ReconcileRef::Operation {
                operation_id: u128::from_be_bytes(txn),
            },
            [0; 32],
        )
        .ok()?;
        match s.dispatch(0, m, &req.encode_to_vec(), DISPATCH_DEADLINE, &ids) {
            Ok(r) if r.status.is_empty() => match wire::decode_strict::<Response>(&r.body) {
                Ok(resp) => Some(resp),
                Err(_) => {
                    // the provider broke its family contract: the session is not trusted again
                    tracing::warn!(
                        provider = AUTHN_REF.instance,
                        "login broker: undecodable provider answer; session closed"
                    );
                    *g = None;
                    None
                }
            },
            Ok(r) => {
                tracing::warn!(provider = AUTHN_REF.instance, status = %r.status, "login broker: provider refused the dispatch");
                None
            }
            Err(e) => {
                tracing::warn!(provider = AUTHN_REF.instance, error = %e.code_name(), "login broker: dispatch failed; session closed");
                *g = None;
                None
            }
        }
    }

    /// Reserves a transaction for `source`, or the seconds until one is free.
    fn reserve(&self, source: &[u8], txn: Txn, id: [u8; 16], now: u64) -> Result<(), u32> {
        let mut txns = self.txns.lock().unwrap_or_else(PoisonError::into_inner);
        txns.retain(|_, t| now < t.expires_at_ms);
        let wait = |e: Option<u64>| {
            let ms = e.unwrap_or(now).saturating_sub(now).max(1000);
            u32::try_from(ms.div_ceil(1000)).unwrap_or(u32::MAX)
        };
        if txns.len() >= MAX_OUTSTANDING {
            return Err(wait(txns.values().map(|t| t.expires_at_ms).min()));
        }
        let mine: Vec<u64> = txns
            .values()
            .filter(|t| t.source == source)
            .map(|t| t.expires_at_ms)
            .collect();
        if mine.len() >= MAX_PER_SOURCE {
            return Err(wait(mine.into_iter().min()));
        }
        txns.insert(id, txn);
        Ok(())
    }

    /// A refused creation from `source` (nv-stx3's SEAM-18 ruling for WP-D3-07: creation is a pre-authentication
    /// transient, never audited): one `tracing::warn!` per source per [`CREATE_WARN_WINDOW_MS`], with the count since
    /// the last and the reason code, never the challenge or the verifier hash. Past [`MAX_CREATE_WARN_SOURCES`]
    /// sources inside one window, a new source is not counted.
    fn note_create_refusal(&self, source: &[u8], code: &'static str, now: u64) {
        let mut m = self
            .create_refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !m.contains_key(source) && m.len() >= MAX_CREATE_WARN_SOURCES {
            m.retain(|_, (at, _)| now.saturating_sub(*at) < CREATE_WARN_WINDOW_MS);
            if m.len() >= MAX_CREATE_WARN_SOURCES {
                return;
            }
        }
        let (at, count) = m.entry(source.to_vec()).or_insert((0, 0));
        *count = count.saturating_add(1);
        if *at == 0 || now.saturating_sub(*at) >= CREATE_WARN_WINDOW_MS {
            tracing::warn!(
                f.source = %hex(source),
                f.code = code,
                f.count = *count,
                "login broker: challenge creation refused (not audited: a pre-authentication transient)"
            );
            *at = now.max(1);
            *count = 0;
        }
    }

    /// Marks the transaction consumed; it stays counted until it expires.
    fn retire(&self, id: &[u8; 16]) {
        if let Some(t) = self
            .txns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id)
        {
            t.consumed = true;
        }
    }

    /// Consumes the transaction, whatever follows: `None` when it is unknown, used, expired or still beginning. It
    /// stays counted against the budget until it expires.
    fn take(&self, id: &[u8; 16], now: u64) -> Option<Txn> {
        let mut txns = self.txns.lock().unwrap_or_else(PoisonError::into_inner);
        let t = txns.get_mut(id)?;
        if t.consumed {
            return None;
        }
        t.consumed = true;
        (t.step != 0 && now < t.expires_at_ms).then(|| t.clone())
    }

    /// `BEGIN`: the reservation first (no dispatch over budget), then the provider's challenge, returned as the
    /// exact bytes the client signs.
    fn begin(
        &self,
        source: Vec<u8>,
        binding: [u8; 32],
        realm: RealmId,
        audience: &str,
        now: u64,
    ) -> Begun {
        let Ok(id) = LoginTransactionId::generate(&mut OsEntropy(SystemRandom::new())) else {
            return Begun::Dependency;
        };
        let mut nonce = [0u8; 32];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            return Begun::Dependency;
        }
        let t = *id.as_bytes();
        let txn = Txn {
            source: source.clone(),
            client_binding: binding,
            state_nonce: nonce,
            step: 0,
            expires_at_ms: now.saturating_add(TXN_TTL_MS),
            consumed: false,
        };
        if let Err(after) = self.reserve(&source, txn, t, now) {
            return Begun::Busy(after);
        }
        let inv = self.invocation(t, nonce, realm, audience, now);
        let req = Request {
            invocation: Some(inv.clone()),
            mechanism: REF_KEYPAIR.to_owned(),
            step: 0,
            response: Vec::new(),
        };
        let challenge = match self.call(method::BEGIN, &req, t).and_then(|r| r.outcome) {
            Some(Outcome::Continue(c)) if c.step == 1 => {
                wire::ref_keypair_message(&inv, &c.challenge).ok()
            }
            _ => None,
        };
        let Some(message) = challenge else {
            self.retire(&t);
            return Begun::Unavailable;
        };
        match self
            .txns
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&t)
        {
            Some(x) => x.step = 1,
            None => return Begun::Unavailable,
        }
        Begun::Ok(ChallengeResponse {
            challenge_id: id.to_text(),
            step: 1,
            challenge: hex(&message),
        })
    }
}

/// What `begin` gave.
enum Begun {
    Ok(ChallengeResponse),
    Busy(u32),
    Unavailable,
    Dependency,
}

/// What `complete` gave, before the session is issued.
enum Completed {
    Verified(PrincipalId, LoginName, CredentialGeneration),
    /// `AUZ_LOGIN_FAILED`.
    Failed,
    Throttled(u32),
    /// The concealed `AUZ_TXN_EXPIRED`.
    Expired,
    Unavailable,
    Dependency,
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// The bytes of lowercase hex text; `None` for anything else (an odd length, an uppercase digit).
fn unhex(s: &str) -> Option<Vec<u8>> {
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, rest) = s.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some((nib(hi)? << 4) | nib(lo)?))
        .collect()
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    unhex(s)?.try_into().ok()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, b).as_ref());
    out
}

/// One JSON object of type `T` (serde would also take a struct's array form).
fn object<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    let v = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if !v.is_object() {
        return None;
    }
    serde_json::from_value(v).ok()
}

/// Answers one of the two routes (`target` is one [`is_route`] accepts).
pub(crate) async fn route(
    target: &str,
    body: &[u8],
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
) -> Answer {
    match kind(target) {
        Some(RouteKind::Create) => create(body, source, host).await,
        Some(RouteKind::Complete) => {
            let id = target
                .strip_prefix(&complete_prefix())
                .and_then(|r| r.strip_suffix(CHALLENGE_COMPLETE_SUFFIX))
                .unwrap_or_default();
            complete(id, body, source, host).await
        }
        None => Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

async fn create(body: &[u8], source: Vec<u8>, host: &Arc<ClaimHost>) -> Answer {
    let Some(req) = object::<ChallengeRequest>(body) else {
        return Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    // §3.5: only configured public choices; no broker is no mechanism, never another one tried
    let Some(broker) = host.authn.clone() else {
        return Answer::Refused(Refusal::field("mechanism"));
    };
    if req.mechanism != REF_KEYPAIR {
        return Answer::Refused(Refusal::field("mechanism"));
    }
    let Some(binding) = hex32(&req.client_verifier_hash) else {
        return Answer::Refused(Refusal::field("client_verifier_hash"));
    };
    let (realm, audience, now) = (
        host.realm,
        Audience::NodeMgmt(host.node).text(),
        host.now_ms(),
    );
    let (b, src) = (Arc::clone(&broker), source.clone());
    let begun = tokio::task::spawn_blocking(move || b.begin(src, binding, realm, &audience, now))
        .await
        .unwrap_or(Begun::Dependency);
    match &begun {
        Begun::Busy(_) => broker.note_create_refusal(&source, "AUZ_RATE_LIMITED", now),
        Begun::Unavailable => broker.note_create_refusal(&source, "AUZ_PROVIDER_UNAVAILABLE", now),
        _ => {}
    }
    match begun {
        Begun::Ok(r) => serde_json::to_vec(&r).map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(201, b),
        ),
        Begun::Busy(after) => Answer::Throttled(after),
        Begun::Unavailable => Answer::Refused(Refusal::problem(auz::AUZ_PROVIDER_UNAVAILABLE)),
        Begun::Dependency => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

async fn complete(id: &str, body: &[u8], source: Vec<u8>, host: &Arc<ClaimHost>) -> Answer {
    let concealed = || Answer::Refused(Refusal::problem(auz::AUZ_TXN_EXPIRED));
    // the typed ID before any lookup; whatever is not one is the same answer as an unknown one
    let Ok(id) = LoginTransactionId::parse_text(id) else {
        return concealed();
    };
    let Some(broker) = host.authn.clone() else {
        return concealed();
    };
    let now = host.now_ms();
    // consumed here, whatever follows
    let Some(txn) = broker.take(id.as_bytes(), now) else {
        return concealed();
    };
    let Some(req) = object::<ChallengeCompleteRequest>(body) else {
        return Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    };
    let (h, t) = (Arc::clone(host), *id.as_bytes());
    let done =
        tokio::task::spawn_blocking(move || finish(&h, &broker, t, &txn, &req, &source, now))
            .await
            .unwrap_or(Completed::Dependency);
    match done {
        Completed::Verified(principal, login, generation) => {
            issue_audited(host, &principal, &login, generation, Factor::PublicKey).await
        }
        Completed::Failed => Answer::Refused(Refusal::problem(auz::AUZ_LOGIN_FAILED)),
        Completed::Throttled(after) => Answer::Throttled(after),
        Completed::Expired => concealed(),
        Completed::Unavailable => Answer::Refused(Refusal::problem(auz::AUZ_PROVIDER_UNAVAILABLE)),
        Completed::Dependency => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

/// The completion check (SEAM-14 §3.5, in order), off the async runtime.
fn finish(
    host: &ClaimHost,
    broker: &AuthnBroker,
    t: [u8; 16],
    txn: &Txn,
    req: &ChallengeCompleteRequest,
    source: &[u8],
    now: u64,
) -> Completed {
    // the subject names the account key; a response with none is a failure no throttle key can count
    let Some(response) = unhex(req.response.expose()) else {
        return Completed::Failed;
    };
    let Some(subject) =
        wire::parse_ref_keypair_response(&response).and_then(|(s, _)| std::str::from_utf8(s).ok())
    else {
        return Completed::Failed;
    };
    let limiter = host.node_login.limiter();
    let Ok(attempt) = Attempt::account(
        host.node_login.account_key(REF_KEYPAIR, subject),
        source,
        LoginChannel::Remote,
    ) else {
        return Completed::Dependency;
    };
    // §3.5.1: the throttle before anything is verified
    if let Err(th) = limiter.check(&attempt, Instant::now()) {
        return Completed::Throttled(th.retry_after_s);
    }
    let outcome = verify(host, broker, t, txn, req, subject, &response, now);
    match outcome {
        Completed::Failed => {
            for e in limiter.record_failure(&attempt, Instant::now()) {
                // the mgt.session.login_throttled audit record is owed with the J1 writer (as the password login)
                tracing::warn!(event = ?e, "login throttle entered backoff");
            }
        }
        Completed::Verified(..) => limiter.record_success(&attempt, Instant::now()),
        _ => {}
    }
    outcome
}

/// Rule 1's step and verifier, the provider's answer, rules 3-5, and the account's standing.
#[allow(clippy::too_many_arguments)]
fn verify(
    host: &ClaimHost,
    broker: &AuthnBroker,
    t: [u8; 16],
    txn: &Txn,
    req: &ChallengeCompleteRequest,
    subject: &str,
    response: &[u8],
    now: u64,
) -> Completed {
    // rule 1: the step, and the verifier whose hash the transaction holds (compared in constant time)
    let Some(verifier) = hex32(req.client_verifier.expose()) else {
        return Completed::Failed;
    };
    if req.step != txn.step
        || verify_slices_are_equal(&sha256(&verifier), &txn.client_binding).is_err()
    {
        return Completed::Failed;
    }
    let audience = Audience::NodeMgmt(host.node).text();
    let inv = broker.invocation(t, txn.state_nonce, host.realm, &audience, now);
    let call = Request {
        invocation: Some(inv),
        mechanism: REF_KEYPAIR.to_owned(),
        step: req.step,
        response: response.to_vec(),
    };
    let result = match broker
        .call(method::COMPLETE, &call, t)
        .and_then(|r| r.outcome)
    {
        Some(Outcome::Verified(r)) => r,
        Some(Outcome::Failed(k)) if k == FailureKind::InvalidCredentials as i32 => {
            return Completed::Failed;
        }
        Some(Outcome::Failed(k))
            if k == FailureKind::Expired as i32 || k == FailureKind::Replay as i32 =>
        {
            return Completed::Expired;
        }
        // SEAM-14 INV-AUZ-09: Unsupported (true or false), Continue, anything else is never success
        _ => return Completed::Unavailable,
    };
    if !accepted(&result, host.realm, &txn.state_nonce, subject, now) {
        return Completed::Failed;
    }
    // rule 5: the exact mapping of (instance, issuer, subject); a file refused maps nothing
    let mappings = match load_mappings(&broker.mappings, broker.mappings_owner) {
        Ok(m) => m,
        Err(reason) => {
            tracing::error!(path = %broker.mappings.display(), reason, "login broker: the account-mapping file is refused; nothing maps");
            return Completed::Failed;
        }
    };
    let Some(login) = mappings.get(&result.issuer, &result.subject) else {
        return Completed::Failed;
    };
    match host.store.lookup(host.realm, &login) {
        Ok(Some(r)) if r.state == nv_stx_auth::local::CredentialState::Active => {
            Completed::Verified(r.principal_id, login, r.generation)
        }
        Ok(_) => Completed::Failed,
        Err(_) => Completed::Dependency,
    }
}

/// Rules 3 and 4: the pinned realm, the nonce echo (constant time), an unexpired result, the `public_key` factor,
/// and the subject the client submitted.
fn accepted(
    r: &AuthenticationResult,
    realm: RealmId,
    nonce: &[u8; 32],
    subject: &str,
    now: u64,
) -> bool {
    r.realm.as_slice() == realm.as_bytes().as_slice()
        && verify_slices_are_equal(&r.state_nonce_echo, nonce).is_ok()
        && now < r.expires_at_ms
        && r.factors & FACTOR_PUBLIC_KEY != 0
        && r.subject.as_slice() == subject.as_bytes()
}

/// The parsed mapping file: `(issuer, subject)` of [`AUTHN_REF`] to a node login.
#[derive(Debug, Default)]
pub(crate) struct Mappings(BTreeMap<(Vec<u8>, Vec<u8>), LoginName>);

impl Mappings {
    fn get(&self, issuer: &[u8], subject: &[u8]) -> Option<LoginName> {
        self.0.get(&(issuer.to_vec(), subject.to_vec())).cloned()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

/// A name in the mapping file: 1-255 bytes of printable ASCII without a space.
fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_NAME && s.bytes().all(|b| b.is_ascii_graphic())
}

/// Parses the whole file or refuses it (nv-stx4's condition (a)): a malformed line or a repeated
/// `(instance, issuer, subject)` refuses every line, never the first match.
///
/// # Errors
/// The reason, for the log.
pub(crate) fn parse_mappings(text: &str) -> Result<Mappings, &'static str> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_ascii_whitespace().collect();
        let [instance, issuer, subject, login] = f.as_slice() else {
            return Err("a line does not have four fields");
        };
        if *instance != AUTHN_REF.instance {
            return Err("a line names another provider instance");
        }
        if !name_ok(issuer) || !name_ok(subject) {
            return Err("a line has an invalid issuer or subject");
        }
        let Ok(login) = LoginName::new(login) else {
            return Err("a line names an invalid login");
        };
        if m.insert(
            (issuer.as_bytes().to_vec(), subject.as_bytes().to_vec()),
            login,
        )
        .is_some()
        {
            return Err("a repeated (instance, issuer, subject)");
        }
    }
    Ok(Mappings(m))
}

/// The mapping file's own rule: a regular file owned by `owner` (root on a card), writable by no group or other, at
/// most [`MAX_MAPPINGS_FILE`] bytes.
///
/// # Errors
/// The reason, for the log.
pub(crate) fn check_file(
    regular: bool,
    uid: u32,
    mode: u32,
    len: u64,
    owner: u32,
) -> Result<(), &'static str> {
    if !regular {
        return Err("not a regular file");
    }
    if uid != owner {
        return Err("not owned by root");
    }
    if mode & 0o022 != 0 {
        return Err("group- or other-writable");
    }
    if len > MAX_MAPPINGS_FILE {
        return Err("larger than 64 KiB");
    }
    Ok(())
}

/// Its directory's rule: a directory owned by `owner`, writable by no group or other.
///
/// # Errors
/// The reason, for the log.
pub(crate) fn check_dir(
    directory: bool,
    uid: u32,
    mode: u32,
    owner: u32,
) -> Result<(), &'static str> {
    if !directory {
        return Err("its parent is not a directory");
    }
    if uid != owner {
        return Err("its parent is not owned by root");
    }
    if mode & 0o022 != 0 {
        return Err("its parent is group- or other-writable");
    }
    Ok(())
}

/// Reads and parses the mapping file at `path` (absent: no mapping). The path is checked without following a
/// symlink, and the file opened must be the one checked (same device and inode), checked again.
///
/// # Errors
/// The reason, for the log.
pub(crate) fn load_mappings(path: &Path, owner: u32) -> Result<Mappings, &'static str> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    // nv-stx4's condition (b): an absent file maps nothing
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Mappings::default()),
        Err(_) => return Err("cannot be read"),
    };
    let dir = path.parent().ok_or("has no parent directory")?;
    let d = std::fs::symlink_metadata(dir).map_err(|_| "its parent cannot be read")?;
    check_dir(d.file_type().is_dir(), d.uid(), d.mode(), owner)?;
    check_file(
        before.file_type().is_file(),
        before.uid(),
        before.mode(),
        before.len(),
        owner,
    )?;
    let file = std::fs::File::open(path).map_err(|_| "cannot be opened")?;
    let opened = file.metadata().map_err(|_| "cannot be read")?;
    if (opened.dev(), opened.ino()) != (before.dev(), before.ino()) {
        return Err("changed while it was opened");
    }
    check_file(
        opened.file_type().is_file(),
        opened.uid(),
        opened.mode(),
        opened.len(),
        owner,
    )?;
    let mut text = String::new();
    file.take(MAX_MAPPINGS_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|_| "is not UTF-8 text")?;
    if text.len() as u64 > MAX_MAPPINGS_FILE {
        return Err("larger than 64 KiB");
    }
    parse_mappings(&text)
}

#[cfg(test)]
mod tests;
