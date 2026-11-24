//! The cluster realm's password login on `agent.mgmt.cluster` (S1.18 cluster session issuer, P4; WP-D0-18): the
//! product realm's [`LocalLogin`] that verifies on the agent and has storage issue the session.
//!
//! - **Authority.** The accepting listener picks this login (`session::authenticator_for`, SEAM-17 OD-MGT-01). The
//!   request body names no realm: `LoginRequest` refuses unknown fields (nv-stx7's ruling Q5, one realm per cluster).
//! - **Order.** The bounded login queue ([`LOGIN_QUEUE`]; full: `ADM_PREAUTH_BUDGET` before any store read), then
//!   `LocalAccountAuthenticator::login`: the throttle (`AttemptLimiter`, SEAM-14 §3.5.1 values, account key (Cluster
//!   authority, realm, `local`, login), source key the peer's), one of the process's `HASH_PERMITS` (the one
//!   `HashPermitPool` the node realm's logins share too, so the agent never runs more than two Argon2id at once, XO
//!   21 Nov 2026 superseding nv-stx7's ruling Q3; a local-socket break-glass login is still served first), the
//!   lookup ([`SccAccountStore`]: `internal.auz.account_lookup` over the shared storage SCC session, queue 8, 503 when
//!   full), exactly one Argon2id. Then exactly one `internal.auz.session_issue`: a real issue after a match, a probe
//!   storage refuses without writing after any miss (nv-stx7's ruling Q4 (a)), so unknown user, wrong password,
//!   disabled, revoked and other-realm credentials all cost one hash and one issue call and answer one
//!   `AUZ_LOGIN_FAILED`.
//! - **Issue.** The agent mints the access token (`token::issue(TokenKind::Access)`) and sends only its SHA-256 with
//!   the verified credential ID and generation and the principal's home from the lookup. Storage re-reads the
//!   credential and principal in its own transaction (the TOCTOU check, nv-stx7's ruling Q2), mints the session ID and
//!   sets every deadline from its qualified time; the agent never reads a wall clock. The token text is returned once,
//!   in the `201` `LoginResponse`, audience `nv-stx-mgmt:cluster:<cluster_id>`, access only (no refresh token, Q6).
//! - **Refusals.** A storage refusal of the real issue (a moved credential generation or principal state, a principal
//!   no longer Active) is the same `AUZ_LOGIN_FAILED`, and is counted as a failure in the throttle. No trusted time at
//!   storage is 503 `AUZ_TIME_UNTRUSTED`; an unreachable or failing storage, a full SCC queue and an ambiguous commit
//!   are 503 `AUZ_DEPENDENCY_UNAVAILABLE` and never return a token.
//! - **Audit (S4.21, SEAM-18 owner ruling R36).** The success is `mgt.session.created` (0x00070004, `action` 8) on this
//!   agent's J1 node stream, written by `session::login` after storage's issue commits and before the `201`
//!   (`session_audit::SessionEvent::ClusterCreated`). A record that is not written answers 503 with no token, and the
//!   issued session is revoked (Logout) once, best effort ([`ClusterSignIn::abandon`]); a revoke that fails logs the
//!   session ID only. No T1 or System-scope outbox row is written (R36).
//! - **Revoke (S4.21).** [`revoke`] sends `internal.auz.session_revoke` with the presented token's hash and its session
//!   ID only (the cluster logout, `session::cluster_logout`, and the abandoned login above); storage revokes exactly
//!   an Active row the hash's index names, Active to Revoked (Logout).
//! - **Logs.** Never the password, the PHC verifier, the token, its hash, the session ID or the login name: a refusal
//!   logs its cause, a success the principal ID only. The one exception is an abandoned login whose revoke failed,
//!   which names the session ID (nv-stx7's condition 5), never the token or its hash.
//!
//! - **Redeem (S4.10 P2 (c); SEAM-14 §3.4 `ChangeProof::Reset`, nv-stx7's design adopted by the XO, 23 November
//!   2026).** [`ProductLogin::redeem_reset`] serves the pre-auth `POST /v1/auth/credential-resets/redeem` under the
//!   login's own budget and throttle: a place in [`LOGIN_QUEUE`] (full: `ADM_PREAUTH_BUDGET` before any store read),
//!   the token parsed (a malformed one is `AUZ_TOKEN_INVALID` with nothing done), the throttle (`AttemptLimiter`,
//!   account key (Cluster authority, realm, [`MECHANISM_RESET`], the token's principal), source key the peer's), then
//!   `LocalAccountAuthenticator::set_password`: one hash permit, one Argon2id of the new password, one
//!   `internal.auz.credential_reset_redeem` with the locator, the token's hash and the verifier
//!   ([`SccAccountStore`] as [`PasswordChangeStore`]). An unknown, expired, used, superseded or another principal's
//!   token costs the same and answers one `AUZ_TOKEN_INVALID`, counted as a failure in the throttle. No session is
//!   issued: the user then logs in. Never logged: the token, its hash, the locator or the password.
//!
//! **Owed (in the PR body).** Rehash-on-login: [`SccAccountStore::record_verified`] writes nothing and answers
//! `Current` (the real currency check is storage's issue transaction), so a verifier below the policy is re-computed
//! and dropped at each login until a CP-019 rehash write exists. A password change does not end live sessions until
//! the principal's state generation moves (the credential slice's job).

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use nv_stx_auth::AuthError;
use nv_stx_auth::cluster_session::issue_wire::{
    self, FoundAccount, IssueInput, IssuedSession, Revoked,
};
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, ChangeProof, CredentialState, LocalAccountAuthenticator,
    LocalCredentialRecord, LocalCredentialStore, LocalVerified, LoginChannel, LoginName,
    MECHANISM_LOCAL, PasswordChangeStore, PasswordPolicy, PhcString, Recorded, SecretBytes,
    StoreError,
};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::token::{self, IssuedToken, TokenHash, TokenKind};
use nv_stx_errors::{ErrorCode, adm, auz};
use nv_stx_mgmt_api::auth::{LoginResponse, PrincipalRef, Secret, SessionView};
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::scc::HandlerRole;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;

use super::cluster_session::{SccFailure, StorageScc, storage_untrusted};
use super::listener::mint_request_id;
use super::session::LocalLogin;

/// The host-internal Authorization-role operation that reads a product-realm account (`nv-stx-storage` `scc_issue`).
pub(crate) const OP_ACCOUNT_LOOKUP: &str = "internal.auz.account_lookup";
/// The host-internal Authorization-role operation that issues a cluster session, or refuses a probe.
pub(crate) const OP_SESSION_ISSUE: &str = "internal.auz.session_issue";
/// (S4.21) The host-internal Authorization-role operation that revokes one Active cluster session (Logout).
pub(crate) const OP_SESSION_REVOKE: &str = "internal.auz.session_revoke";
/// (S4.10 P2 (c)) The host-internal Authorization-role operation that redeems one credential reset.
pub(crate) const OP_CREDENTIAL_RESET_REDEEM: &str = "internal.auz.credential_reset_redeem";
/// (S4.10 P2 (c)) The throttle's mechanism for a reset redeem: its windows are apart from the password login's.
pub(crate) const MECHANISM_RESET: &str = "credential_reset";
/// How many cluster logins may be in flight at once: the two hash permits and six waiting for one. One more is refused
/// `ADM_PREAUTH_BUDGET` (429) before any store read: the interim pre-authentication budget of this listener's login
/// (SEAM-21's `PreAuthGate` on the agent listener is owed). Eight matches the storage SCC queue the lookups wait in.
pub(crate) const LOGIN_QUEUE: usize = 8;

/// What the lookup of the login running on this thread found, for the issue that follows it on the same thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Looked {
    /// A found account whose principal's home is this (`None`: the System home).
    Found(Option<[u8; 16]>),
    /// Storage had no qualified time.
    Untrusted,
}

thread_local! {
    /// The authenticator calls [`SccAccountStore::lookup`] on the login's own thread, inside
    /// [`ProductLogin::sign_in`], which clears this before and takes it after.
    static LOOKED: Cell<Option<Looked>> = const { Cell::new(None) };
}

fn note(l: Looked) {
    LOOKED.with(|c| c.set(Some(l)));
}

fn take_looked() -> Option<Looked> {
    LOOKED.with(Cell::take)
}

/// One host-origin dispatch to storage's Authorization role under a fresh request ID, with no wall-clock deadline
/// (storage clamps it to its own now + 5 s; the SCC bounds the wait on the monotonic clock).
pub(crate) fn send(
    scc: &dyn StorageScc,
    operation: &str,
    body: Vec<u8>,
) -> Result<DispatchResponse, SccFailure> {
    let Some(id) = mint_request_id() else {
        return Err(SccFailure::NotSent);
    };
    let rq = DispatchRequest {
        request_id: id.as_bytes().to_vec(),
        operation: operation.to_owned(),
        // DispatchRequest's Debug prints the body's length only, never the login or the token hash it carries
        body,
        deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    };
    scc.dispatch(HandlerRole::Authorization, &rq)
}

/// (S4.21) Has storage revoke session `session_id`, the session whose access token hashes to `hash` (module docs,
/// "Revoke"): the hash and the session ID only, never the token text.
///
/// # Errors
/// `AUZ_TIME_UNTRUSTED` when storage has no qualified time; `AUZ_DEPENDENCY_UNAVAILABLE` for an SCC failure, any other
/// non-`200` answer or a malformed one. A refusal is the `Ok(Revoked::Refused)` answer, never an error.
pub(crate) fn revoke(
    scc: &dyn StorageScc,
    hash: &TokenHash,
    session_id: &CredentialId,
) -> Result<Revoked, ErrorCode> {
    let body = issue_wire::encode_revoke_request(hash.as_bytes(), session_id.as_bytes());
    let answer = send(scc, OP_SESSION_REVOKE, body).map_err(|e| {
        tracing::warn!(error = %e, "cluster session revoke: storage is unavailable over the SCC");
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })?;
    if storage_untrusted(&answer) {
        tracing::warn!(
            "cluster session revoke: storage has no qualified time; nothing was revoked"
        );
        return Err(auz::AUZ_TIME_UNTRUSTED);
    }
    if answer.status != 200 {
        tracing::warn!(
            status = answer.status,
            "cluster session revoke: storage did not revoke"
        );
        return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    }
    issue_wire::decode_revoke_result(&answer.body).map_err(|e| {
        tracing::warn!(error = %e, "cluster session revoke: storage's answer is malformed");
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })
}

/// The product realm's accounts as storage reads them from CP-019 (`0x03`, `0x05` at System, `0x04` and `0x25` at the
/// principal's home), over the shared storage SCC session.
pub(crate) struct SccAccountStore {
    scc: Arc<dyn StorageScc>,
    cluster: ClusterId,
}

impl SccAccountStore {
    /// The record of a found account, or `None` for one whose fields the login cannot use: answered exactly like an
    /// unknown login, with an alarm (nv-stx7's ruling Q1: a malformed row is never a 503).
    fn record_of(f: &FoundAccount) -> Option<LocalCredentialRecord> {
        let state = match (f.state, f.principal_state) {
            // SEAM-14 INV-AUZ-41: a principal that is not Active verifies like a disabled credential and is refused
            // after the same one computation; storage's issue transaction refuses it again
            (1, 1) => CredentialState::Active,
            (1 | 2, 1..=3) => CredentialState::Disabled,
            (3, 1..=3) => CredentialState::Revoked,
            _ => return None,
        };
        Some(LocalCredentialRecord {
            credential_id: CredentialId::from_bytes(f.credential_id).ok()?,
            principal_id: PrincipalId::from_bytes(f.principal_id).ok()?,
            realm: RealmId::from_bytes(f.realm_id).ok()?,
            verifier: PhcString::from_stored(f.verifier.as_str().to_owned()),
            generation: CredentialGeneration::new(f.generation)?,
            must_change: f.must_change,
            state,
        })
    }
}

impl LocalCredentialStore for SccAccountStore {
    fn store_scope(&self) -> AuthorityScope {
        AuthorityScope::Cluster(self.cluster)
    }

    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError> {
        let body = issue_wire::encode_lookup_request(realm.as_bytes(), login.as_str());
        let answer = send(self.scc.as_ref(), OP_ACCOUNT_LOOKUP, body).map_err(|e| {
            tracing::warn!(error = %e, "cluster login: storage's account lookup is unavailable over the SCC");
            StoreError::Unavailable
        })?;
        // SEAM-14 OD-AUZ-05: storage reads accounts only under its qualified time
        if storage_untrusted(&answer) {
            note(Looked::Untrusted);
            tracing::warn!(
                "cluster login: storage has no qualified time; the account was not read"
            );
            return Err(StoreError::Unavailable);
        }
        if answer.status != 200 {
            tracing::warn!(
                status = answer.status,
                "cluster login: storage refused the account lookup"
            );
            return Err(StoreError::Unavailable);
        }
        let found = issue_wire::decode_lookup(&answer.body).map_err(|e| {
            tracing::warn!(error = %e, "cluster login: storage's account lookup answer is malformed");
            StoreError::Unavailable
        })?;
        let Some(f) = found else {
            return Ok(None);
        };
        let Some(record) = Self::record_of(&f) else {
            tracing::error!(
                "cluster login: storage's account lookup named a credential the login cannot use; answered as \
                 an unknown login"
            );
            return Ok(None);
        };
        note(Looked::Found(f.home));
        Ok(Some(record))
    }

    /// Writes nothing and answers `Current`: the credential's currency is checked in storage's issue transaction,
    /// which re-reads the credential at the verified generation (nv-stx7's ruling Q2). Rehash-on-login is OWED: a
    /// rehash given here is dropped, and the stored verifier stays as it was.
    fn record_verified(
        &self,
        _credential: CredentialId,
        _generation: CredentialGeneration,
        _rehash: Option<PhcString>,
    ) -> Result<Recorded, StoreError> {
        Ok(Recorded::Current)
    }
}

// (S4.10 P2 (c)) the redeem's store half: CP-019's redeem through storage's Authorization role
impl PasswordChangeStore for SccAccountStore {
    fn redeem_reset(
        &self,
        proof: &ChangeProof,
        verifier: &PhcString,
    ) -> Result<Option<CredentialGeneration>, AuthError> {
        let ChangeProof::Reset {
            locator,
            token_hash,
        } = proof;
        // SEAM-14 INV-AUZ-42: the locator, the hash and the verifier only, never the token or the password
        let body = issue_wire::encode_redeem_request(locator, token_hash, verifier);
        let answer = send(self.scc.as_ref(), OP_CREDENTIAL_RESET_REDEEM, body).map_err(|e| {
            tracing::warn!(error = %e, "credential reset redeem: storage is unavailable over the SCC");
            AuthError::DependencyUnavailable
        })?;
        // SEAM-14 OD-AUZ-05: storage decides the expiry only under its qualified time
        if storage_untrusted(&answer) {
            tracing::warn!(
                "credential reset redeem: storage has no qualified time; nothing was set"
            );
            return Err(AuthError::TimeUntrusted);
        }
        if answer.status != 200 {
            tracing::warn!(
                status = answer.status,
                "credential reset redeem: storage did not redeem"
            );
            return Err(AuthError::DependencyUnavailable);
        }
        let generation = issue_wire::decode_redeem_result(&answer.body).map_err(|e| {
            tracing::warn!(error = %e, "credential reset redeem: storage's answer is malformed");
            AuthError::DependencyUnavailable
        })?;
        Ok(generation.and_then(CredentialGeneration::new))
    }
}

/// Why a cluster login got no session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClusterRefusal {
    /// `AUZ_RATE_LIMITED` with its `Retry-After` seconds.
    Throttled(u32),
    /// The problem to answer: `AUZ_LOGIN_FAILED`, `ADM_PREAUTH_BUDGET`, `AUZ_TIME_UNTRUSTED` or
    /// `AUZ_DEPENDENCY_UNAVAILABLE`.
    Code(ErrorCode),
}

/// An issued cluster session: the access token, returned once, and what storage committed.
pub(crate) struct ClusterSignIn {
    token: IssuedToken,
    session: IssuedSession,
    principal: PrincipalId,
    cluster: ClusterId,
    /// Storage's SCC, for [`ClusterSignIn::abandon`].
    scc: Arc<dyn StorageScc>,
}

impl std::fmt::Debug for ClusterSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-14 INV-AUZ-42: never the token, its hash or the session ID
        f.debug_struct("ClusterSignIn").finish_non_exhaustive()
    }
}

impl ClusterSignIn {
    /// The session's principal (its audit's actor).
    pub(crate) const fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The session's ID (its audit's target); `None` for an all-zero ID, which storage never issues.
    pub(crate) fn session_id(&self) -> Option<CredentialId> {
        CredentialId::from_bytes(self.session.session_id).ok()
    }

    /// (S4.21) Leaves the issued session unusable after its `mgt.session.created` record was not written (nv-stx7's
    /// condition 5): one revoke (Logout), best effort, with no retry; the token is dropped here and never returned. A
    /// revoke that does not land logs a `warn!` naming the session ID only.
    pub(crate) fn abandon(self) {
        let revoked = self
            .session_id()
            .ok_or(auz::AUZ_DEPENDENCY_UNAVAILABLE)
            .and_then(|sid| revoke(self.scc.as_ref(), &self.token.hash(), &sid));
        if !matches!(revoked, Ok(Revoked::Revoked | Revoked::AlreadyRevoked)) {
            let sid = self.session_id().map(|s| s.to_text()).unwrap_or_default();
            tracing::warn!(
                f.session_id = %sid,
                "cluster login: the session's audit record was not written and its revoke did not land; its token \
                 was not returned"
            );
        }
    }

    /// The `201` body for `login`: the token once, and the session as storage issued it. `None` when a field cannot
    /// be shown (the session stays unreachable: its token is never returned).
    pub(crate) fn response(&self, login: &LoginName) -> Option<Vec<u8>> {
        let s = &self.session;
        let at = Rfc3339Millis::from_unix_millis;
        let session = SessionView {
            session_id: CredentialId::from_bytes(s.session_id).ok()?.to_text(),
            principal: PrincipalRef {
                principal_id: self.principal.to_text(),
                login: login.as_str().to_owned(),
            },
            issuer: format!("nv-stx-cluster:{}", self.cluster.to_text()),
            audience: Audience::ClusterMgmt(self.cluster).text(),
            mechanism: MECHANISM_LOCAL.to_owned(),
            assurance: vec!["password".to_owned()],
            created_at: at(s.auth_time_ms)?,
            access_expires_at: at(s.access_expires_at_ms)?,
            // access only (nv-stx7's ruling Q6): the session ends at its absolute deadline
            refresh_expires_at: at(s.absolute_expires_at_ms)?,
            policy_generation: 0,
            restricted_host_maintenance: false,
        };
        serde_json::to_vec(&LoginResponse {
            access_token: Secret::new(self.token.text()),
            refresh_token: None,
            session,
        })
        .ok()
    }
}

/// The product realm's login on `agent.mgmt.cluster` (module docs).
pub(crate) struct ProductLogin {
    auth: LocalAccountAuthenticator<SccAccountStore>,
    limiter: AttemptLimiter,
    realm: RealmId,
    cluster: ClusterId,
    scc: Arc<dyn StorageScc>,
    /// Logins in flight: holding or waiting for a hash permit.
    queued: AtomicUsize,
}

impl std::fmt::Debug for ProductLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProductLogin").finish_non_exhaustive()
    }
}

/// A place in the login queue, given back on drop.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ProductLogin {
    /// The login of `realm` in `cluster` over storage's SCC, verifying under `policy` (the node realm's Argon2id
    /// parameters, nv-stx7's ruling Q2); `None` if the dummy verifier or the throttle cannot be made.
    pub(crate) fn new(
        scc: Arc<dyn StorageScc>,
        realm: RealmId,
        cluster: ClusterId,
        policy: PasswordPolicy,
    ) -> Option<Self> {
        let store = SccAccountStore {
            scc: Arc::clone(&scc),
            cluster,
        };
        Some(Self {
            auth: LocalAccountAuthenticator::new(store, policy).ok()?,
            limiter: AttemptLimiter::new().ok()?,
            realm,
            cluster,
            scc,
            queued: AtomicUsize::new(0),
        })
    }

    /// Logins in flight now (tests).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Hash computations so far (tests).
    #[cfg(test)]
    pub(crate) fn computed(&self) -> u64 {
        self.auth.hash_stats().computed
    }

    fn key<'a>(&self, login: &'a LoginName) -> AccountKey<'a> {
        AccountKey {
            authority: AuthorityScope::Cluster(self.cluster),
            realm: self.realm,
            mechanism: MECHANISM_LOCAL,
            login: login.as_str(),
        }
    }

    fn slot(&self) -> Option<Slot<'_>> {
        self.queued
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < LOGIN_QUEUE).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(&self.queued))
    }

    /// The throttle, a permit and the verify, in the SEAM-14 §3.5.1 order; with the lookup's facts.
    fn verify(
        &self,
        attempt: &Attempt<'_>,
        login: &LoginName,
        secret: &SecretBytes,
    ) -> (Result<LocalVerified, AuthError>, Option<Looked>) {
        let _ = take_looked();
        let outcome = self.auth.login(
            &self.limiter,
            attempt,
            self.realm,
            login,
            secret,
            &Instant::now,
        );
        for e in &outcome.audit {
            tracing::warn!(event = ?e, "cluster login throttle entered backoff");
        }
        (outcome.result, take_looked())
    }

    /// The whole cluster sign-in (module docs, "Order").
    ///
    /// # Errors
    /// [`ClusterRefusal`].
    pub(crate) fn sign_in(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
    ) -> Result<ClusterSignIn, ClusterRefusal> {
        // the interim pre-authentication budget (the agent listener's SEAM-21 PreAuthGate is owed): a full login
        // queue is refused before any store read or hash
        let Some(_slot) = self.slot() else {
            tracing::warn!("cluster login: the login queue is full; refused before any store read");
            return Err(ClusterRefusal::Code(adm::ADM_PREAUTH_BUDGET));
        };
        let unavailable = ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE);
        // SEAM-14 INV-AUZ-41: the throttle key is exactly the account verified
        let attempt = Attempt::account(self.key(login), source, LoginChannel::Remote)
            .map_err(|_| unavailable)?;
        match self.verify(&attempt, login, secret) {
            (Ok(v), Some(Looked::Found(home))) => self.issue(&v, home, &attempt),
            (Ok(_), _) => {
                tracing::error!("cluster login: a verified login without its lookup; refused");
                Err(unavailable)
            }
            (Err(AuthError::RateLimited { retry_after_s }), _) => {
                Err(ClusterRefusal::Throttled(retry_after_s))
            }
            // SEAM-14 INV-AUZ-41: every miss sends the one issue call a match sends (nv-stx7's ruling Q4 (a))
            (Err(AuthError::LoginFailed), _) => Err(self.probe()),
            (Err(AuthError::DependencyUnavailable), Some(Looked::Untrusted)) => {
                Err(ClusterRefusal::Code(auz::AUZ_TIME_UNTRUSTED))
            }
            (Err(_), _) => Err(unavailable),
        }
    }

    /// The probe after a miss: storage refuses it without writing, and the miss is `AUZ_LOGIN_FAILED`. A probe storage
    /// does not answer is the 503 a real issue's failure is.
    fn probe(&self) -> ClusterRefusal {
        match send(
            self.scc.as_ref(),
            OP_SESSION_ISSUE,
            issue_wire::encode_probe(),
        ) {
            Ok(a) if a.status == 200 && matches!(issue_wire::decode_issue(&a.body), Ok(None)) => {
                ClusterRefusal::Code(auz::AUZ_LOGIN_FAILED)
            }
            Ok(a) => Self::failed_issue(&a),
            Err(e) => {
                tracing::warn!(error = %e, "cluster login: storage's session issue is unavailable over the SCC");
                ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE)
            }
        }
    }

    /// An issue answer that is not a `200`.
    fn failed_issue(a: &DispatchResponse) -> ClusterRefusal {
        if storage_untrusted(a) {
            tracing::warn!("cluster login: storage has no qualified time; no session was issued");
            return ClusterRefusal::Code(auz::AUZ_TIME_UNTRUSTED);
        }
        // SEAM-20 INV-ERR-13: an ambiguous commit (storage's 500 ERR_OUTCOME_UNKNOWN) returns no token, so the
        // session it may have written is unreachable
        tracing::warn!(
            status = a.status,
            "cluster login: storage did not issue the session"
        );
        ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE)
    }

    /// The real issue after a match: the token minted here, its hash and the verified credential sent to storage.
    fn issue(
        &self,
        v: &LocalVerified,
        home: Option<[u8; 16]>,
        attempt: &Attempt<'_>,
    ) -> Result<ClusterSignIn, ClusterRefusal> {
        let unavailable = ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE);
        let token = token::issue(TokenKind::Access).map_err(|_| unavailable)?;
        let body = issue_wire::encode_issue_request(&IssueInput {
            realm_id: *self.realm.as_bytes(),
            principal_id: *v.principal_id.as_bytes(),
            credential_id: *v.credential_id.as_bytes(),
            credential_generation: v.generation.get(),
            home,
            // the hash only, never the token text
            token_hash: *token.hash().as_bytes(),
        });
        let answer = send(self.scc.as_ref(), OP_SESSION_ISSUE, body).map_err(|e| {
            tracing::warn!(error = %e, "cluster login: storage's session issue is unavailable over the SCC");
            unavailable
        })?;
        if answer.status != 200 {
            return Err(Self::failed_issue(&answer));
        }
        match issue_wire::decode_issue(&answer.body) {
            Ok(Some(session)) if session.cluster_id == *self.cluster.as_bytes() => {
                tracing::info!(
                    f.principal_id = %v.principal_id.to_text(),
                    "cluster login on agent.mgmt.cluster"
                );
                Ok(ClusterSignIn {
                    token,
                    session,
                    principal: v.principal_id,
                    cluster: self.cluster,
                    scc: Arc::clone(&self.scc),
                })
            }
            Ok(Some(_)) => {
                tracing::error!(
                    "cluster login: storage issued the session for another cluster; the token is not returned"
                );
                Err(unavailable)
            }
            // SEAM-14 INV-AUZ-41: a credential or principal that moved since the verify is the wrong password's
            // answer, and counts as a failure in the throttle (the verify's success reset only the pair window)
            Ok(None) => {
                for e in self.limiter.record_failure(attempt, Instant::now()) {
                    tracing::warn!(event = ?e, "cluster login throttle entered backoff");
                }
                Err(ClusterRefusal::Code(auz::AUZ_LOGIN_FAILED))
            }
            Err(e) => {
                tracing::warn!(error = %e, "cluster login: storage's session issue answer is malformed");
                Err(unavailable)
            }
        }
    }
}

impl ProductLogin {
    /// (S4.10 P2 (c)) The pre-auth credential-reset redeem (module docs, "Redeem"): `Ok` when `new` is set; no session.
    ///
    /// # Errors
    /// [`ClusterRefusal`]: `ADM_PREAUTH_BUDGET`, the throttle's `AUZ_RATE_LIMITED`, `AUZ_TOKEN_INVALID` (one answer for
    /// every refused token), `AUZ_TIME_UNTRUSTED` or `AUZ_DEPENDENCY_UNAVAILABLE`.
    pub(crate) fn redeem_reset(
        &self,
        presented: &str,
        new: &SecretBytes,
        source: &[u8],
    ) -> Result<(), ClusterRefusal> {
        // the login's interim pre-authentication budget: a full queue is refused before any store read or hash
        let Some(_slot) = self.slot() else {
            tracing::warn!(
                "credential reset redeem: the login queue is full; refused before any store read"
            );
            return Err(ClusterRefusal::Code(adm::ADM_PREAUTH_BUDGET));
        };
        let invalid = ClusterRefusal::Code(auz::AUZ_TOKEN_INVALID);
        let unavailable = ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE);
        // SEAM-14 INV-AUZ-41: a token that cannot exist is the answer an unknown one gets
        let Some((locator, token_hash)) = token::parse_reset(presented) else {
            return Err(invalid);
        };
        let Ok(principal) = PrincipalId::from_bytes(locator.principal) else {
            return Err(invalid);
        };
        let subject = principal.to_text();
        let key = AccountKey {
            authority: AuthorityScope::Cluster(self.cluster),
            realm: self.realm,
            mechanism: MECHANISM_RESET,
            login: &subject,
        };
        let attempt =
            Attempt::account(key, source, LoginChannel::Remote).map_err(|_| unavailable)?;
        // SEAM-14 INV-AUZ-41: (§3.5.1, nv-stx7's L2) the throttle is checked before a hash permit is taken
        if let Err(t) = self.limiter.check(&attempt, Instant::now()) {
            return Err(match AuthError::from(t) {
                AuthError::RateLimited { retry_after_s } => {
                    ClusterRefusal::Throttled(retry_after_s)
                }
                _ => unavailable,
            });
        }
        let proof = ChangeProof::Reset {
            locator,
            token_hash,
        };
        match self.auth.set_password(principal, new, &proof) {
            Ok(_) => {
                self.limiter.record_success(&attempt, Instant::now());
                tracing::info!(
                    f.principal_id = %principal.to_text(),
                    "credential reset redeemed on agent.mgmt.cluster; no session issued"
                );
                Ok(())
            }
            Err(AuthError::TokenInvalid) => {
                for e in self.limiter.record_failure(&attempt, Instant::now()) {
                    tracing::warn!(event = ?e, "credential reset redeem throttle entered backoff");
                }
                Err(invalid)
            }
            Err(AuthError::TimeUntrusted) => Err(ClusterRefusal::Code(auz::AUZ_TIME_UNTRUSTED)),
            Err(_) => Err(unavailable),
        }
    }
}

impl LocalLogin for ProductLogin {
    /// The verify alone (the throttle, a permit, one hash); no session is issued. The cluster listener's login uses
    /// [`LocalLogin::cluster_sign_in`].
    fn login(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
    ) -> Result<LocalVerified, AuthError> {
        let Some(_slot) = self.slot() else {
            return Err(AuthError::DependencyUnavailable);
        };
        let attempt = Attempt::account(self.key(login), source, LoginChannel::Remote)?;
        self.verify(&attempt, login, secret).0
    }

    fn cluster_sign_in(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
    ) -> Option<Result<ClusterSignIn, ClusterRefusal>> {
        Some(self.sign_in(login, secret, source))
    }

    fn credential_reset_redeem(
        &self,
        token: &str,
        new: &SecretBytes,
        source: &[u8],
    ) -> Option<Result<(), ClusterRefusal>> {
        Some(self.redeem_reset(token, new, source))
    }
}
