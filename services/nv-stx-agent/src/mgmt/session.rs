//! The node realm's session routes on `agent.mgmt` (SEAM-17 §3.10.1; SEAM-14 §3.4, §3.5.1, §3.7; WP-D0-05 S1.5 PR-3):
//! `POST /v1/auth/sessions` (local password login), `GET /v1/me` (interim body, XO ruling Q3) and
//! `DELETE /v1/auth/sessions/current` (logout).
//!
//! - **Authority.** The accepting listener's authority picks the realm, never the body or a header (SEAM-17 OD-MGT-01;
//!   agreed with S1.17 task 4): `agent.mgmt` is [`Authority::Node`]. [`authenticator_for`] gives the node realm's
//!   local authenticator for `Node`, and for `Cluster` the product realm's login (`ClaimHost::product_login`, reached
//!   through CP-023 only) or `AUZ_DEPENDENCY_UNAVAILABLE` without one. Neither arm falls back to the other.
//! - **Product realm (S1.17 task 4; SEAM-14 INV-AUZ-03, INV-AUZ-04).** A `Cluster` login is checked only by the
//!   product realm. When that realm is missing or unavailable, the answer is 503 `AUZ_DEPENDENCY_UNAVAILABLE`, nothing
//!   is written to the host journal, and the node accounts are never consulted. With the product realm's
//!   [`super::cluster_login::ProductLogin`] attached (S1.18 issuer), the login verifies on the agent and storage
//!   issues a `ClusterMgmt` access session over the SCC: `201` with the token once ([`LocalLogin::cluster_sign_in`]).
//!   A product login with no issuer that verifies still gets 503, and never a `NodeMgmt` session. Every other request
//!   on a `Cluster` listener passes the cluster session check before routing ([`super::cluster_session`], S1.18), or
//!   gets the same 503 on a host with no verifier attached.
//! - **Login.** The throttle, one hash permit, then the verify (SEAM-14 §3.5.1). Every failure is one `AUZ_LOGIN_FAILED`
//!   after one computation. A success issues an unrestricted `NodeMgmt` session (S4-14) whose factor is `password`.
//! - **Bearer.** Every other route needs `Authorization: Bearer nvx1a_…` verified for `NodeMgmt(<this node>)`. Anything
//!   else, including an S3 SigV4 `Authorization`, gets the §3.8 401 `AUZ_TOKEN_INVALID` (CT-AUZ-12, management half). A
//!   verified caller on an unknown route gets the concealed 404.
//! - **Framing.** One request per connection; the head at most the listener's 16 KiB, the body by `Content-Length` only.
//!   The body is read after the route and the session are decided: at most 16 KiB, or one upload chunk on
//!   [`super::package`]'s chunk route (S1.7 PR-1). A request refused before its body is answered without reading it.
//!
//! Audit (WP-D0-11): a login and a logout write J1 `mgt.session.created`/`revoked` before the answer
//! ([`super::session_audit`]); a refused login (`AUZ_LOGIN_FAILED`, the throttle's `AUZ_RATE_LIMITED`) is folded per
//! source and written after the answer ([`ClaimHost::login_refused`]). A verified session asking for the development
//! enable or disable (routes of `agent.admin.local` only), by any method (POST, PATCH, PUT, DELETE, GET, ...), gets the
//! concealed 404 after its `dev.mode.refused` record, action 5 or 6 by path, actor the principal (WP-D1-04 task 6); an
//! unauthenticated one gets the 401 and no record.
//!
//! Residuals (in the PR body): refresh and `GET /v1/auth/sessions/current`; `must_change` is not enforced; the
//! throttle's source key is an interim encoding of the peer address (SEAM-21 `SourceKey` is owed).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use nv_stx_auth::AuthError;
use nv_stx_auth::local::{
    AccountKey, Attempt, AttemptLimiter, LocalAccountAuthenticator, LocalCredentialStore,
    LocalVerified, LoginChannel, LoginName, MECHANISM_LOCAL, PasswordPolicy, SecretBytes,
};
use nv_stx_auth::realm::Audience;
use nv_stx_auth::session::{PrincipalStanding, Restriction, RevokeReason, VerifiedSession};
use nv_stx_errors::{ErrorCode, auz, err};
use std::sync::LazyLock;

use nv_stx_mgmt_api::auth::{
    CREDENTIAL_RESET_REDEEM_PATH, CredentialResetRedeemRequest, LoginRequest, MeView, SESSIONS_PATH,
};
use nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH;
use nv_stx_mgmt_api::discovery;
use nv_stx_mgmt_api::health::{HealthStatus, HealthView};
use nv_stx_mgmt_api::node;
use nv_stx_mgmt_api::operation::{Operation, OperationList, OperationRecord};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_mgmt_api::recovery::ResumeReadiness;
use nv_stx_mgmt_api::route::{self, RouteClass};
use nv_stx_types::id::{CredentialId, OperationId, RealmId};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::cluster_login::{ClusterRefusal, ClusterSignIn};
use super::console;
use super::listener::{MAX_HEAD_BYTES, request_line};
use super::local::{
    ClaimHost, Factor, Headers, MAX_BODY_BYTES, Refusal, parse_headers, problem_body, reason,
    response, response_with,
};
use super::package;
use super::session_audit::{LoginListener, LoginRefusal, SessionEvent};
use crate::bootstrap_store::JournalBootstrapStore;

/// The authority of the listener a login arrived on (SEAM-17 OD-MGT-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authority {
    /// `agent.mgmt` (SEAM-12 0x0001): the node realm.
    Node,
    /// `agent.mgmt.cluster` (SEAM-12 0x0007, bound by `[management] cluster_bind`): the cluster realm, whose login is
    /// [`super::cluster_login`] (S1.18) and whose bearers are checked by [`super::cluster_session`].
    Cluster,
}

/// A realm's local-password login, as the session routes see it.
pub(crate) trait LocalLogin: Send + Sync {
    /// Verifies `secret` for `login` from `source` (the throttle's source key) in the SEAM-14 §3.5.1 order.
    ///
    /// # Errors
    /// `AUZ_LOGIN_FAILED`, `AUZ_RATE_LIMITED` or `AUZ_DEPENDENCY_UNAVAILABLE`, as [`AuthError`].
    fn login(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
    ) -> Result<LocalVerified, AuthError>;

    /// The cluster realm's whole sign-in on `agent.mgmt.cluster` (S1.18): the verify, then storage's session issue.
    /// `None` (the default): this login has no cluster session issuer, so a verified cluster login is still refused
    /// 503 and never gets a node session.
    fn cluster_sign_in(
        &self,
        _login: &LoginName,
        _secret: &SecretBytes,
        _source: &[u8],
    ) -> Option<Result<ClusterSignIn, ClusterRefusal>> {
        None
    }

    /// (S4.10 P2 (c)) The cluster realm's pre-auth credential-reset redeem on `agent.mgmt.cluster`: the login's budget
    /// and throttle, then `set_password` under the token. `None` (the default): this login redeems nothing (503).
    fn credential_reset_redeem(
        &self,
        _token: &str,
        _new: &SecretBytes,
        _source: &[u8],
    ) -> Option<Result<(), ClusterRefusal>> {
        None
    }
}

/// The node realm's local login: the authenticator over the host-journal store and its attempt throttle.
pub(crate) struct NodeLogin {
    auth: LocalAccountAuthenticator<JournalBootstrapStore>,
    limiter: AttemptLimiter,
    realm: RealmId,
}

impl std::fmt::Debug for NodeLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeLogin").finish_non_exhaustive()
    }
}

impl NodeLogin {
    /// The login over `store` in `realm`; `None` if the dummy verifier or the throttle key cannot be made.
    pub(crate) fn new(
        store: JournalBootstrapStore,
        realm: RealmId,
        policy: PasswordPolicy,
    ) -> Option<Self> {
        Some(Self {
            auth: LocalAccountAuthenticator::new(store, policy).ok()?,
            limiter: AttemptLimiter::new().ok()?,
            realm,
        })
    }

    /// The login-attempt throttle, shared with the provider-mechanism login (WP-D3-07 slice 4b: one budget per
    /// account key, whatever the mechanism).
    pub(crate) fn limiter(&self) -> &AttemptLimiter {
        &self.limiter
    }

    /// The throttle's account key of `login` under `mechanism` in this realm (SEAM-14 §3.5.1 "Account key").
    pub(crate) fn account_key<'a>(&self, mechanism: &'a str, login: &'a str) -> AccountKey<'a> {
        AccountKey {
            authority: self.auth.store().store_scope(),
            realm: self.realm,
            mechanism,
            login,
        }
    }

    /// Hash computations so far (tests: one per login, real or dummy).
    #[cfg(test)]
    pub(crate) fn computed(&self) -> u64 {
        self.auth.hash_stats().computed
    }
}

impl LocalLogin for NodeLogin {
    fn login(
        &self,
        login: &LoginName,
        secret: &SecretBytes,
        source: &[u8],
    ) -> Result<LocalVerified, AuthError> {
        // SEAM-14 INV-AUZ-41: the throttle key is exactly the account verified (the authenticator refuses any other)
        let key = AccountKey {
            authority: self.auth.store().store_scope(),
            realm: self.realm,
            mechanism: MECHANISM_LOCAL,
            login: login.as_str(),
        };
        let attempt = Attempt::account(key, source, LoginChannel::Remote)?;
        let outcome = self.auth.login(
            &self.limiter,
            &attempt,
            self.realm,
            login,
            secret,
            &Instant::now,
        );
        for e in &outcome.audit {
            // the mgt.session.login_throttled audit record is owed with the J1 writer
            tracing::warn!(event = ?e, "login throttle entered backoff");
        }
        outcome.result
    }
}

/// The product realm's login of `agent.mgmt.cluster`, attached at most once and late (S1.18 wiring): the agent's
/// start-time realm confirm (`super::realm_confirm`) fills it after storage confirms the realm, while the listeners
/// already serve. Unset, [`authenticator_for`] answers exactly as with no product realm (503, no hash, no SCC call). The
/// one `OnceLock` is the only synchronisation: a login reads it once, so a login that raced the attach sees either no
/// login or the whole one, and an attached login is never replaced.
#[derive(Clone, Default)]
pub(crate) struct ProductLoginSlot(Arc<OnceLock<Arc<dyn LocalLogin>>>);

impl ProductLoginSlot {
    /// A slot holding `login` already (`None`: unset), as the tests and [`super::local::ClaimHost::with_product_login`]
    /// attach one.
    #[cfg(test)]
    pub(crate) fn attached(login: Option<Arc<dyn LocalLogin>>) -> Self {
        let slot = Self::default();
        if let Some(l) = login {
            let _ = slot.0.set(l);
        }
        slot
    }

    /// The attached login (`None`: not yet).
    pub(crate) fn get(&self) -> Option<&dyn LocalLogin> {
        self.0.get().map(AsRef::as_ref)
    }

    /// Attaches `login` if the slot is unset; `false` (and `login` dropped) if a login is attached already.
    pub(crate) fn attach(&self, login: Arc<dyn LocalLogin>) -> bool {
        self.0.set(login).is_ok()
    }

    /// Whether a login is attached.
    pub(crate) fn is_attached(&self) -> bool {
        self.0.get().is_some()
    }
}

/// The local authenticator of `authority`'s realm (agreed with S1.17 task 4).
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` for [`Authority::Cluster`] when the host has no product realm. Nothing is read or
/// written, and the node realm is never used in its place.
pub(crate) fn authenticator_for(
    host: &ClaimHost,
    authority: Authority,
) -> Result<&dyn LocalLogin, AuthError> {
    match authority {
        Authority::Node => Ok(&host.node_login),
        // SEAM-14 INV-AUZ-04: a missing product realm fails the tenant login closed, never falling back to node accounts
        Authority::Cluster => host
            .product_login
            .get()
            .ok_or(AuthError::DependencyUnavailable),
    }
}

/// The throttle's source key for a peer address: interim, `[4, a, b, c, d]` or `[6, the /64 prefix]` (SEAM-21
/// `SourceKey` is owed).
pub(crate) fn source_key(peer: SocketAddr) -> Vec<u8> {
    match peer.ip() {
        IpAddr::V4(a) => [&[4u8][..], &a.octets()].concat(),
        IpAddr::V6(a) => [&[6u8][..], a.octets().get(..8).unwrap_or_default()].concat(),
    }
}

/// One parsed request.
struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
}

/// A request head, its body not read yet: the session is verified and the route picked first, so each route bounds
/// its own body (16 KiB, an upload chunk [`super::package::MAX_CHUNK_BYTES`]).
pub(crate) struct Head {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Headers,
    /// The `Content-Length` (0 when absent).
    pub(crate) declared: usize,
    /// Body bytes read with the head.
    prefix: Vec<u8>,
}

impl Head {
    /// The head of a console channel request the card dispatches to a node route (WP-D1-02 E1; SEAM-23 §3.12 step
    /// 10): its body follows in full from the request's reader, `declared` bytes.
    pub(crate) fn for_channel(
        method: &str,
        target: String,
        headers: Headers,
        declared: usize,
    ) -> Self {
        Self {
            method: method.to_owned(),
            target,
            headers,
            declared,
            prefix: Vec::new(),
        }
    }
}

/// What a route answered.
pub(crate) enum Answer {
    Json(u16, Vec<u8>),
    /// A body of the named media type, not JSON (S4.22 step 2: the metrics exposition,
    /// `nv_stx_mgmt_api::metrics::CONTENT_TYPE`).
    Text(u16, &'static str, Vec<u8>),
    /// A replayed answer (SEAM-20 §3.17): the first response's status and body, with `Idempotent-Replayed: true`.
    Replayed(u16, Vec<u8>),
    /// A JSON answer with a `Location` header (S6-R16: the complete's 202 names its operation).
    Located(u16, Vec<u8>, String),
    /// A JSON answer with an `ETag` header, the quoted entity tag (S6-R20: the trust view's generation).
    Tagged(u16, Vec<u8>, String),
    /// [`Answer::Replayed`] of a [`Answer::Tagged`] answer: the first response's status, body and entity tag.
    ReplayedTagged(u16, Vec<u8>, String),
    NoContent,
    Refused(Refusal),
    /// A problem of `code` with SEAM-20 §3.21 `params` (S6i C5: the trust PUT's `reason` and `recovery`).
    RefusedWith(
        ErrorCode,
        std::collections::BTreeMap<String, nv_stx_errors::map::problem::ParamValue>,
    ),
    /// `AUZ_RATE_LIMITED` with its `Retry-After`.
    Throttled(u32),
    /// The §3.8 401 with `www-authenticate: Bearer`.
    Unauthenticated(ErrorCode),
    /// An accepted `GET /v1/events` (SEAM-17 owner ruling G1-R9): [`super::events::run`] writes the head and the
    /// events once the request's deadline is over.
    Stream(super::events::EventStream),
    /// An accepted racks stream (S4.21): [`super::racks_stream::run`] writes it, as [`Answer::Stream`].
    RacksStream(Box<super::racks_stream::RacksStream>),
}

/// An accepted stream, run by [`respond_peer`] after the request's deadline.
pub(crate) enum Streaming {
    Events(super::events::EventStream),
    Racks(Box<super::racks_stream::RacksStream>),
}

/// [`respond_peer`] for a client that presented no certificate (the tests' connections).
#[cfg(test)]
pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
    authority: Authority,
) {
    respond_peer(s, source, host, authority, None).await;
}

/// Answers one request from `source` on a connection accepted by a listener of `authority`, then closes it. The
/// request and its answer run under the listener's request deadline ([`super::listener::HEAD_TIMEOUT`]); an accepted
/// event stream then runs to its own bounds (G1-R7, G1-R9), every other answer is unchanged. `peer` is the
/// certificate chain the TLS client presented (leaf first; SEAM-13 §3.13.1 service callers): only a service caller's
/// route reads it, and every other route ignores it.
pub(crate) async fn respond_peer<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
    authority: Authority,
    peer: Option<Vec<CertificateDer<'static>>>,
) {
    let Ok(Some(stream)) = tokio::time::timeout(
        super::listener::HEAD_TIMEOUT,
        respond_once(s, source, host, authority, peer.as_deref()),
    )
    .await
    else {
        return;
    };
    match stream {
        Streaming::Events(e) => super::events::run(s, e, host).await,
        Streaming::Racks(r) => super::racks_stream::run(s, *r).await,
    }
    // SEAM-12 INV-NET-18: a peer that stops reading must not hold its connection slot past the stream's bounds, so
    // the close is bounded like every write (a TLS close_notify into a full send buffer otherwise waits forever)
    let _ = tokio::time::timeout(super::listener::HEAD_TIMEOUT, s.shutdown()).await;
}

/// One request and its answer; an accepted event stream is returned unanswered, for [`respond`] to run.
async fn respond_once<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
    authority: Authority,
    peer: Option<&[CertificateDer<'static>]>,
) -> Option<Streaming> {
    let src = source.clone();
    // minted before the route, so a batch's audit record and the answer's problem carry the one request ID; no ID
    // from the CSPRNG: closed, nothing run or rendered
    let Some(request) = super::listener::mint_request_id() else {
        let _ = s.shutdown().await;
        return None;
    };
    let (answer, challenge) = match read_head(s).await {
        Ok(head) => {
            let challenge = (head.method == "POST")
                .then(|| super::authn::kind(&head.target))
                .flatten();
            (
                route(s, head, source, host, authority, &request, peer).await,
                challenge,
            )
        }
        Err(r) => (Answer::Refused(r), None),
    };
    let answer = match answer {
        Answer::Stream(stream) => return Some(Streaming::Events(stream)),
        Answer::RacksStream(stream) => return Some(Streaming::Racks(stream)),
        a => a,
    };
    // only the login routes answer these (SEAM-14 §3.5.1, INV-AUZ-41): the password login, and a challenge's
    // complete (WP-D3-07 slice 4b), whose provider being unavailable is a refused sign-in too (nv-stx3's ruling)
    // A challenge's creation is no sign-in: its refusals (the budget's AUZ_RATE_LIMITED, an unavailable provider)
    // record nothing here, and code 8 is never reused for it (nv-stx3's ruling)
    let create = challenge == Some(super::authn::RouteKind::Create);
    let complete = challenge == Some(super::authn::RouteKind::Complete);
    let refused_login = match &answer {
        Answer::Throttled(_) if !create => Some(LoginRefusal::Throttled),
        Answer::Refused(Refusal::Problem { code, .. }) if *code == auz::AUZ_LOGIN_FAILED => {
            Some(LoginRefusal::Failed)
        }
        Answer::Refused(Refusal::Problem { code, .. })
            if complete && *code == auz::AUZ_PROVIDER_UNAVAILABLE =>
        {
            Some(LoginRefusal::ProviderUnavailable)
        }
        _ => None,
    };
    let rq = request.to_text();
    let bytes = match answer {
        Answer::Json(status, body) => {
            Some(response(status, reason(status), "application/json", &body))
        }
        Answer::Text(status, content_type, body) => {
            Some(response(status, reason(status), content_type, &body))
        }
        Answer::Replayed(status, body) => Some(response_with(
            status,
            reason(status),
            "application/json",
            "idempotent-replayed: true\r\n",
            &body,
        )),
        Answer::Located(status, body, location) => Some(response_with(
            status,
            reason(status),
            "application/json",
            &format!("location: {location}\r\n"),
            &body,
        )),
        Answer::Tagged(status, body, tag) => Some(response_with(
            status,
            reason(status),
            "application/json",
            &format!("etag: {tag}\r\n"),
            &body,
        )),
        Answer::ReplayedTagged(status, body, tag) => Some(response_with(
            status,
            reason(status),
            "application/json",
            &format!("idempotent-replayed: true\r\netag: {tag}\r\n"),
            &body,
        )),
        Answer::NoContent => Some(response_with(204, reason(204), "application/json", "", &[])),
        // returned to `respond` above, never rendered here
        Answer::Refused(Refusal::Close) | Answer::Stream(_) | Answer::RacksStream(_) => None,
        Answer::Refused(Refusal::Problem {
            code,
            status,
            field,
            reconcile,
        }) => {
            super::local::problem_body_reconciled(code, status, field, &rq, None, None, reconcile)
                .map(|(st, b)| response(st, reason(st), "application/problem+json", &b))
        }
        Answer::RefusedWith(code, params) => {
            super::local::problem_body_with(code, None, None, &rq, None, Some(params))
                .map(|(st, b)| response(st, reason(st), "application/problem+json", &b))
        }
        Answer::Throttled(after_s) => problem_body(
            auz::AUZ_RATE_LIMITED,
            None,
            None,
            &rq,
            Some(u64::from(after_s).saturating_mul(1000)),
        )
        .map(|(st, b)| {
            response_with(
                st,
                reason(st),
                "application/problem+json",
                &format!("retry-after: {after_s}\r\n"),
                &b,
            )
        }),
        Answer::Unauthenticated(code) => {
            problem_body(code, Some(401), None, &rq, None).map(|(st, b)| {
                response_with(
                    st,
                    reason(st),
                    "application/problem+json",
                    "www-authenticate: Bearer\r\n",
                    &b,
                )
            })
        }
    };
    if let Some(b) = bytes {
        let _ = s.write_all(&b).await;
    }
    let _ = s.shutdown().await;
    // after the answer, so a refused login's answer and timing never wait on the journal (SEAM-18 §3.7)
    if let Some(r) = refused_login {
        let h = Arc::clone(host);
        // S1.18: the record's authority is the accepting listener's, never the request's
        let listener = match authority {
            Authority::Node => LoginListener::Node,
            Authority::Cluster => LoginListener::Cluster,
        };
        let _ = tokio::task::spawn_blocking(move || h.login_refused(r, listener, &src)).await;
    }
    None
}

/// Reads one request head (a malformed request line closes with nothing rendered, as before PR-3) and its framing.
async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Result<Head, Refusal> {
    // SEAM-17 INV-MGT-57: bounded HTTP/1.1 only, one request, Content-Length framing, no Transfer-Encoding or Expect
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(Refusal::Close);
        }
        let n = s.read(&mut chunk).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(Refusal::Close);
    }
    let head = buf.get(..head_end).ok_or(Refusal::Close)?;
    let (method, target) = request_line(head).ok_or(Refusal::Close)?;
    let (method, target) = (method.to_owned(), target.to_owned());
    let malformed = || Refusal::problem(err::ERR_MALFORMED_MESSAGE);
    let headers = parse_headers(head).ok_or_else(malformed)?;
    if headers.has("transfer-encoding") || headers.has("expect") {
        return Err(malformed());
    }
    let declared = match headers.all("content-length").as_slice() {
        [] => 0,
        [one] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one
            .parse::<usize>()
            .map_err(|_| Refusal::status(err::ERR_LIMIT_EXCEEDED, 413))?,
        _ => return Err(malformed()),
    };
    let prefix = buf
        .get(head_end.saturating_add(4)..)
        .unwrap_or_default()
        .to_vec();
    Ok(Head {
        method,
        target,
        headers,
        declared,
        prefix,
    })
}

/// Reads `head`'s body, at most `cap` bytes (413 over it, before a byte of it is read).
pub(crate) async fn read_body<S: AsyncRead + Unpin>(
    s: &mut S,
    head: &Head,
    cap: usize,
) -> Result<Vec<u8>, Refusal> {
    let declared = head.declared;
    if declared > cap {
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    let mut body = head.prefix.clone();
    // on the heap: a stack buffer this size would be carried in every route's future
    let mut chunk = vec![0u8; 16 * 1024];
    while body.len() < declared {
        let want = declared.saturating_sub(body.len()).min(chunk.len());
        let buf = chunk.get_mut(..want).ok_or(Refusal::Close)?;
        let n = s.read(buf).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(Refusal::Close)?);
    }
    // a byte received after the declared body (a pipelined request)
    if body.len() != declared {
        return Err(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(body)
}

/// [`read_body`] for a secret body (an officer unseal share, `super::kms_unseal`): at most `cap` bytes (413 over it,
/// before a byte of it is read), read straight into one zeroizing buffer of exactly `declared` bytes, never through a
/// staging chunk; the bytes read with the head are moved in and wiped from `head`, which is consumed.
pub(crate) async fn read_secret_body<S: AsyncRead + Unpin>(
    s: &mut S,
    mut head: Head,
    cap: usize,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Refusal> {
    use zeroize::Zeroize as _;
    let declared = head.declared;
    if declared > cap {
        head.prefix.zeroize();
        return Err(Refusal::status(err::ERR_LIMIT_EXCEEDED, 413));
    }
    // a byte received after the declared body (a pipelined request)
    if head.prefix.len() > declared {
        head.prefix.zeroize();
        return Err(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    }
    let mut body = zeroize::Zeroizing::new(vec![0u8; declared]);
    let mut at = head.prefix.len();
    body.get_mut(..at)
        .ok_or(Refusal::Close)?
        .copy_from_slice(&head.prefix);
    // SEAM-22 INV-KMS-13: no second copy of a share outlives this read
    head.prefix.zeroize();
    while at < declared {
        let buf = body.get_mut(at..).ok_or(Refusal::Close)?;
        let n = s.read(buf).await.map_err(|_| Refusal::Close)?;
        if n == 0 {
            return Err(Refusal::Close);
        }
        at = at.saturating_add(n);
    }
    Ok(body)
}

/// `head` with its body, at most [`MAX_BODY_BYTES`].
async fn small<S: AsyncRead + Unpin>(s: &mut S, head: Head) -> Result<Request, Refusal> {
    let body = read_body(s, &head, MAX_BODY_BYTES).await?;
    Ok(Request {
        method: head.method,
        target: head.target,
        body,
    })
}

async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
    authority: Authority,
    request: &nv_stx_types::id::RequestId,
    peer: Option<&[CertificateDer<'static>]>,
) -> Answer {
    // SEAM-17 OD-MGT-08: the KMS relay hop (§3.21.3) is a service caller's route, served on a KMS card's agent.mgmt
    // only and never with a session, so it is answered before any bearer is read
    if authority == Authority::Node
        && super::kms_relay::is_route(&head)
        && let Some(relay) = &host.kms_relay
    {
        // SEAM-13 INV-ID-17: a dev-* trust bundle admits only while the node is in development
        return super::kms_relay::route(s, head, peer, in_development(host), relay).await;
    }
    // SEAM-17 OD-MGT-27: the authentication entry point is the only route served without a session
    if head.method == "POST" && head.target == SESSIONS_PATH {
        return match small(s, head).await {
            Ok(rq) => login(&rq, source, host, authority).await,
            Err(r) => Answer::Refused(r),
        };
    }
    // S4.10 P2 (c): the credential-reset redeem is the cluster listener's other pre-authentication route (SEAM-14 §3.4:
    // the token is the proof); on agent.mgmt it is no route, answered after the bearer like any other
    if authority == Authority::Cluster
        && head.method == "POST"
        && head.target == CREDENTIAL_RESET_REDEEM_PATH
    {
        return match small(s, head).await {
            Ok(rq) => redeem(&rq, source, host).await,
            Err(r) => Answer::Refused(r),
        };
    }
    // S1.18: every other request on agent.mgmt.cluster passes the cluster session check before any routing (SEAM-17
    // OD-MGT-27: no route answers before authentication); a node token is no cluster credential (SEAM-14 INV-AUZ-04)
    if matches!(authority, Authority::Cluster) {
        return cluster(s, head, host, request).await;
    }
    // WP-D3-07 slice 4b: the provider-mechanism login's two routes, the other entry points served without a session
    if head.method == "POST" && super::authn::is_route(&head.target) {
        return match small(s, head).await {
            Ok(rq) => super::authn::route(&rq.target, &rq.body, source, host).await,
            Err(r) => Answer::Refused(r),
        };
    }
    let session = match bearer(&head.headers, host) {
        Ok(s) => s,
        // a failed store read is the dependency's 503, never a 401 that would tell the client to log in again; a
        // session whose account is no longer active (disabled, S0.7 WP-M0-07 task 7) is its own 403: as a 401 it had
        // no rendering, and the connection closed with no answer
        Err(code) => {
            // SEAM-14 INV-AUZ-13: a Recovery row exists only for the recovery session, so any credential that fails here
            // on one is the wrong credential, 401 with its problem body, never an empty answer (an nvx1a_ whose
            // principal holds no account would otherwise render AUZ_PRINCIPAL_INACTIVE). A failed store read stays the
            // dependency's 503. Route-local until the general refusal rule after #1499 lands; remove it then.
            let path = head
                .target
                .split_once('?')
                .map_or(head.target.as_str(), |(p, _)| p);
            if code != auz::AUZ_DEPENDENCY_UNAVAILABLE
                && route::resolve(&head.method, path)
                    .is_some_and(|(row, _)| matches!(row.class, RouteClass::Recovery { .. }))
            {
                return Answer::Unauthenticated(auz::AUZ_TOKEN_INVALID);
            }
            if code == auz::AUZ_DEPENDENCY_UNAVAILABLE || code == auz::AUZ_PRINCIPAL_INACTIVE {
                return Answer::Refused(Refusal::problem(code));
            }
            return Answer::Unauthenticated(code);
        }
    };
    // WP-D3-14 task 5: the officer unseal share checks its role and the KMS role before it reads its secret body
    if super::kms_unseal::is_route(&head) {
        return super::kms_unseal::route(s, head, &session, host, request).await;
    }
    // WP-D3-14 task 5: the KMS status read checks its roles before the KMS role and reads no body
    if super::kms_unseal::is_status_route(&head) {
        return super::kms_unseal::status_route(&session, host).await;
    }
    // WP-D0-07 S1.7: the upload routes bound their own bodies (a chunk is larger than 16 KiB)
    if head.target == UPLOADS_PATH || head.target.starts_with(&format!("{UPLOADS_PATH}/")) {
        return package::route(s, head, &session, host).await;
    }
    // MASTER_PLAN §9.4.19 task 1: the register route checks its Idempotency-Key before it reads the body
    if head.method == "POST" && head.target == CONSOLE_BINDINGS_PATH {
        return console::route(s, head, &session, host).await;
    }
    // S1.6 S6-R24: the trust PUT checks node.admin, Idempotency-Key and If-Match before it reads the body
    if head.method == "PUT" && head.target == nv_stx_mgmt_api::trust::TRUST_PATH {
        return package::trust_update_route(s, head, &session, host, request).await;
    }
    // WP-D3-22 task 3: the sink-document check takes node.admin before it reads its body, which may exceed 16 KiB
    if head.method == "POST"
        && head
            .target
            .split_once('?')
            .map_or(head.target.as_str(), |(p, _)| p)
            == nv_stx_mgmt_api::observability::VALIDATE_PATH
    {
        return super::observability::route(s, head, &session, host).await;
    }
    // S4.22 S1: the configuration PUT checks node.admin and Idempotency-Key before it reads a body that may exceed
    // 16 KiB; a target with a query is refused there, never routed elsewhere
    if head.method == "PUT"
        && head
            .target
            .split_once('?')
            .map_or(head.target.as_str(), |(p, _)| p)
            == nv_stx_mgmt_api::observability::CONFIG_PATH
    {
        return super::observability::update_route(s, head, &session, host, request).await;
    }
    // S1.6 part 3: the config apply checks node.admin, Idempotency-Key and If-Match before it reads a body that may
    // exceed 16 KiB; a target with a query is refused there, never routed elsewhere
    if head.method == "POST"
        && head
            .target
            .split_once('?')
            .map_or(head.target.as_str(), |(p, _)| p)
            == nv_stx_mgmt_api::config::APPLY_PATH
    {
        return config_apply_route(s, head, &session, host, request).await;
    }
    // S1.6 task 5: the config validate checks node.admin before it reads a body that may exceed 16 KiB; a target with
    // a query is refused there, never routed elsewhere
    if head.method == "POST"
        && head
            .target
            .split_once('?')
            .map_or(head.target.as_str(), |(p, _)| p)
            == nv_stx_mgmt_api::config::VALIDATE_PATH
    {
        return config_validate_route(s, head, &session, host).await;
    }
    // CP-001 / S4.23 T2 (b) P1: the webhook-file put checks node.admin, Idempotency-Key and the name before it reads a
    // body that may exceed 16 KiB
    if head.method == "PUT"
        && head
            .target
            .starts_with(nv_stx_mgmt_api::webhook_files::PATH_PREFIX)
    {
        return webhook_files_route(s, head, &session, host, request).await;
    }
    // S0.7 WP-M0-07 task 7: the account create and disable check node.admin and Idempotency-Key before the body
    if head.method == "POST"
        && (head.target == nv_stx_mgmt_api::accounts::ACCOUNTS_PATH
            || head
                .target
                .starts_with(&format!("{}/", nv_stx_mgmt_api::accounts::ACCOUNTS_PATH)))
    {
        return super::accounts::post_route(s, head, &session, host, request).await;
    }
    // WP-D1-03 T6a: the core-upgrade plan, start and view read their Idempotency-Key from the head (the list stays the
    // registry's Reserved row, below)
    if super::upgrades::is_route(&head.method, &head.target) {
        return super::upgrades::route(s, head, &session, host, request).await;
    }
    // S2.2 task 7b: the native-dependency service-upgrade plan, start and view read their Idempotency-Key from the
    // head (the list and /cancel stay the registry's Reserved rows, below)
    if package::service_upgrades::is_route(&head.method, &head.target) {
        return package::service_upgrades::route(s, head, &session, host, request).await;
    }
    // WP-D0-07 S1.7 PR-2: the installation create reads its Idempotency-Key from the head before the body; S2.2 task
    // 5b: so does its update, with its If-Match
    if super::installations::is_route(&head.method, &head.target)
        || super::installations::is_item_route(&head.method, &head.target)
        // S2.2 task 5d-a: and its removal
        || super::installations::is_delete_route(&head.method, &head.target)
        // the revoke writer: and its revoke
        || super::installations::is_revoke_route(&head.method, &head.target)
    {
        return super::installations::route(s, head, &session, host).await;
    }
    // S2.2 task 5c: the staged-artifact removal reads its Idempotency-Key from the head
    if package::staged_remove::is_route(&head.method, &head.target) {
        return package::staged_remove::route(s, head, &session, host).await;
    }
    // G1-R8: an event stream verifies the request's bearer again before every write, so it keeps the headers
    let mut head = head;
    let headers = std::mem::replace(&mut head.headers, Headers::from_pairs(Vec::new()));
    let rq = match small(s, head).await {
        Ok(rq) => rq,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-17 INV-MGT-05: only a compiled registry row is served; (method, target) is matched segment by segment
    // SEAM-20 INV-ERR-06: no row is the concealed not_found, for a verified caller only
    let concealed = || Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    // the path without its query, so a query string never ends up inside a bound parameter (never percent-decoded)
    let path = rq
        .target
        .split_once('?')
        .map_or(rq.target.as_str(), |(p, _)| p);
    // WP-D1-04 task 6: the development enable and disable are agent.admin.local's only; asked for here by a verified
    // session, by any method, they get the same concealed not_found, after their dev.mode.refused record (actor the
    // principal)
    if let Some(action) = super::admin::development_action(path) {
        refuse_development(host, &session, action).await;
        return concealed();
    }
    let Some((row, params)) = route::resolve(&rq.method, path) else {
        return concealed();
    };
    // SEAM-17 INV-MGT-03: a Recovery row is agent.recovery.local's (§3.19; recovery_https is not implemented), so a node
    // session asking for it here is misdirected (421), before any handler; a recovery token never reaches this point
    // SEAM-17 INV-MGT-03: so is a row not served at node authority (KMS 2e (ii-a2): today the cluster-only
    // ProductDispatch rows, agent.mgmt.cluster's), before any handler
    if matches!(row.class, RouteClass::Recovery { .. }) || !row.authorities.node {
        return Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_AUTHORITY_MISMATCH));
    }
    // SEAM-17 INV-MGT-34: a Reserved row answers planned (501 unsupported_feature), never a silent no-op or a 404.
    // WP-M0-07 task 7: it has no handler to gate it, so the registry's roles column does, before the planned answer:
    // a caller without the row's role learns nothing about the family. A ProductDispatch row at node authority (none
    // yet) has no handler either until the agent's dispatch exists, so it answers the same way.
    if matches!(
        row.class,
        RouteClass::Reserved { .. } | RouteClass::ProductDispatch { .. }
    ) {
        if let Err(r) = require_roles(row, &session, host) {
            return Answer::Refused(r);
        }
        return Answer::Refused(Refusal::problem(err::ERR_FEATURE_PLANNED));
    }
    match row.operation.0 {
        "me.get" => me(&session, host),
        // SEAM-17 OD-MGT-27: option (b), any session valid for this listener gets the verdict; no component detail
        "discovery.health.get" => health(),
        // SEAM-17 OD-MGT-27: option (b), every discovery route needs a session (checked above)
        "discovery.capabilities.get" => capabilities(host),
        "discovery.readiness.get" => readiness(host),
        "discovery.openapi.get" => openapi(),
        // EX-D0-11: node inventory, for node.admin only
        "system.footprint.get" => footprint(row.roles, &session, host).await,
        // S1.6 task 5: the facts the other routes report, in one bounded list, for the row's roles (diagnostics)
        "system.diagnostics.get" => system_diagnostics(row.roles, &session, host),
        // S5c: the node's configuration state (SEAM-17 §3.22), for node.admin only
        "system.config.get" => system_config(&session, host).await,
        // the redacted desired document (SEAM-17 §3.22), for node.admin only; no body, no side effect
        "system.config.export" => system_config_export(&rq.body, &session, host),
        // served above, before the body is read (S1.6 part 3)
        "system.config.apply" => concealed(),
        // served above, before the body is read (S1.6 task 5)
        "system.config.validate" => concealed(),
        // served above, before the body is read (CP-001 / S4.23 T2 (b) P1)
        "system.config.webhook_files.put" => concealed(),
        // S1.6 S6-R7: this node's view, self only, for node.admin only
        "system.nodes.get" => node_view(&params, row.roles, &session, host),
        // S1.6 S6-R20: the trust policy the package verifier runs under, for node.admin only
        "system.trust.get" => package::trust_route(&session, host),
        // S2.2 task 5b: one plugin installation and its revision (the PATCH's If-Match), for node.admin only
        "system.plugin_installations.get" => {
            super::installations::get_route(&params, &session, host)
        }
        // the installations, paged (SEAM-17 §3.14.3 "GET lists/reads"), for node.admin only
        "system.plugin_installations.list" => super::installations::list_route(
            rq.target.split_once('?').map(|(_, q)| q),
            &session,
            host,
        ),
        // EX-D0-04: one staged artifact's identity and configuration descriptor, for node.admin only
        "system.plugin_packages.staged.get" => {
            package::staged_get::get_route(&params, &session, host)
        }
        // served above, before the body is read; a target with a query string is not that route
        "system.trust.update" => concealed(),
        // S1.6 S6-R11: this node's roles and services, self only, for node.admin only
        "system.nodes.roles.list" => node_roles(&params, row.roles, &session, host),
        "system.nodes.services.list" => node_services(&params, row.roles, &session, host),
        // ruling R24: the mode, re-entry requirements and integrations, self only, for the row's roles
        "system.nodes.capabilities.get" => node_capabilities(&params, row.roles, &session, host),
        "system.nodes.resource_ownership.get" => {
            node_resource_ownership(&params, row.roles, &session, host)
        }
        // node.toml's label and tags (SEAM-11 §3.6), self only, for node.admin only
        "system.nodes.topology.get" => node_topology(&params, row.roles, &session, host),
        // node.toml's effective [resources] (SEAM-19 §3.10), self only, for node.admin only
        "system.nodes.resource_policy.get" => {
            node_resource_policy(&params, row.roles, &session, host)
        }
        // G1-R1/R2: the staging budget and the reserved bytes, self only, for node.admin only
        "system.nodes.reservations.get" => node_reservations(&params, row.roles, &session, host),
        // G2-R1..R3: the startup inventory report (SEAM-11 §3.5), self only, for node.admin only
        "system.nodes.inventory.get" => node_inventory(&params, row.roles, &session, host),
        // S4.13 slice 1 (R32/R32a): storage's held accelerator capability facts, self only, for node.admin only
        "system.nodes.accelerators.get" => {
            node_accelerators(&params, row.roles, &session, host).await
        }
        // S1.6 task 5: storage's read-only discovery pass over the SCC, self only, for node.admin only
        "system.nodes.storage_discoveries.get" => {
            node_storage_discoveries(&params, row.roles, &session, host).await
        }
        // S1.6 task 5: the admitted preset's platform baseline (SEAM-26 §3.10, §3.26), self only, for the row's roles
        "system.nodes.platform_baseline.get" => {
            node_platform_baseline(&params, row.roles, &session, host)
        }
        // G2-R4/R5: the node-local support bundle, for node.admin only
        "system.support_bundles.create" => support_bundle(&rq.body, &session, host),
        // S6m: this node's audit events (SEAM-18 §3.10), for node.admin only
        "system.audit.list" => {
            system_audit(rq.target.split_once('?').map(|(_, q)| q), &session, host)
        }
        // G1-R3..R5: the agent's own nvstx.log.v1 records, for node.admin only
        "system.logs.list" => {
            system_logs(rq.target.split_once('?').map(|(_, q)| q), &session, host)
        }
        // G1-R6..R9: the audit records as server-sent events, for node.admin only
        "events.subscribe" => super::events::subscribe(headers, &session, host),
        // S4.22 step 2: this node's system-scope metrics (SEAM-18 §3.29), for node.admin only
        "system.metrics.get" => {
            system_metrics(rq.target.split_once('?').map(|(_, q)| q), &session, host)
        }
        // S1.6 S6-R10: the node-authority health inventory, for any session (as readiness)
        "discovery.system_health.get" => system_health(host),
        // served above, before any session, on a KMS card only (SEAM-17 §3.21.3); off one, or with a query string, the
        // route is absent
        "system.kms.admin_requests.create" => concealed(),
        // served above, before the body is read (WP-D3-14 task 5); a target with a query string is not that route
        "system.kms.unseal_shares.create" => concealed(),
        // served above, without a body (WP-D3-14 task 5); a target with a query string is not that route
        "system.kms.status.get" => concealed(),
        // served above, before the body is read (WP-D3-22 task 3)
        "system.observability.config.validate" => concealed(),
        // S4.22 S1: the stored export-sink configuration, for node.admin only
        "system.observability.config.get" => {
            super::observability::get_route(&rq.target, &session, host)
        }
        // served above, before the body is read (S4.22 S1)
        "system.observability.config.update" => concealed(),
        // S4.22 S6: the built-in alerts, for node.admin only
        "system.observability.alerts.list" => super::alerts::list_route(&rq.target, &session, host),
        // S1.6 S6-R15: node.admin sees every operation, any other session only those it initiated
        "operations.list" => operations_list(&session, host),
        "operations.get" => operations_get(&params, &session, host),
        "auth.sessions.delete_current" => logout(&session, host).await,
        // WP-D0-09 slice 3b (OQ-7): the flat binding view, for node.admin only
        "system.console_bindings.get" => console::view_route(path, &session, host),
        // S0.7 WP-M0-07 task 7: node-local accounts, node.admin only (create and disable are served above)
        "system.accounts.list" => super::accounts::list(&session, host),
        // the rows served before this point (login, uploads, console registration) and the LocalOnly rows, which
        // exist only on agent.mgmt.local (SEAM-17 §3.1), are not routes of this listener
        _ => concealed(),
    }
}

/// Writes the `dev.mode.refused` record of `session` asking for development route `action` on this listener, before
/// the answer. A host without the state machine has no mode to stamp and writes nothing (logged); a record that is
/// not written is logged by [`crate::devmode::DevMode::refuse_session`]. Neither changes the answer.
async fn refuse_development(host: &Arc<ClaimHost>, session: &VerifiedSession, action: u32) {
    let Some(dev) = host.devmode.clone() else {
        tracing::warn!(
            f.action = action,
            "agent.mgmt: a development route was refused without a development state machine; no record"
        );
        return;
    };
    let (principal, sid) = (
        *session.principal_id.as_bytes(),
        *session.session_id.as_bytes(),
    );
    let _ = tokio::task::spawn_blocking(move || dev.refuse_session(principal, sid, action)).await;
}

/// The roles a registry row declares (`RouteSpec::roles`, WP-M0-07 task 7), checked for `session`: none passes, exactly
/// `node.admin` is [`ClaimHost::require_node_admin`], and anything else is a role this host has no gate for, refused
/// (fail closed; the generator admits no other role today).
fn require_roles(
    row: &route::RouteSpec,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Result<(), Refusal> {
    match row.roles {
        [] => Ok(()),
        [r] if *r == nv_stx_auth::node::journal::NODE_ADMIN_ROLE => {
            host.require_node_admin(session)
        }
        _ => Err(Refusal::problem(auz::AUZ_DENIED)),
    }
}

/// This host's discovery facts (S1.6 task 4, S4-R2..R4): the zero-plugin host installs no provider role, so every
/// role-owned feature is `feature_not_installed`; without a packages store the routes that need it
/// (`discovery::row_dependency`) make their features `dependency_unavailable`. A hosted CP-023 installs
/// `product_admin`, and while the supervisor has no session up the role is also unavailable, so its features are
/// `provider_unavailable` rather than not installed (SEAM-17 §3.8; the state the services list reports).
pub(crate) fn host_facts(host: &ClaimHost) -> discovery::HostFacts {
    use super::providers::ProviderState;
    let mut facts = discovery::HostFacts::default();
    let role = discovery::ProviderRole::ProductAdmin;
    match host.provider.get() {
        ProviderState::NotInstalled => {}
        ProviderState::Running => {
            facts.installed_roles.insert(role);
        }
        // SEAM-17 INV-MGT-06: a hosted provider that is down is reported unavailable, never as absent or served
        ProviderState::Unavailable => {
            facts.installed_roles.insert(role);
            facts.unavailable_roles.insert(role);
        }
    }
    if host.packages.is_none() {
        facts
            .unavailable_dependencies
            .insert(discovery::HostDependency::PackagesStore);
    }
    facts
}

/// The served OpenAPI document, built once (`None`: a build defect).
static OPENAPI: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
    discovery::served_document()
        .ok()
        .and_then(|v| serde_json::to_vec(&v).ok())
});

/// `GET /v1/capabilities` (SEAM-17 §3.11, S6-R4): node authority, this node, the compiled features in this host's
/// states (S1.6 task 4). Not permission to invoke anything (ADMIN §3 L95).
fn capabilities(host: &ClaimHost) -> Answer {
    let internal = || Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    // never an empty feature list for a manifest that did not parse (SEAM-20 INV-ERR-09)
    let Ok(body) = discovery::node_capabilities(host.node.to_text(), &host_facts(host)) else {
        return internal();
    };
    serde_json::to_vec(&body).map_or_else(|_| internal(), |b| Answer::Json(200, b))
}

/// `GET /v1/readiness` (SEAM-17 §3.11, S6-R4): the zero-plugin host is management-ready and data-not-ready
/// (INV-MGT-02). Mode and epoch come from the development state machine, and read `production`/`1` without one.
fn readiness(host: &ClaimHost) -> Answer {
    let internal = || Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    let Some(body) = readiness_body(host) else {
        return internal();
    };
    serde_json::to_vec(&body).map_or_else(|_| internal(), |b| Answer::Json(200, b))
}

/// The node's installed plugin and provider count (SEAM-17 §3.11 "installed count", ADMIN §1.1 L26), the one source
/// readiness and the node view share: the packages store's installations
/// (`installations::installed_count`). Without a packages store nothing can be installed (every installation route
/// needs one), so the count is 0. `None` when the store cannot count (SEAM-17 INV-MGT-04: never an invented number).
fn installed_count(host: &ClaimHost) -> Option<u32> {
    host.packages
        .as_ref()
        .map_or(Some(0), |p| p.installed_count())
}

/// The readiness body, the one builder `GET /v1/readiness` and the support bundle's `readiness.json` use; `None` when
/// the wall clock has no RFC 3339 form or the installed count cannot be read.
pub(crate) fn readiness_body(host: &ClaimHost) -> Option<discovery::Readiness> {
    readiness_with(host, installed_count(host)?)
}

/// The readiness `POST /v1/recovery/resume` answers with. Its audit record and reconcile request are already done when
/// it is built, so an unreadable installed count never turns the resume into a refusal: the count is JSON `null`, never
/// 0 (SEAM-17 owner ruling, 13 November 2026; INV-MGT-04: never an invented number), and the same response's
/// `providers` section is `unavailable` with the reason. `None` only when the wall clock has no RFC 3339 form.
pub(crate) fn resume_readiness_body(host: &ClaimHost) -> Option<ResumeReadiness> {
    let installed = installed_count(host);
    if installed.is_none() {
        tracing::warn!(
            "recovery resume: the installed count cannot be read; readiness reports null"
        );
    }
    readiness_with(host, installed)
}

/// The readiness body with `installed` as its count, `u32` for `GET /v1/readiness` or `Option<u32>` for the resume.
fn readiness_with<C>(host: &ClaimHost, installed: C) -> Option<discovery::Readiness<C>> {
    let development = development_summary(host);
    let mut listeners = vec!["agent.mgmt".to_owned(), "agent.mgmt.local".to_owned()];
    if host.devmode.is_some() {
        listeners.push("agent.admin.local".to_owned());
    }
    if host.recovery.login.is_bound() {
        listeners.push("agent.recovery.local".to_owned());
    }
    let as_of = host.wall(host.now_ms()).ok()?;
    let mut body =
        discovery::Readiness::empty_host(host.node.to_text(), as_of, listeners, development)
            .with_count(installed);
    // R40: what the agent observes about its wall clock; advisory, `management.ready` is untouched
    body.management.clock = host.clock.as_ref().and_then(|c| c.readiness());
    // WP-D1-04 task 3 (M3): `data` is the verdict the console channel's HELLO key 20.2 carries, from the agent's one
    // data-stack sample (the role units up); not ready, or never sampled, keeps the empty host's answer
    if host.data_stack.as_ref().and_then(|d| d.last()) == Some(true) {
        body.data = discovery::DataReadiness {
            ready: true,
            state: "ready".to_owned(),
            reasons: Vec::new(),
            // WP-D3-17 L2b: the advisories below are added after this verdict
            advisories: Vec::new(),
        };
    } else if let Some(reasons) = host
        .data_stack
        .as_ref()
        .map(|d| d.reasons())
        .filter(|r| !r.is_empty())
    {
        // SEAM-19 INV-DEP-31: storage's own data readiness, folded into the sample (`pools_not_open` only): a
        // configured role whose pools are not open is `not_ready` and says why, never the empty host's `unconfigured`
        let names = reasons.iter().map(|r| r.name().to_owned()).collect();
        let state = nv_stx_config::readiness::DataReady::NotReady { reasons };
        body.data = discovery::DataReadiness {
            ready: false,
            state: state.name().to_owned(),
            reasons: names,
            advisories: Vec::new(),
        };
    }
    // S4.17, the SEAM-19 owner's rule 1: a KMS card whose relay is closed says why
    if let Some(reason) = host
        .kms_relay
        .as_ref()
        .and_then(|r| r.closed_reason(in_development(host)))
    {
        body.data.reasons.push(reason.to_owned());
    }
    // WP-D3-17 L2b (operator ruling q122): a stale revocation feed is an alert, shown here while the relay keeps relaying;
    // an advisory, never a reason (the SEAM-19 key owner's condition (a): a reason means "not ready")
    if let Some(advisory) = host.kms_relay.as_ref().and_then(|r| r.alert_advisory()) {
        body.data.advise(advisory);
    }
    // WP-D3-17 L1, the same rule: a card holding no device decision says why (attestation never stops the agent)
    if let Some(reason) = host.attester.as_ref().and_then(|a| a.closed_reason()) {
        body.data.reasons.push(reason.to_owned());
    }
    // WP-D3-17 L2a, the same rule per hosted role: a role without a current service decision, or failing to renew it
    if let Some(d) = &host.service_decisions {
        body.data
            .reasons
            .extend(d.reasons().into_iter().map(str::to_owned));
        // WP-D3-17 L2b, the SEAM-19 key owner's condition (a): the lifetime check is an advisory, never a reason
        for a in d.advisories() {
            body.data.advise(a);
        }
    }
    // S4.17, the q122 follow-up: nv-stx-lb's and nv-stx-storage's own feed advisories, read from their `STATUS=` line
    // at the data-stack sample; alerts only, never a reason, and never the `ready` verdict above
    if let Some(d) = &host.data_stack {
        for a in d.advisories() {
            body.data.advise(a);
        }
    }
    // SEAM-12 INV-NET-32: (CT-NET-37) a wall clock behind the card's own management credential is untrusted; the
    // management listeners are not ready, and the reason is `clock_untrusted` (SEAM-19 §3.11 `ReasonCode` 5), carried
    // like the reasons above (`data.ready` stays the data stack's verdict, the one HELLO key 20.2 reports)
    if host.console.as_ref().is_some_and(|c| c.clock_untrusted()) {
        body.management.ready = false;
        let reason = nv_stx_config::readiness::ReasonCode::ClockUntrusted.name();
        body.data.reasons.push(reason.to_owned());
    }
    // SEAM-17 INV-MGT-41: the agent serves one card, so it reports the single-card development profile with its
    // limitation codes, and its HA claim is the rack pool's, never HA
    body.profile = Some(discovery::ProfileSummary::single_node_development());
    body.ha = ha_word(host).map(str::to_owned);
    Some(body)
}

/// Readiness's `ha` word: this node's rack pool's HA claim (`nv_stx_topology::node_rack_pool` of node.toml's site and
/// rack tags, the pool the topology view reads; no tags without a topology source). `HaClaim::None`, the only claim
/// `node_rack_pool` builds, is `none`; any other claim is logged and `ha` is omitted rather than reported.
fn ha_word(host: &ClaimHost) -> Option<&'static str> {
    let tags = host.topology.as_ref().map(|s| &s.tags);
    let pool = nv_stx_topology::node_rack_pool(
        tags.and_then(|t| t.site.as_deref()),
        tags.and_then(|t| t.rack.as_deref()),
    );
    match pool.ha_claim {
        nv_stx_topology::HaClaim::None => Some(discovery::HA_NONE),
        // SEAM-17 INV-MGT-41: a single-card development profile never reports HA
        other => {
            tracing::error!(
                ha_claim = ?other,
                "readiness: the rack pool claims HA on a single card; ha omitted"
            );
            None
        }
    }
}

/// Whether the node is in development now (the development state machine's mode; production without one).
pub(crate) fn in_development(host: &ClaimHost) -> bool {
    host.devmode
        .as_deref()
        .is_some_and(|d| d.state().mode == nv_stx_config::devmode::NodeMode::Development)
}

/// `GET /v1/system/nodes/{node_id}` (SEAM-17 §3.12 node routes, S1.6 S6-R7): this node's view, self only.
fn node_view(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    match node_body(own, host) {
        Some(body) => json_200(&body),
        None => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// The node view of `own` (this node's ID text), the one builder `GET /v1/system/nodes/{node_id}` and the support
/// bundle's `node.json` use; `None` when the installed count cannot be read.
fn node_body(own: String, host: &ClaimHost) -> Option<node::NodeView> {
    let core = node::CoreBuild {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        source_revision: crate::build_info::SOURCE_REVISION.to_owned(),
        build_profile: crate::build_info::BUILD_PROFILE.to_owned(),
    };
    // the facts the packages store verifies against (lifecycle::facts::admit); none without a store, never invented
    let platform = host.packages.as_ref().map(|p| {
        let f = p.platform();
        let some = |s: &str| (!s.is_empty()).then(|| s.to_owned());
        node::NodePlatform {
            deployment_profile: f.deployment_profile.as_str().to_owned(),
            host_class: f.host_class.clone(),
            triple: f.triple.clone(),
            os: f.os.clone(),
            kernel: f.kernel.clone(),
            glibc: f.glibc.clone(),
            bsp: some(&f.bsp),
            card: some(&f.card),
            doca: f.doca.clone(),
        }
    });
    let installed = installed_count(host)?;
    Some(
        node::NodeView::empty_host(own, core, platform, development_summary(host))
            .with_installed_count(installed),
    )
}

/// `GET /v1/system/nodes/{node_id}/inventory` (SEAM-17 §3.12; SEAM-11 §3.5, view v1; owner rulings G2-R1..R3): the
/// node's inventory report, self only at node.admin, the guards before the source as for resource-policy. No startup
/// facts held, or a report the topology builder or its validation refuses, is 503, never a partial report (SEAM-17
/// INV-MGT-04). No entity tag.
fn node_inventory(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    // SEAM-11 INV-TOP-43: the facts were taken at startup; nothing is probed here
    match super::inventory::inventory_view(host.inventory.as_ref(), *host.node.as_bytes(), own) {
        Some(view) => json_200(&view),
        None => Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// `GET /v1/system/nodes/{node_id}/accelerators` (SEAM-17 §3.12, §3.20; S4.13 slice 1; owner rulings R32 and R32a):
/// the guards first (this node's own ID, else the concealed 404; node.admin, else 403), then one capability query to
/// storage (`super::accelerators`). Display only. No entity tag.
async fn node_accelerators(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    super::accelerators::get(host.accelerators.clone(), own).await
}

/// `GET /v1/system/nodes/{node_id}/storage-discoveries` (SEAM-17 §3.12 node routes, §3.21.1 `StorageDiscoveryReport`;
/// S1.6 task 5): the node's storage discoveries, self only at node.admin, the guards before the source as for the
/// inventory. The source is one `StorageDiscoveryQuery` to the storage role over the agent's storage SCC, off the
/// runtime and bounded as every exchange on that session is (`cluster_session::SupervisorStorageScc`). No storage
/// role, no answer in time, a failed pass or a report that breaks a field rule is 503, never an empty list (SEAM-17
/// INV-MGT-04). No entity tag.
async fn node_storage_discoveries(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    let Some(scc) = host.storage_scc.clone() else {
        return unavailable();
    };
    match tokio::task::spawn_blocking(move || scc.storage_discovery()).await {
        Ok(Ok(report)) if report.error.is_empty() => json_200(
            &nv_stx_mgmt_api::storage_discoveries::NodeStorageDiscoveriesView::from_report(
                own, &report,
            ),
        ),
        // SEAM-17 INV-MGT-04: storage's failed pass is unavailable, never an empty list
        Ok(Ok(report)) => {
            tracing::warn!(
                err.code = %report.error,
                "storage discoveries: storage's discovery pass failed; answered 503"
            );
            unavailable()
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "storage discoveries: no answer from storage over the SCC; answered 503");
            unavailable()
        }
        Err(e) => {
            tracing::error!(error = %e, "storage discoveries: the SCC task did not finish; answered 503");
            unavailable()
        }
    }
}

/// `GET /v1/system/nodes/{node_id}/platform-baseline` (SEAM-17 §3.12 node routes; SEAM-26 §3.10, §3.26 view v1; S1.6
/// task 5, the SEAM-26 owner's ruling of 16 November 2026): the admitted preset's `budget.platform_baseline`, held
/// from the agent's start and never re-read here. Self only, then the row's roles (node.admin, node.operator,
/// node.read-only), the guards before the source. No preset baseline held is 503, never an empty 200 (SEAM-17
/// INV-MGT-04). No entity tag: the preset baseline has no revision.
fn node_platform_baseline(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let Some(held) = host.platform_baseline.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    json_200(&nv_stx_mgmt_api::platform_baseline::NodePlatformBaselineView::from_preset(own, held))
}

/// `POST /v1/system/support-bundles` (SEAM-17 §3.12 Evidence row; SEAM-18 §3.21; owner rulings G2-R4, G2-R5): the
/// node-local bundle, answered synchronously. Guard order: the session (checked by the caller, 401), node.admin (403),
/// then the body (empty or exactly `{}`, else 422), then the sources. It changes no state, so it takes no
/// Idempotency-Key and writes no audit record. Every file is one of the bodies the routes themselves build: the node
/// view, the readiness, the inventory view (absent and marked unavailable when that route would answer 503) and the
/// newest log records the logs route serves. An unreadable log directory is 503, never a bundle without its log.
fn support_bundle(body: &[u8], v: &VerifiedSession, host: &ClaimHost) -> Answer {
    use nv_stx_mgmt_api::support_bundle::MAX_LOG_RECORDS;
    // SEAM-14 INV-AUZ-13: the node's evidence is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    if !(body.is_empty() || body == b"{}") {
        return Answer::Refused(Refusal::field("body"));
    }
    let internal = || Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    let own = host.node.to_text();
    let Some(dir) = host.log_dir.as_deref() else {
        return unavailable();
    };
    let files = match super::log_read::snapshot(dir) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "support bundle: the log directory cannot be read");
            return unavailable();
        }
    };
    let records = super::log_read::newest(&files, MAX_LOG_RECORDS);
    let (Some(readiness), Ok(created_at)) = (readiness_body(host), host.wall(host.now_ms())) else {
        return internal();
    };
    let inventory = super::inventory::inventory_view(
        host.inventory.as_ref(),
        *host.node.as_bytes(),
        own.clone(),
    );
    // SEAM-18 INV-TEL-09: (§3.21) only the S1 system bodies below; no audit record, configuration or namespace data
    // SEAM-18 INV-TEL-07: no S5 value: none of the four bodies carries a secret
    let Some(node) = node_body(own.clone(), host) else {
        return internal();
    };
    let (Ok(node), Ok(readiness), Ok(inventory)) = (
        serde_json::to_vec(&node),
        serde_json::to_vec(&readiness),
        inventory.as_ref().map(serde_json::to_vec).transpose(),
    ) else {
        return internal();
    };
    match super::inventory::bundle(
        &own,
        &created_at,
        &node,
        &readiness,
        inventory.as_deref(),
        &records,
    ) {
        Some(b) => Answer::Json(200, b),
        None => internal(),
    }
}

/// The node routes' gate (S6-R7, S6-R11): this node's own ID text when `params` names it and `v` is node.admin.
fn own_node(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Result<String, Answer> {
    // SEAM-17 INV-MGT-08: an ID resolves only under this node; another node's (or a malformed) ID answers exactly as
    // an unknown route does, before the permission check, so the answer says nothing about any other node
    // SEAM-20 INV-ERR-06: the concealed not_found
    let own = host.node.to_text();
    if !matches!(params, [("node_id", id)] if *id == own) {
        return Err(Answer::Refused(Refusal::problem(
            err::ERR_CONCEALED_NOT_FOUND,
        )));
    }
    // SEAM-14 INV-AUZ-13: node inventory is for the row's roles (S0.7 WP-M0-07 task 7: node.admin, node.operator and
    // node.read-only), never the claim's restricted session
    host.require_any_role(v, roles).map_err(Answer::Refused)?;
    Ok(own)
}

/// A body as `200 application/json`, or `ERR_INTERNAL` when it does not serialize.
fn json_200(body: &impl serde::Serialize) -> Answer {
    serde_json::to_vec(body).map_or_else(
        |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Json(200, b),
    )
}

/// `GET /v1/system/nodes/{node_id}/roles` (S1.6 S6-R11): the role list readiness and the node view report.
fn node_roles(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    match own_node(params, roles, v, host) {
        Ok(own) => json_200(&node::NodeRoles::empty_host(own)),
        Err(a) => a,
    }
}

/// `GET /v1/system/nodes/{node_id}/services` (S1.6 S6-R11): the agent running, the role services not installed, and
/// the CP-023 and CP-020 provider processes in the states their supervisors report (S1.18 slice 1; WP-D3-21 slice 3).
fn node_services(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    match own_node(params, roles, v, host) {
        Ok(own) => json_200(&node::NodeServices {
            node_id: own,
            services: host_services(host),
        }),
        Err(a) => a,
    }
}

/// `GET /v1/system/nodes/{node_id}/capabilities` (SEAM-17 §3.12, §3.18.3; SEAM-26 §3.26; ruling R24): the
/// development mode and epoch, the production re-entry requirements and the NVIDIA integrations, self only at the
/// row's roles. The guards run before the packages store is looked at, as for resource-policy, so a 503 never tells a
/// restricted or foreign caller whether a store is attached.
fn node_capabilities(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    // SEAM-17 INV-MGT-04: the integration list comes from the installation state the packages store holds; without
    // one it is unavailable, never an empty list
    let Some(packages) = host.packages.as_deref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // S4.28 slice 1, R2: each adapter's deciding installation record; an unreadable journal is unavailable, never `[]`
    let records = super::providers::INTEGRATION_ADAPTERS.map(|spec| {
        packages
            .deciding_installation(spec.instance)
            .map(|r| (spec, r))
    });
    let mut adapters = Vec::with_capacity(records.len());
    for r in records {
        match r {
            Ok(r) => adapters.push(r),
            Err(why) => {
                tracing::warn!(
                    reason = why,
                    "capabilities: the installation records cannot be read"
                );
                return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
            }
        }
    }
    // ruling R24 (amended): the re-entry list is the local development view's (`reentry_states`, one source), never a
    // second rule; a node with no development state machine never entered development and owes nothing
    let production_reentry = match host.devmode.as_deref().map(crate::devmode::DevMode::view) {
        None => Vec::new(),
        Some(Ok(view)) => view
            .reentry_requirements
            .iter()
            .map(|r| node::ReentryState {
                requirement: r.requirement.to_owned(),
                state: r.state.to_owned(),
            })
            .collect(),
        Some(Err(code)) => return Answer::Refused(Refusal::problem(code)),
    };
    let development = development_summary(host);
    // SEAM-26 INV-NVP-12: every facet from the agent's own state with its source and freshness; reading it never calls
    // an adapter, DTS or the BMC (§3.12)
    let development_mode =
        development.mode == nv_stx_config::devmode::NodeMode::Development.as_str();
    let (boot_now_ns, now) = (
        super::idempotency::boottime_now_ns(),
        std::time::Instant::now(),
    );
    let integrations = adapters
        .into_iter()
        .filter_map(|(spec, record)| {
            // each adapter's own supervisor state and report context; never another's
            let (state, ctx) = if *spec == super::providers::NVI11BMC {
                (host.nvi11.get(), &host.nvi11_ctx)
            } else {
                (host.nvi06.get(), &host.nvi06_ctx)
            };
            super::integrations::adapter_entry(&super::integrations::AdapterInputs {
                spec,
                node: host.node,
                record,
                state,
                ctx,
                development_mode,
                boot_now_ns,
                now,
            })
        })
        .collect();
    json_200(
        &node::NodeCapabilities::new(own, development, production_reentry)
            .with_integrations(integrations),
    )
}

/// The one services list `/services` and the health components derive from: the empty host's, with each provider
/// entry's state taken from its own supervisor (CP-023's and CP-006's sessions, CP-020's management session;
/// `not_installed` when node.toml does not host it).
pub(crate) fn host_services(host: &ClaimHost) -> Vec<node::NodeService> {
    let mut services = node::empty_host_services();
    // SEAM-17 INV-MGT-06: one provider down fails only its entry; each entry reads only its own supervisor
    for (service, status) in [
        (node::CP023_PROVIDER_SERVICE, &host.provider),
        (node::CP020_PROVIDER_SERVICE, &host.cp020),
        (node::CP006_PROVIDER_SERVICE, &host.cp006),
    ] {
        let state = status.get().as_str();
        for s in services.iter_mut().filter(|s| s.service == service) {
            state.clone_into(&mut s.state);
        }
    }
    services
}

/// `GET /v1/system/nodes/{node_id}/resource-policy` (SEAM-17 §3.12; SEAM-19 §3.10 `[resources]`, view v1): the preset
/// and budgets this agent applies, self only at node.admin. The self-only check and node.admin run before the source is
/// looked at, so a 503 never tells a restricted or foreign caller whether configuration is attached. No configuration
/// attached is 503, never invented values (SEAM-17 INV-MGT-34); `policy_revision` is null, so there is no entity tag.
fn node_resource_policy(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let Some(resources) = host.resource_policy.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    json_200(&resource_policy_view(own, resources))
}

/// `GET /v1/system/nodes/{node_id}/reservations` (SEAM-17 §3.12; owner rulings G1-R1, G1-R2; view v1): the staging
/// budget the packages store enforces and what the open upload sessions reserve against it, self only at node.admin,
/// the guards before the source as for resource-policy. No packages store is 503, never zeros (SEAM-17 INV-MGT-04).
fn node_reservations(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let Some(packages) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // G1-R2: the one sum the reserve check enforces, never a second computation
    let (budget, reserved, sessions) = packages.reservations();
    json_200(&nv_stx_mgmt_api::reservations::NodeReservationsView::new(
        own,
        budget.get(),
        reserved,
        u32::try_from(sessions).unwrap_or(u32::MAX),
    ))
}

/// `GET /v1/system/logs` (SEAM-17 §3.12 Evidence row; owner rulings G1-R3..R5): one page of the agent's own
/// `nvstx.log.v1` records, oldest first, each served as stored. Guard order as the audit list's: the session (401),
/// node.admin (403), the query (422, then 400 for a cursor), then the log directory; an unreadable directory is 503,
/// never an empty list (SEAM-17 INV-MGT-04).
fn system_logs(query: Option<&str>, v: &VerifiedSession, host: &ClaimHost) -> Answer {
    use super::log_read::{QueryError, page, parse_query, snapshot};
    // SEAM-14 INV-AUZ-13: the node's log is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-09: every bad cursor is the one refusal
    let cursor_refused =
        || Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_INVALID_CURSOR));
    let q = match parse_query(query) {
        Ok(q) => q,
        Err(QueryError::Field(f)) => return Answer::Refused(Refusal::field(f)),
        Err(QueryError::Cursor) => return cursor_refused(),
    };
    let unavailable = || Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    let Some(dir) = host.log_dir.as_deref() else {
        return unavailable();
    };
    let files = match snapshot(dir) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(error = %e, "system logs: the log directory cannot be read");
            return unavailable();
        }
    };
    let principal = *v.principal_id.as_bytes();
    let (items, next, skipped) = match page(&files, q, &principal, host.node.as_bytes()) {
        Ok(p) => p,
        Err(_) => return cursor_refused(),
    };
    nv_stx_mgmt_api::logs::write_list(&host.node.to_text(), &items, next.as_deref(), skipped)
        .map_or_else(
            |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |b| Answer::Json(200, b),
        )
}

/// `GET /v1/system/audit` (S6m; SEAM-17 §3.12 Evidence row, SEAM-18 §3.10): one page of this node's audit events,
/// oldest first. Guard order: the session (checked by the caller, 401), then node.admin (the restricted claim session
/// 403), then the query, then the journal; an unreadable journal is 503, never an empty list (SEAM-17 INV-MGT-04).
fn system_audit(query: Option<&str>, v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's audit is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    let principal = *v.principal_id.as_bytes();
    let q = match super::audit_read::parse_query(query, &principal, host.node.as_bytes()) {
        Ok(q) => q,
        Err(super::audit_read::QueryError::Field(f)) => {
            return Answer::Refused(Refusal::field(f));
        }
        // SEAM-17 INV-MGT-09: every bad cursor is the one refusal
        Err(super::audit_read::QueryError::Cursor) => {
            return Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_INVALID_CURSOR));
        }
    };
    // the page and one more, to know whether a next cursor is due (never the whole history)
    let Ok(read) = host
        .store
        .audit_records(q.after, q.page_size.saturating_add(1))
    else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    json_200(&super::audit_read::list_view(
        &read.records,
        q,
        &principal,
        &host.node,
    ))
}

/// `GET /v1/system/metrics` (S4.22 step 2; SEAM-17 §3.12 M1 row; SEAM-18 §3.11, §3.29): this node's system-scope
/// series as the Prometheus text exposition 0.0.4 ([`super::metrics_read`]). Guard order, as the audit route's: the
/// session (checked by the caller, 401), then node.admin (403; a store that cannot say is 503), then the query (v1
/// takes none: 422), then the source (none wired is 503, never an empty exposition, SEAM-17 INV-MGT-34). A render the
/// renderer refuses is 500, never a partial body.
fn system_metrics(query: Option<&str>, v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's metrics are node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    // v1 takes no query parameter: any query is refused, never ignored
    if query.is_some() {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    let Some(source) = host.metrics.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let mut families = source.families();
    // S4.22 S3: CP-006's export self-metrics, from the report its supervisor left (SEAM-18 ruling Q2)
    families.extend(super::metrics_read::export_families(
        host.cp006_export.get().as_ref(),
    ));
    match super::metrics_read::system_exposition(&families) {
        Ok((text, dropped)) => {
            if dropped > 0 {
                tracing::warn!(
                    dropped,
                    "system metrics: samples outside the system scope were left out"
                );
            }
            Answer::Text(
                200,
                nv_stx_mgmt_api::metrics::CONTENT_TYPE,
                text.into_bytes(),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, "system metrics: the exposition was refused; nothing is served");
            Answer::Refused(Refusal::problem(err::ERR_INTERNAL))
        }
    }
}

/// The view v1 of node.toml's effective `[resources]`: the preset in its `<name>@<revision>` Display form and the
/// budgets declared at top level as the parser left them (non-zero, defaults applied); `enforced` holds what the agent
/// applies: the staging budget is [`super::package::effective_staging_budget`], the same function upload create, the
/// reservation sum and `DirSink` use; the state budget is null = not enforced (state accounting fills
/// `enforced.state_budget_bytes` in the same change). The source and member words are the mgmt-api's
/// (`nv_stx_mgmt_api::resource_policy`).
fn resource_policy_view(
    node_id: String,
    r: &nv_stx_config::bootstrap::Resources,
) -> nv_stx_mgmt_api::resource_policy::NodeResourcePolicyView {
    nv_stx_mgmt_api::resource_policy::NodeResourcePolicyView::from_node_config(
        node_id,
        r.preset.to_string(),
        r.state_budget_bytes,
        r.staging_budget_bytes,
        super::package::effective_staging_budget(r.staging_budget_bytes),
    )
}

/// `GET /v1/system/nodes/{node_id}/topology` (SEAM-17 §3.12; SEAM-11 §3.6 view v1): node.toml's label and placement
/// tags as declared, self only at node.admin, with no entity tag. No node configuration attached is 503, never
/// invented tags (SEAM-17 INV-MGT-34).
fn node_topology(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let Some(source) = host.topology.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    json_200(&topology_view(own, source))
}

/// The view v1 of node.toml's label and tags: the tag status and source are the mgmt-api's
/// (`nv_stx_mgmt_api::topology`), so every wire word lives there; the rack pool is
/// `nv_stx_topology::node_rack_pool` of the same site and rack tags.
fn topology_view(
    node_id: String,
    source: &super::local::NodeTopologySource,
) -> nv_stx_mgmt_api::topology::NodeTopologyView {
    use nv_stx_mgmt_api::topology::{NodeTopologyView, TopologyTagsView};
    let t = &source.tags;
    NodeTopologyView::from_node_config(
        node_id,
        source.instance_label.clone(),
        source.deployment_profile.as_str().to_owned(),
        TopologyTagsView {
            site: t.site.clone(),
            rack: t.rack.clone(),
            server: t.server.clone(),
            power_domain: t.power_domain.clone(),
        },
        rack_pool_view(&nv_stx_topology::node_rack_pool(
            t.site.as_deref(),
            t.rack.as_deref(),
        )),
    )
}

/// The `rack_pool` member of the topology view: a development-only pool with its key, else excluded. `ha_claim` is
/// null, which is `HaClaim::None`, the only claim `node_rack_pool` builds.
fn rack_pool_view(pool: &nv_stx_topology::NodeRackPool) -> nv_stx_mgmt_api::topology::RackPoolView {
    use nv_stx_mgmt_api::topology::RackPoolView;
    use nv_stx_topology::RackPoolState;
    match (pool.state, &pool.key) {
        (RackPoolState::DevelopmentOnly, Some(k)) => {
            RackPoolView::development_only(k.site.clone(), k.rack.clone())
        }
        // SEAM-11 INV-TOP-04: anything else, including a state this build does not know, is shown as excluded
        _ => RackPoolView::excluded(),
    }
}

/// `GET /v1/system/nodes/{node_id}/resource-ownership` (SEAM-17 §3.12, §3.20; SEAM-26 §3.26 view v1): the node's
/// platform resource-ownership registry, self only at node.admin, with `ETag: "<registry_generation>"`. No registry
/// attached is 503, never an empty list (SEAM-17 INV-MGT-34).
fn node_resource_ownership(
    params: &[(&str, &str)],
    roles: &[&str],
    v: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    let own = match own_node(params, roles, v, host) {
        Ok(own) => own,
        Err(a) => return a,
    };
    let Some(registry) = host.ownership.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // one read lock: the records and the generation (the entity tag) agree
    let body = ownership_view(own, &registry.snapshot());
    let tag = format!("\"{}\"", body.registry_generation);
    serde_json::to_vec(&body).map_or_else(
        |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Tagged(200, b, tag),
    )
}

/// The record state's wire word (SEAM-26 §3.5; `nv_stx_mgmt_api::ownership::STATE_WORDS`).
const fn ownership_state_word(s: nv_stx_platform::ownership::OwnershipState) -> &'static str {
    use nv_stx_platform::ownership::OwnershipState as S;
    match s {
        S::Unassigned => "unassigned",
        S::Assigned => "assigned",
        S::Disputed => "disputed",
        S::OwnerUnavailable => "owner_unavailable",
        S::Releasing => "releasing",
        S::Retired => "retired",
    }
}

/// The delegated rights' wire word: one closed word (`nv_stx_mgmt_api::ownership::RIGHTS_WORDS`).
const fn delegated_rights_word(r: nv_stx_platform::ownership::DelegatedRights) -> &'static str {
    use nv_stx_platform::ownership::DelegatedRights as R;
    match r {
        R::Observe => "observe",
        R::Use => "use",
        // the quota is not in view v1: one closed word, never parameterised
        R::Allocate { .. } => "allocate",
        R::Own => "own",
    }
}

/// The view v1 of a registry snapshot: u64s as decimal strings, the records in the snapshot's (kind name, resource)
/// byte order, and every owner a record's owner or a delegation's delegate names, ascending by number, without 0.
fn ownership_view(
    node_id: String,
    snap: &nv_stx_platform::ownership::RegistrySnapshot,
) -> nv_stx_mgmt_api::ownership::NodeOwnershipView {
    use nv_stx_mgmt_api::ownership::{
        DelegationView, NodeOwnershipView, OwnerView, OwnershipRecordView, owner_name,
    };
    use nv_stx_platform::ownership::OwnerId;
    let mut owners = std::collections::BTreeSet::new();
    let mut records: Vec<OwnershipRecordView> = snap
        .records
        .iter()
        .map(|r| {
            owners.insert(r.owner.0);
            OwnershipRecordView {
                kind: r.kind.name().to_owned(),
                resource: r.resource.as_str().to_owned(),
                generation: r.generation.to_string(),
                state: ownership_state_word(r.state).to_owned(),
                owner_id: r.owner.0.to_string(),
                delegations: r
                    .delegations
                    .iter()
                    .map(|d| {
                        owners.insert(d.delegate.0);
                        DelegationView {
                            delegate_id: d.delegate.0.to_string(),
                            rights: delegated_rights_word(d.rights).to_owned(),
                            active: d.active,
                        }
                    })
                    .collect(),
            }
        })
        .collect();
    // the order is the wire text's, whatever order the snapshot came in
    records.sort_by(|a, b| {
        (a.kind.as_bytes(), a.resource.as_bytes()).cmp(&(b.kind.as_bytes(), b.resource.as_bytes()))
    });
    owners.remove(&OwnerId::NONE.0);
    NodeOwnershipView {
        node_id,
        registry_generation: snap.registry_generation.to_string(),
        owners: owners
            .into_iter()
            .map(|id| OwnerView {
                owner_id: id.to_string(),
                name: owner_name(id).map(str::to_owned),
            })
            .collect(),
        records,
    }
}

/// Whether `v` is node.admin (S6-R15): `Ok(false)` for any other session, the refusal when the store cannot say.
fn is_node_admin(v: &VerifiedSession, host: &ClaimHost) -> Result<bool, Answer> {
    match host.require_node_admin(v) {
        Ok(()) => Ok(true),
        Err(Refusal::Problem { code, .. }) if code == auz::AUZ_DENIED => Ok(false),
        Err(r) => Err(Answer::Refused(r)),
    }
}

/// The wire view of `rec` for a caller who may see it: `initiated_by` is shown to node.admin or the initiator, which
/// every caller who may see it is (S6-R14).
fn operation_view(rec: &OperationRecord) -> Option<Operation> {
    Operation::from_record(rec, true).ok()
}

/// `GET /v1/operations` (S1.6 S6-R15): newest first, at most 100, no cursor in v1.
fn operations_list(v: &VerifiedSession, host: &ClaimHost) -> Answer {
    let admin = match is_node_admin(v, host) {
        Ok(a) => a,
        Err(a) => return a,
    };
    // S6-R18b: an unreadable operations store is a 500 to any session
    let Ok(recs) = host
        .packages
        .as_ref()
        .map_or(Ok(Vec::new()), |p| p.operations(v.principal_id, admin))
    else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    let Some(operations) = recs.iter().map(operation_view).collect::<Option<Vec<_>>>() else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    json_200(&OperationList { operations })
}

/// `GET /v1/operations/{operation_id}` (S1.6 S6-R15): another principal's, an unknown or a malformed ID is the
/// concealed 404 (SEAM-17 INV-MGT-09; SEAM-20 INV-ERR-06).
fn operations_get(params: &[(&str, &str)], v: &VerifiedSession, host: &ClaimHost) -> Answer {
    let id = match params {
        [("operation_id", t)] => Some(*t),
        _ => None,
    };
    // S6-R18b: an unreadable store is a 500 before the caller is classified, as before this split
    if host
        .packages
        .as_ref()
        .is_some_and(|p| p.operations_unreadable())
    {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    }
    if id.and_then(|t| OperationId::parse_text(t).ok()).is_none() {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    let admin = match is_node_admin(v, host) {
        Ok(a) => a,
        Err(a) => return a,
    };
    operation_answer(host.packages.as_deref(), v.principal_id, admin, id)
}

/// The answer of `GET /v1/operations/{id}` for `principal` (`admin`: node.admin sees every operation), the one body
/// of the local route and of the console channel's (S2.2 task 5b: a binding's console delegate, never `admin`, sees
/// only the operations it initiated). An unreadable store is a 500 for every ID; another principal's, an unknown or a
/// malformed ID is the concealed 404 (SEAM-17 INV-MGT-09; SEAM-20 INV-ERR-06).
pub(crate) fn operation_answer(
    packages: Option<&super::package::PackageHost>,
    principal: nv_stx_types::id::PrincipalId,
    admin: bool,
    id: Option<&str>,
) -> Answer {
    let concealed = || Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    // S6-R18b: an unreadable operations store is a 500 for every ID, to any session (it reveals no ID)
    if packages.is_some_and(super::package::PackageHost::operations_unreadable) {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    }
    let Some(id) = id.and_then(|t| OperationId::parse_text(t).ok()) else {
        return concealed();
    };
    match packages.and_then(|p| p.operation(principal, admin, &id)) {
        // S6-R18 (amended): a corrupt operation the caller may see is a 500, never an older rev
        Some(Err(())) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        Some(Ok(rec)) => operation_view(&rec).map_or_else(
            || Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
            |o| json_200(&o),
        ),
        None => concealed(),
    }
}

/// `GET /v1/system/health` (SEAM-17 §3.11 at node authority, S1.6 S6-R10): any session; the health inventory built
/// from the same role and service lists the node routes report.
fn system_health(host: &ClaimHost) -> Answer {
    let Ok(as_of) = host.wall(host.now_ms()) else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    json_200(&discovery::SystemHealth::of(
        host.node.to_text(),
        as_of,
        &host_services(host),
        &node::empty_host_roles(),
    ))
}

/// `GET /v1/system/diagnostics` (SEAM-17 §3.12, node-scoped and bounded; S1.6 task 5, the SEAM-17 owner's ruling of 16
/// November 2026, view v1): the row's roles (node.admin, node.operator) first, then one list built from the very
/// values the other routes serve: [`host_services`] (as `/services`), `node::empty_host_roles` (as `/roles`), the
/// [`system_health`] inventory over those two, the three provider supervisors' states and whether a storage SCC handle
/// is held. No SCC message is sent and nothing is read from disk. The health source is unavailable when the display
/// clock has no RFC 3339 form (its one fallible input); with no source at all the answer is 503, never an empty 200
/// (SEAM-17 INV-MGT-04). No entity tag.
fn system_diagnostics(roles: &[&str], v: &VerifiedSession, host: &ClaimHost) -> Answer {
    use nv_stx_mgmt_api::diagnostics::{DiagnosticsSources, NodeDiagnosticsView};
    if let Err(r) = host.require_any_role(v, roles) {
        return Answer::Refused(r);
    }
    let now = host.now_ms();
    let services = host_services(host);
    let node_roles = node::empty_host_roles();
    let health = host.wall(now).ok().map(|as_of| {
        discovery::SystemHealth::of(host.node.to_text(), as_of, &services, &node_roles)
    });
    let providers = [
        (node::CP023_PROVIDER_SERVICE, host.provider.get().as_str()),
        (node::CP020_PROVIDER_SERVICE, host.cp020.get().as_str()),
        (node::CP006_PROVIDER_SERVICE, host.cp006.get().as_str()),
    ];
    // SEAM-17 INV-MGT-04: presence only; the storage role is never queried here
    let sources = DiagnosticsSources {
        services: Some(services.as_slice()),
        roles: Some(node_roles.as_slice()),
        health: health.as_ref(),
        providers: Some(providers.as_slice()),
        storage_scc: Some(host.storage_scc.is_some()),
    };
    match NodeDiagnosticsView::build(host.node.to_text(), host.wall_unix_ms(now), &sources) {
        Ok(view) => json_200(&view),
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// The read-only development-mode projection (§3.18.3): the state machine's mode and epoch, `production`/`1`
/// without one.
fn development_summary(host: &ClaimHost) -> discovery::DevelopmentSummary {
    development_of(host.devmode.as_deref())
}

/// [`development_summary`] of a development-mode state machine.
fn development_of(devmode: Option<&crate::devmode::DevMode>) -> discovery::DevelopmentSummary {
    devmode.map_or_else(
        || discovery::DevelopmentSummary {
            mode: "production".to_owned(),
            development_epoch: "1".to_owned(),
        },
        |d| {
            let s = d.state();
            discovery::DevelopmentSummary {
                mode: s.mode.as_str().to_owned(),
                development_epoch: s.epoch.get().to_string(),
            }
        },
    )
}

/// `GET /v1/openapi.json` (SEAM-17 §3.25): the committed document without the planned operations.
fn openapi() -> Answer {
    OPENAPI.as_ref().map_or_else(
        || Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Json(200, b.clone()),
    )
}

/// The code a session refusal renders: a dependency failure is 503, everything else the 401 of its own code.
fn session_refusal(e: AuthError) -> ErrorCode {
    match e {
        AuthError::TokenExpired => auz::AUZ_TOKEN_EXPIRED,
        AuthError::SessionRevoked => auz::AUZ_SESSION_REVOKED,
        AuthError::PrincipalInactive => auz::AUZ_PRINCIPAL_INACTIVE,
        AuthError::DependencyUnavailable => auz::AUZ_DEPENDENCY_UNAVAILABLE,
        _ => auz::AUZ_TOKEN_INVALID,
    }
}

/// The token of the request's one `Authorization: Bearer` header; `None` for no header, several, or another scheme.
fn bearer_text(headers: &Headers) -> Option<&str> {
    // SEAM-14 INV-AUZ-14: only a management bearer token is a management credential; a SigV4 or any other scheme is
    // refused like a missing one (CT-AUZ-12)
    match headers.all("authorization").as_slice() {
        [one] => match one.split_once(' ') {
            Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") && !t.is_empty() => Some(t),
            _ => None,
        },
        _ => None,
    }
}

/// One request on `agent.mgmt.cluster` after its login route (S1.18; [`super::cluster_session`]): the cluster session
/// check, then the route. A host without a verifier refuses everything 503 `AUZ_DEPENDENCY_UNAVAILABLE`, before
/// anything is read.
async fn cluster<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    host: &Arc<ClaimHost>,
    request: &nv_stx_types::id::RequestId,
) -> Answer {
    let Some(verifier) = host.cluster_verifier.clone() else {
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let presented = bearer_text(&head.headers).map(str::to_owned);
    let rid = *request;
    // the blocking pool logs to this request's subscriber, not only the global one
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let (v2, p2) = (Arc::clone(&verifier), presented.clone());
    let verified = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || v2.verify(p2.as_deref(), &rid))
    })
    .await
    .unwrap_or(Err(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    let session = match verified {
        Ok(v) => v,
        // SEAM-14 OD-AUZ-05: an untrusted clock and an unreadable store are 503s, never a 401 that sends the client to
        // log in again
        Err(code) if super::cluster_session::is_unavailable(code) => {
            return Answer::Refused(Refusal::problem(code));
        }
        Err(code) => return Answer::Unauthenticated(code),
    };
    cluster_route(s, head, host, &session, request, (verifier, presented)).await
}

/// The one value of header `name`: `Ok(None)` when absent, `Err` when sent more than once.
fn one_header(headers: &Headers, name: &str) -> Result<Option<String>, ()> {
    match headers.all(name).as_slice() {
        [] => Ok(None),
        [one] => Ok(Some((*one).to_owned())),
        _ => Err(()),
    }
}

/// The route of a verified cluster session: a compiled registry row served at cluster authority only (SEAM-17
/// INV-MGT-03, -05). A ProductDispatch row goes to its product handler with the session's caller
/// ([`super::cluster_dispatch`], KMS 2e (ii-a2) pieces 4 and 5); any other row has no cluster handler on this host
/// and answers planned (501).
async fn cluster_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    host: &Arc<ClaimHost>,
    session: &nv_stx_auth::cluster_session::VerifiedClusterSession,
    request: &nv_stx_types::id::RequestId,
    // the verifier and the bearer presented, for the racks route's (S4.21) and a System row's (S5.8 part H) one
    // re-resolve after a STALE evaluate
    reverify: (Arc<super::cluster_session::ClusterVerifier>, Option<String>),
) -> Answer {
    let (if_match, idempotency_key) = (
        one_header(&head.headers, "if-match"),
        one_header(&head.headers, "idempotency-key"),
    );
    // S4.21: the racks stream's start; two headers are sent as the empty cursor, which CP-020 resets
    let last_event_id = match head
        .headers
        .all(nv_stx_mgmt_api::events::LAST_EVENT_ID)
        .as_slice()
    {
        [] => None,
        [one] => Some((*one).to_owned()),
        _ => Some(String::new()),
    };
    let rq = match small(s, head).await {
        Ok(rq) => rq,
        Err(r) => return Answer::Refused(r),
    };
    let path = rq
        .target
        .split_once('?')
        .map_or(rq.target.as_str(), |(p, _)| p);
    // SEAM-17 INV-MGT-05: only a compiled registry row is served; SEAM-20 INV-ERR-06: none is the concealed not_found,
    // for a verified caller only
    let Some((row, params)) = route::resolve(&rq.method, path) else {
        // S1.18 rerun 7 triage: a verified caller's request that matched no compiled row (the path itself is never
        // logged: it is the caller's text; only its method and length)
        tracing::warn!(
            f.listener = "agent.mgmt.cluster",
            f.route = "unmatched",
            f.method = rq.method.as_str(),
            f.path_len = path.len(),
            f.status = 404,
            "cluster route: no registry row matched; concealed 404 (a true unknown route, no evaluate asked)"
        );
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let racks = matches!(
        row.class,
        route::RouteClass::ProductDispatch {
            role: nv_stx_mgmt_api::discovery::ProviderRole::RackTelemetry
        }
    );
    // S1.18 rerun 7 triage: the racks rows' resolution (the route template, never the path), gated to them only; info,
    // as it is written on every served snapshot (the 404 is triaged: rerun 10 passed); every refusal below stays warn
    if racks {
        tracing::info!(
            f.listener = "agent.mgmt.cluster",
            f.route = row.path_template,
            f.operation = row.operation.0,
            f.authority_cluster = row.authorities.cluster,
            f.roles = row.roles.len(),
            "cluster route: racks row matched"
        );
    }
    // SEAM-17 INV-MGT-03: a row not served at cluster authority is misdirected, before any handler
    if !row.authorities.cluster {
        if racks {
            tracing::warn!(
                f.route = row.path_template,
                f.status = 421,
                "cluster route: racks row misdirected"
            );
        }
        return Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_AUTHORITY_MISMATCH));
    }
    // the roles column names node roles only, which never bind a cluster session. Both refuse it (SEAM-17 rulings,
    // nv-stx, 13 and 14 November 2026): the route-registry generator rejects any row with cluster authority and roles,
    // and this AUZ_DENIED stays as defence in depth
    if !row.roles.is_empty() {
        if racks {
            tracing::warn!(
                f.route = row.path_template,
                f.status = 403,
                "cluster route: racks row names node roles; AUZ_DENIED"
            );
        }
        return Answer::Refused(Refusal::problem(auz::AUZ_DENIED));
    }
    // S4.21: the cluster logout (SEAM-17 L1113: `DELETE /v1/auth/sessions/current` at node and cluster authority)
    if row.operation.0 == "auth.sessions.delete_current" {
        return cluster_logout(host, session, reverify).await;
    }
    // S4.21: the racks routes: storage's internal.auz.evaluate first, CP-020 only on its explicit ALLOW
    if racks {
        // S4.21 tasks 3-4: the sessions row reads its bounded body after the ALLOW; the snapshot and the stream read
        // none
        let body = rq.body.clone();
        return racks_route(
            host,
            row,
            params,
            path,
            session,
            request,
            reverify,
            body,
            last_event_id,
            Ok(None),
        )
        .await;
    }
    // S4.14: the key routes: storage's internal.auz.evaluate with kms_op first, CP-023 with the KMS hop only on its
    // ALLOW (never the generic cluster dispatch, which carries no hop)
    if super::keys_dispatch::is_key_operation(row.operation.0) {
        // the key rows are never a stream (no Last-Event-ID); only the revoke row reads its bounded body, and the rotate
        // and revoke rows their Idempotency-Key (keys_dispatch judges both before anything is asked)
        return racks_route(
            host,
            row,
            params,
            path,
            session,
            request,
            reverify,
            rq.body.clone(),
            None,
            idempotency_key,
        )
        .await;
    }
    // S4.22 task 2 slices 2-3: the namespace metrics row (builtin, cluster only): the racks rows' membership check
    // first, then the agent's own namespace metric store, only on storage's explicit ALLOW
    if row.operation.0 == super::ns_metrics_route::OPERATION {
        let query = rq.target.split_once('?').map(|(_, q)| q.to_owned());
        return ns_metrics_route(host, row, params, path, query, session, request, reverify).await;
    }
    // S4.2 (XO ruling A, 17 November 2026): the CP-019 broker rows, ProductDispatch(Metadata), are the agent's own:
    // the verified cluster session's principal goes to storage's broker, whose membership check is the tenancy check
    if super::broker_dispatch::is_broker_row(row) {
        let query = rq.target.split_once('?').map(|(_, q)| q);
        return super::broker_dispatch::broker_route(host, row, &params, query, &rq.body, session)
            .await;
    }
    // SEAM-17 INV-MGT-34: a row with no cluster handler on this host is planned (501), never a silent no-op
    // (S4.18 B4) a row is served when a hosted provider serves its role: CP-023 `product_admin`, CP-005 `backup`
    if !matches!(
        row.class,
        route::RouteClass::ProductDispatch { role }
            if super::cluster_dispatch::instance_of(role).is_some()
    ) {
        return Answer::Refused(Refusal::problem(err::ERR_FEATURE_PLANNED));
    }
    let Some(dispatcher) = host.cluster_dispatch.clone() else {
        return Answer::Refused(Refusal::problem(
            nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
        ));
    };
    // S5.8 slice 1 part H: the query string, read only by a System row against its query schema
    let query = rq.target.split_once('?').map(|(_, q)| q.to_owned());
    let (session, request, path) = (*session, *request, path.to_owned());
    let params: Vec<(&'static str, String)> =
        params.into_iter().map(|(k, v)| (k, v.to_owned())).collect();
    // the handler's session and storage's SCC are blocking; the pool logs to this request's subscriber
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let routed = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&subscriber, || {
            let params: Vec<(&'static str, &str)> =
                params.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let input = super::cluster_dispatch::RouteInput {
                row,
                path: &path,
                params: &params,
                if_match: if_match.as_ref().map(Option::as_deref).map_err(|_| ()),
                idempotency_key: idempotency_key
                    .as_ref()
                    .map(Option::as_deref)
                    .map_err(|_| ()),
                body: &rq.body,
                query: query.as_deref(),
            };
            // a System row's one re-resolve after a STALE evaluate (as the racks route's)
            let (verifier, presented) = reverify;
            dispatcher.run(
                &session,
                || verifier.reverify(presented.as_deref(), &request),
                &input,
                &request,
            )
        })
    })
    .await;
    use super::cluster_dispatch::{Refused, Routed};
    match routed {
        Ok(Ok(Routed::Ok(status, body, Some(revision)))) => {
            match std::num::NonZeroU64::new(revision) {
                Some(r) => {
                    Answer::Tagged(status, body, nv_stx_mgmt_api::meta::Revision::new(r).etag())
                }
                None => Answer::Json(status, body),
            }
        }
        Ok(Ok(Routed::Ok(status, body, None))) => Answer::Json(status, body),
        // S4.18 T2-1d-3b: the backup 202 names the opened checkpoint's URL
        Ok(Ok(Routed::Located(status, body, location))) => Answer::Located(status, body, location),
        Ok(Ok(Routed::Problem(status, body))) => {
            Answer::Text(status, "application/problem+json", body)
        }
        Ok(Err(Refused::Code(code))) => Answer::Refused(Refusal::problem(code)),
        Ok(Err(Refused::Status(code, status))) => Answer::Refused(Refusal::status(code, status)),
        Ok(Err(Refused::Field(name))) => Answer::Refused(Refusal::field(name)),
        Ok(Err(Refused::Unauthenticated(code))) => Answer::Unauthenticated(code),
        Ok(Err(Refused::Unknown(fingerprint))) => Answer::Refused(Refusal::Problem {
            code: err::ERR_OUTCOME_UNKNOWN,
            status: None,
            field: None,
            reconcile: Some(Refused::reconcile(&fingerprint)),
        }),
        // the blocking task panicked: the dispatch may have left, so its effect is unknown
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_OUTCOME_UNKNOWN)),
    }
}

/// S4.21: `DELETE /v1/auth/sessions/current` of a verified cluster session: storage revokes exactly the presented
/// session (the hash of the bearer text the verify accepted and the verify's session ID, nv-stx7's condition 1; no
/// request field names a session), Active to Revoked (Logout) in one CP-019 transaction; then its J1
/// `mgt.session.revoked` record (`action` 9) is durable before the 204 (SEAM-18 owner ruling R36). Only that outcome
/// is audited. A record that is not written answers 503 with the session still revoked, so a retried logout gets
/// `AUZ_SESSION_REVOKED` (SEAM-14 §3.21: "a logout whose record fails stays revoked and answers 503").
async fn cluster_logout(
    host: &Arc<ClaimHost>,
    session: &nv_stx_auth::cluster_session::VerifiedClusterSession,
    reverify: (Arc<super::cluster_session::ClusterVerifier>, Option<String>),
) -> Answer {
    use nv_stx_auth::cluster_session::issue_wire::Revoked;
    let (verifier, presented) = reverify;
    let s = *session;
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let revoked = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&subscriber, || verifier.revoke(presented.as_deref(), &s))
    })
    .await
    .unwrap_or(Err(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    match revoked {
        Ok(Revoked::Revoked) => {
            let (h, principal, sid) = (Arc::clone(host), s.principal_id, s.session_id);
            let subscriber = tracing::dispatcher::get_default(Clone::clone);
            let audited = tokio::task::spawn_blocking(move || {
                tracing::dispatcher::with_default(&subscriber, || {
                    h.audit_session(&principal, &sid, SessionEvent::ClusterRevoked)
                })
            })
            .await;
            if !matches!(audited, Ok(Ok(()))) {
                tracing::warn!(
                    f.session_id = %s.session_id.to_text(),
                    "cluster logout: the session is revoked, but its audit record was not written"
                );
                return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
            }
            tracing::info!(
                f.session_id = %s.session_id.to_text(),
                "cluster logout on agent.mgmt.cluster"
            );
            Answer::NoContent
        }
        // §6 (SEAM-14; the AUZ_TOKEN_INVALID / AUZ_TOKEN_EXPIRED / AUZ_SESSION_REVOKED row, 401): a session revoked since
        // the verify (a concurrent logout won the compare-and-set, or an ambiguous commit storage settled as revoked)
        // answers what the verify gives a revoked token, with no write and no audit (nv-stx7's condition 2)
        Ok(Revoked::AlreadyRevoked) => Answer::Unauthenticated(auz::AUZ_SESSION_REVOKED),
        // the same row: any other refusal since the verify (storage's one answer for a session no longer Active and
        // within its bounds, nv-stx5's condition 4) is the unknown token's, with no write and no audit
        Ok(Revoked::Refused) => Answer::Unauthenticated(auz::AUZ_TOKEN_INVALID),
        Err(code) if super::cluster_session::is_unavailable(code) => {
            Answer::Refused(Refusal::problem(code))
        }
        Err(code) => Answer::Unauthenticated(code),
    }
}

/// The dispatcher of one namespace route served on its own path (S4.21 racks, S4.14 keys).
enum NamespaceDispatch {
    Racks(Arc<super::racks_dispatch::RacksDispatch>),
    Keys(Arc<super::keys_dispatch::KeysDispatch>),
}

/// S4.21: one racks route of a verified cluster session ([`super::racks_dispatch`]): the path's namespace and the
/// session only (the query is never read; the body only by the sessions row, after the ALLOW), storage's evaluate
/// first, CP-020 on its ALLOW. The stream row is authorized the same way and answered as a stream
/// ([`super::racks_stream`]).
#[allow(clippy::too_many_arguments)] // the snapshot's inputs plus the sessions row's body and the stream's Last-Event-ID
async fn racks_route(
    host: &Arc<ClaimHost>,
    row: &'static nv_stx_mgmt_api::route::RouteSpec,
    params: Vec<(&'static str, &str)>,
    path: &str,
    session: &nv_stx_auth::cluster_session::VerifiedClusterSession,
    request: &nv_stx_types::id::RequestId,
    reverify: (Arc<super::cluster_session::ClusterVerifier>, Option<String>),
    // the request body (the sessions row only)
    body: Vec<u8>,
    // the request's `Last-Event-ID` (the stream row only)
    last_event_id: Option<String>,
    // (S4.14) the one `Idempotency-Key` (`Err` for several); read by the key rotate and revoke rows only
    idempotency_key: Result<Option<String>, ()>,
) -> Answer {
    use super::cluster_dispatch::{Refused, Routed};
    /// What a racks row answered: a one-shot read, or an opened stream.
    enum Racks {
        Routed(Routed),
        Stream(Box<super::racks_stream::RacksStream>),
    }
    // S4.14: the key routes share this path, with their own dispatcher
    let keys = super::keys_dispatch::is_key_operation(row.operation.0);
    let dispatcher = if keys {
        host.keys_dispatch.clone().map(NamespaceDispatch::Keys)
    } else {
        host.racks_dispatch.clone().map(NamespaceDispatch::Racks)
    };
    let Some(dispatcher) = dispatcher else {
        tracing::warn!(
            f.route = row.path_template,
            f.status = 503,
            "racks route: no racks dispatcher on this host (CP-020 or storage's SCC not wired); 503 EXT_PROVIDER_UNAVAILABLE"
        );
        return Answer::Refused(Refusal::problem(
            nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
        ));
    };
    let (session, request, path) = (*session, *request, path.to_owned());
    let params: Vec<(&'static str, String)> =
        params.into_iter().map(|(k, v)| (k, v.to_owned())).collect();
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let routed = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&subscriber, || {
            let params: Vec<(&'static str, &str)> =
                params.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let input = super::cluster_dispatch::RouteInput {
                row,
                path: &path,
                params: &params,
                if_match: Ok(None),
                idempotency_key: idempotency_key
                    .as_ref()
                    .map(Option::as_deref)
                    .map_err(|_| ()),
                body: &body,
                query: None,
            };
            let (verifier, presented) = reverify;
            let reresolve = || verifier.reverify(presented.as_deref(), &request);
            match &dispatcher {
                NamespaceDispatch::Keys(d) => d
                    .run(&session, reresolve, &input, &request)
                    .map(Racks::Routed),
                NamespaceDispatch::Racks(d) => {
                    // S4.21: the stream row is authorized as the snapshot is, then answered as a stream
                    if row.operation.0 == super::racks_dispatch::STREAM_OPERATION {
                        return super::racks_stream::open(
                            Arc::clone(d),
                            &session,
                            reresolve,
                            &input,
                            &request,
                            last_event_id.as_deref(),
                        )
                        .map(|st| Racks::Stream(Box::new(st)));
                    }
                    d.run(&session, reresolve, &input, &request)
                        .map(Racks::Routed)
                }
            }
        })
    })
    .await;
    match routed {
        Ok(Ok(Racks::Stream(stream))) => Answer::RacksStream(stream),
        Ok(Ok(Racks::Routed(Routed::Ok(status, body, _) | Routed::Located(status, body, _)))) => {
            Answer::Json(status, body)
        }
        Ok(Ok(Racks::Routed(Routed::Problem(status, body)))) => {
            Answer::Text(status, "application/problem+json", body)
        }
        Ok(Err(
            refused @ (Refused::Code(_)
            | Refused::Status(..)
            | Refused::Field(_)
            | Refused::Unauthenticated(_)),
        )) => namespace_route_refusal(refused),
        Ok(Err(Refused::Unknown(_))) | Err(_) => {
            tracing::warn!(
                f.status = 503,
                "racks route: the dispatch task ended without an answer; 503 EXT_PROVIDER_UNAVAILABLE"
            );
            Answer::Refused(Refusal::problem(
                nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE,
            ))
        }
    }
}

/// The answer of a namespace route's refusal (the racks rows and the namespace metrics row alike): a re-resolve that
/// refused the session, or a second STALE, is the 401 of its code, as the session check's own; any other code its
/// problem. [`super::cluster_dispatch::Refused::Unknown`] (a dispatch whose answer never came) is the caller's to map.
fn namespace_route_refusal(refused: super::cluster_dispatch::Refused) -> Answer {
    use super::cluster_dispatch::Refused;
    match refused {
        Refused::Code(code)
            if [
                auz::AUZ_TOKEN_INVALID,
                auz::AUZ_TOKEN_EXPIRED,
                auz::AUZ_SESSION_REVOKED,
                auz::AUZ_PRINCIPAL_INACTIVE,
            ]
            .contains(&code) =>
        {
            Answer::Unauthenticated(code)
        }
        Refused::Code(code) => Answer::Refused(Refusal::problem(code)),
        Refused::Status(code, status) => Answer::Refused(Refusal::status(code, status)),
        Refused::Field(name) => Answer::Refused(Refusal::field(name)),
        Refused::Unauthenticated(code) => Answer::Unauthenticated(code),
        Refused::Unknown(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// S4.22 task 2 slices 2-3: `GET /v1/namespaces/{namespace_id}/observability/metrics` of a verified cluster session
/// ([`super::ns_metrics_route`]): the path's namespace and the session only, the racks rows' membership check
/// (storage's evaluate) first, the agent's namespace metric store only on its explicit ALLOW. The query is checked only
/// after the ALLOW; the body is never read.
#[allow(clippy::too_many_arguments)] // the racks route's inputs plus the query
async fn ns_metrics_route(
    host: &Arc<ClaimHost>,
    row: &'static nv_stx_mgmt_api::route::RouteSpec,
    params: Vec<(&'static str, &str)>,
    path: &str,
    query: Option<String>,
    session: &nv_stx_auth::cluster_session::VerifiedClusterSession,
    request: &nv_stx_types::id::RequestId,
    reverify: (Arc<super::cluster_session::ClusterVerifier>, Option<String>),
) -> Answer {
    // no storage SCC: the membership check cannot be asked, so nothing is answered (as the evaluate's own 503)
    let Some(storage) = host.storage_scc.clone() else {
        tracing::warn!(
            f.route = row.path_template,
            f.status = 503,
            "namespace metrics route: no storage SCC on this host; 503 AUZ_DEPENDENCY_UNAVAILABLE"
        );
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let store = host.ns_metrics.clone();
    let (session, request, path) = (*session, *request, path.to_owned());
    let params: Vec<(&'static str, String)> =
        params.into_iter().map(|(k, v)| (k, v.to_owned())).collect();
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let answered = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&subscriber, || {
            let params: Vec<(&'static str, &str)> =
                params.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let input = super::cluster_dispatch::RouteInput {
                row,
                path: &path,
                params: &params,
                if_match: Ok(None),
                idempotency_key: Ok(None),
                body: &[],
                query: query.as_deref(),
            };
            let (verifier, presented) = reverify;
            super::ns_metrics_route::run(
                &*storage,
                store.as_deref(),
                &session,
                || verifier.reverify(presented.as_deref(), &request),
                &input,
                &request,
            )
        })
    })
    .await;
    match answered {
        Ok(Ok(answer)) => {
            let (media_type, body) = answer.into_text();
            Answer::Text(200, media_type, body)
        }
        Ok(Err(refused)) => namespace_route_refusal(refused),
        Err(_) => {
            tracing::error!(
                f.route = row.path_template,
                "namespace metrics route: the read task ended without an answer; 500"
            );
            Answer::Refused(Refusal::problem(err::ERR_INTERNAL))
        }
    }
}

/// The verified session of the request's one `Authorization: Bearer` header (also re-run by an event stream before
/// each write, G1-R8).
pub(super) fn bearer(headers: &Headers, host: &ClaimHost) -> Result<VerifiedSession, ErrorCode> {
    let token = bearer_text(headers).ok_or(auz::AUZ_TOKEN_INVALID)?;
    let standing = |p| {
        host.store.active_account_of(p).map(|a| {
            a.map(|(_, generation, _)| PrincipalStanding {
                credential_generation: generation,
                policy_generation: 0,
            })
        })
    };
    // SEAM-14 INV-AUZ-49: verified for this node's NodeMgmt audience; another node's or audience's token is refused
    host.sessions
        .verify_access(
            token,
            &Audience::NodeMgmt(host.node),
            &standing,
            host.now_ms(),
        )
        .map_err(session_refusal)
}

/// What a login's blocking half decided.
enum Signed {
    /// The node realm's verify, or a cluster login with no issuer.
    Node(Result<(LocalVerified, LoginName), AuthError>),
    /// The cluster realm's sign-in (S1.18), with the login it named.
    Cluster(Result<ClusterSignIn, ClusterRefusal>, LoginName),
}

async fn login(
    rq: &Request,
    source: Vec<u8>,
    host: &Arc<ClaimHost>,
    authority: Authority,
) -> Answer {
    let malformed = || Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    // one JSON object (serde would also take the array form of a struct)
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&rq.body) else {
        return malformed();
    };
    if !value.is_object() {
        return malformed();
    }
    let Ok(req) = serde_json::from_value::<LoginRequest>(value) else {
        return malformed();
    };
    if req.mechanism != MECHANISM_LOCAL {
        return Answer::Refused(Refusal::field("mechanism"));
    }
    // SEAM-14 INV-AUZ-41: a name that cannot exist is the same failure as an unknown one
    let Ok(name) = LoginName::new(&req.username) else {
        return Answer::Refused(Refusal::problem(auz::AUZ_LOGIN_FAILED));
    };
    let secret = SecretBytes::submitted(req.password.expose().as_bytes());
    let h = Arc::clone(host);
    // the blocking pool logs to this request's subscriber, not only the global one
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let outcome = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            let l = match authenticator_for(&h, authority) {
                Ok(l) => l,
                Err(e) => return Signed::Node(Err(e)),
            };
            // S1.18: the cluster listener's login is the product realm's whole sign-in, issued by storage
            if authority == Authority::Cluster
                && let Some(r) = l.cluster_sign_in(&name, &secret, &source)
            {
                return Signed::Cluster(r, name);
            }
            Signed::Node(l.login(&name, &secret, &source).map(|v| (v, name)))
        })
    })
    .await
    .unwrap_or(Signed::Node(Err(AuthError::DependencyUnavailable)));
    let verified = match outcome {
        Signed::Cluster(Ok(signed), name) => return cluster_issued(host, signed, &name).await,
        Signed::Cluster(Err(ClusterRefusal::Throttled(s)), _) => return Answer::Throttled(s),
        Signed::Cluster(Err(ClusterRefusal::Code(code)), _) => {
            return Answer::Refused(Refusal::problem(code));
        }
        Signed::Node(v) => v,
    };
    // SEAM-14 INV-AUZ-04: a product-realm principal never gets a node session, also from a login with no issuer
    if matches!(authority, Authority::Cluster) && verified.is_ok() {
        tracing::warn!("product-realm login verified, but this host has no cluster session issuer");
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    match verified {
        Ok((v, name)) => {
            issue_audited(host, &v.principal_id, &name, v.generation, Factor::Password).await
        }
        Err(AuthError::RateLimited { retry_after_s }) => Answer::Throttled(retry_after_s),
        Err(AuthError::LoginFailed) => Answer::Refused(Refusal::problem(auz::AUZ_LOGIN_FAILED)),
        Err(_) => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

/// (S4.10 P2 (c)) `POST /v1/auth/credential-resets/redeem` on `agent.mgmt.cluster` (SEAM-14 §3.4 `ChangeProof::Reset`):
/// one JSON object `{token, new_password}`, the new password checked (15-256 bytes of UTF-8) before the budget, the
/// throttle or any hash, then the product realm's redeem ([`LocalLogin::credential_reset_redeem`]). `204` and no session;
/// the token and the password reach no log, audit record or problem body.
async fn redeem(rq: &Request, source: Vec<u8>, host: &Arc<ClaimHost>) -> Answer {
    let malformed = || Answer::Refused(Refusal::problem(err::ERR_MALFORMED_MESSAGE));
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&rq.body) else {
        return malformed();
    };
    if !value.is_object() {
        return malformed();
    }
    let Ok(req) = serde_json::from_value::<CredentialResetRedeemRequest>(value) else {
        return malformed();
    };
    let Ok(new) = SecretBytes::new_password(req.new_password.expose().as_bytes()) else {
        return Answer::Refused(Refusal::field("new_password"));
    };
    let token = zeroize::Zeroizing::new(req.token.expose().to_owned());
    let h = Arc::clone(host);
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let unavailable = ClusterRefusal::Code(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    let outcome = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            // SEAM-14 INV-AUZ-04: the product realm only; no product realm is the 503, never the node accounts
            let l = authenticator_for(&h, Authority::Cluster).map_err(|_| unavailable)?;
            l.credential_reset_redeem(&token, &new, &source)
                .unwrap_or(Err(unavailable))
        })
    })
    .await
    .unwrap_or(Err(unavailable));
    match outcome {
        Ok(()) => Answer::NoContent,
        Err(ClusterRefusal::Throttled(s)) => Answer::Throttled(s),
        Err(ClusterRefusal::Code(code)) => Answer::Refused(Refusal::problem(code)),
    }
}

/// (S4.21, SEAM-18 owner ruling R36) The `201` of a cluster login whose session storage issued: its J1
/// `mgt.session.created` record (`action` 8) is durable first. A record that is not written answers 503 with no token,
/// and the session is revoked (Logout) once, best effort ([`ClusterSignIn::abandon`]; nv-stx7's condition 5): the
/// token never leaves the process and never reaches a log or the problem document.
async fn cluster_issued(host: &Arc<ClaimHost>, signed: ClusterSignIn, name: &LoginName) -> Answer {
    let unavailable = || Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    let (Some(body), Some(sid)) = (signed.response(name), signed.session_id()) else {
        tracing::warn!(
            "cluster login: the issued session could not be shown; its token is not returned"
        );
        return unavailable();
    };
    let (h, principal) = (Arc::clone(host), signed.principal());
    let subscriber = tracing::dispatcher::get_default(Clone::clone);
    let audited = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&subscriber, || {
            let audited = h.audit_session(&principal, &sid, SessionEvent::ClusterCreated);
            if audited.is_err() {
                tracing::warn!(
                    "cluster login: the session's audit record was not written; its token is not returned and the \
                     session is revoked"
                );
                signed.abandon();
            }
            audited
        })
    })
    .await;
    if !matches!(audited, Ok(Ok(()))) {
        return unavailable();
    }
    Answer::Json(201, body)
}

/// Issues an unrestricted `NodeMgmt` session to `principal` (`login`, at credential `generation`) verified by
/// `factor`, and writes its J1 `mgt.session.created` record before the `201` (WP-D0-11): a session whose record is not
/// written is revoked and answered unavailable. The password login and a challenge's `complete` (WP-D3-07 slice 4b)
/// both end here.
pub(crate) async fn issue_audited(
    host: &Arc<ClaimHost>,
    principal: &nv_stx_types::id::PrincipalId,
    name: &LoginName,
    generation: nv_stx_types::generation::CredentialGeneration,
    factor: Factor,
) -> Answer {
    let Ok(r) = host.issue_session(principal, name, generation, Restriction::None, factor) else {
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    // management audit before acknowledgement (WP-D0-11): the session's J1 mgt.session.created record is durable
    // before the 201; one that is not written revokes the session and answers unavailable
    let Ok(sid) = CredentialId::parse_text(&r.session.session_id) else {
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let (h, p) = (Arc::clone(host), *principal);
    let audited =
        tokio::task::spawn_blocking(move || h.audit_session(&p, &sid, SessionEvent::Created)).await;
    if !matches!(audited, Ok(Ok(()))) {
        tracing::warn!(
            f.session_id = %r.session.session_id,
            "node login: the session's audit record was not written; the session is revoked"
        );
        let _ = host.sessions.revoke(sid, RevokeReason::Administrative);
        return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    tracing::info!(
        f.principal_id = %principal.to_text(),
        f.session_id = %r.session.session_id,
        f.factor = factor.name(),
        "node login on agent.mgmt"
    );
    serde_json::to_vec(&r).map_or_else(
        |_| Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
        |b| Answer::Json(201, b),
    )
}

/// `GET /v1/me`: self-service, so also the claim's restricted session (SEAM-14 OD-AUZ-35 (a)).
fn me(v: &VerifiedSession, host: &ClaimHost) -> Answer {
    let unavailable = || Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    let Ok(Some((login, _, roles))) = host.store.active_account_of(v.principal_id) else {
        return unavailable();
    };
    let Ok(session) = host.session_view(
        v.session_id,
        &v.principal_id,
        &login,
        Factor::names(v.assurance.factors()),
        (
            v.auth_time_ms,
            v.access_expires_at_ms,
            v.absolute_expires_at_ms,
        ),
        v.restriction,
    ) else {
        return unavailable();
    };
    let body = MeView {
        principal_id: v.principal_id.to_text(),
        login: login.as_str().to_owned(),
        audience: v.audience.text(),
        roles,
        session,
    };
    serde_json::to_vec(&body).map_or_else(|_| unavailable(), |b| Answer::Json(200, b))
}

/// `GET /v1/health` (SEAM-17 §3.11): the serving host's liveness. Reaching this handler means the host accepted the
/// connection, completed TLS and verified the session, so the verdict is `pass`.
fn health() -> Answer {
    serde_json::to_vec(&HealthView {
        status: HealthStatus::Pass,
    })
    .map_or_else(
        |_| Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
        |b| Answer::Json(200, b),
    )
}

/// `GET /v1/system/footprint` (EX-D0-11; `crate::footprint::FootprintHost`): the node's core footprint report for an
/// unrestricted `node.admin` session. No footprint host is 503, never an empty report (SEAM-17 INV-MGT-34).
async fn footprint(roles: &[&str], v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // S0.7 WP-M0-07 task 7: diagnostics, the row's node.admin and node.operator
    if let Err(r) = host.require_any_role(v, roles) {
        return Answer::Refused(r);
    }
    match footprint_body(host).await {
        Ok(body) => Answer::Json(200, body),
        Err(r) => Answer::Refused(r),
    }
}

/// The footprint report body: the one builder of `GET /v1/system/footprint` and of `footprint` in
/// `GET /v1/system/config`, so the two never disagree. No footprint host, or a report that cannot be built, is
/// dependency_unavailable, never an empty report (SEAM-17 INV-MGT-34, INV-MGT-44).
async fn footprint_body(host: &ClaimHost) -> Result<Vec<u8>, Refusal> {
    let Some(f) = host.footprint.as_ref() else {
        return Err(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    f.report_json().await.map_err(|e| {
        tracing::warn!(error = %e, "footprint report not served");
        Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)
    })
}

/// `GET /v1/system/config` (S5c, view v1; SEAM-17 §3.22): the node's configuration state for an unrestricted
/// `node.admin` session: the applied desired document's `generation` and `desired` (`"0"` and `null` while none has
/// been applied; S1.6 part 3), development as readiness's projection, the verification policy the package verifier's
/// own admission mode, and the footprint the footprint route's body.
async fn system_config(v: &VerifiedSession, host: &ClaimHost) -> Answer {
    // SEAM-14 INV-AUZ-13: the node's configuration is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    config_view(
        host.node,
        host.footprint.as_ref(),
        host.devmode.as_deref(),
        host.packages.as_deref(),
        host.desired.as_deref(),
    )
    .await
}

/// `POST /v1/system/config/apply` (`system.config.apply`, S1.6 part 3; SEAM-17 §3.22 interim), in this order:
/// node.admin (the session is verified by the caller: 401 before this), Idempotency-Key, no query, at most one
/// If-Match (two are 412), the body within [`nv_stx_mgmt_api::config::MAX_APPLY_BYTES`] (413), then
/// [`super::desired_config::DesiredConfigHost::apply`]. Every refusal journals nothing.
async fn config_apply_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
    request: &nv_stx_types::id::RequestId,
) -> Answer {
    // SEAM-14 INV-AUZ-13: node configuration is node.admin's; checked before a byte of the body is read
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    let key = match package::idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    if head.target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    let if_match = match head.headers.all("if-match").as_slice() {
        [] => None,
        [one] => Some((*one).to_owned()),
        _ => return Answer::Refused(Refusal::problem(err::ERR_REVISION_CONFLICT)),
    };
    let body = match read_body(s, &head, nv_stx_mgmt_api::config::MAX_APPLY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    match host.desired.as_deref() {
        Some(store) => store.apply(
            session.principal_id,
            &key,
            if_match.as_deref(),
            &body,
            request,
        ),
        // SEAM-17 INV-MGT-04: no store (a damaged 0x8081 history), nothing can be made durable
        None => Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// `PUT /v1/system/config/webhook-files/{webhook_file_name}` (`system.config.webhook_files.put`, CP-001 / S4.23 T2 (b)
/// P1), in this order: node.admin (the session is verified by the caller: 401 before this), Idempotency-Key, no query,
/// the name (`nv_stx_config::webhook_file::name_ok`, never percent-decoded: 422 `MGT_FIELD_INVALID` on `name`), the
/// body within [`nv_stx_mgmt_api::webhook_files::MAX_BODY_BYTES`] (413), then
/// [`super::webhook_files::WebhookFiles::put`] off the runtime (it waits for the helper). Every refusal before the
/// journal batch writes nothing.
async fn webhook_files_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
    request: &nv_stx_types::id::RequestId,
) -> Answer {
    // SEAM-14 INV-AUZ-13: the storage service's files are node.admin's; checked before a byte of the body is read
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    let key = match package::idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    if head.target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    // the name is the rest of the target, as sent (no percent-decoding: `%2F` is not in the grammar, so it is refused)
    let name = head
        .target
        .strip_prefix(nv_stx_mgmt_api::webhook_files::PATH_PREFIX)
        .unwrap_or_default()
        .to_owned();
    if !nv_stx_config::webhook_file::name_ok(&name) {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::webhook_files::FIELD_NAME));
    }
    let body = match read_body(s, &head, nv_stx_mgmt_api::webhook_files::MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    let Some(files) = host.webhook_files.clone() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let principal = session.principal_id;
    let request = *request;
    // the helper's answer is waited for on a blocking thread, never on the runtime
    match tokio::task::spawn_blocking(move || files.put(principal, &key, &name, &body, &request))
        .await
    {
        Ok(a) => a,
        Err(_) => Answer::Refused(Refusal::problem(err::ERR_INTERNAL)),
    }
}

/// `POST /v1/system/config/validate` (`system.config.validate`, S1.6 task 5; SEAM-17 §3.22), in this order: node.admin
/// (the session is verified by the caller: 401 before this), no query, the body within apply's bound
/// ([`nv_stx_mgmt_api::config::MAX_APPLY_BYTES`], 413), then
/// [`super::desired_config::DesiredConfigHost::validate`]. `If-Match` and `Idempotency-Key` are never read, and
/// nothing is journalled, audited or kept.
async fn config_validate_route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    // SEAM-14 INV-AUZ-13: node configuration is node.admin's; checked before a byte of the body is read
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    if head.target.contains('?') {
        return Answer::Refused(Refusal::field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    let body = match read_body(s, &head, nv_stx_mgmt_api::config::MAX_APPLY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    match host.desired.as_deref() {
        Some(store) => store.validate(&body),
        // SEAM-17 INV-MGT-04: no store (a damaged 0x8081 history): no diff against a document that cannot be read
        None => Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE)),
    }
}

/// `POST /v1/system/config/export` (SEAM-17 §3.22, export v1): the redacted desired document for an unrestricted
/// `node.admin` session: the applied document's `generation` and `document` (`"0"` and `null` while none has been
/// applied; S1.6 part 3). It takes no body (empty or `{}`) and changes nothing.
fn system_config_export(body: &[u8], v: &VerifiedSession, host: &ClaimHost) -> Answer {
    use nv_stx_mgmt_api::config::NodeConfigExport;
    // SEAM-14 INV-AUZ-13: the node's configuration is node.admin's, never the claim's restricted session
    if let Err(r) = host.require_node_admin(v) {
        return Answer::Refused(r);
    }
    // the export takes no member: an empty body or `{}`
    let empty = body.is_empty()
        || serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body)
            .is_ok_and(|m| m.is_empty());
    if !empty {
        return Answer::Refused(Refusal::problem(nv_stx_errors::mgt::MGT_FIELD_INVALID));
    }
    // SEAM-17 INV-MGT-04: an unreadable 0x8081 history is 503, never generation "0"
    let Some(store) = host.desired.as_deref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // SEAM-17 INV-MGT-13: never a secret value; the interim document holds none (apply refuses a secret-looking key
    // or value), so it is exported as applied
    let (generation, document) = store.view();
    json_200(&NodeConfigExport {
        node_id: host.node.to_text(),
        authority_scope: nv_stx_mgmt_api::meta::AuthorityScopeWire::Node,
        generation,
        document,
    })
}

/// The body of `GET /v1/system/config`: the one builder of the `agent.mgmt` route and of the console channel's
/// (WP-D1-03 T6a, group `observe`), so the two never disagree.
pub(crate) async fn config_view(
    node: nv_stx_types::id::NodeId,
    footprint: Option<&Arc<crate::footprint::FootprintHost>>,
    devmode: Option<&crate::devmode::DevMode>,
    packages: Option<&package::PackageHost>,
    desired: Option<&super::desired_config::DesiredConfigHost>,
) -> Answer {
    use nv_stx_mgmt_api::config::{EpochText, NodeConfigView, VerificationPolicyView};
    use nv_stx_package::verify::AdmissionMode;
    // SEAM-17 INV-MGT-04: an unreadable 0x8081 history is 503, never generation "0"
    let Some(desired) = desired else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // SEAM-17 INV-MGT-34: no footprint host, or a report that cannot be built, is never an empty report (INV-MGT-44)
    let Some(f) = footprint else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    let body = match f.report_json().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(error = %e, "footprint report not served");
            return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
        }
    };
    let Ok(footprint) = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body)
    else {
        return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
    };
    // the decision staging verifies under (PackageHost::admission_mode); without a package store, the same function
    // over the agent's development-mode state machine
    let mode = packages.map_or_else(|| package::admission_mode(devmode), |p| p.admission_mode());
    let verification_policy = match mode {
        AdmissionMode::Production => VerificationPolicyView::ProductionSigned {},
        AdmissionMode::Development { epoch } => {
            VerificationPolicyView::DevelopmentUnsignedAllowed {
                development_epoch: EpochText::new(epoch),
            }
        }
    };
    let (generation, desired) = desired.view();
    json_200(&NodeConfigView {
        node_id: node.to_text(),
        authority_scope: nv_stx_mgmt_api::meta::AuthorityScopeWire::Node,
        generation,
        desired,
        development: development_of(devmode),
        verification_policy,
        footprint,
    })
}

/// `DELETE /v1/auth/sessions/current`: revokes the presented session.
async fn logout(v: &VerifiedSession, host: &Arc<ClaimHost>) -> Answer {
    match host.sessions.revoke(v.session_id, RevokeReason::Logout) {
        Ok(_) => {
            // management audit before acknowledgement (WP-D0-11): the J1 mgt.session.revoked record is durable before
            // the 204; the session stays revoked when it is not, and the answer says unavailable
            let (h, principal, sid) = (Arc::clone(host), v.principal_id, v.session_id);
            let audited = tokio::task::spawn_blocking(move || {
                h.audit_session(&principal, &sid, SessionEvent::Revoked)
            })
            .await;
            if !matches!(audited, Ok(Ok(()))) {
                tracing::warn!(
                    f.session_id = %v.session_id.to_text(),
                    "node logout: the session is revoked, but its audit record was not written"
                );
                return Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE));
            }
            tracing::info!(f.session_id = %v.session_id.to_text(), "node logout on agent.mgmt");
            Answer::NoContent
        }
        Err(_) => Answer::Refused(Refusal::problem(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

#[cfg(test)]
mod tests;
