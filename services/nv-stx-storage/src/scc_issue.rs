//! S1.18 cluster session issuer: storage's Authorization-role answers to the host-internal dispatch operations
//! `internal.auz.account_lookup` and `internal.auz.session_issue` (SEAM-17 §3.2.1; SEAM-14 §3.4, §3.7; nv-stx5's SEAM-03
//! rulings Q1-Q3 and nv-stx7's SEAM-14 rulings Q1-Q6 of 13 November 2026; nv-stx's Q4), beside
//! `internal.auz.session_resolve` (`crate::scc_session`), over the same supervisor channel and the same deps.
//!
//! - **Who.** Only the agent's own dispatches (origin `Host`, its `agent.mgmt.cluster` login): a provider origin is
//!   `AUZ_DENIED` by `scc_session::allowed` before any handler, and again here. Neither operation has a RouteSpec, an
//!   OpenAPI operation or a coverage-manifest entry.
//! - **Time first** (XO ruling TT-A1). Storage's qualified time is read once per dispatch, after the request decodes
//!   and before anything else: none is `AUZ_TIME_UNTRUSTED` (503) with no grant, no read and no write. Every deadline
//!   the agent's dispatch carries is clamped to at most 5 s from the reading's upper bound (`scc_session::deadline_of`).
//! - **Grants.** One kernel-minted grant per dispatch (`ClusterAccountLookupGrant` or `ClusterSessionIssueGrant`, the
//!   kernel's `cluster-session-mint` sibling, storage only, never cached): the scope built from it is dropped with the
//!   answer.
//! - **Lookup.** CP-019's `cluster_issue::account_lookup` (one snapshot, exact reads, chain bound); 200 `FOUND` with
//!   the credential row and the principal's facts, or 200 `NOT_FOUND`, one byte string for every miss. A store failure
//!   is `AUZ_DEPENDENCY_UNAVAILABLE` (503), never a miss.
//! - **Issue.** A probe (the agent's on every verification miss, nv-stx7's ruling Q4 (a)) is refused after the time
//!   read with no grant, read or write: the same `REFUSED` bytes as a real refusal. A real issue needs the catalog's
//!   cluster (none: 503), mints the session's CredentialId and the commit's CommitId here (storage's kernel-issued
//!   kinds), and runs CP-019's `cluster_issue::session_issue`: `ISSUED`, or `REFUSED` (one encoding for every cause).
//!   A commit conflict is settled by `cluster_issue::replay` under a separate read grant: the stored session for the same
//!   token hash, principal and realm is answered `replayed` (never a second mint); anything else `REFUSED`. An
//!   ambiguous commit is `ERR_OUTCOME_UNKNOWN` (500, reconcile `commit` = the issue's CommitId; the agent answers its
//!   caller 503). Access only: no refresh hash crosses or is stored.
//! - **Realm confirm** (`internal.auz.realm_confirm`; S1.18 wiring, nv-stx5's SEAM-03 conditions of 14 November 2026).
//!   The agent's start-time question "which product realm may the cluster login use". The request body is empty: the
//!   realm ID comes only from storage's own verified bootstrap statement (`bootstrap_realm_id` of the digest the product
//!   start passed in), never from the agent or a request. After the time read, under one kernel-minted
//!   `ClusterAccountLookupGrant` (the lookup's purpose and deadline cap; its gate is unchanged), CP-019's
//!   `cluster_issue::realm_confirm` reads exactly one exact System `0x03` row for that ID. Present and Active: 200 with
//!   the realm and the catalog's cluster. No verified statement, no catalog, an absent row, a row not Active or failing
//!   its body checks: `AUZ_DEPENDENCY_UNAVAILABLE` (503) and a `warn!` naming the reason; nothing is created or
//!   defaulted, and the agent retries.
//! - **Revoke** (`internal.auz.session_revoke`; S4.21 cluster logout, the SEAM-03 co-owner nv-stx5's and the SEAM-14
//!   owner nv-stx7's conditions of 16 November 2026). The body is the presented access token's hash and the agent's
//!   verified session ID only, canonical (an unknown field, a token included, is `ERR_MALFORMED_MESSAGE` before
//!   anything else). After the time read, under one kernel-minted `ClusterSessionRevokeGrant` and a fresh CommitId (the
//!   commit's self-mark, never written to the row), CP-019's `cluster_issue::session_revoke`: `REVOKED` (this request's
//!   compare-and-set committed), `ALREADY_REVOKED` (a logout already revoked it: nothing written; also an undetermined
//!   commit whose re-read found it revoked, which logs one `warn!` naming the session ID only, since that revoke may be
//!   this request's and unaudited), or `REFUSED` (one answer for every other cause). A store failure is
//!   `AUZ_DEPENDENCY_UNAVAILABLE` (503).
//! - **Logs.** Never the login, the verifier, the token hash or the minted session ID: a refusal logs its code only.

use nv_stx_auth::cluster_session::issue_wire::{
    self, FoundAccount, IssueAsk, IssuedSession, Revoked,
};
use nv_stx_cp_019_tikv_metadata::cluster_issue::{
    AccountFound, Issue, IssueRequest, RealmConfirm, Revoke, RevokeRequest, account_lookup,
    realm_confirm, replay, session_issue, session_revoke,
};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::cluster_session::ClusterSessionRecord;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId, TenantId};
use zeroize::Zeroizing;

use crate::scc_session::{
    OP_ACCOUNT_LOOKUP, OP_REALM_CONFIRM, OP_SESSION_ISSUE, OP_SESSION_REVOKE, SessionResolveDeps,
    allowed, deadline_of,
};

/// What one issue needs beyond the verifier's deps: the two IDs storage mints for it.
pub(crate) trait IssueDeps: SessionResolveDeps {
    /// A fresh session CredentialId and a fresh CommitId (`None`: the entropy source failed; never a substitute).
    fn mint_issue_ids(&self) -> Option<(CredentialId, CommitId)>;
}

/// (S4.21) What a session revoke needs beyond the verifier's deps: the CommitId its commit is self-marked with.
pub(crate) trait RevokeDeps: SessionResolveDeps {
    /// A fresh CommitId (`None`: the entropy source failed; never a substitute).
    fn mint_revoke_commit(&self) -> Option<CommitId>;
}

/// What a realm confirm needs beyond the verifier's deps: the product start's verified bootstrap statement.
pub(crate) trait RealmConfirmDeps: SessionResolveDeps {
    /// The payload digest of the bootstrap statement the product start verified (`product_start::Checked::digest`);
    /// `None` when storage started without one.
    fn statement_digest(&self) -> Option<[u8; 32]>;
}

fn ok(body: Vec<u8>) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body,
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

fn refusal(what: &'static str, code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    tracing::warn!(op = what, code = %code, "SCC cluster issuer refused");
    dispatch::problem_response(code, id).unwrap_or(DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

fn grant_refused<E: core::fmt::Debug>(e: E) -> ErrorCode {
    tracing::warn!(refusal = ?e, "SCC cluster issuer: grant refused");
    auz::AUZ_DEPENDENCY_UNAVAILABLE
}

/// The answer to an admitted `internal.auz.account_lookup` (module docs).
pub(crate) fn answer_lookup<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match lookup_body(deps, origin, request) {
        Ok(body) => ok(body),
        Err(code) => refusal("account_lookup", code, id),
    }
}

fn lookup_body<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Vec<u8>, ErrorCode> {
    // SEAM-14 INV-AUZ-34: the agent's own login alone (the allowlist refused every other origin already)
    if !allowed(origin, OP_ACCOUNT_LOOKUP) || request.operation != OP_ACCOUNT_LOOKUP {
        return Err(auz::AUZ_DENIED);
    }
    let (realm, login) =
        issue_wire::decode_lookup_request(&request.body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let login = Zeroizing::new(login);
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) storage's qualified time, read once, before any grant or read
    let now = deps.time().ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    let deadline = deadline_of(request.deadline_unix_ms, &now)?;
    let live = deps.live()?;
    // SEAM-03 INV-MD-02: (nv-stx5's ruling Q2) one kernel-minted lookup grant per dispatch, never cached
    let grant =
        nv_stx_kernel::authority::mint_cluster_account_lookup_grant(&live, deps.local(), deadline)
            .map_err(grant_refused)?;
    let scope = MetadataScope::for_cluster_account_lookup(grant);
    match deps.block_on(account_lookup(
        deps.authority(),
        &scope,
        realm,
        login.as_bytes(),
    )) {
        Ok(Some(found)) => Ok(found_of(&found)
            .map_or_else(issue_wire::encode_lookup_not_found, |f| {
                issue_wire::encode_lookup_found(&f)
            })),
        // SEAM-14 INV-AUZ-41: every miss, one encoding
        Ok(None) => Ok(issue_wire::encode_lookup_not_found()),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC account lookup: the store was not read");
            Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        }
    }
}

/// The answer to an admitted `internal.auz.realm_confirm` (module docs, "Realm confirm").
pub(crate) fn answer_realm_confirm<D: RealmConfirmDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match realm_confirm_body(deps, origin, request) {
        Ok(body) => ok(body),
        Err(code) => refusal("realm_confirm", code, id),
    }
}

fn realm_confirm_body<D: RealmConfirmDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Vec<u8>, ErrorCode> {
    // SEAM-14 INV-AUZ-34: the agent's own start alone (the allowlist refused every other origin already)
    if !allowed(origin, OP_REALM_CONFIRM) || request.operation != OP_REALM_CONFIRM {
        return Err(auz::AUZ_DENIED);
    }
    // SEAM-14 INV-AUZ-07: (nv-stx5's condition 1) the request names no realm; anything in it is refused
    if !request.body.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) storage's qualified time, read once, before any grant or read
    let now = deps.time().ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    // SEAM-14 INV-AUZ-07: (nv-stx5's condition 1) the realm only from storage's own verified bootstrap statement
    let Some(digest) = deps.statement_digest() else {
        tracing::warn!(
            op = "realm_confirm",
            "SCC realm confirm refused: storage started without a verified bootstrap statement"
        );
        return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    };
    let realm = nv_stx_identity::bootstrap::bootstrap_realm_id(&digest).map_err(|_| {
        tracing::warn!(
            op = "realm_confirm",
            "SCC realm confirm refused: no realm ID derives from the statement"
        );
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })?;
    let cluster = deps.cluster().ok_or_else(|| {
        tracing::warn!(
            op = "realm_confirm",
            "SCC realm confirm refused: no verified catalog cluster"
        );
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })?;
    let deadline = deadline_of(request.deadline_unix_ms, &now)?;
    let live = deps.live()?;
    // SEAM-03 INV-MD-02: (nv-stx5's condition 4) the account lookup's kernel-minted grant and deadline cap, one per
    // dispatch, never cached
    let grant =
        nv_stx_kernel::authority::mint_cluster_account_lookup_grant(&live, deps.local(), deadline)
            .map_err(grant_refused)?;
    let scope = MetadataScope::for_cluster_account_lookup(grant);
    match deps.block_on(realm_confirm(deps.authority(), &scope, *realm.as_bytes())) {
        Ok(RealmConfirm::Active) => Ok(issue_wire::encode_realm_confirmed(
            realm.as_bytes(),
            cluster.as_bytes(),
        )),
        // SEAM-03 INV-MD-05: (nv-stx5's condition 3) a refusal and a warning; nothing is created or defaulted
        Ok(refused) => {
            tracing::warn!(
                op = "realm_confirm",
                reason = refused.refusal().unwrap_or("unknown"),
                "SCC realm confirm refused"
            );
            Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC realm confirm: the store was not read");
            Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        }
    }
}

/// The wire form of a found account (`None`, answered as a miss with an alarm: a field outside the wire's rule, which
/// CP-019's body checks make unreachable).
fn found_of(a: &AccountFound) -> Option<FoundAccount> {
    let id = |b: &[u8]| <[u8; 16]>::try_from(b).ok().filter(|x| *x != [0; 16]);
    let found = (|| {
        Some(FoundAccount {
            credential_id: id(&a.credential.credential_id)?,
            principal_id: id(&a.credential.principal_id)?,
            realm_id: id(&a.credential.realm_id)?,
            verifier: Zeroizing::new(a.credential.verifier.clone()),
            generation: a.credential.generation,
            must_change: a.credential.must_change,
            state: a.credential.state,
            principal_kind: a.principal.kind,
            home: a.home.map(|t| *t.as_bytes()),
            principal_state: a.principal.state,
            principal_state_generation: a.principal.state_generation,
        })
    })();
    let in_rule = found.as_ref().is_some_and(|f| {
        !f.verifier.is_empty()
            && f.verifier.len() <= 128
            && f.generation != 0
            && (1..=3).contains(&f.state)
            && (1..=6).contains(&f.principal_kind)
            && (1..=3).contains(&f.principal_state)
            && f.principal_state_generation != 0
    });
    if !in_rule {
        tracing::error!(
            op = "account_lookup",
            "cluster issuer: a found account is outside the wire's rule; answered as a miss"
        );
        return None;
    }
    found
}

/// The answer to an admitted `internal.auz.session_issue` (module docs).
pub(crate) fn answer_issue<D: IssueDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match issue_body(deps, origin, request) {
        Ok(Issued::Body(body)) => ok(body),
        // SEAM-20 INV-ERR-13: an unknown outcome carries its reconcile identity: the issue's self-marked CommitId
        // (operator audience; the agent answers its caller a plain 503), which the Session 0x28 row records (nv-stx5's
        // ruling (b))
        Ok(Issued::Unknown(commit)) => {
            tracing::warn!(op = "session_issue", code = %err::ERR_OUTCOME_UNKNOWN, "SCC cluster issuer refused");
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(err::ERR_OUTCOME_UNKNOWN, id, Some(reconcile))
                .unwrap_or_else(|| refusal("session_issue", err::ERR_INTERNAL, id))
        }
        Err(code) => refusal("session_issue", code, id),
    }
}

/// What a session issue answers: a body, or an unknown outcome under the issue's CommitId.
enum Issued {
    Body(Vec<u8>),
    Unknown(CommitId),
}

fn issue_body<D: IssueDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Issued, ErrorCode> {
    if !allowed(origin, OP_SESSION_ISSUE) || request.operation != OP_SESSION_ISSUE {
        return Err(auz::AUZ_DENIED);
    }
    let ask =
        issue_wire::decode_issue_request(&request.body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1; the brief: QualifiedNow once, first) no qualified time, nothing is read or
    // written, for a probe and a real issue alike
    let now = deps.time().ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    let input = match ask {
        // SEAM-14 INV-AUZ-41: (nv-stx7's ruling Q4 (a)) a probe is refused with no grant, read or write, in the bytes
        // of every refusal
        IssueAsk::Probe => return Ok(Issued::Body(issue_wire::encode_issue_refused())),
        IssueAsk::Issue(i) => i,
    };
    let cluster = deps.cluster().ok_or(auz::AUZ_DEPENDENCY_UNAVAILABLE)?;
    let deadline = deadline_of(request.deadline_unix_ms, &now)?;
    let live = deps.live()?;
    let (Ok(principal), Ok(credential)) = (
        PrincipalId::from_bytes(input.principal_id),
        CredentialId::from_bytes(input.credential_id),
    ) else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let home = match input.home {
        None => None,
        Some(h) => Some(TenantId::from_bytes(h).map_err(|_| err::ERR_MALFORMED_MESSAGE)?),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's ruling Q3) one kernel-minted issue grant per dispatch, never cached
    let grant =
        nv_stx_kernel::authority::mint_cluster_session_issue_grant(&live, deps.local(), deadline)
            .map_err(grant_refused)?;
    // SEAM-02 INV-DM-32: (nv-stx's ruling Q4) storage mints the session's CredentialId (a STORAGE_PILOT_ISSUED kind)
    // in the issue's scope; it leaves storage only once committed, and a refused issue leaks none
    let Some((session_id, commit)) = deps.mint_issue_ids() else {
        return Err(err::ERR_INTERNAL);
    };
    let scope = MetadataScope::for_cluster_session_issue(grant, commit);
    let req = IssueRequest {
        realm: input.realm_id,
        principal,
        credential,
        credential_generation: input.credential_generation,
        home,
        token_hash: input.token_hash,
        session_id,
        cluster,
        now_ms: now.lower_ms,
    };
    let answer = match deps.block_on(session_issue(deps.authority(), &scope, &req)) {
        Ok(Issue::Issued(s)) => Ok(issued_body(&s, false)),
        Ok(Issue::Refused) => Ok(issue_wire::encode_issue_refused()),
        Ok(Issue::Conflict) => {
            // SEAM-20 INV-ERR-24: (nv-stx's ruling Q4) a retry under the same token hash replays the stored session,
            // read under its own read-only grant
            let grant = nv_stx_kernel::authority::mint_cluster_session_read_grant(
                &live,
                deps.local(),
                deadline,
            )
            .map_err(grant_refused)?;
            let read = MetadataScope::for_cluster_session_read(grant);
            match deps.block_on(replay(deps.authority(), &read, &req)) {
                Ok(Some(s)) => Ok(issued_body(&s, true)),
                Ok(None) => Ok(issue_wire::encode_issue_refused()),
                Err(e) => {
                    tracing::warn!(code = %e.code(), "SCC session issue: the replay read failed");
                    Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
                }
            }
        }
        // SEAM-20 INV-ERR-13: the outcome is unknown; the agent answers 503. The reconcile is `commit`, the same
        // CommitId this scope was built with and CP-019 wrote into the 0x28 row (nv-stx5's ruling (b))
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => return Ok(Issued::Unknown(commit)),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC session issue: the store did not commit");
            Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        }
    };
    answer.map(Issued::Body)
}

/// The answer to an admitted `internal.auz.session_revoke` (module docs, "Revoke").
pub(crate) fn answer_revoke<D: RevokeDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match revoke_body(deps, origin, request) {
        Ok(body) => ok(body),
        Err(code) => refusal("session_revoke", code, id),
    }
}

fn revoke_body<D: RevokeDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Vec<u8>, ErrorCode> {
    // SEAM-14 INV-AUZ-34: the agent's own logout alone (the allowlist refused every other origin already)
    if !allowed(origin, OP_SESSION_REVOKE) || request.operation != OP_SESSION_REVOKE {
        return Err(auz::AUZ_DENIED);
    }
    // SEAM-14 INV-AUZ-42: (nv-stx5's condition 5) the hash and the session only; a token or any other field is refused
    let ask =
        issue_wire::decode_revoke_request(&request.body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) storage's qualified time, read once, before any grant, read or write
    let now = deps.time().ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    let deadline = deadline_of(request.deadline_unix_ms, &now)?;
    let live = deps.live()?;
    let session_id =
        CredentialId::from_bytes(ask.session_id).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-03 INV-MD-02: one kernel-minted revoke grant per dispatch, never cached
    let grant =
        nv_stx_kernel::authority::mint_cluster_session_revoke_grant(&live, deps.local(), deadline)
            .map_err(grant_refused)?;
    let Some(commit) = deps.mint_revoke_commit() else {
        return Err(err::ERR_INTERNAL);
    };
    let scope = MetadataScope::for_cluster_session_revoke(grant, commit);
    let req = RevokeRequest {
        token_hash: ask.token_hash,
        session_id,
        now_ms: now.lower_ms,
    };
    let outcome = match deps.block_on(session_revoke(deps.authority(), &scope, &req)) {
        Ok(Revoke::Revoked) => Revoked::Revoked,
        Ok(Revoke::AlreadyRevoked) => Revoked::AlreadyRevoked,
        // SEAM-18 INV-TEL-02: (the XO's reconciliation of 16 November 2026) an undetermined commit that a re-read found
        // revoked is answered as already revoked, so the agent writes no audit and never acknowledges without one; the
        // revoke may have been this request's, so it may be unaudited (MINOR-LOG.md)
        Ok(Revoke::RevokedUnconfirmed) => {
            tracing::warn!(
                op = "session_revoke",
                f.session_id = %session_id.to_text(),
                "SCC session revoke: the commit's outcome was unknown and the session reads revoked; the revoke may \
                 have been this request's and may be unaudited; answered as already revoked"
            );
            Revoked::AlreadyRevoked
        }
        Ok(Revoke::Refused) => Revoked::Refused,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC session revoke: the store did not revoke");
            return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE);
        }
    };
    Ok(issue_wire::encode_revoke_result(outcome))
}

/// The `ISSUED` body of a stored session (`REFUSED` for a row outside the wire's rule, which the issue's own build and
/// the resolve's chain check make unreachable).
fn issued_body(s: &ClusterSessionRecord, replayed: bool) -> Vec<u8> {
    let (Ok(session_id), Ok(cluster_id)) = (
        <[u8; 16]>::try_from(s.session_id.as_slice()),
        <[u8; 16]>::try_from(s.cluster_id.as_slice()),
    ) else {
        return issue_wire::encode_issue_refused();
    };
    issue_wire::encode_issued(&IssuedSession {
        session_id,
        principal_state_generation: s.principal_state_generation,
        auth_time_ms: s.auth_time_ms,
        access_expires_at_ms: s.access_expires_at_ms,
        idle_expires_at_ms: s.idle_expires_at_ms,
        absolute_expires_at_ms: s.absolute_expires_at_ms,
        cluster_id,
        replayed,
    })
}

#[cfg(test)]
mod tests;
