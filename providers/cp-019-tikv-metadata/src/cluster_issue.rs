//! S1.18 cluster session issuer (nv-stx5's SEAM-03 rulings Q1-Q3 and nv-stx7's SEAM-14 rulings Q1-Q6 of 13 November
//! 2026): the CP-019 halves of the host-internal dispatch operations `internal.auz.account_lookup` ([`account_lookup`]),
//! `internal.auz.session_issue` ([`session_issue`], [`replay`]) and `internal.auz.realm_confirm` ([`realm_confirm`]).
//!
//! - **Realm confirm** (nv-stx5's SEAM-03 conditions of 14 November 2026). Under the same `ClusterAccountLookup`
//!   scope: exactly one exact get of the System ProductRealm `0x03` row for the realm ID storage derived from its own
//!   bootstrap statement. Present, naming that realm and Active: confirmed; absent, not Active or failing its body
//!   checks: a refusal the caller logs. Nothing is created or defaulted.
//!
//! - **Account lookup.** Only a `ClusterAccountLookup` scope (`MetadataScope::for_cluster_account_lookup`, from a
//!   kernel-minted grant); the gate admits exact gets of `0x03`, `0x05`, `0x04` and `0x25` only. One snapshot: the
//!   ProductRealm `0x03` row at System (absent or not Active: a miss), the PrincipalByLoginName `0x05` row of
//!   `(realm, login)` at System, then the Principal `0x04` and LocalCredential `0x25` rows under the home the `0x05` entry
//!   names (never the caller's). The answer is the credential and the principal, or `None`.
//! - **Concealed misses** (SEAM-14 §3.8 placement rule; nv-stx7's ruling Q1). `None` for every miss alike: an absent
//!   row; a row that does not decode, names another key or is stamped for another owner; and a chain that does not bind
//!   (nv-stx5's ruling Q1: the `0x04` row's home is the entry's home, the `0x25` row's principal is the entry's principal
//!   and its realm the lookup's realm). A row fault or a broken chain logs one `tracing::error!` naming the family and
//!   the reason only (the integrity alarm pattern of `cluster_session`), never a login name, a key or a verifier byte;
//!   it is never a store failure, so one row's fault never answers 503.
//! - **Session issue.** Only a self-marked `ClusterSessionIssue` scope (`MetadataScope::for_cluster_session_issue`). One
//!   pessimistic transaction: the `0x25` row for update (present, Active, at the generation the agent verified, of the
//!   request's realm and principal: nv-stx7's ruling Q2, the TOCTOU re-read), the `0x04` row for update (present,
//!   Active, of the request's home: its `state_generation` is the session's), then the Session `0x28` and its
//!   CredentialHashIndex `0x29` inserted if absent (nv-stx5's ruling Q3 (d): an existing row refuses the commit, never
//!   overwritten). The rows are built bound to one another and to the locked `0x04` (`check_session_chain`, ruling Q3
//!   (b)) before anything is written. Access only (nv-stx7's ruling Q6): the access, idle and absolute deadlines are all
//!   `now + MAX_CLUSTER_ACCESS_MS`, from storage's qualified time; no refresh hash. A refused issue (any of the checks)
//!   writes nothing and answers [`Issue::Refused`], one answer for every cause. The commit is self-marked with the
//!   scope's CommitId, and the Session `0x28` row records that CommitId in its `commit_id` (nv-stx5's ruling (b) of 14
//!   November 2026): the `0x28` row, written in the same transaction as its `0x29`, is the issue's reconcile row, so no
//!   standalone `0x16` PublicationMarker is written (one is keyed under a namespace header, which this administrative
//!   system scope has none of). A `0x28` row whose `commit_id` is not the scope's CommitId is never queued. A commit
//!   conflict is [`Issue::Conflict`], which the caller settles with [`replay`]; an ambiguous commit is the store's
//!   `MD_AMBIGUOUS_COMMIT`, reconciled by that CommitId.
//! - **Session revoke** (S4.21 cluster logout; the SEAM-03 co-owner nv-stx5's conditions and the SEAM-14 owner nv-stx7's
//!   conditions of 16 November 2026). Only a self-marked `ClusterSessionRevoke` scope
//!   (`MetadataScope::for_cluster_session_revoke`). One pessimistic transaction at System: the `0x29` index of the
//!   presented token's hash, then the `0x28` row it names read for update; the index must name the caller's verified
//!   session ID, and the row must bind to the index (session ID, access hash, principal), be Active and lie before its
//!   access, idle and absolute deadlines. Then one compare-and-set of that row at the revision read, Active -> Revoked
//!   with reason Logout (1), every other field unchanged: field 24 `commit_id` stays the issue's (there is no revoke
//!   commit identity and no new field), and the `0x29` index row stays, so a later verify refuses the token as revoked.
//!   A row already Revoked with reason Logout under an index naming that session is [`Revoke::AlreadyRevoked`], with
//!   nothing written (a concurrent logout's loser, or a resend). Every other case (an unknown hash, an index naming
//!   another session, a row that does not bind, is not Active or has expired, a stored row that fails its checks) is
//!   one identical [`Revoke::Refused`] with nothing written. A commit conflict and an ambiguous commit are settled by
//!   re-reading the row's state ([`settle`]), never by a commit identity. The audit is the agent's J1 record (SEAM-18
//!   owner ruling R36), never a row of this transaction. Nothing here logs the hash.
//! - **Audit** (S4.21; the SEAM-18 owner's ruling R36, accepted by the XO on 16 November 2026, superseding the earlier
//!   in-transaction T1 row): neither the issue nor the revoke commits an audit row. The agent writes `mgt.session.created`
//!   and `mgt.session.revoked` on its J1 node stream after this commit and before its 201 or 204.

use core::fmt;

use nv_stx_auth::cluster_session::MAX_CLUSTER_ACCESS_MS;
use nv_stx_errors::{ErrorCode, NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterSessionKey, CredentialHashIndexKey, GuardedTxn, LocalCredentialKey, LoginNameKey,
    MdError, MetadataAuthority, MetadataScope, PrincipalKey, ProductRealmKey, ScopePurpose,
    TxnMode, TxnOptions, Versioned,
};
use nv_stx_metadata::records::cluster_session::{
    ClusterSessionRecord, CredentialHashIndexRecord, KIND_ACCESS_TOKEN, PRINCIPAL_ACTIVE,
    PrincipalRecord, REVOKE_LOGOUT, STATE_ACTIVE, STATE_REVOKED, check_session_chain,
};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};
use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId, TenantId};

/// What a lookup found: the credential, the principal, and the principal's home (the `0x05` entry's; `None` is System).
#[derive(Clone, PartialEq, Eq)]
pub struct AccountFound {
    /// The LocalCredential `0x25` row (its verifier never printed).
    pub credential: LocalCredentialBody,
    /// The Principal `0x04` row.
    pub principal: PrincipalRecord,
    /// The home both rows were read under.
    pub home: Option<TenantId>,
}

impl fmt::Debug for AccountFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the verifier (LocalCredentialBody's own Debug redacts it too)
        f.debug_struct("AccountFound")
            .field("credential", &self.credential)
            .field("principal_state", &self.principal.state)
            .finish_non_exhaustive()
    }
}

/// The codes of a fault confined to one stored row: answered as a miss, never as a store failure.
pub(crate) const RECORD_FAULTS: [ErrorCode; 4] = [
    md::MD_VALUE_MALFORMED,
    md::MD_SCHEMA_TOO_NEW,
    md::MD_OWNERSHIP_MISMATCH,
    md::MD_UNKNOWN_REQUIRED_CAPABILITY,
];

/// The integrity alarm of one row's fault (one `error!`, family and reason only), answered as a miss.
fn alarm(op: &'static str, family: &'static str, reason: &str) {
    // SEAM-14 INV-AUZ-42: (§3.8 placement rule, nv-stx7's ruling Q1) a foreign or malformed row answers exactly like
    // an unknown login, plus this alarm; never the key (a login name or a token hash), never a verifier byte
    tracing::error!(
        op,
        family,
        reason,
        "cluster issuer: a stored row failed its checks; answered as a miss"
    );
}

/// One point read's answer with a record fault concealed as absent, every other error passed on (also (S4.10 P2 (a))
/// `credential_reset`'s).
pub(crate) fn concealed<R>(
    op: &'static str,
    family: &'static str,
    got: Result<Option<R>, MdError>,
) -> Result<Option<R>, MdError> {
    match got {
        Ok(v) => Ok(v),
        Err(e) if RECORD_FAULTS.contains(&e.code()) => {
            alarm(op, family, &e.code().to_string());
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn read_only(scope: &MetadataScope) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    }
}

/// A body's 16-byte ID field as `T` (`None`: malformed or zero).
fn id_of<T>(b: &[u8], parse: fn([u8; 16]) -> Option<T>) -> Option<T> {
    <[u8; 16]>::try_from(b).ok().and_then(parse)
}

/// The home an entry names: `Ok(None)` for System, `Ok(Some(t))` for a tenant, `Err(())` for a malformed field.
fn home_of(b: &[u8]) -> Result<Option<TenantId>, ()> {
    if b.is_empty() {
        return Ok(None);
    }
    id_of(b, |a| TenantId::from_bytes(a).ok())
        .map(Some)
        .ok_or(())
}

/// Looks up the product-realm account of `login` (its canonical bytes) in `realm` (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not `ClusterAccountLookup`, before anything is read.
/// - The store's failure class (`MD_DEADLINE`, `MD_QUORUM_UNAVAILABLE`, ...): never a miss.
pub async fn account_lookup<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    realm: [u8; 16],
    login: &[u8],
) -> Result<Option<AccountFound>, MdError> {
    // SEAM-03 INV-MD-02: only the grant's read-only lookup scope reads the account rows
    if scope.purpose() != ScopePurpose::ClusterAccountLookup {
        return Err(violation());
    }
    let mut txn = authority.begin(scope, read_only(scope)).await?;
    let got = lookup_in(&mut txn, realm, login).await;
    let _ = txn.rollback().await;
    got
}

/// What [`realm_confirm`] found for the realm it was asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealmConfirm {
    /// The ProductRealm `0x03` row is present, names the asked realm and is Active.
    Active,
    /// No `0x03` row under that realm ID.
    Absent,
    /// The row is present and well formed but not Active.
    NotActive,
    /// The row failed its body checks: it did not decode, is stamped for another owner, or names another realm.
    BodyCheck,
}

impl RealmConfirm {
    /// The refusal's reason for a log line (`None` for [`RealmConfirm::Active`]).
    #[must_use]
    pub fn refusal(self) -> Option<&'static str> {
        match self {
            Self::Active => None,
            Self::Absent => Some("no ProductRealm 0x03 row for the statement's realm"),
            Self::NotActive => Some("the ProductRealm 0x03 row is not Active"),
            Self::BodyCheck => Some("the ProductRealm 0x03 row failed its body checks"),
        }
    }
}

/// (S1.18 issuer wiring; nv-stx5's SEAM-03 conditions of 14 November 2026) Confirms the product realm `realm` (the ID
/// storage derived from its own verified bootstrap statement, never the agent's or a request's): exactly one exact get
/// of the System ProductRealm `0x03` row under that ID, in a read-only transaction under the `ClusterAccountLookup`
/// scope (its gate admits that get and refuses a range or another family). Nothing is created, defaulted or written:
/// an absent row, a row that is not Active and a row that fails its body checks are each answered as such, for the
/// caller to refuse.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not `ClusterAccountLookup`, before anything is read.
/// - The store's failure class (`MD_DEADLINE`, `MD_QUORUM_UNAVAILABLE`, ...): never an absent row.
pub async fn realm_confirm<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    realm: [u8; 16],
) -> Result<RealmConfirm, MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's condition 4) the same kernel-minted lookup scope as the account lookup, nothing wider
    if scope.purpose() != ScopePurpose::ClusterAccountLookup {
        return Err(violation());
    }
    let mut txn = authority.begin(scope, read_only(scope)).await?;
    // SEAM-03 INV-MD-02: (nv-stx5's condition 2) exactly one exact get of System 0x03, for the derived ID only
    let got = txn
        .get::<ProductRealmBody>(&ProductRealmKey { realm_id: realm })
        .await
        .map(|o| o.map(|v| v.record));
    let _ = txn.rollback().await;
    // SEAM-03 INV-MD-05: (nv-stx5's condition 3) a row fault is a refusal, never a store failure and never a default
    Ok(match got {
        Ok(None) => RealmConfirm::Absent,
        Ok(Some(r)) if r.realm_id.as_slice() != realm => RealmConfirm::BodyCheck,
        Ok(Some(r)) if r.state == REALM_ACTIVE => RealmConfirm::Active,
        Ok(Some(_)) => RealmConfirm::NotActive,
        Err(e) if RECORD_FAULTS.contains(&e.code()) => RealmConfirm::BodyCheck,
        Err(e) => return Err(e),
    })
}

/// The four reads of one lookup, in one snapshot.
async fn lookup_in<T: GuardedTxn>(
    txn: &mut T,
    realm: [u8; 16],
    login: &[u8],
) -> Result<Option<AccountFound>, MdError> {
    const OP: &str = "account_lookup";
    let got = txn
        .get::<ProductRealmBody>(&ProductRealmKey { realm_id: realm })
        .await
        .map(|o| o.map(|v| v.record));
    // a missing or disabled realm: no login in it (one realm per cluster, nv-stx7's ruling Q5)
    if !concealed(OP, "0x03", got)?.is_some_and(|r| r.state == REALM_ACTIVE) {
        return Ok(None);
    }
    let got = txn
        .get::<LoginNameEntry>(&LoginNameKey {
            realm_id: realm,
            login: login.to_vec(),
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(entry) = concealed(OP, "0x05", got)? else {
        return Ok(None);
    };
    // the body checks make these unreachable for a decoded row
    let (Some(principal), Some(credential), Ok(home)) = (
        id_of(&entry.principal_id, |a| PrincipalId::from_bytes(a).ok()),
        id_of(&entry.credential_id, |a| CredentialId::from_bytes(a).ok()),
        home_of(&entry.home_tenant_id),
    ) else {
        alarm(OP, "0x05", "ids");
        return Ok(None);
    };
    // SEAM-03 INV-MD-02: (nv-stx5's ruling Q1) the 0x04 and 0x25 reads are exact, under the home the 0x05 entry names
    let got = txn
        .get::<PrincipalRecord>(&PrincipalKey { home, principal })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(p) = concealed(OP, "0x04", got)? else {
        return Ok(None);
    };
    let got = txn
        .get::<LocalCredentialBody>(&LocalCredentialKey {
            home,
            principal,
            credential,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(c) = concealed(OP, "0x25", got)? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: (nv-stx5's ruling Q1) "none" unless 0x04.home == entry.home, 0x25.principal_id ==
    // entry.principal_id and 0x25.realm_id == realm (and 0x04 names the entry's principal)
    let reason = if p.home_tenant_id != entry.home_tenant_id {
        Some("0x04 home is not the entry's home")
    } else if p.principal_id != entry.principal_id {
        Some("0x04 principal is not the entry's")
    } else if c.principal_id != entry.principal_id || c.credential_id != entry.credential_id {
        Some("0x25 is not the entry's credential")
    } else if c.realm_id.as_slice() != realm {
        Some("0x25 realm is not the lookup's realm")
    } else {
        None
    };
    if let Some(r) = reason {
        alarm(OP, "chain", r);
        return Ok(None);
    }
    Ok(Some(AccountFound {
        credential: c,
        principal: p,
        home,
    }))
}

/// One session issue's input: the credential the agent verified, the principal's home from the lookup, the hash of the
/// token the agent minted, and what storage supplies (the session ID it minted for this issue, its catalog's cluster
/// and its qualified time). Its `Debug` prints neither the hash nor the session ID.
pub struct IssueRequest {
    pub realm: [u8; 16],
    pub principal: PrincipalId,
    pub credential: CredentialId,
    pub credential_generation: u64,
    pub home: Option<TenantId>,
    pub token_hash: [u8; 32],
    /// Minted by storage for this issue; it leaves storage only once committed (nv-stx's ruling Q4).
    pub session_id: CredentialId,
    pub cluster: ClusterId,
    /// Storage's qualified time, Unix ms (the lower bound: every deadline leans early).
    pub now_ms: u64,
}

impl fmt::Debug for IssueRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash, no session ID (nv-stx's ruling Q4)
        f.debug_struct("IssueRequest")
            .field("credential_generation", &self.credential_generation)
            .finish_non_exhaustive()
    }
}

/// What [`session_issue`] did.
#[derive(Clone, PartialEq, Eq)]
pub enum Issue {
    /// Committed: the Session `0x28` row written (its index with it).
    Issued(Box<ClusterSessionRecord>),
    /// Refused before anything was written (one answer for every cause).
    Refused,
    /// The commit conflicted (an existing `0x28` or `0x29`, or a concurrent writer): nothing of this issue is
    /// committed. The caller settles it with [`replay`].
    Conflict,
}

impl fmt::Debug for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the session row carries the access hash
        f.write_str(match self {
            Self::Issued(_) => "Issued",
            Self::Refused => "Refused",
            Self::Conflict => "Conflict",
        })
    }
}

/// The issue transaction's bounds: two inserts, both small.
fn issue_options(scope: &MetadataScope) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Pessimistic,
        max_mutations: 2,
        max_write_bytes: 8 * 1024,
        deadline: scope.deadline(),
    }
}

/// Issues one cluster session (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not a self-marked `ClusterSessionIssue`, before anything is read.
/// - `MD_AMBIGUOUS_COMMIT` (the outcome is unknown), and the store's failure class: never a refusal.
pub async fn session_issue<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    req: &IssueRequest,
) -> Result<Issue, MdError> {
    // SEAM-03 INV-MD-02: only the grant's issue scope writes a session, and its commit is self-marked
    let (ScopePurpose::ClusterSessionIssue, Some(commit)) =
        (scope.purpose(), scope.self_marked_commit().copied())
    else {
        return Err(violation());
    };
    let mut txn = authority.begin(scope, issue_options(scope)).await?;
    let session = match stage_issue(&mut txn, req, &commit).await {
        Ok(Some(session)) => session,
        Ok(None) => {
            let _ = txn.rollback().await;
            return Ok(Issue::Refused);
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    // SEAM-20 INV-ERR-13: the commit is self-marked (the scope's CommitId, which the 0x28 row records); an undetermined
    // one is MD_AMBIGUOUS_COMMIT, reconciled by that CommitId
    match txn.commit(None).await {
        Ok(_) => Ok(Issue::Issued(Box::new(session))),
        // SEAM-03 INV-MD-16: (nv-stx5's ruling Q3 (d)) an existing 0x28 or 0x29 refuses the insert, never overwritten
        Err(e) if e.code() == md::MD_CONFLICT => Ok(Issue::Conflict),
        Err(e) => Err(e),
    }
}

/// The issue's reads, checks and inserts: `Ok(Some(session))` when both rows are queued, `Ok(None)` for a refusal
/// (nothing queued), `Err` for a store failure.
async fn stage_issue<T: GuardedTxn>(
    txn: &mut T,
    req: &IssueRequest,
    commit: &CommitId,
) -> Result<Option<ClusterSessionRecord>, MdError> {
    const OP: &str = "session_issue";
    // SEAM-03 INV-MD-16: (SEAM-14 §3.4, nv-stx7's ruling Q2) the credential re-read for update in this transaction:
    // Active at the generation the agent verified, of this realm and principal; a change since the verify is the
    // generic failure (TOCTOU)
    let got = txn
        .get_for_update::<LocalCredentialBody>(&LocalCredentialKey {
            home: req.home,
            principal: req.principal,
            credential: req.credential,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(c) = concealed(OP, "0x25", got)? else {
        return Ok(None);
    };
    if c.state != CREDENTIAL_ACTIVE
        || c.generation != req.credential_generation
        || c.realm_id.as_slice() != req.realm
        || c.principal_id.as_slice() != req.principal.as_bytes()
    {
        return Ok(None);
    }
    // SEAM-03 INV-MD-05: (SEAM-14 §3.7) the principal Active, under the request's home; its state generation is the
    // session's
    let got = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: req.home,
            principal: req.principal,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(p) = concealed(OP, "0x04", got)? else {
        return Ok(None);
    };
    let home_bytes = req.home.map(|t| *t.as_bytes());
    let home_field = home_bytes.map_or_else(Vec::new, |b| b.to_vec());
    if p.state != PRINCIPAL_ACTIVE
        || p.principal_id.as_slice() != req.principal.as_bytes()
        || p.home_tenant_id != home_field
    {
        return Ok(None);
    }
    let expires = req.now_ms.saturating_add(MAX_CLUSTER_ACCESS_MS);
    let session = ClusterSessionRecord {
        session_id: req.session_id.as_bytes().to_vec(),
        principal_id: req.principal.as_bytes().to_vec(),
        home_tenant_id: home_field,
        cluster_id: req.cluster.as_bytes().to_vec(),
        realm_id: req.realm.to_vec(),
        provider_instance_id: Vec::new(),
        provider_generation: 0,
        // one factor, the password (SEAM-14 §3.6 FactorSet bit 1), AAL 1
        aal: 1,
        factors: 1,
        auth_time_ms: req.now_ms,
        principal_state_generation: p.state_generation,
        access_hash: req.token_hash.to_vec(),
        // access only (SEAM-14 §3.7, nv-stx7's ruling Q6): 60 min, idle = absolute = the access deadline, no refresh
        access_expires_at_ms: expires,
        refresh_hash: Vec::new(),
        refresh_seq: 0,
        prior_refresh: Vec::new(),
        idle_expires_at_ms: expires,
        absolute_expires_at_ms: expires,
        state: STATE_ACTIVE,
        revoke_reason: 0,
        restriction: 0,
        mapped_groups: Vec::new(),
        // nv-stx5's ruling (b): the issue scope's storage-minted CommitId; this row is the issue's reconcile row
        commit_id: commit.as_bytes().to_vec(),
    };
    let index = CredentialHashIndexRecord {
        credential_kind: u32::from(KIND_ACCESS_TOKEN),
        token_hash: req.token_hash.to_vec(),
        credential_id: session.session_id.clone(),
        principal_id: session.principal_id.clone(),
    };
    // SEAM-03 INV-MD-05: (nv-stx5's ruling Q3 (b)) the session names the locked 0x04's principal and home at its state
    // generation, and the index names that session: checked before anything is queued
    if check_session_chain(
        KIND_ACCESS_TOKEN,
        &req.token_hash,
        &index,
        req.session_id.as_bytes(),
        &session,
        home_bytes.as_ref(),
        &p,
    )
    .is_err()
    {
        alarm(OP, "chain", "the staged session does not bind");
        return Ok(None);
    }
    // SEAM-03 INV-MD-16: (nv-stx5's ruling Q3 (a), (d)) inserts if absent, never overwrites
    if !insert_session(txn, req.session_id, &session, commit)? {
        return Ok(None);
    }
    txn.put_if_revision(
        &CredentialHashIndexKey {
            credential_kind: KIND_ACCESS_TOKEN,
            token_hash: req.token_hash,
        },
        &index,
        None,
    )?;
    Ok(Some(session))
}

/// Queues the Session `0x28` insert, only if the row records `commit` (the issue scope's CommitId): `Ok(false)`, with
/// nothing queued, for a row with no commit identity or another one.
fn insert_session<T: GuardedTxn>(
    txn: &mut T,
    session_id: CredentialId,
    session: &ClusterSessionRecord,
    commit: &CommitId,
) -> Result<bool, MdError> {
    // SEAM-03 INV-MD-16: (nv-stx5's ruling (b)) the 0x28 row is the issue's reconcile row: it names exactly the
    // CommitId the commit is self-marked with, or it is not written
    if !session.records_commit(commit) {
        alarm(
            "session_issue",
            "0x28",
            "the session does not record the issue's CommitId",
        );
        return Ok(false);
    }
    txn.put_if_revision(&ClusterSessionKey { session_id }, session, None)?;
    Ok(true)
}

/// Settles an [`Issue::Conflict`] (nv-stx's ruling Q4: a retry under the same idempotency key replays the stored ID,
/// never a second mint). The idempotency key is the token hash: under a `ClusterSessionRead` scope (a kernel-minted read
/// grant, `MetadataScope::for_cluster_session_read`), the session the hash already indexes is read with
/// `cluster_session::resolve`; it is replayed only if it is this request's principal's, in this realm, Active and bound
/// (the resolve's chain check). Anything else is `None`, a refusal.
///
/// # Errors
/// The store's failure class, and `resolve`'s scope refusal.
pub async fn replay<A: MetadataAuthority>(
    authority: &A,
    read_scope: &MetadataScope,
    req: &IssueRequest,
) -> Result<Option<ClusterSessionRecord>, MdError> {
    let found =
        crate::cluster_session::resolve(authority, read_scope, Some(req.cluster), &req.token_hash)
            .await?;
    Ok(found.and_then(|f| {
        let s = f.session;
        (s.principal_id.as_slice() == req.principal.as_bytes()
            && s.realm_id.as_slice() == req.realm
            && s.cluster_id.as_slice() == req.cluster.as_bytes()
            && s.state == STATE_ACTIVE)
            .then_some(s)
    }))
}

/// One logout's input: the hash of the access token the agent's verify just accepted (the `0x29` key), that verify's
/// session ID, and storage's qualified time. Its `Debug` prints neither the hash nor the session ID.
pub struct RevokeRequest {
    /// SHA-256 of the presented access token: the `0x29` index key, never the token.
    pub token_hash: [u8; 32],
    /// The session the agent's verify resolved for that token: the only session this request may revoke.
    pub session_id: CredentialId,
    /// Storage's qualified time, Unix ms (the lower bound).
    pub now_ms: u64,
}

impl fmt::Debug for RevokeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: never the token hash (an index key and a credential)
        f.debug_struct("RevokeRequest").finish_non_exhaustive()
    }
}

/// What [`session_revoke`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revoke {
    /// This request's compare-and-set committed: the row is Revoked (Logout). The only outcome the caller audits.
    Revoked,
    /// The row was already Revoked (Logout) under an index naming this session: nothing written (a concurrent logout's
    /// loser, or a resend). Never audited.
    AlreadyRevoked,
    /// The commit's outcome was unknown and a re-read found the row Revoked (Logout): the revoke may have been this
    /// request's, so it may be unaudited. Answered as [`Revoke::AlreadyRevoked`], never audited (no double audit, and
    /// no acknowledgement without one).
    RevokedUnconfirmed,
    /// Refused with nothing written, one answer for every cause (module docs, "Session revoke").
    Refused,
}

/// The revoke transaction's bounds: one compare-and-set of one small row.
fn revoke_options(scope: &MetadataScope) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Pessimistic,
        max_mutations: 1,
        max_write_bytes: 8 * 1024,
        deadline: scope.deadline(),
    }
}

/// Revokes one cluster session for its logout (module docs, "Session revoke").
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not a self-marked `ClusterSessionRevoke`, before anything is read.
/// - An ambiguous commit whose re-read finds the row still Active is `MD_AMBIGUOUS_COMMIT`; a conflict whose re-read
///   finds it still Active is `MD_CONFLICT`; and the store's failure class: never a refusal.
pub async fn session_revoke<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    req: &RevokeRequest,
) -> Result<Revoke, MdError> {
    // SEAM-03 INV-MD-02: only the grant's revoke scope writes a revocation, and its commit is self-marked
    if scope.purpose() != ScopePurpose::ClusterSessionRevoke || scope.self_marked_commit().is_none()
    {
        return Err(violation());
    }
    let mut txn = authority.begin(scope, revoke_options(scope)).await?;
    match stage_revoke(&mut txn, req).await {
        Ok(Staged::Queued) => {}
        Ok(Staged::Done(outcome)) => {
            let _ = txn.rollback().await;
            return Ok(outcome);
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    }
    match txn.commit(None).await {
        Ok(_) => Ok(Revoke::Revoked),
        // SEAM-03 INV-MD-16: (nv-stx5's condition 1) no commit identity is written for a revoke: an undetermined or
        // conflicting commit is settled by the row's state, read again
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
            if settle(authority, scope, req).await? {
                Ok(Revoke::RevokedUnconfirmed)
            } else {
                Err(e)
            }
        }
        // a concurrent writer committed first: a logout that won is this request's AlreadyRevoked
        Err(e) if e.code() == md::MD_CONFLICT => {
            if settle(authority, scope, req).await? {
                Ok(Revoke::AlreadyRevoked)
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

/// What the revoke's reads decided.
enum Staged {
    /// The compare-and-set is queued.
    Queued,
    /// Decided with nothing queued.
    Done(Revoke),
}

/// Whether `index` and `session` are the presented hash's and the caller's session, bound to each other.
fn binds(req: &RevokeRequest, index: &CredentialHashIndexRecord, s: &ClusterSessionRecord) -> bool {
    index.credential_kind == u32::from(KIND_ACCESS_TOKEN)
        && index.token_hash.as_slice() == req.token_hash
        && index.credential_id.as_slice() == req.session_id.as_bytes()
        && s.session_id.as_slice() == req.session_id.as_bytes()
        && s.access_hash.as_slice() == req.token_hash
        && s.principal_id == index.principal_id
}

/// The index row of `req`'s hash and the session row it names (for update when `lock`), `None` for a miss (concealed
/// faults included) or an index naming another session than the caller's.
async fn read_pair<T: GuardedTxn>(
    txn: &mut T,
    req: &RevokeRequest,
    lock: bool,
) -> Result<Option<(CredentialHashIndexRecord, Versioned<ClusterSessionRecord>)>, MdError> {
    const OP: &str = "session_revoke";
    let got = txn
        .get::<CredentialHashIndexRecord>(&CredentialHashIndexKey {
            credential_kind: KIND_ACCESS_TOKEN,
            token_hash: req.token_hash,
        })
        .await
        .map(|o| o.map(|v| v.record));
    let Some(index) = concealed(OP, "0x29", got)? else {
        return Ok(None);
    };
    // SEAM-14 INV-AUZ-49: (nv-stx5's condition 4) the session ID comes only from the verified caller; an index naming
    // another session is refused before that session is read
    if index.credential_id.as_slice() != req.session_id.as_bytes() {
        return Ok(None);
    }
    let key = ClusterSessionKey {
        session_id: req.session_id,
    };
    // SEAM-03 INV-MD-16: (nv-stx5's condition 2) the row read for update in the index's transaction, so a racing issue,
    // refresh or second revoke conflicts rather than interleaves
    let got = if lock {
        txn.get_for_update::<ClusterSessionRecord>(&key).await
    } else {
        txn.get::<ClusterSessionRecord>(&key).await
    };
    let Some(session) = concealed(OP, "0x28", got)? else {
        return Ok(None);
    };
    Ok(Some((index, session)))
}

/// The revoke's reads, checks and compare-and-set.
async fn stage_revoke<T: GuardedTxn>(txn: &mut T, req: &RevokeRequest) -> Result<Staged, MdError> {
    let Some((
        index,
        Versioned {
            record: s,
            revision,
        },
    )) = read_pair(txn, req, true).await?
    else {
        return Ok(Staged::Done(Revoke::Refused));
    };
    if !binds(req, &index, &s) {
        alarm(
            "session_revoke",
            "chain",
            "the session does not bind to its index",
        );
        return Ok(Staged::Done(Revoke::Refused));
    }
    // §6 (SEAM-14; nv-stx7's condition 2): a row already revoked by a logout is the loser's answer, nothing written; any
    // other non-Active row (another reason, Expired) is never overwritten and its reason never replaced
    if s.state == STATE_REVOKED && s.revoke_reason == REVOKE_LOGOUT {
        return Ok(Staged::Done(Revoke::AlreadyRevoked));
    }
    if s.state != STATE_ACTIVE
        || s.revoke_reason != 0
        || req.now_ms >= s.access_expires_at_ms
        || req.now_ms >= s.idle_expires_at_ms
        || req.now_ms >= s.absolute_expires_at_ms
    {
        return Ok(Staged::Done(Revoke::Refused));
    }
    // SEAM-03 INV-MD-16: (nv-stx5's condition 1, nv-stx7's condition 2) exactly Active -> Revoked (Logout), every other
    // field as read: field 24 stays the issue's commit identity; the 0x29 index row is kept
    let revoked = ClusterSessionRecord {
        state: STATE_REVOKED,
        revoke_reason: REVOKE_LOGOUT,
        ..s
    };
    txn.put_if_revision(
        &ClusterSessionKey {
            session_id: req.session_id,
        },
        &revoked,
        Some(revision),
    )?;
    Ok(Staged::Queued)
}

/// Whether the row of `req` now reads Revoked (Logout) under an index naming the caller's session: a fresh read-only
/// transaction under the same scope (its gate admits the two point gets).
///
/// # Errors
/// The store's failure class.
async fn settle<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    req: &RevokeRequest,
) -> Result<bool, MdError> {
    let mut txn = authority.begin(scope, read_only(scope)).await?;
    let got = read_pair(&mut txn, req, false).await;
    let _ = txn.rollback().await;
    Ok(got?.is_some_and(|(index, v)| {
        binds(req, &index, &v.record)
            && v.record.state == STATE_REVOKED
            && v.record.revoke_reason == REVOKE_LOGOUT
    }))
}

#[cfg(test)]
#[path = "cluster_issue_tests.rs"]
mod tests;
