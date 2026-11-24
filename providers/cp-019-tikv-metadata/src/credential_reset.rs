//! S4.10 P2 part (a): the store half of SEAM-14 §3.4 "Administrative reset" (the XO's rulings of 23 November 2026 and
//! nv-stx7's SEAM-14 conditions (a1)-(a3)): [`issue`] writes one single-use, expiring CredentialReset `0x27` for one
//! tenant principal, and [`redeem`] consumes it and sets that principal's password, the store step behind SEAM-14's
//! `ChangeProof::Reset`. Each runs under its own self-marked scope of the target's home tenant, which names the target
//! (P2 (b), nv-stx7's condition M2): [`issue`] only under `CredentialResetIssue` (purpose 62, from the kernel-minted
//! grant of the super-admin route), [`redeem`] only under `CredentialReset` (purpose 61); each refuses the other's
//! scope before anything is read, and the gate refuses the other's writes. Nothing here knows a session.
//!
//! - **Issue authority** (P2 (b)). The issue decides its actor on the System rows it LOCKS (`decide`, then the grounds
//!   re-checked on the rows: the actor Active at its session's generation with an Active System `system.super-admin`
//!   binding of its own), answers a replayed key from its AdminIdempotency `0x0B` record, and commits the `0x27` row with
//!   that record and its T2 event in the System administrative stream, as `tenant_admin::create_tenant` does.
//!
//! - **Token.** Never seen here: the caller passes its SHA-256 ([`TokenHash`]), stored as `secret_hash` and compared in
//!   constant time ([`TokenHash::ct_eq`]). Neither the hash, the verifier nor the login name is ever logged.
//! - **Two kinds, one redeem path** (nv-stx7's condition (a2)). An issue naming a login is a FIRST credential: refused
//!   if the target has any LocalCredential `0x25` row or the login's PrincipalByLoginName `0x05` row exists (condition
//!   (a1)); its `credential_id` is the caller's fresh one. An issue naming none resets the target's one Active `0x25`:
//!   refused unless exactly one exists. The redeem reads which kind the `0x27` row is: a first credential inserts `0x25`
//!   at generation 1 and `0x05` (insert-if-absent, so a name taken since the issue, or by a racing redeem, refuses the
//!   commit: condition (a1)); a reset sets the new verifier on the `0x25` row by compare-and-set and bumps its
//!   generation. Both move the `0x27` row Outstanding -> Consumed by compare-and-set at the revision read (single use),
//!   in the same transaction.
//! - **One live reset per target** (P2 (b), the XO's MED2 fix). An issue moves every other Outstanding `0x27` row of
//!   the same target (read over its tenant's `0x27` prefix at the `0x04` lock's timestamp, P2 (c):
//!   `GuardedTxn::issue_tenant_resets_locked`) to Superseded by compare-and-set at the revision read, in its own
//!   transaction, so an earlier token (a first credential's included, which is keyed by its own fresh credential, and one
//!   a concurrent issue committed before this issue's lock) is refused at redeem like a consumed one. A reset of the
//!   same credential is replaced in place, as before.
//! - **Serialisation** (review HIGH). Both calls lock the target's Principal `0x04` row first; the redeem's "no
//!   credential yet" check then reads the target's `0x25` prefix at that lock's timestamp
//!   (`GuardedTxn::reset_target_credentials_locked`), so of two first-credential redeems for one target under
//!   different names the second sees the first's credential and is refused.
//! - **One refusal.** Every redeem failure before the commit (no row, a row that fails its checks, another target, a
//!   consumed or expired reset, a wrong token, an inactive principal, a stale credential, a taken name) is one
//!   [`Redeem::Refused`] with nothing written, so an unknown and an expired token answer alike. A lost race is
//!   [`Redeem::Conflict`], nothing committed.
//! - **Commit identity.** Self-marked: the `0x27` row records the issuing CommitId and, when consumed, the redeeming
//!   one, so an `MD_AMBIGUOUS_COMMIT` is settled by re-reading that row.
//!
//! - **Sessions** (P2 (c), nv-stx7's M1). A redeem of a reset of an existing credential also advances the target's
//!   `0x04` `state_generation` by compare-and-set at the revision locked: every cluster session binds the generation it
//!   was issued at and is refused at its next use once it moves (SEAM-14 §3.4 "revokes every session"), and the
//!   owner-only checks compare it by equality. A first credential has no session to revoke and leaves it.
//! - **Audit** (P2 (c)). A redeem's `auz.credential_reset.redeemed` event goes to the SYSTEM's T2 stream beside the
//!   issue's, in the redeem's own transaction, under the System audit scope joined to it
//!   (`MetadataScope::for_admin_audit`): no redeem commits without its event.

use core::fmt;

use nv_stx_auth::local::{LoginName, PhcString};
use nv_stx_auth::token::TokenHash;
use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, reset_issuer};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, CredentialResetKey, GuardedTxn,
    LocalCredentialKey, LoginNameKey, MdError, MetadataAuthority, MetadataScope, PrincipalKey,
    ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::credential_reset::{
    CredentialReset, MAX_RESET_TTL_MS, RESET_CONSUMED, RESET_OUTSTANDING, RESET_SUPERSEDED,
};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry,
};
use nv_stx_metadata::records::tenant_create::ROOT_KIND_LOCAL_USER;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId, RealmId, TenantId};

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::cluster_issue::{RECORD_FAULTS, concealed};
use crate::namespace_profile::ProfileIdempotency;
use crate::scope_limits::{locked_system_facts, system_rows_unread};
use crate::system_authz::SystemAuthzFacts;
use crate::tenant_admin::own_super_admin;

/// What one issue writes. The target and its tenant are the scope's.
pub struct IssueRequest<'a> {
    /// The product realm of the credential and its `0x05` row.
    pub realm: RealmId,
    /// A fresh CredentialId (kernel-minted), used only for a first credential.
    pub fresh_credential: CredentialId,
    /// `Some`: a first credential with this canonical login name; `None`: a reset of the existing credential.
    pub login: Option<&'a LoginName>,
    /// SHA-256 of the token text.
    pub token_hash: TokenHash,
    /// Storage's qualified time, ms since the epoch.
    pub now_ms: u64,
    /// The reset's lifetime, 1 ms..=24 h.
    pub ttl_ms: u64,
}

/// Why an issue was refused, with nothing written (the issuer is an administrator; the route chooses the rendering).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueRefusal {
    /// `ttl_ms` outside 1 ms..=24 h, or no lifetime left before `u64::MAX`.
    Lifetime,
    /// The target is absent, not Active, not a local user or not homed in the scope's tenant.
    Principal,
    /// A first credential was asked for a target that has one (condition (a2)).
    HasCredential,
    /// A reset was asked for a target without exactly one Active credential (condition (a2)).
    NoCredential,
    /// The login name is taken in the realm (condition (a1)).
    LoginTaken,
}

/// What the audit closure is told of an issue (never the token or its hash).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssueAudit {
    /// The reset's credential.
    pub credential: CredentialId,
    /// The target principal.
    pub target: PrincipalId,
    /// The issuing actor.
    pub issued_by: PrincipalId,
    /// When the reset expires.
    pub expires_at_ms: u64,
    /// `true`: a first credential (a login name was named).
    pub first_credential: bool,
}

/// What [`issue`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issue {
    /// Committed: the `0x27` row of `credential`, Outstanding until `expires_at_ms`, with its T2 event at `audit_seq`.
    Issued {
        credential: CredentialId,
        expires_at_ms: u64,
        audit_seq: u64,
        audit_event_id: [u8; 16],
    },
    /// A replay of a committed issue under the same key and digest: nothing written now, and no token (none is stored).
    Replayed {
        credential: CredentialId,
        audit_seq: u64,
        audit_event_id: [u8; 16],
    },
    /// Refused before anything was written.
    Refused(IssueRefusal),
    /// The commit conflicted (a concurrent issue or redeem of the same credential): nothing committed.
    Conflict,
}

/// What one redeem presents. The target and its tenant are the scope's.
pub struct RedeemRequest<'a> {
    /// The reset's credential (the token's locator).
    pub credential: CredentialId,
    /// SHA-256 of the presented token text.
    pub token_hash: TokenHash,
    /// The new Argon2id verifier (already hashed under the policy).
    pub verifier: &'a PhcString,
    /// Storage's qualified time, ms since the epoch.
    pub now_ms: u64,
}

/// What [`redeem`] did.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Redeem {
    /// Committed: the credential's new generation (1 for a first credential).
    Redeemed {
        credential: CredentialId,
        generation: u64,
    },
    /// Refused before anything was written (one answer for every cause).
    Refused,
    /// The commit conflicted (a racing redeem of the same reset, or of the same login name): nothing committed.
    Conflict,
}

impl fmt::Debug for Redeem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Redeemed { .. } => "Redeemed",
            Self::Refused => "Refused",
            Self::Conflict => "Conflict",
        })
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// The scope's tenant, target and CommitId: only a self-marked scope of `purpose` of a tenant with a target.
fn reset_scope(
    scope: &MetadataScope,
    purpose: ScopePurpose,
) -> Result<(TenantId, PrincipalId, CommitId), MdError> {
    // SEAM-03 INV-MD-02: (P2 (b), nv-stx7's condition M2) the issue's scope never redeems and the redeem's never
    // issues; each commit is self-marked
    match (
        scope.purpose(),
        scope.tenant_id(),
        scope.target_user(),
        scope.self_marked_commit(),
    ) {
        (p, Some(t), Some(u), Some(c)) if p == purpose => Ok((t, u, *c)),
        _ => Err(violation()),
    }
}

/// The target's `0x04` row read for update: present, Active, a local user, homed in `tenant`.
async fn active_target<T: GuardedTxn>(
    txn: &mut T,
    op: &'static str,
    tenant: TenantId,
    target: PrincipalId,
) -> Result<bool, MdError> {
    let got = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: target,
        })
        .await
        .map(|o| o.map(|v| v.record));
    Ok(concealed(op, "0x04", got)?.is_some_and(|p| {
        p.state == PRINCIPAL_ACTIVE
            && p.kind == ROOT_KIND_LOCAL_USER
            && p.principal_id.as_slice() == target.as_bytes()
            && p.home_tenant_id.as_slice() == tenant.as_bytes()
    }))
}

/// The issue's view of the target's `0x25` rows (at most two: the conditions need only "none" or "exactly one").
async fn target_credentials<T: GuardedTxn>(
    txn: &mut T,
) -> Result<Vec<(LocalCredentialKey, LocalCredentialBody)>, MdError> {
    // SEAM-03 INV-MD-16: (P2 (c), nv-stx7's L2 of #4100) read at the lock timestamp of the caller's 0x04 lock, not the
    // start timestamp, so the issue's preconditions see a credential a redeem committed before that lock
    let rows = txn.reset_target_credentials_locked(2).await?;
    Ok(rows.into_iter().map(|(k, v)| (k, v.record)).collect())
}

/// Whether `login` is free in `realm` (its `0x05` row absent; a row that fails its checks is taken, never free).
async fn login_free<T: GuardedTxn>(
    txn: &mut T,
    realm: RealmId,
    login: &[u8],
) -> Result<bool, MdError> {
    let key = LoginNameKey {
        realm_id: *realm.as_bytes(),
        login: login.to_vec(),
    };
    match txn.get::<LoginNameEntry>(&key).await {
        Ok(found) => Ok(found.is_none()),
        // SEAM-03 INV-MD-05: a foreign or malformed 0x05 row still holds its name (and raises the alarm)
        Err(e) if RECORD_FAULTS.contains(&e.code()) => {
            concealed("credential_reset", "0x05", Err::<Option<()>, _>(e))?;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Issues one reset for the scope's target (module docs). `decide` is the caller's SEAM-14 decision over the System
/// facts this transaction read and LOCKED (`Ok(())` to allow, or the code to refuse with); `audit` builds the issue's
/// T2 event and names its SEAM-18 event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not a self-marked `CredentialResetIssue` scope of `idem.actor` (a redeem
///   scope included), `ERR_MALFORMED_MESSAGE` for a `principal_state_generation` of 0; both before anything is read.
/// - `AUZ_DENIED` (no system-home `0x04` for the actor, or the grounds are not on the locked rows), `decide`'s code,
///   `AUZ_DEPENDENCY_UNAVAILABLE` (or `MD_QUORUM_UNAVAILABLE`) when the System rows were not read whole;
///   `ERR_IDEMPOTENCY_KEY_REUSED`; `TEL_AUDIT_RESERVE_FULL` or the audit closure's refusal. Nothing written.
/// - `MD_AMBIGUOUS_COMMIT` (settled by re-reading the `0x27` row: its `commit_id` is the scope's), and the store's
///   failure class.
pub async fn issue<A, D, F>(
    authority: &A,
    scope: &MetadataScope,
    req: &IssueRequest<'_>,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<Issue, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&IssueAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let (tenant, target, commit) = reset_scope(scope, ScopePurpose::CredentialResetIssue)?;
    // SEAM-03 INV-MD-02: the scope's actor is the dispatch's, the one the decision and the 0x0B record name
    if reset_issuer(scope) != Some(idem.actor) {
        return Err(violation());
    }
    // SEAM-14 INV-AUZ-62: the decision needs the generation the session was verified at; 0 names none
    if idem.principal_state_generation == 0 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    // a reset expires (SEAM-14 §3.4 "Administrative reset"): default 1 h, at most 24 h
    let expires = req.now_ms.checked_add(req.ttl_ms);
    let Some(expires_at_ms) = expires.filter(|_| (1..=MAX_RESET_TTL_MS).contains(&req.ttl_ms))
    else {
        return Ok(Issue::Refused(IssueRefusal::Lifetime));
    };
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let at = IssueAt {
        tenant,
        target,
        commit,
        expires_at_ms,
    };
    let staged = stage_authorised(&mut txn, scope, req, &at, idem, decide, audit).await;
    let issued = match staged {
        Ok(Ok(i @ Issue::Issued { .. })) => i,
        // a replay wrote nothing: the transaction is let go
        Ok(Ok(other)) => {
            let _ = txn.rollback().await;
            return Ok(other);
        }
        Ok(Err(why)) => {
            let _ = txn.rollback().await;
            return Ok(Issue::Refused(why));
        }
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    match txn.commit(None).await {
        Ok(_) => Ok(issued),
        Err(e) if e.code() == md::MD_CONFLICT => Ok(Issue::Conflict),
        Err(e) => Err(e),
    }
}

/// What one issue writes besides its request: the scope's tenant, target and CommitId, and the reset's expiry.
#[derive(Clone, Copy)]
struct IssueAt {
    tenant: TenantId,
    target: PrincipalId,
    commit: CommitId,
    expires_at_ms: u64,
}

/// The issue's decision, replay check, reset, T2 event and `0x0B` record, staged in `txn` (module docs).
#[allow(clippy::too_many_arguments)]
async fn stage_authorised<T, D, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: &IssueRequest<'_>,
    at: &IssueAt,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<Result<Issue, IssueRefusal>, MdError>
where
    T: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode>,
    F: FnOnce(&IssueAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let actor = idem.actor;
    // (1) SEAM-14 INV-AUZ-17: the actor's standing first, on the System rows this transaction LOCKS
    let facts = locked_system_facts(txn, actor)
        .await
        .map_err(system_rows_unread)?;
    let Some(principal) = facts.principal.as_ref() else {
        tracing::info!("credential reset issue refused: the actor has no system-home principal");
        return Err(refuse(auz::AUZ_DENIED));
    };
    decide(&facts).map_err(|code| {
        tracing::info!(code = %code, "credential reset issue: the system decision refused the actor");
        refuse(code)
    })?;
    // SEAM-14 INV-AUZ-17: the grounds stand on the locked rows themselves, whatever the decision says
    let stands = principal.record.state == PRINCIPAL_ACTIVE
        && principal.record.state_generation == idem.principal_state_generation
        && facts
            .bindings
            .iter()
            .any(|v| own_super_admin(&v.record, actor));
    if !stands {
        tracing::warn!(
            "credential reset issue refused: the decision's grounds are not on the locked rows"
        );
        return Err(refuse(auz::AUZ_DENIED));
    }
    // (2) SEAM-20 INV-ERR-24: the key's first outcome, or a changed request refused, before anything is written
    let idem_key = AdminIdempotencyKey {
        actor_id: *actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&idem_key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Ok(credential), Ok(audit_event_id), true) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .map_err(|_| ())
                .and_then(|b| CredentialId::from_bytes(b).map_err(|_| ())),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(Ok(Issue::Replayed {
            credential,
            audit_seq: r.audit_commit_order,
            audit_event_id,
        }));
    }
    // (3) the reset itself: a refusal writes nothing
    let credential = match stage_issue(txn, req, at, actor).await? {
        Ok(c) => c,
        Err(why) => return Ok(Err(why)),
    };
    // (4) SEAM-18 INV-TEL-02: the issue's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let (draft, audit_event_id) = audit(&IssueAudit {
        credential,
        target: at.target,
        issued_by: actor,
        expires_at_ms: at.expires_at_ms,
        first_credential: req.login.is_some(),
    })?;
    let pos = append_admin_audit(txn, scope, draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, inserted if absent in the same transaction; it names the credential,
    // never the token (SEAM-14 INV-AUZ-42: none is stored for a replay)
    txn.put_if_revision(
        &idem_key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: None,
            commit_id: at.commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(pos.partition),
            audit_commit_order: pos.seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: credential.as_bytes().to_vec(),
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok(Ok(Issue::Issued {
        credential,
        expires_at_ms: at.expires_at_ms,
        audit_seq: pos.seq,
        audit_event_id,
    }))
}

async fn stage_issue<T: GuardedTxn>(
    txn: &mut T,
    req: &IssueRequest<'_>,
    at: &IssueAt,
    issued_by: PrincipalId,
) -> Result<Result<CredentialId, IssueRefusal>, MdError> {
    let IssueAt {
        tenant,
        target,
        commit,
        expires_at_ms,
    } = *at;
    if !active_target(txn, "credential_reset_issue", tenant, target).await? {
        return Ok(Err(IssueRefusal::Principal));
    }
    let existing = target_credentials(txn).await?;
    let credential = match req.login {
        // SEAM-03 INV-MD-16: (SEAM-14 §3.4, nv-stx7's conditions (a1), (a2)) a first credential only for a target with
        // none, under a free name
        Some(login) => {
            if !existing.is_empty() {
                return Ok(Err(IssueRefusal::HasCredential));
            }
            if !login_free(txn, req.realm, login.as_str().as_bytes()).await? {
                return Ok(Err(IssueRefusal::LoginTaken));
            }
            req.fresh_credential
        }
        // (a2): a reset of the target's one Active credential in this realm
        None => match existing.as_slice() {
            [(k, c)]
                if c.state == CREDENTIAL_ACTIVE
                    && c.realm_id.as_slice() == req.realm.as_bytes() =>
            {
                k.credential
            }
            _ => return Ok(Err(IssueRefusal::NoCredential)),
        },
    };
    let key = CredentialResetKey {
        home: tenant,
        credential,
    };
    // a newer reset of the same credential supersedes an earlier one (consumed, expired or outstanding) at the revision
    // read; a row that fails its checks reads as absent and is never overwritten (the insert-if-absent conflicts)
    let got = txn.get_for_update::<CredentialReset>(&key).await;
    let got = concealed("credential_reset_issue", "0x27", got)?;
    // a reset of another principal under the same credential ID is never superseded
    if got
        .as_ref()
        .is_some_and(|v| v.record.target_principal_id.as_slice() != target.as_bytes())
    {
        return Ok(Err(IssueRefusal::Principal));
    }
    let prior = got.map(|v| v.revision);
    // (the XO's MED2 fix) one live reset per target: every other Outstanding reset of it is superseded here, read at the
    // lock timestamp of `active_target`'s 0x04 lock above (nv-stx7's M1 of #4117)
    supersede_earlier(txn, tenant, target, credential, commit).await?;
    let body = CredentialReset {
        credential_id: credential.as_bytes().to_vec(),
        target_principal_id: target.as_bytes().to_vec(),
        home_tenant_id: tenant.as_bytes().to_vec(),
        issued_by: issued_by.as_bytes().to_vec(),
        issued_at_ms: req.now_ms,
        expires_at_ms,
        // SEAM-14 INV-AUZ-42: only the token's hash is stored
        secret_hash: req.token_hash.as_bytes().to_vec(),
        single_use: true,
        realm_id: req.realm.as_bytes().to_vec(),
        login_name: req.login.map(|l| l.as_str().to_owned()).unwrap_or_default(),
        state: RESET_OUTSTANDING,
        commit_id: commit.as_bytes().to_vec(),
        consumed_commit_id: Vec::new(),
    };
    txn.put_if_revision(&key, &body, prior)?;
    Ok(Ok(credential))
}

/// The rows of the tenant's `0x27` prefix one page of [`supersede_earlier`] reads.
const RESET_PAGE: u32 = 64;

/// (P2 (b), the XO's MED2 fix) Moves every Outstanding `0x27` reset of `target` under `tenant` other than the one of
/// `keep` (the issue's own, replaced in place by the caller) to Superseded, naming `commit`, each by compare-and-set at
/// the revision read: a concurrent redeem or issue of one of them conflicts the commit. Rows of other principals are
/// read (the tenant's prefix is the only index) and never written; the gate refuses a write of one.
///
/// (P2 (c), nv-stx7's M1 of #4117) The prefix is read at the LOCK timestamp of the caller's `0x04` lock
/// ([`GuardedTxn::issue_tenant_resets_locked`]), never the start timestamp: two first-credential issues for one target
/// write different `0x27` keys, so only this read lets the second see, and supersede, the first's committed reset.
///
/// # Errors
/// The scan's (a row that fails its checks included: never skipped, so no live reset is missed) and the store's.
async fn supersede_earlier<T: GuardedTxn>(
    txn: &mut T,
    tenant: TenantId,
    target: PrincipalId,
    keep: CredentialId,
    commit: CommitId,
) -> Result<(), MdError> {
    let mut after: Option<CredentialResetKey> = None;
    loop {
        // SEAM-03 INV-MD-16: (nv-stx7's M1 of #4117) at the 0x04 lock's timestamp, so a racing issue's reset is seen
        let rows = txn.issue_tenant_resets_locked(after, RESET_PAGE).await?;
        for (k, v) in &rows {
            let r = &v.record;
            let live_earlier = k.credential != keep
                && r.state == RESET_OUTSTANDING
                && r.target_principal_id.as_slice() == target.as_bytes()
                && r.home_tenant_id.as_slice() == tenant.as_bytes();
            if !live_earlier {
                continue;
            }
            let superseded = CredentialReset {
                state: RESET_SUPERSEDED,
                consumed_commit_id: commit.as_bytes().to_vec(),
                ..r.clone()
            };
            txn.put_if_revision(k, &superseded, Some(v.revision))?;
        }
        let full = u32::try_from(rows.len()).is_ok_and(|n| n >= RESET_PAGE);
        match rows.last() {
            Some((k, _)) if full => after = Some(*k),
            _ => return Ok(()),
        }
    }
}

/// What the redeem's audit closure is told of a redeem (never the token, its hash or the verifier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedeemAudit {
    /// The redeemed reset's credential.
    pub credential: CredentialId,
    /// The target principal (the event's actor: the token holder proved to be it).
    pub target: PrincipalId,
    /// The target's home tenant.
    pub tenant: TenantId,
    /// The credential's generation after the redeem (1 for a first credential).
    pub generation: u64,
    /// `true`: a first credential.
    pub first_credential: bool,
}

/// Redeems one reset for the scope's target, setting its password to `req.verifier` (module docs). `audit` builds the
/// redeem's System T2 event and names its SEAM-18 event ID; it runs only once every write is queued.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` for a scope that is not a self-marked `CredentialReset` scope, before anything is read.
/// - `TEL_AUDIT_RESERVE_FULL` or the audit closure's refusal: nothing commits.
/// - `MD_AMBIGUOUS_COMMIT` (settled by re-reading the `0x27` row: Consumed with `consumed_commit_id` the scope's), and
///   the store's failure class: never a refusal.
pub async fn redeem<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: &RedeemRequest<'_>,
    audit: F,
) -> Result<Redeem, MdError>
where
    A: MetadataAuthority,
    F: FnOnce(&RedeemAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let (tenant, target, commit) = reset_scope(scope, ScopePurpose::CredentialReset)?;
    // SEAM-18 INV-TEL-02: (P2 (c)) the redeem's event in the System T2 stream, in this transaction (two scopes, one
    // transaction: the System audit scope of this redeem's own CommitId, joined before any audit row is read)
    let audit_scope = MetadataScope::for_admin_audit(scope)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    if let Err(e) = txn.join_admin_audit(&audit_scope) {
        let _ = txn.rollback().await;
        return Err(e);
    }
    let staged = match stage_redeem(&mut txn, req, tenant, target, commit).await {
        Ok(Some((generation, first_credential))) => {
            let event = RedeemAudit {
                credential: req.credential,
                target,
                tenant,
                generation,
                first_credential,
            };
            match audit(&event) {
                Ok((draft, _)) => append_admin_audit(&mut txn, &audit_scope, draft)
                    .await
                    .map(|pos| Some((generation, pos.seq))),
                Err(e) => Err(e),
            }
        }
        other => other.map(|_| None),
    };
    match staged {
        Ok(Some((generation, audit_seq))) => match txn.commit(None).await {
            Ok(_) => {
                tracing::info!(
                    audit.seq = audit_seq,
                    "credential reset redeemed with its T2 audit event"
                );
                Ok(Redeem::Redeemed {
                    credential: req.credential,
                    generation,
                })
            }
            // SEAM-03 INV-MD-16: (nv-stx7's condition (a1)) a racing redeem of the same reset or the same name
            Err(e) if e.code() == md::MD_CONFLICT => Ok(Redeem::Conflict),
            Err(e) => Err(e),
        },
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(Redeem::Refused)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The redeem's reads, checks and writes: `Ok(Some((generation, first_credential)))` when every write is queued,
/// `Ok(None)` for a refusal (nothing queued), `Err` for a store failure.
async fn stage_redeem<T: GuardedTxn>(
    txn: &mut T,
    req: &RedeemRequest<'_>,
    tenant: TenantId,
    target: PrincipalId,
    commit: CommitId,
) -> Result<Option<(u64, bool)>, MdError> {
    const OP: &str = "credential_reset_redeem";
    let key = CredentialResetKey {
        home: tenant,
        credential: req.credential,
    };
    let got = txn.get_for_update::<CredentialReset>(&key).await;
    let Some(row) = concealed(OP, "0x27", got)? else {
        return Ok(None);
    };
    let r = &row.record;
    // SEAM-14 INV-AUZ-41: (§3.4) single use, unexpired, this target and home, the token's hash (constant time); every
    // failure is the one refusal, so an unknown, a used and an expired token answer alike
    let hash_ok = <[u8; 32]>::try_from(r.secret_hash.as_slice())
        .is_ok_and(|h| TokenHash::from_bytes(h).ct_eq(&req.token_hash));
    if !hash_ok
        || r.state != RESET_OUTSTANDING
        || req.now_ms >= r.expires_at_ms
        || r.target_principal_id.as_slice() != target.as_bytes()
        || r.home_tenant_id.as_slice() != tenant.as_bytes()
        || r.credential_id.as_slice() != req.credential.as_bytes()
    {
        return Ok(None);
    }
    if !active_target(txn, OP, tenant, target).await? {
        return Ok(None);
    }
    let Some(realm) = <[u8; 16]>::try_from(r.realm_id.as_slice())
        .ok()
        .and_then(|b| RealmId::from_bytes(b).ok())
    else {
        return Ok(None);
    };
    let cred_key = LocalCredentialKey {
        home: Some(tenant),
        principal: target,
        credential: req.credential,
    };
    let generation = if r.login_name.is_empty() {
        // a reset: the named credential, Active in the reset's realm, gets the new verifier and the next generation
        let got = txn.get_for_update::<LocalCredentialBody>(&cred_key).await;
        let Some(cur) = concealed(OP, "0x25", got)? else {
            return Ok(None);
        };
        let c = &cur.record;
        let Some(next) = c.generation.checked_add(1) else {
            return Ok(None);
        };
        if c.state != CREDENTIAL_ACTIVE || c.realm_id.as_slice() != realm.as_bytes() {
            return Ok(None);
        }
        let body = LocalCredentialBody {
            verifier: req.verifier.as_str().to_owned(),
            generation: next,
            must_change: false,
            ..c.clone()
        };
        txn.put_if_revision(&cred_key, &body, Some(cur.revision))?;
        // SEAM-14 INV-AUZ-30: (§3.4 "revokes every session", nv-stx7's M1) the target's state generation advances by
        // compare-and-set at the revision locked: every session issued at the old one is refused at its next use
        let pkey = PrincipalKey {
            home: Some(tenant),
            principal: target,
        };
        let got = txn.get_for_update::<PrincipalRecord>(&pkey).await;
        let Some(p) = concealed(OP, "0x04", got)? else {
            return Ok(None);
        };
        let Some(state_generation) = p.record.state_generation.checked_add(1) else {
            return Ok(None);
        };
        let bumped = PrincipalRecord {
            state_generation,
            ..p.record.clone()
        };
        txn.put_if_revision(&pkey, &bumped, Some(p.revision))?;
        next
    } else {
        // a first credential (nv-stx7's conditions (a1), (a2)): still no credential, and the name still free; both
        // rows inserted if absent, so a name taken by a racing redeem refuses the commit
        // SEAM-03 INV-MD-16: (review HIGH) the "no credential" check reads at the 0x04 lock's timestamp, not the start
        // timestamp: a racing first-credential redeem of this target under ANOTHER name writes keys this one never
        // writes, so only this read (after `active_target`'s lock) sees its committed 0x25
        if !txn.reset_target_credentials_locked(2).await?.is_empty()
            || !login_free(txn, realm, r.login_name.as_bytes()).await?
        {
            return Ok(None);
        }
        let body = LocalCredentialBody {
            credential_id: req.credential.as_bytes().to_vec(),
            principal_id: target.as_bytes().to_vec(),
            realm_id: realm.as_bytes().to_vec(),
            verifier: req.verifier.as_str().to_owned(),
            generation: 1,
            must_change: false,
            state: CREDENTIAL_ACTIVE,
        };
        txn.put_if_revision(&cred_key, &body, None)?;
        let entry = LoginNameEntry {
            principal_id: target.as_bytes().to_vec(),
            credential_id: req.credential.as_bytes().to_vec(),
            home_tenant_id: tenant.as_bytes().to_vec(),
        };
        let login_key = LoginNameKey {
            realm_id: *realm.as_bytes(),
            login: r.login_name.as_bytes().to_vec(),
        };
        txn.put_if_revision(&login_key, &entry, None)?;
        1
    };
    // SEAM-03 INV-MD-16: (SEAM-14 §3.4) single use, by compare-and-set at the revision read; the consume records this
    // transaction's CommitId
    let consumed = CredentialReset {
        state: RESET_CONSUMED,
        consumed_commit_id: commit.as_bytes().to_vec(),
        ..r.clone()
    };
    txn.put_if_revision(&key, &consumed, Some(row.revision))?;
    Ok(Some((generation, !r.login_name.is_empty())))
}

#[cfg(test)]
#[path = "credential_reset_tests.rs"]
mod tests;
