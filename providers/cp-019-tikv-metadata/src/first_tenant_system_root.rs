//! S4.2-D: the first-tenant bootstrap's system-root step T1s (the XO's and nv-stx7's SEAM-14 rulings of 18 November
//! 2026, with the SEAM-03 owner's approval). After T1's tenant rows, one transaction under the system-scope
//! `ClusterBootstrap` scope with NO latched tenant (the latch's own scope; its owner stamp is all-zero) writes the
//! cluster's one system-home root:
//!
//! - its Principal `0x04` at the system home (`01 20 00 04 ‖ principal`): LocalUser, Active, state generation 1;
//! - its PrincipalByLoginName `0x05` in the cluster's one realm, home empty (System);
//! - its OWN LocalCredential `0x25` at the system home (home `None`): its own CredentialId and generation 1, holding a
//!   copy of the statement's root verifier (nv-stx7's credential conditions: revoking, rotating or bumping one
//!   credential never touches the other, so the tenant root's `0x25` is never read or written here);
//! - the SystemRoot `0x2D` record (`01 20 00 2D`) naming the principal, the credential, the statement digest and the
//!   writing transaction's CommitId (self-marked).
//!
//! Each row is read first, then inserted if absent ([`nv_stx_metadata::scope_gate`] admits nothing else): an equal row
//! is left as it is, a row with other content refuses the whole transaction `MD_CONFLICT` with nothing written. The
//! step requires the ClusterBootstrap `0x2B` latch to record this statement and the realm `0x03` to be Active (both
//! read, never written: the realm is T1's), else `MD_CONFLICT`. A resume reads `0x2D` first and reuses the principal and
//! credential it names, so a re-run never draws a second root; a present `0x2D` for another statement is `MD_CONFLICT`.
//! An undetermined commit (`MD_AMBIGUOUS_COMMIT`) or a lost race (`MD_CONFLICT`) is settled by reading `0x2D` again in a
//! fresh transaction, never inferred from absence (INV-MD-60).
//!
//! Nothing here logs the login, the verifier or anything derived from the password (SEAM-14 INV-AUZ-41/42).

use nv_stx_auth::local::{LoginName, PhcString};
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, CommitOutcome, GuardedTxn, LocalCredentialKey, LoginNameKey, MdError,
    MetadataAuthority, MetadataScope, PrincipalKey, ProductRealmKey, Record, ScopePurpose,
    SystemRootKey, TxnOptions, conflict,
};
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::local_account::{
    CREDENTIAL_ACTIVE, LocalCredentialBody, LoginNameEntry, ProductRealmBody, REALM_ACTIVE,
};
use nv_stx_metadata::records::system_root::SystemRoot;
use nv_stx_metadata::records::tenant_create::ROOT_KIND_LOCAL_USER;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId, RealmId};

/// What the system-root step writes. `principal` and `credential` are the storage kernel's fresh draws, used only when
/// no SystemRoot `0x2D` exists yet (a resume reuses the recorded ones). `login` is the system root's canonical login
/// (S4.2-D: the statement's root login with `.system` appended, derived and checked by storage before the latch);
/// `verifier` is the statement's root verifier, copied. Neither is ever printed (no `Debug`).
pub struct SystemRootRows<'a> {
    /// The verified statement's payload digest (the latch's).
    pub statement_digest: [u8; 32],
    /// The cluster's one realm (`nv_stx_identity::bootstrap::bootstrap_realm_id` of the digest).
    pub realm: RealmId,
    /// A fresh PrincipalId, for a first write.
    pub principal: PrincipalId,
    /// A fresh CredentialId, for a first write.
    pub credential: CredentialId,
    /// The system root's canonical login name.
    pub login: &'a LoginName,
    /// The root verifier (Argon2id PHC), copied into the system root's own `0x25`.
    pub verifier: &'a PhcString,
}

/// The SystemRoot `0x2D` record as read: the system root, its own credential and the statement it was written for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemRootRecord {
    /// The system-home root principal.
    pub principal: PrincipalId,
    /// Its own LocalCredential `0x25`.
    pub credential: CredentialId,
    /// The bootstrap statement's payload digest.
    pub statement_digest: [u8; 32],
}

/// The outcome of [`write_system_root`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemRootWrite {
    /// This call wrote the rows (or settled that its own ambiguous commit landed).
    Written(SystemRootRecord),
    /// Every row was already there as given (a resume): nothing was written.
    Present(SystemRootRecord),
}

impl SystemRootWrite {
    /// The record either way.
    #[must_use]
    pub fn record(&self) -> SystemRootRecord {
        match *self {
            Self::Written(r) | Self::Present(r) => r,
        }
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// The system-root step's scope: `ClusterBootstrap`, administrative, no latched tenant, no namespace.
fn root_step_scope(scope: &MetadataScope) -> bool {
    scope.purpose() == ScopePurpose::ClusterBootstrap
        && scope.tenant_id().is_none()
        && scope.namespace_id().is_none()
}

/// A body's 16-byte ID field as `T` (`None`: malformed or zero).
fn id_of<T>(b: &[u8], parse: fn([u8; 16]) -> Option<T>) -> Option<T> {
    <[u8; 16]>::try_from(b).ok().and_then(parse)
}

/// The record a `0x2D` body names.
fn record_of(r: &SystemRoot) -> Result<SystemRootRecord, MdError> {
    let malformed = || NvStxError::builder(md::MD_VALUE_MALFORMED).build();
    Ok(SystemRootRecord {
        principal: id_of(&r.principal_id, |a| PrincipalId::from_bytes(a).ok())
            .ok_or_else(malformed)?,
        credential: id_of(&r.credential_id, |a| CredentialId::from_bytes(a).ok())
            .ok_or_else(malformed)?,
        statement_digest: <[u8; 32]>::try_from(r.statement_digest.as_slice())
            .map_err(|_| malformed())?,
    })
}

/// Reads the SystemRoot `0x2D` record under the system-root step's `scope`, a point read of `01 20 00 2D` in a fresh
/// transaction; `None` when no system root was written (an existing cluster bootstrapped before S4.2-D included).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope (the tenant-rows scope included), before anything is read;
/// `MD_VALUE_MALFORMED` for a body that does not decode; the authority's own errors.
pub async fn read_system_root<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Option<SystemRootRecord>, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the system-root step's scope reads the record
    if !root_step_scope(scope) {
        return Err(violation());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let held = txn.get::<SystemRoot>(&SystemRootKey).await;
    let _ = txn.rollback().await;
    held?.map(|v| record_of(&v.record)).transpose()
}

/// Writes the cluster's system-home root under the system-root step's `scope` (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not the system-root step's scope (a latched tenant, a namespace, another purpose) or no
///   self-marked CommitId; before any transaction.
/// - `MD_CONFLICT`, nothing written: the latch absent or for another statement; the realm absent or not Active; a
///   `0x2D` for another statement; any of `0x04`, `0x05`, `0x25` or `0x2D` present with other content (a bed seed
///   holding the derived login included); an ambiguous commit or lost race that left no `0x2D` (retry the step).
/// - `MD_VALUE_MALFORMED` for a stored `0x2D` that does not decode; the authority's own errors.
pub async fn write_system_root<A>(
    authority: &A,
    scope: &MetadataScope,
    rows: &SystemRootRows<'_>,
) -> Result<SystemRootWrite, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the latch scope with no tenant, with its own reconcile identity, writes the system root
    let commit = match (root_step_scope(scope), scope.self_marked_commit()) {
        (true, Some(c)) => *c,
        _ => return Err(violation()),
    };
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, rows, &commit).await;
    match staged {
        Ok((record, false)) => {
            let _ = txn.rollback().await;
            Ok(SystemRootWrite::Present(record))
        }
        Ok((record, true)) => match txn.commit(None).await {
            Ok(CommitOutcome::Committed { .. }) => Ok(SystemRootWrite::Written(record)),
            Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT || e.code() == md::MD_CONFLICT => {
                settle(authority, scope, rows).await
            }
            Err(e) => Err(e),
        },
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Reads `0x2D` in a fresh transaction (its read resolves an earlier attempt's locks): present for this statement is
/// that attempt's write; anything else is `MD_CONFLICT` (retry the step).
async fn settle<A>(
    authority: &A,
    scope: &MetadataScope,
    rows: &SystemRootRows<'_>,
) -> Result<SystemRootWrite, MdError>
where
    A: MetadataAuthority,
{
    match read_system_root(authority, scope).await? {
        Some(r) if r.statement_digest == rows.statement_digest => Ok(SystemRootWrite::Written(r)),
        // SEAM-03 INV-MD-60: absent after the locks resolved means not committed, never inferred as a success
        _ => Err(conflict()),
    }
}

/// Reads `key` locked: absent → insert `want`; equal → nothing; anything else → `MD_CONFLICT`. `true` when queued.
async fn insert_or_equal<T, R>(txn: &mut T, key: &R::Key, want: &R) -> Result<bool, MdError>
where
    T: GuardedTxn,
    R: Record + PartialEq,
{
    match txn.get_for_update::<R>(key).await? {
        None => {
            // SEAM-03 INV-MD-12: insert-if-absent; the gate refuses any other write
            txn.put_if_revision(key, want, None)?;
            Ok(true)
        }
        Some(held) if held.record == *want => Ok(false),
        Some(_) => {
            tracing::warn!(
                family = R::FAMILY,
                "first-tenant system root: a row exists with other content; nothing written"
            );
            Err(conflict())
        }
    }
}

/// The step's reads, checks and writes, staged in `txn`: the record and whether anything was queued.
async fn stage<T: GuardedTxn>(
    txn: &mut T,
    rows: &SystemRootRows<'_>,
    commit: &CommitId,
) -> Result<(SystemRootRecord, bool), MdError> {
    // SEAM-03 INV-MD-12: the step acts for the latched statement only
    let latch = txn.get::<ClusterBootstrap>(&ClusterBootstrapKey).await?;
    if !latch.is_some_and(|l| l.record.statement_digest.as_slice() == rows.statement_digest) {
        tracing::warn!(
            "first-tenant system root: the latch records no such statement; nothing written"
        );
        return Err(conflict());
    }
    // SEAM-14 INV-AUZ-07: the root's login lives in the cluster's one realm, which T1 wrote and left Active
    let realm = txn
        .get::<ProductRealmBody>(&ProductRealmKey {
            realm_id: *rows.realm.as_bytes(),
        })
        .await?;
    if !realm.is_some_and(|r| {
        r.record.state == REALM_ACTIVE && r.record.realm_id.as_slice() == rows.realm.as_bytes()
    }) {
        tracing::warn!(
            "first-tenant system root: the realm is absent or not Active; nothing written"
        );
        return Err(conflict());
    }
    // a resume: the root and credential the record names, never a second draw
    let held = txn.get_for_update::<SystemRoot>(&SystemRootKey).await?;
    let (record, wrote_root) = match held {
        Some(h) => {
            let r = record_of(&h.record)?;
            if r.statement_digest != rows.statement_digest {
                tracing::warn!(
                    "first-tenant system root: recorded for another statement; nothing written"
                );
                return Err(conflict());
            }
            (r, false)
        }
        None => {
            let r = SystemRootRecord {
                principal: rows.principal,
                credential: rows.credential,
                statement_digest: rows.statement_digest,
            };
            let body = SystemRoot {
                principal_id: r.principal.as_bytes().to_vec(),
                credential_id: r.credential.as_bytes().to_vec(),
                statement_digest: r.statement_digest.to_vec(),
                commit_id: commit.as_bytes().to_vec(),
            };
            // SEAM-03 INV-MD-12: the record is inserted if absent and never mutated
            txn.put_if_revision(&SystemRootKey, &body, None)?;
            (r, true)
        }
    };
    // SEAM-14 INV-AUZ-13: the system home (empty home, key under 01 20 00), never a tenant's
    let principal = PrincipalRecord {
        principal_id: record.principal.as_bytes().to_vec(),
        kind: ROOT_KIND_LOCAL_USER,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: 1,
    };
    let wrote_principal = insert_or_equal(
        txn,
        &PrincipalKey {
            home: None,
            principal: record.principal,
        },
        &principal,
    )
    .await?;
    let entry = LoginNameEntry {
        principal_id: record.principal.as_bytes().to_vec(),
        credential_id: record.credential.as_bytes().to_vec(),
        home_tenant_id: Vec::new(),
    };
    let wrote_login = insert_or_equal(
        txn,
        &LoginNameKey {
            realm_id: *rows.realm.as_bytes(),
            login: rows.login.as_str().as_bytes().to_vec(),
        },
        &entry,
    )
    .await?;
    // SEAM-14 INV-AUZ-42: (nv-stx7's credential conditions) the system root's OWN credential, its own id and
    // generation, holding a copy of the root verifier; the tenant root's 0x25 is a different row, never touched here
    let credential = LocalCredentialBody {
        credential_id: record.credential.as_bytes().to_vec(),
        principal_id: record.principal.as_bytes().to_vec(),
        realm_id: rows.realm.as_bytes().to_vec(),
        verifier: rows.verifier.as_str().to_owned(),
        generation: 1,
        must_change: false,
        state: CREDENTIAL_ACTIVE,
    };
    let wrote_credential = insert_or_equal(
        txn,
        &LocalCredentialKey {
            home: None,
            principal: record.principal,
            credential: record.credential,
        },
        &credential,
    )
    .await?;
    Ok((
        record,
        wrote_root || wrote_principal || wrote_login || wrote_credential,
    ))
}

#[cfg(test)]
#[path = "first_tenant_system_root_tests.rs"]
mod tests;
