//! S4.2-C: one System-scope RoleBinding `0x06` of `system.super-admin` created for the forwarded
//! `metadata.system_role_binding.create` dispatch (SEAM-17 operation `system.role_bindings.create`, action
//! `mgmt:system.role_bindings.create`), under the `SystemRoleBindingAdmin` scope (purpose 38), with its AdminIdempotency
//! `0x0B` record and its T2 `mgt.system.role_binding_created` event in one transaction (nv-stx7's SEAM-14 owner ruling of
//! 18 November 2026, with the SEAM-03 owner's approval).
//!
//! - **Who.** Decided on the actor's system-home `0x04` and System `0x06` rows as this transaction reads and LOCKS them
//!   ([`crate::scope_limits::locked_system_facts`], as the tenant limits write's): the caller's `decide` closure (storage's
//!   SEAM-14 system decision) names the grounds or the refusal. A principal with no system-home `0x04` (a tenant-home one,
//!   its tenant's root included) is `AUZ_DENIED` before `decide` is asked.
//!   - [`SystemGrantGrounds::SuperAdmin`]: the actor holds the action through an `Active` `system.super-admin` binding,
//!     and the grant is within its delegable authority (SEAM-14 `may_grant`, storage's). CP-019 checks again that one
//!     such locked binding of the actor exists.
//!   - [`SystemGrantGrounds::FirstGrant`]: the system root's one first grant (ruling item 2). It is open only while the
//!     single-use SystemFirstGrant `0x2C` marker (key `01 20 00 2C`) is ABSENT; the check, the binding and the marker are
//!     written in this one transaction, and the marker is never removed, so the gate never reopens, even when every
//!     super-admin binding is later revoked, expired or gone. The marker is read twice, at the start timestamp and then
//!     locked: absent then and present now means a concurrent first grant committed since this transaction began, the
//!     loser's `AUZ_POLICY_CHANGED`; present at the start is `AUZ_DENIED`. A first grant whose commit conflicts (the
//!     marker or the T2 head inserted by a concurrent one) is `AUZ_POLICY_CHANGED` too, so of two concurrent first grants
//!     exactly one commits.
//! - **What** (ruling items 3 and 4). Role exactly `system.super-admin`, scope `System` with no tenant, namespace, bucket
//!   or prefix, no conditions; a first grant carries no `not_after` either (a later grant may, decided on trusted time by
//!   `decide`). The target is an existing `Active` system-home principal other than the caller (its exact `0x04` read
//!   locked, so a concurrent disable conflicts): self is `AUZ_ESCALATION_REJECTED`, anything else `AUZ_NOT_FOUND`.
//! - **The binding.** Its ID is the dispatch's CommitId, a fresh CSPRNG Id128 the storage kernel drew (as
//!   [`crate::role_binding_admin`]'s), generation 1, `Active`, `granted_by` the actor, and delegable: a super
//!   administrator grants super administrators (ruling item 4), which `may_grant` admits only from a delegable binding.
//! - **Bound.** Every System `0x06` row counts; at [`crate::role_binding_admin::BINDINGS_MAX`] a grant is
//!   `MD_BOUND_EXCEEDED`, so the System decision's range read never reaches its own bound.
//! - **Replay.** A committed request under the same actor, key and digest answers its stored outcome and writes nothing
//!   (SEAM-20 INV-ERR-24), checked after the decision and before the marker, so the root's own first grant replays.

use nv_stx_errors::{ErrorCode, NvStxError, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, is_system_role_binding_admin};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, GuardedTxn, MAX_SCAN_READ, MdError,
    MetadataAuthority, MetadataScope, PrincipalKey, RoleBindingKey, ScopedRange,
    SystemFirstGrantKey, SystemFirstGrantRoleKey, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingCondition, BindingScope, BindingScopeKind, RoleBinding,
    RoleBindingState, binding_subject::Subject,
};
use nv_stx_metadata::records::system_first_grant::{RoleFirstGrant, SystemFirstGrant};
use nv_stx_types::id::{PrincipalId, RoleBindingId, RoleId};

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::namespace_profile::ProfileIdempotency;
use crate::role_binding_admin::BINDINGS_MAX;
use crate::scope_limits::{locked_system_facts, system_rows_unread};
use crate::system_authz::SystemAuthzFacts;

/// The built-in `system.super-admin` (SEAM-14 §3.9 row 1): the one role the system root's first grant may name, and the
/// only role whose holder holds the create action.
pub const GRANTABLE: [u8; 16] = nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN;

/// The roles a super administrator's grant may name (S5.8 slice 3): `system.super-admin` and
/// `system.infrastructure-admin` (SEAM-14 §3.9 rows 1 and 3). Every other role is `AUZ_ESCALATION_REJECTED`.
pub const GRANTABLE_ROLES: [[u8; 16]; 2] = [
    GRANTABLE,
    nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
];

/// The reason a first grant's audit event records (ruling item 3).
pub const FIRST_GRANT_REASON: &str = "first-super-admin";

/// Why the actor may grant, as the caller's decision names it over the locked facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemGrantGrounds {
    /// An `Active` `system.super-admin` binding of the actor holds the action, and the grant is within its delegable
    /// authority (SEAM-14 `Grounds::Binding`, `may_grant`).
    SuperAdmin,
    /// The system root's one first grant, open only while the SystemFirstGrant marker is absent.
    FirstGrant,
}

/// The binding asked for: the request's role, scope, conditions and expiry, as decoded (checked here, module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemGrantSpec {
    /// The role.
    pub role: RoleId,
    /// The scope as the request names it.
    pub scope: Option<BindingScope>,
    /// The conditions as the request names them (refused unless empty).
    pub conditions: Vec<BindingCondition>,
    /// The expiry, Unix ns (refused on a first grant).
    pub not_after_ns: Option<u64>,
}

/// What the audit closure is told of the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemGrantAudit {
    /// The new binding.
    pub binding: RoleBindingId,
    /// The principal granted.
    pub subject: PrincipalId,
    /// The role granted (one of [`GRANTABLE_ROLES`]).
    pub role: RoleId,
    /// `true`: the root's first grant (reason [`FIRST_GRANT_REASON`]).
    pub first_grant: bool,
    /// The binding's expiry, Unix ns.
    pub not_after_ns: Option<u64>,
}

/// A committed grant, or the stored outcome of a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemBindingWritten {
    /// The binding.
    pub binding: RoleBindingId,
    /// `true` for the root's first grant (`false` for a replay: the stored record does not say).
    pub first_grant: bool,
    /// The T2 event's head seq in the System administrative stream (partition [`T2_PARTITION`]).
    pub audit_seq: u64,
    /// The audit event's SEAM-18 event ID (16 bytes).
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// The request's own checks, before any transaction (module docs, "What"): the scope is the System grant's, the actor
/// the dispatch's, the session's generation named, the subject not the actor; the role, scope and conditions are the
/// one shape this route grants.
fn checked(
    scope: &MetadataScope,
    spec: &SystemGrantSpec,
    idem: &ProfileIdempotency,
) -> Result<PrincipalId, MdError> {
    // SEAM-03 INV-MD-02: only the System grant's purpose-38 scope, self-marked, of the dispatch's actor
    if !is_system_role_binding_admin(scope)
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(violation());
    }
    let subject = *scope.binding_subject().ok_or_else(violation)?;
    // SEAM-14 INV-AUZ-62: the decision needs the generation the session was verified at; 0 names none
    if idem.principal_state_generation == 0 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    // SEAM-14 INV-AUZ-17: (ruling items 3 and 4) the super-admin role only, at the System scope only, no conditions; and
    // never to the caller itself
    let system_only = spec.scope.as_ref().is_some_and(|s| {
        s.scope_kind() == Some(BindingScopeKind::System)
            && s.tenant_id.is_empty()
            && s.namespace_id.is_empty()
            && s.bucket_id.is_empty()
            && s.prefix.is_empty()
    });
    let grantable = GRANTABLE_ROLES.contains(spec.role.as_bytes());
    if !grantable || !system_only || !spec.conditions.is_empty() {
        tracing::info!(
            grantable_role = grantable,
            system_scope = system_only,
            conditions = spec.conditions.len(),
            "system grant refused: only system.super-admin or system.infrastructure-admin at the System scope, unconditioned, is granted here"
        );
        return Err(refuse(auz::AUZ_ESCALATION_REJECTED));
    }
    if subject == idem.actor {
        tracing::info!("system grant refused: a principal never grants itself");
        return Err(refuse(auz::AUZ_ESCALATION_REJECTED));
    }
    Ok(subject)
}

/// Grants the scope's subject `system.super-admin` at the System scope (module docs). `decide` is the caller's SEAM-14
/// decision over the facts this transaction read and LOCKED: the grounds, or the code to refuse with. `audit` builds the
/// grant's T2 event and names its SEAM-18 event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `SystemRoleBindingAdmin` scope of `idem.actor` with a subject;
///   `ERR_MALFORMED_MESSAGE`: `principal_state_generation` 0; `AUZ_ESCALATION_REJECTED`: another role, a non-System
///   scope, conditions, or the caller naming itself. All before anything is read.
/// - `AUZ_DENIED`: no system-home `0x04` for the actor (before `decide`); `decide`'s code (`AUZ_DENIED`,
///   `AUZ_POLICY_CHANGED`, `AUZ_ESCALATION_REJECTED`, `AUZ_TIME_UNTRUSTED`, a dependency code); `AUZ_DEPENDENCY_UNAVAILABLE`
///   (or `MD_QUORUM_UNAVAILABLE`) when the System rows were not read whole.
/// - A first grant: `AUZ_ESCALATION_REJECTED` with an expiry; `AUZ_DENIED` once the marker exists; `AUZ_POLICY_CHANGED`
///   when a concurrent first grant committed first (at the locked read or at the commit).
/// - `AUZ_NOT_FOUND`: the subject is not an existing `Active` system-home principal.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`, `MD_BOUND_EXCEEDED`, `TEL_AUDIT_RESERVE_FULL`, the audit closure's refusal, `MD_CONFLICT`,
///   `MD_AMBIGUOUS_COMMIT` or the store's failure class. Nothing is written on any error.
pub async fn create_system_role_binding<A, D, F>(
    authority: &A,
    scope: &MetadataScope,
    spec: &SystemGrantSpec,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<SystemBindingWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<SystemGrantGrounds, ErrorCode>,
    F: FnOnce(&SystemGrantAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let subject = checked(scope, spec, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, scope, subject, spec, idem, decide, audit).await;
    finish(txn, staged).await
}

/// A grant commits (self-marked); a replay is let go; an error rolls back. (Ruling item 2) A first grant whose commit
/// conflicts lost to a concurrent first grant: `AUZ_POLICY_CHANGED`.
pub(crate) async fn finish<T: GuardedTxn>(
    txn: T,
    staged: Result<SystemBindingWritten, MdError>,
) -> Result<SystemBindingWritten, MdError> {
    match staged {
        Ok(w) if w.replayed => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Ok(w) => match txn.commit(None).await {
            Ok(_) => Ok(w),
            // SEAM-14 INV-AUZ-17: (ruling item 2) of two concurrent first grants exactly one commits; the other's
            // marker insert or T2 head move conflicts, answered as the policy change it is
            Err(e) if w.first_grant && e.code() == md::MD_CONFLICT => {
                tracing::info!(
                    "system first grant lost to a concurrent first grant at commit; refused"
                );
                Err(refuse(auz::AUZ_POLICY_CHANGED))
            }
            Err(e) => Err(e),
        },
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Whether `v` is an `Active` System `system.super-admin` binding of `actor`.
fn own_super_admin(v: &RoleBinding, actor: PrincipalId) -> bool {
    matches!(v.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == actor.as_bytes().as_slice())
        && v.role_id() == GRANTABLE
        && v.binding_state() == Some(RoleBindingState::Active)
        && v.scope().and_then(BindingScope::scope_kind) == Some(BindingScopeKind::System)
}

/// The grant's reads, checks and writes, staged in `txn` (module docs); the caller commits or rolls back.
pub(crate) async fn stage<T, D, F>(
    txn: &mut T,
    scope: &MetadataScope,
    subject: PrincipalId,
    spec: &SystemGrantSpec,
    idem: &ProfileIdempotency,
    decide: D,
    audit: F,
) -> Result<SystemBindingWritten, MdError>
where
    T: BucketAdminTxn,
    D: FnOnce(&SystemAuthzFacts) -> Result<SystemGrantGrounds, ErrorCode>,
    F: FnOnce(&SystemGrantAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let actor = idem.actor;
    // (1) SEAM-14 INV-AUZ-16/17: the actor's standing first, from the System rows this transaction LOCKS; a read that
    // failed or stopped short is never decided on
    let facts = locked_system_facts(txn, actor)
        .await
        .map_err(system_rows_unread)?;
    // a tenant-home principal (its tenant's root included) has no system-home 0x04 and never grants here
    let Some(principal) = facts.principal.as_ref() else {
        tracing::info!("system grant refused: the actor has no system-home principal");
        return Err(refuse(auz::AUZ_DENIED));
    };
    let grounds = decide(&facts).map_err(|code| {
        tracing::info!(code = %code, "system grant: the system decision refused the actor");
        refuse(code)
    })?;
    // the grounds stand on the locked rows themselves, whatever the decision says: the root Active at its session's
    // generation for a first grant, an Active super-admin binding of its own for any other
    let stands = match grounds {
        SystemGrantGrounds::FirstGrant => {
            principal.record.state == PRINCIPAL_ACTIVE
                && principal.record.state_generation == idem.principal_state_generation
        }
        SystemGrantGrounds::SuperAdmin => facts
            .bindings
            .iter()
            .any(|v| own_super_admin(&v.record, actor)),
    };
    if !stands {
        tracing::warn!(
            ?grounds,
            "system grant refused: the decision's grounds are not on the locked rows"
        );
        return Err(refuse(auz::AUZ_DENIED));
    }
    let first_grant = grounds == SystemGrantGrounds::FirstGrant;
    // (2) SEAM-20 INV-ERR-24: the key's first outcome, or a changed request refused, before the gate is read
    let idem_key = AdminIdempotencyKey {
        actor_id: *actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&idem_key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Ok(binding), Ok(audit_event_id), true) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .map_err(|_| ())
                .and_then(|b| RoleBindingId::from_bytes(b).map_err(|_| ())),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(SystemBindingWritten {
            binding,
            first_grant: false,
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        });
    }
    // (3) SEAM-14 INV-AUZ-17: (ruling item 2) the first-grant gate: no expiry, and the marker absent, read at the start
    // timestamp and then locked
    if first_grant {
        if spec.not_after_ns.is_some() {
            tracing::info!("system first grant refused: a first grant carries no expiry");
            return Err(refuse(auz::AUZ_ESCALATION_REJECTED));
        }
        // SEAM-14 INV-AUZ-17: (S5.8 slice 3) one first grant per role, each behind its own marker: the bare key for
        // system.super-admin, the role-suffixed key for system.infrastructure-admin; the other role's marker is never
        // read or written, so the root's first grant of one role neither opens nor closes the other's
        let (at_start, locked) = if spec.role.as_bytes() == &GRANTABLE {
            (
                txn.get::<SystemFirstGrant>(&SystemFirstGrantKey)
                    .await?
                    .is_some(),
                txn.get_for_update::<SystemFirstGrant>(&SystemFirstGrantKey)
                    .await?
                    .is_some(),
            )
        } else {
            let key = SystemFirstGrantRoleKey::new(*spec.role.as_bytes())?;
            (
                txn.get::<RoleFirstGrant>(&key).await?.is_some(),
                txn.get_for_update::<RoleFirstGrant>(&key).await?.is_some(),
            )
        };
        match (at_start, locked) {
            (_, false) => {}
            (false, true) => {
                tracing::info!("system first grant lost to a concurrent first grant; refused");
                return Err(refuse(auz::AUZ_POLICY_CHANGED));
            }
            (true, true) => {
                tracing::info!("system first grant refused: the first grant was already made");
                return Err(refuse(auz::AUZ_DENIED));
            }
        }
    }
    // (4) SEAM-14 INV-AUZ-17: the subject is an existing Active system-home principal, its exact 0x04 locked so a
    // concurrent disable conflicts; a tenant-home one has no row here
    let s = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: None,
            principal: subject,
        })
        .await?;
    let active = s.is_some_and(|p| {
        p.record.state == PRINCIPAL_ACTIVE
            && p.record.principal_id.as_slice() == subject.as_bytes().as_slice()
            && p.record.home_tenant_id.is_empty()
    });
    if !active {
        tracing::info!("system grant refused: the subject is not an Active system-home principal");
        return Err(refuse(auz::AUZ_NOT_FOUND));
    }
    // (5) SEAM-03 INV-MD-19: the System rows stay below the decision's range bound
    let rows = txn
        .scan(&ScopedRange::<RoleBinding>::family(), MAX_SCAN_READ)
        .await?;
    if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= BINDINGS_MAX {
        tracing::warn!(
            limit = BINDINGS_MAX,
            "system grant refused: the System scope holds the most role bindings it may"
        );
        return Err(refuse(md::MD_BOUND_EXCEEDED));
    }
    // (6) the binding, inserted if absent; its ID is the dispatch's CommitId (module docs)
    let commit = *scope.self_marked_commit().ok_or_else(violation)?;
    let binding = RoleBindingId::from_bytes(*commit.as_bytes())
        .map_err(|_| integrity("binding id is not a RoleBindingId"))?;
    let row = RoleBinding {
        binding_id: binding.as_bytes().to_vec(),
        subject: Some(Subject::PrincipalId(subject.as_bytes().to_vec())),
        role_id: spec.role.as_bytes().to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: true,
        granted_by: actor.as_bytes().to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: spec.not_after_ns,
    };
    // SEAM-03 INV-MD-12: insert-if-absent
    txn.put_if_revision(&RoleBindingKey { binding }, &row, None)?;
    // (7) SEAM-14 INV-AUZ-17: (ruling item 2) the marker, inserted if absent and never removed: the gate never reopens
    if first_grant {
        let marker = SystemFirstGrant {
            binding_id: binding.as_bytes().to_vec(),
            principal_id: subject.as_bytes().to_vec(),
            granted_by: actor.as_bytes().to_vec(),
            commit_id: commit.as_bytes().to_vec(),
            role_id: Vec::new(),
        };
        if spec.role.as_bytes() == &GRANTABLE {
            txn.put_if_revision(&SystemFirstGrantKey, &marker, None)?;
        } else {
            // SEAM-03 INV-MD-12: (S5.8 slice 3) insert-if-absent on the role's own key, in this transaction
            txn.put_if_revision(
                &SystemFirstGrantRoleKey::new(*spec.role.as_bytes())?,
                &RoleFirstGrant(SystemFirstGrant {
                    role_id: spec.role.as_bytes().to_vec(),
                    ..marker
                }),
                None,
            )?;
        }
    }
    // (8) SEAM-18 INV-TEL-02: the grant's T2 event commits with it or not at all (SEAM-17 INV-MGT-12)
    let (draft, audit_event_id) = audit(&SystemGrantAudit {
        binding,
        subject,
        role: spec.role,
        first_grant,
        not_after_ns: spec.not_after_ns,
    })?;
    let at = append_admin_audit(txn, scope, draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, inserted if absent in the same transaction
    txn.put_if_revision(
        &idem_key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: Some(1),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: binding.as_bytes().to_vec(),
        }),
        None,
    )?;
    Ok(SystemBindingWritten {
        binding,
        first_grant,
        audit_seq: at.seq,
        audit_event_id,
        replayed: false,
    })
}

#[cfg(test)]
#[path = "system_role_binding_tests.rs"]
mod tests;
