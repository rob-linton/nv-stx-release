//! S4.19 T3 user grant (WP-D3-19 task 3; SEAM-21 §3.8.1 PrincipalNamespaceGrant `0x02` under its PrincipalEnvelope
//! `0x04`; route `GET`/`PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits`, operations `tenants.users.limits.get` and
//! `.update`, audit code 126). A tenant user's per-namespace grants, written enforced-first like a namespace's
//! ([`crate::budget_grant`]), each step its own transaction with its own self-marked CommitId:
//!
//! 1. **PRE** (read-only, the `LimitsAdmin` TenantUser writer scope, rolled back): the caller is the tenant's Active root
//!    at its session's generation (`AUZ_DENIED` otherwise: tenant-scope role bindings are not resolvable on this base, so
//!    ROOT ONLY), never the target itself (SEAM-14 INV-AUZ-59, compared by PrincipalId: `AUZ_DENIED`), the target an
//!    Active principal homed in the tenant (`ERR_CONCEALED_NOT_FOUND` otherwise, identical for unknown, inactive and
//!    another tenant's), then the AdminIdempotency `0x0B` record: a replay answers the stored outcome.
//! 2. **ISSUE** (infrastructure, a kind-0x02 `BudgetGrantAdmin` scope of the entry's namespace and the user): the same
//!    checks on the rows read and LOCKED here; the one tenant scan (cap + 1); the user's grant and envelope by point read;
//!    the user's PrincipalEnvelope `(t, 0x04, 0, u)` written from the registry's Principal-scope defaults
//!    (`source_generation` 0) if absent, else rewritten unchanged by compare-and-set (every issuer for the user
//!    serialises on it); `Σ 0x02(t, u, *) <= 0x04(t, u)` per dimension (Issued, Accepted and, fail closed, Reclaiming)
//!    and the new grant `<=` its namespace's NamespaceGrant `0x01` read in this transaction, else `ADM_PARENT_LIMIT`
//!    (never clamped); the grant inserted or moved by compare-and-set at the caller's `If-Match` (its
//!    `grant_generation`; equal amounts write nothing); a decrease is `ERR_FEATURE_PLANNED`; the issue's
//!    `adm.budget_grant.issued` (122) record in the same transaction.
//! 3. **INSTALL** (the namespace's `LimitsAdmin` scope of the user): the kind-0x02 GrantInstance `0x62`, the user's
//!    UsageCounterShard `0x61` rows (`scope_kind` 0x06, `S` = 1, shard 0) and one `limits.changed {0x06, user, gen}`.
//! 4. **ACCEPT** (infrastructure, the same kind-0x02 scope): the grant `Issued` -> `Accepted`.
//! 5. **RECORD** (the TenantUser writer scope): the request's T2 administrative event (audit code 126: actor, root,
//!    namespace, user, old and new amounts and generations) and the AdminIdempotency record, in one transaction. Every
//!    first completion of a key records one, a no-op (equal amounts) included, so every 200 carries its T2 `AuditRef`
//!    and a retry after a crash between steps 2 and 5 still records the request (its old and new are then equal).
//!
//! Deviations (listed in the slice report): no LimitsConfig `0x09` document is written for a (namespace, principal)
//! scope: SEAM-03's frozen 0x09 tuple `(scope_kind, scope_id)` has no key for it, so the grant itself is the record
//! (configured = enforced while decreases are refused); the T2 event commits after the grant (step 5), so until a retry
//! completes, a crash between steps 2 and 5 leaves only the infrastructure record of the change; one entry per PATCH
//! ([`MAX_USER_LIMITS_ENTRIES`]).
//! A grant confers no membership, data right or S3 credential (limits are not access).

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::dims::{Scopes, scope_rows};
use nv_stx_admission::{BurstPolicy, DimensionRegistry, LimitValue};
use nv_stx_errors::{NvStxError, adm, auz, err, md};
use nv_stx_metadata::admin_audit::{T2_PARTITION, is_tenant_user_limits_admin};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, BudgetGrantKey, GrantInstanceKey, GuardedTxn,
    MAX_BUDGET_GRANT_SCAN, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    PrincipalKey, ScopePurpose, ScopedRange, TenantRecordKey, TxnOptions, UsageCounterShardKey,
    Versioned,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::budget_grant::{
    BudgetGrant, GRANT_KIND_NAMESPACE, GRANT_KIND_PRINCIPAL_ENVELOPE,
    GRANT_KIND_PRINCIPAL_NAMESPACE, GRANT_STATE_ACCEPTED, GRANT_STATE_ISSUED,
    GRANT_STATE_RECLAIMING, GrantAmount, GrantInstance, INSTANCE_STATE_ACTIVE,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::limits_changed::LimitsChanged;
use nv_stx_metadata::records::quota::{COVERAGE_UNKNOWN, UsageCounterShard};
use nv_stx_metadata::records::scope_kind::SCOPE_KIND_PRINCIPAL_IN_NAMESPACE;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::id::{GrantId, NamespaceId, OutboxEventId, PrincipalId, TenantId};

use crate::audit_t2::{AdminAuditDraft, append_admin_audit};
use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::bucket_limits::patch_error;
use crate::budget_grant::{
    InstallEvent, IssueAuditContext, Issued, accept_at, append_infra_audit, decreases, fits,
    is_root, settle, value_of,
};
use crate::budget_grant_audit::{BudgetGrantIssuedFacts, budget_grant_issued_event};
use crate::namespace_profile::{ProfileIdempotency, record_fault};

/// The most namespace entries one PATCH carries in this slice (nv-stx2's decision under nv-stx7's and nv-stx8's
/// rulings): zero, more than this or a duplicate namespace is a validation error before anything is read. The issue path
/// takes a list; raising the bound needs a gate that pins several grant keys (MINOR: multi-namespace PATCH, bound 64).
pub const MAX_USER_LIMITS_ENTRIES: usize = 1;

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// One namespace's change of the user's grant.
#[derive(Debug)]
pub struct UserGrantEntry<'a> {
    /// The namespace (the dispatch checked it is the tenant's own before minting the steps' scopes).
    pub namespace: NamespaceId,
    /// The generation the caller's `If-Match` names: the grant's `grant_generation`, 0 for no grant yet.
    pub expected_generation: u64,
    /// The typed change of the grant's ceilings.
    pub patch: &'a LimitsPatch,
}

/// A user limits change under a TenantUser `LimitsAdmin` scope.
#[derive(Debug)]
pub struct PutUserLimitsRequest<'a> {
    /// `MetadataScope::for_limits_admin` of the kernel-minted TenantUser grant (no namespace, the target user), with
    /// `idem.actor` as its actor.
    pub scope: &'a MetadataScope,
    /// The entries: exactly one in this slice.
    pub entries: &'a [UserGrantEntry<'a>],
    /// The dimensions this binary enforces: [`DimensionRegistry::production`] in every product caller.
    pub registry: &'a DimensionRegistry,
    /// The route's idempotency binding as the agent filled it.
    pub idem: &'a ProfileIdempotency,
}

/// The steps' scopes and fresh identities (module docs). Each scope is self-marked with its own CommitId.
#[derive(Debug)]
pub struct EnforceUser<'a> {
    /// A kind-0x02 `BudgetGrantAdmin` scope of (the entry's namespace, the user): the issue.
    pub issue_scope: &'a MetadataScope,
    /// The namespace's `LimitsAdmin` scope of the user: the install.
    pub install_scope: &'a MetadataScope,
    /// Another kind-0x02 `BudgetGrantAdmin` scope of the same grant: the acceptance.
    pub accept_scope: &'a MetadataScope,
    /// A fresh GrantId, used only when the user has no grant in the namespace yet.
    pub grant_id: GrantId,
    /// Another fresh GrantId, never `grant_id`, used only when the user has no envelope yet.
    pub envelope_id: GrantId,
    /// A fresh OutboxEventId for the install's `limits.changed`.
    pub limits_event_id: OutboxEventId,
    /// The namespace's policy generation as the dispatch read it.
    pub policy_generation: u64,
    /// The issue record's facts.
    pub audit: IssueAuditContext,
}

impl EnforceUser<'_> {
    /// Each step's scope is this change's: the issue and accept scopes kind-0x02 `BudgetGrantAdmin` of `writer`'s
    /// tenant, `namespace` and user, the install scope `LimitsAdmin` of `namespace` and the user, all with `writer`'s
    /// actor, each with its own CommitId (four distinct ones with the writer's).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` otherwise, before anything is read.
    pub fn check(&self, writer: &MetadataScope, namespace: NamespaceId) -> Result<(), MdError> {
        let (Some(tenant), Some(user), Some(actor), Some(c0)) = (
            writer.tenant_id(),
            writer.target_user(),
            writer.profile_actor(),
            writer.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        let budget = |s: &MetadataScope| {
            s.purpose() == ScopePurpose::BudgetGrantAdmin
                && s.tenant_id() == Some(tenant)
                && s.budget_grant() == Some((namespace, GRANT_KIND_PRINCIPAL_NAMESPACE))
                && s.target_user() == Some(user)
                && s.profile_actor() == Some(actor)
        };
        let install = self.install_scope.purpose() == ScopePurpose::LimitsAdmin
            && self.install_scope.tenant_id() == Some(tenant)
            && self.install_scope.limits_namespace() == Some(namespace)
            && self.install_scope.target_user() == Some(user)
            && self.install_scope.profile_actor() == Some(actor);
        let (Some(c1), Some(c2), Some(c3)) = (
            self.issue_scope.self_marked_commit(),
            self.install_scope.self_marked_commit(),
            self.accept_scope.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        let ids = [c0, c1, c2, c3];
        let distinct = ids
            .iter()
            .enumerate()
            .all(|(i, a)| ids.iter().skip(i.saturating_add(1)).all(|b| a != b));
        if !(budget(self.issue_scope)
            && budget(self.accept_scope)
            && install
            && distinct
            && self.grant_id != self.envelope_id)
        {
            return Err(violation());
        }
        Ok(())
    }
}

/// One namespace grant's change, as the T2 event records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserGrantChange {
    /// The grant's namespace.
    pub namespace: NamespaceId,
    /// The target user.
    pub user: PrincipalId,
    /// The grant's generation before (0: no grant).
    pub old_generation: u64,
    /// The grant's generation after.
    pub new_generation: u64,
    /// The amounts before, dimensions ascending.
    pub old: Vec<GrantAmount>,
    /// The amounts after, dimensions ascending.
    pub new: Vec<GrantAmount>,
}

/// A user limits change's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserLimitsWritten {
    /// The grant's generation after the change (its route revision is `generation + 1`), or a replay's first one.
    pub generation: u64,
    /// The T2 event's seq and event ID (every first completion records one; a replay names the first's).
    pub audit: Option<(u64, [u8; 16])>,
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// One namespace's grant of the user, as a read answers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserGrantView {
    /// The grant's namespace.
    pub namespace: NamespaceId,
    /// Its `grant_generation`.
    pub generation: u64,
    /// Its state (Issued or Accepted: an Accepted grant's instance is installed at this generation).
    pub state: u32,
    /// Its amounts, dimensions ascending.
    pub amounts: Vec<GrantAmount>,
}

/// Who the caller is to the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserLimitsCaller {
    /// The tenant's Active root.
    Root,
    /// The target user, reading its own limits.
    OwnUser,
}

/// The caller's and the target's rows, read (and, in a writing transaction, locked) in `txn`, decided (module docs).
async fn authorize<T: GuardedTxn>(
    txn: &mut T,
    tenant: TenantId,
    actor: PrincipalId,
    principal_state_generation: u64,
    user: PrincipalId,
    write: bool,
) -> Result<UserLimitsCaller, MdError> {
    let fault = |e: MdError| {
        if record_fault(&e) {
            refuse(auz::AUZ_DENIED)
        } else {
            e
        }
    };
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let a = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: actor,
        })
        .await
        .map_err(fault)?;
    let (Some(t), Some(a)) = (t, a) else {
        return Err(refuse(auz::AUZ_DENIED));
    };
    let own_row = |p: &PrincipalRecord| {
        p.state == PRINCIPAL_ACTIVE
            && p.principal_id.as_slice() == actor.as_bytes().as_slice()
            && p.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()
    };
    // SEAM-14 INV-AUZ-62: the root predicate on the locked rows at the session's generation (a moved principal or a
    // suspended tenant is not the root); tenant-scope tenant.admin bindings are not resolvable on this base: ROOT ONLY
    let caller = if is_root(
        &t.record,
        &a.record,
        tenant,
        actor,
        principal_state_generation,
    ) {
        UserLimitsCaller::Root
    } else if !write
        && actor == user
        && t.record.state == TENANT_ACTIVE
        && own_row(&a.record)
        && a.record.state_generation == principal_state_generation
    {
        UserLimitsCaller::OwnUser
    } else {
        tracing::info!(
            write,
            "user limits refused: the caller is not this tenant's active root"
        );
        return Err(refuse(auz::AUZ_DENIED));
    };
    // SEAM-14 INV-AUZ-59: never self, compared by PrincipalId (the root cannot raise its own grant)
    if write && actor == user {
        tracing::info!("user limits refused: the caller targets itself");
        return Err(refuse(auz::AUZ_DENIED));
    }
    // SEAM-14 INV-AUZ-17: the target is an Active principal homed in THIS tenant, read by exact key under the tenant's
    // home; unknown, inactive or homed elsewhere answer one identical concealed not-found
    let target = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: user,
        })
        .await
        .map_err(|e| {
            if record_fault(&e) {
                refuse(err::ERR_CONCEALED_NOT_FOUND)
            } else {
                e
            }
        })?;
    if !target.is_some_and(|p| {
        p.record.state == PRINCIPAL_ACTIVE
            && p.record.principal_id.as_slice() == user.as_bytes().as_slice()
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()
    }) {
        tracing::info!("user limits refused: the target is unknown, inactive or another tenant's");
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    Ok(caller)
}

/// The writer scope's tenant, user and actor: a self-marked TenantUser `LimitsAdmin` scope.
fn writer_of(scope: &MetadataScope) -> Result<(TenantId, PrincipalId, PrincipalId), MdError> {
    match (
        is_tenant_user_limits_admin(scope),
        scope.tenant_id(),
        scope.target_user(),
        scope.profile_actor(),
        scope.self_marked_commit(),
    ) {
        (true, Some(t), Some(u), Some(a), Some(_)) => Ok((t, u, *a)),
        _ => Err(violation()),
    }
}

/// SEAM-21 INV-ADM-19: a dimension a user grant may carry: settable at the Principal scope and enforced by this binary.
fn principal_settable(registry: &DimensionRegistry, code: nv_stx_admission::DimensionCode) -> bool {
    code.row()
        .is_some_and(|r| r.settable() && r.scopes.contains(Scopes::P))
        && registry.is_enforced(code)
}

/// The request's own rules, before anything is read: the entry count and no duplicate namespace
/// (`ADM_LIMIT_ENCODING_INVALID`), each patch's encoding, each dimension Principal-settable and enforced
/// (`ADM_DIMENSION_UNSUPPORTED`), and no guarantee or burst (a user grant carries ceilings only: `ERR_FEATURE_PLANNED`).
fn check_entries(
    entries: &[UserGrantEntry<'_>],
    registry: &DimensionRegistry,
) -> Result<(), MdError> {
    if entries.is_empty() || entries.len() > MAX_USER_LIMITS_ENTRIES {
        return Err(refuse(adm::ADM_LIMIT_ENCODING_INVALID));
    }
    for (i, e) in entries.iter().enumerate() {
        if entries
            .iter()
            .skip(i.saturating_add(1))
            .any(|o| o.namespace == e.namespace)
        {
            return Err(refuse(adm::ADM_LIMIT_ENCODING_INVALID));
        }
        e.patch.check().map_err(patch_error)?;
        for code in e
            .patch
            .set
            .iter()
            .map(|(d, _)| *d)
            .chain(e.patch.unset.iter().copied())
        {
            if !principal_settable(registry, code) {
                return Err(refuse(adm::ADM_DIMENSION_UNSUPPORTED));
            }
        }
        if e.patch
            .set
            .iter()
            .any(|(_, t)| t.guaranteed != 0 || t.burst != BurstPolicy::None)
        {
            return Err(refuse(err::ERR_FEATURE_PLANNED));
        }
    }
    Ok(())
}

/// The grant amounts after `patch` on `current`: a set ceiling replaces the dimension's (`Disabled` takes it out of
/// the grant: OD-ADM-03, not counted here), an unset takes it out; dimensions ascending.
fn patched(current: &[GrantAmount], patch: &LimitsPatch) -> Vec<GrantAmount> {
    let mut m: BTreeMap<u32, Vec<u8>> = current
        .iter()
        .map(|a| (a.dimension, a.amount.clone()))
        .collect();
    for (d, t) in &patch.set {
        if t.ceiling == LimitValue::Disabled {
            m.remove(&u32::from(d.0));
        } else {
            m.insert(u32::from(d.0), t.ceiling.to_bytes());
        }
    }
    for d in &patch.unset {
        m.remove(&u32::from(d.0));
    }
    m.into_iter()
        .map(|(dimension, amount)| GrantAmount { dimension, amount })
        .collect()
}

/// The user's PrincipalEnvelope amounts when it is first written: the registry default of every Principal-settable
/// dimension this binary enforces (nv-stx8's ruling: bootstrapped from the registry, `source_generation` 0).
fn principal_envelope_amounts(registry: &DimensionRegistry) -> Vec<GrantAmount> {
    scope_rows(Scopes::P)
        .filter(|r| registry.is_enforced(r.code))
        .map(|r| GrantAmount {
            dimension: u32::from(r.code.0),
            amount: r.default_terms().ceiling.to_bytes(),
        })
        .collect()
}

fn grant_id_of(g: &BudgetGrant) -> Result<GrantId, MdError> {
    GrantId::from_bytes(
        <[u8; 16]>::try_from(g.grant_id.as_slice())
            .map_err(|_| integrity("grant_id is not 16 bytes"))?,
    )
    .map_err(|_| integrity("grant_id is not a GrantId"))
}

/// What the issue needs besides its transaction.
pub(crate) struct UserIssueInput<'a> {
    pub(crate) tenant: TenantId,
    pub(crate) user: PrincipalId,
    pub(crate) actor: PrincipalId,
    pub(crate) principal_state_generation: u64,
    pub(crate) entries: &'a [UserGrantEntry<'a>],
    pub(crate) registry: &'a DimensionRegistry,
    pub(crate) fresh_grant: GrantId,
    pub(crate) fresh_envelope: GrantId,
    pub(crate) audit: &'a IssueAuditContext,
}

/// One entry's grant after the issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UserIssued {
    pub(crate) namespace: NamespaceId,
    pub(crate) issued: Issued,
    pub(crate) change: UserGrantChange,
    /// Whether the issue wrote this grant (equal amounts write nothing).
    pub(crate) wrote: bool,
}

/// Step 2 inside the issue scope's transaction (module docs): every entry in this ONE transaction. The `bool` is
/// whether anything was queued.
pub(crate) async fn stage_issue_user<T: GuardedTxn>(
    txn: &mut T,
    input: &UserIssueInput<'_>,
) -> Result<(Vec<UserIssued>, bool), MdError> {
    let (tenant, user) = (input.tenant, input.user);
    // (a) the decision again, on the rows this transaction reads and LOCKS (no TOCTOU with PRE)
    if authorize(
        txn,
        tenant,
        input.actor,
        input.principal_state_generation,
        user,
        true,
    )
    .await?
        != UserLimitsCaller::Root
    {
        return Err(refuse(auz::AUZ_DENIED));
    }
    // (b) SEAM-03 INV-MD-08: the one tenant scan, past its cap refused, never truncated
    let rows = txn
        .scan(
            &ScopedRange::<BudgetGrant>::tenant_budgets(),
            MAX_BUDGET_GRANT_SCAN.saturating_add(1),
        )
        .await?;
    if rows.len() > MAX_BUDGET_GRANT_SCAN as usize {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let user_b = user.as_bytes().as_slice();
    let scanned_envelope = rows
        .iter()
        .find(|(_, v)| {
            v.record.grant_kind == u32::from(GRANT_KIND_PRINCIPAL_ENVELOPE)
                && v.record.user_id.as_slice() == user_b
        })
        .map(|(_, v)| v.revision);
    let grants: Vec<BudgetGrant> = rows.into_iter().map(|(_, v)| v.record).collect();
    let counts = |g: &BudgetGrant| (GRANT_STATE_ISSUED..=GRANT_STATE_RECLAIMING).contains(&g.state);
    // (c) the user's envelope by point read, at the scan's revision (a concurrent issuer conflicts: MD_CONFLICT)
    let env_key = BudgetGrantKey::principal_envelope(tenant, user);
    let envelope = txn.get_for_update::<BudgetGrant>(&env_key).await?;
    if envelope.as_ref().map(|v| v.revision) != scanned_envelope {
        return Err(refuse(md::MD_CONFLICT));
    }
    let now_ms = txn.start_ts() >> 18;
    let entry_ns: Vec<&[u8]> = input
        .entries
        .iter()
        .map(|e| e.namespace.as_bytes().as_slice())
        .collect();
    // the user's grants in the namespaces this request does not touch, as they count against the envelope
    let mut others: Vec<BudgetGrant> = grants
        .iter()
        .filter(|g| {
            g.grant_kind == u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE)
                && g.user_id.as_slice() == user_b
                && !entry_ns.contains(&g.namespace_id.as_slice())
                && counts(g)
        })
        .cloned()
        .collect();
    let mut out = Vec::with_capacity(input.entries.len());
    let mut writes = Vec::new();
    for e in input.entries {
        let ns = e.namespace;
        let key = BudgetGrantKey::principal_grant(tenant, ns, user);
        let own = txn.get_for_update::<BudgetGrant>(&key).await?;
        let (current, current_gen) = own.as_ref().map_or((Vec::new(), 0), |v| {
            (v.record.amounts.clone(), v.record.grant_generation)
        });
        let new = patched(&current, e.patch);
        // equal amounts: nothing is written for this entry (no conflict: a retry of a committed change completes)
        if new == current {
            if let Some(v) = &own {
                let g = &v.record;
                if g.state != GRANT_STATE_ISSUED && g.state != GRANT_STATE_ACCEPTED {
                    return Err(refuse(err::ERR_FEATURE_PLANNED));
                }
                out.push(UserIssued {
                    namespace: ns,
                    issued: Issued {
                        grant_id: grant_id_of(g)?,
                        generation: g.grant_generation,
                        fence: g.fence,
                        amounts: g.amounts.clone(),
                    },
                    change: UserGrantChange {
                        namespace: ns,
                        user,
                        old_generation: current_gen,
                        new_generation: current_gen,
                        old: current.clone(),
                        new,
                    },
                    wrote: false,
                });
                others.push(g.clone());
            }
            continue;
        }
        // SEAM-20 OD-ERR-04: a write against another generation than the stored one is a revision conflict
        if current_gen != e.expected_generation {
            return Err(refuse(err::ERR_REVISION_CONFLICT));
        }
        // SEAM-21 INV-ADM-05: a decrease is a reclaim (fence first, usage read), not offered here
        if decreases(&current, &new)? {
            return Err(refuse(err::ERR_FEATURE_PLANNED));
        }
        // SEAM-21 INV-ADM-04: the new grant fits its namespace's NamespaceGrant 0x01, read in this transaction; a
        // namespace with no live grant has no ceiling to draw on
        let parent = grants
            .iter()
            .find(|g| {
                g.grant_kind == u32::from(GRANT_KIND_NAMESPACE)
                    && g.namespace_id.as_slice() == ns.as_bytes().as_slice()
                    && (g.state == GRANT_STATE_ISSUED || g.state == GRANT_STATE_ACCEPTED)
            })
            .ok_or_else(|| refuse(adm::ADM_PARENT_LIMIT))?;
        fits(parent, &[], &new)?;
        let (grant, revision) = match own {
            Some(Versioned {
                record: g,
                revision,
            }) => {
                if g.state != GRANT_STATE_ISSUED && g.state != GRANT_STATE_ACCEPTED {
                    return Err(refuse(err::ERR_FEATURE_PLANNED));
                }
                let generation = g
                    .grant_generation
                    .checked_add(1)
                    .ok_or_else(|| integrity("the grant generation is exhausted"))?;
                (
                    BudgetGrant {
                        amounts: new.clone(),
                        grant_generation: generation,
                        state: GRANT_STATE_ISSUED,
                        issued_tso_ms: now_ms,
                        accepted_tso_ms: 0,
                        ..g
                    },
                    Some(revision),
                )
            }
            None => (
                BudgetGrant {
                    grant_id: input.fresh_grant.as_bytes().to_vec(),
                    grant_kind: u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE),
                    tenant_id: tenant.as_bytes().to_vec(),
                    namespace_id: ns.as_bytes().to_vec(),
                    user_id: user.as_bytes().to_vec(),
                    amounts: new.clone(),
                    grant_generation: 1,
                    fence: 1,
                    state: GRANT_STATE_ISSUED,
                    source_generation: 0,
                    issued_tso_ms: now_ms,
                    ..BudgetGrant::default()
                },
                None,
            ),
        };
        out.push(UserIssued {
            namespace: ns,
            issued: Issued {
                grant_id: grant_id_of(&grant)?,
                generation: grant.grant_generation,
                fence: grant.fence,
                amounts: grant.amounts.clone(),
            },
            change: UserGrantChange {
                namespace: ns,
                user,
                old_generation: current_gen,
                new_generation: grant.grant_generation,
                old: current,
                new,
            },
            wrote: true,
        });
        writes.push((key, grant, revision));
    }
    if writes.is_empty() {
        return Ok((out, false));
    }
    // (d) SEAM-21 INV-ADM-04: the user's envelope exists before any grant counts against it: absent, written from the
    // registry's Principal-scope defaults (source_generation 0); present, rewritten unchanged by compare-and-set at its
    // locked revision, so every issuer for this user serialises on that one key
    let envelope = match envelope {
        Some(v) => {
            txn.put_if_revision(&env_key, &v.record, Some(v.revision))?;
            v.record
        }
        None => {
            let e = BudgetGrant {
                grant_id: input.fresh_envelope.as_bytes().to_vec(),
                grant_kind: u32::from(GRANT_KIND_PRINCIPAL_ENVELOPE),
                tenant_id: tenant.as_bytes().to_vec(),
                namespace_id: vec![0; 16],
                user_id: user.as_bytes().to_vec(),
                amounts: principal_envelope_amounts(input.registry),
                grant_generation: 1,
                fence: 1,
                state: GRANT_STATE_ACCEPTED,
                source_generation: 0,
                issued_tso_ms: now_ms,
                accepted_tso_ms: now_ms,
                ..BudgetGrant::default()
            };
            txn.put_if_revision(&env_key, &e, None)?;
            e
        }
    };
    // SEAM-21 INV-ADM-04: Σ 0x02(t, u, *) <= 0x04(t, u) per dimension: every grant of the request against the others
    // and the request's other new grants together, against what this transaction read; never clamped
    for (i, (_, g, _)) in writes.iter().enumerate() {
        let mut counted = others.clone();
        counted.extend(
            writes
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, (_, o, _))| o.clone()),
        );
        fits(&envelope, &counted, &g.amounts)?;
    }
    for (key, grant, revision) in &writes {
        txn.put_if_revision(key, grant, *revision)?;
    }
    // SEAM-18 INV-TEL-02: the issue's record in the same transaction (one per grant written)
    for u in out.iter().filter(|u| u.wrote) {
        let event = budget_grant_issued_event(&BudgetGrantIssuedFacts {
            event_id: input.audit.event_id,
            tenant,
            namespace: u.namespace,
            grant: u.issued.grant_id,
            grant_generation: u.issued.generation,
            actor: input.actor,
            occurred_ns: input.audit.occurred_ns,
            node: input.audit.node,
            boot_epoch: input.audit.boot_epoch,
            request_id: input.audit.request_id,
            idempotency_digest: input.audit.idempotency_digest,
        })?;
        append_infra_audit(txn, event).await?;
    }
    Ok((out, true))
}

/// Step 3 inside the install scope's transaction: the kind-0x02 instance, the user's `0x06` shards and one
/// `limits.changed {0x06, user, generation}`; an instance already Active at the generation and fence writes nothing.
pub(crate) async fn stage_install_user<T: GuardedTxn>(
    txn: &mut T,
    user: PrincipalId,
    issued: &Issued,
    event: &InstallEvent,
) -> Result<((), bool), MdError> {
    let key = GrantInstanceKey {
        grant_kind: GRANT_KIND_PRINCIPAL_NAMESPACE,
        grant: issued.grant_id,
    };
    let current = txn.get_for_update::<GrantInstance>(&key).await?;
    if current.as_ref().is_some_and(|v| {
        v.record.state == INSTANCE_STATE_ACTIVE
            && v.record.grant_generation == issued.generation
            && v.record.fence == issued.fence
    }) {
        return Ok(((), false));
    }
    let now_ms = txn.start_ts() >> 18;
    let instance = GrantInstance {
        grant_kind: u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE),
        grant_id: issued.grant_id.as_bytes().to_vec(),
        grant_generation: issued.generation,
        fence: issued.fence,
        amounts: issued.amounts.clone(),
        state: INSTANCE_STATE_ACTIVE,
        accepted_tso_ms: now_ms,
    };
    txn.put_if_revision(&key, &instance, current.map(|v| v.revision))?;
    for a in &issued.amounts {
        // (fail closed, as the namespace's) an Unlimited dimension has no amount to size a shard from
        let LimitValue::Max(allowance) = value_of(a)? else {
            continue;
        };
        let dimension =
            u16::try_from(a.dimension).map_err(|_| integrity("grant dimension above 0xFFFF"))?;
        // S = 1: one shard, shard 0, keyed (0x06, principal) in the namespace
        let skey = UsageCounterShardKey::principal_in_namespace(user, dimension, 0);
        let shard = txn.get_for_update::<UsageCounterShard>(&skey).await?;
        let (committed, reserved) = shard
            .as_ref()
            .map_or((0, 0), |v| (v.record.committed, v.record.reserved));
        // (S4.19 PR-A v2 fields, as the namespace's) coverage and the seal are bucket-shard notions: a
        // principal-in-namespace shard carries what it holds (unknown and unsealed when new), never sets or clears either
        let (coverage, sealed) = shard.as_ref().map_or((COVERAGE_UNKNOWN, false), |v| {
            (v.record.coverage, v.record.sealed)
        });
        // SEAM-21 INV-ADM-03: Σ allowance = the granted amount; usage is carried, never reset
        let body = UsageCounterShard {
            scope_kind: u32::from(SCOPE_KIND_PRINCIPAL_IN_NAMESPACE),
            scope_id: user.as_bytes().to_vec(),
            dimension: a.dimension,
            shard: 0,
            allowance,
            committed,
            reserved,
            fence: issued.fence,
            constraint_generation: issued.generation,
            updated_tso_ms: now_ms,
            coverage,
            sealed,
        };
        txn.put_if_revision(&skey, &body, shard.map(|v| v.revision))?;
    }
    // SEAM-21 INV-ADM-17: (§3.8.3) the install of a principal-in-namespace scope's enforced limits emits exactly one
    // `limits.changed {0x06, principal, grant_generation}` into the namespace's outbox partition 0
    let data =
        LimitsChanged::principal_in_namespace(*user.as_bytes(), issued.generation).encode_data()?;
    txn.emit(OutboxEventDraft {
        event_id: event.event_id,
        class: EventClass::LimitsChanged,
        partition: 0,
        time_ns: event.time_ns,
        commit_id: event.commit_id,
        policy_generation: event.policy_generation,
        trace_id: None,
        data,
    })
    .await?;
    Ok(((), true))
}

/// Applies a user limits change (module docs, steps 1-5). `audit` builds the T2 event of one namespace grant's change
/// and names its SEAM-18 event ID; it runs once per first completion of the key (a no-op included).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked TenantUser writer scope whose actor is `idem.actor`, or steps' scopes that
///   are not this change's, before anything is read.
/// - `ERR_MALFORMED_MESSAGE` (a session generation of 0), `ADM_LIMIT_ENCODING_INVALID` (zero, more than
///   [`MAX_USER_LIMITS_ENTRIES`] or duplicate entries, a malformed patch), `ADM_DIMENSION_UNSUPPORTED`,
///   `ERR_FEATURE_PLANNED` (a guarantee or burst), all before anything is read.
/// - `AUZ_DENIED` (not the tenant's Active root at its session's generation, or the target itself),
///   `ERR_CONCEALED_NOT_FOUND` (the target is unknown, inactive or another tenant's), `ERR_IDEMPOTENCY_KEY_REUSED`.
/// - `ERR_REVISION_CONFLICT`, `ERR_FEATURE_PLANNED` (a decrease), `ADM_PARENT_LIMIT` (above the user's envelope or the
///   namespace's grant, or a namespace with no grant), `TEL_AUDIT_RESERVE_FULL`, `MD_BOUND_EXCEEDED`, `MD_CONFLICT`,
///   the store's failure class. A refusal before step 2 commits writes nothing.
pub async fn put_user_limits<A, F>(
    authority: &A,
    req: &PutUserLimitsRequest<'_>,
    enforce: &EnforceUser<'_>,
    audit: F,
) -> Result<UserLimitsWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: FnOnce(&UserGrantChange) -> Result<(AdminAuditDraft, [u8; 16]), MdError>,
{
    let (tenant, user, actor) = writer_of(req.scope)?;
    if actor != req.idem.actor {
        return Err(violation());
    }
    if req.idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    check_entries(req.entries, req.registry)?;
    let entry = req
        .entries
        .first()
        .ok_or_else(|| refuse(adm::ADM_LIMIT_ENCODING_INVALID))?;
    enforce.check(req.scope, entry.namespace)?;
    let idem_key = AdminIdempotencyKey {
        actor_id: *actor.as_bytes(),
        idem_key: idem_key_of(&req.idem.key_fingerprint),
    };
    // 1. PRE: read-only, rolled back whatever it found
    let replay = {
        let mut txn = authority
            .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
            .await?;
        let r = async {
            authorize(
                &mut txn,
                tenant,
                actor,
                req.idem.principal_state_generation,
                user,
                true,
            )
            .await?;
            txn.get::<AdminIdempotencyRecord>(&idem_key).await
        }
        .await;
        let _ = txn.rollback().await;
        r?
    };
    if let Some(prior) = replay {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != req.idem.binding_digest {
            return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
        }
        let (Some(generation), Ok(event_id), true) = (
            r.etag_revision,
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            r.audit_partition == u32::from(T2_PARTITION) && r.audit_commit_order >= 1,
        ) else {
            return Err(integrity("idempotency record names no outcome"));
        };
        return Ok(UserLimitsWritten {
            generation,
            audit: Some((r.audit_commit_order, event_id)),
            replayed: true,
        });
    }
    // 2. ISSUE
    let s = enforce.issue_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let input = UserIssueInput {
        tenant,
        user,
        actor,
        principal_state_generation: req.idem.principal_state_generation,
        entries: req.entries,
        registry: req.registry,
        fresh_grant: enforce.grant_id,
        fresh_envelope: enforce.envelope_id,
        audit: &enforce.audit,
    };
    let r = stage_issue_user(&mut txn, &input).await;
    let issued = settle(txn, r).await?;
    let Some(one) = issued.into_iter().next() else {
        // nothing granted and nothing to grant: a change that only removes a ceiling the user has no grant for (a
        // removal is a decrease, not offered)
        return Err(refuse(err::ERR_FEATURE_PLANNED));
    };
    // 3. INSTALL (an Issued grant whose install fails stays pending and counts; the retry completes it)
    let s = enforce.install_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let event = InstallEvent {
        event_id: enforce.limits_event_id,
        time_ns: enforce.audit.occurred_ns,
        commit_id: s.self_marked_commit().copied(),
        policy_generation: enforce.policy_generation,
    };
    let r = stage_install_user(&mut txn, user, &one.issued, &event).await;
    settle(txn, r).await?;
    // 4. ACCEPT
    let s = enforce.accept_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let key = BudgetGrantKey::principal_grant(tenant, one.namespace, user);
    let r = accept_at(&mut txn, &key, &one.issued).await;
    settle(txn, r).await?;
    // 5. RECORD: the change's T2 event and the outcome's record, in one transaction
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let r = async {
        let (draft, event_id) = audit(&one.change)?;
        let at = append_admin_audit(&mut txn, req.scope, draft).await?;
        let commit = req.scope.self_marked_commit().ok_or_else(violation)?;
        txn.put_if_revision(
            &idem_key,
            &AdminIdempotencyRecord(IdempotencyRecord {
                actor_id: actor.as_bytes().to_vec(),
                key_fingerprint: req.idem.key_fingerprint.to_vec(),
                binding_digest: req.idem.binding_digest.to_vec(),
                operation: req.idem.operation.clone(),
                status: 200,
                etag_revision: Some(one.issued.generation),
                commit_id: commit.as_bytes().to_vec(),
                audit_event_id: event_id.to_vec(),
                audit_partition: u32::from(at.partition),
                audit_commit_order: at.seq,
                committed_unix_ms: req.idem.committed_unix_ms,
                resource_id: Vec::new(),
            }),
            None,
        )?;
        Ok::<_, MdError>(((at.seq, event_id), true))
    }
    .await;
    let at = settle(txn, r).await?;
    Ok(UserLimitsWritten {
        generation: one.issued.generation,
        audit: Some(at),
        replayed: false,
    })
}

/// The read's decision under the TenantUser writer scope (read-only, rolled back): the tenant's Active root, or the
/// target user reading its own limits; anyone else `AUZ_DENIED`; then the target as the write checks it
/// (`ERR_CONCEALED_NOT_FOUND`).
///
/// # Errors
/// As above; `MD_SCOPE_VIOLATION` for a scope that is not a TenantUser writer of `actor`.
pub async fn authorize_user_limits_read<A>(
    authority: &A,
    scope: &MetadataScope,
    principal_state_generation: u64,
) -> Result<UserLimitsCaller, MdError>
where
    A: MetadataAuthority,
{
    let (tenant, user, actor) = writer_of(scope)?;
    if principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let r = authorize(
        &mut txn,
        tenant,
        actor,
        principal_state_generation,
        user,
        false,
    )
    .await;
    let _ = txn.rollback().await;
    r
}

/// The write's decision alone, under the TenantUser writer scope (read-only, rolled back), as step 1 takes it: the
/// tenant's Active root and never the target itself (`AUZ_DENIED`), then the target (`ERR_CONCEALED_NOT_FOUND`). The
/// dispatch runs it BEFORE it checks the body's namespace, so a caller who may not write learns nothing of which
/// namespaces exist (nv-stx7's ruling 2: no namespace-existence oracle).
///
/// # Errors
/// As above; `MD_SCOPE_VIOLATION` for a scope that is not a TenantUser writer.
pub async fn authorize_user_limits_write<A>(
    authority: &A,
    scope: &MetadataScope,
    principal_state_generation: u64,
) -> Result<(), MdError>
where
    A: MetadataAuthority,
{
    let (tenant, user, actor) = writer_of(scope)?;
    if principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let r = authorize(
        &mut txn,
        tenant,
        actor,
        principal_state_generation,
        user,
        true,
    )
    .await;
    let _ = txn.rollback().await;
    r.map(drop)
}

/// One namespace's grant of the scope's user, read under a kind-0x02 `BudgetGrantAdmin` scope of (namespace, user)
/// (read-only, rolled back): `None` with no grant. Call it only after [`authorize_user_limits_read`] allowed the caller.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope; `MD_VALUE_MALFORMED` for a stored grant outside its key; the store's.
pub async fn read_user_grant<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Option<UserGrantView>, MdError>
where
    A: MetadataAuthority,
{
    let (Some(tenant), Some((namespace, GRANT_KIND_PRINCIPAL_NAMESPACE)), Some(user)) =
        (scope.tenant_id(), scope.budget_grant(), scope.target_user())
    else {
        return Err(violation());
    };
    if scope.purpose() != ScopePurpose::BudgetGrantAdmin {
        return Err(violation());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let r = txn
        .get::<BudgetGrant>(&BudgetGrantKey::principal_grant(tenant, namespace, user))
        .await;
    let _ = txn.rollback().await;
    Ok(r?.map(|v| UserGrantView {
        namespace,
        generation: v.record.grant_generation,
        state: v.record.state,
        amounts: v.record.amounts,
    }))
}

#[cfg(test)]
#[path = "user_limits_tests.rs"]
mod tests;
