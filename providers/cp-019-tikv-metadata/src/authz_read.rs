//! S4.7 S1 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026, items 2 and 3): the role bindings one authorization
//! evaluation of a management route needs, for `nv_stx_auth::rbac::effective_permission`.
//!
//! - **Scope.** Only an `AuthzPolicyRead` scope, built from a kernel-minted `AuthzPolicyReadGrant`
//!   (`MetadataScope::for_authz_policy_read`), whose namespace is the target's. The store's gate admits under it only
//!   reads of three ranges: RoleBinding `0x06` of the system administrative scope, of the target's tenant, and
//!   NamespaceRoleBinding `0x43` of the target namespace (`nv_stx_metadata::scope_gate`). No subject index (a later OD):
//!   every range is read whole.
//! - **One read timestamp.** The three ranges are read in ONE transaction, so every row is as of its start timestamp
//!   ([`AuthzBindings::read_ts`]); nothing commits. The two-snapshot fallback the ruling allows is not needed.
//! - **The cap.** Each range is read once, with [`AUTHZ_POLICY_READ_RANGE_CAP`] + 1 as its limit. A range holding more
//!   than the cap fails the whole read with `MD_AUTHORITY_UNAVAILABLE` (503, retryable), never a partial set.
//! - **Fail closed.** A row that does not decode, is stamped for another owner, names another binding's key, or names a
//!   scope outside its range (a System row outside the system range, a Tenant row of another tenant, a namespace row of
//!   another namespace) fails the whole read; it is never skipped.
//! - **Groups.** Group membership is not read yet, so a group-subject binding grants nothing: it is skipped and counted,
//!   with one `tracing::warn!` per read that skipped any (ruling item 3).

use nv_stx_auth::rbac::{Condition, HeldBinding, ResourceScope};
use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    AUTHZ_POLICY_READ_RANGE_CAP, AdminRange, GuardedTxn, MdError, MetadataAuthority, MetadataScope,
    ScopePurpose, ScopedRange, TxnMode, TxnOptions,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::role_binding::{
    BindingBody, BindingScope, BindingScopeKind, NamespaceRoleBinding, RoleBinding,
    binding_condition::Condition as Stored, binding_subject::Subject,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, RoleBindingId, RoleId, TenantId};

/// The bindings an evaluation reads, as of one timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzBindings {
    /// Every principal-subject binding of the three ranges, in range order (system, tenant, namespace), each in key
    /// order. Revoked and expired bindings are kept: `effective_permission` decides.
    pub bindings: Vec<HeldBinding>,
    /// Group-subject bindings skipped (they grant nothing until group membership is read).
    pub skipped_groups: usize,
    /// The one store timestamp every row was read at (the transaction's start timestamp).
    pub read_ts: u64,
}

/// Which of the three ranges a row came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Range {
    System,
    Tenant,
    Namespace,
}

fn malformed(why: &'static str) -> MdError {
    MdCodecError::ValueMalformed(why).into()
}

/// The role bindings of `target` under `scope` (module docs), read in one transaction.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `AuthzPolicyRead`, or its namespace is not `target`; before any read.
/// - `MD_AUTHORITY_UNAVAILABLE`: a range holds more than [`AUTHZ_POLICY_READ_RANGE_CAP`] bindings (never a partial set).
/// - `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH`: a stored row fails its decode, its owner stamp, its key or its
///   range; the store's failure class (never an empty answer in place of a failure, INV-MD-19).
pub async fn bindings<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    target: &NamespaceScope,
) -> Result<AuthzBindings, MdError> {
    // SEAM-03 INV-MD-02: only the kernel-minted policy-read scope of the target's own namespace
    if scope.purpose() != ScopePurpose::AuthzPolicyRead
        || scope.tenant_id() != Some(target.tenant)
        || scope.namespace_id() != Some(target.namespace)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let opts = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, opts).await?;
    let read = read_all(&mut txn, target).await;
    // read-only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    let out = read?;
    if out.skipped_groups > 0 {
        tracing::warn!(
            skipped = out.skipped_groups,
            namespace = ?target.namespace,
            "role bindings with a group subject grant nothing until group membership is read; skipped"
        );
    }
    Ok(out)
}

async fn read_all<T: GuardedTxn>(
    txn: &mut T,
    target: &NamespaceScope,
) -> Result<AuthzBindings, MdError> {
    // one read timestamp across the administrative and namespace reads (the ruling's first choice): every scan of
    // this transaction reads at its start timestamp
    let read_ts = txn.start_ts();
    let mut out = AuthzBindings {
        bindings: Vec::new(),
        skipped_groups: 0,
        read_ts,
    };
    let limit = AUTHZ_POLICY_READ_RANGE_CAP.saturating_add(1);
    for (which, range) in [
        (Range::System, AdminRange::System),
        (Range::Tenant, AdminRange::ScopeTenant),
    ] {
        let rows = txn
            .scan::<RoleBinding>(&ScopedRange::admin(range), limit)
            .await?;
        capped(rows.len(), which)?;
        for (_, row) in rows {
            take(&mut out, &row.record, which, target)?;
        }
    }
    let rows = txn
        .scan::<NamespaceRoleBinding>(&ScopedRange::family(), limit)
        .await?;
    capped(rows.len(), Range::Namespace)?;
    for (_, row) in rows {
        take(&mut out, &row.record, Range::Namespace, target)?;
    }
    Ok(out)
}

/// A range past the cap fails the whole read: 503, never a partial set.
fn capped(rows: usize, which: Range) -> Result<(), MdError> {
    // SEAM-03 INV-MD-19: (the SEAM-03 owner's ruling item 2) past the cap the read fails closed, never partial
    if u64::try_from(rows).unwrap_or(u64::MAX) > u64::from(AUTHZ_POLICY_READ_RANGE_CAP) {
        tracing::warn!(
            range = ?which,
            cap = AUTHZ_POLICY_READ_RANGE_CAP,
            "a role-binding range holds more bindings than one evaluation reads; refused"
        );
        return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
    }
    Ok(())
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    b.try_into().map_err(|_| malformed(why))
}

/// The binding's scope, held to the range it was read from.
fn scope_of(
    s: &BindingScope,
    which: Range,
    target: &NamespaceScope,
) -> Result<ResourceScope, MdError> {
    let kind = s
        .scope_kind()
        .ok_or_else(|| malformed("binding scope kind"))?;
    let tenant = || -> Result<TenantId, MdError> {
        TenantId::from_bytes(id16(&s.tenant_id, "binding tenant_id")?)
            .map_err(|_| malformed("binding tenant_id"))
    };
    let namespace = || -> Result<NamespaceId, MdError> {
        NamespaceId::from_bytes(id16(&s.namespace_id, "binding namespace_id")?)
            .map_err(|_| malformed("binding namespace_id"))
    };
    let bucket = || -> Result<BucketId, MdError> {
        BucketId::from_bytes(id16(&s.bucket_id, "binding bucket_id")?)
            .map_err(|_| malformed("binding bucket_id"))
    };
    let scope = match (which, kind) {
        (Range::System, BindingScopeKind::System) => ResourceScope::System,
        (Range::Tenant, BindingScopeKind::Tenant) => ResourceScope::Tenant(tenant()?),
        (Range::Namespace, BindingScopeKind::Namespace) => {
            ResourceScope::Namespace(tenant()?, namespace()?)
        }
        (Range::Namespace, BindingScopeKind::Bucket) => {
            ResourceScope::Bucket(tenant()?, namespace()?, bucket()?)
        }
        (Range::Namespace, BindingScopeKind::Prefix) => ResourceScope::Prefix(
            tenant()?,
            namespace()?,
            bucket()?,
            String::from_utf8(s.prefix.clone()).map_err(|_| malformed("binding prefix"))?,
        ),
        _ => return Err(malformed("binding scope kind outside its range")),
    };
    // SEAM-14 INV-AUZ-16: a row names only its own range's tenant and namespace (fail closed, never skipped)
    let own = match &scope {
        ResourceScope::System => true,
        ResourceScope::Tenant(t) => *t == target.tenant,
        ResourceScope::Namespace(t, n)
        | ResourceScope::Bucket(t, n, _)
        | ResourceScope::Prefix(t, n, _, _) => *t == target.tenant && *n == target.namespace,
        ResourceScope::Node(_) => false,
    };
    if !own {
        return Err(malformed("binding scope outside its range"));
    }
    Ok(scope)
}

fn condition(c: Option<Stored>) -> Result<Condition, MdError> {
    Ok(match c {
        Some(Stored::NotBeforeMs(ms)) => Condition::NotBefore(ms),
        Some(Stored::NotAfterMs(ms)) => Condition::NotAfter(ms),
        Some(Stored::MinAssurance(a)) => {
            Condition::MinAssurance(u8::try_from(a).map_err(|_| malformed("binding assurance"))?)
        }
        Some(Stored::RequireReason(true)) => Condition::RequireReason,
        _ => return Err(malformed("binding condition")),
    })
}

/// One decoded row into `out`: a principal-subject binding as a [`HeldBinding`], a group-subject one counted.
fn take<B: BindingBody>(
    out: &mut AuthzBindings,
    b: &B,
    which: Range,
    target: &NamespaceScope,
) -> Result<(), MdError> {
    let scope = scope_of(
        b.scope().ok_or_else(|| malformed("binding scope"))?,
        which,
        target,
    )?;
    let principal = match b.subject() {
        Some(Subject::PrincipalId(p)) => PrincipalId::from_bytes(id16(p, "binding principal_id")?)
            .map_err(|_| malformed("binding principal_id"))?,
        // SEAM-03 INV-MD-02: (ruling item 3) a group subject grants nothing until membership is read
        Some(Subject::GroupId(_)) => {
            out.skipped_groups = out.skipped_groups.saturating_add(1);
            return Ok(());
        }
        None => return Err(malformed("binding subject")),
    };
    let conditions = b
        .conditions()
        .iter()
        .map(|c| condition(c.condition))
        .collect::<Result<Vec<_>, _>>()?;
    out.bindings.push(HeldBinding {
        binding: RoleBindingId::from_bytes(id16(b.binding_id(), "binding_id")?)
            .map_err(|_| malformed("binding_id"))?,
        principal,
        role: RoleId::from_bytes(id16(b.role_id(), "binding role_id")?)
            .map_err(|_| malformed("binding role_id"))?,
        scope,
        conditions,
        active: b.binding_state()
            == Some(nv_stx_metadata::records::role_binding::RoleBindingState::Active),
        not_after_ns: b.not_after_ns(),
    });
    Ok(())
}

#[cfg(test)]
#[path = "authz_read_tests.rs"]
mod tests;
