//! Role bindings and the delegation check (SEAM-14 §3.9 "Delegation rules"; INV-AUZ-17; CT-AUZ-15).
//!
//! Pure: the caller (the management host, under the `NsPolicy` or administrative guard) reads a [`PolicySnapshot`]
//! and asks [`may_grant`] whether a granter may create a [`RoleBindingSpec`]. Every refusal is an [`Escalation`], which
//! the host answers with `AUZ_ESCALATION_REJECTED` ([`AuthError::EscalationRejected`], HTTP 403) and audits as
//! [`ESCALATION_AUDIT_KIND`] (§6 "Delegation, self-grant or ceiling violation"; [ARCH] ADMIN §3 L106: rejected
//! privilege escalation is audited). This crate does no I/O, so it hands the host the kind and the reason; the host
//! writes the record.
//!
//! The rules, in the order checked ([ARCH] ADMIN §2 L91; the order decides which reason a request with several faults
//! reports):
//! 1. a request field outside the role-binding request's field set ([`REQUEST_FIELDS`]) is refused: unknown fields and
//!    server-assigned ones (`binding_id`, `granted_by`, `generation`, `state`), whose presence would forge them;
//! 2. the subject is the granter, or a group whose current members include the granter;
//! 3. every nested ID resolves under its parent chain (a namespace under the named tenant, a bucket under the named
//!    namespace), and the subject exists;
//! 4. a tenant-home subject never receives a `System` or `Node` scope binding, nor a binding in another tenant;
//! 5. the role exists;
//! 6. the granter holds an active binding (directly or through a group it is in) whose scope contains the new scope,
//!    whose role's action set contains the new role's, and whose conditions all appear on the new binding; and that
//!    binding is `delegable`.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_types::action::ActionId;
use nv_stx_types::id::{
    BucketId, GroupId, NamespaceId, NodeId, PrincipalId, RoleBindingId, RoleId, TenantId,
};
use nv_stx_types::principal::PrincipalHome;

use crate::error::AuthError;

/// The audit kind of a rejected grant (SEAM-14 §6 audit column; SEAM-18 §3.6 `0x0001xxxx` range).
pub const ESCALATION_AUDIT_KIND: &str = "auz.privilege.escalation_rejected";

/// The fields a role-binding request may carry (`role-binding.v1.json` minus the server-assigned `binding_id`,
/// `granted_by`, `generation` and `state`).
pub const REQUEST_FIELDS: [&str; 5] = ["subject", "role", "scope", "conditions", "delegable"];

/// Where a binding applies (§3.9 `ResourceScope`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourceScope {
    /// The whole system.
    System,
    /// One tenant.
    Tenant(TenantId),
    /// One namespace of a tenant.
    Namespace(TenantId, NamespaceId),
    /// One bucket.
    Bucket(TenantId, NamespaceId, BucketId),
    /// A key prefix of a bucket (data roles only).
    Prefix(TenantId, NamespaceId, BucketId, String),
    /// One node's realm.
    Node(NodeId),
}

impl ResourceScope {
    /// Whether `other` lies inside this scope. `System` holds every tenant-chain scope; a node realm is apart from it
    /// and holds only itself.
    pub fn contains(&self, other: &Self) -> bool {
        use ResourceScope as S;
        match (self, other) {
            (S::System, S::Node(_)) => false,
            (S::System, _) => true,
            (S::Node(a), S::Node(b)) => a == b,
            (S::Tenant(t), o) => o.tenant() == Some(*t),
            (S::Namespace(t, n), S::Namespace(t2, n2))
            | (S::Namespace(t, n), S::Bucket(t2, n2, _))
            | (S::Namespace(t, n), S::Prefix(t2, n2, _, _)) => t == t2 && n == n2,
            (S::Bucket(t, n, b), S::Bucket(t2, n2, b2))
            | (S::Bucket(t, n, b), S::Prefix(t2, n2, b2, _)) => t == t2 && n == n2 && b == b2,
            (S::Prefix(t, n, b, p), S::Prefix(t2, n2, b2, q)) => {
                t == t2 && n == n2 && b == b2 && q.starts_with(p.as_str())
            }
            _ => false,
        }
    }

    /// The tenant this scope lies in, if any.
    pub fn tenant(&self) -> Option<TenantId> {
        match self {
            Self::Tenant(t)
            | Self::Namespace(t, _)
            | Self::Bucket(t, _, _)
            | Self::Prefix(t, _, _, _) => Some(*t),
            Self::System | Self::Node(_) => None,
        }
    }
}

/// Who a binding is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// One principal.
    Principal(PrincipalId),
    /// The current members of a group.
    Group(GroupId),
}

/// A binding condition (§3.9, M1 set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Not before this time (ms since the epoch).
    NotBefore(u64),
    /// Not after this time (ms since the epoch).
    NotAfter(u64),
    /// At least this assurance level at use.
    MinAssurance(u8),
    /// A reason must be given at use.
    RequireReason,
}

/// A role binding a principal already holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleBinding {
    /// For whom.
    pub subject: Subject,
    /// Which role.
    pub role: RoleId,
    /// Where.
    pub scope: ResourceScope,
    /// Its conditions.
    pub conditions: Vec<Condition>,
    /// The grant option: whether its holder may grant within it.
    pub delegable: bool,
    /// `Active` (true) or `Revoked`.
    pub active: bool,
}

/// A requested new binding: the [`REQUEST_FIELDS`], already decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleBindingSpec {
    /// For whom.
    pub subject: Subject,
    /// Which role.
    pub role: RoleId,
    /// Where.
    pub scope: ResourceScope,
    /// Its conditions.
    pub conditions: Vec<Condition>,
    /// The grant option requested.
    pub delegable: bool,
}

impl RoleBindingSpec {
    /// Rule 1: refuses a request that names any field outside [`REQUEST_FIELDS`] (an unknown field, or a
    /// server-assigned one it would forge). The caller passes the request object's member names.
    ///
    /// # Errors
    /// [`Escalation::UnknownField`].
    pub fn check_fields<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), Escalation> {
        match names.into_iter().find(|n| !REQUEST_FIELDS.contains(n)) {
            Some(_) => Err(Escalation::UnknownField),
            None => Ok(()),
        }
    }
}

/// A role: its action set (custom roles only narrow the built-in sets).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Role {
    /// The actions it allows.
    pub actions: BTreeSet<ActionId>,
}

/// The policy state a grant is checked against, read by the host at one generation.
#[derive(Clone, Debug, Default)]
pub struct PolicySnapshot {
    /// Roles by ID.
    pub roles: BTreeMap<RoleId, Role>,
    /// Every binding of the principals and groups involved.
    pub bindings: Vec<RoleBinding>,
    /// Each group's current members.
    pub group_members: BTreeMap<GroupId, BTreeSet<PrincipalId>>,
    /// Each known principal's home.
    pub principal_homes: BTreeMap<PrincipalId, PrincipalHome>,
    /// Each known group's home.
    pub group_homes: BTreeMap<GroupId, PrincipalHome>,
    /// Each namespace's tenant.
    pub namespace_tenant: BTreeMap<NamespaceId, TenantId>,
    /// Each bucket's namespace.
    pub bucket_namespace: BTreeMap<BucketId, NamespaceId>,
}

/// Why a grant was refused. Every reason is `AUZ_ESCALATION_REJECTED` and audited ([`ESCALATION_AUDIT_KIND`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Escalation {
    /// Rule 1: a field outside the request's field set.
    UnknownField,
    /// Rule 2: the subject is the granter.
    SelfGrant,
    /// Rule 2: the subject is a group the granter belongs to.
    GroupContainsGranter,
    /// Rule 3: a nested ID does not resolve under its parent chain, or the subject is unknown.
    NestedIdOutsideChain,
    /// Rule 4: a tenant-home subject given a system or node scope, or a scope in another tenant.
    TenantSubjectOutsideTenant,
    /// Rule 5: the role does not exist.
    UnknownRole,
    /// Rule 6: a covering binding exists, but none is delegable.
    NonDelegableSource,
    /// Rule 6: a delegable binding covers the actions, but only on a narrower scope.
    WiderScope,
    /// Rule 6: a delegable binding covers scope and actions, but the new binding drops one of its conditions.
    ConditionsDropped,
    /// Rule 6: no binding of the granter covers the new role's actions.
    ActionsNotCovered,
}

impl Escalation {
    /// The error the host answers with.
    pub const fn error(self) -> AuthError {
        AuthError::EscalationRejected
    }

    /// The audit kind the host records.
    pub const fn audit_kind(self) -> &'static str {
        ESCALATION_AUDIT_KIND
    }
}

impl From<Escalation> for AuthError {
    fn from(_: Escalation) -> Self {
        Self::EscalationRejected
    }
}

fn granter_subjects(granter: PrincipalId, snap: &PolicySnapshot) -> Vec<Subject> {
    let mut s = vec![Subject::Principal(granter)];
    s.extend(
        snap.group_members
            .iter()
            .filter(|(_, m)| m.contains(&granter))
            .map(|(g, _)| Subject::Group(*g)),
    );
    s
}

fn resolves(scope: &ResourceScope, snap: &PolicySnapshot) -> bool {
    let ns_ok = |t: &TenantId, n: &NamespaceId| snap.namespace_tenant.get(n) == Some(t);
    let bk_ok = |n: &NamespaceId, b: &BucketId| snap.bucket_namespace.get(b) == Some(n);
    match scope {
        ResourceScope::System | ResourceScope::Tenant(_) | ResourceScope::Node(_) => true,
        ResourceScope::Namespace(t, n) => ns_ok(t, n),
        ResourceScope::Bucket(t, n, b) | ResourceScope::Prefix(t, n, b, _) => {
            ns_ok(t, n) && bk_ok(n, b)
        }
    }
}

/// Whether `granter` may create `new` (§3.9 delegation rules 2-6; rule 1 is [`RoleBindingSpec::check_fields`], run
/// on the request object first).
///
/// # Errors
/// The first [`Escalation`] in rule order.
pub fn may_grant(
    granter: PrincipalId,
    new: &RoleBindingSpec,
    snap: &PolicySnapshot,
) -> Result<(), Escalation> {
    // SEAM-14 INV-AUZ-17: self-grants are rejected, through a group too
    let home = match new.subject {
        Subject::Principal(p) => {
            if p == granter {
                return Err(Escalation::SelfGrant);
            }
            snap.principal_homes.get(&p)
        }
        Subject::Group(g) => {
            if snap
                .group_members
                .get(&g)
                .is_some_and(|m| m.contains(&granter))
            {
                return Err(Escalation::GroupContainsGranter);
            }
            snap.group_homes.get(&g)
        }
    };
    let Some(home) = home else {
        return Err(Escalation::NestedIdOutsideChain);
    };
    if !resolves(&new.scope, snap) {
        return Err(Escalation::NestedIdOutsideChain);
    }
    // SEAM-14 INV-AUZ-17: tenant-home principals never hold system roles (nor another tenant's)
    if let PrincipalHome::Tenant(t) = home
        && new.scope.tenant() != Some(*t)
    {
        return Err(Escalation::TenantSubjectOutsideTenant);
    }
    let Some(role) = snap.roles.get(&new.role) else {
        return Err(Escalation::UnknownRole);
    };
    let mine = granter_subjects(granter, snap);
    let held = snap
        .bindings
        .iter()
        .filter(|b| b.active && mine.contains(&b.subject));
    let (mut covering, mut delegable_cover) = (false, false);
    let (mut narrower, mut conditions_dropped) = (false, false);
    for b in held {
        let Some(r) = snap.roles.get(&b.role) else {
            continue;
        };
        if !role.actions.is_subset(&r.actions) {
            continue;
        }
        let scope_ok = b.scope.contains(&new.scope);
        let conds_ok = b.conditions.iter().all(|c| new.conditions.contains(c));
        match (scope_ok, conds_ok) {
            (true, true) => {
                covering = true;
                delegable_cover |= b.delegable;
            }
            (false, _) if b.delegable => narrower = true,
            (true, false) if b.delegable => conditions_dropped = true,
            _ => {}
        }
    }
    // SEAM-14 INV-AUZ-17: a grant is within the granter's delegable authority
    if delegable_cover {
        Ok(())
    } else if covering {
        Err(Escalation::NonDelegableSource)
    } else if narrower {
        Err(Escalation::WiderScope)
    } else if conditions_dropped {
        Err(Escalation::ConditionsDropped)
    } else {
        Err(Escalation::ActionsNotCovered)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S4.7 S1 (WP-D3-07): the effective permission of one principal for one action on one namespace target
// ---------------------------------------------------------------------------------------------------------------------

/// XO OD-AUZ-30 (14 November 2026): while no role-binding create route exists, the Active tenant root of a namespace's
/// tenant (`TenantRecord.root_principal`) holds an implicit Tenant-scope `namespace.key-admin`, so a fresh tenant can
/// administer its namespaces' security profile. Slice S3 flips this to `false` when the explicit bootstrap binding is
/// written at tenant creation (UPGRADE NOTE: a tenant created before S3 needs that binding written before the flip).
// SEAM-14 OD-AUZ-30: the implicit tenant-root key-admin, one switch, flipped by S3
pub const IMPLICIT_TENANT_ROOT_KEY_ADMIN: bool = true;

/// The principal an evaluation is for, as the caller read it from authority records (never from the request).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalView {
    pub id: PrincipalId,
    pub home: PrincipalHome,
    /// The principal's state is `Active`.
    pub active: bool,
    /// The session's authentication assurance level (SEAM-14 §3.6), 1..=3.
    pub assurance: u8,
    /// `Some(t)` exactly when the principal is `TenantRecord.root_principal` of tenant `t` and that tenant is `Active`
    /// (read with the tenant record, never inferred from a name). Used only by [`IMPLICIT_TENANT_ROOT_KEY_ADMIN`].
    pub active_tenant_root_of: Option<TenantId>,
}

/// What is asked: one action on one namespace (the target chain resolved from authority, INV-AUZ-15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzTarget {
    pub action: ActionId,
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    /// The request carries a reason (for `RequireReason` conditions and `requires_reason` actions).
    pub reason_given: bool,
}

/// One principal-subject binding as the evaluator reads it. Group-subject bindings never reach the evaluator: group
/// membership is not read yet, so they grant nothing (SEAM-03 ruling item 3; the reader skips them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldBinding {
    pub binding: RoleBindingId,
    pub principal: PrincipalId,
    pub role: RoleId,
    pub scope: ResourceScope,
    pub conditions: Vec<Condition>,
    /// `Active` (true) or `Revoked`.
    pub active: bool,
    /// The binding's expiry, Unix ns on trusted time; `None`: none.
    pub not_after_ns: Option<u64>,
}

/// Why a permission was granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grounds {
    /// This binding.
    Binding(RoleBindingId),
    /// The OD-AUZ-30 implicit tenant-root `namespace.key-admin` ([`IMPLICIT_TENANT_ROOT_KEY_ADMIN`]).
    ImplicitTenantRoot,
    /// (S4.2-D; nv-stx7's SEAM-14 ruling of 18 November 2026, superseding OD-AUZ-30 part I's implicit
    /// `system.infrastructure-admin`) The system-home root's CLOSED implicit set, [`SYSTEM_ROOT_IMPLICIT_ACTIONS`]: the
    /// single-use first grant `mgmt:system.role_bindings.create` only ([`system_permission`]). Every other action needs
    /// an explicit binding. Nobody else holds anything implicitly.
    ImplicitSystemRoot,
}

/// Why a permission was refused. A diagnostic: the host renders a refusal per SEAM-17 (403 or concealed 404).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    /// The action is not in the catalogue.
    UnknownAction,
    /// A system-only action for a principal that is not System-home.
    SystemOnly,
    /// The principal is not `Active`.
    Inactive,
    /// The action requires a reason and none was given.
    ReasonRequired,
    /// No binding in scope grants the action.
    NotPermitted,
}

/// The answer of [`effective_permission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    Allow(Grounds),
    /// Granted, but only at this assurance level or above.
    StepUp(u8),
    Deny(Denied),
}

/// SEAM-14 §3.9 `effective_permission` for a namespace target: whether `principal` may perform `target.action` on
/// `target.namespace` at trusted time `now_ns` (Unix ns), given the bindings the caller read for it in one
/// snapshot under their guards (the namespace's `0x43` rows: CP-019 `ReadPolicyState` field 11; the system's and the
/// target tenant's RoleBinding `0x06` rows once their read scope lands). Pure and fail closed: only a binding that passes every rule below grants, and nothing denies but the absence
/// of a grant (bindings are grant-only).
///
/// A binding counts only when it is the principal's own, `Active`, not past `not_after_ns`, scoped System (for a
/// System-home principal only), the target's tenant or the target's namespace (never another tenant's, INV-AUZ-16;
/// never a narrower bucket or prefix scope), its role is in the catalogue, not system-only for a tenant-home
/// principal, and holds the action, and every condition holds now. While [`IMPLICIT_TENANT_ROOT_KEY_ADMIN`] is set, the
/// target tenant's Active root also holds the `namespace.key-admin` actions without a binding (XO OD-AUZ-30).
#[must_use]
pub fn effective_permission(
    principal: &PrincipalView,
    target: &AuthzTarget,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> Permission {
    evaluate(
        IMPLICIT_TENANT_ROOT_KEY_ADMIN,
        crate::catalogue::ACTIONS,
        crate::catalogue::BUILTIN_ROLES,
        principal,
        target,
        bindings,
        now_ns,
    )
}

/// (S4.21 `internal.auz.evaluate`; nv-stx7's condition 3 on PR/auz-evaluate) The assurance level an evaluate
/// dispatch decides at: the request carries none, so the floor. An action whose `min_assurance` is above it is a
/// [`Permission::StepUp`], which [`evaluate_permits`] never counts as permission. Raising it needs the session's
/// assurance on the wire (owed).
pub const EVALUATE_ASSURANCE: u8 = 1;

/// (S4.21) Storage's `internal.auz.evaluate` decision over what it read itself: whether `principal`, homed `home` and
/// `Active` (the caller has already checked its row and generation), may perform `target.action` holding `bindings` at
/// `now_ns`. [`effective_permission`] at [`EVALUATE_ASSURANCE`], with no implicit tenant-root grant (the evaluate read
/// holds no TenantRecord; owed). Only [`Permission::Allow`] is `true`; a step-up or a deny is `false`.
#[must_use]
pub fn evaluate_permits(
    principal: PrincipalId,
    home: PrincipalHome,
    target: &AuthzTarget,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> bool {
    evaluate_permits_over(
        crate::catalogue::ACTIONS,
        crate::catalogue::BUILTIN_ROLES,
        principal,
        home,
        target,
        bindings,
        now_ns,
    )
}

/// [`evaluate_permits`] over explicit catalogues (the tests add synthetic rows).
pub(crate) fn evaluate_permits_over(
    actions: &[crate::catalogue::ActionRow],
    roles: &[crate::catalogue::BuiltinRole],
    principal: PrincipalId,
    home: PrincipalHome,
    target: &AuthzTarget,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> bool {
    let view = PrincipalView {
        id: principal,
        home,
        active: true,
        assurance: EVALUATE_ASSURANCE,
        active_tenant_root_of: None,
    };
    matches!(
        evaluate(
            IMPLICIT_TENANT_ROOT_KEY_ADMIN,
            actions,
            roles,
            &view,
            target,
            bindings,
            now_ns,
        ),
        Permission::Allow(_)
    )
}

/// Whether every condition of a binding holds for `principal` and `target` at `now_ns`.
fn conditions_hold(cs: &[Condition], p: &PrincipalView, t: &AuthzTarget, now_ns: u64) -> bool {
    let now_ms = now_ns / 1_000_000;
    cs.iter().all(|c| match *c {
        Condition::NotBefore(ms) => now_ms >= ms,
        Condition::NotAfter(ms) => now_ms < ms,
        Condition::MinAssurance(a) => p.assurance >= a,
        Condition::RequireReason => t.reason_given,
    })
}

/// [`effective_permission`] over explicit catalogues and the OD-AUZ-30 switch (the tests flip both).
pub(crate) fn evaluate(
    implicit_root: bool,
    actions: &[crate::catalogue::ActionRow],
    roles: &[crate::catalogue::BuiltinRole],
    p: &PrincipalView,
    t: &AuthzTarget,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> Permission {
    let action = t.action.as_str();
    let Some(row) = actions.iter().find(|a| a.id == action) else {
        return Permission::Deny(Denied::UnknownAction);
    };
    let system_home = p.home == PrincipalHome::System;
    // SEAM-14 INV-AUZ-17: a system-only action is never effective for a tenant-home principal
    if row.system_only && !system_home {
        return Permission::Deny(Denied::SystemOnly);
    }
    if !p.active {
        return Permission::Deny(Denied::Inactive);
    }
    if row.requires_reason && !t.reason_given {
        return Permission::Deny(Denied::ReasonRequired);
    }
    // SEAM-14 INV-AUZ-16: a tenant-home principal acts only inside its own tenant; no binding carries it into another
    if !system_home && p.home != PrincipalHome::Tenant(t.tenant) {
        return Permission::Deny(Denied::NotPermitted);
    }
    let target = ResourceScope::Namespace(t.tenant, t.namespace);
    let granted = bindings.iter().find(|b| {
        let role = roles.iter().find(|r| &r.id == b.role.as_bytes());
        b.principal == p.id
            && b.active
            && b.not_after_ns.is_none_or(|na| now_ns < na)
            // SEAM-14 INV-AUZ-16: only the System scope or the target's own tenant chain, never another tenant's
            && (b.scope == ResourceScope::System || b.scope.tenant() == Some(t.tenant))
            && b.scope.contains(&target)
            // SEAM-14 INV-AUZ-17: a System-scope binding or a system-only role never grants a tenant-home principal
            && (system_home || b.scope != ResourceScope::System)
            && role.is_some_and(|r| (system_home || !r.system_only) && r.allows(action))
            && conditions_hold(&b.conditions, p, t, now_ns)
    });
    let grounds = match granted {
        Some(b) => Grounds::Binding(b.binding),
        // SEAM-14 OD-AUZ-30: (XO ruling) the target tenant's Active root holds an implicit Tenant-scope
        // namespace.key-admin until S3 writes explicit bootstrap bindings
        None if implicit_root
            && p.home == PrincipalHome::Tenant(t.tenant)
            && p.active_tenant_root_of == Some(t.tenant)
            && roles
                .iter()
                .find(|r| r.id == crate::catalogue::ROLE_NAMESPACE_KEY_ADMIN)
                .is_some_and(|r| r.allows(action)) =>
        {
            Grounds::ImplicitTenantRoot
        }
        None => return Permission::Deny(Denied::NotPermitted),
    };
    if p.assurance < row.min_assurance {
        return Permission::StepUp(row.min_assurance);
    }
    Permission::Allow(grounds)
}

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 1, SEAM-14 part I: the effective permission of one principal for one action on the System target
// ---------------------------------------------------------------------------------------------------------------------

/// (S4.2-D; the XO's least-privilege ruling and nv-stx7's SEAM-14 ruling of 18 November 2026, superseding OD-AUZ-30
/// part I) The system-home root's implicit set, CLOSED and exact: the single-use first super-admin grant only. No
/// wildcard and no fall-through to any role's actions (`system.infrastructure-admin`'s included); every other action
/// for the system root is refused like any System deny. The first grant is single-use: CP-019 opens it only while
/// the SystemFirstGrant marker is absent, so once it is spent this set grants the root nothing. Its own-password
/// rotation is not in the set (no cluster route exists yet; owed).
pub const SYSTEM_ROOT_IMPLICIT_ACTIONS: &[&str] =
    &[crate::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE];

/// (S5.8 slice 1, SEAM-14 part I; nv-stx7's owner ruling of 15 November 2026) The System-target twin of
/// [`effective_permission`], for storage's `internal.auz.evaluate` over `[System]`: whether `principal`, homed `home`
/// and `Active` (the caller has checked its system-home `0x04` row and generation), may perform `action` on the
/// cluster's System scope holding `bindings` at `now_ns` (Unix ns; 0 when only timeless bindings are passed). It
/// decides at [`EVALUATE_ASSURANCE`] with no reason given, over the built-in catalogues. [`effective_permission`] and
/// [`evaluate_permits`] are unchanged (their namespace target cannot name the System scope; INV-AUZ-17 there).
///
/// The rules, each fail closed:
/// - the action is in the catalogue and its scope kind is System, or (S4.19 T1 slice 5, SEAM-14 §3.22) it is one of the
///   closed [`crate::catalogue::SYSTEM_TENANT_READ_ACTIONS`] (any other action is `UnknownAction`);
/// - only a System-home principal (INV-AUZ-17: a tenant-home principal, the tenant root included, never holds a System
///   action) (`SystemOnly`);
/// - a `requires_reason` action is refused (the evaluate carries no reason) (`ReasonRequired`);
/// - a binding counts only when it is the principal's own, `Active`, not past `not_after_ns`, scoped
///   [`ResourceScope::System`], its role a built-in role of scope kind System that holds the action, and every
///   condition holds now (`Grounds::Binding`);
/// - with no such binding, `system_root` (the caller read that the principal is the cluster's system-home root) holds
///   the action exactly when it is one of the exact ids in [`SYSTEM_ROOT_IMPLICIT_ACTIONS`]
///   ([`Grounds::ImplicitSystemRoot`]): a closed set, no wildcard, no role's set behind it (S4.2-D; nv-stx7's SEAM-14
///   ruling of 18 November 2026, superseding OD-AUZ-30 part I). Its one member is the single-use first grant, which
///   the write's own transaction opens only while its marker is absent, so once the first grant is spent the root
///   holds nothing; nobody else holds anything implicitly;
/// - a grant whose action needs more than [`EVALUATE_ASSURANCE`] is a [`Permission::StepUp`], never an allow.
#[must_use]
pub fn system_permission(
    principal: PrincipalId,
    home: PrincipalHome,
    system_root: bool,
    action: &ActionId,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> Permission {
    system_permission_over(
        crate::catalogue::ACTIONS,
        crate::catalogue::BUILTIN_ROLES,
        principal,
        home,
        system_root,
        action,
        bindings,
        now_ns,
    )
}

/// [`system_permission`] over explicit catalogues (the tests add synthetic rows).
#[allow(clippy::too_many_arguments)]
pub(crate) fn system_permission_over(
    actions: &[crate::catalogue::ActionRow],
    roles: &[crate::catalogue::BuiltinRole],
    principal: PrincipalId,
    home: PrincipalHome,
    system_root: bool,
    action: &ActionId,
    bindings: &[HeldBinding],
    now_ns: u64,
) -> Permission {
    use crate::catalogue::ScopeKind;
    let action = action.as_str();
    // SEAM-14 INV-AUZ-16: (S4.19 T1 slice 5; §3.22, nv-stx7's yes of 18 November 2026) a System-scope action, or one of
    // the closed set of Tenant-scope tenant reads a System role may hold on the System target; nothing else
    let Some(row) = actions.iter().find(|a| {
        a.id == action
            && (a.scope_kind == ScopeKind::System
                || crate::catalogue::SYSTEM_TENANT_READ_ACTIONS.contains(&a.id))
    }) else {
        return Permission::Deny(Denied::UnknownAction);
    };
    // SEAM-14 INV-AUZ-17: a System action is never effective for a tenant-home principal, the tenant root included
    if home != PrincipalHome::System {
        return Permission::Deny(Denied::SystemOnly);
    }
    if row.requires_reason {
        return Permission::Deny(Denied::ReasonRequired);
    }
    // a binding's conditions at the evaluate's assurance, with no reason given (conditions_hold's rules)
    let now_ms = now_ns / 1_000_000;
    let conditions_hold_now = |cs: &[Condition]| {
        cs.iter().all(|c| match *c {
            Condition::NotBefore(ms) => now_ms >= ms,
            Condition::NotAfter(ms) => now_ms < ms,
            Condition::MinAssurance(a) => EVALUATE_ASSURANCE >= a,
            Condition::RequireReason => false,
        })
    };
    let system_role = |id: &RoleId| {
        roles
            .iter()
            .find(|r| &r.id == id.as_bytes() && r.scope_kind == ScopeKind::System)
    };
    let granted = bindings.iter().find(|b| {
        b.principal == principal
            && b.active
            && b.not_after_ns.is_none_or(|na| now_ns < na)
            // SEAM-14 INV-AUZ-16: only a System-scope binding reaches the System target
            && b.scope == ResourceScope::System
            && system_role(&b.role).is_some_and(|r| r.allows(action))
            && conditions_hold_now(&b.conditions)
    });
    let grounds = match granted {
        Some(b) => Grounds::Binding(b.binding),
        // SEAM-14 INV-AUZ-17: (S4.2-D; nv-stx7's ruling of 18 November 2026, superseding OD-AUZ-30 part I) the
        // system-home root's closed implicit set: an exact id match, never a role's actions, never a wildcard
        None if system_root && SYSTEM_ROOT_IMPLICIT_ACTIONS.contains(&action) => {
            Grounds::ImplicitSystemRoot
        }
        None => return Permission::Deny(Denied::NotPermitted),
    };
    if EVALUATE_ASSURANCE < row.min_assurance {
        return Permission::StepUp(row.min_assurance);
    }
    Permission::Allow(grounds)
}

#[cfg(test)]
#[path = "rbac_effective_tests.rs"]
mod effective_tests;

#[cfg(test)]
#[path = "rbac_system_tests.rs"]
mod system_tests;
