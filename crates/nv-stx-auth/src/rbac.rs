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
use nv_stx_types::id::{BucketId, GroupId, NamespaceId, NodeId, PrincipalId, RoleId, TenantId};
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
