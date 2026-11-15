//! CP-018's product authorization evaluator: the bucket policy of SEAM-14 §3.13 (grammar `nv-stx-bucket-policy/1`)
//! over the owner-only base of §3.11.1, as the namespace's selected authorization provider (§3.11, 0.14).
//!
//! The document reaches the evaluator as opaque bytes in [`PolicySnapshot::bucket_policy`], fenced by the snapshot's
//! `BucketPolicy(bucket)` guard. Core never parses it. This module does, strictly: an unknown field, an unknown
//! action, a management action or a limit breach rejects the whole document.
//!
//! Evaluation, per SEAM-14 §3.13 "Evaluation":
//! 1. A matching `deny` statement denies, the bucket owner included.
//! 2. Otherwise the owner-only result, when it allows.
//! 3. Otherwise a matching `allow` statement allows.
//! 4. Otherwise the owner-only result (a deny).
//!
//! What this slice cannot evaluate fails closed: group membership and the `not_before`/`not_after` conditions
//! need group records and trusted time, which the snapshot does not carry yet. A statement that names a group, or
//! has a condition, never makes an allow match and always makes a deny match (for a group, when the group could hold
//! the principal). A stored document that does not parse is [`AuthzError::Unavailable`]: no decision, so the caller
//! answers 503 and never falls back to owner-only.

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzDecision, AuthzError, AuthzRequest, AuthzTarget, DecisionEffect,
    DenyReason, EvaluatorIdentity, OwnerOnlyEvaluator, PolicySnapshot,
};
use nv_stx_types::guard::PolicyGuardKey;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::name::ObjectKey;
use serde::Deserialize;

/// The grammar version a document must name.
pub const VERSION: &str = "nv-stx-bucket-policy/1";
/// Largest document, in bytes (SEAM-14 §3.13 "Limits").
pub const MAX_DOCUMENT: usize = 20 * 1024;
/// Most statements in one document.
pub const MAX_STATEMENTS: usize = 100;
/// Most principals, and most resources, in one statement.
pub const MAX_PER_STATEMENT: usize = 64;

/// Why a document was rejected. Diagnostic only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// Over [`MAX_DOCUMENT`].
    TooLarge,
    /// Not the grammar: bad JSON, an unknown field or a wrong type.
    Malformed,
    /// Another `version`.
    Version,
    /// Over a statement, principal or resource limit, or a statement with none of them.
    Limits,
    /// A principal, action, resource or condition value that is not valid.
    Value(&'static str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDocument {
    version: String,
    statements: Vec<WireStatement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireStatement {
    #[serde(default)]
    #[allow(dead_code)]
    sid: Option<String>,
    effect: WireEffect,
    principals: Vec<WirePrincipal>,
    actions: Vec<String>,
    resources: Vec<WireResource>,
    #[serde(default)]
    conditions: Option<WireConditions>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireEffect {
    Allow,
    Deny,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WirePrincipal {
    Principal(String),
    Group(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireResource {
    Prefix(String),
    Key(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireConditions {
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Who {
    Principal(PrincipalId),
    Group,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Action {
    Exact(String),
    /// `s3:*` or `nvstx:*`: every action of that plane.
    Plane(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Resource {
    Prefix(String),
    Key(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Statement {
    deny: bool,
    principals: Vec<Who>,
    actions: Vec<Action>,
    resources: Vec<Resource>,
    conditional: bool,
}

/// A parsed, validated bucket policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketPolicy {
    statements: Vec<Statement>,
}

/// The `s3:` data actions a document may name: the owner lists and the Object Lock actions of
/// [`OwnerOnlyEvaluator`], plus the provider-only object actions of the SEAM-14 §3.10 action map.
fn known_s3_action(a: &str) -> bool {
    OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS.contains(&a)
        || OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS.contains(&a)
        || OwnerOnlyEvaluator::OBJECT_LOCK_ACTIONS.contains(&a)
        || a == "s3:BypassGovernanceRetention"
}

fn parse_action(a: &str) -> Result<Action, PolicyError> {
    match a {
        "s3:*" => return Ok(Action::Plane("s3:")),
        "nvstx:*" => return Ok(Action::Plane("nvstx:")),
        _ => {}
    }
    // Per SEAM-14 §3.13, only data actions; a management action (or any other plane) rejects the document
    let syntax = a.parse::<nv_stx_types::ActionId>().is_ok();
    if syntax && (known_s3_action(a) || a.starts_with("nvstx:")) {
        Ok(Action::Exact(a.to_owned()))
    } else {
        Err(PolicyError::Value("action"))
    }
}

fn parse_millis(s: &str) -> Result<(), PolicyError> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.starts_with('0') && s.len() > 1)
    {
        return Err(PolicyError::Value("condition"));
    }
    s.parse::<u64>()
        .map(|_| ())
        .map_err(|_| PolicyError::Value("condition"))
}

impl BucketPolicy {
    /// Parses and validates a stored or submitted document.
    ///
    /// # Errors
    /// [`PolicyError`] for any departure from the grammar; the whole document is rejected.
    pub fn parse(doc: &[u8]) -> Result<Self, PolicyError> {
        if doc.len() > MAX_DOCUMENT {
            return Err(PolicyError::TooLarge);
        }
        let wire: WireDocument = serde_json::from_slice(doc).map_err(|_| PolicyError::Malformed)?;
        if wire.version != VERSION {
            return Err(PolicyError::Version);
        }
        if wire.statements.len() > MAX_STATEMENTS {
            return Err(PolicyError::Limits);
        }
        let mut statements = Vec::with_capacity(wire.statements.len());
        for s in wire.statements {
            if s.principals.is_empty()
                || s.actions.is_empty()
                || s.resources.is_empty()
                || s.principals.len() > MAX_PER_STATEMENT
                || s.resources.len() > MAX_PER_STATEMENT
                || s.actions.len() > MAX_PER_STATEMENT
            {
                return Err(PolicyError::Limits);
            }
            let principals = s
                .principals
                .into_iter()
                .map(|p| match p {
                    WirePrincipal::Principal(t) => PrincipalId::parse_text(&t)
                        .map(Who::Principal)
                        .map_err(|_| PolicyError::Value("principal")),
                    WirePrincipal::Group(t) if t.starts_with("gr_") && t.len() > 3 => {
                        Ok(Who::Group)
                    }
                    WirePrincipal::Group(_) => Err(PolicyError::Value("group")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let actions = s
                .actions
                .iter()
                .map(|a| parse_action(a))
                .collect::<Result<Vec<_>, _>>()?;
            let resources = s
                .resources
                .into_iter()
                .map(|r| match r {
                    WireResource::Key(k) => ObjectKey::from_wire_bytes(k.as_bytes())
                        .map(|_| Resource::Key(k))
                        .map_err(|_| PolicyError::Value("resource key")),
                    WireResource::Prefix(p) if p.len() <= 1024 => Ok(Resource::Prefix(p)),
                    WireResource::Prefix(_) => Err(PolicyError::Value("resource prefix")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let conditional = match &s.conditions {
                None => false,
                Some(c) => {
                    if c.not_before.is_none() && c.not_after.is_none() {
                        return Err(PolicyError::Value("condition"));
                    }
                    for v in c.not_before.iter().chain(c.not_after.iter()) {
                        parse_millis(v)?;
                    }
                    true
                }
            };
            statements.push(Statement {
                deny: matches!(s.effect, WireEffect::Deny),
                principals,
                actions,
                resources,
                conditional,
            });
        }
        Ok(Self { statements })
    }

    /// Whether a statement of `deny` (or allow) effect applies to the request, failing closed on what this slice
    /// cannot evaluate (module docs).
    fn applies(&self, deny: bool, req: &AuthzRequest) -> bool {
        self.statements
            .iter()
            .filter(|s| s.deny == deny)
            .any(|s| statement_applies(s, req))
    }
}

fn statement_applies(s: &Statement, req: &AuthzRequest) -> bool {
    let named = s
        .principals
        .iter()
        .any(|w| matches!(w, Who::Principal(p) if *p == req.principal));
    let maybe_in_group = s.principals.iter().any(|w| matches!(w, Who::Group));
    // an allow needs the principal named and no condition; a deny holds for a group that may hold the principal and
    // whatever its condition says
    let principal = if s.deny {
        named || maybe_in_group
    } else {
        named && !s.conditional
    };
    if !principal {
        return false;
    }
    let action = req.action.as_str();
    let action_ok = s.actions.iter().any(|a| match a {
        Action::Exact(x) => x == action,
        Action::Plane(p) => action.starts_with(p),
    });
    if !action_ok {
        return false;
    }
    match &req.target {
        AuthzTarget::Namespace => false,
        // a bucket-scoped action is on the whole bucket: only a statement over every key covers it
        AuthzTarget::Bucket(_) => s
            .resources
            .iter()
            .any(|r| matches!(r, Resource::Prefix(p) if p.is_empty())),
        AuthzTarget::Object(_, key) => {
            let k = key.as_str();
            s.resources.iter().any(|r| match r {
                Resource::Key(x) => x == k,
                Resource::Prefix(p) => k.starts_with(p.as_str()),
            })
        }
        // a target kind this slice does not know: a deny holds, an allow does not
        _ => s.deny,
    }
}

/// The bucket-owner-pinned actions: decided by bucket ownership alone, never by the document. The bucket-policy
/// management actions (WP-D0-17 PR-2), and (WP-D2-05 task 2, the XO's ruling (A): owner-only) the destination-grant
/// writes, so a stored `nvstx:*` or exact allow statement never hands another principal the right to grant or revoke
/// derived-output authority on the bucket. (SEAM-21 slice 1, the XO's ruling D2: owner-only) The bucket-limits read
/// and write too, so no policy statement hands another principal the bucket's limits.
// SEAM-14 INV-AUZ-36: a destination grant is the bucket owner's to give, never a policy document's
pub const POLICY_ACTIONS: &[&str] = &[
    "s3:PutBucketPolicy",
    "s3:GetBucketPolicy",
    "s3:DeleteBucketPolicy",
    "nvstx:CreateDestinationGrant",
    "nvstx:RevokeDestinationGrant",
    "nvstx:GetBucketLimits",
    "nvstx:PutBucketLimits",
];

/// CP-018's product evaluator: the bucket policy over the owner-only base (module docs).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductPolicyEvaluator;

impl ProductPolicyEvaluator {
    /// Its identity, `cp-018.bucket-policy/1`.
    pub const NAME: &'static str = "cp-018.bucket-policy";
}

impl AuthorizationEvaluator for ProductPolicyEvaluator {
    fn identity(&self) -> EvaluatorIdentity {
        EvaluatorIdentity {
            name: Self::NAME.into(),
            generation: 1,
        }
    }

    fn evaluate(
        &self,
        req: &AuthzRequest,
        snap: &PolicySnapshot,
    ) -> Result<AuthzDecision, AuthzError> {
        let mut decision = OwnerOnlyEvaluator.evaluate(req, snap)?;
        decision.binding.evaluator = self.identity();
        let Some(bucket) = req.target.bucket() else {
            return Ok(decision);
        };
        // only a base that read this request's own snapshot and bucket may be overridden either way: a mismatch, a
        // missing member, an unknown owner or a missing guard stays the base's deny
        let consults = matches!(
            decision.effect,
            DecisionEffect::Allow
                | DecisionEffect::Deny(DenyReason::NotOwner | DenyReason::ActionNotPermitted)
        );
        let complete = |d: &AuthzDecision| {
            d.binding
                .guards
                .pairs()
                .any(|(k, _)| *k == PolicyGuardKey::BucketPolicy { bucket: *bucket })
                && d.binding.guards.pairs().count() == 4
        };
        // WP-D0-17 PR-2: the policy's own management is the bucket owner's alone, never the document's to grant or deny,
        // so no policy can lock its owner out or hand its rewrite to another principal
        if POLICY_ACTIONS.contains(&req.action.as_str())
            && matches!(req.target, AuthzTarget::Bucket(_))
        {
            if consults {
                // S4.7 slice 3: a namespace.admin binding of the member stands with ownership for the bucket limits
                // (`role_allows` holds only for those actions); the document still grants nothing here
                decision.effect = if snap.bucket_owner.as_ref() != Some(&req.principal)
                    && !nv_stx_auth::decision::role_allows(req, snap)
                {
                    DecisionEffect::Deny(DenyReason::NotOwner)
                } else if complete(&decision) {
                    DecisionEffect::Allow
                } else {
                    DecisionEffect::Deny(DenyReason::GuardMissing)
                };
            }
            return Ok(decision);
        }
        let Some((_, doc)) = snap.bucket_policy.as_ref().filter(|_| consults) else {
            return Ok(decision);
        };
        let policy = BucketPolicy::parse(doc).map_err(|e| {
            tracing::warn!(reason = ?e, "a stored bucket policy does not parse; no decision");
            AuthzError::Unavailable
        })?;
        // per SEAM-14 §3.13, a matching deny denies, the owner included
        if policy.applies(true, req) {
            decision.effect = DecisionEffect::Deny(DenyReason::ActionNotPermitted);
            return Ok(decision);
        }
        if decision.effect == DecisionEffect::Allow || !policy.applies(false, req) {
            return Ok(decision);
        }
        // a policy allow binds the guards an owner's allow binds: the stripe, both mirrors and the bucket's policy
        // guard (which fences the document); without all of them it stays denied
        if complete(&decision) {
            decision.effect = DecisionEffect::Allow;
        } else {
            decision.effect = DecisionEffect::Deny(DenyReason::GuardMissing);
        }
        Ok(decision)
    }
}

#[cfg(test)]
#[path = "bucket_policy_tests.rs"]
mod tests;
