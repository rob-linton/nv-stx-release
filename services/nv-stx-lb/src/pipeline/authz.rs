//! Authorization (WP-D0-16 P5-3d-2, plan D7; SEAM-14 §3.11.1): one `ReadPolicyState` for the verified credential and
//! the request's bucket, retried exactly once on `AUZ_SERVICE_NOT_ASSIGNED` or `MD_GUARD_KEY_UNKNOWN`; the evaluator
//! the namespace's persisted selection names (explicit `none` is the core owner-only evaluator; a selected provider
//! has no admitted instance in this slice, so it is 503, never owner-only); the decision over the answer's snapshot.

use std::str::FromStr as _;
use std::sync::Arc;

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzRequest, AuthzTarget, ChoiceError, DecisionEffect,
    EvaluatorChoice, PolicySnapshot, choose_evaluator, resolve_evaluator,
};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::lb_adapter::{PolicyStateAnswer, ReadPolicyState};
use nv_stx_s3::op::{S3OperationId, VerifiedRequestEvidence};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{ActionId, Cbe as _, CredentialRef, NamespaceScope, PolicyGuardKey};

use crate::meta::{MetaClient, MetaHeader};

/// The SEAM-14 action of a served operation; `None` for any other (the op gate refused it before this point).
pub(crate) fn action_of(op: S3OperationId) -> Option<&'static str> {
    match op {
        S3OperationId::GetObject => Some("s3:GetObject"),
        S3OperationId::PutObject => Some("s3:PutObject"),
        _ => None,
    }
}

/// The guard keys of one object request (SEAM-14 §3.12): the namespace policy stripe, the credential, the principal's
/// and the tenant's namespace mirrors. Every one is a data-plane kind (SEAM-03 §3.16), at most 32.
fn guard_keys(ev: &VerifiedRequestEvidence) -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::NsPolicy { stripe: 0 },
        PolicyGuardKey::Credential {
            credential: ev.credential,
        },
        PolicyGuardKey::PrincipalMirror {
            principal: ev.principal,
        },
        PolicyGuardKey::TenantMirror,
    ]
}

/// How many `ReadPolicyState` calls one request may make: the first, and one retry after a reread of the endpoint
/// view (`AUZ_SERVICE_NOT_ASSIGNED`) or a refresh (`MD_GUARD_KEY_UNKNOWN`).
pub(crate) const POLICY_READS: usize = 2;

/// Plan D7 steps 1-2: the policy state, with the one retry. The bed's endpoint view is static, so the reread before the
/// retry rereads the same binding; the retry is real and counted.
///
/// # Errors
/// The SEAM-20 code ([`crate::meta::MetaError::policy_code`]) of the last failed read.
pub(crate) async fn read_policy_state(
    meta: &MetaClient,
    header: &MetaHeader,
    ev: &VerifiedRequestEvidence,
    bucket: &[u8],
) -> Result<PolicyStateAnswer, ErrorCode> {
    let req = ReadPolicyState {
        endpoint: ev.endpoint,
        endpoint_generation: ev.endpoint_generation,
        credential: CredentialRef {
            id: ev.credential,
            generation: ev.credential_generation,
        },
        guard_keys: guard_keys(ev),
        bucket: Some(bucket.to_vec()),
    };
    let mut last = err::ERR_INTERNAL;
    for attempt in 1..=POLICY_READS {
        match meta.read_policy_state(header, &req).await {
            Ok(answer) => return Ok(answer),
            Err(e) => {
                let code = e.policy_code();
                tracing::debug!(
                    attempt,
                    err.code = code.name(),
                    class = e.class(),
                    "ReadPolicyState failed"
                );
                last = code;
                // SEAM-14 INV-AUZ-62: one retry, only for the two codes SEAM-03 §3.16 names, never unbounded
                if code != auz::AUZ_SERVICE_NOT_ASSIGNED && code != md::MD_GUARD_KEY_UNKNOWN {
                    break;
                }
            }
        }
    }
    Err(last)
}

/// Plan D7 step 3: the evaluator a persisted selection names. Only an explicit `none` chooses owner-only; a missing
/// selection or an unavailable provider is 503, an undecodable one an internal fault.
///
/// # Errors
/// `AUZ_EVALUATOR_UNAVAILABLE` or `ERR_INTERNAL`.
pub(crate) fn evaluator_for(
    choice: Result<EvaluatorChoice, ChoiceError>,
) -> Result<Arc<dyn AuthorizationEvaluator>, ErrorCode> {
    let refused = |e: ChoiceError| match e {
        // SEAM-14 INV-AUZ-62 OD-AUZ-19: never owner-only for a missing selection or a missing provider
        ChoiceError::SelectionMissing | ChoiceError::ProviderUnavailable => {
            auz::AUZ_EVALUATOR_UNAVAILABLE
        }
        _ => {
            tracing::error!("a namespace's persisted authorization selection does not decode");
            err::ERR_INTERNAL
        }
    };
    let choice = choice.map_err(refused)?;
    // no provider instance is admitted on the lb in this slice (CP-018 is out of scope): a selected provider denies
    resolve_evaluator(&choice, |_| None).map_err(refused)
}

/// Plan D7 steps 3-5: the decision for `ev`'s principal on (bucket, key) over the answer.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for a bucket the answer reports absent (in this namespace; a foreign one answers the
/// same), `AUZ_DENIED`, or the evaluator's code.
pub(crate) fn decide(
    scope: &NamespaceScope,
    op: S3OperationId,
    key: Option<&[u8]>,
    ev: &VerifiedRequestEvidence,
    answer: &PolicyStateAnswer,
) -> Result<(), ErrorCode> {
    // SEAM-07 INV-S3-14: a bucket outside this namespace is absent here, byte for byte as one that exists nowhere
    let Some(bucket) = answer.bucket.as_ref() else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    let evaluator = evaluator_for(choose_evaluator(Some(
        &answer.namespace_authority.authz_selection.to_cbe_vec(),
    )))?;
    let internal = |what: &str| {
        tracing::error!(what, "an authorized request's target cannot be formed");
        err::ERR_INTERNAL
    };
    let action = action_of(op)
        .and_then(|a| ActionId::from_str(a).ok())
        .ok_or_else(|| internal("action"))?;
    let key = key
        .and_then(|k| ObjectKey::from_wire_bytes(k).ok())
        .ok_or_else(|| internal("object key"))?;
    let req = AuthzRequest {
        scope: *scope,
        principal: ev.principal,
        action,
        target: AuthzTarget::Object(bucket.bucket, key),
    };
    let snap = PolicySnapshot {
        scope: *scope,
        bucket: Some(bucket.bucket),
        policy_generation: answer.namespace_authority.policy_generation,
        bucket_owner: answer.bucket_owner,
        namespace_owner: answer.namespace_owner,
        bucket_policy: answer
            .bucket_policy
            .as_ref()
            .map(|p| (p.generation.get(), p.document.clone().unwrap_or_default())),
        // SEAM-14 INV-AUZ-62: membership only for the verified principal, and only because the grant's namespace was
        // checked against the endpoint's (SEAM-07 INV-S3-03)
        namespace_member: Some(ev.principal),
    };
    match evaluator.evaluate(&req, &snap) {
        Ok(d) => match d.effect {
            DecisionEffect::Allow => Ok(()),
            denied => {
                tracing::debug!(effect = ?denied, "authorization denied");
                Err(auz::AUZ_DENIED)
            }
        },
        Err(e) => {
            let code = auz::AUZ_EVALUATOR_UNAVAILABLE;
            // SEAM-20 INV-ERR-37: an evaluator error is logged with err.kind and err.code before its 503; no bucket,
            // key or access key ID
            tracing::warn!(
                err.code = code.name(),
                err.kind = nv_stx_errors::registry::lookup(code).map(|r| r.kind().public_code()),
                reason = ?e,
                "the authorization evaluator made no decision; refused 503"
            );
            Err(code)
        }
    }
}
