//! S1.17 (WP-D0-17): the lb's CP-018 admission in every build with CP-018 linked, so in a product build too (`default`
//! and `generic`, no bed feature; the bed's whole-pipeline tests are `tests.rs`
//! `wp_d0_17_cp018_bucket_policy_grants_and_denies_a_member`). The start admits `authz.cp018_provider` through
//! [`admit_cp018`] (`main.rs` `front_end_inputs`, the same step on both starts); a request's decision then takes the
//! evaluator its namespace's persisted selection names through [`evaluator_for`] and runs it through [`evaluate`],
//! exactly as `decide` does. Both halves (SEAM-14 INV-AUZ-62, §3.13 over §3.11.1): the admitted release is decided by
//! the REAL CP-018 `ProductPolicyEvaluator` over a `nv-stx-bucket-policy/1` document, and every other selection stays
//! 503 `AUZ_EVALUATOR_UNAVAILABLE`, never owner-only and never allow-all.
//!
//! The admission is process-wide and set once, so every test in this binary admits the same release, the double's
//! [`cp018_release`] (as `tests.rs` does); "absent admits nothing" is the parser's `None` (`config/tests.rs`
//! `s117_every_cp018_build_takes_the_cp018_provider_release`), on which the start admits nothing.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::num::NonZeroU64;

use nv_stx_auth::decision::{
    AuthzRequest, AuthzTarget, ChoiceError, DecisionEffect, EvaluatorChoice, PolicySnapshot,
    choose_evaluator,
};
use nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator;
use nv_stx_errors::{ErrorCode, auz};
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::id::{BucketId, NamespaceId, PackageId, PrincipalId, ReleaseId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{ProviderRef, Selection};
use nv_stx_types::{ActionId, Cbe as _, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::{admit_cp018, evaluate, evaluator_for};
use crate::pipeline::double::cp018_release;

const OWNER: u8 = 0x10;
const READER: u8 = 0x11;
const STRANGER: u8 = 0x13;

fn id16(b: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = b;
    a[15] = 0x5a;
    a
}
fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(1)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x20)).unwrap(),
    }
}
fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(b)).unwrap()
}
fn bucket() -> BucketId {
    BucketId::from_bytes(id16(0x30)).unwrap()
}
fn g(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

/// The same package under another release: a selection this lb did not admit.
fn other_release() -> ProviderRef {
    ProviderRef {
        release: ReleaseId::from_bytes([0x29; 16]).unwrap(),
        ..cp018_release()
    }
}

/// What `decide` passes `evaluator_for`: the namespace's persisted selection, as SEAM-03 serves it (DM-CBE).
fn selecting(s: &Selection<ProviderRef>) -> Result<EvaluatorChoice, ChoiceError> {
    choose_evaluator(Some(&s.to_cbe_vec()))
}

/// The bucket policy: READER may read every key, and is denied `s3:GetObject` under `secret/`; the owner is not named.
fn policy() -> Vec<u8> {
    let r = principal(READER).to_text();
    format!(
        concat!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":["#,
            r#"{{"effect":"allow","principals":[{{"principal":"{r}"}}],"actions":["s3:GetObject"],"resources":[{{"prefix":""}}]}},"#,
            r#"{{"effect":"deny","principals":[{{"principal":"{r}"}}],"actions":["s3:GetObject"],"resources":[{{"prefix":"secret/"}}]}}"#,
            r#"]}}"#
        ),
        r = r
    )
    .into_bytes()
}

/// The snapshot `decide` builds for a request by member `p` from read #2's Present pairs, with `doc` as the bucket's
/// stored policy.
fn snap(p: u8, doc: Vec<u8>) -> PolicySnapshot {
    PolicySnapshot {
        role_grants: None,
        scope: scope(),
        bucket: Some(bucket()),
        policy_generation: PolicyGeneration::new(7).unwrap(),
        bucket_owner: Some(principal(OWNER)),
        namespace_owner: Some(principal(0x12)),
        bucket_policy: Some((5, doc)),
        namespace_member: Some(principal(p)),
        guards: PolicyGuardSet::new(vec![
            (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
            (PolicyGuardKey::BucketPolicy { bucket: bucket() }, g(5)),
            (
                PolicyGuardKey::PrincipalMirror {
                    principal: principal(p),
                },
                g(4),
            ),
            (PolicyGuardKey::TenantMirror, g(6)),
        ])
        .unwrap(),
    }
}

/// One decision of `action` on `key` by `p` in a namespace selecting `selection`, through the lb's own steps.
fn decide(
    selection: &Selection<ProviderRef>,
    p: u8,
    action: &str,
    key: &str,
    doc: Vec<u8>,
) -> Result<DecisionEffect, ErrorCode> {
    let evaluator = evaluator_for(selecting(selection))?;
    let req = AuthzRequest {
        scope: scope(),
        principal: principal(p),
        action: action.parse::<ActionId>().unwrap(),
        target: AuthzTarget::Object(
            bucket(),
            ObjectKey::from_wire_bytes(key.as_bytes()).unwrap(),
        ),
    };
    evaluate(evaluator.as_ref(), &req, &snap(p, doc)).map(|d| d.effect)
}

/// A decision the evaluator made, and made a deny (any reason).
fn denied(r: Result<DecisionEffect, ErrorCode>) -> bool {
    matches!(r, Ok(DecisionEffect::Deny(_)))
}

#[test]
fn s117_allow_and_deny_the_admitted_release_is_decided_by_the_bucket_policy() {
    assert!(admit_cp018(cp018_release()));
    let sel = Selection::Selected(cp018_release());
    let ev = evaluator_for(selecting(&sel)).expect("the admitted release resolves");
    assert_eq!(&*ev.identity().name, ProductPolicyEvaluator::NAME);
    // ALLOW: a member the policy grants s3:GetObject (owner-only alone would deny a non-owner)
    assert_eq!(
        decide(&sel, READER, "s3:GetObject", "photos/1.jpg", policy()),
        Ok(DecisionEffect::Allow)
    );
    // ALLOW: the owner keeps its owner-only rights beside a policy
    assert_eq!(
        decide(&sel, OWNER, "s3:DeleteObject", "photos/1.jpg", policy()),
        Ok(DecisionEffect::Allow)
    );
    // DENY: an action the policy does not grant, a key a deny statement covers, and a member it does not name
    assert!(denied(decide(
        &sel,
        READER,
        "s3:DeleteObject",
        "photos/1.jpg",
        policy()
    )));
    assert!(denied(decide(
        &sel,
        READER,
        "s3:GetObject",
        "secret/1",
        policy()
    )));
    assert!(denied(decide(
        &sel,
        STRANGER,
        "s3:GetObject",
        "photos/1.jpg",
        policy()
    )));
    // DENY: a stored document that does not parse makes no decision, not even for the owner (503, never owner-only)
    assert_eq!(
        decide(
            &sel,
            OWNER,
            "s3:GetObject",
            "photos/1.jpg",
            br#"{"version":"v0"}"#.to_vec()
        ),
        Err(auz::AUZ_EVALUATOR_UNAVAILABLE)
    );
}

#[test]
fn s117_deny_another_release_stays_503_and_the_admission_is_never_replaced() {
    assert!(admit_cp018(cp018_release()));
    // DENY: a namespace selecting a release this lb did not admit, or another package's, is 503 for everyone, the owner
    // included (never owner-only, never allow-all)
    let other_package = ProviderRef {
        package: PackageId::from_bytes([0x28; 16]).unwrap(),
        ..cp018_release()
    };
    for selected in [other_release(), other_package] {
        for who in [OWNER, READER] {
            assert_eq!(
                decide(
                    &Selection::Selected(selected),
                    who,
                    "s3:GetObject",
                    "photos/1.jpg",
                    policy()
                ),
                Err(auz::AUZ_EVALUATOR_UNAVAILABLE)
            );
        }
    }
    // DENY: a second admission of another release is refused, and the first stays the only one
    assert!(!admit_cp018(other_release()));
    assert!(evaluator_for(selecting(&Selection::Selected(other_release()))).is_err());
    // PRESERVE: explicit none is owner-only, untouched by the admission: the owner is allowed, the reader is not
    assert_eq!(
        decide(
            &Selection::None,
            OWNER,
            "s3:GetObject",
            "photos/1.jpg",
            policy()
        ),
        Ok(DecisionEffect::Allow)
    );
    assert!(denied(decide(
        &Selection::None,
        READER,
        "s3:GetObject",
        "photos/1.jpg",
        policy()
    )));
}
