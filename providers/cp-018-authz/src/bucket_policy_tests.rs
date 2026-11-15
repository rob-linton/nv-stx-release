//! Both halves of CP-018's bucket-policy evaluator (SEAM-14 §3.13 over §3.11.1): what a policy grants, and every
//! request it must still deny.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::num::NonZeroU64;

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzError, AuthzRequest, AuthzTarget, DecisionEffect, DenyReason,
    PolicySnapshot,
};
use nv_stx_types::ActionId;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

use super::{BucketPolicy, PolicyError, ProductPolicyEvaluator};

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
const OWNER: u8 = 0x10;
const READER: u8 = 0x11;
const STRANGER: u8 = 0x13;

/// What an lb reads for a request by `p`, with `doc` as the bucket's policy (SEAM-14 §3.12 keys, each `Present`).
fn snap(p: u8, doc: Option<&str>) -> PolicySnapshot {
    PolicySnapshot {
        role_grants: None,
        scope: scope(),
        bucket: Some(bucket()),
        policy_generation: PolicyGeneration::new(7).unwrap(),
        bucket_owner: Some(principal(OWNER)),
        namespace_owner: Some(principal(0x12)),
        bucket_policy: doc.map(|d| (5, d.as_bytes().to_vec())),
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
fn object(k: &str) -> AuthzTarget {
    AuthzTarget::Object(bucket(), ObjectKey::from_wire_bytes(k.as_bytes()).unwrap())
}
fn req(p: u8, a: &str, t: AuthzTarget) -> AuthzRequest {
    AuthzRequest {
        scope: scope(),
        principal: principal(p),
        action: a.parse::<ActionId>().unwrap(),
        target: t,
    }
}
fn effect(p: u8, a: &str, t: AuthzTarget, doc: Option<&str>) -> DecisionEffect {
    let d = ProductPolicyEvaluator
        .evaluate(&req(p, a, t), &snap(p, doc))
        .unwrap();
    assert_eq!(&*d.binding.evaluator.name, ProductPolicyEvaluator::NAME);
    d.effect
}
fn doc(statements: &str) -> String {
    format!(r#"{{"version":"nv-stx-bucket-policy/1","statements":[{statements}]}}"#)
}
fn grant(effect: &str, who: &str, actions: &str, resources: &str) -> String {
    format!(
        r#"{{"sid":"s","effect":"{effect}","principals":[{who}],"actions":[{actions}],"resources":[{resources}]}}"#
    )
}
fn pr(b: u8) -> String {
    format!(r#"{{"principal":"{}"}}"#, principal(b).to_text())
}

#[test]
fn allow_a_named_principal_reads_under_its_prefix() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":"reports/"}"#,
    ));
    assert_eq!(
        effect(READER, "s3:GetObject", object("reports/q3.csv"), Some(&d)),
        DecisionEffect::Allow
    );
}

#[test]
fn allow_the_owner_keeps_owner_only_rights_beside_a_policy() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":"reports/"}"#,
    ));
    assert_eq!(
        effect(OWNER, "s3:PutObject", object("a"), Some(&d)),
        DecisionEffect::Allow
    );
    assert_eq!(
        effect(OWNER, "s3:PutObject", object("a"), None),
        DecisionEffect::Allow
    );
}

#[test]
fn allow_an_exact_key_a_plane_wildcard_and_a_whole_bucket_listing() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:*""#,
        r#"{"key":"index.html"},{"prefix":""}"#,
    ));
    assert_eq!(
        effect(READER, "s3:GetObject", object("index.html"), Some(&d)),
        DecisionEffect::Allow
    );
    assert_eq!(
        effect(
            READER,
            "s3:ListBucket",
            AuthzTarget::Bucket(bucket()),
            Some(&d)
        ),
        DecisionEffect::Allow
    );
}

/// CP-019's CreateBucket and bed seed write this document into every new bucket (`bucket_admin::OWNER_ONLY_POLICY`):
/// it parses and grants owner-only exactly.
#[test]
fn the_document_create_bucket_writes_is_owner_only() {
    let d = r#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;
    assert_eq!(
        effect(OWNER, "s3:GetObject", object("k"), Some(d)),
        DecisionEffect::Allow
    );
    assert_eq!(
        effect(READER, "s3:GetObject", object("k"), Some(d)),
        DecisionEffect::Deny(DenyReason::NotOwner)
    );
}

#[test]
fn deny_without_a_policy_a_non_owner_is_denied() {
    assert_eq!(
        effect(READER, "s3:GetObject", object("reports/q3.csv"), None),
        DecisionEffect::Deny(DenyReason::NotOwner)
    );
}

#[test]
fn deny_another_prefix_another_action_and_an_unlisted_principal() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":"reports/"}"#,
    ));
    assert!(matches!(
        effect(READER, "s3:GetObject", object("private/x"), Some(&d)),
        DecisionEffect::Deny(_)
    ));
    assert!(matches!(
        effect(READER, "s3:PutObject", object("reports/x"), Some(&d)),
        DecisionEffect::Deny(_)
    ));
    assert!(matches!(
        effect(STRANGER, "s3:GetObject", object("reports/x"), Some(&d)),
        DecisionEffect::Deny(_)
    ));
    // a prefix grant never covers a bucket-scoped action
    assert!(matches!(
        effect(
            READER,
            "s3:ListBucket",
            AuthzTarget::Bucket(bucket()),
            Some(&d)
        ),
        DecisionEffect::Deny(_)
    ));
}

#[test]
fn deny_an_explicit_deny_beats_the_owner_and_an_allow() {
    let d = doc(&format!(
        "{},{}",
        grant(
            "allow",
            &format!("{},{}", pr(READER), pr(OWNER)),
            r#""s3:GetObject""#,
            r#"{"prefix":""}"#
        ),
        grant(
            "deny",
            &format!("{},{}", pr(READER), pr(OWNER)),
            r#""s3:GetObject""#,
            r#"{"prefix":"secret/"}"#
        )
    ));
    assert!(matches!(
        effect(OWNER, "s3:GetObject", object("secret/k"), Some(&d)),
        DecisionEffect::Deny(_)
    ));
    assert!(matches!(
        effect(READER, "s3:GetObject", object("secret/k"), Some(&d)),
        DecisionEffect::Deny(_)
    ));
    assert_eq!(
        effect(READER, "s3:GetObject", object("open/k"), Some(&d)),
        DecisionEffect::Allow
    );
}

#[test]
fn deny_groups_and_conditions_fail_closed() {
    // an allow through a group, or with a condition, grants nothing
    let by_group = doc(&grant(
        "allow",
        r#"{"group":"gr_0d6x3k9qv1n4h8t2r7m5w0yb6c"}"#,
        r#""s3:GetObject""#,
        r#"{"prefix":""}"#,
    ));
    assert!(matches!(
        effect(READER, "s3:GetObject", object("k"), Some(&by_group)),
        DecisionEffect::Deny(_)
    ));
    let timed = doc(&format!(
        r#"{{"effect":"allow","principals":[{}],"actions":["s3:GetObject"],"resources":[{{"prefix":""}}],"conditions":{{"not_after":"1798761600000"}}}}"#,
        pr(READER)
    ));
    assert!(matches!(
        effect(READER, "s3:GetObject", object("k"), Some(&timed)),
        DecisionEffect::Deny(_)
    ));
    // a deny through a group holds even for the owner
    let deny_group = doc(&grant(
        "deny",
        r#"{"group":"gr_0d6x3k9qv1n4h8t2r7m5w0yb6c"}"#,
        r#""s3:GetObject""#,
        r#"{"prefix":""}"#,
    ));
    assert!(matches!(
        effect(OWNER, "s3:GetObject", object("k"), Some(&deny_group)),
        DecisionEffect::Deny(_)
    ));
}

#[test]
fn deny_a_stored_document_that_does_not_parse_is_no_decision() {
    let s = snap(
        READER,
        Some(r#"{"version":"nv-stx-bucket-policy/1","statements":[],"extra":1}"#),
    );
    let r = req(READER, "s3:GetObject", object("k"));
    assert_eq!(
        ProductPolicyEvaluator.evaluate(&r, &s).unwrap_err(),
        AuthzError::Unavailable
    );
}

#[test]
fn deny_a_policy_allow_without_the_bucket_policy_guard_stays_denied() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":""}"#,
    ));
    let mut s = snap(READER, Some(&d));
    s.guards = PolicyGuardSet::new(
        s.guards
            .pairs()
            .filter(|(k, _)| !matches!(k, PolicyGuardKey::BucketPolicy { .. }))
            .map(|(k, v)| (k.clone(), v))
            .collect(),
    )
    .unwrap();
    let e = ProductPolicyEvaluator
        .evaluate(&req(READER, "s3:GetObject", object("k")), &s)
        .unwrap()
        .effect;
    assert_eq!(e, DecisionEffect::Deny(DenyReason::GuardMissing));
}

#[test]
fn deny_a_snapshot_for_another_principal_is_never_overridden() {
    let d = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":""}"#,
    ));
    let mut s = snap(READER, Some(&d));
    s.namespace_member = Some(principal(STRANGER));
    let e = ProductPolicyEvaluator
        .evaluate(&req(READER, "s3:GetObject", object("k")), &s)
        .unwrap()
        .effect;
    assert_eq!(e, DecisionEffect::Deny(DenyReason::NotMember));
}

#[test]
fn the_parser_rejects_the_whole_document_on_any_departure() {
    let ok = grant(
        "allow",
        &pr(READER),
        r#""s3:GetObject""#,
        r#"{"prefix":""}"#,
    );
    assert!(BucketPolicy::parse(doc(&ok).as_bytes()).is_ok());
    let bad = [
        (
            r#"{"version":"v2","statements":[]}"#.to_owned(),
            PolicyError::Version,
        ),
        (
            doc(&grant(
                "allow",
                &pr(READER),
                r#""mgmt:user.create""#,
                r#"{"prefix":""}"#,
            )),
            PolicyError::Value("action"),
        ),
        (
            doc(&grant(
                "allow",
                &pr(READER),
                r#""s3:NoSuchAction""#,
                r#"{"prefix":""}"#,
            )),
            PolicyError::Value("action"),
        ),
        (
            doc(&grant(
                "allow",
                r#"{"principal":"*"}"#,
                r#""s3:GetObject""#,
                r#"{"prefix":""}"#,
            )),
            PolicyError::Value("principal"),
        ),
        (
            doc(&grant(
                "allow",
                r#"{"anyone":"x"}"#,
                r#""s3:GetObject""#,
                r#"{"prefix":""}"#,
            )),
            PolicyError::Malformed,
        ),
        (
            doc(&grant(
                "allow",
                &pr(READER),
                r#""s3:GetObject""#,
                r#"{"glob":"*"}"#,
            )),
            PolicyError::Malformed,
        ),
        (
            doc(&grant(
                "permit",
                &pr(READER),
                r#""s3:GetObject""#,
                r#"{"prefix":""}"#,
            )),
            PolicyError::Malformed,
        ),
        (
            doc(&grant("allow", "", r#""s3:GetObject""#, r#"{"prefix":""}"#)),
            PolicyError::Limits,
        ),
    ];
    for (d, want) in bad {
        assert_eq!(BucketPolicy::parse(d.as_bytes()).unwrap_err(), want, "{d}");
    }
    let many = vec![ok.as_str(); 101].join(",");
    assert_eq!(
        BucketPolicy::parse(doc(&many).as_bytes()).unwrap_err(),
        PolicyError::Limits
    );
    let big = vec![b' '; super::MAX_DOCUMENT + 1];
    assert_eq!(
        BucketPolicy::parse(&big).unwrap_err(),
        PolicyError::TooLarge
    );
}

/// WP-D0-17 PR-2: the three policy actions are the bucket owner's alone. ALLOW: the owner, with no document, under a
/// deny-everything document, and beside a grant to another member. DENY: a member, even with `s3:*` on every key, and
/// under a snapshot read for another principal.
#[test]
fn policy_actions_are_decided_by_ownership_alone() {
    let bucket_t = || AuthzTarget::Bucket(bucket());
    let grant_all = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:*""#,
        r#"{"prefix":""}"#,
    ));
    let deny_all = doc(&grant("deny", &pr(OWNER), r#""s3:*""#, r#"{"prefix":""}"#));
    for a in super::POLICY_ACTIONS {
        assert_eq!(
            effect(OWNER, a, bucket_t(), None),
            DecisionEffect::Allow,
            "{a}"
        );
        assert_eq!(
            effect(OWNER, a, bucket_t(), Some(&deny_all)),
            DecisionEffect::Allow,
            "{a}"
        );
        assert_eq!(
            effect(OWNER, a, bucket_t(), Some(&grant_all)),
            DecisionEffect::Allow,
            "{a}"
        );
        assert_eq!(
            effect(READER, a, bucket_t(), Some(&grant_all)),
            DecisionEffect::Deny(DenyReason::NotOwner),
            "{a}"
        );
        let mut s = snap(OWNER, None);
        s.namespace_member = Some(principal(STRANGER));
        let e = ProductPolicyEvaluator
            .evaluate(&req(OWNER, a, bucket_t()), &s)
            .unwrap()
            .effect;
        assert_eq!(e, DecisionEffect::Deny(DenyReason::NotMember), "{a}");
    }
}

/// WP-D2-05 task 2 (the XO's ruling (A): owner-only). DENY: a member granted `nvstx:*`, or the exact action, on every
/// key of the bucket still cannot create or revoke a destination grant. ALLOW: the bucket owner can, under the same
/// document and under a deny-everything document. SEAM-21 slice 1 (the XO's ruling D2: owner-only): the bucket-limits
/// read and write likewise.
#[test]
fn destination_grant_writes_are_the_bucket_owners_even_under_a_policy() {
    let bucket_t = || AuthzTarget::Bucket(bucket());
    for a in [
        "nvstx:CreateDestinationGrant",
        "nvstx:RevokeDestinationGrant",
        "nvstx:GetBucketLimits",
        "nvstx:PutBucketLimits",
    ] {
        let plane = doc(&grant(
            "allow",
            &pr(READER),
            r#""nvstx:*""#,
            r#"{"prefix":""}"#,
        ));
        let exact = doc(&grant(
            "allow",
            &pr(READER),
            &format!("\"{a}\""),
            r#"{"prefix":""}"#,
        ));
        let deny_all = doc(&grant(
            "deny",
            &pr(OWNER),
            r#""nvstx:*""#,
            r#"{"prefix":""}"#,
        ));
        for d in [&plane, &exact] {
            assert_eq!(
                effect(READER, a, bucket_t(), Some(d)),
                DecisionEffect::Deny(DenyReason::NotOwner),
                "{a}"
            );
            assert_eq!(
                effect(OWNER, a, bucket_t(), Some(d)),
                DecisionEffect::Allow,
                "{a}"
            );
        }
        assert_eq!(
            effect(OWNER, a, bucket_t(), Some(&deny_all)),
            DecisionEffect::Allow,
            "{a}"
        );
    }
}

#[test]
fn a_tagging_grant_never_authorizes_a_legal_hold() {
    // S4.6 Object Lock slice 1 (the SEAM-14 owner's condition 4): the hold is its own action, never implied by tagging
    let tagging = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:PutObjectTagging""#,
        r#"{"prefix":"reports/"}"#,
    ));
    assert_eq!(
        effect(
            READER,
            "s3:PutObjectTagging",
            object("reports/x"),
            Some(&tagging)
        ),
        DecisionEffect::Allow
    );
    for a in ["s3:PutObjectLegalHold", "s3:GetObjectLegalHold"] {
        assert!(
            matches!(
                effect(READER, a, object("reports/x"), Some(&tagging)),
                DecisionEffect::Deny(_)
            ),
            "{a}"
        );
    }
    // ALLOW: the owner holds both, and a grant naming the hold action authorizes exactly it
    for a in ["s3:PutObjectLegalHold", "s3:GetObjectLegalHold"] {
        assert_eq!(
            effect(OWNER, a, object("a"), None),
            DecisionEffect::Allow,
            "{a}"
        );
    }
    let hold = doc(&grant(
        "allow",
        &pr(READER),
        r#""s3:PutObjectLegalHold""#,
        r#"{"prefix":"reports/"}"#,
    ));
    assert_eq!(
        effect(
            READER,
            "s3:PutObjectLegalHold",
            object("reports/x"),
            Some(&hold)
        ),
        DecisionEffect::Allow
    );
    assert!(matches!(
        effect(
            READER,
            "s3:PutObjectTagging",
            object("reports/x"),
            Some(&hold)
        ),
        DecisionEffect::Deny(_)
    ));
}
