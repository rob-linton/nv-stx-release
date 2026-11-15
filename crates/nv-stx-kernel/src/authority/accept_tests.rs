//! CT-AUZ-19 (SEAM-14 §3.11 kernel acceptance, unit; D36 P5-3d-3a G1): `accept_decision`, both halves. Each DENY uses
//! a fixture that passes every earlier check and asserts its own variant. The PRESERVE digests come from an oracle that
//! is independent of `PolicyGuardSet`'s encoder and of `guard_digest`. It hand-encodes the SEAM-02 §3.13b/§3.16
//! bytes (a 4-byte count, then each pair's u16 variant code, payload and u64 generation, in byte order) and hashes them
//! here with SHA-256. Python's `hashlib` over the same bytes gave the hex constants below, a second implementation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::authority::s3_input_tests as fx;
use crate::authority::{AuthenticatedNamespaceAuthority, AuthorityRefusal};
use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzRequest, DenyReason, OwnerOnlyEvaluator, PolicySnapshot,
};
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::id::BucketId;
use nv_stx_types::name::ObjectKey;

const BUCKET: u8 = 0x30;
/// `python3 -I -c` hashlib SHA-256, first 16 bytes, over the hand-encoded set with BucketPolicy at generation 5.
const ORACLE_HEX_BUCKET_5: &str = "08566987e75f77d3d8309021dbbf7837";
/// The same, with BucketPolicy at generation 8 and nothing else changed.
const ORACLE_HEX_BUCKET_8: &str = "306f5f82059a931c3e7d4c707a1486a3";

fn g(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}
fn bucket() -> BucketId {
    BucketId::from_bytes([BUCKET; 16]).unwrap()
}
fn target_key(k: &[u8]) -> AuthzTarget {
    AuthzTarget::Object(bucket(), ObjectKey::from_wire_bytes(k).unwrap())
}
fn target() -> AuthzTarget {
    target_key(b"k")
}
fn action(a: &str) -> ActionId {
    a.parse().unwrap()
}
fn get() -> ActionId {
    action("s3:GetObject")
}
fn principal() -> PrincipalId {
    fx::principal_id(fx::PRINCIPAL)
}

/// The five pairs the lb reads for the fixture's GET (SEAM-14 §3.12), with the bucket guard at `bucket_gen` and the
/// credential at `credential_gen`.
fn read(bucket_gen: u64, credential_gen: u64) -> Vec<(PolicyGuardKey, NonZeroU64)> {
    vec![
        (PolicyGuardKey::NsPolicy { stripe: 9 }, g(fx::POLICY_GEN)),
        (
            PolicyGuardKey::BucketPolicy { bucket: bucket() },
            g(bucket_gen),
        ),
        (
            PolicyGuardKey::Credential {
                credential: fx::credential_id(fx::CREDENTIAL),
            },
            g(credential_gen),
        ),
        (
            PolicyGuardKey::PrincipalMirror {
                principal: principal(),
            },
            g(6),
        ),
        (PolicyGuardKey::TenantMirror, g(2)),
    ]
}
fn set(pairs: Vec<(PolicyGuardKey, NonZeroU64)>) -> PolicyGuardSet {
    PolicyGuardSet::new(pairs).unwrap()
}
fn snapshot(bucket_gen: u64) -> PolicyGuardSet {
    set(read(bucket_gen, fx::CREDENTIAL_GEN))
}

/// The real owner-only evaluator's decision for the fixture's GET over `guards`.
fn decide(guards: &PolicyGuardSet) -> AuthzDecision {
    let scope = fx::scope(fx::NS);
    OwnerOnlyEvaluator
        .evaluate(
            &AuthzRequest {
                scope,
                principal: principal(),
                action: get(),
                target: target(),
            },
            &PolicySnapshot {
                role_grants: None,
                scope,
                bucket: Some(bucket()),
                policy_generation: PolicyGeneration::new(fx::POLICY_GEN).unwrap(),
                bucket_owner: Some(principal()),
                namespace_owner: None,
                bucket_policy: None,
                namespace_member: Some(principal()),
                guards: guards.clone(),
            },
        )
        .unwrap()
}

fn accept(snap: &PolicyGuardSet, d: &AuthzDecision) -> Result<AcceptedDecision, AcceptRefusal> {
    accept_decision(&fx::input(), snap, &target(), &get(), d)
}

/// An allowed decision over `snapshot(5)` whose binding `f` alters, and the result of accepting it over `snap`.
fn accept_altered(
    snap: &PolicyGuardSet,
    f: impl FnOnce(&mut AuthzDecision),
) -> Result<AcceptedDecision, AcceptRefusal> {
    let mut d = decide(&snapshot(5));
    assert_eq!(
        d.effect,
        DecisionEffect::Allow,
        "harness: the base decision allows"
    );
    f(&mut d);
    accept(snap, &d)
}

/// The oracle: SHA-256 over hand-encoded DM-CBE bytes of the expected accepted set, first 16 bytes.
fn oracle(bucket_gen: u64) -> [u8; 16] {
    let b = oracle_bytes(bucket_gen);
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_ref()[..16]);
    out
}

/// The hand-encoded DM-CBE bytes of the expected accepted set (never `PolicyGuardSet`'s encoder).
fn oracle_bytes(bucket_gen: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(5u32.to_be_bytes());
    // NsPolicy { stripe: 9 } at the policy generation
    b.extend(0x0001u16.to_be_bytes());
    b.extend(9u16.to_be_bytes());
    b.extend(fx::POLICY_GEN.to_be_bytes());
    // BucketPolicy { bucket }
    b.extend(0x0002u16.to_be_bytes());
    b.extend([BUCKET; 16]);
    b.extend(bucket_gen.to_be_bytes());
    // Credential { credential } at the verified generation
    b.extend(0x0004u16.to_be_bytes());
    b.extend([fx::CREDENTIAL; 16]);
    b.extend(fx::CREDENTIAL_GEN.to_be_bytes());
    // PrincipalMirror { principal }
    b.extend(0x0005u16.to_be_bytes());
    b.extend([fx::PRINCIPAL; 16]);
    b.extend(6u64.to_be_bytes());
    // TenantMirror
    b.extend(0x0006u16.to_be_bytes());
    b.extend(2u64.to_be_bytes());
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// PRESERVE: the accepted set is the decision's consumed pairs plus `Credential(c)` at the verified generation, in
/// canonical order, and its digest equals both oracles. The principal, scope and recomputed target digest are the
/// request's.
#[test]
fn ct_auz_19_preserve_the_accepted_set_and_digest_equal_the_oracle() {
    let snap = snapshot(5);
    let d = decide(&snap);
    assert_eq!(d.effect, DecisionEffect::Allow);
    let a = accept(&snap, &d).unwrap();
    let got: Vec<_> = a.guards().pairs().map(|(k, g)| (k.clone(), g)).collect();
    // `read` lists the pairs in their byte order; the accepted set is exactly that list
    assert_eq!(got, read(5, fx::CREDENTIAL_GEN));
    assert_eq!(a.guard_digest(), oracle(5));
    assert_eq!(hex(&a.guard_digest()), ORACLE_HEX_BUCKET_5);
    assert_eq!(a.principal(), principal());
    assert_eq!(*a.scope(), fx::scope(fx::NS));
    assert_eq!(
        a.target_digest(),
        nv_stx_auth::decision::target_digest(&fx::scope(fx::NS), &target())
    );
}

/// SEC MED-1 PRESERVE (D36 P5-3d-3a gate): the real owner-only decision, accepted by the real `accept_decision` for the
/// fixture's bound input, builds the authority through `from_s3`, with the input's principal and namespace. DENY on
/// the same fixture: that acceptance presented with the bound input of another request (another principal, through
/// the real `bind`) is `DecisionMismatch`, so no authority exists for it.
#[test]
fn preserve_from_s3_takes_the_real_acceptance_of_the_same_request() {
    let snap = snapshot(5);
    let accepted = accept(&snap, &decide(&snap)).unwrap();
    let input = fx::input();
    let a = AuthenticatedNamespaceAuthority::from_s3(&input, &accepted).unwrap();
    assert_eq!(a.principal().principal, principal());
    assert_eq!(*a.scope(), fx::scope(fx::NS));
    let mut ev = fx::evidence();
    ev.principal = fx::principal_id(fx::PRINCIPAL + 1);
    let mut c = fx::credential();
    c.principal = ev.principal;
    let other = fx::bind_with(ev, c, fx::checked(fx::NS)).unwrap();
    assert_eq!(
        AuthenticatedNamespaceAuthority::from_s3(&other, &accepted).err(),
        Some(AuthorityRefusal::DecisionMismatch)
    );
}

/// PRESERVE (G2): a change of the bucket guard's generation alone changes the accepted digest, to the second oracle
/// value, so a decision cached under the old bucket owner cannot be reused.
#[test]
fn ct_auz_19_preserve_a_bucket_policy_generation_change_alone_changes_the_digest() {
    let snap = snapshot(8);
    let a = accept(&snap, &decide(&snap)).unwrap();
    assert_eq!(a.guard_digest(), oracle(8));
    assert_eq!(hex(&a.guard_digest()), ORACLE_HEX_BUCKET_8);
    assert_ne!(oracle(8), oracle(5));
}

/// DENY 1: a decision that is not `Allow` is refused, whatever else it binds.
#[test]
fn ct_auz_19_deny_not_allowed() {
    let denied = DecisionEffect::Deny(DenyReason::NotOwner);
    assert_eq!(
        accept_altered(&snapshot(5), |d| d.effect = denied).err(),
        Some(AcceptRefusal::NotAllowed(denied))
    );
}

/// DENY 2: an allowed decision for another principal.
#[test]
fn ct_auz_19_deny_principal_mismatch() {
    assert_eq!(
        accept_altered(&snapshot(5), |d| d.binding.principal =
            fx::principal_id(fx::PRINCIPAL + 1))
        .err(),
        Some(AcceptRefusal::PrincipalMismatch)
    );
}

/// DENY 3: an allowed decision read at another policy generation.
#[test]
fn ct_auz_19_deny_policy_generation_mismatch() {
    assert_eq!(
        accept_altered(&snapshot(5), |d| {
            d.binding.policy_generation = PolicyGeneration::new(fx::POLICY_GEN + 1).unwrap();
        })
        .err(),
        Some(AcceptRefusal::PolicyGenerationMismatch)
    );
}

/// DENY 4: another target or action. The binding's digest names key `k`, and the request acts on key `k2`: the kernel
/// recomputes the digest from the request and never copies it from the binding. A binding digest of another key, or
/// another action with the right digest, is refused too.
#[test]
fn ct_auz_19_deny_target_mismatch() {
    let snap = snapshot(5);
    let d = decide(&snap);
    assert_eq!(
        accept_decision(&fx::input(), &snap, &target_key(b"k2"), &get(), &d).err(),
        Some(AcceptRefusal::TargetMismatch)
    );
    assert_eq!(
        accept_altered(&snap, |d| {
            d.binding.target_digest =
                nv_stx_auth::decision::target_digest(&fx::scope(fx::NS), &target_key(b"k2"));
        })
        .err(),
        Some(AcceptRefusal::TargetMismatch)
    );
    assert_eq!(
        accept_altered(&snap, |d| d.binding.action = action("s3:PutObject")).err(),
        Some(AcceptRefusal::TargetMismatch)
    );
}

/// DENY 5: a bound pair the snapshot does not hold (an invented pair), or holds at another generation (an altered
/// one).
#[test]
fn ct_auz_19_deny_guard_not_read() {
    let snap = snapshot(5);
    let with = |extra: (PolicyGuardKey, NonZeroU64), drop: Option<PolicyGuardKey>| {
        move |d: &mut AuthzDecision| {
            let mut pairs: Vec<_> = d
                .binding
                .guards
                .pairs()
                .filter(|(k, _)| drop.as_ref() != Some(*k))
                .map(|(k, g)| (k.clone(), g))
                .collect();
            pairs.push(extra);
            d.binding.guards = set(pairs);
        }
    };
    let invented = (
        PolicyGuardKey::PrincipalMirror {
            principal: fx::principal_id(fx::PRINCIPAL + 1),
        },
        g(1),
    );
    assert_eq!(
        accept_altered(&snap, with(invented, None)).err(),
        Some(AcceptRefusal::GuardNotRead)
    );
    let bucket_key = PolicyGuardKey::BucketPolicy { bucket: bucket() };
    let altered = (bucket_key.clone(), g(6));
    assert_eq!(
        accept_altered(&snap, with(altered, Some(bucket_key))).err(),
        Some(AcceptRefusal::GuardNotRead)
    );
}

/// DENY 6: `Credential(c)` at another generation than the verified one, higher or lower: bound by the decision (and
/// so read), or only read by the snapshot. An authority with no verified credential (the test authority) cannot be
/// passed at all since `accept_decision` takes the bound `S3AuthorityInput`, which always holds one: the module's
/// compile-fail doctest proves it, with its compiling twin.
#[test]
fn ct_auz_19_deny_credential_generation_mismatch() {
    let credential_key = PolicyGuardKey::Credential {
        credential: fx::credential_id(fx::CREDENTIAL),
    };
    for other in [fx::CREDENTIAL_GEN + 1, fx::CREDENTIAL_GEN - 1] {
        let snap = set(read(5, other));
        // the decision binds the credential pair it read
        let bind_credential = |d: &mut AuthzDecision| {
            let mut pairs: Vec<_> = d
                .binding
                .guards
                .pairs()
                .map(|(k, g)| (k.clone(), g))
                .collect();
            pairs.push((credential_key.clone(), g(other)));
            d.binding.guards = set(pairs);
        };
        assert_eq!(
            accept_altered(&snap, bind_credential).err(),
            Some(AcceptRefusal::CredentialGenerationMismatch),
            "bound at {other}"
        );
        // the owner-only decision, which never binds it, over a snapshot that read it at another generation
        assert_eq!(
            accept(&snap, &decide(&snap)).err(),
            Some(AcceptRefusal::CredentialGenerationMismatch),
            "read at {other}"
        );
    }
    // PRESERVE on the same fixture: read at the verified generation, accepted
    let snap = snapshot(5);
    assert!(accept(&snap, &decide(&snap)).is_ok());
}

/// B6 (SEAM-08 `Dispatch.policy_guards` carries these bytes in P5-3d-3b): `guard_bytes()` is the DM-CBE encoding the
/// digest is of. Its bytes equal the hand-built oracle encoding; `guard_digest` over the set decoded from them equals
/// `guard_digest()`; decoding gives back `guards()`. With BucketPolicy at another generation the bytes differ, at
/// exactly the oracle's position.
#[test]
fn ct_auz_19_preserve_the_guard_bytes_are_the_encoding_the_digest_is_of() {
    use nv_stx_types::canon::Cbe as _;
    let snap = snapshot(5);
    let a = accept(&snap, &decide(&snap)).unwrap();
    assert_eq!(a.guard_bytes(), oracle_bytes(5).as_slice());
    let decoded = PolicyGuardSet::from_cbe_slice(a.guard_bytes()).unwrap();
    assert_eq!(&decoded, a.guards());
    assert_eq!(guard_digest(&decoded), a.guard_digest());
    // the digest is SHA-256 over exactly these bytes (the oracle's own hash of its bytes)
    assert_eq!(a.guard_digest(), oracle(5));
    let snap8 = snapshot(8);
    let a8 = accept(&snap8, &decide(&snap8)).unwrap();
    assert_eq!(a8.guard_bytes(), oracle_bytes(8).as_slice());
    assert_ne!(a8.guard_bytes(), a.guard_bytes());
}

/// DENY 7: a bound set that is full (`MAX_POLICY_GUARDS` pairs, all read) leaves no room for the credential: refused,
/// never truncated and never accepted without it.
#[test]
fn ct_auz_19_deny_malformed() {
    let full = set(
        (0..u16::try_from(nv_stx_types::guard::MAX_POLICY_GUARDS).unwrap())
            .map(|s| (PolicyGuardKey::NsPolicy { stripe: s }, g(fx::POLICY_GEN)))
            .collect(),
    );
    assert_eq!(
        accept_altered(&full, |d| d.binding.guards = full.clone()).err(),
        Some(AcceptRefusal::Malformed)
    );
}
