//! `KmsAdminAssertion` payload codec and checks (SEAM-14 §3.20.1; WP-D3-14 task 6 slice 3a). Every DENY has its
//! ALLOW on the same fixture with only the one field changed. The golden payload is spelled byte by byte here from the
//! CDDL (`schemas/rpc/auz/kms-admin-assertion.v1.cddl`), never taken from the encoder; the audience text was computed
//! by an independent Crockford base32 of the fixed `KeyAuthorityId` bytes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use super::*;

const NOW: u64 = 1_793_491_200_000;
const OP: u16 = 0x0225;

/// The SEAM-14 code of every malformed payload (owner decision, 9 Nov 2026).
const INVALID: &str = "AUZ_TOKEN_INVALID";

/// A DENY: exactly `want`, with its SEAM-14 code.
#[track_caller]
fn denied<T: core::fmt::Debug>(r: Result<T, AssertionRefusal>, want: AssertionRefusal, code: &str) {
    let e = r.expect_err("refused");
    assert_eq!(e, want);
    assert_eq!(e.code(), Some(code), "{e:?}");
}

/// `decode_payload`, asserting that any refusal carries [`INVALID`].
#[track_caller]
fn decoded(b: &[u8]) -> Result<KmsAdminAssertion, AssertionRefusal> {
    let r = decode_payload(b);
    if let Err(e) = &r {
        assert_eq!(e.code(), Some(INVALID), "{e:?}");
    }
    r
}

fn authority_id() -> KeyAuthorityId {
    KeyAuthorityId::from_bytes([0x44; 16]).unwrap()
}

fn cluster() -> ClusterId {
    ClusterId::from_bytes([0x33; 16]).unwrap()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x66; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x77; 16]).unwrap(),
    }
}

/// The golden assertion: every field fixed (op_digest is a literal, not a digest of anything).
fn golden() -> KmsAdminAssertion {
    KmsAdminAssertion {
        principal_id: PrincipalId::from_bytes([0x11; 16]).unwrap(),
        roles: ["namespace.key-admin".to_owned()].into_iter().collect(),
        session_id: CredentialId::from_bytes([0x22; 16]).unwrap(),
        authority: AuthorityScope::Cluster(cluster()),
        audience: audience_for(&authority_id()),
        op: OP,
        op_digest: [0x55; 32],
        scope: AssertionScope::Namespace(ns()),
        approval_id: None,
        issued_at_ms: NOW,
        ttl_ms: 60_000,
        nonce: [0x88; 16],
        member: member(),
    }
}

fn member() -> KmsMemberId {
    KmsMemberId::from_bytes([0x99; 16]).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The golden payload, field by field from the CDDL.
fn golden_bytes() -> Vec<u8> {
    let mut b = hex("ac"); // map(12): key 9 (approval_id) absent
    b.extend(hex("01 50")); // 1 principal_id: bstr(16)
    b.extend([0x11; 16]);
    b.extend(hex("02 81 73")); // 2 roles: array(1) of tstr(19)
    b.extend(b"namespace.key-admin");
    b.extend(hex("03 50")); // 3 session_id: bstr(16)
    b.extend([0x22; 16]);
    b.extend(hex("04 82 02 50")); // 4 authority: [2 (cluster), bstr(16)]
    b.extend([0x33; 16]);
    b.extend(hex("05 78 21")); // 5 audience: tstr(33)
    b.extend(b"kms:ka_248h248h248h248h248h248h24");
    b.extend(hex("06 19 02 25")); // 6 op: 0x0225
    b.extend(hex("07 58 20")); // 7 op_digest: bstr(32)
    b.extend([0x55; 32]);
    b.extend(hex("08 83 03 50")); // 8 scope: [3 (namespace), tenant bstr(16), namespace bstr(16)]
    b.extend([0x66; 16]);
    b.extend(hex("50"));
    b.extend([0x77; 16]);
    b.extend(hex("0a 1b 00 00 01 a1 94 67 e8 00")); // 10 issued_at_ms: 1793491200000
    b.extend(hex("0b 19 ea 60")); // 11 ttl_ms: 60000
    b.extend(hex("0c 50")); // 12 nonce: bstr(16)
    b.extend([0x88; 16]);
    b.extend(hex("0d 50")); // 13 member: bstr(16)
    b.extend([0x99; 16]);
    b
}

#[test]
fn the_golden_payload_is_the_cddl_byte_for_byte() {
    assert_eq!(
        audience_for(&authority_id()),
        "kms:ka_248h248h248h248h248h248h24"
    );
    assert_eq!(encode_payload(&golden()).unwrap(), golden_bytes());
    assert_eq!(decode_payload(&golden_bytes()).unwrap(), golden());
}

#[test]
fn every_scope_authority_and_the_approval_round_trip() {
    for (authority, scope, approval) in [
        (
            AuthorityScope::Node(NodeId::from_bytes([0x09; 16]).unwrap()),
            AssertionScope::Fleet,
            None,
        ),
        (
            AuthorityScope::Cluster(cluster()),
            AssertionScope::Member(KmsMemberId::from_bytes([0x0a; 16]).unwrap()),
            Some(KmsApprovalId::from_bytes([0x0b; 16]).unwrap()),
        ),
    ] {
        let mut a = golden();
        a.authority = authority;
        a.scope = scope;
        a.approval_id = approval;
        a.roles = ["namespace.key-admin", "system.kms-admin"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let b = encode_payload(&a).unwrap();
        assert_eq!(decode_payload(&b).unwrap(), a);
    }
}

/// Replaces the golden payload's value of `key` with `value` (keys stay sorted, so the dcbor form stays valid).
fn with_field(key: u64, value: DValue) -> Vec<u8> {
    let DValue::Map(mut m) = payload_value(&golden()).unwrap() else {
        unreachable!()
    };
    m.retain(|(k, _)| *k != DValue::Uint(key));
    m.push((DValue::Uint(key), value));
    encode(&DValue::Map(m)).unwrap()
}

#[test]
fn a_malformed_payload_is_refused_whole() {
    // every refusal here is AUZ_TOKEN_INVALID (`decoded` asserts it)
    let malformed = |b: &[u8]| matches!(decoded(b), Err(AssertionRefusal::Malformed(_)));
    // PRESERVE: the golden decodes
    assert!(!malformed(&golden_bytes()));
    // DENY: an unknown key (14, the first after key 13 `member`)
    assert_eq!(
        decoded(&with_field(14, DValue::Uint(1))),
        Err(AssertionRefusal::Malformed("unknown key"))
    );
    assert_eq!(
        decoded(&with_field(0, DValue::Uint(1))),
        Err(AssertionRefusal::Malformed("unknown key"))
    );
    // DENY: a duplicate key (spelled by hand: the encoder refuses to write one)
    let mut dup = golden_bytes();
    dup[0] = 0xad; // map(13)
    dup.extend(hex("0d 50"));
    dup.extend([0x99; 16]);
    assert!(malformed(&dup));
    // DENY: a wrong type
    assert_eq!(
        decoded(&with_field(K_OP, DValue::text("549"))),
        Err(AssertionRefusal::Malformed("op"))
    );
    assert_eq!(
        decoded(&with_field(K_OP, DValue::Uint(0x1_0000))),
        Err(AssertionRefusal::Malformed("op"))
    );
    assert_eq!(
        decoded(&with_field(K_NONCE, DValue::Bytes(vec![0x88; 15]))),
        Err(AssertionRefusal::Malformed("nonce"))
    );
    // DENY: ttl_ms outside 1..=60000, paired with the bound itself accepted (the golden's 60000)
    assert_eq!(
        decoded(&with_field(K_TTL_MS, DValue::Uint(60_001))),
        Err(AssertionRefusal::Malformed("ttl_ms"))
    );
    assert_eq!(
        decoded(&with_field(K_TTL_MS, DValue::Uint(0))),
        Err(AssertionRefusal::Malformed("ttl_ms"))
    );
    // DENY: console authority (wire value 3) and a zero ID
    let console = DValue::Array(vec![DValue::Uint(3), DValue::Bytes(vec![1; 16])]);
    assert_eq!(
        decoded(&with_field(K_AUTHORITY, console)),
        Err(AssertionRefusal::Malformed("authority"))
    );
    assert_eq!(
        decoded(&with_field(K_PRINCIPAL_ID, DValue::Bytes(vec![0; 16]))),
        Err(AssertionRefusal::Malformed("principal_id"))
    );
    // DENY: roles unsorted, duplicated, empty or outside the grammar
    for roles in [
        vec!["system.kms-admin", "namespace.key-admin"],
        vec!["namespace.key-admin", "namespace.key-admin"],
        vec![],
        vec!["Namespace.Key-Admin"],
    ] {
        let v = DValue::Array(roles.into_iter().map(DValue::text).collect());
        assert_eq!(
            decoded(&with_field(K_ROLES, v)),
            Err(AssertionRefusal::Malformed("roles"))
        );
    }
    // DENY: an audience that is not kms:<canonical KeyAuthorityId>
    assert_eq!(
        decoded(&with_field(
            K_AUDIENCE,
            DValue::text("kms:KA_248H248H248H248H248H248H24")
        )),
        Err(AssertionRefusal::Malformed("audience"))
    );
    // DENY: a missing required key (key 13 `member` included: it is required, never defaulted)
    for (key, name) in [(K_NONCE, "nonce"), (K_MEMBER, "member")] {
        let DValue::Map(mut m) = payload_value(&golden()).unwrap() else {
            unreachable!()
        };
        m.retain(|(k, _)| *k != DValue::Uint(key));
        assert_eq!(
            decoded(&encode(&DValue::Map(m)).unwrap()),
            Err(AssertionRefusal::Malformed(name))
        );
    }
    // DENY: a member that is not a 16-byte non-zero KmsMemberId
    for bad in [
        DValue::Bytes(vec![0x99; 15]),
        DValue::Bytes(vec![0; 16]),
        DValue::Uint(1),
    ] {
        assert_eq!(
            decoded(&with_field(K_MEMBER, bad)),
            Err(AssertionRefusal::Malformed("member"))
        );
    }
    // DENY: trailing bytes, truncation and a non-canonical head
    let mut trailing = golden_bytes();
    trailing.push(0);
    assert!(malformed(&trailing));
    let g = golden_bytes();
    assert!(malformed(&g[..g.len() - 1]));
    let mut long_head = golden_bytes();
    long_head.splice(0..1, hex("b8 0c")); // map(12) with a one-byte length argument
    assert!(malformed(&long_head));
    // DENY: an oversize payload, before any decode
    assert_eq!(
        decoded(&vec![0xa0; PAYLOAD_CAP + 1]),
        Err(AssertionRefusal::Malformed("payload too large"))
    );
}

#[test]
fn the_encoder_never_writes_what_the_decoder_refuses() {
    let mut a = golden();
    a.ttl_ms = MAX_TTL_MS + 1;
    denied(
        encode_payload(&a),
        AssertionRefusal::Malformed("ttl_ms"),
        INVALID,
    );
    let mut a = golden();
    a.roles.clear();
    denied(
        encode_payload(&a),
        AssertionRefusal::Malformed("roles"),
        INVALID,
    );
    let mut a = golden();
    a.authority =
        AuthorityScope::Console(nv_stx_types::id::ConsoleId::from_bytes([1; 16]).unwrap());
    denied(
        encode_payload(&a),
        AssertionRefusal::Malformed("authority"),
        INVALID,
    );
}

const BODY: &[u8] = b"op-0x0225 body";

/// An assertion for [`BODY`] and the matching expectation.
fn valid() -> KmsAdminAssertion {
    let mut a = golden();
    a.op_digest = op_digest(BODY);
    a
}

fn expected<'a>(id: &'a KeyAuthorityId) -> Expected<'a> {
    Expected {
        authority_id: id,
        member: member(),
        op: OP,
        op_body: BODY,
        authority: AuthorityScope::Cluster(cluster()),
        scope: AssertionScope::Namespace(ns()),
        approval_id: None,
        required_role: "namespace.key-admin",
    }
}

fn check(
    a: &KmsAdminAssertion,
    exp: &Expected<'_>,
    now: Option<u64>,
) -> Result<(), AssertionRefusal> {
    check_payload(a, exp, now, &mut ReplayCache::new(16))
}

#[test]
fn a_valid_assertion_passes_every_check() {
    let id = authority_id();
    assert_eq!(check(&valid(), &expected(&id), Some(NOW)), Ok(()));
    // the last millisecond of the lifetime
    assert_eq!(check(&valid(), &expected(&id), Some(NOW + 59_999)), Ok(()));
}

#[test]
fn each_payload_check_refuses_with_only_its_field_wrong() {
    let id = authority_id();
    let exp = expected(&id);
    // step 1: an assertion minted for another KMS authority
    let other = KeyAuthorityId::from_bytes([0x45; 16]).unwrap();
    let mut a = valid();
    a.audience = audience_for(&other);
    denied(
        check(&a, &exp, Some(NOW)),
        AssertionRefusal::AudienceMismatch,
        INVALID,
    );
    // step 1: an assertion minted for another member of this same authority (the second-member case)
    let mut a = valid();
    a.member = KmsMemberId::from_bytes([0x9a; 16]).unwrap();
    denied(
        check(&a, &exp, Some(NOW)),
        AssertionRefusal::MemberMismatch,
        INVALID,
    );
    // and the same assertion is refused by a KMS that is that other member, while ours accepts it (PRESERVE)
    let theirs = Expected {
        member: KmsMemberId::from_bytes([0x9a; 16]).unwrap(),
        ..exp
    };
    denied(
        check(&valid(), &theirs, Some(NOW)),
        AssertionRefusal::MemberMismatch,
        INVALID,
    );
    assert_eq!(check(&valid(), &exp, Some(NOW)), Ok(()));
    // step 2: another op, and the digest of another body (replayed onto another request)
    let mut a = valid();
    a.op = 0x0222;
    denied(
        check(&a, &exp, Some(NOW)),
        AssertionRefusal::OpMismatch,
        INVALID,
    );
    let other_body = Expected {
        op_body: b"another op-0x0225 body",
        ..exp
    };
    denied(
        check(&valid(), &other_body, Some(NOW)),
        AssertionRefusal::OpDigestMismatch,
        INVALID,
    );
    // step 3: authority, scope and approval of another request
    let node = Expected {
        authority: AuthorityScope::Node(NodeId::from_bytes([0x33; 16]).unwrap()),
        ..exp
    };
    denied(
        check(&valid(), &node, Some(NOW)),
        AssertionRefusal::AuthorityMismatch,
        INVALID,
    );
    let other_ns = Expected {
        scope: AssertionScope::Namespace(NamespaceScope {
            tenant: ns().tenant,
            namespace: NamespaceId::from_bytes([0x78; 16]).unwrap(),
        }),
        ..exp
    };
    denied(
        check(&valid(), &other_ns, Some(NOW)),
        AssertionRefusal::ScopeMismatch,
        "AUZ_NAMESPACE_MISMATCH",
    );
    let fleet = Expected {
        scope: AssertionScope::Fleet,
        ..exp
    };
    denied(
        check(&valid(), &fleet, Some(NOW)),
        AssertionRefusal::ScopeMismatch,
        "AUZ_NAMESPACE_MISMATCH",
    );
    let approved = Expected {
        approval_id: Some(KmsApprovalId::from_bytes([0x0b; 16]).unwrap()),
        ..exp
    };
    denied(
        check(&valid(), &approved, Some(NOW)),
        AssertionRefusal::ApprovalMismatch,
        INVALID,
    );
    // step 4: untrusted time, not yet valid, expired at exactly issued_at + ttl
    denied(
        check(&valid(), &exp, None),
        AssertionRefusal::TimeUntrusted,
        "AUZ_TIME_UNTRUSTED",
    );
    denied(
        check(&valid(), &exp, Some(NOW - 1)),
        AssertionRefusal::NotYetValid,
        "AUZ_TOKEN_EXPIRED",
    );
    denied(
        check(&valid(), &exp, Some(NOW + 60_000)),
        AssertionRefusal::Expired,
        "AUZ_TOKEN_EXPIRED",
    );
    // step 6: a key admin's op asserted for a KMS admin only (storage and key administration stay separate)
    let mut a = valid();
    a.roles = ["system.kms-admin".to_owned()].into_iter().collect();
    denied(
        check(&a, &exp, Some(NOW)),
        AssertionRefusal::RoleMissing,
        "AUZ_DENIED",
    );
}

#[test]
fn a_nonce_is_accepted_once_within_its_lifetime() {
    let id = authority_id();
    let exp = expected(&id);
    let mut cache = ReplayCache::new(16);
    assert_eq!(check_payload(&valid(), &exp, Some(NOW), &mut cache), Ok(()));
    // DENY: the same assertion again, later in its lifetime
    denied(
        check_payload(&valid(), &exp, Some(NOW + 10), &mut cache),
        AssertionRefusal::Replay,
        "AUZ_REPLAY",
    );
    // PRESERVE: another nonce
    let mut fresh = valid();
    fresh.nonce = [0x89; 16];
    assert_eq!(
        check_payload(&fresh, &exp, Some(NOW + 10), &mut cache),
        Ok(())
    );
    // a refusal before step 5 spends no nonce: the mismatched request first, then the right one passes
    let mut third = valid();
    third.nonce = [0x8a; 16];
    let other_body = Expected {
        op_body: b"x",
        ..exp
    };
    denied(
        check_payload(&third, &other_body, Some(NOW), &mut cache),
        AssertionRefusal::OpDigestMismatch,
        INVALID,
    );
    assert_eq!(check_payload(&third, &exp, Some(NOW), &mut cache), Ok(()));
}

#[test]
fn a_step_back_in_trusted_time_never_reopens_a_pruned_nonce() {
    let id = authority_id();
    let exp = expected(&id);
    let mut cache = ReplayCache::new(16);
    // nonce N recorded at NOW (its assertion lives until NOW + 60000)
    assert_eq!(check_payload(&valid(), &exp, Some(NOW), &mut cache), Ok(()));
    // a fresh assertion M at N's expiry: accepted, and the cache prunes N (its lifetime is over)
    let mut m = valid();
    m.nonce = [0x90; 16];
    m.issued_at_ms = NOW + 60_000;
    assert_eq!(
        check_payload(&m, &exp, Some(NOW + 60_000), &mut cache),
        Ok(())
    );
    assert_eq!(cache.len(), 1, "N was pruned");
    // DENY: trusted time steps back below N's expiry and N is presented again. The cache judges by its high-water
    // time (NOW + 60000), at which N's own window [NOW, NOW + 60000) is closed, so the window check (step 4) refuses
    // it as expired before the nonce step: it cannot be accepted, because the time it is judged at never moves back
    denied(
        check_payload(&valid(), &exp, Some(NOW + 10), &mut cache),
        AssertionRefusal::Expired,
        "AUZ_TOKEN_EXPIRED",
    );
    // the cache's own expiry judgement uses the high-water time too, whatever the caller's
    denied(
        cache.check_and_record([0x88; 16], NOW + 60_000, NOW + 10),
        AssertionRefusal::Expired,
        "AUZ_TOKEN_EXPIRED",
    );
    assert_eq!(cache.now_ms(NOW + 10), NOW + 60_000);
    // ALLOW: a fresh nonce after the step back, whose own window is valid at the high-water time
    let mut fresh = valid();
    fresh.nonce = [0x91; 16];
    fresh.issued_at_ms = NOW + 60_000;
    assert_eq!(
        check_payload(&fresh, &exp, Some(NOW + 10), &mut cache),
        Ok(())
    );
    // and M, still live, is still a replay at the stepped-back time
    denied(
        check_payload(&m, &exp, Some(NOW + 10), &mut cache),
        AssertionRefusal::Replay,
        "AUZ_REPLAY",
    );
}

#[test]
fn a_full_cache_refuses_rather_than_forgetting_a_live_nonce() {
    let id = authority_id();
    let exp = expected(&id);
    let mut cache = ReplayCache::new(1);
    assert_eq!(check_payload(&valid(), &exp, Some(NOW), &mut cache), Ok(()));
    let mut b = valid();
    b.nonce = [0x99; 16];
    // DENY: the one slot holds a live nonce
    // fail closed: a refusal, never an admit
    denied(
        check_payload(&b, &exp, Some(NOW + 1), &mut cache),
        AssertionRefusal::ReplayCacheFull,
        "AUZ_DEPENDENCY_UNAVAILABLE",
    );
    // PRESERVE: once the first assertion has expired its slot is free (b is still inside its own lifetime)
    let mut late = b.clone();
    late.issued_at_ms = NOW + 60_000;
    assert_eq!(
        check_payload(&late, &exp, Some(NOW + 60_000), &mut cache),
        Ok(())
    );
    assert_eq!(cache.len(), 1);
}

/// A restart (SEAM-14 owner decision, 9 Nov 2026): a cache rebuilt from the persisted set and high-water time refuses
/// a replay of a live nonce, keeps the high-water time (a clock that stepped back after the restart cannot reopen a
/// pruned window), drops what had expired, and refuses a set larger than its capacity rather than forgetting one.
#[test]
fn a_restored_cache_refuses_a_live_replay_and_keeps_its_high_water_time() {
    let id = authority_id();
    let exp = expected(&id);
    let mut before = ReplayCache::new(16);
    assert_eq!(
        check_payload(&valid(), &exp, Some(NOW), &mut before),
        Ok(())
    );
    // what a KMS persists: the nonce, its expiry, the high-water time (plus an entry already dead at it)
    let mut after = ReplayCache::restore(
        16,
        before.high_water_ms(),
        [([0x88; 16], NOW + 60_000), ([0x77; 16], NOW)],
    )
    .unwrap();
    assert_eq!(after.len(), 1, "the dead entry is dropped");
    // DENY: the same assertion after the restart
    denied(
        check_payload(&valid(), &exp, Some(NOW + 5), &mut after),
        AssertionRefusal::Replay,
        "AUZ_REPLAY",
    );
    // DENY: a pruned window stays closed when the restarted process's clock is behind the persisted high-water time
    let stepped = ReplayCache::restore(16, NOW + 60_000, []).unwrap();
    let mut stepped = stepped;
    denied(
        check_payload(&valid(), &exp, Some(NOW + 10), &mut stepped),
        AssertionRefusal::Expired,
        "AUZ_TOKEN_EXPIRED",
    );
    // ALLOW: a fresh nonce after the restart
    let mut fresh = valid();
    fresh.nonce = [0x8b; 16];
    assert_eq!(
        check_payload(&fresh, &exp, Some(NOW + 5), &mut after),
        Ok(())
    );
    // DENY: more live entries than the capacity is refused, never truncated
    denied(
        ReplayCache::restore(1, NOW, [([1; 16], NOW + 1), ([2; 16], NOW + 2)]),
        AssertionRefusal::ReplayCacheFull,
        "AUZ_DEPENDENCY_UNAVAILABLE",
    );
    assert_eq!(
        ReplayCache::restore(1, NOW, [([1; 16], NOW + 1), ([2; 16], NOW)])
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn every_refusal_has_its_code_and_every_code_is_registered() {
    // the SEAM-14 owner's mapping of 9 Nov 2026 (plus §3.20.1's own AUZ_TIME_UNTRUSTED), spelled independently of
    // `code()`, with the ordinals `schemas/errors/auz.v1.toml` gives them
    let mapping = [
        (AssertionRefusal::Malformed("x"), "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::AudienceMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::MemberMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::OpMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::OpDigestMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::AuthorityMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::ApprovalMismatch, "AUZ_TOKEN_INVALID", 7),
        (AssertionRefusal::TimeUntrusted, "AUZ_TIME_UNTRUSTED", 10),
        (AssertionRefusal::NotYetValid, "AUZ_TOKEN_EXPIRED", 8),
        (AssertionRefusal::Expired, "AUZ_TOKEN_EXPIRED", 8),
        (AssertionRefusal::Replay, "AUZ_REPLAY", 6),
        (
            AssertionRefusal::ReplayCacheFull,
            "AUZ_DEPENDENCY_UNAVAILABLE",
            23,
        ),
        (AssertionRefusal::RoleMissing, "AUZ_DENIED", 16),
        (
            AssertionRefusal::ScopeMismatch,
            "AUZ_NAMESPACE_MISMATCH",
            13,
        ),
    ];
    let registry = include_str!("../../../../schemas/errors/auz.v1.toml");
    for (refusal, name, ordinal) in mapping {
        assert_eq!(refusal.code(), Some(name), "{refusal:?}");
        let at = registry
            .find(&format!("name           = \"{name}\""))
            .unwrap_or_else(|| panic!("{name} not registered"));
        let next = registry[at..]
            .lines()
            .find(|l| l.starts_with("ordinal"))
            .unwrap();
        assert_eq!(
            next.split('=').nth(1).unwrap().trim(),
            ordinal.to_string(),
            "{name}"
        );
    }
}
