//! `KmsAdminAssertion` payload codec and checks (SEAM-14 §3.20.1; WP-D3-14 task 6 slice 3a). Every DENY has its
//! ALLOW on the same fixture with only the one field changed. The golden payload is spelled byte by byte here from the
//! CDDL (`schemas/rpc/auz/kms-admin-assertion.v1.cddl`), never taken from the encoder; the audience text was computed
//! by an independent Crockford base32 of the fixed `KeyAuthorityId` bytes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

const NOW: u64 = 1_793_491_200_000;
const OP: u16 = 0x0225;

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
    }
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
    let mut b = hex("ab"); // map(11): key 9 (approval_id) absent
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
    let malformed = |b: &[u8]| matches!(decode_payload(b), Err(AssertionRefusal::Malformed(_)));
    // PRESERVE: the golden decodes
    assert!(!malformed(&golden_bytes()));
    // DENY: an unknown key
    assert_eq!(
        decode_payload(&with_field(13, DValue::Uint(1))),
        Err(AssertionRefusal::Malformed("unknown key"))
    );
    assert_eq!(
        decode_payload(&with_field(0, DValue::Uint(1))),
        Err(AssertionRefusal::Malformed("unknown key"))
    );
    // DENY: a duplicate key (spelled by hand: the encoder refuses to write one)
    let mut dup = golden_bytes();
    dup[0] = 0xac; // map(12)
    dup.extend(hex("0c 50"));
    dup.extend([0x88; 16]);
    assert!(malformed(&dup));
    // DENY: a wrong type
    assert_eq!(
        decode_payload(&with_field(K_OP, DValue::text("549"))),
        Err(AssertionRefusal::Malformed("op"))
    );
    assert_eq!(
        decode_payload(&with_field(K_OP, DValue::Uint(0x1_0000))),
        Err(AssertionRefusal::Malformed("op"))
    );
    assert_eq!(
        decode_payload(&with_field(K_NONCE, DValue::Bytes(vec![0x88; 15]))),
        Err(AssertionRefusal::Malformed("nonce"))
    );
    // DENY: ttl_ms outside 1..=60000, paired with the bound itself accepted (the golden's 60000)
    assert_eq!(
        decode_payload(&with_field(K_TTL_MS, DValue::Uint(60_001))),
        Err(AssertionRefusal::Malformed("ttl_ms"))
    );
    assert_eq!(
        decode_payload(&with_field(K_TTL_MS, DValue::Uint(0))),
        Err(AssertionRefusal::Malformed("ttl_ms"))
    );
    // DENY: console authority (wire value 3) and a zero ID
    let console = DValue::Array(vec![DValue::Uint(3), DValue::Bytes(vec![1; 16])]);
    assert_eq!(
        decode_payload(&with_field(K_AUTHORITY, console)),
        Err(AssertionRefusal::Malformed("authority"))
    );
    assert_eq!(
        decode_payload(&with_field(K_PRINCIPAL_ID, DValue::Bytes(vec![0; 16]))),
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
            decode_payload(&with_field(K_ROLES, v)),
            Err(AssertionRefusal::Malformed("roles"))
        );
    }
    // DENY: an audience that is not kms:<canonical KeyAuthorityId>
    assert_eq!(
        decode_payload(&with_field(
            K_AUDIENCE,
            DValue::text("kms:KA_248H248H248H248H248H248H24")
        )),
        Err(AssertionRefusal::Malformed("audience"))
    );
    // DENY: a missing required key
    let DValue::Map(mut m) = payload_value(&golden()).unwrap() else {
        unreachable!()
    };
    m.retain(|(k, _)| *k != DValue::Uint(K_NONCE));
    assert_eq!(
        decode_payload(&encode(&DValue::Map(m)).unwrap()),
        Err(AssertionRefusal::Malformed("nonce"))
    );
    // DENY: trailing bytes, truncation and a non-canonical head
    let mut trailing = golden_bytes();
    trailing.push(0);
    assert!(malformed(&trailing));
    let g = golden_bytes();
    assert!(malformed(&g[..g.len() - 1]));
    let mut long_head = golden_bytes();
    long_head.splice(0..1, hex("b8 0b")); // map(11) with a one-byte length argument
    assert!(malformed(&long_head));
    // DENY: an oversize payload, before any decode
    assert_eq!(
        decode_payload(&vec![0xa0; PAYLOAD_CAP + 1]),
        Err(AssertionRefusal::Malformed("payload too large"))
    );
}

#[test]
fn the_encoder_never_writes_what_the_decoder_refuses() {
    let mut a = golden();
    a.ttl_ms = MAX_TTL_MS + 1;
    assert_eq!(
        encode_payload(&a),
        Err(AssertionRefusal::Malformed("ttl_ms"))
    );
    let mut a = golden();
    a.roles.clear();
    assert_eq!(
        encode_payload(&a),
        Err(AssertionRefusal::Malformed("roles"))
    );
    let mut a = golden();
    a.authority =
        AuthorityScope::Console(nv_stx_types::id::ConsoleId::from_bytes([1; 16]).unwrap());
    assert_eq!(
        encode_payload(&a),
        Err(AssertionRefusal::Malformed("authority"))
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
    assert_eq!(
        check(&a, &exp, Some(NOW)),
        Err(AssertionRefusal::AudienceMismatch)
    );
    // step 2: another op, and the digest of another body (replayed onto another request)
    let mut a = valid();
    a.op = 0x0222;
    assert_eq!(
        check(&a, &exp, Some(NOW)),
        Err(AssertionRefusal::OpMismatch)
    );
    let other_body = Expected {
        op_body: b"another op-0x0225 body",
        ..exp
    };
    assert_eq!(
        check(&valid(), &other_body, Some(NOW)),
        Err(AssertionRefusal::OpDigestMismatch)
    );
    // step 3: authority, scope and approval of another request
    let node = Expected {
        authority: AuthorityScope::Node(NodeId::from_bytes([0x33; 16]).unwrap()),
        ..exp
    };
    assert_eq!(
        check(&valid(), &node, Some(NOW)),
        Err(AssertionRefusal::AuthorityMismatch)
    );
    let other_ns = Expected {
        scope: AssertionScope::Namespace(NamespaceScope {
            tenant: ns().tenant,
            namespace: NamespaceId::from_bytes([0x78; 16]).unwrap(),
        }),
        ..exp
    };
    assert_eq!(
        check(&valid(), &other_ns, Some(NOW)),
        Err(AssertionRefusal::ScopeMismatch)
    );
    let fleet = Expected {
        scope: AssertionScope::Fleet,
        ..exp
    };
    assert_eq!(
        check(&valid(), &fleet, Some(NOW)),
        Err(AssertionRefusal::ScopeMismatch)
    );
    let approved = Expected {
        approval_id: Some(KmsApprovalId::from_bytes([0x0b; 16]).unwrap()),
        ..exp
    };
    assert_eq!(
        check(&valid(), &approved, Some(NOW)),
        Err(AssertionRefusal::ApprovalMismatch)
    );
    // step 4: untrusted time, not yet valid, expired at exactly issued_at + ttl
    assert_eq!(
        check(&valid(), &exp, None),
        Err(AssertionRefusal::TimeUntrusted)
    );
    assert_eq!(
        check(&valid(), &exp, Some(NOW - 1)),
        Err(AssertionRefusal::NotYetValid)
    );
    assert_eq!(
        check(&valid(), &exp, Some(NOW + 60_000)),
        Err(AssertionRefusal::Expired)
    );
    // step 6: a key admin's op asserted for a KMS admin only (storage and key administration stay separate)
    let mut a = valid();
    a.roles = ["system.kms-admin".to_owned()].into_iter().collect();
    assert_eq!(
        check(&a, &exp, Some(NOW)),
        Err(AssertionRefusal::RoleMissing)
    );
}

#[test]
fn a_nonce_is_accepted_once_within_its_lifetime() {
    let id = authority_id();
    let exp = expected(&id);
    let mut cache = ReplayCache::new(16);
    assert_eq!(check_payload(&valid(), &exp, Some(NOW), &mut cache), Ok(()));
    // DENY: the same assertion again, later in its lifetime
    assert_eq!(
        check_payload(&valid(), &exp, Some(NOW + 10), &mut cache),
        Err(AssertionRefusal::Replay)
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
    assert_eq!(
        check_payload(&third, &other_body, Some(NOW), &mut cache),
        Err(AssertionRefusal::OpDigestMismatch)
    );
    assert_eq!(check_payload(&third, &exp, Some(NOW), &mut cache), Ok(()));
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
    assert_eq!(
        check_payload(&b, &exp, Some(NOW + 1), &mut cache),
        Err(AssertionRefusal::ReplayCacheFull)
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

#[test]
fn only_the_time_refusal_has_a_code_named_by_section_3_20_1() {
    assert_eq!(
        AssertionRefusal::TimeUntrusted.code(),
        Some("AUZ_TIME_UNTRUSTED")
    );
    for r in [
        AssertionRefusal::Malformed("x"),
        AssertionRefusal::AudienceMismatch,
        AssertionRefusal::OpMismatch,
        AssertionRefusal::OpDigestMismatch,
        AssertionRefusal::AuthorityMismatch,
        AssertionRefusal::ScopeMismatch,
        AssertionRefusal::ApprovalMismatch,
        AssertionRefusal::NotYetValid,
        AssertionRefusal::Expired,
        AssertionRefusal::Replay,
        AssertionRefusal::ReplayCacheFull,
        AssertionRefusal::RoleMissing,
    ] {
        assert_eq!(r.code(), None, "{r:?}");
    }
}
