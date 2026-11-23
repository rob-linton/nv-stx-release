//! S4.10b2-1: storage's key-domain registration record (nv-stx7's SEAM-14/15 ruling Q2; nv-stx's SEAM-03 conditions).
//!
//! - ALLOW: CP-023's inner operation is allowlisted; a request of the `[tenant, namespace]` chain, fields 4, 9 and 14
//!   and a canonical forward is admitted; storage's own assertion for op `0x0201` over the relayed op body, this
//!   namespace and the dispatch's principal, on trusted time, gives a record whose key authority and member are storage's
//!   own KMS client's; the insert's audit event passes the SEAM-18 codec with the KMS audit index; only a
//!   `SecurityDomainRegister` grant builds the purpose-59 scope.
//! - DENY: another origin or operation; malformed requests; a forged or flipped assertion, another storage leaf's, the
//!   wrong op, the wrong op digest, another namespace, another principal, an expired or not yet valid assertion; an op
//!   body with a BEP or the `none` suite; no KMS authority (503) and an assertion for another authority or member;
//!   unqualified time (and the test clock outside development); every other `NamespaceAdminOp`'s grant building the
//!   purpose-59 scope.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::str::FromStr as _;

use nv_stx_auth::assertion::{AssertionScope, KmsAdminAssertion, audience_for, op_digest};
use nv_stx_metadata::records::security_domain_registration::RegistrationForward;
use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
use nv_stx_mgmt_api::scc::HOST_METHOD_METADATA_DISPATCH;
use nv_stx_types::id::{ClusterId, CredentialId, KeyAuthorityId, NamespaceId, TenantId};
use nv_stx_types::principal::AuthorityScope;
use nv_stx_types::{ProfileId, ProfileRef};

use super::super::{Origin, allowed};
use super::*;
use crate::scc_session::kms_assertion::KmsMinter as _;
use crate::scc_session::kms_assertion::tests::{
    AUTHORITY, CLUSTER, MEMBER, NOW_MS, QUALIFIED, TestMinter,
};

const RID: [u8; 16] = [0x41; 16];
const TENANT: [u8; 16] = [0x61; 16];
const NS: [u8; 16] = [0x81; 16];
const PRINCIPAL: [u8; 16] = [0x5a; 16];
const SD: [u8; 16] = [0x0c; 16];

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
    }
}

fn op_body_of(sd: [u8; 16], bep: Vec<u8>, suite_code: u32) -> Vec<u8> {
    nv_stx_kms_proto::admin::RegisterSecurityDomainBody {
        security_domain_id: sd.to_vec(),
        bep_id: bep,
        suite_code,
        suite_version: 1,
    }
    .encode_to_vec()
}

fn op_body() -> Vec<u8> {
    op_body_of(SD, Vec::new(), 0x0202)
}

/// Storage's assertion for `op` over `body` in `scope`, by `principal`, issued at `issued`.
fn assertion_for(
    op: u16,
    body: &[u8],
    scope: NamespaceScope,
    principal: [u8; 16],
    issued: u64,
) -> KmsAdminAssertion {
    KmsAdminAssertion {
        principal_id: PrincipalId::from_bytes(principal).unwrap(),
        roles: ["namespace.key-admin".to_owned()]
            .into_iter()
            .collect::<BTreeSet<_>>(),
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
        authority: AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap()),
        audience: audience_for(&KeyAuthorityId::from_bytes(AUTHORITY).unwrap()),
        op,
        op_digest: op_digest(body),
        scope: AssertionScope::Namespace(scope),
        approval_id: None,
        issued_at_ms: issued,
        ttl_ms: 30_000,
        nonce: [0x11; 16],
        member: KmsMemberId::from_bytes(MEMBER).unwrap(),
    }
}

fn good() -> KmsAdminAssertion {
    assertion_for(OP_REGISTER, &op_body(), scope(), PRINCIPAL, NOW_MS - 20)
}

fn forward_bytes(op_body: Vec<u8>, assertion: Vec<u8>) -> Vec<u8> {
    RegistrationForward {
        op_body,
        assertion,
        kms_audit_index: 41,
    }
    .encode_to_vec()
}

fn request(body: Vec<u8>) -> DispatchRequest {
    DispatchRequest {
        request_id: RID.to_vec(),
        operation: OP_SDR_RECORD.into(),
        target_chain: vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: TENANT.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
        ],
        principal: Some(dispatch::PrincipalContext {
            principal_id: PRINCIPAL.to_vec(),
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: TENANT.to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        }),
        idempotency: Some(dispatch::IdempotencyBinding {
            key_fingerprint: vec![0xa1; 8],
            binding_digest: vec![0xd1; 32],
            actor_key_digest: vec![0xa7; 32],
        }),
        body,
        deadline_unix_ms: 1_800_000_002_000,
        principal_state_generation: 7,
        ..DispatchRequest::default()
    }
}

/// The input of `minter`'s signature over `a`, relayed with `op_body`.
fn input(minter: &TestMinter, a: &KmsAdminAssertion, op_body: Vec<u8>) -> RegistrationInput {
    registration_input(&request(forward_bytes(op_body, minter.sign(a).unwrap()))).unwrap()
}

/// The source double: storage's leaf and its KMS client's authority (`None`: no client or session).
pub(crate) struct Source {
    leaf: Vec<u8>,
    authority: Option<(KeyAuthorityRef, KmsMemberId)>,
}

impl RegistrationSource for Source {
    fn own_leaf(&self) -> &[u8] {
        &self.leaf
    }
    fn key_authority_ref(&self, _: &NamespaceScope) -> Option<(KeyAuthorityRef, KmsMemberId)> {
        self.authority.clone()
    }
}

pub(crate) fn client_authority() -> (KeyAuthorityRef, KmsMemberId) {
    (
        KeyAuthorityRef {
            authority: KeyAuthorityId::from_bytes(AUTHORITY).unwrap(),
            custody: ProfileRef {
                id: ProfileId::from_str("kms-custody-dedicated-dpu").unwrap(),
                version: 1,
            },
            transport: ProfileRef {
                id: ProfileId::from_str("hybrid-kms").unwrap(),
                version: 1,
            },
        },
        KmsMemberId::from_bytes(MEMBER).unwrap(),
    )
}

pub(crate) fn source(minter: &TestMinter) -> Source {
    Source {
        leaf: minter.leaf_der().to_vec(),
        authority: Some(client_authority()),
    }
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes(PRINCIPAL).unwrap()
}

/// ALLOW CP-023 naming the inner operation; DENY the host origin, CP-005 and a near name.
#[test]
fn s410b2_cp023s_inner_record_is_allowlisted_and_nothing_else() {
    let origin = |provider: &str| Origin::Provider {
        code: HOST_METHOD_METADATA_DISPATCH,
        provider: provider.into(),
        release_digest: [0xc2; 32],
    };
    assert_eq!(
        OP_SDR_RECORD,
        "metadata.security_domain_registration.record"
    );
    assert!(allowed(&origin("cp-023"), OP_SDR_RECORD));
    assert!(!allowed(&origin("cp-005"), OP_SDR_RECORD));
    assert!(!allowed(&Origin::Host, OP_SDR_RECORD));
    // (S4.10b2-1b) the pre-KMS check: CP-023 only
    assert_eq!(OP_SDR_CHECK, "metadata.security_domain_registration.check");
    assert!(allowed(&origin("cp-023"), OP_SDR_CHECK));
    assert!(!allowed(&origin("cp-005"), OP_SDR_CHECK));
    assert!(!allowed(&Origin::Host, OP_SDR_CHECK));
    assert!(!allowed(
        &origin("cp-023"),
        "metadata.security_domain_registration.record.x"
    ));
}

/// ALLOW the well-formed request; DENY every other shape `ERR_MALFORMED_MESSAGE`, before anything is verified.
#[test]
fn s410b2_a_request_of_the_chain_the_fields_and_a_canonical_forward_is_admitted() {
    let body = forward_bytes(op_body(), vec![0xa5; 300]);
    let i = registration_input(&request(body.clone())).unwrap();
    assert_eq!(i.scope, scope());
    assert_eq!(i.caller.principal, principal());
    assert_eq!(i.forward.kms_audit_index, 41);
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let mut cases: Vec<(&str, DispatchRequest)> = vec![
        ("empty", request(Vec::new())),
        (
            "no assertion",
            request(forward_bytes(op_body(), Vec::new())),
        ),
        ("no op body", request(forward_bytes(Vec::new(), vec![1]))),
        (
            "trailing field",
            request([body.clone(), vec![0x20, 0x01]].concat()),
        ),
        ("not protobuf", request(b"{\"op_body\":1}".to_vec())),
    ];
    let mut r = request(body.clone());
    r.if_match = Some(1);
    cases.push(("If-Match", r));
    let mut r = request(body.clone());
    r.principal = None;
    cases.push(("no principal", r));
    let mut r = request(body.clone());
    r.idempotency = None;
    cases.push(("no binding", r));
    let mut r = request(body.clone());
    r.principal_state_generation = 0;
    cases.push(("no state generation", r));
    let mut r = request(body);
    r.target_chain.truncate(1);
    cases.push(("tenant chain", r));
    for (name, r) in cases {
        assert_eq!(registration_input(&r).unwrap_err(), malformed, "{name}");
    }
}

/// ALLOW (nv-stx7's Q2 (a), (b)): storage's own assertion over the relayed body gives a record whose domain and suite
/// are the op body's, whose key authority and member are the KMS client's, whose registrant is field 4 and whose
/// `registered_at_ms` is the trusted-time lower bound (nv-stx's SEAM-03 condition 2).
#[test]
fn s410b2_allow_own_evidence_gives_the_record_with_the_clients_authority() {
    let m = TestMinter::valid();
    let i = input(&m, &good(), op_body());
    let ev = verify_forward(&i, m.leaf_der(), &QUALIFIED).unwrap();
    assert_eq!(ev.security_domain.as_bytes(), &SD);
    assert_eq!((ev.suite.code, ev.suite.version), (0x0202, 1));
    let r = registration_of(&ev, &scope(), principal(), &source(&m), &QUALIFIED).unwrap();
    let (authority, member) = client_authority();
    assert_eq!(r.key_authority_ref().unwrap(), authority);
    assert_eq!(r.kms_member().unwrap(), member);
    assert_eq!(r.registered_by().unwrap(), principal());
    assert_eq!(r.registered_at_ms, QUALIFIED.lower_ms);
    assert_eq!(r.revision, 1);
    assert_eq!(r.security_domain().unwrap().as_bytes(), &SD);
}

fn denied_reason(r: Result<Evidence, Refusal>) -> &'static str {
    let e = r.unwrap_err();
    assert_eq!(e.code, auz::AUZ_DENIED, "{}", e.reason);
    e.reason
}

/// DENY (nv-stx7's Q2 (a)): each evidence check refuses `AUZ_DENIED` before any write: a flipped byte, another storage
/// leaf (valid for the KMS, never storage's own), the wrong op, the wrong digest, another namespace, another principal,
/// an expired and a not yet valid assertion.
#[test]
fn s410b2_deny_every_evidence_mismatch() {
    let m = TestMinter::valid();
    let leaf = m.leaf_der().to_vec();
    // a flipped signature byte
    let mut bytes = m.sign(&good()).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 0x01;
    let i = registration_input(&request(forward_bytes(op_body(), bytes))).unwrap();
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_signature"
    );
    // another storage leaf of the same kind signed it
    let other = TestMinter::valid();
    let i = input(&other, &good(), op_body());
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_signature"
    );
    // the wrong op (a rotation's grant replayed onto a registration)
    let i = input(
        &m,
        &assertion_for(0x0220, &op_body(), scope(), PRINCIPAL, NOW_MS - 20),
        op_body(),
    );
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_op"
    );
    // the wrong digest: the relayed body is another domain's
    let i = input(&m, &good(), op_body_of([0x0d; 16], Vec::new(), 0x0202));
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_op_digest"
    );
    // another namespace
    let elsewhere = NamespaceScope {
        namespace: NamespaceId::from_bytes([0x82; 16]).unwrap(),
        ..scope()
    };
    let i = input(
        &m,
        &assertion_for(OP_REGISTER, &op_body(), elsewhere, PRINCIPAL, NOW_MS - 20),
        op_body(),
    );
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_scope"
    );
    // another principal than field 4
    let i = input(
        &m,
        &assertion_for(OP_REGISTER, &op_body(), scope(), [0x5b; 16], NOW_MS - 20),
        op_body(),
    );
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_principal"
    );
    // expired: issued 30 s before the latest the present may be
    let i = input(
        &m,
        &assertion_for(
            OP_REGISTER,
            &op_body(),
            scope(),
            PRINCIPAL,
            QUALIFIED.upper_ms - 30_000,
        ),
        op_body(),
    );
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_expired"
    );
    // PRESERVE: one millisecond younger passes
    let i = input(
        &m,
        &assertion_for(
            OP_REGISTER,
            &op_body(),
            scope(),
            PRINCIPAL,
            QUALIFIED.upper_ms - 29_999,
        ),
        op_body(),
    );
    assert!(verify_forward(&i, &leaf, &QUALIFIED).is_ok());
    // not yet valid
    let i = input(
        &m,
        &assertion_for(
            OP_REGISTER,
            &op_body(),
            scope(),
            PRINCIPAL,
            QUALIFIED.upper_ms + 1,
        ),
        op_body(),
    );
    assert_eq!(
        denied_reason(verify_forward(&i, &leaf, &QUALIFIED)),
        "assertion_not_yet_valid"
    );
}

/// DENY: an op body naming a BEP (b2-2's), the `none` suite or suite version 0 is `ERR_MALFORMED_MESSAGE`, even under a
/// good assertion over exactly those bytes.
#[test]
fn s410b2_deny_an_op_body_that_is_not_a_b2_registration() {
    let m = TestMinter::valid();
    let mut zero_version =
        nv_stx_kms_proto::admin::RegisterSecurityDomainBody::decode(op_body().as_slice()).unwrap();
    zero_version.suite_version = 0;
    for body in [
        op_body_of(SD, vec![0x0b; 16], 0x0202),
        op_body_of(SD, Vec::new(), 0x0201),
        zero_version.encode_to_vec(),
    ] {
        let a = assertion_for(OP_REGISTER, &body, scope(), PRINCIPAL, NOW_MS - 20);
        let i = input(&m, &a, body);
        let e = verify_forward(&i, m.leaf_der(), &QUALIFIED).unwrap_err();
        assert_eq!(e.code, err::ERR_MALFORMED_MESSAGE, "{}", e.reason);
    }
}

/// DENY (nv-stx7's Q2 (b), Q4 (b)): no KMS authority is `ERR_DEPENDENCY_UNAVAILABLE` (503), never a default; an
/// assertion the client's authority or member did not accept is `AUZ_DENIED`.
#[test]
fn s410b2_deny_no_kms_authority_and_another_authority_or_member() {
    let m = TestMinter::valid();
    let i = input(&m, &good(), op_body());
    let ev = verify_forward(&i, m.leaf_der(), &QUALIFIED).unwrap();
    let none = Source {
        leaf: m.leaf_der().to_vec(),
        authority: None,
    };
    let e = registration_of(&ev, &scope(), principal(), &none, &QUALIFIED).unwrap_err();
    assert_eq!(e.code, err::ERR_DEPENDENCY_UNAVAILABLE);
    let (mut authority, member) = client_authority();
    authority.authority = KeyAuthorityId::from_bytes([0xb7; 16]).unwrap();
    let moved = Source {
        leaf: m.leaf_der().to_vec(),
        authority: Some((authority, member)),
    };
    let e = registration_of(&ev, &scope(), principal(), &moved, &QUALIFIED).unwrap_err();
    assert_eq!(e.code, auz::AUZ_DENIED);
    let other_member = Source {
        leaf: m.leaf_der().to_vec(),
        authority: Some((
            client_authority().0,
            KmsMemberId::from_bytes([0xb8; 16]).unwrap(),
        )),
    };
    let e = registration_of(&ev, &scope(), principal(), &other_member, &QUALIFIED).unwrap_err();
    assert_eq!(e.code, auz::AUZ_DENIED);
}

/// (nv-stx's SEAM-03 condition 2; SEAM-14 OD-AUZ-05) ALLOW a qualified reading, and the test clock on a development
/// node; DENY no reading, an unqualified one, the test clock outside development, and a zero lower bound.
#[test]
fn s410b2_registration_time_is_trusted_time_only() {
    let test_clock = wire::ServedTime {
        quality: wire::QUALITY_TEST_CLOCK,
        ..QUALIFIED
    };
    assert_eq!(usable_time(Some(QUALIFIED), false), Some(QUALIFIED));
    assert_eq!(usable_time(Some(test_clock), true), Some(test_clock));
    assert_eq!(usable_time(Some(test_clock), false), None);
    assert_eq!(usable_time(None, true), None);
    let unqualified = wire::ServedTime {
        quality: 2,
        ..QUALIFIED
    };
    assert_eq!(usable_time(Some(unqualified), true), None);
    let zero = wire::ServedTime {
        lower_ms: 0,
        ..QUALIFIED
    };
    assert_eq!(usable_time(Some(zero), false), None);
}

/// (nv-stx3's SEAM-18 Q6) The insert's audit event passes the SEAM-18 codec: kind `0x00070024` in this namespace's T1
/// stream, the security domain as its target, and the KMS audit index and revision 1 in its details (IDs only).
#[test]
fn s410b2_the_registration_event_passes_the_codec_with_the_kms_audit_index() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let ev = RegisteredEvent {
        event_id: [0xae; 16],
        outbox_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0xe1; 16]).unwrap(),
        commit: nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap(),
        policy_generation: 4,
        node: [0x5b; 16],
        boot_epoch: 2,
        scope: scope(),
        actor: PRINCIPAL,
        security_domain: SecurityDomainId::from_bytes(SD).unwrap(),
        kms_audit_index: 41,
        request_id: RID,
        occurred_unix_ns: 1_800_000_000_000_000_000,
        idempotency_digest: Some([0xa7; 32]),
    };
    let e = ev.event();
    let bytes = nv_stx_telemetry::audit::encode(&e).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(&bytes).unwrap();
    assert_eq!(
        decoded.event().kind_code,
        nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_SECURITY_DOMAIN_REGISTERED
    );
    let target = e.target.as_ref().unwrap();
    assert_eq!(target.resource_kind, "security_domain");
    assert_eq!(target.resource_id, SD.to_vec());
    let Some(Details::MgtNamespaceSecurityDomainRegistered(d)) =
        e.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not the registration's details");
    };
    assert_eq!(d.kms_audit_index, 41);
    assert_eq!(d.revision, 1);
    assert_eq!(d.namespace_id, NS.to_vec());
    let (draft, event_id) = ev.draft().unwrap();
    assert_eq!(event_id, [0xae; 16]);
    assert_eq!(draft.partition, PROFILE_PARTITION);
    assert_eq!(draft.data, bytes);
}

/// (nv-stx's SEAM-03 condition 7; SEAM-02 `NamespaceAdminOp::SecurityDomainRegister`) DENY every other operation's
/// grant building the purpose-59 scope, and the registration's grant building the profile update's or the key rewrap's
/// scope (`MD_SCOPE_VIOLATION`); ALLOW the registration's grant building its own `SecurityDomainRegistrationAdmin` scope.
#[test]
fn s410b2_only_a_security_domain_register_grant_builds_purpose_59() {
    use super::super::tests::{admitted_live, clock, grant_local, grant_scope};
    use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
    use nv_stx_types::context::NamespaceAdminOp;
    let local = grant_local();
    let mint = |op| {
        grant_for_op(
            op,
            grant_scope(),
            1_800_000_002_000,
            clock(1_800_000_000_000i128, 0),
            |s| Ok(admitted_live(s)),
            &local,
        )
        .unwrap()
    };
    let commit = nv_stx_types::id::CommitId::from_bytes([0x77; 16]).unwrap();
    let actor = principal();
    let violation = nv_stx_errors::md::MD_SCOPE_VIOLATION;
    for op in [
        NamespaceAdminOp::SecurityProfileUpdate,
        NamespaceAdminOp::RoleBindingWrite,
        NamespaceAdminOp::BucketOwnershipTransfer,
        NamespaceAdminOp::KeyRewrap,
        NamespaceAdminOp::BucketIntegrity,
    ] {
        assert_eq!(
            MetadataScope::for_security_domain_registration(mint(op), commit, actor)
                .unwrap_err()
                .code(),
            violation,
            "{op:?}"
        );
    }
    let register = mint(NamespaceAdminOp::SecurityDomainRegister);
    assert_eq!(register.op(), NamespaceAdminOp::SecurityDomainRegister);
    assert_eq!(
        MetadataScope::for_namespace_profile(register, commit, actor)
            .unwrap_err()
            .code(),
        violation
    );
    assert_eq!(
        MetadataScope::for_key_rewrap_admin(
            mint(NamespaceAdminOp::SecurityDomainRegister),
            commit,
            actor
        )
        .unwrap_err()
        .code(),
        violation
    );
    let s = MetadataScope::for_security_domain_registration(
        mint(NamespaceAdminOp::SecurityDomainRegister),
        commit,
        actor,
    )
    .unwrap();
    assert_eq!(s.purpose(), ScopePurpose::SecurityDomainRegistrationAdmin);
    assert_eq!(s.purpose() as u8, 59);
}

/// (S4.10b2-1b; nv-stx3's SEAM-17 condition 2) the route's answer: this key's registration carries `changed: true`, the
/// KMS audit index and the audit row's reference; an identical stored registration answers `changed: false` with
/// neither. The key authority is rendered from the record (storage's own client's at the write).
#[test]
fn s410b2_1b_the_answer_carries_the_audit_ref_only_for_this_keys_registration() {
    let (key_authority, kms_member) = client_authority();
    let r = SecurityDomainRegistration::new(&RegistrationParts {
        security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        suite: nv_stx_types::ReprTag {
            code: nv_stx_types::repr::ENCRYPTION_AES_256_GCM,
            version: 1,
        },
        key_authority: key_authority.clone(),
        kms_member,
        registered_by: principal(),
        registered_at_ms: 1_795_000_000_000,
    });
    let unchanged: serde_json::Value = serde_json::Value::Object(answer_core(&r, None).unwrap());
    assert_eq!(unchanged["changed"], false);
    assert_eq!(unchanged["suite"], "aes-256-gcm");
    assert_eq!(unchanged["suite_version"], 1);
    assert_eq!(
        unchanged["key_authority"]["authority_id"],
        key_authority.authority.to_text()
    );
    assert!(unchanged.get("kms_audit_index").is_none());
    assert!(unchanged.get("audit_ref").is_none());
    let core = serde_json::to_vec(&answer_core(&r, Some(41)).unwrap()).unwrap();
    let audit = nv_stx_cp_019_tikv_metadata::security_domain_registration::RegistrationAudit {
        at: nv_stx_metadata::authority::OutboxPosition {
            partition: 0,
            commit_order: 7,
        },
        event_id: [0xAF; 16],
    };
    let changed: serde_json::Value =
        serde_json::from_slice(&with_audit_ref(&core, &audit).unwrap()).unwrap();
    assert_eq!(changed["changed"], true);
    assert_eq!(changed["kms_audit_index"], "41");
    assert_eq!(changed["audit_ref"]["commit_order"], "7");
    assert_eq!(changed["audit_ref"]["partition"], 0);
    // DENY: a suite the route does not take renders nothing (never a guessed name)
    let other = SecurityDomainRegistration {
        suite_code: 0x0280,
        ..r
    };
    assert!(answer_core(&other, None).is_none());
}

/// (S4.10b2-1b) The purpose-59 scope step 5 builds for `mode` over `scope`, acting as `actor`, from a REAL kernel grant
/// of `SecurityDomainRegister` (`grant_for_op` over an admitted live view): the read-only check scope (no CommitId) or
/// the record scope self-marked with `commit`. For the route-level tests outside this module.
pub(crate) fn registration_scope(
    mode: Mode,
    scope: NamespaceScope,
    commit: nv_stx_types::id::CommitId,
    actor: PrincipalId,
) -> nv_stx_metadata::authority::MetadataScope {
    use super::super::tests::{admitted_live, clock, grant_local, grant_scope};
    use nv_stx_metadata::authority::MetadataScope;
    let grant = grant_for_op(
        nv_stx_types::context::NamespaceAdminOp::SecurityDomainRegister,
        scope,
        1_800_000_002_000,
        clock(1_800_000_000_000i128, 0),
        // the admitted live view of `scope` (as `admitted_live` builds `grant_scope()`'s)
        |s| {
            let mut live = admitted_live(grant_scope());
            live.scope = s;
            Ok(live)
        },
        &grant_local(),
    )
    .unwrap();
    match mode {
        Mode::Check => MetadataScope::for_security_domain_registration_check(grant, actor),
        Mode::Record => MetadataScope::for_security_domain_registration(grant, commit, actor),
    }
    .unwrap()
}

/// (S4.10c) The self-marked scope of `op` (`SecurityDomainRegister`: the registration's record scope;
/// `SecurityProfileUpdate`: the profile update's) over `scope`, acting as `actor`, from a REAL kernel grant over an
/// admitted live view whose namespace values are `namespace` (a real-TiKV test passes the store's own view, as
/// `ProductHandler::live` reads it), with a deadline 9 s after the grant clock. For the S4.10c end-to-end test.
pub(crate) fn admin_scope(
    op: nv_stx_types::context::NamespaceAdminOp,
    scope: NamespaceScope,
    namespace: nv_stx_kernel::authority::LiveNamespace,
    commit: nv_stx_types::id::CommitId,
    actor: PrincipalId,
) -> nv_stx_metadata::authority::MetadataScope {
    use super::super::ProfileLive;
    use super::super::tests::{admitted_live, clock, grant_local};
    use nv_stx_metadata::authority::MetadataScope;
    use nv_stx_types::context::NamespaceAdminOp;
    let grant = grant_for_op(
        op,
        scope,
        1_800_000_009_000,
        clock(1_800_000_000_000i128, 0),
        |s| {
            Ok(ProfileLive {
                scope: s,
                namespace: Some(namespace),
                ..admitted_live(s)
            })
        },
        &grant_local(),
    )
    .unwrap();
    match op {
        NamespaceAdminOp::SecurityDomainRegister => {
            MetadataScope::for_security_domain_registration(grant, commit, actor)
        }
        _ => MetadataScope::for_namespace_profile(grant, commit, actor),
    }
    .unwrap()
}
