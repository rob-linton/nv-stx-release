//! [`verify_admin_request`] (SEAM-22 §3.19 "Transport", SEAM-14 §3.20.1, SEAM-13 §3.19.1; WP-D3-14 task 6 slice 3a):
//! a real development root issues the storage leaf that signs, a request built on the wire types, and the parent
//! module's store. ALLOW yields the expected context and op, and that context reaches the handler; every DENY yields a
//! refusal and no context, so nothing reaches [`handle_destroy`].
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_auth::assertion::{
    self as auz, AssertionRefusal, AssertionScope, KmsAdminAssertion, ReplayCache,
};
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1};
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, pop_message};
use nv_stx_identity::cert::{CertificateDer, IssueTime};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::signing::{self, LeafRevocation, SignerRefusal};
use nv_stx_kms_proto::admin::{self as wire, Body as _, DestroySubOp, KeyDestructionBody};
use nv_stx_kms_proto::frame::FrameError;
use nv_stx_types::id::{ClusterId, CredentialId};
use nv_stx_types::principal::AuthorityScope;

use super::*;
use crate::admin::{
    DestroyStandIns, KEY_ADMIN_ROLE, KEY_DOMAIN_REGISTRAR_ROLE, VerifyEnv, open_admin_replay,
    verify_admin_request,
};

/// `T0` in seconds and milliseconds (the parent's trusted time).
const NOW_S: u64 = 1_793_577_600;
const NOW_MS: u64 = 1_793_577_600_000;
const STALENESS_MS: u64 = 300_000;
const NONCE: [u8; 16] = [0x88; 16];

/// The storage card that signs (its development cluster is the KMS's cluster).
fn storage_node() -> NodeId {
    NodeId::from_bytes(id16(0x0b)).unwrap()
}
fn cluster() -> ClusterId {
    dev_cluster(&storage_node()).unwrap()
}

/// The same P-256 key twice: the fixed-width signer COSE needs, and the ASN.1 signer of the root's proof of possession.
fn key_pair() -> (EcdsaKeyPair, EcdsaKeyPair) {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    (
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap(),
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap(),
    )
}

/// A development root and one leaf it issued for `role` on `node`, with the leaf's COSE signer.
struct Pki {
    _dir: TempDir,
    root: DevRoot,
    leaf: CertificateDer<'static>,
    key: EcdsaKeyPair,
    /// The same key's ASN.1 signer: what a `ServiceKeyStore` returns (S4.14's product signer path).
    der_key: EcdsaKeyPair,
}

impl Pki {
    fn new(tag: &str, node: &NodeId, role: ServiceRole) -> Pki {
        let dir = TempDir::new(tag);
        let root = DevRoot::create(&dir.path().join("root"), IssueTime(NOW_S - 3_600)).unwrap();
        let (key, pop_key) = key_pair();
        let nonce = root.nonce().unwrap();
        let pop = pop_key
            .sign(
                &SystemRandom::new(),
                &pop_message(root.trust_domain(), node, role, &nonce),
            )
            .unwrap();
        let leaf = root
            .issue(
                key.public_key().as_ref(),
                pop.as_ref(),
                node,
                role,
                &nonce,
                IssueTime(NOW_S - 60),
            )
            .unwrap()
            .cert_der;
        Pki {
            _dir: dir,
            root,
            leaf,
            key,
            der_key: pop_key,
        }
    }

    fn storage(tag: &str) -> Pki {
        Pki::new(tag, &storage_node(), ServiceRole::Storage)
    }

    /// `[leaf, issuing CA]`.
    fn chain(&self) -> Vec<Vec<u8>> {
        vec![self.leaf.to_vec(), self.root.certificate().to_vec()]
    }
}

/// A revocation feed stand-in: fresh, revoking nothing.
struct FreshFeed;
impl LeafRevocation for FreshFeed {
    fn is_fresh(&self, _: u64, _: u64) -> bool {
        true
    }
    fn revokes_leaf(&self, _: &[u8], _: &[u8; 16], _: &[[u8; 16]]) -> bool {
        false
    }
}
static FEED: FreshFeed = FreshFeed;

/// The stand-in facts every guard passes with for v1 of `kid_a` (the parent's `Bed::ctx`).
fn facts(bed: &Bed) -> DestroyStandIns {
    DestroyStandIns {
        entry: bed.entry(T0),
        clearance: Ok(KeyRetentionClearanceView {
            namespace: scope_a(),
            key_version: kref(scope_a(), kid_a(), 1),
            checked_protection_generation_watermark: 17,
            data_backups: crate::destroy::BackupDependencyRead::None,
        }),
        backup_key_dependencies: 0,
        retained_kms_backups: 0,
        leader_change_lease_floor: None,
        retention_strict: false,
    }
}

fn env<'a>(
    cas: &'a [CertificateDer<'a>],
    trust_domain: &'a str,
    facts: &'a DestroyStandIns,
) -> VerifyEnv<'a> {
    VerifyEnv {
        authority_id: authority(),
        member: member(),
        trusted_now: Some(now(T0)),
        svc_issuing_cas: cas,
        trust_domain,
        cluster: cluster(),
        own_node: node(),
        feed: Some(&FEED),
        max_feed_staleness_ms: STALENESS_MS,
        facts,
    }
}

/// The op body of a destruction request for v`n` of `kid_a` (reason 2 `KeyCompromised`, the default cooling).
fn body(n: u64) -> Vec<u8> {
    KeyDestructionBody {
        key_id: kid_a().as_bytes().to_vec(),
        version: n,
        sub_op: DestroySubOp::Request.code(),
        reason: 2,
        cooling_days: COOLING_DAYS_DEFAULT,
    }
    .encode_body()
    .unwrap()
    .to_vec()
}

/// The assertion the storage node's admin route mints for `op_body` in namespace A.
fn assertion(op_body: &[u8]) -> KmsAdminAssertion {
    KmsAdminAssertion {
        principal_id: requester(),
        roles: [KEY_ADMIN_ROLE.to_owned()].into_iter().collect(),
        session_id: CredentialId::from_bytes(id16(0x22)).unwrap(),
        authority: AuthorityScope::Cluster(cluster()),
        audience: auz::audience_for(&authority()),
        op: 0x0225,
        op_digest: auz::op_digest(op_body),
        scope: AssertionScope::Namespace(scope_a()),
        approval_id: None,
        issued_at_ms: NOW_MS,
        ttl_ms: auz::MAX_TTL_MS,
        nonce: NONCE,
        member: member(),
    }
}

fn sign(key: &EcdsaKeyPair, x5chain: Vec<Vec<u8>>, a: &KmsAdminAssertion) -> Vec<u8> {
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(auz::CONTENT_TYPE.to_owned());
    h.x5chain = x5chain;
    sign1(
        &h,
        &auz::payload_value(a).unwrap(),
        signing::EXTERNAL_AAD,
        |tbs| {
            key.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        },
    )
    .unwrap()
}

/// The request the agent relays; its `principal` names someone else, which must not matter.
fn request_msg(
    assertion: Vec<u8>,
    op_body: Vec<u8>,
    scope: NamespaceScope,
) -> wire::KmsAdminRequest {
    wire::KmsAdminRequest {
        admin_version: wire::ADMIN_VERSION,
        request_id: vec![0x01; 16],
        principal: Some(wire::PrincipalContext {
            principal_id: vec![0xee; 16],
            roles: vec!["system.kms-admin".to_owned()],
            session_id: vec![0x22; 16],
            authority: Some(wire::AuthorityScope {
                kind: 2,
                id: cluster().as_bytes().to_vec(),
            }),
        }),
        authorization_assertion: assertion,
        scope: Some(wire::KmsAdminRequest::namespace_scope(&scope)),
        op: wire::OP_KEY_DESTRUCTION,
        op_body,
        approval_id: Vec::new(),
        trace_context: Vec::new(),
    }
}

fn request(assertion: Vec<u8>, op_body: Vec<u8>) -> Vec<u8> {
    request_msg(assertion, op_body, scope_a())
        .encode_body()
        .unwrap()
        .to_vec()
}

/// The valid request for v1 signed by `pki`'s leaf.
fn valid(pki: &Pki) -> Vec<u8> {
    request(sign(&pki.key, pki.chain(), &assertion(&body(1))), body(1))
}

/// Runs the verifier on a fresh replay cache and returns its refusal (there is no context on this path).
fn refused(bytes: &[u8], env: &VerifyEnv<'_>) -> AdminRefusal {
    verify_admin_request(bytes, env, &mut ReplayCache::new(64)).unwrap_err()
}

// ---- allow ----------------------------------------------------------------------------------------------------

#[test]
fn allow_a_verified_request_gives_the_context_and_op_and_reaches_the_handler() {
    let mut bed = Bed::new("wire-allow");
    let pki = Pki::storage("wire-allow-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let bytes = valid(&pki);

    let verified = verify_admin_request(&bytes, &e, &mut replay).unwrap();
    // the principal, roles and namespace come from the verified assertion, never the relay's `principal` field
    let expected = AdminContext {
        principal: requester(),
        roles: [AdminRole::NamespaceKeyAdmin].into_iter().collect(),
        scope: scope_a(),
        entry: f.entry,
        clearance: f.clearance,
        backup_key_dependencies: 0,
        retained_kms_backups: 0,
        leader_change_lease_floor: None,
        retention_strict: false,
    };
    assert_eq!(verified.ctx(), &expected);
    assert_eq!(
        verified.op(),
        &AdminAction::Destroy(request_op(1, COOLING_DAYS_DEFAULT))
    );
    // the assertion's issued_at + ttl (the leaf and the dev root end later)
    assert_eq!(verified.expires_ms(), NOW_MS + auz::MAX_TTL_MS);
    assert_eq!(replay.len(), 1);

    // the sealed request is what the handler consumes: request #1 waits for its two approvals
    assert_eq!(
        handle_destroy(bed.store.as_mut().unwrap(), verified).unwrap(),
        DestroyOutcome::ApprovalPending {
            counted: 0,
            required: 2
        }
    );

    // DENY: the same bytes again are a replay, refused before any context exists
    refused_as(
        verify_admin_request(&bytes, &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::Replay),
        "AUZ_REPLAY",
    );
}

/// In-process layer (kms-core, the stand-in facts of this test bed; SEAM-14 owner decision, 9 Nov 2026, amended): the
/// nonce of a handled request is persisted, so after the store is reopened the replay cache seeded from it
/// ([`open_admin_replay`]) refuses the same bytes `AUZ_REPLAY` and keeps the high-water time, so a clock that is
/// behind after the restart cannot admit an assertion that had already expired before it. A fresh assertion still
/// reaches the handler. (The real-binary half, across a restart of `nv-stx-kms serve`, is in that crate's tests.)
#[test]
fn inproc_persisted_nonce_round_trip_replay_refused_after_reopen_and_high_water_kept() {
    let mut bed = Bed::new("wire-persist");
    let pki = Pki::storage("wire-persist-pki");
    let cas = [pki.root.certificate()];
    let bytes = valid(&pki);

    let mut replay = open_admin_replay(bed.store()).unwrap();
    assert!(replay.is_empty());
    assert_eq!(replay.high_water_ms(), 0);
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let verified = verify_admin_request(&bytes, &e, &mut replay).unwrap();
    assert!(matches!(
        handle_destroy(bed.store.as_mut().unwrap(), verified),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
    let high_water = replay.high_water_ms();
    assert_eq!(high_water, NOW_MS + 1_500, "trusted time's upper bound");

    bed.reopen();
    let mut restored = open_admin_replay(bed.store()).unwrap();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored.high_water_ms(), high_water);
    // DENY: the same bytes after the reopen are a replay
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    refused_as(
        verify_admin_request(&bytes, &e, &mut restored),
        AdminRefusal::Assertion(AssertionRefusal::Replay),
        "AUZ_REPLAY",
    );
    // DENY: trusted time 30 s behind after the reopen; an assertion that expired at T0 (before the high-water time)
    // is refused although it is inside its window at the stepped-back time
    let behind = VerifyEnv {
        trusted_now: Some(now(T0 - 30_000)),
        ..e
    };
    let mut early = assertion(&body(1));
    early.issued_at_ms = NOW_MS - 50_000;
    early.ttl_ms = 50_000;
    early.nonce = [0x77; 16];
    let early = request(sign(&pki.key, pki.chain(), &early), body(1));
    refused_as(
        verify_admin_request(&early, &behind, &mut restored),
        AdminRefusal::Assertion(AssertionRefusal::Expired),
        "AUZ_TOKEN_EXPIRED",
    );
    // PRESERVE (the oracle for the DENY above): a cache that forgot the high-water time admits it
    assert!(verify_admin_request(&early, &behind, &mut ReplayCache::new(64)).is_ok());
    // PRESERVE: a fresh assertion after the reopen passes verification and reaches the handler
    let mut fresh = assertion(&body(1));
    fresh.nonce = [0x66; 16];
    let fresh = request(sign(&pki.key, pki.chain(), &fresh), body(1));
    let verified = verify_admin_request(&fresh, &e, &mut restored).unwrap();
    assert!(matches!(
        handle_destroy(bed.store.as_mut().unwrap(), verified),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
    bed.reopen();
    assert_eq!(open_admin_replay(bed.store()).unwrap().len(), 2);
}

/// A DENY: exactly `want` with its code, and no context.
#[track_caller]
fn refused_as(r: Result<VerifiedAdminRequest, AdminRefusal>, want: AdminRefusal, code: &str) {
    let err = r.expect_err("refused");
    assert_eq!(err, want);
    assert_eq!(err.code(), Some(code), "{err:?}");
}

/// A verified request handled when its entry's trusted time has reached its expiry: refused `AUZ_TOKEN_EXPIRED`
/// before the store is read, and the store is unchanged. The verification ran at `T0` (the assertion lives
/// `[T0, T0 + 60000)`); the stand-in facts carry the entry the handler applies in.
#[test]
fn deny_a_verified_request_past_its_expiry_and_the_store_is_unchanged() {
    let mut bed = Bed::new("wire-expiry");
    let pki = Pki::storage("wire-expiry-pki");
    let cas = [pki.root.certificate()];
    let expires = T0 + 60_000;
    let before: Vec<_> = (1..=3).map(|k| bed.rec(k)).collect();
    // DENY: the entry's upper bound equals the expiry (now.upper = lower + WIDTH)
    let mut late = facts(&bed);
    late.entry = bed.entry(expires - WIDTH);
    let e = env(&cas, pki.root.trust_domain(), &late);
    let verified = verify_admin_request(&valid(&pki), &e, &mut ReplayCache::new(64)).unwrap();
    assert_eq!(verified.expires_ms(), NOW_MS + auz::MAX_TTL_MS);
    let err = handle_destroy(bed.store.as_mut().unwrap(), verified).unwrap_err();
    assert_eq!(err, AdminRefusal::Assertion(AssertionRefusal::Expired));
    assert_eq!(err.code(), Some("AUZ_TOKEN_EXPIRED"));
    let after: Vec<_> = (1..=3).map(|k| bed.rec(k)).collect();
    assert_eq!(before, after, "an expired request writes nothing");
    // PRESERVE: one millisecond earlier the same request is handled
    let mut in_time = facts(&bed);
    in_time.entry = bed.entry(expires - WIDTH - 1);
    let e = env(&cas, pki.root.trust_domain(), &in_time);
    let verified = verify_admin_request(&valid(&pki), &e, &mut ReplayCache::new(64)).unwrap();
    assert!(matches!(
        handle_destroy(bed.store.as_mut().unwrap(), verified),
        Ok(DestroyOutcome::ApprovalPending { .. })
    ));
}

#[test]
fn the_two_halves_name_the_same_content_type() {
    assert_eq!(auz::CONTENT_TYPE, signing::CONTENT_TYPE);
}

// ---- deny -----------------------------------------------------------------------------------------------------

#[test]
fn deny_a_missing_assertion() {
    let bed = Bed::new("wire-missing");
    let pki = Pki::storage("wire-missing-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    // the strict encoder refuses this request, so it is encoded raw: the decoder's refusal is what is tested
    let raw = prost::Message::encode_to_vec(&request_msg(Vec::new(), body(1), scope_a()));
    let err = refused(&raw, &e);
    assert_eq!(
        err,
        AdminRefusal::Request(FrameError::Field("authorization_assertion"))
    );
    assert_eq!(err.code(), Some("ERR_MALFORMED_MESSAGE"));
    // PRESERVE
    assert!(verify_admin_request(&valid(&pki), &e, &mut ReplayCache::new(64)).is_ok());
}

#[test]
fn deny_a_forged_assertion() {
    let bed = Bed::new("wire-forged");
    let pki = Pki::storage("wire-forged-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let good = sign(&pki.key, pki.chain(), &assertion(&body(1)));
    let possession = AdminRefusal::Signer(SignerRefusal::Id(IdCode::KeyPossessionFailed));

    // a flipped signature byte (the signature is the object's last 64 bytes)
    let mut sig = good.clone();
    *sig.last_mut().unwrap() ^= 0x01;
    assert_eq!(refused(&request(sig, body(1)), &e), possession);

    // a flipped payload byte (one nonce byte): the signature no longer covers it
    let mut payload = good.clone();
    let at = payload
        .windows(NONCE.len())
        .position(|w| w == NONCE)
        .unwrap();
    payload[at] ^= 0x01;
    assert_eq!(refused(&request(payload, body(1)), &e), possession);

    // the same identity minted by another root, which this KMS's bundle does not hold
    let other = Pki::storage("wire-forged-other");
    let foreign = sign(&other.key, other.chain(), &assertion(&body(1)));
    let err = refused(&request(foreign, body(1)), &e);
    assert_eq!(
        err,
        AdminRefusal::Signer(SignerRefusal::Id(IdCode::CertChainInvalid))
    );
    assert_eq!(err.code(), Some("ID_CERT_CHAIN_INVALID"));

    // PRESERVE
    assert!(verify_admin_request(&request(good, body(1)), &e, &mut ReplayCache::new(64)).is_ok());
}

#[test]
fn deny_a_wrong_key_assertion() {
    let bed = Bed::new("wire-key");
    let pki = Pki::storage("wire-key-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    // the real chain, signed by a key the leaf does not certify
    let (wrong, _) = key_pair();
    let err = refused(
        &request(sign(&wrong, pki.chain(), &assertion(&body(1))), body(1)),
        &e,
    );
    assert_eq!(
        err,
        AdminRefusal::Signer(SignerRefusal::Id(IdCode::KeyPossessionFailed))
    );
    assert_eq!(err.code(), Some("ID_KEY_POSSESSION_FAILED"));
}

#[test]
fn deny_a_valid_assertion_attached_to_another_request() {
    let bed = Bed::new("wire-body");
    let pki = Pki::storage("wire-body-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let signed = sign(&pki.key, pki.chain(), &assertion(&body(1)));
    let mut replay = ReplayCache::new(64);

    // the assertion for v1 on a request to destroy v3
    refused_as(
        verify_admin_request(&request(signed.clone(), body(3)), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::OpDigestMismatch),
        "AUZ_TOKEN_INVALID",
    );
    // the assertion for namespace A on a request scoped to another tenant's namespace
    let other_scope = request_msg(signed.clone(), body(1), scope_b())
        .encode_body()
        .unwrap()
        .to_vec();
    refused_as(
        verify_admin_request(&other_scope, &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::ScopeMismatch),
        "AUZ_NAMESPACE_MISMATCH",
    );
    // a KMS that is another authority is not the audience
    let mut elsewhere = e;
    elsewhere.authority_id = KeyAuthorityId::from_bytes(id16(0x0c)).unwrap();
    refused_as(
        verify_admin_request(&request(signed.clone(), body(1)), &elsewhere, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::AudienceMismatch),
        "AUZ_TOKEN_INVALID",
    );
    // another member of the same authority is not the member the assertion names (key 13, SEAM-14 owner decision)
    let mut other_member = e;
    other_member.member = KmsMemberId::from_bytes(id16(0x5d)).unwrap();
    refused_as(
        verify_admin_request(
            &request(signed.clone(), body(1)),
            &other_member,
            &mut replay,
        ),
        AdminRefusal::Assertion(AssertionRefusal::MemberMismatch),
        "AUZ_TOKEN_INVALID",
    );

    // PRESERVE: a refused binding spends no nonce, so the request it was minted for still verifies
    assert!(replay.is_empty());
    assert!(verify_admin_request(&request(signed, body(1)), &e, &mut replay).is_ok());
}

#[test]
fn deny_without_trusted_time_or_a_fresh_feed() {
    let bed = Bed::new("wire-env");
    let pki = Pki::storage("wire-env-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let bytes = valid(&pki);

    let untrusted = VerifyEnv {
        trusted_now: None,
        ..e
    };
    let err = refused(&bytes, &untrusted);
    assert_eq!(err, AdminRefusal::Signer(SignerRefusal::TimeUntrusted));
    assert_eq!(err.code(), Some("AUZ_TIME_UNTRUSTED"));

    let no_feed = VerifyEnv { feed: None, ..e };
    let err = refused(&bytes, &no_feed);
    assert_eq!(
        err,
        AdminRefusal::Signer(SignerRefusal::Id(IdCode::RevocationFeedStale))
    );
    assert_eq!(err.code(), Some("ID_REVOCATION_FEED_STALE"));

    // PRESERVE
    assert!(verify_admin_request(&bytes, &e, &mut ReplayCache::new(64)).is_ok());
}

#[test]
fn deny_a_signer_that_is_not_a_storage_leaf_or_a_principal_without_the_role() {
    let bed = Bed::new("wire-role");
    let pki = Pki::storage("wire-role-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);

    // an agent leaf of the same root on the same node: op 0x0225 needs cluster authority (SEAM-13 INV-ID-49)
    let (agent_key, agent_pop) = key_pair();
    let nonce = pki.root.nonce().unwrap();
    let pop = agent_pop
        .sign(
            &SystemRandom::new(),
            &pop_message(
                pki.root.trust_domain(),
                &storage_node(),
                ServiceRole::Agent,
                &nonce,
            ),
        )
        .unwrap();
    let agent_leaf = pki
        .root
        .issue(
            agent_key.public_key().as_ref(),
            pop.as_ref(),
            &storage_node(),
            ServiceRole::Agent,
            &nonce,
            IssueTime(NOW_S - 60),
        )
        .unwrap()
        .cert_der;
    let chain = vec![agent_leaf.to_vec(), pki.root.certificate().to_vec()];
    let err = refused(
        &request(sign(&agent_key, chain, &assertion(&body(1))), body(1)),
        &e,
    );
    assert_eq!(
        err,
        AdminRefusal::Signer(SignerRefusal::Id(IdCode::RoleMismatch))
    );
    assert_eq!(err.code(), Some("ID_ROLE_MISMATCH"));

    // a properly signed assertion whose principal holds only another role
    let mut reader = assertion(&body(1));
    reader.roles = ["namespace.reader".to_owned()].into_iter().collect();
    let err = refused(&request(sign(&pki.key, pki.chain(), &reader), body(1)), &e);
    assert_eq!(err, AdminRefusal::Assertion(AssertionRefusal::RoleMissing));
    assert_eq!(err.code(), Some("AUZ_DENIED"));
}

/// Op 0x0222 through the same verifier (SEAM-22 §3.7 "Revoke"). DENY: an assertion minted for op 0x0225 over the very
/// same body bytes, attached to a 0x0222 request, is `OpMismatch` (the assertion binds the op, not only the body).
/// ALLOW: the assertion minted for 0x0222 verifies to [`AdminAction::Revoke`] with the body's key, version and reason,
/// and [`handle_admin`] revokes the active v3 at `RevocationSeq + 1`.
#[test]
fn a_revoke_request_verifies_to_its_op_and_revokes_and_an_assertion_for_another_op_is_refused() {
    let mut bed = Bed::new("wire-revoke");
    let pki = Pki::storage("wire-revoke-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let revoke_body = wire::RevokeKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        version: 3,
        reason: 2,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let revoke_request = |signed: Vec<u8>| {
        let mut m = request_msg(signed, revoke_body.clone(), scope_a());
        m.op = wire::OP_REVOKE_KEY;
        m.encode_body().unwrap().to_vec()
    };

    // DENY: bound to 0x0225
    let destroy_bound = sign(&pki.key, pki.chain(), &assertion(&revoke_body));
    refused_as(
        verify_admin_request(&revoke_request(destroy_bound), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::OpMismatch),
        "AUZ_TOKEN_INVALID",
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Active);

    // ALLOW
    let mut a = assertion(&revoke_body);
    a.op = 0x0222;
    let verified = verify_admin_request(
        &revoke_request(sign(&pki.key, pki.chain(), &a)),
        &e,
        &mut replay,
    )
    .unwrap();
    assert_eq!(
        verified.op(),
        &AdminAction::Revoke(RevokeOp {
            key: KeyVersionTarget {
                key_id: kid_a(),
                version: v(3),
            },
            reason: RevocationReason::KeyCompromised,
        })
    );
    assert_eq!(
        handle_admin(bed.store.as_mut().unwrap(), verified, &no_successor).unwrap(),
        AdminOutcome::Revoked {
            revocation_seq: RevocationSeq(2)
        }
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Revoked);
}

/// Op 0x0220 through the same verifier (SEAM-22 §3.7 "Generate / Rotate"). DENY: a 0x0222 assertion over the same
/// rotate body bytes is `OpMismatch`. ALLOW: the assertion minted for 0x0220 verifies to [`AdminAction::Rotate`] for
/// the body's lineage, and [`handle_admin`] makes v4 `Active` and v3 `DecryptOnly`.
#[test]
fn a_rotate_request_verifies_to_its_op_and_rotates_and_an_assertion_for_another_op_is_refused() {
    let mut bed = Bed::new("wire-rotate");
    let pki = Pki::storage("wire-rotate-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let rotate_body = wire::RotateKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        sub_op: wire::ROTATE_SUB_OP_ROTATE,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let rotate_request = |a: &KmsAdminAssertion| {
        let mut m = request_msg(
            sign(&pki.key, pki.chain(), a),
            rotate_body.clone(),
            scope_a(),
        );
        m.op = wire::OP_ROTATE_KEY;
        m.encode_body().unwrap().to_vec()
    };

    // DENY: bound to 0x0222
    let mut revoke_bound = assertion(&rotate_body);
    revoke_bound.op = 0x0222;
    refused_as(
        verify_admin_request(&rotate_request(&revoke_bound), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::OpMismatch),
        "AUZ_TOKEN_INVALID",
    );

    // ALLOW
    let mut a = assertion(&rotate_body);
    a.op = 0x0220;
    let verified = verify_admin_request(&rotate_request(&a), &e, &mut replay).unwrap();
    assert_eq!(
        verified.op(),
        &AdminAction::Rotate(RotateOp { key_id: kid_a() })
    );
    assert_eq!(
        handle_admin(bed.store.as_mut().unwrap(), verified, &fresh_software).unwrap(),
        AdminOutcome::Rotated {
            active: kref(scope_a(), kid_a(), 4),
            previous: v(3),
        }
    );
    assert_eq!(bed.rec(4).state, KeyVersionState::Active);
    assert_eq!(bed.rec(3).state, KeyVersionState::DecryptOnly);
}

/// Op 0x0228 through the same verifier (SEAM-22 §3.19, read-only). DENY: a 0x0220 assertion over the same `GetKey`
/// body bytes is `OpMismatch` (a read assertion never becomes a write, nor the reverse). ALLOW: the assertion minted
/// for 0x0228 verifies to [`AdminAction::GetKey`] with the body's lineage and page, and [`handle_admin`] answers the
/// lineage with no version changed.
#[test]
fn a_get_key_request_verifies_to_its_op_and_reads_and_an_assertion_for_another_op_is_refused() {
    let mut bed = Bed::new("wire-get-key");
    let pki = Pki::storage("wire-get-key-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let get_body = wire::GetKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        after_version: 1,
        sub_op: wire::KEY_QUERY_GET,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let get_request = |a: &KmsAdminAssertion| {
        let mut m = request_msg(sign(&pki.key, pki.chain(), a), get_body.clone(), scope_a());
        m.op = wire::OP_GET_KEY;
        m.encode_body().unwrap().to_vec()
    };

    // DENY: bound to 0x0220
    let mut rotate_bound = assertion(&get_body);
    rotate_bound.op = 0x0220;
    refused_as(
        verify_admin_request(&get_request(&rotate_bound), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::OpMismatch),
        "AUZ_TOKEN_INVALID",
    );

    // ALLOW
    let mut a = assertion(&get_body);
    a.op = 0x0228;
    let verified = verify_admin_request(&get_request(&a), &e, &mut replay).unwrap();
    assert_eq!(
        verified.op(),
        &AdminAction::GetKey(GetKeyOp {
            key_id: kid_a(),
            after_version: 1,
        })
    );
    let before = bed.rec(3);
    let AdminOutcome::Key(view) =
        handle_admin(bed.store.as_mut().unwrap(), verified, &fresh_software).unwrap()
    else {
        panic!("not a key view");
    };
    assert_eq!(
        view.versions
            .iter()
            .map(|(n, s, _)| (*n, *s))
            .collect::<Vec<_>>(),
        vec![
            (v(2), KeyVersionState::Revoked),
            (v(3), KeyVersionState::Active)
        ]
    );
    assert_eq!(bed.rec(3), before);
}

/// Op 0x0228 `ListKeys` through the same verifier (SEAM-22 §3.19, read-only). DENY: an assertion minted for a `GetKey`
/// body (the same op code) attached to a `ListKeys` body is `OpDigestMismatch`, so a grant to read one lineage never
/// lists the namespace. ALLOW: the assertion minted over the `ListKeys` body verifies to [`AdminAction::ListKeys`], and
/// [`handle_admin`] lists namespace A's one lineage, never namespace B's.
#[test]
fn a_list_keys_request_verifies_to_its_op_and_a_get_key_assertion_is_refused() {
    let mut bed = Bed::new("wire-list-keys");
    let pki = Pki::storage("wire-list-keys-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let body_of = |b: wire::GetKeyBody| b.encode_body().unwrap().to_vec();
    let list_body = body_of(wire::GetKeyBody {
        key_id: Vec::new(),
        after_version: 0,
        sub_op: wire::KEY_QUERY_LIST,
    });
    let get_body = body_of(wire::GetKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        after_version: 0,
        sub_op: wire::KEY_QUERY_GET,
    });
    let list_request = |a: &KmsAdminAssertion| {
        let mut m = request_msg(sign(&pki.key, pki.chain(), a), list_body.clone(), scope_a());
        m.op = wire::OP_GET_KEY;
        m.encode_body().unwrap().to_vec()
    };

    // DENY: the GetKey assertion on the ListKeys body
    let mut get_bound = assertion(&get_body);
    get_bound.op = 0x0228;
    refused_as(
        verify_admin_request(&list_request(&get_bound), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::OpDigestMismatch),
        "AUZ_TOKEN_INVALID",
    );

    // ALLOW
    let mut a = assertion(&list_body);
    a.op = 0x0228;
    let verified = verify_admin_request(&list_request(&a), &e, &mut replay).unwrap();
    assert_eq!(
        verified.op(),
        &AdminAction::ListKeys(ListKeysOp { after: None })
    );
    let AdminOutcome::Keys(list) =
        handle_admin(bed.store.as_mut().unwrap(), verified, &fresh_software).unwrap()
    else {
        panic!("not a key list");
    };
    let ids: Vec<KeyId> = list.keys.iter().map(|k| k.key_id).collect();
    assert_eq!(ids, vec![kid_a()]);
    assert!(!list.more);
}

/// Op 0x0222's admitted nonce is persisted on both paths (SEAM-14 OD-AUZ-27, owner decision 9 Nov 2026, amended):
/// with the revocation's own transaction when it is applied, and in the one separate write when the handler refuses
/// (here v1, `Retired`: `KMS_STATE_CONFLICT`). After the store is reopened, the replay cache seeded from it
/// ([`open_admin_replay`]) holds both nonces and refuses each request's exact bytes `AUZ_REPLAY`, so neither can be
/// replayed across a restart. PRESERVE: a fresh assertion still verifies after the reopen.
#[test]
fn inproc_revoke_nonce_persisted_with_the_op_and_on_a_refusal_replay_refused_after_reopen() {
    let mut bed = Bed::new("wire-revoke-nonce");
    let pki = Pki::storage("wire-revoke-nonce-pki");
    let cas = [pki.root.certificate()];
    let revoke = |n: u64, nonce: [u8; 16]| -> Vec<u8> {
        let body = wire::RevokeKeyBody {
            key_id: kid_a().as_bytes().to_vec(),
            version: n,
            reason: 2,
        }
        .encode_body()
        .unwrap()
        .to_vec();
        let mut a = assertion(&body);
        a.op = 0x0222;
        a.nonce = nonce;
        let mut m = request_msg(sign(&pki.key, pki.chain(), &a), body, scope_a());
        m.op = wire::OP_REVOKE_KEY;
        // two distinct requests: each its own request_id, or the second is the first's RequestDedup reuse
        m.request_id = nonce.to_vec();
        m.encode_body().unwrap().to_vec()
    };
    let applied = revoke(3, [0x31; 16]);
    let refused_op = revoke(1, [0x32; 16]);

    let mut replay = open_admin_replay(bed.store()).unwrap();
    assert!(replay.is_empty());
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let verified = verify_admin_request(&applied, &e, &mut replay).unwrap();
    assert_eq!(
        handle_admin(bed.store.as_mut().unwrap(), verified, &no_successor).unwrap(),
        AdminOutcome::Revoked {
            revocation_seq: RevocationSeq(2)
        }
    );
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let verified = verify_admin_request(&refused_op, &e, &mut replay).unwrap();
    let err = handle_admin(bed.store.as_mut().unwrap(), verified, &no_successor).unwrap_err();
    assert_eq!(err.code(), Some("KMS_STATE_CONFLICT"), "{err:?}");

    bed.reopen();
    let mut restored = open_admin_replay(bed.store()).unwrap();
    assert_eq!(
        restored.len(),
        2,
        "the applied op's nonce and the refused op's nonce"
    );
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    for bytes in [&applied, &refused_op] {
        refused_as(
            verify_admin_request(bytes, &e, &mut restored),
            AdminRefusal::Assertion(AssertionRefusal::Replay),
            "AUZ_REPLAY",
        );
    }
    // PRESERVE: a fresh assertion verifies after the reopen
    assert!(verify_admin_request(&revoke(1, [0x33; 16]), &e, &mut restored).is_ok());
}

/// Op 0x0201 through the verifier (SEAM-22 §3.19 row 0x0201; WP-M0-20 task 4c slice 2c). DENY, none reaching a
/// handler: an assertion bound to another op (0x0225) over the same body is `AUZ_DENIED`; a principal with neither the
/// registrar nor the key-admin role is `AUZ_DENIED`; an assertion for namespace A on a namespace-B request is
/// `AUZ_NAMESPACE_MISMATCH`; the registrar role on a 0x0222 request is `AUZ_DENIED` (it authorizes 0x0201 only); a
/// zero security domain, a zero BEP and suite `none` are `ERR_MALFORMED_MESSAGE`. ALLOW: the CP-023 service
/// principal's assertion verifies to [`AdminAction::RegisterSecurityDomain`] and [`handle_admin`] registers; a key
/// admin's equal request answers all-false.
#[test]
fn a_register_request_verifies_for_the_registrar_or_a_key_admin_and_is_refused_otherwise() {
    let mut bed = Bed::new("wire-register");
    let pki = Pki::storage("wire-register-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let mut replay = ReplayCache::new(64);
    let sd2 = SecurityDomainId::from_bytes(id16(0x5f)).unwrap();
    let bep = nv_stx_types::id::BucketEncryptionProfileId::from_bytes(id16(0x44)).unwrap();
    let raw_body = |sd: &[u8], bep: &[u8], suite_code: u32| {
        prost::Message::encode_to_vec(&wire::RegisterSecurityDomainBody {
            security_domain_id: sd.to_vec(),
            bep_id: bep.to_vec(),
            suite_code,
            suite_version: 1,
        })
    };
    let body = raw_body(sd2.as_bytes(), bep.as_bytes(), 0x0202);
    // the strict decoder accepts what the raw encoder made
    assert!(wire::RegisterSecurityDomainBody::decode_body(&body).is_ok());
    let mut seq = 0u8;
    let mut assertion_for = |op_body: &[u8], op: u16, roles: &[&str]| {
        seq += 1;
        let mut a = assertion(op_body);
        a.op = op;
        a.roles = roles.iter().map(|r| (*r).to_owned()).collect();
        a.nonce = [0x40 + seq; 16];
        a
    };
    let request_for = |a: &KmsAdminAssertion, op_body: &[u8], scope: NamespaceScope, op: u32| {
        let mut m = request_msg(sign(&pki.key, pki.chain(), a), op_body.to_vec(), scope);
        m.op = op;
        prost::Message::encode_to_vec(&m)
    };
    let registrar = [KEY_DOMAIN_REGISTRAR_ROLE];
    let op = wire::OP_REGISTER_SECURITY_DOMAIN;

    // DENY: bound to op 0x0225
    let a = assertion_for(&body, 0x0225, &registrar);
    refused_as(
        verify_admin_request(&request_for(&a, &body, scope_a(), op), &e, &mut replay),
        AdminRefusal::Denied,
        "AUZ_DENIED",
    );
    // DENY: neither role
    let a = assertion_for(&body, 0x0201, &["namespace.reader"]);
    refused_as(
        verify_admin_request(&request_for(&a, &body, scope_a(), op), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::RoleMissing),
        "AUZ_DENIED",
    );
    // DENY: namespace A's assertion on a namespace-B request
    let a = assertion_for(&body, 0x0201, &registrar);
    refused_as(
        verify_admin_request(&request_for(&a, &body, scope_b(), op), &e, &mut replay),
        AdminRefusal::Assertion(AssertionRefusal::ScopeMismatch),
        "AUZ_NAMESPACE_MISMATCH",
    );
    // DENY: the registrar role authorizes no other op
    let revoke_body = wire::RevokeKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        version: 3,
        reason: 2,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let a = assertion_for(&revoke_body, 0x0222, &registrar);
    refused_as(
        verify_admin_request(
            &request_for(&a, &revoke_body, scope_a(), wire::OP_REVOKE_KEY),
            &e,
            &mut replay,
        ),
        AdminRefusal::Assertion(AssertionRefusal::RoleMissing),
        "AUZ_DENIED",
    );
    assert_eq!(bed.rec(3).state, KeyVersionState::Active);
    // DENY: malformed bodies, each bound by a valid assertion (refused after the nonce, before any handler)
    for (bad, field) in [
        (
            raw_body(&[0; 16], bep.as_bytes(), 0x0202),
            "security_domain_id",
        ),
        (raw_body(sd2.as_bytes(), &[0; 16], 0x0202), "bep_id"),
        (
            raw_body(sd2.as_bytes(), bep.as_bytes(), 0x0201),
            "suite_code",
        ),
        (raw_body(sd2.as_bytes(), bep.as_bytes(), 0), "suite_code"),
        (
            raw_body(sd2.as_bytes(), bep.as_bytes(), 0x1_0202),
            "suite_code",
        ),
    ] {
        let a = assertion_for(&bad, 0x0201, &registrar);
        refused_as(
            verify_admin_request(&request_for(&a, &bad, scope_a(), op), &e, &mut replay),
            AdminRefusal::Request(FrameError::Field(field)),
            "ERR_MALFORMED_MESSAGE",
        );
    }
    assert_eq!(
        bed.store()
            .security_domain_record(&scope_a(), &sd2)
            .unwrap(),
        None
    );

    // ALLOW: the CP-023 service principal
    let a = assertion_for(&body, 0x0201, &registrar);
    let verified =
        verify_admin_request(&request_for(&a, &body, scope_a(), op), &e, &mut replay).unwrap();
    let registration = SecurityDomainRegistration {
        security_domain: sd2,
        bep: Some(bep),
        suite_code: 0x0202,
        suite_version: 1,
    };
    assert_eq!(
        verified.op(),
        &AdminAction::RegisterSecurityDomain(registration)
    );
    assert_eq!(
        verified.ctx().roles,
        std::collections::BTreeSet::from([AdminRole::KeyDomainRegistrar])
    );
    assert_eq!(verified.ctx().scope, scope_a());
    let AdminOutcome::Registered(r) = crate::admin::handle_admin_with(
        bed.store.as_mut().unwrap(),
        verified,
        &no_successor,
        &first_key,
    )
    .unwrap() else {
        panic!("not a registration");
    };
    assert_eq!(
        r,
        Registered {
            domain_created: false,
            security_domain_added: true,
            bep_created: true,
            default_recorded: true,
        }
    );
    // ALLOW: a key admin's equal request is a replay of the registration (a fresh assertion, all false; `handle_admin`
    // has no first-key rule, so a replay that asked for one would be refused)
    let a = assertion_for(&body, 0x0201, &[KEY_ADMIN_ROLE]);
    let verified =
        verify_admin_request(&request_for(&a, &body, scope_a(), op), &e, &mut replay).unwrap();
    assert_eq!(
        handle_admin(bed.store.as_mut().unwrap(), verified, &no_successor),
        Ok(AdminOutcome::Registered(Registered::default()))
    );
}

/// S4.14: the leaf key behind the `ServiceKeyStore` interface storage's minter signs through (ASN.1 DER signatures).
struct LeafStore<'a>(&'a EcdsaKeyPair);
impl nv_stx_identity::keystore::ServiceKeyStore for LeafStore<'_> {
    fn generate(&self, _: &str) -> Result<Vec<u8>, nv_stx_identity::keystore::KeyStoreError> {
        Err(nv_stx_identity::keystore::KeyStoreError::Unsupported)
    }
    fn public_key_spki(
        &self,
        _: &str,
    ) -> Result<Vec<u8>, nv_stx_identity::keystore::KeyStoreError> {
        Err(nv_stx_identity::keystore::KeyStoreError::Unsupported)
    }
    fn sign(
        &self,
        _: &str,
        msg: &[u8],
    ) -> Result<Vec<u8>, nv_stx_identity::keystore::KeyStoreError> {
        Ok(self
            .0
            .sign(&SystemRandom::new(), msg)
            .unwrap()
            .as_ref()
            .to_vec())
    }
    fn derive_secret(
        &self,
        _: &str,
        _: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, nv_stx_identity::keystore::KeyStoreError> {
        Err(nv_stx_identity::keystore::KeyStoreError::Unsupported)
    }
}

/// S4.14 (R1, R2): an assertion signed by the product signer storage's minter uses
/// (`nv_stx_identity::signing::sign_authz_assertion`, DER from the key store converted to `r || s`) for the agent's
/// list body verifies through `verify_admin_request` to `ListKeys`. DENY: the same assertion with another op, another
/// op body or another namespace is refused.
#[test]
fn s414_the_product_signer_assertion_verifies_for_its_op_body_and_namespace_only() {
    let bed = Bed::new("wire-s414");
    let pki = Pki::storage("wire-s414-pki");
    let cas = [pki.root.certificate()];
    let f = facts(&bed);
    let e = env(&cas, pki.root.trust_domain(), &f);
    let list_body = wire::GetKeyBody {
        key_id: Vec::new(),
        after_version: 0,
        sub_op: wire::KEY_QUERY_LIST,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    let mut a = assertion(&list_body);
    a.op = 0x0228;
    let signed = signing::sign_authz_assertion(
        &LeafStore(&pki.der_key),
        "storage-service",
        &pki.leaf,
        &pki.root.certificate(),
        &auz::payload_value(&a).unwrap(),
    )
    .unwrap();
    let send = |op: u32, body: Vec<u8>, scope: NamespaceScope| {
        let mut m = request_msg(signed.clone(), body, scope);
        m.op = op;
        m.encode_body().unwrap().to_vec()
    };
    // ALLOW
    let verified = verify_admin_request(
        &send(wire::OP_GET_KEY, list_body.clone(), scope_a()),
        &e,
        &mut ReplayCache::new(64),
    )
    .unwrap();
    assert_eq!(
        verified.op(),
        &AdminAction::ListKeys(ListKeysOp { after: None })
    );
    // DENY: another op (the assertion binds 0x0228)
    let destroy = send(wire::OP_KEY_DESTRUCTION, body(1), scope_a());
    assert!(verify_admin_request(&destroy, &e, &mut ReplayCache::new(64)).is_err());
    // DENY: another body under the same op
    let get_body = wire::GetKeyBody {
        key_id: kid_a().as_bytes().to_vec(),
        after_version: 0,
        sub_op: wire::KEY_QUERY_GET,
    }
    .encode_body()
    .unwrap()
    .to_vec();
    refused_as(
        verify_admin_request(
            &send(wire::OP_GET_KEY, get_body, scope_a()),
            &e,
            &mut ReplayCache::new(64),
        ),
        AdminRefusal::Assertion(AssertionRefusal::OpDigestMismatch),
        "AUZ_TOKEN_INVALID",
    );
    // DENY: another namespace
    let other = NamespaceScope {
        tenant: scope_a().tenant,
        namespace: nv_stx_types::id::NamespaceId::from_bytes(id16(0x5e)).unwrap(),
    };
    assert!(
        verify_admin_request(
            &send(wire::OP_GET_KEY, list_body, other),
            &e,
            &mut ReplayCache::new(64),
        )
        .is_err()
    );
}
