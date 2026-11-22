//! S4.14 the minter (R2, R3), proven against the real verifier halves nv-stx-kms composes
//! (`nv_stx_identity::signing::verify_authz_assertion`, then `nv_stx_auth::assertion::check_payload`; kms-core's
//! `verify_admin_request` runs exactly these two, and nv-stx-kms-core's own test runs it whole on this signing path).
//!
//! - ALLOW: a qualified reading mints an assertion that passes the signer check (storage leaf, cluster authority, the
//!   store's DER signature converted to `r ‖ s`) and every payload check for the request's op, body and namespace; a
//!   development node mints on its test clock.
//! - DENY (no mint): no qualified time outside development mode (a test-clock reading included); no `KeyAuthorityId`
//!   learned; no minter; no cluster identity; a leaf expiring inside the TTL; no granting role.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Mutex;

use nv_stx_auth::assertion::{
    self as auz, AssertionRefusal, AssertionScope, Expected, KmsAdminAssertion, ReplayCache,
    check_payload, decode_payload_value,
};
use nv_stx_auth::authz_evaluate::{EvaluateRequest, KmsOp};
use nv_stx_auth::cluster_session::wire;
use nv_stx_identity::cert::CertificateDer;
use nv_stx_identity::cert::bed_pki::{BedCa, BedLeaf, LeafUsage};
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::signing::{
    self, LeafRevocation, SignerAuthority, SignerEnv, verify_authz_assertion,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::PrincipalStateGeneration;
use nv_stx_types::id::{
    ClusterId, CredentialId, KeyAuthorityId, KmsMemberId, NamespaceId, NodeId, PrincipalId,
    TenantId,
};
use nv_stx_types::principal::AuthorityScope;

use super::*;

/// The deps' reading (`scc_session::tests::T0`): 2027-01-15T08:00:00Z.
pub(crate) const NOW_MS: u64 = 1_800_000_000_000;
const NOW_S: u64 = NOW_MS / 1000;
const DAY: u64 = 86_400;
pub(crate) const CLUSTER: [u8; 16] = [0x09; 16];
const STORAGE_NODE: [u8; 16] = [0x5B; 16];
const KMS_NODE: [u8; 16] = [0x5C; 16];
pub(crate) const AUTHORITY: [u8; 16] = [0xA7; 16];
pub(crate) const MEMBER: [u8; 16] = [0xA8; 16];

pub(crate) const QUALIFIED: wire::ServedTime = wire::ServedTime {
    lower_ms: NOW_MS - 20,
    upper_ms: NOW_MS + 20,
    quality: wire::QUALITY_QUALIFIED,
};
const TEST_CLOCK: wire::ServedTime = wire::ServedTime {
    quality: wire::QUALITY_TEST_CLOCK,
    ..QUALIFIED
};

/// A storage `svc` leaf (`nvstx://prod/<cluster>/node/<node>/role/storage`) of a scratch issuing CA, valid until
/// `leaf_until_s`, and its key in a one-key store that signs ASN.1 DER (as the product key store does).
pub(crate) struct TestMinter {
    pub(crate) ca: BedCa,
    leaf: BedLeaf,
    store: Pkcs8KeyStore,
    authority: Option<(KeyAuthorityId, KmsMemberId)>,
    nonce: Mutex<u8>,
}

impl TestMinter {
    pub(crate) fn new(leaf_until_s: u64) -> Self {
        let ca = BedCa::new("svc-ca", NOW_S - DAY, NOW_S + 30 * DAY).unwrap();
        let uri = format!(
            "nvstx://prod/{}/node/{}/role/storage",
            ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
            NodeId::from_bytes(STORAGE_NODE).unwrap().to_text()
        );
        let leaf = ca
            .issue_leaf_with_uri("storage", LeafUsage::Both, &uri, NOW_S - DAY, leaf_until_s)
            .unwrap();
        let store = Pkcs8KeyStore::new("storage-service", leaf.key_pkcs8_der.clone()).unwrap();
        Self {
            ca,
            leaf,
            store,
            authority: Some((
                KeyAuthorityId::from_bytes(AUTHORITY).unwrap(),
                KmsMemberId::from_bytes(MEMBER).unwrap(),
            )),
            nonce: Mutex::new(0),
        }
    }

    pub(crate) fn valid() -> Self {
        Self::new(NOW_S + DAY)
    }

    /// The signing leaf's DER (S4.10b2-1: the own leaf the relayed assertion is checked against).
    pub(crate) fn leaf_der(&self) -> &[u8] {
        &self.leaf.cert_der
    }

    fn without_kms(mut self) -> Self {
        self.authority = None;
        self
    }
}

impl KmsMinter for TestMinter {
    fn sign(&self, a: &KmsAdminAssertion) -> Result<Vec<u8>, NoMint> {
        let payload = auz::payload_value(a).map_err(|_| NoMint::Payload)?;
        signing::sign_authz_assertion(
            &self.store,
            "storage-service",
            &self.leaf.cert_der,
            self.ca.cert_der(),
            &payload,
        )
        .map_err(|_| NoMint::Sign)
    }
    fn not_after_ms(&self) -> Option<u64> {
        Some(
            signing::not_after_ms(&self.leaf.cert_der)?
                .min(signing::not_after_ms(self.ca.cert_der())?),
        )
    }
    fn key_authority(&self, _: &NamespaceScope) -> Option<(KeyAuthorityId, KmsMemberId)> {
        self.authority
    }
    fn nonce(&self) -> Option<[u8; NONCE_LEN]> {
        let mut n = self.nonce.lock().unwrap();
        *n = n.wrapping_add(1);
        Some([*n; NONCE_LEN])
    }
}

/// A fresh, empty revocation feed (the verifier's stand-in; the real feed is SEAM-13's).
pub(crate) struct NoRevocation;

impl LeafRevocation for NoRevocation {
    fn is_fresh(&self, _: u64, _: u64) -> bool {
        true
    }
    fn revokes_leaf(&self, _: &[u8], _: &[u8; 16], _: &[[u8; 16]]) -> bool {
        false
    }
}

pub(crate) fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x0E; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x2A; 16]).unwrap(),
    }
}

const OP_BODY: &[u8] = b"\x18\x01";

fn request(op_body: &[u8]) -> (EvaluateRequest, KmsOp) {
    let kms = KmsOp {
        op: 0x0228,
        op_digest: auz::op_digest(op_body),
        session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
    };
    let s = scope();
    (
        EvaluateRequest {
            request_id: [0x31; 16],
            principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
            action: "mgmt:namespaces.keys.list".parse().unwrap(),
            tenant: s.tenant,
            namespace: s.namespace,
            kms_op: Some(kms),
        },
        kms,
    )
}

fn key_admin() -> BTreeSet<String> {
    ["namespace.key-admin".to_owned()].into_iter().collect()
}

/// What the KMS runs (kms-core `verify_admin_request` steps 2-4) on `bytes` for op `op` over `op_body` in `scope`.
pub(crate) fn kms_verifies(
    ca: &BedCa,
    bytes: &[u8],
    op: u16,
    op_body: &[u8],
    scope: NamespaceScope,
) -> Result<KmsAdminAssertion, AssertionRefusal> {
    let cas = [CertificateDer::from(ca.cert_der())];
    let env = SignerEnv {
        now_ms: Some(NOW_MS),
        svc_issuing_cas: &cas,
        trust_domain: "prod",
        cluster: ClusterId::from_bytes(CLUSTER).unwrap(),
        own_node: NodeId::from_bytes(KMS_NODE).unwrap(),
        feed: Some(&NoRevocation),
        max_feed_staleness_ms: 300_000,
    };
    let verified = verify_authz_assertion(bytes, &env, SignerAuthority::Cluster)
        .expect("the KMS's signer check passes storage's assertion");
    let a = decode_payload_value(verified.payload())?;
    verified
        .check_lifetime(&env, a.issued_at_ms + a.ttl_ms)
        .expect("the assertion does not outlive its leaf");
    let authority = KeyAuthorityId::from_bytes(AUTHORITY).unwrap();
    let exp = Expected {
        authority_id: &authority,
        member: KmsMemberId::from_bytes(MEMBER).unwrap(),
        op,
        op_body,
        authority: AuthorityScope::Cluster(ClusterId::from_bytes(CLUSTER).unwrap()),
        scope: AssertionScope::Namespace(scope),
        approval_id: None,
        required_role: "namespace.key-admin",
    };
    check_payload(&a, &exp, Some(NOW_MS), &mut ReplayCache::new(16))?;
    Ok(a)
}

fn cluster() -> Option<ClusterId> {
    Some(ClusterId::from_bytes(CLUSTER).unwrap())
}

/// (S4.14 PR B, SEAM-14 INV-AUZ-22) storage mints only for the op of the action it decided. DENY: an allowed key read
/// (`mgmt:namespaces.keys.list`) asked to mint for `RotateKey` 0x0220 or `RevokeKey` 0x0222, a rotation asked for a
/// revocation, and an action outside the key table, mint nothing. ALLOW: a rotation's own 0x0220 and a revocation's own
/// 0x0222 mint what the KMS verifies for that op.
#[test]
fn s414_an_assertion_is_minted_only_for_the_op_of_its_action() {
    let m = TestMinter::valid();
    let with = |action: &str, op: u16| {
        let (mut rq, mut kms) = request(OP_BODY);
        rq.action = action.parse().unwrap();
        kms.op = op;
        rq.kms_op = Some(kms);
        mint(
            Some(&m),
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false,
        )
    };
    for (action, op) in [
        ("mgmt:namespaces.keys.list", 0x0220),
        ("mgmt:namespaces.keys.get", 0x0222),
        ("mgmt:namespaces.keys.rotate", 0x0222),
        ("mgmt:namespaces.keys.revoke", 0x0228),
        ("mgmt:namespaces.security_profile.update", 0x0220),
    ] {
        assert_eq!(
            with(action, op).unwrap_err(),
            NoMint::OpNotForAction,
            "{action} {op:#06x}"
        );
    }
    for (action, op) in [
        ("mgmt:namespaces.keys.rotate", 0x0220u16),
        ("mgmt:namespaces.keys.revoke", 0x0222),
    ] {
        let bytes = with(action, op).unwrap();
        kms_verifies(&m.ca, &bytes, op, OP_BODY, scope()).unwrap();
    }
}

/// (S4.10b2-1b; nv-stx7's SEAM-14 ruling Q3 (a), (b)) only the registration action mints for RegisterSecurityDomain
/// 0x0201. DENY: rotate's, revoke's, the key reads' and the profile update's ALLOW never mint for 0x0201, and the
/// registration's ALLOW never mints for RotateKey 0x0220 (or any other op). ALLOW: the registration's own 0x0201 mints
/// what the KMS verifies, with roles exactly {"namespace.key-admin"}.
#[test]
fn s410b2_1b_only_the_registration_action_mints_for_0x0201() {
    let m = TestMinter::valid();
    let with = |action: &str, op: u16| {
        let (mut rq, mut kms) = request(OP_BODY);
        rq.action = action.parse().unwrap();
        kms.op = op;
        rq.kms_op = Some(kms);
        mint(
            Some(&m),
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false,
        )
    };
    let register = "mgmt:namespaces.keys.security_domains.register";
    for (action, op) in [
        ("mgmt:namespaces.keys.rotate", 0x0201u16),
        ("mgmt:namespaces.keys.revoke", 0x0201),
        ("mgmt:namespaces.keys.list", 0x0201),
        ("mgmt:namespaces.keys.get", 0x0201),
        ("mgmt:namespaces.security_profile.update", 0x0201),
        (register, 0x0220),
        (register, 0x0222),
        (register, 0x0228),
    ] {
        assert_eq!(
            with(action, op).unwrap_err(),
            NoMint::OpNotForAction,
            "{action} {op:#06x}"
        );
    }
    let bytes = with(register, 0x0201).unwrap();
    let a = kms_verifies(&m.ca, &bytes, 0x0201, OP_BODY, scope()).unwrap();
    assert_eq!(a.roles, key_admin());
}

#[test]
fn s414_a_qualified_reading_mints_what_the_kms_verifies() {
    let m = TestMinter::valid();
    let (rq, kms) = request(OP_BODY);
    let bytes = mint(
        Some(&m),
        &rq,
        &kms,
        key_admin(),
        cluster(),
        Some(&QUALIFIED),
        false,
    )
    .unwrap();
    assert!(bytes.len() <= signing::ASSERTION_CAP);
    let a = kms_verifies(&m.ca, &bytes, 0x0228, OP_BODY, scope()).unwrap();
    // R3: issued on storage's reading (its lower bound), for 30 s; R2: audience and member from the KMS client
    assert_eq!((a.issued_at_ms, a.ttl_ms), (QUALIFIED.lower_ms, TTL_MS));
    assert_eq!(
        a.audience,
        auz::audience_for(&KeyAuthorityId::from_bytes(AUTHORITY).unwrap())
    );
    assert_eq!(a.member, KmsMemberId::from_bytes(MEMBER).unwrap());
    assert_eq!(a.session_id, kms.session_id);
    assert_eq!(a.principal_id, rq.principal);
    assert_eq!(a.roles, key_admin());
    // a fresh nonce per mint
    let again = mint(
        Some(&m),
        &rq,
        &kms,
        key_admin(),
        cluster(),
        Some(&QUALIFIED),
        false,
    )
    .unwrap();
    let b = kms_verifies(&m.ca, &again, 0x0228, OP_BODY, scope()).unwrap();
    assert_ne!(a.nonce, b.nonce);
}

#[test]
fn s414_r3_no_mint_without_qualified_time_outside_development_mode() {
    let m = TestMinter::valid();
    let (rq, kms) = request(OP_BODY);
    let m_ = |now: Option<&wire::ServedTime>, dev: bool| {
        mint(Some(&m), &rq, &kms, key_admin(), cluster(), now, dev)
    };
    // DENY: no reading, or a test-clock reading on a production node
    assert_eq!(m_(None, false), Err(NoMint::TimeUnqualified));
    assert_eq!(m_(Some(&TEST_CLOCK), false), Err(NoMint::TimeUnqualified));
    assert_eq!(m_(None, true), Err(NoMint::TimeUnqualified));
    // ALLOW: a development node mints on its test clock; a qualified reading mints anywhere
    let dev = m_(Some(&TEST_CLOCK), true).unwrap();
    kms_verifies(&m.ca, &dev, 0x0228, OP_BODY, scope()).unwrap();
    assert!(m_(Some(&QUALIFIED), true).is_ok());
}

#[test]
fn s414_r3_no_mint_without_a_key_authority_id_or_a_minter() {
    let (rq, kms) = request(OP_BODY);
    let m = TestMinter::valid().without_kms();
    assert_eq!(
        mint(
            Some(&m),
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false
        ),
        Err(NoMint::NoKeyAuthority)
    );
    assert_eq!(
        mint(
            None,
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false
        ),
        Err(NoMint::NoMinter)
    );
    // no verified cluster identity, no cluster authority to name
    let m = TestMinter::valid();
    assert_eq!(
        mint(
            Some(&m),
            &rq,
            &kms,
            key_admin(),
            None,
            Some(&QUALIFIED),
            false
        ),
        Err(NoMint::NoCluster)
    );
    // no granting role to name
    assert_eq!(
        mint(
            Some(&m),
            &rq,
            &kms,
            BTreeSet::new(),
            cluster(),
            Some(&QUALIFIED),
            false
        ),
        Err(NoMint::NoRole)
    );
}

#[test]
fn s414_inv_id_49_no_mint_for_a_leaf_that_expires_inside_the_ttl() {
    let (rq, kms) = request(OP_BODY);
    // DENY: the leaf ends 10 s after the reading's upper bound, inside the 30 s lifetime
    let short = TestMinter::new(NOW_S + 10);
    assert_eq!(
        mint(
            Some(&short),
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false
        ),
        Err(NoMint::LeafTooShort)
    );
    // ALLOW: a leaf that outlives it by a second
    let enough = TestMinter::new((QUALIFIED.upper_ms + TTL_MS) / 1000 + 1);
    assert!(
        mint(
            Some(&enough),
            &rq,
            &kms,
            key_admin(),
            cluster(),
            Some(&QUALIFIED),
            false
        )
        .is_ok()
    );
}

/// The binding the KMS checks (R1 (3)): an assertion minted for one op, body or namespace is refused for another; the
/// one it was minted for passes (ALLOW, above).
#[test]
fn s414_r1_an_assertion_binds_its_op_body_and_namespace() {
    let m = TestMinter::valid();
    let (rq, kms) = request(OP_BODY);
    let bytes = mint(
        Some(&m),
        &rq,
        &kms,
        key_admin(),
        cluster(),
        Some(&QUALIFIED),
        false,
    )
    .unwrap();
    assert_eq!(
        kms_verifies(&m.ca, &bytes, 0x0225, OP_BODY, scope()).unwrap_err(),
        AssertionRefusal::OpMismatch
    );
    assert_eq!(
        kms_verifies(&m.ca, &bytes, 0x0228, b"\x18\x00", scope()).unwrap_err(),
        AssertionRefusal::OpDigestMismatch
    );
    let other = NamespaceScope {
        namespace: NamespaceId::from_bytes([0x2B; 16]).unwrap(),
        ..scope()
    };
    assert_eq!(
        kms_verifies(&m.ca, &bytes, 0x0228, OP_BODY, other).unwrap_err(),
        AssertionRefusal::ScopeMismatch
    );
}
