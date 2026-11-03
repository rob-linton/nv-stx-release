//! `LbAdapter::lookup_credential`, both halves (SEAM-03 §3.16, CT-MD-60 unit half; SEAM-14 INV-AUZ-18/-19).
//!
//! The ports are fixtures here, and only here: `#[cfg(test)]`, so no release build contains them (the
//! `FIXTURE_MARKER` string is searched for in the release rlib and in the test binary as evidence).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialKind, CredentialState, RecordCredentialAuthority, RecordLookup,
    S3CredentialRecord, SECRET_LEN, date_start_ms, sigv4_signing_key,
};
use nv_stx_metadata::lb_adapter::LookupCredential;
use nv_stx_types::CredentialRef;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NamespaceId, NodeId, PrincipalId, TenantId};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Marks the fixture code in a binary: present in the test binary, absent from every release artifact.
#[used]
static FIXTURE_MARKER: [u8; 24] = *b"nvstx-lb-adapter-fixture";

const DATE: [u8; 8] = *b"20261103";
const REGION: &str = "us-east-1";
const AKID: &str = "NXAAAAAAAAAAAAAAAAAA";
const RING_KEY: [u8; 32] = [0x6b; 32];

fn scope(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn endpoint(b: u8) -> EndpointId {
    EndpointId::from_bytes([b; 16]).unwrap()
}

fn peer(node: u8, role: ServiceRole) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: NodeId::from_bytes([node; 16]).unwrap(),
        role,
    }
}

/// Endpoint 0x45 at generation 7 is namespace A (0x11/0x22); endpoint 0x46 at generation 1 is namespace B.
struct Endpoints;

impl EndpointDirectory for Endpoints {
    fn namespace_of(&self, e: &EndpointId, g: EndpointGeneration) -> Option<NamespaceScope> {
        match (e.as_bytes()[0], g.get()) {
            (0x45, 7) => Some(scope(0x11, 0x22)),
            (0x46, 1) => Some(scope(0x11, 0x23)),
            _ => None,
        }
    }
}

/// LB node 0x4C is assigned to namespace A only.
struct Assignments;

impl ServiceAssignments for Assignments {
    fn is_assigned(&self, p: &ServiceInstanceRef, s: &NamespaceScope) -> bool {
        p.node.as_bytes()[0] == 0x4C && *s == scope(0x11, 0x22)
    }
}

/// The fixture credential records, counting every lookup.
struct Records {
    recs: Vec<S3CredentialRecord>,
    lookups: Arc<AtomicUsize>,
}

impl RecordLookup for Records {
    fn lookup(&self, s: NamespaceScope, akid: &str) -> Option<S3CredentialRecord> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.recs
            .iter()
            .find(|r| r.scope == s && r.access_key_id == akid)
            .cloned()
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> Option<u64> {
        Some(self.0)
    }
}

fn secret() -> [u8; SECRET_LEN] {
    [0x5a; SECRET_LEN]
}

fn record(s: NamespaceScope, akid: &str, cid: u8, state: CredentialState) -> S3CredentialRecord {
    let credential_id = CredentialId::from_bytes([cid; 16]).unwrap();
    S3CredentialRecord {
        credential_id,
        access_key_id: akid.to_string(),
        scope: s,
        principal_id: PrincipalId::from_bytes([0x50; 16]).unwrap(),
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: seal_secret(
            &RING_KEY,
            1,
            s,
            credential_id,
            &secret(),
            &SystemRandom::new(),
        )
        .unwrap(),
        state,
        credential_generation: CredentialGeneration::new(3).unwrap(),
        created_at_ms: 1,
        expires_at_ms: None,
    }
}

type Adapter = LbAdapter<
    Endpoints,
    Assignments,
    RecordCredentialAuthority<Records, RingSecretOpener, FixedClock>,
>;

/// Namespace A holds the active AKID and a revoked one; namespace B holds a foreign key.
fn adapter() -> (Adapter, Arc<AtomicUsize>) {
    let lookups = Arc::new(AtomicUsize::new(0));
    let recs = vec![
        record(scope(0x11, 0x22), AKID, 0x43, CredentialState::Active),
        record(
            scope(0x11, 0x22),
            "NXRRRRRRRRRRRRRRRRRR",
            0x44,
            CredentialState::Revoked,
        ),
        record(
            scope(0x11, 0x23),
            "NXFFFFFFFFFFFFFFFFFF",
            0x45,
            CredentialState::Active,
        ),
    ];
    let opener = RingSecretOpener::new([(1, zeroize::Zeroizing::new(RING_KEY))]).unwrap();
    let now = date_start_ms(DATE).unwrap() + 3_600_000;
    let authority = RecordCredentialAuthority::new(
        Records {
            recs,
            lookups: Arc::clone(&lookups),
        },
        opener,
        FixedClock(now),
    );
    (LbAdapter::new(Endpoints, Assignments, authority), lookups)
}

fn request(e: u8, generation: u64, akid: &str) -> Vec<u8> {
    wire::encode_lookup_credential(&LookupCredential {
        endpoint: endpoint(e),
        endpoint_generation: EndpointGeneration::new(generation).unwrap(),
        access_key_id: akid.as_bytes().to_vec(),
        date: DATE,
        region: REGION.to_string(),
    })
    .unwrap()
}

fn lb() -> ServiceInstanceRef {
    peer(0x4C, ServiceRole::Lb)
}

fn code(r: Result<Zeroizing<Vec<u8>>, NvStxError>) -> nv_stx_errors::ErrorCode {
    r.expect_err("refused").code()
}

#[test]
fn preserve_the_assigned_lb_gets_the_date_scoped_key() {
    assert_eq!(FIXTURE_MARKER.len(), 24);
    let (a, _) = adapter();
    let bytes = a.lookup_credential(&lb(), &request(0x45, 7, AKID)).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    // the independent oracle: SEAM-14's SigV4 derivation of the fixture secret for the scope's date and region
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    assert_eq!(
        ans.credential,
        CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        }
    );
    assert_eq!(ans.namespace_id, scope(0x11, 0x22).namespace);
    assert_eq!(ans.principal, PrincipalId::from_bytes([0x50; 16]).unwrap());
    assert!(ans.not_after_ms > date_start_ms(DATE).unwrap());
    // the secret itself never crosses: no 30-byte run of it appears in the answer
    assert!(!bytes.windows(SECRET_LEN).any(|w| w == secret()));
}

#[test]
fn deny_only_the_lb_role_receives_keys() {
    let (a, lookups) = adapter();
    for role in [ServiceRole::Storage, ServiceRole::Agent] {
        assert_eq!(
            code(a.lookup_credential(&peer(0x4C, role), &request(0x45, 7, AKID))),
            auz::AUZ_SERVICE_NOT_ASSIGNED,
            "{role:?}"
        );
    }
    // refused before any lookup
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
}

/// A credential authority that refuses nothing by role and counts every call: the adapter's own role check must
/// stop a non-LB peer before it (SEAM-14's authority checks the role too; this keeps the adapter's check tested
/// on its own).
struct CountingAuthority(Arc<AtomicUsize>);

impl CredentialAuthority for CountingAuthority {
    fn derive(
        &self,
        _scope: NamespaceScope,
        _akid: &[u8],
        _date: [u8; 8],
        _region: &str,
        _caller: &ServiceInstanceRef,
    ) -> Result<nv_stx_auth::s3cred::DerivedSigningKey, AuthError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(AuthError::CredentialUnknown)
    }
}

#[test]
fn deny_the_adapter_itself_refuses_a_non_lb_peer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let a = LbAdapter::new(
        Endpoints,
        Assignments,
        CountingAuthority(Arc::clone(&calls)),
    );
    // node 0x4C is assigned to namespace A, so only the role tells a storage peer apart
    assert_eq!(
        code(a.lookup_credential(&peer(0x4C, ServiceRole::Storage), &request(0x45, 7, AKID))),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "the authority was never asked"
    );
    // PRESERVE pair: an LB peer reaches the authority
    assert_eq!(
        code(a.lookup_credential(&lb(), &request(0x45, 7, AKID))),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn deny_unassigned_unknown_and_stale_endpoints_answer_alike() {
    let (a, lookups) = adapter();
    let refused = [
        // an LB member not assigned to namespace A
        a.lookup_credential(&peer(0x4D, ServiceRole::Lb), &request(0x45, 7, AKID)),
        // namespace B's endpoint: the LB is not assigned there
        a.lookup_credential(&lb(), &request(0x46, 1, "NXFFFFFFFFFFFFFFFFFF")),
        // an unknown endpoint
        a.lookup_credential(&lb(), &request(0x47, 7, AKID)),
        // a stale generation of a known endpoint
        a.lookup_credential(&lb(), &request(0x45, 6, AKID)),
    ];
    for r in refused {
        assert_eq!(code(r), auz::AUZ_SERVICE_NOT_ASSIGNED);
    }
    assert_eq!(lookups.load(Ordering::SeqCst), 0, "no credential lookup");
}

#[test]
fn deny_foreign_and_missing_keys_answer_identically() {
    let (a, _) = adapter();
    // namespace B's key at namespace A's endpoint, and a key that exists nowhere: the same answer (CT-MD-60)
    let foreign = a.lookup_credential(&lb(), &request(0x45, 7, "NXFFFFFFFFFFFFFFFFFF"));
    let missing = a.lookup_credential(&lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ"));
    let (f, m) = (foreign.expect_err("foreign"), missing.expect_err("missing"));
    assert_eq!(f.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(f.code(), m.code());
    assert_eq!(
        format!("{f}"),
        format!("{m}"),
        "indistinguishable rendering"
    );
    // a revoked key in the right namespace
    assert_eq!(
        code(a.lookup_credential(&lb(), &request(0x45, 7, "NXRRRRRRRRRRRRRRRRRR"))),
        auz::AUZ_CREDENTIAL_REVOKED
    );
}

#[test]
fn deny_a_malformed_request_before_any_lookup() {
    let (a, lookups) = adapter();
    let mut bad = request(0x45, 7, AKID);
    bad.truncate(bad.len() - 3);
    assert_eq!(
        code(a.lookup_credential(&lb(), &bad)),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(
        code(a.lookup_credential(&lb(), &[])),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
    // PRESERVE pair: the same adapter answers a well-formed request
    a.lookup_credential(&lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
}

// --- part 2b: the sealed fixture and the #493 review follow-ups -----------------------------------------------------

fn fixture() -> crate::test_doubles::LbAdapterFixture {
    use crate::test_doubles::{FixtureCredential, FixtureParts, LbAdapterFixture};
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![(
            endpoint(0x45),
            EndpointGeneration::new(7).unwrap(),
            scope(0x11, 0x22),
        )],
        assignments: vec![(NodeId::from_bytes([0x4C; 16]).unwrap(), scope(0x11, 0x22))],
        credentials: vec![FixtureCredential {
            scope: scope(0x11, 0x22),
            access_key_id: AKID.to_string(),
            credential_id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            principal_id: PrincipalId::from_bytes([0x50; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
            secret: zeroize::Zeroizing::new(secret()),
        }],
        now_ms: date_start_ms(DATE).unwrap() + 3_600_000,
        ring_key: zeroize::Zeroizing::new(RING_KEY),
        principal_mirrors: vec![(
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x0F; 16]).unwrap(),
            9,
        )],
        tenant_mirrors: vec![(scope(0x11, 0x22), 2)],
        namespace_owners: vec![(
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        )],
        token_root: vec![(
            1,
            crate::token_seal::RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
    })
    .unwrap()
}

// The token envelope (SEAM-03 0.19 §3.10): the sealed fixture's cp019-token-root ring seals and opens a kind-8 token end to end (PRESERVE),
// and the same token never opens in another namespace (DENY); a fixture ring the sealer could misread is refused
#[test]
fn the_sealed_fixture_ring_seals_and_opens_a_read_plan_token() {
    use crate::token_seal::{Expect, RingKeyState, TokenSealer};
    use nv_stx_types::principal::AuthorityScope;
    use nv_stx_types::token::{TokenHeader, TokenKind};
    let fx = fixture();
    let authority = AuthorityScope::Cluster(fx.cluster());
    let h = TokenHeader {
        kind: TokenKind::ReadPlan,
        authority,
        scope: scope(0x11, 0x22),
        bucket: Some(nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap()),
        scope_generation: 7,
        expires_at_ms: core::num::NonZeroU64::new(u64::MAX).unwrap(),
        sealing_key_id: 0,
    };
    let s = TokenSealer::new();
    let t = s.seal(&&fx, &h, b"read-plan payload", 5).unwrap();
    let e = Expect {
        kind: TokenKind::ReadPlan,
        authority,
        scope: scope(0x11, 0x22),
        bucket: h.bucket,
        scope_generation: 7,
        now_ms: 5,
    };
    assert_eq!(
        s.open(&&fx, &t, &e).unwrap().as_slice(),
        b"read-plan payload"
    );
    let other = Expect {
        scope: scope(0x11, 0x23),
        ..e
    };
    assert_eq!(
        s.open(&&fx, &t, &other).unwrap_err().code(),
        nv_stx_errors::md::MD_TOKEN_INVALID
    );
    // a ring listing a key ID twice, or an active ID it does not hold, is refused at construction
    use crate::test_doubles::{FixtureParts, LbAdapterFixture};
    let parts =
        |ring: Vec<(u32, RingKeyState, u64, zeroize::Zeroizing<[u8; 32]>)>, active| FixtureParts {
            endpoints: vec![],
            assignments: vec![],
            credentials: vec![],
            now_ms: 1,
            ring_key: zeroize::Zeroizing::new(RING_KEY),
            principal_mirrors: vec![],
            tenant_mirrors: vec![],
            namespace_owners: vec![],
            token_root: ring,
            token_root_active: active,
            cluster: fx.cluster(),
        };
    let k = || zeroize::Zeroizing::new([0x7C; 32]);
    assert!(
        LbAdapterFixture::for_test(parts(
            vec![
                (1, RingKeyState::Active, 9, k()),
                (1, RingKeyState::VerifyOnly, 9, k())
            ],
            Some(1)
        ))
        .is_err()
    );
    assert!(
        LbAdapterFixture::for_test(parts(vec![(1, RingKeyState::Active, 9, k())], Some(2)))
            .is_err()
    );
    // PRESERVE pair
    assert!(
        LbAdapterFixture::for_test(parts(vec![(1, RingKeyState::Active, 9, k())], Some(1))).is_ok()
    );
}

#[test]
fn the_sealed_fixture_serves_the_real_adapter_both_halves() {
    let fx = fixture();
    assert_eq!(crate::test_doubles::LbAdapterFixture::marker_len(), 24);
    let a = LbAdapter::new(&fx, &fx, RecordCredentialAuthority::new(&fx, &fx, &fx));
    // PRESERVE: the assigned LB gets the fixture credential's real date-scoped key
    let bytes = a.lookup_credential(&lb(), &request(0x45, 7, AKID)).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    // DENY: an unassigned LB, a stale endpoint generation, an unknown key
    assert_eq!(
        code(a.lookup_credential(&peer(0x4D, ServiceRole::Lb), &request(0x45, 7, AKID))),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    assert_eq!(
        code(a.lookup_credential(&lb(), &request(0x45, 6, AKID))),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    assert_eq!(
        code(a.lookup_credential(&lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ"))),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
}

#[test]
fn follow_up_an_unencodable_answer_is_internal() {
    // an answer no real CredentialRestriction can produce (65 buckets): the encoder refuses it
    let mut k = [0u8; 32];
    k[0] = 1;
    let bad = CredentialAnswer {
        k_signing: SigningKey::new(k),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        principal: PrincipalId::from_bytes([0x50; 16]).unwrap(),
        namespace_id: scope(0x11, 0x22).namespace,
        restriction: Some((
            (1..=65u8)
                .map(|b| nv_stx_types::id::BucketId::from_bytes([b; 16]).unwrap())
                .collect(),
            vec![],
        )),
        not_after_ms: 9,
    };
    assert_eq!(
        super::encode_answer(&bad).expect_err("refused").code(),
        err::ERR_INTERNAL
    );
}

/// An authority that answers for another namespace (an invariant break the adapter must catch and record).
struct WrongNamespace;

impl CredentialAuthority for WrongNamespace {
    fn derive(
        &self,
        _scope: NamespaceScope,
        _akid: &[u8],
        _date: [u8; 8],
        _region: &str,
        _caller: &ServiceInstanceRef,
    ) -> Result<nv_stx_auth::s3cred::DerivedSigningKey, AuthError> {
        Ok(nv_stx_auth::s3cred::DerivedSigningKey {
            k_signing: zeroize::Zeroizing::new([0x6b; 32]),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x43; 16]).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            principal: PrincipalId::from_bytes([0x50; 16]).unwrap(),
            namespace_id: scope(0x11, 0x23).namespace,
            restriction: None,
            not_after_ms: 9,
        })
    }
}

/// A test-only subscriber recording every ERROR event's fields as text.
#[derive(Default)]
struct ErrorLog(std::sync::Mutex<Vec<String>>);

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for ErrorLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::ERROR {
            let mut f = Fields(String::new());
            e.record(&mut f);
            self.0.lock().unwrap().push(f.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn follow_up_a_namespace_mismatch_is_recorded_without_the_key() {
    let log = std::sync::Arc::new(ErrorLog::default());
    let a = LbAdapter::new(Endpoints, Assignments, WrongNamespace);
    let r = tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        a.lookup_credential(&lb(), &request(0x45, 7, AKID))
    });
    // DENY: refused like an unassigned endpoint, never answered
    assert_eq!(code(r), auz::AUZ_SERVICE_NOT_ASSIGNED);
    let events = log.0.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    assert!(
        e.contains("endpoint=")
            && e.contains("endpoint_namespace=")
            && e.contains("answer_namespace=")
    );
    // the key bytes (0x6b = 107) never reach the record
    assert!(!e.contains("107") && !e.contains("6b6b"), "{e}");
}

#[test]
fn follow_up_signing_key_from_bytes_copies_exactly() {
    let src = zeroize::Zeroizing::new([0x2a; 32]);
    let k = SigningKey::from_bytes(&src);
    assert_eq!(k.expose(), &*src);
    // the source stays with its owner (here a Zeroizing, wiped when it drops)
    assert_eq!(src[0], 0x2a);
}

// --- part 3b: ReadPolicyState (SEAM-03 0.17 §3.16 skeleton item (d); OD-MD-29, OD-MD-30) ----------------------------

mod policy_state {
    use super::*;
    use crate::authority::decode_record;
    use nv_stx_metadata::authority::{
        BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, NamespaceKey, PolicyStripeKey,
        Record, S3CredentialByIdKey, StripeScope,
    };
    use nv_stx_metadata::families::validate_key;
    use nv_stx_metadata::lb_adapter::{
        BucketPolicyState, GuardRead, PolicyStateAnswer, ReadPolicyState,
    };
    use nv_stx_metadata::records::policy_state::{
        BucketNameEntry, BucketRecord, BucketState, PolicyDocument, S3CredentialById, Versioning,
    };
    use nv_stx_metadata::records::publication::PolicyStripe;
    use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
    use nv_stx_types::profile::Selection;
    use nv_stx_types::{
        BucketContext, BucketEncryptionSummary, Cbe, EncryptionSummary, PolicyGuardKey,
    };
    use std::collections::BTreeMap;
    use std::task::{Context, Poll, Waker};

    /// The futures here never wait (the store is in memory), so one poll completes them.
    fn run<F: core::future::Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("an in-memory read waited"),
        }
    }

    const NS_A: (u8, u8) = (0x11, 0x22);
    const NS_B: (u8, u8) = (0x11, 0x23);
    const PHOTOS: u8 = 0x30;
    const EMPTY: u8 = 0x31;
    const POLICY: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;

    /// Harness: the tests that reach the integrity-failure `tracing::error!` callsite take this lock, so no parallel
    /// test registers that callsite's interest while the logging test's subscriber is in scope (tracing caches a
    /// callsite's interest globally). It orders tests; it changes no assertion.
    static INTEGRITY_CALLSITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn callsite_lock() -> std::sync::MutexGuard<'static, ()> {
        INTEGRITY_CALLSITE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// An in-memory snapshot store of real encoded values; it counts snapshots (a refusal before any read opens none)
    /// and can fail like a lost quorum.
    #[derive(Default)]
    struct Mem {
        map: BTreeMap<Vec<u8>, Vec<u8>>,
        snapshots: AtomicUsize,
        down: bool,
    }

    struct MemSnap(BTreeMap<Vec<u8>, Vec<u8>>);

    impl PolicySnapshot for MemSnap {
        async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
            Ok(self.0.get(&key).cloned())
        }
    }

    impl PolicyStateStore for Mem {
        type Snapshot = MemSnap;
        async fn snapshot(&self) -> Result<MemSnap, MdError> {
            self.snapshots.fetch_add(1, Ordering::SeqCst);
            if self.down {
                return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
            }
            Ok(MemSnap(self.map.clone()))
        }
    }

    impl Mem {
        /// Stores `body` at `key` stamped as owned by `owner` (a foreign owner plants a misplaced record).
        fn put<R: Record>(&mut self, owner: NamespaceScope, key: Vec<u8>, body: &R) {
            let (kh, _) = validate_key(&key).unwrap();
            let mut b = Vec::new();
            body.encode_body(&mut b).unwrap();
            let h = ValueHeader {
                domain: R::DOMAIN,
                family: R::FAMILY,
                protection: ValueProtection::None,
                schema_id: R::SCHEMA_ID,
                schema_version: R::SCHEMA_VERSION,
                flags: 0,
                owner_tenant: *owner.tenant.as_bytes(),
                owner_namespace: *owner.namespace.as_bytes(),
                record_revision: 1,
                required_caps: Vec::new(),
                ext: Vec::new(),
            };
            let v = encode_value(&kh, &h, &b).unwrap();
            // the value round-trips through CP-019's own reader before a test relies on it
            decode_record::<R>(&key, &v).unwrap();
            self.map.insert(key, v);
        }
    }

    fn ns(s: (u8, u8)) -> NamespaceScope {
        scope(s.0, s.1)
    }

    fn bucket(b: u8) -> BucketId {
        BucketId::from_bytes([b; 16]).unwrap()
    }

    fn ctx(b: u8, bucket_gen: u64) -> BucketContext {
        BucketContext {
            bucket: bucket(b),
            bucket_generation: BucketGeneration::new(bucket_gen).unwrap(),
            pipeline_generation: PipelineGeneration::new(2).unwrap(),
            deduplication: Selection::None,
            compression: Selection::None,
            encryption: BucketEncryptionSummary {
                id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
                mode: EncryptionSummary::None,
                security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
            },
        }
    }

    /// One bucket of `owner`: catalog, record, all S bucket stripes at `policy_gen`, and the document if any.
    fn seed_bucket(
        m: &mut Mem,
        owner: (u8, u8),
        name: &[u8],
        b: u8,
        policy_gen: u64,
        doc: Option<&[u8]>,
    ) {
        let s = ns(owner);
        m.put(
            s,
            BucketNameKey {
                name: name.to_vec(),
            }
            .encode_in(&s)
            .unwrap(),
            &BucketNameEntry {
                bucket_id: vec![b; 16],
                owner_principal: vec![0x50; 16],
                generation: 5,
                encryption_profile: vec![0x0E; 16],
            },
        );
        m.put(
            s,
            BucketRecordKey { bucket: bucket(b) }.encode_in(&s).unwrap(),
            &BucketRecord {
                bucket_id: vec![b; 16],
                name: name.to_vec(),
                owner_principal: vec![0x50; 16],
                created_at_ns: 1,
                versioning: Versioning::Enabled as i32,
                encryption_profile: vec![0x0E; 16],
                pipeline_generation: 2,
                bucket_policy_generation: policy_gen,
                state: BucketState::Active as i32,
                context: ctx(b, 5).to_cbe_vec(),
            },
        );
        for stripe in 0..16 {
            m.put(
                s,
                PolicyStripeKey {
                    scope: StripeScope::Bucket(bucket(b)),
                    stripe,
                }
                .encode_in(&s)
                .unwrap(),
                &PolicyStripe {
                    policy_generation: policy_gen,
                },
            );
        }
        if let Some(d) = doc {
            m.put(
                s,
                BucketPolicyDocumentKey { bucket: bucket(b) }
                    .encode_in(&s)
                    .unwrap(),
                &PolicyDocument {
                    document: d.to_vec(),
                },
            );
        }
    }

    /// Namespace A: namespace stripes at 4, `photos` (policy 7, with a document), `empty` (policy 1, no document),
    /// and credential 0x43's index row. Namespace B: its namespace stripes only.
    fn seeded() -> Mem {
        let mut m = Mem::default();
        for (n, g) in [(NS_A, 4), (NS_B, 6)] {
            for stripe in 0..16 {
                m.put(
                    ns(n),
                    PolicyStripeKey {
                        scope: StripeScope::Namespace,
                        stripe,
                    }
                    .encode_in(&ns(n))
                    .unwrap(),
                    &PolicyStripe {
                        policy_generation: g,
                    },
                );
            }
        }
        seed_bucket(&mut m, NS_A, b"photos", PHOTOS, 7, Some(POLICY));
        seed_bucket(&mut m, NS_A, b"empty", EMPTY, 1, None);
        m.put(
            ns(NS_A),
            S3CredentialByIdKey {
                credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
            &S3CredentialById {
                access_key_id: AKID.as_bytes().to_vec(),
            },
        );
        m
    }

    /// Test stand-ins: credential `AKID` at 3, principal 0x0F's mirror at 9, the tenant mirror at 2, all in A only.
    struct Stand {
        tenant: bool,
    }

    impl GuardStandIns for Stand {
        fn credential_generation(
            &self,
            s: &NamespaceScope,
            c: &CredentialId,
            akid: &[u8],
        ) -> Option<NonZeroU64> {
            (*s == ns(NS_A) && c.as_bytes() == &[0x43; 16] && akid == AKID.as_bytes())
                .then(|| NonZeroU64::new(3).unwrap())
        }
        fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
            (*s == ns(NS_A) && p.as_bytes() == &[0x0F; 16]).then(|| NonZeroU64::new(9).unwrap())
        }
        fn tenant_mirror(&self, s: &NamespaceScope) -> Option<NonZeroU64> {
            (self.tenant && *s == ns(NS_A)).then(|| NonZeroU64::new(2).unwrap())
        }
        // 0.18: A's tenant root is 0x5B; B holds none (an absent value, never a guessed one)
        fn namespace_owner(&self, s: &NamespaceScope) -> Option<PrincipalId> {
            (*s == ns(NS_A)).then(|| PrincipalId::from_bytes([0x5B; 16]).unwrap())
        }
    }

    /// LB node 0x4C is assigned to both namespaces (B needs an assigned member to reach its own reads).
    struct Both;

    impl ServiceAssignments for Both {
        fn is_assigned(&self, p: &ServiceInstanceRef, s: &NamespaceScope) -> bool {
            p.node.as_bytes()[0] == 0x4C && (*s == ns(NS_A) || *s == ns(NS_B))
        }
    }

    fn adapter_both() -> LbAdapter<Endpoints, Both, ()> {
        LbAdapter::new(Endpoints, Both, ())
    }

    fn req(e: u8, g: u64, keys: Vec<PolicyGuardKey>, bucket: Option<&[u8]>) -> ReadPolicyState {
        ReadPolicyState {
            endpoint: endpoint(e),
            endpoint_generation: EndpointGeneration::new(g).unwrap(),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x43; 16]).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            guard_keys: keys,
            bucket: bucket.map(<[u8]>::to_vec),
        }
    }

    fn all_kinds() -> Vec<PolicyGuardKey> {
        vec![
            PolicyGuardKey::NsPolicy { stripe: 3 },
            PolicyGuardKey::BucketPolicy {
                bucket: bucket(PHOTOS),
            },
            PolicyGuardKey::Credential {
                credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
            },
            PolicyGuardKey::PrincipalMirror {
                principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
            },
            PolicyGuardKey::TenantMirror,
        ]
    }

    fn present(g: u64) -> GuardRead {
        GuardRead::Present(NonZeroU64::new(g).unwrap())
    }

    fn call<E: EndpointDirectory, S: ServiceAssignments, C>(
        a: &LbAdapter<E, S, C>,
        m: &Mem,
        stand: &Stand,
        p: &ServiceInstanceRef,
        r: &ReadPolicyState,
    ) -> Result<PolicyStateAnswer, nv_stx_errors::ErrorCode> {
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(r).unwrap();
        run(a.read_policy_state(p, &bytes, m, stand))
            .map(|b| nv_stx_metadata::lb_adapter::wire::decode_policy_state_answer(&b, r).unwrap())
            .map_err(|e| e.code())
    }

    #[test]
    fn preserve_every_guard_kind_and_the_owned_bucket_in_one_snapshot() {
        let m = seeded();
        let mut keys = all_kinds();
        keys.push(PolicyGuardKey::NsPolicy { stripe: 3 }); // a repeated key is answered once
        let r = req(0x45, 7, keys, Some(b"photos"));
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        let want: Vec<_> = all_kinds()
            .into_iter()
            .zip([4, 7, 3, 9, 2])
            .map(|(k, g)| (k, present(g)))
            .collect();
        assert_eq!(a.guards, want);
        assert_eq!(a.bucket, Some(ctx(PHOTOS, 5)));
        assert_eq!(
            a.bucket_policy,
            Some(BucketPolicyState {
                generation: NonZeroU64::new(7).unwrap(),
                document: Some(POLICY.to_vec())
            })
        );
        // 0.18: the owner both bucket records name, and A's tenant root principal
        assert_eq!(
            a.bucket_owner,
            Some(PrincipalId::from_bytes([0x50; 16]).unwrap())
        );
        assert_eq!(
            a.namespace_owner,
            Some(PrincipalId::from_bytes([0x5B; 16]).unwrap())
        );
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            1,
            "one snapshot for the whole answer"
        );
    }

    #[test]
    fn preserve_a_bucket_without_a_policy_and_no_bucket_named() {
        let m = seeded();
        let st = Stand { tenant: true };
        let r = req(
            0x45,
            7,
            vec![PolicyGuardKey::BucketPolicy {
                bucket: bucket(EMPTY),
            }],
            Some(b"empty"),
        );
        let a = call(&adapter_both(), &m, &st, &lb(), &r).unwrap();
        assert_eq!(
            a.guards,
            vec![(
                PolicyGuardKey::BucketPolicy {
                    bucket: bucket(EMPTY)
                },
                present(1)
            )]
        );
        assert_eq!(a.bucket, Some(ctx(EMPTY, 5)));
        assert_eq!(
            a.bucket_policy,
            Some(BucketPolicyState {
                generation: NonZeroU64::new(1).unwrap(),
                document: None
            })
        );
        assert_eq!(
            a.bucket_owner,
            Some(PrincipalId::from_bytes([0x50; 16]).unwrap())
        );
        let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 0 }], None);
        let a = call(&adapter_both(), &m, &st, &lb(), &r).unwrap();
        assert_eq!(
            (a.bucket, a.bucket_policy, a.bucket_owner),
            (None, None, None)
        );
        // 0.18: the namespace owner is in every answer, with or without a bucket
        assert_eq!(
            a.namespace_owner,
            Some(PrincipalId::from_bytes([0x5B; 16]).unwrap())
        );
    }

    #[test]
    fn deny_a_foreign_or_absent_bucket_name_is_concealed() {
        let _g = callsite_lock();
        let m = seeded();
        let st = Stand { tenant: true };
        let keys = vec![PolicyGuardKey::NsPolicy { stripe: 1 }];
        // B's endpoint asks for A's bucket name: the same answer as a name that exists nowhere
        let foreign = call(
            &adapter_both(),
            &m,
            &st,
            &lb(),
            &req(0x46, 1, keys.clone(), Some(b"photos")),
        )
        .unwrap();
        let nowhere = call(
            &adapter_both(),
            &m,
            &st,
            &lb(),
            &req(0x46, 1, keys.clone(), Some(b"nosuch")),
        )
        .unwrap();
        assert_eq!(
            (foreign.bucket.clone(), foreign.bucket_policy.clone()),
            (None, None)
        );
        assert_eq!(foreign.bucket_policy, nowhere.bucket_policy);
        // 0.18 DENY: no owner of A's bucket reaches B, and B never sees A's tenant root (B holds none, so the field
        // is absent, never A's value); the foreign and the absent name answer alike
        assert_eq!((foreign.bucket_owner, nowhere.bucket_owner), (None, None));
        assert_eq!(
            (foreign.namespace_owner, nowhere.namespace_owner),
            (None, None)
        );
        assert_eq!(
            foreign.guards,
            vec![(PolicyGuardKey::NsPolicy { stripe: 1 }, present(6))],
            "B's own stripe"
        );
        // A's guard for A's bucket, asked through B's endpoint, has no record there: the uniform concealed refusal (i)
        let r = req(
            0x46,
            1,
            vec![PolicyGuardKey::BucketPolicy {
                bucket: bucket(PHOTOS),
            }],
            None,
        );
        assert_eq!(
            call(&adapter_both(), &m, &st, &lb(), &r),
            Err(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN)
        );
        // PRESERVE pair: A's own endpoint gets it
        let r = req(
            0x45,
            7,
            vec![PolicyGuardKey::BucketPolicy {
                bucket: bucket(PHOTOS),
            }],
            None,
        );
        assert!(call(&adapter_both(), &m, &st, &lb(), &r).is_ok());
    }

    #[test]
    fn deny_the_acceptance_rule_and_bad_requests_before_any_read() {
        let m = seeded();
        let st = Stand { tenant: true };
        let k = || vec![PolicyGuardKey::NsPolicy { stripe: 3 }];
        let a = LbAdapter::new(Endpoints, Assignments, ());
        let nsa = auz::AUZ_SERVICE_NOT_ASSIGNED;
        assert_eq!(
            call(
                &a,
                &m,
                &st,
                &peer(0x4C, ServiceRole::Storage),
                &req(0x45, 7, k(), None)
            ),
            Err(nsa)
        );
        assert_eq!(
            call(&a, &m, &st, &lb(), &req(0x47, 7, k(), None)),
            Err(nsa),
            "unknown endpoint"
        );
        assert_eq!(
            call(&a, &m, &st, &lb(), &req(0x45, 6, k(), None)),
            Err(nsa),
            "stale generation"
        );
        assert_eq!(
            call(&a, &m, &st, &lb(), &req(0x46, 1, k(), None)),
            Err(nsa),
            "unassigned namespace"
        );
        let folder = PolicyGuardKey::Folder {
            bucket: bucket(PHOTOS),
            prefix: nv_stx_types::FolderPrefix::new(b"reports/").unwrap(),
        };
        assert_eq!(
            call(&a, &m, &st, &lb(), &req(0x45, 7, vec![folder], None)),
            Err(err::ERR_FEATURE_DISABLED)
        );
        let stripe16 = vec![PolicyGuardKey::NsPolicy { stripe: 16 }];
        assert_eq!(
            call(&a, &m, &st, &lb(), &req(0x45, 7, stripe16, None)),
            Err(err::ERR_MALFORMED_MESSAGE)
        );
        assert_eq!(
            run(a.read_policy_state(&lb(), b"\x0a\x10\x45", &m, &st))
                .unwrap_err()
                .code(),
            err::ERR_MALFORMED_MESSAGE
        );
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            0,
            "no read was made for any refusal"
        );
        // PRESERVE pair: the same adapter answers a well-formed, assigned request
        assert!(call(&a, &m, &st, &lb(), &req(0x45, 7, k(), None)).is_ok());
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn deny_malformed_or_foreign_stored_state_fails_closed() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let photos = || {
            req(
                0x45,
                7,
                vec![PolicyGuardKey::NsPolicy { stripe: 0 }],
                Some(b"photos"),
            )
        };
        let md = nv_stx_errors::md::MD_VALUE_MALFORMED;
        // a catalog entry without its record
        let mut m = seeded();
        m.map.remove(
            &BucketRecordKey {
                bucket: bucket(PHOTOS),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
        );
        assert_eq!(call(&a, &m, &st, &lb(), &photos()), Err(md));
        // the bucket stripe disagrees with the record's bucket_policy_generation
        let mut m = seeded();
        m.put(
            ns(NS_A),
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket(PHOTOS)),
                stripe: 0,
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
            &PolicyStripe {
                policy_generation: 8,
            },
        );
        assert_eq!(call(&a, &m, &st, &lb(), &photos()), Err(md));
        // 0.18: the record names another owner than the catalog entry (an owner change that rewrote only 0x03)
        let mut m = seeded();
        m.put(
            ns(NS_A),
            BucketRecordKey {
                bucket: bucket(PHOTOS),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
            &BucketRecord {
                bucket_id: vec![PHOTOS; 16],
                name: b"photos".to_vec(),
                owner_principal: vec![0x51; 16],
                created_at_ns: 1,
                versioning: Versioning::Enabled as i32,
                encryption_profile: vec![0x0E; 16],
                pipeline_generation: 2,
                bucket_policy_generation: 7,
                state: BucketState::Active as i32,
                context: ctx(PHOTOS, 5).to_cbe_vec(),
            },
        );
        assert_eq!(call(&a, &m, &st, &lb(), &photos()), Err(md));
        // a stripe value owned by namespace B (B's own correctly stamped value, which the encoder only builds at B's
        // key), planted at A's key, is never read as A's
        let mut m = seeded();
        let stripe0 = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        };
        let b_value = m.map[&stripe0.encode_in(&ns(NS_B)).unwrap()].clone();
        m.map.insert(stripe0.encode_in(&ns(NS_A)).unwrap(), b_value);
        let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 0 }], None);
        assert_eq!(
            call(&a, &m, &st, &lb(), &r),
            Err(nv_stx_errors::md::MD_OWNERSHIP_MISMATCH)
        );
        // (ii) a structural key with no record (the tenant mirror is created with the namespace) stays malformed state
        let m = seeded();
        let r = req(0x45, 7, vec![PolicyGuardKey::TenantMirror], None);
        assert_eq!(call(&a, &m, &Stand { tenant: false }, &lb(), &r), Err(md));
        // PRESERVE pair: with the stand-in present the same request answers
        assert_eq!(
            call(&a, &m, &st, &lb(), &r).unwrap().guards,
            vec![(PolicyGuardKey::TenantMirror, present(2))]
        );
    }

    /// nv-stx's owner ruling on #535 (F1): a caller-named ID with no record is (i), the one concealed refusal
    /// `MD_GUARD_KEY_UNKNOWN` (`stale_generation`, refresh once), identical for an invented, a deleted and a foreign ID,
    /// and never an error-level log; a present record that fails decode or the owner check stays (ii).
    #[test]
    fn a_caller_named_id_with_no_record_is_one_concealed_refusal() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let unknown = nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN;
        let cred = |b: u8| PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes([b; 16]).unwrap(),
        };
        let log = Arc::new(ErrorLog::default());
        let (invented, deleted, foreign, mirror, b_bucket, stale_index) =
            tracing::subscriber::with_default(log.clone(), || {
                tracing::callsite::rebuild_interest_cache();
                let m = seeded();
                // invented: no 0x45 row has ever existed for this ID
                let invented = call(&a, &m, &st, &lb(), &req(0x45, 7, vec![cred(0x44)], None));
                // deleted: credential 0x43's index row removed (a delete between LookupCredential and this read)
                let mut gone = seeded();
                gone.map.remove(
                    &S3CredentialByIdKey {
                        credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
                    }
                    .encode_in(&ns(NS_A))
                    .unwrap(),
                );
                let deleted = call(&a, &gone, &st, &lb(), &req(0x45, 7, vec![cred(0x43)], None));
                // foreign: A's credential asked through B's endpoint
                let foreign = call(&a, &m, &st, &lb(), &req(0x46, 1, vec![cred(0x43)], None));
                // a principal whose mirror is absent (not a member of this namespace)
                let other = PolicyGuardKey::PrincipalMirror {
                    principal: PrincipalId::from_bytes([0x0E; 16]).unwrap(),
                };
                let mirror = call(&a, &m, &st, &lb(), &req(0x45, 7, vec![other], None));
                // a bucket ID of another namespace asked through A's endpoint
                let b_bucket = call(
                    &a,
                    &m,
                    &st,
                    &lb(),
                    &req(
                        0x45,
                        7,
                        vec![PolicyGuardKey::BucketPolicy {
                            bucket: bucket(0x77),
                        }],
                        None,
                    ),
                );
                // advisory 2: a stale 0x45 row for credential 0x44 that names 0x43's access key never answers with
                // 0x43's generation
                let mut stale = seeded();
                stale.put(
                    ns(NS_A),
                    S3CredentialByIdKey {
                        credential: CredentialId::from_bytes([0x44; 16]).unwrap(),
                    }
                    .encode_in(&ns(NS_A))
                    .unwrap(),
                    &S3CredentialById {
                        access_key_id: AKID.as_bytes().to_vec(),
                    },
                );
                let stale_index = call(
                    &a,
                    &stale,
                    &st,
                    &lb(),
                    &req(0x45, 7, vec![cred(0x44)], None),
                );
                (invented, deleted, foreign, mirror, b_bucket, stale_index)
            });
        for (what, got) in [
            ("invented", invented),
            ("deleted", deleted),
            ("foreign", foreign),
            ("mirror", mirror),
            ("other namespace's bucket", b_bucket),
            ("stale index row", stale_index),
        ] {
            assert_eq!(got, Err(unknown), "{what}");
        }
        assert!(
            log.0.lock().unwrap().is_empty(),
            "(i) is never an error-level record: {:?}",
            log.0.lock().unwrap()
        );
        // PRESERVE pair: the real credential and bucket answer
        let m = seeded();
        let ok = call(
            &a,
            &m,
            &st,
            &lb(),
            &req(
                0x45,
                7,
                vec![
                    cred(0x43),
                    PolicyGuardKey::BucketPolicy {
                        bucket: bucket(PHOTOS),
                    },
                ],
                None,
            ),
        )
        .unwrap();
        assert_eq!(ok.guards.len(), 2);
    }

    #[test]
    fn a_store_failure_is_never_an_answer() {
        let mut m = seeded();
        m.down = true;
        let r = req(
            0x45,
            7,
            vec![PolicyGuardKey::NsPolicy { stripe: 0 }],
            Some(b"photos"),
        );
        assert_eq!(
            call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r),
            Err(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE)
        );
    }

    #[test]
    fn an_integrity_failure_is_logged_without_the_name_or_document() {
        let _g = callsite_lock();
        let mut m = seeded();
        m.map.remove(
            &BucketRecordKey {
                bucket: bucket(PHOTOS),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
        );
        let log = Arc::new(ErrorLog::default());
        let r = req(
            0x45,
            7,
            vec![PolicyGuardKey::NsPolicy { stripe: 0 }],
            Some(b"photos"),
        );
        tracing::subscriber::with_default(log.clone(), || {
            // harness: a parallel test may have cached this callsite's interest with no subscriber; recompute it now
            // that this test's subscriber is in scope (the assertion below is unchanged)
            tracing::callsite::rebuild_interest_cache();
            assert!(call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).is_err());
        });
        let lines = log.0.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("endpoint=") && lines[0].contains("code="),
            "{lines:?}"
        );
        // neither the bucket name ("photos" = 112, 104, 111, ...) nor the document reaches the record
        let l = &lines[0];
        assert!(
            !l.contains("photos")
                && !l.contains("112, 104, 111")
                && !l.contains("nv-stx-bucket-policy"),
            "{l}"
        );
    }

    #[test]
    fn the_sealed_fixture_serves_read_policy_state() {
        // XO ruling (3 November 2026): the principal and tenant mirrors come from the sealed fixture, end to end
        let fx = fixture();
        let a = LbAdapter::new(&fx, &fx, ());
        let m = seeded();
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&req(
            0x45,
            7,
            all_kinds(),
            Some(b"photos"),
        ))
        .unwrap();
        let r = req(0x45, 7, all_kinds(), Some(b"photos"));
        let ans = nv_stx_metadata::lb_adapter::wire::decode_policy_state_answer(
            &run(a.read_policy_state(&lb(), &bytes, &m, &&fx)).unwrap(),
            &r,
        )
        .unwrap();
        let want: Vec<_> = all_kinds()
            .into_iter()
            .zip([4, 7, 3, 9, 2])
            .map(|(k, g)| (k, present(g)))
            .collect();
        assert_eq!(ans.guards, want);
        // 0.18: the sealed fixture serves the namespace owner, and both owners cross the wire
        assert_eq!(
            (ans.bucket_owner, ans.namespace_owner),
            (
                Some(PrincipalId::from_bytes([0x50; 16]).unwrap()),
                Some(PrincipalId::from_bytes([0x5B; 16]).unwrap())
            )
        );
    }

    /// 0.18: the fixture refuses two tenant root principals for one namespace (the answer would depend on list order).
    #[test]
    fn the_fixture_refuses_two_namespace_owners_for_one_namespace() {
        use crate::test_doubles::{FixtureParts, LbAdapterFixture};
        let parts = |owners: Vec<(NamespaceScope, PrincipalId)>| FixtureParts {
            endpoints: vec![],
            assignments: vec![],
            credentials: vec![],
            now_ms: 1,
            ring_key: zeroize::Zeroizing::new(RING_KEY),
            principal_mirrors: vec![],
            tenant_mirrors: vec![],
            namespace_owners: owners,
            token_root: vec![],
            token_root_active: None,
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        };
        let p = |b| PrincipalId::from_bytes([b; 16]).unwrap();
        assert!(
            LbAdapterFixture::for_test(parts(vec![(ns(NS_A), p(0x5B)), (ns(NS_A), p(0x5C))]))
                .is_err()
        );
        // PRESERVE: one owner per namespace, for two namespaces, each served only for its own scope
        let fx = LbAdapterFixture::for_test(parts(vec![(ns(NS_A), p(0x5B)), (ns(NS_B), p(0x5C))]))
            .unwrap();
        let stand = &&fx;
        assert_eq!(stand.namespace_owner(&ns(NS_A)), Some(p(0x5B)));
        assert_eq!(stand.namespace_owner(&ns(NS_B)), Some(p(0x5C)));
        // DENY: a namespace with no value gets none, never another namespace's owner
        assert_eq!(stand.namespace_owner(&ns((0x11, 0x24))), None);
    }
}
