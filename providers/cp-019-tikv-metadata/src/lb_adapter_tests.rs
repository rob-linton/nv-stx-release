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
    })
    .unwrap()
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
