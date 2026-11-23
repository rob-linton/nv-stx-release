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
use crate::record_value::credential_rows;
use crate::test_doubles::MemPolicyStore;
use aws_lc_rs::rand::SystemRandom;
use core::num::NonZeroU16;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, date_start_ms,
    sigv4_signing_key,
};
use nv_stx_metadata::lb_adapter::LookupCredential;
use nv_stx_types::CredentialRef;
use nv_stx_types::Selection;
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::generation::{NamespaceEpoch, ProfileVersion, ProviderProfileGeneration};
use nv_stx_types::id::{
    CredentialId, NamespaceId, NamespaceProfileId, NodeId, PrincipalId, TenantId,
};
use nv_stx_types::principal::PrincipalKind;
use nv_stx_types::profile::{NamespaceSecurityProfile, TrustClass};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

/// The futures here never wait (the store is in memory), so one poll completes them.
fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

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
#[derive(Clone, Copy)]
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
#[derive(Clone, Copy)]
struct Assignments;

impl ServiceAssignments for Assignments {
    fn is_assigned(&self, p: &ServiceInstanceRef, s: &NamespaceScope) -> bool {
        p.node.as_bytes()[0] == 0x4C && *s == scope(0x11, 0x22)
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

type Adapter =
    LbAdapter<Endpoints, Assignments, MemPolicyStore, Facts, RingSecretOpener, FixedClock, (), ()>;

/// (SEAM-03 0.32) The lookup tests' guard stand-in: the principal facts it lists, per exact (namespace, principal),
/// and nothing else. Never a blanket answer: a principal or namespace not listed has no facts (M1's fallback would
/// make every absence DENY here pass vacuously). Each row carries its own mirror generation (§12 D13), and `mirrors`
/// holds the separate `principal_mirror()` answers a later `ReadPolicyState` would see, which `principal_facts` never
/// consults (the one-snapshot DENY gives them a different value).
struct Facts {
    rows: Vec<(NamespaceScope, PrincipalId, PrincipalFacts, NonZeroU64)>,
    mirrors: Vec<(NamespaceScope, PrincipalId, NonZeroU64)>,
}

/// The generation [`Facts::of`] gives every row.
const ROW_GEN: u64 = 3;

impl Facts {
    /// Rows at generation [`ROW_GEN`], with no sibling `principal_mirror()` answers.
    fn of(rows: Vec<(NamespaceScope, PrincipalId, PrincipalFacts)>) -> Self {
        Self {
            rows: rows
                .into_iter()
                .map(|(s, p, f)| (s, p, f, NonZeroU64::new(ROW_GEN).unwrap()))
                .collect(),
            mirrors: vec![],
        }
    }
}

impl crate::lb_adapter::seal::Sealed for Facts {}

impl GuardStandIns for Facts {
    fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
        self.mirrors
            .iter()
            .find(|(ms, mp, _)| ms == s && mp == p)
            .map(|(.., g)| *g)
    }
    fn principal_facts(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<FencedFacts> {
        self.rows
            .iter()
            .find(|(fs, fp, ..)| fs == s && fp == p)
            .map(|(.., f, g)| FencedFacts {
                facts: *f,
                mirror_generation: *g,
            })
    }
    fn tenant_mirror(&self, _: &NamespaceScope) -> Option<NonZeroU64> {
        None
    }
    fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> {
        None
    }
    fn namespace_authority(&self, _: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
        None
    }
}

/// A local user homed in tenant `[t; 16]`, membership active.
fn local_user_active(t: u8) -> PrincipalFacts {
    PrincipalFacts {
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(TenantId::from_bytes([t; 16]).unwrap()),
        membership: MembershipFact::Active,
    }
}

/// The credential principal `0x50` of every stored record.
fn p50() -> PrincipalId {
    PrincipalId::from_bytes([0x50; 16]).unwrap()
}

/// The default stand-in: principal `0x50`'s facts in namespace A only.
fn facts_a() -> Facts {
    Facts::of(vec![(scope(0x11, 0x22), p50(), local_user_active(0x11))])
}

/// Namespace A holds the active AKID and a revoked, a disabled and an expired one; namespace B holds a foreign key.
/// Every credential is stored as its real coupled `0x08`/`0x45` rows (SEAM-03 0.21).
fn store() -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    let mut expired = record(
        scope(0x11, 0x22),
        "NXEEEEEEEEEEEEEEEEEE",
        0x47,
        CredentialState::Active,
    );
    expired.expires_at_ms = Some(date_start_ms(DATE).unwrap());
    for r in [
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
        record(
            scope(0x11, 0x22),
            "NXDDDDDDDDDDDDDDDDDD",
            0x46,
            CredentialState::Disabled,
        ),
        // the stored state Expired (SEAM-14 §3.8), beside the Active record whose expiry has passed
        record(
            scope(0x11, 0x22),
            "NXSSSSSSSSSSSSSSSSSS",
            0x48,
            CredentialState::Expired,
        ),
        expired,
    ] {
        for (k, v) in credential_rows(&r).unwrap() {
            m.insert(k, v);
        }
    }
    m
}

fn adapter_over(store: MemPolicyStore) -> Adapter {
    adapter_with(store, facts_a())
}

fn adapter_with(store: MemPolicyStore, guards: Facts) -> Adapter {
    LbAdapter::new(AdapterPorts {
        endpoints: Endpoints,
        assignments: Assignments,
        store,
        guards,
        opener: RingSecretOpener::new([(1, zeroize::Zeroizing::new(RING_KEY))]).unwrap(),
        clock: FixedClock(date_start_ms(DATE).unwrap() + 3_600_000),
        ring: (),
        holders: (),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
    })
}

fn adapter() -> Adapter {
    adapter_over(store())
}

/// Harness: the tests that reach the credential integrity-failure `tracing::error!` callsite take this lock, so no
/// parallel test registers that callsite's interest while the logging test's subscriber is in scope (tracing caches a
/// callsite's interest globally; the same harness as `policy_state::INTEGRITY_CALLSITE`). It changes no assertion.
static CREDENTIAL_CALLSITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn credential_callsite() -> std::sync::MutexGuard<'static, ()> {
    CREDENTIAL_CALLSITE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Snapshots the adapter's store has opened (a refusal before any read opens none).
fn reads(a: &Adapter) -> usize {
    a.ports().store.snapshots()
}

fn lookup(
    a: &Adapter,
    p: &ServiceInstanceRef,
    req: &[u8],
) -> Result<Zeroizing<Vec<u8>>, NvStxError> {
    run(a.lookup_credential(p, req))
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
    let a = adapter();
    let bytes = lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(reads(&a), 1, "one snapshot");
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
    let a = adapter();
    for role in [ServiceRole::Storage, ServiceRole::Agent] {
        assert_eq!(
            code(lookup(&a, &peer(0x4C, role), &request(0x45, 7, AKID))),
            auz::AUZ_SERVICE_NOT_ASSIGNED,
            "{role:?}"
        );
    }
    // the adapter refused by itself, before any read: SEAM-14's authority checks the role too, but only after the
    // record is read, so a read here would mean the adapter's own check was skipped
    assert_eq!(reads(&a), 0);
    // PRESERVE pair: node 0x4C as the lb reads once and gets its key
    lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(reads(&a), 1);
}

#[test]
fn deny_unassigned_unknown_and_stale_endpoints_answer_alike() {
    let a = adapter();
    let refused = [
        // an LB member not assigned to namespace A
        lookup(&a, &peer(0x4D, ServiceRole::Lb), &request(0x45, 7, AKID)),
        // namespace B's endpoint: the LB is not assigned there
        lookup(&a, &lb(), &request(0x46, 1, "NXFFFFFFFFFFFFFFFFFF")),
        // an unknown endpoint
        lookup(&a, &lb(), &request(0x47, 7, AKID)),
        // a stale generation of a known endpoint
        lookup(&a, &lb(), &request(0x45, 6, AKID)),
    ];
    for r in refused {
        assert_eq!(code(r), auz::AUZ_SERVICE_NOT_ASSIGNED);
    }
    assert_eq!(reads(&a), 0, "no credential read");
}

#[test]
fn deny_foreign_and_missing_keys_answer_identically() {
    let a = adapter();
    // namespace B's key at namespace A's endpoint, and a key that exists nowhere: the same answer (CT-MD-60)
    let foreign = lookup(&a, &lb(), &request(0x45, 7, "NXFFFFFFFFFFFFFFFFFF"));
    let missing = lookup(&a, &lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ"));
    let (f, m) = (foreign.expect_err("foreign"), missing.expect_err("missing"));
    assert_eq!(f.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(f.code(), m.code());
    assert_eq!(
        format!("{f}"),
        format!("{m}"),
        "indistinguishable rendering"
    );
    // a revoked, a disabled, a stored-Expired and a past-expiry key in the right namespace (SEAM-14 §3.8: only an
    // Active, unexpired record derives)
    for akid in [
        "NXRRRRRRRRRRRRRRRRRR",
        "NXDDDDDDDDDDDDDDDDDD",
        "NXSSSSSSSSSSSSSSSSSS",
        "NXEEEEEEEEEEEEEEEEEE",
    ] {
        assert_eq!(
            code(lookup(&a, &lb(), &request(0x45, 7, akid))),
            auz::AUZ_CREDENTIAL_REVOKED,
            "{akid}"
        );
    }
}

// --- SEAM-03 0.32: the principal's facts ---------------------------------------------------------------------------

/// Decodes a namespace-A answer.
fn answer_a(bytes: &[u8]) -> CredentialAnswer {
    wire::decode_credential_answer(bytes, &scope(0x11, 0x22).namespace).unwrap()
}

#[test]
fn preserve_the_principal_facts_ride_in_the_answer() {
    let service_system = PrincipalFacts {
        kind: PrincipalKind::ServiceAccount,
        home: PrincipalHome::System,
        membership: MembershipFact::Active,
    };
    for facts in [local_user_active(0x11), service_system] {
        let a = adapter_with(store(), Facts::of(vec![(scope(0x11, 0x22), p50(), facts)]));
        let ans = answer_a(&lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap());
        assert_eq!(
            PrincipalFacts {
                kind: ans.principal_kind,
                home: ans.principal_home,
                membership: ans.membership,
            },
            facts
        );
        // (§12 D13) with the generation of the row the facts came from
        assert_eq!(ans.principal_mirror_generation.get(), ROW_GEN);
        // the key is unchanged by the facts: SEAM-14's derivation of the fixture secret
        assert_eq!(
            ans.k_signing.expose(),
            &*sigv4_signing_key(&secret(), DATE, REGION)
        );
        assert_eq!(ans.principal, p50());
    }
}

#[test]
fn deny_inactive_membership_is_a_normal_answer_carrying_inactive() {
    let inactive = PrincipalFacts {
        membership: MembershipFact::Inactive,
        ..local_user_active(0x11)
    };
    let a = adapter_with(
        store(),
        Facts::of(vec![(scope(0x11, 0x22), p50(), inactive)]),
    );
    // XO ruling (i): Inactive is a normal answer (the lb refuses it at check 4 after the signature), never the unknown
    // key; the key is still derived, byte for byte the Active case's
    let ans = answer_a(&lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap());
    assert_eq!(ans.membership, MembershipFact::Inactive);
    assert_eq!(
        (ans.principal_kind, ans.principal_home),
        (
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(scope(0x11, 0x22).tenant)
        )
    );
    let active = answer_a(&lookup(&adapter(), &lb(), &request(0x45, 7, AKID)).unwrap());
    assert_eq!(active.membership, MembershipFact::Active);
    assert_eq!(ans.k_signing.expose(), active.k_signing.expose());
    // a revoked key of the same inactive principal stays revoked: derive (check 3) runs before the facts (check 4)
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "NXRRRRRRRRRRRRRRRRRR"))),
        auz::AUZ_CREDENTIAL_REVOKED
    );
}

#[test]
fn deny_no_facts_answers_byte_identically_to_an_unknown_key() {
    let other_ns = Facts::of(vec![(scope(0x11, 0x23), p50(), local_user_active(0x11))]);
    let other_principal = Facts::of(vec![(
        scope(0x11, 0x22),
        PrincipalId::from_bytes([0x51; 16]).unwrap(),
        local_user_active(0x11),
    )]);
    // the administrative 0x04 Principal record of 0x50 planted in the store: the adapter never reads it, so it is no
    // fallback for missing namespace facts
    // (key_format 1, administrative, tenant scope 0x01 + tenant 0x11, family 0x04, principal_id)
    let admin_key = [
        &[0x01u8, 0x20, 0x01][..],
        &[0x11; 16],
        &[0x04],
        p50().as_bytes(),
    ]
    .concat();
    nv_stx_metadata::families::validate_key(&admin_key).expect("harness: a valid 0x04 key");
    let mut planted = store();
    planted.insert(admin_key, vec![0x4D, 0x44, 0x01]);
    for (what, a) in [
        ("no facts", adapter_with(store(), Facts::of(vec![]))),
        ("another namespace only", adapter_with(store(), other_ns)),
        (
            "another principal only",
            adapter_with(store(), other_principal),
        ),
        (
            "administrative record only",
            adapter_with(planted, Facts::of(vec![])),
        ),
    ] {
        let absent = lookup(&a, &lb(), &request(0x45, 7, AKID)).expect_err(what);
        let unknown = lookup(&a, &lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")).expect_err(what);
        assert_eq!(absent.code(), auz::AUZ_CREDENTIAL_UNKNOWN, "{what}");
        assert_eq!(absent.code(), unknown.code(), "{what}");
        assert_eq!(format!("{absent}"), format!("{unknown}"), "{what}");
        assert_eq!(format!("{absent:?}"), format!("{unknown:?}"), "{what}");
        // the facts are read after derive: a revoked key answers revoked whatever the facts
        assert_eq!(
            code(lookup(&a, &lb(), &request(0x45, 7, "NXRRRRRRRRRRRRRRRRRR"))),
            auz::AUZ_CREDENTIAL_REVOKED,
            "{what}"
        );
    }
    // PRESERVE pair: the same store and key with namespace A's facts answer
    lookup(&adapter(), &lb(), &request(0x45, 7, AKID)).unwrap();
}

#[test]
fn deny_facts_homed_in_another_tenant_answer_byte_identically_to_an_unknown_key() {
    // (post-gate delta of 6 November 2026, security LOW-2) namespace A (tenant 0x11) mirrors principal 0x50 with a
    // home in tenant 0x12: corruption (SEAM-02 INV-DM-30), refused in depth exactly as a key with no 0x08 record
    let foreign_home = Facts::of(vec![(scope(0x11, 0x22), p50(), local_user_active(0x12))]);
    let a = adapter_with(store(), foreign_home);
    let foreign = lookup(&a, &lb(), &request(0x45, 7, AKID)).expect_err("foreign home");
    let unknown =
        lookup(&a, &lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")).expect_err("unknown key");
    assert_eq!(foreign.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(foreign.code(), unknown.code());
    assert_eq!(format!("{foreign}"), format!("{unknown}"));
    assert_eq!(format!("{foreign:?}"), format!("{unknown:?}"));
    // PRESERVE pairs: the same store and key answer when the home is the endpoint's tenant or the system
    // (preserve_the_principal_facts_ride_in_the_answer checks the facts carried)
    let system = PrincipalFacts {
        kind: PrincipalKind::ServiceAccount,
        home: PrincipalHome::System,
        membership: MembershipFact::Active,
    };
    for facts in [local_user_active(0x11), system] {
        let a = adapter_with(store(), Facts::of(vec![(scope(0x11, 0x22), p50(), facts)]));
        let ans = answer_a(&lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap());
        assert_eq!(ans.principal_home, facts.home);
    }
}

#[test]
fn deny_the_product_path_holds_no_facts_so_every_key_is_unknown() {
    let a = LbAdapter::new(AdapterPorts {
        endpoints: Endpoints,
        assignments: Assignments,
        store: store(),
        guards: NoStandIns,
        opener: RingSecretOpener::new([(1, zeroize::Zeroizing::new(RING_KEY))]).unwrap(),
        clock: FixedClock(date_start_ms(DATE).unwrap() + 3_600_000),
        ring: (),
        holders: (),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
    });
    let absent = run(a.lookup_credential(&lb(), &request(0x45, 7, AKID))).expect_err("no facts");
    let unknown = run(a.lookup_credential(&lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")))
        .expect_err("unknown");
    assert_eq!(absent.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(format!("{absent:?}"), format!("{unknown:?}"));
}

/// (S1.14 task 3) A store holding principal `0x50`'s OD-MD-24 (a) mirror row in namespace A at `generation`.
fn store_with_mirror(generation: u64, active: bool) -> MemPolicyStore {
    use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
    let mut m = store();
    let k = PrincipalMirrorKey { principal: p50() }
        .encode_in(&scope(0x11, 0x22))
        .unwrap();
    let row = PrincipalMirror::new(
        &p50(),
        generation,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(scope(0x11, 0x22).tenant),
        active,
    );
    let v = crate::record_value::encode_owned(&scope(0x11, 0x22), &k, &row).unwrap();
    m.insert(k, v);
    m
}

#[test]
fn preserve_a_stored_mirror_row_is_read_before_the_stand_in() {
    // the stand-in says active at ROW_GEN; the stored row says inactive at 5, and wins, in the credential's snapshot
    let a = adapter_with(store_with_mirror(5, false), facts_a());
    let ans = answer_a(&lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap());
    assert_eq!(
        (ans.membership, ans.principal_mirror_generation.get()),
        (MembershipFact::Inactive, 5)
    );
    assert_eq!(
        reads(&a),
        1,
        "one snapshot for the credential and its mirror row"
    );
    // PRESERVE pair: with no stored row the stand-in still answers
    let b = adapter_with(store(), facts_a());
    let ans = answer_a(&lookup(&b, &lb(), &request(0x45, 7, AKID)).unwrap());
    assert_eq!(
        (ans.membership, ans.principal_mirror_generation.get()),
        (MembershipFact::Active, ROW_GEN)
    );
}

#[test]
fn deny_a_malformed_stored_mirror_row_is_an_unknown_key_never_the_stand_in() {
    let mut m = store();
    let k = PrincipalMirrorKey { principal: p50() }
        .encode_in(&scope(0x11, 0x22))
        .unwrap();
    m.insert(k, vec![0x4D, 0x44, 0x00]);
    let a = adapter_with(m, facts_a());
    let refused = run(a.lookup_credential(&lb(), &request(0x45, 7, AKID))).expect_err("refused");
    let unknown = run(a.lookup_credential(&lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")))
        .expect_err("unknown");
    assert_eq!(refused.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(format!("{refused:?}"), format!("{unknown:?}"));
}

#[test]
fn the_fixture_refuses_facts_listed_twice_unfenced_or_homed_in_another_tenant() {
    use crate::test_doubles::{FixtureParts, LbAdapterFixture};
    let a = scope(0x11, 0x22);
    let parts =
        |mirrors: Vec<(NamespaceScope, PrincipalId, u64)>,
         facts: Vec<(NamespaceScope, PrincipalId, PrincipalFacts)>| FixtureParts {
            endpoints: vec![],
            assignments: vec![],
            credentials: vec![],
            now_ms: 1,
            ring_key: zeroize::Zeroizing::new(RING_KEY),
            principal_mirrors: mirrors,
            principal_facts: facts,
            tenant_mirrors: vec![],
            namespace_owners: vec![],
            namespace_authorities: vec![],
            token_root: vec![],
            token_root_active: None,
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
            holders: vec![],
        };
    let fenced = || vec![(a, p50(), 4)];
    // listed twice: the answer would depend on list order
    assert!(
        LbAdapterFixture::for_test(parts(
            fenced(),
            vec![
                (a, p50(), local_user_active(0x11)),
                (a, p50(), local_user_active(0x11))
            ]
        ))
        .is_err()
    );
    // no PrincipalMirror(p) generation for the same (namespace, principal): nothing would fence a change (M-4)
    assert!(
        LbAdapterFixture::for_test(parts(
            vec![(scope(0x11, 0x23), p50(), 4)],
            vec![(a, p50(), local_user_active(0x11))]
        ))
        .is_err()
    );
    // a tenant home of another tenant than the namespace's (SEAM-02 INV-DM-30)
    assert!(
        LbAdapterFixture::for_test(parts(fenced(), vec![(a, p50(), local_user_active(0x12))]))
            .is_err()
    );
    // PRESERVE pair: fenced, once, homed in its own tenant (and a system home) loads and serves exactly that
    // (§13 L-14) a (namespace, principal) listed twice in the mirrors: the facts' join would depend on list order
    assert!(
        LbAdapterFixture::for_test(parts(
            vec![(a, p50(), 4), (a, p50(), 5)],
            vec![(a, p50(), local_user_active(0x11))]
        ))
        .is_err()
    );
    let fenced_at = |g: u64, f: PrincipalFacts| {
        Some(FencedFacts {
            facts: f,
            mirror_generation: NonZeroU64::new(g).unwrap(),
        })
    };
    let fx = LbAdapterFixture::for_test(parts(fenced(), vec![(a, p50(), local_user_active(0x11))]))
        .unwrap();
    assert_eq!(
        (&fx).principal_facts(&a, &p50()),
        fenced_at(4, local_user_active(0x11))
    );
    assert_eq!((&fx).principal_facts(&scope(0x11, 0x23), &p50()), None);
    // a system-homed, inactive row is served exactly as written (the fixture never maps a row to Active)
    let system_inactive = PrincipalFacts {
        kind: PrincipalKind::ServiceAccount,
        home: PrincipalHome::System,
        membership: MembershipFact::Inactive,
    };
    let fx =
        LbAdapterFixture::for_test(parts(fenced(), vec![(a, p50(), system_inactive)])).unwrap();
    assert_eq!(
        (&fx).principal_facts(&a, &p50()),
        fenced_at(4, system_inactive)
    );
}

// --- SEAM-03 0.32 §12 (F2): the facts' fencing generation comes from their own row, at one read ---------------------

/// The §12.4 layout, in this order (M-7): principal `0x50` at 13 in **another** namespace first, then `0x51` at 9 in the
/// endpoint's namespace A, then `0x50` at 5 in A. With this order, "the first mirror row of the namespace" (M12) gives 9
/// and "the principal's first row, whatever its namespace" (M13) gives 13, so neither picks 5 by accident.
fn f2_layout() -> Vec<(NamespaceScope, PrincipalId, u64)> {
    vec![
        (scope(0x11, 0x23), p50(), 13),
        (
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x51; 16]).unwrap(),
            9,
        ),
        (scope(0x11, 0x22), p50(), 5),
    ]
}

/// Asserts the order [`f2_layout`]'s mutants rely on: the first row is `0x50` outside A, the second `0x51` in A.
fn assert_f2_order<T>(rows: &[(NamespaceScope, PrincipalId, T)]) {
    let first_two: Vec<_> = rows.iter().take(2).map(|(s, p, _)| (*s, *p)).collect();
    assert_eq!(
        first_two,
        vec![
            (scope(0x11, 0x23), p50()),
            (
                scope(0x11, 0x22),
                PrincipalId::from_bytes([0x51; 16]).unwrap()
            ),
        ],
        "the F2 layout order changed: M12/M13 could pick the right row by accident"
    );
}

#[test]
fn deny_the_answer_carries_the_generation_of_the_facts_row_never_a_sibling_read() {
    let layout = f2_layout();
    assert_f2_order(&layout);
    let guards = Facts {
        rows: layout
            .iter()
            .map(|(s, p, g)| {
                (
                    *s,
                    *p,
                    local_user_active(0x11),
                    NonZeroU64::new(*g).unwrap(),
                )
            })
            .collect(),
        // the PrincipalMirror(A, 0x50) a later ReadPolicyState would see: never the answer's generation
        mirrors: vec![(scope(0x11, 0x22), p50(), NonZeroU64::new(7).unwrap())],
    };
    let a = adapter_with(store(), guards);
    let ans = answer_a(&lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap());
    assert_eq!(ans.principal, p50());
    // DENY: 7 (sibling call, M11), 9 (another principal's row, M12) and 13 (another namespace's row, M13) are wrong
    assert_eq!(ans.principal_mirror_generation.get(), 5);
}

#[test]
fn deny_the_fixture_joins_each_facts_row_with_its_own_mirror_generation() {
    let mut parts = fixture_parts();
    parts.principal_mirrors = f2_layout();
    assert_f2_order(&parts.principal_mirrors);
    parts.principal_facts = vec![
        (
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x51; 16]).unwrap(),
            local_user_active(0x11),
        ),
        (scope(0x11, 0x22), p50(), local_user_active(0x11)),
    ];
    let fx = crate::test_doubles::LbAdapterFixture::for_test(parts).unwrap();
    let a = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store: fx.store().unwrap(),
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    let bytes = run(a.lookup_credential(&lb(), &request(0x45, 7, AKID))).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    // DENY: 9 is the namespace's first row (M12), 13 the principal's first row in another namespace (M13)
    assert_eq!(ans.principal_mirror_generation.get(), 5);
}

#[test]
fn deny_a_key_outside_the_record_form_is_unknown_without_a_read() {
    let a = adapter();
    // lowercase is not the record form (NX + 18 base32): no record can be named, so nothing is read
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "nxaaaaaaaaaaaaaaaaaa"))),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
    assert_eq!(reads(&a), 0);
    // PRESERVE pair
    lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(reads(&a), 1);
}

#[test]
fn deny_a_malformed_request_before_any_lookup() {
    let a = adapter();
    let mut bad = request(0x45, 7, AKID);
    bad.truncate(bad.len() - 3);
    assert_eq!(code(lookup(&a, &lb(), &bad)), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(code(lookup(&a, &lb(), &[])), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(reads(&a), 0);
    // PRESERVE pair: the same adapter answers a well-formed request
    lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(reads(&a), 1);
}

#[test]
fn deny_a_lost_store_is_its_failure_class_never_unknown() {
    let mut m = store();
    m.set_down(true);
    let a = adapter_over(m);
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, AKID))),
        nv_stx_errors::md::MD_QUORUM_UNAVAILABLE
    );
}

/// What an error renders as on the wire, field for field: the SEAM-20 `ErrorStatus` (the only `ErrorStatus` a C2
/// refusal carries), its `Display` and its `Debug`. Two refusals with equal triples are indistinguishable to the lb.
fn wire_form(e: &NvStxError) -> (nv_stx_errors::map::rpc::ErrorStatus, String, String) {
    (e.to_status(), format!("{e}"), format!("{e:?}"))
}

/// The unknown key's refusal at endpoint 0x45, the reference every per-record fault must equal.
fn unknown_key_refusal(a: &Adapter) -> NvStxError {
    lookup(a, &lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")).expect_err("unknown")
}

/// (SEAM-14 0.29, F6) An Active, unexpired key of namespace A (credential 0x4A, unused elsewhere) that a fault test
/// plants beside its faulty record.
const HEALTHY_AKID: &str = "NXHHHHHHHHHHHHHHHHHH";

/// `store()` plus [`HEALTHY_AKID`]'s coupled rows.
fn store_with_a_healthy_key() -> MemPolicyStore {
    let mut m = store();
    let r = record(
        scope(0x11, 0x22),
        HEALTHY_AKID,
        0x4A,
        CredentialState::Active,
    );
    for (k, v) in credential_rows(&r).unwrap() {
        m.insert(k, v);
    }
    m
}

#[test]
fn deny_malformed_or_foreign_owned_credential_state_fails_closed() {
    // (SEAM-14 0.28, T8 site 2; ruled by nv-stx as SEAM-03 owner, 5 November 2026) a fault confined to one record now
    // answers exactly like an unknown key, never AUZ_DEPENDENCY_UNAVAILABLE: only an existing key can have such a
    // record, so a 503 here was an existence oracle. It still fails closed: the record is never used
    let _g = credential_callsite();
    let a_scope = scope(0x11, 0x22);
    let key = S3CredentialKey {
        access_key_id: AKID.as_bytes().to_vec(),
    }
    .encode_in(&a_scope)
    .unwrap();
    // (SEAM-14 0.29, F6) PRESERVE: an Active key in the same store as the faulty record derives the oracle's key after
    // the fault, on the same adapter, so a fault that poisoned the store or the adapter would show here
    let derives_after_the_fault = |a: &Adapter| {
        let bytes = lookup(a, &lb(), &request(0x45, 7, HEALTHY_AKID)).unwrap();
        let ans = wire::decode_credential_answer(&bytes, &a_scope.namespace).unwrap();
        assert_eq!(
            ans.k_signing.expose(),
            &*sigv4_signing_key(&secret(), DATE, REGION)
        );
        assert_eq!(
            ans.credential.id,
            CredentialId::from_bytes([0x4A; 16]).unwrap()
        );
    };
    // (1) a value that is not a value
    let mut m = store_with_a_healthy_key();
    m.insert(key.clone(), vec![0x4D, 0x44, 0x00]);
    let a = adapter_over(m);
    let malformed = lookup(&a, &lb(), &request(0x45, 7, AKID)).expect_err("malformed");
    assert_eq!(malformed.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(wire_form(&malformed), wire_form(&unknown_key_refusal(&a)));
    assert_eq!(a.integrity_alarm().faults(), 1, "the alarm counted it");
    // (0.29, F4) counted under its own reason only
    let alarm = a.integrity_alarm();
    assert_eq!(alarm.faults_for(IntegrityReason::Malformed), 1);
    assert_eq!(alarm.faults_for(IntegrityReason::ForeignOwner), 0);
    assert_eq!(alarm.faults_for(IntegrityReason::Aead), 0);
    derives_after_the_fault(&a);
    // (2) namespace B's record planted at namespace A's key: the owner stamp refuses it (INV-MD-05)
    let b_rec = record(scope(0x11, 0x23), AKID, 0x43, CredentialState::Active);
    let rows = credential_rows(&b_rec).unwrap();
    let mut m = store_with_a_healthy_key();
    m.insert(key, rows[0].1.clone());
    let a = adapter_over(m);
    let foreign = lookup(&a, &lb(), &request(0x45, 7, AKID)).expect_err("foreign-owned");
    assert_eq!(foreign.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(wire_form(&foreign), wire_form(&unknown_key_refusal(&a)));
    assert_eq!(a.integrity_alarm().faults(), 1);
    let alarm = a.integrity_alarm();
    assert_eq!(alarm.faults_for(IntegrityReason::ForeignOwner), 1);
    assert_eq!(alarm.faults_for(IntegrityReason::Malformed), 0);
    assert_eq!(alarm.faults_for(IntegrityReason::Aead), 0);
    // PRESERVE pair: another key of the same namespace in the same store keeps its own answer, and the untouched store
    // answers the planted key
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "NXRRRRRRRRRRRRRRRRRR"))),
        auz::AUZ_CREDENTIAL_REVOKED
    );
    derives_after_the_fault(&a);
    let healthy = adapter();
    lookup(&healthy, &lb(), &request(0x45, 7, AKID)).unwrap();
    assert_eq!(
        healthy.integrity_alarm().faults(),
        0,
        "no alarm without a fault"
    );
}

// --- part 2b: the sealed fixture and the #493 review follow-ups -----------------------------------------------------

/// A valid SEAM-03 0.25 namespace-authority stand-in with profile `[profile; 16]` (epoch 3, storage format 1, the
/// explicit none selection, read audit not required, storage provider profile generation 5).
fn stand_in(profile: u8) -> NamespaceAuthorityStandIn {
    NamespaceAuthorityStandIn {
        profile_id: NamespaceProfileId::from_bytes([profile; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
    }
}

/// A baseline `NamespaceSecurityProfile` (SEAM-02 §3.9) with profile `[profile; 16]` at version 2.
fn profile(profile: u8) -> NamespaceSecurityProfile {
    use nv_stx_types::profile::{
        AlgorithmCapabilities, EncryptionDefault, KeyProfileSelection, NamespaceDefaults,
        ProfileRef, ProviderAdmissions, SchemaVersion, TransportCapabilities,
    };
    NamespaceSecurityProfile {
        schema: SchemaVersion::V1_0,
        profile_id: NamespaceProfileId::from_bytes([profile; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        base_profile: ProfileRef {
            id: "trusted-infrastructure".parse().unwrap(),
            version: 1,
        },
        owner: scope(0x11, 0x22),
        trust_class: TrustClass::TrustedInfrastructure,
        policy_generation: PolicyGeneration::new(1).unwrap(),
        admitted_hardware: Default::default(),
        algorithms: AlgorithmCapabilities::default(),
        transport: TransportCapabilities {
            allowed: Default::default(),
            plaintext_rdma_permitted: false,
        },
        providers: ProviderAdmissions::default(),
        defaults: NamespaceDefaults {
            encryption: EncryptionDefault::None,
            compression: Selection::None,
            dedup: Selection::None,
        },
        key_profiles: KeyProfileSelection::None,
        required: Default::default(),
        extensions: Default::default(),
        metadata_value_protection: nv_stx_types::profile::MetadataValueProtection::None,
    }
}

fn from_profile(p: &NamespaceSecurityProfile) -> Result<NamespaceAuthorityStandIn, DomainError> {
    NamespaceAuthorityStandIn::from_profile(
        p,
        NamespaceEpoch::new(3).unwrap(),
        NonZeroU16::new(1).unwrap(),
        Selection::None,
        ReadAudit::NotRequired,
        ProviderProfileGeneration::new(5).unwrap(),
    )
}

/// SEAM-02 CT-DM-11 integration (INV-DM-11), the namespace authority the adapter answers. ALLOW: a baseline profile
/// yields the stand-in whose view carries the profile's own triple and passes the answer check. DENY: a confidential
/// profile, by class or by base profile, and an unknown base profile refuse; none becomes a baseline view.
#[test]
fn the_authority_view_takes_its_profile_from_an_admitted_profile() {
    let p = profile(0x0e);
    let s = from_profile(&p).unwrap();
    assert_eq!(s, stand_in(0x0e));
    let view = s.view(PolicyGeneration::new(4).unwrap());
    assert_eq!(view.check_shape(), Ok(()));
    assert_eq!((view.profile_id, view.profile_version, view.trust_class), {
        let r = p.reference();
        (r.profile_id, r.profile_version, r.trust_class)
    });
    // DENY
    let mut by_class = p.clone();
    by_class.trust_class = TrustClass::ConfidentialNamespace;
    let mut by_base = p.clone();
    by_base.base_profile.id = "confidential-namespace".parse().unwrap();
    let mut unknown = p.clone();
    unknown.base_profile.id = "made-up".parse().unwrap();
    assert_eq!(
        from_profile(&by_class),
        Err(DomainError::ProfileNotImplemented)
    );
    assert_eq!(
        from_profile(&by_base),
        Err(DomainError::ProfileNotImplemented)
    );
    assert_eq!(from_profile(&unknown), Err(DomainError::UnknownProfile));
}

/// The fixture's store plus namespace A's NsPolicy stripe 0 at `generation` (SEAM-03 0.25: every `ReadPolicyState`
/// reads it).
fn fixture_store_with_stripe0(
    fx: &crate::test_doubles::LbAdapterFixture,
    generation: u64,
) -> MemPolicyStore {
    let mut m = fx.store().unwrap();
    let a = scope(0x11, 0x22);
    let key = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&a)
    .unwrap();
    let value = crate::record_value::encode_owned(
        &a,
        &key,
        &PolicyStripe {
            policy_generation: generation,
        },
    )
    .unwrap();
    m.insert(key, value);
    m
}

fn fixture() -> crate::test_doubles::LbAdapterFixture {
    crate::test_doubles::LbAdapterFixture::for_test(fixture_parts()).unwrap()
}

/// The parts [`fixture`] is built from, for a test that changes one list.
fn fixture_parts() -> crate::test_doubles::FixtureParts {
    use crate::test_doubles::{FixtureCredential, FixtureParts};
    FixtureParts {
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
        principal_mirrors: vec![
            (
                scope(0x11, 0x22),
                PrincipalId::from_bytes([0x0F; 16]).unwrap(),
                9,
            ),
            // (SEAM-03 0.32) the credential's principal, whose mirror generation fences its facts
            (
                scope(0x11, 0x22),
                PrincipalId::from_bytes([0x50; 16]).unwrap(),
                4,
            ),
        ],
        principal_facts: vec![(
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x50; 16]).unwrap(),
            local_user_active(0x11),
        )],
        tenant_mirrors: vec![(scope(0x11, 0x22), 2)],
        namespace_owners: vec![(
            scope(0x11, 0x22),
            PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        )],
        namespace_authorities: vec![(scope(0x11, 0x22), stand_in(0x60))],
        token_root: vec![(
            1,
            crate::token_seal::RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        // storage node 0x5A is served by instance 0x5A at generation 3 (ResolveRead's holder stand-in)
        holders: vec![(NodeId::from_bytes([0x5A; 16]).unwrap(), holder())],
    }
}

/// The fixture's one storage instance (node 0x5A).
fn holder() -> nv_stx_types::topology::InstanceRef {
    nv_stx_types::topology::InstanceRef {
        id: nv_stx_types::id::InstanceId::from_bytes([0x5A; 16]).unwrap(),
        generation: nv_stx_types::generation::InstanceGeneration::new(3).unwrap(),
    }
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
            principal_facts: vec![],
            tenant_mirrors: vec![],
            namespace_owners: vec![],
            namespace_authorities: vec![],
            token_root: ring,
            token_root_active: active,
            cluster: fx.cluster(),
            holders: vec![],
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
    let a = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store: fx.store().unwrap(),
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    // PRESERVE: the assigned LB gets the fixture credential's real date-scoped key, read from its stored 0x08 record
    let bytes = run(a.lookup_credential(&lb(), &request(0x45, 7, AKID))).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    // (SEAM-03 0.32) and the fixture's facts for its principal, with that principal's mirror generation (4), not the
    // namespace's first mirror row (0x0F at 9)
    assert_eq!(
        (
            ans.principal_kind,
            ans.principal_home,
            ans.membership,
            ans.principal_mirror_generation.get()
        ),
        (
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(scope(0x11, 0x22).tenant),
            MembershipFact::Active,
            4
        )
    );
    // DENY: an unassigned LB, a stale endpoint generation, an unknown key
    let refused = |p: &ServiceInstanceRef, r: Vec<u8>| {
        run(a.lookup_credential(p, &r)).expect_err("refused").code()
    };
    assert_eq!(
        refused(&peer(0x4D, ServiceRole::Lb), request(0x45, 7, AKID)),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    assert_eq!(
        refused(&lb(), request(0x45, 6, AKID)),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    assert_eq!(
        refused(&lb(), request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ")),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
}

#[test]
fn serve_meta_dispatches_the_served_methods_and_refuses_the_rest_before_any_read() {
    let fx = fixture();
    let a = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store: fixture_store_with_stripe0(&fx, 4),
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    // PRESERVE: method 4 answers exactly what lookup_credential answers (the key itself compared)
    let req = request(0x45, 7, AKID);
    let via = run(a.serve_meta(&lb(), method::LOOKUP_CREDENTIAL, &req)).unwrap();
    let ans = wire::decode_credential_answer(&via, &scope(0x11, 0x22).namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    // PRESERVE: method 8 answers exactly what read_policy_state answers
    let rps = wire::encode_read_policy_state(&nv_stx_metadata::lb_adapter::ReadPolicyState {
        endpoint: endpoint(0x45),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        guard_keys: vec![PolicyGuardKey::TenantMirror],
        bucket: None,
        folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
        version_id: None,
    })
    .unwrap();
    let direct = run(a.read_policy_state(&lb(), &rps)).unwrap();
    let dispatched = run(a.serve_meta(&lb(), method::READ_POLICY_STATE, &rps)).unwrap();
    assert_eq!(&*dispatched, direct.as_slice());
    let before = a.ports().store.snapshots();
    // DENY: the C2 methods outside the skeleton subset (OD-MD-29 (a)), refused before any read (0.22: method 1,
    // ResolveRead, is served; resolve_read_* tests cover its dispatch; SEAM-21 slice 1: method 6, LookupLimits, is
    // served below; S4.21 5b-2: method 15, OwnMeterProducer, on an adapter without meter ports like method 7)
    for m in [2, 3, 7, 9, 15] {
        match run(a.serve_meta(&lb(), m, &req)) {
            Err(ServeMetaError::Failed(e)) => {
                assert_eq!(e.code(), err::ERR_FEATURE_DISABLED, "{m}")
            }
            other => panic!("method {m}: {other:?}"),
        }
    }
    // methods 6 (LookupLimits, SEAM-21 slice 1), 10 (ListObjects, XO ruling R1) and 11 (ListBuckets, bucket ops PR2a)
    // are served: a body of another method is their malformed request, before any read
    for m in [6, 10, 11] {
        match run(a.serve_meta(&lb(), m, &req)) {
            Err(ServeMetaError::Failed(e)) => {
                assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE, "{m}")
            }
            other => panic!("method {m}: {other:?}"),
        }
    }
    // methods 12 and 13 (the pilot multipart listings) are served the same way
    for m in [12, 13] {
        match run(a.serve_meta(&lb(), m, &req)) {
            Err(ServeMetaError::Failed(e)) => assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE),
            other => panic!("method {m}: {other:?}"),
        }
    }
    // DENY: reserved ID 5 and IDs that are not C2 methods are SEAM-08's METHOD_UNSUPPORTED, never a SEAM-20 code (14
    // is S6.23 M5a's bed-only ReadClusterMembership, which this adapter does not serve; 16 is the next free ID since
    // S4.21 5b-2 took 15)
    for m in [0, 5, 14, 16, u16::MAX] {
        assert!(
            matches!(
                run(a.serve_meta(&lb(), m, &req)),
                Err(ServeMetaError::MethodUnsupported)
            ),
            "{m}"
        );
    }
    assert_eq!(
        a.ports().store.snapshots(),
        before,
        "no refused method read the store"
    );
}

/// S6.23 M9-1, the SEAM-03 owner's D3-a condition 2 as amended to (i) (nv-stx, 16 Nov 2026). The member methods of
/// families `0x21` (MemberLease) and `0x22` (ClusterMembership) became product API, and they take no request scope.
/// DENY pin: sweeping every method ID, the scoped dispatch answers only the closed C2 set below, and none of those
/// methods reads or writes `0x21`/`0x22`. Every other ID is METHOD_UNSUPPORTED before any read. A new method has to
/// be added here deliberately, and that is where its families get checked. Product builds only: the bed-only
/// ReadClusterMembership relay (S6.23 M5a) is outside this pin.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn s623_m9_scoped_dispatch_reaches_no_member_family() {
    let fx = fixture();
    let a = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store: fixture_store_with_stripe0(&fx, 4),
        guards: &fx,
        opener: &fx,
        clock: &fx,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    // The closed C2 set. None of these touches 0x21 or 0x22:
    // - 1 ResolveRead, 10 ListObjects, 12 ListUploads and 13 ListParts read namespace families.
    // - 4 LookupCredential, 6 LookupLimits, 8 ReadPolicyState and 11 ListBuckets read the credential, limit, policy
    //   and bucket families.
    // - 2, 3, 7 and 9 are refused before any read.
    // - 15 OwnMeterProducer (S4.21 5b-2) reads ServiceAssignment 0x0E and reads and writes TelemetryAssignment 0x11
    //   only; on this adapter (no meter ports) it is refused before any read.
    let known: [u16; 13] = [1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 15];
    let req = request(0x45, 7, AKID);
    let before = a.ports().store.snapshots();
    let mut answered = Vec::new();
    for m in 0..=u16::MAX {
        if known.contains(&m) {
            continue;
        }
        if !matches!(
            run(a.serve_meta(&lb(), m, &req)),
            Err(ServeMetaError::MethodUnsupported)
        ) {
            answered.push(m);
        }
    }
    assert!(
        answered.is_empty(),
        "methods outside the pinned C2 set: {answered:?}"
    );
    assert_eq!(
        a.ports().store.snapshots(),
        before,
        "no unsupported method read the store"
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
        principal_kind: PrincipalKind::LocalUser,
        principal_home: PrincipalHome::Tenant(scope(0x11, 0x22).tenant),
        membership: MembershipFact::Active,
        principal_mirror_generation: NonZeroU64::new(4).unwrap(),
    };
    assert_eq!(
        super::encode_answer(&bad).expect_err("refused").code(),
        err::ERR_INTERNAL
    );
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
fn follow_up_foreign_owned_credential_state_is_recorded_without_the_key() {
    // namespace B's record planted at namespace A's key (an invariant break): refused and recorded with IDs and the
    // reason only (nv-stx3's interim SEAM-18 field set, 5 November 2026), never the access key ID or a secret byte.
    // (SEAM-14 0.28, T8 site 2) the answer is the unknown key's, no longer AUZ_DEPENDENCY_UNAVAILABLE
    let _g = credential_callsite();
    let key = S3CredentialKey {
        access_key_id: AKID.as_bytes().to_vec(),
    }
    .encode_in(&scope(0x11, 0x22))
    .unwrap();
    let foreign = credential_rows(&record(
        scope(0x11, 0x23),
        AKID,
        0x43,
        CredentialState::Active,
    ))
    .unwrap();
    let mut m = store();
    m.insert(key.clone(), foreign[0].1.clone());
    let a = adapter_over(m);
    let log = std::sync::Arc::new(ErrorLog::default());
    let r = tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        lookup(&a, &lb(), &request(0x45, 7, AKID))
    });
    assert_eq!(code(r), auz::AUZ_CREDENTIAL_UNKNOWN);
    let events = log.0.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let e = &events[0];
    // (SEAM-14 0.29, F3) the operator-only locator, SEAM-18 0.16's record_fingerprint: the first 8 bytes of SHA-256
    // over the stored 0x08 key bytes. Second source for the key bytes (so a shared builder fault cannot hide): SEAM-03
    // §3.4's layout, 01 30 ‖ tenant ‖ namespace ‖ family 08 ‖ esc(akid), where esc of a key with no 0x00 is the key
    // then 00 01
    let mut layout = vec![0x01, 0x30];
    layout.extend_from_slice(&[0x11; 16]);
    layout.extend_from_slice(&[0x22; 16]);
    layout.push(0x08);
    layout.extend_from_slice(AKID.as_bytes());
    layout.extend_from_slice(&[0x00, 0x01]);
    assert_eq!(key, layout, "the stored key's bytes");
    // the oracle is aws-lc-rs's SHA-256 here, never the adapter's helper
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &layout);
    let want: String = digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(want.len(), 16);
    assert!(
        e.contains(&format!("record_fingerprint=\"{want}\";")),
        "{e}"
    );
    // never the access key ID's own hash prefix either
    let akid_digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, AKID.as_bytes());
    let akid_hex: String = akid_digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!e.contains(&akid_hex), "{e}");
    assert_eq!(
        a.integrity_alarm()
            .faults_for(IntegrityReason::ForeignOwner),
        1
    );
    assert!(e.contains("faults=1;"), "{e}");
    assert!(
        e.contains("reason=\"foreign_owner\"")
            && e.contains("tenant_id=")
            && e.contains("namespace_id=")
            // the record did not decode: its credential ID and generation are absent, never guessed
            && !e.contains("credential_id")
            && !e.contains("credential_generation"),
        "{e}"
    );
    assert!(!e.contains(AKID) && !e.contains("NXAAAA"), "{e}");
    // the secret's text form never reaches the record either
    let text = nv_stx_auth::s3cred::secret_text(&secret());
    assert!(!e.contains(core::str::from_utf8(&text[..]).unwrap()), "{e}");
}

#[test]
fn follow_up_signing_key_from_bytes_copies_exactly() {
    let src = zeroize::Zeroizing::new([0x2a; 32]);
    let k = SigningKey::from_bytes(&src);
    assert_eq!(k.expose(), &*src);
    // the source stays with its owner (here a Zeroizing, wiped when it drops)
    assert_eq!(src[0], 0x2a);
}

// --- SEAM-14 0.28: the ring outage (OD-AUZ-29 (r2)) and the per-record integrity faults (T7, T8) ----------------------

/// The adapter over `store` with the `s3-credential-seal` ring `members` (empty: no ring held).
fn adapter_with_ring(store: MemPolicyStore, members: Vec<(u32, [u8; 32])>) -> Adapter {
    LbAdapter::new(AdapterPorts {
        endpoints: Endpoints,
        assignments: Assignments,
        store,
        // (SEAM-03 0.32) the default stand-in of adapter_over, so a held ring's active key still derives and answers
        guards: facts_a(),
        opener: RingSecretOpener::new(
            members
                .into_iter()
                .map(|(id, k)| (id, zeroize::Zeroizing::new(k))),
        )
        .unwrap(),
        clock: FixedClock(date_start_ms(DATE).unwrap() + 3_600_000),
        ring: (),
        holders: (),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
    })
}

#[test]
fn lookup_credential_without_a_ring_answers_every_key_alike_before_any_read() {
    // DENY: no s3-credential-seal ring held (RingSecretOpener::new([]), a storage restart before re-delivery): an
    // active, a revoked, an unknown and a malformed key ID answer the same AUZ_DEPENDENCY_UNAVAILABLE, and the store
    // opened no snapshot (the host gate precedes read_credential; derive's own step 3a alone would still read)
    // (0.29) it reaches the outage warn callsite, so it takes the callsite lock with the transition test below
    let _g = credential_callsite();
    let a = adapter_with_ring(store(), vec![]);
    let keys = [
        AKID,
        "NXRRRRRRRRRRRRRRRRRR",
        "NXZZZZZZZZZZZZZZZZZZ",
        "nxaaaaaaaaaaaaaaaaaa",
    ];
    let refusals: Vec<NvStxError> = keys
        .iter()
        .map(|k| lookup(&a, &lb(), &request(0x45, 7, k)).expect_err("no ring"))
        .collect();
    for (k, e) in keys.iter().zip(&refusals) {
        assert_eq!(e.code(), auz::AUZ_DEPENDENCY_UNAVAILABLE, "{k}");
        assert_eq!(wire_form(e), wire_form(&refusals[0]), "{k}: one answer");
    }
    assert_eq!(reads(&a), 0, "no snapshot: nothing was read for any key");
    assert_eq!(
        a.integrity_alarm().faults(),
        0,
        "an outage is not an integrity fault"
    );
    // the acceptance rule still answers first: an unassigned member is refused as before, not with the outage answer
    assert_eq!(
        code(lookup(
            &a,
            &peer(0x4D, ServiceRole::Lb),
            &request(0x45, 7, AKID)
        )),
        auz::AUZ_SERVICE_NOT_ASSIGNED
    );
    // PRESERVE: the same store with the one-member ring keeps every key's own answer
    let a = adapter_with_ring(store(), vec![(1, RING_KEY)]);
    let bytes = lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "NXZZZZZZZZZZZZZZZZZZ"))),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "NXRRRRRRRRRRRRRRRRRR"))),
        auz::AUZ_CREDENTIAL_REVOKED
    );
    assert_eq!(
        code(lookup(&a, &lb(), &request(0x45, 7, "nxaaaaaaaaaaaaaaaaaa"))),
        auz::AUZ_CREDENTIAL_UNKNOWN
    );
}

/// A test-only subscriber recording every WARN event's fields as text (the outage transition warn).
#[derive(Default)]
struct WarnLog(std::sync::Mutex<Vec<String>>);

impl tracing::Subscriber for WarnLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::WARN {
            let mut f = Fields(String::new());
            e.record(&mut f);
            self.0.lock().unwrap().push(f.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A ring holder the test can drop and re-deliver: `holds_ring` reads `held`, `open` forwards to the one-member ring
/// (the trait has no default for `holds_ring`, so nothing here can fail open by omission).
struct Toggle {
    held: core::sync::atomic::AtomicBool,
    inner: RingSecretOpener,
}

impl SecretOpener for Toggle {
    fn holds_ring(&self, _scope: NamespaceScope) -> bool {
        self.held.load(Ordering::SeqCst)
    }
    fn open(
        &self,
        scope: NamespaceScope,
        credential_id: CredentialId,
        sealed: &SealedSecret,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, AuthError> {
        self.inner.open(scope, credential_id, sealed)
    }
}

type ToggleAdapter =
    LbAdapter<Endpoints, Assignments, MemPolicyStore, Facts, Toggle, FixedClock, (), ()>;

fn toggle_adapter() -> ToggleAdapter {
    LbAdapter::new(AdapterPorts {
        endpoints: Endpoints,
        assignments: Assignments,
        store: store(),
        // the principal facts stand-in of adapter_over, so a held step still answers after derive
        guards: facts_a(),
        opener: Toggle {
            held: core::sync::atomic::AtomicBool::new(true),
            inner: RingSecretOpener::new([(1, zeroize::Zeroizing::new(RING_KEY))]).unwrap(),
        },
        clock: FixedClock(date_start_ms(DATE).unwrap() + 3_600_000),
        ring: (),
        holders: (),
        cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
    })
}

/// Runs one `LookupCredential` per step with the ring held (`true`) or not (`false`), and returns the WARN events.
/// Every not-held step answers 503 and every held step derives the oracle's key.
fn ring_outage_warns(steps: &[bool]) -> Vec<String> {
    let a = toggle_adapter();
    let log = std::sync::Arc::new(WarnLog::default());
    tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        for (i, held) in steps.iter().enumerate() {
            a.ports().opener.held.store(*held, Ordering::SeqCst);
            let r = run(a.lookup_credential(&lb(), &request(0x45, 7, AKID)));
            if *held {
                let bytes = r.unwrap_or_else(|e| panic!("step {i}: held ring refused: {e}"));
                let ans =
                    wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
                assert_eq!(
                    ans.k_signing.expose(),
                    &*sigv4_signing_key(&secret(), DATE, REGION),
                    "step {i}"
                );
            } else {
                assert_eq!(
                    code(r),
                    auz::AUZ_DEPENDENCY_UNAVAILABLE,
                    "step {i}: no ring held"
                );
            }
        }
    });
    log.0.lock().unwrap().clone()
}

#[test]
fn the_ring_outage_warns_once_per_transition_into_the_no_ring_state() {
    // (SEAM-14 0.29, F7) the host gate's flag: held → missing → missing → held → missing → missing is two transitions
    // into the no-ring state, so exactly two warns, never one per refused request and never one per outage only
    let _g = credential_callsite();
    let events = ring_outage_warns(&[true, false, false, true, false, false]);
    assert_eq!(events.len(), 2, "{events:?}");
    for e in &events {
        assert!(e.contains("reason=\"ring_not_held\""), "{e}");
        assert!(!e.contains(AKID), "{e}");
    }
    // PRESERVE: a ring held throughout writes no warn at all
    let events = ring_outage_warns(&[true, true, true]);
    assert!(events.is_empty(), "{events:?}");
}

/// A store holding, besides `store()`'s keys, an active credential of namespace A whose sealed tag is flipped.
const CORRUPT_AKID: &str = "NXCCCCCCCCCCCCCCCCCC";

fn store_with_a_corrupt_record() -> MemPolicyStore {
    let mut m = store();
    let mut r = record(
        scope(0x11, 0x22),
        CORRUPT_AKID,
        0x49,
        CredentialState::Active,
    );
    r.sealed_secret.tag[0] ^= 1;
    for (k, v) in credential_rows(&r).unwrap() {
        m.insert(k, v);
    }
    m
}

#[test]
fn lookup_credential_a_corrupt_sealed_record_answers_like_an_unknown_key_and_alarms_once() {
    let _g = credential_callsite();
    let a = adapter_over(store_with_a_corrupt_record());
    let log = std::sync::Arc::new(ErrorLog::default());
    let (first, second, unknown) =
        tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
            tracing::callsite::rebuild_interest_cache();
            (
                lookup(&a, &lb(), &request(0x45, 7, CORRUPT_AKID)).expect_err("corrupt"),
                lookup(&a, &lb(), &request(0x45, 7, CORRUPT_AKID)).expect_err("corrupt again"),
                unknown_key_refusal(&a),
            )
        });
    // DENY: the held ring's member does not open the record; the answer equals an unknown key's, field for field
    assert_eq!(first.code(), auz::AUZ_CREDENTIAL_UNKNOWN);
    assert_eq!(wire_form(&first), wire_form(&unknown));
    assert_eq!(wire_form(&second), wire_form(&unknown));
    // PRESERVE: the alarm fired exactly once for two faults on one record, and the counter saw both
    let events = log.0.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(a.integrity_alarm().faults(), 2);
    // (SEAM-14 0.29, F4) both counted under aead, and only there
    let alarm = a.integrity_alarm();
    assert_eq!(alarm.faults_for(IntegrityReason::Aead), 2);
    assert_eq!(alarm.faults_for(IntegrityReason::Malformed), 0);
    assert_eq!(alarm.faults_for(IntegrityReason::ForeignOwner), 0);
    let e = &events[0];
    let cid = CredentialId::from_bytes([0x49; 16]).unwrap();
    assert!(
        e.contains("reason=\"aead\"")
            && e.contains(&format!("credential_id={cid:?}"))
            && e.contains("credential_generation=")
            && e.contains("tenant_id=")
            && e.contains("namespace_id=")
            && e.contains("faults=1;")
            // (0.29) a record that decoded is located by its IDs; the fingerprint is the undecoded record's locator
            && !e.contains("record_fingerprint"),
        "{e}"
    );
    // never the access key ID, the secret, or the sealed bytes
    assert!(!e.contains(CORRUPT_AKID) && !e.contains("NXCCCC"), "{e}");
    let text = nv_stx_auth::s3cred::secret_text(&secret());
    assert!(!e.contains(core::str::from_utf8(&text[..]).unwrap()), "{e}");
    drop(events);
    // PRESERVE: a healthy key in the same namespace of the same store still derives
    let bytes = lookup(&a, &lb(), &request(0x45, 7, AKID)).unwrap();
    let ans = wire::decode_credential_answer(&bytes, &scope(0x11, 0x22).namespace).unwrap();
    assert_eq!(
        ans.k_signing.expose(),
        &*sigv4_signing_key(&secret(), DATE, REGION)
    );
    assert_eq!(a.integrity_alarm().faults(), 2);
}

#[test]
fn the_integrity_alarm_deduplicates_per_record_and_a_new_key_after_the_cap_still_alarms() {
    let _g = credential_callsite();
    let alarm = IntegrityAlarm::default();
    let s = scope(0x11, 0x22);
    let generation = CredentialGeneration::new(3).unwrap();
    let cid = |i: usize| {
        let mut b = [0x01; 16];
        b[..8].copy_from_slice(&(i as u64).to_be_bytes());
        CredentialId::from_bytes(b).unwrap()
    };
    let raise = |i: usize| {
        alarm.raise(
            AlarmKey::Credential(cid(i), generation, IntegrityReason::Aead),
            &s,
        )
    };
    let log = std::sync::Arc::new(ErrorLog::default());
    let events = |log: &ErrorLog| log.0.lock().unwrap().len();
    tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        // fill the set exactly: every first sight alarms, a repeat does not
        for i in 0..INTEGRITY_ALARM_KEYS {
            raise(i);
        }
        assert_eq!(events(&log), INTEGRITY_ALARM_KEYS);
        raise(INTEGRITY_ALARM_KEYS - 1);
        assert_eq!(events(&log), INTEGRITY_ALARM_KEYS, "a repeat is suppressed");
        // DENY of silence: a key never seen before, with the set full, still alarms
        raise(INTEGRITY_ALARM_KEYS);
        assert_eq!(
            events(&log),
            INTEGRITY_ALARM_KEYS + 1,
            "a new key is never suppressed"
        );
        // the least recently seen key (0) was evicted for it, so it may repeat; key 1 is still held
        raise(1);
        assert_eq!(events(&log), INTEGRITY_ALARM_KEYS + 1);
        raise(0);
        assert_eq!(
            events(&log),
            INTEGRITY_ALARM_KEYS + 2,
            "an evicted key may repeat"
        );
        // another generation of a held credential is another record
        alarm.raise(
            AlarmKey::Credential(
                cid(1),
                CredentialGeneration::new(4).unwrap(),
                IntegrityReason::Aead,
            ),
            &s,
        );
        assert_eq!(events(&log), INTEGRITY_ALARM_KEYS + 3);
        // the alarm never waits: while another fault holds the set, a held key's repeat is emitted (a possible repeat
        // event), not blocked on and not lost
        let held = alarm.seen.lock().unwrap();
        raise(1);
        drop(held);
        assert_eq!(
            events(&log),
            INTEGRITY_ALARM_KEYS + 4,
            "emitted, not waited on"
        );
    });
    // every fault was counted, deduplicated or not
    assert_eq!(alarm.faults(), INTEGRITY_ALARM_KEYS as u64 + 6);
    assert_eq!(
        alarm.faults_for(IntegrityReason::Aead),
        INTEGRITY_ALARM_KEYS as u64 + 6
    );
}

#[test]
fn the_integrity_alarm_keys_on_record_and_reason_so_a_second_reason_still_alarms() {
    // (SEAM-14 0.29, F2) one stored key faulting first as malformed, then as foreign-owned: two events, never one
    // suppressing the other; per-reason counters (F4)
    let _g = credential_callsite();
    let alarm = IntegrityAlarm::default();
    let s = scope(0x11, 0x22);
    let stored = |r| AlarmKey::StoredKey(s, AKID.as_bytes().to_vec(), r);
    // DENY of suppression, at the set: two keys differing only in reason are both first sights
    let probe = IntegrityAlarm::default();
    assert!(probe.first_sight(&stored(IntegrityReason::Malformed)));
    assert!(probe.first_sight(&stored(IntegrityReason::ForeignOwner)));
    let cid = CredentialId::from_bytes([0x49; 16]).unwrap();
    let generation = CredentialGeneration::new(3).unwrap();
    assert!(probe.first_sight(&AlarmKey::Credential(
        cid,
        generation,
        IntegrityReason::Aead
    )));
    assert!(probe.first_sight(&AlarmKey::Credential(
        cid,
        generation,
        IntegrityReason::Malformed
    )));
    // PRESERVE: the same (record, reason) is still suppressed
    assert!(!probe.first_sight(&stored(IntegrityReason::Malformed)));
    let log = std::sync::Arc::new(ErrorLog::default());
    tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        alarm.raise(stored(IntegrityReason::Malformed), &s);
        alarm.raise(stored(IntegrityReason::ForeignOwner), &s);
    });
    {
        let events = log.0.lock().unwrap();
        assert_eq!(events.len(), 2, "{events:?}");
        assert!(events[0].contains("reason=\"malformed\""), "{}", events[0]);
        assert!(
            events[1].contains("reason=\"foreign_owner\""),
            "{}",
            events[1]
        );
        // each event logs its own reason's count
        for e in events.iter() {
            assert!(e.contains("faults=1;"), "{e}");
            assert!(e.contains("record_fingerprint="), "{e}");
        }
    }
    assert_eq!(alarm.faults_for(IntegrityReason::Malformed), 1);
    assert_eq!(alarm.faults_for(IntegrityReason::ForeignOwner), 1);
    assert_eq!(alarm.faults_for(IntegrityReason::Aead), 0);
    assert_eq!(alarm.faults(), 2);
    // PRESERVE: a repeat of either is suppressed and only counted
    tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        tracing::callsite::rebuild_interest_cache();
        alarm.raise(stored(IntegrityReason::Malformed), &s);
    });
    assert_eq!(log.0.lock().unwrap().len(), 2);
    assert_eq!(alarm.faults_for(IntegrityReason::Malformed), 2);
    assert_eq!(alarm.faults(), 3);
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
        /// Every key any snapshot read, in order (0.25: proves NsPolicy stripe 0 is read once per call).
        reads: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        /// D37: store round trips, as TiKV makes them: one per `get`, one per `get_many` batch (`batch_lens`).
        trips: Arc<AtomicUsize>,
    }

    struct MemSnap(
        BTreeMap<Vec<u8>, Vec<u8>>,
        Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        Arc<AtomicUsize>,
    );

    impl PolicySnapshot for MemSnap {
        async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
            self.1.lock().unwrap().push(key.clone());
            self.2.fetch_add(1, Ordering::SeqCst);
            Ok(self.0.get(&key).cloned())
        }

        async fn get_many(
            &mut self,
            keys: Vec<Vec<u8>>,
            max_value_len: usize,
        ) -> Result<Vec<Option<Vec<u8>>>, MdError> {
            self.2.fetch_add(
                crate::authority::batch_lens(&keys, max_value_len).len(),
                Ordering::SeqCst,
            );
            self.1.lock().unwrap().extend(keys.iter().cloned());
            Ok(keys.iter().map(|k| self.0.get(k).cloned()).collect())
        }

        async fn scan(
            &mut self,
            start: Vec<u8>,
            end: Vec<u8>,
            limit: u32,
        ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
            Ok(crate::test_doubles::mem_scan(&self.0, start, end, limit))
        }
    }

    impl PolicyStateStore for &Mem {
        type Snapshot = MemSnap;
        async fn snapshot(&self) -> Result<MemSnap, MdError> {
            self.snapshots.fetch_add(1, Ordering::SeqCst);
            if self.down {
                return Err(NvStxError::builder(nv_stx_errors::md::MD_QUORUM_UNAVAILABLE).build());
            }
            Ok(MemSnap(
                self.map.clone(),
                self.reads.clone(),
                self.trips.clone(),
            ))
        }
    }

    impl Mem {
        /// How many times a snapshot read `key`.
        fn reads_of(&self, key: &[u8]) -> usize {
            self.reads
                .lock()
                .unwrap()
                .iter()
                .filter(|k| k.as_slice() == key)
                .count()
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
                provider_attachment: Vec::new(),
                folders_ever: false,
                require_whole_sha256: false,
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
        // 0.21: the credential's real 0x08 record (generation 3), coupled with the 0x45 row above (R18)
        m.put(
            ns(NS_A),
            S3CredentialKey {
                access_key_id: AKID.as_bytes().to_vec(),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
            &crate::record_value::credential_body(&record(
                ns(NS_A),
                AKID,
                0x43,
                CredentialState::Active,
            )),
        );
        m
    }

    /// Test stand-ins: principal 0x0F's mirror at 9, the tenant mirror at 2, all in A only (since 0.21 the credential
    /// generation is the stored record's).
    struct Stand {
        tenant: bool,
    }

    impl crate::lb_adapter::seal::Sealed for &Stand {}

    impl GuardStandIns for &Stand {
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
        // 0.25: A's view has profile 0x60, B's 0x61 (each namespace its own; any other none)
        fn namespace_authority(&self, s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
            if *s == ns(NS_A) {
                Some(stand_in(0x60))
            } else if *s == ns(NS_B) {
                Some(stand_in(0x61))
            } else {
                None
            }
        }
    }

    /// `Stand` with a replaced namespace-authority stand-in (0.25): `None` holds no view for any namespace.
    struct WithView<'a>(&'a Stand, Option<NamespaceAuthorityStandIn>);

    impl crate::lb_adapter::seal::Sealed for &WithView<'_> {}

    impl GuardStandIns for &WithView<'_> {
        fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
            self.0.principal_mirror(s, p)
        }
        fn tenant_mirror(&self, s: &NamespaceScope) -> Option<NonZeroU64> {
            self.0.tenant_mirror(s)
        }
        fn namespace_owner(&self, s: &NamespaceScope) -> Option<PrincipalId> {
            self.0.namespace_owner(s)
        }
        fn namespace_authority(&self, _: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
            self.1.clone()
        }
    }

    /// LB node 0x4C is assigned to both namespaces (B needs an assigned member to reach its own reads).
    #[derive(Clone, Copy)]
    struct Both;

    impl ServiceAssignments for Both {
        fn is_assigned(&self, p: &ServiceInstanceRef, s: &NamespaceScope) -> bool {
            p.node.as_bytes()[0] == 0x4C && (*s == ns(NS_A) || *s == ns(NS_B))
        }
    }

    /// The endpoint directory and assignments a call's adapter is built over (with the store and stand-ins it reads).
    fn adapter_both() -> (Endpoints, Both) {
        (Endpoints, Both)
    }

    /// One `read_policy_state` over an adapter bound to `ports.0`, `ports.1`, `m` and `stand`.
    fn raw<E: EndpointDirectory + Copy, S: ServiceAssignments + Copy, G: GuardStandIns>(
        ports: &(E, S),
        m: &Mem,
        stand: G,
        p: &ServiceInstanceRef,
        bytes: &[u8],
    ) -> Result<Vec<u8>, NvStxError> {
        let a = LbAdapter::new(AdapterPorts {
            endpoints: ports.0,
            assignments: ports.1,
            store: m,
            guards: stand,
            opener: (),
            clock: (),
            ring: (),
            holders: (),
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        });
        run(a.read_policy_state(p, bytes))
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
            folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
            version_id: None,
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

    fn call<E: EndpointDirectory + Copy, S: ServiceAssignments + Copy, G: GuardStandIns>(
        a: &(E, S),
        m: &Mem,
        stand: G,
        p: &ServiceInstanceRef,
        r: &ReadPolicyState,
    ) -> Result<PolicyStateAnswer, nv_stx_errors::ErrorCode> {
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(r).unwrap();
        raw(a, m, stand, p, &bytes)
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

    /// S3.3 task 6 (answer field 16): the answered bucket's binding-set head row, read in the answer's snapshot and still
    /// in its two batch round trips (the head key rides round 2 with the bucket record); a bucket with no head row, and
    /// a request naming no bucket, answer 0.
    #[test]
    fn s33_policy_state_answers_the_buckets_binding_set_generation() {
        use nv_stx_metadata::authority::PluginBindingKey;
        use nv_stx_metadata::records::plugin_binding::BindingSetHead;
        let mut m = seeded();
        let r = req(0x45, 7, all_kinds(), Some(b"photos"));
        let none = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(none.binding_set_generation, 0, "no head row");
        let s = ns(NS_A);
        m.put(
            s,
            PluginBindingKey::head(bucket(PHOTOS))
                .encode_in(&s)
                .unwrap(),
            &BindingSetHead {
                binding_set_generation: 5,
            },
        );
        m.trips.store(0, Ordering::SeqCst);
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(a.binding_set_generation, 5, "the stored head row");
        assert_eq!(
            m.trips.load(Ordering::SeqCst),
            2,
            "no extra round trip for field 16"
        );
        let no_bucket = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
        let a = call(
            &adapter_both(),
            &m,
            &Stand { tenant: true },
            &lb(),
            &no_bucket,
        )
        .unwrap();
        assert_eq!(a.binding_set_generation, 0, "no answered bucket");
    }

    /// D37: every guard kind and the owned bucket are answered in 2 store round trips (round 1 the keys known up
    /// front, round 2 the records they name), where the serial reads took one round trip per key. The prefetch lives
    /// for one call on one snapshot: a policy change between two calls is read, never served from an earlier call, and
    /// a deny is unchanged with it on (a credential guard whose index is gone is still the concealed
    /// `MD_GUARD_KEY_UNKNOWN`, and a bucket whose catalog entry is gone is still no bucket).
    #[test]
    fn d37_policy_state_takes_two_round_trips_and_a_deny_is_unchanged() {
        let mut m = seeded();
        let r = req(0x45, 7, all_kinds(), Some(b"photos"));
        let first = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        let serial_reads = m.reads.lock().unwrap().len();
        assert_eq!(
            m.trips.load(Ordering::SeqCst),
            2,
            "two batch rounds, not {serial_reads} serial reads"
        );
        assert!(
            serial_reads >= 8,
            "the answer reads {serial_reads} distinct records"
        );
        assert_eq!(first.guards[1], (all_kinds()[1].clone(), present(7)));

        // a policy change between two calls is read by the second (no prefetch outlives its call)
        seed_bucket(&mut m, NS_A, b"photos", PHOTOS, 8, Some(POLICY));
        let second = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(second.guards[1], (all_kinds()[1].clone(), present(8)));
        assert_eq!(second.bucket_policy.unwrap().generation.get(), 8);

        // DENY unchanged: the credential's index gone is the concealed unknown-guard refusal
        let index = S3CredentialByIdKey {
            credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
        }
        .encode_in(&ns(NS_A))
        .unwrap();
        let mut gone = seeded();
        gone.map.remove(&index);
        assert_eq!(
            call(&adapter_both(), &gone, &Stand { tenant: true }, &lb(), &r),
            Err(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN)
        );
        // and a bucket whose catalog entry is gone answers no bucket, never a prefetched one
        let name = BucketNameKey {
            name: b"photos".to_vec(),
        }
        .encode_in(&ns(NS_A))
        .unwrap();
        let mut unnamed = seeded();
        unnamed.map.remove(&name);
        let no_bucket = req(
            0x45,
            7,
            vec![PolicyGuardKey::NsPolicy { stripe: 3 }],
            Some(b"photos"),
        );
        let a = call(
            &adapter_both(),
            &unnamed,
            &Stand { tenant: true },
            &lb(),
            &no_bucket,
        )
        .unwrap();
        assert_eq!(
            (a.bucket, a.bucket_policy, a.bucket_owner),
            (None, None, None)
        );
    }

    // --- S4.7: the folder half of ReadPolicyState (SEAM-03 §3.16 fields 6, 8, 9, 10; BucketRecord tag 11) -----------

    /// The SID S-1-5-21-1-2-3-`rid` in MS-DTYP binary form.
    fn account_sid(rid: u32) -> Vec<u8> {
        let mut s = vec![1, 4, 0, 0, 0, 0, 0, 5];
        for sub in [21u32, 1, 2, rid] {
            s.extend_from_slice(&sub.to_le_bytes());
        }
        s
    }

    /// `owner`'s bucket `b` with `folders_ever` set (as folder_admin's first create sets it); every other field kept.
    fn open_gate(m: &mut Mem, owner: (u8, u8), b: u8) {
        let s = ns(owner);
        let key = BucketRecordKey { bucket: bucket(b) }.encode_in(&s).unwrap();
        let mut r = decode_record::<BucketRecord>(&key, m.map.get(&key).unwrap())
            .unwrap()
            .record;
        r.folders_ever = true;
        m.put(s, key, &r);
    }

    /// A FolderSecurity `0x40` row of `owner`'s bucket `b` at `prefix`, and (when `canonical` is given) its descriptor.
    fn plant_folder(
        m: &mut Mem,
        owner: (u8, u8),
        b: u8,
        prefix: &[u8],
        (descriptor, generation, guard): (u8, u64, u64),
        canonical: Option<&[u8]>,
    ) {
        use nv_stx_metadata::authority::{FolderSecurityKey, SecurityDescriptorKey};
        use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
        let s = ns(owner);
        m.put(
            s,
            FolderSecurityKey {
                bucket: bucket(b),
                prefix: prefix.to_vec(),
            }
            .encode_in(&s)
            .unwrap(),
            &FolderSecurity {
                descriptor_id: vec![descriptor; 16],
                descriptor_generation: generation,
                guard_generation: guard,
            },
        );
        if let Some(c) = canonical {
            m.put(
                s,
                SecurityDescriptorKey {
                    descriptor: nv_stx_types::id::DescriptorId::from_bytes([descriptor; 16])
                        .unwrap(),
                }
                .encode_in(&s)
                .unwrap(),
                &SecurityDescriptorBody {
                    descriptor_id: vec![descriptor; 16],
                    generation,
                    canonical: c.to_vec(),
                },
            );
        }
    }

    /// Principal `who`'s IdentityMapping subject row (SID `sid`, valid 1000..=0) and the SID's lookup row naming
    /// `named` in `state` (`None`: no SID row).
    fn plant_mapping(
        m: &mut Mem,
        owner: (u8, u8),
        who: u8,
        sid: &[u8],
        row: Option<(u8, nv_stx_metadata::records::identity_mapping::SidState)>,
    ) -> (Vec<u8>, Vec<u8>) {
        use nv_stx_metadata::authority::{IdentityMappingKey, SidLookupKey};
        use nv_stx_metadata::records::identity_mapping::{IdentityMapping, SidLookup, SubjectKind};
        let s = ns(owner);
        let subject = IdentityMappingKey {
            kind: SubjectKind::Principal,
            subject: [who; 16],
        }
        .encode_in(&s)
        .unwrap();
        m.put(
            s,
            subject.clone(),
            &IdentityMapping {
                subject_kind: u32::from(SubjectKind::Principal.code()),
                subject_id: vec![who; 16],
                sid: sid.to_vec(),
                valid_from_ms: 1_000,
                valid_until_ms: 0,
                admin: vec![0x5B; 16],
                generation: 1,
            },
        );
        let sid_key = SidLookupKey { sid: sid.to_vec() }.encode_in(&s).unwrap();
        if let Some((named, state)) = row {
            m.put(
                s,
                sid_key.clone(),
                &SidLookup {
                    subject_kind: u32::from(SubjectKind::Principal.code()),
                    subject_id: vec![named; 16],
                    mapping_generation: 1,
                    state: state as u32,
                },
            );
        }
        (subject, sid_key)
    }

    fn with_prefixes(mut r: ReadPolicyState, key: &[u8]) -> ReadPolicyState {
        r.folder_chain = nv_stx_metadata::lb_adapter::FolderChain::of(key).unwrap();
        r
    }

    fn reset_counts(m: &Mem) {
        m.reads.lock().unwrap().clear();
        m.trips.store(0, Ordering::SeqCst);
    }

    /// Hot path (XO: a zero-folder GET must not regress): with no prefix requested, and with prefixes on a bucket whose
    /// `folders_ever` is false, the broker reads exactly the keys, in exactly the round trips, it read before S4.7. The
    /// gate is the flag, not the presence of rows: a 0x40 row under a closed gate is never read.
    #[test]
    fn s47_hot_path_no_prefixes_and_a_closed_gate_read_exactly_todays_set() {
        let mut m = seeded();
        // a stray folder row the closed gate must never read (folder_admin always opens the gate first)
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
        let stand = Stand { tenant: true };
        let base = req(0x45, 7, all_kinds(), Some(b"photos"));
        reset_counts(&m);
        let today = call(&adapter_both(), &m, &stand, &lb(), &base).unwrap();
        let (today_reads, today_trips) = (
            m.reads.lock().unwrap().clone(),
            m.trips.load(Ordering::SeqCst),
        );
        assert_eq!(today_trips, 2, "D37's two rounds");
        assert!(!today.bucket_has_folders && today.folders.is_empty());
        assert_eq!(today.caller_mapping, None);
        // the same request naming a deep key's chain, on a bucket that never had a folder
        let named = with_prefixes(base.clone(), b"a/b/c/d/e.jpg");
        assert_eq!(named.folder_chain.len(), 4);
        reset_counts(&m);
        let closed = call(&adapter_both(), &m, &stand, &lb(), &named).unwrap();
        assert_eq!(
            *m.reads.lock().unwrap(),
            today_reads,
            "the same keys, in order"
        );
        assert_eq!(
            m.trips.load(Ordering::SeqCst),
            today_trips,
            "the same trips"
        );
        assert!(!closed.bucket_has_folders && closed.folders.is_empty());
        assert_eq!(closed.caller_mapping, None);
        assert_eq!(
            (closed.guards, closed.bucket, closed.bucket_policy),
            (today.guards, today.bucket, today.bucket_policy),
            "every pre-S4.7 field answers as before"
        );
    }

    /// ALLOW shapes: an open gate answers every prefix once, in request order; only the nearest Present one carries its
    /// descriptor; the caller's mapping (from the verified credential's principal 0x50) rides along.
    #[test]
    fn s47_an_open_gate_answers_each_prefix_with_the_nearest_descriptor_and_the_callers_mapping() {
        use nv_stx_metadata::lb_adapter::{FolderRead, SidRowState};
        use nv_stx_metadata::records::identity_mapping::SidState;
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
        plant_folder(&mut m, NS_A, PHOTOS, b"a/b/", (0x5B, 2, 6), Some(b"inner"));
        let sid = account_sid(1001);
        plant_mapping(&mut m, NS_A, 0x50, &sid, Some((0x50, SidState::Active)));
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/b/c/d.jpg");
        reset_counts(&m);
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert!(a.bucket_has_folders);
        assert_eq!(a.folders.len(), 3, "a/, a/b/, a/b/c/");
        let present = |d: u8, g: u64, guard: u64| FolderRead::Present {
            descriptor_id: nv_stx_types::id::DescriptorId::from_bytes([d; 16]).unwrap(),
            descriptor_generation: NonZeroU64::new(g).unwrap(),
            guard_generation: NonZeroU64::new(guard).unwrap(),
        };
        assert_eq!(a.folders[0].read, present(0x5A, 1, 3));
        assert!(a.folders[0].descriptor.is_none(), "not the nearest");
        assert_eq!(a.folders[1].read, present(0x5B, 2, 6));
        let d = a.folders[1].descriptor.as_ref().unwrap();
        assert_eq!(
            (d.generation.get(), d.canonical.as_slice()),
            (2, &b"inner"[..])
        );
        assert_eq!(a.folders[2].read, FolderRead::Absent);
        assert!(a.folders[2].descriptor.is_none());
        let c = a.caller_mapping.as_ref().unwrap();
        assert_eq!(
            (
                c.sid.as_slice(),
                c.sid_row,
                c.valid_from_ms,
                c.valid_until_ms
            ),
            (sid.as_slice(), SidRowState::Active, 1_000, 0)
        );
        // the outer descriptor is never read: only the nearest one applies
        let outer = nv_stx_metadata::authority::SecurityDescriptorKey {
            descriptor: nv_stx_types::id::DescriptorId::from_bytes([0x5A; 16]).unwrap(),
        }
        .encode_in(&ns(NS_A))
        .unwrap();
        assert_eq!(m.reads_of(&outer), 0);
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            1,
            "one snapshot, one timestamp"
        );

        // the SID row's state is answered as stored; cp-018 decides what it confers
        for (row, want) in [
            (Some((0x50, SidState::Retired)), SidRowState::Retired),
            (Some((0x51, SidState::Active)), SidRowState::OtherSubject),
            (None, SidRowState::Absent),
        ] {
            let mut m = seeded();
            open_gate(&mut m, NS_A, PHOTOS);
            plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
            plant_mapping(&mut m, NS_A, 0x50, &sid, row);
            let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
            assert_eq!(a.caller_mapping.unwrap().sid_row, want);
        }
        // DENY input: a Present folder and no mapping for the caller answers no mapping (nv-stx-lb then denies)
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert!(a.folders[0].descriptor.is_some());
        assert_eq!(a.caller_mapping, None);
    }

    /// The flag is never cleared: a bucket whose folders were all deleted still reads (and answers) its prefixes, all
    /// Absent, with no descriptor and no identity read.
    #[test]
    fn s47_an_open_gate_with_every_folder_gone_answers_all_absent_and_reads_no_identity() {
        use nv_stx_metadata::lb_adapter::FolderRead;
        use nv_stx_metadata::records::identity_mapping::SidState;
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        let (subject, _) = plant_mapping(
            &mut m,
            NS_A,
            0x50,
            &account_sid(1001),
            Some((0x50, SidState::Active)),
        );
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/b/c.jpg");
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert!(a.bucket_has_folders, "the gate stays open");
        assert_eq!(
            a.folders.iter().map(|f| f.read).collect::<Vec<_>>(),
            vec![FolderRead::Absent, FolderRead::Absent]
        );
        assert_eq!(a.caller_mapping, None);
        assert_eq!(
            m.reads_of(&subject),
            0,
            "no folder applies, so no identity row is read"
        );
    }

    /// Tenancy (SEAM-14 INV-AUZ-26): namespace B's same-name bucket, and B's folders and mappings under A's bucket ID,
    /// are other keys; A's endpoint is answered the concealed no-bucket answer, or Absent folders and no mapping.
    #[test]
    fn s47_another_namespaces_bucket_folders_and_mappings_are_never_answered() {
        use nv_stx_metadata::lb_adapter::FolderRead;
        use nv_stx_metadata::records::identity_mapping::SidState;
        let mut m = seeded();
        // B's bucket "shared" (A holds none of that name), its gate open and a folder in it
        seed_bucket(&mut m, NS_B, b"shared", 0x32, 3, None);
        open_gate(&mut m, NS_B, 0x32);
        plant_folder(&mut m, NS_B, 0x32, b"a/", (0x5C, 1, 2), Some(b"b-sd"));
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"shared")), b"a/x.jpg");
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!((a.bucket, a.bucket_has_folders), (None, false), "concealed");
        assert!(a.folders.is_empty() && a.caller_mapping.is_none());
        // B's own endpoint is answered its bucket and folder (PRESERVE: the rows are real)
        let rb = with_prefixes(
            req(
                0x46,
                1,
                vec![PolicyGuardKey::NsPolicy { stripe: 3 }],
                Some(b"shared"),
            ),
            b"a/x.jpg",
        );
        let b = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &rb).unwrap();
        assert!(b.bucket_has_folders);
        assert!(matches!(b.folders[0].read, FolderRead::Present { .. }));
        // B's folder and mapping planted under A's bucket ID: A's gate open, its answer Absent and unmapped
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_B, PHOTOS, b"a/", (0x5C, 1, 2), Some(b"b-sd"));
        plant_mapping(
            &mut m,
            NS_B,
            0x50,
            &account_sid(7),
            Some((0x50, SidState::Active)),
        );
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(a.folders[0].read, FolderRead::Absent);
        assert_eq!(a.caller_mapping, None);
    }

    /// Fail closed: a Present folder whose descriptor row is missing or at another generation is malformed state,
    /// never a stale or empty descriptor.
    #[test]
    fn s47_a_missing_or_stale_descriptor_is_malformed_state() {
        let _l = callsite_lock();
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let mut missing = seeded();
        open_gate(&mut missing, NS_A, PHOTOS);
        plant_folder(&mut missing, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), None);
        assert_eq!(
            call(
                &adapter_both(),
                &missing,
                &Stand { tenant: true },
                &lb(),
                &r
            ),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        let mut stale = seeded();
        open_gate(&mut stale, NS_A, PHOTOS);
        plant_folder(&mut stale, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
        // the folder names generation 2; the descriptor row stays at 1
        plant_folder(&mut stale, NS_A, PHOTOS, b"a/", (0x5A, 2, 4), None);
        assert_eq!(
            call(&adapter_both(), &stale, &Stand { tenant: true }, &lb(), &r),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        // PRESERVE: the matching generation answers
        let mut ok = seeded();
        open_gate(&mut ok, NS_A, PHOTOS);
        plant_folder(&mut ok, NS_A, PHOTOS, b"a/", (0x5A, 2, 4), Some(b"sd"));
        assert!(call(&adapter_both(), &ok, &Stand { tenant: true }, &lb(), &r).is_ok());
    }

    // --- S4.7 task 3: the object owner's mapping (request field 8 version_id, answer field 12) -----------------------

    /// The generation `g` × 16.
    fn s47_gen(g: u8) -> nv_stx_types::id::InternalGenerationId {
        nv_stx_types::id::InternalGenerationId::from_bytes([g; 16]).unwrap()
    }

    /// `owner`'s ObjectVersion `0x11` of `key` in bucket `b` at generation `g`: an inline object (or a delete marker
    /// when `marker`) of public kind `public`, put by principal `by` (its `owner_principal`, the PUT caller).
    #[allow(clippy::too_many_arguments)]
    fn plant_version(
        m: &mut Mem,
        owner: (u8, u8),
        b: u8,
        key: &[u8],
        g: u8,
        marker: bool,
        public: nv_stx_metadata::records::publication::PublicVersionKind,
        by: u8,
    ) -> Vec<u8> {
        use nv_stx_metadata::authority::ObjectVersionKey;
        use nv_stx_metadata::records::publication::{EntryKind, ObjectVersion, Representation};
        let s = ns(owner);
        let k = ObjectVersionKey {
            bucket: bucket(b),
            key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
            generation: s47_gen(g),
        }
        .encode_in(&s)
        .unwrap();
        let kind = if marker {
            EntryKind::DeleteMarker
        } else {
            EntryKind::Object
        };
        m.put(
            s,
            k.clone(),
            &ObjectVersion {
                generation: vec![g; 16],
                version_seq: u64::from(g),
                public_version: public as i32,
                kind: kind as i32,
                commit_id: vec![0x99; 16],
                committed_at_ns: 1_000_000,
                logical_length: u64::from(!marker),
                representation: Some(Representation {
                    encryption_profile: vec![0x0E; 16],
                    pipeline_digest_alg: 1,
                    pipeline_digest: vec![0x37; 32],
                    record_format_version: 1,
                }),
                policy_generation: 4,
                owner_principal: vec![by; 16],
                payload_sha256: if marker { vec![] } else { vec![0x5E; 32] },
                inline_payload: if marker { vec![] } else { b"x".to_vec() },
                ..Default::default()
            },
        );
        k
    }

    /// `owner`'s ObjectHead `0x10` of `key` in bucket `b`, whose current version is generation `g` (an inline object,
    /// or a delete marker when `marker`).
    fn plant_head(m: &mut Mem, owner: (u8, u8), b: u8, key: &[u8], g: u8, marker: bool) -> Vec<u8> {
        use nv_stx_metadata::authority::ObjectHeadKey;
        use nv_stx_metadata::records::publication::{EntryKind, HeadSummary, ObjectHead};
        let s = ns(owner);
        let k = ObjectHeadKey {
            bucket: bucket(b),
            key: nv_stx_types::name::ObjectKey::from_wire_bytes(key).unwrap(),
        }
        .encode_in(&s)
        .unwrap();
        let kind = if marker {
            EntryKind::DeleteMarker
        } else {
            EntryKind::Object
        };
        m.put(
            s,
            k.clone(),
            &ObjectHead {
                current: vec![g; 16],
                current_kind: kind as i32,
                last_version_seq: u64::from(g),
                summary: Some(HeadSummary {
                    logical_length: u64::from(!marker),
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                payload_inline: !marker,
                ..Default::default()
            },
        );
        k
    }

    /// `photos` in A with its gate open, folder `a/` Present, the caller 0x50 mapped to S-1-5-21-1-2-3-1001, and
    /// principal 0x5E mapped to S-1-5-21-1-2-3-1002 (both Active): the rows a SID comparison of the owner would read.
    fn s47_owner_world() -> Mem {
        use nv_stx_metadata::records::identity_mapping::SidState;
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
        plant_mapping(
            &mut m,
            NS_A,
            0x50,
            &account_sid(1001),
            Some((0x50, SidState::Active)),
        );
        plant_mapping(
            &mut m,
            NS_A,
            0x5E,
            &account_sid(1002),
            Some((0x5E, SidState::Active)),
        );
        m
    }

    fn s47_versioned(g: u8) -> Option<nv_stx_types::PublicVersionId> {
        Some(nv_stx_types::PublicVersionId::Versioned(
            nv_stx_types::VersionToken::of(s47_gen(g)),
        ))
    }

    /// One call of `r` over `m` with fresh counts: its `caller_is_owner` and its store round trips.
    fn s47_owner_and_trips(m: &Mem, r: &ReadPolicyState) -> (Option<bool>, usize) {
        reset_counts(m);
        let a = call(&adapter_both(), m, &Stand { tenant: true }, &lb(), r).unwrap();
        assert!(a.caller_mapping.is_some(), "the caller's mapping stands");
        (a.caller_is_owner, m.trips.load(Ordering::SeqCst))
    }

    /// ALLOW: the caller 0x50 owns the object, so the current version (no `version_id`) and the same version named
    /// by a token both answer `Some(true)`, in the request's one snapshot, beside a Present folder. Cost against the
    /// same request at a key with no object (whose primed head, or token's version, is found absent at no cost):
    /// - the current version: the head (in the descriptor's batch), then the version it names, each read once: one
    ///   round trip more;
    /// - a token: its version only (in the descriptor's batch), never the head: no round trip more.
    #[test]
    fn s47_creator_owner_the_caller_owns_the_current_and_a_named_version() {
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let mut m = s47_owner_world();
        let current_ask = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let token_ask = ReadPolicyState {
            version_id: s47_versioned(0x71),
            ..current_ask.clone()
        };
        let (no_object, missing_current) = s47_owner_and_trips(&m, &current_ask);
        let (no_version, missing_token) = s47_owner_and_trips(&m, &token_ask);
        assert_eq!(
            (no_object, no_version),
            (Some(false), Some(false)),
            "no object: Other, never unknown (the existence-oracle fix)"
        );
        let head = plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x71, false);
        let current = plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x50,
        );
        m.snapshots.store(0, Ordering::SeqCst);
        let (owner, trips) = s47_owner_and_trips(&m, &current_ask);
        assert_eq!(owner, Some(true), "the current version is the caller's");
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 1, "one snapshot");
        assert_eq!(
            (m.reads_of(&head), m.reads_of(&current)),
            (1, 1),
            "the head, then the version it names, once each"
        );
        assert_eq!(
            trips,
            missing_current + 1,
            "the version after the primed head is the one round trip more"
        );
        let (owner, trips) = s47_owner_and_trips(&m, &token_ask);
        assert_eq!(owner, Some(true), "the same version named by a token");
        assert_eq!(
            (m.reads_of(&head), m.reads_of(&current)),
            (0, 1),
            "a token reads its version, never the head"
        );
        assert_eq!(
            trips, missing_token,
            "the token's version rides the descriptor's batch"
        );
    }

    /// DENY input: another principal owns the object, so the current version and a token naming it answer
    /// `Some(false)`, never `None`; an owner with no mapping row is compared all the same (no mapping is read). PRESERVE:
    /// an older version the caller put answers `Some(true)` beside them.
    #[test]
    fn s47_creator_owner_another_owner_answers_false() {
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let mut m = s47_owner_world();
        plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x72, false);
        for (g, by) in [(0x72, 0x5E), (0x70, 0x50), (0x74, 0x5F)] {
            plant_version(
                &mut m,
                NS_A,
                PHOTOS,
                b"a/x.jpg",
                g,
                false,
                PublicVersionKind::Versioned,
                by,
            );
        }
        let base = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let ask = |version| {
            s47_owner_and_trips(
                &m,
                &ReadPolicyState {
                    version_id: version,
                    ..base.clone()
                },
            )
            .0
        };
        assert_eq!(ask(None), Some(false), "the current version is 0x5E's");
        assert_eq!(ask(s47_versioned(0x72)), Some(false), "named by a token");
        assert_eq!(
            ask(s47_versioned(0x74)),
            Some(false),
            "an owner with no mapping row is still not the caller"
        );
        assert_eq!(ask(s47_versioned(0x70)), Some(true), "the caller's own");
    }

    /// (The SEAM-14 rule, the existence-oracle fix graded MAJOR by the XO) No object is "Other", `Some(false)`, never
    /// unknown: a token naming no version, or naming a null-kind version (concealed), answers `Some(false)`; a delete
    /// marker is a version like any other, so a token naming one, and a current version that is one, compare the
    /// marker's own owner (0x5E's, so `false` for the caller 0x50). DENY inputs (the SEAM-03 owner's condition 2: absent
    /// is the read-error fallback, never `false`, and the answer still succeeds): a malformed version row and a malformed
    /// head row each answer `None`, beside the caller's mapping.
    #[test]
    fn s47_creator_owner_no_object_is_other_and_read_errors_answer_absent() {
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let _l = callsite_lock();
        let base = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let ask = |m: &Mem, version| {
            s47_owner_and_trips(
                m,
                &ReadPolicyState {
                    version_id: version,
                    ..base.clone()
                },
            )
            .0
        };
        let mut m = s47_owner_world();
        let head = plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x72, true);
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x72,
            true,
            PublicVersionKind::Versioned,
            0x5E,
        );
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x5E,
        );
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x73,
            false,
            PublicVersionKind::Null,
            0x5E,
        );
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x74,
            false,
            PublicVersionKind::Versioned,
            0x5F,
        );
        // PRESERVE: a live version named by a token is compared (0x5E's, so false), and 0x5F's beside it
        assert_eq!(ask(&m, s47_versioned(0x71)), Some(false));
        assert_eq!(ask(&m, s47_versioned(0x74)), Some(false));
        assert_eq!(
            ask(&m, s47_versioned(0x72)),
            Some(false),
            "a delete marker: its own owner"
        );
        assert_eq!(
            ask(&m, None),
            Some(false),
            "the current version is a delete marker: its own owner"
        );
        assert_eq!(
            ask(&m, s47_versioned(0x75)),
            Some(false),
            "no such version: no object, Other"
        );
        assert_eq!(
            ask(&m, s47_versioned(0x73)),
            Some(false),
            "a token naming a null-kind version: concealed, so no object"
        );
        // a version row that fails its §3.5 checks answers no owner, never a failed answer
        let bad = plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x76,
            false,
            PublicVersionKind::Versioned,
            0x5E,
        );
        m.map.insert(bad, vec![0xFF; 12]);
        assert_eq!(
            ask(&m, s47_versioned(0x76)),
            None,
            "a malformed version row"
        );
        // and so does a malformed head row, while a token never reads the head
        m.map.insert(head, vec![0xFF; 12]);
        assert_eq!(ask(&m, None), None, "a malformed head row");
        assert_eq!(ask(&m, s47_versioned(0x71)), Some(false));
    }

    /// DENY inputs, bounded: a caller with no principal (its credential's index gone) owns nothing, so nothing of the
    /// object is read and the owner is `None`; an object planted in namespace B under A's bucket ID and key is another
    /// key, never read through A's endpoint, so A finds no object there and answers `Some(false)`, "Other" (SEAM-14
    /// INV-AUZ-26; the existence-oracle fix), never B's owner. PRESERVE: with the index the same caller owns the same
    /// object.
    #[test]
    fn s47_creator_owner_no_principal_and_another_namespace_answer_absent() {
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let chain = |keys: Vec<PolicyGuardKey>| {
            with_prefixes(req(0x45, 7, keys, Some(b"photos")), b"a/x.jpg")
        };
        let mut m = s47_owner_world();
        let head = plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x71, false);
        let version = plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x50,
        );
        // no Credential guard, so the answer stands once the index is gone
        let no_credential_guard = chain(vec![
            PolicyGuardKey::NsPolicy { stripe: 3 },
            PolicyGuardKey::BucketPolicy {
                bucket: bucket(PHOTOS),
            },
        ]);
        assert_eq!(s47_owner_and_trips(&m, &no_credential_guard).0, Some(true));
        m.map.remove(
            &S3CredentialByIdKey {
                credential: CredentialId::from_bytes([0x43; 16]).unwrap(),
            }
            .encode_in(&ns(NS_A))
            .unwrap(),
        );
        for v in [None, s47_versioned(0x71)] {
            reset_counts(&m);
            let a = call(
                &adapter_both(),
                &m,
                &Stand { tenant: true },
                &lb(),
                &ReadPolicyState {
                    version_id: v,
                    ..no_credential_guard.clone()
                },
            )
            .unwrap();
            assert!(a.bucket_has_folders);
            assert_eq!((a.caller_mapping, a.caller_is_owner), (None, None), "{v:?}");
            assert_eq!(
                (m.reads_of(&head), m.reads_of(&version)),
                (0, 0),
                "{v:?}: no principal, so nothing of the object is read"
            );
        }
        // namespace B's object under A's bucket ID and key
        let mut m = s47_owner_world();
        let b_head = plant_head(&mut m, NS_B, PHOTOS, b"a/x.jpg", 0x71, false);
        let b_version = plant_version(
            &mut m,
            NS_B,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x50,
        );
        for v in [None, s47_versioned(0x71)] {
            let r = ReadPolicyState {
                version_id: v,
                ..chain(all_kinds())
            };
            assert_eq!(
                s47_owner_and_trips(&m, &r).0,
                Some(false),
                "{v:?}: B's object is no object of A's"
            );
            assert_eq!(
                (m.reads_of(&b_head), m.reads_of(&b_version)),
                (0, 0),
                "{v:?}: B's keys are never read"
            );
        }
    }

    /// Bounded (the SEAM-03 owner's condition 4): with no folder Present (the gate open, every prefix Absent) or the
    /// gate closed, neither the head, the version nor the owner's rows are read, and no owner is answered.
    #[test]
    fn s47_creator_owner_rows_are_not_read_without_a_present_folder() {
        use nv_stx_metadata::records::identity_mapping::SidState;
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let stand = Stand { tenant: true };
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"b/x.jpg");
        for open in [true, false] {
            let mut m = seeded();
            if open {
                open_gate(&mut m, NS_A, PHOTOS);
            }
            // a folder elsewhere, never on this key's chain
            plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
            plant_mapping(
                &mut m,
                NS_A,
                0x5E,
                &account_sid(1002),
                Some((0x5E, SidState::Active)),
            );
            let head = plant_head(&mut m, NS_A, PHOTOS, b"b/x.jpg", 0x71, false);
            let version = plant_version(
                &mut m,
                NS_A,
                PHOTOS,
                b"b/x.jpg",
                0x71,
                false,
                PublicVersionKind::Versioned,
                0x5E,
            );
            for v in [None, s47_versioned(0x71)] {
                reset_counts(&m);
                let a = call(
                    &adapter_both(),
                    &m,
                    &stand,
                    &lb(),
                    &ReadPolicyState {
                        version_id: v,
                        ..r.clone()
                    },
                )
                .unwrap();
                assert_eq!(a.bucket_has_folders, open);
                assert_eq!((a.caller_mapping, a.caller_is_owner), (None, None));
                assert_eq!(
                    (m.reads_of(&head), m.reads_of(&version)),
                    (0, 0),
                    "open {open}, {v:?}: nothing of the object is read"
                );
            }
        }
    }

    /// Bounded (the SEAM-14 owner's ruling: compare principals, not SIDs): the owner's IdentityMapping `0x07` and SID
    /// lookup `0xFF` rows are never read, for the current version and a token alike, even when they are there; a
    /// malformed pair of them changes nothing, since nothing reads them. The caller's own two rows are read once each,
    /// as before task 3.
    #[test]
    fn s47_creator_owner_never_reads_the_owners_identity_rows() {
        use nv_stx_metadata::records::identity_mapping::SidState;
        use nv_stx_metadata::records::publication::PublicVersionKind;
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
        let (caller_subject, caller_sid) = plant_mapping(
            &mut m,
            NS_A,
            0x50,
            &account_sid(1001),
            Some((0x50, SidState::Active)),
        );
        let (owner_subject, owner_sid) = plant_mapping(
            &mut m,
            NS_A,
            0x5E,
            &account_sid(1002),
            Some((0x5E, SidState::Active)),
        );
        plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x71, false);
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x5E,
        );
        let base = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let asks = [
            base.clone(),
            ReadPolicyState {
                version_id: s47_versioned(0x71),
                ..base
            },
        ];
        for r in &asks {
            let (owner, _) = s47_owner_and_trips(&m, r);
            assert_eq!(owner, Some(false), "{:?}", r.version_id);
            assert_eq!(
                (m.reads_of(&owner_subject), m.reads_of(&owner_sid)),
                (0, 0),
                "{:?}: the owner's 0x07 and 0xFF rows are never read",
                r.version_id
            );
            assert_eq!(
                (m.reads_of(&caller_subject), m.reads_of(&caller_sid)),
                (1, 1),
                "{:?}: the caller's own rows, once each",
                r.version_id
            );
        }
        m.map.insert(owner_subject, vec![0xFF; 12]);
        m.map.insert(owner_sid, vec![0xFF; 12]);
        for r in &asks {
            assert_eq!(
                s47_owner_and_trips(&m, r).0,
                Some(false),
                "{:?}: unread rows decide nothing",
                r.version_id
            );
        }
    }

    /// S4.7 task 3, the M1 pin (the answer oneof of field 13 `evaluated_generation` and field 14 `evaluated_none`;
    /// graded MAJOR by the orchestrator, shape agreed with the SEAM-03 owners). Beside an answered owner, what the head
    /// selected for the comparison, exactly when the head selected:
    /// - ALLOW: the current version (no `version_id`) answers the head's current generation beside `Some(true)`; `Null`
    ///   answers the head's null version beside its own owner (`Some(false)`, another principal's);
    /// - a `Versioned` token answers no oneof (its generation is already the request's own);
    /// - (the existence-oracle fix) a delete marker as the current version is a version like any other: its own owner
    ///   compared and `Version(marker)` pinned; a key with no head answers `Some(false)` and `NoVersion`, for the current
    ///   and the null version alike, and `Some(false)` with no oneof for a token.
    #[test]
    fn s47_creator_owner_pin_the_answer_names_the_generation_the_head_selected() {
        use nv_stx_metadata::authority::ObjectHeadKey;
        use nv_stx_metadata::lb_adapter::EvaluatedSelection::{NoVersion, Version};
        use nv_stx_metadata::records::publication::{
            EntryKind, HeadSummary, ObjectHead, PublicVersionKind,
        };
        let mut m = s47_owner_world();
        let head = plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x71, false);
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x71,
            false,
            PublicVersionKind::Versioned,
            0x50,
        );
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x72,
            false,
            PublicVersionKind::Null,
            0x5E,
        );
        // the head names 0x72 as its null version beside the current 0x71
        let s = ns(NS_A);
        assert_eq!(
            head,
            ObjectHeadKey {
                bucket: bucket(PHOTOS),
                key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"a/x.jpg").unwrap(),
            }
            .encode_in(&s)
            .unwrap()
        );
        m.put(
            s,
            head.clone(),
            &ObjectHead {
                current: vec![0x71; 16],
                current_kind: EntryKind::Object as i32,
                last_version_seq: 0x72,
                summary: Some(HeadSummary {
                    logical_length: 1,
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                // the header's record_revision is always 1 in `Mem::put`, and R8 couples them
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                payload_inline: true,
                null_version: vec![0x72; 16],
                ..Default::default()
            },
        );
        let base = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/x.jpg");
        let ask = |m: &Mem, version| {
            reset_counts(m);
            let a = call(
                &adapter_both(),
                m,
                &Stand { tenant: true },
                &lb(),
                &ReadPolicyState {
                    version_id: version,
                    ..base.clone()
                },
            )
            .unwrap();
            // (S4.7 folder ACL, the SEAM-14 owner's ruling) and field 15, whether the pinned version is a marker
            (
                a.caller_is_owner,
                a.evaluated_selection,
                a.evaluated_delete_marker,
            )
        };
        assert_eq!(
            ask(&m, None),
            (Some(true), Some(Version(s47_gen(0x71))), false),
            "the current version: the head's current generation, a live object"
        );
        assert_eq!(
            ask(&m, Some(nv_stx_types::PublicVersionId::Null)),
            (Some(false), Some(Version(s47_gen(0x72))), false),
            "the null version: the head's null generation"
        );
        assert_eq!(
            ask(&m, s47_versioned(0x71)),
            (Some(true), None, false),
            "a token pins itself: no oneof"
        );
        // no head: no object, so "Other" and NoVersion, never unknown
        let kept = m.map.remove(&head).unwrap();
        assert_eq!(
            ask(&m, None),
            (Some(false), Some(NoVersion), false),
            "a missing head, the current version"
        );
        assert_eq!(
            ask(&m, Some(nv_stx_types::PublicVersionId::Null)),
            (Some(false), Some(NoVersion), false),
            "a missing head, the null version"
        );
        m.map.insert(head, kept);
        // the current version a delete marker (put by the caller 0x50): its owner compared, its generation pinned
        plant_head(&mut m, NS_A, PHOTOS, b"a/x.jpg", 0x73, true);
        plant_version(
            &mut m,
            NS_A,
            PHOTOS,
            b"a/x.jpg",
            0x73,
            true,
            PublicVersionKind::Versioned,
            0x50,
        );
        assert_eq!(
            ask(&m, None),
            (Some(true), Some(Version(s47_gen(0x73))), true),
            "a delete marker: its own owner, its generation, and field 15 (a PUT over it is a creation)"
        );
        // a token naming the marker pins itself: no field 13, so never field 15
        assert_eq!(
            ask(&m, s47_versioned(0x73)),
            (Some(true), None, false),
            "a token naming a delete marker: neither field 13 nor field 15"
        );
    }

    /// One protobuf varint.
    fn put_varint(out: &mut Vec<u8>, mut n: u64) {
        while n >= 0x80 {
            out.push(u8::try_from(n & 0x7F).unwrap() | 0x80);
            n >>= 7;
        }
        out.push(u8::try_from(n).unwrap());
    }

    /// Fields 6 (`folder_key`) and 7 (packed `folder_lengths`) appended to an encoded request, each only when
    /// non-empty, as raw bytes (so a chain the Rust type cannot hold still reaches the broker).
    fn append_chain(mut bytes: Vec<u8>, key: &[u8], lengths: &[u32]) -> Vec<u8> {
        if !key.is_empty() {
            bytes.push(0x32);
            put_varint(&mut bytes, u64::try_from(key.len()).unwrap());
            bytes.extend_from_slice(key);
        }
        if !lengths.is_empty() {
            let mut packed = Vec::new();
            for l in lengths {
                put_varint(&mut packed, u64::from(*l));
            }
            bytes.push(0x3A);
            put_varint(&mut bytes, u64::try_from(packed.len()).unwrap());
            bytes.extend_from_slice(&packed);
        }
        bytes
    }

    /// S4.7 shape (B), the broker's length rules (the SEAM-03/SEAM-08 owners' ruling of 13 November 2026). DENY, as
    /// malformed and before any read: 129 lengths, a length not ending at a '/', non-increasing and repeated lengths, a
    /// length of 0 or past the key, a key over 1,024 bytes, a key without lengths, lengths without a key, and a chain
    /// with no bucket. PRESERVE: the bound itself (128 lengths) and a two-length chain are answered.
    #[test]
    fn s47_the_broker_refuses_a_chain_outside_the_length_rules_before_any_read() {
        let m = seeded();
        let stand = Stand { tenant: true };
        let base = |bucket: Option<&[u8]>| {
            nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&req(
                0x45,
                7,
                vec![PolicyGuardKey::NsPolicy { stripe: 3 }],
                bucket,
            ))
            .unwrap()
        };
        let photos = || base(Some(b"photos"));
        let deep = |n: usize| -> (Vec<u8>, Vec<u32>) {
            let key: Vec<u8> = b"a/".repeat(n).into_iter().chain(*b"x").collect();
            let lengths = (1..=n).map(|i| u32::try_from(2 * i).unwrap()).collect();
            (key, lengths)
        };
        let (key129, lengths129) = deep(129);
        let over: Vec<u8> = [vec![b'a'; 1_024], vec![b'/']].concat();
        for (what, bytes) in [
            ("129 lengths", append_chain(photos(), &key129, &lengths129)),
            (
                "a length not ending at a '/'",
                append_chain(photos(), b"a/b/x", &[3]),
            ),
            ("not increasing", append_chain(photos(), b"a/b/x", &[4, 2])),
            (
                "a repeated length",
                append_chain(photos(), b"a/b/x", &[2, 2]),
            ),
            ("a length of 0", append_chain(photos(), b"a/b/x", &[0, 2])),
            (
                "a length past the key",
                append_chain(photos(), b"a/", &[2, 3]),
            ),
            (
                "a key over 1,024 bytes",
                append_chain(photos(), &over, &[1_025]),
            ),
            ("a key without lengths", append_chain(photos(), b"a/x", &[])),
            ("lengths without a key", append_chain(photos(), b"", &[2])),
            ("no bucket", append_chain(base(None), b"a/x", &[2])),
        ] {
            assert_eq!(
                raw(&adapter_both(), &m, &stand, &lb(), &bytes).map_err(|e| e.code()),
                Err(err::ERR_MALFORMED_MESSAGE),
                "{what}"
            );
        }
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            0,
            "refused before any read"
        );
        // PRESERVE: the bound itself, and an ordinary chain, are answered
        let (key128, lengths128) = deep(128);
        let bytes = append_chain(photos(), &key128, &lengths128);
        assert!(raw(&adapter_both(), &m, &stand, &lb(), &bytes).is_ok());
        let bytes = append_chain(photos(), b"a/b/x", &[2, 4]);
        assert!(raw(&adapter_both(), &m, &stand, &lb(), &bytes).is_ok());
    }

    // --- S4.7 folder ACL slice C: a listing's container ask (request field 9, the SEAM-03 owner's ruling) ----------

    fn with_container(mut r: ReadPolicyState, prefix: &[u8]) -> ReadPolicyState {
        r.folder_chain = nv_stx_metadata::lb_adapter::FolderChain::container_of(prefix).unwrap();
        r
    }

    fn folder_row_key(owner: (u8, u8), b: u8, prefix: &[u8]) -> Vec<u8> {
        nv_stx_metadata::authority::FolderSecurityKey {
            bucket: bucket(b),
            prefix: prefix.to_vec(),
        }
        .encode_in(&ns(owner))
        .unwrap()
    }

    /// ALLOW: a container ask for `a/b/` reads `a/` and `a/b/` itself in one batch, and the listed prefix's OWN row is
    /// the nearest (its descriptor, not the ancestor's, is answered and read), with the caller's mapping. No owner or
    /// version row is read and fields 12-14 are not answered, even with an object at the prefix's own key. With `a/b/`
    /// absent, the nearest present ancestor `a/` answers instead (the container one level below it).
    #[test]
    fn s47_folder_list_the_prefixs_own_row_wins_over_its_ancestor_and_no_owner_is_read() {
        use nv_stx_metadata::lb_adapter::FolderRead;
        use nv_stx_metadata::records::identity_mapping::SidState;
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
        plant_folder(&mut m, NS_A, PHOTOS, b"a/b/", (0x5B, 2, 6), Some(b"inner"));
        plant_mapping(
            &mut m,
            NS_A,
            0x50,
            &account_sid(1001),
            Some((0x50, SidState::Active)),
        );
        // a directory-marker object at the listed prefix's own key: a container ask never reads it
        let head = plant_head(&mut m, NS_A, PHOTOS, b"a/b/", 0x71, false);
        let r = with_container(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/b/");
        reset_counts(&m);
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert!(a.bucket_has_folders);
        assert_eq!(a.folders.len(), 2, "a/ and a/b/ itself");
        assert!(matches!(a.folders[0].read, FolderRead::Present { .. }));
        assert!(
            a.folders[0].descriptor.is_none(),
            "the ancestor is not the nearest"
        );
        let d = a.folders[1]
            .descriptor
            .as_ref()
            .expect("the listed prefix's own row");
        assert_eq!(
            (d.generation.get(), d.canonical.as_slice()),
            (2, &b"inner"[..])
        );
        assert!(
            a.caller_mapping.is_some(),
            "the caller's mapping rides along"
        );
        assert_eq!(
            (a.caller_is_owner, a.evaluated_selection),
            (None, None),
            "fields 12-14 are never answered for a container"
        );
        assert_eq!(m.reads_of(&head), 0, "no owner or version row is read");
        assert_eq!(m.reads_of(&folder_row_key(NS_A, PHOTOS, b"a/b/")), 1);
        let outer = nv_stx_metadata::authority::SecurityDescriptorKey {
            descriptor: nv_stx_types::id::DescriptorId::from_bytes([0x5A; 16]).unwrap(),
        }
        .encode_in(&ns(NS_A))
        .unwrap();
        assert_eq!(m.reads_of(&outer), 0, "only the nearest descriptor is read");
        // the listed prefix absent: its nearest present ancestor answers
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(a.folders[1].read, FolderRead::Absent);
        let d = a.folders[0]
            .descriptor
            .as_ref()
            .expect("the ancestor is the nearest");
        assert_eq!(d.canonical.as_slice(), &b"outer"[..]);
        assert_eq!((a.caller_is_owner, a.evaluated_selection), (None, None));
    }

    /// DENY (`MD_KEY_MALFORMED`, before any read, the SEAM-03 owner's ruling): a container ask with a `version_id`, a
    /// listed prefix not ending in '/', an empty one, and a chain without the listed prefix itself. PRESERVE: the same
    /// chains without field 9 are an object ask, answered.
    #[test]
    fn s47_folder_list_container_with_a_version_or_bad_prefix_is_md_key_malformed() {
        use nv_stx_types::Cbe as _;
        let m = seeded();
        let stand = Stand { tenant: true };
        let photos = || {
            nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&req(
                0x45,
                7,
                vec![PolicyGuardKey::NsPolicy { stripe: 3 }],
                Some(b"photos"),
            ))
            .unwrap()
        };
        const CONTAINER: [u8; 2] = [0x48, 0x01];
        let null = nv_stx_types::PublicVersionId::Null.to_cbe_vec();
        let mut version = vec![0x42, u8::try_from(null.len()).unwrap()];
        version.extend_from_slice(&null);
        let container_ok = append_chain(photos(), b"a/b/", &[2, 4]);
        for (what, bytes) in [
            (
                "a version_id beside it",
                [container_ok.clone(), version.clone(), CONTAINER.to_vec()].concat(),
            ),
            (
                "a listed prefix not ending in '/'",
                [append_chain(photos(), b"a/b", &[2]), CONTAINER.to_vec()].concat(),
            ),
            ("no listed prefix", [photos(), CONTAINER.to_vec()].concat()),
            (
                "the listed prefix itself missing",
                [append_chain(photos(), b"a/b/", &[2]), CONTAINER.to_vec()].concat(),
            ),
        ] {
            assert_eq!(
                raw(&adapter_both(), &m, &stand, &lb(), &bytes).map_err(|e| e.code()),
                Err(md::MD_KEY_MALFORMED),
                "{what}"
            );
        }
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            0,
            "refused before any read"
        );
        // PRESERVE: the well-formed container is answered, and so is the version beside an object chain
        let ok = [container_ok.clone(), CONTAINER.to_vec()].concat();
        assert!(raw(&adapter_both(), &m, &stand, &lb(), &ok).is_ok());
        let object = [container_ok, version].concat();
        assert!(raw(&adapter_both(), &m, &stand, &lb(), &object).is_ok());
    }

    /// PRESERVE: an object read still excludes the key itself. A GET of the directory-marker key `a/b/` asks `a/` only:
    /// the folder row at `a/b/` is never read, and `a/`'s descriptor decides (as before slice C).
    #[test]
    fn s47_folder_list_an_object_read_still_excludes_its_own_key() {
        let mut m = seeded();
        open_gate(&mut m, NS_A, PHOTOS);
        plant_folder(&mut m, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"outer"));
        plant_folder(&mut m, NS_A, PHOTOS, b"a/b/", (0x5B, 2, 6), Some(b"inner"));
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"a/b/");
        assert!(!r.folder_chain.is_container());
        reset_counts(&m);
        let a = call(&adapter_both(), &m, &Stand { tenant: true }, &lb(), &r).unwrap();
        assert_eq!(a.folders.len(), 1, "a/ only");
        assert_eq!(
            a.folders[0]
                .descriptor
                .as_ref()
                .map(|d| d.canonical.clone()),
            Some(b"outer".to_vec())
        );
        assert_eq!(m.reads_of(&folder_row_key(NS_A, PHOTOS, b"a/b/")), 0);
    }

    /// S4.7 measurement (XO: a zero-folder GET must not regress; no assertion on time): the broker's own time for one
    /// GetObject read #2 (every guard kind, the owned bucket, the key `dir/sub/k`'s two candidate prefixes) on a bucket
    /// that never had a folder, over the in-memory store; 5 repeats of 2,000 calls, each repeat's p50, p99 and mean on
    /// stderr (`--nocapture`). The same test at the base, without the prefixes it cannot send, is the before.
    #[test]
    fn s47_timing_read_policy_state_on_a_bucket_with_no_folder() {
        use std::io::Write as _;
        const N: usize = 2_000;
        let m = seeded();
        let stand = Stand { tenant: true };
        let r = with_prefixes(req(0x45, 7, all_kinds(), Some(b"photos")), b"dir/sub/k");
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&r).unwrap();
        let mut err = std::io::stderr().lock();
        for rep in 0..5 {
            let mut t = Vec::with_capacity(N);
            for _ in 0..N {
                let start = std::time::Instant::now();
                let a = raw(&adapter_both(), &m, &stand, &lb(), &bytes);
                t.push(start.elapsed());
                assert!(a.is_ok());
            }
            m.reads.lock().unwrap().clear();
            t.sort_unstable();
            let mean = t.iter().sum::<std::time::Duration>() / u32::try_from(N).unwrap();
            // a measurement printed for the person who ran it (`--nocapture`), not a log line
            let _ = writeln!(
                err,
                "s47_timing rps rep {rep}: p50 {:?} p99 {:?} mean {mean:?} (n {N})",
                t[N / 2],
                t[N * 99 / 100],
            );
        }
    }

    /// (S1.14 task 3) The OD-MD-24 (a) mirror row of `who` naming principal `named`, stamped as owned by `owner` and
    /// stored under `at`'s key. The value is `owner`'s own correctly stamped bytes (the encoder builds a value only at
    /// its owner's key), planted at `at`'s key, so a foreign-owned or misnamed row can be planted.
    fn plant_mirror(
        m: &mut Mem,
        at: NamespaceScope,
        owner: NamespaceScope,
        who: u8,
        named: u8,
        generation: u64,
    ) -> Vec<u8> {
        use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
        let key = |s: &NamespaceScope, p: u8| {
            PrincipalMirrorKey {
                principal: PrincipalId::from_bytes([p; 16]).unwrap(),
            }
            .encode_in(s)
            .unwrap()
        };
        let row = PrincipalMirror::new(
            &PrincipalId::from_bytes([named; 16]).unwrap(),
            generation,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(owner.tenant),
            true,
        );
        // encoded at the key its body and stamp name (the writer refuses any other), then planted at `at`'s key of `who`
        let v = crate::record_value::encode_owned(&owner, &key(&owner, named), &row).unwrap();
        let k = key(&at, who);
        m.map.insert(k.clone(), v);
        k
    }

    fn mirror_req(who: u8) -> ReadPolicyState {
        req(
            0x45,
            7,
            vec![PolicyGuardKey::PrincipalMirror {
                principal: PrincipalId::from_bytes([who; 16]).unwrap(),
            }],
            None,
        )
    }

    /// ALLOW: a stored Active mirror row answers its principal's `PrincipalMirror` guard. It wins over the stand-in
    /// (0x0F: stored 5, stand-in 9), it admits a principal the stand-in has never heard of (0x61, generation 1, what
    /// CreatePrincipal writes), and its key is primed in the first batch round. PRESERVE pair: with no stored row the
    /// stand-in still answers 9.
    #[test]
    fn preserve_a_stored_mirror_row_answers_the_principal_mirror_guard() {
        let stand = Stand { tenant: true };
        let no_row = call(&adapter_both(), &seeded(), &stand, &lb(), &mirror_req(0x0F)).unwrap();
        assert_eq!(no_row.guards[0].1, present(9), "the stand-in, with no row");
        let mut m = seeded();
        plant_mirror(&mut m, ns(NS_A), ns(NS_A), 0x0F, 0x0F, 5);
        plant_mirror(&mut m, ns(NS_A), ns(NS_A), 0x61, 0x61, 1);
        let a = call(&adapter_both(), &m, &stand, &lb(), &mirror_req(0x0F)).unwrap();
        assert_eq!(a.guards[0].1, present(5), "the stored row wins");
        assert_eq!(m.trips.load(Ordering::SeqCst), 1, "primed with stripe 0");
        let created = call(&adapter_both(), &m, &stand, &lb(), &mirror_req(0x61)).unwrap();
        assert_eq!(created.guards[0].1, present(1));
    }

    /// DENY: a stored row naming another principal, a row stamped by another tenant, and a malformed row are each
    /// refused, and none falls through to the stand-in (0x0F's stand-in is 9). A row of another namespace or tenant
    /// is never read through namespace A's endpoint: a principal stored only there is A's concealed unknown guard.
    #[test]
    fn deny_a_foreign_misnamed_or_malformed_mirror_row_is_refused_never_the_stand_in() {
        let _g = callsite_lock();
        let stand = Stand { tenant: true };
        let refused = |m: &Mem, who: u8| call(&adapter_both(), m, &stand, &lb(), &mirror_req(who));
        // the body names principal 0x62, stored under 0x0F's key
        let mut misnamed = seeded();
        plant_mirror(&mut misnamed, ns(NS_A), ns(NS_A), 0x0F, 0x62, 5);
        assert_eq!(
            refused(&misnamed, 0x0F),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        // A's key, stamped as owned by tenant 0x12's namespace
        let mut foreign = seeded();
        plant_mirror(&mut foreign, ns(NS_A), scope(0x12, 0x24), 0x0F, 0x0F, 5);
        assert_eq!(
            refused(&foreign, 0x0F),
            Err(nv_stx_errors::md::MD_OWNERSHIP_MISMATCH)
        );
        // bytes that are not a value
        let mut malformed = seeded();
        let k = PrincipalMirrorKey {
            principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        }
        .encode_in(&ns(NS_A))
        .unwrap();
        malformed.map.insert(k, vec![0x4D, 0x44, 0x00]);
        assert_eq!(
            refused(&malformed, 0x0F),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        // principal 0x61 is stored only in namespace B and in tenant 0x12: through A it is unknown, as an invented ID
        let mut elsewhere = seeded();
        plant_mirror(&mut elsewhere, ns(NS_B), ns(NS_B), 0x61, 0x61, 1);
        plant_mirror(
            &mut elsewhere,
            scope(0x12, 0x24),
            scope(0x12, 0x24),
            0x61,
            0x61,
            1,
        );
        assert_eq!(
            refused(&elsewhere, 0x61),
            Err(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN)
        );
        assert_eq!(
            refused(&elsewhere, 0x6E),
            Err(nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN)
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
        let a = (Endpoints, Assignments);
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
            raw(&a, &m, &st, &lb(), b"\x0a\x10\x45").unwrap_err().code(),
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
                provider_attachment: Vec::new(),
                folders_ever: false,
                require_whole_sha256: false,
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

    /// 0.21 (R18): `0x45` and `0x08` are written together, so an index row whose `0x08` record is absent or names
    /// another credential is malformed state: refused, never another credential's generation and never concealed
    /// (#535 advisory 2 still holds: the generation of 0x43 never answers for 0x44).
    #[test]
    fn an_index_row_without_its_own_record_is_malformed_state() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let cred = |b: u8| PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes([b; 16]).unwrap(),
        };
        let index = |m: &mut Mem, c: u8, akid: &str| {
            m.put(
                ns(NS_A),
                S3CredentialByIdKey {
                    credential: CredentialId::from_bytes([c; 16]).unwrap(),
                }
                .encode_in(&ns(NS_A))
                .unwrap(),
                &S3CredentialById {
                    access_key_id: akid.as_bytes().to_vec(),
                },
            );
        };
        // a stale 0x45 row for credential 0x44 that names 0x43's access key (its 0x08 names 0x43)
        let mut stale = seeded();
        index(&mut stale, 0x44, AKID);
        // a 0x45 row whose 0x08 record does not exist
        let mut orphan = seeded();
        index(&mut orphan, 0x48, "NXOOOOOOOOOOOOOOOOOO");
        for (what, m, c) in [("stale", &stale, 0x44), ("orphan", &orphan, 0x48)] {
            assert_eq!(
                call(&a, m, &st, &lb(), &req(0x45, 7, vec![cred(c)], None)),
                Err(nv_stx_errors::md::MD_VALUE_MALFORMED),
                "{what}"
            );
        }
        // PRESERVE pair: the coupled credential answers its stored generation
        let m = seeded();
        let ans = call(&a, &m, &st, &lb(), &req(0x45, 7, vec![cred(0x43)], None)).unwrap();
        assert_eq!(ans.guards, vec![(cred(0x43), present(3))]);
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
        let (invented, deleted, foreign, mirror, b_bucket) =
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
                (invented, deleted, foreign, mirror, b_bucket)
            });
        for (what, got) in [
            ("invented", invented),
            ("deleted", deleted),
            ("foreign", foreign),
            ("mirror", mirror),
            ("other namespace's bucket", b_bucket),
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
        let m = seeded();
        let a = LbAdapter::new(AdapterPorts {
            endpoints: &fx,
            assignments: &fx,
            store: &m,
            guards: &fx,
            opener: (),
            clock: (),
            ring: (),
            holders: (),
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        });
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&req(
            0x45,
            7,
            all_kinds(),
            Some(b"photos"),
        ))
        .unwrap();
        let r = req(0x45, 7, all_kinds(), Some(b"photos"));
        let ans = nv_stx_metadata::lb_adapter::wire::decode_policy_state_answer(
            &run(a.read_policy_state(&lb(), &bytes)).unwrap(),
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
        // 0.25: the sealed fixture serves the namespace-authority stand-in; the generation is stripe 0's (4)
        assert_eq!(
            ans.namespace_authority,
            stand_in(0x60).view(PolicyGeneration::new(4).unwrap())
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
            principal_facts: vec![],
            tenant_mirrors: vec![],
            namespace_owners: owners,
            namespace_authorities: vec![],
            token_root: vec![],
            token_root_active: None,
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
            holders: vec![],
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

    // --- SEAM-03 0.25: the namespace-authority view (OD-MD-36) ---------------------------------------------------

    fn stripe0_key(s: (u8, u8)) -> Vec<u8> {
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode_in(&ns(s))
        .unwrap()
    }

    fn put_stripe(m: &mut Mem, s: (u8, u8), stripe: u16, g: u64) {
        m.put(
            ns(s),
            PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&ns(s))
            .unwrap(),
            &PolicyStripe {
                policy_generation: g,
            },
        );
    }

    /// PRESERVE: every answer carries the endpoint namespace's view: the stand-in's fields plus NsPolicy stripe 0 as
    /// this snapshot read it. A request naming no `NsPolicy` still gets stripe 0's generation, and stripe 0 is read
    /// exactly once per call, inside the one snapshot, whether or not the request names it.
    #[test]
    fn every_answer_carries_the_view_with_stripe0_read_once_in_the_snapshot() {
        let st = Stand { tenant: true };
        let a = adapter_both();
        let want =
            |pg: u64, profile: u8| stand_in(profile).view(PolicyGeneration::new(pg).unwrap());
        // no NsPolicy named: the tenant mirror only
        let m = seeded();
        let r = req(0x45, 7, vec![PolicyGuardKey::TenantMirror], None);
        let ans = call(&a, &m, &st, &lb(), &r).unwrap();
        assert_eq!(ans.namespace_authority, want(4, 0x60));
        assert_eq!(ans.guards, vec![(PolicyGuardKey::TenantMirror, present(2))]);
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 1);
        assert_eq!(m.reads_of(&stripe0_key(NS_A)), 1, "stripe 0 read once");
        // NsPolicy{0} named (twice): answered from that one read
        let m = seeded();
        let r = req(
            0x45,
            7,
            vec![
                PolicyGuardKey::NsPolicy { stripe: 0 },
                PolicyGuardKey::NsPolicy { stripe: 0 },
            ],
            None,
        );
        let ans = call(&a, &m, &st, &lb(), &r).unwrap();
        assert_eq!(
            ans.guards,
            vec![(PolicyGuardKey::NsPolicy { stripe: 0 }, present(4))]
        );
        assert_eq!(ans.namespace_authority.policy_generation.get(), 4);
        assert_eq!(m.reads_of(&stripe0_key(NS_A)), 1, "no second stripe-0 read");
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 1);
        // B's endpoint: B's own view and B's own stripe, never A's
        let m = seeded();
        let r = req(0x46, 1, vec![PolicyGuardKey::NsPolicy { stripe: 9 }], None);
        let ans = call(&a, &m, &st, &lb(), &r).unwrap();
        assert_eq!(ans.namespace_authority, want(6, 0x61));
        assert_eq!(
            m.reads_of(&stripe0_key(NS_A)),
            0,
            "A's stripe is never read for B"
        );
        assert_eq!(m.reads_of(&stripe0_key(NS_B)), 1);
    }

    /// DENY: NsPolicy stripe 0 is structural; with no record the answer is malformed state, logged at error level with
    /// the endpoint and code only. PRESERVE pair: the same request with stripe 0 present answers.
    #[test]
    fn an_absent_stripe0_is_malformed_state() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let r = req(0x45, 7, vec![PolicyGuardKey::TenantMirror], None);
        let mut m = seeded();
        m.map.remove(&stripe0_key(NS_A));
        assert_eq!(
            call(&a, &m, &st, &lb(), &r),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        assert!(call(&a, &seeded(), &st, &lb(), &r).is_ok());
    }

    /// DENY: an answered stripe that disagrees with stripe 0 (here stripe 5, a torn policy write) is malformed state,
    /// never "the newer wins"; stripe 0 itself and a consistent stripe answer. The agreement holds for any stripe.
    #[test]
    fn a_stripe_that_disagrees_with_the_view_fails_closed() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let mut m = seeded();
        put_stripe(&mut m, NS_A, 5, 5);
        for (stripe, ok) in [(5u16, false), (0, true), (4, true)] {
            let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe }], None);
            let got = call(&a, &m, &st, &lb(), &r);
            if ok {
                assert!(got.is_ok(), "stripe {stripe}: {got:?}");
            } else {
                assert_eq!(
                    got,
                    Err(nv_stx_errors::md::MD_VALUE_MALFORMED),
                    "stripe {stripe}"
                );
            }
        }
    }

    /// DENY (C1, M1): no stand-in held for the namespace refuses before any read with `MD_VALUE_MALFORMED`, never a
    /// default; a confidential-namespace stand-in is never answered. PRESERVE: the trusted stand-in answers.
    #[test]
    fn a_missing_or_confidential_view_is_refused() {
        let _g = callsite_lock();
        let st = Stand { tenant: true };
        let a = adapter_both();
        let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
        let m = seeded();
        let none = WithView(&st, None);
        assert_eq!(
            call(&a, &m, &none, &lb(), &r),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        assert_eq!(
            m.snapshots.load(Ordering::SeqCst),
            0,
            "refused before any read"
        );
        let mut confidential = stand_in(0x60);
        confidential.trust_class = TrustClass::ConfidentialNamespace;
        let conf = WithView(&st, Some(confidential));
        assert_eq!(
            call(&a, &m, &conf, &lb(), &r),
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
        );
        // PRESERVE pair
        let trusted = WithView(&st, Some(stand_in(0x60)));
        let ans = call(&a, &m, &trusted, &lb(), &r).unwrap();
        assert_eq!(
            ans.namespace_authority.trust_class,
            TrustClass::TrustedInfrastructure
        );
    }

    /// S1.23 P6 slice 2 (lane nv-stx8's OD-MD-36 conditions 1 and 5), through the real `ReadPolicyState`: a product
    /// build without a catalog (`ProductStandIns::None`) refuses `MD_VALUE_MALFORMED` before any read, exactly as
    /// `NoStandIns`; with a catalog it answers the catalog's `namespace_authority` view. (The catalog's signature,
    /// pin, domain and floor are `catalog_tests.rs`'s; here it is parsed in-crate.)
    #[test]
    fn p6_product_stand_ins_refuse_without_a_catalog_and_answer_with_one() {
        use crate::catalog::{Catalog, ProductStandIns};
        let _g = callsite_lock();
        let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 0 }], None);
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&r).unwrap();
        let m = seeded();
        let adapter = |guards: ProductStandIns| {
            LbAdapter::new(AdapterPorts {
                endpoints: Endpoints,
                assignments: Both,
                store: &m,
                guards,
                opener: (),
                clock: (),
                ring: (),
                holders: (),
                cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
            })
        };
        let e = run(adapter(ProductStandIns::None).read_policy_state(&lb(), &bytes)).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 0, "no read");
        let s = scope(0x11, 0x22);
        let doc = serde_json::json!({
            "schema": crate::catalog::SCHEMA,
            "trust_domain": "prod",
            "cluster": nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap().to_text(),
            "namespaces": [{
                "tenant": s.tenant.to_text(),
                "namespace": s.namespace.to_text(),
                "tenant_mirror": 2,
                "default_bucket_profile": "none",
                "namespace_authority": {
                    "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                    "profile_version": 2,
                    "trust_class": "trusted-infrastructure",
                    "namespace_epoch": 3,
                    "storage_format_version": 1,
                    "authz_selection": "0001",
                    "read_audit": "not-required",
                    "storage_provider_profile_generation": 5,
                },
            }],
        });
        let (cat, _) =
            Catalog::parse_unsigned(&serde_json::to_vec(&doc).unwrap(), |_| Ok(())).unwrap();
        let with = adapter(ProductStandIns::Catalog(std::sync::Arc::new(cat)));
        let ans = nv_stx_metadata::lb_adapter::wire::decode_policy_state_answer(
            &run(with.read_policy_state(&lb(), &bytes)).unwrap(),
            &r,
        )
        .unwrap();
        assert_eq!(
            ans.namespace_authority,
            stand_in(0x60).view(PolicyGeneration::new(4).unwrap())
        );
    }

    /// C1 both halves: the product path (`NoStandIns`: no test-doubles, no bed source) answers a registered `MD_*`
    /// refusal before any read and never stand-in values; the sealed fixture path answers the view.
    #[test]
    fn c1_the_product_path_refuses_and_the_fixture_path_answers() {
        let _g = callsite_lock();
        let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 0 }], None);
        let bytes = nv_stx_metadata::lb_adapter::wire::encode_read_policy_state(&r).unwrap();
        let m = seeded();
        let product = LbAdapter::new(AdapterPorts {
            endpoints: Endpoints,
            assignments: Both,
            store: &m,
            guards: NoStandIns,
            opener: (),
            clock: (),
            ring: (),
            holders: (),
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        });
        let e = run(product.read_policy_state(&lb(), &bytes)).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
        assert!(
            nv_stx_errors::registry::lookup(e.code()).is_some(),
            "a registered code"
        );
        assert_eq!(m.snapshots.load(Ordering::SeqCst), 0, "no read");
        // the fixture path over the same store and request answers
        let fx = fixture();
        let fixture_path = LbAdapter::new(AdapterPorts {
            endpoints: &fx,
            assignments: &fx,
            store: &m,
            guards: &fx,
            opener: (),
            clock: (),
            ring: (),
            holders: (),
            cluster: nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap(),
        });
        let ans = nv_stx_metadata::lb_adapter::wire::decode_policy_state_answer(
            &run(fixture_path.read_policy_state(&lb(), &bytes)).unwrap(),
            &r,
        )
        .unwrap();
        assert_eq!(
            ans.namespace_authority,
            stand_in(0x60).view(PolicyGeneration::new(4).unwrap())
        );
    }

    /// SEAM-03 0.30 §3.16 item (g), D9 E3: storage's exec reads, over the same seeded store and stand-ins (every build
    /// since S1.23 P3b-2).
    mod exec_reads {
        use super::*;
        use crate::lb_adapter::exec_reads::{ExecFacts, read_exec_facts};

        fn facts<G: GuardStandIns>(
            m: &Mem,
            g: G,
            s: (u8, u8),
            b: Option<u8>,
        ) -> Result<ExecFacts, NvStxError> {
            run(read_exec_facts(&m, &g, &ns(s), b.map(bucket)))
        }

        /// A's bucket `b` with `state` (catalog-free: the exec read is by ID).
        fn put_record(
            m: &mut Mem,
            owner: (u8, u8),
            under: (u8, u8),
            key_b: u8,
            id_b: u8,
            state: BucketState,
        ) {
            m.put(
                ns(owner),
                BucketRecordKey {
                    bucket: bucket(key_b),
                }
                .encode_in(&ns(under))
                .unwrap(),
                &BucketRecord {
                    bucket_id: vec![id_b; 16],
                    name: b"other".to_vec(),
                    owner_principal: vec![0x50; 16],
                    created_at_ns: 1,
                    versioning: Versioning::Enabled as i32,
                    encryption_profile: vec![0x0E; 16],
                    pipeline_generation: 2,
                    bucket_policy_generation: 1,
                    state: state as i32,
                    context: ctx(id_b, 5).to_cbe_vec(),
                    provider_attachment: Vec::new(),
                    folders_ever: false,
                    require_whole_sha256: false,
                },
            );
        }

        /// B3 (SEAM-14 INV-AUZ-29): an unresolved GET's carried guards re-read in the held snapshot, as ResolveRead's
        /// check_context read them. PRESERVE: the seeded generations are current. DENY: a moved bucket policy, a moved
        /// namespace policy and a guard naming a bucket with no record are each "not current" (one answer, never an
        /// error), so storage refuses the read as stale; another namespace's snapshot never sees A's guards current.
        #[test]
        fn b3_carried_guards_are_current_only_at_their_generations() {
            use crate::lb_adapter::exec_reads::guards_current_in;
            use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};
            let m = seeded();
            let check = |s: (u8, u8), pairs: Vec<(PolicyGuardKey, u64)>| {
                let set = PolicyGuardSet::new(
                    pairs
                        .into_iter()
                        .map(|(k, g)| (k, core::num::NonZeroU64::new(g).unwrap()))
                        .collect(),
                )
                .unwrap();
                let mut snap = run((&m).snapshot()).unwrap();
                run(guards_current_in(
                    &mut snap,
                    &&Stand { tenant: true },
                    &ns(s),
                    &set,
                ))
                .expect("a read, never an error")
            };
            let ns0 = |g| (PolicyGuardKey::NsPolicy { stripe: 0 }, g);
            let photos = |g| {
                (
                    PolicyGuardKey::BucketPolicy {
                        bucket: bucket(PHOTOS),
                    },
                    g,
                )
            };
            assert!(check(NS_A, vec![ns0(4), photos(7)]));
            assert!(
                !check(NS_A, vec![ns0(4), photos(6)]),
                "a moved bucket policy"
            );
            assert!(
                !check(NS_A, vec![ns0(3), photos(7)]),
                "a moved namespace policy"
            );
            let unknown = (
                PolicyGuardKey::BucketPolicy {
                    bucket: bucket(0x77),
                },
                1,
            );
            assert!(
                !check(NS_A, vec![ns0(4), unknown]),
                "a bucket with no record"
            );
            assert!(!check(NS_B, vec![ns0(4), photos(7)]), "A's guards under B");
        }

        /// S4.7 (SEAM-14 OD-AUZ-28): storage's step-6 re-read accepts a carried `Folder` (kind 0x0003) guard. PRESERVE:
        /// current at the 0x40 row's guard_generation. DENY: a moved folder guard, a deleted folder and A's folder
        /// under B are each "not current" (one answer, never an error), so storage refuses the read as stale.
        #[test]
        fn s47_a_carried_folder_guard_is_current_only_at_its_guard_generation() {
            use crate::lb_adapter::exec_reads::guards_current_in;
            use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};
            let mut with = seeded();
            plant_folder(&mut with, NS_A, PHOTOS, b"a/", (0x5A, 1, 3), Some(b"sd"));
            let without = seeded();
            let check = |m: &Mem, s: (u8, u8), g: u64| {
                let set = PolicyGuardSet::new(vec![
                    (
                        PolicyGuardKey::NsPolicy { stripe: 0 },
                        core::num::NonZeroU64::new(4).unwrap(),
                    ),
                    (
                        PolicyGuardKey::Folder {
                            bucket: bucket(PHOTOS),
                            prefix: nv_stx_types::FolderPrefix::new(b"a/").unwrap(),
                        },
                        core::num::NonZeroU64::new(g).unwrap(),
                    ),
                ])
                .unwrap();
                let mut snap = run(m.snapshot()).unwrap();
                run(guards_current_in(
                    &mut snap,
                    &&Stand { tenant: true },
                    &ns(s),
                    &set,
                ))
                .expect("a read, never an error")
            };
            assert!(check(&with, NS_A, 3), "current folder guard");
            assert!(!check(&with, NS_A, 2), "a moved folder guard");
            assert!(!check(&without, NS_A, 3), "a deleted folder");
            assert!(!check(&with, NS_B, 3), "A's folder under B");
        }

        /// S6.22 slice A2 (nv-stx's conditions): a PUT's head order, read in the facts' own snapshot. ALLOW: no head
        /// row is `Absent`, a summary with `tso_ordered` is `Tso`. DENY (fail-closed, never `Tso`): `tso_ordered`
        /// false, a head with no summary, a row owned by another namespace (the §3.5 owner check) and a row that does
        /// not decode are each `PreTso`. PRESERVE: the facts equal `read_exec_facts`'s in every case.
        #[test]
        fn a2_a_puts_head_order_is_tso_only_for_a_tso_ordered_summary() {
            use crate::lb_adapter::exec_reads::{HeadOrder, read_put_facts_at};
            use nv_stx_metadata::authority::ObjectHeadKey;
            use nv_stx_metadata::records::publication::{EntryKind, HeadSummary, ObjectHead};
            use nv_stx_types::name::ObjectKey;
            let key = ObjectKey::from_wire_bytes(b"k").unwrap();
            let head_key = ObjectHeadKey {
                bucket: bucket(PHOTOS),
                key: key.clone(),
            }
            .encode_in(&ns(NS_A))
            .unwrap();
            let head = |tso_ordered: bool| ObjectHead {
                current: vec![0x71; 16],
                current_kind: EntryKind::Object as i32,
                last_version_seq: 1,
                summary: Some(HeadSummary {
                    logical_length: 3,
                    etag: b"\"e\"".to_vec(),
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered,
                }),
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                payload_inline: true,
                ..Default::default()
            };
            // a head with no current version carries no summary (R-rules: none of kind, summary, manifest, inline)
            let bare = ObjectHead {
                last_version_seq: 1,
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                ..Default::default()
            };
            let order = |m: &Mem| {
                let (got, _, order, _) = run(read_put_facts_at(
                    &m,
                    &&Stand { tenant: true },
                    &ns(NS_A),
                    bucket(PHOTOS),
                    &key,
                ))
                .unwrap();
                let want = facts(m, &Stand { tenant: true }, NS_A, Some(PHOTOS)).unwrap();
                assert_eq!(got, want, "the facts are read_exec_facts' (PRESERVE)");
                order
            };
            let mut m = seeded();
            assert_eq!(order(&m), HeadOrder::Absent, "no head row");
            m.put(ns(NS_A), head_key.clone(), &head(true));
            assert_eq!(order(&m), HeadOrder::Tso);
            m.put(ns(NS_A), head_key.clone(), &head(false));
            assert_eq!(order(&m), HeadOrder::PreTso, "a head stamped before A2");
            m.put(ns(NS_A), head_key.clone(), &bare);
            assert_eq!(order(&m), HeadOrder::PreTso, "a head with no summary");
            // B's own correctly stamped head (the encoder builds it only at B's key), planted at A's key
            let b_key = ObjectHeadKey {
                bucket: bucket(PHOTOS),
                key: key.clone(),
            }
            .encode_in(&ns(NS_B))
            .unwrap();
            m.put(ns(NS_B), b_key.clone(), &head(true));
            let b_value = m.map[&b_key].clone();
            m.map.insert(head_key.clone(), b_value);
            assert_eq!(
                order(&m),
                HeadOrder::PreTso,
                "a row owned by B under A's key"
            );
            m.map.insert(head_key.clone(), vec![0xFF; 9]);
            assert_eq!(order(&m), HeadOrder::PreTso, "a row that does not decode");
        }

        /// S6.25 slice 1 item 1 (SEAM-06 §3.9 rows 9-13, INV-LK-47): a PUT's writer-lock row, read in the facts' own
        /// snapshot. PRESERVE: no row and a `released` row are `Free`, the facts equal `read_exec_facts`'s, and the
        /// lock row costs no round trip of its own (the store's trip count equals a facts-only read's, an oracle
        /// independent of the code under test). DENY (fail-closed, never `Free`): `active`, `orphaned`,
        /// `recovery-blocked` and an unknown state each refuse with `publish_refusal`'s code; a row owned by another
        /// namespace (the §3.5 owner check) and a row that does not decode refuse too.
        #[test]
        fn s625_a_puts_writer_lock_row_is_free_only_when_absent_or_released() {
            use crate::lb_adapter::exec_reads::{KeyLock, read_exec_facts_at, read_put_facts_at};
            use nv_stx_errors::lk;
            use nv_stx_metadata::authority::WriterLockKey;
            use nv_stx_metadata::records::writer_lock::WriterLock;
            use nv_stx_types::name::ObjectKey;
            let key = ObjectKey::from_wire_bytes(b"k").unwrap();
            let lock_key = |s| {
                WriterLockKey {
                    bucket: bucket(PHOTOS),
                    key: key.clone(),
                }
                .encode_in(&ns(s))
                .unwrap()
            };
            let record = |state: u32| WriterLock {
                format_version: 1,
                kind: 1,
                state,
                owner_principal: vec![8; 16],
                owner_session: vec![9; 16],
                fencing_counter: 1,
                acquired_epoch: 1,
                lock_policy_generation: 1,
                token_key_generation: 1,
                heartbeat_interval_ms: 10_000,
                orphan_after_ms: 60_000,
                ..Default::default()
            };
            let lock = |m: &Mem| {
                let before = m.trips.load(Ordering::SeqCst);
                let (got, _, _, lock) = run(read_put_facts_at(
                    &m,
                    &&Stand { tenant: true },
                    &ns(NS_A),
                    bucket(PHOTOS),
                    &key,
                ))
                .unwrap();
                let put_trips = m.trips.load(Ordering::SeqCst) - before;
                let before = m.trips.load(Ordering::SeqCst);
                run(read_exec_facts_at(
                    &m,
                    &&Stand { tenant: true },
                    &ns(NS_A),
                    Some(bucket(PHOTOS)),
                ))
                .unwrap();
                let facts_trips = m.trips.load(Ordering::SeqCst) - before;
                assert_eq!(put_trips, facts_trips, "the lock row costs no round trip");
                let want = facts(m, &Stand { tenant: true }, NS_A, Some(PHOTOS)).unwrap();
                assert_eq!(got, want, "the facts are read_exec_facts' (PRESERVE)");
                lock
            };
            let mut m = seeded();
            assert_eq!(lock(&m), KeyLock::Free, "no lock row");
            m.put(ns(NS_A), lock_key(NS_A), &record(4));
            assert_eq!(lock(&m), KeyLock::Free, "a released lock");
            for (state, code) in [
                (1, lk::LK_LOCK_HELD),
                (2, lk::LK_LOCK_ORPHANED),
                (3, lk::LK_LOCK_RECOVERY_BLOCKED),
                (9, lk::LK_UNSUPPORTED_RECORD),
            ] {
                m.put(ns(NS_A), lock_key(NS_A), &record(state));
                assert_eq!(lock(&m), KeyLock::Refuses(code), "state {state}");
            }
            // B's own released lock (the encoder builds it only at B's key), planted at A's key
            m.put(ns(NS_B), lock_key(NS_B), &record(4));
            let b_value = m.map[&lock_key(NS_B)].clone();
            m.map.insert(lock_key(NS_A), b_value);
            assert!(
                matches!(lock(&m), KeyLock::Refuses(_)),
                "a row owned by B under A's key"
            );
            m.map.insert(lock_key(NS_A), vec![0xFF; 9]);
            assert!(
                matches!(lock(&m), KeyLock::Refuses(_)),
                "a row that does not decode"
            );
        }

        /// The PUT guard fold (XO GO, 7 November 2026): the view's round also fetches the carried guards' records, so
        /// the step-6 re-read in the same snapshot makes no round trip of its own and answers exactly as the unprimed
        /// re-read does. PRESERVE: current guards stay current. DENY: a moved bucket policy, a moved namespace policy
        /// and a bucket with no record stay "not current", folded or not.
        #[test]
        fn put_guard_fold_answers_the_reread_from_the_views_round() {
            use crate::lb_adapter::exec_reads::{guards_current_in, prime_view};
            use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};
            let m = seeded();
            let ns0 = |g| (PolicyGuardKey::NsPolicy { stripe: 0 }, g);
            let on = |b: u8, g| (PolicyGuardKey::BucketPolicy { bucket: bucket(b) }, g);
            let cases = [
                (vec![ns0(4), on(PHOTOS, 7)], true, "current"),
                (vec![ns0(4), on(PHOTOS, 6)], false, "a moved bucket policy"),
                (
                    vec![ns0(3), on(PHOTOS, 7)],
                    false,
                    "a moved namespace policy",
                ),
                (vec![ns0(4), on(0x77, 1)], false, "a bucket with no record"),
            ];
            for (pairs, want, what) in cases {
                let set = PolicyGuardSet::new(
                    pairs
                        .into_iter()
                        .map(|(k, g)| (k, core::num::NonZeroU64::new(g).unwrap()))
                        .collect(),
                )
                .unwrap();
                let keys: Vec<PolicyGuardKey> = set.pairs().map(|(k, _)| k.clone()).collect();
                // (folded, unfolded): the view's round with and without the guard keys, then the re-read
                let mut answers = Vec::new();
                for fold in [true, false] {
                    let mut held = Prefetch::new(run((&m).snapshot()).unwrap());
                    let view_keys = vec![
                        BucketRecordKey {
                            bucket: bucket(PHOTOS),
                        }
                        .encode_in(&ns(NS_A))
                        .unwrap(),
                    ];
                    let start = m.trips.load(Ordering::SeqCst);
                    let guard_keys: &[PolicyGuardKey] = if fold { &keys } else { &[] };
                    run(prime_view(
                        &mut held,
                        &ns(NS_A),
                        view_keys,
                        true,
                        guard_keys,
                    ))
                    .unwrap();
                    let primed = m.trips.load(Ordering::SeqCst);
                    assert_eq!(
                        primed - start,
                        1,
                        "{what}: the view is one round, guards or not"
                    );
                    let got = run(guards_current_in(
                        &mut held,
                        &&Stand { tenant: true },
                        &ns(NS_A),
                        &set,
                    ))
                    .expect("a read, never an error");
                    let reread = m.trips.load(Ordering::SeqCst) - primed;
                    if fold {
                        assert_eq!(
                            reread, 0,
                            "{what}: folded, the re-read is answered from the view's round"
                        );
                    } else {
                        assert!(
                            reread >= 1,
                            "{what}: unfolded, the re-read makes its own round"
                        );
                    }
                    answers.push(got);
                }
                assert_eq!(
                    answers,
                    vec![want, want],
                    "{what}: the same answer folded or not"
                );
            }
        }

        // PRESERVE: the namespace view at stripe 0's generation and the Active bucket's context, in one snapshot
        #[test]
        fn an_owned_active_bucket_and_its_namespace_are_answered() {
            let m = seeded();
            let f = facts(&m, &Stand { tenant: true }, NS_A, Some(PHOTOS)).unwrap();
            assert_eq!(
                f.namespace,
                Some(stand_in(0x60).view(PolicyGeneration::new(4).unwrap()))
            );
            assert_eq!(f.bucket, Some(ctx(PHOTOS, 5)));
            assert_eq!(m.snapshots.load(Ordering::SeqCst), 1, "one snapshot");
        }

        // DENY: another namespace's bucket ID asked under B is simply absent there (its key is under A); B's own
        // namespace view still answers with B's generation (PRESERVE of the scope's own facts)
        #[test]
        fn a_bucket_of_another_namespace_is_not_answered() {
            let m = seeded();
            let f = facts(&m, &Stand { tenant: true }, NS_B, Some(PHOTOS)).unwrap();
            assert_eq!(f.bucket, None);
            assert_eq!(
                f.namespace,
                Some(stand_in(0x61).view(PolicyGeneration::new(6).unwrap()))
            );
        }

        // DENY: a Deleting or Tombstoned record is not answered; PRESERVE: the same record Active is
        #[test]
        fn only_an_active_bucket_is_answered() {
            for (state, want) in [
                (BucketState::Deleting, false),
                (BucketState::Tombstoned, false),
                (BucketState::Active, true),
            ] {
                let mut m = seeded();
                put_record(&mut m, NS_A, NS_A, 0x40, 0x40, state);
                let f = facts(&m, &Stand { tenant: true }, NS_A, Some(0x40)).unwrap();
                assert_eq!(f.bucket.is_some(), want, "{state:?}");
            }
        }

        // DENY: a record under a bucket's key naming another bucket ID is malformed state, never answered
        #[test]
        fn a_record_naming_another_bucket_is_refused() {
            let mut m = seeded();
            put_record(&mut m, NS_A, NS_A, 0x40, 0x41, BucketState::Active);
            let e = facts(&m, &Stand { tenant: true }, NS_A, Some(0x40)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
        }

        // DENY (INV-MD-05): B's own correctly stamped record (the encoder builds it only at B's key), planted at A's
        // key, is refused by the owner check; PRESERVE: at B's key it answers under B
        #[test]
        fn a_record_stamped_with_another_owner_is_refused() {
            let _g = callsite_lock();
            let mut m = seeded();
            put_record(&mut m, NS_B, NS_B, 0x40, 0x40, BucketState::Active);
            let key_of = |s| {
                BucketRecordKey {
                    bucket: bucket(0x40),
                }
                .encode_in(&ns(s))
                .unwrap()
            };
            let ok = facts(&m, &Stand { tenant: true }, NS_B, Some(0x40)).unwrap();
            assert_eq!(ok.bucket, Some(ctx(0x40, 5)));
            let b_value = m.map[&key_of(NS_B)].clone();
            m.map.insert(key_of(NS_A), b_value);
            let e = facts(&m, &Stand { tenant: true }, NS_A, Some(0x40)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_OWNERSHIP_MISMATCH);
        }

        // DENY: no stand-in for the scope gives no namespace (the caller refuses; never a default), and no stripe is
        // read for it; an absent bucket is None
        #[test]
        fn no_stand_in_gives_no_namespace_and_reads_no_stripe() {
            let m = seeded();
            let stand = Stand { tenant: true };
            let f = facts(&m, &WithView(&stand, None), NS_A, Some(0x7E)).unwrap();
            assert_eq!(f.namespace, None);
            assert_eq!(f.bucket, None);
            let stripe0 = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            }
            .encode_in(&ns(NS_A))
            .unwrap();
            assert_eq!(m.reads_of(&stripe0), 0);
        }

        /// A product catalog (S1.23 P6) holding NS_A's namespace authority (`stand_in(0x60)`), parsed in-crate as
        /// `p6_product_stand_ins_refuse_without_a_catalog_and_answer_with_one` parses it.
        fn product_catalog_for_ns_a() -> crate::catalog::ProductStandIns {
            use crate::catalog::{Catalog, ProductStandIns};
            let s = ns(NS_A);
            let doc = serde_json::json!({
                "schema": crate::catalog::SCHEMA,
                "trust_domain": "prod",
                "cluster": nv_stx_types::id::ClusterId::from_bytes([0xC1; 16]).unwrap().to_text(),
                "namespaces": [{
                    "tenant": s.tenant.to_text(),
                    "namespace": s.namespace.to_text(),
                    "tenant_mirror": 2,
                    "default_bucket_profile": "none",
                    "namespace_authority": {
                        "profile_id": NamespaceProfileId::from_bytes([0x60; 16]).unwrap().to_text(),
                        "profile_version": 2,
                        "trust_class": "trusted-infrastructure",
                        "namespace_epoch": 3,
                        "storage_format_version": 1,
                        "authz_selection": "0001",
                        "read_audit": "not-required",
                        "storage_provider_profile_generation": 5,
                    },
                }],
            });
            let (cat, _) =
                Catalog::parse_unsigned(&serde_json::to_vec(&doc).unwrap(), |_| Ok(())).unwrap();
            ProductStandIns::Catalog(std::sync::Arc::new(cat))
        }

        // SEAM-03 OD-MD-36: (C1; S1.23 P3b-2, the exec reads now in every build) DENY: a product build without a
        // catalog (`ProductStandIns::None`) gives no namespace authority, so storage refuses the `Dispatch` before any
        // namespace read: NsPolicy stripe 0 is never read, no endpoint is answered, and no stand-in value appears
        #[test]
        fn exec_reads_over_product_stand_ins_none_answer_no_namespace() {
            let m = seeded();
            let f = facts(
                &m,
                crate::catalog::ProductStandIns::None,
                NS_A,
                Some(PHOTOS),
            )
            .unwrap();
            assert_eq!(
                f.namespace, None,
                "no namespace authority without a catalog"
            );
            assert!(f.endpoints.is_empty(), "no endpoint without a catalog");
            let stripe0 = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            }
            .encode_in(&ns(NS_A))
            .unwrap();
            assert_eq!(m.reads_of(&stripe0), 0, "no namespace read");
        }

        // PRESERVE twin (the SEAM-03 owner's C3): the same exec read over product stand-ins holding a catalog with
        // NS_A's namespace answers the catalog's namespace authority at NsPolicy stripe 0's generation, and the
        // owned Active bucket's context, in one snapshot (default build: no bed source, no test-doubles stand-ins)
        #[test]
        fn exec_reads_over_a_product_catalog_answer_its_namespace() {
            let m = seeded();
            let f = facts(&m, product_catalog_for_ns_a(), NS_A, Some(PHOTOS)).unwrap();
            assert_eq!(
                f.namespace,
                Some(stand_in(0x60).view(PolicyGeneration::new(4).unwrap()))
            );
            assert_eq!(f.bucket, Some(ctx(PHOTOS, 5)));
            assert_eq!(m.snapshots.load(Ordering::SeqCst), 1, "one snapshot");
            // DENY half of the twin: the catalog holds NS_A only, so NS_B (same tenant) gets no namespace authority
            let other = facts(&m, product_catalog_for_ns_a(), NS_B, None).unwrap();
            assert_eq!(other.namespace, None);
        }

        // DENY: a namespace with a stand-in but no NsPolicy stripe 0 is malformed state (a structural key)
        #[test]
        fn a_missing_stripe_zero_is_malformed() {
            let mut m = seeded();
            let stripe0 = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            }
            .encode_in(&ns(NS_A))
            .unwrap();
            m.map.remove(&stripe0);
            let e = facts(&m, &Stand { tenant: true }, NS_A, None).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
        }

        // DENY: a lost quorum is an error, never empty facts
        #[test]
        fn a_store_failure_is_an_error() {
            let mut m = seeded();
            m.down = true;
            let e = facts(&m, &Stand { tenant: true }, NS_A, Some(PHOTOS)).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_QUORUM_UNAVAILABLE);
        }

        // PRESERVE: the fixture's endpoint row of A; DENY: none for B, and none from a source that holds no rows
        #[test]
        fn endpoints_are_the_asked_scopes_only() {
            let fx = fixture();
            let mut m = seeded();
            let f = facts(&m, &fx, NS_A, None).unwrap();
            assert_eq!(
                f.endpoints,
                vec![(endpoint(0x45), EndpointGeneration::new(7).unwrap())]
            );
            m.map.clear();
            let stand = Stand { tenant: true };
            let none = facts(&m, &WithView(&stand, None), NS_B, None).unwrap();
            assert!(none.endpoints.is_empty());
            assert!((&fx).endpoints_of(&ns(NS_B)).is_empty());
            assert!(NoStandIns.endpoints_of(&ns(NS_A)).is_empty());
        }

        // DENY (INV-DM-11): a confidential stand-in is refused, as ReadPolicyState refuses it; PRESERVE: the same
        // stand-in trusted-infrastructure answers
        #[test]
        fn a_confidential_stand_in_is_refused() {
            let m = seeded();
            let stand = Stand { tenant: true };
            let mut confidential = stand_in(0x60);
            confidential.trust_class = TrustClass::ConfidentialNamespace;
            let e = facts(&m, &WithView(&stand, Some(confidential)), NS_A, None).unwrap_err();
            assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
            let ok = facts(&m, &WithView(&stand, Some(stand_in(0x60))), NS_A, None).unwrap();
            assert!(ok.namespace.is_some());
        }

        /// S6.11 A: read hints are keys only, remembered per object head key when the GET's prefetch drops, and handed
        /// back only under the asking scope's own (tenant, namespace) header. ALLOW: namespace A gets its key back.
        /// DENY: namespace B of the same tenant, asking with A's head-key bytes, gets none of A's keys; a read log past
        /// HINT_MAX_KEYS forgets the object.
        #[test]
        fn s6_11_a_hints_stay_in_their_namespace_and_are_bounded() {
            use crate::lb_adapter::Prefetch;
            use crate::lb_adapter::exec_reads::{
                GetHints, HINT_MAX_KEYS, hinted_keys, remember_reads,
            };
            use std::sync::Arc;
            let m = seeded();
            let hints = Arc::new(GetHints::default());
            let head_a = nv_stx_metadata::authority::ObjectHeadKey {
                bucket: bucket(0x40),
                key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap(),
            }
            .encode_in(&ns(NS_A))
            .unwrap();
            let stripe = |s: (u8, u8), n| {
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: n,
                }
                .encode_in(&ns(s))
                .unwrap()
            };
            let (ka, kb) = (stripe(NS_A, 1), stripe(NS_B, 1));

            let mut snap = run((&m).snapshot()).unwrap();
            let mut pf = Prefetch::new(&mut snap);
            remember_reads(&mut pf, &hints, head_a.clone(), None);
            // a foreign key cannot be read under A's scope in the product; here it shows the header filter
            for k in [ka.clone(), kb.clone()] {
                run(pf.get(k)).unwrap();
            }
            drop(pf);
            assert_eq!(hints.len(), 1);
            assert_eq!(
                hinted_keys(&hints, &ns(NS_A), &head_a).unwrap(),
                vec![ka.clone()]
            );
            // B, asking with A's head-key bytes, never gets A's key; only a key under B's own header passes
            assert_eq!(
                hinted_keys(&hints, &ns(NS_B), &head_a).unwrap(),
                vec![kb.clone()]
            );

            // past the bound: the object is forgotten, never remembered in part
            let mut snap = run((&m).snapshot()).unwrap();
            let mut pf = Prefetch::new(&mut snap);
            remember_reads(&mut pf, &hints, head_a.clone(), None);
            for n in 0..=HINT_MAX_KEYS {
                let mut k = ka.clone();
                k.push(u8::try_from(n).unwrap());
                run(pf.get(k)).unwrap();
            }
            drop(pf);
            assert_eq!(hints.len(), 0);
            assert!(hinted_keys(&hints, &ns(NS_A), &head_a).unwrap().is_empty());
        }
    }

    // --- q192 (i): namespace_owner from the stored NamespaceOwnership 0x02 and TenantRecord 0x01 rows -----------------

    mod q192_namespace_owner {
        use super::*;
        use nv_stx_metadata::authority::{MetadataScope, NamespaceOwnershipKey, TenantRecordKey};
        use nv_stx_metadata::records::namespace_create::{
            NAMESPACE_OWNERSHIP_ACTIVE, NamespaceOwnership,
        };
        use nv_stx_metadata::records::tenant_record::{
            TENANT_ACTIVE, TENANT_SUSPENDED, TenantRecord,
        };

        /// Namespace A's tenant root as the rows name it (the catalog stand-in `Stand` lists 0x5B for A).
        const ROOT: u8 = 0x5C;

        fn pid(b: u8) -> PrincipalId {
            PrincipalId::from_bytes([b; 16]).unwrap()
        }

        /// `Stand` with its namespace owner replaced by `.1` for every namespace (`None`: the product path's, no
        /// catalog row).
        struct Owner<'a>(&'a Stand, Option<PrincipalId>);

        impl crate::lb_adapter::seal::Sealed for &Owner<'_> {}

        impl GuardStandIns for &Owner<'_> {
            fn principal_mirror(&self, s: &NamespaceScope, p: &PrincipalId) -> Option<NonZeroU64> {
                self.0.principal_mirror(s, p)
            }
            fn tenant_mirror(&self, s: &NamespaceScope) -> Option<NonZeroU64> {
                self.0.tenant_mirror(s)
            }
            fn namespace_owner(&self, _: &NamespaceScope) -> Option<PrincipalId> {
                self.1
            }
            fn namespace_authority(&self, s: &NamespaceScope) -> Option<NamespaceAuthorityStandIn> {
                self.0.namespace_authority(s)
            }
        }

        /// The writers' own keys (independent of the adapter's builder): the NamespaceOwnership key as the read-only
        /// namespace-authority scope encodes it, and the TenantRecord key's bytes.
        fn ownership_key(s: NamespaceScope) -> Vec<u8> {
            let read = MetadataScope::for_test_namespace_authz_read(
                s.tenant,
                s.namespace,
                pid(0x01),
                nv_stx_errors::Deadline::after(
                    std::time::Instant::now(),
                    std::time::Duration::from_secs(5),
                ),
            );
            nv_stx_metadata::authority::RecordKey::encode(
                &NamespaceOwnershipKey { scope: s },
                &read,
            )
            .unwrap()
        }
        fn tenant_key(s: NamespaceScope) -> Vec<u8> {
            TenantRecordKey { tenant: s.tenant }.key_bytes().unwrap()
        }

        /// Stores `body` at `key` with the owner stamp `(tenant, namespace)`, read back through CP-019's decoder.
        fn put_stamped<R: Record>(
            m: &mut Mem,
            key: Vec<u8>,
            body: &R,
            tenant: [u8; 16],
            namespace: [u8; 16],
        ) {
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
                owner_tenant: tenant,
                owner_namespace: namespace,
                record_revision: 1,
                required_caps: Vec::new(),
                ext: Vec::new(),
            };
            m.map.insert(key, encode_value(&kh, &h, &b).unwrap());
        }

        /// The ownership row of `at` naming the pair `named`, as `create_namespace` writes it (infrastructure: no owner
        /// stamp).
        fn plant_ownership(m: &mut Mem, at: NamespaceScope, named: NamespaceScope) {
            put_stamped(
                m,
                ownership_key(at),
                &NamespaceOwnership {
                    namespace_id: named.namespace.as_bytes().to_vec(),
                    tenant_id: named.tenant.as_bytes().to_vec(),
                    created_unix_ms: 1_800_000_000_000,
                    state: NAMESPACE_OWNERSHIP_ACTIVE,
                },
                [0; 16],
                [0; 16],
            );
        }

        /// `at`'s tenant's TenantRecord, root `root`, in `state`, as `create_tenant` writes it (stamped with its tenant).
        fn plant_tenant(m: &mut Mem, at: NamespaceScope, root: u8, state: u32) {
            put_stamped(
                m,
                tenant_key(at),
                &TenantRecord {
                    tenant_id: at.tenant.as_bytes().to_vec(),
                    root_principal: vec![root; 16],
                    state,
                    state_generation: 1,
                    name: "tenant-a".into(),
                },
                *at.tenant.as_bytes(),
                [0; 16],
            );
        }

        /// `seeded()` plus namespace A's two rows as the API writes them, with root [`ROOT`].
        fn api_created() -> Mem {
            let mut m = seeded();
            plant_ownership(&mut m, ns(NS_A), ns(NS_A));
            plant_tenant(&mut m, ns(NS_A), ROOT, TENANT_ACTIVE);
            m
        }

        fn owner_of<G: GuardStandIns>(m: &Mem, stand: G, e: u8, g: u64) -> Option<PrincipalId> {
            let r = req(e, g, vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
            call(&adapter_both(), m, stand, &lb(), &r)
                .unwrap()
                .namespace_owner
        }

        /// ALLOW: an API-created namespace (its rows, no catalog owner) answers its tenant root, read in the answer's one
        /// snapshot and its two round trips, each owner row read once; with a catalog owner that agrees, the same root.
        #[test]
        fn ct_md_65_q192_policy_state_answers_the_stored_tenant_root_in_its_one_snapshot() {
            let m = api_created();
            let stand = Stand { tenant: true };
            let r = req(0x45, 7, all_kinds(), Some(b"photos"));
            let a = call(&adapter_both(), &m, &Owner(&stand, None), &lb(), &r).unwrap();
            assert_eq!(a.namespace_owner, Some(pid(ROOT)));
            assert_eq!(m.snapshots.load(Ordering::SeqCst), 1, "one snapshot");
            assert_eq!(m.trips.load(Ordering::SeqCst), 2, "D37's two rounds");
            assert_eq!(m.reads_of(&ownership_key(ns(NS_A))), 1);
            assert_eq!(m.reads_of(&tenant_key(ns(NS_A))), 1);
            // the rest of the answer is unchanged by the rows
            let before = call(&adapter_both(), &seeded(), &stand, &lb(), &r).unwrap();
            assert_eq!(
                (a.guards, a.bucket, a.bucket_owner),
                (before.guards, before.bucket, before.bucket_owner)
            );
            // a catalog owner naming the same root answers it
            assert_eq!(
                owner_of(&m, &Owner(&stand, Some(pid(ROOT))), 0x45, 7),
                Some(pid(ROOT))
            );
        }

        /// DENY (mismatch): the rows and the catalog both name an owner and they differ: no owner, never either one.
        #[test]
        fn ct_md_65_q192_a_stored_root_and_a_differing_catalog_owner_answer_none() {
            let m = api_created();
            let stand = Stand { tenant: true };
            assert_eq!(
                owner_of(&m, &stand, 0x45, 7),
                None,
                "catalog 0x5B, rows 0x5C"
            );
            // PRESERVE: the bed's catalog namespace with no rows keeps its stand-in owner
            assert_eq!(owner_of(&seeded(), &stand, 0x45, 7), Some(pid(0x5B)));
        }

        /// DENY (tenancy): rows that do not prove the endpoint's pair belongs to an Active tenant answer no owner, and
        /// the catalog stand-in never stands in for them: an ownership row naming another tenant or namespace, a
        /// suspended tenant, an ownership row with no tenant record. A sibling namespace of the same tenant with no
        /// ownership row of its own is not owned through A's.
        #[test]
        fn ct_md_65_q192_deny_rows_of_another_tenant_or_namespace_answer_none_never_the_stand_in() {
            let stand = Stand { tenant: true };
            let listed = Owner(&stand, Some(pid(ROOT)));
            let other_tenant = scope(0x12, NS_A.1);
            let other_ns = ns(NS_B);
            for (what, named) in [
                ("another tenant", other_tenant),
                ("another namespace", other_ns),
            ] {
                let mut m = seeded();
                plant_ownership(&mut m, ns(NS_A), named);
                plant_tenant(&mut m, ns(NS_A), ROOT, TENANT_ACTIVE);
                assert_eq!(owner_of(&m, &listed, 0x45, 7), None, "{what}");
            }
            let mut suspended = seeded();
            plant_ownership(&mut suspended, ns(NS_A), ns(NS_A));
            plant_tenant(&mut suspended, ns(NS_A), ROOT, TENANT_SUSPENDED);
            assert_eq!(owner_of(&suspended, &listed, 0x45, 7), None, "suspended");
            let mut no_tenant = seeded();
            plant_ownership(&mut no_tenant, ns(NS_A), ns(NS_A));
            assert_eq!(
                owner_of(&no_tenant, &listed, 0x45, 7),
                None,
                "no tenant record"
            );
            // B (same tenant 0x11, endpoint 0x46) has no ownership row: A's rows never answer for it
            let m = api_created();
            assert_eq!(owner_of(&m, &Owner(&stand, None), 0x46, 1), None, "sibling");
            // PRESERVE on the same fixture: A's own endpoint answers its root
            assert_eq!(owner_of(&m, &Owner(&stand, None), 0x45, 7), Some(pid(ROOT)));
        }

        /// DENY (unlisted): no rows and no catalog owner is no owner; the fallback invents none.
        #[test]
        fn ct_md_65_q192_deny_no_rows_and_no_catalog_owner_answer_none() {
            let stand = Stand { tenant: true };
            assert_eq!(owner_of(&seeded(), &Owner(&stand, None), 0x45, 7), None);
            // Stand lists no owner for B
            assert_eq!(owner_of(&seeded(), &stand, 0x46, 1), None);
        }

        /// DENY (integrity): an owner row that fails the §3.5 checks is the answer's error (its existing mapping),
        /// never a silent `None` and never the stand-in.
        #[test]
        fn ct_md_65_q192_a_malformed_owner_row_is_the_answers_error_never_none() {
            let _guard = callsite_lock();
            let stand = Stand { tenant: true };
            let r = req(0x45, 7, vec![PolicyGuardKey::NsPolicy { stripe: 3 }], None);
            // tenant 0x12's TenantRecord value (stamped for 0x12) stored under A's tenant key
            let other = scope(0x12, NS_A.1);
            let mut scratch = Mem::default();
            plant_tenant(&mut scratch, other, ROOT, TENANT_ACTIVE);
            let foreign = scratch.map.remove(&tenant_key(other)).unwrap();
            let mut m = seeded();
            plant_ownership(&mut m, ns(NS_A), ns(NS_A));
            m.map.insert(tenant_key(ns(NS_A)), foreign);
            assert_eq!(
                call(&adapter_both(), &m, &stand, &lb(), &r),
                Err(nv_stx_errors::md::MD_OWNERSHIP_MISMATCH)
            );
            // an ownership row that is not a value (its CRC and header fail)
            let mut m = seeded();
            m.map
                .insert(ownership_key(ns(NS_A)), b"not a value".to_vec());
            assert_eq!(
                call(&adapter_both(), &m, &stand, &lb(), &r),
                Err(nv_stx_errors::md::MD_VALUE_MALFORMED)
            );
        }
    }
}
