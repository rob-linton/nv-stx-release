//! `LbAdapter::serve_broker` (S4.2 slice c, §3.11 `KeyPrefix` search), both halves of authorization and tenancy, over
//! a store of real encoded records and the sealed fixture's ports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::num::NonZeroU16;
use core::task::{Context, Poll, Waker};

use super::*;
use crate::lb_adapter::{
    AdapterPorts, MembershipFact, NamespaceAuthorityStandIn, PrincipalFacts, ReadAudit,
};
use crate::record_value::encode_owned;
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::token_seal::RingKeyState;
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_metadata::authority::{
    BucketRecordKey, IndexEntryKey, NamespaceKey, ObjectHeadKey, PolicyStripeKey, Record, STRIPES,
    StripeScope,
};
use nv_stx_metadata::key::IndexValue;
use nv_stx_metadata::records::index::IndexWatermark;
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, Versioning,
};
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, PolicyStripe,
};
use nv_stx_types::generation::{
    BucketGeneration, NamespaceEpoch, PipelineGeneration, ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, ClusterId, InternalGenerationId, NamespaceId, NamespaceProfileId,
    SecurityDomainId, TenantId,
};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::PrincipalKind;
use nv_stx_types::profile::{Selection, TrustClass};
use nv_stx_types::{BucketContext, BucketEncryptionSummary, EncryptionSummary};

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}
fn a() -> NamespaceScope {
    ns(0x22)
}
fn b() -> NamespaceScope {
    ns(0x23)
}
fn p(x: u8) -> PrincipalId {
    PrincipalId::from_bytes([x; 16]).unwrap()
}
/// The owner of A's `photos` and of B's `photos`; an Active member of A only.
const OWNER: u8 = 0x50;
/// An Active member of A who owns A's `alpha`, not `photos`.
const OTHER: u8 = 0x51;
/// A principal with no membership anywhere.
const STRANGER: u8 = 0x52;

fn member(t: u8) -> PrincipalFacts {
    PrincipalFacts {
        kind: PrincipalKind::LocalUser,
        home: nv_stx_types::principal::PrincipalHome::Tenant(
            TenantId::from_bytes([t; 16]).unwrap(),
        ),
        membership: MembershipFact::Active,
    }
}

fn stand_in() -> NamespaceAuthorityStandIn {
    NamespaceAuthorityStandIn {
        profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
    }
}

fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(fixture_parts()).unwrap()
}

fn put<R: Record>(m: &mut MemPolicyStore, owner: &NamespaceScope, key: Vec<u8>, body: &R) {
    let v = encode_owned(owner, &key, body).unwrap();
    m.insert(key, v);
}

fn bucket_ctx(id: u8) -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes([id; 16]).unwrap(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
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

/// One Active bucket `name` (ID `id`, owner `owner`) of `s`, with its catalog entry, record and stripe 0.
fn seed_bucket(m: &mut MemPolicyStore, s: &NamespaceScope, name: &str, id: u8, owner: u8) {
    let k02 = BucketNameKey {
        name: name.as_bytes().to_vec(),
    }
    .encode_in(s)
    .unwrap();
    put(
        m,
        s,
        k02,
        &BucketNameEntry {
            bucket_id: vec![id; 16],
            owner_principal: vec![owner; 16],
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        },
    );
    let bucket = BucketId::from_bytes([id; 16]).unwrap();
    put(
        m,
        s,
        BucketRecordKey { bucket }.encode_in(s).unwrap(),
        &BucketRecord {
            bucket_id: vec![id; 16],
            name: name.as_bytes().to_vec(),
            owner_principal: vec![owner; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 9,
            state: BucketState::Active as i32,
            context: bucket_ctx(id).to_cbe_vec(),
        },
    );
    let k = PolicyStripeKey {
        scope: StripeScope::Bucket(bucket),
        stripe: 0,
    }
    .encode_in(s)
    .unwrap();
    put(
        m,
        s,
        k,
        &PolicyStripe {
            policy_generation: 9,
        },
    );
}

fn object(m: &mut MemPolicyStore, s: &NamespaceScope, id: u8, k: &str, kind: EntryKind) {
    let key = ObjectHeadKey {
        bucket: BucketId::from_bytes([id; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
    }
    .encode_in(s)
    .unwrap();
    let object = kind == EntryKind::Object;
    put(
        m,
        s,
        key,
        &ObjectHead {
            current: vec![0x77; 16],
            current_kind: kind as i32,
            last_version_seq: 1,
            manifest_root: object.then(|| ManifestRootRef {
                manifest_id: vec![0x34; 16],
                page_count: 1,
                root_digest: vec![0xAB; 32],
                page_format_version: 1,
            }),
            summary: Some(HeadSummary {
                logical_length: if object { 4_000 } else { 0 },
                etag: if object { b"\"e1\"".to_vec() } else { vec![] },
                last_modified_ns: 1_762_000_000_123_456_789,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 1,
            last_commit_id: vec![0x99; 16],
            ..Default::default()
        },
    );
}

/// A: `photos` (0x42, OWNER) with `a.txt`, `photos/1.jpg`, `photos/2.jpg`, `zz` and the delete marker `gone`;
/// `alpha` (0x43, OTHER) with `secret-a`. B: `photos` (0x44, OWNER) with `secret-b`, and `only-b` (0x45, OWNER).
fn store() -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    for s in [a(), b()] {
        for stripe in 0..STRIPES {
            let k = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&s)
            .unwrap();
            put(
                &mut m,
                &s,
                k,
                &PolicyStripe {
                    policy_generation: 4,
                },
            );
        }
    }
    seed_bucket(&mut m, &a(), "photos", 0x42, OWNER);
    seed_bucket(&mut m, &a(), "alpha", 0x43, OTHER);
    seed_bucket(&mut m, &b(), "photos", 0x44, OWNER);
    seed_bucket(&mut m, &b(), "only-b", 0x45, OWNER);
    for k in ["a.txt", "photos/1.jpg", "photos/2.jpg", "zz"] {
        object(&mut m, &a(), 0x42, k, EntryKind::Object);
    }
    object(&mut m, &a(), 0x42, "gone", EntryKind::DeleteMarker);
    object(&mut m, &a(), 0x43, "secret-a", EntryKind::Object);
    object(&mut m, &b(), 0x44, "secret-b", EntryKind::Object);
    m
}

type Fx<'a> = LbAdapter<
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    MemPolicyStore,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
>;

fn adapter(fx: &LbAdapterFixture) -> Fx<'_> {
    adapter_on(fx, store())
}

fn adapter_on(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
    LbAdapter::new(AdapterPorts {
        endpoints: fx,
        assignments: fx,
        store,
        guards: fx,
        opener: fx,
        clock: fx,
        ring: fx,
        holders: fx,
        cluster: fx.cluster(),
    })
}

fn request(
    who: u8,
    scope: NamespaceScope,
    bucket: &str,
    prefix: &str,
    page: u16,
    cursor: Option<Vec<u8>>,
) -> Vec<u8> {
    broker::encode_request(&BrokerRequest {
        principal: p(who),
        scope,
        trace: None,
        op: BrokerOp::Search(SearchKeyPrefix {
            bucket: BucketName::new(bucket).unwrap(),
            key_prefix: prefix.as_bytes().to_vec(),
            page_size: NonZeroU16::new(page).unwrap(),
            cursor,
            content_type: None,
        }),
    })
    .unwrap()
}

/// [`request`] in A's `photos` with the S4.2 (d) `content_type` filter.
fn indexed(who: u8, prefix: &str, ct: &str, page: u16, cursor: Option<Vec<u8>>) -> Vec<u8> {
    let mut r = broker::decode_request(&request(who, a(), "photos", prefix, page, cursor)).unwrap();
    let BrokerOp::Search(s) = &mut r.op else {
        panic!("not a search")
    };
    s.content_type = Some(ct.into());
    broker::encode_request(&r).unwrap()
}

/// [`store`] with A's `photos` (0x42) built-in content-type definition in `state` (none for `None`) and these
/// IndexEntry rows of `(content type, key, generation byte)`; every head of the store names generation 0x77.
fn indexed_store(state: Option<IndexState>, entries: &[(&str, &str, u8)]) -> MemPolicyStore {
    let mut m = store();
    let bucket = BucketId::from_bytes([0x42; 16]).unwrap();
    if let Some(state) = state {
        let wm = IndexWatermark {
            snapshot_ts: 9,
            frontier: vec![3; usize::from(nv_stx_metadata::authority::OUTBOX_PARTITIONS)],
        };
        let key = IndexDefinitionKey {
            bucket,
            field_id: FIELD_CONTENT_TYPE,
        }
        .encode_in(&a())
        .unwrap();
        put(
            &mut m,
            &a(),
            key,
            &IndexDefinition::builtin_content_type([0x42; 16], state, Some(wm)),
        );
    }
    for (ct, k, g) in entries {
        let key = IndexEntryKey {
            bucket,
            field_id: FIELD_CONTENT_TYPE,
            value: IndexValue::Str((*ct).into()),
            key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
            generation: InternalGenerationId::from_bytes([*g; 16]).unwrap(),
        }
        .encode_in(&a())
        .unwrap();
        put(&mut m, &a(), key, &IndexEntry {});
    }
    m
}

const ENTRIES: &[(&str, &str, u8)] = &[
    ("text/plain", "a.txt", 0x77),
    ("text/plain", "photos/1.jpg", 0x77),
    // an entry of an overwritten version: its head names 0x77, so it is never a hit
    ("text/plain", "photos/2.jpg", 0x66),
    ("text/plain", "zz", 0x77),
    // the delete marker's head is not listable
    ("text/plain", "gone", 0x77),
    ("image/jpeg", "photos/2.jpg", 0x77),
];

/// S4.2 (d), INV-MD-28: no definition, or one that is `Building`, answers `MD_INDEX_NOT_READY` (never a page); a
/// `Ready` one answers its current, listable hits with its watermark, narrowed by the prefix, paged by its own cursor.
#[test]
fn an_indexed_search_answers_only_through_a_ready_index() {
    let fx = fixture();
    for state in [None, Some(IndexState::Building)] {
        let f = adapter_on(&fx, indexed_store(state, ENTRIES));
        assert_eq!(
            refused(&f, &indexed(OWNER, "", "text/plain", 1000, None)).1,
            md::MD_INDEX_NOT_READY,
            "{state:?}"
        );
    }
    let f = adapter_on(&fx, indexed_store(Some(IndexState::Ready), ENTRIES));
    let all = page(&f, &indexed(OWNER, "", "text/plain", 1000, None));
    assert_eq!(keys(&all), ["a.txt", "photos/1.jpg", "zz"]);
    assert_eq!(all.next, None);
    let wm = all.watermark.clone().unwrap();
    assert_eq!((wm.snapshot_ts, wm.frontier[0]), (9, 3));
    assert_eq!(all.hits[0].logical_length, 4_000);
    assert_eq!(
        keys(&page(
            &f,
            &indexed(OWNER, "photos/", "text/plain", 1000, None)
        )),
        ["photos/1.jpg"]
    );
    assert_eq!(
        keys(&page(&f, &indexed(OWNER, "", "image/jpeg", 1000, None))),
        ["photos/2.jpg"]
    );
    // a value with no entries is an empty last page, still with its watermark
    let none = page(&f, &indexed(OWNER, "", "image/png", 1000, None));
    assert!(none.hits.is_empty() && none.watermark.is_some() && none.next.is_none());
    // a page of 1 walks every hit once through its cursor
    let mut got = Vec::new();
    let mut cursor = None;
    for _ in 0..10 {
        let p = page(&f, &indexed(OWNER, "", "text/plain", 1, cursor.take()));
        got.extend(keys(&p));
        match p.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    assert_eq!(got, ["a.txt", "photos/1.jpg", "zz"]);
    // the prefix search without the filter is unchanged: no watermark
    assert!(
        page(&f, &request(OWNER, a(), "photos", "", 1000, None))
            .watermark
            .is_none()
    );
}

/// Authz and tenancy, both halves, for the indexed search: the admission runs before the index is read, so a
/// principal without `s3:ListBucket` (OTHER) and a namespace the principal is not a member of (B) get the one
/// concealed answer even when A's index is Ready, never A's entries; the owner (ALLOW) is answered. A cursor of
/// the indexed search never opens the prefix search, or a search for another content type.
#[test]
fn an_indexed_search_is_admitted_first_and_its_cursor_binds_the_filter() {
    let fx = fixture();
    let f = adapter_on(&fx, indexed_store(Some(IndexState::Ready), ENTRIES));
    // DENY (authz): OTHER is not allowed s3:ListBucket on A's photos
    assert_eq!(
        refused(&f, &indexed(OTHER, "", "text/plain", 1000, None)).1,
        err::ERR_CONCEALED_NOT_FOUND
    );
    // DENY (tenancy): the same request selecting B is admitted only through the principal's membership there, so it is
    // the one concealed answer before any index of either namespace is read
    let mut r = broker::decode_request(&indexed(OWNER, "", "text/plain", 1000, None)).unwrap();
    r.scope = b();
    assert_eq!(
        refused(&f, &broker::encode_request(&r).unwrap()).1,
        err::ERR_CONCEALED_NOT_FOUND
    );
    // ALLOW: the owner
    assert_eq!(
        page(&f, &indexed(OWNER, "", "text/plain", 1000, None))
            .hits
            .len(),
        3
    );
    let c = page(&f, &indexed(OWNER, "", "text/plain", 1, None))
        .next
        .unwrap();
    assert_eq!(
        refused(&f, &request(OWNER, a(), "photos", "", 1, Some(c.clone()))).1,
        md::MD_TOKEN_INVALID
    );
    assert_eq!(
        refused(&f, &indexed(OWNER, "", "image/jpeg", 1, Some(c))).1,
        md::MD_TOKEN_INVALID
    );
}

fn answer(f: &Fx<'_>, role: ServiceRole, body: &[u8]) -> (Vec<u8>, BrokerAnswer) {
    let bytes = run(f.serve_broker(role, body));
    let a = broker::decode_answer(&bytes).unwrap();
    (bytes, a)
}

fn page(f: &Fx<'_>, body: &[u8]) -> SearchPage {
    match answer(f, ServiceRole::Agent, body).1 {
        BrokerAnswer::Page(p) => p,
        BrokerAnswer::Refused(c) => panic!("refused {c:?}"),
        BrokerAnswer::Indexes(_) => panic!("an index list answered a search"),
    }
}

fn refused(f: &Fx<'_>, body: &[u8]) -> (Vec<u8>, nv_stx_errors::ErrorCode) {
    match answer(f, ServiceRole::Agent, body) {
        (b, BrokerAnswer::Refused(c)) => (b, c),
        (_, BrokerAnswer::Page(p)) => panic!("answered {} hits", p.hits.len()),
        (_, BrokerAnswer::Indexes(l)) => panic!("answered {} indexes", l.indexes.len()),
    }
}

fn keys(p: &SearchPage) -> Vec<String> {
    p.hits
        .iter()
        .map(|h| String::from_utf8(h.key.clone()).unwrap())
        .collect()
}

#[test]
fn the_owner_finds_its_own_objects_by_prefix_and_pages_through_them() {
    let fx = fixture();
    let f = adapter(&fx);
    // ALLOW (authz + tenancy): the owner and Active member of A, in A's `photos`; the delete marker is not a hit
    let all = page(&f, &request(OWNER, a(), "photos", "", 1000, None));
    assert_eq!(keys(&all), ["a.txt", "photos/1.jpg", "photos/2.jpg", "zz"]);
    assert!(all.next.is_none());
    assert_eq!(all.hits[0].logical_length, 4_000);
    assert_eq!(all.hits[0].last_modified_ms, 1_762_000_000_123);
    let pre = page(&f, &request(OWNER, a(), "photos", "photos/", 1000, None));
    assert_eq!(keys(&pre), ["photos/1.jpg", "photos/2.jpg"]);
    // two pages of two, the cursor carrying the position
    let one = page(&f, &request(OWNER, a(), "photos", "", 2, None));
    assert_eq!(keys(&one), ["a.txt", "photos/1.jpg"]);
    let two = page(&f, &request(OWNER, a(), "photos", "", 2, one.next.clone()));
    assert_eq!(keys(&two), ["photos/2.jpg", "zz"]);
    assert!(two.next.is_none());
}

#[test]
fn authz_deny_and_allow_list_bucket_through_the_principal() {
    let fx = fixture();
    let f = adapter(&fx);
    // DENY: an Active member of A who does not own `photos` (owner-only, no provider selected)
    let (deny, c) = refused(&f, &request(OTHER, a(), "photos", "", 10, None));
    assert_eq!(c, err::ERR_CONCEALED_NOT_FOUND);
    // ALLOW: the same principal on the bucket it owns
    assert_eq!(
        keys(&page(&f, &request(OTHER, a(), "alpha", "", 10, None))),
        ["secret-a"]
    );
    // DENY: a principal with no membership, even naming a bucket that exists; the same bytes as above
    let (stranger, _) = refused(&f, &request(STRANGER, a(), "photos", "", 10, None));
    assert_eq!(stranger, deny);
}

#[test]
fn tenancy_deny_and_allow_another_namespace_or_bucket_is_concealed() {
    let fx = fixture();
    let f = adapter(&fx);
    let (absent, c) = refused(&f, &request(OWNER, a(), "nothing-here", "", 10, None));
    assert_eq!(c, err::ERR_CONCEALED_NOT_FOUND);
    // DENY: B's bucket names, from A (a bucket only in B; the same name in B never leaks B's keys)
    let (only_b, _) = refused(&f, &request(OWNER, a(), "only-b", "", 10, None));
    assert_eq!(only_b, absent);
    assert!(
        !keys(&page(&f, &request(OWNER, a(), "photos", "", 10, None)))
            .contains(&"secret-b".to_owned())
    );
    // DENY: selecting B, where the owner of B's buckets is not a member (the selection is never authority)
    let (in_b, _) = refused(&f, &request(OWNER, b(), "photos", "", 10, None));
    assert_eq!(in_b, absent);
    // DENY: a namespace with no authority view at all
    let (no_view, _) = refused(&f, &request(OWNER, ns(0x29), "photos", "", 10, None));
    assert_eq!(no_view, absent);
    // ALLOW: the same principal in its own namespace
    assert_eq!(
        page(&f, &request(OWNER, a(), "photos", "zz", 10, None))
            .hits
            .len(),
        1
    );
}

#[test]
fn a_cursor_never_moves_to_another_bucket_query_or_principal() {
    let fx = fixture();
    let f = adapter(&fx);
    let one = page(&f, &request(OWNER, a(), "photos", "", 1, None));
    let t = one.next.clone().unwrap();
    // DENY: another prefix, another principal's search of its own bucket, a forged cursor
    let (_, c) = refused(
        &f,
        &request(OWNER, a(), "photos", "photos/", 1, Some(t.clone())),
    );
    assert_eq!(c, md::MD_TOKEN_INVALID);
    let (_, c) = refused(&f, &request(OTHER, a(), "alpha", "", 1, Some(t.clone())));
    assert_eq!(c, md::MD_TOKEN_INVALID);
    let mut forged = t.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let (_, c) = refused(&f, &request(OWNER, a(), "photos", "", 1, Some(forged)));
    assert_eq!(c, md::MD_TOKEN_INVALID);
    // ALLOW: the same search continues
    assert_eq!(
        keys(&page(&f, &request(OWNER, a(), "photos", "", 1, Some(t)))),
        ["photos/1.jpg"]
    );
}

#[test]
fn only_the_agent_is_served_and_a_malformed_body_reads_nothing() {
    let fx = fixture();
    let f = adapter(&fx);
    let body = request(OWNER, a(), "photos", "", 10, None);
    for role in [ServiceRole::Lb, ServiceRole::Storage] {
        let (_, ans) = answer(&f, role, &body);
        assert_eq!(ans, BrokerAnswer::Refused(auz::AUZ_SERVICE_NOT_ASSIGNED));
    }
    let (_, ans) = answer(&f, ServiceRole::Agent, b"\x0a\x01");
    assert_eq!(ans, BrokerAnswer::Refused(err::ERR_MALFORMED_MESSAGE));
}

#[test]
fn a_selected_provider_without_an_admitted_instance_fails_closed() {
    let mut si = stand_in();
    si.authz_selection = Selection::Selected(nv_stx_types::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x21; 16]).unwrap(),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).unwrap(),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x23; 32]),
    });
    let fx = LbAdapterFixture::for_test(FixtureParts {
        namespace_authorities: vec![(a(), si)],
        ..fixture_parts()
    })
    .unwrap();
    let f = adapter(&fx);
    let (_, c) = refused(&f, &request(OWNER, a(), "photos", "", 10, None));
    assert_eq!(c, auz::AUZ_EVALUATOR_UNAVAILABLE);
}

fn fixture_parts() -> FixtureParts {
    FixtureParts {
        endpoints: vec![],
        assignments: vec![],
        credentials: vec![],
        now_ms: date_start_ms(*b"20261108").unwrap() + 3_600_000,
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![(a(), p(OWNER), 4), (a(), p(OTHER), 4)],
        principal_facts: vec![(a(), p(OWNER), member(0x11)), (a(), p(OTHER), member(0x11))],
        tenant_mirrors: vec![(a(), 6), (b(), 6)],
        namespace_owners: vec![],
        namespace_authorities: vec![(a(), stand_in()), (b(), stand_in())],
        token_root: vec![(
            1,
            RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    }
}

// S4.2 slice g: the index list, over this module's store and fixture
#[cfg(test)]
#[path = "lb_adapter_indexes_tests.rs"]
mod indexes;
