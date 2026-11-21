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
    seed_bucket_with(m, s, name, id, owner, false);
}

/// [`seed_bucket`], with the record's `folders_ever` (S4.7 folder ACL slice C).
fn seed_bucket_with(
    m: &mut MemPolicyStore,
    s: &NamespaceScope,
    name: &str,
    id: u8,
    owner: u8,
    folders_ever: bool,
) {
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
            provider_attachment: Vec::new(),
            folders_ever,
            require_whole_sha256: false,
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
    object_sized(m, s, id, k, kind, 4_000);
}

/// [`object`] whose head summary names `size` bytes (an object; a delete marker's is 0).
fn object_sized(
    m: &mut MemPolicyStore,
    s: &NamespaceScope,
    id: u8,
    k: &str,
    kind: EntryKind,
    size: u64,
) {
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
                logical_length: if object { size } else { 0 },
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
    adapter_over(fx, store())
}

fn adapter_over(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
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
    search_request(who, scope, bucket, prefix, page, cursor, false, &[])
}

#[allow(clippy::too_many_arguments)]
fn search_request(
    who: u8,
    scope: NamespaceScope,
    bucket: &str,
    prefix: &str,
    page: u16,
    cursor: Option<Vec<u8>>,
    want_count: bool,
    facets: &[&str],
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
            want_count,
            facets: facets.iter().map(|f| (*f).to_owned()).collect(),
            size_range: None,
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
    content_type_index(&mut m, state, entries);
    m
}

/// A's `photos` (0x42) built-in content-type definition in `state` (none for `None`) and these IndexEntry rows of
/// `(content type, key, generation byte)`, into `m`.
fn content_type_index(
    m: &mut MemPolicyStore,
    state: Option<IndexState>,
    entries: &[(&str, &str, u8)],
) {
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
            m,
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
        put(m, &a(), key, &IndexEntry {});
    }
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
        let f = adapter_over(&fx, indexed_store(state, ENTRIES));
        assert_eq!(
            refused(&f, &indexed(OWNER, "", "text/plain", 1000, None)).1,
            md::MD_INDEX_NOT_READY,
            "{state:?}"
        );
    }
    let f = adapter_over(&fx, indexed_store(Some(IndexState::Ready), ENTRIES));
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
    let f = adapter_over(&fx, indexed_store(Some(IndexState::Ready), ENTRIES));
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
        BrokerAnswer::Counts(_) => panic!("version counts answered a search"),
        BrokerAnswer::Health(_) => panic!("a meta-health view answered a search"),
        BrokerAnswer::Roll(_) => panic!("a roll state answered a search"),
    }
}

fn refused(f: &Fx<'_>, body: &[u8]) -> (Vec<u8>, nv_stx_errors::ErrorCode) {
    match answer(f, ServiceRole::Agent, body) {
        (b, BrokerAnswer::Refused(c)) => (b, c),
        (_, BrokerAnswer::Page(p)) => panic!("answered {} hits", p.hits.len()),
        (_, BrokerAnswer::Indexes(l)) => panic!("answered {} indexes", l.indexes.len()),
        (_, BrokerAnswer::Counts(c)) => panic!("answered {} versions", c.versions),
        (_, BrokerAnswer::Health(h)) => panic!("answered {} PD members", h.members.len()),
        (_, BrokerAnswer::Roll(r)) => {
            panic!("answered the roll state of PD leader {}", r.pd_leader)
        }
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
    // neither asked for: no count, no facets
    assert!(all.count.is_none() && all.facets.is_empty());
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

/// (S4.7 folder ACL slice C review H2) Hits are filtered by the product layer only, so a bucket that ever had a folder
/// is not searched until slice D (OD-AUZ-11).
/// - DENY: the owner's search of `photos`, once its record has `folders_ever`, is `ERR_FEATURE_DISABLED`, with or
///   without a prefix, and no hit is answered.
/// - Concealment kept: another member's search of the same folder bucket is still the concealed answer, byte for byte
///   as on the bucket without folders, so the refusal tells nothing to a caller the bucket is hidden from.
/// - ALLOW: on the same store, `alpha` (no folder) is still searched by its owner.
#[test]
fn a_search_of_a_bucket_with_folders_is_refused_and_one_without_is_served() {
    let fx = fixture();
    let mut folders = store();
    seed_bucket_with(&mut folders, &a(), "photos", 0x42, OWNER, true);
    let f = adapter_over(&fx, folders);
    for prefix in ["", "photos/"] {
        let (_, c) = refused(&f, &request(OWNER, a(), "photos", prefix, 10, None));
        assert_eq!(c, err::ERR_FEATURE_DISABLED, "prefix {prefix:?}");
    }
    let (on_folders, c) = refused(&f, &request(OTHER, a(), "photos", "", 10, None));
    assert_eq!(c, err::ERR_CONCEALED_NOT_FOUND);
    let plain = adapter(&fx);
    let (on_plain, _) = refused(&plain, &request(OTHER, a(), "photos", "", 10, None));
    assert_eq!(on_folders, on_plain, "the same concealed bytes");
    assert_eq!(
        keys(&page(&f, &request(OTHER, a(), "alpha", "", 10, None))),
        ["secret-a"]
    );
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

// --- S4.2 slice f: per-hit authorization, counts and facets (SEAM-03 INV-MD-29, CT-MD-21) ---------------------------

/// An Active member of A whom `photos`' bucket policy lets list and read, except under `secret/`.
const READER: u8 = 0x53;

/// `photos`' bucket policy, as the evaluator below reads it from the snapshot: members may list the bucket and read
/// its objects; `s3:GetObject` under `secret/` is denied to anyone but the owner.
const POLICY: &[u8] = b"members-read;deny-get:secret/";

/// A stand-in for the namespace's selected authorization provider, reading [`POLICY`] from the snapshot's bucket
/// policy document. Everything else is the owner-only decision, binding included.
struct PolicyEvaluator;

impl nv_stx_auth::decision::AuthorizationEvaluator for PolicyEvaluator {
    fn identity(&self) -> nv_stx_auth::decision::EvaluatorIdentity {
        nv_stx_auth::decision::EvaluatorIdentity {
            name: "test.bucket-policy".into(),
            generation: 1,
        }
    }

    fn evaluate(
        &self,
        r: &AuthzRequest,
        s: &AuthzSnapshot,
    ) -> Result<nv_stx_auth::decision::AuthzDecision, nv_stx_auth::decision::AuthzError> {
        use nv_stx_auth::decision::DenyReason;
        let mut d = nv_stx_auth::decision::OwnerOnlyEvaluator.evaluate(r, s)?;
        let doc = s
            .bucket_policy
            .as_ref()
            .map_or(&[][..], |(_, d)| d.as_slice());
        if d.effect != DecisionEffect::Deny(DenyReason::NotOwner)
            || !doc.starts_with(b"members-read;")
        {
            return Ok(d);
        }
        let denied = doc
            .split(|b| *b == b';')
            .find_map(|part| part.strip_prefix(b"deny-get:"));
        d.effect = match (&r.target, r.action.as_str()) {
            (AuthzTarget::Bucket(_), "s3:ListBucket") => DecisionEffect::Allow,
            (AuthzTarget::Object(_, k), "s3:GetObject")
                if denied.is_some_and(|p| k.as_bytes().starts_with(p)) =>
            {
                DecisionEffect::Deny(DenyReason::NotOwner)
            }
            (AuthzTarget::Object(_, _), "s3:GetObject") => DecisionEffect::Allow,
            _ => d.effect,
        };
        Ok(d)
    }
}

/// The object `k` of A's `photos` (0x42) with its current version, whose `content_type` is `ct`.
fn object_typed(m: &mut MemPolicyStore, k: &str, ct: &str) {
    object(m, &a(), 0x42, k, EntryKind::Object);
    let key = ObjectVersionKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
        generation: InternalGenerationId::from_bytes([0x77; 16]).unwrap(),
    }
    .encode_in(&a())
    .unwrap();
    put(
        m,
        &a(),
        key,
        &ObjectVersion {
            generation: vec![0x77; 16],
            version_seq: 1,
            public_version: nv_stx_metadata::records::publication::PublicVersionKind::Versioned
                as i32,
            kind: EntryKind::Object as i32,
            commit_id: vec![0x99; 16],
            committed_at_ns: 1_762_000_000_123_456_789,
            logical_length: 4_000,
            etag: b"\"e1\"".to_vec(),
            content_type: ct.as_bytes().to_vec(),
            manifest_root: Some(ManifestRootRef {
                manifest_id: vec![0x34; 16],
                page_count: 1,
                root_digest: vec![0xAB; 32],
                page_format_version: 1,
            }),
            representation: Some(nv_stx_metadata::records::publication::Representation {
                encryption_profile: vec![0x36; 16],
                pipeline_digest_alg: 1,
                pipeline_digest: vec![0x37; 32],
                record_format_version: 1,
            }),
            policy_generation: 4,
            placement_generation: 9,
            owner_principal: vec![OWNER; 16],
            ..Default::default()
        },
    );
}

/// [`store`]'s namespaces and buckets, with A's `photos` under [`POLICY`] holding `a.txt` and `zz` (text/plain),
/// `photos/1.jpg` and `photos/2.jpg` (image/jpeg) and, when `secrets`, `secret/1` and `secret/2`
/// (`application/x-secret`, a value only they carry) and `secret/3` (image/jpeg). The secrets sort between
/// `photos/2.jpg` and `zz`, so a page's look-ahead has to pass them.
fn policy_store(secrets: bool) -> MemPolicyStore {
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
    let bucket = BucketId::from_bytes([0x42; 16]).unwrap();
    put(
        &mut m,
        &a(),
        nv_stx_metadata::authority::BucketPolicyDocumentKey { bucket }
            .encode_in(&a())
            .unwrap(),
        &nv_stx_metadata::records::policy_state::PolicyDocument {
            document: POLICY.to_vec(),
        },
    );
    for (k, ct) in [
        ("a.txt", "text/plain"),
        ("photos/1.jpg", "image/jpeg"),
        ("photos/2.jpg", "image/jpeg"),
        ("zz", "text/plain"),
    ] {
        object_typed(&mut m, k, ct);
    }
    if secrets {
        for (k, ct) in [
            ("secret/1", "application/x-secret"),
            ("secret/2", "application/x-secret"),
            ("secret/3", "image/jpeg"),
        ] {
            object_typed(&mut m, k, ct);
        }
    }
    m
}

/// [`fixture_parts`] with A selecting a provider (admitted below as [`PolicyEvaluator`]) and [`READER`] a member.
fn policy_fixture() -> LbAdapterFixture {
    let mut si = stand_in();
    si.authz_selection = Selection::Selected(nv_stx_types::ProviderRef {
        package: nv_stx_types::id::PackageId::from_bytes([0x21; 16]).unwrap(),
        release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).unwrap(),
        release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x23; 32]),
    });
    let mut parts = fixture_parts();
    parts.namespace_authorities = vec![(a(), si)];
    parts.principal_mirrors.push((a(), p(READER), 4));
    parts.principal_facts.push((a(), p(READER), member(0x11)));
    LbAdapterFixture::for_test(parts).unwrap()
}

fn policy_adapter(fx: &LbAdapterFixture, secrets: bool) -> Fx<'_> {
    policy_adapter_over(fx, policy_store(secrets))
}

/// [`policy_adapter`] with A's `photos` content-type index `Ready`, holding one current entry per object.
fn policy_indexed_adapter(fx: &LbAdapterFixture, secrets: bool) -> Fx<'_> {
    let mut m = policy_store(secrets);
    let mut rows = vec![
        ("text/plain", "a.txt", 0x77),
        ("image/jpeg", "photos/1.jpg", 0x77),
        ("image/jpeg", "photos/2.jpg", 0x77),
        ("text/plain", "zz", 0x77),
    ];
    if secrets {
        rows.extend([
            ("application/x-secret", "secret/1", 0x77),
            ("application/x-secret", "secret/2", 0x77),
            ("image/jpeg", "secret/3", 0x77),
        ]);
    }
    content_type_index(&mut m, Some(IndexState::Ready), &rows);
    policy_adapter_over(fx, m)
}

/// [`search_request`] in A's `photos` (empty prefix) with the S4.2 (d) `content_type` filter.
fn indexed_request(
    who: u8,
    ct: &str,
    page: u16,
    cursor: Option<Vec<u8>>,
    want_count: bool,
    facets: &[&str],
) -> Vec<u8> {
    let mut r = broker::decode_request(&search_request(
        who,
        a(),
        "photos",
        "",
        page,
        cursor,
        want_count,
        facets,
    ))
    .unwrap();
    let BrokerOp::Search(s) = &mut r.op else {
        panic!("not a search")
    };
    s.content_type = Some(ct.into());
    broker::encode_request(&r).unwrap()
}

fn policy_adapter_over(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
    adapter_over(fx, store).with_authz_providers(std::sync::Arc::new(|_| {
        Some(std::sync::Arc::new(PolicyEvaluator)
            as std::sync::Arc<
                dyn nv_stx_auth::decision::AuthorizationEvaluator,
            >)
    }))
}

fn count_of(p: &SearchPage) -> (u64, bool) {
    let c = p.count.unwrap();
    (c.value, c.exact)
}

/// The facet's values as text, and its `exact`.
fn facet_of(p: &SearchPage) -> (Vec<(String, u64)>, bool) {
    let f = &p.facets[0];
    assert_eq!(f.field, "content_type");
    (
        f.values
            .iter()
            .map(|v| (String::from_utf8(v.value.clone()).unwrap(), v.count))
            .collect(),
        f.exact,
    )
}

fn pairs(v: &[(&str, u64)]) -> Vec<(String, u64)> {
    v.iter().map(|(s, n)| ((*s).to_owned(), *n)).collect()
}

#[test]
fn authz_deny_and_allow_hits_counts_and_facets_are_over_the_hits_the_caller_may_read() {
    let fx = policy_fixture();
    let f = policy_adapter(&fx, true);
    let all = |who| {
        page(
            &f,
            &search_request(who, a(), "photos", "", 1000, None, true, &["content_type"]),
        )
    };
    // DENY: the reader passes s3:ListBucket, but no `secret/` hit is returned, counted or faceted; the value only
    // the secrets carry does not appear at all
    let r = all(READER);
    assert_eq!(keys(&r), ["a.txt", "photos/1.jpg", "photos/2.jpg", "zz"]);
    assert!(r.next.is_none());
    assert_eq!(count_of(&r), (4, true));
    assert_eq!(
        facet_of(&r),
        (pairs(&[("image/jpeg", 2), ("text/plain", 2)]), true)
    );
    // DENY: a prefix that holds only denied objects answers as an empty range
    let only = page(
        &f,
        &search_request(
            READER,
            a(),
            "photos",
            "secret/",
            10,
            None,
            true,
            &["content_type"],
        ),
    );
    assert!(only.hits.is_empty() && only.next.is_none());
    assert_eq!(count_of(&only), (0, true));
    assert_eq!(facet_of(&only), (vec![], true));
    // ALLOW: the owner, over the same objects, gets every hit, the full count and the secrets' value
    let o = all(OWNER);
    assert_eq!(
        keys(&o),
        [
            "a.txt",
            "photos/1.jpg",
            "photos/2.jpg",
            "secret/1",
            "secret/2",
            "secret/3",
            "zz"
        ]
    );
    assert_eq!(count_of(&o), (7, true));
    // most frequent first, ties by value
    assert_eq!(
        facet_of(&o),
        (
            pairs(&[
                ("image/jpeg", 3),
                ("application/x-secret", 2),
                ("text/plain", 2)
            ]),
            true
        )
    );
    // ALLOW: the reader's own secret-free prefix is unaffected
    assert_eq!(
        keys(&page(
            &f,
            &request(READER, a(), "photos", "photos/", 10, None)
        )),
        ["photos/1.jpg", "photos/2.jpg"]
    );
}

/// What a caller sees of one page: the hits, whether `next` was set, the count and the facets.
type Seen = (Vec<SearchHit>, bool, Option<CountResult>, Vec<FacetResult>);

/// Every page of one search, first to last.
fn walk(f: &Fx<'_>, who: u8, page_size: u16, want_count: bool, facets: &[&str]) -> Vec<Seen> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let p = page(
            f,
            &search_request(
                who,
                a(),
                "photos",
                "",
                page_size,
                cursor,
                want_count,
                facets,
            ),
        );
        out.push((p.hits, p.next.is_some(), p.count, p.facets));
        match p.next {
            Some(n) => cursor = Some(n),
            None => return out,
        }
        assert!(out.len() < 100, "the walk did not end");
    }
}

#[test]
fn a_denied_hit_changes_nothing_the_caller_sees() {
    // XO (9 November 2026): the deny caller's search, with and without the `secret/` objects present, must give the
    // same visible pages, `next` presence, following pages, count, facets and `exact`
    let fx = policy_fixture();
    let with = policy_adapter(&fx, true);
    let without = policy_adapter(&fx, false);
    let mut compared = 0;
    for page_size in [1, 2, 3, 4, 5, 1000] {
        for (want_count, facets) in [
            (false, &[][..]),
            (true, &[][..]),
            (false, &["content_type"][..]),
            (true, &["content_type"][..]),
        ] {
            let a_ = walk(&with, READER, page_size, want_count, facets);
            let b_ = walk(&without, READER, page_size, want_count, facets);
            assert_eq!(
                a_, b_,
                "page_size {page_size}, want_count {want_count}, facets {facets:?}"
            );
            compared += a_.len();
            // the pages hold the four readable objects once each, and the last page has no `next`
            let seen: Vec<_> = a_.iter().flat_map(|p| p.0.iter()).collect();
            assert_eq!(seen.len(), 4);
            assert!(!a_.last().unwrap().1);
            if want_count {
                assert!(a_.iter().all(|p| p.2.unwrap().exact));
            }
        }
    }
    // 4 option sets per size; pages per walk: 4, 2, 2, 1, 1, 1
    assert_eq!(compared, 4 * (4 + 2 + 2 + 1 + 1 + 1));
    // the owner's walk differs, so the comparison is not vacuous
    assert_ne!(
        walk(&with, OWNER, 3, true, &["content_type"]),
        walk(&without, OWNER, 3, true, &["content_type"])
    );
}

/// Every page of one indexed search, first to last.
fn walk_indexed(
    f: &Fx<'_>,
    who: u8,
    ct: &str,
    page_size: u16,
    want_count: bool,
    facets: &[&str],
) -> Vec<Seen> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let p = page(
            f,
            &indexed_request(who, ct, page_size, cursor, want_count, facets),
        );
        assert!(
            p.watermark.is_some(),
            "an indexed page carries its watermark"
        );
        out.push((p.hits, p.next.is_some(), p.count, p.facets));
        match p.next {
            Some(n) => cursor = Some(n),
            None => return out,
        }
        assert!(out.len() < 100, "the walk did not end");
    }
}

/// S4.2 (d) with (f), INV-MD-29 through a Ready index: an entry the reader may not `s3:GetObject` (`secret/3` is an
/// image/jpeg entry) is never returned, counted or faceted, and the look-ahead passes it (no `next` after the last
/// readable hit); the owner (ALLOW) gets every entry and pages through them with `next`.
#[test]
fn authz_deny_and_allow_an_indexed_search_rechecks_every_hit() {
    let fx = policy_fixture();
    let f = policy_indexed_adapter(&fx, true);
    let jpeg = |who, page_size, cursor| {
        page(
            &f,
            &indexed_request(
                who,
                "image/jpeg",
                page_size,
                cursor,
                true,
                &["content_type"],
            ),
        )
    };
    // DENY: the reader
    let r = jpeg(READER, 1000, None);
    assert_eq!(keys(&r), ["photos/1.jpg", "photos/2.jpg"]);
    assert!(r.next.is_none());
    assert_eq!(count_of(&r), (2, true));
    assert_eq!(facet_of(&r), (pairs(&[("image/jpeg", 2)]), true));
    let r2 = jpeg(READER, 2, None);
    assert_eq!(keys(&r2), ["photos/1.jpg", "photos/2.jpg"]);
    assert!(r2.next.is_none(), "the look-ahead passes the denied entry");
    // DENY: a value only denied objects carry answers as a value with no entries
    let s = page(
        &f,
        &indexed_request(
            READER,
            "application/x-secret",
            10,
            None,
            true,
            &["content_type"],
        ),
    );
    assert!(s.hits.is_empty() && s.next.is_none());
    assert_eq!(count_of(&s), (0, true));
    assert_eq!(facet_of(&s), (vec![], true));
    // ALLOW: the owner
    let o = jpeg(OWNER, 1000, None);
    assert_eq!(keys(&o), ["photos/1.jpg", "photos/2.jpg", "secret/3"]);
    assert_eq!(count_of(&o), (3, true));
    assert_eq!(facet_of(&o), (pairs(&[("image/jpeg", 3)]), true));
    let o1 = jpeg(OWNER, 2, None);
    assert_eq!(keys(&o1), ["photos/1.jpg", "photos/2.jpg"]);
    assert_eq!(count_of(&o1), (3, true));
    let o2 = jpeg(OWNER, 2, o1.next);
    assert_eq!(keys(&o2), ["secret/3"]);
    assert!(o2.next.is_none());
    // the reader sees the same pages with and without the secrets present; the owner does not
    let without = policy_indexed_adapter(&fx, false);
    for page_size in [1, 2, 1000] {
        for (want_count, facets) in [(false, &[][..]), (true, &["content_type"][..])] {
            assert_eq!(
                walk_indexed(&f, READER, "image/jpeg", page_size, want_count, facets),
                walk_indexed(
                    &without,
                    READER,
                    "image/jpeg",
                    page_size,
                    want_count,
                    facets
                ),
                "page_size {page_size}, want_count {want_count}"
            );
        }
    }
    assert_ne!(
        walk_indexed(&f, OWNER, "image/jpeg", 2, true, &["content_type"]),
        walk_indexed(&without, OWNER, "image/jpeg", 2, true, &["content_type"])
    );
}

// --- S4.2 (h): the built-in size index and its range search ----------------------------------------------------------

/// A's `photos` (0x42) built-in size definition in `state` (none for `None`) and these IndexEntry rows of
/// `(size, key, generation byte)`, into `m`.
fn size_index(m: &mut MemPolicyStore, state: Option<IndexState>, entries: &[(u64, &str, u8)]) {
    let bucket = BucketId::from_bytes([0x42; 16]).unwrap();
    if let Some(state) = state {
        let wm = IndexWatermark {
            snapshot_ts: 11,
            frontier: vec![5; usize::from(nv_stx_metadata::authority::OUTBOX_PARTITIONS)],
        };
        let key = IndexDefinitionKey {
            bucket,
            field_id: FIELD_SIZE,
        }
        .encode_in(&a())
        .unwrap();
        put(
            m,
            &a(),
            key,
            &IndexDefinition::builtin_size([0x42; 16], state, Some(wm)),
        );
    }
    for (size, k, g) in entries {
        let key = IndexEntryKey {
            bucket,
            field_id: FIELD_SIZE,
            value: IndexValue::U64(*size),
            key: ObjectKey::from_wire_bytes(k.as_bytes()).unwrap(),
            generation: InternalGenerationId::from_bytes([*g; 16]).unwrap(),
        }
        .encode_in(&a())
        .unwrap();
        put(m, &a(), key, &IndexEntry {});
    }
}

/// The sizes of [`policy_store`]'s objects: (size, key), the secrets last.
const SIZES: &[(u64, &str)] = &[
    (10, "a.txt"),
    (100, "photos/1.jpg"),
    (100, "photos/2.jpg"),
    (1_000, "zz"),
    (100, "secret/1"),
    (50, "secret/2"),
    (1_000, "secret/3"),
];

/// [`policy_store`] with each object's head at its [`SIZES`] size, and the size index in `state` holding one current
/// entry per object plus a stale entry (`photos/1.jpg` at size 5, generation 0x66, an overwritten version).
fn size_store(secrets: bool, state: Option<IndexState>) -> MemPolicyStore {
    let mut m = policy_store(secrets);
    let n = if secrets { SIZES.len() } else { 4 };
    let mut rows = Vec::new();
    for (size, k) in &SIZES[..n] {
        object_sized(&mut m, &a(), 0x42, k, EntryKind::Object, *size);
        rows.push((*size, *k, 0x77));
    }
    rows.push((5, "photos/1.jpg", 0x66));
    size_index(&mut m, state, &rows);
    m
}

fn size_adapter(fx: &LbAdapterFixture, secrets: bool) -> Fx<'_> {
    policy_adapter_over(fx, size_store(secrets, Some(IndexState::Ready)))
}

/// [`search_request`] in A's `photos` with the S4.2 (h) size range `min..=max`.
#[allow(clippy::too_many_arguments)]
fn size_request(
    who: u8,
    prefix: &str,
    min: Option<u64>,
    max: Option<u64>,
    page: u16,
    cursor: Option<Vec<u8>>,
    want_count: bool,
    facets: &[&str],
) -> Vec<u8> {
    let mut r = broker::decode_request(&search_request(
        who,
        a(),
        "photos",
        prefix,
        page,
        cursor,
        want_count,
        facets,
    ))
    .unwrap();
    let BrokerOp::Search(s) = &mut r.op else {
        panic!("not a search")
    };
    s.size_range = Some(broker::SizeRange { min, max });
    broker::encode_request(&r).unwrap()
}

/// Every page of one size-range search over A's `photos`, first to last.
fn walk_size(f: &Fx<'_>, who: u8, range: (u64, u64), page_size: u16, facets: &[&str]) -> Vec<Seen> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let p = page(
            f,
            &size_request(
                who,
                "",
                Some(range.0),
                Some(range.1),
                page_size,
                cursor,
                true,
                facets,
            ),
        );
        assert!(p.watermark.is_some(), "a size page carries its watermark");
        out.push((p.hits, p.next.is_some(), p.count, p.facets));
        match p.next {
            Some(n) => cursor = Some(n),
            None => return out,
        }
        assert!(out.len() < 100, "the walk did not end");
    }
}

/// S4.2 (h): both bounds are inclusive, an object outside the range is never returned, the hits are in (size, key)
/// order with their sizes, a page resumes mid-size after (size, key), the key prefix filters, a stale entry is never a
/// hit, and the cursor binds the range.
#[test]
fn a_size_range_search_is_inclusive_ordered_by_size_then_key_and_resumes_mid_size() {
    let fx = policy_fixture();
    // a Ready content-type index beside it, so a size cursor offered to a content-type query reaches the token check
    let mut m = size_store(false, Some(IndexState::Ready));
    content_type_index(
        &mut m,
        Some(IndexState::Ready),
        &[("image/jpeg", "photos/1.jpg", 0x77)],
    );
    let f = policy_adapter_over(&fx, m);
    let q = |min, max, prefix: &str, page_size, cursor| {
        page(
            &f,
            &size_request(OWNER, prefix, min, max, page_size, cursor, false, &[]),
        )
    };
    let both = q(Some(100), Some(1_000), "", 1000, None);
    assert_eq!(keys(&both), ["photos/1.jpg", "photos/2.jpg", "zz"]);
    assert_eq!(
        both.hits
            .iter()
            .map(|h| h.logical_length)
            .collect::<Vec<_>>(),
        [100, 100, 1_000]
    );
    assert!(both.next.is_none());
    let wm = both.watermark.clone().unwrap();
    assert_eq!((wm.snapshot_ts, wm.frontier[0]), (11, 5));
    // one bound each, one value, and a gap
    assert_eq!(keys(&q(Some(1_000), None, "", 1000, None)), ["zz"]);
    assert_eq!(keys(&q(None, Some(10), "", 1000, None)), ["a.txt"]);
    assert_eq!(
        keys(&q(Some(100), Some(100), "", 1000, None)),
        ["photos/1.jpg", "photos/2.jpg"]
    );
    let gap = q(Some(11), Some(99), "", 1000, None);
    assert!(gap.hits.is_empty() && gap.next.is_none() && gap.watermark.is_some());
    // the stale entry (size 5) names an overwritten version: never a hit
    assert!(q(Some(0), Some(9), "", 1000, None).hits.is_empty());
    // the prefix filters each entry
    assert_eq!(
        keys(&q(None, Some(u64::MAX), "photos/", 1000, None)),
        ["photos/1.jpg", "photos/2.jpg"]
    );
    // pages of one walk (size, key) order and resume inside size 100
    let mut got = Vec::new();
    let mut cursor = None;
    for _ in 0..10 {
        let p = q(Some(0), None, "", 1, cursor.take());
        got.extend(keys(&p));
        match p.next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    assert_eq!(got, ["a.txt", "photos/1.jpg", "photos/2.jpg", "zz"]);
    let first = q(Some(100), Some(100), "", 1, None);
    assert_eq!(keys(&first), ["photos/1.jpg"]);
    let second = q(Some(100), Some(100), "", 1, first.next.clone());
    assert_eq!(keys(&second), ["photos/2.jpg"]);
    assert!(second.next.is_none());
    // the cursor binds the range and the search kind
    let c = first.next.unwrap();
    for other in [
        size_request(
            OWNER,
            "",
            Some(100),
            Some(101),
            1,
            Some(c.clone()),
            false,
            &[],
        ),
        size_request(
            OWNER,
            "",
            Some(99),
            Some(100),
            1,
            Some(c.clone()),
            false,
            &[],
        ),
        request(OWNER, a(), "photos", "", 1, Some(c.clone())),
        indexed_request(OWNER, "image/jpeg", 1, Some(c), false, &[]),
    ] {
        assert_eq!(refused(&f, &other).1, md::MD_TOKEN_INVALID);
    }
}

/// S4.2 (h), INV-MD-28: no size definition, or a `Building` one, refuses the range query (never a page), even when
/// the content-type index is Ready; `content_type` with `size_range` is `ERR_FEATURE_DISABLED` from the request
/// alone, the same bytes for a stranger and a bucket that does not exist.
#[test]
fn a_size_range_needs_a_ready_size_index_and_never_rides_with_content_type() {
    let fx = policy_fixture();
    for state in [None, Some(IndexState::Building)] {
        let mut m = size_store(false, state);
        content_type_index(
            &mut m,
            Some(IndexState::Ready),
            &[("text/plain", "zz", 0x77)],
        );
        let f = policy_adapter_over(&fx, m);
        assert_eq!(
            refused(
                &f,
                &size_request(OWNER, "", Some(0), None, 10, None, false, &[])
            )
            .1,
            md::MD_INDEX_NOT_READY,
            "{state:?}"
        );
        // the content-type index still answers
        assert_eq!(
            keys(&page(
                &f,
                &indexed_request(OWNER, "text/plain", 10, None, false, &[])
            )),
            ["zz"]
        );
    }
    let f = size_adapter(&fx, false);
    let both = |who, bucket: &str| {
        let mut r = broker::decode_request(&size_request(
            who,
            "",
            Some(1),
            Some(2),
            10,
            None,
            false,
            &[],
        ))
        .unwrap();
        let BrokerOp::Search(s) = &mut r.op else {
            panic!("not a search")
        };
        s.content_type = Some("text/plain".into());
        s.bucket = BucketName::new(bucket).unwrap();
        broker::encode_request(&r).unwrap()
    };
    let (owner, c) = refused(&f, &both(OWNER, "photos"));
    assert_eq!(c, err::ERR_FEATURE_DISABLED);
    let (stranger, _) = refused(&f, &both(STRANGER, "nothing-here"));
    assert_eq!(stranger, owner);
}

/// S4.2 (h) with (f), INV-MD-29: a size-range search by the reader, who may not `s3:GetObject` under `secret/`, never
/// returns, counts or facets those objects, and its look-ahead passes them; the owner (ALLOW) sees them; the reader's
/// pages are the same with and without the secrets present.
#[test]
fn authz_deny_and_allow_a_size_range_search_rechecks_every_hit() {
    let fx = policy_fixture();
    let f = size_adapter(&fx, true);
    let range = |who, page_size, cursor| {
        page(
            &f,
            &size_request(
                who,
                "",
                Some(50),
                Some(1_000),
                page_size,
                cursor,
                true,
                &["content_type"],
            ),
        )
    };
    // DENY: the reader
    let r = range(READER, 1000, None);
    assert_eq!(keys(&r), ["photos/1.jpg", "photos/2.jpg", "zz"]);
    assert!(r.next.is_none());
    assert_eq!(count_of(&r), (3, true));
    assert_eq!(
        facet_of(&r),
        (pairs(&[("image/jpeg", 2), ("text/plain", 1)]), true)
    );
    let r2 = range(READER, 2, None);
    assert_eq!(keys(&r2), ["photos/1.jpg", "photos/2.jpg"]);
    assert!(r2.next.is_some(), "zz is a readable hit after the page");
    let r3 = range(READER, 3, None);
    assert!(r3.next.is_none(), "the look-ahead passes secret/3");
    // DENY: a range only denied objects fall in answers as an empty range
    let only = page(
        &f,
        &size_request(
            READER,
            "",
            Some(50),
            Some(50),
            10,
            None,
            true,
            &["content_type"],
        ),
    );
    assert!(only.hits.is_empty() && only.next.is_none());
    assert_eq!(count_of(&only), (0, true));
    assert_eq!(facet_of(&only), (vec![], true));
    // ALLOW: the owner, in (size, key) order
    let o = range(OWNER, 1000, None);
    assert_eq!(
        keys(&o),
        [
            "secret/2",
            "photos/1.jpg",
            "photos/2.jpg",
            "secret/1",
            "secret/3",
            "zz"
        ]
    );
    assert_eq!(count_of(&o), (6, true));
    assert_eq!(
        facet_of(&o),
        (
            pairs(&[
                ("image/jpeg", 3),
                ("application/x-secret", 2),
                ("text/plain", 1)
            ]),
            true
        )
    );
    // the reader sees the same pages with and without the secrets; the owner does not
    let without = size_adapter(&fx, false);
    for page_size in [1, 2, 3, 1000] {
        for facets in [&[][..], &["content_type"][..]] {
            assert_eq!(
                walk_size(&f, READER, (50, 1_000), page_size, facets),
                walk_size(&without, READER, (50, 1_000), page_size, facets),
                "page_size {page_size}"
            );
        }
    }
    assert_ne!(
        walk_size(&f, OWNER, (50, 1_000), 2, &["content_type"]),
        walk_size(&without, OWNER, (50, 1_000), 2, &["content_type"])
    );
}

#[test]
fn the_budget_ends_the_count_and_the_facets_inexact() {
    let fx = fixture();
    // A's photos: a.txt, gone (a delete marker), photos/1.jpg, photos/2.jpg, zz
    let full = page(
        &adapter(&fx),
        &search_request(OWNER, a(), "photos", "", 1000, None, true, &[]),
    );
    assert_eq!(count_of(&full), (4, true));
    // two heads: the page stops on the budget, truncated, with a position to resume from
    let f = adapter(&fx).with_search_scan_budget(2);
    let p = page(
        &f,
        &search_request(OWNER, a(), "photos", "", 1000, None, true, &[]),
    );
    assert_eq!(keys(&p), ["a.txt"]);
    assert_eq!(count_of(&p), (1, false));
    let q = page(
        &f,
        &search_request(OWNER, a(), "photos", "", 1000, p.next.clone(), true, &[]),
    );
    assert_eq!(keys(&q), ["photos/1.jpg", "photos/2.jpg"]);
    // three heads with a full page of one: the page ends at photos/1.jpg, the count stops there, not exact
    let f = adapter(&fx).with_search_scan_budget(3);
    let p = page(
        &f,
        &search_request(OWNER, a(), "photos", "", 1, None, true, &[]),
    );
    assert_eq!(keys(&p), ["a.txt"]);
    assert!(p.next.is_some());
    assert_eq!(count_of(&p), (2, false));
}

#[test]
fn the_named_residual_denied_heads_spend_the_budget() {
    // documented in the module docs: the budget counts examined heads, denied ones too. With a budget of five heads
    // the reader's scan stops inside the secrets when they are present (not exact) and reaches the end without them
    let fx = policy_fixture();
    let req = search_request(READER, a(), "photos", "", 1000, None, true, &[]);
    let with = page(&policy_adapter(&fx, true).with_search_scan_budget(5), &req);
    let without = page(&policy_adapter(&fx, false).with_search_scan_budget(5), &req);
    assert_eq!(count_of(&with), (3, false));
    assert!(with.next.is_some());
    assert_eq!(count_of(&without), (4, true));
    assert!(without.next.is_none());
    // still never a denied key, and the next page goes on to the readable rest
    let rest = page(
        &policy_adapter(&fx, true).with_search_scan_budget(5),
        &search_request(READER, a(), "photos", "", 1000, with.next, true, &[]),
    );
    assert_eq!(keys(&rest), ["zz"]);
}

/// Every page of `pages` answers the same count, `exact` and facets as its first page, and the pages hold `hits` hits
/// in all.
fn same_count_and_facets_on_every_page(pages: &[Seen], hits: usize, what: &str) {
    assert!(pages.len() >= 3, "{what}: a walk of at least three pages");
    assert_eq!(
        pages.iter().map(|p| p.0.len()).sum::<usize>(),
        hits,
        "{what}"
    );
    let (_, _, count, facets) = &pages[0];
    assert!(
        count.is_some() && !facets.is_empty(),
        "{what}: count and facets asked for"
    );
    for (n, p) in pages.iter().enumerate() {
        assert_eq!((&p.2, &p.3), (count, facets), "{what}: page {}", n + 1);
    }
}

/// The bed run's bug (XO ruling, 9 November 2026): a later page's count and facets covered only the hits from its
/// cursor on (9, then 6, then 3). They cover the whole query on every page, the cursor moving only the hits: for the
/// prefix search, the content-type index and the size range, for the owner (ALLOW, every object) and the reader (DENY
/// under `secret/`: the whole query's readable hits only, on every page).
#[test]
fn count_and_facets_cover_the_whole_query_on_every_page() {
    let fx = policy_fixture();
    let f = policy_adapter(&fx, true);
    let ct = &["content_type"][..];
    // (i) the prefix search: the owner's 7 objects in pages of 2, the reader's 4 in pages of 1
    let owner = walk(&f, OWNER, 2, true, ct);
    same_count_and_facets_on_every_page(&owner, 7, "prefix, owner");
    // the oracle: one page holding the whole query
    let whole = page(
        &f,
        &search_request(OWNER, a(), "photos", "", 1000, None, true, ct),
    );
    assert!(whole.next.is_none());
    assert_eq!(count_of(&whole), (7, true));
    assert_eq!(
        facet_of(&whole),
        (
            pairs(&[
                ("image/jpeg", 3),
                ("application/x-secret", 2),
                ("text/plain", 2)
            ]),
            true
        )
    );
    assert_eq!((&owner[0].2, &owner[0].3), (&whole.count, &whole.facets));
    let reader = walk(&f, READER, 1, true, ct);
    same_count_and_facets_on_every_page(&reader, 4, "prefix, reader");
    let reader_whole = page(
        &f,
        &search_request(READER, a(), "photos", "", 1000, None, true, ct),
    );
    assert!(reader_whole.next.is_none());
    assert_eq!(count_of(&reader_whole), (4, true));
    assert_eq!(
        (&reader[0].2, &reader[0].3),
        (&reader_whole.count, &reader_whole.facets)
    );
    // the count alone and the facet alone follow the same rule, against the single-page answer
    for (want_count, facets) in [(true, &[][..]), (false, ct)] {
        let pages = walk(&f, OWNER, 3, want_count, facets);
        let one = page(
            &f,
            &search_request(OWNER, a(), "photos", "", 1000, None, want_count, facets),
        );
        assert_eq!(pages.len(), 3);
        for p in &pages {
            assert_eq!((&p.2, &p.3), (&one.count, &one.facets));
        }
    }
    // (ii) the content-type index: the owner's 3 image/jpeg entries in pages of 1
    let fi = policy_indexed_adapter(&fx, true);
    let jpeg = walk_indexed(&fi, OWNER, "image/jpeg", 1, true, ct);
    same_count_and_facets_on_every_page(&jpeg, 3, "content_type, owner");
    assert_eq!(
        jpeg[0].2,
        Some(CountResult {
            value: 3,
            exact: true
        })
    );
    // (ii) the size range 50..=1000: the owner's 6 entries in pages of 2, the reader's 3 in pages of 1
    let fs = size_adapter(&fx, true);
    let sized = walk_size(&fs, OWNER, (50, 1_000), 2, ct);
    same_count_and_facets_on_every_page(&sized, 6, "size, owner");
    assert_eq!(
        sized[0].2,
        Some(CountResult {
            value: 6,
            exact: true
        })
    );
    let sized_reader = walk_size(&fs, READER, (50, 1_000), 1, ct);
    same_count_and_facets_on_every_page(&sized_reader, 3, "size, reader");
    assert_eq!(
        sized_reader[0].2,
        Some(CountResult {
            value: 3,
            exact: true
        })
    );
}

/// The budget covers the range before the cursor too: with three examined heads for four objects, no page of the walk
/// answers an exact count or facet, the last page included (it used to count its one hit from the cursor, exact); the
/// walk still returns every hit once, each page making progress.
#[test]
fn a_later_page_whose_count_runs_out_of_budget_is_not_exact() {
    let fx = policy_fixture();
    let ct = &["content_type"][..];
    let f = policy_adapter(&fx, false).with_search_scan_budget(3);
    let pages = walk(&f, OWNER, 1, true, ct);
    assert_eq!(pages.len(), 4);
    assert_eq!(pages.iter().map(|p| p.0.len()).sum::<usize>(), 4);
    for (n, p) in pages.iter().enumerate() {
        let c = p.2.unwrap();
        assert!(!c.exact, "page {}: {c:?}", n + 1);
        assert!(!p.3[0].exact, "page {}", n + 1);
    }
    // the same index scan rule: a size range of four entries under a budget of three
    let fs = policy_adapter_over(&fx, size_store(false, Some(IndexState::Ready)))
        .with_search_scan_budget(3);
    let sized = walk_size(&fs, OWNER, (0, u64::MAX), 1, ct);
    assert_eq!(sized.iter().map(|p| p.0.len()).sum::<usize>(), 4);
    assert!(sized.len() >= 3);
    for (n, p) in sized.iter().enumerate() {
        assert!(!p.2.unwrap().exact, "size page {}", n + 1);
        assert!(!p.3[0].exact, "size page {}", n + 1);
    }
    // ALLOW control: inside the budget every page of the same walk is exact
    let roomy = policy_adapter(&fx, false);
    let exact = CountResult {
        value: 4,
        exact: true,
    };
    let pages = walk(&roomy, OWNER, 1, true, ct);
    assert_eq!(pages.len(), 4);
    assert!(pages.iter().all(|p| p.2 == Some(exact) && p.3[0].exact));
}

#[test]
fn an_unknown_facet_field_is_refused_before_any_read() {
    let fx = fixture();
    let f = adapter(&fx);
    let (owner, c) = refused(
        &f,
        &search_request(OWNER, a(), "photos", "", 10, None, false, &["size"]),
    );
    assert_eq!(c, err::ERR_FEATURE_DISABLED);
    // the same bytes for a stranger and a bucket that does not exist: the request alone decides
    let (stranger, _) = refused(
        &f,
        &search_request(
            STRANGER,
            a(),
            "nothing-here",
            "",
            10,
            None,
            false,
            &["content_type", "size"],
        ),
    );
    assert_eq!(stranger, owner);
}

// --- SEAM-14 §3.16: a derived output's product decision, `read_job_facts`' product layer (search's `product_decide`) ---

/// `read_job_facts`' product answer for an output under `.nvstx-derived/` in A's `photos` (0x42) invoked by `who`, with
/// `providers` admitted.
fn job_product(
    fx: &LbAdapterFixture,
    m: &MemPolicyStore,
    providers: Option<&crate::lb_adapter::AuthzProviders>,
    who: Option<u8>,
) -> crate::lb_adapter::exec_reads::JobProduct {
    let key: &[u8] = b".nvstx-derived/photos/1.jpg.txt";
    run(crate::lb_adapter::exec_reads::read_job_facts(
        m,
        &fx,
        providers,
        &a(),
        BucketId::from_bytes([0x42; 16]).unwrap(),
        Some((key, who.map(|w| [w; 16]))),
    ))
    .unwrap()
    .2
}

/// SEAM-14 §3.16 (CP-019's half of a derived output's product leg): the invoking principal's `s3:PutObject` on the
/// output key, decided in the job's snapshot as search and nv-stx-lb decide it. ALLOW: the bucket's owner, bound to NsPolicy
/// stripe 0 (4) and the bucket's policy generation (9), owner-only and under an admitted provider. DENY: an Active
/// member who does not own the bucket (owner-only, and a provider whose policy lets members read only), a principal
/// with no membership, no invoker, and a namespace selecting a provider this host has not admitted (never decided
/// owner-only). PRESERVE: no output decides nothing and reads exactly `read_exec_facts`' facts.
#[test]
fn job_facts_product_deny_and_allow_put_object_for_the_invoking_principal() {
    use crate::lb_adapter::exec_reads::{JobProduct, read_exec_facts, read_job_facts};
    let allowed = JobProduct::Allowed {
        policy_generation: 4,
        bucket_policy_generation: 9,
    };
    let fx = fixture();
    let m = store();
    assert_eq!(job_product(&fx, &m, None, Some(OWNER)), allowed);
    assert_eq!(
        job_product(&fx, &m, None, Some(OTHER)),
        JobProduct::Denied("product_put_denied")
    );
    assert_eq!(
        job_product(&fx, &m, None, Some(STRANGER)),
        JobProduct::Denied("product_not_member")
    );
    assert_eq!(
        job_product(&fx, &m, None, None),
        JobProduct::Denied("product_no_invoker")
    );
    // a selected provider: refused while not admitted, then its decision
    let pfx = policy_fixture();
    let pm = policy_store(false);
    assert_eq!(
        job_product(&pfx, &pm, None, Some(OWNER)),
        JobProduct::Denied("product_evaluator_unavailable")
    );
    let providers: crate::lb_adapter::AuthzProviders = Arc::new(|_| {
        Some(Arc::new(PolicyEvaluator) as Arc<dyn nv_stx_auth::decision::AuthorizationEvaluator>)
    });
    assert_eq!(
        job_product(&pfx, &pm, Some(&providers), Some(OWNER)),
        allowed
    );
    assert_eq!(
        job_product(&pfx, &pm, Some(&providers), Some(READER)),
        JobProduct::Denied("product_put_denied")
    );
    // PRESERVE
    let bucket = BucketId::from_bytes([0x42; 16]).unwrap();
    let (facts, _, product) = run(read_job_facts(&m, &&fx, None, &a(), bucket, None)).unwrap();
    assert_eq!(product, JobProduct::NotAsked);
    assert_eq!(
        facts,
        run(read_exec_facts(&m, &&fx, &a(), Some(bucket))).unwrap()
    );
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

// S4.2 C1: the version counts, over this module's store and fixture
#[cfg(test)]
#[path = "lb_adapter_counts_tests.rs"]
mod counts;

// OQ-D0-17 (B) slice 1: the meta-health read, over this module's fixture
#[cfg(test)]
#[path = "lb_adapter_meta_health_tests.rs"]
mod meta_health;
