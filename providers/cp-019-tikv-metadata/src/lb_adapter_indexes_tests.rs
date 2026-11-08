//! `LbAdapter::serve_broker` for `ListIndexes` (S4.2 slice g): the index list of a bucket, admitted exactly as the
//! search is, over the search tests' store of real encoded records and the sealed fixture's ports.

use super::*;
use nv_stx_metadata::authority::IndexDefinitionKey;
use nv_stx_metadata::broker::{INDEX_FIELD_CONTENT_TYPE, IndexList, ListIndexes, Watermark};
use nv_stx_metadata::records::index::{
    FIELD_CONTENT_TYPE, IndexDefinition, IndexState, IndexWatermark,
};

fn with_store(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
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

fn list(who: u8, scope: NamespaceScope, bucket: &str) -> Vec<u8> {
    broker::encode_request(&BrokerRequest {
        principal: p(who),
        scope,
        trace: None,
        op: BrokerOp::ListIndexes(ListIndexes {
            bucket: BucketName::new(bucket).unwrap(),
        }),
    })
    .unwrap()
}

fn indexes(f: &Fx<'_>, body: &[u8]) -> IndexList {
    match answer(f, ServiceRole::Agent, body).1 {
        BrokerAnswer::Indexes(l) => l,
        other => panic!("not an index list: {other:?}"),
    }
}

/// The key of the built-in definition of the bucket with ID byte `id` in `s`.
fn definition_key(s: &NamespaceScope, id: u8) -> Vec<u8> {
    IndexDefinitionKey {
        bucket: BucketId::from_bytes([id; 16]).unwrap(),
        field_id: FIELD_CONTENT_TYPE,
    }
    .encode_in(s)
    .unwrap()
}

/// The search tests' store with the built-in definition of A's `photos` (0x42) as `def`.
fn store_with(def: &IndexDefinition) -> MemPolicyStore {
    let mut m = store();
    put(&mut m, &a(), definition_key(&a(), 0x42), def);
    m
}

fn building() -> IndexDefinition {
    IndexDefinition::builtin_content_type([0x42; 16], IndexState::Building, None)
}

fn ready() -> IndexDefinition {
    IndexDefinition {
        definition_generation: 2,
        ..IndexDefinition::builtin_content_type(
            [0x42; 16],
            IndexState::Ready,
            Some(IndexWatermark {
                snapshot_ts: 77,
                frontier: vec![5, 0, 2],
            }),
        )
    }
}

#[test]
fn the_owner_sees_the_builtin_index_building_then_ready() {
    let fx = fixture();
    // ALLOW: the bucket owner, an Active member of A, before the backfill
    let f = with_store(&fx, store_with(&building()));
    let l = indexes(&f, &list(OWNER, a(), "photos"));
    assert_eq!(l.indexes.len(), 1);
    let s = &l.indexes[0];
    assert_eq!(s.field, INDEX_FIELD_CONTENT_TYPE);
    assert_eq!(s.state, IndexState::Building);
    assert_eq!(s.definition_generation.get(), 1);
    assert!(!s.required, "the built-in index is async (XO ruling)");
    assert_eq!(s.watermark, None);
    // ALLOW: after the backfill the definition is Ready at the next generation, with the watermark it reached
    let f = with_store(&fx, store_with(&ready()));
    let l = indexes(&f, &list(OWNER, a(), "photos"));
    let s = &l.indexes[0];
    assert_eq!(
        (s.state, s.definition_generation.get()),
        (IndexState::Ready, 2)
    );
    assert_eq!(
        s.watermark,
        Some(Watermark {
            snapshot_ts: 77,
            frontier: vec![5, 0, 2],
        })
    );
}

#[test]
fn a_bucket_without_a_definition_lists_no_index() {
    let fx = fixture();
    // the namespace has the built-in index switched off (or nothing was committed yet): an empty list, not an error
    let f = adapter(&fx);
    assert_eq!(
        indexes(&f, &list(OWNER, a(), "photos")),
        IndexList::default()
    );
    // the bucket another member owns, by that member: allowed, and also empty
    assert_eq!(
        indexes(&f, &list(OTHER, a(), "alpha")),
        IndexList::default()
    );
}

#[test]
fn authz_and_tenancy_deny_index_lists_as_an_absent_bucket() {
    let fx = fixture();
    let f = with_store(&fx, store_with(&ready()));
    let (absent, c) = refused(&f, &list(OWNER, a(), "nothing-here"));
    assert_eq!(c, err::ERR_CONCEALED_NOT_FOUND);
    // DENY (authz): an Active member of A without s3:ListBucket on `photos`; a principal with no membership
    let (other, _) = refused(&f, &list(OTHER, a(), "photos"));
    assert_eq!(other, absent);
    let (stranger, _) = refused(&f, &list(STRANGER, a(), "photos"));
    assert_eq!(stranger, absent);
    // DENY (tenancy): the owner selecting B, where it is not a member; B's bucket named from A; no authority view
    let (in_b, _) = refused(&f, &list(OWNER, b(), "photos"));
    assert_eq!(in_b, absent);
    let (only_b, _) = refused(&f, &list(OWNER, a(), "only-b"));
    assert_eq!(only_b, absent);
    let (no_view, _) = refused(&f, &list(OWNER, ns(0x29), "photos"));
    assert_eq!(no_view, absent);
    // the same bytes as the search's refusal of the same bucket: neither route tells more than the other
    let (search_denied, _) = refused(&f, &request(OTHER, a(), "photos", "", 10, None));
    assert_eq!(search_denied, absent);
    // ALLOW: the owner of the same bucket, in its own namespace
    assert_eq!(indexes(&f, &list(OWNER, a(), "photos")).indexes.len(), 1);
}

#[test]
fn a_foreign_or_malformed_definition_is_refused_never_an_empty_list() {
    let fx = fixture();
    // a definition stamped as B's, stored under A's key
    let mut m = store();
    let foreign = encode_owned(&b(), &definition_key(&b(), 0x42), &ready()).unwrap();
    m.insert(definition_key(&a(), 0x42), foreign);
    let f = with_store(&fx, m);
    let (_, c) = refused(&f, &list(OWNER, a(), "photos"));
    assert_eq!(c, md::MD_OWNERSHIP_MISMATCH);
    // bytes that are no record at all
    let mut m = store();
    m.insert(definition_key(&a(), 0x42), b"not a record".to_vec());
    let f = with_store(&fx, m);
    let (_, c) = refused(&f, &list(OWNER, a(), "photos"));
    assert_eq!(c, md::MD_VALUE_MALFORMED);
}

#[test]
fn only_the_agent_lists_indexes() {
    let fx = fixture();
    let f = with_store(&fx, store_with(&ready()));
    for role in [ServiceRole::Lb, ServiceRole::Storage] {
        let (_, ans) = answer(&f, role, &list(OWNER, a(), "photos"));
        assert_eq!(ans, BrokerAnswer::Refused(auz::AUZ_SERVICE_NOT_ASSIGNED));
    }
}
