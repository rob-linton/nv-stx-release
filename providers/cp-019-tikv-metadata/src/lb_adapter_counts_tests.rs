//! `LbAdapter::serve_broker` for `CountVersions` (S4.2 C1): a bucket's version counts, admitted as the search is but
//! for `s3:ListBucketVersions`, over the search tests' store of real encoded records and the sealed fixture's ports.
//! The count itself (lease, scan, layout 4, read size) is `count_versions_tests.rs`'s; here the store's port records
//! what the broker asked it to count.

use std::sync::Mutex;

use super::*;
use crate::count_versions::BucketVersionCount;
use crate::lb_adapter::PolicyStateStore;
use nv_stx_errors::Deadline;
use nv_stx_metadata::broker::{CountVersions, VersionCounts};

/// The search tests' store, whose count port answers fixed counts for the bucket it is asked about and records each
/// call (the namespace and bucket the broker derived).
struct Counting {
    inner: MemPolicyStore,
    calls: Mutex<Vec<(NamespaceScope, BucketId)>>,
}

impl PolicyStateStore for Counting {
    type Snapshot = <MemPolicyStore as PolicyStateStore>::Snapshot;
    async fn snapshot(&self) -> Result<Self::Snapshot, MdError> {
        self.inner.snapshot().await
    }
    async fn count_versions_now(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        _deadline: Deadline,
    ) -> Result<BucketVersionCount, MdError> {
        self.calls.lock().unwrap().push((*ns, bucket));
        Ok(BucketVersionCount {
            bucket_id: bucket,
            snapshot_ts: 77,
            versions: 4,
            delete_markers: 1,
        })
    }
}

type Cx<'a> = LbAdapter<
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    Counting,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
    &'a LbAdapterFixture,
>;

fn counting(fx: &LbAdapterFixture) -> Cx<'_> {
    LbAdapter::new(AdapterPorts {
        endpoints: fx,
        assignments: fx,
        store: Counting {
            inner: store(),
            calls: Mutex::new(Vec::new()),
        },
        guards: fx,
        opener: fx,
        clock: fx,
        ring: fx,
        holders: fx,
        cluster: fx.cluster(),
    })
}

/// A's `photos` (owned by OWNER), A's `alpha` (owned by OTHER), B's `only-b`, and an ID no bucket has.
const PHOTOS_A: u8 = 0x42;
const ALPHA_A: u8 = 0x43;
const ONLY_B: u8 = 0x45;
const NO_BUCKET: u8 = 0x77;

fn bucket(id: u8) -> BucketId {
    BucketId::from_bytes([id; 16]).unwrap()
}

fn count_request(who: u8, scope: NamespaceScope, id: u8) -> Vec<u8> {
    broker::encode_request(&BrokerRequest {
        principal: p(who),
        scope,
        trace: None,
        op: BrokerOp::CountVersions(CountVersions { bucket: bucket(id) }),
    })
    .unwrap()
}

fn served(f: &Cx<'_>, body: &[u8]) -> (Vec<u8>, BrokerAnswer) {
    let bytes = run(f.serve_broker(ServiceRole::Agent, body));
    let a = broker::decode_answer(&bytes).unwrap();
    (bytes, a)
}

fn calls(f: &Cx<'_>) -> Vec<(NamespaceScope, BucketId)> {
    f.ports.store.calls.lock().unwrap().clone()
}

#[test]
fn authz_deny_and_allow_counts_need_list_bucket_versions_on_the_bucket() {
    let fx = fixture();
    let f = counting(&fx);
    // DENY: an Active member of A who does not own `photos` (owner-only, no provider selected); nothing is counted
    let (deny, ans) = served(&f, &count_request(OTHER, a(), PHOTOS_A));
    assert_eq!(ans, BrokerAnswer::Refused(err::ERR_CONCEALED_NOT_FOUND));
    // DENY: a principal with no membership; the same bytes
    let (stranger, _) = served(&f, &count_request(STRANGER, a(), PHOTOS_A));
    assert_eq!(stranger, deny);
    assert!(calls(&f).is_empty());
    // ALLOW: the owner of `photos`: counts only, of the admitted namespace and bucket
    let (_, ans) = served(&f, &count_request(OWNER, a(), PHOTOS_A));
    assert_eq!(
        ans,
        BrokerAnswer::Counts(VersionCounts {
            bucket: bucket(PHOTOS_A),
            snapshot_ts: 77,
            versions: 4,
            delete_markers: 1,
        })
    );
    // ALLOW: the other member on the bucket it owns
    let (_, ans) = served(&f, &count_request(OTHER, a(), ALPHA_A));
    assert!(matches!(ans, BrokerAnswer::Counts(c) if c.bucket == bucket(ALPHA_A)));
    assert_eq!(calls(&f), [(a(), bucket(PHOTOS_A)), (a(), bucket(ALPHA_A))]);
}

#[test]
fn tenancy_deny_and_allow_another_namespace_or_bucket_is_concealed_and_never_counted() {
    let fx = fixture();
    let f = counting(&fx);
    let (absent, ans) = served(&f, &count_request(OWNER, a(), NO_BUCKET));
    assert_eq!(ans, BrokerAnswer::Refused(err::ERR_CONCEALED_NOT_FOUND));
    // DENY: B's bucket ID, from A
    let (only_b, _) = served(&f, &count_request(OWNER, a(), ONLY_B));
    assert_eq!(only_b, absent);
    // DENY: selecting B, where OWNER is not a member (the selection is never authority)
    let (in_b, _) = served(&f, &count_request(OWNER, b(), ONLY_B));
    assert_eq!(in_b, absent);
    // DENY: a namespace with no authority view
    let (no_view, _) = served(&f, &count_request(OWNER, ns(0x29), PHOTOS_A));
    assert_eq!(no_view, absent);
    assert!(calls(&f).is_empty());
    // ALLOW: the same principal on its own bucket in its own namespace
    let (_, ans) = served(&f, &count_request(OWNER, a(), PHOTOS_A));
    assert!(matches!(ans, BrokerAnswer::Counts(_)));
    assert_eq!(calls(&f), [(a(), bucket(PHOTOS_A))]);
}

#[test]
fn only_the_agent_is_counted_for_and_a_store_without_gc_refuses() {
    let fx = fixture();
    let f = counting(&fx);
    let body = count_request(OWNER, a(), PHOTOS_A);
    for role in [ServiceRole::Lb, ServiceRole::Storage] {
        let ans = broker::decode_answer(&run(f.serve_broker(role, &body))).unwrap();
        assert_eq!(ans, BrokerAnswer::Refused(auz::AUZ_SERVICE_NOT_ASSIGNED));
    }
    assert!(calls(&f).is_empty());
    // a store with no GC coordination (the port's default) refuses after admission, never a zero count
    let plain = adapter(&fx);
    let (_, ans) = answer(&plain, ServiceRole::Agent, &body);
    assert_eq!(ans, BrokerAnswer::Refused(md::MD_AUTHORITY_UNAVAILABLE));
}
