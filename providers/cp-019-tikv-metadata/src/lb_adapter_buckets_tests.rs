//! `LbAdapter::list_buckets` (C2 method 11; bucket ops PR2a), both halves, over a store of real encoded records and the
//! sealed fixture's ports. Tenancy: namespace A's answer holds A's buckets and never B's (same tenant, other
//! namespace), whoever owns them; the per-principal filter is nv-stx-lb's (SEAM-14 §3.11.1 rule 3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::num::NonZeroU64;
use core::task::{Context, Poll, Waker};

use super::*;
use crate::lb_adapter::{AdapterPorts, ServeMetaError, method};
use crate::record_value::encode_owned;
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::token_seal::RingKeyState;
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_metadata::authority::{
    BucketNameKey, NamespaceKey, PolicyStripeKey, Record, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ListBuckets};
use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::Cbe as _;
use nv_stx_types::generation::{
    BucketGeneration, CredentialGeneration, EndpointGeneration, PipelineGeneration,
    PolicyGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, ClusterId, CredentialId, EndpointId, NamespaceId, NodeId,
    PrincipalId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::Selection;
use nv_stx_types::{
    BucketContext, BucketEncryptionSummary, CredentialRef, EncryptionSummary, PolicyGuardKey,
    PolicyGuardSet, ServiceRole,
};

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

fn scope(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}
fn a() -> NamespaceScope {
    scope(0x22)
}
fn b() -> NamespaceScope {
    scope(0x23)
}
fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}
fn principal(p: u8) -> PrincipalId {
    PrincipalId::from_bytes([p; 16]).unwrap()
}

/// Endpoint 0x45 at 7 is namespace A, 0x46 at 1 is namespace B; lb node 0x4C is assigned to A only.
fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![
            (
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(7).unwrap(),
                a(),
            ),
            (
                EndpointId::from_bytes([0x46; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                b(),
            ),
        ],
        assignments: vec![(node(0x4C), a())],
        credentials: vec![],
        now_ms: date_start_ms(*b"20261106").unwrap() + 3_600_000,
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        namespace_authorities: vec![],
        token_root: vec![(
            1,
            RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap()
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

/// One Active bucket of `s`: catalog entry and record, owned by `owner`.
fn seed(m: &mut MemPolicyStore, s: &NamespaceScope, name: &str, id: u8, owner: u8, ns: i64) {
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
            created_at_ns: ns,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: u64::from(id),
            state: BucketState::Active as i32,
            context: bucket_ctx(id).to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        },
    );
    bucket_stripe(m, s, bucket, u64::from(id));
}

/// The bucket's policy stripe 0 at `generation` (the record's `bucket_policy_generation`, OD-MD-30).
fn bucket_stripe(m: &mut MemPolicyStore, s: &NamespaceScope, bucket: BucketId, generation: u64) {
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
            policy_generation: generation,
        },
    );
}

/// Both namespaces' stripes at generation 4; A holds `photos` (owner 0x50), `alpha` (owner 0x51) and `zeta.logs`
/// (owner 0x50); B holds `secret-b` (owner 0x50, the same principal, another namespace).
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
    seed(
        &mut m,
        &a(),
        "photos",
        0x61,
        0x50,
        1_762_400_000_000_000_000,
    );
    seed(&mut m, &a(), "alpha", 0x62, 0x51, 1_700_000_000_123_000_000);
    seed(&mut m, &a(), "zeta.logs", 0x63, 0x50, 1);
    seed(&mut m, &b(), "secret-b", 0x64, 0x50, 2);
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

fn adapter(fx: &LbAdapterFixture, store: MemPolicyStore) -> Fx<'_> {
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

fn ctx(policy_generation: u64) -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: a(),
        principal: principal(0x50),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        policy_generation: PolicyGeneration::new(policy_generation).unwrap(),
        guards: PolicyGuardSet::new(vec![(
            PolicyGuardKey::NsPolicy { stripe: 0 },
            NonZeroU64::new(4).unwrap(),
        )])
        .unwrap(),
    }
}

fn lb() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Lb,
    }
}

fn ask(
    ad: &Fx<'_>,
    peer: &ServiceInstanceRef,
    c: LbVerifiedContext,
) -> Result<ListBucketsAnswer, nv_stx_errors::ErrorCode> {
    let bytes = wire::encode_list_buckets(&ListBuckets { ctx: c }).unwrap();
    run(ad.list_buckets(peer, &bytes))
        .map(|out| wire::decode_list_buckets_answer(&out).unwrap())
        .map_err(|e| e.code())
}

fn names(ans: &ListBucketsAnswer) -> Vec<String> {
    ans.buckets
        .iter()
        .map(|x| String::from_utf8(x.name.clone()).unwrap())
        .collect()
}

#[test]
fn preserve_the_namespace_lists_its_buckets_in_name_order_and_never_another_namespaces() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let ans = ask(&ad, &lb(), ctx(4)).unwrap();
    // every bucket of A, whoever owns it (the lb filters per principal), in byte order; B's never appears
    assert_eq!(names(&ans), ["alpha", "photos", "zeta.logs"]);
    let photos = &ans.buckets[1];
    assert_eq!(photos.bucket, BucketId::from_bytes([0x61; 16]).unwrap());
    assert_eq!(photos.owner, principal(0x50));
    assert_eq!(photos.created_at_ns, 1_762_400_000_000_000_000);
    assert_eq!(ans.buckets[0].owner, principal(0x51));
    // PRESERVE: an empty namespace is an empty list, not an error
    let mut empty = MemPolicyStore::default();
    for stripe in 0..STRIPES {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(&a())
        .unwrap();
        put(
            &mut empty,
            &a(),
            k,
            &PolicyStripe {
                policy_generation: 4,
            },
        );
    }
    let ad = adapter(&fx, empty);
    assert!(ask(&ad, &lb(), ctx(4)).unwrap().buckets.is_empty());
}

#[test]
fn deny_the_acceptance_rule_before_any_read_and_a_moved_policy_after_it() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let storage = ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Storage,
    };
    let unassigned = ServiceInstanceRef {
        node: node(0x4D),
        role: ServiceRole::Lb,
    };
    // namespace B's context through A's endpoint: the uniform refusal, never B's buckets
    let mut foreign = ctx(4);
    foreign.scope = b();
    for (peer, c) in [(&storage, ctx(4)), (&unassigned, ctx(4)), (&lb(), foreign)] {
        assert_eq!(
            ask(&ad, peer, c).unwrap_err(),
            nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED
        );
    }
    assert_eq!(
        ad.ports().store.snapshots(),
        0,
        "no refused request read the store"
    );
    assert_eq!(
        ask(&ad, &lb(), ctx(5)).unwrap_err(),
        nv_stx_errors::auz::AUZ_POLICY_CHANGED
    );
}

#[test]
fn deny_a_catalog_entry_without_its_record_or_with_another_owner() {
    let fx = fixture();
    // a catalog entry whose record is missing: malformed state, never a partial list
    let mut m = store();
    let k02 = BucketNameKey {
        name: b"orphan".to_vec(),
    }
    .encode_in(&a())
    .unwrap();
    put(
        &mut m,
        &a(),
        k02,
        &BucketNameEntry {
            bucket_id: vec![0x70; 16],
            owner_principal: vec![0x50; 16],
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        },
    );
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
    // a record whose owner disagrees with the catalog: malformed, not listed under either owner
    let mut m = store();
    let bucket = BucketId::from_bytes([0x61; 16]).unwrap();
    put(
        &mut m,
        &a(),
        BucketRecordKey { bucket }.encode_in(&a()).unwrap(),
        &BucketRecord {
            bucket_id: vec![0x61; 16],
            name: b"photos".to_vec(),
            owner_principal: vec![0x51; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 0x61,
            state: BucketState::Active as i32,
            context: bucket_ctx(0x61).to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        },
    );
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
}

/// The owner's fence: each listed bucket carries its stripe-0 policy generation (PRESERVE), and a bucket whose stripe
/// is missing or disagrees with its record's `bucket_policy_generation` is malformed state, never listed (DENY).
#[test]
fn deny_a_bucket_policy_stripe_missing_or_off_its_record() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let ans = ask(&ad, &lb(), ctx(4)).unwrap();
    let gens: Vec<u64> = ans
        .buckets
        .iter()
        .map(|b| b.policy_generation.get())
        .collect();
    assert_eq!(gens, [0x62, 0x61, 0x63], "alpha, photos, zeta.logs");
    let photos = BucketId::from_bytes([0x61; 16]).unwrap();
    let mut m = store();
    bucket_stripe(&mut m, &a(), photos, 0x99);
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED,
        "a stripe off its record"
    );
    let mut m = store();
    let k = PolicyStripeKey {
        scope: StripeScope::Bucket(photos),
        stripe: 0,
    }
    .encode_in(&a())
    .unwrap();
    m.remove(&k);
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED,
        "a missing stripe"
    );
}

#[test]
fn deny_more_buckets_than_the_bound_rather_than_a_truncated_list() {
    let fx = fixture();
    // PRESERVE: exactly the bound is answered in full
    let ad = adapter(&fx, at_bound());
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap().buckets.len(),
        LIST_BUCKETS_MAX
    );
    // DENY: one more is refused, never truncated
    let mut m = at_bound();
    seed(&mut m, &a(), "zzz-over", 0x7E, 0x50, 1);
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), ctx(4)).unwrap_err(),
        nv_stx_errors::md::MD_BOUND_EXCEEDED
    );
}

/// [`store`] with namespace A filled to exactly [`LIST_BUCKETS_MAX`] buckets.
fn at_bound() -> MemPolicyStore {
    let mut m = store();
    // 3 already
    let mut n = 3usize;
    let mut i = 0u32;
    while n < LIST_BUCKETS_MAX {
        let name = format!("bulk-{i:04}");
        let id = u8::try_from(i % 200).unwrap().saturating_add(1);
        // distinct IDs are not required by the catalog scan; each entry has its own record
        let mut raw = [id; 16];
        raw[0] = u8::try_from(i / 200).unwrap().saturating_add(0x80);
        let bucket = BucketId::from_bytes(raw).unwrap();
        let k02 = BucketNameKey {
            name: name.as_bytes().to_vec(),
        }
        .encode_in(&a())
        .unwrap();
        put(
            &mut m,
            &a(),
            k02,
            &BucketNameEntry {
                bucket_id: raw.to_vec(),
                owner_principal: vec![0x50; 16],
                generation: 5,
                encryption_profile: vec![0x0E; 16],
            },
        );
        let mut c = bucket_ctx(id);
        c.bucket = bucket;
        put(
            &mut m,
            &a(),
            BucketRecordKey { bucket }.encode_in(&a()).unwrap(),
            &BucketRecord {
                bucket_id: raw.to_vec(),
                name: name.as_bytes().to_vec(),
                owner_principal: vec![0x50; 16],
                created_at_ns: 1,
                versioning: Versioning::Enabled as i32,
                encryption_profile: vec![0x0E; 16],
                pipeline_generation: 2,
                bucket_policy_generation: 1,
                state: BucketState::Active as i32,
                context: c.to_cbe_vec(),
                provider_attachment: Vec::new(),
                folders_ever: false,
                require_whole_sha256: false,
            },
        );
        bucket_stripe(&mut m, &a(), bucket, 1);
        n += 1;
        i += 1;
    }
    m
}

#[test]
fn serve_meta_method_11_is_list_buckets() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let bytes = wire::encode_list_buckets(&ListBuckets { ctx: ctx(4) }).unwrap();
    let out = match run(ad.serve_meta(&lb(), method::LIST_BUCKETS, &bytes)) {
        Ok(b) => b,
        Err(ServeMetaError::Failed(e)) => panic!("{:?}", e.code()),
        Err(e) => panic!("{e:?}"),
    };
    let ans = wire::decode_list_buckets_answer(&out).unwrap();
    assert_eq!(names(&ans), ["alpha", "photos", "zeta.logs"]);
}
