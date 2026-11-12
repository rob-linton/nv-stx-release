//! `LbAdapter::lookup_limits` (C2 method 6; SEAM-21 slice 1), both halves, over a store whose bucket rows and limits
//! document were written by CP-019's own `create_bucket` and `put_bucket_limits` (the `bucket_admin::tests` in-memory
//! authority, a test registry enforcing `request_rate`), copied into the sealed fixture's `MemPolicyStore`.
//!
//! - PRESERVE: a configured `request_rate` is answered with the document's generation; the three other flow
//!   dimensions answer their registry default; a bucket with no document answers every default and no generation;
//! - DENY: an unassigned member (uniform, before any read), another namespace's bucket (concealed), a namespace scope
//!   (not served in slice 1, before any read), a moved policy generation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use core::num::NonZeroU64;

use super::*;
use crate::bucket_admin::create_bucket;
use crate::bucket_admin::tests::{A, B, Mem, OWNER, block_on, commit, create, scope};
use crate::bucket_limits::{PutBucketLimitsRequest, put_bucket_limits};
use crate::lb_adapter::{AdapterPorts, ServeMetaError, method};
use crate::record_value::encode_owned;
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::token_seal::RingKeyState;
use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::{BurstPolicy, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_errors::auz;
use nv_stx_metadata::authority::{
    OP_CREATE_BUCKET, OP_PUT_BUCKET_LIMITS, PolicyStripeKey, STRIPES, StripeScope,
};
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, LookupLimits};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration, PolicyGeneration};
use nv_stx_types::id::{ClusterId, CredentialId, EndpointId, NamespaceId, NodeId, TenantId};
use nv_stx_types::{CredentialRef, PolicyGuardKey, PolicyGuardSet, ServiceRole};

fn ns(n: u8) -> NamespaceScope {
    // the namespaces of `bucket_admin::tests::scope` (tenant 1)
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

/// Endpoint 0x45 at 7 is namespace A, 0x46 at 1 is namespace B; lb node 0x4C is assigned to A only.
fn fixture() -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![
            (
                EndpointId::from_bytes([0x45; 16]).unwrap(),
                EndpointGeneration::new(7).unwrap(),
                ns(A),
            ),
            (
                EndpointId::from_bytes([0x46; 16]).unwrap(),
                EndpointGeneration::new(1).unwrap(),
                ns(B),
            ),
        ],
        assignments: vec![(node(0x4C), ns(A))],
        credentials: vec![],
        now_ms: date_start_ms(*b"20261110").unwrap() + 3_600_000,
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

fn rate(max: u64) -> LimitTerms {
    LimitTerms {
        ceiling: LimitValue::Max(max),
        guaranteed: 0,
        burst: BurstPolicy::UpToCeiling,
    }
}

/// Bucket 0x61 of A with `request_rate` set (document generation 1), bucket 0x62 of A with no document, bucket 0x63
/// of B; both namespaces' stripes at policy generation 4. Every bucket row and the document are CP-019's own writes.
fn store() -> MemPolicyStore {
    let mem = Mem::default();
    for (n, b, name, c) in [
        (A, 0x61, &b"photos"[..], 1),
        (A, 0x62, &b"logs"[..], 2),
        (B, 0x63, &b"secret-b"[..], 3),
    ] {
        let s = scope(n, OWNER, Some(OP_CREATE_BUCKET));
        block_on(create_bucket(&mem, &create(&s, b, name, c))).unwrap();
    }
    let s = scope(A, OWNER, Some(OP_PUT_BUCKET_LIMITS));
    let written = block_on(put_bucket_limits(
        &mem,
        &PutBucketLimitsRequest {
            scope: &s,
            bucket: BucketId::from_bytes([0x61; 16]).unwrap(),
            expected_generation: 0,
            patch: &LimitsPatch {
                set: vec![(DimensionCode::REQUEST_RATE, rate(250))],
                unset: vec![],
            },
            registry: &DimensionRegistry::enforcing(&[DimensionCode::REQUEST_RATE]),
            commit_id: commit(4),
        },
    ))
    .unwrap();
    assert_eq!(written.generation, 1);
    let mut m = MemPolicyStore::default();
    for (k, v) in mem.snapshot() {
        m.insert(k, v);
    }
    for n in [ns(A), ns(B)] {
        for stripe in 0..STRIPES {
            let k = PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe,
            }
            .encode_in(&n)
            .unwrap();
            let v = encode_owned(
                &n,
                &k,
                &PolicyStripe {
                    policy_generation: 4,
                },
            )
            .unwrap();
            m.insert(k, v);
        }
    }
    m
}

fn ctx(endpoint: u8, generation: u64, n: u8, policy_generation: u64) -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([endpoint; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(generation).unwrap(),
        scope: ns(n),
        principal: nv_stx_types::id::PrincipalId::from_bytes([OWNER; 16]).unwrap(),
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

fn a_ctx() -> LbVerifiedContext {
    ctx(0x45, 7, A, 4)
}

fn lb() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Lb,
    }
}

fn request(c: LbVerifiedContext, s: QuotaScopeRef) -> Vec<u8> {
    wire::encode_lookup_limits(&LookupLimits {
        ctx: c,
        scopes: vec![s],
    })
    .unwrap()
}

fn on(b: u8) -> QuotaScopeRef {
    QuotaScopeRef::Bucket(BucketId::from_bytes([b; 16]).unwrap())
}

fn ask(
    ad: &Fx<'_>,
    peer: &ServiceInstanceRef,
    body: &[u8],
) -> Result<LimitsAnswer, nv_stx_errors::ErrorCode> {
    match block_on(ad.serve_meta(peer, method::LOOKUP_LIMITS, body)) {
        Ok(out) => Ok(wire::decode_limits_answer(&out).unwrap()),
        Err(ServeMetaError::Failed(e)) => Err(e.code()),
        Err(other) => panic!("{other:?}"),
    }
}

fn default_of(code: u16) -> Vec<u8> {
    DimensionCode(code)
        .row()
        .unwrap()
        .default_terms()
        .to_bytes()
}

#[test]
fn preserve_a_configured_request_rate_and_the_defaults_of_the_rest() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let got = ask(&ad, &lb(), &request(a_ctx(), on(0x61))).unwrap();
    assert_eq!(got.limits_generation, LimitsGeneration::new(1));
    let expect: Vec<(QuotaScopeRef, u16, Vec<u8>)> = vec![
        (on(0x61), 0x0010, rate(250).to_bytes()),
        (on(0x61), 0x0011, default_of(0x0011)),
        (on(0x61), 0x0012, default_of(0x0012)),
        (on(0x61), 0x0013, default_of(0x0013)),
    ];
    assert_eq!(got.terms, expect);
    // the answer's request_rate decodes to exactly what the owner set
    assert_eq!(LimitTerms::decode(&got.terms[0].2).unwrap(), rate(250));
}

#[test]
fn preserve_a_bucket_with_no_document_answers_every_default_and_no_generation() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let got = ask(&ad, &lb(), &request(a_ctx(), on(0x62))).unwrap();
    assert_eq!(got.limits_generation, None);
    let codes: Vec<u16> = got.terms.iter().map(|(_, d, _)| *d).collect();
    assert_eq!(codes, [0x0010, 0x0011, 0x0012, 0x0013]);
    for (s, d, t) in &got.terms {
        assert_eq!(*s, on(0x62));
        assert_eq!(*t, default_of(*d));
    }
    assert_eq!(
        LimitTerms::decode(&got.terms[0].2).unwrap().ceiling,
        LimitValue::UnlimitedWithinParent
    );
}

#[test]
fn deny_an_unassigned_member_or_another_role_before_any_read() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let unassigned = ServiceInstanceRef {
        node: node(0x4D),
        role: ServiceRole::Lb,
    };
    let storage = ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Storage,
    };
    let body = request(a_ctx(), on(0x61));
    for peer in [unassigned, storage] {
        assert_eq!(ask(&ad, &peer, &body), Err(auz::AUZ_SERVICE_NOT_ASSIGNED));
    }
    // namespace B's endpoint: lb 0x4C is not assigned to B
    assert_eq!(
        ask(&ad, &lb(), &request(ctx(0x46, 1, B, 4), on(0x63))),
        Err(auz::AUZ_SERVICE_NOT_ASSIGNED)
    );
    // a context naming B through A's endpoint
    assert_eq!(
        ask(&ad, &lb(), &request(ctx(0x45, 7, B, 4), on(0x63))),
        Err(auz::AUZ_SERVICE_NOT_ASSIGNED)
    );
    assert_eq!(ad.ports().store.snapshots(), 0);
}

#[test]
fn deny_another_namespaces_bucket_is_concealed_like_an_absent_one() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    let other = ask(&ad, &lb(), &request(a_ctx(), on(0x63)));
    let absent = ask(&ad, &lb(), &request(a_ctx(), on(0x64)));
    assert_eq!(other, Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(other, absent);
}

#[test]
fn deny_a_scope_other_than_a_bucket_before_any_read_and_a_moved_policy_after_it() {
    let fx = fixture();
    let ad = adapter(&fx, store());
    for s in [
        QuotaScopeRef::Namespace,
        QuotaScopeRef::PrincipalInNamespace(
            nv_stx_types::id::PrincipalId::from_bytes([OWNER; 16]).unwrap(),
        ),
    ] {
        assert_eq!(
            ask(&ad, &lb(), &request(a_ctx(), s)),
            Err(err::ERR_FEATURE_DISABLED)
        );
    }
    assert_eq!(ad.ports().store.snapshots(), 0);
    assert_eq!(
        ask(&ad, &lb(), &request(ctx(0x45, 7, A, 5), on(0x61))),
        Err(auz::AUZ_POLICY_CHANGED)
    );
    // a body of another shape is a malformed request
    assert_eq!(
        ask(&ad, &lb(), b"\x0a\x01"),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
}
