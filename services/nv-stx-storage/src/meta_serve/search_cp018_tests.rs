//! S4.2 (WP-D3-02): the broker's search in a namespace that selects CP-018, through storage's own wiring
//! ([`MetaHost::with_cp018`], [`cp018_providers`]) and `crate::broker::BrokerServe::serve_broker` (the server of
//! `storage.broker.local` in every build that links CP-019), over CP-019's real `LbAdapter` with the sealed skeleton fixture (SEAM-01 INV-WS-40:
//! `LbAdapterFixture::for_test` in `cfg(test)` code only), an in-memory store of real encoded records, and the REAL
//! CP-018 `ProductPolicyEvaluator` reading a `nv-stx-bucket-policy/1` document. Both halves (SEAM-14 INV-AUZ-62,
//! SEAM-03 INV-MD-29): a reader the policy denies `s3:GetObject` under `secret/` sees no hit, count or facet value from
//! there, the owner sees everything, and a storage that admitted no release, or another one, keeps CP-019's fail-closed
//! 503. S1.17: moved here from `meta_host` so it runs in every build with CP-018 linked (a product build's `default` and
//! `generic` too), and the start's own step ([`MetaHost::with_configured_cp018`], which both starts call) is tested
//! over a parsed configuration.
#![cfg(feature = "provider-cp-018")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

use core::num::NonZeroU16;

use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_cp_019_tikv_metadata::lb_adapter::{
    AdapterPorts, NamespaceAuthorityStandIn, PrincipalFacts,
};
use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
use nv_stx_cp_019_tikv_metadata::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use nv_stx_cp_019_tikv_metadata::token_seal::RingKeyState;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, NamespaceKey as _, ObjectHeadKey,
    ObjectVersionKey, PolicyStripeKey, Record, STRIPES, StripeScope,
};
use nv_stx_metadata::broker::{
    self as md_broker, BrokerAnswer, BrokerOp, BrokerRequest, SearchKeyPrefix, SearchPage,
};
use nv_stx_metadata::lb_adapter::{MembershipFact, ReadAudit};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, PolicyDocument, Versioning,
};
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, ObjectHead, ObjectVersion, PolicyStripe,
    PublicVersionKind, Representation,
};
use nv_stx_types::generation::{
    BucketGeneration, NamespaceEpoch, PipelineGeneration, ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, ClusterId, InternalGenerationId, NamespaceId,
    NamespaceProfileId, PackageId, PrincipalId, ReleaseId, SecurityDomainId, TenantId,
};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::{ProviderRef, Selection, TrustClass};
use nv_stx_types::{
    ArtifactDigest, BucketContext, BucketEncryptionSummary, Cbe as _, EncryptionSummary,
    NamespaceScope, ServiceRole,
};

use crate::broker::BrokerServe as _;

/// The owner of `photos`, an Active member.
pub(crate) const OWNER: u8 = 0x50;
/// An Active member whom `photos`' policy lets list the bucket and read its objects, except under `secret/`.
pub(crate) const READER: u8 = 0x53;
/// An Active member the policy does not name.
pub(crate) const OTHER: u8 = 0x54;
/// `photos`.
const BUCKET: u8 = 0x42;

// (S3.5 slice 4) The helpers below are crate-visible: the derived writer's owner-read tests (`exec::derived::tests`)
// decide over this very store, fixture and CP-018 release.
pub(crate) fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

pub(crate) fn p(x: u8) -> PrincipalId {
    PrincipalId::from_bytes([x; 16]).unwrap()
}

/// The bed's CP-018 release (`tools/bed/bed-meta.py` `BED_CP018`, the lb test double's `cp018_release()`).
pub(crate) fn release() -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([0x18; 16]).unwrap(),
        release: ReleaseId::from_bytes([0x19; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x1a; 32]),
    }
}

/// The same package under another release: a selection this storage did not admit.
fn other_release() -> ProviderRef {
    ProviderRef {
        release: ReleaseId::from_bytes([0x29; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x2a; 32]),
        ..release()
    }
}

/// The bucket policy (SEAM-14 §3.13 grammar): READER may list and read every key, and is denied `s3:GetObject` under
/// `secret/`. The owner is not named, so the owner-only base decides for it.
fn policy() -> Vec<u8> {
    let r = p(READER).to_text();
    format!(
        concat!(
            r#"{{"version":"nv-stx-bucket-policy/1","statements":["#,
            r#"{{"effect":"allow","principals":[{{"principal":"{r}"}}],"actions":["s3:ListBucket","s3:GetObject"],"resources":[{{"prefix":""}}]}},"#,
            r#"{{"effect":"deny","principals":[{{"principal":"{r}"}}],"actions":["s3:GetObject"],"resources":[{{"prefix":"secret/"}}]}}"#,
            r#"]}}"#
        ),
        r = r
    )
    .into_bytes()
}

fn member() -> PrincipalFacts {
    PrincipalFacts {
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(scope().tenant),
        membership: MembershipFact::Active,
    }
}

/// The skeleton fixture with the namespace selecting the bed's CP-018 release and three Active members.
pub(crate) fn fixture() -> &'static LbAdapterFixture {
    Box::leak(Box::new(
        LbAdapterFixture::for_test(FixtureParts {
            endpoints: vec![],
            assignments: vec![],
            credentials: vec![],
            now_ms: date_start_ms(*b"20261109").unwrap() + 3_600_000,
            ring_key: zeroize::Zeroizing::new([0x6B; 32]),
            principal_mirrors: [OWNER, READER, OTHER]
                .iter()
                .map(|x| (scope(), p(*x), 4))
                .collect(),
            principal_facts: [OWNER, READER, OTHER]
                .iter()
                .map(|x| (scope(), p(*x), member()))
                .collect(),
            tenant_mirrors: vec![(scope(), 6)],
            namespace_owners: vec![],
            namespace_authorities: vec![(
                scope(),
                NamespaceAuthorityStandIn {
                    profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
                    profile_version: ProfileVersion::new(2).unwrap(),
                    trust_class: TrustClass::TrustedInfrastructure,
                    namespace_epoch: NamespaceEpoch::new(3).unwrap(),
                    storage_format_version: NonZeroU16::new(1).unwrap(),
                    authz_selection: Selection::Selected(release()),
                    read_audit: ReadAudit::NotRequired,
                    storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
                },
            )],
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
        .unwrap(),
    ))
}

fn put<R: Record>(m: &mut MemPolicyStore, key: Vec<u8>, body: &R) {
    let v = encode_owned(&scope(), &key, body).unwrap();
    m.insert(key, v);
}

pub(crate) fn bucket_id() -> BucketId {
    BucketId::from_bytes([BUCKET; 16]).unwrap()
}

/// The object `k` of `photos`: its head and current version, whose `content_type` is `ct`.
pub(crate) fn object(m: &mut MemPolicyStore, k: &str, ct: &str) {
    let key = ObjectKey::from_wire_bytes(k.as_bytes()).unwrap();
    let root = ManifestRootRef {
        manifest_id: vec![0x34; 16],
        page_count: 1,
        root_digest: vec![0xAB; 32],
        page_format_version: 1,
    };
    put(
        m,
        ObjectHeadKey {
            bucket: bucket_id(),
            key: key.clone(),
        }
        .encode_in(&scope())
        .unwrap(),
        &ObjectHead {
            current: vec![0x77; 16],
            current_kind: EntryKind::Object as i32,
            last_version_seq: 1,
            manifest_root: Some(root.clone()),
            summary: Some(HeadSummary {
                logical_length: 4_000,
                etag: b"\"e1\"".to_vec(),
                last_modified_ns: 1_762_000_000_123_456_789,
                storage_class: 0,
                tso_ordered: false,
            }),
            head_revision: 1,
            last_commit_id: vec![0x99; 16],
            ..Default::default()
        },
    );
    put(
        m,
        ObjectVersionKey {
            bucket: bucket_id(),
            key,
            generation: InternalGenerationId::from_bytes([0x77; 16]).unwrap(),
        }
        .encode_in(&scope())
        .unwrap(),
        &ObjectVersion {
            generation: vec![0x77; 16],
            version_seq: 1,
            public_version: PublicVersionKind::Versioned as i32,
            kind: EntryKind::Object as i32,
            commit_id: vec![0x99; 16],
            committed_at_ns: 1_762_000_000_123_456_789,
            logical_length: 4_000,
            etag: b"\"e1\"".to_vec(),
            content_type: ct.as_bytes().to_vec(),
            manifest_root: Some(root),
            representation: Some(Representation {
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

/// The namespace's 16 stripes; Active `photos` (owner OWNER) with its catalog entry, record, stripe 0 and the
/// [`policy`] document; `a.txt` (text/plain), `photos/1.jpg` (image/jpeg), and `secret/1`, `secret/2` carrying a
/// content type only they carry (application/x-secret).
pub(crate) fn store() -> MemPolicyStore {
    let s = scope();
    let mut m = MemPolicyStore::default();
    for stripe in 0..STRIPES {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(&s)
        .unwrap();
        put(
            &mut m,
            k,
            &PolicyStripe {
                policy_generation: 4,
            },
        );
    }
    put(
        &mut m,
        BucketNameKey {
            name: b"photos".to_vec(),
        }
        .encode_in(&s)
        .unwrap(),
        &BucketNameEntry {
            bucket_id: vec![BUCKET; 16],
            owner_principal: vec![OWNER; 16],
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        },
    );
    let context = BucketContext {
        bucket: bucket_id(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    };
    put(
        &mut m,
        BucketRecordKey {
            bucket: bucket_id(),
        }
        .encode_in(&s)
        .unwrap(),
        &BucketRecord {
            bucket_id: vec![BUCKET; 16],
            name: b"photos".to_vec(),
            owner_principal: vec![OWNER; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 9,
            state: BucketState::Active as i32,
            context: context.to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        },
    );
    put(
        &mut m,
        PolicyStripeKey {
            scope: StripeScope::Bucket(bucket_id()),
            stripe: 0,
        }
        .encode_in(&s)
        .unwrap(),
        &PolicyStripe {
            policy_generation: 9,
        },
    );
    put(
        &mut m,
        BucketPolicyDocumentKey {
            bucket: bucket_id(),
        }
        .encode_in(&s)
        .unwrap(),
        &PolicyDocument { document: policy() },
    );
    for (k, ct) in [
        ("a.txt", "text/plain"),
        ("photos/1.jpg", "image/jpeg"),
        ("secret/1", "application/x-secret"),
        ("secret/2", "application/x-secret"),
    ] {
        object(&mut m, k, ct);
    }
    m
}

type FxHost = MetaHost<
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    MemPolicyStore,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
    &'static LbAdapterFixture,
>;

/// The host as `build` makes it: CP-019's adapter, then storage's `with_cp018` with the configured release.
fn host(admitted: Option<ProviderRef>, rt: &tokio::runtime::Runtime) -> FxHost {
    unadmitted(rt).with_cp018(admitted)
}

/// S1.17: the host as either start makes it from a parsed configuration whose `authz.cp018_provider` is `text` (`None`:
/// the key absent): the start's own step, [`MetaHost::with_configured_cp018`].
fn configured_host(text: Option<&str>, rt: &tokio::runtime::Runtime) -> FxHost {
    let cfg = crate::config::tests::config_with_cp018("s117-search", text);
    unadmitted(rt).with_configured_cp018(&cfg)
}

/// CP-019's adapter over the fixture and [`store`], before any admission.
fn unadmitted(rt: &tokio::runtime::Runtime) -> FxHost {
    let fx = fixture();
    MetaHost::new(
        AdapterPorts {
            endpoints: fx,
            assignments: fx,
            store: store(),
            guards: fx,
            opener: fx,
            clock: fx,
            ring: fx,
            holders: fx,
            cluster: fx.cluster(),
        },
        rt.handle().clone(),
    )
}

pub(crate) fn runtime() -> tokio::runtime::Runtime {
    nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "storage-search-cp018-test",
    ))
    .expect("harness: runtime")
}

/// One agent search of `photos` under `prefix` by `who`, with the count and the content_type facet.
fn search(h: &FxHost, who: u8, prefix: &str) -> BrokerAnswer {
    let body = md_broker::encode_request(&BrokerRequest {
        principal: p(who),
        scope: scope(),
        trace: None,
        op: BrokerOp::Search(SearchKeyPrefix {
            bucket: BucketName::new("photos").unwrap(),
            key_prefix: prefix.as_bytes().to_vec(),
            page_size: NonZeroU16::new(1000).unwrap(),
            cursor: None,
            content_type: None,
            size_range: None,
            want_count: true,
            facets: vec!["content_type".to_owned()],
        }),
    })
    .unwrap();
    md_broker::decode_answer(&serve_broker(h, &body)).unwrap()
}

/// The broker call: storage's `BrokerServe`, the server of `storage.broker.local` in every build that links CP-019.
fn serve_broker(h: &FxHost, body: &[u8]) -> Vec<u8> {
    h.serve_broker(ServiceRole::Agent, body)
}

/// S4.2 (XO MAJOR, 17 November 2026): the search tests' store with a fixed count port (TiKV's lease-protected count
/// is CP-019's `count_versions_tests.rs`); it records the namespace and bucket the broker asked it to count.
struct Counting {
    inner: MemPolicyStore,
    calls: std::sync::Mutex<Vec<(NamespaceScope, BucketId)>>,
}

impl PolicyStateStore for Counting {
    type Snapshot = <MemPolicyStore as PolicyStateStore>::Snapshot;

    fn snapshot(
        &self,
    ) -> impl core::future::Future<Output = Result<Self::Snapshot, NvStxError>> + Send {
        self.inner.snapshot()
    }

    fn count_versions_now(
        &self,
        ns: &NamespaceScope,
        bucket: BucketId,
        _deadline: nv_stx_errors::Deadline,
    ) -> impl core::future::Future<
        Output = Result<
            nv_stx_cp_019_tikv_metadata::count_versions::BucketVersionCount,
            NvStxError,
        >,
    > + Send {
        self.calls.lock().unwrap().push((*ns, bucket));
        core::future::ready(Ok(
            nv_stx_cp_019_tikv_metadata::count_versions::BucketVersionCount {
                bucket_id: bucket,
                snapshot_ts: 77,
                versions: 4,
                delete_markers: 1,
            },
        ))
    }
}

/// S4.2 (XO MAJOR): the product META host shape (`MetaHost::from_adapter` + the configured CP-018 release, as
/// `product_meta::serve` builds it) served through the REAL `storage.broker.local` socket in this build, which need not
/// be a bed build: the default and generic builds bind the same listener from the product start. ALLOW: the bucket
/// owner's version count crosses the socket in the broker codec the agent's client speaks (`nv_stx_metadata::broker`)
/// and is the store's count of exactly the requested namespace and bucket. DENY (tenancy, the same socket): another
/// tenant's scope is concealed and nothing is counted. The peer-uid deny is `broker::tests`.
#[test]
fn the_product_meta_host_serves_a_version_count_over_the_broker_socket() {
    use std::io::{Read as _, Write as _};

    use nv_stx_metadata::broker::{
        ANSWER_MAX, CountVersions, REQUEST_MAX, VersionCounts, frame_header, read_frame_header,
    };

    let rt = runtime();
    let fx = fixture();
    let host = MetaHost::from_adapter(
        nv_stx_cp_019_tikv_metadata::lb_adapter::LbAdapter::new(AdapterPorts {
            endpoints: fx,
            assignments: fx,
            store: Counting {
                inner: store(),
                calls: std::sync::Mutex::new(Vec::new()),
            },
            guards: fx,
            opener: fx,
            clock: fx,
            ring: fx,
            holders: fx,
            cluster: fx.cluster(),
        }),
        rt.handle().clone(),
    )
    .with_cp018(Some(release()));
    let host = Arc::new(host);
    let dir = std::env::temp_dir().join(format!("nvstx-product-broker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // a private runtime directory, as the broker's own tests make (bind_unix refuses a loose one)
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&dir)
        .unwrap();
    let listener = crate::broker::BrokerListener::start(
        &dir,
        Arc::clone(&host) as Arc<dyn crate::broker::BrokerServe>,
    )
    .unwrap();
    let call = |scope: NamespaceScope| {
        let body = md_broker::encode_request(&BrokerRequest {
            principal: p(OWNER),
            scope,
            trace: None,
            op: BrokerOp::CountVersions(CountVersions {
                bucket: bucket_id(),
            }),
        })
        .unwrap();
        let mut s =
            std::os::unix::net::UnixStream::connect(dir.join(crate::config::STORAGE_BROKER_SOCKET))
                .unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&frame_header(body.len(), REQUEST_MAX).unwrap())
            .unwrap();
        s.write_all(&body).unwrap();
        let mut h = [0u8; 8];
        s.read_exact(&mut h).unwrap();
        let mut a = vec![0u8; read_frame_header(&h, ANSWER_MAX).unwrap()];
        s.read_exact(&mut a).unwrap();
        md_broker::decode_answer(&a).unwrap()
    };
    // ALLOW: the owner's count of `photos` in its own namespace
    assert_eq!(
        call(scope()),
        BrokerAnswer::Counts(VersionCounts {
            bucket: bucket_id(),
            snapshot_ts: 77,
            versions: 4,
            delete_markers: 1,
        })
    );
    // DENY: the same principal and bucket ID under another tenant's scope: concealed, nothing counted
    let foreign = NamespaceScope {
        tenant: TenantId::from_bytes([0x99; 16]).unwrap(),
        namespace: scope().namespace,
    };
    assert!(matches!(call(foreign), BrokerAnswer::Refused(_)));
    assert_eq!(
        *host.adapter.ports().store.calls.lock().unwrap(),
        [(scope(), bucket_id())]
    );
    listener.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

fn page(a: BrokerAnswer) -> SearchPage {
    match a {
        BrokerAnswer::Page(p) => p,
        BrokerAnswer::Refused(c) => panic!("refused {c:?}"),
        BrokerAnswer::Indexes(_) => panic!("an index list answered a search"),
        BrokerAnswer::Counts(_) => panic!("version counts answered a search"),
        BrokerAnswer::Health(_) => panic!("a meta-health view answered a search"),
        BrokerAnswer::Roll(_) => panic!("a roll state answered a search"),
    }
}

fn refused(a: BrokerAnswer) -> ErrorCode {
    match a {
        BrokerAnswer::Refused(c) => c,
        BrokerAnswer::Page(p) => panic!("answered {} hits", p.hits.len()),
        BrokerAnswer::Indexes(_) => panic!("an index list answered a search"),
        BrokerAnswer::Counts(_) => panic!("version counts answered a search"),
        BrokerAnswer::Health(_) => panic!("a meta-health view answered a search"),
        BrokerAnswer::Roll(_) => panic!("a roll state answered a search"),
    }
}

/// What a caller sees of a page: the keys, the count (value, exact) and the content_type facet ((value, count),
/// exact).
type Seen = (Vec<String>, (u64, bool), (Vec<(String, u64)>, bool));

fn seen(p: &SearchPage) -> Seen {
    assert!(p.next.is_none(), "one page holds the whole range");
    let c = p.count.as_ref().unwrap();
    let f = &p.facets[0];
    assert_eq!(f.field, "content_type");
    (
        p.hits
            .iter()
            .map(|h| String::from_utf8(h.key.clone()).unwrap())
            .collect(),
        (c.value, c.exact),
        (
            f.values
                .iter()
                .map(|v| (String::from_utf8(v.value.clone()).unwrap(), v.count))
                .collect(),
            f.exact,
        ),
    )
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn pairs(v: &[(&str, u64)]) -> Vec<(String, u64)> {
    v.iter().map(|(s, n)| ((*s).to_owned(), *n)).collect()
}

#[test]
fn authz_deny_and_allow_a_cp018_namespace_search_filters_every_hit_through_the_bucket_policy() {
    let rt = runtime();
    let h = host(Some(release()), &rt);
    // DENY: the policy lets READER list the bucket, but no `secret/` hit is returned, counted or faceted, and the
    // value only the secrets carry does not appear at all
    assert_eq!(
        seen(&page(search(&h, READER, ""))),
        (
            strings(&["a.txt", "photos/1.jpg"]),
            (2, true),
            (pairs(&[("image/jpeg", 1), ("text/plain", 1)]), true)
        )
    );
    // DENY: a prefix holding only denied objects answers as an empty range
    assert_eq!(
        seen(&page(search(&h, READER, "secret/"))),
        (vec![], (0, true), (vec![], true))
    );
    // DENY: a member the policy does not name is refused s3:ListBucket by CP-018 and the bucket is concealed
    assert_eq!(refused(search(&h, OTHER, "")), err::ERR_CONCEALED_NOT_FOUND);
    // ALLOW: the owner, over the same objects, gets every hit, the full count and the secrets' value
    assert_eq!(
        seen(&page(search(&h, OWNER, ""))),
        (
            strings(&["a.txt", "photos/1.jpg", "secret/1", "secret/2"]),
            (4, true),
            (
                pairs(&[
                    ("application/x-secret", 2),
                    ("image/jpeg", 1),
                    ("text/plain", 1)
                ]),
                true
            )
        )
    );
    assert_eq!(
        seen(&page(search(&h, OWNER, "secret/"))).0,
        strings(&["secret/1", "secret/2"])
    );
    // ALLOW: the reader's own secret-free prefix is unaffected
    assert_eq!(
        seen(&page(search(&h, READER, "photos/"))).0,
        strings(&["photos/1.jpg"])
    );
}

#[test]
fn deny_no_admitted_release_or_another_release_keeps_the_fail_closed_503() {
    let rt = runtime();
    // DENY: no `authz.cp018_provider` configured: nothing is admitted, so the selected provider is unavailable for
    // everyone, the owner included (never owner-only, never allow-all)
    let none = host(None, &rt);
    for who in [OWNER, READER] {
        assert_eq!(
            refused(search(&none, who, "")),
            auz::AUZ_EVALUATOR_UNAVAILABLE
        );
    }
    // DENY: storage admitted another CP-018 release than the one the namespace selects
    let other = host(Some(other_release()), &rt);
    for who in [OWNER, READER] {
        assert_eq!(
            refused(search(&other, who, "")),
            auz::AUZ_EVALUATOR_UNAVAILABLE
        );
    }
    // PRESERVE: the same store and selection with the selected release admitted answers the owner
    let admitted = host(Some(release()), &rt);
    assert_eq!(page(search(&admitted, OWNER, "")).hits.len(), 4);
}

#[test]
fn the_resolver_answers_the_configured_release_alone() {
    let admitted = cp018_providers(release());
    let e = admitted(&release()).expect("the configured release resolves");
    assert_eq!(
        &*e.identity().name,
        nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator::NAME
    );
    assert!(admitted(&other_release()).is_none());
    assert!(
        admitted(&ProviderRef {
            package: PackageId::from_bytes([0x28; 16]).unwrap(),
            ..release()
        })
        .is_none(),
        "the same release under another package is another provider"
    );
}

/// S1.17: the start's admission step over a parsed configuration, the one both the bed's and the product's start run
/// (`meta_host::build`, `product_meta::serve`). ALLOW: `authz.cp018_provider` naming the namespace's selected release
/// lets CP-018 decide: the owner sees every hit, the reader only what the policy lets it read. DENY: the key absent, or
/// naming another release, keeps the fail-closed 503 for everyone, the owner included.
#[test]
fn s117_the_start_step_admits_the_configured_release_alone() {
    let rt = runtime();
    let text = |r: &ProviderRef| {
        r.to_cbe_vec()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    // ALLOW: the namespace's release, spelled as the key takes it
    let admitted = configured_host(Some(&text(&release())), &rt);
    assert_eq!(
        seen(&page(search(&admitted, OWNER, ""))).0,
        strings(&["a.txt", "photos/1.jpg", "secret/1", "secret/2"])
    );
    // DENY: the reader the policy denies under `secret/` sees none of it
    assert_eq!(
        seen(&page(search(&admitted, READER, ""))).0,
        strings(&["a.txt", "photos/1.jpg"])
    );
    // DENY: no key, or another release, admits nothing the namespace selects
    for cfg in [None, Some(text(&other_release()))] {
        let h = configured_host(cfg.as_deref(), &rt);
        for who in [OWNER, READER] {
            assert_eq!(
                refused(search(&h, who, "")),
                auz::AUZ_EVALUATOR_UNAVAILABLE,
                "{cfg:?}"
            );
        }
    }
}
