//! `LbAdapter::resolve_read`, both halves (SEAM-03 0.22 §3.16 skeleton item (f); CT-MD-60/-65 unit half), over a
//! store of real encoded records and the sealed fixture's ports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::lb_adapter::{AdapterPorts, method};
use crate::record_value::encode_owned;
use crate::test_doubles::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::token_seal::{Expect, RingKeyState};
use core::task::{Context, Poll, Waker};
use nv_stx_auth::s3cred::date_start_ms;
use nv_stx_format::manifest::{
    InteriorEntry, LeafEntry, ManifestPageV1, PartEntry, encode_manifest_page,
};
use nv_stx_metadata::authority::{BucketRecordKey, Record};
use nv_stx_metadata::lb_adapter::{LbVerifiedContext, ResolveRead};
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{ManifestRootRef, MetadataEntry, Representation};
use nv_stx_metadata::records::record_directory::{Placement, RecordRepresentation, ReprTag};
use nv_stx_types::generation::{
    CredentialGeneration, EndpointGeneration, InstanceGeneration, PolicyGeneration,
};
use nv_stx_types::id::{
    BucketId, ClusterId, CredentialId, EndpointId, InstanceId, PrincipalId, TenantId,
};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::topology::InstanceRef;
use nv_stx_types::{CredentialRef, PolicyGuardSet};

fn run<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("an in-memory read waited"),
    }
}

const DATE: [u8; 8] = *b"20261104";
const KEY: &[u8] = b"photos/cat.jpg";

fn scope(t: u8, n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([t; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}
fn a() -> NamespaceScope {
    scope(0x11, 0x22)
}
fn b() -> NamespaceScope {
    scope(0x11, 0x23)
}
fn bucket() -> BucketId {
    BucketId::from_bytes([0x42; 16]).unwrap()
}
fn gen_(b: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([b; 16]).unwrap()
}
fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}
fn instance(b: u8, g: u64) -> InstanceRef {
    InstanceRef {
        id: InstanceId::from_bytes([b; 16]).unwrap(),
        generation: InstanceGeneration::new(g).unwrap(),
    }
}
fn now() -> u64 {
    date_start_ms(DATE).unwrap() + 3_600_000
}

/// Endpoint 0x45 at 7 is namespace A; 0x46 at 1 is namespace B; lb node 0x4C is assigned to A only; storage nodes
/// 0x5A and 0x5B are served by instances 0x5A/3 and 0x5B/1.
fn fixture() -> LbAdapterFixture {
    fixture_with(vec![
        (node(0x5A), instance(0x5A, 3)),
        (node(0x5B), instance(0x5B, 1)),
    ])
}

/// Namespace A's authority stand-in (OD-MD-36): a trusted-infrastructure namespace with no authorization provider.
fn authority_stand_in() -> crate::lb_adapter::NamespaceAuthorityStandIn {
    crate::lb_adapter::NamespaceAuthorityStandIn {
        profile_id: nv_stx_types::id::NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
        profile_version: nv_stx_types::generation::ProfileVersion::new(2).unwrap(),
        trust_class: nv_stx_types::profile::TrustClass::TrustedInfrastructure,
        namespace_epoch: nv_stx_types::generation::NamespaceEpoch::new(3).unwrap(),
        storage_format_version: core::num::NonZeroU16::new(1).unwrap(),
        authz_selection: nv_stx_types::Selection::None,
        read_audit: nv_stx_metadata::lb_adapter::ReadAudit::NotRequired,
        storage_provider_profile_generation:
            nv_stx_types::generation::ProviderProfileGeneration::new(5).unwrap(),
    }
}

/// [`fixture`] with another holder directory.
fn fixture_with(holders: Vec<(NodeId, InstanceRef)>) -> LbAdapterFixture {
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
        now_ms: now(),
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![],
        principal_facts: vec![],
        tenant_mirrors: vec![],
        namespace_owners: vec![],
        // ReadPolicyState (which M9 compares against) refuses a namespace with no authority stand-in since SEAM-03
        // 0.25; ResolveRead does not read it
        namespace_authorities: vec![(a(), authority_stand_in())],
        token_root: vec![(
            1,
            RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders,
    })
    .unwrap()
}

fn sha(b: &[u8]) -> [u8; 32] {
    let mut o = [0u8; 32];
    o.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref());
    o
}

const MANIFEST: [u8; 16] = [0x34; 16];
const RECORD_1: [u8; 16] = [0x61; 16];
const RECORD_2: [u8; 16] = [0x62; 16];

/// The object's one root leaf page (SEAM-04 §3.13): two records of `len` bytes split at the middle.
fn page(owner: &NamespaceScope, len: u64) -> ManifestPageV1 {
    let half = len / 2;
    let leaf = |off, l, rec| LeafEntry {
        logical_offset: off,
        logical_length: l,
        record_id: rec,
        record_logical_offset: 0,
        record_logical_length: l,
        record_kind: 1,
    };
    ManifestPageV1 {
        page_level: 0,
        root: true,
        assembly: false,
        manifest_id: MANIFEST,
        page_number: 0,
        logical_start: 0,
        logical_end: len,
        object_logical_length: len,
        tenant_id: *owner.tenant.as_bytes(),
        namespace_id: *owner.namespace.as_bytes(),
        entries: Entries::Leaf(vec![
            leaf(0, half, RECORD_1),
            leaf(half, len - half, RECORD_2),
        ]),
        auth_tag: None,
    }
}

/// The level-1 Interior root of a multi-page manifest (the writer's shape: page 0 names child pages 1..k)
fn interior_root(owner: &NamespaceScope, len: u64) -> ManifestPageV1 {
    let half = len / 2;
    ManifestPageV1 {
        page_level: 1,
        entries: Entries::Interior(vec![
            InteriorEntry {
                child_page_number: 1,
                logical_start: 0,
                logical_end: half,
                child_sha256: [0x31; 32],
            },
            InteriorEntry {
                child_page_number: 2,
                logical_start: half,
                logical_end: len,
                child_sha256: [0x32; 32],
            },
        ]),
        ..page(owner, len)
    }
}

/// A record on `nodes`, `stored` bytes, `state`.
fn directory(
    rec: [u8; 16],
    nodes: &[u8],
    stored: u64,
    state: ProtectionState,
) -> RecordDirectoryEntry {
    let tag = |code| Some(ReprTag { code, version: 1 });
    RecordDirectoryEntry {
        record_id: rec.to_vec(),
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: stored,
        placements: nodes
            .iter()
            .map(|n| Placement {
                node_id: vec![*n; 16],
                pool_id: vec![0x50; 16],
                locator: vec![0xAA; 80],
                placement_generation: 1,
                allocation_generation: 1,
                flush_profile: 1,
                qualification: 2,
                writer_epoch: 1,
            })
            .collect(),
        protection_state: state as i32,
        live_generation: 1,
        payload_crc32c: 0x1EDC_6F41,
        ..Default::default()
    }
}

/// What the store holds for one object.
struct Obj {
    owner: NamespaceScope,
    bucket: BucketId,
    kind: EntryKind,
    public_kind: PublicVersionKind,
    committed_at_ns: i64,
    len: u64,
    /// The root page; its digest goes in the version's `manifest_root` (a page carrying an `auth_tag` is encoded
    /// under `AuthTagPolicy::Required`, every other under `Absent`).
    page: Option<ManifestPageV1>,
    /// `false`: the version names the page, but no ManifestPage `0x20` row is stored.
    page_stored: bool,
    page_count: u32,
    digest_override: Option<[u8; 32]>,
    /// The `0x81` release row's state code; `None`: no row.
    release_state: Option<i32>,
    records: Vec<RecordDirectoryEntry>,
    /// B4: the version carries these bytes inline (then `page` is `None`).
    inline: Option<Vec<u8>>,
    /// S3.5 slice 3a: ObjectVersion field 24 as stored (empty: an ordinary version).
    lineage: Vec<u8>,
}

fn object(owner: NamespaceScope) -> Obj {
    Obj {
        owner,
        bucket: bucket(),
        kind: EntryKind::Object,
        public_kind: PublicVersionKind::Versioned,
        committed_at_ns: 1_762_000_000_123_456_789,
        len: 4_000,
        page: Some(page(&owner, 4_000)),
        page_stored: true,
        page_count: 1,
        digest_override: None,
        release_state: Some(1),
        records: vec![
            // record 1 on nodes 0x5A and 0x5B, record 2 on 0x5A only: 0x5A holds 2*2048, 0x5B 2048
            directory(RECORD_1, &[0x5A, 0x5B], 2_048, ProtectionState::Protected),
            directory(RECORD_2, &[0x5A], 2_048, ProtectionState::Protected),
        ],
        inline: None,
        lineage: Vec::new(),
    }
}

fn put<R: Record>(m: &mut MemPolicyStore, owner: &NamespaceScope, key: Vec<u8>, body: &R) {
    let v = encode_owned(owner, &key, body).unwrap();
    m.insert(key, v);
}

/// Namespace A's policy stripes at generation 4, then `o`.
fn store_with(objs: &[Obj]) -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    for s in [a(), b()] {
        for stripe in 0..STRIPES {
            put(
                &mut m,
                &s,
                PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe,
                }
                .encode_in(&s)
                .unwrap(),
                &PolicyStripe {
                    policy_generation: 4,
                },
            );
        }
    }
    for o in objs {
        let s = o.owner;
        let g = gen_(0x77);
        let key = ObjectKey::from_wire_bytes(KEY).unwrap();
        let page_bytes = o.page.as_ref().map(|p| {
            let policy = if p.auth_tag.is_some() {
                AuthTagPolicy::Required
            } else {
                AuthTagPolicy::Absent
            };
            encode_manifest_page(p, policy).unwrap()
        });
        let root = page_bytes.as_ref().map(|b| ManifestRootRef {
            manifest_id: MANIFEST.to_vec(),
            page_count: o.page_count,
            root_digest: o.digest_override.unwrap_or_else(|| sha(b)).to_vec(),
            page_format_version: 1,
        });
        let object = o.kind == EntryKind::Object;
        put(
            &mut m,
            &s,
            ObjectHeadKey {
                bucket: o.bucket,
                key: key.clone(),
            }
            .encode_in(&s)
            .unwrap(),
            &ObjectHead {
                current: g.as_bytes().to_vec(),
                current_kind: o.kind as i32,
                last_version_seq: 3,
                manifest_root: root.clone().filter(|_| object),
                summary: Some(nv_stx_metadata::records::publication::HeadSummary {
                    logical_length: if object { o.len } else { 0 },
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                payload_inline: o.inline.is_some(),
                ..Default::default()
            },
        );
        put(
            &mut m,
            &s,
            ObjectVersionKey {
                bucket: o.bucket,
                key: key.clone(),
                generation: g,
            }
            .encode_in(&s)
            .unwrap(),
            &ObjectVersion {
                generation: g.as_bytes().to_vec(),
                version_seq: 3,
                public_version: o.public_kind as i32,
                kind: o.kind as i32,
                commit_id: vec![0x99; 16],
                committed_at_ns: o.committed_at_ns,
                logical_length: if object { o.len } else { 0 },
                etag: if object { b"\"e1\"".to_vec() } else { vec![] },
                content_type: if object {
                    b"image/jpeg".to_vec()
                } else {
                    vec![]
                },
                user_metadata: if object {
                    vec![
                        MetadataEntry {
                            name: b"color".to_vec(),
                            value: b"blue".to_vec(),
                        },
                        MetadataEntry {
                            name: b"camera".to_vec(),
                            value: b"x".to_vec(),
                        },
                    ]
                } else {
                    vec![]
                },
                manifest_root: root.filter(|_| object),
                representation: Some(Representation {
                    encryption_profile: vec![0x36; 16],
                    pipeline_digest_alg: 1,
                    pipeline_digest: vec![0x37; 32],
                    record_format_version: 1,
                }),
                policy_generation: 4,
                placement_generation: 9,
                owner_principal: vec![6; 16],
                payload_sha256: o
                    .inline
                    .as_deref()
                    .map(|b| sha(b).to_vec())
                    .unwrap_or_default(),
                inline_payload: o.inline.clone().unwrap_or_default(),
                lineage_ref: o.lineage.clone(),
                ..Default::default()
            },
        );
        if let Some(release_state) = o.release_state {
            put(
                &mut m,
                &s,
                VersionReleaseRowKey {
                    bucket: o.bucket,
                    key: key.clone(),
                    generation: g,
                }
                .encode_in(&s)
                .unwrap(),
                &VersionReleaseRow {
                    release_state,
                    required_receipts: vec![],
                    binding_set_generation: 1,
                    changed_at_ns: 1,
                },
            );
        }
        if let Some(b) = page_bytes.filter(|_| o.page_stored) {
            put(
                &mut m,
                &s,
                ManifestPageKey {
                    bucket: o.bucket,
                    key: key.clone(),
                    manifest: ManifestId::from_bytes(MANIFEST).unwrap(),
                    page: 0,
                }
                .encode_in(&s)
                .unwrap(),
                &ManifestPageBody::new(b).unwrap(),
            );
        }
        for r in &o.records {
            let id: [u8; 16] = r.record_id.as_slice().try_into().unwrap();
            put(
                &mut m,
                &s,
                RecordDirectoryKey {
                    bucket: o.bucket,
                    key: key.clone(),
                    record: RecordId::from_bytes(id).unwrap(),
                }
                .encode_in(&s)
                .unwrap(),
                r,
            );
        }
    }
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

fn ctx(guards: Vec<(PolicyGuardKey, u64)>) -> LbVerifiedContext {
    LbVerifiedContext {
        endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: a(),
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
        credential: CredentialRef {
            id: CredentialId::from_bytes([0x43; 16]).unwrap(),
            generation: CredentialGeneration::new(3).unwrap(),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        guards: PolicyGuardSet::new(
            guards
                .into_iter()
                .map(|(k, g)| (k, NonZeroU64::new(g).unwrap()))
                .collect(),
        )
        .unwrap(),
    }
}

fn req_with(c: LbVerifiedContext, key: &[u8], version: PublicVersionSelector) -> ResolveRead {
    ResolveRead {
        ctx: c,
        bucket: bucket(),
        key: key.to_vec(),
        version,
        range: None,
        window_pages: 1,
        lineage_aware: false,
        expected_selection: None,
    }
}

fn req() -> ResolveRead {
    req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
        KEY,
        PublicVersionSelector::Current,
    )
}

fn ask(
    a: &Fx<'_>,
    peer: &ServiceInstanceRef,
    r: &ResolveRead,
) -> Result<LbReadPlan, nv_stx_errors::ErrorCode> {
    let bytes = wire::encode_resolve_read(r).unwrap();
    run(a.resolve_read(peer, &bytes))
        .map(|b| wire::decode_lb_read_plan(&b, r.window_pages).unwrap())
        .map_err(|e| e.code())
}

fn lb() -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Lb,
    }
}

/// S3.5 slice 3a, security-relevant (SEAM-16 INV-EXT-27). The request names no purpose, so CP-019 decides on
/// `lineage_aware` alone.
/// DENY: a lineage version (ObjectVersion field 24) asked for by a lineage-unaware caller is `EXT_LINEAGE_DENIED` for
/// the current and a named version alike, with nothing sealed.
/// ALLOW: the same version asked for by an aware caller (the lb, which guards GET, HEAD and COPY source itself and sends
/// this for its DELETE too) is planned with `lineage_ref` = field 24, so a DELETE of it is never blocked here.
/// PRESERVE: an ordinary version is planned for an unaware caller as before, with no `lineage_ref`.
#[test]
fn s35_a_lineage_version_is_refused_unless_lineage_aware_and_planned_for_delete() {
    let fx = fixture();
    let link = [0x51; 16];
    let derived = || {
        let mut o = object(a());
        o.lineage = link.to_vec();
        o
    };
    for selector in [
        PublicVersionSelector::Current,
        PublicVersionSelector::Id(VersionToken::of(gen_(0x77))),
    ] {
        let ad = adapter(&fx, store_with(&[derived()]));
        let mut r = req();
        r.version = selector;
        assert_eq!(
            ask(&ad, &lb(), &r).map(|p| p.generation),
            Err(nv_stx_errors::ext::EXT_LINEAGE_DENIED),
            "DENY {selector:?}"
        );
        assert_eq!(
            ad.sealer().counted_keys(),
            0,
            "nothing sealed: {selector:?}"
        );
        r.lineage_aware = true;
        let p = ask(&ad, &lb(), &r).expect("ALLOW the aware caller's plan");
        assert_eq!(
            p.lineage_ref.map(|l| *l.as_bytes()),
            Some(link),
            "{selector:?}"
        );
        assert_eq!(p.kind, VersionKind::Object);
    }
    let ad = adapter(&fx, store_with(&[object(a())]));
    let p = ask(&ad, &lb(), &req()).expect("PRESERVE an ordinary version, unaware caller");
    assert_eq!(p.lineage_ref, None);
}

// ---- S3.5 slice 3b-i: a derived version's plan carries the sources its lineage row names (SEAM-16 INV-EXT-27) -----

/// The derived version's `lineage_ref` (and its row's `artifact_id`).
const ARTIFACT: [u8; 16] = [0x51; 16];
/// The second source's bucket, a bucket of namespace A beside [`bucket`].
const SRC_BUCKET: [u8; 16] = [0x5D; 16];

/// One lineage source as the store holds it.
#[derive(Clone)]
struct Src {
    owner: NamespaceScope,
    bucket: BucketId,
    key: &'static [u8],
    generation: InternalGenerationId,
    /// The key's head names this version as current; otherwise another generation.
    current: bool,
    /// `None`: no version record.
    stored: bool,
    /// The release row's state code; `None`: no row.
    release_state: Option<i32>,
    public_kind: PublicVersionKind,
    /// ObjectVersion field 24 of the source itself.
    lineage: Vec<u8>,
}

/// Source 1: `src/a.jpg` in [`bucket`], its key's current version. Source 2: `raw/b.tif` in [`SRC_BUCKET`], a
/// noncurrent Versioned version. Both Released, in namespace A.
fn sources() -> Vec<Src> {
    let s = |bucket, key, g, current| Src {
        owner: a(),
        bucket,
        key,
        generation: gen_(g),
        current,
        stored: true,
        release_state: Some(1),
        public_kind: PublicVersionKind::Versioned,
        lineage: Vec::new(),
    };
    vec![
        s(bucket(), b"src/a.jpg", 0x81, true),
        s(
            BucketId::from_bytes(SRC_BUCKET).unwrap(),
            b"raw/b.tif",
            0x82,
            false,
        ),
    ]
}

/// A BucketRecord of namespace `owner` for `b`, named `name`.
fn put_bucket_record(m: &mut MemPolicyStore, owner: &NamespaceScope, b: BucketId, name: &[u8]) {
    use nv_stx_metadata::records::policy_state::BucketState;
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::id::{BucketEncryptionProfileId, SecurityDomainId};
    use nv_stx_types::profile::Selection;
    use nv_stx_types::{BucketContext, BucketEncryptionSummary, Cbe as _, EncryptionSummary};
    let context = BucketContext {
        bucket: b,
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
        m,
        owner,
        BucketRecordKey { bucket: b }.encode_in(owner).unwrap(),
        &BucketRecord {
            bucket_id: b.as_bytes().to_vec(),
            name: name.to_vec(),
            owner_principal: vec![0x0F; 16],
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
}

/// A well-formed DerivedArtifact body naming `artifact` and `srcs` (sorted, as the row's check requires).
fn lineage_row(artifact: [u8; 16], srcs: &[Src]) -> DerivedArtifact {
    use nv_stx_metadata::records::derived_artifact::{DependencyPolicy, SourceDependency};
    let mut sources: Vec<SourceDependency> = srcs
        .iter()
        .map(|s| SourceDependency {
            bucket_id: s.bucket.as_bytes().to_vec(),
            key: s.key.to_vec(),
            generation: s.generation.as_bytes().to_vec(),
        })
        .collect();
    sources.sort_by(|x, y| {
        (&x.bucket_id, &x.key, &x.generation).cmp(&(&y.bucket_id, &y.key, &y.generation))
    });
    DerivedArtifact {
        artifact_id: artifact.to_vec(),
        sources,
        binding_id: vec![0x43; 16],
        binding_generation: 1,
        release_digest: vec![0x5E; 32],
        config_digest: vec![0; 32],
        hop_count: 1,
        policy: DependencyPolicy::Dependent.code(),
    }
}

/// The derived object at [`KEY`] (generation 0x77, field 24 = [`ARTIFACT`]), its lineage row `row` (stored under
/// [`ARTIFACT`]'s key; `None`: no row), the sources `srcs` and both buckets' records in namespace A.
fn derived_store(row: Option<DerivedArtifact>, srcs: &[Src]) -> MemPolicyStore {
    let mut o = object(a());
    o.lineage = ARTIFACT.to_vec();
    let mut m = store_with(&[o]);
    put_bucket_record(&mut m, &a(), bucket(), b"bed-goal1");
    put_bucket_record(
        &mut m,
        &a(),
        BucketId::from_bytes(SRC_BUCKET).unwrap(),
        b"raw-photos",
    );
    if let Some(row) = row {
        put(
            &mut m,
            &a(),
            DerivedArtifactKey {
                bucket: bucket(),
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                generation: gen_(0x77),
                artifact: DerivedArtifactId::from_bytes(ARTIFACT).unwrap(),
            }
            .encode_in(&a())
            .unwrap(),
            &row,
        );
    }
    for s in srcs {
        let key = ObjectKey::from_wire_bytes(s.key).unwrap();
        let o = &s.owner;
        let head_current = if s.current { s.generation } else { gen_(0x83) };
        put(
            &mut m,
            o,
            ObjectHeadKey {
                bucket: s.bucket,
                key: key.clone(),
            }
            .encode_in(o)
            .unwrap(),
            &ObjectHead {
                current: head_current.as_bytes().to_vec(),
                current_kind: EntryKind::Object as i32,
                last_version_seq: 3,
                summary: Some(nv_stx_metadata::records::publication::HeadSummary {
                    logical_length: 5,
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                payload_inline: true,
                ..Default::default()
            },
        );
        if s.stored {
            put(
                &mut m,
                o,
                ObjectVersionKey {
                    bucket: s.bucket,
                    key: key.clone(),
                    generation: s.generation,
                }
                .encode_in(o)
                .unwrap(),
                &ObjectVersion {
                    generation: s.generation.as_bytes().to_vec(),
                    version_seq: 2,
                    public_version: s.public_kind as i32,
                    kind: EntryKind::Object as i32,
                    commit_id: vec![0x98; 16],
                    committed_at_ns: 1_762_000_000_123_456_789,
                    logical_length: 5,
                    etag: b"\"s1\"".to_vec(),
                    representation: Some(Representation {
                        encryption_profile: vec![0x36; 16],
                        pipeline_digest_alg: 1,
                        pipeline_digest: vec![0x37; 32],
                        record_format_version: 1,
                    }),
                    policy_generation: 4,
                    placement_generation: 9,
                    owner_principal: vec![6; 16],
                    payload_sha256: sha(b"hello").to_vec(),
                    inline_payload: b"hello".to_vec(),
                    lineage_ref: s.lineage.clone(),
                    ..Default::default()
                },
            );
        }
        if let Some(release_state) = s.release_state {
            put(
                &mut m,
                o,
                VersionReleaseRowKey {
                    bucket: s.bucket,
                    key,
                    generation: s.generation,
                }
                .encode_in(o)
                .unwrap(),
                &VersionReleaseRow {
                    release_state,
                    required_receipts: vec![],
                    binding_set_generation: 1,
                    changed_at_ns: 1,
                },
            );
        }
    }
    m
}

/// The lb's request for the derived object: lineage-aware, `selector`.
fn aware(selector: PublicVersionSelector) -> ResolveRead {
    let mut r = req();
    r.version = selector;
    r.lineage_aware = true;
    r
}

/// S3.5 slice 3b-i, ALLOW (security-relevant, SEAM-16 INV-EXT-27): a derived version whose row names its artifact and
/// whose two sources exist and are Released is planned with both sources, in the row's order, each with its bucket's
/// name from namespace A's records. The source that is its key's current version carries no version ID (the lb reads it
/// as `s3:GetObject`); the noncurrent one carries its SEAM-02 public version ID, the Versioned token of its generation
/// (`s3:GetObjectVersion`), never the generation's own form. The current and a named selector plan alike; an unaware
/// caller is still refused (3a). PRESERVE: an ordinary version's plan has no source.
#[test]
fn s35_allow_a_derived_versions_plan_carries_its_released_sources() {
    let fx = fixture();
    let srcs = sources();
    for selector in [
        PublicVersionSelector::Current,
        PublicVersionSelector::Id(VersionToken::of(gen_(0x77))),
    ] {
        let ad = adapter(
            &fx,
            derived_store(Some(lineage_row(ARTIFACT, &srcs)), &srcs),
        );
        let p = ask(&ad, &lb(), &aware(selector)).expect("ALLOW");
        assert_eq!(p.lineage_ref.map(|l| *l.as_bytes()), Some(ARTIFACT));
        assert_eq!(
            p.lineage_sources,
            vec![
                LineageSource {
                    bucket: bucket(),
                    bucket_name: b"bed-goal1".to_vec(),
                    key: b"src/a.jpg".to_vec(),
                    version_id: None,
                    generation: gen_(0x81),
                },
                LineageSource {
                    bucket: BucketId::from_bytes(SRC_BUCKET).unwrap(),
                    bucket_name: b"raw-photos".to_vec(),
                    key: b"raw/b.tif".to_vec(),
                    version_id: Some(PublicVersionId::Versioned(VersionToken::of(gen_(0x82)))),
                    generation: gen_(0x82),
                },
            ],
            "{selector:?}"
        );
        let mut unaware = aware(selector);
        unaware.lineage_aware = false;
        assert_eq!(
            ask(&ad, &lb(), &unaware).map(|p| p.generation),
            Err(nv_stx_errors::ext::EXT_LINEAGE_DENIED),
            "DENY the unaware caller still: {selector:?}"
        );
    }
    // a noncurrent null version is named `null`
    let mut srcs = sources();
    srcs[1].public_kind = PublicVersionKind::Null;
    let ad = adapter(
        &fx,
        derived_store(Some(lineage_row(ARTIFACT, &srcs)), &srcs),
    );
    let p = ask(&ad, &lb(), &aware(PublicVersionSelector::Current)).unwrap();
    assert_eq!(p.lineage_sources[1].version_id, Some(PublicVersionId::Null));
    let ad = adapter(&fx, store_with(&[object(a())]));
    let p = ask(&ad, &lb(), &aware(PublicVersionSelector::Current)).unwrap();
    assert!(p.lineage_sources.is_empty(), "PRESERVE an ordinary version");
}

/// S4.7 task 3, the lineage pin (graded MAJOR by the XO): every `LineageSource` carries the exact generation its
/// DerivedArtifact row names, the version found Released in the plan's snapshot, whichever public form it is read
/// under: the current source (no version ID, so the lb's policy read selects it through the head, which may have moved
/// by then), a noncurrent `null` source, and a Versioned one. The lb holds a source policy read's field 13 to it.
#[test]
fn s47_creator_owner_lineage_the_plans_source_carries_the_rows_generation() {
    let fx = fixture();
    for null in [false, true] {
        let mut srcs = sources();
        if null {
            srcs[1].public_kind = PublicVersionKind::Null;
        }
        let ad = adapter(
            &fx,
            derived_store(Some(lineage_row(ARTIFACT, &srcs)), &srcs),
        );
        let p = ask(&ad, &lb(), &aware(PublicVersionSelector::Current)).unwrap();
        let got: Vec<_> = p
            .lineage_sources
            .iter()
            .map(|s| (s.version_id, s.generation))
            .collect();
        let second = if null {
            PublicVersionId::Null
        } else {
            PublicVersionId::Versioned(VersionToken::of(gen_(0x82)))
        };
        assert_eq!(
            got,
            vec![(None, gen_(0x81)), (Some(second), gen_(0x82))],
            "the row's generations, current and noncurrent (null: {null})"
        );
        // and the plan carries it on the wire: the strict decode reads the same generations back
        let w = aware(PublicVersionSelector::Current).window_pages;
        let bytes = wire::encode_lb_read_plan(&p, w).unwrap();
        let back = wire::decode_lb_read_plan(&bytes, w).unwrap();
        assert_eq!(back.lineage_sources, p.lineage_sources);
    }
}

/// S3.5 slice 3b-i, DENY (security-relevant, SEAM-16 INV-EXT-27/28): each failure of the lineage in the plan's snapshot
/// plans the derived version with `lineage_ref` and no source, which the lb refuses on every read (403
/// `EXT_LINEAGE_DENIED`) while its DELETE keeps the plan: no row; a row naming another artifact; a source whose version
/// does not exist; a source that exists only in another namespace (the row names none, so it is read in this one only);
/// a source not Released (Pending, Denied, and no release row); a source that is itself derived. Paired with the ALLOW
/// above on the same fixture.
#[test]
fn s35_deny_a_derived_version_whose_lineage_fails_is_planned_with_no_source() {
    let fx = fixture();
    let check = |what: &str, row: Option<DerivedArtifact>, srcs: Vec<Src>| {
        let ad = adapter(&fx, derived_store(row, &srcs));
        for selector in [
            PublicVersionSelector::Current,
            PublicVersionSelector::Id(VersionToken::of(gen_(0x77))),
        ] {
            let p = ask(&ad, &lb(), &aware(selector)).expect("the plan, for a DELETE");
            assert_eq!(
                (
                    p.lineage_ref.map(|l| *l.as_bytes()),
                    p.lineage_sources.len()
                ),
                (Some(ARTIFACT), 0),
                "DENY {what}: {selector:?}"
            );
        }
    };
    let ok = sources();
    check("no row", None, ok.clone());
    check(
        "a row naming another artifact",
        Some(lineage_row([0x48; 16], &ok)),
        ok.clone(),
    );
    let mut missing = sources();
    missing[1].stored = false;
    check(
        "a source that does not exist",
        Some(lineage_row(ARTIFACT, &ok)),
        missing,
    );
    let mut foreign = sources();
    foreign[1].owner = b();
    check(
        "a source in another namespace",
        Some(lineage_row(ARTIFACT, &ok)),
        foreign,
    );
    for (what, state) in [
        ("a Pending source", Some(2)),
        ("a Denied source", Some(3)),
        ("a source with no release row", None),
    ] {
        let mut s = sources();
        s[0].release_state = state;
        check(what, Some(lineage_row(ARTIFACT, &s)), s);
    }
    let mut derived = sources();
    derived[0].lineage = vec![0x52; 16];
    check(
        "a source that is itself derived",
        Some(lineage_row(ARTIFACT, &derived)),
        derived,
    );
}

/// S4.6: ALLOW, the version's ObjectTags `0x15` row comes back as `LbReadPlan` field 16, in stored order, and an
/// untagged version answers none. DENY: a row whose body names another version (another generation) under this
/// version's key is refused malformed, never answered as this version's tags.
#[test]
fn a_versions_stored_tags_are_its_plans_field_16() {
    use nv_stx_metadata::records::object_tags::{ObjectTags, Tag};
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let tags_key = ObjectTagsKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    let body = |generation: u8| ObjectTags {
        bucket: bucket().as_bytes().to_vec(),
        key: KEY.to_vec(),
        generation: vec![generation; 16],
        tags: vec![
            Tag {
                key: b"env".to_vec(),
                value: b"prod".to_vec(),
            },
            Tag {
                key: b"team".to_vec(),
                value: Vec::new(),
            },
        ],
    };
    let fx = fixture();
    let untagged = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&untagged, &lb(), &req()).unwrap().tags.is_empty());

    let mut m = store_with(&[object(a())]);
    put(&mut m, &a(), tags_key.clone(), &body(0x77));
    let ad = adapter(&fx, m);
    let p = ask(&ad, &lb(), &req()).unwrap();
    let got: Vec<_> = p
        .tags
        .iter()
        .map(|t| (t.key.as_slice(), t.value.as_slice()))
        .collect();
    assert_eq!(got, [(&b"env"[..], &b"prod"[..]), (&b"team"[..], &b""[..])]);

    // the writer refuses such a row (its own key check), so it is laid down as stored bytes: generation 0x78's body
    // under 0x77's key
    let other_key = ObjectTagsKey {
        bucket: bucket(),
        key,
        generation: gen_(0x78),
    }
    .encode_in(&a())
    .unwrap();
    let mut m = store_with(&[object(a())]);
    m.insert(
        tags_key,
        encode_owned(&a(), &other_key, &body(0x78)).unwrap(),
    );
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap_err(),
        nv_stx_errors::md::MD_VALUE_MALFORMED
    );
}

#[test]
fn preserve_an_object_gets_its_full_plan_and_a_token_that_opens() {
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(ad.ports().store.snapshots(), 1, "one snapshot per answer");
    assert_eq!(p.generation, gen_(0x77));
    assert_eq!(p.version_seq.get(), 3);
    assert_eq!(p.kind, VersionKind::Object);
    assert_eq!(p.logical_length, 4_000);
    assert_eq!(p.etag, b"\"e1\"".to_vec());
    assert_eq!(p.placement_generation, 9);
    assert_eq!(p.ttl_ms, PLAN_TTL_MS);
    assert_eq!(
        p.public_version,
        Some(PublicVersionId::Versioned(VersionToken::of(gen_(0x77))))
    );
    assert_eq!(p.last_modified_ms.get(), 1_762_000_000_123);
    assert_eq!(p.content_type, b"image/jpeg".to_vec());
    assert_eq!(
        p.user_metadata,
        vec![
            UserMetadataEntry {
                name: b"color".to_vec(),
                value: b"blue".to_vec()
            },
            UserMetadataEntry {
                name: b"camera".to_vec(),
                value: b"x".to_vec()
            },
        ]
    );
    // one page; candidates by stored bytes on the node, descending: 0x5A (4096) then 0x5B (2048)
    assert_eq!(p.pages.len(), 1);
    let pg = &p.pages[0];
    assert_eq!((pg.page, pg.logical_start, pg.logical_len), (0, 0, 4_000));
    assert_eq!(
        pg.candidates,
        vec![
            CandidateHolder {
                worker: instance(0x5A, 3),
                local_encoded_bytes: 4_096
            },
            CandidateHolder {
                worker: instance(0x5B, 1),
                local_encoded_bytes: 2_048
            },
        ]
    );
    assert_eq!(pg.layout, LayoutTag::new(vec![LAYOUT_V1]).unwrap());
    assert_eq!(p.confidence, 100);
    // the token: sealed by this adapter, bound to namespace A, the bucket, endpoint generation 7, and the read plan of
    // exactly this key and generation; it expires PLAN_TTL_MS after the trusted now
    let e = Expect {
        kind: nv_stx_types::token::TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(fx.cluster()),
        scope: a(),
        bucket: Some(bucket()),
        scope_generation: 7,
        now_ms: now(),
    };
    let payload = ad.sealer().open(&&fx, &p.plan.0, &e).unwrap();
    let rp = read_plan::decode(&payload).unwrap();
    assert_eq!(rp.key(), KEY);
    assert_eq!(*rp.generation(), gen_(0x77));
    assert_eq!((rp.page_count(), rp.next_page()), (1, 1));
    let split = nv_stx_types::token::split(&p.plan.0).unwrap();
    assert_eq!(
        split.header.expires_at_ms.get(),
        now() + u64::from(PLAN_TTL_MS)
    );
    // DENY half of the token: never opens for another namespace or endpoint generation (a bucket-bound mismatch is
    // token_seal_tests' a_read_plan_token_is_always_bucket_bound)
    assert!(
        ad.sealer()
            .open(&&fx, &p.plan.0, &Expect { scope: b(), ..e })
            .is_err()
    );
    assert!(
        ad.sealer()
            .open(
                &&fx,
                &p.plan.0,
                &Expect {
                    scope_generation: 8,
                    ..e
                }
            )
            .is_err()
    );
}

#[test]
fn preserve_a_multi_page_manifest_resolves_with_page_0_hints_only_and_seals_its_page_count() {
    // Per the 1.0 clarification of SEAM-03 OD-MD-29, a manifest of more than one page answers its head fields, one
    // page-0 summary with no candidates and confidence 0, and a token sealing the real page count with page 1 answered
    let fx = fixture();
    let mut o = object(a());
    o.page_count = 3;
    o.page = Some(interior_root(&a(), 4_000));
    let ad = adapter(&fx, store_with(&[o]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(p.kind, VersionKind::Object);
    assert_eq!(p.generation, gen_(0x77));
    assert_eq!(p.logical_length, 4_000);
    assert_eq!(p.etag, b"\"e1\"".to_vec());
    assert_eq!(p.pages.len(), 1);
    let pg = &p.pages[0];
    assert_eq!((pg.page, pg.logical_start, pg.logical_len), (0, 0, 4_000));
    assert!(pg.candidates.is_empty(), "no placement hints past page 0");
    assert_eq!(pg.layout, LayoutTag::new(vec![LAYOUT_V1]).unwrap());
    assert_eq!(p.confidence, 0);
    let e = Expect {
        kind: nv_stx_types::token::TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(fx.cluster()),
        scope: a(),
        bucket: Some(bucket()),
        scope_generation: 7,
        now_ms: now(),
    };
    let rp = read_plan::decode(&ad.sealer().open(&&fx, &p.plan.0, &e).unwrap()).unwrap();
    assert_eq!(*rp.generation(), gen_(0x77));
    assert_eq!((rp.page_count(), rp.next_page()), (3, 1));
}

/// B4 PRESERVE: an inline version (ObjectVersion field 22, no manifest) resolves with its head fields, one whole-object
/// summary with no candidates and confidence 0, and a token sealing one page; no ManifestPage or directory row is read.
#[test]
fn preserve_an_inline_version_resolves_with_one_summary_and_no_candidates() {
    let fx = fixture();
    let mut o = object(a());
    o.page = None;
    o.page_stored = false;
    o.records = Vec::new();
    o.inline = Some(vec![0x5C; 4_000]);
    let ad = adapter(&fx, store_with(&[o]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(p.kind, VersionKind::Object);
    assert_eq!(p.generation, gen_(0x77));
    assert_eq!(p.logical_length, 4_000);
    assert_eq!(p.etag, b"\"e1\"".to_vec());
    assert_eq!(p.pages.len(), 1);
    let pg = &p.pages[0];
    assert_eq!((pg.page, pg.logical_start, pg.logical_len), (0, 0, 4_000));
    assert!(pg.candidates.is_empty());
    assert_eq!(pg.layout, LayoutTag::new(vec![LAYOUT_V1]).unwrap());
    assert_eq!(p.confidence, 0);
    let e = Expect {
        kind: nv_stx_types::token::TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(fx.cluster()),
        scope: a(),
        bucket: Some(bucket()),
        scope_generation: 7,
        now_ms: now(),
    };
    let rp = read_plan::decode(&ad.sealer().open(&&fx, &p.plan.0, &e).unwrap()).unwrap();
    assert_eq!(*rp.generation(), gen_(0x77));
    assert_eq!(rp.page_count(), 1);
}

#[test]
fn preserve_a_delete_marker_has_no_token_and_no_pages() {
    let fx = fixture();
    let mut o = object(a());
    o.kind = EntryKind::DeleteMarker;
    o.page = None;
    o.records = vec![];
    let ad = adapter(&fx, store_with(&[o]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(p.kind, VersionKind::DeleteMarker);
    assert!(p.plan.0.is_empty() && p.pages.is_empty());
    assert_eq!((p.logical_length, p.etag.len(), p.confidence), (0, 0, 0));
    assert!(
        p.public_version.is_some(),
        "x-amz-version-id stays answerable"
    );
    assert_eq!(
        ad.sealer().counted_keys(),
        0,
        "nothing sealed for a delete marker"
    );
}

#[test]
fn deny_the_acceptance_rule_and_bad_requests_before_any_read() {
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    let nsa = nv_stx_errors::auz::AUZ_SERVICE_NOT_ASSIGNED;
    let storage = ServiceInstanceRef {
        node: node(0x4C),
        role: ServiceRole::Storage,
    };
    let unassigned = ServiceInstanceRef {
        node: node(0x4D),
        role: ServiceRole::Lb,
    };
    let mut wrong_scope = req();
    wrong_scope.ctx.scope = b();
    let mut stale = req();
    stale.ctx.endpoint_generation = EndpointGeneration::new(6).unwrap();
    let mut unknown = req();
    unknown.ctx.endpoint = EndpointId::from_bytes([0x47; 16]).unwrap();
    let mut b_endpoint = req();
    b_endpoint.ctx.endpoint = EndpointId::from_bytes([0x46; 16]).unwrap();
    b_endpoint.ctx.endpoint_generation = EndpointGeneration::new(1).unwrap();
    b_endpoint.ctx.scope = b();
    for (what, peer, r) in [
        ("non-lb peer", &storage, req()),
        ("unassigned lb", &unassigned, req()),
        ("context scope is not the endpoint's", &lb(), wrong_scope),
        ("stale endpoint generation", &lb(), stale),
        ("unknown endpoint", &lb(), unknown),
        ("namespace B, not assigned", &lb(), b_endpoint),
    ] {
        assert_eq!(ask(&ad, peer, &r), Err(nsa), "{what}");
    }
    // an administrative kind and a stripe >= 16 are refused before any read (an Id selector resolves since S4.6 slice
    // 3a: `version_reads_resolve_under_the_exact_key_only`; a Folder guard is re-read since S4.7:
    // `s47_a_bound_folder_guard_is_re_read_and_a_deleted_folder_is_policy_changed`)
    let admin = req_with(
        ctx(vec![(PolicyGuardKey::System, 1)]),
        KEY,
        PublicVersionSelector::Current,
    );
    assert_eq!(ask(&ad, &lb(), &admin), Err(err::ERR_MALFORMED_MESSAGE));
    let stripe16 = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 16 }, 4)]),
        KEY,
        PublicVersionSelector::Current,
    );
    assert_eq!(ask(&ad, &lb(), &stripe16), Err(err::ERR_MALFORMED_MESSAGE));
    assert_eq!(
        run(ad.resolve_read(&lb(), b"\x0a\x01")).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(
        ad.ports().store.snapshots(),
        0,
        "no refusal above opened a snapshot"
    );
    // PRESERVE pair: the same adapter answers the well-formed request
    assert!(ask(&ad, &lb(), &req()).is_ok());
}

#[test]
fn deny_a_changed_context_is_policy_changed_and_structural_absence_is_malformed() {
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    let pc = nv_stx_errors::auz::AUZ_POLICY_CHANGED;
    let mut stale_policy = req();
    stale_policy.ctx.policy_generation = PolicyGeneration::new(3).unwrap();
    assert_eq!(
        ask(&ad, &lb(), &stale_policy),
        Err(pc),
        "stale policy generation"
    );
    let stale_guard = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 5)]),
        KEY,
        PublicVersionSelector::Current,
    );
    assert_eq!(ask(&ad, &lb(), &stale_guard), Err(pc), "stale guard");
    // a caller-named guard with no record (a bucket with no stripes) changed under the decision
    let unknown = req_with(
        ctx(vec![(
            PolicyGuardKey::BucketPolicy {
                bucket: BucketId::from_bytes([0x99; 16]).unwrap(),
            },
            1,
        )]),
        KEY,
        PublicVersionSelector::Current,
    );
    assert_eq!(
        ask(&ad, &lb(), &unknown),
        Err(pc),
        "named guard with no record"
    );
    // a structural guard with no value (the fixture holds no tenant mirror) is malformed state, as ReadPolicyState
    let mirror = req_with(
        ctx(vec![(PolicyGuardKey::TenantMirror, 1)]),
        KEY,
        PublicVersionSelector::Current,
    );
    assert_eq!(
        ask(&ad, &lb(), &mirror),
        Err(md::MD_VALUE_MALFORMED),
        "absent tenant mirror"
    );
}

/// S4.7 (SEAM-03 §3.16, SEAM-14 OD-AUZ-28): a HEAD's context may bind a `Folder` guard at the 0x40 row's
/// `guard_generation`; ResolveRead re-reads it in its snapshot like any other guard.
#[test]
fn s47_a_bound_folder_guard_is_re_read_and_a_deleted_folder_is_policy_changed() {
    use nv_stx_metadata::authority::FolderSecurityKey;
    use nv_stx_metadata::records::folder_security::FolderSecurity;
    let fx = fixture();
    let prefix = nv_stx_types::FolderPrefix::new(b"photos/").unwrap();
    let guard = PolicyGuardKey::Folder {
        bucket: bucket(),
        prefix: prefix.clone(),
    };
    let with_folder = |owner: &NamespaceScope| {
        let mut m = store_with(&[object(a())]);
        put(
            &mut m,
            owner,
            FolderSecurityKey {
                bucket: bucket(),
                prefix: b"photos/".to_vec(),
            }
            .encode_in(owner)
            .unwrap(),
            &FolderSecurity {
                descriptor_id: vec![0x5D; 16],
                descriptor_generation: 2,
                guard_generation: 4,
            },
        );
        m
    };
    let bound = |g: u64| {
        req_with(
            ctx(vec![(guard.clone(), g)]),
            KEY,
            PublicVersionSelector::Current,
        )
    };
    // ALLOW: the folder row stands at the bound guard generation
    let ad = adapter(&fx, with_folder(&a()));
    assert!(ask(&ad, &lb(), &bound(4)).is_ok(), "current folder guard");
    // DENY: the folder's guard moved under the decision (a nested create or delete bumped it)
    assert_eq!(
        ask(&ad, &lb(), &bound(5)),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED),
        "moved folder guard"
    );
    // DENY: the folder was deleted under the decision; a missing folder is changed, never malformed
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &bound(4)),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED),
        "deleted folder"
    );
    // DENY (tenancy): namespace B's folder of the same bucket ID and prefix is another key, so A's guard is absent
    let ad = adapter(&fx, with_folder(&b()));
    assert_eq!(
        ask(&ad, &lb(), &bound(4)),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED),
        "another namespace's folder"
    );
}

/// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes, item 4), a reader on ANOTHER node, on a store with no storage
/// assignment rows at all (only the namespace's policy and the marker): ResolveRead of the key a returning node holds
/// (its HeldKeyMarker `0x1D`) answers the retryable `MD_AUTHORITY_UNAVAILABLE` (503), while an unrelated absent key of
/// the same namespace, and the held key's neighbours, still answer the concealed not found (404). Holder Removed in the
/// ClusterMembership record: the not found (404, WARN). A marker read that fails (an undecodable value): 503. Another
/// namespace's marker never holds this namespace's key. The held key is counted.
#[test]
fn s623_majb_a_held_key_reads_503_its_neighbours_and_absent_keys_404() {
    use nv_stx_metadata::authority::HeldKeyMarkerKey;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, encode_cluster_membership,
    };
    use nv_stx_metadata::records::held_key_marker::HeldKeyMarker;
    let holder = [0x5A; 16];
    let marker_of = |key: &[u8]| HeldKeyMarker {
        bucket: bucket().as_bytes().to_vec(),
        key: key.to_vec(),
        node: holder.to_vec(),
        instance: [0x5B; 16].to_vec(),
        generation: 3,
        carrier: [0x5C; 16].to_vec(),
        at_tso: 77,
    };
    let marker_key = |owner: &NamespaceScope, key: &[u8]| {
        HeldKeyMarkerKey {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        }
        .encode_in(owner)
        .unwrap()
    };
    let read = |store: MemPolicyStore, key: &[u8]| {
        let fx = fixture();
        let ad = adapter(&fx, store);
        ask(
            &ad,
            &lb(),
            &req_with(
                ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
                key,
                PublicVersionSelector::Current,
            ),
        )
    };
    let held = |state: Option<MemberState>| {
        // no object, no storage assignment rows: only the policy stripes the context names
        let mut m = store_with(&[]);
        put(
            &mut m,
            &a(),
            marker_key(&a(), b"held/k"),
            &marker_of(b"held/k"),
        );
        if let Some(s) = state {
            let key = cluster_membership_key().unwrap();
            let record = ClusterMembership {
                cluster_epoch: 1,
                protocol_floor: 1,
                created_on_empty: false,
                members: vec![Member {
                    state: s as i32,
                    instance_generation: 3,
                    protocol: 1,
                    fenced_at_generation: if s == MemberState::Fenced { 3 } else { 0 },
                    ..Member::seeded(holder)
                }],
            };
            let v = encode_cluster_membership(&key, &record, 1).unwrap();
            m.insert(key, v);
        }
        m
    };
    let before = super::HELD_READS.load(core::sync::atomic::Ordering::Relaxed);
    // DENY (the 404 a client must never see): the held key answers 503, record absent or holder Fenced
    for s in [None, Some(MemberState::Fenced), Some(MemberState::Joining)] {
        assert_eq!(
            read(held(s), b"held/k"),
            Err(md::MD_AUTHORITY_UNAVAILABLE),
            "{s:?}"
        );
    }
    assert!(super::HELD_READS.load(core::sync::atomic::Ordering::Relaxed) >= before + 3);
    // PRESERVE: an unrelated absent key and the held key's neighbours answer the concealed not found
    for key in [&b"no/such/key"[..], b"held/j", b"held/k2", b"held"] {
        assert_eq!(
            read(held(None), key),
            Err(err::ERR_CONCEALED_NOT_FOUND),
            "{}",
            String::from_utf8_lossy(key)
        );
    }
    // holder Removed: the not found (the marker waits for the GC sweep)
    assert_eq!(
        read(held(Some(MemberState::Removed)), b"held/k"),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    // a marker that cannot be read (malformed stored value): 503, never 404
    let mut broken = store_with(&[]);
    broken.insert(marker_key(&a(), b"held/k"), vec![0xFF; 7]);
    assert_eq!(read(broken, b"held/k"), Err(md::MD_AUTHORITY_UNAVAILABLE));
    // another namespace's marker never holds this namespace's key
    let mut foreign = store_with(&[]);
    put(
        &mut foreign,
        &b(),
        marker_key(&b(), b"held/k"),
        &marker_of(b"held/k"),
    );
    assert_eq!(read(foreign, b"held/k"), Err(err::ERR_CONCEALED_NOT_FOUND));
    // an existing object's read is untouched by a marker of its key
    let mut live = store_with(&[object(a())]);
    put(&mut live, &a(), marker_key(&a(), KEY), &marker_of(KEY));
    assert!(read(live, KEY).is_ok());
}

#[test]
fn deny_another_namespaces_object_and_an_absent_key_answer_alike() {
    let fx = fixture();
    // the object exists only in namespace B
    let ad = adapter(&fx, store_with(&[object(b())]));
    let foreign = ask(&ad, &lb(), &req());
    let absent = ask(
        &ad,
        &lb(),
        &req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            b"no/such/key",
            PublicVersionSelector::Current,
        ),
    );
    assert_eq!(foreign, Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(foreign, absent);
    // PRESERVE pair: the same request against A's own object answers
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &req()).is_ok());
}

/// S4.6 slice 3a (SEAM-02 INV-DM-06): a named version resolves only under the request's own namespace, bucket and exact
/// key. ALLOW: the stored generation 0x77, named, at its key answers its plan (that generation, its public version).
/// DENY, each the concealed miss an absent key answers: the same token at another key, the same token at the same key
/// in a store where only namespace B holds it, a token naming no stored version, and `null` on a key with no null
/// version.
#[test]
fn version_reads_resolve_under_the_exact_key_only() {
    let fx = fixture();
    let named = |key: &[u8], g: u8| {
        req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            key,
            PublicVersionSelector::Id(VersionToken::of(gen_(g))),
        )
    };
    let ad = adapter(&fx, store_with(&[object(a())]));
    let plan = ask(&ad, &lb(), &named(KEY, 0x77)).unwrap();
    assert_eq!(plan.generation, gen_(0x77));
    assert_eq!(
        plan.public_version,
        Some(PublicVersionId::Versioned(VersionToken::of(gen_(0x77))))
    );
    let absent = ask(
        &ad,
        &lb(),
        &req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            b"no/such/key",
            PublicVersionSelector::Current,
        ),
    );
    assert_eq!(absent, Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(ask(&ad, &lb(), &named(b"other/key", 0x77)), absent);
    assert_eq!(ask(&ad, &lb(), &named(KEY, 0x78)), absent);
    let null = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
        KEY,
        PublicVersionSelector::Null,
    );
    assert_eq!(ask(&ad, &lb(), &null), absent);
    let foreign = adapter(&fx, store_with(&[object(b())]));
    assert_eq!(ask(&foreign, &lb(), &named(KEY, 0x77)), absent);
}

/// S4.6, the XO's fail-closed ruling (9 November 2026): a GET or HEAD naming a version by its token reads it only while a
/// client can see it.
/// ALLOW: an older `Versioned` version (0x77, while the head names another current version) still reads by its ID; the
/// key's null version reads by `null`.
/// DENY, each the concealed miss an absent key answers (404 NoSuchVersion at the lb): the token of a version after a
/// DELETE ?versionId removed it (its version and release rows gone, as `delete_named` leaves them), the token of a
/// superseded null version (its rows still stored, the head naming another null version), and the token of the key's
/// current null version (its ID is `null`, never a token).
#[test]
fn a_named_version_reads_only_while_it_is_live() {
    let fx = fixture();
    let req_of = |selector| {
        req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            KEY,
            selector,
        )
    };
    let named = req_of(PublicVersionSelector::Id(VersionToken::of(gen_(0x77))));
    let key = || ObjectKey::from_wire_bytes(KEY).unwrap();
    // the head as later commits left it: another current version (a delete marker a later key DELETE wrote, so R8 needs
    // no manifest), and `null_version`
    let rewrite_head = |m: &mut MemPolicyStore, null_version: Vec<u8>| {
        put(
            m,
            &a(),
            ObjectHeadKey {
                bucket: bucket(),
                key: key(),
            }
            .encode_in(&a())
            .unwrap(),
            &ObjectHead {
                current: gen_(0x79).as_bytes().to_vec(),
                current_kind: EntryKind::DeleteMarker as i32,
                last_version_seq: 5,
                null_version,
                summary: Some(nv_stx_metadata::records::publication::HeadSummary {
                    logical_length: 0,
                    etag: vec![],
                    last_modified_ns: 1,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                // the value header's record_revision (`encode_owned` writes 1)
                head_revision: 1,
                last_commit_id: vec![0x99; 16],
                ..Default::default()
            },
        );
    };
    let absent = ask(
        &adapter(&fx, store_with(&[object(a())])),
        &lb(),
        &req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            b"no/such/key",
            PublicVersionSelector::Current,
        ),
    );
    assert_eq!(absent, Err(err::ERR_CONCEALED_NOT_FOUND));

    // ALLOW: an older Versioned version reads by its ID
    let mut m = store_with(&[object(a())]);
    rewrite_head(&mut m, Vec::new());
    let plan = ask(&adapter(&fx, m), &lb(), &named).unwrap();
    assert_eq!(plan.generation, gen_(0x77));

    // DENY: after DELETE ?versionId removed it
    let mut m = store_with(&[object(a())]);
    rewrite_head(&mut m, Vec::new());
    for k in [
        ObjectVersionKey {
            bucket: bucket(),
            key: key(),
            generation: gen_(0x77),
        }
        .encode_in(&a())
        .unwrap(),
        VersionReleaseRowKey {
            bucket: bucket(),
            key: key(),
            generation: gen_(0x77),
        }
        .encode_in(&a())
        .unwrap(),
    ] {
        m.remove(&k);
    }
    assert_eq!(ask(&adapter(&fx, m), &lb(), &named), absent);

    // DENY: a superseded null version's token (the head names null version 0x7A)
    let mut null_obj = object(a());
    null_obj.public_kind = PublicVersionKind::Null;
    let mut m = store_with(&[null_obj]);
    rewrite_head(&mut m, gen_(0x7A).as_bytes().to_vec());
    assert_eq!(ask(&adapter(&fx, m), &lb(), &named), absent);

    // DENY: the current null version's token; ALLOW: the same version by `null`
    let mut null_obj = object(a());
    null_obj.public_kind = PublicVersionKind::Null;
    let mut m = store_with(&[null_obj]);
    rewrite_head(&mut m, gen_(0x77).as_bytes().to_vec());
    let ad = adapter(&fx, m);
    assert_eq!(ask(&ad, &lb(), &named), absent);
    let plan = ask(&ad, &lb(), &req_of(PublicVersionSelector::Null)).unwrap();
    assert_eq!(plan.generation, gen_(0x77));
    assert_eq!(plan.public_version, None, "a null version's ID is `null`");
}

#[test]
fn deny_layouts_outside_the_skeleton_and_bad_pages() {
    let fx = fixture();
    let check = |o: Obj, want| {
        let ad = adapter(&fx, store_with(&[o]));
        assert_eq!(ask(&ad, &lb(), &req()), Err(want));
    };
    // (a manifest_root naming no page cannot be stored: the publication body codec refuses page_count 0 on write)
    // a multi-page manifest's root page is still verified before page-0 hints are answered (OD-MD-29)
    // the root's shape disagrees with the page count, both ways (SEAM-04 INV-PF-33): a Leaf root naming 3 pages, and an
    // Interior root of a one-page manifest
    let mut leaf_multi = object(a());
    leaf_multi.page_count = 3;
    check(leaf_multi, md::MD_VALUE_MALFORMED);
    let mut interior_single = object(a());
    interior_single.page = Some(interior_root(&a(), 4_000));
    check(interior_single, md::MD_VALUE_MALFORMED);
    let mut multi_digest = object(a());
    multi_digest.page_count = 3;
    multi_digest.page = Some(interior_root(&a(), 4_000));
    multi_digest.digest_override = Some([0x35; 32]);
    check(multi_digest, md::MD_VALUE_MALFORMED);
    let mut multi_foreign = object(a());
    multi_foreign.page_count = 3;
    // an Interior root of namespace B: only the owner check (INV-MD-05) refuses it, not the shape check
    multi_foreign.page = Some(interior_root(&b(), 4_000));
    check(multi_foreign, md::MD_VALUE_MALFORMED);
    let mut digest = object(a());
    digest.digest_override = Some([0x35; 32]);
    check(digest, md::MD_VALUE_MALFORMED);
    // a page whose header names namespace B, stored (and digested) under A's key
    let mut foreign_page = object(a());
    foreign_page.page = Some(page(&b(), 4_000));
    check(foreign_page, md::MD_VALUE_MALFORMED);
    // a page whose length disagrees with the version's
    let mut short = object(a());
    short.page = Some(page(&a(), 3_000));
    check(short, md::MD_VALUE_MALFORMED);
    // a record the page names with no directory row
    let mut orphan = object(a());
    orphan.records.pop();
    check(orphan, md::MD_VALUE_MALFORMED);
}

#[test]
fn candidates_skip_unprotected_records_and_nodes_without_an_instance() {
    let fx = fixture();
    let mut o = object(a());
    o.records = vec![
        // record 1 still staging; record 2 on an unknown node 0x5C and on 0x5B
        directory(RECORD_1, &[0x5A], 2_048, ProtectionState::Staged),
        directory(RECORD_2, &[0x5C, 0x5B], 2_048, ProtectionState::Protected),
    ];
    let ad = adapter(&fx, store_with(&[o]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(
        p.pages[0].candidates,
        vec![CandidateHolder {
            worker: instance(0x5B, 1),
            local_encoded_bytes: 2_048
        }]
    );
    // no holder at all is a hint lost, never an error: zero candidates and confidence 0
    let mut none = object(a());
    none.records = vec![
        directory(RECORD_1, &[0x5C], 2_048, ProtectionState::Protected),
        directory(RECORD_2, &[0x5C], 2_048, ProtectionState::Protected),
    ];
    let ad = adapter(&fx, store_with(&[none]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert!(p.pages[0].candidates.is_empty());
    assert_eq!(p.confidence, 0);
}

struct NoTime;
impl Clock for NoTime {
    fn now_ms(&self) -> Option<u64> {
        None
    }
}

#[test]
fn deny_no_trusted_time_before_any_read() {
    let fx = fixture();
    let ad = LbAdapter::new(AdapterPorts {
        endpoints: &fx,
        assignments: &fx,
        store: store_with(&[object(a())]),
        guards: &fx,
        opener: &fx,
        clock: NoTime,
        ring: &fx,
        holders: &fx,
        cluster: fx.cluster(),
    });
    let bytes = wire::encode_resolve_read(&req()).unwrap();
    assert_eq!(
        run(ad.resolve_read(&lb(), &bytes)).unwrap_err().code(),
        nv_stx_errors::auz::AUZ_TIME_UNTRUSTED
    );
    assert_eq!(ad.ports().store.snapshots(), 0);
}

#[test]
fn serve_meta_method_1_is_resolve_read() {
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    let r = req();
    let bytes = wire::encode_resolve_read(&r).unwrap();
    let via = run(ad.serve_meta(&lb(), method::RESOLVE_READ, &bytes)).unwrap();
    let direct = run(ad.resolve_read(&lb(), &bytes)).unwrap();
    let (mut v, mut d) = (
        wire::decode_lb_read_plan(&via, 1).unwrap(),
        wire::decode_lb_read_plan(&direct, 1).unwrap(),
    );
    // two seals use two random nonces, so the token bytes differ: both tokens must open, to the same read-plan payload,
    // and everything else in the two answers must be equal
    let e = expect_a(&fx);
    let via_payload = ad.sealer().open(&&fx, &v.plan.0, &e).unwrap();
    let direct_payload = ad.sealer().open(&&fx, &d.plan.0, &e).unwrap();
    assert_eq!(*via_payload, *direct_payload);
    assert_eq!(
        *read_plan::decode(&via_payload).unwrap().generation(),
        gen_(0x77)
    );
    assert_eq!(v.plan.0.len(), d.plan.0.len());
    v.plan = ReadPlanToken(Vec::new());
    d.plan = ReadPlanToken(Vec::new());
    assert_eq!(v, d);
    assert_eq!(
        ad.sealer().counted_keys(),
        1,
        "both seals counted under one derived key"
    );
}

// Plan Amendment 4, gap closure: every DENY below is paired with the PRESERVE case it differs from, and asserts the
// exact code.

/// What a plan token answered to the context `ctx(..)` must match to open (namespace A, the bucket, generation 7).
fn expect_a(fx: &LbAdapterFixture) -> Expect {
    Expect {
        kind: nv_stx_types::token::TokenKind::ReadPlan,
        authority: AuthorityScope::Cluster(fx.cluster()),
        scope: a(),
        bucket: Some(bucket()),
        scope_generation: 7,
        now_ms: now(),
    }
}

/// The key of one of `s`'s namespace policy stripes.
fn ns_stripe(s: &NamespaceScope, stripe: u16) -> Vec<u8> {
    PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe,
    }
    .encode_in(s)
    .unwrap()
}

fn current(guards: Vec<(PolicyGuardKey, u64)>) -> ResolveRead {
    req_with(ctx(guards), KEY, PublicVersionSelector::Current)
}

fn holder(i: u8, bytes: u64) -> CandidateHolder {
    CandidateHolder {
        worker: instance(i, 1),
        local_encoded_bytes: bytes,
    }
}

/// M1: the administrative kinds (`Principal` 0x0008, `Tenant` 0x0009) are outside the namespace and `SystemMirror`
/// (0x0007) has no v1 emitter, so a context naming one is malformed and refused before the snapshot.
#[test]
fn deny_m1_system_mirror_principal_and_tenant_context_guards_before_any_read() {
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    let ns3 = (PolicyGuardKey::NsPolicy { stripe: 3 }, 4);
    for (what, k) in [
        ("SystemMirror", PolicyGuardKey::SystemMirror),
        (
            "Principal",
            PolicyGuardKey::Principal {
                principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
            },
        ),
        ("Tenant", PolicyGuardKey::Tenant { tenant: a().tenant }),
    ] {
        // alone, and beside a guard that would pass: the screen reads every pair, not only the first
        for guards in [vec![(k.clone(), 1)], vec![ns3.clone(), (k.clone(), 1)]] {
            assert_eq!(
                ask(&ad, &lb(), &current(guards)),
                Err(err::ERR_MALFORMED_MESSAGE),
                "{what}"
            );
        }
    }
    assert_eq!(
        ad.ports().store.snapshots(),
        0,
        "every refusal came before any snapshot"
    );
    // PRESERVE pair: the same adapter answers the context whose one guard is the namespace stripe
    assert!(ask(&ad, &lb(), &current(vec![ns3])).is_ok());
    assert_eq!(ad.ports().store.snapshots(), 1);
}

/// T3b: the namespace PolicyStripe 0 carries the policy generation every context is checked against (§3.8, all S
/// stripes carry it); its absence is structural, so malformed state, never a stale context.
#[test]
fn deny_t3b_namespace_policy_stripe_0_absent_is_malformed() {
    let fx = fixture();
    // PRESERVE pair: with every stripe stored, the request answers
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &req()).is_ok());
    // DENY: the same store without A's stripe 0 (req() names only stripe 3, so stripe 0 is read for the generation)
    let mut m = store_with(&[object(a())]);
    m.remove(&ns_stripe(&a(), 0));
    let ad = adapter(&fx, m);
    assert_eq!(ask(&ad, &lb(), &req()), Err(md::MD_VALUE_MALFORMED));
}

/// M9: a namespace stripe other than 0 named in the context with no record is a structural key with no record:
/// `MD_VALUE_MALFORMED`, the code `ReadPolicyState` answers for the same key on the same store (the two C2 paths
/// agree), never `AUZ_POLICY_CHANGED`.
#[test]
fn deny_m9_a_named_namespace_stripe_with_no_record_is_malformed_as_read_policy_state_answers() {
    let fx = fixture();
    let mut m = store_with(&[object(a())]);
    m.remove(&ns_stripe(&a(), 3));
    let ad = adapter(&fx, m);
    let rps = |stripe: u16| {
        let bytes = wire::encode_read_policy_state(&nv_stx_metadata::lb_adapter::ReadPolicyState {
            endpoint: EndpointId::from_bytes([0x45; 16]).unwrap(),
            endpoint_generation: EndpointGeneration::new(7).unwrap(),
            credential: CredentialRef {
                id: CredentialId::from_bytes([0x43; 16]).unwrap(),
                generation: CredentialGeneration::new(3).unwrap(),
            },
            guard_keys: vec![PolicyGuardKey::NsPolicy { stripe }],
            bucket: None,
            folder_chain: nv_stx_metadata::lb_adapter::FolderChain::default(),
            version_id: None,
        })
        .unwrap();
        run(ad.read_policy_state(&lb(), &bytes))
            .map(|_| ())
            .map_err(|e| e.code())
    };
    let resolve = |stripe: u16| {
        ask(
            &ad,
            &lb(),
            &current(vec![(PolicyGuardKey::NsPolicy { stripe }, 4)]),
        )
        .map(|_| ())
    };
    // DENY: stripe 3 has no record
    assert_eq!(resolve(3), Err(md::MD_VALUE_MALFORMED));
    assert_eq!(
        rps(3),
        resolve(3),
        "ReadPolicyState answers the same key alike"
    );
    // PRESERVE pair: on the same store, a context naming stripe 5 (stored) answers, and so does ReadPolicyState
    assert_eq!(resolve(5), Ok(()));
    assert_eq!(rps(5), Ok(()));
}

/// M3/L12 (INV-MD-34: `ResolveRead` reuses the GET's authoritative lookup): a head whose current version record is
/// absent is the concealed `ERR_CONCEALED_NOT_FOUND`, the same as a key with no head.
///
/// The GET's lookup is `TikvAuthority::resolve` (`authority.rs`): its version read ends `.ok_or_else(not_found)`, and
/// `not_found()` builds `ERR_CONCEALED_NOT_FOUND` (the "Keys are built under the scope" comment). `resolve` reads
/// through a live `tikv_client::TransactionClient` and has no in-memory double, so its half of the agreement is cited
/// here, not executed; it can only run against real TiKV (`tikv-pd-fit`).
#[test]
fn m3_l12_a_head_without_its_current_version_is_concealed_as_resolve_answers_it() {
    let fx = fixture();
    // PRESERVE pair: head and version both stored
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &req()).is_ok());
    // DENY: the head still names generation 0x77, but its ObjectVersion row is gone
    let mut m = store_with(&[object(a())]);
    m.remove(
        &ObjectVersionKey {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: gen_(0x77),
        }
        .encode_in(&a())
        .unwrap(),
    );
    let ad = adapter(&fx, m);
    let no_version = ask(&ad, &lb(), &req());
    assert_eq!(no_version, Err(err::ERR_CONCEALED_NOT_FOUND));
    let no_head = ask(
        &ad,
        &lb(),
        &req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            b"no/such/key",
            PublicVersionSelector::Current,
        ),
    );
    assert_eq!(no_version, no_head, "no version and no head answer alike");
}

/// M5: the version release row `0x81` is read at the version's snapshot (CT-MD-64). Absent is malformed state; a
/// non-`Released` state is answered as read, with a token, and storage re-checks it.
#[test]
fn m5_release_row_absent_is_malformed_and_a_pending_state_is_answered_as_read() {
    let fx = fixture();
    let mut no_row = object(a());
    no_row.release_state = None;
    let ad = adapter(&fx, store_with(&[no_row]));
    assert_eq!(ask(&ad, &lb(), &req()), Err(md::MD_VALUE_MALFORMED));
    // PRESERVE pair: Pending (code 2) is answered as stored, never folded to Released, and its token opens
    let mut pending = object(a());
    pending.release_state = Some(2);
    let ad = adapter(&fx, store_with(&[pending]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(p.release_state, ReleaseState::Pending);
    let payload = ad.sealer().open(&&fx, &p.plan.0, &expect_a(&fx)).unwrap();
    assert_eq!(
        *read_plan::decode(&payload).unwrap().generation(),
        gen_(0x77)
    );
    // and Released (code 1) is answered as Released
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().release_state,
        ReleaseState::Released
    );
}

/// M6: `public_version` comes from the stored kind (`Null` is the absent field, one spelling); `last_modified_ms` is
/// `committed_at_ns / 1,000,000` and must be ≥ 1, else the adapter cannot build a valid answer (`ERR_INTERNAL`).
#[test]
fn m6_a_null_version_has_no_public_version_and_a_commit_time_below_1_ms_is_internal() {
    let fx = fixture();
    let mut null = object(a());
    null.public_kind = PublicVersionKind::Null;
    let ad = adapter(&fx, store_with(&[null]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().public_version,
        None,
        "the null version is the absent field"
    );
    // its contrast: a Versioned version answers the ID derived from its generation
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().public_version,
        Some(PublicVersionId::Versioned(VersionToken::of(gen_(0x77))))
    );
    // DENY: 999,999 ns is 0 ms
    let mut early = object(a());
    early.committed_at_ns = 999_999;
    let ad = adapter(&fx, store_with(&[early]));
    assert_eq!(ask(&ad, &lb(), &req()), Err(err::ERR_INTERNAL));
    // PRESERVE pair at the boundary: 1,000,000 ns is 1 ms
    let mut first_ms = object(a());
    first_ms.committed_at_ns = 1_000_000;
    let ad = adapter(&fx, store_with(&[first_ms]));
    assert_eq!(ask(&ad, &lb(), &req()).unwrap().last_modified_ms.get(), 1);
}

/// M2 and L9: the version's root page must be this manifest's one inline root leaf page. Every page below is built
/// with SEAM-04's encoder and digested as stored, so only the property under test is wrong.
#[test]
fn deny_m2_pages_other_than_this_manifests_one_inline_root_leaf() {
    let fx = fixture();
    let check = |o: Obj, want, what: &str| {
        let ad = adapter(&fx, store_with(&[o]));
        assert_eq!(ask(&ad, &lb(), &req()), Err(want), "{what}");
    };
    // a page naming another manifest_id, stored under the root's key
    let mut other_manifest = object(a());
    other_manifest.page.as_mut().unwrap().manifest_id = [0x35; 16];
    check(
        other_manifest,
        md::MD_VALUE_MALFORMED,
        "manifest_id is not the root's",
    );
    // page_number 1: SEAM-04 sets ROOT exactly on page 0 (§3.13), so `verify_root` refuses the non-root page before
    // the adapter's own page_number check is reached
    let mut page_1 = object(a());
    {
        let p = page_1.page.as_mut().unwrap();
        p.page_number = 1;
        p.root = false;
    }
    check(page_1, md::MD_VALUE_MALFORMED, "page_number 1");
    // an assembly (multipart) root naming a part root that is not stored: malformed state (the resolving case is
    // `preserve_an_assembled_object_resolves_through_its_parts`)
    let mut assembly = object(a());
    {
        let p = assembly.page.as_mut().unwrap();
        p.assembly = true;
        p.entries = Entries::Part(vec![PartEntry {
            part_manifest_id: [0x36; 16],
            logical_start: 0,
            logical_end: 4_000,
            part_root_sha256: [0x37; 32],
        }]);
    }
    check(
        assembly,
        md::MD_VALUE_MALFORMED,
        "assembly page, part root absent",
    );
    // the version names its root page, but no ManifestPage 0x20 row is stored
    let mut no_page = object(a());
    no_page.page_stored = false;
    check(no_page, md::MD_VALUE_MALFORMED, "page 0x20 absent");
    // L9: no skeleton security domain requires authenticated manifests, so `AuthTagPolicy::Absent` is the only policy
    // and a page carrying an auth_tag (written under `Required`, its digest matching) is malformed state, never
    // accepted unverified
    let mut tagged = object(a());
    tagged.page.as_mut().unwrap().auth_tag = Some(vec![0xA7; 32]);
    check(tagged, md::MD_VALUE_MALFORMED, "page with an auth_tag");
    // PRESERVE pair: the untouched page answers
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &req()).is_ok());
}

/// One part's root leaf page (as a part commit writes it): `record`, `len` bytes, owned by `owner`.
fn part_page(owner: &NamespaceScope, manifest: [u8; 16], record: [u8; 16], len: u64) -> Vec<u8> {
    encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: manifest,
            page_number: 0,
            logical_start: 0,
            logical_end: len,
            object_logical_length: len,
            tenant_id: *owner.tenant.as_bytes(),
            namespace_id: *owner.namespace.as_bytes(),
            entries: Entries::Leaf(vec![LeafEntry {
                logical_offset: 0,
                logical_length: len,
                record_id: record,
                record_logical_offset: 0,
                record_logical_length: len,
                record_kind: 1,
            }]),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .unwrap()
}

/// The multipart object as `complete_upload` (nv-stx-object-io, S2) writes it: an ASSEMBLY root naming two part
/// manifests by ID, object range and the SHA-256 of each part's page 0, over the object's two records. `parts` are the
/// stored part pages (the entries' digests are taken from `named`, the pages the assembly was built over).
fn assembled(
    named: &[Vec<u8>; 2],
    parts: &[Option<Vec<u8>>; 2],
) -> (Obj, Vec<(ManifestId, Vec<u8>)>) {
    const PART_1: [u8; 16] = [0x41; 16];
    const PART_2: [u8; 16] = [0x42; 16];
    let mut o = object(a());
    {
        let p = o.page.as_mut().unwrap();
        p.assembly = true;
        p.entries = Entries::Part(vec![
            PartEntry {
                part_manifest_id: PART_1,
                logical_start: 0,
                logical_end: 2_500,
                part_root_sha256: sha(&named[0]),
            },
            PartEntry {
                part_manifest_id: PART_2,
                logical_start: 2_500,
                logical_end: 4_000,
                part_root_sha256: sha(&named[1]),
            },
        ]);
    }
    let stored = [PART_1, PART_2]
        .into_iter()
        .zip(parts.iter())
        .filter_map(|(m, b)| b.clone().map(|b| (ManifestId::from_bytes(m).unwrap(), b)))
        .collect();
    (o, stored)
}

/// The store holding `o` and the part pages `parts` under namespace A.
fn store_with_parts(o: Obj, parts: Vec<(ManifestId, Vec<u8>)>) -> MemPolicyStore {
    // D37 K2: the part pages sit in the assembled object's group
    let bucket = o.bucket;
    let mut m = store_with(&[o]);
    for (manifest, bytes) in parts {
        put(
            &mut m,
            &a(),
            ManifestPageKey {
                bucket,
                key: ObjectKey::from_wire_bytes(KEY).unwrap(),
                manifest,
                page: 0,
            }
            .encode_in(&a())
            .unwrap(),
            &ManifestPageBody::new(bytes).unwrap(),
        );
    }
    m
}

/// PILOT multipart (the b1 GET 501): an assembled object resolves. PRESERVE: its plan is the object's one page, and
/// its candidates are the holders of its parts' records, exactly those of the same two records under a plain leaf root.
/// DENY (SEAM-04 INV-PF-33): a part page that is not the one the assembly names (another valid page at the part's key,
/// so its digest differs), a part page of another namespace named by its own digest, and an absent part page are each
/// malformed state, and none answers a plan.
#[test]
fn preserve_an_assembled_object_resolves_through_its_parts() {
    let fx = fixture();
    let p1 = part_page(&a(), [0x41; 16], RECORD_1, 2_500);
    let p2 = part_page(&a(), [0x42; 16], RECORD_2, 1_500);
    let named = [p1.clone(), p2.clone()];
    let plain = ask(&adapter(&fx, store_with(&[object(a())])), &lb(), &req()).unwrap();
    let (o, parts) = assembled(&named, &[Some(p1.clone()), Some(p2.clone())]);
    let plan = ask(&adapter(&fx, store_with_parts(o, parts)), &lb(), &req()).unwrap();
    assert_eq!(
        plan.pages, plain.pages,
        "one page, the parts' record holders"
    );
    assert_eq!(plan.logical_length, 4_000);
    assert_eq!(plan.confidence, 100);
    assert!(!plan.pages[0].candidates.is_empty());

    // a valid part page at part 2's key that the assembly does not name (another record)
    let forged = part_page(&a(), [0x42; 16], RECORD_1, 1_500);
    // part 2 written as namespace B's page, and named by its own digest
    let foreign = part_page(&b(), [0x42; 16], RECORD_2, 1_500);
    for (what, named, stored) in [
        (
            "forged part page",
            [p1.clone(), p2.clone()],
            [Some(p1.clone()), Some(forged)],
        ),
        (
            "foreign part page",
            [p1.clone(), foreign.clone()],
            [Some(p1.clone()), Some(foreign)],
        ),
        (
            "absent part page",
            [p1.clone(), p2.clone()],
            [Some(p1.clone()), None],
        ),
    ] {
        let (o, parts) = assembled(&named, &stored);
        let ad = adapter(&fx, store_with_parts(o, parts));
        assert_eq!(
            ask(&ad, &lb(), &req()),
            Err(md::MD_VALUE_MALFORMED),
            "{what}"
        );
    }
}

/// q79 C7 (review H1; nv-stx's SEAM-05 ruling Q1, one level only): an assembled object whose part 1 is a part over 16
/// records (an Interior root at level 1 over leaf pages of its own manifest) resolves as a multi-page manifest does:
/// its head fields, one page-0 summary with no candidates and confidence 0 (HEAD, DELETE and a versioned GET reach
/// storage, which descends the part). DENY: a part root above level 1 stays `ERR_FEATURE_DISABLED`, never a deeper read.
#[test]
fn c7_an_assembled_object_with_a_paged_part_resolves_with_page_0_hints_only() {
    let fx = fixture();
    let p2 = part_page(&a(), [0x42; 16], RECORD_2, 1_500);
    let paged = |level: u8| {
        encode_manifest_page(
            &ManifestPageV1 {
                manifest_id: [0x41; 16],
                page_level: level,
                ..interior_root(&a(), 2_500)
            },
            AuthTagPolicy::Absent,
        )
        .unwrap()
    };
    let p1 = paged(1);
    let (o, parts) = assembled(&[p1.clone(), p2.clone()], &[Some(p1), Some(p2.clone())]);
    let plan = ask(&adapter(&fx, store_with_parts(o, parts)), &lb(), &req()).unwrap();
    assert_eq!(plan.logical_length, 4_000);
    assert_eq!(plan.pages.len(), 1);
    let pg = &plan.pages[0];
    assert_eq!((pg.page, pg.logical_start, pg.logical_len), (0, 0, 4_000));
    assert!(
        pg.candidates.is_empty(),
        "no placement hints for a paged part"
    );
    assert_eq!(plan.confidence, 0);

    let deep = paged(2);
    let (o, parts) = assembled(&[deep.clone(), p2.clone()], &[Some(deep), Some(p2)]);
    assert_eq!(
        ask(&adapter(&fx, store_with_parts(o, parts)), &lb(), &req()),
        Err(err::ERR_FEATURE_DISABLED),
        "a part root above level 1"
    );
}

/// D37: an assembled object's read plan takes 5 store round trips: the context, head, version and release row in two
/// batch rounds, then the root page, the part pages and the directory rows (one batch each). Its 10 records were 10
/// serial reads before #962 and 8 after; a 448-part object's pages add only their batches (4 at `PAGE_VALUE_MAX`). A
/// deny is unchanged with the prefetch on: a context whose guard generation moved is still `AUZ_POLICY_CHANGED`, and a
/// head that names no version is still the concealed miss.
#[test]
fn d37_an_assembled_get_takes_five_round_trips_and_a_deny_is_unchanged() {
    let fx = fixture();
    let p1 = part_page(&a(), [0x41; 16], RECORD_1, 2_500);
    let p2 = part_page(&a(), [0x42; 16], RECORD_2, 1_500);
    let store = || {
        let (o, parts) = assembled(
            &[p1.clone(), p2.clone()],
            &[Some(p1.clone()), Some(p2.clone())],
        );
        store_with_parts(o, parts)
    };
    let ad = adapter(&fx, store());
    ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(ad.ports().store.trips(), 5, "round trips per read plan");

    // DENY unchanged: the context's guard generation moved
    let moved = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 5)]),
        KEY,
        PublicVersionSelector::Current,
    );
    let ad = adapter(&fx, store());
    assert_eq!(
        ask(&ad, &lb(), &moved),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED)
    );
    // DENY unchanged: a head whose current version has no record is the concealed miss, never a prefetched plan
    let mut m = store();
    m.remove(
        &ObjectVersionKey {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            generation: gen_(0x77),
        }
        .encode_in(&a())
        .unwrap(),
    );
    assert_eq!(
        ask(&adapter(&fx, m), &lb(), &req()),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
}

/// #979 review M1 (XO: HIGH, a D36 performance defect): bulk reads through the prefetch are linear and uncached. At the
/// read path's assembly limit (509 parts × 509 records ≈ 260,000 directory rows in one `get_many`), the old linear
/// `contains` dedup was about 3.4 × 10^10 key comparisons; now both `get_many` and `prime` are one hashed pass. Unprimed
/// keys are answered from the snapshot in key order (repeats twice, absences `None`) and never enter the cache, so a
/// manifest's values are held once.
#[test]
fn d37_prefetch_bulk_reads_are_linear_and_uncached() {
    use std::time::{Duration, Instant};
    let mut m = MemPolicyStore::default();
    for i in 0..1_000u32 {
        m.insert(i.to_be_bytes().to_vec(), vec![(i % 251) as u8]);
    }
    let mut snap = run(m.snapshot()).unwrap();
    let mut pf = Prefetch::new(&mut snap);
    run(pf.prime(
        vec![0u32.to_be_bytes().to_vec(), 7u32.to_be_bytes().to_vec()],
        16,
    ))
    .unwrap();
    let keys: Vec<Vec<u8>> = (0..260_000u32)
        .map(|i| (i % 2_000).to_be_bytes().to_vec())
        .collect();
    let want = |k: &[u8]| {
        let i = u32::from_be_bytes(k.try_into().unwrap());
        (i < 1_000).then(|| vec![(i % 251) as u8])
    };

    let t = Instant::now();
    let got = run(pf.get_many(keys.clone(), 16)).unwrap();
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "bulk get_many took {:?}",
        t.elapsed()
    );
    assert_eq!(got.len(), keys.len());
    assert!(keys.iter().zip(&got).all(|(k, v)| *v == want(k)));
    assert_eq!(pf.cache.len(), 2, "unprimed bulk keys are never cached");

    // 260,000 distinct keys, the case the old dedup scanned quadratically, plus every one again (a repeat primes once)
    let distinct: Vec<Vec<u8>> = (0..260_000u32)
        .chain(0..260_000u32)
        .map(|i| i.to_be_bytes().to_vec())
        .collect();
    let t = Instant::now();
    run(pf.prime(distinct, 16)).unwrap();
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "prime took {:?}",
        t.elapsed()
    );
    assert_eq!(pf.cache.len(), 260_000, "each distinct key primed once");
    assert_eq!(
        run(pf.get(999u32.to_be_bytes().to_vec())).unwrap(),
        want(&999u32.to_be_bytes())
    );
    assert_eq!(
        run(pf.get(259_999u32.to_be_bytes().to_vec())).unwrap(),
        None
    );
}

/// M4: candidates are ordered by stored bytes descending, ties by node ID ascending, and capped at 4. Instance IDs run
/// opposite to node IDs and records list nodes in descending order, so a tie broken by instance ID or by insertion
/// order would show.
#[test]
fn m4_candidates_tie_break_by_node_id_ascending_and_cap_at_4() {
    // node 0x51 -> instance 0x65, 0x52 -> 0x64, 0x53 -> 0x63, 0x54 -> 0x62, 0x55 -> 0x61
    let holders = |nodes: core::ops::RangeInclusive<u8>| {
        fixture_with(nodes.map(|n| (node(n), instance(0xB6 - n, 1))).collect())
    };
    let records = || {
        vec![
            directory(
                RECORD_1,
                &[0x55, 0x54, 0x53, 0x52, 0x51],
                1_000,
                ProtectionState::Protected,
            ),
            directory(RECORD_2, &[0x55, 0x53], 500, ProtectionState::Protected),
        ]
    };
    // bytes: 0x53 and 0x55 hold 1,500; 0x51, 0x52 and 0x54 hold 1,000
    let fx = holders(0x51..=0x55);
    let mut o = object(a());
    o.records = records();
    let ad = adapter(&fx, store_with(&[o]));
    let p = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(
        p.pages[0].candidates,
        vec![
            holder(0x63, 1_500),
            holder(0x61, 1_500),
            holder(0x65, 1_000),
            holder(0x64, 1_000)
        ],
        "five holder nodes: node 0x54 is the fifth and drops out"
    );
    assert_eq!(p.confidence, 100);
    // PRESERVE pair: with node 0x55 unmapped only four nodes have an instance, and node 0x54 is answered
    let fx = holders(0x51..=0x54);
    let mut o = object(a());
    o.records = records();
    let ad = adapter(&fx, store_with(&[o]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().pages[0].candidates,
        vec![
            holder(0x63, 1_500),
            holder(0x65, 1_000),
            holder(0x64, 1_000),
            holder(0x62, 1_000)
        ]
    );
}

/// S4.32 S4f (design §3.6 item 2): data-member holders come first. A parity-only holder never leads a data holder,
/// however many bytes it holds, and is the first to drop out at the cap of 4; within each tier more bytes lead, ties
/// by node ID ascending (whatever the input order); a holder of both counts as a data holder. With data holders only
/// (today's ResolveRead), the order is M4's.
#[test]
fn s432_s4f_candidate_order_puts_data_member_holders_first() {
    let held = |data, parity| HeldBytes { data, parity };
    let order = |input: Vec<(u8, HeldBytes)>| {
        let mut c: Vec<(NodeId, u8, HeldBytes)> =
            input.into_iter().map(|(n, b)| (node(n), n, b)).collect();
        order_candidates(&mut c);
        c.into_iter().map(|(_, n, _)| n).collect::<Vec<u8>>()
    };
    // a 3-server E3 stripe: 0x51 holds data members 0-1, 0x52 data 2-3, 0x53 parity 4-5 (more bytes than either)
    assert_eq!(
        order(vec![
            (0x53, held(0, 90_000)),
            (0x52, held(80_000, 0)),
            (0x51, held(80_000, 0)),
        ]),
        vec![0x51, 0x52, 0x53],
        "the parity-only holder is last; the data holders tie and break by node ID"
    );
    // a converted member's second copy makes its holder a data holder, ahead of a parity-only one; more data leads
    assert_eq!(
        order(vec![
            (0x54, held(0, 1_000_000)),
            (0x55, held(40_000, 80_000)),
            (0x56, held(120_000, 0)),
        ]),
        vec![0x56, 0x55, 0x54]
    );
    // at the cap, parity-only holders drop out first, the larger parity holder kept
    assert_eq!(
        order(vec![
            (0x61, held(0, 5)),
            (0x62, held(0, 7)),
            (0x63, held(1, 0)),
            (0x64, held(2, 0)),
            (0x65, held(3, 0)),
        ]),
        vec![0x65, 0x64, 0x63, 0x62]
    );
    // PRESERVE: data holders only, M4's order (bytes descending, ties by node ID ascending, cap 4)
    assert_eq!(
        order(vec![
            (0x55, held(1_500, 0)),
            (0x54, held(1_000, 0)),
            (0x53, held(1_500, 0)),
            (0x52, held(1_000, 0)),
            (0x51, held(1_000, 0)),
        ]),
        vec![0x53, 0x55, 0x51, 0x52]
    );
}

/// L8: one instance serving two nodes is one candidate, holding both nodes' bytes.
#[test]
fn l8_two_nodes_on_one_instance_are_one_candidate_with_the_summed_bytes() {
    // object(): node 0x5A holds 4,096 bytes of the page's records, node 0x5B 2,048
    let shared = instance(0x5C, 2);
    let fx = fixture_with(vec![(node(0x5A), shared), (node(0x5B), shared)]);
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().pages[0].candidates,
        vec![CandidateHolder {
            worker: shared,
            local_encoded_bytes: 6_144
        }]
    );
    // PRESERVE pair: two instances are two candidates
    let fx = fixture();
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().pages[0].candidates.len(),
        2
    );
}

/// S4.32 S3: ResolveRead drops a holder the ClusterMembership `0x22` record has Fenced or Removed from page 0's
/// candidates while another holder remains. `object()`: node 0x5A (instance 0x5A) holds 4,096 bytes and leads, node
/// 0x5B (instance 0x5B) holds 2,048.
/// - DENY: 0x5A Fenced, or Removed: only 0x5B is a candidate.
/// - PRESERVE: no record, or 0x5A Joining, Active or Draining: both, in byte order.
/// - PRESERVE: both released: the list is unchanged (an empty list would mean "any storage serves it").
/// - PRESERVE: a single holder that is Fenced is still answered (nothing more is read for one holder).
#[test]
fn s432_s3_resolve_read_drops_a_fenced_or_removed_holder_while_another_remains() {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, encode_cluster_membership,
    };
    let both = vec![
        CandidateHolder {
            worker: instance(0x5A, 3),
            local_encoded_bytes: 4_096,
        },
        CandidateHolder {
            worker: instance(0x5B, 1),
            local_encoded_bytes: 2_048,
        },
    ];
    let with_states = |states: &[(u8, MemberState)]| {
        let mut m = store_with(&[object(a())]);
        if !states.is_empty() {
            let key = cluster_membership_key().unwrap();
            let record = ClusterMembership {
                cluster_epoch: 1,
                protocol_floor: 1,
                created_on_empty: false,
                members: states
                    .iter()
                    .map(|&(n, s)| Member {
                        state: s as i32,
                        instance_generation: 3,
                        protocol: 1,
                        fenced_at_generation: if s == MemberState::Fenced { 3 } else { 0 },
                        ..Member::seeded([n; 16])
                    })
                    .collect(),
            };
            let v = encode_cluster_membership(&key, &record, 1).unwrap();
            m.insert(key, v);
        }
        m
    };
    let candidates = |fx: &LbAdapterFixture, store: MemPolicyStore| {
        let ad = adapter(fx, store);
        let p = ask(&ad, &lb(), &req()).unwrap();
        (p.pages[0].candidates.clone(), p.confidence)
    };
    let fx = fixture();
    // DENY: the released holder is no candidate, and the live one is answered with full confidence
    for s in [MemberState::Fenced, MemberState::Removed] {
        assert_eq!(
            candidates(&fx, with_states(&[(0x5A, s), (0x5B, MemberState::Active)])),
            (vec![both[1]], 100),
            "{s:?}"
        );
    }
    // PRESERVE: no record, or 0x5A in a state the membership still routes reads to
    assert_eq!(candidates(&fx, with_states(&[])), (both.clone(), 100));
    for s in [
        MemberState::Joining,
        MemberState::Active,
        MemberState::Draining,
    ] {
        assert_eq!(
            candidates(&fx, with_states(&[(0x5A, s), (0x5B, MemberState::Active)])),
            (both.clone(), 100),
            "{s:?}"
        );
    }
    // PRESERVE: every holder released: unchanged, never an empty list
    assert_eq!(
        candidates(
            &fx,
            with_states(&[(0x5A, MemberState::Fenced), (0x5B, MemberState::Removed)])
        ),
        (both.clone(), 100)
    );
    // PRESERVE: a single holder (node 0x5B unmapped), Fenced: still its one candidate
    let one = fixture_with(vec![(node(0x5A), instance(0x5A, 3))]);
    assert_eq!(
        candidates(
            &one,
            with_states(&[(0x5A, MemberState::Fenced), (0x5B, MemberState::Active)])
        ),
        (vec![both[0]], 100)
    );
}

/// A test-only subscriber recording the field names of every ERROR event.
#[derive(Default)]
struct ErrorFields(std::sync::Mutex<Vec<Vec<&'static str>>>);

struct Names(Vec<&'static str>);

impl tracing::field::Visit for Names {
    fn record_debug(&mut self, f: &tracing::field::Field, _: &dyn core::fmt::Debug) {
        self.0.push(f.name());
    }
}

impl tracing::Subscriber for ErrorFields {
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
            let mut n = Names(Vec::new());
            e.record(&mut n);
            self.0.lock().unwrap().push(n.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// L8, the fence: an instance is its `InstanceId`, and the generation only its fence. A holder directory that answers
/// one ID at two generations for two nodes broke its contract: `ERR_INTERNAL`, logged with the endpoint and the code
/// only, never one generation picked silently and never two candidates for one instance. (Only this test reaches that
/// `tracing::error!` callsite, so no parallel test can cache its interest without this subscriber.)
#[test]
fn deny_l8_one_instance_at_two_generations_is_internal_and_logs_the_endpoint_and_code_only() {
    // object(): node 0x5A holds 4,096 bytes of the page's records, node 0x5B 2,048
    let fx = fixture_with(vec![
        (node(0x5A), instance(0x5C, 2)),
        (node(0x5B), instance(0x5C, 3)),
    ]);
    let ad = adapter(&fx, store_with(&[object(a())]));
    let log = std::sync::Arc::new(ErrorFields::default());
    let r =
        tracing::subscriber::with_default(std::sync::Arc::clone(&log), || ask(&ad, &lb(), &req()));
    assert_eq!(r, Err(err::ERR_INTERNAL));
    let events = log.0.lock().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    let mut names = events[0].clone();
    names.sort_unstable();
    assert_eq!(
        names,
        vec!["code", "endpoint", "message"],
        "the endpoint and the code only"
    );
    // PRESERVE pair: the same two nodes on that instance at one generation are one candidate with the summed bytes
    let fx = fixture_with(vec![
        (node(0x5A), instance(0x5C, 3)),
        (node(0x5B), instance(0x5C, 3)),
    ]);
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert_eq!(
        ask(&ad, &lb(), &req()).unwrap().pages[0].candidates,
        vec![CandidateHolder {
            worker: instance(0x5C, 3),
            local_encoded_bytes: 6_144
        }]
    );
}

/// L5: from A's endpoint, B's bucket (holding the same key) and a bucket ID that exists nowhere answer identically
/// for the same key and the same guards, so the answer never shows that the foreign bucket exists.
#[test]
fn deny_l5_a_foreign_bucket_and_a_bucket_that_exists_nowhere_answer_alike() {
    let fx = fixture();
    let b_bucket = BucketId::from_bytes([0x43; 16]).unwrap();
    let nowhere = BucketId::from_bytes([0x44; 16]).unwrap();
    let mut theirs = object(b());
    theirs.bucket = b_bucket;
    let mut m = store_with(&[object(a()), theirs]);
    // each bucket's policy stripe 0 under its owner: B's bucket really exists, with its guard record
    for (s, bk) in [(a(), bucket()), (b(), b_bucket)] {
        put(
            &mut m,
            &s,
            PolicyStripeKey {
                scope: StripeScope::Bucket(bk),
                stripe: 0,
            }
            .encode_in(&s)
            .unwrap(),
            &PolicyStripe {
                policy_generation: 2,
            },
        );
    }
    let ad = adapter(&fx, m);
    let read = |bk: BucketId, guards: Vec<(PolicyGuardKey, u64)>| {
        let mut r = current(guards);
        r.bucket = bk;
        ask(&ad, &lb(), &r)
    };
    let ns3 = || vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)];
    // the same key and the same guards
    let foreign = read(b_bucket, ns3());
    assert_eq!(foreign, Err(err::ERR_CONCEALED_NOT_FOUND));
    assert_eq!(foreign, read(nowhere, ns3()));
    // the shape an LB decision for that bucket has, naming the bucket's own guard: still one answer for both
    let with_bucket_guard = |bk: BucketId| {
        let mut g = ns3();
        g.push((PolicyGuardKey::BucketPolicy { bucket: bk }, 2));
        g
    };
    let foreign = read(b_bucket, with_bucket_guard(b_bucket));
    assert_eq!(foreign, Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED));
    assert_eq!(foreign, read(nowhere, with_bucket_guard(nowhere)));
    // PRESERVE pair: A's own bucket answers, in both shapes
    assert!(read(bucket(), ns3()).is_ok());
    assert!(read(bucket(), with_bucket_guard(bucket())).is_ok());
}

/// An `NsPolicy{0}` context guard is answered from the stripe 0 the context check already read in this snapshot
/// (0.25's `read_guard(.., stripe0)`): the current value answers, a stale value is `AUZ_POLICY_CHANGED`, and with
/// stripe 0 absent the request is malformed state (structural), never a stale context.
#[test]
fn ns_policy_stripe_0_guard_is_answered_from_the_snapshot_stripe_0() {
    let fx = fixture();
    let s0 = |g| vec![(PolicyGuardKey::NsPolicy { stripe: 0 }, g)];
    // PRESERVE: stripe 0 at the context's generation 4, alone and beside stripe 3, answers with the full plan
    let ad = adapter(&fx, store_with(&[object(a())]));
    let p = ask(&ad, &lb(), &current(s0(4))).unwrap();
    assert_eq!(p.kind, VersionKind::Object);
    assert!(!p.plan.0.is_empty() && p.pages.len() == 1);
    let mut both = s0(4);
    both.push((PolicyGuardKey::NsPolicy { stripe: 3 }, 4));
    assert!(ask(&ad, &lb(), &current(both)).is_ok());
    assert_eq!(ad.ports().store.snapshots(), 2, "one snapshot per answer");
    // DENY: a stale stripe-0 guard (the store holds 4) changed under the decision
    assert_eq!(
        ask(&ad, &lb(), &current(s0(5))),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED)
    );
    // DENY: stripe 0 absent is structural, so malformed state, also when the context names it
    let mut m = store_with(&[object(a())]);
    m.remove(&ns_stripe(&a(), 0));
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), &current(s0(4))),
        Err(md::MD_VALUE_MALFORMED)
    );
}

/// A stored NsPolicy stripe that disagrees with stripe 0 is malformed state, never a policy change, as ReadPolicyState
/// answers the same store (0.25): the context naming that stripe is refused whatever generation it carries.
#[test]
fn deny_a_named_ns_stripe_disagreeing_with_stripe_0_is_malformed_state() {
    let fx = fixture();
    let s3 = |g| vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, g)];
    // PRESERVE: every stripe at 4 (the shared store) answers a context naming stripe 3 at 4
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &current(s3(4))).is_ok());
    // DENY: stripe 3 stored at 5 while stripe 0 holds 4
    let s = a();
    let mut m = store_with(&[object(s)]);
    put(
        &mut m,
        &s,
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 3,
        }
        .encode_in(&s)
        .unwrap(),
        &PolicyStripe {
            policy_generation: 5,
        },
    );
    let ad = adapter(&fx, m);
    for g in [4, 5] {
        assert_eq!(
            ask(&ad, &lb(), &current(s3(g))),
            Err(md::MD_VALUE_MALFORMED),
            "context stripe 3 at {g}"
        );
    }
}

/// S6.11: storage's held GET (B3 moved the resolve there) reads its view, its carried guards and its object's records
/// in `prime_object_read`'s two batch rounds, the rounds `ResolveRead` makes: after them NsPolicy stripe 0, the view's
/// BucketRecord, the guard, the head, the current version and its release row cost no round trip (they were 6 serial
/// reads plus the guards' own batch). A named generation's version and release row are known up front: one round.
#[test]
fn s6_11_a_held_gets_reads_are_two_batch_rounds() {
    let m = store_with(&[object(a())]);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let guards = [PolicyGuardKey::NsPolicy { stripe: 3 }];
    let bucket_record = nv_stx_metadata::authority::BucketRecordKey { bucket: bucket() }
        .encode_in(&a())
        .unwrap();
    let stripe = |stripe| {
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(&a())
        .unwrap()
    };
    let head = ObjectHeadKey {
        bucket: bucket(),
        key: key.clone(),
    }
    .encode_in(&a())
    .unwrap();
    let version = ObjectVersionKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    let row = VersionReleaseRowKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();

    let mut pf = Prefetch::new(run(m.snapshot()).unwrap());
    run(prime_object_read(
        &mut pf,
        &a(),
        bucket(),
        &key,
        None,
        &guards,
        vec![bucket_record.clone()],
    ))
    .unwrap();
    assert_eq!(m.trips(), 2, "two batch rounds");
    for k in [
        stripe(0),
        stripe(3),
        bucket_record.clone(),
        head,
        version.clone(),
        row.clone(),
    ] {
        run(pf.get(k)).unwrap();
    }
    assert_eq!(m.trips(), 2, "every primed read is a cache hit");
    assert!(
        run(pf.get(version.clone())).unwrap().is_some(),
        "the head's current version was primed"
    );
    assert!(run(pf.get(row.clone())).unwrap().is_some());

    // a named generation: its version and release row in the first round, no head
    let mut pf = Prefetch::new(run(m.snapshot()).unwrap());
    run(prime_object_read(
        &mut pf,
        &a(),
        bucket(),
        &key,
        Some(gen_(0x77)),
        &guards,
        vec![bucket_record],
    ))
    .unwrap();
    assert_eq!(m.trips(), 3, "one batch round");
    for k in [version, row] {
        assert!(run(pf.get(k)).unwrap().is_some());
    }
    assert_eq!(m.trips(), 3, "every primed read is a cache hit");
}

/// S6.11 A: a GET whose keys an earlier GET of the same object recorded (`record_reads`) puts them in its first round,
/// so a current-version GET takes ONE round trip instead of two, and the recorded later reads (the page and directory
/// row in the product; another stripe here) are cache hits. A read log is only keys, handed over when the prefetch
/// drops; past its bound it hands over `None` (forget), never a partial list.
#[test]
fn s6_11_a_recorded_keys_make_a_repeat_get_one_round() {
    use std::sync::{Arc, Mutex};
    let m = store_with(&[object(a())]);
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let guards = [PolicyGuardKey::NsPolicy { stripe: 3 }];
    let version = ObjectVersionKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    let row = VersionReleaseRowKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    // S4.6: the version's ObjectTags row, which the GET's plan reads (absent here: an untagged version)
    let tags = ObjectTagsKey {
        bucket: bucket(),
        key: key.clone(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    let later = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 5,
    }
    .encode_in(&a())
    .unwrap();

    // what a read log's sink was handed: nothing yet, then Some(keys) or Some(None) (forget)
    type Handed = Arc<Mutex<Option<Option<Vec<Vec<u8>>>>>>;
    // S6 B1: the log hands over each key with its value; this test checks the keys
    fn keys_of(reads: Option<Vec<crate::lb_adapter::LoggedRead>>) -> Option<Vec<Vec<u8>>> {
        reads.map(|r| r.into_iter().map(|(k, _)| k).collect())
    }
    // the first GET: two rounds, then a later serial read; its reads are recorded
    let log: Handed = Arc::new(Mutex::new(None));
    let mut pf = Prefetch::new(run(m.snapshot()).unwrap());
    run(prime_object_read(
        &mut pf,
        &a(),
        bucket(),
        &key,
        None,
        &guards,
        Vec::new(),
    ))
    .unwrap();
    let sink = Arc::clone(&log);
    pf.record_reads(
        8,
        Box::new(move |reads| *sink.lock().unwrap() = Some(keys_of(reads))),
    );
    for k in [version.clone(), row.clone(), tags.clone(), later.clone()] {
        run(pf.get(k)).unwrap();
    }
    assert_eq!(m.trips(), 3, "two rounds and one serial read");
    drop(pf);
    let recorded = log.lock().unwrap().clone().unwrap().unwrap();
    assert_eq!(
        recorded,
        vec![version.clone(), row.clone(), tags.clone(), later.clone()]
    );

    // the repeat GET: the recorded keys join round 1, and nothing else is read
    let mut pf = Prefetch::new(run(m.snapshot()).unwrap());
    run(prime_object_read(
        &mut pf,
        &a(),
        bucket(),
        &key,
        None,
        &guards,
        recorded,
    ))
    .unwrap();
    assert_eq!(m.trips(), 4, "one round");
    for k in [version, row, tags, later] {
        run(pf.get(k)).unwrap();
    }
    assert_eq!(m.trips(), 4, "every read is a cache hit");

    // past the bound the log hands over None (the caller forgets), never a partial list
    let log2: Handed = Arc::new(Mutex::new(None));
    let sink = Arc::clone(&log2);
    let mut pf = Prefetch::new(run(m.snapshot()).unwrap());
    pf.record_reads(
        2,
        Box::new(move |reads| *sink.lock().unwrap() = Some(keys_of(reads))),
    );
    for s in 0..3 {
        run(pf.get(vec![s])).unwrap();
    }
    drop(pf);
    assert_eq!(*log2.lock().unwrap(), Some(None));
}

/// `m`, with namespace A's record of [`bucket`] at `versioning`.
fn with_bucket_record(mut m: MemPolicyStore, versioning: Versioning) -> MemPolicyStore {
    use nv_stx_metadata::records::policy_state::BucketState;
    use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
    use nv_stx_types::id::{BucketEncryptionProfileId, SecurityDomainId};
    use nv_stx_types::profile::Selection;
    use nv_stx_types::{BucketContext, BucketEncryptionSummary, Cbe as _, EncryptionSummary};
    let context = BucketContext {
        bucket: bucket(),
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
    let key = BucketRecordKey { bucket: bucket() };
    put(
        &mut m,
        &a(),
        key.encode_in(&a()).unwrap(),
        &BucketRecord {
            bucket_id: bucket().as_bytes().to_vec(),
            name: b"bed-goal1".to_vec(),
            owner_principal: vec![0x0F; 16],
            created_at_ns: 1,
            versioning: versioning as i32,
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
    m
}

/// The warp-mixed fix (XO and the SEAM-07 owner, 10 November 2026), carried over S4.6 slice 3a (#1620 supersedes
/// #1705's interim DENY; XO ruling, 10 November 2026). `versionId=null` is the `Null` selector, and this fixture's head
/// predates `null_version` (a legacy head).
/// ALLOW: on a never-versioned bucket it resolves the current version, with the same plan `Current` gets.
/// DENY: on an Enabled or Suspended bucket a legacy head names no null version, so the request gets the concealed miss
/// whether or not the key exists. The version is never served, and the answer never says whether one exists. An `Id`
/// token naming the null version is concealed by slice 3a's fail-closed rule. PRESERVE: `Current` on a versioned bucket
/// is unchanged, and an absent key or a bucket with no record is the concealed miss.
#[test]
fn a_null_selector_on_a_legacy_head_resolves_only_on_a_never_versioned_bucket() {
    let fx = fixture();
    let mut null = object(a());
    null.public_kind = PublicVersionKind::Null;
    let null_req = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
        KEY,
        PublicVersionSelector::Null,
    );
    let store = |objs: &[Obj], v| with_bucket_record(store_with(objs), v);
    let obj = core::slice::from_ref(&null);
    let concealed = Err(err::ERR_CONCEALED_NOT_FOUND);

    // ALLOW
    let ad = adapter(&fx, store(obj, Versioning::Unversioned));
    let by_null = ask(&ad, &lb(), &null_req).unwrap();
    let by_current = ask(&ad, &lb(), &req()).unwrap();
    assert_eq!(by_null.generation, gen_(0x77));
    assert_eq!(by_null.generation, by_current.generation);
    assert_eq!(by_null.etag, by_current.etag);
    assert_eq!(by_null.public_version, None, "no version header");

    // DENY: a versioned or suspended bucket, with or without the key: concealed, never served
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ad = adapter(&fx, store(obj, v));
        assert_eq!(ask(&ad, &lb(), &null_req), concealed, "{v:?}");
        // PRESERVE: the current version of the same bucket still resolves
        let current = ask(&ad, &lb(), &req()).unwrap();
        assert_eq!(current.generation, gen_(0x77), "{v:?}");
        let ad = adapter(&fx, store(&[], v));
        assert_eq!(
            ask(&ad, &lb(), &null_req),
            concealed,
            "{v:?}: an absent key answers as a present one"
        );
    }
    // DENY: an Id token naming the null version is concealed (slice 3a: only a Versioned version has a token)
    let id_req = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
        KEY,
        PublicVersionSelector::Id(VersionToken::of(gen_(0x77))),
    );
    let ad = adapter(&fx, store(obj, Versioning::Unversioned));
    assert_eq!(ask(&ad, &lb(), &id_req), concealed);
    // PRESERVE: an absent key on a never-versioned bucket is the concealed miss; so is a bucket with no record
    let ad = adapter(&fx, store(&[], Versioning::Unversioned));
    assert_eq!(ask(&ad, &lb(), &null_req), concealed);
    let ad = adapter(&fx, store_with(obj));
    assert_eq!(ask(&ad, &lb(), &null_req), concealed);
    // DENY unchanged: a moved guard is refused before the bucket record decides anything
    let moved = req_with(
        ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 5)]),
        KEY,
        PublicVersionSelector::Null,
    );
    let ad = adapter(&fx, store(obj, Versioning::Enabled));
    assert_eq!(
        ask(&ad, &lb(), &moved),
        Err(nv_stx_errors::auz::AUZ_POLICY_CHANGED)
    );
}

/// S3.5 slice 3b-i (SEAM-03 owner's condition 2(iii)): the "planned with no source" warning is rate-limited per reason.
/// A burst of 1,000 occurrences of one reason within the window emits one line (suppressed 0); another reason in the
/// same burst has its own line; after the window the reason's next line carries the 1,000 it suppressed (the burst's
/// 999 and one more late in the window), and the count starts again.
#[test]
fn s35_a_burst_of_one_lineage_reason_warns_once_per_second_with_its_suppressed_count() {
    use std::time::{Duration, Instant};
    let w = super::LineageWarn::new();
    let t0 = Instant::now();
    let emitted = (0..1_000u64)
        .filter_map(|i| w.note("no lineage row", t0 + Duration::from_micros(i)))
        .collect::<Vec<_>>();
    assert_eq!(emitted, vec![0], "one line for the burst");
    assert_eq!(
        w.note(
            "a lineage source is not Released",
            t0 + Duration::from_millis(1)
        ),
        Some(0),
        "another reason has its own line"
    );
    assert_eq!(
        w.note("no lineage row", t0 + Duration::from_millis(999)),
        None,
        "still within the window"
    );
    assert_eq!(
        w.note("no lineage row", t0 + super::LineageWarn::EVERY),
        Some(1_000),
        "the next line carries what was suppressed"
    );
    assert_eq!(
        w.note("no lineage row", t0 + super::LineageWarn::EVERY * 2),
        Some(0),
        "and the count starts again"
    );
}

/// S3.5 slice 3b-i (SEAM-03 owner's condition 3): an encoded plan at the META-1 carriage bound is answered whole; one
/// byte past it is refused `MD_BOUND_EXCEEDED` (a typed `limit_exceeded`), never truncated.
#[test]
fn s35_a_plan_encoded_past_the_meta_1_bound_is_refused_never_truncated() {
    use nv_stx_metadata::lb_adapter::LB_READ_PLAN_ENCODED_MAX;
    let at = vec![0x5A; LB_READ_PLAN_ENCODED_MAX];
    assert_eq!(
        super::bounded_plan(at.clone()).unwrap(),
        at,
        "ALLOW at the bound, whole"
    );
    let e = super::bounded_plan(vec![0x5A; LB_READ_PLAN_ENCODED_MAX + 1]).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_BOUND_EXCEEDED);
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::LimitExceeded);
}

/// S4.7 task 3, the M1 pin (request field 8 `expected_generation`; graded MAJOR by the orchestrator, shape agreed with
/// the SEAM-03 owners), security-relevant (CREATOR OWNER).
/// ALLOW: a pin equal to the generation this snapshot's head selects is served exactly as the unpinned read (the same
/// generation, length, ETag and pages), for `Current` and for `Null` (the never-versioned bucket's current version),
/// with the same store round trips: the pin costs none.
/// DENY: a pin the head no longer selects (a writer moved it after the policy read) is `MD_SELECTION_MOVED`, and nothing
/// of the version the head now selects is read: with that version's row malformed, the unpinned read is refused on
/// it while the pinned one is refused for the move alone, before the row; with the version's rows gone it is the same.
/// The pinned older version is never served (it is not even looked up).
/// PRESERVE: a request without the field behaves as before it.
#[test]
fn s47_creator_owner_pin_a_matching_generation_serves_and_a_moved_head_refuses_unread() {
    let fx = fixture();
    let pinned = |r: ResolveRead, g: u8| ResolveRead {
        expected_selection: Some(EvaluatedSelection::Version(gen_(g))),
        ..r
    };
    let null_req = || {
        req_with(
            ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
            KEY,
            PublicVersionSelector::Null,
        )
    };
    let mut null = object(a());
    null.public_kind = PublicVersionKind::Null;
    let null_store = || {
        with_bucket_record(
            store_with(core::slice::from_ref(&null)),
            Versioning::Unversioned,
        )
    };
    for (what, store, base) in [
        ("current", store_with(&[object(a())]), req()),
        ("null", null_store(), null_req()),
    ] {
        let ad = adapter(&fx, store);
        let before = ask(&ad, &lb(), &base).unwrap();
        let unpinned_trips = ad.ports().store.trips();
        let p = ask(&ad, &lb(), &pinned(base.clone(), 0x77)).unwrap();
        let pinned_trips = ad.ports().store.trips() - unpinned_trips;
        assert_eq!(
            (
                p.generation,
                p.logical_length,
                &p.etag,
                &p.pages,
                p.public_version
            ),
            (
                before.generation,
                before.logical_length,
                &before.etag,
                &before.pages,
                before.public_version
            ),
            "{what}: the pinned read serves what the unpinned one does"
        );
        assert_eq!(p.generation, gen_(0x77), "{what}");
        assert_eq!(
            pinned_trips, unpinned_trips,
            "{what}: the pin costs no round trip"
        );
        // DENY: the head moved past the pin (0x76 was evaluated, 0x77 is selected now)
        assert_eq!(
            ask(&ad, &lb(), &pinned(base.clone(), 0x76)).err(),
            Some(md::MD_SELECTION_MOVED),
            "{what}: a moved head serves nothing"
        );
    }
    // DENY, nothing read: the row of the version the head now selects is malformed, so reading it would refuse on it
    let version_key = ObjectVersionKey {
        bucket: bucket(),
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: gen_(0x77),
    }
    .encode_in(&a())
    .unwrap();
    let mut m = store_with(&[object(a())]);
    m.insert(version_key.clone(), vec![0xFF; 12]);
    let ad = adapter(&fx, m);
    let read_it = ask(&ad, &lb(), &req()).err();
    assert!(
        read_it.is_some() && read_it != Some(md::MD_SELECTION_MOVED),
        "the unpinned read reads the row and refuses on it: {read_it:?}"
    );
    assert_eq!(
        ask(&ad, &lb(), &pinned(req(), 0x76)).err(),
        Some(md::MD_SELECTION_MOVED),
        "the pinned read is refused before that row is read"
    );
    // and with the version's rows gone, the move is still the answer (never the concealed miss of a read made)
    let mut m = store_with(&[object(a())]);
    m.remove(&version_key);
    let ad = adapter(&fx, m);
    assert_eq!(
        ask(&ad, &lb(), &pinned(req(), 0x76)).err(),
        Some(md::MD_SELECTION_MOVED)
    );
    // PRESERVE: no field, as before (the shape refuses a pin beside a named version before any read)
    assert_eq!(req().expected_selection, None);
    for pin in [
        EvaluatedSelection::Version(gen_(0x77)),
        EvaluatedSelection::NoVersion,
    ] {
        let named = ResolveRead {
            expected_selection: Some(pin),
            ..req_with(
                ctx(vec![(PolicyGuardKey::NsPolicy { stripe: 3 }, 4)]),
                KEY,
                PublicVersionSelector::Id(VersionToken::of(gen_(0x77))),
            )
        };
        assert!(wire::encode_resolve_read(&named).is_err(), "{pin:?}");
    }
}

/// S4.7 task 3, the existence-oracle fix (request field 9 `expected_none`; ruled by the SEAM-03 and SEAM-14 owners,
/// graded MAJOR by the XO), security-relevant (CREATOR OWNER on a missing key decides as "Other").
/// ALLOW: pinned to nothing and still nothing (no head), the answer is exactly the unpinned read's no-such-key refusal.
/// DENY: pinned to nothing but a key created since (the head now selects a version) is `MD_SELECTION_MOVED`, serving
/// nothing; pinned to a version but the key deleted since (no head) is `MD_SELECTION_MOVED` too, never the miss.
#[test]
fn s47_creator_owner_pin_no_version_matches_only_a_missing_key() {
    let fx = fixture();
    let none = ResolveRead {
        expected_selection: Some(EvaluatedSelection::NoVersion),
        ..req()
    };
    let ad = adapter(&fx, store_with(&[]));
    let unpinned = ask(&ad, &lb(), &req()).err();
    assert!(
        unpinned.is_some() && unpinned != Some(md::MD_SELECTION_MOVED),
        "no head: the no-such-key answer {unpinned:?}"
    );
    assert_eq!(
        ask(&ad, &lb(), &none).err(),
        unpinned,
        "ALLOW: still nothing, the same answer"
    );
    assert_eq!(
        ask(
            &ad,
            &lb(),
            &ResolveRead {
                expected_selection: Some(EvaluatedSelection::Version(gen_(0x77))),
                ..req()
            }
        )
        .err(),
        Some(md::MD_SELECTION_MOVED),
        "DENY: the version evaluated is gone"
    );
    let ad = adapter(&fx, store_with(&[object(a())]));
    assert!(ask(&ad, &lb(), &req()).is_ok(), "the key now exists");
    assert_eq!(
        ask(&ad, &lb(), &none).err(),
        Some(md::MD_SELECTION_MOVED),
        "DENY: a key created since serves nothing"
    );
}
