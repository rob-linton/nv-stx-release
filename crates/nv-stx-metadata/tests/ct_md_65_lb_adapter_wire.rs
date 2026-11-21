//! CT-MD-65 wire half, SEAM-03 §3.16 "Wire form v1" (0.14): `schemas/rpc/md-lb-adapter.v1.proto` for
//! `LookupCredential`, `ReadPolicyState` and `ResolveRead`.
//!
//! - **Golden.** `schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex` is laid by `tools/fixture-ref/md_lb_adapter.py`,
//!   which writes the protobuf wire format and the SEAM-02 DM-CBE bytes itself.
//!   - Every `ok` case decodes to the value built here (independently of the reference) and re-encodes byte for byte.
//!   - Every `reject` case is refused by its decoder.
//! - **Writers refuse what readers refuse:** the encoders run the same shape checks before writing.
//! - **Non-vacuity:** the case counts are asserted, and every decoder sees both an accepted and a refused input.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::num::NonZeroU64;
use nv_stx_metadata::lb_adapter::OwnMeterProducerAnswer;
use nv_stx_metadata::lb_adapter::wire::{
    decode_append_meter_checkpoint, decode_append_meter_checkpoint_answer,
    encode_append_meter_checkpoint, encode_append_meter_checkpoint_answer, pb,
};
use nv_stx_metadata::lb_adapter::wire::{
    decode_credential_answer, decode_lb_read_plan, decode_limits_answer, decode_list_buckets,
    decode_list_buckets_answer, decode_lookup_credential, decode_lookup_limits,
    decode_policy_state_answer, decode_read_policy_state, decode_resolve_read,
    encode_credential_answer, encode_lb_read_plan, encode_limits_answer, encode_list_buckets,
    encode_list_buckets_answer, encode_lookup_credential, encode_lookup_limits,
    encode_policy_state_answer, encode_read_policy_state, encode_resolve_read,
};
use nv_stx_metadata::lb_adapter::wire::{
    decode_own_meter_producer, decode_own_meter_producer_answer, encode_own_meter_producer,
    encode_own_meter_producer_answer,
};
use nv_stx_metadata::lb_adapter::{
    AppendMeterCheckpoint, AppendMeterCheckpointResult, METER_PART_MAX, METER_PARTS_MAX,
};
use nv_stx_metadata::lb_adapter::{
    BucketPolicyState, CandidateHolder, CredentialAnswer, GuardRead, LIST_BUCKETS_MAX, LayoutTag,
    LbReadPlan, LbVerifiedContext, LimitsAnswer, LineageSource, ListBuckets, ListBucketsAnswer,
    ListedBucket, LookupCredential, LookupLimits, MembershipFact, NamespaceAuthorityView,
    PageSummary, PolicyStateAnswer, QuotaScopeRef, ReadAudit, ReadPlanToken, ReadPolicyState,
    ResolveRead, SigningKey, UserMetadataEntry,
};
use nv_stx_metadata::lb_adapter::{
    CallerSidMapping, EvaluatedSelection, FolderAnswer, FolderChain, FolderDescriptor, FolderRead,
    SidRowState,
};
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::{
    BucketGeneration, CredentialGeneration, EndpointGeneration, InstanceGeneration,
    LimitsGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
    ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, CredentialId, EndpointId, InstanceId,
    InternalGenerationId, NamespaceId, NamespaceProfileId, PackageId, PrincipalId, ProducerId,
    ReleaseId, SecurityDomainId, TenantId,
};
use nv_stx_types::id::{DerivedArtifactId, DescriptorId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::processing::ReleaseState;
use nv_stx_types::profile::TrustClass;
use nv_stx_types::version::VersionToken;
use nv_stx_types::{
    BucketContext, BucketEncryptionSummary, ByteRange, CredentialRef, EncryptionSummary,
    InstanceRef, NamespaceScope, PolicyGuardKey, PolicyGuardSet, ProviderRef, PublicVersionId,
    PublicVersionSelector, ReprTag, Selection, VersionKind, VersionSeq,
};
use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::path::PathBuf;

struct Case {
    name: String,
    op: String,
    ctx: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/md-lb-adapter/v1/cases.hex");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let mut f: BTreeMap<&str, String> = BTreeMap::new();
        let mut hex = String::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("# ") {
                if let Some((k, v)) = rest.split_once(": ") {
                    f.insert(k, v.to_string());
                }
            } else if line != "-" {
                hex.push_str(line.trim());
            }
        }
        let expect = f["expect"].clone();
        assert!(expect == "ok" || expect == "reject", "{expect}");
        out.push(Case {
            name: f["name"].clone(),
            op: f["op"].clone(),
            ctx: f["ctx"].clone(),
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out
}

// --- the values the reference lays, built here independently -------------------------------------------------------

fn b16(b: u8) -> [u8; 16] {
    [b; 16]
}

fn endpoint() -> EndpointId {
    EndpointId::from_bytes(b16(0x45)).unwrap()
}

fn cred_ref() -> CredentialRef {
    CredentialRef {
        id: CredentialId::from_bytes(b16(0x43)).unwrap(),
        generation: CredentialGeneration::new(3).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes(b16(0x42)).unwrap()
}

fn ns() -> NamespaceId {
    NamespaceId::from_bytes(b16(0x22)).unwrap()
}

fn lookup_credential() -> LookupCredential {
    LookupCredential {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        access_key_id: b"NXAAAAAAAAAAAAAAAAAA".to_vec(),
        date: *b"20261103",
        region: "us-east-1".to_string(),
    }
}

/// The golden answers: restricted is a local user of tenant 0x11, Active; unrestricted is a service account with the
/// system home, Inactive (0.32), so the goldens hold both membership values.
fn credential_answer(restricted: bool) -> CredentialAnswer {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    CredentialAnswer {
        k_signing: SigningKey::new(k),
        credential: cred_ref(),
        principal: PrincipalId::from_bytes(b16(0x50)).unwrap(),
        namespace_id: ns(),
        restriction: restricted.then(|| (vec![bucket()], vec!["s3:GetObject".to_string()])),
        not_after_ms: 1_800_000_000_000,
        principal_kind: if restricted {
            PrincipalKind::LocalUser
        } else {
            PrincipalKind::ServiceAccount
        },
        principal_home: if restricted {
            PrincipalHome::Tenant(TenantId::from_bytes(b16(0x11)).unwrap())
        } else {
            PrincipalHome::System
        },
        membership: if restricted {
            MembershipFact::Active
        } else {
            MembershipFact::Inactive
        },
        // 0.32 (§12 D13): 2^32 + 1 in the restricted golden, so a 32-bit narrowing anywhere in the round trip reads 1
        principal_mirror_generation: NonZeroU64::new(if restricted { (1 << 32) + 1 } else { 7 })
            .unwrap(),
    }
}

fn policy_keys() -> Vec<PolicyGuardKey> {
    vec![
        PolicyGuardKey::NsPolicy { stripe: 3 },
        PolicyGuardKey::BucketPolicy { bucket: bucket() },
        PolicyGuardKey::Credential {
            credential: CredentialId::from_bytes(b16(0x43)).unwrap(),
        },
        PolicyGuardKey::TenantMirror,
    ]
}

fn read_policy_state(with_bucket: bool) -> ReadPolicyState {
    ReadPolicyState {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        credential: cred_ref(),
        guard_keys: policy_keys(),
        bucket: with_bucket.then(|| b"photos".to_vec()),
        folder_chain: FolderChain::default(),
        version_id: None,
    }
}

fn bucket_context(encrypted: bool) -> BucketContext {
    BucketContext {
        bucket: bucket(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes(b16(0x4B)).unwrap(),
            mode: if encrypted {
                EncryptionSummary::encrypted(ReprTag {
                    code: 0x0202,
                    version: 1,
                })
                .unwrap()
            } else {
                EncryptionSummary::None
            },
            security_domain: SecurityDomainId::from_bytes(b16(0x53)).unwrap(),
        },
    }
}

/// The reference's default `NamespaceAuthorityView` (SEAM-03 0.25): profile 0x60, version 2, trusted
/// infrastructure, policy generation `pg`, epoch 3, storage format 1, the explicit none selection, read audit not
/// required, storage provider profile generation 5. Built here from the seam's field table, not from the reference.
fn view(pg: u64) -> NamespaceAuthorityView {
    NamespaceAuthorityView {
        profile_id: NamespaceProfileId::from_bytes(b16(0x60)).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        policy_generation: PolicyGeneration::new(pg).unwrap(),
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: Selection::None,
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
    }
}

/// The reference's provider view: package 0x61, release 0x62, digest 0x63 x 32, read audit required, format 65535.
fn provider_view() -> NamespaceAuthorityView {
    NamespaceAuthorityView {
        authz_selection: Selection::Selected(ProviderRef {
            package: PackageId::from_bytes(b16(0x61)).unwrap(),
            release: ReleaseId::from_bytes(b16(0x62)).unwrap(),
            release_digest: ArtifactDigest::from_cbe([0x63; 32]),
        }),
        read_audit: ReadAudit::Required,
        storage_format_version: NonZeroU16::new(65_535).unwrap(),
        ..view(11)
    }
}

fn policy_answer(bucket_ctx: Option<BucketContext>) -> PolicyStateAnswer {
    let gens = [11, 12, 3, 4];
    PolicyStateAnswer {
        guards: policy_keys()
            .into_iter()
            .zip(gens)
            .map(|(k, g)| (k, GuardRead::present(g).unwrap()))
            .collect(),
        // 0.16 (D13): an answered bucket carries its policy state; generation 12 = its BucketPolicy guard above
        bucket_policy: bucket_ctx.as_ref().map(|_| BucketPolicyState {
            generation: NonZeroU64::new(12).unwrap(),
            document: None,
        }),
        // 0.18: an answered bucket carries its owner (the reference's BUCKET_OWNER, 0x5A)
        bucket_owner: bucket_ctx
            .as_ref()
            .map(|_| PrincipalId::from_bytes(b16(0x5A)).unwrap()),
        // S4.6 slice 2: an answered bucket carries its versioning (the reference's default, 1 Unversioned)
        bucket_versioning: bucket_ctx.as_ref().map(|_| Versioning::Unversioned),
        bucket: bucket_ctx,
        namespace_owner: None,
        // 0.25: the view's policy generation is the NsPolicy stripe 3 answer above (11)
        namespace_authority: view(11),
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    }
}

/// S4.7: a present folder answer of the reference (descriptor ID `id` × 16, its generations), with the reference's
/// 20-byte canonical descriptor at `descriptor_generation` when `nearest`.
fn present_folder(
    id: u8,
    descriptor_generation: u64,
    guard_generation: u64,
    nearest: bool,
) -> FolderAnswer {
    let descriptor_generation = NonZeroU64::new(descriptor_generation).unwrap();
    FolderAnswer {
        read: FolderRead::Present {
            descriptor_id: DescriptorId::from_bytes(b16(id)).unwrap(),
            descriptor_generation,
            guard_generation: NonZeroU64::new(guard_generation).unwrap(),
        },
        descriptor: nearest.then(|| FolderDescriptor {
            generation: descriptor_generation,
            canonical: [&[1u8, 0, 0x00, 0x80][..], &[0; 16]].concat(),
        }),
    }
}

fn absent_folder() -> FolderAnswer {
    FolderAnswer {
        read: FolderRead::Absent,
        descriptor: None,
    }
}

/// S4.7: the reference's caller SID, S-1-5-21-1-2-3-1001, MS-DTYP binary form.
fn caller_sid() -> Vec<u8> {
    let mut s = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 1, 2, 3, 1001] {
        s.extend_from_slice(&sub.to_le_bytes());
    }
    s
}

/// A single-guard answer of the 0.25 view cases: no bucket, no owners.
fn single_guard_answer(key: PolicyGuardKey, generation: u64, pg: u64) -> PolicyStateAnswer {
    PolicyStateAnswer {
        guards: vec![(key, GuardRead::present(generation).unwrap())],
        bucket: None,
        bucket_policy: None,
        bucket_owner: None,
        namespace_owner: None,
        namespace_authority: view(pg),
        bucket_versioning: None,
        bucket_has_folders: false,
        folders: Vec::new(),
        caller_mapping: None,
        role_bindings: Vec::new(),
        caller_is_owner: None,
        evaluated_selection: None,
        evaluated_delete_marker: false,
        bucket_requires_whole_sha256: false,
        binding_set_generation: 0,
    }
}

fn ctx() -> LbVerifiedContext {
    let nz = |v| NonZeroU64::new(v).unwrap();
    LbVerifiedContext {
        endpoint: endpoint(),
        endpoint_generation: EndpointGeneration::new(7).unwrap(),
        scope: NamespaceScope {
            tenant: TenantId::from_bytes(b16(0x11)).unwrap(),
            namespace: ns(),
        },
        principal: PrincipalId::from_bytes(b16(0x50)).unwrap(),
        credential: cred_ref(),
        policy_generation: PolicyGeneration::new(9).unwrap(),
        guards: PolicyGuardSet::new(vec![
            (PolicyGuardKey::NsPolicy { stripe: 3 }, nz(11)),
            (PolicyGuardKey::BucketPolicy { bucket: bucket() }, nz(12)),
            (
                PolicyGuardKey::Credential {
                    credential: CredentialId::from_bytes(b16(0x43)).unwrap(),
                },
                nz(3),
            ),
        ])
        .unwrap(),
    }
}

fn resolve_read(id_range: bool) -> ResolveRead {
    ResolveRead {
        ctx: ctx(),
        bucket: bucket(),
        key: b"photos/cat.jpg".to_vec(),
        version: if id_range {
            PublicVersionSelector::Id(VersionToken::of(
                InternalGenerationId::from_bytes(b16(0x47)).unwrap(),
            ))
        } else {
            PublicVersionSelector::Current
        },
        range: id_range.then(|| ByteRange::new(0, 100).unwrap()),
        window_pages: if id_range { 16 } else { 4 },
        lineage_aware: false,
        expected_selection: None,
    }
}

fn plan_token() -> ReadPlanToken {
    let mut t = vec![0x01, 0x08];
    t.extend(0u8..64);
    ReadPlanToken(t)
}

fn lb_read_plan(delete_marker: bool) -> LbReadPlan {
    let page = PageSummary {
        page: 0,
        logical_start: 0,
        logical_len: 5,
        candidates: vec![CandidateHolder {
            worker: InstanceRef {
                id: InstanceId::from_bytes(b16(0x49)).unwrap(),
                generation: InstanceGeneration::new(2).unwrap(),
            },
            local_encoded_bytes: 4096,
        }],
        layout: LayoutTag::new(vec![1]).unwrap(),
    };
    LbReadPlan {
        // 0.22 (D-open-1): a delete marker carries no token
        plan: if delete_marker {
            ReadPlanToken(vec![])
        } else {
            plan_token()
        },
        generation: InternalGenerationId::from_bytes(b16(0x47)).unwrap(),
        version_seq: VersionSeq::new(3).unwrap(),
        kind: if delete_marker {
            VersionKind::DeleteMarker
        } else {
            VersionKind::Object
        },
        logical_length: if delete_marker { 0 } else { 5 },
        etag: if delete_marker {
            vec![]
        } else {
            vec![0x9a; 16]
        },
        release_state: ReleaseState::Released,
        pages: if delete_marker { vec![] } else { vec![page] },
        placement_generation: 6,
        ttl_ms: 30_000,
        confidence: if delete_marker { 100 } else { 90 },
        // 0.22 fields 12-15: the object has a Versioned versionId, a content type and two entries; the delete marker
        // has the null version (absent) and neither
        public_version: (!delete_marker).then(|| {
            PublicVersionId::Versioned(VersionToken::of(
                InternalGenerationId::from_bytes(b16(0x47)).unwrap(),
            ))
        }),
        last_modified_ms: NonZeroU64::new(1_793_664_000_123).unwrap(),
        content_type: if delete_marker {
            vec![]
        } else {
            b"image/jpeg".to_vec()
        },
        user_metadata: if delete_marker {
            vec![]
        } else {
            vec![
                UserMetadataEntry {
                    name: b"color".to_vec(),
                    value: b"blue".to_vec(),
                },
                UserMetadataEntry {
                    name: b"owner".to_vec(),
                    value: b"cat".to_vec(),
                },
            ]
        },
        // S4.6: an untagged version, so the golden bytes are unchanged (field 16 costs zero bytes when empty); the
        // tagged round trip is ct_md_65_lb_read_plan_size's worst case
        tags: vec![],
        // S3.5 slice 3a: an ordinary version; `lb-read-plan-lineage` sets it
        lineage_ref: None,
        // S3.5 slice 3b-i: none; `lb-read-plan-lineage-sources` sets them
        lineage_sources: vec![],
    }
}

/// S3.5 slice 3a: the reference's `LINEAGE` link (16 bytes of 0x51).
fn lineage() -> DerivedArtifactId {
    DerivedArtifactId::from_bytes([0x51; 16]).unwrap()
}

/// S3.5 slice 3b-i: the reference's `LINEAGE_SOURCES`, built here from SEAM-02's types: `photos`/`src/a.jpg` (bucket
/// 0x56) at its current version, and `raw-photos`/`raw/b.tif` (bucket 0x57) at the named version of generation 0x58.
fn lineage_sources() -> Vec<LineageSource> {
    vec![
        LineageSource {
            bucket: BucketId::from_bytes(b16(0x56)).unwrap(),
            bucket_name: b"photos".to_vec(),
            key: b"src/a.jpg".to_vec(),
            version_id: None,
            // S4.7 task 3, the lineage pin: the reference's SRC_CUR_GEN
            generation: InternalGenerationId::from_bytes(b16(0x59)).unwrap(),
        },
        LineageSource {
            bucket: BucketId::from_bytes(b16(0x57)).unwrap(),
            bucket_name: b"raw-photos".to_vec(),
            key: b"raw/b.tif".to_vec(),
            version_id: Some(PublicVersionId::Versioned(VersionToken::of(
                InternalGenerationId::from_bytes(b16(0x58)).unwrap(),
            ))),
            generation: InternalGenerationId::from_bytes(b16(0x58)).unwrap(),
        },
    ]
}

/// The golden two-bucket answer, built here independently of the reference: `logs-2026` (bucket 0x42, owner 0x5A) and
/// `photos.archive` (bucket 0x46, owner 0x50).
fn list_buckets_answer() -> ListBucketsAnswer {
    ListBucketsAnswer {
        buckets: vec![
            ListedBucket {
                bucket: bucket(),
                name: b"logs-2026".to_vec(),
                owner: PrincipalId::from_bytes(b16(0x5A)).unwrap(),
                policy_generation: NonZeroU64::new(7).unwrap(),
                created_at_ns: 1_793_664_000_123_456_789,
            },
            ListedBucket {
                bucket: BucketId::from_bytes(b16(0x46)).unwrap(),
                name: b"photos.archive".to_vec(),
                owner: PrincipalId::from_bytes(b16(0x50)).unwrap(),
                policy_generation: NonZeroU64::new(9).unwrap(),
                created_at_ns: 1_793_750_400_000_000_001,
            },
        ],
    }
}

/// (SEAM-21 slice 1) The bucket's four rate terms at generation 2, built here from the SEAM-21 §3.5 LimitValue form and
/// the slice-1 LimitTerms form (ceiling ‖ guaranteed u64 BE ‖ burst), independently of the reference: request_rate
/// Max(100) with burst UpToCeiling (03 ‖ 100 ‖ 0 ‖ 02), the other three UnlimitedWithinParent with burst None
/// (02 ‖ 0 ‖ 01).
fn limits_answer(configured: bool) -> LimitsAnswer {
    let default = || {
        let mut t = vec![2];
        t.extend_from_slice(&0u64.to_be_bytes());
        t.push(1);
        t
    };
    let mut rate = vec![3];
    rate.extend_from_slice(&100u64.to_be_bytes());
    rate.extend_from_slice(&0u64.to_be_bytes());
    rate.push(2);
    let b = QuotaScopeRef::Bucket(bucket());
    LimitsAnswer {
        terms: vec![
            (b, 0x0010, if configured { rate } else { default() }),
            (b, 0x0011, default()),
            (b, 0x0012, default()),
            (b, 0x0013, default()),
        ],
        limits_generation: configured.then(|| LimitsGeneration::new(2).unwrap()),
    }
}

fn request_for(name: &str) -> ReadPolicyState {
    let only = |k: PolicyGuardKey| ReadPolicyState {
        guard_keys: vec![k],
        ..read_policy_state(false)
    };
    match name {
        "read-policy-state" => read_policy_state(true),
        "read-policy-state-no-bucket" => read_policy_state(false),
        // 0.25: one NsPolicy stripe (0 or 5), or no NsPolicy key at all
        "read-policy-state-stripe-0" => only(PolicyGuardKey::NsPolicy { stripe: 0 }),
        "read-policy-state-stripe-5" => only(PolicyGuardKey::NsPolicy { stripe: 5 }),
        "read-policy-state-no-ns-policy" => only(PolicyGuardKey::TenantMirror),
        // S4.7: the candidate ancestors of `photos/2026/cat.jpg`
        "read-policy-state-folders" => ReadPolicyState {
            folder_chain: FolderChain::of(b"photos/2026/cat.jpg").unwrap(),
            ..read_policy_state(true)
        },
        // S4.7 task 3: the same chain and the reference's Versioned versionId (generation 0x47 × 16)
        "read-policy-state-folders-version" => ReadPolicyState {
            folder_chain: FolderChain::of(b"photos/2026/cat.jpg").unwrap(),
            version_id: Some(PublicVersionId::Versioned(VersionToken::of(
                InternalGenerationId::from_bytes(b16(0x47)).unwrap(),
            ))),
            ..read_policy_state(true)
        },
        // S4.7 task 3, the M1 pin: the same chain and versionId=null
        "read-policy-state-folders-null" => ReadPolicyState {
            folder_chain: FolderChain::of(b"photos/2026/cat.jpg").unwrap(),
            version_id: Some(PublicVersionId::Null),
            ..read_policy_state(true)
        },
        // S4.7 folder ACL slice C: the listed prefix `photos/2026/`'s container chain, itself included (field 9)
        "read-policy-state-container" => ReadPolicyState {
            folder_chain: FolderChain::container_of(b"photos/2026/").unwrap(),
            ..read_policy_state(true)
        },
        other => panic!("no request {other}"),
    }
}

/// S4.7 task 3, the M1 pin: the reference's evaluated generation (0x4E × 16).
fn eval_gen() -> InternalGenerationId {
    InternalGenerationId::from_bytes(b16(0x4E)).unwrap()
}

fn endpoint_ns(ctx: &str) -> NamespaceId {
    NamespaceId::from_bytes(b16(u8::from_str_radix(ctx, 16).unwrap())).unwrap()
}

fn same_answer(a: &CredentialAnswer, b: &CredentialAnswer) -> bool {
    a.k_signing.expose() == b.k_signing.expose()
        && a.credential == b.credential
        && a.principal == b.principal
        && a.namespace_id == b.namespace_id
        && a.restriction == b.restriction
        && a.not_after_ms == b.not_after_ms
        && a.principal_kind == b.principal_kind
        && a.principal_home == b.principal_home
        && a.membership == b.membership
        && a.principal_mirror_generation == b.principal_mirror_generation
}

/// Decodes one case with its decoder; for an `ok` case, also checks the value and the byte-for-byte re-encode.
fn run(c: &Case) -> Result<(), String> {
    let e = |r: nv_stx_metadata::lb_adapter::ShapeReject| format!("{}: {}", r.op, r.why);
    match c.op.as_str() {
        "lookup-credential" => {
            let v = decode_lookup_credential(&c.bytes).map_err(e)?;
            assert_eq!(v, lookup_credential(), "{}", c.name);
            assert_eq!(encode_lookup_credential(&v).unwrap(), c.bytes, "{}", c.name);
        }
        "credential-answer" => {
            let v = decode_credential_answer(&c.bytes, &endpoint_ns(&c.ctx)).map_err(e)?;
            let want = credential_answer(c.name == "credential-answer-restricted");
            assert!(same_answer(&v, &want), "{}", c.name);
            assert_eq!(
                *encode_credential_answer(&v).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        "read-policy-state" => {
            let v = decode_read_policy_state(&c.bytes).map_err(e)?;
            assert_eq!(v, request_for(&c.name), "{}", c.name);
            assert_eq!(encode_read_policy_state(&v).unwrap(), c.bytes, "{}", c.name);
        }
        "policy-state-answer" => {
            let req = request_for(&c.ctx);
            let v = decode_policy_state_answer(&c.bytes, &req).map_err(e)?;
            let want = match c.name.as_str() {
                "policy-state-answer" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    ..policy_answer(Some(bucket_context(false)))
                },
                "policy-state-answer-encrypted" => policy_answer(Some(bucket_context(true))),
                "policy-state-answer-no-bucket" => policy_answer(None),
                // 0.18: both owners; the namespace owner is the reference's NAMESPACE_OWNER (0x5B)
                "policy-state-answer-owners" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    namespace_owner: Some(PrincipalId::from_bytes(b16(0x5B)).unwrap()),
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S3.3 task 6: field 16, the answered bucket's binding-set head generation (3)
                "policy-state-answer-binding-set-generation" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    namespace_owner: Some(PrincipalId::from_bytes(b16(0x5B)).unwrap()),
                    binding_set_generation: 3,
                    ..policy_answer(Some(bucket_context(false)))
                },
                "policy-state-answer-namespace-owner" => PolicyStateAnswer {
                    namespace_owner: Some(PrincipalId::from_bytes(b16(0x5B)).unwrap()),
                    ..policy_answer(None)
                },
                // 0.25: the view and its agreement with stripe 0, stripe 5, or no NsPolicy key (any generation)
                "policy-state-answer-stripe-0" => {
                    single_guard_answer(PolicyGuardKey::NsPolicy { stripe: 0 }, 11, 11)
                }
                "policy-state-answer-stripe-5" => {
                    single_guard_answer(PolicyGuardKey::NsPolicy { stripe: 5 }, 11, 11)
                }
                "policy-state-answer-no-ns-policy" => {
                    single_guard_answer(PolicyGuardKey::TenantMirror, 4, 99)
                }
                "policy-state-answer-provider-view" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    namespace_authority: provider_view(),
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.6 slice 2: field 7, Enabled (2) and Suspended (3)
                "policy-state-answer-versioning-enabled"
                | "policy-state-answer-versioning-suspended" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_versioning: Some(if c.name.ends_with("enabled") {
                        Versioning::Enabled
                    } else {
                        Versioning::Suspended
                    }),
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.7: the folder half (the reference's DESCRIPTOR 0x5D at generation 2 and guard 5, an outer folder
                // 0x5C at 1 and 4, the caller's S-1-5-21-1-2-3-1001)
                "policy-state-answer-folders" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![
                        present_folder(0x5C, 1, 4, false),
                        present_folder(0x5D, 2, 5, true),
                    ],
                    caller_mapping: Some(CallerSidMapping {
                        sid: caller_sid(),
                        sid_row: SidRowState::Active,
                        valid_from_ms: 1_700_000_000_000,
                        valid_until_ms: 1_900_000_000_000,
                    }),
                    ..policy_answer(Some(bucket_context(false)))
                },
                "policy-state-answer-folders-absent" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![absent_folder(), present_folder(0x5D, 2, 5, true)],
                    ..policy_answer(Some(bucket_context(false)))
                },
                "policy-state-answer-folders-none-present" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![absent_folder(), absent_folder()],
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.7 task 3: the caller's mapping (no end) and field 12 true, false (written: explicit presence) or
                // absent (the owner unknown)
                "policy-state-answer-folders-owner-true"
                | "policy-state-answer-folders-owner-false"
                | "policy-state-answer-folders-owner-absent" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![absent_folder(), present_folder(0x5D, 2, 5, true)],
                    caller_mapping: Some(CallerSidMapping {
                        sid: caller_sid(),
                        sid_row: SidRowState::Active,
                        valid_from_ms: 1_700_000_000_000,
                        valid_until_ms: 0,
                    }),
                    caller_is_owner: match c.name.rsplit('-').next() {
                        Some("true") => Some(true),
                        Some("false") => Some(false),
                        _ => None,
                    },
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.7 task 3, the M1 pin: field 12 and field 13 for the current (true) and the null version (false);
                // (S4.7 folder ACL, the SEAM-14 owner's ruling) and field 15 for a current version that is a delete
                // marker (true)
                "policy-state-answer-folders-owner-pinned"
                | "policy-state-answer-folders-owner-pinned-null"
                | "policy-state-answer-folders-owner-pinned-marker" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![absent_folder(), present_folder(0x5D, 2, 5, true)],
                    caller_mapping: Some(CallerSidMapping {
                        sid: caller_sid(),
                        sid_row: SidRowState::Active,
                        valid_from_ms: 1_700_000_000_000,
                        valid_until_ms: 0,
                    }),
                    caller_is_owner: Some(
                        c.name != "policy-state-answer-folders-owner-pinned-null",
                    ),
                    evaluated_selection: Some(EvaluatedSelection::Version(eval_gen())),
                    evaluated_delete_marker: c.name
                        == "policy-state-answer-folders-owner-pinned-marker",
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.7 task 3, the existence-oracle fix: no object is field 12 false beside field 14
                "policy-state-answer-folders-owner-none" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![absent_folder(), present_folder(0x5D, 2, 5, true)],
                    caller_mapping: Some(CallerSidMapping {
                        sid: caller_sid(),
                        sid_row: SidRowState::Active,
                        valid_from_ms: 1_700_000_000_000,
                        valid_until_ms: 0,
                    }),
                    caller_is_owner: Some(false),
                    evaluated_selection: Some(EvaluatedSelection::NoVersion),
                    ..policy_answer(Some(bucket_context(false)))
                },
                // S4.7 folder ACL slice C: the listed prefix's own row (0x5D) is the nearest, over its ancestor (0x5C);
                // the caller's mapping, and no owner or selection (fields 12-14 are never answered for a container)
                "policy-state-answer-container" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_has_folders: true,
                    folders: vec![
                        present_folder(0x5C, 1, 4, false),
                        present_folder(0x5D, 2, 5, true),
                    ],
                    caller_mapping: Some(CallerSidMapping {
                        sid: caller_sid(),
                        sid_row: SidRowState::Active,
                        valid_from_ms: 1_700_000_000_000,
                        valid_until_ms: 0,
                    }),
                    ..policy_answer(Some(bucket_context(false)))
                },
                "policy-state-answer-folders-closed" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    ..policy_answer(Some(bucket_context(false)))
                },
                // q143 PR 3: field 17, the answered bucket requires the whole SHA-256
                "policy-state-answer-whole-sha256" => PolicyStateAnswer {
                    bucket_policy: Some(BucketPolicyState {
                        generation: NonZeroU64::new(12).unwrap(),
                        document: Some(
                            br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                        ),
                    }),
                    bucket_requires_whole_sha256: true,
                    ..policy_answer(Some(bucket_context(false)))
                },
                other => panic!("no expected value for {other}"),
            };
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(
                encode_policy_state_answer(&v, &req).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        "resolve-read" => {
            let v = decode_resolve_read(&c.bytes).map_err(e)?;
            let mut want = resolve_read(c.name == "resolve-read-id-range");
            want.lineage_aware = c.name == "resolve-read-lineage-aware";
            // S4.7 task 3, the M1 pin: field 8 beside Current or Null
            if c.name.starts_with("resolve-read-pinned") {
                want.expected_selection = Some(EvaluatedSelection::Version(eval_gen()));
            }
            // the existence-oracle fix: field 9, pinned to nothing
            if c.name == "resolve-read-pinned-none" {
                want.expected_selection = Some(EvaluatedSelection::NoVersion);
            }
            if c.name == "resolve-read-pinned-null" {
                want.version = PublicVersionSelector::Null;
            }
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(encode_resolve_read(&v).unwrap(), c.bytes, "{}", c.name);
        }
        "lb-read-plan" => {
            let window: u16 = c.ctx.parse().unwrap();
            let v = decode_lb_read_plan(&c.bytes, window).map_err(e)?;
            let mut want = lb_read_plan(c.name == "lb-read-plan-delete-marker");
            let sourced = c.name == "lb-read-plan-lineage-sources";
            want.lineage_ref = (c.name == "lb-read-plan-lineage" || sourced).then(lineage);
            if sourced {
                want.lineage_sources = lineage_sources();
            }
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(
                encode_lb_read_plan(&v, window).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        "list-buckets" => {
            let v = decode_list_buckets(&c.bytes).map_err(e)?;
            assert_eq!(v, ListBuckets { ctx: ctx() }, "{}", c.name);
            assert_eq!(encode_list_buckets(&v).unwrap(), c.bytes, "{}", c.name);
        }
        // Slice 1 of SEAM-21: LookupLimits (C2 method 6)
        "lookup-limits" => {
            let v = decode_lookup_limits(&c.bytes).map_err(e)?;
            let scope = match c.name.as_str() {
                "lookup-limits" => QuotaScopeRef::Bucket(bucket()),
                "lookup-limits-namespace" => QuotaScopeRef::Namespace,
                other => panic!("no expected value for {other}"),
            };
            assert_eq!(
                v,
                LookupLimits {
                    ctx: ctx(),
                    scopes: vec![scope]
                },
                "{}",
                c.name
            );
            assert_eq!(encode_lookup_limits(&v).unwrap(), c.bytes, "{}", c.name);
        }
        "limits-answer" => {
            let v = decode_limits_answer(&c.bytes).map_err(e)?;
            assert_eq!(v, limits_answer(c.name == "limits-answer"), "{}", c.name);
            assert_eq!(encode_limits_answer(&v).unwrap(), c.bytes, "{}", c.name);
        }
        "list-buckets-answer" => {
            let v = decode_list_buckets_answer(&c.bytes).map_err(e)?;
            let want = match c.name.as_str() {
                "list-buckets-answer" => list_buckets_answer(),
                "list-buckets-answer-empty" => ListBucketsAnswer { buckets: vec![] },
                other => panic!("no expected value for {other}"),
            };
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(
                encode_list_buckets_answer(&v).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        // S4.20 slice 1: AppendMeterCheckpoint (C2 method 7)
        "append-meter-checkpoint" => {
            let v = decode_append_meter_checkpoint(&c.bytes).map_err(e)?;
            let (index, parts, seq) = match c.name.as_str() {
                "append-meter-checkpoint" => (0, 2, 9),
                "append-meter-checkpoint-index-7" => (7, 1, 9),
                // S4.20 PR2: the lb half's pinned capture (one counted HeadBucket, seq 1)
                "append-meter-checkpoint-lb-capture" => (7, 1, 1),
                other => panic!("no expected value for {other}"),
            };
            assert_eq!(v.namespace, ns(), "{}", c.name);
            assert_eq!(v.producer_id, ProducerId::from_bytes([0x4D; 16]).unwrap());
            assert_eq!(v.producer_kind, 1);
            assert_eq!(v.producer_index, index);
            assert_eq!(v.boot_epoch, (5u64 << 32) | 0x1234_ABCD);
            assert_eq!(v.seq, seq, "{}", c.name);
            // the parts are opaque here (SEAM-25's to decode); each is a v1 MeteringEvidence (field 1 = 1)
            assert_eq!(v.parts.len(), parts, "{}", c.name);
            assert!(v.parts.iter().all(|p| p.starts_with(&[0x08, 0x01])));
            assert_eq!(
                encode_append_meter_checkpoint(&v).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        "meter-answer" => {
            let v = decode_append_meter_checkpoint_answer(&c.bytes).map_err(e)?;
            let want = match c.name.as_str() {
                "meter-answer-committed" => {
                    AppendMeterCheckpointResult::Committed { commit_order: 7 }
                }
                "meter-answer-duplicate" => AppendMeterCheckpointResult::Duplicate {
                    commit_order: (1 << 32) + 1,
                },
                other => panic!("no expected value for {other}"),
            };
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(
                encode_append_meter_checkpoint_answer(&v).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        }
        // S4.21 5b-2: OwnMeterProducer (C2 method 15)
        "own-meter-producer" => {
            decode_own_meter_producer(&c.bytes).map_err(e)?;
            assert_eq!(encode_own_meter_producer(), c.bytes, "{}", c.name);
        }
        "own-meter-producer-answer" => {
            let v = decode_own_meter_producer_answer(&c.bytes).map_err(e)?;
            let (index, generation) = match c.name.as_str() {
                "own-meter-producer-answer" => (0, 1),
                "own-meter-producer-answer-wide" => (7, (1u64 << 32) + 1),
                other => panic!("no expected value for {other}"),
            };
            let want = OwnMeterProducerAnswer {
                producer_id: ProducerId::from_bytes([0x4D; 16]).unwrap(),
                producer_index: index,
                assignment_generation: NonZeroU64::new(generation).unwrap(),
            };
            assert_eq!(v, want, "{}", c.name);
            assert_eq!(encode_own_meter_producer_answer(&v), c.bytes, "{}", c.name);
        }
        other => panic!("unknown op {other}"),
    }
    Ok(())
}

/// S4.20 slice 1, the wire half of CT-MD-56 for `AppendMeterCheckpoint` against the independent reference.
/// - DENY: `producer_kind` 0, 2, 256 and 257 are SEAM-25 evidence rejections (`BIL_EVIDENCE_REJECTED`), 257 included
///   though its low byte is `LbRelay` (no narrowing); 53 parts and a part of 16 KiB + 1 are shape refusals; the
///   writer refuses what the reader refuses.
/// - ALLOW: 52 parts of exactly 16 KiB round-trip (the §3.16 bound itself).
#[test]
fn s420_append_meter_checkpoint_kind_rules_and_bounds() {
    let all = cases();
    for name in ["am-kind-0", "am-kind-2", "am-kind-256", "am-kind-257"] {
        let c = all.iter().find(|c| c.name == name).unwrap();
        let r = decode_append_meter_checkpoint(&c.bytes).unwrap_err();
        assert!(r.is_evidence_rejection(), "{name}: {r:?}");
    }
    for name in [
        "am-53-parts",
        "am-namespace-15",
        "am-namespace-zero",
        "am-producer-zero",
        "am-index-65536",
        "am-not-protobuf",
    ] {
        let c = all.iter().find(|c| c.name == name).unwrap();
        let r = decode_append_meter_checkpoint(&c.bytes).unwrap_err();
        assert!(!r.is_evidence_rejection(), "{name}: {r:?}");
    }
    let ok = all
        .iter()
        .find(|c| c.name == "append-meter-checkpoint")
        .unwrap();
    let base = decode_append_meter_checkpoint(&ok.bytes).unwrap();
    // ALLOW at the bound: 52 parts of 16 KiB each
    let full = AppendMeterCheckpoint {
        parts: vec![vec![0xAB; METER_PART_MAX]; METER_PARTS_MAX],
        ..base.clone()
    };
    let bytes = encode_append_meter_checkpoint(&full).unwrap();
    assert_eq!(decode_append_meter_checkpoint(&bytes).unwrap(), full);
    // DENY one over each bound, at the writer and (through the prost mirror, unchecked) at the reader
    for (what, over) in [
        (
            "a part of 16 KiB + 1",
            AppendMeterCheckpoint {
                parts: vec![vec![0xAB; METER_PART_MAX + 1]],
                ..base.clone()
            },
        ),
        (
            "53 parts",
            AppendMeterCheckpoint {
                parts: vec![vec![0xAB; 8]; METER_PARTS_MAX + 1],
                ..base.clone()
            },
        ),
    ] {
        let e = encode_append_meter_checkpoint(&over).unwrap_err();
        assert!(!e.is_evidence_rejection(), "{what}");
        let raw = prost::Message::encode_to_vec(&pb::AppendMeterCheckpointRequest {
            namespace: over.namespace.as_bytes().to_vec(),
            producer_id: over.producer_id.as_bytes().to_vec(),
            producer_kind: 1,
            producer_index: 0,
            boot_epoch: over.boot_epoch,
            seq: over.seq,
            parts: over.parts.clone(),
        });
        let e = decode_append_meter_checkpoint(&raw).unwrap_err();
        assert!(!e.is_evidence_rejection(), "{what}");
    }
    // the writer refuses a kind other than 1 as the same evidence rejection the reader gives
    let e = encode_append_meter_checkpoint(&AppendMeterCheckpoint {
        producer_kind: 2,
        ..base
    })
    .unwrap_err();
    assert!(e.is_evidence_rejection());
}

#[test]
fn ct_md_65_lb_adapter_wire_golden() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    // 0.16 adds five D13 rejects (pa-policy-*, pa-bucket-without-policy); 0.25 adds seven ok cases (three requests,
    // four answers) and 25 view rejects (pa-view-*); 0.22 adds nine LbReadPlan rejects (the delete-marker field set,
    // fields 12-15); 0.32 adds nine CredentialAnswer rejects (ca-kind-*, ca-home-*, ca-membership-*), and §12 four more
    // (ca-gen-absent, ca-gen-0, ca-membership-2pow32plus1, ca-kind-trailing); ListBuckets (C2 method 11) adds three ok
    // cases (a request, a two-bucket and an empty answer) and 18 rejects (lb-*, lba-*, lba-zero-policy-generation
    // included); S4.6 slice 2 (field 7) adds two ok answers (Enabled, Suspended) and four rejects (pa-versioning-*,
    // pa-bucket-without-versioning)
    // (SEAM-21 slice 1) LookupLimits (C2 method 6) adds four ok cases (two requests, a configured and a no-document
    // answer) and 14 rejects (ll-*, la-*)
    // S4.7 (the folder half, request fields 6-7 and answer fields 8-10) adds five ok cases (a request and four
    // answers: gate open with and without an absent ancestor, none present, gate closed) and 33 rejects (11 rp-* chain
    // rules of shape (B), pa-folder*, pa-caller*)
    // S3.5 slice 3a adds two ok cases (resolve-read-lineage-aware, lb-read-plan-lineage) and four rejects
    // (pl-lineage-ref-15, -17, -zero, pl-delete-marker-with-lineage)
    // S3.5 slice 3b-i adds one ok case (lb-read-plan-lineage-sources) and twelve rejects (pl-sources-*, pl-65-sources,
    // pl-delete-marker-with-sources, pl-source-*)
    // S4.7 task 3 (request field 8 version_id, answer field 12 caller_is_owner) adds four ok cases (a request and three
    // answers: true, false, absent) and seven rejects (rp-version-*, pa-objowner-*)
    // S4.7 task 3, the M1 pin (answer field 13 evaluated_generation, request field 8 expected_generation) adds five ok
    // cases (a null-version request, two pinned answers, two pinned ResolveReads) and eleven rejects (pa-evalgen-*,
    // rr-expected-*)
    // S4.7 task 3, the lineage pin (LineageSource field 5 generation, required) adds four rejects
    // (pl-source-generation-*); the existing lineage cases carry it
    // S4.7 task 3, the existence-oracle fix (the oneofs: answer field 14 evaluated_none, request field 9 expected_none)
    // adds two ok cases (a no-object answer, a ResolveRead pinned to nothing) and five rejects (pa-evalnone-*,
    // rr-expected-none-*)
    // S4.7 folder ACL slice C (request field 9 container) adds two ok cases (a container request, its answer) and seven
    // rejects (rp-container-*, pa-container-*)
    // S4.7 folder ACL, the SEAM-14 owner's ruling (answer field 15 evaluated_delete_marker) adds one ok case (a pinned
    // delete marker) and two rejects (pa-delmarker-*)
    // q143 PR 3 (answer field 17 bucket_requires_whole_sha256) adds one ok case (the flag beside the bucket) and two
    // rejects (pa-whole-sha256-false, pa-whole-sha256-no-bucket)
    // S4.20 slice 1 (AppendMeterCheckpoint, C2 method 7) adds four ok cases (two requests, a committed and a duplicate
    // answer) and 13 rejects (am-*, ma-*); S4.20 PR2 adds one ok case (append-meter-checkpoint-lb-capture, the lb
    // half's pinned capture)
    // S3.3 task 6 (answer field 16 binding_set_generation) adds one ok case (an answered bucket at head generation 3)
    // and two rejects (pa-binding-gen-zero, pa-binding-gen-without-bucket); S4.21 5b-2 (OwnMeterProducer, C2 method
    // 15) adds three ok cases (the empty request, two answers) and seven rejects (op-*, opa-*); q143 PR 3 (field 17,
    // renumbered from 16 at the merge with S3.3 task 6) one ok case and two rejects
    assert_eq!((ok.len(), bad.len()), (62, 251), "case set changed");
    let versioning_rejects = bad.iter().filter(|c| c.name.contains("versioning")).count();
    assert_eq!(versioning_rejects, 4, "the field 7 rejects");
    // non-vacuity (0.25): every view reject is present by name, and the wire decoder refuses each
    let view_rejects = bad
        .iter()
        .filter(|c| c.name.starts_with("pa-view-"))
        .count();
    assert_eq!(view_rejects, 25, "the 0.25 view rejects");
    for c in &ok {
        run(c).unwrap_or_else(|e| panic!("{}: refused: {e}", c.name));
    }
    for c in &bad {
        assert!(run(c).is_err(), "{}: accepted", c.name);
    }
    // 0.32: every principal-fact reject is present by name, and each is refused for its own field's reason (so a
    // decoder that reads a missing fact as a default cannot pass on another rule)
    for (name, why) in [
        ("ca-kind-absent", "principal_kind is not one PrincipalKind"),
        ("ca-kind-0", "principal_kind is not one PrincipalKind"),
        ("ca-kind-6", "principal_kind is not one PrincipalKind"),
        ("ca-home-absent", "principal_home is not one PrincipalHome"),
        (
            "ca-home-bad-variant",
            "principal_home is not one PrincipalHome",
        ),
        (
            "ca-home-tenant-zero",
            "principal_home is not one PrincipalHome",
        ),
        (
            "ca-home-trailing",
            "principal_home is not one PrincipalHome",
        ),
        ("ca-membership-absent", "membership absent or unknown"),
        ("ca-membership-3", "membership absent or unknown"),
        // §12 D16: a uint32 mirror would narrow 2^32 + 1 to 1 (Active); as u64 it is an unlisted code
        ("ca-membership-2pow32plus1", "membership absent or unknown"),
        // §12 D19: the kind is consumed whole
        (
            "ca-kind-trailing",
            "principal_kind is not one PrincipalKind",
        ),
        // §12 D13: field 10 is required and never 0
        ("ca-gen-absent", "principal_mirror_generation absent or 0"),
        ("ca-gen-0", "principal_mirror_generation absent or 0"),
    ] {
        let c = bad
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name}: the 0.32 reject case is missing"));
        let e = run(c).unwrap_err();
        assert!(e.contains(why), "{name}: refused for another reason: {e}");
    }
    // 0.32 PRESERVE: the goldens hold both membership values, and both decode
    let membership = |name: &str| {
        let c = ok.iter().find(|c| c.name == name).unwrap();
        decode_credential_answer(&c.bytes, &endpoint_ns(&c.ctx))
            .unwrap()
            .membership
    };
    assert_eq!(
        membership("credential-answer-restricted"),
        MembershipFact::Active
    );
    assert_eq!(
        membership("credential-answer-unrestricted"),
        MembershipFact::Inactive
    );
    // §12 PRESERVE: field 10 decodes to its exact value (2^32 + 1 is the narrowing oracle), and the encoder writes it,
    // read from the bytes: the answer ends with tag 0x50 (field 10, varint) and the generation's varint
    for (name, generation, tail) in [
        (
            "credential-answer-restricted",
            (1u64 << 32) + 1,
            &[0x50, 0x81, 0x80, 0x80, 0x80, 0x10][..],
        ),
        ("credential-answer-unrestricted", 7, &[0x50, 0x07][..]),
    ] {
        let c = ok.iter().find(|c| c.name == name).unwrap();
        let a = decode_credential_answer(&c.bytes, &endpoint_ns(&c.ctx)).unwrap();
        assert_eq!(a.principal_mirror_generation.get(), generation, "{name}");
        let bytes = encode_credential_answer(&a).unwrap();
        assert!(bytes.ends_with(tail), "{name}: field 10 is not written");
    }
    // 0.25: the view rejects that one rule alone decides are refused for that rule's reason, not another
    for (name, why) in [
        ("pa-view-absent", "namespace_authority absent"),
        (
            "pa-view-trust-class-2",
            "trust_class is not trusted-infrastructure",
        ),
        (
            "pa-view-trust-class-3",
            "trust_class unspecified or unknown",
        ),
        ("pa-view-read-audit-0", "read_audit unspecified or unknown"),
        ("pa-view-epoch-0", "namespace_epoch is 0"),
        (
            "pa-view-storage-profile-0",
            "storage_provider_profile_generation is 0",
        ),
        (
            "pa-view-selection-3",
            "authz_selection is not a Selection<ProviderRef>",
        ),
        (
            "pa-view-selection-code-3",
            "authz_selection is not a Selection<ProviderRef>",
        ),
        (
            "pa-view-stripe-0-mismatch",
            "differs from the view's policy_generation",
        ),
        (
            "pa-view-stripe-5-mismatch",
            "differs from the view's policy_generation",
        ),
        (
            "pa-view-stripe-newer",
            "differs from the view's policy_generation",
        ),
    ] {
        let c = bad.iter().find(|c| c.name == name).unwrap();
        let e = run(c).unwrap_err();
        assert!(e.contains(why), "{name}: refused for another reason: {e}");
    }
    // ListBuckets: each reject is present by name and refused for its own rule's reason
    for (name, why) in [
        ("lb-no-ctx", "ctx is absent"),
        ("lb-guards-unsorted", "ctx guards is not a PolicyGuardSet"),
        ("lba-not-protobuf", "not a valid protobuf message"),
        ("lba-names-out-of-order", "not strictly ascending"),
        ("lba-duplicate-name", "not strictly ascending"),
        ("lba-name-uppercase", "outside the bucket-name rule"),
        ("lba-name-2", "outside the bucket-name rule"),
        ("lba-name-64", "outside the bucket-name rule"),
        ("lba-name-leading-dash", "outside the bucket-name rule"),
        ("lba-name-trailing-dot", "outside the bucket-name rule"),
        ("lba-name-underscore", "outside the bucket-name rule"),
        ("lba-257", "more than 256 buckets"),
        ("lba-negative-time", "a negative created_at_ns"),
        (
            "lba-zero-bucket-id",
            "bucket_id is not a 16-byte non-zero id",
        ),
        ("lba-bucket-id-15", "bucket_id is not a 16-byte non-zero id"),
        (
            "lba-zero-owner",
            "owner_principal is not a 16-byte non-zero id",
        ),
        (
            "lba-owner-absent",
            "owner_principal is not a 16-byte non-zero id",
        ),
        (
            "lba-zero-policy-generation",
            "policy_generation absent or 0",
        ),
    ] {
        let c = bad
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name}: the ListBuckets reject case is missing"));
        let e = run(c).unwrap_err();
        assert!(e.contains(why), "{name}: refused for another reason: {e}");
    }
    // PRESERVE: the empty answer is zero bytes and decodes to no buckets
    let empty = ok
        .iter()
        .find(|c| c.name == "list-buckets-answer-empty")
        .unwrap();
    assert!(empty.bytes.is_empty());
    // non-vacuity: every decoder has both an accepted and a refused case
    for op in [
        "lookup-credential",
        "credential-answer",
        "read-policy-state",
        "policy-state-answer",
        "resolve-read",
        "lb-read-plan",
        "list-buckets",
        "list-buckets-answer",
        "append-meter-checkpoint",
        "meter-answer",
        "own-meter-producer",
        "own-meter-producer-answer",
    ] {
        assert!(ok.iter().any(|c| c.op == op), "{op}: no ok case");
        assert!(bad.iter().any(|c| c.op == op), "{op}: no reject case");
    }
}

/// S4.21 5b-2: `OwnMeterProducer` (C2 method 15) against the independent reference.
/// - ALLOW: the request is the empty message (zero bytes) and both answers round-trip byte for byte (golden above).
/// - DENY: each answer reject is refused for its own field's reason, so a decoder that read an absent producer, a wide
///   index or a 0 generation as a default cannot pass on another rule.
#[test]
fn s421_own_meter_producer_rejects_name_their_field() {
    let all = cases();
    let request = all.iter().find(|c| c.name == "own-meter-producer").unwrap();
    assert!(request.bytes.is_empty(), "the request is zero bytes");
    for (name, why) in [
        ("op-not-protobuf", "not a valid protobuf message"),
        ("opa-not-protobuf", "not a valid protobuf message"),
        (
            "opa-producer-absent",
            "producer_id is not a 16-byte non-zero id",
        ),
        (
            "opa-producer-zero",
            "producer_id is not a 16-byte non-zero id",
        ),
        (
            "opa-producer-15",
            "producer_id is not a 16-byte non-zero id",
        ),
        ("opa-index-65536", "producer_index above 65535"),
        ("opa-generation-0", "assignment_generation absent or 0"),
    ] {
        let c = all
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name}: the reject case is missing"));
        assert!(!c.ok, "{name}");
        let e = run(c).unwrap_err();
        assert!(e.contains(why), "{name}: refused for another reason: {e}");
    }
}

/// S4.7 non-vacuity: every folder reject is refused because of its folder fields alone. With request fields 6-7, or
/// answer fields 8-10, taken out of the very same bytes, each one decodes (an answer against the same request with its
/// chain removed too), so no other rule refused it. And the chain the Rust side computes for the reference's key is
/// exactly the reference's (`request_for` builds it with `FolderChain::of`).
/// S3.5 slice 3a, the plan's field 17 against the independent reference (`tools/fixture-ref/md_lb_adapter.py`), never
/// against the writer.
/// - PRESERVE: the ordinary object's `lb-read-plan` bytes decode with no lineage link and re-encode to themselves, and
///   the lineage case is exactly those bytes followed by field 17 (tag `8a 01`, length 16, the link), so field 17 moved
///   no earlier byte. The ResolveRead request likewise only gains field 7 (`38 01`) at its end.
/// - DENY (strict decode): field 17 of 15 or 17 bytes, all zero, or on a delete marker is refused with its own reason.
#[test]
fn s35_lineage_ref_leaves_the_ordinary_plan_unchanged_and_decodes_strictly() {
    let all = cases();
    let by = |n: &str| all.iter().find(|c| c.name == n).unwrap().bytes.clone();
    let plain = by("lb-read-plan");
    let p = decode_lb_read_plan(&plain, 4).unwrap();
    assert_eq!(p.lineage_ref, None);
    assert_eq!(encode_lb_read_plan(&p, 4).unwrap(), plain);
    let mut field_17 = vec![0x8a, 0x01, 16];
    field_17.extend([0x51; 16]);
    assert_eq!(by("lb-read-plan-lineage"), [plain, field_17].concat());
    assert_eq!(
        by("resolve-read-lineage-aware"),
        [by("resolve-read"), vec![0x38, 0x01]].concat()
    );
    for (name, why) in [
        (
            "pl-lineage-ref-15",
            "lineage_ref is not a 16-byte non-zero id",
        ),
        (
            "pl-lineage-ref-17",
            "lineage_ref is not a 16-byte non-zero id",
        ),
        (
            "pl-lineage-ref-zero",
            "lineage_ref is not a 16-byte non-zero id",
        ),
        (
            "pl-delete-marker-with-lineage",
            "a delete marker with lineage_ref",
        ),
    ] {
        let e = decode_lb_read_plan(&by(name), 4).unwrap_err();
        assert_eq!(e.why, why, "{name}");
    }
}

/// S3.5 slice 3b-i, the plan's field 18 against the independent reference, never against the writer.
/// - PRESERVE: the ordinary `lb-read-plan` bytes decode with no source and re-encode to themselves; the sourced case is
///   exactly the lineage case's bytes followed by field 18 (tag `92 01`), so field 18 moved no earlier byte. A plan with
///   `lineage_ref` and no sources (an older CP-019's) still decodes: the lb refuses it as it reads it.
/// - The named source's version ID is the SEAM-02 public text the reference wrote by hand (`1` + 26 base32 digits),
///   decoding to `Versioned` of exactly its generation, never the generation's own `gn_` form.
/// - DENY (strict decode): each malformed source, 65 sources, and sources without the link (an object's or a delete
///   marker's) is refused with its own reason.
#[test]
fn s35_lineage_sources_leave_the_ordinary_plan_unchanged_and_decode_strictly() {
    let all = cases();
    let by = |n: &str| all.iter().find(|c| c.name == n).unwrap().bytes.clone();
    let plain = by("lb-read-plan");
    let p = decode_lb_read_plan(&plain, 4).unwrap();
    assert!(p.lineage_sources.is_empty());
    assert_eq!(encode_lb_read_plan(&p, 4).unwrap(), plain);
    let linked = by("lb-read-plan-lineage");
    let older = decode_lb_read_plan(&linked, 4).unwrap();
    assert_eq!(
        (older.lineage_ref, older.lineage_sources.len()),
        (Some(lineage()), 0),
        "a link without sources decodes"
    );
    let sourced = by("lb-read-plan-lineage-sources");
    assert_eq!(sourced[..linked.len()], linked[..], "field 18 is appended");
    assert_eq!(sourced[linked.len()..][..2], [0x92, 0x01], "field 18's tag");
    let v = decode_lb_read_plan(&sourced, 4).unwrap();
    assert_eq!(v.lineage_sources, lineage_sources());
    assert_eq!(
        v.lineage_sources[1].version_id.unwrap().to_string().len(),
        27,
        "the public text"
    );
    for (name, why) in [
        (
            "pl-sources-without-lineage",
            "lineage sources without lineage_ref",
        ),
        (
            "pl-delete-marker-with-sources",
            "lineage sources without lineage_ref",
        ),
        ("pl-65-sources", "more than 64 lineage sources"),
        (
            "pl-source-bucket-15",
            "a lineage source's bucket_id is not a 16-byte non-zero id",
        ),
        (
            "pl-source-bucket-zero",
            "a lineage source's bucket_id is not a 16-byte non-zero id",
        ),
        ("pl-source-key-empty", "a lineage source's key"),
        ("pl-source-key-1025", "a lineage source's key"),
        ("pl-source-key-not-utf8", "a lineage source's key"),
        ("pl-source-name-absent", "a lineage source's bucket name"),
        ("pl-source-name-upper", "a lineage source's bucket name"),
        ("pl-source-version-upper", "a lineage source's version_id"),
        (
            "pl-source-version-generation",
            "a lineage source's version_id",
        ),
        // S4.7 task 3, the lineage pin: the generation is required, 16 bytes, non-zero
        (
            "pl-source-generation-absent",
            "a lineage source's generation is not a 16-byte non-zero id",
        ),
        (
            "pl-source-generation-15",
            "a lineage source's generation is not a 16-byte non-zero id",
        ),
        (
            "pl-source-generation-17",
            "a lineage source's generation is not a 16-byte non-zero id",
        ),
        (
            "pl-source-generation-zero",
            "a lineage source's generation is not a 16-byte non-zero id",
        ),
    ] {
        let e = decode_lb_read_plan(&by(name), 4).unwrap_err();
        assert_eq!(e.why, why, "{name}");
    }
    // writers refuse what readers refuse: a source without the link, and a 65th source
    let mut w = lb_read_plan(false);
    w.lineage_sources = lineage_sources();
    assert!(encode_lb_read_plan(&w, 4).is_err());
    w.lineage_ref = Some(lineage());
    assert!(encode_lb_read_plan(&w, 4).is_ok());
    w.lineage_sources = (0..65)
        .map(|i| LineageSource {
            key: format!("k{i:02}").into_bytes(),
            ..lineage_sources()[0].clone()
        })
        .collect();
    assert!(encode_lb_read_plan(&w, 4).is_err());
    w.lineage_sources.pop();
    assert!(encode_lb_read_plan(&w, 4).is_ok(), "64 sources encode");
}

#[test]
fn ct_md_65_s47_folder_rejects_are_refused_for_their_folder_fields() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let s47: Vec<Case> = cases()
        .into_iter()
        .filter(|c| {
            !c.ok
                && (c.name.starts_with("rp-")
                    && (c.name.contains("prefix") || c.name.starts_with("rp-129"))
                    || c.name.starts_with("pa-folder")
                    || c.name.starts_with("pa-caller"))
        })
        .collect();
    assert_eq!(s47.len(), 33, "the S4.7 rejects");
    for c in &s47 {
        assert!(run(c).is_err(), "{}: accepted", c.name);
        if c.op == "read-policy-state" {
            let mut w = pb::ReadPolicyStateRequest::decode(c.bytes.as_slice()).unwrap();
            (w.folder_key, w.folder_lengths) = (Vec::new(), Vec::new());
            assert!(
                decode_read_policy_state(&w.encode_to_vec()).is_ok(),
                "{}: refused for another rule",
                c.name
            );
        } else {
            let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
            (w.bucket_has_folders, w.folders, w.caller_mapping) = (false, Vec::new(), None);
            let req = ReadPolicyState {
                folder_chain: FolderChain::default(),
                ..request_for(&c.ctx)
            };
            assert!(
                decode_policy_state_answer(&w.encode_to_vec(), &req).is_ok(),
                "{}: refused for another rule",
                c.name
            );
        }
    }
    // a chain of 128 is the bound, 129 is refused by the lb's own function before anything is sent
    let deep: Vec<u8> = b"a/".repeat(129).into_iter().chain(*b"x").collect();
    assert_eq!(
        FolderChain::of(&deep),
        Err(nv_stx_metadata::lb_adapter::ChainTooLong)
    );
    let ok: Vec<u8> = b"a/".repeat(128).into_iter().chain(*b"x").collect();
    let c = FolderChain::of(&ok).unwrap();
    assert_eq!(
        (c.len(), c.key(), c.lengths().last()),
        (128, &ok[..], Some(&256))
    );
    // the key itself is never its own ancestor, and a key without a separator has none (nor any key sent)
    assert_eq!(FolderChain::of(b"a/").unwrap(), FolderChain::default());
    assert!(FolderChain::of(b"cat.jpg").unwrap().key().is_empty());
    // the reference's chain: the key once, and two lengths naming its two ancestors
    let c = FolderChain::of(b"photos/2026/cat.jpg").unwrap();
    assert_eq!(
        (c.key(), c.lengths()),
        (&b"photos/2026/cat.jpg"[..], &[7_u16, 12][..])
    );
    let prefixes: Vec<Vec<u8>> = c.prefixes().iter().map(|p| p.as_bytes().to_vec()).collect();
    assert_eq!(prefixes, [b"photos/".to_vec(), b"photos/2026/".to_vec()]);
}

/// S4.7 shape (B), the broker's length rules on their own (`FolderChain::from_wire`). ALLOW: strictly increasing
/// lengths ending at a '/', the longest the key's own length when the key ends in '/', 128 of them, a 1,024-byte key.
/// DENY (malformed, never clamped): a length not ending at a '/', a repeated or decreasing length, a length of 0 or past
/// the key, 129 lengths, a 1,025-byte key, a key without lengths and lengths without a key.
#[test]
fn ct_md_65_s47_the_broker_refuses_every_chain_outside_the_length_rules() {
    let key = b"photos/2026/cat.jpg".to_vec();
    let ok = |k: &[u8], l: &[u32]| FolderChain::from_wire(k.to_vec(), l).is_ok();
    // ALLOW
    assert!(ok(&key, &[7, 12]));
    assert!(
        ok(&key, &[12]),
        "a subset of the candidates is still one key's"
    );
    assert!(ok(b"photos/", &[7]), "a length equal to the key's own");
    assert!(ok(b"", &[]), "the empty chain");
    let deep: Vec<u8> = b"a/".repeat(128).into_iter().chain(*b"x").collect();
    let all: Vec<u32> = (1..=128).map(|i| 2 * i).collect();
    assert!(ok(&deep, &all), "128 lengths");
    let long: Vec<u8> = [vec![b'x'; 1_023], vec![b'/']].concat();
    assert!(ok(&long, &[1_024]), "a 1,024-byte key");
    // DENY
    assert!(!ok(&key, &[7, 11]), "a length not ending at '/'");
    assert!(!ok(&key, &[6]), "a length not ending at '/'");
    assert!(!ok(&key, &[7, 7]), "a repeated length");
    assert!(!ok(&key, &[12, 7]), "decreasing lengths");
    assert!(!ok(&key, &[0, 7]), "a length of 0");
    assert!(!ok(b"photos/", &[7, 8]), "a length past the key");
    assert!(
        !ok(b"photos/", &[u32::MAX]),
        "a length past the key, out of u16 range"
    );
    let deeper: Vec<u8> = b"a/".repeat(129).into_iter().chain(*b"x").collect();
    let more: Vec<u32> = (1..=129).map(|i| 2 * i).collect();
    assert!(!ok(&deeper, &more), "129 lengths");
    let over: Vec<u8> = [vec![b'x'; 1_024], vec![b'/']].concat();
    assert!(!ok(&over, &[1_025]), "a 1,025-byte key");
    assert!(!ok(&key, &[]), "a key without lengths");
    assert!(!ok(b"", &[7]), "lengths without a key");
    assert!(!ok(b"\xff/x", &[2]), "a key that is not UTF-8");
}

/// S4.7 folder ACL slice C (request field 9 `container`, the SEAM-03 owner's ruling of 16 November 2026), against the
/// independent reference.
/// - ALLOW: the container request is exactly the object-path request of the same bytes followed by field 9 (`48 01`),
///   so field 9 moved no earlier byte; its chain includes the listed prefix itself.
/// - DENY (`MD_KEY_MALFORMED`, `ShapeReject::is_key_malformed`): a container with a version_id, a listed prefix not
///   ending in '/' or empty, and a chain missing the prefix itself or an ancestor; with field 9 cleared, the reject
///   that differs only in it decodes (no other rule refused it), except the version one, a valid object ask then.
/// - DENY: an owner or a selection answered for a container (fields 12-14 are never answered for it); without field
///   12/13 the same answer decodes.
/// - PRESERVE: the object path still excludes the key itself (`FolderChain::of`), and a writer refuses a container with
///   a version_id as the decoder does.
#[test]
fn s47_folder_list_container_rejects_are_md_key_malformed_and_objects_exclude_the_key() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let all = cases();
    let by = |name: &str| {
        all.iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name}: missing"))
    };
    // field 9 is appended after every other field the request carries
    let container = by("read-policy-state-container");
    let mut w = pb::ReadPolicyStateRequest::decode(container.bytes.as_slice()).unwrap();
    assert!(w.container, "field 9 set");
    w.container = false;
    assert_eq!(
        [w.encode_to_vec(), vec![0x48, 0x01]].concat(),
        container.bytes,
        "field 9 moved no earlier byte"
    );
    let v = decode_read_policy_state(&container.bytes).unwrap();
    assert!(v.folder_chain.is_container());
    let prefixes: Vec<Vec<u8>> = v
        .folder_chain
        .prefixes()
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();
    assert_eq!(
        prefixes,
        [b"photos/".to_vec(), b"photos/2026/".to_vec()],
        "the listed prefix's own chain, itself included"
    );
    // DENY: each container request reject is MD_KEY_MALFORMED's own rule
    for (name, why) in [
        ("rp-container-version", "a container ask with a version_id"),
        (
            "rp-container-no-slash",
            "a container prefix not ending in '/'",
        ),
        ("rp-container-empty", "a container prefix not ending in '/'"),
        (
            "rp-container-missing-self",
            "a container chain that is not the listed prefix's own prefixes",
        ),
        (
            "rp-container-partial",
            "a container chain that is not the listed prefix's own prefixes",
        ),
    ] {
        let c = by(name);
        let e = decode_read_policy_state(&c.bytes).unwrap_err();
        assert!(
            e.is_key_malformed() && e.why == why,
            "{name}: refused for another reason: {}",
            e.why
        );
        // the same bytes without field 9 are a valid object ask (or no ask): only field 9's rules were broken
        let mut w = pb::ReadPolicyStateRequest::decode(c.bytes.as_slice()).unwrap();
        w.container = false;
        assert!(
            decode_read_policy_state(&w.encode_to_vec()).is_ok(),
            "{name}: refused for another rule"
        );
    }
    // DENY: no owner and no selection for a container ask; without fields 12-14 the same answer decodes
    let req = request_for("read-policy-state-container");
    for name in ["pa-container-owner", "pa-container-evalgen"] {
        let c = by(name);
        let e = decode_policy_state_answer(&c.bytes, &req).unwrap_err();
        assert_eq!(
            e.why, "an owner or a selection answered for a container ask",
            "{name}"
        );
        let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
        (w.caller_is_owner, w.evaluated) = (None, None);
        assert!(
            decode_policy_state_answer(&w.encode_to_vec(), &req).is_ok(),
            "{name}: refused for another rule"
        );
    }
    // a writer refuses a container with a version_id, as the decoder does
    let mut bad = req.clone();
    bad.version_id = Some(PublicVersionId::Null);
    assert!(
        encode_read_policy_state(&bad)
            .unwrap_err()
            .is_key_malformed()
    );
    // container_of: the prefix itself included; never for a prefix that is no container, nor past the bounds
    let c = FolderChain::container_of(b"a/").unwrap();
    assert_eq!((c.key(), c.lengths()), (&b"a/"[..], &[2_u16][..]));
    assert!(c.is_container());
    for no in [&b""[..], b"a", b"a/b", b"\xff/"] {
        assert_eq!(
            FolderChain::container_of(no),
            Err(nv_stx_metadata::lb_adapter::ChainTooLong),
            "{no:?}"
        );
    }
    let deep = b"a/".repeat(129);
    assert_eq!(
        FolderChain::container_of(&deep),
        Err(nv_stx_metadata::lb_adapter::ChainTooLong),
        "129 separators"
    );
    assert_eq!(
        FolderChain::container_of(&b"a/".repeat(128)).unwrap().len(),
        128
    );
    // PRESERVE: the object path still excludes the key itself (a directory-marker key `a/b/` has only `a/`)
    let o = FolderChain::of(b"a/b/").unwrap();
    assert_eq!((o.lengths(), o.is_container()), (&[2_u16][..], false));
    assert_eq!(FolderChain::of(b"a/").unwrap(), FolderChain::default());
}

/// S4.7 task 3 non-vacuity, against the independent reference: every `rp-version-*` and `pa-objowner-*` reject is
/// refused for its own reason, and with request field 8, or answer field 12, taken out of the very same bytes each
/// decodes, so no other rule refused it. PRESERVE: the version request is exactly the folder request followed by field
/// 8 (`42`, length 18), so field 8 moved no earlier byte; field 12 is explicit presence (`60 00` is false, `60 01` true,
/// no bytes the unknown owner), so false and absent are other bytes and other values; writers refuse a version without
/// a chain and an owner comparison behind a closed gate, true and false alike.
#[test]
fn s47_creator_owner_version_and_caller_is_owner_rejects_are_refused_for_their_own_fields() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let all = cases();
    let by = |n: &str| all.iter().find(|c| c.name == n).unwrap().bytes.clone();
    let mut field_8 = vec![0x42, 18, 0x00, 0x02];
    field_8.extend([0x47; 16]);
    assert_eq!(
        by("read-policy-state-folders-version"),
        [by("read-policy-state-folders"), field_8].concat()
    );
    // field 12, last in tag order: absent writes nothing, false and true one key byte and their varint
    let absent = by("policy-state-answer-folders-owner-absent");
    assert_eq!(
        by("policy-state-answer-folders-owner-false"),
        [absent.clone(), vec![0x60, 0x00]].concat()
    );
    assert_eq!(
        by("policy-state-answer-folders-owner-true"),
        [absent, vec![0x60, 0x01]].concat()
    );
    let req = request_for("read-policy-state-folders-version");
    let owner_of = |n: &str| {
        decode_policy_state_answer(&by(n), &req)
            .unwrap()
            .caller_is_owner
    };
    assert_eq!(
        (
            owner_of("policy-state-answer-folders-owner-true"),
            owner_of("policy-state-answer-folders-owner-false"),
            owner_of("policy-state-answer-folders-owner-absent"),
        ),
        (Some(true), Some(false), None),
        "false is never read as absent, nor absent as false"
    );
    let rejects: Vec<&Case> = all
        .iter()
        .filter(|c| {
            !c.ok && (c.name.starts_with("rp-version-") || c.name.starts_with("pa-objowner-"))
        })
        .collect();
    assert_eq!(rejects.len(), 7, "the S4.7 task 3 rejects");
    for (name, why) in [
        (
            "rp-version-without-chain",
            "a version_id without folder prefixes",
        ),
        (
            "rp-version-selector-form",
            "version_id is not a PublicVersionId",
        ),
        ("rp-version-trailing", "version_id is not a PublicVersionId"),
        (
            "pa-objowner-true-behind-closed-gate",
            "caller_is_owner behind a closed gate",
        ),
        (
            "pa-objowner-false-behind-closed-gate",
            "caller_is_owner behind a closed gate",
        ),
        (
            "pa-objowner-true-without-present-folder",
            "caller_is_owner with no present folder",
        ),
        (
            "pa-objowner-false-without-present-folder",
            "caller_is_owner with no present folder",
        ),
    ] {
        let c = rejects.iter().find(|c| c.name == name).unwrap();
        let e = if c.op == "read-policy-state" {
            let e = decode_read_policy_state(&c.bytes).unwrap_err();
            let mut w = pb::ReadPolicyStateRequest::decode(c.bytes.as_slice()).unwrap();
            w.version_id = None;
            assert!(
                decode_read_policy_state(&w.encode_to_vec()).is_ok(),
                "{name}: refused for another rule"
            );
            e
        } else {
            let req = request_for(&c.ctx);
            let e = decode_policy_state_answer(&c.bytes, &req).unwrap_err();
            let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
            assert!(w.caller_is_owner.is_some(), "{name}: field 12 is written");
            w.caller_is_owner = None;
            assert!(
                decode_policy_state_answer(&w.encode_to_vec(), &req).is_ok(),
                "{name}: refused for another rule"
            );
            e
        };
        assert_eq!(e.why, why, "{name}");
    }
    // writers refuse what readers refuse
    let mut rp = read_policy_state(true);
    rp.version_id = Some(PublicVersionId::Null);
    assert!(encode_read_policy_state(&rp).is_err(), "a version alone");
    rp.folder_chain = FolderChain::of(b"photos/2026/cat.jpg").unwrap();
    assert!(encode_read_policy_state(&rp).is_ok(), "beside a chain");
    for owner in [true, false] {
        let mut a = policy_answer(Some(bucket_context(false)));
        a.caller_is_owner = Some(owner);
        assert!(
            encode_policy_state_answer(&a, &rp).is_err(),
            "{owner} behind a closed gate"
        );
        a.bucket_has_folders = true;
        a.folders = vec![absent_folder(), absent_folder()];
        assert!(
            encode_policy_state_answer(&a, &rp).is_err(),
            "{owner} with no present folder"
        );
        a.folders = vec![absent_folder(), present_folder(0x5D, 2, 5, true)];
        assert!(
            encode_policy_state_answer(&a, &rp).is_ok(),
            "{owner} beside a present folder"
        );
    }
}

/// S4.7 task 3, the M1 pin and the existence-oracle fix, against the independent reference: every `pa-evalgen-*`,
/// `pa-evalnone-*` and `rr-expected-*` reject is refused for its own reason, and with the answer's oneof (field 13 or
/// 14), or the request's (field 8 or 9), taken out of the very same bytes each decodes, so no other rule refused it.
/// DENY at decode: `evaluated_none = false`, `expected_none = false`, a zero generation. PRESERVE: field 13 rides last
/// in tag order (`6a 10` + 16 bytes), field 14 too (`70 01`), and field 8 of ResolveRead likewise (`42 10` + 16 bytes,
/// or field 9 `48 01`), so none moves an earlier byte; writers refuse what readers refuse.
#[test]
fn s47_creator_owner_pin_rejects_are_refused_for_their_own_fields() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let all = cases();
    let by = |n: &str| all.iter().find(|c| c.name == n).unwrap().bytes.clone();
    let mut field_13 = vec![0x6a, 16];
    field_13.extend([0x4E; 16]);
    assert_eq!(
        by("policy-state-answer-folders-owner-pinned"),
        [by("policy-state-answer-folders-owner-true"), field_13].concat()
    );
    let mut field_8 = vec![0x42, 16];
    field_8.extend([0x4E; 16]);
    assert_eq!(
        by("resolve-read-pinned"),
        [by("resolve-read"), field_8].concat()
    );
    assert_eq!(
        by("resolve-read-pinned-none"),
        [by("resolve-read"), vec![0x48, 0x01]].concat()
    );
    // field 12 false, then field 14 true
    let none = by("policy-state-answer-folders-owner-none");
    assert_eq!(&none[none.len() - 4..], &[0x60, 0x00, 0x70, 0x01]);
    let rejects: Vec<&Case> = all
        .iter()
        .filter(|c| {
            !c.ok
                && (c.name.starts_with("pa-evalgen-")
                    || c.name.starts_with("pa-evalnone-")
                    || c.name.starts_with("rr-expected-"))
        })
        .collect();
    assert_eq!(rejects.len(), 16, "the M1 pin and no-version rejects");
    for (name, why) in [
        // the existence-oracle fix: the no-version member is `true` only, beside an owner of `false` only
        ("pa-evalnone-false", "evaluated_none is false"),
        (
            "pa-evalnone-owner-true",
            "evaluated_none beside caller_is_owner true",
        ),
        (
            "pa-evalnone-without-owner",
            "evaluated_generation without caller_is_owner",
        ),
        ("rr-expected-none-false", "expected_none is false"),
        (
            "rr-expected-none-with-id",
            "expected_generation beside a named version",
        ),
        (
            "pa-evalgen-behind-closed-gate",
            "evaluated_generation behind a closed gate",
        ),
        (
            "pa-evalgen-without-present-folder",
            "evaluated_generation with no present folder",
        ),
        (
            "pa-evalgen-without-owner",
            "evaluated_generation without caller_is_owner",
        ),
        (
            "pa-evalgen-for-versioned",
            "evaluated_generation for a named version",
        ),
        (
            "pa-evalgen-15",
            "evaluated_generation is not a 16-byte non-zero id",
        ),
        (
            "pa-evalgen-17",
            "evaluated_generation is not a 16-byte non-zero id",
        ),
        (
            "pa-evalgen-zero",
            "evaluated_generation is not a 16-byte non-zero id",
        ),
        (
            "rr-expected-15",
            "expected_generation is not a 16-byte non-zero id",
        ),
        (
            "rr-expected-17",
            "expected_generation is not a 16-byte non-zero id",
        ),
        (
            "rr-expected-zero",
            "expected_generation is not a 16-byte non-zero id",
        ),
        (
            "rr-expected-with-id",
            "expected_generation beside a named version",
        ),
    ] {
        let c = rejects.iter().find(|c| c.name == name).unwrap();
        let e = if c.op == "resolve-read" {
            let e = decode_resolve_read(&c.bytes).unwrap_err();
            let mut w = pb::ResolveReadRequest::decode(c.bytes.as_slice()).unwrap();
            assert!(w.expected.is_some(), "{name}: field 8 or 9 is written");
            w.expected = None;
            assert!(
                decode_resolve_read(&w.encode_to_vec()).is_ok(),
                "{name}: refused for another rule"
            );
            e
        } else {
            let req = request_for(&c.ctx);
            let e = decode_policy_state_answer(&c.bytes, &req).unwrap_err();
            let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
            assert!(w.evaluated.is_some(), "{name}: field 13 or 14 is written");
            w.evaluated = None;
            assert!(
                decode_policy_state_answer(&w.encode_to_vec(), &req).is_ok(),
                "{name}: refused for another rule"
            );
            e
        };
        assert_eq!(e.why, why, "{name}");
    }
    // writers refuse what readers refuse
    for pin in [
        EvaluatedSelection::Version(eval_gen()),
        EvaluatedSelection::NoVersion,
    ] {
        let mut rr = resolve_read(true);
        rr.expected_selection = Some(pin);
        assert!(encode_resolve_read(&rr).is_err(), "{pin:?} beside a token");
        rr.version = PublicVersionSelector::Current;
        assert!(encode_resolve_read(&rr).is_ok(), "{pin:?} beside Current");
    }
    // no object has no owner: NoVersion beside true is refused, beside false written
    let mut none = policy_answer(Some(bucket_context(false)));
    none.bucket_has_folders = true;
    none.folders = vec![absent_folder(), present_folder(0x5D, 2, 5, true)];
    none.evaluated_selection = Some(EvaluatedSelection::NoVersion);
    none.caller_is_owner = Some(true);
    let rp = request_for("read-policy-state-folders");
    assert!(
        encode_policy_state_answer(&none, &rp).is_err(),
        "NoVersion beside true"
    );
    none.caller_is_owner = Some(false);
    assert!(
        encode_policy_state_answer(&none, &rp).is_ok(),
        "NoVersion beside false"
    );
    let versioned = request_for("read-policy-state-folders-version");
    let mut a = policy_answer(Some(bucket_context(false)));
    a.bucket_has_folders = true;
    a.folders = vec![absent_folder(), present_folder(0x5D, 2, 5, true)];
    a.evaluated_selection = Some(EvaluatedSelection::Version(eval_gen()));
    assert!(
        encode_policy_state_answer(&a, &request_for("read-policy-state-folders")).is_err(),
        "a pin without an owner"
    );
    a.caller_is_owner = Some(true);
    assert!(
        encode_policy_state_answer(&a, &versioned).is_err(),
        "a pin for a named version"
    );
    for current_or_null in [
        "read-policy-state-folders",
        "read-policy-state-folders-null",
    ] {
        assert!(
            encode_policy_state_answer(&a, &request_for(current_or_null)).is_ok(),
            "a pin beside the owner for {current_or_null}"
        );
    }
}

/// (S4.7 folder ACL, the SEAM-14 owner's ruling) Answer field 15 `evaluated_delete_marker` describes the version field
/// 13 names, so the decoder refuses it true without field 13 and beside field 14, each for field 15's own reason (with
/// field 15 taken out, the same bytes decode); the writer refuses what the reader refuses; and beside field 13 it
/// decodes to the marker flag.
#[test]
fn ct_md_65_s47_evaluated_delete_marker_is_refused_without_field_13() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let cases = cases();
    let rp = request_for("read-policy-state-folders");
    for name in [
        "pa-delmarker-without-evalgen",
        "pa-delmarker-beside-evalnone",
    ] {
        let c = cases.iter().find(|c| c.name == name).unwrap();
        assert!(!c.ok, "{name}: a reject");
        let e = decode_policy_state_answer(&c.bytes, &rp).unwrap_err();
        assert_eq!(
            e.why, "evaluated_delete_marker without evaluated_generation",
            "{name}"
        );
        let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
        assert!(w.evaluated_delete_marker, "{name}: field 15 is written");
        assert!(
            !matches!(w.evaluated, Some(pb::Evaluated::EvaluatedGeneration(_))),
            "{name}: no field 13"
        );
        w.evaluated_delete_marker = false;
        assert!(
            decode_policy_state_answer(&w.encode_to_vec(), &rp).is_ok(),
            "{name}: refused for another rule"
        );
    }
    // beside field 13 it is the marker flag
    let c = cases
        .iter()
        .find(|c| c.name == "policy-state-answer-folders-owner-pinned-marker")
        .unwrap();
    let a = decode_policy_state_answer(&c.bytes, &rp).unwrap();
    assert!(a.evaluated_delete_marker);
    assert_eq!(
        a.evaluated_selection,
        Some(EvaluatedSelection::Version(eval_gen()))
    );
    // writers refuse what readers refuse: alone, and beside NoVersion
    let mut a = policy_answer(Some(bucket_context(false)));
    a.bucket_has_folders = true;
    a.folders = vec![absent_folder(), present_folder(0x5D, 2, 5, true)];
    a.caller_is_owner = Some(false);
    a.evaluated_delete_marker = true;
    assert!(encode_policy_state_answer(&a, &rp).is_err(), "alone");
    a.evaluated_selection = Some(EvaluatedSelection::NoVersion);
    assert!(
        encode_policy_state_answer(&a, &rp).is_err(),
        "beside NoVersion"
    );
    a.evaluated_selection = Some(EvaluatedSelection::Version(eval_gen()));
    assert!(
        encode_policy_state_answer(&a, &rp).is_ok(),
        "beside a version"
    );
}

/// q143 PR 3 (nv-stx's condition (b), nv-stx5's condition 2), answer field 17 `bucket_requires_whole_sha256` (16 is
/// S3.3 task 6's `binding_set_generation`):
/// - PRESERVE: an answer without the flag encodes byte-identical to today's (the golden `policy-state-answer`, laid
///   before the field existed), and the flagged golden is exactly those bytes plus `88 01 01`;
/// - DENY: an encoded false is refused for field 17's own reason (with the field taken out, the same bytes decode);
///   true with no answered bucket is refused; the writer refuses what the reader refuses.
#[test]
fn q143_bucket_requires_whole_sha256_absent_is_todays_answer_and_false_is_refused() {
    use nv_stx_metadata::lb_adapter::wire::pb;
    use prost::Message as _;
    let cases = cases();
    let find = |n: &str| cases.iter().find(|c| c.name == n).unwrap();
    let rp = request_for("read-policy-state");
    let flagged = find("policy-state-answer-whole-sha256");
    let a = decode_policy_state_answer(&flagged.bytes, &rp).unwrap();
    assert!(a.bucket_requires_whole_sha256);
    let off = PolicyStateAnswer {
        bucket_requires_whole_sha256: false,
        ..a
    };
    let today = find("policy-state-answer");
    assert_eq!(encode_policy_state_answer(&off, &rp).unwrap(), today.bytes);
    assert_eq!(
        flagged.bytes,
        [today.bytes.as_slice(), &[0x88, 0x01, 0x01]].concat()
    );
    assert!(
        !decode_policy_state_answer(&today.bytes, &rp)
            .unwrap()
            .bucket_requires_whole_sha256
    );
    // DENY: false written explicitly
    let c = find("pa-whole-sha256-false");
    assert_eq!(
        decode_policy_state_answer(&c.bytes, &rp).unwrap_err().why,
        "bucket_requires_whole_sha256 is encoded false"
    );
    let mut w = pb::PolicyStateAnswer::decode(c.bytes.as_slice()).unwrap();
    assert_eq!(w.bucket_requires_whole_sha256, Some(false));
    w.bucket_requires_whole_sha256 = None;
    assert!(decode_policy_state_answer(&w.encode_to_vec(), &rp).is_ok());
    // DENY: true with no answered bucket, by the reader and the writer
    let c = find("pa-whole-sha256-no-bucket");
    assert_eq!(
        decode_policy_state_answer(&c.bytes, &rp).unwrap_err().why,
        "bucket_requires_whole_sha256 without an answered bucket"
    );
    let lone = PolicyStateAnswer {
        bucket_requires_whole_sha256: true,
        ..policy_answer(None)
    };
    assert!(encode_policy_state_answer(&lone, &rp).is_err());
}

#[test]
fn writers_refuse_what_readers_refuse() {
    // a request outside its shape is never encoded (the reader would refuse it)
    let mut lc = lookup_credential();
    lc.access_key_id = vec![b'A'; 129];
    assert!(encode_lookup_credential(&lc).is_err());
    let mut rp = read_policy_state(true);
    rp.guard_keys = (0..33)
        .map(|s| PolicyGuardKey::NsPolicy { stripe: s })
        .collect();
    assert!(encode_read_policy_state(&rp).is_err());
    // S4.7: a chain without a bucket is never encoded (a chain outside the length rules cannot be built at all:
    // `ct_md_65_s47_the_broker_refuses_every_chain_outside_the_length_rules`)
    let mut rp = read_policy_state(false);
    rp.folder_chain = FolderChain::of(b"photos/2026/cat.jpg").unwrap();
    assert!(encode_read_policy_state(&rp).is_err());
    rp.bucket = Some(b"photos".to_vec());
    assert!(encode_read_policy_state(&rp).is_ok());
    // S4.7: an answer outside the folder rules is never encoded: a descriptor on the outer folder too
    let req = request_for("read-policy-state-folders");
    let mut a = policy_answer(Some(bucket_context(false)));
    a.bucket_has_folders = true;
    a.folders = vec![
        present_folder(0x5C, 1, 4, true),
        present_folder(0x5D, 2, 5, true),
    ];
    assert!(encode_policy_state_answer(&a, &req).is_err());
    a.folders = vec![
        present_folder(0x5C, 1, 4, false),
        present_folder(0x5D, 2, 5, true),
    ];
    assert!(encode_policy_state_answer(&a, &req).is_ok());
    let mut rr = resolve_read(false);
    rr.window_pages = 17;
    assert!(encode_resolve_read(&rr).is_err());
    let mut plan = lb_read_plan(false);
    plan.confidence = 101;
    assert!(encode_lb_read_plan(&plan, 4).is_err());
    let mut plan = lb_read_plan(false);
    plan.etag = vec![0; 65];
    assert!(encode_lb_read_plan(&plan, 4).is_err());
    // 0.22: the delete-marker field set, the token rule and fields 12-15, one rule each
    let refused = |edit: fn(&mut LbReadPlan), dm: bool| {
        let mut p = lb_read_plan(dm);
        edit(&mut p);
        assert!(encode_lb_read_plan(&p, 4).is_err(), "{p:?}");
    };
    refused(|p| p.plan = ReadPlanToken(vec![]), false);
    refused(|p| p.plan = plan_token(), true);
    refused(|p| p.content_type = b"text/plain".to_vec(), true);
    refused(
        |p| {
            p.user_metadata = vec![UserMetadataEntry {
                name: b"a".to_vec(),
                value: vec![],
            }]
        },
        true,
    );
    refused(|p| p.etag = vec![1], true);
    refused(|p| p.logical_length = 1, true);
    refused(|p| p.public_version = Some(PublicVersionId::Null), false);
    refused(|p| p.public_version = Some(PublicVersionId::Null), true);
    refused(|p| p.content_type = vec![b't'; 1025], false);
    refused(
        |p| {
            p.user_metadata.push(UserMetadataEntry {
                name: vec![],
                value: b"v".to_vec(),
            })
        },
        false,
    );
    refused(
        |p| {
            p.user_metadata = vec![UserMetadataEntry {
                name: vec![b'k'; 16],
                value: vec![b'v'; 2033],
            }]
        },
        false,
    );
    // PRESERVE at the bounds: 1,024 bytes of content type and exactly 2,048 bytes of metadata, and a delete marker
    // with a Versioned versionId
    let mut p = lb_read_plan(false);
    p.content_type = vec![b't'; 1024];
    p.user_metadata = vec![UserMetadataEntry {
        name: vec![b'k'; 16],
        value: vec![b'v'; 2032],
    }];
    let bytes = encode_lb_read_plan(&p, 4).unwrap();
    assert_eq!(decode_lb_read_plan(&bytes, 4).unwrap(), p);
    let mut dm = lb_read_plan(true);
    dm.public_version = lb_read_plan(false).public_version;
    let bytes = encode_lb_read_plan(&dm, 4).unwrap();
    assert_eq!(decode_lb_read_plan(&bytes, 4).unwrap(), dm);
    // an answer that does not answer its request is never encoded
    let mut ans = policy_answer(None);
    ans.guards.pop();
    assert!(encode_policy_state_answer(&ans, &read_policy_state(true)).is_err());
    // 0.25: a confidential-namespace view, and a view whose generation differs from the answered stripe, are never
    // encoded; PRESERVE: the valid view encodes
    let mut ans = policy_answer(None);
    ans.namespace_authority.trust_class = TrustClass::ConfidentialNamespace;
    assert!(encode_policy_state_answer(&ans, &read_policy_state(true)).is_err());
    let mut ans = policy_answer(None);
    ans.namespace_authority = view(12);
    assert!(encode_policy_state_answer(&ans, &read_policy_state(true)).is_err());
    encode_policy_state_answer(&policy_answer(None), &read_policy_state(true)).unwrap();
    let mut ca = credential_answer(true);
    ca.restriction = Some((
        (0..65)
            .map(|i| BucketId::from_bytes(b16(i + 1)).unwrap())
            .collect(),
        vec![],
    ));
    assert!(encode_credential_answer(&ca).is_err());
    // PRESERVE: the valid values encode
    encode_lookup_credential(&lookup_credential()).unwrap();
    encode_read_policy_state(&read_policy_state(true)).unwrap();
    encode_resolve_read(&resolve_read(false)).unwrap();
    encode_lb_read_plan(&lb_read_plan(false), 4).unwrap();
    encode_credential_answer(&credential_answer(true)).unwrap();
}

#[test]
fn the_content_type_and_user_metadata_are_never_rendered() {
    // SEAM-03 INV-MD-34: the decoded plan and its wire mirror show lengths only (0.22)
    let c = cases()
        .into_iter()
        .find(|c| c.name == "lb-read-plan")
        .unwrap();
    let v = decode_lb_read_plan(&c.bytes, 4).unwrap();
    let w = <nv_stx_metadata::lb_adapter::wire::pb::LbReadPlan as prost::Message>::decode(
        c.bytes.as_slice(),
    )
    .unwrap();
    for shown in [format!("{v:?}"), format!("{w:?}")] {
        for secret in ["image/jpeg", "color", "blue", "owner", "cat"] {
            assert!(!shown.contains(secret), "{secret} rendered: {shown}");
        }
        // the positive control: the lengths are there
        assert!(
            shown.contains("content_type_len: 10") && shown.contains("name_len: 5"),
            "{shown}"
        );
        // and the bytes as numbers are not ("blue" is 98, 108, 117, 101)
        assert!(!shown.contains("98, 108, 117, 101"), "{shown}");
    }
}

/// (0.32) The encoder always writes the three facts, read from the raw bytes rather than through the decoder: field 7
/// (`0x3a`, 2 bytes), field 8 (`0x42`) and field 9 (`0x48`) with the membership code, for both membership values.
#[test]
fn ct_md_65_the_encoder_writes_every_principal_fact() {
    for (restricted, tail) in [
        // LocalUser, Tenant(0x11 × 16), Active, field 10 = 2^32 + 1 (varint 81 80 80 80 10)
        (
            true,
            [
                &[0x3a, 0x02, 0x00, 0x01, 0x42, 0x12, 0x00, 0x02][..],
                &[0x11; 16][..],
                &[0x48, 0x01][..],
                &[0x50, 0x81, 0x80, 0x80, 0x80, 0x10][..],
            ]
            .concat(),
        ),
        // ServiceAccount, System, Inactive, field 10 = 7
        (
            false,
            vec![
                0x3a, 0x02, 0x00, 0x02, 0x42, 0x02, 0x00, 0x01, 0x48, 0x02, 0x50, 0x07,
            ],
        ),
    ] {
        let bytes = encode_credential_answer(&credential_answer(restricted)).unwrap();
        assert!(
            bytes.ends_with(&tail),
            "{restricted}: {:02x?}",
            bytes.as_slice()
        );
    }
}

#[test]
fn the_signing_key_is_never_rendered() {
    // SEAM-03 INV-MD-34: the decoded answer and its wire mirror both redact the key
    let c = cases()
        .into_iter()
        .find(|c| c.name == "credential-answer-unrestricted")
        .unwrap();
    let v = decode_credential_answer(&c.bytes, &ns()).unwrap();
    let shown = format!("{v:?}");
    assert!(shown.contains("redacted"), "{shown}");
    assert!(!shown.contains("0, 1, 2, 3"), "{shown}");
    let w = <nv_stx_metadata::lb_adapter::wire::pb::CredentialAnswer as prost::Message>::decode(
        c.bytes.as_slice(),
    )
    .unwrap();
    let shown = format!("{w:?}");
    assert!(
        shown.contains("redacted") && !shown.contains("[0, 1, 2"),
        "{shown}"
    );
}

#[test]
fn list_objects_request_and_answer_round_trip_and_refuse_out_of_shape() {
    use nv_stx_metadata::lb_adapter::wire::{
        decode_list_objects, decode_list_objects_answer, encode_list_objects,
        encode_list_objects_answer,
    };
    use nv_stx_metadata::lb_adapter::{
        EntryVersion, ListEntry, ListObjects, ListObjectsAnswer, VersionListing, VersionMarker,
    };
    let req = ListObjects {
        ctx: ctx(),
        bucket: bucket(),
        prefix: b"photos/".to_vec(),
        delimiter: b"/".to_vec(),
        start_after: b"photos/a".to_vec(),
        continuation: Some(vec![7; 40]),
        max_keys: 1_000,
        encoding_url: true,
        versions: None,
    };
    let bytes = encode_list_objects(&req).unwrap();
    assert_eq!(decode_list_objects(&bytes).unwrap(), req);
    // S4.6 slice 3b: the versions mode round-trips with no marker, `null` and a generation
    for after in [
        None,
        Some(VersionMarker::Null),
        Some(VersionMarker::Generation(
            nv_stx_types::id::InternalGenerationId::from_bytes(b16(0x42)).unwrap(),
        )),
    ] {
        let v = ListObjects {
            versions: Some(VersionListing { after }),
            ..req.clone()
        };
        assert_eq!(
            decode_list_objects(&encode_list_objects(&v).unwrap()).unwrap(),
            v
        );
    }
    // DENY: a version marker without a key marker
    assert!(
        encode_list_objects(&ListObjects {
            start_after: Vec::new(),
            versions: Some(VersionListing {
                after: Some(VersionMarker::Null)
            }),
            ..req.clone()
        })
        .is_err()
    );
    // the key bytes are customer data: never in Debug
    assert!(!format!("{req:?}").contains("photos"));
    // DENY: max_keys above 1,000, an empty token, a prefix that is not UTF-8
    for bad in [
        ListObjects {
            max_keys: 1_001,
            ..req.clone()
        },
        ListObjects {
            continuation: Some(Vec::new()),
            ..req.clone()
        },
        ListObjects {
            prefix: vec![0xFF],
            ..req.clone()
        },
    ] {
        assert!(encode_list_objects(&bad).is_err());
    }
    let ans = ListObjectsAnswer {
        entries: vec![ListEntry {
            key: b"photos/a.jpg".to_vec(),
            logical_length: 5,
            etag: b"\"5d41402abc4b2a76b9719d911017c592\"".to_vec(),
            last_modified_ms: 1_700_000_000_000,
            version: None,
        }],
        common_prefixes: vec![b"photos/2026/".to_vec()],
        is_truncated: true,
        next_continuation: Some(vec![9; 40]),
    };
    let bytes = encode_list_objects_answer(&ans).unwrap();
    assert_eq!(decode_list_objects_answer(&bytes).unwrap(), ans);
    // S4.6 slice 3b: a versions page's entries carry their version, and a delete marker has no length or ETag
    let g = nv_stx_types::id::InternalGenerationId::from_bytes(b16(0x42)).unwrap();
    let marker = ListEntry {
        key: b"photos/a.jpg".to_vec(),
        logical_length: 0,
        etag: Vec::new(),
        last_modified_ms: 1_700_000_000_001,
        version: Some(EntryVersion {
            generation: g,
            null: false,
            latest: true,
            delete_marker: true,
        }),
    };
    let versioned = ListObjectsAnswer {
        entries: vec![
            marker.clone(),
            ListEntry {
                version: Some(EntryVersion {
                    generation: nv_stx_types::id::InternalGenerationId::from_bytes(b16(0x41))
                        .unwrap(),
                    null: true,
                    latest: false,
                    delete_marker: false,
                }),
                ..ans.entries[0].clone()
            },
        ],
        ..ans.clone()
    };
    let bytes = encode_list_objects_answer(&versioned).unwrap();
    assert_eq!(decode_list_objects_answer(&bytes).unwrap(), versioned);
    // DENY: a delete marker with a length
    assert!(
        encode_list_objects_answer(&ListObjectsAnswer {
            entries: vec![ListEntry {
                logical_length: 1,
                ..marker
            }],
            ..ans.clone()
        })
        .is_err()
    );
    // DENY: a token without truncation, truncation without a token
    for bad in [
        ListObjectsAnswer {
            is_truncated: false,
            ..ans.clone()
        },
        ListObjectsAnswer {
            next_continuation: None,
            ..ans.clone()
        },
    ] {
        assert!(encode_list_objects_answer(&bad).is_err());
    }
}

#[test]
fn list_buckets_request_and_answer_round_trip_and_refuse_out_of_shape() {
    let req = ListBuckets { ctx: ctx() };
    let bytes = encode_list_buckets(&req).unwrap();
    assert_eq!(decode_list_buckets(&bytes).unwrap(), req);

    let ans = list_buckets_answer();
    let bytes = encode_list_buckets_answer(&ans).unwrap();
    assert_eq!(decode_list_buckets_answer(&bytes).unwrap(), ans);
    // the names are customer data: never in Debug, on the value or on its wire mirror; the count and lengths are
    let w = <nv_stx_metadata::lb_adapter::wire::pb::ListBucketsAnswer as prost::Message>::decode(
        bytes.as_slice(),
    )
    .unwrap();
    for shown in [
        format!("{ans:?}"),
        format!("{:?}", ans.buckets),
        format!("{w:?}"),
        format!("{:?}", w.buckets),
    ] {
        assert!(
            !shown.contains("logs") && !shown.contains("photos"),
            "{shown}"
        );
    }
    assert!(format!("{ans:?}").contains("buckets: 2"));
    assert!(format!("{:?}", ans.buckets).contains("name_len: 9"));

    // each refusal is paired with the accepted case next to it (same edit, legal value)
    let with = |edit: &dyn Fn(&mut Vec<ListedBucket>)| {
        let mut a = list_buckets_answer();
        edit(&mut a.buckets);
        a
    };
    let set_name =
        |i: usize, n: &'static [u8]| move |b: &mut Vec<ListedBucket>| b[i].name = n.to_vec();
    let pairs: Vec<(&str, ListBucketsAnswer, ListBucketsAnswer)> = vec![
        // names 3..=63 bytes
        (
            "2-byte name",
            with(&set_name(0, b"lo")),
            with(&set_name(0, b"log")),
        ),
        (
            "64-byte name",
            with(&|b| b[0].name = vec![b'l'; 64]),
            with(&|b| b[0].name = vec![b'l'; 63]),
        ),
        // the alphabet and the edges
        (
            "uppercase",
            with(&set_name(0, b"Logs")),
            with(&set_name(0, b"logs")),
        ),
        (
            "underscore",
            with(&set_name(0, b"lo_gs")),
            with(&set_name(0, b"lo-gs")),
        ),
        (
            "leading dash",
            with(&set_name(0, b"-logs")),
            with(&set_name(0, b"0logs")),
        ),
        (
            "trailing dot",
            with(&set_name(0, b"logs.")),
            with(&set_name(0, b"logs.9")),
        ),
        (
            "non-ASCII",
            with(&set_name(0, b"l\xc3\xa9gs")),
            with(&set_name(0, b"legs")),
        ),
        // strictly ascending by bytes
        ("out of order", with(&|b| b.swap(0, 1)), with(&|_| ())),
        (
            "duplicate",
            with(&set_name(1, b"logs-2026")),
            with(&set_name(1, b"logs-2027")),
        ),
        // created_at_ns >= 0
        (
            "negative time",
            with(&|b| b[0].created_at_ns = -1),
            with(&|b| b[0].created_at_ns = 0),
        ),
        // at most 256
        (
            "257 buckets",
            ListBucketsAnswer {
                buckets: (0..=LIST_BUCKETS_MAX)
                    .map(|i| ListedBucket {
                        name: format!("bucket-{i:03}").into_bytes(),
                        ..list_buckets_answer().buckets[0].clone()
                    })
                    .collect(),
            },
            ListBucketsAnswer {
                buckets: (0..LIST_BUCKETS_MAX)
                    .map(|i| ListedBucket {
                        name: format!("bucket-{i:03}").into_bytes(),
                        ..list_buckets_answer().buckets[0].clone()
                    })
                    .collect(),
            },
        ),
    ];
    for (what, deny, preserve) in pairs {
        assert!(deny.check_shape().is_err(), "{what}: accepted");
        assert!(
            encode_list_buckets_answer(&deny).is_err(),
            "{what}: encoded"
        );
        preserve
            .check_shape()
            .unwrap_or_else(|e| panic!("{what}: the legal neighbour refused: {}", e.why));
        let bytes = encode_list_buckets_answer(&preserve).unwrap();
        assert_eq!(
            decode_list_buckets_answer(&bytes).unwrap(),
            preserve,
            "{what}"
        );
    }
    // policy_generation: the type cannot hold 0, so the pair is made on the wire. DENY 0 (absent in proto3, and the
    // owner's fence is required); PRESERVE 1, which decodes to exactly 1 and re-encodes byte for byte
    let mirror = |g: u64| {
        use prost::Message;
        let mut w = nv_stx_metadata::lb_adapter::wire::pb::ListBucketsAnswer::decode(
            encode_list_buckets_answer(&list_buckets_answer())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        w.buckets[0].policy_generation = g;
        w.encode_to_vec()
    };
    let e = decode_list_buckets_answer(&mirror(0)).unwrap_err();
    assert_eq!(e.why, "policy_generation absent or 0");
    let one = mirror(1);
    let a = decode_list_buckets_answer(&one).unwrap();
    assert_eq!(a.buckets[0].policy_generation.get(), 1);
    assert_eq!(encode_list_buckets_answer(&a).unwrap(), one);
    // and it is rendered: it is a generation, not customer data
    assert!(format!("{:?}", a.buckets[0]).contains("policy_generation: 1"));
    // the empty answer is legal and encodes as zero bytes
    let empty = ListBucketsAnswer { buckets: vec![] };
    assert!(encode_list_buckets_answer(&empty).unwrap().is_empty());
    assert_eq!(decode_list_buckets_answer(&[]).unwrap(), empty);
}
