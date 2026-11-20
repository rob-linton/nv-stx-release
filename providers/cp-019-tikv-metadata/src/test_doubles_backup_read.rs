//! (S4.18 B3a) One development-loopback backup read's records, for CP-019's and storage's tests of
//! [`crate::lb_adapter::backup_read`]: namespace [`ns_a`] of tenant [`TENANT`] holds the cp-005 Destination [`DEST`]
//! whose bucket is `loopback` ([`BUCKET`], owned by [`OWNER`]), the BackupPolicy [`POLICY`] naming it and the
//! repository [`REPOSITORY`], the tenant's TenantRecord (root [`OWNER`], Active) and the root's Principal row (Active at
//! [`PSG`]); namespace [`ns_b`] of the same tenant holds its own Destination [`DEST_B`] and policy. [`OTHER`] is an
//! Active member of A that is not the root. Test-only (the sealed `test-doubles` feature).

use core::num::NonZeroU16;

use nv_stx_metadata::authority::{
    BackupPolicyKey, BucketNameKey, BucketRecordKey, DestinationKey, FAMILY_PRINCIPAL,
    FAMILY_TENANT_RECORD, NamespaceKey as _, PolicyStripeKey, Record, STRIPES, StripeScope,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::lb_adapter::{MembershipFact, ReadAudit};
use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, Destination, METHOD_GET, METHOD_HEAD, OWNER_PROVIDER, PURPOSE_E11_BACKUP,
};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, Versioning,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::generation::{
    BucketGeneration, NamespaceEpoch, PipelineGeneration, ProfileVersion, ProviderProfileGeneration,
};
use nv_stx_types::id::{
    BackupPolicyId, BucketEncryptionProfileId, BucketId, ClusterId, NamespaceId,
    NamespaceProfileId, PrincipalId, RepositoryId, SecurityDomainId, TenantId,
};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};
use nv_stx_types::profile::{ProviderRef, Selection, TrustClass};
use nv_stx_types::{
    BucketContext, BucketEncryptionSummary, Cbe as _, EncryptionSummary, NamespaceScope,
};

use super::{FixtureParts, LbAdapterFixture, MemPolicyStore};
use crate::lb_adapter::{NamespaceAuthorityStandIn, PrincipalFacts};
use crate::record_value::encode_owned;

/// The tenant of both namespaces.
pub const TENANT: [u8; 16] = [0x11; 16];
/// The tenant's root: the owner who may read.
pub const OWNER: u8 = 0x50;
/// An Active member of A that is not the root.
pub const OTHER: u8 = 0x51;
/// The root's Principal `0x04` state generation (the session's, SEAM-17 field 14).
pub const PSG: u64 = 7;
/// A's Destination.
pub const DEST: [u8; 16] = [0xD1; 16];
/// B's Destination.
pub const DEST_B: [u8; 16] = [0xD2; 16];
/// The loopback bucket's name in A (and in B).
pub const BUCKET_NAME: &str = "loopback";
/// A's loopback bucket ID.
pub const BUCKET: u8 = 0x42;
/// B's loopback bucket ID.
pub const BUCKET_B: u8 = 0x44;
/// A's policy byte.
pub const POLICY: u8 = 0xB1;
/// The repository byte both policies name (the same repository ID in another namespace is still another repository).
pub const REPOSITORY: u8 = 0xB2;
/// The namespace NsPolicy generation.
pub const NS_GEN: u64 = 4;
/// The loopback bucket's policy generation.
pub const BUCKET_GEN: u64 = 9;

/// Namespace A.
#[must_use]
pub fn ns_a() -> NamespaceScope {
    ns(0x22)
}

/// Namespace B, of the same tenant.
#[must_use]
pub fn ns_b() -> NamespaceScope {
    ns(0x23)
}

#[allow(clippy::unwrap_used)]
fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

/// Principal `x`.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn principal(x: u8) -> PrincipalId {
    PrincipalId::from_bytes([x; 16]).unwrap()
}

/// The repository both policies name.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn repository() -> RepositoryId {
    RepositoryId::from_bytes([REPOSITORY; 16]).unwrap()
}

/// Policy `p`'s ID.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn policy_id(p: u8) -> BackupPolicyId {
    BackupPolicyId::from_bytes([p; 16]).unwrap()
}

#[allow(clippy::unwrap_used)]
fn put<R: Record>(m: &mut MemPolicyStore, owner: &NamespaceScope, key: Vec<u8>, body: &R) {
    let v = encode_owned(owner, &key, body).unwrap();
    m.insert(key, v);
}

/// Stores `record` as CP-019 stores an administrative row of the tenant (owner the tenant, no namespace).
#[allow(clippy::unwrap_used)]
fn put_admin<R: Record>(m: &mut MemPolicyStore, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    m.insert(key, bytes);
}

/// The tenant's TenantRecord `0x01` key.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn tenant_key() -> Vec<u8> {
    KeyBuf::administrative(AdminScope::Tenant(TENANT), FAMILY_TENANT_RECORD)
        .unwrap()
        .finish()
        .unwrap()
}

/// `who`'s Principal `0x04` key under the tenant.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn principal_key(who: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::Tenant(TENANT), FAMILY_PRINCIPAL).unwrap();
    k.id(&[who; 16]).unwrap();
    k.finish().unwrap()
}

/// The tenant's TenantRecord with root `root`, in `state`.
pub fn tenant_row(m: &mut MemPolicyStore, root: u8, state: u32) {
    put_admin(
        m,
        tenant_key(),
        &TenantRecord {
            tenant_id: TENANT.to_vec(),
            root_principal: vec![root; 16],
            state,
            state_generation: 4,
            name: "acme".into(),
        },
    );
}

/// `who`'s Principal row, homed in the tenant, in `state` at `generation`.
pub fn principal_row(m: &mut MemPolicyStore, who: u8, state: u32, generation: u64) {
    put_admin(
        m,
        principal_key(who),
        &PrincipalRecord {
            principal_id: vec![who; 16],
            kind: 1,
            home_tenant_id: TENANT.to_vec(),
            state,
            state_generation: generation,
        },
    );
}

/// (S3.9 slice 5b B2) The system-scope Session `0x28` key of session `id`.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn session_key(id: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(
        AdminScope::System,
        nv_stx_metadata::authority::FAMILY_SESSION,
    )
    .unwrap();
    k.id(&id).unwrap();
    k.finish().unwrap()
}

/// (S3.9 slice 5b B2) Session `id` of `who` (homed in the tenant), in `state`, issued at principal state `generation`:
/// a system row (no owner tenant or namespace), as the cluster session issue stores it.
#[allow(clippy::unwrap_used)]
pub fn session_row(m: &mut MemPolicyStore, id: [u8; 16], who: u8, state: u32, generation: u64) {
    use nv_stx_metadata::records::cluster_session::ClusterSessionRecord;
    type R = ClusterSessionRecord;
    let t0 = 1_800_000_000_000;
    let record = ClusterSessionRecord {
        session_id: id.to_vec(),
        principal_id: vec![who; 16],
        home_tenant_id: TENANT.to_vec(),
        cluster_id: vec![0x0c; 16],
        realm_id: vec![0x71; 16],
        provider_instance_id: vec![],
        provider_generation: 0,
        aal: 2,
        factors: 3,
        auth_time_ms: t0,
        principal_state_generation: generation,
        access_hash: vec![0xA5; 32],
        access_expires_at_ms: t0 + 15 * 60_000,
        refresh_hash: vec![0xB6; 32],
        refresh_seq: 0,
        prior_refresh: vec![],
        idle_expires_at_ms: t0 + 60 * 60_000,
        absolute_expires_at_ms: t0 + 12 * 3_600_000,
        state,
        revoke_reason: 0,
        restriction: 0,
        mapped_groups: vec![],
        commit_id: Vec::new(),
    };
    let key = session_key(id);
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: <R as Record>::DOMAIN,
        family: <R as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <R as Record>::SCHEMA_ID,
        schema_version: <R as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    m.insert(key, bytes);
}

/// The cp-005 E-11 Destination `d` with the SEAM-24 profile bytes `profile`.
#[must_use]
pub fn destination(d: [u8; 16], profile: Vec<u8>) -> Destination {
    Destination {
        dest_id: d.to_vec(),
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: "cp-005".into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/loopback/nvstx-bak/v1/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: profile,
    }
}

/// Destination `d`'s key in `s`.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn destination_key(s: &NamespaceScope, d: [u8; 16]) -> Vec<u8> {
    DestinationKey { dest_id: d }.encode_in(s).unwrap()
}

/// The policy `p` naming Destination `d` and repository `r`.
#[must_use]
pub fn policy(p: u8, d: [u8; 16], r: u8) -> BackupPolicy {
    BackupPolicy {
        policy_id: vec![p; 16],
        generation: 1,
        dest_id: d.to_vec(),
        egress_grant: vec![0x49; 16],
        repository_id: vec![r; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

/// Policy `p`'s key in `s`.
#[must_use]
pub fn policy_key(s: &NamespaceScope, p: u8) -> Vec<u8> {
    #[allow(clippy::unwrap_used)]
    BackupPolicyKey {
        policy: policy_id(p),
    }
    .encode_in(s)
    .unwrap()
}

/// Stores policy `p` (naming `d` and `r`) in `s`.
pub fn put_policy(m: &mut MemPolicyStore, s: &NamespaceScope, p: u8, d: [u8; 16], r: u8) {
    put(m, s, policy_key(s, p), &policy(p, d, r));
}

#[allow(clippy::unwrap_used)]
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
#[allow(clippy::unwrap_used)]
pub fn seed_bucket(m: &mut MemPolicyStore, s: &NamespaceScope, name: &str, id: u8, owner: u8) {
    let k = BucketNameKey {
        name: name.as_bytes().to_vec(),
    }
    .encode_in(s)
    .unwrap();
    put(
        m,
        s,
        k,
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
            bucket_policy_generation: BUCKET_GEN,
            state: BucketState::Active as i32,
            context: bucket_ctx(id).to_cbe_vec(),
            provider_attachment: Vec::new(),
            folders_ever: false,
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
            policy_generation: BUCKET_GEN,
        },
    );
}

/// The full world: both namespaces' stripes, buckets, Destinations and policies (A's and B's Destinations carry
/// `profile_a` and `profile_b`), the tenant row (root [`OWNER`]) and the root's and [`OTHER`]'s Principal rows.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn store(profile_a: Vec<u8>, profile_b: Vec<u8>) -> MemPolicyStore {
    let mut m = MemPolicyStore::default();
    for s in [ns_a(), ns_b()] {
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
                    policy_generation: NS_GEN,
                },
            );
        }
    }
    seed_bucket(&mut m, &ns_a(), BUCKET_NAME, BUCKET, OWNER);
    seed_bucket(&mut m, &ns_b(), BUCKET_NAME, BUCKET_B, OWNER);
    put(
        &mut m,
        &ns_a(),
        destination_key(&ns_a(), DEST),
        &destination(DEST, profile_a),
    );
    put(
        &mut m,
        &ns_b(),
        destination_key(&ns_b(), DEST_B),
        &destination(DEST_B, profile_b),
    );
    put_policy(&mut m, &ns_a(), POLICY, DEST, REPOSITORY);
    put_policy(&mut m, &ns_b(), POLICY, DEST_B, REPOSITORY);
    tenant_row(&mut m, OWNER, TENANT_ACTIVE);
    principal_row(&mut m, OWNER, PRINCIPAL_ACTIVE, PSG);
    principal_row(&mut m, OTHER, PRINCIPAL_ACTIVE, PSG);
    m
}

/// (S3.9 slice 5) The key of the job request's source in A's bucket [`BUCKET`].
pub const JOB_KEY: &[u8] = b"src/a.txt";
/// (S3.9 slice 5) The versioned object version of [`JOB_KEY`] (seq 2, 5 bytes).
pub const JOB_GEN: u8 = 0x61;
/// (S3.9 slice 5) The delete marker of [`JOB_KEY`] (seq 3, the current version).
pub const JOB_MARKER: u8 = 0x62;
/// (S3.9 slice 5) The null object version of [`JOB_KEY`] (seq 1) when seeded.
pub const JOB_NULL: u8 = 0x63;

#[allow(clippy::unwrap_used)]
fn job_version(
    g: u8,
    seq: u64,
    public: nv_stx_metadata::records::publication::PublicVersionKind,
    kind: nv_stx_metadata::records::publication::EntryKind,
) -> nv_stx_metadata::records::publication::ObjectVersion {
    use nv_stx_metadata::records::publication::{EntryKind, ObjectVersion, Representation};
    let object = kind == EntryKind::Object;
    let payload: &[u8] = if object { b"hello" } else { b"" };
    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload);
    ObjectVersion {
        generation: vec![g; 16],
        version_seq: seq,
        public_version: public as i32,
        kind: kind as i32,
        commit_id: vec![0x98; 16],
        committed_at_ns: 1_762_000_000_123_456_789,
        logical_length: if object { 5 } else { 0 },
        etag: if object { b"\"s1\"".to_vec() } else { vec![] },
        representation: Some(Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        placement_generation: 9,
        owner_principal: vec![OWNER; 16],
        payload_sha256: if object {
            sha.as_ref().to_vec()
        } else {
            vec![]
        },
        inline_payload: payload.to_vec(),
        ..Default::default()
    }
}

/// (S3.9 slice 5) Seeds, under A's bucket [`BUCKET`] and [`JOB_KEY`]: the versioned object [`JOB_GEN`], the delete
/// marker [`JOB_MARKER`] (current) and, when `with_null`, the null object [`JOB_NULL`] the head names.
#[allow(clippy::unwrap_used)]
pub fn seed_job_source(m: &mut MemPolicyStore, with_null: bool) {
    use nv_stx_metadata::authority::{ObjectHeadKey, ObjectVersionKey};
    use nv_stx_metadata::records::publication::{
        EntryKind, HeadSummary, ObjectHead, PublicVersionKind,
    };
    let s = ns_a();
    let bucket = BucketId::from_bytes([BUCKET; 16]).unwrap();
    let key = nv_stx_types::name::ObjectKey::from_wire_bytes(JOB_KEY).unwrap();
    let at = |g: u8| {
        ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation: nv_stx_types::id::InternalGenerationId::from_bytes([g; 16]).unwrap(),
        }
        .encode_in(&s)
        .unwrap()
    };
    let mut rows = vec![
        (
            JOB_GEN,
            job_version(JOB_GEN, 2, PublicVersionKind::Versioned, EntryKind::Object),
        ),
        (
            JOB_MARKER,
            job_version(
                JOB_MARKER,
                3,
                PublicVersionKind::Versioned,
                EntryKind::DeleteMarker,
            ),
        ),
    ];
    if with_null {
        rows.push((
            JOB_NULL,
            job_version(JOB_NULL, 1, PublicVersionKind::Null, EntryKind::Object),
        ));
    }
    for (g, v) in rows {
        put(m, &s, at(g), &v);
    }
    let head = ObjectHead {
        current: vec![JOB_MARKER; 16],
        current_kind: EntryKind::DeleteMarker as i32,
        last_version_seq: 3,
        summary: Some(HeadSummary {
            logical_length: 0,
            etag: vec![],
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: 1,
        last_commit_id: vec![0x98; 16],
        null_version: if with_null {
            vec![JOB_NULL; 16]
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    put(
        m,
        &s,
        ObjectHeadKey { bucket, key }.encode_in(&s).unwrap(),
        &head,
    );
}

/// The namespace stand-in: owner-only (`Selection::None`), or the selected `provider`.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn stand_in(provider: Option<ProviderRef>) -> NamespaceAuthorityStandIn {
    NamespaceAuthorityStandIn {
        profile_id: NamespaceProfileId::from_bytes([0x60; 16]).unwrap(),
        profile_version: ProfileVersion::new(2).unwrap(),
        trust_class: TrustClass::TrustedInfrastructure,
        namespace_epoch: NamespaceEpoch::new(3).unwrap(),
        storage_format_version: NonZeroU16::new(1).unwrap(),
        authz_selection: provider.map_or(Selection::None, Selection::Selected),
        read_audit: ReadAudit::NotRequired,
        storage_provider_profile_generation: ProviderProfileGeneration::new(5).unwrap(),
    }
}

fn member() -> PrincipalFacts {
    #[allow(clippy::unwrap_used)]
    PrincipalFacts {
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(TenantId::from_bytes(TENANT).unwrap()),
        membership: MembershipFact::Active,
    }
}

/// The stand-ins: both namespaces with `stand_in(provider)`, [`OWNER`] and [`OTHER`] Active members of A (mirror
/// generation 4), and both tenant mirrors at 6 when `tenant_mirror` (none otherwise).
///
/// # Panics
/// Never for these parts.
#[must_use]
#[allow(clippy::unwrap_used)]
pub fn fixture(provider: Option<ProviderRef>, tenant_mirror: bool) -> LbAdapterFixture {
    LbAdapterFixture::for_test(FixtureParts {
        endpoints: vec![],
        assignments: vec![],
        credentials: vec![],
        now_ms: 1_762_560_000_000,
        ring_key: zeroize::Zeroizing::new([0x6B; 32]),
        principal_mirrors: vec![(ns_a(), principal(OWNER), 4), (ns_a(), principal(OTHER), 4)],
        principal_facts: vec![
            (ns_a(), principal(OWNER), member()),
            (ns_a(), principal(OTHER), member()),
        ],
        tenant_mirrors: if tenant_mirror {
            vec![(ns_a(), 6), (ns_b(), 6)]
        } else {
            vec![]
        },
        namespace_owners: vec![],
        namespace_authorities: vec![(ns_a(), stand_in(provider)), (ns_b(), stand_in(provider))],
        token_root: vec![(
            1,
            crate::token_seal::RingKeyState::Active,
            u64::MAX,
            zeroize::Zeroizing::new([0x7C; 32]),
        )],
        token_root_active: Some(1),
        cluster: ClusterId::from_bytes([0xC1; 16]).unwrap(),
        holders: vec![],
    })
    .unwrap()
}
