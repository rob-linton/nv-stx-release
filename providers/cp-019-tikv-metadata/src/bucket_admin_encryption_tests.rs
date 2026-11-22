//! KMS slice 2e: CreateBucket takes its namespace's default encryption from NamespaceSecurityProfile `0xC0` (SEAM-07
//! OD-S3-28 (a), XO ruling (B)). ALLOW: a selected default creates an encrypted bucket in the namespace's security
//! domain; none or no profile keeps today's explicit `none`. DENY (fail closed, nv-stx5 condition 3): a present row that
//! is corrupt, of another namespace, under another version's key, or of a refused suite or kind fails the create and
//! writes nothing, never an unencrypted bucket.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use nv_stx_metadata::records::namespace_security_profile::{
    ENCRYPTION_KIND_SELECTED, EncryptionDefaultBody, KeyAuthorityRefBody, ProfileRefBody,
    ProviderRefBody,
};
use nv_stx_types::EncryptionSummary;
use std::path::PathBuf;

const SD_X: [u8; 16] = [0x0C; 16];
const SD_Y: [u8; 16] = [0x0D; 16];

fn selected(sd: [u8; 16]) -> EncryptionDefaultBody {
    let pr = |id: &str| {
        Some(ProfileRefBody {
            id: id.to_string(),
            version: 1,
        })
    };
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_SELECTED,
        provider: Some(ProviderRefBody {
            package: vec![0x40; 16],
            release: vec![0x41; 16],
            release_digest: vec![0xD7; 32],
        }),
        suite_code: 0x0202,
        suite_version: 1,
        settings: vec![0xA0],
        settings_digest: vec![0x5E; 32],
        key_authority: Some(KeyAuthorityRefBody {
            authority: vec![0x62; 16],
            custody: pr("kms-custody-dedicated-dpu"),
            transport: pr("hybrid-kms-tls"),
        }),
        security_domain_id: sd.to_vec(),
    }
}

/// Stores `body` (raw bytes, unchecked) as the `0xC0` row of `key_version` in `s`'s keyspace, stamped for namespace
/// `stamp_ns`, as a real row would be (so the deny cases reach CP-019's reader, not the writer's checks).
fn put_raw(mem: &Mem, s: &MetadataScope, key_version: u64, body: &[u8], stamp_ns: u8) {
    let key = NamespaceSecurityProfileKey {
        profile_version: key_version,
    }
    .encode(s)
    .unwrap();
    let header = ValueHeader {
        domain: <NamespaceSecurityProfile as Record>::DOMAIN,
        family: <NamespaceSecurityProfile as Record>::FAMILY,
        protection: ValueProtection::None,
        schema_id: <NamespaceSecurityProfile as Record>::SCHEMA_ID,
        schema_version: <NamespaceSecurityProfile as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: [stamp_ns; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, body).unwrap();
    mem.rows.lock().unwrap().insert(key, bytes);
}

fn encoded(p: &NamespaceSecurityProfile) -> Vec<u8> {
    let mut out = Vec::new();
    p.encode_body(&mut out).unwrap();
    out
}

fn put(mem: &Mem, s: &MetadataScope, p: &NamespaceSecurityProfile) {
    put_raw(mem, s, p.profile_version, &encoded(p), A);
}

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/namespace-security-profile-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn context_of(mem: &Mem, s: &MetadataScope, b: u8) -> nv_stx_types::BucketContext {
    mem.get::<BucketRecord>(s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
        .bucket_context()
        .unwrap()
}

fn create_photos(mem: &Mem, s: &MetadataScope) -> Result<CommitOutcome, MdError> {
    block_on(create_bucket(mem, &create(s, 0x30, b"photos", 0x50)))
}

/// DENY helper: the create fails with `want` and writes nothing (the stored profile rows are all that is there).
fn refused_with_nothing_written(mem: &Mem, s: &MetadataScope, want: ErrorCode) {
    let before = mem.snapshot();
    assert_eq!(code(create_photos(mem, s)), want);
    assert_eq!(mem.snapshot(), before, "a refused create wrote rows");
}

fn selected_at(v: u64, sd: [u8; 16]) -> NamespaceSecurityProfile {
    NamespaceSecurityProfile::new(
        v,
        Some(selected(sd)),
        nv_stx_types::profile::MetadataValueProtection::None,
    )
}

#[test]
fn allow_a_selected_default_creates_an_encrypted_bucket_in_the_namespaces_domain() {
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    put(&mem, &s, &NamespaceSecurityProfile::initial_none());
    put(&mem, &s, &selected_at(2, SD_X));
    create_photos(&mem, &s).unwrap();
    let ctx = context_of(&mem, &s, 0x30);
    assert!(
        matches!(ctx.encryption.mode, EncryptionSummary::Encrypted { .. }),
        "{:?}",
        ctx.encryption.mode
    );
    // the bucket joins exactly the record's security domain, never storage's stand-in (0x41)
    assert_eq!(ctx.encryption.security_domain.as_bytes(), &SD_X);
    // the BEP id is still the storage-minted one (the KMS creates its projection at first lease, 2c)
    assert_eq!(ctx.encryption.id.as_bytes(), &[0x40; 16]);
}

#[test]
fn allow_another_security_domain_gives_another_bucket_context() {
    let ctx = |sd| {
        let mem = Mem::default();
        let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
        put(&mem, &s, &selected_at(1, sd));
        create_photos(&mem, &s).unwrap();
        context_of(&mem, &s, 0x30)
    };
    let (x, y) = (ctx(SD_X), ctx(SD_Y));
    assert_eq!(y.encryption.security_domain.as_bytes(), &SD_Y);
    assert_ne!(x.encryption, y.encryption);
}

#[test]
fn allow_no_profile_or_a_none_default_keeps_explicit_none() {
    // no 0xC0 row at all (a bed namespace seeded before 2e): none, never an error
    let mem = Mem::default();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    create_photos(&mem, &s).unwrap();
    let ctx = context_of(&mem, &s, 0x30);
    assert_eq!(ctx.encryption.mode, EncryptionSummary::None);
    assert_eq!(ctx.encryption.security_domain.as_bytes(), &[0x41; 16]);
    // the highest version wins: selected at v1, none at v2 is none
    let mem = Mem::default();
    put(&mem, &s, &selected_at(1, SD_X));
    put(
        &mem,
        &s,
        &NamespaceSecurityProfile::new(
            2,
            None,
            nv_stx_types::profile::MetadataValueProtection::None,
        ),
    );
    create_photos(&mem, &s).unwrap();
    let mode = context_of(&mem, &s, 0x30).encryption.mode;
    assert_eq!(mode, EncryptionSummary::None);
}

#[test]
fn allow_another_namespaces_profile_is_not_read() {
    // namespace B's selected default never reaches a create in namespace A (the read is A's own 0xC0 range)
    let mem = Mem::default();
    let sb = scope(B, OWNER, Some(OP_CREATE_BUCKET));
    put_raw(&mem, &sb, 1, &encoded(&selected_at(1, SD_X)), B);
    let sa = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    create_photos(&mem, &sa).unwrap();
    let mode = context_of(&mem, &sa, 0x30).encryption.mode;
    assert_eq!(mode, EncryptionSummary::None);
}

#[test]
fn deny_a_corrupt_profile_fails_the_create_closed() {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let mem = Mem::default();
    put_raw(&mem, &s, 1, &[0xFF, 0xFF, 0xFF], A);
    refused_with_nothing_written(&mem, &s, md::MD_VALUE_MALFORMED);
}

#[test]
fn deny_a_refused_suite_or_kind_fails_the_create_closed() {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    // the golden selected body with its suite patched from 0x0202 (varint 82 04) to 0x0201 `none` (81 04)
    let mut none_suite = fixture("selected-v2.hex");
    let at = none_suite
        .windows(3)
        .position(|w| w == [0x18, 0x82, 0x04])
        .unwrap();
    none_suite[at + 1] = 0x81;
    let mem = Mem::default();
    put_raw(&mem, &s, 2, &none_suite, A);
    refused_with_nothing_written(&mem, &s, md::MD_VALUE_MALFORMED);
    // an encryption message with kind 0 (unset): v1, defaults { encryption { } }
    let mem = Mem::default();
    put_raw(&mem, &s, 1, &[0x18, 0x01, 0x62, 0x02, 0x0A, 0x00], A);
    refused_with_nothing_written(&mem, &s, md::MD_VALUE_MALFORMED);
}

#[test]
fn deny_a_profile_under_another_versions_key_fails_the_create_closed() {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let mem = Mem::default();
    // a valid version-2 body stored under key version 3
    put_raw(&mem, &s, 3, &encoded(&selected_at(2, SD_X)), A);
    refused_with_nothing_written(&mem, &s, md::MD_VALUE_MALFORMED);
}

#[test]
fn deny_a_row_stamped_for_another_namespace_fails_the_create_closed() {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let mem = Mem::default();
    // in A's keyspace but stamped for B (a foreign SD smuggled into A's range): refused, never read as A's default.
    // The writer refuses such a value (encode_value's owner check), so the row is written stamped for A and its
    // owner_namespace bytes are then rewritten in place, as a corrupted or replayed store row would carry them
    put(&mem, &s, &selected_at(1, SD_Y));
    {
        let mut rows = mem.rows.lock().unwrap();
        let v = rows.values_mut().next().unwrap();
        let at = v.windows(16).position(|w| w == [A; 16]).unwrap();
        v[at..at + 16].copy_from_slice(&[B; 16]);
    }
    let before = mem.snapshot();
    assert!(
        create_photos(&mem, &s).is_err(),
        "a foreign-stamped profile was read"
    );
    assert_eq!(mem.snapshot(), before);
}

fn profile_of(mem: &Mem, s: &MetadataScope, b: u8) -> Option<BucketEncryptionProfile> {
    mem.get::<BucketEncryptionProfile>(s, &BucketEncryptionProfileKey { bucket: bucket(b) })
        .map(|v| v.record)
}

/// (S4.10a) PRESERVE, through the real `ScopeGate`: a create under no `0xC0` row writes the BucketEncryptionProfile
/// `0xC1` row with explicit mode `none`: the ID the BucketRecord and the catalog entry name, the scope's namespace, the
/// bucket, storage's stand-in domain, created under profile version 1 (the namespace's implicit `none`) and the
/// context's policy generation; the record's encryption summary is the row's projection.
#[test]
fn s410a_a_create_without_a_namespace_profile_writes_a_none_encryption_profile_row() {
    let mem = Mem::gated();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    create_photos(&mem, &s).unwrap();
    let p = profile_of(&mem, &s, 0x30).expect("the 0xC1 row");
    let rec = mem
        .get::<BucketRecord>(
            &s,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap()
        .record;
    let entry = mem
        .get::<BucketNameEntry>(
            &s,
            &BucketNameKey {
                name: b"photos".to_vec(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        p.id().as_bytes().as_slice(),
        rec.encryption_profile.as_slice()
    );
    assert_eq!(rec.encryption_profile, entry.encryption_profile);
    assert_eq!(*p.mode(), EncryptionMode::None);
    assert_eq!(p.bucket(), bucket(0x30));
    assert_eq!(p.owner().tenant, s.tenant_id().unwrap());
    assert_eq!(p.owner().namespace.as_bytes(), &[A; 16]);
    assert_eq!(p.security_domain().as_bytes(), &[0x41; 16]);
    assert_eq!(p.created_with().0.get(), 1);
    assert_eq!(p.created_with().1, s.policy_generation());
    assert_eq!(context_of(&mem, &s, 0x30).encryption, p.summary());
}

/// (S4.10a) PRESERVE, through the real `ScopeGate`: a create under a selected namespace default writes an encrypted
/// `0xC1` row: exactly the default's profile, in the namespace's security domain, created under the profile's version.
#[test]
fn s410a_a_create_under_a_selected_default_writes_an_encrypted_profile_row() {
    let mem = Mem::gated();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    put(&mem, &s, &NamespaceSecurityProfile::initial_none());
    put(&mem, &s, &selected_at(2, SD_X));
    create_photos(&mem, &s).unwrap();
    let p = profile_of(&mem, &s, 0x30).expect("the 0xC1 row");
    let (default, _) = selected_at(2, SD_X).encryption_default().unwrap();
    let EncryptionDefault::Selected(want) = default else {
        panic!("the fixture default is selected")
    };
    assert_eq!(*p.mode(), EncryptionMode::Encrypted(want));
    assert_eq!(p.security_domain().as_bytes(), &SD_X);
    assert_eq!(p.created_with().0.get(), 2);
    assert_eq!(p.id().as_bytes(), &[0x40; 16]);
    assert_eq!(context_of(&mem, &s, 0x30).encryption, p.summary());
}

/// (S4.10a) DENY: a second create with the same bucket ID (another name) conflicts and writes nothing: the `0xC1` row,
/// like the record, is insert-if-absent, never overwritten.
#[test]
fn s410a_a_second_create_with_the_same_bucket_id_writes_nothing() {
    let mem = Mem::gated();
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    create_photos(&mem, &s).unwrap();
    let before = mem.snapshot();
    let again = block_on(create_bucket(&mem, &create(&s, 0x30, b"videos", 0x51)));
    assert_eq!(code(again), md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), before, "a conflicting create wrote rows");
}

// the only namespace-creation path on main is the bed seed (`bed-config-source`)
#[cfg(feature = "bed-config-source")]
#[test]
fn the_namespace_creation_row_is_version_1_explicit_none() {
    let ns = nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([A; 16]).unwrap(),
    };
    let (k, v) = crate::bed_source::namespace_profile_v1_row(&ns).unwrap();
    let got = crate::authority::decode_record::<NamespaceSecurityProfile>(&k, &v).unwrap();
    assert_eq!(got.record, NamespaceSecurityProfile::initial_none());
    // S4.15 MV-b: the creation row carries metadata-value protection none explicitly (0x01), never absent
    assert_eq!(got.record.metadata_value_protection, Some(0x01));
    assert_eq!(
        got.record.encryption_default().unwrap(),
        (EncryptionDefault::None, None)
    );
    // and a create after it is explicit none
    let mem = Mem::default();
    mem.rows.lock().unwrap().insert(k, v);
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    create_photos(&mem, &s).unwrap();
    let mode = context_of(&mem, &s, 0x30).encryption.mode;
    assert_eq!(mode, EncryptionSummary::None);
}
