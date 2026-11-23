//! S4.8 task 3 slice B (owner rulings R1-R3, 19 November 2026): a namespace's compression default, from the forwarded
//! update to the 0x03 BucketContext of a bucket created afterwards, over the in-memory double (never integration
//! evidence, INV-MD-46).
//!
//! - ALLOW: the forwarded body the independent encoder lays (`update-compression-builtin.hex`, the bytes CP-023
//!   forwards for the built-in reference) writes 0xC0 field 2, and CreateBucket then carries the built-in selection in
//!   the new bucket's context; an update naming no compression keeps it (SEAM-17 INV-MGT-20); an explicit none turns it
//!   off for buckets created afterwards and leaves the earlier bucket's context as it was.
//! - DENY, nothing written: an unknown provider release (`EXT_PROVIDER_MISSING`), the built-in release with another
//!   codec (`ERR_UNSUPPORTED`), compression together with encryption (`ERR_UNSUPPORTED`); and at creation, a stored row
//!   selecting both (`ERR_UNSUPPORTED`), a pre-field row reading as none.

use super::*;
use nv_stx_metadata::records::namespace_security_profile::{
    COMPRESSION_KIND_NONE, CompressionDefaultBody, DefaultsUpdate, ENCRYPTION_KIND_NONE,
    decode_defaults_update,
};
use nv_stx_types::Selection;
use nv_stx_types::profile::{
    BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER, CodecSelection, EncryptionMode,
};
use std::path::PathBuf;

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

fn builtin() -> Selection<CodecSelection> {
    Selection::Selected(CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap())
}

fn none_encryption() -> EncryptionDefaultBody {
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    }
}

fn with_compression(c: CompressionDefaultBody) -> DefaultsUpdate {
    DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(c),
        dedup: None,
    }
}

/// One update of `defaults` under a fresh key: the version written.
fn upd_defaults(
    mem: &Mem,
    s: &MetadataScope,
    if_match: u64,
    defaults: DefaultsUpdate,
) -> Result<u64, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    block_on(update_namespace_profile(
        mem,
        s,
        if_match,
        defaults,
        ProtectionRequest::Keep,
        &idem(fp, 0xD1),
        audit_of,
    ))
    .map(|u| u.version)
}

/// Creates bucket `b` in namespace [`A`] and returns its stored context's compression.
fn create_and_read(mem: &Mem, b: u8, name: &[u8]) -> Selection<CodecSelection> {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(mem, &create(&s, b, name, b))).unwrap();
    let ctx = mem
        .get::<BucketRecord>(&s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
        .bucket_context()
        .unwrap();
    assert_eq!(ctx.encryption.mode, nv_stx_types::EncryptionSummary::None);
    ctx.compression
}

#[test]
fn s48_allow_the_builtin_default_reaches_the_new_buckets_context_and_a_patch_keeps_it() {
    let mem = owned();
    let s = grant_scope(A);
    // the body CP-023 forwards for the built-in reference, as the independent encoder lays it
    let update = decode_defaults_update(&fixture("update-compression-builtin.hex")).unwrap();
    assert_eq!(upd_defaults(&mem, &s, 0, update).unwrap(), 1);
    let v1 = stored(&mem, A, 1).unwrap();
    assert_eq!(v1.compression_default().unwrap(), builtin());
    assert_eq!(create_and_read(&mem, 0x30, b"photos"), builtin());
    // an encryption-only update (the form before the field) keeps the stored compression (SEAM-17 INV-MGT-20)
    assert_eq!(upd(&mem, &s, 1, none_encryption()).unwrap(), 2);
    assert_eq!(
        stored(&mem, A, 2).unwrap().compression_default().unwrap(),
        builtin()
    );
    assert_eq!(create_and_read(&mem, 0x31, b"videos"), builtin());
    // an explicit none turns it off for buckets created afterwards; the earlier buckets keep their context
    let off = CompressionDefaultBody {
        kind: COMPRESSION_KIND_NONE,
        ..CompressionDefaultBody::default()
    };
    assert_eq!(upd_defaults(&mem, &s, 2, with_compression(off)).unwrap(), 3);
    assert_eq!(create_and_read(&mem, 0x32, b"plain"), Selection::None);
    let s_b = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let first = mem
        .get::<BucketRecord>(
            &s_b,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap()
        .record
        .bucket_context()
        .unwrap();
    assert_eq!(first.compression, builtin());
}

#[test]
fn s48_deny_an_uninstalled_provider_another_codec_or_encryption_writes_nothing() {
    let builtin_body = || CompressionDefaultBody::of(&builtin());
    let mut unknown = builtin_body();
    unknown.provider.as_mut().unwrap().release = vec![0x41; 16];
    let mut block = builtin_body();
    block.codec_version = 1;
    let mut both = with_compression(builtin_body());
    both.encryption = selected();
    let cases = [
        (
            "an unknown provider release",
            with_compression(unknown),
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        (
            "the built-in release with lz4 block",
            with_compression(block),
            err::ERR_UNSUPPORTED,
        ),
        ("compression with encryption", both, err::ERR_UNSUPPORTED),
    ];
    for (why, defaults, want) in cases {
        let mem = owned();
        // (S4.10b2-2) the selected encryption default's security domain is registered, so the combination is what is
        // refused, never a missing registration
        registered(&mem, A);
        let before = mem.snapshot();
        assert_eq!(
            code(upd_defaults(&mem, &grant_scope(A), 0, defaults)),
            want,
            "{why}"
        );
        assert_eq!(mem.snapshot(), before, "{why}: a refused update wrote rows");
    }
}

#[test]
fn s48_a_new_buckets_compression_comes_from_the_profile_and_never_rides_with_encryption() {
    // no profile, or one written before field 2: none
    assert_eq!(
        compression_for_new_bucket(None, &EncryptionMode::None).unwrap(),
        Selection::None
    );
    let pre_field = NamespaceSecurityProfile::initial_none();
    assert_eq!(
        compression_for_new_bucket(Some(&pre_field), &EncryptionMode::None).unwrap(),
        Selection::None
    );
    let compressed = NamespaceSecurityProfile::initial_none()
        .with_compression(Some(CompressionDefaultBody::of(&builtin())));
    assert_eq!(
        compression_for_new_bucket(Some(&compressed), &EncryptionMode::None).unwrap(),
        builtin()
    );
    // DENY: a stored row selecting both (one no writer above can store) refuses the create before anything is written
    let both = NamespaceSecurityProfile::new(1, Some(selected()), MetadataValueProtection::None)
        .with_compression(Some(CompressionDefaultBody::of(&builtin())));
    let (EncryptionDefault::Selected(p), _) = both.encryption_default().unwrap() else {
        panic!("the selected default decoded as none")
    };
    assert_eq!(
        code(compression_for_new_bucket(
            Some(&both),
            &EncryptionMode::Encrypted(p)
        )),
        err::ERR_UNSUPPORTED
    );
}
