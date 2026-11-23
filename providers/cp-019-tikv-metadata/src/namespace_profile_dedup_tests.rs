//! S4.9 slice 1 (owner ruling of nv-stx, SEAM-02/SEAM-03, 22 November 2026): a namespace's dedup default, from the
//! forwarded update to the 0x03 BucketContext of a bucket created afterwards, over the in-memory double (never
//! integration evidence, INV-MD-46).
//!
//! - ALLOW: the forwarded body the independent encoder lays (`update-dedup-builtin.hex`, the bytes CP-023 forwards for
//!   the built-in CP-009 reference) writes 0xC0 field 3, and CreateBucket then carries the built-in selection in the
//!   new bucket's context; an update naming no dedup keeps it (SEAM-17 INV-MGT-20); an explicit none turns it off for
//!   buckets created afterwards and leaves the earlier bucket's captured selection as it was (S4.8 R1-R3 old-writer
//!   rule: a later profile never changes an existing bucket).
//! - DENY, nothing written: an unknown provider release (`EXT_PROVIDER_MISSING`), an unknown chunking version
//!   (`MD_VALUE_MALFORMED`, never defaulted), dedup together with compression or with encryption, named or kept from the
//!   stored profile (`ERR_UNSUPPORTED`); and at creation, a stored row selecting dedup with either (`ERR_UNSUPPORTED`).

use super::*;
use crate::namespace_profile::admit_dedup;
use nv_stx_metadata::records::namespace_security_profile::{
    CompressionDefaultBody, DEDUP_KIND_NONE, DedupDefaultBody, DefaultsUpdate,
    ENCRYPTION_KIND_NONE, decode_defaults_update,
};
use nv_stx_types::profile::{
    BUILTIN_CP009_CHUNKING, BUILTIN_CP009_PROVIDER, BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER,
    CodecSelection, DedupSelection, EncryptionMode,
};
use nv_stx_types::{ReprTag, Selection};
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

fn builtin() -> Selection<DedupSelection> {
    Selection::Selected(
        DedupSelection::new(BUILTIN_CP009_PROVIDER, BUILTIN_CP009_CHUNKING).unwrap(),
    )
}

fn lz4() -> Selection<CodecSelection> {
    Selection::Selected(CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap())
}

fn none_encryption() -> EncryptionDefaultBody {
    EncryptionDefaultBody {
        kind: ENCRYPTION_KIND_NONE,
        ..EncryptionDefaultBody::default()
    }
}

fn with_dedup(d: DedupDefaultBody) -> DefaultsUpdate {
    DefaultsUpdate {
        encryption: none_encryption(),
        compression: None,
        dedup: Some(d),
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
        &idem(fp, 0xD9),
        audit_of,
    ))
    .map(|u| u.version)
}

/// The stored context's deduplication of bucket `b` in namespace [`A`].
fn dedup_of(mem: &Mem, b: u8) -> Selection<DedupSelection> {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    let ctx = mem
        .get::<BucketRecord>(&s, &BucketRecordKey { bucket: bucket(b) })
        .unwrap()
        .record
        .bucket_context()
        .unwrap();
    assert_eq!(ctx.encryption.mode, nv_stx_types::EncryptionSummary::None);
    assert_eq!(ctx.compression, Selection::None);
    ctx.deduplication
}

/// Creates bucket `b` in namespace [`A`] and returns its stored context's deduplication.
fn create_and_read(mem: &Mem, b: u8, name: &[u8]) -> Selection<DedupSelection> {
    let s = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(mem, &create(&s, b, name, b))).unwrap();
    dedup_of(mem, b)
}

#[test]
fn s49_allow_the_builtin_default_reaches_the_new_buckets_context_and_a_patch_keeps_it() {
    let mem = owned();
    let s = grant_scope(A);
    // the body CP-023 forwards for the built-in reference, as the independent encoder lays it
    let update = decode_defaults_update(&fixture("update-dedup-builtin.hex")).unwrap();
    assert_eq!(upd_defaults(&mem, &s, 0, update).unwrap(), 1);
    let v1 = stored(&mem, A, 1).unwrap();
    assert_eq!(v1.dedup_default().unwrap(), builtin());
    assert_eq!(v1.compression_default().unwrap(), Selection::None);
    assert_eq!(create_and_read(&mem, 0x40, b"backups"), builtin());
    // an encryption-only update (the form before either field) keeps the stored dedup (SEAM-17 INV-MGT-20)
    assert_eq!(upd(&mem, &s, 1, none_encryption()).unwrap(), 2);
    assert_eq!(
        stored(&mem, A, 2).unwrap().dedup_default().unwrap(),
        builtin()
    );
    assert_eq!(create_and_read(&mem, 0x41, b"images"), builtin());
    // an explicit none turns it off for buckets created afterwards; the earlier buckets keep their captured selection
    let off = DedupDefaultBody {
        kind: DEDUP_KIND_NONE,
        ..DedupDefaultBody::default()
    };
    assert_eq!(upd_defaults(&mem, &s, 2, with_dedup(off)).unwrap(), 3);
    assert_eq!(create_and_read(&mem, 0x42, b"plain"), Selection::None);
    assert_eq!(dedup_of(&mem, 0x40), builtin());
    assert_eq!(dedup_of(&mem, 0x41), builtin());
}

#[test]
fn s49_deny_an_uninstalled_provider_or_unknown_chunking_writes_nothing() {
    let builtin_body = || DedupDefaultBody::of(&builtin());
    let mut unknown = builtin_body();
    unknown.provider.as_mut().unwrap().release = vec![0x41; 16];
    let mut v2 = builtin_body();
    v2.chunking_version = 2;
    let mut raw = builtin_body();
    raw.chunking_code = 0x0301;
    let cases = [
        (
            "an unknown provider release",
            with_dedup(unknown),
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        (
            "fixed-size version 2",
            with_dedup(v2),
            md::MD_VALUE_MALFORMED,
        ),
        (
            "raw-framing as a chunking",
            with_dedup(raw),
            md::MD_VALUE_MALFORMED,
        ),
    ];
    for (why, defaults, want) in cases {
        let mem = owned();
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
fn s49_admit_dedup_allows_none_and_the_builtin_only() {
    admit_dedup(&Selection::None).unwrap();
    admit_dedup(&builtin()).unwrap();
    // DENY: the built-in release with a chunking version it does not apply (DedupSelection admits the code only)
    let other = DedupSelection::new(
        BUILTIN_CP009_PROVIDER,
        ReprTag {
            code: BUILTIN_CP009_CHUNKING.code,
            version: 2,
        },
    )
    .unwrap();
    assert_eq!(
        code(admit_dedup(&Selection::Selected(other))),
        err::ERR_UNSUPPORTED
    );
    // DENY: the built-in CP-010 release named as a dedup provider
    let foreign = DedupSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP009_CHUNKING).unwrap();
    assert_eq!(
        code(admit_dedup(&Selection::Selected(foreign))),
        nv_stx_errors::ext::EXT_PROVIDER_MISSING
    );
}

#[test]
fn s49_deny_dedup_with_compression_or_encryption_at_profile_write() {
    let dedup = || DedupDefaultBody::of(&builtin());
    let compression = || CompressionDefaultBody::of(&lz4());
    let named_both = DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(compression()),
        dedup: Some(dedup()),
    };
    let mut with_encryption = with_dedup(dedup());
    with_encryption.encryption = selected();
    for (why, defaults) in [
        ("dedup with compression", named_both),
        ("dedup with encryption", with_encryption),
    ] {
        let mem = owned();
        // (S4.10b2-2) the selected encryption default's security domain is registered, so the combination is what is
        // refused, never a missing registration
        registered(&mem, A);
        let before = mem.snapshot();
        assert_eq!(
            code(upd_defaults(&mem, &grant_scope(A), 0, defaults)),
            err::ERR_UNSUPPORTED,
            "{why}"
        );
        assert_eq!(mem.snapshot(), before, "{why}: a refused update wrote rows");
    }
    // a kept default counts as much as a named one: a stored compression default refuses a dedup named later, and a
    // stored dedup default refuses a compression named later; nothing is written either time
    let mem = owned();
    let s = grant_scope(A);
    let only_compression = DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(compression()),
        dedup: None,
    };
    assert_eq!(upd_defaults(&mem, &s, 0, only_compression).unwrap(), 1);
    let before = mem.snapshot();
    assert_eq!(
        code(upd_defaults(&mem, &s, 1, with_dedup(dedup()))),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(mem.snapshot(), before, "a refused update wrote rows");
    let mem = owned();
    assert_eq!(upd_defaults(&mem, &s, 0, with_dedup(dedup())).unwrap(), 1);
    let before = mem.snapshot();
    let compression_later = DefaultsUpdate {
        encryption: none_encryption(),
        compression: Some(compression()),
        dedup: None,
    };
    assert_eq!(
        code(upd_defaults(&mem, &s, 1, compression_later)),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(mem.snapshot(), before, "a refused update wrote rows");
}

#[test]
fn s49_a_new_buckets_dedup_comes_from_the_profile_and_never_rides_with_compression_or_encryption() {
    // no profile, or one written before field 3: none
    assert_eq!(
        dedup_for_new_bucket(None, &Selection::None, &EncryptionMode::None).unwrap(),
        Selection::None
    );
    let pre_field = NamespaceSecurityProfile::initial_none();
    assert_eq!(
        dedup_for_new_bucket(Some(&pre_field), &Selection::None, &EncryptionMode::None).unwrap(),
        Selection::None
    );
    let deduped =
        NamespaceSecurityProfile::initial_none().with_dedup(Some(DedupDefaultBody::of(&builtin())));
    assert_eq!(
        dedup_for_new_bucket(Some(&deduped), &Selection::None, &EncryptionMode::None).unwrap(),
        builtin()
    );
    // a profile whose dedup is none never refuses a compressed bucket
    assert_eq!(
        dedup_for_new_bucket(Some(&pre_field), &lz4(), &EncryptionMode::None).unwrap(),
        Selection::None
    );
    // DENY: rows no writer above can store refuse the create before anything is written
    assert_eq!(
        code(dedup_for_new_bucket(
            Some(&deduped),
            &lz4(),
            &EncryptionMode::None
        )),
        err::ERR_UNSUPPORTED
    );
    let both = NamespaceSecurityProfile::new(1, Some(selected()), MetadataValueProtection::None)
        .with_dedup(Some(DedupDefaultBody::of(&builtin())));
    let (EncryptionDefault::Selected(p), _) = both.encryption_default().unwrap() else {
        panic!("the selected default decoded as none")
    };
    assert_eq!(
        code(dedup_for_new_bucket(
            Some(&both),
            &Selection::None,
            &EncryptionMode::Encrypted(p)
        )),
        err::ERR_UNSUPPORTED
    );
}
