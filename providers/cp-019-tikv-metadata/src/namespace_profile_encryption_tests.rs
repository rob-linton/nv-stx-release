//! S4.10b: a namespace's selected encryption default, from the forwarded update to the BucketEncryptionProfile `0xC1`
//! row of a bucket created afterwards, over the in-memory double (never integration evidence, INV-MD-46).
//!
//! - ALLOW: the forwarded body the independent encoder lays (`update-encryption-builtin-cp011.hex`, the bytes CP-023
//!   forwards for the built-in CP-011 release, AES-256-GCM v1, no settings, security domain `0x0C..`) is written as the
//!   namespace's next version, and CreateBucket then writes an encrypted `0xC1` row with exactly that profile, in that
//!   domain, and an encrypted context.
//! - DENY, nothing written: another provider release or digest (`EXT_PROVIDER_MISSING`), the built-in release with
//!   settings or another settings digest (`ERR_UNSUPPORTED`), no security domain (`MD_VALUE_MALFORMED`).
//! - The built-in settings digest is the SHA-256 of the empty settings' DM-CBE bytes, recomputed here with aws-lc-rs
//!   over the DM-CBE writer's own bytes.

use super::*;
use nv_stx_metadata::records::namespace_security_profile::decode_defaults_update;
use nv_stx_types::EncryptionSummary;
use nv_stx_types::profile::{
    BUILTIN_CP011_PROVIDER, BUILTIN_CP011_SETTINGS_DIGEST, BucketEncryptionProfile,
    EncryptionDefault, EncryptionMode,
};
use std::path::PathBuf;

/// The security domain the fixture names.
const SD: [u8; 16] = [0x0C; 16];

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

fn forwarded() -> EncryptionDefaultBody {
    let d = decode_defaults_update(&fixture("update-encryption-builtin-cp011.hex")).unwrap();
    assert!(d.compression.is_none(), "an encryption-only update");
    d.encryption
}

#[test]
fn s410b_the_builtin_settings_digest_is_the_sha256_of_the_empty_settings() {
    let mut w = nv_stx_types::canon::Writer::new();
    w.bytes16(&[]).unwrap();
    let cbe = w.into_bytes();
    assert_eq!(cbe, [0, 0]);
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cbe);
    assert_eq!(d.as_ref(), BUILTIN_CP011_SETTINGS_DIGEST.as_slice());
}

/// ALLOW: the forwarded built-in default is stored, and a bucket created afterwards in that namespace writes an
/// encrypted `0xC1` row in the default's security domain.
#[test]
fn s410b_allow_a_selected_cp011_default_makes_new_buckets_encrypted_in_its_domain() {
    let mem = owned();
    let s = grant_scope(A);
    assert_eq!(upd(&mem, &s, 0, forwarded()).unwrap(), 1);
    let v1 = stored(&mem, A, 1).unwrap();
    let (EncryptionDefault::Selected(want), Some(sd)) = v1.encryption_default().unwrap() else {
        panic!("the stored default is not selected with a domain")
    };
    assert_eq!(want.provider, BUILTIN_CP011_PROVIDER);
    assert_eq!(sd.as_bytes(), &SD);
    let cs = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&cs, 0x30, b"photos", 0x50))).unwrap();
    let p = mem
        .get::<BucketEncryptionProfile>(
            &cs,
            &BucketEncryptionProfileKey {
                bucket: bucket(0x30),
            },
        )
        .expect("the 0xC1 row")
        .record;
    assert_eq!(*p.mode(), EncryptionMode::Encrypted(want));
    assert_eq!(p.security_domain().as_bytes(), &SD);
    assert_eq!(p.created_with().0.get(), 1);
    let ctx = mem
        .get::<BucketRecord>(
            &cs,
            &BucketRecordKey {
                bucket: bucket(0x30),
            },
        )
        .unwrap()
        .record
        .bucket_context()
        .unwrap();
    assert!(
        matches!(ctx.encryption.mode, EncryptionSummary::Encrypted { .. }),
        "{:?}",
        ctx.encryption.mode
    );
    assert_eq!(ctx.encryption, p.summary());
}

/// DENY: each refused default writes nothing (no version, audit row or idempotency record).
#[test]
fn s410b_deny_another_provider_settings_or_no_domain_writes_nothing() {
    let mut other_release = forwarded();
    other_release.provider.as_mut().unwrap().release = vec![0x41; 16];
    let mut other_digest = forwarded();
    other_digest.provider.as_mut().unwrap().release_digest = vec![0xD7; 32];
    let mut settings = forwarded();
    settings.settings = vec![0xA0];
    let mut digest = forwarded();
    digest.settings_digest = vec![0x5E; 32];
    let mut no_domain = forwarded();
    no_domain.security_domain_id = Vec::new();
    let mut zero_domain = forwarded();
    zero_domain.security_domain_id = vec![0; 16];
    let cases = [
        (
            "another release",
            other_release,
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        (
            "another release digest",
            other_digest,
            nv_stx_errors::ext::EXT_PROVIDER_MISSING,
        ),
        ("settings", settings, err::ERR_UNSUPPORTED),
        ("another settings digest", digest, err::ERR_UNSUPPORTED),
        ("no security domain", no_domain, md::MD_VALUE_MALFORMED),
        (
            "a zero security domain",
            zero_domain,
            md::MD_VALUE_MALFORMED,
        ),
    ];
    for (why, body, want) in cases {
        let mem = owned();
        let before = mem.snapshot();
        assert_eq!(code(upd(&mem, &grant_scope(A), 0, body)), want, "{why}");
        assert_eq!(mem.snapshot(), before, "{why}: a refused update wrote rows");
    }
}

/// DENY at the check itself: a payload suite the record admits (the third-party range) but the built-in release does
/// not seal is refused; `none` is always admitted.
#[test]
fn s410b_admit_encryption_refuses_another_suite_of_the_builtin_release() {
    use crate::namespace_profile::admit_encryption;
    assert!(admit_encryption(&EncryptionDefault::None).is_ok());
    let (EncryptionDefault::Selected(mut p), _) = forwarded().selection().unwrap() else {
        panic!("the fixture is selected")
    };
    assert!(admit_encryption(&EncryptionDefault::Selected(p.clone())).is_ok());
    p.suite = nv_stx_types::PayloadSuite::new(nv_stx_types::repr::ReprTag {
        code: 0x0280,
        version: 1,
    })
    .unwrap();
    assert_eq!(
        code(admit_encryption(&EncryptionDefault::Selected(p))),
        err::ERR_UNSUPPORTED
    );
}
