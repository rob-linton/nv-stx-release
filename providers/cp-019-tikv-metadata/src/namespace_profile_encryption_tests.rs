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
/// encrypted `0xC1` row in the default's security domain. (S4.10b2-2) Its security domain is registered first through
/// the real b2-1 writer, with the key authority the forward names (the equal case of the binding).
#[test]
fn s410b_allow_a_selected_cp011_default_makes_new_buckets_encrypted_in_its_domain() {
    let mem = owned();
    registered(&mem, A);
    let s = grant_scope(A);
    assert_eq!(upd(&mem, &s, 0, forwarded()).unwrap(), 1);
    let v1 = stored(&mem, A, 1).unwrap();
    let (EncryptionDefault::Selected(want), Some(sd)) = v1.encryption_default().unwrap() else {
        panic!("the stored default is not selected with a domain")
    };
    assert_eq!(want.provider, BUILTIN_CP011_PROVIDER);
    assert_eq!(want.key_authority, selected_authority());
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

/// DENY: each refused default writes nothing (no version, audit row or idempotency record). (S4.10b2-2) Each namespace
/// has the default's registration, so every refusal is the admission's own, never a missing registration.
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
        registered(&mem, A);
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

/// (S4.10b2-2) A key authority other than [`selected_authority`] (`0x63..`, another custody), so a filled default
/// shows which source it came from.
fn other_authority() -> nv_stx_types::profile::KeyAuthorityRef {
    let mut k = selected_authority();
    k.authority = nv_stx_types::id::KeyAuthorityId::from_bytes([0x63; 16]).unwrap();
    k.custody.id = "kms-custody-dedicated-host".parse().unwrap();
    k
}

const GCM: nv_stx_types::ReprTag = nv_stx_types::ReprTag {
    code: 0x0202,
    version: 1,
};

/// The stored version `v` of namespace [`A`]'s key authority.
fn stored_authority(mem: &Mem, v: u64) -> nv_stx_types::profile::KeyAuthorityRef {
    let (EncryptionDefault::Selected(p), _) =
        stored(mem, A, v).unwrap().encryption_default().unwrap()
    else {
        panic!("version {v} is not selected")
    };
    p.key_authority
}

/// S4.10b2-2 (design §3; XO Q7 route-level ALLOW, over the gated in-memory store): the key-domain route's real b2-1
/// writer registers the security domain, then the forwarded PATCH (the bytes CP-023 forwards) is accepted.
/// - Absent key authority: filled from the registration (here [`other_authority`], which no forward named), and the
///   `0xC0` row carries it; a bucket created afterwards records it in its encrypted `0xC1` row.
/// - Present and equal to the registration's: accepted, the row carries the registration's.
#[test]
fn s410b22_allow_an_absent_or_equal_key_authority_is_bound_to_the_registration() {
    let mem = owned();
    register(&mem, A, SD, GCM, &other_authority());
    let s = grant_scope(A);
    let mut absent = forwarded();
    absent.key_authority = None;
    assert_eq!(upd(&mem, &s, 0, absent).unwrap(), 1);
    assert_eq!(stored_authority(&mem, 1), other_authority());
    let mut equal = forwarded();
    equal.key_authority = Some(
        nv_stx_metadata::records::namespace_security_profile::KeyAuthorityRefBody::of(
            &other_authority(),
        ),
    );
    assert_eq!(upd(&mem, &s, 1, equal).unwrap(), 2);
    assert_eq!(stored_authority(&mem, 2), other_authority());
    // the bucket created afterwards records the registration's key authority, never a caller's
    let cs = scope(A, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(&mem, &create(&cs, 0x31, b"vault", 0x51))).unwrap();
    let p = mem
        .get::<BucketEncryptionProfile>(
            &cs,
            &BucketEncryptionProfileKey {
                bucket: bucket(0x31),
            },
        )
        .expect("the 0xC1 row")
        .record;
    let EncryptionMode::Encrypted(e) = p.mode() else {
        panic!("not encrypted: {:?}", p.mode())
    };
    assert_eq!(e.key_authority, other_authority());
    assert_eq!(p.security_domain().as_bytes(), &SD);
}

/// S4.10b2-2 (design §3; nv-stx3's SEAM-17 rulings Q5 (a), (c); XO Q7 route-level DENY twins), each with nothing
/// written (the store read back byte for byte):
/// - no registration of the default's security domain: `ERR_FAILED_PREREQUISITE`, with and without a key authority;
/// - another namespace's registration of the same security domain: `ERR_FAILED_PREREQUISITE`;
/// - a key authority other than the registration's (the authority, or only its custody): `MGT_FIELD_INVALID` naming
///   `encryption_default.key_authority`;
/// - a registration of another suite: `MGT_FIELD_INVALID` naming `encryption_default.suite`.
#[test]
fn s410b22_deny_no_registration_or_a_different_authority_or_suite_writes_nothing() {
    use crate::namespace_profile::{FIELD_KEY_AUTHORITY, FIELD_SUITE, field_of};
    let mut absent = forwarded();
    absent.key_authority = None;
    let mut other_custody = selected_authority();
    other_custody.custody.id = "kms-custody-dedicated-host".parse().unwrap();
    let third_party = nv_stx_types::ReprTag {
        code: 0x0280,
        version: 1,
    };
    type Seed = Box<dyn Fn(&Mem)>;
    let cases: Vec<(&str, Seed, EncryptionDefaultBody, ErrorCode, Option<&str>)> = vec![
        (
            "no registration",
            Box::new(|_| {}),
            forwarded(),
            err::ERR_FAILED_PREREQUISITE,
            None,
        ),
        (
            "no registration, no key authority",
            Box::new(|_| {}),
            absent.clone(),
            err::ERR_FAILED_PREREQUISITE,
            None,
        ),
        (
            "another namespace's registration",
            Box::new(|m| registered(m, B)),
            absent.clone(),
            err::ERR_FAILED_PREREQUISITE,
            None,
        ),
        (
            "another key authority",
            Box::new(|m| register(m, A, SD, GCM, &other_authority())),
            forwarded(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            Some(FIELD_KEY_AUTHORITY),
        ),
        (
            "another custody",
            Box::new(move |m| register(m, A, SD, GCM, &other_custody)),
            forwarded(),
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            Some(FIELD_KEY_AUTHORITY),
        ),
        (
            "another suite",
            Box::new(move |m| register(m, A, SD, third_party, &selected_authority())),
            absent,
            nv_stx_errors::mgt::MGT_FIELD_INVALID,
            Some(FIELD_SUITE),
        ),
    ];
    for (why, seed, body, want, field) in cases {
        let mem = owned();
        seed(&mem);
        let before = mem.snapshot();
        let e = upd(&mem, &grant_scope(A), 0, body).unwrap_err();
        assert_eq!(e.code(), want, "{why}");
        assert_eq!(field_of(&e), field, "{why}");
        assert_eq!(mem.snapshot(), before, "{why}: a refused update wrote rows");
        assert!(stored(&mem, A, 1).is_none(), "{why}");
    }
}

/// S4.10b2-2 (nv-stx's Q4 (a), (b), (c) of the S4.10b review), against independent sources: the built-in CP-011's
/// package and release IDs are not CP-010's, its release digest is not CP-010's, each digest is the SHA-256 of its own
/// sentinel text (recomputed here with aws-lc-rs), and the settings digest is the SHA-256 of `00 00` (as
/// `s410b_the_builtin_settings_digest_is_the_sha256_of_the_empty_settings` derives it from the DM-CBE writer).
#[test]
fn s410b22_the_builtin_cp011_ref_is_fresh_and_its_digests_are_recomputed() {
    use nv_stx_types::profile::BUILTIN_CP010_PROVIDER;
    let sha = |b: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    assert_ne!(
        BUILTIN_CP011_PROVIDER.package.as_bytes(),
        BUILTIN_CP010_PROVIDER.package.as_bytes()
    );
    assert_ne!(
        BUILTIN_CP011_PROVIDER.release.as_bytes(),
        BUILTIN_CP010_PROVIDER.release.as_bytes()
    );
    assert_ne!(
        BUILTIN_CP011_PROVIDER.release_digest,
        BUILTIN_CP010_PROVIDER.release_digest
    );
    assert_eq!(
        sha(b"nv-stx built-in CP-011 software AES-256-GCM, linked as an rlib until OD-EXT-03")
            .as_ref(),
        BUILTIN_CP011_PROVIDER.release_digest.to_cbe().as_slice()
    );
    assert_eq!(
        sha(b"nv-stx built-in CP-010 software LZ4, linked as an rlib until OD-EXT-03").as_ref(),
        BUILTIN_CP010_PROVIDER.release_digest.to_cbe().as_slice()
    );
    assert_eq!(
        sha(&[0, 0]).as_ref(),
        BUILTIN_CP011_SETTINGS_DIGEST.as_slice()
    );
}
