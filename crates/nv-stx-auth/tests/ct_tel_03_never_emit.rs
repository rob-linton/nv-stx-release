//! CT-TEL-03 runtime half (SEAM-18 §3.2, INV-TEL-07) for nv-stx-auth's S5 types: each is `NeverEmit`, and its `Debug`,
//! which is what a `tracing` field written as `?value` renders into a log line or span, names none of its secret
//! bytes. The compile-fail half (no S5 type is a `TelemetryField` or `MetricLabelValue`) is the `compile_fail`
//! doctests of `nv_stx_telemetry::scope` and of `IssuedToken`'s `NeverEmit` impl.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_auth::local::SecretBytes;
use nv_stx_auth::local::password::PhcString;
use nv_stx_auth::node::bootstrap::IssuedClaimSecret;
use nv_stx_auth::s3cred::{DerivedSigningKey, SECRET_LEN, SealedSecret};
use nv_stx_auth::token::{IssuedToken, TokenKind, issue};
use nv_stx_telemetry::scope::{NeverEmit, debug_names_none_of};
use nv_stx_types::CredentialRef;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NamespaceId, PrincipalId};
use zeroize::Zeroizing;

/// Every S5 type of the crate is NeverEmit (a type that loses the impl stops compiling here).
#[test]
fn the_auth_secret_types_are_never_emit() {
    fn never_emit<T: NeverEmit>() {}
    never_emit::<SealedSecret>();
    never_emit::<DerivedSigningKey>();
    never_emit::<IssuedToken>();
    never_emit::<IssuedClaimSecret>();
    never_emit::<CapKeyShare>();
    never_emit::<SessionCapKey>();
    never_emit::<SecretBytes>();
    never_emit::<PhcString>();
}

/// DENY by construction: the secret bytes of each value never appear in its `Debug`. ALLOW: the non-secret parts the
/// `Debug` does show (key IDs) are still there, so the check is not vacuous.
#[test]
fn no_secret_byte_reaches_a_debug_rendering() {
    let sealed = SealedSecret {
        key_id: 4242,
        nonce: [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c,
        ],
        ct: [0x6d; SECRET_LEN],
        tag: [
            0x7e, 0x8f, 0x90, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b,
            0x5c, 0x6d,
        ],
    };
    assert!(debug_names_none_of(&sealed, &sealed.nonce));
    assert!(debug_names_none_of(&sealed, &sealed.ct));
    assert!(debug_names_none_of(&sealed, &sealed.tag));
    assert!(format!("{sealed:?}").contains("4242"));

    let k = [
        0x3c, 0x5e, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a, 0x1b, 0x2c, 0x3d,
        0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a, 0x1b, 0x2c,
        0x3d, 0x4e,
    ];
    let grant = DerivedSigningKey {
        k_signing: Zeroizing::new(k),
        credential: CredentialRef {
            id: CredentialId::from_bytes([1; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        principal: PrincipalId::from_bytes([2; 16]).unwrap(),
        namespace_id: NamespaceId::from_bytes([3; 16]).unwrap(),
        restriction: None,
        not_after_ms: 99,
    };
    assert!(debug_names_none_of(&grant, &k));

    for kind in [
        TokenKind::Access,
        TokenKind::Refresh,
        TokenKind::ServiceAccount,
    ] {
        let t = issue(kind).unwrap();
        assert!(debug_names_none_of(&t, t.text().as_bytes()), "{kind:?}");
    }

    let cap = SessionCapKey::new(77, k);
    assert!(debug_names_none_of(&cap, &k));
    assert!(format!("{cap:?}").contains("77"));

    let pw = b"correct horse battery staple 42";
    let secret = SecretBytes::new_password(pw).unwrap();
    assert!(debug_names_none_of(&secret, pw));

    // a stored Argon2id verifier: its Debug keeps the algorithm and parameters, never the salt or the hash
    let (salt, hash) = (
        "c2FsdHNhbHRzYWx0c2FsdA",
        "aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
    );
    let phc = PhcString::from_stored(format!("$argon2id$v=19$m=65536,t=3,p=1${salt}${hash}"));
    assert!(debug_names_none_of(&phc, salt.as_bytes()));
    assert!(debug_names_none_of(&phc, hash.as_bytes()));
    assert!(format!("{phc:?}").contains("argon2id"));
}
