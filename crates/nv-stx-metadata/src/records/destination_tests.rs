//! Destination `0x0E` body v1 (nv-stx6's SEAM-16 ruling, 14 November 2026): ALLOW the CP-005 `DevelopmentLoopback`
//! shape (and a binding owner with a namespace credential reference); DENY one case per rule, each
//! `MD_VALUE_MALFORMED` through the real decoder.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::publication::{decode_body, encode_body};
use super::*;

/// The CP-005 `DevelopmentLoopback` shape: provider owner, E-11, GET+HEAD, a repository root, no credential.
fn loopback() -> Destination {
    Destination {
        dest_id: vec![0xD5; 16],
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: "cp-005".into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/backups/ns-a/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: vec![0x0A, 0x01, 0x03],
    }
}

fn refused(d: &Destination) -> bool {
    // encode refuses what decode refuses; check() is the rule both run
    d.check().is_err() && encode_body(d).is_err()
}

#[test]
fn the_loopback_shape_and_a_binding_owner_round_trip() {
    let d = loopback();
    let bytes = encode_body(&d).unwrap();
    assert_eq!(decode_body::<Destination>(&bytes).unwrap(), d);
    let mut b = loopback();
    b.owner_kind = OWNER_BINDING;
    b.owner_provider = String::new();
    b.owner_binding = vec![0xB1; 16];
    b.credential = Some(SecretRef {
        scope: SECRET_SCOPE_NAMESPACE,
        ref_id: vec![0x0D; 16],
        version: 3,
    });
    b.methods = METHOD_GET | METHOD_HEAD | METHOD_PUT | METHOD_POST | METHOD_DELETE;
    assert_eq!(
        decode_body::<Destination>(&encode_body(&b).unwrap()).unwrap(),
        b
    );
}

#[test]
fn each_rule_refuses_its_case() {
    type Edit = fn(&mut Destination);
    let cases: &[(&str, Edit)] = &[
        ("zero dest_id", |d| d.dest_id = vec![0; 16]),
        ("short egress_grant", |d| d.egress_grant = vec![1; 15]),
        // (1) owner typed, cp-NNN only, purpose registered
        ("free-string owner", |d| d.owner_provider = "backup".into()),
        ("cp-05", |d| d.owner_provider = "cp-05".into()),
        ("cp-0055", |d| d.owner_provider = "cp-0055".into()),
        ("provider with a binding", |d| d.owner_binding = vec![1; 16]),
        ("owner kind 0", |d| d.owner_kind = 0),
        ("owner kind 3", |d| d.owner_kind = 3),
        ("unknown purpose", |d| d.purpose = 99),
        ("purpose 0", |d| d.purpose = 0),
        // (2) account reserved
        ("account present", |d| d.account = Some(String::new())),
        // (3) methods
        ("no method", |d| d.methods = 0),
        ("unknown method bit", |d| d.methods = METHOD_GET | 0x20),
        // (4) path_prefix
        ("empty path", |d| d.path_prefix = String::new()),
        ("relative path", |d| d.path_prefix = "backups/".into()),
        ("dot segment", |d| d.path_prefix = "/a/./b".into()),
        ("dot-dot segment", |d| d.path_prefix = "/a/../b".into()),
        ("double slash", |d| d.path_prefix = "/a//b".into()),
        ("NUL", |d| d.path_prefix = "/a\0b".into()),
        ("control", |d| d.path_prefix = "/a\nb".into()),
        ("too long", |d| {
            d.path_prefix = format!("/{}", "a".repeat(MAX_PATH_PREFIX))
        }),
        // (5) credential is a namespace reference
        ("system-scope secret", |d| {
            d.credential = Some(SecretRef {
                scope: 2,
                ref_id: vec![1; 16],
                version: 1,
            });
        }),
        ("zero ref_id", |d| {
            d.credential = Some(SecretRef {
                scope: SECRET_SCOPE_NAMESPACE,
                ref_id: vec![0; 16],
                version: 1,
            });
        }),
        ("version 0", |d| {
            d.credential = Some(SecretRef {
                scope: SECRET_SCOPE_NAMESPACE,
                ref_id: vec![1; 16],
                version: 0,
            });
        }),
        // (6) credential mode
        ("mode 0", |d| d.credential_mode = 0),
        ("ScopedTokenToWorker reserved", |d| d.credential_mode = 2),
        // (7) limits and generation
        ("generation 0", |d| d.generation = 0),
        ("timeout 0", |d| d.timeout_ms = 0),
        ("request bytes 0", |d| d.max_request_bytes = 0),
        ("response bytes 0", |d| d.max_response_bytes = 0),
        // (8) backup_profile iff E-11
        ("E-11 without a profile", |d| d.backup_profile.clear()),
    ];
    for (what, edit) in cases {
        let mut d = loopback();
        edit(&mut d);
        assert!(refused(&d), "{what} must be refused");
    }
    assert!(!refused(&loopback()));
}

/// Bytes on the wire with a refused field (here the reserved `account`) never decode, even when the encoder is
/// bypassed: the decoder runs the same rules.
#[test]
fn a_reserved_field_on_the_wire_never_decodes() {
    let mut d = loopback();
    d.account = Some("acct".into());
    let wire = prost::Message::encode_to_vec(&d);
    assert!(decode_body::<Destination>(&wire).is_err());
}
