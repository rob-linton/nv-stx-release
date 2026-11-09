//! CT-MGT-64 (unit part; SEAM-17 §3.21.1, SEAM-19 §3.7 and CT-DEP-54's unit part): the SCC messages of
//! `schemas/rpc/mgmt/v1/service-control.proto`, first slice.
//!
//! - **Golden.** `schemas/rpc/fixtures/mgmt-scc/v1/cases.hex` is laid by `tools/fixture-ref/mgmt_scc.py`, which writes
//!   the protobuf wire format itself. Every `packet`/`ok` case decodes to the value built here and re-encodes byte for
//!   byte; every `packet`/`reject` case is refused by `decode_packet`; every `hello_ack` case is checked against the
//!   reference's expected token (bytes 0x01..0x20) and role kms, `ok` passing and `reject` refused with the named
//!   refusal.
//! - **Launch proof.** Deny: another launch's token, an all-zero token, a wrong role, another major. Allow: the current
//!   launch's token, role and major.
//! - **Packets.** A packet over 64 KiB is refused before decoding, for `KmsAdmin` and `KmsAdminResult` alike, and
//!   never produced; exactly 64 KiB passes. An empty envelope is refused.
//! - **KMS relay.** Only a kms role offering exactly `kms-admin.v1`.
//! - **Redaction.** `Debug` of `HelloAck`, `KmsAdmin` and `KmsAdminResult` prints no token or payload byte.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    CAP_KMS_ADMIN_V1, Hello, HelloAck, KmsAdmin, KmsAdminResult, MAX_PACKET_BYTES, Role, ScBody,
    ScMessage, SccRefusal, check_hello, check_hello_ack, decode_packet, encode_packet,
    may_relay_kms_admin,
};
use prost::Message as _;

struct Case {
    name: String,
    op: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/mgmt-scc/v1/cases.hex");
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
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out
}

/// The reference's expected per-launch token: bytes 0x01..=0x20 (an obviously fake fixed pattern).
fn token_bytes() -> Vec<u8> {
    (1u8..=32).collect()
}

fn expected_token() -> InstanceToken {
    InstanceToken::from_wire(&token_bytes()).unwrap()
}

fn ack(role: Role, caps: &[&str]) -> HelloAck {
    HelloAck {
        protocol_major: 1,
        protocol_minor: 0,
        role: i32::from(role),
        pid: 4242,
        instance_token: token_bytes(),
        loaded_artifact_digest: vec![0xd1; 32],
        release_version: "0.1.0".into(),
        capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
    }
}

/// The value each `ok` case must decode to, built here independently of the reference.
fn expected_body(name: &str) -> ScBody {
    match name {
        "hello-v1-0" => ScBody::Hello(Hello {
            protocol_major: 1,
            protocol_minor: 0,
        }),
        "hello-v1-3" => ScBody::Hello(Hello {
            protocol_major: 1,
            protocol_minor: 3,
        }),
        "hello-ack-kms" | "ack-ok" => ScBody::HelloAck(ack(Role::Kms, &["kms-admin.v1"])),
        "hello-ack-lb" => ScBody::HelloAck(HelloAck {
            protocol_minor: 2,
            pid: 7,
            release_version: "1.2.3-dev".into(),
            ..ack(Role::Lb, &["mgmt-handler.v1:s3_adapter", "x.v9"])
        }),
        "ack-ok-minor-9" => ScBody::HelloAck(HelloAck {
            protocol_minor: 9,
            ..ack(Role::Kms, &["kms-admin.v1"])
        }),
        "ack-ok-no-caps" => ScBody::HelloAck(ack(Role::Kms, &[])),
        "kms-admin" => ScBody::KmsAdmin(KmsAdmin {
            request: b"\x0a\x03abc".to_vec(),
        }),
        "kms-admin-empty" => ScBody::KmsAdmin(KmsAdmin { request: vec![] }),
        "kms-admin-result" => ScBody::KmsAdminResult(KmsAdminResult {
            result: vec![0x10, 0x01, 0x18, 0x02],
        }),
        other => panic!("no expected value for ok case {other}"),
    }
}

/// The refusal each `hello_ack`/`reject` case must produce (`None`: refused by the decoder).
fn expected_refusal(name: &str) -> Option<SccRefusal> {
    Some(match name {
        "ack-wrong-token" => SccRefusal::TokenMismatch,
        "ack-zero-token" | "ack-no-token" | "ack-short-token" | "ack-long-token" => {
            SccRefusal::TokenMalformed
        }
        "ack-wrong-role" => SccRefusal::RoleMismatch,
        "ack-role-unspecified" => SccRefusal::RoleInvalid { got: 0 },
        "ack-role-unknown" => SccRefusal::RoleInvalid { got: 9 },
        "ack-major-2" => SccRefusal::ProtocolMajor { got: 2 },
        "ack-major-0" => SccRefusal::ProtocolMajor { got: 0 },
        "ack-pid-zero" => SccRefusal::PidZero,
        "ack-short-digest" | "ack-zero-digest" => SccRefusal::DigestMalformed,
        "ack-no-release" | "ack-long-release" | "ack-release-control" => {
            SccRefusal::ReleaseVersionMalformed
        }
        "ack-empty-cap" | "ack-long-cap" | "ack-cap-space" | "ack-33-caps" => {
            SccRefusal::CapabilitiesMalformed
        }
        "ack-not-utf8-release" => return None,
        other => panic!("no expected refusal for reject case {other}"),
    })
}

#[test]
fn ct_mgt_64_golden_fixtures() {
    let all = cases();
    let count = |op: &str, ok: bool| all.iter().filter(|c| c.op == op && c.ok == ok).count();
    // Non-vacuity: each decoder and the check see accepted and refused inputs.
    assert_eq!(count("packet", true), 7);
    assert_eq!(count("packet", false), 4);
    assert_eq!(count("hello_ack", true), 3);
    assert_eq!(count("hello_ack", false), 21);
    let expected = expected_token();
    for c in &all {
        match (c.op.as_str(), c.ok) {
            ("packet", true) => {
                let body = decode_packet(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_body(&c.name);
                assert_eq!(body, want, "{}", c.name);
                assert_eq!(encode_packet(want).unwrap(), c.bytes, "{}", c.name);
            }
            ("packet", false) => {
                assert!(decode_packet(&c.bytes).is_err(), "{} decoded", c.name);
            }
            ("hello_ack", true) => {
                let ScBody::HelloAck(a) = decode_packet(&c.bytes).unwrap() else {
                    panic!("{}: not a HelloAck", c.name)
                };
                check_hello_ack(&expected, Role::Kms, &a)
                    .unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_body(&c.name);
                assert_eq!(ScBody::HelloAck(a), want, "{}", c.name);
                assert_eq!(encode_packet(want).unwrap(), c.bytes, "{}", c.name);
            }
            ("hello_ack", false) => match expected_refusal(&c.name) {
                None => assert_eq!(
                    decode_packet(&c.bytes),
                    Err(SccRefusal::Malformed),
                    "{}",
                    c.name
                ),
                Some(want) => {
                    let ScBody::HelloAck(a) = decode_packet(&c.bytes).unwrap() else {
                        panic!("{}: not a HelloAck", c.name)
                    };
                    assert_eq!(
                        check_hello_ack(&expected, Role::Kms, &a),
                        Err(want),
                        "{}",
                        c.name
                    );
                }
            },
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}

#[test]
fn ct_mgt_64_hello_ack_allow_current_launch() {
    let a = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a).map(|c| c.role()),
        Ok(Role::Kms)
    );
    let lb = ack(Role::Lb, &["mgmt-handler.v1:s3_adapter"]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Lb, &lb).map(|c| c.role()),
        Ok(Role::Lb)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_stale_token() {
    // The same role and uid, but a token from another launch (a fresh draw stands in for the current launch).
    let current = InstanceToken::generate().unwrap();
    let stale = ack(Role::Storage, &[]);
    assert_eq!(
        check_hello_ack(&current, Role::Storage, &stale),
        Err(SccRefusal::TokenMismatch)
    );
    // The role echoing the current launch's token is accepted.
    let fresh = HelloAck {
        instance_token: current.wire_bytes().to_vec(),
        ..ack(Role::Storage, &[])
    };
    assert_eq!(
        check_hello_ack(&current, Role::Storage, &fresh).map(|c| c.role()),
        Ok(Role::Storage)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_zero_token() {
    let a = HelloAck {
        instance_token: vec![0; 32],
        ..ack(Role::Kms, &[])
    };
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a),
        Err(SccRefusal::TokenMalformed)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_wrong_role() {
    let a = ack(Role::Lb, &[]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a),
        Err(SccRefusal::RoleMismatch)
    );
    // An agent that expects "unspecified" manages nothing.
    let k = ack(Role::Kms, &[]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Unspecified, &k),
        Err(SccRefusal::RoleMismatch)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_other_major() {
    for major in [0, 2, u32::MAX] {
        let a = HelloAck {
            protocol_major: major,
            ..ack(Role::Kms, &[])
        };
        assert_eq!(
            check_hello_ack(&expected_token(), Role::Kms, &a),
            Err(SccRefusal::ProtocolMajor { got: major })
        );
    }
}

#[test]
fn ct_mgt_64_hello_major_check() {
    assert_eq!(check_hello(&Hello::current()), Ok(()));
    assert_eq!(
        check_hello(&Hello {
            protocol_major: 1,
            protocol_minor: 7
        }),
        Ok(())
    );
    assert_eq!(
        check_hello(&Hello {
            protocol_major: 2,
            protocol_minor: 0
        }),
        Err(SccRefusal::ProtocolMajor { got: 2 })
    );
}

#[test]
fn ct_mgt_64_deny_empty_envelope() {
    assert_eq!(decode_packet(&[]), Err(SccRefusal::EmptyEnvelope));
    // An envelope whose only field is a tag this version does not define.
    let unknown = [0x2a, 0x02, 0x08, 0x01];
    assert_eq!(decode_packet(&unknown), Err(SccRefusal::EmptyEnvelope));
    assert_eq!(
        decode_packet(&ScMessage { body: None }.encode_to_vec()),
        Err(SccRefusal::EmptyEnvelope)
    );
}

/// A `body` whose envelope encodes to exactly `target` bytes, built by growing the payload `make` carries.
fn sized(target: usize, make: fn(Vec<u8>) -> ScBody) -> (ScBody, Vec<u8>) {
    for n in (target - 16)..=target {
        let body = make(vec![0x5a; n]);
        let raw = ScMessage {
            body: Some(body.clone()),
        }
        .encode_to_vec();
        if raw.len() == target {
            return (body, raw);
        }
    }
    panic!("no payload length gives a {target}-byte packet");
}

fn kms_admin(v: Vec<u8>) -> ScBody {
    ScBody::KmsAdmin(KmsAdmin { request: v })
}

fn kms_admin_result(v: Vec<u8>) -> ScBody {
    ScBody::KmsAdminResult(KmsAdminResult { result: v })
}

#[test]
fn ct_mgt_64_kms_admin_oversize_refused_before_decode() {
    let (body, raw) = sized(MAX_PACKET_BYTES + 1, kms_admin);
    assert_eq!(
        decode_packet(&raw),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        encode_packet(body),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    // Allow: exactly 64 KiB decodes and encodes.
    let (body, raw) = sized(MAX_PACKET_BYTES, kms_admin);
    assert_eq!(decode_packet(&raw).unwrap(), body);
    assert_eq!(encode_packet(body).unwrap(), raw);
}

#[test]
fn ct_mgt_64_kms_admin_result_oversize_refused_before_decode() {
    let (body, raw) = sized(MAX_PACKET_BYTES + 1, kms_admin_result);
    assert_eq!(
        decode_packet(&raw),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        encode_packet(body),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    let (body, raw) = sized(MAX_PACKET_BYTES, kms_admin_result);
    assert_eq!(decode_packet(&raw).unwrap(), body);
    assert_eq!(encode_packet(body).unwrap(), raw);
}

#[test]
fn ct_mgt_64_oversize_refused_without_decoding() {
    // Bytes that are not a valid encoding at all: the bound answers first, so the refusal is Oversize, not Malformed.
    let junk = vec![0xff; MAX_PACKET_BYTES + 1];
    assert_eq!(
        decode_packet(&junk),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        decode_packet(&junk[..MAX_PACKET_BYTES]),
        Err(SccRefusal::Malformed)
    );
}

/// The relay decision over an ack the agent checked against the role it launched there.
fn relay(launched: Role, a: &HelloAck) -> bool {
    may_relay_kms_admin(&check_hello_ack(&expected_token(), launched, a).expect("ack accepted"))
}

#[test]
fn ct_mgt_64_kms_admin_relay_capability() {
    // Allow: kms with exactly "kms-admin.v1", unknown capabilities beside it ignored.
    assert!(relay(Role::Kms, &ack(Role::Kms, &[CAP_KMS_ADMIN_V1])));
    assert!(relay(
        Role::Kms,
        &ack(Role::Kms, &["future.v7", CAP_KMS_ADMIN_V1])
    ));
    // Deny: missing.
    assert!(!relay(Role::Kms, &ack(Role::Kms, &[])));
    // Deny: only other strings (near misses included).
    for other in [
        "kms-admin.v2",
        "KMS-ADMIN.V1",
        "kms-admin",
        "kms-admin.v1x",
        "future.v7",
    ] {
        assert!(!relay(Role::Kms, &ack(Role::Kms, &[other])), "{other}");
    }
    // Deny: not the kms role, even when it offers the capability.
    for role in [Role::Lb, Role::Storage] {
        assert!(!relay(role, &ack(role, &[CAP_KMS_ADMIN_V1])), "{role:?}");
    }
    assert_eq!(CAP_KMS_ADMIN_V1, "kms-admin.v1");
}

#[test]
fn ct_mgt_64_kms_admin_relay_needs_the_launched_role() {
    // Deny: a peer behind an lb or storage socket that claims to be kms and offers the capability never yields a
    // checked ack, so there is nothing `may_relay_kms_admin` could accept (it takes only a `CheckedHelloAck`).
    let forged = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    for launched in [Role::Lb, Role::Storage, Role::Unspecified] {
        assert_eq!(
            check_hello_ack(&expected_token(), launched, &forged),
            Err(SccRefusal::RoleMismatch),
            "{launched:?}"
        );
    }
    // Deny: the right role with a stale token is refused before any relay decision.
    let stale = InstanceToken::generate().unwrap();
    assert_eq!(
        check_hello_ack(&stale, Role::Kms, &forged),
        Err(SccRefusal::TokenMismatch)
    );
    // Allow: the same ack behind the kms socket it was launched on, with the current token.
    assert!(relay(Role::Kms, &forged));
}

#[test]
fn ct_mgt_64_debug_redacts_token_and_payloads() {
    let a = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    for d in [
        format!("{a:?}"),
        format!("{:?}", ScBody::HelloAck(a.clone())),
    ] {
        assert!(d.contains("<redacted 32 bytes>"), "{d}");
        assert!(!d.contains("1, 2, 3, 4"), "{d}");
    }
    let secret = b"\x07SHARE-PLACEHOLDER".to_vec();
    let k = KmsAdmin {
        request: secret.clone(),
    };
    let r = KmsAdminResult { result: secret };
    for d in [
        format!("{k:?}"),
        format!("{r:?}"),
        format!("{:?}", ScBody::KmsAdmin(k.clone())),
    ] {
        assert!(d.contains("<18 bytes>"), "{d}");
        assert!(!d.contains("SHARE") && !d.contains("83, 72"), "{d}");
    }
}
