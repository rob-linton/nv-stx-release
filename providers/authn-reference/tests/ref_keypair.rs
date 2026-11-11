//! The reference `AuthenticationProvider` over a real `nvpv/1` session (SEAM-14 §3.6; WP-D3-07 4a): the host end is
//! `HostSession`, as the agent broker (4b) will hold it, and the provider end is the crate's [`Mechanism`] under
//! `nvpv::serve`. ALLOW: a subject signs its challenge with its configured key and is `Verified`, with the pinned realm
//! and nonce echoed. Each DENY departs from it by one input: another key, an unknown subject (the same answer), the
//! transaction answered twice, a reused transaction ID, an expired challenge, other pinned facts at `COMPLETE`, a
//! signature for another audience, an unknown mechanism, a non-canonical body.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_auth::provider::{
    self as wire, AUTHN_FAMILY, FailureKind, Invocation, Outcome, REF_KEYPAIR, Request, Response,
    method,
};
use nv_stx_authn_reference::mechanism::{CHALLENGE_TTL_MS, Mechanism};
use nv_stx_authn_reference::provider::{
    FileFacts, ProviderConfig, check_key_dir, check_key_file, parse_keys, read_keys_file,
};
use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_provider_sdk::nvpv::{self, ProviderHello};
use prost::Message as _;

const DIGEST: [u8; 32] = [7; 32];
const NOW: u64 = 1_800_000_000_000;
const ISSUER: &[u8] = b"nv-stx-authn-reference:test";

fn key() -> Ed25519KeyPair {
    let p8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(p8.as_ref()).unwrap()
}

fn public(k: &Ed25519KeyPair) -> [u8; 32] {
    k.public_key().as_ref().try_into().unwrap()
}

struct Provider {
    session: HostSession,
    thread: JoinHandle<()>,
}

/// A provider serving `subjects` on one end of a socket pair, and the host's session on the other.
fn provider(subjects: &[(&str, [u8; 32])]) -> Provider {
    let keys: BTreeMap<Vec<u8>, [u8; 32]> = subjects
        .iter()
        .map(|(s, k)| (s.as_bytes().to_vec(), *k))
        .collect();
    let (host, mut prov) = UnixStream::pair().unwrap();
    let thread = thread::spawn(move || {
        let mut mech = Mechanism::new(ISSUER.to_vec(), keys);
        let hello = ProviderHello {
            release_digest: DIGEST,
            families: vec![(AUTHN_FAMILY.0.to_owned(), AUTHN_FAMILY.1, AUTHN_FAMILY.2)],
            service_identity_ref: String::new(),
        };
        let _ = nvpv::serve(&mut prov, &hello, None, |f, m, b| mech.handle(f, m, b));
    });
    let expect = ProviderExpectation {
        admitted_digest: DIGEST,
        families: vec![FamilyRef {
            id: AUTHN_FAMILY.0.to_owned(),
            major: AUTHN_FAMILY.1,
        }],
        peer_uid: None,
    };
    let session = HostSession::handshake(host, &expect, Timeouts::default()).expect("handshake");
    Provider { session, thread }
}

impl Provider {
    fn call(&mut self, m: u16, req: &Request) -> Result<Response, String> {
        let ids = DispatchIds::new(
            ReconcileRef::Operation {
                operation_id: 0x2222_2222_2222_2222_2222_2222_2222_2222,
            },
            [0; 32],
        )
        .unwrap();
        let r = self
            .session
            .dispatch(0, m, &req.encode_to_vec(), Duration::from_secs(5), &ids)
            .map_err(|e| format!("{e:?}"))?;
        if !r.status.is_empty() {
            return Err(r.status);
        }
        Ok(wire::decode_strict(&r.body).expect("a canonical response"))
    }

    fn close(self) {
        let _ = self.session.shutdown(Duration::from_secs(2));
        let _ = self.thread.join();
    }
}

fn inv(txn: u8) -> Invocation {
    Invocation {
        api_major: 1,
        api_minor: 0,
        provider_instance: vec![0x11; 16],
        provider_generation: 1,
        realm: vec![0x22; 16],
        audience: "node:nd_test".to_owned(),
        transaction: vec![txn; 16],
        state_nonce: vec![0x44; 32],
        config_generation: 3,
        deadline_ms: 10_000,
        now_ms: NOW,
    }
}

fn begin(p: &mut Provider, i: &Invocation) -> Vec<u8> {
    let r = p
        .call(
            method::BEGIN,
            &Request {
                invocation: Some(i.clone()),
                mechanism: REF_KEYPAIR.to_owned(),
                ..Request::default()
            },
        )
        .unwrap();
    match r.outcome {
        Some(Outcome::Continue(c)) => {
            assert_eq!(c.step, 1);
            c.challenge
        }
        o => panic!("begin: {o:?}"),
    }
}

/// `subject`'s answer to `challenge`, signed by `k` over `signed_for`'s pinned facts.
fn answer(subject: &str, k: &Ed25519KeyPair, signed_for: &Invocation, challenge: &[u8]) -> Vec<u8> {
    let msg = wire::ref_keypair_message(signed_for, challenge).unwrap();
    let sig: [u8; 64] = k.sign(&msg).as_ref().try_into().unwrap();
    wire::ref_keypair_response(subject.as_bytes(), &sig).unwrap()
}

fn complete(p: &mut Provider, i: &Invocation, response: Vec<u8>) -> Option<Outcome> {
    p.call(
        method::COMPLETE,
        &Request {
            invocation: Some(i.clone()),
            step: 1,
            response,
            ..Request::default()
        },
    )
    .unwrap()
    .outcome
}

fn failed(k: FailureKind) -> Option<Outcome> {
    Some(Outcome::Failed(k as i32))
}

/// ALLOW: the subject's own key verifies; the result names the issuer, subject and pinned realm, echoes the nonce,
/// takes the broker's time, and carries the evidence digest. `DISCOVER` lists `ref-keypair`.
#[test]
fn allow_a_subject_signing_its_challenge_is_verified() {
    let alice = key();
    let mut p = provider(&[("alice", public(&alice))]);
    let i = inv(1);
    match p
        .call(
            method::DISCOVER,
            &Request {
                invocation: Some(i.clone()),
                ..Request::default()
            },
        )
        .unwrap()
        .outcome
    {
        Some(Outcome::Mechanisms(m)) => assert_eq!(m.names, [REF_KEYPAIR]),
        o => panic!("discover: {o:?}"),
    }
    let c = begin(&mut p, &i);
    assert_eq!(c.len(), 32);
    let r = answer("alice", &alice, &i, &c);
    match complete(&mut p, &i, r) {
        Some(Outcome::Verified(v)) => {
            assert_eq!(v.issuer, ISSUER);
            assert_eq!(v.subject, b"alice");
            assert_eq!(v.realm, i.realm);
            assert_eq!(v.state_nonce_echo, i.state_nonce);
            assert_eq!(v.auth_time_ms, NOW);
            assert!(v.expires_at_ms > NOW);
            assert_eq!(v.aal, 1);
            // §3.6 FactorSet: bit 1 `public_key`, never bit 0 `password`
            assert_eq!(v.factors, 1 << 1);
            assert_eq!(v.evidence_digest.len(), 32);
        }
        o => panic!("complete: {o:?}"),
    }
    p.close();
}

/// DENY: another key's signature and an unknown subject get the same `InvalidCredentials`; so does a signature over
/// another audience.
#[test]
fn deny_a_wrong_key_an_unknown_subject_and_another_audience_alike() {
    let alice = key();
    let mallory = key();
    let mut p = provider(&[("alice", public(&alice))]);
    for (txn, subject, k, other_audience) in [
        (2u8, "alice", &mallory, false),
        (3, "nobody", &alice, false),
        (4, "alice", &alice, true),
    ] {
        let i = inv(txn);
        let c = begin(&mut p, &i);
        let mut signed_for = i.clone();
        if other_audience {
            signed_for.audience = "node:nd_other".to_owned();
        }
        let r = answer(subject, k, &signed_for, &c);
        assert_eq!(
            complete(&mut p, &i, r),
            failed(FailureKind::InvalidCredentials),
            "{subject}"
        );
    }
    p.close();
}

/// #1785 M1 (closed in 4b): an unknown subject is verified against a fixed dummy key, RFC 8032 §7.1 test 1's public
/// key, whose private key is published. DENY: a valid signature under that key, for a subject the provider does not
/// have, is still `InvalidCredentials`. ALLOW: alice, with her own key, on the same provider.
#[test]
fn deny_an_unknown_subject_signed_with_the_dummy_keys_private_key() {
    let seed: Vec<u8> = (0..32)
        .map(|i| {
            u8::from_str_radix(
                &"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
                    [2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    let dummy = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    assert_eq!(
        public(&dummy)[..4],
        [0xd7, 0x5a, 0x98, 0x01],
        "the RFC 8032 test-1 pair"
    );
    let alice = key();
    let mut p = provider(&[("alice", public(&alice))]);
    let i = inv(31);
    let c = begin(&mut p, &i);
    assert_eq!(
        complete(&mut p, &i, answer("nobody", &dummy, &i, &c)),
        failed(FailureKind::InvalidCredentials)
    );
    let i = inv(32);
    let c = begin(&mut p, &i);
    assert!(matches!(
        complete(&mut p, &i, answer("alice", &alice, &i, &c)),
        Some(Outcome::Verified(_))
    ));
    p.close();
}

/// DENY: a transaction is answered once (a second `COMPLETE`, even with a valid signature, is `Replay`), a used
/// transaction ID cannot begin again, and a `COMPLETE` with other pinned facts (another state nonce) is `Replay` and
/// consumes the challenge.
#[test]
fn deny_replay_reuse_and_other_pinned_facts() {
    let alice = key();
    let mut p = provider(&[("alice", public(&alice))]);
    let i = inv(5);
    let c = begin(&mut p, &i);
    let r = answer("alice", &alice, &i, &c);
    assert!(matches!(
        complete(&mut p, &i, r.clone()),
        Some(Outcome::Verified(_))
    ));
    assert_eq!(complete(&mut p, &i, r), failed(FailureKind::Replay));
    let again = p
        .call(
            method::BEGIN,
            &Request {
                invocation: Some(i.clone()),
                mechanism: REF_KEYPAIR.to_owned(),
                ..Request::default()
            },
        )
        .unwrap();
    assert_eq!(again.outcome, failed(FailureKind::Replay));

    let j = inv(6);
    let c = begin(&mut p, &j);
    let mut other = j.clone();
    other.state_nonce = vec![0x55; 32];
    let r = answer("alice", &alice, &other, &c);
    assert_eq!(complete(&mut p, &other, r), failed(FailureKind::Replay));
    // the challenge is gone: the right answer now is a replay too
    let r = answer("alice", &alice, &j, &c);
    assert_eq!(complete(&mut p, &j, r), failed(FailureKind::Replay));
    p.close();
}

/// DENY: a `COMPLETE` at or after the challenge's expiry (by the broker's time) is `Expired`, even correctly signed.
#[test]
fn deny_an_expired_challenge() {
    let alice = key();
    let mut p = provider(&[("alice", public(&alice))]);
    let i = inv(7);
    let c = begin(&mut p, &i);
    let mut late = i.clone();
    late.now_ms = NOW + CHALLENGE_TTL_MS;
    let r = answer("alice", &alice, &i, &c);
    assert_eq!(complete(&mut p, &late, r), failed(FailureKind::Expired));
    p.close();
}

/// DENY: another mechanism is `Unsupported` (never success), and so are the methods it lacks; a body with an unknown
/// field, or without an invocation, is refused as malformed.
#[test]
fn deny_unsupported_and_malformed_requests() {
    let alice = key();
    let mut p = provider(&[("alice", public(&alice))]);
    let i = inv(8);
    let r = p
        .call(
            method::BEGIN,
            &Request {
                invocation: Some(i.clone()),
                mechanism: "local-password".to_owned(),
                ..Request::default()
            },
        )
        .unwrap();
    assert_eq!(r.outcome, Some(Outcome::Unsupported(true)));
    for m in [
        method::CHALLENGE,
        method::REFRESH,
        method::REVOKE,
        method::HEALTH,
    ] {
        let r = p
            .call(
                m,
                &Request {
                    invocation: Some(i.clone()),
                    ..Request::default()
                },
            )
            .unwrap();
        assert_eq!(r.outcome, Some(Outcome::Unsupported(true)), "method {m}");
    }
    assert_eq!(
        p.call(method::DISCOVER, &Request::default()).unwrap_err(),
        "ERR_MALFORMED_MESSAGE"
    );
    let mut body = Request {
        invocation: Some(i),
        mechanism: REF_KEYPAIR.to_owned(),
        ..Request::default()
    }
    .encode_to_vec();
    body.extend_from_slice(&[0x50, 0x01]);
    let ids = DispatchIds::new(
        ReconcileRef::Operation {
            operation_id: 0x3333_3333_3333_3333_3333_3333_3333_3333,
        },
        [0; 32],
    )
    .unwrap();
    let r = p
        .session
        .dispatch(0, method::BEGIN, &body, Duration::from_secs(5), &ids)
        .unwrap();
    assert_eq!(r.status, "ERR_MALFORMED_MESSAGE");
    p.close();
}

/// The configuration: ALLOW a key file and environment; DENY a repeated subject, a bad key, a bad subject, an empty
/// file, a zero digest and an issuer with a space, each naming its variable only.
#[test]
fn configuration_both_halves() {
    let k = "ab".repeat(32);
    let text = format!("# subjects\nalice {k}\n\nbob.s3@ex-1 {k}\n");
    assert_eq!(parse_keys(&text).unwrap().len(), 2);
    for bad in [
        format!("alice {k}\nalice {k}\n"),
        "alice ABCD\n".to_owned(),
        format!("al ice {k}\n"),
        "# nothing\n".to_owned(),
    ] {
        assert_eq!(
            parse_keys(&bad).unwrap_err().variable,
            "NVSTX_AUTHN_REF_KEYS",
            "{bad:?}"
        );
    }
    let env = |digest: &'static str, issuer: &'static str| {
        move |name: &str| -> Option<String> {
            match name {
                "NVSTX_PROVIDER_RELEASE_DIGEST" => Some(digest.to_owned()),
                "NVSTX_PROVIDER_HOST_UID" => Some("990".to_owned()),
                "NVSTX_AUTHN_REF_ISSUER" => Some(issuer.to_owned()),
                "NVSTX_AUTHN_REF_KEYS" => Some("/etc/keys".to_owned()),
                _ => None,
            }
        }
    };
    let digest = "07".repeat(32).leak();
    let read = |_: &std::path::Path| Some(text.clone());
    let cfg = ProviderConfig::from_env(env(digest, "issuer-1"), read).unwrap();
    assert_eq!(cfg.host_uid, 990);
    assert_eq!(cfg.hello().families[0].0, AUTHN_FAMILY.0);
    let zero = "00".repeat(32).leak();
    assert_eq!(
        ProviderConfig::from_env(env(zero, "issuer-1"), read)
            .unwrap_err()
            .variable,
        "NVSTX_PROVIDER_RELEASE_DIGEST"
    );
    assert_eq!(
        ProviderConfig::from_env(env(digest, "an issuer"), read)
            .unwrap_err()
            .variable,
        "NVSTX_AUTHN_REF_ISSUER"
    );
}

/// The key file decides who can authenticate (nv-stx4's SEAM-19 conditions). ALLOW: a root 0644 file of at most
/// 256 KiB under a root 0755 directory. DENY, each with nothing loaded: a group-writable file, a non-root owner, a
/// symlink, an over-size file, a writable or non-root directory; on disk, a symlink and a user-owned file (the test's
/// own) are refused, and so is a relative key path in the environment.
#[test]
fn key_file_owner_mode_and_shape_both_halves() {
    let ok = FileFacts {
        regular: true,
        uid: 0,
        mode: 0o100_644,
        len: 4096,
    };
    assert_eq!(check_key_file(ok), Ok(()));
    assert_eq!(check_key_dir(true, 0, 0o040_755), Ok(()));
    for bad in [
        FileFacts {
            mode: 0o100_664,
            ..ok
        },
        FileFacts {
            mode: 0o100_646,
            ..ok
        },
        FileFacts { uid: 1000, ..ok },
        FileFacts {
            regular: false,
            ..ok
        },
        FileFacts {
            len: 256 * 1024 + 1,
            ..ok
        },
    ] {
        assert!(check_key_file(bad).is_err(), "{bad:?}");
    }
    assert!(check_key_dir(true, 0, 0o040_775).is_err());
    assert!(check_key_dir(true, 0, 0o041_777).is_err());
    assert!(check_key_dir(true, 1000, 0o040_755).is_err());
    assert!(check_key_dir(false, 0, 0o040_755).is_err());

    // on disk: the test runs unprivileged, so its own file and directory are refused as not root's, and a symlink
    // to a file is refused whatever it points at
    let dir = std::env::temp_dir().join(format!("nvstx-authn-ref-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("keys");
    std::fs::write(&file, format!("alice {}\n", "ab".repeat(32))).unwrap();
    // group-writable too, so it is refused even where the tests run as root
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o664)).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(read_keys_file(&file).is_none());
    assert!(read_keys_file(&link).is_none());
    assert!(read_keys_file(std::path::Path::new("keys")).is_none());
    let _ = std::fs::remove_dir_all(&dir);

    let env = |name: &str| -> Option<String> {
        match name {
            "NVSTX_PROVIDER_RELEASE_DIGEST" => Some("07".repeat(32)),
            "NVSTX_PROVIDER_HOST_UID" => Some("990".to_owned()),
            "NVSTX_AUTHN_REF_ISSUER" => Some("issuer-1".to_owned()),
            "NVSTX_AUTHN_REF_KEYS" => Some("etc/keys".to_owned()),
            _ => None,
        }
    };
    let read = |_: &std::path::Path| Some(format!("alice {}\n", "ab".repeat(32)));
    assert_eq!(
        ProviderConfig::from_env(env, read).unwrap_err().variable,
        "NVSTX_AUTHN_REF_KEYS"
    );
}
