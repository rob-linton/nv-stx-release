//! WP-D3-29 task 7b: no console key is a release-signing key (SEAM-23 INV-CON-48; nv-stx3's owner rulings D329k-K7..K10,
//! 9 November 2026). Every DENY is paired with an ALLOW of the same shape:
//!
//! - PUT: a policy whose `roots[0]` is the console's `desired-state` point, whose publisher key is `device-mgmt-ca`, or
//!   whose builder key is `console-tls` is the field problem `policy` (422), with nothing written and no trust audit;
//!   the same shape with an unrelated P-256 key is 200.
//! - serve: a stored trust record listing the `console-tls-anchor` point refuses `serve` with exit 78, naming the
//!   console key and the trust key's `key_id`; the same with an unrelated key serves.

use std::net::SocketAddr;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_package::dsse::b64_encode;
use nv_stx_package::trust::TrustPolicy;

use super::enroll::{console_keys, val};
use super::trust::{Bed, append_trust, field, get, policy, put, put_ts, rt, timestamp_by};
use super::{PASSWORD, code};
use crate::api::issuer::{DESIRED_STATE_KEY, DEVICE_CA_KEY};
use crate::release_keys::p256_point;
use crate::store::ROLE_PRODUCTION;
use crate::store::tests::scratch;
use crate::store::trust::{StoredTrust, hex, sha256};
use crate::{ANCHOR_KEY, EX_CONFIG, Failure, TLS_KEY, init, prepare};

/// The P-256 point of the console key `name` in `dir`'s key store.
fn console_point(dir: &Path, name: &str) -> [u8; 65] {
    p256_point(&console_keys(dir).public_key_spki(name).unwrap()).unwrap()
}

/// A freshly generated P-256 point no console has.
fn unrelated_point() -> [u8; 65] {
    let d = scratch("relkeys-unrelated");
    let spki = FileKeyStore::create(d.join("keys"))
        .unwrap()
        .generate("other")
        .unwrap();
    let _ = std::fs::remove_dir_all(&d);
    p256_point(&spki).unwrap()
}

/// A `trust-policy.v1` key entry for `point`.
fn key(key_id: &str, point: &[u8; 65]) -> serde_json::Value {
    serde_json::json!({
        "key_id": key_id,
        "alg": "ecdsa-p256-sha256",
        "public_key": b64_encode(point),
        "fingerprint": format!("sha256:{}", hex(&sha256(point))),
    })
}

/// Where a policy lists its one key.
#[derive(Clone, Copy, Debug)]
enum Place {
    Root,
    Publisher,
    Builder,
}

/// The pre-release fixture policy at `generation` with one P-256 key, `key_id` over `point`, at `place`.
fn policy_with(generation: u64, place: Place, key_id: &str, point: &[u8; 65]) -> Vec<u8> {
    let mut v: serde_json::Value =
        serde_json::from_slice(&policy("pre-release", generation)).unwrap();
    let k = key(key_id, point);
    match place {
        Place::Root => v["roots"] = serde_json::json!([k]),
        Place::Publisher => {
            v["publishers"] = serde_json::json!([{
                "publisher_id": "acme",
                "keys": [k],
                "allowed_kinds": ["core"],
                "allowed_classes": ["core"],
            }]);
        }
        Place::Builder => {
            v["builders"] = serde_json::json!([{
                "builder_id": "ci",
                "keys": [k],
                "allowed_source_repos": ["https://nv-stx.invalid/source.git"],
            }]);
        }
    }
    let bytes = serde_json::to_vec(&v).unwrap();
    // the shape itself is a valid policy: only the console-key check can refuse it
    assert!(TrustPolicy::from_json(&bytes).is_ok(), "{place:?}");
    bytes
}

#[test]
fn a_put_listing_a_console_key_is_refused_and_an_unrelated_key_is_taken() {
    rt().block_on(async {
        let bed = Bed::new("relkeys-put", ROLE_PRODUCTION).await;
        let t = bed.token.clone();
        // DENY: each console key in each place is the field problem policy, writing nothing
        for (place, name, key_id) in [
            (Place::Root, DESIRED_STATE_KEY, "root-1"),
            (Place::Publisher, DEVICE_CA_KEY, "publisher-1"),
            (Place::Builder, TLS_KEY, "builder-1"),
        ] {
            let body = policy_with(1, place, key_id, &console_point(&bed.dir, name));
            let r = bed.ask(put(&t, Some("\"0\""), &body)).await;
            assert_eq!(
                (r.status, code(&r.body).as_str()),
                (422, "MGT_FIELD_INVALID"),
                "{place:?} {name}: {}",
                r.body
            );
            assert_eq!(field(&r.body), "policy", "{place:?} {name}");
            let fe = &val(&r.body)["field_errors"][0];
            assert_eq!(
                fe["constraint"],
                "a trust-policy.v1 document that lists no key of this console's own"
            );
            // the problem never echoes the key
            let point = console_point(&bed.dir, name);
            assert!(!r.body.contains(&b64_encode(&point)), "{}", r.body);
            assert_eq!(bed.written(), (0, 0), "{place:?} {name}: nothing written");
            let g = bed.ask(get(&t)).await;
            assert_eq!(g.status, 200);
            assert_eq!(val(&g.body)["generation"], "0", "{place:?} {name}");
        }
        // ALLOW: the same shapes with an unrelated P-256 key are taken, one generation each; the first policy's trust
        // timestamp is signed by that key, its root (F3 of #2150), and the later ones keep its freshness
        let other_kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let other: [u8; 65] = other_kp.public_key().as_ref().try_into().unwrap();
        for (generation, place) in [(1, Place::Root), (2, Place::Publisher), (3, Place::Builder)] {
            let body = policy_with(generation, place, "other-1", &other);
            let tag = format!("\"{}\"", generation - 1);
            let req = if generation == 1 {
                let f = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["freshness"]
                    .clone();
                let ts = timestamp_by(&f, "other-1", |m| {
                    other_kp
                        .sign(&SystemRandom::new(), m)
                        .unwrap()
                        .as_ref()
                        .to_vec()
                });
                put_ts(&t, Some(&tag), &ts, &body)
            } else {
                put(&t, Some(&tag), &body)
            };
            let r = bed.ask(req).await;
            assert_eq!(r.status, 200, "{place:?}: {}", r.body);
            assert_eq!(
                bed.written(),
                (generation, usize::try_from(generation).unwrap())
            );
        }
        bed.end();
    });
}

/// `prepare` binds nothing, so any non-zero port does.
fn addr() -> SocketAddr {
    "127.0.0.1:18443".parse().unwrap()
}

/// A console initialised and served once (so all four keys exist), then a stored trust record listing `key_id` over
/// the point `point_of` gives for that state directory, appended to its journal.
fn console_with_stored_policy(
    tag: &str,
    key_id: &str,
    point_of: impl FnOnce(&Path) -> [u8; 65],
) -> std::path::PathBuf {
    let d = scratch(tag);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    assert!(
        prepare(&d, addr(), None, PasswordPolicy::FLOOR).is_ok(),
        "the first serve"
    );
    let body = policy_with(1, Place::Root, key_id, &point_of(&d));
    let stored = StoredTrust::new(body.clone(), TrustPolicy::from_json(&body).unwrap(), 7);
    append_trust(&d, stored.encode().unwrap());
    d
}

#[test]
fn serve_refuses_a_stored_policy_listing_a_console_key() {
    let d = console_with_stored_policy("relkeys-serve-deny", "anchor-root-1", |d| {
        console_point(d, ANCHOR_KEY)
    });
    let msg = match prepare(&d, addr(), None, PasswordPolicy::FLOOR) {
        Ok(_) => panic!("serve must refuse a stored policy listing the console-tls-anchor key"),
        Err(Failure(code, msg)) => {
            assert_eq!(code, EX_CONFIG, "exit 78: {msg}");
            msg
        }
    };
    assert!(
        msg.contains("console-tls-anchor"),
        "names the console key: {msg}"
    );
    assert!(msg.contains("anchor-root-1"), "names the trust key: {msg}");
    let point = console_point(&d, ANCHOR_KEY);
    for bytes in [b64_encode(&point), hex(&point)] {
        assert!(!msg.contains(&bytes), "no key bytes: {msg}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn serve_takes_a_stored_policy_with_an_unrelated_key() {
    let d =
        console_with_stored_policy("relkeys-serve-allow", "other-root-1", |_| unrelated_point());
    let (console, _) = prepare(&d, addr(), None, PasswordPolicy::FLOOR).expect("serve");
    // the policy is there, so the check ran over it
    let t = console.store().trust().unwrap().expect("a stored policy");
    assert_eq!(t.generation, 1);
    assert_eq!(t.policy.roots[0].key_id, "other-root-1");
    let _ = std::fs::remove_dir_all(&d);
}
