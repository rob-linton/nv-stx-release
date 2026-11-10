//! No console key is a release-signing key (WP-D3-29 task 7b; SEAM-23 INV-CON-48: the console's TLS, device-management
//! CA and desired-state keys "cannot sign releases"; nv-stx3's owner rulings D329k-K7..K10, 9 November 2026).
//!
//! On the console a release key is a key its own package trust policy (`S/trust`) accepts for signing: `roots[]`,
//! `publishers[].keys[]` and `builders[].keys[]`. `serve` takes the P-256 point of each of the four console keys
//! ([`p256_point`]) once, refuses to start when the stored policy lists one, and hands them to the `PUT
//! /v1/system/trust` handler, which refuses a policy that lists one ([`first_release_collision`]).

use nv_stx_package::trust::{SigAlg, TrustPolicy};

/// The DER prefix of a P-256 SubjectPublicKeyInfo whose point is uncompressed: SEQUENCE { SEQUENCE { id-ecPublicKey,
/// prime256v1 }, BIT STRING (66 bytes, no unused bits) }.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The console's keys by name, each with its uncompressed P-256 point.
pub(crate) type ConsolePoints = [(&'static str, [u8; 65]); 4];

/// The 65-byte uncompressed point of `spki`, or `None` unless `spki` is exactly [`P256_SPKI_PREFIX`] followed by 65
/// bytes starting `0x04`. A `None` is a key failure for the caller, never a key to skip (K7).
pub(crate) fn p256_point(spki: &[u8]) -> Option<[u8; 65]> {
    let point = spki.strip_prefix(&P256_SPKI_PREFIX[..])?;
    let point: [u8; 65] = point.try_into().ok()?;
    (point[0] == 0x04).then_some(point)
}

/// The first console key that `policy` lists as a signing key, as (the console key's name, the trust key's `key_id`).
///
/// Only `ecdsa-p256-sha256` trust keys are compared: an `ed25519` or `ml-dsa-65` trust key is another algorithm's key
/// and cannot be a P-256 console key, so it shares nothing with one (K7).
pub(crate) fn first_release_collision(
    points: &[(&'static str, [u8; 65])],
    policy: &TrustPolicy,
) -> Option<(&'static str, String)> {
    let listed = policy
        .roots
        .iter()
        .chain(policy.publishers.iter().flat_map(|p| p.keys.iter()))
        .chain(policy.builders.iter().flat_map(|b| b.keys.iter()))
        .filter(|k| k.alg == SigAlg::EcdsaP256Sha256);
    for k in listed {
        if let Some((name, _)) = points
            .iter()
            .find(|(_, point)| k.public_key.as_slice() == point.as_slice())
        {
            return Some((name, k.key_id.clone()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
    use nv_stx_package::trust::{BuilderRule, PublisherRule, SigAlg, TrustKeyRef, TrustPolicy};

    use super::{first_release_collision, p256_point};
    use crate::store::tests::scratch;
    use crate::store::trust::sha256;

    /// A key store SPKI and its point, from a key generated in a fresh scratch store.
    fn store_key(tag: &str) -> (Vec<u8>, [u8; 65]) {
        let d = scratch(tag);
        let ks = FileKeyStore::create(d.join("keys")).unwrap();
        let spki = ks.generate("k").unwrap();
        let point = p256_point(&spki).expect("a store SPKI is a P-256 point");
        let _ = std::fs::remove_dir_all(&d);
        (spki, point)
    }

    fn key(key_id: &str, alg: SigAlg, public_key: &[u8]) -> TrustKeyRef {
        TrustKeyRef {
            key_id: key_id.to_owned(),
            alg,
            public_key: public_key.to_vec(),
            fingerprint: sha256(public_key),
        }
    }

    /// The empty pre-release fixture policy.
    fn empty() -> TrustPolicy {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/formats/fixtures/artifact/policy-pre-release-empty.json");
        TrustPolicy::from_json(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn p256_point_takes_a_store_spki_and_refuses_anything_else() {
        let (spki, point) = store_key("relkeys-spki");
        assert_eq!(spki.len(), 91);
        assert_eq!(point[0], 0x04);
        assert_eq!(&spki[26..], &point[..]);
        // a wrong prefix (the curve OID's last byte changed)
        let mut wrong = spki.clone();
        wrong[22] ^= 0x01;
        assert_eq!(p256_point(&wrong), None);
        // a wrong length: one byte short, one byte long, the prefix alone, nothing
        assert_eq!(p256_point(&spki[..90]), None);
        let mut long = spki.clone();
        long.push(0);
        assert_eq!(p256_point(&long), None);
        assert_eq!(p256_point(&spki[..26]), None);
        assert_eq!(p256_point(&[]), None);
        // a point that is not uncompressed
        for tag in [0x00, 0x02, 0x03, 0x05] {
            let mut p = spki.clone();
            p[26] = tag;
            assert_eq!(p256_point(&p), None, "tag {tag:#04x}");
        }
    }

    #[test]
    fn a_console_point_is_found_in_roots_publishers_and_builders_and_nothing_else_matches() {
        let (_, tls) = store_key("relkeys-tls");
        let (_, ca) = store_key("relkeys-ca");
        let (_, other) = store_key("relkeys-other");
        let points = [
            ("console-tls", tls),
            ("console-tls-anchor", [0x04; 65]),
            ("device-mgmt-ca", ca),
            ("desired-state", [0x04; 65]),
        ];
        // DENY: a root, a publisher's key and a builder's key that are console points
        let mut p = empty();
        p.roots.push(key("root-1", SigAlg::EcdsaP256Sha256, &tls));
        assert_eq!(
            first_release_collision(&points, &p),
            Some(("console-tls", "root-1".to_owned()))
        );
        let mut p = empty();
        p.publishers.push(PublisherRule {
            publisher_id: "acme".to_owned(),
            keys: vec![
                key("pub-0", SigAlg::EcdsaP256Sha256, &other),
                key("pub-1", SigAlg::EcdsaP256Sha256, &ca),
            ],
            allowed_kinds: Vec::new(),
            allowed_classes: Vec::new(),
        });
        assert_eq!(
            first_release_collision(&points, &p),
            Some(("device-mgmt-ca", "pub-1".to_owned()))
        );
        let mut p = empty();
        p.builders.push(BuilderRule {
            builder_id: "ci".to_owned(),
            keys: vec![key("builder-1", SigAlg::EcdsaP256Sha256, &tls)],
            allowed_source_repos: Vec::new(),
        });
        assert_eq!(
            first_release_collision(&points, &p),
            Some(("console-tls", "builder-1".to_owned()))
        );
        // ALLOW: an unrelated P-256 key, and an Ed25519 key of 32 bytes, in every place; and the empty policy
        assert_eq!(first_release_collision(&points, &empty()), None);
        let mut p = empty();
        p.roots.push(key("root-1", SigAlg::EcdsaP256Sha256, &other));
        p.roots.push(key("root-2", SigAlg::Ed25519, &tls[1..33]));
        p.publishers.push(PublisherRule {
            publisher_id: "acme".to_owned(),
            keys: vec![key("pub-1", SigAlg::Ed25519, &ca[1..33])],
            allowed_kinds: Vec::new(),
            allowed_classes: Vec::new(),
        });
        p.builders.push(BuilderRule {
            builder_id: "ci".to_owned(),
            keys: vec![key("builder-1", SigAlg::EcdsaP256Sha256, &other)],
            allowed_source_repos: Vec::new(),
        });
        assert_eq!(first_release_collision(&points, &p), None);
        // an algorithm other than ecdsa-p256-sha256 is never compared, even over the same bytes
        let mut p = empty();
        p.roots.push(key("root-1", SigAlg::MlDsa65, &tls));
        assert_eq!(first_release_collision(&points, &p), None);
    }
}
