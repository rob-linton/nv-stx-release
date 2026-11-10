//! Acceptance of an Ed25519 point encoding as a recovery public key or signature `R` (SEAM-14 §3.19; nv-stx7's
//! SEAM-13/14 ruling of 8 November 2026 for WP-D1-18).
//!
//! aws-lc's verify checks that `S` is in range and that `A` decodes, but not that `A` or `R` has large order: with
//! `A` and `R` the identity and `S = 0`, the cofactorless equation `[S]B = R + [k]A` holds for every message. So a
//! point is acceptable only when its encoding is canonical (the 255-bit `y` is below `p = 2^255 - 19`) and its `y`
//! is none of the eight torsion points' (libsodium's blocklist method: compare `y` with the sign bit cleared, so both
//! signs of each point are refused). The data is public, so no constant-time comparison is needed.

/// The canonical `y` (little-endian, sign bit clear) of the small-order points: the identity (order 1), `p - 1`
/// (order 2), `0` (order 4) and the two order-8 values.
const SMALL_ORDER_Y: [[u8; 32]; 5] = [
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [0x00; 32],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

/// Whether `point` is an acceptable Ed25519 public key (or signature `R`): a canonical encoding of a point outside
/// the small-order subgroup. Whether it decodes to a curve point at all is left to the verifier.
#[must_use]
pub fn ed25519_point_acceptable(point: &[u8; 32]) -> bool {
    let mut y = *point;
    y[31] &= 0x7f;
    // canonical: y < p, where p = 2^255 - 19 is ed ff .. ff 7f little-endian
    let at_least_p = y[31] == 0x7f && y[1..31].iter().all(|b| *b == 0xff) && y[0] >= 0xed;
    !at_least_p && !SMALL_ORDER_Y.contains(&y)
}

/// The domain string that starts a recovery-login message (nv-stx7's SEAM-14 ruling 3 for WP-D1-18).
pub const RECOVERY_LOGIN_DOMAIN: &[u8] = b"nv-stx/recovery-login/v1";

/// Pure Ed25519 verification with both point checks first: `A` (the public key) and `R` (the signature's first 32
/// bytes) must be acceptable before aws-lc runs, and aws-lc keeps its own range check on `S`.
fn verify_checked(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let Some(r) = signature.first_chunk::<32>() else {
        return false;
    };
    // SEAM-14 INV-AUZ-48: an identity or small-order A or R would make a forged (A, R, S = 0) verify for every message
    if !ed25519_point_acceptable(public_key) || !ed25519_point_acceptable(r) {
        return false;
    }
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, public_key)
        .verify(message, signature)
        .is_ok()
}

/// Whether `signature` is `public_key`'s Ed25519 signature of the recovery-login message for `audience` and `nonce`:
/// `"nv-stx/recovery-login/v1" 0x00 ‖ audience (UTF-8) ‖ 0x00 ‖ nonce (32) ‖ SHA-256(public_key) (32)`. The agent
/// passes bytes and gets a verdict; it links no signature code of its own. Constant work for a given input size: the
/// caller runs it even for a challenge it already knows is bad, with a fixed acceptable key when the key is unknown.
#[must_use]
pub fn verify_recovery_login(
    public_key: &[u8; 32],
    audience: &str,
    nonce: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, public_key);
    let mut m = Vec::with_capacity(RECOVERY_LOGIN_DOMAIN.len() + audience.len() + 2 + 64);
    m.extend_from_slice(RECOVERY_LOGIN_DOMAIN);
    m.push(0);
    m.extend_from_slice(audience.as_bytes());
    m.push(0);
    m.extend_from_slice(nonce);
    m.extend_from_slice(digest.as_ref());
    verify_checked(public_key, &m, signature)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{SMALL_ORDER_Y, ed25519_point_acceptable, verify_checked, verify_recovery_login};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    fn unhex64(s: &str) -> [u8; 64] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        <[u8; 64]>::try_from(v).unwrap()
    }

    /// The message written out by hand from the ruling's framing, independently of the function under test.
    fn message(audience: &str, nonce: &[u8; 32], pk: &[u8; 32]) -> Vec<u8> {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pk);
        [
            b"nv-stx/recovery-login/v1".as_slice(),
            &[0],
            audience.as_bytes(),
            &[0],
            nonce,
            d.as_ref(),
        ]
        .concat()
    }

    /// DENY: the forged universal signature (A = identity, R = identity, S = 0) and every small-order R (with S = 0)
    /// under a real key are refused by the point checks, before aws-lc is called.
    #[test]
    fn forged_and_small_order_signatures_are_refused_before_aws_lc() {
        let identity = SMALL_ORDER_Y[0];
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&identity);
        assert!(!verify_recovery_login(&identity, "a", &[1; 32], &forged));
        // a real key with a small-order R and S = 0
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk = <[u8; 32]>::try_from(kp.public_key().as_ref()).unwrap();
        for y in SMALL_ORDER_Y {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&y);
            assert!(!verify_recovery_login(&pk, "a", &[1; 32], &sig), "{y:02x?}");
        }
    }

    /// Raw aws-lc, with no point checks: the oracle the two witnesses below are measured against.
    fn aws_lc_accepts(pk: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
        aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, pk)
            .verify(message, sig)
            .is_ok()
    }

    /// Falsifiable witnesses for both point checks (XO-raised HIGH on #1509). Raw aws-lc ACCEPTS each signature, and
    /// only one point check refuses it, so deleting that check turns this test red.
    /// - A check: the forged universal signature (A = identity, R = identity, S = 0) verifies for any message.
    /// - R check: the real RFC 8032 test-1 key with R = identity and S = k·a mod L, where k = SHA-512(R ‖ A ‖ M) mod L
    ///   and a is the key's clamped scalar. The vector comes from the independent oracle
    ///   `tools/fixture-ref/recovery_login_ref.py` (hashlib and integer arithmetic only) for audience "a" and
    ///   nonce [1; 32]. A passes the A check, so only the R check refuses it.
    #[test]
    fn each_point_check_refuses_a_signature_raw_aws_lc_accepts() {
        let nonce = [1u8; 32];
        let identity = SMALL_ORDER_Y[0];
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&identity);
        assert!(
            aws_lc_accepts(&identity, &message("a", &nonce, &identity), &forged),
            "witness: raw aws-lc accepts the forged universal signature"
        );
        assert!(!verify_recovery_login(&identity, "a", &nonce, &forged));

        let pk = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert!(ed25519_point_acceptable(&pk));
        let r_identity = unhex64(
            "0100000000000000000000000000000000000000000000000000000000000000bab2a06b080a6ad775383ebdc0f90d4d9c99a361423b527bb36584a07bd46809",
        );
        assert!(
            aws_lc_accepts(&pk, &message("a", &nonce, &pk), &r_identity),
            "witness: raw aws-lc accepts R = identity under a real key"
        );
        assert!(!verify_recovery_login(&pk, "a", &nonce, &r_identity));
    }

    /// RFC 8032 §7.1 test 1 (empty message) verifies through the checked path: the point checks keep a real key.
    #[test]
    fn the_rfc_8032_test_1_vector_verifies() {
        let pk = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig = unhex64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert!(verify_checked(&pk, b"", &sig));
        let mut bad = sig;
        bad[63] ^= 1;
        assert!(!verify_checked(&pk, b"", &bad));
    }

    /// ALLOW: a fresh key pair's signature over the framed message verifies. DENY: another audience, another nonce,
    /// one flipped bit and another key each refuse.
    #[test]
    fn a_recovery_login_signature_verifies_only_for_its_message() {
        let rng = SystemRandom::new();
        let kp = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
            .unwrap();
        let pk = <[u8; 32]>::try_from(kp.public_key().as_ref()).unwrap();
        let aud = "nv-stx-recovery:node:nd_aaaa";
        let nonce = [0x5A; 32];
        let sig = <[u8; 64]>::try_from(kp.sign(&message(aud, &nonce, &pk)).as_ref()).unwrap();
        assert!(verify_recovery_login(&pk, aud, &nonce, &sig));
        assert!(!verify_recovery_login(
            &pk,
            "nv-stx-recovery:node:nd_bbbb",
            &nonce,
            &sig
        ));
        assert!(!verify_recovery_login(&pk, aud, &[0x5B; 32], &sig));
        let mut flipped = sig;
        flipped[10] ^= 0x01;
        assert!(!verify_recovery_login(&pk, aud, &nonce, &flipped));
        let other =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        let opk = <[u8; 32]>::try_from(other.public_key().as_ref()).unwrap();
        assert!(!verify_recovery_login(&opk, aud, &nonce, &sig));
    }

    fn unhex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        <[u8; 32]>::try_from(v).unwrap()
    }

    #[test]
    fn every_small_order_point_is_refused_with_either_sign() {
        for y in SMALL_ORDER_Y {
            let mut neg = y;
            neg[31] |= 0x80;
            assert!(!ed25519_point_acceptable(&y), "{y:02x?}");
            assert!(!ed25519_point_acceptable(&neg), "{neg:02x?}");
        }
        // the same points written out independently (libsodium's blocklist entries)
        for s in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        ] {
            assert!(!ed25519_point_acceptable(&unhex(s)), "{s}");
        }
    }

    #[test]
    fn a_non_canonical_y_is_refused() {
        // y = p, p + 1 (the non-canonical forms of 0 and 1) and the largest 255-bit value, with either sign
        for s in [
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ] {
            assert!(!ed25519_point_acceptable(&unhex(s)), "{s}");
        }
    }

    #[test]
    fn real_keys_are_accepted() {
        // RFC 8032 section 7.1, test 1 public key
        let rfc = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        assert!(ed25519_point_acceptable(&rfc));
        // a freshly generated key
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk = <[u8; 32]>::try_from(kp.public_key().as_ref()).unwrap();
        assert!(ed25519_point_acceptable(&pk));
        // the largest canonical y (p - 2) is not refused for being large
        let p_minus_2 = unhex("ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        assert!(ed25519_point_acceptable(&p_minus_2));
    }
}
