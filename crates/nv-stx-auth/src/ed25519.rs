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

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{SMALL_ORDER_Y, ed25519_point_acceptable};
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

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
