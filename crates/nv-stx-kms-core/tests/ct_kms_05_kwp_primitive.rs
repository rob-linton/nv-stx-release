//! CT-KMS-05 extension (WP-M0-16; SEAM-15 OD-KEY-02 crypto review,
//! `PLANS/implementation/notes/OD-KEY-02-kwp-crypto-review.md`): the AES-256-KWP primitive under `kms-kwp-ctx-v1`.
//!
//! The vectors come from `tools/fixture-ref/kwp_ref.py`, which uses OpenSSL (Python `cryptography`) and refuses to
//! emit unless it first reproduces the RFC 5649 §6 published vectors, so aws-lc-rs is compared against an anchored,
//! independent implementation. Every DENY is paired with the honest unwrap returning the original bytes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::key_wrap::{AES_256, AesKek, KeyWrapPadded};
use nv_stx_kms_core::hierarchy::{
    EscrowContext, EscrowSecret, HierarchyError, Id16, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
};

const VECTORS: &str = include_str!("vectors/aes256-kwp-primitive.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn kek_bytes() -> Vec<u8> {
    let line = VECTORS.lines().find(|l| l.starts_with("kek ")).unwrap();
    unhex(&line[4..])
}

fn vectors() -> Vec<(usize, Vec<u8>, Vec<u8>)> {
    VECTORS
        .lines()
        .filter(|l| l.starts_with("kwp "))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f[1].parse().unwrap(), unhex(f[2]), unhex(f[3]))
        })
        .collect()
}

fn wrap(kek: &[u8], p: &[u8]) -> Result<Vec<u8>, ()> {
    let k = AesKek::new(&AES_256, kek).map_err(|_| ())?;
    let mut out = vec![0u8; p.len() + 16];
    let n = k.wrap_with_padding(p, &mut out).map_err(|_| ())?.len();
    out.truncate(n);
    Ok(out)
}

fn unwrap(kek: &[u8], w: &[u8]) -> Result<Vec<u8>, ()> {
    let k = AesKek::new(&AES_256, kek).map_err(|_| ())?;
    let mut out = vec![0u8; w.len()];
    let n = k.unwrap_with_padding(w, &mut out).map_err(|_| ())?.len();
    out.truncate(n);
    Ok(out)
}

/// PRESERVE: aws-lc-rs AES-256-KWP equals the anchored OpenSSL reference byte for byte at every length, unwraps
/// back, and the output length is 8 + ceil(len / 8) * 8 (SP 800-38F KWP; 40 B for a 32 B DEK, SEAM-15 §3.7).
#[test]
fn ct_kms_05_kwp_matches_anchored_reference() {
    let kek = kek_bytes();
    let v = vectors();
    assert_eq!(v.len(), 11, "vector count");
    for (n, p, w) in v {
        assert_eq!(p.len(), n);
        assert_eq!(wrap(&kek, &p).unwrap(), w, "wrap len {n}");
        assert_eq!(unwrap(&kek, &w).unwrap(), p, "unwrap len {n}");
        assert_eq!(w.len(), 8 + n.div_ceil(8) * 8, "length len {n}");
    }
    assert_eq!(wrap(&kek, &[7u8; 32]).unwrap().len(), 40);
}

/// DENY: every single-bit flip of a wrapped key is refused (1, 32 and 33 B plaintexts: the one-block KWP case, the
/// DEK size and the first multi-block padded case); truncation, extension and another KEK are refused; the honest
/// unwrap of the same bytes returns the plaintext (the paired PRESERVE).
#[test]
fn ct_kms_05_kwp_refuses_every_tamper() {
    let kek = kek_bytes();
    let mut other = kek.clone();
    other[0] ^= 1;
    for (n, p, w) in vectors().into_iter().filter(|v| [1, 32, 33].contains(&v.0)) {
        assert_eq!(unwrap(&kek, &w).unwrap(), p, "honest len {n}");
        for i in 0..w.len() {
            for bit in 0..8 {
                let mut t = w.clone();
                t[i] ^= 1 << bit;
                assert!(
                    unwrap(&kek, &t).is_err(),
                    "len {n} byte {i} bit {bit} accepted"
                );
            }
        }
        assert!(
            unwrap(&kek, &w[..w.len() - 8]).is_err(),
            "len {n} truncated by 8"
        );
        assert!(
            unwrap(&kek, &w[..w.len() - 1]).is_err(),
            "len {n} truncated by 1"
        );
        let mut longer = w.clone();
        longer.extend_from_slice(&[0u8; 8]);
        assert!(unwrap(&kek, &longer).is_err(), "len {n} extended by 8");
        assert!(unwrap(&other, &w).is_err(), "len {n} wrong KEK");
    }
    assert!(unwrap(&kek, &[]).is_err());
}

fn ctx(namespace: u8) -> EscrowContext {
    EscrowContext {
        authority_id: Id16([1; 16]),
        authority_epoch: 7,
        secret: EscrowSecret::Nsk {
            tenant_id: Id16([2; 16]),
            namespace_id: Id16([namespace; 16]),
        },
        recovery_generation: 3,
    }
}

/// Through the real `kms-kwp-ctx-v1` construction: PRESERVE round trips at 1, 32 and the 4096 B maximum; DENY the
/// length bounds (0 and 4097 are `BadKeyLength`) and a wrap moved to another context (another namespace) or opened
/// under another wrapping key (`UnwrapFailed`, the HKDF context binding); the same DEK under two contexts gives two
/// different wraps.
#[test]
fn ct_kms_05_kwp_ctx_v1_bounds_and_context_binding() {
    let wk = [0x5Au8; 32];
    for n in [1usize, 32, 4096] {
        let key: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let w = kwp_ctx_v1_wrap(&wk, &ctx(3), &key).unwrap();
        assert_eq!(
            kwp_ctx_v1_unwrap(&wk, &ctx(3), &w).unwrap().as_slice(),
            key.as_slice(),
            "len {n}"
        );
        assert_eq!(
            kwp_ctx_v1_unwrap(&wk, &ctx(4), &w).err(),
            Some(HierarchyError::UnwrapFailed),
            "len {n}"
        );
        assert_eq!(
            kwp_ctx_v1_unwrap(&[0x5Bu8; 32], &ctx(3), &w).err(),
            Some(HierarchyError::UnwrapFailed)
        );
    }
    assert_eq!(
        kwp_ctx_v1_wrap(&wk, &ctx(3), &[]).err(),
        Some(HierarchyError::BadKeyLength)
    );
    assert_eq!(
        kwp_ctx_v1_wrap(&wk, &ctx(3), &vec![0u8; 4097]).err(),
        Some(HierarchyError::BadKeyLength)
    );
    let dek = [9u8; 32];
    assert_ne!(
        kwp_ctx_v1_wrap(&wk, &ctx(3), &dek).unwrap(),
        kwp_ctx_v1_wrap(&wk, &ctx(4), &dek).unwrap()
    );
    // determinism (the property the review weighs): same key, context and DEK give the same wrap
    assert_eq!(
        kwp_ctx_v1_wrap(&wk, &ctx(3), &dek).unwrap(),
        kwp_ctx_v1_wrap(&wk, &ctx(3), &dek).unwrap()
    );
}
