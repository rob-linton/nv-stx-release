//! SEAM-15 `aes256-kwp-ctx-v1` (§3.7.3; OD-KEY-02 (a) conditions C2, C4, C5 and C6), as the KMS wraps and unwraps
//! pool DEKs under a namespace KEK (SEAM-22 §3.6 second row).
//!
//! Oracle: `tools/fixture-ref/key_wrap_ref.py` (Python `cryptography` HKDF-SHA-384 and AES-256-KWP, written from the
//! SEAM-15 text), whose vectors also carry the SEAM-22 `kms-kwp-ctx-v1` wrap of the same DEK under the same key and
//! context bytes (C6 cross-check). Every DENY is paired with the honest unwrap returning the original DEK.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_core::hierarchy::{
    HierarchyError, KEY_LEN, KEY_WRAP_V1_WRAPPED_LEN, key_wrap_v1_unwrap_into, key_wrap_v1_wrap,
};
use nv_stx_kms_proto::wrap_context::WrapContext;

const VECTORS: &str = include_str!("vectors/aes256-kwp-ctx-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    kek: [u8; KEY_LEN],
    context: Vec<u8>,
    dek: [u8; KEY_LEN],
    wrapped: Vec<u8>,
    kms_kwp: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut cur: Option<Case> = None;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        if let Some(name) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.extend(cur.take());
            cur = Some(Case {
                name: name.to_owned(),
                kek: [0; KEY_LEN],
                context: Vec::new(),
                dek: [0; KEY_LEN],
                wrapped: Vec::new(),
                kms_kwp: Vec::new(),
            });
            continue;
        }
        let c = cur.as_mut().unwrap();
        let (k, v) = line.split_once('=').unwrap();
        match k {
            "kek" => c.kek.copy_from_slice(&unhex(v)),
            "context" => c.context = unhex(v),
            "dek" => c.dek.copy_from_slice(&unhex(v)),
            "wrapped" => c.wrapped = unhex(v),
            "kms_kwp" => c.kms_kwp = unhex(v),
            other => panic!("unknown vector field {other}"),
        }
    }
    out.extend(cur);
    assert_eq!(out.len(), 4, "harness: every reference case is read");
    out
}

fn unwrap(
    kek: &[u8; KEY_LEN],
    ctx: &WrapContext,
    wrapped: &[u8],
) -> Result<[u8; KEY_LEN], HierarchyError> {
    let mut out = [0x5au8; KEY_LEN];
    key_wrap_v1_unwrap_into(kek, ctx, wrapped, &mut out).map(|()| out)
}

/// ALLOW: aws-lc-rs through `key_wrap_v1_wrap` equals the independent reference byte for byte (40 bytes), and the
/// unwrap returns the DEK. C6: the SEAM-22 `kms-kwp-ctx-v1` wrap of the same DEK under the same key and context bytes
/// is different and never opens under the SEAM-15 construction (C5: the salts keep the two seams apart).
#[test]
fn aes256_kwp_ctx_v1_matches_the_reference_and_never_opens_a_seam22_wrap() {
    for c in cases() {
        let ctx = WrapContext::from_bytes(&c.context).unwrap();
        let w = key_wrap_v1_wrap(&c.kek, &ctx, &c.dek).unwrap();
        assert_eq!(w.len(), KEY_WRAP_V1_WRAPPED_LEN);
        assert_eq!(w.as_slice(), c.wrapped.as_slice(), "{}", c.name);
        assert_eq!(
            unwrap(&c.kek, &ctx, &c.wrapped).unwrap(),
            c.dek,
            "{}",
            c.name
        );
        // C6 cross-check
        assert_ne!(c.kms_kwp, c.wrapped, "{}", c.name);
        assert_eq!(
            unwrap(&c.kek, &ctx, &c.kms_kwp),
            Err(HierarchyError::UnwrapFailed),
            "{}: a SEAM-22 wrap opened under aes256-kwp-ctx-v1",
            c.name
        );
    }
}

/// DENY (C2, C4; SEAM-15 INV-KEY-14): flipping any one byte of the 104-byte context that still decodes, any byte of
/// the wrapped value, or the KEK makes the unwrap fail with the one error class, and the output slot is wiped (no
/// partial key bytes). A wrapped value of another length is the same refusal. PRESERVE: the unchanged inputs unwrap.
#[test]
fn every_context_byte_wrap_byte_and_kek_is_bound() {
    let c = &cases()[0];
    let ctx = WrapContext::from_bytes(&c.context).unwrap();
    assert_eq!(unwrap(&c.kek, &ctx, &c.wrapped).unwrap(), c.dek);
    let mut bound = 0;
    for i in 0..c.context.len() {
        let mut flipped = c.context.clone();
        flipped[i] ^= 0x01;
        // a flip the decoder refuses (prefix, kind, purpose, wrap_alg, envelope version, ...) never reaches an unwrap
        let Ok(other) = WrapContext::from_bytes(&flipped) else {
            continue;
        };
        bound += 1;
        let mut out = [0x5au8; KEY_LEN];
        assert_eq!(
            key_wrap_v1_unwrap_into(&c.kek, &other, &c.wrapped, &mut out),
            Err(HierarchyError::UnwrapFailed),
            "context byte {i} is not bound"
        );
        assert_eq!(
            out, [0u8; KEY_LEN],
            "context byte {i}: partial key bytes left in the slot"
        );
    }
    assert!(
        bound >= 90,
        "harness: most context bytes decode when flipped ({bound})"
    );
    for i in 0..c.wrapped.len() {
        let mut w = c.wrapped.clone();
        w[i] ^= 0x80;
        assert_eq!(
            unwrap(&c.kek, &ctx, &w),
            Err(HierarchyError::UnwrapFailed),
            "wrap byte {i}"
        );
    }
    let mut kek = c.kek;
    kek[31] ^= 1;
    assert_eq!(
        unwrap(&kek, &ctx, &c.wrapped),
        Err(HierarchyError::UnwrapFailed)
    );
    assert_eq!(
        unwrap(&c.kek, &ctx, &c.wrapped[..39]),
        Err(HierarchyError::UnwrapFailed)
    );
    let mut long = c.wrapped.clone();
    long.extend_from_slice(&[0; 8]);
    assert_eq!(
        unwrap(&c.kek, &ctx, &long),
        Err(HierarchyError::UnwrapFailed)
    );
    let mut short_out = [0u8; 16];
    assert_eq!(
        key_wrap_v1_unwrap_into(&c.kek, &ctx, &c.wrapped, &mut short_out),
        Err(HierarchyError::BadKeyLength)
    );
}

/// DENY: a context naming `aes256-gcm-wrap-v1` (0x0002) is refused by the KWP construction for wrap and unwrap: the
/// context binds the algorithm. PRESERVE: the same fields with 0x0001 wrap and unwrap.
#[test]
fn a_context_of_another_wrap_algorithm_is_refused() {
    let c = &cases()[0];
    let mut gcm = c.context.clone();
    gcm[101] = 0x02;
    let ctx = WrapContext::from_bytes(&gcm).unwrap();
    assert_eq!(
        key_wrap_v1_wrap(&c.kek, &ctx, &c.dek),
        Err(HierarchyError::UnwrapFailed)
    );
    assert_eq!(
        unwrap(&c.kek, &ctx, &c.wrapped),
        Err(HierarchyError::UnwrapFailed)
    );
    let kwp = WrapContext::from_bytes(&c.context).unwrap();
    assert_eq!(unwrap(&c.kek, &kwp, &c.wrapped).unwrap(), c.dek);
}
