//! `AEAD_AES_SIV_CMAC_256` (RFC 5297 §2.4-§2.7; IANA AEAD id 15), the algorithm every NTS implementation supports
//! (RFC 8915 §5.1).
//!
//! aws-lc-rs 1.18.2 has no SIV mode, so it is composed here from aws-lc-rs primitives only (SEAM-01 INV-WS-11: the one
//! crypto API first-party code calls): S2V over AES-128-CMAC (`cmac::AES_128`, key `K1`) and AES-128-CTR (`cipher`,
//! key `K2`) on the synthetic IV with bits 31 and 63 cleared. The tag compare is constant-time
//! (`constant_time::verify_slices_are_equal`). The RFC 5297 Appendix A vectors are the oracle (cross-checked against
//! OpenSSL's AES-SIV through Python `cryptography` 46.0.5 when the vectors were transcribed). The SEAM-01 owners agreed
//! the placement and the "no new crate" choice on 10 November 2026.

use aws_lc_rs::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::{cmac, constant_time, iv::FixedLength};
use zeroize::Zeroizing;

/// The key length of `AEAD_AES_SIV_CMAC_256`: `K1 || K2`, 16 bytes each.
pub const KEY_LEN: usize = 32;
/// The synthetic IV (tag) length, prepended to the ciphertext.
pub const TAG_LEN: usize = 16;
const BLOCK: usize = 16;
/// RFC 5297 §7: S2V takes at most 126 associated-data components besides the plaintext.
const MAX_AD: usize = 126;

/// Why a seal or open failed. An open failure never says which check refused it beyond `Authentication`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SivError {
    /// More than 126 associated-data components.
    TooManyComponents,
    /// The sealed input is shorter than the tag.
    Truncated,
    /// The recomputed synthetic IV does not match: tampered ciphertext, associated data, nonce or key.
    Authentication,
    /// aws-lc-rs refused an operation (never expected with a 32-byte key).
    Crypto,
}

/// An `AEAD_AES_SIV_CMAC_256` key. Its bytes are wiped on drop and never shown by `Debug`.
pub struct SivKey(Zeroizing<[u8; KEY_LEN]>);

impl SivKey {
    /// A key from its 32 bytes (for NTS: the RFC 5705 exporter output, RFC 8915 §5.1).
    #[must_use]
    pub fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A key from a slice of exactly 32 bytes.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; KEY_LEN] = bytes.try_into().ok()?;
        Some(Self::new(arr))
    }

    fn halves(&self) -> (&[u8], &[u8]) {
        self.0.split_at(KEY_LEN / 2)
    }

    /// Seals `plaintext` under the associated-data vector `ad` (for nonce-based use the nonce is the last component,
    /// RFC 5297 §3). Returns `V || C`.
    ///
    /// # Errors
    /// `TooManyComponents` past 126 components; `Crypto` if aws-lc-rs refuses.
    pub fn seal(&self, ad: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, SivError> {
        let (k1, k2) = self.halves();
        let v = s2v(k1, ad, plaintext)?;
        let mut out = Vec::with_capacity(TAG_LEN + plaintext.len());
        out.extend_from_slice(&v);
        out.extend_from_slice(plaintext);
        if let Some(body) = out.get_mut(TAG_LEN..) {
            ctr(k2, v, body)?;
        }
        Ok(out)
    }

    /// Opens `V || C` under `ad`. The plaintext is returned only after the synthetic IV verified (constant time).
    ///
    /// # Errors
    /// `Truncated` below 16 bytes; `Authentication` on any mismatch; `TooManyComponents`; `Crypto`.
    pub fn open(&self, ad: &[&[u8]], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, SivError> {
        let (k1, k2) = self.halves();
        let (v, c) = sealed
            .split_at_checked(TAG_LEN)
            .ok_or(SivError::Truncated)?;
        let v: [u8; TAG_LEN] = v.try_into().map_err(|_| SivError::Truncated)?;
        let mut p = Zeroizing::new(c.to_vec());
        ctr(k2, v, &mut p)?;
        let t = s2v(k1, ad, &p)?;
        constant_time::verify_slices_are_equal(&t, &v).map_err(|_| SivError::Authentication)?;
        Ok(p)
    }
}

impl core::fmt::Debug for SivKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SivKey(..)")
    }
}

fn cmac_key(k1: &[u8]) -> Result<cmac::Key, SivError> {
    cmac::Key::new(cmac::AES_128, k1).map_err(|_| SivError::Crypto)
}

fn mac(key: &cmac::Key, data: &[u8]) -> Result<[u8; BLOCK], SivError> {
    let tag = cmac::sign(key, data).map_err(|_| SivError::Crypto)?;
    tag.as_ref().try_into().map_err(|_| SivError::Crypto)
}

/// `dbl` (RFC 5297 §2.3): multiplication by x in GF(2^128).
fn dbl(b: [u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    let mut carry = 0u8;
    for i in (0..BLOCK).rev() {
        out[i] = (b[i] << 1) | carry;
        carry = b[i] >> 7;
    }
    if carry == 1 {
        out[BLOCK - 1] ^= 0x87;
    }
    out
}

fn xor(mut a: [u8; BLOCK], b: &[u8; BLOCK]) -> [u8; BLOCK] {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
    a
}

/// S2V (RFC 5297 §2.4) over `ad` then the final component `last`.
fn s2v(k1: &[u8], ad: &[&[u8]], last: &[u8]) -> Result<[u8; BLOCK], SivError> {
    if ad.len() > MAX_AD {
        return Err(SivError::TooManyComponents);
    }
    let key = cmac_key(k1)?;
    let mut d = mac(&key, &[0u8; BLOCK])?;
    for s in ad {
        d = xor(dbl(d), &mac(&key, s)?);
    }
    if last.len() >= BLOCK {
        let mut t = Zeroizing::new(last.to_vec());
        let off = t.len() - BLOCK;
        for (x, y) in t.iter_mut().skip(off).zip(&d) {
            *x ^= y;
        }
        mac(&key, &t)
    } else {
        let mut padded = Zeroizing::new([0u8; BLOCK]);
        padded[..last.len()].copy_from_slice(last);
        padded[last.len()] = 0x80;
        mac(&key, &xor(dbl(d), &padded))
    }
}

/// AES-128-CTR keyed by `K2` from `Q` = `V` with bits 31 and 63 cleared (RFC 5297 §2.6), in place.
fn ctr(k2: &[u8], v: [u8; BLOCK], data: &mut [u8]) -> Result<(), SivError> {
    if data.is_empty() {
        return Ok(());
    }
    let mut q = v;
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    let key = UnboundCipherKey::new(&AES_128, k2).map_err(|_| SivError::Crypto)?;
    let enc = EncryptingKey::ctr(key).map_err(|_| SivError::Crypto)?;
    enc.less_safe_encrypt(data, EncryptionContext::Iv128(FixedLength::from(q)))
        .map(|_| ())
        .map_err(|_| SivError::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 5297 A.1, deterministic authenticated encryption.
    fn a1() -> (SivKey, Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            SivKey::from_slice(&h(
                "fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff",
            ))
            .unwrap(),
            h("10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627"),
            h("11223344 55667788 99aabbcc ddee"),
            h("85632d07 c6e8f37f 950acd32 0a2ecc93 40c02b96 90c4dc04 daef7f6a fe5c"),
        )
    }

    #[test]
    fn rfc5297_a1_deterministic() {
        let (k, ad, p, want) = a1();
        assert_eq!(k.seal(&[&ad], &p).unwrap(), want);
        assert_eq!(*k.open(&[&ad], &want).unwrap(), p);
    }

    // RFC 5297 A.2, nonce-based authenticated encryption: AD1, AD2, then the nonce as the last AD component.
    #[test]
    fn rfc5297_a2_nonce_based() {
        let k = SivKey::from_slice(&h(
            "7f7e7d7c 7b7a7978 77767574 73727170 40414243 44454647 48494a4b 4c4d4e4f",
        ))
        .unwrap();
        let ad1 = h(
            "00112233 44556677 8899aabb ccddeeff deaddada deaddada ffeeddcc bbaa9988 77665544 33221100",
        );
        let ad2 = h("10203040 50607080 90a0");
        let nonce = h("09f91102 9d74e35b d84156c5 635688c0");
        let p = h(
            "74686973 20697320 736f6d65 20706c61 696e7465 78742074 6f20656e 63727970 74207573 696e6720 5349562d 414553",
        );
        let want = h(
            "7bdb6e3b 432667eb 06f4d14b ff2fbd0f cb900f2f ddbe4043 26601965 c889bf17 dba77ceb 094fa663 b7a3f748 ba8af829 ea64ad54 4a272e9c 485b62a3 fd5c0d",
        );
        assert_eq!(k.seal(&[&ad1, &ad2, &nonce], &p).unwrap(), want);
        assert_eq!(*k.open(&[&ad1, &ad2, &nonce], &want).unwrap(), p);
    }

    // Deny: every single-bit flip of the tag, the ciphertext, the AD or the key is refused.
    #[test]
    fn a_flipped_bit_anywhere_is_refused() {
        let (k, ad, _, sealed) = a1();
        for i in 0..sealed.len() * 8 {
            let mut s = sealed.clone();
            s[i / 8] ^= 1 << (i % 8);
            assert_eq!(
                k.open(&[&ad], &s).unwrap_err(),
                SivError::Authentication,
                "bit {i}"
            );
        }
        let mut bad_ad = ad.clone();
        bad_ad[0] ^= 1;
        assert_eq!(
            k.open(&[&bad_ad], &sealed).unwrap_err(),
            SivError::Authentication
        );
        // the AD vector's shape is authenticated too: the same bytes split differently do not open
        assert_eq!(
            k.open(&[&ad[..8], &ad[8..]], &sealed).unwrap_err(),
            SivError::Authentication
        );
        let mut kb = h("fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff");
        kb[31] ^= 1;
        let k2 = SivKey::from_slice(&kb).unwrap();
        assert_eq!(
            k2.open(&[&ad], &sealed).unwrap_err(),
            SivError::Authentication
        );
    }

    #[test]
    fn empty_plaintext_and_short_inputs() {
        let (k, ad, _, _) = a1();
        let sealed = k.seal(&[&ad, b"nonce-nonce-1234"], &[]).unwrap();
        assert_eq!(sealed.len(), TAG_LEN);
        assert!(
            k.open(&[&ad, b"nonce-nonce-1234"], &sealed)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            k.open(&[&ad], &sealed[..TAG_LEN - 1]).unwrap_err(),
            SivError::Truncated
        );
        let many: Vec<&[u8]> = vec![&b"x"[..]; MAX_AD + 1];
        assert_eq!(
            k.seal(&many, b"p").unwrap_err(),
            SivError::TooManyComponents
        );
        assert!(SivKey::from_slice(&[0u8; 31]).is_none());
        assert_eq!(format!("{k:?}"), "SivKey(..)");
    }
}
