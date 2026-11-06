//! Client checksums over the decoded payload (SEAM-07 §3.11; OD-S3-15's default set, the subset served now: CRC32,
//! CRC32C, CRC64NVME and SHA256). CRC64NVME is what current AWS SDKs send by default (aws-cli 2.31.35 sends
//! `x-amz-checksum-crc64nvme` on PutBucketPolicy, captured 6 November 2026). The aws-chunked trailer (`x-amz-checksum-<alg>`) names one, and nv-stx-lb compares the value the
//! client sent with the one computed over the decoded bytes before the final-validation permit (INV-S3-20). Nothing
//! is stored with an object (SEAM-03 OD-MD-33 (a): validated, not stored, so not returned on GET). A multipart part
//! keeps its verified value (MultipartPart `checksum`), so UploadPart echoes it and Complete can verify a listed one.

use aws_lc_rs::digest::{Context, SHA256};
use crc_fast::{CrcAlgorithm, Digest};

/// A checksum algorithm served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// CRC-32 (ISO-HDLC, the zlib/IEEE CRC), 4 bytes big-endian.
    Crc32,
    /// CRC-32C (Castagnoli), 4 bytes big-endian.
    Crc32c,
    /// CRC-64/NVME, 8 bytes big-endian.
    Crc64Nvme,
    /// SHA-256, 32 bytes.
    Sha256,
}

impl Algorithm {
    /// The algorithm a checksum header (or trailer) name names, `x-amz-checksum-<alg>`, case-insensitively; `None`
    /// for any other name, SHA1 included (not served yet).
    pub fn from_header_name(name: &[u8]) -> Option<Self> {
        const P: &[u8] = b"x-amz-checksum-";
        let alg = name
            .get(..P.len())
            .filter(|p| p.eq_ignore_ascii_case(P))
            .and(name.get(P.len()..))?;
        Self::from_sdk_name(alg)
    }

    /// The algorithm an `x-amz-sdk-checksum-algorithm` value names (`CRC32`, `CRC32C`, `CRC64NVME`, `SHA256`),
    /// case-insensitively.
    pub fn from_sdk_name(v: &[u8]) -> Option<Self> {
        if v.eq_ignore_ascii_case(b"crc32") {
            Some(Self::Crc32)
        } else if v.eq_ignore_ascii_case(b"crc32c") {
            Some(Self::Crc32c)
        } else if v.eq_ignore_ascii_case(b"crc64nvme") {
            Some(Self::Crc64Nvme)
        } else if v.eq_ignore_ascii_case(b"sha256") {
            Some(Self::Sha256)
        } else {
            None
        }
    }

    /// The SDK name, upper case (`x-amz-sdk-checksum-algorithm`, the `Checksum<ALG>` element suffix).
    pub fn sdk_name(self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Crc32c => "CRC32C",
            Self::Crc64Nvme => "CRC64NVME",
            Self::Sha256 => "SHA256",
        }
    }

    /// The lowercase header name as text (a response header's name).
    pub fn header_str(self) -> &'static str {
        match self {
            Self::Crc32 => "x-amz-checksum-crc32",
            Self::Crc32c => "x-amz-checksum-crc32c",
            Self::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Self::Sha256 => "x-amz-checksum-sha256",
        }
    }

    /// The lowercase trailer name.
    pub fn header_name(self) -> &'static [u8] {
        match self {
            Self::Crc32 => b"x-amz-checksum-crc32",
            Self::Crc32c => b"x-amz-checksum-crc32c",
            Self::Crc64Nvme => b"x-amz-checksum-crc64nvme",
            Self::Sha256 => b"x-amz-checksum-sha256",
        }
    }
}

enum Inner {
    /// A CRC-32 variant: the result is in the low 32 bits.
    Crc(Box<Digest>),
    /// CRC-64/NVME: all 64 bits.
    Crc64(Box<Digest>),
    Sha(Box<Context>),
}

/// One running checksum over the decoded bytes, in logical order.
pub struct Running {
    alg: Algorithm,
    inner: Inner,
}

impl core::fmt::Debug for Running {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Running").field("alg", &self.alg).finish()
    }
}

impl Running {
    /// A fresh checksum of `alg`.
    pub fn new(alg: Algorithm) -> Self {
        let inner = match alg {
            Algorithm::Crc32 => Inner::Crc(Box::new(Digest::new(CrcAlgorithm::Crc32IsoHdlc))),
            Algorithm::Crc32c => Inner::Crc(Box::new(Digest::new(CrcAlgorithm::Crc32Iscsi))),
            Algorithm::Crc64Nvme => Inner::Crc64(Box::new(Digest::new(CrcAlgorithm::Crc64Nvme))),
            Algorithm::Sha256 => Inner::Sha(Box::new(Context::new(&SHA256))),
        };
        Self { alg, inner }
    }

    /// The algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// Absorb the next decoded bytes.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.inner {
            Inner::Crc(d) | Inner::Crc64(d) => d.update(data),
            Inner::Sha(c) => c.update(data),
        }
    }

    /// The checksum's bytes: 4 big-endian bytes for the CRC-32s, 8 for CRC-64/NVME, 32 for SHA-256.
    pub fn finish(self) -> Vec<u8> {
        match self.inner {
            // both CRC-32 variants keep their result in the low 32 bits
            Inner::Crc(d) => u32::try_from(d.finalize() & 0xFFFF_FFFF)
                .unwrap_or(0)
                .to_be_bytes()
                .to_vec(),
            Inner::Crc64(d) => d.finalize().to_be_bytes().to_vec(),
            Inner::Sha(c) => (*c).finish().as_ref().to_vec(),
        }
    }
}

/// Standard base64 with padding (RFC 4648 §4), encoded.
pub fn encode_base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sym = |v: u8| char::from(A.get(usize::from(v & 63)).copied().unwrap_or(b'='));
    let mut out = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for chunk in b.chunks(3) {
        let (x, y, z) = (
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        );
        out.push(sym(x >> 2));
        out.push(sym(((x & 3) << 4) | (y >> 4)));
        out.push(if chunk.len() > 1 {
            sym(((y & 15) << 2) | (z >> 6))
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { sym(z & 63) } else { '=' });
    }
    out
}

/// Standard base64 with padding (RFC 4648 §4), decoded; `None` for a non-canonical or malformed encoding (bad length,
/// a character outside the alphabet, misplaced padding, non-zero left-over bits).
pub fn decode_base64(s: &[u8]) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return None;
    }
    let pad = s.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 {
        return None;
    }
    let body = s.get(..s.len().checked_sub(pad)?)?;
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c.wrapping_sub(b'A'))),
            b'a'..=b'z' => Some(u32::from(c.wrapping_sub(b'a')).wrapping_add(26)),
            b'0'..=b'9' => Some(u32::from(c.wrapping_sub(b'0')).wrapping_add(52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(body.len().saturating_mul(3) / 4);
    let (mut bits, mut nbits) = (0u32, 0u32);
    for &c in body {
        bits = (bits.wrapping_shl(6)) | val(c)?;
        nbits = nbits.wrapping_add(6);
        if nbits >= 8 {
            nbits = nbits.wrapping_sub(8);
            out.push(u8::try_from((bits.wrapping_shr(nbits)) & 0xFF).ok()?);
        }
    }
    // the left-over bits must be zero (one canonical encoding)
    if bits & ((1u32.wrapping_shl(nbits)).wrapping_sub(1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn of(alg: Algorithm, parts: &[&[u8]]) -> Vec<u8> {
        let mut r = Running::new(alg);
        for p in parts {
            r.update(p);
        }
        r.finish()
    }

    /// The published check values of the CRC catalogue (CRC-32/ISO-HDLC 0xCBF43926, CRC-32/ISCSI 0xE3069283 over
    /// "123456789") and FIPS 180-2's SHA-256 of "abc": oracles independent of crc-fast and aws-lc-rs, in any split.
    #[test]
    fn the_checksums_match_the_published_check_values_in_any_split() {
        for split in [&[&b"123456789"[..]][..], &[b"1234", b"", b"56789"]] {
            assert_eq!(of(Algorithm::Crc32, split), 0xCBF4_3926u32.to_be_bytes());
            assert_eq!(of(Algorithm::Crc32c, split), 0xE306_9283u32.to_be_bytes());
        }
        let abc = of(Algorithm::Sha256, &[b"a", b"bc"]);
        assert_eq!(
            abc.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // the empty payload: CRC-32 of "" is 0 (AWS: x-amz-checksum-crc32 "AAAAAA==")
        assert_eq!(of(Algorithm::Crc32, &[]), [0, 0, 0, 0]);
    }

    /// CRC-64/NVME against three sources independent of crc-fast: the CRC catalogue's check value 0xAE8B14860A799888
    /// over "123456789"; a bitwise Python implementation (reflected polynomial 0x9A6C9329AC4BC9B5, init and xorout all
    /// ones); and the header a stock aws-cli 2.31.35 sent for this exact PutBucketPolicy document, `PlKqc8Ik2RE=`
    /// (captured with `--debug` against a closed local port, 6 November 2026), which the Python value equals.
    #[test]
    fn crc64nvme_matches_the_catalogue_python_and_the_aws_cli() {
        for split in [&[&b"123456789"[..]][..], &[b"1234", b"", b"56789"]] {
            assert_eq!(
                of(Algorithm::Crc64Nvme, split),
                0xAE8B_1486_0A79_9888u64.to_be_bytes()
            );
        }
        let doc: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;
        assert_eq!(
            of(Algorithm::Crc64Nvme, &[&doc[..20], &doc[20..]]),
            decode_base64(b"PlKqc8Ik2RE=").unwrap()
        );
        assert_eq!(
            of(Algorithm::Crc64Nvme, &[b"hello"]),
            decode_base64(b"M3eFcAZSQlc=").unwrap()
        );
        assert_eq!(of(Algorithm::Crc64Nvme, &[]), [0u8; 8]);
    }

    #[test]
    fn names_map_to_the_served_algorithms_only() {
        assert_eq!(
            Algorithm::from_header_name(b"x-amz-checksum-crc32"),
            Some(Algorithm::Crc32)
        );
        assert_eq!(
            Algorithm::from_header_name(b"X-Amz-Checksum-CRC32C"),
            Some(Algorithm::Crc32c)
        );
        assert_eq!(Algorithm::from_sdk_name(b"SHA256"), Some(Algorithm::Sha256));
        assert_eq!(
            Algorithm::from_sdk_name(b"CRC64NVME"),
            Some(Algorithm::Crc64Nvme)
        );
        for not_served in [
            &b"x-amz-checksum-sha1"[..],
            b"x-amz-checksum-crc64",
            b"x-amz-checksum-",
            b"x-amz-meta-crc32",
        ] {
            assert_eq!(Algorithm::from_header_name(not_served), None);
        }
        for a in [
            Algorithm::Crc32,
            Algorithm::Crc32c,
            Algorithm::Crc64Nvme,
            Algorithm::Sha256,
        ] {
            assert_eq!(Algorithm::from_header_name(a.header_name()), Some(a));
        }
    }

    /// RFC 4648 §10 vectors decode; every malformed or non-canonical form is refused.
    #[test]
    fn base64_decodes_rfc_4648_vectors_and_refuses_the_rest() {
        for (enc, dec) in [
            (&b"Zg=="[..], &b"f"[..]),
            (b"Zm8=", b"fo"),
            (b"Zm9v", b"foo"),
            (b"Zm9vYg==", b"foob"),
            (b"Zm9vYmFy", b"foobar"),
            (b"AAAAAA==", b"\0\0\0\0"),
        ] {
            assert_eq!(decode_base64(enc).as_deref(), Some(dec));
        }
        for bad in [
            &b""[..],
            b"Zg=",
            b"Zh==",
            b"Z===",
            b"Zg==Zg==",
            b"Zm9v!A==",
            b"Zm 9",
        ] {
            assert_eq!(decode_base64(bad), None, "{bad:?}");
        }
    }
}
