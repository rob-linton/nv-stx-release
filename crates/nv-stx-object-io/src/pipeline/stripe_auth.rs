//! S4.12b C2 (cargo feature `ec-provisional`): the stripe descriptor's authentication tag (SEAM-04 §3.12 [ARCH]: "when
//! the security domain is encrypted, an authentication tag over the descriptor is appended under a key purpose defined
//! by SEAM-15"; the SEAM-04 owner's ruling of 15 November 2026). The purpose is SEAM-15 `manifest-auth` (0x0002): a
//! working MAC key, HMAC-SHA-384, 48-byte tag. This crate holds no key: the host injects a [`DescriptorAuth`] (storage's
//! CP-011 build, over the KMS lease, is C2b), as it injects the parity coder and the record sealer.
//!
//! The rule, both ways: a sealed stripe (its data members encrypted) has a v2 descriptor whose tag verifies; a raw
//! stripe has a v1 descriptor. A writer of a sealed stripe's descriptor without an authenticator refuses, never writing
//! v1 for an encrypted domain; a reader finding a sealed stripe with a v1 descriptor (a strip or downgrade), a raw
//! stripe with a v2 one, or a tag that does not verify refuses the read `IO_INTEGRITY_FAILURE` before any byte.

use nv_stx_errors::{NvStxError, err};
use nv_stx_format::stripe::{
    STRIPE_AUTH_TAG_LEN, StripeAuthKey, StripeDescriptorV1, decode_stripe_descriptor_authenticated,
    encode_stripe_descriptor, encode_stripe_descriptor_v2,
};

/// The keyed half of a v2 stripe descriptor (SEAM-15 `manifest-auth`), injected by the host. Every call names the
/// descriptor whose tenant, namespace and security domain scope the key; the implementation never takes a key from
/// anything else.
pub trait DescriptorAuth: Send + Sync {
    /// The key (ID and version) this node tags `d`'s domain's descriptors under now.
    ///
    /// # Errors
    /// No key could be had (no lease, the KMS refusing): the write fails, nothing is published.
    fn signing_key(&self, d: &StripeDescriptorV1) -> Result<StripeAuthKey, NvStxError>;

    /// HMAC-SHA-384 of `input` under `key`, scoped to `d`'s domain.
    ///
    /// # Errors
    /// As [`DescriptorAuth::signing_key`].
    fn mac(
        &self,
        d: &StripeDescriptorV1,
        key: &StripeAuthKey,
        input: &[u8],
    ) -> Result<[u8; STRIPE_AUTH_TAG_LEN], NvStxError>;

    /// Whether `tag` is the HMAC-SHA-384 of `input` under `key` (compared in constant time).
    ///
    /// # Errors
    /// The key could not be had: the read fails closed with this error, never as verified.
    fn verify(
        &self,
        d: &StripeDescriptorV1,
        key: &StripeAuthKey,
        input: &[u8],
        tag: &[u8; STRIPE_AUTH_TAG_LEN],
    ) -> Result<bool, NvStxError>;
}

/// The descriptor bytes of a stripe: v1 for a raw stripe, v2 with its tag for a sealed one.
///
/// # Errors
/// `ERR_INTERNAL` for a sealed stripe with no authenticator (never v1 for an encrypted domain) or a descriptor the codec
/// refuses; the authenticator's own error.
pub fn encode_descriptor(
    d: &StripeDescriptorV1,
    sealed: bool,
    auth: Option<&dyn DescriptorAuth>,
) -> Result<Vec<u8>, NvStxError> {
    let internal = || NvStxError::builder(err::ERR_INTERNAL).build();
    if !sealed {
        return encode_stripe_descriptor(d).map_err(|_| internal());
    }
    let Some(auth) = auth else {
        // The SEAM-04 owner's C2 condition 2: a path without the manifest-auth key refuses
        tracing::error!(
            err.code = "ERR_INTERNAL",
            "io.put: a sealed stripe's descriptor needs its manifest-auth tag and no authenticator is installed; nothing is published"
        );
        return Err(internal());
    };
    let key = auth.signing_key(d)?;
    encode_stripe_descriptor_v2(d, key, |input| auth.mac(d, &key, input)).map_err(|_| internal())?
}

/// Why a stripe's descriptor is not used.
#[derive(Debug)]
pub enum DescriptorRefusal {
    /// The bytes do not decode (a codec fault): the stripe is unusable, as before C2.
    Malformed,
    /// The descriptor's authentication does not hold (a strip, downgrade, injection or tampered tag): an integrity
    /// failure, the read refused before any byte.
    Integrity(&'static str),
    /// The key could not be had to check the tag: the read fails closed with this error.
    Key(NvStxError),
}

/// The checked descriptor of a stripe whose data members are `sealed`: decoded, its version the one its domain needs,
/// and a v2 tag verified under `auth`.
///
/// # Errors
/// [`DescriptorRefusal`].
pub fn check_descriptor(
    bytes: &[u8],
    sealed: bool,
    auth: Option<&dyn DescriptorAuth>,
) -> Result<StripeDescriptorV1, DescriptorRefusal> {
    let Ok((d, tag)) = decode_stripe_descriptor_authenticated(bytes) else {
        return Err(DescriptorRefusal::Malformed);
    };
    match (sealed, tag) {
        (false, None) => Ok(d),
        // The SEAM-04 owner's C2 condition 1: a mismatch either way is an integrity failure, not a format one
        (false, Some(_)) => Err(DescriptorRefusal::Integrity(
            "a raw stripe's descriptor carries an authentication tag",
        )),
        (true, None) => Err(DescriptorRefusal::Integrity(
            "a sealed stripe's descriptor has no authentication tag",
        )),
        (true, Some(t)) => {
            let Some(auth) = auth else {
                return Err(DescriptorRefusal::Integrity(
                    "a sealed stripe's descriptor tag cannot be checked: no authenticator is installed",
                ));
            };
            match auth.verify(&d, &t.key, &t.mac_input, &t.tag) {
                Ok(true) => Ok(d),
                Ok(false) => Err(DescriptorRefusal::Integrity(
                    "a sealed stripe's descriptor tag does not verify",
                )),
                Err(e) => Err(DescriptorRefusal::Key(e)),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use nv_stx_format::crc32c::crc32c;
    use nv_stx_format::stripe::{
        CODING_MATRIX_VERSION_1, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, StripeFragment,
        StripeMember,
    };

    /// A test-only authenticator (never in a product build: this module is `cfg(test)`): HMAC-SHA-384 under a fixed
    /// key per key version.
    pub(crate) struct TestAuth(pub(crate) u32);

    fn key(version: u32) -> aws_lc_rs::hmac::Key {
        let mut k = [0x40u8; 48];
        k[0] = u8::try_from(version).unwrap();
        aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA384, &k)
    }

    impl DescriptorAuth for TestAuth {
        fn signing_key(&self, _d: &StripeDescriptorV1) -> Result<StripeAuthKey, NvStxError> {
            Ok(StripeAuthKey {
                key_id: [0x7E; 16],
                key_version: self.0,
            })
        }
        fn mac(
            &self,
            _d: &StripeDescriptorV1,
            k: &StripeAuthKey,
            input: &[u8],
        ) -> Result<[u8; STRIPE_AUTH_TAG_LEN], NvStxError> {
            let t = aws_lc_rs::hmac::sign(&key(k.key_version), input);
            let mut out = [0u8; STRIPE_AUTH_TAG_LEN];
            out.copy_from_slice(t.as_ref());
            Ok(out)
        }
        fn verify(
            &self,
            _d: &StripeDescriptorV1,
            k: &StripeAuthKey,
            input: &[u8],
            tag: &[u8; STRIPE_AUTH_TAG_LEN],
        ) -> Result<bool, NvStxError> {
            Ok(aws_lc_rs::hmac::verify(&key(k.key_version), input, tag).is_ok())
        }
    }

    /// A 4+2 descriptor over 10 bytes in fragments of 3.
    pub(crate) fn sample() -> StripeDescriptorV1 {
        let spans = [3u32, 3, 3, 1, 3, 3];
        StripeDescriptorV1 {
            k: 4,
            m: 2,
            coding_scheme: CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL,
            coding_matrix_version: CODING_MATRIX_VERSION_1,
            stripe_id: [0xA1; 16],
            tenant_id: [0x11; 16],
            namespace_id: [0x22; 16],
            security_domain_id: [0x33; 16],
            stripe_generation: 1,
            topology_generation: 7,
            stripe_data_length: 10,
            fragment_length: 3,
            members: spans
                .iter()
                .enumerate()
                .map(|(i, s)| StripeMember {
                    record_id: [0xB0 + u8::try_from(i).unwrap(); 16],
                    group_offset: 3 * u64::try_from(i).unwrap(),
                    span: *s,
                })
                .collect(),
            fragments: (0..6u8)
                .map(|i| StripeFragment {
                    fragment_index: i,
                    fragment_crc32c: 0x1000 + u32::from(i),
                })
                .collect(),
            group_sha256: [0x5C; 32],
        }
    }

    /// `b` with byte `at` flipped and its CRC32C recomputed: a change only the keyed check can see.
    fn tampered(b: &[u8], at: usize) -> Vec<u8> {
        let mut v = b.to_vec();
        v[at] ^= 1;
        let n = v.len() - 4;
        let crc = crc32c(&v[..n]);
        v[n..].copy_from_slice(&crc.to_le_bytes());
        v
    }

    /// ALLOW: a raw stripe's v1 descriptor and a sealed stripe's v2 descriptor (tagged under the authenticator) check
    /// out and decode to the descriptor written.
    #[test]
    fn a_raw_v1_and_a_sealed_tagged_v2_descriptor_check_out() {
        let d = sample();
        let auth = TestAuth(3);
        let raw = encode_descriptor(&d, false, None).unwrap();
        assert_eq!(check_descriptor(&raw, false, None).unwrap(), d);
        let sealed = encode_descriptor(&d, true, Some(&auth)).unwrap();
        assert_eq!(sealed.len(), raw.len() + 72);
        assert_eq!(check_descriptor(&sealed, true, Some(&auth)).unwrap(), d);
    }

    /// DENY (the SEAM-04 owner's C2 conditions 1 and 2): a tampered descriptor (a member's record ID, the group digest,
    /// the key version; each with its CRC recomputed), a tag under another key version, a sealed stripe with a v1
    /// descriptor (strip) and a raw stripe with a v2 one (injection), and a sealed check without an authenticator are
    /// integrity failures; a writer of a sealed stripe without an authenticator refuses (never v1 for an encrypted domain).
    #[test]
    fn a_tampered_stripped_injected_or_unverifiable_descriptor_is_an_integrity_failure() {
        let d = sample();
        let auth = TestAuth(3);
        let sealed = encode_descriptor(&d, true, Some(&auth)).unwrap();
        let raw = encode_descriptor(&d, false, None).unwrap();
        let integrity = |r: Result<StripeDescriptorV1, DescriptorRefusal>| {
            matches!(r, Err(DescriptorRefusal::Integrity(_)))
        };
        // member 0's record ID (byte 120), the group digest (its first byte), the key version (after the key ID)
        let group_at = raw.len() - 4 - 32;
        let version_at = raw.len() - 4 + 16;
        for (what, at) in [
            ("member", 120),
            ("group", group_at),
            ("key version", version_at),
        ] {
            assert!(
                integrity(check_descriptor(&tampered(&sealed, at), true, Some(&auth))),
                "{what}"
            );
        }
        let other = encode_descriptor(&d, true, Some(&TestAuth(4))).unwrap();
        // a tag computed under version 4's key, its key field rewritten to version 3 (CRC recomputed)
        let mut forged = other.clone();
        forged[version_at] = 3;
        let n = forged.len() - 4;
        let crc = crc32c(&forged[..n]);
        forged[n..].copy_from_slice(&crc.to_le_bytes());
        assert!(
            integrity(check_descriptor(&forged, true, Some(&auth))),
            "another key's tag"
        );
        assert!(
            integrity(check_descriptor(&raw, true, Some(&auth))),
            "stripped"
        );
        assert!(
            integrity(check_descriptor(&sealed, false, Some(&auth))),
            "injected"
        );
        assert!(
            integrity(check_descriptor(&sealed, true, None)),
            "no authenticator"
        );
        assert_eq!(
            encode_descriptor(&d, true, None).map_err(|e| e.code()),
            Err(err::ERR_INTERNAL),
            "a sealed writer without an authenticator"
        );
        // a codec fault stays a codec fault: bytes that do not decode are unusable, not an integrity alarm
        assert!(matches!(
            check_descriptor(&sealed[..sealed.len() - 1], true, Some(&auth)),
            Err(DescriptorRefusal::Malformed)
        ));
    }
}
