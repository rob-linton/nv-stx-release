//! The bed's scratch PKI (SEAM-13 §3.15a, 0.23): test tooling only, behind feature `bed-test-pki`, which only
//! `[dev-dependencies]` enable (nv-stx-storage's binary-level acceptor tests). Never in a product build: a release or
//! bed binary never issues certificates.
//!
//! A [`BedCa`] is a self-signed P-256 CA (pathLen 0, keyCertSign) whose key lives only in memory; it issues P-256
//! leaves with the extended key usages a test asks for. Validity is given in Unix seconds by the caller (nothing here
//! reads a clock), so a test can issue an expired leaf. The PEM writer is the minimal RFC 7468 form (64-column base64).

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use zeroize::Zeroizing;

use super::{CertError, serial, set_validity};

/// Which extended key usages a leaf carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafUsage {
    /// serverAuth only (an acceptor's leaf).
    Server,
    /// clientAuth only (an initiator's leaf).
    Client,
    /// Both.
    Both,
}

/// A leaf certificate and its private key.
pub struct BedLeaf {
    /// The leaf, DER.
    pub cert_der: Vec<u8>,
    /// Its P-256 private key, PKCS#8 DER (zeroized on drop).
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for BedLeaf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: never key bytes, even in test tooling
        f.debug_struct("BedLeaf")
            .field("cert_der_len", &self.cert_der.len())
            .finish_non_exhaustive()
    }
}

/// A scratch CA.
pub struct BedCa {
    key: KeyPair,
    params: CertificateParams,
    der: Vec<u8>,
}

impl core::fmt::Debug for BedCa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BedCa")
            .field("cert_der_len", &self.der.len())
            .finish_non_exhaustive()
    }
}

fn encode(e: rcgen::Error) -> CertError {
    CertError::Encode(e.to_string())
}

impl BedCa {
    /// A fresh CA named `common_name`, valid `[not_before_s, not_after_s]` (Unix seconds).
    ///
    /// # Errors
    /// [`CertError`] when the key cannot be generated or the certificate encoded.
    pub fn new(common_name: &str, not_before_s: u64, not_after_s: u64) -> Result<Self, CertError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(encode)?;
        let mut params = CertificateParams::default();
        set_validity(&mut params, not_before_s, not_after_s)?;
        params.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.key_identifier_method = KeyIdMethod::Sha256;
        let der = params.self_signed(&key).map_err(encode)?.der().to_vec();
        Ok(Self { key, params, der })
    }

    /// The CA certificate, DER.
    pub fn cert_der(&self) -> &[u8] {
        &self.der
    }

    /// The CA certificate, PEM (a trust-bundle file).
    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.der)
    }

    /// A fresh P-256 leaf named `common_name` with `usage`, valid `[not_before_s, not_after_s]`, signed by this CA.
    ///
    /// # Errors
    /// [`CertError`] when the key cannot be generated or the certificate encoded.
    pub fn issue_leaf(
        &self,
        common_name: &str,
        usage: LeafUsage,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<BedLeaf, CertError> {
        self.issue(common_name, usage, None, not_before_s, not_after_s)
    }

    /// [`issue_leaf`](Self::issue_leaf), with `uri` as the leaf's one SAN URI (the SEAM-13 §3.12 identity URI,
    /// `nvstx://<domain>/<cluster>/node/<node>/role/<role>`), so `names::VerifiedLeaf` reads its trust domain. For
    /// nv-stx-storage's bed metadata host tests (Q8). The URI is written as given, never checked here: a test may issue
    /// a leaf the reader refuses.
    ///
    /// # Errors
    /// [`CertError`] when the key cannot be generated, the URI is not IA5 text, or the certificate cannot be encoded.
    pub fn issue_leaf_with_uri(
        &self,
        common_name: &str,
        usage: LeafUsage,
        uri: &str,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<BedLeaf, CertError> {
        self.issue(common_name, usage, Some(uri), not_before_s, not_after_s)
    }

    /// A certificate signed by this CA for a P-256 public key held elsewhere (`point`, uncompressed, 65 bytes), named
    /// `common_name`, valid `[not_before_s, not_after_s]`. For a trust bundle's member entry naming a key whose
    /// private half another process holds (the S4.17 agent e2e: the live verifier's published member key).
    ///
    /// # Errors
    /// [`CertError`] when `point` is not 65 bytes or the certificate cannot be encoded.
    pub fn issue_for_point(
        &self,
        common_name: &str,
        point: &[u8],
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<Vec<u8>, CertError> {
        struct Point<'a>(&'a [u8]);
        impl rcgen::PublicKeyData for Point<'_> {
            fn der_bytes(&self) -> &[u8] {
                self.0
            }
            fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }
        if point.len() != 65 {
            return Err(CertError::Encode("not a P-256 point".to_owned()));
        }
        let mut p = CertificateParams::default();
        set_validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&Point(point), &issuer)
            .map_err(encode)?
            .der()
            .to_vec())
    }

    fn issue(
        &self,
        common_name: &str,
        usage: LeafUsage,
        uri: Option<&str>,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<BedLeaf, CertError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(encode)?;
        let mut p = CertificateParams::default();
        set_validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = match usage {
            LeafUsage::Server => vec![ExtendedKeyUsagePurpose::ServerAuth],
            LeafUsage::Client => vec![ExtendedKeyUsagePurpose::ClientAuth],
            LeafUsage::Both => vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        };
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        if let Some(u) = uri {
            p.subject_alt_names = vec![SanType::URI(
                Ia5String::try_from(u.to_owned()).map_err(encode)?,
            )];
        }
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = p.signed_by(&key, &issuer).map_err(encode)?;
        Ok(BedLeaf {
            cert_der: cert.der().to_vec(),
            key_pkcs8_der: Zeroizing::new(key.serialize_der()),
        })
    }
}

/// (S5.4 P3) A run-scoped cluster identity root: a self-signed P-384 CA whose key lives only in memory, for tests that
/// sign root-signed statements (the verifier bootstrap artefact, [`crate::verifier_bootstrap`]).
pub struct BedRoot {
    der: Vec<u8>,
    key: aws_lc_rs::signature::EcdsaKeyPair,
}

impl core::fmt::Debug for BedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: never key bytes, even in test tooling
        f.debug_struct("BedRoot")
            .field("cert_der_len", &self.der.len())
            .finish_non_exhaustive()
    }
}

impl BedRoot {
    /// A fresh root.
    ///
    /// # Errors
    /// [`CertError`] when the key cannot be generated or the certificate encoded.
    pub fn new() -> Result<Self, CertError> {
        use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(encode)?;
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "bed cluster identity root");
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let der = p.self_signed(&key).map_err(encode)?.der().to_vec();
        let pkcs8 = Zeroizing::new(key.serialize_der());
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)
            .map_err(|_| CertError::Encode("root key".to_owned()))?;
        Ok(BedRoot { der, key })
    }

    /// The root certificate, DER.
    pub fn cert_der(&self) -> &[u8] {
        &self.der
    }

    /// The root pin: SHA-256 of its DER SubjectPublicKeyInfo.
    pub fn pin(&self) -> [u8; 32] {
        crate::trust::cert_spki_sha256(&self.der).unwrap_or([0; 32])
    }

    /// The root's ECDSA P-384 SHA-384 signature over `tbs`, fixed `r || s`.
    pub fn sign(&self, tbs: &[u8]) -> Option<Vec<u8>> {
        self.key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    }
}

/// `content` signed as a v1 trust bundle (§3.4) by a fresh run-scoped cluster identity root (a self-signed P-384 CA
/// whose key lives only in this call), and that root's pin: SHA-256 of its DER SubjectPublicKeyInfo. For the agent's
/// KMS relay tests (S4.17), which load the bundle through the product verifier.
///
/// # Errors
/// [`CertError`] when the root cannot be made or [`crate::trust::sign_trust_bundle`] refuses the content.
pub fn sign_bundle(
    content: &crate::trust::TrustBundleContent,
) -> Result<(Vec<u8>, [u8; 32]), CertError> {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).map_err(encode)?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "bed cluster identity root");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root = p.self_signed(&key).map_err(encode)?.der().to_vec();
    let pkcs8 = Zeroizing::new(key.serialize_der());
    let signer = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)
        .map_err(|_| CertError::Encode("root key".to_owned()))?;
    let bytes = crate::trust::sign_trust_bundle(content, &root, |tbs| {
        signer
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .map_err(|e| CertError::Encode(format!("{e:?}")))?;
    let pin = crate::trust::cert_spki_sha256(&root)
        .ok_or_else(|| CertError::Encode("root pin".to_owned()))?;
    Ok((bytes, pin))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 base64 with padding.
fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let sextet = |shift: u32| char::from(B64[((n >> shift) & 0x3f) as usize]);
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if chunk.len() > 1 { sextet(6) } else { '=' });
        out.push(if chunk.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

/// `der` as an RFC 7468 PEM section with `label` (`CERTIFICATE`, `PRIVATE KEY`).
pub fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    let mut rest = b.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        // RFC 4648 §10
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn the_pem_round_trips_through_the_pki_types_parser() {
        let ca = BedCa::new("bed-ca", 1_000, 2_000_000_000).unwrap();
        let back = crate::cert::pem_certificates(ca.cert_pem().as_bytes()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].as_ref(), ca.cert_der());
    }
}
