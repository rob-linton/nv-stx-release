//! A cluster PKI for the product identity source's tests and for the `provision-identity` example (included by
//! `#[path]` in both; never in the library, so a product build issues nothing). It plays the offline cluster identity
//! root (P-384) and issues, under it, the `svc` issuing CA (P-256) and a verifier member's certificate. The CA issues
//! a service leaf for a public key the role's key store holds, so the service's private key never leaves its store.
//!
//! Times are Unix seconds from the caller; nothing here reads a clock. Reloading a root or CA from its PKCS#8 key and
//! certificate rebuilds the same issuer parameters, so leaves issued later chain to the stored certificate.
#![allow(dead_code, reason = "each includer uses part of it")]

use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair};
use nv_stx_identity::trust::{
    TrustBundleContent, TrustBundleError, cert_spki_sha256, sign_catalog, sign_trust_bundle,
};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PublicKeyData, SanType, SerialNumber, SignatureAlgorithm,
};
use zeroize::Zeroizing;

/// The root's common name.
pub(crate) const ROOT_CN: &str = "nv-stx cluster identity root";
/// The svc issuing CA's common name.
pub(crate) const SVC_CA_CN: &str = "nv-stx svc issuing CA";

fn err(e: impl core::fmt::Display) -> String {
    e.to_string()
}

fn serial() -> Result<SerialNumber, String> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no randomness".to_owned())?;
    b[0] = (b[0] & 0x7f) | 0x01;
    Ok(SerialNumber::from_slice(&b))
}

fn validity(p: &mut CertificateParams, not_before_s: u64, not_after_s: u64) -> Result<(), String> {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let at = |s: u64| {
        Duration::from_secs(s)
            .try_into()
            .ok()
            .and_then(|d| epoch.checked_add(d))
            .ok_or_else(|| "time out of range".to_owned())
    };
    p.not_before = at(not_before_s)?;
    p.not_after = at(not_after_s)?;
    Ok(())
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

/// A bare uncompressed P-256 point as rcgen's subject public key.
struct P256Point<'a>(&'a [u8]);

impl PublicKeyData for P256Point<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// The P-256 point of a DER SubjectPublicKeyInfo of the only form a role key store produces.
pub(crate) fn p256_point(spki: &[u8]) -> Result<&[u8], String> {
    match spki.len() {
        91 => spki.get(26..).ok_or_else(|| "spki".to_owned()),
        _ => Err("not a P-256 SubjectPublicKeyInfo".to_owned()),
    }
}

/// An issuer: its key, its parameters and its certificate.
pub(crate) struct Ca {
    key: KeyPair,
    params: CertificateParams,
    der: Vec<u8>,
}

impl Ca {
    /// The certificate, DER.
    pub(crate) fn cert_der(&self) -> &[u8] {
        &self.der
    }
    /// The key, PKCS#8 DER.
    pub(crate) fn pkcs8(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }
    fn reload(cn: &str, pkcs8: &[u8], cert_der: &[u8]) -> Result<Self, String> {
        let key = KeyPair::try_from(pkcs8).map_err(err)?;
        Ok(Self {
            key,
            params: ca_params(cn),
            der: cert_der.to_vec(),
        })
    }
}

/// A fresh P-384 cluster identity root, self-signed, valid `[not_before_s, not_after_s]`.
///
/// # Errors
/// A message when the key or certificate cannot be made.
pub(crate) fn new_root(not_before_s: u64, not_after_s: u64) -> Result<Ca, String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(err)?;
    let mut params = ca_params(ROOT_CN);
    validity(&mut params, not_before_s, not_after_s)?;
    params.serial_number = Some(serial()?);
    let der = params.self_signed(&key).map_err(err)?.der().to_vec();
    Ok(Ca {
        key,
        params: ca_params(ROOT_CN),
        der,
    })
}

/// The root reloaded from its PKCS#8 key and certificate.
///
/// # Errors
/// A message when the key does not load.
pub(crate) fn load_root(pkcs8: &[u8], cert_der: &[u8]) -> Result<Ca, String> {
    Ca::reload(ROOT_CN, pkcs8, cert_der)
}

/// The interim endpoint CA's common name: the stand-in for the customer's PKI (SEAM-13 §3.18 rule 8), self-signed
/// and outside the cluster root.
pub(crate) const ENDPOINT_CA_CN: &str = "nv-stx interim endpoint CA";

/// A fresh P-256 endpoint CA, self-signed, valid `[not_before_s, not_after_s]`; it issues endpoint leaves directly.
///
/// # Errors
/// A message when the key or certificate cannot be made.
pub(crate) fn new_endpoint_ca(not_before_s: u64, not_after_s: u64) -> Result<Ca, String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let mut params = ca_params(ENDPOINT_CA_CN);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    validity(&mut params, not_before_s, not_after_s)?;
    params.serial_number = Some(serial()?);
    let der = params.self_signed(&key).map_err(err)?.der().to_vec();
    Ok(Ca {
        key,
        params: ca_params(ENDPOINT_CA_CN),
        der,
    })
}

/// The endpoint CA reloaded from its PKCS#8 key and certificate.
///
/// # Errors
/// A message when the key does not load.
pub(crate) fn load_endpoint_ca(pkcs8: &[u8], cert_der: &[u8]) -> Result<Ca, String> {
    Ca::reload(ENDPOINT_CA_CN, pkcs8, cert_der)
}

/// The bed frontend-plane CA's common name (SEAM-13 §3.1 `frontend` plane, the stand-in for the operator CA that
/// signs HAProxy's readiness client certificates).
pub(crate) const FRONTEND_CA_CN: &str = "nv-stx bed frontend CA";

/// A fresh P-256 frontend-plane CA, self-signed and outside the cluster root, valid `[not_before_s, not_after_s]`: its
/// own key, so no `svc` or `meta` path ever reaches it and it reaches none of theirs. It issues frontend leaves
/// directly.
///
/// # Errors
/// A message when the key or certificate cannot be made.
pub(crate) fn new_frontend_ca(not_before_s: u64, not_after_s: u64) -> Result<Ca, String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
    let mut params = ca_params(FRONTEND_CA_CN);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    validity(&mut params, not_before_s, not_after_s)?;
    params.serial_number = Some(serial()?);
    let der = params.self_signed(&key).map_err(err)?.der().to_vec();
    let mut params = ca_params(FRONTEND_CA_CN);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    Ok(Ca { key, params, der })
}

/// The frontend CA reloaded from its PKCS#8 key and certificate.
///
/// # Errors
/// A message when the key does not load.
pub(crate) fn load_frontend_ca(pkcs8: &[u8], cert_der: &[u8]) -> Result<Ca, String> {
    let mut ca = Ca::reload(FRONTEND_CA_CN, pkcs8, cert_der)?;
    ca.params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    Ok(ca)
}

/// The svc CA reloaded from its PKCS#8 key and certificate.
///
/// # Errors
/// A message when the key does not load.
pub(crate) fn load_svc_ca(pkcs8: &[u8], cert_der: &[u8]) -> Result<Ca, String> {
    Ca::reload(SVC_CA_CN, pkcs8, cert_der)
}

/// The meta issuing CA's common name (SEAM-13 §3.1 `meta` plane: TiKV, PD and CP-019's broker).
pub(crate) const META_CA_CN: &str = "nv-stx meta issuing CA";

/// The meta CA reloaded from its PKCS#8 key and certificate.
///
/// # Errors
/// A message when the key does not load.
pub(crate) fn load_meta_ca(pkcs8: &[u8], cert_der: &[u8]) -> Result<Ca, String> {
    Ca::reload(META_CA_CN, pkcs8, cert_der)
}

impl Ca {
    /// As [`Ca::issue_leaf`] with `uri`, plus the listener names `dns` and addresses `ips` as SAN DNS / IP (the §3.12
    /// `meta` leaf a TiKV or PD server presents; serverAuth and clientAuth, since PD and TiKV also dial each other),
    /// valid `[not_before_s, not_after_s]`.
    ///
    /// # Errors
    /// A message when the certificate cannot be made.
    pub(crate) fn issue_leaf_with_sans(
        &self,
        point: &[u8],
        cn: &str,
        uri: &str,
        (dns, ips): (&[String], &[std::net::IpAddr]),
        (not_before_s, not_after_s): (u64, u64),
    ) -> Result<Vec<u8>, String> {
        let mut p = CertificateParams::default();
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        let mut sans = vec![SanType::URI(
            Ia5String::try_from(uri.to_owned()).map_err(err)?,
        )];
        for d in dns {
            sans.push(SanType::DnsName(
                Ia5String::try_from(d.clone()).map_err(err)?,
            ));
        }
        sans.extend(ips.iter().map(|ip| SanType::IpAddress(*ip)));
        p.subject_alt_names = sans;
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&P256Point(point), &issuer)
            .map_err(err)?
            .der()
            .to_vec())
    }
}

impl Ca {
    /// The root pin: SHA-256 of this certificate's SPKI.
    ///
    /// # Errors
    /// A message when the certificate does not parse.
    pub(crate) fn pin(&self) -> Result<[u8; 32], String> {
        cert_spki_sha256(&self.der).ok_or_else(|| "root certificate does not parse".to_owned())
    }

    /// A fresh P-256 issuing CA named `cn`, signed by this root.
    ///
    /// # Errors
    /// A message when the key or certificate cannot be made.
    pub(crate) fn issue_ca(
        &self,
        cn: &str,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<Ca, String> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(err)?;
        let mut p = ca_params(cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.use_authority_key_identifier_extension = true;
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let issuer = Issuer::from_params(&self.params, &self.key);
        let der = p.signed_by(&key, &issuer).map_err(err)?.der().to_vec();
        let mut params = ca_params(cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        Ok(Ca { key, params, der })
    }

    /// An end-entity certificate for the P-256 point `point`, named `cn`, with `uri` as its one SAN URI when given,
    /// signed by this issuer. Extended key usages serverAuth and clientAuth (a service leaf, §3.12).
    ///
    /// # Errors
    /// A message when the certificate cannot be made.
    pub(crate) fn issue_leaf(
        &self,
        point: &[u8],
        cn: &str,
        uri: Option<&str>,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<Vec<u8>, String> {
        let mut p = CertificateParams::default();
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        if let Some(u) = uri {
            p.subject_alt_names = vec![SanType::URI(
                Ia5String::try_from(u.to_owned()).map_err(err)?,
            )];
        }
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&P256Point(point), &issuer)
            .map_err(err)?
            .der()
            .to_vec())
    }

    /// [`Ca::issue_leaf`] with every one of `uris` as a SAN URI, in order: a §3.12 `svc` leaf carries its identity
    /// URI (SAN URI 1) and its admission URI (SAN URI 2, `nvstx://<td>/<cluster>/admission/<id>`), which a
    /// `tls.service` peer check requires (S5.6-3a).
    ///
    /// # Errors
    /// A message when the certificate cannot be made.
    pub(crate) fn issue_leaf_with_uris(
        &self,
        point: &[u8],
        cn: &str,
        uris: &[&str],
        (not_before_s, not_after_s): (u64, u64),
    ) -> Result<Vec<u8>, String> {
        let mut p = CertificateParams::default();
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        let mut sans = Vec::with_capacity(uris.len());
        for u in uris {
            sans.push(SanType::URI(
                Ia5String::try_from((*u).to_owned()).map_err(err)?,
            ));
        }
        p.subject_alt_names = sans;
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&P256Point(point), &issuer)
            .map_err(err)?
            .der()
            .to_vec())
    }

    /// A client-only end-entity certificate for the P-256 point `point`, named `cn`, with `uri` as its one SAN URI,
    /// signed by this issuer: extended key usage clientAuth only, never serverAuth (SEAM-13 §3.12 `frontend-client-v1`).
    ///
    /// # Errors
    /// A message when the certificate cannot be made.
    pub(crate) fn issue_client_leaf(
        &self,
        point: &[u8],
        cn: &str,
        uri: &str,
        (not_before_s, not_after_s): (u64, u64),
    ) -> Result<Vec<u8>, String> {
        let mut p = CertificateParams::default();
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        p.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(uri.to_owned()).map_err(err)?,
        )];
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&P256Point(point), &issuer)
            .map_err(err)?
            .der()
            .to_vec())
    }

    /// An endpoint server certificate for the P-256 point `point`, naming `alias` as its CN and one DNS SAN, signed by
    /// this issuer. Extended key usage serverAuth only (SEAM-13 §3.18).
    ///
    /// # Errors
    /// A message when the certificate cannot be made.
    pub(crate) fn issue_endpoint_leaf(
        &self,
        point: &[u8],
        alias: &str,
        not_before_s: u64,
        not_after_s: u64,
    ) -> Result<Vec<u8>, String> {
        let mut p = CertificateParams::default();
        validity(&mut p, not_before_s, not_after_s)?;
        p.serial_number = Some(serial()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, alias);
        p.distinguished_name = dn;
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        p.key_identifier_method = KeyIdMethod::Sha256;
        p.subject_alt_names = vec![SanType::DnsName(
            Ia5String::try_from(alias.to_owned()).map_err(err)?,
        )];
        let issuer = Issuer::from_params(&self.params, &self.key);
        Ok(p.signed_by(&P256Point(point), &issuer)
            .map_err(err)?
            .der()
            .to_vec())
    }

    /// Signs `content` as a trust bundle with this (root) key.
    ///
    /// # Errors
    /// The bundle's own refusal.
    pub(crate) fn sign_bundle(
        &self,
        content: &TrustBundleContent,
    ) -> Result<Vec<u8>, TrustBundleError> {
        let pkcs8 = self.pkcs8();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)
            .map_err(|_| TrustBundleError::Malformed("root key is not P-384"))?;
        sign_trust_bundle(content, &self.der, |tbs| {
            pair.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
    }

    /// `document` signed by this root as a v1 metadata catalog at `generation` (S1.23 P6; `trust::sign_catalog`).
    pub(crate) fn sign_catalog(
        &self,
        generation: u64,
        document: &[u8],
    ) -> Result<Vec<u8>, TrustBundleError> {
        let pkcs8 = self.pkcs8();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8)
            .map_err(|_| TrustBundleError::Malformed("root key is not P-384"))?;
        sign_catalog(generation, document, &self.der, |tbs| {
            pair.sign(&SystemRandom::new(), tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
    }
}

/// `der` as an RFC 7468 `CERTIFICATE` PEM section.
pub(crate) fn cert_pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b = String::new();
    for chunk in der.chunks(3) {
        let x = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(x[0]) << 16) | (u32::from(x[1]) << 8) | u32::from(x[2]);
        let s = |shift: u32| char::from(B64[((n >> shift) & 0x3f) as usize]);
        b.push(s(18));
        b.push(s(12));
        b.push(if chunk.len() > 1 { s(6) } else { '=' });
        b.push(if chunk.len() > 2 { s(0) } else { '=' });
    }
    let mut out = "-----BEGIN CERTIFICATE-----\n".to_owned();
    let mut rest = b.as_str();
    while !rest.is_empty() {
        let (line, tail) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push('\n');
        rest = tail;
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}
