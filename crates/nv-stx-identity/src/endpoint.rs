//! Interim `EndpointIdentity` (SEAM-13 §3.18; P4 of the product data path): one namespace endpoint's TLS certificate
//! for SEAM-12's `lb.s3`, served through `nv_stx_net::tls::CertResolver`. Feature `endpoint`, linked only by nv-stx-lb
//! and tests.
//!
//! The endpoint CA is customer or enterprise PKI, never the cluster identity root and never a trust-bundle plane
//! (§3.18 rule 8; `planes["frontend"]` carries no customer TLS key, INV-ID-48). Until the `N/endpoints` certificate
//! resources exist, the service is configured with that CA and the SHA-256 of its SubjectPublicKeyInfo as a pin, as
//! it is with the cluster root.
//!
//! [`EndpointResolver::load`] refuses, at load and never in a handshake:
//! - a CA file that is not exactly one certificate, or whose SPKI is not the pin;
//! - a chain that does not verify to that CA for serverAuth at the caller's trusted time (expired included);
//! - a leaf whose SANs do not cover the configured alias (a certificate for another namespace's endpoint);
//! - a key-store key that is not the leaf's (INV-ID-14: the store signs, the key never leaves it).
//!
//! [`EndpointResolver`] answers only its alias: any other SNI, or none, gets no certificate (SEAM-12 INV-NET-25).

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_net::tls::CertResolver;
use rustls::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use rustls::sign::CertifiedKey;

use crate::cert::{pem_certificates, verify_chain_to_bundle};
use crate::evidence::IdCode;
use crate::keystore::{FileKeyStore, ServiceKeyStore};
use crate::service_identity::{LoadError, MAX_CHAIN_PEM, read_regular, refused};
use crate::tls::mgmt::KeyStoreTlsKey;
use crate::trust::cert_spki_sha256;

/// Where one endpoint's certificate comes from, and what it is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointSource {
    /// SHA-256 of the endpoint CA's DER SubjectPublicKeyInfo.
    pub endpoint_ca_spki_sha256: [u8; 32],
    /// The endpoint CA certificate, PEM (exactly one).
    pub endpoint_ca: PathBuf,
    /// The leaf-first endpoint certificate chain, PEM.
    pub endpoint_cert_chain: PathBuf,
    /// The key store directory ([`FileKeyStore`]) holding the endpoint key.
    pub key_store: PathBuf,
    /// The endpoint key's name in the store.
    pub endpoint_key_name: String,
    /// The endpoint alias this listener serves, a lowercase DNS name (the SNI clients send).
    pub endpoint_alias: String,
}

/// One endpoint's certificate, selected only by its alias.
pub struct EndpointResolver {
    alias: String,
    cert: Arc<CertifiedKey>,
}

impl fmt::Debug for EndpointResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // names only; the key stays in its store
        f.debug_struct("EndpointResolver")
            .field("alias", &self.alias)
            .finish_non_exhaustive()
    }
}

impl EndpointResolver {
    /// Loads and checks the endpoint certificate from `src` at the caller's trusted time `now_ms` (module docs).
    ///
    /// # Errors
    /// [`LoadError`] for the first check that fails.
    pub fn load(src: &EndpointSource, now_ms: u64) -> Result<Self, LoadError> {
        let ca_pem = read_regular(&src.endpoint_ca, MAX_CHAIN_PEM, "endpoint_ca")?;
        let chain_pem = read_regular(
            &src.endpoint_cert_chain,
            MAX_CHAIN_PEM,
            "endpoint_cert_chain",
        )?;
        let store = FileKeyStore::open(&src.key_store)
            .map_err(|e| refused("key_store", e, IdCode::KeyPossessionFailed))?;
        Self::from_parts(
            &ca_pem,
            &src.endpoint_ca_spki_sha256,
            &chain_pem,
            Arc::new(store),
            &src.endpoint_key_name,
            &src.endpoint_alias,
            now_ms,
        )
    }

    /// [`Self::load`] over bytes already read and an open store.
    ///
    /// # Errors
    /// [`LoadError`] for the first check that fails.
    pub fn from_parts(
        ca_pem: &[u8],
        ca_spki_sha256: &[u8; 32],
        chain_pem: &[u8],
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
        key_name: &str,
        alias: &str,
        now_ms: u64,
    ) -> Result<Self, LoadError> {
        let name = DnsName::try_from(alias)
            .ok()
            .filter(|_| alias.bytes().all(|b| !b.is_ascii_uppercase() && b != b'*'))
            .ok_or_else(|| {
                refused(
                    "endpoint_alias",
                    "not a lowercase DNS name",
                    IdCode::CertChainInvalid,
                )
            })?;
        let ca = match pem_certificates(ca_pem) {
            Ok(mut v) if v.len() == 1 => v.remove(0),
            Ok(_) => {
                return Err(refused(
                    "endpoint_ca",
                    "not exactly one certificate",
                    IdCode::CertChainInvalid,
                ));
            }
            Err(c) => return Err(refused("endpoint_ca", "no certificate", c)),
        };
        // SEAM-13 INV-ID-48: the endpoint CA is the configured customer PKI (§3.18 rule 8), pinned like the cluster
        // root, never a bundle plane
        if cert_spki_sha256(ca.as_ref()).as_ref() != Some(ca_spki_sha256) {
            return Err(refused(
                "endpoint_ca",
                "its key is not the pinned endpoint CA",
                IdCode::CertChainInvalid,
            ));
        }
        let anchor = webpki::anchor_from_trusted_cert(&ca)
            .map_err(|_| {
                refused(
                    "endpoint_ca",
                    "not a trust anchor",
                    IdCode::CertChainInvalid,
                )
            })?
            .to_owned();
        let chain: Vec<CertificateDer<'static>> = pem_certificates(chain_pem)
            .map_err(|c| refused("endpoint_cert_chain", "no certificate", c))?;
        let now = UnixTime::since_unix_epoch(core::time::Duration::from_millis(now_ms));
        let leaf = verify_chain_to_bundle(&chain, &[anchor], now, webpki::KeyUsage::server_auth())
            .map_err(|c| {
                refused(
                    "endpoint_cert_chain",
                    "does not verify to the endpoint CA at this time",
                    c,
                )
            })?;
        // §3.18: a certificate covering another namespace's alias is no authority for this one
        let ee = webpki::EndEntityCert::try_from(&leaf).map_err(|_| {
            refused(
                "endpoint_cert_chain",
                "leaf does not parse",
                IdCode::CertChainInvalid,
            )
        })?;
        ee.verify_is_valid_for_subject_name(&ServerName::DnsName(name.to_owned()))
            .map_err(|_| {
                refused(
                    "endpoint_cert_chain",
                    "leaf does not cover the endpoint alias",
                    IdCode::CertChainInvalid,
                )
            })?;
        let key = KeyStoreTlsKey::new(store, key_name)
            .map_err(|e| refused("key_store", e, IdCode::KeyPossessionFailed))?;
        let cert = CertifiedKey::new(chain, Arc::new(key));
        // SEAM-13 INV-ID-14: the leaf carries the store's key, or the chain belongs to another key
        cert.keys_match().map_err(|_| {
            refused(
                "key_store",
                "its key is not the endpoint certificate's",
                IdCode::KeyPossessionFailed,
            )
        })?;
        Ok(Self {
            alias: alias.to_owned(),
            cert: Arc::new(cert),
        })
    }

    /// The alias this resolver serves.
    pub fn alias(&self) -> &str {
        &self.alias
    }
}

impl CertResolver for EndpointResolver {
    fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        // SEAM-12 INV-NET-25: only the configured alias; no default certificate
        (sni == self.alias).then(|| Arc::clone(&self.cert))
    }
}
