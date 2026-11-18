//! TLS for the D36 driver and sink: rustls on the aws-lc-rs provider (INV-WS-10), as `nv-stx-identity::tls` does.
//!
//! The driver verifies the server against the given CA certificates only, through rustls's WebPKI verifier. There is
//! no dangerous verifier and no way to skip verification (D36 driver plan, check-your-plan HIGH).

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::path::Path;
use std::sync::Arc;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A client config trusting exactly `cas`.
pub fn client(cas: Vec<CertificateDer<'static>>) -> Result<Arc<ClientConfig>, String> {
    if cas.is_empty() {
        return Err(
            "no CA certificate: the driver never connects without verifying the server".into(),
        );
    }
    let mut roots = RootCertStore::empty();
    for c in cas {
        roots.add(c).map_err(|e| format!("CA certificate: {e}"))?;
    }
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The one ALPN token the management client offers: it speaks HTTP/1.1 ([`crate::mgmt`]).
pub const MGMT_ALPN: &[u8] = b"http/1.1";

/// `cfg` (from [`client`]) offering ALPN [`MGMT_ALPN`], for the agent's management listener. That listener serves its
/// node certificate only to a ClientHello that offers a management token (`h2` or `http/1.1`; SEAM-12 INV-NET-38,
/// `nv_stx_net::tls::node_cert`) and otherwise fails the handshake with alert `access_denied`. `cfg` itself is not
/// changed, so the S3 driver's ClientHello (no ALPN) stays as it is.
pub fn with_mgmt_alpn(cfg: &ClientConfig) -> Arc<ClientConfig> {
    let mut c = cfg.clone();
    c.alpn_protocols = vec![MGMT_ALPN.to_vec()];
    Arc::new(c)
}

/// [`client`] trusting exactly `cas`, offering ALPN [`MGMT_ALPN`] ([`with_mgmt_alpn`]).
pub fn mgmt_client(cas: Vec<CertificateDer<'static>>) -> Result<Arc<ClientConfig>, String> {
    Ok(with_mgmt_alpn(client(cas)?.as_ref()))
}

/// A server config presenting `chain` with `key`.
pub fn server(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, String> {
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("server certificate: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Every certificate in a PEM file.
pub fn certs_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The private key in a PEM file.
pub fn key_pem(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| format!("{}: {e}", path.display()))
}
