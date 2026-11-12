//! The NTS Key Establishment TLS session (RFC 8915 §4) of the trusted-time sampler (SEAM-06 §3.15, kind `nts`;
//! CT-LK-45), feature `nts`.
//!
//! TLS 1.3 only, ALPN `ntske/1`, rustls on the aws-lc-rs provider ([`client_config`] uses `builder_with_provider`,
//! SEAM-01 INV-WS-52), verified only against the explicit roots the policy's `trust_anchor_ref` names, never the
//! operating system's store (INV-WS-53). The session runs over a stream the caller has already connected under its
//! SEAM-12 egress grant; this module dials nothing and reads no clock. It writes the request, reads until the record
//! stream's End of Message (the caller supplies the framing rule, nv-stx-locks `time::nts::ke::end_of_message_len`,
//! so the record codec has one home), and derives the two AEAD keys with the RFC 5705 exporter. The SEAM-01 owners
//! placed it here on 10 November 2026 (nv-stx-net holds rustls; nv-stx-locks stays sans-I/O).
//!
//! Every failure refuses the exchange: the source stays unqualified, never assumed.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::client::ClientConnection;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

/// The ALPN protocol id (RFC 8915 §4).
pub const ALPN: &[u8] = b"ntske/1";
/// The RFC 5705 exporter label (RFC 8915 §5.1).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
/// The most response bytes read before the exchange is refused.
pub const MAX_RESPONSE: usize = 16 * 1024;
/// The exported key length (`AEAD_AES_SIV_CMAC_256`).
pub const KEY_LEN: usize = 32;

/// Why an NTS-KE exchange failed.
#[derive(Debug)]
pub enum NtsKeError {
    /// The client configuration could not be built.
    Config(rustls::Error),
    /// The TLS session failed (certificate, handshake, protocol), with rustls's error.
    Tls(rustls::Error),
    /// The transport failed or timed out (the caller's socket timeouts bound the exchange).
    Io(std::io::ErrorKind),
    /// The server did not select `ntske/1`.
    Alpn,
    /// The session did not negotiate TLS 1.3.
    Version,
    /// The peer closed before End of Message.
    Closed,
    /// More than [`MAX_RESPONSE`] bytes without End of Message.
    TooLong,
    /// The exporter refused.
    Export(rustls::Error),
    /// The trust-anchor bundle holds no usable certificate.
    NoAnchor,
    /// The KE host is neither a DNS name nor an IP literal.
    Name,
}

impl NtsKeError {
    /// The status and log text.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Config(_) => "nts_ke_config",
            Self::Tls(_) => "nts_ke_tls",
            Self::Io(_) => "nts_ke_io",
            Self::Alpn => "nts_ke_alpn",
            Self::Version => "nts_ke_version",
            Self::Closed => "nts_ke_closed",
            Self::TooLong => "nts_ke_too_long",
            Self::Export(_) => "nts_ke_export",
            Self::NoAnchor => "nts_ke_no_anchor",
            Self::Name => "nts_ke_name",
        }
    }
}

impl core::fmt::Display for NtsKeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for NtsKeError {}

fn from_io(e: &std::io::Error) -> NtsKeError {
    // rustls surfaces its own errors through io::Error with the rustls::Error inside
    match e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(tls) => NtsKeError::Tls(tls.clone()),
        None => NtsKeError::Io(e.kind()),
    }
}

/// A built client configuration, named so a caller holds one without naming rustls (nv-stx-storage, T2b-3).
pub type NtsKeConfig = Arc<ClientConfig>;

/// [`client_config`] trusting exactly the certificates of the PEM `bundle`: an explicit store, never the OS store
/// (INV-WS-53). Certificates rustls refuses are skipped.
///
/// # Errors
/// [`NtsKeError::NoAnchor`] when no certificate is usable; [`NtsKeError::Config`] as [`client_config`].
pub fn client_config_from_pem(bundle: &[u8]) -> Result<NtsKeConfig, NtsKeError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(bundle).flatten() {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(NtsKeError::NoAnchor);
    }
    client_config(roots)
}

/// The TLS server name of the KE host `host` (a DNS name or an IP literal), for [`exchange`].
///
/// # Errors
/// [`NtsKeError::Name`] for anything else.
pub fn server_name(host: &str) -> Result<ServerName<'static>, NtsKeError> {
    ServerName::try_from(host.to_owned()).map_err(|_| NtsKeError::Name)
}

/// The NTS-KE client configuration: aws-lc-rs provider, TLS 1.3 only, ALPN `ntske/1`, server certificates verified
/// against `roots` only, no client certificate, no resumption state shared with any other configuration.
///
/// # Errors
/// [`NtsKeError::Config`] if rustls refuses the provider or the version set.
pub fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, NtsKeError> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(NtsKeError::Config)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// What one exchange yields: the server's response records (judged by the caller) and the two exported keys.
pub struct NtsKeSession {
    /// The response bytes, through End of Message (and whatever arrived with it, which the caller refuses).
    pub response: Vec<u8>,
    /// The client-to-server key.
    pub c2s: Zeroizing<[u8; KEY_LEN]>,
    /// The server-to-client key.
    pub s2c: Zeroizing<[u8; KEY_LEN]>,
}

impl core::fmt::Debug for NtsKeSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NtsKeSession")
            .field("response", &self.response.len())
            .finish_non_exhaustive()
    }
}

/// Runs one NTS-KE exchange with `server_name` over the connected `stream`: handshake, `request`, the response up to
/// the length `end_of_message` reports, then the keys for `c2s_context` and `s2c_context`.
///
/// # Errors
/// An [`NtsKeError`]; nothing is returned from a session that did not complete.
pub fn exchange<S: Read + Write>(
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    stream: S,
    request: &[u8],
    end_of_message: impl Fn(&[u8]) -> Option<usize>,
    c2s_context: &[u8],
    s2c_context: &[u8],
) -> Result<NtsKeSession, NtsKeError> {
    let conn = ClientConnection::new(config, server_name).map_err(NtsKeError::Tls)?;
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        if tls
            .conn
            .complete_io(&mut tls.sock)
            .map_err(|e| from_io(&e))?
            == (0, 0)
        {
            return Err(NtsKeError::Closed);
        }
    }
    if tls.conn.alpn_protocol() != Some(ALPN) {
        return Err(NtsKeError::Alpn);
    }
    if tls.conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(NtsKeError::Version);
    }
    tls.write_all(request).map_err(|e| from_io(&e))?;
    tls.flush().map_err(|e| from_io(&e))?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    while end_of_message(&response).is_none() {
        if response.len() > MAX_RESPONSE {
            return Err(NtsKeError::TooLong);
        }
        let n = match tls.read(&mut chunk) {
            Ok(0) => return Err(NtsKeError::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(NtsKeError::Closed);
            }
            Err(e) => return Err(from_io(&e)),
        };
        response.extend_from_slice(
            chunk
                .get(..n)
                .ok_or(NtsKeError::Io(std::io::ErrorKind::InvalidData))?,
        );
    }
    let export = |context: &[u8]| {
        tls.conn
            .export_keying_material(
                Zeroizing::new([0u8; KEY_LEN]),
                EXPORTER_LABEL,
                Some(context),
            )
            .map_err(NtsKeError::Export)
    };
    let (c2s, s2c) = (export(c2s_context)?, export(s2c_context)?);
    tls.conn.send_close_notify();
    // best effort: the keys are already derived, and a peer that closed first is not an error
    let _ = tls.conn.complete_io(&mut tls.sock);
    Ok(NtsKeSession { response, c2s, s2c })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream that closes at once.
    struct Eof;
    impl Read for Eof {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }
    impl Write for Eof {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_config_offers_only_ntske_and_no_client_certificate() {
        // TLS 1.3-only and explicit roots are proven by real handshakes in nv-stx-scenarios' lk_nts_client
        let cfg = client_config(RootCertStore::empty()).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"ntske/1".to_vec()]);
        assert!(!cfg.client_auth_cert_resolver.has_certs());
    }

    #[test]
    fn a_peer_that_closes_refuses_the_exchange() {
        let cfg = client_config(RootCertStore::empty()).unwrap();
        let name = ServerName::try_from("nts.example.test").unwrap();
        let err = exchange(cfg, name, Eof, b"req", |_| None, &[0], &[1]).unwrap_err();
        assert!(
            matches!(err, NtsKeError::Io(_) | NtsKeError::Closed),
            "{err:?}"
        );
    }
}
