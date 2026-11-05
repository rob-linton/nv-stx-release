//! The pinned TiKV client (SEAM-03 OD-MD-02 (a); `vendor/rust/client-rust-547a216`) as CP-019 configures it.
//!
//! CP-019 is the only crate that links the client and holds TiKV/PD credentials (INV-MD-01). Every connection is on
//! the `meta` plane with mutual TLS (SEAM-13 `meta` leaves), so a configuration can only be built from a complete set
//! of TLS paths: there is no plaintext constructor.
//!
//! The client's TLS goes through tonic 0.12, which builds a `rustls::ClientConfig` from the process-default crypto
//! provider. Any binary that also links nv-stx's own rustls use (aws-lc-rs, for example nv-stx-storage with
//! nv-stx-identity) ends up with rustls built with both the `ring` and `aws_lc_rs` providers, and rustls then cannot
//! pick a default on its own and panics. `install_crypto_provider` must therefore run before the first client is
//! built; it also keeps the meta-plane TLS on aws-lc-rs, the only crypto provider nv-stx uses (SEAM-01 INV-WS-10).

use std::path::PathBuf;
use std::time::Duration;

use nv_stx_errors::{NvStxError, err};
use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// The meta-plane CA bundle that PD/TiKV server chains are verified against: a PEM file path, its own type so that a
/// service-plane trust bundle (a plain path) cannot be passed where the meta CA is expected. nv-stx-storage builds it
/// only from its `identity.files.metadata_trust_bundle`, never from the service-plane `trust_bundle` (nv-stx ruling,
/// 5 November 2026; SEAM-13 INV-ID-25: the planes stay separate). On the bed the two files may hold the same PEM.
///
/// A plain path (a service-plane trust bundle, for one) is refused where the meta CA is expected:
///
/// ```compile_fail
/// use nv_stx_cp_019_tikv_metadata::client::MetaTls;
/// let trust_bundle = std::path::PathBuf::from("/etc/nv-stx/trust.pem");
/// let _ = MetaTls { ca: trust_bundle, cert: "/m.pem".into(), key: "/m.key".into() };
/// ```
///
/// while the named meta-plane constructor compiles (so the refusal above is the type, not a missing field):
///
/// ```
/// use nv_stx_cp_019_tikv_metadata::client::{MetaCaBundle, MetaTls};
/// let ca = MetaCaBundle::from_meta_plane_pem("/etc/nv-stx/meta-ca.pem".into());
/// let _ = MetaTls { ca, cert: "/m.pem".into(), key: "/m.key".into() };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetaCaBundle(PathBuf);

impl MetaCaBundle {
    /// The meta-plane CA bundle at `pem_path` (a PEM file of the `meta` plane's issuing CAs).
    pub fn from_meta_plane_pem(pem_path: PathBuf) -> Self {
        Self(pem_path)
    }

    /// The bundle's path.
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

/// Paths of the `meta`-plane client credentials: the issuing CA bundle, the client certificate chain and its key.
/// All three are required; a TiKV/PD connection without mutual TLS cannot be configured.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetaTls {
    /// The meta-plane CA bundle (never the service-plane trust bundle).
    pub ca: MetaCaBundle,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// The client configuration for one TiKV/PD deployment: mutual TLS from `tls` and a per-request `timeout`.
pub fn client_config(tls: &MetaTls, timeout: Duration) -> tikv_client::Config {
    // SEAM-03 INV-MD-01 OD-MD-02: the meta plane is mTLS only; every path is set, none is optional
    tikv_client::Config::default()
        .with_security(
            tls.ca.path().to_path_buf(),
            tls.cert.clone(),
            tls.key.clone(),
        )
        .with_timeout(timeout)
}

/// Why the process-default crypto provider was refused. Travels only as the never-rendered source of an
/// `ERR_INTERNAL` (SEAM-20 INV-ERR-05).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignCryptoProvider;

impl std::fmt::Display for ForeignCryptoProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the process-default rustls crypto provider is not aws-lc-rs")
    }
}

impl std::error::Error for ForeignCryptoProvider {}

/// Whether `p` is rustls's aws-lc-rs provider: the same key and randomness providers (compared by their `Debug`
/// identity, since they are unit structs whose addresses may coincide) and the same cipher suites in the same order.
fn is_aws_lc(p: &CryptoProvider) -> bool {
    let ours = aws_lc_rs::default_provider();
    let suites = |c: &CryptoProvider| {
        c.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    format!("{:?}", p.key_provider) == format!("{:?}", ours.key_provider)
        && format!("{:?}", p.secure_random) == format!("{:?}", ours.secure_random)
        && suites(p) == suites(&ours)
}

/// Whether aws-lc-rs is the process-default rustls provider right now. Installs nothing: a startup test uses it to
/// show that its startup path, not the check, installed the provider.
pub fn aws_lc_is_process_default() -> bool {
    CryptoProvider::get_default().is_some_and(|p| is_aws_lc(p))
}

/// Installs aws-lc-rs as the process-default rustls crypto provider, or confirms it is already the default. Run it
/// before building any TiKV client. Any other provider already installed is refused (`ERR_INTERNAL`) rather than
/// used for the meta plane.
pub fn install_crypto_provider() -> Result<(), NvStxError> {
    // SEAM-01 INV-WS-10: nv-stx's TLS runs on aws-lc-rs; `ring` stays a transitive dependency that is never selected
    let _already_installed = aws_lc_rs::default_provider().install_default();
    // SEAM-03 INV-MD-01 OD-MD-02: fail closed if another provider won (installed earlier by some other code)
    match CryptoProvider::get_default() {
        Some(p) if is_aws_lc(p) => Ok(()),
        _ => Err(NvStxError::builder(err::ERR_INTERNAL)
            .source(ForeignCryptoProvider)
            .build()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls() -> MetaTls {
        MetaTls {
            ca: MetaCaBundle::from_meta_plane_pem("/run/nv-stx/keys/storage/meta-ca.pem".into()),
            cert: "/run/nv-stx/keys/storage/meta.crt".into(),
            key: "/run/nv-stx/keys/storage/meta.key".into(),
        }
    }

    #[test]
    fn client_config_sets_every_tls_path_and_the_timeout() {
        let c = client_config(&tls(), Duration::from_millis(1500));
        assert_eq!(c.ca_path, Some(tls().ca.path().to_path_buf()));
        assert_eq!(c.cert_path, Some(tls().cert));
        assert_eq!(c.key_path, Some(tls().key));
        assert_eq!(c.timeout, Duration::from_millis(1500));
    }

    /// The identity check accepts aws-lc-rs and refuses a provider that differs only in its cipher suites (the ring
    /// provider itself is not nameable here: nv-stx code never names `ring`, SEAM-01 INV-WS-11).
    #[test]
    fn is_aws_lc_accepts_ours_and_refuses_a_different_provider() {
        assert!(is_aws_lc(&aws_lc_rs::default_provider()));
        let mut other = aws_lc_rs::default_provider();
        other.cipher_suites.reverse();
        assert!(!is_aws_lc(&other));
        let mut fewer = aws_lc_rs::default_provider();
        fewer.cipher_suites.truncate(1);
        assert!(!is_aws_lc(&fewer));
    }
}
