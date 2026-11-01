//! PRESERVE half: after `install_crypto_provider`, the TLS client configuration tonic builds succeeds, runs on
//! aws-lc-rs, and a second install is accepted. Paired with `crypto_provider_missing.rs` (the same call without the
//! install panics) and `crypto_provider_foreign.rs` (another provider already installed is refused).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_cp_019_tikv_metadata::client::{aws_lc_is_process_default, install_crypto_provider};
use rustls::crypto::{CryptoProvider, aws_lc_rs};

#[test]
fn cp019_installed_provider_is_aws_lc_and_client_tls_builds() {
    assert!(
        CryptoProvider::get_default().is_none(),
        "harness: nothing installed before"
    );
    // the read-only query installs nothing
    assert!(!aws_lc_is_process_default());
    assert!(CryptoProvider::get_default().is_none());
    install_crypto_provider().expect("first install");
    assert!(aws_lc_is_process_default());
    install_crypto_provider().expect("second call is accepted");

    // independent oracle: the installed default has aws-lc-rs's key provider and its exact cipher-suite list
    let got = CryptoProvider::get_default().expect("a default is installed");
    let ours = aws_lc_rs::default_provider();
    assert_eq!(
        format!("{:?}", got.key_provider),
        format!("{:?}", ours.key_provider)
    );
    let suites = |p: &CryptoProvider| {
        p.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    assert_eq!(suites(got), suites(&ours));

    // the call tonic 0.12 makes for the meta-plane client now succeeds; SEAM-01 INV-WS-52 bans it in first-party code,
    // and this statement makes it on purpose to show the installed default is what it picks
    #[allow(clippy::disallowed_methods)]
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(cfg.alpn_protocols.is_empty());
}
