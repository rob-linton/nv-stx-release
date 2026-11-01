//! The hazard `client::install_crypto_provider` exists for, shown in CP-019's own dependency graph: the vendored TiKV
//! client's tonic 0.12 enables rustls's `ring` provider and CP-019 enables `aws_lc_rs`, so rustls cannot choose a
//! process default by itself, and `ClientConfig::builder()` (what tonic calls to build the meta-plane TLS client)
//! panics until one is installed. This binary never installs one. If this test stops panicking, the hypothesis no
//! longer holds: report it as a finding and revisit the install requirement; never delete the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn cp019_client_tls_without_installed_provider_panics() {
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "harness: no provider may be installed in this test binary"
    );
    // SEAM-01 INV-WS-52: the process-default builder is the hazard under test (what tonic 0.12 calls), so first-party
    // code's ban on it is lifted for this one statement
    #[allow(clippy::disallowed_methods)]
    let built = std::panic::catch_unwind(|| {
        rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth()
    });
    assert!(
        built.is_err(),
        "with both rustls providers compiled in, builder() must refuse to guess a default"
    );
}
