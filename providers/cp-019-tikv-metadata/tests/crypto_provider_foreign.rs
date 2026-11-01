//! DENY half: when some other code has already installed a provider that is not aws-lc-rs, `install_crypto_provider`
//! refuses with `ERR_INTERNAL` instead of letting the meta-plane TLS run on it, and renders no detail. The foreign
//! provider here is aws-lc-rs with a reordered cipher-suite list, because nv-stx code never names `ring` (SEAM-01
//! INV-WS-11); the identity check must still tell it apart.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_cp_019_tikv_metadata::client::{
    ForeignCryptoProvider, aws_lc_is_process_default, install_crypto_provider,
};
use nv_stx_errors::{NvStxError, err};
use rustls::crypto::aws_lc_rs;

#[test]
fn cp019_foreign_default_provider_is_refused() {
    let mut foreign = aws_lc_rs::default_provider();
    foreign.cipher_suites.reverse();
    foreign
        .install_default()
        .expect("harness: first install in this binary");
    // the query tells the foreign default apart too
    assert!(!aws_lc_is_process_default());

    let e = install_crypto_provider().unwrap_err();
    assert_eq!(e.code().name(), Some("ERR_INTERNAL"));
    assert!(
        std::error::Error::source(&e)
            .and_then(|s| s.downcast_ref::<ForeignCryptoProvider>())
            .is_some()
    );
    assert_eq!(
        e.to_string(),
        NvStxError::builder(err::ERR_INTERNAL).build().to_string()
    );
}
