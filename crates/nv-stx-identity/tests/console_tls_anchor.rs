//! The console TLS anchor (nv-stx3's SEAM-23 ruling of 8 November 2026): the console signs its 30-day `console.api`
//! leaf with a 10-year anchor CA, presents `[leaf, anchor]`, and a card pins the anchor's DER SHA-256. The card's
//! verifier ([`ConsolePinVerifier`]) is unchanged; these tests run it on the new chains.
//!
//! - ALLOW: a card pinned to the anchor accepts leaf #1 and a re-issued leaf #2 (a renewal needs no card change).
//! - DENY: a leaf signed by another key that names the same identity (and copies the anchor's subject), a chain that
//!   omits the anchor, and an expired leaf are refused.
//!
//! Oracles independent of the issuer: `x509-parser` reads the anchor profile; the verifier is rustls-webpki.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

use nv_stx_identity::cert::{
    CONSOLE_ANCHOR_LIFETIME_S, CertError, IssueTime, MGMT_LEAF_LIFETIME_S, MgmtSan,
    issue_console_tls_anchor, issue_console_tls_leaf,
};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::tls::console::{ConsolePin, ConsolePinVerifier, console_chain_reusable};
use nv_stx_types::id::ConsoleId;

const NAME: &str = "console.lab";
const T: u64 = 1_800_000_000;

fn store(tag: &str) -> (FileKeyStore, PathBuf) {
    let d = std::env::temp_dir().join(format!("nvstx-console-anchor-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    let s = FileKeyStore::create(d.join("keys")).unwrap();
    for k in ["anchor", "leaf", "rogue"] {
        s.generate(k).unwrap();
    }
    (s, d)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

fn at(s: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(s))
}

/// The card's verdict on `chain` (leaf first) with `anchor` pinned, at `now`.
fn card(anchor: &[u8], chain: &[&[u8]], now: u64) -> Result<(), Error> {
    let v = ConsolePinVerifier::new(ConsolePin {
        anchor_sha256: sha256(anchor),
        spki_sha256: None,
        identity: NAME.to_owned(),
    });
    let certs: Vec<CertificateDer<'_>> = chain.iter().map(|c| CertificateDer::from(*c)).collect();
    v.verify_server_cert(
        &certs[0],
        &certs[1..],
        &ServerName::try_from(NAME).unwrap(),
        &[],
        at(now),
    )
    .map(|_| ())
}

#[test]
fn a_card_pinned_to_the_anchor_accepts_each_leaf_it_signs_and_refuses_any_other() {
    let (s, d) = store("verify");
    let console = ConsoleId::from_bytes([0x41; 16]).unwrap();
    let sans = [MgmtSan::Dns(NAME.to_owned())];
    let anchor = issue_console_tls_anchor(&s, "anchor", &console, IssueTime(T)).unwrap();
    let a = anchor.cert.as_ref();
    assert_eq!(anchor.not_after, T + CONSOLE_ANCHOR_LIFETIME_S);

    // the anchor profile, read by x509-parser: CA with pathLen 0, keyCertSign only, the anchor key's SPKI
    let (_, x) = X509Certificate::from_der(a).unwrap();
    let bc = x.basic_constraints().unwrap().unwrap().value;
    assert!(bc.ca);
    assert_eq!(bc.path_len_constraint, Some(0));
    let ku = x.key_usage().unwrap().unwrap().value;
    assert!(ku.key_cert_sign() && !ku.digital_signature() && !ku.crl_sign());
    assert!(
        x.extensions()
            .iter()
            .all(|e| !matches!(e.parsed_extension(), ParsedExtension::ExtendedKeyUsage(_)))
    );
    assert_eq!(
        x.public_key().raw,
        s.public_key_spki("anchor").unwrap().as_slice()
    );

    // ALLOW: leaf #1 at T, and leaf #2 re-issued 20 days later over the same leaf key, under the same pin
    let l1 = issue_console_tls_leaf(&s, "anchor", "leaf", &console, &sans, IssueTime(T)).unwrap();
    let t2 = T + 20 * 86_400;
    let l2 = issue_console_tls_leaf(&s, "anchor", "leaf", &console, &sans, IssueTime(t2)).unwrap();
    assert_ne!(l1.cert, l2.cert);
    assert_eq!(l1.not_after, T + MGMT_LEAF_LIFETIME_S);
    assert_eq!(card(a, &[l1.cert.as_ref(), a], T), Ok(()));
    assert_eq!(card(a, &[l2.cert.as_ref(), a], t2), Ok(()));
    assert!(console_chain_reusable(
        l2.cert.as_ref(),
        a,
        anchor.not_after,
        &sans,
        t2,
        86_400
    ));

    // DENY (nv-stx7): an anchor within the margin of its end is not reusable, though the leaf still is valid: a leaf
    // issued 15 days before the anchor ends is reusable for a 10-day margin, never for a 20-day one
    let t_end = anchor.not_after - 15 * 86_400;
    let late =
        issue_console_tls_leaf(&s, "anchor", "leaf", &console, &sans, IssueTime(t_end)).unwrap();
    assert!(late.not_after > anchor.not_after);
    let reusable = |margin: u64| {
        console_chain_reusable(
            late.cert.as_ref(),
            a,
            anchor.not_after,
            &sans,
            t_end,
            margin,
        )
    };
    assert!(reusable(10 * 86_400));
    assert!(reusable(15 * 86_400));
    assert!(!reusable(15 * 86_400 + 1));
    assert!(!reusable(20 * 86_400));

    // DENY: a leaf signed by another key, naming the same identity under an anchor with the same subject
    let rogue = issue_console_tls_anchor(&s, "rogue", &console, IssueTime(T)).unwrap();
    let forged =
        issue_console_tls_leaf(&s, "rogue", "leaf", &console, &sans, IssueTime(T)).unwrap();
    assert_eq!(
        card(
            rogue.cert.as_ref(),
            &[forged.cert.as_ref(), rogue.cert.as_ref()],
            T
        ),
        Ok(())
    );
    assert!(
        card(a, &[forged.cert.as_ref(), a], T).is_err(),
        "a foreign signer's leaf"
    );
    assert_eq!(
        card(a, &[forged.cert.as_ref(), rogue.cert.as_ref()], T),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer)),
        "the pinned anchor is not presented"
    );
    assert!(!console_chain_reusable(
        forged.cert.as_ref(),
        a,
        anchor.not_after,
        &sans,
        T,
        0
    ));

    // DENY: the chain omits the anchor
    assert_eq!(
        card(a, &[l1.cert.as_ref()], T),
        Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
    );

    // DENY (nv-stx7): the TLS key is never the anchor's CA key
    assert!(matches!(
        issue_console_tls_leaf(&s, "anchor", "anchor", &console, &sans, IssueTime(T)),
        Err(CertError::SameKey)
    ));

    // DENY (nv-stx7): a leaf kept from before an anchor re-issue under a new key is not reusable beside the new anchor
    // (and the card refuses it), so the console issues a new leaf rather than serve it
    s.generate("anchor-2").unwrap();
    let anchor2 = issue_console_tls_anchor(&s, "anchor-2", &console, IssueTime(T)).unwrap();
    let a2 = anchor2.cert.as_ref();
    assert!(!console_chain_reusable(
        l1.cert.as_ref(),
        a2,
        anchor2.not_after,
        &sans,
        T,
        0
    ));
    assert!(card(a2, &[l1.cert.as_ref(), a2], T).is_err());
    let l3 = issue_console_tls_leaf(&s, "anchor-2", "leaf", &console, &sans, IssueTime(T)).unwrap();
    assert!(console_chain_reusable(
        l3.cert.as_ref(),
        a2,
        anchor2.not_after,
        &sans,
        T,
        0
    ));
    assert_eq!(card(a2, &[l3.cert.as_ref(), a2], T), Ok(()));

    // DENY: an expired leaf, under the pinned anchor
    assert_eq!(
        card(a, &[l1.cert.as_ref(), a], l1.not_after + 1),
        Err(Error::InvalidCertificate(CertificateError::Expired))
    );
    let _ = std::fs::remove_dir_all(&d);
}
