//! nv-stx3's SEAM-23 rulings on #1131 and of 8 November 2026: a card pins the console's TLS anchor
//! (`expected_trust.ca_sha256`, the SHA-256 of `console-tls.der`), the console presents `[leaf, anchor]`, and the pin
//! survives a restart, a new `--name` and every leaf renewal.
//!
//! - ALLOW: serve, stop, serve: the same DER and the same pin; the card's own pinned client (`console-tls-v1`,
//!   [`console_client_config`]) with the pin taken before the restart completes TLS and logs in after it; `pin`
//!   prints that pin, checked against an independent SHA-256 of the file.
//! - DENY: a card with that pin is refused by a console with a different certificate (another console's); a stored
//!   leaf that does not name the requested `--name`, or is not a certificate, is never served again (re-issued).

use std::net::SocketAddr;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::cert::{IssueTime, MGMT_LEAF_LIFETIME_S, MgmtSan, issue_console_tls_cert};
use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_identity::tls::console::{
    ConsolePin, ConsolePinVerifier, console_client_config, console_leaf_reusable,
};
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{PASSWORD, login};
use crate::store::ConsoleStore;
use crate::store::tests::scratch;
use crate::{
    ANCHOR_META_FILE, LEAF_CERT_FILE, RENEW_MARGIN_S, REUSE_MARGIN_S, TLS_CERT_FILE, init, pin,
    prepare, prepare_serving,
};

/// The name the card reaches the console by (`serve --name`), as in the real-console e2e test.
const NAME: &str = "127.0.0.1";

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One `serve` of the console in `d` on a fresh port: the address and the server task.
async fn serve(d: &std::path::Path, name: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (console, cfg) = prepare(d, addr, Some(name), PasswordPolicy::FLOOR).unwrap();
    let server = tokio::spawn(crate::api::serve(
        listener,
        tokio_rustls::TlsAcceptor::from(cfg),
        console,
    ));
    (addr, server)
}

/// The card's dial with `anchor` pinned: the login's status, or `None` when the card refused the console's TLS.
async fn card_login(addr: SocketAddr, anchor: [u8; 32]) -> Option<u16> {
    let cfg = console_client_config(ConsolePin {
        anchor_sha256: anchor,
        spki_sha256: None,
        identity: NAME.to_owned(),
    })
    .unwrap();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(NAME).unwrap(), tcp)
        .await
        .ok()?;
    tls.write_all(login("root-admin", PASSWORD).as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    String::from_utf8(out).ok()?.get(9..12)?.parse().ok()
}

#[test]
fn a_restarted_console_serves_the_same_certificate_and_a_card_pinned_to_it_is_accepted() {
    let d = scratch("restart");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let other = scratch("restart-other");
    init(
        &other,
        "root-admin",
        PASSWORD.as_bytes(),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let first = rt.block_on(async {
        // the first serve: the card is bound to this certificate's pin
        let (addr, server) = serve(&d, NAME).await;
        let first = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let bound = sha256(&first);
        assert_eq!(card_login(addr, bound).await, Some(201));
        // `pin` prints exactly the SHA-256 of the file a card must pin, with no warning
        assert_eq!(pin(&d).unwrap(), (hex(&bound), true));
        server.abort();

        // ALLOW: stop, serve again (a new port, the same name): the same DER, the same pin, the bound card logs in
        let (addr, server) = serve(&d, NAME).await;
        let again = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        assert!(
            again == first,
            "the restarted console re-issued its certificate"
        );
        assert_eq!(pin(&d).unwrap(), (hex(&bound), true));
        assert_eq!(card_login(addr, bound).await, Some(201));
        server.abort();

        // DENY: a console with a different certificate refuses the card's TLS with the old pin
        let (addr, server) = serve(&other, NAME).await;
        assert_ne!(std::fs::read(other.join(TLS_CERT_FILE)).unwrap(), first);
        assert_eq!(card_login(addr, bound).await, None);
        server.abort();
        first
    });

    // DENY: a stored leaf that does not name the requested `--name` is never served again; ALLOW: the new leaf is
    // signed by the same anchor, so the pin is unchanged and the bound card still logs in
    let leaf_before = std::fs::read(d.join(LEAF_CERT_FILE)).unwrap();
    rt.block_on(async {
        let (addr, server) = serve(&d, "console.lab").await;
        assert_eq!(card_login(addr, sha256(&first)).await, Some(201));
        server.abort();
    });
    assert_ne!(
        std::fs::read(d.join(LEAF_CERT_FILE)).unwrap(),
        leaf_before,
        "a leaf without the new name was served again"
    );
    assert!(std::fs::read(d.join(TLS_CERT_FILE)).unwrap() == first);
    assert_eq!(pin(&d).unwrap(), (hex(&sha256(&first)), true));
    // DENY: bytes that are not a certificate are replaced, never served
    std::fs::write(d.join(TLS_CERT_FILE), b"not a certificate").unwrap();
    rt.block_on(async {
        let (addr, server) = serve(&d, NAME).await;
        let reissued = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        assert_ne!(reissued.as_slice(), b"not a certificate".as_slice());
        assert_eq!(card_login(addr, sha256(&reissued)).await, Some(201));
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&other);
}

/// The reuse rule's edges on the console's own key and issuer: valid now and for [`REUSE_MARGIN_S`] more, naming
/// every SAN; a leaf expiring within the margin, an expired or not yet valid one, one without a SAN and bytes that
/// are no certificate are never served again.
#[test]
fn a_stored_leaf_is_reused_only_while_valid_for_the_margin_and_naming_every_san() {
    let d = scratch("reuse-edges");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let keys = FileKeyStore::open(d.join(crate::KEYS_DIR)).unwrap();
    let console_id = ConsoleStore::open(&d).unwrap().identity().console_id;
    let t = 1_800_000_000;
    let sans = vec![
        MgmtSan::Dns("localhost".to_owned()),
        MgmtSan::Ip("127.0.0.1".parse().unwrap()),
    ];
    let c =
        issue_console_tls_cert(&keys, crate::TLS_KEY, &console_id, &sans, IssueTime(t)).unwrap();
    let ok = |now: u64| console_leaf_reusable(c.cert.as_ref(), &sans, now, REUSE_MARGIN_S);
    assert!(ok(t));
    assert!(ok(c.not_after - REUSE_MARGIN_S));
    // expires within the margin, expired, not yet valid (notBefore is t − 300 s)
    assert!(!ok(c.not_after - REUSE_MARGIN_S + 1));
    assert!(!ok(c.not_after + 1));
    assert!(!ok(t - 301));
    // a SAN the leaf does not name, and bytes that are no certificate
    let more = [sans.clone(), vec![MgmtSan::Dns("console.lab".to_owned())]].concat();
    assert!(!console_leaf_reusable(
        c.cert.as_ref(),
        &more,
        t,
        REUSE_MARGIN_S
    ));
    assert!(!console_leaf_reusable(b"not a certificate", &sans, t, 0));
    let _ = std::fs::remove_dir_all(&d);
}

/// `pin` warns exactly when the next `serve` changes the anchor, checked against what that `serve` then does.
/// ALLOW: after a serve there is no warning, and the next serve keeps the pin. DENY: an earlier console's self-signed
/// leaf and another console's anchor both warn, and the next serve changes the pin.
#[test]
fn pin_warns_exactly_when_the_next_serve_changes_the_pin() {
    let d = scratch("pin-warn");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let other = scratch("pin-warn-other");
    init(
        &other,
        "root-admin",
        PASSWORD.as_bytes(),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let serve_once = |dir: &std::path::Path| {
        rt.block_on(async {
            let (_, server) = serve(dir, NAME).await;
            server.abort();
        });
    };
    // ALLOW
    serve_once(&d);
    let (kept, reused) = pin(&d).unwrap();
    assert!(reused, "no warning after a serve");
    serve_once(&d);
    assert_eq!(
        pin(&d).unwrap(),
        (kept.clone(), true),
        "the next serve kept it"
    );

    // DENY (nv-stx7): the record of the anchor's notAfter, from its issuer, says it ends within a leaf lifetime; and a
    // record naming another certificate's hash is no record. Each warns, and the next serve issues a new anchor
    let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
    let meta = std::fs::read_to_string(d.join(ANCHOR_META_FILE)).unwrap();
    let (n, h) = meta.trim_end().split_once(' ').unwrap();
    assert_eq!(h, hex(&sha256(&anchor)), "the record names the anchor");
    assert!(n.parse::<u64>().unwrap() > crate::now_unix().0 + 3_000 * 86_400);
    let ending = crate::now_unix().0 + MGMT_LEAF_LIFETIME_S - 60;
    for record in [
        format!("{ending} {h}\n"),
        format!("{n} {}\n", hex(&[0u8; 32])),
    ] {
        std::fs::write(d.join(ANCHOR_META_FILE), record).unwrap();
        let (warned, reused) = pin(&d).unwrap();
        assert_eq!(warned, kept);
        assert!(!reused, "an ending or unrecorded anchor warns");
        serve_once(&d);
        let (now_pin, reused) = pin(&d).unwrap();
        assert_ne!(now_pin, kept, "the warned pin did change");
        assert!(reused);
        // put the original anchor back for the next case
        std::fs::write(d.join(TLS_CERT_FILE), &anchor).unwrap();
        std::fs::write(d.join(ANCHOR_META_FILE), &meta).unwrap();
        assert_eq!(pin(&d).unwrap(), (kept.clone(), true));
    }

    // DENY (the migration): an earlier console's self-signed leaf over its `console.api` key, in the pinned file, is
    // not the anchor: `pin` warns and the next serve issues the anchor once
    let soon = {
        let keys = FileKeyStore::open(d.join(crate::KEYS_DIR)).unwrap();
        let console_id = ConsoleStore::open(&d).unwrap().identity().console_id;
        let sans = [
            MgmtSan::Dns("localhost".to_owned()),
            MgmtSan::Ip("127.0.0.1".parse().unwrap()),
        ];
        let at = crate::now_unix().0 - MGMT_LEAF_LIFETIME_S + 3_600;
        issue_console_tls_cert(&keys, crate::TLS_KEY, &console_id, &sans, IssueTime(at)).unwrap()
    };
    std::fs::write(d.join(TLS_CERT_FILE), soon.cert.as_ref()).unwrap();
    let (warned, reused) = pin(&d).unwrap();
    assert_eq!(warned, hex(&sha256(soon.cert.as_ref())));
    assert!(!reused, "a self-signed leaf is not the anchor");
    serve_once(&d);
    assert_ne!(pin(&d).unwrap().0, warned, "the warned pin did change");

    // DENY: another console's anchor (valid, but not this console's anchor key)
    serve_once(&other);
    std::fs::copy(other.join(TLS_CERT_FILE), d.join(TLS_CERT_FILE)).unwrap();
    let (warned, reused) = pin(&d).unwrap();
    assert!(!reused, "another key's anchor warns");
    serve_once(&d);
    assert_ne!(pin(&d).unwrap().0, warned, "the warned pin did change");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&other);
}

/// A console that accepts any server certificate and records the chain it was shown: what the next handshake serves.
#[derive(Debug)]
struct Shown(std::sync::Mutex<Vec<Vec<u8>>>);

impl ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = core::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.as_ref().to_vec())
            .collect();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let p = rustls::crypto::aws_lc_rs::default_provider();
        rustls::crypto::verify_tls13_signature(m, c, d, &p.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The chain one fresh handshake with the console at `addr` presents, leaf first.
async fn shown(addr: SocketAddr) -> Vec<Vec<u8>> {
    let v = Arc::new(Shown(std::sync::Mutex::new(Vec::new())));
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(v.clone())
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(NAME).unwrap(), tcp)
        .await
        .unwrap();
    v.0.lock().unwrap().clone()
}

/// nv-stx3's SEAM-23 ruling of 8 November 2026, point 4: the leaf renews in process once less than a third of its
/// lifetime is left, and the next handshake serves the new leaf under the same anchor with no restart.
/// ALLOW: a fresh leaf is not renewed; at 21 days (9 left) it is, the next handshake presents `[leaf #2, anchor]`, the
/// leaf file holds leaf #2, and the card's verifier pinned to the unchanged anchor accepts it at that time.
#[test]
fn an_in_process_renewal_is_served_by_the_next_handshake_with_no_restart() {
    let d = scratch("renew");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg, leaf) =
            prepare_serving(&d, addr, Some(NAME), PasswordPolicy::FLOOR).unwrap();
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
        let leaf1 = std::fs::read(d.join(LEAF_CERT_FILE)).unwrap();
        assert_eq!(shown(addr).await, vec![leaf1.clone(), anchor.clone()]);
        assert_eq!(card_login(addr, sha256(&anchor)).await, Some(201));

        let now = crate::now_unix().0;
        assert!(!leaf.renew_if_due(now).unwrap(), "a fresh leaf is kept");
        let later = now + MGMT_LEAF_LIFETIME_S - RENEW_MARGIN_S + 86_400;
        assert!(leaf.renew_if_due(later).unwrap(), "9 days left: renewed");
        let leaf2 = std::fs::read(d.join(LEAF_CERT_FILE)).unwrap();
        assert_ne!(leaf2, leaf1);
        // the same server, no restart: the next handshake presents the new leaf under the same anchor
        assert_eq!(shown(addr).await, vec![leaf2.clone(), anchor.clone()]);
        assert!(std::fs::read(d.join(TLS_CERT_FILE)).unwrap() == anchor);
        let card = ConsolePinVerifier::new(ConsolePin {
            anchor_sha256: sha256(&anchor),
            spki_sha256: None,
            identity: NAME.to_owned(),
        });
        let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(later));
        assert!(
            card.verify_server_cert(
                &CertificateDer::from(leaf2.as_slice()),
                &[CertificateDer::from(anchor.as_slice())],
                &ServerName::try_from(NAME).unwrap(),
                &[],
                at,
            )
            .is_ok()
        );
        assert!(!leaf.renew_if_due(later).unwrap(), "renewed once");
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
