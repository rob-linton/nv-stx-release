//! nv-stx3's SEAM-23 ruling on #1131: the console keeps its `console.api` leaf on disk and serves it again while it
//! is valid, so a card's whole-certificate pin (`expected_trust.ca_sha256`, the SHA-256 of the leaf's DER) survives a
//! console restart.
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
use nv_stx_identity::tls::console::{ConsolePin, console_client_config, console_leaf_reusable};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{PASSWORD, login};
use crate::store::ConsoleStore;
use crate::store::tests::scratch;
use crate::{REUSE_MARGIN_S, TLS_CERT_FILE, init, pin, prepare};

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

    // DENY: a stored leaf that does not name the requested `--name` is never served again
    rt.block_on(async {
        let (_, server) = serve(&d, "console.lab").await;
        server.abort();
    });
    let renamed = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
    assert!(
        renamed != first,
        "a leaf without the new name was served again"
    );
    assert_eq!(pin(&d).unwrap().0, hex(&sha256(&renamed)));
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

/// `pin` warns exactly when the next `serve` changes the certificate, checked against what that `serve` then does.
/// ALLOW: after a serve there is no warning, and the next serve keeps the pin. DENY: a stored leaf of this console's
/// key that expires within the margin, and another console's leaf, both warn, and the next serve changes the pin.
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

    // DENY: this console's key, but the leaf expires in an hour (within the one-day margin)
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
    assert!(!reused, "a leaf expiring within a day warns");
    serve_once(&d);
    assert_ne!(pin(&d).unwrap().0, warned, "the warned pin did change");

    // DENY: another console's leaf (valid, but not this console's key)
    serve_once(&other);
    std::fs::copy(other.join(TLS_CERT_FILE), d.join(TLS_CERT_FILE)).unwrap();
    let (warned, reused) = pin(&d).unwrap();
    assert!(!reused, "another key's leaf warns");
    serve_once(&d);
    assert_ne!(pin(&d).unwrap().0, warned, "the warned pin did change");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&other);
}
