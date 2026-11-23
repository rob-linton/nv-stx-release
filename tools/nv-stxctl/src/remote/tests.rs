//! The remote client against a real `mgmt` chain (SEAM-13's issuance and key store) served by a rustls server thread
//! built here, independent of this module's client code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::{MK_KEY_NAME, activate};
use nv_stx_identity::tls::mgmt::{mgmt_certified_key, mgmt_crypto_provider};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection};

use super::*;

/// WP-D3-14 task 5: `keys unseal-share submit --share-fd N`.
mod unseal;

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A path no earlier run left behind: as `s3::tests::tmp`, the name carries a random OS-CSPRNG nonce besides the
/// pid and counter (a reused pid under nextest would otherwise find a stale `keys/`), and anything there is removed.
fn tmp(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).unwrap();
    let nonce = u64::from_le_bytes(nonce);
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-remote-{}-{tag}-{}-{nonce:016x}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

static N: AtomicU32 = AtomicU32::new(0);

/// PEM of one DER certificate (test-side encoder, checked by the parser the client uses; also the grant tests').
pub(crate) fn pem(der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in der.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            s.push(if i <= c.len() {
                A[((n >> (18 - 6 * i)) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    let body: Vec<&str> = s
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        body.join("\n")
    )
}

/// A card: its server config and its MK certificate written to `<dir>/mgmt-ca.pem` (also the profile tests' card).
pub(crate) fn card(dir: &Path) -> (Arc<ServerConfig>, PathBuf) {
    let store = Arc::new(FileKeyStore::create(dir.join("keys")).unwrap());
    let id = activate(store.as_ref()).unwrap();
    let node = nv_stx_types::id::NodeId::from_bytes(id.node_id).unwrap();
    let now = rustls::pki_types::UnixTime::now().as_secs();
    let sans = [MgmtSan::Ip("127.0.0.1".parse().unwrap())];
    let chain = issue_mgmt_chain(
        store.as_ref(),
        MK_KEY_NAME,
        "mtk-1",
        &node,
        &sans,
        IssueTime(now),
    )
    .unwrap();
    let ca = dir.join("mgmt-ca.pem");
    std::fs::write(&ca, pem(chain.chain[1].as_ref())).unwrap();
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> = store;
    let ck = mgmt_certified_key(chain.chain, keys, "mtk-1").unwrap();
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(ck))));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(cfg), ca)
}

const PROBLEM: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_TOKEN_INVALID\",\"detail\":\"The token is not valid.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// Serves one connection: reads the head, answers the 401 problem, closes.
fn serve_one(cfg: Arc<ServerConfig>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/problem+json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{PROBLEM}",
            PROBLEM.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    port
}

fn remote(port: u16, ca: PathBuf) -> Remote {
    Remote {
        host: "127.0.0.1".into(),
        port,
        ca_file: ca,
        token_file: None,
        token_ssm: None,
        command: Command::HealthShow,
        output: Output::Table,
        wait: None,
    }
}

/// ALLOW: the card's own CA file verifies the connection; the 401 problem is printed and exits 3 (`unauthenticated`).
/// DENY: another card's CA file refuses the handshake (13), and nothing reaches stdout.
#[test]
fn pinned_by_the_ca_file_both_halves() {
    let (da, db) = (tmp("a"), tmp("b"));
    std::fs::create_dir_all(&da).unwrap();
    std::fs::create_dir_all(&db).unwrap();
    let (cfg_a, ca_a) = card(&da);
    let (_cfg_b, ca_b) = card(&db);

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(
        &remote(serve_one(Arc::clone(&cfg_a)), ca_a),
        &mut out,
        &mut err,
    );
    let (out_s, err_s) = (String::from_utf8_lossy(&out), String::from_utf8_lossy(&err));
    assert_eq!(code, 3, "{err_s}");
    assert!(out_s.contains("AUZ_TOKEN_INVALID"), "{out_s}");
    assert!(err_s.contains("fingerprint nvfp1:"), "{err_s}");

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&remote(serve_one(cfg_a), ca_b), &mut out, &mut err);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(code, 13, "{err_s}");
    assert!(out.is_empty());
    assert!(err_s.contains("no verified connection"), "{err_s}");
    let _ = std::fs::remove_dir_all(da);
    let _ = std::fs::remove_dir_all(db);
}

#[test]
fn argv_and_endpoints() {
    let ok = parse_argv(&[
        "--endpoint",
        "https://127.0.0.1:7443",
        "--ca-file",
        "/c.pem",
        "health",
        "show",
    ])
    .unwrap();
    assert_eq!(
        (ok.host.as_str(), ok.port, &ok.command),
        ("127.0.0.1", 7443, &Command::HealthShow)
    );
    let fp = parse_argv(&[
        "--endpoint",
        "https://127.0.0.1:7443",
        "--ca-file",
        "/c.pem",
        "node",
        "footprint",
    ])
    .unwrap();
    assert_eq!(fp.command, Command::NodeFootprint);
    assert_eq!(
        parse_endpoint("https://[::1]:7443/"),
        Some(("::1".into(), 7443))
    );
    assert_eq!(
        parse_endpoint("https://node.example"),
        Some(("node.example".into(), 443))
    );
    for bad in [
        "http://h:1",
        "https://",
        "https://h:0",
        "https://h:x",
        "https://h/v1",
        "https://u@h:1",
    ] {
        assert_eq!(parse_endpoint(bad), None, "{bad}");
    }
    for bad in [
        &["health", "show"][..],
        &["--endpoint", "https://h:1", "health", "show"],
        &[
            "--endpoint",
            "https://h:1",
            "--ca-file",
            "/c",
            // `node show` alone is S6-R8's verb now; an argument that is no node ID stays a usage error
            "node",
            "show",
            "nd_bad",
        ],
        &[
            "--endpoint",
            "https://h:1",
            "--endpoint",
            "https://h:2",
            "--ca-file",
            "/c",
            "health",
            "show",
        ],
        &["--insecure", "health", "show"],
    ] {
        assert!(parse_argv(bad).is_err(), "{bad:?}");
    }
}

/// DENY: a CA file that is absent, holds two certificates or holds no MK certificate names no pin (exit 2).
#[test]
fn a_bad_ca_file_names_no_pin() {
    let d = tmp("bad");
    std::fs::create_dir_all(&d).unwrap();
    let (_cfg, ca) = card(&d);
    let one = std::fs::read_to_string(&ca).unwrap();
    let two = d.join("two.pem");
    std::fs::write(&two, format!("{one}{one}")).unwrap();
    let junk = d.join("junk.pem");
    std::fs::write(&junk, pem(&[0x30, 0x03, 0x02, 0x01, 0x00])).unwrap();
    for f in [d.join("absent.pem"), two, junk] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(&remote(1, f.clone()), &mut out, &mut err),
            EXIT_USAGE,
            "{f:?}"
        );
    }
    assert!(load_pin(&remote(1, ca)).is_ok());
    let _ = std::fs::remove_dir_all(d);
}

/// Serves one connection: keeps the request head, answers `200 {"status":"pass"}`, closes.
fn serve_pass(cfg: Arc<ServerConfig>) -> (u16, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let _ = tx.send(String::from_utf8(head).unwrap());
        let body = r#"{"status":"pass"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, rx)
}

fn token_file(d: &Path, name: &str, text: &str, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = d.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

/// `--token-file` (SEAM-17 §3.24.1, INV-MGT-37). ALLOW: a 0600 file's token is sent as `Authorization: Bearer`, and
/// the 200 verdict exits 0. DENY: a file others can read, a symlink, two lines or a token that could end the header
/// is refused before any connection (exit 2), and the token never reaches stderr.
#[test]
fn the_token_file_is_0600_and_becomes_the_bearer() {
    let d = tmp("tok");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let good = token_file(&d, "good", "nvx1a_secretvalue\n", 0o600);

    // ALLOW
    let (port, head) = serve_pass(cfg);
    let mut r = remote(port, ca.clone());
    r.token_file = Some(good.clone());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(&r, &mut out, &mut err),
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let head = head.recv().unwrap();
    assert!(head.starts_with("GET /v1/health HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
        "{head}"
    );
    assert!(String::from_utf8_lossy(&out).contains(r#""status":"pass""#));
    assert!(!String::from_utf8_lossy(&err).contains("secretvalue"));

    // DENY
    let link = d.join("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    for bad in [
        token_file(&d, "wide", "nvx1a_secretvalue\n", 0o644),
        token_file(&d, "group", "nvx1a_secretvalue\n", 0o640),
        token_file(&d, "two", "nvx1a_a\nnvx1a_b\n", 0o600),
        token_file(&d, "empty", "", 0o600),
        token_file(&d, "inject", "nvx1a_a\rX-Injected: 1", 0o600),
        link,
    ] {
        let mut r = remote(1, ca.clone());
        r.token_file = Some(bad.clone());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let err_s = String::from_utf8_lossy(&err);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err_s}");
        assert!(out.is_empty(), "{bad:?}");
        assert!(!err_s.contains("secretvalue"), "{bad:?}: {err_s}");
    }

    let ok = parse_argv(&[
        "--endpoint",
        "https://127.0.0.1:7443",
        "--ca-file",
        "/c.pem",
        "--token-file",
        "/t",
        "health",
        "show",
    ])
    .unwrap();
    assert_eq!(ok.token_file.as_deref(), Some(Path::new("/t")));
    let _ = std::fs::remove_dir_all(d);
}

/// SEAM-20 §3.26 (S0.2): exit 3 is "Not authenticated". DENY: a `--token-file` that does not exist is no session, so
/// the verb exits 3, naming the file and `nv-stxctl login`, before any connection (nothing listens on port 1).
/// ALLOW (the usage exit stays): a file that exists but breaks the token rules (a wider mode, a symlink, another
/// owner) exits 2, never 3; a good file passes `load_bearer` unchanged.
#[test]
fn a_missing_token_file_exits_unauthenticated_and_a_refused_one_stays_usage() {
    use std::os::unix::fs::MetadataExt;
    let d = tmp("tokexit");
    std::fs::create_dir_all(&d).unwrap();
    let (_cfg, ca) = card(&d);

    // DENY: absent
    let absent = d.join("absent.token");
    let mut r = remote(1, ca.clone());
    r.token_file = Some(absent.clone());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let err_s = String::from_utf8_lossy(&err);
    assert_eq!(code, 3, "{err_s}");
    assert!(err_s.contains(&absent.display().to_string()), "{err_s}");
    assert!(
        err_s.contains("no session") && err_s.contains("nv-stxctl login"),
        "{err_s}"
    );
    assert!(out.is_empty());

    // ALLOW: an existing file refused by the token rules keeps exit 2
    let good = token_file(&d, "good", "nvx1a_secretvalue\n", 0o600);
    let link = d.join("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    for bad in [token_file(&d, "wide", "nvx1a_secretvalue\n", 0o644), link] {
        let mut r = remote(1, ca.clone());
        r.token_file = Some(bad.clone());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&r, &mut out, &mut err), EXIT_USAGE, "{bad:?}");
        assert!(!String::from_utf8_lossy(&err).contains("secretvalue"));
    }
    let me = std::fs::metadata(&good).unwrap().uid();
    let other = move |m: &std::fs::Metadata| m.uid() == me.wrapping_add(1);
    let mut r = remote(1, ca.clone());
    r.token_file = Some(good.clone());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run_with(&r, &other, &mut out, &mut err), EXIT_USAGE);
    assert_eq!(load_bearer(&good, &other).unwrap_err().0, EXIT_USAGE);
    assert_eq!(load_bearer(&absent, &process_owns).unwrap_err().0, 3);
    assert_eq!(
        load_bearer(&good, &process_owns).unwrap(),
        "nvx1a_secretvalue"
    );
    let _ = std::fs::remove_dir_all(d);
}

const PU: &str = "pu_00000000000000000000000001";
const IN: &str = "in_00000000000000000000000001";

/// S2.19 slice 9: the request head `run` sends for `words` (one of the four keyed verbs), under `key`.
fn slice9(client: &UploadClient<'_>, key: &str, words: &str) -> String {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let w: Vec<&str> = words.split(' ').collect();
    let c = parse_argv(&[&g[..], &w[..]].concat()).unwrap().command;
    let (method, path, if_match, body, _) = installation_request(&c).unwrap();
    client
        .route_head_tagged(
            method,
            &path,
            if_match.as_deref(),
            Some(key),
            body.as_ref().map(Vec::len),
        )
        .unwrap()
}

/// S2.19 slice 9, ALLOW: the staged delete and the installation verbs parse to their commands (drain by default, the
/// caller's key or none), and each builds exactly its request: method, path (the query's teardown word), If-Match,
/// body and a replay line that never repeats the revoke's reason. DENY, nothing built: an ID that is not `in_…` (or a
/// path-shaped one), a digest that is not `sha256:<64 hex>`, a desired state outside enabled|disabled, a teardown or
/// mode outside drain|cancel, set-state without --desired or --if-match or with a non-decimal revision, revoke
/// without --reason, and each verb's option on another verb.
#[test]
fn s219_slice9_the_installation_verbs_parse_and_build_their_requests() {
    use nv_stx_mgmt_api::route::Method;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let key = "ik_0123456789ABCDEFGHJKMNPQRS";
    let digest = format!("sha256:{}", "0a".repeat(32));
    assert_eq!(
        parse(&["plugins", "installations", "show", IN]),
        Ok(Command::InstallationShow(IN.to_owned()))
    );
    assert_eq!(
        get_target(&Command::InstallationShow(IN.to_owned())).as_deref(),
        Some("/v1/system/plugin-installations/in_00000000000000000000000001")
    );
    let staged = parse(&["plugins", "staged", "delete", &digest]).unwrap();
    assert_eq!(
        staged,
        Command::StagedDelete {
            artifact: digest.clone(),
            key: None
        }
    );
    let set = parse(&[
        "plugins",
        "installations",
        "set-state",
        IN,
        "--desired",
        "disabled",
        "--if-match",
        "2",
        "--idempotency-key",
        key,
    ])
    .unwrap();
    assert_eq!(
        set,
        Command::InstallationSetState {
            installation: IN.to_owned(),
            desired: "disabled",
            if_match: 2,
            key: Some(key.to_owned()),
        }
    );
    let remove = parse(&["plugins", "installations", "remove", IN]).unwrap();
    assert_eq!(
        remove,
        Command::InstallationRemove {
            installation: IN.to_owned(),
            teardown: "drain",
            key: None,
        }
    );
    let revoke = parse(&[
        "plugins",
        "installations",
        "revoke",
        IN,
        "--reason",
        "compromised key",
        "--mode",
        "cancel",
    ])
    .unwrap();
    assert_eq!(
        revoke,
        Command::InstallationRevoke {
            installation: IN.to_owned(),
            reason: "compromised key".to_owned(),
            mode: "cancel",
            key: None,
        }
    );
    let base = "/v1/system/plugin-installations/in_00000000000000000000000001";
    let (m, p, im, b, r) = installation_request(&staged).unwrap();
    assert_eq!(
        (m, p.as_str(), im, b),
        (
            Method::Delete,
            format!("/v1/system/plugin-packages/staged/{digest}").as_str(),
            None,
            None
        )
    );
    assert_eq!(r, format!("plugins staged delete {digest}"));
    let (m, p, im, b, _) = installation_request(&set).unwrap();
    assert_eq!(
        (m, p.as_str(), im.as_deref()),
        (Method::Patch, base, Some("\"r2\""))
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"desired_state": "disabled"})
    );
    let (m, p, im, b, _) = installation_request(&remove).unwrap();
    assert_eq!(
        (m, p, im, b),
        (Method::Delete, format!("{base}?teardown=drain"), None, None)
    );
    let (m, p, im, b, r) = installation_request(&revoke).unwrap();
    assert_eq!((m, p, im), (Method::Post, format!("{base}/revoke"), None));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&b.unwrap()).unwrap(),
        serde_json::json!({"reason": "compromised key", "mode": "cancel"})
    );
    assert!(!r.contains("compromised"), "{r}");
    assert!(installation_request(&Command::InstallationShow(IN.to_owned())).is_none());
    // the head carries If-Match "2" and the key; the PATCH's body length
    let client = UploadClient {
        host_header: "h:1",
        bearer: None,
        user_agent: "t",
    };
    let head = slice9(
        &client,
        key,
        &format!("plugins installations set-state {IN} --desired enabled --if-match 2"),
    );
    assert!(
        head.starts_with(&format!("PATCH {base} HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(head.contains("If-Match: \"r2\"\r\n"), "{head}");
    assert!(
        head.contains(&format!("Idempotency-Key: {key}\r\n")),
        "{head}"
    );
    // DENY: nothing parses
    for bad in [
        &["plugins", "installations", "show", "in_nope"][..],
        &[
            "plugins",
            "installations",
            "show",
            "in_00000000000000000000000001/revoke",
        ],
        &["plugins", "installations", "show", PU],
        &["plugins", "staged", "delete", "sha256:0a"],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--if-match",
            "2",
        ],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--desired",
            "enabled",
        ],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--desired",
            "removed",
            "--if-match",
            "2",
        ],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--desired",
            "enabled",
            "--if-match",
            "r2",
        ],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--desired",
            "enabled",
            "--if-match",
            "0",
        ],
        &[
            "plugins",
            "installations",
            "set-state",
            IN,
            "--desired",
            "enabled",
            "--if-match",
            "02",
        ],
        &[
            "plugins",
            "installations",
            "remove",
            IN,
            "--teardown",
            "now",
        ],
        &["plugins", "installations", "revoke", IN],
        &[
            "plugins",
            "installations",
            "revoke",
            IN,
            "--reason",
            "x",
            "--mode",
            "drop",
        ],
        &["plugins", "installations", "remove", IN, "--reason", "x"],
        &[
            "plugins",
            "installations",
            "revoke",
            IN,
            "--reason",
            "x",
            "--teardown",
            "drain",
        ],
        &[
            "plugins",
            "installations",
            "show",
            IN,
            "--desired",
            "enabled",
        ],
        &["plugins", "installations", "remove", IN, "--if-match", "2"],
        &[
            "plugins",
            "installations",
            "show",
            IN,
            "--idempotency-key",
            key,
        ],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// The `plugins` grammar (SEAM-17 §3.24.1): upload with and without `--resume`, uploads show and delete. DENY: a
/// missing file or ID, an ID that is not `pu_…`, `--resume` outside upload, an unknown verb.
#[test]
fn the_plugins_upload_grammar() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["plugins", "upload", "a.nvx"]),
        Ok(Command::Upload {
            file: PathBuf::from("a.nvx"),
            resume: None
        })
    );
    assert_eq!(
        parse(&["plugins", "upload", "a.nvx", "--resume", PU]),
        Ok(Command::Upload {
            file: PathBuf::from("a.nvx"),
            resume: Some(PU.to_owned())
        })
    );
    assert_eq!(
        parse(&["--resume", PU, "plugins", "upload", "a.nvx"]),
        parse(&["plugins", "upload", "a.nvx", "--resume", PU])
    );
    assert_eq!(
        parse(&["plugins", "uploads", "show", PU]),
        Ok(Command::UploadShow(PU.to_owned()))
    );
    assert_eq!(
        parse(&["plugins", "uploads", "delete", PU]),
        Ok(Command::UploadDelete(PU.to_owned()))
    );
    // EX-D0-04: plugins staged show takes one canonical artifact digest and GETs exactly its staged item
    let digest = format!("sha256:{}", "0a".repeat(32));
    assert_eq!(
        parse(&["plugins", "staged", "show", &digest]),
        Ok(Command::StagedShow(digest.clone()))
    );
    assert_eq!(
        get_target(&Command::StagedShow(digest.clone())).as_deref(),
        Some(format!("/v1/system/plugin-packages/staged/{digest}").as_str())
    );
    for bad in [
        &["plugins", "staged", "show"][..],
        &["plugins", "staged", "show", "sha256:0a"],
        &["plugins", "staged", "show", "../x"],
        &["plugins", "staged", "show", &digest, &digest],
        &["plugins", "staged", "show", &digest, "--resume", PU],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    for bad in [
        &["plugins", "upload"][..],
        &["plugins", "upload", "a.nvx", "b.nvx"],
        &["plugins", "upload", "a.nvx", "--resume", "pu_x"],
        &["plugins", "upload", "a.nvx", "--resume"],
        &["plugins", "uploads", "show"],
        &[
            "plugins",
            "uploads",
            "show",
            "bk_00000000000000000000000001",
        ],
        &["plugins", "uploads", "delete", "../x"],
        &["plugins", "uploads", "show", PU, "--resume", PU],
        &["health", "show", "--resume", PU],
        &["plugins", "uploads", "list"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

const CB: &str = "cb_00000000000000000000000001";

/// `console bindings show <binding_id>` (S1.9 slice 3). ALLOW: the canonical `cb_…` ID becomes exactly
/// `GET /v1/system/console-bindings/<id>` with the session's bearer, and the 200 body goes to stdout (exit 0). DENY:
/// a missing ID, another kind's ID, a path-shaping argument, an extra word and `--resume` are usage errors, with no
/// connection.
#[test]
fn console_bindings_show_gets_the_binding_view() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["console", "bindings", "show", CB]),
        Ok(Command::BindingShow(CB.to_owned()))
    );
    for bad in [
        &["console", "bindings", "show"][..],
        &["console", "bindings", "show", PU],
        &["console", "bindings", "show", "../uploads"],
        &["console", "bindings", "show", "cb_x"],
        &["console", "bindings", "show", CB, "extra"],
        &["console", "bindings", "show", CB, "--resume", PU],
        &["console", "bindings", "list"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("cbshow");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let (port, head) = serve_pass(cfg);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = Command::BindingShow(CB.to_owned());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(&r, &mut out, &mut err),
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let head = head.recv().unwrap();
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/console-bindings/{CB} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
        "{head}"
    );
    assert!(String::from_utf8_lossy(&out).contains(r#""status":"pass""#));
    let _ = std::fs::remove_dir_all(d);
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/formats/fixtures/artifact")
}

/// The reservation is read from the artifact (container §2, §3). The oracle is the fixture's `.expect.json`, written
/// by the reference generator (`tools/fixture-ref/nvx.py`), not by this reader.
#[test]
fn the_reservation_comes_from_the_artifact() {
    let path = fixtures().join("generic-x86-64-signed-fixture.nvx");
    let expect: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixtures().join("generic-x86-64-signed-fixture.expect.json")).unwrap(),
    )
    .unwrap();
    let (_, r) = upload::read_artifact(&path).unwrap();
    assert_eq!(
        r.expected_digest.to_string(),
        expect["runs"][0]["expected_digest"].as_str().unwrap()
    );
    assert_eq!(
        (
            r.release.package_id.as_str(),
            r.release.version.as_str(),
            r.release.release_id.as_str(),
            r.artifact_kind.as_str()
        ),
        ("nv-stx-fixture", "0.3.0", "fixture-0.3.0", "core")
    );
    assert_eq!(r.total_size, std::fs::metadata(&path).unwrap().len());
    assert_eq!(r.expires_in_s, None);

    // DENY: what the reader cannot read is refused before any connection
    let d = tmp("artifact");
    std::fs::create_dir_all(&d).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let mut swapped = bytes.clone();
    swapped[0..10].copy_from_slice(b"nvx-layouT");
    for (name, content) in [
        ("empty.nvx", Vec::new()),
        ("short.nvx", bytes[..700].to_vec()),
        ("renamed.nvx", swapped),
        ("text.nvx", b"not a tar file".repeat(64)),
    ] {
        let p = d.join(name);
        std::fs::write(&p, content).unwrap();
        assert!(upload::read_artifact(&p).is_err(), "{name}");
    }
    assert!(upload::read_artifact(&d).is_err(), "a directory");
    assert!(upload::read_artifact(&d.join("absent.nvx")).is_err());
    let _ = std::fs::remove_dir_all(d);
}

/// `capabilities show`, `readiness show` and `api get <path>` (S6-R5). ALLOW: each parses, and sends exactly
/// `GET <path>` with the token over the pinned connection, printing the body. DENY: an `api get` path without the
/// `/v1/` prefix, with a `..` segment, a fragment, a byte outside visible ASCII or over 2048 bytes, a missing or extra
/// word and `--resume` are usage errors, with no connection.
#[test]
fn the_discovery_verbs_and_api_get() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["capabilities", "show"]),
        Ok(Command::CapabilitiesShow)
    );
    assert_eq!(parse(&["readiness", "show"]), Ok(Command::ReadinessShow));
    assert_eq!(
        parse(&["api", "get", "/v1/openapi.json"]),
        Ok(Command::ApiGet("/v1/openapi.json".to_owned()))
    );
    assert_eq!(
        parse(&["api", "get", "/v1/system/upgrades?page_size=5"]),
        Ok(Command::ApiGet(
            "/v1/system/upgrades?page_size=5".to_owned()
        ))
    );
    let long = format!("/v1/{}", "a".repeat(2045));
    for bad in [
        &["api", "get", "v1/openapi.json"][..],
        &["api", "get", "/v2/openapi.json"],
        &["api", "get", "/v1"],
        &["api", "get", "https://h/v1/me"],
        &["api", "get", "/v1/../local/v1/node/claim"],
        &["api", "get", "/v1/system/.."],
        &["api", "get", "/v1/me#x"],
        &["api", "get", "/v1/me HTTP/1.1\r\nX: y"],
        &["api", "get", &long],
        &["api", "get"],
        &["api", "get", "/v1/me", "extra"],
        &["api", "post", "/v1/me"],
        &["api", "get", "/v1/me", "--resume", PU],
        &["capabilities", "list"],
        &["readiness", "show", "x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(parse(&["api", "get", &long[..2048]]).is_ok(), "2048 bytes");
    assert!(USAGE.contains("capabilities show") && USAGE.contains("node footprint"));

    let d = tmp("discverbs");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    for (command, line) in [
        (
            Command::CapabilitiesShow,
            "GET /v1/capabilities HTTP/1.1\r\n",
        ),
        (Command::ReadinessShow, "GET /v1/readiness HTTP/1.1\r\n"),
        (
            Command::ApiGet("/v1/openapi.json".to_owned()),
            "GET /v1/openapi.json HTTP/1.1\r\n",
        ),
    ] {
        let (port, head) = serve_pass(Arc::clone(&cfg));
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = command;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(
            run(&r, &mut out, &mut err),
            0,
            "{}",
            String::from_utf8_lossy(&err)
        );
        let head = head.recv().unwrap();
        assert!(head.starts_with(line), "{head}");
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
            "{head}"
        );
        assert!(String::from_utf8_lossy(&out).contains(r#""status":"pass""#));
    }
    let _ = std::fs::remove_dir_all(d);
}

/// A capabilities body with an available, a not-installed and a dependency-unavailable feature (S1.6 task 4).
const CAPS: &str = r#"{"authority_scope":"node","authority_id":"nd_00000000000000000000000001","api_versions":["v1"],"registry_version":1,"features":[{"feature_id":"API-B24","state":"implemented-unqualified","stage":"M0"},{"feature_id":"API-B04","state":"unavailable","stage":"M1","code":"feature_not_installed","missing":[{"provider_role":"product_admin"}]},{"feature_id":"API-B29","state":"unavailable","stage":"M0","code":"dependency_unavailable","missing":[{"provider_role":"product_admin"},{"dependency":"packages_store"}]}]}"#;

/// `capabilities show` (S4-R7): the table is FEATURE STATE STAGE CODE MISSING, `-` for an empty cell, MISSING
/// comma-joined; `--output json` prints the body unchanged, and that body decodes with the new members. DENY: an
/// inconsistent feature status is no table (the raw body prints).
#[test]
fn capabilities_show_renders_feature_states() {
    let t = capabilities_table(CAPS.as_bytes()).unwrap();
    let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        rows,
        vec![
            vec!["FEATURE", "STATE", "STAGE", "CODE", "MISSING"],
            vec!["API-B24", "implemented-unqualified", "M0", "-", "-"],
            vec![
                "API-B04",
                "unavailable",
                "M1",
                "feature_not_installed",
                "provider_role=product_admin"
            ],
            vec![
                "API-B29",
                "unavailable",
                "M0",
                "dependency_unavailable",
                "provider_role=product_admin,dependency=packages_store"
            ],
        ]
    );
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(
        lines[0].find("MISSING"),
        lines[2].find("provider_role="),
        "{t}"
    );
    let (code, out, lines) = run_seq(
        Command::CapabilitiesShow,
        Output::Table,
        vec![(200, CAPS.to_owned())],
        "caps-table",
    );
    assert_eq!(
        (code, lines),
        (0, vec!["GET /v1/capabilities HTTP/1.1".to_owned()])
    );
    assert_eq!(String::from_utf8(out).unwrap(), t);
    let (code, out, _) = run_seq(
        Command::CapabilitiesShow,
        Output::Json,
        vec![(200, CAPS.to_owned())],
        "caps-json",
    );
    assert_eq!(code, 0);
    assert_eq!(out, CAPS.as_bytes(), "json is the body unchanged");
    let c: Capabilities = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        c.features[2].missing,
        vec![
            nv_stx_mgmt_api::discovery::MissingDependency::ProviderRole(
                nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin
            ),
            nv_stx_mgmt_api::discovery::MissingDependency::Dependency(
                nv_stx_mgmt_api::discovery::HostDependency::PackagesStore
            ),
        ]
    );
    // DENY: unavailable with no code is not a capabilities body, so no table
    let odd = CAPS.replacen(r#","code":"feature_not_installed""#, "", 1);
    assert_ne!(odd, CAPS);
    assert_eq!(capabilities_table(odd.as_bytes()), None);
    assert_eq!(capabilities_table(br#"{"x":1}"#), None);
}

/// The operation of one built request: its request line resolved against the compiled route registry.
fn operation_of(request: &str) -> &'static str {
    let line = request.lines().next().unwrap();
    let mut it = line.split(' ');
    let (method, target) = (it.next().unwrap(), it.next().unwrap());
    // the router matches the path without its query, as the agent does
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    nv_stx_mgmt_api::route::resolve(method, path)
        .unwrap_or_else(|| panic!("{line}: no registry row"))
        .0
        .operation
        .0
}

/// `CLI_CALLS` (the rows `cargo xtask coverage-check` rule 2 reads) is what the commands really send: each command's
/// built requests, resolved through `nv_stx_mgmt_api::route::resolve`, reach exactly its listed operations, and every
/// command is listed.
#[test]
fn cli_calls_resolve_to_their_operations() {
    use std::collections::{BTreeMap, BTreeSet};
    let client = UploadClient {
        host_header: "h:1",
        bearer: None,
        user_agent: "t",
    };
    let key = "ik_0123456789ABCDEFGHJKMNPQRS";
    let get = |c: Command| get_request(&get_target(&c).unwrap(), "h:1", None, "t").unwrap();
    let sent: Vec<(&str, String)> = vec![
        ("health show", get(Command::HealthShow)),
        ("capabilities show", get(Command::CapabilitiesShow)),
        ("readiness show", get(Command::ReadinessShow)),
        (
            "api get /v1/openapi.json",
            get(Command::ApiGet("/v1/openapi.json".to_owned())),
        ),
        ("api matrix", get(Command::ApiMatrix)),
        ("api call system.upgrades.list", {
            let c = super::call::parse("system.upgrades.list", &[], None, None, None).unwrap();
            client
                .route_head(c.method, &c.path, c.if_match, None, None)
                .unwrap()
        }),
        ("node footprint", get(Command::NodeFootprint)),
        ("plugins upload", client.reserve(key, "{}").unwrap()),
        (
            "plugins upload",
            client.chunk_head(PU, 0, &[0; 32], 1).unwrap(),
        ),
        ("plugins upload", client.complete(PU, key).unwrap()),
        ("plugins upload", client.session(PU).unwrap()),
        // import-dir runs plugins upload's flow once per bundle file
        ("plugins import-dir", client.reserve(key, "{}").unwrap()),
        (
            "plugins import-dir",
            client.chunk_head(PU, 0, &[0; 32], 1).unwrap(),
        ),
        ("plugins import-dir", client.complete(PU, key).unwrap()),
        ("plugins import-dir", client.session(PU).unwrap()),
        ("plugins uploads show", client.session(PU).unwrap()),
        ("plugins uploads delete", client.delete(PU).unwrap()),
        (
            "plugins staged show",
            get(Command::StagedShow(format!("sha256:{}", "0a".repeat(32)))),
        ),
        ("plugins install", client.install_head(key, 2).unwrap()),
        // S2.19 slice 9: --wait, the operation's GET after each installation verb's 2xx
        (
            "plugins install",
            get(Command::OperationShow(OP.to_owned())),
        ),
        (
            "plugins installations set-state",
            get(Command::OperationShow(OP.to_owned())),
        ),
        (
            "plugins installations revoke",
            get(Command::OperationShow(OP.to_owned())),
        ),
        // S2.19 slice 9: each verb's request as run builds it
        (
            "plugins staged delete",
            slice9(
                &client,
                key,
                &format!("plugins staged delete sha256:{}", "0a".repeat(32)),
            ),
        ),
        (
            "plugins installations show",
            get(Command::InstallationShow(IN.to_owned())),
        ),
        (
            "plugins installations set-state",
            slice9(
                &client,
                key,
                &format!("plugins installations set-state {IN} --desired disabled --if-match 2"),
            ),
        ),
        (
            "plugins installations remove",
            slice9(&client, key, &format!("plugins installations remove {IN}")),
        ),
        (
            "plugins installations revoke",
            slice9(
                &client,
                key,
                &format!("plugins installations revoke {IN} --reason maintenance"),
            ),
        ),
        (
            "service-upgrades plan",
            client.service_upgrade_plan_head(key, 2).unwrap(),
        ),
        (
            "service-upgrades start",
            client.service_upgrade_start(OP, key).unwrap(),
        ),
        // --wait: the view's GET after the start
        (
            "service-upgrades start",
            get_request(&service_upgrade_target(OP), "h:1", None, "t").unwrap(),
        ),
        (
            "upgrades plan",
            client.core_upgrade_plan_head(key, 2).unwrap(),
        ),
        (
            "upgrades start",
            client.core_upgrade_start(OP, key).unwrap(),
        ),
        (
            "upgrades show",
            get(Command::CoreUpgradeShow(OP.to_owned())),
        ),
        // S2.19 slice 10
        ("upgrades list", get(Command::CoreUpgradeList)),
        ("service-upgrades list", get(Command::ServiceUpgradeList)),
        (
            "service-upgrades show",
            get(Command::ServiceUpgradeShow(OP.to_owned())),
        ),
        (
            "service-upgrades cancel",
            client
                .route_head(
                    nv_stx_mgmt_api::route::Method::Post,
                    &service_upgrade_cancel_path(OP),
                    None,
                    Some(key),
                    None,
                )
                .unwrap(),
        ),
        (
            "console bindings show",
            get(Command::BindingShow(CB.to_owned())),
        ),
        (
            "console register",
            client.console_register_head(key, 2).unwrap(),
        ),
        // WP-D1-14 task 2: the heads login and logout send
        ("login", login::login_head("h:1", 2).unwrap()),
        (
            "logout",
            login::logout_head("h:1", "nvx1a_secretvalue").unwrap(),
        ),
        // `node show` without an ID: readiness_node's request, then the item; with an ID only the item
        (
            "node show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        ("node show", get(Command::NodeShow(Some(ND.to_owned())))),
        // S6-R12: node roles|services without an ID read readiness first, then the item
        (
            "node roles",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        ("node roles", get(Command::NodeRoles(Some(ND.to_owned())))),
        (
            "node services",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node services",
            get(Command::NodeServices(Some(ND.to_owned()))),
        ),
        // ruling R24: node capabilities without an ID reads readiness first, then the item
        (
            "node capabilities",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node capabilities",
            get(Command::NodeCapabilities(Some(ND.to_owned()))),
        ),
        // node ownership list without --node reads readiness first, then the item
        (
            "node ownership list",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node ownership list",
            get(Command::NodeOwnership(Some(ND.to_owned()))),
        ),
        // node topology show without --node reads readiness first, then the item
        (
            "node topology show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node topology show",
            get(Command::NodeTopology(Some(ND.to_owned()))),
        ),
        // node resource-policy get without --node reads readiness first, then the item
        (
            "node resource-policy get",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node resource-policy get",
            get(Command::NodeResourcePolicy(Some(ND.to_owned()))),
        ),
        (
            "system audit list",
            get(Command::SystemAuditList {
                page_size: None,
                cursor: None,
            }),
        ),
        // G1-R2: node reservations show without --node reads readiness first, then the item
        (
            "node reservations show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node reservations show",
            get(Command::NodeReservations(Some(ND.to_owned()))),
        ),
        // G2-R1: node inventory show without --node reads readiness first, then the item
        (
            "node inventory show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node inventory show",
            get(Command::NodeInventory(Some(ND.to_owned()))),
        ),
        // S4.13 slice 1: node accelerators show without --node reads readiness first, then the item
        (
            "node accelerators show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node accelerators show",
            get(Command::NodeAccelerators(Some(ND.to_owned()))),
        ),
        // S1.6 task 5: node storage-discoveries show without --node reads readiness first, then the item
        (
            "node storage-discoveries show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node storage-discoveries show",
            get(Command::NodeStorageDiscoveries(Some(ND.to_owned()))),
        ),
        // q192 G5 PR2: node storage-pools adopt without --node reads readiness first, then the keyed POST run builds
        (
            "node storage-pools adopt",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "node storage-pools adopt",
            storage_pool_adopt_head(&client, ND, key, 2).unwrap(),
        ),
        // S1.6 task 5: platform baseline show without --node reads readiness first, then the item
        (
            "platform baseline show",
            get_request(READINESS_PATH, "h:1", None, "t").unwrap(),
        ),
        (
            "platform baseline show",
            get(Command::PlatformBaseline(Some(ND.to_owned()))),
        ),
        // G2-R4: the bundle's POST, the head run_with sends
        (
            "system support-bundle create",
            client.support_bundle_head().unwrap(),
        ),
        (
            "system logs list",
            get(Command::SystemLogsList {
                page_size: None,
                cursor: None,
                min_level: None,
            }),
        ),
        // G1-R6: the watch builds its own head (Last-Event-ID), the same one events_watch sends
        (
            "events watch",
            events_request("h:1", None, "t", Some("7")).unwrap(),
        ),
        ("system health show", get(Command::SystemHealthShow)),
        // S1.6 task 5: one GET, no readiness first
        (
            "system diagnostics show",
            get(Command::SystemDiagnosticsShow),
        ),
        ("system metrics", get(Command::SystemMetrics)),
        (
            "system observability validate",
            client.observability_validate_head(2).unwrap(),
        ),
        (
            "system observability apply",
            client.observability_apply_head(Some(1), key, 2).unwrap(),
        ),
        // S2.19 slice 3: the declarative apply's read and its dry run's validate (remote/declarative.rs)
        (
            "system observability apply",
            get(Command::ObservabilityShow),
        ),
        (
            "system observability apply",
            client.observability_validate_head(2).unwrap(),
        ),
        ("system observability show", get(Command::ObservabilityShow)),
        ("system observability get", get(Command::ObservabilityShow)),
        (
            "system observability alerts",
            get(Command::ObservabilityAlerts),
        ),
        ("config show", get(Command::ConfigShow)),
        (
            "config export",
            nv_stx_mgmt_api::config::export_request("h:1", None, "t").unwrap(),
        ),
        ("config apply", client.config_apply_head(0, key, 2).unwrap()),
        ("config validate", client.config_validate_head(2).unwrap()),
        (
            "config webhook-file put",
            client.webhook_file_put_head("hooks", key, 2).unwrap(),
        ),
        ("accounts list", get(Command::AccountsList)),
        (
            "accounts create",
            client
                .account_create_head("ik_accounts000000000000001", 2)
                .unwrap(),
        ),
        (
            "accounts disable",
            client
                .account_disable(PR, "ik_accounts000000000000001")
                .unwrap(),
        ),
        // WP-D3-14 task 5: the head unseal::run sends before the share
        (
            "keys unseal-share submit",
            client.unseal_share_head(33).unwrap(),
        ),
        ("keys unseal-share status", get(Command::UnsealStatus)),
        ("me show", get(Command::MeShow)),
        ("search", client.search_head(2).unwrap()),
        (
            "job reprocess",
            client.job_create_head(&namespace_text(), key, 2).unwrap(),
        ),
        ("index list", get(index_list_command())),
        (
            "bucket versions",
            get(Command::BucketVersions {
                tenant: tenant_text(),
                namespace: namespace_text(),
                bucket_id: bucket_id_text(),
            }),
        ),
        // S4.19 task 1: the inventory verbs, one GET each
        (
            "tenant show",
            get(Command::Inventory(Inventory::TenantShow {
                tenant: tenant_text(),
            })),
        ),
        (
            "tenant list",
            get(Command::Inventory(Inventory::TenantList)),
        ),
        (
            "namespace show",
            get(Command::Inventory(Inventory::NamespaceShow {
                namespace: namespace_text(),
            })),
        ),
        (
            "namespace list",
            get(Command::Inventory(Inventory::NamespaceList {
                tenant: tenant_text(),
            })),
        ),
        (
            "bucket show",
            get(Command::Inventory(Inventory::BucketShow {
                namespace: namespace_text(),
                bucket_id: bucket_id_text(),
            })),
        ),
        (
            "bucket list",
            get(Command::Inventory(Inventory::BucketList {
                namespace: namespace_text(),
            })),
        ),
        (
            "user show",
            get(Command::Inventory(Inventory::UserShow {
                tenant: tenant_text(),
                user: PR.to_owned(),
            })),
        ),
        (
            "user list",
            get(Command::Inventory(Inventory::UserList {
                tenant: tenant_text(),
            })),
        ),
        // S4.21: the snapshot's GET; the watch builds its own head, the same one racks::watch sends
        (
            "racks snapshot",
            get(Command::RacksSnapshot {
                namespace: namespace_text(),
            }),
        ),
        // S4.22 task 2 slices 2-3: one namespace's metrics, one GET
        (
            "metrics",
            get(Command::NsMetrics {
                namespace: namespace_text(),
            }),
        ),
        // S4.20 P1b-3c1: one namespace's metered usage, one GET with its query words
        (
            "usage metered",
            get(Command::UsageMetered(
                super::usage::parse(
                    Some(&tenant_text()),
                    Some(&namespace_text()),
                    Some("1"),
                    Some("2"),
                    Some("requests.read"),
                    Some("0a"),
                    Some("5"),
                )
                .unwrap(),
            )),
        ),
        (
            "racks watch",
            get_request(
                &super::racks::stream_path(&namespace_text()),
                "h:1",
                None,
                "t",
            )
            .unwrap(),
        ),
        // S2.19 slice 11: each cluster namespace write's request as run builds it
        (
            "namespace security-profile set",
            slice9(
                &client,
                key,
                &format!(
                    "namespace security-profile set --namespace {} --file /p.json --if-match 2",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace role-bindings grant",
            slice9(
                &client,
                key,
                &format!(
                    "namespace role-bindings grant --namespace {} --principal pr_0000000000000000000000000z --role namespace.admin",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace role-bindings revoke",
            slice9(
                &client,
                key,
                &format!(
                    "namespace role-bindings revoke --namespace {} rb_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        // S2.19 slice 15: each bucket plugin-binding verb's request as run builds it
        (
            "bucket plugin-bindings create",
            slice9(
                &client,
                key,
                &format!(
                    "bucket plugin-bindings create --namespace {} --bucket-id bk_00000000000000000000000001 --file /b.json",
                    namespace_text()
                ),
            ),
        ),
        (
            "bucket plugin-bindings show",
            get(Command::PluginBindingShow {
                namespace: namespace_text(),
                bucket_id: "bk_00000000000000000000000001".to_owned(),
                binding: "bd_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "bucket plugin-bindings enable",
            slice9(
                &client,
                key,
                &format!(
                    "bucket plugin-bindings enable --namespace {} --bucket-id bk_00000000000000000000000001 bd_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        (
            "bucket plugin-bindings disable",
            slice9(
                &client,
                key,
                &format!(
                    "bucket plugin-bindings disable --namespace {} --bucket-id bk_00000000000000000000000001 bd_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        (
            "bucket plugin-bindings config show",
            get(Command::PluginBindingConfigShow {
                namespace: namespace_text(),
                bucket_id: "bk_00000000000000000000000001".to_owned(),
                binding: "bd_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "bucket plugin-bindings config set",
            slice9(
                &client,
                key,
                &format!(
                    "bucket plugin-bindings config set --namespace {} --bucket-id bk_00000000000000000000000001 bd_00000000000000000000000001 --file /c.json --if-match 3",
                    namespace_text()
                ),
            ),
        ),
        // S2.19 slice 13: each cluster system verb's request as run builds it
        ("system membership show", get(Command::MembershipShow)),
        (
            "system membership declare",
            slice9(
                &client,
                key,
                &format!("system membership declare {ND} --if-match 0"),
            ),
        ),
        (
            "system membership drain",
            slice9(
                &client,
                key,
                &format!("system membership drain {ND} --if-match 2"),
            ),
        ),
        (
            "system membership remove",
            slice9(
                &client,
                key,
                &format!("system membership remove {ND} --if-match 3"),
            ),
        ),
        (
            "system role-bindings grant",
            slice9(
                &client,
                key,
                "system role-bindings grant --principal pr_0000000000000000000000000z --role system.super-admin",
            ),
        ),
        (
            "system ingress-groups show",
            get(Command::IngressGroupShow {
                group: "ig_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "system ingress-groups frontend-config",
            get(Command::IngressGroupFrontendConfig {
                group: "ig_00000000000000000000000001".to_owned(),
                frontend: "public".to_owned(),
            }),
        ),
        (
            "system ingress-groups apply",
            slice9(
                &client,
                key,
                "system ingress-groups apply ig_00000000000000000000000001 --file /g.json --if-match 0",
            ),
        ),
        // S2.19 slice 14: the limits verbs, each show's GET and each set's request as run builds it
        (
            "tenant limits show",
            get(Command::Inventory(Inventory::Limits(LimitsScope::Tenant {
                tenant: tenant_text(),
            }))),
        ),
        (
            "tenant limits set",
            slice9(
                &client,
                key,
                &format!(
                    "tenant limits set --tenant {} --file /l.json --if-match 2",
                    tenant_text()
                ),
            ),
        ),
        (
            "namespace limits show",
            get(Command::Inventory(Inventory::Limits(
                LimitsScope::Namespace {
                    namespace: namespace_text(),
                },
            ))),
        ),
        (
            "namespace limits set",
            slice9(
                &client,
                key,
                &format!(
                    "namespace limits set --namespace {} --file /l.json --if-match 2",
                    namespace_text()
                ),
            ),
        ),
        (
            "user limits show",
            get(Command::Inventory(Inventory::Limits(LimitsScope::User {
                tenant: tenant_text(),
                user: PR.to_owned(),
            }))),
        ),
        (
            "user limits set",
            slice9(
                &client,
                key,
                &format!(
                    "user limits set --tenant {} --user {PR} --file /l.json --if-match 1",
                    tenant_text()
                ),
            ),
        ),
        // S2.19: the usage verbs' GETs
        (
            "tenant usage show",
            get(Command::Inventory(Inventory::TenantUsage {
                tenant: tenant_text(),
            })),
        ),
        (
            "namespace usage show",
            get(Command::Inventory(Inventory::NamespaceUsage {
                namespace: namespace_text(),
            })),
        ),
        // S2.19 slice 16: the time policy, bucket integrity and backup policy verbs, as run builds them
        ("system time-policy show", get(Command::TimePolicyShow)),
        (
            "system time-policy set",
            slice9(
                &client,
                key,
                "system time-policy set --file /p.json --if-match 0",
            ),
        ),
        (
            "bucket integrity show",
            get(Command::BucketIntegrityShow {
                namespace: namespace_text(),
                bucket_id: "bk_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "bucket integrity set",
            slice9(
                &client,
                key,
                &format!(
                    "bucket integrity set --namespace {} --bucket-id bk_00000000000000000000000001 --file /i.json --if-match 2",
                    namespace_text()
                ),
            ),
        ),
        (
            "bucket ownership transfer",
            slice9(
                &client,
                key,
                &format!(
                    "bucket ownership transfer --namespace {} --bucket-id bk_00000000000000000000000001 --new-owner pr_00000000000000000000000002 --if-match 2",
                    namespace_text()
                ),
            ),
        ),
        // S2.19: the namespace key changes (the caller's key required) and the namespace export
        (
            "namespace keys rotate",
            slice9(
                &client,
                key,
                &format!(
                    "namespace keys rotate --namespace {} ky_00000000000000000000000001 --idempotency-key {key}",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace keys revoke",
            slice9(
                &client,
                key,
                &format!(
                    "namespace keys revoke --namespace {} ky_00000000000000000000000001 --key-version 1 --reason \
                     operator_request --idempotency-key {key}",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace backups export",
            slice9(
                &client,
                key,
                &format!(
                    "namespace backups export --namespace {} ck_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace backups exports show",
            get(Command::BackupExportShow {
                namespace: namespace_text(),
                checkpoint: "ck_00000000000000000000000001".to_owned(),
                export: "xp_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "namespace backup-policies create",
            slice9(
                &client,
                key,
                &format!(
                    "namespace backup-policies create --namespace {} --file /b.json",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace backup-policies show",
            get(Command::BackupPolicyShow {
                namespace: namespace_text(),
                policy: "bp_00000000000000000000000001".to_owned(),
            }),
        ),
        ("namespace backup-policies verify", {
            let c = Command::BackupPolicyVerify {
                namespace: namespace_text(),
                policy: "bp_00000000000000000000000001".to_owned(),
                seq: 7,
                trust_anchor: format!("{}==", "A".repeat(122)),
            };
            let (method, path, if_match, body, _) = installation_request(&c).unwrap();
            client
                .route_head_tagged(
                    method,
                    &path,
                    if_match.as_deref(),
                    None,
                    body.as_ref().map(Vec::len),
                )
                .unwrap()
        }),
        // S2.19 slice C17: the on-demand backup, the tenant plugin installations and the node's installation list
        (
            "namespace backups create",
            slice9(
                &client,
                key,
                &format!(
                    "namespace backups create --namespace {} --policy bp_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace backups show",
            get(Command::BackupShow {
                namespace: namespace_text(),
                checkpoint: "ck_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "tenant plugin-installations create",
            slice9(
                &client,
                key,
                &format!(
                    "tenant plugin-installations create --tenant {} sha256:{} --hooks put.admit",
                    tenant_text(),
                    "0a".repeat(32)
                ),
            ),
        ),
        (
            "tenant plugin-installations list",
            get(Command::TenantInstallationList {
                tenant: tenant_text(),
            }),
        ),
        (
            "tenant plugin-installations show",
            get(Command::TenantInstallationShow {
                tenant: tenant_text(),
                installation: IN.to_owned(),
            }),
        ),
        // S2.19 tenant verbs: the installation enable and disable, the namespace create and a tenant user's S3 key
        // add and revoke
        (
            "tenant plugin-installations enable",
            slice9(
                &client,
                key,
                &format!(
                    "tenant plugin-installations enable --tenant {} {IN}",
                    tenant_text()
                ),
            ),
        ),
        (
            "tenant plugin-installations disable",
            slice9(
                &client,
                key,
                &format!(
                    "tenant plugin-installations disable --tenant {} {IN}",
                    tenant_text()
                ),
            ),
        ),
        (
            "namespace create",
            slice9(
                &client,
                key,
                &format!("namespace create --tenant {} photos-prod", tenant_text()),
            ),
        ),
        (
            "user s3-credentials create",
            slice9(
                &client,
                key,
                &format!(
                    "user s3-credentials create --tenant {} --user pr_00000000000000000000000002 --namespace {} \
                     --secret-out /s.out",
                    tenant_text(),
                    namespace_text()
                ),
            ),
        ),
        (
            "user s3-credentials revoke",
            slice9(
                &client,
                key,
                &format!(
                    "user s3-credentials revoke --tenant {} --user pr_00000000000000000000000002 --namespace {} \
                     cr_00000000000000000000000001",
                    tenant_text(),
                    namespace_text()
                ),
            ),
        ),
        (
            "plugins installations list",
            get(Command::InstallationList {
                page_size: None,
                cursor: None,
            }),
        ),
        ("trust show", get(Command::TrustShow)),
        // S2.19 slice 13: `get` is `show`'s read; `apply` reads, then writes as `trust update` does
        // (remote/declarative/trust.rs)
        ("trust get", get(Command::TrustShow)),
        ("trust apply", get(Command::TrustShow)),
        (
            "trust apply",
            client.trust_update_head(7, key, None, 2).unwrap(),
        ),
        (
            "trust update",
            client.trust_update_head(7, key, None, 2).unwrap(),
        ),
        // S2.19 slice C18: the tenant user's create, the namespace's key reads and the racks fast-session ticket
        (
            "user create",
            slice9(
                &client,
                key,
                &format!(
                    "user create --tenant {} --namespace {} --secret-out /s.out",
                    tenant_text(),
                    namespace_text()
                ),
            ),
        ),
        (
            "namespace keys list",
            get(Command::KeyList {
                namespace: namespace_text(),
            }),
        ),
        (
            "namespace keys show",
            get(Command::KeyShow {
                namespace: namespace_text(),
                key_id: "ky_00000000000000000000000001".to_owned(),
            }),
        ),
        ("racks sessions create", {
            let c = Command::RacksSessionCreate {
                namespace: namespace_text(),
                publisher: None,
                ticket_out: PathBuf::from("/t.out"),
            };
            let (method, path, if_match, body, _) = installation_request(&c).unwrap();
            client
                .route_head_tagged(
                    method,
                    &path,
                    if_match.as_deref(),
                    None,
                    body.as_ref().map(Vec::len),
                )
                .unwrap()
        }),
        // S2.19 slice C19: the tenant create, the namespace's restores and a binding field's option query
        ("tenant create", slice9(&client, key, "tenant create acme")),
        (
            "namespace restores create",
            slice9(
                &client,
                key,
                &format!(
                    "namespace restores create --namespace {} bp_00000000000000000000000001 --target-mode replace \
                     --trust-anchor {}==",
                    namespace_text(),
                    "A".repeat(122)
                ),
            ),
        ),
        (
            "namespace restores show",
            get(Command::RestoreShow {
                namespace: namespace_text(),
                restore: "rd_00000000000000000000000001".to_owned(),
            }),
        ),
        (
            "namespace restores abort",
            slice9(
                &client,
                key,
                &format!(
                    "namespace restores abort --namespace {} rd_00000000000000000000000001",
                    namespace_text()
                ),
            ),
        ),
        ("bucket plugin-bindings config options", {
            let c = Command::PluginBindingConfigOptions {
                namespace: namespace_text(),
                bucket_id: "bk_00000000000000000000000001".to_owned(),
                binding: "bd_00000000000000000000000001".to_owned(),
                field: "mode".to_owned(),
                search: None,
                cursor: None,
                page_size: None,
            };
            let (method, path, if_match, body, _) = installation_request(&c).unwrap();
            client
                .route_head_tagged(
                    method,
                    &path,
                    if_match.as_deref(),
                    None,
                    body.as_ref().map(Vec::len),
                )
                .unwrap()
        }),
        ("operations list", get(Command::OperationsList)),
        (
            "operations show",
            get(Command::OperationShow(OP.to_owned())),
        ),
    ];
    let mut built: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (cmd, req) in &sent {
        built.entry(cmd).or_default().insert(operation_of(req));
    }
    let mut listed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (cmd, op) in CLI_CALLS {
        listed.entry(cmd).or_default().insert(op);
    }
    assert_eq!(built, listed);
}

/// `trust update` (S1.6 S6-R26). ALLOW: the verb parses; it sends `PUT /v1/system/trust` with `If-Match: "<gen>"`,
/// the Idempotency-Key, the JSON Content-Type and the session token, then the policy file's exact bytes; `--output
/// json` prints the answer byte-equal. DENY: a non-decimal or out-of-range `--if-match`, an invalid key, a missing
/// option, an extra word or the options on another verb are usage errors, and an unreadable file exits 2 before any
/// connection.
#[test]
fn the_trust_update_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let key = "trust-update-key-0000001";
    let (f, m, k) = ("--file", "--if-match", "--idempotency-key");
    assert_eq!(
        parse(&["trust", "update", f, "/p.json", m, "7", k, key]),
        Ok(Command::TrustUpdate {
            file: PathBuf::from("/p.json"),
            if_match: 7,
            key: Some(key.to_owned()),
            retry: false,
            timestamp: None,
        })
    );
    // WP-D1-14: the key is optional (generated at run time), so USAGE brackets it
    assert!(USAGE.contains(
        "trust update --file <policy.json> --if-match <generation> [--idempotency-key <key>]"
    ));
    for bad in [
        &["trust", "update", f, "/p.json", m, "\"7\"", k, key][..],
        &["trust", "update", f, "/p.json", m, "+7", k, key],
        &["trust", "update", f, "/p.json", m, "-1", k, key],
        &[
            "trust",
            "update",
            f,
            "/p.json",
            m,
            "18446744073709551616",
            k,
            key,
        ],
        &["trust", "update", f, "/p.json", m, "7", k, "short"],
        &[
            "trust",
            "update",
            f,
            "/p.json",
            m,
            "7",
            k,
            "trust-update-key/0000001",
        ],
        &["trust", "update", m, "7", k, key],
        &["trust", "update", f, "/p.json", k, key],
        &["trust", "update", f, "/p.json", m, "7", k, key, "x"],
        &["trust", "show", f, "/p.json"],
        &["operations", "list", k, key],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let d = tmp("trustupdate");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    // bytes a re-encoding would change: spacing, member order, an escaped slash and no trailing newline
    let policy = br#"{ "generation" :8,"policy_class":"pre-release","p":"\/x"}"#.to_vec();
    let file = d.join("policy.json");
    std::fs::write(&file, &policy).unwrap();
    let answer = r#"{ "source" :"journal","generation":"8"}"#.to_owned();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    let reply = answer.clone();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        // the head, then exactly Content-Length body bytes
        while tls.read(&mut b).unwrap_or(0) != 0 {
            req.push(b[0]);
            if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(req.get(..at).unwrap()).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if req.len() >= at.saturating_add(4).saturating_add(len) {
                    break;
                }
            }
        }
        let _ = tx.send(req);
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\netag: \"8\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = Command::TrustUpdate {
        file: file.clone(),
        if_match: 7,
        key: Some(key.to_owned()),
        retry: false,
        timestamp: None,
    };
    r.output = Output::Json;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(&r, &mut out, &mut err),
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    assert_eq!(out, answer.as_bytes(), "json is the body unchanged");
    let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(req.get(..at.saturating_add(4)).unwrap()).unwrap();
    assert!(
        head.starts_with("PUT /v1/system/trust HTTP/1.1\r\n"),
        "{head}"
    );
    for line in [
        "If-Match: \"7\"".to_owned(),
        format!("Idempotency-Key: {key}"),
        "Content-Type: application/json".to_owned(),
        format!("Content-Length: {}", policy.len()),
        "Authorization: Bearer nvx1a_secretvalue".to_owned(),
    ] {
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{line}: {head}");
    }
    assert_eq!(
        req.get(at.saturating_add(4)..).unwrap(),
        &policy[..],
        "the file's exact bytes"
    );
    // DENY: an unreadable file is a usage error, nothing sent
    r.command = Command::TrustUpdate {
        file: d.join("absent.json"),
        if_match: 7,
        key: Some(key.to_owned()),
        retry: false,
        timestamp: None,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&r, &mut out, &mut err), 2);
    assert!(out.is_empty());
    let _ = std::fs::remove_dir_all(d);
}

/// `trust update --timestamp <file>` (F3 of #2150). ALLOW: the flag parses (in any position); the run sends the file's
/// exact bytes as unpadded base64url in `X-Nv-Stx-Trust-Timestamp`, beside the policy body, and a failure's replay line
/// names the timestamp. DENY: `--timestamp` on another verb is a usage error; a missing, non-regular or oversized
/// timestamp file exits 2 before any connection.
#[test]
fn the_trust_update_timestamp_flag() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let upd = ["trust", "update", "--file", "/p.json", "--if-match", "7"];
    assert_eq!(
        parse(&[&upd[..], &["--timestamp", "/t.dsse.json"]].concat()),
        Ok(Command::TrustUpdate {
            file: PathBuf::from("/p.json"),
            if_match: 7,
            key: None,
            retry: false,
            timestamp: Some(PathBuf::from("/t.dsse.json")),
        })
    );
    for bad in [
        &["trust", "show", "--timestamp", "/t"][..],
        &["operations", "list", "--timestamp", "/t"],
    ] {
        assert_eq!(
            parse(bad).unwrap_err(),
            "--timestamp belongs to `trust update` and `trust apply` only",
            "{bad:?}"
        );
    }
    assert!(USAGE.contains("[--timestamp <envelope.dsse.json>]"));
    assert!(
        replay_line("k", 7, true)
            .contains("--if-match 7 --timestamp <same envelope.dsse.json> --idempotency-key k)")
    );

    let d = tmp("trustupdate-ts");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let policy = br#"{"generation":8}"#.to_vec();
    let file = d.join("policy.json");
    std::fs::write(&file, &policy).unwrap();
    // bytes a re-encoding would change, ending in a newline
    let envelope = b"{ \"payloadType\":\"t\" ,\"payload\":\"\",\"signatures\":[]}\n".to_vec();
    let ts = d.join("ts.dsse.json");
    std::fs::write(&ts, &envelope).unwrap();
    let key = "trust-update-key-0000002";
    // DENY before any connection: no file, a directory, a file whose encoding exceeds the header bound
    let big = d.join("big.dsse.json");
    let raw_max = nv_stx_mgmt_api::trust::MAX_TRUST_TIMESTAMP_HEADER_BYTES / 4 * 3;
    std::fs::write(&big, vec![b'x'; raw_max + 1]).unwrap();
    assert!(read_trust_timestamp(&big).unwrap_err().contains("over"));
    std::fs::write(&big, vec![b'x'; raw_max]).unwrap();
    assert_eq!(
        read_trust_timestamp(&big).unwrap().len(),
        nv_stx_mgmt_api::trust::MAX_TRUST_TIMESTAMP_HEADER_BYTES
    );
    let mut r = remote(1, ca.clone());
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    for bad in [
        d.join("absent.dsse.json"),
        d.clone(),
        d.join("huge.dsse.json"),
    ] {
        if bad.ends_with("huge.dsse.json") {
            std::fs::write(&bad, vec![b'x'; raw_max + 1]).unwrap();
        }
        r.command = Command::TrustUpdate {
            file: file.clone(),
            if_match: 7,
            key: Some(key.to_owned()),
            retry: false,
            timestamp: Some(bad.clone()),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run(&r, &mut out, &mut err), 2, "{}", bad.display());
        assert!(out.is_empty());
    }
    // ALLOW: the header carries the envelope's exact bytes
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while tls.read(&mut b).unwrap_or(0) != 0 {
            req.push(b[0]);
            if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(req.get(..at).unwrap()).to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if req.len() >= at.saturating_add(4).saturating_add(len) {
                    break;
                }
            }
        }
        let _ = tx.send(req);
        let reply = "{}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\netag: \"8\"\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok2", "nvx1a_secretvalue\n", 0o600));
    r.command = Command::TrustUpdate {
        file,
        if_match: 7,
        key: Some(key.to_owned()),
        retry: false,
        timestamp: Some(ts),
    };
    r.output = Output::Json;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        run(&r, &mut out, &mut err),
        0,
        "{}",
        String::from_utf8_lossy(&err)
    );
    let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(req.get(..at.saturating_add(4)).unwrap()).unwrap();
    let line = format!(
        "\r\nX-Nv-Stx-Trust-Timestamp: {}\r\n",
        nv_stx_mgmt_api::recovery::b64url_encode(&envelope)
    );
    assert!(head.contains(&line), "{head}");
    assert_eq!(
        head.matches("X-Nv-Stx-Trust-Timestamp:").count(),
        1,
        "{head}"
    );
    assert_eq!(req.get(at.saturating_add(4)..).unwrap(), &policy[..]);
    let _ = std::fs::remove_dir_all(d);
}

/// Whether `k` has the shape of a generated key: `ik_`, 26 digits of the Crockford alphabet, the first `0`-`7`.
fn generated_shape(k: &str) -> bool {
    k.strip_prefix(idem::PREFIX).is_some_and(|d| {
        d.len() == 26
            && d.bytes().all(|b| idem::ALPHABET.contains(&b))
            && d.bytes().next().is_some_and(|b| (b'0'..=b'7').contains(&b))
    })
}

/// The generator (WP-D1-14, SEAM-17 §3.24.1): each key is `ik_` + 26 lowercase Crockford digits whose first digit is
/// `0`-`7` (2 zero pad bits), and passes the SEAM-20 §3.14 validator `nv_stx_mgmt_api::package::idempotency`.
#[test]
fn a_generated_key_has_the_ik_crockford_shape_and_passes_the_validator() {
    for _ in 0..64 {
        let k = idem::generate().unwrap();
        assert!(generated_shape(&k), "{k}");
        assert_eq!(k.len(), 29, "{k}");
        assert_eq!(nv_stx_mgmt_api::package::idempotency(&k), Ok(k.as_str()));
    }
}

/// Two generated keys differ (16 bytes from the OS CSPRNG each; a constant or reused source would repeat).
#[test]
fn two_generated_keys_differ() {
    let (a, b) = (idem::generate().unwrap(), idem::generate().unwrap());
    assert_ne!(a, b);
    let many: std::collections::BTreeSet<String> =
        (0..256).map(|_| idem::generate().unwrap()).collect();
    assert_eq!(many.len(), 256);
}

/// Known answers of the encoder over fixed bytes: all-zero, all-0xff and a lone low bit. Cross-checked against an
/// independent encoder, SEAM-02's `TypedId` text (`op_` + the same 26 digits), for every non-zero input.
#[test]
fn the_key_encoder_known_answers() {
    assert_eq!(idem::encode([0; 16]), format!("ik_{}", "0".repeat(26)));
    assert_eq!(idem::encode([0xff; 16]), format!("ik_7{}", "z".repeat(25)));
    let mut one = [0u8; 16];
    one[15] = 1;
    assert_eq!(idem::encode(one), format!("ik_{}1", "0".repeat(25)));
    let mut top = [0u8; 16];
    top[0] = 0x80;
    assert_eq!(idem::encode(top), format!("ik_4{}", "0".repeat(25)));
    let walk: [u8; 16] =
        core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(17).wrapping_add(3));
    for b in [[0xff; 16], one, top, walk] {
        let op = OperationId::from_bytes(b).unwrap().to_text();
        assert_eq!(
            idem::encode(b).strip_prefix("ik_"),
            op.strip_prefix("op_"),
            "{b:?}"
        );
    }
}

/// A failed random source makes no key (run_with then exits 1 with nothing sent).
#[test]
fn a_failed_random_source_makes_no_key() {
    let e = idem::generate_with(|_| Err(())).unwrap_err();
    assert!(e.contains("random source failed"), "{e}");
    assert_eq!(
        idem::generate_with(|b| {
            *b = [0xff; 16];
            Ok(())
        }),
        Ok(idem::encode([0xff; 16]))
    );
}

/// Parse (WP-D1-14). ALLOW: `trust update` without `--idempotency-key` is accepted, with no key yet. DENY: a supplied
/// key that fails the validator is still a usage error (exit 2 in main), and so is a missing `--file` or `--if-match`.
#[test]
fn trust_update_parses_without_a_key_and_still_refuses_a_bad_one() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["trust", "update", "--file", "/p.json", "--if-match", "7"]),
        Ok(Command::TrustUpdate {
            file: PathBuf::from("/p.json"),
            if_match: 7,
            key: None,
            retry: false,
            timestamp: None,
        })
    );
    let long = "k".repeat(129);
    for bad in [
        "short",
        "has space in it 0001",
        "trust-update-key/0000001",
        long.as_str(),
    ] {
        let e = parse(&[
            "trust",
            "update",
            "--file",
            "/p.json",
            "--if-match",
            "7",
            "--idempotency-key",
            bad,
        ])
        .unwrap_err();
        assert!(e.contains("not a valid Idempotency-Key"), "{bad}: {e}");
    }
    assert!(parse(&["trust", "update", "--if-match", "7"]).is_err());
    assert!(parse(&["trust", "update", "--file", "/p.json"]).is_err());
}

const INSTALL_DIGEST: &str =
    "sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";

/// `plugins install` (S1.7 PR-2). ALLOW: the verb parses with `--expected-generation` absent (0, the SEAM-17 owner
/// ruling) and given, with and without a key; without `--instance` it is the plugin form (S4.23 T2 P4), with no
/// instance at all. DENY: a malformed digest, an instance outside `HOSTABLE_PROVIDERS`, a non-canonical generation, an
/// invalid key, `--if-match` or `--file` on it, and `--instance` on another verb are usage errors.
#[test]
fn plugins_install_parses_and_refuses_bad_arguments() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let install = |generation: u64, key: Option<&str>| Command::Install {
        artifact: INSTALL_DIGEST.to_owned(),
        instance: Some("cp-023".to_owned()),
        expected_generation: generation,
        key: key.map(str::to_owned),
    };
    assert_eq!(
        parse(&["plugins", "install", INSTALL_DIGEST, "--instance", "cp-023"]),
        Ok(install(0, None))
    );
    // the plugin form: no --instance, the rest unchanged
    assert_eq!(
        parse(&[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--expected-generation",
            "2",
            "--idempotency-key",
            "ik_install_key_000003",
        ]),
        Ok(Command::Install {
            artifact: INSTALL_DIGEST.to_owned(),
            instance: None,
            expected_generation: 2,
            key: Some("ik_install_key_000003".to_owned()),
        })
    );
    assert_eq!(
        parse(&[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--expected-generation",
            "4",
            "--idempotency-key",
            "ik_install_key_000001",
        ]),
        Ok(install(4, Some("ik_install_key_000001")))
    );
    for bad in [
        &["plugins", "install", "sha256:XYZ", "--instance", "cp-023"][..],
        &["plugins", "install", INSTALL_DIGEST, "--instance", "cp-099"],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "../cp-023",
        ],
        &["plugins", "install", INSTALL_DIGEST, "--instance", ""],
        &["plugins", "install", INSTALL_DIGEST, "extra"],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--expected-generation",
            "01",
        ],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--expected-generation",
            "-1",
        ],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--idempotency-key",
            "short",
        ],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--if-match",
            "7",
        ],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
            "--file",
            "/p.json",
        ],
        &[
            "plugins",
            "install",
            INSTALL_DIGEST,
            "extra",
            "--instance",
            "cp-023",
        ],
        &["trust", "show", "--instance", "cp-023"],
        &["operations", "list", "--expected-generation", "0"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// `plugins install` builds the right request (S1.7 PR-2): `POST /v1/system/plugin-installations` with the session
/// token, the key it was given (or a generated `ik_…` one), the JSON Content-Type and exactly the v1 body, which the
/// server's own `InstallationCreate` reads and passes. The 202 exits 0 with the body on stdout; a refusal exits by its
/// kind and ends with the key line naming the replay.
#[test]
fn plugins_install_sends_the_v1_body_under_its_key() {
    use nv_stx_mgmt_api::installation::InstallationCreate;
    let accepted = r#"{"installation_id":"in_x"}"#;
    for (key, answer, tag) in [
        (
            Some("ik_install_key_000001"),
            (202, accepted.to_owned()),
            "inst-key",
        ),
        (None, (202, accepted.to_owned()), "inst-gen"),
        (
            Some("ik_install_key_000002"),
            (
                409,
                r#"{"type":"about:blank","title":"t","status":409,"detail_code":"DEP_GENERATION_CONFLICT"}"#
                    .to_owned(),
            ),
            "inst-409",
        ),
    ] {
        let d = tmp(tag);
        std::fs::create_dir_all(&d).unwrap();
        let (cfg, ca) = card(&d);
        let (port, rx) = serve_trust(cfg, vec![Some(answer.clone())]);
        let mut r = remote(port, ca);
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = Command::Install {
            artifact: INSTALL_DIGEST.to_owned(),
            instance: Some("cp-020".to_owned()),
            expected_generation: 3,
            key: key.map(str::to_owned),
        };
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let err = String::from_utf8(err).unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with("POST /v1/system/plugin-installations HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(lower.contains("authorization: bearer nvx1a_secretvalue"));
        assert!(lower.contains("content-type: application/json"));
        assert_eq!(operation_of(&text), "system.plugin_installations.create");
        let sent = idempotency_key_of(&req).unwrap();
        match key {
            Some(k) => assert_eq!(sent, k),
            None => assert!(generated_shape(&sent), "{sent}"),
        }
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "release": {"artifact_digest": INSTALL_DIGEST},
                "target_instance": "cp-020",
                "expected_generation": "3",
                "desired_state": "active",
            })
        );
        let parsed: InstallationCreate = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.check(), Ok(()));
        if answer.0 == 202 {
            assert_eq!((code, out.as_slice()), (0, accepted.as_bytes()), "{err}");
            assert!(key_lines(&err).is_empty(), "{err}");
        } else {
            assert_ne!(code, 0);
            assert_eq!(
                key_lines(&err),
                [install_replay_line(&sent, INSTALL_DIGEST, Some("cp-020"), 3).as_str()]
            );
        }
    }
}

/// The plugin form of `plugins install` (S4.23 T2 P4): without `--instance` the same route, key and Content-Type carry
/// a v1 body with no `target_instance` member at all (never an empty or `null` one), which the server's own
/// `InstallationCreate` reads with `target_instance: None` and passes; the agent's kind check decides. A refusal's key
/// line names the replay without `--instance`. PRESERVE: the provider form's body still names its instance.
#[test]
fn plugins_install_without_an_instance_sends_the_plugin_form() {
    use nv_stx_mgmt_api::installation::InstallationCreate;
    let accepted = r#"{"installation_id":"in_x"}"#;
    let refused =
        r#"{"type":"about:blank","title":"t","status":400,"detail_code":"ERR_VALIDATION_FAILED"}"#;
    for (answer, tag) in [
        ((202, accepted.to_owned()), "inst-plugin"),
        ((400, refused.to_owned()), "inst-plugin-400"),
    ] {
        let d = tmp(tag);
        std::fs::create_dir_all(&d).unwrap();
        let (cfg, ca) = card(&d);
        let (port, rx) = serve_trust(cfg, vec![Some(answer.clone())]);
        let mut r = remote(port, ca);
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = Command::Install {
            artifact: INSTALL_DIGEST.to_owned(),
            instance: None,
            expected_generation: 0,
            key: Some("ik_install_key_000004".to_owned()),
        };
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let err = String::from_utf8(err).unwrap();
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("POST /v1/system/plugin-installations HTTP/1.1\r\n"),
            "{head}"
        );
        assert_eq!(operation_of(&text), "system.plugin_installations.create");
        assert_eq!(
            idempotency_key_of(&req).as_deref(),
            Some("ik_install_key_000004")
        );
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "release": {"artifact_digest": INSTALL_DIGEST},
                "expected_generation": "0",
                "desired_state": "active",
            })
        );
        assert!(v.get("target_instance").is_none(), "{v}");
        let parsed: InstallationCreate = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.target_instance, None);
        assert_eq!(parsed.check(), Ok(()));
        if answer.0 == 202 {
            assert_eq!((code, out.as_slice()), (0, accepted.as_bytes()), "{err}");
        } else {
            assert_ne!(code, 0);
            let line = install_replay_line("ik_install_key_000004", INSTALL_DIGEST, None, 0);
            assert!(!line.contains("--instance"), "{line}");
            assert_eq!(key_lines(&err), [line.as_str()]);
        }
    }
    // PRESERVE: with an instance the body is the provider form, unchanged
    let v: serde_json::Value =
        serde_json::from_slice(&install_body(INSTALL_DIGEST, Some("cp-023"), 0).unwrap()).unwrap();
    assert_eq!(v["target_instance"], "cp-023");
}

/// Runs `command` once against a double answering `answer`: (exit code, stdout, stderr, the request bytes).
fn run_once(tag: &str, command: Command, answer: (u16, String)) -> (u8, String, String, Vec<u8>) {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let (port, rx) = serve_trust(cfg, vec![Some(answer)]);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = command;
    r.output = Output::Json;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let req = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let _ = std::fs::remove_dir_all(&d);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        req,
    )
}

/// `service-upgrades plan` (S2.2 task 7b). The verb parses with and without `--idempotency-key`; a malformed digest,
/// an invalid key and `--instance` on it are usage errors. It sends `POST /v1/system/service-upgrades` with the session
/// token, the key given (or a generated `ik_…` one), the JSON Content-Type and exactly the native-dependency body, which
/// the server's own strict `ServiceUpgradePlanRequest` reads. The 201 exits 0 with the body on stdout.
#[test]
fn service_upgrades_plan_sends_the_native_dependency_body_under_its_key() {
    use nv_stx_mgmt_api::service_upgrade::ServiceUpgradePlanRequest;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let plan = |key: Option<&str>| Command::ServiceUpgradePlan {
        artifact: INSTALL_DIGEST.to_owned(),
        kind: nv_stx_types::ArtifactKind::NativeDependency,
        key: key.map(str::to_owned),
    };
    assert_eq!(
        parse(&["service-upgrades", "plan", INSTALL_DIGEST]),
        Ok(plan(None))
    );
    assert_eq!(
        parse(&[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--idempotency-key",
            "ik_service_key_000001"
        ]),
        Ok(plan(Some("ik_service_key_000001")))
    );
    for bad in [
        &["service-upgrades", "plan", "sha256:XYZ"][..],
        &[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--idempotency-key",
            "short",
        ],
        &[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--instance",
            "cp-023",
        ],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let planned = r#"{"upgrade_id":"op_x","state":"planned"}"#;
    for (key, tag) in [(Some("ik_service_key_000001"), "su-key"), (None, "su-gen")] {
        let (code, out, err, req) = run_once(tag, plan(key), (201, planned.to_owned()));
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with("POST /v1/system/service-upgrades HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(lower.contains("authorization: bearer nvx1a_secretvalue"));
        assert!(lower.contains("content-type: application/json"));
        assert_eq!(operation_of(&text), "system.service_upgrades.create");
        let sent = idempotency_key_of(&req).unwrap();
        match key {
            Some(k) => assert_eq!(sent, k),
            None => assert!(generated_shape(&sent), "{sent}"),
        }
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "artifact_kind": "native-dependency",
                "staged_artifact_digest": INSTALL_DIGEST,
            })
        );
        let parsed: ServiceUpgradePlanRequest = serde_json::from_str(body).unwrap();
        assert_eq!(
            parsed.artifact_kind,
            nv_stx_types::ArtifactKind::NativeDependency
        );
        assert_eq!((code, out.as_str()), (0, planned), "{err}");
        assert!(key_lines(&err).is_empty(), "{err}");
    }
}

const CA_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SPKI_HEX: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// `console register` (WP-D1-16 task 1, `/nv-dev-core` step 4). DENY: an `http://` URL, a URL with userinfo, a
/// missing `--url` or `--ca-sha256`, a short or uppercase anchor hash, a duplicate group, an invalid key, an extra word
/// and the register options on another verb are all refused by the parser, so nothing reaches the node; a refusal
/// names the member and never echoes the refused value.
#[test]
fn console_register_refuses_a_bad_body_before_any_connection() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let ok = ["console", "register", "--url", "https://pdk.example:8443"];
    let ca = ["--ca-sha256", CA_HEX];
    assert!(parse(&[&ok[..], &ca[..]].concat()).is_ok());
    let upper = CA_HEX.to_ascii_uppercase();
    for (bad, member) in [
        (
            vec![
                "console",
                "register",
                "--url",
                "http://pdk.example",
                "--ca-sha256",
                CA_HEX,
            ],
            "console_url",
        ),
        (
            vec![
                "console",
                "register",
                "--url",
                "https://u@pdk.example",
                "--ca-sha256",
                CA_HEX,
            ],
            "console_url",
        ),
        (
            vec![
                "console",
                "register",
                "--url",
                "https://pdk.example",
                "--ca-sha256",
                "abcd",
            ],
            "expected_trust",
        ),
        (
            vec![
                "console",
                "register",
                "--url",
                "https://pdk.example",
                "--ca-sha256",
                upper.as_str(),
            ],
            "expected_trust",
        ),
        (
            [&ok[..], &ca[..], &["--spki-sha256", "00"][..]].concat(),
            "expected_trust",
        ),
        (
            [&ok[..], &ca[..], &["--groups", "observe,observe"][..]].concat(),
            "requested_groups",
        ),
        (
            [&ok[..], &ca[..], &["--groups", "observe,,dev"][..]].concat(),
            "requested_groups",
        ),
    ] {
        let e = parse(&bad).unwrap_err();
        assert!(e.contains(member), "{bad:?}: {e}");
        assert!(
            !e.contains("http://") && !e.contains("abcd") && !e.contains("u@"),
            "{e}"
        );
    }
    for bad in [
        vec!["console", "register", "--url", "https://pdk.example"],
        vec!["console", "register", "--ca-sha256", CA_HEX],
        [&ok[..], &ca[..], &["--idempotency-key", "short"][..]].concat(),
        [&ok[..], &ca[..], &["extra"][..]].concat(),
        [&ok[..], &ca[..], &["--if-match", "7"][..]].concat(),
        vec!["trust", "show", "--url", "https://pdk.example"],
        vec!["console", "bindings", "show", CB, "--ca-sha256", CA_HEX],
        vec![
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--groups",
            "dev",
        ],
    ] {
        assert!(parse(&bad).is_err(), "{bad:?}");
    }
}

/// `console register` (WP-D1-16 task 1). ALLOW: the verb parses with every option; it sends `POST
/// /v1/system/console-bindings` with the session token, the key given (or a generated `ik_…` one), the JSON
/// Content-Type and exactly the body the node's own strict `RegisterConsoleRequest` reads and validates. The 202 exits
/// 0 with the view on stdout. DENY: a 403 problem (a session without node.admin) exits non-zero and ends with the key
/// line naming the replay.
#[test]
fn console_register_sends_the_checked_body_under_its_key() {
    use nv_stx_mgmt_api::console::RegisterConsoleRequest as Req;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let body = Req {
        console_url: "https://pdk.example:8443".to_owned(),
        expected_trust: nv_stx_mgmt_api::console::ExpectedTrust {
            ca_sha256: Some(CA_HEX.to_owned()),
            spki_sha256: Some(SPKI_HEX.to_owned()),
        },
        requested_groups: Some(vec!["observe".to_owned(), "dev".to_owned()]),
        channel_enabled: None,
    };
    let register = |key: Option<&str>| Command::ConsoleRegister {
        body: body.clone(),
        key: key.map(str::to_owned),
    };
    assert_eq!(
        parse(&[
            "console",
            "register",
            "--url",
            "https://pdk.example:8443",
            "--ca-sha256",
            CA_HEX,
            "--spki-sha256",
            SPKI_HEX,
            "--groups",
            "observe,dev",
            "--idempotency-key",
            "ik_register_key_000001",
        ]),
        Ok(register(Some("ik_register_key_000001")))
    );
    // the card's 202 reaches stdout as the card wrote it, its request nonce digest included (SEAM-23 §3.4.3)
    let accepted = r#"{"binding_id":"cb_x","user_code":"ABCD-EFGH","fingerprint":"nvfp1:x","request_nonce_sha256":"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"}"#;
    let forbidden =
        r#"{"type":"about:blank","title":"t","status":403,"detail_code":"MGT_FORBIDDEN"}"#;
    for (key, answer, tag) in [
        (Some("ik_register_key_000001"), (202, accepted), "creg-key"),
        (None, (202, accepted), "creg-gen"),
        (Some("ik_register_key_000002"), (403, forbidden), "creg-403"),
    ] {
        let (code, out, err, req) = run_once(tag, register(key), (answer.0, answer.1.to_owned()));
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, sent_body) = text.split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with("POST /v1/system/console-bindings HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(lower.contains("authorization: bearer nvx1a_secretvalue"));
        assert!(lower.contains("content-type: application/json"));
        assert!(lower.contains(&format!("content-length: {}", sent_body.len())));
        assert_eq!(operation_of(&text), "system.console_bindings.create");
        let sent = idempotency_key_of(&req).unwrap();
        match key {
            Some(k) => assert_eq!(sent, k),
            None => assert!(generated_shape(&sent), "{sent}"),
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(sent_body).unwrap(),
            serde_json::json!({
                "console_url": "https://pdk.example:8443",
                "expected_trust": {"ca_sha256": CA_HEX, "spki_sha256": SPKI_HEX},
                "requested_groups": ["observe", "dev"],
            })
        );
        let parsed: Req = serde_json::from_str(sent_body).unwrap();
        let valid = parsed.validate().unwrap();
        assert_eq!(valid.console_identity, "pdk.example");
        if answer.0 == 202 {
            assert_eq!((code, out.as_str()), (0, accepted), "{err}");
            assert!(key_lines(&err).is_empty(), "{err}");
        } else {
            assert_ne!(code, 0);
            assert!(!out.contains("cb_"), "{out}");
            assert_eq!(
                key_lines(&err),
                [console_register_replay_line(&sent, &body).as_str()]
            );
        }
    }
}

/// `service-upgrades start` (S2.2 task 7b). The verb parses with and without `--idempotency-key`; a malformed upgrade
/// ID is a usage error. It sends `POST /v1/system/service-upgrades/{upgrade_id}/start` with the session token, the key
/// and no body. The 202 exits 0 with the body on stdout; a refusal exits non-zero and ends with the key line naming the
/// replay.
#[test]
fn service_upgrades_start_sends_no_body_under_its_key() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let start = |key: Option<&str>| Command::ServiceUpgradeStart {
        upgrade_id: OP.to_owned(),
        key: key.map(str::to_owned),
    };
    assert_eq!(parse(&["service-upgrades", "start", OP]), Ok(start(None)));
    assert_eq!(
        parse(&[
            "service-upgrades",
            "start",
            OP,
            "--idempotency-key",
            "ik_service_key_000002"
        ]),
        Ok(start(Some("ik_service_key_000002")))
    );
    assert!(parse(&["service-upgrades", "start", "op_X/../x"]).is_err());
    let started = r#"{"upgrade_id":"op_x","state":"installing"}"#;
    let refused = r#"{"type":"about:blank","title":"t","status":409,"detail_code":"ERR_FAILED_PREREQUISITE"}"#;
    for (key, answer, tag) in [
        (Some("ik_service_key_000002"), (202, started), "su-start"),
        (None, (409, refused), "su-start-409"),
    ] {
        let (code, out, err, req) = run_once(tag, start(key), (answer.0, answer.1.to_owned()));
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with(&format!(
                "POST /v1/system/service-upgrades/{OP}/start HTTP/1.1\r\n"
            )),
            "{head}"
        );
        assert!(lower.contains("authorization: bearer nvx1a_secretvalue"));
        assert!(lower.contains("content-length: 0"));
        assert!(body.is_empty(), "{body}");
        assert_eq!(operation_of(&text), "system.service_upgrades.start");
        let sent = idempotency_key_of(&req).unwrap();
        match key {
            Some(k) => assert_eq!(sent, k),
            None => assert!(generated_shape(&sent), "{sent}"),
        }
        if answer.0 == 202 {
            assert_eq!((code, out.as_str()), (0, started), "{err}");
            assert!(key_lines(&err).is_empty(), "{err}");
        } else {
            assert_ne!(code, 0);
            assert_eq!(
                key_lines(&err),
                [format!(
                    "idempotency key: {sent} (replay: nv-stxctl ... service-upgrades start {OP} --idempotency-key {sent})"
                )
                .as_str()]
            );
        }
    }
}

/// `service-upgrades plan --kind` (the storage role's admission by nv-stxctl). ALLOW: `--kind data-service` sends
/// exactly `{"artifact_kind":"data-service","staged_artifact_digest":…}` under its key, read by the server's strict
/// `ServiceUpgradePlanRequest`, and its replay line names the kind; `--kind native-dependency` and no `--kind` are the
/// same command, whose body is the native-dependency one. DENY, each a usage error before any connection: every other
/// kind (core, plugin, provider, kms-service, a wrong case, empty), `--kind` twice, and `--kind` on another verb.
#[test]
fn service_upgrades_plan_kind_data_service_sends_its_body_and_a_bad_kind_is_refused() {
    use nv_stx_mgmt_api::service_upgrade::ServiceUpgradePlanRequest;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let plan = |kind: ArtifactKind, key: Option<&str>| Command::ServiceUpgradePlan {
        artifact: INSTALL_DIGEST.to_owned(),
        kind,
        key: key.map(str::to_owned),
    };
    let ds = [
        "service-upgrades",
        "plan",
        INSTALL_DIGEST,
        "--kind",
        "data-service",
    ];
    assert_eq!(parse(&ds), Ok(plan(ArtifactKind::DataService, None)));
    assert_eq!(
        parse(&[
            "--kind",
            "data-service",
            "service-upgrades",
            "plan",
            INSTALL_DIGEST
        ]),
        Ok(plan(ArtifactKind::DataService, None))
    );
    let native = Ok(plan(ArtifactKind::NativeDependency, None));
    assert_eq!(parse(&["service-upgrades", "plan", INSTALL_DIGEST]), native);
    assert_eq!(
        parse(&[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--kind",
            "native-dependency"
        ]),
        native
    );
    for bad in [
        "core",
        "plugin",
        "provider",
        "kms-service",
        "management-service",
        "profile",
        "Data-Service",
        "data_service",
        "x",
    ] {
        let e = parse(&["service-upgrades", "plan", INSTALL_DIGEST, "--kind", bad]).unwrap_err();
        assert!(
            e.contains("native-dependency or data-service"),
            "{bad}: {e}"
        );
    }
    for bad in [
        &["service-upgrades", "plan", INSTALL_DIGEST, "--kind"][..],
        &["service-upgrades", "plan", INSTALL_DIGEST, "--kind", ""],
        &[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--kind=data-service",
        ],
        &[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--kind",
            "data-service",
            "--kind",
            "data-service",
        ],
        &["service-upgrades", "start", OP, "--kind", "data-service"],
        &["upgrades", "show", OP, "--kind", "data-service"],
        &["health", "show", "--kind", "data-service"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let planned = r#"{"upgrade_id":"op_x","state":"planned"}"#;
    let key = "ik_service_key_000003";
    let (code, out, err, req) = run_once(
        "su-ds",
        plan(ArtifactKind::DataService, Some(key)),
        (201, planned.to_owned()),
    );
    let text = String::from_utf8(req.clone()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("POST /v1/system/service-upgrades HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer nvx1a_secretvalue")
    );
    assert_eq!(operation_of(&text), "system.service_upgrades.create");
    assert_eq!(idempotency_key_of(&req).unwrap(), key);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"artifact_kind": "data-service", "staged_artifact_digest": INSTALL_DIGEST})
    );
    let parsed: ServiceUpgradePlanRequest = serde_json::from_str(body).unwrap();
    assert_eq!(parsed.artifact_kind, ArtifactKind::DataService);
    assert_eq!((code, out.as_str()), (0, planned), "{err}");

    // a refusal's replay line sends the same body again: it names the kind
    let refused = r#"{"type":"about:blank","title":"t","status":409,"detail_code":"ERR_FAILED_PREREQUISITE"}"#;
    let (code, _, err, _) = run_once(
        "su-ds-409",
        plan(ArtifactKind::DataService, Some(key)),
        (409, refused.to_owned()),
    );
    assert_ne!(code, 0);
    assert_eq!(
        key_lines(&err),
        [format!(
            "idempotency key: {key} (replay: nv-stxctl ... service-upgrades plan {INSTALL_DIGEST} --kind data-service \
             --idempotency-key {key})"
        )
        .as_str()]
    );
}

/// `service-upgrades start --wait [--wait-timeout-s <s>]` grammar. ALLOW: the bare flag (600 s) and
/// `--wait-timeout-s <n>` for n in 1..=3600 with it, anywhere on the line; without `--wait` the start is the single
/// POST (`wait` is `None`). DENY, each a usage error: `--wait-timeout-s` without `--wait` or on another verb, 0, 3601,
/// a non-number, `+5`, an attached value, `--wait=<s>` (`operations show`'s form) and `--wait` twice.
#[test]
fn service_upgrades_start_wait_grammar() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat());
    let start = Command::ServiceUpgradeStart {
        upgrade_id: OP.to_owned(),
        key: None,
    };
    for (argv, want) in [
        (&["service-upgrades", "start", OP, "--wait"][..], 600),
        (&["--wait", "service-upgrades", "start", OP], 600),
        (
            &[
                "service-upgrades",
                "start",
                OP,
                "--wait",
                "--wait-timeout-s",
                "30",
            ],
            30,
        ),
        (
            &[
                "service-upgrades",
                "--wait-timeout-s",
                "1",
                "start",
                OP,
                "--wait",
            ],
            1,
        ),
        (
            &[
                "service-upgrades",
                "start",
                OP,
                "--wait",
                "--wait-timeout-s",
                "3600",
            ],
            3600,
        ),
    ] {
        let r = parse(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        assert_eq!(r.command, start, "{argv:?}");
        assert_eq!(r.wait, Some(Duration::from_secs(want)), "{argv:?}");
    }
    assert_eq!(
        SERVICE_UPGRADE_WAIT_DEFAULT,
        Duration::from_secs(600),
        "the brief's default"
    );
    assert_eq!(
        parse(&["service-upgrades", "start", OP]).unwrap().wait,
        None
    );
    for bad in [
        &["service-upgrades", "start", OP, "--wait-timeout-s", "30"][..],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s",
            "0",
        ],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s",
            "3601",
        ],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s",
            "x",
        ],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s",
            "+5",
        ],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s=30",
        ],
        &[
            "service-upgrades",
            "start",
            OP,
            "--wait",
            "--wait-timeout-s",
        ],
        &["service-upgrades", "start", OP, "--wait=30"],
        &["service-upgrades", "start", OP, "--wait", "--wait"],
        &[
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--wait",
            "--wait-timeout-s",
            "30",
        ],
        &["service-upgrades", "plan", INSTALL_DIGEST, "--wait"],
        &["operations", "show", OP, "--wait", "--wait-timeout-s", "30"],
        &["upgrades", "start", OP, "--wait"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains(
        "service-upgrades start <upgrade_id> [--wait] [--wait-timeout-s <s>] [--idempotency-key <key>]"
    ));
    assert!(USAGE.contains(
        "service-upgrades plan <sha256:…> [--kind native-dependency|data-service] [--idempotency-key <key>]"
    ));
}

/// A `ServiceUpgradeView` (the route's wire form) of `kind` in `state`, with `more` (`"k": v` members) merged in.
fn su_view(state: &str, kind: &str, more: serde_json::Value) -> String {
    let mut v = serde_json::json!({
        "id": OP,
        "kind": "service_upgrade",
        "parents": [{"kind": "node", "id": "nd_00000000000000000000000001"}],
        "authority_scope": "node",
        "authority_id": "nd_00000000000000000000000001",
        "revision": "2",
        "lifecycle_state": state,
        "created_at": "2026-11-17T00:00:00.000Z",
        "updated_at": "2026-11-17T00:00:01.000Z",
        "links": [{"rel": "self", "href": format!("/v1/system/service-upgrades/{OP}")}],
        "permitted_actions": [],
        "upgrade_id": OP,
        "request": {"artifact_kind": kind, "staged_artifact_digest": INSTALL_DIGEST},
        "state": state,
        "release": {"name": "nv-stx-storage", "release_id": "r1", "artifact_digest": INSTALL_DIGEST},
        "signature_status": "verified",
        "provenance_status": "verified",
    });
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    v.to_string()
}

/// The request line of the start and of each view read.
fn su_lines(gets: usize) -> Vec<String> {
    let mut v = vec![format!(
        "POST /v1/system/service-upgrades/{OP}/start HTTP/1.1"
    )];
    v.extend(std::iter::repeat_n(
        format!("GET /v1/system/service-upgrades/{OP} HTTP/1.1"),
        gets,
    ));
    v
}

/// `service-upgrades start --wait` against a fake node (storage admission by nv-stxctl). ALLOW: started (`installing`)
/// then `activated` (data-service) exits 0 and names both states once, stdout the activated view; a native-dependency's
/// `installed` exits 0 the same way; a GET answered 503 once, then `activated`, still exits 0 (the failure named once,
/// never a second start). DENY: `installing` then `failed` exits by the failure's kind (`DEP_HELPER_REFUSED`,
/// `permission_denied`: 4) and names its code and detail; still `installing` at the limit exits 17 and says the upgrade
/// continues on the node; an answer that is not this upgrade's valid view (activated for a native-dependency, SEAM-19
/// INV-DEP-21) exits 1. In every case exactly one start POST is sent, first.
#[test]
fn service_upgrades_start_wait_follows_the_upgrade_to_its_end() {
    let start = Command::ServiceUpgradeStart {
        upgrade_id: OP.to_owned(),
        key: Some("ik_service_key_000004".to_owned()),
    };
    let ds = "data-service";
    let installing = su_view("installing", ds, serde_json::json!({}));
    let activated = su_view("activated", ds, serde_json::json!({}));
    let limit = Some(Duration::from_secs(10));
    let one_start = |lines: &[String]| {
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("POST ")).count(),
            1,
            "{lines:?}"
        );
        assert_eq!(lines[0], su_lines(0)[0], "{lines:?}");
    };

    // started → activated
    let (code, out, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        limit,
        FAST,
        vec![(202, installing.clone()), (200, activated.clone())],
        "su-wait-ok",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(lines, su_lines(1));
    assert_eq!(out, activated.clone().into_bytes());
    for s in ["installing", "activated"] {
        assert_eq!(
            count_lines(&err, &format!("service upgrade {OP}: {s}")),
            1,
            "{err}"
        );
    }

    // a native-dependency's end is installed
    let nd = "native-dependency";
    let installed = su_view(
        "installed",
        nd,
        serde_json::json!({"installed_path": "/var/lib/nv-stx/releases/native-deps/nv-stx-storage/r1"}),
    );
    let (code, out, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        limit,
        FAST,
        vec![
            (202, su_view("installing", nd, serde_json::json!({}))),
            (200, su_view("installing", nd, serde_json::json!({}))),
            (200, installed.clone()),
        ],
        "su-wait-nd",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(lines, su_lines(2));
    assert_eq!(out, installed.into_bytes());
    assert_eq!(
        count_lines(&err, &format!("service upgrade {OP}: installing")),
        1
    );

    // a GET error once (a node restart mid-admission), then activated
    let unavailable =
        r#"{"type":"about:blank","title":"t","status":503,"code":"dependency_unavailable"}"#;
    let (code, out, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        limit,
        FAST,
        vec![
            (202, installing.clone()),
            (503, unavailable.to_owned()),
            (200, activated.clone()),
        ],
        "su-wait-retry",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(lines, su_lines(2));
    one_start(&lines);
    assert_eq!(out, activated.clone().into_bytes());
    assert_eq!(
        count_lines(
            &err,
            &format!("service upgrade {OP}: GET failed (HTTP 503); retrying until the limit")
        ),
        1,
        "{err}"
    );

    // started → failed
    let failure = serde_json::json!({
        "type": "urn:nv-stx:problem:permission_denied", "title": "Permission denied", "status": 403,
        "code": "permission_denied", "detail_code": "DEP_HELPER_REFUSED",
        "detail": "The root helper refused the request or the card's state.",
        "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "no"}, "effect": "none"
    });
    let failed = su_view("failed", ds, serde_json::json!({"failure": failure}));
    let (code, out, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        limit,
        FAST,
        vec![(202, installing.clone()), (200, failed.clone())],
        "su-wait-failed",
    );
    assert_eq!(code, 4, "{err}");
    assert_eq!(lines, su_lines(1));
    assert_eq!(out, failed.into_bytes());
    assert_eq!(
        count_lines(
            &err,
            &format!(
                "service upgrade {OP}: failed: DEP_HELPER_REFUSED: The root helper refused the request or the card's \
                 state."
            )
        ),
        1,
        "{err}"
    );

    // never activated within the limit: 17, and the upgrade is said to continue
    let (code, out, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        Some(Duration::from_millis(150)),
        FAST,
        std::iter::once((202, installing.clone()))
            .chain(std::iter::repeat_n((200, installing.clone()), 400))
            .collect(),
        "su-wait-timeout",
    );
    assert_eq!(code, EXIT_ACCEPTED, "{err}");
    assert_eq!(code, 17);
    one_start(&lines);
    assert!(lines.len() >= 2, "{lines:?}");
    assert!(lines[1..].iter().all(|l| *l == su_lines(1)[1]), "{lines:?}");
    assert_eq!(out, installing.clone().into_bytes());
    assert_eq!(
        count_lines(&err, &format!("service upgrade {OP}: installing")),
        1
    );
    assert!(
        err.lines().any(|l| l.starts_with(&format!(
            "service upgrade {OP}: still installing after 0 s; the upgrade continues on the node"
        ))),
        "{err}"
    );

    // an answer that breaks the view's rules is not followed
    let (code, _, lines, err) = run_seq_waiting(
        start.clone(),
        Output::Json,
        limit,
        FAST,
        vec![
            (202, installing.clone()),
            (200, su_view("activated", nd, serde_json::json!({}))),
        ],
        "su-wait-bad-view",
    );
    assert_eq!(code, EXIT_INTERNAL, "{err}");
    assert_eq!(lines, su_lines(1));

    // a refused start is not followed: one POST, its problem's exit
    let refused = r#"{"type":"about:blank","title":"t","status":409,"code":"failed_precondition","detail_code":"ERR_FAILED_PREREQUISITE"}"#;
    let (code, _, lines, err) = run_seq_waiting(
        start,
        Output::Json,
        limit,
        FAST,
        vec![(409, refused.to_owned()), (200, activated)],
        "su-wait-refused",
    );
    assert_ne!(code, 0, "{err}");
    assert_eq!(lines, su_lines(0));
}

/// `upgrades plan`, `upgrades start` and `upgrades show` (S2.3 G9). DENY: a missing expected value, a non-decimal one,
/// a zero drain deadline, a malformed digest, the plan's options on another verb and a malformed upgrade ID are usage
/// errors, nothing sent. ALLOW: the plan sends `POST /v1/system/upgrades` with the session token, the key and a body the
/// server's strict `UpgradePlanRequest` reads and validates (drain `not_required`, or `required` with the deadline); a
/// refusal ends with the key line naming the whole replay. The start sends `POST /v1/system/upgrades/{id}/start` with no
/// body; show is `GET /v1/system/upgrades/{id}`.
#[test]
fn upgrades_plan_start_and_show_call_the_core_upgrade_routes() {
    use nv_stx_mgmt_api::upgrade::{DrainPolicy, UpgradePlanRequest};
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let expect = [
        "--expected-core-generation",
        "3",
        "--expected-config-generation",
        "0",
        "--expected-development-epoch",
        "2",
    ];
    let plan = |drain: Option<u32>, key: Option<&str>| Command::CoreUpgradePlan {
        artifact: INSTALL_DIGEST.to_owned(),
        expected_core_generation: 3,
        expected_config_generation: 0,
        expected_development_epoch: 2,
        drain_deadline: drain,
        key: key.map(str::to_owned),
    };
    let words = |extra: &[&'static str]| -> Vec<&'static str> {
        [
            &["upgrades", "plan", INSTALL_DIGEST][..],
            &expect[..],
            extra,
        ]
        .concat()
    };
    assert_eq!(parse(&words(&[])), Ok(plan(None, None)));
    assert_eq!(
        parse(&words(&[
            "--drain-deadline",
            "30",
            "--idempotency-key",
            "ik_core_upgrade_0001"
        ])),
        Ok(plan(Some(30), Some("ik_core_upgrade_0001")))
    );
    assert_eq!(
        parse(&["upgrades", "start", OP]),
        Ok(Command::CoreUpgradeStart {
            upgrade_id: OP.to_owned(),
            key: None
        })
    );
    assert_eq!(
        parse(&["upgrades", "show", OP]),
        Ok(Command::CoreUpgradeShow(OP.to_owned()))
    );
    assert_eq!(
        get_target(&Command::CoreUpgradeShow(OP.to_owned())),
        Some(format!("/v1/system/upgrades/{OP}"))
    );
    // DENY: usage errors
    for bad in [
        vec!["upgrades", "plan", INSTALL_DIGEST],
        vec![
            "upgrades",
            "plan",
            INSTALL_DIGEST,
            "--expected-core-generation",
            "3",
            "--expected-config-generation",
            "0",
        ],
        [&["upgrades", "plan", "sha256:XYZ"][..], &expect[..]].concat(),
        words(&["--drain-deadline", "0"]),
        [
            &[
                "upgrades",
                "plan",
                INSTALL_DIGEST,
                "--expected-core-generation",
                "x",
            ][..],
            &expect[2..],
        ]
        .concat(),
        vec!["upgrades", "start", OP, "--drain-deadline", "5"],
        vec![
            "service-upgrades",
            "plan",
            INSTALL_DIGEST,
            "--expected-core-generation",
            "3",
        ],
        vec!["upgrades", "start", "op_bad"],
        vec!["upgrades", "show", "op_bad"],
    ] {
        assert!(parse(&bad).is_err(), "{bad:?}");
    }
    // ALLOW: the plan's request, read back with the server's own strict type
    let planned = r#"{"upgrade_id":"op_x","state":"planned"}"#;
    for (drain, key, tag) in [
        (None, Some("ik_core_upgrade_0001"), "cu-key"),
        (Some(30), None, "cu-gen"),
    ] {
        let (code, out, err, req) = run_once(tag, plan(drain, key), (201, planned.to_owned()));
        let text = String::from_utf8(req.clone()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let lower = head.to_ascii_lowercase();
        assert!(
            head.starts_with("POST /v1/system/upgrades HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(lower.contains("authorization: bearer nvx1a_secretvalue"));
        assert!(lower.contains("content-type: application/json"));
        assert_eq!(operation_of(&text), "system.upgrades.create");
        let sent = idempotency_key_of(&req).unwrap();
        match key {
            Some(k) => assert_eq!(sent, k),
            None => assert!(generated_shape(&sent), "{sent}"),
        }
        let parsed: UpgradePlanRequest = serde_json::from_str(body).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.artifact_kind, nv_stx_types::ArtifactKind::Core);
        assert_eq!(parsed.staged_artifact_digest.to_string(), INSTALL_DIGEST);
        assert_eq!(parsed.expected_core_generation, 3);
        assert_eq!(parsed.expected_config_generation.get(), 0);
        assert_eq!(
            parsed.drain,
            match drain {
                Some(deadline_s) => DrainPolicy::Required { deadline_s },
                None => DrainPolicy::NotRequired {},
            }
        );
        assert_eq!((code, out.as_str()), (0, planned), "{err}");
        assert!(key_lines(&err).is_empty(), "{err}");
    }
    // a refusal names the replay, every expected value included
    let (code, _out, err, req) = run_once(
        "cu-refused",
        plan(Some(30), None),
        (409, r#"{"code":"revision_conflict"}"#.to_owned()),
    );
    let sent = idempotency_key_of(&req).unwrap();
    assert_ne!(code, 0);
    assert_eq!(
        key_lines(&err),
        [format!(
            "idempotency key: {sent} (replay: nv-stxctl ... upgrades plan {INSTALL_DIGEST} --expected-core-generation 3 \
             --expected-config-generation 0 --expected-development-epoch 2 --drain-deadline 30 --idempotency-key {sent})"
        )
        .as_str()]
    );
    // ALLOW: the start, no body
    let (code, _out, err, req) = run_once(
        "cu-start",
        Command::CoreUpgradeStart {
            upgrade_id: OP.to_owned(),
            key: Some("ik_core_upgrade_0002".to_owned()),
        },
        (202, r#"{"state":"started"}"#.to_owned()),
    );
    let text = String::from_utf8(req.clone()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with(&format!("POST /v1/system/upgrades/{OP}/start HTTP/1.1\r\n")),
        "{head}"
    );
    assert!(body.is_empty(), "{body}");
    assert_eq!(operation_of(&text), "system.upgrades.start");
    assert_eq!(idempotency_key_of(&req).unwrap(), "ik_core_upgrade_0002");
    assert_eq!(code, 0, "{err}");
}

/// Serves one `trust update` connection per answer, in order: each reads the head and its `Content-Length` body,
/// hands the request bytes over, then answers `(status, body)`, or with `None` drops the connection without a byte of
/// answer.
pub(crate) fn serve_trust(
    cfg: Arc<ServerConfig>,
    answers: Vec<Option<(u16, String)>>,
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((tcp, _)) = l.accept() else { return };
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while tls.read(&mut b).unwrap_or(0) != 0 {
                req.push(b[0]);
                if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(req.get(..at).unwrap()).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if req.len() >= at.saturating_add(4).saturating_add(len) {
                        break;
                    }
                }
            }
            let _ = tx.send(req);
            let Some((status, body)) = answer else {
                // the request was read in full; the answer is lost
                drop(tls);
                continue;
            };
            let kind = if status < 300 {
                "application/json"
            } else {
                "application/problem+json"
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx)
}

/// One run of the account verb `command` against [`serve_trust`] answering `answer`: exit, stderr and the requests.
fn run_account(
    command: Command,
    answer: Option<(u16, String)>,
    tag: &str,
) -> (u8, String, Vec<Vec<u8>>) {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let (port, rx) = serve_trust(cfg, vec![answer]);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = match command {
        Command::AccountCreate {
            login, roles, key, ..
        } => Command::AccountCreate {
            login,
            roles,
            password: crate::remote::login::PasswordSource::File(token_file(
                &d,
                "pw",
                "correct horse battery staple\n",
                0o600,
            )),
            key,
        },
        c => c,
    };
    r.output = Output::Json;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let mut requests = Vec::new();
    while let Ok(q) = rx.recv_timeout(Duration::from_millis(500)) {
        requests.push(q);
    }
    let _ = std::fs::remove_dir_all(d);
    (code, String::from_utf8(err).unwrap(), requests)
}

fn account_create(key: Option<&str>) -> Command {
    Command::AccountCreate {
        login: "ro".to_owned(),
        roles: vec!["node.read-only".to_owned(), "node.operator".to_owned()],
        password: crate::remote::login::PasswordSource::File(PathBuf::new()),
        key: key.map(str::to_owned),
    }
}

/// ALLOW (WP-D1-14 task 3): `accounts disable` without `--idempotency-key` sends a generated key that passes the
/// validator, and a 2xx exits 0 with no key line on stderr.
#[test]
fn accounts_disable_sends_a_generated_key_and_a_2xx_prints_no_key_line() {
    let cmd = Command::AccountDisable {
        principal: "pr_00000000000000000000000017".to_owned(),
        key: None,
    };
    let (code, err, reqs) = run_account(cmd, Some((200, "{}".to_owned())), "acctgen");
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    let k = idempotency_key_of(&reqs[0]).expect("an Idempotency-Key");
    assert!(generated_shape(&k), "{k}");
    assert!(key_lines(&err).is_empty(), "{err}");
}

/// The caller's `--idempotency-key` is sent unchanged (never replaced by a generated one).
#[test]
fn accounts_create_sends_the_callers_key() {
    let key = "ik_accounts000000000000001";
    let (code, err, reqs) = run_account(
        account_create(Some(key)),
        Some((201, "{}".to_owned())),
        "acctown",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(idempotency_key_of(&reqs[0]).as_deref(), Some(key));
}

/// DENY (SEAM-20 §3.26): a refused `accounts create` with a generated key exits non-zero and ends with the key it
/// sent and the command that replays it; the line never echoes the password or the password file's path.
#[test]
fn a_refused_accounts_create_names_its_generated_key_and_replay() {
    let problem = r#"{"type":"about:blank","title":"x","status":500,"code":"MGT_INTERNAL"}"#;
    let (code, err, reqs) = run_account(
        account_create(None),
        Some((500, problem.to_owned())),
        "acctfail",
    );
    assert_ne!(code, 0, "{err}");
    let k = idempotency_key_of(&reqs[0]).expect("an Idempotency-Key");
    assert!(generated_shape(&k), "{k}");
    assert_eq!(
        key_lines(&err),
        [format!(
            "idempotency key: {k} (replay: nv-stxctl ... accounts create --login ro --roles node.read-only,node.operator \
             --password-file <same file> --idempotency-key {k})"
        )
        .as_str()]
    );
    assert!(
        !err.contains("correct horse") && !err.contains("/pw"),
        "{err}"
    );
}

/// DENY (SEAM-20 INV-ERR-14): a lost answer to `accounts disable` is never success and names the key that replays it.
#[test]
fn a_lost_accounts_disable_answer_names_the_key_that_replays_it() {
    let pr = "pr_00000000000000000000000017";
    let cmd = Command::AccountDisable {
        principal: pr.to_owned(),
        key: None,
    };
    let (code, err, reqs) = run_account(cmd, None, "acctlost");
    assert_ne!(code, 0, "{err}");
    let k = idempotency_key_of(&reqs[0]).expect("an Idempotency-Key");
    assert_eq!(
        key_lines(&err),
        [format!("idempotency key: {k} (replay: nv-stxctl ... accounts disable {pr} --idempotency-key {k})").as_str()]
    );
}

/// One `trust update --if-match 7` run with `key` against [`serve_trust`]: exit, stdout, stderr and the request's
/// `Idempotency-Key` value (`None` when no request arrived).
fn run_trust(
    key: Option<&str>,
    answer: Option<(u16, String)>,
    tag: &str,
) -> (u8, Vec<u8>, String, Option<String>) {
    let t = run_trust_seq(key, false, vec![answer], tag);
    let sent = t.requests.first().and_then(|q| idempotency_key_of(q));
    (t.code, t.out, t.err, sent)
}

/// What a [`run_trust_seq`] run did.
struct TrustRun {
    /// The exit.
    code: u8,
    /// stdout.
    out: Vec<u8>,
    /// stderr.
    err: String,
    /// Every request the double received, in order (head and body bytes).
    requests: Vec<Vec<u8>>,
    /// The pauses the run asked for before its retries ([`record_sleep`]), in order.
    sleeps: Vec<Duration>,
}

/// The `Idempotency-Key` header value of the request bytes `req`.
fn idempotency_key_of(req: &[u8]) -> Option<String> {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8(req.get(..at)?.to_vec()).ok()?;
    head.lines()
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .map(str::to_owned)
}

/// The body bytes of the request bytes `req`, after its head.
fn body_of(req: &[u8]) -> &[u8] {
    let at = req
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a request head");
    req.get(at.saturating_add(4)..).unwrap_or_default()
}

thread_local! {
    /// The pauses a retrying run on this thread asked for; `None` outside [`run_trust_seq`], so a run sleeps.
    static SLEEPS: std::cell::RefCell<Option<Vec<Duration>>> = const { std::cell::RefCell::new(None) };
}

/// The test side of `retry_sleep`: inside [`run_trust_seq`] the pause is recorded and skipped (`true`).
pub(crate) fn record_sleep(d: Duration) -> bool {
    SLEEPS.with(|s| match s.borrow_mut().as_mut() {
        Some(v) => {
            v.push(d);
            true
        }
        None => false,
    })
}

/// One `trust update --if-match 7` run with `key` and `retry` against [`serve_trust`] serving `answers` (one
/// connection each). Its pauses are recorded, never slept.
fn run_trust_seq(
    key: Option<&str>,
    retry: bool,
    answers: Vec<Option<(u16, String)>>,
    tag: &str,
) -> TrustRun {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let file = d.join("policy.json");
    std::fs::write(&file, br#"{"generation":8}"#).unwrap();
    let (port, rx) = serve_trust(cfg, answers);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = Command::TrustUpdate {
        file,
        if_match: 7,
        key: key.map(str::to_owned),
        retry,
        timestamp: None,
    };
    r.output = Output::Json;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    SLEEPS.with(|s| *s.borrow_mut() = Some(Vec::new()));
    let code = run(&r, &mut out, &mut err);
    let sleeps = SLEEPS.with(|s| s.borrow_mut().take()).unwrap_or_default();
    // every request was handed over before its answer, so all of them are queued once the run returned
    let mut requests = Vec::new();
    while let Ok(q) = rx.recv_timeout(Duration::from_millis(500)) {
        requests.push(q);
    }
    let _ = std::fs::remove_dir_all(d);
    TrustRun {
        code,
        out,
        err: String::from_utf8(err).unwrap(),
        requests,
        sleeps,
    }
}

const TRUST_OK: &str = r#"{"source":"journal","generation":"8"}"#;

/// The stderr key lines of `err`.
fn key_lines(err: &str) -> Vec<&str> {
    err.lines()
        .filter(|l| l.starts_with("idempotency key: "))
        .collect()
}

/// ALLOW (WP-D1-14): without `--idempotency-key` the run sends a generated `Idempotency-Key: ik_…` that passes the
/// validator; the 2xx exits 0, stdout is the body exactly and stderr has no key line.
#[test]
fn trust_update_sends_a_generated_key_and_a_2xx_prints_no_key_line() {
    let (code, out, err, sent) = run_trust(None, Some((200, TRUST_OK.to_owned())), "idemgen");
    assert_eq!(code, 0, "{err}");
    let k = sent.expect("a request arrived");
    assert!(generated_shape(&k), "{k}");
    assert!(nv_stx_mgmt_api::package::idempotency(&k).is_ok(), "{k}");
    assert_eq!(out, TRUST_OK.as_bytes());
    assert!(key_lines(&err).is_empty(), "{err}");
    assert!(!err.contains(&k), "a success never prints the key: {err}");
}

/// ALLOW: a supplied key is sent unchanged (never replaced by a generated one); a 2xx prints no key line.
#[test]
fn trust_update_sends_a_supplied_key_unchanged() {
    let key = "Caller.Key_0001~-x";
    let (code, out, err, sent) = run_trust(Some(key), Some((200, TRUST_OK.to_owned())), "idemsup");
    assert_eq!(code, 0, "{err}");
    assert_eq!(sent.as_deref(), Some(key));
    assert_eq!(out, TRUST_OK.as_bytes());
    assert!(key_lines(&err).is_empty(), "{err}");
}

/// DENY: a 409 problem exits 6 (conflict) and stderr ends with one key line naming the key that was sent and the
/// replay under that same key; the policy bytes are never echoed.
#[test]
fn trust_update_409_prints_the_key_line_and_exits_6() {
    let problem = "{\"type\":\"urn:nv-stx:problem:idempotency_conflict\",\"title\":\"Idempotency conflict\",\
\"status\":409,\"code\":\"idempotency_conflict\",\"detail_code\":\"ERR_IDEMPOTENCY_KEY_REUSED\",\
\"detail\":\"The key was used with another request.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, _, err, sent) = run_trust(None, Some((409, problem.to_owned())), "idem409");
    assert_eq!(code, 6, "{err}");
    let k = sent.expect("a request arrived");
    assert_eq!(
        key_lines(&err),
        [replay_line(&k, 7, false).as_str()],
        "one key line: {err}"
    );
    assert!(
        replay_line(&k, 7, false).contains(&format!("--idempotency-key {k})")),
        "{err}"
    );
    assert_eq!(err.lines().last(), Some(replay_line(&k, 7, false).as_str()));
    assert!(!err.contains("\"generation\":8"), "no file contents: {err}");
}

/// DENY: the server reads the whole request and drops the connection: the answer is lost, so the run exits 12
/// (`outcome_unknown`, never 0 or 13) and prints the key line with the key that was sent, generated or supplied.
#[test]
fn trust_update_lost_answer_exits_12_with_the_key_line() {
    let (code, out, err, sent) = run_trust(None, None, "idemlost");
    assert_eq!(code, 12, "{err}");
    assert!(out.is_empty());
    let k = sent.expect("the request arrived");
    assert!(err.contains("no response"), "{err}");
    assert_eq!(
        key_lines(&err),
        [replay_line(&k, 7, false).as_str()],
        "{err}"
    );
    let key = "supplied-key-00000001";
    let (code, _, err, sent) = run_trust(Some(key), None, "idemlost2");
    assert_eq!(code, 12, "{err}");
    assert_eq!(sent.as_deref(), Some(key));
    assert_eq!(
        key_lines(&err),
        [replay_line(key, 7, false).as_str()],
        "{err}"
    );
}

/// A problem document of `status`, `code`, `detail_code`, `class`, `effect` and an optional `after_ms` (a `reconcile`
/// member when the effect is `unknown`, as SEAM-20 §3.21 requires).
fn problem_doc(
    status: u16,
    code: &str,
    detail_code: &str,
    class: &str,
    effect: &str,
    after_ms: Option<u64>,
) -> String {
    let after = after_ms.map_or_else(String::new, |ms| format!(",\"after_ms\":{ms}"));
    let reconcile = if effect == "unknown" {
        ",\"reconcile\":{\"kind\":\"idempotency\",\"id\":\"ik_x\"}"
    } else {
        ""
    };
    format!(
        "{{\"type\":\"urn:nv-stx:problem:{code}\",\"title\":\"T\",\"status\":{status},\"code\":\"{code}\",\
\"detail_code\":\"{detail_code}\",\"detail\":\"d\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{{\"class\":\"{class}\"{after}}},\"effect\":\"{effect}\"{reconcile}}}"
    )
}

/// A 503 `overloaded` problem with `retry.class` `backoff` and an optional `after_ms`.
fn busy(after_ms: Option<u64>) -> String {
    problem_doc(
        503,
        "overloaded",
        "ADM_RATE_LIMITED",
        "backoff",
        "none",
        after_ms,
    )
}

/// The stderr attempt lines of `err`.
fn attempt_lines(err: &str) -> Vec<&str> {
    err.lines().filter(|l| l.starts_with("attempt ")).collect()
}

/// Parse (WP-D1-14). ALLOW: `--retry` is a bare flag accepted with `trust update` wherever the global flags go
/// (before, between and after the words, beside a supplied key). DENY: a repeated `--retry`, and `--retry` with
/// `operations show`, `trust show` or `health show`, are usage errors (exit 2 in main, before any connection).
#[test]
fn trust_update_retry_parses_anywhere_and_belongs_to_trust_update_only() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let upd = ["--file", "/p.json", "--if-match", "7"];
    let want = |key: Option<&str>| {
        Ok(Command::TrustUpdate {
            file: PathBuf::from("/p.json"),
            if_match: 7,
            key: key.map(str::to_owned),
            retry: true,
            timestamp: None,
        })
    };
    for argv in [
        [&["--retry"][..], &g, &["trust", "update"], &upd].concat(),
        [&g[..], &["--retry", "trust", "update"], &upd].concat(),
        [&g[..], &["trust", "--retry", "update"], &upd].concat(),
        [&g[..], &["trust", "update"], &upd, &["--retry"]].concat(),
        [
            &g[..],
            &[
                "trust",
                "update",
                "--file",
                "/p.json",
                "--retry",
                "--if-match",
                "7",
            ],
        ]
        .concat(),
    ] {
        assert_eq!(parse_argv(&argv).map(|r| r.command), want(None), "{argv:?}");
    }
    let key = "supplied-key-00000001";
    let argv = [
        &g[..],
        &["trust", "update"],
        &upd,
        &["--idempotency-key", key, "--retry"],
    ]
    .concat();
    assert_eq!(parse_argv(&argv).map(|r| r.command), want(Some(key)));
    // without the flag nothing changes: retry stays false
    let plain = parse_argv(&[&g[..], &["trust", "update"], &upd].concat()).unwrap();
    assert!(matches!(
        plain.command,
        Command::TrustUpdate { retry: false, .. }
    ));

    let twice = [&g[..], &["--retry", "trust", "update"], &upd, &["--retry"]].concat();
    assert_eq!(
        parse_argv(&twice).unwrap_err(),
        "--retry given twice",
        "{twice:?}"
    );
    for words in [
        &["operations", "show", "op_00000000000000000000000001"][..],
        &["trust", "show"],
        &["health", "show"],
    ] {
        let e = parse_argv(&[&g[..], &["--retry"], words].concat()).unwrap_err();
        assert_eq!(e, "--retry belongs to `trust update` only", "{words:?}");
    }
    assert!(USAGE.contains("[--idempotency-key <key>] [--retry]"));
}

/// The decision table (SEAM-20 §3.11 rule order, WP-D1-14). ALLOW: a transport failure (sent or not), `backoff`,
/// `reconcile`, `effect` `unknown`, and a 429/503 without a problem are retried, the problem's `after_ms` carried.
/// DENY: a 2xx (readable or not), `effect` `committed` or `partial` (even with class `backoff`), the classes `no`,
/// `after_change`, `refresh`, `reselect` and `client_restart`, and any other answer without a problem are final.
#[test]
fn the_retry_decision_table() {
    let lost = |sent| {
        Err(Failure {
            msg: "x".to_owned(),
            sent,
        })
    };
    let answer = |status: u16, body: &str| Ok((status, body.as_bytes().to_vec()));
    let why = |o: &Result<(u16, Vec<u8>), Failure>| idem::retry_reason(o).map(|a| a.why);
    assert_eq!(why(&lost(true)).as_deref(), Some("no response"));
    assert_eq!(why(&lost(false)).as_deref(), Some("no verified connection"));
    assert_eq!(why(&answer(200, TRUST_OK)), None);
    assert_eq!(why(&answer(204, "")), None);
    assert_eq!(why(&answer(200, "not json")), None);
    assert_eq!(
        idem::retry_reason(&answer(503, &busy(Some(50)))),
        Some(idem::Again {
            why: "HTTP 503 ADM_RATE_LIMITED".to_owned(),
            hint_ms: Some(50)
        })
    );
    let p = |class: &str, effect: &str| {
        problem_doc(500, "internal", "ERR_INTERNAL", class, effect, None)
    };
    for (class, effect, retried) in [
        ("backoff", "none", true),
        ("reconcile", "none", true),
        ("no", "unknown", true),
        ("reconcile", "unknown", true),
        ("backoff", "committed", false),
        ("reconcile", "committed", false),
        ("backoff", "partial", false),
        ("no", "none", false),
        ("after_change", "none", false),
        ("refresh", "none", false),
        ("reselect", "none", false),
        ("client_restart", "none", false),
    ] {
        assert_eq!(
            why(&answer(500, &p(class, effect))).is_some(),
            retried,
            "{class} {effect}"
        );
    }
    assert_eq!(why(&answer(429, "slow down")).as_deref(), Some("HTTP 429"));
    assert_eq!(why(&answer(503, "")).as_deref(), Some("HTTP 503"));
    for status in [400, 404, 409, 500, 502, 504] {
        assert_eq!(why(&answer(status, "no problem here")), None, "{status}");
    }
}

/// The `cli.mutation` pause (SEAM-20 §3.12): ceilings 200 ms, 400 ms, 800 ms ... capped at 5 s; full jitter is a draw
/// uniform in [0, c] whole milliseconds; the server hint raises it; the result is capped at 30 s; a failed random
/// source waits the ceiling.
#[test]
fn the_cli_mutation_backoff_and_hint() {
    let p = idem::CLI_MUTATION;
    assert_eq!(p.max_attempts, 3);
    let ms = Duration::from_millis;
    assert_eq!(
        [1, 2, 3, 5, 6, 40].map(|a| p.ceiling(a)),
        [ms(200), ms(400), ms(800), ms(3200), ms(5000), ms(5000)]
    );
    // known answers: the draw modulo c + 1
    assert_eq!(p.delay(1, 0), ms(0));
    assert_eq!(p.delay(1, 200), ms(200));
    assert_eq!(p.delay(1, 201), ms(0));
    assert_eq!(p.delay(2, 400), ms(400));
    assert_eq!(p.delay(1, u64::MAX), ms(u64::MAX % 201));
    let draws: Vec<Duration> = (0..2000)
        .map(|_| idem::retry_delay(&p, 1, None, idem::draw()))
        .collect();
    assert!(
        draws.iter().all(|d| *d <= ms(200)),
        "attempt 2 within 200 ms"
    );
    assert!(
        draws.iter().any(|d| *d != draws[0]),
        "the OS source varies the pause"
    );
    assert!((0..2000).all(|_| idem::retry_delay(&p, 2, None, idem::draw()) <= ms(400)));
    assert_eq!(idem::retry_delay(&p, 1, None, None), ms(200));
    assert_eq!(idem::retry_delay(&p, 1, Some(1500), Some(0)), ms(1500));
    assert_eq!(idem::retry_delay(&p, 1, Some(50), Some(10)), ms(50));
    assert_eq!(idem::retry_delay(&p, 1, Some(50), Some(150)), ms(150));
    assert_eq!(
        idem::retry_delay(&p, 1, Some(600_000), Some(0)),
        Duration::from_secs(30)
    );
}

/// ALLOW (WP-D1-14, SEAM-20 §3.10 lost response): the first answer is lost, the second is a 200. The run exits 0 after
/// 2 attempts; both requests are byte-identical (the same `Idempotency-Key` and the same body); stdout is the 200 body;
/// stderr has one attempt line naming the key and no key line.
#[test]
fn trust_update_retry_replays_a_lost_answer_with_the_same_key_and_body() {
    let t = run_trust_seq(
        None,
        true,
        vec![None, Some((200, TRUST_OK.to_owned()))],
        "retrylost",
    );
    assert_eq!(t.code, 0, "{}", t.err);
    assert_eq!(t.requests.len(), 2, "{}", t.err);
    let k = idempotency_key_of(&t.requests[0]).expect("a key");
    assert!(generated_shape(&k), "{k}");
    assert_eq!(
        idempotency_key_of(&t.requests[1]).as_deref(),
        Some(k.as_str())
    );
    assert_eq!(body_of(&t.requests[0]), br#"{"generation":8}"#);
    assert_eq!(body_of(&t.requests[0]), body_of(&t.requests[1]));
    assert_eq!(t.requests[0], t.requests[1]);
    assert_eq!(t.out, TRUST_OK.as_bytes());
    let lines = attempt_lines(&t.err);
    assert_eq!(lines.len(), 1, "{}", t.err);
    assert!(lines[0].starts_with("attempt 2/3 in "), "{}", lines[0]);
    assert!(
        lines[0].ends_with(&format!(" ms (no response), idempotency key {k}")),
        "{}",
        lines[0]
    );
    assert!(key_lines(&t.err).is_empty(), "{}", t.err);
    assert_eq!(t.sleeps.len(), 1);
    assert!(t.sleeps[0] <= Duration::from_millis(200), "{:?}", t.sleeps);
}

/// DENY: three 503 `backoff` problems. The run makes exactly 3 attempts (two attempt lines), then exits as that problem
/// does (11, overloaded); the key line names the key, ends with " after 3 attempts", and the body is on stdout. The
/// full-jitter pauses stay within 200 ms before attempt 2 and 400 ms before attempt 3.
#[test]
fn trust_update_retry_gives_up_after_3_backoff_attempts() {
    let key = "supplied-key-00000003";
    let t = run_trust_seq(
        Some(key),
        true,
        vec![
            Some((503, busy(None))),
            Some((503, busy(None))),
            Some((503, busy(None))),
            Some((200, TRUST_OK.to_owned())),
        ],
        "retry503",
    );
    assert_eq!(t.code, 11, "{}", t.err);
    assert_eq!(t.code, problem_exit(busy(None).as_bytes()));
    assert_eq!(t.requests.len(), 3, "never a 4th attempt: {}", t.err);
    assert!(
        t.requests
            .iter()
            .all(|q| idempotency_key_of(q).as_deref() == Some(key))
    );
    let lines = attempt_lines(&t.err);
    assert_eq!(lines.len(), 2, "{}", t.err);
    assert!(lines[0].starts_with("attempt 2/3 in "), "{}", lines[0]);
    assert!(lines[1].starts_with("attempt 3/3 in "), "{}", lines[1]);
    assert!(
        lines[1].ends_with(&format!(
            " ms (HTTP 503 ADM_RATE_LIMITED), idempotency key {key}"
        )),
        "{}",
        lines[1]
    );
    assert_eq!(
        key_lines(&t.err),
        [format!("{} after 3 attempts", replay_line(key, 7, false)).as_str()],
        "{}",
        t.err
    );
    assert_eq!(t.out, busy(None).as_bytes());
    assert_eq!(t.sleeps.len(), 2);
    assert!(t.sleeps[0] <= Duration::from_millis(200), "{:?}", t.sleeps);
    assert!(t.sleeps[1] <= Duration::from_millis(400), "{:?}", t.sleeps);
}

/// DENY: a 409 whose class is `no` or `after_change` is final: one attempt only, exit 6, the key line exactly as
/// without `--retry` (no " after 3 attempts"), and no attempt line.
#[test]
fn trust_update_retry_never_replays_a_409() {
    for class in ["no", "after_change"] {
        let p = problem_doc(
            409,
            "idempotency_conflict",
            "ERR_IDEMPOTENCY_KEY_REUSED",
            class,
            "none",
            None,
        );
        let t = run_trust_seq(
            None,
            true,
            vec![Some((409, p.clone())), Some((200, TRUST_OK.to_owned()))],
            "retry409",
        );
        assert_eq!(t.code, 6, "{class}: {}", t.err);
        assert_eq!(t.requests.len(), 1, "{class}: {}", t.err);
        let k = idempotency_key_of(&t.requests[0]).unwrap();
        assert_eq!(
            key_lines(&t.err),
            [replay_line(&k, 7, false).as_str()],
            "{}",
            t.err
        );
        assert!(attempt_lines(&t.err).is_empty(), "{}", t.err);
        assert!(t.sleeps.is_empty());
        assert_eq!(t.out, p.as_bytes());
    }
}

/// DENY: a problem whose effect is `committed` or `partial` is never re-executed, even with class `backoff`: one
/// attempt, exiting by that problem (6 for a committed `state_conflict`, 15 for partial).
#[test]
fn trust_update_retry_never_replays_a_committed_or_partial_effect() {
    for (effect, exit) in [("committed", 6), ("partial", 15)] {
        let p = problem_doc(
            503,
            "state_conflict",
            "MGT_STATE_CONFLICT",
            "backoff",
            effect,
            None,
        );
        let t = run_trust_seq(
            None,
            true,
            vec![Some((503, p.clone())), Some((200, TRUST_OK.to_owned()))],
            "retryeff",
        );
        assert_eq!(t.code, exit, "{effect}: {}", t.err);
        assert_eq!(t.requests.len(), 1, "{effect}: {}", t.err);
        assert!(attempt_lines(&t.err).is_empty(), "{}", t.err);
        assert!(t.sleeps.is_empty());
    }
}

/// ALLOW: a 503 hint is honoured. With `retry.after_ms` 50 the recorded pause is at least 50 ms; with 1500 (above
/// every jitter ceiling of the profile's first retry) it is exactly 1500 ms, and the attempt line says so.
#[test]
fn trust_update_retry_waits_at_least_the_servers_after_ms() {
    for (hint, tag) in [(50u64, "retryhint50"), (1500, "retryhint1500")] {
        let t = run_trust_seq(
            None,
            true,
            vec![
                Some((503, busy(Some(hint)))),
                Some((200, TRUST_OK.to_owned())),
            ],
            tag,
        );
        assert_eq!(t.code, 0, "{}", t.err);
        assert_eq!(t.requests.len(), 2);
        assert_eq!(t.sleeps.len(), 1);
        assert!(t.sleeps[0] >= Duration::from_millis(hint), "{:?}", t.sleeps);
        if hint == 1500 {
            assert_eq!(t.sleeps[0], Duration::from_millis(1500));
            assert!(
                attempt_lines(&t.err)[0]
                    .starts_with("attempt 2/3 in 1500 ms (HTTP 503 ADM_RATE_LIMITED)"),
                "{}",
                t.err
            );
        }
    }
}

/// DENY: without `--retry`, a lost answer is one attempt only and exit 12, exactly #1489's run (the double had a 200
/// ready for a second connection that never came); no attempt line.
#[test]
fn trust_update_without_retry_makes_one_attempt() {
    let t = run_trust_seq(
        None,
        false,
        vec![None, Some((200, TRUST_OK.to_owned()))],
        "noretry",
    );
    assert_eq!(t.code, 12, "{}", t.err);
    assert_eq!(t.requests.len(), 1, "{}", t.err);
    assert!(t.out.is_empty());
    let k = idempotency_key_of(&t.requests[0]).unwrap();
    assert_eq!(
        key_lines(&t.err),
        [replay_line(&k, 7, false).as_str()],
        "{}",
        t.err
    );
    assert!(attempt_lines(&t.err).is_empty(), "{}", t.err);
    assert!(t.sleeps.is_empty());
}

/// DENY: three lost answers under `--retry` end as the last attempt does: exit 12 (`outcome_unknown`, never 0 or 13),
/// "no response", and the key line with " after 3 attempts".
#[test]
fn trust_update_retry_three_lost_answers_exit_12() {
    let t = run_trust_seq(None, true, vec![None, None, None], "retrylost3");
    assert_eq!(t.code, 12, "{}", t.err);
    assert_eq!(t.requests.len(), 3, "{}", t.err);
    let k = idempotency_key_of(&t.requests[0]).unwrap();
    assert!(t.requests.iter().all(|q| q == &t.requests[0]));
    assert_eq!(attempt_lines(&t.err).len(), 2, "{}", t.err);
    assert_eq!(
        key_lines(&t.err),
        [format!("{} after 3 attempts", replay_line(&k, 7, false)).as_str()],
        "{}",
        t.err
    );
    assert!(t.out.is_empty());
}

/// SEAM-20 INV-ERR-14 (XO HIGH on #1493): attempt 1 is read in full and its answer lost, so it may have been applied;
/// the double then closes its listener, so attempts 2 and 3 fail before any verified handshake (nothing of theirs is
/// sent). The run exits 12 (outcome unknown), never 13 ("nothing done"), and says why.
#[test]
fn trust_update_retry_lost_then_unsent_attempts_exit_12() {
    let t = run_trust_seq(None, true, vec![None], "retrylostunsent");
    assert_eq!(
        t.requests.len(),
        1,
        "only attempt 1 reached the node: {}",
        t.err
    );
    assert_eq!(attempt_lines(&t.err).len(), 2, "{}", t.err);
    assert_eq!(t.code, 12, "{}", t.err);
    assert!(t.err.contains("may have been applied"), "{}", t.err);
    assert_eq!(key_lines(&t.err).len(), 1, "{}", t.err);
    assert!(t.out.is_empty());
}

/// SEAM-20 INV-ERR-14: a lost answer, then two retryable 503 refusals: the refusals do not settle the first attempt,
/// so the run exits 12 rather than the 503's 11. A definitive refusal after a lost answer keeps its own exit (the
/// node answered that key), as `trust_update_retry_never_replays_a_409` shows for a first attempt.
#[test]
fn trust_update_retry_lost_then_backoff_refusals_exit_12() {
    let t = run_trust_seq(
        None,
        true,
        vec![None, Some((503, busy(None))), Some((503, busy(None)))],
        "retrylost503",
    );
    assert_eq!(t.requests.len(), 3, "{}", t.err);
    assert_eq!(t.code, 12, "{}", t.err);
    assert!(t.err.contains("may have been applied"), "{}", t.err);
    // without the earlier loss the same refusals exit by the problem (11), as before
    assert_eq!(problem_exit(busy(None).as_bytes()), 11);
}

/// `node ownership list [--node <node_id>]` parses, `--node` belongs to it only, and the table renders the view v1.
#[test]
fn the_ownership_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "ownership", "list"]),
        Ok(Command::NodeOwnership(None))
    );
    assert_eq!(
        parse(&["node", "ownership", "list", "--node", ND]),
        Ok(Command::NodeOwnership(Some(ND.to_owned())))
    );
    assert!(parse(&["node", "ownership", "list", "--node", "x"]).is_err());
    assert!(parse(&["node", "roles", "--node", ND]).is_err());
    assert!(parse(&["node", "ownership"]).is_err());
    assert_eq!(
        get_target(&Command::NodeOwnership(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/resource-ownership"))
    );

    let body = br#"{"node_id":"nd_x","registry_generation":"1","owners":[{"owner_id":"1","name":"nv-stx"},{"owner_id":"2","name":"platform-os"},{"owner_id":"7","name":null}],"records":[{"kind":"clock-servo","resource":"system","generation":"1","state":"assigned","owner_id":"2","delegations":[{"delegate_id":"1","rights":"observe","active":true},{"delegate_id":"7","rights":"use","active":false}]},{"kind":"writable-disk","resource":"nvme0n1","generation":"4","state":"unassigned","owner_id":"0","delegations":[]}]}"#;
    let t = ownership_table(body).unwrap();
    let lines: Vec<&str> = t.lines().collect();
    let words: Vec<Vec<&str>> = lines
        .iter()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(
        words,
        [
            vec!["KIND", "RESOURCE", "STATE", "OWNER", "GEN", "DELEGATIONS"],
            vec![
                "clock-servo",
                "system",
                "assigned",
                "platform-os",
                "1",
                "nv-stx:observe,7:use(inactive)"
            ],
            vec!["writable-disk", "nvme0n1", "unassigned", "0", "4", "-"],
        ]
    );
    // the columns line up under their headings
    for (heading, cell) in [
        ("RESOURCE", "system"),
        ("OWNER", "platform-os"),
        ("DELEGATIONS", "nv-stx:"),
    ] {
        assert_eq!(lines[0].find(heading), lines[1].find(cell), "{t}");
    }
    // a body that is not the view is not a table (the raw body prints)
    assert_eq!(ownership_table(br#"{"x":1}"#), None);
}

/// A topology view v1 body with all four tags: unvalidated, rack pool development_only under syd1/r07.
const TOPO_FULL: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","instance_label":"bf3-lab-01","deployment_profile":"bluefield","tags":{"site":"syd1","rack":"r07","server":"fsp01","power_domain":"pdu-a"},"tag_status":{"state":"unvalidated"},"tag_source":"node_config","rack_pool":{"key":{"site":"syd1","rack":"r07"},"state":"development_only","ha_claim":null}}"#;
/// A topology view v1 body with rack, server and power_domain unset: missing rack and server. An older agent's body,
/// without `rack_pool`.
const TOPO_MISSING: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","instance_label":"bf3-lab-01","deployment_profile":"generic-host","tags":{"site":"syd1","rack":null,"server":null,"power_domain":null},"tag_status":{"state":"missing","fields":["rack","server"]},"tag_source":"node_config"}"#;

/// The key/value rows of a topology table, split at the first run of blanks.
fn topo_rows(t: &str) -> Vec<(String, String)> {
    t.lines()
        .map(|l| {
            let (k, v) = l.split_once(' ').unwrap();
            (k.to_owned(), v.trim_start().to_owned())
        })
        .collect()
}

/// `node topology show [--node <node_id>]` parses, `--node` belongs to it and `node ownership list` only, a bad
/// `--node` and an unknown verb are usage errors, and the table renders the view v1 for an unvalidated and a missing
/// tag status.
#[test]
fn the_topology_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "topology", "show"]),
        Ok(Command::NodeTopology(None))
    );
    assert_eq!(
        parse(&["node", "topology", "show", "--node", ND]),
        Ok(Command::NodeTopology(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "topology", "show", "--node", "x"][..],
        &[
            "node",
            "topology",
            "show",
            "--node",
            "cb_00000000000000000000000001",
        ],
        &["node", "topology", "show", "--node"],
        &["node", "topology", "show", ND],
        &["node", "topology"],
        &["node", "topology", "list"],
        &["node", "show", "--node", ND],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node topology show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeTopology(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/topology"))
    );
    assert_eq!(get_target(&Command::NodeTopology(None)), None);

    let row = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let t = topology_table(TOPO_FULL.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&t),
        vec![
            row("NODE", ND),
            row("INSTANCE-LABEL", "bf3-lab-01"),
            row("PROFILE", "bluefield"),
            row("SITE", "syd1"),
            row("RACK", "r07"),
            row("SERVER", "fsp01"),
            row("POWER-DOMAIN", "pdu-a"),
            row("TAG-STATUS", "unvalidated"),
            row("SOURCE", "node_config"),
            row("RACK-POOL", "syd1/r07"),
            row("RACK-POOL-STATE", "development_only"),
        ]
    );
    // the values line up in one column
    let cols: std::collections::BTreeSet<usize> = t
        .lines()
        .zip(topo_rows(&t))
        .map(|(l, (_, v))| l.find(&v).unwrap())
        .collect();
    assert_eq!(cols.len(), 1, "{t}");

    let t = topology_table(TOPO_MISSING.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&t),
        vec![
            row("NODE", ND),
            row("INSTANCE-LABEL", "bf3-lab-01"),
            row("PROFILE", "generic-host"),
            row("SITE", "syd1"),
            row("RACK", "-"),
            row("SERVER", "-"),
            row("POWER-DOMAIN", "-"),
            row("TAG-STATUS", "missing: rack, server"),
            row("SOURCE", "node_config"),
            row("RACK-POOL", "-"),
            row("RACK-POOL-STATE", "-"),
        ]
    );
    // the same body from a current agent: an excluded pool, null key
    let excluded = TOPO_MISSING.replacen(
        r#""tag_source":"node_config"}"#,
        r#""tag_source":"node_config","rack_pool":{"key":null,"state":"excluded","ha_claim":null}}"#,
        1,
    );
    assert_ne!(excluded, TOPO_MISSING);
    let rows = topo_rows(&topology_table(excluded.as_bytes()).unwrap());
    assert_eq!(
        rows[9..],
        [row("RACK-POOL", "-"), row("RACK-POOL-STATE", "excluded")]
    );
    // mixed-case tags print exactly as the agent sent them
    let mixed = TOPO_FULL.replacen(
        r#""key":{"site":"syd1","rack":"r07"}"#,
        r#""key":{"site":"Site-A","rack":"Rack-01"}"#,
        1,
    );
    let rows = topo_rows(&topology_table(mixed.as_bytes()).unwrap());
    assert_eq!(rows[9], row("RACK-POOL", "Site-A/Rack-01"));
    // a body that is not the view is not a table (the raw body prints)
    assert_eq!(topology_table(br#"{"x":1}"#), None);
    assert_eq!(topology_table(b"not json"), None);
}

/// `node topology show` end to end against the serving double. ALLOW: without `--node` the run sends
/// `GET /v1/readiness`, then the topology item under the readiness answer's `node_id`, on the same session, and prints
/// the key/value table; with `--node` and `--output json` it sends exactly the item and prints the body byte-equal.
/// DENY: a problem answer prints the raw problem (no table) and exits by it (3).
#[test]
fn node_topology_show_runs_readiness_then_the_item() {
    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/topology HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeTopology(None),
        Output::Table,
        vec![(200, ready), (200, TOPO_MISSING.to_owned())],
        "topo-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out, topology_table(TOPO_MISSING.as_bytes()).unwrap());
    assert!(out.contains("missing: rack, server"), "{out}");
    assert!(!out.contains('{'), "a table, not the body: {out}");

    let (code, out, lines) = run_seq(
        Command::NodeTopology(Some(ND.to_owned())),
        Output::Json,
        vec![(200, TOPO_FULL.to_owned())],
        "topo-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, TOPO_FULL.as_bytes(), "json is the body unchanged");

    // DENY: a refused item prints its problem as is, never a table
    let (code, out, lines) = run_seq(
        Command::NodeTopology(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "topo-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// An audit list view v1 body: a session event; a refused login (position 8), byte for byte the item nv-stx-agent
/// serves for it (`REFUSED_ITEM` in its `mgmt/session/tests.rs`, #1310 MED-3); an unreadable record; an event of an
/// unregistered kind with no representable time; and a next cursor.
const AUDIT: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","items":[{"position":"7","event_id":"au_00000000000000000000000001","kind":"mgt.session.created","kind_code":458756,"occurred_at":"2025-11-06T03:33:20.123Z","action":8,"outcome":{"result":"succeeded","code":null},"actor":{"form":"principal","principal_id":"pr_00000000000000000000000002","session_id":"cr_00000000000000000000000003"},"target":{"kind":"node_session","id":"cr_00000000000000000000000003"},"source":{"service":"agent","node_id":"nd_00000000000000000000000001"},"request_id":null,"operation_id":null,"reason":null,"mode":{"mode":"production","development_epoch":null},"claim_class":"runtime_observed","sealed":false,"verified":false,"details_omitted":false},{"position":"8","event_id":"au_2tb9d5mpjtb9d5mpjtb9d5mpjt","kind":"mgt.session.login_failed","kind_code":458758,"occurred_at":"2025-11-06T03:33:20.123Z","action":8,"outcome":{"result":"denied","code":"AUZ_LOGIN_FAILED"},"actor":{"form":"anonymous"},"target":{"kind":"node","id":null},"source":{"service":"agent","node_id":"nd_2000000000000000000000001q"},"request_id":null,"operation_id":null,"reason":null,"mode":{"mode":"production","development_epoch":null},"claim_class":"runtime_observed","sealed":false,"verified":false,"details_omitted":true},{"position":"9","unreadable":true},{"position":"12","event_id":"au_00000000000000000000000004","kind":null,"kind_code":2147418113,"occurred_at":null,"action":0,"outcome":{"result":"denied","code":"AUZ_LOGIN_FAILED"},"actor":{"form":"anonymous"},"target":{"kind":"node","id":null},"source":{"service":null,"node_id":null},"request_id":null,"operation_id":null,"reason":null,"mode":{"mode":"unspecified","development_epoch":null},"claim_class":"unspecified","sealed":false,"verified":false,"details_omitted":true}],"next_cursor":"0100000000000000","truncated_before":null,"independent_copy":"none"}"#;

/// `config show` (S5c-R5) parses with no operand or option, targets `GET /v1/system/config`, and renders the pinned
/// key/value table followed by the footprint; the view is decoded strictly, so a body that is not exactly view v1 is
/// no table (the raw body is printed instead).
#[test]
fn the_config_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["config", "show"]), Ok(Command::ConfigShow));
    assert!(parse(&["config", "show", "x"]).is_err());
    assert!(parse(&["config", "show", "--page-size", "1"]).is_err());
    assert_eq!(
        get_target(&Command::ConfigShow).as_deref(),
        Some("/v1/system/config")
    );
    assert_eq!(
        config_table(CONFIG.as_bytes()).unwrap(),
        "NODE          nd_0000000000000000000000000r\n\
         GENERATION    0\n\
         DESIRED       none\n\
         DEVELOPMENT   production (epoch 1)\n\
         VERIFICATION  production_signed\n\
         {\"schema\":\"footprint-report.v1\"}\n"
    );
    let dev = CONFIG.replacen(
        r#"{"mode":"production_signed"}"#,
        r#"{"mode":"development_unsigned_allowed","development_epoch":"4"}"#,
        1,
    );
    assert_ne!(dev, CONFIG);
    let t = config_table(dev.as_bytes()).unwrap();
    assert!(
        t.contains("VERIFICATION  development_unsigned_allowed\n"),
        "{t}"
    );
    // strict: an unknown member, a non-null desired or a non-canonical generation is not the view
    for bad in [
        CONFIG.replacen(r#""generation""#, r#""x":1,"generation""#, 1),
        CONFIG.replacen(r#""desired":null"#, r#""desired":{}"#, 1),
        CONFIG.replacen(r#""generation":"0""#, r#""generation":"00""#, 1),
    ] {
        assert_ne!(bad, CONFIG);
        assert_eq!(config_table(bad.as_bytes()), None, "{bad}");
    }
}

/// The v1 `GET /v1/system/config` body the double serves (S5c).
const CONFIG: &str = r#"{"node_id":"nd_0000000000000000000000000r","authority_scope":"node","generation":"0","desired":null,"development":{"mode":"production","development_epoch":"1"},"verification_policy":{"mode":"production_signed"},"footprint":{"schema":"footprint-report.v1"}}"#;

/// `config show` end to end against the serving double: one `GET /v1/system/config`; the table is the pinned
/// rendering, `--output json` prints the body byte-equal, and a 401 prints the raw problem and exits 3.
#[test]
fn config_show_runs_against_the_double() {
    let (code, out, lines) = run_seq(
        Command::ConfigShow,
        Output::Table,
        vec![(200, CONFIG.to_owned())],
        "config-table",
    );
    assert_eq!(code, 0);
    assert_eq!(lines, vec!["GET /v1/system/config HTTP/1.1".to_owned()]);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        config_table(CONFIG.as_bytes()).unwrap()
    );

    let (code, out, lines) = run_seq(
        Command::ConfigShow,
        Output::Json,
        vec![(200, CONFIG.to_owned())],
        "config-json",
    );
    assert_eq!((code, lines.len()), (0, 1));
    assert_eq!(out, CONFIG.as_bytes(), "json is the body unchanged");

    let (code, out, lines) = run_seq(
        Command::ConfigShow,
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "config-401",
    );
    assert_eq!((code, lines.len()), (3, 1));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

const EXPORT: &str = r#"{"node_id":"nd_0000000000000000000000000r","authority_scope":"node","generation":"0","document":null}"#;

/// `config export` parses with no option and runs end to end against the serving double: one
/// `POST /v1/system/config/export` and no GET; the table prints the JSON body and a newline, `--output json` the body
/// byte-equal, and a 401 prints the raw problem and exits 3.
#[test]
fn config_export_runs_against_the_double() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["config", "export"]), Ok(Command::ConfigExport));
    assert!(parse(&["config", "export", "x"]).is_err());
    assert!(parse(&["config", "export", "--page-size", "1"]).is_err());
    assert_eq!(get_target(&Command::ConfigExport), None, "not a GET");

    let (code, out, lines) = run_seq(
        Command::ConfigExport,
        Output::Table,
        vec![(200, EXPORT.to_owned())],
        "export-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["POST /v1/system/config/export HTTP/1.1".to_owned()]
    );
    assert_eq!(out, format!("{EXPORT}\n").into_bytes());

    let (code, out, lines) = run_seq(
        Command::ConfigExport,
        Output::Json,
        vec![(200, EXPORT.to_owned())],
        "export-json",
    );
    assert_eq!((code, lines.len()), (0, 1));
    assert_eq!(out, EXPORT.as_bytes(), "json is the body unchanged");

    let (code, out, lines) = run_seq(
        Command::ConfigExport,
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "export-401",
    );
    assert_eq!((code, lines.len()), (3, 1));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// S1.6 part 3: `config apply --file <desired.json> --if-match <generation> [--idempotency-key <key>]`.
/// - Parse ALLOW: --file with --if-match 0 (the first apply), and with a later generation and a key. DENY: no --file,
///   no --if-match, a signed or non-decimal --if-match, a bad key, a stray word, --retry.
/// - Run ALLOW: one `POST /v1/system/config/apply` carrying the file's exact bytes, `If-Match: "<g>"` and the given
///   key (or a generated one); the answer prints unchanged. DENY: a 412 exits by its problem and names the key and the
///   generation to replay with, never the file's path; an oversized file is refused before anything is sent.
#[test]
fn the_config_apply_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let apply = ["config", "apply"];
    let key = "abcdefghijklmnop";
    assert_eq!(
        parse(&[&apply[..], &["--file", "/d.json", "--if-match", "0"]].concat()),
        Ok(Command::ConfigApply {
            file: PathBuf::from("/d.json"),
            if_match: 0,
            key: None,
        })
    );
    assert_eq!(
        parse(
            &[
                &apply[..],
                &[
                    "--file",
                    "/d.json",
                    "--if-match",
                    "7",
                    "--idempotency-key",
                    key
                ]
            ]
            .concat()
        ),
        Ok(Command::ConfigApply {
            file: PathBuf::from("/d.json"),
            if_match: 7,
            key: Some(key.to_owned()),
        })
    );
    assert!(USAGE.contains("config apply --file <desired.json> --if-match <generation>"));
    assert_eq!(
        get_target(&Command::ConfigApply {
            file: PathBuf::from("/d.json"),
            if_match: 0,
            key: None,
        }),
        None,
        "not a GET"
    );
    for bad in [
        &apply[..],
        &[&apply[..], &["--file", "/d.json"]].concat(),
        &[&apply[..], &["--if-match", "0"]].concat(),
        &[&apply[..], &["--file", "/d.json", "--if-match", "+1"]].concat(),
        &[&apply[..], &["--file", "/d.json", "--if-match", "x"]].concat(),
        &[
            &apply[..],
            &[
                "--file",
                "/d.json",
                "--if-match",
                "0",
                "--idempotency-key",
                "short",
            ],
        ]
        .concat(),
        &[&apply[..], &["--file", "/d.json", "--if-match", "0", "x"]].concat(),
        &[
            &apply[..],
            &["--file", "/d.json", "--if-match", "0", "--retry"],
        ]
        .concat(),
        &["config", "show", "--if-match", "0"],
        &["config", "export", "--file", "/d.json"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("cfgapply");
    std::fs::create_dir_all(&d).unwrap();
    let doc = br#"{ "services":[{"service":"kms","values":{}}] }"#.to_vec();
    let file = d.join("desired.json");
    std::fs::write(&file, &doc).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |status: u16, answer: &str, command: Command| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = command;
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, String::from_utf8(err).unwrap(), req)
    };
    let split = |req: &[u8]| {
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            std::str::from_utf8(&req[..at + 4]).unwrap().to_owned(),
            req[at + 4..].to_vec(),
        )
    };
    let answer = r#"{"generation":"1"}"#;

    // ALLOW: the first apply names generation 0, the given key and the file's exact bytes
    let (code, out, _, req) = run_once(
        200,
        answer,
        Command::ConfigApply {
            file: file.clone(),
            if_match: 0,
            key: Some(key.to_owned()),
        },
    );
    assert_eq!((code, out.as_slice()), (0, answer.as_bytes()));
    let (head, body) = split(&req.expect("the request was sent"));
    assert!(
        head.starts_with("POST /v1/system/config/apply HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nIf-Match: \"0\"\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nIdempotency-Key: {key}\r\n")),
        "{head}"
    );
    assert_eq!(body, doc, "the file's exact bytes");

    // ALLOW: a later generation; a generated key is sent when none is given
    let (code, _, _, req) = run_once(
        200,
        answer,
        Command::ConfigApply {
            file: file.clone(),
            if_match: 4,
            key: None,
        },
    );
    assert_eq!(code, 0);
    let (head, _) = split(&req.unwrap());
    assert!(head.contains("\r\nIf-Match: \"4\"\r\n"), "{head}");
    assert!(head.contains("\r\nIdempotency-Key: "), "{head}");

    // DENY: a stale generation exits by its problem and names the key and generation to replay with
    let stale = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
    let (code, _, err, req) = run_once(
        412,
        stale,
        Command::ConfigApply {
            file: file.clone(),
            if_match: 2,
            key: Some(key.to_owned()),
        },
    );
    assert!(req.is_some());
    assert_ne!(code, 0);
    assert!(err.contains(&format!("idempotency key: {key}")), "{err}");
    assert!(err.contains("config apply"), "{err}");
    assert!(err.contains("--if-match 2"), "{err}");
    assert!(!err.contains(&*file.to_string_lossy()), "{err}");

    // DENY (usage): an oversized file is refused before anything is sent
    let big = d.join("big.json");
    std::fs::write(
        &big,
        vec![b' '; nv_stx_mgmt_api::config::MAX_APPLY_BYTES + 1],
    )
    .unwrap();
    let (code, out, _, req) = run_once(
        200,
        answer,
        Command::ConfigApply {
            file: big,
            if_match: 0,
            key: None,
        },
    );
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let _ = std::fs::remove_dir_all(d);
}

/// S1.6 task 5: `config validate --file <desired.json>`.
/// - Parse ALLOW: --file. DENY: no --file, a stray word, --if-match, --idempotency-key or --retry on this verb.
/// - Run ALLOW: one `POST /v1/system/config/validate` carrying the file's exact bytes, the JSON Content-Type and the
///   session token, and no If-Match or Idempotency-Key header; a 200 prints the body unchanged and exits 0.
/// - Run DENY: a 422 `MGT_FIELD_INVALID` exits 2 (`validation_failed`, SEAM-20 §3.26) and a 403 exits 4
///   (`permission_denied`), as `config apply` and `system observability validate` exit; an unreadable file and one over
///   61440 bytes are refused (exit 2) before anything is sent.
#[test]
fn the_config_validate_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let words = ["config", "validate"];
    assert_eq!(
        parse(&[&words[..], &["--file", "/d.json"]].concat()),
        Ok(Command::ConfigValidate {
            file: PathBuf::from("/d.json")
        })
    );
    assert!(USAGE.contains("config validate --file <desired.json>"));
    assert_eq!(
        get_target(&Command::ConfigValidate {
            file: PathBuf::from("/d.json")
        }),
        None,
        "not a GET"
    );
    for bad in [
        &words[..],
        &[&words[..], &["--file", "/d.json", "x"]].concat(),
        &[&words[..], &["--file", "/d.json", "--if-match", "0"]].concat(),
        &[
            &words[..],
            &["--file", "/d.json", "--idempotency-key", "abcdefghijklmnop"],
        ]
        .concat(),
        &[&words[..], &["--file", "/d.json", "--retry"]].concat(),
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("cfgvalidate");
    std::fs::create_dir_all(&d).unwrap();
    // bytes a re-encoding would change: spacing, member order and no trailing newline
    let doc = br#"{ "services":[{"values":{"listen_port":7480},"service":"lb"}] }"#.to_vec();
    let file = d.join("desired.json");
    std::fs::write(&file, &doc).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |status: u16, answer: &str, output: Output, f: &Path| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = Command::ConfigValidate {
            file: f.to_path_buf(),
        };
        r.output = output;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, req)
    };

    // ALLOW
    let answer = r#"{"valid":true,"generation":"0","changes":[{"path":"services.lb.values.listen_port","change":"added"}],"truncated":false}"#;
    let (code, out, req) = run_once(200, answer, Output::Json, &file);
    assert_eq!((code, out.as_slice()), (0, answer.as_bytes()));
    let req = req.expect("the request was sent");
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&req[..at + 4]).unwrap();
    assert!(
        head.starts_with("POST /v1/system/config/validate HTTP/1.1\r\n"),
        "{head}"
    );
    for line in [
        "Content-Type: application/json".to_owned(),
        format!("Content-Length: {}", doc.len()),
        "Authorization: Bearer nvx1a_secretvalue".to_owned(),
    ] {
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{line}: {head}");
    }
    assert!(!head.contains("Idempotency-Key"), "{head}");
    assert!(!head.contains("If-Match"), "{head}");
    assert_eq!(&req[at + 4..], &doc[..], "the file's exact bytes");

    // DENY: the server's refusals exit by their problem
    let invalid = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\"status\":422,\
\"code\":\"validation_failed\",\"detail_code\":\"MGT_FIELD_INVALID\",\"detail\":\"Invalid.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, out, req) = run_once(422, invalid, Output::Table, &file);
    assert_eq!(code, 2, "validation_failed exits 2");
    assert!(req.is_some());
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("MGT_FIELD_INVALID")
    );
    let denied = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, _, _) = run_once(403, denied, Output::Table, &file);
    assert_eq!(code, 4, "permission_denied exits 4");

    // DENY (usage): an unreadable file and an oversized one are refused before anything is sent
    let (code, out, req) = run_once(200, answer, Output::Table, &d.join("absent.json"));
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let big = d.join("big.json");
    std::fs::write(
        &big,
        vec![b' '; nv_stx_mgmt_api::config::MAX_APPLY_BYTES + 1],
    )
    .unwrap();
    let (code, out, req) = run_once(200, answer, Output::Table, &big);
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let _ = std::fs::remove_dir_all(d);
}

/// `system audit list [--page-size <n>] [--cursor <cursor>]` (S6m-R8) parses, its options belong to it only, values
/// that could reshape the query are usage errors, and the table is POSITION OCCURRED KIND ACTION OUTCOME ACTOR with
/// `-` for null and `UNREADABLE` for an unreadable record; an extra member at any level still renders the same table.
#[test]
fn the_audit_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let list = |p: Option<&str>, c: Option<&str>| Command::SystemAuditList {
        page_size: p.map(str::to_owned),
        cursor: c.map(str::to_owned),
    };
    assert_eq!(parse(&["system", "audit", "list"]), Ok(list(None, None)));
    assert_eq!(
        parse(&[
            "system",
            "audit",
            "list",
            "--page-size",
            "2",
            "--cursor",
            "01ab"
        ]),
        Ok(list(Some("2"), Some("01ab")))
    );
    for bad in [
        &["system", "audit", "list", "--page-size", "2&x=1"][..],
        &["system", "audit", "list", "--page-size", "-1"],
        &["system", "audit", "list", "--cursor", "a&kind=x"],
        &["system", "audit", "list", "--cursor", "a b"],
        &["system", "audit", "list", "--cursor"],
        &["system", "audit", "list", "extra"],
        &["system", "audit"],
        &["trust", "show", "--page-size", "1"],
        &["node", "show", "--cursor", "01"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("system audit list [--page-size <n>] [--cursor <cursor>]"));
    assert_eq!(
        get_target(&list(None, None)),
        Some("/v1/system/audit".to_owned())
    );
    assert_eq!(
        get_target(&list(Some("0"), Some("01ab"))),
        Some("/v1/system/audit?page_size=0&cursor=01ab".to_owned()),
        "the server, not the CLI, refuses a page size outside 1..=500"
    );

    let t = audit_table(AUDIT.as_bytes()).unwrap();
    let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        rows,
        vec![
            vec!["POSITION", "OCCURRED", "KIND", "ACTION", "OUTCOME", "ACTOR"],
            vec![
                "7",
                "2025-11-06T03:33:20.123Z",
                "mgt.session.created",
                "8",
                "succeeded",
                "principal:pr_00000000000000000000000002"
            ],
            vec![
                "8",
                "2025-11-06T03:33:20.123Z",
                "mgt.session.login_failed",
                "8",
                "denied:AUZ_LOGIN_FAILED",
                "anonymous"
            ],
            vec!["9", "-", "UNREADABLE", "-", "-", "-"],
            vec!["12", "-", "-", "0", "denied:AUZ_LOGIN_FAILED", "anonymous"],
        ]
    );
    // the columns line up
    let kind_col = t.lines().next().unwrap().find("KIND").unwrap();
    assert!(
        t.lines()
            .skip(1)
            .all(|l| l.get(kind_col..kind_col + 1).is_some_and(|c| c != " ")),
        "{t}"
    );
    // extra members at the top level and inside an item still render the same table
    let extra = AUDIT
        .replacen(r#""items""#, r#""future":{"a":[1]},"items""#, 1)
        .replacen(r#""position":"7""#, r#""x":1,"position":"7""#, 1);
    assert_ne!(extra, AUDIT);
    assert_eq!(audit_table(extra.as_bytes()), Some(t));
    assert_eq!(audit_table(br#"{"x":1}"#), None);
    assert_eq!(audit_table(b"not json"), None);
}

/// `system audit list` end to end against the serving double: it sends exactly the list request with the query words
/// given, prints the table and the next cursor on stderr; `--output json` prints the body byte-equal (and still the
/// cursor on stderr); a 401 prints the raw problem and exits 3 with no cursor line.
#[test]
fn system_audit_list_runs_readiness_free_against_the_double() {
    let cmd = || Command::SystemAuditList {
        page_size: Some("1".to_owned()),
        cursor: None,
    };
    let cursor_lines = |err: &str| -> Vec<String> {
        err.lines()
            .filter(|l| l.contains("next cursor"))
            .map(str::to_owned)
            .collect()
    };
    let (code, out, lines, err) = run_seq_err(
        cmd(),
        Output::Table,
        vec![(200, AUDIT.to_owned())],
        "audit-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/system/audit?page_size=1 HTTP/1.1".to_owned()]
    );
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out, audit_table(AUDIT.as_bytes()).unwrap());
    assert_eq!(
        cursor_lines(&err),
        vec!["next cursor: 0100000000000000".to_owned()],
        "the cursor goes to stderr: {err}"
    );
    assert!(!out.contains("0100000000000000"), "and not to stdout");

    let (code, out, lines, err) = run_seq_err(
        cmd(),
        Output::Json,
        vec![(200, AUDIT.to_owned())],
        "audit-json",
    );
    assert_eq!((code, lines.len()), (0, 1));
    assert_eq!(out, AUDIT.as_bytes(), "json is the body unchanged");
    assert_eq!(
        cursor_lines(&err),
        vec!["next cursor: 0100000000000000".to_owned()],
        "{err}"
    );

    // the last page: a null next_cursor prints no cursor line
    let last = AUDIT.replacen(
        r#""next_cursor":"0100000000000000""#,
        r#""next_cursor":null"#,
        1,
    );
    assert_ne!(last, AUDIT);
    for (output, tag) in [
        (Output::Table, "audit-last"),
        (Output::Json, "audit-last-j"),
    ] {
        let (code, _, lines, err) = run_seq_err(cmd(), output, vec![(200, last.clone())], tag);
        assert_eq!((code, lines.len()), (0, 1));
        assert!(cursor_lines(&err).is_empty(), "{err}");
    }

    let (code, out, lines, err) = run_seq_err(
        cmd(),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "audit-401",
    );
    assert_eq!((code, lines.len()), (3, 1));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
    assert!(cursor_lines(&err).is_empty(), "{err}");
}

/// S4.22 step 2: `system metrics` parses with no word or option after it; an extra word, `--cursor`, `--page-size` and
/// `--node` are usage errors; the target is exactly `GET /v1/system/metrics` with no query.
#[test]
fn the_metrics_verb_parses() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["system", "metrics"]), Ok(Command::SystemMetrics));
    // --output stays accepted (S6-R9)
    assert_eq!(
        parse_argv(&[&g[..], &["--output", "json", "system", "metrics"]].concat())
            .map(|r| (r.command, r.output)),
        Ok((Command::SystemMetrics, Output::Json))
    );
    for bad in [
        &["system", "metrics", "x"][..],
        &["system", "metrics", "--cursor", "1"],
        &["system", "metrics", "--page-size", "1"],
        &["system", "metrics", "--node", ND],
        &["system", "metric"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("\n          system metrics\n"));
    assert_eq!(
        get_target(&Command::SystemMetrics),
        Some("/v1/system/metrics".to_owned())
    );
}

/// A system-scope exposition as the agent serves it: no trailing newline is added by the CLI, so the last byte is the
/// renderer's own.
const EXPOSITION: &str = "# HELP nvstx_core_memory_bytes CPU and memory pressure (MVP §16 L1093); RSS/PSS/cgroup (ADMIN §1.2 L52)\n\
# TYPE nvstx_core_memory_bytes gauge\n\
nvstx_core_memory_bytes{service=\"agent\",kind=\"rss\"} 1263616\n";

/// A 403 `AUZ_DENIED` problem, as the agent renders it.
const FORBIDDEN: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// `system metrics` end to end against the serving double: it sends exactly `GET /v1/system/metrics HTTP/1.1`; stdout
/// is the text body byte for byte in table and json mode alike (no newline added), and an empty exposition prints
/// nothing. A 403 problem prints the problem, says "HTTP 403" on stderr and exits by the problem's kind.
#[test]
fn system_metrics_runs_against_the_double() {
    const TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";
    for (output, tag) in [(Output::Table, "metrics-t"), (Output::Json, "metrics-j")] {
        let (code, out, lines, _) = run_seq_typed(
            Command::SystemMetrics,
            output,
            vec![(200, EXPOSITION.to_owned())],
            TEXT,
            tag,
        );
        assert_eq!(code, 0, "{output:?}");
        assert_eq!(lines, vec!["GET /v1/system/metrics HTTP/1.1".to_owned()]);
        assert_eq!(out, EXPOSITION.as_bytes(), "{output:?}: byte for byte");
    }
    let (code, out, _, _) = run_seq_typed(
        Command::SystemMetrics,
        Output::Table,
        vec![(200, String::new())],
        TEXT,
        "metrics-empty",
    );
    assert_eq!((code, out), (0, Vec::new()));

    let (code, out, lines, err) = run_seq_err(
        Command::SystemMetrics,
        Output::Table,
        vec![(403, FORBIDDEN.to_owned())],
        "metrics-403",
    );
    assert_eq!(lines.len(), 1);
    assert_eq!(code, problem_exit(FORBIDDEN.as_bytes()));
    assert!(code != 0 && code != EXIT_INTERNAL, "exits by kind: {code}");
    assert!(err.contains("HTTP 403"), "{err}");
    assert_eq!(out, format!("{FORBIDDEN}\n").into_bytes());
}

/// A resource policy view v1 body.
const RPOL: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","source":"node_config","policy_revision":null,"preset":"empty-core@2","state_budget_bytes":"16777216","staging_budget_bytes":"18446744073709551615","enforced":{"staging_budget_bytes":"2147483648","state_budget_bytes":null}}"#;

/// `node resource-policy get [--node <node_id>]` parses, `--node` belongs to it, a bad `--node` and an unknown verb
/// are usage errors, and the table renders the view v1 with exact byte integers and `-` for the null revision; a body
/// with an extra member still renders the same table (a response view tolerates unknown members).
#[test]
fn the_resource_policy_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "resource-policy", "get"]),
        Ok(Command::NodeResourcePolicy(None))
    );
    assert_eq!(
        parse(&["node", "resource-policy", "get", "--node", ND]),
        Ok(Command::NodeResourcePolicy(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "resource-policy", "get", "--node", "x"][..],
        &[
            "node",
            "resource-policy",
            "get",
            "--node",
            "cb_00000000000000000000000001",
        ],
        &["node", "resource-policy", "get", "--node"],
        &["node", "resource-policy", "get", ND],
        &["node", "resource-policy"],
        &["node", "resource-policy", "show"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node resource-policy get [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeResourcePolicy(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/resource-policy"))
    );
    assert_eq!(get_target(&Command::NodeResourcePolicy(None)), None);

    let row = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let t = resource_policy_table(RPOL.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&t),
        vec![
            row("NODE", ND),
            row("SOURCE", "node_config"),
            row("REVISION", "-"),
            row("PRESET", "empty-core@2"),
            row("STATE-BUDGET", "16777216"),
            row("STAGING-BUDGET", "18446744073709551615"),
            row("ENFORCED-STAGING", "2147483648"),
            row("ENFORCED-STATE", "-"),
        ]
    );
    // an enforced state budget renders its integer instead of `-`
    let set = RPOL.replacen(
        r#""state_budget_bytes":null"#,
        r#""state_budget_bytes":"16777216""#,
        1,
    );
    assert_ne!(set, RPOL);
    let ts = resource_policy_table(set.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&ts).last(),
        Some(&row("ENFORCED-STATE", "16777216"))
    );
    // the values line up in one column
    // (the value ends its line; rfind, since a `-` value also occurs inside the key ENFORCED-STATE)
    let cols: std::collections::BTreeSet<usize> = t
        .lines()
        .zip(topo_rows(&t))
        .map(|(l, (_, v))| l.rfind(&v).unwrap())
        .collect();
    assert_eq!(cols.len(), 1, "{t}");
    // an extra member, at the top level, still renders the same table
    let extra = RPOL.replacen(r#""source""#, r#""future_member":{"a":[1]},"source""#, 1);
    assert_ne!(extra, RPOL);
    assert_eq!(resource_policy_table(extra.as_bytes()), Some(t));
    // a body that is not the view is not a table (the raw body prints)
    assert_eq!(resource_policy_table(br#"{"x":1}"#), None);
    assert_eq!(resource_policy_table(b"not json"), None);
}

/// `node resource-policy get` end to end against the serving double. ALLOW: without `--node` the run sends
/// `GET /v1/readiness`, then the resource-policy item under the readiness answer's `node_id`, on the same session, and
/// prints the key/value table, also for a body with an extra member; with `--node` and `--output json` it sends exactly
/// the item and prints the body byte-equal. DENY: a 401 prints the raw problem (no table) and exits by it (3).
#[test]
fn node_resource_policy_get_runs_readiness_then_the_item() {
    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/resource-policy HTTP/1.1");
    let extra = RPOL.replacen(r#""preset""#, r#""x":1,"preset""#, 1);
    for (body, name) in [(RPOL.to_owned(), "rpol-table"), (extra, "rpol-extra")] {
        let (code, out, lines) = run_seq(
            Command::NodeResourcePolicy(None),
            Output::Table,
            vec![(200, ready.clone()), (200, body)],
            name,
        );
        assert_eq!(code, 0, "{name}");
        assert_eq!(
            lines,
            vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
        );
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            resource_policy_table(RPOL.as_bytes()).unwrap(),
            "{name}"
        );
        assert!(out.contains("18446744073709551615"), "{out}");
        assert!(!out.contains('{'), "a table, not the body: {out}");
    }

    let (code, out, lines) = run_seq(
        Command::NodeResourcePolicy(Some(ND.to_owned())),
        Output::Json,
        vec![(200, RPOL.to_owned())],
        "rpol-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, RPOL.as_bytes(), "json is the body unchanged");

    // DENY: a refused item prints its problem as is, never a table
    let (code, out, lines) = run_seq(
        Command::NodeResourcePolicy(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "rpol-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

const ND: &str = "nd_00000000000000000000000001";

/// Serves one connection per answer, in order: each keeps the request head and answers `(status, body)`, a 2xx as
/// `ok_type` (`application/json` for every JSON route; the metrics route's text exposition otherwise).
fn serve_seq(
    cfg: Arc<ServerConfig>,
    answers: Vec<(u16, String)>,
    ok_type: &'static str,
) -> (u16, std::sync::mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((tcp, _)) = l.accept() else { return };
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut b).unwrap_or(0) == 0 {
                    return;
                }
                head.push(b[0]);
            }
            let _ = tx.send(String::from_utf8(head).unwrap());
            let kind = if status < 300 {
                ok_type
            } else {
                "application/problem+json"
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx)
}

/// The request lines a run sent, in order, and the run's exit and stdout.
fn run_seq(
    command: Command,
    output: Output,
    answers: Vec<(u16, String)>,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>) {
    let (code, out, lines, _) = run_seq_err(command, output, answers, tag);
    (code, out, lines)
}

/// `run_seq`, also returning what the run wrote to stderr.
fn run_seq_err(
    command: Command,
    output: Output,
    answers: Vec<(u16, String)>,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>, String) {
    run_seq_typed(command, output, answers, "application/json", tag)
}

/// `run_seq_err` against a double that answers a 2xx as `ok_type`.
fn run_seq_typed(
    command: Command,
    output: Output,
    answers: Vec<(u16, String)>,
    ok_type: &'static str,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>, String) {
    run_seq_full(command, output, None, Pace::REAL, answers, ok_type, tag)
}

/// `run_seq_err` with `--wait`'s limit `wait` and the pacing `pace` (WP-D1-14).
fn run_seq_waiting(
    command: Command,
    output: Output,
    wait: Option<Duration>,
    pace: Pace,
    answers: Vec<(u16, String)>,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>, String) {
    run_seq_full(
        command,
        output,
        wait,
        pace,
        answers,
        "application/json",
        tag,
    )
}

/// `--wait`'s limit, the pacing and the 2xx content type together.
fn run_seq_full(
    command: Command,
    output: Output,
    wait: Option<Duration>,
    pace: Pace,
    answers: Vec<(u16, String)>,
    ok_type: &'static str,
    tag: &str,
) -> (u8, Vec<u8>, Vec<String>, String) {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let n = answers.len();
    let (port, heads) = serve_seq(cfg, answers, ok_type);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = command;
    r.output = output;
    r.wait = wait;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_paced(&r, &process_owns, pace, &mut out, &mut err);
    let mut lines = Vec::new();
    while lines.len() < n {
        let Ok(h) = heads.recv_timeout(Duration::from_millis(200)) else {
            break;
        };
        assert!(
            h.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
            "same session: {h}"
        );
        lines.push(h.lines().next().unwrap_or_default().to_owned());
    }
    let _ = std::fs::remove_dir_all(d);
    (code, out, lines, String::from_utf8(err).unwrap())
}

/// `node show [<node_id>]` (S6-R8). ALLOW: without an ID the run sends `GET /v1/readiness`, then the node item under
/// the readiness answer's `node_id`, with the same token, and prints the node body; with an ID it sends exactly the
/// item. DENY: a malformed ID or an extra word is a usage error with no connection; a readiness answer without a valid
/// `nd_` ID stops after that one request (exit 1), and a refused readiness exits by its problem (3) without a second
/// request.
#[test]
fn node_show_reads_readiness_then_the_node() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["node", "show"]), Ok(Command::NodeShow(None)));
    assert_eq!(
        parse(&["node", "show", ND]),
        Ok(Command::NodeShow(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "show", "cb_00000000000000000000000001"][..],
        &["node", "show", "../footprint"],
        &["node", "show", ND, "x"],
        &["node", "show", "--resume", PU],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node show [<node_id>]"));

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let view = format!(r#"{{"node_id":"{ND}","installed_count":0}}"#);
    let item = format!("GET /v1/system/nodes/{ND} HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeShow(None),
        Output::Table,
        vec![(200, ready.clone()), (200, view.clone())],
        "nodeshow",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, format!("{view}\n").into_bytes(), "only the node body");

    let (code, out, lines) = run_seq(
        Command::NodeShow(Some(ND.to_owned())),
        Output::Table,
        vec![(200, view.clone())],
        "nodeshow-id",
    );
    assert_eq!((code, lines), (0, vec![item]));
    assert_eq!(out, format!("{view}\n").into_bytes());

    // DENY: a readiness answer that names no valid node ID sends nothing more
    let (code, out, lines) = run_seq(
        Command::NodeShow(None),
        Output::Table,
        vec![
            (
                200,
                r#"{"node_id":"cb_00000000000000000000000001"}"#.to_owned(),
            ),
            (200, view.clone()),
        ],
        "nodeshow-bad",
    );
    assert_eq!((code, lines.len()), (1, 1), "{lines:?}");
    assert!(out.is_empty());
    // DENY: a refused readiness exits by its problem, with no second request
    let (code, out, lines) = run_seq(
        Command::NodeShow(None),
        Output::Json,
        vec![(401, PROBLEM.to_owned()), (200, view)],
        "nodeshow-401",
    );
    assert_eq!((code, lines.len()), (3, 1), "{lines:?}");
    assert_eq!(out, PROBLEM.as_bytes());
}

/// `--output agent|table|json|raw` (S6-R9; S2.19 slice 2), for every remote verb. ALLOW: `json` prints the response
/// body bytes unchanged (byte-equal, no added newline) for `health show`, `readiness show` and `node show`, while
/// `table` is the body and a newline; `agent` is the default (D1: `main` prints the envelope, `crate::agent`'s tests).
/// DENY: `yaml`, an unknown value, a missing value and a repeated flag are usage errors.
#[test]
fn the_output_flag_is_table_or_json() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |extra: &[&str]| parse_argv(&[&g[..], extra, &["health", "show"]].concat());
    // S2.19 slice 2 (D1): the default is `agent`, with no TTY sniffing
    assert_eq!(parse(&[]).map(|r| r.output), Ok(Output::Agent));
    assert_eq!(
        parse(&["--output", "agent"]).map(|r| r.output),
        Ok(Output::Agent)
    );
    assert_eq!(
        parse(&["--output", "raw"]).map(|r| r.output),
        Ok(Output::Raw)
    );
    assert_eq!(
        parse(&["--output", "table"]).map(|r| r.output),
        Ok(Output::Table)
    );
    assert_eq!(
        parse(&["--output", "json"]).map(|r| r.output),
        Ok(Output::Json)
    );
    // the flag is global: it may follow the command words
    assert_eq!(
        parse_argv(&[&g[..], &["readiness", "show", "--output", "json"]].concat())
            .map(|r| r.output),
        Ok(Output::Json)
    );
    for bad in [
        &["--output", "yaml"][..],
        &["--output", "JSON"],
        &["--output", ""],
        &["--output"],
        &["--output", "json", "--output", "json"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(
        parse(&["--output", "yaml"])
            .unwrap_err()
            .contains("not supported")
    );
    assert!(USAGE.contains("[--output agent|table|json|raw]"));

    // bytes a re-encoding would change: member order, spacing, an exact number token and an escaped slash
    let body = r#"{ "z":1, "status" :"pass","n":12345678901234567890.000,"p":"\/v1"}"#.to_owned();
    for (command, answers) in [
        (Command::HealthShow, vec![(200, body.clone())]),
        (Command::ReadinessShow, vec![(200, body.clone())]),
        (
            Command::NodeShow(None),
            vec![
                (200, format!(r#"{{"node_id":"{ND}"}}"#)),
                (200, body.clone()),
            ],
        ),
    ] {
        let (code, out, _) = run_seq(command.clone(), Output::Json, answers.clone(), "outjson");
        assert_eq!(code, 0, "{command:?}");
        assert_eq!(
            out,
            body.as_bytes(),
            "{command:?}: json is the body unchanged"
        );
        let (code, out, _) = run_seq(command.clone(), Output::Table, answers, "outtable");
        assert_eq!(code, 0, "{command:?}");
        assert_eq!(out, format!("{body}\n").into_bytes(), "{command:?}");
    }
}

/// CT-MGT-41 (CLI part): `readiness show` prints the single-card profile's limitation codes and `ha` `none` as the
/// agent sent them, in table and JSON output.
#[test]
fn readiness_show_prints_the_single_card_profile_and_no_ha() {
    let body = r#"{"installed_count":0,"profile":{"name":"single_node_development","single_node_development":["no_node_failure_tolerance","no_independent_successor","single_publisher","no_production_durability","direct_ingress_without_haproxy"]},"ha":"none"}"#;
    for output in [Output::Table, Output::Json] {
        let (code, out, _) = run_seq(
            Command::ReadinessShow,
            output,
            vec![(200, body.to_owned())],
            "ready41",
        );
        assert_eq!(code, 0, "{output:?}");
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(r#""single_node_development":["no_node_failure_tolerance","#),
            "{out}"
        );
        assert!(out.contains(r#""ha":"none""#), "{out}");
    }
}

/// `system health show`, `node roles [<node_id>]` and `node services [<node_id>]` (S6-R12). ALLOW: each verb parses
/// and builds its request (`GET /v1/system/health`, `.../nodes/<id>/roles`, `.../nodes/<id>/services`); without an ID
/// the readiness request goes first and the item uses the ID it names, on the same session; `--output json` prints
/// `system health show`'s and `node roles`'s body byte-equal. DENY: a malformed ID, an extra word and a refused
/// readiness (exit 3, no second request) stop the verb.
#[test]
fn the_health_roles_and_services_verbs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["system", "health", "show"]),
        Ok(Command::SystemHealthShow)
    );
    assert_eq!(parse(&["node", "roles"]), Ok(Command::NodeRoles(None)));
    assert_eq!(
        parse(&["node", "roles", ND]),
        Ok(Command::NodeRoles(Some(ND.to_owned())))
    );
    assert_eq!(
        parse(&["node", "services"]),
        Ok(Command::NodeServices(None))
    );
    assert_eq!(
        parse(&["node", "services", ND]),
        Ok(Command::NodeServices(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "roles", "cb_00000000000000000000000001"][..],
        &["node", "services", "../footprint"],
        &["node", "roles", ND, "x"],
        &["system", "health"],
        &["system", "health", "show", "x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    for verb in [
        "node roles [<node_id>]",
        "node services [<node_id>]",
        "system health show",
    ] {
        assert!(USAGE.contains(verb), "{verb}");
    }
    assert_eq!(
        get_target(&Command::SystemHealthShow).as_deref(),
        Some("/v1/system/health")
    );

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    // bytes a re-encoding would change: spacing and an escaped slash
    let body = r#"{ "node_id" :"x","p":"\/v1"}"#.to_owned();
    for (none, some, suffix) in [
        (
            Command::NodeRoles(None),
            Command::NodeRoles(Some(ND.to_owned())),
            "roles",
        ),
        (
            Command::NodeServices(None),
            Command::NodeServices(Some(ND.to_owned())),
            "services",
        ),
    ] {
        let item = format!("GET /v1/system/nodes/{ND}/{suffix} HTTP/1.1");
        let (code, out, lines) = run_seq(
            none.clone(),
            Output::Json,
            vec![(200, ready.clone()), (200, body.clone())],
            suffix,
        );
        assert_eq!(code, 0, "{none:?}");
        assert_eq!(
            lines,
            vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
        );
        assert_eq!(out, body.as_bytes(), "{none:?}: json is the body unchanged");
        let (code, _, lines) = run_seq(some, Output::Table, vec![(200, body.clone())], suffix);
        assert_eq!((code, lines), (0, vec![item]));
        // DENY: a refused readiness exits by its problem, with no second request
        let (code, _, lines) = run_seq(
            none,
            Output::Table,
            vec![(401, PROBLEM.to_owned()), (200, body.clone())],
            suffix,
        );
        assert_eq!((code, lines.len()), (3, 1), "{lines:?}");
    }
    let (code, out, lines) = run_seq(
        Command::SystemHealthShow,
        Output::Json,
        vec![(200, body.clone())],
        "syshealth",
    );
    assert_eq!(code, 0);
    assert_eq!(lines, vec!["GET /v1/system/health HTTP/1.1".to_owned()]);
    assert_eq!(out, body.as_bytes());
}

/// `node capabilities [<node_id>]` (ruling R24). ALLOW: the verb parses and builds `GET .../nodes/<id>/capabilities`;
/// without an ID the readiness request goes first and the item uses the ID it names, on the same session; `--output
/// json` prints the body byte-equal. DENY: a malformed ID, an extra word and `--node` are usage errors, and a refused
/// readiness (exit 3, no second request) or a refused item (exit 3) stops the verb.
#[test]
fn the_node_capabilities_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "capabilities"]),
        Ok(Command::NodeCapabilities(None))
    );
    assert_eq!(
        parse(&["node", "capabilities", ND]),
        Ok(Command::NodeCapabilities(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "capabilities", "cb_00000000000000000000000001"][..],
        &["node", "capabilities", "../footprint"],
        &["node", "capabilities", ND, "x"],
        &["node", "capabilities", "--node", ND],
        &["node", "capability"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node capabilities [<node_id>]"));
    assert_eq!(
        get_target(&Command::NodeCapabilities(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/capabilities"))
    );
    assert_eq!(get_target(&Command::NodeCapabilities(None)), None);

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    // bytes a re-encoding would change: spacing and an escaped slash
    let body = r#"{ "node_id" :"x","integrations":[],"p":"\/v1"}"#.to_owned();
    let item = format!("GET /v1/system/nodes/{ND}/capabilities HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeCapabilities(None),
        Output::Json,
        vec![(200, ready.clone()), (200, body.clone())],
        "nodecaps",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, body.as_bytes(), "json is the body unchanged");
    let (code, out, lines) = run_seq(
        Command::NodeCapabilities(Some(ND.to_owned())),
        Output::Table,
        vec![(200, body.clone())],
        "nodecaps-id",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, format!("{body}\n").into_bytes());
    // DENY: a refused readiness exits by its problem, with no second request
    let (code, _, lines) = run_seq(
        Command::NodeCapabilities(None),
        Output::Table,
        vec![(401, PROBLEM.to_owned()), (200, body.clone())],
        "nodecaps-401",
    );
    assert_eq!((code, lines.len()), (3, 1), "{lines:?}");
    // DENY: a refused item exits by its problem, the body printed
    let (code, out, lines) = run_seq(
        Command::NodeCapabilities(Some(ND.to_owned())),
        Output::Json,
        vec![(401, PROBLEM.to_owned())],
        "nodecaps-item401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, PROBLEM.as_bytes());
}

/// `trust show` (S1.6 S6-R21). ALLOW: the verb parses and sends `GET /v1/system/trust` on the session; `--output json`
/// prints the body byte-equal and `table` adds the newline. DENY: an extra or missing word is a usage error, and a
/// refused request (401) exits 3 with the problem body.
#[test]
fn the_trust_show_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["trust", "show"]), Ok(Command::TrustShow));
    // S2.19 slice 13: `trust get` is the declarative read, the same request
    assert_eq!(parse(&["trust", "get"]), Ok(Command::TrustShow));
    for bad in [
        &["trust"][..],
        &["trust", "show", "x"],
        &["trust", "get", "x"],
        &["trust", "list"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("trust show"));
    assert_eq!(
        get_target(&Command::TrustShow).as_deref(),
        Some("/v1/system/trust")
    );
    // bytes a re-encoding would change: spacing, member order and an escaped slash
    let body = r#"{ "source" :"operator","generation":"7","p":"\/v1"}"#.to_owned();
    let line = vec!["GET /v1/system/trust HTTP/1.1".to_owned()];
    let (code, out, lines) = run_seq(
        Command::TrustShow,
        Output::Json,
        vec![(200, body.clone())],
        "trustjson",
    );
    assert_eq!((code, &lines), (0, &line));
    assert_eq!(out, body.as_bytes(), "json is the body unchanged");
    let (code, out, _) = run_seq(
        Command::TrustShow,
        Output::Table,
        vec![(200, body.clone())],
        "trusttable",
    );
    assert_eq!(code, 0);
    assert_eq!(out, format!("{body}\n").into_bytes());
    // DENY: a refused request exits by its problem
    let (code, out, lines) = run_seq(
        Command::TrustShow,
        Output::Json,
        vec![(401, PROBLEM.to_owned())],
        "trust401",
    );
    assert_eq!((code, lines), (3, line));
    assert_eq!(out, PROBLEM.as_bytes());
}

const OP: &str = "op_00000000000000000000000001";

/// `operations list` and `operations show <op_id>` (S6-R17). ALLOW: both verbs parse and send
/// `GET /v1/operations` and `GET /v1/operations/<op_id>` on the session; `--output json` prints each body byte-equal,
/// `table` adds the newline. DENY: an ID that is not canonical `op_…` text (another kind, a path, empty-ish, lower
/// case) or an extra word is a usage error, which `main` exits by with 2 before any connection.
#[test]
fn the_operations_verbs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["operations", "list"]), Ok(Command::OperationsList));
    assert_eq!(
        parse(&["operations", "show", OP]),
        Ok(Command::OperationShow(OP.to_owned()))
    );
    for bad in [
        &["operations", "show", ND][..],
        &["operations", "show", "../system/footprint"],
        &["operations", "show", "op_"],
        &["operations", "show", "op_00000000000000000000000001x"],
        &["operations", "show"],
        &["operations", "list", "x"],
        &["operations", "show", OP, "x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(EXIT_USAGE, 2);
    for verb in ["operations list", "operations show <op_id>"] {
        assert!(USAGE.contains(verb), "{verb}");
    }
    assert_eq!(
        get_target(&Command::OperationsList).as_deref(),
        Some("/v1/operations")
    );
    assert_eq!(
        get_target(&Command::OperationShow(OP.to_owned())).as_deref(),
        Some(format!("/v1/operations/{OP}").as_str())
    );

    // bytes a re-encoding would change: spacing, an escaped slash and a long exact number
    let body =
        r#"{ "operations" :[{"operation_id":"x","p":"\/v1","n":18446744073709551615}]}"#.to_owned();
    for (command, line, tag) in [
        (
            Command::OperationsList,
            "GET /v1/operations HTTP/1.1".to_owned(),
            "opslist",
        ),
        (
            Command::OperationShow(OP.to_owned()),
            format!("GET /v1/operations/{OP} HTTP/1.1"),
            "opshow",
        ),
    ] {
        let (code, out, lines) = run_seq(
            command.clone(),
            Output::Json,
            vec![(200, body.clone())],
            tag,
        );
        assert_eq!((code, lines), (0, vec![line.clone()]), "{command:?}");
        assert_eq!(
            out,
            body.as_bytes(),
            "{command:?}: json is the body unchanged"
        );
        let (code, out, _) = run_seq(command, Output::Table, vec![(200, body.clone())], tag);
        assert_eq!(code, 0);
        assert_eq!(out, format!("{body}\n").into_bytes());
    }
}

/// The pacing the `--wait` run tests use: a few milliseconds, so each stays well under 2 s.
const FAST: Pace = Pace {
    first: Duration::from_millis(2),
    cap: Duration::from_millis(8),
};

/// An `Operation` body (S6-R14 wire form) in `state`, with `more` (`,"k":v` members) appended at the top level.
fn op_body(state: &str, more: &str) -> String {
    format!(
        r#"{{"id":"{OP}","kind":"upload_complete","state":"{state}","target":{{"href":"/v1/system/plugin-packages/uploads/pu_00000000000000000000000001"}},"origin":"http_node","cancellable":false,"development_epoch":"1","accepted_at":"2026-11-08T00:00:00.000Z","result_links":[]{more}}}"#
    )
}

/// The request line of every poll.
fn op_line() -> String {
    format!("GET /v1/operations/{OP} HTTP/1.1")
}

/// The most polls `wait_operation` can make within `limit` at `pace` (remote.rs `wait_operation`: a poll, then a pause
/// of `pace.first`, doubling up to `pace.cap`, each pause clamped to the deadline; the poll after the clamped pause is
/// the last). `std::thread::sleep` never returns early and every exchange takes time, so a slow builder only lowers
/// the real count: the bound holds under any load.
fn most_polls(limit: Duration, pace: Pace) -> usize {
    let (mut slept, mut pause, mut polls) = (Duration::ZERO, pace.first, 1);
    while slept < limit {
        slept += pause.min(limit - slept);
        pause = pause.saturating_mul(2).min(pace.cap);
        polls += 1;
    }
    polls
}

/// How many stderr lines are exactly `line`.
fn count_lines(err: &str, line: &str) -> usize {
    err.lines().filter(|l| *l == line).count()
}

/// `operations show <op_id> --wait[=<seconds>]` grammar (WP-D1-14, SEAM-17 §3.24.1). ALLOW: the bare flag (300 s, as
/// upload's POLL_CAP) and `--wait=<n>` for n in 1..=3600, before, between or after the words and the global flags;
/// without the flag `wait` is `None`. DENY, each a usage error (exit 2 in `main`, before any connection): 0, 3601, a
/// non-number (`x`, empty, `+5`, `1.5`, `-1`), a separate-argument value, a repeated flag, and the flag on any other
/// command (`operations list`, `node show`, `health show`).
#[test]
fn operations_show_wait_grammar() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat());
    let show = Command::OperationShow(OP.to_owned());
    for (argv, want) in [
        (&["operations", "show", OP, "--wait"][..], 300),
        (&["--wait", "operations", "show", OP], 300),
        (&["operations", "--wait=10", "show", OP], 10),
        (&["operations", "show", OP, "--wait=1"], 1),
        (&["operations", "show", OP, "--wait=3600"], 3600),
        (&["operations", "show", OP, "--wait=0010"], 10),
    ] {
        let r = parse(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        assert_eq!(r.command, show, "{argv:?}");
        assert_eq!(r.wait, Some(Duration::from_secs(want)), "{argv:?}");
    }
    assert_eq!(WAIT_DEFAULT, upload::POLL_CAP);
    assert_eq!(WAIT_DEFAULT, Duration::from_secs(300));
    // the flag before the global flags too
    let r = parse_argv(&[&["--wait=5"][..], &g[..], &["operations", "show", OP]].concat()).unwrap();
    assert_eq!(r.wait, Some(Duration::from_secs(5)));
    assert_eq!(parse(&["operations", "show", OP]).unwrap().wait, None);

    for bad in [
        &["operations", "show", OP, "--wait=0"][..],
        &["operations", "show", OP, "--wait=3601"],
        &["operations", "show", OP, "--wait=x"],
        &["operations", "show", OP, "--wait="],
        &["operations", "show", OP, "--wait=+5"],
        &["operations", "show", OP, "--wait=1.5"],
        &["operations", "show", OP, "--wait=-1"],
        &["operations", "show", OP, "--wait=99999999999999999999999"],
        &["operations", "show", OP, "--wait", "10"],
        &["operations", "show", OP, "--wait", "--wait"],
        &["operations", "show", OP, "--wait=5", "--wait=5"],
        &["--wait", "operations", "show", OP, "--wait=5"],
        &["operations", "list", "--wait"],
        &["operations", "list", "--wait=10"],
        &["node", "show", "--wait"],
        &["node", "show", ND, "--wait=5"],
        &["health", "show", "--wait=5"],
        &["operations", "show", "--wait"],
        &["operations", "show", OP, "--waits"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("operations show <op_id> [--wait[=<seconds>]]"));
}

/// `--wait` polls queued → running → succeeded (WP-D1-14): exit 0 after exactly three requests, every one `GET
/// /v1/operations/<id>` on the session; stdout is the third body only (json: byte-equal; table: with the newline); the
/// identity line is printed once, and stderr names each state once.
#[test]
fn wait_polls_until_succeeded() {
    let bodies = [
        op_body("queued", ""),
        op_body("running", ""),
        op_body("succeeded", r#","finished_at":"2026-11-08T00:00:01.000Z""#),
    ];
    for (output, want) in [
        (Output::Json, bodies[2].clone().into_bytes()),
        (Output::Table, format!("{}\n", bodies[2]).into_bytes()),
    ] {
        let (code, out, lines, err) = run_seq_waiting(
            Command::OperationShow(OP.to_owned()),
            output,
            Some(Duration::from_secs(10)),
            FAST,
            bodies.iter().map(|b| (200, b.clone())).collect(),
            "wait-ok",
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(lines, vec![op_line(); 3]);
        assert_eq!(out, want, "{output:?}");
        for s in ["queued", "running", "succeeded"] {
            assert_eq!(
                count_lines(&err, &format!("operation {OP}: {s}")),
                1,
                "{err}"
            );
        }
        assert_eq!(
            err.lines().filter(|l| l.starts_with("node nd_")).count(),
            1,
            "{err}"
        );
    }
}

/// A failed operation exits by its `error.detail_code`'s registered kind (SEAM-20 §3.26, effect none):
/// `PF_CHECKSUM_MISMATCH` (`integrity_failure`) 14 and `MGT_MODE_ENTRY_REJECTED` (`state_conflict`) 6, the kinds read
/// from the registry and the numbers written here. A failed operation without `error`, or with a code the registry
/// does not know, exits 1. Each prints the failed body and stops after that request.
#[test]
fn wait_exits_by_the_failed_operations_code() {
    for (name, kind, want) in [
        ("PF_CHECKSUM_MISMATCH", ErrorKind::IntegrityFailure, 14),
        ("MGT_MODE_ENTRY_REJECTED", ErrorKind::StateConflict, 6),
    ] {
        assert_eq!(registry::lookup_name(name).map(|e| e.kind()), Some(kind));
        let failed = op_body(
            "failed",
            &format!(
                r#","finished_at":"2026-11-08T00:00:01.000Z","error":{{"detail_code":"{name}"}}"#
            ),
        );
        let (code, out, lines, err) = run_seq_waiting(
            Command::OperationShow(OP.to_owned()),
            Output::Json,
            Some(Duration::from_secs(10)),
            FAST,
            vec![(200, op_body("running", "")), (200, failed.clone())],
            "wait-failed",
        );
        assert_eq!(code, want, "{name}: {err}");
        assert_eq!(lines, vec![op_line(); 2]);
        assert_eq!(out, failed.as_bytes());
        assert_eq!(
            count_lines(&err, &format!("operation {OP}: failed: {name}")),
            1,
            "{err}"
        );
    }
    for more in [
        r#","finished_at":"2026-11-08T00:00:01.000Z""#,
        r#","error":{"detail_code":"NOT_A_REGISTERED_CODE"}"#,
    ] {
        let failed = op_body("failed", more);
        let (code, out, lines, _) = run_seq_waiting(
            Command::OperationShow(OP.to_owned()),
            Output::Json,
            Some(Duration::from_secs(10)),
            FAST,
            vec![(200, failed.clone()), (200, op_body("succeeded", ""))],
            "wait-failed-1",
        );
        assert_eq!((code, lines), (1, vec![op_line()]), "{more}");
        assert_eq!(out, failed.as_bytes());
    }
}

/// A cancelled operation exits 13 (`cancelled`, effect none), never 0, after the request that saw it.
#[test]
fn wait_exits_13_on_cancelled() {
    assert_eq!(exit_code(ErrorKind::Cancelled, Effect::None), Some(13));
    let cancelled = op_body("cancelled", "");
    let (code, out, lines, err) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(10)),
        FAST,
        vec![
            (200, op_body("cancelling", "")),
            (200, cancelled.clone()),
            (200, op_body("succeeded", "")),
        ],
        "wait-cancelled",
    );
    assert_eq!((code, lines), (13, vec![op_line(); 2]), "{err}");
    assert_eq!(out, cancelled.as_bytes());
    assert_eq!(count_lines(&err, &format!("operation {OP}: cancelled")), 1);
}

/// Never terminal within the limit (SEAM-20 INV-ERR-26): exit 17 (`EXIT_ACCEPTED`), never 0. With a real 1 s limit the
/// run polls more than once and at most as often as the pacing allows in 1 s, ends after at least 1 s, prints the LAST
/// body it read (each body differs by an extra member, which the read tolerates) and says how to read the outcome. A
/// zero limit stops after the first poll, also for `awaiting_reconciliation` and `queued`.
#[test]
fn wait_times_out_with_17_and_the_last_body() {
    let pace = Pace {
        first: Duration::from_millis(5),
        cap: Duration::from_millis(50),
    };
    let bodies: Vec<String> = (0..400)
        .map(|i| op_body("running", &format!(r#","poll":{i},"future":{{"a":[1]}}"#)))
        .collect();
    let t = Instant::now();
    let (code, out, lines, err) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(1)),
        pace,
        bodies.iter().map(|b| (200, b.clone())).collect(),
        "wait-timeout",
    );
    let ran = t.elapsed();
    assert_eq!(code, EXIT_ACCEPTED, "{err}");
    assert_eq!(EXIT_ACCEPTED, 17);
    assert!(lines.len() >= 2, "{}", lines.len());
    assert!(lines.iter().all(|l| *l == op_line()));
    assert_eq!(
        out,
        bodies[lines.len() - 1].as_bytes(),
        "the last body read"
    );
    assert_eq!(count_lines(&err, &format!("operation {OP}: running")), 1);
    assert!(
        err.contains(&format!(
            "operation {OP}: still running after 1 s; `operations show {OP}` reads the outcome"
        )),
        "{err}"
    );
    assert!(ran >= Duration::from_secs(1), "{ran:?}");
    // the pacing (first pause, doubling, cap, the last pause clamped to the deadline) is checked by the poll count,
    // which load can only lower, not by a wall-clock upper bound a loaded builder breaks (u2445: 3.38 s); then only a
    // hang guard
    let most = most_polls(Duration::from_secs(1), pace);
    assert_eq!(most, 24, "5+10+20+40 ms, then 50 ms pauses to 1 s");
    assert!(lines.len() <= most, "{} polls > {most}", lines.len());
    assert!(ran < Duration::from_secs(30), "{ran:?}");

    for state in ["awaiting_reconciliation", "queued"] {
        let body = op_body(state, "");
        let (code, out, lines, err) = run_seq_waiting(
            Command::OperationShow(OP.to_owned()),
            Output::Json,
            Some(Duration::ZERO),
            FAST,
            vec![(200, body.clone()), (200, op_body("succeeded", ""))],
            "wait-timeout-0",
        );
        assert_eq!((code, lines), (17, vec![op_line()]), "{state}: {err}");
        assert_eq!(out, body.as_bytes());
        assert!(err.contains(&format!("still {state} after 0 s")), "{err}");
    }
}

/// A refusal, an unreadable answer or a lost connection ends the wait. A 404 problem on the first poll exits 5
/// (`not_found`) after exactly one request and prints the problem; an unknown state or a body that is not an
/// operation exits 1 with that body on stdout; the node going away mid-wait exits 13 (a GET: nothing was done).
#[test]
fn wait_stops_on_a_refusal_an_unknown_state_or_a_lost_node() {
    let not_found = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"No such operation.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, out, lines, err) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(10)),
        FAST,
        vec![(404, not_found.to_owned()), (200, op_body("succeeded", ""))],
        "wait-404",
    );
    assert_eq!((code, lines), (5, vec![op_line()]), "{err}");
    assert_eq!(out, not_found.as_bytes());
    assert!(err.contains("HTTP 404"), "{err}");

    for body in [
        op_body("paused", ""),
        r#"{"state":7}"#.to_owned(),
        "not json".to_owned(),
        r#"{"id":"x"}"#.to_owned(),
    ] {
        let (code, out, lines, _) = run_seq_waiting(
            Command::OperationShow(OP.to_owned()),
            Output::Json,
            Some(Duration::from_secs(10)),
            FAST,
            vec![(200, body.clone()), (200, op_body("succeeded", ""))],
            "wait-unknown",
        );
        assert_eq!((code, lines), (1, vec![op_line()]), "{body}");
        assert_eq!(out, body.as_bytes());
    }

    // one answer, then the double stops listening: the second poll gets no connection
    let (code, out, lines, err) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(10)),
        FAST,
        vec![(200, op_body("running", ""))],
        "wait-lost",
    );
    assert_eq!((code, lines), (13, vec![op_line()]), "{err}");
    assert!(out.is_empty());
    assert!(err.contains("no verified connection"), "{err}");
}

/// Views tolerate unknown members (XO ruling, 8 November 2026): a body with extra members at the top level and inside
/// `error` is still read, and a repeated state is named once.
#[test]
fn wait_reads_a_body_with_extra_members() {
    let x = r#","future_member":{"a":[1]}"#;
    let failed = op_body(
        "failed",
        r#","error":{"detail_code":"PF_CHECKSUM_MISMATCH","future":true},"future_member":1"#,
    );
    let (code, out, lines, err) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(10)),
        FAST,
        vec![
            (200, op_body("running", x)),
            (200, op_body("running", x)),
            (200, failed.clone()),
        ],
        "wait-extra",
    );
    assert_eq!((code, lines), (14, vec![op_line(); 3]), "{err}");
    assert_eq!(out, failed.as_bytes());
    assert_eq!(count_lines(&err, &format!("operation {OP}: running")), 1);
    let ok = op_body("succeeded", x);
    let (code, out, _, _) = run_seq_waiting(
        Command::OperationShow(OP.to_owned()),
        Output::Json,
        Some(Duration::from_secs(10)),
        FAST,
        vec![(200, ok.clone())],
        "wait-extra-ok",
    );
    assert_eq!((code, out), (0, ok.into_bytes()));
}

/// An ownership view v1 body with an owner, a record and a delegation.
const OWN: &str = r#"{"node_id":"nd_00000000000000000000000001","registry_generation":"1","owners":[{"owner_id":"1","name":"nv-stx"},{"owner_id":"2","name":"platform-os"}],"records":[{"kind":"clock-servo","resource":"system","generation":"1","state":"assigned","owner_id":"2","delegations":[{"delegate_id":"1","rights":"observe","active":true}]}]}"#;

/// A trust view v1 body with a root, a publisher, a builder and the freshness.
const TRUST: &str = r#"{"authority_scope":"node","source":"operator","revision":"7","policy_class":"pre-release","generation":"7","roots":[{"key_id":"r1","alg":"ed25519","fingerprint":"ab"}],"publishers":[{"publisher_id":"p1","keys":[{"key_id":"k1","alg":"ed25519","fingerprint":"cd"}],"allowed_kinds":["core"],"allowed_classes":["core"]}],"builders":[{"builder_id":"b1","keys":[],"allowed_source_repos":["nv-stx"]}],"freshness":{"sequence":1,"issued_at":"2026-11-08T00:00:00.000Z","expires_at":"2026-11-09T00:00:00.000Z","revoked_digests":[],"revoked_keys":[],"min_security_version":{}},"freshness_max_age_s":86400,"anti_rollback":{}}"#;

/// A response view tolerates unknown members (XO ruling, 8 November 2026). `node ownership list`, `node topology
/// show` and `trust show`, given a body with an extra member at the top level and inside a nested object, still print
/// the table they print for the plain body (ownership and topology: the same rendered table; trust show: the body
/// unchanged), end to end against the serving double, and exit 0.
#[test]
fn the_ownership_topology_and_trust_tables_tolerate_extra_members() {
    let x = r#""future_member":{"a":[1]},"#;
    // ownership: top level, an owner, a record and a delegation
    let own_extra = OWN
        .replacen(
            r#""registry_generation""#,
            &format!(r#"{x}"registry_generation""#),
            1,
        )
        .replacen(r#""name":"nv-stx""#, &format!(r#"{x}"name":"nv-stx""#), 1)
        .replacen(r#""kind""#, &format!(r#"{x}"kind""#), 1)
        .replacen(r#""rights""#, &format!(r#"{x}"rights""#), 1);
    // topology: top level, tags and tag_status
    let topo_extra = TOPO_FULL
        .replacen(r#""instance_label""#, &format!(r#"{x}"instance_label""#), 1)
        .replacen(r#""rack""#, &format!(r#"{x}"rack""#), 1)
        .replacen(r#""state""#, &format!(r#"{x}"state""#), 1);
    assert_eq!(own_extra.matches("future_member").count(), 4);
    assert_eq!(topo_extra.matches("future_member").count(), 3);
    let own_t = ownership_table(OWN.as_bytes()).unwrap();
    let topo_t = topology_table(TOPO_FULL.as_bytes()).unwrap();
    assert_eq!(ownership_table(own_extra.as_bytes()), Some(own_t.clone()));
    assert_eq!(topology_table(topo_extra.as_bytes()), Some(topo_t.clone()));
    for (command, body, table, tag) in [
        (
            Command::NodeOwnership(Some(ND.to_owned())),
            own_extra,
            own_t,
            "own-extra",
        ),
        (
            Command::NodeTopology(Some(ND.to_owned())),
            topo_extra,
            topo_t,
            "topo-extra",
        ),
    ] {
        let (code, out, _) = run_seq(command, Output::Table, vec![(200, body)], tag);
        assert_eq!(code, 0);
        assert_eq!(String::from_utf8(out).unwrap(), table);
    }
    // trust: the view parses with its extras (top level, a root key, a publisher, the freshness) and prints unchanged
    let trust_extra = TRUST
        .replacen(r#""source""#, &format!(r#"{x}"source""#), 1)
        .replacen(r#""key_id":"r1""#, &format!(r#"{x}"key_id":"r1""#), 1)
        .replacen(r#""publisher_id""#, &format!(r#"{x}"publisher_id""#), 1)
        .replacen(r#""sequence""#, &format!(r#"{x}"sequence""#), 1);
    assert_eq!(trust_extra.matches("future_member").count(), 4);
    assert_eq!(
        serde_json::from_str::<nv_stx_mgmt_api::trust::TrustView>(&trust_extra).unwrap(),
        serde_json::from_str::<nv_stx_mgmt_api::trust::TrustView>(TRUST).unwrap()
    );
    let (code, out, lines) = run_seq(
        Command::TrustShow,
        Output::Table,
        vec![(200, trust_extra.clone())],
        "trust-extra",
    );
    assert_eq!(code, 0);
    assert_eq!(lines, vec!["GET /v1/system/trust HTTP/1.1".to_owned()]);
    assert_eq!(out, format!("{trust_extra}\n").into_bytes());
}

/// `search` (S4.2 c). ALLOW: the verb parses into the JSON body it sends, and a page renders as KEY SIZE ETAG
/// LAST-MODIFIED-MS rows. DENY: a missing scope option, a non-decimal `--page-size` and the search options on another
/// verb are usage errors.
#[test]
fn the_search_verb_parses_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let base = [
        "search",
        "--tenant",
        "tn_x",
        "--namespace",
        "ns_y",
        "--bucket",
        "photos",
    ];
    assert_eq!(
        parse(
            &[
                &base[..],
                &["--prefix", "a/", "--page-size", "5", "--cursor", "ab01"]
            ]
            .concat()
        ),
        Ok(Command::Search(nv_stx_mgmt_api::search::SearchRequest {
            tenant_id: "tn_x".to_owned(),
            namespace_id: "ns_y".to_owned(),
            bucket: "photos".to_owned(),
            key_prefix: "a/".to_owned(),
            page_size: Some(5),
            cursor: Some("ab01".to_owned()),
            content_type: None,
            want_count: false,
            facets: vec![],
            size: None,
        }))
    );
    // S4.2 (d): --content-type rides in the body
    assert_eq!(
        parse(&[&base[..], &["--content-type", "text/plain"]].concat()),
        Ok(Command::Search(nv_stx_mgmt_api::search::SearchRequest {
            tenant_id: "tn_x".to_owned(),
            namespace_id: "ns_y".to_owned(),
            bucket: "photos".to_owned(),
            key_prefix: String::new(),
            page_size: None,
            cursor: None,
            content_type: Some("text/plain".to_owned()),
            want_count: false,
            facets: vec![],
            size: None,
        }))
    );
    // S4.2 f: --count and a repeatable --facet ride in the same body
    assert_eq!(
        parse(
            &[
                &base[..],
                &["--count", "--facet", "content_type", "--facet", "size"]
            ]
            .concat()
        ),
        Ok(Command::Search(nv_stx_mgmt_api::search::SearchRequest {
            tenant_id: "tn_x".to_owned(),
            namespace_id: "ns_y".to_owned(),
            bucket: "photos".to_owned(),
            key_prefix: String::new(),
            page_size: None,
            cursor: None,
            content_type: None,
            want_count: true,
            facets: vec!["content_type".to_owned(), "size".to_owned()],
            size: None,
        }))
    );
    // S4.2 h: --size-min / --size-max ride in the body as the `size` filter, each bound alone or both
    let sized = |min: Option<&str>, max: Option<&str>| {
        Ok(Command::Search(nv_stx_mgmt_api::search::SearchRequest {
            tenant_id: "tn_x".to_owned(),
            namespace_id: "ns_y".to_owned(),
            bucket: "photos".to_owned(),
            key_prefix: String::new(),
            page_size: None,
            cursor: None,
            content_type: None,
            want_count: false,
            facets: vec![],
            size: Some(nv_stx_mgmt_api::search::SizeFilter {
                min: min.map(str::to_owned),
                max: max.map(str::to_owned),
            }),
        }))
    };
    assert_eq!(
        parse(
            &[
                &base[..],
                &["--size-min", "1048576", "--size-max", "67108864"]
            ]
            .concat()
        ),
        sized(Some("1048576"), Some("67108864"))
    );
    assert_eq!(
        parse(&[&base[..], &["--size-min", "0"]].concat()),
        sized(Some("0"), None)
    );
    assert_eq!(
        parse(&[&base[..], &["--size-max", "18446744073709551615"]].concat()),
        sized(None, Some("18446744073709551615"))
    );
    assert!(USAGE.contains("[--size-min <bytes>] [--size-max <bytes>]"));
    assert!(
        USAGE.contains("search --tenant <tenant_id> --namespace <namespace_id> --bucket <name>")
    );
    for bad in [
        &["search", "--tenant", "t", "--namespace", "n"][..],
        &[&base[..], &["--page-size", "+5"]].concat(),
        &["trust", "show", "--bucket", "photos"],
        &["health", "show", "--prefix", "a"],
        &["trust", "show", "--content-type", "text/plain"],
        &["health", "show", "--count"],
        &["config", "show", "--facet", "content_type"],
        &[&base[..], &["--count", "--count"]].concat(),
        &[&base[..], &["--facet"]].concat(),
        &[&base[..], &["--size-min", "01"]].concat(),
        &[&base[..], &["--size-max", "-1"]].concat(),
        &[&base[..], &["--size-max", "18446744073709551616"]].concat(),
        &[&base[..], &["--size-min", "1", "--size-min", "2"]].concat(),
        &[&base[..], &["--size-max"]].concat(),
        &["health", "show", "--size-min", "1"],
        &["config", "show", "--size-max", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let page = br#"{"hits":[{"key":"a/1","size_bytes":"4000","etag":"\"e1\"","last_modified_ms":5}],"next_cursor":null}"#;
    assert_eq!(
        search_table(page).unwrap(),
        "KEY  SIZE  ETAG  LAST-MODIFIED-MS\na/1  4000  \"e1\"  5\n"
    );
    assert!(search_table(b"{}").is_none());
    let counted = br#"{"hits":[],"next_cursor":null,"count":{"value":3,"exact":false},"facets":[{"field":"content_type","values":[{"value":"image/jpeg","count":2},{"value":"text/plain","count":1}],"exact":true}]}"#;
    assert_eq!(
        search_table(counted).unwrap(),
        "KEY  SIZE  ETAG  LAST-MODIFIED-MS\nCOUNT 3 (at least: the search budget ended early)\nFACET content_type\n\
         VALUE       COUNT\nimage/jpeg  2\ntext/plain  1\n"
    );
}

/// A canonical principal ID.
const PR: &str = "pr_00000000000000000000000017";

/// `accounts list|create|disable` (S0.7 WP-M0-07 task 7). ALLOW: each verb parses with its options; the create's
/// password is read from a 0600 file, its trailing newline dropped and its spaces kept; the list prints its table.
/// DENY: a missing option, a malformed key or principal, an account option on another verb, a password file others can
/// read, one of another owner, an empty one or one of two lines are refused before any connection.
#[test]
fn the_accounts_verbs() {
    use std::os::unix::fs::PermissionsExt;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let key = "ik_accounts000000000000001";
    assert_eq!(parse(&["accounts", "list"]), Ok(Command::AccountsList));
    assert_eq!(
        parse(&[
            "accounts",
            "create",
            "--login",
            "ro",
            "--roles",
            "node.read-only,node.operator",
            "--password-file",
            "/p",
            "--idempotency-key",
            key
        ]),
        Ok(Command::AccountCreate {
            login: "ro".to_owned(),
            roles: vec!["node.read-only".to_owned(), "node.operator".to_owned()],
            password: crate::remote::login::PasswordSource::File(PathBuf::from("/p")),
            key: Some(key.to_owned()),
        })
    );
    assert_eq!(
        parse(&["accounts", "disable", PR, "--idempotency-key", key]),
        Ok(Command::AccountDisable {
            principal: PR.to_owned(),
            key: Some(key.to_owned())
        })
    );
    // WP-D1-14 task 3: without --idempotency-key the key is generated when the request is built
    assert_eq!(
        parse(&["accounts", "disable", PR]),
        Ok(Command::AccountDisable {
            principal: PR.to_owned(),
            key: None
        })
    );
    assert_eq!(
        parse(&[
            "accounts",
            "create",
            "--login",
            "ro",
            "--roles",
            "node.read-only",
            "--password-file",
            "/p"
        ]),
        Ok(Command::AccountCreate {
            login: "ro".to_owned(),
            roles: vec!["node.read-only".to_owned()],
            password: crate::remote::login::PasswordSource::File(PathBuf::from("/p")),
            key: None,
        })
    );
    for u in [
        "accounts list",
        "accounts create --login <login> --roles <role>[,<role>] --password-file <file> [--idempotency-key <key>]",
        "accounts disable <principal_id> [--idempotency-key <key>]",
    ] {
        assert!(USAGE.contains(u), "{u}");
    }
    for bad in [
        &[
            "accounts",
            "create",
            "--login",
            "ro",
            "--roles",
            "node.read-only",
            "--idempotency-key",
            key,
        ][..],
        &[
            "accounts",
            "create",
            "--login",
            "ro",
            "--roles",
            "node.read-only,",
            "--password-file",
            "/p",
            "--idempotency-key",
            key,
        ],
        &[
            "accounts",
            "create",
            "--login",
            "ro",
            "--roles",
            "node.read-only",
            "--password-file",
            "/p",
            "--idempotency-key",
            "short",
        ],
        &["accounts", "disable", PR, "--idempotency-key", "short"],
        &["accounts", "disable", "pr_x", "--idempotency-key", key],
        &["accounts", "disable", "/../x", "--idempotency-key", key],
        &["accounts", "list", "--login", "ro"],
        &[
            "accounts",
            "disable",
            PR,
            "--idempotency-key",
            key,
            "--roles",
            "node.operator",
        ],
        &["config", "show", "--idempotency-key", key],
        &["accounts", "list", "extra"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = std::env::temp_dir().join(format!("nvstxctl-accounts-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let file = |name: &str, text: &str, mode: u32| {
        let p = d.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    };
    let mine = |_: &std::fs::Metadata| true;
    let theirs = |_: &std::fs::Metadata| false;
    let ok = file("ok", "correct horse battery staple\n", 0o600);
    assert_eq!(
        load_password(&ok, &mine).as_deref(),
        Ok("correct horse battery staple")
    );
    assert!(
        load_password(
            &file("open", "correct horse battery staple\n", 0o644),
            &mine
        )
        .is_err()
    );
    assert!(load_password(&ok, &theirs).is_err());
    assert!(load_password(&file("empty", "\n", 0o600), &mine).is_err());
    assert!(load_password(&file("two", "a\nb\n", 0o600), &mine).is_err());
    let e = load_password(&file("cr", "secret-text\r\n", 0o600), &mine).unwrap_err();
    assert!(!e.contains("secret-text"), "{e}");
    let _ = std::fs::remove_dir_all(&d);

    let list = br#"{"accounts":[{"principal_id":"pr_00000000000000000000000017","login":"op","roles":["node.operator"],"state":"active","credential_generation":"1"},{"principal_id":"pr_00000000000000000000000018","login":"ro","roles":["node.read-only"],"state":"disabled","credential_generation":"2"}]}"#;
    assert_eq!(
        accounts_table(list).unwrap(),
        "LOGIN  PRINCIPAL                      ROLES           STATE     GENERATION\n\
         op     pr_00000000000000000000000017  node.operator   active    1\n\
         ro     pr_00000000000000000000000018  node.read-only  disabled  2\n"
    );
    assert!(accounts_table(br#"{"accounts":[{"login":"x"}]}"#).is_none());
}

/// `api matrix` (S0.7 WP-M0-07 task 7). ALLOW: the verb parses, sends `GET /v1/openapi.json`, and over the committed
/// OpenAPI document prints one row per compiled `/v1` route whose ACTION and ROLES are that route's (`-` for no role). DENY:
/// an extra word is a usage error, and a body that is not such a document (no `paths`, an operation without
/// `x-nv-stx-roles`, a non-string role) prints the raw body instead of a table.
#[test]
fn the_api_matrix_verb() {
    use nv_stx_mgmt_api::ROUTES;
    use nv_stx_mgmt_api::route::ActionSelector;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["api", "matrix"]), Ok(Command::ApiMatrix));
    assert!(parse(&["api", "matrix", "extra"]).is_err());
    assert!(USAGE.contains("api matrix"));
    assert_eq!(
        get_target(&Command::ApiMatrix).as_deref(),
        Some("/v1/openapi.json")
    );

    let doc = include_str!("../../../../schemas/openapi/nv-stx-management.v1.openapi.json");
    let t = matrix_table(doc.as_bytes()).unwrap();
    let mut lines = t.lines();
    let head: Vec<&str> = lines.next().unwrap().split_whitespace().collect();
    assert_eq!(head, ["OPERATION", "METHOD", "PATH", "ACTION", "ROLES"]);
    let mut got: Vec<Vec<String>> = lines
        .map(|l| l.split_whitespace().map(str::to_owned).collect())
        .collect();
    // the published document covers `/v1`; the local-socket rows (`/local/v1/...`, and the Recovery rows of
    // agent.recovery.local under `/v1/recovery`) are not in it, nor is a `LocalOnly` `/v1` row (WP-D1-01 S2.1's
    // console unregister), which xtask's coverage rule 3 keeps out of it
    let mut want: Vec<Vec<String>> = ROUTES
        .iter()
        .filter(|r| {
            r.path_template.starts_with("/v1/")
                && !matches!(
                    r.class,
                    nv_stx_mgmt_api::route::RouteClass::Recovery { .. }
                        | nv_stx_mgmt_api::route::RouteClass::LocalOnly
                )
        })
        .map(|r| {
            let ActionSelector::Fixed(a) = r.action;
            vec![
                r.operation.0.to_owned(),
                r.method.as_str().to_owned(),
                r.path_template.to_owned(),
                a.0.to_owned(),
                if r.roles.is_empty() {
                    "-".to_owned()
                } else {
                    r.roles.join(",")
                },
            ]
        })
        .collect();
    got.sort();
    want.sort();
    assert_eq!(got, want);
    assert!(t.contains("system.config.get"));
    assert!(
        t.lines()
            .any(|l| l.starts_with("system.config.get ") && l.ends_with(" node.admin"))
    );
    assert!(
        t.lines()
            .any(|l| l.starts_with("auth.sessions.create ") && l.ends_with(" -"))
    );

    let op =
        |ext: &str| format!(r#"{{"paths":{{"/v1/x":{{"get":{{"operationId":"x.get",{ext}}}}}}}}}"#);
    let ok = op(r#""x-nv-stx-action":"mgmt:x.get","x-nv-stx-roles":["node.admin"]"#);
    assert_eq!(
        matrix_table(ok.as_bytes()).unwrap(),
        "OPERATION  METHOD  PATH   ACTION      ROLES\nx.get      GET     /v1/x  mgmt:x.get  node.admin\n"
    );
    for bad in [
        op(r#""x-nv-stx-action":"mgmt:x.get""#),
        op(r#""x-nv-stx-action":"mgmt:x.get","x-nv-stx-roles":[1]"#),
        op(r#""x-nv-stx-roles":[]"#),
        r#"{"openapi":"3.1.0"}"#.to_owned(),
        "not json".to_owned(),
    ] {
        assert_eq!(matrix_table(bad.as_bytes()), None, "{bad}");
    }
}

/// `me show` (S0.7 WP-M0-07 task 7). ALLOW: the verb parses, sends `GET /v1/me`, and prints the caller's principal,
/// roles (`-` for none), restriction and session as key/value rows. DENY: an extra word is a usage error, and a body
/// that is not a `MeView` (another resource, an unknown field) prints the raw body instead of a table.
#[test]
fn the_me_show_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["me", "show"]), Ok(Command::MeShow));
    assert!(parse(&["me", "show", "extra"]).is_err());
    assert!(parse(&["me"]).is_err());
    assert!(USAGE.contains("me show"));
    assert_eq!(get_target(&Command::MeShow).as_deref(), Some("/v1/me"));

    let me = |roles: &str, restricted: bool| {
        format!(
            r#"{{"principal_id":"pr_00000000000000000000000002","login":"alice","audience":"node:nd_00000000000000000000000001","roles":{roles},"session":{{"session_id":"cr_00000000000000000000000003","principal":{{"principal_id":"pr_00000000000000000000000002","login":"alice"}},"issuer":"nv-stx-node:nd_00000000000000000000000001","audience":"node:nd_00000000000000000000000001","mechanism":"local","assurance":["password"],"created_at":"2026-11-08T11:00:00.000Z","access_expires_at":"2026-11-08T11:15:00.000Z","refresh_expires_at":"2026-11-08T19:00:00.000Z","policy_generation":4,"restricted_host_maintenance":{restricted}}}}}"#
        )
    };
    assert_eq!(
        me_table(me(r#"["node.admin"]"#, false).as_bytes()).unwrap(),
        "PRINCIPAL   pr_00000000000000000000000002\n\
         LOGIN       alice\n\
         AUDIENCE    node:nd_00000000000000000000000001\n\
         ROLES       node.admin\n\
         RESTRICTED  -\n\
         SESSION     cr_00000000000000000000000003\n\
         EXPIRES     2026-11-08T11:15:00.000Z\n"
    );
    let t = me_table(me(r#"["node.admin","node.read-only"]"#, true).as_bytes()).unwrap();
    assert!(t.contains("ROLES       node.admin,node.read-only\n"));
    assert!(t.contains("RESTRICTED  host_maintenance\n"));
    assert!(
        me_table(me("[]", false).as_bytes())
            .unwrap()
            .contains("ROLES       -\n")
    );
    let extra = me(r#"["node.admin"]"#, false).replacen('{', r#"{"x":1,"#, 1);
    for bad in [extra.as_str(), r#"{"node_id":"nd_x"}"#, "not json"] {
        assert_eq!(me_table(bad.as_bytes()), None, "{bad}");
    }
}

fn tenant_text() -> String {
    TenantId::from_bytes([0x11; 16]).unwrap().to_text()
}

fn namespace_text() -> String {
    NamespaceId::from_bytes([0x22; 16]).unwrap().to_text()
}

fn bucket_id_text() -> String {
    BucketId::from_bytes([0x42; 16]).unwrap().to_text()
}

fn index_list_command() -> Command {
    Command::IndexList {
        tenant: tenant_text(),
        namespace: namespace_text(),
        bucket_id: bucket_id_text(),
    }
}

/// `bucket versions` (S4.2 C2). ALLOW: the verb parses, sends
/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/version-counts?tenant_id=<id>` and renders BUCKET
/// SNAPSHOT-TS VERSIONS DELETE-MARKERS. DENY: a missing option, an ID of the wrong kind or a value that would reshape
/// the target is refused before any request; the concealed 404 is a problem, never a table.
#[test]
fn the_bucket_versions_verb_parses_sends_its_target_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let (tn, ns, bk) = (tenant_text(), namespace_text(), bucket_id_text());
    let (tn, ns, bk) = (tn.as_str(), ns.as_str(), bk.as_str());
    let base = [
        "bucket",
        "versions",
        "--tenant",
        tn,
        "--namespace",
        ns,
        "--bucket-id",
        bk,
    ];
    let command = Command::BucketVersions {
        tenant: tn.to_owned(),
        namespace: ns.to_owned(),
        bucket_id: bk.to_owned(),
    };
    assert_eq!(parse(&base), Ok(command.clone()));
    assert!(USAGE.contains(
        "bucket versions --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>"
    ));
    let other_tenant = format!("{tn}&namespace_id={ns}");
    let other_bucket = format!("{bk}/../{bk}");
    for (opt, v) in [
        ("--tenant", "tn_x"),
        ("--tenant", other_tenant.as_str()),
        ("--namespace", bk),
        ("--bucket-id", "photos"),
        ("--bucket-id", ns),
        ("--bucket-id", other_bucket.as_str()),
    ] {
        let mut words = base;
        let at = words.iter().position(|w| *w == opt).unwrap() + 1;
        words[at] = v;
        assert!(parse(&words).is_err(), "{words:?}");
    }
    for bad in [
        &base[..6],
        &[&base[..], &["--bucket", "photos"]].concat(),
        &[&base[..], &["--page-size", "5"]].concat(),
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let body = format!(
        r#"{{"bucket_id":"{bk}","snapshot_ts":"77","versions":"12","delete_markers":"3"}}"#
    );
    let w = bk.chars().count();
    let table = format!(
        "{:<w$}  SNAPSHOT-TS  VERSIONS  DELETE-MARKERS\n{bk}  77           12        3\n",
        "BUCKET"
    );
    assert_eq!(versions_table(body.as_bytes()).unwrap(), table);
    assert!(versions_table(b"{}").is_none());
    // the round trip: one GET of the documented target, the table on stdout
    let (code, out, lines) = run_seq(
        command.clone(),
        Output::Table,
        vec![(200, body.clone())],
        "bucket-versions",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec![format!(
            "GET /v1/namespaces/{ns}/buckets/{bk}/version-counts?tenant_id={tn} HTTP/1.1"
        )]
    );
    assert_eq!(String::from_utf8(out).unwrap(), table);
    // DENY: the broker's concealed refusal is a 404 problem, never a table
    let problem = r#"{"type":"about:blank","title":"Not Found","status":404,"code":"not_found","detail_code":"ERR_CONCEALED_NOT_FOUND"}"#;
    let (code, out, _) = run_seq(
        command,
        Output::Table,
        vec![(404, problem.to_owned())],
        "bucket-versions-404",
    );
    assert_ne!(code, 0);
    assert!(!String::from_utf8(out).unwrap().contains("VERSIONS"));
}

/// `job reprocess` (S3.9 slice 5, API-P04). ALLOW: the verb parses (with the caller's key, or none: one is made at
/// send), takes `null` as a version, and sends `POST /v1/namespaces/{namespace_id}/jobs`. DENY: a missing option, a
/// `--tenant` (the tenant is the session's), a namespace or bucket of the wrong kind or one that would reshape the target,
/// an empty or over-long object key (refused, never truncated), a version that is no version ID (`latest`), a malformed
/// key, and `--object-key`/`--version-id` on another verb are usage errors; the concealed 404 exits non-zero.
#[test]
fn s39_5_the_job_reprocess_verb_parses_and_sends_its_target() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let (tn, ns, bk) = (tenant_text(), namespace_text(), bucket_id_text());
    let (tn, ns, bk) = (tn.as_str(), ns.as_str(), bk.as_str());
    let base = [
        "job",
        "reprocess",
        "--namespace",
        ns,
        "--bucket-id",
        bk,
        "--object-key",
        "in/a b.txt",
        "--version-id",
        "null",
    ];
    let command = |key: Option<&str>| Command::JobReprocess {
        namespace: ns.to_owned(),
        body: nv_stx_mgmt_api::jobs::JobCreate {
            bucket_id: bk.to_owned(),
            key: "in/a b.txt".to_owned(),
            version_id: "null".to_owned(),
        },
        key: key.map(str::to_owned),
    };
    assert_eq!(parse(&base), Ok(command(None)));
    assert_eq!(
        parse(&[&base[..], &["--idempotency-key", "job-reprocess-key-0001"]].concat()),
        Ok(command(Some("job-reprocess-key-0001")))
    );
    assert!(USAGE.contains("job reprocess --namespace <namespace_id> --bucket-id <bucket_id>"));
    let long = "k".repeat(1025);
    let other_bucket = format!("{bk}/../{bk}");
    for (opt, v) in [
        ("--namespace", bk),
        ("--namespace", "ns_x"),
        ("--bucket-id", ns),
        ("--bucket-id", other_bucket.as_str()),
        ("--object-key", long.as_str()),
        ("--version-id", "latest"),
    ] {
        let mut words = base;
        let at = words.iter().position(|w| *w == opt).unwrap() + 1;
        words[at] = v;
        assert!(parse(&words).is_err(), "{opt} {v:.40}");
    }
    for bad in [
        &base[..8],
        &[&base[..], &["--tenant", tn]].concat(),
        &[&base[..], &["--idempotency-key", "bad key\r\n"]].concat(),
        &["trust", "show", "--object-key", "a"],
        &["trust", "show", "--version-id", "null"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    // the round trip: one POST of the documented target
    let view = format!(
        r#"{{"job_id":"jb_00000000000000000000000001","state":"queued","hook":"job.requested","bucket_id":"{bk}","version_id":"null"}}"#
    );
    let (code, _, lines) = run_seq(
        command(Some("job-reprocess-key-0001")),
        Output::Json,
        vec![(201, view)],
        "job-reprocess",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec![format!("POST /v1/namespaces/{ns}/jobs HTTP/1.1")]
    );
    // DENY: storage's concealed refusal is a 404 problem
    let problem = r#"{"type":"about:blank","title":"Not Found","status":404,"code":"not_found","detail_code":"ERR_CONCEALED_NOT_FOUND"}"#;
    let (code, _, _) = run_seq(
        command(Some("job-reprocess-key-0001")),
        Output::Json,
        vec![(404, problem.to_owned())],
        "job-reprocess-404",
    );
    assert_ne!(code, 0);
}

/// The S4.19 task 1 inventory verbs (`tenant`, `namespace`, `bucket` and `user` show and list). ALLOW: each parses to
/// its [`Inventory`] at `--authority cluster` with exactly its registry row's path parameters, and `user show` sends
/// one `GET /v1/tenants/{tenant_id}/users/{user_id}` and prints the body. DENY: each is refused at node authority
/// before any connection; a missing ID, an ID of the wrong kind, an option the verb's path does not take (`--tenant`
/// on the namespace and bucket rows, whose tenant is the caller's) and `--user` on another verb are usage errors.
#[test]
fn the_inventory_verbs_parse_to_their_path_parameters() {
    fn no_env(_: &str) -> Option<std::ffi::OsString> {
        None
    }
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let (tn, ns, bk) = (tenant_text(), namespace_text(), bucket_id_text());
    let (tn, ns, bk) = (tn.as_str(), ns.as_str(), bk.as_str());
    let cases: [(&[&str], Inventory); 8] = [
        (
            &["tenant", "show", "--tenant", tn],
            Inventory::TenantShow {
                tenant: tn.to_owned(),
            },
        ),
        (&["tenant", "list"], Inventory::TenantList),
        (
            &["namespace", "show", "--namespace", ns],
            Inventory::NamespaceShow {
                namespace: ns.to_owned(),
            },
        ),
        (
            &["namespace", "list", "--tenant", tn],
            Inventory::NamespaceList {
                tenant: tn.to_owned(),
            },
        ),
        (
            &["bucket", "show", "--namespace", ns, "--bucket-id", bk],
            Inventory::BucketShow {
                namespace: ns.to_owned(),
                bucket_id: bk.to_owned(),
            },
        ),
        (
            &["bucket", "list", "--namespace", ns],
            Inventory::BucketList {
                namespace: ns.to_owned(),
            },
        ),
        (
            &["user", "show", "--tenant", tn, "--user", PR],
            Inventory::UserShow {
                tenant: tn.to_owned(),
                user: PR.to_owned(),
            },
        ),
        (
            &["user", "list", "--tenant", tn],
            Inventory::UserList {
                tenant: tn.to_owned(),
            },
        ),
    ];
    for (words, want) in &cases {
        assert_eq!(
            parse(words),
            Ok(Command::Inventory(want.clone())),
            "{words:?}"
        );
        let mut cluster = g.to_vec();
        cluster.extend(["--authority", "cluster"]);
        cluster.extend_from_slice(words);
        assert!(
            matches!(
                crate::profile::parse(&cluster, &no_env),
                Ok(crate::profile::Invocation::Remote(_))
            ),
            "{words:?}"
        );
        let mut node = g.to_vec();
        node.extend_from_slice(words);
        let e = crate::profile::parse(&node, &no_env).err().unwrap();
        assert!(e.contains("is a cluster-authority route"), "{words:?}: {e}");
    }
    for bad in [
        &["tenant", "show"][..],
        &["tenant", "show", "--tenant", ns],
        &["tenant", "list", "--tenant", tn],
        &["namespace", "show", "--namespace", ns, "--tenant", tn],
        &["namespace", "list", "--namespace", ns],
        &["bucket", "show", "--namespace", ns],
        &["bucket", "show", "--namespace", ns, "--bucket-id", "photos"],
        &["bucket", "list", "--namespace", ns, "--tenant", tn],
        &["user", "show", "--tenant", tn],
        &["user", "show", "--tenant", tn, "--user", tn],
        &["user", "list", "--tenant", tn, "--user", PR],
        &["health", "show", "--user", PR],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let body = format!(r#"{{"tenant_id":"{tn}","principal_id":"{PR}"}}"#);
    let (code, out, lines) = run_seq(
        Command::Inventory(Inventory::UserShow {
            tenant: tn.to_owned(),
            user: PR.to_owned(),
        }),
        Output::Table,
        vec![(200, body.clone())],
        "user-show",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec![format!("GET /v1/tenants/{tn}/users/{PR} HTTP/1.1")]
    );
    assert!(String::from_utf8(out).unwrap().contains(&body));
}

/// `index list` (S4.2 g, ADMIN `GET B/metadata-indexes`). ALLOW: the verb parses, sends
/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/metadata-indexes?tenant_id=<id>`, and the answer renders as
/// FIELD STATE GENERATION REQUIRED WATERMARK-TS FRONTIER rows (`-` for no watermark). DENY: a missing option, a value
/// that is no ID of its kind (it would reach the target), a bucket name for `--bucket-id`, `--bucket` (search's) and
/// `--prefix` on this verb, and `--bucket-id` on `search` are usage errors; the concealed 404 exits non-zero with the
/// problem.
#[test]
fn the_index_list_verb_parses_sends_its_target_and_renders_its_table() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let (tn, ns, bk) = (tenant_text(), namespace_text(), bucket_id_text());
    let (tn, ns, bk) = (tn.as_str(), ns.as_str(), bk.as_str());
    let base = [
        "index",
        "list",
        "--tenant",
        tn,
        "--namespace",
        ns,
        "--bucket-id",
        bk,
    ];
    assert_eq!(parse(&base), Ok(index_list_command()));
    assert!(USAGE.contains(
        "index list --tenant <tenant_id> --namespace <namespace_id> --bucket-id <bucket_id>"
    ));
    let other_tenant = format!("{tn}&namespace_id={ns}");
    let other_bucket = format!("{bk}/../{bk}");
    let index_list = |t: &'static str, v: &str| -> Vec<String> {
        let mut words: Vec<String> = base.iter().map(|w| (*w).to_owned()).collect();
        let at = words.iter().position(|w| w == t).unwrap() + 1;
        v.clone_into(&mut words[at]);
        words
    };
    let swapped = [
        index_list("--tenant", "tn_x"),
        index_list("--tenant", &other_tenant),
        index_list("--namespace", bk),
        index_list("--bucket-id", "photos"),
        index_list("--bucket-id", ns),
        index_list("--bucket-id", &other_bucket),
    ];
    for bad in &swapped {
        let bad: Vec<&str> = bad.iter().map(String::as_str).collect();
        assert!(parse(&bad).is_err(), "{bad:?}");
    }
    for bad in [
        &base[..6],
        &[
            "index",
            "list",
            "--tenant",
            tn,
            "--namespace",
            ns,
            "--bucket",
            "photos",
        ],
        &[&base[..], &["--bucket", "photos"]].concat(),
        &[&base[..], &["--prefix", "a/"]].concat(),
        &[&base[..], &["--page-size", "5"]].concat(),
        &[
            "search",
            "--tenant",
            tn,
            "--namespace",
            ns,
            "--bucket",
            "photos",
            "--bucket-id",
            bk,
        ],
        &["trust", "show", "--bucket-id", bk],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    let body = r#"{"indexes":[{"field":"content_type","state":"ready","definition_generation":"2","required":false,"watermark":{"snapshot_ts":"77","frontier":["5","0"]}},{"field":"size","state":"building","definition_generation":"1","required":false,"watermark":null}]}"#;
    let table = "FIELD         STATE     GENERATION  REQUIRED  WATERMARK-TS  FRONTIER\n\
                 content_type  ready     2           false     77            5,0\n\
                 size          building  1           false     -             -\n";
    assert_eq!(index_table(body.as_bytes()).unwrap(), table);
    assert!(index_table(b"{}").is_none());
    // the round trip: one GET of the documented target, the table on stdout
    let (code, out, lines) = run_seq(
        index_list_command(),
        Output::Table,
        vec![(200, body.to_owned())],
        "index-list",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec![format!(
            "GET /v1/namespaces/{ns}/buckets/{bk}/metadata-indexes?tenant_id={tn} HTTP/1.1"
        )]
    );
    assert_eq!(String::from_utf8(out).unwrap(), table);
    // DENY: the broker's concealed refusal is a 404 problem, never an empty table
    let problem = r#"{"type":"about:blank","title":"Not Found","status":404,"code":"not_found","detail_code":"ERR_CONCEALED_NOT_FOUND"}"#;
    let (code, out, _) = run_seq(
        index_list_command(),
        Output::Table,
        vec![(404, problem.to_owned())],
        "index-list-404",
    );
    assert_ne!(code, 0);
    assert!(!String::from_utf8(out).unwrap().contains("FIELD"));
}

/// `index list`'s other answers. ALLOW: an empty list (no definition: the index is disabled for the namespace) is the
/// header alone and exit 0; `failed` and `dropping` render by name; `--output json` parses on this verb and prints the
/// body unchanged, with no table. DENY: the concealed 404 prints its problem document as is, never a table, and exits
/// 5 (`not_found`), whatever `--output` says.
#[test]
fn the_index_list_verb_renders_an_empty_list_every_state_json_and_its_problem() {
    let (tn, ns, bk) = (tenant_text(), namespace_text(), bucket_id_text());
    let mut argv = vec!["--endpoint", "https://h:1", "--ca-file", "/c"];
    argv.extend(["--output", "json", "index", "list", "--tenant", &tn]);
    argv.extend(["--namespace", &ns, "--bucket-id", &bk]);
    let r = parse_argv(&argv).unwrap();
    assert_eq!((r.command, r.output), (index_list_command(), Output::Json));
    let header = "FIELD  STATE  GENERATION  REQUIRED  WATERMARK-TS  FRONTIER\n";
    let empty = r#"{"indexes":[]}"#;
    assert_eq!(index_table(empty.as_bytes()).unwrap(), header);
    let (code, out, lines) = run_seq(
        index_list_command(),
        Output::Table,
        vec![(200, empty.to_owned())],
        "index-list-empty",
    );
    let target =
        format!("GET /v1/namespaces/{ns}/buckets/{bk}/metadata-indexes?tenant_id={tn} HTTP/1.1");
    assert_eq!((code, lines), (0, vec![target.clone()]));
    assert_eq!(String::from_utf8(out).unwrap(), header);
    let states = r#"{"indexes":[{"field":"content_type","state":"failed","definition_generation":"3","required":true,"watermark":null},{"field":"size","state":"dropping","definition_generation":"18446744073709551615","required":false,"watermark":{"snapshot_ts":"9","frontier":["1"]}}]}"#;
    assert_eq!(
        index_table(states.as_bytes()).unwrap(),
        "FIELD         STATE     GENERATION            REQUIRED  WATERMARK-TS  FRONTIER\n\
         content_type  failed    3                     true      -             -\n\
         size          dropping  18446744073709551615  false     9             1\n"
    );
    let (code, out, lines) = run_seq(
        index_list_command(),
        Output::Json,
        vec![(200, states.to_owned())],
        "index-list-json",
    );
    assert_eq!((code, lines), (0, vec![target.clone()]));
    assert_eq!(out, states.as_bytes(), "json is the body unchanged");
    // DENY: the problem document, as search's, whatever --output says (a concealed not_found carries no detail_code:
    // schemas/errors/fixtures/err/problem/invalid-concealed-detail-code.json)
    let problem = r#"{"type":"urn:nv-stx:problem:not_found","title":"Not found","status":404,"code":"not_found","detail":"The resource does not exist.","request_id":"rq_01jbx7q8m2a0n5v3k9t4c6h1pz","retry":{"class":"no"},"effect":"none"}"#;
    for (output, tag) in [
        (Output::Table, "index-list-404-t"),
        (Output::Json, "index-list-404-j"),
    ] {
        let (code, out, lines, err) = run_seq_err(
            index_list_command(),
            output,
            vec![(404, problem.to_owned())],
            tag,
        );
        assert_eq!(lines, vec![target.clone()]);
        // not_found with effect none exits 5 (the CLI exit table, nv_stx_errors::map::cli)
        assert_eq!(code, 5, "{tag}");
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(problem), "{out}");
        assert!(!out.contains("FIELD"), "{out}");
        assert!(err.contains("HTTP 404"), "{err}");
    }
}

/// A node reservations view v1 body (G1-R2).
const RESV: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","staging":{"budget_bytes":"2147483648","reserved_bytes":"12","sessions":2}}"#;

/// `node reservations show [--node <node_id>]` (G1-R2). ALLOW: it parses with and without `--node`; without it the run
/// sends readiness, then the item under readiness's `node_id`, and prints NODE, BUDGET, RESERVED and SESSIONS with the
/// exact integers; `--output json` prints the body unchanged. DENY: a bad `--node`, an extra word or another verb's
/// option is a usage error; a 401 prints the raw problem and exits 3, never a table.
#[test]
fn the_reservations_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "reservations", "show"]),
        Ok(Command::NodeReservations(None))
    );
    assert_eq!(
        parse(&["node", "reservations", "show", "--node", ND]),
        Ok(Command::NodeReservations(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "reservations", "show", "--node", "x"][..],
        &["node", "reservations", "show", ND],
        &["node", "reservations"],
        &["node", "reservations", "show", "--page-size", "1"],
        &["node", "reservations", "show", "--min-level", "warn"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node reservations show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeReservations(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/reservations"))
    );
    assert_eq!(get_target(&Command::NodeReservations(None)), None);
    let row = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let t = reservations_table(RESV.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&t),
        vec![
            row("NODE", ND),
            row("BUDGET", "2147483648"),
            row("RESERVED", "12"),
            row("SESSIONS", "2"),
        ]
    );
    assert_eq!(reservations_table(br#"{"x":1}"#), None);

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/reservations HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeReservations(None),
        Output::Table,
        vec![(200, ready), (200, RESV.to_owned())],
        "resv-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, t.into_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeReservations(Some(ND.to_owned())),
        Output::Json,
        vec![(200, RESV.to_owned())],
        "resv-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, RESV.as_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeReservations(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "resv-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// A log list body (G1-R5): two records as the agent's sink writes them, one with a newline and an escape in its
/// message.
const LOGS: &str = r#"{"node_id":"nd_00000000000000000000000001","authority_scope":"node","items":[{"schema":"nvstx.log.v1","ts":"2026-11-10T01:00:00.000000001Z","sev":"WARN","svc":"agent","msg":"journal share low"},{"schema":"nvstx.log.v1","ts":"2026-11-10T01:00:01.000000001Z","sev":"ERROR","svc":"agent","msg":"line\nforged \u001b[2J"}],"next_cursor":"01ab","skipped":1}"#;

/// `system logs list` (G1-R4, G1-R5). ALLOW: the query words parse into `page_size`, `cursor` and `min_level` in that
/// order; the table is TIME SEV SVC MESSAGE with control characters shown as `?` (a record cannot add a row); the
/// cursor and the skipped count go to stderr, never stdout; `--output json` is the body unchanged. DENY: a level
/// outside error|warn|info, a query-shaping value, `--min-level` on another verb, and `--page-size` on `events watch`
/// are usage errors.
#[test]
fn the_logs_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let list = |p: Option<&str>, c: Option<&str>, l: Option<MinLevel>| Command::SystemLogsList {
        page_size: p.map(str::to_owned),
        cursor: c.map(str::to_owned),
        min_level: l,
    };
    assert_eq!(
        parse(&["system", "logs", "list"]),
        Ok(list(None, None, None))
    );
    assert_eq!(
        parse(&[
            "system",
            "logs",
            "list",
            "--min-level",
            "error",
            "--cursor",
            "01ab",
            "--page-size",
            "2"
        ]),
        Ok(list(Some("2"), Some("01ab"), Some(MinLevel::Error)))
    );
    for bad in [
        &["system", "logs", "list", "--min-level", "debug"][..],
        &["system", "logs", "list", "--min-level", "WARN"],
        &["system", "logs", "list", "--page-size", "2&x=1"],
        &["system", "logs", "list", "--cursor", "a&kind=x"],
        &["system", "logs", "list", "extra"],
        &["system", "audit", "list", "--min-level", "warn"],
        &["events", "watch", "--page-size", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains(
        "system logs list [--page-size <n>] [--cursor <cursor>] [--min-level error|warn|info]"
    ));
    assert_eq!(
        get_target(&list(None, None, None)),
        Some("/v1/system/logs".to_owned())
    );
    assert_eq!(
        get_target(&list(Some("0"), Some("01ab"), Some(MinLevel::Info))),
        Some("/v1/system/logs?page_size=0&cursor=01ab&min_level=info".to_owned()),
        "the server, not the CLI, refuses a page size outside 1..=500"
    );
    let t = logs_table(LOGS.as_bytes()).unwrap();
    assert_eq!(
        t,
        "TIME                            SEV    SVC    MESSAGE\n\
         2026-11-10T01:00:00.000000001Z  WARN   agent  journal share low\n\
         2026-11-10T01:00:01.000000001Z  ERROR  agent  line?forged ?[2J\n"
    );
    assert_eq!(logs_table(br#"{"x":1}"#), None);

    let cmd = || list(Some("2"), None, Some(MinLevel::Warn));
    let (code, out, lines, err) =
        run_seq_err(cmd(), Output::Table, vec![(200, LOGS.to_owned())], "logs-t");
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/system/logs?page_size=2&min_level=warn HTTP/1.1".to_owned()]
    );
    assert_eq!(String::from_utf8(out).unwrap(), t);
    assert!(err.contains("next cursor: 01ab\n"), "{err}");
    assert!(err.contains("skipped: 1 unreadable line(s)\n"), "{err}");
    let (code, out, _, err) =
        run_seq_err(cmd(), Output::Json, vec![(200, LOGS.to_owned())], "logs-j");
    assert_eq!(code, 0);
    assert_eq!(out, LOGS.as_bytes(), "json is the body unchanged");
    assert!(err.contains("next cursor: 01ab\n"), "{err}");
    let (code, out, _, err) = run_seq_err(
        cmd(),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "logs-401",
    );
    assert_eq!(code, 3);
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
    assert!(!err.contains("next cursor"), "{err}");
}

/// An event stream body: an audit event, a heartbeat, a reset, and an event whose data carries an escape sequence.
const SSE: &str = "id: 7\nevent: audit\ndata: {\"position\":\"7\"}\n\n: hb\n\nevent: reset\ndata: {}\n\nid: 9\nevent: audit\ndata: x\u{1b}[2Jy\n\n";

/// `events watch` (G1-R6, G1-R7). ALLOW: it parses (`--max-seconds` defaults to 300); against the double it sends
/// `GET /v1/events` with the session and prints one line per event, heartbeats dropped and control characters shown as
/// `?`, exiting 0 when the node ends the stream; with `--last-event-id` the head carries `Last-Event-ID`, and against a
/// node that keeps the stream open it stops at `--max-seconds` and exits 0. DENY: a non-decimal or oversized ID, a
/// `--max-seconds` outside 1..=300, the options on another verb, a 401 (the raw problem, exit 3, no event lines).
#[test]
fn the_events_watch_verb_parses_prints_and_stops() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let watch = |l: Option<&str>, s: u64| Command::EventsWatch {
        last_event_id: l.map(str::to_owned),
        max_seconds: s,
    };
    assert_eq!(parse(&["events", "watch"]), Ok(watch(None, 300)));
    assert_eq!(
        parse(&[
            "events",
            "watch",
            "--last-event-id",
            "42",
            "--max-seconds",
            "5"
        ]),
        Ok(watch(Some("42"), 5))
    );
    for bad in [
        &["events", "watch", "--last-event-id", "4 2"][..],
        &["events", "watch", "--last-event-id", "-1"],
        &[
            "events",
            "watch",
            "--last-event-id",
            "123456789012345678901",
        ],
        &["events", "watch", "--max-seconds", "0"],
        &["events", "watch", "--max-seconds", "301"],
        &["events", "watch", "--max-seconds", "+5"],
        &["events", "watch", "extra"],
        &["system", "audit", "list", "--last-event-id", "1"],
        &["health", "show", "--max-seconds", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("events watch [--last-event-id <n>] [--max-seconds <s>]"));
    assert_eq!(get_target(&watch(None, 300)), None);

    let (code, out, lines) = run_seq(
        watch(None, 300),
        Output::Table,
        vec![(200, SSE.to_owned())],
        "watch-end",
    );
    assert_eq!(code, 0);
    assert_eq!(lines, vec!["GET /v1/events HTTP/1.1".to_owned()]);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "7 audit {\"position\":\"7\"}\n- reset {}\n9 audit x?[2Jy\n"
    );
    let (code, out, _) = run_seq(
        watch(None, 300),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "watch-401",
    );
    assert_eq!(code, 3);
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());

    // a node that keeps the stream open: the watch ends itself at --max-seconds
    let d = tmp("watch-open");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((tcp, _)) = l.accept() else { return };
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if tls.read(&mut b).unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let _ = tx.send(String::from_utf8(head).unwrap());
        let _ = tls.write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n\
              id: 3\nevent: audit\ndata: {}\n\n",
        );
        let _ = tls.flush();
        std::thread::sleep(Duration::from_secs(4));
    });
    let mut r = remote(port, ca);
    r.command = watch(Some("2"), 1);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let started = Instant::now();
    let code = run_paced(&r, &process_owns, Pace::REAL, &mut out, &mut err);
    let took = started.elapsed();
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(String::from_utf8(out).unwrap(), "3 audit {}\n");
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_millis(3_000),
        "{took:?}"
    );
    let head = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(head.starts_with("GET /v1/events HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nLast-Event-ID: 2\r\n"), "{head}");
    let _ = std::fs::remove_dir_all(d);
}

/// A node inventory view v1 body (G2-R2), with a control character in the OS name.
const INV: &str = r#"{"schema":"nv-stx.top.node-inventory-report/1","node_id":"nd_00000000000000000000000001","report_seq":"42","agent_build":"0.1.0+abc","host":{"os":"ubuntu\u001b[2J","kernel":"6.8.0-1030-bluefield","bsp_release":"4.16.0","cpu":"","memory_bytes":"17179869184","machine":"aarch64"},"dpu":{"part_number":"900-9D3B6-00CV-AA0","psid":"MT_0000000884","firmware":"32.50.1002","execution_mode":"dpu","dpu_class":"bf3_dpu","claim":{"class":"runtime_observed","source":"agent_probe:mlxconfig-flint","observed_at":{"boot_id":"00000000000000000000000000000000","monotonic_ns":"0","wall_clock_advisory":null}}},"host_class":null,"nics":[{"name":"p0","kind":"uplink","claim":{"class":"runtime_observed","source":"agent_probe:netlink-links","observed_at":{"boot_id":"00000000000000000000000000000000","monotonic_ns":"0","wall_clock_advisory":null}}}],"content_digest":"sha256:00","later":1}"#;

/// `node inventory show [--node <node_id>]` (G2-R1). ALLOW: it parses with and without `--node`; without it the run
/// sends readiness, then the item under readiness's `node_id`, and prints the key/value rows with the exact byte count,
/// an empty CPU as `-`, a null host class as `-` and a control character as `?` (an unknown member is ignored);
/// `--output json` prints the body unchanged. DENY: a bad `--node`, an extra word or another verb's option is a usage
/// error; a 401 prints the raw problem and exits 3, never a table.
#[test]
fn the_inventory_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "inventory", "show"]),
        Ok(Command::NodeInventory(None))
    );
    assert_eq!(
        parse(&["node", "inventory", "show", "--node", ND]),
        Ok(Command::NodeInventory(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "inventory", "show", "--node", "x"][..],
        &["node", "inventory", "show", ND],
        &["node", "inventory"],
        &["node", "inventory", "show", "--output-file", "/tmp/x"],
        &["node", "inventory", "show", "--page-size", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node inventory show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeInventory(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/inventory"))
    );
    assert_eq!(get_target(&Command::NodeInventory(None)), None);
    let row = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    let t = inventory_table(INV.as_bytes()).unwrap();
    assert_eq!(
        topo_rows(&t),
        vec![
            row("NODE", ND),
            row("SCHEMA", "nv-stx.top.node-inventory-report/1"),
            row("REPORT-SEQ", "42"),
            row("AGENT-BUILD", "0.1.0+abc"),
            row("OS", "ubuntu?[2J"),
            row("KERNEL", "6.8.0-1030-bluefield"),
            row("BSP", "4.16.0"),
            row("CPU", "-"),
            row("MACHINE", "aarch64"),
            row("MEMORY", "17179869184"),
            row("DPU", "900-9D3B6-00CV-AA0 bf3_dpu dpu 32.50.1002"),
            row("HOST-CLASS", "-"),
            row("NICS", "p0:uplink"),
            row("DIGEST", "sha256:00"),
        ]
    );
    assert_eq!(inventory_table(br#"{"x":1}"#), None);

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/inventory HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeInventory(None),
        Output::Table,
        vec![(200, ready), (200, INV.to_owned())],
        "inv-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, t.into_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeInventory(Some(ND.to_owned())),
        Output::Json,
        vec![(200, INV.to_owned())],
        "inv-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, INV.as_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeInventory(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "inv-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// A node storage-discoveries view v1 body (S1.6 task 5): two discoveries, one with a control character and a space in
/// its serial (not shown in the table), and an unknown member.
const SD: &str = r#"{"node_id":"nd_00000000000000000000000001","observed_unix_ms":"1800000000123","truncated":true,"discoveries":[{"mount_ref":"/mnt/kingston1tb","fs_uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","fs_uuid_source":"udev","device_id_kind":"nguid","device_id":"00112233445566778899aabbccddeeff","device_serial":"S6X\u001b[2J 1","attachment":"host-exported","transport":"rdma","size_bytes":"1000204886016","free_bytes":"999000000000","media_class":"nvme","descriptor":"ours","occupied":false,"qualification":"development-only","excluded":null},{"mount_ref":"/var\u001b[2J x","fs_uuid":null,"fs_uuid_source":null,"device_id_kind":"none","device_id":"","device_serial":"","attachment":"dpu-pcie","transport":null,"size_bytes":"64000000000","free_bytes":"1","media_class":"emmc","descriptor":"none","occupied":true,"qualification":"unqualified","excluded":"root-or-os-state","later":1}],"later":2}"#;

/// `node storage-discoveries show [--node <node_id>]` (S1.6 task 5). ALLOW: it parses with and without `--node`;
/// without it the run sends readiness, then `GET /v1/system/nodes/<id>/storage-discoveries`, and prints a header row
/// and one row per discovery (the attachment with its transport, a null as `-`, a control character or a space as `?`,
/// the exact byte counts) and a `(truncated)` line; `--output json` prints the body unchanged. DENY: a bad `--node`, an
/// extra word or another verb's option is a usage error; a 401 prints the raw problem and exits 3, never a table.
#[test]
fn the_storage_discoveries_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "storage-discoveries", "show"]),
        Ok(Command::NodeStorageDiscoveries(None))
    );
    assert_eq!(
        parse(&["node", "storage-discoveries", "show", "--node", ND]),
        Ok(Command::NodeStorageDiscoveries(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "storage-discoveries", "show", "--node", "x"][..],
        &["node", "storage-discoveries", "show", ND],
        &["node", "storage-discoveries"],
        &[
            "node",
            "storage-discoveries",
            "show",
            "--output-file",
            "/tmp/x",
        ],
        &["node", "storage-discoveries", "show", "--page-size", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node storage-discoveries show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeStorageDiscoveries(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/storage-discoveries"))
    );
    assert_eq!(get_target(&Command::NodeStorageDiscoveries(None)), None);
    let t = storage_discoveries_table(SD.as_bytes()).unwrap();
    let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        rows,
        vec![
            vec![
                "MOUNT",
                "ATTACHMENT",
                "QUALIFICATION",
                "MEDIA",
                "DESCRIPTOR",
                "OCCUPIED",
                "EXCLUDED",
                "SIZE",
                "FREE",
                "FS-UUID"
            ],
            vec![
                "/mnt/kingston1tb",
                "host-exported/rdma",
                "development-only",
                "nvme",
                "ours",
                "no",
                "-",
                "1000204886016",
                "999000000000",
                "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
            ],
            vec![
                "/var?[2J?x",
                "dpu-pcie",
                "unqualified",
                "emmc",
                "none",
                "yes",
                "root-or-os-state",
                "64000000000",
                "1",
                "-"
            ],
            vec!["(truncated)"],
        ]
    );
    assert!(!t.contains("S6X"), "the serial is not a column");
    assert_eq!(storage_discoveries_table(br#"{"x":1}"#), None);

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/storage-discoveries HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::NodeStorageDiscoveries(None),
        Output::Table,
        vec![(200, ready), (200, SD.to_owned())],
        "sd-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, t.into_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeStorageDiscoveries(Some(ND.to_owned())),
        Output::Json,
        vec![(200, SD.to_owned())],
        "sd-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, SD.as_bytes());
    let (code, out, lines) = run_seq(
        Command::NodeStorageDiscoveries(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "sd-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// The filesystem UUID the adopt tests send (q192 G5 PR2), canonical and lowercase.
const ADOPT_UUID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

/// A `StoragePoolAdopted` answer (q192 G5 PR2).
const ADOPTED: &str = r#"{"pool_id":"pl_00000000000000000000000001","fs_uuid":"0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0","mount":"/mnt/kingston1tb"}"#;

/// The 409 a node answers for a mount that is already one of its pools (q192 G5 PR2): `PF_POOL_ALREADY_ADOPTED`,
/// naming the pool in `params.pool_id`.
const ADOPT_CONFLICT: &str = "{\"type\":\"urn:nv-stx:problem:already_exists\",\"title\":\"Already exists\",\"status\":409,\
\"code\":\"already_exists\",\"detail_code\":\"PF_POOL_ALREADY_ADOPTED\",\"detail\":\"The mount is already an adopted pool \
of this node; the problem names its pool_id. Nothing was written.\",\"params\":{\"pool_id\":\
\"pl_00000000000000000000000001\"},\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\
\"effect\":\"none\"}";

/// `node storage-pools adopt` as parsed from `--mount /mnt/kingston1tb --fs-uuid <ADOPT_UUID>` (q192 G5 PR2).
fn adopt_command(node: Option<&str>, key: Option<&str>) -> Command {
    Command::NodeStoragePoolAdopt {
        node: node.map(str::to_owned),
        mount: "/mnt/kingston1tb".to_owned(),
        fs_uuid: ADOPT_UUID.to_owned(),
        key: key.map(str::to_owned),
    }
}

/// One adopt run against [`serve_capture_seq`] answering `answers` in order (q192 G5 PR2): the exit, stdout, stderr
/// and every request captured (head and body bytes).
fn adopt_run(
    command: Command,
    output: Output,
    answers: Vec<(u16, &'static str, String)>,
    tag: &str,
) -> (u8, Vec<u8>, String, Vec<Vec<u8>>) {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let n = answers.len();
    let (port, rx) = serve_capture_seq(cfg, answers);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = command;
    r.output = output;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let mut reqs = Vec::new();
    while reqs.len() < n {
        let Ok(q) = rx.recv_timeout(Duration::from_millis(500)) else {
            break;
        };
        reqs.push(q);
    }
    let _ = std::fs::remove_dir_all(d);
    (code, out, String::from_utf8(err).unwrap(), reqs)
}

/// A captured request split at its blank line: the head (through `\r\n\r\n`) and the body bytes.
fn adopt_split(req: &[u8]) -> (String, Vec<u8>) {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8(req[..at + 4].to_vec()).unwrap(),
        req[at + 4..].to_vec(),
    )
}

/// The `Idempotency-Key` header's value in `head`, if it has one.
fn adopt_key(head: &str) -> Option<String> {
    head.split("\r\n")
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .map(str::to_owned)
}

/// `node storage-pools adopt --mount <path> --fs-uuid <uuid> [--node <node_id>] [--idempotency-key <key>]` (q192 G5
/// PR2), ALLOW.
/// - Parse: both options, the UUID in either case (held lowercase), with or without `--node` and the key.
/// - Run: one `POST /v1/system/nodes/<id>/storage-pools/adopt` with the session token, `Content-Type:
///   application/json`, no `If-Match`, the exact body `{"mount":…,"fs_uuid":…}` (the mount as given, the UUID
///   lowercase) and an `Idempotency-Key`: the given key verbatim; without one a fresh `ik_…` key that SEAM-20 §3.16's
///   `valid_key` takes, different on each invocation. A 200 prints the POOL / FS-UUID / MOUNT rows (`--output json`:
///   the body unchanged), a replayed 200 (`Idempotent-Replayed: true`) likewise, exit 0. Without `--node` the run reads
///   readiness first and posts to the node it names.
#[test]
fn the_storage_pool_adopt_verb_sends_one_keyed_post_and_prints_the_pool() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let words = ["node", "storage-pools", "adopt"];
    assert_eq!(
        parse(
            &[
                &words[..],
                &[
                    "--mount",
                    "/mnt/kingston1tb",
                    "--fs-uuid",
                    "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"
                ]
            ]
            .concat()
        ),
        Ok(adopt_command(None, None)),
        "an upper-case UUID is held lowercase"
    );
    assert_eq!(
        parse(
            &[
                &words[..],
                &[
                    "--fs-uuid",
                    ADOPT_UUID,
                    "--mount",
                    "/mnt/kingston1tb",
                    "--node",
                    ND,
                    "--idempotency-key",
                    "ik-adopt-cli-000001"
                ]
            ]
            .concat()
        ),
        Ok(adopt_command(Some(ND), Some("ik-adopt-cli-000001")))
    );
    assert!(USAGE.contains(
        "node storage-pools adopt --mount <path> --fs-uuid <fs_uuid> [--node <node_id>] [--idempotency-key <key>]"
    ));
    assert_eq!(
        get_target(&adopt_command(Some(ND), None)),
        None,
        "never a GET"
    );
    assert_eq!(canonical_fs_uuid(ADOPT_UUID).as_deref(), Some(ADOPT_UUID));
    let body = format!(r#"{{"mount":"/mnt/kingston1tb","fs_uuid":"{ADOPT_UUID}"}}"#);
    assert_eq!(
        storage_pool_adopt_body("/mnt/kingston1tb", ADOPT_UUID).unwrap(),
        body.as_bytes()
    );
    // the mount goes as given (JSON-escaped only): the node, not the CLI, applies the path rules
    assert_eq!(
        storage_pool_adopt_body("/mnt/a \"b\"/../c", ADOPT_UUID).unwrap(),
        format!(r#"{{"mount":"/mnt/a \"b\"/../c","fs_uuid":"{ADOPT_UUID}"}}"#).into_bytes()
    );
    let table = storage_pool_adopted_table(ADOPTED.as_bytes()).unwrap();
    assert_eq!(
        table,
        format!(
            "POOL     pl_00000000000000000000000001\nFS-UUID  {ADOPT_UUID}\nMOUNT    /mnt/kingston1tb\n"
        )
    );
    assert_eq!(storage_pool_adopted_table(br#"{"pool_id":"x"}"#), None);
    let post = format!("POST /v1/system/nodes/{ND}/storage-pools/adopt HTTP/1.1\r\n");

    // the given key, verbatim; the table
    let (code, out, err, reqs) = adopt_run(
        adopt_command(Some(ND), Some("ik-adopt-cli-000001")),
        Output::Table,
        vec![(200, "", ADOPTED.to_owned())],
        "adopt-key",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 1);
    let (head, sent) = adopt_split(&reqs[0]);
    assert!(head.starts_with(&post), "{head}");
    for line in [
        "Idempotency-Key: ik-adopt-cli-000001".to_owned(),
        "Content-Type: application/json".to_owned(),
        format!("Content-Length: {}", body.len()),
        "Authorization: Bearer nvx1a_secretvalue".to_owned(),
    ] {
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{line}: {head}");
    }
    assert!(!head.contains("If-Match"), "{head}");
    assert_eq!(sent, body.as_bytes(), "the exact body");
    assert_eq!(out, table.clone().into_bytes());

    // no key given: a fresh one per invocation, valid under SEAM-20 §3.16; --output json prints the body unchanged
    let mut minted = Vec::new();
    for tag in ["adopt-mint-1", "adopt-mint-2"] {
        let (code, out, err, reqs) = adopt_run(
            adopt_command(Some(ND), None),
            Output::Json,
            vec![(200, "", ADOPTED.to_owned())],
            tag,
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, ADOPTED.as_bytes(), "json is the body unchanged");
        assert_eq!(reqs.len(), 1);
        let (head, sent) = adopt_split(&reqs[0]);
        assert!(head.starts_with(&post), "{head}");
        assert_eq!(sent, body.as_bytes());
        let k = adopt_key(&head).expect("an Idempotency-Key is sent");
        assert!(nv_stx_errors::idempotency::valid_key(k.as_bytes()), "{k}");
        assert!(k.starts_with(idem::PREFIX), "{k}");
        minted.push(k);
    }
    assert_ne!(minted[0], minted[1], "a fresh key per invocation");

    // a replay under the same key: the node's Idempotent-Replayed 200 is the same success
    let (code, out, err, reqs) = adopt_run(
        adopt_command(Some(ND), Some("ik-adopt-cli-000001")),
        Output::Table,
        vec![(200, "Idempotent-Replayed: true\r\n", ADOPTED.to_owned())],
        "adopt-replayed",
    );
    assert_eq!((code, reqs.len()), (0, 1), "{err}");
    assert_eq!(out, table.into_bytes());

    // without --node: readiness first, then the POST to the node it names
    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let (code, out, err, reqs) = adopt_run(
        adopt_command(None, None),
        Output::Json,
        vec![(200, "", ready), (200, "", ADOPTED.to_owned())],
        "adopt-ready",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(reqs.len(), 2);
    assert!(
        adopt_split(&reqs[0])
            .0
            .starts_with("GET /v1/readiness HTTP/1.1\r\n")
    );
    let (head, sent) = adopt_split(&reqs[1]);
    assert!(head.starts_with(&post), "{head}");
    assert!(adopt_key(&head).is_some(), "{head}");
    assert_eq!(sent, body.as_bytes());
    assert_eq!(out, ADOPTED.as_bytes());
}

/// `node storage-pools adopt` (q192 G5 PR2), DENY.
/// - A malformed `--fs-uuid` (no hyphens, braces, a `urn:uuid:` prefix, a non-hex digit, a misplaced hyphen, too short
///   or too long) is refused at parse; through the whole CLI it exits 2 and nothing connects.
/// - A missing `--mount` or `--fs-uuid` is a usage error, as are an extra word, a bad `--node` or key, another verb's
///   option (`--file`, `--if-match`) and `--mount` / `--fs-uuid` on another verb.
/// - A 409 `PF_POOL_ALREADY_ADOPTED` prints the problem (its code and the pool it names), names the key on stderr and
///   exits 6 (`already_exists`); a 422 `PF_ADOPT_NOT_XFS` exits 2 (`validation_failed`).
#[test]
fn the_storage_pool_adopt_verb_refuses_bad_input_and_renders_a_conflict() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let adopt = |tail: &[&'static str]| -> Vec<&'static str> {
        [&["node", "storage-pools", "adopt"][..], tail].concat()
    };
    let malformed = [
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}",
        "urn:uuid:0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg",
        "0f1e2d3c4-b5a-6978-8796-a5b4c3d2e1f0",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f00",
        "0f1e2d3c-4b5a-6978-8796_a5b4c3d2e1f0",
    ];
    for bad in malformed {
        assert_eq!(canonical_fs_uuid(bad), None, "{bad}");
        let e = parse(&adopt(&["--mount", "/mnt/kingston1tb", "--fs-uuid", bad])).unwrap_err();
        assert!(e.contains("is not a filesystem UUID"), "{bad}: {e}");
    }
    for bad in [
        adopt(&[]),
        adopt(&["--mount", "/mnt/kingston1tb"]),
        adopt(&["--fs-uuid", ADOPT_UUID]),
    ] {
        let e = parse(&bad).unwrap_err();
        assert!(
            e.contains("needs --mount <path> and --fs-uuid"),
            "{bad:?}: {e}"
        );
    }
    for bad in [
        adopt(&["--mount", "/m", "--fs-uuid", ADOPT_UUID, "x"]),
        adopt(&["--mount", "/m", "--fs-uuid", ADOPT_UUID, "--node", "x"]),
        adopt(&[
            "--mount",
            "/m",
            "--fs-uuid",
            ADOPT_UUID,
            "--idempotency-key",
            "short",
        ]),
        adopt(&["--mount", "/m", "--fs-uuid", ADOPT_UUID, "--file", "/f"]),
        adopt(&["--mount", "/m", "--fs-uuid", ADOPT_UUID, "--if-match", "1"]),
        vec!["node", "storage-discoveries", "show", "--mount", "/m"],
        vec![
            "node",
            "storage-discoveries",
            "show",
            "--fs-uuid",
            ADOPT_UUID,
        ],
        vec!["node", "storage-pools"],
    ] {
        assert!(parse(&bad).is_err(), "{bad:?}");
    }

    // through the whole CLI: exit 2, and nothing connects
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    for tail in [
        &["--mount", "/mnt/kingston1tb", "--fs-uuid", malformed[0]][..],
        &["--mount", "/mnt/kingston1tb"],
        &["--fs-uuid", ADOPT_UUID],
    ] {
        let mut argv = vec!["--endpoint", ep.as_str(), "--ca-file", "/c"];
        argv.extend(adopt(tail));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run_cli(Some(&argv), &|_: &str| None, &mut out, &mut err);
        assert_eq!(
            code,
            EXIT_USAGE,
            "{argv:?}: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(
            l.accept().err().map(|e| e.kind()),
            Some(std::io::ErrorKind::WouldBlock),
            "{argv:?} connected"
        );
    }

    // the node's 409: the problem printed with its code and pool, the key named, exit 6
    let (code, out, err, reqs) = adopt_run(
        adopt_command(Some(ND), Some("ik-adopt-cli-000001")),
        Output::Table,
        vec![(409, "", ADOPT_CONFLICT.to_owned())],
        "adopt-409",
    );
    assert_eq!(code, 6, "already_exists exits 6: {err}");
    assert_eq!(reqs.len(), 1);
    assert_eq!(out, format!("{ADOPT_CONFLICT}\n").into_bytes());
    let printed = String::from_utf8(out).unwrap();
    assert!(printed.contains("\"code\":\"already_exists\""), "{printed}");
    assert!(printed.contains("PF_POOL_ALREADY_ADOPTED"), "{printed}");
    assert!(
        printed.contains("\"pool_id\":\"pl_00000000000000000000000001\""),
        "{printed}"
    );
    assert!(err.contains("HTTP 409"), "{err}");
    assert!(
        err.contains(
            "idempotency key: ik-adopt-cli-000001 (replay: nv-stxctl ... node storage-pools adopt"
        ),
        "{err}"
    );
    assert_eq!(problem_exit(ADOPT_CONFLICT.as_bytes()), 6);

    // a 422 adopt refusal exits by its kind
    let not_xfs = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\"status\":422,\
\"code\":\"validation_failed\",\"detail_code\":\"PF_ADOPT_NOT_XFS\",\"detail\":\"The mounted filesystem is not XFS. Nothing \
was written.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, out, _, reqs) = adopt_run(
        adopt_command(Some(ND), None),
        Output::Table,
        vec![(422, "", not_xfs.to_owned())],
        "adopt-422",
    );
    assert_eq!((code, reqs.len()), (2, 1), "validation_failed exits 2");
    assert!(String::from_utf8(out).unwrap().contains("PF_ADOPT_NOT_XFS"));
}

/// A platform baseline view v1 body (S1.6 task 5): a measurement whose method holds a control character, and an
/// unknown member at two levels.
const PB: &str = r#"{"node_id":"nd_00000000000000000000000001","source":"preset","preset_id":"dev-combined-bf3-b3220@2","declaration":null,"preset_baseline":{"memory_bytes":"4294967296","reserved_cpus":"0-1","services":["ovs-vswitchd","kubelet","doca-telemetry-service","dmsd"],"measurement":{"cpu_millicores_idle":350,"method":"pidstat\u001b[2J","evidence":"sha256:00ff"},"later":1},"coexistence_report":null,"later":2}"#;

/// `platform baseline show [--node <node_id>]` (S1.6 task 5; SEAM-26 §3.10). ALLOW: it parses with and without
/// `--node`; without it the run sends readiness, then `GET /v1/system/nodes/<id>/platform-baseline`, and prints the
/// key/value rows of the preset baseline (the exact byte count, the services comma-separated, a control character as
/// `?`, the two v1 nulls as `-`; an absent measurement as `-`); `--output json` prints the body unchanged. DENY: a bad
/// `--node`, an extra word, a missing verb or another verb's option is a usage error; a 401 prints the raw problem and
/// exits 3, never a table.
#[test]
fn the_platform_baseline_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["platform", "baseline", "show"]),
        Ok(Command::PlatformBaseline(None))
    );
    assert_eq!(
        parse(&["platform", "baseline", "show", "--node", ND]),
        Ok(Command::PlatformBaseline(Some(ND.to_owned())))
    );
    for bad in [
        &["platform", "baseline", "show", "--node", "x"][..],
        &["platform", "baseline", "show", ND],
        &["platform", "baseline"],
        &["platform", "baseline", "declare"],
        &["platform", "baseline", "show", "--output-file", "/tmp/x"],
        &["platform", "baseline", "show", "--page-size", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("platform baseline show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::PlatformBaseline(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/platform-baseline"))
    );
    assert_eq!(get_target(&Command::PlatformBaseline(None)), None);
    let t = platform_baseline_table(PB.as_bytes()).unwrap();
    let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(
        rows,
        vec![
            vec!["NODE", "nd_00000000000000000000000001"],
            vec!["SOURCE", "preset"],
            vec!["PRESET", "dev-combined-bf3-b3220@2"],
            vec!["MEMORY", "4294967296"],
            vec!["RESERVED-CPUS", "0-1"],
            vec![
                "SERVICES",
                "ovs-vswitchd,kubelet,doca-telemetry-service,dmsd"
            ],
            vec!["IDLE-MILLICORES", "350"],
            vec!["METHOD", "pidstat?[2J"],
            vec!["EVIDENCE", "sha256:00ff"],
            vec!["DECLARATION", "-"],
            vec!["COEXISTENCE-REPORT", "-"],
        ]
    );
    // the preset baseline is never shown as a declaration
    assert!(!t.contains("(set)"), "{t}");
    // no reserved CPUs and no measurement: their rows are `-`
    let bare = PB
        .replacen(r#""reserved_cpus":"0-1","#, "", 1)
        .replacen(
            r#","measurement":{"cpu_millicores_idle":350,"method":"pidstat\u001b[2J","evidence":"sha256:00ff"}"#,
            "",
            1,
        );
    assert!(!bare.contains("measurement") && !bare.contains("reserved_cpus"));
    let tb = platform_baseline_table(bare.as_bytes()).unwrap();
    for key in ["RESERVED-CPUS", "IDLE-MILLICORES", "METHOD", "EVIDENCE"] {
        assert!(
            tb.lines()
                .any(|l| l.split_whitespace().collect::<Vec<_>>() == [key, "-"]),
            "{key}: {tb}"
        );
    }
    assert_eq!(platform_baseline_table(br#"{"x":1}"#), None);

    let ready = format!(r#"{{"authority_scope":"node","node_id":"{ND}"}}"#);
    let item = format!("GET /v1/system/nodes/{ND}/platform-baseline HTTP/1.1");
    let (code, out, lines) = run_seq(
        Command::PlatformBaseline(None),
        Output::Table,
        vec![(200, ready), (200, PB.to_owned())],
        "pb-table",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["GET /v1/readiness HTTP/1.1".to_owned(), item.clone()]
    );
    assert_eq!(out, t.into_bytes());
    let (code, out, lines) = run_seq(
        Command::PlatformBaseline(Some(ND.to_owned())),
        Output::Json,
        vec![(200, PB.to_owned())],
        "pb-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, PB.as_bytes());
    let (code, out, lines) = run_seq(
        Command::PlatformBaseline(Some(ND.to_owned())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "pb-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// A diagnostics view v1 body (S1.6 task 5): a detail with a space, a name with a control character, and an unknown
/// member at two levels.
const DIAG: &str = r#"{"node_id":"nd_00000000000000000000000001","observed_unix_ms":"1762400000123","components":[{"name":"cluster","kind":"health","state":"not_associated","detail":"dependency"},{"name":"nv-stx-provider@cp-023","kind":"provider","state":"running","later":1},{"name":"st\u001b[2Jorage","kind":"scc","state":"connected"},{"name":"nv-stx-agent","kind":"service","state":"running","detail":"nv-stx-agent.service and more"}],"later":2}"#;

/// `system diagnostics show` (S1.6 task 5). ALLOW: it parses; the run sends one `GET /v1/system/diagnostics` (no
/// readiness first) and prints KIND, NAME, STATE, DETAIL rows in the body's order (an absent detail as `-`, a control
/// character as `?`, a space kept only in DETAIL), with a `(truncated)` line for a truncated view; `--output json`
/// prints the body unchanged. DENY: an extra word, a missing verb, `--node` or another verb's option is a usage error;
/// a 401 prints the raw problem and exits 3, never a table.
#[test]
fn the_diagnostics_verb_parses_renders_and_runs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["system", "diagnostics", "show"]),
        Ok(Command::SystemDiagnosticsShow)
    );
    for bad in [
        &["system", "diagnostics"][..],
        &["system", "diagnostics", "show", "x"],
        &["system", "diagnostics", "list"],
        &["system", "diagnostics", "show", "--node", ND],
        &["system", "diagnostics", "show", "--page-size", "1"],
        &["system", "diagnostics", "show", "--output-file", "/tmp/x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("system diagnostics show"));
    assert_eq!(
        get_target(&Command::SystemDiagnosticsShow).as_deref(),
        Some("/v1/system/diagnostics")
    );
    let t = diagnostics_table(DIAG.as_bytes()).unwrap();
    // the first three columns hold no space; DETAIL, the last, is the rest of the line
    let rows: Vec<Vec<String>> = t
        .lines()
        .map(|l| {
            let mut w: Vec<String> = l.split_whitespace().take(3).map(str::to_owned).collect();
            let rest = l.split_whitespace().skip(3).collect::<Vec<_>>().join(" ");
            w.push(rest);
            w
        })
        .collect();
    let want: Vec<Vec<&str>> = vec![
        vec!["KIND", "NAME", "STATE", "DETAIL"],
        vec!["health", "cluster", "not_associated", "dependency"],
        vec!["provider", "nv-stx-provider@cp-023", "running", "-"],
        vec!["scc", "st?[2Jorage", "connected", "-"],
        vec![
            "service",
            "nv-stx-agent",
            "running",
            "nv-stx-agent.service and more",
        ],
    ];
    assert_eq!(rows, want, "{t}");
    assert!(!t.contains("(truncated)"), "{t}");
    let cut = DIAG.replacen(r#","later":2}"#, r#","truncated":true}"#, 1);
    assert_ne!(cut, DIAG);
    assert!(
        diagnostics_table(cut.as_bytes())
            .unwrap()
            .ends_with("(truncated)\n")
    );
    assert_eq!(diagnostics_table(br#"{"x":1}"#), None);

    let item = "GET /v1/system/diagnostics HTTP/1.1".to_owned();
    let (code, out, lines) = run_seq(
        Command::SystemDiagnosticsShow,
        Output::Table,
        vec![(200, DIAG.to_owned())],
        "diag-table",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, t.into_bytes());
    let (code, out, lines) = run_seq(
        Command::SystemDiagnosticsShow,
        Output::Json,
        vec![(200, DIAG.to_owned())],
        "diag-json",
    );
    assert_eq!((code, lines), (0, vec![item.clone()]));
    assert_eq!(out, DIAG.as_bytes());
    let (code, out, lines) = run_seq(
        Command::SystemDiagnosticsShow,
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "diag-401",
    );
    assert_eq!((code, lines), (3, vec![item]));
    assert_eq!(out, format!("{PROBLEM}\n").into_bytes());
}

/// `system support-bundle create [--output-file <path>]` (G2-R4). ALLOW: it parses with and without the file; it
/// sends `POST /v1/system/support-bundles` with `Content-Length: 0`, the session's token and no Idempotency-Key; the
/// bundle goes to stdout (byte-equal with `--output json`), or into a new file of mode 0600 holding exactly the body,
/// with nothing on stdout. DENY: `--output-file` on another verb and an extra word are usage errors; an existing path
/// (a regular file or a symlink) is refused with exit 2 before anything is sent and is left unchanged; a 403 writes no
/// file and exits by its kind.
#[test]
fn the_support_bundle_verb_writes_stdout_or_a_new_private_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let create = |p: Option<&str>| Command::SupportBundleCreate {
        output_file: p.map(PathBuf::from),
    };
    assert_eq!(
        parse(&["system", "support-bundle", "create"]),
        Ok(create(None))
    );
    assert_eq!(
        parse(&[
            "system",
            "support-bundle",
            "create",
            "--output-file",
            "/b.json"
        ]),
        Ok(create(Some("/b.json")))
    );
    for bad in [
        &["system", "support-bundle", "create", "extra"][..],
        &["system", "support-bundle"],
        &["system", "logs", "list", "--output-file", "/b.json"],
        &["system", "support-bundle", "create", "--node", ND],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("system support-bundle create [--output-file <path>]"));
    assert_eq!(get_target(&create(None)), None);

    let bundle = r#"{"node_id":"nd_00000000000000000000000001","created_at":"2026-11-10T00:00:00.000Z","manifest":[],"files":{}}"#;
    let (code, out, lines, _) = run_seq_err(
        create(None),
        Output::Json,
        vec![(200, bundle.to_owned())],
        "bundle-stdout",
    );
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        vec!["POST /v1/system/support-bundles HTTP/1.1".to_owned()]
    );
    assert_eq!(out, bundle.as_bytes());
    let head = UploadClient {
        host_header: "h:1",
        bearer: Some("t"),
        user_agent: "u",
    }
    .support_bundle_head()
    .unwrap();
    assert!(head.contains("\r\nContent-Length: 0\r\n"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("idempotency-key"),
        "{head}"
    );

    let d = tmp("bundle-file");
    std::fs::create_dir_all(&d).unwrap();
    let target = d.join("bundle.json");
    let (code, out, lines, _) = run_seq_err(
        create(Some(target.to_str().unwrap())),
        Output::Table,
        vec![(200, bundle.to_owned())],
        "bundle-file-run",
    );
    assert_eq!((code, lines.len()), (0, 1));
    assert!(out.is_empty(), "the bundle goes to the file only");
    assert_eq!(std::fs::read(&target).unwrap(), bundle.as_bytes());
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // an existing file, then a symlink: refused before any request, left unchanged
    let link = d.join("link.json");
    std::os::unix::fs::symlink(d.join("elsewhere.json"), &link).unwrap();
    for existing in [&target, &link] {
        let (code, out, lines, err) = run_seq_err(
            create(Some(existing.to_str().unwrap())),
            Output::Table,
            vec![(200, bundle.to_owned())],
            "bundle-exists",
        );
        assert_eq!(code, 2, "{err}");
        assert!(lines.is_empty(), "nothing is sent: {lines:?}");
        assert!(out.is_empty());
        assert!(err.contains("exists"), "{err}");
    }
    assert_eq!(std::fs::read(&target).unwrap(), bundle.as_bytes());
    assert!(
        !d.join("elsewhere.json").exists(),
        "the symlink is never followed"
    );

    // a refusal writes no file
    let fresh = d.join("refused.json");
    let (code, _, lines, _) = run_seq_err(
        create(Some(fresh.to_str().unwrap())),
        Output::Table,
        vec![(401, PROBLEM.to_owned())],
        "bundle-401",
    );
    assert_eq!((code, lines.len()), (3, 1));
    assert!(!fresh.exists());
    let _ = std::fs::remove_dir_all(d);
}

// `plugins import-dir <dir>` (WP-D3-29 task 3, card-direct half)

/// One ustar entry (harness data): a 512-byte header with the name, mode, octal size, checksum, regular-file type and
/// `ustar\0`, then the data zero-padded to the next block.
fn ustar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[108..115].copy_from_slice(b"0000000");
    h[116..123].copy_from_slice(b"0000000");
    h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    h[136..147].copy_from_slice(b"00000000000");
    h[148..156].copy_from_slice(b"        ");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = h.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out
}

/// A minimal `.nvx`: `nvx-layout`, `manifest.json` and the two-block zero tail. Harness data for the CLI's reader, not a
/// SEAM-19 golden (no profile golden exists in `fixtures/artifact` or `nvx.py`); the card is never involved.
pub(crate) fn nvx(manifest: &str) -> Vec<u8> {
    let mut b = ustar("nvx-layout", b"nvx 1\n");
    b.extend(ustar("manifest.json", manifest.as_bytes()));
    b.extend([0u8; 1024]);
    b
}

/// `sha256:` and the lowercase hex SHA-256 of `b`, computed here (container §3: the artifact digest is the manifest
/// entry's), not by the reader under test.
fn digest_text(b: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let hex: String = d.as_ref().iter().map(|x| format!("{x:02x}")).collect();
    format!("sha256:{hex}")
}

/// A manifest with the fields the CLI reads, plus `dependencies[]` as `(name, artifact_kind, artifact_digest)`.
pub(crate) fn manifest(kind: &str, name: &str, deps: &[(&str, &str, &str)]) -> String {
    let deps: Vec<serde_json::Value> = deps
        .iter()
        .map(|(n, k, d)| serde_json::json!({"name": n, "artifact_kind": k, "artifact_digest": d}))
        .collect();
    serde_json::json!({
        "schema": "nv-stx.artifact-manifest.v1", "artifact_kind": kind, "name": name,
        "version": "1.0.0", "release_id": format!("{name}-1.0.0"), "dependencies": deps,
    })
    .to_string()
}

const ENVELOPE: &str = r#"{"payloadType":"application/vnd.nv-stx.trust-timestamp.v1+json","payload":"eyJ0aW1lIjoxfQ==","signatures":[{"keyid":"root-1","sig":"AAAA"}]}"#;

/// One bundle file as the test wrote it.
#[derive(Clone, Debug)]
pub(crate) struct Art {
    pub(crate) file: String,
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    pub(crate) digest: String,
    pub(crate) bytes: Vec<u8>,
}

impl Art {
    pub(crate) fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
}

/// Writes the `.nvx` `file` of `kind` named `name` with pins `deps` into `dir`.
fn art(dir: &Path, file: &str, kind: &'static str, name: &str, deps: &[(&str, &str, &str)]) -> Art {
    let m = manifest(kind, name, deps);
    let bytes = nvx(&m);
    std::fs::write(dir.join(file), &bytes).unwrap();
    Art {
        file: file.to_owned(),
        kind,
        name: name.to_owned(),
        digest: digest_text(m.as_bytes()),
        bytes,
    }
}

/// A valid bundle in `dir`: `a.nvx` (plugin `a`), `p.nvx` (the profile pinning `a`) and `trust.dsse.json`.
pub(crate) fn bundle(dir: &Path) -> (Art, Art) {
    std::fs::create_dir_all(dir).unwrap();
    let a = art(dir, "a.nvx", "plugin", "a", &[]);
    let p = art(dir, "p.nvx", "profile", "p", &[("a", "plugin", &a.digest)]);
    std::fs::write(dir.join("trust.dsse.json"), ENVELOPE).unwrap();
    (a, p)
}

pub(crate) const IA: &str = "pu_00000000000000000000000002";
pub(crate) const IP: &str = "pu_00000000000000000000000003";

/// The upload session the double answers for `a`.
pub(crate) fn session(
    a: &Art,
    id: &str,
    state: &str,
    received: &[(u64, u64)],
    max_chunk: u32,
) -> serde_json::Value {
    let received: Vec<serde_json::Value> = received
        .iter()
        .map(|(s, e)| serde_json::json!({"start": s, "end": e}))
        .collect();
    serde_json::json!({
        "upload_id": id,
        "reservation": {
            "artifact_kind": a.kind,
            "release": {"package_id": a.name, "release_id": format!("{}-1.0.0", a.name), "version": "1.0.0"},
            "expected_digest": a.digest, "total_size": a.size(),
        },
        "state": state, "received": received, "max_chunk_bytes": max_chunk,
        "expires_at": "2026-11-10T00:00:00.000Z",
    })
}

pub(crate) fn verified(a: &Art, id: &str) -> String {
    let mut s = session(a, id, "verified", &[(0, a.size())], 1 << 20);
    s["verification"] = serde_json::json!({
        "artifact_digest": a.digest, "signature_status": "verified",
        "provenance_status": "verified", "abi_basis": "platform_release",
    });
    s.to_string()
}

/// A fresh upload of `a` under `id`: reserve (open, nothing received), the one chunk, complete (verified).
pub(crate) fn fresh(a: &Art, id: &str) -> Vec<(u16, String)> {
    vec![
        (201, session(a, id, "open", &[], 1 << 20).to_string()),
        (
            200,
            session(a, id, "open", &[(0, a.size())], 1 << 20).to_string(),
        ),
        (200, verified(a, id)),
    ]
}

/// The import-dir double: one connection per answer, in order. It keeps each request's full head and reads the body to
/// its `Content-Length` before answering, so an unread byte never turns the close into a reset; `accepted` counts every
/// connection, also one that never sent a head.
pub(crate) fn serve_full(
    cfg: Arc<ServerConfig>,
    answers: Vec<(u16, String)>,
) -> (u16, std::sync::mpsc::Receiver<String>, Arc<AtomicU32>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    let accepted = Arc::new(AtomicU32::new(0));
    let seen = Arc::clone(&accepted);
    std::thread::spawn(move || {
        for (status, body) in answers {
            let Ok((tcp, _)) = l.accept() else { return };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read(&mut b).unwrap_or(0) == 0 {
                    return;
                }
                head.push(b[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let len = header(&head, "content-length").map_or(0, |v| v.parse::<usize>().unwrap());
            let mut sent = vec![0u8; len];
            if tls.read_exact(&mut sent).is_err() {
                return;
            }
            let _ = tx.send(head);
            let kind = if status < 300 {
                "application/json"
            } else {
                "application/problem+json"
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx, accepted)
}

/// A request head's header `name` (case-insensitive).
pub(crate) fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    })
}

/// A request head's request line.
pub(crate) fn request_line(head: &str) -> &str {
    head.lines().next().unwrap_or_default()
}

/// What one `plugins import-dir` run did.
struct DirRun {
    code: u8,
    summary: Option<serde_json::Value>,
    err: String,
    heads: Vec<String>,
    accepted: u32,
}

/// Runs `plugins import-dir <dir>` against a fresh card serving `answers`.
fn run_dir(dir: &Path, answers: Vec<(u16, String)>, tag: &str) -> DirRun {
    let d = tmp(tag);
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let n = answers.len();
    let (port, rx, accepted) = serve_full(cfg, answers);
    let mut r = remote(port, ca);
    r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
    r.command = Command::ImportDir {
        dir: dir.to_owned(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(&r, &mut out, &mut err);
    let mut heads = Vec::new();
    while heads.len() < n {
        let Ok(h) = rx.recv_timeout(Duration::from_millis(300)) else {
            break;
        };
        heads.push(h);
    }
    let _ = std::fs::remove_dir_all(d);
    DirRun {
        code,
        summary: serde_json::from_slice(&out).ok(),
        err: String::from_utf8(err).unwrap(),
        heads,
        accepted: accepted.load(Ordering::SeqCst),
    }
}

/// DENY: the run exits 2, the double (one sentinel answer queued) accepted ZERO connections and recorded ZERO request
/// heads, nothing is printed on stdout, and stderr names each of `names`.
fn denied(dir: &Path, tag: &str, names: &[&str]) {
    let run = run_dir(dir, vec![(200, "{}".to_owned())], tag);
    assert_eq!(
        (run.accepted, run.heads.len()),
        (0, 0),
        "{tag}: the double saw a request: {:?}",
        run.heads
    );
    assert_eq!(run.code, 2, "{tag}: {}", run.err);
    assert!(run.summary.is_none(), "{tag}: a refusal prints no summary");
    for n in names {
        assert!(run.err.contains(n), "{tag}: {n} is not named: {}", run.err);
    }
}

pub(crate) const UPLOADS: &str = "/v1/system/plugin-packages/uploads";

/// The grammar: `plugins import-dir <dir>`. DENY: no directory, an extra word, `--resume`.
#[test]
fn the_plugins_import_dir_grammar() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["plugins", "import-dir", "/b"]),
        Ok(Command::ImportDir {
            dir: PathBuf::from("/b")
        })
    );
    assert!(USAGE.contains("plugins import-dir <dir>"));
    for bad in [
        &["plugins", "import-dir"][..],
        &["plugins", "import-dir", "/b", "/c"],
        &["plugins", "import-dir", "/b", "--resume", PU],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// DENY (XO): a file whose name and kind match the pin but whose digest differs is refused before any connection,
/// naming the file.
#[test]
fn import_dir_refuses_a_pinned_digest_mismatch_before_any_request() {
    let dir = tmp("idmismatch");
    bundle(&dir);
    let other =
        manifest("plugin", "a", &[]).replace("\"version\":\"1.0.0\"", "\"version\":\"1.0.1\"");
    std::fs::write(dir.join("a.nvx"), nvx(&other)).unwrap();
    denied(&dir, "mismatch", &["a.nvx", "digest"]);
    let _ = std::fs::remove_dir_all(dir);
}

/// DENY (XO): a pin with no file in the directory is refused before any connection, naming the pin.
#[test]
fn import_dir_refuses_a_missing_pinned_nvx_before_any_request() {
    let dir = tmp("idmissing");
    let (a, _) = bundle(&dir);
    std::fs::remove_file(dir.join("a.nvx")).unwrap();
    denied(&dir, "missing", &["pins a (plugin)", &a.digest]);
    let _ = std::fs::remove_dir_all(dir);
}

/// DENY (XO): a stray file (neither `*.nvx` nor the one `*.dsse.json`), a dotfile included, is refused before any
/// connection, naming the file.
#[test]
fn import_dir_refuses_a_stray_file_before_any_request() {
    for (tag, stray) in [("stray", "notes.txt"), ("dotfile", ".hidden.nvx")] {
        let dir = tmp(tag);
        bundle(&dir);
        std::fs::write(dir.join(stray), b"x").unwrap();
        denied(&dir, tag, &[stray, "stray"]);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// DENY (XO): a symlink entry (to a valid `.nvx`) and a `<dir>` that is itself a symlink (to a valid bundle) are each
/// refused before any connection, naming the link.
#[test]
fn import_dir_refuses_a_symlink_before_any_request() {
    let dir = tmp("idsymlink");
    let (a, _) = bundle(&dir);
    let elsewhere = tmp("idsymlink-target");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("a.nvx"), &a.bytes).unwrap();
    std::fs::remove_file(dir.join("a.nvx")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("a.nvx"), dir.join("a.nvx")).unwrap();
    denied(&dir, "symlink-entry", &["a.nvx", "symlink"]);

    let real = tmp("idsymlink-real");
    bundle(&real);
    let link = tmp("idsymlink-dir");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    denied(
        &link,
        "symlink-dir",
        &[&link.display().to_string(), "symlink"],
    );
    for p in [&dir, &elsewhere, &real] {
        let _ = std::fs::remove_dir_all(p);
    }
    let _ = std::fs::remove_file(link);
}

/// DENY (review HIGH): a `<dir>` that is a symlink to a valid bundle, given with a trailing `/` (`link/`, `link//`)
/// or as `link/.`, is refused as the plain symlink is, before any connection: `lstat` follows the link through a
/// trailing slash, so the operand is normalised first.
#[test]
fn import_dir_refuses_a_symlinked_dir_with_a_trailing_slash_before_any_request() {
    let real = tmp("idslash-real");
    bundle(&real);
    let link = tmp("idslash-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let shown = link.display().to_string();
    for (tag, suffix) in [("slash-1", "/"), ("slash-2", "//"), ("slash-dot", "/.")] {
        let given = PathBuf::from(format!("{shown}{suffix}"));
        denied(&given, tag, &[&format!("{shown} is a symlink"), "symlink"]);
    }
    let _ = std::fs::remove_dir_all(real);
    let _ = std::fs::remove_file(link);
}

/// ALLOW (review HIGH): a real bundle directory given as `dir/` still imports: the same request sequence as the
/// plain operand, exit 0, both artifacts staged.
#[test]
fn import_dir_accepts_a_real_dir_with_a_trailing_slash() {
    let dir = tmp("idslash-allow");
    let (a, p) = bundle(&dir);
    let given = PathBuf::from(format!("{}/", dir.display()));
    let run = run_dir(
        &given,
        [fresh(&a, IA), fresh(&p, IP)].concat(),
        "slash-allow",
    );
    assert_eq!(run.code, 0, "{}", run.err);
    let lines: Vec<&str> = run.heads.iter().map(|h| request_line(h)).collect();
    assert_eq!(
        lines,
        [
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IA}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IA}/complete HTTP/1.1"),
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IP}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IP}/complete HTTP/1.1"),
        ]
    );
    assert_eq!(run.accepted, 6);
    let s = run.summary.expect("one JSON summary");
    let arts = s["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 2);
    for (got, art) in arts.iter().zip([&a, &p]) {
        assert_eq!(got["digest"], art.digest.as_str());
        assert_eq!(got["state"], "staged");
    }
    assert_eq!(s["directory"], dir.display().to_string());
    assert_eq!(s["installed"], 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// DENY (XO): a directory without a profile, and one with two, are refused before any connection.
#[test]
fn import_dir_refuses_no_profile_and_two_profiles_before_any_request() {
    let dir = tmp("idnoprofile");
    bundle(&dir);
    std::fs::remove_file(dir.join("p.nvx")).unwrap();
    denied(&dir, "no-profile", &["no profile"]);

    let dir2 = tmp("idtwoprofiles");
    let (a, _) = bundle(&dir2);
    art(
        &dir2,
        "q.nvx",
        "profile",
        "q",
        &[("a", "plugin", &a.digest)],
    );
    denied(&dir2, "two-profiles", &["2 profiles", "p.nvx", "q.nvx"]);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(dir2);
}

/// DENY: the other preflight refusals (an unpinned `.nvx`, two files with one digest, a pin whose file has another
/// name, a subdirectory, a non-UTF-8 name, a missing, second or malformed trust envelope, an unreadable artifact),
/// each with zero requests.
#[test]
fn import_dir_refuses_the_other_preflight_failures_before_any_request() {
    use std::os::unix::ffi::OsStrExt;
    type Mutate = fn(&Path, &Art);
    let cases: [(&str, Mutate, &[&str]); 10] = [
        (
            "unpinned",
            |d, _| {
                art(d, "b.nvx", "plugin", "b", &[]);
            },
            &["b.nvx", "not pinned"],
        ),
        (
            "same-digest",
            |d, a| std::fs::write(d.join("c.nvx"), &a.bytes).unwrap(),
            &["a.nvx", "c.nvx", "one digest"],
        ),
        (
            "subdir",
            |d, _| std::fs::create_dir(d.join("sub")).unwrap(),
            &["sub", "directory"],
        ),
        (
            "non-utf8",
            |d, _| std::fs::write(d.join(std::ffi::OsStr::from_bytes(b"\xff.nvx")), b"x").unwrap(),
            &["not UTF-8"],
        ),
        (
            "no-trust",
            |d, _| std::fs::remove_file(d.join("trust.dsse.json")).unwrap(),
            &["no trust timestamp envelope"],
        ),
        (
            "two-trust",
            |d, _| std::fs::write(d.join("second.dsse.json"), ENVELOPE).unwrap(),
            &["second.dsse.json", "trust.dsse.json"],
        ),
        (
            "trust-type",
            |d, _| {
                std::fs::write(
                    d.join("trust.dsse.json"),
                    ENVELOPE.replace("trust-timestamp", "trust-policy"),
                )
                .unwrap();
            },
            &["trust.dsse.json", "payloadType"],
        ),
        (
            "trust-shape",
            |d, _| {
                std::fs::write(
                    d.join("trust.dsse.json"),
                    ENVELOPE.replace("\"payload\":", "\"body\":"),
                )
                .unwrap();
            },
            &["trust.dsse.json", "DSSE envelope"],
        ),
        (
            "unreadable",
            |d, _| std::fs::write(d.join("a.nvx"), b"not a tar file".repeat(64)).unwrap(),
            &["a.nvx"],
        ),
        (
            "renamed-pin",
            |d, _| {
                // the pinned digest, but under another name: the profile pins `a`, the file says `z`
                let m = manifest("plugin", "z", &[]);
                std::fs::write(d.join("a.nvx"), nvx(&m)).unwrap();
                art(
                    d,
                    "p.nvx",
                    "profile",
                    "p",
                    &[("a", "plugin", &digest_text(m.as_bytes()))],
                );
            },
            &["a.nvx", "is z (plugin)"],
        ),
    ];
    for (tag, mutate, names) in cases {
        let dir = tmp(tag);
        let (a, _) = bundle(&dir);
        mutate(&dir, &a);
        denied(&dir, tag, names);
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// ALLOW (XO): the exact request sequence, against literal strings: the pin `a`, then the profile `p`, each a reserve
/// under the digest-derived Idempotency-Key, its one chunk (the file's bytes, by their SHA-256), and a complete under
/// the completion key. No `PUT /v1/system/trust`, no installation route. The summary has both staged, the trust
/// envelope not applied and nothing installed; exit 0.
#[test]
fn import_dir_stages_the_pin_then_the_profile_and_installs_nothing() {
    let dir = tmp("idallow");
    let (a, p) = bundle(&dir);
    let run = run_dir(&dir, [fresh(&a, IA), fresh(&p, IP)].concat(), "allow");
    assert_eq!(run.code, 0, "{}", run.err);
    let lines: Vec<&str> = run.heads.iter().map(|h| request_line(h)).collect();
    assert_eq!(
        lines,
        [
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IA}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IA}/complete HTTP/1.1"),
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IP}/chunks/0 HTTP/1.1"),
            format!("POST {UPLOADS}/{IP}/complete HTTP/1.1"),
        ]
    );
    assert_eq!(run.accepted, 6);
    for (i, art) in [(0, &a), (3, &p)] {
        let hex = &art.digest["sha256:".len()..];
        let whole = &digest_text(&art.bytes)["sha256:".len()..];
        // S4.26 F1: the keys bind the artifact digest, the whole stream's SHA-256 and its size, as sent on the wire
        let tail = format!("{}_{}_{}", &hex[..32], &whole[..32], art.bytes.len());
        assert_eq!(
            header(&run.heads[i], "idempotency-key"),
            Some(format!("ik_nvstxctl_r_{tail}").as_str())
        );
        assert_eq!(
            header(&run.heads[i + 2], "idempotency-key"),
            Some(format!("ik_nvstxctl_c_{tail}").as_str())
        );
        assert_eq!(
            header(&run.heads[i + 1], "nv-stx-chunk-sha256"),
            Some(whole)
        );
    }
    for h in &run.heads {
        let l = request_line(h);
        assert!(!l.contains("/v1/system/trust"), "{l}");
        assert!(!l.contains("install"), "{l}");
    }
    let s = run.summary.expect("one JSON summary");
    let arts = s["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 2);
    for (got, (art, id)) in arts.iter().zip([(&a, IA), (&p, IP)]) {
        assert_eq!(got["file"], art.file.as_str());
        assert_eq!(got["digest"], art.digest.as_str());
        assert_eq!(got["artifact_kind"], art.kind);
        assert_eq!(got["state"], "staged");
        assert_eq!(got["upload_id"], id);
    }
    assert_eq!(s["profile"]["file"], "p.nvx");
    assert_eq!(s["profile"]["digest"], p.digest.as_str());
    assert_eq!(s["trust"]["file"], "trust.dsse.json");
    assert_eq!(s["trust"]["applied"], false);
    assert!(
        s["trust"]["reason"]
            .as_str()
            .unwrap()
            .contains("trust update --timestamp")
    );
    assert_eq!(s["installed"], 0);
    assert!(
        run.err.contains("trust trust.dsse.json: not applied"),
        "{}",
        run.err
    );
    assert!(run.err.contains("none installed"), "{}", run.err);
    let _ = std::fs::remove_dir_all(dir);
}

/// A core/role bundle in `dir` (S5.3 T5, WP-D4-03 task 5; the shape `cargo xtask package-profile` writes): one release
/// of each of core, kms-service, data-service and management-service, and `profile.nvx` pinning the four in that order.
fn role_bundle(dir: &Path) -> (Vec<Art>, Art) {
    std::fs::create_dir_all(dir).unwrap();
    let pins = vec![
        art(dir, "core.nvx", "core", "nv-stx-core", &[]),
        art(dir, "kms.nvx", "kms-service", "nv-stx-kms", &[]),
        art(dir, "storage.nvx", "data-service", "nv-stx-storage", &[]),
        art(
            dir,
            "verifier.nvx",
            "management-service",
            "nv-stx-verifier",
            &[],
        ),
    ];
    let deps: Vec<(&str, &str, &str)> = pins
        .iter()
        .map(|a| (a.name.as_str(), a.kind, a.digest.as_str()))
        .collect();
    let p = art(dir, "profile.nvx", "profile", "nv-stx-profile", &deps);
    std::fs::write(dir.join("trust.dsse.json"), ENVELOPE).unwrap();
    (pins, p)
}

/// S5.3 T5 ALLOW: import-dir takes core and role releases as pins, not only plugins. A profile pinning core,
/// kms-service, data-service and management-service passes the preflight, and the run stages the four pins in the
/// profile's `dependencies[]` order and then the profile (reserve, chunk, complete each), installs nothing and exits 0.
#[test]
fn import_dir_stages_core_and_role_pins_then_the_profile() {
    let dir = tmp("idroles");
    let (pins, p) = role_bundle(&dir);
    let order: Vec<&Art> = pins.iter().chain([&p]).collect();
    let ids: Vec<String> = (10..15).map(|n| format!("pu_{n:026}")).collect();
    let answers = order
        .iter()
        .zip(&ids)
        .flat_map(|(a, id)| fresh(a, id))
        .collect();
    let run = run_dir(&dir, answers, "roles");
    assert_eq!(run.code, 0, "{}", run.err);
    let lines: Vec<&str> = run.heads.iter().map(|h| request_line(h)).collect();
    let want: Vec<String> = ids
        .iter()
        .flat_map(|id| {
            [
                format!("POST {UPLOADS} HTTP/1.1"),
                format!("PUT {UPLOADS}/{id}/chunks/0 HTTP/1.1"),
                format!("POST {UPLOADS}/{id}/complete HTTP/1.1"),
            ]
        })
        .collect();
    assert_eq!(lines, want);
    assert_eq!(run.accepted, 15);
    let s = run.summary.expect("one JSON summary");
    let arts = s["artifacts"].as_array().unwrap();
    assert_eq!(arts.len(), 5);
    for (got, (art, id)) in arts.iter().zip(order.iter().zip(&ids)) {
        assert_eq!(got["file"], art.file.as_str());
        assert_eq!(got["digest"], art.digest.as_str());
        assert_eq!(got["artifact_kind"], art.kind);
        assert_eq!(got["state"], "staged");
        assert_eq!(got["upload_id"], id.as_str());
    }
    assert_eq!(s["profile"]["file"], "profile.nvx");
    assert_eq!(s["installed"], 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// S5.3 T5 DENY: a role release in the bundle that the profile does not pin (a second kms-service `.nvx` beside the
/// pinned one) is refused with exit 2 before any connection, naming the file.
#[test]
fn import_dir_refuses_an_unpinned_role_release_before_any_request() {
    let dir = tmp("idrolestray");
    role_bundle(&dir);
    let extra = art(&dir, "kms-next.nvx", "kms-service", "nv-stx-kms-next", &[]);
    denied(
        &dir,
        "role-unpinned",
        &["kms-next.nvx", "not pinned", &extra.digest],
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// Rerun (resume): the same bundle again. A reserve answered with a verified session replays it, so the rerun sends
/// exactly one reserve per artifact, under the first run's keys, and exits 0. A reserve answered with an open session
/// that has the first 1024 bytes resumes it: only the missing chunks, then the completion.
#[test]
fn import_dir_rerun_replays_verified_sessions_and_resumes_an_open_one() {
    let dir = tmp("idrerun");
    let (a, p) = bundle(&dir);
    let first = run_dir(&dir, [fresh(&a, IA), fresh(&p, IP)].concat(), "rerun-1");
    assert_eq!(first.code, 0, "{}", first.err);
    let keys = |run: &DirRun| -> Vec<String> {
        run.heads
            .iter()
            .filter(|h| request_line(h) == format!("POST {UPLOADS} HTTP/1.1"))
            .map(|h| header(h, "idempotency-key").unwrap().to_owned())
            .collect()
    };

    let again = run_dir(
        &dir,
        vec![(200, verified(&a, IA)), (200, verified(&p, IP))],
        "rerun-2",
    );
    assert_eq!(again.code, 0, "{}", again.err);
    assert_eq!((again.heads.len(), again.accepted), (2, 2));
    assert_eq!(keys(&again), keys(&first));
    assert_eq!(keys(&again).len(), 2);
    let s = again.summary.unwrap();
    assert_eq!(s["artifacts"][0]["state"], "staged");
    assert_eq!(s["artifacts"][1]["state"], "staged");

    assert_eq!(
        a.size(),
        3072,
        "four header/data blocks and the two-block tail"
    );
    let resumed = run_dir(
        &dir,
        vec![
            (200, session(&a, IA, "open", &[(0, 1024)], 1024).to_string()),
            (200, session(&a, IA, "open", &[(0, 2048)], 1024).to_string()),
            (200, session(&a, IA, "open", &[(0, 3072)], 1024).to_string()),
            (200, verified(&a, IA)),
            (200, verified(&p, IP)),
        ],
        "rerun-3",
    );
    assert_eq!(resumed.code, 0, "{}", resumed.err);
    let lines: Vec<&str> = resumed.heads.iter().map(|h| request_line(h)).collect();
    assert_eq!(
        lines,
        [
            format!("POST {UPLOADS} HTTP/1.1"),
            format!("PUT {UPLOADS}/{IA}/chunks/1024 HTTP/1.1"),
            format!("PUT {UPLOADS}/{IA}/chunks/2048 HTTP/1.1"),
            format!("POST {UPLOADS}/{IA}/complete HTTP/1.1"),
            format!("POST {UPLOADS} HTTP/1.1"),
        ]
    );
    assert_eq!(keys(&resumed), keys(&first));
    let _ = std::fs::remove_dir_all(dir);
}

/// Mid-way failure: `a` verified, then `p`'s completion answers `failed DEP_DEPENDENCY_MISSING` (the card-side step 7
/// refusal, reported as is) → exit 15 (`effect = partial`), `a` staged with its upload ID, `p` failed with its code and
/// its own exit (6, `state_conflict`). And when `a`'s chunk answers a 503 problem, nothing was staged: the exit is that
/// upload's own (10, `dependency_unavailable`), `a` failed with the problem's code and `p` not attempted.
#[test]
fn import_dir_reports_a_mid_way_failure_as_partial() {
    let dir = tmp("idpartial");
    let (a, p) = bundle(&dir);
    let mut failed = session(&p, IP, "failed", &[(0, p.size())], 1 << 20);
    failed["failure"] = serde_json::json!({
        "code": "DEP_DEPENDENCY_MISSING", "step": 7, "detail": "dependencies[0] is not installed",
    });
    let mut answers = fresh(&a, IA);
    answers.extend(fresh(&p, IP).into_iter().take(2));
    answers.push((200, failed.to_string()));
    let run = run_dir(&dir, answers, "partial");
    assert_eq!(run.code, 15, "{}", run.err);
    assert_eq!(run.heads.len(), 6);
    let s = run.summary.unwrap();
    assert_eq!(s["artifacts"][0]["state"], "staged");
    assert_eq!(s["artifacts"][0]["upload_id"], IA);
    assert_eq!(s["artifacts"][1]["state"], "failed");
    assert_eq!(s["artifacts"][1]["upload_id"], IP);
    assert_eq!(
        s["artifacts"][1]["problem"]["code"],
        "DEP_DEPENDENCY_MISSING"
    );
    assert_eq!(s["artifacts"][1]["exit"], 6);
    assert_eq!(s["installed"], 0);

    let problem = r#"{"type":"urn:nv-stx:problem:dependency_unavailable","title":"Dependency unavailable","status":503,"code":"dependency_unavailable","detail":"the staging store is unavailable","request_id":"rq_00000000000000000000000000","retry":{"class":"backoff"},"effect":"none"}"#;
    let run = run_dir(
        &dir,
        vec![
            (201, session(&a, IA, "open", &[], 1 << 20).to_string()),
            (503, problem.to_owned()),
            (200, "{}".to_owned()),
        ],
        "partial-none",
    );
    assert_eq!(run.code, 10, "{}", run.err);
    assert_eq!(run.heads.len(), 2, "p is never attempted");
    let s = run.summary.unwrap();
    assert_eq!(s["artifacts"][0]["state"], "failed");
    assert_eq!(
        s["artifacts"][0]["problem"]["code"],
        "dependency_unavailable"
    );
    assert_eq!(s["artifacts"][0]["exit"], 10);
    assert_eq!(s["artifacts"][1]["state"], "not_attempted");
    assert!(s["artifacts"][1].get("upload_id").is_none());
    let _ = std::fs::remove_dir_all(dir);
}

/// Serves one connection: keeps the request head and exactly its `Content-Length` body bytes, answers `status` with
/// `body` (JSON for a 2xx, a problem otherwise) and closes.
fn serve_capture(
    cfg: Arc<ServerConfig>,
    status: u16,
    body: String,
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    serve_capture_headed(cfg, status, "", body)
}

/// [`serve_capture`], the answer carrying the extra header lines `extra` (each ending in `\r\n`) after its
/// content-type (q192 G5 PR2: a replay's `Idempotent-Replayed: true`).
fn serve_capture_headed(
    cfg: Arc<ServerConfig>,
    status: u16,
    extra: &'static str,
    body: String,
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    serve_capture_seq(cfg, vec![(status, extra, body)])
}

/// Serves one connection per answer, in order (q192 G5 PR2: readiness, then a POST with a body): each keeps its
/// request head and exactly its `Content-Length` body bytes, answers `(status, extra, body)` as
/// [`serve_capture_headed`] does, and closes. The body is read before the answer, so no unread request byte resets
/// the connection.
fn serve_capture_seq(
    cfg: Arc<ServerConfig>,
    answers: Vec<(u16, &'static str, String)>,
) -> (u16, std::sync::mpsc::Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, extra, body) in answers {
            let Ok((tcp, _)) = l.accept() else { return };
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while tls.read(&mut b).unwrap_or(0) != 0 {
                req.push(b[0]);
                if let Some(at) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&req[..at]).to_ascii_lowercase();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if req.len() >= at + 4 + len {
                        break;
                    }
                }
            }
            let _ = tx.send(req);
            let kind = if status < 300 {
                "application/json"
            } else {
                "application/problem+json"
            };
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\n{extra}content-length: {}\r\nconnection: \
                 close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx)
}

/// WP-D3-22 task 3, `system observability validate --file <sinks.json>`.
/// - ALLOW: the verb parses; it sends `POST /v1/system/observability/config/validate` with the JSON Content-Type, the
///   session token and the file's exact bytes; a 200 prints the body (`--output json` byte-equal) and exits 0.
/// - DENY: a 422 problem (the server's `TEL_AUDIT_SINK_UNQUALIFIED`) prints the problem and exits 2, the SEAM-20 §3.26
///   row of `validation_failed` (schemas/errors/cli-exit-codes.v1.toml); a 403 exits 4 (`permission_denied`).
/// - DENY (usage, nothing sent): no `--file`, an extra word, `--if-match` or `--idempotency-key` on this verb,
///   `--file` on another verb, an unreadable file and a file over 65536 bytes all exit 2.
#[test]
fn the_observability_validate_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let words = ["system", "observability", "validate"];
    assert_eq!(
        parse(&[&words[..], &["--file", "/s.json"]].concat()),
        Ok(Command::ObservabilityValidate {
            file: PathBuf::from("/s.json")
        })
    );
    assert!(USAGE.contains("system observability validate --file <sinks.json>"));
    for bad in [
        &words[..],
        &[&words[..], &["--file", "/s.json", "x"]].concat(),
        &[&words[..], &["--file", "/s.json", "--if-match", "7"]].concat(),
        &[
            &words[..],
            &["--file", "/s.json", "--idempotency-key", "abcdefghijklmnop"],
        ]
        .concat(),
        &["system", "health", "show", "--file", "/s.json"],
        &["system", "observability", "--file", "/s.json"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("obsvalidate");
    std::fs::create_dir_all(&d).unwrap();
    // bytes a re-encoding would change: spacing, member order and no trailing newline
    let doc = br#"{ "sinks":[{"name":"worm","kind":"worm_s3","endpoint":"https:\/\/worm.example:8443/a","planes":["audit"],"audit_ack":"durable"}],"schema" :"nv-stx.telemetry-sinks.v1"}"#.to_vec();
    let file = d.join("sinks.json");
    std::fs::write(&file, &doc).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |status: u16, answer: &str, output: Output, f: &Path| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = Command::ObservabilityValidate {
            file: f.to_path_buf(),
        };
        r.output = output;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, req)
    };

    // ALLOW
    let answer = r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"worm","kind":"worm_s3","planes":["audit"],"audit_copy":"unavailable"}]}"#;
    let (code, out, req) = run_once(200, answer, Output::Json, &file);
    assert_eq!(code, 0);
    assert_eq!(out, answer.as_bytes(), "json is the body unchanged");
    let req = req.expect("the request was sent");
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&req[..at + 4]).unwrap();
    assert!(
        head.starts_with("POST /v1/system/observability/config/validate HTTP/1.1\r\n"),
        "{head}"
    );
    for line in [
        "Content-Type: application/json".to_owned(),
        format!("Content-Length: {}", doc.len()),
        "Authorization: Bearer nvx1a_secretvalue".to_owned(),
    ] {
        assert!(head.contains(&format!("\r\n{line}\r\n")), "{line}: {head}");
    }
    assert!(!head.contains("Idempotency-Key"), "{head}");
    assert_eq!(&req[at + 4..], &doc[..], "the file's exact bytes");

    // DENY: the server's refusals exit by their problem
    let unqualified = "{\"type\":\"urn:nv-stx:problem:validation_failed\",\"title\":\"Validation failed\",\"status\":422,\
\"code\":\"validation_failed\",\"detail_code\":\"TEL_AUDIT_SINK_UNQUALIFIED\",\"detail\":\"Audit can be configured only for a \
qualified sink with durable acknowledgment.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\
\"effect\":\"none\"}";
    let (code, out, req) = run_once(422, unqualified, Output::Table, &file);
    assert_eq!(code, 2, "validation_failed exits 2");
    assert!(req.is_some());
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("TEL_AUDIT_SINK_UNQUALIFIED")
    );
    let denied = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let (code, _, _) = run_once(403, denied, Output::Table, &file);
    assert_eq!(code, 4, "permission_denied exits 4");

    // DENY (usage): an unreadable file and an oversized one are refused before anything is sent
    let (code, out, req) = run_once(200, answer, Output::Table, &d.join("absent.json"));
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let big = d.join("big.json");
    std::fs::write(
        &big,
        vec![b' '; nv_stx_mgmt_api::observability::MAX_BODY_BYTES + 1],
    )
    .unwrap();
    let (code, out, req) = run_once(200, answer, Output::Table, &big);
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let _ = std::fs::remove_dir_all(d);
}

/// S4.22 S6: `system observability alerts`.
/// - Parse ALLOW: no option. DENY: any option or stray word.
/// - Run ALLOW: a bodiless GET of the alerts path whose 2xx body is printed byte for byte. DENY: a 403 exits non-zero.
#[test]
fn the_observability_alerts_verb() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["system", "observability", "alerts"]),
        Ok(Command::ObservabilityAlerts)
    );
    assert!(USAGE.contains("system observability alerts"));
    for bad in [
        &["system", "observability", "alerts", "--file", "/s.json"][..],
        &["system", "observability", "alerts", "--if-match", "1"],
        &["system", "observability", "alerts", "x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("obsalerts");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |status: u16, answer: &str| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = Command::ObservabilityAlerts;
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, req)
    };
    let answer = r#"{"alerts":[{"name":"AuditReserveLow","state":"ok","since":"2026-11-10T20:00:00.000Z","detail":"d"},{"name":"AuditExportLag","state":"not_evaluated","since":null,"detail":"d"},{"name":"TelemetryCoverageIncomplete","state":"not_evaluated","since":null,"detail":"d"}]}"#;
    let (code, out, req) = run_once(200, answer);
    assert_eq!((code, out.as_slice()), (0, answer.as_bytes()));
    let req = req.unwrap();
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let (head, body) = (std::str::from_utf8(&req[..at + 4]).unwrap(), &req[at + 4..]);
    assert!(
        head.starts_with("GET /v1/system/observability/alerts HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(body.is_empty());
    let (code, _, req) = run_once(
        403,
        r#"{"type":"about:blank","title":"Forbidden","status":403,"code":"permission_denied","detail_code":"AUZ_DENIED"}"#,
    );
    assert!(req.is_some());
    assert_ne!(code, 0);
}

/// S4.22 S1: `system observability apply` and `show`.
/// - Parse ALLOW: apply with only --file, with --if-match and a key; show with no option. DENY: no --file, a
///   non-decimal or signed --if-match, a bad key, a stray word, --retry, and options on `show`.
/// - Run ALLOW: the PUT carries the file's exact bytes, `Idempotency-Key` (the given one) and `If-Match: "<g>"` only
///   when given; `show` is a bodiless GET of the config path. DENY: a 412 exits by its problem and names the key to
///   replay with; an oversized file is refused before anything is sent.
#[test]
fn the_observability_apply_and_show_verbs() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let apply = ["system", "observability", "apply"];
    let key = "abcdefghijklmnop";
    assert_eq!(
        parse(&[&apply[..], &["--file", "/s.json"]].concat()),
        Ok(Command::ObservabilityApply {
            file: PathBuf::from("/s.json"),
            if_match: None,
            key: None,
            dry_run: false,
        })
    );
    assert_eq!(
        parse(
            &[
                &apply[..],
                &[
                    "--file",
                    "/s.json",
                    "--if-match",
                    "3",
                    "--idempotency-key",
                    key
                ]
            ]
            .concat()
        ),
        Ok(Command::ObservabilityApply {
            file: PathBuf::from("/s.json"),
            if_match: Some(3),
            key: Some(key.to_owned()),
            dry_run: false,
        })
    );
    // S2.19 slice 3: --dry-run is a bare flag of apply; `get` is the same read as `show`
    assert_eq!(
        parse(&[&apply[..], &["--dry-run", "--file", "/s.json"]].concat()),
        Ok(Command::ObservabilityApply {
            file: PathBuf::from("/s.json"),
            if_match: None,
            key: None,
            dry_run: true,
        })
    );
    assert_eq!(
        parse(&["system", "observability", "get"]),
        Ok(Command::ObservabilityShow)
    );
    assert_eq!(
        parse(&["system", "observability", "show"]),
        Ok(Command::ObservabilityShow)
    );
    assert!(USAGE.contains("system observability apply --file <sinks.json>"));
    assert!(USAGE.contains("system observability show"));
    for bad in [
        &apply[..],
        &[&apply[..], &["--if-match", "3"]].concat(),
        &[&apply[..], &["--file", "/s.json", "--if-match", "+3"]].concat(),
        &[&apply[..], &["--file", "/s.json", "--if-match", "x"]].concat(),
        &[
            &apply[..],
            &["--file", "/s.json", "--idempotency-key", "short"],
        ]
        .concat(),
        &[&apply[..], &["--file", "/s.json", "x"]].concat(),
        &[&apply[..], &["--file", "/s.json", "--retry"]].concat(),
        &["system", "observability", "show", "--file", "/s.json"],
        &["system", "observability", "show", "--if-match", "1"],
        &[&apply[..], &["--file", "/s.json", "--dry-run", "--dry-run"]].concat(),
        &["system", "observability", "show", "--dry-run"],
        &["system", "observability", "get", "--dry-run"],
        &[
            "system",
            "observability",
            "validate",
            "--file",
            "/s.json",
            "--dry-run",
        ],
        &[
            "trust",
            "update",
            "--file",
            "/p.json",
            "--if-match",
            "1",
            "--dry-run",
        ],
        &["system", "observability", "get", "x"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("obsapply");
    std::fs::create_dir_all(&d).unwrap();
    let doc = br#"{ "schema":"nv-stx.telemetry-sinks.v1","sinks":[] }"#.to_vec();
    let file = d.join("sinks.json");
    std::fs::write(&file, &doc).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |status: u16, answer: &str, command: Command| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = command;
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, String::from_utf8(err).unwrap(), req)
    };
    let split = |req: &[u8]| {
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            std::str::from_utf8(&req[..at + 4]).unwrap().to_owned(),
            req[at + 4..].to_vec(),
        )
    };
    let answer = r#"{"generation":"1","sinks":[]}"#;

    // ALLOW: the first apply, no If-Match, the given key, the file's exact bytes
    let (code, out, _, req) = run_once(
        200,
        answer,
        Command::ObservabilityApply {
            file: file.clone(),
            if_match: None,
            key: Some(key.to_owned()),
            dry_run: false,
        },
    );
    assert_eq!((code, out.as_slice()), (0, answer.as_bytes()));
    let (head, body) = split(&req.expect("the request was sent"));
    assert!(
        head.starts_with("PUT /v1/system/observability/config HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nIdempotency-Key: {key}\r\n")),
        "{head}"
    );
    assert!(!head.contains("If-Match"), "{head}");
    assert_eq!(body, doc, "the file's exact bytes");

    // ALLOW: a replace names the generation; a generated key is sent when none is given
    let (code, _, _, req) = run_once(
        200,
        answer,
        Command::ObservabilityApply {
            file: file.clone(),
            if_match: Some(1),
            key: None,
            dry_run: false,
        },
    );
    assert_eq!(code, 0);
    let (head, _) = split(&req.unwrap());
    assert!(head.contains("\r\nIf-Match: \"1\"\r\n"), "{head}");
    assert!(head.contains("\r\nIdempotency-Key: "), "{head}");

    // DENY: a stale generation exits by its problem and names the key to replay with
    let stale = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";
    let (code, _, err, req) = run_once(
        412,
        stale,
        Command::ObservabilityApply {
            file: file.clone(),
            if_match: Some(1),
            key: Some(key.to_owned()),
            dry_run: false,
        },
    );
    assert!(req.is_some());
    assert_ne!(code, 0);
    assert!(err.contains(&format!("idempotency key: {key}")), "{err}");
    assert!(err.contains("--if-match 1"), "{err}");
    assert!(
        // the file's path is never echoed (the pin line names the CA file, which also sits under `d`)
        !err.contains(&*file.to_string_lossy()),
        "{err}"
    );

    // ALLOW: show is a bodiless GET of the config path
    let (code, out, _, req) = run_once(200, answer, Command::ObservabilityShow);
    assert_eq!((code, out.as_slice()), (0, answer.as_bytes()));
    let (head, body) = split(&req.unwrap());
    assert!(
        head.starts_with("GET /v1/system/observability/config HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(body.is_empty());

    // DENY (usage): an oversized file is refused before anything is sent
    let big = d.join("big.json");
    std::fs::write(
        &big,
        vec![b' '; nv_stx_mgmt_api::observability::MAX_CONFIG_BYTES + 1],
    )
    .unwrap();
    let (code, out, _, req) = run_once(
        200,
        answer,
        Command::ObservabilityApply {
            file: big,
            if_match: None,
            key: None,
            dry_run: false,
        },
    );
    assert_eq!((code, out.is_empty(), req.is_none()), (2, true, true));
    let _ = std::fs::remove_dir_all(d);
}

/// S2.14 (WP-D1-14 generated verbs): `api call <operation> [<param>...]` reaches one registry row with that row's
/// method, path, body, `If-Match` and key rules, and the node decides who may call it.
/// - Parse DENY (usage, nothing sent): an operation the registry lacks; a `LocalOnly` row and a `Recovery` row (never on
///   the network endpoint); a cluster-only row at node authority (S4.21, the profile grammar's); the `auth.*` rows (a session token is never printed); a wrong parameter count; a parameter
///   that could leave its segment; `--file` on a bodiless row; a `Json` row without `--file`; `--if-match` missing where
///   required or given where not; `--idempotency-key` on a row that reads none; a `Chunk` row.
/// - Run ALLOW: a node administrator's GET of `system.nodes.get <id>` sends `GET /v1/system/nodes/<id>` with the session
///   token and prints the 200 body (exit 0); `system.trust.update` sends `PUT /v1/system/trust` with `If-Match`, a
///   generated `ik_` key, the JSON Content-Type and the 0600 file's exact bytes.
/// - Run DENY: the node's 403 (`permission_denied`, a caller without the role) exits by its problem, never 0; a body
///   file others can read (0644) is refused before anything is sent.
#[test]
fn s214_api_call_reaches_one_registry_row_and_the_node_decides() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    let call = |w: &[&str]| parse(&[&["api", "call"][..], w].concat());
    // ALLOW (parse): the row's own path, parameters in template order
    let Ok(Command::Call(c)) = call(&["system.nodes.get", "nd_7"]) else {
        panic!("system.nodes.get parses");
    };
    assert_eq!(
        (c.method, c.path.as_str(), c.keyed, c.body.is_none()),
        (
            nv_stx_mgmt_api::route::Method::Get,
            "/v1/system/nodes/nd_7",
            false,
            true
        )
    );
    let Ok(Command::Call(c)) = call(&[
        "system.trust.update",
        "--file",
        "/p.json",
        "--if-match",
        "7",
    ]) else {
        panic!("system.trust.update parses");
    };
    assert_eq!(
        (c.path.as_str(), c.if_match, c.keyed),
        ("/v1/system/trust", Some(7), true)
    );
    // DENY (parse)
    for bad in [
        &["no.such.operation"][..],
        &["local.node.claim"],
        &["recovery.get"],
        &["auth.sessions.create", "--file", "/l.json"],
        &["auth.sessions.delete_current"],
        &["system.nodes.get"],
        &["system.nodes.get", "a", "b"],
        &["system.nodes.get", ".."],
        &["system.nodes.get", "a%2Fb"],
        &["system.nodes.get", "nd_7", "--file", "/x.json"],
        &["system.nodes.get", "nd_7", "--if-match", "1"],
        &[
            "system.nodes.get",
            "nd_7",
            "--idempotency-key",
            "ik_0123456789ABCDEFGHJKMNPQRS",
        ],
        &["system.trust.update", "--if-match", "7"],
        &["system.trust.update", "--file", "/p.json"],
        &[
            "system.trust.update",
            "--file",
            "/p.json",
            "--if-match",
            "x7",
        ],
        &["system.plugin_packages.uploads.chunks.update", "pu_1", "0"],
    ] {
        assert!(call(bad).is_err(), "{bad:?}");
    }
    // DENY (usage, S4.21): a cluster-only row at node authority; the authority is the profile grammar's, so the
    // refusal is `crate::profile::parse`'s (`remote::racks::tests` has the cluster-authority pairs)
    let e = crate::profile::parse(
        &[
            &g[..],
            &[
                "api",
                "call",
                "namespaces.security_profile.update",
                "ns_1",
                "--file",
                "/p.json",
                "--if-match",
                "1",
            ],
        ]
        .concat(),
        &|_: &str| None,
    )
    .err()
    .unwrap();
    assert!(e.contains("is a cluster-authority route"), "{e}");

    let d = tmp("apicall");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let run_call = |status: u16, answer: &str, c: Command| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer.to_owned());
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = c;
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx.recv_timeout(Duration::from_millis(500)).ok();
        (code, out, String::from_utf8(err).unwrap(), req)
    };
    let view = r#"{"node_id":"nd_7"}"#;
    // ALLOW: the 200 body, exit 0, the session token as the bearer
    let get = call(&["system.nodes.get", "nd_7"]).unwrap();
    let (code, out, _, req) = run_call(200, view, get.clone());
    assert_eq!((code, out.as_slice()), (0, view.as_bytes()));
    let req = String::from_utf8(req.unwrap()).unwrap();
    assert!(
        req.starts_with("GET /v1/system/nodes/nd_7 HTTP/1.1\r\n"),
        "{req}"
    );
    assert!(
        req.contains("\r\nAuthorization: Bearer nvx1a_secretvalue\r\n"),
        "{req}"
    );
    assert!(!req.contains("Idempotency-Key"), "{req}");
    // DENY: the node refuses a caller without the role; the 403 exits by its problem, never 0
    let (code, _, _, req) = run_call(403, FORBIDDEN, get);
    assert!(req.is_some());
    assert_eq!(code, problem_exit(FORBIDDEN.as_bytes()));
    assert_ne!(code, 0);

    // ALLOW: the keyed PUT, its If-Match, a generated key and the 0600 file's exact bytes
    let body = br#"{"schema":"nv-stx.trust-policy.v1"}"#;
    let file = d.join("policy.json");
    std::fs::write(&file, body).unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let f = file.to_string_lossy().into_owned();
    let put = call(&["system.trust.update", "--file", &f, "--if-match", "7"]).unwrap();
    let (code, _, _, req) = run_call(200, "{}", put.clone());
    assert_eq!(code, 0);
    let req = req.unwrap();
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&req[..at]).unwrap();
    assert!(
        head.starts_with("PUT /v1/system/trust HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nIf-Match: \"7\""), "{head}");
    assert!(head.contains("\r\nIdempotency-Key: ik_"), "{head}");
    assert!(
        head.contains("\r\nContent-Type: application/json"),
        "{head}"
    );
    assert_eq!(&req[at + 4..], body);
    // a refused keyed call names its key and the replay command
    let (code, _, err, _) = run_call(403, FORBIDDEN, put.clone());
    assert_ne!(code, 0);
    assert!(
        err.contains("idempotency key: ik_") && err.contains("api call system.trust.update"),
        "{err}"
    );
    // DENY: a body file others can read is refused before anything is sent
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    let (code, out, err, req) = run_call(200, "{}", put);
    assert_eq!(
        (code, out.is_empty(), req.is_none()),
        (EXIT_USAGE, true, true)
    );
    assert!(err.contains("0600"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// `node accelerators show [--node <node_id>]` (S4.13 slice 1). ALLOW: it parses with and without `--node`, targets
/// the item route, and renders the absent view as words only (never 0) and an observed view one engine per entry.
/// DENY: a bad `--node`, a positional ID or another verb's option is a usage error; a body that is not the view gives
/// no table.
#[test]
fn s413_the_accelerators_verb_parses_and_renders() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(
        parse(&["node", "accelerators", "show"]),
        Ok(Command::NodeAccelerators(None))
    );
    assert_eq!(
        parse(&["node", "accelerators", "show", "--node", ND]),
        Ok(Command::NodeAccelerators(Some(ND.to_owned())))
    );
    for bad in [
        &["node", "accelerators", "show", "--node", "x"][..],
        &["node", "accelerators", "show", ND],
        &["node", "accelerators", "show", "--page-size", "1"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert!(USAGE.contains("node accelerators show [--node <node_id>]"));
    assert_eq!(
        get_target(&Command::NodeAccelerators(Some(ND.to_owned()))),
        Some(format!("/v1/system/nodes/{ND}/accelerators"))
    );
    assert_eq!(get_target(&Command::NodeAccelerators(None)), None);
    let absent = format!(
        r#"{{"schema":"nv-stx.mgmt.node-accelerators/1","node_id":"{ND}","state":"absent","engines":"absent","counters":"absent","report":null}}"#
    );
    let t = accelerators_table(absent.as_bytes()).unwrap();
    assert_eq!(
        t,
        format!("NODE      {ND}\nSTATE     absent\nENGINES   absent\nCOUNTERS  absent\n")
    );
    assert!(!t.contains('0') || t.matches('0').count() == ND.matches('0').count());
    let observed = format!(
        r#"{{"schema":"nv-stx.mgmt.node-accelerators/1","node_id":"{ND}","state":"observed","engines":[{{"device":"mlx5_0","kind":"doca_dma","observed":"absent","effective":"unsupported"}}],"counters":"absent","report":{{}}}}"#
    );
    let t = accelerators_table(observed.as_bytes()).unwrap();
    assert!(
        t.contains("STATE     observed\nENGINES   mlx5_0/doca_dma absent unsupported\n"),
        "{t}"
    );
    assert!(accelerators_table(b"{\"state\":0}").is_none());
}

/// S2.19 slice 10 against the in-process TLS double. ALLOW: `service-upgrades show` sends `GET …/{upgrade_id}` and
/// prints the view (exit 0); `upgrades list`, `service-upgrades list` and `service-upgrades cancel` send their rows'
/// requests (the cancel a `POST …/cancel` with no body under a generated key) and each reserved row's honest 501
/// `ERR_FEATURE_PLANNED` exits 9, never 0. DENY at parse, nothing sent: an ID that is not `op_…`, a list with an
/// argument, a key that is not a valid Idempotency-Key, `--idempotency-key` on a read.
#[test]
fn s219_slice10_the_core_lifecycle_rows_send_their_requests_and_reserved_rows_exit_9() {
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat()).map(|r| r.command);
    assert_eq!(parse(&["upgrades", "list"]), Ok(Command::CoreUpgradeList));
    assert_eq!(
        parse(&["service-upgrades", "list"]),
        Ok(Command::ServiceUpgradeList)
    );
    assert_eq!(
        parse(&["service-upgrades", "show", OP]),
        Ok(Command::ServiceUpgradeShow(OP.to_owned()))
    );
    assert_eq!(
        parse(&["service-upgrades", "cancel", OP]),
        Ok(Command::ServiceUpgradeCancel {
            upgrade_id: OP.to_owned(),
            key: None
        })
    );
    for bad in [
        &["service-upgrades", "show", "op_nope"][..],
        &["service-upgrades", "cancel", PU],
        &[
            "service-upgrades",
            "cancel",
            "op_00000000000000000000000001/x",
        ],
        &["upgrades", "list", OP],
        &["service-upgrades", "list", OP],
        &[
            "service-upgrades",
            "cancel",
            OP,
            "--idempotency-key",
            "short",
        ],
        &[
            "service-upgrades",
            "show",
            OP,
            "--idempotency-key",
            "ik_0123456789ABCDEFGHJKMNPQRS",
        ],
        &[
            "upgrades",
            "list",
            "--idempotency-key",
            "ik_0123456789ABCDEFGHJKMNPQRS",
        ],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }

    let d = tmp("s219s10");
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, ca) = card(&d);
    let run_once = |command: Command, status: u16, answer: String| {
        let (port, rx) = serve_capture(Arc::clone(&cfg), status, answer);
        let mut r = remote(port, ca.clone());
        r.token_file = Some(token_file(&d, "tok", "nvx1a_secretvalue\n", 0o600));
        r.command = command;
        r.output = Output::Json;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&r, &mut out, &mut err);
        let req = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the request was sent");
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(req[..at + 4].to_vec()).unwrap();
        (code, out, head, req.len() - (at + 4))
    };
    let planned = problem_doc(
        501,
        "unsupported_feature",
        "ERR_FEATURE_PLANNED",
        "no",
        "none",
        None,
    );
    for (command, line) in [
        (
            Command::CoreUpgradeList,
            "GET /v1/system/upgrades HTTP/1.1\r\n".to_owned(),
        ),
        (
            Command::ServiceUpgradeList,
            "GET /v1/system/service-upgrades HTTP/1.1\r\n".to_owned(),
        ),
        (
            Command::ServiceUpgradeCancel {
                upgrade_id: OP.to_owned(),
                key: None,
            },
            format!("POST /v1/system/service-upgrades/{OP}/cancel HTTP/1.1\r\n"),
        ),
    ] {
        let cancel = matches!(command, Command::ServiceUpgradeCancel { .. });
        let (code, _, head, body) = run_once(command, 501, planned.clone());
        assert!(head.starts_with(&line), "{head}");
        assert_eq!(code, 9, "{line}: the reserved row exits 9");
        assert_eq!(body, 0, "{line}: no body");
        assert_eq!(head.contains("Idempotency-Key: "), cancel, "{head}");
        assert!(!head.contains("If-Match"), "{head}");
    }
    let view = r#"{"upgrade_id":"op_00000000000000000000000001","state":"planned"}"#;
    let (code, out, head, _) = run_once(
        Command::ServiceUpgradeShow(OP.to_owned()),
        200,
        view.to_owned(),
    );
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/service-upgrades/{OP} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert_eq!((code, out.as_slice()), (0, view.as_bytes()));
    let _ = std::fs::remove_dir_all(d);
}

/// S2.19 slice 10b: a core-upgrade view of `state` in SEAM-17 §3.15's JSON (flattened meta), with `failure` when given.
fn core_view(state: &str, failure: Option<serde_json::Value>) -> String {
    let boundary = nv_stx_mgmt_api::upgrade::CoreUpgradeState::parse(state)
        .unwrap()
        .boundary_passed();
    let mut v = serde_json::json!({
        "id": OP, "kind": "core_upgrade",
        "parents": [{"kind": "node", "id": "nd_00000000000000000000000001"}],
        "authority_scope": "node", "authority_id": "nd_00000000000000000000000001",
        "revision": "3", "lifecycle_state": state,
        "created_at": "2026-11-21T10:00:00.000Z", "updated_at": "2026-11-21T10:00:01.000Z",
        "links": [{"rel": "self", "href": format!("/v1/system/upgrades/{OP}")}],
        "permitted_actions": [],
        "upgrade_id": OP,
        "request": {"artifact_kind": "core", "staged_artifact_digest": format!("sha256:{}", "ab".repeat(32)),
                    "expected_core_generation": "7", "expected_config_generation": "0",
                    "expected_development_epoch": "1", "drain": {"mode": "not_required"}},
        "state": state, "unsafe_boundary_passed": boundary,
        "checks": [{"name": "generations", "result": "pass"}],
        "from_digest": format!("sha256:{}", "11".repeat(32)),
        "to_digest": format!("sha256:{}", "ab".repeat(32)),
        "signature_status": "not_required_development", "provenance_status": "unverified"
    });
    if let Some(f) = failure {
        v["failure"] = f;
    }
    v.to_string()
}

/// S2.19 slice 10b, `upgrades show <id> --wait`. Done: planned → installing (one 503 while the agent restarts,
/// retried) → completed exits 0 with the completed view, one stderr line per state. Timeout: never past `restarting`
/// within the limit exits 17 with the last view and says the upgrade continues, never 0. Failed: `failed_before_boundary`
/// exits by its failure problem (422 validation_failed: 2); `cancelled` exits 13. A view of another upgrade is 1. DENY
/// at parse: --wait-timeout-s without --wait, `--wait=<s>` (operations show's form), a limit past 3600 s, --wait on
/// `upgrades list`.
#[test]
fn s219_slice10b_upgrades_show_wait_ends_on_done_failure_cancel_and_the_bounded_limit() {
    let show = || Command::CoreUpgradeShow(OP.to_owned());
    let get = format!("GET /v1/system/upgrades/{OP} HTTP/1.1");
    let limit = Some(Duration::from_secs(5));
    let (planned, installing, restarting) = (
        core_view("planned", None),
        core_view("installing", None),
        core_view("restarting", None),
    );
    let completed = core_view("completed", None);
    // done, across one restart gap
    let (code, out, lines, err) = run_seq_waiting(
        show(),
        Output::Json,
        limit,
        FAST,
        vec![
            (200, planned.clone()),
            (200, installing.clone()),
            (503, busy(None)),
            (200, completed.clone()),
        ],
        "cu-wait-done",
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(lines, vec![get.clone(); 4]);
    assert_eq!(out, completed.clone().into_bytes());
    for state in ["planned", "installing", "completed"] {
        assert_eq!(
            count_lines(&err, &format!("core upgrade {OP}: {state}")),
            1,
            "{err}"
        );
    }
    assert_eq!(
        count_lines(
            &err,
            &format!("core upgrade {OP}: GET failed (HTTP 503); retrying until the limit")
        ),
        1,
        "{err}"
    );
    // the bounded limit: 17, never 0, and the upgrade is said to continue
    let (code, out, lines, err) = run_seq_waiting(
        show(),
        Output::Json,
        Some(Duration::from_millis(150)),
        FAST,
        std::iter::repeat_n((200, restarting.clone()), 400).collect(),
        "cu-wait-timeout",
    );
    assert_eq!(code, EXIT_ACCEPTED, "{err}");
    assert_eq!(code, 17);
    assert!(
        lines.len() >= 2 && lines.iter().all(|l| *l == get),
        "{lines:?}"
    );
    assert_eq!(out, restarting.clone().into_bytes());
    assert_eq!(
        count_lines(&err, &format!("core upgrade {OP}: restarting")),
        1
    );
    assert!(
        err.contains(&format!(
            "core upgrade {OP}: still restarting after 0 s; the upgrade continues on the node"
        )),
        "{err}"
    );
    // failed before the boundary: by its failure problem, never 0
    let failure = serde_json::json!({
        "type": "urn:nv-stx:problem:validation_failed", "title": "Validation failed", "status": 422,
        "code": "validation_failed", "detail_code": "DEP_TARGET_MISMATCH",
        "detail": "The staged core does not match this node's target.",
        "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "after_change"}, "effect": "none"
    });
    let failed = core_view("failed_before_boundary", Some(failure));
    let (code, out, _, err) = run_seq_waiting(
        show(),
        Output::Json,
        limit,
        FAST,
        vec![(200, planned.clone()), (200, failed.clone())],
        "cu-wait-failed",
    );
    assert_eq!(code, 2, "{err}");
    assert_eq!(out, failed.into_bytes());
    assert_eq!(
        count_lines(
            &err,
            &format!(
                "core upgrade {OP}: failed_before_boundary: DEP_TARGET_MISMATCH: The staged core does not match this \
                 node's target."
            )
        ),
        1,
        "{err}"
    );
    // cancelled: 13
    let cancelled = core_view("cancelled", None);
    let (code, out, _, err) = run_seq_waiting(
        show(),
        Output::Json,
        limit,
        FAST,
        vec![(200, cancelled.clone())],
        "cu-wait-cancelled",
    );
    assert_eq!((code, out), (13, cancelled.into_bytes()), "{err}");
    // another upgrade's view: 1, nothing more read
    let other = completed.replace(OP, "op_00000000000000000000000002");
    let (code, _, lines, err) = run_seq_waiting(
        show(),
        Output::Json,
        limit,
        FAST,
        vec![(200, other), (200, core_view("completed", None))],
        "cu-wait-other",
    );
    assert_eq!((code, lines.len()), (1, 1), "{err}");
    // without --wait: one GET, the view printed as it is
    let (code, out, lines, _) = run_seq_waiting(
        show(),
        Output::Json,
        None,
        FAST,
        vec![(200, planned.clone())],
        "cu-show",
    );
    assert_eq!((code, out, lines), (0, planned.into_bytes(), vec![get]));
    // DENY at parse
    let g = ["--endpoint", "https://h:1", "--ca-file", "/c"];
    let parse = |words: &[&str]| parse_argv(&[&g[..], words].concat());
    let ok = parse(&["upgrades", "show", OP, "--wait", "--wait-timeout-s", "60"]).unwrap();
    assert_eq!(
        (ok.command, ok.wait),
        (show(), Some(Duration::from_secs(60)))
    );
    assert_eq!(
        parse(&["upgrades", "show", OP, "--wait"]).unwrap().wait,
        Some(SERVICE_UPGRADE_WAIT_DEFAULT)
    );
    for bad in [
        &["upgrades", "show", OP, "--wait-timeout-s", "60"][..],
        &["upgrades", "show", OP, "--wait=60"],
        &["upgrades", "show", OP, "--wait", "--wait-timeout-s", "3601"],
        &["upgrades", "show", OP, "--wait", "--wait-timeout-s", "0"],
        &["upgrades", "list", "--wait"],
        &["upgrades", "start", OP, "--wait"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

/// S2.19 plan slice 9: `--wait[=<seconds>]` on `plugins install`, `installations set-state` and `revoke`.
#[path = "plan9_wait_tests.rs"]
mod plan9_wait_tests;

/// S2.19 slice C19: `tenant create`, `namespace restores create|show|abort` and `bucket plugin-bindings config options`
/// (their own file, with this module's TLS card and helpers).
#[path = "c19_tests.rs"]
mod c19_tests;

/// S2.19, the S4.19 gap: `bucket ownership transfer` (its own file, with this module's TLS card and helpers).
#[path = "ownership_tests.rs"]
mod ownership_tests;

/// S2.19: `namespace keys rotate|revoke` and `namespace backups export|exports show` (their own file, with this
/// module's TLS card and helpers).
#[path = "namespace_key_backup_tests.rs"]
mod namespace_key_backup_tests;

/// S2.19 tenant verbs: `tenant plugin-installations enable|disable`, `namespace create` and `user s3-credentials
/// create|revoke` (their own file, with this module's TLS card and helpers).
#[path = "tenant_verbs_tests.rs"]
mod tenant_verbs_tests;
