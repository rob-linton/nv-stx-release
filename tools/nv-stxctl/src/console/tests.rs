//! The console authority (S7-R8/R9) through `profile::parse` and `run`, against an in-process `console-tls-v1` server
//! whose leaf is SEAM-13's `issue_console_tls_cert` (the pinned anchor) and which records every byte it is sent. The
//! environment is injected (never `std::env`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::fs::Permissions;
use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;

use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_console_tls_cert};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::tls::mgmt::{KeyStoreTlsKey, mgmt_crypto_provider};
use nv_stx_types::id::ConsoleId;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::profile::{Env, parse, run as run_invocation};
use crate::remote::process_owns;

mod cache;

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh, empty directory: as `s3::tests::tmp`, the name carries a random OS-CSPRNG nonce besides the pid and
/// counter (a reused pid under nextest would otherwise find a stale `keys/`), and a stale directory is removed first.
fn tmp(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).unwrap();
    let nonce = u64::from_le_bytes(nonce);
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-console-{}-{tag}-{}-{nonce:016x}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn xdg(d: &Path) -> impl Fn(&str) -> Option<OsString> + use<> {
    let (c, s) = (d.join("config"), d.join("state"));
    move |k| match k {
        "XDG_CONFIG_HOME" => Some(c.clone().into_os_string()),
        "XDG_STATE_HOME" => Some(s.clone().into_os_string()),
        _ => None,
    }
}

fn write_config(d: &Path, text: &str) {
    let dir = d.join("config/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), text).unwrap();
}

/// `<d>/state/nv-stxctl/<name>.token` holding `nvx1a_<name>secret`, mode 0600.
fn write_token(d: &Path, name: &str) -> PathBuf {
    let dir = d.join("state/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(format!("{name}.token"));
    std::fs::write(&p, format!("nvx1a_{name}secret\n")).unwrap();
    std::fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();
    p
}

/// What `main` does with argv outside the local verbs: (exit, stdout, stderr). These tests pin the human output, so
/// an argv without `--output` is run with `--output table` given explicitly (S2.19 slice 2: `agent` is the default,
/// and `main`'s envelope is tested in `crate::agent`).
fn cli(argv: &[&str], env: Env<'_>) -> (u8, String, String) {
    let mut argv = argv.to_vec();
    if !argv.contains(&"--output") {
        argv.splice(0..0, ["--output", "table"]);
    }
    let argv = argv.as_slice();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = match parse(argv, env) {
        Ok(i) => run_invocation(&i, &process_owns, &mut out, &mut err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            EXIT_USAGE
        }
    };
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A console's TLS server configuration (its leaf for `127.0.0.1`, the anchor it presents) and the anchor's pin.
pub(crate) fn console_tls(d: &Path) -> (Arc<ServerConfig>, [u8; 32]) {
    let store = FileKeyStore::create(d.join("keys")).unwrap();
    store.generate("tls").unwrap();
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
    let now = rustls::pki_types::UnixTime::now().as_secs();
    let cert = issue_console_tls_cert(
        keys.as_ref(),
        "tls",
        &ConsoleId::from_bytes([0x5c; 16]).unwrap(),
        &[MgmtSan::Ip("127.0.0.1".parse().unwrap())],
        IssueTime(now),
    )
    .unwrap();
    let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, cert.cert.as_ref())
        .as_ref()
        .try_into()
        .unwrap();
    let key = KeyStoreTlsKey::new(keys, "tls").unwrap();
    let ck = CertifiedKey::new(vec![cert.cert], Arc::new(key));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(ck))));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (Arc::new(cfg), pin)
}

/// Serves one connection on `l`: every plaintext byte the client sent up to the end of its head (empty when the
/// handshake failed or nothing came), answering `200 {"items":[]}` to a complete head.
pub(crate) fn serve_once(l: &TcpListener, cfg: &Arc<ServerConfig>) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => head.push(b[0]),
                _ => {
                    let _ = tx.send(head);
                    return;
                }
            }
        }
        let body = r#"{"items":[]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send(head);
    });
    rx
}

/// Whether the client opened no connection: one it made would be waiting in the non-blocking backlog by now.
pub(crate) fn no_connection(l: &TcpListener) -> bool {
    l.set_nonblocking(true).unwrap();
    let r = matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock);
    l.set_nonblocking(false).unwrap();
    r
}

const LIST: [&str; 3] = ["console", "devices", "list"];

#[test]
fn a_pin_is_sha256_and_64_lowercase_hex_only() {
    let ok = format!("sha256:{}", "0a".repeat(32));
    assert_eq!(parse_pin(&ok), Some([0x0a; 32]));
    assert_eq!(pin_text(&[0x0a; 32]), ok);
    for bad in [
        format!("sha256:{}", "0A".repeat(32)),
        format!("SHA256:{}", "0a".repeat(32)),
        format!("sha256:{}", "0a".repeat(31)),
        format!("sha256:{}0", "0a".repeat(32)),
        format!("sha256:{}", "g0".repeat(32)),
        "0a".repeat(32),
        String::new(),
    ] {
        assert_eq!(parse_pin(&bad), None, "{bad}");
    }
}

/// S7-R8 with no profile. ALLOW: `--authority console --endpoint … --pin … --token-file …` reaches the console, the
/// token is the bearer, and the request is `GET /v1/system/registered-devices`. DENY: another pin fails the handshake
/// with no request byte reaching the server (13); no pin, or a pin in capitals, is 2 with no connection at all.
#[test]
fn flags_only_console_is_verified_by_the_anchor_and_a_wrong_pin_sends_nothing() {
    let d = tmp("flags");
    let (cfg, pin) = console_tls(&d);
    let env = xdg(&d);
    let tok = write_token(&d, "flags");
    let tok_s = tok.to_str().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let good = pin_text(&pin);
    let argv = |p: &str| {
        let mut a = vec!["--authority", "console", "--endpoint", &ep];
        if !p.is_empty() {
            a.extend(["--pin", p]);
        }
        a.extend(["--token-file", tok_s]);
        a.extend(LIST);
        a.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let call = |a: &[String]| cli(&a.iter().map(String::as_str).collect::<Vec<_>>(), &env);

    let head = serve_once(&l, &cfg);
    let (code, out, err) = call(&argv(&good));
    assert_eq!(code, 0, "{err}");
    let head = String::from_utf8(head.recv().unwrap()).unwrap();
    assert!(
        head.starts_with("GET /v1/system/registered-devices HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_flagssecret\r\n"),
        "{head}"
    );
    assert_eq!(out, "{\"items\":[]}\n");
    assert!(err.contains("verified: console-tls-v1"), "{err}");
    assert!(!err.contains("secret") && !out.contains("secret"));

    let mut other = pin;
    other[0] ^= 1;
    let head = serve_once(&l, &cfg);
    let (code, out, err) = call(&argv(&pin_text(&other)));
    assert_eq!(code, 13, "{err}");
    assert!(err.contains("no verified connection"), "{err}");
    assert!(out.is_empty());
    assert!(
        head.recv().unwrap().is_empty(),
        "a wrong pin must send no request byte"
    );

    for p in [
        String::new(),
        good.to_ascii_uppercase().replace("SHA256", "sha256"),
    ] {
        let (code, _, err) = call(&argv(&p));
        assert_eq!(code, EXIT_USAGE, "{p}: {err}");
        assert!(err.contains("--pin"), "{err}");
        assert!(
            !err.contains(&p) || p.is_empty(),
            "the pin value is never echoed: {err}"
        );
        assert!(no_connection(&l), "{p}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S7-R8 retarget. ALLOW: the console profile (named, and as the default) sends its own `<name>.token` to its own
/// endpoint under its own pin; with an explicit `--token-file` a retargeted call sends that file's token. DENY: an
/// explicit `--endpoint` or `--pin` with the profile sends no `Authorization` at all.
#[test]
fn a_console_profiles_token_goes_only_to_its_own_endpoint_and_pin() {
    let d = tmp("retarget");
    let (cfg, pin) = console_tls(&d);
    let env = xdg(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let p = pin_text(&pin);
    write_config(
        &d,
        &format!(
            "version = 1\ndefault_profile = \"c\"\n\n[profiles.c]\nauthority = \"console\"\nendpoint = \"{ep}\"\npin = \"{p}\"\n"
        ),
    );
    write_token(&d, "c");
    let other = write_token(&d, "other");
    let other_s = other.to_str().unwrap();
    let bearer = |t: &str| format!("\r\nAuthorization: Bearer nvx1a_{t}secret\r\n");
    let cases: [(Vec<&str>, Option<&str>); 6] = [
        (vec!["--profile", "c"], Some("c")),
        (vec![], Some("c")),
        (vec!["--profile", "c", "--authority", "console"], Some("c")),
        (vec!["--profile", "c", "--endpoint", &ep], None),
        (vec!["--profile", "c", "--pin", &p], None),
        (
            vec!["--profile", "c", "--pin", &p, "--token-file", other_s],
            Some("other"),
        ),
    ];
    for (mut argv, sent) in cases {
        argv.extend(LIST);
        let head = serve_once(&l, &cfg);
        let (code, _, err) = cli(&argv, &env);
        assert_eq!(code, 0, "{argv:?}: {err}");
        let head = String::from_utf8(head.recv().unwrap()).unwrap();
        match sent {
            Some(t) => assert!(head.contains(&bearer(t)), "{argv:?}: {head}"),
            None => assert!(
                !head.to_ascii_lowercase().contains("authorization"),
                "{argv:?} retargets, so it sends no profile token: {head}"
            ),
        }
        assert!(!err.contains("secret"), "{err}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// Review HIGH on `console devices set`: a value-less switch (`--no-labels`, `--no-groups`) must not swallow a following
/// `--pin` or `--endpoint`, or the retarget rule misses it and the profile's token goes to the other target.
/// DENY: `--no-labels --pin X` / `--no-groups --endpoint E` send no token. ALLOW: `--no-labels` alone sends the profile's.
#[test]
fn a_valueless_switch_never_hides_a_retarget_from_the_profile_token_rule() {
    let d = tmp("switch-retarget");
    let (cfg, pin) = console_tls(&d);
    let env = xdg(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let p = pin_text(&pin);
    write_config(
        &d,
        &format!(
            "version = 1\ndefault_profile = \"c\"\n\n[profiles.c]\nauthority = \"console\"\nendpoint = \"{ep}\"\npin = \"{p}\"\n"
        ),
    );
    write_token(&d, "c");
    let set = [
        "console",
        "devices",
        "set",
        "nd_00000000000000000000000001",
        "--if-match",
        "3",
    ];
    let cases: [(Vec<&str>, bool); 4] = [
        (vec!["--no-labels", "--pin", &p], false),
        (vec!["--no-groups", "--endpoint", &ep], false),
        (vec!["--no-labels"], true),
        (vec!["--no-labels", "--no-groups"], true),
    ];
    for (tail, token) in cases {
        let mut argv = set.to_vec();
        argv.extend(tail);
        let head = serve_once(&l, &cfg);
        let (_, _, err) = cli(&argv, &env);
        let head = String::from_utf8(head.recv().unwrap()).unwrap();
        assert!(
            head.starts_with("PATCH /v1/system/registered-devices/nd_"),
            "{argv:?}: {head} {err}"
        );
        let sent = head.contains("\r\nAuthorization: Bearer nvx1a_csecret\r\n");
        assert_eq!(sent, token, "{argv:?}: {head}");
        if !token {
            assert!(
                !head.to_ascii_lowercase().contains("authorization"),
                "{head}"
            );
        }
        assert!(!err.contains("secret"), "{err}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S7-R8: the authority takes only its own verbs and pin, decided before any connection (exit 2, nothing accepted).
#[test]
fn verbs_and_pins_of_the_other_authority_are_refused_before_any_connection() {
    let d = tmp("mismatch");
    let env = xdg(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let p = pin_text(&[7; 32]);
    write_config(
        &d,
        &format!(
            "version = 1\n\n[profiles.n]\nauthority = \"node\"\nendpoint = \"{ep}\"\nca_file = \"/nonexistent/mk.pem\"\n\n\
             [profiles.c]\nauthority = \"console\"\nendpoint = \"{ep}\"\npin = \"{p}\"\n"
        ),
    );
    for n in ["n", "c"] {
        write_token(&d, n);
    }
    let cases: [Vec<&str>; 7] = [
        vec!["--profile", "n", "console", "devices", "list"],
        vec![
            "--authority",
            "node",
            "--endpoint",
            &ep,
            "--ca-file",
            "/nonexistent/mk.pem",
            "console",
            "devices",
            "list",
        ],
        vec![
            "--authority",
            "node",
            "--endpoint",
            &ep,
            "--ca-file",
            "/nonexistent/mk.pem",
            "--pin",
            &p,
            "health",
            "show",
        ],
        vec!["--profile", "c", "health", "show"],
        vec![
            "--authority",
            "console",
            "--endpoint",
            &ep,
            "--pin",
            &p,
            "health",
            "show",
        ],
        vec![
            "--profile",
            "c",
            "--ca-file",
            "/nonexistent/mk.pem",
            "console",
            "devices",
            "list",
        ],
        vec![
            "--authority",
            "cluster",
            "--endpoint",
            &ep,
            "console",
            "devices",
            "list",
        ],
    ];
    for argv in cases {
        let (code, out, err) = cli(&argv, &env);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(out.is_empty() && !err.contains("secret"), "{argv:?}");
        assert!(no_connection(&l), "{argv:?} connected");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// S7-R9: a console profile needs a `pin` and takes no `ca_file`; any other profile takes no `pin`; a bad pin is
/// refused naming the key, never the value.
#[test]
fn the_profile_file_pins_a_console_by_its_anchor_only() {
    let p = pin_text(&[7; 32]);
    let bad = format!("sha256:{}", "AB".repeat(32));
    let head = "version = 1\n[profiles.x]\n";
    let cases = [
        (
            format!(
                "{head}authority = \"console\"\nendpoint = \"https://h:1\"\npin = \"{p}\"\nca_file = \"/c.pem\"\n"
            ),
            "profiles.x.ca_file is refused for authority console",
        ),
        (
            format!("{head}authority = \"console\"\nendpoint = \"https://h:1\"\n"),
            "profiles.x.pin is required for authority console",
        ),
        (
            format!(
                "{head}authority = \"node\"\nendpoint = \"https://h:1\"\nca_file = \"/c.pem\"\npin = \"{p}\"\n"
            ),
            "profiles.x.pin is refused for authority node",
        ),
        (
            format!("{head}authority = \"cluster\"\nendpoint = \"https://h:1\"\npin = \"{p}\"\n"),
            "profiles.x.pin is refused for authority cluster",
        ),
        (
            format!("{head}authority = \"console\"\nendpoint = \"https://h:1\"\npin = \"{bad}\"\n"),
            "profiles.x.pin must be sha256:<64 lowercase hex digits>",
        ),
    ];
    for (text, needle) in cases {
        let e = crate::profile::parse_config(&text).unwrap_err();
        assert!(e.contains(needle), "{text}: {e}");
        assert!(!e.contains(&bad) && !e.contains(&p), "never the value: {e}");
    }
    let ok = crate::profile::parse_config(&format!(
        "{head}authority = \"console\"\nendpoint = \"https://h:1\"\npin = \"{p}\"\n"
    ))
    .unwrap();
    assert_eq!(ok.profiles["x"].pin, Some([7; 32]));
}

/// Serves `answers.len()` connections on `l` in turn: each sends back every plaintext byte the client wrote (head and
/// `Content-Length` body; empty when the handshake failed) and answers `(status, body)`.
fn serve_script(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    answers: Vec<(u16, &'static str)>,
) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        for (status, body) in answers {
            let (tcp, _) = l.accept().unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(Arc::clone(&cfg)).unwrap(), tcp);
            let mut got = Vec::new();
            let mut b = [0u8; 1];
            while !got.ends_with(b"\r\n\r\n") {
                match tls.read(&mut b) {
                    Ok(1) => got.push(b[0]),
                    _ => break,
                }
            }
            let head = String::from_utf8_lossy(&got).to_ascii_lowercase();
            let len = head
                .split("\r\n")
                .find_map(|h| h.strip_prefix("content-length: "))
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0);
            let mut rest = vec![0u8; len];
            if len > 0 && tls.read_exact(&mut rest).is_ok() {
                got.extend_from_slice(&rest);
            }
            // status 0: read the request, then close with no answer (a lost answer)
            if status != 0 && (got.ends_with(b"\r\n\r\n") || len > 0) {
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
            let _ = tx.send(got);
        }
    });
    rx
}

const DZ: &str = "dz_00000000000000000000000001";
const ONE_PENDING: &str = r#"{"items":[{"device_authorization_id":"dz_00000000000000000000000001","state":"pending","requested_actions":["transfer","dev","observe","packages"]}]}"#;
/// A card that requested only `transfer`, which no default delegates.
const ONLY_TRANSFER: &str = r#"{"items":[{"device_authorization_id":"dz_00000000000000000000000001","state":"pending","requested_actions":["transfer"]}]}"#;
const APPROVED: &str =
    r#"{"device_authorization_id":"dz_00000000000000000000000001","state":"approved"}"#;
const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Not permitted.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

fn fingerprint() -> String {
    format!("nvfp1:{}", ["0000"; 13].join("-"))
}

/// A request nonce digest as the card's register answer prints it (64 lowercase hex characters).
const NONCE_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The authorization verbs over flags: a console, a token and a pin, and `run` over `verb`.
struct Fixture {
    d: PathBuf,
    cfg: Arc<ServerConfig>,
    pin: [u8; 32],
    l: TcpListener,
    ep: String,
    tok: String,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let d = tmp(tag);
        let (cfg, pin) = console_tls(&d);
        let tok = write_token(&d, "admin").to_str().unwrap().to_owned();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
        Self {
            d,
            cfg,
            pin,
            l,
            ep,
            tok,
        }
    }

    fn call(&self, pin: &[u8; 32], verb: &[&str]) -> (u8, String, String) {
        let p = pin_text(pin);
        let mut a = vec![
            "--authority",
            "console",
            "--endpoint",
            &self.ep,
            "--pin",
            &p,
        ];
        a.extend(["--token-file", &self.tok]);
        a.extend(verb);
        cli(&a, &xdg(&self.d))
    }
}

/// ALLOW: `authorizations list` reads the pending ones, or the one under a user code, with the bearer.
#[test]
fn authorizations_list_reads_the_pending_ones_or_one_user_code() {
    let f = Fixture::new("alist");
    for (verb, line) in [
        (
            &["console", "authorizations", "list"][..],
            "GET /v1/system/device-authorizations?state=pending HTTP/1.1\r\n",
        ),
        (
            &[
                "console",
                "authorizations",
                "list",
                "--user-code",
                "abcd-efgh",
            ],
            "GET /v1/system/device-authorizations?user_code=abcd-efgh HTTP/1.1\r\n",
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, 0, "{err}");
        let got = String::from_utf8(got.recv().unwrap()).unwrap();
        assert!(got.starts_with(line), "{got}");
        assert!(
            got.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
            "{got}"
        );
        assert_eq!(out, format!("{ONE_PENDING}\n"));
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: `approve <user_code>` looks the code up, then approves exactly that authorization with the canonical
/// fingerprint, the actions and the reason. DENY: a read-only administrator's `AUZ_DENIED` is exit 4 (never 0); a code
/// with no pending authorization is 5 with no approve sent; a wrong pin is 13 with no request byte and no approve.
#[test]
fn approve_looks_up_the_user_code_then_approves_that_authorization() {
    let f = Fixture::new("approve");
    let fp = fingerprint();
    let verb = [
        "console",
        "authorizations",
        "approve",
        "ABCD-EFGH",
        "--fingerprint",
        &fp,
        "--request-nonce-sha256",
        NONCE_SHA256,
        "--actions",
        "dev.capabilities.get,builds",
        "--reason",
        "lab card",
    ];

    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING), (200, APPROVED)]);
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{APPROVED}\n"));
    let lookup = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        lookup.starts_with("GET /v1/system/device-authorizations?user_code=ABCD-EFGH HTTP/1.1\r\n"),
        "{lookup}"
    );
    let approve = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        approve.starts_with(&format!(
            "POST /v1/system/device-authorizations/{DZ}/approve HTTP/1.1\r\n"
        )),
        "{approve}"
    );
    assert!(
        approve.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{approve}"
    );
    let (_, body) = approve.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({
            "expected_fingerprint": fp,
            "expected_request_nonce_sha256": NONCE_SHA256,
            "delegated_actions": ["dev.capabilities.get", "builds"],
            "reason": "lab card",
        })
    );

    // ALLOW (default): no --actions delegates the seam's default set the card requested, in code order: never empty,
    // never `transfer`
    // (the digest given in uppercase is sent lowercase, the form the console compares)
    let upper = NONCE_SHA256.to_ascii_uppercase();
    let default_verb = [
        "console",
        "authorizations",
        "approve",
        "ABCD-EFGH",
        "--fingerprint",
        &fp,
        "--request-nonce-sha256",
        &upper,
    ];
    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING), (200, APPROVED)]);
    let (code, _, err) = f.call(&f.pin, &default_verb);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("delegating the default actions: observe,packages,dev"),
        "{err}"
    );
    let _ = got.recv().unwrap();
    let approve = String::from_utf8(got.recv().unwrap()).unwrap();
    let (_, body) = approve.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({
            "expected_fingerprint": fp,
            "expected_request_nonce_sha256": NONCE_SHA256,
            "delegated_actions": ["observe", "packages", "dev"],
            "reason": "approved with nv-stxctl",
        })
    );

    // DENY (default): a card that requested none of the defaults is not approved with an empty set
    let got = serve_script(&f.l, &f.cfg, vec![(200, ONLY_TRANSFER)]);
    let (code, _, err) = f.call(&f.pin, &default_verb);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(
        err.contains("--actions") && err.contains("nothing approved"),
        "{err}"
    );
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "an approve was sent");

    // DENY: the console refuses a read-only administrator; the CLI reports it and never exits 0
    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING), (403, DENIED)]);
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("HTTP 403"), "{err}");
    assert!(out.contains("AUZ_DENIED"), "{out}");
    let _ = (got.recv().unwrap(), got.recv().unwrap());

    // DENY: no pending authorization under the code: nothing approved, no second request
    let got = serve_script(&f.l, &f.cfg, vec![(200, r#"{"items":[]}"#)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("nothing approved"), "{err}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "an approve was sent");

    // DENY: a wrong pin: the lookup's handshake fails with no request byte, and no approve follows
    let mut other = f.pin;
    other[31] ^= 1;
    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING)]);
    let (code, out, err) = f.call(&other, &verb);
    assert_eq!(code, 13, "{err}");
    assert!(out.is_empty());
    assert!(
        got.recv().unwrap().is_empty(),
        "a wrong pin must send no request byte"
    );
    assert!(no_connection(&f.l), "an approve was sent");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// The authorization verbs' options are checked before any connection.
#[test]
fn authorization_options_are_checked_before_any_connection() {
    let f = Fixture::new("aopts");
    let fp = fingerprint();
    let bad: [Vec<&str>; 7] = [
        vec!["console", "authorizations", "approve", "ABCD-EFGH"],
        vec![
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            "nvfp1:nope",
            "--request-nonce-sha256",
            NONCE_SHA256,
        ],
        vec![
            "console",
            "authorizations",
            "approve",
            "AB&state=x",
            "--fingerprint",
            &fp,
            "--request-nonce-sha256",
            NONCE_SHA256,
        ],
        vec![
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            &fp,
            "--request-nonce-sha256",
            NONCE_SHA256,
            "--actions",
            "Bad,x",
        ],
        vec![
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            &fp,
            "--request-nonce-sha256",
            NONCE_SHA256,
            "--user-code",
            "X",
        ],
        vec!["console", "authorizations", "list", "--fingerprint", &fp],
        vec!["console", "authorizations", "list", "--user-code", "a b"],
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// SEAM-23 §3.4.3 (nv-stx3's ruling, 21 November 2026), DENY: `approve` without `--request-nonce-sha256`, with a value
/// that is not 64 hex characters, or with the flag twice, exits 2 with nothing sent (not even the lookup); the flag on
/// another verb is refused the same way. The paired ALLOW is
/// [`approve_looks_up_the_user_code_then_approves_that_authorization`] (the digest sent, lowercased).
#[test]
fn apn_approve_without_a_well_formed_request_nonce_digest_sends_nothing() {
    let f = Fixture::new("apn");
    let fp = fingerprint();
    let approve = |extra: &[&'static str]| -> Vec<String> {
        let mut v: Vec<String> = [
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            fp.as_str(),
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };
    let short = &NONCE_SHA256[..63];
    let long = format!("{NONCE_SHA256}0");
    let signed = format!("+{}", &NONCE_SHA256[1..]);
    let not_hex = format!("g{}", &NONCE_SHA256[1..]);
    let mut bad: Vec<Vec<String>> = vec![approve(&[]), approve(&["--actions", "observe"])];
    for v in [short.to_owned(), long, signed, not_hex] {
        let mut a = approve(&[]);
        a.extend(["--request-nonce-sha256".to_owned(), v]);
        bad.push(a);
    }
    bad.push(approve(&[
        "--request-nonce-sha256",
        NONCE_SHA256,
        "--request-nonce-sha256",
        NONCE_SHA256,
    ]));
    bad.push(
        [
            "console",
            "authorizations",
            "deny",
            "ABCD-EFGH",
            "--request-nonce-sha256",
            NONCE_SHA256,
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect(),
    );
    for verb in &bad {
        let v: Vec<&str> = verb.iter().map(String::as_str).collect();
        let (code, out, err) = f.call(&f.pin, &v);
        assert_eq!(code, EXIT_USAGE, "{v:?}: {err}");
        assert!(err.contains("--request-nonce-sha256"), "{v:?}: {err}");
        assert!(out.is_empty(), "{v:?}");
        assert!(no_connection(&f.l), "{v:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `console devices show <node_id>`: ALLOW the item route with the bearer; DENY an ID that is not `nd_…` before any
/// connection (it could otherwise reshape the path).
#[test]
fn devices_show_gets_one_registered_card() {
    let f = Fixture::new("dshow");
    let nd = "nd_00000000000000000000000001";
    let got = serve_script(
        &f.l,
        &f.cfg,
        vec![(200, r#"{"node_id":"nd_00000000000000000000000001"}"#)],
    );
    let (code, out, err) = f.call(&f.pin, &["console", "devices", "show", nd]);
    assert_eq!(code, 0, "{err}");
    let head = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/registered-devices/{nd} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{head}"
    );
    assert!(out.contains(nd));
    for bad in [
        "nd_x",
        "../registered-devices",
        "nd_00000000000000000000000001?x=1",
    ] {
        let (code, _, err) = f.call(&f.pin, &["console", "devices", "show", bad]);
        assert_eq!(code, EXIT_USAGE, "{bad}: {err}");
        assert!(no_connection(&f.l), "{bad} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `console authorizations deny <user_code>`. ALLOW: the lookup, then exactly that authorization's deny with the reason.
/// DENY: a read-only administrator's `AUZ_DENIED` is 4; a code with no pending authorization is 5 with no deny sent; a
/// wrong pin is 13 with no request byte and no deny; approve-only options are refused before any connection.
#[test]
fn deny_looks_up_the_user_code_then_denies_that_authorization() {
    let f = Fixture::new("deny");
    let verb = [
        "console",
        "authorizations",
        "deny",
        "ABCD-EFGH",
        "--reason",
        "not ours",
    ];

    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING), (200, APPROVED)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    let lookup = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        lookup.starts_with("GET /v1/system/device-authorizations?user_code=ABCD-EFGH HTTP/1.1\r\n"),
        "{lookup}"
    );
    let deny = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        deny.starts_with(&format!(
            "POST /v1/system/device-authorizations/{DZ}/deny HTTP/1.1\r\n"
        )),
        "{deny}"
    );
    assert!(
        deny.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{deny}"
    );
    let (_, body) = deny.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"reason": "not ours"})
    );

    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING), (403, DENIED)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 4, "{err}");
    let _ = (got.recv().unwrap(), got.recv().unwrap());

    let got = serve_script(&f.l, &f.cfg, vec![(200, r#"{"items":[]}"#)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("nothing denied"), "{err}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "a deny was sent");

    let mut other = f.pin;
    other[5] ^= 1;
    let got = serve_script(&f.l, &f.cfg, vec![(200, ONE_PENDING)]);
    let (code, out, err) = f.call(&other, &verb);
    assert_eq!(code, 13, "{err}");
    assert!(out.is_empty());
    assert!(
        got.recv().unwrap().is_empty(),
        "a wrong pin must send no request byte"
    );
    assert!(no_connection(&f.l), "a deny was sent");

    let fp = fingerprint();
    for bad in [
        vec![
            "console",
            "authorizations",
            "deny",
            "ABCD-EFGH",
            "--fingerprint",
            fp.as_str(),
        ],
        vec![
            "console",
            "authorizations",
            "deny",
            "ABCD-EFGH",
            "--actions",
            "observe",
        ],
        vec!["console", "authorizations", "deny", "AB&state=x"],
        vec!["console", "authorizations", "list", "--reason", "x"],
    ] {
        let (code, _, err) = f.call(&f.pin, &bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

mod dev_artifacts;
mod dev_builds;
mod dev_bundles;
mod dev_core_bootstraps;
mod dev_deployments;
mod dev_faults;
mod dev_os_actions;
mod dev_runs;

const TRUST_VIEW: &str =
    r#"{"generation":"3","policy_class":"pre-release","policy":{"generation":3}}"#;

/// ALLOW: `console trust show` GETs `S/trust` with the bearer, prints the view and its ETag. DENY: a read-only
/// administrator's `AUZ_DENIED` is exit 4 and prints no ETag.
#[test]
fn trust_show_gets_the_view_and_its_etag() {
    let f = Fixture::new("tshow");
    let got = serve_script(&f.l, &f.cfg, vec![(200, TRUST_VIEW), (403, DENIED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "trust", "show"]);
    assert_eq!(code, 0, "{err}");
    let head = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        head.starts_with("GET /v1/system/trust HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{head}"
    );
    assert_eq!(out, format!("{TRUST_VIEW}\n"));
    assert!(err.contains("etag: \"3\"\n"), "{err}");
    let (code, _, err) = f.call(&f.pin, &["console", "trust", "show"]);
    assert_eq!(code, 4, "{err}");
    assert!(!err.contains("etag:"), "{err}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: `console trust set --file --if-match` PUTs exactly the file's bytes with `If-Match: "<generation>"`. DENY: a
/// missing option, a quoted or non-decimal generation, a directory, and `--file`/`--if-match` on another verb are usage
/// errors before any connection; the console's refusal is its problem's exit, never 0.
#[test]
fn trust_set_puts_the_file_with_the_generation_as_if_match() {
    let f = Fixture::new("tset");
    let file = f.d.join("policy.json");
    let bytes = br#"{"schema":"nv-stx.trust-policy.v1","generation":4}"#;
    std::fs::write(&file, bytes).unwrap();
    let path = file.to_str().unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(200, TRUST_VIEW), (403, DENIED)]);
    let verb = ["console", "trust", "set", "--file", path, "--if-match", "3"];
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    let sent = got.recv().unwrap();
    let text = String::from_utf8(sent.clone()).unwrap();
    assert!(
        text.starts_with("PUT /v1/system/trust HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(text.contains("\r\nIf-Match: \"3\"\r\n"), "{text}");
    assert!(
        text.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{text}"
    );
    assert!(
        sent.ends_with(&[&b"\r\n\r\n"[..], &bytes[..]].concat()),
        "{text}"
    );
    assert_eq!(out, format!("{TRUST_VIEW}\n"));
    assert!(err.contains("etag: \"3\"\n"), "{err}");
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 4, "{err}");
    let _ = got.recv().unwrap();
    let dir = f.d.to_str().unwrap();
    for bad in [
        &["console", "trust", "set", "--if-match", "3"][..],
        &["console", "trust", "set", "--file", path],
        &[
            "console",
            "trust",
            "set",
            "--file",
            path,
            "--if-match",
            "\"3\"",
        ],
        &[
            "console",
            "trust",
            "set",
            "--file",
            path,
            "--if-match",
            "r3",
        ],
        &[
            "console",
            "trust",
            "set",
            "--file",
            path,
            "--if-match",
            "-1",
        ],
        &["console", "trust", "set", "--file", dir, "--if-match", "3"],
        &["console", "trust", "show", "--file", path],
        &["console", "trust", "show", "--if-match", "3"],
        &["console", "devices", "list", "--file", path],
        &["console", "trust"],
        &["console", "trust", "set", "-", "--if-match", "3"],
    ] {
        let (code, _, err) = f.call(&f.pin, bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW (F3 of #2150): `console trust set --timestamp <envelope>` sends the envelope file's exact bytes as unpadded
/// base64url in `X-Nv-Stx-Trust-Timestamp`, and the body stays the policy file; without `--timestamp` no such header is
/// sent. DENY: a directory or a missing file as `--timestamp`, and `--timestamp` on another verb, are usage errors
/// before any connection.
#[test]
fn trust_set_sends_the_timestamp_envelope_in_its_header() {
    let f = Fixture::new("tsetts");
    let file = f.d.join("policy.json");
    let bytes = br#"{"schema":"nv-stx.trust-policy.v1","generation":4}"#;
    std::fs::write(&file, bytes).unwrap();
    let ts_file = f.d.join("ts.dsse.json");
    let envelope = br#"{"payloadType":"application/vnd.nv-stx.trust-timestamp.v1+json","payload":"e30=","signatures":[]}"#;
    std::fs::write(&ts_file, envelope).unwrap();
    let (path, ts) = (file.to_str().unwrap(), ts_file.to_str().unwrap());
    let got = serve_script(&f.l, &f.cfg, vec![(200, TRUST_VIEW), (200, TRUST_VIEW)]);
    let verb = [
        "console",
        "trust",
        "set",
        "--file",
        path,
        "--if-match",
        "3",
        "--timestamp",
        ts,
    ];
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    let sent = got.recv().unwrap();
    let text = String::from_utf8(sent.clone()).unwrap();
    let want = nv_stx_mgmt_api::recovery::b64url_encode(envelope);
    assert!(!want.contains('='), "{want}");
    assert!(
        text.contains(&format!("\r\nX-Nv-Stx-Trust-Timestamp: {want}\r\n")),
        "{text}"
    );
    assert!(text.contains("\r\nIf-Match: \"3\"\r\n"), "{text}");
    assert!(
        sent.ends_with(&[&b"\r\n\r\n"[..], &bytes[..]].concat()),
        "{text}"
    );
    // without --timestamp, no header
    let (code, _, err) = f.call(&f.pin, &verb[..7]);
    assert_eq!(code, 0, "{err}");
    let text = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        !text
            .to_ascii_lowercase()
            .contains("x-nv-stx-trust-timestamp"),
        "{text}"
    );
    let dir = f.d.to_str().unwrap();
    let missing = f.d.join("absent.json");
    let missing = missing.to_str().unwrap();
    for bad in [
        &[
            "console",
            "trust",
            "set",
            "--file",
            path,
            "--if-match",
            "3",
            "--timestamp",
            dir,
        ][..],
        &[
            "console",
            "trust",
            "set",
            "--file",
            path,
            "--if-match",
            "3",
            "--timestamp",
            missing,
        ],
        &["console", "trust", "show", "--timestamp", ts],
        &["console", "devices", "list", "--timestamp", ts],
    ] {
        let (code, _, err) = f.call(&f.pin, bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

mod dev_sessions;
mod devices_desired;
mod devices_set;

/// Serves one connection on `l`: reads the head and its `Content-Length` body, answers `status` with `body` (no body
/// and no length for a 204), and sends (head, body) on the channel.
fn serve_reply(
    l: &TcpListener,
    cfg: &Arc<ServerConfig>,
    status: u16,
    body: &'static str,
) -> Receiver<(String, Vec<u8>)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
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
        let head = String::from_utf8(head).unwrap();
        let len = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .map(|n| n.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut got = vec![0u8; len];
        tls.read_exact(&mut got).unwrap();
        let resp = if status == 204 {
            "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".to_owned()
        } else {
            let kind = if status < 300 {
                "application/json"
            } else {
                "application/problem+json"
            };
            format!(
                "HTTP/1.1 {status} X\r\ncontent-type: {kind}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let _ = tls.write_all(resp.as_bytes());
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send((head, got));
    });
    rx
}

const PASSWORD: &str = "pw-console-fake-not-a-secret";
const LOGIN_OK: &str = r#"{"access_token":"nvx1a_consolefake","refresh_token":"nvx1r_refreshfake","session":{"session_id":"cr_00000000000000000000000003","principal":{"principal_id":"pr_00000000000000000000000002","login":"root-admin"},"issuer":"nv-stx-mgmt:console:cs_00000000000000000000000001","audience":"nv-stx-mgmt:console:cs_00000000000000000000000001","mechanism":"local","assurance":["password"],"created_at":"2026-11-09T00:00:00.000Z","access_expires_at":"2026-11-09T00:15:00.000Z","refresh_expires_at":"2026-11-09T08:00:00.000Z","policy_generation":1,"restricted_host_maintenance":false}}"#;
const LOGIN_FAILED: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_LOGIN_FAILED\",\"detail\":\"The login failed.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// WP-D1-14 task 2 at console authority (SEAM-17 §3.10.1, §3.24.1; INV-MGT-37).
/// ALLOW: `login` sends `POST /v1/auth/sessions` with the `LoginRequest` and no `Authorization` over the pinned
/// connection, writes exactly the access token to the 0600 token file and prints neither token nor password; the next
/// console verb sends that token; `logout` sends `DELETE /v1/auth/sessions/current` with it and removes the file.
/// DENY: a refused login (401) writes no token; `--password` on argv, and a password file others can read, are usage
/// errors with no connection; a loose (0644) token file is refused by the next verb with no connection.
#[test]
fn console_login_writes_the_token_the_next_verb_sends_it_and_logout_removes_it() {
    let d = tmp("login");
    let (cfg, pin) = console_tls(&d);
    let env = xdg(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ep = format!("https://127.0.0.1:{}", l.local_addr().unwrap().port());
    let good = pin_text(&pin);
    let tok = d.join("state/nv-stxctl/console.token");
    let tok_s = tok.to_str().unwrap().to_owned();
    let pw = d.join("pw");
    std::fs::write(&pw, format!("{PASSWORD}\n")).unwrap();
    std::fs::set_permissions(&pw, Permissions::from_mode(0o600)).unwrap();
    let pw_s = pw.to_str().unwrap().to_owned();
    let call = |rest: &[&str]| {
        let mut a = vec![
            "--authority",
            "console",
            "--endpoint",
            &ep,
            "--pin",
            &good,
            "--token-file",
            &tok_s,
        ];
        a.extend(rest);
        cli(&a, &env)
    };
    let login = [
        "login",
        "--username",
        "root-admin",
        "--password-file",
        &pw_s,
    ];
    let quiet = |out: &str, err: &str| {
        for s in ["consolefake", "refreshfake", PASSWORD] {
            assert!(!out.contains(s) && !err.contains(s), "{out}\n{err}");
        }
    };

    // ALLOW: login
    let rx = serve_reply(&l, &cfg, 201, LOGIN_OK);
    let (code, out, err) = call(&login);
    assert_eq!(code, 0, "{err}");
    let (head, body) = rx.recv().unwrap();
    assert!(
        head.starts_with("POST /v1/auth/sessions HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        sent,
        serde_json::json!({"mechanism": "local", "username": "root-admin", "password": PASSWORD})
    );
    assert_eq!(
        std::fs::read_to_string(&tok).unwrap(),
        "nvx1a_consolefake\n"
    );
    assert_eq!(
        std::fs::metadata(&tok).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(err.contains("verified: console-tls-v1"), "{err}");
    assert!(
        out.contains("SESSION") && out.contains("cr_00000000000000000000000003"),
        "{out}"
    );
    quiet(&out, &err);

    // ALLOW: the next console verb presents the stored token
    let head = serve_once(&l, &cfg);
    let (code, _, err) = call(&LIST);
    assert_eq!(code, 0, "{err}");
    let head = String::from_utf8(head.recv().unwrap()).unwrap();
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_consolefake\r\n"),
        "{head}"
    );

    // ALLOW: logout ends the session and removes the token file
    let rx = serve_reply(&l, &cfg, 204, "");
    let (code, out, err) = call(&["logout"]);
    assert_eq!(code, 0, "{err}");
    let (head, _) = rx.recv().unwrap();
    assert!(
        head.starts_with("DELETE /v1/auth/sessions/current HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_consolefake\r\n"),
        "{head}"
    );
    assert!(
        std::fs::symlink_metadata(&tok).is_err(),
        "the token file stayed"
    );
    quiet(&out, &err);

    // DENY: a refused login writes no token
    let rx = serve_reply(&l, &cfg, 401, LOGIN_FAILED);
    let (code, out, err) = call(&login);
    assert_eq!(code, 3, "{err}");
    let _ = rx.recv().unwrap();
    assert!(
        std::fs::symlink_metadata(&tok).is_err(),
        "a refused login wrote a token"
    );
    quiet(&out, &err);

    // DENY: a password on argv, or in a file others can read, never connects
    let (code, _, err) = call(&["login", "--username", "root-admin", "--password", PASSWORD]);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(!err.contains(PASSWORD), "{err}");
    assert!(no_connection(&l));
    std::fs::set_permissions(&pw, Permissions::from_mode(0o640)).unwrap();
    let (code, _, err) = call(&login);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(no_connection(&l));

    // DENY: a token file others can read is refused before any connection
    std::fs::write(&tok, "nvx1a_consolefake\n").unwrap();
    std::fs::set_permissions(&tok, Permissions::from_mode(0o644)).unwrap();
    let (code, _, err) = call(&LIST);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(no_connection(&l));
    let _ = std::fs::remove_dir_all(&d);
}

mod admins;
mod devices_list;
mod grant_writes;
mod groups;
mod import;
mod import_dir;
mod jobs;
mod me;
mod operations;
mod profiles;
mod sources;
/// S2.19 slice C19: the console password inputs' `-ssm` twins.
mod ssm_twins;
mod system;

const EG: &str = "eg_00000000000000000000000001";
const GRANTS: &str =
    r#"{"items":[{"enrollment_grant_id":"eg_00000000000000000000000001","state":"active"}]}"#;
const UNAUTHENTICATED: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\
\"status\":401,\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_TOKEN_INVALID\",\"detail\":\"Log in again.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// ALLOW: `grants list` and `grants show <eg>` read the console's enrollment grants with the bearer, and print the
/// body. DENY: the console's 401 (an expired or revoked session) is exit 3 with nothing on stdout; a request sent
/// without a token carries no `Authorization` and gets the same; a malformed grant ID never connects.
#[test]
fn grants_list_and_show_read_the_enrollment_grants_with_the_bearer_only() {
    let f = Fixture::new("grants");
    for (verb, line) in [
        (
            vec!["console", "grants", "list"],
            "GET /v1/system/enrollment-grants HTTP/1.1\r\n".to_owned(),
        ),
        (
            vec!["console", "grants", "show", EG],
            format!("GET /v1/system/enrollment-grants/{EG} HTTP/1.1\r\n"),
        ),
    ] {
        // ALLOW
        let got = serve_script(&f.l, &f.cfg, vec![(200, GRANTS)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        let head = String::from_utf8(got.recv().unwrap()).unwrap();
        assert!(head.starts_with(&line), "{head}");
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
            "{head}"
        );
        assert_eq!(out, format!("{GRANTS}\n"));
        // DENY: the console refuses the session
        let got = serve_script(&f.l, &f.cfg, vec![(401, UNAUTHENTICATED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 3, "{verb:?}: {err}");
        assert!(!out.contains("enrollment_grant_id"), "{out}");
        let _ = got.recv().unwrap();
        // DENY: no token, no Authorization header, and the console's 401
        let got = serve_script(&f.l, &f.cfg, vec![(401, UNAUTHENTICATED)]);
        let p = pin_text(&f.pin);
        let mut a = vec!["--authority", "console", "--endpoint", &f.ep, "--pin", &p];
        a.extend(&verb);
        let (code, out, err) = cli(&a, &xdg(&f.d));
        assert_eq!(code, 3, "{verb:?}: {err}");
        assert!(!out.contains("enrollment_grant_id"), "{out}");
        let head = String::from_utf8(got.recv().unwrap()).unwrap();
        assert!(
            !head.to_ascii_lowercase().contains("\r\nauthorization:"),
            "{head}"
        );
    }
    for bad in [
        "eg_x",
        "../enrollment-grants",
        "nd_00000000000000000000000001",
        "eg_00000000000000000000000001/revoke",
    ] {
        let (code, _, err) = f.call(&f.pin, &["console", "grants", "show", bad]);
        assert_eq!(code, EXIT_USAGE, "{bad}: {err}");
        assert!(no_connection(&f.l), "{bad} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `console devices revoke|remove <node_id>`. ALLOW: revoke posts `{reason}` to the item's `credentials/revoke`; remove
/// is a `DELETE` of the item with no body. DENY: a read-only administrator's `AUZ_DENIED` is 4; a wrong pin is 13 with
/// no request byte; a request sent whose answer never came is 12 (`outcome_unknown`, never "nothing done"); bad IDs
/// and a `--reason` on remove are refused before any connection.
#[test]
fn devices_revoke_and_remove_end_the_consoles_management() {
    let f = Fixture::new("dend");
    let nd = "nd_00000000000000000000000001";
    let revoke = ["console", "devices", "revoke", nd, "--reason", "lost card"];
    let remove = ["console", "devices", "remove", nd];
    let view = r#"{"node_id":"nd_00000000000000000000000001","state":"revoked"}"#;

    let got = serve_script(&f.l, &f.cfg, vec![(200, view)]);
    let (code, out, err) = f.call(&f.pin, &revoke);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{view}\n"));
    let req = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        req.starts_with(&format!(
            "POST /v1/system/registered-devices/{nd}/credentials/revoke HTTP/1.1\r\n"
        )),
        "{req}"
    );
    assert!(
        req.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{req}"
    );
    let (_, body) = req.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({"reason": "lost card"})
    );

    let got = serve_script(&f.l, &f.cfg, vec![(200, view)]);
    let (code, _, err) = f.call(&f.pin, &remove);
    assert_eq!(code, 0, "{err}");
    let req = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        req.starts_with(&format!(
            "DELETE /v1/system/registered-devices/{nd} HTTP/1.1\r\n"
        )),
        "{req}"
    );
    assert!(
        req.contains("\r\nAuthorization: Bearer nvx1a_adminsecret\r\n"),
        "{req}"
    );
    assert!(
        req.ends_with("\r\n\r\n") && !req.to_ascii_lowercase().contains("content-length"),
        "{req}"
    );

    for verb in [&revoke[..], &remove[..]] {
        let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
        let (code, _, err) = f.call(&f.pin, verb);
        assert_eq!(code, 4, "{verb:?}: {err}");
        let _ = got.recv().unwrap();

        let got = serve_script(&f.l, &f.cfg, vec![(0, "")]);
        let (code, _, err) = f.call(&f.pin, verb);
        assert_eq!(
            code, 12,
            "{verb:?}: a lost answer to a mutation is outcome_unknown: {err}"
        );
        assert!(!got.recv().unwrap().is_empty());

        let mut other = f.pin;
        other[9] ^= 1;
        let got = serve_script(&f.l, &f.cfg, vec![(200, view)]);
        let (code, _, err) = f.call(&other, verb);
        assert_eq!(code, 13, "{verb:?}: {err}");
        assert!(
            got.recv().unwrap().is_empty(),
            "a wrong pin must send no request byte"
        );
    }

    for bad in [
        vec!["console", "devices", "revoke", "nd_x"],
        vec!["console", "devices", "remove", "../authorizations"],
        vec!["console", "devices", "remove", nd, "--reason", "x"],
        vec![
            "console",
            "devices",
            "revoke",
            nd,
            "--fingerprint",
            "nvfp1:x",
        ],
    ] {
        let (code, _, err) = f.call(&f.pin, &bad);
        assert_eq!(code, EXIT_USAGE, "{bad:?}: {err}");
        assert!(no_connection(&f.l), "{bad:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
