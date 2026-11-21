//! The deferred `--<secret>-ssm` families (S2.19 slice 2; plan §2 rule 6, D3): `--token-ssm` (the node and console
//! session token), `--key-ssm` (`login --subject`'s key), and the S3 verbs' `--credentials-ssm` and `--lock-token-ssm`.
//! Secret handling, so each family has its ALLOW half (the helper's value is what the request carries, and it is on
//! none of the helper's argv, its environment, stdout, stderr or the envelope) and its DENY half (no helper, a failing
//! helper, both sources, a malformed value, a local verb: exit 2 with nothing sent and no value in any output).
//!
//! The SSM helper is a shell script written here: it records its argv and environment and prints the value from a
//! 0600 file beside it, so no value is ever on its command line. Every value is an obvious fake (an `NX` access key, an
//! `nvx1a_…fake` token), and the key is generated at run time. Each run goes through `main`'s [`crate::run_cli`] with
//! an injected environment (never the process's), so the profile file, the agent envelope and the family dispatch are
//! the ones a caller gets.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use nv_stx_mgmt_api::auth::{ChallengeCompleteRequest, Secret};

use super::*;
use crate::remote::tests::{card, serve_trust};
use crate::s3::Credentials;
use crate::s3::tests::admin_b_tests::{lock_doc, reply, serve as serve_s3, verify_sigv4_with};

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh 0700 directory: the name carries a random nonce and any directory at that path is removed first, since
/// under nextest each test is its own process and a reused pid would find a stale `keys/` (#3664's `tmp()` fix).
fn dir(tag: &str) -> PathBuf {
    let mut nonce = [0u8; 8];
    aws_lc_rs::rand::fill(&mut nonce).unwrap();
    let nonce = u64::from_le_bytes(nonce);
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-ssm-{}-{tag}-{}-{nonce:016x}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// `XDG_CONFIG_HOME=<d>/config`, `XDG_STATE_HOME=<d>/state`, nothing else.
fn xdg(d: &Path) -> impl Fn(&str) -> Option<OsString> + use<> {
    let (c, s) = (d.join("config"), d.join("state"));
    move |k| match k {
        "XDG_CONFIG_HOME" => Some(c.clone().into_os_string()),
        "XDG_STATE_HOME" => Some(s.clone().into_os_string()),
        _ => None,
    }
}

/// `<d>/config/nv-stxctl/config.toml` holding `text`.
fn config(d: &Path, text: &str) {
    let c = d.join("config/nv-stxctl");
    std::fs::create_dir_all(&c).unwrap();
    std::fs::write(c.join("config.toml"), text).unwrap();
}

/// `ssm_helper = "<h>"` and a newline, or nothing (a card-side profile).
fn helper_line(h: Option<&Path>) -> String {
    h.map_or_else(String::new, |h| {
        format!("ssm_helper = \"{}\"\n", h.display())
    })
}

/// The default node profile `lab` on `127.0.0.1:<port>` under `ca`, with `helper` as its `ssm_helper`.
fn node_profile(d: &Path, port: u16, ca: &Path, helper: Option<&Path>) {
    config(
        d,
        &format!(
            "version = 1\ndefault_profile = \"lab\"\n\n[profiles.lab]\nauthority = \"node\"\nendpoint = \
             \"https://127.0.0.1:{port}\"\nca_file = \"{}\"\n{}",
            ca.display(),
            helper_line(helper)
        ),
    );
}

/// A stand-in SSM helper in a directory of its own: it writes its argv (one per line) to `argv` and its environment to
/// `env` there, prints the value kept in the 0600 file `value` beside it, and exits `status`.
struct Helper {
    dir: PathBuf,
    path: PathBuf,
}

impl Helper {
    fn new(d: &Path, value: &str, status: u8) -> Self {
        let dir = d.join(format!("helper-{}", N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).unwrap();
        let v = dir.join("value");
        std::fs::write(&v, value).unwrap();
        std::fs::set_permissions(&v, std::fs::Permissions::from_mode(0o600)).unwrap();
        let path = dir.join("helper.sh");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}'\ncat '{}'\nexit {status}\n",
                dir.join("argv").display(),
                dir.join("env").display(),
                v.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir, path }
    }

    fn read(&self, f: &str) -> String {
        std::fs::read_to_string(self.dir.join(f)).unwrap_or_default()
    }

    /// The helper ran once as `get <name> --out -`, and none of `secrets` is on its argv, in its environment, or in
    /// nv-stxctl's stdout (the envelope) or stderr.
    fn kept_on_the_pipe(&self, name: &str, secrets: &[&str], out: &str, err: &str) {
        let argv = self.read("argv");
        assert_eq!(argv, format!("get\n{name}\n--out\n-\n"));
        let env = self.read("env");
        assert!(!env.is_empty(), "the helper did not run");
        for s in secrets {
            assert!(!s.is_empty());
            assert!(!argv.contains(s), "the value is on the helper's argv");
            assert!(!env.contains(s), "the value is in the helper's environment");
            assert!(!out.contains(s), "the value is on stdout: {out}");
            assert!(!err.contains(s), "the value is on stderr: {err}");
        }
    }
}

/// What `main` does with `argv` (the default `agent` output, so stdout is the envelope): (exit, stdout, stderr).
fn cli(argv: &[&str], d: &Path) -> (u8, String, String) {
    let env = xdg(d);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(argv), &env, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A listener nobody serves.
fn silent() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

/// Nothing reached `l`: a connection the client made would be waiting in the backlog by now.
fn nothing_sent(l: &TcpListener) {
    l.set_nonblocking(true).unwrap();
    assert_eq!(
        l.accept().map(|_| ()).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a connection was made"
    );
    l.set_nonblocking(false).unwrap();
}

/// A refusal before anything is sent: exit 2, nothing at `l`, `needle` in the output and none of `secrets`.
fn refused(r: &(u8, String, String), l: &TcpListener, needle: &str, secrets: &[&str]) {
    let (code, out, err) = r;
    assert_eq!(*code, EXIT_USAGE, "{out}\n{err}");
    nothing_sent(l);
    let all = format!("{out}\n{err}");
    assert!(all.contains(needle), "{needle}: {all}");
    for s in secrets {
        assert!(!all.contains(s), "a value reached an output: {all}");
    }
}

const EXIT_USAGE: u8 = crate::remote::EXIT_USAGE;
const TOKEN: &str = "nvx1a_ssmtokenfake";
const TOKEN_NAME: &str = "/nottracked/test/session-token";

/// `--token-ssm` at node authority. ALLOW: the helper's token is the request's bearer (the profile's token file is not
/// read), and it is on no argv, environment or output. DENY, each exit 2 before any connection: a profile without
/// `ssm_helper` (card-side); a helper that fails after printing the value (the message names the parameter, never the
/// value); a value that is not one token line (it could end the header); `--token-file` with `--token-ssm`; and
/// `--token-ssm` at `login` and `logout`, which write and remove the token file.
#[test]
fn token_ssm_is_the_node_bearer_both_halves() {
    let d = dir("node-token");
    let (cfg, ca) = card(&d);
    let h = Helper::new(&d, &format!("{TOKEN}\n"), 0);
    let (port, rx) = serve_trust(
        Arc::clone(&cfg),
        vec![Some((200, r#"{"status":"pass"}"#.to_owned()))],
    );
    node_profile(&d, port, &ca, Some(&h.path));
    let (code, out, err) = cli(&["--token-ssm", TOKEN_NAME, "health", "show"], &d);
    assert_eq!(code, 0, "{out}\n{err}");
    let req = String::from_utf8(rx.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap();
    assert!(req.starts_with("GET /v1/health HTTP/1.1\r\n"), "{req}");
    assert!(
        req.contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
        "{req}"
    );
    assert!(out.contains("pass"), "{out}");
    h.kept_on_the_pipe(TOKEN_NAME, &[TOKEN], &out, &err);

    let (l, port) = silent();
    node_profile(&d, port, &ca, None);
    let r = cli(&["--token-ssm", TOKEN_NAME, "health", "show"], &d);
    refused(&r, &l, "ssm_helper", &[TOKEN]);
    for (value, status, needle) in [
        (format!("{TOKEN}\n"), 1, "failed"),
        ("nvx1a_a\rX-Injected: 1\n".to_owned(), 0, "one token line"),
    ] {
        let bad = Helper::new(&d, &value, status);
        node_profile(&d, port, &ca, Some(&bad.path));
        let r = cli(&["--token-ssm", TOKEN_NAME, "health", "show"], &d);
        refused(&r, &l, needle, &[TOKEN, "X-Injected"]);
        assert!(format!("{}{}", r.1, r.2).contains(TOKEN_NAME));
    }
    node_profile(&d, port, &ca, Some(&h.path));
    let tf = d.join("token");
    std::fs::write(&tf, format!("{TOKEN}\n")).unwrap();
    std::fs::set_permissions(&tf, std::fs::Permissions::from_mode(0o600)).unwrap();
    let tf = tf.to_str().unwrap();
    for argv in [
        vec![
            "--token-file",
            tf,
            "--token-ssm",
            TOKEN_NAME,
            "health",
            "show",
        ],
        vec!["--token-ssm", TOKEN_NAME, "logout"],
        vec![
            "--token-ssm",
            TOKEN_NAME,
            "login",
            "--username",
            "admin",
            "--password-file",
            tf,
        ],
    ] {
        let r = cli(&argv, &d);
        refused(&r, &l, "--token-ssm", &[TOKEN]);
    }
    let _ = std::fs::remove_dir_all(d);
}

/// `--token-ssm` at console authority. ALLOW: the helper's token is the console request's bearer. DENY: a console
/// profile without `ssm_helper` and `--token-ssm` at `logout` are exit 2 with no connection.
#[test]
fn token_ssm_is_the_console_bearer_both_halves() {
    let d = dir("console-token");
    let (cfg, pin) = crate::console::tests::console_tls(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = Helper::new(&d, &format!("{TOKEN}\n"), 0);
    let profile = |helper: Option<&Path>| {
        config(
            &d,
            &format!(
                "version = 1\n\n[profiles.con]\nauthority = \"console\"\nendpoint = \"https://127.0.0.1:{port}\"\n\
                 pin = \"{}\"\n{}",
                crate::console::pin_text(&pin),
                helper_line(helper)
            ),
        );
    };
    profile(Some(&h.path));
    let head = crate::console::tests::serve_once(&l, &cfg);
    let argv = [
        "--profile",
        "con",
        "--token-ssm",
        TOKEN_NAME,
        "console",
        "devices",
        "list",
    ];
    let (code, out, err) = cli(&argv, &d);
    assert_eq!(code, 0, "{out}\n{err}");
    let head = String::from_utf8(head.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap();
    assert!(
        head.starts_with("GET /v1/system/registered-devices HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {TOKEN}\r\n")),
        "{head}"
    );
    h.kept_on_the_pipe(TOKEN_NAME, &[TOKEN], &out, &err);

    profile(None);
    let r = cli(&argv, &d);
    refused(&r, &l, "ssm_helper", &[TOKEN]);
    profile(Some(&h.path));
    let r = cli(
        &["--profile", "con", "--token-ssm", TOKEN_NAME, "logout"],
        &d,
    );
    refused(&r, &l, "--token-ssm", &[TOKEN]);
    let _ = std::fs::remove_dir_all(d);
}

/// Standard base64 with padding (RFC 4648 §4), the test side's own encoder.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The PEM text of a PKCS#8 key `der`, 64 columns (the boundary split so the tree's secret scan does not match it).
fn pem_key(der: &[u8]) -> String {
    let mut s = format!("{}\n", concat!("-----BEGIN ", "PRIVATE KEY-----"));
    for line in b64(der).as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(concat!("-----END ", "PRIVATE KEY-----"));
    s.push('\n');
    s
}

/// The agent's `ref_keypair_message` shape for fixed facts and `audience` (as `keypair_tests` builds it).
fn message(audience: &str) -> Vec<u8> {
    let mut m = b"nv-stx/authn/ref-keypair/v1\0".to_vec();
    m.extend_from_slice(&[0x11; 16]);
    m.extend_from_slice(&[0x22; 32]);
    m.extend_from_slice(&[0x33; 16]);
    m.extend_from_slice(&u16::try_from(audience.len()).unwrap().to_be_bytes());
    m.extend_from_slice(audience.as_bytes());
    m.extend_from_slice(&[0x44; 32]);
    m
}

const KEY_NAME: &str = "/nottracked/test/login-key";
const ACCESS: &str = "nvx1a_keyaccessfake";
const SESSION: &str = r#"{"session_id":"cr_00000000000000000000000003","principal":{"principal_id":"pr_00000000000000000000000002","login":"alice"},"issuer":"nv-stx-node:nd_00000000000000000000000001","audience":"nv-stx-node:nd_00000000000000000000000001","mechanism":"ref-keypair","assurance":["key"],"created_at":"2026-11-08T00:00:00.000Z","access_expires_at":"2026-11-08T00:15:00.000Z","refresh_expires_at":"2026-11-08T08:00:00.000Z","policy_generation":1,"restricted_host_maintenance":false}"#;

/// `--key-ssm`. ALLOW: the PEM PKCS#8 Ed25519 key the helper prints (generated here) signs the agent's challenge: the
/// signature in the `complete` request verifies with that key's public half, and the session's token is written; no
/// key byte is on any argv, environment or output. DENY, each exit 2 before any connection: no `ssm_helper`, a failing
/// helper, a value that is not a key, `--key-file` with `--key-ssm`, and `--key-ssm` on another verb.
#[test]
fn key_ssm_signs_the_challenge_both_halves() {
    let d = dir("key");
    let (cfg, ca) = card(&d);
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let public = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let key_text = pem_key(pkcs8.as_ref());
    let key_b64 = b64(pkcs8.as_ref());
    let h = Helper::new(&d, &key_text, 0);
    let pinned = crate::remote::parse_argv(&[
        "--endpoint",
        "https://127.0.0.1:1",
        "--ca-file",
        ca.to_str().unwrap(),
        "logout",
    ])
    .unwrap();
    let audience = format!(
        "{}{}",
        crate::remote::login::NODE_AUDIENCE_PREFIX,
        crate::remote::load_pin(&pinned).unwrap().node_id.to_text()
    );
    let m = message(&audience);
    let (port, rx) = serve_trust(
        Arc::clone(&cfg),
        vec![
            Some((
                201,
                format!(
                    r#"{{"challenge_id":"lt_00000000000000000000000004","step":1,"challenge":"{}"}}"#,
                    hex(&m)
                ),
            )),
            Some((
                201,
                format!(
                    r#"{{"access_token":"{ACCESS}","refresh_token":"nvx1r_refreshfake","session":{SESSION}}}"#
                ),
            )),
        ],
    );
    node_profile(&d, port, &ca, Some(&h.path));
    let login = ["login", "--subject", "alice", "--key-ssm", KEY_NAME];
    let (code, out, err) = cli(&login, &d);
    assert_eq!(code, 0, "{out}\n{err}");
    let recv = || {
        let req = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        (
            String::from_utf8(req[..at].to_vec()).unwrap(),
            req[at + 4..].to_vec(),
        )
    };
    let (begin, _) = recv();
    assert!(
        begin.starts_with("POST /v1/auth/challenges HTTP/1.1\r\n"),
        "{begin}"
    );
    let (head, body) = recv();
    assert!(head.contains("/complete HTTP/1.1\r\n"), "{head}");
    let done: ChallengeCompleteRequest = serde_json::from_slice(&body).unwrap();
    let r = unhex(done.response.expose());
    assert_eq!((r[0], &r[1..6]), (5, b"alice".as_slice()));
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(&m, &r[6..])
        .expect("the signature verifies with the SSM key's public half");
    let tok = crate::profile::token_path(&xdg(&d), "lab").unwrap();
    assert_eq!(
        std::fs::read_to_string(&tok).unwrap(),
        format!("{ACCESS}\n")
    );
    h.kept_on_the_pipe(KEY_NAME, &[&key_b64[..24], ACCESS], &out, &err);

    let (l, port) = silent();
    node_profile(&d, port, &ca, None);
    refused(&cli(&login, &d), &l, "ssm_helper", &[&key_b64[..24]]);
    for (value, status, needle) in [
        (key_text.clone(), 1, KEY_NAME),
        ("not a key\n".to_owned(), 0, "PEM"),
    ] {
        let bad = Helper::new(&d, &value, status);
        node_profile(&d, port, &ca, Some(&bad.path));
        refused(&cli(&login, &d), &l, needle, &[&key_b64[..24]]);
    }
    node_profile(&d, port, &ca, Some(&h.path));
    let kf = d.join("key.pem");
    std::fs::write(&kf, &key_text).unwrap();
    std::fs::set_permissions(&kf, std::fs::Permissions::from_mode(0o600)).unwrap();
    let kf = kf.to_str().unwrap();
    let both = [
        "login",
        "--subject",
        "alice",
        "--key-file",
        kf,
        "--key-ssm",
        KEY_NAME,
    ];
    refused(&cli(&both, &d), &l, "--key-ssm", &[&key_b64[..24]]);
    refused(
        &cli(&["health", "show", "--key-ssm", KEY_NAME], &d),
        &l,
        "--key-ssm",
        &[],
    );
    let _ = std::fs::remove_dir_all(d);
}

const CRED_NAME: &str = "/nottracked/test/s3-credentials";
const LOCK_NAME: &str = "/nottracked/test/lock-token";
/// An `NX` access key ID and a secret, both obvious fakes (never AWS-shaped).
const NX_AKID: &str = "NXFAKEAKID0000000001";
const NX_SECRET: &str = "nxfake-secret-value-never-real-0001";
const BUCKET: &str = "photos";
const OBJECT: &str = "docs/report.pdf";

/// The S3 verbs take no profile: their helper is the `default_profile`'s.
fn s3_profile(d: &Path, helper: Option<&Path>) {
    config(
        d,
        &format!(
            "version = 1\ndefault_profile = \"ops\"\n\n[profiles.ops]\nauthority = \"node\"\nendpoint = \
             \"https://127.0.0.1:1\"\nca_file = \"/var/tmp/nv-stxctl-example-mk.pem\"\n{}",
            helper_line(helper)
        ),
    );
}

/// A 0600 file in `d` holding `text`.
fn secret_file(d: &Path, name: &str, text: &str) -> String {
    let p = d.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p.display().to_string()
}

/// `s3 lock heartbeat` to `127.0.0.1:<port>` with `sources` (its credentials and lock token flags).
fn heartbeat(port: u16, ca: &Path, sources: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["s3", "lock", "heartbeat", BUCKET, OBJECT]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    v.extend(
        [
            "--endpoint",
            &format!("127.0.0.1:{port}"),
            "--sni",
            "s3.grant.test",
            "--ca",
            ca.to_str().unwrap(),
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    v.extend(sources.iter().map(|s| (*s).to_owned()));
    v
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// `--credentials-ssm` (an S3 verb, `s3 lock heartbeat`). ALLOW: the request is SigV4-signed with the credential the
/// default profile's helper prints: the server re-derives the signature from the received bytes with that credential
/// and it matches, and the access key ID is the `Credential=` scope's; the secret is on no argv, environment or output.
/// DENY, each exit 2 before any connection: no profile file, a default profile without `ssm_helper`, a failing helper,
/// a value without `secret_access_key=`, and `--credentials` with `--credentials-ssm`.
#[test]
fn credentials_ssm_signs_the_s3_request_both_halves() {
    let d = dir("s3-creds");
    let (cfg, ca) = crate::s3::tests::server(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let lock = "a1-_".repeat(70);
    let lock_file = secret_file(&d, "lock", &format!("{lock}\n"));
    let h = Helper::new(
        &d,
        &format!("access_key_id={NX_AKID}\nsecret_access_key={NX_SECRET}\n"),
        0,
    );
    s3_profile(&d, Some(&h.path));
    let seen = serve_s3(
        &l,
        &cfg,
        reply("200 OK", &[], lock_doc("active", None).as_bytes()),
    );
    let argv = heartbeat(
        port,
        &ca,
        &[
            "--lock-token-file",
            &lock_file,
            "--credentials-ssm",
            CRED_NAME,
        ],
    );
    let (code, out, err) = cli(&strs(&argv), &d);
    assert_eq!(code, 0, "{out}\n{err}");
    let (head, body) = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    let theirs = Credentials {
        access_key_id: NX_AKID.to_owned(),
        secret: Secret::new(NX_SECRET),
    };
    verify_sigv4_with(&head, &body, &theirs);
    assert!(head.contains(&format!("Credential={NX_AKID}/")), "{head}");
    assert!(!head.contains(NX_SECRET));
    h.kept_on_the_pipe(CRED_NAME, &[NX_SECRET], &out, &err);

    let (l, port) = silent();
    let argv = heartbeat(
        port,
        &ca,
        &[
            "--lock-token-file",
            &lock_file,
            "--credentials-ssm",
            CRED_NAME,
        ],
    );
    let _ = std::fs::remove_file(d.join("config/nv-stxctl/config.toml"));
    refused(&cli(&strs(&argv), &d), &l, "ssm_helper", &[NX_SECRET]);
    s3_profile(&d, None);
    refused(&cli(&strs(&argv), &d), &l, "ssm_helper", &[NX_SECRET]);
    for (value, status, needle) in [
        (
            format!("access_key_id={NX_AKID}\nsecret_access_key={NX_SECRET}\n"),
            1,
            "failed",
        ),
        (
            format!("access_key_id={NX_AKID}\n"),
            0,
            "secret_access_key=",
        ),
    ] {
        let bad = Helper::new(&d, &value, status);
        s3_profile(&d, Some(&bad.path));
        let r = cli(&strs(&argv), &d);
        refused(&r, &l, needle, &[NX_SECRET]);
        assert!(format!("{}{}", r.1, r.2).contains(CRED_NAME));
    }
    s3_profile(&d, Some(&h.path));
    let creds = crate::s3::tests::write_creds(&d, 0o600);
    let both = heartbeat(
        port,
        &ca,
        &[
            "--lock-token-file",
            &lock_file,
            "--credentials",
            creds.to_str().unwrap(),
            "--credentials-ssm",
            CRED_NAME,
        ],
    );
    refused(
        &cli(&strs(&both), &d),
        &l,
        "--credentials-ssm",
        &[NX_SECRET],
    );
    let _ = std::fs::remove_dir_all(d);
}

/// `--lock-token-ssm` (`s3 lock heartbeat`). ALLOW: the token the default profile's helper prints is the signed
/// `x-nv-stx-lock-token` the server receives (its signature re-derived and matching), and it is on no argv,
/// environment or output. DENY, each exit 2 before any connection: no `ssm_helper`, a failing helper, a value that is
/// not a 280-character lock token, and `--lock-token-file` with `--lock-token-ssm`.
#[test]
fn lock_token_ssm_is_the_presented_token_both_halves() {
    let d = dir("s3-lock");
    let (cfg, ca) = crate::s3::tests::server(&d);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let creds = crate::s3::tests::write_creds(&d, 0o600);
    let creds = creds.to_str().unwrap();
    let lock = "b2_-".repeat(70);
    let h = Helper::new(&d, &format!("{lock}\n"), 0);
    s3_profile(&d, Some(&h.path));
    let seen = serve_s3(
        &l,
        &cfg,
        reply("200 OK", &[], lock_doc("active", None).as_bytes()),
    );
    let sources = ["--credentials", creds, "--lock-token-ssm", LOCK_NAME];
    let (code, out, err) = cli(&strs(&heartbeat(port, &ca, &sources)), &d);
    assert_eq!(code, 0, "{out}\n{err}");
    let (head, body) = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    let (_, signed) = verify_sigv4_with(&head, &body, &crate::s3::tests::creds());
    assert!(signed.contains("x-nv-stx-lock-token"), "{signed}");
    assert_eq!(
        crate::s3::tests::header(&head, "x-nv-stx-lock-token"),
        Some(lock.as_str())
    );
    h.kept_on_the_pipe(LOCK_NAME, &[&lock], &out, &err);

    let (l, port) = silent();
    let argv = heartbeat(port, &ca, &sources);
    s3_profile(&d, None);
    refused(&cli(&strs(&argv), &d), &l, "ssm_helper", &[&lock]);
    for (value, status, needle) in [
        (format!("{lock}\n"), 1, "failed"),
        ("short\n".to_owned(), 0, "one lock token"),
    ] {
        let bad = Helper::new(&d, &value, status);
        s3_profile(&d, Some(&bad.path));
        let r = cli(&strs(&argv), &d);
        refused(&r, &l, needle, &[&lock]);
        assert!(format!("{}{}", r.1, r.2).contains(LOCK_NAME));
    }
    s3_profile(&d, Some(&h.path));
    let lock_file = secret_file(&d, "lock", &format!("{lock}\n"));
    let both = heartbeat(
        port,
        &ca,
        &[
            "--credentials",
            creds,
            "--lock-token-file",
            &lock_file,
            "--lock-token-ssm",
            LOCK_NAME,
        ],
    );
    refused(&cli(&strs(&both), &d), &l, "--lock-token-ssm", &[&lock]);
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: the local verbs run on the card, so each refuses every `--<secret>-ssm` (exit 2, before any socket is opened)
/// even with a profile whose `ssm_helper` exists: the recovery verbs' `--token-ssm` and `--key-ssm`, and `node claim`.
#[test]
fn a_local_verb_refuses_every_ssm_source() {
    let d = dir("local");
    let h = Helper::new(&d, &format!("{TOKEN}\n"), 0);
    s3_profile(&d, Some(&h.path));
    let sock = d.join("no.sock");
    let sock = sock.to_str().unwrap();
    for argv in [
        vec![
            "recovery",
            "status",
            "--token-ssm",
            TOKEN_NAME,
            "--socket",
            sock,
        ],
        vec!["recovery", "login", "--key-ssm", KEY_NAME, "--socket", sock],
        vec![
            "recovery",
            "journal",
            "rebuild",
            "--token-ssm",
            TOKEN_NAME,
            "--socket",
            sock,
        ],
        vec!["node", "claim", "--admin", "a", "--token-ssm", TOKEN_NAME],
        vec![
            "node",
            "claim",
            "--admin",
            "a",
            "--password-ssm",
            TOKEN_NAME,
        ],
    ] {
        let (code, out, err) = cli(&argv, &d);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {out}\n{err}");
        let all = format!("{out}\n{err}");
        assert!(all.contains("refused on the card"), "{argv:?}: {all}");
        assert!(!all.contains(TOKEN), "{argv:?}");
    }
    assert!(h.read("argv").is_empty(), "a local verb ran the helper");
    let _ = std::fs::remove_dir_all(d);
}

/// The one source a secret input names ([`source`]). ALLOW: a file, or an SSM name with the profile's helper. DENY
/// (usage, the argument never echoed): both flags, an SSM name without a helper, a token-shaped or option-shaped name.
#[test]
fn a_secret_input_takes_exactly_one_source() {
    let helper = Path::new("/opt/ops/ssm-secrets.py");
    let f = || {
        source(
            "--token-file",
            Some("/t"),
            "--token-ssm",
            None,
            Some(helper),
        )
    };
    assert_eq!(f().unwrap(), Some(SecretSource::File(PathBuf::from("/t"))));
    assert_eq!(
        source("--key-file", None, "--key-ssm", Some("/p/k"), Some(helper)).unwrap(),
        Some(SecretSource::Ssm(SsmRef {
            helper: helper.to_owned(),
            name: "/p/k".to_owned(),
        }))
    );
    assert_eq!(
        source("--key-file", None, "--key-ssm", None, None).unwrap(),
        None
    );
    let e = source(
        "--credentials",
        Some("/c"),
        "--credentials-ssm",
        Some("/p/c"),
        Some(helper),
    )
    .unwrap_err();
    assert!(e.contains("exactly one"), "{e}");
    let e = source("--token-file", None, "--token-ssm", Some("/p/t"), None).unwrap_err();
    assert!(e.contains("--token-ssm") && e.contains("ssm_helper"), "{e}");
    for bad in ["nvx1a_hunter2fake", "-x", "a b"] {
        let e = source(
            "--lock-token-file",
            None,
            "--lock-token-ssm",
            Some(bad),
            Some(helper),
        )
        .unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
    }
    assert!(is_ssm_flag("--token-ssm") && is_ssm_flag("--credentials-ssm"));
    assert!(!is_ssm_flag("--token-file") && !is_ssm_flag("ssm"));
}
