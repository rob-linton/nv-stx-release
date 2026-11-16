//! `login` and `logout` (WP-D1-14 task 2) against the real `mgmt` chain of `remote::tests::card`, served by a rustls
//! thread built here, through the whole profile path (`profile::parse`, `profile::run`) with an injected XDG
//! environment. Every token and password here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::fs::{Metadata, Permissions};
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::Receiver;
use std::time::Duration;

use nv_stx_mgmt_api::auth::{LoginRequest, SessionView};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;
use crate::remote::tests::card;
use crate::remote::{Command, parse_argv, process_owns};

const ACCESS: &str = "nvx1a_accessfake";
const PASSWORD: &str = "pw-fake-not-a-secret";
const SESSION: &str = r#"{"session_id":"cr_00000000000000000000000003","principal":{"principal_id":"pr_00000000000000000000000002","login":"admin"},"issuer":"nv-stx-node:nd_00000000000000000000000001","audience":"nv-stx-node:nd_00000000000000000000000001","mechanism":"local","assurance":["password"],"created_at":"2026-11-08T00:00:00.000Z","access_expires_at":"2026-11-08T00:15:00.000Z","refresh_expires_at":"2026-11-08T08:00:00.000Z","policy_generation":1,"restricted_host_maintenance":false}"#;
const UNAUTHENTICATED: &str = "{\"type\":\"urn:nv-stx:problem:unauthenticated\",\"title\":\"Unauthenticated\",\"status\":401,\
\"code\":\"unauthenticated\",\"detail_code\":\"AUZ_LOGIN_FAILED\",\"detail\":\"The login failed.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
const INTERNAL: &str = "{\"type\":\"urn:nv-stx:problem:internal\",\"title\":\"Internal\",\"status\":500,\
\"code\":\"internal\",\"detail\":\"Internal error.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A 201 `LoginResponse` whose access token is `access`.
fn login_ok(access: &str) -> String {
    format!(
        r#"{{"access_token":"{access}","refresh_token":"nvx1r_refreshfake","session":{SESSION}}}"#
    )
}

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh 0700 directory.
fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-login-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, Permissions::from_mode(0o700)).unwrap();
    d
}

fn file(p: &Path, bytes: &[u8], mode: u32) -> PathBuf {
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    p.to_path_buf()
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

/// The entries of `dir`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|r| {
            r.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// One answer of the double.
enum Answer {
    /// `(status, body)`.
    Reply(u16, String),
    /// The request is read, then the connection closes with no response.
    Lost,
    /// As `Reply`, after running the hook (the request is read; the answer not yet sent).
    ReplyAfter(u16, String, Box<dyn FnOnce() + Send>),
}

/// Serves one connection per answer, in order; each request's head and body are sent on the channel.
fn serve(cfg: Arc<ServerConfig>, answers: Vec<Answer>) -> (u16, Receiver<(String, Vec<u8>)>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for answer in answers {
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
            let head = String::from_utf8(head).unwrap();
            let len = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|n| n.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            tls.read_exact(&mut body).unwrap();
            let _ = tx.send((head, body));
            let answer = match answer {
                Answer::ReplyAfter(status, body, hook) => {
                    hook();
                    Answer::Reply(status, body)
                }
                a => a,
            };
            if let Answer::Reply(status, body) = answer {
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
            }
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (port, rx)
}

/// The next request the double saw.
fn next(rx: &Receiver<(String, Vec<u8>)>) -> (String, Vec<u8>) {
    rx.recv_timeout(Duration::from_secs(10)).unwrap()
}

/// A listener nobody serves, non-blocking: after a refused run, `accept` must find no connection.
fn silent() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

fn no_connection(l: &TcpListener) {
    assert_eq!(
        l.accept().map(|_| ()).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "the double saw a connection"
    );
}

/// `<d>/config/nv-stxctl/config.toml` with the default node profile `lab` on `port` under `ca`.
fn profile(d: &Path, port: u16, ca: &Path) {
    let dir = d.join("config/nv-stxctl");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "version = 1\ndefault_profile = \"lab\"\n\n[profiles.lab]\nauthority = \"node\"\nendpoint = \
             \"https://127.0.0.1:{port}\"\nca_file = \"{}\"\n",
            ca.display()
        ),
    )
    .unwrap();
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

/// The profile's token file, `<d>/state/nv-stxctl/lab.token`.
fn token_of(d: &Path) -> PathBuf {
    crate::profile::token_path(&xdg(d), "lab").unwrap()
}

/// What `main` does outside the local verbs, the owner checked by `owned`: (exit, stdout, stderr). These tests pin the
/// human output, so an argv without `--output` is run with `--output table` given explicitly (S2.19 slice 2: `agent` is
/// the default, and `main`'s envelope is tested in `crate::agent`).
fn cli(argv: &[&str], d: &Path, owned: &OwnerCheck) -> (u8, String, String) {
    let mut argv = argv.to_vec();
    if !argv.contains(&"--output") {
        argv.splice(0..0, ["--output", "table"]);
    }
    let argv = argv.as_slice();
    let env = xdg(d);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = match crate::profile::parse(argv, &env) {
        Ok(i) => crate::profile::run(&i, owned, &mut out, &mut err),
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

/// A 0600 password file holding [`PASSWORD`] and a newline.
fn password_file(d: &Path) -> PathBuf {
    file(&d.join("pw"), format!("{PASSWORD}\n").as_bytes(), 0o600)
}

fn login_argv(pw: &Path) -> Vec<String> {
    ["login", "--username", "admin", "--password-file"]
        .iter()
        .map(|s| (*s).to_owned())
        .chain([pw.display().to_string()])
        .collect()
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// Neither token reaches an output.
fn no_token(out: &str, err: &str) {
    for t in ["accessfake", "refreshfake", "wrongfake", "oldfake"] {
        assert!(!out.contains(t), "stdout carries a token: {out}");
        assert!(!err.contains(t), "stderr carries a token: {err}");
    }
    assert!(!out.contains(PASSWORD) && !err.contains(PASSWORD));
}

/// Parse tests for both verbs. ALLOW: `login --username [--password-file]` and `logout` parse, the token file from
/// `--token-file`. DENY (usage, the value never echoed): no `--username`, `--password <v>`, `--password=<v>`,
/// `--password-file=<p>`, any `--name=<v>`, a token-shaped username or argument, an extra word, and `--username` or
/// `--password-file` on another verb.
#[test]
fn login_and_logout_parse() {
    let base = [
        "--endpoint",
        "https://127.0.0.1:7443",
        "--ca-file",
        "/c.pem",
    ];
    let with = |rest: &[&str]| {
        let mut v = base.to_vec();
        v.extend_from_slice(rest);
        parse_argv(&v)
    };
    let ok = with(&[
        "--token-file",
        "/t",
        "login",
        "--username",
        "admin",
        "--password-file",
        "/p",
    ])
    .unwrap();
    assert_eq!(
        ok.command,
        Command::Login {
            username: "admin".to_owned(),
            password: PasswordSource::File(PathBuf::from("/p")),
        }
    );
    assert_eq!(ok.token_file.as_deref(), Some(Path::new("/t")));
    assert_eq!(with(&["logout"]).unwrap().command, Command::Logout);
    // WP-D1-14 (15), S2.19 slice 2 (D2): --password-prompt parses to the terminal prompt; whether stdin is a terminal
    // is decided at run time, before any connection
    // (`login_off_a_terminal_without_a_password_file_is_refused_before_any_connection`)
    assert_eq!(
        with(&["login", "--username", "admin", "--password-prompt"])
            .unwrap()
            .command,
        Command::Login {
            username: "admin".to_owned(),
            password: PasswordSource::Prompt,
        }
    );
    // S2.19 slice 2 (D2): no source is a usage error naming the flags, never a prompt
    let e = with(&["login", "--username", "admin"]).unwrap_err();
    assert!(
        e.contains("--password-file") && e.contains("--password-prompt"),
        "{e}"
    );

    let secret = "hunter2fake";
    for bad in [
        vec!["login"],
        vec!["login", "--password-file", "/p"],
        vec!["login", "--username", "admin", "--password", secret],
        vec!["login", "--username", "admin", "--password=hunter2fake"],
        vec![
            "login",
            "--username",
            "admin",
            "--password-file=hunter2fake",
        ],
        vec!["login", "--username", "admin", "--pw=hunter2fake"],
        vec![
            "login",
            "--username",
            "nvx1a_hunter2fake",
            "--password-file",
            "/p",
        ],
        vec![
            "--token-file",
            "nvx1a_hunter2fake",
            "login",
            "--username",
            "a",
            "--password-file",
            "/p",
        ],
        vec!["--token-file", "nvx1a_hunter2fake", "logout"],
        vec!["logout", "nvx1a_hunter2fake"],
        vec![
            "login",
            "hunter2fake",
            "--username",
            "a",
            "--password-file",
            "/p",
        ],
        vec!["health", "show", "--username", "a"],
        vec!["logout", "--password-file", "/p"],
    ] {
        let e = with(&bad).unwrap_err();
        assert!(!e.contains(secret), "{bad:?} echoed the value: {e}");
        if bad
            .iter()
            .any(|a| *a == "--password" || a.starts_with("--password="))
        {
            assert!(e.contains("--password-file"), "{bad:?}: {e}");
        }
    }
    // the --password refusal names --password-file and the terminal prompt (echo off), which S2.19 slice 2 (D2) makes
    // the opt-in --password-prompt, and the operator host's --password-ssm
    let e = with(&["login", "--username", "a", "--password", secret]).unwrap_err();
    assert!(
        e.contains("--password-file <path>")
            && e.contains("--password-prompt to type it on a terminal with echo off")
            && e.contains("--password-ssm"),
        "{e}"
    );
}

/// The body `run_login` sends decodes as SEAM-17 §3.10.2 `LoginRequest` (`deny_unknown_fields`).
#[test]
fn the_login_body_is_a_login_request() {
    let body = serde_json::to_vec(&LoginBody {
        mechanism: MECHANISM_LOCAL,
        username: "admin",
        password: "p\"w",
    })
    .unwrap();
    let r: LoginRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (
            r.mechanism.as_str(),
            r.username.as_str(),
            r.password.expose()
        ),
        ("local", "admin", "p\"w")
    );
}

/// ALLOW (authn): login against a 201 writes `<state>/nv-stxctl/lab.token`, mode 0600, in a directory it created
/// 0700, holding exactly the access token and a newline; `load_token` reads it back unchanged. The request is `POST
/// /v1/auth/sessions` with `mechanism: local`, the username, the file's password without its newline and no
/// `Authorization`. Neither token reaches stdout or stderr; stdout is the session table. A following `health show`
/// with the same profile sends `Authorization: Bearer <access>`, and `logout` sends the same bearer on `DELETE
/// /v1/auth/sessions/current` and, on 204, removes the file and exits 0.
#[test]
fn login_writes_the_profile_token_and_the_next_verbs_send_it() {
    let d = tmp("allow");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve(
        cfg,
        vec![
            Answer::Reply(201, login_ok(ACCESS)),
            Answer::Reply(200, r#"{"status":"pass"}"#.to_owned()),
            Answer::Reply(204, String::new()),
        ],
    );
    profile(&d, port, &ca);
    let pw = password_file(&d);
    let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    no_token(&out, &err);
    let tok = token_of(&d);
    assert!(
        err.contains(&format!("logged in; token written to {}", tok.display())),
        "{err}"
    );
    assert!(
        out.contains("SESSION   cr_00000000000000000000000003")
            && out.contains("EXPIRES   2026-11-08T00:15:00.000Z")
            && out.contains("AUDIENCE  nv-stx-node:nd_00000000000000000000000001"),
        "{out}"
    );
    assert_eq!(
        std::fs::read(&tok).unwrap(),
        format!("{ACCESS}\n").as_bytes()
    );
    assert_eq!(mode(&tok), 0o600);
    assert_eq!(mode(tok.parent().unwrap()), 0o700);
    assert_eq!(mode(&d.join("state")), 0o700);
    assert_eq!(
        entries(tok.parent().unwrap()),
        ["lab.token"],
        "no temporary file is left"
    );
    assert_eq!(load_token(&tok, &process_owns).unwrap(), ACCESS);

    let (head, body) = next(&rx);
    assert!(
        head.starts_with("POST /v1/auth/sessions HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("authorization"),
        "{head}"
    );
    assert!(
        head.contains("\r\nContent-Type: application/json\r\n"),
        "{head}"
    );
    let sent: LoginRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (
            sent.mechanism.as_str(),
            sent.username.as_str(),
            sent.password.expose()
        ),
        ("local", "admin", PASSWORD)
    );

    let (code, _out, err) = cli(&["health", "show"], &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    let (head, _) = next(&rx);
    assert!(head.starts_with("GET /v1/health HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {ACCESS}\r\n")),
        "{head}"
    );

    let (code, out, err) = cli(&["logout"], &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    no_token(&out, &err);
    let (head, _) = next(&rx);
    assert!(
        head.starts_with("DELETE /v1/auth/sessions/current HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nAuthorization: Bearer {ACCESS}\r\n")),
        "{head}"
    );
    assert!(!tok.exists(), "logout removes the token file");
    assert!(err.contains("logged out; session ended"), "{err}");
    let _ = std::fs::remove_dir_all(d);
}

/// ALLOW: `--output json` prints the `session` object (the very `SessionView`) and no token; `--token-file` names the
/// destination when there is no profile, and an existing token there is replaced whole.
#[test]
fn login_output_json_is_the_session_without_its_tokens() {
    let d = tmp("json");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve(cfg, vec![Answer::Reply(200, login_ok(ACCESS))]);
    let pw = password_file(&d);
    let tok = file(&d.join("my.token"), b"nvx1a_oldfake\n", 0o600);
    let endpoint = format!("https://127.0.0.1:{port}");
    let mut argv: Vec<String> = [
        "--endpoint",
        &endpoint,
        "--ca-file",
        &ca.display().to_string(),
        "--token-file",
        &tok.display().to_string(),
        "--output",
        "json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    argv.extend(login_argv(&pw));
    let (code, out, err) = cli(&strs(&argv), &d, &process_owns);
    assert_eq!(code, 0, "{err}");
    no_token(&out, &err);
    let shown: SessionView = serde_json::from_str(&out).unwrap();
    assert_eq!(shown, serde_json::from_str::<SessionView>(SESSION).unwrap());
    assert_eq!(
        std::fs::read(&tok).unwrap(),
        format!("{ACCESS}\n").as_bytes()
    );
    assert_eq!(mode(&tok), 0o600);
    let _ = next(&rx);
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): a 401 problem exits 3 (`unauthenticated`) and writes no file; with a token already there, the file
/// is byte-unchanged and no temporary file is left.
#[test]
fn a_refused_login_writes_nothing_and_keeps_an_existing_token() {
    let d = tmp("401");
    let (cfg, ca) = card(&d);
    let (port, _rx) = serve(
        cfg,
        vec![
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
        ],
    );
    profile(&d, port, &ca);
    let pw = password_file(&d);
    let tok = token_of(&d);

    let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, 3, "{err}");
    assert!(
        out.contains("AUZ_LOGIN_FAILED") && err.contains("HTTP 401"),
        "{out}{err}"
    );
    assert!(!tok.exists(), "a refused login writes no token");

    let dir = tok.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    file(&tok, b"nvx1a_oldfake\n", 0o600);
    let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, 3, "{err}");
    no_token(&out, &err);
    assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_oldfake\n");
    assert_eq!(entries(&dir), ["lab.token"]);
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): a 2xx whose access token does not start `nvx1a_`, or that is no `LoginResponse`, exits 1 and writes
/// nothing (an existing token unchanged, no temporary file); neither token is printed.
#[test]
fn a_wrong_prefix_or_malformed_answer_writes_nothing() {
    let d = tmp("prefix");
    let (cfg, ca) = card(&d);
    let (port, _rx) = serve(
        cfg,
        vec![
            Answer::Reply(201, login_ok("nvx1r_wrongfake")),
            Answer::Reply(201, login_ok("nvx1a_")),
            Answer::Reply(201, r#"{"access_token":"nvx1a_accessfake"}"#.to_owned()),
            Answer::Reply(201, login_ok("nvx1a_wrongfake\\r\\nX: 1")),
        ],
    );
    profile(&d, port, &ca);
    let pw = password_file(&d);
    let tok = token_of(&d);
    let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, EXIT_INTERNAL, "{err}");
    no_token(&out, &err);
    assert!(!tok.exists());
    file(&tok, b"nvx1a_oldfake\n", 0o600);
    for _ in 0..3 {
        let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
        assert_eq!(code, EXIT_INTERNAL, "{err}");
        no_token(&out, &err);
        assert!(out.is_empty(), "{out}");
        assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_oldfake\n");
        assert_eq!(entries(tok.parent().unwrap()), ["lab.token"]);
    }
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): a password file that others can read (0644, 0640), owned by another uid (the owner-check seam), a
/// symlink, empty or only a newline, over 4 KiB, not UTF-8, a directory or absent is refused with exit 2 before any
/// connection (the listener has nothing to accept), writes no token and never echoes the file's content.
#[test]
fn a_bad_password_file_is_refused_before_any_connection() {
    let d = tmp("pwfile");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let good = password_file(&d);
    let link = d.join("pw-link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let big = vec![b'a'; 4097];
    let another_uid: &OwnerCheck = &|m: &Metadata| !m.is_file();
    let cases: Vec<(PathBuf, &OwnerCheck)> = vec![
        (
            file(&d.join("wide"), PASSWORD.as_bytes(), 0o644),
            &process_owns,
        ),
        (
            file(&d.join("group"), PASSWORD.as_bytes(), 0o640),
            &process_owns,
        ),
        (good.clone(), another_uid),
        (link, &process_owns),
        (file(&d.join("empty"), b"", 0o600), &process_owns),
        (file(&d.join("newline"), b"\n", 0o600), &process_owns),
        (file(&d.join("big"), &big, 0o600), &process_owns),
        (file(&d.join("latin1"), b"pw\xff", 0o600), &process_owns),
        (d.clone(), &process_owns),
        (d.join("absent"), &process_owns),
    ];
    for (pw, owned) in cases {
        let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, owned);
        assert_eq!(code, EXIT_USAGE, "{pw:?}: {err}");
        assert!(out.is_empty(), "{pw:?}");
        no_token(&out, &err);
        no_connection(&l);
        assert!(!token_of(&d).exists(), "{pw:?}");
    }
    // ALLOW control on the same fixture: 4096 bytes is the bound, and the good file passes the reader
    assert_eq!(
        read_password(&file(&d.join("max"), &big[..4096], 0o600), &process_owns)
            .unwrap()
            .0
            .len(),
        4096
    );
    assert_eq!(
        read_password(&good, &process_owns).unwrap().0,
        PASSWORD.as_bytes()
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (amendment 7): a symlinked password file is refused before connecting, zero requests.
#[test]
fn a_symlinked_password_file_is_refused_before_connecting() {
    let d = tmp("pwlink");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let link = d.join("pw-link");
    std::os::unix::fs::symlink(password_file(&d), &link).unwrap();
    let (code, _out, err) = cli(&strs(&login_argv(&link)), &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("symbolic link"), "{err}");
    no_connection(&l);
    let _ = std::fs::remove_dir_all(d);
}

/// `run_login` as `run_with` calls it for `login --username admin --password-prompt` (S2.19 slice 2: the prompt is
/// opt-in) under the profile in `d`, with `terminal` in the place of stdin: (exit, stdout, stderr).
fn login_on(d: &Path, terminal: BorrowedFd<'_>) -> (u8, String, String) {
    let crate::profile::Invocation::Remote(r) = crate::profile::parse(
        &["login", "--username", "admin", "--password-prompt"],
        &xdg(d),
    )
    .unwrap() else {
        panic!("login is a remote invocation");
    };
    let Command::Login { username, password } = &r.command else {
        panic!("login parses to Command::Login");
    };
    assert_eq!(password, &PasswordSource::Prompt);
    let pin = crate::remote::load_pin(&r).unwrap();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_login(
        &NodeWire { r: &r, pin },
        username,
        password,
        terminal,
        &process_owns,
        &mut out,
        &mut err,
    );
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// DENY (authn, per SEAM-17 §3.24.1): `login --username` with no `--password-file` whose stdin is not a terminal (a
/// pipe holding a password line, /dev/null) exits 2 with "stdin is not a terminal" before any connection (the listener
/// has nothing to accept), prompts nothing, writes no token and reads nothing from the pipe.
#[test]
fn login_off_a_terminal_without_a_password_file_is_refused_before_any_connection() {
    let d = tmp("notty");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let line = format!("{PASSWORD}\n");
    let (mut pipe, mut w) = std::io::pipe().unwrap();
    w.write_all(line.as_bytes()).unwrap();
    drop(w);
    let null = File::open("/dev/null").unwrap();
    for fd in [pipe.as_fd(), null.as_fd()] {
        let (code, out, err) = login_on(&d, fd);
        assert_eq!(code, EXIT_USAGE, "{err}");
        assert!(err.contains("stdin is not a terminal"), "{err}");
        assert!(!err.contains(prompt::PROMPT), "{err}");
        assert!(out.is_empty(), "{out}");
        no_token(&out, &err);
        no_connection(&l);
        assert!(!token_of(&d).exists());
    }
    let mut rest = Vec::new();
    pipe.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, line.as_bytes(), "nothing was read from stdin");
    let _ = std::fs::remove_dir_all(d);
}

/// ALLOW (authn): the same `login --username` on a real pty (rustix `pty`) logs in with the line typed on the master:
/// it is the password the node receives, the token is written, stderr starts with the prompt, and neither the password
/// nor a token reaches an output. The line is typed before the prompt turns echo off, so this test checks no echo;
/// `prompt::tests` does.
#[test]
fn login_on_a_terminal_sends_the_typed_password() {
    let d = tmp("tty");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve(cfg, vec![Answer::Reply(201, login_ok(ACCESS))]);
    profile(&d, port, &ca);
    let (master, slave) = prompt::tests::pty();
    prompt::tests::write_all(master.as_fd(), format!("{PASSWORD}\n").as_bytes());
    let (code, out, err) = login_on(&d, slave.as_fd());
    assert_eq!(code, 0, "{err}");
    assert!(err.starts_with(prompt::PROMPT), "{err}");
    no_token(&out, &err);
    assert_eq!(
        std::fs::read(token_of(&d)).unwrap(),
        format!("{ACCESS}\n").as_bytes()
    );
    let (head, body) = next(&rx);
    assert!(
        head.starts_with("POST /v1/auth/sessions HTTP/1.1\r\n"),
        "{head}"
    );
    let sent: LoginRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (sent.username.as_str(), sent.password.expose()),
        ("admin", PASSWORD)
    );
    let _ = std::fs::remove_dir_all(d);
}

/// The per-architecture `O_NOFOLLOW` is the kernel's: opening a symlink with it fails `ELOOP` (40 on x86_64 and
/// aarch64), while the regular file it names opens; [`read_password`] refuses the link.
#[test]
fn the_password_file_open_refuses_a_symlink_itself() {
    let d = tmp("nofollow");
    let good = password_file(&d);
    let link = d.join("link");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    let open = |p: &Path| {
        OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(p)
    };
    assert_eq!(open(&link).unwrap_err().raw_os_error(), Some(40));
    assert!(open(&good).is_ok());
    assert!(read_password(&link, &process_owns).is_err());
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (authn): a group-writable state directory, a symlinked token directory, a token directory owned by another uid
/// (the owner-check seam) and a token file that is a symlink are refused with exit 2 before any connection, with no
/// token written anywhere. ALLOW control: the same profile with a 0700 directory of the caller's logs in (the first
/// test).
#[test]
fn a_bad_token_directory_or_destination_is_refused_before_any_connection() {
    let d = tmp("dir");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let pw = password_file(&d);
    let tok = token_of(&d);
    let dir = tok.parent().unwrap().to_path_buf();

    // group-writable
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o770)).unwrap();
    let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("group- or other-writable"), "{err}");
    no_connection(&l);
    assert!(entries(&dir).is_empty());

    // owned by another uid (the seam answers "not the caller's" for directories only)
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
    let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &|m: &Metadata| !m.is_dir());
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("not owned by the caller"), "{err}");
    no_connection(&l);
    assert!(entries(&dir).is_empty());

    // the token file a symlink
    let target = file(&d.join("target"), b"keep\n", 0o600);
    std::os::unix::fs::symlink(&target, &tok).unwrap();
    let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    no_connection(&l);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep\n");
    std::fs::remove_file(&tok).unwrap();

    // the token directory a symlink to a good directory
    std::fs::remove_dir(&dir).unwrap();
    let elsewhere = d.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
    let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("symbolic link"), "{err}");
    no_connection(&l);
    assert!(
        entries(&elsewhere).is_empty(),
        "no token written through the link"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (amendment 2, pilot review H1): an existing token file that is group- or other-writable, or owned by another
/// uid (the owner-check seam answering "not the caller's" for that file only), is refused with exit 2 before any
/// connection, and is left byte-for-byte as it was (never renamed over).
#[test]
fn a_loose_or_foreign_existing_token_file_is_refused_before_any_connection() {
    let d = tmp("tokfile");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let pw = password_file(&d);
    let tok = token_of(&d);
    let dir = tok.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

    for loose in [0o666, 0o620, 0o602] {
        file(&tok, b"nvx1a_oldfake\n", loose);
        let ino = std::fs::metadata(&tok).unwrap().ino();
        let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
        assert_eq!(code, EXIT_USAGE, "{loose:o}: {err}");
        assert!(err.contains("group- or other-writable"), "{err}");
        no_connection(&l);
        assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_oldfake\n");
        assert_eq!(
            std::fs::metadata(&tok).unwrap().ino(),
            ino,
            "never renamed over"
        );
        std::fs::remove_file(&tok).unwrap();
    }

    file(&tok, b"nvx1a_oldfake\n", 0o600);
    let ino = std::fs::metadata(&tok).unwrap().ino();
    let foreign = move |m: &Metadata| m.ino() != ino;
    let (code, _out, err) = cli(&strs(&login_argv(&pw)), &d, &foreign);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("not owned by the caller"), "{err}");
    no_connection(&l);
    assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_oldfake\n");
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (amendment 4, pilot review H2): a token file `load_token` refuses (mode 0644, or a symlink) is still removed
/// by `logout`, with nothing sent: exit 2, no connection, and stderr says the session may still be live. A symlink is
/// removed itself; its target is untouched.
#[test]
fn logout_removes_a_refused_token_file_without_sending() {
    let d = tmp("logoutbad");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    profile(&d, port, &ca);
    let tok = token_of(&d);
    let dir = tok.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();

    file(&tok, format!("{ACCESS}\n").as_bytes(), 0o644);
    let (code, out, err) = cli(&["logout"], &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("may still be live"), "{err}");
    no_token(&out, &err);
    no_connection(&l);
    assert!(!tok.exists(), "the loose token file is removed");

    let target = file(&d.join("target"), format!("{ACCESS}\n").as_bytes(), 0o600);
    std::os::unix::fs::symlink(&target, &tok).unwrap();
    let (code, _out, err) = cli(&["logout"], &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    no_connection(&l);
    assert!(
        std::fs::symlink_metadata(&tok).is_err(),
        "the link is removed"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        format!("{ACCESS}\n").as_bytes(),
        "its target is untouched"
    );
    let _ = std::fs::remove_dir_all(d);
}

/// XO follow-up on #1500 (review L3): the token directory turns group-writable between the login request and its 201,
/// so the re-check before the write refuses it. The CLI then ends that session with a DELETE carrying the new token:
/// a 204 says it ended, a 500 says it stays live. Both exit 1, and neither leaves a token file.
#[test]
fn an_unwritable_token_after_a_201_ends_the_session() {
    let d = tmp("orphan");
    let (cfg, ca) = card(&d);
    let pw = password_file(&d);
    let tok = token_of(&d);
    let dir = tok.parent().unwrap().to_path_buf();
    for (delete, says) in [
        (
            Answer::Reply(204, String::new()),
            "the session was ended again",
        ),
        (
            Answer::Reply(500, INTERNAL.to_owned()),
            "stays live until it expires",
        ),
    ] {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        let loosen = dir.clone();
        let (port, rx) = serve(
            Arc::clone(&cfg),
            vec![
                Answer::ReplyAfter(
                    201,
                    login_ok(ACCESS),
                    Box::new(move || {
                        std::fs::set_permissions(&loosen, Permissions::from_mode(0o770)).unwrap();
                    }),
                ),
                delete,
            ],
        );
        profile(&d, port, &ca);
        let (code, out, err) = cli(&strs(&login_argv(&pw)), &d, &process_owns);
        assert_eq!(code, EXIT_INTERNAL, "{err}");
        assert!(err.contains(says), "{err}");
        no_token(&out, &err);
        assert!(!tok.exists(), "no token written");
        assert!(entries(&dir).is_empty(), "no temporary file left");
        let (login, _) = next(&rx);
        assert!(login.starts_with("POST "), "{login}");
        let (head, _) = next(&rx);
        assert!(
            head.starts_with("DELETE /v1/auth/sessions/current HTTP/1.1\r\n")
                && head.contains(&format!("\r\nAuthorization: Bearer {ACCESS}\r\n")),
            "{head}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    let _ = std::fs::remove_dir_all(d);
}

/// `install_token`: an existing token is replaced only by the rename of a complete 0600 file, and a failed rename
/// leaves no temporary file behind.
#[test]
fn install_token_is_atomic_and_cleans_up_after_a_failure() {
    let d = tmp("install");
    let tok = file(&d.join("a.token"), b"nvx1a_oldfake\n", 0o644);
    let ino = std::fs::metadata(&tok).unwrap().ino();
    install_token(&tok, b"nvx1a_accessfake\n").unwrap();
    assert_eq!(std::fs::read(&tok).unwrap(), b"nvx1a_accessfake\n");
    assert_eq!(mode(&tok), 0o600);
    assert_ne!(
        std::fs::metadata(&tok).unwrap().ino(),
        ino,
        "a new file, renamed in"
    );
    assert_eq!(entries(&d), ["a.token"]);

    // DENY: the destination is a non-empty directory, so the rename fails; the temporary file is removed
    let busy = d.join("busy.token");
    std::fs::create_dir(&busy).unwrap();
    std::fs::write(busy.join("x"), b"x").unwrap();
    assert!(install_token(&busy, b"nvx1a_accessfake\n").is_err());
    assert_eq!(entries(&d), ["a.token", "busy.token"]);
    let _ = std::fs::remove_dir_all(d);
}

/// `logout` (amendment 4): the token file is removed whatever the answer, and the DELETE carries the bearer. 204 and
/// 200 exit 0 (ended), 401 exits 0 (already gone), a 500 problem exits by its problem (non-zero) and a lost answer 12,
/// each saying the session may still be live; no connection is 13 with the file removed too. Without a token file the
/// verb is a usage error before any connection.
#[test]
fn logout_removes_the_token_whatever_the_answer() {
    let d = tmp("logout");
    let (cfg, ca) = card(&d);
    let cases = [
        (Answer::Reply(204, String::new()), 0, "session ended"),
        (Answer::Reply(200, "{}".to_owned()), 0, "session ended"),
        (
            Answer::Reply(401, UNAUTHENTICATED.to_owned()),
            0,
            "already gone",
        ),
        (
            Answer::Reply(500, INTERNAL.to_owned()),
            problem_exit(INTERNAL.as_bytes()),
            "may still be live",
        ),
        (Answer::Lost, 12, "may still be live"),
    ];
    let tok = token_of(&d);
    for (answer, want, says) in cases {
        let (port, rx) = serve(Arc::clone(&cfg), vec![answer]);
        profile(&d, port, &ca);
        std::fs::create_dir_all(tok.parent().unwrap()).unwrap();
        std::fs::set_permissions(tok.parent().unwrap(), Permissions::from_mode(0o700)).unwrap();
        file(&tok, format!("{ACCESS}\n").as_bytes(), 0o600);
        let (code, out, err) = cli(&["logout"], &d, &process_owns);
        assert_eq!(code, want, "{says}: {err}");
        assert!(err.contains(says), "{err}");
        no_token(&out, &err);
        assert!(!tok.exists(), "{says}: the token file is removed");
        let (head, _) = next(&rx);
        assert!(
            head.starts_with("DELETE /v1/auth/sessions/current HTTP/1.1\r\n")
                && head.contains(&format!("\r\nAuthorization: Bearer {ACCESS}\r\n")),
            "{head}"
        );
    }
    assert_ne!(problem_exit(INTERNAL.as_bytes()), 0);

    // no connection at all: 13, and the file still goes
    let (l, port) = silent();
    drop(l);
    profile(&d, port, &ca);
    file(&tok, format!("{ACCESS}\n").as_bytes(), 0o600);
    let (code, _out, err) = cli(&["logout"], &d, &process_owns);
    assert_eq!(code, 13, "{err}");
    assert!(!tok.exists());

    // no token file: usage before any connection
    let (l, port) = silent();
    let (code, _out, err) = cli(
        &[
            "--endpoint",
            &format!("https://127.0.0.1:{port}"),
            "--ca-file",
            &ca.display().to_string(),
            "logout",
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, EXIT_USAGE, "{err}");
    no_connection(&l);
    let _ = std::fs::remove_dir_all(d);
}

/// An executable `<d>/ssm-helper.sh` standing in for the operator host's `ssm-secrets.py`: it answers `get <name> --out
/// -` for the one parameter `/nottracked/lab/admin-password` with [`PASSWORD`] on stdout, writes its argv to
/// `<d>/helper.argv`, and fails for anything else.
fn ssm_helper(d: &Path) -> PathBuf {
    let argv = d.join("helper.argv");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n\
         if [ \"$1\" = get ] && [ \"$2\" = /nottracked/lab/admin-password ] && [ \"$3\" = --out ] && [ \"$4\" = - ]; \
         then printf '%s\\n' '{PASSWORD}'; exit 0; fi\nexit 3\n",
        argv.display()
    );
    file(&d.join("ssm-helper.sh"), script.as_bytes(), 0o700)
}

/// `<d>/config/nv-stxctl/config.toml` as [`profile`], plus `ssm_helper` (S2.19 slice 2).
fn profile_with_helper(d: &Path, port: u16, ca: &Path, helper: &Path) {
    profile(d, port, ca);
    let p = d.join("config/nv-stxctl/config.toml");
    let mut text = std::fs::read_to_string(&p).unwrap();
    text.push_str(&format!("ssm_helper = \"{}\"\n", helper.display()));
    std::fs::write(p, text).unwrap();
}

/// ALLOW (S2.19 slice 2, D3): `login --password-ssm <name>` under a profile with `ssm_helper` runs the helper as `get
/// <name> --out -` and sends the value it printed as the password; the value is never on the helper's argv, and no
/// output carries it or a token.
#[test]
fn login_with_password_ssm_sends_the_helpers_value() {
    let d = tmp("ssm-ok");
    let (cfg, ca) = card(&d);
    let (port, rx) = serve(cfg, vec![Answer::Reply(201, login_ok(ACCESS))]);
    let helper = ssm_helper(&d);
    profile_with_helper(&d, port, &ca, &helper);
    let (code, out, err) = cli(
        &[
            "login",
            "--username",
            "admin",
            "--password-ssm",
            "/nottracked/lab/admin-password",
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, 0, "{err}");
    no_token(&out, &err);
    let (_, body) = next(&rx);
    let sent: LoginRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(sent.password.expose(), PASSWORD);
    let argv = std::fs::read_to_string(d.join("helper.argv")).unwrap();
    assert_eq!(argv, "get\n/nottracked/lab/admin-password\n--out\n-\n");
    assert!(token_of(&d).exists());
    let _ = std::fs::remove_dir_all(d);
}

/// DENY (S2.19 slice 2, D3): `--password-ssm` with no `ssm_helper` in the profile (a card-side profile, or no profile)
/// is exit 2 before any connection; a helper that fails is exit 2 before any connection, the message naming the
/// parameter only; and a token-shaped name is refused without being echoed.
#[test]
fn password_ssm_without_a_helper_or_with_a_failing_one_sends_nothing() {
    let d = tmp("ssm-deny");
    let (_cfg, ca) = card(&d);
    let (l, port) = silent();
    // no helper in the profile
    profile(&d, port, &ca);
    let argv = [
        "login",
        "--username",
        "admin",
        "--password-ssm",
        "/nottracked/lab/admin-password",
    ];
    let (code, _out, err) = cli(&argv, &d, &process_owns);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(
        err.contains("ssm_helper") && err.contains("refused on the card"),
        "{err}"
    );
    no_connection(&l);
    // a helper that fails for this parameter
    let helper = ssm_helper(&d);
    profile_with_helper(&d, port, &ca, &helper);
    let (code, out, err) = cli(
        &[
            "login",
            "--username",
            "admin",
            "--password-ssm",
            "/nottracked/lab/other",
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(err.contains("SSM parameter /nottracked/lab/other"), "{err}");
    no_token(&out, &err);
    no_connection(&l);
    // a token-shaped "name" is refused and never echoed
    let (code, _out, err) = cli(
        &[
            "login",
            "--username",
            "admin",
            "--password-ssm",
            "nvx1a_hunter2fake",
        ],
        &d,
        &process_owns,
    );
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(!err.contains("hunter2fake"), "{err}");
    no_connection(&l);
    assert!(!token_of(&d).exists());
    let _ = std::fs::remove_dir_all(d);
}

/// The secret-shape test that refuses token-looking arguments.
#[test]
fn looks_secret_matches_token_shapes_only() {
    for s in ["nvx1a_x", "nvx1r_abc", "nvx1c_0", "nvx1v_k"] {
        assert!(looks_secret(s), "{s}");
    }
    for s in ["nvx1a_", "admin", "nvx1A_x", "nvx2a_x", "/p", "nvx1_ax"] {
        assert!(!looks_secret(s), "{s}");
    }
}

#[path = "keypair_tests.rs"]
mod key_login;

#[path = "cluster_tests.rs"]
mod cluster;
