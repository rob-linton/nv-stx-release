//! `console me show` and `console me login-credentials set` (S2.19 plan slice 14) through the console harness of
//! [`super`]: the request each sends (path, bearer, the change's JSON body with both passwords and nothing else), that
//! neither password ever reaches stdout or stderr, the console's refusals exiting by their problem, a lost change (12),
//! and every argument or file the CLI refuses before any connection. The real console's answers are
//! `tests/console_e2e.rs`'s.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::{DENIED, Fixture, LOGIN_FAILED, UNAUTHENTICATED, no_connection, serve_script};
use crate::console::me::{MAX_PASSWORD_FILE, change_body};
use crate::remote::EXIT_USAGE;

/// A current password with a quote, a backslash and a tab, so the body's JSON escaping is exercised.
const CURRENT: &str = "old \"pass\\word\"\tlong enough";
const NEW: &str = "a brand new passphrase, long";
const ME: &str = r#"{"principal_id":"pr_00000000000000000000000002","login":"root-admin","audience":"nv-stx-mgmt:console:cs_00000000000000000000000001","roles":["console.admin"]}"#;

/// A 0600 file `name` under `d` holding `text`.
fn secret(d: &Path, name: &str, text: &str) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, Permissions::from_mode(0o600)).unwrap();
    p
}

fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn set<'a>(cur: &'a str, new: &'a str) -> Vec<&'a str> {
    vec![
        "console",
        "me",
        "login-credentials",
        "set",
        "--current-password-file",
        cur,
        "--new-password-file",
        new,
    ]
}

fn clean(out: &str, err: &str) {
    for pw in [CURRENT, NEW, "old \\\"pass", "brand new"] {
        assert!(
            !out.contains(pw) && !err.contains(pw),
            "a password was printed: {out} {err}"
        );
    }
}

/// ALLOW: `me show` is one bearer GET of `/v1/me` and prints the view.
#[test]
fn me_show_gets_the_callers_own_view() {
    let f = Fixture::new("me-show");
    let got = serve_script(&f.l, &f.cfg, vec![(200, ME)]);
    let (code, out, err) = f.call(&f.pin, &["console", "me", "show"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{ME}\n"));
    let (head, body) = sent(&got.recv().unwrap());
    assert!(head.starts_with("GET /v1/me HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(body.is_empty(), "{body}");
    // DENY: the console's 401 (a dead session) exits 3
    let _got = serve_script(&f.l, &f.cfg, vec![(401, UNAUTHENTICATED)]);
    let (code, _, err) = f.call(&f.pin, &["console", "me", "show"]);
    assert_eq!(code, 3, "{err}");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: the change sends exactly `{current_password, new_password}` (one trailing newline stripped from each file,
/// the JSON escaped) with the bearer to `POST /v1/me/login-credentials`; a 204 exits 0 with nothing on stdout and the
/// re-login note on stderr; neither password is printed.
#[test]
fn login_credentials_set_sends_both_passwords_in_the_body_only() {
    let f = Fixture::new("me-cred-allow");
    let cur = secret(&f.d, "cur", &format!("{CURRENT}\n"));
    let new = secret(&f.d, "new", NEW);
    let got = serve_script(&f.l, &f.cfg, vec![(204, "")]);
    let (code, out, err) = f.call(&f.pin, &set(cur.to_str().unwrap(), new.to_str().unwrap()));
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("log in again"), "{err}");
    clean(&out, &err);
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/me/login-credentials HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(
        head.contains("\r\nContent-Type: application/json"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nContent-Length: {}", body.len())),
        "{head}"
    );
    assert!(!head.contains(NEW) && !head.contains("pass"), "{head}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"current_password": CURRENT, "new_password": NEW})
    );
    assert!(no_connection(&f.l), "a second request");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// The console decides: a wrong current password is its `AUZ_LOGIN_FAILED` (3), a read-only-style refusal its 403
/// (4), each with the problem on stdout and no password anywhere; a lost answer is `outcome_unknown` (12).
#[test]
fn login_credentials_set_exits_by_the_consoles_answer() {
    let f = Fixture::new("me-cred-deny");
    let cur = secret(&f.d, "cur", CURRENT);
    let new = secret(&f.d, "new", NEW);
    let argv = set(cur.to_str().unwrap(), new.to_str().unwrap());
    for (status, body, want) in [(401, LOGIN_FAILED, 3), (403, DENIED, 4)] {
        let _got = serve_script(&f.l, &f.cfg, vec![(status, body)]);
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, want, "{status}: {err}");
        assert_eq!(out, format!("{body}\n"));
        assert!(!err.contains("log in again"), "{err}");
        clean(&out, &err);
    }
    let _got = serve_script(&f.l, &f.cfg, vec![(0, "")]);
    let (code, out, err) = f.call(&f.pin, &argv);
    assert_eq!(code, 12, "{err}");
    clean(&out, &err);
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY before any connection (exit 2, nothing sent, no password echoed): a password on argv in any spelling, a
/// missing file flag, a group-readable, empty, oversized or missing file, the same password twice, the flags on another
/// verb, and a token-shaped argument.
#[test]
fn login_credentials_set_refuses_bad_sources_before_any_connection() {
    let f = Fixture::new("me-cred-local");
    let cur = secret(&f.d, "cur", CURRENT);
    let new = secret(&f.d, "new", NEW);
    let same = secret(&f.d, "same", &format!("{CURRENT}\n"));
    let empty = secret(&f.d, "empty", "\n");
    let big = secret(&f.d, "big", &"x".repeat(MAX_PASSWORD_FILE + 1));
    let loose = f.d.join("loose");
    std::fs::write(&loose, NEW).unwrap();
    std::fs::set_permissions(&loose, Permissions::from_mode(0o644)).unwrap();
    let (c, n) = (cur.to_str().unwrap(), new.to_str().unwrap());
    let missing = f.d.join("missing");
    let cases: Vec<Vec<&str>> = vec![
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--new-password",
            NEW,
        ],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password",
            CURRENT,
        ],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--password",
            NEW,
        ],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password-file=/tmp/x",
            "--new-password-file",
            n,
        ],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--current-password-file",
            c,
        ],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "--new-password-file",
            n,
        ],
        set(c, loose.to_str().unwrap()),
        set(c, empty.to_str().unwrap()),
        set(c, big.to_str().unwrap()),
        set(c, missing.to_str().unwrap()),
        set(c, same.to_str().unwrap()),
        vec!["console", "me", "show", "--new-password-file", n],
        vec!["console", "metrics", "--current-password-file", c],
        vec![
            "console",
            "me",
            "login-credentials",
            "set",
            "nvx1a_tokenshaped",
        ],
        vec!["console", "me"],
        vec!["console", "me", "login-credentials"],
    ];
    for argv in &cases {
        let (code, out, err) = f.call(&f.pin, argv);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(out.is_empty(), "{argv:?}: {out}");
        clean(&out, &err);
        assert!(!err.contains("tokenshaped"), "{err}");
        assert!(no_connection(&f.l), "{argv:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// The body buffer is sized for the worst-case escaping up front, so serialising never reallocates (no copy of a
/// password is left in freed memory), and its content is exactly the two members.
#[test]
fn the_change_body_never_reallocates() {
    for (cur, new) in [
        (CURRENT, NEW),
        (
            "\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}\u{7}\u{8}",
            "\"\"\"\"\\\\\\\\",
        ),
        ("ünïcödé pässwörd ✓✓✓", "x"),
    ] {
        let body = change_body(cur.as_bytes(), new.as_bytes()).unwrap();
        let cap = (cur.len() + new.len()) * 6 + 64;
        assert_eq!(body.capacity(), cap, "reallocated");
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"current_password": cur, "new_password": new})
        );
    }
}
