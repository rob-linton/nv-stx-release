//! `console administrators …` (WP-D1-14) through the console harness of [`super`]. ALLOW: a `console.admin`'s create
//! (201, the view printed, table and json) and set-role (200). DENY: the console's `AUZ_DENIED` for a read-only
//! administrator and `CON_LAST_ADMIN` exit by their problem kind; an unknown role, a malformed principal ID, a password
//! file at 0644 or behind a link, and every misplaced option are refused with nothing sent. The password never appears
//! on stdout, stderr, the request line or the path; only the request body carries it.

use std::io::Read as _;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::{DENIED, Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;
use rustls::{ServerConnection, StreamOwned};

const PR: &str = "pr_00000000000000000000000001";
/// A password with a space and a quote, so the body's JSON escaping is exercised.
const PASSWORD: &str = "c0rrect horse \"battery\" staple";
const CREATED: &str = r#"{"principal_id":"pr_00000000000000000000000001","login":"ops-2","role":"console.read-only","must_change":true}"#;
const PATCHED: &str =
    r#"{"principal_id":"pr_00000000000000000000000001","login":"ops-2","role":"console.admin"}"#;
const LAST_ADMIN: &str = "{\"type\":\"urn:nv-stx:problem:state_conflict\",\"title\":\"State conflict\",\"status\":409,\
\"code\":\"state_conflict\",\"detail_code\":\"CON_LAST_ADMIN\",\"detail\":\"The last console.admin cannot be demoted \
or removed.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"after_change\"},\"effect\":\"none\"}";

/// `<fixture>/<name>` holding `text`, at `mode`.
fn password_file(f: &Fixture, name: &str, text: &str, mode: u32) -> String {
    let p = f.d.join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_str().unwrap().to_owned()
}

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn create_verb(file: &str) -> Vec<&str> {
    vec![
        "console",
        "administrators",
        "create",
        "ops-2",
        "--role",
        "console.read-only",
        "--password-file",
        file,
    ]
}

/// Asserts the password is in none of `texts`.
fn never_shown(texts: &[&str]) {
    for t in texts {
        assert!(!t.contains(PASSWORD), "the password leaked: {t}");
        assert!(!t.contains("horse"), "part of the password leaked: {t}");
    }
}

/// ALLOW: a `console.admin`'s create posts `{login, password, role}` with the password from the 0600 file (one trailing
/// newline trimmed), and the 201 view is printed (table: the body and a newline; json: the body unchanged), exit 0.
/// The password is only in the request body.
#[test]
fn create_posts_the_login_role_and_the_files_password_and_prints_the_view() {
    let f = Fixture::new("admins-create");
    let file = password_file(&f, "pw", &format!("{PASSWORD}\n"), 0o600);
    for (json, printed) in [(false, format!("{CREATED}\n")), (true, CREATED.to_owned())] {
        let mut verb = create_verb(&file);
        if json {
            verb.extend(["--output", "json"]);
        }
        let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, printed);
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with("POST /v1/system/console-administrators HTTP/1.1\r\n"),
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
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"login": "ops-2", "password": PASSWORD, "role": "console.read-only"})
        );
        never_shown(&[&out, &err, &head]);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: a `console.admin`'s set-role patches exactly that principal with `{role}`, and the 200 view exits 0.
#[test]
fn set_role_patches_that_principal_with_the_role() {
    let f = Fixture::new("admins-set-role");
    let got = serve_script(&f.l, &f.cfg, vec![(200, PATCHED)]);
    let (code, out, err) = f.call(
        &f.pin,
        &["console", "administrators", "set-role", PR, "console.admin"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{PATCHED}\n"));
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "PATCH /v1/system/console-administrators/{PR} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(!head.contains("If-Match"), "{head}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"role": "console.admin"})
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the console refuses a read-only administrator's create and set-role (`AUZ_DENIED`, `permission_denied`):
/// exit 4, never 0, the problem printed, the password still unshown.
#[test]
fn a_read_only_administrators_writes_exit_by_auz_denied() {
    let f = Fixture::new("admins-denied");
    let file = password_file(&f, "pw", PASSWORD, 0o600);
    for verb in [
        create_verb(&file),
        vec!["console", "administrators", "set-role", PR, "console.admin"],
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 4, "{verb:?}: {err}");
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(out.contains("AUZ_DENIED"), "{out}");
        let (head, _) = sent(&got.recv().unwrap());
        never_shown(&[&out, &err, &head]);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: demoting the last `console.admin` is the console's `CON_LAST_ADMIN` (`state_conflict`): exit 6, never 0.
#[test]
fn demoting_the_last_admin_exits_by_con_last_admin() {
    let f = Fixture::new("admins-last");
    let got = serve_script(&f.l, &f.cfg, vec![(409, LAST_ADMIN)]);
    let (code, out, err) = f.call(
        &f.pin,
        &[
            "console",
            "administrators",
            "set-role",
            PR,
            "console.read-only",
        ],
    );
    assert_ne!(code, 0, "{err}");
    assert_eq!(code, 6, "{err}");
    assert!(err.contains("HTTP 409"), "{err}");
    assert!(out.contains("CON_LAST_ADMIN"), "{out}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// Serves one connection on `f.l` that reads the whole request, then closes without answering.
fn serve_no_answer(f: &Fixture) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = f.l.try_clone().unwrap();
    let cfg = std::sync::Arc::clone(&f.cfg);
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => got.push(b[0]),
                _ => break,
            }
        }
        let len = String::from_utf8_lossy(&got)
            .to_ascii_lowercase()
            .split("\r\n")
            .find_map(|h| h.strip_prefix("content-length: ").map(str::to_owned))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        let mut rest = vec![0u8; len];
        if len > 0 && tls.read_exact(&mut rest).is_ok() {
            got.extend_from_slice(&rest);
        }
        tls.conn.send_close_notify();
        let _ = std::io::Write::flush(&mut tls);
        let _ = tx.send(got);
    });
    rx
}

/// A write whose answer was lost may have changed the console: `outcome_unknown` (12), never 0 and never 13.
#[test]
fn a_lost_answer_to_an_administrator_write_is_outcome_unknown() {
    let f = Fixture::new("admins-lost");
    let file = password_file(&f, "pw", PASSWORD, 0o600);
    for verb in [
        create_verb(&file),
        vec!["console", "administrators", "set-role", PR, "console.admin"],
    ] {
        let got = serve_no_answer(&f);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 12, "{verb:?}: {err}");
        assert!(err.contains("no response"), "{err}");
        assert!(out.is_empty(), "{out}");
        assert!(!got.recv().unwrap().is_empty(), "the request was not sent");
        never_shown(&[&out, &err]);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: an unknown role, a malformed principal ID, a missing or misplaced option, a `--password` flag and a verb the
/// route does not serve (no list, no show) are usage errors with no connection made; no message echoes the password.
#[test]
fn administrator_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("admins-args");
    let file = password_file(&f, "pw", PASSWORD, 0o600);
    let bad: [Vec<&str>; 14] = [
        vec![
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "console.root",
            "--password-file",
            &file,
        ],
        vec![
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "Console.Admin",
            "--password-file",
            &file,
        ],
        vec![
            "console",
            "administrators",
            "create",
            "ops-2",
            "--password-file",
            &file,
        ],
        vec![
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "console.admin",
        ],
        vec![
            "console",
            "administrators",
            "create",
            "ops-2",
            "--role",
            "console.admin",
            "--password",
            PASSWORD,
        ],
        vec!["console", "administrators", "set-role", PR, "console.owner"],
        vec![
            "console",
            "administrators",
            "set-role",
            "pr_x",
            "console.admin",
        ],
        vec![
            "console",
            "administrators",
            "set-role",
            "../device-groups",
            "console.admin",
        ],
        vec![
            "console",
            "administrators",
            "set-role",
            "nd_00000000000000000000000001",
            "console.admin",
        ],
        vec![
            "console",
            "administrators",
            "set-role",
            PR,
            "console.admin",
            "--role",
            "console.admin",
        ],
        vec!["console", "devices", "list", "--password-file", &file],
        vec!["console", "devices", "list", "--role", "console.admin"],
        vec!["console", "administrators", "list"],
        vec!["console", "administrators", "show", PR],
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
        never_shown(&[&err]);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a password file at 0644, a link to a 0600 file, a missing file and an empty one are refused with nothing
/// sent; the message names the file, never its content. PRESERVE: the 0600 file itself is accepted (the ALLOW test).
#[test]
fn a_password_file_that_is_not_a_private_regular_file_sends_nothing() {
    let f = Fixture::new("admins-pwfile");
    let open = password_file(&f, "pw-open", PASSWORD, 0o644);
    let private = password_file(&f, "pw-private", PASSWORD, 0o600);
    let link = f.d.join("pw-link");
    symlink(&private, &link).unwrap();
    let link = link.to_str().unwrap().to_owned();
    let empty = password_file(&f, "pw-empty", "\n", 0o600);
    let missing = f.d.join("pw-missing").to_str().unwrap().to_owned();
    for (file, why) in [
        (&open, "must have mode 0600"),
        (&link, "is not a regular file"),
        (&empty, "holds no password"),
        (&missing, "cannot read"),
    ] {
        let (code, out, err) = f.call(&f.pin, &create_verb(file));
        assert_eq!(code, EXIT_USAGE, "{file}: {err}");
        assert!(err.contains(why) && err.contains("nothing sent"), "{err}");
        assert!(out.is_empty(), "{file}");
        assert!(no_connection(&f.l), "{file} connected");
        never_shown(&[&err]);
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
