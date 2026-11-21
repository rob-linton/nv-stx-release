//! `console grants create|revoke` (WP-D1-14) through the console harness of [`super`] (an in-process `console-tls-v1`
//! server that records every byte it is sent).
//!
//! - ALLOW: create posts the fingerprints, actions and ttl, exits 0 on the 201, and the grant bytes are only in the new
//!   0600 `--out` file (never on stdout or stderr); revoke posts its reason to that grant's revoke route.
//! - DENY: a refused create (`AUZ_DENIED`) exits by its problem with no `--out` file left; an unknown grant's revoke is
//!   the concealed 404 (5); a 201 without usable grant bytes is never a success.
//! - Lost answers are 12 for both, and a lost create leaves no file.
//! - Every malformed argument, and every grant flag on another verb, is refused (2) with nothing sent and no file made.

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{DENIED, Fixture, fingerprint, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const EG: &str = "eg_00000000000000000000000001";
/// The signed grant's base64 text in the double's 201: it must reach `--out` and nothing else.
const GRANT_B64: &str = "0oRDoQEmoFhAZ3JhbnQtYnl0ZXMtdGhhdC1vbmx5LXRoZS1vdXQtZmlsZS1ob2xkcw==";
const CREATED: &str = r#"{"enrollment_grant_id":"eg_00000000000000000000000001","allowed_fingerprints":["nvfp1:0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000"],"delegated_actions":["observe"],"issued_by":"pr_00000000000000000000000001","issued_at":"2026-11-09T00:00:00.000Z","not_after":"2026-11-09T00:10:00.000Z","state":"active","consumed_by":null,"enrollment_grant":"0oRDoQEmoFhAZ3JhbnQtYnl0ZXMtdGhhdC1vbmx5LXRoZS1vdXQtZmlsZS1ob2xkcw=="}"#;
/// A 201 that lost its grant bytes.
const CREATED_NO_BYTES: &str =
    r#"{"enrollment_grant_id":"eg_00000000000000000000000001","state":"active"}"#;
const REVOKED: &str =
    r#"{"enrollment_grant_id":"eg_00000000000000000000000001","state":"revoked"}"#;
/// The console's concealed 404 (no `detail_code`, per SEAM-20's concealment rule).
const NOT_FOUND: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"Not found.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A second card fingerprint (canonical display form).
fn fingerprint2() -> String {
    format!("nvfp1:1000-{}", ["0000"; 12].join("-"))
}

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// Serves one connection on `l` that reads the whole request and closes without answering (a lost answer).
fn serve_no_answer(l: &TcpListener, cfg: &Arc<ServerConfig>) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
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
        tls.conn.send_close_notify();
        let _ = tls.flush();
        let _ = tx.send(got);
    });
    rx
}

/// ALLOW: create sends `{allowed_fingerprints, delegated_actions, ttl_s}` with the bearer; the 201's grant bytes are
/// exactly the `--out` file (base64 and one newline, mode 0600) and appear on neither stdout nor stderr, which prints
/// the view without them. Without `--actions` the seam's default set (groups 1-7, never `transfer`) is sent and named
/// on stderr.
#[test]
fn grants_create_writes_the_grant_only_to_a_new_0600_out_file() {
    let f = Fixture::new("gcreate");
    let (fp, fp2) = (fingerprint(), fingerprint2());
    let path = f.d.join("grant.b64");
    let p = path.to_str().unwrap();
    let verb = [
        "console",
        "grants",
        "create",
        "--fingerprint",
        &fp,
        "--fingerprint",
        &fp2,
        "--actions",
        "observe,transfer",
        "--ttl",
        "600",
        "--out",
        p,
    ];
    let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 0, "{err}");
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/system/enrollment-grants HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "allowed_fingerprints": [fp, fp2],
            "delegated_actions": ["observe", "transfer"],
            "ttl_s": 600,
        })
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{GRANT_B64}\n")
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "{mode:o}");
    assert!(
        !out.contains(GRANT_B64),
        "the grant bytes reached stdout: {out}"
    );
    assert!(
        !err.contains(GRANT_B64),
        "the grant bytes reached stderr: {err}"
    );
    assert!(!out.contains("\"enrollment_grant\""), "{out}");
    let mut view: serde_json::Value = serde_json::from_str(CREATED).unwrap();
    view.as_object_mut().unwrap().remove("enrollment_grant");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out).unwrap(),
        view
    );
    assert!(
        err.contains("delegating the actions: observe,transfer"),
        "{err}"
    );
    assert!(err.contains(p) && err.contains("0600"), "{err}");

    // the default actions: the seam's groups 1-7 (SEAM-23 §3.5.3), never `transfer`
    let path2 = f.d.join("grant2.b64");
    let p2 = path2.to_str().unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
    let (code, out, err) = f.call(
        &f.pin,
        &[
            "console",
            "grants",
            "create",
            "--fingerprint",
            &fp,
            "--ttl",
            "86400",
            "--out",
            p2,
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (_, body) = sent(&got.recv().unwrap());
    let defaults = [
        "observe",
        "packages",
        "installations",
        "core_upgrade",
        "node_config",
        "service_ops",
        "dev",
    ];
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({
            "allowed_fingerprints": [fp],
            "delegated_actions": defaults,
            "ttl_s": 86400,
        })
    );
    assert!(
        err.contains(&format!(
            "delegating the default actions: {}",
            defaults.join(",")
        )),
        "{err}"
    );
    assert_eq!(
        std::fs::read_to_string(&path2).unwrap(),
        format!("{GRANT_B64}\n")
    );
    assert!(!out.contains(GRANT_B64) && !err.contains(GRANT_B64));
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: revoke posts `{reason}` (the default when `--reason` is absent) to exactly
/// `/v1/system/enrollment-grants/eg_…/revoke` and exits 0 on the 200.
#[test]
fn grants_revoke_posts_the_reason_to_that_grants_revoke_route() {
    let f = Fixture::new("grevoke");
    for (verb, reason) in [
        (
            vec!["console", "grants", "revoke", EG, "--reason", "card lost"],
            "card lost",
        ),
        (
            vec!["console", "grants", "revoke", EG],
            "revoked with nv-stxctl",
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, REVOKED)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{REVOKED}\n"));
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "POST /v1/system/enrollment-grants/{EG}/revoke HTTP/1.1\r\n"
            )),
            "{head}"
        );
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "reason": reason })
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: the console's `AUZ_DENIED` (a restricted or must-change session) exits by its problem (4), never 0, and
/// leaves no `--out` file; a 201 without usable grant bytes exits 1 with no file and names the grant to revoke.
#[test]
fn a_refused_grant_create_exits_by_its_problem_and_leaves_no_out_file() {
    let f = Fixture::new("gdenied");
    let fp = fingerprint();
    let path = f.d.join("grant.b64");
    let p = path.to_str().unwrap();
    let verb = [
        "console",
        "grants",
        "create",
        "--fingerprint",
        &fp,
        "--ttl",
        "60",
        "--out",
        p,
    ];
    let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, out, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("HTTP 403"), "{err}");
    assert!(out.contains("AUZ_DENIED"), "{out}");
    let _ = got.recv().unwrap();
    assert!(!path.exists(), "a refused create left its --out file");

    let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED_NO_BYTES)]);
    let (code, _, err) = f.call(&f.pin, &verb);
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains(&format!("console grants revoke {EG}")),
        "{err}"
    );
    let _ = got.recv().unwrap();
    assert!(
        !path.exists(),
        "a create without grant bytes left its --out file"
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: revoking a grant the console does not know is its concealed 404: exit 5.
#[test]
fn revoking_an_unknown_grant_is_the_concealed_404() {
    let f = Fixture::new("gunknown");
    let got = serve_script(&f.l, &f.cfg, vec![(404, NOT_FOUND)]);
    let (code, _, err) = f.call(&f.pin, &["console", "grants", "revoke", EG]);
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("HTTP 404"), "{err}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!("POST /v1/system/enrollment-grants/{EG}/revoke ")),
        "{head}"
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// A lost answer to either write is `outcome_unknown` (12), never 0: a lost create says a grant may have been minted
/// with no ID known, and leaves no `--out` file.
#[test]
fn a_lost_grant_answer_is_outcome_unknown_and_leaves_no_out_file() {
    let f = Fixture::new("glost");
    let fp = fingerprint();
    let path = f.d.join("grant.b64");
    let p = path.to_str().unwrap();
    let got = serve_no_answer(&f.l, &f.cfg);
    let (code, out, err) = f.call(
        &f.pin,
        &[
            "console",
            "grants",
            "create",
            "--fingerprint",
            &fp,
            "--ttl",
            "60",
            "--out",
            p,
        ],
    );
    assert_eq!(code, 12, "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains("may have been minted") && err.contains("ID is unknown"),
        "{err}"
    );
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/system/enrollment-grants "),
        "{head}"
    );
    assert!(!path.exists(), "a lost create left its --out file");

    let got = serve_no_answer(&f.l, &f.cfg);
    let (code, out, err) = f.call(&f.pin, &["console", "grants", "revoke", EG]);
    assert_eq!(code, 12, "{err}");
    assert!(out.is_empty(), "{out}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every argument the console would refuse, a `--out` that is not a new file, and grant flags on another verb
/// are refused locally (2) with nothing sent and no file made; an existing `--out` and a symlink's target stay as they
/// were.
#[test]
fn grant_arguments_are_refused_locally_with_nothing_sent() {
    let f = Fixture::new("gopts");
    let fp = fingerprint();
    let new = f.d.join("new.b64");
    let n = new.to_str().unwrap().to_owned();
    let existing = f.d.join("existing.b64");
    std::fs::write(&existing, "keep\n").unwrap();
    let target = f.d.join("target.b64");
    let link = f.d.join("link.b64");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let link_to_existing = f.d.join("link2.b64");
    std::os::unix::fs::symlink(&existing, &link_to_existing).unwrap();
    let no_dir = f.d.join("missing/grant.b64");
    let (e, l, l2, m) = (
        existing.to_str().unwrap().to_owned(),
        link.to_str().unwrap().to_owned(),
        link_to_existing.to_str().unwrap().to_owned(),
        no_dir.to_str().unwrap().to_owned(),
    );
    let create = |extra: &[&str], out: Option<&str>| {
        let mut v = vec!["console", "grants", "create"];
        v.extend_from_slice(extra);
        if let Some(o) = out {
            v.extend(["--out", o]);
        }
        v.into_iter().map(str::to_owned).collect::<Vec<String>>()
    };
    let seventeen: Vec<&str> = std::iter::repeat_n(["--fingerprint", fp.as_str()], 17)
        .flatten()
        .collect();
    let long_reason = "r".repeat(257);
    let fpf = ["--fingerprint", fp.as_str()];
    let owned = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
    let bad: Vec<Vec<String>> = vec![
        // a bad fingerprint, a wildcard, none, 17
        create(&["--fingerprint", "nvfp1:nope", "--ttl", "60"], Some(&n)),
        create(&["--fingerprint", "*", "--ttl", "60"], Some(&n)),
        create(&["--ttl", "60"], Some(&n)),
        create(&[seventeen.as_slice(), &["--ttl", "60"]].concat(), Some(&n)),
        // an unknown action, an empty one, a capital, too many
        create(
            &[&fpf[..], &["--actions", "observe,admin", "--ttl", "60"]].concat(),
            Some(&n),
        ),
        create(
            &[&fpf[..], &["--actions", "observe,,dev", "--ttl", "60"]].concat(),
            Some(&n),
        ),
        create(
            &[&fpf[..], &["--actions", "Observe", "--ttl", "60"]].concat(),
            Some(&n),
        ),
        create(
            &[
                &fpf[..],
                &[
                    "--actions",
                    "observe,observe,observe,observe,observe,observe,observe,observe,observe",
                ],
                &["--ttl", "60"],
            ]
            .concat(),
            Some(&n),
        ),
        // ttl 0, 86401, none, not a number
        create(&[&fpf[..], &["--ttl", "0"]].concat(), Some(&n)),
        create(&[&fpf[..], &["--ttl", "86401"]].concat(), Some(&n)),
        create(&fpf, Some(&n)),
        create(&[&fpf[..], &["--ttl", "+60"]].concat(), Some(&n)),
        // --out existing, a dangling symlink, a symlink to a file, in a missing directory, absent
        create(&[&fpf[..], &["--ttl", "60"]].concat(), Some(&e)),
        create(&[&fpf[..], &["--ttl", "60"]].concat(), Some(&l)),
        create(&[&fpf[..], &["--ttl", "60"]].concat(), Some(&l2)),
        create(&[&fpf[..], &["--ttl", "60"]].concat(), Some(&m)),
        create(&[&fpf[..], &["--ttl", "60"]].concat(), None),
        // a reason on create
        create(
            &[&fpf[..], &["--ttl", "60", "--reason", "x"]].concat(),
            Some(&n),
        ),
        // a malformed grant ID, one that would reshape the path, none, two
        owned(&["console", "grants", "revoke", "eg_x"]),
        owned(&["console", "grants", "revoke", "../device-authorizations"]),
        owned(&[
            "console",
            "grants",
            "revoke",
            "eg_00000000000000000000000001?x=1",
        ]),
        owned(&["console", "grants", "revoke"]),
        owned(&["console", "grants", "revoke", EG, EG]),
        owned(&["console", "grants", "drop", EG]),
        // a reason over 256 bytes
        owned(&["console", "grants", "revoke", EG, "--reason", &long_reason]),
        // create's flags on revoke
        owned(&["console", "grants", "revoke", EG, "--fingerprint", &fp]),
        owned(&["console", "grants", "revoke", EG, "--ttl", "60"]),
        owned(&["console", "grants", "revoke", EG, "--out", &n]),
        owned(&["console", "grants", "revoke", EG, "--actions", "observe"]),
        // grant flags on other verbs, and approve still takes one fingerprint
        owned(&["console", "devices", "list", "--ttl", "60"]),
        owned(&["console", "groups", "list", "--out", &n]),
        owned(&[
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            &fp,
            "--request-nonce-sha256",
            &"ab".repeat(32),
            "--out",
            &n,
        ]),
        owned(&[
            "console",
            "authorizations",
            "approve",
            "ABCD-EFGH",
            "--fingerprint",
            &fp,
            "--fingerprint",
            &fp,
            "--request-nonce-sha256",
            &"ab".repeat(32),
        ]),
        owned(&["console", "authorizations", "list", "--fingerprint", &fp]),
    ];
    for verb in &bad {
        let v: Vec<&str> = verb.iter().map(String::as_str).collect();
        let (code, out, err) = f.call(&f.pin, &v);
        assert_eq!(code, EXIT_USAGE, "{v:?}: {err}");
        assert!(out.is_empty(), "{v:?}");
        assert!(no_connection(&f.l), "{v:?} connected");
        assert!(!new.exists(), "{v:?} made its --out file");
    }
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "keep\n");
    assert!(!target.exists(), "a symlinked --out was followed");
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the symlink was replaced"
    );
    assert!(!no_dir.parent().unwrap().exists());
    let _ = std::fs::remove_dir_all(&f.d);
}
