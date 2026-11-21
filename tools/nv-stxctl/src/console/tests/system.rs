//! `console audit lookup`, `console metrics`, `console authorizations show`, `console profile list` and `console
//! packages uploads delete` (S2.19 plan slice 14) through the console harness of [`super`]: the request each sends,
//! the metrics exposition printed byte for byte in either output mode, refusals exiting by their problem, a lost
//! abort (12), and every malformed ID refused before any connection. The real console's answers are
//! `tests/console_e2e.rs`'s.

use super::{DENIED, Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

/// Canonical SEAM-02 `RequestId` text (no i, l, o or u).
const RQ: &str = "rq_0123456789abcdefghjkmnpqrs";
const LOOKUP: &str = r#"{"request_id":"rq_0123456789abcdefghjkmnpqrs","found":false,"records":[]}"#;
const EXPOSITION: &str = "# HELP nvstx_console_enrollment_polls_total Redeem polls.\n\
# TYPE nvstx_console_enrollment_polls_total counter\n\
nvstx_console_enrollment_polls_total{answer=\"pending\"} 1\n\
nvstx_console_enrollment_polls_total{answer=\"slow_down\"} 0\n";
const DZ: &str = "dz_00000000000000000000000001";
const AUTHORIZATION: &str =
    r#"{"device_authorization_id":"dz_00000000000000000000000001","state":"pending"}"#;
const PU: &str = "pu_00000000000000000000000001";
const ABORTED: &str = r#"{"upload_id":"pu_00000000000000000000000001","state":"aborted"}"#;
const PROFILES: &str = r#"{"items":[]}"#;

fn head_of(got: &[u8]) -> String {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(body.is_empty(), "a body: {body}");
    head.to_owned()
}

fn bearer(head: &str) {
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
}

/// ALLOW: `audit lookup <rq>` is one bearer GET of `/v1/system/audit?request_id=<rq>` and prints the answer.
#[test]
fn audit_lookup_gets_the_request_id_subset() {
    let f = Fixture::new("audit-lookup");
    let got = serve_script(&f.l, &f.cfg, vec![(200, LOOKUP)]);
    let (code, out, err) = f.call(&f.pin, &["console", "audit", "lookup", RQ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{LOOKUP}\n"));
    let head = head_of(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/audit?request_id={RQ} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    bearer(&head);
    // DENY: the console's 403 (a must_change session) exits 4 with its problem
    let _got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "audit", "lookup", RQ]);
    assert_eq!(code, 4, "{err}");
    assert_eq!(out, format!("{DENIED}\n"));
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: `metrics` is one bearer GET of `/v1/system/metrics`; the exposition goes to stdout exactly, in table and
/// json mode alike, with no newline added. DENY: the console's 403 (a read-only administrator) exits 4.
#[test]
fn metrics_prints_the_exposition_byte_for_byte() {
    let f = Fixture::new("metrics");
    for output in ["table", "json"] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, EXPOSITION)]);
        let (code, out, err) = f.call(&f.pin, &["--output", output, "console", "metrics"]);
        assert_eq!(code, 0, "{output}: {err}");
        assert_eq!(out, EXPOSITION, "{output}");
        assert!(err.contains("verified: console-tls-v1"), "{err}");
        let head = head_of(&got.recv().unwrap());
        assert!(
            head.starts_with("GET /v1/system/metrics HTTP/1.1\r\n"),
            "{head}"
        );
        bearer(&head);
    }
    let _got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "metrics"]);
    assert_eq!(code, 4, "{err}");
    assert_eq!(out, format!("{DENIED}\n"));
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: `authorizations show <dz>` and `profile list` are one bearer GET each of their routes.
#[test]
fn authorizations_show_and_profile_list_read_their_routes() {
    let f = Fixture::new("dz-show");
    let got = serve_script(&f.l, &f.cfg, vec![(200, AUTHORIZATION), (200, PROFILES)]);
    let (code, out, err) = f.call(&f.pin, &["console", "authorizations", "show", DZ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{AUTHORIZATION}\n"));
    let head = head_of(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/device-authorizations/{DZ} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    bearer(&head);
    let (code, out, err) = f.call(&f.pin, &["console", "profile", "list"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{PROFILES}\n"));
    let head = head_of(&got.recv().unwrap());
    assert!(
        head.starts_with("GET /v1/system/profile-deployments HTTP/1.1\r\n"),
        "{head}"
    );
    bearer(&head);
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: `packages uploads delete <pu>` is one bearer DELETE with no body; a lost answer is `outcome_unknown` (12).
#[test]
fn packages_uploads_delete_aborts_one_upload() {
    let f = Fixture::new("pu-delete");
    let got = serve_script(&f.l, &f.cfg, vec![(200, ABORTED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "packages", "uploads", "delete", PU]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{ABORTED}\n"));
    let head = head_of(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "DELETE /v1/system/plugin-packages/uploads/{PU} HTTP/1.1\r\n"
        )),
        "{head}"
    );
    bearer(&head);
    assert!(
        !head.to_ascii_lowercase().contains("content-length"),
        "{head}"
    );
    let _got = serve_script(&f.l, &f.cfg, vec![(0, "")]);
    let (code, _, err) = f.call(&f.pin, &["console", "packages", "uploads", "delete", PU]);
    assert_eq!(code, 12, "{err}");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY before any connection (exit 2, nothing sent): a non-canonical request ID (an `i`, an `l`, an `o`, a short one,
/// another kind's), a malformed authorization or upload ID, an extra word, and a stray option.
#[test]
fn malformed_ids_and_extra_words_never_connect() {
    let f = Fixture::new("slice14-local");
    for argv in [
        vec![
            "console",
            "audit",
            "lookup",
            "rq_0123456789abcdefghijklmnop",
        ],
        vec!["console", "audit", "lookup", "rq_short"],
        vec!["console", "audit", "lookup", DZ],
        vec![
            "console",
            "audit",
            "lookup",
            "rq_0123456789abcdefghjkmnpqrs&x=1",
        ],
        vec!["console", "audit", "lookup"],
        vec!["console", "audit"],
        vec!["console", "metrics", "extra"],
        vec!["console", "metrics", "--reason", "x"],
        vec!["console", "authorizations", "show", "dz_x"],
        vec!["console", "authorizations", "show", PU],
        vec![
            "console",
            "authorizations",
            "show",
            DZ,
            "--user-code",
            "ABCD",
        ],
        vec!["console", "profile", "list", "extra"],
        vec![
            "console",
            "profile",
            "list",
            "--idempotency-key",
            "k-0123456789abcdef",
        ],
        vec!["console", "packages", "uploads", "delete", "pu_x"],
        vec!["console", "packages", "uploads", "delete", DZ],
        vec!["console", "packages", "uploads", "delete"],
    ] {
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(out.is_empty(), "{argv:?}");
        assert!(no_connection(&f.l), "{argv:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
