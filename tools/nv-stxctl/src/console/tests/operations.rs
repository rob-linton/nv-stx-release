//! `console packages import` as an operation and `console operations show` (WP-D3-29 task 2 slice 3a, D329g-R6)
//! through the console harness of [`super`]:
//! - ALLOW: the import sends an `Idempotency-Key`, then polls `GET /v1/operations/{op}` to `staged` (exit 0) and
//!   prints the final view; `operations show` is one GET of the same view.
//! - A `failed` operation exits exactly as a problem document carrying its `failure.code` does.
//! - A timeout is exit 12 with the `operation_id` printed; a bad `--timeout` or operation ID is refused before any
//!   connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const PO: &str = "po_00000000000000000000000001";
const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OP: &str = "op_00000000000000000000000001";
const PENDING: &str =
    r#"{"operation_id":"op_00000000000000000000000001","kind":"package_import","state":"pending"}"#;
const DOWNLOADING: &str = r#"{"operation_id":"op_00000000000000000000000001","kind":"package_import","state":"downloading"}"#;
const STAGED: &str = r#"{"operation_id":"op_00000000000000000000000001","kind":"package_import","state":"cached","result":{"artifact_digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","size":4096,"stream_sha256":"00"}}"#;
const FAILED: &str = r#"{"operation_id":"op_00000000000000000000000001","kind":"package_import","state":"failed","failure":{"code":"CON_IMPORT_SOURCE_POLICY"}}"#;
/// The problem document a refusal with `CON_IMPORT_SOURCE_POLICY` renders (its kind is `permission_denied`).
const POLICY_PROBLEM: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_IMPORT_SOURCE_POLICY\",\"detail\":\"Outside policy.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

fn verb<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec![
        "console",
        "packages",
        "import",
        "--source",
        PO,
        "--reference",
        "core.nvx",
        "--digest",
        DIGEST,
    ];
    v.extend_from_slice(extra);
    v
}

/// ALLOW: a key on the POST, then GETs of the operation until it is staged; the final view is printed.
#[test]
fn an_import_sends_a_key_and_polls_its_operation_to_staged() {
    let f = Fixture::new("import-op");
    let got = serve_script(
        &f.l,
        &f.cfg,
        vec![(202, PENDING), (200, DOWNLOADING), (200, STAGED)],
    );
    let (code, out, err) = f.call(&f.pin, &verb(&[]));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{STAGED}\n"));
    assert!(err.contains(OP), "{err}");
    let post = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        post.starts_with("POST /v1/system/plugin-packages HTTP/1.1\r\n"),
        "{post}"
    );
    let key = post
        .split("\r\n")
        .find_map(|l| l.strip_prefix("Idempotency-Key: "))
        .unwrap_or_default();
    assert!(key.starts_with("ik_") && key.len() == 29, "{post}");
    for _ in 0..2 {
        let poll = String::from_utf8(got.recv().unwrap()).unwrap();
        assert!(
            poll.starts_with(&format!("GET /v1/operations/{OP} HTTP/1.1\r\n")),
            "{poll}"
        );
        assert!(
            poll.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{poll}"
        );
    }
    // a second invocation is a new key
    let got = serve_script(&f.l, &f.cfg, vec![(202, STAGED)]);
    let (code, _, err) = f.call(&f.pin, &verb(&[]));
    assert_eq!(code, 0, "{err}");
    let again = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        !again.contains(&format!("Idempotency-Key: {key}\r\n")),
        "{again}"
    );
}

/// A failed operation exits as the problem document of its code does, never 0 and never 12; `operations show` of it
/// too.
#[test]
fn a_failed_operation_exits_as_a_problem_with_its_code() {
    let f = Fixture::new("import-op-failed");
    let _got = serve_script(&f.l, &f.cfg, vec![(403, POLICY_PROBLEM)]);
    let (as_problem, _, err) = f.call(&f.pin, &["console", "operations", "show", OP]);
    assert!(as_problem != 0 && as_problem != 12, "{as_problem}: {err}");
    let _got = serve_script(&f.l, &f.cfg, vec![(202, PENDING), (200, FAILED)]);
    let (code, out, err) = f.call(&f.pin, &verb(&[]));
    assert_eq!(code, as_problem, "{err}");
    assert_eq!(out, format!("{FAILED}\n"));
    let _got = serve_script(&f.l, &f.cfg, vec![(200, FAILED)]);
    let (code, _, err) = f.call(&f.pin, &["console", "operations", "show", OP]);
    assert_eq!(code, as_problem, "{err}");
}

/// `operations show` is one GET of the view.
#[test]
fn operations_show_reads_one_view() {
    let f = Fixture::new("op-show");
    let got = serve_script(&f.l, &f.cfg, vec![(200, STAGED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "operations", "show", OP]);
    assert_eq!((code, out), (0, format!("{STAGED}\n")), "{err}");
    let req = String::from_utf8(got.recv().unwrap()).unwrap();
    assert!(
        req.starts_with(&format!("GET /v1/operations/{OP} HTTP/1.1\r\n")),
        "{req}"
    );
}

/// A timeout is 12 and names the operation, so the user can poll again.
#[test]
fn an_import_still_running_at_the_timeout_is_outcome_unknown() {
    let f = Fixture::new("import-op-timeout");
    let _got = serve_script(&f.l, &f.cfg, vec![(202, PENDING), (200, DOWNLOADING)]);
    let (code, _, err) = f.call(&f.pin, &verb(&["--timeout", "1"]));
    assert_eq!(code, 12, "{err}");
    assert!(
        err.contains(&format!("nv-stxctl console operations show {OP}")),
        "{err}"
    );
}

/// DENY before any connection: a bad `--timeout`, `--timeout` on another verb, a bad operation ID.
#[test]
fn a_bad_timeout_or_operation_id_is_refused_before_connecting() {
    let f = Fixture::new("import-op-bad");
    for v in [
        verb(&["--timeout", "0"]),
        verb(&["--timeout", "86401"]),
        verb(&["--timeout", "-5"]),
        verb(&["--timeout", "1h"]),
        vec!["console", "devices", "list", "--timeout", "5"],
        vec![
            "console",
            "operations",
            "show",
            "po_00000000000000000000000001",
        ],
        vec!["console", "operations", "show", "op_x"],
    ] {
        let (code, _, err) = f.call(&f.pin, &v);
        assert_eq!(code, EXIT_USAGE, "{v:?}: {err}");
        assert!(no_connection(&f.l), "{v:?}: connected");
    }
}
