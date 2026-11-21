//! `console devices desired-state get|put` (S2.1 task 5) through the console harness of [`super`]: the request each
//! sends (path, bearer, `If-Match: "r<rev>"` from `<rev>`, `r<rev>` or `"r<rev>"`, the file's document compacted), the
//! ETag named on stderr, a stale revision's 412 exiting by its problem after exactly ONE request, a lost `PUT` answer
//! (12), and every malformed argument refused before any connection. The real console's answers are
//! `tests/console_e2e.rs`'s.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const ND: &str = "nd_00000000000000000000000001";
const VIEW0: &str = r#"{"node_id":"nd_00000000000000000000000001","revision":0,"source":"manual","staged":[],"installations":[]}"#;
const VIEW1: &str = r#"{"node_id":"nd_00000000000000000000000001","revision":1,"source":"manual","staged":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],"installations":[],"receipt":{"revision":1,"state":"pending"}}"#;
/// `desired::put`'s answer to another revision (services/nv-stx-console/src/api/desired.rs, the `if_match !=
/// format!("\"r{from}\"")` check: 412, nothing written).
const STALE: &str = "{\"type\":\"urn:nv-stx:problem:revision_conflict\",\"title\":\"Revision conflict\",\"status\":412,\
\"code\":\"revision_conflict\",\"detail_code\":\"ERR_REVISION_CONFLICT\",\"detail\":\"Stale revision.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"refresh\"},\"effect\":\"none\"}";

fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

fn ds<'a>(verb: &'a str, args: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["console", "devices", "desired-state", verb, ND];
    v.extend(args);
    v
}

/// ALLOW: `get` sends the bare GET with the bearer, prints the view and names its ETag; `put` sends the file's document
/// (compacted) with `If-Match: "r0"` whether given `0`, `r0` or `"r0"`, prints the next view and its new ETag.
#[test]
fn get_and_put_send_the_path_if_match_and_document() {
    let f = Fixture::new("devds-allow");
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW0)]);
    let (code, out, err) = f.call(&f.pin, &ds("get", &[]));
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{VIEW0}\n"));
    assert!(err.contains("etag \"r0\""), "{err}");
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/registered-devices/{ND}/desired-state HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(!head.to_ascii_lowercase().contains("if-match"), "{head}");
    assert!(body.is_empty(), "{body}");
    assert!(no_connection(&f.l), "a second request");

    let doc = f.d.join("desired.json");
    std::fs::write(
        &doc,
        "{\n  \"staged\": [\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]\n}\n",
    )
    .unwrap();
    let doc = doc.to_str().unwrap();
    for rev in ["0", "r0", "\"r0\""] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW1)]);
        let (code, out, err) = f.call(&f.pin, &ds("put", &["--if-match", rev, "--file", doc]));
        assert_eq!(code, 0, "{rev}: {err}");
        assert_eq!(out, format!("{VIEW1}\n"), "{rev}");
        assert!(err.contains("etag \"r1\""), "{rev}: {err}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!(
                "PUT /v1/system/registered-devices/{ND}/desired-state HTTP/1.1\r\n"
            )),
            "{head}"
        );
        assert!(head.contains("\r\nIf-Match: \"r0\"\r\n"), "{rev}: {head}");
        assert!(
            head.contains("\r\nContent-Type: application/json"),
            "{head}"
        );
        assert_eq!(
            body,
            r#"{"staged":["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}"#
        );
        assert!(no_connection(&f.l), "{rev}: a second request");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a stale revision is 412 `ERR_REVISION_CONFLICT`: exit 6 by the problem, no ETag line, and exactly ONE request
/// (no re-read and no resend at a fresh revision). A `PUT` whose answer is lost is `outcome_unknown` (12).
#[test]
fn a_stale_if_match_exits_by_its_problem_after_one_request_and_a_lost_put_is_unknown() {
    let f = Fixture::new("devds-412");
    let doc = f.d.join("desired.json");
    std::fs::write(&doc, "{}").unwrap();
    let doc = doc.to_str().unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(412, STALE)]);
    let (code, out, err) = f.call(&f.pin, &ds("put", &["--if-match", "7", "--file", doc]));
    assert_eq!(code, 6, "{err}");
    assert!(err.contains("HTTP 412"), "{err}");
    assert!(!err.contains("etag"), "{err}");
    assert!(out.contains("ERR_REVISION_CONFLICT"), "{out}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(head.contains("\r\nIf-Match: \"r7\"\r\n"), "{head}");
    assert!(no_connection(&f.l), "a second request after the 412");

    let got = serve_script(&f.l, &f.cfg, vec![(0, "")]);
    let (code, out, err) = f.call(&f.pin, &ds("put", &["--if-match", "1", "--file", doc]));
    assert_eq!(code, 12, "{err}");
    assert!(out.is_empty(), "{out}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "a second request after a lost answer");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument is a usage error (2) before any connection: a bad or path-reshaping node ID, no or a
/// bad `--if-match`, no `--file`, a missing file, a file that is not one JSON object, the put flags on `get`, and an
/// unknown verb.
#[test]
fn desired_state_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("devds-opts");
    let arr = f.d.join("array.json");
    std::fs::write(&arr, "[1]").unwrap();
    let junk = f.d.join("junk.json");
    std::fs::write(&junk, "not json").unwrap();
    let big = f.d.join("big.json");
    std::fs::write(&big, format!("{{\"x\":\"{}\"}}", "a".repeat(64 * 1024))).unwrap();
    let missing = f.d.join("missing.json");
    let (arr, junk, big, missing) = (
        arr.to_str().unwrap(),
        junk.to_str().unwrap(),
        big.to_str().unwrap(),
        missing.to_str().unwrap(),
    );
    let bad: Vec<Vec<&str>> = vec![
        vec!["console", "devices", "desired-state", "get", "nd_x"],
        vec![
            "console",
            "devices",
            "desired-state",
            "get",
            "../device-groups",
        ],
        vec![
            "console",
            "devices",
            "desired-state",
            "put",
            "nd_00000000000000000000000001/credentials",
            "--if-match",
            "1",
            "--file",
            arr,
        ],
        ds("put", &["--file", arr]),
        ds("put", &["--if-match", "1"]),
        ds("put", &["--if-match", "x1", "--file", arr]),
        ds("put", &["--if-match", "r", "--file", arr]),
        ds("put", &["--if-match", "-1", "--file", arr]),
        ds("put", &["--if-match", "1", "--file", missing]),
        ds("put", &["--if-match", "1", "--file", arr]),
        ds("put", &["--if-match", "1", "--file", junk]),
        ds("put", &["--if-match", "1", "--file", big]),
        ds("get", &["--if-match", "1"]),
        ds("get", &["--file", arr]),
        ds("get", &["--label", "rack=r1"]),
        ds("show", &[]),
        vec!["console", "devices", "desired-state"],
    ];
    for verb in &bad {
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

// ---------------------------------------------------------------------------------------------------------------
// `apply` (S2.19 slice 13): declarative, through `main` under `--output agent` (the default), so the envelope's
// `idempotency_key` is what the exchange recorded. What was sent is read from the server's side.
// ---------------------------------------------------------------------------------------------------------------

const AAA: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BBB: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CCC: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// `main` (`crate::run_cli`, default `--output agent`) on the fixture's console flags and `verb`: (exit, stdout, stderr).
fn agent(f: &Fixture, verb: &[&str]) -> (u8, String, String) {
    let p = crate::console::pin_text(&f.pin);
    let mut a = vec![
        "--authority",
        "console",
        "--endpoint",
        f.ep.as_str(),
        "--pin",
        p.as_str(),
        "--token-file",
        f.tok.as_str(),
    ];
    a.extend(verb);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::run_cli(Some(a.as_slice()), &super::xdg(&f.d), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn envelope(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

/// The value of header `name` in a request head, case-insensitive.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// ALLOW, nothing to do: the file is the stored document in another form (members reordered, `staged` repeated, a
/// `null` `core`, `installations` absent); the run sends the GET only (no second connection) and the result is
/// `changed:false` with the revision read; no key is sent or echoed.
#[test]
fn s219_plan13_desired_apply_equal_sends_no_write() {
    let f = Fixture::new("devds-apply-eq");
    let doc = f.d.join("desired.json");
    std::fs::write(
        &doc,
        format!("{{\"core\": null, \"staged\": [\"{AAA}\", \"{AAA}\"]}}"),
    )
    .unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW1)]);
    let (code, out, err) = agent(&f, &ds("apply", &["--file", doc.to_str().unwrap()]));
    assert_eq!(code, 0, "{err}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!(
            "GET /v1/system/registered-devices/{ND}/desired-state HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert!(no_connection(&f.l), "a write was sent");
    let v = envelope(&out);
    assert_eq!(
        v["schema"],
        "nv-stxctl.v1/console.devices.desired-state.apply"
    );
    assert_eq!(
        v["result"],
        serde_json::json!({"changed": false, "generation": "1"})
    );
    assert!(v["idempotency_key"].is_null(), "{out}");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW, a change: exactly one `PUT` after the read, with `If-Match: "r<revision read>"`, the compacted document and a
/// generated `Idempotency-Key` (`ik_` and 26 base32 digits, 128 bits from the OS CSPRNG) that the envelope echoes; the
/// console's answer is `result.response`. A caller's key is sent instead and echoed.
#[test]
fn s219_plan13_desired_apply_change_writes_once_under_the_revision_read() {
    let f = Fixture::new("devds-apply-put");
    let doc = f.d.join("desired.json");
    std::fs::write(&doc, format!("{{\n  \"staged\": [\"{AAA}\"]\n}}\n")).unwrap();
    let doc = doc.to_str().unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW0), (200, VIEW1)]);
    let (code, out, err) = agent(&f, &ds("apply", &["--file", doc]));
    assert_eq!(code, 0, "{err}");
    let _ = got.recv().unwrap();
    let (head, body) = sent(&got.recv().unwrap());
    assert!(no_connection(&f.l), "a second write");
    assert!(
        head.starts_with(&format!(
            "PUT /v1/system/registered-devices/{ND}/desired-state HTTP/1.1\r\n"
        )),
        "{head}"
    );
    assert_eq!(header(&head, "if-match"), Some("\"r0\""), "{head}");
    assert_eq!(body, format!("{{\"staged\":[\"{AAA}\"]}}"));
    let key = header(&head, "idempotency-key").unwrap().to_owned();
    let digits = key.strip_prefix("ik_").unwrap();
    assert_eq!(digits.len(), 26, "{key}");
    assert!(
        digits
            .bytes()
            .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)),
        "{key}"
    );
    let v = envelope(&out);
    assert_eq!(v["idempotency_key"], key.as_str(), "echoed");
    assert_eq!(v["result"]["changed"], true);
    assert_eq!(v["result"]["if_match"], "r0");
    assert!(out.contains(&format!("\"response\":{VIEW1}")), "{out}");

    let caller = "caller-desired-key-00001";
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW0), (200, VIEW1)]);
    let (code, out, err) = agent(
        &f,
        &ds("apply", &["--file", doc, "--idempotency-key", caller]),
    );
    assert_eq!(code, 0, "{err}");
    let _ = got.recv().unwrap();
    let (head, _) = sent(&got.recv().unwrap());
    assert_eq!(header(&head, "idempotency-key"), Some(caller));
    assert_eq!(envelope(&out)["idempotency_key"], caller);
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY, stale: the console's 412 after the one write exits 6, never retried or re-read.
#[test]
fn s219_plan13_desired_apply_stale_revision_exits_6() {
    let f = Fixture::new("devds-apply-412");
    let doc = f.d.join("desired.json");
    std::fs::write(&doc, format!("{{\"staged\":[\"{BBB}\"]}}")).unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW1), (412, STALE)]);
    let (code, out, err) = agent(&f, &ds("apply", &["--file", doc.to_str().unwrap()]));
    assert_eq!(code, 6, "{err}");
    let _ = got.recv().unwrap();
    let (head, _) = sent(&got.recv().unwrap());
    assert_eq!(header(&head, "if-match"), Some("\"r1\""), "{head}");
    assert!(no_connection(&f.l), "a request after the 412");
    let e = &envelope(&out)["error"];
    assert_eq!(e["kind"], "revision_conflict");
    assert_eq!(
        e["idempotency_key"],
        header(&head, "idempotency-key").unwrap()
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// `--dry-run`: the read only (the console has no desired-state validate route), never a write; the RFC 6902 diff
/// from the stored document to the file's, computed here by hand, with `validated_by` `none`.
#[test]
fn s219_plan13_desired_apply_dry_run_sends_no_write_and_is_validated_by_none() {
    let f = Fixture::new("devds-apply-dry");
    let doc = f.d.join("desired.json");
    std::fs::write(
        &doc,
        format!("{{\"core\":\"{CCC}\",\"staged\":[\"{BBB}\"]}}"),
    )
    .unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW1)]);
    let (code, out, err) = agent(
        &f,
        &ds("apply", &["--file", doc.to_str().unwrap(), "--dry-run"]),
    );
    assert_eq!(code, 0, "{err}");
    let (head, _) = sent(&got.recv().unwrap());
    assert!(head.starts_with("GET "), "{head}");
    assert!(no_connection(&f.l), "a write was sent");
    let v = envelope(&out);
    assert!(v["idempotency_key"].is_null(), "no write, no key: {out}");
    let r = &v["result"];
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["changed"], true);
    assert_eq!(r["generation"], "1");
    assert_eq!(r["if_match"], "r1");
    assert_eq!(r["validated_by"], "none");
    assert_eq!(
        r["validation"],
        crate::remote::declarative::VALIDATED_BY_NONE
    );
    // stored {installations: [], staged: [AAA]} -> file {core: CCC, installations: [], staged: [BBB]}
    assert_eq!(
        r["diff"],
        serde_json::json!([
            {"op": "replace", "path": "/staged/0", "value": BBB},
            {"op": "add", "path": "/core", "value": CCC},
        ])
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY, a 403: a read-only administrator's refused read exits 4 with no write.
#[test]
fn s219_plan13_desired_apply_refused_read_exits_4() {
    let f = Fixture::new("devds-apply-403");
    let doc = f.d.join("desired.json");
    std::fs::write(&doc, format!("{{\"staged\":[\"{BBB}\"]}}")).unwrap();
    let got = serve_script(&f.l, &f.cfg, vec![(403, super::DENIED)]);
    let (code, out, err) = agent(&f, &ds("apply", &["--file", doc.to_str().unwrap()]));
    assert_eq!(code, 4, "{err}");
    let _ = got.recv().unwrap();
    assert!(no_connection(&f.l), "a write after the refused read");
    assert_eq!(envelope(&out)["error"]["kind"], "permission_denied");
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY, usage: `apply` takes no `--if-match` (it sends the revision it reads), needs `--file`, checks the key; and
/// `--dry-run` / `--idempotency-key` belong to `apply` alone. Each is exit 2 before any connection.
#[test]
fn s219_plan13_desired_apply_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("devds-apply-opts");
    let doc = f.d.join("desired.json");
    std::fs::write(&doc, "{}").unwrap();
    let doc = doc.to_str().unwrap();
    let bad: Vec<Vec<&str>> = vec![
        ds("apply", &["--file", doc, "--if-match", "1"]),
        ds("apply", &[]),
        ds("apply", &["--file", doc, "--idempotency-key", "short"]),
        ds("put", &["--if-match", "1", "--file", doc, "--dry-run"]),
        ds("get", &["--idempotency-key", "caller-desired-key-00001"]),
        vec!["console", "devices", "list", "--dry-run"],
    ];
    for verb in &bad {
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
