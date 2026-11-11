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
