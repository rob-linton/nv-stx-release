//! `console groups …` (WP-D3-29 task 5, D329g-R8) through the console harness of [`super`]: ALLOW list, show, create,
//! rename and delete with the bearer, the `If-Match` and the JSON body; DENY a malformed ID, name or revision, a
//! missing `--if-match` and an `--if-match` on a verb that takes none, each before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const GP: &str = "gp_00000000000000000000000001";
const VIEW: &str = r#"{"device_group_id":"gp_00000000000000000000000001","name":"lab","members":[],"revision":1,"etag":"\"r1\""}"#;

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// ALLOW: list, show, create, rename and delete send their route, the bearer, `If-Match` on the writes that need it
/// and the `{name}` body; the console's answer is printed and a 2xx exits 0.
#[test]
fn groups_verbs_send_their_route_revision_and_body() {
    let f = Fixture::new("groups");
    let item = format!("/v1/system/device-groups/{GP}");
    for (verb, line, if_match, body) in [
        (
            vec!["console", "groups", "list"],
            "GET /v1/system/device-groups HTTP/1.1".to_owned(),
            None,
            "",
        ),
        (
            vec!["console", "groups", "show", GP],
            format!("GET {item} HTTP/1.1"),
            None,
            "",
        ),
        (
            vec!["console", "groups", "create", "lab"],
            "POST /v1/system/device-groups HTTP/1.1".to_owned(),
            None,
            r#"{"name":"lab"}"#,
        ),
        (
            vec![
                "console",
                "groups",
                "rename",
                GP,
                "lab-2",
                "--if-match",
                "3",
            ],
            format!("PATCH {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r3\""),
            r#"{"name":"lab-2"}"#,
        ),
        (
            vec!["console", "groups", "delete", GP, "--if-match", "r4"],
            format!("DELETE {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r4\""),
            "",
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let (head, sent_body) = sent(&got.recv().unwrap());
        assert!(head.starts_with(&line), "{head}");
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        assert_eq!(head.contains("If-Match"), if_match.is_some(), "{head}");
        if let Some(m) = if_match {
            assert!(head.contains(m), "{head}");
        }
        assert_eq!(sent_body, body, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a console refusal exits by its problem, never 0.
#[test]
fn a_refused_group_write_never_exits_zero() {
    const TAKEN: &str = "{\"type\":\"urn:nv-stx:problem:already_exists\",\"title\":\"Already exists\",\"status\":409,\
\"code\":\"already_exists\",\"detail_code\":\"CON_LOGIN_TAKEN\",\"detail\":\"Taken.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let f = Fixture::new("groups-refused");
    let got = serve_script(&f.l, &f.cfg, vec![(409, TAKEN)]);
    let (code, out, err) = f.call(&f.pin, &["console", "groups", "create", "lab"]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("HTTP 409"), "{err}");
    assert!(out.contains("CON_LOGIN_TAKEN"), "{out}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument is a usage error before any connection.
#[test]
fn group_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("groups-opts");
    let bad: [&[&str]; 11] = [
        &["console", "groups", "show", "gp_x"],
        &["console", "groups", "show", "../registered-devices"],
        &["console", "groups", "create", "Lab"],
        &["console", "groups", "create", "a b"],
        &["console", "groups", "rename", GP, "lab"],
        &["console", "groups", "rename", GP, "lab", "--if-match", "0"],
        &[
            "console",
            "groups",
            "rename",
            GP,
            "lab",
            "--if-match",
            "\"r1\"x",
        ],
        &["console", "groups", "delete", GP],
        &["console", "groups", "create", "lab", "--if-match", "1"],
        &["console", "devices", "list", "--if-match", "1"],
        &["console", "groups", "drop", GP],
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
