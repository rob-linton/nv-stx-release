//! `console devices desired-state …` (WP-D3-29, D329d-R7) through the console harness of [`super`]: ALLOW show and set
//! with the bearer, the route, `If-Match` on the set and the file's document; DENY a malformed node ID, revision or
//! file, only one of `--file` and `--if-match`, and either flag on another verb, each before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const NODE: &str = "nd_00000000000000000000000001";
const VIEW: &str = r#"{"node_id":"nd_00000000000000000000000001","staged":[],"installations":[],"source":"manual","revision":1,"etag":"\"r1\""}"#;

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// `doc` written to `<f.d>/<name>`, its path.
fn doc_file(f: &Fixture, name: &str, doc: &str) -> String {
    let p = f.d.join(name);
    std::fs::write(&p, doc).unwrap();
    p.to_str().unwrap().to_owned()
}

/// ALLOW: show sends a GET of the item with the bearer and no `If-Match`; set sends a PUT with `If-Match: "r<rev>"`
/// (from `0` and from `r3`) and the file's document, compacted; the console's answer is printed and a 2xx exits 0.
#[test]
fn desired_state_show_and_set_send_their_route_revision_and_document() {
    let f = Fixture::new("desired");
    let item = format!("/v1/system/registered-devices/{NODE}/desired-state");
    let doc = doc_file(
        &f,
        "desired.json",
        r#"{"core": null,
            "staged": ["sha256:2222222222222222222222222222222222222222222222222222222222222222"]}"#,
    );
    let compact =
        serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&doc).unwrap())
            .unwrap()
            .to_string();
    for (verb, line, if_match, body) in [
        (
            vec!["console", "devices", "desired-state", "show", NODE],
            format!("GET {item} HTTP/1.1"),
            None,
            String::new(),
        ),
        (
            vec![
                "console",
                "devices",
                "desired-state",
                "set",
                NODE,
                "--file",
                &doc,
                "--if-match",
                "0",
            ],
            format!("PUT {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r0\""),
            compact.clone(),
        ),
        (
            vec![
                "console",
                "devices",
                "desired-state",
                "set",
                NODE,
                "--if-match",
                "r3",
                "--file",
                &doc,
            ],
            format!("PUT {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r3\""),
            compact.clone(),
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
            assert!(
                head.contains(&format!("\r\nContent-Length: {}", body.len())),
                "{head}"
            );
        }
        assert_eq!(sent_body, body, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument or file is a usage error before any connection.
#[test]
fn desired_state_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("desired-opts");
    let ok = doc_file(&f, "ok.json", r#"{"staged": []}"#);
    let array = doc_file(&f, "array.json", "[1, 2]");
    let junk = doc_file(&f, "junk.json", "not json");
    let big = doc_file(
        &f,
        "big.json",
        &format!("{{\"x\": \"{}\"}}", "a".repeat(17_000)),
    );
    let missing = f.d.join("missing.json").to_str().unwrap().to_owned();
    let dir = f.d.to_str().unwrap().to_owned();
    let set = |file: &str, rev: &str| -> Vec<String> {
        [
            "console",
            "devices",
            "desired-state",
            "set",
            NODE,
            "--file",
            file,
            "--if-match",
            rev,
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
    };
    let words = |w: &[&str]| -> Vec<String> { w.iter().map(|s| (*s).to_owned()).collect() };
    let bad: Vec<Vec<String>> = vec![
        words(&["console", "devices", "desired-state", "show", "nd_x"]),
        words(&[
            "console",
            "devices",
            "desired-state",
            "show",
            "../registered-devices",
        ]),
        words(&["console", "devices", "desired-state"]),
        words(&["console", "devices", "desired-state", "show"]),
        // the bare form of the earlier shape, and an unknown sub-verb (XO ruling: show|set only)
        words(&["console", "devices", "desired-state", NODE]),
        words(&["console", "devices", "desired-state", "get", NODE]),
        words(&["console", "devices", "desired-state", "show", NODE, "extra"]),
        // show takes no set flags; set needs both
        words(&[
            "console",
            "devices",
            "desired-state",
            "show",
            NODE,
            "--file",
            &ok,
            "--if-match",
            "1",
        ]),
        words(&[
            "console",
            "devices",
            "desired-state",
            "show",
            NODE,
            "--if-match",
            "1",
        ]),
        words(&[
            "console",
            "devices",
            "desired-state",
            "set",
            NODE,
            "--file",
            &ok,
        ]),
        words(&[
            "console",
            "devices",
            "desired-state",
            "set",
            NODE,
            "--if-match",
            "1",
        ]),
        set(&ok, "x"),
        set(&ok, "-1"),
        set(&ok, "r"),
        set(&ok, "\"r1\""),
        set(&ok, "18446744073709551616"),
        set(&array, "1"),
        set(&junk, "1"),
        set(&big, "1"),
        set(&missing, "1"),
        set(&dir, "1"),
        words(&["console", "devices", "list", "--if-match", "1"]),
        words(&["console", "devices", "show", NODE, "--file", &ok]),
    ];
    for verb in bad {
        let verb: Vec<&str> = verb.iter().map(String::as_str).collect();
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
