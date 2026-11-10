//! `console sources …` (WP-D3-29 task 2 slice 1, D329s-R8) through the console harness of [`super`]: ALLOW list, show,
//! create, update and delete with the bearer, the `If-Match` and the file's document; DENY a document with a
//! secret-like member, a malformed ID, revision or file, a missing `--file` or `--if-match`, and a flag on a verb that
//! takes none, each before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const PO: &str = "po_00000000000000000000000001";
const VIEW: &str = r#"{"id":"po_00000000000000000000000001","kind":"oci_registry","credential_set":true,"revision":1,"etag":"\"r1\""}"#;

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

/// ALLOW: each verb sends its route, the bearer, `If-Match` on the writes that need it and the file's document; the
/// console's answer is printed and a 2xx exits 0.
#[test]
fn sources_verbs_send_their_route_revision_and_document() {
    let f = Fixture::new("sources");
    let item = format!("/v1/system/package-sources/{PO}");
    let create = doc_file(
        &f,
        "create.json",
        r#"{"kind": "oci_registry", "base_url": "https://reg.example.com/v2",
            "allowed_hosts": ["reg.example.com"], "credential_ref": {"file": "reg-cred"}}"#,
    );
    let update = doc_file(&f, "update.json", r#"{"credential_ref": null}"#);
    for (verb, line, if_match, body) in [
        (
            vec!["console", "sources", "list"],
            "GET /v1/system/package-sources HTTP/1.1".to_owned(),
            None,
            String::new(),
        ),
        (
            vec!["console", "sources", "show", PO],
            format!("GET {item} HTTP/1.1"),
            None,
            String::new(),
        ),
        (
            vec!["console", "sources", "create", "--file", &create],
            "POST /v1/system/package-sources HTTP/1.1".to_owned(),
            None,
            serde_json::from_str::<serde_json::Value>(&std::fs::read_to_string(&create).unwrap())
                .unwrap()
                .to_string(),
        ),
        (
            vec![
                "console",
                "sources",
                "update",
                PO,
                "--file",
                &update,
                "--if-match",
                "3",
            ],
            format!("PATCH {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r3\""),
            r#"{"credential_ref":null}"#.to_owned(),
        ),
        (
            vec!["console", "sources", "delete", PO, "--if-match", "r4"],
            format!("DELETE {item} HTTP/1.1"),
            Some("\r\nIf-Match: \"r4\""),
            String::new(),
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

/// DENY: a document carrying a secret-like member, at any depth and in any case, is refused before any connection,
/// and the refusal never echoes the value.
#[test]
fn a_document_with_a_secret_like_member_is_refused_before_connecting() {
    let f = Fixture::new("sources-secret");
    for (i, doc) in [
        r#"{"kind": "oci_registry", "password": "hunter2-value"}"#,
        r#"{"kind": "oci_registry", "credential_ref": {"file": "x", "Token": "hunter2-value"}}"#,
        r#"{"kind": "oci_registry", "allowed_hosts": [{"client_secret": "hunter2-value"}]}"#,
    ]
    .iter()
    .enumerate()
    {
        let path = doc_file(&f, &format!("secret-{i}.json"), doc);
        for verb in [
            vec!["console", "sources", "create", "--file", &path],
            vec![
                "console",
                "sources",
                "update",
                PO,
                "--file",
                &path,
                "--if-match",
                "1",
            ],
        ] {
            let (code, out, err) = f.call(&f.pin, &verb);
            assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
            assert!(out.is_empty(), "{verb:?}");
            assert!(err.contains("looks like a secret"), "{err}");
            assert!(
                !err.contains("hunter2-value"),
                "the refusal echoes the value"
            );
            assert!(no_connection(&f.l), "{verb:?} connected");
        }
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument or file is a usage error before any connection.
#[test]
fn source_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("sources-opts");
    let ok = doc_file(&f, "ok.json", r#"{"kind": "oci_registry"}"#);
    let array = doc_file(&f, "array.json", "[1, 2]");
    let junk = doc_file(&f, "junk.json", "not json");
    let big = doc_file(
        &f,
        "big.json",
        &format!("{{\"x\": \"{}\"}}", "a".repeat(70_000)),
    );
    let missing = f.d.join("missing.json").to_str().unwrap().to_owned();
    let dir = f.d.to_str().unwrap().to_owned();
    let bad: Vec<Vec<&str>> = vec![
        vec!["console", "sources", "show", "po_x"],
        vec!["console", "sources", "show", "../registered-devices"],
        vec!["console", "sources", "create"],
        vec!["console", "sources", "create", "--file", &array],
        vec!["console", "sources", "create", "--file", &junk],
        vec!["console", "sources", "create", "--file", &big],
        vec!["console", "sources", "create", "--file", &missing],
        vec!["console", "sources", "create", "--file", &dir],
        vec![
            "console",
            "sources",
            "create",
            "--file",
            &ok,
            "--if-match",
            "1",
        ],
        vec!["console", "sources", "update", PO, "--file", &ok],
        vec!["console", "sources", "update", PO, "--if-match", "1"],
        vec![
            "console",
            "sources",
            "update",
            PO,
            "--file",
            &ok,
            "--if-match",
            "0",
        ],
        vec!["console", "sources", "delete", PO],
        vec![
            "console",
            "sources",
            "delete",
            PO,
            "--file",
            &ok,
            "--if-match",
            "1",
        ],
        vec!["console", "sources", "list", "--file", &ok],
        vec!["console", "devices", "list", "--if-match", "1"],
        vec!["console", "devices", "list", "--file", &ok],
        vec!["console", "sources", "drop", PO],
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
