//! `console packages import` (WP-D3-29 task 2 slice 2, D329f-R10) through the console harness of [`super`]: ALLOW the
//! route, the bearer and the body (with and without `--size`); DENY a malformed source, reference, digest or size, a
//! missing flag and an import flag on another verb, each before any connection; a lost answer exits 12
//! (`outcome_unknown`).

use std::io::Read;
use std::sync::Arc;

use rustls::{ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const PO: &str = "po_00000000000000000000000001";
const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const STAGED: &str =
    r#"{"source_id":"po_00000000000000000000000001","reference":"core.nvx","state":"cached"}"#;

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

/// ALLOW: the import posts its body to `/v1/system/plugin-packages` with the bearer; `--size` adds `expected_size`.
#[test]
fn packages_import_posts_the_reference_and_digest() {
    let f = Fixture::new("import");
    for (extra, want) in [
        (
            vec![],
            serde_json::json!({"source_id": PO, "reference": "core.nvx", "expected_artifact_digest": DIGEST}),
        ),
        (
            vec!["--size", "4096"],
            serde_json::json!({"source_id": PO, "reference": "core.nvx", "expected_artifact_digest": DIGEST,
                               "expected_size": 4096}),
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, STAGED)]);
        let (code, out, err) = f.call(&f.pin, &verb(&extra));
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, format!("{STAGED}\n"));
        let text = String::from_utf8(got.recv().unwrap()).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("POST /v1/system/plugin-packages HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            want
        );
    }
}

/// DENY before any connection: each malformed or missing argument, and an import flag on another verb.
#[test]
fn packages_import_checks_every_argument_before_connecting() {
    let f = Fixture::new("import-bad");
    let bad_digest = format!("sha256:{}", "AB".repeat(32));
    let cases: Vec<Vec<&str>> = vec![
        vec![
            "console",
            "packages",
            "import",
            "--reference",
            "a.nvx",
            "--digest",
            DIGEST,
        ],
        vec![
            "console", "packages", "import", "--source", PO, "--digest", DIGEST,
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a.nvx",
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            "nd_00000000000000000000000001",
            "--reference",
            "a.nvx",
            "--digest",
            DIGEST,
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "../a",
            "--digest",
            DIGEST,
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a/b",
            "--digest",
            DIGEST,
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a.nvx",
            "--digest",
            &bad_digest,
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a.nvx",
            "--digest",
            "sha256:ab",
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a.nvx",
            "--digest",
            DIGEST,
            "--size",
            "0",
        ],
        vec![
            "console",
            "packages",
            "import",
            "--source",
            PO,
            "--reference",
            "a.nvx",
            "--digest",
            DIGEST,
            "--size",
            "-1",
        ],
        vec!["console", "sources", "list", "--source", PO],
        vec!["console", "devices", "list", "--digest", DIGEST],
    ];
    for v in cases {
        let (code, _, err) = f.call(&f.pin, &v);
        assert_eq!(code, EXIT_USAGE, "{v:?}: {err}");
        assert!(no_connection(&f.l), "{v:?}: connected");
    }
}

/// A lost answer: the console read the request and closed with no response, so the import may have happened (12).
#[test]
fn a_lost_import_answer_is_outcome_unknown() {
    let f = Fixture::new("import-lost");
    let (l, cfg) = (f.l.try_clone().unwrap(), Arc::clone(&f.cfg));
    let t = std::thread::spawn(move || {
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
        let mut body = vec![0u8; 16];
        let _ = tls.read(&mut body);
        // dropped without a response
        got
    });
    let (code, _, err) = f.call(&f.pin, &verb(&[]));
    assert!(
        t.join()
            .unwrap()
            .starts_with(b"POST /v1/system/plugin-packages ")
    );
    assert_eq!(code, 12, "{err}");
}
