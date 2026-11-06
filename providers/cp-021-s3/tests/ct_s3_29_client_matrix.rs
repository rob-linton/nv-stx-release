//! CT-S3-29's client reference matrix (`schemas/s3/client-matrix.v1.toml`; SEAM-07 §9 M0 "Pin: ... client reference
//! matrix"): it names exactly one version of every client the CT-S3-29 row lists, the boto3 pin is the version botocore
//! itself wrote into the SDK SigV4 vectors, the Rust SDK pin is the workspace Cargo.lock's, the conformance suite is
//! pinned by commit, and the Cloudian reference release and its open questions are recorded.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

const MATRIX: &str = include_str!("../../../schemas/s3/client-matrix.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-07-s3-api.md");
const VECTORS: &str = include_str!("vectors/sigv4-botocore-v1.txt");
const LOCK: &str = include_str!("../../../Cargo.lock");

/// Table name (or client name) → (key → string value).
type Tables = BTreeMap<String, BTreeMap<String, String>>;

/// `[[client]]` blocks by client name, and the `[suite]`/`[cloudian]` tables, from the file's `key = "v"` lines
/// (string values only).
fn tables() -> (Tables, Tables) {
    let (mut clients, mut named) = (BTreeMap::new(), BTreeMap::new());
    let mut cur: Option<(bool, String)> = None;
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut flush = |cur: &Option<(bool, String)>, fields: &mut BTreeMap<String, String>| {
        if let Some((is_client, table)) = cur {
            let f = std::mem::take(fields);
            if *is_client {
                clients.insert(f["name"].clone(), f);
            } else {
                named.insert(table.clone(), f);
            }
        }
    };
    for line in MATRIX.lines() {
        let line = line.trim();
        if line == "[[client]]" || (line.starts_with('[') && !line.starts_with("[[")) {
            flush(&cur, &mut fields);
            cur = Some((
                line == "[[client]]",
                line.trim_matches(['[', ']']).to_owned(),
            ));
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            if cur.is_some() && v.starts_with('"') {
                fields.insert(k.trim().to_owned(), v.trim_matches('"').to_owned());
            }
        }
    }
    flush(&cur, &mut fields);
    (clients, named)
}

#[test]
fn every_ct_s3_29_client_has_one_pinned_version() {
    let row = SEAM
        .lines()
        .find(|l| l.starts_with("| CT-S3-29 |"))
        .unwrap();
    assert!(
        row.contains("AWS CLI v2, boto3, AWS SDK for Rust/Java/Go"),
        "{row}"
    );
    let (clients, _) = tables();
    let want = [
        "aws-cli-v2",
        "boto3",
        "aws-sdk-rust-s3",
        "aws-sdk-java-v2",
        "aws-sdk-go-v2-s3",
    ];
    assert_eq!(clients.keys().map(String::as_str).collect::<Vec<_>>(), {
        let mut w = want.to_vec();
        w.sort_unstable();
        w
    });
    for (name, f) in &clients {
        let v = &f["version"];
        assert!(
            !v.is_empty() && v.chars().any(|c| c.is_ascii_digit()),
            "{name}: {v}"
        );
        assert!(f["source"].starts_with("https://"), "{name}");
    }
}

#[test]
fn pins_agree_with_their_independent_sources() {
    let (clients, _) = tables();
    // botocore wrote its own version into the vectors' header line
    let header = VECTORS.lines().next().unwrap();
    let boto3 = header
        .split("boto3 ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(clients["boto3"]["version"], boto3);
    // the Rust SDK pin is the lockfile's
    let lock = LOCK
        .split("[[package]]")
        .find(|p| p.contains("\nname = \"aws-sdk-s3\"\n"))
        .unwrap();
    let locked = lock
        .split("version = \"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert_eq!(clients["aws-sdk-rust-s3"]["version"], locked);
}

#[test]
fn the_suite_and_the_cloudian_release_are_pinned() {
    let (_, named) = tables();
    let suite = &named["suite"];
    let c = &suite["commit"];
    assert!(
        c.len() == 40
            && c.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "{c}"
    );
    assert!(suite["repo"].starts_with("https://github.com/"));
    let cloudian = &named["cloudian"];
    assert!(!cloudian["release"].is_empty());
    for k in ["release_src", "api_reference", "admin_guide"] {
        assert!(cloudian[k].starts_with("https://cloudian.com/"), "{k}");
    }
    // what MVP §23 L1680 needs and the public documents do not answer stays listed for the operator
    // what MVP §23 L1680 needs and the public documents do not give is UNKNOWN, each with its needed source above it
    let lines: Vec<&str> = MATRIX.lines().collect();
    for k in [
        "release_date",
        "docs_delta_8_2_6",
        "client_matrix",
        "concurrent_writer",
        "lock_error_codes",
        "first_versions",
    ] {
        assert_eq!(cloudian[k], "UNKNOWN", "{k}");
        let at = lines
            .iter()
            .position(|l| l.starts_with(&format!("{k} ")))
            .unwrap();
        assert!(
            lines[at - 1].starts_with('#'),
            "{k}: the source it needs is named"
        );
    }
    // no text is copied from the confidential API Reference: its facts are cited by section only
    assert!(!MATRIX.contains("does not currently support"));
}
