//! CT-EXT-54, the EXT half's static part (SEAM-16 §3.21, INV-EXT-50: no plugin ships UI code or opens a listener or
//! route). The author SDK a plugin is built with (`nv-stx-plugin-sdk`, `-sdk-rt`, `-sdk-macros`) offers no way to open
//! a listener or register a route: its sources name no listener, network socket or route API, and its manifests pull in
//! no networking crate. The worker's one channel is the inherited `SOCK_SEQPACKET` descriptor
//! (`nv-stx-plugin-sdk-rt::generated::adopt_worker_socket`), never bound or listened on. The runtime part is
//! `sandbox::spawn::tests::allowlist::derived::ct_ext_54_a_plugin_cannot_open_a_listener` (a worker that tries is
//! killed). The descriptor-lint and secret clauses of CT-EXT-54 test SEAM-17's PCFG engine and are not covered here.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::{Path, PathBuf};

/// Source tokens that would give a plugin a listener, a network socket or a route.
const FORBIDDEN_SOURCE: &[&str] = &[
    "std::net",
    "TcpListener",
    "TcpStream",
    "UdpSocket",
    "UnixListener",
    ".listen(",
    ".accept(",
    "register_route",
];

/// Networking crates an SDK manifest must not depend on.
const FORBIDDEN_CRATES: &[&str] = &["tokio", "mio", "socket2", "hyper", "axum", "tonic", "quinn"];

const SDK_CRATES: &[&str] = &[
    "nv-stx-plugin-sdk",
    "nv-stx-plugin-sdk-rt",
    "nv-stx-plugin-sdk-macros",
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("readable source dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The forbidden source tokens `text` contains (a word-boundary match for identifiers).
fn source_hits(text: &str) -> Vec<&'static str> {
    FORBIDDEN_SOURCE
        .iter()
        .copied()
        .filter(|tok| {
            text.match_indices(tok).any(|(i, _)| {
                let before = text[..i].chars().next_back();
                let after = text[i + tok.len()..].chars().next();
                let ident = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
                tok.starts_with('.') || (!ident(before) && !ident(after))
            })
        })
        .collect()
}

/// The forbidden crates a manifest names as a dependency key (`name =` or `name.workspace`).
fn manifest_hits(text: &str) -> Vec<&'static str> {
    FORBIDDEN_CRATES
        .iter()
        .copied()
        .filter(|c| {
            text.lines().any(|l| {
                let l = l.trim_start();
                l.strip_prefix(c)
                    .is_some_and(|rest| rest.trim_start().starts_with('=') || rest.starts_with('.'))
            })
        })
        .collect()
}

#[test]
fn ct_ext_54_the_scanner_finds_what_it_forbids() {
    // positive controls: the scan is not vacuous
    assert_eq!(
        source_hits("let l = std::net::TcpListener::bind(a)?;"),
        vec!["std::net", "TcpListener"]
    );
    assert_eq!(source_hits("sock.listen(8)"), vec![".listen("]);
    assert_eq!(
        source_hits("router.register_route(r)"),
        vec!["register_route"]
    );
    assert_eq!(
        manifest_hits("[dependencies]\ntokio = { workspace = true }\n"),
        vec!["tokio"]
    );
    // and it does not fire on prose or on longer identifiers
    assert!(source_hits("the routes a binding names; MyTcpListenerConfig").is_empty());
    assert!(manifest_hits("tokio-util-docs = \"1\"").is_empty());
}

#[test]
fn ct_ext_54_the_plugin_sdk_offers_no_listener_or_route() {
    let root = crates_dir();
    let mut scanned = 0usize;
    for name in SDK_CRATES {
        let dir = root.join(name);
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).expect("SDK manifest");
        assert!(
            manifest_hits(&manifest).is_empty(),
            "{name}/Cargo.toml depends on a networking crate: {:?}",
            manifest_hits(&manifest)
        );
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        for f in files {
            let text = fs::read_to_string(&f).expect("readable source");
            let hits = source_hits(&text);
            assert!(
                hits.is_empty(),
                "{} names a listener, network socket or route API: {hits:?}",
                f.display()
            );
            scanned += 1;
        }
    }
    // NO DATA guard: the three SDK crates have sources; scanning none is not a pass
    assert!(
        scanned >= SDK_CRATES.len(),
        "NO DATA: only {scanned} SDK source files scanned"
    );
}
