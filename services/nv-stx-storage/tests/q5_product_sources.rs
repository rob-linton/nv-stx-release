//! Q5's primary oracle (lane nv-stx's #715 round 3; D9 E2b rulings Q5): while storage's stub values stand, no write
//! may reach an opened pool. The compiler says which source files make up the product: rustc's dep-info for the
//! `nv-stx-storage` binary this test run built (with this run's features) names every file it read, through any
//! `mod`, `#[path]`, `include!` or macro, however it is spelled. Each must be one of storage's own `src/*.rs` files,
//! none may be a `tests.rs`, and each, read whole (comments included), names no write path. No skip rule, cut or
//! comment filter is involved, so none can hide a compiled write. This arm is authoritative; the text arm's skip of
//! files a parent declares `#[cfg(test)]` is advisory. The residual is code that a product `cfg` this run did not
//! build leaves out (a feature not enabled here). The text arm, `pools::tests::
//! no_write_path_reaches_an_opened_pool`, stays for code a feature this run did not build leaves out, and checks that
//! each needle is the API its defining crate declares.
#![cfg(unix)] // the uplifted binary is matched to its rustc output by inode
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The write paths no product file may name (the bare identifiers, so every call form matches), split with `concat!`
/// so this file never matches itself.
const NEEDLES: [&str; 5] = [
    concat!("write", "_records"),
    concat!("write", "_blocking"),
    concat!("start", "_write_path"),
    concat!("Put", "Session"),
    concat!("spawn", "_batch_stage"),
];

/// D9 pilot (MASTER_PLAN "INTEGRATE FIRST", with the stub digest and segment generation accepted): the PUT path is
/// product code, and these files alone may name a write path.
const PUT_PATH: [&str; 2] = ["exec/put.rs", "exec/route_put.rs"];

fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|e| panic!("harness: {}: {e}", p.display()))
}

/// rustc's own dep-info for the product binary: the `deps/nv_stx_storage-<hash>` executable that cargo uplifted to
/// `CARGO_BIN_EXE_nv-stx-storage` (the same inode, or failing that the same bytes), and its `.d` beside it. The unit
/// test binaries of the bin target share the file stem, so the match is on the file, never the name.
fn product_dep_info() -> (PathBuf, String) {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_nv-stx-storage"));
    let want = std::fs::metadata(&exe).expect("harness: the product binary");
    let deps = exe
        .parent()
        .expect("harness: the binary's directory")
        .join("deps");
    let mut found = Vec::new();
    for e in std::fs::read_dir(&deps).unwrap_or_else(|e| panic!("harness: {}: {e}", deps.display()))
    {
        let p = e.unwrap().path();
        let stem_ok = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("nv_stx_storage-") && !n.contains('.'));
        if !stem_ok {
            continue;
        }
        let m = std::fs::metadata(&p).unwrap();
        let same = (m.dev(), m.ino()) == (want.dev(), want.ino())
            || (m.len() == want.len()
                && std::fs::read(&p).unwrap() == std::fs::read(&exe).unwrap());
        if same {
            found.push(p);
        }
    }
    assert_eq!(
        found.len(),
        1,
        "harness: exactly one rustc output is the product binary {}: {found:?}",
        exe.display()
    );
    let d = found[0].with_extension("d");
    let text = std::fs::read_to_string(&d)
        .unwrap_or_else(|e| panic!("harness: dep-info {}: {e}", d.display()));
    (d, text)
}

/// B5: the service is the `nv_stx_storage` library and the binary's `main.rs` only calls it, so the product's sources
/// are the binary's dep-info and the dep-info of the library rlib it links. That rlib is the newest
/// `deps/libnv_stx_storage-<hash>.rlib` written no later than the product binary: cargo builds the library before the
/// binary that links it in the same run, and any later library build (another feature set) postdates the binary.
fn product_lib_dep_info() -> (PathBuf, String) {
    let exe = PathBuf::from(env!("CARGO_BIN_EXE_nv-stx-storage"));
    let exe_time = std::fs::metadata(&exe)
        .and_then(|m| m.modified())
        .expect("harness: the product binary's mtime");
    let deps = exe
        .parent()
        .expect("harness: the binary's directory")
        .join("deps");
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for e in std::fs::read_dir(&deps).unwrap_or_else(|e| panic!("harness: {}: {e}", deps.display()))
    {
        let p = e.unwrap().path();
        let is_rlib = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("libnv_stx_storage-") && n.ends_with(".rlib"));
        if !is_rlib {
            continue;
        }
        let t = std::fs::metadata(&p).and_then(|m| m.modified()).unwrap();
        if t <= exe_time && best.as_ref().is_none_or(|(bt, _)| t > *bt) {
            best = Some((t, p));
        }
    }
    let (_, rlib) = best.expect("harness: the library rlib the product binary links");
    let stem = rlib
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("lib"))
        .and_then(|n| n.strip_suffix(".rlib"))
        .expect("harness: an rlib name");
    let d = deps.join(format!("{stem}.d"));
    let text = std::fs::read_to_string(&d)
        .unwrap_or_else(|e| panic!("harness: dep-info {}: {e}", d.display()));
    (d, text)
}

/// The files of the dep-info's first rule (`target: dep dep ...`; a space inside a path is written `\ `), resolved
/// against the workspace root, rustc's working directory, when relative.
fn rule_files(text: &str, ws: &Path) -> Vec<PathBuf> {
    let rule = text
        .lines()
        .find(|l| !l.starts_with('#') && l.contains(": "))
        .expect("harness: a dep-info rule");
    let (_, deps) = rule.split_once(": ").expect("harness: a dep-info rule");
    deps.replace("\\ ", "\u{0}")
        .split_whitespace()
        .map(|d| {
            let p = PathBuf::from(d.replace('\u{0}', " "));
            canon(&if p.is_relative() { ws.join(p) } else { p })
        })
        .collect()
}

#[test]
fn the_product_binary_compiles_no_write_path() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ws = crate_dir.join("../..");
    let src = canon(&crate_dir.join("src"));
    let (bin_d, bin_text) = product_dep_info();
    let (d, text) = product_lib_dep_info();
    let mut read = rule_files(&bin_text, &ws);
    read.extend(rule_files(&text, &ws));
    // harness: the right files, or the check proves nothing. Every build compiles main.rs (the binary, {bin_d}),
    // lib.rs and the modules it declares with no cfg (a default build reads 9 files, a bed-config-source build more)
    assert!(
        read.contains(&canon(&src.join("main.rs"))),
        "harness: {} does not name src/main.rs",
        bin_d.display()
    );
    for always in [
        "lib.rs",
        "config.rs",
        "engines.rs",
        "exec.rs",
        "serve.rs",
        "windows.rs",
    ] {
        let f = canon(&src.join(always));
        assert!(
            read.contains(&f),
            "harness: dep-info {} names {} files, not src/{always}: {read:?}",
            d.display(),
            read.len()
        );
    }
    let put_path: Vec<PathBuf> = PUT_PATH.iter().map(|p| canon(&src.join(p))).collect();
    for f in &read {
        assert!(
            f.starts_with(&src) && f.extension().is_some_and(|x| x == "rs"),
            "the product build read {}, which is not one of storage's src/*.rs files",
            f.display()
        );
        assert!(
            f.file_name().is_none_or(|n| n != "tests.rs"),
            "the product build compiles the test file {}",
            f.display()
        );
        if put_path.contains(f) {
            continue;
        }
        let body = std::fs::read_to_string(f).unwrap();
        for (n, line) in body.lines().enumerate() {
            for needle in NEEDLES {
                assert!(
                    !line.contains(needle),
                    "{}:{}: the product binary names a write path ({needle}): {line}",
                    f.display(),
                    n + 1
                );
            }
        }
    }
}
