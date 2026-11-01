//! Private helpers of the pipeline: hashing, file walking, subprocesses and Cargo.lock checksums. Copies of the
//! `tools/xtask` `util` functions of the same names (xtask keeps its own; moving them would touch every xtask module).

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Lower-case hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lower-case hex SHA-256 of a file.
pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    Ok(sha256_hex(
        &std::fs::read(path).with_context(|| format!("reading {}", path.display()))?,
    ))
}

/// Reads a UTF-8 file.
pub(crate) fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Directory names never walked (build output, VCS, nested build dirs, local captures).
const SKIP_DIRS: &[&str] = &["target", ".git", ".nv-stx-dev", "node_modules", "build"];

/// Every file under `dir` (sorted), skipping build output and VCS directories.
pub(crate) fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            match e.file_type() {
                Ok(t) if t.is_dir() => {
                    if !SKIP_DIRS.contains(&name.as_str()) {
                        stack.push(p);
                    }
                }
                Ok(t) if t.is_file() => out.push(p),
                _ => {}
            }
        }
    }
    out.sort();
    out
}

/// `path` relative to `root`, with `/` separators.
pub(crate) fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Runs a command and returns its stdout; fails with stderr on a non-zero exit.
pub(crate) fn run_capture(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().with_context(|| format!("spawning {cmd:?}"))?;
    if !out.status.success() {
        bail!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `(name, version) -> checksum` of the registry packages of a Cargo.lock (path packages carry no checksum).
pub(crate) fn lock_checksums(text: &str) -> Result<BTreeMap<(String, String), String>> {
    let v: toml::Value = toml::from_str(text).context("parsing Cargo.lock")?;
    let mut out = BTreeMap::new();
    for p in v
        .get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
    {
        let s = |k: &str| p.get(k).and_then(|x| x.as_str()).map(str::to_owned);
        if let Some(c) = s("checksum") {
            out.insert(
                (
                    s("name").unwrap_or_default(),
                    s("version").unwrap_or_default(),
                ),
                c,
            );
        }
    }
    Ok(out)
}
