//! Installing a role's effective configuration generation (SEAM-19 §3.10): `/var/lib/nv-stx/services/<role>/
//! effective-<gen>.json`, and `current.json`, the role's `--config`, a symlink to that sibling.
//!
//! The bytes are rendered by `nv_stx_config::effective::render`; this module only puts them on disk, crash-safe, in
//! this order:
//! 1. write `.effective-<gen>.json.tmp` (created new, with the caller's mode) and `fsync` it;
//! 2. rename it to `effective-<gen>.json` and `fsync` the directory;
//! 3. create the symlink `.current.json.tmp` → `effective-<gen>.json`, rename it over `current.json` and `fsync` the
//!    directory again.
//!
//! A reader of `current.json` therefore sees either the previous generation or the new one, each complete, and never
//! a partial file: the generation file is whole and durable before any name it can be read through exists, and the
//! switch is one `rename(2)`. After a crash, `current.json` names a complete generation; a leftover `.tmp` is never
//! read and the next install replaces it.
//!
//! A generation is immutable: installing an existing `effective-<gen>.json` with other bytes is refused, and so is a
//! generation at or below the one `current.json` names unless it is that same file with the same bytes (an
//! idempotent retry). An authorised reapplication of earlier settings is a new generation, never a rollback (§3.10).

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::{Path, PathBuf};

/// The role's `--config` name in its directory.
pub const CURRENT: &str = "current.json";

/// The file name of generation `generation`: `effective-<gen>.json`.
pub fn generation_file(generation: u64) -> String {
    format!("effective-{generation}.json")
}

/// The generation `current.json` names, if it is a symlink to a sibling `effective-<digits>.json`; `None` when there
/// is no `current.json`. Any other `current.json` (a regular file, another target) is an error: this module never
/// replaces what it did not write.
pub fn current_generation(dir: &Path) -> io::Result<Option<u64>> {
    let target = match fs::read_link(dir.join(CURRENT)) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    parse_generation_file(&target).map(Some).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{CURRENT} names {}, not a sibling effective-<gen>.json",
                target.display()
            ),
        )
    })
}

fn parse_generation_file(target: &Path) -> Option<u64> {
    let name = target.to_str()?;
    let digits = name.strip_prefix("effective-")?.strip_suffix(".json")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn refused(msg: String) -> io::Error {
    io::Error::new(ErrorKind::AlreadyExists, msg)
}

/// Installs generation `generation` (`bytes`, already rendered and checked) in `dir` and points `current.json` at it,
/// in the crash-safe order of the module documentation. `mode` is the generation file's permission bits (the role's
/// account reads it). Returns the generation file's path.
pub fn install(dir: &Path, generation: u64, bytes: &[u8], mode: u32) -> io::Result<PathBuf> {
    if generation == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "generation 0 is not a configuration generation",
        ));
    }
    let name = generation_file(generation);
    let path = dir.join(&name);
    let current = current_generation(dir)?;
    match fs::read(&path) {
        // SEAM-19 §3.10: a generation is immutable
        Ok(existing) if existing != bytes => {
            return Err(refused(format!("{name} exists with other bytes")));
        }
        Ok(_) if current == Some(generation) => return Ok(path),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // SEAM-19 §3.10: reapplying earlier settings is a new generation, never a rollback
    if let Some(c) = current
        && generation < c
    {
        return Err(refused(format!(
            "generation {generation} is below the current {c}"
        )));
    }
    if !path.exists() {
        let tmp = dir.join(format!(".{name}.tmp"));
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
        sync_dir(dir)?;
    }
    let link_tmp = dir.join(format!(".{CURRENT}.tmp"));
    match fs::remove_file(&link_tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // relative: the role directory can move (a test root, a chroot) without breaking the link
    symlink(&name, &link_tmp)?;
    fs::rename(&link_tmp, dir.join(CURRENT))?;
    sync_dir(dir)?;
    Ok(path)
}

#[cfg(test)]
mod tests;
