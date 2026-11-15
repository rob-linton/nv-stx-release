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
//! read and the next install removes it.
//!
//! A generation is immutable: installing an existing `effective-<gen>.json` with other bytes is refused, and so is a
//! generation at or below the one `current.json` names unless it is that same file with the same bytes (an
//! idempotent retry). An authorised reapplication of earlier settings is a new generation, never a rollback (§3.10).

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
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
    generation_of(&target).map(Some).ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{CURRENT} names {}, not a sibling effective-<gen>.json",
                target.display()
            ),
        )
    })
}

/// The generation a link target or file name names: a bare `effective-<digits>.json` (no directory, no leading zero),
/// else `None`.
pub fn generation_of(target: &Path) -> Option<u64> {
    let name = target.to_str()?;
    let digits = name.strip_prefix("effective-")?.strip_suffix(".json")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) || digits.starts_with('0') {
        return None;
    }
    digits.parse().ok()
}

/// The file a role reads for `--config path` (SEAM-19 §3.5 layout `current.json -> effective-<gen>.json`): `path`
/// itself when it is not a symlink, else the sibling generation file its one link names. Any other link (an absolute
/// or `..` target, another name, a link to a link) is refused; the caller still opens the result without following
/// a symlink. A switch between this read and the open yields the previous generation, which is complete and
/// immutable.
pub fn resolve_config(path: &Path) -> io::Result<PathBuf> {
    if !fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Ok(path.to_path_buf());
    }
    let target = fs::read_link(path)?;
    if generation_of(&target).is_none() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "{} links to {}, not a sibling effective-<gen>.json",
                path.display(),
                target.display()
            ),
        ));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    Ok(dir.join(target))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn refused(msg: String) -> io::Error {
    io::Error::new(ErrorKind::AlreadyExists, msg)
}

fn remove_if_present(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes this module's temporary names left by a crash (`.effective-<gen>.json.tmp`, `.current.json.tmp`), any
/// generation. Called under the directory lock, so never another install's live file.
fn remove_leftovers(dir: &Path) -> io::Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let n = e.file_name();
        let Some(n) = n.to_str() else { continue };
        let ours = n == format!(".{CURRENT}.tmp")
            || n.strip_prefix('.')
                .and_then(|r| r.strip_suffix(".tmp"))
                .and_then(|r| generation_of(Path::new(r)))
                .is_some();
        if ours {
            remove_if_present(&e.path())?;
        }
    }
    Ok(())
}

/// Installs generation `generation` (`bytes`, already rendered and checked) in `dir` and points `current.json` at it,
/// in the crash-safe order of the module documentation. `mode` is the generation file's permission bits and `group`
/// its group (the role's account, `nvstx-<role>`, reads it; SEAM-19 §3.5: 0440), both set on the open file before it
/// gets its name, so the process umask (the agent's `UMask=0077`) never applies. Concurrent installs into one
/// directory are serialised by an exclusive `flock` on the directory. Returns the generation file's path.
pub fn install(
    dir: &Path,
    generation: u64,
    bytes: &[u8],
    mode: u32,
    group: Option<u32>,
) -> io::Result<PathBuf> {
    if generation == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "generation 0 is not a configuration generation",
        ));
    }
    // one writer at a time per role directory: the check, the write and the switch below are one step
    let lock = File::open(dir)?;
    lock.lock()?;
    let name = generation_file(generation);
    let path = dir.join(&name);
    let current = current_generation(dir)?;
    match fs::read(&path) {
        // Per SEAM-19 §3.10: a generation is immutable
        Ok(existing) if existing != bytes => {
            return Err(refused(format!("{name} exists with other bytes")));
        }
        Ok(_) if current == Some(generation) => {
            // an idempotent retry: an earlier attempt may have failed at its last directory sync
            sync_dir(dir)?;
            return Ok(path);
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Per SEAM-19 §3.10: reapplying earlier settings is a new generation, never a rollback
    if let Some(c) = current
        && generation < c
    {
        return Err(refused(format!(
            "generation {generation} is below the current {c}"
        )));
    }
    remove_leftovers(dir)?;
    if !path.exists() {
        let tmp = dir.join(format!(".{name}.tmp"));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        if let Some(g) = group {
            std::os::unix::fs::fchown(&f, None, Some(g))?;
        }
        // after the chown, which may clear mode bits; never left to the umask
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
        sync_dir(dir)?;
    }
    let link_tmp = dir.join(format!(".{CURRENT}.tmp"));
    remove_if_present(&link_tmp)?;
    // relative: the role directory can move (a test root, a chroot) without breaking the link
    symlink(&name, &link_tmp)?;
    fs::rename(&link_tmp, dir.join(CURRENT))?;
    sync_dir(dir)?;
    drop(lock);
    Ok(path)
}

#[cfg(test)]
mod tests;
