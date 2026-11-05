//! The host's footprint sources: `std::fs` and `/usr/bin/systemctl show` (no shell, no new dependency).

use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

use super::sources::{FootprintSources, Reading};

/// systemctl, by absolute path (never looked up on `PATH`).
const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// The largest source file read (`mountinfo` is the largest; cgroup and `smaps_rollup` files are a few hundred bytes).
const MAX_FILE_BYTES: u64 = 1 << 20;
/// One byte past the bound, so a larger file is seen and refused rather than truncated.
const READ_LIMIT: u64 = MAX_FILE_BYTES + 1;

/// The host's sources.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HostSources;

impl FootprintSources for HostSources {
    fn read_file(&self, path: &Path) -> io::Result<String> {
        let mut text = String::new();
        File::open(path)?
            .take(READ_LIMIT)
            .read_to_string(&mut text)?;
        if u64::try_from(text.len()).map_or(true, |n| n > MAX_FILE_BYTES) {
            return Err(io::Error::other("source file larger than the bound"));
        }
        Ok(text)
    }

    fn systemctl_show(&self, unit: &str, props: &[&str]) -> io::Result<String> {
        // A fixed argv with a cleared environment: no shell, no PATH lookup, no inherited locale or pager.
        let out = Command::new(SYSTEMCTL)
            .env_clear()
            .arg("show")
            .arg("-p")
            .arg(props.join(","))
            .arg("--")
            .arg(unit)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other("systemctl show exited non-zero"));
        }
        String::from_utf8(out.stdout)
            .map_err(|_| io::Error::other("systemctl show output is not UTF-8"))
    }

    fn dir_apparent_size(&self, path: &Path) -> Reading<u64> {
        apparent_size(path)
    }

    /// Milliseconds since this process's first footprint reading, on `std::time::Instant` (`CLOCK_MONOTONIC` on
    /// Linux). The origin is process-local, so these values compare only within one agent process; the report uses
    /// only their difference (`interval_s`). The agent has no first-party route to the raw clock (no `libc` or
    /// `rustix` edge).
    fn monotonic_ms(&self) -> Option<u64> {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        u64::try_from(ORIGIN.get_or_init(Instant::now).elapsed().as_millis()).ok()
    }

    fn wall_unix_millis(&self) -> Option<u64> {
        // The interval's wall ends are a report label (with `wall_quality`), never an input to a time decision, so
        // the system clock is read directly rather than through SEAM-06's trusted time.
        #[allow(
            clippy::disallowed_methods,
            reason = "the footprint interval's wall ends are a report label, never a time decision"
        )]
        let now = std::time::SystemTime::now();
        now.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
    }

    fn path_exists(&self, path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok()
    }
}

/// The apparent size of a tree: the sum of `len()` over the root and every entry below it, read with
/// `symlink_metadata`, so a link counts its own size and is never followed (a loop or a link out of the tree cannot
/// inflate the sum). Any entry that cannot be read makes the whole size unavailable, never a partial sum.
pub(super) fn apparent_size(root: &Path) -> Reading<u64> {
    let meta = fs::symlink_metadata(root).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "missing",
        _ => "unreadable",
    })?;
    let mut total = meta.len();
    if !meta.is_dir() {
        return Ok(total);
    }
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).map_err(|_| "unreadable")? {
            let path = entry.map_err(|_| "unreadable")?.path();
            let meta = fs::symlink_metadata(&path).map_err(|_| "unreadable")?;
            total = total.checked_add(meta.len()).ok_or("overflow")?;
            if meta.is_dir() {
                pending.push(path);
            }
        }
    }
    Ok(total)
}
