//! WP-M0-14 task 4, P-41: audit spool `write` + `fdatasync` cost (WP-M0-14 design note, P-41). Test tooling, std only.
//!
//! **Workload:**
//! - 256-event / 256 KiB batches (256 events of 1 KiB) every 200 ms on absolute deadlines: the SEAM-18 OD-TEL-14
//!   sealing cadence.
//! - Each batch is one `write` followed by `fdatasync`, appended to a file the probe creates.
//! - A short control phase then writes 20 batches **without** `fdatasync`. The sync phase must be measurably slower,
//!   or the timer does not see the sync and the run is NO DATA.
//!
//! **Where it writes:**
//! - Only a subdirectory the probe creates (0700) inside `--dir`. It is removed with every file on every exit path.
//! - It never writes `/var/lib/nv-stx`, `/run/nv-stx`, any `nv-stx-meta` tree, or a data-pool root itself. The pool
//!   roots come from `--pool-root` (repeatable; the fsp01 card plans pass `/mnt/kingston1tb`), so nothing card-specific
//!   is built in and the probe runs the same on a generic host (D35).
//! - It never touches the SEAM-19 spool path `/var/lib/nv-stx/spool/<role>/`, only a directory on the same
//!   filesystem. The JSON records which filesystem, from `/proc/self/mountinfo`.
//!
//! **Bound:** at most 80 MiB per run.
//!
//! **Usage and outcomes:** `spool_fsync_probe --dir <path> [--seconds 10..=60] [--pool-root <path>]...` prints one
//! JSON line and
//! `nv-stx-p41-done` (exit 0).
//! - Exit 1, `nv-stx-p41-fail:<what>`: a refused path or bad arguments.
//! - Exit 2, `nv-stx-p41-unhealthy:<reason>`: an I/O error, an unreadable `mountinfo`, or a sync the timer cannot
//!   see. This is NO DATA.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Error = Box<dyn std::error::Error + Send + Sync>;

const BATCH_EVENTS: usize = 256;
const EVENT_BYTES: usize = 1_024;
const BATCH_BYTES: usize = BATCH_EVENTS * EVENT_BYTES; // 256 KiB
const PERIOD: Duration = Duration::from_millis(200); // [PROPOSED] SEAM-18 OD-TEL-14 default sealing cadence
const CONTROL_BATCHES: u64 = 20;
const MAX_BYTES: u64 = 80 * 1024 * 1024; // design note P-41: at most 80 MiB per run
const SECONDS_MIN: u64 = 10;
const SECONDS_MAX: u64 = 60;
/// Never written by the probe, however `--dir` is spelled.
const FORBIDDEN_PREFIXES: [&str; 8] = [
    "/var/lib/nv-stx",
    "/run/nv-stx",
    "/etc",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/usr",
];

#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p41-unhealthy:{}", self.0)
    }
}
impl std::error::Error for Unhealthy {}

#[derive(Debug)]
struct Failed(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p41-fail:{}", self.0)
    }
}
impl std::error::Error for Failed {}

fn unhealthy(r: &str) -> Error {
    Box::new(Unhealthy(r.to_owned()))
}
fn failed(r: &str) -> Error {
    Box::new(Failed(r.to_owned()))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("{e}");
            if e.downcast_ref::<Unhealthy>().is_some() {
                std::process::ExitCode::from(2)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

/// Why a canonical directory may not hold the probe's files, or `None` if it may.
fn refusal(canonical: &Path, pool_roots: &[PathBuf]) -> Option<&'static str> {
    if canonical == Path::new("/") {
        return Some("root");
    }
    if FORBIDDEN_PREFIXES.iter().any(|p| canonical.starts_with(p)) {
        return Some("system-or-nv-stx-path");
    }
    if pool_roots.iter().any(|r| canonical == r) {
        return Some("pool-root");
    }
    if canonical
        .components()
        .any(|c| c == Component::Normal("nv-stx-meta".as_ref()))
    {
        return Some("nv-stx-meta");
    }
    None
}

/// A `--pool-root` as compared: its real path when it exists (so a symlinked spelling still matches), otherwise as
/// given.
fn pool_root(p: &str) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p))
}

/// Canonicalizes `--dir` (following symlinks) and applies [`refusal`] to the real path.
fn check_dir(dir: &str, pool_roots: &[PathBuf]) -> Result<PathBuf, Error> {
    let canonical = std::fs::canonicalize(dir).map_err(|e| failed(&format!("dir:{e}")))?;
    if !canonical.is_dir() {
        return Err(failed("dir-not-a-directory"));
    }
    if let Some(why) = refusal(&canonical, pool_roots) {
        return Err(failed(&format!("dir-refused:{why}")));
    }
    Ok(canonical)
}

/// The probe's own subdirectory: created here (fails if it exists), removed with its files on drop. The `--dir`
/// parent is never removed.
struct Workspace(PathBuf);

impl Workspace {
    fn create(parent: &Path) -> Result<Self, Error> {
        #[allow(clippy::disallowed_methods)]
        // a unique name only; nothing is decided from the wall clock
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = parent.join(format!("nvstx-p41-{}-{ns}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|e| unhealthy(&format!("workspace:{e}")))?;
        Ok(Self(p))
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `(mount point, fs type, source)` of the mount holding `path` (longest mount-point prefix in `mountinfo`).
fn mount_of(mountinfo: &str, path: &Path) -> Option<(String, String, String)> {
    let mut best: Option<(String, String, String)> = None;
    for line in mountinfo.lines() {
        // a line that does not parse is skipped, never the end of the lookup
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mp) = pre.split(' ').nth(4) else {
            continue;
        };
        let mut post = post.split(' ');
        let (Some(fstype), Some(source)) = (post.next(), post.next()) else {
            continue;
        };
        let longer = best.as_ref().is_none_or(|b| mp.len() >= b.0.len());
        if path.starts_with(mp) && longer {
            best = Some((mp.to_owned(), fstype.to_owned(), source.to_owned()));
        }
    }
    best
}

fn json_str(s: &str) -> String {
    serde_json::Value::from(s).to_string()
}

fn pct(sorted: &[u64], p: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let i = sorted.len().saturating_sub(1).saturating_mul(p) / 100;
    sorted.get(i).copied().unwrap_or(0)
}

fn dist(v: &[u64]) -> String {
    let mut s = v.to_vec();
    s.sort_unstable();
    format!(
        "{{\"n\":{},\"p50\":{},\"p95\":{},\"p99\":{},\"max\":{}}}",
        s.len(),
        pct(&s, 50),
        pct(&s, 95),
        pct(&s, 99),
        s.last().copied().unwrap_or(0)
    )
}

#[derive(Default)]
struct Phase {
    write_ns: Vec<u64>,
    sync_ns: Vec<u64>,
    total_ns: Vec<u64>,
    bytes: u64,
    missed_slots: u64,
}

impl Phase {
    fn json(&self) -> String {
        format!(
            "{{\"batches\":{},\"bytes\":{},\"missed_slots\":{},\"write_ns\":{},\"sync_ns\":{},\"total_ns\":{}}}",
            self.total_ns.len(),
            self.bytes,
            self.missed_slots,
            dist(&self.write_ns),
            dist(&self.sync_ns),
            dist(&self.total_ns)
        )
    }
    fn p50_total(&self) -> u64 {
        let mut s = self.total_ns.clone();
        s.sort_unstable();
        pct(&s, 50)
    }
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// `batches` batches at the 200 ms cadence into a new file; with `sync`, each batch ends with `fdatasync`.
fn phase(file: &Path, batches: u64, sync: bool) -> Result<Phase, Error> {
    let mut f: File = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|e| unhealthy(&format!("open:{e}")))?;
    // 256 events of 1 KiB, each with a sequence header so pages are not identical
    let mut buf = vec![0u8; BATCH_BYTES];
    let mut out = Phase::default();
    let t0 = Instant::now();
    for b in 0..batches {
        let due = t0
            .checked_add(PERIOD.saturating_mul(u32::try_from(b).unwrap_or(u32::MAX)))
            .unwrap_or(t0);
        let now = Instant::now();
        if now < due {
            std::thread::sleep(due.saturating_duration_since(now));
        } else if now.saturating_duration_since(due) >= PERIOD {
            out.missed_slots = out.missed_slots.saturating_add(1);
        }
        for (i, ev) in buf.chunks_mut(EVENT_BYTES).enumerate() {
            let tag = b
                .saturating_mul(1_000)
                .saturating_add(u64::try_from(i).unwrap_or(0))
                .to_le_bytes();
            if let Some(head) = ev.get_mut(..8) {
                head.copy_from_slice(&tag);
            }
        }
        let start = Instant::now();
        f.write_all(&buf)
            .map_err(|e| unhealthy(&format!("write:{e}")))?;
        let written = Instant::now();
        if sync {
            f.sync_data()
                .map_err(|e| unhealthy(&format!("fdatasync:{e}")))?;
        }
        let done = Instant::now();
        out.write_ns
            .push(ns(written.saturating_duration_since(start)));
        out.sync_ns
            .push(ns(done.saturating_duration_since(written)));
        out.total_ns.push(ns(done.saturating_duration_since(start)));
        out.bytes = out
            .bytes
            .saturating_add(u64::try_from(BATCH_BYTES).unwrap_or(u64::MAX));
    }
    Ok(out)
}

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut dir = None;
    let mut seconds = SECONDS_MAX;
    let mut pool_roots: Vec<PathBuf> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it
            .next()
            .ok_or_else(|| failed(&format!("{a} needs a value")))?;
        match a.as_str() {
            "--dir" => dir = Some(v.clone()),
            "--seconds" => {
                seconds = v.parse().map_err(|_| failed("--seconds: not a number"))?;
                if !(SECONDS_MIN..=SECONDS_MAX).contains(&seconds) {
                    return Err(failed("--seconds must be 10..=60"));
                }
            }
            "--pool-root" => {
                if !v.starts_with('/') {
                    return Err(failed("--pool-root must be an absolute path"));
                }
                pool_roots.push(pool_root(v));
            }
            _ => return Err(failed(&format!("unknown argument {a}"))),
        }
    }
    let dir = check_dir(
        &dir.ok_or_else(|| failed("--dir is required"))?,
        &pool_roots,
    )?;
    let batches = seconds.saturating_mul(5);
    let total = batches
        .saturating_add(CONTROL_BATCHES)
        .saturating_mul(u64::try_from(BATCH_BYTES).unwrap_or(u64::MAX));
    if total > MAX_BYTES {
        return Err(failed("byte-bound"));
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| unhealthy(&format!("mountinfo:{e}")))?;
    let (mp, fstype, source) =
        mount_of(&mountinfo, &dir).ok_or_else(|| unhealthy("mount-not-found"))?;
    let ws = Workspace::create(&dir)?;
    let synced = phase(&ws.0.join("spool-sync.bin"), batches, true)?;
    let control = phase(&ws.0.join("spool-nosync.bin"), CONTROL_BATCHES, false)?;
    drop(ws);
    let roots = pool_roots
        .iter()
        .map(|r| json_str(&r.display().to_string()))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"probe\":\"P-41\",\"dir\":{},\"pool_roots\":[{roots}],\
         \"mount\":{{\"point\":{},\"fstype\":{},\"source\":{}}},\
         \"batch_bytes\":{BATCH_BYTES},\"period_ms\":{},\"sync\":{},\"control_nosync\":{}}}",
        // strings from the file system are JSON-escaped, so an odd path never breaks the evidence line
        json_str(&dir.display().to_string()),
        json_str(&mp),
        json_str(&fstype),
        json_str(&source),
        PERIOD.as_millis(),
        synced.json(),
        control.json()
    );
    // design note P-41: a run without fdatasync must be measurably faster, or the timer does not see the sync
    if synced.p50_total() < control.p50_total().saturating_mul(2) {
        return Err(unhealthy("sync-not-observed"));
    }
    println!("nv-stx-p41-done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p41_refuses_system_pool_root_and_meta_paths() {
        // the fsp01 card plans pass this pool root (`--pool-root /mnt/kingston1tb`)
        let card = [PathBuf::from("/mnt/kingston1tb")];
        for p in [
            "/",
            "/var/lib/nv-stx",
            "/var/lib/nv-stx/spool/lb",
            "/run/nv-stx/x",
            "/etc",
            "/mnt/kingston1tb",
            "/mnt/kingston1tb/nv-stx-meta",
            "/mnt/kingston1tb/nv-stx-meta/tikv",
            "/home/ubuntu/nv-stx-meta/x",
        ] {
            assert!(refusal(Path::new(p), &card).is_some(), "{p}");
        }
        // the permitted half: a run scratch directory and a subdirectory of the pool filesystem
        for p in [
            "/home/ubuntu/nv-stx-run-m0-tel-p41-spool-boot-r1",
            "/mnt/kingston1tb/nv-stx-scratch",
            "/tmp/x",
            "/var/lib/nv-stx-other",
        ] {
            assert_eq!(refusal(Path::new(p), &card), None, "{p}");
        }
    }

    #[test]
    fn p41_generic_host_refusals_hold_without_a_pool_root() {
        // D35: with no --pool-root (a generic host) the system and nv-stx-meta refusals still hold
        for p in ["/", "/var/lib/nv-stx/x", "/etc", "/srv/data/nv-stx-meta/pd"] {
            assert!(refusal(Path::new(p), &[]).is_some(), "{p}");
        }
        // and nothing card-specific is refused: the fsp01 pool root is an ordinary path there
        assert_eq!(refusal(Path::new("/mnt/kingston1tb"), &[]), None);
        assert_eq!(refusal(Path::new("/srv/data/nv-stx-scratch"), &[]), None);
        // a generic host's own pool root, when given, is refused and its subdirectories are allowed
        let generic = [PathBuf::from("/srv/data")];
        assert_eq!(refusal(Path::new("/srv/data"), &generic), Some("pool-root"));
        assert_eq!(
            refusal(Path::new("/srv/data/nv-stx-scratch"), &generic),
            None
        );
    }

    #[test]
    fn p41_check_dir_canonicalizes_before_refusing() {
        let base = std::env::temp_dir().join(format!("p41-test-{}", std::process::id()));
        std::fs::create_dir_all(base.join("nv-stx-meta/a")).unwrap();
        // a spelling with `..` that resolves into nv-stx-meta is refused
        let sneaky = base.join("nv-stx-meta/a/../a");
        assert!(check_dir(sneaky.to_str().unwrap(), &[]).is_err());
        // the base itself is fine
        assert!(check_dir(base.to_str().unwrap(), &[]).is_ok());
        // a symlink pointing into nv-stx-meta is refused after canonicalization
        let link = base.join("link");
        std::os::unix::fs::symlink(base.join("nv-stx-meta"), &link).unwrap();
        assert!(check_dir(link.to_str().unwrap(), &[]).is_err());
        // a --pool-root given through a symlink still refuses the real pool root
        let pool = base.join("pool");
        std::fs::create_dir_all(&pool).unwrap();
        let pool_link = base.join("pool-link");
        std::os::unix::fs::symlink(&pool, &pool_link).unwrap();
        let roots = [pool_root(pool_link.to_str().unwrap())];
        assert!(check_dir(pool.to_str().unwrap(), &roots).is_err());
        assert!(check_dir(pool.join(".").to_str().unwrap(), &roots).is_err());
        std::fs::create_dir_all(pool.join("scratch")).unwrap();
        assert!(check_dir(pool.join("scratch").to_str().unwrap(), &roots).is_ok());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn p41_workspace_removes_only_itself() {
        let parent = std::env::temp_dir().join(format!("p41-ws-{}", std::process::id()));
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(parent.join("keep.txt"), b"x").unwrap();
        let ws = Workspace::create(&parent).unwrap();
        let inner = ws.0.clone();
        std::fs::write(inner.join("f"), b"y").unwrap();
        drop(ws);
        assert!(!inner.exists());
        assert!(
            parent.join("keep.txt").exists(),
            "the parent is never removed"
        );
        std::fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn p41_mount_lookup_takes_the_longest_prefix() {
        let mi = "22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
                  40 22 259:5 / /mnt/kingston1tb rw,relatime shared:9 - xfs /dev/nvme1n1 rw\n";
        assert_eq!(
            mount_of(mi, Path::new("/mnt/kingston1tb/nv-stx-scratch")),
            Some((
                "/mnt/kingston1tb".into(),
                "xfs".into(),
                "/dev/nvme1n1".into()
            ))
        );
        assert_eq!(
            mount_of(mi, Path::new("/home/ubuntu/run")),
            Some(("/".into(), "ext4".into(), "/dev/nvme0n1p2".into()))
        );
    }

    #[test]
    fn p41_report_strings_are_json_escaped() {
        let s = json_str("/tmp/a\"b\\c");
        let back: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(back, serde_json::Value::from("/tmp/a\"b\\c"));
    }

    #[test]
    fn p41_default_run_fits_the_byte_bound_exactly() {
        let total = (SECONDS_MAX * 5 + CONTROL_BATCHES) * BATCH_BYTES as u64;
        assert_eq!(total, MAX_BYTES);
    }
}
