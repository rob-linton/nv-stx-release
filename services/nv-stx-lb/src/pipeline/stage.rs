//! WP-D0-11 (S1.11) PR-2b, the bed build: the lb's stage meters to its spool (SEAM-18 §3.12.1 `nv-stx.stage-meter.v1`;
//! SEAM-19 0.46 §3.9 spool rule). Lb owner: nv-stx8 (WP-D0-16).
//!
//! - [`LbMeters`]: `Stage::Ingest`, a PUT body's lb-side intake (read from the client, validated, posted to storage;
//!   storage's write, sync and commit are not in it, they are storage's `stage` and `publish`), its decoded bytes and
//!   the time from the first body read to the validator's end; `Stage::Emit`, a streamed GET's bytes to the client and
//!   the time from the exec call to the last window.
//! - `identity.files.stage_spool` (optional, bed only): absent writes nothing. A configured spool is refused outside a
//!   dev trust domain ([`admit`]), like the endpoint directory. The bed points it at `<pool mount>/nv-stx-spool/lb`.
//! - [`StageSpool::start`]: one thread writes one line per stage every [`EXPORT_INTERVAL`] (and a last one on stop) to
//!   `<dir>/stage-meter.v1.jsonl`, rotated once to `.1` before a write that would pass [`SPOOL_FILE_CAP`]. The
//!   directory is created 0700 and the file 0600, and neither is followed through a symlink. A spool that cannot be
//!   opened is a warning and the lb serves without it; a write error is logged and ends the writer only.
//! - The lines carry stage names and counters at system scope only (SEAM-18 INV-TEL-09).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_telemetry::stage::{RunLabel, Stage, StageLine, StageMeter};

use crate::config::{LbConfigError, field};

/// The config key.
const KEY: &str = "identity.files.stage_spool";
/// The stage-line file in the spool directory.
pub(crate) const STAGE_FILE: &str = "stage-meter.v1.jsonl";
/// One file's cap before it is rotated to `.1`: the spool holds at most twice this.
pub(crate) const SPOOL_FILE_CAP: u64 = 4 << 20;
/// How often a line per stage is written.
pub(crate) const EXPORT_INTERVAL: Duration = Duration::from_secs(10);
/// The run label of the lb's lines.
const RUN: &str = "lb";

/// The lb's two stage meters (module doc).
#[derive(Debug, Default)]
pub(crate) struct LbMeters {
    pub(crate) ingest: StageMeter,
    pub(crate) emit: StageMeter,
}

/// The pipeline's meters and, when a spool is configured, the writer that keeps them on disk.
#[derive(Debug, Default)]
pub(crate) struct LbStage {
    pub(crate) meters: Arc<LbMeters>,
    /// Held only to keep the writer running; dropping it writes a last tick and stops it.
    pub(crate) _spool: Option<StageSpool>,
}

/// `identity.files.stage_spool`, admitted for `trust_domain`.
///
/// # Errors
/// A field refusal outside a dev trust domain.
pub(crate) fn admit(path: &Path, trust_domain: &str) -> Result<PathBuf, LbConfigError> {
    if !is_dev_trust_domain(trust_domain) {
        return Err(field(KEY, "refused outside a dev trust domain (bed only)"));
    }
    Ok(path.to_path_buf())
}

/// The stage lines' file: appended, rotated once at its cap.
struct SpoolFile {
    path: PathBuf,
    file: File,
    len: u64,
    cap: u64,
}

impl SpoolFile {
    fn open_file(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(path)
    }

    fn open(dir: &Path, cap: u64) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::other(
                "the spool directory is a symlink or not a directory",
            ));
        }
        let path = dir.join(STAGE_FILE);
        let file = Self::open_file(&path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            len,
            cap,
        })
    }

    /// Appends `bytes`, first rotating the file to `.1` if they would take it past the cap.
    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.len > 0 && self.len.saturating_add(n) > self.cap {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            fs::rename(&self.path, old)?;
            self.file = Self::open_file(&self.path)?;
            self.len = 0;
        }
        self.file.write_all(bytes)?;
        self.len = self.len.saturating_add(n);
        Ok(())
    }
}

/// The stop signal: `true` once a stop is requested.
type Stop = Arc<(Mutex<bool>, Condvar)>;

/// A running spool writer; dropping it writes a last line per stage and stops it.
#[derive(Debug)]
pub(crate) struct StageSpool {
    stop: Stop,
    handle: Option<JoinHandle<()>>,
}

impl StageSpool {
    /// Starts the writer of `meters` into `dir`, every `interval`.
    ///
    /// # Errors
    /// The spool cannot be opened, or the thread cannot be spawned.
    pub(crate) fn start(dir: &Path, meters: Arc<LbMeters>, interval: Duration) -> io::Result<Self> {
        Self::start_capped(dir, meters, interval, SPOOL_FILE_CAP)
    }

    fn start_capped(
        dir: &Path,
        meters: Arc<LbMeters>,
        interval: Duration,
        cap: u64,
    ) -> io::Result<Self> {
        let mut file = SpoolFile::open(dir, cap)?;
        let run = RunLabel::new(RUN).map_err(|_| io::Error::other("invalid run label"))?;
        let stop: Stop = Arc::new((Mutex::new(false), Condvar::new()));
        let signal = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("nvstx-lb-stage".into())
            .spawn(move || {
                let start = Instant::now();
                let mut seq = 0u64;
                let mut last_t = None;
                let mut buf = String::with_capacity(1024);
                let (lock, cvar) = &*signal;
                loop {
                    let t_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    // t_ns strictly increases per tick; an equal time carries no interval and is skipped, never clamped
                    if last_t.is_none_or(|l| t_ns > l) {
                        last_t = Some(t_ns);
                        buf.clear();
                        for (stage, meter) in [(Stage::Ingest, &meters.ingest), (Stage::Emit, &meters.emit)] {
                            seq = seq.saturating_add(1);
                            StageLine {
                                run: run.clone(),
                                seq,
                                t_ns,
                                stage,
                                concurrency: NonZeroU32::MIN,
                                counters: meter.snapshot(),
                            }
                            .write(&mut buf);
                            buf.push('\n');
                        }
                        if let Err(e) = file.append(buf.as_bytes()) {
                            tracing::warn!(error = %e, "lb: the stage spool write failed; the lb serves without it");
                            return;
                        }
                    }
                    let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    if *guard {
                        return;
                    }
                    let (guard, _) = cvar
                        .wait_timeout_while(guard, interval, |stop| !*stop)
                        .unwrap_or_else(PoisonError::into_inner);
                    // a stop still writes this last tick (the loop's top), then returns at the check above
                    drop(guard);
                }
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for StageSpool {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop;
        *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
        cvar.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_telemetry::stage::parse_line;
    use std::os::unix::fs::PermissionsExt as _;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-lb-stage-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// The writer puts parseable ingest and emit lines, with the meters' counts, into a 0700 directory's 0600 file.
    #[test]
    fn the_lb_meters_reach_the_spool() {
        let dir = temp("lines").join("nv-stx-spool").join("lb");
        let meters = Arc::new(LbMeters::default());
        meters.ingest.record(4096, Duration::from_millis(2));
        meters.emit.record(8192, Duration::from_millis(1));
        let spool =
            StageSpool::start(&dir, Arc::clone(&meters), Duration::from_millis(10)).unwrap();
        std::thread::sleep(Duration::from_millis(40));
        drop(spool);
        let text = fs::read_to_string(dir.join(STAGE_FILE)).unwrap();
        let lines: Vec<StageLine> = text.lines().map(|l| parse_line(l).unwrap()).collect();
        assert!(lines.len() >= 4, "{text}");
        let last = |s: Stage| {
            lines
                .iter()
                .rev()
                .find(|l| l.stage == s)
                .unwrap()
                .counters
                .bytes
        };
        assert_eq!((last(Stage::Ingest), last(Stage::Emit)), (4096, 8192));
        assert!(lines.iter().all(|l| l.run.as_str() == "lb"));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&dir.join(STAGE_FILE))), (0o700, 0o600));
        let _ = fs::remove_dir_all(dir.parent().unwrap().parent().unwrap());
    }

    /// The file is rotated to `.1` at its cap, so the spool stays bounded.
    #[test]
    fn the_lb_spool_rotates_at_the_cap() {
        let dir = temp("rotate");
        let spool =
            StageSpool::start_capped(&dir, Arc::default(), Duration::from_millis(1), 600).unwrap();
        std::thread::sleep(Duration::from_millis(40));
        drop(spool);
        assert!(dir.join(format!("{STAGE_FILE}.1")).exists());
        assert!(fs::metadata(dir.join(STAGE_FILE)).unwrap().len() <= 600);
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY: a configured stage spool is refused outside a dev trust domain. ALLOW: a dev trust domain admits it.
    #[test]
    fn a_stage_spool_is_admitted_on_a_dev_trust_domain_only() {
        let p = Path::new("/mnt/pool/nv-stx-spool/lb");
        let e = admit(p, "prod-t1").unwrap_err();
        assert!(format!("{e:?}").contains(KEY), "{e:?}");
        assert_eq!(admit(p, "dev-t1").unwrap(), p);
    }
}
