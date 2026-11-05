//! The agent's service main (WP-D0-04 tasks 1 and 2; SEAM-19 §3.5, §3.12 "Agent argv and the preflight's place",
//! §3.27; plan Decision 1).
//!
//! Sequence, each step's failure an exit status from `nv_stx_runtime::exit` (SEAM-19 §3.5):
//! 1. argv is exactly `--config <path>` or `--version`, else 64;
//! 2. the panic policy (`Policy::Service`, SEAM-01 §3.12);
//! 3. the runtime: 2 workers (interim; a preset CPU share later, §3.8) and a small blocking pool, because the unit
//!    sets `TasksMax=64`; a failure is 70;
//! 4. inside it, the stop signals and the notifier (`NOTIFY_SOCKET`); a failure is 70;
//! 5. `node.toml` (§3.12 step 2): 78;
//! 6. the selected preset's BOM (`preset.rs`): absent or invalid is 78;
//! 7. one probe snapshot (`probe.rs`): an unknowable required fact is 78, all of them named;
//! 8. the preflight (`facts::admit`): a mismatch is 69 (`DEP_PLATFORM_UNSUPPORTED`), every field named;
//! 9. the watchdog (OD-DEP-21), only when `WATCHDOG_USEC` is set; its liveness is a round trip through the runtime, so
//!    the ping is the only idle wakeup (§3.23) and a stalled runtime stops the pings;
//! 10. a stop signal that arrived during steps 5-9 is honoured here, before `READY=1`;
//! 11. `READY=1` (local startup only: no management listener exists yet, steps 3-10 of §3.12 are later slices, so no
//!     DCR row may score management readiness or CT-DEP-05 from it), then `STATUS=`;
//! 12. signals: a stop sends `STOPPING=1` and exits 0; a reload is logged and ignored; the end of the signal stream
//!     is 70.
//!
//! There is no periodic task other than the watchdog thread. Logging: one `tracing` event per terminal outcome plus
//! one stderr line; the SEAM-18 subscriber (installed by `nv-stx-runtime`) is owed to a later slice, so until then the
//! stderr line is what the launcher sees.

use std::ffi::OsString;
use std::fmt::Display;
use std::future::Future;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use nv_stx_runtime::exit;
use nv_stx_runtime::notify::{MAX_STATUS_BYTES, Notifier, spawn_watchdog, watchdog_interval};
use nv_stx_runtime::service::{
    RuntimeSpec, ShutdownSignals, SignalEvent, StopSignal, build_runtime,
};
use nv_stx_runtime::{Policy, install_panic_policy};

use super::{StartupError, bootstrap, facts, preset, probe};

/// The test-only probe-root flag (sealed feature `bed-probe-root`, SEAM-01 §3.5, SEAM-19 §3.12).
#[cfg(feature = "bed-probe-root")]
pub(crate) const PROBE_ROOT_FLAG: &str = "--probe-root";
/// The test-only preset-directory flag (sealed feature `bed-probe-root`).
#[cfg(feature = "bed-probe-root")]
pub(crate) const PRESET_DIR_FLAG: &str = "--preset-dir";

/// Worker threads (interim; SEAM-19 §3.8 makes this a preset CPU share).
const WORKER_THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1);
/// Blocking threads: main + 2 workers + the watchdog + these stay far under the unit's `TasksMax=64`.
const MAX_BLOCKING_THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(3);

/// The `STATUS=` text after `READY=1`.
pub(crate) const STATUS_STARTED: &str =
    "management starting: startup steps 3-10 not yet implemented (WP-D0-04 slice)";

/// What argv asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `--version`.
    Version,
    /// `--config <path>` (plus the test-only flags in a `bed-probe-root` build).
    Serve(ServeArgs),
}

/// The service's inputs from argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServeArgs {
    /// The bootstrap file (`/etc/nv-stx/node.toml` in the unit).
    pub(crate) config: PathBuf,
    /// The probed root (test-only): `/` unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) probe_root: Option<PathBuf>,
    /// The directory of `presets/` and `bom/` (test-only): [`preset::PRODUCTION_SHARE_DIR`] unless given.
    #[cfg(feature = "bed-probe-root")]
    pub(crate) preset_dir: Option<PathBuf>,
}

/// A usage error (exit 64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Usage(pub(crate) String);

impl Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "usage: nv-stx-agent --config <path> | --version ({})",
            self.0
        )
    }
}

/// Parses argv (without the program name).
///
/// # Errors
/// [`Usage`] for anything but `--version` alone or `--config <path>` once (plus, only in a `bed-probe-root` build,
/// each test-only flag at most once).
pub(crate) fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, Usage> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.len() == 1 && args.first().is_some_and(|a| a == "--version") {
        return Ok(Command::Version);
    }
    let mut config = None;
    #[cfg(feature = "bed-probe-root")]
    let (mut probe_root, mut preset_dir) = (None, None);
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        let slot: &mut Option<PathBuf> = match flag.to_str() {
            Some("--config") => &mut config,
            #[cfg(feature = "bed-probe-root")]
            Some(PROBE_ROOT_FLAG) => &mut probe_root,
            #[cfg(feature = "bed-probe-root")]
            Some(PRESET_DIR_FLAG) => &mut preset_dir,
            _ => return Err(Usage(format!("unexpected argument {flag:?}"))),
        };
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Usage(format!("{flag:?} needs a non-empty value")))?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(Usage(format!("{flag:?} given twice")));
        }
    }
    let config = config.ok_or_else(|| Usage("`--config <path>` is required".to_owned()))?;
    Ok(Command::Serve(ServeArgs {
        config,
        #[cfg(feature = "bed-probe-root")]
        probe_root,
        #[cfg(feature = "bed-probe-root")]
        preset_dir,
    }))
}

/// The service main: argv in, process exit status out.
pub(crate) fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let a = match parse_args(args) {
        Ok(Command::Version) => {
            print_version();
            return exit::OK;
        }
        Ok(Command::Serve(a)) => a,
        // SEAM-19 INV-DEP-30: a usage error exits 64, which the unit never restarts
        Err(e) => return terminal(None, exit::USAGE, None, &e),
    };
    if let Err(e) = install_panic_policy(Policy::Service) {
        return terminal(None, exit::INTERNAL, None, &e);
    }
    let spec = RuntimeSpec::new("nv-stx-agent")
        .with_worker_threads(WORKER_THREADS)
        .with_max_blocking_threads(MAX_BLOCKING_THREADS);
    let rt = match build_runtime(&spec) {
        Ok(rt) => rt,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // the watchdog's liveness probe spawns onto the runtime through this, without the agent naming a tokio type
    let handle = rt.handle().clone();
    let spawn = move |task: Box<dyn FnOnce() + Send>| {
        drop(handle.spawn(async move { task() }));
    };
    let status = rt.block_on(service(a, spawn));
    // nothing outlives the stop: no blocking task is ever left running, so this bound is never reached in practice
    rt.shutdown_timeout(Duration::from_secs(1));
    status
}

/// Steps 4-12, inside the runtime.
async fn service(a: ServeArgs, spawn: impl Fn(Box<dyn FnOnce() + Send>) + Send + 'static) -> u8 {
    let mut signals = match ShutdownSignals::install() {
        Ok(s) => s,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // NOTIFY_SOCKET and WATCHDOG_USEC are the only environment variables read (SEAM-19 §3.10)
    let notifier = match Notifier::from_env() {
        Ok(n) => n,
        Err(e) => return terminal(None, exit::INTERNAL, None, &e),
    };
    // the preflight runs before READY and before any role starts (SEAM-19 §3.27)
    if let Err(e) = preflight(&a) {
        return terminal(Some(&notifier), e.exit_code(), e.code(), &e);
    }
    // SEAM-19 OD-DEP-21: the watchdog ping is the only idle wakeup; absent WATCHDOG_USEC means no watchdog
    let watchdog = match watchdog_interval(|k| std::env::var(k).ok()) {
        Some(interval) => {
            match spawn_watchdog(notifier.clone(), interval, watchdog_alive(spawn, interval)) {
                Ok(w) => Some(w),
                Err(e) => return terminal(Some(&notifier), exit::INTERNAL, None, &e),
            }
        }
        None => None,
    };
    // a stop that arrived during startup is honoured before READY (plan-check item 9): never READY, then stop
    let mut pending = poll_once(signals.next());
    while let Some(Some(SignalEvent::Reload)) = pending {
        note_reload();
        pending = poll_once(signals.next());
    }
    if let Some(event) = pending {
        return stop(event, &notifier, watchdog);
    }
    // READY=1 means local startup is done (SEAM-19 §3.5, §3.12): no management listener yet
    if let Err(e) = notifier.ready() {
        return terminal(Some(&notifier), exit::INTERNAL, None, &e);
    }
    if let Err(e) = notifier.status(STATUS_STARTED) {
        return terminal(Some(&notifier), exit::INTERNAL, None, &e);
    }
    tracing::info!(f.status = STATUS_STARTED, "ready (local startup)");
    loop {
        match signals.next().await {
            Some(SignalEvent::Reload) => note_reload(),
            event => return stop(event, &notifier, watchdog),
        }
    }
}

/// A stop event (or the end of the signal stream) ends the service.
fn stop(
    event: Option<SignalEvent>,
    notifier: &Notifier,
    watchdog: Option<nv_stx_runtime::notify::WatchdogHandle>,
) -> u8 {
    let name = match event {
        Some(SignalEvent::Stop(StopSignal::Terminate)) => "SIGTERM",
        Some(SignalEvent::Stop(StopSignal::Interrupt)) => "SIGINT",
        Some(SignalEvent::Reload) | None => {
            drop(watchdog);
            return terminal(
                Some(notifier),
                exit::INTERNAL,
                None,
                &"the signal stream ended",
            );
        }
    };
    let sent = notifier.stopping();
    drop(watchdog);
    match sent {
        Ok(_) => terminal(None, exit::OK, None, &format!("stopped on {name}")),
        Err(e) => terminal(
            None,
            exit::INTERNAL,
            None,
            &format!("stop on {name}: STOPPING=1 not sent: {e}"),
        ),
    }
}

/// Polls `fut` once, without waiting: `Some(output)` if it is ready now. The signal future is cancel-safe
/// (`poll_recv`), so dropping it unready loses no signal.
pub(crate) fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// Steps 5-8: `node.toml`, the preset's BOM, the probe snapshot and the preflight.
pub(crate) fn preflight(a: &ServeArgs) -> Result<(), StartupError> {
    let loaded = bootstrap::load(&a.config)?;
    #[cfg(feature = "bed-probe-root")]
    let share = a
        .preset_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(preset::PRODUCTION_SHARE_DIR));
    #[cfg(not(feature = "bed-probe-root"))]
    let share = PathBuf::from(preset::PRODUCTION_SHARE_DIR);
    let bom =
        preset::resolve(&share, &loaded.config.resources.preset).map_err(StartupError::Preset)?;
    #[cfg(feature = "bed-probe-root")]
    let prober = match &a.probe_root {
        // SEAM-01 INV-WS-40: (0.62 §8.8) the sealed constructor is named by a root-anchored path, which never resolves
        // through a generic parameter or `Self`
        Some(root) => super::probe::PlatformProber::bed_probe_root(root),
        None => probe::PlatformProber::production(),
    };
    #[cfg(not(feature = "bed-probe-root"))]
    let prober = probe::PlatformProber::production();
    let snapshot = probe::snapshot(&prober).map_err(StartupError::Facts)?;
    // the admitted fact sets feed steps 3-10 (journal, identity, artifact verification) in later slices
    let (_node, _platform) = facts::admit(&bom, &snapshot)?;
    Ok(())
}

/// The watchdog's liveness probe: a no-op task spawned onto the runtime must report back within a quarter of the
/// interval. Workers that are all stuck never run it, so the ping stops and systemd restarts the unit (a blind pinger
/// would hide the hang). It runs only at the watchdog's cadence, so it adds no wakeup of its own.
pub(crate) fn watchdog_alive(
    spawn: impl Fn(Box<dyn FnOnce() + Send>) + Send + 'static,
    interval: Duration,
) -> impl Fn() -> bool + Send + 'static {
    let bound = (interval / 4).max(Duration::from_millis(1));
    move || {
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        spawn(Box::new(move || {
            let _ = tx.send(());
        }));
        rx.recv_timeout(bound).is_ok()
    }
}

fn note_reload() {
    tracing::info!("SIGHUP: reload is not supported yet; still running");
    note("SIGHUP: reload is not supported yet; still running");
}

/// One `tracing` event and one stderr line per terminal outcome (and, for a refusal under systemd, `STATUS=`);
/// returns `status`.
fn terminal(
    notifier: Option<&Notifier>,
    status: u8,
    code: Option<nv_stx_errors::ErrorCode>,
    what: &dyn Display,
) -> u8 {
    let line = match code {
        Some(c) => format!("exit {status} ({c}): {what}"),
        None => format!("exit {status}: {what}"),
    };
    // the field names of SEAM-18 §3.4 (A6): `out`, `err.code` (only when a registered code exists; the subscriber, owed,
    // adds the registry's `kind`, `retry` and `effect`), and the rest under `f`
    match (status == exit::OK, code) {
        (true, _) => {
            tracing::info!(out = "ok", f.exit_status = status, f.detail = %what, "stopped")
        }
        (false, Some(c)) => tracing::error!(
            out = "failed",
            err.code = %c,
            f.exit_status = status,
            f.detail = %what,
            "startup or service refused"
        ),
        (false, None) => tracing::error!(
            out = "failed",
            f.exit_status = status,
            f.detail = %what,
            "startup or service refused"
        ),
    }
    if let Some(n) = notifier {
        // best effort: the exit status is the outcome; the status text only explains it in `systemctl status`
        let _ = n.status(&one_line(&line));
    }
    note(&line);
    status
}

/// `text` as one status line of at most [`MAX_STATUS_BYTES`] (cut at a character boundary).
fn one_line(text: &str) -> String {
    let mut s: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut end = s.len().min(MAX_STATUS_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

#[allow(
    clippy::print_stderr,
    reason = "the launcher's outcome line; no SEAM-18 subscriber is installed yet (owed)"
)]
fn note(line: &str) {
    // a refusal can quote a value read from a file; control characters are escaped, so one note is one journal line
    // and never forges another (/check-security L2)
    let safe: String = line
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect();
    eprintln!("nv-stx-agent: {safe}");
}

#[allow(
    clippy::print_stdout,
    reason = "the --version contract is a stdout report"
)]
fn print_version() {
    use crate::build_info as b;
    println!("nv-stx-agent {}", env!("CARGO_PKG_VERSION"));
    println!("source_revision={}", b::SOURCE_REVISION);
    println!("build_profile={}", b::BUILD_PROFILE);
    println!("lock_sha256={}", b::LOCK_SHA256);
    println!("toolchain={}", b::TOOLCHAIN);
}
