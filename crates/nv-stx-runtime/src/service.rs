//! The shared service main's runtime builder and stop signals (WP-D0-04 task 1; SEAM-19 §3.2-§3.7, §3.13;
//! SEAM-01 §3.13).
//!
//! Every nv-stx service builds its tokio runtime with [`build_runtime`] (tokio is the only async runtime in shipped
//! artifacts, SEAM-01 §3.13) and, inside it, installs [`ShutdownSignals`] before any long startup step. systemd stops
//! a unit with `SIGTERM` (its default `KillSignal`, systemd.kill(5)) and sends `SIGKILL` after `TimeoutStopSec`
//! (SEAM-19 §3.13 renders it from the drain and fence bounds). `SIGTERM` and `SIGINT` become a
//! [`SignalEvent::Stop`] the service answers with its §3.13 drain, then exit; the exit itself is never DMA completion
//! (SEAM-19 §3.13). `SIGHUP` is not a stop: only units with `ExecReload=` reload (the HAProxy frontend, SEAM-19 §3.6
//! `UnitOp::Reload`), so it is reported as [`SignalEvent::Reload`], which a service without a reload may ignore.
//! Registering a signal replaces its default action, so after [`ShutdownSignals::install`] none of the three
//! terminates the process by itself.

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::num::NonZeroUsize;
use std::task::Poll;

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::signal::unix::{Signal, SignalKind, signal};

/// How a service's tokio runtime is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSpec {
    name: &'static str,
    worker_threads: Option<NonZeroUsize>,
    max_blocking_threads: NonZeroUsize,
}

impl RuntimeSpec {
    /// The default bound on blocking threads (file I/O, `spawn_blocking`): 64, well under tokio's default of 512, so a
    /// stuck disk cannot grow a service to hundreds of threads.
    pub const DEFAULT_MAX_BLOCKING_THREADS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(63);

    /// A multi-thread runtime for the service `name` (thread names `<name>-rt`), with tokio's default worker count
    /// (the available parallelism, which follows the unit slice's CPU quota) and
    /// [`Self::DEFAULT_MAX_BLOCKING_THREADS`].
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            worker_threads: None,
            max_blocking_threads: Self::DEFAULT_MAX_BLOCKING_THREADS,
        }
    }

    /// Exactly `n` worker threads (a ResourcePreset's CPU share, SEAM-19 §3.8).
    #[must_use]
    pub const fn with_worker_threads(mut self, n: NonZeroUsize) -> Self {
        self.worker_threads = Some(n);
        self
    }

    /// At most `n` blocking threads.
    #[must_use]
    pub const fn with_max_blocking_threads(mut self, n: NonZeroUsize) -> Self {
        self.max_blocking_threads = n;
        self
    }

    /// The service name the threads carry.
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

/// Builds the service's multi-thread runtime with I/O and timers enabled.
pub fn build_runtime(spec: &RuntimeSpec) -> Result<Runtime, RuntimeError> {
    let mut b = Builder::new_multi_thread();
    b.enable_all()
        .thread_name(format!("{}-rt", spec.name))
        .max_blocking_threads(spec.max_blocking_threads.get());
    if let Some(n) = spec.worker_threads {
        b.worker_threads(n.get());
    }
    b.build().map_err(RuntimeError::Build)
}

/// The stop request a signal carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopSignal {
    /// `SIGTERM`: systemd's stop (`systemctl stop`, a restart, the agent's supervisor).
    Terminate,
    /// `SIGINT`: an interactive stop.
    Interrupt,
}

/// What a received signal asks of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    /// Drain (SEAM-19 §3.13), then exit.
    Stop(StopSignal),
    /// `SIGHUP`: a reload request; never a stop.
    Reload,
}

/// The service's registered stop and reload signals.
#[derive(Debug)]
pub struct ShutdownSignals {
    term: Signal,
    int: Signal,
    hup: Signal,
}

impl ShutdownSignals {
    /// Registers `SIGTERM`, `SIGINT` and `SIGHUP` on the current runtime. The runtime must have its I/O driver
    /// enabled, as every [`build_runtime`] runtime does: tokio panics in `signal()` on a runtime built without I/O, and
    /// offers no way to test for it first. Call it inside the service's runtime and
    /// before any long startup step: a `SIGTERM` that arrives earlier still takes its default action (exit), which
    /// systemd counts as a stop during start. A registration failure is returned, never ignored: the service main
    /// exits non-zero rather than run without its stop path.
    pub fn install() -> Result<Self, RuntimeError> {
        if Handle::try_current().is_err() {
            return Err(RuntimeError::NoRuntime);
        }
        let reg = |kind: SignalKind, name: &'static str| {
            signal(kind).map_err(|source| RuntimeError::Signal {
                signal: name,
                source,
            })
        };
        Ok(Self {
            term: reg(SignalKind::terminate(), "SIGTERM")?,
            int: reg(SignalKind::interrupt(), "SIGINT")?,
            hup: reg(SignalKind::hangup(), "SIGHUP")?,
        })
    }

    /// The next signal event. A stop is reported before a reload when both are pending. `None` means the runtime is
    /// shutting down and no further signal can be received.
    pub async fn next(&mut self) -> Option<SignalEvent> {
        poll_fn(|cx| {
            if let Poll::Ready(v) = self.term.poll_recv(cx) {
                return Poll::Ready(v.map(|()| SignalEvent::Stop(StopSignal::Terminate)));
            }
            if let Poll::Ready(v) = self.int.poll_recv(cx) {
                return Poll::Ready(v.map(|()| SignalEvent::Stop(StopSignal::Interrupt)));
            }
            if let Poll::Ready(v) = self.hup.poll_recv(cx) {
                return Poll::Ready(v.map(|()| SignalEvent::Reload));
            }
            Poll::Pending
        })
        .await
    }
}

/// A failure to build the runtime or register a signal.
#[derive(Debug)]
pub enum RuntimeError {
    /// The tokio runtime could not be built.
    Build(io::Error),
    /// [`ShutdownSignals::install`] was called outside a tokio runtime.
    NoRuntime,
    /// A signal could not be registered.
    Signal {
        /// The signal's name.
        signal: &'static str,
        /// The registration error.
        source: io::Error,
    },
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(e) => write!(f, "cannot build the tokio runtime: {e}"),
            Self::NoRuntime => {
                f.write_str("signals must be installed inside the service's tokio runtime")
            }
            Self::Signal { signal, source } => write!(f, "cannot register {signal}: {source}"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Build(e) | Self::Signal { source: e, .. } => Some(e),
            Self::NoRuntime => None,
        }
    }
}
