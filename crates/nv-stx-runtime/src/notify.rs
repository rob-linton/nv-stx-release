//! systemd readiness notification and the watchdog (SEAM-19 §3.5, §3.12 step 7; OD-DEP-21).
//!
//! * The only environment variables read are `NOTIFY_SOCKET` and `WATCHDOG_USEC` (SEAM-19 §3.10: environment
//!   variables are not a configuration layer). `WATCHDOG_PID` is not read; `NotifyAccess=main` scopes it already.
//! * Without `NOTIFY_SOCKET` the process is not supervised by systemd and every message returns
//!   [`Sent::NotSupervised`], never a pretended delivery.
//! * The watchdog pinger sends `WATCHDOG=1` only while the caller's liveness probe holds. A stalled service loop
//!   therefore stops the pings and systemd restarts the unit; a blind pinger would hide the hang.

use std::io;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::JoinHandle;
use std::time::Duration;

/// The longest `STATUS=` text sent, so one status always fits a datagram.
pub const MAX_STATUS_BYTES: usize = 1024;

/// Where readiness messages go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notifier {
    /// `NOTIFY_SOCKET` is absent: not started by systemd with `Type=notify`.
    NotSupervised,
    /// A filesystem socket path.
    Path(PathBuf),
    /// A Linux abstract socket name (the variable's leading `@`, without it).
    Abstract(Vec<u8>),
}

/// The outcome of a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// The datagram reached the notification socket.
    Delivered,
    /// Not supervised: nothing was sent.
    NotSupervised,
}

/// Why a notification could not be sent.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotifyError {
    /// `NOTIFY_SOCKET` is empty, relative or not usable on this platform; nothing is guessed.
    BadSocket,
    /// The status text contains a newline or NUL, or exceeds [`MAX_STATUS_BYTES`].
    BadStatus,
    /// The send failed.
    Io(io::Error),
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotifyError::BadSocket => {
                f.write_str("NOTIFY_SOCKET is not an absolute path or abstract name")
            }
            NotifyError::BadStatus => {
                f.write_str("status text must be one line of at most 1024 bytes")
            }
            NotifyError::Io(e) => write!(f, "sd_notify send failed: {e}"),
        }
    }
}

impl std::error::Error for NotifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NotifyError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl Notifier {
    /// The notifier systemd configured for this process (`NOTIFY_SOCKET`).
    ///
    /// # Errors
    /// [`NotifyError::BadSocket`] for an empty or relative value.
    pub fn from_env() -> Result<Self, NotifyError> {
        Self::from_lookup(|k| std::env::var_os(k).map(|v| v.to_string_lossy().into_owned()))
    }

    /// As [`Notifier::from_env`] over an injected lookup (tests; `std::env::set_var` is unsafe in edition 2024).
    ///
    /// # Errors
    /// [`NotifyError::BadSocket`] for an empty or relative value.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, NotifyError> {
        let Some(v) = lookup("NOTIFY_SOCKET") else {
            return Ok(Notifier::NotSupervised);
        };
        if let Some(name) = v.strip_prefix('@') {
            if name.is_empty() {
                return Err(NotifyError::BadSocket);
            }
            return Ok(Notifier::Abstract(name.as_bytes().to_vec()));
        }
        if !Path::new(&v).is_absolute() {
            return Err(NotifyError::BadSocket);
        }
        Ok(Notifier::Path(PathBuf::from(v)))
    }

    fn send(&self, msg: &str) -> Result<Sent, NotifyError> {
        let unbound = || UnixDatagram::unbound().map_err(NotifyError::Io);
        match self {
            Notifier::NotSupervised => Ok(Sent::NotSupervised),
            Notifier::Path(p) => {
                unbound()?
                    .send_to(msg.as_bytes(), p)
                    .map_err(NotifyError::Io)?;
                Ok(Sent::Delivered)
            }
            Notifier::Abstract(name) => send_abstract(&unbound()?, name, msg),
        }
    }

    /// `READY=1`: startup is complete (SEAM-19 §3.12 step 7).
    ///
    /// # Errors
    /// [`NotifyError::Io`] if the send fails.
    pub fn ready(&self) -> Result<Sent, NotifyError> {
        self.send("READY=1")
    }

    /// `STOPPING=1`: an orderly stop has begun.
    ///
    /// # Errors
    /// [`NotifyError::Io`] if the send fails.
    pub fn stopping(&self) -> Result<Sent, NotifyError> {
        self.send("STOPPING=1")
    }

    /// `WATCHDOG=1`: one watchdog ping.
    ///
    /// # Errors
    /// [`NotifyError::Io`] if the send fails.
    pub fn watchdog(&self) -> Result<Sent, NotifyError> {
        self.send("WATCHDOG=1")
    }

    /// `STATUS=<text>`: a one-line status for `systemctl status`.
    ///
    /// # Errors
    /// [`NotifyError::BadStatus`] for a newline, a NUL or more than [`MAX_STATUS_BYTES`] (nothing is sent);
    /// [`NotifyError::Io`] if the send fails.
    pub fn status(&self, text: &str) -> Result<Sent, NotifyError> {
        // A newline would start another assignment in the same datagram (for example a forged READY=1).
        if text.len() > MAX_STATUS_BYTES || text.contains(['\n', '\0']) {
            return Err(NotifyError::BadStatus);
        }
        self.send(&format!("STATUS={text}"))
    }
}

#[cfg(target_os = "linux")]
fn send_abstract(sock: &UnixDatagram, name: &[u8], msg: &str) -> Result<Sent, NotifyError> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)
        .map_err(|_| NotifyError::BadSocket)?;
    sock.send_to_addr(msg.as_bytes(), &addr)
        .map_err(NotifyError::Io)?;
    Ok(Sent::Delivered)
}

#[cfg(not(target_os = "linux"))]
fn send_abstract(_sock: &UnixDatagram, _name: &[u8], _msg: &str) -> Result<Sent, NotifyError> {
    Err(NotifyError::BadSocket)
}

/// The watchdog ping interval: half of `WATCHDOG_USEC` (systemd's guidance), at least 1 ms. `None` when the variable
/// is absent, zero or not a number, so no watchdog is armed.
pub fn watchdog_interval(lookup: impl Fn(&str) -> Option<String>) -> Option<Duration> {
    let usec: u64 = lookup("WATCHDOG_USEC")?.trim().parse().ok()?;
    if usec == 0 {
        return None;
    }
    // SEAM-19 OD-DEP-21: WatchdogSec=60 with one ping per 30 s, the interim default WP-M0-20 measures against the
    // idle wake-up target; the ping is the only wake-up of an idle empty core (§3.20).
    Some(Duration::from_micros(usec / 2).max(Duration::from_millis(1)))
}

/// A running watchdog pinger; dropping it stops the thread.
#[derive(Debug)]
pub struct WatchdogHandle {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for WatchdogHandle {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Starts the watchdog pinger: every `interval` it calls `alive()` and sends `WATCHDOG=1` only when it returns true.
/// A failed send is not retried within the tick; systemd's own timeout is the backstop.
///
/// # Errors
/// The thread could not be spawned.
pub fn spawn_watchdog(
    notifier: Notifier,
    interval: Duration,
    alive: impl Fn() -> bool + Send + 'static,
) -> io::Result<WatchdogHandle> {
    let (stop, ticks) = mpsc::channel::<()>();
    let thread = std::thread::Builder::new()
        .name("nv-stx-watchdog".into())
        .spawn(move || {
            loop {
                match ticks.recv_timeout(interval) {
                    Err(RecvTimeoutError::Timeout) => {
                        if alive() {
                            // Not retried within the tick (systemd's timeout is the backstop), but never silent: a
                            // failing ping is how a unit ends up restarted, so the cause is logged first.
                            if let Err(e) = notifier.watchdog() {
                                tracing::warn!(error = %e, "systemd watchdog ping failed");
                            }
                        }
                    }
                    // The handle dropped (or sent): stop at once.
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        })?;
    Ok(WatchdogHandle {
        stop: Some(stop),
        thread: Some(thread),
    })
}
