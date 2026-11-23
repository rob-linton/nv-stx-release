//! The CP-005 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; SEAM-24 §3.6; S4.18 B1): the environment the unit
//! writes, the socket-activation names of its two listeners (SEAM-19 §3.9 `nv-stx-provider@.socket` and
//! `nv-stx-provider-mgmt@.socket`), and the accept loops over [`nv_stx_provider_sdk::nvpv::serve`].
//!
//! The shape is CP-020's (`providers/cp-020-rack-telemetry/src/provider.rs`), copied rather than shared; hoisting the
//! common part into `nv-stx-provider-sdk` is a SEAM-16 follow-up. The process opens no listener of its own: it serves
//! the two listeners its socket units pass (SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-19 §3.5, §3.9):
//! - [`FD_NAME`] `nvpv` (`nv-stx-provider@cp-005.socket`, `providers/cp-005/nvpv.sock`, SEAM-12 0x0062): the session
//!   with its HOSTING data service, nv-stx-storage (SEAM-24 §3.6), the only peer accepted there ([`ENV_HOST_UID`]).
//!   Its `HELLO` offers `nv-stx.recovery.v1` ([`FAMILY`]). nv-stx-agent is refused there (CT-EXT-80).
//! - [`MGMT_FD_NAME`] `mgmt` (`nv-stx-provider-mgmt@cp-005.socket`, `provider-mgmt/cp-005/mgmt.sock`, SEAM-12 0x0063):
//!   the management session with the local nv-stx-agent, the only peer accepted there ([`ENV_AGENT_UID`]). Its
//!   `HELLO` offers only `nv-stx.mgmt-handler.v1` ([`MGMT_FAMILY`]).
//!
//! On `nvpv` the kernel's `BuildCheckpoint` runs the checkpoint builder ([`crate::builder`], S4.18 T2-1d-2); every
//! other `DISPATCH` there is answered [`NO_METHOD_STATUS`]. On `mgmt` the agent's routed `ProductDispatch(Backup)` rows are served by
//! [`crate::route`] (S4.18 B4 step 7); every other method there is [`NO_METHOD_STATUS`] too.
//!
//! The two uids must differ, so no one account can hold both sessions; the `mgmt` listener is required, like `nvpv`,
//! because CP-005 declares `nv-stx.mgmt-handler.v1` (a missing one is exit 69).

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_provider_sdk::nvpv::{self, ProviderHello, ServeEnd};

/// The family CP-005 offers its host: `(id, major, minor)` (SEAM-24 §3.6 `nv-stx.recovery.v1`), from the constants
/// its host shares ([`nv_stx_backup::recovery_family`]).
pub const FAMILY: (&str, u32, u32) = (
    nv_stx_backup::recovery_family::FAMILY_ID,
    nv_stx_backup::recovery_family::FAMILY_MAJOR,
    nv_stx_backup::recovery_family::FAMILY_MINOR,
);

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit. The provider
/// echoes it in `HELLO` and never computes it itself.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";

/// The hosting data service's uid (nv-stx-storage, SEAM-24 §3.6), decimal: the only account whose sessions are served
/// on the `nvpv` listener (`SO_PEERCRED`). Never the agent's: nv-stx-agent is refused on `nvpv.sock` (CT-EXT-80).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// nv-stx-agent's uid, decimal: the only account whose sessions are served on the `mgmt` listener (`SO_PEERCRED`,
/// SEAM-12 0x0063). It must differ from [`ENV_HOST_UID`].
pub const ENV_AGENT_UID: &str = "NVSTX_PROVIDER_AGENT_UID";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// The `FileDescriptorName=` of the provider's management socket (`nv-stx-provider-mgmt@cp-005.socket`).
pub const MGMT_FD_NAME: &str = "mgmt";

/// The one family offered on the management socket: `(id, major, minor)` (SEAM-16 §3.19.2 `nv-stx.mgmt-handler.v1`).
pub const MGMT_FAMILY: (&str, u32, u32) = ("nv-stx.mgmt-handler.v1", 1, 0);

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The status of every method this slice does not define (SEAM-20 `ERR_FEATURE_PLANNED`).
pub const NO_METHOD_STATUS: &str = "ERR_FEATURE_PLANNED";

/// A refused environment: the variable and what is wrong with it. It never carries the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvError {
    /// The variable's name.
    pub variable: &'static str,
    /// What is wrong.
    pub reason: &'static str,
}

impl EnvError {
    /// The process exit status of this refusal: always [`EX_CONFIG`].
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        EX_CONFIG
    }
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.variable, self.reason)
    }
}

impl std::error::Error for EnvError {}

const fn env_err(variable: &'static str, reason: &'static str) -> EnvError {
    EnvError { variable, reason }
}

/// What the provider serves with, from its environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// The admitted release digest it announces in `HELLO`.
    pub release_digest: [u8; 32],
    /// The hosting data service's uid; a session on `nvpv` from any other account is refused.
    pub host_uid: u32,
    /// nv-stx-agent's uid; a session on `mgmt` from any other account is refused.
    pub agent_uid: u32,
}

impl ProviderConfig {
    /// Reads [`ENV_RELEASE_DIGEST`], [`ENV_HOST_UID`] and [`ENV_AGENT_UID`] through `get` (the process environment in
    /// `main`).
    ///
    /// # Errors
    /// [`EnvError`] naming the variable: absent, a digest that is not 64 lowercase hex characters or is all zero, a
    /// uid that is not a decimal `u32`, or an agent uid equal to the host uid.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, EnvError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest =
            parse_digest(&digest).map_err(|reason| env_err(ENV_RELEASE_DIGEST, reason))?;
        let uid_of = |var: &'static str| {
            let uid = get(var).ok_or_else(|| env_err(var, "is not set"))?;
            parse_decimal(&uid)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| env_err(var, "must be a decimal u32"))
        };
        let host_uid = uid_of(ENV_HOST_UID)?;
        let agent_uid = uid_of(ENV_AGENT_UID)?;
        // SEAM-16 INV-EXT-80: the agent is never the nvpv host; one account holding both sessions is refused at start
        if agent_uid == host_uid {
            return Err(env_err(
                ENV_AGENT_UID,
                "must differ from NVSTX_PROVIDER_HOST_UID",
            ));
        }
        Ok(Self {
            release_digest,
            host_uid,
            agent_uid,
        })
    }

    /// The `HELLO` of the management socket: only [`MGMT_FAMILY`], the release digest, and an empty service identity
    /// reference.
    #[must_use]
    pub fn mgmt_hello(&self) -> ProviderHello {
        ProviderHello {
            release_digest: self.release_digest,
            families: vec![(MGMT_FAMILY.0.to_owned(), MGMT_FAMILY.1, MGMT_FAMILY.2)],
            service_identity_ref: String::new(),
        }
    }

    /// The `HELLO` of the `nvpv` socket: only [`FAMILY`], the release digest, and an empty service identity reference
    /// (an unadmitted bed provider; never authority).
    #[must_use]
    pub fn hello(&self) -> ProviderHello {
        ProviderHello {
            release_digest: self.release_digest,
            families: vec![(FAMILY.0.to_owned(), FAMILY.1, FAMILY.2)],
            service_identity_ref: String::new(),
        }
    }
}

/// 64 lowercase hex characters, not all zero.
fn parse_digest(s: &str) -> Result<[u8; 32], &'static str> {
    const REASON: &str = "must be 64 lowercase hex characters";
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err(REASON);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (o, &[h, l]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        let (Some(hi), Some(lo)) = (nibble(h), nibble(l)) else {
            return Err(REASON);
        };
        *o = (hi << 4) | lo;
    }
    // SEAM-16 INV-EXT-42: a zero release digest names no admitted release
    if out == [0u8; 32] {
        return Err("must not be all zero");
    }
    Ok(out)
}

/// ASCII digits only (no sign, space or empty string), as a `u64`.
fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set. A refused session (another
/// account, a protocol error) is logged and the loop goes on. `stop` is checked before and after every accept, so a
/// caller sets it and then connects once to wake the loop. Returns the number of sessions it ran.
pub fn serve_listener(listener: &UnixListener, cfg: &ProviderConfig, stop: &AtomicBool) -> u64 {
    accept_loop(listener, stop, FD_NAME, |stream| serve_one(stream, cfg))
}

/// Serves management sessions on the `mgmt` listener, one connection at a time, until `stop` is set, as
/// [`serve_listener`] does for `nvpv`. Returns the number of sessions it ran.
pub fn serve_mgmt_listener(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    stop: &AtomicBool,
) -> u64 {
    accept_loop(listener, stop, MGMT_FD_NAME, |stream| {
        serve_mgmt_one(stream, cfg);
    })
}

/// How [`supervise_loops`] ended, which sets the process's exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopsEnded {
    /// The `nvpv` loop returned (its stop flag was set) while the management loop still ran: exit 0.
    NvpvStopped,
    /// A loop thread did not start or panicked, or the management loop ended: exit `EX_SOFTWARE` (70), so systemd
    /// restarts the provider. The text says which.
    Failed(&'static str),
}

/// Runs the management loop `mgmt` and the `nvpv` loop `nvpv` on their own threads and returns when the first of
/// them ends. The process serves both or neither: a management loop that ends or panics is [`LoopsEnded::Failed`],
/// so the provider never goes on serving `nvpv` with no management session for nv-stx-agent. Threads still running
/// when `main` returns end with the process.
pub fn supervise_loops(
    nvpv: impl FnOnce() + Send + 'static,
    mgmt: impl FnOnce() + Send + 'static,
) -> LoopsEnded {
    let (tx, rx) = std::sync::mpsc::channel();
    if spawn_noticed("cp005-mgmt", Loop::Mgmt, tx.clone(), mgmt).is_err() {
        return LoopsEnded::Failed("the management thread did not start");
    }
    if spawn_noticed("cp005-nvpv", Loop::Nvpv, tx, nvpv).is_err() {
        return LoopsEnded::Failed("the nvpv thread did not start");
    }
    match rx.recv() {
        Ok((Loop::Nvpv, false)) => LoopsEnded::NvpvStopped,
        Ok((Loop::Nvpv, true)) => LoopsEnded::Failed("the nvpv loop panicked"),
        Ok((Loop::Mgmt, false)) => LoopsEnded::Failed("the management loop ended"),
        Ok((Loop::Mgmt, true)) => LoopsEnded::Failed("the management loop panicked"),
        Err(_) => LoopsEnded::Failed("both loops ended unreported"),
    }
}

/// Which accept loop a thread runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loop {
    Nvpv,
    Mgmt,
}

/// Sends `(which, panicking)` when its thread's body ends, by returning or by unwinding.
struct EndNotice {
    which: Loop,
    tx: std::sync::mpsc::Sender<(Loop, bool)>,
}

impl Drop for EndNotice {
    fn drop(&mut self) {
        // a closed receiver means the process is already ending; nothing is left to tell
        let _ = self.tx.send((self.which, std::thread::panicking()));
    }
}

fn spawn_noticed(
    name: &str,
    which: Loop,
    tx: std::sync::mpsc::Sender<(Loop, bool)>,
    body: impl FnOnce() + Send + 'static,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let _notice = EndNotice { which, tx };
            body();
        })
        .map(drop)
}

/// The accept loop both listeners share; `socket` names the listener in the log.
fn accept_loop(
    listener: &UnixListener,
    stop: &AtomicBool,
    socket: &'static str,
    mut serve: impl FnMut(&mut UnixStream),
) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "cp-005", socket, error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve(&mut stream);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream`: [`ProviderConfig::hello`], the hosting service's uid, and the
/// checkpoint builder ([`crate::builder`]) for the kernel's `BuildCheckpoint`, whose host methods go back to storage
/// nested in the open `DISPATCH`; every other method answers [`NO_METHOD_STATUS`]. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    // SEAM-16 INV-EXT-80: on nvpv only the hosting data service is served; the agent's uid is refused here
    let requester = nvpv::Requester::new();
    // S4.18 T5-1: the export builder answers the kernel's Export, (T4-3d d2) the stager its StageRestore; every other
    // method the checkpoint builder
    let mut session =
        crate::export_builder::ExportingSession::new(requester.clone(), cfg.release_digest);
    log_end(
        FD_NAME,
        nvpv::serve_session(
            stream,
            &cfg.hello(),
            Some(cfg.host_uid),
            &mut session,
            &requester,
        ),
    );
}

/// Serves one management session on an accepted `stream` of the `mgmt` listener: [`ProviderConfig::mgmt_hello`]
/// (only `nv-stx.mgmt-handler.v1`), nv-stx-agent's uid, and the routed `DISPATCH`es of [`crate::route`] (S4.18 B4
/// step 7), whose inner requests go back to the agent as host method `0x0101`; every other method answers
/// [`NO_METHOD_STATUS`].
pub fn serve_mgmt_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    // SEAM-16 INV-EXT-80: on mgmt.sock only nv-stx-agent is served (SEAM-12 0x0063), and only the mgmt family offered
    let requester = nvpv::Requester::new();
    let mut session = crate::route::RouteSession::new(requester.clone());
    log_end(
        MGMT_FD_NAME,
        nvpv::serve_session(
            stream,
            &cfg.mgmt_hello(),
            Some(cfg.agent_uid),
            &mut session,
            &requester,
        ),
    );
}

/// Logs how a session on `socket` ended, or why it was refused.
fn log_end(socket: &'static str, outcome: Result<ServeEnd, nvpv::ServeError>) {
    match outcome {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "cp-005", socket, end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-005", socket, error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;
