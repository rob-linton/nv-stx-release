//! The CP-023 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; S1.18 slice 1): the environment the agent
//! writes through the unit, the systemd socket-activation names (SEAM-19 §3.9 `nv-stx-provider@.socket`), and the
//! accept loop over [`nv_stx_provider_sdk::nvpv::serve`].
//!
//! `main` is not wired to this module yet. Taking over the inherited listening descriptor needs `from_raw_fd`, which
//! is `unsafe`, and this crate is `#![forbid(unsafe_code)]`; a follow-up wires `main` to a safe `listen_fds` helper
//! once the SEAM-16 and SEAM-01 owners add one to nv-stx-provider-sdk. Until then [`activation_fd`] only names the
//! descriptor, and the agent's tests drive [`serve_listener`] on a listener they bind.

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_provider_sdk::nvpv::{self, HandlerResult, ProviderHello, ServeEnd};

/// The one family CP-023 offers in slice 1: `(id, major, minor)` (nv-stx6's ruling 1; SEAM-16 §3.19.5, CT-EXT-80).
pub const FAMILY: (&str, u32, u32) = ("nv-stx.mgmt-handler.v1", 1, 0);

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit. The provider
/// echoes it in `HELLO` and never computes it itself (nv-stx6's ruling 2).
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";

/// The agent's uid, decimal: the only account whose sessions are served (`SO_PEERCRED`).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// sd_listen_fds(3): the pid the descriptors were passed to.
pub const ENV_LISTEN_PID: &str = "LISTEN_PID";

/// sd_listen_fds(3): how many descriptors were passed, from [`SD_LISTEN_FDS_START`].
pub const ENV_LISTEN_FDS: &str = "LISTEN_FDS";

/// sd_listen_fds(3): the `FileDescriptorName=` of each passed descriptor, `:`-separated, in order.
pub const ENV_LISTEN_FDNAMES: &str = "LISTEN_FDNAMES";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// sd_listen_fds(3): the first passed descriptor.
pub const SD_LISTEN_FDS_START: i32 = 3;

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The most descriptors a unit may pass; more is a malformed environment, never a large allocation.
const MAX_LISTEN_FDS: usize = 64;

/// The status every `DISPATCH` answers in slice 1, where CP-023 has no routes yet (nv-stx6's ruling 4).
pub const NO_ROUTES_STATUS: &str = "ERR_FEATURE_PLANNED";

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
    /// The agent's uid; a session from any other account is refused.
    pub host_uid: u32,
}

impl ProviderConfig {
    /// Reads [`ENV_RELEASE_DIGEST`] and [`ENV_HOST_UID`] through `get` (the process environment in `main`).
    ///
    /// # Errors
    /// [`EnvError`] naming the variable: absent, a digest that is not 64 lowercase hex characters or is all zero, or
    /// a uid that is not a decimal `u32`.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, EnvError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest =
            parse_digest(&digest).map_err(|reason| env_err(ENV_RELEASE_DIGEST, reason))?;
        let uid = get(ENV_HOST_UID).ok_or_else(|| env_err(ENV_HOST_UID, "is not set"))?;
        let host_uid = parse_decimal(&uid)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| env_err(ENV_HOST_UID, "must be a decimal u32"))?;
        Ok(Self {
            release_digest,
            host_uid,
        })
    }

    /// The `HELLO` this configuration announces: the one family, the release digest, and an empty service identity
    /// reference (an unadmitted bed provider; never authority, nv-stx6's ruling 3).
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
    // SEAM-16 INV-EXT-42: a zero release digest names no admitted release (nv-stx6's ruling 2)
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

/// The descriptor of the `nvpv` socket systemd passed to this process (sd_listen_fds(3)), from the activation
/// variables read through `get` and this process's pid. It takes nothing over: adopting the descriptor is the
/// follow-up's safe SDK helper.
///
/// # Errors
/// [`EnvError`] naming the variable: [`ENV_LISTEN_PID`] absent or not `own_pid`, [`ENV_LISTEN_FDS`] absent, zero or
/// not decimal, or [`ENV_LISTEN_FDNAMES`] absent, of another length than `LISTEN_FDS`, or without `nvpv`.
pub fn activation_fd(get: impl Fn(&str) -> Option<String>, own_pid: u32) -> Result<i32, EnvError> {
    let pid = get(ENV_LISTEN_PID).ok_or_else(|| env_err(ENV_LISTEN_PID, "is not set"))?;
    if parse_decimal(&pid) != Some(u64::from(own_pid)) {
        return Err(env_err(ENV_LISTEN_PID, "does not name this process"));
    }
    let fds = get(ENV_LISTEN_FDS).ok_or_else(|| env_err(ENV_LISTEN_FDS, "is not set"))?;
    let n = parse_decimal(&fds)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=MAX_LISTEN_FDS).contains(n))
        .ok_or_else(|| env_err(ENV_LISTEN_FDS, "must be a decimal count from 1 to 64"))?;
    let names = get(ENV_LISTEN_FDNAMES).ok_or_else(|| env_err(ENV_LISTEN_FDNAMES, "is not set"))?;
    let names: Vec<&str> = names.split(':').collect();
    if names.len() != n {
        return Err(env_err(
            ENV_LISTEN_FDNAMES,
            "must name exactly LISTEN_FDS descriptors",
        ));
    }
    let index = names
        .iter()
        .position(|name| *name == FD_NAME)
        .ok_or_else(|| env_err(ENV_LISTEN_FDNAMES, "names no `nvpv` descriptor"))?;
    // n ≤ 64, so the index always fits
    i32::try_from(index)
        .ok()
        .and_then(|i| SD_LISTEN_FDS_START.checked_add(i))
        .ok_or_else(|| env_err(ENV_LISTEN_FDNAMES, "names no `nvpv` descriptor"))
}

/// The slice-1 handler: CP-023 has no routes yet, so every `DISPATCH` answers [`NO_ROUTES_STATUS`] (nv-stx6's
/// ruling 4; never `ERR_UNSUPPORTED` or `ERR_FEATURE_DISABLED`).
///
/// # Errors
/// Always [`NO_ROUTES_STATUS`].
pub fn handle(_family: u16, _method: u16, _body: &[u8]) -> HandlerResult {
    Err(NO_ROUTES_STATUS)
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set. Each accepted stream gets
/// [`nvpv::serve`] with this configuration's `HELLO`, the agent's uid and [`handle`]; when a session ends the loop
/// waits for the next connection. A refused session (another account, a protocol error) is logged and the loop goes
/// on. `stop` is checked before and after every accept, so a caller sets it and then connects once to wake the loop.
/// Returns the number of sessions it ran.
pub fn serve_listener(listener: &UnixListener, cfg: &ProviderConfig, stop: &AtomicBool) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "cp-023", error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one(&mut stream, cfg);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream` (the body of [`serve_listener`]'s loop): this
/// configuration's `HELLO`, the agent's uid and [`handle`]. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace (no PrivatePIDs, nv-stx6's
    // ruling 5) and refuses another account before sending anything
    match nvpv::serve(stream, &cfg.hello(), Some(cfg.host_uid), handle) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "cp-023", end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-023", error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
mod tests;
