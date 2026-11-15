//! The CP-006 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; S4.22 S2a): the environment the unit writes, the
//! socket-activation name of its one listener (SEAM-19 §3.9 `nv-stx-provider@.socket`), the accept loop over
//! [`nv_stx_provider_sdk::nvpv::serve`], and the dispatch handler of the family `nv-stx.telemetry-export.v1`.
//!
//! The shape is CP-023's (`providers/cp-023-admin/src/provider.rs`), copied rather than shared, as CP-020's is; hoisting
//! the common part into `nv-stx-provider-sdk` is a SEAM-16 follow-up. The process opens no listener of its own: it
//! serves the one listener its socket unit passes, [`FD_NAME`] `nvpv` (`nv-stx-provider@cp-006.socket`,
//! `providers/cp-006/nvpv.sock`, SEAM-12 0x0062). Its host is nv-stx-agent (owner ruling Q11, nv-stx6's C1): the agent
//! connects to that socket, and the agent's account ([`ENV_HOST_UID`]) is the only peer served there. CP-006 has no
//! management-handler socket (Q11), and it never connects to a data service (nv-stx6's C2): its only dials are the
//! OTLP exports of [`crate::export`], each under its sink's E-10 egress grant.
//!
//! The family `nv-stx.telemetry-export.v1` (ruling Q1; CP-020 keeps `nv-stx.telemetry.v1`) names three host methods:
//! [`METHOD_METRICS_SNAPSHOT`] (1, called by the export thread since S2b-2), [`METHOD_AUDIT_BATCHES`] (2, S4) and
//! [`METHOD_AUDIT_ACK`] (3, S4; nv-stx6's C3). The host dispatches no method to CP-006, so every `DISPATCH` is answered
//! [`NO_METHOD_STATUS`], whatever its method or body. The session takes `CONFIG_APPLY` (S2b-2) into the exporter.

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_provider_sdk::nvpv::{self, HandlerResult, ProviderHello, Requester, ServeEnd, Session};

use crate::export::{ApplyOutcome, Exporter};

/// The one family CP-006 offers: `(id, major, minor)` (SEAM-18 owner ruling Q1; SEAM-16 §3.19 family registry, the
/// row nv-stx6 holds for the docs PR, Q11).
pub const FAMILY: (&str, u32, u32) = ("nv-stx.telemetry-export.v1", 1, 0);

/// `metrics_snapshot` (ruling Q1): the host method the export thread calls with `REQUEST` for the node's system-scope
/// series (S2b-2; `nv_stx_telemetry::export::channel::METHOD_METRICS_SNAPSHOT`). A `DISPATCH` of it is
/// [`NO_METHOD_STATUS`].
pub const METHOD_METRICS_SNAPSHOT: u16 = nv_stx_telemetry::export::channel::METHOD_METRICS_SNAPSHOT;

/// `audit_batches` (ruling Q1; nv-stx6's C4): unary, an `AuditPosition` cursor and a maximum count in, the exact
/// stored batch bytes out. S4.22 S4: the export thread calls it with `REQUEST` ([`crate::audit`]); a `DISPATCH` of it
/// is [`NO_METHOD_STATUS`].
pub const METHOD_AUDIT_BATCHES: u16 = nv_stx_telemetry::export::r2::METHOD_AUDIT_BATCHES;

/// `audit_ack` (nv-stx6's C3): one batch's outcome at its R2 sink. S4.22 S4: the export thread calls it with
/// `REQUEST`; a `DISPATCH` of it is [`NO_METHOD_STATUS`].
pub const METHOD_AUDIT_ACK: u16 = nv_stx_telemetry::export::r2::METHOD_AUDIT_ACK;

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit. The provider
/// echoes it in `HELLO` and never computes it itself.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";

/// The uid of the `nvpv` peer, decimal: for CP-006 that is nv-stx-agent's account, its host (ruling Q11), and the only
/// account whose sessions are served (`SO_PEERCRED`). The SEAM-19 name of the `nvpv` peer's uid, as for CP-023 and
/// CP-020's `nvpv`.
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The status of every method in S2a (SEAM-20 `ERR_FEATURE_PLANNED`, as CP-023's and CP-020's unbuilt methods).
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
    /// nv-stx-agent's uid, its host; a session from any other account is refused.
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

    /// The `HELLO` this configuration announces: exactly [`FAMILY`], the release digest, and an empty service identity
    /// reference (an unadmitted bed provider; never authority).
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

/// The `DISPATCH` handler: the family's methods are host methods the provider calls (`REQUEST`, S2b-2:
/// `metrics_snapshot`) or later slices (S4), so every `DISPATCH` answers [`NO_METHOD_STATUS`] (never `ERR_UNSUPPORTED`
/// or `ERR_FEATURE_DISABLED`), and nothing is read from its body.
///
/// # Errors
/// Always [`NO_METHOD_STATUS`].
pub fn handle(_family: u16, _method: u16, _body: &[u8]) -> HandlerResult {
    Err(NO_METHOD_STATUS)
}

/// What one provider process shares between its sessions and its export thread (S4.22 S2b-2): the exporter state the
/// agent's `CONFIG_APPLY` sets, and the requester the export thread calls `metrics_snapshot` through.
#[derive(Clone, Debug, Default)]
pub struct Runtime {
    /// The exporter state.
    pub exporter: Arc<Mutex<Exporter>>,
    /// S4.22 S4: the R2 audit delivery state (its sinks from the same `CONFIG_APPLY`).
    pub audit: crate::audit::Shared,
    /// The host-method handle of the session being served.
    pub requester: Requester,
}

/// One session's view of the [`Runtime`]: dispatches answer [`handle`]; `CONFIG_APPLY` goes to the exporter.
struct ExportSession<'a> {
    rt: &'a Runtime,
}

impl Session for ExportSession<'_> {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        handle(family, method, body)
    }

    fn config_apply(&mut self, family: u16, generation: u64, body: &[u8]) {
        if family != crate::export::FAMILY_INDEX {
            tracing::warn!(
                provider = "cp-006",
                family,
                "CONFIG_APPLY for another family: ignored"
            );
            return;
        }
        // S4.22 S4: the R2 sinks of the same generation, built only from AuditSinkGrants
        let r2 = self
            .rt
            .audit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .apply(generation, body);
        tracing::info!(
            provider = "cp-006",
            generation,
            r2_sinks = r2,
            "audit delivery configured"
        );
        let outcome = self
            .rt
            .exporter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .apply(generation, body);
        match outcome {
            ApplyOutcome::Applied { sinks } => {
                tracing::info!(
                    provider = "cp-006",
                    generation,
                    sinks,
                    "export configuration applied"
                );
            }
            ApplyOutcome::Unchanged => {}
            other => tracing::warn!(
                provider = "cp-006",
                generation,
                outcome = ?other,
                "export configuration refused; the previous one stays"
            ),
        }
    }
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set, with a fresh [`Runtime`]
/// that no export thread reads (see [`serve_listener_with`]). Returns the number of sessions it ran.
pub fn serve_listener(listener: &UnixListener, cfg: &ProviderConfig, stop: &AtomicBool) -> u64 {
    serve_listener_with(listener, cfg, stop, &Runtime::default())
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set. Each accepted stream gets
/// [`nvpv::serve_session`] with this configuration's `HELLO`, the agent's uid, [`handle`] for dispatches, `rt`'s
/// exporter for `CONFIG_APPLY` and `rt`'s requester for the host methods; when a session ends the loop waits for the
/// next connection. A refused session (another account, a protocol error) is logged and the loop goes on. `stop` is
/// checked before and after every accept, so a caller sets it and then connects once to wake the loop. Returns the
/// number of sessions it ran.
pub fn serve_listener_with(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    stop: &AtomicBool,
    rt: &Runtime,
) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "cp-006", error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one_with(&mut stream, cfg, rt);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream` with a fresh [`Runtime`] (see [`serve_one_with`]).
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    serve_one_with(stream, cfg, &Runtime::default());
}

/// Serves one `nvpv/1` session on an accepted `stream` (the body of [`serve_listener_with`]'s loop): this
/// configuration's `HELLO`, the agent's uid, [`handle`], and `rt`. The end, or the refusal, is logged.
pub fn serve_one_with(stream: &mut UnixStream, cfg: &ProviderConfig, rt: &Runtime) {
    let mut session = ExportSession { rt };
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace and refuses another account before
    // sending anything
    // SEAM-16 INV-EXT-80: on CP-006's nvpv.sock only its host, nv-stx-agent (ruling Q11), is served
    match nvpv::serve_session(
        stream,
        &cfg.hello(),
        Some(cfg.host_uid),
        &mut session,
        &rt.requester,
    ) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "cp-006", end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-006", error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
mod tests;
