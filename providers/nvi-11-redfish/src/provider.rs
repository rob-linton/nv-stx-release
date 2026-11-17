//! The adapter's side of `nvpv/1` (S4.28 R2; SEAM-16 §3.19.5; SEAM-26 §3.14): the environment the unit writes, the one
//! listener its socket unit passes ([`FD_NAME`], `nv-stx-provider@nvi-11-bmc.socket`,
//! `providers/nvi-11-bmc/nvpv.sock`, SEAM-12 0x0062), the accept loop over [`nvpv::serve_session`], and the poll
//! loop that reports to the host.
//!
//! The shape is the NVI-06 DTS adapter's (`providers/nvi-06-dts/src/provider.rs`), copied rather than shared. Its host
//! is nv-stx-agent, the only account served ([`ENV_HOST_UID`]). The family is `nv-stx.telemetry.v1` ([`FAMILY`]): the
//! adapter is observe-only and its host method is the DTS adapter's `integration_status` (SEAM-26 is silent on a
//! Redfish adapter's family; this slice reuses the observe-only one). The descriptor lists no operation, so every
//! `DISPATCH` is answered [`NO_OPERATION_STATUS`] whatever its method or body, and a `CONFIG_APPLY` is ignored. Each
//! poll's [`ObservationReport`] (with its inventory summary) goes to the host through [`METHOD_INTEGRATION_STATUS`].

use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_platform::status::{METHOD_INTEGRATION_STATUS, ObservationReport, TELEMETRY_FAMILY};
use nv_stx_provider_sdk::nvpv::{self, HandlerResult, ProviderHello, Requester, ServeEnd, Session};

use crate::INTEGRATION;
use crate::config::{ConfigError, RedfishConfig, err, parse_decimal, parse_sha256_hex};
use crate::status::RedfishAdapter;

/// The one family it offers: `(id, major, minor)`.
pub const FAMILY: (&str, u32, u32) = (TELEMETRY_FAMILY.0, TELEMETRY_FAMILY.1, 0);

/// Its family index in its `HELLO` (it offers exactly one family).
pub const FAMILY_INDEX: u16 = 0;

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";
/// The uid of the `nvpv` peer, decimal: nv-stx-agent's account, the only one served.
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// The `FileDescriptorName=` of the adapter's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// The status of every `DISPATCH`: the descriptor lists no operation (SEAM-20 `ERR_UNSUPPORTED`).
pub const NO_OPERATION_STATUS: &str = "ERR_UNSUPPORTED";

/// How long one `integration_status` request waits for the host's answer.
pub const REPORT_DEADLINE: Duration = Duration::from_secs(5);

/// How often the poll loop looks at its stop flag.
pub const TICK: Duration = Duration::from_millis(200);

/// What the adapter serves and polls with, from its environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// The admitted release digest it announces in `HELLO`.
    pub release_digest: [u8; 32],
    /// nv-stx-agent's uid, its host; a session from any other account is refused.
    pub host_uid: u32,
    /// The BMC endpoint, pin, credential reference and poll interval ([`RedfishConfig`]).
    pub redfish: RedfishConfig,
}

impl ProviderConfig {
    /// Reads the environment through `get` (the process environment in `main`).
    ///
    /// # Errors
    /// [`ConfigError`] naming the variable, never the value.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest = parse_sha256_hex(&digest)
            .ok_or_else(|| err(ENV_RELEASE_DIGEST, "must be 64 lowercase hex characters"))?;
        // SEAM-16 INV-EXT-42: a zero release digest names no admitted release
        if release_digest == [0u8; 32] {
            return Err(err(ENV_RELEASE_DIGEST, "must not be all zero"));
        }
        let uid = get(ENV_HOST_UID).ok_or_else(|| err(ENV_HOST_UID, "is not set"))?;
        let host_uid = parse_decimal(&uid)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| err(ENV_HOST_UID, "must be a decimal u32"))?;
        let redfish = RedfishConfig::from_env(get)?;
        Ok(Self {
            release_digest,
            host_uid,
            redfish,
        })
    }

    /// The `HELLO` this configuration announces: exactly [`FAMILY`], the release digest, and an empty service identity
    /// reference (never authority).
    #[must_use]
    pub fn hello(&self) -> ProviderHello {
        ProviderHello {
            release_digest: self.release_digest,
            families: vec![(FAMILY.0.to_owned(), FAMILY.1, FAMILY.2)],
            service_identity_ref: String::new(),
        }
    }
}

/// The `DISPATCH` handler: the descriptor lists no operation, so every `DISPATCH` is refused and nothing is read from
/// its body (there is no path by which the host makes the adapter send anything to the BMC).
///
/// # Errors
/// Always [`NO_OPERATION_STATUS`].
pub fn handle(_family: u16, _method: u16, _body: &[u8]) -> HandlerResult {
    // SEAM-26 INV-NVP-35: only descriptor operation IDs dispatch, and an observe-only adapter has none
    Err(NO_OPERATION_STATUS)
}

/// One session: dispatches answer [`handle`]; `CONFIG_APPLY` is ignored.
struct AdapterSession;

impl Session for AdapterSession {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        handle(family, method, body)
    }

    fn config_apply(&mut self, family: u16, generation: u64, _body: &[u8]) {
        tracing::warn!(
            provider = INTEGRATION,
            family,
            generation,
            "CONFIG_APPLY ignored: the adapter takes no configuration over nvpv/1"
        );
    }
}

/// Why one report did not reach the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportOutcome {
    /// The host answered success.
    Delivered,
    /// The host answered this status.
    Refused(String),
    /// No answer (no session, a timeout, a closed session), or the report did not encode.
    NotDelivered(String),
}

/// Sends `report` to the host through `requester` (`integration_status`).
#[must_use]
pub fn send_report(requester: &Requester, report: &ObservationReport) -> ReportOutcome {
    let body = match report.encode() {
        Ok(b) => b,
        Err(e) => return ReportOutcome::NotDelivered(format!("encode: {e:?}")),
    };
    match requester.request(
        FAMILY_INDEX,
        METHOD_INTEGRATION_STATUS,
        &body,
        REPORT_DEADLINE,
    ) {
        Ok(r) if r.status.is_empty() => ReportOutcome::Delivered,
        Ok(r) => ReportOutcome::Refused(r.status),
        Err(e) => ReportOutcome::NotDelivered(format!("{e:?}")),
    }
}

/// One poll of the BMC (at most one GET per allowlisted document, plus the capped member documents of `Managers` and
/// `FirmwareInventory`), recorded and reported. Returns the delivery outcome. A stopped poll is logged by its document
/// and error only (never a body, `inventory`'s rule).
pub fn poll_once(adapter: &mut RedfishAdapter, requester: &Requester) -> ReportOutcome {
    if let Err(stop) = adapter.inventory() {
        tracing::info!(provider = INTEGRATION, document = stop.document.label(), member = stop.member, error = %stop.error, "poll stopped");
    }
    let outcome = send_report(requester, &adapter.report());
    if outcome != ReportOutcome::Delivered {
        tracing::info!(provider = INTEGRATION, outcome = ?outcome, "integration_status not delivered");
    }
    outcome
}

/// The poll loop until `stop` is set: every `interval` (the configured 10..=3600 s), one [`poll_once`]. It wakes every
/// [`TICK`] to look at `stop`. A report that finds no session is dropped (the next poll sends a fresh one): nothing is
/// queued, and nothing polls faster than the interval.
pub fn run_polls(
    adapter: &mut RedfishAdapter,
    interval: Duration,
    requester: &Requester,
    stop: &AtomicBool,
) {
    let mut next = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now < next {
            std::thread::sleep(TICK.min(next.saturating_duration_since(now)));
            continue;
        }
        next = now + interval;
        poll_once(adapter, requester);
    }
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set. Each accepted stream gets
/// [`serve_one`]; a refused session (another account, a protocol error) is logged and the loop goes on. `stop` is checked
/// before and after every accept. Returns the number of sessions it ran.
pub fn serve_listener(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    stop: &AtomicBool,
    requester: &Requester,
) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = INTEGRATION, error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one(&mut stream, cfg, requester);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream`: this configuration's `HELLO`, the agent's uid, [`handle`], and
/// `requester` for the host method. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig, requester: &Requester) {
    // SEAM-16 INV-EXT-80: on the adapter's nvpv.sock only its host, nv-stx-agent, is served
    match nvpv::serve_session(
        stream,
        &cfg.hello(),
        Some(cfg.host_uid),
        &mut AdapterSession,
        requester,
    ) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = INTEGRATION, end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = INTEGRATION, error = ?e, "nvpv/1 session refused");
        }
    }
}
