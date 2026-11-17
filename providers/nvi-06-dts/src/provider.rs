//! The adapter's side of `nvpv/1` (SEAM-16 §3.19.5; SEAM-26 §3.14): the environment the unit writes, the one listener
//! its socket unit passes ([`FD_NAME`], `nv-stx-provider@nvi-06-dts.socket`, `providers/nvi-06-dts/nvpv.sock`, SEAM-12
//! 0x0062), the accept loop over [`nvpv::serve_session`], and the read loop that reports to the host.
//!
//! The shape is CP-006's (`providers/cp-006-telemetry-export/src/provider.rs`), copied rather than shared. Its host is
//! nv-stx-agent, the only account served ([`ENV_HOST_UID`]). The family is the descriptor's `nv-stx.telemetry.v1`
//! ([`FAMILY`]); the adapter dispatches no operation (its descriptor's `operations` is empty), so every `DISPATCH` is
//! answered [`NO_OPERATION_STATUS`] whatever its method or body, and a `CONFIG_APPLY` is ignored. Each read's
//! [`ObservationReport`] goes to the host through the one host method `integration_status`
//! ([`METHOD_INTEGRATION_STATUS`]).

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_platform::status::{METHOD_INTEGRATION_STATUS, ObservationReport, TELEMETRY_FAMILY};
use nv_stx_provider_sdk::nvpv::{self, HandlerResult, ProviderHello, Requester, ServeEnd, Session};

use crate::client::DtsClient;
use crate::observe::{Families, MAX_FAMILIES, Observer, is_metric_name};

/// The integration this adapter is (its descriptor's `integration`).
pub const INTEGRATION: &str = "nvi-06-dts";

/// The one family it offers: `(id, major, minor)`.
pub const FAMILY: (&str, u32, u32) = (TELEMETRY_FAMILY.0, TELEMETRY_FAMILY.1, 0);

/// Its family index in its `HELLO` (it offers exactly one family).
pub const FAMILY_INDEX: u16 = 0;

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";
/// The uid of the `nvpv` peer, decimal: nv-stx-agent's account, the only one served.
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";
/// The read interval in seconds, decimal, [`INTERVAL_MIN_S`]..=[`INTERVAL_MAX_S`]; absent is [`INTERVAL_DEFAULT_S`].
pub const ENV_INTERVAL_S: &str = "NVSTX_NVI06DTS_INTERVAL_S";
/// The counter families to read, comma-separated metric names (at most [`MAX_FAMILIES`]); absent reads the first
/// [`MAX_FAMILIES`] counter families the export declares.
pub const ENV_FAMILIES: &str = "NVSTX_NVI06DTS_FAMILIES";

/// The default read interval.
pub const INTERVAL_DEFAULT_S: u64 = 10;
/// The shortest read interval.
pub const INTERVAL_MIN_S: u64 = 1;
/// The longest read interval.
pub const INTERVAL_MAX_S: u64 = 300;

/// The `FileDescriptorName=` of the adapter's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The status of every `DISPATCH`: the descriptor lists no operation (SEAM-20 `ERR_UNSUPPORTED`).
pub const NO_OPERATION_STATUS: &str = "ERR_UNSUPPORTED";

/// How long one `integration_status` request waits for the host's answer.
pub const REPORT_DEADLINE: Duration = Duration::from_secs(5);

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

/// What the adapter serves and reads with, from its environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// The admitted release digest it announces in `HELLO`.
    pub release_digest: [u8; 32],
    /// nv-stx-agent's uid, its host; a session from any other account is refused.
    pub host_uid: u32,
    /// The read interval.
    pub interval: Duration,
    /// The counter families read.
    pub families: Families,
}

impl ProviderConfig {
    /// Reads the environment through `get` (the process environment in `main`).
    ///
    /// # Errors
    /// [`EnvError`] naming the variable.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, EnvError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest =
            parse_digest(&digest).map_err(|reason| env_err(ENV_RELEASE_DIGEST, reason))?;
        let uid = get(ENV_HOST_UID).ok_or_else(|| env_err(ENV_HOST_UID, "is not set"))?;
        let host_uid = parse_decimal(&uid)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| env_err(ENV_HOST_UID, "must be a decimal u32"))?;
        let interval_s = match get(ENV_INTERVAL_S) {
            None => INTERVAL_DEFAULT_S,
            Some(v) => parse_decimal(&v)
                .filter(|n| (INTERVAL_MIN_S..=INTERVAL_MAX_S).contains(n))
                .ok_or_else(|| env_err(ENV_INTERVAL_S, "must be a decimal 1..=300"))?,
        };
        let families = match get(ENV_FAMILIES) {
            None => Families::Declared,
            Some(v) => {
                let list: Vec<String> = v.split(',').map(str::to_owned).collect();
                let mut sorted = list.clone();
                sorted.sort();
                sorted.dedup();
                if list.is_empty()
                    || list.len() > MAX_FAMILIES
                    || sorted.len() != list.len()
                    || !list.iter().all(|f| is_metric_name(f))
                {
                    return Err(env_err(
                        ENV_FAMILIES,
                        "must be 1..=64 distinct comma-separated metric names",
                    ));
                }
                Families::Only(list)
            }
        };
        Ok(Self {
            release_digest,
            host_uid,
            interval: Duration::from_secs(interval_s),
            families,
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

/// The `DISPATCH` handler: the descriptor lists no operation, so every `DISPATCH` is refused and nothing is read from
/// its body.
///
/// # Errors
/// Always [`NO_OPERATION_STATUS`].
pub fn handle(_family: u16, _method: u16, _body: &[u8]) -> HandlerResult {
    // SEAM-26 INV-NVP-35: only descriptor operation IDs dispatch, and an observe-only adapter has none
    Err(NO_OPERATION_STATUS)
}

/// One session: dispatches answer [`handle`]; `CONFIG_APPLY` is ignored (the adapter takes no configuration over the
/// channel).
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

/// The read loop until `stop` is set: every `cfg.interval`, one read of `client`, recorded in the observer and sent to
/// the host. It wakes every [`TICK`] to look at `stop`. A report that finds no session is dropped (the next read sends
/// a fresh one): nothing is queued.
pub fn run_reads(
    client: &DtsClient,
    cfg: &ProviderConfig,
    requester: &Requester,
    stop: &AtomicBool,
) {
    let mut observer = Observer::new(INTEGRATION, cfg.interval, cfg.families.clone());
    let mut next = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now < next {
            std::thread::sleep(TICK.min(next.saturating_duration_since(now)));
            continue;
        }
        next = now + cfg.interval;
        read_once(client, &mut observer, requester);
    }
}

/// How often the read loop looks at its stop flag.
pub const TICK: Duration = Duration::from_millis(200);

/// One read, recorded and reported. Returns the delivery outcome.
pub fn read_once(
    client: &DtsClient,
    observer: &mut Observer,
    requester: &Requester,
) -> ReportOutcome {
    let started = Instant::now();
    let got = client.get();
    let ended = Instant::now();
    if let Err(e) = &got {
        tracing::warn!(provider = INTEGRATION, error = %e, "DTS read failed");
    }
    observer.record(started, ended, got.as_deref());
    let Some(report) = observer.report(Instant::now()) else {
        return ReportOutcome::NotDelivered("no report".to_owned());
    };
    let outcome = send_report(requester, &report);
    if outcome != ReportOutcome::Delivered {
        tracing::info!(provider = INTEGRATION, outcome = ?outcome, "integration_status not delivered");
    }
    outcome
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

#[cfg(test)]
mod tests;
