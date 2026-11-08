//! The CP-020 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; WP-D3-21 slice 1): the environment the agent
//! writes through the unit, the socket-activation name of its listener (SEAM-19 §3.9 `nv-stx-provider@.socket`), the
//! accept loop over [`nv_stx_provider_sdk::nvpv::serve`], and the dispatch handler of the family
//! `nv-stx.telemetry.v1` over the process's one in-memory [`Baseline`].
//!
//! The shape is CP-023's (`providers/cp-023-admin/src/provider.rs`), copied rather than shared; hoisting the common
//! part into `nv-stx-provider-sdk` is a SEAM-16 follow-up. The process opens no listener of its own and no
//! `mgmt.sock`: it serves only the socket unit's listener.
//!
//! Methods of `nv-stx.telemetry.v1` in this slice (the SEAM-18 owner's rulings R6'-R9):
//! - [`METHOD_CHECKPOINT`] (1): the body is one NVTC frame (layout SEAM-18 §3.20), taken through
//!   [`Baseline::ingest`]. Accepted: status `""`, empty body. Bytes that are not NVTC (NVTB and NVTF included):
//!   [`INVALID_STATUS`], no state change. This method is the host-local intake. Collectors' network intake is the
//!   `cp020.telemetry.checkpoint` listener (SEAM-12 0x0004, mTLS ALPN `nvtel-ckpt/1`; SEAM-18 §3.20, §3.21), a later
//!   slice; both feed the same baseline intake.
//! - [`METHOD_RESUME`] (2): the body is `{"tenant":"tn_…","namespace":"ns_…","cursor":"c1.…"|null}`, no other key.
//!   The host supplies the scope from its caller's authorization; the cursor never does. The reply is a resumed or
//!   reset outcome with status `""`; a body that does not parse is [`INVALID_STATUS`]. A resumed reply is one page
//!   (slice 2, ruling S1): oldest entries first while the body stays within [`crate::baseline::REPLY_BUDGET`];
//!   `"more": true` means `next_cursor` names the first entry not returned, `"more": false` that the ring is done.
//! - Every other method: [`NO_METHOD_STATUS`].

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_provider_sdk::nvpv::{self, HandlerResult, ProviderHello, ServeEnd};
use nv_stx_types::id::{NamespaceId, TenantId};
use serde_json::{Value, json};

use crate::baseline::{Baseline, BaselineConfig, Refused, Resume, Scope};

/// The one family CP-020 offers: `(id, major, minor)` (SEAM-16 §3.19 family registry; ruling R6).
pub const FAMILY: (&str, u32, u32) = ("nv-stx.telemetry.v1", 1, 0);

/// `checkpoint`: one NVTC frame (layout SEAM-18 §3.20) into the baseline, the host-local intake (ruling R7).
pub const METHOD_CHECKPOINT: u16 = 1;

/// `resume`: a scope and a cursor in, a resumed or reset outcome out (ruling R8).
pub const METHOD_RESUME: u16 = 2;

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit. The provider
/// echoes it in `HELLO` and never computes it itself.
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";

/// The agent's uid, decimal: the only account whose sessions are served (`SO_PEERCRED`).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The status of every method this slice does not define (ruling R6'; SEAM-20 `ERR_FEATURE_PLANNED`).
pub const NO_METHOD_STATUS: &str = "ERR_FEATURE_PLANNED";

/// The status of a body that does not decode: non-NVTC checkpoint bytes, or a resume body that does not parse
/// (rulings R7, R8). SEAM-20 `ERR_MALFORMED_MESSAGE` ("A message could not be decoded"), already registered in
/// `schemas/errors/err.v1.toml`; `err.v1.toml` has no generic invalid-argument code.
pub const INVALID_STATUS: &str = "ERR_MALFORMED_MESSAGE";

/// The status of a checkpoint over the baseline's documented limits ([`BaselineConfig::max_pending`], or an
/// interval more than one ring window ahead). SEAM-20 `ERR_LIMIT_EXCEEDED`, already registered.
pub const LIMIT_STATUS: &str = "ERR_LIMIT_EXCEEDED";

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

/// The baseline key could not be drawn at start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartError;

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ERR_INTERNAL: the baseline key could not be drawn from the system CSPRNG")
    }
}

impl std::error::Error for StartError {}

/// The process's state: one in-memory baseline (ruling R9).
#[derive(Debug)]
pub struct ProviderState {
    baseline: Baseline,
}

impl ProviderState {
    /// A fresh baseline: a 32-byte HMAC key and a 64-bit epoch drawn from aws-lc-rs's CSPRNG, kept only in this
    /// process's memory. A restart draws both again, so every earlier cursor resets.
    ///
    /// # Errors
    /// [`StartError`] if the CSPRNG fails.
    pub fn start(cfg: BaselineConfig) -> Result<Self, StartError> {
        let mut key = [0u8; 32];
        let mut epoch = [0u8; 8];
        aws_lc_rs::rand::fill(&mut key).map_err(|_| StartError)?;
        aws_lc_rs::rand::fill(&mut epoch).map_err(|_| StartError)?;
        let baseline = Baseline::new(&key, u64::from_be_bytes(epoch), cfg);
        key.fill(0);
        Ok(Self { baseline })
    }

    /// State over a given baseline (tests pin the key and epoch).
    #[must_use]
    pub fn with_baseline(baseline: Baseline) -> Self {
        Self { baseline }
    }

    /// The baseline, read-only.
    #[must_use]
    pub fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    /// Answers one `DISPATCH` of `nv-stx.telemetry.v1` (the host's family index is 0, the only family offered).
    /// `now` is the process's monotonic instant for this dispatch: the baseline first closes every interval due by
    /// then, so it reads no clock itself.
    ///
    /// # Errors
    /// A registered SEAM-20 code name: [`NO_METHOD_STATUS`], [`INVALID_STATUS`] or [`LIMIT_STATUS`].
    pub fn handle(&mut self, family: u16, method: u16, body: &[u8], now: Instant) -> HandlerResult {
        self.baseline.close_due(now);
        if family != 0 {
            return Err(NO_METHOD_STATUS);
        }
        match method {
            METHOD_CHECKPOINT => self.checkpoint(body, now),
            METHOD_RESUME => self.resume(body),
            _ => Err(NO_METHOD_STATUS),
        }
    }

    fn checkpoint(&mut self, body: &[u8], now: Instant) -> HandlerResult {
        match self.baseline.ingest(body, now) {
            Ok(_) => Ok(Vec::new()),
            Err(r @ Refused::NotNvtc { fast_frame }) => {
                tracing::debug!(provider = "cp-020", refused = ?r, fast_frame, "checkpoint refused");
                Err(INVALID_STATUS)
            }
            Err(r) => {
                tracing::debug!(provider = "cp-020", refused = ?r, "checkpoint refused");
                Err(LIMIT_STATUS)
            }
        }
    }

    fn resume(&self, body: &[u8]) -> HandlerResult {
        let Some(req) = parse_resume(body) else {
            return Err(INVALID_STATUS);
        };
        // SEAM-18 INV-TEL-27: the scope is the host's (its caller's authorization), never the cursor's
        let out = match self.baseline.resume(&req.scope, req.cursor.as_deref()) {
            // S1: the baseline pages the entries within PAGE_BYTES, and the rest of this object stays within
            // REPLY_ENVELOPE, so the body never exceeds REPLY_BUDGET
            Resume::Resumed {
                retained,
                entries,
                next_cursor,
                more,
            } => json!({
                "outcome": "resumed",
                "from_seq": retained.map(|(f, _)| f.to_string()),
                "to_seq": retained.map(|(_, t)| t.to_string()),
                "entries": entries.iter().map(|v| v.to_json()).collect::<Vec<_>>(),
                "next_cursor": next_cursor,
                "more": more,
            }),
            // SEAM-18 INV-TEL-26: a reset is an explicit, typed outcome (ruling R5), never an error status
            Resume::Reset(reason) => json!({"outcome": "reset", "reason": reason.as_str()}),
        };
        serde_json::to_vec(&out).map_err(|_| "ERR_INTERNAL")
    }
}

/// A parsed resume request.
struct ResumeRequest {
    scope: Scope,
    cursor: Option<String>,
}

/// Exactly the keys `tenant`, `namespace` (canonical SEAM-02 text) and `cursor` (a string or null); any other key,
/// a missing key, another type or a non-canonical ID is refused. Duplicate keys are not detected: the JSON reader
/// keeps the last value.
fn parse_resume(body: &[u8]) -> Option<ResumeRequest> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let obj = v.as_object()?;
    if obj.len() != 3 {
        return None;
    }
    let tenant = TenantId::parse_text(obj.get("tenant")?.as_str()?).ok()?;
    let namespace = NamespaceId::parse_text(obj.get("namespace")?.as_str()?).ok()?;
    let cursor = match obj.get("cursor")? {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        _ => return None,
    };
    Some(ResumeRequest {
        scope: Scope {
            tenant: *tenant.as_bytes(),
            namespace: *namespace.as_bytes(),
        },
        cursor,
    })
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set, all over the one `state`.
/// A refused session (another account, a protocol error) is logged and the loop goes on. `stop` is checked before
/// and after every accept, so a caller sets it and then connects once to wake the loop. Returns the number of
/// sessions it ran.
pub fn serve_listener(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    state: &mut ProviderState,
    stop: &AtomicBool,
) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "cp-020", error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one(&mut stream, cfg, state);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream`: this configuration's `HELLO`, the agent's uid, and
/// [`ProviderState::handle`] with the monotonic instant of each dispatch. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig, state: &mut ProviderState) {
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace and refuses another account
    // before sending anything
    let handler =
        |family: u16, method: u16, body: &[u8]| state.handle(family, method, body, Instant::now());
    match nvpv::serve(stream, &cfg.hello(), Some(cfg.host_uid), handler) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "cp-020", end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-020", error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
mod tests;
