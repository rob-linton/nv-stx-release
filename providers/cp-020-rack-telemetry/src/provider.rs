//! The CP-020 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; WP-D3-21 slices 1 and 3): the environment the
//! unit writes, the socket-activation names of its two listeners (SEAM-19 §3.9 `nv-stx-provider@.socket` and
//! `nv-stx-provider-mgmt@.socket`), the accept loops over [`nv_stx_provider_sdk::nvpv::serve`], and the dispatch
//! handler of the family `nv-stx.telemetry.v1` over the process's one in-memory [`Baseline`].
//!
//! The shape is CP-023's (`providers/cp-023-admin/src/provider.rs`), copied rather than shared; hoisting the common
//! part into `nv-stx-provider-sdk` is a SEAM-16 follow-up. The process opens no listener of its own: it serves the
//! two listeners its socket units pass (WP-D3-21 slice 3; SEAM-16 §3.19.5, OD-EXT-27 (a); SEAM-19 §3.5, §3.9):
//! - [`FD_NAME`] `nvpv` (`nv-stx-provider@cp-020.socket`, `providers/cp-020/nvpv.sock`, SEAM-12 0x0062): the session
//!   with its HOSTING data service, nv-stx-lb (SEAM-19 §3.2), the only peer accepted there ([`ENV_HOST_UID`]). Its
//!   `HELLO` offers `nv-stx.telemetry.v1`. nv-stx-agent is refused there (CT-EXT-80).
//! - [`MGMT_FD_NAME`] `mgmt` (`nv-stx-provider-mgmt@cp-020.socket`, `provider-mgmt/cp-020/mgmt.sock`, SEAM-12 0x0063):
//!   the management session with the local nv-stx-agent, the only peer accepted there ([`ENV_AGENT_UID`]). Its
//!   `HELLO` offers only `nv-stx.mgmt-handler.v1` ([`MGMT_FAMILY`]). S4.21: a routed `DISPATCH` for
//!   [`RACKS_SNAPSHOT_OPERATION`] answers the scope's `nvstx.racks.snapshot.v1` ([`mgmt_handle`]), the scope taken from
//!   the agent's target chain only, after storage's `internal.auz.evaluate` allowed it; one for
//!   [`RACKS_STREAM_OPERATION`] answers one page of the scope's ring after the body's cursor
//!   ([`ProviderState::racks_stream_page`]), which the agent writes as SSE; every other management `DISPATCH` is
//!   [`NO_METHOD_STATUS`] (the sessions routes are a later slice, SEAM-17 §3.20).
//!
//! The two uids must differ, so no one account can hold both sessions; the `mgmt` listener is required, like `nvpv`,
//! because CP-020 declares `nv-stx.mgmt-handler.v1` (a missing one is exit 69).
//!
//! Methods of `nv-stx.telemetry.v1` in this slice (the SEAM-18 owner's rulings R6'-R9):
//! - [`METHOD_CHECKPOINT`] (1): the body is one NVTC frame (layout SEAM-18 §3.20), taken through
//!   [`Baseline::ingest`]. Accepted: status `""`, empty body. Bytes that are not NVTC (NVTB and NVTF included):
//!   [`INVALID_STATUS`], no state change. This method is the host-local intake. Collectors' network intake is the
//!   `cp020.telemetry.checkpoint` listener (SEAM-12 0x0004, mTLS ALPN `nvtel-ckpt/1`; SEAM-18 §3.20, §3.21), the
//!   `intake` module under the `baseline` feature, which calls this method through [`SharedState`]; both feed the
//!   same baseline intake.
//! - [`METHOD_RESUME`] (2): the body is `{"tenant":"tn_…","namespace":"ns_…","cursor":"c1.…"|null}`, no other key.
//!   The host supplies the scope from its caller's authorization; the cursor never does. The reply is a resumed or
//!   reset outcome with status `""`; a body that does not parse is [`INVALID_STATUS`]. A resumed reply is one page
//!   (slice 2, ruling S1): oldest entries first while the body stays within [`crate::baseline::REPLY_BUDGET`];
//!   `"more": true` means `next_cursor` names the first entry not returned, `"more": false` that the ring is done.
//! - Every other method: [`NO_METHOD_STATUS`].

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

/// The hosting data service's uid (nv-stx-lb, SEAM-19 §3.2), decimal: the only account whose sessions are served on
/// the `nvpv` listener (`SO_PEERCRED`). Never the agent's: nv-stx-agent is refused on `nvpv.sock` (CT-EXT-80).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// nv-stx-agent's uid, decimal: the only account whose sessions are served on the `mgmt` listener (`SO_PEERCRED`,
/// SEAM-12 0x0063). It must differ from [`ENV_HOST_UID`].
pub const ENV_AGENT_UID: &str = "NVSTX_PROVIDER_AGENT_UID";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// The `FileDescriptorName=` of the provider's management socket (`nv-stx-provider-mgmt@cp-020.socket`).
pub const MGMT_FD_NAME: &str = "mgmt";

/// The one family offered on the management socket: `(id, major, minor)` (SEAM-16 §3.19.2 `nv-stx.mgmt-handler.v1`).
pub const MGMT_FAMILY: (&str, u32, u32) = ("nv-stx.mgmt-handler.v1", 1, 0);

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

/// The process's one state shared between intakes: every checkpoint, from `nvpv/1` or from the
/// `cp020.telemetry.checkpoint` listener, goes through [`ProviderState::handle`] under this one lock.
pub type SharedState = Arc<Mutex<ProviderState>>;

/// The process's state: one in-memory baseline (ruling R9).
#[derive(Debug)]
pub struct ProviderState {
    baseline: Baseline,
    /// S4.21: the fast channel, when the process serves one (feature `quic` and a configured address).
    fast: Option<Arc<crate::fast::FastHub>>,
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
        Ok(Self {
            baseline,
            fast: None,
        })
    }

    /// State over a given baseline (tests pin the key and epoch).
    #[must_use]
    pub fn with_baseline(baseline: Baseline) -> Self {
        Self {
            baseline,
            fast: None,
        }
    }

    /// The same state serving the fast channel `hub` (S4.21).
    #[must_use]
    pub fn with_fast(mut self, hub: Arc<crate::fast::FastHub>) -> Self {
        self.fast = Some(hub);
        self
    }

    /// The fast channel, if served.
    #[must_use]
    pub fn fast(&self) -> Option<&Arc<crate::fast::FastHub>> {
        self.fast.as_ref()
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

    /// The `nvstx.racks.snapshot.v1` document of `scope` at `now` (S4.21; SEAM-18 §3.21 [PROPOSED] shape), from
    /// [`Baseline::resume`] with no cursor, paged to its end: `cursor` resumes after the newest closed interval, `view`
    /// is the newest retained entry (`null` while the ring holds none), `retained` the ring's actual range (`null` while
    /// empty). What CP-020 does not hold is said, never filled: `generated_at` is `null` and `clock` `unavailable` (it
    /// has no qualified wall clock), and `topology`, `dictionary`, `assignment`, `placement` and `publishers` are
    /// `{"state":"unavailable","reason":...}`, never an empty list that would claim completeness.
    pub fn racks_snapshot(&mut self, scope: &Scope, now: Instant) -> Value {
        self.baseline.close_due(now);
        // SEAM-18 INV-TEL-27: the scope is the caller's; the cursor read back is this scope's own
        let mut latest = None;
        let mut retained = None;
        let mut cursor = None;
        let mut from: Option<String> = None;
        // a ring holds at most RING_INTERVALS entries and every page at least one, so this ends; the bound is a guard
        for _ in 0..=crate::baseline::RING_INTERVALS {
            match self.baseline.resume(scope, from.as_deref()) {
                Resume::Resumed {
                    retained: r,
                    entries,
                    next_cursor,
                    more,
                } => {
                    retained = r;
                    if let Some(v) = entries.last() {
                        latest = Some(Arc::clone(v));
                    }
                    cursor = Some(next_cursor.clone());
                    if !more {
                        break;
                    }
                    from = Some(next_cursor);
                }
                // a cursor this loop was just given never resets; if one did, the snapshot names no position
                Resume::Reset(reason) => {
                    tracing::warn!(
                        provider = "cp-020",
                        reason = reason.as_str(),
                        "racks snapshot: own cursor reset"
                    );
                    cursor = None;
                    break;
                }
            }
        }
        let unavailable = |reason: &str| json!({"state": "unavailable", "reason": reason});
        json!({
            "schema": SNAPSHOT_SCHEMA,
            "scope": {
                "tenant_id": TenantId::from_bytes(scope.tenant).map(|t| t.to_text()).ok(),
                "namespace_id": NamespaceId::from_bytes(scope.namespace).map(|n| n.to_text()).ok(),
            },
            "baseline_epoch": format!("{:016x}", self.baseline.epoch()),
            "cursor": cursor,
            "generated_at": Value::Null,
            "clock": {"state": "unavailable"},
            "retained": retained.map(|(f, t): (u64, u64)| json!({
                // 1 Hz intervals: one second each (SEAM-18 §3.21 shape, a number)
                "seconds": t.saturating_sub(f).saturating_add(1),
                "from_seq": f.to_string(),
                "to_seq": t.to_string(),
            })),
            "topology": unavailable("no_inventory_feed"),
            "dictionary": unavailable("no_dictionary"),
            // S4.21 (XO ruling 2): with a fast listener, its endpoint and current certificate digest are advertised
            // here; shards stay unavailable until an assignment authority exists
            "assignment": match &self.fast {
                None => unavailable("no_assignment_authority"),
                Some(hub) => json!({
                    "state": "unavailable",
                    "reason": "no_assignment_authority",
                    "endpoints": [{
                        "publisher_id": crate::fast::hex(&hub.publisher_id()),
                        "url": hub.url(),
                        "endpoint_digest": crate::fast::hex(&hub.endpoint_digest()),
                        "period_us": crate::fast::PERIOD_US,
                        "fast_source": if hub.source().is_live() { "live" } else { "none" },
                    }],
                }),
            },
            "view": latest.map(|v| v.to_json()),
            "placement": unavailable("no_placement_feed"),
            "publishers": unavailable("single_publisher_prototype"),
        })
    }

    /// One page of the racks stream for `scope` from `cursor` at `now` (S4.21 stream; SEAM-18 §3.21 `racks-stream.v1`):
    /// [`Baseline::resume`] after closing every interval due by `now`, as JSON the agent turns into SSE events.
    ///
    /// - Resumed: `{"outcome":"resumed", baseline_epoch, retained: {from_seq, to_seq}|null, entries: [{seq, cursor,
    ///   view}], more, next_cursor}`. Each entry's `cursor` resumes AFTER it (its SSE `id:`, what a client's
    ///   `Last-Event-ID` should be): the next entry's own seq on this page, and `next_cursor` for the last one, so a
    ///   cursor never names an interval skipped while idle.
    /// - Reset: `{"outcome":"reset", reason, baseline_epoch, snapshot_required: true}` (`baseline_epoch` is this
    ///   baseline's, the epoch a new snapshot will carry).
    pub fn racks_stream_page(
        &mut self,
        scope: &Scope,
        cursor: Option<&str>,
        now: Instant,
    ) -> Value {
        self.baseline.close_due(now);
        let epoch = format!("{:016x}", self.baseline.epoch());
        // SEAM-18 INV-TEL-27: the scope is the caller's; the cursor only resumes within it
        match self.baseline.resume(scope, cursor) {
            Resume::Resumed {
                retained,
                entries,
                next_cursor,
                more,
            } => {
                let items: Vec<Value> = entries
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let after = entries.get(i.saturating_add(1)).map_or_else(
                            || next_cursor.clone(),
                            |n| self.baseline.cursor(scope, n.seq),
                        );
                        json!({"seq": v.seq.to_string(), "cursor": after, "view": v.to_json()})
                    })
                    .collect();
                json!({
                    "outcome": "resumed",
                    "baseline_epoch": epoch,
                    "retained": retained.map(|(f, t): (u64, u64)| json!({
                        "from_seq": f.to_string(),
                        "to_seq": t.to_string(),
                    })),
                    "entries": items,
                    "more": more,
                    "next_cursor": next_cursor,
                })
            }
            // SEAM-18 INV-TEL-26: an expired, foreign or garbled cursor is a typed reset, never a silent restart
            Resume::Reset(reason) => json!({
                "outcome": "reset",
                "reason": reason.as_str(),
                "baseline_epoch": epoch,
                "snapshot_required": true,
            }),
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
    accept_loop(listener, stop, FD_NAME, |stream| {
        serve_one(stream, cfg, state);
    })
}

/// Serves management sessions on the `mgmt` listener, one connection at a time, until `stop` is set, as
/// [`serve_listener`] does for `nvpv`. Returns the number of sessions it ran.
pub fn serve_mgmt_listener(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    stop: &AtomicBool,
) -> u64 {
    accept_loop(listener, stop, MGMT_FD_NAME, |stream| {
        serve_mgmt_one(stream, cfg)
    })
}

/// How [`supervise_loops`] ended, which sets the process's exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopsEnded {
    /// The `nvpv` loop returned (its stop flag was set) while the management loop still ran: exit 0, as before.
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
    if spawn_noticed("cp020-mgmt", Loop::Mgmt, tx.clone(), mgmt).is_err() {
        return LoopsEnded::Failed("the management thread did not start");
    }
    if spawn_noticed("cp020-nvpv", Loop::Nvpv, tx, nvpv).is_err() {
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
                tracing::warn!(provider = "cp-020", socket, error = %e, "nvpv/1: accept failed");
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

/// Serves one `nvpv/1` session on an accepted `stream`: this configuration's `HELLO`, the hosting service's uid, and
/// [`ProviderState::handle`] with the monotonic instant of each dispatch. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig, state: &mut ProviderState) {
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace and refuses another account
    // before sending anything
    let handler =
        |family: u16, method: u16, body: &[u8]| state.handle(family, method, body, Instant::now());
    // SEAM-16 INV-EXT-80: on nvpv only the hosting data service is served; the agent's uid is refused here
    log_end(
        FD_NAME,
        nvpv::serve(stream, &cfg.hello(), Some(cfg.host_uid), handler),
    );
}

/// Serves `nvpv/1` sessions on `listener` over the shared `state`, as [`serve_listener`] does over an owned one: each
/// `DISPATCH` takes the lock for itself only, so the management session ([`serve_mgmt_listener_with`]) reads the same
/// baseline between them. Returns the number of sessions it ran.
pub fn serve_listener_shared(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    state: &SharedState,
    stop: &AtomicBool,
) -> u64 {
    accept_loop(listener, stop, FD_NAME, |stream| {
        // SEAM-16 INV-EXT-80: on nvpv only the hosting data service is served; the agent's uid is refused here
        let handler = |family: u16, method: u16, body: &[u8]| {
            state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .handle(family, method, body, Instant::now())
        };
        log_end(
            FD_NAME,
            nvpv::serve(stream, &cfg.hello(), Some(cfg.host_uid), handler),
        );
    })
}

/// Serves management sessions on the `mgmt` listener over the shared `state`, each through [`serve_mgmt_one_with`],
/// until `stop` is set. Returns the number of sessions it ran.
pub fn serve_mgmt_listener_with(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    state: &SharedState,
    stop: &AtomicBool,
) -> u64 {
    accept_loop(listener, stop, MGMT_FD_NAME, |stream| {
        serve_mgmt_one_with(stream, cfg, state);
    })
}

/// Serves one management session on `stream` with the routed racks snapshot over `state` ([`mgmt_handle`]).
pub fn serve_mgmt_one_with(stream: &mut UnixStream, cfg: &ProviderConfig, state: &SharedState) {
    // SEAM-16 INV-EXT-80: on mgmt.sock only nv-stx-agent is served (SEAM-12 0x0063), and only the mgmt family offered
    log_end(
        MGMT_FD_NAME,
        nvpv::serve(
            stream,
            &cfg.mgmt_hello(),
            Some(cfg.agent_uid),
            |family, method, body| mgmt_handle(state, family, method, body, Instant::now()),
        ),
    );
    // S4.21 (XO ruling 1): the issuer key lives as long as the management session that installed it, so an agent
    // restart invalidates every ticket issued before it
    if let Some(hub) = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .fast
        .clone()
    {
        hub.clear_issuer();
    }
}

/// The one routed operation CP-020 serves (S4.21): `GET /v1/namespaces/{namespace_id}/observability/racks/snapshot`.
pub const RACKS_SNAPSHOT_OPERATION: &str = "namespaces.observability.racks.read";

/// The snapshot document's `schema` (SEAM-18 §3.21 `racks-snapshot.v1`, [PROPOSED] shape).
pub const SNAPSHOT_SCHEMA: &str = "nvstx.racks.snapshot.v1";

/// The second routed operation (S4.21 stream): `GET /v1/namespaces/{namespace_id}/observability/racks/stream`. The
/// agent dispatches it once per tick with the cursor it holds and writes the page as SSE events
/// ([`ProviderState::racks_stream_page`]).
pub const RACKS_STREAM_OPERATION: &str = "namespaces.observability.racks.stream";

/// Answers one management `DISPATCH` (family index 0, `nv-stx.mgmt-handler.v1`, the only family offered there):
/// method `METHOD_ROUTE` whose body is a checked `DispatchRequest` for [`RACKS_SNAPSHOT_OPERATION`] answers the encoded
/// 200 `DispatchResponse` of [`ProviderState::racks_snapshot`], and one for [`RACKS_STREAM_OPERATION`] that of
/// [`ProviderState::racks_stream_page`] (its body exactly `{"cursor": "c1..." | null}`); a route body that does not
/// decode, a stream body of any other shape, or a target chain that is not exactly `[tenant, namespace]`, is
/// [`INVALID_STATUS`]; any other method or operation
/// [`NO_METHOD_STATUS`]. The scope is the target chain's, which the agent builds from the matched path after storage's
/// `internal.auz.evaluate` allowed it (S4.21): never the request's body.
///
/// # Errors
/// [`NO_METHOD_STATUS`], [`INVALID_STATUS`], or `ERR_INTERNAL` when the answer does not encode.
pub fn mgmt_handle(
    state: &SharedState,
    family: u16,
    method: u16,
    body: &[u8],
    now: Instant,
) -> HandlerResult {
    if family != 0 || method != nv_stx_mgmt_api::dispatch::METHOD_ROUTE {
        return Err(NO_METHOD_STATUS);
    }
    let Ok(request) = nv_stx_mgmt_api::dispatch::decode_request(body) else {
        return Err(INVALID_STATUS);
    };
    if request.operation == crate::fast::SESSIONS_OPERATION {
        return sessions_handle(state, &request);
    }
    let stream = match request.operation.as_str() {
        RACKS_SNAPSHOT_OPERATION => false,
        RACKS_STREAM_OPERATION => true,
        _ => return Err(NO_METHOD_STATUS),
    };
    // SEAM-18 INV-TEL-09: the scope is the host's target chain only; a body naming another scope is never read
    let Some(scope) = chain_scope(&request.target_chain) else {
        tracing::warn!(
            provider = "cp-020",
            "racks route: a target chain that is not [tenant, namespace]; refused"
        );
        return Err(INVALID_STATUS);
    };
    // the stream's body is exactly {"cursor": "c1..." | null}; the snapshot's body is never read
    let cursor = if stream {
        let Some(c) = parse_stream_body(&request.body) else {
            return Err(INVALID_STATUS);
        };
        Some(c)
    } else {
        None
    };
    let doc = {
        let mut st = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match cursor {
            Some(c) => st.racks_stream_page(&scope, c.as_deref(), now),
            None => st.racks_snapshot(&scope, now),
        }
    };
    let body = serde_json::to_vec(&doc).map_err(|_| "ERR_INTERNAL")?;
    Ok(prost::Message::encode_to_vec(
        &nv_stx_mgmt_api::dispatch::DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
    ))
}

/// S4.21 tasks 3-4: the routed fast-session request (`POST N/observability/racks/sessions`). The agent authorized it
/// and sends `{"issuer_key": <hex>}`, its per-start public key; the key is installed (XO ruling 1) and the answer is
/// what the agent signs into the ticket ([`crate::fast::FastHub::describe`]). No fast endpoint is
/// `ERR_FEATURE_DISABLED`; a chain that is not `[tenant, namespace]` or a body that does not parse [`INVALID_STATUS`].
fn sessions_handle(
    state: &SharedState,
    request: &nv_stx_mgmt_api::dispatch::DispatchRequest,
) -> HandlerResult {
    if chain_scope(&request.target_chain).is_none() {
        tracing::warn!(
            provider = "cp-020",
            "racks sessions: a target chain that is not [tenant, namespace]; refused"
        );
        return Err(INVALID_STATUS);
    }
    let hub = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .fast
        .clone();
    let Some(hub) = hub else {
        return Err("ERR_FEATURE_DISABLED");
    };
    let Some(doc) = crate::fast::sessions_answer(&hub, &request.body) else {
        return Err(INVALID_STATUS);
    };
    let body = serde_json::to_vec(&doc).map_err(|_| "ERR_INTERNAL")?;
    Ok(prost::Message::encode_to_vec(
        &nv_stx_mgmt_api::dispatch::DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
    ))
}

/// The stream route's body: exactly the one key `cursor`, a string or `null` (`Some(None)`: from the oldest
/// retained entry). Any other key, a missing key, another type or bytes that are not one JSON object: `None`.
fn parse_stream_body(body: &[u8]) -> Option<Option<String>> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let obj = v.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    match obj.get("cursor")? {
        Value::Null => Some(None),
        Value::String(s) => Some(Some(s.clone())),
        _ => None,
    }
}

/// The scope of a target chain that is exactly `[Tenant, Namespace]` with non-zero IDs.
fn chain_scope(chain: &[nv_stx_mgmt_api::dispatch::ScopeRef]) -> Option<Scope> {
    use nv_stx_mgmt_api::dispatch::ScopeKind;
    let [t, n] = chain else {
        return None;
    };
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    let scope = Scope {
        tenant: <[u8; 16]>::try_from(t.id.as_slice()).ok()?,
        namespace: <[u8; 16]>::try_from(n.id.as_slice()).ok()?,
    };
    scope.is_namespace_scope().then_some(scope)
}

/// Serves one management session on an accepted `stream` of the `mgmt` listener: [`ProviderConfig::mgmt_hello`]
/// (only `nv-stx.mgmt-handler.v1`), nv-stx-agent's uid, and [`NO_METHOD_STATUS`] for every `DISPATCH`. It never
/// touches a baseline: the handshake and account oracle of the agent's supervisor tests. The process serves
/// [`serve_mgmt_one_with`].
pub fn serve_mgmt_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    // SEAM-16 INV-EXT-80: on mgmt.sock only nv-stx-agent is served (SEAM-12 0x0063), and only the mgmt family offered
    log_end(
        MGMT_FD_NAME,
        nvpv::serve(stream, &cfg.mgmt_hello(), Some(cfg.agent_uid), |_, _, _| {
            Err(NO_METHOD_STATUS)
        }),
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
            tracing::info!(provider = "cp-020", socket, end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-020", socket, error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
mod tests;
