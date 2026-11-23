//! Host calls from a running handler (SEAM-16 §3.12.2 `HOST_CALL`/`HOST_RESULT`, §3.12.4; WP-D2-02 slice 3).
//!
//! The worker is single-threaded with one invocation in flight, so the facade is synchronous: [`call`] sends
//! `HOST_CALL` on a new even stream and blocks until its `HOST_RESULT`, and `max_inflight_host_calls` is honoured
//! trivially (one call in flight). While it waits it answers `PING`. A `CANCEL` of the invocation, `GOAWAY`,
//! `SESSION_ERROR`, end of file or a violation make the call fail with [`HostError::SessionEnded`], and the session then
//! ends (or, after a `CANCEL`, drops the invocation's result) exactly as it would between invocations.
//!
//! The link to the session is a thread-local installed by the session around the handler call and removed after it,
//! on every return path. A call outside a handler (a context a unit test built with `::new`) has no link and returns
//! [`HostError::NoInvocation`]; nothing is sent. A call whose `HOST_CALL` would not fit the session's
//! `max_control_body` is refused before sending ([`HostError::Refused`]), never sent to be refused by the broker.
//!
//! WP-D2-02 slice 5 adds the binding's private state, [`state_get`] (0x0006) and [`state_compare_exchange`] (0x0007),
//! and the invocation's correlation ([`correlation`]). Slice 7 adds plugin metrics, [`emit_metric`] (0x000A), whose name
//! syntax, kind, counter sign and per-invocation cap are checked before sending.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use prost::Message;

use crate::config::BindingSettings;
use crate::frame::{END_STREAM, FrameType};
use crate::proto;
use crate::session::{Channel, HasExtensions, SessionFault, decode};

/// Host method 0x000B `log` (SEAM-16 §3.12.4; capability `log.emit`).
pub const METHOD_LOG: u16 = 0x000B;
/// Host method 0x0001 `read_range` (S3.2): up to `len` bytes of the object `source_handle` was issued for, from
/// `offset`, with whether they end it. `source.read` is sequential: `offset` must be the bytes this invocation has
/// already read (else `EXT_CAPABILITY_DENIED`). An empty handle, or `len` over [`READ_MAX_LEN`], is refused before
/// sending; the broker refuses any handle it did not issue for this invocation (`EXT_HANDLE_INVALID`).
pub fn read_range(
    source_handle: &[u8],
    offset: u64,
    len: u32,
) -> Result<(Vec<u8>, bool), HostError> {
    if source_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no source handle",
        ));
    }
    if len > READ_MAX_LEN {
        return Err(HostError::Refused("a read_range is at most 1 MiB"));
    }
    let args = proto::ReadRangeArgs {
        source_handle: source_handle.to_vec(),
        offset,
        len,
        extensions: Default::default(),
    }
    .encode_to_vec();
    LINK.with(|l| match l.borrow_mut().as_mut() {
        Some(link) => link
            .call_data(METHOD_READ_RANGE, &args)
            .map(|(v, bytes)| (bytes, v.eof)),
        None => Err(HostError::NoInvocation),
    })
}

/// Host method 0x0006 `state_get` (SEAM-16 §3.12.4; capability `state.private`).
pub const METHOD_STATE_GET: u16 = 0x0006;
/// Host method 0x0007 `state_compare_exchange` (SEAM-16 §3.12.4; capability `state.private`).
pub const METHOD_STATE_CAS: u16 = 0x0007;
/// The longest binding key (§3.12.4: key ≤ 256 B); a key is at least 1 byte.
pub const STATE_MAX_KEY: usize = 256;
/// The largest state value (§3.12.4: value ≤ 61,440 B = 60 KiB, the SEAM-16 owner's ruling of 10 November 2026). A
/// call at this bound with the longest key fits one default 64 KiB control frame. A copy of
/// `nv-stx-extension-api::nvwk::STATE_VALUE_MAX` (this crate takes no first-party edge, L5p), held to it by
/// `nv-stx-extension`'s `nvwk_version_agrees` test.
pub const STATE_MAX_VALUE: usize = 61_440;
/// The most state calls the broker serves per invocation; it refuses the rest.
pub const STATE_CALLS_PER_INVOCATION: u32 = 64;
/// The length of an invocation's correlation (a SEAM-20 `ReconcileRef` ID).
pub const CORRELATION_LEN: usize = 16;
/// The most an encoded `LogRecord` may be (§3.12.4: record ≤ 4 KiB).
pub const LOG_MAX_RECORD: usize = 4096;
/// The most bytes a log message may have.
pub const LOG_MAX_MESSAGE: usize = 1024;
/// The most fields a log record may carry.
pub const LOG_MAX_FIELDS: usize = 16;
/// The longest field key (`[a-z][a-z0-9_]{0,31}`).
pub const LOG_MAX_KEY: usize = 32;
/// The most bytes a field value may have.
pub const LOG_MAX_VALUE: usize = 256;
/// The most `log` calls the broker serves per invocation (§3.12.4 "rate-limited"); it refuses the rest.
pub const LOG_CALLS_PER_INVOCATION: u32 = 32;
/// Host method 0x000A `emit_metric` (SEAM-16 §3.12.4; capability `metric.emit`; WP-D2-02 slice 7).
pub const METHOD_EMIT_METRIC: u16 = 0x000A;
/// Host method 0x0002 `describe` (SEAM-16 §3.12.4; capability `metadata.read`; S3.2).
pub const METHOD_DESCRIBE: u16 = 0x0002;
/// Host method 0x0001 `read_range` (SEAM-16 §3.12.4; capability `source.read`; S3.2).
pub const METHOD_READ_RANGE: u16 = 0x0001;
/// The most bytes one `read_range` call returns (1 MiB); a longer request is refused before sending.
pub const READ_MAX_LEN: u32 = 1 << 20;
/// `EmitMetricArgs.kind` of a counter: the value is a delta ≥ 0.
pub const METRIC_KIND_COUNTER: u32 = 1;
/// `EmitMetricArgs.kind` of a gauge: the value is any i64.
pub const METRIC_KIND_GAUGE: u32 = 2;
/// The longest metric name in bytes (`^[a-z][a-z0-9_]{0,47}$`).
pub const METRIC_MAX_NAME: usize = 48;
/// The prefix no metric name may take (the platform's own series).
pub const METRIC_RESERVED_PREFIX: &str = "nvstx_";
/// The most `emit_metric` calls the broker serves per invocation; the runtime refuses the rest before sending.
pub const METRIC_CALLS_PER_INVOCATION: u32 = 64;

/// Why a host call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Called outside a running handler: nothing was sent.
    NoInvocation,
    /// The host answered this status, an `EXT_*` code name (`EXT_CAPABILITY_DENIED` outside the allowlist).
    Status(String),
    /// The invocation was cancelled or the session ended before the answer; the session ends as it would without
    /// host calls.
    SessionEnded,
    /// Refused by the runtime before sending, for this bound: nothing was sent.
    Refused(&'static str),
    /// `state_compare_exchange` stored nothing: the key's version was not the expected one. This is its current
    /// version, `None` when the key is absent (WP-D2-02 slice 5).
    VersionMismatch(Option<u64>),
}

/// What a host call observed that ends the invocation or the session.
pub(crate) enum End {
    /// `CANCEL` of the invocation in flight.
    Cancelled,
    /// `GOAWAY`.
    GoAway,
    /// End of file.
    PeerClosed,
    /// A socket failure, a violation (`SESSION_ERROR` sent) or the broker's `SESSION_ERROR`.
    Fault(SessionFault),
}

/// A running handler's link to its session.
pub(crate) struct Link {
    ch: Rc<dyn Channel>,
    invocation_id: Vec<u8>,
    invoke_stream: u64,
    end: Option<End>,
    /// The session's binding settings (WP-D2-02 slice 4), read by the contexts through `crate::config::current`.
    settings: Arc<BindingSettings>,
    /// The invocation's correlation as the broker sent it (WP-D2-02 slice 5), read through [`correlation`].
    correlation: Vec<u8>,
    /// `emit_metric` calls this invocation has sent (WP-D2-02 slice 7); a link lives for one invocation.
    metric_calls: u32,
}

impl Link {
    pub(crate) fn new(
        ch: Rc<dyn Channel>,
        invocation_id: Vec<u8>,
        invoke_stream: u64,
        settings: Arc<BindingSettings>,
        correlation: Vec<u8>,
    ) -> Link {
        Link {
            ch,
            invocation_id,
            invoke_stream,
            end: None,
            settings,
            correlation,
            metric_calls: 0,
        }
    }

    fn ended<T>(&mut self, e: End) -> Result<T, HostError> {
        self.end = Some(e);
        Err(HostError::SessionEnded)
    }

    fn call(&mut self, method: u16, args: &[u8]) -> Result<Vec<u8>, HostError> {
        self.exchange(method, args).map(|(_, value)| value)
    }

    /// `read_range` (S3.2): the call, then the `DATA` frames on its stream up to `END_STREAM`, whose lengths must sum to
    /// the value's `len` (more, or fewer, is a violation that ends the session).
    fn call_data(
        &mut self,
        method: u16,
        args: &[u8],
    ) -> Result<(proto::ReadRangeValue, Vec<u8>), HostError> {
        let (stream, value) = self.exchange(method, args)?;
        let v = match decode::<proto::ReadRangeValue>(&*self.ch, &value) {
            Ok(v) => v,
            Err(f) => return self.ended(End::Fault(f)),
        };
        let want = v.len as usize;
        let mut bytes = Vec::with_capacity(want);
        loop {
            let (h, body) = match self.ch.recv() {
                Ok(Some(m)) => m,
                Ok(None) => return self.ended(End::PeerClosed),
                Err(f) => return self.ended(End::Fault(f)),
            };
            match h.frame_type {
                FrameType::Data if h.stream_id == stream => {
                    if bytes.len() + body.len() > want {
                        let f = self
                            .ch
                            .violation("DATA beyond the read_range value's length");
                        return self.ended(End::Fault(f));
                    }
                    bytes.extend_from_slice(&body);
                    if h.flags & END_STREAM != 0 {
                        break;
                    }
                }
                FrameType::Ping => {
                    let sent = decode::<proto::Ping>(&*self.ch, &body)
                        .and_then(|p| self.ch.send(FrameType::Pong, 0, &p.encode_to_vec()));
                    if let Err(f) = sent {
                        return self.ended(End::Fault(f));
                    }
                }
                _ => {
                    let f = self.ch.violation("expected DATA after an OK read_range");
                    return self.ended(End::Fault(f));
                }
            }
        }
        if bytes.len() != want {
            let f = self
                .ch
                .violation("read_range DATA shorter than its value's length");
            return self.ended(End::Fault(f));
        }
        Ok((v, bytes))
    }

    /// Sends one `HOST_CALL` and returns its stream and its OK value (or the error).
    fn exchange(&mut self, method: u16, args: &[u8]) -> Result<(u64, Vec<u8>), HostError> {
        if self.end.is_some() {
            return Err(HostError::SessionEnded);
        }
        let body = proto::HostCall {
            invocation_id: self.invocation_id.clone(),
            method: u32::from(method),
            args: args.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        // the broker reads at most max_control_body: a larger call would be a violation that ends the session, so it is
        // refused here, before a stream is opened, and nothing is sent
        if body.len() > self.ch.max_body() as usize {
            return Err(HostError::Refused(
                "the call does not fit the session's max_control_body",
            ));
        }
        // HOST_CALL opens a new even stream that no earlier frame used (§3.12.2)
        let stream = self.ch.open_host_stream();
        if let Err(f) = self.ch.send(FrameType::HostCall, stream, &body) {
            return self.ended(End::Fault(f));
        }
        loop {
            let (h, body) = match self.ch.recv() {
                Ok(Some(m)) => m,
                Ok(None) => return self.ended(End::PeerClosed),
                Err(f) => return self.ended(End::Fault(f)),
            };
            match h.frame_type {
                FrameType::HostResult if h.stream_id == stream => {
                    return match decode::<proto::HostResult>(&*self.ch, &body) {
                        Ok(r) if r.status.is_empty() => Ok((stream, r.value)),
                        Ok(r) => Err(HostError::Status(r.status)),
                        Err(f) => self.ended(End::Fault(f)),
                    };
                }
                FrameType::Ping => {
                    let sent = decode::<proto::Ping>(&*self.ch, &body)
                        .and_then(|p| self.ch.send(FrameType::Pong, 0, &p.encode_to_vec()));
                    if let Err(f) = sent {
                        return self.ended(End::Fault(f));
                    }
                }
                FrameType::Cancel => {
                    if let Err(f) = decode::<proto::Cancel>(&*self.ch, &body) {
                        return self.ended(End::Fault(f));
                    }
                    // CANCEL travels on the stream it cancels; one naming an earlier, completed invocation needs no
                    // action (as between invocations)
                    if h.stream_id == self.invoke_stream {
                        return self.ended(End::Cancelled);
                    }
                }
                FrameType::GoAway => {
                    return match decode::<proto::GoAway>(&*self.ch, &body) {
                        Ok(_) => self.ended(End::GoAway),
                        Err(f) => self.ended(End::Fault(f)),
                    };
                }
                FrameType::SessionError => {
                    let e = proto::SessionError::decode(body.as_slice()).unwrap_or_default();
                    return self.ended(End::Fault(SessionFault::PeerError(e.status)));
                }
                // A HOST_RESULT on another stream answers no open call; every other frame is out of place here
                _ => {
                    let f = self
                        .ch
                        .violation("unexpected frame while a host call is in flight");
                    return self.ended(End::Fault(f));
                }
            }
        }
    }
}

thread_local! {
    static LINK: RefCell<Option<Link>> = const { RefCell::new(None) };
}

/// Runs `f` (the handler) with `link` installed, and returns its result and what its host calls observed, if they
/// ended the invocation or the session. The link is removed on every return path, unwinding included.
pub(crate) fn with_link<R>(link: Link, f: impl FnOnce() -> R) -> (R, Option<End>) {
    struct Remove;
    impl Drop for Remove {
        fn drop(&mut self) {
            LINK.with(|l| l.borrow_mut().take());
        }
    }
    LINK.with(|l| *l.borrow_mut() = Some(link));
    let remove = Remove;
    let r = f();
    let end = LINK.with(|l| l.borrow_mut().take()).and_then(|k| k.end);
    drop(remove);
    (r, end)
}

/// The settings of the session running this handler; `None` outside a running handler.
pub(crate) fn settings() -> Option<Arc<BindingSettings>> {
    LINK.with(|l| l.borrow().as_ref().map(|k| Arc::clone(&k.settings)))
}

/// The correlation of the invocation this handler runs (WP-D2-02 slice 5): the 16 bytes of the SEAM-20 `ReconcileRef`
/// ID of the operation being gated. `None` outside a running handler, when the broker sent none, or for any length
/// other than 16 (a broker never sends one). A reconcile key, never a deduplication key: the parts of one upload share
/// it. It is meaningful only within this binding's state.
pub fn correlation() -> Option<[u8; CORRELATION_LEN]> {
    LINK.with(|l| {
        l.borrow()
            .as_ref()
            .and_then(|k| <[u8; CORRELATION_LEN]>::try_from(k.correlation.as_slice()).ok())
    })
}

/// Calls host method `method` with its encoded arguments and returns its encoded result. Outside a running handler it
/// is [`HostError::NoInvocation`] and sends nothing.
pub fn call(method: u16, args: &[u8]) -> Result<Vec<u8>, HostError> {
    LINK.with(|l| match l.borrow_mut().as_mut() {
        Some(link) => link.call(method, args),
        None => Err(HostError::NoInvocation),
    })
}

/// [`call`], with the result decoded as `M`. A result that does not decode, or carries an unknown critical extension,
/// is a violation of the broker's: `SESSION_ERROR`, and the session ends ([`HostError::SessionEnded`]).
fn call_decoded<M: Message + Default + HasExtensions>(
    method: u16,
    args: &[u8],
) -> Result<M, HostError> {
    LINK.with(|l| match l.borrow_mut().as_mut() {
        Some(link) => {
            let value = link.call(method, args)?;
            match decode::<M>(&*link.ch, &value) {
                Ok(m) => Ok(m),
                Err(f) => {
                    link.end = Some(End::Fault(f));
                    Err(HostError::SessionEnded)
                }
            }
        }
        None => Err(HostError::NoInvocation),
    })
}

/// Checks a binding key: 1..=[`STATE_MAX_KEY`] bytes.
fn state_key(key: &[u8]) -> Result<(), HostError> {
    if key.is_empty() || key.len() > STATE_MAX_KEY {
        return Err(HostError::Refused("a binding key is 1 to 256 bytes"));
    }
    Ok(())
}

/// Host method 0x0002 `describe` (S3.2): the metadata of the object `source_handle` was issued for, as the broker
/// keeps it. The handle is the opaque `source_handle` of this invocation's input; an empty one is refused before
/// sending. The broker refuses any handle it did not issue for this invocation (`EXT_HANDLE_INVALID`).
pub fn describe(source_handle: &[u8]) -> Result<proto::PermittedMetadata, HostError> {
    if source_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no source handle",
        ));
    }
    let args = proto::DescribeArgs {
        source_handle: source_handle.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    call_decoded(METHOD_DESCRIBE, &args)
}

/// Host method 0x0011 `egress_request` (SEAM-16 §3.12.4, §3.24; S4.23 slice 2 piece A).
pub const METHOD_EGRESS_REQUEST: u16 = 0x0011;
/// The one egress profile, `egress:https-webhook-v1`'s target.
pub const PROFILE_HTTPS_WEBHOOK_V1: &str = "https-webhook-v1";
/// The largest body one `egress_request` sends; a larger one is refused before sending.
pub const EGRESS_MAX_BODY: usize = 32 * 1024;
/// The longest destination name and delivery id.
const EGRESS_MAX_NAME: usize = 64;
const EGRESS_MAX_ID: usize = 128;

/// Host method 0x0011 `egress_request` with the profile `https-webhook-v1` (S4.23 slice 2 piece A): the host POSTs
/// `body` to the destination the operator configured as `destination` for this binding's namespace, signed with that
/// destination's key under the `webhook-id` `delivery_id`, and answers the destination's HTTP status (2xx is
/// delivered; a 3xx is never followed). The worker never sees the URL or the key. Refused before sending: a destination
/// outside `[a-z0-9][a-z0-9._-]{0,63}`, a delivery id outside `[A-Za-z0-9_-]{1,128}` and a body over
/// [`EGRESS_MAX_BODY`]. The host's refusals: `EXT_CAPABILITY_DENIED` (no `egress:https-webhook-v1`, or a destination
/// this binding may not use), `EXT_UNSUPPORTED` (the host gives this worker no egress), `EXT_WORKER_RESOURCE_EXCEEDED`
/// (past 4 calls in one invocation), `EXT_DEPENDENCY_UNAVAILABLE` (no answer from the destination).
pub fn webhook(destination: &str, delivery_id: &str, body: &[u8]) -> Result<u16, HostError> {
    let mut d = destination.bytes();
    let name_ok = d
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && destination.len() <= EGRESS_MAX_NAME
        && d.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        });
    if !name_ok {
        return Err(HostError::Refused(
            "a destination name is not [a-z0-9][a-z0-9._-]{0,63}",
        ));
    }
    let id_ok = (1..=EGRESS_MAX_ID).contains(&delivery_id.len())
        && delivery_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
    if !id_ok {
        return Err(HostError::Refused(
            "a delivery id is not [A-Za-z0-9_-]{1,128}",
        ));
    }
    if body.len() > EGRESS_MAX_BODY {
        return Err(HostError::Refused("an egress body is at most 32 KiB"));
    }
    let args = proto::EgressRequestArgs {
        profile: PROFILE_HTTPS_WEBHOOK_V1.to_owned(),
        destination: destination.to_owned(),
        delivery_id: delivery_id.to_owned(),
        body: body.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::EgressRequestValue = call_decoded(METHOD_EGRESS_REQUEST, &args)?;
    u16::try_from(v.status)
        .ok()
        .filter(|s| (100..=599).contains(s))
        .ok_or(HostError::Refused("the host answered no HTTP status"))
}

/// Host method 0x0009 `heartbeat` (SEAM-16 §3.12.4, job context; S3.4).
pub const METHOD_HEARTBEAT: u16 = 0x0009;
/// Host method 0x0008 `checkpoint` (SEAM-16 §3.12.4, job context; S3.4).
pub const METHOD_CHECKPOINT: u16 = 0x0008;
/// The largest checkpoint (SEAM-16 §3.18.1: at most 4 KiB); a larger one is refused before sending.
pub const CHECKPOINT_MAX: usize = 4096;

/// Host method 0x0009 `heartbeat` (S3.4): this invocation's job is still being worked on, so the host renews its lease.
/// The handle is the opaque `job_handle` of this invocation's input; an empty one is refused before sending. The broker
/// refuses any other handle (`EXT_HANDLE_INVALID`) and, once the coordinator no longer holds the job for this attempt
/// (a cancel, a takeover or an expired lease), answers `EXT_LEASE_FENCED`: stop working on the job.
pub fn heartbeat(job_handle: &[u8]) -> Result<(), HostError> {
    if job_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no job handle",
        ));
    }
    let args = proto::HeartbeatArgs {
        job_handle: job_handle.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    call(METHOD_HEARTBEAT, &args).map(|_| ())
}

/// Host method 0x0008 `checkpoint` (S3.4): records `progress` (at most [`CHECKPOINT_MAX`] bytes) as the job's
/// checkpoint. Refusals as for [`heartbeat`]; a larger progress is refused before sending.
pub fn checkpoint(job_handle: &[u8], progress: &[u8]) -> Result<(), HostError> {
    if job_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no job handle",
        ));
    }
    if progress.len() > CHECKPOINT_MAX {
        return Err(HostError::Refused("a checkpoint is at most 4 KiB"));
    }
    let args = proto::CheckpointArgs {
        job_handle: job_handle.to_vec(),
        progress: progress.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    call(METHOD_CHECKPOINT, &args).map(|_| ())
}

/// Host method 0x0003 `begin_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
pub const METHOD_BEGIN_OUTPUT: u16 = 0x0003;
/// Host method 0x0004 `write_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
pub const METHOD_WRITE_OUTPUT: u16 = 0x0004;
/// Host method 0x0005 `finish_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
pub const METHOD_FINISH_OUTPUT: u16 = 0x0005;
/// The largest derived output (the host's inline bound, 1 MiB); a single chunk over it is refused before sending.
pub const OUTPUT_MAX: usize = 1 << 20;
/// The length of a `DestinationGrantId`.
pub const DESTINATION_GRANT_LEN: usize = 16;

/// Host method 0x0003 `begin_output` (S3.2): opens this job invocation's one derived output at `key` (under
/// `.nvstx-derived/`) with `content_type`, under the destination grant `destination_grant` (the 16 bytes of the
/// `DestinationGrantId` the host publishes under; any other is `EXT_CAPABILITY_DENIED`), and returns its opaque output
/// handle. `idempotency_key` is the worker's: a repeated call with it (and the same grant, key and content type) in
/// this invocation answers the same handle and opens nothing; the published output's key is the host's, never this
/// one. An empty job handle or a grant that is not 16 bytes is refused before sending. The broker answers
/// `EXT_UNSUPPORTED` when its host publishes no output, and `EXT_WORKER_RESOURCE_EXCEEDED` for a second, distinct output.
pub fn begin_output(
    job_handle: &[u8],
    destination_grant: &[u8],
    key: &[u8],
    content_type: &str,
    idempotency_key: &[u8; 32],
) -> Result<Vec<u8>, HostError> {
    if job_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no job handle",
        ));
    }
    if destination_grant.len() != DESTINATION_GRANT_LEN {
        return Err(HostError::Refused("a destination grant is 16 bytes"));
    }
    let args = proto::BeginOutputArgs {
        job_handle: job_handle.to_vec(),
        destination_grant: destination_grant.to_vec(),
        key: key.to_vec(),
        content_type: content_type.to_owned(),
        idempotency_key: idempotency_key.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::BeginOutputValue = call_decoded(METHOD_BEGIN_OUTPUT, &args)?;
    Ok(v.output_handle)
}

/// Host method 0x0004 `write_output` (S3.2): appends `data` to the open output and returns the output's length before
/// it (the chunk receipt's offset). A chunk over [`OUTPUT_MAX`], or a call that does not fit the session's
/// `max_control_body`, is refused before sending; the broker refuses a total past [`OUTPUT_MAX`].
pub fn write_output(output_handle: &[u8], data: &[u8]) -> Result<u64, HostError> {
    if data.len() > OUTPUT_MAX {
        return Err(HostError::Refused("a derived output is at most 1 MiB"));
    }
    let args = proto::WriteOutputArgs {
        output_handle: output_handle.to_vec(),
        data: data.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::WriteOutputValue = call_decoded(METHOD_WRITE_OUTPUT, &args)?;
    Ok(v.offset)
}

/// Host method 0x0005 `finish_output` (S3.2): closes the open output with the SHA-256 of every byte written and stages
/// it, a proposal the host publishes after this invocation answers (SEAM-16 §3.15); returns the staged length. The
/// broker answers `EXT_HOOK_ERROR` for a digest that does not match, and refuses an output outside its bounds (a key
/// outside `.nvstx-derived/` or the source's own key); the output closes either way.
pub fn finish_output(output_handle: &[u8], sha256: &[u8; 32]) -> Result<u64, HostError> {
    let args = proto::FinishOutputArgs {
        output_handle: output_handle.to_vec(),
        sha256: sha256.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::FinishOutputValue = call_decoded(METHOD_FINISH_OUTPUT, &args)?;
    Ok(v.length)
}

/// Host method 0x0010 `catalog_snapshot` (SEAM-16 §3.12.4, `catalog.snapshot`, job context; S4.24 slice 1).
pub const METHOD_CATALOG: u16 = 0x0010;
/// The most rows one catalog page may ask for.
pub const CATALOG_ROWS_MAX: u32 = 256;

/// One current object of a catalog snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    /// The object key.
    pub key: Vec<u8>,
    /// Its current version's length.
    pub logical_length: u64,
    /// Its ETag.
    pub etag: Vec<u8>,
    /// Its last-modified time, Unix nanoseconds.
    pub last_modified_ns: i64,
    /// Its storage class.
    pub storage_class: u32,
}

fn catalog_call(
    job_handle: &[u8],
    op: u32,
    snapshot_handle: &[u8],
    limit: u32,
) -> Result<proto::CatalogSnapshotValue, HostError> {
    if job_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no job handle",
        ));
    }
    let args = proto::CatalogSnapshotArgs {
        job_handle: job_handle.to_vec(),
        op,
        snapshot_handle: snapshot_handle.to_vec(),
        limit,
        extensions: Default::default(),
    }
    .encode_to_vec();
    if op == 3 {
        call(METHOD_CATALOG, &args)?;
        return Ok(proto::CatalogSnapshotValue::default());
    }
    call_decoded(METHOD_CATALOG, &args)
}

/// Host method 0x0010 `catalog_snapshot`, OPEN (S4.24 slice 1): pins one snapshot of this job's own bucket (the host's
/// choice, never the worker's) and returns its opaque handle and its lease in milliseconds. At most one is open per
/// invocation (`EXT_WORKER_RESOURCE_EXCEEDED`); a host with no catalog answers `EXT_UNSUPPORTED`.
pub fn catalog_open(job_handle: &[u8]) -> Result<(Vec<u8>, u64), HostError> {
    let v = catalog_call(job_handle, 1, &[], 0)?;
    Ok((v.snapshot_handle, v.expires_in_ms))
}

/// Host method 0x0010 `catalog_snapshot`, SCAN: the next page (at most `limit`, 1..=[`CATALOG_ROWS_MAX`], rows) of the
/// open snapshot, after the last key the previous page answered, and whether the snapshot is exhausted. Past the
/// snapshot's lease the host answers `ERR_SNAPSHOT_EXPIRED` (open a new snapshot) and closes it. A limit outside the
/// range is refused before sending.
pub fn catalog_scan(
    job_handle: &[u8],
    snapshot_handle: &[u8],
    limit: u32,
) -> Result<(Vec<CatalogEntry>, bool), HostError> {
    if !(1..=CATALOG_ROWS_MAX).contains(&limit) {
        return Err(HostError::Refused("a catalog page is 1..=256 rows"));
    }
    let v = catalog_call(job_handle, 2, snapshot_handle, limit)?;
    let rows = v
        .entries
        .into_iter()
        .map(|e| CatalogEntry {
            key: e.key,
            logical_length: e.logical_length,
            etag: e.etag,
            last_modified_ns: e.last_modified_ns,
            storage_class: e.storage_class,
        })
        .collect();
    Ok((rows, v.done))
}

/// Host method 0x0010 `catalog_snapshot`, CLOSE: ends the open snapshot (the host drops its pin).
pub fn catalog_close(job_handle: &[u8], snapshot_handle: &[u8]) -> Result<(), HostError> {
    catalog_call(job_handle, 3, snapshot_handle, 0).map(|_| ())
}

/// Host method 0x000E `propose_mutation` (SEAM-16 §3.12.4, `mutation.propose:<kind>`, job context; S4.25 task 2).
pub const METHOD_PROPOSE: u16 = 0x000E;
/// The longest key a proposal may name.
pub const PROPOSAL_KEY_MAX: usize = 1024;

/// What the host made of a delete proposal (status OK).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// The version is deleted.
    Applied,
    /// Nothing to delete: the key had no current object at the snapshot, or that version is gone.
    Absent,
    /// Refused for good, nothing deleted, with the refusal's code name (a version written since the snapshot, a legal
    /// hold, retention, no grant or right).
    Refused(String),
}

/// Host method 0x000E `propose_mutation`, kind delete (S4.25 task 2): proposes deleting `key` of this job's own
/// bucket as the open catalog snapshot `snapshot_handle` sees it. The host deletes the version the key had at the
/// snapshot only while it is still current and after its own rechecks; a recheck it cannot evaluate now answers
/// `EXT_DEPENDENCY_UNAVAILABLE` and the delivery is redelivered. A key outside 1..=1024 bytes is refused before sending.
pub fn propose_delete(
    job_handle: &[u8],
    snapshot_handle: &[u8],
    key: &[u8],
) -> Result<Proposal, HostError> {
    if job_handle.is_empty() {
        return Err(HostError::Refused(
            "this invocation was given no job handle",
        ));
    }
    if key.is_empty() || key.len() > PROPOSAL_KEY_MAX {
        return Err(HostError::Refused("a proposal's key is 1..=1024 bytes"));
    }
    let args = proto::ProposeMutationArgs {
        job_handle: job_handle.to_vec(),
        kind: 2,
        snapshot_handle: snapshot_handle.to_vec(),
        key: key.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::ProposeMutationValue = call_decoded(METHOD_PROPOSE, &args)?;
    match v.outcome {
        1 => Ok(Proposal::Applied),
        2 => Ok(Proposal::Absent),
        3 => Ok(Proposal::Refused(v.refusal)),
        _ => Err(HostError::Refused(
            "the host answered an unknown proposal outcome",
        )),
    }
}

/// Host method 0x0006 `state_get`: this binding's version and value of `key`, or `None` when the key is absent. A key
/// outside 1..=256 bytes is refused before sending.
pub fn state_get(key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, HostError> {
    state_key(key)?;
    let args = proto::StateGetArgs {
        key: key.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::StateGetValue = call_decoded(METHOD_STATE_GET, &args)?;
    Ok(v.found.then_some((v.version, v.value)))
}

/// Host method 0x0007 `state_compare_exchange`: stores `value` under `key` if the key's current version is `expected`
/// (`None`: only if the key is absent) and returns the new version (1 for a created key). A version mismatch is
/// [`HostError::VersionMismatch`] with the current version, and nothing was stored. A key outside 1..=256 bytes, a
/// value over [`STATE_MAX_VALUE`] (60 KiB) or a call that does not fit the session's `max_control_body` is refused before sending.
pub fn state_compare_exchange(
    key: &[u8],
    expected: Option<u64>,
    value: &[u8],
) -> Result<u64, HostError> {
    state_key(key)?;
    if value.len() > STATE_MAX_VALUE {
        return Err(HostError::Refused("a state value is at most 61,440 bytes"));
    }
    let args = proto::StateCasArgs {
        key: key.to_vec(),
        has_expected: expected.is_some(),
        expected_version: expected.unwrap_or(0),
        value: value.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let v: proto::StateCasValue = call_decoded(METHOD_STATE_CAS, &args)?;
    if v.swapped {
        Ok(v.version)
    } else {
        Err(HostError::VersionMismatch(
            (v.version != 0).then_some(v.version),
        ))
    }
}

/// A field key: `[a-z][a-z0-9_]{0,31}`.
fn key_ok(k: &str) -> bool {
    let mut b = k.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && k.len() <= LOG_MAX_KEY
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether `s` holds a Unicode Cc (control) character.
fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Checks a log record against the bounds of SEAM-16 §3.12.4 0x000B (as built in WP-D2-02 slice 3) and returns its
/// encoding. The broker checks the same bounds again.
pub fn log_args(level: u32, message: &str, fields: &[(&str, &str)]) -> Result<Vec<u8>, HostError> {
    if !(1..=4).contains(&level) {
        return Err(HostError::Refused(
            "the level is not error, warn, info or debug",
        ));
    }
    if message.len() > LOG_MAX_MESSAGE {
        return Err(HostError::Refused("the message is over 1024 bytes"));
    }
    if has_control(message) {
        return Err(HostError::Refused("the message holds a control character"));
    }
    if fields.len() > LOG_MAX_FIELDS {
        return Err(HostError::Refused("more than 16 fields"));
    }
    let mut record = proto::LogRecord {
        level,
        message: message.to_owned(),
        ..Default::default()
    };
    for (k, v) in fields {
        if !key_ok(k) {
            return Err(HostError::Refused(
                "a field key is not [a-z][a-z0-9_]{0,31}",
            ));
        }
        if v.len() > LOG_MAX_VALUE || has_control(v) {
            return Err(HostError::Refused(
                "a field value is over 256 bytes or holds a control character",
            ));
        }
        if record
            .fields
            .insert((*k).to_owned(), (*v).to_owned())
            .is_some()
        {
            return Err(HostError::Refused("a field key repeats"));
        }
    }
    let args = record.encode_to_vec();
    if args.len() > LOG_MAX_RECORD {
        return Err(HostError::Refused("the encoded record is over 4 KiB"));
    }
    Ok(args)
}

/// Host method 0x000B `log`: checks the record's bounds, then calls the host. A refused bound sends nothing.
pub fn log(level: u32, message: &str, fields: &[(&str, &str)]) -> Result<(), HostError> {
    let args = log_args(level, message, fields)?;
    call(METHOD_LOG, &args).map(|_| ())
}

/// Whether `name` can be a declared metric's name: `^[a-z][a-z0-9_]{0,47}$`, not starting with
/// [`METRIC_RESERVED_PREFIX`] (the manifest rule; the broker emits only names the package declared).
pub fn metric_name_ok(name: &str) -> bool {
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= METRIC_MAX_NAME
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        && !name.starts_with(METRIC_RESERVED_PREFIX)
}

/// Host method 0x000A `emit_metric` (WP-D2-02 slice 7): one value of the declared metric `name`, of `kind`
/// ([`METRIC_KIND_COUNTER`] with a delta ≥ 0, or [`METRIC_KIND_GAUGE`]). Refused before sending, so nothing is sent: a
/// name outside the manifest syntax, another kind, a negative counter delta, and a call past
/// [`METRIC_CALLS_PER_INVOCATION`] in this invocation. The host answers the rest: `EXT_CAPABILITY_DENIED` for a name
/// the package did not declare, `EXT_WORKER_RESOURCE_EXCEEDED` for a kind that is not the declared one or past the
/// binding's rate bound.
pub fn emit_metric(name: &str, value: i64, kind: u32) -> Result<(), HostError> {
    if !metric_name_ok(name) {
        return Err(HostError::Refused(
            "a metric name is [a-z][a-z0-9_]{0,47} and does not start with nvstx_",
        ));
    }
    match kind {
        METRIC_KIND_COUNTER if value < 0 => {
            return Err(HostError::Refused("a counter's delta is at least 0"));
        }
        METRIC_KIND_COUNTER | METRIC_KIND_GAUGE => {}
        _ => return Err(HostError::Refused("a metric is a counter or a gauge")),
    }
    let args = proto::EmitMetricArgs {
        name: name.to_owned(),
        value,
        kind,
        extensions: Default::default(),
    }
    .encode_to_vec();
    LINK.with(|l| match l.borrow_mut().as_mut() {
        Some(link) => {
            if link.metric_calls >= METRIC_CALLS_PER_INVOCATION {
                return Err(HostError::Refused(
                    "more than 64 metric calls in one invocation",
                ));
            }
            link.metric_calls += 1;
            link.call(METHOD_EMIT_METRIC, &args).map(|_| ())
        }
        None => Err(HostError::NoInvocation),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // unit tests; SEAM-01 §3.11

    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io;
    use std::rc::Rc;

    use prost::Message;

    use super::*;
    use crate::frame::{FrameHeader, decode_header, encode_header};
    use crate::session::{self, Exit, SessionFault, Transport, WorkerConfig};
    use crate::{Handler, HookEntry};

    /// A fake transport: scripted broker messages in, the worker's messages recorded. A script entry may be produced
    /// from what the worker has sent so far (to answer on the stream it chose).
    type Step = Box<dyn Fn(&[Vec<u8>]) -> Vec<u8>>;

    #[derive(Default)]
    struct Fake {
        script: RefCell<VecDeque<Step>>,
        sent: RefCell<Vec<Vec<u8>>>,
    }

    #[derive(Clone, Default)]
    struct Tx(Rc<Fake>);

    impl Transport for Tx {
        fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
            self.0.sent.borrow_mut().push(msg.to_vec());
            Ok(())
        }
        fn recv_msg(&self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(step) = self.0.script.borrow_mut().pop_front() else {
                return Ok(0);
            };
            let m = step(&self.0.sent.borrow());
            buf[..m.len()].copy_from_slice(&m);
            Ok(m.len())
        }
    }

    fn frame(t: FrameType, stream: u64, body: &[u8]) -> Vec<u8> {
        let mut m = encode_header(&FrameHeader {
            frame_type: t,
            flags: 0,
            stream_id: stream,
            body_len: u32::try_from(body.len()).unwrap(),
        })
        .to_vec();
        m.extend_from_slice(body);
        m
    }

    fn fixed(m: Vec<u8>) -> Step {
        Box::new(move |_| m.clone())
    }

    fn launch() -> Step {
        let l = proto::Launch {
            spawn_nonce: vec![0x11; 32],
            release_digest: vec![0x22; 32],
            extensions: Default::default(),
        };
        fixed(frame(FrameType::Launch, 0, &l.encode_to_vec()))
    }

    /// A `HELLO_ACK` with a configless binding's settings (`{}`; WP-D2-02 slice 4 makes the config mandatory).
    fn hello_ack() -> Step {
        let a = proto::HelloAck {
            rpc_version: 1,
            config: Some(proto::BindingConfig {
                settings_json: b"{}".to_vec(),
                config_digest: crate::config::EMPTY_SETTINGS_DIGEST.to_vec(),
                extensions: Default::default(),
            }),
            ..Default::default()
        };
        fixed(frame(FrameType::HelloAck, 0, &a.encode_to_vec()))
    }

    fn invoke(stream: u64) -> Step {
        invoke_with(stream, Vec::new())
    }

    /// An `INVOKE` of `put.admit` on `stream` carrying `correlation` (WP-D2-02 slice 5).
    fn invoke_with(stream: u64, correlation: Vec<u8>) -> Step {
        let inv = proto::Invoke {
            context: Some(proto::InvocationContext {
                invocation_id: vec![0xDE, 0xAD, 0xBE, 0xEF],
                hook: 1,
                binding_set_generation: 7,
                deadline_ms: 50,
                correlation,
            }),
            input: Some(proto::HookInput {
                input: Some(proto::hook_input::Input::Metadata(
                    proto::MetadataInput::default(),
                )),
            }),
            extensions: Default::default(),
        };
        fixed(frame(FrameType::Invoke, stream, &inv.encode_to_vec()))
    }

    /// The last frame the worker sent, decoded.
    fn last(sent: &[Vec<u8>]) -> (FrameHeader, Vec<u8>) {
        let m = sent.last().expect("a sent frame");
        (decode_header(m, 1 << 20).unwrap(), m[24..].to_vec())
    }

    /// A `HOST_RESULT` with `status` on the stream of the worker's last `HOST_CALL` (a `PONG` may have followed it).
    fn answer(status: &'static str) -> Step {
        Box::new(move |sent| {
            let h = sent
                .iter()
                .rev()
                .map(|m| decode_header(m, 1 << 20).unwrap())
                .find(|h| h.frame_type == FrameType::HostCall)
                .expect("a HOST_CALL to answer");
            let r = proto::HostResult {
                status: status.to_owned(),
                ..Default::default()
            };
            frame(FrameType::HostResult, h.stream_id, &r.encode_to_vec())
        })
    }

    fn ping(nonce: u64) -> Step {
        let p = proto::Ping {
            nonce,
            extensions: Default::default(),
        };
        fixed(frame(FrameType::Ping, 0, &p.encode_to_vec()))
    }

    thread_local! {
        static OUTCOMES: RefCell<Vec<Result<(), HostError>>> = const { RefCell::new(Vec::new()) };
    }

    /// A gate that logs once per call and records what `log` returned.
    fn logging_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        let r = log(3, "row 7 accepted", &[("rows", "7")]);
        OUTCOMES.with(|o| o.borrow_mut().push(r));
        proto::hook_result::Result::Decision(proto::Decision {
            kind: proto::decision::Kind::Continue as i32,
            ..Default::default()
        })
    }

    fn hooks() -> [HookEntry; 1] {
        [HookEntry {
            hook: "put.admit",
            code: 1,
            handler: Handler::Gate(logging_gate),
        }]
    }

    fn cfg() -> WorkerConfig {
        WorkerConfig {
            sdk_version: "0.1.0".to_owned(),
            entry: "t".to_owned(),
            features: 0,
            features_required: 0,
        }
    }

    /// How the session ended, what the worker sent, and what each `log` returned.
    type Ran = (
        Result<Exit, SessionFault>,
        Vec<Vec<u8>>,
        Vec<Result<(), HostError>>,
    );

    fn run(steps: Vec<Step>) -> Ran {
        OUTCOMES.with(|o| o.borrow_mut().clear());
        let tx = Tx::default();
        tx.0.script.borrow_mut().extend(steps);
        let r = session::run(tx.clone(), &hooks(), &cfg());
        let sent = tx.0.sent.borrow().clone();
        (r, sent, OUTCOMES.with(|o| o.borrow().clone()))
    }

    fn of_type(sent: &[Vec<u8>], t: FrameType) -> Vec<(FrameHeader, Vec<u8>)> {
        sent.iter()
            .map(|m| (decode_header(m, 1 << 20).unwrap(), m[24..].to_vec()))
            .filter(|(h, _)| h.frame_type == t)
            .collect()
    }

    /// ALLOW: the handler's log is `Ok`, sent as HOST_CALL on stream 2 for the in-flight invocation, and the
    /// invocation's result follows on its own stream; a second invocation's call takes the next even stream, 4.
    #[test]
    fn a_logging_handler_gets_ok_on_stream_2() {
        let (r, sent, outcomes) = run(vec![
            launch(),
            hello_ack(),
            invoke(1),
            answer(""),
            invoke(3),
            answer(""),
        ]);
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(outcomes, [Ok(()), Ok(())]);
        let calls = of_type(&sent, FrameType::HostCall);
        assert_eq!(
            calls.iter().map(|(h, _)| h.stream_id).collect::<Vec<_>>(),
            [2, 4]
        );
        let c = proto::HostCall::decode(calls[0].1.as_slice()).unwrap();
        assert_eq!(c.invocation_id, [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(c.method, u32::from(METHOD_LOG));
        let rec = proto::LogRecord::decode(c.args.as_slice()).unwrap();
        assert_eq!((rec.level, rec.message.as_str()), (3, "row 7 accepted"));
        assert_eq!(rec.fields.get("rows").map(String::as_str), Some("7"));
        // the HOST_CALL is the golden fixture's bytes (schemas/rpc/fixtures/ext-worker/messages.v1/host-call-log.hex)
        let golden =
            include_str!("../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-log.hex");
        let golden: Vec<u8> = golden
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace())
            .map(|t| u8::from_str_radix(t, 16).unwrap())
            .collect();
        assert_eq!(calls[0].1, golden);
        let results = of_type(&sent, FrameType::InvokeResult);
        assert_eq!(
            results.iter().map(|(h, _)| h.stream_id).collect::<Vec<_>>(),
            [1, 3]
        );
    }

    /// A PING while the call waits is answered with its nonce, and the call still gets its answer.
    #[test]
    fn a_ping_during_the_wait_is_answered() {
        let (r, sent, outcomes) = run(vec![launch(), hello_ack(), invoke(1), ping(42), answer("")]);
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(outcomes, [Ok(())]);
        let pongs = of_type(&sent, FrameType::Pong);
        assert_eq!(pongs.len(), 1);
        assert_eq!(
            proto::Ping::decode(pongs[0].1.as_slice()).unwrap().nonce,
            42
        );
        assert_eq!(of_type(&sent, FrameType::InvokeResult).len(), 1);
    }

    /// DENY: `EXT_CAPABILITY_DENIED` comes back as `Err` with that code; the handler's result is still sent.
    #[test]
    fn a_denied_call_is_err_with_the_code() {
        let (r, sent, outcomes) = run(vec![
            launch(),
            hello_ack(),
            invoke(1),
            answer("EXT_CAPABILITY_DENIED"),
        ]);
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(
            outcomes,
            [Err(HostError::Status("EXT_CAPABILITY_DENIED".to_owned()))]
        );
        assert_eq!(of_type(&sent, FrameType::InvokeResult).len(), 1);
    }

    /// A HOST_RESULT on another stream, or an INVOKE while a call waits, is a violation: SESSION_ERROR, and the
    /// session ends with a protocol fault.
    #[test]
    fn a_result_on_another_stream_is_a_violation() {
        let wrong = Box::new(|sent: &[Vec<u8>]| {
            let (h, _) = last(sent);
            frame(
                FrameType::HostResult,
                h.stream_id + 2,
                &proto::HostResult::default().encode_to_vec(),
            )
        });
        for (case, step) in [("wrong stream", wrong as Step), ("INVOKE", invoke(3))] {
            let (r, sent, outcomes) = run(vec![launch(), hello_ack(), invoke(1), step]);
            assert!(matches!(r, Err(SessionFault::Protocol(_))), "{case}: {r:?}");
            assert_eq!(outcomes, [Err(HostError::SessionEnded)], "{case}");
            assert_eq!(of_type(&sent, FrameType::SessionError).len(), 1, "{case}");
            assert!(of_type(&sent, FrameType::InvokeResult).is_empty(), "{case}");
        }
    }

    /// CANCEL of the invocation while the call waits: `Err`, no result on the cancelled stream, and the session goes
    /// on; GOAWAY ends the session cleanly.
    #[test]
    fn cancel_and_goaway_end_the_call() {
        let cancel = proto::Cancel {
            stream: 1,
            ..Default::default()
        };
        let (r, sent, outcomes) = run(vec![
            launch(),
            hello_ack(),
            invoke(1),
            fixed(frame(FrameType::Cancel, 1, &cancel.encode_to_vec())),
            invoke(3),
            answer(""),
        ]);
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(outcomes, [Err(HostError::SessionEnded), Ok(())]);
        let results = of_type(&sent, FrameType::InvokeResult);
        assert_eq!(
            results.iter().map(|(h, _)| h.stream_id).collect::<Vec<_>>(),
            [3]
        );
        let goaway = proto::GoAway::default();
        let (r, _, outcomes) = run(vec![
            launch(),
            hello_ack(),
            invoke(1),
            fixed(frame(FrameType::GoAway, 0, &goaway.encode_to_vec())),
        ]);
        assert_eq!(r, Ok(Exit::GoAway));
        assert_eq!(outcomes, [Err(HostError::SessionEnded)]);
    }

    /// Outside a handler there is no link: `NoInvocation`, and nothing is sent. A refused bound sends nothing either.
    #[test]
    fn no_invocation_and_refused_bounds_send_nothing() {
        assert_eq!(log(3, "x", &[]), Err(HostError::NoInvocation));
        assert_eq!(call(METHOD_LOG, &[]), Err(HostError::NoInvocation));
        let long = "x".repeat(LOG_MAX_MESSAGE + 1);
        let big = "v".repeat(LOG_MAX_VALUE);
        let many: Vec<(String, &str)> = (0..=LOG_MAX_FIELDS)
            .map(|i| (format!("k{i}"), "v"))
            .collect();
        let many: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        let full: Vec<(String, &str)> = (0..LOG_MAX_FIELDS)
            .map(|i| (format!("k{i:02}"), big.as_str()))
            .collect();
        let full: Vec<(&str, &str)> = full.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        for (case, level, msg, fields) in [
            ("level 0", 0, "x", &[][..]),
            ("level 5", 5, "x", &[][..]),
            ("long message", 3, long.as_str(), &[][..]),
            ("control character", 3, "a\nb", &[][..]),
            ("17 fields", 3, "x", &many[..]),
            ("bad key", 3, "x", &[("Rows", "1")][..]),
            ("key with a dash", 3, "x", &[("a-b", "1")][..]),
            ("control in a value", 3, "x", &[("k", "\u{7}")][..]),
            ("over 4 KiB", 3, &long[..LOG_MAX_MESSAGE], &full[..]),
        ] {
            assert!(
                matches!(log_args(level, msg, fields), Err(HostError::Refused(_))),
                "{case}"
            );
        }
        // paired positive: the largest record under every per-field bound, and a 32-byte key
        let key = format!("a{}", "b".repeat(LOG_MAX_KEY - 1));
        assert!(log_args(4, "ok", &[(key.as_str(), "v")]).is_ok());
        assert!(log_args(1, &long[..LOG_MAX_MESSAGE], &[]).is_ok());
    }

    // ---- WP-D2-02 slice 4: the binding's settings in HELLO_ACK ----

    /// The bytes of a golden fixture's `.hex` text.
    fn hex_fixture(text: &str) -> Vec<u8> {
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .flat_map(|l| l.split('#').next().unwrap_or("").split_whitespace())
            .map(|t| u8::from_str_radix(t, 16).unwrap())
            .collect()
    }

    /// A gate that denies naming the first key of its settings and that key's value, then the settings' digest.
    fn config_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        let s = crate::config::current();
        let parts: Vec<&str> = s.json().split('"').collect();
        let digest: String = s.digest().iter().map(|b| format!("{b:02x}")).collect();
        proto::hook_result::Result::Decision(proto::Decision {
            kind: proto::decision::Kind::Deny as i32,
            reason: format!(
                "{}={} {digest}",
                parts.get(1).unwrap_or(&""),
                parts.get(3).unwrap_or(&"")
            ),
            code: String::new(),
        })
    }

    fn run_config(ack: Vec<u8>) -> (Result<Exit, SessionFault>, Vec<Vec<u8>>) {
        let tx = Tx::default();
        tx.0.script.borrow_mut().extend([
            launch(),
            fixed(frame(FrameType::HelloAck, 0, &ack)),
            invoke(1),
        ]);
        let gate = [HookEntry {
            hook: "put.admit",
            code: 1,
            handler: Handler::Gate(config_gate),
        }];
        // the golden HELLO_ACK agrees feature 1, so this worker offers it (as the golden HELLO does)
        let offers_1 = WorkerConfig {
            features: 1,
            ..cfg()
        };
        let r = session::run(tx.clone(), &gate, &offers_1);
        let sent = tx.0.sent.borrow().clone();
        (r, sent)
    }

    /// ALLOW: the golden `HELLO_ACK` with config (`hello-ack-config.hex`) reaches the handler, which denies naming the
    /// key it found in `config_json` and the digest; the digest is the fixture's, computed outside the code (sha256sum).
    #[test]
    fn a_handler_reads_the_settings_of_hello_ack() {
        let ack = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/hello-ack-config.hex"
        ));
        let (r, sent) = run_config(ack);
        assert_eq!(r, Ok(Exit::PeerClosed));
        let results = of_type(&sent, FrameType::InvokeResult);
        assert_eq!(results.len(), 1);
        let res = proto::InvokeResult::decode(results[0].1.as_slice()).unwrap();
        let Some(proto::hook_result::Result::Decision(d)) = res.outcome.and_then(|o| o.result)
        else {
            panic!("no decision");
        };
        assert_eq!(d.kind, proto::decision::Kind::Deny as i32);
        assert_eq!(
            d.reason,
            "required=dataset-id 581cbb749034f3d0fed7046c6416a063256c198eebc0325e9a9edcc4b73d363b"
        );
        // and outside the handler there are no settings left behind: `{}` again
        assert_eq!(crate::config::current().json(), "{}");
    }

    /// DENY: a `HELLO_ACK` without config (the slice-2 fixture `hello-ack.hex`), with a digest that is not 32 bytes, or
    /// with settings that are not an object is a violation: `SESSION_ERROR`, a protocol fault, and no handler runs.
    #[test]
    fn a_bad_or_absent_config_is_a_session_violation() {
        let with = |json: &[u8], digest: Vec<u8>| {
            proto::HelloAck {
                rpc_version: 1,
                config: Some(proto::BindingConfig {
                    settings_json: json.to_vec(),
                    config_digest: digest,
                    extensions: Default::default(),
                }),
                ..Default::default()
            }
            .encode_to_vec()
        };
        let absent = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/hello-ack.hex"
        ));
        for (case, ack) in [
            ("absent", absent),
            ("31-byte digest", with(b"{}", vec![0; 31])),
            ("no digest", with(b"{}", Vec::new())),
            ("an array", with(b"[]", vec![0; 32])),
            ("not UTF-8", with(b"{\xc3}", vec![0; 32])),
        ] {
            let (r, sent) = run_config(ack);
            assert!(matches!(r, Err(SessionFault::Protocol(_))), "{case}: {r:?}");
            let errors = of_type(&sent, FrameType::SessionError);
            assert_eq!(errors.len(), 1, "{case}");
            let e = proto::SessionError::decode(errors[0].1.as_slice()).unwrap();
            assert_eq!(e.status, "protocol_violation", "{case}");
            assert!(of_type(&sent, FrameType::InvokeResult).is_empty(), "{case}");
        }
        // paired positive: the same frame with `{}` and a 32-byte digest is accepted and the handler runs (the worker
        // checks the digest's length only; it has no SHA-256 to recompute it, `crate::config`)
        let (r, sent) = run_config(with(b"{}", vec![0; 32]));
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(of_type(&sent, FrameType::InvokeResult).len(), 1);
    }

    // ---- WP-D2-02 slice 5: binding state and the correlation ----

    thread_local! {
        static SEEN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn seen(s: String) {
        SEEN.with(|v| v.borrow_mut().push(s));
    }

    fn cont() -> proto::hook_result::Result {
        proto::hook_result::Result::Decision(proto::Decision {
            kind: proto::decision::Kind::Continue as i32,
            ..Default::default()
        })
    }

    /// A `HOST_RESULT` with status "" and `value` on the stream of the worker's last `HOST_CALL`.
    fn answer_value(value: Vec<u8>) -> Step {
        Box::new(move |sent| {
            let h = sent
                .iter()
                .rev()
                .map(|m| decode_header(m, 1 << 20).unwrap())
                .find(|h| h.frame_type == FrameType::HostCall)
                .expect("a HOST_CALL to answer");
            let r = proto::HostResult {
                status: String::new(),
                value: value.clone(),
                extensions: Default::default(),
            };
            frame(FrameType::HostResult, h.stream_id, &r.encode_to_vec())
        })
    }

    fn get_value(found: bool, version: u64, value: &[u8]) -> Vec<u8> {
        proto::StateGetValue {
            found,
            version,
            value: value.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn cas_value(swapped: bool, version: u64) -> Vec<u8> {
        proto::StateCasValue {
            swapped,
            version,
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    /// A gate that walks the state methods and records each result.
    fn state_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        seen(format!("{:?}", state_get(b"counter")));
        seen(format!(
            "{:?}",
            state_compare_exchange(b"counter", None, b"1")
        ));
        seen(format!(
            "{:?}",
            state_compare_exchange(b"counter", Some(1), b"2")
        ));
        seen(format!(
            "{:?}",
            state_compare_exchange(b"other", Some(4), b"x")
        ));
        seen(format!("{:?}", state_get(b"counter")));
        cont()
    }

    fn run_with(
        gate: crate::WireHookFn,
        steps: Vec<Step>,
    ) -> (Result<Exit, SessionFault>, Vec<Vec<u8>>, Vec<String>) {
        SEEN.with(|v| v.borrow_mut().clear());
        let tx = Tx::default();
        tx.0.script.borrow_mut().extend(steps);
        let hooks = [HookEntry {
            hook: "put.admit",
            code: 1,
            handler: Handler::Gate(gate),
        }];
        let r = session::run(tx.clone(), &hooks, &cfg());
        let sent = tx.0.sent.borrow().clone();
        (r, sent, SEEN.with(|v| v.borrow().clone()))
    }

    /// ALLOW and DENY of the state methods on the wire: each call is `HOST_CALL` 0x0006/0x0007 with the args the
    /// `.proto` defines; `found = false` is `None`, a swap its version, `swapped = false` a `VersionMismatch` carrying
    /// the current version (0 on the wire: `None`, the key is absent), and a found value its version and bytes.
    #[test]
    fn state_calls_encode_their_args_and_map_their_answers() {
        let (r, sent, got) = run_with(
            state_gate,
            vec![
                launch(),
                hello_ack(),
                invoke(1),
                answer_value(get_value(false, 0, b"")),
                answer_value(cas_value(true, 1)),
                answer_value(cas_value(false, 3)),
                answer_value(cas_value(false, 0)),
                answer_value(get_value(true, 3, b"x")),
            ],
        );
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(
            got,
            [
                "Ok(None)",
                "Ok(1)",
                "Err(VersionMismatch(Some(3)))",
                "Err(VersionMismatch(None))",
                "Ok(Some((3, [120])))",
            ]
        );
        let calls: Vec<proto::HostCall> = of_type(&sent, FrameType::HostCall)
            .iter()
            .map(|(_, b)| proto::HostCall::decode(b.as_slice()).unwrap())
            .collect();
        assert_eq!(
            calls.iter().map(|c| c.method).collect::<Vec<_>>(),
            [6, 7, 7, 7, 6]
        );
        let g = proto::StateGetArgs::decode(calls[0].args.as_slice()).unwrap();
        assert_eq!(g.key, b"counter");
        let create = proto::StateCasArgs::decode(calls[1].args.as_slice()).unwrap();
        assert_eq!(
            (
                create.key.as_slice(),
                create.has_expected,
                create.value.as_slice()
            ),
            (&b"counter"[..], false, &b"1"[..])
        );
        let replace = proto::StateCasArgs::decode(calls[2].args.as_slice()).unwrap();
        assert_eq!(
            (
                replace.has_expected,
                replace.expected_version,
                replace.value.as_slice()
            ),
            (true, 1, &b"2"[..])
        );
        // the golden HOST_CALL of state_get "counter" (schemas/rpc/fixtures/ext-worker/messages.v1/host-call-state-get.hex)
        let golden = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-state-get.hex"
        ));
        assert_eq!(of_type(&sent, FrameType::HostCall)[0].1, golden);
        // and the replace at version 1 is host-call-state-cas.hex
        let golden = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-state-cas.hex"
        ));
        assert_eq!(of_type(&sent, FrameType::HostCall)[2].1, golden);
    }

    /// A gate that tries the calls over a bound, then the call at the value cap with the longest key, which is sent.
    fn bounds_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        let key = vec![b'k'; STATE_MAX_KEY];
        seen(format!("{:?}", state_get(b"")));
        seen(format!("{:?}", state_get(&[b'k'; STATE_MAX_KEY + 1])));
        // the cap + 1 (61,441 B), even with a 1-byte key: refused, never sent
        seen(format!(
            "{:?}",
            state_compare_exchange(b"k", None, &vec![0; STATE_MAX_VALUE + 1])
        ));
        // exactly the cap (61,440 B) with the longest key and an expected version: fits one control frame
        seen(format!(
            "{:?}",
            state_compare_exchange(&key, Some(u64::MAX - 1), &vec![0; STATE_MAX_VALUE])
        ));
        cont()
    }

    /// SEAM-16 §3.12.4 (owner's ruling, 10 November 2026: value ≤ 61,440 B). DENY: a 0- or 257-byte key and a
    /// 61,441-byte value are refused by the runtime and nothing is sent. PRESERVE: a 61,440-byte value with a 256-byte
    /// key is sent in one `HOST_CALL` within the default `max_control_body` and answered. Outside a handler the state
    /// methods are `NoInvocation` (the bound is checked first: a bad key is refused even there).
    #[test]
    fn state_bounds_are_refused_before_sending() {
        let (r, sent, got) = run_with(
            bounds_gate,
            vec![
                launch(),
                hello_ack(),
                invoke(1),
                answer_value(cas_value(true, 1)),
            ],
        );
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(got.len(), 4);
        for g in &got[..3] {
            assert!(g.starts_with("Err(Refused("), "{g}");
        }
        assert_eq!(got[3], "Ok(1)");
        let calls = of_type(&sent, FrameType::HostCall);
        assert_eq!(calls.len(), 1, "only the call that fits is sent");
        assert_eq!(calls[0].0.stream_id, 2, "a refused call opens no stream");
        assert!(calls[0].1.len() <= crate::frame::DEFAULT_MAX_CONTROL_BODY as usize);
        assert_eq!(state_get(b"k"), Err(HostError::NoInvocation));
        assert_eq!(
            state_compare_exchange(b"k", None, b"v"),
            Err(HostError::NoInvocation)
        );
        assert!(matches!(state_get(b""), Err(HostError::Refused(_))));
    }

    /// A gate that records the invocation's correlation.
    fn correlation_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        seen(format!("{:?}", correlation()));
        cont()
    }

    /// ALLOW: 16 correlation bytes reach the handler; DENY: an empty correlation, or one of another length (which no
    /// broker sends), is `None`, and so is the correlation outside a handler.
    #[test]
    fn the_correlation_reaches_the_handler_only_as_sixteen_bytes() {
        let (r, _, got) = run_with(
            correlation_gate,
            vec![
                launch(),
                hello_ack(),
                invoke_with(1, vec![0xAB; 16]),
                invoke_with(3, Vec::new()),
                invoke_with(5, vec![0xAB; 15]),
                invoke_with(7, vec![0xAB; 17]),
            ],
        );
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(
            got,
            [
                format!("{:?}", Some([0xABu8; 16])),
                "None".to_owned(),
                "None".to_owned(),
                "None".to_owned()
            ]
        );
        assert_eq!(correlation(), None);
    }

    // ---- WP-D2-02 slice 7: emit_metric ----

    /// A gate that emits the golden gauge and a counter and records each result.
    fn metric_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        seen(format!(
            "{:?}",
            emit_metric("queue_depth", -5, METRIC_KIND_GAUGE)
        ));
        seen(format!(
            "{:?}",
            emit_metric("rows_seen", 3, METRIC_KIND_COUNTER)
        ));
        cont()
    }

    /// ALLOW: a gauge call is exactly the golden `HOST_CALL` (`host-call-emit-metric.hex`) and its OK answer is `Ok`; a
    /// counter call carries kind 1 and its delta, and the host's denial comes back as its status.
    #[test]
    fn a_metric_call_is_the_golden_host_call_and_is_answered() {
        let (r, sent, got) = run_with(
            metric_gate,
            vec![
                launch(),
                hello_ack(),
                invoke(1),
                answer(""),
                answer("EXT_CAPABILITY_DENIED"),
            ],
        );
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(got, ["Ok(())", "Err(Status(\"EXT_CAPABILITY_DENIED\"))"]);
        let calls = of_type(&sent, FrameType::HostCall);
        assert_eq!(calls.len(), 2);
        let golden = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-emit-metric.hex"
        ));
        assert_eq!(calls[0].1, golden);
        let c = proto::HostCall::decode(calls[1].1.as_slice()).unwrap();
        let a = proto::EmitMetricArgs::decode(c.args.as_slice()).unwrap();
        assert_eq!(
            (c.method, a.name.as_str(), a.value, a.kind),
            (u32::from(METHOD_EMIT_METRIC), "rows_seen", 3, 1)
        );
    }

    /// A gate that tries seven calls outside the rules, then 65 valid ones.
    fn metric_refusals_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        let long = "a".repeat(METRIC_MAX_NAME + 1);
        for (name, value, kind) in [
            ("Rows", 1, METRIC_KIND_GAUGE),
            ("nvstx_rows", 1, METRIC_KIND_GAUGE),
            (long.as_str(), 1, METRIC_KIND_GAUGE),
            ("rows", -1, METRIC_KIND_COUNTER),
            ("rows", i64::MIN, METRIC_KIND_COUNTER),
            ("rows", 1, 0),
            ("rows", 1, 3),
        ] {
            seen(format!("{:?}", emit_metric(name, value, kind)));
        }
        for _ in 0..=METRIC_CALLS_PER_INVOCATION {
            seen(format!("{:?}", emit_metric("rows", 1, METRIC_KIND_COUNTER)));
        }
        cont()
    }

    /// DENY before sending: a name outside the syntax or with `nvstx_`, a negative counter delta, an unknown kind and the
    /// 65th call of an invocation send nothing. PRESERVE: the first 64 calls are sent and answered, and the count starts
    /// again in the next invocation. Outside a handler the call is `NoInvocation` (a bad name is refused even there).
    #[test]
    fn metric_calls_outside_the_rules_or_past_64_are_refused_before_sending() {
        let mut steps = vec![launch(), hello_ack(), invoke(1)];
        steps.extend((0..METRIC_CALLS_PER_INVOCATION).map(|_| answer("")));
        steps.push(invoke(3));
        steps.extend((0..METRIC_CALLS_PER_INVOCATION).map(|_| answer("")));
        let (r, sent, got) = run_with(metric_refusals_gate, steps);
        assert_eq!(r, Ok(Exit::PeerClosed));
        let per = 7 + METRIC_CALLS_PER_INVOCATION as usize + 1;
        assert_eq!(got.len(), 2 * per);
        for inv in got.chunks(per) {
            for g in &inv[..7] {
                assert!(g.starts_with("Err(Refused("), "{g}");
            }
            for g in &inv[7..per - 1] {
                assert_eq!(g, "Ok(())");
            }
            assert!(
                inv[per - 1].starts_with("Err(Refused("),
                "the 65th: {}",
                inv[per - 1]
            );
        }
        assert_eq!(
            of_type(&sent, FrameType::HostCall).len(),
            2 * METRIC_CALLS_PER_INVOCATION as usize
        );
        assert_eq!(
            emit_metric("rows", 1, METRIC_KIND_COUNTER),
            Err(HostError::NoInvocation)
        );
        assert!(matches!(
            emit_metric("nvstx_rows", 1, METRIC_KIND_GAUGE),
            Err(HostError::Refused(_))
        ));
    }

    // ---- S3.2 output methods: begin_output, write_output, finish_output ----

    /// The Job `HandleRef` of the golden `host-call-begin-output.hex`: kind 3, slot 0, generation 1, session tag 7.
    const GOLDEN_JOB: [u8; 17] = [3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 7];
    /// The worker idempotency key of the golden `host-call-begin-output.hex`: thirty-two `1D` bytes.
    const IDEM: [u8; 32] = [0x1D; 32];

    /// A gate that tries the output calls refused before sending, then opens, writes, finishes and writes again.
    fn output_gate(_: &proto::MetadataInput) -> proto::hook_result::Result {
        let key = b".nvstx-derived/a.txt";
        seen(format!(
            "{:?}",
            begin_output(b"", &[0xD8; 16], key, "text/plain", &IDEM)
        ));
        seen(format!(
            "{:?}",
            begin_output(&GOLDEN_JOB, &[0xD8; 15], key, "text/plain", &IDEM)
        ));
        seen(format!(
            "{:?}",
            write_output(&[0x0F; 16], &vec![0; OUTPUT_MAX + 1])
        ));
        let out = begin_output(&GOLDEN_JOB, &[0xD8; 16], key, "text/plain", &IDEM);
        seen(format!("{out:?}"));
        let out = out.unwrap_or_default();
        seen(format!("{:?}", write_output(&out, b"world")));
        // the SHA-256 of "hello, world" as sha256sum computed it (host-call-finish-output.hex)
        let golden = hex_fixture(include_str!(
            "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-finish-output.hex"
        ));
        let call = proto::HostCall::decode(golden.as_slice()).unwrap();
        let sha: [u8; 32] = proto::FinishOutputArgs::decode(call.args.as_slice())
            .unwrap()
            .sha256
            .try_into()
            .unwrap();
        seen(format!("{:?}", finish_output(&out, &sha)));
        seen(format!("{:?}", write_output(&out, b"!")));
        cont()
    }

    /// A `HOST_RESULT` whose body is a golden fixture's, on the stream of the worker's last `HOST_CALL`.
    fn answer_fixture(text: &'static str) -> Step {
        Box::new(move |sent| {
            let h = sent
                .iter()
                .rev()
                .map(|m| decode_header(m, 1 << 20).unwrap())
                .find(|h| h.frame_type == FrameType::HostCall)
                .expect("a HOST_CALL to answer");
            frame(FrameType::HostResult, h.stream_id, &hex_fixture(text))
        })
    }

    /// ALLOW: `begin_output`, `write_output` and `finish_output` send exactly the golden `HOST_CALL` bodies and map the
    /// golden answers to the output handle, the chunk's offset and the staged length; a host's refusal is its status.
    /// DENY before sending: an empty job handle, a grant that is not 16 bytes and a chunk over 1 MiB send nothing.
    #[test]
    fn output_calls_are_the_golden_host_calls_and_are_answered() {
        let (r, sent, got) = run_with(
            output_gate,
            vec![
                launch(),
                hello_ack(),
                invoke(1),
                answer_fixture(include_str!(
                    "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-result-begin-output.hex"
                )),
                answer_fixture(include_str!(
                    "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-result-write-output.hex"
                )),
                answer_fixture(include_str!(
                    "../../../schemas/rpc/fixtures/ext-worker/messages.v1/host-result-finish-output.hex"
                )),
                answer("EXT_HANDLE_INVALID"),
            ],
        );
        assert_eq!(r, Ok(Exit::PeerClosed));
        assert_eq!(got.len(), 7);
        for g in &got[..3] {
            assert!(g.starts_with("Err(Refused("), "{g}");
        }
        assert_eq!(
            got[3],
            format!("{:?}", Ok::<_, HostError>(vec![0x0Fu8; 16]))
        );
        assert_eq!(
            got[4..],
            ["Ok(7)", "Ok(12)", "Err(Status(\"EXT_HANDLE_INVALID\"))"]
        );
        let calls = of_type(&sent, FrameType::HostCall);
        assert_eq!(calls.len(), 4, "the refused calls were never sent");
        for (i, name) in ["begin-output", "write-output", "finish-output"]
            .iter()
            .enumerate()
        {
            let path = format!(
                "{}/../../schemas/rpc/fixtures/ext-worker/messages.v1/host-call-{name}.hex",
                env!("CARGO_MANIFEST_DIR")
            );
            let golden = hex_fixture(&std::fs::read_to_string(path).unwrap());
            assert_eq!(calls[i].1, golden, "{name}");
        }
        assert_eq!(
            begin_output(&GOLDEN_JOB, &[0xD8; 16], b"k", "", &IDEM),
            Err(HostError::NoInvocation)
        );
    }
}
