//! The host side of an `nvpv/1` session (SEAM-16 §3.19.5): connect to a provider's socket, take its `HELLO`, accept
//! the negotiated families, dispatch one request at a time, and shut the provider down.
//!
//! It fails closed. A missing socket is `EXT_PROVIDER_MISSING`; a refused connection, a refused or late `HELLO`, a
//! `SESSION_ERROR` or a broken stream is `EXT_PROVIDER_UNAVAILABLE` (SEAM-16 §6.1, INV-EXT-39). Nothing falls back to
//! another provider or to "no provider". Blocking I/O with timeouts: an async host runs a session on a blocking task.

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use nv_stx_errors::{Effect, ErrorCode, NvStxError, RetryClass, err, ext, registry};
use prost::Message;

/// SEAM-20's reconcile identity, re-exported so a caller can build [`DispatchIds`] without its own `nv-stx-errors`
/// edge (the provider SDK's tests and the `nvpv-frame` fuzz target).
pub use nv_stx_errors::ReconcileRef;

use super::frame::{self, FrameType};
use super::proto::{
    self, ConfigApply, Dispatch, DispatchResult, Hello, HelloAck, SessionError, Shutdown,
};
use super::{ReadError, read_frame, write_frame};
use crate::errors::ExtError;

/// The `nvpv` ABI this host speaks.
pub const ABI: u32 = 1;
/// Feature bits this host knows (none in 0.17): any required bit outside this set is refused.
pub const KNOWN_FEATURES: u64 = 0;
/// At most this many family offers in a `HELLO`.
pub const MAX_FAMILIES: usize = 64;
/// The `RESPONSE` status of a `REQUEST` for a method outside the family's `host_methods` (SEAM-20 `ERR_UNSUPPORTED`;
/// §3.19.5 names `EXT_UNSUPPORTED`, which `ext.v1.toml` does not register).
pub const STATUS_UNSUPPORTED: &str = "ERR_UNSUPPORTED";
/// The `RESPONSE` status of an answer that does not fit `max_body` (SEAM-20 `ERR_LIMIT_EXCEEDED`).
pub const STATUS_LIMIT_EXCEEDED: &str = "ERR_LIMIT_EXCEEDED";

/// A contract family the host expects, matched by id and major version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyRef {
    /// `nv-stx.<family>.v<major>`.
    pub id: String,
    /// Major version.
    pub major: u32,
}

/// What the host requires of the provider it connects to.
#[derive(Clone, Debug)]
pub struct ProviderExpectation {
    /// The admitted release digest (SEAM-19 `artifact_digest`); the `HELLO` must carry it (INV-EXT-42).
    pub admitted_digest: [u8; 32],
    /// The families the host will use; the session accepts the intersection with the provider's offer.
    pub families: Vec<FamilyRef>,
    /// The provider process's uid, when set checked against the kernel-verified credentials (`SCM_CREDENTIALS`) on
    /// the provider's `HELLO`. Never `SO_PEERCRED`: under socket activation that names the process that called
    /// `listen()` (systemd), not the provider that accepted and serves.
    pub peer_uid: Option<u32>,
}

/// Session timeouts.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    /// For the provider's `HELLO` after connect.
    pub hello: Duration,
    /// For the provider to close after `SHUTDOWN`.
    pub shutdown: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            hello: Duration::from_secs(5),
            shutdown: Duration::from_secs(5),
        }
    }
}

/// Why a session failed. Every variant is fail-closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// The provider's socket does not exist: it is not installed, or its unit is not active.
    Missing(String),
    /// The provider could not be reached, refused the session, or the session was already closed. Nothing was sent.
    Unavailable(String),
    /// The session failed after the `DISPATCH` was written: the provider closed, sent `SESSION_ERROR`, broke the
    /// protocol, or the write failed part-way. The provider may have acted, so the effect is unknown. `ids` are the
    /// ones that `DISPATCH` carried.
    Interrupted {
        /// What failed.
        detail: String,
        /// The identity the `DISPATCH` was sent with; [`ChannelError::to_error`] reconciles by it.
        ids: DispatchIds,
    },
    /// The dispatch deadline passed with no result; the session is closed. The provider may have acted. `ids` are
    /// the ones that `DISPATCH` carried.
    DeadlineExceeded {
        /// The identity the `DISPATCH` was sent with; [`ChannelError::to_error`] reconciles by it.
        ids: DispatchIds,
    },
    /// The dispatch named a family the session did not accept; nothing was sent.
    UnknownFamily(String),
    /// The dispatch does not fit the negotiated `max_body`; nothing was sent.
    TooLarge(String),
    /// The caller's request is malformed: [`DispatchIds::new`] refused its `ReconcileRef` (a variant with no
    /// correlation rule, or an all-zero ID). A caller bug, refused before anything was sent (SEAM-16 0.23 §3.19.5).
    InvalidRequest(String),
}

/// The identity a caller gives each dispatch (SEAM-16 0.23 §3.19.5). It is built only from the call's
/// [`ReconcileRef`]. A failure after the `DISPATCH` was written carries the `DispatchIds` it was sent with, so the
/// error's reconcile identity is always the one the provider received.
///
/// `correlation` is a reconcile key, not unique per dispatch: the parts of one upload share it. A provider never
/// uses it as a deduplication key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchIds {
    correlation: [u8; 16],
    trace: [u8; 32],
    reconcile: ReconcileRef,
}

/// The variant's name, for a refusal's detail.
fn variant_name(r: &ReconcileRef) -> &'static str {
    match r {
        ReconcileRef::Commit { .. } => "Commit",
        ReconcileRef::Upload { .. } => "Upload",
        ReconcileRef::Operation { .. } => "Operation",
        ReconcileRef::Idempotency { .. } => "Idempotency",
        ReconcileRef::Job { .. } => "Job",
        ReconcileRef::ChannelOperation { .. } => "ChannelOperation",
        ReconcileRef::KeyLease { .. } => "KeyLease",
        ReconcileRef::VendorTask { .. } => "VendorTask",
        ReconcileRef::Checkpoint { .. } => "Checkpoint",
    }
}

impl DispatchIds {
    /// The identity of a dispatch whose effect-`unknown` failure is reconciled by `reconcile`; `trace` is SEAM-18
    /// `TraceContext` v1 (all zeros = no trace context, allowed).
    ///
    /// The correlation is the 16 big-endian bytes of the variant's ID: `Operation { operation_id }`,
    /// `Commit { commit_id }`, or `Upload { upload_id, .. }` (the part stays in the `ReconcileRef` only). Every other
    /// variant, and an all-zero ID, is refused as [`ChannelError::InvalidRequest`]: `Idempotency` and
    /// `ChannelOperation` carry only an 8-byte fingerprint; `Job`, `KeyLease`, `Checkpoint` and `VendorTask` have no
    /// rule yet (the `attempt` or `owner` would be lost). A later change may widen the table, never narrow it.
    pub fn new(reconcile: ReconcileRef, trace: [u8; 32]) -> Result<DispatchIds, ChannelError> {
        // SEAM-20 INV-ERR-13: the correlation is derived from the reconcile identity, so a reconcile after an
        // effect-unknown failure looks up the record the provider kept for this very dispatch
        let id = match reconcile {
            ReconcileRef::Operation { operation_id } => operation_id,
            ReconcileRef::Commit { commit_id } => commit_id,
            ReconcileRef::Upload { upload_id, .. } => upload_id,
            ReconcileRef::Idempotency { .. } | ReconcileRef::ChannelOperation { .. } => {
                return Err(ChannelError::InvalidRequest(format!(
                    "reconcile variant {} has no 16-byte correlation identity",
                    variant_name(&reconcile)
                )));
            }
            ReconcileRef::Job { .. }
            | ReconcileRef::KeyLease { .. }
            | ReconcileRef::Checkpoint { .. }
            | ReconcileRef::VendorTask { .. } => {
                return Err(ChannelError::InvalidRequest(format!(
                    "reconcile variant {} has no correlation rule yet",
                    variant_name(&reconcile)
                )));
            }
        };
        // SEAM-16 INV-EXT-80: a caller bug is refused before anything is sent; an all-zero ID names nothing
        if id == 0 {
            return Err(ChannelError::InvalidRequest(
                "reconcile ID is all zeros".into(),
            ));
        }
        Ok(DispatchIds {
            correlation: id.to_be_bytes(),
            trace,
            reconcile,
        })
    }

    /// The 16 bytes sent as the `Dispatch` header's `correlation`.
    pub fn correlation(&self) -> [u8; 16] {
        self.correlation
    }

    /// The SEAM-18 trace context sent as the `Dispatch` header's `trace`.
    pub fn trace(&self) -> [u8; 32] {
        self.trace
    }

    /// The reconcile identity this dispatch was built from; [`ChannelError::to_error`] attaches it.
    pub fn reconcile(&self) -> ReconcileRef {
        self.reconcile
    }
}

impl ChannelError {
    /// The registered SEAM-20 code name a caller reports (SEAM-16 §6.1; SEAM-20 `err.v1.toml`).
    pub fn code_name(&self) -> &'static str {
        match self {
            ChannelError::Missing(_) => ExtError::ProviderMissing.code_name(),
            ChannelError::Unavailable(_) | ChannelError::Interrupted { .. } => {
                ExtError::ProviderUnavailable.code_name()
            }
            ChannelError::DeadlineExceeded { .. } => "ERR_DEADLINE_EXCEEDED",
            ChannelError::UnknownFamily(_) => "ERR_UNSUPPORTED",
            ChannelError::TooLarge(_) => "ERR_LIMIT_EXCEEDED",
            ChannelError::InvalidRequest(_) => "ERR_INTERNAL",
        }
    }

    /// Whether the provider may already have acted on the request. If so, the caller raises the error with effect
    /// `unknown` and the request's identity (SEAM-20 INV-ERR-13), never `none`. Every other variant was refused
    /// before anything reached the provider (effect `none`).
    pub fn effect_unknown(&self) -> bool {
        self.sent_ids().is_some()
    }

    /// The `DispatchIds` the failed `DISPATCH` was sent with: `Some` exactly for the post-send variants
    /// (`Interrupted`, `DeadlineExceeded`), `None` for a refusal before anything was sent.
    pub fn sent_ids(&self) -> Option<&DispatchIds> {
        match self {
            ChannelError::Interrupted { ids, .. } | ChannelError::DeadlineExceeded { ids } => {
                Some(ids)
            }
            ChannelError::Missing(_)
            | ChannelError::Unavailable(_)
            | ChannelError::UnknownFamily(_)
            | ChannelError::TooLarge(_)
            | ChannelError::InvalidRequest(_) => None,
        }
    }

    /// The registered error a caller raises, with the effect this failure had (SEAM-20 §3.7, INV-ERR-13).
    /// - Refused before anything was sent: the code's default, effect `none`, no reconcile identity; retried per
    ///   the code's class.
    /// - After the `DISPATCH` was written (`Interrupted`, `DeadlineExceeded`): always effect `unknown`, with the
    ///   reconcile identity of the `DispatchIds` the error carries, which are the ones the `DISPATCH` was sent with.
    ///   The retry class never invites a blind replay: `reconcile` for `ERR_DEADLINE_EXCEEDED`, `no` for
    ///   `EXT_PROVIDER_UNAVAILABLE` (whose `retry_allowed` has no `reconcile`).
    pub fn to_error(&self) -> NvStxError {
        match self {
            ChannelError::Missing(_) => NvStxError::builder(ext::EXT_PROVIDER_MISSING).build(),
            ChannelError::Unavailable(_) => {
                NvStxError::builder(ext::EXT_PROVIDER_UNAVAILABLE).build()
            }
            ChannelError::UnknownFamily(_) => NvStxError::builder(err::ERR_UNSUPPORTED).build(),
            ChannelError::TooLarge(_) => NvStxError::builder(err::ERR_LIMIT_EXCEEDED).build(),
            // a caller bug, not the provider's: never EXT_PROVIDER_UNAVAILABLE, whose backoff would retry it forever
            ChannelError::InvalidRequest(_) => NvStxError::builder(err::ERR_INTERNAL).build(),
            // SEAM-16 INV-EXT-80: a failure after a DISPATCH was written is reported with effect unknown, never none
            ChannelError::Interrupted { ids, .. } => {
                NvStxError::builder(ext::EXT_PROVIDER_UNAVAILABLE)
                    .effect(Effect::Unknown)
                    .retry(RetryClass::No)
                    .reconcile(ids.reconcile())
                    .build()
            }
            // SEAM-20 INV-ERR-13: the unknown effect travels with the reconcile identity the DISPATCH was sent with
            ChannelError::DeadlineExceeded { ids } => {
                NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
                    .effect(Effect::Unknown)
                    .retry(RetryClass::Reconcile)
                    .reconcile(ids.reconcile())
                    .build()
            }
        }
    }
}

/// A provider's answer: `status` empty for success, else the registered code name it reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchReply {
    /// `""` = success. Otherwise the provider's code name, as sent: read it through [`DispatchReply::status_code`],
    /// never as text, because a provider is not trusted to name a registered code.
    pub status: String,
    /// The family body.
    pub body: Vec<u8>,
}

impl DispatchReply {
    /// `None` for success. A status naming a registered code is that code. A status that names no registered code
    /// fails closed as `EXT_PROVIDER_UNAVAILABLE`: the provider broke its family contract, and the caller must not
    /// guess what it meant (SEAM-20 INV-ERR-02).
    pub fn status_code(&self) -> Option<ErrorCode> {
        if self.status.is_empty() {
            return None;
        }
        Some(
            registry::lookup_name(&self.status).map_or(ext::EXT_PROVIDER_UNAVAILABLE, |e| e.code()),
        )
    }
}

/// Provider-sent text (a `SESSION_ERROR` status or detail) made safe for an error message or log line: control
/// characters and Unicode format characters become `?`, and the result has at most `max` characters.
fn sanitize(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// A provider's `REQUEST` that passed the session checks, to be answered once with [`HostSession::respond`].
#[derive(Debug)]
pub struct HostRequest {
    stream_id: u64,
    /// The negotiated family index.
    pub family: u16,
    /// The host method, one of the caller's `host_methods`.
    pub method: u16,
    /// The family body.
    pub body: Vec<u8>,
}

/// What [`HostSession::next_request`] read.
#[derive(Debug)]
pub enum Incoming {
    /// Nothing arrived within the wait.
    Idle,
    /// A request for one of the caller's host methods.
    Request(HostRequest),
    /// A request for another method of a negotiated family; it was answered `ERR_UNSUPPORTED`.
    Unsupported {
        /// The family index.
        family: u16,
        /// The method asked for.
        method: u16,
    },
}

/// A provider's `REQUEST` made inside an open `DISPATCH` (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 2):
/// it passed the frame checks, names one of the caller's host methods, and carries the open `DISPATCH`'s
/// `correlation`. Its body is borrowed for the one call of the caller's serve function.
#[derive(Debug)]
pub struct NestedRequest<'a> {
    /// The negotiated family index.
    pub family: u16,
    /// The host method.
    pub method: u16,
    /// The family body, as the provider sent it.
    pub body: &'a [u8],
    /// The provider's own deadline, capped at what remains of the open `DISPATCH`'s.
    pub deadline: Duration,
    /// The open `DISPATCH`'s correlation and trace (the `REQUEST` carried the same correlation).
    pub ids: DispatchIds,
}

/// The caller's answer to one [`NestedRequest`].
#[derive(Debug)]
pub enum NestedAnswer {
    /// Answer the `REQUEST` with `RESPONSE`: the body on `Ok`, the registered code name on `Err`.
    Respond(Result<Vec<u8>, &'static str>),
    /// The request broke the method's contract (`protocol_violation`): the session is closed with `SESSION_ERROR` and
    /// the open `DISPATCH` fails with effect unknown. Nothing of the request may have left the host.
    Violation(&'static str),
}

/// The host methods served inside one open `DISPATCH` ([`HostSession::dispatch_serving`]), and the function that
/// serves them.
pub struct HostMethods<'m, 'f> {
    /// The `(family, method)` pairs served; any other is answered `ERR_UNSUPPORTED`.
    pub methods: &'m [(u16, u16)],
    /// Serves one request.
    pub serve: &'f mut dyn FnMut(NestedRequest<'_>) -> NestedAnswer,
}

impl std::fmt::Debug for HostMethods<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostMethods")
            .field("methods", &self.methods)
            .finish_non_exhaustive()
    }
}

/// An open, negotiated session.
#[derive(Debug)]
pub struct HostSession {
    stream: UnixStream,
    /// For each offered family index: whether the host accepted it.
    accepted: Vec<bool>,
    /// For each offered family index: its `(id, major)`.
    offered: Vec<(String, u32)>,
    /// For each offered family index: the minor version the provider offered.
    minors: Vec<u32>,
    max_body: u32,
    next_stream: u64,
    next_request: u64,
    closed: bool,
    /// The serving provider's pid from its `HELLO` credentials, when the expectation named an account.
    peer_pid: Option<u32>,
}

/// Room for one `SCM_CREDENTIALS` message, the only ancillary data a `HELLO` may carry.
const CRED_SPACE: usize = rustix::cmsg_space!(ScmCredentials(1));

/// Checks the credentials received with the `HELLO`'s first byte against the expected account: exactly one
/// `SCM_CREDENTIALS` message, nothing truncated, its uid the expected one and its pid non-zero. Returns the pid.
fn check_credentials(creds: &[(u32, u32)], truncated: bool, uid: u32) -> Result<u32, String> {
    // SEAM-16 INV-EXT-80: the provider's account is proved by the kernel-checked credentials of its own HELLO,
    // never by SO_PEERCRED (the listener's creator under socket activation); anything else is refused
    if truncated {
        return Err("the HELLO carried ancillary data beyond one SCM_CREDENTIALS".into());
    }
    match creds {
        [] => Err("the HELLO carried no SCM_CREDENTIALS".into()),
        [(pid, got)] if *got != uid => Err(format!(
            "provider runs as uid {got} (pid {pid}), expected {uid}"
        )),
        [(0, _)] => Err("the HELLO credentials name pid 0".into()),
        [(pid, _)] => Ok(*pid),
        _ => Err("the HELLO carried more than one SCM_CREDENTIALS".into()),
    }
}

/// Peeks the first byte of the provider's first frame with its ancillary data, within `within`, and returns the
/// `(pid, uid)` of each `SCM_CREDENTIALS` message and whether anything was truncated. Nothing is consumed: the frame
/// is then read as usual. The stream has `SO_PASSCRED` set since before the provider could write, so the kernel
/// stamped every message with its sender's real credentials (never pid 0 for a sender visible in this namespace).
fn peek_credentials(
    stream: &UnixStream,
    until: Instant,
) -> Result<(Vec<(u32, u32)>, bool), ChannelError> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags};
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(unavailable("no HELLO: timed out"));
    }
    stream
        .set_read_timeout(Some(left))
        .map_err(|e| unavailable(format!("no HELLO: {e}")))?;
    let mut byte = [0u8; 1];
    // SEAM-16 INV-EXT-85: wait for the first byte with no ancillary buffer. At end of file the kernel still gives a
    // SO_PASSCRED receiver a credentials message naming pid 0, which rustix would decode into a non-zero pid type
    let (got, _) = rustix::net::recv(stream, &mut byte[..], RecvFlags::PEEK)
        .map_err(|e| unavailable(format!("no HELLO: {e}")))?;
    if got == 0 {
        return Err(unavailable("the provider closed before HELLO"));
    }
    // a byte is queued, so the read below returns at once with that byte's own (sender-stamped) credentials
    let mut space = [std::mem::MaybeUninit::<u8>::uninit(); CRED_SPACE];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = rustix::net::recvmsg(
        stream,
        &mut [io::IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::PEEK | RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|e| unavailable(format!("no HELLO: {e}")))?;
    if got.bytes == 0 {
        return Err(unavailable("the provider closed before HELLO"));
    }
    let truncated = got.flags.contains(ReturnFlags::CTRUNC);
    let mut creds = Vec::new();
    let mut other = false;
    for m in control.drain() {
        match m {
            RecvAncillaryMessage::ScmCredentials(c) => {
                creds.push((c.pid.as_raw_nonzero().get().unsigned_abs(), c.uid.as_raw()));
            }
            // any other message (descriptors the provider passed are closed on drop) is refused
            _ => other = true,
        }
    }
    Ok((creds, truncated || other))
}

/// Reads from the stream against one absolute deadline. A socket read timeout applies to each `read` call, and a
/// frame takes several, so a provider sending a byte at a time could otherwise hold the host for many deadlines.
/// Before each `read` the timeout is set to the time left; none left is `TimedOut`.
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        (&*self.stream).read(buf)
    }
}

/// The write half of [`DeadlineReader`]: a provider that stops reading fills the send buffer, and a blocking write
/// would then outlive the dispatch deadline. Before each `write` the timeout is set to the time left; none left is
/// `TimedOut`, and a full buffer at expiry is `WouldBlock`.
struct DeadlineWriter<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl io::Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_write_timeout(Some(left))?;
        (&*self.stream).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `write_frame` bounded by one absolute deadline for the whole frame; the stream's write timeout is cleared again
/// afterwards, whatever the outcome.
fn write_frame_until(
    stream: &UnixStream,
    frame_type: FrameType,
    stream_id: u64,
    body: &[u8],
    until: Instant,
) -> io::Result<()> {
    let r = write_frame(
        &mut DeadlineWriter { stream, until },
        frame_type,
        0,
        stream_id,
        body,
    );
    let _ = stream.set_write_timeout(None);
    r
}

/// How long a best-effort `SESSION_ERROR` may wait for room in the send buffer: it is sent after a deadline or a
/// refusal, so it has no budget of its own, and a provider that stopped reading must not hold the host.
const SESSION_ERROR_WRITE_BOUND: Duration = Duration::from_millis(50);

/// `read_frame` bounded by `within` from now, for the whole frame.
fn read_frame_within(
    stream: &UnixStream,
    max_body: u32,
    within: Duration,
) -> Result<(frame::FrameHeader, Vec<u8>), ReadError> {
    read_frame_until(
        stream,
        max_body,
        Instant::now() + within.max(Duration::from_millis(1)),
    )
}

/// `read_frame` bounded by one absolute deadline for the whole frame.
fn read_frame_until(
    stream: &UnixStream,
    max_body: u32,
    until: Instant,
) -> Result<(frame::FrameHeader, Vec<u8>), ReadError> {
    let mut r = DeadlineReader { stream, until };
    read_frame(&mut r, max_body)
}

fn unavailable(detail: impl Into<String>) -> ChannelError {
    ChannelError::Unavailable(detail.into())
}

/// Best effort: tell the peer why the session ends (the reason is ours; a failed send changes nothing).
fn send_session_error(stream: &mut UnixStream, status: &str, detail: &str) {
    let body = SessionError {
        status: status.to_owned(),
        detail: detail.chars().take(256).collect(),
        extensions: Default::default(),
    }
    .encode_to_vec();
    let _ = write_frame_until(
        stream,
        FrameType::SessionError,
        0,
        &body,
        Instant::now() + SESSION_ERROR_WRITE_BOUND,
    );
}

/// Refuses an expectation with no admitted release: an all-zero digest names no release, so no `HELLO` can be checked
/// against it, and a provider echoing zeros would otherwise pass. It is `EXT_PROVIDER_MISSING` (no admitted provider),
/// raised before any connection or read; on a bed with no admitted release the host pins the digest it measured of
/// the executable it started (the SEAM-16 owner's ruling for CP-023, 8 November 2026).
fn no_admitted_release(expect: &ProviderExpectation) -> Result<(), ChannelError> {
    // SEAM-16 INV-EXT-42: the session belongs to an admitted release, and an all-zero digest is none
    if expect.admitted_digest == [0u8; 32] {
        return Err(ChannelError::Missing(
            "no admitted release: the expected release digest is all zero".into(),
        ));
    }
    Ok(())
}

/// A stream made by [`HostSession::dial`], the only constructor: `SO_PASSCRED` was set before `connect`, so every
/// message the provider sends carries kernel-stamped credentials. Only such a stream is read for the provider's
/// account; a caller-supplied stream may have had `SO_PASSCRED` set after the provider wrote, and a message without
/// credentials decodes as pid 0, which rustix's `UCred` cannot hold.
#[derive(Debug)]
pub struct Dialled {
    stream: UnixStream,
}

impl Dialled {
    /// A second handle on the same connection (a liveness watch).
    pub fn try_clone_stream(&self) -> io::Result<UnixStream> {
        self.stream.try_clone()
    }
}

impl HostSession {
    /// Connects to the provider's socket and runs the handshake.
    pub fn connect(
        path: &Path,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
    ) -> Result<HostSession, ChannelError> {
        no_admitted_release(expect)?;
        Self::handshake_dialled(Self::dial(path)?, expect, timeouts)
    }

    /// Connects to the provider's socket with `SO_PASSCRED` set before `connect`, for a caller that keeps a clone of
    /// the stream (a liveness watch) and then runs [`HostSession::handshake_dialled`] on it.
    pub fn dial(path: &Path) -> Result<Dialled, ChannelError> {
        use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
        let failed = |e: io::Error| unavailable(format!("{}: connect failed: {e}", path.display()));
        let sock = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| failed(e.into()))?;
        // SEAM-16 INV-EXT-80: SO_PASSCRED before connect, so the kernel stamps everything the provider sends with its
        // sender's real credentials from the first byte on, whatever the provider attaches itself
        rustix::net::sockopt::set_socket_passcred(&sock, true).map_err(|e| failed(e.into()))?;
        let addr = SocketAddrUnix::new(path).map_err(|e| failed(e.into()))?;
        // SEAM-16 INV-EXT-39: a selected provider that is absent or failed is an explicit error, never a fallback
        rustix::net::connect(&sock, &addr).map_err(|e| {
            let e = io::Error::from(e);
            match e.kind() {
                io::ErrorKind::NotFound => {
                    ChannelError::Missing(format!("{}: no provider socket", path.display()))
                }
                _ => failed(e),
            }
        })?;
        Ok(Dialled {
            stream: UnixStream::from(sock),
        })
    }

    /// Runs the handshake on a stream from [`HostSession::dial`], checking the provider's account when the
    /// expectation names one.
    pub fn handshake_dialled(
        dialled: Dialled,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
    ) -> Result<HostSession, ChannelError> {
        Self::establish(dialled.stream, expect, timeouts, false)
    }

    /// [`HostSession::handshake_dialled`] for a session on which the provider may offer only the expected families:
    /// nv-stx-agent on a data-service-hosted provider's `provider-mgmt/<cp>/mgmt.sock`, where the `HELLO` lists only
    /// `nv-stx.mgmt-handler.v1` (SEAM-16 §3.19.5; SEAM-12 0x0063). A `HELLO` that also lists any other family is
    /// answered with `SESSION_ERROR` (`protocol_violation`) and the session closes, before any `HELLO_ACK`; every other
    /// check is [`HostSession::handshake_dialled`]'s.
    pub fn handshake_exclusive_dialled(
        dialled: Dialled,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
    ) -> Result<HostSession, ChannelError> {
        Self::establish(dialled.stream, expect, timeouts, true)
    }

    /// Runs the handshake on an already connected stream (a test socket pair, or an inherited descriptor) whose
    /// expectation names no account. An expectation naming an account is refused before anything is read: only a
    /// [`Dialled`] stream is read for credentials ([`HostSession::handshake_dialled`]).
    pub fn handshake(
        stream: UnixStream,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
    ) -> Result<HostSession, ChannelError> {
        no_admitted_release(expect)?;
        // SEAM-16 INV-EXT-85: credentials are read only from a stream that had SO_PASSCRED before the provider could
        // write; on any other a message without credentials decodes as pid 0 inside rustix's UCred
        if expect.peer_uid.is_some() {
            return Err(unavailable(
                "an account check needs a stream from HostSession::dial (SO_PASSCRED before connect)",
            ));
        }
        Self::establish(stream, expect, timeouts, false)
    }

    /// [`HostSession::handshake`] for a session on which the provider may offer only the expected families: nv-stx-agent
    /// on a data-service-hosted provider's `provider-mgmt/<cp>/mgmt.sock`, where the `HELLO` lists only
    /// `nv-stx.mgmt-handler.v1` (SEAM-16 §3.19.5; SEAM-12 0x0063). A `HELLO` that lists any other family, lists no
    /// family, or lacks an expected family is answered with `SESSION_ERROR` (`protocol_violation`) and the session
    /// closes, before any `HELLO_ACK`; the list is never narrowed and this never falls back to
    /// [`HostSession::handshake`]. Every other check is [`HostSession::handshake`]'s. On an already connected stream
    /// whose expectation names no account (a test socket pair); the account-checked form is
    /// [`HostSession::handshake_exclusive_dialled`].
    pub fn handshake_exclusive(
        stream: UnixStream,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
    ) -> Result<HostSession, ChannelError> {
        no_admitted_release(expect)?;
        // SEAM-16 INV-EXT-85: as `handshake`, an account check needs a dialled stream
        if expect.peer_uid.is_some() {
            return Err(unavailable(
                "an account check needs a stream from HostSession::dial (SO_PASSCRED before connect)",
            ));
        }
        Self::establish(stream, expect, timeouts, true)
    }

    fn establish(
        mut stream: UnixStream,
        expect: &ProviderExpectation,
        timeouts: Timeouts,
        exclusive: bool,
    ) -> Result<HostSession, ChannelError> {
        no_admitted_release(expect)?;
        // one deadline for the whole HELLO, the credential peek included
        let hello_until = Instant::now() + timeouts.hello.max(Duration::from_millis(1));
        let mut peer_pid = None;
        if let Some(uid) = expect.peer_uid {
            // without SO_PASSCRED from the start a message may carry no credentials, which the kernel reports as pid
            // 0; such a stream is never read for credentials
            let passcred = rustix::net::sockopt::socket_passcred(&stream)
                .map_err(|e| unavailable(format!("SO_PASSCRED: {e}")))?;
            if !passcred {
                return Err(unavailable(
                    "the stream was connected without SO_PASSCRED; the provider's account cannot be checked",
                ));
            }
            let (creds, truncated) = peek_credentials(&stream, hello_until)?;
            match check_credentials(&creds, truncated, uid) {
                Ok(pid) => peer_pid = Some(pid),
                Err(why) => {
                    send_session_error(
                        &mut stream,
                        "permission_denied",
                        "unexpected provider account",
                    );
                    return Err(unavailable(why));
                }
            }
        }
        let (h, body) =
            read_frame_until(&stream, frame::HELLO_MAX, hello_until).map_err(|e| match e {
                ReadError::Eof => unavailable("the provider closed before HELLO"),
                ReadError::Io(e) => unavailable(format!("no HELLO: {e}")),
                ReadError::Frame(f) => unavailable(format!("bad HELLO frame: {f:?}")),
            })?;
        if h.frame_type != FrameType::Hello || h.stream_id != 0 || h.flags != 0 {
            send_session_error(
                &mut stream,
                "protocol_violation",
                "the first frame must be HELLO",
            );
            return Err(unavailable(format!(
                "first frame {:?}, not HELLO",
                h.frame_type
            )));
        }
        let hello =
            Hello::decode(body.as_slice()).map_err(|e| unavailable(format!("HELLO body: {e}")))?;
        // SEAM-16 INV-EXT-80: on an exclusive session (mgmt.sock) the HELLO lists exactly the expected families: one the
        // host does not expect, an empty list, or a list without an expected family is a protocol violation, refused
        // before HELLO_ACK, never narrowed to the intersection and never handed to the ordinary handshake
        if exclusive && let Some((sent, why)) = Self::exclusive_violation(&hello, expect) {
            send_session_error(&mut stream, "protocol_violation", sent);
            return Err(unavailable(why));
        }
        // SEAM-16 INV-EXT-80: no DISPATCH until every HELLO check passes; a failure closes the session
        let accepted = match Self::check_hello(&hello, expect) {
            Ok(a) => a,
            Err(why) => {
                send_session_error(&mut stream, ExtError::ProviderUnavailable.code_name(), &why);
                return Err(unavailable(why));
            }
        };
        let ack = HelloAck {
            accepted_families: accepted
                .iter()
                .enumerate()
                .filter(|(_, a)| **a)
                .filter_map(|(i, _)| u32::try_from(i).ok())
                .collect(),
            max_body: frame::DEFAULT_MAX_BODY,
            credit_window: 4,
            abi: ABI,
            extensions: Default::default(),
        };
        write_frame(&mut stream, FrameType::HelloAck, 0, 0, &ack.encode_to_vec())
            .map_err(|e| unavailable(format!("HELLO_ACK: {e}")))?;
        let minors = hello.families.iter().map(|f| f.minor).collect();
        Ok(HostSession {
            stream,
            accepted,
            offered: hello
                .families
                .iter()
                .map(|f| (f.id.clone(), f.major))
                .collect(),
            minors,
            max_body: frame::DEFAULT_MAX_BODY,
            next_stream: 1,
            next_request: 1,
            closed: false,
            peer_pid,
        })
    }

    /// The serving provider's pid, from the kernel-checked credentials of its `HELLO`; `None` when the expectation
    /// named no account.
    pub fn peer_pid(&self) -> Option<u32> {
        self.peer_pid
    }

    /// Why a `HELLO` breaks the exclusive rule of [`HostSession::handshake_exclusive`], if it does: the detail sent in
    /// `SESSION_ERROR` (fixed text, no provider bytes) and the host-side message.
    fn exclusive_violation(
        hello: &Hello,
        expect: &ProviderExpectation,
    ) -> Option<(&'static str, String)> {
        if hello.families.is_empty() {
            return Some((
                "HELLO lists no family",
                "HELLO lists no family; this session carries only the expected families".into(),
            ));
        }
        let expected = |id: &str, major: u32| {
            expect
                .families
                .iter()
                .any(|e| e.id == id && e.major == major)
        };
        if let Some(f) = hello.families.iter().find(|f| !expected(&f.id, f.major)) {
            return Some((
                "HELLO lists a family this session does not carry",
                format!(
                    "HELLO lists the family {} v{}, which this session does not carry",
                    sanitize(&f.id, 64),
                    f.major
                ),
            ));
        }
        let missing = expect.families.iter().find(|e| {
            !hello
                .families
                .iter()
                .any(|f| f.id == e.id && f.major == e.major)
        });
        missing.map(|e| {
            (
                "HELLO lacks a family this session carries",
                format!(
                    "HELLO does not list the family {} v{} this session carries",
                    sanitize(&e.id, 64),
                    e.major
                ),
            )
        })
    }

    /// Checks a `HELLO` against the expectation; returns, per offered family, whether it is accepted.
    fn check_hello(hello: &Hello, expect: &ProviderExpectation) -> Result<Vec<bool>, String> {
        // SEAM-16 INV-EXT-42: the session belongs to the admitted release, and to no other
        if hello.release_digest.as_slice() != expect.admitted_digest.as_slice() {
            return Err("HELLO release digest is not the admitted release".into());
        }
        if !(hello.abi_min <= ABI && ABI <= hello.abi_max) {
            return Err(format!(
                "nvpv ABI {}..={} does not include {ABI}",
                hello.abi_min, hello.abi_max
            ));
        }
        // SEAM-16 INV-EXT-05: an unknown required feature, or an unknown critical extension, is refused, never stripped
        if hello.features_required & !KNOWN_FEATURES != 0 {
            return Err(format!(
                "unknown required feature bits {:#x}",
                hello.features_required & !KNOWN_FEATURES
            ));
        }
        if proto::has_critical(&hello.extensions) {
            return Err("unknown critical extension".into());
        }
        if hello.families.len() > MAX_FAMILIES {
            return Err(format!("more than {MAX_FAMILIES} families"));
        }
        let accepted: Vec<bool> = hello
            .families
            .iter()
            .map(|f| {
                expect
                    .families
                    .iter()
                    .any(|e| e.id == f.id && e.major == f.major)
            })
            .collect();
        if !accepted.iter().any(|a| *a) {
            return Err("no family in common".into());
        }
        Ok(accepted)
    }

    /// Whether the family at this `HELLO` index was accepted.
    pub fn accepts(&self, family: u16) -> bool {
        self.accepted
            .get(usize::from(family))
            .copied()
            .unwrap_or(false)
    }

    /// The minor version the provider offered for the family at this `HELLO` index, if the host accepted it. A
    /// family's channel minor is the lower of this and the host's own.
    pub fn offered_minor(&self, family: u16) -> Option<u32> {
        let i = usize::from(family);
        if !self.accepts(family) {
            return None;
        }
        self.minors.get(i).copied()
    }

    /// Sends one `DISPATCH`, carrying the correlation and trace of `ids` (built by [`DispatchIds::new`], so never
    /// all zeros), and waits for its `DISPATCH_RESULT` within `deadline`. A failure after the `DISPATCH` was written
    /// carries these `ids`, so `err.to_error()` reconciles by the identity that was sent.
    pub fn dispatch(
        &mut self,
        family: u16,
        method: u16,
        body: &[u8],
        deadline: Duration,
        ids: &DispatchIds,
    ) -> Result<DispatchReply, ChannelError> {
        self.dispatch_inner(family, method, body, deadline, ids, None)
    }

    /// [`HostSession::dispatch`], and while the `DISPATCH` is open, the provider's `REQUEST`s for `host_methods`
    /// (SEAM-16 §3.19.5 "Host method `metadata.dispatch`", rules 2-4) go to `serve`, one at a time:
    /// - a `REQUEST` whose `(family, method)` is not in `host_methods`, or whose `correlation` is not this
    ///   `DISPATCH`'s, is answered `ERR_UNSUPPORTED` and never reaches `serve` (rules 1-2);
    /// - its deadline is capped at what remains of this `DISPATCH`'s (rule 2);
    /// - a second `REQUEST` sent before the first one's `RESPONSE` is a `protocol_violation` (rule 3): the session
    ///   closes and the dispatch fails with effect unknown;
    /// - `serve` answering [`NestedAnswer::Violation`] closes the session the same way.
    ///
    /// # Errors
    /// As [`HostSession::dispatch`].
    pub fn dispatch_serving(
        &mut self,
        family: u16,
        method: u16,
        body: &[u8],
        deadline: Duration,
        ids: &DispatchIds,
        host_methods: HostMethods<'_, '_>,
    ) -> Result<DispatchReply, ChannelError> {
        self.dispatch_inner(family, method, body, deadline, ids, Some(host_methods))
    }

    fn dispatch_inner(
        &mut self,
        family: u16,
        method: u16,
        body: &[u8],
        deadline: Duration,
        ids: &DispatchIds,
        mut nested: Option<HostMethods<'_, '_>>,
    ) -> Result<DispatchReply, ChannelError> {
        // SEAM-16 INV-EXT-80: a session that timed out or failed is never reused; the caller connects again
        if self.closed {
            return Err(unavailable("session closed"));
        }
        if !self.accepts(family) {
            return Err(ChannelError::UnknownFamily(format!(
                "family {family} was not negotiated"
            )));
        }
        let deadline_ms = u32::try_from(deadline.as_millis())
            .unwrap_or(u32::MAX)
            .max(1);
        let header = Dispatch {
            family: u32::from(family),
            method: u32::from(method),
            request_id: self.next_request,
            deadline_ms,
            correlation: ids.correlation().to_vec(),
            trace: ids.trace().to_vec(),
            body_total: body.len() as u64,
            body: body.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        if header.len() > self.max_body as usize {
            return Err(ChannelError::TooLarge(format!(
                "dispatch of {} bytes is over max_body {}",
                header.len(),
                self.max_body
            )));
        }
        let stream_id = self.next_stream;
        self.next_stream += 2; // host-opened streams are odd
        self.next_request += 1;
        // from here on the provider may have the request: every failure is Interrupted or DeadlineExceeded (effect
        // unknown), carrying the ids this DISPATCH was sent with
        let sent = *ids;
        let interrupted = |detail: String| ChannelError::Interrupted { detail, ids: sent };
        // one deadline bounds the whole dispatch, the write as well as the read: a provider that stops reading must
        // not hold the host past it once the send buffer is full
        let until = Instant::now() + deadline.max(Duration::from_millis(1));
        if let Err(e) =
            write_frame_until(&self.stream, FrameType::Dispatch, stream_id, &header, until)
        {
            // a partial frame may be on the wire, so the session is closed and nothing more is written to it
            self.closed = true;
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                return Err(ChannelError::DeadlineExceeded { ids: sent });
            }
            return Err(interrupted(format!("DISPATCH: {e}")));
        }
        let frame_body = loop {
            let (h, frame_body) = match read_frame_until(&self.stream, self.max_body, until) {
                Ok(x) => x,
                Err(ReadError::Io(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    // the answer may still arrive; a late answer must never be read as the next request's, so close
                    self.closed = true;
                    send_session_error(&mut self.stream, "deadline_exceeded", "dispatch deadline");
                    return Err(ChannelError::DeadlineExceeded { ids: sent });
                }
                Err(e) => {
                    self.closed = true;
                    return Err(interrupted(format!("no DISPATCH_RESULT: {e:?}")));
                }
            };
            if h.frame_type == FrameType::Request
                && let Some(hm) = nested.as_mut()
            {
                // SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rules 2-3: served only inside this open DISPATCH
                if let Err(why) =
                    self.serve_nested(&h, &frame_body, hm.methods, &mut *hm.serve, &sent, until)
                {
                    self.closed = true;
                    send_session_error(&mut self.stream, "protocol_violation", why);
                    return Err(interrupted(format!("nested REQUEST: {why}")));
                }
                continue;
            }
            match h.frame_type {
                FrameType::DispatchResult if h.stream_id == stream_id && h.flags == 0 => {
                    break frame_body;
                }
                FrameType::SessionError => {
                    self.closed = true;
                    let e = SessionError::decode(frame_body.as_slice()).unwrap_or_default();
                    // provider text is bounded and sanitized before it enters a message (status ≤ 64, detail ≤ 256)
                    return Err(interrupted(format!(
                        "provider ended the session: {} {}",
                        sanitize(&e.status, 64),
                        sanitize(&e.detail, 256)
                    )));
                }
                other => {
                    self.closed = true;
                    send_session_error(&mut self.stream, "protocol_violation", "unexpected frame");
                    return Err(interrupted(format!(
                        "unexpected {other:?} on stream {} (flags {:#x})",
                        h.stream_id, h.flags
                    )));
                }
            }
        };
        let r = DispatchResult::decode(frame_body.as_slice()).map_err(|e| {
            self.closed = true;
            interrupted(format!("DISPATCH_RESULT body: {e}"))
        })?;
        if r.body_total != r.body.len() as u64 || proto::has_critical(&r.extensions) {
            self.closed = true;
            send_session_error(
                &mut self.stream,
                "protocol_violation",
                "bad DISPATCH_RESULT",
            );
            return Err(interrupted(
                "DISPATCH_RESULT body_total or extensions invalid".into(),
            ));
        }
        Ok(DispatchReply {
            status: r.status,
            body: r.body,
        })
    }

    /// Serves one `REQUEST` read inside the open `DISPATCH` `open` (SEAM-16 §3.19.5 "Host method `metadata.dispatch`"
    /// rules 1-4). `Err` is a protocol violation: the caller closes the session and fails the dispatch.
    fn serve_nested(
        &mut self,
        h: &frame::FrameHeader,
        frame_body: &[u8],
        host_methods: &[(u16, u16)],
        serve: &mut dyn FnMut(NestedRequest<'_>) -> NestedAnswer,
        open: &DispatchIds,
        until: Instant,
    ) -> Result<(), &'static str> {
        // provider-opened streams are even and never 0; BODY_FOLLOWS and the other flags are not in this subset
        if h.stream_id == 0 || !h.stream_id.is_multiple_of(2) || h.flags != 0 {
            return Err("REQUEST stream or flags");
        }
        let d = Dispatch::decode(frame_body)
            .ok()
            .filter(|d| d.body_total == d.body.len() as u64 && !proto::has_critical(&d.extensions))
            .ok_or("REQUEST body")?;
        // an unknown family index is a protocol violation, never a silent drop (SEAM-16 §3.19.5)
        let family = u16::try_from(d.family)
            .ok()
            .filter(|f| self.accepts(*f))
            .ok_or("REQUEST family")?;
        let method = u16::try_from(d.method).map_err(|_| "REQUEST method")?;
        let req = HostRequest {
            stream_id: h.stream_id,
            family,
            method,
            body: Vec::new(),
        };
        // SEAM-16 INV-EXT-80: (rules 1-2) a method this session does not serve, or a REQUEST under another correlation
        // than the open DISPATCH's, is answered ERR_UNSUPPORTED and never reaches the caller
        if !host_methods.contains(&(family, method))
            || d.correlation.as_slice() != open.correlation().as_slice()
        {
            return self
                .respond(req, Err(STATUS_UNSUPPORTED))
                .map_err(|_| "RESPONSE write failed");
        }
        // (rule 4) the forward is at most max_body; a larger one is answered and never served
        if d.body_total > u64::from(self.max_body) {
            return self
                .respond(req, Err(STATUS_LIMIT_EXCEEDED))
                .map_err(|_| "RESPONSE write failed");
        }
        // (rule 3) one outstanding REQUEST per open DISPATCH: a second one already sent is a violation, judged before
        // anything of the first is served
        if self.request_pending() {
            return Err("a second REQUEST before the first one's RESPONSE");
        }
        // (rule 2) the provider's deadline, never longer than what remains of the open DISPATCH
        let asked = Duration::from_millis(u64::from(d.deadline_ms.max(1)));
        let remaining = until.saturating_duration_since(Instant::now());
        let answer = serve(NestedRequest {
            family,
            method,
            body: &d.body,
            deadline: asked.min(remaining),
            ids: *open,
        });
        match answer {
            NestedAnswer::Violation(why) => Err(why),
            NestedAnswer::Respond(result) => {
                // (rule 3) a REQUEST sent while this one was outstanding is a violation too
                if self.request_pending() {
                    return Err("a second REQUEST before the first one's RESPONSE");
                }
                self.respond(req, result)
                    .map_err(|_| "RESPONSE write failed")
            }
        }
    }

    /// Whether a `REQUEST` frame's header is already waiting on the socket (peeked, never consumed, never blocking).
    fn request_pending(&self) -> bool {
        let mut head = [0u8; frame::HEADER_LEN];
        rustix::net::recv(
            &self.stream,
            &mut head[..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
        )
        .is_ok_and(|(n, _)| {
            // the frame type is the header's sixth byte (magic 4, version 1)
            n > 5 && head.get(5) == Some(&(FrameType::Request as u8))
        })
    }

    /// (KMS 2e (ii-a2)) Whether an idle session is still sound, judged without reading or blocking: a peek finds
    /// nothing waiting. The caller holds the session exclusively, so no `DISPATCH` is open and the provider has nothing
    /// to send; a waiting byte is a frame nobody asked for (a protocol violation, the session is closed with
    /// `SESSION_ERROR`), and end of file means the provider went away. A session that already closed answers so too.
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`] naming why the session is no longer usable.
    pub fn idle_check(&mut self) -> Result<(), ChannelError> {
        if self.closed {
            return Err(unavailable("the session is closed"));
        }
        let mut b = [0u8; 1];
        match rustix::net::recv(
            &self.stream,
            &mut b[..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
        ) {
            Err(rustix::io::Errno::AGAIN) => Ok(()),
            Ok((0, _)) => {
                self.closed = true;
                Err(unavailable("the provider closed the session"))
            }
            Ok(_) => {
                self.closed = true;
                let why = "a frame on an idle session";
                send_session_error(&mut self.stream, "protocol_violation", why);
                Err(unavailable(format!(
                    "the provider sent {why} (protocol violation)"
                )))
            }
            Err(e) => {
                self.closed = true;
                Err(unavailable(format!("session peek failed: {e}")))
            }
        }
    }

    /// The `HELLO` index of the accepted family `(id, major)`, if the session negotiated it.
    pub fn family_index(&self, id: &str, major: u32) -> Option<u16> {
        self.offered
            .iter()
            .enumerate()
            .find(|(i, (fid, m))| fid == id && *m == major && self.accepted.get(*i) == Some(&true))
            .and_then(|(i, _)| u16::try_from(i).ok())
    }

    /// Sends `CONFIG_APPLY` (S4.22 S2b-2): `body`, the family's validated configuration, pinned to `generation` (at
    /// least 1), on stream 0. There is no answer frame; the provider reports what it applied in its family's own bodies.
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`] on a closed session, a zero generation or a failed write (the session is then
    /// closed); [`ChannelError::UnknownFamily`]; [`ChannelError::TooLarge`] over `max_body` (nothing sent).
    pub fn config_apply(
        &mut self,
        family: u16,
        generation: u64,
        body: &[u8],
    ) -> Result<(), ChannelError> {
        if self.closed {
            return Err(unavailable("session closed"));
        }
        if !self.accepts(family) {
            return Err(ChannelError::UnknownFamily(format!(
                "family {family} was not negotiated"
            )));
        }
        // configuration crosses the channel only pinned to a generation, and generation 0 names none (SEAM-16 §3.19.5)
        if generation == 0 {
            return Err(unavailable("CONFIG_APPLY needs a generation of at least 1"));
        }
        let msg = ConfigApply {
            family: u32::from(family),
            generation,
            body: body.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        if msg.len() > self.max_body as usize {
            return Err(ChannelError::TooLarge(format!(
                "CONFIG_APPLY of {} bytes is over max_body {}",
                msg.len(),
                self.max_body
            )));
        }
        write_frame(&mut self.stream, FrameType::ConfigApply, 0, 0, &msg).map_err(|e| {
            self.closed = true;
            unavailable(format!("CONFIG_APPLY: {e}"))
        })
    }

    /// Waits up to `wait` for the provider's next frame, which must be a `REQUEST` (S4.22 S2b-2; OD-EXT-29 (a)), and
    /// reads it whole within `frame_within`. A `REQUEST` for a `(family, method)` in `host_methods` is handed back
    /// for [`HostSession::respond`]; one for any other method of a negotiated family is answered `ERR_UNSUPPORTED`
    /// here and reported as [`Incoming::Unsupported`]. Nothing arriving within `wait` is [`Incoming::Idle`].
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`], and the session is closed, when the provider closed or sent `SESSION_ERROR`,
    /// a frame started but did not finish within `frame_within`, or anything but a valid `REQUEST` arrived (a
    /// protocol violation, answered with `SESSION_ERROR`).
    pub fn next_request(
        &mut self,
        wait: Duration,
        frame_within: Duration,
        host_methods: &[(u16, u16)],
    ) -> Result<Incoming, ChannelError> {
        if self.closed {
            return Err(unavailable("session closed"));
        }
        self.stream
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))
            .map_err(|e| unavailable(format!("read timeout: {e}")))?;
        let mut first = [0u8; 1];
        // wait for a frame's first byte without consuming it (the socket's receive timeout bounds the wait)
        let peeked = rustix::net::recv(&self.stream, &mut first[..], rustix::net::RecvFlags::PEEK)
            .map(|(n, _)| n)
            .map_err(io::Error::from);
        match peeked {
            Ok(0) => {
                self.closed = true;
                return Err(unavailable("the provider closed the session"));
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Incoming::Idle);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(Incoming::Idle),
            Err(e) => {
                self.closed = true;
                return Err(unavailable(format!("session read failed: {e}")));
            }
        }
        let (h, body) = match read_frame_within(&self.stream, self.max_body, frame_within) {
            Ok(x) => x,
            Err(e) => {
                self.closed = true;
                return Err(unavailable(format!("provider frame: {e:?}")));
            }
        };
        if h.frame_type == FrameType::SessionError {
            self.closed = true;
            let e = SessionError::decode(body.as_slice()).unwrap_or_default();
            return Err(unavailable(format!(
                "provider ended the session: {} {}",
                sanitize(&e.status, 64),
                sanitize(&e.detail, 256)
            )));
        }
        // provider-opened streams are even and never 0; BODY_FOLLOWS and the other flags are not in this subset
        let is_request = h.frame_type == FrameType::Request
            && h.stream_id != 0
            && h.stream_id % 2 == 0
            && h.flags == 0;
        let req = if is_request {
            Dispatch::decode(body.as_slice()).ok().filter(|d| {
                d.body_total == d.body.len() as u64 && !proto::has_critical(&d.extensions)
            })
        } else {
            None
        };
        let Some(d) = req else {
            self.closed = true;
            send_session_error(&mut self.stream, "protocol_violation", "unexpected frame");
            return Err(unavailable(format!(
                "unexpected {:?} on stream {} (flags {:#x})",
                h.frame_type, h.stream_id, h.flags
            )));
        };
        let family = u16::try_from(d.family).ok().filter(|f| self.accepts(*f));
        let (Some(family), Ok(method)) = (family, u16::try_from(d.method)) else {
            // an unknown family index is a protocol violation, never a silent drop (SEAM-16 §3.19.5)
            self.closed = true;
            send_session_error(
                &mut self.stream,
                "protocol_violation",
                "REQUEST family or method",
            );
            return Err(unavailable(
                "REQUEST for a family the session did not negotiate",
            ));
        };
        let req = HostRequest {
            stream_id: h.stream_id,
            family,
            method,
            body: d.body,
        };
        // SEAM-16 INV-EXT-80: a provider calls only the host methods its family declares, on the session that negotiated
        // it; anything else is answered ERR_UNSUPPORTED and never reaches a handler (OD-EXT-29 (a))
        if !host_methods.contains(&(family, method)) {
            self.respond(req, Err(STATUS_UNSUPPORTED))?;
            return Ok(Incoming::Unsupported { family, method });
        }
        Ok(Incoming::Request(req))
    }

    /// Answers `req` with `RESPONSE` on its stream: the body on `Ok`, or the registered code name on `Err`. An answer
    /// that does not fit `max_body` is sent as `ERR_LIMIT_EXCEEDED`, never truncated.
    ///
    /// # Errors
    /// [`ChannelError::Unavailable`] on a closed session or a failed write (the session is then closed).
    pub fn respond(
        &mut self,
        req: HostRequest,
        result: Result<Vec<u8>, &str>,
    ) -> Result<(), ChannelError> {
        if self.closed {
            return Err(unavailable("session closed"));
        }
        let (status, out) = match result {
            Ok(b) => (String::new(), b),
            Err(code) => (code.to_owned(), Vec::new()),
        };
        let mut msg = DispatchResult {
            status,
            body_total: out.len() as u64,
            body: out,
            extensions: Default::default(),
        }
        .encode_to_vec();
        if msg.len() > self.max_body as usize {
            msg = DispatchResult {
                status: STATUS_LIMIT_EXCEEDED.to_owned(),
                body_total: 0,
                body: Vec::new(),
                extensions: Default::default(),
            }
            .encode_to_vec();
        }
        write_frame(
            &mut self.stream,
            FrameType::Response,
            0,
            req.stream_id,
            &msg,
        )
        .map_err(|e| {
            self.closed = true;
            unavailable(format!("RESPONSE: {e}"))
        })
    }

    /// Sends `SHUTDOWN` and waits for the provider to close its end within `grace`.
    pub fn shutdown(mut self, grace: Duration) -> Result<(), ChannelError> {
        let body = Shutdown {
            grace_ms: u32::try_from(grace.as_millis()).unwrap_or(u32::MAX),
            extensions: Default::default(),
        }
        .encode_to_vec();
        write_frame(&mut self.stream, FrameType::Shutdown, 0, 0, &body)
            .map_err(|e| unavailable(format!("SHUTDOWN: {e}")))?;
        match read_frame_within(&self.stream, frame::HELLO_MAX, grace) {
            Err(ReadError::Eof) => Ok(()),
            Err(ReadError::Io(e)) => Err(unavailable(format!(
                "provider did not close after SHUTDOWN: {e}"
            ))),
            Err(ReadError::Frame(f)) => {
                Err(unavailable(format!("bad frame after SHUTDOWN: {f:?}")))
            }
            Ok((h, _)) => Err(unavailable(format!("{:?} after SHUTDOWN", h.frame_type))),
        }
    }
}

#[cfg(test)]
#[path = "host_nested_tests.rs"]
mod nested_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const R: ReconcileRef = ReconcileRef::Operation { operation_id: 7 };

    fn ids(r: ReconcileRef) -> DispatchIds {
        DispatchIds::new(r, [0x3C; 32]).unwrap()
    }

    fn refusal(r: ReconcileRef) -> String {
        match DispatchIds::new(r, [0; 32]) {
            Err(ChannelError::InvalidRequest(d)) => d,
            other => panic!("{r:?} gave {other:?}"),
        }
    }

    /// Rule (SEAM-16 0.23, §3.19.5): the correlation is derived from the call's `ReconcileRef` by the variant table, and the
    /// `DispatchIds` keeps that `ReconcileRef` for `to_error`. An upload's parts share one correlation; the part
    /// stays in the `ReconcileRef` only.
    #[test]
    fn ct_ext_87_correlation_is_derived_from_the_reconcile_ref() {
        let i = ids(R);
        assert_eq!(i.correlation(), 7u128.to_be_bytes());
        assert_eq!(i.reconcile(), R);
        assert_eq!(i.trace(), [0x3C; 32]);
        let c = ReconcileRef::Commit {
            commit_id: 0x0102_0304,
        };
        assert_eq!(ids(c).correlation(), 0x0102_0304u128.to_be_bytes());
        assert_eq!(ids(c).reconcile(), c);
        let part = |p| ReconcileRef::Upload {
            upload_id: u128::MAX - 5,
            part: p,
        };
        assert_eq!(
            ids(part(Some(1))).correlation(),
            (u128::MAX - 5).to_be_bytes()
        );
        assert_eq!(
            ids(part(Some(1))).correlation(),
            ids(part(Some(2))).correlation()
        );
        assert_eq!(
            ids(part(None)).correlation(),
            ids(part(Some(2))).correlation()
        );
        assert_eq!(ids(part(Some(2))).reconcile(), part(Some(2)));
        // two different operations never share a correlation
        assert_ne!(
            ids(R).correlation(),
            ids(ReconcileRef::Operation { operation_id: 8 }).correlation()
        );
    }

    /// Rule (SEAM-16 0.23, §3.19.5), fail closed: every variant with no 16-byte identity or no correlation rule, and an
    /// all-zero ID of an accepted variant, is `InvalidRequest`. The two kinds of refusal carry different details,
    /// each naming its own case, so a relay bug reads as that bug.
    #[test]
    fn ct_ext_87_unrepresentable_and_zero_reconcile_refs_are_refused_with_distinct_details() {
        let idem = refusal(ReconcileRef::Idempotency {
            key_fingerprint: [9; 8],
        });
        let zero = refusal(ReconcileRef::Operation { operation_id: 0 });
        assert_ne!(idem, zero);
        assert!(idem.contains("Idempotency"), "{idem}");
        assert!(!idem.contains("all zeros"), "{idem}");
        assert!(zero.contains("all zeros"), "{zero}");
        assert!(!zero.contains("Idempotency"), "{zero}");
        for (r, name) in [
            (
                ReconcileRef::ChannelOperation {
                    key_fingerprint: [9; 8],
                    artifact_digest: None,
                },
                "ChannelOperation",
            ),
            (
                ReconcileRef::Job {
                    job_id: 5,
                    attempt: 1,
                },
                "Job",
            ),
            (ReconcileRef::KeyLease { lease_id: 5 }, "KeyLease"),
            (ReconcileRef::Checkpoint { checkpoint_id: 5 }, "Checkpoint"),
            (
                ReconcileRef::VendorTask {
                    owner: 1,
                    task: [5; 16],
                },
                "VendorTask",
            ),
        ] {
            let d = refusal(r);
            assert!(d.contains(name), "{d}");
            assert_ne!(d, zero);
        }
        for r in [
            ReconcileRef::Commit { commit_id: 0 },
            ReconcileRef::Upload {
                upload_id: 0,
                part: Some(3),
            },
        ] {
            assert_eq!(refusal(r), zero);
        }
        // the refusal is a caller bug: ERR_INTERNAL, effect none, no reconcile identity, never retried
        let e = ChannelError::InvalidRequest(zero).to_error();
        assert_eq!(e.code(), err::ERR_INTERNAL);
        assert_eq!(e.effect(), Effect::None);
        assert_eq!(e.retry(), RetryClass::No);
        assert_eq!(e.reconcile(), None);
    }

    /// DENY (SEAM-20 INV-ERR-13; SEAM-16 INV-EXT-80; nv-stx's ruling (b), 5 November 2026): a failure after the
    /// DISPATCH was written is never effect `none`. `Interrupted` and `DeadlineExceeded` always map to effect
    /// `unknown` with the `ReconcileRef` of the `DispatchIds` they carry, the ones that were dispatched, and the retry
    /// class never invites a blind replay. This replaces the pin of this PR's own 0.23 draft rule, which mapped such an
    /// error without ids to `ERR_INTERNAL` with effect `none`. SEAM-20 never held that rule: the SEAM-20 owner
    /// (nv-stx) ruled it out on 5 November 2026 as ruling (b) under INV-ERR-13. No post-send error without ids exists.
    #[test]
    fn ct_ext_87_post_send_errors_are_never_effect_none_and_carry_the_sent_ids() {
        for r in [
            R,
            ReconcileRef::Commit { commit_id: 99 },
            ReconcileRef::Upload {
                upload_id: 5,
                part: Some(2),
            },
        ] {
            let sent = ids(r);
            for (c, code, retry) in [
                (
                    ChannelError::Interrupted {
                        detail: "closed".into(),
                        ids: sent,
                    },
                    ext::EXT_PROVIDER_UNAVAILABLE,
                    RetryClass::No,
                ),
                (
                    ChannelError::DeadlineExceeded { ids: sent },
                    err::ERR_DEADLINE_EXCEEDED,
                    RetryClass::Reconcile,
                ),
            ] {
                assert_eq!(c.sent_ids(), Some(&sent), "{c:?}");
                assert!(c.effect_unknown(), "{c:?}");
                let e = c.to_error();
                assert_eq!(e.code(), code, "{c:?}");
                assert_ne!(e.effect(), Effect::None, "{c:?}");
                assert_eq!(e.effect(), Effect::Unknown, "{c:?}");
                assert_eq!(e.retry(), retry, "{c:?}");
                // the error's identity is the one dispatched, never a fixed value
                assert_eq!(e.reconcile(), Some(&r), "{c:?}");
            }
        }
    }

    /// PRESERVE: a refusal before anything was sent builds the code's registry default: effect `none`, no reconcile
    /// identity, retried per the code's class.
    #[test]
    fn ct_ext_87_pre_send_failures_are_effect_none() {
        for (c, code) in [
            (
                ChannelError::Missing(String::new()),
                ext::EXT_PROVIDER_MISSING,
            ),
            (
                ChannelError::Unavailable(String::new()),
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
            (
                ChannelError::UnknownFamily(String::new()),
                err::ERR_UNSUPPORTED,
            ),
            (
                ChannelError::TooLarge(String::new()),
                err::ERR_LIMIT_EXCEEDED,
            ),
            (
                ChannelError::InvalidRequest(String::new()),
                err::ERR_INTERNAL,
            ),
        ] {
            let e = c.to_error();
            assert_eq!(e.code(), code, "{c:?}");
            assert_eq!(e.effect(), Effect::None, "{c:?}");
            assert_eq!(e.reconcile(), None, "{c:?}");
            let entry = registry::lookup(code).unwrap();
            assert_eq!(e.retry(), entry.retry(), "{c:?}");
            assert_eq!(c.sent_ids(), None, "{c:?}");
            assert!(!c.effect_unknown(), "{c:?}");
        }
        // the caller bug is not retryable and is never blamed on the provider
        let e = ChannelError::InvalidRequest(String::new()).to_error();
        assert_eq!(e.retry(), RetryClass::No);
        assert_eq!(
            ChannelError::InvalidRequest(String::new()).code_name(),
            "ERR_INTERNAL"
        );
    }

    /// A provider status is decoded through the registry: a registered code is itself, anything else fails closed as
    /// EXT_PROVIDER_UNAVAILABLE, and an empty status is success.
    #[test]
    fn ct_ext_87_provider_status_is_decoded_through_the_registry() {
        let r = |s: &str| DispatchReply {
            status: s.into(),
            body: Vec::new(),
        };
        assert_eq!(r("").status_code(), None);
        assert_eq!(
            r("ERR_UNSUPPORTED").status_code(),
            Some(err::ERR_UNSUPPORTED)
        );
        for bad in [
            "NOT_A_CODE",
            "err_unsupported",
            "ERR_UNSUPPORTED ",
            "\u{1b}[31m",
        ] {
            assert_eq!(
                r(bad).status_code(),
                Some(ext::EXT_PROVIDER_UNAVAILABLE),
                "{bad:?}"
            );
        }
    }

    /// A raw provider on one end of a socket pair: sends a `HELLO` offering `families` with digest `[5; 32]`, then
    /// returns the first frame the host answers with (type and body).
    fn raw_provider(
        families: &[(&str, u32)],
    ) -> (UnixStream, std::thread::JoinHandle<(FrameType, Vec<u8>)>) {
        raw_provider_with(families, false)
    }

    /// [`raw_provider`]; with `echo`, a `HELLO_ACK` is followed by one `DISPATCH` answered with a `DISPATCH_RESULT`
    /// carrying the same body on the same stream.
    fn raw_provider_with(
        families: &[(&str, u32)],
        echo: bool,
    ) -> (UnixStream, std::thread::JoinHandle<(FrameType, Vec<u8>)>) {
        let (host, mut prov) = UnixStream::pair().unwrap();
        let hello = hello_offering(families);
        let t = std::thread::spawn(move || {
            write_frame(&mut prov, FrameType::Hello, 0, 0, &hello.encode_to_vec()).unwrap();
            let (h, body) = read_frame(&mut prov, frame::HELLO_MAX).unwrap();
            if echo && h.frame_type == FrameType::HelloAck {
                let (d, dbody) = read_frame(&mut prov, frame::DEFAULT_MAX_BODY).unwrap();
                assert_eq!(d.frame_type, FrameType::Dispatch);
                let req = Dispatch::decode(dbody.as_slice()).unwrap();
                let res = DispatchResult {
                    status: String::new(),
                    body_total: req.body.len() as u64,
                    body: req.body,
                    extensions: Default::default(),
                };
                write_frame(
                    &mut prov,
                    FrameType::DispatchResult,
                    0,
                    d.stream_id,
                    &res.encode_to_vec(),
                )
                .unwrap();
            }
            (h.frame_type, body)
        });
        (host, t)
    }

    /// A `HELLO` offering `families` with digest `[5; 32]`.
    fn hello_offering(families: &[(&str, u32)]) -> Hello {
        Hello {
            release_digest: vec![5; 32],
            families: families
                .iter()
                .map(|(id, major)| proto::FamilyOffer {
                    id: (*id).to_owned(),
                    major: *major,
                    minor: 0,
                })
                .collect(),
            service_identity_ref: String::new(),
            abi_min: 1,
            abi_max: 1,
            features_required: 0,
            features_optional: 0,
            extensions: Default::default(),
        }
    }

    const MGMT: (&str, u32) = ("nv-stx.mgmt-handler.v1", 1);

    fn expect_families(families: &[(&str, u32)]) -> ProviderExpectation {
        ProviderExpectation {
            admitted_digest: [5; 32],
            families: families
                .iter()
                .map(|(id, major)| FamilyRef {
                    id: (*id).to_owned(),
                    major: *major,
                })
                .collect(),
            peer_uid: None,
        }
    }

    /// Runs the exclusive handshake against a raw provider offering `offer` and asserts the refusal: `Unavailable` at
    /// the host, and `SESSION_ERROR` `protocol_violation` as the provider's only answer (so no `HELLO_ACK`).
    fn assert_exclusive_refused(expect: &ProviderExpectation, offer: &[(&str, u32)]) {
        let (host, t) = raw_provider(offer);
        let e = HostSession::handshake_exclusive(host, expect, Timeouts::default()).unwrap_err();
        assert!(
            matches!(e, ChannelError::Unavailable(_)),
            "{offer:?}: {e:?}"
        );
        let (ty, body) = t.join().unwrap();
        assert_eq!(ty, FrameType::SessionError, "{offer:?}");
        assert_eq!(
            SessionError::decode(body.as_slice()).unwrap().status,
            "protocol_violation",
            "{offer:?}"
        );
    }

    /// SEAM-16 §3.19.5 (CT-EXT-80, the protocol half; the SEAM-16 owner's condition N2, 9 November 2026): on an
    /// exclusive session a `HELLO` listing any family other than the expected one (a mixed list, an other-family-only
    /// list, another major of the expected one), an empty list, or a list without an expected family gets
    /// `SESSION_ERROR` `protocol_violation` and no session. PRESERVE (paired): the same mixed offer is accepted,
    /// narrowed, by the ordinary handshake, and the exact expected list completes the exclusive one (dispatch: the next
    /// test).
    #[test]
    fn ct_ext_80_an_exclusive_session_refuses_a_hello_with_another_family() {
        let expect = expect_families(&[MGMT]);
        for offer in [
            &[MGMT, ("nv-stx.telemetry.v1", 1)][..],
            &[("nv-stx.telemetry.v1", 1), MGMT],
            &[("nv-stx.mgmt-handler.v1", 2), MGMT],
            &[("nv-stx.telemetry.v1", 1)],
            &[],
        ] {
            assert_exclusive_refused(&expect, offer);
        }
        // a list without an expected family, where two are expected: refused, never narrowed to the one offered
        let two = expect_families(&[MGMT, ("nv-stx.mgmt-extra.v1", 1)]);
        assert_exclusive_refused(&two, &[MGMT]);
        // the ordinary handshake narrows the same mixed offer to the intersection
        let (host, t) = raw_provider(&[MGMT, ("nv-stx.telemetry.v1", 1)]);
        let s = HostSession::handshake(host, &expect, Timeouts::default()).unwrap();
        assert!(s.accepts(0) && !s.accepts(1));
        assert_eq!(t.join().unwrap().0, FrameType::HelloAck);
        // ALLOW: only the expected family
        let (host, t) = raw_provider(&[MGMT]);
        let s = HostSession::handshake_exclusive(host, &expect, Timeouts::default()).unwrap();
        assert!(s.accepts(0));
        assert_eq!(t.join().unwrap().0, FrameType::HelloAck);
    }

    /// PRESERVE (condition N2): the exact single-family list completes the exclusive session, and a `DISPATCH`
    /// round-trips over it (the raw provider echoes the body on the same stream).
    #[test]
    fn ct_ext_80_the_exact_family_list_completes_an_exclusive_session_that_dispatches() {
        let expect = expect_families(&[MGMT]);
        let (host, t) = raw_provider_with(&[MGMT], true);
        let mut s = HostSession::handshake_exclusive(host, &expect, Timeouts::default()).unwrap();
        let r = s
            .dispatch(0, 1, b"mgmt-echo", Duration::from_secs(5), &ids(R))
            .unwrap();
        assert_eq!(r.status, "");
        assert_eq!(r.body, b"mgmt-echo");
        assert_eq!(t.join().unwrap().0, FrameType::HelloAck);
    }

    /// The write half of the dispatch deadline (the SEAM-20 owner's MED on #677): a provider that takes the
    /// `HELLO_ACK` and then never reads leaves a `DISPATCH` larger than the host's send buffer blocked in `write`. The
    /// dispatch still ends at its deadline as `DeadlineExceeded` with the ids it was sent with, and the session is
    /// closed, never reused. The test's own bounded wait turns a regression into a failure, never a hung suite.
    #[test]
    fn a_dispatch_whose_provider_never_reads_meets_its_deadline() {
        let (host, mut prov) = UnixStream::pair().unwrap();
        // a small send buffer (the kernel raises it to its minimum), so the frame below cannot fit in it
        rustix::net::sockopt::set_socket_send_buffer_size(&host, 4096).unwrap();
        let hello = hello_offering(&[MGMT]);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let provider = std::thread::spawn(move || {
            write_frame(&mut prov, FrameType::Hello, 0, 0, &hello.encode_to_vec()).unwrap();
            let (h, _) = read_frame(&mut prov, frame::HELLO_MAX).unwrap();
            assert_eq!(h.frame_type, FrameType::HelloAck);
            // never reads again; the end stays open until the test is done (or its sender is dropped)
            let _ = held.recv_timeout(Duration::from_secs(30));
        });
        let mut s =
            HostSession::handshake(host, &expect_families(&[MGMT]), Timeouts::default()).unwrap();
        let sndbuf = rustix::net::sockopt::socket_send_buffer_size(&s.stream).unwrap();
        // within max_body, and many times the send buffer
        let body = vec![0xA5u8; 240 * 1024];
        assert!(body.len() > 4 * sndbuf, "send buffer {sndbuf} bytes");
        let deadline = Duration::from_millis(300);
        let sent = ids(R);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let r = s.dispatch(0, 1, &body, deadline, &sent);
            let _ = tx.send((r.map(|_| ()), start.elapsed(), s));
        });
        let (r, took, mut s) = rx
            .recv_timeout(deadline + Duration::from_secs(5))
            .expect("the dispatch was still blocked in its DISPATCH write long after its deadline");
        let e = r.unwrap_err();
        assert!(
            matches!(&e, ChannelError::DeadlineExceeded { ids } if *ids == sent),
            "{e:?}"
        );
        // it waited for room in the buffer until the deadline, and not much longer
        assert!(
            took >= deadline - Duration::from_millis(50)
                && took < deadline + Duration::from_millis(500),
            "the dispatch took {took:?}"
        );
        // a partial frame may be on the wire: the session is closed
        assert!(matches!(
            s.dispatch(0, 1, b"again", deadline, &sent),
            Err(ChannelError::Unavailable(d)) if d.contains("session closed")
        ));
        release.send(()).unwrap();
        provider.join().unwrap();
    }

    /// Provider text in a message is bounded and has no control or bidirectional-format characters.
    #[test]
    fn provider_text_is_bounded_and_sanitized() {
        let s = sanitize("ok\u{1b}[31m\nred\u{202E}txt", 64);
        assert_eq!(s, "ok?[31m?red?txt");
        assert_eq!(sanitize(&"x".repeat(1000), 256).chars().count(), 256);
        assert_eq!(sanitize("plain text", 256), "plain text");
    }

    /// The HELLO's credentials decide the provider's account (SEAM-16 §3.19.5 admission step 1). ALLOW: exactly one
    /// SCM_CREDENTIALS with the expected uid gives its pid. DENY: none, two, a truncated or foreign control message,
    /// another uid, pid 0.
    #[test]
    fn the_hello_credentials_must_name_the_expected_account() {
        assert_eq!(check_credentials(&[(4242, 1000)], false, 1000), Ok(4242));
        let refused = |creds: &[(u32, u32)], truncated: bool| {
            check_credentials(creds, truncated, 1000).unwrap_err()
        };
        assert!(refused(&[], false).contains("no SCM_CREDENTIALS"));
        assert!(refused(&[(4242, 1000), (4242, 1000)], false).contains("more than one"));
        assert!(refused(&[(4242, 1000)], true).contains("ancillary"));
        assert!(refused(&[(4242, 1001)], false).contains("uid 1001"));
        assert!(refused(&[(0, 1000)], false).contains("pid 0"));
    }

    /// DENY: a stream connected without SO_PASSCRED is never read for credentials when an account is expected; it is
    /// refused before any byte is read or written (the ALLOW half, a connected session, is the CT-EXT-87 tests').
    #[test]
    fn an_account_check_needs_so_passcred_from_the_start() {
        let expect = ProviderExpectation {
            admitted_digest: [7; 32],
            families: Vec::new(),
            peer_uid: Some(0),
        };
        // without SO_PASSCRED at all
        let (host, mut provider) = UnixStream::pair().unwrap();
        let e = HostSession::handshake(host, &expect, Timeouts::default()).unwrap_err();
        assert!(
            matches!(&e, ChannelError::Unavailable(d) if d.contains("SO_PASSCRED")),
            "{e:?}"
        );
        // nothing was read or written: the provider end sees end of file only
        let mut b = [0u8; 1];
        assert_eq!(provider.read(&mut b).unwrap(), 0);
        // DENY: SO_PASSCRED set only after the provider wrote; its byte carries no credentials (pid 0 if read), so
        // the stream is refused before any credential is read
        let (host, mut provider) = UnixStream::pair().unwrap();
        provider.write_all(b"N").unwrap();
        rustix::net::sockopt::set_socket_passcred(&host, true).unwrap();
        assert!(rustix::net::sockopt::socket_passcred(&host).unwrap());
        let e = HostSession::handshake(host, &expect, Timeouts::default()).unwrap_err();
        assert!(
            matches!(&e, ChannelError::Unavailable(d) if d.contains("HostSession::dial")),
            "{e:?}"
        );
        // the host closed with the provider's byte still unread, which the kernel reports to the provider as a reset:
        // nothing was consumed (and nothing written back)
        assert_eq!(
            provider.read(&mut b).unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    /// A listener at a fresh path, and an expectation naming this process's account.
    fn dialled_bed(
        tag: &str,
    ) -> (
        std::os::unix::net::UnixListener,
        std::path::PathBuf,
        ProviderExpectation,
    ) {
        let path =
            std::env::temp_dir().join(format!("nvpv-host-{}-{tag}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // the socket file belongs to this process's account
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&path).unwrap());
        let expect = ProviderExpectation {
            admitted_digest: [7; 32],
            families: Vec::new(),
            peer_uid: Some(uid),
        };
        (l, path, expect)
    }

    #[test]
    fn a_provider_closing_before_hello_is_refused_without_reading_credentials() {
        // at end of file the kernel hands a SO_PASSCRED receiver a credentials message naming pid 0; the host must
        // see end of file before it asks for ancillary data
        let (l, path, expect) = dialled_bed("eof");
        let dialled = HostSession::dial(&path).unwrap();
        drop(l.accept().unwrap());
        let e = HostSession::handshake_dialled(dialled, &expect, Timeouts::default()).unwrap_err();
        assert!(
            matches!(&e, ChannelError::Unavailable(d) if d.contains("closed before HELLO")),
            "{e:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_credential_peek_and_the_hello_share_one_deadline() {
        // the provider's first byte arrives late in the HELLO deadline and nothing follows: the handshake ends at
        // that deadline, not one full deadline after the byte
        let (l, path, expect) = dialled_bed("deadline");
        let dialled = HostSession::dial(&path).unwrap();
        let (mut provider, _) = l.accept().unwrap();
        let hold = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            provider.write_all(b"N").unwrap();
            std::thread::sleep(Duration::from_millis(600));
            drop(provider);
        });
        let timeouts = Timeouts {
            hello: Duration::from_millis(300),
            shutdown: Duration::from_millis(300),
        };
        let start = Instant::now();
        let e = HostSession::handshake_dialled(dialled, &expect, timeouts).unwrap_err();
        let took = start.elapsed();
        assert!(matches!(&e, ChannelError::Unavailable(_)), "{e:?}");
        assert!(
            took >= Duration::from_millis(250) && took < Duration::from_millis(500),
            "the HELLO wait took {took:?}"
        );
        hold.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
