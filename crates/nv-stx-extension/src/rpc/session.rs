//! The broker side of an `nvwk/1` session (SEAM-16 0.3 §3.12.2-§3.12.3).
//!
//! `BrokerSession::start` sends `LAUNCH` (in production the supervisor writes it before exec; WP-M0-15 slice 3), reads
//! the worker's `HELLO` within the §3.12.3 step 1 deadline, negotiates (`hello::negotiate`) and answers `HELLO_ACK`,
//! which carries the binding's settings and their SHA-256 (WP-D2-02 slice 4; settings outside
//! `hello::BindingConfigOffer::check` do not start the session, and nothing is sent).
//! `invoke` runs one metadata gate and returns its outcome. Every worker frame is untrusted input. It is bounded
//! by `max_control_body`, checked against the §3.12.2 rules before its body is decoded, and any violation
//! closes the session. Every failure of a gate is an error, never `Continue` (INV-EXT-18). Bodies are read in place
//! from the receive buffer by `recv` (SEAM-16 0.13): no copy, no `extensions` map, and a body with more than
//! `recv::MAX_WORKER_EXTENSIONS` entries is a protocol violation (INV-EXT-76).
//!
//! While an invocation waits for its result, the worker may make host calls (WP-D2-02 slice 3): `HOST_CALL` on a new
//! even stream naming the invocation in flight, checked against the invocation's allowlist by a per-session
//! `CallGate`, and answered with `HOST_RESULT`. The allowlist is computed per exchange for the hook being invoked
//! from the binding generation's capabilities (`set_host_capabilities`), or is the one fixed list of
//! `set_host_policy`; the default, an empty allowlist, denies every call. The third denied call in a session ends it.
//! 0x000B `log` (slice 3) and 0x0006 `state_get` / 0x0007 `state_compare_exchange` (slice 5, against the binding's
//! `StateStore` given by `set_state_store`; without one they answer `EXT_UNSUPPORTED`) and 0x000A `emit_metric` (slice
//! 7, against the binding's approved set given by `set_metrics`; without one it answers `EXT_UNSUPPORTED`; a name
//! outside the set is a counted denial) are implemented; an allowed
//! method without an implementation answers `EXT_UNSUPPORTED`, never a fake success. S3.2 adds 0x0002 `describe`
//! (`metadata.read`): an `object.pre-publish` or `object.committed` invocation whose allowlist holds it gets one Source
//! handle (a `HandleRef` bound to this session and invocation, `broker::handles`) for the object it is invoked on, and
//! `describe` answers that object's metadata for that handle only; any other handle is `EXT_HANDLE_INVALID`. 0x0001
//! `read_range` (`source.read`, which only a source-read hook such as `object.committed` keeps) reads that object's
//! bytes sequentially from the host's `set_source_bytes` (S3.9 slice 3: in a job, through its lease's `read_source`,
//! the committed generation the job's event names), as a `HOST_RESULT` then `DATA` on the call's stream. The
//! invocation's deadline keeps running through its host calls. S3.4 adds the job context: `notify_job` delivers an
//! `object.committed` event as a job under the host's `JobLease`, with one Job handle (`HandleRef` kind 3) in
//! `CommittedInput.job_handle`; 0x0009 `heartbeat` and 0x0008 `checkpoint` are allowed only in such an invocation and
//! act only for that handle, answered from the coordinator's record (`EXT_LEASE_FENCED` once it no longer names the
//! lease). The S3.2 output methods (`derived.create`) stage one derived output per job invocation through the same
//! lease: 0x0003 `begin_output` (only for the invocation's Job handle and only under the grant the lease names, which
//! the port's `JobLease::open_output` checks against its record; another grant is `EXT_CAPABILITY_DENIED`, none
//! `EXT_UNSUPPORTED`; a repeat with the same worker idempotency key and terms answers the same handle), 0x0004
//! `write_output` (at most the output's bound in all: min(the port's bound, `MAX_OUTPUT_BODY`), refused before the
//! chunk is kept) and 0x0005 `finish_output` (the bytes' SHA-256, `DerivedOutput::check` and the lease's grant again,
//! then `JobLease::stage_output`, which rechecks the grant record); an output still open when the invocation ends is
//! dropped. A `HOST_RESULT` that would not fit the worker's
//! `max_control_body` answers `EXT_WORKER_RESOURCE_EXCEEDED` instead, never a truncated value. S4.23 slice 2 piece A
//! adds 0x0011 `egress_request`: its allowlist target is the profile its args name (`egress:https-webhook-v1`), and an
//! allowed call goes to the binding's [`Egress`] given by `set_egress` (without one, `EXT_UNSUPPORTED`). S4.23 piece C:
//! an `object.committed` delivery whose worker called `egress_request` and got anything but a 2xx answer (a non-2xx
//! status, no answer, or a refusal) is undelivered: `notify` and `notify_job` answer it `EXT_DEPENDENCY_UNAVAILABLE`
//! whatever the worker answered, so the host's job retries it (Standard Webhooks v1: only a 2xx is a delivery). The
//! same holds for a binding-state fault: an `object.committed` delivery during which the binding's store failed a
//! `state_get` or `state_compare_exchange` on the host side (unavailable, timed out or errored) is undelivered, so a
//! failure delays the event and never consumes it. A version mismatch is an answer, and a refusal the worker caused (a
//! key, value or store limit, `EXT_WORKER_RESOURCE_EXCEEDED`) or a suspended binding (`EXT_BINDING_SUSPENDED`) is the
//! worker's to handle: neither marks the delivery.
//!
//! S4.24 slice 1 adds 0x0010 `catalog_snapshot` (`catalog.snapshot`, a job invocation only, through its Job handle):
//! open, scan and close one snapshot of the job's own bucket at a time, through the lease's `catalog_open` /
//! `catalog_scan` / `catalog_close`; the broker keeps the cursor and the snapshot's lease (`ERR_SNAPSHOT_EXPIRED` past
//! it), and a snapshot still open when its invocation ends is closed.
//!
//! `InvocationContext.correlation` (slice 5) is empty or 16 non-zero bytes (a SEAM-20 `ReconcileRef` ID); `invoke` and
//! `notify` refuse any other value before anything is sent.
//!
//! A configuration callback (`config_options`, `config_validate`; WP-D2-02 task 3) gets no host handle and is side-effect
//! free (SEAM-16 INV-EXT-47): a `HOST_CALL` during a callback exchange is a protocol violation that ends the session
//! before anything is served (no log, no state, no metric), and the callback fails `EXT_WORKER_CRASHED`.
//!
//! A `DENY` may carry a plugin code (WP-D2-02 slice 6): one of the package's declared codes (`set_declared_codes`)
//! reaches `GateOutcome::Deny` as `DenyCode::Declared`; any other code is `DenyCode::Undeclared`
//! (`ERR_PLUGIN_CODE_UNDECLARED`), and the decision stays a `Deny`.
//!
//! [DESIGN] After a timeout or a violation the session is closed and every later `invoke` fails with
//! `EXT_WORKER_CRASHED`. The worker is replaced (supervisor, slice 3), so a late result can never be read as the
//! answer to a later invocation. Peer credentials (`SO_PASSCRED`/`SCM_CREDENTIALS`, §3.12.1 check 2) arrive with
//! spawn (slice 3).

use std::io;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use nv_stx_extension_api::capability::CapabilitySet;
use nv_stx_extension_api::dispatch::PrePublishOutcome;
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{BoundedReason, DenyCode, GateOutcome, HookId, callbacks};
use nv_stx_extension_api::publication::{DerivedOutput, MAX_OUTPUT_BODY};
use prost::Message;

use super::callback;
use super::frame::{
    END_STREAM, FrameError, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN, decode_header,
    encode_header,
};
use super::hello::{Agreed, BrokerOffer, ConfigRefusal, HelloOffer, HelloRefusal, negotiate};
use super::proto;
use super::recv::{self, ReadError};
use crate::broker::allowlist::{Allowlist, CallDecision, CallGate};
use crate::broker::egress::{self, Egress};
use crate::broker::handles::{self, Handle, HandleKind, HandleTable, SourceBytes};
use crate::broker::job::{self, JobLease};
use crate::broker::meters::InvocationUsage;
use crate::broker::metrics::{
    DeclaredMetrics, METRIC_CALLS_PER_INVOCATION, METRIC_MAX_ARGS, METRIC_TARGET, MetricRate,
};
use crate::broker::state::{self, CasOutcome, RequestState, StateStore};
use crate::sandbox::peer::{ExpectedPeer, PeerCreds, enable_passcred, recv_with_creds};

/// Default `max_control_body` (SEAM-16 §3.12.3 step 5).
pub const DEFAULT_MAX_CONTROL_BODY: u32 = 64 * 1024;
/// Deadline for the worker's `HELLO` (§3.12.3 step 1).
pub const HELLO_DEADLINE: Duration = Duration::from_secs(2);
/// How long the best-effort `CANCEL` after a timed-out invocation may wait for room in the worker's socket.
const CANCEL_SEND_BOUND: Duration = Duration::from_millis(50);

/// A message-oriented, connected socket: one frame per message, with the sender's kernel-attached credentials.
pub trait Transport {
    /// Sends one message.
    fn send_msg(&self, msg: &[u8]) -> io::Result<()>;
    /// Receives one message into `buf` with the sender's credentials; `Ok((0, _))` is end of file.
    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)>;
    /// Bounds the next receive (`None`: block).
    fn set_recv_timeout(&self, d: Option<Duration>) -> io::Result<()>;
    /// Bounds the next send (`None`: block). A send that cannot complete in time fails with `WouldBlock` or
    /// `TimedOut`. The default does nothing, for in-memory transports whose sends never block.
    fn set_send_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        let _ = d;
        Ok(())
    }
    /// Makes the kernel attach the sender's credentials to every received message (`SO_PASSCRED`).
    fn enable_passcred(&self) -> io::Result<()>;
}

impl Transport for UnixDatagram {
    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let n = self.send(msg)?;
        if n == msg.len() {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::WriteZero, "partial message"))
        }
    }

    fn recv_msg(&self, buf: &mut [u8]) -> io::Result<(usize, Option<PeerCreds>)> {
        recv_with_creds(self, buf)
    }

    fn set_recv_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }

    fn set_send_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(d)
    }

    fn enable_passcred(&self) -> io::Result<()> {
        enable_passcred(self)
    }
}

/// Why a session could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartFailure {
    /// No `HELLO` within the deadline.
    HelloTimeout,
    /// The socket failed or closed.
    Io(io::ErrorKind),
    /// The worker broke a §3.12.2 rule.
    Protocol(&'static str),
    /// `HELLO` was refused (§3.12.3).
    Refused(HelloRefusal),
    /// The binding's settings are outside the broker's bounds (WP-D2-02 slice 4): refused before `LAUNCH`, so nothing
    /// was sent.
    Config(ConfigRefusal),
}

impl StartFailure {
    /// The EXT code; the supervisor kills the worker in every case.
    pub fn ext_error(&self) -> ExtError {
        match self {
            StartFailure::Refused(r) => r.ext_error(),
            StartFailure::Config(_) => ExtError::BindingInvalid,
            _ => ExtError::WorkerCrashed,
        }
    }
}

/// A live broker session with one worker.
pub struct BrokerSession<T: Transport> {
    t: T,
    agreed: Agreed,
    max_body: u32,
    buf: Vec<u8>,
    next_stream: u64,
    closed: bool,
    peer: ExpectedPeer,
    /// Where each exchange's host-call allowlist comes from (SEAM-16 §3.12.4); the default is the empty allowlist: every
    /// call is denied.
    host_policy: HostPolicy,
    /// Counts this session's denied host calls; the third ends the session.
    gate: CallGate,
    /// The last even (worker) stream a `HOST_CALL` opened.
    last_worker_stream: u64,
    /// `log` calls in the invocation in flight.
    host_logs: u32,
    /// `state_get` and `state_compare_exchange` calls in the invocation in flight (WP-D2-02 slice 5).
    state_calls: u32,
    /// The state of the binding this session serves (WP-D2-02 slice 5); `None`: the state methods answer
    /// `EXT_UNSUPPORTED`.
    state: Option<Box<dyn StateStore>>,
    /// (S3.8) The context of the request the invocation in flight gates (SEAM-16 §3.11): its one key is the
    /// invocation's correlation, and it answers that key whether or not `state` is set.
    request: Option<RequestState>,
    /// The codes the package declares in its manifest `errors[]` (WP-D2-02 slice 6); empty by default, so every code a
    /// `Deny` carries is reported undeclared.
    declared_codes: Vec<String>,
    /// The binding's approved metric set and identity (WP-D2-02 slice 7); `None`: `emit_metric` answers
    /// `EXT_UNSUPPORTED`.
    metrics: Option<DeclaredMetrics>,
    /// `emit_metric` calls in the invocation in flight.
    metric_calls: u32,
    /// The session's (one binding's) rate bound on emitted metric events, and the counts the next event carries.
    metric_rate: MetricRate,
    /// This session's handle table (SEAM-16 §3.14.3; S3.2: the Source handle `describe` takes).
    handles: HandleTable,
    /// This session's tag in every `HandleRef` it issues: unique per session in this process, so a handle of another
    /// session never resolves here.
    session_tag: u64,
    /// Exchanges started so far; the current one is the handle table's invocation number.
    exchanges: u64,
    /// `describe` calls in the invocation in flight (S3.2).
    describe_calls: u32,
    /// Where `read_range` reads object bytes (S3.2); `None`: it answers `EXT_UNSUPPORTED`.
    source_bytes: Option<Box<dyn SourceBytes>>,
    /// `read_range` calls in the invocation in flight.
    read_calls: u32,
    /// The bytes the invocation in flight has read of its object: the only offset its next `read_range` may name.
    read_offset: u64,
    /// S3.2 output methods: the invocation in flight's derived output; reset (an open one dropped) when it ends.
    output: OutputSlot,
    /// (S4.24 slice 1) The catalog snapshot of the invocation in flight.
    snapshot: SnapshotSlot,
    /// The deadline of the invocation in flight, which bounds every send of it (`None`: between invocations). A worker
    /// that stops reading fills its socket; the broker's send then fails at this deadline instead of blocking.
    send_until: Option<Instant>,
    /// The binding's broker egress (S4.23 slice 2 piece A); `None`: `egress_request` answers `EXT_UNSUPPORTED`.
    egress: Option<Box<dyn Egress>>,
    /// `egress_request` calls in the invocation in flight.
    egress_calls: u32,
    /// (S4.23 piece C) Whether an `egress_request` of the invocation in flight got anything but a 2xx answer.
    egress_undelivered: bool,
    /// Whether the binding's store failed a `state_get` or `state_compare_exchange` of the invocation in flight on the
    /// host side ([`state_fault`]).
    state_fault: bool,
    /// (S4.25 task 2) Whether the host deferred a `propose_mutation` of the invocation in flight (a recheck it could not
    /// evaluate then): the delivery is answered undelivered, so it is retried.
    mutation_deferred: bool,
    /// (WP-D2-04 task 7) What the broker observed of the last invocation: the output it staged and the egress bodies it
    /// sent (SEAM-16 §3.25, INV-EXT-61); reset when an exchange starts.
    usage: InvocationUsage,
}

/// The next session's `HandleRef` tag (never 0).
static SESSION_TAGS: AtomicU64 = AtomicU64::new(1);

/// Where an exchange's host-call allowlist comes from.
#[derive(Clone, Debug)]
enum HostPolicy {
    /// The same allowlist for every exchange, whatever its hook (`set_host_policy`).
    Fixed(Allowlist),
    /// The capabilities of the binding generation this session serves, before the hook mask
    /// (`set_host_capabilities`); each exchange masks them for its own hook.
    PerHook(CapabilitySet),
}

impl HostPolicy {
    /// The allowlist of one exchange of `hook`; `job` when the exchange delivers a job (S3.4: only then may it call
    /// `checkpoint` and `heartbeat`).
    fn for_hook(&self, hook: HookId, job: bool) -> Allowlist {
        match self {
            HostPolicy::Fixed(a) => a.clone(),
            // SEAM-16 INV-EXT-14: the allowlist is per (binding generation, hook): the binding generation's
            // capabilities, intersected with this hook's mask (INV-EXT-32: a metadata hook gets no body capability)
            HostPolicy::PerHook(caps) => Allowlist::compute(&hook.descriptor().mask(caps), job),
        }
    }
}

/// What one exchange invokes.
#[derive(Clone, Copy, Debug)]
enum Invoked {
    /// A hook: its handler may make host calls, checked against the hook's allowlist.
    Hook(HookId),
    /// A configuration callback (`hooks::callbacks`): it gets no host handle, so it may make no host call (SEAM-16
    /// INV-EXT-47).
    Callback(u16),
}

impl Invoked {
    /// The code `INVOKE` carries in `InvocationContext.hook`.
    fn code(self) -> u16 {
        match self {
            Invoked::Hook(hook) => hook.code(),
            Invoked::Callback(code) => code,
        }
    }
}

/// What a host call may know of the invocation in flight.
struct InFlight {
    hook: HookId,
    invocation_id: Vec<u8>,
    binding_set_generation: u64,
    /// The methods this invocation's host calls may use, computed when it started.
    allow: Allowlist,
    /// The handle table's number for this invocation.
    invocation: u64,
    /// S3.2: the Source handle issued for the object this hook is invoked on, and that object's metadata: the only
    /// object `describe` can answer for.
    source: Option<(Handle, proto::PermittedMetadata)>,
    /// S3.4: the Job handle issued for the job this invocation delivers (`notify_job`): the only handle `heartbeat` and
    /// `checkpoint` act for.
    job: Option<Handle>,
    /// S3.2 output methods: the key of the object an `object.committed` invocation is invoked on (kernel input, never
    /// the worker's), which a derived output may never replace (`DerivedOutput::check`); empty for any other hook.
    source_key: Vec<u8>,
}

/// (S4.24 slice 1) The catalog snapshot of the invocation in flight: at most one open at a time.
enum SnapshotSlot {
    /// None is open.
    Idle,
    /// Open: its handle, when its lease ends, the last key a page answered (the cursor, never the worker's) and
    /// whether the snapshot is exhausted.
    Open {
        token: [u8; OUTPUT_HANDLE_LEN],
        expires: Instant,
        after: Option<Vec<u8>>,
        done: bool,
    },
}

/// The derived output of the invocation in flight (S3.2 output methods).
///
/// [DESIGN] SEAM-16 owner's ruling Q5 (16 November 2026): §3.12.4 allows "≤ max_fanout open outputs per invocation",
/// with max_fanout clamped to 16. Slice 1 holds at most min(max_fanout, 1) = 1: the binding's `max_fanout` does not
/// reach the broker (the dev worker's binding is a stand-in), and the storage feed publishes one output per job (one
/// `DerivedOutput` answer, one output generation recorded on the job row), so a second distinct output could never be
/// published. A second, distinct `begin_output` is refused with the existing `EXT_WORKER_RESOURCE_EXCEEDED`; a
/// repeated one with the same worker key and terms answers the same handle (ruling Q2).
enum OutputSlot {
    /// No output was opened in this invocation.
    Idle,
    /// `begin_output` opened this output; `write_output` appends to it.
    Open(OpenOutput),
    /// The invocation's one output was opened and then finished (staged or refused): no other may be opened; a
    /// repeated `begin_output` naming it answers its (closed) handle.
    Used(OutputTerms),
}

/// What one `begin_output` named, and the handle it was answered: a repeat with the same worker key and terms is the
/// same output.
#[derive(Clone, PartialEq, Eq)]
struct OutputTerms {
    /// The handle the worker names it by: random, compared in constant time.
    token: [u8; OUTPUT_HANDLE_LEN],
    /// The worker's 32-byte idempotency key: dedupes a repeated begin in this invocation only, never the published
    /// output's key (SEAM-16 owner's ruling Q2: that one stays kernel-derived, the job's per-event key).
    idempotency_key: [u8; 32],
    /// The destination grant the host named and the port checked at begin; rechecked at finish (ruling Q1).
    grant: [u8; 16],
    key: Vec<u8>,
    content_type: Vec<u8>,
}

impl OutputTerms {
    /// Whether a `begin_output` naming these is a repeat of this one (the handle aside).
    fn repeats(
        &self,
        idempotency_key: &[u8],
        grant: &[u8],
        key: &[u8],
        content_type: &[u8],
    ) -> bool {
        self.idempotency_key.as_slice() == idempotency_key
            && self.grant.as_slice() == grant
            && self.key == key
            && self.content_type == content_type
    }
}

/// An output `begin_output` opened.
struct OpenOutput {
    terms: OutputTerms,
    /// The most bytes it may have: min(the port's bound, `MAX_OUTPUT_BODY`) (ruling Q4).
    bound: usize,
    body: Vec<u8>,
}

/// How a host call that passed the stream and invocation checks is answered.
enum Answer {
    /// `HOST_RESULT` with this outcome: `Ok` is its value, `Err` its status.
    Reply(Result<Vec<u8>, ExtError>),
    /// `read_range`'s answer: `Ok` is its value, then these bytes as `DATA` on the call's stream; `Err` its status alone.
    ReplyData(Result<(Vec<u8>, Vec<u8>), ExtError>),
    /// `HOST_RESULT` with this status, then the session ends (the third denial).
    Terminate(ExtError),
}

/// Host method 0x0001 `read_range` (SEAM-16 §3.12.4; S3.2).
const METHOD_READ_RANGE: u16 = 0x0001;
/// The most bytes `read_range`'s args may have, checked before they are read.
const READ_MAX_ARGS: usize = 64;
/// The most bytes one `read_range` may ask for (§3.12.4: `len ≤ max_data_frame`, 1 MiB).
pub const READ_MAX_LEN: u32 = HARD_MAX_BODY;
/// The most `read_range` calls served per invocation.
pub const READ_CALLS_PER_INVOCATION: u32 = 4096;
/// Host method 0x0002 `describe` (SEAM-16 §3.12.4; S3.2).
const METHOD_DESCRIBE: u16 = 0x0002;
/// The most bytes `describe`'s args may have, checked before they are read (a 17-byte `HandleRef` and its tag).
const DESCRIBE_MAX_ARGS: usize = 64;
/// The most bytes `describe`'s value may have (§3.12.4: ≤ 8 KiB).
pub const DESCRIBE_MAX_VALUE: usize = 8 * 1024;
/// The most `describe` calls served per invocation.
pub const DESCRIBE_CALLS_PER_INVOCATION: u32 = 64;
/// Handle-table slots per session: one invocation is in flight at a time, and it holds at most one Source handle.
const HANDLE_SLOTS: usize = 16;
/// Host method 0x000B `log` (SEAM-16 §3.12.4).
const METHOD_LOG: u16 = 0x000B;
/// Host method 0x0006 `state_get` (SEAM-16 §3.12.4).
const METHOD_STATE_GET: u16 = 0x0006;
/// Host method 0x0007 `state_compare_exchange` (SEAM-16 §3.12.4).
const METHOD_STATE_CAS: u16 = 0x0007;
/// Host method 0x000A `emit_metric` (SEAM-16 §3.12.4; WP-D2-02 slice 7).
const METHOD_EMIT_METRIC: u16 = 0x000A;
/// Host method 0x0008 `checkpoint` (SEAM-16 §3.12.4, job context; S3.4).
const METHOD_CHECKPOINT: u16 = 0x0008;
/// Host method 0x0009 `heartbeat` (SEAM-16 §3.12.4, job context; S3.4).
const METHOD_HEARTBEAT: u16 = 0x0009;
/// Host method 0x0011 `egress_request` (SEAM-16 §3.12.4, §3.24; S4.23 slice 2 piece A).
const METHOD_EGRESS: u16 = 0x0011;
/// Host method 0x0010 `catalog_snapshot` (SEAM-16 §3.12.4, `catalog.snapshot`, job context; S4.24 slice 1).
const METHOD_CATALOG: u16 = 0x0010;
/// Host method 0x000E `propose_mutation` (SEAM-16 §3.12.4, `mutation.propose:<kind>`, job context; S4.25 task 2).
const METHOD_PROPOSE: u16 = 0x000E;
/// `propose_mutation`'s one implemented kind, delete (capability `mutation.propose:delete`).
const PROPOSE_DELETE: u32 = 2;
/// The most bytes `propose_mutation`'s args may have, checked before they are read: `catalog_snapshot`'s bound plus a
/// key of [`job::MAX_PROPOSAL_KEY`] bytes and its tag and length.
const PROPOSE_MAX_ARGS: usize = CATALOG_MAX_ARGS + job::MAX_PROPOSAL_KEY;
/// The most bytes `catalog_snapshot`'s args may have, checked before they are read: a `HandleRef`, a 16-byte snapshot
/// handle, the op, the limit and their tags and lengths, with room to spare.
const CATALOG_MAX_ARGS: usize = 128;
/// `catalog_snapshot`'s ops.
const CATALOG_OPEN: u32 = 1;
const CATALOG_SCAN: u32 = 2;
const CATALOG_CLOSE: u32 = 3;
/// The most bytes of rows one catalog page carries ([`job::CatalogRow::size`]), and what a page's value may take
/// beyond its rows: the `HOST_RESULT` around it must fit the worker's `max_control_body` (SEAM-03 owner's condition C5:
/// a byte budget per page).
const CATALOG_PAGE_BYTES: usize = 32 * 1024;
const CATALOG_VALUE_OVERHEAD: usize = 512;
/// The longest a catalog snapshot is read from its open: SEAM-03's `MAX_SNAPSHOT_HOLD` (300 s), whatever the host
/// answers (the host also bounds it by the job's lease).
pub const CATALOG_MAX_HOLD: Duration = Duration::from_secs(300);
/// The most bytes `heartbeat`'s args may have, checked before they are read (a 17-byte `HandleRef` and its tag).
const HEARTBEAT_MAX_ARGS: usize = 64;
/// Host method 0x0003 `begin_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
const METHOD_BEGIN_OUTPUT: u16 = 0x0003;
/// Host method 0x0004 `write_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
const METHOD_WRITE_OUTPUT: u16 = 0x0004;
/// Host method 0x0005 `finish_output` (SEAM-16 §3.12.4, `derived.create`; S3.2 output methods).
const METHOD_FINISH_OUTPUT: u16 = 0x0005;
/// The most bytes `begin_output`'s args may have, checked before they are read: a `HandleRef`, a grant, a key of at
/// most 1,024 bytes, a content type of at most 256 bytes and their tags and lengths, with room to spare.
const BEGIN_OUTPUT_MAX_ARGS: usize = 2048;
/// The most bytes `finish_output`'s args may have, checked before they are read: a 16-byte handle, a 32-byte digest
/// and their tags and lengths, with room to spare.
const FINISH_OUTPUT_MAX_ARGS: usize = 128;
/// The length of an output handle: 16 random bytes.
const OUTPUT_HANDLE_LEN: usize = 16;
/// The most bytes `checkpoint`'s args may have, checked before they are read: the progress and 64 bytes for the handle
/// and the fields' tags and lengths.
const CHECKPOINT_MAX_ARGS: usize = job::MAX_CHECKPOINT + 64;
/// The most bytes a state call's `args` may have, checked before they are read: a key, a value and 64 bytes for the
/// fields' own tags, lengths and version. (Under the 64 KiB `max_control_body` the frame bound is the tighter one.)
const STATE_MAX_ARGS: usize = state::MAX_STATE_KEY + state::MAX_STATE_VALUE + 64;
/// The length of a correlation (a SEAM-20 `ReconcileRef` ID).
pub const CORRELATION_LEN: usize = 16;
/// The most an encoded `LogRecord` may be (§3.12.4: record ≤ 4 KiB).
const LOG_MAX_RECORD: usize = 4096;
/// The most bytes a log message may have.
const LOG_MAX_MESSAGE: usize = 1024;
/// The most fields a log record may carry.
const LOG_MAX_FIELDS: usize = 16;
/// The longest field key.
const LOG_MAX_KEY: usize = 32;
/// The most bytes a field value may have.
const LOG_MAX_VALUE: usize = 256;
/// The most `log` calls served per invocation (§3.12.4 "rate-limited").
pub const LOG_CALLS_PER_INVOCATION: u32 = 32;

enum Recv {
    /// The header and the message's length; the body is `buf[HEADER_LEN..len]`, read in place (INV-EXT-76).
    Frame(FrameHeader, usize),
    Timeout,
    Eof,
}

impl<T: Transport> BrokerSession<T> {
    /// Sends `LAUNCH`, reads `HELLO` within `hello_deadline`, negotiates and sends `HELLO_ACK`. Every worker
    /// message, `HELLO` first, must carry the kernel-attached credentials of `peer`: the pid `clone3` returned
    /// and the slot uid (SEAM-16 §3.12.1 check 2). There is no unchecked path. A test with an in-process worker
    /// builds the `ExpectedPeer` from its own pid and uid; the library offers no such constructor (SEAM-16 0.23).
    pub fn start(
        t: T,
        offer: &BrokerOffer,
        hello_deadline: Duration,
        peer: &ExpectedPeer,
    ) -> Result<BrokerSession<T>, StartFailure> {
        // WP-D2-02 slice 4 (the SEAM-16 owner's ruling, 10 November 2026): settings over 32 KiB, not UTF-8 or not an
        // object do not start the session, and are never truncated; checked before any frame is sent
        offer.config.check().map_err(StartFailure::Config)?;
        t.enable_passcred()
            .map_err(|e| StartFailure::Io(e.kind()))?;
        let mut s = BrokerSession {
            t,
            agreed: Agreed {
                rpc_version: 0,
                features: 0,
            },
            max_body: DEFAULT_MAX_CONTROL_BODY,
            buf: vec![0u8; HEADER_LEN + DEFAULT_MAX_CONTROL_BODY as usize + 1],
            next_stream: 1,
            closed: false,
            peer: *peer,
            host_policy: HostPolicy::Fixed(Allowlist::default()),
            gate: CallGate::default(),
            last_worker_stream: 0,
            host_logs: 0,
            state_calls: 0,
            state: None,
            request: None,
            declared_codes: Vec::new(),
            metrics: None,
            metric_calls: 0,
            metric_rate: MetricRate::default(),
            handles: HandleTable::new(HANDLE_SLOTS),
            session_tag: SESSION_TAGS.fetch_add(1, Ordering::Relaxed),
            exchanges: 0,
            describe_calls: 0,
            source_bytes: None,
            read_calls: 0,
            read_offset: 0,
            output: OutputSlot::Idle,
            snapshot: SnapshotSlot::Idle,
            send_until: None,
            egress: None,
            egress_calls: 0,
            egress_undelivered: false,
            state_fault: false,
            mutation_deferred: false,
            usage: InvocationUsage::default(),
        };
        let launch = proto::Launch {
            spawn_nonce: offer.spawn_nonce.to_vec(),
            release_digest: offer.launched_digest.to_vec(),
            extensions: Default::default(),
        };
        s.send(FrameType::Launch, 0, &launch.encode_to_vec())
            .map_err(StartFailure::Io)?;
        let (h, n) = match s.recv_until(Instant::now() + hello_deadline) {
            Ok(Recv::Frame(h, n)) => (h, n),
            Ok(Recv::Timeout) => return Err(StartFailure::HelloTimeout),
            Ok(Recv::Eof) => return Err(StartFailure::Io(io::ErrorKind::UnexpectedEof)),
            Err(SessionFault::Io(k)) => return Err(StartFailure::Io(k)),
            Err(SessionFault::Protocol(why)) => return Err(StartFailure::Protocol(why)),
            Err(SessionFault::Peer) => {
                return Err(StartFailure::Refused(HelloRefusal::PeerMismatch));
            }
        };
        if h.frame_type != FrameType::Hello {
            return Err(StartFailure::Protocol(
                s.violation("first worker frame is not HELLO"),
            ));
        }
        // SEAM-16 INV-EXT-76: HELLO is read in place, and its extensions are counted against the cap, not decoded
        let w = match recv::read_hello(s.body(n)) {
            Ok(v) if !v.unknown_critical => hello_offer(&v).map_err(StartFailure::Refused),
            Err(ReadError::TooManyExtensions) => {
                return Err(StartFailure::Protocol(s.violation("too many extensions")));
            }
            Ok(_) | Err(ReadError::Malformed) => {
                return Err(StartFailure::Protocol(s.violation("undecodable HELLO")));
            }
        };
        let agreed = match w.and_then(|w| negotiate(&w, offer).map_err(StartFailure::Refused)) {
            Ok(a) => a,
            Err(e) => {
                let status = e.ext_error().code_name().to_owned();
                s.session_error(&status, "HELLO refused");
                return Err(e);
            }
        };
        s.agreed = agreed;
        let ack = proto::HelloAck {
            rpc_version: u32::from(agreed.rpc_version),
            features: agreed.features,
            limits: Some(proto::SessionLimits {
                max_control_body: DEFAULT_MAX_CONTROL_BODY,
                max_data_frame: HARD_MAX_BODY,
                max_inflight_invocations: 1,
                max_inflight_host_calls: 16,
            }),
            worker_instance: Vec::new(),
            allowlist_digest: Vec::new(),
            // SEAM-16 INV-EXT-29: the worker serves this one binding generation, so its settings travel once, here
            config: Some(proto::BindingConfig {
                settings_json: offer.config.settings_json.clone(),
                config_digest: offer.config.digest().to_vec(),
                extensions: Default::default(),
            }),
            extensions: Default::default(),
        };
        s.send(FrameType::HelloAck, 0, &ack.encode_to_vec())
            .map_err(StartFailure::Io)?;
        Ok(s)
    }

    /// The negotiated parameters.
    pub fn agreed(&self) -> Agreed {
        self.agreed
    }

    /// Whether the session is closed (after a timeout, a violation or a crash).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// (WP-D2-04 task 7) What the broker observed of the last invocation, however it ended: the bytes of the derived
    /// output it staged and the body bytes it sent through the binding's egress (SEAM-16 §3.25). Never a figure the
    /// worker reported (INV-EXT-61).
    pub fn last_usage(&self) -> InvocationUsage {
        self.usage
    }

    /// Sets one fixed allowlist that every later exchange uses, whatever hook it invokes (`Allowlist::compute`, SEAM-16
    /// §3.12.4). The allowlist is per `(binding generation, hook)`, so a caller that invokes more than one hook must set
    /// the right one before each exchange, or use [`Self::set_host_capabilities`], which computes it per exchange.
    /// Until a policy is set the allowlist is empty and every host call is answered `EXT_CAPABILITY_DENIED`. Replaces
    /// any earlier policy or capabilities; the session's denial count is not reset.
    pub fn set_host_policy(&mut self, allow: Allowlist) {
        self.host_policy = HostPolicy::Fixed(allow);
    }

    /// Sets the capabilities of the binding generation this session serves: SEAM-16 §3.14.2's intersection of
    /// manifest, platform, tenant ceiling, namespace policy and binding, before the hook mask (a session serves one
    /// binding generation, INV-EXT-29). Each later `invoke` and `notify` computes its own allowlist from them for the
    /// hook it invokes, so a capability the hook's mask removes is never callable from that hook. Replaces any earlier
    /// policy; the session's denial count is not reset.
    pub fn set_host_capabilities(&mut self, caps: CapabilitySet) {
        self.host_policy = HostPolicy::PerHook(caps);
    }

    /// Sets the state of the binding this session serves (WP-D2-02 slice 5), which `state_get` and
    /// `state_compare_exchange` read and write. The session holds the store of exactly one binding, so a worker can reach
    /// no other binding's keys. Without a store the state methods answer `EXT_UNSUPPORTED`, never a fake success; the
    /// capability `state.private` is checked first either way.
    pub fn set_state_store(&mut self, store: Box<dyn StateStore>) {
        self.state = Some(store);
    }

    /// (S3.8 correlated state) Sets, or with `None` clears, the context of the request the next invocations gate
    /// (SEAM-16 §3.11): `state_get` and `state_compare_exchange` on its correlation key reach it, every other key the
    /// binding's store. The caller sends the same correlation in the invocation context. The capability
    /// `state.private` is checked first either way.
    pub fn set_request_state(&mut self, request: Option<RequestState>) {
        self.request = request;
    }

    /// Sets where `read_range` (S3.2) reads object bytes: the host's view of the objects it grants Source handles for.
    /// It is asked only for the object the invocation's own handle names, within its length. Without it `read_range`
    /// answers `EXT_UNSUPPORTED`, never a fake read; the capability `source.read` and the handle are checked first.
    pub fn set_source_bytes(&mut self, source: Box<dyn SourceBytes>) {
        self.source_bytes = Some(source);
    }

    /// Sets the codes the worker's package declares in its manifest `errors[]` (SEAM-16 §3.4.2, checked by V12 when the
    /// package was verified; WP-D2-02 slice 6). A `Deny` with one of them carries it as `DenyCode::Declared`; any other
    /// code, and every code while none is set, is `DenyCode::Undeclared` (SEAM-20 INV-ERR-46). The decision stays
    /// `Deny` either way.
    pub fn set_declared_codes(&mut self, codes: Vec<String>) {
        self.declared_codes = codes;
    }

    /// Sets the approved metric set of the binding this session serves, with its typed `BindingId` (WP-D2-02 slice 7):
    /// the package's manifest `extension.metrics[]`, checked by V10 when the package was verified. `emit_metric`
    /// (0x000A) emits only names in it, under that binding. Without a set, or with an empty one, the method answers
    /// `EXT_UNSUPPORTED`, never a fake success; the capability `metric.emit` is checked first either way.
    pub fn set_metrics(&mut self, metrics: DeclaredMetrics) {
        self.metrics = (!metrics.is_empty()).then_some(metrics);
    }

    /// Sets the broker egress of the binding this session serves (S4.23 slice 2 piece A): what `egress_request`
    /// (0x0011) sends through. The egress knows the binding and its namespace, so the worker names only a destination.
    /// Without one the method answers `EXT_UNSUPPORTED`, never a fake delivery; the capability `egress:<profile>` is
    /// checked first either way.
    pub fn set_egress(&mut self, egress: Box<dyn Egress>) {
        self.egress = Some(egress);
    }

    /// Runs one metadata gate with `deadline`. `Err` is a gate failure handled by the subscription's failure
    /// policy (fail closed): `EXT_HOOK_TIMEOUT`, `EXT_HOOK_ERROR` or `EXT_WORKER_CRASHED`.
    pub fn invoke(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::MetadataInput,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let input = proto::hook_input::Input::Metadata(input);
        self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            None,
            None,
            deadline,
            |r, _, declared| gate_outcome(r, declared),
        )
    }

    /// Runs the worker's `config.options` callback on `query` (WP-D2-02 task 3; SEAM-16 §3.22.5, SEAM-17 §3.16.7),
    /// bound to the release the worker was launched from, within `deadline` cut to the 2 s callback wall time. `Ok` is a
    /// page within the bounds and the query's `page_size`; every other answer is an error the caller reports as an
    /// unavailable resolver (`EXT_HOOK_ERROR` for an author error, a non-page answer or a page out of bounds;
    /// `EXT_HOOK_TIMEOUT`; `EXT_WORKER_CRASHED`), never as an empty page.
    pub fn config_options(
        &mut self,
        context: proto::InvocationContext,
        query: &callback::OptionsQuery,
        release_digest: [u8; 32],
        deadline: Duration,
    ) -> Result<callback::OptionsPage, ExtError> {
        // SEAM-16 INV-EXT-47: the callback receives the broker's query alone; no host handle travels with it
        let input = proto::hook_input::Input::ConfigCallback(query.to_wire(release_digest));
        let page_size = query.page_size();
        self.exchange(
            Invoked::Callback(callbacks::CONFIG_OPTIONS),
            context,
            input,
            None,
            None,
            deadline.min(callback::CALLBACK_WALL_TIME),
            |r, body, _| callback::accept_page(r, body, page_size),
        )
    }

    /// Runs the worker's `config.validate` callback on `query` (WP-D2-02 task 3; SEAM-16 §3.22.5, SEAM-17 §3.16.6
    /// step 8 and §3.16.7), bound to the release the worker was launched from, within `deadline` cut to the 2 s callback
    /// wall time. `Ok` is a verdict the worker stated explicitly: valid with no finding, or invalid with findings within
    /// the bounds. Every other answer is an error the caller reports as an unavailable validator (`EXT_HOOK_ERROR` for an
    /// author error, a missing, unknown or contradictory verdict, an answer of another kind or a finding out of bounds;
    /// `EXT_HOOK_TIMEOUT`; `EXT_WORKER_CRASHED`), never as valid.
    pub fn config_validate(
        &mut self,
        context: proto::InvocationContext,
        query: &callback::ValidateQuery,
        release_digest: [u8; 32],
        deadline: Duration,
    ) -> Result<callback::ValidateVerdict, ExtError> {
        // SEAM-16 INV-EXT-47: the callback receives the broker's query alone; no host handle travels with it
        let input = proto::hook_input::Input::ConfigCallback(query.to_wire(release_digest));
        self.exchange(
            Invoked::Callback(callbacks::CONFIG_VALIDATE),
            context,
            input,
            None,
            None,
            deadline.min(callback::CALLBACK_WALL_TIME),
            |r, body, _| callback::accept_verdict(r, body),
        )
    }

    /// Runs one `object.pre-publish` gate on the candidate with `deadline` (WP-D2-02 slice 2). `Ok` is the worker's
    /// answer: a proposal (unchecked; the caller rechecks it, SEAM-16 INV-EXT-26), a DENY or an INDETERMINATE. A typed
    /// author error, any other decision, an Ack, an empty result or a proposal with more entries than the reader keeps
    /// is `HookError`, and a timeout or crash fails as for a gate: never a publish (INV-EXT-18).
    pub fn pre_publish(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::CandidateInput,
        deadline: Duration,
    ) -> Result<PrePublishOutcome, ExtError> {
        let input = proto::hook_input::Input::Candidate(input);
        self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            None,
            None,
            deadline,
            |r, _, declared| prepublish_outcome(r, declared),
        )
    }

    /// Runs one `put.inspect` gate on one window with `deadline` (WP-D2-03 task 3, M1 bounded inspection): `INVOKE`,
    /// then on its stream one `INVOKE_EVENT` carrying the window's place and `DATA` frames of at most the control-body
    /// bound carrying its bytes, `END_STREAM` on the last (SEAM-16 §3.12). The answer maps as a metadata gate's; a
    /// window whose length is not `window.len` is refused before anything is sent.
    pub fn inspect(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::InspectInput,
        window: proto::StreamWindow,
        bytes: &[u8],
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        if u32::try_from(bytes.len()).ok() != Some(window.len) {
            return Err(ExtError::HookError);
        }
        let input = proto::hook_input::Input::Inspect(input);
        self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            Some((window, bytes)),
            None,
            deadline,
            |r, _, declared| gate_outcome(r, declared),
        )
    }

    /// Runs one `multipart.part-ready` gate on one UploadPart with `deadline` (WP-D2-03 task 3; M1: no part bytes).
    /// The answer maps as a metadata gate's.
    pub fn part_ready(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::PartInput,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let input = proto::hook_input::Input::Part(input);
        self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            None,
            None,
            deadline,
            |r, _, declared| gate_outcome(r, declared),
        )
    }

    /// Delivers one `object.committed` event with `deadline` (WP-D1-07 task 5). `Ok` is the worker's `Ack`; a typed
    /// author error, a decision or an empty result is `EXT_HOOK_ERROR`, and a timeout or crash fails as for a gate.
    /// SEAM-16 INV-EXT-24: the caller delivers after the PUT is acknowledged, so no outcome here can alter it.
    /// (S4.23 piece C) A worker answer (its `Ack` or its own error) after an `egress_request` that got anything but a 2xx
    /// answer is `EXT_DEPENDENCY_UNAVAILABLE`: the event was not delivered, and the caller retries it. So is a worker
    /// answer after the binding's store failed one of its state calls on the host side ([`state_fault`]).
    pub fn notify(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::CommittedInput,
        deadline: Duration,
    ) -> Result<(), ExtError> {
        let input = proto::hook_input::Input::Committed(input);
        let r = self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            None,
            None,
            deadline,
            |r, _, declared| event_outcome(r, declared),
        );
        self.delivery_outcome(r)
    }

    /// (S4.23 piece C) `r`, an event delivery's answer, with what the invocation's host calls came to: an answer the
    /// worker gave (its `Ack` or its own error) after an `egress_request` that was not delivered, or after a state call
    /// the binding's store failed on the host side, is `EXT_DEPENDENCY_UNAVAILABLE`; every other failure (a timeout, a
    /// crash, a broken session) keeps its own code.
    fn delivery_outcome(&self, r: Result<(), ExtError>) -> Result<(), ExtError> {
        match r {
            Ok(()) | Err(ExtError::HookError) if self.egress_undelivered => {
                tracing::warn!(
                    "nvwk/1: a webhook of this delivery was not delivered; the delivery is answered undelivered"
                );
                Err(ExtError::DependencyUnavailable)
            }
            Ok(()) | Err(ExtError::HookError) if self.state_fault => {
                tracing::warn!(
                    "nvwk/1: the binding state failed a state call of this delivery; the delivery is answered undelivered"
                );
                Err(ExtError::DependencyUnavailable)
            }
            // S4.25 task 2: a deferred proposal is retried with its delivery; nothing was deleted
            Ok(()) | Err(ExtError::HookError) if self.mutation_deferred => {
                tracing::warn!(
                    "nvwk/1: the host deferred a delete proposal of this delivery; the delivery is answered undelivered"
                );
                Err(ExtError::DependencyUnavailable)
            }
            r => r,
        }
    }

    /// As [`Self::notify`], for an event delivered as a job under `lease` (S3.4, WP-D2-04 slice 1; SEAM-16 §3.18): the
    /// invocation gets one Job handle in `CommittedInput.job_handle`, and its allowlist the job-context methods
    /// 0x0009 `heartbeat` and 0x0008 `checkpoint` (with `set_host_capabilities`), which the broker answers through
    /// `lease` for that handle only. The handle dies with the invocation. A refusal the port answers
    /// (`EXT_LEASE_FENCED`) reaches the worker as the call's status; the outcome of the delivery itself is the worker's
    /// answer, as for [`Self::notify`] (an undelivered webhook and a state fault included). The host's coordinator still checks the lease
    /// on its own when it ends the job.
    pub fn notify_job(
        &mut self,
        hook: HookId,
        context: proto::InvocationContext,
        input: proto::CommittedInput,
        deadline: Duration,
        lease: &dyn JobLease,
    ) -> Result<(), ExtError> {
        let input = proto::hook_input::Input::Committed(input);
        let r = self.exchange(
            Invoked::Hook(hook),
            context,
            input,
            None,
            Some(lease),
            deadline,
            |r, _, declared| event_outcome(r, declared),
        );
        self.delivery_outcome(r)
    }

    /// One `INVOKE` of the hook or callback `invoked` on a new odd stream (followed by `window`'s `INVOKE_EVENT` and
    /// `DATA` frames, for an inspector) and its `INVOKE_RESULT`, mapped by `map` (which gets the read result, the body
    /// it was read from and the package's declared error codes). A hook's handler may make host calls meanwhile,
    /// served against the hook's allowlist; a configuration callback may make none (SEAM-16 INV-EXT-47).
    #[allow(clippy::too_many_arguments)]
    fn exchange<O>(
        &mut self,
        invoked: Invoked,
        context: proto::InvocationContext,
        input: proto::hook_input::Input,
        window: Option<(proto::StreamWindow, &[u8])>,
        lease: Option<&dyn JobLease>,
        deadline: Duration,
        map: impl FnOnce(&recv::InvokeResultView<'_>, &[u8], &[String]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        self.exchanges = self.exchanges.saturating_add(1);
        let invocation = self.exchanges;
        // S4.23 piece C: before any early return, so an earlier invocation's egress never marks this one
        self.egress_undelivered = false;
        // likewise for an earlier invocation's state fault and deferred proposal
        self.state_fault = false;
        self.mutation_deferred = false;
        // WP-D2-04 task 7: likewise, an earlier invocation's usage is never this one's
        self.usage = InvocationUsage::default();
        let r = self.exchange_in(
            invocation, invoked, context, input, window, lease, deadline, map,
        );
        self.send_until = None;
        // SEAM-16 INV-EXT-32: an invocation's handles are revoked when it ends, however it ends (§3.14.3)
        self.handles.end_invocation(invocation);
        // S3.2 output methods: an output still open when its invocation ends is dropped; nothing is staged
        self.output = OutputSlot::Idle;
        // S4.24 slice 1: a snapshot still open when its invocation ends is closed; its handle is never valid again
        if matches!(self.snapshot, SnapshotSlot::Open { .. })
            && let Some(l) = lease
        {
            l.catalog_close();
        }
        self.snapshot = SnapshotSlot::Idle;
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange_in<O>(
        &mut self,
        invocation: u64,
        invoked: Invoked,
        mut context: proto::InvocationContext,
        mut input: proto::hook_input::Input,
        window: Option<(proto::StreamWindow, &[u8])>,
        lease: Option<&dyn JobLease>,
        deadline: Duration,
        map: impl FnOnce(&recv::InvokeResultView<'_>, &[u8], &[String]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        if self.closed {
            return Err(ExtError::WorkerCrashed);
        }
        // WP-D2-02 slice 5: the correlation is a ReconcileRef ID or nothing; any other value is the caller's bug, so the
        // gate fails (closed), nothing is sent, and the session stays open
        if !correlation_ok(&context.correlation) {
            tracing::error!(
                correlation_len = context.correlation.len(),
                "nvwk/1: INVOKE refused before sending: the correlation is not empty or 16 non-zero bytes"
            );
            return Err(ExtError::HookError);
        }
        let stream = self.next_stream;
        self.next_stream = self.next_stream.saturating_add(2);
        context.hook = u32::from(invoked.code());
        context.deadline_ms = u32::try_from(deadline.as_millis()).unwrap_or(u32::MAX);
        // SEAM-16 INV-EXT-47: a configuration callback has no host handle, so it has nothing a host call could act for
        let mut inflight = match invoked {
            Invoked::Hook(hook) => Some(InFlight {
                hook,
                invocation_id: context.invocation_id.clone(),
                binding_set_generation: context.binding_set_generation,
                allow: self.host_policy.for_hook(hook, lease.is_some()),
                invocation,
                source: None,
                job: None,
                // S3.2 output methods: the committed object's key, from the kernel's input
                source_key: match &input {
                    proto::hook_input::Input::Committed(c) => c.key.as_bytes().to_vec(),
                    _ => Vec::new(),
                },
            }),
            Invoked::Callback(_) => None,
        };
        // S3.2: the Source handle of the object the hook is invoked on, only when the invocation may call `describe`;
        // a handle the caller put in the input is never forwarded
        if let Some(granted) = source_of(&mut input) {
            *granted.0 = Vec::new();
            if let Some(inv) = inflight
                .as_mut()
                .filter(|i| i.allow.allows(METHOD_DESCRIBE) || i.allow.allows(METHOD_READ_RANGE))
            {
                let now = Instant::now();
                let h = self
                    .handles
                    .issue(HandleKind::Source, invocation, now + deadline, now)?;
                *granted.0 = handles::handle_ref(h, self.session_tag).to_vec();
                inv.source = Some((h, granted.1));
            }
        }
        // S3.4: the Job handle of the job this delivery runs as, only with a lease; a handle the caller put in the input
        // is never forwarded
        if let proto::hook_input::Input::Committed(c) = &mut input {
            c.job_handle = Vec::new();
            // S3.9: the grant the job's output must name comes from the lease only (the worker never picks it)
            c.output_grant = Vec::new();
            if let (Some(inv), Some(lease)) = (inflight.as_mut(), lease) {
                let now = Instant::now();
                let h = self
                    .handles
                    .issue(HandleKind::Job, invocation, now + deadline, now)?;
                c.job_handle = handles::handle_ref(h, self.session_tag).to_vec();
                inv.job = Some(h);
                if let Some(g) = lease.output_grant() {
                    c.output_grant = g.to_vec();
                }
            }
        }
        self.host_logs = 0;
        self.state_calls = 0;
        self.metric_calls = 0;
        self.describe_calls = 0;
        self.read_calls = 0;
        self.read_offset = 0;
        self.output = OutputSlot::Idle;
        self.snapshot = SnapshotSlot::Idle;
        self.egress_calls = 0;
        let inv = proto::Invoke {
            context: Some(context),
            input: Some(proto::HookInput { input: Some(input) }),
            extensions: Default::default(),
        };
        // the invocation's deadline bounds its sends as well as its receives: an untrusted worker that stops reading
        // never holds this thread past it
        let until = Instant::now() + deadline;
        self.send_until = Some(until);
        let sent = self
            .send(FrameType::Invoke, stream, &inv.encode_to_vec())
            .and_then(|()| match window {
                Some((w, bytes)) => self.send_window(stream, &w, bytes),
                None => Ok(()),
            });
        if let Err(e) = sent {
            return Err(self.send_failed(e));
        }
        loop {
            let (h, n) = match self.recv_until(until) {
                Ok(Recv::Frame(h, n)) => (h, n),
                Ok(Recv::Timeout) => {
                    // SEAM-16 INV-EXT-18: a timeout never passes a gate; the worker is cancelled and replaced.
                    self.cancel(stream);
                    self.closed = true;
                    return Err(ExtError::HookTimeout);
                }
                Err(SessionFault::Peer) => {
                    self.closed = true;
                    return Err(ExtError::WorkerUnauthenticated);
                }
                Ok(Recv::Eof) | Err(_) => {
                    self.closed = true;
                    return Err(ExtError::WorkerCrashed);
                }
            };
            match h.frame_type {
                FrameType::InvokeResult if h.stream_id == stream => {
                    return self.outcome(n, map);
                }
                // A host call of the running handler; the invocation's deadline keeps running
                FrameType::HostCall => match &inflight {
                    Some(inv) => self.host_call(h, n, inv, lease)?,
                    // SEAM-16 INV-EXT-47: a configuration callback is side-effect free and holds no host handle; a
                    // HOST_CALL during one is a protocol violation, refused before its body is read, so nothing is
                    // served (no log, no binding state, no metric), and the session ends
                    None => {
                        tracing::warn!(
                            callback = invoked.code(),
                            stream = h.stream_id,
                            "nvwk/1: HOST_CALL during a configuration callback refused; the session ends"
                        );
                        self.violation("HOST_CALL during a configuration callback");
                        return Err(ExtError::WorkerCrashed);
                    }
                },
                FrameType::Pong | FrameType::Ping => {
                    // An unsolicited PONG (this session sends no PING yet) is harmless but must be well formed; a PING
                    // travels either way (§3.12.2) and is answered with its nonce while the result is awaited.
                    let nonce =
                        match read_checked(recv::read_ping(self.body(n)), |p| p.unknown_critical) {
                            Ok(p) => p.nonce,
                            Err(why) => {
                                self.violation(why);
                                return Err(ExtError::WorkerCrashed);
                            }
                        };
                    if h.frame_type == FrameType::Ping {
                        let pong = proto::Ping {
                            nonce,
                            extensions: Default::default(),
                        };
                        if self
                            .send(FrameType::Pong, 0, &pong.encode_to_vec())
                            .is_err()
                        {
                            self.closed = true;
                            return Err(ExtError::WorkerCrashed);
                        }
                    }
                }
                FrameType::SessionError => {
                    self.closed = true;
                    return Err(ExtError::WorkerCrashed);
                }
                _ => {
                    self.violation("unexpected worker frame during an invocation");
                    return Err(ExtError::WorkerCrashed);
                }
            }
        }
    }

    /// Ends the session with `GOAWAY`.
    pub fn goaway(&mut self, reason: &str) {
        let g = proto::GoAway {
            reason: reason.to_owned(),
            drain_ms: 0,
            extensions: Default::default(),
        };
        // The session ends either way; a closed socket already means the worker is gone.
        let _ = self.send(FrameType::GoAway, 0, &g.encode_to_vec());
        self.closed = true;
    }

    fn outcome<O>(
        &mut self,
        n: usize,
        map: impl FnOnce(&recv::InvokeResultView<'_>, &[u8], &[String]) -> Result<O, ExtError>,
    ) -> Result<O, ExtError> {
        let body = self.body(n);
        let read = read_checked(recv::read_invoke_result(body), |r| r.unknown_critical)
            .map(|r| map(&r, body, &self.declared_codes));
        match read {
            Ok(outcome) => outcome,
            Err(why) => {
                self.violation(why);
                Err(ExtError::WorkerCrashed)
            }
        }
    }

    /// Serves one `HOST_CALL` of the invocation in flight: stream and invocation checks, the allowlist, then the
    /// method. `Err` ends the invocation (the session is closed); a refused call is answered and the invocation goes
    /// on.
    fn host_call(
        &mut self,
        h: FrameHeader,
        n: usize,
        inv: &InFlight,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError> {
        // §3.12.2: HOST_CALL opens a new even (worker) stream that no earlier frame of the session used
        if !h.stream_id.is_multiple_of(2) || h.stream_id <= self.last_worker_stream {
            self.violation("HOST_CALL stream is not a new even stream");
            return Err(ExtError::WorkerCrashed);
        }
        self.last_worker_stream = h.stream_id;
        let checked = {
            // SEAM-16 INV-EXT-76: read in place; `args` stays a borrowed slice of the receive buffer
            let body = self.buf.get(HEADER_LEN..n).unwrap_or(&[]);
            match read_checked(recv::read_host_call(body), |c| c.unknown_critical) {
                Err(why) => Err(why),
                // SEAM-16 INV-EXT-15: a call acts only for the invocation the broker started, never one the worker names
                Ok(c) if c.invocation_id.is_empty() || c.invocation_id != inv.invocation_id => {
                    Err("HOST_CALL names no invocation in flight")
                }
                Ok(c) => match u16::try_from(c.method) {
                    Err(_) => Err("HOST_CALL method outside the u16 range"),
                    // SEAM-16 INV-EXT-14: only methods the effective capability set allows are dispatched; a targeted
                    // method's target (egress_request's profile) is read in place first, and args that do not give one
                    // check with none, which a targeted method never passes
                    Ok(m) => Ok(match self.gate.check(&inv.allow, m, target_of(m, c.args)) {
                        CallDecision::Allow if m == METHOD_EGRESS => host_egress(
                            c.args,
                            self.egress.as_deref(),
                            &mut self.egress_calls,
                            &mut self.gate,
                            self.send_until,
                            &mut self.egress_undelivered,
                            &mut self.usage.egress_bytes,
                        ),
                        // WP-D2-02 slice 7: a name outside the approved set is a denial the gate counts
                        CallDecision::Allow if m == METHOD_READ_RANGE => {
                            Answer::ReplyData(host_read_range(
                                c.args,
                                inv,
                                &self.handles,
                                self.session_tag,
                                &mut self.read_calls,
                                &mut self.read_offset,
                                (lease, self.source_bytes.as_deref()),
                                Instant::now(),
                            ))
                        }
                        CallDecision::Allow if m == METHOD_DESCRIBE => {
                            Answer::Reply(host_describe(
                                c.args,
                                inv,
                                &self.handles,
                                self.session_tag,
                                &mut self.describe_calls,
                                Instant::now(),
                            ))
                        }
                        CallDecision::Allow if m == METHOD_HEARTBEAT || m == METHOD_CHECKPOINT => {
                            Answer::Reply(host_job(
                                m,
                                c.args,
                                inv,
                                &self.handles,
                                self.session_tag,
                                lease,
                                Instant::now(),
                            ))
                        }
                        // S3.2 output methods: one derived output per job invocation, staged through its lease
                        CallDecision::Allow
                            if matches!(
                                m,
                                METHOD_BEGIN_OUTPUT | METHOD_WRITE_OUTPUT | METHOD_FINISH_OUTPUT
                            ) =>
                        {
                            Answer::Reply(host_output(
                                m,
                                c.args,
                                inv,
                                &self.handles,
                                self.session_tag,
                                lease,
                                &mut self.output,
                                self.max_body as usize,
                                Instant::now(),
                                &mut self.usage.output_bytes,
                            ))
                        }
                        // S4.24 slice 1: the job's catalog snapshot, through its lease
                        CallDecision::Allow if m == METHOD_CATALOG => Answer::Reply(host_catalog(
                            c.args,
                            inv,
                            &self.handles,
                            self.session_tag,
                            lease,
                            &mut self.snapshot,
                            self.max_body as usize,
                            Instant::now(),
                        )),
                        // S4.25 task 2: a job's delete proposal, through its lease, against its open snapshot; a
                        // deferral leaves the delivery undelivered, whatever the worker answers
                        CallDecision::Allow if m == METHOD_PROPOSE => {
                            let r = host_propose(
                                c.args,
                                inv,
                                &self.handles,
                                self.session_tag,
                                lease,
                                &self.snapshot,
                                Instant::now(),
                            );
                            if r == Err(ExtError::DependencyUnavailable) {
                                tracing::warn!(
                                    "nvwk/1: a delete proposal of this delivery was deferred by the host"
                                );
                                self.mutation_deferred = true;
                            }
                            Answer::Reply(r)
                        }
                        CallDecision::Allow if m == METHOD_EMIT_METRIC => host_emit_metric(
                            c.args,
                            self.metrics.as_ref(),
                            &mut self.metric_calls,
                            &mut self.metric_rate,
                            &mut self.gate,
                            Instant::now(),
                        ),
                        CallDecision::Allow => Answer::Reply(dispatch_host(
                            m,
                            c.args,
                            inv,
                            &mut self.host_logs,
                            &mut self.state_calls,
                            &mut self.state_fault,
                            Stores {
                                binding: self.state.as_deref(),
                                request: self.request.as_ref(),
                            },
                        )),
                        CallDecision::Deny(e) => {
                            // S4.23 piece C: an egress the allowlist refused sent nothing
                            if m == METHOD_EGRESS {
                                self.egress_undelivered = true;
                            }
                            Answer::Reply(Err(e))
                        }
                        CallDecision::Terminate(e) => Answer::Terminate(e),
                    }),
                },
            }
        };
        match checked {
            Err(why) => {
                self.violation(why);
                Err(ExtError::WorkerCrashed)
            }
            Ok(Answer::Reply(r)) => match self.host_result(h.stream_id, r) {
                Ok(()) => Ok(()),
                Err(e) => Err(self.send_failed(e)),
            },
            // S3.2 read_range: the value, then the bytes as DATA on the call's stream (a refusal sends no DATA)
            Ok(Answer::ReplyData(r)) => {
                let sent = match r {
                    Ok((value, bytes)) => self
                        .host_result(h.stream_id, Ok(value))
                        .and_then(|()| self.send_data(h.stream_id, &bytes)),
                    Err(e) => self.host_result(h.stream_id, Err(e)),
                };
                match sent {
                    Ok(()) => Ok(()),
                    Err(e) => Err(self.send_failed(e)),
                }
            }
            Ok(Answer::Terminate(e)) => {
                // §3.12.4: the third call outside the allowlist in one session terminates the worker; the gate
                // fails closed and the worker is replaced
                let _ = self.host_result(h.stream_id, Err(e));
                self.session_error(e.code_name(), "third host call outside the allowlist");
                Err(ExtError::WorkerCrashed)
            }
        }
    }

    /// Sends a call's `HOST_RESULT`: `Ok` is its value with status "", `Err` its status with no value. A body that
    /// would not fit the worker's `max_control_body` answers `EXT_WORKER_RESOURCE_EXCEEDED` instead, never a truncated
    /// value (only a `state_get` value can be that large, and reading changes nothing).
    fn host_result(
        &self,
        stream: u64,
        answer: Result<Vec<u8>, ExtError>,
    ) -> Result<(), io::ErrorKind> {
        let (status, value) = match answer {
            Ok(v) => (String::new(), v),
            Err(e) => (e.code_name().to_owned(), Vec::new()),
        };
        let mut r = proto::HostResult {
            status,
            value,
            extensions: Default::default(),
        };
        if r.encoded_len() > self.max_body as usize {
            r = proto::HostResult {
                status: ExtError::WorkerResourceExceeded.code_name().to_owned(),
                ..Default::default()
            };
        }
        self.send(FrameType::HostResult, stream, &r.encode_to_vec())
    }

    /// The body of a received message of length `n`, in the receive buffer.
    fn body(&self, n: usize) -> &[u8] {
        self.buf.get(HEADER_LEN..n).unwrap_or(&[])
    }

    fn cancel(&mut self, stream: u64) {
        let c = proto::Cancel {
            stream,
            reason: "deadline".to_owned(),
            grace_ms: 0,
            extensions: Default::default(),
        };
        // Best effort: the session closes after a timeout whether or not the worker hears it. CANCEL travels on
        // the stream it cancels (§3.12.2). It is sent past the invocation's deadline, so it has its own short bound.
        self.send_until = Some(Instant::now() + CANCEL_SEND_BOUND);
        let _ = self.send(FrameType::Cancel, stream, &c.encode_to_vec());
    }

    fn recv_until(&mut self, until: Instant) -> Result<Recv, SessionFault> {
        let now = Instant::now();
        if now >= until {
            return Ok(Recv::Timeout);
        }
        self.t
            .set_recv_timeout(Some((until - now).max(Duration::from_millis(1))))
            .map_err(|e| SessionFault::Io(e.kind()))?;
        let n = match self.t.recv_msg(&mut self.buf) {
            Ok((0, _)) => return Ok(Recv::Eof),
            // SEAM-16 INV-EXT-59: every message must come from the launched worker, by kernel-attached
            // credentials; a message from any other holder of the socket ends the session.
            Ok((_, creds)) if !self.peer.matches(creds) => {
                self.session_error("EXT_WORKER_UNAUTHENTICATED", "unexpected sender");
                return Err(SessionFault::Peer);
            }
            Ok((n, _)) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(Recv::Timeout);
            }
            Err(e) => return Err(SessionFault::Io(e.kind())),
        };
        let h = match decode_header(&self.buf[..n], self.max_body) {
            Ok(h) => h,
            // Rule (SEAM-16 §3.12.2, header fields as SEAM-08 §3.3 L197): a magic mismatch closes without reply; the
            // sender is not speaking `nvwk/1`, so it gets no SESSION_ERROR
            Err(FrameError::BadMagic) => {
                self.closed = true;
                return Err(SessionFault::Protocol("bad magic"));
            }
            Err(_) => {
                return Err(SessionFault::Protocol(
                    self.violation("invalid frame header"),
                ));
            }
        };
        // One frame per message (§3.12.2); the extra buffer byte exposes a message the socket truncated.
        if n != HEADER_LEN + h.body_len as usize {
            return Err(SessionFault::Protocol(
                self.violation("message length differs from 24 + body_len"),
            ));
        }
        if !worker_may_send(h.frame_type) {
            return Err(SessionFault::Protocol(
                self.violation("frame type the worker may not send"),
            ));
        }
        if is_session_frame(h.frame_type) != (h.stream_id == 0) {
            return Err(SessionFault::Protocol(
                self.violation("frame on the wrong stream"),
            ));
        }
        // SEAM-16 INV-EXT-76: the body stays in the receive buffer and is read in place, never copied
        Ok(Recv::Frame(h, n))
    }

    /// A `put.inspect` window on `stream`: its `INVOKE_EVENT`, then its bytes in `DATA` frames of at most the
    /// control-body bound the worker was granted, `END_STREAM` on the last (one empty frame for an empty window).
    fn send_window(
        &self,
        stream: u64,
        w: &proto::StreamWindow,
        bytes: &[u8],
    ) -> Result<(), io::ErrorKind> {
        self.send(FrameType::InvokeEvent, stream, &w.encode_to_vec())?;
        self.send_data(stream, bytes)
    }

    /// `bytes` as `DATA` frames on `stream`, each at most `max_control_body`, `END_STREAM` on the last (one empty frame
    /// for no bytes).
    fn send_data(&self, stream: u64, bytes: &[u8]) -> Result<(), io::ErrorKind> {
        let chunk = usize::try_from(self.max_body.max(1)).unwrap_or(usize::MAX);
        let mut parts = bytes.chunks(chunk).peekable();
        if parts.peek().is_none() {
            return self.send_flagged(FrameType::Data, END_STREAM, stream, &[]);
        }
        while let Some(part) = parts.next() {
            let flags = if parts.peek().is_none() {
                END_STREAM
            } else {
                0
            };
            self.send_flagged(FrameType::Data, flags, stream, part)?;
        }
        Ok(())
    }

    fn send(&self, t: FrameType, stream: u64, body: &[u8]) -> Result<(), io::ErrorKind> {
        self.send_flagged(t, 0, stream, body)
    }

    fn send_flagged(
        &self,
        t: FrameType,
        flags: u16,
        stream: u64,
        body: &[u8],
    ) -> Result<(), io::ErrorKind> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|l| *l <= HARD_MAX_BODY)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut msg = Vec::with_capacity(HEADER_LEN + body.len());
        msg.extend_from_slice(&encode_header(&FrameHeader {
            frame_type: t,
            flags,
            stream_id: stream,
            body_len,
        }));
        msg.extend_from_slice(body);
        // during an invocation each send gets what is left of its deadline (re-armed per frame, so a worker that drains
        // slowly cannot stretch a multi-frame send past it); between invocations sends are not bounded here
        if let Some(until) = self.send_until {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut);
            }
            self.t
                .set_send_timeout(Some(left.max(Duration::from_millis(1))))
                .map_err(|e| e.kind())?;
        }
        self.t.send_msg(&msg).map_err(|e| e.kind())
    }

    /// A send of the invocation in flight failed: the session ends. One that ran out of the invocation's deadline (the
    /// worker stopped reading) is `EXT_HOOK_TIMEOUT`, as a late answer is; any other failure is `EXT_WORKER_CRASHED`.
    /// Either way the gate fails closed and the worker is replaced (SEAM-16 INV-EXT-18).
    fn send_failed(&mut self, e: io::ErrorKind) -> ExtError {
        self.closed = true;
        if matches!(e, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
            tracing::warn!(
                "nvwk/1: a send to the worker ran out of the invocation's deadline (the worker stopped reading); the session ends"
            );
            ExtError::HookTimeout
        } else {
            ExtError::WorkerCrashed
        }
    }

    fn session_error(&mut self, status: &str, detail: &str) {
        let e = proto::SessionError {
            status: status.to_owned(),
            detail: detail.to_owned(),
            extensions: Default::default(),
        };
        // The session is ending; a failed send changes nothing.
        let _ = self.send(FrameType::SessionError, 0, &e.encode_to_vec());
        self.closed = true;
    }

    /// Answers a §3.12.2 violation with `SESSION_ERROR` and closes the session.
    fn violation(&mut self, why: &'static str) -> &'static str {
        self.session_error("protocol_violation", why);
        why
    }
}

#[derive(Debug)]
enum SessionFault {
    Io(io::ErrorKind),
    Protocol(&'static str),
    /// A message whose credentials are not the expected peer's.
    Peer,
}

/// Whether the worker may send this type (SEAM-16 §3.12.2 direction column).
fn worker_may_send(t: FrameType) -> bool {
    matches!(
        t,
        FrameType::Hello
            | FrameType::InvokeResult
            | FrameType::Data
            | FrameType::HostCall
            | FrameType::Credit
            | FrameType::Ping
            | FrameType::Pong
            | FrameType::SessionError
    )
}

/// Whether this type travels on stream 0.
fn is_session_frame(t: FrameType) -> bool {
    matches!(
        t,
        FrameType::Launch
            | FrameType::Hello
            | FrameType::HelloAck
            | FrameType::Ping
            | FrameType::Pong
            | FrameType::GoAway
            | FrameType::SessionError
    )
}

/// A read body, or the §3.12.2 violation it is. SEAM-16 INV-EXT-75: an unknown critical extension is never ignored;
/// INV-EXT-76: a body over the `extensions` cap is refused before anything is decoded from its 17th entry on.
fn read_checked<V>(
    read: Result<V, ReadError>,
    unknown_critical: impl Fn(&V) -> bool,
) -> Result<V, &'static str> {
    match read {
        Ok(v) if !unknown_critical(&v) => Ok(v),
        Ok(_) | Err(ReadError::Malformed) => Err("undecodable body or unknown critical extension"),
        Err(ReadError::TooManyExtensions) => Err("too many extensions"),
    }
}

/// Whether `c` is a correlation the broker may send: empty, or a `ReconcileRef` ID (16 bytes, not all zero; SEAM-16
/// 0.23 refuses an all-zero ID the same way for `nvpv/1`).
fn correlation_ok(c: &[u8]) -> bool {
    c.is_empty() || (c.len() == CORRELATION_LEN && c.iter().any(|b| *b != 0))
}

/// The handle field of an input that names one object (`object.pre-publish`'s candidate, `object.committed`'s object),
/// and that object's metadata as `describe` answers it (S3.2).
fn source_of(
    input: &mut proto::hook_input::Input,
) -> Option<(&mut Vec<u8>, proto::PermittedMetadata)> {
    let (handle, bucket, key, size, content_type, user_metadata) = match input {
        proto::hook_input::Input::Candidate(c) => (
            &mut c.source_handle,
            &c.bucket,
            &c.key,
            c.size,
            &c.content_type,
            &c.user_metadata,
        ),
        proto::hook_input::Input::Committed(c) => (
            &mut c.source_handle,
            &c.bucket,
            &c.key,
            c.size,
            &c.content_type,
            &c.user_metadata,
        ),
        _ => return None,
    };
    let meta = proto::PermittedMetadata {
        bucket: bucket.clone(),
        key: key.clone(),
        size,
        content_type: content_type.clone(),
        user_metadata: user_metadata.clone(),
        extensions: Default::default(),
    };
    Some((handle, meta))
}

/// Host method 0x0001 `read_range` (S3.2): the next bytes of the object the invocation's Source handle was issued for,
/// as the value (`ReadRangeValue`) and the bytes the `DATA` frames carry. Over [`READ_CALLS_PER_INVOCATION`] calls,
/// args over [`READ_MAX_ARGS`] or that do not read or carry an unknown critical extension, or `len` over
/// [`READ_MAX_LEN`]: `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but the invocation's own: `EXT_HANDLE_INVALID`. An offset
/// other than the bytes already read: `EXT_CAPABILITY_DENIED` (random access is `source.range`, not offered). No host
/// bytes: `EXT_UNSUPPORTED`. A host that answers other than the asked length: `EXT_DEPENDENCY_UNAVAILABLE`.
///
/// (S3.9 slice 3) `sources` is the delivery's job lease, if any, and the session's own bytes, if any. A job reads
/// through its lease ([`JobLease::read_source`]: the committed generation its event names), and only after every check
/// above passed, so a call outside the allowlist (no `source.read`, refused by the gate before this runs), another
/// handle or a random offset never reaches the host's reader. A lease that answers `EXT_UNSUPPORTED` falls back to the
/// session's bytes (local development).
#[allow(clippy::too_many_arguments)]
fn host_read_range(
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    calls: &mut u32,
    offset_read: &mut u64,
    sources: (Option<&dyn JobLease>, Option<&dyn SourceBytes>),
    now: Instant,
) -> Result<(Vec<u8>, Vec<u8>), ExtError> {
    *calls = calls.saturating_add(1);
    if *calls > READ_CALLS_PER_INVOCATION || args.len() > READ_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_read_range_args(args) {
        Ok(a) if !a.unknown_critical && a.len <= READ_MAX_LEN => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    // SEAM-16 INV-EXT-32: only the invocation's own handle reads, and only its object's bytes (§3.14.3); every other
    // handle is refused before anything about the object is consulted
    let h = handles::parse_handle_ref(a.source_handle, HandleKind::Source, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Source, inv.invocation, now)?;
    let object = match &inv.source {
        Some((issued, meta)) if *issued == h => meta,
        _ => return Err(ExtError::HandleInvalid),
    };
    // SEAM-16 INV-EXT-32: source.read is sequential; a random offset needs source.range, which is not offered
    if a.offset != *offset_read {
        return Err(ExtError::CapabilityDenied);
    }
    let (lease, source) = sources;
    if lease.is_none() && source.is_none() {
        return Err(ExtError::Unsupported);
    }
    let left = object.size.saturating_sub(a.offset);
    let len = u32::try_from(left.min(u64::from(a.len))).unwrap_or(a.len);
    let bytes = if len == 0 {
        Vec::new()
    } else {
        read_source(lease, source, object, a.offset, len)?
    };
    if usize::try_from(len).ok() != Some(bytes.len()) {
        return Err(ExtError::DependencyUnavailable);
    }
    *offset_read = offset_read.saturating_add(u64::from(len));
    let value = proto::ReadRangeValue {
        len,
        eof: *offset_read >= object.size,
        extensions: Default::default(),
    };
    Ok((value.encode_to_vec(), bytes))
}

/// (S3.9 slice 3) `len` bytes of `object` at `offset`, already checked by [`host_read_range`]: through the job's lease
/// when it reads sources, else the session's own bytes; neither is `EXT_UNSUPPORTED`.
fn read_source(
    lease: Option<&dyn JobLease>,
    source: Option<&dyn SourceBytes>,
    object: &proto::PermittedMetadata,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, ExtError> {
    if let Some(lease) = lease {
        // SEAM-16 INV-EXT-32: a job's handle reads the committed generation its lease names, never the key's current
        match lease.read_source(offset, len) {
            Err(ExtError::Unsupported) => {}
            answered => return answered,
        }
    }
    source
        .ok_or(ExtError::Unsupported)?
        .read(object, offset, len)
}

/// Host method 0x0002 `describe` (S3.2): the metadata of the object the invocation's Source handle was issued for.
/// Over [`DESCRIBE_CALLS_PER_INVOCATION`] calls, args over [`DESCRIBE_MAX_ARGS`], args that do not read or carry an
/// unknown critical extension, or a value over [`DESCRIBE_MAX_VALUE`]: `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but
/// the one issued for this invocation in this session: `EXT_HANDLE_INVALID`, with no value.
fn host_describe(
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    calls: &mut u32,
    now: Instant,
) -> Result<Vec<u8>, ExtError> {
    *calls = calls.saturating_add(1);
    if *calls > DESCRIBE_CALLS_PER_INVOCATION || args.len() > DESCRIBE_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_describe_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    // SEAM-16 INV-EXT-32: a handle grants only its operation, scope and lifetime (§3.14.3): one issued by another
    // session (another binding: another bucket or namespace), for an earlier invocation, or forged, never resolves,
    // and the refusal carries nothing of any object
    let h = handles::parse_handle_ref(a.source_handle, HandleKind::Source, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Source, inv.invocation, now)?;
    match &inv.source {
        Some((issued, meta)) if *issued == h => {
            let v = meta.encode_to_vec();
            if v.len() > DESCRIBE_MAX_VALUE {
                return Err(ExtError::WorkerResourceExceeded);
            }
            Ok(v)
        }
        _ => Err(ExtError::HandleInvalid),
    }
}

/// Host methods 0x0009 `heartbeat` and 0x0008 `checkpoint` (S3.4): the job context of the job this invocation
/// delivers, answered by the host's [`JobLease`]. Args over [`HEARTBEAT_MAX_ARGS`] / [`CHECKPOINT_MAX_ARGS`], that do not
/// read or carry an unknown critical extension, or a progress over [`job::MAX_CHECKPOINT`]:
/// `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but the invocation's own Job handle (a Source handle, another session's or
/// invocation's, forged, absent, or none issued): `EXT_HANDLE_INVALID`, and the port is not asked. The port's refusal
/// (`EXT_LEASE_FENCED` from the coordinator's record) is the call's status.
fn host_job(
    method: u16,
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    lease: Option<&dyn JobLease>,
    now: Instant,
) -> Result<Vec<u8>, ExtError> {
    let max = if method == METHOD_HEARTBEAT {
        HEARTBEAT_MAX_ARGS
    } else {
        CHECKPOINT_MAX_ARGS
    };
    if args.len() > max {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_job_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    // SEAM-16 INV-EXT-32: only the invocation's own Job handle acts for its job; a Source handle never names it
    let h = handles::parse_handle_ref(a.job_handle, HandleKind::Job, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Job, inv.invocation, now)?;
    let lease = match (inv.job, lease) {
        (Some(issued), Some(lease)) if issued == h => lease,
        _ => return Err(ExtError::HandleInvalid),
    };
    // the coordinator's durable record answers (SEAM-16 §3.18); its refusal is the worker's EXT_LEASE_FENCED
    if method == METHOD_HEARTBEAT {
        lease.heartbeat()?;
    } else {
        if a.progress.len() > job::MAX_CHECKPOINT {
            return Err(ExtError::WorkerResourceExceeded);
        }
        lease.checkpoint(a.progress)?;
    }
    Ok(Vec::new())
}

/// 0x0010 `catalog_snapshot` (S4.24 slice 1; SEAM-16 §3.12.4, `catalog.snapshot`, job context): the job's catalog
/// snapshot, through its lease. Args over [`CATALOG_MAX_ARGS`], that do not read, carry an unknown critical extension
/// or name an op outside 1..=3, or a scan limit outside 1..=[`job::MAX_CATALOG_ROWS`]: `EXT_WORKER_RESOURCE_EXCEEDED`.
/// Any handle but the invocation's own Job handle (or an invocation that is not a job): `EXT_HANDLE_INVALID`.
/// - OPEN: a second open while one is open is `EXT_WORKER_RESOURCE_EXCEEDED`; the port pins the snapshot and answers
///   its lease, which the broker caps at [`CATALOG_MAX_HOLD`]; the worker gets a fresh 16-byte handle.
/// - SCAN: a handle this invocation did not open, or closed, is `EXT_HANDLE_INVALID` (a replay is never served); past
///   the lease the snapshot is closed and the scan is `ERR_SNAPSHOT_EXPIRED` with no rows; an exhausted snapshot
///   answers an empty `done` page without asking the port. The cursor is the last key a page answered: the worker never
///   names it (SEAM-03 owner's condition C2). A page that is not strictly after the cursor, in key order, within the
///   limit and the byte budget is the host's failure (`EXT_DEPENDENCY_UNAVAILABLE`), never passed on.
/// - CLOSE: the open snapshot's own handle closes it (the port drops its pin); any other is `EXT_HANDLE_INVALID`.
#[allow(clippy::too_many_arguments)]
fn host_catalog(
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    lease: Option<&dyn JobLease>,
    slot: &mut SnapshotSlot,
    max_body: usize,
    now: Instant,
) -> Result<Vec<u8>, ExtError> {
    if args.len() > CATALOG_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_catalog_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    // SEAM-16 INV-EXT-32: only the invocation's own Job handle reads its job's catalog
    let h = handles::parse_handle_ref(a.job_handle, HandleKind::Job, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Job, inv.invocation, now)?;
    let lease = match (inv.job, lease) {
        (Some(issued), Some(lease)) if issued == h => lease,
        _ => return Err(ExtError::HandleInvalid),
    };
    match a.op {
        CATALOG_OPEN => {
            if matches!(slot, SnapshotSlot::Open { .. }) {
                return Err(ExtError::WorkerResourceExceeded);
            }
            let ttl = lease.catalog_open()?.min(CATALOG_MAX_HOLD);
            let mut token = [0u8; OUTPUT_HANDLE_LEN];
            if aws_lc_rs::rand::fill(&mut token).is_err() {
                lease.catalog_close();
                return Err(ExtError::DependencyUnavailable);
            }
            *slot = SnapshotSlot::Open {
                token,
                expires: now + ttl,
                after: None,
                done: false,
            };
            Ok(proto::CatalogSnapshotValue {
                snapshot_handle: token.to_vec(),
                expires_in_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
                entries: Vec::new(),
                done: false,
                extensions: Default::default(),
            }
            .encode_to_vec())
        }
        CATALOG_SCAN => {
            if !(1..=job::MAX_CATALOG_ROWS).contains(&a.limit) {
                return Err(ExtError::WorkerResourceExceeded);
            }
            let SnapshotSlot::Open {
                token,
                expires,
                after,
                done,
            } = slot
            else {
                return Err(ExtError::HandleInvalid);
            };
            if a.snapshot_handle != token.as_slice() {
                return Err(ExtError::HandleInvalid);
            }
            // SEAM-03 INV-MD-62: never a read past the snapshot's lease (the hold, or the job's lease); no rows
            if now >= *expires {
                lease.catalog_close();
                *slot = SnapshotSlot::Idle;
                return Err(ExtError::SnapshotExpired);
            }
            if *done {
                return Ok(page_value(Vec::new(), true));
            }
            let budget = max_body
                .saturating_sub(CATALOG_VALUE_OVERHEAD)
                .min(CATALOG_PAGE_BYTES);
            let page = match lease.catalog_scan(after.as_deref(), a.limit, budget) {
                Ok(p) => p,
                Err(ExtError::SnapshotExpired) => {
                    lease.catalog_close();
                    *slot = SnapshotSlot::Idle;
                    return Err(ExtError::SnapshotExpired);
                }
                Err(e) => return Err(e),
            };
            // the host's page is checked before it is passed on: within the limit and the budget, strictly after the
            // cursor and in key order (so the cursor only moves forward and a page never repeats a row)
            let mut last = after.as_deref();
            let mut bytes = 0usize;
            for r in &page.rows {
                bytes = bytes.saturating_add(r.size());
                if last.is_some_and(|l| r.key.as_slice() <= l) {
                    tracing::error!(
                        "nvwk/1: a catalog page was not in key order after its cursor; refused"
                    );
                    return Err(ExtError::DependencyUnavailable);
                }
                last = Some(r.key.as_slice());
            }
            if page.rows.len() > a.limit as usize || bytes > budget {
                tracing::error!("nvwk/1: a catalog page exceeded its bounds; refused");
                return Err(ExtError::DependencyUnavailable);
            }
            // (S4.24 slice 2) a page that ended past its last row resumes after the host's key: strictly after that
            // row (or the cursor), so the cursor still only moves forward; the worker never sees or names it
            let resume = match page.resume {
                Some(_) if page.done => None,
                Some(k) => {
                    if k.len() > job::MAX_CATALOG_KEY || last.is_some_and(|l| k.as_slice() <= l) {
                        tracing::error!(
                            "nvwk/1: a catalog page's resume key was not after its last row; refused"
                        );
                        return Err(ExtError::DependencyUnavailable);
                    }
                    Some(k)
                }
                None => None,
            };
            if let Some(k) = resume {
                *after = Some(k);
            } else if let Some(k) = page.rows.last() {
                *after = Some(k.key.clone());
            }
            *done = page.done;
            let entries = page
                .rows
                .into_iter()
                .map(|r| proto::CatalogEntry {
                    key: r.key,
                    logical_length: r.logical_length,
                    etag: r.etag,
                    last_modified_ns: r.last_modified_ns,
                    storage_class: r.storage_class,
                    extensions: Default::default(),
                })
                .collect();
            Ok(page_value(entries, page.done))
        }
        CATALOG_CLOSE => match slot {
            SnapshotSlot::Open { token, .. } if a.snapshot_handle == token.as_slice() => {
                lease.catalog_close();
                *slot = SnapshotSlot::Idle;
                Ok(Vec::new())
            }
            _ => Err(ExtError::HandleInvalid),
        },
        _ => Err(ExtError::WorkerResourceExceeded),
    }
}

/// A scan's value.
fn page_value(entries: Vec<proto::CatalogEntry>, done: bool) -> Vec<u8> {
    proto::CatalogSnapshotValue {
        snapshot_handle: Vec::new(),
        expires_in_ms: 0,
        entries,
        done,
        extensions: Default::default(),
    }
    .encode_to_vec()
}

/// Host methods 0x0003 `begin_output`, 0x0004 `write_output` and 0x0005 `finish_output` (S3.2 output methods; SEAM-16
/// §3.12.4, `derived.create`): the one derived output a job invocation stages through its [`JobLease`], a proposal the
/// host publishes through its `PublicationSink` after the job's answer (§3.15, INV-EXT-26). `slot` is the invocation's
/// output; `max_args` is the session's `max_control_body`; `staged` adds the length of each output the lease staged
/// (the broker's own count of the bytes it holds, WP-D2-04 task 7).
#[allow(clippy::too_many_arguments)]
fn host_output(
    method: u16,
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    lease: Option<&dyn JobLease>,
    slot: &mut OutputSlot,
    max_args: usize,
    now: Instant,
    staged: &mut u64,
) -> Result<Vec<u8>, ExtError> {
    match method {
        METHOD_BEGIN_OUTPUT => begin_output(args, inv, table, session_tag, lease, slot, now),
        METHOD_WRITE_OUTPUT => write_output(args, slot, max_args),
        _ => finish_output(args, inv, lease, slot, staged),
    }
}

/// 0x0003 `begin_output`: opens the invocation's output under the host's grant. Args over [`BEGIN_OUTPUT_MAX_ARGS`],
/// that do not read, carry an unknown critical extension or an idempotency key that is not 32 bytes:
/// `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but the invocation's own Job handle (or an invocation that is not a job):
/// `EXT_HANDLE_INVALID`. A host that names no grant: `EXT_UNSUPPORTED`. Another grant, or one the port's record check
/// refuses: `EXT_CAPABILITY_DENIED`, nothing opened. A repeat of the invocation's output (the same worker key, grant,
/// key and content type): its handle again, nothing opened. Any other second output in the invocation:
/// `EXT_WORKER_RESOURCE_EXCEEDED`.
fn begin_output(
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    lease: Option<&dyn JobLease>,
    slot: &mut OutputSlot,
    now: Instant,
) -> Result<Vec<u8>, ExtError> {
    if args.len() > BEGIN_OUTPUT_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_begin_output_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    // §3.12.4 of SEAM-16: begin_output(destination_grant, idempotency_key: [u8; 32], schema (content_type))
    let idempotency_key: [u8; 32] = a
        .idempotency_key
        .try_into()
        .map_err(|_| ExtError::WorkerResourceExceeded)?;
    // SEAM-16 INV-EXT-32: only the invocation's own Job handle opens its job's output; a Source handle never names it
    let h = handles::parse_handle_ref(a.job_handle, HandleKind::Job, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Job, inv.invocation, now)?;
    let lease = match (inv.job, lease) {
        (Some(issued), Some(lease)) if issued == h => lease,
        _ => return Err(ExtError::HandleInvalid),
    };
    // a host that publishes no derived output says so: never a fake success
    let grant = lease.output_grant().ok_or(ExtError::Unsupported)?;
    // SEAM-16 INV-EXT-14: the host names the destination grant (SEAM-14 INV-AUZ-36; the sink rechecks its record in
    // the publication transaction); a worker never picks it, and one naming another grant opens nothing
    if a.destination_grant != grant.as_slice() {
        tracing::warn!(
            "nvwk/1: begin_output named a destination grant other than the host's; refused"
        );
        return Err(ExtError::CapabilityDenied);
    }
    let content_type = a.content_type.as_bytes();
    // SEAM-16 INV-EXT-35: at most min(max_fanout, 1) outputs per invocation, open or finished ([DESIGN] on
    // `OutputSlot`, ruling Q5). INV-EXT-34 (ruling Q2): a repeat with the same worker key and terms is the same output,
    // answered its handle; the worker's key never reaches the proposal, whose idempotency key is the job's
    match slot {
        OutputSlot::Idle => {}
        OutputSlot::Open(OpenOutput { terms, .. }) | OutputSlot::Used(terms) => {
            if terms.repeats(&idempotency_key, &grant, a.key, content_type) {
                return Ok(proto::BeginOutputValue {
                    output_handle: terms.token.to_vec(),
                    extensions: Default::default(),
                }
                .encode_to_vec());
            }
            return Err(ExtError::WorkerResourceExceeded);
        }
    }
    // SEAM-16 INV-EXT-14: the output port checks the grant's record at begin (rulings Q1, Q3: live, covering this
    // job's output, the key inside its folder prefix when it names one) and answers the output's bound (ruling Q4)
    let bound = lease
        .open_output(grant, a.key, content_type)?
        .min(MAX_OUTPUT_BODY);
    let mut token = [0u8; OUTPUT_HANDLE_LEN];
    aws_lc_rs::rand::fill(&mut token).map_err(|_| ExtError::DependencyUnavailable)?;
    *slot = OutputSlot::Open(OpenOutput {
        terms: OutputTerms {
            token,
            idempotency_key,
            grant,
            key: a.key.to_vec(),
            content_type: content_type.to_vec(),
        },
        bound,
        body: Vec::new(),
    });
    Ok(proto::BeginOutputValue {
        output_handle: token.to_vec(),
        extensions: Default::default(),
    }
    .encode_to_vec())
}

/// The open output `handle` names: it must be the invocation's open output's token (compared in constant time); any
/// other handle, or no open output, is `EXT_HANDLE_INVALID`.
fn open_output<'s>(
    slot: &'s mut OutputSlot,
    handle: &[u8],
) -> Result<&'s mut OpenOutput, ExtError> {
    match slot {
        OutputSlot::Open(o)
            if aws_lc_rs::constant_time::verify_slices_are_equal(handle, &o.terms.token)
                .is_ok() =>
        {
            Ok(o)
        }
        _ => Err(ExtError::HandleInvalid),
    }
}

/// 0x0004 `write_output`: appends the chunk and answers its receipt. Args over `max_args`, that do not read or carry an
/// unknown critical extension, or a total past the output's bound (min(the port's bound, `MAX_OUTPUT_BODY`)):
/// `EXT_WORKER_RESOURCE_EXCEEDED`, nothing appended. Any handle but the open output's: `EXT_HANDLE_INVALID`.
fn write_output(args: &[u8], slot: &mut OutputSlot, max_args: usize) -> Result<Vec<u8>, ExtError> {
    if args.len() > max_args {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_output_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    let o = open_output(slot, a.output_handle)?;
    let offset = o.body.len();
    // §3.12.4 of SEAM-16 (ruling Q4): total ≤ min(sink inline bound, 1 MiB, max_output_ratio × input), refused before
    // the buffer grows past it, never after
    if offset.saturating_add(a.bytes.len()) > o.bound {
        return Err(ExtError::WorkerResourceExceeded);
    }
    o.body.extend_from_slice(a.bytes);
    Ok(proto::WriteOutputValue {
        offset: u64::try_from(offset).unwrap_or(u64::MAX),
        length: u64::try_from(a.bytes.len()).unwrap_or(u64::MAX),
        extensions: Default::default(),
    }
    .encode_to_vec())
}

/// 0x0005 `finish_output`: checks the written bytes against the worker's SHA-256 and the output's bounds, then stages
/// it through the lease and answers its length. Args over [`FINISH_OUTPUT_MAX_ARGS`], that do not read or carry an
/// unknown critical extension: `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but the open output's: `EXT_HANDLE_INVALID`.
/// A digest that is not the bytes' SHA-256: `EXT_HOOK_ERROR`. Outside `DerivedOutput::check` (its key, never the source
/// object's, or its content type): that check's `EXT_PROVIDER_UNAVAILABLE`. A lease that no longer names the grant
/// begin checked, or a port whose recheck of that grant's record refuses it: `EXT_CAPABILITY_DENIED`, nothing staged.
/// The output closes whatever this answers.
fn finish_output(
    args: &[u8],
    inv: &InFlight,
    lease: Option<&dyn JobLease>,
    slot: &mut OutputSlot,
    staged: &mut u64,
) -> Result<Vec<u8>, ExtError> {
    if args.len() > FINISH_OUTPUT_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_output_args(args) {
        Ok(a) if !a.unknown_critical => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    let closed = OutputSlot::Used(open_output(slot, a.output_handle)?.terms.clone());
    let OutputSlot::Open(o) = std::mem::replace(slot, closed) else {
        return Err(ExtError::HandleInvalid);
    };
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &o.body);
    if digest.as_ref() != a.bytes {
        return Err(ExtError::HookError);
    }
    let grant = o.terms.grant;
    let out = DerivedOutput {
        key: o.terms.key,
        content_type: o.terms.content_type,
        body: o.body,
    };
    // SEAM-16 INV-EXT-35: under the generated prefix, never the source object itself, so an output never re-triggers
    out.check(&inv.source_key)?;
    let length = u64::try_from(out.body.len()).unwrap_or(u64::MAX);
    let lease = lease.ok_or(ExtError::HandleInvalid)?;
    // SEAM-16 INV-EXT-14: (ruling Q1) the grant is checked again at finish, before anything is staged: the host must
    // still name the grant begin checked, and its port rechecks that grant's record (live, the same generation, the
    // same binding) in `stage_output`; a grant revoked between begin and finish is EXT_CAPABILITY_DENIED
    if lease.output_grant() != Some(grant) {
        tracing::warn!(
            "nvwk/1: finish_output: the host no longer names the grant begin_output checked; nothing staged"
        );
        return Err(ExtError::CapabilityDenied);
    }
    // SEAM-16 INV-EXT-26: staged only, a proposal; the host publishes it through its PublicationSink, which rechecks
    // the grant, authority and the job fence inside the publication transaction (INV-EXT-33)
    lease.stage_output(out)?;
    // SEAM-16 INV-EXT-61: the staged body's length as the broker holds it, never a length the worker claimed
    *staged = staged.saturating_add(length);
    Ok(proto::FinishOutputValue {
        length,
        extensions: Default::default(),
    }
    .encode_to_vec())
}

/// Dispatches an allowed host call: `log` (slice 3), `state_get` and `state_compare_exchange` (slice 5). `Ok` is the
/// encoded result. Any other allowed method answers `EXT_UNSUPPORTED`, never a fake success. `fault` is set when the
/// store failed a state call on the host side ([`state_fault`]).
fn dispatch_host(
    method: u16,
    args: &[u8],
    inv: &InFlight,
    logs: &mut u32,
    state_calls: &mut u32,
    fault: &mut bool,
    store: Stores<'_>,
) -> Result<Vec<u8>, ExtError> {
    match method {
        METHOD_LOG => host_log(args, inv, logs).map(|()| Vec::new()),
        METHOD_STATE_GET => host_state_get(args, state_calls, fault, store),
        METHOD_STATE_CAS => host_state_cas(args, state_calls, fault, store),
        _ => Err(ExtError::Unsupported),
    }
}

/// Whether a store's refusal of a state call is a host-side fault (the store is unavailable, timed out or errored),
/// which leaves an `object.committed` delivery undelivered so it is retried: every refusal but a key, value or store
/// limit (`EXT_WORKER_RESOURCE_EXCEEDED`, the worker's own request it cannot make) and a suspended binding
/// (`EXT_BINDING_SUSPENDED`, an answer about the binding). A version mismatch is no refusal at all.
fn state_fault(e: ExtError) -> bool {
    !matches!(
        e,
        ExtError::WorkerResourceExceeded | ExtError::BindingSuspended
    )
}

/// `r`, a store's answer, with `fault` set when it is a host-side fault ([`state_fault`]).
fn store_answer<T>(r: Result<T, ExtError>, fault: &mut bool) -> Result<T, ExtError> {
    if let Err(e) = r
        && state_fault(e)
    {
        tracing::warn!(
            err.code = e.code_name(),
            "nvwk/1: the binding state failed a state call on the host side"
        );
        *fault = true;
    }
    r
}

/// The stores a state call may reach: the binding's own, and (S3.8) the context of the request in flight.
#[derive(Clone, Copy)]
struct Stores<'s> {
    binding: Option<&'s dyn StateStore>,
    request: Option<&'s RequestState>,
}

impl<'s> Stores<'s> {
    /// The store that answers `key`: the request context for its correlation key, else the binding's; `None` (the call
    /// is `EXT_UNSUPPORTED`) when that one is not set.
    fn for_key(self, key: &[u8]) -> Option<&'s dyn StateStore> {
        match self.request {
            Some(r) if r.holds(key) => Some(r),
            _ => self.binding,
        }
    }
}

/// The checks every state call passes before its args are read: a store exists (else `EXT_UNSUPPORTED`), the call is
/// within [`state::STATE_CALLS_PER_INVOCATION`] for this invocation and its args within [`STATE_MAX_ARGS`] (else
/// `EXT_WORKER_RESOURCE_EXCEEDED`).
fn state_call(args: &[u8], calls: &mut u32, store: Stores<'_>) -> Result<(), ExtError> {
    if store.binding.is_none() && store.request.is_none() {
        return Err(ExtError::Unsupported);
    }
    *calls = calls.saturating_add(1);
    if *calls > state::STATE_CALLS_PER_INVOCATION || args.len() > STATE_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    Ok(())
}

/// Host method 0x0006 `state_get`: the binding's version and value of a key of 1..=256 bytes. Args that do not read, an
/// unknown critical extension or a key outside its bound are `EXT_WORKER_RESOURCE_EXCEEDED`.
fn host_state_get(
    args: &[u8],
    calls: &mut u32,
    fault: &mut bool,
    stores: Stores<'_>,
) -> Result<Vec<u8>, ExtError> {
    state_call(args, calls, stores)?;
    // SEAM-16 INV-EXT-76: read in place; the key stays a borrowed slice of the receive buffer
    let a = match recv::read_state_get_args(args) {
        Ok(a) if !a.unknown_critical && state::key_ok(a.key) => a,
        Ok(_) | Err(_) => return Err(ExtError::WorkerResourceExceeded),
    };
    let store = stores.for_key(a.key).ok_or(ExtError::Unsupported)?;
    // SEAM-16 INV-EXT-29: the session serves one binding generation, so this store is that binding's state
    let v = match store_answer(store.get(a.key), fault)? {
        Some((version, value)) => proto::StateGetValue {
            found: true,
            version,
            value,
            extensions: Default::default(),
        },
        None => proto::StateGetValue::default(),
    };
    Ok(v.encode_to_vec())
}

/// Host method 0x0007 `state_compare_exchange`: stores the value (at most 61,440 bytes) if the key's version is the expected
/// one (`has_expected = false`: only if the key is absent). A mismatch is a normal answer (`swapped = false` with the
/// current version, 0 when absent), and nothing changes. Args over a bound, that do not read or with an unknown critical
/// extension, a store limit or a version overflow are `EXT_WORKER_RESOURCE_EXCEEDED`, and nothing is stored.
fn host_state_cas(
    args: &[u8],
    calls: &mut u32,
    fault: &mut bool,
    stores: Stores<'_>,
) -> Result<Vec<u8>, ExtError> {
    state_call(args, calls, stores)?;
    // SEAM-16 INV-EXT-76: read in place; key and value stay borrowed until the store copies a value it accepts
    let a = match recv::read_state_cas_args(args) {
        Ok(a)
            if !a.unknown_critical
                && state::key_ok(a.key)
                && a.value.len() <= state::MAX_STATE_VALUE =>
        {
            a
        }
        Ok(_) | Err(_) => return Err(ExtError::WorkerResourceExceeded),
    };
    let store = stores.for_key(a.key).ok_or(ExtError::Unsupported)?;
    let expected = a.has_expected.then_some(a.expected_version);
    // SEAM-16 INV-EXT-62: the value is untrusted plugin data; it is stored and returned as bytes and acts on nothing
    let v = match store_answer(store.compare_exchange(a.key, expected, a.value), fault)? {
        CasOutcome::Swapped(version) => proto::StateCasValue {
            swapped: true,
            version,
            extensions: Default::default(),
        },
        CasOutcome::Mismatch(version) => proto::StateCasValue {
            swapped: false,
            version,
            extensions: Default::default(),
        },
    };
    Ok(v.encode_to_vec())
}

/// A field key: `[a-z][a-z0-9_]{0,31}`.
fn log_key_ok(k: &str) -> bool {
    let mut b = k.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && k.len() <= LOG_MAX_KEY
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// Whether `s` holds a Unicode Cc (control) character.
fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// Whether a decoded `LogRecord` keeps every bound of 0x000B (as built in WP-D2-02 slice 3). The worker is untrusted,
/// so the SDK's own check is never relied on.
fn log_record_ok(r: &proto::LogRecord) -> bool {
    (1..=4).contains(&r.level)
        && r.message.len() <= LOG_MAX_MESSAGE
        && !has_control(&r.message)
        && r.fields.len() <= LOG_MAX_FIELDS
        && r.fields
            .iter()
            .all(|(k, v)| log_key_ok(k) && v.len() <= LOG_MAX_VALUE && !has_control(v))
        && r.extensions.len() <= recv::MAX_WORKER_EXTENSIONS
        && !proto::has_unknown_critical(&r.extensions)
}

/// Lower-case hex of `b`.
fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(char::from(DIGITS[usize::from(x >> 4)]));
        s.push(char::from(DIGITS[usize::from(x & 0x0F)]));
    }
    s
}

/// Host method 0x000B `log`: at most [`LOG_CALLS_PER_INVOCATION`] calls per invocation, a record of at most 4 KiB
/// that keeps every bound, emitted as one `tracing` event with target `nvstx_plugin` at the record's level. A refused
/// record or a call past the rate is `EXT_WORKER_RESOURCE_EXCEEDED`, and nothing is emitted.
fn host_log(args: &[u8], inv: &InFlight, logs: &mut u32) -> Result<(), ExtError> {
    *logs = logs.saturating_add(1);
    if *logs > LOG_CALLS_PER_INVOCATION || args.len() > LOG_MAX_RECORD {
        return Err(ExtError::WorkerResourceExceeded);
    }
    // the record is bounded at 4 KiB above, so decoding it with prost allocates a bounded amount
    let record = match proto::LogRecord::decode(args) {
        Ok(r) if log_record_ok(&r) => r,
        Ok(_) | Err(_) => return Err(ExtError::WorkerResourceExceeded),
    };
    let invocation = hex(&inv.invocation_id);
    let message = record.message.as_str();
    let fields = &record.fields;
    // SEAM-16 INV-EXT-62: the record is untrusted plugin data; it is logged as data and acts on nothing.
    // SEAM-18 INV-TEL-37: plugin text is untrusted and bounded: the message is a field value, never a format string,
    // and the event is marked `plugin_untrusted`.
    macro_rules! emit {
        ($level:ident) => {
            tracing::$level!(
                target: "nvstx_plugin",
                hook = inv.hook.name(),
                invocation = invocation.as_str(),
                binding_set_generation = inv.binding_set_generation,
                plugin_untrusted = true,
                plugin_fields = ?fields,
                message = message
            )
        };
    }
    match record.level {
        1 => emit!(error),
        2 => emit!(warn),
        3 => emit!(info),
        _ => emit!(debug),
    }
    Ok(())
}

/// 0x000E `propose_mutation` (S4.25 task 2; SEAM-16 §3.12.4, `mutation.propose:delete`, job context), after the
/// allowlist granted the kind the args name: a delete of a key of the job's own bucket as this invocation's open catalog
/// snapshot sees it, which the host applies only after its apply-time rechecks (INV-EXT-26). Args over
/// [`PROPOSE_MAX_ARGS`], that do not read, carry an unknown critical extension, or name an empty key or one over
/// [`job::MAX_PROPOSAL_KEY`]: `EXT_WORKER_RESOURCE_EXCEEDED`. Any handle but the invocation's own Job handle (or an
/// invocation that is not a job), or a snapshot handle that is not the open snapshot's: `EXT_HANDLE_INVALID`. A
/// snapshot past its lease or with no page answered yet: `ERR_SNAPSHOT_EXPIRED`. The port's answer is OK with a
/// `ProposeMutationValue` (applied, absent, or refused with the refusal's code); its errors pass through.
fn host_propose(
    args: &[u8],
    inv: &InFlight,
    table: &HandleTable,
    session_tag: u64,
    lease: Option<&dyn JobLease>,
    slot: &SnapshotSlot,
    now: Instant,
) -> Result<Vec<u8>, ExtError> {
    if args.len() > PROPOSE_MAX_ARGS {
        return Err(ExtError::WorkerResourceExceeded);
    }
    let a = match recv::read_propose_args(args) {
        Ok(a) if !a.unknown_critical && a.kind == PROPOSE_DELETE => a,
        _ => return Err(ExtError::WorkerResourceExceeded),
    };
    if a.key.is_empty() || a.key.len() > job::MAX_PROPOSAL_KEY {
        return Err(ExtError::WorkerResourceExceeded);
    }
    // SEAM-16 INV-EXT-32: only the invocation's own Job handle proposes for its job
    let h = handles::parse_handle_ref(a.job_handle, HandleKind::Job, session_tag)
        .ok_or(ExtError::HandleInvalid)?;
    table.resolve(h, HandleKind::Job, inv.invocation, now)?;
    let lease = match (inv.job, lease) {
        (Some(issued), Some(lease)) if issued == h => lease,
        _ => return Err(ExtError::HandleInvalid),
    };
    // the proposal names the object as the open snapshot answered it: that snapshot's own handle, within its lease,
    // after it answered a page (the host resolves the version at the snapshot's timestamp)
    let SnapshotSlot::Open {
        token,
        expires,
        after,
        done,
    } = slot
    else {
        return Err(ExtError::HandleInvalid);
    };
    if a.snapshot_handle != token.as_slice() {
        return Err(ExtError::HandleInvalid);
    }
    if now >= *expires || (after.is_none() && !*done) {
        return Err(ExtError::SnapshotExpired);
    }
    let (outcome, refusal) = match lease.propose_delete(a.key)? {
        job::ProposalAnswer::Applied => (1, String::new()),
        job::ProposalAnswer::Absent => (2, String::new()),
        job::ProposalAnswer::Refused(code) => (3, code.to_owned()),
    };
    Ok(proto::ProposeMutationValue {
        outcome,
        refusal,
        extensions: Default::default(),
    }
    .encode_to_vec())
}

/// The allowlist target of method `m`'s call: an `egress_request`'s profile, read in place, or `None` for every
/// other method and for args that are over [`egress::MAX_ARGS`], do not read or carry an unknown critical extension.
fn target_of(m: u16, args: &[u8]) -> Option<&str> {
    // S4.25 task 2: a proposal's kind names its capability (`mutation.propose:delete`); only delete is implemented, so
    // every other kind gives no target and is denied
    if m == METHOD_PROPOSE {
        if args.len() > PROPOSE_MAX_ARGS {
            return None;
        }
        return match recv::read_propose_args(args) {
            Ok(a) if !a.unknown_critical && a.kind == PROPOSE_DELETE => Some("delete"),
            _ => None,
        };
    }
    if m != METHOD_EGRESS || args.len() > egress::MAX_ARGS {
        return None;
    }
    match recv::read_egress_request_args(args) {
        Ok(a) if !a.unknown_critical => Some(a.profile),
        _ => None,
    }
}

/// Host method 0x0011 `egress_request` (S4.23 slice 2 piece A), after the allowlist granted `egress:<profile>` for the
/// profile the args name. In order: no egress answers `EXT_UNSUPPORTED`; past [`egress::CALLS_PER_INVOCATION`] calls in
/// this invocation, args over [`egress::MAX_ARGS`] or that do not read, a destination name outside
/// [`egress::name_ok`] or a body over [`egress::MAX_BODY`] are `EXT_WORKER_RESOURCE_EXCEEDED`; then the binding's
/// [`Egress`] answers. Its `EXT_CAPABILITY_DENIED` (a destination the binding may not use) is a denial `gate` counts
/// (the third ends the session), so probing destination names ends the worker as probing methods does. An answer is OK
/// with an `EgressRequestValue` holding the destination's HTTP status.
///
/// S4.23 piece B (review M1 of piece A): the egress gets half of what the invocation has left (`until`), so a slow or
/// silent destination is an `EXT_DEPENDENCY_UNAVAILABLE` answer the worker still has time to count, never the
/// invocation's timeout. With no time left (or no invocation deadline) nothing is dialled.
///
/// S4.23 piece C: `undelivered` is set unless the destination answered a 2xx (Standard Webhooks v1's only delivery):
/// every refusal, failure and other status leaves the invocation undelivered, and a later 2xx never clears an earlier
/// failure.
///
/// WP-D2-04 task 7: `sent` adds the body bytes of each request the destination answered (the broker's own count of
/// what it sent, `plugin.egress_bytes`).
fn host_egress(
    args: &[u8],
    egress: Option<&dyn Egress>,
    calls: &mut u32,
    gate: &mut CallGate,
    until: Option<Instant>,
    undelivered: &mut bool,
    sent: &mut u64,
) -> Answer {
    let before = *undelivered;
    *undelivered = true;
    let Some(egress) = egress else {
        return Answer::Reply(Err(ExtError::Unsupported));
    };
    *calls = calls.saturating_add(1);
    if *calls > egress::CALLS_PER_INVOCATION || args.len() > egress::MAX_ARGS {
        return Answer::Reply(Err(ExtError::WorkerResourceExceeded));
    }
    // SEAM-16 INV-EXT-76: read in place; the body stays a borrowed slice of the receive buffer until it is sent
    let a = match recv::read_egress_request_args(args) {
        Ok(a)
            if !a.unknown_critical
                && egress::name_ok(a.destination)
                && a.body.len() <= egress::MAX_BODY =>
        {
            a
        }
        Ok(_) | Err(_) => return Answer::Reply(Err(ExtError::WorkerResourceExceeded)),
    };
    let now = Instant::now();
    let left = until.map_or(Duration::ZERO, |u| u.saturating_duration_since(now));
    if left.is_zero() {
        return Answer::Reply(Err(ExtError::DependencyUnavailable));
    }
    // SEAM-16 INV-EXT-60: the worker's only way out; the broker dials under the binding's grant and signs itself
    match egress.request(
        a.profile,
        a.destination,
        a.delivery_id,
        a.body,
        now + left / 2,
    ) {
        Ok(status) => {
            *undelivered = before || !(200..=299).contains(&status);
            // SEAM-16 INV-EXT-61: the bytes the broker itself sent and got an answer to, whatever the status
            *sent = sent.saturating_add(u64::try_from(a.body.len()).unwrap_or(u64::MAX));
            Answer::Reply(Ok(proto::EgressRequestValue {
                status: u32::from(status),
                extensions: Default::default(),
            }
            .encode_to_vec()))
        }
        // SEAM-16 INV-EXT-14: a destination this binding may not use is a denial, counted toward the third
        Err(ExtError::CapabilityDenied) => match gate.deny() {
            CallDecision::Terminate(e) => Answer::Terminate(e),
            CallDecision::Deny(e) => Answer::Reply(Err(e)),
            CallDecision::Allow => Answer::Reply(Err(ExtError::CapabilityDenied)),
        },
        Err(e) => Answer::Reply(Err(e)),
    }
}

/// Host method 0x000A `emit_metric` (WP-D2-02 slice 7), after the allowlist granted `metric.emit`. In order: no approved
/// set answers `EXT_UNSUPPORTED`; past [`METRIC_CALLS_PER_INVOCATION`] calls in this invocation or args over
/// [`METRIC_MAX_ARGS`] bytes (checked before they are read), args that do not read or carry an unknown critical
/// extension, a kind other than the declared one and a counter delta below 0 are `EXT_WORKER_RESOURCE_EXCEEDED`; a name
/// outside the set is `EXT_CAPABILITY_DENIED`, a denial `gate` counts (the third ends the session); past the session's
/// rate bound the event is dropped and the call answered `EXT_WORKER_RESOURCE_EXCEEDED` (not a denial). Every refusal
/// and drop is counted into the next emitted event, never logged on its own. An accepted call emits one event with the
/// DECLARED name and kind, the value and the binding, and is answered OK with an empty value.
fn host_emit_metric(
    args: &[u8],
    set: Option<&DeclaredMetrics>,
    calls: &mut u32,
    rate: &mut MetricRate,
    gate: &mut CallGate,
    now: Instant,
) -> Answer {
    let Some(set) = set else {
        return Answer::Reply(Err(ExtError::Unsupported));
    };
    // a bound violation: counted into the next event, never a denial
    fn bound(rate: &mut MetricRate) -> Answer {
        rate.refuse();
        Answer::Reply(Err(ExtError::WorkerResourceExceeded))
    }
    *calls = calls.saturating_add(1);
    if *calls > METRIC_CALLS_PER_INVOCATION || args.len() > METRIC_MAX_ARGS {
        return bound(rate);
    }
    // SEAM-16 INV-EXT-76: read in place; the name stays a borrowed slice of the receive buffer
    let a = match recv::read_emit_metric_args(args) {
        Ok(a) if !a.unknown_critical => a,
        Ok(_) | Err(_) => return bound(rate),
    };
    // SEAM-16 INV-EXT-14: only the approved set (the admitted manifest's metrics) is emitted; probing names is denied
    // and counted toward the session's third denial
    let Some(decl) = set.lookup(a.name) else {
        rate.refuse();
        return match gate.deny() {
            CallDecision::Terminate(e) => Answer::Terminate(e),
            CallDecision::Deny(e) => Answer::Reply(Err(e)),
            CallDecision::Allow => Answer::Reply(Err(ExtError::CapabilityDenied)),
        };
    };
    if a.kind != decl.kind.wire() || !decl.kind.admits(a.value) {
        return bound(rate);
    }
    if !rate.admit(now) {
        return Answer::Reply(Err(ExtError::WorkerResourceExceeded));
    }
    let (dropped, refused) = rate.take_counts();
    // SEAM-18 INV-TEL-25: observability only, never metering, billing or any decision; the binding's billable usage
    // comes from the broker's own counters (SEAM-16 INV-EXT-61), never from what a plugin emits.
    // SEAM-18 INV-TEL-37: the name is the declared string, a field value and never a format string or the worker's
    // bytes; the event is marked plugin_untrusted, and the help text never appears in it.
    tracing::info!(
        target: METRIC_TARGET,
        name = decl.name.as_str(),
        kind = decl.kind.name(),
        value = a.value,
        binding = %set.binding(),
        dropped = dropped,
        refused = refused,
        plugin_untrusted = true
    );
    Answer::Reply(Ok(Vec::new()))
}

/// The gate outcome of an `INVOKE_RESULT`; `declared` are the package's declared error codes (WP-D2-02 slice 6).
fn gate_outcome(
    r: &recv::InvokeResultView<'_>,
    declared: &[String],
) -> Result<GateOutcome, ExtError> {
    use proto::decision::Kind;
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Decision(d)) => {
            let reason = BoundedReason::new(d.reason);
            // SEAM-16 INV-EXT-18: an unset or unknown kind is Indeterminate, never Continue (nor a grant,
            // INV-EXT-16).
            let kind = Kind::try_from(d.kind).unwrap_or(Kind::Unspecified);
            // only a DENY carries a code; on any other kind it changes nothing, and the plugin's string is not logged
            if kind != Kind::Deny && !d.code.is_empty() {
                tracing::warn!(
                    decision_kind = d.kind,
                    code_len = d.code.len(),
                    "nvwk/1: a decision code on a decision that is not DENY is ignored"
                );
            }
            Ok(match kind {
                Kind::Continue => GateOutcome::Continue,
                // SEAM-20 INV-ERR-46: an undeclared or malformed code is the undeclared marker, never the plugin's
                // string; the decision stays Deny (fail closed)
                Kind::Deny => GateOutcome::Deny {
                    reason,
                    code: DenyCode::resolve(d.code, declared),
                },
                Kind::Restrict => GateOutcome::Restrict {
                    restriction: reason,
                },
                Kind::RequireProfile => GateOutcome::RequireProfile { profile: reason },
                Kind::Indeterminate | Kind::Unspecified => GateOutcome::Indeterminate { reason },
            })
        }
        // SEAM-16 INV-EXT-18: an observer's Ack answers no gate; it is never a pass
        Some(recv::ResultView::Ack) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("an Ack is no gate decision"),
        }),
        // SEAM-16 INV-EXT-18: a pre-publish proposal answers no metadata gate either; it is never a pass
        Some(recv::ResultView::PrePublish(_)) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("a pre-publish proposal is no gate decision"),
        }),
        // SEAM-16 INV-EXT-18: nor is a configuration callback's page of choices
        Some(recv::ResultView::ConfigCallback(_)) => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("a configuration callback page is no gate decision"),
        }),
        Some(recv::ResultView::Error(_)) => Err(ExtError::HookError),
        None => Ok(GateOutcome::Indeterminate {
            reason: BoundedReason::new("empty hook result"),
        }),
    }
}

/// The answer of an `object.pre-publish` gate: a proposal kept whole, a DENY, or an INDETERMINATE (an unset or unknown
/// kind too); everything else is `HookError`, never a publish (SEAM-16 INV-EXT-18).
fn prepublish_outcome(
    r: &recv::InvokeResultView<'_>,
    _declared: &[String],
) -> Result<PrePublishOutcome, ExtError> {
    use proto::decision::Kind;
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::PrePublish(p)) if p.entries <= recv::MAX_KEPT_PROPOSALS => {
            Ok(PrePublishOutcome::Publish {
                metadata: p
                    .kept()
                    .iter()
                    .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                    .collect(),
            })
        }
        Some(recv::ResultView::Decision(d)) => {
            let reason = BoundedReason::new(d.reason);
            match Kind::try_from(d.kind).unwrap_or(Kind::Unspecified) {
                Kind::Deny => Ok(PrePublishOutcome::Deny { reason }),
                Kind::Indeterminate | Kind::Unspecified => {
                    Ok(PrePublishOutcome::Indeterminate { reason })
                }
                // a CONTINUE is no pre-publish answer (publishing is `PrePublish`), nor is a restriction or profile
                Kind::Continue | Kind::Restrict | Kind::RequireProfile => Err(ExtError::HookError),
            }
        }
        // a configuration callback's answer is no pre-publish answer either (SEAM-16 INV-EXT-18)
        Some(
            recv::ResultView::PrePublish(_)
            | recv::ResultView::Ack
            | recv::ResultView::ConfigCallback(_)
            | recv::ResultView::Error(_),
        )
        | None => Err(ExtError::HookError),
    }
}

/// The answer to an `object.committed` event: only an `Ack` is success.
fn event_outcome(r: &recv::InvokeResultView<'_>, _declared: &[String]) -> Result<(), ExtError> {
    match r.outcome.and_then(|o| o.result) {
        Some(recv::ResultView::Ack) => Ok(()),
        Some(
            recv::ResultView::Decision(_)
            | recv::ResultView::PrePublish(_)
            | recv::ResultView::ConfigCallback(_)
            | recv::ResultView::Error(_),
        )
        | None => Err(ExtError::HookError),
    }
}

/// The negotiation input from a read `HELLO`; malformed fields are refusals.
fn hello_offer(h: &recv::HelloView<'_>) -> Result<HelloOffer, HelloRefusal> {
    let rpc_min = u16::try_from(h.rpc_min).map_err(|_| HelloRefusal::NoCommonVersion)?;
    let rpc_max = u16::try_from(h.rpc_max).map_err(|_| HelloRefusal::NoCommonVersion)?;
    let spawn_nonce: [u8; 32] = h
        .spawn_nonce
        .try_into()
        .map_err(|_| HelloRefusal::NonceMismatch)?;
    let release_digest: [u8; 32] = h
        .release_digest
        .try_into()
        .map_err(|_| HelloRefusal::DigestMismatch)?;
    Ok(HelloOffer {
        rpc_min,
        rpc_max,
        required_features: h.features_required,
        optional_features: h.features & !h.features_required,
        release_digest,
        spawn_nonce,
    })
}

#[cfg(test)]
mod state_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;
    use crate::broker::state::MemoryStateStore;

    fn inv() -> InFlight {
        InFlight {
            hook: HookId::from_name("put.admit").unwrap(),
            invocation_id: vec![1],
            binding_set_generation: 1,
            allow: Allowlist::default(),
            invocation: 1,
            source: None,
            job: None,
            source_key: Vec::new(),
        }
    }

    fn cas(key: &[u8], expected: Option<u64>, value: &[u8]) -> Vec<u8> {
        proto::StateCasArgs {
            key: key.to_vec(),
            has_expected: expected.is_some(),
            expected_version: expected.unwrap_or(0),
            value: value.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn call(
        method: u16,
        args: &[u8],
        calls: &mut u32,
        store: &MemoryStateStore,
    ) -> Result<Vec<u8>, ExtError> {
        let stores = Stores {
            binding: Some(store),
            request: None,
        };
        dispatch_host(method, args, &inv(), &mut 0, calls, &mut false, stores)
    }

    /// SEAM-16 §3.12.4 (owner's ruling, 10 November 2026: value ≤ 61,440 B). The cap at its worst case, the longest
    /// key, a 16-byte invocation ID and the largest version varints, fits one default control frame in both
    /// directions: the `HOST_CALL` carrying the exchange and the `HOST_RESULT` answering a `state_get` of that value.
    #[test]
    fn a_state_call_at_the_value_cap_with_the_longest_key_fits_one_control_frame() {
        let key = vec![b'k'; state::MAX_STATE_KEY];
        let call = proto::HostCall {
            invocation_id: vec![0xFF; 16],
            method: u32::from(METHOD_STATE_CAS),
            args: cas(&key, Some(u64::MAX), &vec![0xFF; state::MAX_STATE_VALUE]),
            extensions: Default::default(),
        };
        let answer = proto::HostResult {
            status: String::new(),
            value: proto::StateGetValue {
                found: true,
                version: u64::MAX,
                value: vec![0xFF; state::MAX_STATE_VALUE],
                extensions: Default::default(),
            }
            .encode_to_vec(),
            extensions: Default::default(),
        };
        for (what, len) in [
            ("HOST_CALL", call.encoded_len()),
            ("HOST_RESULT", answer.encoded_len()),
        ] {
            assert!(
                len <= DEFAULT_MAX_CONTROL_BODY as usize,
                "{what} at the cap is {len} B, over one control frame"
            );
        }
        assert!(
            call.args.len() <= STATE_MAX_ARGS,
            "and it is read, not refused on size"
        );
    }

    /// DENY: args past `STATE_MAX_ARGS` are refused before they are read, and a 61,441-byte value (the cap + 1) inside
    /// args under that bound is refused after; nothing is stored. PRESERVE: a value of exactly the cap, 61,440 bytes,
    /// with a 256-byte key is stored at version 1.
    #[test]
    fn args_and_values_over_the_bound_are_refused_before_the_store() {
        let s = MemoryStateStore::new();
        let mut n = 0;
        let over_args = vec![0u8; STATE_MAX_ARGS + 1];
        assert_eq!(
            call(METHOD_STATE_GET, &over_args, &mut n, &s),
            Err(ExtError::WorkerResourceExceeded)
        );
        assert_eq!(
            call(METHOD_STATE_CAS, &over_args, &mut n, &s),
            Err(ExtError::WorkerResourceExceeded)
        );
        let big = cas(b"k", None, &vec![7; state::MAX_STATE_VALUE + 1]);
        assert!(
            big.len() <= STATE_MAX_ARGS,
            "read, then refused on the value"
        );
        assert_eq!(
            call(METHOD_STATE_CAS, &big, &mut n, &s),
            Err(ExtError::WorkerResourceExceeded)
        );
        assert!(s.is_empty());
        let key = vec![b'k'; state::MAX_STATE_KEY];
        let max = cas(&key, None, &vec![7; state::MAX_STATE_VALUE]);
        let v = proto::StateCasValue::decode(
            call(METHOD_STATE_CAS, &max, &mut n, &s).unwrap().as_slice(),
        )
        .unwrap();
        assert_eq!((v.swapped, v.version), (true, 1));
    }

    /// DENY: without a store both methods are `EXT_UNSUPPORTED` (never a fake success) and are not counted.
    #[test]
    fn no_store_is_unsupported() {
        let none = Stores {
            binding: None,
            request: None,
        };
        let mut n = 0;
        for m in [METHOD_STATE_GET, METHOD_STATE_CAS] {
            assert_eq!(
                dispatch_host(
                    m,
                    &cas(b"k", None, b"v"),
                    &inv(),
                    &mut 0,
                    &mut n,
                    &mut false,
                    none
                ),
                Err(ExtError::Unsupported)
            );
        }
        assert_eq!(n, 0);
    }

    /// S3.8 correlated state (SEAM-16 §3.11). ALLOW: with no binding store, the request context answers its
    /// correlation key, and a binding store set too still answers every other key. DENY: another key with no binding
    /// store is `EXT_UNSUPPORTED`, and the context's key never reaches the binding store.
    #[test]
    fn the_request_context_answers_its_correlation_key_only() {
        let corr = [0x5A; 16];
        let request = RequestState::new(corr).unwrap();
        let only = Stores {
            binding: None,
            request: Some(&request),
        };
        let mut n = 0;
        let cas_ok = dispatch_host(
            METHOD_STATE_CAS,
            &cas(&corr, None, b"v"),
            &inv(),
            &mut 0,
            &mut n,
            &mut false,
            only,
        );
        assert!(cas_ok.is_ok(), "{cas_ok:?}");
        assert_eq!(request.get(&corr), Ok(Some((1, b"v".to_vec()))));
        assert_eq!(
            dispatch_host(
                METHOD_STATE_CAS,
                &cas(b"k", None, b"v"),
                &inv(),
                &mut 0,
                &mut n,
                &mut false,
                only
            ),
            Err(ExtError::Unsupported)
        );
        let binding = MemoryStateStore::new();
        let both = Stores {
            binding: Some(&binding),
            request: Some(&request),
        };
        let other = dispatch_host(
            METHOD_STATE_CAS,
            &cas(b"k", None, b"w"),
            &inv(),
            &mut 0,
            &mut n,
            &mut false,
            both,
        );
        assert!(other.is_ok(), "{other:?}");
        assert_eq!(binding.get(b"k"), Ok(Some((1, b"w".to_vec()))));
        assert_eq!(
            binding.get(&corr),
            Ok(None),
            "the context's key never reaches the binding store"
        );
    }

    /// A binding store that refuses every call with one code.
    struct Refusing(ExtError);

    impl StateStore for Refusing {
        fn get(&self, _key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError> {
            Err(self.0)
        }

        fn compare_exchange(
            &self,
            _key: &[u8],
            _expected: Option<u64>,
            _value: &[u8],
        ) -> Result<CasOutcome, ExtError> {
            Err(self.0)
        }
    }

    /// The state-fault mark (what makes an `object.committed` delivery undelivered). DENY: a store that is unavailable
    /// (or answers any other host-side failure) marks the call, `state_get` and `state_compare_exchange` alike, and the
    /// worker still gets the store's code. ALLOW: a version mismatch, a refusal the worker caused (a key, value or store
    /// limit), a suspended binding and a session-side refusal (no store) mark nothing.
    #[test]
    fn only_a_host_side_store_failure_marks_a_state_fault() {
        let get = proto::StateGetArgs {
            key: b"k".to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec();
        let run = |m: u16, args: &[u8], store: Option<&dyn StateStore>| {
            let mut fault = false;
            let r = dispatch_host(
                m,
                args,
                &inv(),
                &mut 0,
                &mut 0,
                &mut fault,
                Stores {
                    binding: store,
                    request: None,
                },
            );
            (r.err(), fault)
        };
        for e in [
            ExtError::DependencyUnavailable,
            ExtError::ProviderUnavailable,
            ExtError::HookTimeout,
        ] {
            let down = Refusing(e);
            assert_eq!(run(METHOD_STATE_GET, &get, Some(&down)), (Some(e), true));
            assert_eq!(
                run(METHOD_STATE_CAS, &cas(b"k", None, b"v"), Some(&down)),
                (Some(e), true)
            );
        }
        for e in [ExtError::WorkerResourceExceeded, ExtError::BindingSuspended] {
            let refused = Refusing(e);
            assert_eq!(
                run(METHOD_STATE_GET, &get, Some(&refused)),
                (Some(e), false)
            );
            assert_eq!(
                run(METHOD_STATE_CAS, &cas(b"k", None, b"v"), Some(&refused)),
                (Some(e), false)
            );
        }
        let healthy = MemoryStateStore::new();
        assert_eq!(
            run(METHOD_STATE_CAS, &cas(b"k", None, b"v"), Some(&healthy)),
            (None, false)
        );
        assert_eq!(
            run(METHOD_STATE_CAS, &cas(b"k", Some(9), b"w"), Some(&healthy)),
            (None, false),
            "a version mismatch is an answer"
        );
        assert_eq!(healthy.get(b"k"), Ok(Some((1, b"v".to_vec()))));
        assert_eq!(
            run(METHOD_STATE_GET, &get, None),
            (Some(ExtError::Unsupported), false)
        );
    }

    /// The correlation the broker may send: empty or 16 bytes, not all zero.
    #[test]
    fn a_correlation_is_empty_or_sixteen_non_zero_bytes() {
        assert!(correlation_ok(&[]));
        assert!(correlation_ok(&[0xAB; 16]));
        let mut one = [0u8; 16];
        one[15] = 1;
        assert!(correlation_ok(&one));
        for bad in [&[1u8; 1][..], &[1; 15], &[1; 17], &[0; 16]] {
            assert!(!correlation_ok(bad), "{} bytes", bad.len());
        }
    }
}

#[cfg(test)]
mod metric_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use std::time::{Duration, Instant};

    use nv_stx_types::id::BindingId;

    use super::*;
    use crate::broker::metrics::{
        DeclaredMetric, METRIC_EVENTS_PER_WINDOW, METRIC_WINDOW, MetricKind,
    };

    fn set() -> DeclaredMetrics {
        DeclaredMetrics::new(
            BindingId::from_bytes([9; 16]).unwrap(),
            vec![
                DeclaredMetric {
                    name: "rows".to_owned(),
                    kind: MetricKind::Counter,
                },
                DeclaredMetric {
                    name: "depth".to_owned(),
                    kind: MetricKind::Gauge,
                },
            ],
        )
        .unwrap()
    }

    fn args(name: &str, value: i64, kind: u32) -> Vec<u8> {
        proto::EmitMetricArgs {
            name: name.to_owned(),
            value,
            kind,
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    /// One call's answer: `Ok` (an empty value), or the status and whether the session ends.
    fn call(
        a: &[u8],
        set: Option<&DeclaredMetrics>,
        calls: &mut u32,
        rate: &mut MetricRate,
        gate: &mut CallGate,
        now: Instant,
    ) -> Result<(), (ExtError, bool)> {
        match host_emit_metric(a, set, calls, rate, gate, now) {
            Answer::Reply(Ok(v)) => {
                assert!(v.is_empty(), "the OK answer has no value");
                Ok(())
            }
            Answer::Reply(Err(e)) => Err((e, false)),
            Answer::Terminate(e) => Err((e, true)),
            Answer::ReplyData(_) => panic!("emit_metric never answers with DATA"),
        }
    }

    /// The SEAM-16 owner's clarification (10 November 2026), on a fixed clock: 256 events in a window pass, the 257th
    /// in the same window is `EXT_WORKER_RESOURCE_EXCEEDED` (not a denial: the gate's count is untouched) and is counted
    /// as dropped; the first event of the next window passes and carries the drop.
    #[test]
    fn the_257th_event_in_a_window_is_refused_not_denied_and_counted() {
        let (s, mut rate, mut gate) = (set(), MetricRate::default(), CallGate::default());
        let t0 = Instant::now();
        let ok = args("rows", 3, 1);
        for i in 0..METRIC_EVENTS_PER_WINDOW {
            // a fresh invocation every 64 calls, as the per-invocation cap requires
            let mut calls = i % METRIC_CALLS_PER_INVOCATION;
            assert_eq!(
                call(&ok, Some(&s), &mut calls, &mut rate, &mut gate, t0),
                Ok(()),
                "{i}"
            );
        }
        let mut calls = 0;
        let late = t0 + METRIC_WINDOW - Duration::from_millis(1);
        assert_eq!(
            call(&ok, Some(&s), &mut calls, &mut rate, &mut gate, late),
            Err((ExtError::WorkerResourceExceeded, false))
        );
        assert_eq!(rate.pending(), (1, 0));
        // not a denial: two undeclared names still leave the session open (the third denial would end it)
        for _ in 0..2 {
            assert_eq!(
                call(
                    &args("nope", 1, 1),
                    Some(&s),
                    &mut calls,
                    &mut rate,
                    &mut gate,
                    late
                ),
                Err((ExtError::CapabilityDenied, false))
            );
        }
        assert_eq!(rate.pending(), (1, 2));
        assert_eq!(
            call(
                &ok,
                Some(&s),
                &mut calls,
                &mut rate,
                &mut gate,
                t0 + METRIC_WINDOW
            ),
            Ok(())
        );
        assert_eq!(rate.pending(), (0, 0), "the next event carried the counts");
    }

    /// DENY, each counted as refused and none a denial: a kind that is not the declared one (also 0 and 3), a negative
    /// counter delta, args over 128 bytes (before they are read), args that do not read, and the 65th call of an
    /// invocation. ALLOW twins: the declared kinds, a counter delta of 0 and i64::MAX, a gauge of i64::MIN.
    #[test]
    fn bounds_are_refused_and_counted_never_denied() {
        let (s, mut rate, mut gate) = (set(), MetricRate::default(), CallGate::default());
        let now = Instant::now();
        let mut calls = 0;
        let mut go =
            |a: &[u8], calls: &mut u32| call(a, Some(&s), calls, &mut rate, &mut gate, now);
        let refused = Err((ExtError::WorkerResourceExceeded, false));
        for (what, a) in [
            ("a counter sent as a gauge", args("rows", 1, 2)),
            ("a gauge sent as a counter", args("depth", 1, 1)),
            ("kind 0", args("rows", 1, 0)),
            ("kind 3", args("rows", 1, 3)),
            ("a negative counter delta", args("rows", -1, 1)),
            ("i64::MIN as a counter", args("rows", i64::MIN, 1)),
            ("over 128 bytes", vec![0x0A; METRIC_MAX_ARGS + 1]),
            ("undecodable", vec![0x0A, 0x7F]),
        ] {
            assert_eq!(go(&a, &mut calls), refused, "{what}");
        }
        for a in [
            args("rows", 0, 1),
            args("rows", i64::MAX, 1),
            args("depth", i64::MIN, 2),
            args("depth", -5, 2),
        ] {
            assert_eq!(go(&a, &mut calls), Ok(()));
        }
        let mut calls = METRIC_CALLS_PER_INVOCATION - 1;
        assert_eq!(go(&args("rows", 1, 1), &mut calls), Ok(()), "the 64th");
        assert_eq!(go(&args("rows", 1, 1), &mut calls), refused, "the 65th");
        assert_eq!(
            rate.pending(),
            (0, 1),
            "the eight above were carried by the first accepted event"
        );
        assert_eq!(
            gate.deny(),
            CallDecision::Deny(ExtError::CapabilityDenied),
            "no denial was counted"
        );
    }

    /// DENY: an undeclared name is `EXT_CAPABILITY_DENIED` and the third ends the session; without a set the method is
    /// `EXT_UNSUPPORTED` and nothing is counted.
    #[test]
    fn undeclared_names_are_denials_and_no_set_is_unsupported() {
        let (s, mut rate, mut gate) = (set(), MetricRate::default(), CallGate::default());
        let now = Instant::now();
        let mut calls = 0;
        assert_eq!(
            call(
                &args("rows", 1, 1),
                None,
                &mut calls,
                &mut rate,
                &mut gate,
                now
            ),
            Err((ExtError::Unsupported, false))
        );
        assert_eq!((calls, rate.pending()), (0, (0, 0)));
        for (name, end) in [("Rows", false), ("rows_", false), ("nvstx_rows", true)] {
            assert_eq!(
                call(
                    &args(name, 1, 1),
                    Some(&s),
                    &mut calls,
                    &mut rate,
                    &mut gate,
                    now
                ),
                Err((ExtError::CapabilityDenied, end)),
                "{name}"
            );
        }
        assert_eq!(rate.pending(), (0, 3));
    }
}

/// S4.23 slice 2 piece A: 0x0011 `egress_request` at the session boundary, against a recording [`Egress`]. ALLOW: a
/// granted profile reaches the egress with exactly the worker's destination, id and body, and its status comes back.
/// DENY: the allowlist without `egress:https-webhook-v1` (or naming another profile) never reaches the egress; no egress
/// is `EXT_UNSUPPORTED`; a destination the egress refuses is a counted denial (the third ends the session); bounds.
#[cfg(test)]
mod egress_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use std::sync::{Arc, Mutex};

    use nv_stx_extension_api::capability::CapabilityName;

    use super::*;
    use crate::broker::egress::PROFILE_HTTPS_WEBHOOK_V1;

    type Seen = Arc<Mutex<Vec<(String, String, String, Vec<u8>)>>>;

    /// Records each request; answers 204 for `ours`, `EXT_CAPABILITY_DENIED` for anything else.
    struct Recording(Seen);

    impl Egress for Recording {
        fn request(
            &self,
            profile: &str,
            destination: &str,
            delivery_id: &str,
            body: &[u8],
            _deadline: Instant,
        ) -> Result<u16, ExtError> {
            self.0.lock().unwrap().push((
                profile.to_owned(),
                destination.to_owned(),
                delivery_id.to_owned(),
                body.to_vec(),
            ));
            if destination == "ours" {
                Ok(204)
            } else {
                Err(ExtError::CapabilityDenied)
            }
        }
    }

    fn args(profile: &str, destination: &str, id: &str, body: &[u8]) -> Vec<u8> {
        proto::EgressRequestArgs {
            profile: profile.to_owned(),
            destination: destination.to_owned(),
            delivery_id: id.to_owned(),
            body: body.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn allow(caps: &[&str]) -> Allowlist {
        let set = CapabilitySet::from_names(caps.iter().map(|c| CapabilityName::new(c).unwrap()));
        Allowlist::compute(&set, false)
    }

    /// One call through the allowlist and the method, as `host_call` dispatches it: the decoded status on OK, or the
    /// status and whether the session ends.
    fn call(
        allow: &Allowlist,
        a: &[u8],
        egress: Option<&dyn Egress>,
        calls: &mut u32,
        gate: &mut CallGate,
    ) -> Result<u32, (ExtError, bool)> {
        let answer = match gate.check(allow, METHOD_EGRESS, target_of(METHOD_EGRESS, a)) {
            CallDecision::Allow => {
                host_egress(a, egress, calls, gate, Some(soon()), &mut false, &mut 0)
            }
            CallDecision::Deny(e) => Answer::Reply(Err(e)),
            CallDecision::Terminate(e) => Answer::Terminate(e),
        };
        decoded(answer)
    }

    fn decoded(answer: Answer) -> Result<u32, (ExtError, bool)> {
        match answer {
            Answer::Reply(Ok(v)) => Ok(proto::EgressRequestValue::decode(v.as_slice())
                .unwrap()
                .status),
            Answer::Reply(Err(e)) => Err((e, false)),
            Answer::Terminate(e) => Err((e, true)),
            Answer::ReplyData(_) => panic!("egress_request never answers with DATA"),
        }
    }

    /// An invocation deadline no test here reaches.
    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// Records the deadline each request was given, and answers 204.
    struct Deadlines(Arc<Mutex<Vec<Instant>>>);

    impl Egress for Deadlines {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &[u8],
            deadline: Instant,
        ) -> Result<u16, ExtError> {
            self.0.lock().unwrap().push(deadline);
            Ok(204)
        }
    }

    /// S4.23 piece B (review M1): ALLOW, the egress gets half of what the invocation has left, so the worker has time
    /// to count the outcome; DENY, with no time left or no invocation deadline nothing is asked and the answer is
    /// `EXT_DEPENDENCY_UNAVAILABLE` (never a dial past the deadline).
    #[test]
    fn the_egress_gets_half_of_what_the_invocation_has_left() {
        let given = Arc::new(Mutex::new(Vec::new()));
        let e = Deadlines(given.clone());
        let a = args(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev-1", b"{}");
        let mut gate = CallGate::default();
        let before = Instant::now();
        let until = before + Duration::from_secs(2);
        let mut calls = 0;
        assert_eq!(
            decoded(host_egress(
                &a,
                Some(&e),
                &mut calls,
                &mut gate,
                Some(until),
                &mut false,
                &mut 0
            )),
            Ok(204)
        );
        let d = given.lock().unwrap()[0];
        // half of what was left when it was asked: from 1 s after `before`, and well before `until`
        assert!(
            d >= before + Duration::from_secs(1) && d < until - Duration::from_millis(500),
            "{d:?}"
        );
        for until in [Some(Instant::now()), None] {
            let mut calls = 0;
            assert_eq!(
                decoded(host_egress(
                    &a,
                    Some(&e),
                    &mut calls,
                    &mut gate,
                    until,
                    &mut false,
                    &mut 0
                )),
                Err((ExtError::DependencyUnavailable, false))
            );
        }
        assert_eq!(given.lock().unwrap().len(), 1, "no time left: never asked");
    }

    /// Answers the status its destination names (`s204`, `s500`, ...); `EXT_DEPENDENCY_UNAVAILABLE` (no answer) for
    /// any other name.
    struct Statuses;

    impl Egress for Statuses {
        fn request(
            &self,
            _: &str,
            destination: &str,
            _: &str,
            _: &[u8],
            _: Instant,
        ) -> Result<u16, ExtError> {
            destination
                .strip_prefix('s')
                .and_then(|s| s.parse().ok())
                .ok_or(ExtError::DependencyUnavailable)
        }
    }

    /// S4.23 piece C. ALLOW: a 2xx leaves the invocation delivered. DENY: a 3xx, 4xx or 5xx answer, no answer, no
    /// egress and a bound refusal each mark it undelivered, and a later 2xx in the same invocation never clears an
    /// earlier failure.
    #[test]
    fn an_invocation_is_undelivered_unless_every_egress_answered_2xx() {
        let one = |dest: &str, egress: Option<&dyn Egress>, undelivered: &mut bool| {
            let (mut calls, mut gate) = (0, CallGate::default());
            let a = args(PROFILE_HTTPS_WEBHOOK_V1, dest, "ev-1", b"{}");
            let _ = host_egress(
                &a,
                egress,
                &mut calls,
                &mut gate,
                Some(soon()),
                undelivered,
                &mut 0,
            );
        };
        for dest in ["s200", "s204", "s299"] {
            let mut u = false;
            one(dest, Some(&Statuses), &mut u);
            assert!(!u, "{dest}: delivered");
        }
        for dest in ["s199", "s302", "s404", "s500", "silent"] {
            let mut u = false;
            one(dest, Some(&Statuses), &mut u);
            assert!(u, "{dest}: undelivered");
        }
        let mut u = false;
        one("s204", None, &mut u);
        assert!(u, "no egress: undelivered");
        let mut u = false;
        one("Not-A-Name", Some(&Statuses), &mut u);
        assert!(u, "a refused name: undelivered");
        // a failure, then a 2xx in the same invocation: still undelivered
        let mut u = false;
        one("s503", Some(&Statuses), &mut u);
        one("s204", Some(&Statuses), &mut u);
        assert!(u, "a later 2xx never clears an earlier failure");
    }

    /// WP-D2-04 task 7 (SEAM-16 §3.25, INV-EXT-61): `plugin.egress_bytes` is the body bytes the broker sent and got an
    /// answer to, whatever the status. DENY: a request with no answer, no egress, a refused name or a body over the
    /// bound adds nothing.
    #[test]
    fn egress_bytes_count_only_what_the_broker_sent_and_got_answered() {
        let one = |dest: &str, egress: Option<&dyn Egress>, body: &[u8], sent: &mut u64| {
            let (mut calls, mut gate) = (0, CallGate::default());
            let a = args(PROFILE_HTTPS_WEBHOOK_V1, dest, "ev-1", body);
            let _ = host_egress(
                &a,
                egress,
                &mut calls,
                &mut gate,
                Some(soon()),
                &mut false,
                sent,
            );
        };
        let mut sent = 0;
        one("s204", Some(&Statuses), b"{\"a\":1}", &mut sent);
        one("s500", Some(&Statuses), b"{}", &mut sent);
        assert_eq!(sent, 7 + 2, "answered: counted, a 5xx too (the bytes left)");
        one("silent", Some(&Statuses), b"{\"never\":1}", &mut sent);
        one("s204", None, b"{\"never\":1}", &mut sent);
        one("Not-A-Name", Some(&Statuses), b"{\"never\":1}", &mut sent);
        one(
            "s204",
            Some(&Statuses),
            &vec![b'x'; egress::MAX_BODY + 1],
            &mut sent,
        );
        assert_eq!(sent, 9, "nothing answered: nothing counted");
    }

    #[test]
    fn a_granted_request_reaches_the_egress_and_answers_its_status() {
        let seen = Seen::default();
        let e = Recording(Arc::clone(&seen));
        let (mut calls, mut gate) = (0, CallGate::default());
        let a = allow(&["egress:https-webhook-v1"]);
        let body = br#"{"specversion":"1.0"}"#;
        assert_eq!(
            call(
                &a,
                &args(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev-1", body),
                Some(&e),
                &mut calls,
                &mut gate
            ),
            Ok(204)
        );
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[(
                PROFILE_HTTPS_WEBHOOK_V1.to_owned(),
                "ours".to_owned(),
                "ev-1".to_owned(),
                body.to_vec()
            )]
        );
    }

    /// DENY: without `egress:https-webhook-v1`, or with only another profile granted, or naming another profile under
    /// the granted one, the call is `EXT_CAPABILITY_DENIED` and the egress is never asked; the third denial ends the
    /// session.
    #[test]
    fn the_allowlist_gates_the_profile_before_the_egress_is_asked() {
        let seen = Seen::default();
        let e = Recording(Arc::clone(&seen));
        let ok = args(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev-1", b"{}");
        let other = args("s3-replica-v1", "ours", "ev-1", b"{}");
        for (caps, a) in [
            (&["log.emit"][..], &ok),
            (&["egress:s3-replica-v1"][..], &ok),
            (&["egress:https-webhook-v1"][..], &other),
        ] {
            let (mut calls, mut gate) = (0, CallGate::default());
            assert_eq!(
                call(&allow(caps), a, Some(&e), &mut calls, &mut gate),
                Err((ExtError::CapabilityDenied, false)),
                "{caps:?}"
            );
        }
        // malformed args give no target, so the targeted method is denied, not dispatched
        let (mut calls, mut gate) = (0, CallGate::default());
        let granted = allow(&["egress:https-webhook-v1"]);
        assert_eq!(
            call(&granted, &[0xff, 0xff], Some(&e), &mut calls, &mut gate),
            Err((ExtError::CapabilityDenied, false))
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "the egress was never asked"
        );
    }

    /// DENY: no egress is `EXT_UNSUPPORTED`, never a fake delivery; a destination the egress refuses is a counted
    /// denial and the third ends the session; past four calls in one invocation, an unnamed or malformed destination,
    /// and a body over 32 KiB are `EXT_WORKER_RESOURCE_EXCEEDED` and never reach the egress.
    #[test]
    fn refusals_are_unsupported_counted_or_bounded() {
        let a = allow(&["egress:https-webhook-v1"]);
        let ok = args(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev-1", b"{}");
        let (mut calls, mut gate) = (0, CallGate::default());
        assert_eq!(
            call(&a, &ok, None, &mut calls, &mut gate),
            Err((ExtError::Unsupported, false))
        );
        let seen = Seen::default();
        let e = Recording(Arc::clone(&seen));
        let mut gate = CallGate::default();
        let theirs = args(PROFILE_HTTPS_WEBHOOK_V1, "theirs", "ev-1", b"{}");
        for end in [false, false, true] {
            let mut calls = 0;
            assert_eq!(
                call(&a, &theirs, Some(&e), &mut calls, &mut gate),
                Err((ExtError::CapabilityDenied, end))
            );
        }
        let before = seen.lock().unwrap().len();
        let (mut calls, mut gate) = (0, CallGate::default());
        for _ in 0..egress::CALLS_PER_INVOCATION {
            assert_eq!(call(&a, &ok, Some(&e), &mut calls, &mut gate), Ok(204));
        }
        assert_eq!(
            call(&a, &ok, Some(&e), &mut calls, &mut gate),
            Err((ExtError::WorkerResourceExceeded, false))
        );
        let big = vec![b'x'; egress::MAX_BODY + 1];
        for bad in [
            args(PROFILE_HTTPS_WEBHOOK_V1, "", "ev-1", b"{}"),
            args(
                PROFILE_HTTPS_WEBHOOK_V1,
                "https://evil.example/",
                "ev-1",
                b"{}",
            ),
            args(PROFILE_HTTPS_WEBHOOK_V1, "Ours", "ev-1", b"{}"),
            args(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev-1", &big),
        ] {
            let (mut calls, mut gate) = (0, CallGate::default());
            assert_eq!(
                call(&a, &bad, Some(&e), &mut calls, &mut gate),
                Err((ExtError::WorkerResourceExceeded, false))
            );
        }
        assert_eq!(
            seen.lock().unwrap().len(),
            before + egress::CALLS_PER_INVOCATION as usize,
            "only the bounded calls reached the egress"
        );
    }
}

/// S3.4 job context (0x0009 `heartbeat`, 0x0008 `checkpoint`) at the broker's handle boundary, against a recording
/// [`JobLease`]. ALLOW: the invocation's own Job handle reaches the port. DENY, the port never asked: a forged handle, a
/// Source handle presented as the Job handle, a Job handle of another session, a handle once the invocation ended, a
/// call in an invocation that delivers no job; and the bounds. A port that answers `EXT_LEASE_FENCED` (the
/// coordinator's record moved on) gives the worker that status.
#[cfg(test)]
mod job_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;
    use std::sync::Mutex;

    const TAG: u64 = 7;

    #[derive(Default)]
    struct Recording {
        calls: Mutex<Vec<String>>,
        fenced: bool,
    }

    impl JobLease for Recording {
        fn heartbeat(&self) -> Result<(), ExtError> {
            self.calls.lock().unwrap().push("heartbeat".to_owned());
            if self.fenced {
                Err(ExtError::LeaseFenced)
            } else {
                Ok(())
            }
        }

        fn checkpoint(&self, progress: &[u8]) -> Result<(), ExtError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("checkpoint {}", String::from_utf8_lossy(progress)));
            if self.fenced {
                Err(ExtError::LeaseFenced)
            } else {
                Ok(())
            }
        }
    }

    /// A table with one Source and one Job handle issued to invocation 1, and that invocation's view.
    fn issued() -> (HandleTable, InFlight, Handle, Handle) {
        let mut table = HandleTable::new(HANDLE_SLOTS);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let source = table.issue(HandleKind::Source, 1, later, now).unwrap();
        let job = table.issue(HandleKind::Job, 1, later, now).unwrap();
        let inv = InFlight {
            hook: HookId::from_name("object.committed").unwrap(),
            invocation_id: vec![1],
            binding_set_generation: 1,
            allow: Allowlist::default(),
            invocation: 1,
            source: None,
            job: Some(job),
            source_key: b"photos/a.jpg".to_vec(),
        };
        (table, inv, source, job)
    }

    fn heartbeat_args(handle: &[u8]) -> Vec<u8> {
        proto::HeartbeatArgs {
            job_handle: handle.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn checkpoint_args(handle: &[u8], progress: &[u8]) -> Vec<u8> {
        proto::CheckpointArgs {
            job_handle: handle.to_vec(),
            progress: progress.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn job(
        method: u16,
        args: &[u8],
        table: &HandleTable,
        inv: &InFlight,
        lease: Option<&dyn JobLease>,
    ) -> Result<Vec<u8>, ExtError> {
        host_job(method, args, inv, table, TAG, lease, Instant::now())
    }

    #[test]
    fn the_invocations_job_handle_reaches_the_lease() {
        let (table, inv, _, h) = issued();
        let lease = Recording::default();
        let r = handles::handle_ref(h, TAG);
        assert_eq!(
            job(
                METHOD_HEARTBEAT,
                &heartbeat_args(&r),
                &table,
                &inv,
                Some(&lease)
            ),
            Ok(Vec::new())
        );
        let half = checkpoint_args(&r, b"half");
        assert_eq!(
            job(METHOD_CHECKPOINT, &half, &table, &inv, Some(&lease)),
            Ok(Vec::new())
        );
        let at_cap = checkpoint_args(&r, &[b'p'; job::MAX_CHECKPOINT]);
        assert_eq!(
            job(METHOD_CHECKPOINT, &at_cap, &table, &inv, Some(&lease)),
            Ok(Vec::new())
        );
        let calls = lease.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[..2],
            ["heartbeat".to_owned(), "checkpoint half".to_owned()]
        );
    }

    #[test]
    fn a_fenced_lease_answers_ext_lease_fenced() {
        let (table, inv, _, h) = issued();
        let lease = Recording {
            fenced: true,
            ..Recording::default()
        };
        let r = handles::handle_ref(h, TAG);
        assert_eq!(
            job(
                METHOD_HEARTBEAT,
                &heartbeat_args(&r),
                &table,
                &inv,
                Some(&lease)
            ),
            Err(ExtError::LeaseFenced)
        );
        assert_eq!(
            job(
                METHOD_CHECKPOINT,
                &checkpoint_args(&r, b"x"),
                &table,
                &inv,
                Some(&lease)
            ),
            Err(ExtError::LeaseFenced)
        );
        assert_eq!(ExtError::LeaseFenced.code_name(), "EXT_LEASE_FENCED");
    }

    #[test]
    fn no_handle_but_the_invocations_own_job_handle_reaches_the_lease() {
        let (mut table, inv, source, h) = issued();
        let lease = Recording::default();
        let own = handles::handle_ref(h, TAG);
        // a Source handle, by its own kind byte and as a Job kind byte over the Source slot
        let src = handles::handle_ref(source, TAG);
        let mut src_as_job = src;
        src_as_job[0] = own[0];
        // another session's Job handle; forged slot, generation and length; empty
        let other_session = handles::handle_ref(h, TAG + 1);
        let mut other_slot = own;
        other_slot[4] ^= 0x01;
        let mut other_generation = own;
        other_generation[8] ^= 0x01;
        for bad in [
            &src[..],
            &src_as_job[..],
            &other_session[..],
            &other_slot[..],
            &other_generation[..],
            &own[..16],
            &[][..],
        ] {
            assert_eq!(
                job(
                    METHOD_HEARTBEAT,
                    &heartbeat_args(bad),
                    &table,
                    &inv,
                    Some(&lease)
                ),
                Err(ExtError::HandleInvalid),
                "{bad:?}"
            );
            assert_eq!(
                job(
                    METHOD_CHECKPOINT,
                    &checkpoint_args(bad, b"x"),
                    &table,
                    &inv,
                    Some(&lease)
                ),
                Err(ExtError::HandleInvalid),
                "{bad:?}"
            );
        }
        // an invocation that delivers no job: its view holds no Job handle and the call has no lease
        let no_job = InFlight {
            job: None,
            ..issued().1
        };
        assert_eq!(
            job(
                METHOD_HEARTBEAT,
                &heartbeat_args(&own),
                &table,
                &no_job,
                None
            ),
            Err(ExtError::HandleInvalid)
        );
        // once the invocation ended, its Job handle resolves nothing
        table.end_invocation(1);
        assert_eq!(
            job(
                METHOD_HEARTBEAT,
                &heartbeat_args(&own),
                &table,
                &inv,
                Some(&lease)
            ),
            Err(ExtError::HandleInvalid)
        );
        assert!(
            lease.calls.lock().unwrap().is_empty(),
            "the lease was never asked"
        );
    }

    #[test]
    fn job_calls_over_a_bound_are_refused_before_the_lease() {
        let (table, inv, _, h) = issued();
        let lease = Recording::default();
        let r = handles::handle_ref(h, TAG);
        let over = checkpoint_args(&r, &vec![b'p'; job::MAX_CHECKPOINT + 1]);
        assert_eq!(
            job(METHOD_CHECKPOINT, &over, &table, &inv, Some(&lease)),
            Err(ExtError::WorkerResourceExceeded)
        );
        let long = vec![0u8; HEARTBEAT_MAX_ARGS + 1];
        assert_eq!(
            job(METHOD_HEARTBEAT, &long, &table, &inv, Some(&lease)),
            Err(ExtError::WorkerResourceExceeded)
        );
        let critical = proto::HeartbeatArgs {
            job_handle: r.to_vec(),
            extensions: [(
                "x".to_owned(),
                proto::Extension {
                    critical: true,
                    value: Vec::new(),
                },
            )]
            .into_iter()
            .collect(),
        }
        .encode_to_vec();
        assert_eq!(
            job(METHOD_HEARTBEAT, &critical, &table, &inv, Some(&lease)),
            Err(ExtError::WorkerResourceExceeded)
        );
        assert!(lease.calls.lock().unwrap().is_empty());
    }

    /// The job-context methods are in an invocation's allowlist only when it delivers a job (SEAM-16 §3.12.4
    /// `Needs::JobContext`): a `put.admit` gate's, or a non-job `object.committed` delivery's, is denied them.
    #[test]
    fn the_job_methods_are_allowed_only_to_a_job_delivery() {
        let caps = CapabilitySet::from_names([]);
        let policy = HostPolicy::PerHook(caps);
        for hook in ["put.admit", "object.committed"] {
            let a = policy.for_hook(HookId::from_name(hook).unwrap(), false);
            assert!(
                !a.allows(METHOD_HEARTBEAT) && !a.allows(METHOD_CHECKPOINT),
                "{hook}"
            );
        }
        let a = policy.for_hook(HookId::from_name("object.committed").unwrap(), true);
        assert!(a.allows(METHOD_HEARTBEAT) && a.allows(METHOD_CHECKPOINT));
    }
}

/// S3.2 output methods (0x0003 `begin_output`, 0x0004 `write_output`, 0x0005 `finish_output`): the derived output a job
/// invocation stages through its lease. ALLOW and DENY on the destination grant (SEAM-14 INV-AUZ-36): the worker names
/// only the grant the host's lease names.
#[cfg(test)]
mod output_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;
    use nv_stx_extension_api::capability::CapabilityName;
    use std::sync::Mutex;

    const TAG: u64 = 7;
    const GRANT: [u8; 16] = [0xD8; 16];
    const KEY: &[u8] = b".nvstx-derived/a.txt";
    /// The worker's idempotency key the tests send unless they name another.
    const IDEM: [u8; 32] = [0x1D; 32];

    /// A host lease that names `grant`, plays the output port's grant-record checks (at begin and again at finish)
    /// and records what was opened and staged.
    #[derive(Default)]
    struct Staging {
        grant: Mutex<Option<[u8; 16]>>,
        /// The port's bound at begin; `None` answers `usize::MAX` (the broker clamps it to `MAX_OUTPUT_BODY`).
        bound: Option<usize>,
        /// The port's record check at begin refuses with this (a revoked or non-covering grant).
        refuse_open: Option<ExtError>,
        /// The grant's record was revoked (or changed) after begin: the port's recheck at finish refuses.
        revoked: std::sync::atomic::AtomicBool,
        /// The grant and key of each output the port was asked to open.
        opened: Mutex<Vec<([u8; 16], Vec<u8>)>>,
        staged: Mutex<Vec<DerivedOutput>>,
    }

    impl Staging {
        fn granted() -> Staging {
            Staging {
                grant: Mutex::new(Some(GRANT)),
                ..Staging::default()
            }
        }

        fn staged(&self) -> Vec<DerivedOutput> {
            self.staged.lock().unwrap().clone()
        }

        fn opened(&self) -> usize {
            self.opened.lock().unwrap().len()
        }
    }

    impl JobLease for Staging {
        fn heartbeat(&self) -> Result<(), ExtError> {
            Ok(())
        }

        fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
            Ok(())
        }

        fn output_grant(&self) -> Option<[u8; 16]> {
            *self.grant.lock().unwrap()
        }

        fn open_output(
            &self,
            grant: [u8; 16],
            key: &[u8],
            content_type: &[u8],
        ) -> Result<usize, ExtError> {
            let _ = content_type;
            if let Some(e) = self.refuse_open {
                return Err(e);
            }
            self.opened.lock().unwrap().push((grant, key.to_vec()));
            Ok(self.bound.unwrap_or(usize::MAX))
        }

        fn stage_output(&self, out: DerivedOutput) -> Result<(), ExtError> {
            if self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ExtError::CapabilityDenied);
            }
            self.staged.lock().unwrap().push(out);
            Ok(())
        }
    }

    /// One job invocation (number 1) of `object.committed` on `photos/a.jpg`, with its Job and Source handles.
    fn issued() -> (HandleTable, InFlight, Handle, Handle) {
        let mut table = HandleTable::new(HANDLE_SLOTS);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let source = table.issue(HandleKind::Source, 1, later, now).unwrap();
        let job = table.issue(HandleKind::Job, 1, later, now).unwrap();
        let inv = InFlight {
            hook: HookId::from_name("object.committed").unwrap(),
            invocation_id: vec![1],
            binding_set_generation: 1,
            allow: Allowlist::default(),
            invocation: 1,
            source: None,
            job: Some(job),
            source_key: b"photos/a.jpg".to_vec(),
        };
        (table, inv, source, job)
    }

    fn begin_args(job: &[u8], grant: &[u8], key: &[u8], content_type: &str) -> Vec<u8> {
        begin_args_keyed(job, grant, key, content_type, &IDEM)
    }

    fn begin_args_keyed(
        job: &[u8],
        grant: &[u8],
        key: &[u8],
        content_type: &str,
        idempotency_key: &[u8],
    ) -> Vec<u8> {
        proto::BeginOutputArgs {
            job_handle: job.to_vec(),
            destination_grant: grant.to_vec(),
            key: key.to_vec(),
            content_type: content_type.to_owned(),
            idempotency_key: idempotency_key.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn write_args(out: &[u8], data: &[u8]) -> Vec<u8> {
        proto::WriteOutputArgs {
            output_handle: out.to_vec(),
            data: data.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn finish_args(out: &[u8], sha256: &[u8]) -> Vec<u8> {
        proto::FinishOutputArgs {
            output_handle: out.to_vec(),
            sha256: sha256.to_vec(),
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    fn sha256(bytes: &[u8]) -> Vec<u8> {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
            .as_ref()
            .to_vec()
    }

    /// One output call of invocation `inv` with `slot`.
    struct Call<'a> {
        table: &'a HandleTable,
        inv: &'a InFlight,
        lease: Option<&'a dyn JobLease>,
    }

    impl Call<'_> {
        fn run(
            &self,
            method: u16,
            args: &[u8],
            slot: &mut OutputSlot,
        ) -> Result<Vec<u8>, ExtError> {
            self.run_counted(method, args, slot, &mut 0)
        }

        /// As [`Self::run`], adding the staged bytes to `staged` (WP-D2-04 task 7).
        fn run_counted(
            &self,
            method: u16,
            args: &[u8],
            slot: &mut OutputSlot,
            staged: &mut u64,
        ) -> Result<Vec<u8>, ExtError> {
            host_output(
                method,
                args,
                self.inv,
                self.table,
                TAG,
                self.lease,
                slot,
                DEFAULT_MAX_CONTROL_BODY as usize,
                Instant::now(),
                staged,
            )
        }

        /// `begin_output` under `grant`; the output handle on success.
        fn begin(
            &self,
            job: &[u8],
            grant: &[u8],
            slot: &mut OutputSlot,
        ) -> Result<Vec<u8>, ExtError> {
            let v = self.run(
                METHOD_BEGIN_OUTPUT,
                &begin_args(job, grant, KEY, "text/plain"),
                slot,
            )?;
            Ok(proto::BeginOutputValue::decode(v.as_slice())
                .unwrap()
                .output_handle)
        }
    }

    /// ALLOW: begin, two writes and finish stage exactly the bytes, key and content type, with each chunk's receipt and
    /// the staged length; the output is then closed.
    #[test]
    fn an_output_under_the_hosts_grant_is_staged_byte_for_byte() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        let out = call
            .begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot)
            .unwrap();
        assert_eq!(out.len(), OUTPUT_HANDLE_LEN);
        let receipt = |v: Vec<u8>| {
            let r = proto::WriteOutputValue::decode(v.as_slice()).unwrap();
            (r.offset, r.length)
        };
        assert_eq!(
            receipt(
                call.run(
                    METHOD_WRITE_OUTPUT,
                    &write_args(&out, b"hello, "),
                    &mut slot
                )
                .unwrap()
            ),
            (0, 7)
        );
        assert_eq!(
            receipt(
                call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"world"), &mut slot)
                    .unwrap()
            ),
            (7, 5)
        );
        assert!(lease.staged().is_empty(), "nothing is staged before finish");
        let v = call
            .run(
                METHOD_FINISH_OUTPUT,
                &finish_args(&out, &sha256(b"hello, world")),
                &mut slot,
            )
            .unwrap();
        assert_eq!(
            proto::FinishOutputValue::decode(v.as_slice())
                .unwrap()
                .length,
            12
        );
        assert_eq!(
            lease.staged(),
            [DerivedOutput {
                key: KEY.to_vec(),
                content_type: b"text/plain".to_vec(),
                body: b"hello, world".to_vec(),
            }]
        );
        // closed: its handle names nothing any more
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"!"), &mut slot),
            Err(ExtError::HandleInvalid)
        );
    }

    /// WP-D2-04 task 7 (SEAM-16 §3.25, INV-EXT-61): `plugin.output_bytes` is the length of the output the broker staged,
    /// counted at a successful `finish_output` only. DENY: bytes written but never staged (a bad digest, a grant the
    /// port's recheck refuses) add nothing.
    #[test]
    fn output_bytes_count_only_what_the_broker_staged() {
        let (table, inv, _, job) = issued();
        let job = handles::handle_ref(job, TAG);
        let mut staged = 0u64;
        let attempt = |lease: &Staging, body: &[u8], digest: &[u8], staged: &mut u64| {
            let call = Call {
                table: &table,
                inv: &inv,
                lease: Some(lease),
            };
            let mut slot = OutputSlot::Idle;
            let out = call.begin(&job, &GRANT, &mut slot).unwrap();
            call.run_counted(
                METHOD_WRITE_OUTPUT,
                &write_args(&out, body),
                &mut slot,
                staged,
            )
            .unwrap();
            call.run_counted(
                METHOD_FINISH_OUTPUT,
                &finish_args(&out, digest),
                &mut slot,
                staged,
            )
        };
        // ALLOW: a staged output counts its length
        let lease = Staging::granted();
        assert!(
            attempt(
                &lease,
                b"hello, world",
                &sha256(b"hello, world"),
                &mut staged
            )
            .is_ok()
        );
        assert_eq!(staged, 12);
        // DENY: a digest that does not match stages nothing and counts nothing
        let lease = Staging::granted();
        assert_eq!(
            attempt(&lease, b"abc", &sha256(b"other"), &mut staged),
            Err(ExtError::HookError)
        );
        // DENY: the port's recheck refuses the grant at finish: nothing staged, nothing counted
        let lease = Staging::granted();
        lease
            .revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            attempt(&lease, b"abcd", &sha256(b"abcd"), &mut staged),
            Err(ExtError::CapabilityDenied)
        );
        assert_eq!(staged, 12, "only the staged output was counted");
    }

    /// DENY: a worker never picks its grant. Another grant (or a short or empty one) is `EXT_CAPABILITY_DENIED` and
    /// opens nothing, so a later `begin_output` under the host's grant still opens the invocation's one output.
    #[test]
    fn a_grant_other_than_the_hosts_is_denied_and_opens_nothing() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let own = handles::handle_ref(job, TAG);
        let mut slot = OutputSlot::Idle;
        let mut other = GRANT;
        other[15] ^= 0x01;
        for bad in [&other[..], &GRANT[..15], &[][..]] {
            assert_eq!(
                call.begin(&own, bad, &mut slot),
                Err(ExtError::CapabilityDenied),
                "{bad:?}"
            );
            assert!(matches!(slot, OutputSlot::Idle), "nothing was opened");
        }
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"")),
            &mut slot,
        )
        .unwrap();
        assert_eq!(lease.staged().len(), 1);
    }

    /// DENY: a host whose lease names no grant (it publishes no derived output) answers `EXT_UNSUPPORTED`, never a fake
    /// success, and nothing is opened.
    #[test]
    fn a_host_that_names_no_grant_answers_unsupported() {
        let (table, inv, _, job) = issued();
        let lease = Staging::default();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        assert_eq!(
            call.begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot),
            Err(ExtError::Unsupported)
        );
        assert!(matches!(slot, OutputSlot::Idle));
        // the trait's default answers the same way, never staging
        struct Plain;
        impl JobLease for Plain {
            fn heartbeat(&self) -> Result<(), ExtError> {
                Ok(())
            }
            fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
                Ok(())
            }
        }
        let plain = Call {
            table: &table,
            inv: &inv,
            lease: Some(&Plain),
        };
        assert_eq!(
            plain.begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot),
            Err(ExtError::Unsupported)
        );
        assert_eq!(
            Plain.stage_output(DerivedOutput {
                key: KEY.to_vec(),
                content_type: Vec::new(),
                body: Vec::new(),
            }),
            Err(ExtError::Unsupported)
        );
    }

    /// DENY: a binding without `derived.create` is denied all three methods by its allowlist (`EXT_CAPABILITY_DENIED`
    /// before any of them runs); ALLOW: with it, all three are allowed, for a job delivery and for a hook whose byte
    /// access is none alike (the capability is non-body).
    #[test]
    fn the_output_methods_need_derived_create() {
        let methods = [
            METHOD_BEGIN_OUTPUT,
            METHOD_WRITE_OUTPUT,
            METHOD_FINISH_OUTPUT,
        ];
        let committed = HookId::from_name("object.committed").unwrap();
        let without =
            HostPolicy::PerHook(CapabilitySet::from_names([
                CapabilityName::new("log.emit").unwrap()
            ]))
            .for_hook(committed, true);
        let mut gate = CallGate::default();
        for m in methods {
            assert!(!without.allows(m), "{m:#06x}");
            assert!(
                matches!(
                    gate.check(&without, m, None),
                    CallDecision::Deny(ExtError::CapabilityDenied)
                        | CallDecision::Terminate(ExtError::CapabilityDenied)
                ),
                "{m:#06x}"
            );
        }
        let with = HostPolicy::PerHook(CapabilitySet::from_names([CapabilityName::new(
            "derived.create",
        )
        .unwrap()]))
        .for_hook(committed, true);
        assert!(methods.iter().all(|m| with.allows(*m)));
    }

    /// DENY: an invocation that is not a job (no Job handle, no lease), or any handle but the invocation's own Job
    /// handle, is `EXT_HANDLE_INVALID`; nothing is opened.
    #[test]
    fn only_the_invocations_own_job_handle_opens_an_output() {
        let (table, inv, source, job) = issued();
        let lease = Staging::granted();
        let own = handles::handle_ref(job, TAG);
        let mut slot = OutputSlot::Idle;
        let no_job = InFlight {
            job: None,
            ..issued().1
        };
        let not_a_job = Call {
            table: &table,
            inv: &no_job,
            lease: None,
        };
        assert_eq!(
            not_a_job.begin(&own, &GRANT, &mut slot),
            Err(ExtError::HandleInvalid)
        );
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let src = handles::handle_ref(source, TAG);
        let other_session = handles::handle_ref(job, TAG + 1);
        for bad in [&src[..], &other_session[..], &own[..16], &[][..]] {
            assert_eq!(
                call.begin(bad, &GRANT, &mut slot),
                Err(ExtError::HandleInvalid),
                "{bad:?}"
            );
        }
        assert!(matches!(slot, OutputSlot::Idle));
        assert!(lease.staged().is_empty());
    }

    /// DENY (SEAM-16 INV-EXT-35, owner's ruling Q5, [DESIGN] min(max_fanout, 1)): a second, distinct `begin_output`
    /// while one is open, or after it was finished, is `EXT_WORKER_RESOURCE_EXCEEDED` and asks the port nothing:
    /// another worker key, or the same worker key with another key or content type.
    #[test]
    fn a_second_distinct_output_in_one_invocation_is_refused() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let own = handles::handle_ref(job, TAG);
        let mut slot = OutputSlot::Idle;
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        let distinct = [
            begin_args_keyed(&own, &GRANT, KEY, "text/plain", &[0x2E; 32]),
            begin_args_keyed(&own, &GRANT, b".nvstx-derived/b.txt", "text/plain", &IDEM),
            begin_args_keyed(&own, &GRANT, KEY, "text/csv", &IDEM),
        ];
        for args in &distinct {
            assert_eq!(
                call.run(METHOD_BEGIN_OUTPUT, args, &mut slot),
                Err(ExtError::WorkerResourceExceeded)
            );
        }
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"")),
            &mut slot,
        )
        .unwrap();
        for args in &distinct {
            assert_eq!(
                call.run(METHOD_BEGIN_OUTPUT, args, &mut slot),
                Err(ExtError::WorkerResourceExceeded)
            );
        }
        assert_eq!(lease.opened(), 1, "the port was asked once");
        assert_eq!(lease.staged().len(), 1);
    }

    /// ALLOW (SEAM-16 owner's ruling Q2, INV-EXT-34): a repeated `begin_output` with the same worker key, grant, key
    /// and content type is the same output: the same handle, the port asked once, the bytes written so far kept, and
    /// one output staged. After finish, a repeat answers the same (closed) handle and opens nothing. DENY: an
    /// idempotency key that is not 32 bytes is refused as unreadable args and opens nothing.
    #[test]
    fn a_repeated_begin_with_the_same_worker_key_is_the_same_output() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let own = handles::handle_ref(job, TAG);
        let mut slot = OutputSlot::Idle;
        for bad in [&IDEM[..31], &[][..], &[0x1D; 33][..]] {
            assert_eq!(
                call.run(
                    METHOD_BEGIN_OUTPUT,
                    &begin_args_keyed(&own, &GRANT, KEY, "text/plain", bad),
                    &mut slot
                ),
                Err(ExtError::WorkerResourceExceeded),
                "{bad:?}"
            );
            assert!(matches!(slot, OutputSlot::Idle), "nothing was opened");
        }
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"ab"), &mut slot)
            .unwrap();
        assert_eq!(
            call.begin(&own, &GRANT, &mut slot).unwrap(),
            out,
            "same handle"
        );
        call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"c"), &mut slot)
            .unwrap();
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"abc")),
            &mut slot,
        )
        .unwrap();
        assert_eq!(call.begin(&own, &GRANT, &mut slot).unwrap(), out);
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"d"), &mut slot),
            Err(ExtError::HandleInvalid),
            "the repeat opens nothing: the output stays closed"
        );
        assert_eq!(lease.opened(), 1);
        assert_eq!(lease.staged().len(), 1);
        assert_eq!(lease.staged()[0].body, b"abc");
    }

    /// SEAM-16 owner's ruling Q2: the worker's key is scoped to one invocation. Two invocations (each a fresh slot, as
    /// `end_invocation` leaves it) whose worker sends the same key each open and stage their own output with a fresh
    /// handle; neither staged proposal carries the worker's key (the published key is the job's, kernel-derived: the
    /// storage half is `s32_two_events_with_one_worker_key_publish_under_different_kernel_keys`).
    #[test]
    fn the_same_worker_key_in_two_invocations_opens_two_outputs() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let own = handles::handle_ref(job, TAG);
        let mut handles_seen = Vec::new();
        for _ in 0..2 {
            let mut slot = OutputSlot::Idle;
            let out = call.begin(&own, &GRANT, &mut slot).unwrap();
            call.run(
                METHOD_FINISH_OUTPUT,
                &finish_args(&out, &sha256(b"")),
                &mut slot,
            )
            .unwrap();
            handles_seen.push(out);
        }
        assert_ne!(handles_seen[0], handles_seen[1]);
        assert_eq!((lease.opened(), lease.staged().len()), (2, 2));
        // a DerivedOutput is key, content type and body: no field for the worker's key to ride in
        let DerivedOutput {
            key,
            content_type,
            body,
        } = lease.staged()[0].clone();
        assert_eq!(
            (key.as_slice(), content_type.as_slice(), body.len()),
            (KEY, &b"text/plain"[..], 0)
        );
    }

    /// DENY (SEAM-16 owner's ruling Q1, INV-EXT-14): the grant is live at begin and revoked before finish: finish is
    /// `EXT_CAPABILITY_DENIED`, nothing is staged (so nothing can be published), and the output closes. The same when
    /// the host stops naming the grant begin checked. ALLOW: with the grant still live, the same calls stage.
    #[test]
    fn a_grant_revoked_between_begin_and_finish_stages_nothing() {
        let (table, inv, _, job) = issued();
        let own = handles::handle_ref(job, TAG);
        // ALLOW: live at begin and at finish
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"x"), &mut slot)
            .unwrap();
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"x")),
            &mut slot,
        )
        .unwrap();
        assert_eq!(lease.staged().len(), 1);
        // DENY: the record revoked between begin and finish (the port's recheck)
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"x"), &mut slot)
            .unwrap();
        lease
            .revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            call.run(
                METHOD_FINISH_OUTPUT,
                &finish_args(&out, &sha256(b"x")),
                &mut slot
            ),
            Err(ExtError::CapabilityDenied)
        );
        assert!(lease.staged().is_empty(), "nothing staged");
        assert!(matches!(slot, OutputSlot::Used(_)), "the output closed");
        // DENY: the host's pointer moved to another grant between begin and finish (the broker's own check)
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        *lease.grant.lock().unwrap() = Some([0xD9; 16]);
        assert_eq!(
            call.run(
                METHOD_FINISH_OUTPUT,
                &finish_args(&out, &sha256(b"")),
                &mut slot
            ),
            Err(ExtError::CapabilityDenied)
        );
        assert!(lease.staged().is_empty());
    }

    /// DENY (ruling Q1/Q3, INV-EXT-14): the port's record check at begin refuses (a grant revoked or not covering this
    /// output): `EXT_CAPABILITY_DENIED`, nothing opened, so a later write names nothing.
    #[test]
    fn a_grant_the_port_refuses_at_begin_opens_nothing() {
        let (table, inv, _, job) = issued();
        let lease = Staging {
            refuse_open: Some(ExtError::CapabilityDenied),
            ..Staging::granted()
        };
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        assert_eq!(
            call.begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot),
            Err(ExtError::CapabilityDenied)
        );
        assert!(matches!(slot, OutputSlot::Idle));
        assert!(lease.staged().is_empty());
    }

    /// SEAM-16 §3.12.4 (owner's ruling Q4): the output's bound is the port's (min(sink inline bound, 1 MiB,
    /// max_output_ratio × input)), clamped to `MAX_OUTPUT_BODY`. ALLOW: exactly the bound is written and staged.
    /// DENY: a chunk that would pass it is refused before the buffer grows, so the body stays at the bound.
    #[test]
    fn writes_past_the_ports_bound_are_refused_before_the_buffer_grows() {
        let (table, inv, _, job) = issued();
        let lease = Staging {
            bound: Some(10),
            ..Staging::granted()
        };
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        let out = call
            .begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot)
            .unwrap();
        call.run(
            METHOD_WRITE_OUTPUT,
            &write_args(&out, b"01234567"),
            &mut slot,
        )
        .unwrap();
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"89a"), &mut slot),
            Err(ExtError::WorkerResourceExceeded)
        );
        let OutputSlot::Open(o) = &slot else {
            panic!("still open")
        };
        assert_eq!(
            (o.bound, o.body.len()),
            (10, 8),
            "nothing of the refused chunk was kept"
        );
        call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"89"), &mut slot)
            .unwrap();
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"0123456789")),
            &mut slot,
        )
        .unwrap();
        assert_eq!(lease.staged()[0].body, b"0123456789");
        // a port bound above 1 MiB is clamped to MAX_OUTPUT_BODY
        let big = Staging {
            bound: Some(MAX_OUTPUT_BODY * 4),
            ..Staging::granted()
        };
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&big),
        };
        let mut slot = OutputSlot::Idle;
        call.begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot)
            .unwrap();
        let OutputSlot::Open(o) = &slot else {
            panic!("open")
        };
        assert_eq!(o.bound, MAX_OUTPUT_BODY);
    }

    /// DENY: a total past `MAX_OUTPUT_BODY`, args over the session's `max_control_body`, begin args over their bound or
    /// with an unknown critical extension: `EXT_WORKER_RESOURCE_EXCEEDED`, nothing appended. ALLOW: exactly
    /// `MAX_OUTPUT_BODY` in all is staged.
    #[test]
    fn writes_past_a_bound_are_refused() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let own = handles::handle_ref(job, TAG);
        let critical = proto::BeginOutputArgs {
            job_handle: own.to_vec(),
            destination_grant: GRANT.to_vec(),
            key: KEY.to_vec(),
            content_type: String::new(),
            idempotency_key: IDEM.to_vec(),
            extensions: [(
                "x".to_owned(),
                proto::Extension {
                    critical: true,
                    value: Vec::new(),
                },
            )]
            .into_iter()
            .collect(),
        }
        .encode_to_vec();
        let mut slot = OutputSlot::Idle;
        assert_eq!(
            call.run(METHOD_BEGIN_OUTPUT, &critical, &mut slot),
            Err(ExtError::WorkerResourceExceeded)
        );
        assert_eq!(
            call.run(
                METHOD_BEGIN_OUTPUT,
                &vec![0u8; BEGIN_OUTPUT_MAX_ARGS + 1],
                &mut slot
            ),
            Err(ExtError::WorkerResourceExceeded)
        );
        let out = call.begin(&own, &GRANT, &mut slot).unwrap();
        // a chunk under the frame bound, 32 times: exactly MAX_OUTPUT_BODY
        let chunk = vec![b'a'; MAX_OUTPUT_BODY / 32];
        for _ in 0..32 {
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, &chunk), &mut slot)
                .unwrap();
        }
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"z"), &mut slot),
            Err(ExtError::WorkerResourceExceeded)
        );
        let over_frame = write_args(&out, &vec![b'a'; DEFAULT_MAX_CONTROL_BODY as usize]);
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &over_frame, &mut slot),
            Err(ExtError::WorkerResourceExceeded)
        );
        let all = vec![b'a'; MAX_OUTPUT_BODY];
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(&all)),
            &mut slot,
        )
        .unwrap();
        assert_eq!(lease.staged()[0].body.len(), MAX_OUTPUT_BODY);
    }

    /// DENY: a write or finish naming any handle but the open output's (forged, short, empty, or before any begin) is
    /// `EXT_HANDLE_INVALID`, and the open output is untouched.
    #[test]
    fn a_wrong_output_handle_is_invalid() {
        let (table, inv, _, job) = issued();
        let lease = Staging::granted();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        let mut slot = OutputSlot::Idle;
        assert_eq!(
            call.run(METHOD_WRITE_OUTPUT, &write_args(&[0; 16], b"x"), &mut slot),
            Err(ExtError::HandleInvalid),
            "no output is open"
        );
        let out = call
            .begin(&handles::handle_ref(job, TAG), &GRANT, &mut slot)
            .unwrap();
        let mut forged = out.clone();
        forged[0] ^= 0x01;
        for bad in [&forged[..], &out[..15], &[][..]] {
            assert_eq!(
                call.run(METHOD_WRITE_OUTPUT, &write_args(bad, b"x"), &mut slot),
                Err(ExtError::HandleInvalid),
                "{bad:?}"
            );
            assert_eq!(
                call.run(
                    METHOD_FINISH_OUTPUT,
                    &finish_args(bad, &sha256(b"")),
                    &mut slot
                ),
                Err(ExtError::HandleInvalid),
                "{bad:?}"
            );
        }
        // the open output is untouched: it finishes empty under its own handle
        call.run(
            METHOD_FINISH_OUTPUT,
            &finish_args(&out, &sha256(b"")),
            &mut slot,
        )
        .unwrap();
        assert_eq!(lease.staged()[0].body, b"");
    }

    /// DENY: a digest that is not the written bytes' SHA-256 is `EXT_HOOK_ERROR` and stages nothing; an output outside
    /// `DerivedOutput::check` (outside the generated prefix, or the source object's own key) is refused as that check
    /// refuses it. Either way the output closes.
    #[test]
    fn a_bad_digest_or_an_unchecked_output_stages_nothing() {
        let (table, mut inv, _, job) = issued();
        let lease = Staging::granted();
        let own = handles::handle_ref(job, TAG);
        {
            let call = Call {
                table: &table,
                inv: &inv,
                lease: Some(&lease),
            };
            let mut slot = OutputSlot::Idle;
            let out = call.begin(&own, &GRANT, &mut slot).unwrap();
            call.run(METHOD_WRITE_OUTPUT, &write_args(&out, b"abc"), &mut slot)
                .unwrap();
            for bad in [sha256(b"abd"), sha256(b"abc")[..31].to_vec(), Vec::new()] {
                let mut s = OutputSlot::Open(OpenOutput {
                    terms: OutputTerms {
                        token: [9; OUTPUT_HANDLE_LEN],
                        idempotency_key: IDEM,
                        grant: GRANT,
                        key: KEY.to_vec(),
                        content_type: Vec::new(),
                    },
                    bound: MAX_OUTPUT_BODY,
                    body: b"abc".to_vec(),
                });
                assert_eq!(
                    call.run(METHOD_FINISH_OUTPUT, &finish_args(&[9; 16], &bad), &mut s),
                    Err(ExtError::HookError),
                    "{bad:?}"
                );
                assert!(matches!(s, OutputSlot::Used(_)), "the output closed");
            }
            assert_eq!(
                call.run(
                    METHOD_FINISH_OUTPUT,
                    &finish_args(&out, &sha256(b"abd")),
                    &mut slot
                ),
                Err(ExtError::HookError)
            );
            assert_eq!(
                call.run(
                    METHOD_FINISH_OUTPUT,
                    &finish_args(&out, &sha256(b"abc")),
                    &mut slot
                ),
                Err(ExtError::HandleInvalid),
                "closed by the refused finish"
            );
        }
        // outside the prefix, and the source object's own key
        inv.source_key = KEY.to_vec();
        let call = Call {
            table: &table,
            inv: &inv,
            lease: Some(&lease),
        };
        for key in [&b"photos/a.txt"[..], KEY] {
            let mut slot = OutputSlot::Idle;
            let v = call
                .run(
                    METHOD_BEGIN_OUTPUT,
                    &begin_args(&own, &GRANT, key, ""),
                    &mut slot,
                )
                .unwrap();
            let out = proto::BeginOutputValue::decode(v.as_slice())
                .unwrap()
                .output_handle;
            assert_eq!(
                call.run(
                    METHOD_FINISH_OUTPUT,
                    &finish_args(&out, &sha256(b"")),
                    &mut slot
                ),
                Err(ExtError::ProviderUnavailable),
                "{key:?}"
            );
        }
        assert!(lease.staged().is_empty());
    }
}

#[cfg(test)]
mod catalog_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)] // unit tests; SEAM-01 §3.11

    use super::*;
    use crate::broker::job::{CatalogPage, CatalogRow};
    use std::sync::Mutex;

    const TAG: u64 = 7;

    /// A host catalog over `keys`: it answers the rows after the cursor it is given, records each cursor, and plays a
    /// lease of `ttl` (or refuses as `refuse_scan` says).
    struct LeaseCatalog {
        keys: Vec<&'static str>,
        ttl: Duration,
        refuse_scan: Option<ExtError>,
        disorder: bool,
        /// (S4.24 slice 2) every page also names this resume key (a host passing over heads it does not answer)
        resume: Option<&'static str>,
        cursors: Mutex<Vec<Option<Vec<u8>>>>,
        opened: Mutex<u32>,
        closed: Mutex<u32>,
    }

    impl LeaseCatalog {
        fn new(keys: Vec<&'static str>) -> LeaseCatalog {
            LeaseCatalog {
                keys,
                ttl: Duration::from_secs(60),
                refuse_scan: None,
                disorder: false,
                resume: None,
                cursors: Mutex::new(Vec::new()),
                opened: Mutex::new(0),
                closed: Mutex::new(0),
            }
        }
    }

    impl JobLease for LeaseCatalog {
        fn heartbeat(&self) -> Result<(), ExtError> {
            Ok(())
        }

        fn checkpoint(&self, _: &[u8]) -> Result<(), ExtError> {
            Ok(())
        }

        fn catalog_open(&self) -> Result<Duration, ExtError> {
            *self.opened.lock().unwrap() += 1;
            Ok(self.ttl)
        }

        fn catalog_scan(
            &self,
            after: Option<&[u8]>,
            limit: u32,
            max_bytes: usize,
        ) -> Result<CatalogPage, ExtError> {
            self.cursors.lock().unwrap().push(after.map(<[u8]>::to_vec));
            if let Some(e) = self.refuse_scan {
                return Err(e);
            }
            let mut rows: Vec<CatalogRow> = self
                .keys
                .iter()
                .filter(|k| after.is_none_or(|a| k.as_bytes() > a))
                .take(limit as usize)
                .map(|k| CatalogRow {
                    key: k.as_bytes().to_vec(),
                    logical_length: 3,
                    etag: b"e".to_vec(),
                    last_modified_ns: 1,
                    storage_class: 0,
                })
                .collect();
            assert!(rows.iter().map(CatalogRow::size).sum::<usize>() <= max_bytes);
            if self.disorder {
                rows.reverse();
            }
            let last = rows.last().map(|r| r.key.clone());
            let done = last.is_none_or(|l| self.keys.last().unwrap().as_bytes() == l.as_slice());
            Ok(CatalogPage {
                rows,
                done,
                resume: self.resume.map(|k| k.as_bytes().to_vec()),
            })
        }

        fn catalog_close(&self) {
            *self.closed.lock().unwrap() += 1;
        }
    }

    /// Job invocation 1 of `job.requested` with its Job handle, and invocation 2's Job handle.
    fn issued() -> (HandleTable, InFlight, Handle, Handle) {
        let mut table = HandleTable::new(HANDLE_SLOTS);
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let job = table.issue(HandleKind::Job, 1, later, now).unwrap();
        let other = table.issue(HandleKind::Job, 2, later, now).unwrap();
        let inv = InFlight {
            hook: HookId::from_name("object.committed").unwrap(),
            invocation_id: vec![1],
            binding_set_generation: 1,
            allow: Allowlist::default(),
            invocation: 1,
            source: None,
            job: Some(job),
            source_key: Vec::new(),
        };
        (table, inv, job, other)
    }

    fn args(job: Handle, op: u32, snapshot: &[u8], limit: u32) -> Vec<u8> {
        proto::CatalogSnapshotArgs {
            job_handle: handles::handle_ref(job, TAG).to_vec(),
            op,
            snapshot_handle: snapshot.to_vec(),
            limit,
            extensions: Default::default(),
        }
        .encode_to_vec()
    }

    struct Run<'a> {
        table: &'a HandleTable,
        inv: &'a InFlight,
        lease: &'a LeaseCatalog,
    }

    impl Run<'_> {
        fn call(
            &self,
            a: &[u8],
            slot: &mut SnapshotSlot,
            now: Instant,
        ) -> Result<proto::CatalogSnapshotValue, ExtError> {
            host_catalog(
                a,
                self.inv,
                self.table,
                TAG,
                Some(self.lease as &dyn JobLease),
                slot,
                DEFAULT_MAX_CONTROL_BODY as usize,
                now,
            )
            .map(|v| proto::CatalogSnapshotValue::decode(v.as_slice()).unwrap())
        }
    }

    fn keys(v: &proto::CatalogSnapshotValue) -> Vec<String> {
        v.entries
            .iter()
            .map(|e| String::from_utf8(e.key.clone()).unwrap())
            .collect()
    }

    /// S4.24 slice 1, ALLOW: open, then scans of two rows page the snapshot in key order to its end; each scan resumes
    /// after the last key the broker answered (the port sees the broker's cursor, never the worker's); an exhausted
    /// snapshot answers an empty `done` page without asking the port; close drops the host's pin, and a new snapshot
    /// may be opened after it.
    #[test]
    fn s424_a_snapshot_pages_in_key_order_under_the_brokers_cursor() {
        let (table, inv, job, _) = issued();
        let lease = LeaseCatalog::new(vec!["a", "b", "c", "d", "e"]);
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &lease,
        };
        let now = Instant::now();
        let mut slot = SnapshotSlot::Idle;
        let open = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap();
        assert_eq!(open.snapshot_handle.len(), 16);
        assert_eq!(open.expires_in_ms, 60_000);
        let h = open.snapshot_handle;
        let mut seen = Vec::new();
        loop {
            let p = run
                .call(&args(job, CATALOG_SCAN, &h, 2), &mut slot, now)
                .unwrap();
            seen.extend(keys(&p));
            if p.done {
                break;
            }
        }
        assert_eq!(seen, ["a", "b", "c", "d", "e"]);
        assert_eq!(
            *lease.cursors.lock().unwrap(),
            vec![None, Some(b"b".to_vec()), Some(b"d".to_vec())]
        );
        let again = run
            .call(&args(job, CATALOG_SCAN, &h, 2), &mut slot, now)
            .unwrap();
        assert!(again.entries.is_empty() && again.done);
        assert_eq!(
            lease.cursors.lock().unwrap().len(),
            3,
            "an exhausted snapshot asks nothing"
        );
        run.call(&args(job, CATALOG_CLOSE, &h, 0), &mut slot, now)
            .unwrap();
        assert_eq!(*lease.closed.lock().unwrap(), 1);
        assert!(
            run.call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
                .is_ok()
        );
    }

    /// S4.24 slice 1, DENY (tenancy and replay): the snapshot reads only through the invocation's own Job handle and
    /// its own open snapshot: no job invocation, another invocation's Job handle, a handle this invocation never
    /// opened, and a closed (replayed) handle are each `EXT_HANDLE_INVALID`, with nothing asked of the port; a second
    /// open while one is open, a limit outside 1..=256 and an unknown op are `EXT_WORKER_RESOURCE_EXCEEDED`.
    #[test]
    fn s424_deny_a_foreign_or_replayed_handle_reads_nothing() {
        let (table, inv, job, other) = issued();
        let lease = LeaseCatalog::new(vec!["a"]);
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &lease,
        };
        let now = Instant::now();
        let mut slot = SnapshotSlot::Idle;
        // not a job invocation
        let no_job = InFlight {
            job: None,
            ..issued().1
        };
        let not_job = Run {
            table: &table,
            inv: &no_job,
            lease: &lease,
        };
        assert_eq!(
            not_job
                .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
                .err(),
            Some(ExtError::HandleInvalid)
        );
        // another invocation's Job handle
        assert_eq!(
            run.call(&args(other, CATALOG_OPEN, &[], 0), &mut slot, now)
                .err(),
            Some(ExtError::HandleInvalid)
        );
        assert_eq!(*lease.opened.lock().unwrap(), 0);
        let h = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap()
            .snapshot_handle;
        // a handle this invocation never opened
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &[0x5A; 16], 1), &mut slot, now)
                .err(),
            Some(ExtError::HandleInvalid)
        );
        assert_eq!(
            run.call(&args(job, CATALOG_CLOSE, &[0x5A; 16], 0), &mut slot, now)
                .err(),
            Some(ExtError::HandleInvalid)
        );
        // bounds
        assert_eq!(
            run.call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
                .err(),
            Some(ExtError::WorkerResourceExceeded)
        );
        for limit in [0, 257] {
            assert_eq!(
                run.call(&args(job, CATALOG_SCAN, &h, limit), &mut slot, now)
                    .err(),
                Some(ExtError::WorkerResourceExceeded)
            );
        }
        assert_eq!(
            run.call(&args(job, 9, &h, 1), &mut slot, now).err(),
            Some(ExtError::WorkerResourceExceeded)
        );
        assert!(lease.cursors.lock().unwrap().is_empty(), "nothing was read");
        // a replayed (closed) handle
        run.call(&args(job, CATALOG_CLOSE, &h, 0), &mut slot, now)
            .unwrap();
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, now)
                .err(),
            Some(ExtError::HandleInvalid)
        );
        assert!(
            lease.cursors.lock().unwrap().is_empty(),
            "a replay reads nothing"
        );
    }

    /// S4.24 slice 1 (SEAM-20 owner's conditions 1-3; the XO's lease condition). DENY: a scan past the snapshot's
    /// lease is `ERR_SNAPSHOT_EXPIRED` with no rows and closes the snapshot (its handle is never served again); a
    /// host that ends it first (its metadata hold, or the job's lease) answers the same code and the broker closes it
    /// too. ALLOW: within the lease the scan answers rows. The lease the broker keeps is the host's, capped at the
    /// 300 s hold: never longer than what the host answered.
    #[test]
    fn s424_a_snapshot_never_outlives_its_lease() {
        let (table, inv, job, _) = issued();
        let lease = LeaseCatalog {
            ttl: Duration::from_millis(50),
            ..LeaseCatalog::new(vec!["a", "b"])
        };
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &lease,
        };
        let now = Instant::now();
        let mut slot = SnapshotSlot::Idle;
        let open = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap();
        assert_eq!(open.expires_in_ms, 50);
        let h = open.snapshot_handle;
        // ALLOW: within the lease
        let p = run
            .call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, now)
            .unwrap();
        assert_eq!(keys(&p), ["a"]);
        // DENY: past it
        let late = now + Duration::from_millis(50);
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, late)
                .err(),
            Some(ExtError::SnapshotExpired)
        );
        assert_eq!(
            lease.cursors.lock().unwrap().len(),
            1,
            "no read past the lease"
        );
        assert_eq!(*lease.closed.lock().unwrap(), 1);
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, late)
                .err(),
            Some(ExtError::HandleInvalid),
            "an expired snapshot's handle is never served again"
        );
        // DENY: the host's own bound ended it first (the metadata hold, or the job's lease)
        let held = LeaseCatalog {
            refuse_scan: Some(ExtError::SnapshotExpired),
            ..LeaseCatalog::new(vec!["a"])
        };
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &held,
        };
        let mut slot = SnapshotSlot::Idle;
        let h = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap()
            .snapshot_handle;
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, now)
                .err(),
            Some(ExtError::SnapshotExpired)
        );
        assert_eq!(*held.closed.lock().unwrap(), 1);
        assert_eq!(
            ExtError::SnapshotExpired.code_name(),
            "ERR_SNAPSHOT_EXPIRED"
        );
        // the broker's cap: a host answering a longer lease than the hold is held to 300 s
        let long = LeaseCatalog {
            ttl: Duration::from_secs(3600),
            ..LeaseCatalog::new(vec!["a"])
        };
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &long,
        };
        let mut slot = SnapshotSlot::Idle;
        let open = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap();
        assert_eq!(open.expires_in_ms, 300_000);
        // and the invocation's own Job handle (60 s here) ends every read of its snapshot first
        let late = now + Duration::from_secs(60);
        assert_eq!(
            run.call(
                &args(job, CATALOG_SCAN, &open.snapshot_handle, 1),
                &mut slot,
                late
            )
            .err(),
            Some(ExtError::HandleInvalid)
        );
        assert!(
            long.cursors.lock().unwrap().is_empty(),
            "no read past the job handle"
        );
    }

    /// S4.24 slice 1: a host page out of key order (or not after the cursor) is the host's failure, never passed on.
    #[test]
    fn s424_a_host_page_out_of_order_is_refused() {
        let (table, inv, job, _) = issued();
        let lease = LeaseCatalog {
            disorder: true,
            ..LeaseCatalog::new(vec!["a", "b", "c"])
        };
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &lease,
        };
        let now = Instant::now();
        let mut slot = SnapshotSlot::Idle;
        let h = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap()
            .snapshot_handle;
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 3), &mut slot, now)
                .err(),
            Some(ExtError::DependencyUnavailable)
        );
    }

    /// (S4.24 slice 2) A host page that ended past its last row names the key the next page resumes after. ALLOW: a
    /// resume key after the page's last row becomes the cursor the next scan is asked with (never the worker's bytes).
    /// DENY: a resume key that is not after the page's last row (the cursor would stand still or go back) is refused.
    #[test]
    fn s424_a_resume_key_moves_the_cursor_only_forward() {
        let (table, inv, job, _) = issued();
        let lease = LeaseCatalog {
            resume: Some("m"),
            ..LeaseCatalog::new(vec!["a", "b", "x", "z"])
        };
        let run = Run {
            table: &table,
            inv: &inv,
            lease: &lease,
        };
        let now = Instant::now();
        let mut slot = SnapshotSlot::Idle;
        let h = run
            .call(&args(job, CATALOG_OPEN, &[], 0), &mut slot, now)
            .unwrap()
            .snapshot_handle;
        // ALLOW: page 1 is `a` and resumes after `m` (it passed over heads up to `m`)
        let p = run
            .call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, now)
            .unwrap();
        assert_eq!(keys(&p), ["a"]);
        assert!(!p.done);
        // DENY: page 2 is asked after `m`, answers `x` and again names `m`, which is not after `x`
        assert_eq!(
            run.call(&args(job, CATALOG_SCAN, &h, 1), &mut slot, now)
                .err(),
            Some(ExtError::DependencyUnavailable)
        );
        assert_eq!(
            *lease.cursors.lock().unwrap(),
            [None, Some(b"m".to_vec())],
            "the second scan was asked after the host's resume key"
        );
    }
}
