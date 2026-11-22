//! The trusted launcher's channel to the broker (SEAM-16 §12.2 R-20 to R-23; SEAM-19 §3.4, §3.5). Safe code, on rustix.
//!
//! The broker (nv-stx-storage) listens on `/run/nv-stx/workers/<uid>.sock` (`SOCK_SEQPACKET`). systemd starts the
//! launcher as `nvstx-worker@<uid>.service` under the slot uid. The launcher connects, receives one launch-material
//! message (exactly [`MATERIAL_TAG`] and exactly one fd, the verified executable, by `SCM_RIGHTS`; no path crosses),
//! and becomes the worker in place (`spawn::exec_in_place`) with the connection on fd 3. The broker then sends
//! `LAUNCH` on the same connection, as on the local socketpair (§3.12.1), and checks the kernel-attached credentials of
//! `HELLO`. The uid check that comes before all of this (R-03 (c)) is the launcher binary's first action, not here.
//!
//! The broker side ([`start_in_unit`], R-21 and R-23) binds the socket, starts the unit through a [`UnitControl`]
//! (storage's systemd client), accepts one connection, checks with `SO_PEERCRED` and `/proc/<pid>/cgroup` that it is
//! the slot uid inside the slot's unit, and only then sends the material and starts the session.
//!
//! Not passed yet (recorded gaps): the package-directory fd and a scratch directory, so the worker reads only its
//! executable and the runtime libraries and writes nowhere.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_extension_api::nvwk::RPC_VERSION;

use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketAddrUnix, SocketFlags, SocketType,
    recvmsg, sendmsg,
};

use super::peer::ExpectedPeer;
use super::plan::{PlanError, SpawnPlan};
use super::policy::{DEFAULT_LIMITS, SandboxPolicy};
use super::spawn::{SpawnError, exec_in_place};
use crate::broker::egress::Egress;
use crate::broker::state::StateStore;
use crate::rpc::hello::{BindingConfigOffer, BrokerOffer};
use crate::rpc::proto;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure, Transport};
use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};

/// The capabilities a unit worker's session implements and so can be granted (S4.23 piece B): `log.emit` (0x000B),
/// `metric.emit` (0x000A; `EXT_UNSUPPORTED` until a binding's declared metrics reach the host, a recorded follow-up),
/// `egress:https-webhook-v1` (0x0011, through the grant's [`Egress`], else `EXT_UNSUPPORTED`) and `derived.create`
/// (0x0003-0x0005, S3.9: only in a job invocation whose lease names an output grant, else `EXT_UNSUPPORTED`; the hook
/// mask keeps it to `object.committed`), and `source.read` (0x0001 `read_range`, S3.9 slice 3: in a job invocation,
/// through its lease's `JobLease::read_source`, the committed generation the job's event names; else the session's own
/// bytes, else `EXT_UNSUPPORTED`; the hook mask keeps it to source-read hooks), and `catalog.snapshot` (0x0010, S4.24
/// slice 1: in a job invocation, through its lease's `JobLease::catalog_open`/`catalog_scan`, one snapshot of the
/// job's own bucket; else `EXT_UNSUPPORTED`), and `state.private` (0x0006/0x0007, S3.8: the request context of a gated
/// request, its correlation key; S85: a binding-private key reaches the grant's [`HostGrant::state`], the binding's MD
/// family 0x85 store, else `EXT_UNSUPPORTED`). The local-development launch of a supervised worker applies the same
/// grant.
pub const UNIT_PLATFORM_CAPABILITIES: [&str; 7] = [
    "log.emit",
    "metric.emit",
    "egress:https-webhook-v1",
    "derived.create",
    "source.read",
    "catalog.snapshot",
    "state.private",
];

/// What a unit worker's session serves beyond its settings (S4.23 piece B): the binding's granted capabilities (each
/// invocation's allowlist is computed from them for its own hook) and its broker egress. Without a grant every host
/// call is denied, as before.
pub struct HostGrant {
    /// The granted capabilities.
    pub capabilities: CapabilitySet,
    /// The binding's egress, scoped to its namespace; `None` answers `egress_request` with `EXT_UNSUPPORTED`.
    pub egress: Option<Box<dyn Egress>>,
    /// (S85) The binding's private state (SEAM-16 §3.12.4), the store of exactly this binding; `None` answers a
    /// binding-private `state_get` / `state_compare_exchange` with `EXT_UNSUPPORTED`. The capability `state.private` is
    /// checked first either way.
    pub state: Option<Box<dyn StateStore>>,
}

impl HostGrant {
    /// The grant of `requested`, as far as [`UNIT_PLATFORM_CAPABILITIES`] reaches: SEAM-16 INV-EXT-14's intersection,
    /// so no input adds a capability; a name outside that set, or not a capability name, is never granted.
    #[must_use]
    pub fn of(requested: &[String], egress: Option<Box<dyn Egress>>) -> Self {
        let granted = requested
            .iter()
            .filter(|n| UNIT_PLATFORM_CAPABILITIES.contains(&n.as_str()))
            .filter_map(|n| CapabilityName::new(n).ok());
        Self {
            capabilities: CapabilitySet::from_names(granted),
            egress,
            state: None,
        }
    }

    /// (S85) This grant with the binding's private state `store`, only when `state.private` is granted: a store
    /// without the capability is dropped, never installed (SEAM-16 INV-EXT-14).
    #[must_use]
    pub fn with_state(mut self, store: Box<dyn StateStore>) -> Self {
        if self.capabilities.contains("state.private") {
            self.state = Some(store);
        }
        self
    }

    /// Installs this grant on `session`, before any invocation: its capabilities, its egress and its state store.
    pub fn install<T: Transport>(self, session: &mut BrokerSession<T>) {
        session.set_host_capabilities(self.capabilities);
        if let Some(e) = self.egress {
            session.set_egress(e);
        }
        if let Some(s) = self.state {
            session.set_state_store(s);
        }
    }
}

// The egress holds keys: `Debug` names only whether there is one.
impl std::fmt::Debug for HostGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostGrant")
            .field("capabilities", &self.capabilities)
            .field("egress", &self.egress.is_some())
            .field("state", &self.state.is_some())
            .finish()
    }
}

/// The directory of the per-slot broker sockets (SEAM-16 §12.2 R-21; SEAM-19 §3.9).
pub const WORKER_SOCKET_DIR: &str = "/run/nv-stx/workers";

/// The bytes of the launch-material message; anything else is refused.
pub const MATERIAL_TAG: &[u8] = b"nv-stx/worker-launch/v1";

/// How long the launcher waits for the material after connecting. An implementation bound, inside the broker's
/// `HELLO` deadline, which bounds the whole start.
pub const MATERIAL_DEADLINE: Duration = Duration::from_secs(5);

/// The broker socket of a slot: `/run/nv-stx/workers/<uid>.sock`.
pub fn socket_path(slot_uid: u32) -> PathBuf {
    Path::new(WORKER_SOCKET_DIR).join(format!("{slot_uid}.sock"))
}

/// Why the launch material was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialError {
    /// The message is not exactly [`MATERIAL_TAG`], or it or its control data was truncated.
    Tag,
    /// Not exactly one fd was attached (every fd received is closed).
    FdCount(usize),
    /// The fd is not a regular file.
    NotAFile,
}

/// Why the launcher did not become the worker. Every variant ends the launcher; nothing is retried.
#[derive(Debug)]
pub enum UnitLaunchError {
    /// The broker socket could not be created or connected.
    Connect(io::ErrorKind),
    /// Receiving the material failed, timed out or met EOF.
    Receive(io::ErrorKind),
    /// The material was malformed.
    Material(MaterialError),
    /// The plan could not be built.
    Plan(PlanError),
    /// Applying the plan or exec failed before any report reached the broker.
    Spawn(SpawnError),
}

/// The broker side: sends the material, with `exe` attached, on an accepted connection.
pub fn send_material(conn: BorrowedFd<'_>, exe: BorrowedFd<'_>) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    let fds = [exe];
    if !cmsg.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("control buffer too small"));
    }
    let n = sendmsg(
        conn,
        &[IoSlice::new(MATERIAL_TAG)],
        &mut cmsg,
        SendFlags::NOSIGNAL,
    )?;
    if n != MATERIAL_TAG.len() {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    Ok(())
}

/// The launcher side: receives the material and returns the executable fd (`O_CLOEXEC`).
pub fn recv_material(conn: BorrowedFd<'_>) -> Result<OwnedFd, UnitLaunchError> {
    // room for two fds, so a second one is seen (and refused) rather than silently truncated
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut buf = [0u8; 64];
    let r = recvmsg(
        conn,
        &mut [IoSliceMut::new(&mut buf)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|e| UnitLaunchError::Receive(io::Error::from(e).kind()))?;
    let mut fds: Vec<OwnedFd> = Vec::new();
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = m {
            fds.extend(rights);
        }
    }
    if r.bytes == 0 && fds.is_empty() {
        return Err(UnitLaunchError::Receive(io::ErrorKind::UnexpectedEof));
    }
    if r.flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        || buf.get(..r.bytes) != Some(MATERIAL_TAG)
    {
        return Err(UnitLaunchError::Material(MaterialError::Tag));
    }
    if fds.len() != 1 {
        return Err(UnitLaunchError::Material(MaterialError::FdCount(fds.len())));
    }
    let file = File::from(fds.remove(0));
    match file.metadata() {
        Ok(m) if m.is_file() => Ok(OwnedFd::from(file)),
        _ => Err(UnitLaunchError::Material(MaterialError::NotAFile)),
    }
}

/// Connects to the broker socket at `path` (`SOCK_SEQPACKET`, `O_CLOEXEC`).
pub fn connect(path: &Path) -> io::Result<OwnedFd> {
    let fd = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?;
    rustix::net::connect(&fd, &SocketAddrUnix::new(path)?)?;
    Ok(fd)
}

/// The launcher after its uid check: connects to `socket`, receives the material and becomes the worker in place,
/// under `SpawnPlan::in_unit` over the production worker policy, with `libraries` as the runtime-library
/// directories, `entry` as `argv[0]` and `devnull` on fds 0-2. Returns only on failure.
pub fn launch_in_unit(
    socket: &Path,
    libraries: &[PathBuf],
    entry: &str,
    devnull: OwnedFd,
) -> UnitLaunchError {
    let conn = match connect(socket) {
        Ok(c) => c,
        Err(e) => return UnitLaunchError::Connect(e.kind()),
    };
    let timeout = |d| {
        rustix::net::sockopt::set_socket_timeout(&conn, rustix::net::sockopt::Timeout::Recv, d)
            .map_err(|e| UnitLaunchError::Receive(io::Error::from(e).kind()))
    };
    if let Err(e) = timeout(Some(MATERIAL_DEADLINE)) {
        return e;
    }
    let exe = match recv_material(conn.as_fd()) {
        Ok(f) => f,
        Err(e) => return e,
    };
    // the worker's fd 3 carries no receive timeout: its loop blocks until the broker writes or closes
    if let Err(e) = timeout(None) {
        return e;
    }
    let plan =
        match SpawnPlan::in_unit(&SandboxPolicy::for_worker(DEFAULT_LIMITS), libraries, entry) {
            Ok(p) => p,
            Err(e) => return UnitLaunchError::Plan(e),
        };
    UnitLaunchError::Spawn(exec_in_place(&plan, exe, conn, devnull))
}

// ---- The broker side (SEAM-16 §12.2 R-21, R-23): nv-stx-storage starts a worker unit and checks who connected ----

/// Starts and ends worker units: the role's `WorkerUnits` through its root `nv-stx-worker-ctl` helper in production
/// (SEAM-19 §3.5; [`worker_ctl`]).
pub trait UnitControl: Send + Sync {
    /// Starts the unit of slot `uid`; returns once systemd has started its launcher.
    ///
    /// # Errors
    /// Why the unit did not start (the helper's refusal, a failed start, a timeout).
    fn start(&self, uid: u32) -> io::Result<()>;
    /// Ends the unit of slot `uid`: `SIGKILL` to all of its processes, then stop (R-04). Best effort, idempotent.
    fn end(&self, uid: u32);
}

/// Where one worker unit runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitTarget {
    /// The slot uid: the uid the peer must have, on the connection and on `HELLO`.
    pub uid: u32,
    /// The unit name the peer's cgroup must be in, `nvstx-worker@<uid>.service`.
    pub unit: String,
    /// The broker socket, `/run/nv-stx/workers/<uid>.sock` ([`socket_path`]).
    pub socket: PathBuf,
}

/// Why the peer that connected was refused (R-23). The launcher gets EOF and the unit is ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerRefusal {
    /// Its uid is not the slot's.
    Uid(u32),
    /// Its cgroup is not the slot's unit (or could not be read).
    Cgroup,
}

/// Why no worker unit was started and served.
#[derive(Debug)]
pub enum UnitStartError {
    /// The executable could not be read.
    Executable(io::ErrorKind),
    /// The executable's bytes are not the pinned release's entry: nothing was started.
    DigestMismatch,
    /// The broker socket could not be made.
    Socket(io::ErrorKind),
    /// The unit did not start.
    Start(io::ErrorKind),
    /// No launcher connected within the deadline, or accept failed.
    Accept(io::ErrorKind),
    /// The connected peer is not the unit's launcher.
    Peer(PeerRefusal),
    /// The launch material could not be sent.
    Material(io::ErrorKind),
    /// The system random source failed (the spawn nonce).
    Entropy,
    /// The worker did not complete `HELLO`.
    Hello(StartFailure),
}

/// R-23: whether a `/proc/<pid>/cgroup` text puts the process in `unit`, a system unit placed directly under
/// slices. The text must be the one cgroup v2 line `0::<path>`; the unit must be a component of the path with only
/// `.slice` components before it, so a cgroup of the same name inside another unit's delegated tree (a user
/// manager's, say) is refused, while the unit's own delegated sub-cgroups (`Delegate=yes`) are accepted.
pub fn cgroup_in_unit(text: &str, unit: &str) -> bool {
    let mut lines = text.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let Some(path) = line.strip_prefix("0::/") else {
        return false;
    };
    for c in path.split('/') {
        if c == unit {
            return true;
        }
        if !c.ends_with(".slice") {
            return false;
        }
    }
    false
}

/// A worker running in its systemd unit, with its checked session. Dropped without [`UnitWorker::end`], it ends
/// the unit, so no worker outlives its handle.
pub struct UnitWorker {
    session: BrokerSession<UnixDatagram>,
    control: Arc<dyn UnitControl>,
    uid: u32,
    pid: i32,
    digest: [u8; 32],
    next_invocation: u64,
    ended: bool,
    refused_peers: u32,
    /// (S3.8) The correlation of the request the next gates are for, set with its context by [`Self::set_request`].
    request: Option<[u8; crate::broker::state::CORRELATION_LEN]>,
}

impl UnitWorker {
    /// How many peers were refused and closed before the launcher was accepted (SEAM-19 §3.4: logged and dropped).
    pub fn refused_peers(&self) -> u32 {
        self.refused_peers
    }

    /// The release the executed bytes were matched to ([`PinnedExecutable::release`]; for a bare executable, the
    /// SHA-256 of its bytes).
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// (WP-D2-04 task 7) What the broker observed of the last invocation (`BrokerSession::last_usage`).
    pub fn last_usage(&self) -> crate::broker::meters::InvocationUsage {
        self.session.last_usage()
    }

    /// The worker's pid in storage's pid namespace (diagnostics only).
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// (S3.8 correlated state) Sets, or with `None` clears, the request the next gates are for: they send its
    /// correlation, and their state calls on that key reach its context (SEAM-16 §3.11).
    pub fn set_request(&mut self, request: Option<crate::broker::state::RequestState>) {
        self.request = request
            .as_ref()
            .map(crate::broker::state::RequestState::correlation);
        self.session.set_request_state(request);
    }

    /// The correlation a gate sends: the request's, or empty when it is handed none (never a made-up one).
    fn correlation(&self) -> Vec<u8> {
        self.request.map(|c| c.to_vec()).unwrap_or_default()
    }

    /// Runs one gate hook within `deadline`.
    pub fn invoke(
        &mut self,
        hook: HookId,
        user_metadata: BTreeMap<String, String>,
        content_type: &str,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            // WP-D2-02 slice 5, S3.8: the request's correlation, or empty when the call is handed none
            correlation: self.correlation(),
        };
        let input = proto::MetadataInput {
            user_metadata,
            content_type: content_type.to_owned(),
        };
        self.session.invoke(hook, context, input, deadline)
    }

    /// Runs one `object.pre-publish` gate on `input` within `deadline` (S3.8 slice 3). `Ok` is the worker's answer, its
    /// proposal unchecked; an `Err` is never a publish (as [`BrokerSession::pre_publish`]).
    ///
    /// # Errors
    /// The session's own: a typed author error or wrong-kind answer, a timeout, a crash or a broken session.
    pub fn pre_publish(
        &mut self,
        hook: HookId,
        input: proto::CandidateInput,
        deadline: Duration,
    ) -> Result<nv_stx_extension_api::dispatch::PrePublishOutcome, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            // as `invoke`
            correlation: self.correlation(),
        };
        self.session.pre_publish(hook, context, input, deadline)
    }

    /// Runs one `put.inspect` gate on one window within `deadline` (S3.8 slice 8): the window goes to the worker as
    /// `INVOKE_EVENT` and `DATA` frames (SEAM-16 §3.12), as the local worker's does. The answer maps as a metadata
    /// gate's.
    ///
    /// # Errors
    /// The session's own: a typed author error, a timeout, a crash or a broken session.
    pub fn inspect(
        &mut self,
        hook: HookId,
        input: proto::InspectInput,
        window: proto::StreamWindow,
        bytes: &[u8],
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            // as `invoke`
            correlation: self.correlation(),
        };
        self.session
            .inspect(hook, context, input, window, bytes, deadline)
    }

    /// Runs the worker's `config.validate` callback on `query` within `deadline` (S2.8; cut to the 2 s callback wall time
    /// by the session), bound to the release this unit was started from. `Ok` is the verdict the worker stated
    /// explicitly; every `Err` is an unavailable validator, never valid. A callback acts for no operation, so it names
    /// no `ReconcileRef`.
    ///
    /// # Errors
    /// The session's own: an author error, a missing or contradictory verdict, a timeout, a crash or a broken session.
    pub fn config_validate(
        &mut self,
        query: &crate::rpc::callback::ValidateQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::ValidateVerdict, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: Vec::new(),
        };
        let digest = self.digest();
        self.session
            .config_validate(context, query, digest, deadline)
    }

    /// (S2.9 G3) Runs the worker's `config.options` callback on `query` within `deadline` (cut to the 2 s callback wall
    /// time by the session), bound to the release this unit was started from, as [`Self::config_validate`] runs
    /// `config.validate`. `Ok` is a page within the bounds and the query's `page_size`; every `Err` is an unavailable
    /// resolver, never an empty page.
    ///
    /// # Errors
    /// The session's own: an author error, a non-page answer, a page out of bounds, a timeout, a crash or a broken
    /// session.
    pub fn config_options(
        &mut self,
        query: &crate::rpc::callback::OptionsQuery,
        deadline: Duration,
    ) -> Result<crate::rpc::callback::OptionsPage, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: Vec::new(),
        };
        let digest = self.digest();
        self.session
            .config_options(context, query, digest, deadline)
    }

    /// Delivers one `object.committed` event within `deadline` (S4.23 slice 1b), as a job under `lease` when one is
    /// given (the invocation may then heartbeat and checkpoint). `Ok` is the worker's `Ack`; an `Err` never changes the
    /// PUT the event describes (SEAM-16 INV-EXT-24). The correlation is fresh per delivery, as the local worker's is.
    ///
    /// # Errors
    /// The session's own: a typed author error, a timeout, a crash or a broken session.
    pub fn notify(
        &mut self,
        hook: HookId,
        input: proto::CommittedInput,
        deadline: Duration,
        lease: Option<&dyn crate::broker::job::JobLease>,
    ) -> Result<(), ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let mut correlation = [0u8; 16];
        aws_lc_rs::rand::fill(&mut correlation).map_err(|_| ExtError::DependencyUnavailable)?;
        // all zero names no ReconcileRef (the session refuses it); a source that returns it is not working
        if correlation.iter().all(|b| *b == 0) {
            return Err(ExtError::DependencyUnavailable);
        }
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: correlation.to_vec(),
        };
        match lease {
            Some(lease) => self
                .session
                .notify_job(hook, context, input, deadline, lease),
            None => self.session.notify(hook, context, input, deadline),
        }
    }

    /// Ends the unit now (R-04: kill, then stop). Idempotent.
    pub fn end(&mut self) {
        if !self.ended {
            self.ended = true;
            self.control.end(self.uid);
        }
    }
}

impl Drop for UnitWorker {
    fn drop(&mut self) {
        self.end();
    }
}

/// Ends the unit (if started) and removes the socket when a start fails part-way.
struct StartGuard<'a> {
    control: &'a Arc<dyn UnitControl>,
    target: &'a UnitTarget,
    started: bool,
    armed: bool,
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.target.socket);
        if self.armed && self.started {
            self.control.end(self.target.uid);
        }
    }
}

/// The executable a worker unit runs, bound to the release it belongs to (S2.7 3e; the R-21 launch-digest ruling the XO
/// accepted, 15 November 2026). A release's digest is its manifest's (SEAM-19 `artifact_digest`, the SHA-256 of the
/// canonical `manifest.json`), never its executable's, so the two are pinned apart: the bytes sent must hash to
/// `file_digest`, the manifest's `files[]` entry for the entrypoint, and `LAUNCH` then carries `release`, the digest
/// the binding pins, as the supervisor's measurement (the executable matched that release's own entry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedExecutable {
    /// Where the executable is read from.
    pub path: PathBuf,
    /// The SHA-256 the executable's bytes must have: the release manifest's `files[]` entry for it.
    pub file_digest: [u8; 32],
    /// The release the executable belongs to: the digest `LAUNCH` carries, the worker echoes and the binding pins.
    pub release: [u8; 32],
}

impl PinnedExecutable {
    /// The executable `path` of the release `release`, whose manifest lists it with `file_digest`.
    #[must_use]
    pub fn of_release(path: PathBuf, file_digest: [u8; 32], release: [u8; 32]) -> Self {
        PinnedExecutable {
            path,
            file_digest,
            release,
        }
    }

    /// A bare executable with no manifest (the development worker's `[dev_worker] release_digest`): its own SHA-256 is
    /// its pin.
    #[must_use]
    pub fn bare(path: PathBuf, digest: [u8; 32]) -> Self {
        PinnedExecutable {
            path,
            file_digest: digest,
            release: digest,
        }
    }

    /// Opens the executable and checks its bytes against [`Self::file_digest`]; the returned descriptor is the one to
    /// send (the bytes hashed are the bytes executed, SEAM-16 INV-EXT-59).
    ///
    /// # Errors
    /// [`UnitStartError::Executable`] when it cannot be read; [`UnitStartError::DigestMismatch`] when its bytes are not
    /// the release's entry.
    pub fn open(&self) -> Result<File, UnitStartError> {
        let mut file = File::open(&self.path).map_err(|e| UnitStartError::Executable(e.kind()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| UnitStartError::Executable(e.kind()))?;
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        drop(bytes);
        if d.as_ref() != self.file_digest.as_slice() {
            return Err(UnitStartError::DigestMismatch);
        }
        Ok(file)
    }
}

/// Starts the worker unit of `target` and serves it the executable `exe`, whose bytes must be its pinned file digest:
///
/// 1. the digest is taken from the descriptor that will be sent, and checked before anything starts
///    (SEAM-16 INV-EXT-29); `LAUNCH` then names `exe.release` ([`PinnedExecutable`]);
/// 2. the broker socket is bound at `target.socket`, mode 0666 (storage has no `CAP_CHOWN`; the boundary is the
///    peer check, R-21), and the unit is started;
/// 3. connections are accepted until one comes from `target.uid` in `target.unit`'s cgroup (R-23) or
///    `accept_deadline` passes: a refused peer gets nothing, is closed and does not use up the start (SEAM-19 §3.4),
///    so a local process that connects first can neither take the slot nor block the launcher; the socket is removed
///    as soon as the launcher is accepted;
/// 4. the material (the executable fd) is sent, then `LAUNCH`, and `HELLO` must carry the same pid and the slot uid.
///
/// # Errors
/// Every failure ends the unit if it was started and removes the socket. With no accepted launcher by the deadline,
/// the last refusal is the error if a peer was refused, otherwise the accept timeout.
pub fn start_in_unit(
    control: Arc<dyn UnitControl>,
    target: &UnitTarget,
    exe: &PinnedExecutable,
    accept_deadline: Duration,
    config: &BindingConfigOffer,
    grant: Option<HostGrant>,
) -> Result<UnitWorker, UnitStartError> {
    start_checked(
        control,
        target,
        exe,
        accept_deadline,
        config,
        grant,
        &|_, uid| uid,
    )
}

/// [`start_in_unit`] with the uid the peer check sees for `(pid, uid)`: the identity in production. A test cannot
/// connect as another uid, so it presents an impostor's connection to the real check under a different uid.
// one argument per input of the start (the unit, the bytes, the binding's settings and grant, the peer check)
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_checked(
    control: Arc<dyn UnitControl>,
    target: &UnitTarget,
    exe: &PinnedExecutable,
    accept_deadline: Duration,
    config: &BindingConfigOffer,
    grant: Option<HostGrant>,
    seen_uid: &dyn Fn(i32, u32) -> u32,
) -> Result<UnitWorker, UnitStartError> {
    // S4.23 slice 1b: settings the session would refuse start nothing, not even the unit (fail closed)
    config
        .check()
        .map_err(|r| UnitStartError::Hello(StartFailure::Config(r)))?;
    // SEAM-16 INV-EXT-59: the bytes sent are the bytes hashed, and they must be the release's own entry
    let file = exe.open()?;
    let digest = exe.release;
    let mut guard = StartGuard {
        control: &control,
        target,
        started: false,
        armed: true,
    };
    let sock = |e: io::Error| UnitStartError::Socket(e.kind());
    match std::fs::remove_file(&target.socket) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(sock(e)),
        _ => {}
    }
    let listener = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| sock(e.into()))?;
    rustix::net::bind(
        &listener,
        &SocketAddrUnix::new(&target.socket).map_err(|e| sock(e.into()))?,
    )
    .map_err(|e| sock(e.into()))?;
    std::fs::set_permissions(&target.socket, std::fs::Permissions::from_mode(0o666))
        .map_err(sock)?;
    // a small backlog: a refused peer is accepted and closed at once, so it holds no place for long
    rustix::net::listen(&listener, 4).map_err(|e| sock(e.into()))?;
    control
        .start(target.uid)
        .map_err(|e| UnitStartError::Start(e.kind()))?;
    guard.started = true;
    let deadline = Instant::now() + accept_deadline;
    let mut refused: Option<PeerRefusal> = None;
    let mut refused_peers = 0u32;
    let (conn, pid) = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let timed_out = |refused: Option<PeerRefusal>| match refused {
            Some(r) => UnitStartError::Peer(r),
            None => UnitStartError::Accept(io::ErrorKind::TimedOut),
        };
        if remaining.is_zero() {
            return Err(timed_out(refused));
        }
        // accept honours the receive timeout: a launcher that never connects is a bounded failure
        rustix::net::sockopt::set_socket_timeout(
            &listener,
            rustix::net::sockopt::Timeout::Recv,
            Some(remaining),
        )
        .map_err(|e| sock(e.into()))?;
        let conn = match rustix::net::accept_with(&listener, SocketFlags::CLOEXEC) {
            Ok(c) => c,
            Err(rustix::io::Errno::INTR) => continue,
            // the receive timeout ran out
            Err(rustix::io::Errno::AGAIN) => return Err(timed_out(refused)),
            Err(e) => return Err(UnitStartError::Accept(io::Error::from(e).kind())),
        };
        let Ok(cred) = rustix::net::sockopt::socket_peercred(&conn) else {
            refused_peers += 1;
            refused = Some(PeerRefusal::Cgroup);
            continue;
        };
        let pid = cred.pid.as_raw_nonzero().get();
        let uid = seen_uid(pid, cred.uid.as_raw());
        // SEAM-16 INV-EXT-59: only the unit's own launcher, as the slot uid, gets the executable; any other peer is
        // closed (dropped here) and accept goes on
        if uid != target.uid {
            refused_peers += 1;
            refused = Some(PeerRefusal::Uid(uid));
            continue;
        }
        let in_unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .is_ok_and(|t| cgroup_in_unit(&t, &target.unit));
        if !in_unit {
            refused_peers += 1;
            refused = Some(PeerRefusal::Cgroup);
            continue;
        }
        break (conn, pid);
    };
    drop(listener);
    let _ = std::fs::remove_file(&target.socket);
    send_material(conn.as_fd(), file.as_fd()).map_err(|e| UnitStartError::Material(e.kind()))?;
    let mut nonce = [0u8; 32];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| UnitStartError::Entropy)?;
    let offer = BrokerOffer {
        rpc_min: RPC_VERSION,
        rpc_max: RPC_VERSION,
        known_features: 0,
        required_features: 0,
        // the measured release: the executable's bytes matched that release's entry (PinnedExecutable)
        pinned_digest: digest,
        launched_digest: digest,
        spawn_nonce: nonce,
        // S4.23 slice 1b: the binding's settings, as the caller read them from its PluginBinding record
        config: config.clone(),
    };
    // the exec is in place, so HELLO comes from the pid that connected, as the slot uid
    let peer = ExpectedPeer {
        pid,
        uid: target.uid,
    };
    let mut session = BrokerSession::start(UnixDatagram::from(conn), &offer, HELLO_DEADLINE, &peer)
        .map_err(UnitStartError::Hello)?;
    // S4.23 piece B: the binding's host policy, before any invocation; without a grant every host call stays denied
    // (S85) and its private state store, which the session's state methods reach
    if let Some(g) = grant {
        g.install(&mut session);
    }
    guard.armed = false;
    drop(guard);
    Ok(UnitWorker {
        session,
        control,
        uid: target.uid,
        pid,
        digest,
        next_invocation: 1,
        request: None,
        ended: false,
        refused_peers,
    })
}

pub mod launcher;

#[cfg(feature = "systemd-units")]
pub mod systemd;

// every build, as the launcher: each role's root `nv-stx-worker-ctl` bin serves its pool's socket with it, and the
// lb's product build ships that bin without `systemd-units`
pub mod worker_ctl;

#[cfg(test)]
mod tests;
