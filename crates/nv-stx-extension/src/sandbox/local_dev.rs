//! Local development launch (SEAM-16 §3.21 "Local development launch"): local development, never isolation evidence.
//!
//! Starts one worker executable from the author's machine under `SpawnPlan::local_dev` (seccomp, Landlock, rlimits,
//! no-new-privs, fd hygiene and parent death; no namespace, private mount, uid map or cgroup) and opens a checked
//! `nvwk/1` session to it, so `nv-stx-plugin dev` can call a hook on the real SDK loop. Safe code: the one `unsafe`
//! step is `sandbox::spawn`. Nothing here installs, binds or admits a package, and nothing a run produces is
//! isolation, conformance or card evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nv_stx_extension_api::nvwk::RPC_VERSION;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

use super::peer::ExpectedPeer;
use super::plan::{PlanError, SpawnPlan, WorkerPaths};
use super::policy::{DEFAULT_LIMITS, SandboxPolicy};
use super::spawn::{SpawnError, SpawnedWorker, WorkerExit, spawn};
use crate::rpc::hello::BrokerOffer;
use crate::rpc::proto;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};

pub use super::plan::LOCAL_DEV_LABEL;
// the session's own types, so a tool calling `launch` needs no edge of its own to nv-stx-extension-api
/// What [`LocalDevWorker::notify`] delivers to an `object.committed` observer.
pub use crate::rpc::proto::CommittedInput;
pub use nv_stx_extension_api::errors::ExtError;
pub use nv_stx_extension_api::hooks::{GateOutcome, HookId};

/// Why a local-development worker did not start.
#[derive(Debug)]
pub enum LaunchError {
    /// The executable could not be opened or read.
    Executable(io::Error),
    /// The runtime-library directories could not be read from `/proc/self/maps`.
    Libraries(io::Error),
    /// The plan could not be built.
    Plan(PlanError),
    /// The socket pair could not be created.
    Socket(io::Error),
    /// The system random source failed (the spawn nonce).
    Entropy,
    /// The spawner refused or failed.
    Spawn(SpawnError),
    /// The worker did not complete `HELLO` (it was killed and reaped).
    Hello(StartFailure),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LaunchError::Executable(e) => write!(f, "worker executable: {e}"),
            LaunchError::Libraries(e) => write!(f, "runtime-library directories: {e}"),
            LaunchError::Plan(e) => write!(f, "sandbox plan: {e:?}"),
            LaunchError::Socket(e) => write!(f, "worker socket pair: {e}"),
            LaunchError::Entropy => write!(f, "the system random source failed"),
            LaunchError::Spawn(e) => write!(f, "spawn: {e:?}"),
            LaunchError::Hello(e) => write!(f, "the worker did not complete HELLO: {e:?}"),
        }
    }
}

impl std::error::Error for LaunchError {}

/// One running local-development worker with its checked session. Dropped without `finish` (an early return or a
/// panic), it kills and reaps the worker, so no worker outlives its handle.
pub struct LocalDevWorker {
    session: BrokerSession<UnixDatagram>,
    worker: SpawnedWorker,
    next_invocation: u64,
    reaped: bool,
    /// The SHA-256 of the executed bytes: the pinned and launched digest, and `dev --serve`'s `HELLO` release digest.
    digest: [u8; 32],
}

impl Drop for LocalDevWorker {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.worker.kill();
            let _ = self.worker.wait();
        }
    }
}

/// The directories holding the shared objects mapped into this process (loader, libc, `libgcc_s`), the stand-in for
/// the release's runtime-library set: the worker is a host build linked against the same libraries.
pub fn host_library_dirs() -> io::Result<Vec<PathBuf>> {
    let maps = std::fs::read_to_string("/proc/self/maps")?;
    let dirs: BTreeSet<PathBuf> = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .filter(|p| p.starts_with('/') && p.contains(".so"))
        .filter_map(|p| Path::new(p).parent().map(Path::to_path_buf))
        .collect();
    if dirs.is_empty() {
        return Err(io::Error::other(
            "no shared object is mapped into this process",
        ));
    }
    Ok(dirs.into_iter().collect())
}

/// Starts `exe` (its directory is the package tree, read and execute) with `scratch` as its read-write directory,
/// under `SpawnPlan::local_dev`, and completes `HELLO`. The pinned and launched digests are both the SHA-256 of the
/// bytes read from the descriptor that is executed. Call from the thread that will also call `finish`: the worker's
/// parent-death signal follows the spawning thread.
pub fn launch(exe: &Path, scratch: &Path) -> Result<LocalDevWorker, LaunchError> {
    let package = exe
        .parent()
        .ok_or_else(|| {
            LaunchError::Executable(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the executable path has no directory",
            ))
        })?
        .to_path_buf();
    let paths = WorkerPaths {
        package,
        libraries: host_library_dirs().map_err(LaunchError::Libraries)?,
        scratch: scratch.to_path_buf(),
    };
    let plan = SpawnPlan::local_dev(&SandboxPolicy::for_worker(DEFAULT_LIMITS), &paths, "worker")
        .map_err(LaunchError::Plan)?;
    // the digest is of the bytes behind the descriptor that is exec'd, so a file swapped after the read is not run
    let mut file = File::open(exe).map_err(LaunchError::Executable)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(LaunchError::Executable)?;
    let digest = sha256(&bytes);
    drop(bytes);
    let mut nonce = [0u8; 32];
    aws_lc_rs::rand::fill(&mut nonce).map_err(|_| LaunchError::Entropy)?;
    let offer = BrokerOffer {
        rpc_min: RPC_VERSION,
        rpc_max: RPC_VERSION,
        known_features: 0,
        required_features: 0,
        pinned_digest: digest,
        launched_digest: digest,
        spawn_nonce: nonce,
    };
    let (broker_end, worker_end) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| LaunchError::Socket(e.into()))?;
    let exe_fd = OwnedFd::from(file);
    let worker = spawn(&plan, &exe_fd, worker_end).map_err(LaunchError::Spawn)?;
    let peer = ExpectedPeer {
        pid: worker.pid(),
        uid: rustix::process::getuid().as_raw(),
    };
    match BrokerSession::start(
        UnixDatagram::from(broker_end),
        &offer,
        HELLO_DEADLINE,
        &peer,
    ) {
        Ok(session) => Ok(LocalDevWorker {
            session,
            worker,
            next_invocation: 1,
            reaped: false,
            digest,
        }),
        Err(e) => {
            // SEAM-16 INV-EXT-18: a worker that fails HELLO is killed, never served
            let _ = worker.kill();
            let _ = worker.wait();
            Err(LaunchError::Hello(e))
        }
    }
}

impl LocalDevWorker {
    /// The worker's pid (diagnostics only: signals and waits go through the pidfd).
    pub fn pid(&self) -> i32 {
        self.worker.pid()
    }

    /// The SHA-256 of the bytes the worker was executed from.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Runs one metadata gate `hook` on `user_metadata` and `content_type` within `deadline`. An `Err` is a gate
    /// failure (timeout, hook error or crash), never a pass.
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
        };
        let input = proto::MetadataInput {
            user_metadata,
            content_type: content_type.to_owned(),
        };
        self.session.invoke(hook, context, input, deadline)
    }

    /// Delivers one `object.committed` event within `deadline`. `Ok` is the worker's `Ack`; an `Err` (a typed
    /// author error, a timeout or a crash) never changes the PUT the event describes (SEAM-16 INV-EXT-24).
    pub fn notify(
        &mut self,
        hook: HookId,
        input: proto::CommittedInput,
        deadline: Duration,
    ) -> Result<(), ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
        };
        self.session.notify(hook, context, input, deadline)
    }

    /// Ends the session (`GOAWAY`) and waits for the worker; a worker still running after `grace` is killed.
    pub fn finish(mut self, grace: Duration) -> io::Result<WorkerExit> {
        self.session.goaway("local development run done");
        let worker = &self.worker;
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let exit = std::thread::scope(|s| {
            // the pidfd is the only handle, so a late kill after the reap hits no other process
            s.spawn(move || {
                if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = stop.recv_timeout(grace) {
                    let _ = worker.kill();
                }
            });
            let exit = worker.wait();
            let _ = done.send(());
            exit
        });
        // a failed wait leaves `reaped` false, so Drop kills and retries the reap
        self.reaped = exit.is_ok();
        exit
    }
}

/// How a `dev --serve` session ended, and why one failed (the provider SDK's own types).
#[cfg(feature = "local-launch")]
pub use nv_stx_provider_sdk::nvpv::{ServeEnd, ServeError};

/// The deadline one served gate gives the worker.
#[cfg(feature = "local-launch")]
pub const SERVE_INVOKE_DEADLINE: Duration = Duration::from_secs(2);

/// The account [`serve_dev_gate`] serves as and requires of its host: this process's real uid.
#[cfg(feature = "local-launch")]
pub fn serve_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Serves one `nvpv/1` host session of `nv-stx.dev-gate.v1` on `stream` (a bed's nv-stx-storage built with its
/// `dev-gate` feature): each `DISPATCH` names a metadata hook by its §3.9 code, and its answer is `worker`'s outcome.
/// The `HELLO` offers only that family, with the worker's executed digest as the release digest the host pins. The
/// host must run as this process's own user (`SO_PEERCRED`). Any failure to answer (an unknown hook, metadata that is
/// not UTF-8, a worker that errs, times out or died) is the registered `EXT_PROVIDER_UNAVAILABLE`, so the host's gate
/// fails closed, never open (SEAM-16 INV-EXT-18).
///
/// WP-D1-07 task 7: a worker that failed (it crashed, timed out, or broke its session) is never asked again. Before
/// the session's next `DISPATCH` it is replaced by a fresh process from `relaunch` (INV-EXT-29, INV-EXT-59), whose
/// digest must be the one this session's `HELLO` pinned; a relaunch that fails, or runs other bytes, answers
/// `EXT_PROVIDER_UNAVAILABLE` and is tried again at the next `DISPATCH`. A typed author error (`HookError`) leaves the
/// worker in place.
#[cfg(feature = "local-launch")]
pub fn serve_dev_gate(
    stream: &mut std::os::unix::net::UnixStream,
    worker: &mut LocalDevWorker,
    mut relaunch: impl FnMut() -> Result<LocalDevWorker, LaunchError>,
) -> Result<ServeEnd, ServeError> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    const UNAVAILABLE: &str = "EXT_PROVIDER_UNAVAILABLE";
    let pinned = worker.digest;
    let mut failed = false;
    let hello = nv_stx_provider_sdk::nvpv::ProviderHello {
        release_digest: worker.digest,
        families: vec![(
            dev_gate::FAMILY.to_owned(),
            dev_gate::MAJOR,
            dev_gate::MINOR,
        )],
        service_identity_ref: "local-dev".to_owned(),
    };
    let me = serve_uid();
    nv_stx_provider_sdk::nvpv::serve(stream, &hello, Some(me), |_family, method, body| {
        // SEAM-16 INV-EXT-29: a failed worker is replaced by a fresh process, never asked again
        if failed {
            let fresh = relaunch().map_err(|_| UNAVAILABLE)?;
            if fresh.digest != pinned {
                return Err(UNAVAILABLE);
            }
            *worker = fresh;
            failed = false;
        }
        let hook = HookId::from_code(method).ok_or(UNAVAILABLE)?;
        let answered = if hook.name() == "object.committed" {
            serve_committed(worker, hook, body)
        } else {
            serve_gate(worker, hook, body)
        };
        answered.map_err(|f| {
            failed |= f == Served::WorkerFailed;
            UNAVAILABLE
        })
    })
}

/// Why a served `DISPATCH` was not answered: the request itself, or the worker (which is then replaced).
#[cfg(feature = "local-launch")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Served {
    BadRequest,
    WorkerFailed,
}

/// One served metadata gate: the worker's outcome, or why there is none.
#[cfg(feature = "local-launch")]
fn serve_gate(worker: &mut LocalDevWorker, hook: HookId, body: &[u8]) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let req = dev_gate::decode_request(body).map_err(|_| Served::BadRequest)?;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let content_type = utf8(req.content_type)?;
    let mut metadata = BTreeMap::new();
    for e in req.user_metadata {
        metadata.insert(utf8(e.name)?, utf8(e.value)?);
    }
    let outcome = worker
        .invoke(hook, metadata, &content_type, SERVE_INVOKE_DEADLINE)
        .map_err(|e| {
            if e == ExtError::HookError {
                Served::BadRequest
            } else {
                Served::WorkerFailed
            }
        })?;
    dev_gate::encode_reply(&outcome).map_err(|_| Served::BadRequest)
}

/// One served `object.committed` event (family minor 1): the worker's `Ack` is `COMMITTED_ACK`; its typed author
/// error is `COMMITTED_ERROR` with the error's detail as the reason. A body that does not decode, text that is not
/// UTF-8, a timeout or a dead worker answers no event: `EXT_PROVIDER_UNAVAILABLE`.
#[cfg(feature = "local-launch")]
fn serve_committed(
    worker: &mut LocalDevWorker,
    hook: HookId,
    body: &[u8],
) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let req = dev_gate::decode_committed(body).map_err(|_| Served::BadRequest)?;
    let mut user_metadata = BTreeMap::new();
    for e in req.user_metadata {
        user_metadata.insert(utf8(e.name)?, utf8(e.value)?);
    }
    let input = proto::CommittedInput {
        bucket: utf8(req.bucket)?,
        key: utf8(req.key)?,
        size: req.size,
        content_type: utf8(req.content_type)?,
        user_metadata,
    };
    match worker.notify(hook, input, SERVE_INVOKE_DEADLINE) {
        Ok(()) => Ok(dev_gate::encode_committed_reply(Ok(()))),
        Err(ExtError::HookError) => Ok(dev_gate::encode_committed_reply(Err(
            "the observer answered an error",
        ))),
        Err(_) => Err(Served::WorkerFailed),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
