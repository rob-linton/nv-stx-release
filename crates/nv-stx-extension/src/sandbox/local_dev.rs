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

use nv_stx_extension_api::capability::{CapabilityName, CapabilitySet};
use nv_stx_extension_api::nvwk::RPC_VERSION;
use nv_stx_types::id::BindingId;
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

use super::peer::ExpectedPeer;
use super::plan::{PlanError, SpawnPlan, WorkerPaths};
use super::policy::{DEFAULT_LIMITS, SandboxPolicy};
use super::spawn::{SpawnError, SpawnedWorker, WorkerExit, spawn};
use crate::rpc::hello::BrokerOffer;
use crate::rpc::proto;
use crate::rpc::session::{BrokerSession, HELLO_DEADLINE, StartFailure};

pub use super::plan::LOCAL_DEV_LABEL;
/// The broker egress [`LocalDevWorker::set_egress`] takes (S4.23 slice 2 piece A).
pub use crate::broker::egress::Egress;
/// The `https-webhook-v1` egress a `dev` run configures (feature `webhook-egress`).
#[cfg(feature = "webhook-egress")]
pub use crate::broker::egress::{
    DestinationError, EgressNet, WebhookDestination, WebhookDestinations, WebhookEgress,
    webhook_files,
};
pub use crate::broker::handles::MemorySource;
/// The types a `dev` run's webhook destinations are named with (S4.23 slice 2 piece A), so a tool needs no edge of its
/// own to nv-stx-types.
pub use nv_stx_types::generation::ConfigGeneration;
pub use nv_stx_types::id::NamespaceId;
// the session's own types, so a tool calling `launch` needs no edge of its own to nv-stx-extension-api
/// The declarations [`LocalDevWorker::set_metrics`] takes (WP-D2-02 slice 7).
pub use crate::broker::metrics::{DeclaredMetric, DeclaredMetrics, MetricKind, MetricSetError};
/// One binding's in-memory state, which [`LocalDevWorker::set_state_store`] gives the worker's session (WP-D2-02
/// slice 5); a clone shares it, so every worker of one `dev` run sees the same state.
pub use crate::broker::state::MemoryStateStore;
/// What [`LocalDevWorker::config_options`] asks and accepts (WP-D2-02 task 3).
pub use crate::rpc::callback::{Choice, OptionsPage, OptionsQuery, QueryError};
/// What [`LocalDevWorker::config_validate`] asks and accepts (WP-D2-02 task 3).
pub use crate::rpc::callback::{Finding, ValidateQuery, ValidateVerdict};
/// The binding's settings [`launch_configured`] sends, and their bound.
pub use crate::rpc::hello::{BindingConfigOffer, ConfigRefusal, MAX_SETTINGS_JSON};
/// What [`LocalDevWorker::pre_publish`] shows an `object.pre-publish` gate.
pub use crate::rpc::proto::CandidateInput;
/// What [`LocalDevWorker::notify`] delivers to an `object.committed` observer.
pub use crate::rpc::proto::CommittedInput;
/// An `object.pre-publish` gate's answer.
pub use nv_stx_extension_api::dispatch::PrePublishOutcome;
pub use nv_stx_extension_api::errors::ExtError;
pub use nv_stx_extension_api::hooks::{DenyCode, GateOutcome, HookId};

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
    /// (WP-D1-07 task 7) The executable's bytes are not the pinned release: nothing was executed.
    DigestMismatch,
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
            LaunchError::DigestMismatch => write!(
                f,
                "the executable is not the pinned release; nothing was executed"
            ),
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
    /// (S3.8) The correlation of the request the next gates are for, set with its context by [`Self::set_request`].
    request: Option<[u8; crate::broker::state::CORRELATION_LEN]>,
    /// The pinned and launched digest, and `dev --serve`'s `HELLO` release digest: the SHA-256 of the executed bytes,
    /// or (s39cp8, [`launch_release`]) the release those bytes belong to.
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
    launch_pinned(exe, scratch, None)
}

/// [`launch`], refusing an executable whose bytes are not `pinned` (WP-D1-07 task 7; SEAM-16 INV-EXT-29, INV-EXT-59):
/// the digest is taken from the descriptor that would be executed, and compared before anything is spawned, so a
/// binary swapped or rewritten on disk since the pin never runs, not even its start-up. `None` pins nothing.
pub fn launch_pinned(
    exe: &Path,
    scratch: &Path,
    pinned: Option<[u8; 32]>,
) -> Result<LocalDevWorker, LaunchError> {
    launch_configured(exe, scratch, pinned, &BindingConfigOffer::default())
}

/// [`launch_pinned`], with `config` as the binding's settings the worker gets in `HELLO_ACK` (WP-D2-02 slice 4; the
/// others launch with `{}`). `nv-stx-plugin dev --config` passes the author's file here, canonicalised (RFC 8785).
/// Settings outside the broker's bounds (`BindingConfigOffer::check`) are refused before the spawn:
/// `LaunchError::Hello(StartFailure::Config(_))`, and nothing is executed.
pub fn launch_configured(
    exe: &Path,
    scratch: &Path,
    pinned: Option<[u8; 32]>,
    config: &BindingConfigOffer,
) -> Result<LocalDevWorker, LaunchError> {
    launch_offering(exe, scratch, pinned, None, config)
}

/// (s39cp8) [`launch_configured`] of a release's executable, as the unit route launches one: `exe.path`'s bytes must be
/// `exe.file_digest` (its manifest's `files[]` entry), checked on the descriptor that is executed before anything is
/// spawned, and the worker's session is pinned to `exe.release` (pinned and launched digest both), the manifest digest
/// the binding pins. [`LocalDevWorker::digest`] is then `exe.release`. Local development, never isolation evidence.
pub fn launch_release(
    exe: &super::unit_launch::PinnedExecutable,
    scratch: &Path,
    config: &BindingConfigOffer,
) -> Result<LocalDevWorker, LaunchError> {
    launch_offering(
        &exe.path,
        scratch,
        Some(exe.file_digest),
        Some(exe.release),
        config,
    )
}

/// The launch: `pinned` is what the executed bytes must hash to; `release` is the digest the session offers (pinned
/// and launched), `None` the bytes' own.
fn launch_offering(
    exe: &Path,
    scratch: &Path,
    pinned: Option<[u8; 32]>,
    release: Option<[u8; 32]>,
    config: &BindingConfigOffer,
) -> Result<LocalDevWorker, LaunchError> {
    // the session would refuse them at start; refusing here runs nothing
    config
        .check()
        .map_err(|r| LaunchError::Hello(StartFailure::Config(r)))?;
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
    // SEAM-16 INV-EXT-29: a relaunch runs only the pinned release; checked before the spawn, on the bytes of the
    // descriptor `spawn` executes
    if pinned.is_some_and(|p| p != digest) {
        return Err(LaunchError::DigestMismatch);
    }
    // SEAM-16 INV-EXT-59: a release launch's session is bound to the release whose files[] entry the bytes just matched
    let digest = release.unwrap_or(digest);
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
        config: config.clone(),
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
            request: None,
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
    /// Kills and reaps the worker now (WP-D1-07 task 7: a failed worker is never asked again, and a spinning one stops
    /// burning its core at once, not when it is replaced). Idempotent.
    pub fn stop(&mut self) {
        if !self.reaped {
            let _ = self.worker.kill();
            let _ = self.worker.wait();
            self.reaped = true;
        }
    }

    /// The worker's pid (diagnostics only: signals and waits go through the pidfd).
    pub fn pid(&self) -> i32 {
        self.worker.pid()
    }

    /// The digest the worker's session is pinned to: the SHA-256 of the bytes it was executed from, or (s39cp8,
    /// [`launch_release`]) their release's.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// (WP-D2-04 task 7) What the broker observed of the last invocation (`BrokerSession::last_usage`).
    pub fn last_usage(&self) -> crate::broker::meters::InvocationUsage {
        self.session.last_usage()
    }

    /// Sets the codes the package declares in its manifest `errors[]` (WP-D2-02 slice 6; `nv-stx-plugin dev` reads
    /// them through V12): a `Deny` with one of them reports it, any other code `ERR_PLUGIN_CODE_UNDECLARED`. Without
    /// this call every code is undeclared.
    pub fn set_declared_codes(&mut self, codes: Vec<String>) {
        self.session.set_declared_codes(codes);
    }

    /// Grants the capabilities the package requests (`nv-stx-plugin.toml`'s `[capabilities]`, WP-D2-02 slice 5), as
    /// far as local development implements them: [`DEV_PLATFORM_CAPABILITIES`]. Each invocation's allowlist is then
    /// computed for its own hook (the hook mask applies). A name outside that set, or not a capability name, is never
    /// granted, so a call it gates is `EXT_CAPABILITY_DENIED` as on a card. Without this call every host call is denied.
    pub fn grant_requested(&mut self, requested: &[String]) {
        // SEAM-16 INV-EXT-14: the grant is the intersection of what the package requests and what this platform
        // offers; no input adds a capability
        let granted = requested
            .iter()
            .filter(|n| DEV_PLATFORM_CAPABILITIES.contains(&n.as_str()))
            .filter_map(|n| CapabilityName::new(n).ok());
        self.session
            .set_host_capabilities(CapabilitySet::from_names(granted));
    }

    /// Gives the worker's session `store` as its binding's state (WP-D2-02 slice 5). Pass a clone of one store to every
    /// worker of a `dev` run, so state persists across its invocations and its replacement workers. Without a store the
    /// state methods answer `EXT_UNSUPPORTED`.
    pub fn set_state_store(&mut self, store: MemoryStateStore) {
        self.session.set_state_store(Box::new(store));
    }

    /// Gives the worker's session `source` as the bytes `read_range` reads (S3.2): in a `dev` run, the `--body` file of
    /// the one object an `object.committed` invocation names. Without it `read_range` answers `EXT_UNSUPPORTED`.
    pub fn set_source_bytes(&mut self, source: MemorySource) {
        self.session.set_source_bytes(Box::new(source));
    }

    /// Gives the worker's session the package's declared metrics (`nv-stx-plugin.toml`'s `[[metrics]]`, WP-D2-02 slice
    /// 7) as its binding's approved set ([`dev_metrics`]). Each accepted `emit_metric` is then one event with target
    /// `nvstx.plugin.metric` naming [`DEV_BINDING`]. Without this call, or with no declaration, the method answers
    /// `EXT_UNSUPPORTED`.
    pub fn set_metrics(&mut self, metrics: DeclaredMetrics) {
        self.session.set_metrics(metrics);
    }

    /// Gives the worker's session `egress` as its binding's broker egress (S4.23 slice 2 piece A): what
    /// `egress_request` (0x0011) sends through, for [`DEV_BINDING`] in [`DEV_NAMESPACE`]. Without it the method answers
    /// `EXT_UNSUPPORTED`; `egress:https-webhook-v1` must be granted either way.
    pub fn set_egress(&mut self, egress: Box<dyn Egress>) {
        self.session.set_egress(egress);
    }

    /// (S3.9) Gives the worker's session a supervised host's grant, as the worker unit route does (S4.23 piece B):
    /// its capabilities, already cut to [`super::unit_launch::UNIT_PLATFORM_CAPABILITIES`] by
    /// [`super::unit_launch::HostGrant::of`], and its egress. Each invocation's allowlist is then computed for its own
    /// hook (the hook mask applies).
    pub fn set_host_grant(&mut self, grant: super::unit_launch::HostGrant) {
        self.session.set_host_capabilities(grant.capabilities);
        if let Some(e) = grant.egress {
            self.session.set_egress(e);
        }
    }

    /// (S3.8 correlated state) Sets, or with `None` clears, the request the next gates (`invoke`, `pre_publish`) are
    /// for: they send its correlation, and their state calls on that key reach its context (SEAM-16 §3.11). Storage's
    /// supervised gate sets it; a `dev` run never does.
    pub fn set_request(&mut self, request: Option<crate::broker::state::RequestState>) {
        self.request = request
            .as_ref()
            .map(crate::broker::state::RequestState::correlation);
        self.session.set_request_state(request);
    }

    /// A gate's correlation: the request's when one is set, else 16 fresh random bytes.
    fn correlation(&self) -> Result<Vec<u8>, ExtError> {
        match self.request {
            Some(c) => Ok(c.to_vec()),
            None => fresh_correlation(),
        }
    }

    /// Runs one metadata gate `hook` on `user_metadata` and `content_type` within `deadline`. An `Err` is a gate
    /// failure (timeout, hook error or crash), never a pass. The invocation's correlation is the request's (S3.8,
    /// [`Self::set_request`]), else 16 fresh random bytes (a local run gates no operation with a `ReconcileRef`); if
    /// the system random source fails, the gate fails with `EXT_DEPENDENCY_UNAVAILABLE` and nothing is sent.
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
            correlation: self.correlation()?,
        };
        let input = proto::MetadataInput {
            user_metadata,
            content_type: content_type.to_owned(),
        };
        self.session.invoke(hook, context, input, deadline)
    }

    /// Runs one `object.pre-publish` gate on `input` within `deadline` (WP-D2-02 slice 2). `Ok` is the worker's
    /// answer, its proposal unchecked; an `Err` (a typed author error or a wrong-kind answer as `HookError`, a timeout
    /// or a crash) is never a publish.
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
            correlation: self.correlation()?,
        };
        self.session.pre_publish(hook, context, input, deadline)
    }

    /// Runs one `put.inspect` gate on one window within `deadline` (WP-D2-03 task 3): the window goes to the worker
    /// as `INVOKE_EVENT` and `DATA` frames (SEAM-16 §3.12). The answer maps as a metadata gate's.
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
            correlation: self.correlation()?,
        };
        self.session
            .inspect(hook, context, input, window, bytes, deadline)
    }

    /// Runs one `multipart.part-ready` gate on one UploadPart within `deadline` (WP-D2-03 task 3; M1: no part bytes).
    /// The answer maps as a metadata gate's.
    pub fn part_ready(
        &mut self,
        hook: HookId,
        input: proto::PartInput,
        deadline: Duration,
    ) -> Result<GateOutcome, ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: fresh_correlation()?,
        };
        self.session.part_ready(hook, context, input, deadline)
    }

    /// Delivers one `object.committed` event within `deadline`. `Ok` is the worker's `Ack`; an `Err` (a typed
    /// author error, a timeout or a crash) never changes the PUT the event describes (SEAM-16 INV-EXT-24). The
    /// correlation is as for [`Self::invoke`].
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
            correlation: fresh_correlation()?,
        };
        self.session.notify(hook, context, input, deadline)
    }

    /// As [`Self::notify`], for an event delivered as a job under `lease` (S3.4): the invocation gets one Job handle and
    /// may heartbeat and checkpoint through it (`BrokerSession::notify_job`).
    pub fn notify_job(
        &mut self,
        hook: HookId,
        input: proto::CommittedInput,
        deadline: Duration,
        lease: &dyn crate::broker::job::JobLease,
    ) -> Result<(), ExtError> {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        let context = proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: fresh_correlation()?,
        };
        self.session
            .notify_job(hook, context, input, deadline, lease)
    }

    /// Runs the worker's `config.options` callback on `query` within `deadline` (cut to the 2 s callback wall time;
    /// WP-D2-02 task 3), bound to the digest the worker was executed from. `Ok` is a page within the bounds; an `Err`
    /// (an author error, a non-page answer, a page out of bounds, a timeout or a crash) is an unavailable resolver,
    /// never an empty page.
    pub fn config_options(
        &mut self,
        query: &OptionsQuery,
        deadline: Duration,
    ) -> Result<OptionsPage, ExtError> {
        let context = self.callback_context();
        self.session
            .config_options(context, query, self.digest, deadline)
    }

    /// Runs the worker's `config.validate` callback on `query` within `deadline` (cut to the 2 s callback wall time;
    /// WP-D2-02 task 3), bound to the digest the worker was executed from. `Ok` is the verdict the worker stated
    /// explicitly; an `Err` (an author error, a missing or contradictory verdict, an answer of another kind, a finding
    /// out of bounds, a timeout or a crash) is an unavailable validator, never valid.
    pub fn config_validate(
        &mut self,
        query: &ValidateQuery,
        deadline: Duration,
    ) -> Result<ValidateVerdict, ExtError> {
        let context = self.callback_context();
        self.session
            .config_validate(context, query, self.digest, deadline)
    }

    /// The invocation context of the next callback: a fresh invocation ID and no correlation (a callback acts for no
    /// operation, so it names no `ReconcileRef`); the session sets the code and deadline.
    fn callback_context(&mut self) -> proto::InvocationContext {
        let n = self.next_invocation;
        self.next_invocation = n.saturating_add(1);
        proto::InvocationContext {
            invocation_id: n.to_be_bytes().to_vec(),
            hook: 0,
            binding_set_generation: 0,
            deadline_ms: 0,
            correlation: Vec::new(),
        }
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

/// The capabilities local development implements and so can grant (WP-D2-02 slice 5): `log.emit` (0x000B, slice 3),
/// `state.private` (0x0006/0x0007, against the run's `MemoryStateStore`), `metric.emit` (0x000A, slice 7, against
/// the package's declared metrics) and `metadata.read` (0x0002 `describe`, S3.2: the Source handle of the object an
/// `object.pre-publish` or `object.committed` hook is invoked on) and `source.read` (0x0001 `read_range`, S3.2: the
/// bytes of that object, from what [`LocalDevWorker::set_source_bytes`] holds; the hook mask keeps it to
/// `object.committed`) and `egress:https-webhook-v1` (0x0011 `egress_request`, S4.23 slice 2 piece A: through what
/// [`LocalDevWorker::set_egress`] holds, else `EXT_UNSUPPORTED`).
pub const DEV_PLATFORM_CAPABILITIES: [&str; 6] = [
    "log.emit",
    "state.private",
    "metric.emit",
    "metadata.read",
    "source.read",
    "egress:https-webhook-v1",
];

/// The binding a local-development run's metric events name (WP-D2-02 slice 7). SEAM-02 §3.2 refuses the all-zero
/// ID, so the dev binding is the smallest valid one, bytes `00…01`, text `bd_00000000000000000000000001`. No card
/// mints it: a card's IDs are random 128-bit values.
pub const DEV_BINDING: BindingId = match BindingId::from_bytes(DEV_BINDING_BYTES) {
    Ok(b) => b,
    // a non-zero constant is a valid ID; a zero one would fail to compile here
    Err(_) => unreachable!(),
};
const DEV_BINDING_BYTES: [u8; 16] = {
    let mut b = [0u8; 16];
    b[15] = 1;
    b
};

/// The namespace a local-development run's binding is in (S4.23 slice 2 piece A): the smallest valid ID, text
/// `ns_00000000000000000000000001`, as [`DEV_BINDING`]. Its webhook destinations are the ones a run configures for it;
/// a destination configured for any other namespace is refused to the worker as if it did not exist.
pub const DEV_NAMESPACE: NamespaceId = match NamespaceId::from_bytes(DEV_BINDING_BYTES) {
    Ok(n) => n,
    // a non-zero constant is a valid ID; a zero one would fail to compile here
    Err(_) => unreachable!(),
};

/// A local-development run's approved metric set: `metrics` under [`DEV_BINDING`]. A set the verifier would refuse (a
/// duplicate, a reserved or malformed name, more than 64) is refused here too.
pub fn dev_metrics(metrics: Vec<DeclaredMetric>) -> Result<DeclaredMetrics, MetricSetError> {
    DeclaredMetrics::new(DEV_BINDING, metrics)
}

/// 16 bytes from the system random source, never all zero: a local invocation's correlation.
fn fresh_correlation() -> Result<Vec<u8>, ExtError> {
    let mut c = [0u8; 16];
    aws_lc_rs::rand::fill(&mut c).map_err(|_| ExtError::DependencyUnavailable)?;
    // all zero names no ReconcileRef (the session refuses it); a source that returns it is not working
    if c.iter().all(|b| *b == 0) {
        return Err(ExtError::DependencyUnavailable);
    }
    Ok(c.to_vec())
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
/// host must run as this process's own user (`SO_PEERCRED`). Any failure to answer is a registered error status, so
/// the host's gate fails closed, never open (SEAM-16 INV-EXT-18): an unknown hook or metadata that is not UTF-8 is
/// `EXT_PROVIDER_UNAVAILABLE`, and a worker failure is typed as below.
///
/// WP-D1-07 task 7: a worker that failed (it crashed, timed out, or broke its session) is stopped at once and never
/// asked again; that `DISPATCH` answers the typed `EXT_HOOK_TIMEOUT` or `EXT_WORKER_CRASHED` (registered, so the host
/// sees the cause; still a failure, never a pass). Before the session's next `DISPATCH` the worker is replaced by a
/// fresh process from `relaunch` (INV-EXT-29, INV-EXT-59), which must run the release this session's `HELLO` pinned
/// (pass `launch_pinned` with it, so other bytes never execute; the digest is checked again here). A relaunch that
/// fails answers `EXT_PROVIDER_UNAVAILABLE`, and the next attempt waits [`RELAUNCH_BACKOFF_MIN`], doubling to
/// [`RELAUNCH_BACKOFF_MAX`]. A typed author error (`HookError`) leaves the worker in place.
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
    let mut backoff = RELAUNCH_BACKOFF_MIN;
    let mut retry_at: Option<std::time::Instant> = None;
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
        // SEAM-16 INV-EXT-29: a failed worker is replaced by a fresh process of the pinned release, never asked again
        if failed {
            let now = std::time::Instant::now();
            if retry_at.is_some_and(|t| now < t) {
                return Err(UNAVAILABLE);
            }
            match relaunch() {
                Ok(fresh) if fresh.digest == pinned => {
                    *worker = fresh;
                    failed = false;
                    retry_at = None;
                    backoff = RELAUNCH_BACKOFF_MIN;
                }
                // a refused or failed relaunch (a fresh process of other bytes is dropped, so killed) waits its backoff
                _ => {
                    retry_at = Some(now + backoff);
                    backoff = (backoff * 2).min(RELAUNCH_BACKOFF_MAX);
                    return Err(UNAVAILABLE);
                }
            }
        }
        let hook = HookId::from_code(method).ok_or(UNAVAILABLE)?;
        let answered = match hook.name() {
            // (S3.9 slice 5a) a job.requested job carries the pinned version as a CommittedInput, as object.committed's
            "object.committed" | "job.requested" => serve_committed(worker, hook, body),
            "object.pre-publish" => serve_pre_publish(worker, hook, body),
            "put.inspect" => serve_inspect(worker, hook, body),
            "multipart.part-ready" => serve_part(worker, hook, body),
            _ => serve_gate(worker, hook, body),
        };
        answered.map_err(|f| match f {
            Served::BadRequest => UNAVAILABLE,
            Served::WorkerFailed(code) => {
                worker.stop();
                failed = true;
                code
            }
        })
    })
}

/// The first wait before a failed relaunch is tried again.
#[cfg(feature = "local-launch")]
pub const RELAUNCH_BACKOFF_MIN: Duration = Duration::from_millis(100);
/// The longest wait between relaunch attempts.
#[cfg(feature = "local-launch")]
pub const RELAUNCH_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Why a served `DISPATCH` was not answered: the request itself, or the worker (stopped, then replaced), with the
/// registered code that names how it failed.
#[cfg(feature = "local-launch")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Served {
    BadRequest,
    WorkerFailed(&'static str),
}

/// The registered code of a worker failure: a missed deadline is `EXT_HOOK_TIMEOUT`, every other failure of the worker
/// or its session `EXT_WORKER_CRASHED` (SEAM-16 §6.1, kind `gate_indeterminate`).
#[cfg(feature = "local-launch")]
fn worker_failed(e: &ExtError) -> Served {
    match e {
        ExtError::HookTimeout => Served::WorkerFailed("EXT_HOOK_TIMEOUT"),
        _ => Served::WorkerFailed("EXT_WORKER_CRASHED"),
    }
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
        .map_err(|e| match e {
            // a typed author error, or no correlation to send (nothing was sent): the worker is not at fault
            ExtError::HookError | ExtError::DependencyUnavailable => Served::BadRequest,
            _ => worker_failed(&e),
        })?;
    dev_gate::encode_reply(&outcome).map_err(|_| Served::BadRequest)
}

/// One served `object.committed` event (family minor 1): the worker's `Ack` is `COMMITTED_ACK`; its typed author
/// error is `COMMITTED_ERROR` with the error's detail as the reason. A body that does not decode, text that is not
/// UTF-8, a timeout or a dead worker answers no event: `EXT_PROVIDER_UNAVAILABLE`.
/// (family minor 5) The request's `output_allowed` (tag 6) decodes at the offered minor; the reply never carries an
/// output, since the local-dev worker proposes none.
#[cfg(feature = "local-launch")]
fn serve_committed(
    worker: &mut LocalDevWorker,
    hook: HookId,
    body: &[u8],
) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let req = dev_gate::decode_committed(body, dev_gate::MINOR).map_err(|_| Served::BadRequest)?;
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
        // S3.2: the broker session issues the Source handle when the invocation may call describe
        source_handle: Vec::new(),
        job_handle: Vec::new(),
        output_grant: Vec::new(),
        version_seq: 0,
        version_kind: 0,
    };
    match worker.notify(hook, input, SERVE_INVOKE_DEADLINE) {
        Ok(()) => Ok(dev_gate::encode_committed_reply(Ok(()))),
        Err(ExtError::HookError) => Ok(dev_gate::encode_committed_reply(Err(
            "the observer answered an error",
        ))),
        // no correlation to send (nothing was sent), or (S4.23 piece C) a webhook the worker sent was not delivered:
        // no event was delivered, and the worker is not at fault
        Err(ExtError::DependencyUnavailable) => Err(Served::BadRequest),
        Err(e) => Err(worker_failed(&e)),
    }
}

/// One served `object.pre-publish` gate (family minor 2): the worker's proposal, DENY or INDETERMINATE as the reply's
/// outcome, and its typed author error (or a wrong-kind answer) as `PREPUBLISH_ERROR`. A body that does not decode or
/// text that is not UTF-8 is `EXT_PROVIDER_UNAVAILABLE`; a missed deadline or a dead worker is its typed status
/// (`EXT_HOOK_TIMEOUT`, `EXT_WORKER_CRASHED`), as for a metadata gate. Never a publish on its own: the host rechecks.
#[cfg(feature = "local-launch")]
fn serve_pre_publish(
    worker: &mut LocalDevWorker,
    hook: HookId,
    body: &[u8],
) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let req = dev_gate::decode_candidate(body).map_err(|_| Served::BadRequest)?;
    let mut user_metadata = BTreeMap::new();
    for e in req.user_metadata {
        user_metadata.insert(utf8(e.name)?, utf8(e.value)?);
    }
    let input = proto::CandidateInput {
        bucket: utf8(req.bucket)?,
        key: utf8(req.key)?,
        size: req.size,
        content_type: utf8(req.content_type)?,
        user_metadata,
        // S3.2: the broker session issues the Source handle when the invocation may call describe
        source_handle: Vec::new(),
    };
    match worker.pre_publish(hook, input, SERVE_INVOKE_DEADLINE) {
        Ok(answer) => Ok(dev_gate::encode_prepublish_reply(Ok(&answer))),
        Err(ExtError::HookError) => Ok(dev_gate::encode_prepublish_reply(Err(
            "the gate answered an author error or an answer of the wrong kind",
        ))),
        Err(e) => Err(worker_failed(&e)),
    }
}

/// One served `put.inspect` gate (family minor 3, WP-D2-03 task 3): the window is checked against its bound, length
/// and SHA-256 before the worker sees a byte, then sent as `INVOKE` + `INVOKE_EVENT` + `DATA`; the worker's decision
/// is the reply. A body that fails any check, or text that is not UTF-8, is `EXT_PROVIDER_UNAVAILABLE`; a missed
/// deadline or a dead worker is its typed status, as for a metadata gate.
#[cfg(feature = "local-launch")]
fn serve_inspect(
    worker: &mut LocalDevWorker,
    hook: HookId,
    body: &[u8],
) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let req = dev_gate::decode_inspect(body).map_err(|_| Served::BadRequest)?;
    if sha256(&req.window).as_slice() != req.window_sha256.as_slice() {
        return Err(Served::BadRequest);
    }
    let mut user_metadata = BTreeMap::new();
    for e in req.user_metadata {
        user_metadata.insert(utf8(e.name)?, utf8(e.value)?);
    }
    let input = proto::InspectInput {
        bucket: utf8(req.bucket)?,
        key: utf8(req.key)?,
        size: req.size,
        content_type: utf8(req.content_type)?,
        user_metadata,
    };
    let window = proto::StreamWindow {
        offset: req.offset,
        len: req.len,
        eos: req.eos,
        extensions: Default::default(),
    };
    let outcome = worker
        .inspect(hook, input, window, &req.window, SERVE_INVOKE_DEADLINE)
        .map_err(|e| {
            if e == ExtError::HookError {
                Served::BadRequest
            } else {
                worker_failed(&e)
            }
        })?;
    dev_gate::encode_reply(&outcome).map_err(|_| Served::BadRequest)
}

/// One served `multipart.part-ready` gate (family minor 4, WP-D2-03 task 3): the part's identity goes to the worker
/// and its decision is the reply. A body that does not decode (a field the method does not define included), a part
/// number outside 1..=10000 or text that is not UTF-8 is `EXT_PROVIDER_UNAVAILABLE`; a missed deadline or a dead
/// worker is its typed status, as for a metadata gate.
#[cfg(feature = "local-launch")]
fn serve_part(worker: &mut LocalDevWorker, hook: HookId, body: &[u8]) -> Result<Vec<u8>, Served> {
    use nv_stx_extension_api::provider_channel::dev_gate;
    let utf8 = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Served::BadRequest);
    let req = dev_gate::decode_part(body).map_err(|_| Served::BadRequest)?;
    let input = proto::PartInput {
        bucket: utf8(req.bucket)?,
        key: utf8(req.key)?,
        upload_id: utf8(req.upload_id)?,
        part_number: req.part_number,
        size: req.size,
    };
    let outcome = worker
        .part_ready(hook, input, SERVE_INVOKE_DEADLINE)
        .map_err(|e| {
            if e == ExtError::HookError {
                Served::BadRequest
            } else {
                worker_failed(&e)
            }
        })?;
    dev_gate::encode_reply(&outcome).map_err(|_| Served::BadRequest)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod pin_tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // a test module; SEAM-01 §3.11 allows these in tests
    use super::*;

    /// WP-D1-07 task 7 (the XO's L2): a pinned launch compares the digest before anything is spawned. The file is
    /// not a worker, so a launch that got as far as the spawn fails there (never `DigestMismatch`); only the pin
    /// check answers `DigestMismatch`.
    #[test]
    fn a_pinned_launch_refuses_other_bytes_before_the_spawn_and_runs_its_own() {
        let dir = std::env::temp_dir().join(format!("nvstx-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("scratch")).unwrap();
        let exe = dir.join("worker");
        let bytes = b"not the pinned release\n";
        std::fs::write(&exe, bytes).unwrap();
        let mine = sha256(bytes);
        let mut other = mine;
        other[0] ^= 1;
        // DENY: other bytes than the pin are refused, nothing executed
        match launch_pinned(&exe, &dir.join("scratch"), Some(other)) {
            Err(LaunchError::DigestMismatch) => {}
            Err(e) => panic!("a mismatched pin must refuse before the spawn, got {e}"),
            Ok(_) => panic!("a mismatched pin launched a worker"),
        }
        // ALLOW twin: the pinned bytes pass the check and reach the spawn (which these bytes then fail)
        let pinned = launch_pinned(&exe, &dir.join("scratch"), Some(mine));
        assert!(
            !matches!(pinned, Err(LaunchError::DigestMismatch)),
            "the pinned bytes were refused"
        );
        drop(pinned);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// s39cp8 (SEAM-16 INV-EXT-59): a release launch checks the bytes against the release's `files[]` entry before the
    /// spawn. DENY: tampered bytes (not the entry) answer `DigestMismatch`, which only the pre-spawn check answers, so
    /// nothing was executed. ALLOW twin: the entry's bytes under a release digest that is not their own pass the check
    /// and reach the spawn (which these bytes, not a worker, then fail).
    #[test]
    fn a_release_launch_refuses_tampered_bytes_before_the_spawn() {
        use super::super::unit_launch::PinnedExecutable;
        let dir = std::env::temp_dir().join(format!("nvstx-rel-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("scratch")).unwrap();
        let exe = dir.join("worker");
        let bytes = b"the release's entry\n";
        std::fs::write(&exe, bytes).unwrap();
        let entry = sha256(bytes);
        let release = [0x5A; 32];
        assert_ne!(
            release, entry,
            "harness: the release digest is not the bytes'"
        );
        let cfg = BindingConfigOffer::default();
        let mut tampered = entry;
        tampered[0] ^= 1;
        match launch_release(
            &PinnedExecutable::of_release(exe.clone(), tampered, release),
            &dir.join("scratch"),
            &cfg,
        ) {
            Err(LaunchError::DigestMismatch) => {}
            Err(e) => panic!("tampered bytes must refuse before the spawn, got {e}"),
            Ok(_) => panic!("tampered bytes launched a worker"),
        }
        let ok = launch_release(
            &PinnedExecutable::of_release(exe, entry, release),
            &dir.join("scratch"),
            &cfg,
        );
        assert!(
            !matches!(ok, Err(LaunchError::DigestMismatch)),
            "the entry's bytes were refused"
        );
        drop(ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WP-D2-02 slice 7: the dev binding's text form (computed outside the code, in Python, from the SEAM-02 §3.2
    /// rule), and the dev set refuses what the verifier refuses.
    #[test]
    fn the_dev_binding_is_the_smallest_valid_id_and_dev_metrics_are_checked() {
        assert_eq!(DEV_BINDING.to_string(), "bd_00000000000000000000000001");
        let decl = |n: &str| DeclaredMetric {
            name: n.to_owned(),
            kind: MetricKind::Counter,
        };
        let set = dev_metrics(vec![decl("rows_seen")]).unwrap();
        assert_eq!(set.binding(), DEV_BINDING);
        assert!(set.lookup("rows_seen").is_some());
        assert!(dev_metrics(vec![decl("nvstx_rows")]).is_err());
        assert!(dev_metrics(vec![decl("a"), decl("a")]).is_err());
    }
}
