//! The card's `dev.*` operations over `nvcc/1` (WP-D1-01 T6c; SEAM-17 §3.18.4; nv-stx3's T6c rulings of 8 November
//! 2026). [`DEV_OPS`] is the one table: [`super::delegation::SessionAuth::authorize`] dispatches only an op it lists,
//! and `dev.capabilities.get` answers its names, so an op is served exactly when it is listed.
//!
//! The §3.12 checks run before any of these (checks 6 and 8 in `authorize`): `channel.dev` negotiated on the session,
//! the binding's own `console_role` (`0x8021` key 16) `pdk`, group `dev` delegated, and the request's development
//! binding (key 14) naming this card, this binding generation, and the node's current mode `Development` at its
//! current epoch, within the shorter of the two TTLs. Reads are exempt from check 9 (`operation_key`): a key a read
//! carries is ignored and no idempotency record is written. No dev read is audited (nv-stx3's ruling).
//!
//! `dev.processes.list` (S2.11 WP-D1-11) is a read ([`processes`]): the card's hosted provider processes, providers
//! only in this build (plugin workers are not listed), as the provider set's statuses hold them at the request, one
//! entry per hosted instance in instance order.
//!
//! `dev.bundles.capture` (S2.13 PR-4, WP-D1-13) is a read (XO ruling OQ2): no operation key, no audit. [`bundle`]
//! answers the card's typed repro-bundle contribution ([`crate::mgmt::dev_bundles`]), off the channel's task.
//!
//! `dev.test_clock.set` (a write) and `dev.test_clock.get` (a read) (SEAM-06 test-clock slice (c)) are answered by
//! [`test_clock`], off the channel's task: the node in `Development` at the request's epoch, a set's script within the
//! one constructor's bounds (`MGT_FIELD_INVALID` otherwise), then storage's `system.time.test_clock_script`, which
//! checks its own epoch again and holds the script in memory for that epoch only. An accepted set is audited
//! (owner ruling "(C)", 19 November 2026): the card's J1 `mgt.devmode.test_clock_script_set` record is written after
//! storage's answer and before the route's; if it cannot be written, storage's script is cleared and the set is
//! answered `ERR_DEPENDENCY_UNAVAILABLE`. A refused set and every get write no record.
//!
//! `dev.faults.arm` (WP-D1-11) is a write: check 9 applies, and its handler is [`super::faults::arm`]. So is
//! `dev.faults.disarm` (S2.13 WP-D1-13), handled by [`super::faults::disarm`].
//!
//! `dev.workspace.reset` and `dev.workspace.reseed` (WP-D1-04 task 5; SEAM-17 §3.18.4, PDE §2 L37) are writes too
//! ([`workspace`]): they replace the development session's disposable workspace on this card. Today that workspace is
//! the failpoints the session armed (the card holds no other per-session state), so the card drops them, re-checking
//! `Development` at the request's epoch under the development-mode state's read lock, and answers what it replaced.
//! No synthetic fixture set exists yet, so `reseed` reseeds none and says so (`fixtures_reseeded` 0). Nothing is
//! journalled: the card's identity, its binding (generations, delegation) and its revocation floors are untouched.

use std::num::NonZeroU64;

use nv_stx_config::devmode::NodeMode;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelRequest, ChannelResponse, DEV_BUNDLES_CAPTURE_OP,
    DEV_CAPABILITIES_GET_OP, DEV_DUMPS_CAPTURE_OP, DEV_DUMPS_FETCH_OP, DEV_DUMPS_LIST_OP,
    DEV_FAULTS_ARM_OP, DEV_FAULTS_DISARM_OP, DEV_PROCESSES_LIST_OP, DEV_PROFILES_START_OP,
    DEV_STATE_SNAPSHOT_OP, DEV_TEST_CLOCK_GET_OP, DEV_TEST_CLOCK_SET_OP, DEV_WORKSPACE_RESEED_OP,
    DEV_WORKSPACE_RESET_OP, DevCapabilities, DevProcess, DevProcesses, DevStateSnapshot,
    DevTestClock, DevTestClockStep, DevWorkspaceReset, DevWorkspaceResult, MAX_DEV_PROCESSES,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_errors::{ErrorCode, con, err, mgt};
use nv_stx_types::ArtifactDigest;
use tokio::time::Instant;

use super::delegation::refusal;
use super::faults;
use crate::devmode::DevMode;
use crate::devmode::test_clock::{self, ScriptSpec, SpecStep};
use crate::mgmt::console_audit::TestClockScriptSet;
use crate::mgmt::console_channel::ChannelTarget;
use crate::mgmt::providers::{HOSTED, HOSTED_N, ProviderSet, ProviderState, ProviderStatus};

// the hosted set always fits one dev.processes.list answer
const _: () = assert!(HOSTED_N <= MAX_DEV_PROCESSES);

/// What serves a listed op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handler {
    /// [`capabilities`].
    Capabilities,
    /// [`snapshot`] (T6d).
    Snapshot,
    /// [`processes`] (S2.11 WP-D1-11).
    Processes,
    /// [`faults::arm`] (WP-D1-11).
    FaultsArm,
    /// [`faults::disarm`] (S2.13 WP-D1-13).
    FaultsDisarm,
    /// [`workspace`] (WP-D1-04 task 5): `reseed` for `dev.workspace.reseed`.
    Workspace { reseed: bool },
    /// [`dumps`] (S2.11 slice 2): `dev.dumps.capture`, through the helper.
    DumpsCapture,
    /// [`dumps`] (S2.11 slice 2): `dev.dumps.list`.
    DumpsList,
    /// [`dumps`] (S2.11 slice 3): `dev.profiles.start`, through the helper.
    ProfilesStart,
    /// [`dumps`] (S2.11 slice 2b): `dev.dumps.fetch`.
    DumpsFetch,
    /// [`bundle`] (S2.13 PR-4): `dev.bundles.capture`, a read.
    BundleCapture,
    /// [`test_clock`] (SEAM-06 test-clock slice (c)): `dev.test_clock.set`, through storage.
    TestClockSet,
    /// [`test_clock`] (SEAM-06 test-clock slice (c)): `dev.test_clock.get`, a read, through storage.
    TestClockGet,
}

/// What an op reads at the request: the binding as the journal holds it now (generations, revision, key epoch,
/// journal high seq), the node's mode and epoch now, the node's development-mode state (`dev.faults.arm` re-checks
/// the mode under its lock and arms into its registry; `None` on a card without one), and the agent's provider set
/// (`dev.processes.list` reads its statuses; `None` when the packages store has none, a test's store).
pub(crate) struct DevContext<'a> {
    pub(crate) target: &'a ChannelTarget,
    pub(crate) mode: ModeCode,
    pub(crate) development_epoch: NonZeroU64,
    pub(crate) devmode: Option<&'a DevMode>,
    pub(crate) providers: Option<&'a ProviderSet>,
}

/// One `dev.*` operation this card build serves.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DevOp {
    pub(crate) name: &'static str,
    /// A read: exempt from §3.12 check 9.
    pub(crate) read: bool,
    pub(crate) handler: Handler,
}

/// Every `dev.*` operation this card build serves (the one table).
pub(crate) const DEV_OPS: &[DevOp] = &[
    DevOp {
        name: DEV_CAPABILITIES_GET_OP,
        read: true,
        handler: Handler::Capabilities,
    },
    DevOp {
        name: DEV_STATE_SNAPSHOT_OP,
        read: true,
        handler: Handler::Snapshot,
    },
    DevOp {
        name: DEV_PROCESSES_LIST_OP,
        read: true,
        handler: Handler::Processes,
    },
    DevOp {
        name: DEV_FAULTS_ARM_OP,
        read: false,
        handler: Handler::FaultsArm,
    },
    DevOp {
        name: DEV_FAULTS_DISARM_OP,
        read: false,
        handler: Handler::FaultsDisarm,
    },
    DevOp {
        name: DEV_WORKSPACE_RESET_OP,
        read: false,
        handler: Handler::Workspace { reseed: false },
    },
    DevOp {
        name: DEV_WORKSPACE_RESEED_OP,
        read: false,
        handler: Handler::Workspace { reseed: true },
    },
    DevOp {
        name: DEV_DUMPS_CAPTURE_OP,
        read: false,
        handler: Handler::DumpsCapture,
    },
    DevOp {
        name: DEV_DUMPS_LIST_OP,
        read: true,
        handler: Handler::DumpsList,
    },
    DevOp {
        name: DEV_DUMPS_FETCH_OP,
        read: true,
        handler: Handler::DumpsFetch,
    },
    // XO ruling OQ2: a read (no operation_key, no card audit)
    DevOp {
        name: DEV_BUNDLES_CAPTURE_OP,
        read: true,
        handler: Handler::BundleCapture,
    },
    // Test-clock slice (c) of SEAM-06 (nv-stx3's ruling (i)): a mutation (an operation key, check 9) and its read
    DevOp {
        name: DEV_TEST_CLOCK_SET_OP,
        read: false,
        handler: Handler::TestClockSet,
    },
    DevOp {
        name: DEV_TEST_CLOCK_GET_OP,
        read: true,
        handler: Handler::TestClockGet,
    },
    DevOp {
        name: DEV_PROFILES_START_OP,
        read: false,
        handler: Handler::ProfilesStart,
    },
];

/// The listed op named `name`.
pub(crate) fn lookup(name: &str) -> Option<&'static DevOp> {
    DEV_OPS.iter().find(|o| o.name == name)
}

/// The `dev.capabilities.get` answer: the listed ops, sorted (`dev.faults.arm` and `dev.faults.disarm` on every
/// build: without `dev-failpoints` they answer `unsupported_feature`); no debug capability is served yet, and no
/// failpoint is named here yet (a `dev-failpoints` build's points are `schemas/records/mgmt/failpoints.v1.json`'s).
pub(crate) fn capabilities() -> DevCapabilities {
    let mut ops: Vec<String> = DEV_OPS.iter().map(|o| o.name.to_owned()).collect();
    ops.sort();
    DevCapabilities {
        ops,
        ..DevCapabilities::default()
    }
}

/// The `dev.state.snapshot` answer (T6d; nv-stx3's ruling (5)): `ctx` as it is at the request. The loaded core is
/// absent: the card does not report it yet (its HELLO key 15 is zeros).
pub(crate) fn snapshot(ctx: &DevContext<'_>) -> DevStateSnapshot {
    DevStateSnapshot {
        binding_generation: ctx.target.g,
        credential_generation: ctx.target.credential_generation,
        delegation_revision: ctx.target.delegation_revision,
        key_epoch: ctx.target.key_epoch,
        mode: ctx.mode,
        development_epoch: ctx.development_epoch,
        journal_high_seq: ctx.target.journal_high_seq,
        loaded_core: None,
        critical_keys: Vec::new(),
    }
}

/// The `dev.processes.list` answer (S2.11 WP-D1-11): one entry per hosted provider instance ([`HOSTED`]), sorted by
/// instance, read from `providers`' statuses at `now`: the state word the services list uses, and while a session is
/// up its admitted release and whole seconds since it came up (`null` otherwise). Providers only in this build: plugin
/// workers are not listed. Without a provider set every instance is `not_installed`, which is what a fresh set reports
/// before its first run set.
pub(crate) fn processes(providers: Option<&ProviderSet>, now: std::time::Instant) -> DevProcesses {
    let statuses = providers.map(ProviderSet::statuses);
    let mut processes: Vec<DevProcess> = HOSTED
        .iter()
        .enumerate()
        .map(|(i, spec)| {
            let st = statuses.as_ref().and_then(|s| s.get(i));
            DevProcess {
                instance: spec.instance.to_owned(),
                state: st
                    .map_or(ProviderState::NotInstalled, ProviderStatus::get)
                    .as_str()
                    .to_owned(),
                running_release: st
                    .and_then(ProviderStatus::running_release)
                    .map(ArtifactDigest),
                up_for_s: st
                    .and_then(ProviderStatus::up_since)
                    .map(|at| now.saturating_duration_since(at).as_secs()),
            }
        })
        .collect();
    processes.sort_by(|a, b| a.instance.cmp(&b.instance));
    DevProcesses {
        processes,
        critical_keys: Vec::new(),
    }
}

/// The RESPONSE of `req` (received at `received`, answered at `now`) for `op`, which passed the §3.12 checks, reading
/// `ctx`.
pub(crate) fn answer(
    op: &DevOp,
    req: &ChannelRequest,
    received: Instant,
    now: Instant,
    ctx: &DevContext<'_>,
) -> ChannelResponse {
    let request_id = req.request_id;
    let body = match op.handler {
        Handler::Capabilities => capabilities().encode(),
        Handler::Snapshot => snapshot(ctx).encode(),
        Handler::Processes => processes(ctx.providers, std::time::Instant::now()).encode(),
        Handler::FaultsArm => {
            match faults::arm(req, received, now, ctx.target.node_id, ctx.devmode) {
                Ok(a) => a.encode(),
                Err(code) => return refusal(request_id, code),
            }
        }
        Handler::FaultsDisarm => match faults::disarm(req, now, ctx.devmode) {
            Ok(d) => d.encode(),
            Err(code) => return refusal(request_id, code),
        },
        Handler::Workspace { reseed } => match workspace(req, ctx.devmode, reseed) {
            Ok(r) => r.encode(),
            Err(code) => return refusal(request_id, code),
        },
        // served by [`dumps`], [`bundle`] and [`test_clock`], off the channel's task; never reaches here
        Handler::DumpsCapture
        | Handler::DumpsList
        | Handler::DumpsFetch
        | Handler::BundleCapture
        | Handler::ProfilesStart
        | Handler::TestClockSet
        | Handler::TestClockGet => {
            return refusal(request_id, err::ERR_INTERNAL);
        }
    };
    ok(request_id, body)
}

/// The 200 RESPONSE of an encoded body; an encoding failure is `ERR_INTERNAL`.
fn ok<E>(request_id: nv_stx_types::id::RequestId, body: Result<Vec<u8>, E>) -> ChannelResponse {
    match body {
        Ok(b) => ChannelResponse {
            request_id,
            http_status: 200,
            error: None,
            headers: Vec::new(),
            operation_id: None,
            body: BodyDescriptor::Inline(b),
            critical_keys: Vec::new(),
        },
        Err(_) => refusal(request_id, err::ERR_INTERNAL),
    }
}

/// `dev.dumps.capture`, `dev.dumps.list`, `dev.dumps.fetch` and `dev.profiles.start` of `req`, which passed the §3.12 checks ([`crate::mgmt::dev_dumps`]): the
/// binding's console delegate is the owner; the helper wait and the directory read run on a blocking thread. A card
/// without a packages store answers `ERR_UNSUPPORTED`.
pub(crate) async fn dumps(
    op: &DevOp,
    req: &ChannelRequest,
    binding: nv_stx_types::id::ConsoleBindingId,
    packages: Option<&std::sync::Arc<crate::mgmt::package::PackageHost>>,
) -> ChannelResponse {
    use crate::mgmt::dev_dumps;
    let request_id = req.request_id;
    let Some(p) = packages.cloned() else {
        return refusal(request_id, err::ERR_UNSUPPORTED);
    };
    let Some(owner) = super::dispatch::delegate_principal(binding) else {
        return refusal(request_id, err::ERR_INTERNAL);
    };
    let Some(dev) = req.dev.clone() else {
        return refusal(request_id, err::ERR_MALFORMED_MESSAGE);
    };
    let handler = op.handler;
    let body = match &req.body {
        BodyDescriptor::Inline(b) => b.clone(),
        _ if handler != Handler::DumpsList => {
            return refusal(request_id, err::ERR_MALFORMED_MESSAGE);
        }
        _ => Vec::new(),
    };
    let done = tokio::task::spawn_blocking(move || {
        let dir = std::path::Path::new(nv_stx_config::dev_dump::DEV_DUMPS_DIR);
        match handler {
            Handler::DumpsCapture => {
                dev_dumps::capture(&p, owner, &dev, &body, dev_dumps::CAPTURE_WAIT)
                    .map(|c| c.encode().map_err(|_| ()))
            }
            Handler::ProfilesStart => {
                dev_dumps::profile(&p, owner, &dev, &body, dev_dumps::CAPTURE_WAIT)
                    .map(|c| c.encode().map_err(|_| ()))
            }
            Handler::DumpsFetch => {
                dev_dumps::fetch(&p, owner, &body, dir).map(|c| c.encode().map_err(|_| ()))
            }
            _ => dev_dumps::list(&p, owner, dir).map(|l| l.encode().map_err(|_| ())),
        }
    })
    .await;
    match done {
        Ok(Ok(body)) => ok(request_id, body),
        Ok(Err(code)) => refusal(request_id, code),
        Err(_) => refusal(request_id, err::ERR_OUTCOME_UNKNOWN),
    }
}

/// `dev.bundles.capture` of `req`, which passed the §3.12 checks ([`crate::mgmt::dev_bundles`]): the store's locks are
/// taken on a blocking thread. A card without a packages store answers `ERR_UNSUPPORTED`; an answer that does not
/// encode is `ERR_INTERNAL`.
pub(crate) async fn bundle(
    req: &ChannelRequest,
    packages: Option<&std::sync::Arc<crate::mgmt::package::PackageHost>>,
) -> ChannelResponse {
    use crate::mgmt::dev_bundles;
    let request_id = req.request_id;
    let Some(p) = packages.cloned() else {
        return refusal(request_id, err::ERR_UNSUPPORTED);
    };
    let Some(dev) = req.dev.clone() else {
        return refusal(request_id, err::ERR_MALFORMED_MESSAGE);
    };
    let done = tokio::task::spawn_blocking(move || {
        dev_bundles::capture(&p, &dev).and_then(|c| {
            c.encode().map_err(|e| {
                tracing::error!(f.reason = %e, "dev.bundles.capture: the contribution does not encode");
                err::ERR_INTERNAL
            })
        })
    })
    .await;
    match done {
        Ok(Ok(body)) => ok(request_id, Ok::<_, ()>(body)),
        Ok(Err(code)) => refusal(request_id, code),
        Err(_) => refusal(request_id, err::ERR_INTERNAL),
    }
}

/// The script of a `dev.test_clock.*` body.
fn spec_of(b: &DevTestClock) -> ScriptSpec {
    ScriptSpec {
        offset_ms: b.offset_ms,
        uncertainty_ms: b.uncertainty_ms,
        steps: b
            .steps
            .iter()
            .map(|s| SpecStep {
                at_ms: s.at_ms,
                jump_ms: s.jump_ms,
            })
            .collect(),
    }
}

/// The `dev.test_clock.*` body of a script.
fn body_of(s: &ScriptSpec) -> DevTestClock {
    DevTestClock {
        offset_ms: s.offset_ms,
        uncertainty_ms: s.uncertainty_ms,
        steps: s
            .steps
            .iter()
            .map(|x| DevTestClockStep {
                at_ms: x.at_ms,
                jump_ms: x.jump_ms,
            })
            .collect(),
        critical_keys: Vec::new(),
    }
}

/// The checks of `dev.test_clock.set|get` before storage is asked (SEAM-06 test-clock slice (c)): the request's
/// development binding; the node in `Development` at the request's epoch now (`CON_MODE_EPOCH_STALE`, as every dev op
/// answers; a card without development-mode state answers the same); for a set, a body that decodes and a script
/// within the one constructor's bounds (`MGT_FIELD_INVALID`). Returns the epoch and, for a set, the script.
fn test_clock_checks(
    op: &DevOp,
    req: &ChannelRequest,
    devmode: Option<&DevMode>,
) -> Result<(NonZeroU64, Option<ScriptSpec>), ErrorCode> {
    let dev = req.dev.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let dm = devmode.ok_or(con::CON_MODE_EPOCH_STALE)?;
    {
        let cell = dm.read();
        // SEAM-17 INV-MGT-25: the card's own mode and epoch now, never the console's pin alone
        if cell.mode != NodeMode::Development || cell.epoch.get() != dev.development_epoch.get() {
            return Err(con::CON_MODE_EPOCH_STALE);
        }
    }
    if op.handler != Handler::TestClockSet {
        return Ok((dev.development_epoch, None));
    }
    let BodyDescriptor::Inline(body) = &req.body else {
        return Err(mgt::MGT_FIELD_INVALID);
    };
    let spec = DevTestClock::decode(body)
        .map(|b| spec_of(&b))
        .map_err(|_| mgt::MGT_FIELD_INVALID)?;
    // SEAM-06 INV-LK-47: the script's bounds are the one constructor's, checked before storage is asked
    if let Err(why) = test_clock::check_script(&spec) {
        tracing::warn!(
            f.reason = ?why,
            "dev.test_clock.set: the script is out of bounds; storage is not asked"
        );
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok((dev.development_epoch, Some(spec)))
}

/// `dev.test_clock.set` and `dev.test_clock.get` of `req`, which passed the §3.12 checks (SEAM-06 test-clock slice
/// (c); [`crate::devmode::test_clock`]): [`test_clock_checks`], then storage's `system.time.test_clock_script` on a
/// blocking thread. The set answers the script storage holds once its audit record is written (module doc); the get
/// answers it, or `ERR_CONCEALED_NOT_FOUND` when storage holds none. A card without storage's script operation, and a
/// set whose audit record was not written (storage's script then cleared), answer `ERR_DEPENDENCY_UNAVAILABLE`.
pub(crate) async fn test_clock(
    op: &DevOp,
    req: &ChannelRequest,
    devmode: Option<std::sync::Arc<DevMode>>,
) -> ChannelResponse {
    let request_id = req.request_id;
    let (epoch, spec) = match test_clock_checks(op, req, devmode.as_deref()) {
        Ok(c) => c,
        Err(code) => {
            tracing::warn!(f.op = op.name, f.code = %code, "dev.test_clock: refused before storage was asked");
            return refusal(request_id, code);
        }
    };
    let Some(dm) = devmode else {
        return refusal(request_id, con::CON_MODE_EPOCH_STALE);
    };
    let Some(dev) = req.dev.as_ref() else {
        return refusal(request_id, err::ERR_MALFORMED_MESSAGE);
    };
    let (principal, dev_session, req_id) = (
        *dev.principal.as_bytes(),
        *dev.dev_session_id.as_bytes(),
        *request_id.as_bytes(),
    );
    let done = tokio::task::spawn_blocking(move || {
        let sink = dm
            .test_clock_scripts()
            .ok_or(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE))?;
        match spec {
            Some(spec) => {
                let held = sink.set(epoch, &spec).map_err(Refused::Code)?;
                // owner ruling "(C)": the record follows storage's acceptance and precedes the answer, and it says
                // only what storage confirmed (the script it holds, for the epoch it accepted)
                let audit = TestClockScriptSet {
                    principal,
                    dev_session,
                    request_id: req_id,
                    epoch,
                    step_count: u32::try_from(held.steps.len()).unwrap_or(u32::MAX),
                    offset_ms: held.offset_ms,
                };
                if let Err(why) = dm.audit_test_clock_script_set(&audit) {
                    // no unaudited script stays installed: storage is asked to clear it at once
                    let cleared = sink.clear();
                    tracing::warn!(
                        f.development_epoch = epoch.get(),
                        f.reason = why.as_str(),
                        f.cleared = ?cleared,
                        "dev.test_clock.set: the audit record was not written; storage's script is cleared and the \
                         set is answered ERR_DEPENDENCY_UNAVAILABLE"
                    );
                    return Err(Refused::Unaudited);
                }
                tracing::info!(
                    f.development_epoch = epoch.get(),
                    f.steps = held.steps.len(),
                    f.offset_ms = held.offset_ms,
                    "dev.test_clock.set: storage holds the script for this development epoch"
                );
                Ok(held)
            }
            None => sink
                .get()
                .map_err(Refused::Code)?
                .ok_or(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
        }
    })
    .await;
    match done {
        Ok(Ok(held)) => ok(request_id, body_of(&held).encode()),
        Ok(Err(Refused::Code(code))) => {
            tracing::warn!(f.op = op.name, f.code = %code, "dev.test_clock: refused");
            refusal(request_id, code)
        }
        // logged where it happened, once
        Ok(Err(Refused::Unaudited)) => refusal(request_id, err::ERR_DEPENDENCY_UNAVAILABLE),
        Err(_) => refusal(request_id, err::ERR_OUTCOME_UNKNOWN),
    }
}

/// Why a `dev.test_clock.*` past [`test_clock_checks`] was not answered 200.
enum Refused {
    /// Storage's refusal or no answer, or no script held (a get): the code answered.
    Code(ErrorCode),
    /// Storage accepted a set whose audit record was not written; its script was cleared (owner ruling "(C)").
    Unaudited,
}

/// `dev.workspace.reset|reseed` of `req` after the §3.12 checks (module doc): the body decodes, else
/// `ERR_MALFORMED_MESSAGE`; under the development-mode state's read lock the node is in `Development` at the request's
/// epoch, else `CON_MODE_EPOCH_STALE` (a card without that state answers the same); then the session's armed
/// failpoints are dropped. Nothing is written before a refusal, and nothing is journalled at all.
fn workspace(
    req: &ChannelRequest,
    devmode: Option<&DevMode>,
    reseed: bool,
) -> Result<DevWorkspaceResult, ErrorCode> {
    let dev = req.dev.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let BodyDescriptor::Inline(body) = &req.body else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let w = DevWorkspaceReset::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let dm = devmode.ok_or(con::CON_MODE_EPOCH_STALE)?;
    let cell = dm.read();
    if cell.mode != NodeMode::Development || cell.epoch.get() != dev.development_epoch.get() {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    let cleared = dm.clear_session_faults(*dev.dev_session_id.as_bytes());
    drop(cell);
    tracing::info!(
        f.dev_session_id = %dev.dev_session_id.to_text(),
        f.workspace_generation = w.generation.get(),
        f.reseed = reseed,
        f.faults_cleared = cleared,
        "dev.workspace: the session's disposable workspace replaced"
    );
    Ok(DevWorkspaceResult {
        generation: w.generation,
        faults_cleared: u64::try_from(cleared).unwrap_or(u64::MAX),
        fixtures_reseeded: 0,
        critical_keys: Vec::new(),
    })
}
