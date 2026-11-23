//! The card's `dev.faults.arm` and `dev.faults.disarm` over `nvcc/1` (WP-D1-11, S2.13 WP-D1-13; per SEAM-17 §3.18.4
//! and §3.18.6): validate one named failpoint and, in a `dev-failpoints` build only, arm it in the in-memory
//! [`FaultRegistry`], which the failpoint sites consult ([`FaultRegistry::fire`]); disarm it again.
//!
//! The §3.12 checks have already passed ([`super::delegation::SessionAuth::authorize`]): `channel.dev` on a `pdk`
//! binding, group `dev` delegated (the card has no finer `faults` permission than that group), the development binding
//! naming this card, this binding generation and the current `Development` epoch, and an `operation_key` (a
//! mutation). [`arm`] then runs, in order, with nothing armed and nothing written before a refusal:
//!
//! 1. the body decodes ([`DevFaultArm::decode`]: every form and bound but the two below), else
//!    `ERR_MALFORMED_MESSAGE`;
//! 2. the target: `target.node_id` is this card, which check 8 made the development binding's node too, else
//!    `CON_TARGET_MISMATCH` (an unpinned card);
//! 3. the lifetime: `expires_ms` 1-3 600 000 and `max_hits` 1-1 000 000, else `ERR_MALFORMED_MESSAGE`; the deadline is
//!    the card's monotonic clock at receipt + `expires_ms`, never wall time;
//! 4. the failpoint form, `<domain>.<step>.<point>` (the console's validator, [`valid_failpoint`]), else
//!    `ERR_MALFORMED_MESSAGE`;
//! 5. arming. A build without `dev-failpoints` (production and default) answers `ERR_UNSUPPORTED` (kind
//!    `unsupported_feature`, per SEAM-17 §3.18.6), so the refusals above are the same on both builds. A
//!    `dev-failpoints` build re-reads the mode under the development-mode state's read lock (`Development` at the
//!    request's epoch, else `CON_MODE_EPOCH_STALE`), then checks the failpoint against the build's registry
//!    ([`FAILPOINTS`], `schemas/records/mgmt/failpoints.v1.json`): a name it does not compile, or an action its site
//!    does not apply, is `ERR_UNSUPPORTED`; a target service other than the point's process is `CON_TARGET_MISMATCH`.
//!    Then, under that lock, it arms the fault in the registry ([`FaultRegistry`]).
//!
//! [`disarm`] runs the same way: the body decodes ([`DevFaultDisarm::decode`], else `ERR_MALFORMED_MESSAGE`); a build
//! without `dev-failpoints` answers `ERR_UNSUPPORTED`; a `dev-failpoints` build re-reads the mode under the read lock
//! (`CON_MODE_EPOCH_STALE`) and removes the session's entry under that `seq`, answering what it held: `disarmed`
//! (live), `ended` (already ended at its `max_hits` or deadline, its count kept) or `absent`.
//!
//! Nothing is journalled or audited on the card: the registry is process memory. The console's `D/faults` writes the
//! `con.*` audit record of every arm and disarm it relays (SEAM-18 C1). A hit is logged (warn, the failpoint, session,
//! `seq`, the hit count and the action's kind; never a payload); SEAM-18's `dev.fault.injected` J1 record is not
//! written yet (the hit happens inside the journal's own append).
//!
//! **The registry** (`dev-failpoints` only): at most `MAX_ARMED` (64) live entries (one more is `ERR_LIMIT_EXCEEDED`),
//! keyed by (development session, console `seq`). A repeat with the same key and the same fault answers the same
//! entry and changes nothing; the same key with another fault is `ERR_IDEMPOTENCY_KEY_REUSED`. An entry ends at its
//! monotonic deadline or after `max_hits` hits; an ended entry leaves the live set (a later arm under its key arms
//! afresh) and its count is kept in a bounded list of the last `MAX_ENDED` (64) ended entries, so a disarm still
//! reports its hits. The development-mode state clears the registry at every mode transition, under its write lock
//! ([`crate::devmode::DevMode`]), and a restart starts empty. Session stop (the console's `D/stop`) sends this card a
//! `dev.faults.disarm` for each of the session's faults it may still hold.
//!
//! **Firing** ([`FaultRegistry::fire`], `dev-failpoints` only): a site names its failpoint; the first live entry for
//! it (in key order) whose trigger fires counts a hit and returns its action. Every live entry for the point that is
//! looked at counts an evaluation first. Triggers: `always`; `nth{n}`, every n-th evaluation (n, 2n, …); `probability
//! {p, seed}`, a SplitMix64 stream seeded with `seed` per entry, one draw per evaluation, firing when the draw modulo
//! 1 000 000 is below p in millionths (exact: p has at most 6 fraction digits), so a seed replays the same hits;
//! `after{ms}`, every evaluation from arm receipt + ms on. The journal's sites ([`journal_point`]) apply `delay{ms}`
//! (the calling thread sleeps, holding the journal), `error{code}` (an I/O error naming the code: the append's
//! outcome is unknown and the journal read-only until a restart, as for a real failure) and `crash` (the process
//! aborts). The console channel's site ([`channel_point`], S3.11) applies `drop_connection` only: an install or update
//! request ([`install_or_update`]) the route served is never answered, the channel's stream is reset and the card
//! reconnects, so the console reconciles by the request's own keys.
//!
//! Logs: one info per armed or disarmed fault (failpoint, seq, lifetime); a warn per limit refusal and per hit. No body,
//! key or token.

use tokio::time::Instant;

#[cfg(feature = "dev-failpoints")]
use nv_stx_console_proto::envelope::FaultAction;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelRequest, DevBinding, DevFaultArm, DevFaultArmed, DevFaultDisarm,
    DevFaultDisarmed, valid_failpoint,
};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_types::id::NodeId;

use crate::devmode::DevMode;
#[cfg(feature = "dev-failpoints")]
use crate::mgmt::console_audit::StorageFaultRelay;
#[cfg(feature = "dev-failpoints")]
use nv_stx_mgmt_api::scc::{
    FaultArm, FaultRelayError, FaultRequest, FaultResult, FaultSelector, FaultState,
};

/// The most live entries the registry holds.
#[cfg(feature = "dev-failpoints")]
pub(crate) const MAX_ARMED: usize = 64;
/// The most ended entries whose hit counts the registry keeps for a later disarm (oldest dropped first).
#[cfg(feature = "dev-failpoints")]
pub(crate) const MAX_ENDED: usize = 64;

/// The host journal's batch append, its bytes written and its `fdatasync` not yet run (SEAM-19's journal; S2.13).
#[cfg(any(test, feature = "dev-failpoints"))]
pub(crate) const MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC: &str =
    "mgt.journal.after_append_before_fsync";
/// The host journal's batch append, durable and committed, the caller not yet answered (S2.13).
#[cfg(any(test, feature = "dev-failpoints"))]
pub(crate) const MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY: &str =
    "mgt.journal.after_persist_before_reply";
/// S3.11: the console channel's install or update request, served and not yet answered (SEAM-20 §3.28, CT-ERR-31).
#[cfg(any(test, feature = "dev-failpoints"))]
pub(crate) const CON_CHANNEL_DROP_MID_OP: &str = "con.channel.drop_mid_op";

/// An action kind a failpoint site may apply (the `FaultAction` codes without their arguments).
#[cfg(any(test, feature = "dev-failpoints"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActionKind {
    Delay,
    Error,
    Crash,
    DropConnection,
    /// (S3.9 P3) `kill_process`: storage's `ext.worker.kill` site kills the binding worker mid-call.
    KillProcess,
}

#[cfg(any(test, feature = "dev-failpoints"))]
impl ActionKind {
    /// The `failpoints.v1.json` name.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Delay => "delay",
            Self::Error => "error",
            Self::Crash => "crash",
            Self::DropConnection => "drop_connection",
            Self::KillProcess => "kill_process",
        }
    }
}

/// One failpoint this build compiles: its name, the process that serves it and the actions its site applies.
#[cfg(any(test, feature = "dev-failpoints"))]
#[derive(Debug)]
pub(crate) struct Failpoint {
    pub(crate) name: &'static str,
    pub(crate) process: &'static str,
    pub(crate) actions: &'static [ActionKind],
}

/// The failpoints a `dev-failpoints` agent compiles (SEAM-17 §3.18.6; `schemas/records/mgmt/failpoints.v1.json`,
/// which a test holds this table to).
#[cfg(any(test, feature = "dev-failpoints"))]
pub(crate) const FAILPOINTS: &[Failpoint] = &[
    Failpoint {
        name: MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
        process: "nv-stx-agent",
        actions: &[ActionKind::Delay, ActionKind::Error, ActionKind::Crash],
    },
    Failpoint {
        name: MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
        process: "nv-stx-agent",
        actions: &[ActionKind::Delay, ActionKind::Error, ActionKind::Crash],
    },
    // S3.11: the console channel's own point ([`channel_point`])
    Failpoint {
        name: CON_CHANNEL_DROP_MID_OP,
        process: "nv-stx-agent",
        actions: &[ActionKind::DropConnection],
    },
    // S3.9 P3 (CT-ERR-29): SEAM-20 §3.28's worker kill, armed in nv-stx-storage over the SCC like the points below; it
    // acts on the binding resolver's worker supervisors, once per `max_hits` (the registry file's order)
    Failpoint {
        name: "ext.worker.kill",
        process: STORAGE,
        actions: &[ActionKind::KillProcess],
    },
    // S2.13 PR-3: SEAM-05 §3.29 points armed in nv-stx-storage over the SCC (module doc, "Storage points")
    Failpoint {
        name: "io.w6.before_commit",
        process: STORAGE,
        actions: &[ActionKind::Error],
    },
    Failpoint {
        name: "io.w6.after_commit_before_reply",
        process: STORAGE,
        actions: &[ActionKind::Error],
    },
    Failpoint {
        name: "io.w7.after_ack",
        process: STORAGE,
        actions: &[ActionKind::Crash],
    },
];

/// The process of the storage points: their faults are relayed to nv-stx-storage over the SCC.
#[cfg(any(test, feature = "dev-failpoints"))]
pub(crate) const STORAGE: &str = "nv-stx-storage";

/// The one `error` code a storage W6 point applies: the undetermined commit outcome (SEAM-20 INV-ERR-13).
#[cfg(feature = "dev-failpoints")]
const STORAGE_ERROR_CODE: &str = "IO_COMMIT_AMBIGUOUS";

/// The kind of `a`, if a site may apply it at all.
#[cfg(feature = "dev-failpoints")]
fn kind_of(a: &FaultAction) -> Option<ActionKind> {
    match a {
        FaultAction::Delay { .. } => Some(ActionKind::Delay),
        FaultAction::Error { .. } => Some(ActionKind::Error),
        FaultAction::Crash => Some(ActionKind::Crash),
        FaultAction::DropConnection => Some(ActionKind::DropConnection),
        FaultAction::KillProcess => Some(ActionKind::KillProcess),
        FaultAction::ExhaustBudget { .. }
        | FaultAction::WithholdDestination
        | FaultAction::Reorder { .. } => None,
    }
}

/// `dev.faults.arm` of `req` (received at `received`, handled at `now`) on the card `node`, after the §3.12 checks
/// (module doc).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `CON_TARGET_MISMATCH`, `ERR_UNSUPPORTED` (no `dev-failpoints`; in a `dev-failpoints` build,
/// a failpoint or action the build does not have), and in a `dev-failpoints` build `CON_MODE_EPOCH_STALE`,
/// `CON_REQUEST_EXPIRED` (the deadline passed before the arm), `ERR_LIMIT_EXCEEDED`, `ERR_IDEMPOTENCY_KEY_REUSED`;
/// nothing is armed.
pub(crate) fn arm(
    req: &ChannelRequest,
    received: Instant,
    now: Instant,
    node: NodeId,
    devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    let dev = req.dev.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let BodyDescriptor::Inline(body) = &req.body else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let fault = DevFaultArm::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // the target: this card (check 8 made the development binding's node this card too)
    if fault.target.node_id != node || fault.target.node_id != dev.node_id {
        return Err(con::CON_TARGET_MISMATCH);
    }
    // the lifetime: bounded, ≤ 1 h; expires_ms 0 is a lifetime already spent at receipt
    if !fault.lifetime.within_bounds() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // the failpoint form
    if !valid_failpoint(&fault.failpoint) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    arm_checked(
        fault,
        dev,
        *req.request_id.as_bytes(),
        received,
        now,
        devmode,
    )
}

/// Per SEAM-17 §3.18.6: a build without `dev-failpoints` rejects arming with kind `unsupported_feature`.
#[cfg(not(feature = "dev-failpoints"))]
fn arm_checked(
    _fault: DevFaultArm,
    _dev: &DevBinding,
    _req_id: [u8; 16],
    _received: Instant,
    _now: Instant,
    _devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    Err(err::ERR_UNSUPPORTED)
}

/// Arms `fault` under the development-mode state's read lock, so no transition (which clears the registry under the
/// write lock) lands between the mode check and the insert.
#[cfg(feature = "dev-failpoints")]
fn arm_checked(
    fault: DevFaultArm,
    dev: &DevBinding,
    req_id: [u8; 16],
    received: Instant,
    now: Instant,
    devmode: Option<&DevMode>,
) -> Result<DevFaultArmed, ErrorCode> {
    use nv_stx_console_proto::envelope::FaultArmState;

    let dm = devmode.ok_or(con::CON_MODE_EPOCH_STALE)?;
    let cell = dm.read();
    if cell.mode != nv_stx_config::devmode::NodeMode::Development
        || cell.epoch.get() != dev.development_epoch.get()
    {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    // Per SEAM-17 §3.18.6: the failpoint must exist in this build's registry, and its site must apply the action
    let point = FAILPOINTS
        .iter()
        .find(|p| p.name == fault.failpoint)
        .ok_or(err::ERR_UNSUPPORTED)?;
    if !kind_of(&fault.action).is_some_and(|k| point.actions.contains(&k)) {
        return Err(err::ERR_UNSUPPORTED);
    }
    if fault.target.service != point.process {
        return Err(con::CON_TARGET_MISMATCH);
    }
    // S2.13 PR-3: a storage point needs its selector, trigger `always` and the W6 outcome's code, and a relay to
    // storage; an agent point takes no selector
    let relay = if point.process == STORAGE {
        if fault.selector.is_none() {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        let unsupported_action = matches!(
            &fault.action,
            nv_stx_console_proto::envelope::FaultAction::Error { code } if code != STORAGE_ERROR_CODE
        );
        if fault.trigger != nv_stx_console_proto::envelope::FaultTrigger::Always
            || unsupported_action
        {
            return Err(err::ERR_UNSUPPORTED);
        }
        Some(dm.storage_faults().ok_or(err::ERR_UNSUPPORTED)?)
    } else {
        if fault.selector.is_some() {
            return Err(err::ERR_MALFORMED_MESSAGE);
        }
        None
    };
    let deadline = received + std::time::Duration::from_millis(fault.lifetime.expires_ms);
    let key = ArmKey {
        dev_session: *dev.dev_session_id.as_bytes(),
        seq: fault.seq.get(),
    };
    let (failpoint, seq, lifetime) = (fault.failpoint.clone(), fault.seq.get(), fault.lifetime);
    // the bound: the registry's 64 live entries and its idempotency, before anything is sent
    let (armed, fresh) = dm.faults().arm(key, fault, received, deadline, now)?;
    if let (Some(relay), true) = (relay, fresh) {
        // the ruling's condition 1, under the read lock: the mode was checked above, the bound just passed; the relay
        // checks this session's capability and writes the audit record before the send
        let request = storage_arm(key, &armed, req_id, now);
        let audit = relay_audit(
            key,
            &armed.fault,
            Some(&request),
            req_id,
            dev.development_epoch,
        );
        let answer = relay_to_storage(dm, relay.as_ref(), FaultRequest::Arm(request), &audit);
        match answer {
            Ok(r) if r.state == FaultState::Armed as i32 => {}
            other => {
                // nothing stays armed on the card for a fault storage does not hold
                dm.faults().disarm(&key, now);
                return Err(other.err().unwrap_or(err::ERR_INTERNAL));
            }
        }
    }
    drop(cell);
    if fresh {
        tracing::info!(
            f.failpoint = failpoint.as_str(),
            f.seq = seq,
            f.max_hits = lifetime.max_hits,
            f.expires_ms = lifetime.expires_ms,
            f.armed_id = armed.armed_id.get(),
            "dev.faults.arm: failpoint armed"
        );
    }
    Ok(DevFaultArmed {
        armed_id: armed.armed_id,
        expires_in_ms: u64::try_from(armed.deadline.saturating_duration_since(now).as_millis())
            .unwrap_or(u64::MAX),
        state: FaultArmState::Armed,
        critical_keys: Vec::new(),
    })
}

/// `dev.faults.disarm` of `req` at `now`, after the §3.12 checks (module doc).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `ERR_UNSUPPORTED` (no `dev-failpoints`), and in a `dev-failpoints` build
/// `CON_MODE_EPOCH_STALE`; nothing is disarmed.
pub(crate) fn disarm(
    req: &ChannelRequest,
    now: Instant,
    devmode: Option<&DevMode>,
) -> Result<DevFaultDisarmed, ErrorCode> {
    let dev = req.dev.as_ref().ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let BodyDescriptor::Inline(body) = &req.body else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let d = DevFaultDisarm::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    disarm_checked(&d, dev, *req.request_id.as_bytes(), now, devmode)
}

/// Per SEAM-17 §3.18.6: a build without `dev-failpoints` holds no failpoint to disarm (`unsupported_feature`).
#[cfg(not(feature = "dev-failpoints"))]
fn disarm_checked(
    _d: &DevFaultDisarm,
    _dev: &DevBinding,
    _req_id: [u8; 16],
    _now: Instant,
    _devmode: Option<&DevMode>,
) -> Result<DevFaultDisarmed, ErrorCode> {
    Err(err::ERR_UNSUPPORTED)
}

/// Disarms under the development-mode state's read lock after the mode check, as [`arm_checked`] arms.
#[cfg(feature = "dev-failpoints")]
fn disarm_checked(
    d: &DevFaultDisarm,
    dev: &DevBinding,
    req_id: [u8; 16],
    now: Instant,
    devmode: Option<&DevMode>,
) -> Result<DevFaultDisarmed, ErrorCode> {
    use nv_stx_console_proto::envelope::FaultDisarmState;

    let dm = devmode.ok_or(con::CON_MODE_EPOCH_STALE)?;
    let cell = dm.read();
    if cell.mode != nv_stx_config::devmode::NodeMode::Development
        || cell.epoch.get() != dev.development_epoch.get()
    {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    let key = ArmKey {
        dev_session: *dev.dev_session_id.as_bytes(),
        seq: d.seq.get(),
    };
    // S2.13 PR-3: a storage point's entry is disarmed in storage first (its hits are storage's); an agent point's,
    // or a key the card does not hold, only here
    let storage = dm
        .faults()
        .fault_of(&key, now)
        .filter(|f| is_storage_point(&f.failpoint));
    let (state, hits) = match storage {
        Some(f) => {
            let relay = dm.storage_faults().ok_or(err::ERR_UNSUPPORTED)?;
            let request = nv_stx_mgmt_api::scc::FaultDisarm {
                id: nv_stx_mgmt_api::scc::fault_id(key.dev_session, key.seq).to_vec(),
                all: false,
                request_id: req_id.to_vec(),
            };
            let audit = relay_audit(key, &f, None, req_id, dev.development_epoch);
            // a refusal or no answer changes nothing here either: the caller may retry
            let r = relay_to_storage(dm, relay.as_ref(), FaultRequest::Disarm(request), &audit)?;
            let (here, _) = dm.faults().disarm(&key, now);
            match FaultState::try_from(r.state) {
                Ok(FaultState::Disarmed | FaultState::Ended) => (here, r.hits),
                // storage restarted since the arm (process memory): the entry ended there with the process
                Ok(FaultState::NotArmed) if here == FaultDisarmState::Disarmed => {
                    (FaultDisarmState::Ended, 0)
                }
                Ok(FaultState::NotArmed) => (here, 0),
                _ => return Err(err::ERR_INTERNAL),
            }
        }
        None => dm.faults().disarm(&key, now),
    };
    drop(cell);
    tracing::info!(
        f.seq = key.seq,
        f.state = state.code(),
        f.hits = hits,
        "dev.faults.disarm: failpoint disarmed"
    );
    Ok(DevFaultDisarmed {
        state,
        hits,
        critical_keys: Vec::new(),
    })
}

/// The agent's supervisor-channel end to nv-stx-storage for fault messages (S2.13 PR-3; `dev-failpoints` only): one
/// fresh session per request, `nv_stx_mgmt_api::scc::relay_fault` (Hello, the checked HelloAck, this session's
/// `dev.faults.v1`, `audit`, the request, its `FaultResult`). [`crate::mgmt::cluster_session::SupervisorStorageScc`],
/// the agent's one storage launch-token handle, implements it over storage's supervisor socket; tests use a double.
#[cfg(feature = "dev-failpoints")]
pub(crate) trait StorageFaults: Send + Sync {
    /// Relays `request` after `audit` returned `true`.
    ///
    /// # Errors
    /// [`FaultRelayError`].
    fn relay(
        &self,
        request: FaultRequest,
        audit: &mut dyn FnMut() -> bool,
    ) -> Result<FaultResult, FaultRelayError>;
}

/// Whether `failpoint` is one of the storage points of [`FAILPOINTS`].
#[cfg(feature = "dev-failpoints")]
fn is_storage_point(failpoint: &str) -> bool {
    FAILPOINTS
        .iter()
        .any(|p| p.name == failpoint && p.process == STORAGE)
}

/// The `FaultArm` of the armed entry `a` under `key` at `now`: its time left (at least 1 ms), never more than the
/// card's own deadline, and the nvcc/1 request `req_id`.
#[cfg(feature = "dev-failpoints")]
fn storage_arm(key: ArmKey, a: &Armed, req_id: [u8; 16], now: Instant) -> FaultArm {
    let left = u64::try_from(a.deadline.saturating_duration_since(now).as_millis()).unwrap_or(1);
    FaultArm {
        id: nv_stx_mgmt_api::scc::fault_id(key.dev_session, key.seq).to_vec(),
        failpoint: a.fault.failpoint.clone(),
        selector: a.fault.selector.as_ref().map(|s| FaultSelector {
            namespace_id: s.namespace_id.as_bytes().to_vec(),
            bucket_id: s.bucket_id.as_bytes().to_vec(),
            key_prefix: s.key_prefix.clone(),
        }),
        max_hits: a.fault.lifetime.max_hits,
        expires_ms: left.max(1),
        request_id: req_id.to_vec(),
    }
}

/// The card's `mgt.dev.fault` record of relaying the storage fault `f` under `key` for the nvcc/1 request `req_id`: an
/// arm when `arm` is the `FaultArm` sent (its lifetime and bound recorded), else a disarm.
#[cfg(feature = "dev-failpoints")]
fn relay_audit(
    key: ArmKey,
    f: &DevFaultArm,
    arm: Option<&FaultArm>,
    req_id: [u8; 16],
    development_epoch: std::num::NonZeroU64,
) -> StorageFaultRelay {
    use crate::mgmt::console_audit::{
        ACTION_DEV_FAULTS_CREATE, ACTION_DEV_FAULTS_REMOVE, DEV_FAULT_ARM, DEV_FAULT_DISARM,
    };
    let (namespace_id, bucket_id, key_prefix_len) =
        f.selector.as_ref().map_or(([0; 16], [0; 16], 0), |s| {
            (
                *s.namespace_id.as_bytes(),
                *s.bucket_id.as_bytes(),
                u32::try_from(s.key_prefix.len()).unwrap_or(u32::MAX),
            )
        });
    StorageFaultRelay {
        action: if arm.is_some() {
            DEV_FAULT_ARM
        } else {
            DEV_FAULT_DISARM
        },
        dev_session: key.dev_session,
        seq: key.seq,
        failpoint: f.failpoint.clone(),
        namespace_id,
        bucket_id,
        key_prefix_len,
        expires_ms: arm.map_or(0, |a| a.expires_ms),
        max_hits: arm.map_or(0, |a| a.max_hits),
        request_id: req_id,
        removed: 0,
        development_epoch: Some(development_epoch),
        operation: if arm.is_some() {
            "dev.sessions.faults.create"
        } else {
            "dev.sessions.faults.remove"
        },
        event_action: if arm.is_some() {
            ACTION_DEV_FAULTS_CREATE
        } else {
            ACTION_DEV_FAULTS_REMOVE
        },
    }
}

/// One relay to storage (the ruling's condition 1; the caller holds the read lock after the mode check and the bound):
/// the audit record `audit` goes to the journal before the send and no record means no send; storage's answer, or the
/// code the refusal renders: `ERR_UNSUPPORTED` when this session's HelloAck did not offer `dev.faults.v1` (a release
/// storage build), `ERR_INTERNAL` when the audit record was not written, `ERR_DEPENDENCY_UNAVAILABLE` when no session
/// or answer, and storage's own code (by name) when it refused.
#[cfg(feature = "dev-failpoints")]
fn relay_to_storage(
    dm: &DevMode,
    relay: &dyn StorageFaults,
    request: FaultRequest,
    audit: &StorageFaultRelay,
) -> Result<FaultResult, ErrorCode> {
    let point = audit.failpoint.clone();
    match relay.relay(request, &mut || dm.audit_storage_fault(audit)) {
        Ok(r) if r.state == FaultState::Refused as i32 => {
            tracing::warn!(
                f.failpoint = point.as_str(),
                f.code = r.error_code.as_str(),
                "dev.faults: nv-stx-storage refused the fault"
            );
            Err(nv_stx_errors::registry::lookup_name(&r.error_code)
                .map_or(err::ERR_INTERNAL, |e| e.code()))
        }
        Ok(r) => Ok(r),
        Err(e) => {
            tracing::warn!(f.failpoint = point.as_str(), error = %e, "dev.faults: not relayed to nv-stx-storage");
            Err(match e {
                FaultRelayError::NotOffered => err::ERR_UNSUPPORTED,
                FaultRelayError::Audit => err::ERR_INTERNAL,
                FaultRelayError::Oversize
                | FaultRelayError::Refused(_)
                | FaultRelayError::Unavailable => err::ERR_DEPENDENCY_UNAVAILABLE,
            })
        }
    }
}

/// A registry key: the development session (key 14.4) and the console's `seq` in it.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ArmKey {
    pub(crate) dev_session: [u8; 16],
    pub(crate) seq: u32,
}

/// One armed fault.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Armed {
    /// Unique within the agent process.
    pub(crate) armed_id: std::num::NonZeroU64,
    /// The fault as armed (critical keys dropped).
    pub(crate) fault: DevFaultArm,
    /// The card's receipt of the arm (the origin of `after{ms}`).
    pub(crate) armed_at: Instant,
    /// The monotonic deadline: receipt + `expires_ms`.
    pub(crate) deadline: Instant,
    /// Hits so far.
    pub(crate) hits: u64,
    /// Evaluations of its failpoint so far (the `nth` count).
    pub(crate) evals: u64,
    /// The `probability` stream's state (the seed at arm).
    rng: u64,
}

/// SplitMix64's next value of `state`.
#[cfg(feature = "dev-failpoints")]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `p` (a decoded `probability`'s exact decimal text, in (0, 1] with at most 6 fraction digits) in millionths.
#[cfg(feature = "dev-failpoints")]
fn millionths(p: &str) -> u64 {
    let (int, frac) = p.split_once('.').unwrap_or((p, ""));
    let whole: u64 = if int == "1" { 1_000_000 } else { 0 };
    let mut f = 0u64;
    for (i, b) in frac.bytes().take(6).enumerate() {
        let scale = 10u64.pow(5u32.saturating_sub(u32::try_from(i).unwrap_or(5)));
        f = f.saturating_add(u64::from(b.saturating_sub(b'0')).saturating_mul(scale));
    }
    whole.saturating_add(f).min(1_000_000)
}

#[cfg(feature = "dev-failpoints")]
impl Armed {
    /// Counts one evaluation at `now` and says whether the trigger fires on it (module doc).
    fn evaluate(&mut self, now: Instant) -> bool {
        use nv_stx_console_proto::envelope::FaultTrigger;
        self.evals = self.evals.saturating_add(1);
        match &self.fault.trigger {
            FaultTrigger::Always => true,
            FaultTrigger::Nth { n } => *n != 0 && self.evals.is_multiple_of(*n),
            FaultTrigger::Probability { p, .. } => {
                splitmix64(&mut self.rng) % 1_000_000 < millionths(p)
            }
            FaultTrigger::After { ms } => {
                now >= self.armed_at + std::time::Duration::from_millis(*ms)
            }
        }
    }

    fn live(&self, now: Instant) -> bool {
        now < self.deadline && self.hits < self.fault.lifetime.max_hits
    }
}

/// What a site gets when its failpoint fires: the entry's key, its action and its hit count with this one.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fired {
    pub(crate) key: ArmKey,
    pub(crate) action: FaultAction,
    pub(crate) hits: u64,
}

#[cfg(feature = "dev-failpoints")]
#[derive(Debug, Default)]
struct Inner {
    entries: std::collections::BTreeMap<ArmKey, Armed>,
    /// The last [`MAX_ENDED`] ended entries (their hit counts and, S2.13 PR-3, their faults, so a storage point's
    /// disarm still reaches storage), oldest first.
    ended: std::collections::VecDeque<(ArmKey, Armed)>,
    last_id: u64,
}

#[cfg(feature = "dev-failpoints")]
impl Inner {
    /// Moves every entry past its deadline or its `max_hits` to the ended list.
    fn purge(&mut self, now: Instant) {
        let gone: Vec<ArmKey> = self
            .entries
            .iter()
            .filter(|(_, a)| !a.live(now))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            self.end(k);
        }
    }

    /// Moves the entry under `k` to the ended list, keeping its hits.
    fn end(&mut self, k: ArmKey) {
        if let Some(a) = self.entries.remove(&k) {
            self.ended.retain(|(e, _)| *e != k);
            self.ended.push_back((k, a));
            while self.ended.len() > MAX_ENDED {
                self.ended.pop_front();
            }
        }
    }
}

/// The card's armed failpoints (module doc). A build without `dev-failpoints` holds none: the type has no storage
/// and nothing can arm into it.
#[derive(Debug, Default)]
pub(crate) struct FaultRegistry {
    #[cfg(feature = "dev-failpoints")]
    inner: std::sync::Mutex<Inner>,
}

impl FaultRegistry {
    /// Empties the registry (a mode transition); the number of live entries dropped.
    pub(crate) fn clear(&self) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            let n = g.entries.len();
            g.entries.clear();
            g.ended.clear();
            n
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            0
        }
    }

    /// Drops every entry the development session `dev_session` armed (`dev.workspace.reset|reseed`); the number of
    /// live entries dropped. Other sessions' entries stay.
    pub(crate) fn clear_session(&self, dev_session: [u8; 16]) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            let before = g.entries.len();
            g.entries.retain(|k, _| k.dev_session != dev_session);
            g.ended.retain(|(k, _)| k.dev_session != dev_session);
            before - g.entries.len()
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            let _ = dev_session;
            0
        }
    }

    /// The live entries the development session `dev_session` armed, at `now`, ascending by `seq`, each with its
    /// failpoint and hits so far (`dev.bundles.capture`, S2.13 PR-4). Always empty without `dev-failpoints`. Call
    /// under the development-mode state's read lock, after the mode check.
    pub(crate) fn session_armed(
        &self,
        dev_session: [u8; 16],
        now: Instant,
    ) -> Vec<nv_stx_console_proto::envelope::DevBundleFault> {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            g.purge(now);
            // the map is keyed (dev_session, seq), so one session's entries come out ascending by seq
            g.entries
                .iter()
                .filter(|(k, _)| k.dev_session == dev_session)
                .map(|(_, a)| nv_stx_console_proto::envelope::DevBundleFault {
                    seq: a.fault.seq,
                    failpoint: a.fault.failpoint.clone(),
                    hits: a.hits,
                })
                .collect()
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            let _ = (dev_session, now);
            Vec::new()
        }
    }

    /// The live entries at `now`.
    #[cfg(test)]
    pub(crate) fn len(&self, now: Instant) -> usize {
        #[cfg(feature = "dev-failpoints")]
        {
            let mut g = self.lock();
            g.purge(now);
            g.entries.len()
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            let _ = now;
            0
        }
    }

    #[cfg(feature = "dev-failpoints")]
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // every mutation is a few map operations that cannot unwind midway, so a poisoned lock still holds whole maps
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Arms `fault` under `key`, received at `received`, with `deadline`, at `now`: the entry and whether it is new
    /// (`false`: the repeat of the same arm, nothing changed). Call only under the development-mode state's read lock,
    /// after the mode check.
    ///
    /// # Errors
    /// `ERR_IDEMPOTENCY_KEY_REUSED` (the key holds another fault), `CON_REQUEST_EXPIRED` (`deadline` has passed),
    /// `ERR_LIMIT_EXCEEDED` ([`MAX_ARMED`] live entries); nothing changed.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn arm(
        &self,
        key: ArmKey,
        mut fault: DevFaultArm,
        received: Instant,
        deadline: Instant,
        now: Instant,
    ) -> Result<(Armed, bool), ErrorCode> {
        fault.critical_keys.clear();
        let mut g = self.lock();
        g.purge(now);
        if let Some(a) = g.entries.get(&key) {
            return if a.fault == fault {
                Ok((a.clone(), false))
            } else {
                Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
            };
        }
        if deadline <= now {
            return Err(con::CON_REQUEST_EXPIRED);
        }
        if g.entries.len() >= MAX_ARMED {
            tracing::warn!(
                f.limit = MAX_ARMED,
                "dev.faults.arm: the armed registry is full"
            );
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        let id = g
            .last_id
            .checked_add(1)
            .and_then(std::num::NonZeroU64::new)
            .ok_or(err::ERR_LIMIT_EXCEEDED)?;
        g.last_id = id.get();
        let rng = match &fault.trigger {
            nv_stx_console_proto::envelope::FaultTrigger::Probability { seed, .. } => *seed,
            _ => 0,
        };
        let a = Armed {
            armed_id: id,
            fault,
            armed_at: received,
            deadline,
            hits: 0,
            evals: 0,
            rng,
        };
        // an ended entry under the key is superseded by the fresh arm
        g.ended.retain(|(k, _)| *k != key);
        g.entries.insert(key, a.clone());
        Ok((a, true))
    }

    /// One hit of the live entry under `key` at `now`, whatever its trigger: whether it was live; the hit that reaches
    /// `max_hits` ends it. [`Self::fire`] counts its hits the same way (the tests' direct count of the lifetime).
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn hit(&self, key: &ArmKey, now: Instant) -> bool {
        let mut g = self.lock();
        g.purge(now);
        Self::count_hit(&mut g, key).is_some()
    }

    /// Counts one hit on the live entry under `key`: its action and hit count, or `None` when it is not live.
    #[cfg(feature = "dev-failpoints")]
    fn count_hit(g: &mut Inner, key: &ArmKey) -> Option<(FaultAction, u64)> {
        let a = g.entries.get_mut(key)?;
        a.hits = a.hits.saturating_add(1);
        let out = (a.fault.action.clone(), a.hits);
        if a.hits >= a.fault.lifetime.max_hits {
            g.end(*key);
        }
        Some(out)
    }

    /// The failpoint `point` is reached at `now` (module doc, "Firing"): the first live entry for it whose trigger
    /// fires counts a hit, and its action is returned; `None` when nothing fires.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn fire(&self, point: &str, now: Instant) -> Option<Fired> {
        let mut g = self.lock();
        g.purge(now);
        let key = g
            .entries
            .iter_mut()
            .filter(|(_, a)| a.fault.failpoint == point)
            .find_map(|(k, a)| a.evaluate(now).then_some(*k))?;
        let (action, hits) = Self::count_hit(&mut g, &key)?;
        Some(Fired { key, action, hits })
    }

    /// Disarms the entry under `key` at `now`: what it was and its hits (module doc).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn disarm(
        &self,
        key: &ArmKey,
        now: Instant,
    ) -> (nv_stx_console_proto::envelope::FaultDisarmState, u64) {
        use nv_stx_console_proto::envelope::FaultDisarmState;
        let mut g = self.lock();
        g.purge(now);
        if let Some(a) = g.entries.remove(key) {
            return (FaultDisarmState::Disarmed, a.hits);
        }
        if let Some(i) = g.ended.iter().position(|(k, _)| k == key) {
            let hits = g.ended.remove(i).map_or(0, |(_, a)| a.hits);
            return (FaultDisarmState::Ended, hits);
        }
        (FaultDisarmState::Absent, 0)
    }

    /// The fault armed under `key` at `now`, live or among the kept ended entries (S2.13 PR-3: whether a disarm goes
    /// to storage, and its audit record).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn fault_of(&self, key: &ArmKey, now: Instant) -> Option<DevFaultArm> {
        let mut g = self.lock();
        g.purge(now);
        g.entries
            .get(key)
            .or_else(|| g.ended.iter().find(|(k, _)| k == key).map(|(_, a)| a))
            .map(|a| a.fault.clone())
    }

    /// The live entry under `key` at `now`.
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn get(&self, key: &ArmKey, now: Instant) -> Option<Armed> {
        let mut g = self.lock();
        g.purge(now);
        g.entries.get(key).cloned()
    }
}

/// A failpoint site of the host journal (S2.13; `dev-failpoints` only): fires `point` in `registry` (none handed over:
/// nothing) and applies the action. `delay{ms}` sleeps the calling thread (holding the journal); `error{code}` is an
/// I/O error naming the code, which the journal treats as the real failure at that step; `crash` aborts the process.
/// Every hit is logged first.
///
/// # Errors
/// The injected `error{code}`.
#[cfg(feature = "dev-failpoints")]
pub(crate) fn journal_point(
    registry: Option<&FaultRegistry>,
    point: &'static str,
) -> std::io::Result<()> {
    let Some(f) = registry.and_then(|r| r.fire(point, Instant::now())) else {
        return Ok(());
    };
    log_hit(point, &f);
    match f.action {
        FaultAction::Delay { ms } => std::thread::sleep(std::time::Duration::from_millis(ms)),
        FaultAction::Error { code } => {
            return Err(std::io::Error::other(format!(
                "failpoint {point}: injected {code}"
            )));
        }
        FaultAction::Crash => std::process::abort(),
        // refused at arm time for the journal's points ([`FAILPOINTS`]): never armed here
        FaultAction::KillProcess
        | FaultAction::DropConnection
        | FaultAction::ExhaustBudget { .. }
        | FaultAction::WithholdDestination
        | FaultAction::Reorder { .. } => {}
    }
    Ok(())
}

/// One hit of `point`, logged before its action applies (failpoint, session, `seq`, hits, the action's kind).
#[cfg(feature = "dev-failpoints")]
fn log_hit(point: &str, f: &Fired) {
    let kind = kind_of(&f.action).map_or("unsupported", ActionKind::name);
    tracing::warn!(
        f.failpoint = point,
        f.dev_session_id = %nv_stx_types::id::DevSessionId::from_bytes(f.key.dev_session)
            .map_or_else(|_| "invalid".to_owned(), |d| d.to_text()),
        f.seq = f.key.seq,
        f.hits = f.hits,
        f.action = kind,
        "dev fault injected"
    );
}

/// Whether a console channel request is an install or update in flight, the requests `con.channel.drop_mid_op`
/// interrupts (S3.11; SEAM-20 §3.28 "channel loss during install/update", CT-ERR-31): a delegated route call that is
/// not a `GET`, in group `packages` (the release's upload: reserve, chunks, complete), `installations` (the
/// installation's create, update, removal and revoke) or `core_upgrade` (the core's upload, the core and service
/// upgrades' plan and start). Reads, and every other group, never reach the point.
#[cfg(feature = "dev-failpoints")]
pub(crate) fn install_or_update(
    method: &str,
    group: nv_stx_console_proto::action_groups::ActionGroup,
) -> bool {
    use nv_stx_console_proto::action_groups::ActionGroup;
    method != "GET"
        && matches!(
            group,
            ActionGroup::Packages | ActionGroup::Installations | ActionGroup::CoreUpgrade
        )
}

/// The console channel's failpoint site (S3.11; `dev-failpoints` only): fires `con.channel.drop_mid_op` in `registry`
/// (none handed over: nothing) for an install or update request ([`install_or_update`]) its route has served and the
/// card has not yet answered. `true` when it fired with `drop_connection` (the only action [`FAILPOINTS`] lets arm it):
/// the caller resets the channel's stream with no RESPONSE, as a lost connection would, so the console holds a call
/// whose outcome is unknown while the card holds what the route did. Every hit is logged first.
#[cfg(feature = "dev-failpoints")]
pub(crate) fn channel_point(registry: Option<&FaultRegistry>) -> bool {
    let Some(f) = registry.and_then(|r| r.fire(CON_CHANNEL_DROP_MID_OP, Instant::now())) else {
        return false;
    };
    log_hit(CON_CHANNEL_DROP_MID_OP, &f);
    matches!(f.action, FaultAction::DropConnection)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The compiled [`FAILPOINTS`] table is `schemas/records/mgmt/failpoints.v1.json`'s list of the points armed by
    /// `dev.faults.arm`, name for name, process for process and action for action (both builds: the table is the
    /// registry a `dev-failpoints` build serves). S3.7: every row names how it is armed, `dev.faults.arm` or `bed-env`
    /// (a process's bed fault path, which this agent never arms), and only the agent's points are armed here.
    #[test]
    fn the_compiled_failpoints_are_the_registry_file_s() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../schemas/records/mgmt/failpoints.v1.json"
        ))
        .unwrap();
        assert_eq!(doc["x-nv-stx-seam"], "SEAM-17");
        let rows = doc["failpoints"].as_array().unwrap();
        for p in rows {
            let by = p["armed_by"].as_str().unwrap_or_else(|| panic!("{p}"));
            assert!(matches!(by, "dev.faults.arm" | "bed-env"), "{p}");
            // the agent's points are armed through dev.faults.arm alone; a bed-env point is storage's own (a storage
            // `io.w*` point is armed through dev.faults.arm too, relayed over the SCC: S2.13 PR-3)
            if p["process"] == "nv-stx-agent" {
                assert_eq!(by, "dev.faults.arm", "{p}");
            }
            if by == "bed-env" {
                assert_eq!(p["process"], STORAGE, "{p}");
            }
            assert!(valid_failpoint(p["name"].as_str().unwrap()), "{p}");
        }
        let file: Vec<(String, String, Vec<String>)> = rows
            .iter()
            .filter(|p| p["armed_by"] == "dev.faults.arm")
            .map(|p| {
                (
                    p["name"].as_str().unwrap().to_owned(),
                    p["process"].as_str().unwrap().to_owned(),
                    p["actions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|a| a.as_str().unwrap().to_owned())
                        .collect(),
                )
            })
            .collect();
        let compiled: Vec<(String, String, Vec<String>)> = FAILPOINTS
            .iter()
            .map(|p| {
                (
                    p.name.to_owned(),
                    p.process.to_owned(),
                    p.actions.iter().map(|a| a.name().to_owned()).collect(),
                )
            })
            .collect();
        assert_eq!(compiled, file);
        for (name, process, _) in &file {
            assert!(valid_failpoint(name), "{name}");
            // each process's own domain: the agent's journal and (S3.11) its console channel, storage's SEAM-05 §3.29
            // IO steps (S2.13 PR-3) and (S3.9 P3) its worker supervisor's kill
            match process.as_str() {
                "nv-stx-agent" => assert!(
                    name.starts_with("mgt.journal.") || name.starts_with("con.channel."),
                    "{name}"
                ),
                STORAGE => assert!(
                    name.starts_with("io.w") || name == "ext.worker.kill",
                    "{name}"
                ),
                other => panic!("{name}: process {other}"),
            }
        }
    }

    /// SplitMix64 against its published reference values (seed 1234567: the first five outputs of the reference
    /// implementation), so a `probability` seed replays the same stream on every build; p's millionths are exact.
    #[cfg(feature = "dev-failpoints")]
    #[test]
    fn the_probability_stream_is_splitmix64_and_p_is_exact() {
        let mut s = 1_234_567u64;
        let got: Vec<u64> = (0..5).map(|_| splitmix64(&mut s)).collect();
        assert_eq!(
            got,
            vec![
                6_457_827_717_110_365_317,
                3_203_168_211_198_807_973,
                9_817_491_932_198_370_423,
                4_593_380_528_125_082_431,
                16_408_922_859_458_223_821,
            ]
        );
        for (p, m) in [
            ("1", 1_000_000),
            ("1.000000", 1_000_000),
            ("0.5", 500_000),
            ("0.25", 250_000),
            ("0.000001", 1),
            ("0.123456", 123_456),
        ] {
            assert_eq!(millionths(p), m, "{p}");
        }
    }

    /// The two `mgt.journal.*` points in the real host journal ([`crate::journal::store::Store`]), `dev-failpoints`
    /// only. Each injection is asserted to have fired (its hit count, and the effect it must have).
    #[cfg(feature = "dev-failpoints")]
    mod journal_points {
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::time::Duration;

        use nv_stx_console_proto::envelope::{
            DevFaultArm, FaultAction, FaultCleanup, FaultDisarmState, FaultLifetime, FaultTarget,
            FaultTrigger,
        };
        use nv_stx_types::id::NodeId;
        use tokio::time::Instant;

        use super::super::{
            ArmKey, FaultRegistry, MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
            MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY, splitmix64,
        };
        use crate::journal::store::{PersistError, Store};

        const NODE: [u8; 16] = [0x5a; 16];

        struct Dir(PathBuf);
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
                let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&self.0));
            }
        }

        fn dir(tag: &str) -> Dir {
            static N: AtomicU32 = AtomicU32::new(0);
            let p = std::env::temp_dir().join(format!(
                "nvstx-faults-{}-{}-{tag}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            // the store's audit directory `<dir>.audit` lies outside the directory: cleared too (train evictions, 23 Nov)
            let _ = std::fs::remove_dir_all(&p);
            let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&p));
            Dir(p)
        }

        /// A fault on `point` of this card's agent: `action`, `trigger`, `max_hits`, 60 s.
        fn fault(
            seq: u32,
            point: &str,
            action: FaultAction,
            trigger: FaultTrigger,
            max_hits: u64,
        ) -> DevFaultArm {
            DevFaultArm {
                seq: std::num::NonZeroU32::new(seq).unwrap(),
                failpoint: point.to_owned(),
                target: FaultTarget {
                    node_id: NodeId::from_bytes(NODE).unwrap(),
                    service: "nv-stx-agent".to_owned(),
                    instance: None,
                },
                action,
                trigger,
                lifetime: FaultLifetime {
                    max_hits,
                    expires_ms: 60_000,
                },
                cleanup: FaultCleanup::Auto,
                selector: None,
                critical_keys: Vec::new(),
            }
        }

        /// Arms `f` in `reg` at `at` (the registry call `dev.faults.arm` makes after its checks).
        fn arm(reg: &FaultRegistry, f: DevFaultArm, at: Instant) -> ArmKey {
            let key = ArmKey {
                dev_session: [0x62; 16],
                seq: f.seq.get(),
            };
            reg.arm(key, f, at, at + Duration::from_secs(60), at)
                .unwrap();
            key
        }

        fn rec(n: u8) -> Vec<(u16, u16, Vec<u8>)> {
            vec![(0x8013, 1, vec![n; 8])]
        }

        fn store(d: &Dir, reg: &Arc<FaultRegistry>) -> Store {
            let mut s = Store::open_settled(&d.0, NODE).unwrap();
            s.set_failpoints(Arc::clone(reg));
            s
        }

        /// ALLOW: `delay{40}` at either point is one hit per append (asserted fired: the append takes at least the
        /// delay, and the disarm reports the hits), and the append is acknowledged as usual; `max_hits` 2 ends the
        /// entry, so the third append is not delayed and the disarm answers `ended` with 2.
        #[test]
        fn a_delay_at_either_journal_point_is_a_hit_and_the_append_succeeds() {
            for point in [
                MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
            ] {
                let d = dir("delay");
                let reg = Arc::new(FaultRegistry::default());
                let mut s = store(&d, &reg);
                let key = arm(
                    &reg,
                    fault(
                        1,
                        point,
                        FaultAction::Delay { ms: 40 },
                        FaultTrigger::Always,
                        2,
                    ),
                    Instant::now(),
                );
                for n in 0..2 {
                    let t = std::time::Instant::now();
                    s.append_batch(&rec(n)).unwrap();
                    assert!(
                        t.elapsed() >= Duration::from_millis(40),
                        "{point}: hit {n} delayed"
                    );
                }
                s.append_batch(&rec(9)).unwrap();
                assert_eq!(s.read_only(), None, "{point}");
                assert_eq!(
                    reg.disarm(&key, Instant::now()),
                    (FaultDisarmState::Ended, 2),
                    "{point}"
                );
            }
        }

        /// DENY of the append: `error{code}` after the write and before the `fdatasync` is a failed sync (`Io` naming
        /// the point and code, the journal read-only, nothing committed in memory); after the persist it is the lost
        /// reply of a durable write (`Io`, read-only, but the batch is committed and found again at a reopen).
        #[test]
        fn an_error_after_append_is_a_failed_sync_and_after_persist_a_lost_reply() {
            let code = "IO_COMMIT_AMBIGUOUS";
            for (point, committed) in [
                (MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC, false),
                (MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY, true),
            ] {
                let d = dir("error");
                let reg = Arc::new(FaultRegistry::default());
                let mut s = store(&d, &reg);
                s.append_batch(&rec(1)).unwrap();
                let frames = s.frames().len();
                let key = arm(
                    &reg,
                    fault(
                        1,
                        point,
                        FaultAction::Error {
                            code: code.to_owned(),
                        },
                        FaultTrigger::Always,
                        1,
                    ),
                    Instant::now(),
                );
                match s.append_batch(&rec(2)) {
                    Err(PersistError::Io(e)) => {
                        let m = e.to_string();
                        assert!(m.contains(point) && m.contains(code), "{m}");
                    }
                    other => panic!("{point}: {other:?}"),
                }
                assert!(s.read_only().is_some(), "{point}: read-only after Io");
                assert_eq!(s.frames().len(), frames + usize::from(committed), "{point}");
                assert_eq!(
                    reg.disarm(&key, Instant::now()),
                    (FaultDisarmState::Ended, 1),
                    "{point}: the injection fired once"
                );
                drop(s);
                let s = Store::open_settled(&d.0, NODE).unwrap();
                if committed {
                    assert_eq!(
                        s.frames().last().map(|f| f.payload.clone()),
                        Some(vec![2; 8]),
                        "{point}: the durable batch is found again"
                    );
                }
            }
        }

        /// The firing rules at the journal: a store with no registry handed over fires nothing (the armed entry counts
        /// no hit); `nth{3}` hits only the third of five appends; `after{100}` fires from arm + 100 ms on, on the
        /// injected clock; `probability{0.5, 7}` hits exactly where an independent SplitMix64 stream seeded 7 draws
        /// below 500 000, and a second registry with the same seed replays the same hits; an entry for one point never
        /// fires for the other.
        #[test]
        fn triggers_count_evaluations_and_a_seed_replays_its_hits() {
            // no registry handed over: nothing fires
            let d = dir("none");
            let reg = Arc::new(FaultRegistry::default());
            let key = arm(
                &reg,
                fault(
                    1,
                    MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
                    FaultAction::Delay { ms: 1 },
                    FaultTrigger::Always,
                    10,
                ),
                Instant::now(),
            );
            let mut bare = Store::open_settled(&d.0, NODE).unwrap();
            bare.append_batch(&rec(1)).unwrap();
            assert_eq!(
                reg.disarm(&key, Instant::now()),
                (FaultDisarmState::Disarmed, 0)
            );
            // nth{3} at the journal
            let d = dir("nth");
            let reg = Arc::new(FaultRegistry::default());
            let mut s = store(&d, &reg);
            let key = arm(
                &reg,
                fault(
                    2,
                    MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                    FaultAction::Delay { ms: 1 },
                    FaultTrigger::Nth { n: 3 },
                    10,
                ),
                Instant::now(),
            );
            for n in 0..5 {
                s.append_batch(&rec(n)).unwrap();
            }
            assert_eq!(
                reg.disarm(&key, Instant::now()),
                (FaultDisarmState::Disarmed, 1)
            );
            // after{100}, on the injected clock
            let reg = FaultRegistry::default();
            let t = Instant::now();
            arm(
                &reg,
                fault(
                    3,
                    MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                    FaultAction::Delay { ms: 1 },
                    FaultTrigger::After { ms: 100 },
                    10,
                ),
                t,
            );
            assert!(
                reg.fire(
                    MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                    t + Duration::from_millis(99)
                )
                .is_none()
            );
            assert!(
                reg.fire(
                    MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
                    t + Duration::from_millis(100)
                )
                .is_none(),
                "another point"
            );
            assert_eq!(
                reg.fire(
                    MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                    t + Duration::from_millis(100)
                )
                .map(|f| f.hits),
                Some(1)
            );
            // probability{0.5, 7}: the hits are the reference stream's
            let mut stream = 7u64;
            let want: Vec<bool> = (0..200)
                .map(|_| splitmix64(&mut stream) % 1_000_000 < 500_000)
                .collect();
            assert!(want.iter().any(|h| *h) && want.iter().any(|h| !*h));
            let run = || {
                let reg = FaultRegistry::default();
                let t = Instant::now();
                arm(
                    &reg,
                    fault(
                        4,
                        MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                        FaultAction::Delay { ms: 1 },
                        FaultTrigger::Probability {
                            p: "0.5".to_owned(),
                            seed: 7,
                        },
                        1_000_000,
                    ),
                    t,
                );
                (0..200)
                    .map(|_| reg.fire(MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC, t).is_some())
                    .collect::<Vec<bool>>()
            };
            assert_eq!(run(), want);
            assert_eq!(run(), want, "the same seed replays the same hits");
        }

        /// S2.13 PR-4, `dev.bundles.capture`'s faults. ALLOW: the session's live entries come back ascending by seq
        /// (armed out of order) with their failpoints and hits. DENY: another session's entry and an ended one are
        /// left out.
        #[test]
        fn session_armed_lists_only_the_sessions_live_entries_by_seq() {
            let reg = FaultRegistry::default();
            let t = Instant::now();
            let delay = || FaultAction::Delay { ms: 1 };
            arm(
                &reg,
                fault(
                    5,
                    MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
                    delay(),
                    FaultTrigger::Always,
                    10,
                ),
                t,
            );
            arm(
                &reg,
                fault(
                    2,
                    MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC,
                    delay(),
                    FaultTrigger::Always,
                    10,
                ),
                t,
            );
            // one hit on seq 2 (the first live entry for its point)
            assert!(reg.fire(MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC, t).is_some());
            // ended at its first hit
            let ended = arm(
                &reg,
                fault(
                    9,
                    MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
                    delay(),
                    FaultTrigger::Always,
                    1,
                ),
                t,
            );
            assert!(reg.hit(&ended, t));
            // another session's entry
            let other = ArmKey {
                dev_session: [0x63; 16],
                seq: 1,
            };
            reg.arm(
                other,
                fault(
                    1,
                    MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
                    delay(),
                    FaultTrigger::Always,
                    10,
                ),
                t,
                t + Duration::from_secs(60),
                t,
            )
            .unwrap();
            let got: Vec<(u32, String, u64)> = reg
                .session_armed([0x62; 16], t)
                .into_iter()
                .map(|f| (f.seq.get(), f.failpoint, f.hits))
                .collect();
            assert_eq!(
                got,
                [
                    (2, MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC.to_owned(), 1),
                    (5, MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY.to_owned(), 0),
                ]
            );
            assert_eq!(reg.session_armed([0x63; 16], t).len(), 1);
            assert!(reg.session_armed([0x64; 16], t).is_empty());
        }
    }
}
