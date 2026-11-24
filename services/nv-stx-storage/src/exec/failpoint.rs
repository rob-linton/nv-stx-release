//! Bed-only SEAM-05 §3.29 failpoints at W6 (D9 S1.13 bed evidence, the XO's ruling of 7 November 2026): they leave a
//! PUT or key DELETE commit undetermined when its transaction ends, so the in-request reconcile by `CommitId`
//! (INV-IO-21) runs against the bed's real PD/TiKV and not only in unit tests.
//!
//! `NVSTX_BED_FAILPOINTS` arms them by object-key prefix, read once at start:
//! `io.w6.before_commit=<prefix>,io.w6.after_commit_before_reply=<prefix>`. A key matching no armed prefix is never
//! touched, so the bed's other traffic runs as it does without the variable. Since P3b-2 S4 the module compiles in every
//! `data-path` build, but only a `bed-config-source` build reads the variable ([`Failpoints::from_env`]); a product host
//! has [`Failpoints::none`].
//!
//! - `io.w6.before_commit`: the transaction is never run and the commit answers "outcome unknown". Its marker is
//!   absent, so the reconcile writes `Abandoned` by CAS and the client gets the retryable 503.
//! - `io.w6.after_commit_before_reply`: the transaction commits and its answer is then lost, as on a reply that never
//!   arrives. The reconcile reads the `Committed` marker and the client gets its success. As with a real lost reply,
//!   nothing the commit returned is used afterwards (no CP-017 handoff of a superseded version, the named residual).
//! - `io.w7.after_ack` (S6.20 E3; compiled only with the `dev-failpoints` feature as well, so a build without it
//!   ignores the name): a one-sync PUT is answered and its background publication is held, never sent, as if the
//!   process died right after the answer. A crash (a kill) then leaves the answered PUT to the start's replay.
//!
//! **Write phases W1..W5 (S5.9 task 7, CT-IO-52 tier A).** The same variable arms `io.w1.after_reserve`,
//! `io.w2.mid_stream`, `io.w4.after_local_receipt`, `io.w4.after_all_receipts`, `io.w4.after_manifest_staged` and
//! `io.w5.after_validate` by key prefix ([`super::phase_point::Wp`]; `io.w3.*` is not compiled). The publication port
//! hands a PUT or UploadPart the set its key matches ([`Failpoints::phases`], `MdPublisher`), and the stream fails at
//! that phase through its normal refusal (candidate abandoned, reservation released, unreferenced staging reclaimed)
//! with `IO_CANDIDATE_ABANDONED`, effect `none`: nothing is published and no commit is attempted. W1 fires after the
//! reserve step, taken or skipped; W2 at a window after the first, before it is written; W4 local when the stream's
//! first record is durable; W4 all and manifest-staged around `StreamEnd`'s manifest staging (a one-sync PUT that holds
//! its record past `StreamEnd` passes neither); W5 just before the publication or part commit (the one-sync early
//! answer's background publication passes none). Each hit is one `tracing::warn!` naming the point; an arm logs its
//! prefix by length only. Not SCC-armable.
//!
//! **SCC-armed (S2.13 PR-3, `dev-failpoints` builds only; the SEAM-17/19 owner's ruling and nv-stx's SEAM-05 §3.29
//! conditions of 13 November 2026).** The same three points can also be armed at run time by the agent's `FaultArm`
//! over the supervisor channel ([`DevFaults`], which `scc_metadata` feeds): process memory only, so a restart starts
//! with none; at most [`MAX_STORAGE_FAULTS`] live entries, each ending at its `max_hits` or its expiry on this
//! process's monotonic clock; storage re-checks the name against its own compiled set. An entry fires only for a
//! write whose request context names the selector's namespace, whose bucket is the selector's and whose key starts
//! with its prefix, never another bucket's. Every arm, disarm and hit is a `tracing::warn!` naming the point; the
//! prefix is logged by its length only, never its bytes, and no principal is logged.
//!
//! **`ext.worker.kill` at run time (S3.9 P3, CT-ERR-29).** The same registry also takes `ext.worker.kill` (action
//! `kill_process` at the agent), which acts at the worker supervisor's call site of every binding worker the binding
//! resolver starts ([`BindingFaults`]): a call of a binding of the selector's namespace and bucket on an object key
//! under its prefix kills the worker mid-call (`EXT_WORKER_CRASHED`), once per `max_hits`, so `max_hits` 1 kills a
//! job's first attempt and its retry runs on a fresh worker.

#[cfg(feature = "dev-failpoints")]
use std::sync::Mutex;
#[cfg(feature = "dev-failpoints")]
use std::sync::{Arc, OnceLock};
#[cfg(feature = "dev-failpoints")]
use std::time::Instant;

use nv_stx_errors::{Effect, NvStxError, ReconcileRef, io};
#[cfg(feature = "dev-failpoints")]
use nv_stx_mgmt_api::scc::{
    FaultArm, FaultDisarm, FaultResult, FaultState, MAX_STORAGE_FAULTS, check_fault_arm,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId};
use nv_stx_types::name::ObjectKey;

#[cfg(feature = "dev-failpoints")]
use super::bench_ack::{Job, Slot};
use super::phase_point::{PhaseSet, Wp};

/// The environment variable that arms the failpoints (bed only).
pub(crate) const ENV: &str = "NVSTX_BED_FAILPOINTS";

/// A W6 failpoint (SEAM-05 §3.29 names).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum W6 {
    /// `io.w6.before_commit`: transaction built, not committed.
    BeforeCommit,
    /// `io.w6.after_commit_before_reply`: committed, no response sent.
    AfterCommitBeforeReply,
}

impl W6 {
    /// The SEAM-05 §3.29 name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::BeforeCommit => "io.w6.before_commit",
            Self::AfterCommitBeforeReply => "io.w6.after_commit_before_reply",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::BeforeCommit, Self::AfterCommitBeforeReply]
            .into_iter()
            .find(|p| p.name() == name)
    }
}

/// A W7 failpoint (SEAM-05 §3.29 name), `dev-failpoints` builds only.
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum W7 {
    /// `io.w7.after_ack`: the response is sent, the one-sync publication never runs.
    AfterAck,
}

#[cfg(feature = "dev-failpoints")]
impl W7 {
    /// The SEAM-05 §3.29 name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::AfterAck => "io.w7.after_ack",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        (name == Self::AfterAck.name()).then_some(Self::AfterAck)
    }
}

/// The armed failpoints, each with its object-key prefix.
#[derive(Debug, Default)]
pub(crate) struct Failpoints {
    arms: Vec<(W6, Vec<u8>)>,
    /// S5.9 task 7: the write-phase (W1..W5) arms, each with its key prefix.
    phases: Vec<(Wp, Vec<u8>)>,
    /// `io.w7.after_ack`'s key prefixes.
    #[cfg(feature = "dev-failpoints")]
    after_ack: Vec<Vec<u8>>,
    /// The publications `io.w7.after_ack` holds (each with its slot, so its thread never publishes and its place stays
    /// taken): kept until the process ends.
    #[cfg(feature = "dev-failpoints")]
    held: Mutex<Vec<(Slot, Box<Job>)>>,
    /// S2.13 PR-3: the SCC-armed entries ([`DevFaults::process`] in every host; a test may hand its own).
    #[cfg(feature = "dev-failpoints")]
    dev: Arc<DevFaults>,
}

impl Failpoints {
    /// None armed at start: a product host's (P3b-2 S4, F5), which reads no environment variable. A `dev-failpoints`
    /// build still consults the process's SCC-armed registry, empty until the agent arms an entry.
    pub(crate) fn none() -> Self {
        #[cfg(feature = "dev-failpoints")]
        {
            Self {
                dev: DevFaults::process(),
                ..Self::default()
            }
        }
        #[cfg(not(feature = "dev-failpoints"))]
        {
            Self::default()
        }
    }

    /// No bed arm, over the SCC-armed registry `dev` (tests).
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn with_dev(dev: Arc<DevFaults>) -> Self {
        Self {
            dev,
            ..Self::default()
        }
    }

    /// Whether any failpoint is armed (tests).
    #[cfg(test)]
    pub(crate) fn armed(&self) -> bool {
        #[cfg(feature = "dev-failpoints")]
        if !self.after_ack.is_empty() {
            return true;
        }
        !self.arms.is_empty() || !self.phases.is_empty()
    }

    /// From [`ENV`]; unset arms nothing. An unknown name or an empty prefix is logged and ignored, never armed. A bed
    /// build only: no product build reads the variable.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_env() -> Self {
        let Ok(spec) = std::env::var(ENV) else {
            return Self::default();
        };
        let fp = Self::parse(&spec);
        for (p, prefix) in &fp.arms {
            tracing::warn!(failpoint = p.name(), prefix = %String::from_utf8_lossy(prefix), "bed failpoint armed");
        }
        for (p, prefix) in &fp.phases {
            tracing::warn!(
                failpoint = p.name(),
                prefix_len = prefix.len(),
                "bed failpoint armed"
            );
        }
        #[cfg(feature = "dev-failpoints")]
        for prefix in &fp.after_ack {
            tracing::warn!(failpoint = W7::AfterAck.name(), prefix = %String::from_utf8_lossy(prefix), "bed failpoint armed");
        }
        fp
    }

    pub(crate) fn parse(spec: &str) -> Self {
        let mut arms = Vec::new();
        let mut phases = Vec::new();
        #[cfg(feature = "dev-failpoints")]
        let mut after_ack = Vec::new();
        // the `audit.t1.*` seal failpoints are the audit sealer's (`audit_sealer::SealFailpoint`), in a
        // `dev-worker` + `dev-failpoints` build the `ext.*` ones are the worker supervisor's ([`ExtArms`]), and in a
        // `dev-failpoints` build `ext.outbox.duplicate` is the committed feed's ([`outbox_duplicates`])
        for item in spec.split(',').map(str::trim).filter(|s| {
            !s.is_empty() && !s.starts_with("audit.t1.") && !ext_owned(s) && !feed_owned(s)
        }) {
            #[cfg(feature = "dev-failpoints")]
            if let Some((W7::AfterAck, prefix)) = item
                .split_once('=')
                .and_then(|(n, prefix)| Some((W7::parse(n)?, prefix)))
                && !prefix.is_empty()
            {
                after_ack.push(prefix.as_bytes().to_vec());
                continue;
            }
            // S5.9 task 7: a write-phase point; an empty prefix falls through to the warning below
            if let Some((p, prefix)) = item
                .split_once('=')
                .and_then(|(n, prefix)| Some((Wp::parse(n)?, prefix)))
                && !prefix.is_empty()
            {
                phases.push((p, prefix.as_bytes().to_vec()));
                continue;
            }
            match item
                .split_once('=')
                .and_then(|(n, prefix)| Some((W6::parse(n)?, prefix)))
            {
                Some((p, prefix)) if !prefix.is_empty() => {
                    arms.push((p, prefix.as_bytes().to_vec()))
                }
                _ => tracing::warn!(
                    item,
                    "bed failpoint ignored: not <name>=<non-empty key prefix>"
                ),
            }
        }
        Self {
            arms,
            phases,
            #[cfg(feature = "dev-failpoints")]
            after_ack,
            #[cfg(feature = "dev-failpoints")]
            held: Mutex::default(),
            #[cfg(feature = "dev-failpoints")]
            dev: DevFaults::process(),
        }
    }

    /// The W6 failpoint armed for the write of `key` in `bucket` under `ctx`, if any: the first bed prefix matching
    /// the key, else (a `dev-failpoints` build) the first live SCC-armed entry whose selector names `ctx`'s namespace,
    /// `bucket` and a prefix of the key, which counts a hit.
    pub(crate) fn at(&self, ctx: &RequestContext, bucket: BucketId, key: &ObjectKey) -> Option<W6> {
        let bed = self
            .arms
            .iter()
            .find(|(_, prefix)| key.as_bytes().starts_with(prefix))
            .map(|(p, _)| *p);
        #[cfg(feature = "dev-failpoints")]
        if bed.is_none() {
            return match self.dev.fire(ctx, bucket, key, Instant::now(), |p| {
                matches!(p, DevPoint::W6(_))
            }) {
                Some(DevPoint::W6(p)) => Some(p),
                _ => None,
            };
        }
        #[cfg(not(feature = "dev-failpoints"))]
        let _ = (ctx, bucket);
        bed
    }

    /// S5.9 task 7: the write-phase points armed for a write of `key`: every point one of whose bed prefixes the key
    /// starts with (empty for any other key, and on a product host).
    pub(crate) fn phases(&self, key: &ObjectKey) -> PhaseSet {
        self.phases
            .iter()
            .filter(|(_, prefix)| key.as_bytes().starts_with(prefix))
            .fold(PhaseSet::EMPTY, |s, (p, _)| s.with(*p))
    }

    /// `io.w7.after_ack`: for an armed key (a bed prefix, or a live SCC-armed entry naming the job's namespace,
    /// bucket and a prefix of its key), holds `job` with its `slot` (never sent: the publication never runs) and
    /// answers `None`; for any other key, both back unchanged.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn after_ack(&self, slot: Slot, job: Box<Job>) -> Option<(Slot, Box<Job>)> {
        let key = job.put.key.as_bytes();
        if !self.after_ack.iter().any(|p| key.starts_with(p))
            && self
                .dev
                .fire(
                    &job.ctx,
                    job.put.bucket,
                    &job.put.key,
                    Instant::now(),
                    |p| p == DevPoint::W7,
                )
                .is_none()
        {
            return Some((slot, job));
        }
        tracing::warn!(
            failpoint = W7::AfterAck.name(),
            "bed failpoint hit: the PUT is answered and its publication is held, never sent"
        );
        if let Ok(mut held) = self.held.lock() {
            held.push((slot, job));
        }
        None
    }

    /// Test only: the publications `io.w7.after_ack` holds, taken out (their slots dropped by the caller end their
    /// threads with nothing published).
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn take_held(&self) -> Vec<(Slot, Box<Job>)> {
        self.held
            .lock()
            .map(|mut h| core::mem::take(&mut *h))
            .unwrap_or_default()
    }
}

/// Whether the spec item `item` is the worker supervisor's (an `ext.*` name, in a build that has [`ExtArms`]); every
/// other build treats it as any unknown name (logged, never armed).
fn ext_owned(item: &str) -> bool {
    cfg!(all(feature = "dev-worker", feature = "dev-failpoints"))
        && item.starts_with("ext.")
        && !feed_owned(item)
}

/// The committed feed's own `ext.*` point (S3.7, WP-D2-07 task 3; SEAM-20 §3.28): it acts on the feed, not on a worker.
pub(crate) const OUTBOX_DUPLICATE: &str = "ext.outbox.duplicate";

/// Whether the spec item `item` is the committed feed's (`ext.outbox.duplicate=<prefix>`), in a build that compiles
/// it; every other build treats it as any unknown name.
fn feed_owned(item: &str) -> bool {
    cfg!(feature = "dev-failpoints")
        && item.split_once('=').map_or(item, |(n, _)| n) == OUTBOX_DUPLICATE
}

/// (S3.7, WP-D2-07 task 3) The object-key prefixes `ext.outbox.duplicate` is armed for in `spec`
/// (`ext.outbox.duplicate=<prefix>`, any number of items), each logged as armed; an empty prefix is logged as an error
/// and arms nothing ([`super::committed_feed::CommittedFeed::with_duplicates`]).
#[cfg(feature = "dev-failpoints")]
pub(crate) fn outbox_duplicates(spec: &str) -> Vec<Vec<u8>> {
    let mut prefixes = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| feed_owned(s)) {
        match item.split_once('=') {
            Some((_, prefix)) if !prefix.is_empty() => {
                tracing::warn!(failpoint = OUTBOX_DUPLICATE, prefix, "bed failpoint armed");
                prefixes.push(prefix.as_bytes().to_vec());
            }
            _ => tracing::error!(
                item,
                "bed failpoint refused: not ext.outbox.duplicate=<non-empty key prefix>; nothing armed"
            ),
        }
    }
    prefixes
}

/// [`outbox_duplicates`] of [`ENV`], read once at start; unset arms nothing. A bed build only.
#[cfg(all(feature = "dev-failpoints", feature = "bed-config-source"))]
pub(crate) fn outbox_duplicates_from_env() -> Vec<Vec<u8>> {
    std::env::var(ENV).map_or_else(|_| Vec::new(), |spec| outbox_duplicates(&spec))
}

/// S3.7 (WP-D2-07 task 3; SEAM-20 §3.28 names): the worker supervisor's failpoints from the same [`ENV`] spec, by
/// object-key prefix: `ext.hook.timeout=<prefix>` and `ext.worker.kill=<prefix>`. They act at the supervisor's one call
/// site, so on every hook the `[dev_worker]` route serves (`nv_stx_extension::supervisor`, module docs "Failpoints"):
/// - `ext.hook.timeout`: the call runs with its deadline spent; the gate refuses with `EXT_HOOK_TIMEOUT` and the
///   worker is replaced, as on a real timeout.
/// - `ext.worker.kill`: the worker is killed while the call waits for its answer; the gate refuses with
///   `EXT_WORKER_CRASHED` and the next call is served by a fresh worker, as after a real crash.
///
/// (S3.9 P3) Either takes a hit count, `<name>[@<hook>]:<count>=<prefix>` (`count` 1..=1 000 000): the arm acts on the
/// next `count` matching calls only, then is disarmed, so `ext.worker.kill@object.committed:1=<prefix>` kills a job's
/// first attempt and lets its retry run; without it the arm acts on every matching call.
///
/// Compiled only in a `dev-worker` (so `bed-config-source`) build with `dev-failpoints`; any other build ignores the
/// names like every unknown one. An unknown `ext.*` name, a bad count or an empty prefix is logged and arms nothing.
#[cfg(feature = "dev-worker")]
#[derive(Debug, Default)]
pub(crate) struct ExtArms {
    #[cfg(feature = "dev-failpoints")]
    arms: Vec<nv_stx_extension::supervisor::FaultArm>,
}

#[cfg(feature = "dev-worker")]
impl ExtArms {
    /// From [`ENV`], read once by the caller at start; unset arms nothing.
    pub(crate) fn from_env() -> Self {
        std::env::var(ENV).map_or_else(|_| Self::default(), |spec| Self::parse(&spec))
    }

    /// A start with no `[dev_worker]` table: the `ext.*` items of [`ENV`] have no supervisor to arm, so each is logged
    /// as dropped, never silently ignored.
    pub(crate) fn warn_unused() {
        let Ok(spec) = std::env::var(ENV) else { return };
        for item in spec.split(',').map(str::trim).filter(|s| ext_owned(s)) {
            tracing::warn!(
                item,
                "bed failpoint dropped: ext.* points act on the [dev_worker] supervisor, and none is configured"
            );
        }
    }
}

/// A point the SCC may arm: the SEAM-05 §3.29 names this build compiles (the ruling's condition 3: storage's own set).
#[cfg(feature = "dev-failpoints")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DevPoint {
    /// `io.w6.before_commit` or `io.w6.after_commit_before_reply`.
    W6(W6),
    /// `io.w7.after_ack`.
    W7,
    /// (S3.9 P3) `ext.worker.kill` (SEAM-20 §3.28): the worker supervisor's kill, on the binding resolver's
    /// supervisors ([`BindingFaults`]).
    WorkerKill,
}

#[cfg(feature = "dev-failpoints")]
impl DevPoint {
    /// The point named `name`, if this build compiles it.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        use nv_stx_extension::supervisor::CallFault;
        W6::parse(name)
            .map(Self::W6)
            .or_else(|| W7::parse(name).map(|_| Self::W7))
            .or_else(|| {
                (CallFault::parse(name)? == CallFault::WorkerKill).then_some(Self::WorkerKill)
            })
    }

    /// The SEAM-05 §3.29 (an `io.*` point) or SEAM-20 §3.28 (`ext.worker.kill`) name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::W6(p) => p.name(),
            Self::W7 => W7::AfterAck.name(),
            Self::WorkerKill => nv_stx_extension::supervisor::CallFault::WorkerKill.name(),
        }
    }
}

/// (S3.9 P3) The SCC-armed `ext.worker.kill` entries as one binding's supervisor sees them (the binding resolver's,
/// `resolver::Resolver::bound`): an entry acts on a call of that binding's worker, on any hook, when its selector names
/// the binding's namespace and bucket and a prefix of the call's object key; each call it acts on counts one of its
/// `max_hits`, so `max_hits` 1 kills one call (a job's first attempt) and its retry runs. Never another bucket's.
#[cfg(feature = "dev-failpoints")]
pub(crate) struct BindingFaults {
    dev: Arc<DevFaults>,
    namespace: [u8; 16],
    bucket: [u8; 16],
}

#[cfg(feature = "dev-failpoints")]
impl BindingFaults {
    /// The entries of `dev` for the binding of `bucket` in `namespace`.
    pub(crate) fn new(dev: Arc<DevFaults>, namespace: [u8; 16], bucket: [u8; 16]) -> Self {
        Self {
            dev,
            namespace,
            bucket,
        }
    }
}

#[cfg(feature = "dev-failpoints")]
impl nv_stx_extension::supervisor::CallFaults for BindingFaults {
    fn fire(
        &self,
        _hook: nv_stx_extension_api::hooks::HookId,
        object: &[u8],
    ) -> Option<nv_stx_extension::supervisor::CallFault> {
        self.dev
            .fire_at(&self.namespace, &self.bucket, object, Instant::now(), |p| {
                p == DevPoint::WorkerKill
            })
            .map(|_| nv_stx_extension::supervisor::CallFault::WorkerKill)
    }
}

#[cfg(all(feature = "dev-worker", feature = "dev-failpoints"))]
impl ExtArms {
    /// The `ext.*` items of `spec` (`<name>[@<hook>]=<prefix>`, [`nv_stx_extension::supervisor::FaultArm::parse`]), in
    /// order, each logged as armed; an item that does not parse (an unknown point or hook, an empty prefix) is logged as
    /// an error and arms nothing.
    pub(crate) fn parse(spec: &str) -> Self {
        use nv_stx_extension::supervisor::FaultArm;
        let mut arms = Vec::new();
        for item in spec.split(',').map(str::trim).filter(|s| ext_owned(s)) {
            match FaultArm::parse(item) {
                Ok(a) => {
                    tracing::warn!(
                        failpoint = a.fault.name(),
                        hook = a.hook.map_or("any", |h| h.name()),
                        prefix = %String::from_utf8_lossy(&a.prefix),
                        // S3.9 P3: 0 is the always-on form
                        count = a.count.as_ref().map_or(0, |c| c.armed()),
                        "bed failpoint armed"
                    );
                    arms.push(a);
                }
                Err(reason) => tracing::error!(
                    item,
                    reason,
                    "bed failpoint refused: not <name>[@<catalogue hook>][:<count>]=<non-empty key prefix>; nothing armed"
                ),
            }
        }
        Self { arms }
    }

    /// `gate` with these failpoints armed on its supervisor.
    pub(crate) fn apply<L: nv_stx_extension::supervisor::WorkerLauncher>(
        self,
        gate: nv_stx_extension::supervisor::SupervisedGate<L>,
    ) -> nv_stx_extension::supervisor::SupervisedGate<L> {
        gate.with_failpoints(self.arms)
    }
}

/// A build without `dev-failpoints`: no `ext.*` point is compiled, so nothing is armed.
#[cfg(all(feature = "dev-worker", not(feature = "dev-failpoints")))]
impl ExtArms {
    /// Arms nothing; the caller's spec is read only for the W6 points.
    pub(crate) fn parse(_spec: &str) -> Self {
        Self::default()
    }

    /// `gate` unchanged.
    pub(crate) fn apply<L: nv_stx_extension::supervisor::WorkerLauncher>(
        self,
        gate: nv_stx_extension::supervisor::SupervisedGate<L>,
    ) -> nv_stx_extension::supervisor::SupervisedGate<L> {
        gate
    }
}

/// One SCC-armed entry.
#[cfg(feature = "dev-failpoints")]
#[derive(Debug, PartialEq, Eq)]
struct DevEntry {
    /// The arm as received (its repeat must be equal; `request_id` excluded).
    arm: FaultArm,
    point: DevPoint,
    /// The monotonic deadline: receipt + `expires_ms`.
    deadline: Instant,
    hits: u64,
}

#[cfg(feature = "dev-failpoints")]
impl DevEntry {
    fn selects(&self, ns: &[u8], bucket: &[u8], key: &[u8]) -> bool {
        self.arm.selector.as_ref().is_some_and(|s| {
            s.namespace_id == ns && s.bucket_id == bucket && key.starts_with(&s.key_prefix)
        })
    }

    fn prefix_len(&self) -> usize {
        self.arm.selector.as_ref().map_or(0, |s| s.key_prefix.len())
    }
}

#[cfg(feature = "dev-failpoints")]
#[derive(Debug, Default)]
struct DevInner {
    live: std::collections::BTreeMap<Vec<u8>, DevEntry>,
    /// The last [`MAX_STORAGE_FAULTS`] ended entries' (id, point, hits), oldest first, so a disarm reports them.
    ended: std::collections::VecDeque<(Vec<u8>, DevPoint, u64)>,
}

#[cfg(feature = "dev-failpoints")]
impl DevInner {
    /// Moves every entry past its deadline to the ended list.
    fn purge(&mut self, now: Instant) {
        let gone: Vec<Vec<u8>> = self
            .live
            .iter()
            .filter(|(_, e)| e.deadline <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            self.end(&k);
        }
    }

    fn end(&mut self, id: &[u8]) {
        if let Some(e) = self.live.remove(id) {
            tracing::warn!(
                failpoint = e.point.name(),
                hits = e.hits,
                "storage failpoint ended (max_hits or expiry)"
            );
            self.ended.retain(|(k, _, _)| k != id);
            self.ended.push_back((id.to_vec(), e.point, e.hits));
            while self.ended.len() > MAX_STORAGE_FAULTS {
                self.ended.pop_front();
            }
        }
    }
}

/// The SCC-armed storage failpoints (module doc): process memory, never persisted, so a restart starts with none.
#[cfg(feature = "dev-failpoints")]
#[derive(Debug, Default)]
pub(crate) struct DevFaults {
    inner: Mutex<DevInner>,
}

/// The SEAM-20 name of `code`, for a `FaultResult` refusal.
#[cfg(feature = "dev-failpoints")]
fn code_name(code: nv_stx_errors::ErrorCode) -> &'static str {
    nv_stx_errors::registry::lookup(code).map_or("ERR_INTERNAL", |e| e.name())
}

/// A request id's hex, for logs (16 bytes; never a key or prefix byte).
#[cfg(feature = "dev-failpoints")]
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(feature = "dev-failpoints")]
impl DevFaults {
    /// This process's registry, shared by the supervisor channel (which arms it) and the exec host (which fires it).
    pub(crate) fn process() -> Arc<Self> {
        static PROCESS: OnceLock<Arc<DevFaults>> = OnceLock::new();
        Arc::clone(PROCESS.get_or_init(Arc::default))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DevInner> {
        // every mutation is a few map operations that cannot unwind midway, so a poisoned lock still holds whole maps
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `FaultArm` `a`, received at `now` (the ruling's conditions 3 and 4): the form, then storage's own compiled set,
    /// then the repeat and the bound; a refusal changes nothing.
    pub(crate) fn arm(&self, a: &FaultArm, now: Instant) -> FaultResult {
        use nv_stx_errors::err;
        if let Some(why) = check_fault_arm(a) {
            tracing::warn!(refusal = why, "storage failpoint arm refused: malformed");
            return FaultResult::refused(a.id.clone(), code_name(err::ERR_MALFORMED_MESSAGE));
        }
        // the ruling's condition 3: the name must be one this build compiles, whatever the agent's registry says
        let Some(point) = DevPoint::parse(&a.failpoint) else {
            tracing::warn!(
                request_id = %hex(&a.request_id),
                "storage failpoint arm refused: not a point this build compiles"
            );
            return FaultResult::refused(a.id.clone(), code_name(err::ERR_UNSUPPORTED));
        };
        let mut stored = a.clone();
        stored.request_id.clear();
        let mut g = self.lock();
        g.purge(now);
        if let Some(e) = g.live.get(&a.id) {
            return if e.arm == stored {
                FaultResult {
                    id: a.id.clone(),
                    state: FaultState::Armed as i32,
                    hits: e.hits,
                    ..FaultResult::default()
                }
            } else {
                FaultResult::refused(a.id.clone(), code_name(err::ERR_IDEMPOTENCY_KEY_REUSED))
            };
        }
        if g.live.len() >= MAX_STORAGE_FAULTS {
            tracing::warn!(
                failpoint = point.name(),
                limit = MAX_STORAGE_FAULTS,
                request_id = %hex(&a.request_id),
                "storage failpoint arm refused: the registry is full"
            );
            return FaultResult::refused(a.id.clone(), code_name(err::ERR_LIMIT_EXCEEDED));
        }
        let entry = DevEntry {
            arm: stored,
            point,
            deadline: now + std::time::Duration::from_millis(a.expires_ms),
            hits: 0,
        };
        // the ruling's condition 4: the point, the prefix's LENGTH, the expiry and the request id; no prefix byte, no
        // principal
        tracing::warn!(
            failpoint = point.name(),
            prefix_len = entry.prefix_len(),
            expires_ms = a.expires_ms,
            max_hits = a.max_hits,
            request_id = %hex(&a.request_id),
            "storage failpoint armed over the supervisor channel"
        );
        g.ended.retain(|(k, _, _)| *k != a.id);
        g.live.insert(a.id.clone(), entry);
        FaultResult {
            id: a.id.clone(),
            state: FaultState::Armed as i32,
            ..FaultResult::default()
        }
    }

    /// `FaultDisarm` `d` at `now`: one entry (DISARMED, ENDED or NOT_ARMED, with its hits) or, with `all`, every
    /// entry (DISARMED with the count dropped). An id this process does not hold (a restart since) is NOT_ARMED and
    /// changes nothing.
    pub(crate) fn disarm(&self, d: &FaultDisarm, now: Instant) -> FaultResult {
        let mut g = self.lock();
        if d.all {
            let n = g.live.len();
            g.live.clear();
            g.ended.clear();
            tracing::warn!(
                cleared = n,
                request_id = %hex(&d.request_id),
                "storage failpoints disarmed: all"
            );
            return FaultResult {
                state: FaultState::Disarmed as i32,
                cleared: u32::try_from(n).unwrap_or(u32::MAX),
                ..FaultResult::default()
            };
        }
        g.purge(now);
        let (state, point, hits, prefix_len) = if let Some(e) = g.live.remove(&d.id) {
            let len = e.prefix_len();
            (FaultState::Disarmed, Some(e.point), e.hits, len)
        } else if let Some(i) = g.ended.iter().position(|(k, _, _)| *k == d.id) {
            let (_, p, h) = g.ended.remove(i).unwrap_or((Vec::new(), DevPoint::W7, 0));
            (FaultState::Ended, Some(p), h, 0)
        } else {
            (FaultState::NotArmed, None, 0, 0)
        };
        tracing::warn!(
            failpoint = point.map_or("", DevPoint::name),
            prefix_len,
            state = ?state,
            hits,
            request_id = %hex(&d.request_id),
            "storage failpoint disarmed over the supervisor channel"
        );
        FaultResult {
            id: d.id.clone(),
            state: state as i32,
            hits,
            ..FaultResult::default()
        }
    }

    /// The first live entry at `now` for a point `want` admits whose selector names `ctx`'s namespace, `bucket` and a
    /// prefix of `key`: counts its hit (the hit reaching `max_hits` ends it) and answers its point.
    pub(crate) fn fire(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
        now: Instant,
        want: impl Fn(DevPoint) -> bool,
    ) -> Option<DevPoint> {
        let ns = ctx.scope().namespace;
        self.fire_at(ns.as_bytes(), bucket.as_bytes(), key.as_bytes(), now, want)
    }

    /// As [`Self::fire`], for a write or call named by its namespace, bucket and object key bytes (S3.9 P3: a binding
    /// worker's call, [`BindingFaults`]).
    pub(crate) fn fire_at(
        &self,
        ns: &[u8],
        bucket: &[u8],
        key: &[u8],
        now: Instant,
        want: impl Fn(DevPoint) -> bool,
    ) -> Option<DevPoint> {
        let mut g = self.lock();
        if g.live.is_empty() {
            return None;
        }
        g.purge(now);
        let id = g
            .live
            .iter()
            .find(|(_, e)| want(e.point) && e.selects(ns, bucket, key))
            .map(|(k, _)| k.clone())?;
        let e = g.live.get_mut(&id)?;
        e.hits = e.hits.saturating_add(1);
        let (point, hits, done) = (e.point, e.hits, e.hits >= e.arm.max_hits);
        // nv-stx's condition 4: a fired point logs a warn naming the point (never the key or the prefix)
        tracing::warn!(
            failpoint = point.name(),
            hits,
            "storage failpoint hit (armed over the supervisor channel)"
        );
        if done {
            g.end(&id);
        }
        Some(point)
    }

    /// The live entries at `now` (tests).
    #[cfg(test)]
    pub(crate) fn live(&self, now: Instant) -> usize {
        let mut g = self.lock();
        g.purge(now);
        g.live.len()
    }
}

/// The undetermined outcome a failpoint reports: the same error a lost commit answer gives (SEAM-20 INV-ERR-13).
pub(crate) fn ambiguous(p: W6, commit_id: CommitId) -> NvStxError {
    tracing::warn!(
        failpoint = p.name(),
        "bed failpoint hit: the commit outcome is left unknown"
    );
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> ObjectKey {
        ObjectKey::from_wire_bytes(s.as_bytes()).expect("key")
    }

    fn bucket(n: u8) -> BucketId {
        BucketId::from_bytes([n; 16]).expect("bucket")
    }

    /// The W6 point `fp` gives a write of `k` in bucket 0x14.. under the storage tests' context.
    fn at(fp: &Failpoints, k: &str) -> Option<W6> {
        fp.at(
            &crate::exec::audit_sealer::run_tests::ctx(),
            bucket(0x14),
            &key(k),
        )
    }

    #[test]
    fn a_spec_arms_each_named_failpoint_by_key_prefix_only() {
        let fp =
            Failpoints::parse("io.w6.before_commit=fpb-, io.w6.after_commit_before_reply=fpa-");
        assert_eq!(at(&fp, "fpb-1"), Some(W6::BeforeCommit));
        assert_eq!(at(&fp, "fpa-1"), Some(W6::AfterCommitBeforeReply));
        assert_eq!(at(&fp, "other"), None);
    }

    /// S5.9 task 7: each write-phase name arms its own point by key prefix, beside the W6 arms and without changing
    /// them; a key matching no prefix has none. DENY: an empty prefix, a bare name, `io.w3.*` and an unknown `io.w*`
    /// name arm nothing.
    #[test]
    fn s59_each_write_phase_name_arms_by_key_prefix_only() {
        let spec = "io.w1.after_reserve=p1-, io.w2.mid_stream=p2-, io.w4.after_local_receipt=p3-, \
                    io.w4.after_all_receipts=p4-, io.w4.after_manifest_staged=p5-, io.w5.after_validate=p6-, \
                    io.w5.after_validate=both-, io.w1.after_reserve=both-, io.w6.before_commit=p6-";
        let fp = Failpoints::parse(spec);
        for (i, p) in Wp::ALL.into_iter().enumerate() {
            let s = fp.phases(&key(&format!("p{}-x", i + 1)));
            assert_eq!(s, PhaseSet::EMPTY.with(p), "{}", p.name());
        }
        assert_eq!(
            fp.phases(&key("both-1")),
            PhaseSet::EMPTY
                .with(Wp::AfterValidate)
                .with(Wp::AfterReserve)
        );
        assert_eq!(fp.phases(&key("other")), PhaseSet::EMPTY);
        // PRESERVE: the W6 arm on the same prefix is unchanged
        assert_eq!(at(&fp, "p6-x"), Some(W6::BeforeCommit));
        assert_eq!(fp.arms.len(), 1);

        let none = Failpoints::parse(
            "io.w1.after_reserve=,io.w2.mid_stream,io.w3.after_transform_window=a,io.w5.nope=a",
        );
        assert!(none.phases.is_empty() && none.arms.is_empty());
        assert!(!none.armed());
        assert_eq!(none.phases(&key("a")), PhaseSet::EMPTY);
        assert_eq!(Failpoints::none().phases(&key("p1-x")), PhaseSet::EMPTY);
    }

    #[test]
    fn an_unknown_name_or_an_empty_prefix_arms_nothing() {
        let fp = Failpoints::parse("io.w6.nope=a,io.w6.before_commit=,io.w6.before_commit,");
        assert!(fp.arms.is_empty());
        assert_eq!(at(&fp, "a"), None);
    }

    /// E3: `io.w7.after_ack` arms by key prefix in a `dev-failpoints` build, beside the W6 arms and without changing
    /// them; an empty prefix arms nothing.
    #[cfg(feature = "dev-failpoints")]
    #[test]
    fn the_after_ack_failpoint_arms_by_key_prefix_in_a_dev_failpoints_build() {
        let fp = Failpoints::parse("io.w7.after_ack=fp7-, io.w6.before_commit=fpb-");
        assert_eq!(fp.after_ack, vec![b"fp7-".to_vec()]);
        assert_eq!(at(&fp, "fp7-1"), None, "W7 is not a W6 arm");
        assert_eq!(at(&fp, "fpb-1"), Some(W6::BeforeCommit));
        assert!(Failpoints::parse("io.w7.after_ack=").after_ack.is_empty());
        assert_eq!(W7::AfterAck.name(), "io.w7.after_ack");
    }

    /// E3, DENY: a build without `dev-failpoints` has no `io.w7.after_ack`; the name is ignored like any unknown one.
    #[cfg(not(feature = "dev-failpoints"))]
    #[test]
    fn without_dev_failpoints_the_after_ack_name_arms_nothing() {
        let fp = Failpoints::parse("io.w7.after_ack=fp7-");
        assert!(fp.arms.is_empty());
        assert_eq!(at(&fp, "fp7-1"), None);
        // PRESERVE: a W6 name still arms in the same build
        assert_eq!(
            at(&Failpoints::parse("io.w6.before_commit=fp7-"), "fp7-1"),
            Some(W6::BeforeCommit)
        );
    }

    /// S3.7: in a `dev-worker` + `dev-failpoints` build the `ext.*` items arm the worker supervisor by key prefix, for
    /// every hook or (`@<hook>`) one catalogue hook, beside the W6 arms and without changing them. DENY: an unknown
    /// `ext.*` name, an unknown hook or an empty prefix arms nothing.
    #[cfg(all(feature = "dev-worker", feature = "dev-failpoints"))]
    #[test]
    fn the_ext_failpoints_arm_the_supervisor_by_hook_and_key_prefix() {
        use nv_stx_extension::supervisor::{CallFault, FaultArm, HitCount};
        use nv_stx_extension_api::hooks::HookId;
        // S3.9 P3: `:<count>` arms the next `count` matching calls only; a bad count arms nothing
        let spec = "ext.hook.timeout=c4fault-admit/, io.w6.before_commit=fpb-, \
                    ext.worker.kill@object.pre-publish=c4fault-pp/, ext.worker.kill=, ext.outbox.duplicate=x/, \
                    ext.hook.timeout@get.admit=c4fault-get/, ext.worker.kill@object.prepublish=c4fault-typo/, \
                    ext.worker.kill@object.committed:1=cp8k/, ext.worker.kill@object.committed:0=cp8z/";
        assert_eq!(
            ExtArms::parse(spec).arms,
            vec![
                FaultArm {
                    fault: CallFault::HookTimeout,
                    hook: None,
                    prefix: b"c4fault-admit/".to_vec(),
                    count: None,
                },
                FaultArm {
                    fault: CallFault::WorkerKill,
                    hook: HookId::from_name("object.pre-publish"),
                    prefix: b"c4fault-pp/".to_vec(),
                    count: None,
                },
                FaultArm {
                    fault: CallFault::HookTimeout,
                    hook: HookId::from_name("get.admit"),
                    prefix: b"c4fault-get/".to_vec(),
                    count: None,
                },
                FaultArm {
                    fault: CallFault::WorkerKill,
                    hook: HookId::from_name("object.committed"),
                    prefix: b"cp8k/".to_vec(),
                    count: HitCount::new(1),
                },
            ]
        );
        // PRESERVE: the W6 parser keeps its own arm and takes none of the ext items
        let fp = Failpoints::parse(spec);
        assert_eq!(fp.arms, vec![(W6::BeforeCommit, b"fpb-".to_vec())]);
        assert_eq!(at(&fp, "c4fault-admit/a"), None);
    }

    /// S3.7, DENY: a build without `dev-failpoints` compiles no `ext.*` point: the names arm nothing anywhere.
    #[cfg(all(feature = "dev-worker", not(feature = "dev-failpoints")))]
    #[test]
    fn without_dev_failpoints_the_ext_names_arm_nothing() {
        let fp = Failpoints::parse("ext.hook.timeout=c4fault-admit/,ext.worker.kill=c4fault-pp/");
        assert!(fp.arms.is_empty());
        assert_eq!(at(&fp, "c4fault-admit/a"), None);
        let _ = ExtArms::parse("ext.hook.timeout=c4fault-admit/");
    }

    /// S2.13 PR-3: the SCC-armed registry (the SEAM-17/19 owner's ruling, conditions 3 and 4; nv-stx's SEAM-05 §3.29
    /// conditions 2, 3 and 5).
    #[cfg(feature = "dev-failpoints")]
    mod scc_armed {
        use super::*;
        use nv_stx_mgmt_api::scc::{FaultSelector, fault_id};
        use std::time::Duration;

        fn ns() -> Vec<u8> {
            crate::exec::audit_sealer::run_tests::ctx()
                .scope()
                .namespace
                .as_bytes()
                .to_vec()
        }

        fn arm_of(seq: u32, point: &str, ns: Vec<u8>, b: u8, prefix: &str) -> FaultArm {
            FaultArm {
                id: fault_id([0x5A; 16], seq).to_vec(),
                failpoint: point.to_owned(),
                selector: Some(FaultSelector {
                    namespace_id: ns,
                    bucket_id: vec![b; 16],
                    key_prefix: prefix.as_bytes().to_vec(),
                }),
                max_hits: 1_000,
                expires_ms: 60_000,
                request_id: vec![0x61; 16],
            }
        }

        fn fresh() -> Failpoints {
            Failpoints {
                dev: Arc::new(DevFaults::default()),
                ..Failpoints::default()
            }
        }

        fn state(r: &FaultResult) -> FaultState {
            FaultState::try_from(r.state).expect("state")
        }

        /// nv-stx condition 5 and condition 3: an armed point fires for a key under its prefix in its namespace and
        /// bucket, and not for another key, another bucket or another namespace (DENY each, ALLOW the match).
        #[test]
        fn an_armed_point_fires_for_its_selector_only() {
            let fp = fresh();
            let r = fp.dev.arm(
                &arm_of(1, "io.w6.before_commit", ns(), 0x14, "fp-"),
                Instant::now(),
            );
            assert_eq!(state(&r), FaultState::Armed);
            assert_eq!(at(&fp, "fp-1"), Some(W6::BeforeCommit), "ALLOW: the match");
            assert_eq!(at(&fp, "other"), None, "DENY: another key");
            let c = crate::exec::audit_sealer::run_tests::ctx();
            assert_eq!(
                fp.at(&c, bucket(0x15), &key("fp-1")),
                None,
                "DENY: another bucket"
            );
            let other_ns = fp.dev.arm(
                &arm_of(
                    2,
                    "io.w6.after_commit_before_reply",
                    vec![0x77; 16],
                    0x16,
                    "x-",
                ),
                Instant::now(),
            );
            assert_eq!(state(&other_ns), FaultState::Armed);
            assert_eq!(
                fp.at(&c, bucket(0x16), &key("x-1")),
                None,
                "DENY: the right bucket under another namespace"
            );
        }

        /// The ruling's condition 3: a name this build does not compile is refused (ERR_UNSUPPORTED) and arms nothing,
        /// whatever the agent's table says; a malformed arm is refused too.
        #[test]
        fn a_point_storage_does_not_compile_is_refused() {
            let fp = fresh();
            for name in ["mgt.journal.after_append_before_fsync", "io.w6.nope"] {
                let r = fp
                    .dev
                    .arm(&arm_of(1, name, ns(), 0x14, "fp-"), Instant::now());
                assert_eq!(state(&r), FaultState::Refused, "{name}");
                assert_eq!(r.error_code, "ERR_UNSUPPORTED", "{name}");
            }
            let mut bad = arm_of(1, "io.w6.before_commit", ns(), 0x14, "fp-");
            bad.expires_ms = 3_600_001;
            let r = fp.dev.arm(&bad, Instant::now());
            assert_eq!(r.error_code, "ERR_MALFORMED_MESSAGE");
            assert_eq!(fp.dev.live(Instant::now()), 0, "nothing armed");
        }

        /// The ruling's condition 3: an arm ends at its count or its expiry; the registry is bounded; a repeat changes
        /// nothing and the same id with another arm is refused.
        #[test]
        fn an_arm_is_bounded_by_count_expiry_and_the_registry_size() {
            let fp = fresh();
            let t0 = Instant::now();
            let mut once = arm_of(1, "io.w6.before_commit", ns(), 0x14, "fp-");
            once.max_hits = 1;
            fp.dev.arm(&once, t0);
            assert_eq!(state(&fp.dev.arm(&once, t0)), FaultState::Armed, "a repeat");
            let mut other = once.clone();
            other.max_hits = 2;
            assert_eq!(
                fp.dev.arm(&other, t0).error_code,
                "ERR_IDEMPOTENCY_KEY_REUSED"
            );
            assert_eq!(at(&fp, "fp-1"), Some(W6::BeforeCommit));
            assert_eq!(at(&fp, "fp-1"), None, "ended at max_hits");
            let d = fp.dev.disarm(
                &FaultDisarm {
                    id: once.id.clone(),
                    all: false,
                    request_id: Vec::new(),
                },
                t0,
            );
            assert_eq!((state(&d), d.hits), (FaultState::Ended, 1));
            // expiry on the monotonic clock
            let mut short = arm_of(2, "io.w6.before_commit", ns(), 0x14, "fp-");
            short.expires_ms = 1;
            fp.dev.arm(&short, t0);
            let c = crate::exec::audit_sealer::run_tests::ctx();
            let later = t0 + Duration::from_millis(5);
            assert_eq!(
                fp.dev.fire(&c, bucket(0x14), &key("fp-1"), later, |_| true),
                None,
                "expired"
            );
            // the bound
            let f2 = fresh();
            for seq in 1..=64 {
                let r = f2
                    .dev
                    .arm(&arm_of(seq, "io.w7.after_ack", ns(), 0x14, "p"), t0);
                assert_eq!(state(&r), FaultState::Armed);
            }
            let r = f2
                .dev
                .arm(&arm_of(65, "io.w7.after_ack", ns(), 0x14, "p"), t0);
            assert_eq!(r.error_code, "ERR_LIMIT_EXCEEDED");
            assert_eq!(f2.dev.live(t0), 64);
        }

        /// S3.9 P3 (CT-ERR-29): an SCC-armed `ext.worker.kill` with `max_hits` 1, as a binding's supervisor sees it
        /// ([`BindingFaults`]). ALLOW: the first call of the binding of the selector's namespace and bucket on a key
        /// under its prefix is killed. DENY: the second and third such calls are not (the entry ended at its count, and a
        /// disarm reports it ended with 1 hit); a call of a binding of another bucket or namespace, or on another key,
        /// never fires and never takes the count; the W6/W7 sites never see the kill entry.
        #[test]
        fn s39_an_scc_armed_worker_kill_fires_once_for_its_binding_only() {
            use nv_stx_extension::supervisor::{CallFault, CallFaults};
            let fp = fresh();
            let ns16: [u8; 16] = ns().try_into().unwrap();
            let committed =
                nv_stx_extension_api::hooks::HookId::from_name("object.committed").expect("hook");
            let mut once = arm_of(9, "ext.worker.kill", ns(), 0x14, "cp8k/");
            once.max_hits = 1;
            assert_eq!(state(&fp.dev.arm(&once, Instant::now())), FaultState::Armed);
            let mine = BindingFaults::new(Arc::clone(&fp.dev), ns16, [0x14; 16]);
            let other_bucket = BindingFaults::new(Arc::clone(&fp.dev), ns16, [0x15; 16]);
            let other_ns = BindingFaults::new(Arc::clone(&fp.dev), [0x77; 16], [0x14; 16]);
            assert_eq!(other_bucket.fire(committed, b"cp8k/a"), None);
            assert_eq!(other_ns.fire(committed, b"cp8k/a"), None);
            assert_eq!(mine.fire(committed, b"x/cp8k/a"), None);
            // the IO sites never take a kill entry
            assert_eq!(at(&fp, "cp8k/a"), None);
            assert_eq!(
                fp.dev
                    .fire_at(&ns16, &[0x14; 16], b"cp8k/a", Instant::now(), |p| p
                        == DevPoint::W7),
                None
            );
            assert_eq!(
                mine.fire(committed, b"cp8k/a"),
                Some(CallFault::WorkerKill),
                "ALLOW: the first call"
            );
            assert_eq!(mine.fire(committed, b"cp8k/a"), None, "the 2nd call");
            assert_eq!(mine.fire(committed, b"cp8k/b"), None, "the 3rd call");
            let d = fp.dev.disarm(
                &FaultDisarm {
                    id: once.id.clone(),
                    all: false,
                    request_id: Vec::new(),
                },
                Instant::now(),
            );
            assert_eq!((state(&d), d.hits), (FaultState::Ended, 1));
            // PRESERVE: a name storage does not compile on this path stays refused
            let r = fp.dev.arm(
                &arm_of(10, "ext.hook.timeout", ns(), 0x14, "cp8k/"),
                Instant::now(),
            );
            assert_eq!(r.error_code, "ERR_UNSUPPORTED");
        }

        /// The ruling's extra test: a disarm after a storage restart is a no-op answering "not armed" (a restart is a
        /// fresh process registry: nothing is persisted).
        #[test]
        fn a_disarm_after_a_restart_answers_not_armed() {
            let before = fresh();
            let a = arm_of(3, "io.w6.before_commit", ns(), 0x14, "fp-");
            before.dev.arm(&a, Instant::now());
            // the restart: a new process starts with an empty registry
            let after = fresh();
            let r = after.dev.disarm(
                &FaultDisarm {
                    id: a.id.clone(),
                    all: false,
                    request_id: vec![0x62; 16],
                },
                Instant::now(),
            );
            assert_eq!((state(&r), r.hits, r.id), (FaultState::NotArmed, 0, a.id));
            assert_eq!(after.dev.live(Instant::now()), 0, "no state change");
            assert_eq!(at(&after, "fp-1"), None);
        }

        /// nv-stx condition 2: the agent's disarm-all (every development transition) drops every armed point.
        #[test]
        fn a_disarm_all_drops_every_entry() {
            let fp = fresh();
            fp.dev.arm(
                &arm_of(1, "io.w6.before_commit", ns(), 0x14, "fp-"),
                Instant::now(),
            );
            fp.dev.arm(
                &arm_of(2, "io.w7.after_ack", ns(), 0x14, "fp-"),
                Instant::now(),
            );
            let r = fp.dev.disarm(
                &FaultDisarm {
                    id: Vec::new(),
                    all: true,
                    request_id: Vec::new(),
                },
                Instant::now(),
            );
            assert_eq!((state(&r), r.cleared), (FaultState::Disarmed, 2));
            assert_eq!(at(&fp, "fp-1"), None);
            assert_eq!(fp.dev.live(Instant::now()), 0);
        }

        /// The armed W6 point leaves a key DELETE's commit undetermined (the reconcile's input) through the real
        /// `delete_steps` over the in-memory store; after the disarm the same DELETE meets no failpoint.
        #[test]
        fn an_armed_w6_point_leaves_a_delete_outcome_unknown_until_disarmed() {
            use nv_stx_object_io::pipeline::delete::DeleteRequest;
            use nv_stx_types::id::InternalGenerationId;
            let fp = fresh();
            let a = arm_of(4, "io.w6.before_commit", ns(), 0x14, "fp-");
            fp.dev.arm(&a, Instant::now());
            let mem = crate::exec::audit_sealer::run_tests::Mem::default();
            let c = crate::exec::audit_sealer::run_tests::ctx();
            let k = key("fp-del");
            let req = DeleteRequest {
                ctx: &c,
                bucket: bucket(0x14),
                key: &k,
                generation: InternalGenerationId::from_bytes([0x61; 16]).expect("id"),
                commit_id: CommitId::from_bytes([0x62; 16]).expect("id"),
                handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x63; 16])
                    .expect("id"),
                now_ns: 0,
                removed_event_id: None,
                withdraw: &[],
                withdraw_chunks: &[],
                withdraw_ids: &[],
                versioning: None,
                marker_generation: None,
                bypass_governance: false,
                metered: false,
                metering_event_id: None,
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            let point = fp.at(&c, bucket(0x14), &k);
            assert_eq!(point, Some(W6::BeforeCommit));
            let (_, deleted) = rt.block_on(crate::exec::serve::delete_steps(&mem, &req, point));
            let e = deleted.expect_err("the armed DELETE's outcome is left unknown");
            assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
            assert_eq!(e.effect(), Effect::Unknown);
            assert!(matches!(e.reconcile(), Some(ReconcileRef::Commit { .. })));
            let d = fp.dev.disarm(
                &FaultDisarm {
                    id: a.id.clone(),
                    all: false,
                    request_id: Vec::new(),
                },
                Instant::now(),
            );
            assert_eq!((state(&d), d.hits), (FaultState::Disarmed, 1));
            assert_eq!(fp.at(&c, bucket(0x14), &k), None, "disarmed: no failpoint");
        }
    }

    #[test]
    fn the_reported_outcome_is_unknown_with_the_commit_to_reconcile() {
        let e = ambiguous(W6::BeforeCommit, CommitId::from_bytes([7; 16]).expect("id"));
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
        assert_eq!(e.effect(), Effect::Unknown);
        assert!(matches!(e.reconcile(), Some(ReconcileRef::Commit { .. })));
    }
}
