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

#[cfg(feature = "dev-failpoints")]
use std::sync::Mutex;

use nv_stx_errors::{Effect, NvStxError, ReconcileRef, io};
use nv_stx_types::id::CommitId;
use nv_stx_types::name::ObjectKey;

#[cfg(feature = "dev-failpoints")]
use super::bench_ack::{Job, Slot};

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
    /// `io.w7.after_ack`'s key prefixes.
    #[cfg(feature = "dev-failpoints")]
    after_ack: Vec<Vec<u8>>,
    /// The publications `io.w7.after_ack` holds (each with its slot, so its thread never publishes and its place stays
    /// taken): kept until the process ends.
    #[cfg(feature = "dev-failpoints")]
    held: Mutex<Vec<(Slot, Box<Job>)>>,
}

impl Failpoints {
    /// None armed: a product host's (P3b-2 S4, F5), which reads no environment variable.
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Whether any failpoint is armed (tests).
    #[cfg(test)]
    pub(crate) fn armed(&self) -> bool {
        #[cfg(feature = "dev-failpoints")]
        if !self.after_ack.is_empty() {
            return true;
        }
        !self.arms.is_empty()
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
        #[cfg(feature = "dev-failpoints")]
        for prefix in &fp.after_ack {
            tracing::warn!(failpoint = W7::AfterAck.name(), prefix = %String::from_utf8_lossy(prefix), "bed failpoint armed");
        }
        fp
    }

    pub(crate) fn parse(spec: &str) -> Self {
        let mut arms = Vec::new();
        #[cfg(feature = "dev-failpoints")]
        let mut after_ack = Vec::new();
        // the `audit.t1.*` seal failpoints are the audit sealer's (`audit_sealer::SealFailpoint`), and in a
        // `dev-worker` + `dev-failpoints` build the `ext.*` ones are the worker supervisor's ([`ExtArms`])
        for item in spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("audit.t1.") && !ext_owned(s))
        {
            #[cfg(feature = "dev-failpoints")]
            if let Some((W7::AfterAck, prefix)) = item
                .split_once('=')
                .and_then(|(n, prefix)| Some((W7::parse(n)?, prefix)))
                && !prefix.is_empty()
            {
                after_ack.push(prefix.as_bytes().to_vec());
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
            #[cfg(feature = "dev-failpoints")]
            after_ack,
            #[cfg(feature = "dev-failpoints")]
            held: Mutex::default(),
        }
    }

    /// The failpoint armed for `key`, if any (the first matching prefix).
    pub(crate) fn at(&self, key: &ObjectKey) -> Option<W6> {
        self.arms
            .iter()
            .find(|(_, prefix)| key.as_bytes().starts_with(prefix))
            .map(|(p, _)| *p)
    }

    /// `io.w7.after_ack`: for an armed key, holds `job` with its `slot` (never sent: the publication never runs) and
    /// answers `None`; for any other key, both back unchanged.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn after_ack(&self, slot: Slot, job: Box<Job>) -> Option<(Slot, Box<Job>)> {
        let key = job.put.key.as_bytes();
        if !self.after_ack.iter().any(|p| key.starts_with(p)) {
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
    cfg!(all(feature = "dev-worker", feature = "dev-failpoints")) && item.starts_with("ext.")
}

/// S3.7 (WP-D2-07 task 3; SEAM-20 §3.28 names): the worker supervisor's failpoints from the same [`ENV`] spec, by
/// object-key prefix: `ext.hook.timeout=<prefix>` and `ext.worker.kill=<prefix>`. They act at the supervisor's one call
/// site, so on every hook the `[dev_worker]` route serves (`nv_stx_extension::supervisor`, module docs "Failpoints"):
/// - `ext.hook.timeout`: the call runs with its deadline spent; the gate refuses with `EXT_HOOK_TIMEOUT` and the
///   worker is replaced, as on a real timeout.
/// - `ext.worker.kill`: the worker is killed while the call waits for its answer; the gate refuses with
///   `EXT_WORKER_CRASHED` and the next call is served by a fresh worker, as after a real crash.
///
/// Compiled only in a `dev-worker` (so `bed-config-source`) build with `dev-failpoints`; any other build ignores the
/// names like every unknown one. An unknown `ext.*` name or an empty prefix is logged and arms nothing.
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
                        "bed failpoint armed"
                    );
                    arms.push(a);
                }
                Err(reason) => tracing::error!(
                    item,
                    reason,
                    "bed failpoint refused: not <name>[@<catalogue hook>]=<non-empty key prefix>; nothing armed"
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

    #[test]
    fn a_spec_arms_each_named_failpoint_by_key_prefix_only() {
        let fp =
            Failpoints::parse("io.w6.before_commit=fpb-, io.w6.after_commit_before_reply=fpa-");
        assert_eq!(fp.at(&key("fpb-1")), Some(W6::BeforeCommit));
        assert_eq!(fp.at(&key("fpa-1")), Some(W6::AfterCommitBeforeReply));
        assert_eq!(fp.at(&key("other")), None);
    }

    #[test]
    fn an_unknown_name_or_an_empty_prefix_arms_nothing() {
        let fp = Failpoints::parse("io.w6.nope=a,io.w6.before_commit=,io.w6.before_commit,");
        assert!(fp.arms.is_empty());
        assert_eq!(fp.at(&key("a")), None);
    }

    /// E3: `io.w7.after_ack` arms by key prefix in a `dev-failpoints` build, beside the W6 arms and without changing
    /// them; an empty prefix arms nothing.
    #[cfg(feature = "dev-failpoints")]
    #[test]
    fn the_after_ack_failpoint_arms_by_key_prefix_in_a_dev_failpoints_build() {
        let fp = Failpoints::parse("io.w7.after_ack=fp7-, io.w6.before_commit=fpb-");
        assert_eq!(fp.after_ack, vec![b"fp7-".to_vec()]);
        assert_eq!(fp.at(&key("fp7-1")), None, "W7 is not a W6 arm");
        assert_eq!(fp.at(&key("fpb-1")), Some(W6::BeforeCommit));
        assert!(Failpoints::parse("io.w7.after_ack=").after_ack.is_empty());
        assert_eq!(W7::AfterAck.name(), "io.w7.after_ack");
    }

    /// E3, DENY: a build without `dev-failpoints` has no `io.w7.after_ack`; the name is ignored like any unknown one.
    #[cfg(not(feature = "dev-failpoints"))]
    #[test]
    fn without_dev_failpoints_the_after_ack_name_arms_nothing() {
        let fp = Failpoints::parse("io.w7.after_ack=fp7-");
        assert!(fp.arms.is_empty());
        assert_eq!(fp.at(&key("fp7-1")), None);
        // PRESERVE: a W6 name still arms in the same build
        assert_eq!(
            Failpoints::parse("io.w6.before_commit=fp7-").at(&key("fp7-1")),
            Some(W6::BeforeCommit)
        );
    }

    /// S3.7: in a `dev-worker` + `dev-failpoints` build the `ext.*` items arm the worker supervisor by key prefix, for
    /// every hook or (`@<hook>`) one catalogue hook, beside the W6 arms and without changing them. DENY: an unknown
    /// `ext.*` name, an unknown hook or an empty prefix arms nothing.
    #[cfg(all(feature = "dev-worker", feature = "dev-failpoints"))]
    #[test]
    fn the_ext_failpoints_arm_the_supervisor_by_hook_and_key_prefix() {
        use nv_stx_extension::supervisor::{CallFault, FaultArm};
        use nv_stx_extension_api::hooks::HookId;
        let spec = "ext.hook.timeout=c4fault-admit/, io.w6.before_commit=fpb-, \
                    ext.worker.kill@object.pre-publish=c4fault-pp/, ext.worker.kill=, ext.outbox.duplicate=x/, \
                    ext.hook.timeout@get.admit=c4fault-get/, ext.worker.kill@object.prepublish=c4fault-typo/";
        assert_eq!(
            ExtArms::parse(spec).arms,
            vec![
                FaultArm {
                    fault: CallFault::HookTimeout,
                    hook: None,
                    prefix: b"c4fault-admit/".to_vec(),
                },
                FaultArm {
                    fault: CallFault::WorkerKill,
                    hook: HookId::from_name("object.pre-publish"),
                    prefix: b"c4fault-pp/".to_vec(),
                },
                FaultArm {
                    fault: CallFault::HookTimeout,
                    hook: HookId::from_name("get.admit"),
                    prefix: b"c4fault-get/".to_vec(),
                },
            ]
        );
        // PRESERVE: the W6 parser keeps its own arm and takes none of the ext items
        let fp = Failpoints::parse(spec);
        assert_eq!(fp.arms, vec![(W6::BeforeCommit, b"fpb-".to_vec())]);
        assert_eq!(fp.at(&key("c4fault-admit/a")), None);
    }

    /// S3.7, DENY: a build without `dev-failpoints` compiles no `ext.*` point: the names arm nothing anywhere.
    #[cfg(all(feature = "dev-worker", not(feature = "dev-failpoints")))]
    #[test]
    fn without_dev_failpoints_the_ext_names_arm_nothing() {
        let fp = Failpoints::parse("ext.hook.timeout=c4fault-admit/,ext.worker.kill=c4fault-pp/");
        assert!(fp.arms.is_empty());
        assert_eq!(fp.at(&key("c4fault-admit/a")), None);
        let _ = ExtArms::parse("ext.hook.timeout=c4fault-admit/");
    }

    #[test]
    fn the_reported_outcome_is_unknown_with_the_commit_to_reconcile() {
        let e = ambiguous(W6::BeforeCommit, CommitId::from_bytes([7; 16]).expect("id"));
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
        assert_eq!(e.effect(), Effect::Unknown);
        assert!(matches!(e.reconcile(), Some(ReconcileRef::Commit { .. })));
    }
}
