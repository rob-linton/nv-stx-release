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
        // the `audit.t1.*` seal failpoints are the audit sealer's (`audit_sealer::SealFailpoint`)
        for item in spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("audit.t1."))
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

    #[test]
    fn the_reported_outcome_is_unknown_with_the_commit_to_reconcile() {
        let e = ambiguous(W6::BeforeCommit, CommitId::from_bytes([7; 16]).expect("id"));
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
        assert_eq!(e.effect(), Effect::Unknown);
        assert!(matches!(e.reconcile(), Some(ReconcileRef::Commit { .. })));
    }
}
