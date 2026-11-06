//! Bed-only SEAM-05 §3.29 failpoints at W6 (D9 S1.13 bed evidence, the XO's ruling of 7 November 2026): they leave a
//! PUT or key DELETE commit undetermined when its transaction ends, so the in-request reconcile by `CommitId`
//! (INV-IO-21) runs against the bed's real PD/TiKV and not only in unit tests.
//!
//! `NVSTX_BED_FAILPOINTS` arms them by object-key prefix, read once at start:
//! `io.w6.before_commit=<prefix>,io.w6.after_commit_before_reply=<prefix>`. A key matching no armed prefix is never
//! touched, so the bed's other traffic runs as it does without the variable. The module exists only in a
//! `bed-config-source` build (no product build compiles it or reads the variable).
//!
//! - `io.w6.before_commit`: the transaction is never run and the commit answers "outcome unknown". Its marker is
//!   absent, so the reconcile writes `Abandoned` by CAS and the client gets the retryable 503.
//! - `io.w6.after_commit_before_reply`: the transaction commits and its answer is then lost, as on a reply that never
//!   arrives. The reconcile reads the `Committed` marker and the client gets its success. As with a real lost reply,
//!   nothing the commit returned is used afterwards (no CP-017 handoff of a superseded version, the named residual).

use nv_stx_errors::{Effect, NvStxError, ReconcileRef, io};
use nv_stx_types::id::CommitId;
use nv_stx_types::name::ObjectKey;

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

/// The armed failpoints, each with its object-key prefix.
#[derive(Debug, Default)]
pub(crate) struct Failpoints {
    arms: Vec<(W6, Vec<u8>)>,
}

impl Failpoints {
    /// From [`ENV`]; unset arms nothing. An unknown name or an empty prefix is logged and ignored, never armed.
    pub(crate) fn from_env() -> Self {
        let Ok(spec) = std::env::var(ENV) else {
            return Self::default();
        };
        let fp = Self::parse(&spec);
        for (p, prefix) in &fp.arms {
            tracing::warn!(failpoint = p.name(), prefix = %String::from_utf8_lossy(prefix), "bed failpoint armed");
        }
        fp
    }

    fn parse(spec: &str) -> Self {
        let mut arms = Vec::new();
        // the `audit.t1.*` seal failpoints are the audit sealer's (`audit_sealer::SealFailpoint`)
        for item in spec
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with("audit.t1."))
        {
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
        Self { arms }
    }

    /// The failpoint armed for `key`, if any (the first matching prefix).
    pub(crate) fn at(&self, key: &ObjectKey) -> Option<W6> {
        self.arms
            .iter()
            .find(|(_, prefix)| key.as_bytes().starts_with(prefix))
            .map(|(p, _)| *p)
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

    #[test]
    fn the_reported_outcome_is_unknown_with_the_commit_to_reconcile() {
        let e = ambiguous(W6::BeforeCommit, CommitId::from_bytes([7; 16]).expect("id"));
        assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
        assert_eq!(e.effect(), Effect::Unknown);
        assert!(matches!(e.reconcile(), Some(ReconcileRef::Commit { .. })));
    }
}
