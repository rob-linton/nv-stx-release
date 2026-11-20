//! The provider run rule (S2.2 task 5d-b-1; plan "installation-driven provider control" decisions 1 and 2 with the
//! SEAM-19 co-owners' amendments A1 and A2 of 10 November 2026): which provider instances run, read from the host
//! journal's `0x8032 InstallationRecord`s, and the provider socket unit's name. The one implementation, shared by
//! `nv-stx-helper`'s `UnitControl` (which reads the journal itself, never trusting the agent's word) and the agent's
//! run set.
//!
//! - **The deciding record.** An instance can hold several installations over time (an update replaces one; a
//!   replaced one can still be disabled or removed later), so its newest `0x8032` record is not always its state. The
//!   record that decides for an instance is its current installation's latest record ([`current_installation`]: the
//!   installation with the instance's highest-generation `active` record, S2.2 task 5d-a), or, when none of its
//!   installations was ever active, the instance's latest record ([`Fold::deciding`]). A desired-state or removal
//!   record of a replaced installation never decides.
//! - **An instance runs** iff its deciding record is `active` with its desired state enabled ([`runs`]).
//! - **An instance is stopped** (S2.2 task 5d-b, [`Fold::stop_set`]; XO ruling of 10 November 2026: disabled stops)
//!   iff its current installation's latest record does not run and is not `activating` ([`stops`]: `active` but
//!   desired `disabled`, `failed`, `removed` or `revoked`), or it has no current installation and every one of its
//!   installations is `removed`. The Stop takes the socket unit down too. The run set and the stop set read the same
//!   deciding record, so they never disagree.
//! - **The journal wins.** Any `0x8032` record for an instance decides for it, `removed`, `failed` and `revoked`
//!   included (not running). Only an instance with no record ever falls back to node.toml's interim
//!   `[providers] hosted` ([`Fold::run_set`]), so a bed or development card without installations runs as before.
//! - **Fail closed (A1).** [`fold`] refuses the whole journal on the first `0x8032` frame that does not decode: an
//!   unreadable journal is never "no record, so node.toml". The caller starts nothing new on that refusal.
//! - **The view's selection** ([`selection`]): whether an installation is its instance's current one, or which
//!   active installation supersedes it, read through [`current_installation`] (the installation view's `current` and
//!   `superseded_by`; the SEAM-17 owner's view-only ruling of 16 November 2026).
//! - **The unit** is `nv-stx-provider@<instance>.socket`, `<instance>` an entry of the closed `HOSTABLE_PROVIDERS`
//!   list ([`provider_socket_instance`]); an instance token is never part of a provider unit.

use std::collections::BTreeMap;

use crate::bootstrap::{HOSTABLE_PROVIDERS, Providers};
use crate::helper::HostedInstance;
use crate::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState,
};
use nv_stx_types::id::InstallationId;

/// The provider socket template's name before the instance: `nv-stx-provider@<instance>.socket`.
pub const PROVIDER_SOCKET_PREFIX: &str = "nv-stx-provider@";
/// The provider socket unit's suffix.
pub const PROVIDER_SOCKET_SUFFIX: &str = ".socket";

/// Whether `rec` lets its instance run: `active`, with the desired state enabled (a version-2 record's desired
/// `disabled` does not run; a version-3 removal record is `removed`). The destructuring is exhaustive on purpose: a new
/// record field does not compile here until this rule names it.
#[must_use]
pub fn runs(rec: &InstallationRecord) -> bool {
    let InstallationRecord {
        installation_id: _,
        instance: _,
        artifact: _,
        generation: _,
        state,
        dep_code: _,
        floor: _,
        desired,
        removal: _,
        // #1909's revoke reason is audit text; it never decides whether an instance runs
        reason: _,
    } = rec;
    *state == InstallationState::Active && *desired == DesiredState::Enabled
}

/// Whether a current installation's latest record `rec` stops its instance's provider, socket unit included (S2.2
/// task 5d-b; XO ruling of 10 November 2026: disabled stops): it does not run ([`runs`]) and is not `activating` (the
/// installation worker owns an activating record until its outcome is journalled). So `active` with the desired state
/// `disabled`, `failed`, `removed` and `revoked` stop; `active` and enabled runs.
#[must_use]
pub fn stops(rec: &InstallationRecord) -> bool {
    !runs(rec) && rec.state != InstallationState::Activating
}

/// The installation that holds `instance` now, with its generation: the one with the instance's highest-generation
/// `active` record (the later one on a tie). Only an activation moves it. A desired-state record copies an older
/// installation's generation and a removal record is `removed`, so neither is ever read as the instance's newest
/// state. `None` when no installation of the instance was ever active.
///
/// S2.2 task 5d-a's rule (nv-stx4), here so that `nv-stx-helper` (its own binary, which reads the journal itself) and
/// the agent (the routes, the run set and the stop set) share one implementation.
#[must_use]
pub fn current_installation<'r>(
    records: impl IntoIterator<Item = &'r InstallationRecord>,
    instance: &str,
) -> Option<(InstallationId, u64)> {
    let mut current: Option<(InstallationId, u64)> = None;
    for r in records {
        // a plugin record (key 2 "plugin") is never a hosted instance's, so it never holds one
        if r.instance.is_hosted(instance)
            && r.state == InstallationState::Active
            && current.is_none_or(|(_, g)| r.generation >= g)
        {
            current = Some((r.installation_id, r.generation));
        }
    }
    current
}

/// Where one installation stands against its instance's selection ([`selection`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// It is the installation the run set selects for its instance ([`current_installation`]).
    Current,
    /// Another installation is selected, and that one's latest record is `active`: this one is superseded by it.
    SupersededBy(InstallationId),
    /// It is not selected, and no `active` installation is: the selected one (`Some`) is no longer `active` (removed
    /// or revoked), or none of the instance's installations was ever active (`None`).
    Unselected(Option<InstallationId>),
}

/// How installation `id` of `instance` stands against the run set's selection, over `records` in journal order (the
/// SEAM-17 owner's view-only ruling of 16 November 2026): the installation view's `current` and `superseded_by`. The
/// selection is [`current_installation`], the one rule the run set, the stop set and the helper read, called here and
/// never restated. It is the selection, not liveness: a selected installation whose provider is down, or whose desired
/// state is disabled, is still [`Selection::Current`].
#[must_use]
pub fn selection<'r>(
    records: impl IntoIterator<Item = &'r InstallationRecord>,
    instance: &str,
    id: InstallationId,
) -> Selection {
    let mine: Vec<&InstallationRecord> = records
        .into_iter()
        .filter(|r| r.instance.as_str() == instance)
        .collect();
    match current_installation(mine.iter().copied(), instance) {
        Some((selected, _)) if selected == id => Selection::Current,
        Some((selected, _)) => {
            // the selected installation's own latest record, never the instance's newest
            let active = mine
                .iter()
                .rev()
                .find(|r| r.installation_id == selected)
                .is_some_and(|r| r.state == InstallationState::Active);
            if active {
                Selection::SupersededBy(selected)
            } else {
                Selection::Unselected(Some(selected))
            }
        }
        None => Selection::Unselected(None),
    }
}

/// The instance of a provider socket unit name: exactly `nv-stx-provider@<instance>.socket`, `<instance>` in the closed
/// charset `[a-z0-9][a-z0-9-]{0,31}` and an entry of `HOSTABLE_PROVIDERS`. Anything else (the template itself, a
/// `.service`, another unit, a `root` or unknown instance) is `None`.
#[must_use]
pub fn provider_socket_instance(unit: &str) -> Option<HostedInstance> {
    let instance = unit
        .strip_prefix(PROVIDER_SOCKET_PREFIX)?
        .strip_suffix(PROVIDER_SOCKET_SUFFIX)?;
    // SEAM-19 INV-DEP-34: a closed charset first, then the compiled list; the instance is never free text
    if !crate::provider_desired::is_instance_name(instance) {
        return None;
    }
    instance.parse().ok()
}

/// `nv-stx-provider@<instance>.socket`.
#[must_use]
pub fn provider_socket(instance: HostedInstance) -> String {
    format!(
        "{PROVIDER_SOCKET_PREFIX}{}{PROVIDER_SOCKET_SUFFIX}",
        instance.as_str()
    )
}

/// A `0x8032` frame that does not decode: the journal yields no run set and no binding (A1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldError {
    /// The frame's seq.
    pub seq: u64,
    /// Why it was refused.
    pub error: irec::RecordError,
}

impl std::fmt::Display for FoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the 0x8032 record at seq {}: {}", self.seq, self.error)
    }
}

impl std::error::Error for FoldError {}

/// Why an instance is in the run set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunSource {
    /// Its deciding `0x8032` record ([`Fold::deciding`]: its current installation's latest), at this seq, is active
    /// and enabled.
    Journal {
        /// The record's seq: a `UnitControl` request's `journal_seq`.
        seq: u64,
    },
    /// It has no `0x8032` record ever and node.toml's interim `[providers] hosted` names it.
    NodeToml,
}

/// The journal's `0x8032` records, decoded, in journal order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fold {
    records: Vec<(u64, InstallationRecord)>,
}

/// Decodes every `0x8032` frame of `frames` (`(seq, record_type, payload_version, payload)` in journal order; frames
/// of other types are skipped). A record naming a provider this build does not host
/// ([`irec::Decoded::UnknownInstance`], well formed in every other rule) is skipped too: it cannot be any known
/// instance's, so it never enters the run set or a binding.
///
/// # Errors
/// The first `0x8032` frame that does not decode (A1: the whole journal is refused, never read past).
pub fn fold<'a>(
    frames: impl IntoIterator<Item = (u64, u16, u16, &'a [u8])>,
) -> Result<Fold, FoldError> {
    let mut records = Vec::new();
    for (seq, record_type, payload_version, payload) in frames {
        if record_type != irec::RECORD_TYPE {
            continue;
        }
        // SEAM-19 INV-DEP-62: an undecodable critical record refuses the read; no later or earlier record stands in
        match irec::decode_classified(payload, payload_version)
            .map_err(|error| FoldError { seq, error })?
        {
            irec::Decoded::Known(rec) => records.push((seq, rec)),
            // SEAM-19 INV-DEP-62: a provider this build does not host is skipped, never hosted
            irec::Decoded::UnknownInstance(_) => {}
        }
    }
    Ok(Fold { records })
}

impl Fold {
    /// The record at `seq`, if that frame is a `0x8032` record.
    #[must_use]
    pub fn at(&self, seq: u64) -> Option<&InstallationRecord> {
        self.records.iter().find(|(s, _)| *s == seq).map(|(_, r)| r)
    }

    /// The latest record for `instance`, with its seq.
    #[must_use]
    pub fn latest(&self, instance: &str) -> Option<(u64, &InstallationRecord)> {
        self.records
            .iter()
            .rev()
            .find(|(_, r)| r.instance.is_hosted(instance))
            .map(|(s, r)| (*s, r))
    }

    /// The latest record of installation `id` of `instance`, with its seq.
    fn latest_of(&self, instance: &str, id: InstallationId) -> Option<(u64, &InstallationRecord)> {
        self.records
            .iter()
            .rev()
            .find(|(_, r)| r.installation_id == id && r.instance.is_hosted(instance))
            .map(|(s, r)| (*s, r))
    }

    /// What the journal says of `instance` (module doc, "The deciding record").
    fn decision(&self, instance: &str) -> Decision<'_> {
        let mine = || {
            self.records
                .iter()
                .filter(move |(_, r)| r.instance.is_hosted(instance))
        };
        // the current installation has an active record of this instance, so its latest record is always found
        if let Some((seq, rec)) = current_installation(mine().map(|(_, r)| r), instance)
            .and_then(|(id, _)| self.latest_of(instance, id))
        {
            return Decision::Current { seq, rec };
        }
        let Some((seq, rec)) = self.latest(instance) else {
            return Decision::NoRecord;
        };
        let all_removed = mine().all(|(_, r)| {
            self.latest_of(instance, r.installation_id)
                .is_some_and(|(_, l)| l.state == InstallationState::Removed)
        });
        Decision::NoneActive {
            seq,
            rec,
            all_removed,
        }
    }

    /// The record that decides for `instance`, with its seq (module doc): its current installation's latest record
    /// ([`current_installation`]), or, when none of its installations was ever active, its latest record. `None` only
    /// for an instance with no record. A `UnitControl` request for the instance binds to this record's seq (A2).
    #[must_use]
    pub fn deciding(&self, instance: &str) -> Option<(u64, &InstallationRecord)> {
        match self.decision(instance) {
            Decision::Current { seq, rec } | Decision::NoneActive { seq, rec, .. } => {
                Some((seq, rec))
            }
            Decision::NoRecord => None,
        }
    }

    /// The instances that run, each with why (module doc): the journal decides for every instance it has a record of,
    /// through its deciding record; node.toml's `hosted` only for an instance with none.
    #[must_use]
    pub fn run_set(&self, hosted: &Providers) -> BTreeMap<&'static str, RunSource> {
        let mut set = BTreeMap::new();
        for &instance in HOSTABLE_PROVIDERS {
            match self.deciding(instance) {
                // SEAM-19 INV-DEP-07: any record overrides node.toml; only an active, enabled deciding record runs
                Some((seq, rec)) => {
                    if runs(rec) {
                        set.insert(instance, RunSource::Journal { seq });
                    }
                }
                None => {
                    if hosted.hosts(instance) {
                        set.insert(instance, RunSource::NodeToml);
                    }
                }
            }
        }
        set
    }

    /// The instances the agent's reconcile stops (S2.2 task 5d-b, the shared stop slice of 5d-b-2 and 5d-b-3), each
    /// with the seq of its deciding record ([`Self::deciding`]), the Stop's `journal_seq`:
    /// - an instance whose current installation's latest record does not run and is not `activating` ([`stops`]:
    ///   `active` but desired `disabled`, `failed`, `removed` or `revoked`; XO ruling of 10 November 2026, disabled
    ///   stops, socket unit included);
    /// - an instance with no current installation (none was ever active) whose installations are all `removed`.
    ///
    /// A record of a replaced installation (its disable, its removal) never stops the current one. Never in it: an
    /// instance with no record (node.toml's fallback decides for it, and this path never stops what node.toml hosts);
    /// one whose deciding record is `activating` (the installation worker owns it until its outcome is journalled).
    /// Every member's deciding record does not run, so no instance is in both sets, and the helper allows the Stop on
    /// its own reading (A2: Stop needs only that the deciding record does not run). A later enable of the same
    /// installation is a new deciding record that runs: the instance leaves the stop set and re-enters the run set.
    #[must_use]
    pub fn stop_set(&self) -> BTreeMap<&'static str, u64> {
        let mut set = BTreeMap::new();
        for &instance in HOSTABLE_PROVIDERS {
            // SEAM-16 INV-EXT-13: an instance the journal says must not run is fenced; only its deciding record decides
            let stop = match self.decision(instance) {
                Decision::Current { seq, rec } => stops(rec).then_some(seq),
                Decision::NoneActive {
                    seq, all_removed, ..
                } => all_removed.then_some(seq),
                Decision::NoRecord => None,
            };
            if let Some(seq) = stop {
                set.insert(instance, seq);
            }
        }
        set
    }

    /// [`plugin_live_after`] over this journal's records, with no installation excepted: the helper's
    /// `WithdrawRelease` check (SEAM-19 ruling of 20 November 2026, amendment B).
    #[must_use]
    pub fn plugin_live_after(&self, artifact: &[u8; 32], after: u64) -> bool {
        plugin_live_after(
            self.records.iter().map(|(s, r)| (*s, r)),
            artifact,
            after,
            None,
        )
    }
}

/// Whether a live plugin installation of `artifact` stands in `records` (`(seq, record)` in journal order) whose latest
/// record's seq is above `after`, other than installation `except`. Live: the installation's latest record is a
/// plugin record that is neither `removed` nor `failed` (an `installed` one, its `InstallRelease` settled or pending).
///
/// Rule (SEAM-19 ruling of 20 November 2026, nv-stx3, (i) and amendment B), one rule for both sides: the agent asks,
/// with `after` 0 and the installation it removes excepted, whether the removal ends the last live installation of the
/// release (then it queues `WithdrawRelease`); the helper asks, with `after` the bound `removed` record's seq, whether
/// a later installation of the release superseded the withdrawal (then it writes nothing).
#[must_use]
pub fn plugin_live_after<'r>(
    records: impl IntoIterator<Item = (u64, &'r InstallationRecord)>,
    artifact: &[u8; 32],
    after: u64,
    except: Option<InstallationId>,
) -> bool {
    let mut latest: Vec<(u64, &InstallationRecord)> = Vec::new();
    for (seq, r) in records {
        latest.retain(|(_, l)| l.installation_id != r.installation_id);
        latest.push((seq, r));
    }
    latest.iter().any(|(seq, r)| {
        *seq > after
            && Some(r.installation_id) != except
            && r.instance.is_plugin()
            && r.artifact == *artifact
            && !matches!(
                r.state,
                InstallationState::Removed | InstallationState::Failed
            )
    })
}

/// What the journal says of one instance ([`Fold::deciding`]).
enum Decision<'f> {
    /// No `0x8032` record names the instance.
    NoRecord,
    /// Its current installation's latest record.
    Current {
        seq: u64,
        rec: &'f InstallationRecord,
    },
    /// No installation of it was ever active: its latest record, and whether every installation's latest is `removed`.
    NoneActive {
        seq: u64,
        rec: &'f InstallationRecord,
        all_removed: bool,
    },
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )] // test module; SEAM-01 §3.11
    use super::*;
    use nv_stx_types::id::InstallationId;

    fn rec(instance: &str, state: InstallationState) -> InstallationRecord {
        InstallationRecord {
            installation_id: InstallationId::from_bytes([7; 16]).unwrap(),
            instance: irec::Instance::Hosted(instance.parse().unwrap()),
            artifact: [0x5e; 32],
            generation: 1,
            state,
            dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
            floor: (state == InstallationState::Revoked).then_some(1),
            desired: DesiredState::Enabled,
            removal: None,
            reason: None,
        }
    }

    /// Installation `id` (its ID bytes) of `instance` at `generation`, in `state`.
    fn inst(
        id: u8,
        instance: &str,
        generation: u64,
        state: InstallationState,
    ) -> InstallationRecord {
        InstallationRecord {
            installation_id: InstallationId::from_bytes([id; 16]).unwrap(),
            generation,
            ..rec(instance, state)
        }
    }

    /// `r` with its desired state disabled (a version-2 record).
    fn disabled(r: InstallationRecord) -> InstallationRecord {
        InstallationRecord {
            desired: DesiredState::Disabled,
            ..r
        }
    }

    /// The removal record (version 3) of `r`, removed from `r`'s state.
    fn removed_from(r: &InstallationRecord) -> InstallationRecord {
        InstallationRecord {
            state: InstallationState::Removed,
            dep_code: None,
            floor: r.floor,
            desired: DesiredState::Enabled,
            removal: Some(irec::Removal {
                by: nv_stx_types::id::PrincipalId::from_bytes([7; 16]).unwrap(),
                key: "ik_install_remove_01".to_owned(),
                teardown: irec::Teardown::Cancel,
                prior: r.state,
            }),
            ..r.clone()
        }
    }

    /// Frames of `recs`, each at its own payload version (1, 2 for a desired-state record, 3 for a removal).
    fn versioned(recs: &[(u64, InstallationRecord)]) -> Vec<(u64, u16, u16, Vec<u8>)> {
        recs.iter()
            .map(|(s, r)| {
                (
                    *s,
                    irec::RECORD_TYPE,
                    r.payload_version(),
                    irec::encode(r).unwrap(),
                )
            })
            .collect()
    }

    /// `(seq, record_type, payload_version, payload)` frames: the records through the one encoder, plus a frame of
    /// another type at seq 1.
    fn frames(recs: &[(u64, InstallationRecord)]) -> Vec<(u64, u16, u16, Vec<u8>)> {
        let mut v = vec![(1, 0x8050, 1, b"other".to_vec())];
        v.extend(recs.iter().map(|(s, r)| {
            (
                *s,
                irec::RECORD_TYPE,
                irec::PAYLOAD_VERSION,
                irec::encode(r).unwrap(),
            )
        }));
        v
    }

    fn folded(v: &[(u64, u16, u16, Vec<u8>)]) -> Result<Fold, FoldError> {
        fold(v.iter().map(|(s, t, p, b)| (*s, *t, *p, b.as_slice())))
    }

    fn hosted(list: &[&str]) -> Providers {
        Providers {
            hosted: list.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Plan decision 1. The journal wins: an active record runs; a later failed, removed, revoked or activating
    /// record stops it, even with node.toml hosting the instance. No record ever falls back to node.toml.
    #[test]
    fn the_run_set_takes_the_journal_over_node_toml() {
        let both = hosted(&["cp-023", "cp-020"]);
        // no record at all: node.toml decides, for each instance
        let f = folded(&frames(&[])).unwrap();
        assert_eq!(
            f.run_set(&both),
            BTreeMap::from([
                ("cp-020", RunSource::NodeToml),
                ("cp-023", RunSource::NodeToml)
            ])
        );
        assert!(f.run_set(&hosted(&[])).is_empty());
        // an active record runs without node.toml naming it
        let f = folded(&frames(&[
            (3, rec("cp-023", InstallationState::Activating)),
            (4, rec("cp-023", InstallationState::Active)),
        ]))
        .unwrap();
        assert_eq!(
            f.run_set(&hosted(&[])),
            BTreeMap::from([("cp-023", RunSource::Journal { seq: 4 })])
        );
        // cp-020 has no record: node.toml still decides for it alone
        assert_eq!(
            f.run_set(&both),
            BTreeMap::from([
                ("cp-020", RunSource::NodeToml),
                ("cp-023", RunSource::Journal { seq: 4 })
            ])
        );
        // DENY: any later record that is not active overrides node.toml, which hosts cp-023 here
        for later in [
            InstallationState::Activating,
            InstallationState::Failed,
            InstallationState::Removed,
            InstallationState::Revoked,
        ] {
            let f = folded(&frames(&[
                (4, rec("cp-023", InstallationState::Active)),
                (9, rec("cp-023", later)),
            ]))
            .unwrap();
            assert_eq!(
                f.run_set(&both),
                BTreeMap::from([("cp-020", RunSource::NodeToml)]),
                "{later:?}"
            );
            assert_eq!(f.latest("cp-023").map(|(s, _)| s), Some(9));
        }
    }

    /// S2.2 task 5d-b, the stop set. ALLOW: a latest `failed`, `removed` or `revoked` record is stopped at its own
    /// seq, node.toml hosting the instance or not. DENY: an instance with no record (node.toml's fallback), a latest
    /// `active` record and a latest `activating` record are never in it.
    #[test]
    fn s22_5db_the_stop_set_is_the_latest_record_that_does_not_run() {
        let both = hosted(&["cp-023", "cp-020"]);
        assert!(folded(&frames(&[])).unwrap().stop_set().is_empty());
        for (later, stopped) in [
            (InstallationState::Failed, true),
            (InstallationState::Removed, true),
            (InstallationState::Revoked, true),
            (InstallationState::Activating, false),
            (InstallationState::Active, false),
        ] {
            let f = folded(&frames(&[
                (4, rec("cp-023", InstallationState::Active)),
                (9, rec("cp-023", later)),
            ]))
            .unwrap();
            let want = if stopped {
                BTreeMap::from([("cp-023", 9)])
            } else {
                BTreeMap::new()
            };
            assert_eq!(f.stop_set(), want, "{later:?}");
            // node.toml hosts cp-020, which has no record: never stopped, still run
            assert_eq!(
                f.run_set(&both).get("cp-020"),
                Some(&RunSource::NodeToml),
                "{later:?}"
            );
        }
        // a stopped instance is in no run set, and a later active record takes it out of the stop set
        let f = folded(&frames(&[
            (5, rec("cp-023", InstallationState::Revoked)),
            (7, rec("cp-023", InstallationState::Active)),
        ]))
        .unwrap();
        assert!(f.stop_set().is_empty());
    }

    /// A1. DENY: one undecodable `0x8032` frame refuses the whole journal, so no run set exists (never the node.toml
    /// fallback); the refusal names its seq. PRESERVE: the same journal without it folds.
    #[test]
    fn an_undecodable_0x8032_frame_refuses_the_fold() {
        let good = frames(&[(4, rec("cp-023", InstallationState::Active))]);
        assert!(folded(&good).is_ok());
        let mut bad = good.clone();
        bad.push((5, irec::RECORD_TYPE, irec::PAYLOAD_VERSION, vec![0xff]));
        assert_eq!(folded(&bad).unwrap_err().seq, 5);
        // a version-2 frame that is not a desired-disabled record (no key 8) is refused too, never read as enabled
        let mut v2 = good.clone();
        v2.push((
            6,
            irec::RECORD_TYPE,
            2,
            irec::encode(&rec("cp-023", InstallationState::Active)).unwrap(),
        ));
        assert_eq!(folded(&v2).unwrap_err().seq, 6);
    }

    /// `payload` (a `0x8032` map) with key 2 set to the tstr `name`, re-encoded through the generic codec.
    fn renamed(payload: &[u8], name: &str) -> Vec<u8> {
        let nv_stx_dcbor::DValue::Map(mut m) =
            nv_stx_dcbor::decode(payload, nv_stx_dcbor::MAX_CAP).unwrap()
        else {
            panic!("not a map")
        };
        for (k, v) in &mut m {
            if *k == nv_stx_dcbor::DValue::Uint(2) {
                *v = nv_stx_dcbor::DValue::Text(name.to_owned());
            }
        }
        nv_stx_dcbor::encode(&nv_stx_dcbor::DValue::Map(m)).unwrap()
    }

    /// Field row 43r3 (SEAM-19 INV-DEP-62). ALLOW: a well-formed record naming a provider this build does not host
    /// (`cp-099`, a newer core's) is skipped, and the other records fold, run and decide as before. DENY: it is in no
    /// run set, stop set or `at`; and an unknown-instance record with any other defect (a 31-byte artifact) still
    /// refuses the whole journal at its seq.
    #[test]
    fn s19_an_unknown_instance_record_is_skipped_and_a_malformed_one_still_refuses() {
        let without = frames(&[
            (4, rec("cp-023", InstallationState::Active)),
            (5, inst(8, "cp-020", 1, InstallationState::Active)),
            (6, inst(8, "cp-020", 1, InstallationState::Revoked)),
        ]);
        let unknown = renamed(
            &irec::encode(&rec("cp-020", InstallationState::Active)).unwrap(),
            "cp-099",
        );
        let mut v = without.clone();
        v.push((7, irec::RECORD_TYPE, irec::PAYLOAD_VERSION, unknown.clone()));
        let f = folded(&v).unwrap();
        assert_eq!(f, folded(&without).unwrap(), "as if the frame were absent");
        assert_eq!(f.at(7), None, "never decoded as a record");
        assert_eq!(f.at(4).map(|r| r.instance.as_str()), Some("cp-023"));
        assert_eq!(f.latest("cp-020").map(|(s, _)| s), Some(6));
        assert_eq!(
            f.run_set(&hosted(&[])),
            BTreeMap::from([("cp-023", RunSource::Journal { seq: 4 })])
        );
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-020", 6)]));
        // DENY: the same unknown name with a 31-byte artifact is the old refusal, at its seq
        let nv_stx_dcbor::DValue::Map(mut m) =
            nv_stx_dcbor::decode(&unknown, nv_stx_dcbor::MAX_CAP).unwrap()
        else {
            panic!("not a map")
        };
        for (k, val) in &mut m {
            if *k == nv_stx_dcbor::DValue::Uint(3) {
                *val = nv_stx_dcbor::DValue::Bytes(vec![0x5e; 31]);
            }
        }
        let bad = nv_stx_dcbor::encode(&nv_stx_dcbor::DValue::Map(m)).unwrap();
        let mut v_bad = v.clone();
        v_bad.push((8, irec::RECORD_TYPE, irec::PAYLOAD_VERSION, bad));
        let e = folded(&v_bad).unwrap_err();
        assert_eq!(
            (e.seq, e.error),
            (8, irec::RecordError::Rule("artifact is not a 32-byte bstr"))
        );
    }

    #[test]
    fn at_and_latest_name_only_0x8032_records() {
        let f = folded(&frames(&[
            (3, rec("cp-023", InstallationState::Activating)),
            (4, rec("cp-020", InstallationState::Active)),
            (5, rec("cp-023", InstallationState::Active)),
        ]))
        .unwrap();
        assert_eq!(f.at(1), None, "seq 1 is another record type");
        assert_eq!(f.at(2), None);
        assert_eq!(f.at(4).map(|r| r.instance.as_str()), Some("cp-020"));
        assert_eq!(f.latest("cp-023").map(|(s, _)| s), Some(5));
        assert_eq!(f.latest("cp-020").map(|(s, _)| s), Some(4));
        assert_eq!(f.latest("cp-005"), None);
    }

    #[test]
    fn only_an_active_record_runs() {
        for s in InstallationState::ALL {
            assert_eq!(
                runs(&rec("cp-023", s)),
                s == InstallationState::Active,
                "{s:?}"
            );
            // DENY: desired disabled never runs, whatever the state
            assert!(!runs(&disabled(rec("cp-023", s))), "{s:?}");
        }
    }

    /// S2.2 task 5d-b, two installations on one instance (nv-stx4's 5d-a pilot review HIGH 1+2, the same trap): the
    /// older installation A (generation 1) is replaced by B (generation 2), then A is disabled and removed, so A's
    /// records are the instance's newest. ALLOW: B is the deciding record throughout, so CP-023 stays in the run set at
    /// B's active seq. DENY: none of A's records puts CP-023 in the stop set. Mirror: B revoked is in the stop set at
    /// B's revoked seq, and stays there (bound to it) after a later record of A.
    #[test]
    fn s22_5db_a_replaced_installations_records_never_stop_the_current_one() {
        use InstallationState::{Active, Revoked};
        let none = hosted(&[]);
        let a = inst(0xa1, "cp-023", 1, Active);
        let b = inst(0xb2, "cp-023", 2, Active);
        let runs_b = BTreeMap::from([("cp-023", RunSource::Journal { seq: 5 })]);
        let mut recs = vec![(3, a.clone()), (5, b.clone())];
        // A, replaced, then disabled: the instance's newest record, never its deciding one
        recs.push((7, disabled(a.clone())));
        let f = folded(&versioned(&recs)).unwrap();
        assert_eq!(f.latest("cp-023").map(|(s, _)| s), Some(7));
        assert_eq!(f.deciding("cp-023").map(|(s, _)| s), Some(5));
        assert_eq!(f.run_set(&none), runs_b);
        assert!(f.stop_set().is_empty());
        // A removed (from its desired-disabled active state): still B decides
        recs.push((9, removed_from(&disabled(a.clone()))));
        let f = folded(&versioned(&recs)).unwrap();
        assert_eq!(f.latest("cp-023").map(|(s, _)| s), Some(9));
        assert_eq!(f.run_set(&none), runs_b);
        assert!(f.stop_set().is_empty());
        // removed straight from active, with no disable first: the same
        let f = folded(&versioned(&[
            (3, a.clone()),
            (5, b.clone()),
            (9, removed_from(&a)),
        ]))
        .unwrap();
        assert_eq!(f.run_set(&none), runs_b);
        assert!(f.stop_set().is_empty());
        // mirror: the current installation B revoked, a Stop bound to B's revoked record
        let b_revoked = InstallationRecord {
            floor: Some(2),
            ..inst(0xb2, "cp-023", 2, Revoked)
        };
        recs.push((11, b_revoked.clone()));
        let f = folded(&versioned(&recs)).unwrap();
        assert!(f.run_set(&none).is_empty());
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-023", 11)]));
        // A replaced and disabled, B revoked, then A removed: A's removal is the newest record, yet the binding stays
        // on B's revoked record and the instance is not revived
        let mut later = recs[..3].to_vec();
        later.push((11, b_revoked));
        later.push((13, removed_from(&disabled(a))));
        let f = folded(&versioned(&later)).unwrap();
        assert_eq!(f.latest("cp-023").map(|(s, _)| s), Some(13));
        assert_eq!(f.deciding("cp-023").map(|(s, _)| s), Some(11));
        assert!(f.run_set(&none).is_empty());
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-023", 11)]));
    }

    /// S2.2 task 5d-b, an instance none of whose installations was ever active. DENY: a failed first install, or a
    /// failed one beside a removed one, is not stopped (no Start was ever issued for it) and does not run. ALLOW: once
    /// every installation is removed, the instance is stopped at its latest record. A later activation makes the new
    /// installation current: it runs and leaves the stop set.
    #[test]
    fn s22_5db_with_no_current_installation_only_all_removed_is_stopped() {
        use InstallationState::{Activating, Active, Failed};
        let none = hosted(&[]);
        let x = inst(0xc3, "cp-023", 1, Failed);
        let y = inst(0xd4, "cp-023", 1, Failed);
        let f = folded(&versioned(&[
            (3, inst(0xc3, "cp-023", 1, Activating)),
            (4, x.clone()),
        ]))
        .unwrap();
        assert_eq!(f.deciding("cp-023").map(|(s, _)| s), Some(4));
        assert!(f.run_set(&hosted(&["cp-023"])).is_empty());
        assert!(f.stop_set().is_empty());
        let mut recs = vec![(4, x.clone()), (6, y.clone()), (8, removed_from(&x))];
        let f = folded(&versioned(&recs)).unwrap();
        assert!(f.stop_set().is_empty(), "y is failed, not removed");
        recs.push((10, removed_from(&y)));
        let f = folded(&versioned(&recs)).unwrap();
        assert!(f.run_set(&hosted(&["cp-023"])).is_empty());
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-023", 10)]));
        recs.push((12, inst(0xe5, "cp-023", 2, Active)));
        let f = folded(&versioned(&recs)).unwrap();
        assert_eq!(
            f.run_set(&none),
            BTreeMap::from([("cp-023", RunSource::Journal { seq: 12 })])
        );
        assert!(f.stop_set().is_empty());
    }

    /// S2.2 task 5d-b, the XO ruling (disabled stops). ALLOW: the current installation disabled (seq 6) is in the stop
    /// set bound to the disable record and out of the run set; re-enabled (seq 8) it is back in the run set at the
    /// enable record and out of the stop set. `stops` per record: every state that does not run stops, `activating`
    /// excepted, desired disabled included. DENY: a disabled `activating` record never stops.
    #[test]
    fn s22_5db_a_disabled_current_installation_stops_and_an_enable_runs_it_again() {
        use InstallationState::{Activating, Active};
        let none = hosted(&[]);
        let a = inst(0xa1, "cp-023", 1, Active);
        let mut recs = vec![(4, a.clone()), (6, disabled(a.clone()))];
        let f = folded(&versioned(&recs)).unwrap();
        assert!(f.run_set(&none).is_empty());
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-023", 6)]));
        recs.push((8, a));
        let f = folded(&versioned(&recs)).unwrap();
        assert_eq!(
            f.run_set(&none),
            BTreeMap::from([("cp-023", RunSource::Journal { seq: 8 })])
        );
        assert!(f.stop_set().is_empty());
        for s in InstallationState::ALL {
            let r = rec("cp-023", s);
            assert_eq!(stops(&r), s != Active && s != Activating, "{s:?}");
        }
        assert!(stops(&disabled(rec("cp-023", Active))));
        assert!(!stops(&disabled(rec("cp-023", Activating))));
    }

    /// The deciding record (module doc). A desired-disabled current installation is in the stop set, not the run set
    /// (XO ruling: disabled stops). The run set and the stop set never share an instance, over every pair of states for
    /// two installations of one instance; and with a current installation whose latest record is not `activating`,
    /// the instance is in exactly one of them.
    #[test]
    fn s22_5db_the_run_set_and_the_stop_set_never_disagree() {
        let f = folded(&versioned(&[
            (4, inst(0xa1, "cp-023", 1, InstallationState::Active)),
            (
                6,
                disabled(inst(0xa1, "cp-023", 1, InstallationState::Active)),
            ),
        ]))
        .unwrap();
        assert_eq!(f.deciding("cp-023").map(|(s, _)| s), Some(6));
        assert!(f.run_set(&hosted(&["cp-023"])).is_empty());
        assert_eq!(f.stop_set(), BTreeMap::from([("cp-023", 6)]));
        let shapes = |id: u8, generation: u64| {
            // every state a provider record encodes: installed is a plugin's only (PluginState)
            let mut v: Vec<InstallationRecord> = InstallationState::ALL
                .iter()
                .filter(|s| **s != InstallationState::Installed)
                .map(|s| inst(id, "cp-023", generation, *s))
                .collect();
            v.push(disabled(inst(
                id,
                "cp-023",
                generation,
                InstallationState::Active,
            )));
            v
        };
        for first in shapes(0xa1, 1) {
            for second in shapes(0xb2, 2) {
                for order in [[&first, &second], [&second, &first]] {
                    let f = folded(&versioned(&[(4, order[0].clone()), (6, order[1].clone())]))
                        .unwrap();
                    let run = f.run_set(&hosted(&["cp-023"]));
                    let stop = f.stop_set();
                    assert!(
                        !(run.contains_key("cp-023") && stop.contains_key("cp-023")),
                        "{order:?}"
                    );
                    // a member of either set binds to the deciding record
                    let deciding = f.deciding("cp-023").map(|(s, _)| s);
                    if let Some(RunSource::Journal { seq }) = run.get("cp-023") {
                        assert_eq!(Some(*seq), deciding, "{order:?}");
                    }
                    if let Some(seq) = stop.get("cp-023") {
                        assert_eq!(Some(*seq), deciding, "{order:?}");
                    }
                    // a current installation decides: it runs or it stops, unless its record is activating
                    let current = current_installation([order[0], order[1]], "cp-023");
                    if let (Some(_), Some((_, rec))) = (current, f.deciding("cp-023"))
                        && rec.state != InstallationState::Activating
                    {
                        assert!(
                            run.contains_key("cp-023") != stop.contains_key("cp-023"),
                            "{order:?}"
                        );
                    }
                }
            }
        }
    }

    /// Plan decision 2. ALLOW: `nv-stx-provider@<hostable>.socket`. DENY: the template itself, a `root` or unknown
    /// instance, a `.service`, another template, a non-template unit, the charset broken.
    #[test]
    fn only_a_hostable_provider_socket_names_an_instance() {
        for i in HOSTABLE_PROVIDERS {
            let unit = format!("nv-stx-provider@{i}.socket");
            let got = provider_socket_instance(&unit).unwrap();
            assert_eq!(got.as_str(), *i);
            assert_eq!(provider_socket(got), unit);
        }
        for unit in [
            "nv-stx-provider@.socket",
            "nv-stx-provider@root.socket",
            "nv-stx-provider@cp-099.socket",
            "nv-stx-provider@cp-023.service",
            "nv-stx-provider-mgmt@cp-020.socket",
            "nv-stx-agent.service",
            "nv-stx-helper.service",
            "nv-stx-provider@CP-023.socket",
            "nv-stx-provider@-cp-023.socket",
            "nv-stx-provider@cp-023 .socket",
            "nv-stx-provider@cp-023@x.socket",
            "nv-stx-provider@../cp-023.socket",
            "nv-stx-provider@cp-023.socket.socket",
        ] {
            assert_eq!(provider_socket_instance(unit), None, "{unit}");
        }
        // a plugin record's key 2 is never a provider socket's instance
        assert_eq!(
            provider_socket_instance(&format!("nv-stx-provider@{}.socket", irec::PLUGIN_INSTANCE)),
            None
        );
    }

    /// A plugin installation's record (S2.7 3e B1; nv-stx3's ruling: key 2 `"plugin"`, versions 3, 4 and 5).
    fn plugin_rec(state: InstallationState) -> InstallationRecord {
        InstallationRecord {
            installation_id: InstallationId::from_bytes([0x9a; 16]).unwrap(),
            instance: irec::Instance::Plugin,
            reason: (state == InstallationState::Revoked).then(|| "leaked".to_owned()),
            ..rec("cp-023", state)
        }
    }

    /// S2.7 3e B1. DENY: a plugin record never decides for a provider instance, whatever its state or version: a
    /// journal holding only plugin records (installed, failed, revoked, removed) folds (A1 does not refuse it), and the
    /// run set, the stop set and every instance's deciding record are what they are without them (node.toml's fallback
    /// included), and no instance named `"plugin"` exists. PRESERVE: beside a provider's active record, the provider
    /// still runs from its own record.
    #[test]
    fn a_plugin_record_never_decides_for_a_provider() {
        let installed = plugin_rec(InstallationState::Installed);
        let plugins = [
            (2, installed.clone()),
            (3, plugin_rec(InstallationState::Failed)),
            (4, plugin_rec(InstallationState::Revoked)),
            // the version-3 removal of the installed plugin (key 24 = 6)
            (5, removed_from(&installed)),
        ];
        let v = versioned(&plugins);
        assert_eq!(
            v.iter().map(|(_, _, p, _)| *p).collect::<Vec<_>>(),
            [5, 5, 4, 3]
        );
        let f = folded(&v).unwrap();
        let none = hosted(&[]);
        assert!(f.run_set(&none).is_empty());
        assert!(f.stop_set().is_empty());
        for i in HOSTABLE_PROVIDERS {
            assert_eq!(f.deciding(i).map(|(s, _)| s), None, "{i}");
            assert_eq!(f.latest(i).map(|(s, _)| s), None, "{i}");
        }
        assert_eq!(f.deciding(irec::PLUGIN_INSTANCE).map(|(s, _)| s), None);
        assert_eq!(
            current_installation(plugins.iter().map(|(_, r)| r), irec::PLUGIN_INSTANCE),
            None
        );
        // node.toml still decides for an instance no provider record names
        assert_eq!(
            f.run_set(&hosted(&["cp-020"])).get("cp-020"),
            Some(&RunSource::NodeToml)
        );
        assert!(plugins.iter().all(|(_, r)| !runs(r)));
        // PRESERVE: a provider's own active record runs beside them
        let mut mixed = plugins.to_vec();
        mixed.push((9, rec("cp-023", InstallationState::Active)));
        let f = folded(&versioned(&mixed)).unwrap();
        assert_eq!(
            f.run_set(&none).get("cp-023"),
            Some(&RunSource::Journal { seq: 9 })
        );
        assert_eq!(f.deciding("cp-023").map(|(s, _)| s), Some(9));
    }

    /// The SEAM-17 owner's view-only ruling (16 November 2026): [`selection`] reads [`current_installation`]. A (gen 1)
    /// is replaced by B (gen 2) from the same release: B is current (disabled too), A is superseded by B, whatever A's
    /// own later records are. Once B is removed or revoked, B is still the selection and A is unselected with no active
    /// successor. A failed installation C that was never active is never current. No record of the instance at all
    /// (or only another instance's) is unselected with nothing selected.
    #[test]
    fn selection_reads_the_run_sets_current_installation() {
        use InstallationState::{Active, Failed, Revoked};
        let a = inst(0xa1, "cp-023", 1, Active);
        let b = inst(0xb2, "cp-023", 2, Active);
        let c = inst(0xc3, "cp-023", 3, Failed);
        let other = inst(0xd4, "cp-020", 9, Active);
        let (ida, idb, idc) = (a.installation_id, b.installation_id, c.installation_id);
        let recs = [a.clone(), other.clone(), b.clone(), disabled(a), c];
        assert_eq!(selection(&recs, "cp-023", idb), Selection::Current);
        assert_eq!(
            selection(&recs, "cp-023", ida),
            Selection::SupersededBy(idb)
        );
        assert_eq!(
            selection(&recs, "cp-023", idc),
            Selection::SupersededBy(idb)
        );
        // the selection, not the desired state: B disabled is still current
        let mut off = recs.to_vec();
        off.push(disabled(b.clone()));
        assert_eq!(selection(&off, "cp-023", idb), Selection::Current);
        assert_eq!(selection(&off, "cp-023", ida), Selection::SupersededBy(idb));
        // B removed or revoked: still the selection; A has no active successor
        for gone in [
            removed_from(&b),
            InstallationRecord {
                floor: Some(2),
                ..inst(0xb2, "cp-023", 2, Revoked)
            },
        ] {
            let mut after = recs.to_vec();
            after.push(gone);
            assert_eq!(selection(&after, "cp-023", idb), Selection::Current);
            assert_eq!(
                selection(&after, "cp-023", ida),
                Selection::Unselected(Some(idb))
            );
        }
        // never active: nothing selected
        let failed = [inst(0xc3, "cp-023", 1, Failed), other.clone()];
        assert_eq!(
            selection(&failed, "cp-023", idc),
            Selection::Unselected(None)
        );
        assert_eq!(
            selection([&other], "cp-023", ida),
            Selection::Unselected(None)
        );
        assert_eq!(
            selection(&recs, "cp-020", other.installation_id),
            Selection::Current
        );
    }
}
