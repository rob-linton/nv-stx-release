//! The provider run rule (S2.2 task 5d-b-1; plan "installation-driven provider control" decisions 1 and 2 with the
//! SEAM-19 co-owners' amendments A1 and A2 of 10 November 2026): which provider instances run, read from the host
//! journal's `0x8032 InstallationRecord`s, and the provider socket unit's name. The one implementation, shared by
//! `nv-stx-helper`'s `UnitControl` (which reads the journal itself, never trusting the agent's word) and the agent's
//! run set.
//!
//! - **An instance runs** iff its latest `0x8032` record is `active` with its desired state enabled ([`runs`]).
//! - **The journal wins.** Any `0x8032` record for an instance decides for it, `removed`, `failed` and `revoked`
//!   included (not running). Only an instance with no record ever falls back to node.toml's interim
//!   `[providers] hosted` ([`Fold::run_set`]), so a bed or development card without installations runs as before.
//! - **Fail closed (A1).** [`fold`] refuses the whole journal on the first `0x8032` frame that does not decode: an
//!   unreadable journal is never "no record, so node.toml". The caller starts nothing new on that refusal.
//! - **The unit** is `nv-stx-provider@<instance>.socket`, `<instance>` an entry of the closed `HOSTABLE_PROVIDERS`
//!   list ([`provider_socket_instance`]); an instance token is never part of a provider unit.

use std::collections::BTreeMap;

use crate::bootstrap::{HOSTABLE_PROVIDERS, Providers};
use crate::helper::HostedInstance;
use crate::installation_record::{self as irec, InstallationRecord, InstallationState};

/// The provider socket template's name before the instance: `nv-stx-provider@<instance>.socket`.
pub const PROVIDER_SOCKET_PREFIX: &str = "nv-stx-provider@";
/// The provider socket unit's suffix.
pub const PROVIDER_SOCKET_SUFFIX: &str = ".socket";

/// Whether `rec` lets its instance run: `active`, with the desired state enabled.
///
/// Every record this build decodes is `payload_version` 1, and a version-1 record's desired state is enabled (the
/// desired state `disabled` is version 2 only, S2.2 task 5b, which this build refuses as an unknown payload version,
/// so a disabled installation fails closed here). The destructuring is exhaustive on purpose: a new record field,
/// such as 5b's `desired`, does not compile here until this rule names it.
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
    } = rec;
    *state == InstallationState::Active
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
    /// Its latest `0x8032` record, at this seq, is active and enabled.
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
/// of other types are skipped).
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
        let rec =
            irec::decode(payload, payload_version).map_err(|error| FoldError { seq, error })?;
        records.push((seq, rec));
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
            .find(|(_, r)| r.instance.as_str() == instance)
            .map(|(s, r)| (*s, r))
    }

    /// The instances that run, each with why (module doc): the journal decides for every instance it has a record of;
    /// node.toml's `hosted` only for an instance with none.
    #[must_use]
    pub fn run_set(&self, hosted: &Providers) -> BTreeMap<&'static str, RunSource> {
        let mut set = BTreeMap::new();
        for &instance in HOSTABLE_PROVIDERS {
            match self.latest(instance) {
                // SEAM-19 INV-DEP-07: any record overrides node.toml; only an active, enabled one runs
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
    /// with the seq of its latest `0x8032` record, the Stop's `journal_seq`: an instance whose latest record does not
    /// run and is `failed`, `removed` or `revoked` (a desired-disabled `active` record, 5b, joins once it decodes). The
    /// helper allows that Stop on its own reading (A2: Stop needs only that the latest record does not run).
    ///
    /// Never in it: an instance with no record (node.toml's fallback decides for it, and this path never stops what
    /// node.toml hosts), and one whose latest record is `activating` (the installation worker owns it until its
    /// outcome is journalled, and its helper requests are serialized with that worker's).
    #[must_use]
    pub fn stop_set(&self) -> BTreeMap<&'static str, u64> {
        let mut set = BTreeMap::new();
        for &instance in HOSTABLE_PROVIDERS {
            // SEAM-16 INV-EXT-13: an instance the journal says must not run is fenced; only a record decides
            if let Some((seq, rec)) = self.latest(instance)
                && !runs(rec)
                && rec.state != InstallationState::Activating
            {
                set.insert(instance, seq);
            }
        }
        set
    }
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
            instance: instance.parse().unwrap(),
            artifact: [0x5e; 32],
            generation: 1,
            state,
            dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
            floor: (state == InstallationState::Revoked).then_some(1),
        }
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
        // a newer payload version (5b's desired-disabled v2) is refused too, never read as enabled
        let mut v2 = good.clone();
        v2.push((
            6,
            irec::RECORD_TYPE,
            2,
            irec::encode(&rec("cp-023", InstallationState::Active)).unwrap(),
        ));
        assert_eq!(folded(&v2).unwrap_err().seq, 6);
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
            "nv-stx-provider@cp-005.socket",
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
    }
}
