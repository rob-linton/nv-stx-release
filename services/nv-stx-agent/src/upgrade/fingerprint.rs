//! The `0x0044 CoreUpgradeFromFingerprint` record (the XO's ruling on #3905's MAJOR, option 2; codec
//! `nv_stx_config::upgrade_from_fingerprint`, NON-critical): how a failed first upgrade from a `dpkg`-installed core
//! settles.
//!
//! A core installed by `dpkg -i` was never staged, so no kept manifest maps the running executable and L is
//! `Loaded::Unknown`; its upgrades start from the all-zero bootstrap `from_digest`. If such an upgrade fails after the
//! boundary and the old core runs again, R8 (c) "L == from" can never match by digest.
//!
//! - **Write** ([`start_frame`]): a start whose `from_digest` is the bootstrap zero journals one `0x0044` record, in
//!   the same batch as its `started` `0x8041` record, naming the upgrade and this process's executable SHA-256 (hashed
//!   at agent start, before the boundary). A start from a real digest writes none.
//! - **Read** ([`matches`]): R8 (c) takes "L == from" for a record whose `from_digest` is zero, L unknown, and this
//!   process's executable SHA-256 equal to the one recorded for the upgrade. The record then settles
//!   `reverted_uncommitted` with no loaded digest: the executable hash never fills an artifact-digest field. No
//!   fingerprint, two different ones, or a different executable: no match, and #3905's behaviour stands (the record
//!   stays unsettled, the alert fires, plans stay refused).
//! - **Compaction** ([`FromFingerprintFold`]): a `0x0044` group is kept whole while its upgrade is unsettled and dropped
//!   whole once its latest `0x8041` record is settled (`StateCode::is_settled`).

use std::collections::BTreeSet;

use nv_stx_config::upgrade_from_fingerprint::{self as fp, CoreUpgradeFromFingerprint};
use nv_stx_config::upgrade_record::{self as rec, CoreUpgradeRecord};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::upgrade::Loaded;
use nv_stx_types::id::OperationId;

use super::start::BOOTSTRAP_FROM_DIGEST;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};

/// The `0x0044` frame a start of `upgrade_id` from `from_digest` adds to its `started` batch: one only when `from_digest`
/// is the bootstrap zero and the executable was hashed (`exe`); `None` otherwise (logged when the hash is missing).
///
/// # Errors
/// The codec's refusal (an all-zero `exe`, which a SHA-256 never is).
pub(crate) fn start_frame(
    upgrade_id: OperationId,
    from_digest: &[u8; 32],
    exe: Option<[u8; 32]>,
) -> Result<Option<(u16, u16, Vec<u8>)>, fp::RecordError> {
    if *from_digest != BOOTSTRAP_FROM_DIGEST {
        return Ok(None);
    }
    let Some(from_exe_sha256) = exe else {
        tracing::warn!(
            f.upgrade_id = %upgrade_id.to_text(),
            "core upgrade: a start from the bootstrap core has no executable hash; no from fingerprint is journalled, so a \
             failed upgrade cannot settle by it"
        );
        return Ok(None);
    };
    let payload = fp::encode(&CoreUpgradeFromFingerprint {
        upgrade_id,
        from_exe_sha256,
    })?;
    Ok(Some((fp::RECORD_TYPE, fp::PAYLOAD_VERSION, payload)))
}

/// The from fingerprint journalled for upgrade `id`: `Some` only when the journal's decodable `0x0044` records name it
/// with exactly one value. A record that does not decode adds nothing (logged); two different values are none (logged).
pub(crate) fn recorded(frames: &[Frame], id: &OperationId) -> Option<[u8; 32]> {
    let mut found: Option<[u8; 32]> = None;
    for f in frames.iter().filter(|f| f.record_type == fp::RECORD_TYPE) {
        match fp::decode(&f.payload, f.payload_version) {
            Ok(r) if r.upgrade_id == *id => match found {
                Some(prev) if prev != r.from_exe_sha256 => {
                    tracing::warn!(
                        f.upgrade_id = %id.to_text(),
                        f.seq = f.seq,
                        "core upgrade: two different from fingerprints name one upgrade; it has none"
                    );
                    return None;
                }
                _ => found = Some(r.from_exe_sha256),
            },
            Ok(_) => {}
            Err(e) => tracing::warn!(
                f.seq = f.seq,
                error = %e,
                "core upgrade: a 0x0044 from fingerprint does not decode; it matches nothing"
            ),
        }
    }
    found
}

/// Whether R8 (c) takes "L == from" for `r` by its from fingerprint: `from_digest` is the bootstrap zero, L is
/// unknown, and this process's executable SHA-256 `exe` equals the one [`recorded`] for the upgrade.
pub(crate) fn matches(
    frames: &[Frame],
    r: &CoreUpgradeRecord,
    loaded: Loaded,
    exe: Option<[u8; 32]>,
) -> bool {
    if r.from_digest != BOOTSTRAP_FROM_DIGEST || loaded != Loaded::Unknown {
        return false;
    }
    let Some(exe) = exe else {
        return false;
    };
    let recorded = recorded(frames, &r.upgrade_id);
    if recorded.is_some_and(|v| v != exe) {
        tracing::warn!(
            f.upgrade_id = %r.upgrade_id.to_text(),
            "core upgrade: the running executable is not the one that started the upgrade; it does not settle by its \
             from fingerprint"
        );
    }
    recorded == Some(exe)
}

/// The `0x0044` fold owner (the XO's ruling on #3905's MAJOR, point 5), for every caller of `Store::compact`: frames are
/// keyed by the upgrade they name (a record that does not decode is kept verbatim); a group is dropped whole when its
/// upgrade's latest `0x8041` record is settled, and otherwise kept whole. A pure value: the settled upgrades are read
/// from the frames before the compaction ([`Self::of`]); settled is terminal, so a set read earlier only keeps more.
// Store::compact has no service caller yet (owed to the journal wiring, WP-D0-05 S4c-2d, with the other owners)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct FromFingerprintFold {
    settled: BTreeSet<[u8; 16]>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl FromFingerprintFold {
    /// The owner over `frames`' settled upgrades: those whose latest `0x8041` record `is_settled`. When any `0x8041`
    /// record does not decode no upgrade counts as settled, so nothing is dropped.
    pub(crate) fn of(frames: &[Frame]) -> Self {
        let mut latest: Vec<([u8; 16], bool)> = Vec::new();
        for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
            let Ok(r) = rec::decode(&f.payload, f.payload_version) else {
                return Self {
                    settled: BTreeSet::new(),
                };
            };
            let id = *r.upgrade_id.as_bytes();
            latest.retain(|(i, _)| *i != id);
            latest.push((id, r.state.is_settled()));
        }
        Self {
            settled: latest
                .into_iter()
                .filter_map(|(id, s)| s.then_some(id))
                .collect(),
        }
    }

    fn upgrade_of(f: &Frame) -> Option<[u8; 16]> {
        fp::decode(&f.payload, f.payload_version)
            .ok()
            .map(|r| *r.upgrade_id.as_bytes())
    }
}

impl FoldOwner for FromFingerprintFold {
    fn record_types(&self) -> &'static [u16] {
        &[fp::RECORD_TYPE]
    }

    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        Ok(Self::upgrade_of(f).map(|id| FoldKey(id.to_vec())))
    }

    fn may_drop(&self, _superseded: &Frame, _kept: &Frame) -> Result<bool, FoldError> {
        // reached only for a group drops_group keeps (an unsettled upgrade): every frame of it stays
        Ok(false)
    }

    fn drops_group(&self, group: &[&Frame]) -> Result<bool, FoldError> {
        let Some(id) = group.first().and_then(|f| Self::upgrade_of(f)) else {
            return Ok(false);
        };
        Ok(self.settled.contains(&id))
    }

    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        // every frame of an unsettled upgrade, and every frame naming none, is still there
        for f in full {
            let keep = Self::upgrade_of(f).is_none_or(|id| !self.settled.contains(&id));
            if keep && !folded.iter().any(|g| g.seq == f.seq) {
                return Err(FoldError::Refused(
                    "a 0x0044 record of an unsettled upgrade is not kept",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;
    use crate::journal::fold;
    use nv_stx_config::upgrade_record::{CheckResult, Drain, PlanCheckRecord, StateCode};

    fn id(n: u8) -> OperationId {
        OperationId::from_bytes([n; 16]).unwrap()
    }

    fn upgrade(seq: u64, n: u8, state: StateCode) -> Frame {
        let r = CoreUpgradeRecord {
            upgrade_id: id(n),
            to_digest: [9; 32],
            from_digest: BOOTSTRAP_FROM_DIGEST,
            expected_core_generation: 0,
            expected_config_generation: 0,
            expected_development_epoch: std::num::NonZeroU64::MIN,
            state,
            dep_code: None,
            drain: Drain::NotRequired,
            checks: std::array::from_fn(|_| PlanCheckRecord {
                result: CheckResult::Pass,
                detail: None,
            }),
            loaded_digest_after_restart: None,
        };
        Frame {
            flags: 0,
            seq,
            record_type: rec::RECORD_TYPE,
            payload_version: rec::PAYLOAD_VERSION,
            payload: rec::encode(&r).unwrap(),
        }
    }

    fn print(seq: u64, n: u8, exe: u8) -> Frame {
        let (record_type, payload_version, payload) =
            start_frame(id(n), &BOOTSTRAP_FROM_DIGEST, Some([exe; 32]))
                .unwrap()
                .unwrap();
        Frame {
            flags: 0,
            seq,
            record_type,
            payload_version,
            payload,
        }
    }

    /// The fold owner (XO ruling point 5). PRESERVE: upgrade 1 settled (reverted_uncommitted) loses its fingerprint
    /// whole; upgrade 2, unsettled (activation_uncertain), keeps both of its frames, and a fingerprint that does not
    /// decode is kept verbatim. DENY: the store's post-condition refuses a plan dropping upgrade 2's frame, the owner's
    /// check refuses a folded view without it, and an undecodable `0x8041` record makes no upgrade settled.
    #[test]
    fn the_fold_drops_only_a_settled_upgrades_fingerprints() {
        let mut bad = print(6, 3, 0xE3);
        bad.payload.push(0);
        let base = vec![
            upgrade(1, 1, StateCode::Started),
            print(2, 1, 0xE1),
            upgrade(3, 2, StateCode::Started),
            print(4, 2, 0xE2),
            print(5, 2, 0xE2),
            bad,
            upgrade(7, 1, StateCode::RevertedUncommitted),
            upgrade(8, 2, StateCode::ActivationUncertain),
        ];
        let owner = FromFingerprintFold::of(&base);
        let plan = fold::plan(&base, &[&owner]).unwrap();
        assert_eq!(
            plan.dropped,
            [(2, fp::RECORD_TYPE)].into_iter().collect(),
            "only the settled upgrade's fingerprint goes"
        );
        let unsettled: std::collections::BTreeSet<(u64, u16)> =
            [(2, fp::RECORD_TYPE), (5, fp::RECORD_TYPE)]
                .into_iter()
                .collect();
        assert!(fold::postcondition(&base, &[&owner], &unsettled).is_err());
        let full: Vec<&Frame> = base
            .iter()
            .filter(|f| f.record_type == fp::RECORD_TYPE)
            .collect();
        let without: Vec<&Frame> = full.iter().copied().filter(|f| f.seq != 4).collect();
        assert!(owner.check(&full, &without).is_err());
        // the fingerprint is read for upgrade 2 (two equal frames), not for the undecodable one
        assert_eq!(recorded(&base, &id(2)), Some([0xE2; 32]));
        assert_eq!(recorded(&base, &id(3)), None);
        // an undecodable 0x8041 record: nothing is settled, nothing dropped
        let mut damaged = base.clone();
        damaged[6].payload.push(0);
        let owner = FromFingerprintFold::of(&damaged);
        assert!(fold::plan(&damaged, &[&owner]).unwrap().dropped.is_empty());
    }

    /// [`matches`] and [`start_frame`]: only a bootstrap `from` with L unknown and an equal executable hash matches; two
    /// different recorded values match nothing; a real `from` writes no frame.
    #[test]
    fn a_fingerprint_matches_only_the_executable_that_started_a_bootstrap_upgrade() {
        let frames = vec![
            upgrade(1, 1, StateCode::ActivationUncertain),
            print(2, 1, 0xE1),
        ];
        let r = rec::decode(&frames[0].payload, frames[0].payload_version).unwrap();
        assert!(matches(&frames, &r, Loaded::Unknown, Some([0xE1; 32])));
        assert!(!matches(&frames, &r, Loaded::Unknown, Some([0xE2; 32])));
        assert!(!matches(&frames, &r, Loaded::Unknown, None));
        assert!(!matches(
            &frames,
            &r,
            Loaded::Known([0xE1; 32]),
            Some([0xE1; 32])
        ));
        let mut real = r.clone();
        real.from_digest = [7; 32];
        assert!(!matches(&frames, &real, Loaded::Unknown, Some([0xE1; 32])));
        let mut two = frames.clone();
        two.push(print(3, 1, 0xE2));
        assert!(!matches(&two, &r, Loaded::Unknown, Some([0xE1; 32])));
        assert_eq!(
            start_frame(id(1), &[7; 32], Some([0xE1; 32])).unwrap(),
            None
        );
        assert_eq!(
            start_frame(id(1), &BOOTSTRAP_FROM_DIGEST, None).unwrap(),
            None
        );
    }
}
