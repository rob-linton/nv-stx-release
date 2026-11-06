//! The kernel metering capture point (SEAM-25 §3.8; WP-D0-13 task 8).
//!
//! A publication transaction asks [`capture_put`] for the `LifecycleDelta` of the version it commits, passing only
//! values the transaction already holds (lengths, the bucket owner it read, the actor, the commit identity). The
//! capture performs no lookup, aggregation, pricing or call out (SEAM-25 §3.8). With metering disabled
//! (`metering_enabled = false`, the default until CP-023 is installed: SEAM-25 §3.22.4, the DEV-0 row) nothing is
//! captured and the caller reads nothing for it.
//!
//! Not here yet: writing the evidence as a `metering.evidence` outbox event in the same transaction (no outbox write
//! exists on `GuardedTxn`), and `effective_ms`/`time_quality` (trusted time, SEAM-06).

use nv_stx_types::id::{BucketId, CommitId, PrincipalId};

/// `metering_enabled` (SEAM-25 §3.22.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Metering {
    /// Nothing is captured (the default).
    #[default]
    Disabled,
    /// Each publication captures its lifecycle evidence.
    Enabled,
}

/// SEAM-25 §3.8's `LifecycleTransition` values this capture point produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum LifecycleTransition {
    /// A version published by PUT where no version of the key existed.
    VersionPublished = 1,
    /// A null-version overwrite in an unversioned bucket.
    NullVersionOverwrite = 2,
}

/// SEAM-25 §3.4 meter ordinal `storage.logical_retained`.
pub const STORAGE_LOGICAL_RETAINED: u32 = 0x0001;
/// SEAM-25 §3.4 meter ordinal `storage.versions`.
pub const STORAGE_VERSIONS: u32 = 0x0003;

/// One meter's level change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelDelta {
    /// The meter ordinal.
    pub meter_ordinal: u32,
    /// The change, in bytes or versions.
    pub delta: i64,
}

/// SEAM-25 §3.8 `LifecycleDelta`, without the trusted time fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleDelta {
    /// The bucket.
    pub bucket: BucketId,
    /// The bucket owner, as read in the publication transaction.
    pub owner_principal: Vec<u8>,
    /// The authenticated actor.
    pub actor_principal: PrincipalId,
    /// The transition.
    pub transition: LifecycleTransition,
    /// At most two entries; a zero change is left out.
    pub deltas: Vec<LevelDelta>,
    /// The publication's commit identity (audit cross-reference only).
    pub commit_ref: CommitId,
}

/// What a PUT's publication transaction holds about the version it commits.
#[derive(Clone, Copy, Debug)]
pub struct PutFacts<'a> {
    /// The bucket.
    pub bucket: BucketId,
    /// The bucket owner the transaction read.
    pub owner_principal: &'a [u8],
    /// The authenticated actor.
    pub actor: PrincipalId,
    /// The new version's logical length.
    pub logical_length: u64,
    /// The logical length of the null version it replaces: `None` when the key had no head, `Some(0)` for a delete
    /// marker.
    pub replaced_length: Option<u64>,
    /// The commit identity.
    pub commit_id: CommitId,
}

/// The capture point of one PUT publication: `None` when metering is disabled, else the version's lifecycle evidence.
/// `None` also for a length beyond `i64` (no S3 object comes near it), so the delta is never wrapped.
pub fn capture_put(metering: Metering, f: &PutFacts<'_>) -> Option<LifecycleDelta> {
    if metering == Metering::Disabled {
        return None;
    }
    let new = i64::try_from(f.logical_length).ok()?;
    let (transition, deltas) = match f.replaced_length {
        None => (
            LifecycleTransition::VersionPublished,
            vec![
                LevelDelta {
                    meter_ordinal: STORAGE_LOGICAL_RETAINED,
                    delta: new,
                },
                LevelDelta {
                    meter_ordinal: STORAGE_VERSIONS,
                    delta: 1,
                },
            ],
        ),
        Some(old) => {
            let change = new.checked_sub(i64::try_from(old).ok()?)?;
            let deltas = if change == 0 {
                Vec::new()
            } else {
                vec![LevelDelta {
                    meter_ordinal: STORAGE_LOGICAL_RETAINED,
                    delta: change,
                }]
            };
            (LifecycleTransition::NullVersionOverwrite, deltas)
        }
    };
    Some(LifecycleDelta {
        bucket: f.bucket,
        owner_principal: f.owner_principal.to_vec(),
        actor_principal: f.actor,
        transition,
        deltas,
        commit_ref: f.commit_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(replaced_length: Option<u64>) -> PutFacts<'static> {
        PutFacts {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            owner_principal: &[6; 16],
            actor: PrincipalId::from_bytes([7; 16]).unwrap(),
            logical_length: 5000,
            replaced_length,
            commit_id: CommitId::from_bytes([0x61; 16]).unwrap(),
        }
    }

    #[test]
    fn disabled_captures_nothing() {
        assert_eq!(capture_put(Metering::default(), &facts(None)), None);
    }

    #[test]
    fn an_overwrite_charges_the_length_difference_and_no_version() {
        let d = capture_put(Metering::Enabled, &facts(Some(7000))).unwrap();
        assert_eq!(d.transition, LifecycleTransition::NullVersionOverwrite);
        assert_eq!(
            d.deltas,
            vec![LevelDelta {
                meter_ordinal: STORAGE_LOGICAL_RETAINED,
                delta: -2000
            }]
        );
        let same = capture_put(Metering::Enabled, &facts(Some(5000))).unwrap();
        assert!(same.deltas.is_empty());
    }
}
