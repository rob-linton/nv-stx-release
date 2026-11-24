//! The kernel metering capture point (SEAM-25 §3.8; WP-D0-13 task 8).
//!
//! A publication transaction asks [`capture_put`] for the `LifecycleDelta` of the version it commits, passing only
//! values the transaction already holds (lengths, the bucket owner it read, the actor, the commit identity). (S4.20) A
//! DELETE's transaction asks [`capture_version_deleted`] or [`capture_delete_marker`] the same way, with the length it
//! frees from its usage counter. The
//! capture performs no lookup, aggregation, pricing or call out (SEAM-25 §3.8). With metering disabled
//! (`metering_enabled = false`, the default until CP-023 is installed: SEAM-25 §3.22.4, the DEV-0 row) nothing is
//! captured and the caller reads nothing for it.
//!
//! The kernel captures values only and links no billing crate (SEAM-25 owner ruling STOP-2, nv-stx3, 9 November 2026:
//! an unconditional kernel → `nv-stx-billing` edge would put billing in the kms and agent graphs, INV-BIL-18):
//! `nv-stx-object-io` encodes the captured delta as a SEAM-25 `MeteringEvidence` and emits it in the publication
//! transaction's own outbox write.
//!
//! Time (SEAM-25 owner ruling STOP-1, nv-stx3, 9 November 2026): storage holds no SEAM-06 `TrustedTime`, so
//! `effective_ms` is the publication's `committed_at_ns / 1_000_000` and `time_quality` is
//! [`TIME_QUALITY_UNQUALIFIED`]; intake keeps such intervals `Closing` and finalization refuses them (SEAM-25 §6).

use nv_stx_types::id::{BucketId, CommitId, PrincipalId};

/// SEAM-06 `TimeQuality::Unqualified` (wire code 2): no qualified time was available.
pub const TIME_QUALITY_UNQUALIFIED: u32 = 2;
/// Nanoseconds per millisecond.
const NS_PER_MS: i64 = 1_000_000;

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
    /// A version published by PUT that replaces none: the key had no head, or a versioning-enabled bucket keeps the old
    /// version as noncurrent (SEAM-25 §3.8: `+L`, versions `+1`).
    VersionPublished = 1,
    /// A null-version overwrite in an unversioned bucket (`+L_new − L_old`, versions `0`); (S4.20) also a Suspended
    /// bucket's null delete marker that displaces the key's null version (`L_new = 0`: `−L_old`, versions `0`).
    NullVersionOverwrite = 2,
    /// (S4.20) A delete marker committed that displaces nothing (SEAM-25 §3.8: bytes `0`, versions `+1`).
    DeleteMarkerCommitted = 3,
    /// (S4.20) A version permanently deleted: an unversioned key DELETE, a DELETE naming a version (SEAM-25 §3.8: `−L`,
    /// versions `−1`).
    VersionPermanentlyDeleted = 4,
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

/// SEAM-25 §3.8 `LifecycleDelta`, as the kernel captures it.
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
    /// When the transition took effect: the publication's `committed_at_ns / 1_000_000` (owner ruling STOP-1).
    pub effective_ms: i64,
    /// The SEAM-06 `TimeQuality` code of `effective_ms`: [`TIME_QUALITY_UNQUALIFIED`] (storage has no `TrustedTime`).
    pub time_quality: u32,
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
    /// The logical length of the null version it replaces: `None` when it replaces nothing (the key had no head, or a
    /// versioning-enabled bucket keeps the old version as noncurrent), `Some(0)` for a delete marker.
    pub replaced_length: Option<u64>,
    /// The commit identity.
    pub commit_id: CommitId,
    /// The publication's `committed_at_ns` (the value its version and audit record carry).
    pub committed_at_ns: i64,
}

/// The capture point of one PUT publication: `None` when metering is disabled, else the version's lifecycle evidence.
/// `None` also for a length beyond `i64` (no S3 object comes near it), so the delta is never wrapped.
pub fn capture_put(metering: Metering, f: &PutFacts<'_>) -> Option<LifecycleDelta> {
    // SEAM-25 INV-BIL-05: only values the publication transaction already holds are copied; no lookup, no pricing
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
        effective_ms: f.committed_at_ns / NS_PER_MS,
        time_quality: TIME_QUALITY_UNQUALIFIED,
        commit_ref: f.commit_id,
    })
}

/// (S4.20) What a DELETE's transaction holds about the change it commits: the values [`capture_version_deleted`] and
/// [`capture_delete_marker`] copy, nothing looked up.
#[derive(Clone, Copy, Debug)]
pub struct DeleteFacts<'a> {
    /// The bucket.
    pub bucket: BucketId,
    /// The bucket owner, from the BucketRecord the DELETE's transaction read with its fence.
    pub owner_principal: &'a [u8],
    /// The authenticated actor.
    pub actor: PrincipalId,
    /// The DELETE's own commit identity.
    pub commit_id: CommitId,
    /// The DELETE's time (`DeleteRequest.now_ns`, the value its version rows and events carry).
    pub at_ns: i64,
}

fn delete_delta(
    f: &DeleteFacts<'_>,
    transition: LifecycleTransition,
    deltas: Vec<LevelDelta>,
) -> LifecycleDelta {
    LifecycleDelta {
        bucket: f.bucket,
        owner_principal: f.owner_principal.to_vec(),
        actor_principal: f.actor,
        transition,
        deltas,
        effective_ms: f.at_ns / NS_PER_MS,
        time_quality: TIME_QUALITY_UNQUALIFIED,
        commit_ref: f.commit_id,
    }
}

/// (S4.20) The capture point of a DELETE that removes a version for good (SEAM-25 §3.8 "Version permanently deleted"):
/// `None` when metering is disabled, else `−logical_length` (left out at 0: a delete marker removed) and versions `−1`.
/// `logical_length` is the value the DELETE frees from its usage counter, so the two move by the same bytes. `None` also
/// for a length beyond `i64` (never wrapped).
pub fn capture_version_deleted(
    metering: Metering,
    f: &DeleteFacts<'_>,
    logical_length: u64,
) -> Option<LifecycleDelta> {
    // SEAM-25 INV-BIL-05: only values the DELETE's transaction already holds are copied; no lookup, no pricing
    if metering == Metering::Disabled {
        return None;
    }
    let freed = i64::try_from(logical_length).ok()?;
    let mut deltas = Vec::with_capacity(2);
    if freed != 0 {
        deltas.push(LevelDelta {
            meter_ordinal: STORAGE_LOGICAL_RETAINED,
            delta: -freed,
        });
    }
    deltas.push(LevelDelta {
        meter_ordinal: STORAGE_VERSIONS,
        delta: -1,
    });
    Some(delete_delta(
        f,
        LifecycleTransition::VersionPermanentlyDeleted,
        deltas,
    ))
}

/// (S4.20) The capture point of a DELETE that writes a delete marker: `None` when metering is disabled. `displaced` is
/// the logical length of the null version the marker takes out of the head (a Suspended bucket's null marker; the value
/// the DELETE frees from its usage counter), `None` when it displaces nothing:
/// - `None`: SEAM-25 §3.8 "Delete marker committed": bytes `0`, versions `+1`;
/// - `Some(L_old)`: the null version is overwritten by a marker of length 0 ("Null-version overwrite", `+0 − L_old`,
///   left out at 0; versions `0`: the marker's `+1` and the displaced version's `−1`).
///
/// `None` also for a length beyond `i64` (never wrapped).
pub fn capture_delete_marker(
    metering: Metering,
    f: &DeleteFacts<'_>,
    displaced: Option<u64>,
) -> Option<LifecycleDelta> {
    // SEAM-25 INV-BIL-05: only values the DELETE's transaction already holds are copied; no lookup, no pricing
    if metering == Metering::Disabled {
        return None;
    }
    let (transition, deltas) = match displaced {
        None => (
            LifecycleTransition::DeleteMarkerCommitted,
            vec![LevelDelta {
                meter_ordinal: STORAGE_VERSIONS,
                delta: 1,
            }],
        ),
        Some(old) => {
            let freed = i64::try_from(old).ok()?;
            let deltas = if freed == 0 {
                Vec::new()
            } else {
                vec![LevelDelta {
                    meter_ordinal: STORAGE_LOGICAL_RETAINED,
                    delta: -freed,
                }]
            };
            (LifecycleTransition::NullVersionOverwrite, deltas)
        }
    };
    Some(delete_delta(f, transition, deltas))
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
            committed_at_ns: 1_790_812_800_123_456_789,
        }
    }

    #[test]
    fn disabled_captures_nothing() {
        assert_eq!(capture_put(Metering::default(), &facts(None)), None);
    }

    /// Owner ruling STOP-1: `effective_ms` is the commit time in whole milliseconds, and the time is Unqualified.
    #[test]
    fn the_capture_carries_the_commit_time_as_unqualified_milliseconds() {
        let d = capture_put(Metering::Enabled, &facts(None)).unwrap();
        assert_eq!(d.effective_ms, 1_790_812_800_123);
        assert_eq!(d.time_quality, 2);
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

    fn delete_facts() -> DeleteFacts<'static> {
        DeleteFacts {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            owner_principal: &[6; 16],
            actor: PrincipalId::from_bytes([7; 16]).unwrap(),
            commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
            at_ns: 1_790_812_800_123_456_789,
        }
    }

    /// S4.20 metering off: neither DELETE capture captures anything.
    #[test]
    fn metering_delete_disabled_captures_nothing() {
        let f = delete_facts();
        assert_eq!(capture_version_deleted(Metering::Disabled, &f, 5000), None);
        assert_eq!(capture_delete_marker(Metering::Disabled, &f, None), None);
        assert_eq!(
            capture_delete_marker(Metering::Disabled, &f, Some(5000)),
            None
        );
    }

    /// S4.20 (SEAM-25 §3.8 transition 4): a version deleted for good gives back its bytes and one version; a removed
    /// delete marker (length 0) only the version. The DELETE's commit, owner and time are carried as captured.
    #[test]
    fn metering_a_deleted_version_gives_back_its_bytes_and_one_version() {
        let f = delete_facts();
        let d = capture_version_deleted(Metering::Enabled, &f, 5000).unwrap();
        assert_eq!(d.transition as u32, 4);
        assert_eq!(
            d.deltas,
            vec![
                LevelDelta {
                    meter_ordinal: STORAGE_LOGICAL_RETAINED,
                    delta: -5000
                },
                LevelDelta {
                    meter_ordinal: STORAGE_VERSIONS,
                    delta: -1
                }
            ]
        );
        assert_eq!(d.owner_principal, vec![6; 16]);
        assert_eq!(d.commit_ref, f.commit_id);
        assert_eq!((d.effective_ms, d.time_quality), (1_790_812_800_123, 2));
        let marker = capture_version_deleted(Metering::Enabled, &f, 0).unwrap();
        assert_eq!(
            marker.deltas,
            vec![LevelDelta {
                meter_ordinal: STORAGE_VERSIONS,
                delta: -1
            }]
        );
        // DENY: a length past i64 is never wrapped into a positive delta
        assert_eq!(
            capture_version_deleted(Metering::Enabled, &f, u64::MAX),
            None
        );
    }

    /// S4.20 (SEAM-25 §3.8 transitions 3 and 2): a marker that displaces nothing adds one version and no bytes; a null
    /// marker displacing a null version gives back that version's bytes with no version change.
    #[test]
    fn metering_a_marker_adds_a_version_or_overwrites_the_null_version() {
        let f = delete_facts();
        let d = capture_delete_marker(Metering::Enabled, &f, None).unwrap();
        assert_eq!(d.transition, LifecycleTransition::DeleteMarkerCommitted);
        assert_eq!(d.transition as u32, 3);
        assert_eq!(
            d.deltas,
            vec![LevelDelta {
                meter_ordinal: STORAGE_VERSIONS,
                delta: 1
            }]
        );
        let o = capture_delete_marker(Metering::Enabled, &f, Some(700)).unwrap();
        assert_eq!(o.transition, LifecycleTransition::NullVersionOverwrite);
        assert_eq!(
            o.deltas,
            vec![LevelDelta {
                meter_ordinal: STORAGE_LOGICAL_RETAINED,
                delta: -700
            }]
        );
        assert!(
            capture_delete_marker(Metering::Enabled, &f, Some(0))
                .unwrap()
                .deltas
                .is_empty()
        );
        assert_eq!(
            capture_delete_marker(Metering::Enabled, &f, Some(u64::MAX)),
            None
        );
    }
}
