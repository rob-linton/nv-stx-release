//! The reference version-lifecycle provider (S4.6 slice 2): S3's bucket versioning, as AWS defines it, behind the
//! SEAM-16 `nv-stx.version-lifecycle.v1` class (operator directive of 3 November 2026: versioning is a provider, never
//! core).
//!
//! It is linked only under nv-stx-storage's `provider-version-lifecycle` feature, which no default, generic or dist
//! build enables. Every decision is a pure table lookup: no I/O, no state.
//!
//! | State | PUT | DELETE (no `versionId`) |
//! |---|---|---|
//! | Unversioned | `null`, the previous version reclaimed | the current version removed |
//! | Enabled | a version ID of its own, the previous one kept | a delete marker with a version ID of its own |
//! | Suspended | `null`, only the previous null version reclaimed | a `null` delete marker replacing the null version |
//!
//! [AWS versioning behavior](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html)
//!
//! S4.6 Object Lock slice 1: legal hold. Its lock state is schema 1, one byte, `0x01` = legal hold ON; with the hold
//! OFF there is no lock state, so field 64 is removed (SEAM-03 R5 condition 4). A hold is placed only in a
//! versioning-Enabled bucket (core asks `admit_legal_hold` only to place one; clearing is always admitted) (interim `LK_OBJECT_LOCK_NOT_ENABLED` until slice 2's bucket Object Lock configuration;
//! S3 itself refuses Object Lock settings on a bucket without Object Lock). A version whose hold is ON is never
//! removed (`LK_LEGAL_HOLD_ACTIVE`, SEAM-06 INV-LK-25).
//! [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
#![forbid(unsafe_code)]

use nv_stx_errors::{NvStxError, err, lk};
use nv_stx_extension_api::version_lifecycle::{
    DeleteDisposition, LegalHold, LockOwner, LockRetention, PublicVersion, PublishDisposition,
    RetentionMode, Supersede, VersionLifecycleProvider, VersioningState,
};
use nv_stx_types::id::{PackageId, ReleaseId};
use nv_stx_types::{ArtifactDigest, ProviderRef};

/// The lock state's schema number (this provider's own).
pub const LOCK_SCHEMA: u16 = 1;
/// The one lock-state byte of a held version.
const HELD: [u8; 1] = [0x01];

/// The reference provider's identity on the lock state it writes. Interim: it is statically linked and has no
/// SEAM-16 package yet, so its package and release are fixed values of its own (`0x56 0x4C` "VL"), and the digest is
/// zero; slice 2's packaging replaces them before any dist build links it.
fn owner() -> Option<LockOwner> {
    let package =
        PackageId::from_bytes([0x56, 0x4C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).ok()?;
    let release =
        ReleaseId::from_bytes([0x56, 0x4C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]).ok()?;
    Some(LockOwner {
        provider: ProviderRef {
            package,
            release,
            release_digest: ArtifactDigest::from_cbe([0; 32]),
        },
        schema: LOCK_SCHEMA,
    })
}

/// The lock state (schema 1): absent = nothing; `[0x01]` = a legal hold alone; with a retention, 10 bytes `[hold 0|1,
/// mode 1 GOVERNANCE | 2 COMPLIANCE, retain_until_ms i64 big-endian]`. Bytes this provider never writes are refused,
/// never read as unprotected.
fn state_of(lock: Option<&[u8]>) -> Result<(LegalHold, Option<LockRetention>), NvStxError> {
    let bad = || NvStxError::builder(err::ERR_INTERNAL).build();
    let Some(b) = lock else {
        return Ok((LegalHold::Off, None));
    };
    if b == HELD {
        return Ok((LegalHold::On, None));
    }
    let [h, m, rest @ ..] = b else {
        return Err(bad());
    };
    let hold = match h {
        0 => LegalHold::Off,
        1 => LegalHold::On,
        _ => return Err(bad()),
    };
    let mode = match m {
        1 => RetentionMode::Governance,
        2 => RetentionMode::Compliance,
        _ => return Err(bad()),
    };
    let until: [u8; 8] = rest.try_into().map_err(|_| bad())?;
    Ok((
        hold,
        Some(LockRetention {
            mode,
            retain_until_ms: i64::from_be_bytes(until),
        }),
    ))
}

/// The bytes [`state_of`] reads (`None`: no lock state left, field 64 removed).
fn encode(hold: LegalHold, retention: Option<LockRetention>) -> Option<Vec<u8>> {
    match (hold, retention) {
        (LegalHold::Off, None) => None,
        (LegalHold::On, None) => Some(HELD.to_vec()),
        (h, Some(r)) => {
            let mut v = vec![
                u8::from(h == LegalHold::On),
                match r.mode {
                    RetentionMode::Governance => 1,
                    RetentionMode::Compliance => 2,
                },
            ];
            v.extend_from_slice(&r.retain_until_ms.to_be_bytes());
            Some(v)
        }
    }
}

/// The hold the stored lock state records.
fn hold_of(lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
    state_of(lock).map(|(h, _)| h)
}

/// The provider. Stateless; [`PROVIDER`] is the one instance.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReferenceVersioning;

/// The instance nv-stx-storage installs.
pub static PROVIDER: ReferenceVersioning = ReferenceVersioning;

impl VersionLifecycleProvider for ReferenceVersioning {
    fn available(&self) -> bool {
        true
    }

    /// S3 never returns a bucket to unversioned: a change to Unversioned is refused (`ERR_UNSUPPORTED`). Every other
    /// change, the same state again included, is admitted.
    fn admit_change(&self, _from: VersioningState, to: VersioningState) -> Result<(), NvStxError> {
        match to {
            VersioningState::Unversioned => Err(NvStxError::builder(err::ERR_UNSUPPORTED).build()),
            VersioningState::Enabled | VersioningState::Suspended => Ok(()),
        }
    }

    fn on_publish(&self, state: VersioningState) -> PublishDisposition {
        match state {
            VersioningState::Unversioned => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::Previous,
            },
            VersioningState::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::Nothing,
            },
            VersioningState::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
        }
    }

    fn on_delete(&self, state: VersioningState) -> DeleteDisposition {
        match state {
            VersioningState::Unversioned => DeleteDisposition::RemoveCurrent,
            VersioningState::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            VersioningState::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
        }
    }

    fn writes_attachment(&self) -> bool {
        false
    }

    fn lock_owner(&self) -> Option<LockOwner> {
        owner()
    }

    fn admit_legal_hold(&self, state: VersioningState) -> Result<(), NvStxError> {
        match state {
            VersioningState::Enabled => Ok(()),
            VersioningState::Unversioned | VersioningState::Suspended => {
                Err(NvStxError::builder(lk::LK_OBJECT_LOCK_NOT_ENABLED).build())
            }
        }
    }

    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        hold_of(lock)
    }

    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let (_, retention) = state_of(lock)?;
        Ok(encode(hold, retention))
    }

    fn admit_retention(&self, state: VersioningState) -> Result<(), NvStxError> {
        self.admit_legal_hold(state)
    }

    fn retention(&self, lock: Option<&[u8]>) -> Result<Option<LockRetention>, NvStxError> {
        state_of(lock).map(|(_, r)| r)
    }

    fn set_retention(
        &self,
        lock: Option<&[u8]>,
        retention: Option<LockRetention>,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let (hold, _) = state_of(lock)?;
        Ok(encode(hold, retention))
    }

    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        // no time is given, so any retention protects (expiry needs qualified time; until then, the safe side)
        match state_of(lock)? {
            (LegalHold::On, _) => Err(NvStxError::builder(lk::LK_LEGAL_HOLD_ACTIVE).build()),
            (LegalHold::Off, Some(r)) => Err(NvStxError::builder(match r.mode {
                RetentionMode::Compliance => lk::LK_COMPLIANCE_IMMUTABLE,
                RetentionMode::Governance => lk::LK_RETENTION_ACTIVE,
            })
            .build()),
            (LegalHold::Off, None) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// The table of the module doc, row by row (oracle: the AWS versioning workflow page cited there).
    #[test]
    fn the_aws_table() {
        use VersioningState as S;
        let p = &PROVIDER;
        assert!(p.available());
        assert!(!p.writes_attachment());
        let put = |s| p.on_publish(s);
        assert_eq!(
            (put(S::Unversioned).version, put(S::Unversioned).supersede),
            (PublicVersion::Null, Supersede::Previous)
        );
        assert_eq!(
            (put(S::Enabled).version, put(S::Enabled).supersede),
            (PublicVersion::Versioned, Supersede::Nothing)
        );
        assert_eq!(
            (put(S::Suspended).version, put(S::Suspended).supersede),
            (PublicVersion::Null, Supersede::NullOnly)
        );
        assert_eq!(
            p.on_delete(S::Unversioned),
            DeleteDisposition::RemoveCurrent
        );
        assert_eq!(
            p.on_delete(S::Enabled),
            DeleteDisposition::Marker(PublicVersion::Versioned)
        );
        assert_eq!(
            p.on_delete(S::Suspended),
            DeleteDisposition::Marker(PublicVersion::Null)
        );
    }

    /// S4.6 Object Lock slice 1. ALLOW: a hold in an Enabled bucket; ON writes one byte, OFF leaves no lock state; a
    /// version with no lock state or with the hold OFF is removable. DENY: a hold outside an Enabled bucket
    /// (`LK_OBJECT_LOCK_NOT_ENABLED`); removing a held version (`LK_LEGAL_HOLD_ACTIVE`); bytes it never wrote.
    #[test]
    fn a_legal_hold_blocks_removal_until_it_is_off() {
        use VersioningState as S;
        let p = &PROVIDER;
        let o = p.lock_owner().unwrap();
        assert_eq!(o.schema, LOCK_SCHEMA);
        assert!(p.admit_legal_hold(S::Enabled).is_ok());
        for s in [S::Unversioned, S::Suspended] {
            assert_eq!(
                p.admit_legal_hold(s).unwrap_err().code(),
                lk::LK_OBJECT_LOCK_NOT_ENABLED
            );
        }
        let on = p.set_legal_hold(None, LegalHold::On).unwrap().unwrap();
        assert_eq!(p.legal_hold(Some(&on)).unwrap(), LegalHold::On);
        assert_eq!(
            p.admit_removal(Some(&on)).unwrap_err().code(),
            lk::LK_LEGAL_HOLD_ACTIVE
        );
        assert_eq!(p.set_legal_hold(Some(&on), LegalHold::Off).unwrap(), None);
        assert_eq!(p.legal_hold(None).unwrap(), LegalHold::Off);
        assert!(p.admit_removal(None).is_ok());
        for bad in [&[][..], &[0x00], &[0x01, 0x00], &[0x02]] {
            assert!(p.legal_hold(Some(bad)).is_err(), "{bad:?}");
            assert!(p.admit_removal(Some(bad)).is_err(), "{bad:?}");
            assert!(
                p.set_legal_hold(Some(bad), LegalHold::Off).is_err(),
                "{bad:?}"
            );
        }
    }

    /// S4.6 Object Lock retention. ALLOW: a retention in an Enabled bucket round-trips beside the legal hold (setting
    /// either keeps the other), and removing both leaves no lock state. DENY: a retention outside an Enabled bucket;
    /// removing a retained version (no time is given: COMPLIANCE `LK_COMPLIANCE_IMMUTABLE`, GOVERNANCE
    /// `LK_RETENTION_ACTIVE`); malformed 10-byte states.
    #[test]
    fn a_retention_is_kept_beside_the_hold_and_blocks_removal() {
        use VersioningState as S;
        let p = &PROVIDER;
        assert!(p.admit_retention(S::Enabled).is_ok());
        for s in [S::Unversioned, S::Suspended] {
            assert_eq!(
                p.admit_retention(s).unwrap_err().code(),
                lk::LK_OBJECT_LOCK_NOT_ENABLED
            );
        }
        let c = LockRetention {
            mode: RetentionMode::Compliance,
            retain_until_ms: 1_794_268_800_000,
        };
        let held = p.set_legal_hold(None, LegalHold::On).unwrap().unwrap();
        let both = p.set_retention(Some(&held), Some(c)).unwrap().unwrap();
        assert_eq!(both.len(), 10);
        assert_eq!(p.retention(Some(&both)).unwrap(), Some(c));
        assert_eq!(p.legal_hold(Some(&both)).unwrap(), LegalHold::On);
        let ret_only = p
            .set_legal_hold(Some(&both), LegalHold::Off)
            .unwrap()
            .unwrap();
        assert_eq!(p.retention(Some(&ret_only)).unwrap(), Some(c));
        assert_eq!(
            p.admit_removal(Some(&ret_only)).unwrap_err().code(),
            lk::LK_COMPLIANCE_IMMUTABLE
        );
        let g = LockRetention {
            mode: RetentionMode::Governance,
            ..c
        };
        let gov = p.set_retention(Some(&ret_only), Some(g)).unwrap().unwrap();
        assert_eq!(
            p.admit_removal(Some(&gov)).unwrap_err().code(),
            lk::LK_RETENTION_ACTIVE
        );
        assert_eq!(p.set_retention(Some(&gov), None).unwrap(), None);
        assert_eq!(
            p.set_retention(Some(&both), None).unwrap(),
            Some(HELD.to_vec())
        );
        let until = c.retain_until_ms.to_be_bytes().to_vec();
        let bad_mode = [vec![1, 3], until.clone()].concat();
        let bad_hold = [vec![2, 2], until.clone()].concat();
        let mut short = both.clone();
        short.pop();
        let long = [both.clone(), vec![0]].concat();
        for bad in [bad_mode, bad_hold, short, long] {
            assert!(p.retention(Some(&bad)).is_err(), "{bad:?}");
            assert!(p.admit_removal(Some(&bad)).is_err(), "{bad:?}");
        }
    }

    /// DENY: no bucket returns to unversioned. ALLOW: enabling, suspending, re-enabling.
    #[test]
    fn a_bucket_never_returns_to_unversioned() {
        use VersioningState as S;
        let p = &PROVIDER;
        for from in [S::Unversioned, S::Enabled, S::Suspended] {
            assert_eq!(
                p.admit_change(from, S::Unversioned).unwrap_err().code(),
                err::ERR_UNSUPPORTED
            );
            assert!(p.admit_change(from, S::Enabled).is_ok());
            assert!(p.admit_change(from, S::Suspended).is_ok());
        }
    }
}
