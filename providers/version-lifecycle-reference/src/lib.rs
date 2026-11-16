//! The reference version-lifecycle provider (S4.6 slice 2): S3's bucket versioning, as AWS defines it, behind the
//! SEAM-16 `nv-stx.version-lifecycle.v1` class (operator directive of 3 November 2026: versioning is a provider, never
//! core).
//!
//! It is linked under nv-stx-storage's `provider-version-lifecycle` feature, which `default` and `generic` (and so every
//! dist build) enable since 15 November 2026 (XO, after #2500 closed S6.25). Every decision is a pure table lookup: no I/O, no state.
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
//! OFF there is no lock state, so field 64 is removed (SEAM-03 R5 condition 4). A version whose hold is ON is never
//! removed (`LK_LEGAL_HOLD_ACTIVE`, SEAM-06 INV-LK-25).
//!
//! S4.6 Object Lock slice 2: the bucket's Object Lock configuration, the same owner and schema 1, in the bucket's
//! attachment (BucketRecord field 64; present = lock-enabled, owner rulings of 10 November 2026). Its bytes are exactly
//! seven, `[0xB1, mode, unit, amount (u32 big-endian)]`: mode 1 GOVERNANCE or 2 COMPLIANCE, unit 1 days or 2 years,
//! amount 1..=36,500 days or 1..=100 years (CP-021's `DEFAULT_RETENTION_DAYS_MAX` / `YEARS_MAX`); mode, unit and amount
//! are all zero exactly when there is no default rule. Anything else is refused, never read as "no rule"
//! (`ERR_INTERNAL`, as for a version's bytes). The tag byte `0xB1` and the length keep the two kinds apart: a version's
//! `0x01` is never read as a bucket's configuration, nor a bucket's as a version's hold.
//!
//! - Enabling Object Lock needs versioning Enabled, else `LK_OBJECT_LOCK_NOT_ENABLED` (kind `state_conflict`, 409:
//!   S3 answers `InvalidBucketState` 409 to PutObjectLockConfiguration on a bucket whose versioning is not Enabled).
//!   Once enabled it stays: there is no disabled configuration to set, and only the rule changes.
//! - A rule out of the bounds above is `S3_XML_MALFORMED` (kind `invalid_argument`, 400), the code CP-021's parser
//!   answers for the same document (`retention_count`), so a client sees one answer whichever layer refuses it.
//! - A hold is placed only in a lock-enabled bucket (`LK_OBJECT_LOCK_NOT_ENABLED` otherwise; core asks
//!   `admit_legal_hold` only to place one, clearing is always admitted).
//! - A retention is set only in a lock-enabled bucket, by the same rule (`admit_retention`; removing one needs no
//!   admission).
//!
//! [AWS Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
#![forbid(unsafe_code)]

use nv_stx_errors::{NvStxError, err, lk, s3};
use nv_stx_extension_api::version_lifecycle::{
    DefaultRetention, DeleteDisposition, LegalHold, LockConfig, LockOwner, LockRetention,
    PublicVersion, PublishDisposition, QualifiedTime, Retention, RetentionMode, RetentionPeriod,
    Supersede, VersionLifecycleProvider, VersioningState,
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

/// The tag byte of a bucket's Object Lock configuration.
const BUCKET_TAG: u8 = 0xB1;
/// The longest default retention in days (CP-021 `DEFAULT_RETENTION_DAYS_MAX`).
pub const DEFAULT_RETENTION_DAYS_MAX: u32 = 36_500;
/// The longest default retention in years (CP-021 `DEFAULT_RETENTION_YEARS_MAX`).
pub const DEFAULT_RETENTION_YEARS_MAX: u32 = 100;

/// A rule within the bounds, or `S3_XML_MALFORMED` (module doc).
fn in_bounds(rule: DefaultRetention) -> Result<DefaultRetention, NvStxError> {
    let ok = match rule.period {
        RetentionPeriod::Days(n) => (1..=DEFAULT_RETENTION_DAYS_MAX).contains(&n),
        RetentionPeriod::Years(n) => (1..=DEFAULT_RETENTION_YEARS_MAX).contains(&n),
    };
    if ok {
        Ok(rule)
    } else {
        Err(NvStxError::builder(s3::S3_XML_MALFORMED).build())
    }
}

/// A bucket configuration's canonical seven bytes (module doc).
fn encode_config(config: &LockConfig) -> Result<Vec<u8>, NvStxError> {
    let (mode, unit, amount) = match config.default_retention {
        None => (0, 0, 0),
        Some(rule) => {
            let rule = in_bounds(rule)?;
            let mode = match rule.mode {
                RetentionMode::Governance => 1,
                RetentionMode::Compliance => 2,
            };
            match rule.period {
                RetentionPeriod::Days(n) => (mode, 1, n),
                RetentionPeriod::Years(n) => (mode, 2, n),
            }
        }
    };
    let mut out = Vec::with_capacity(7);
    out.extend_from_slice(&[BUCKET_TAG, mode, unit]);
    out.extend_from_slice(&amount.to_be_bytes());
    Ok(out)
}

/// The configuration a bucket's bytes record; anything [`encode_config`] never writes is refused (`ERR_INTERNAL`),
/// never read as "no rule".
fn decode_config(bytes: &[u8]) -> Result<LockConfig, NvStxError> {
    let internal = || NvStxError::builder(err::ERR_INTERNAL).build();
    let [BUCKET_TAG, mode, unit, a0, a1, a2, a3] = *bytes else {
        return Err(internal());
    };
    let amount = u32::from_be_bytes([a0, a1, a2, a3]);
    let default_retention = match (mode, unit, amount) {
        (0, 0, 0) => None,
        (1 | 2, 1 | 2, _) => {
            let mode = if mode == 1 {
                RetentionMode::Governance
            } else {
                RetentionMode::Compliance
            };
            let period = if unit == 1 {
                RetentionPeriod::Days(amount)
            } else {
                RetentionPeriod::Years(amount)
            };
            Some(in_bounds(DefaultRetention { mode, period }).map_err(|_| internal())?)
        }
        _ => return Err(internal()),
    };
    Ok(LockConfig { default_retention })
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

    /// Only in a lock-enabled bucket (nv-stx6 condition 4); bytes it never wrote are refused.
    fn admit_legal_hold(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        match bucket_lock {
            None => Err(NvStxError::builder(lk::LK_OBJECT_LOCK_NOT_ENABLED).build()),
            Some(b) => decode_config(b).map(|_| ()),
        }
    }

    fn lock_config(&self, bucket_lock: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        bucket_lock.map(decode_config).transpose()
    }

    /// Enabling needs versioning Enabled (`LK_OBJECT_LOCK_NOT_ENABLED`, module doc); a lock-enabled bucket's rule may
    /// change (its versioning is Enabled by the record rule; anything else is refused as internal).
    fn admit_lock_config_change(
        &self,
        bucket_lock: Option<&[u8]>,
        state: VersioningState,
    ) -> Result<(), NvStxError> {
        let enabled = state == VersioningState::Enabled;
        match bucket_lock {
            None if enabled => Ok(()),
            None => Err(NvStxError::builder(lk::LK_OBJECT_LOCK_NOT_ENABLED).build()),
            Some(b) => {
                decode_config(b)?;
                if enabled {
                    Ok(())
                } else {
                    Err(NvStxError::builder(err::ERR_INTERNAL).build())
                }
            }
        }
    }

    fn set_lock_config(
        &self,
        bucket_lock: Option<&[u8]>,
        next: &LockConfig,
    ) -> Result<Vec<u8>, NvStxError> {
        if let Some(b) = bucket_lock {
            decode_config(b)?;
        }
        encode_config(next)
    }

    /// S4.6 Object Lock slice 2 step 2d (owner ruling nv-stx-8c 7): no configuration or no rule, no retention; a rule
    /// without qualified time, `LK_TIME_UNQUALIFIED`. A rule with qualified time is not reachable in any build today
    /// (no qualified time exists); per-version retention is deferred, so it is refused `ERR_FEATURE_NOT_INSTALLED`
    /// rather than computed, and no retention state is ever written.
    fn effective_retention(
        &self,
        bucket_lock: Option<&[u8]>,
        now: Option<QualifiedTime>,
    ) -> Result<Option<Retention>, NvStxError> {
        let Some(b) = bucket_lock else {
            return Ok(None);
        };
        match (decode_config(b)?.default_retention, now) {
            (None, _) => Ok(None),
            // SEAM-06 OD-LK-07: a default is qualified.upper + period (§3.14.2), so with no qualified "now" it cannot
            // be applied
            (Some(_), None) => Err(NvStxError::builder(lk::LK_TIME_UNQUALIFIED).build()),
            (Some(_), Some(_)) => Err(NvStxError::builder(err::ERR_FEATURE_NOT_INSTALLED).build()),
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

    /// As a legal hold: only in a lock-enabled bucket (XO ruling, 12 November 2026); bytes it never wrote are refused.
    fn admit_retention(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        self.admit_legal_hold(bucket_lock)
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

    fn admit_removal_with(
        &self,
        lock: Option<&[u8]>,
        bypass_governance: bool,
    ) -> Result<(), NvStxError> {
        // S4.6 (SEAM-06 §3.14.2): the bypass lifts GOVERNANCE only, whatever its date; a hold ON and COMPLIANCE never yield
        match state_of(lock)? {
            (LegalHold::Off, Some(r))
                if bypass_governance && r.mode == RetentionMode::Governance =>
            {
                Ok(())
            }
            _ => self.admit_removal(lock),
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

    /// S4.6 Object Lock slice 1 (slice 2's admission). ALLOW: a hold in a lock-enabled bucket; ON writes one byte, OFF
    /// leaves no lock state; a version with no lock state or with the hold OFF is removable. DENY: a hold in a bucket
    /// that is not lock-enabled (`LK_OBJECT_LOCK_NOT_ENABLED`); removing a held version (`LK_LEGAL_HOLD_ACTIVE`);
    /// bytes it never wrote.
    #[test]
    fn a_legal_hold_blocks_removal_until_it_is_off() {
        let p = &PROVIDER;
        let o = p.lock_owner().unwrap();
        assert_eq!(o.schema, LOCK_SCHEMA);
        let enabled = p
            .set_lock_config(
                None,
                &LockConfig {
                    default_retention: None,
                },
            )
            .unwrap();
        assert!(p.admit_legal_hold(Some(&enabled)).is_ok());
        assert_eq!(
            p.admit_legal_hold(None).unwrap_err().code(),
            lk::LK_OBJECT_LOCK_NOT_ENABLED
        );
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

    /// A qualified time sample (no build has one; the provider is pure over it).
    const T: QualifiedTime = QualifiedTime {
        lower_ms: 1_000,
        upper_ms: 2_000,
    };

    /// S4.6 Object Lock slice 2 step 2d, `effective_retention` (owner ruling nv-stx-8c 7; oracle: the rows written
    /// out here from the ruling, the bytes by hand from the module doc). ALLOW: no attachment and a lock-enabled bucket
    /// with no rule take no retention, with or without time (7(v): unchanged). DENY: a rule (each mode and unit) with no
    /// qualified time is `LK_TIME_UNQUALIFIED`, never "no retention"; a rule with qualified time is not reachable today
    /// and is refused `ERR_FEATURE_NOT_INSTALLED` (per-version retention deferred), never a computed retention.
    #[test]
    fn a_default_rule_is_never_applied_without_qualified_time() {
        let p = &PROVIDER;
        let no_rule = [0xB1, 0, 0, 0, 0, 0, 0];
        for now in [None, Some(T)] {
            assert_eq!(p.effective_retention(None, now).unwrap(), None);
            assert_eq!(p.effective_retention(Some(&no_rule), now).unwrap(), None);
        }
        for rule in [
            [0xB1, 1, 1, 0, 0, 0, 30],
            [0xB1, 2, 1, 0, 0, 0, 1],
            [0xB1, 1, 2, 0, 0, 0, 1],
            [0xB1, 2, 2, 0, 0, 0, 7],
        ] {
            assert_eq!(
                p.effective_retention(Some(&rule), None).unwrap_err().code(),
                lk::LK_TIME_UNQUALIFIED,
                "{rule:?}"
            );
            assert_eq!(
                p.effective_retention(Some(&rule), Some(T))
                    .unwrap_err()
                    .code(),
                err::ERR_FEATURE_NOT_INSTALLED,
                "{rule:?}"
            );
        }
    }

    fn rule(mode: RetentionMode, period: RetentionPeriod) -> LockConfig {
        LockConfig {
            default_retention: Some(DefaultRetention { mode, period }),
        }
    }

    /// The canonical encoding (oracle: the byte layout of the module doc, written out by hand here, never produced by
    /// the encoder under test): each configuration encodes to exactly these bytes and decodes back to itself.
    #[test]
    fn the_bucket_configuration_round_trips_canonically() {
        use RetentionMode::{Compliance, Governance};
        use RetentionPeriod::{Days, Years};
        let p = &PROVIDER;
        let cases: [(LockConfig, [u8; 7]); 5] = [
            (
                LockConfig {
                    default_retention: None,
                },
                [0xB1, 0, 0, 0, 0, 0, 0],
            ),
            (rule(Governance, Days(1)), [0xB1, 1, 1, 0, 0, 0, 1]),
            (
                rule(Governance, Days(36_500)),
                [0xB1, 1, 1, 0, 0, 0x8E, 0x94],
            ),
            (rule(Compliance, Years(1)), [0xB1, 2, 2, 0, 0, 0, 1]),
            (rule(Compliance, Years(100)), [0xB1, 2, 2, 0, 0, 0, 100]),
        ];
        for (config, bytes) in cases {
            assert_eq!(p.set_lock_config(None, &config).unwrap(), bytes);
            assert_eq!(p.lock_config(Some(&bytes)).unwrap(), Some(config));
            // a rule change over a valid configuration gives the new one whole
            assert_eq!(
                p.set_lock_config(Some(&[0xB1, 1, 1, 0, 0, 0, 7]), &config)
                    .unwrap(),
                bytes
            );
        }
        // ALLOW: no attachment is no configuration
        assert_eq!(p.lock_config(None).unwrap(), None);
    }

    /// DENY: every byte string the encoder never writes is refused (`ERR_INTERNAL`), never read as "no rule"; a
    /// version's hold byte is never a bucket's configuration, nor a bucket's configuration a version's hold (cross-kind).
    #[test]
    fn malformed_and_cross_kind_bytes_are_refused() {
        let p = &PROVIDER;
        let bad: &[&[u8]] = &[
            &[],
            &[0x01],                         // a version's hold
            &[0xB1],                         // short
            &[0xB1, 0, 0, 0, 0, 0],          // six bytes
            &[0xB1, 0, 0, 0, 0, 0, 0, 0],    // trailing byte
            &[0xB2, 0, 0, 0, 0, 0, 0],       // another tag
            &[0x00, 0, 0, 0, 0, 0, 0],       // no tag
            &[0xB1, 1, 0, 0, 0, 0, 0],       // a mode with no unit
            &[0xB1, 0, 1, 0, 0, 0, 1],       // a unit with no mode
            &[0xB1, 0, 0, 0, 0, 0, 1],       // an amount with no rule
            &[0xB1, 3, 1, 0, 0, 0, 1],       // an unknown mode
            &[0xB1, 1, 3, 0, 0, 0, 1],       // an unknown unit
            &[0xB1, 1, 1, 0, 0, 0, 0],       // zero days
            &[0xB1, 2, 2, 0, 0, 0, 0],       // zero years
            &[0xB1, 1, 1, 0, 0, 0x8E, 0x95], // 36,501 days
            &[0xB1, 2, 2, 0, 0, 0, 101],     // 101 years
            &[0xB1, 1, 1, 0xFF, 0xFF, 0xFF, 0xFF],
        ];
        for b in bad {
            assert_eq!(
                p.lock_config(Some(b)).unwrap_err().code(),
                err::ERR_INTERNAL,
                "{b:?}"
            );
            assert_eq!(
                p.admit_legal_hold(Some(b)).unwrap_err().code(),
                err::ERR_INTERNAL,
                "{b:?}"
            );
            assert_eq!(
                p.admit_lock_config_change(Some(b), VersioningState::Enabled)
                    .unwrap_err()
                    .code(),
                err::ERR_INTERNAL,
                "{b:?}"
            );
            assert!(
                p.set_lock_config(
                    Some(b),
                    &LockConfig {
                        default_retention: None
                    }
                )
                .is_err(),
                "{b:?}"
            );
        }
        // S4.6 Object Lock slice 2 step 2d: nor is any of them read as "no rule" at publication
        for b in bad {
            for now in [None, Some(T)] {
                assert_eq!(
                    p.effective_retention(Some(b), now).unwrap_err().code(),
                    err::ERR_INTERNAL,
                    "{b:?}"
                );
            }
        }
        // a bucket's configuration is never a version's lock state
        let enabled = [0xB1, 0, 0, 0, 0, 0, 0];
        assert!(p.legal_hold(Some(&enabled)).is_err());
        assert!(p.admit_removal(Some(&enabled)).is_err());
        assert!(p.set_legal_hold(Some(&enabled), LegalHold::Off).is_err());
    }

    /// `admit_lock_config_change`. ALLOW: enabling in a versioning-Enabled bucket; changing the rule of a lock-enabled
    /// one. DENY: enabling in an Unversioned or Suspended bucket (`LK_OBJECT_LOCK_NOT_ENABLED`, the 409 S3 answers as
    /// `InvalidBucketState`); a lock-enabled record whose versioning is not Enabled (no record may hold one:
    /// `ERR_INTERNAL`).
    #[test]
    fn object_lock_is_enabled_only_on_a_versioned_bucket() {
        use VersioningState as S;
        let p = &PROVIDER;
        let enabled = [0xB1, 2, 2, 0, 0, 0, 1];
        assert!(p.admit_lock_config_change(None, S::Enabled).is_ok());
        assert!(
            p.admit_lock_config_change(Some(&enabled), S::Enabled)
                .is_ok()
        );
        for s in [S::Unversioned, S::Suspended] {
            assert_eq!(
                p.admit_lock_config_change(None, s).unwrap_err().code(),
                lk::LK_OBJECT_LOCK_NOT_ENABLED
            );
            assert_eq!(
                p.admit_lock_config_change(Some(&enabled), s)
                    .unwrap_err()
                    .code(),
                err::ERR_INTERNAL
            );
        }
    }

    /// `set_lock_config`. ALLOW: the bounds themselves (round-trip test). DENY: a rule outside them is
    /// `S3_XML_MALFORMED`, the code CP-021's parser gives the same document, and nothing is returned.
    #[test]
    fn a_rule_out_of_bounds_is_refused() {
        use RetentionMode::{Compliance, Governance};
        use RetentionPeriod::{Days, Years};
        let p = &PROVIDER;
        for config in [
            rule(Governance, Days(0)),
            rule(Compliance, Days(DEFAULT_RETENTION_DAYS_MAX + 1)),
            rule(Governance, Years(0)),
            rule(Compliance, Years(DEFAULT_RETENTION_YEARS_MAX + 1)),
            rule(Compliance, Days(u32::MAX)),
        ] {
            assert_eq!(
                p.set_lock_config(None, &config).unwrap_err().code(),
                s3::S3_XML_MALFORMED,
                "{config:?}"
            );
        }
    }

    /// S4.6 Object Lock retention. ALLOW: a retention in a lock-enabled bucket (with or without a default rule)
    /// round-trips beside the legal hold (setting either keeps the other), and removing both leaves no lock state.
    /// DENY: a retention in a bucket that is not lock-enabled (`LK_OBJECT_LOCK_NOT_ENABLED`, whatever its versioning:
    /// the provider sees only the bucket's field 64) and in one whose field 64 it never wrote; removing a retained
    /// version (no time is given: COMPLIANCE `LK_COMPLIANCE_IMMUTABLE`, GOVERNANCE `LK_RETENTION_ACTIVE`); malformed
    /// 10-byte states.
    #[test]
    fn a_retention_is_kept_beside_the_hold_and_blocks_removal() {
        let p = &PROVIDER;
        for enabled in [[0xB1, 0, 0, 0, 0, 0, 0], [0xB1, 2, 2, 0, 0, 0, 1]] {
            assert!(p.admit_retention(Some(&enabled)).is_ok());
        }
        assert_eq!(
            p.admit_retention(None).unwrap_err().code(),
            lk::LK_OBJECT_LOCK_NOT_ENABLED
        );
        assert_eq!(
            p.admit_retention(Some(&[0x01])).unwrap_err().code(),
            err::ERR_INTERNAL
        );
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
        // S4.6 (SEAM-06 §3.14.2): the bypass lifts GOVERNANCE only; COMPLIANCE and a hold ON never yield to it
        assert!(p.admit_removal_with(Some(&gov), true).is_ok());
        assert_eq!(
            p.admit_removal_with(Some(&gov), false).unwrap_err().code(),
            lk::LK_RETENTION_ACTIVE
        );
        assert_eq!(
            p.admit_removal_with(Some(&ret_only), true)
                .unwrap_err()
                .code(),
            lk::LK_COMPLIANCE_IMMUTABLE
        );
        let gov_held = p
            .set_legal_hold(Some(&gov), LegalHold::On)
            .unwrap()
            .unwrap();
        assert_eq!(
            p.admit_removal_with(Some(&gov_held), true)
                .unwrap_err()
                .code(),
            lk::LK_LEGAL_HOLD_ACTIVE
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
