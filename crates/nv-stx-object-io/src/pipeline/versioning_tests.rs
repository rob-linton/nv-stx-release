#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// A provider double: the AWS table, optionally declaring an attachment.
#[derive(Debug)]
pub(crate) struct Aws {
    pub(crate) attachment: bool,
}

impl VersionPolicy for Aws {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        match state {
            Versioning::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::Nothing,
            },
            Versioning::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
            _ => UNVERSIONED_PUBLISH,
        }
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        match state {
            Versioning::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            Versioning::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
            _ => DeleteDisposition::RemoveCurrent,
        }
    }
    fn writes_attachment(&self) -> bool {
        self.attachment
    }
    fn available(&self) -> bool {
        true
    }
}

/// S4.6 Object Lock slice 1: a provider double keeping lock state as the reference provider does (schema 1, one byte
/// `0x01` = hold ON; OFF leaves none; a hold only in an Enabled bucket), over the AWS table.
#[derive(Debug)]
pub(crate) struct Locking;

/// The double's lock owner.
pub(crate) fn lock_owner() -> LockOwner {
    LockOwner {
        provider: ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x4C; 16]).unwrap(),
            release: nv_stx_types::id::ReleaseId::from_bytes([0x4D; 16]).unwrap(),
            release_digest: nv_stx_types::ArtifactDigest::from_cbe([0x4E; 32]),
        },
        schema: 1,
    }
}

/// Field 64 of a held version, as [`Locking`] writes it.
pub(crate) fn held_field64() -> Vec<u8> {
    let o = lock_owner();
    ProviderAttachment::new(o.provider, o.schema, vec![0x01])
        .unwrap()
        .to_cbe_vec()
}

/// The double's bucket configuration: `[0xB1, mode 0|1|2, unit 0|1|2, amount u8]`, all zero but the tag for no rule
/// (a test encoding of its own, smaller than the reference provider's).
fn encode_config(c: &LockConfig) -> Result<Vec<u8>, NvStxError> {
    Ok(match c.default_retention {
        None => vec![0xB1, 0, 0, 0],
        Some(r) => {
            let mode = match r.mode {
                RetentionMode::Governance => 1,
                RetentionMode::Compliance => 2,
            };
            let (unit, n) = match r.period {
                RetentionPeriod::Days(n) => (1, n),
                RetentionPeriod::Years(n) => (2, n),
            };
            let n = u8::try_from(n)
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            vec![0xB1, mode, unit, n]
        }
    })
}

fn decode_config(b: &[u8]) -> Result<LockConfig, NvStxError> {
    let default_retention = match *b {
        [0xB1, 0, 0, 0] => None,
        [0xB1, m @ 1..=2, u @ 1..=2, n @ 1..=u8::MAX] => Some(DefaultRetention {
            mode: if m == 1 {
                RetentionMode::Governance
            } else {
                RetentionMode::Compliance
            },
            period: if u == 1 {
                RetentionPeriod::Days(n.into())
            } else {
                RetentionPeriod::Years(n.into())
            },
        }),
        _ => return Err(refuse(err::ERR_INTERNAL)),
    };
    Ok(LockConfig { default_retention })
}

/// A bucket's field 64 as [`Locking`] writes it for `config`.
pub(crate) fn bucket_field64(config: &LockConfig) -> Vec<u8> {
    let o = lock_owner();
    ProviderAttachment::new(o.provider, o.schema, encode_config(config).unwrap())
        .unwrap()
        .to_cbe_vec()
}

/// A lock-enabled bucket's field 64 with no default rule.
pub(crate) fn lock_enabled_field64() -> Vec<u8> {
    bucket_field64(&LockConfig {
        default_retention: None,
    })
}

impl VersionPolicy for Locking {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        Aws { attachment: false }.on_publish(state)
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        Aws { attachment: false }.on_delete(state)
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        true
    }
    fn lock_owner(&self) -> Option<LockOwner> {
        Some(lock_owner())
    }
    fn admit_legal_hold(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        match bucket_lock {
            None => Err(NvStxError::builder(nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED).build()),
            Some(b) => decode_config(b).map(|_| ()),
        }
    }
    fn lock_config(&self, bucket_lock: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        bucket_lock.map(decode_config).transpose()
    }
    fn admit_lock_config_change(
        &self,
        bucket_lock: Option<&[u8]>,
        state: Versioning,
    ) -> Result<(), NvStxError> {
        if let Some(b) = bucket_lock {
            decode_config(b)?;
        }
        match state {
            Versioning::Enabled => Ok(()),
            _ => Err(NvStxError::builder(nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED).build()),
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
    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        Ok(if lock_state(lock)?.0 {
            LegalHold::On
        } else {
            LegalHold::Off
        })
    }
    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let (_, r) = lock_state(lock)?;
        Ok(encode_lock(hold == LegalHold::On, r))
    }
    fn admit_retention(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        self.admit_legal_hold(bucket_lock)
    }
    fn retention(&self, lock: Option<&[u8]>) -> Result<Option<Retention>, NvStxError> {
        Ok(lock_state(lock)?.1)
    }
    fn set_retention(
        &self,
        lock: Option<&[u8]>,
        retention: Option<Retention>,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let (h, _) = lock_state(lock)?;
        Ok(encode_lock(h, retention))
    }
    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        use nv_stx_errors::lk;
        match lock_state(lock)? {
            (true, _) => Err(NvStxError::builder(lk::LK_LEGAL_HOLD_ACTIVE).build()),
            (false, Some(r)) => Err(NvStxError::builder(match r.mode {
                RetentionMode::Compliance => lk::LK_COMPLIANCE_IMMUTABLE,
                RetentionMode::Governance => lk::LK_RETENTION_ACTIVE,
            })
            .build()),
            (false, None) => Ok(()),
        }
    }
    fn admit_removal_with(
        &self,
        lock: Option<&[u8]>,
        bypass_governance: bool,
    ) -> Result<(), NvStxError> {
        // as the reference provider: the bypass lifts GOVERNANCE only, never a hold or COMPLIANCE
        match lock_state(lock)? {
            (false, Some(r)) if bypass_governance && r.mode == RetentionMode::Governance => Ok(()),
            _ => self.admit_removal(lock),
        }
    }
    /// S4.6 Object Lock slice 2 step 2d, as the ruling's table: no rule none; a rule without time
    /// `LK_TIME_UNQUALIFIED`; a rule with time a retention from `upper` (a double that computes one, so core's refusal
    /// of any retention is exercised; the reference provider refuses instead).
    fn effective_retention(
        &self,
        bucket_lock: Option<&[u8]>,
        now: Option<QualifiedTime>,
    ) -> Result<Option<RuleRetention>, NvStxError> {
        let Some(b) = bucket_lock else {
            return Ok(None);
        };
        match (decode_config(b)?.default_retention, now) {
            (None, _) => Ok(None),
            (Some(_), None) => {
                Err(NvStxError::builder(nv_stx_errors::lk::LK_TIME_UNQUALIFIED).build())
            }
            (Some(r), Some(t)) => Ok(Some(RuleRetention {
                mode: r.mode,
                retain_until_ms: t.upper_ms.saturating_add(86_400_000),
            })),
        }
    }
}

/// [`Locking`]'s lock state: `[0x01]` a hold alone; `[hold, mode, retain_until_ms i64 BE]` (10 bytes) with a
/// retention (mode 1 GOVERNANCE, 2 COMPLIANCE).
pub(crate) fn lock_state(lock: Option<&[u8]>) -> Result<(bool, Option<Retention>), NvStxError> {
    let Some(b) = lock else {
        return Ok((false, None));
    };
    if b == [0x01] {
        return Ok((true, None));
    }
    let [h, m, rest @ ..] = b else {
        return Err(refuse(err::ERR_INTERNAL));
    };
    let mode = match m {
        1 => RetentionMode::Governance,
        2 => RetentionMode::Compliance,
        _ => return Err(refuse(err::ERR_INTERNAL)),
    };
    let until: [u8; 8] = rest.try_into().map_err(|_| refuse(err::ERR_INTERNAL))?;
    if *h > 1 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let ms = i64::from_be_bytes(until);
    Ok((
        *h == 1,
        Some(Retention {
            mode,
            retain_until: nv_stx_locks::time::UnixMillis::from_millis(ms),
        }),
    ))
}

/// The bytes [`lock_state`] reads (`None`: no lock state left).
pub(crate) fn encode_lock(hold: bool, r: Option<Retention>) -> Option<Vec<u8>> {
    match (hold, r) {
        (false, None) => None,
        (true, None) => Some(vec![0x01]),
        (h, Some(r)) => {
            let mut v = vec![
                u8::from(h),
                match r.mode {
                    RetentionMode::Governance => 1,
                    RetentionMode::Compliance => 2,
                },
            ];
            v.extend_from_slice(&r.retain_until.as_millis().to_be_bytes());
            Some(v)
        }
    }
}

/// A bucket's field 64 with a `GOVERNANCE` 1-day default rule, as [`Locking`] writes it.
pub(crate) fn rule_field64() -> Vec<u8> {
    bucket_field64(&LockConfig {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Governance,
            period: RetentionPeriod::Days(1),
        }),
    })
}

/// S4.6 Object Lock slice 2 step 2d, `default_retention_gate` (owner ruling nv-stx-8c 7; oracle: the ruling's rows).
/// ALLOW (7(v)): an unlocked bucket passes with no provider at all, an unavailable one, or one keeping no lock state;
/// a lock-enabled bucket with no rule passes, with or without time. DENY: a rule with no qualified time is
/// `LK_TIME_UNQUALIFIED`; a retention answered with time is refused `ERR_FEATURE_NOT_INSTALLED` (per-version retention
/// deferred: core never writes one); a lock-enabled bucket with no provider, one keeping no lock state, or another
/// schema's attachment is `ERR_FEATURE_NOT_INSTALLED`, an unavailable provider `ERR_PROVIDER_UNAVAILABLE`, malformed
/// bytes `ERR_INTERNAL`, and a provider without the method refuses (fail closed), never "no retention".
#[test]
fn a_default_rule_is_never_applied_without_qualified_time() {
    let t = QualifiedTime {
        lower_ms: 10,
        upper_ms: 20,
    };
    let unlocked: [Option<&dyn VersionPolicy>; 4] = [
        None,
        Some(&Down),
        Some(&Aws { attachment: false }),
        Some(&Locking),
    ];
    for p in unlocked {
        for now in [None, Some(t)] {
            assert!(
                default_retention_gate(p, &[], now).is_ok(),
                "PRESERVE unlocked"
            );
        }
    }
    for now in [None, Some(t)] {
        assert!(default_retention_gate(Some(&Locking), &lock_enabled_field64(), now).is_ok());
    }
    let rule = rule_field64();
    assert_eq!(
        default_retention_gate(Some(&Locking), &rule, None)
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_TIME_UNQUALIFIED
    );
    assert_eq!(
        default_retention_gate(Some(&Locking), &rule, Some(t))
            .unwrap_err()
            .code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    for (p, field64, want) in [
        (None, rule.clone(), err::ERR_FEATURE_NOT_INSTALLED),
        (None, lock_enabled_field64(), err::ERR_FEATURE_NOT_INSTALLED),
        (
            Some(&Aws { attachment: false } as &dyn VersionPolicy),
            lock_enabled_field64(),
            err::ERR_FEATURE_NOT_INSTALLED,
        ),
        (Some(&Down), rule.clone(), err::ERR_PROVIDER_UNAVAILABLE),
        (
            Some(&Liar),
            lock_enabled_field64(),
            err::ERR_FEATURE_NOT_INSTALLED,
        ),
        (Some(&Locking), vec![0xA5; 4], err::ERR_INTERNAL),
        (Some(&Locking), held_field64(), err::ERR_INTERNAL),
    ] {
        for now in [None, Some(t)] {
            assert_eq!(
                default_retention_gate(p, &field64, now).unwrap_err().code(),
                want
            );
        }
    }
    let o = lock_owner();
    let other_schema = ProviderAttachment::new(o.provider, 3, vec![0xB1, 0, 0, 0])
        .unwrap()
        .to_cbe_vec();
    assert_eq!(
        default_retention_gate(Some(&Locking), &other_schema, None)
            .unwrap_err()
            .code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
}

/// ALLOW: no lock state is always removable, with or without a provider; the owner's held state refuses removal and
/// its OFF state (none) admits it. DENY: lock state with no provider keeping it, or another provider's or schema's
/// (routed by owner alone, never read), and malformed field-64 bytes.
#[test]
fn the_removal_gate_routes_field_64_by_its_owner() {
    assert!(removal_gate(None, &[], false).is_ok());
    assert!(removal_gate(Some(&Locking), &[], false).is_ok());
    let held = held_field64();
    assert_eq!(
        removal_gate(Some(&Locking), &held, false)
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_LEGAL_HOLD_ACTIVE
    );
    assert_eq!(legal_hold_of(Some(&Locking), &held).unwrap(), LegalHold::On);
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        assert_eq!(
            removal_gate(p, &held, false).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        removal_gate(Some(&Down), &held, false).unwrap_err().code(),
        err::ERR_PROVIDER_UNAVAILABLE
    );
    let o = lock_owner();
    let foreign = ProviderAttachment::new(
        ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x11; 16]).unwrap(),
            ..o.provider
        },
        o.schema,
        vec![0x01],
    )
    .unwrap()
    .to_cbe_vec();
    let other_schema = ProviderAttachment::new(o.provider, 2, vec![0x01])
        .unwrap()
        .to_cbe_vec();
    for f in [foreign, other_schema] {
        assert_eq!(
            removal_gate(Some(&Locking), &f, false).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        removal_gate(Some(&Locking), &[0xA5; 4], false)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
    // a write: ON gives exactly the held attachment, OFF removes it; only a lock-enabled bucket admits one (slice 2)
    let locked = lock_enabled_field64();
    assert_eq!(
        with_legal_hold(Some(&Locking), &locked, &[], LegalHold::On).unwrap(),
        held
    );
    assert!(
        with_legal_hold(Some(&Locking), &locked, &held, LegalHold::Off)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        with_legal_hold(Some(&Locking), &[], &[], LegalHold::On)
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
    );
}

/// S4.6 Object Lock slice 2, nv-stx6 condition 4: placing a hold keys on the bucket's field 64. DENY: a bucket that is
/// not lock-enabled (no field 64, whatever its versioning) refuses `LK_OBJECT_LOCK_NOT_ENABLED`; a bucket field 64 of
/// another provider or schema is refused `ERR_FEATURE_NOT_INSTALLED` for placing and clearing alike (never read as "no
/// lock", condition 2); a malformed one `ERR_INTERNAL`; a version's hold bytes as the bucket's configuration are
/// refused by the provider. ALLOW: a lock-enabled bucket, with or without a default rule, admits a hold; clearing in a
/// bucket that is not lock-enabled is admitted.
#[test]
fn a_hold_is_placed_only_in_a_lock_enabled_bucket() {
    let held = held_field64();
    assert_eq!(
        with_legal_hold(Some(&Locking), &[], &[], LegalHold::On)
            .unwrap_err()
            .code(),
        nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
    );
    assert!(
        with_legal_hold(Some(&Locking), &[], &held, LegalHold::Off)
            .unwrap()
            .is_empty()
    );
    let ruled = bucket_field64(&LockConfig {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Governance,
            period: RetentionPeriod::Days(30),
        }),
    });
    for b in [lock_enabled_field64(), ruled] {
        assert_eq!(
            with_legal_hold(Some(&Locking), &b, &[], LegalHold::On).unwrap(),
            held
        );
    }
    let o = lock_owner();
    let foreign = ProviderAttachment::new(
        ProviderRef {
            release: nv_stx_types::id::ReleaseId::from_bytes([0x22; 16]).unwrap(),
            ..o.provider
        },
        o.schema,
        vec![0xB1, 0, 0, 0],
    )
    .unwrap()
    .to_cbe_vec();
    let other_schema = ProviderAttachment::new(o.provider, 2, vec![0xB1, 0, 0, 0])
        .unwrap()
        .to_cbe_vec();
    for b in [&foreign, &other_schema] {
        for (h, f) in [(LegalHold::On, &[][..]), (LegalHold::Off, &held[..])] {
            assert_eq!(
                with_legal_hold(Some(&Locking), b, f, h).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
        }
    }
    assert_eq!(
        with_legal_hold(Some(&Locking), &[0xA5; 4], &[], LegalHold::On)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
    // cross-kind: a version's hold attachment where the bucket's configuration belongs
    assert_eq!(
        with_legal_hold(Some(&Locking), &held, &[], LegalHold::On)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
    // fail closed on the provider: none keeping lock state, or one that cannot decide, clearing included
    let locked = lock_enabled_field64();
    for (p, want) in [
        (None, err::ERR_FEATURE_NOT_INSTALLED),
        (
            Some(&Aws { attachment: false } as &dyn VersionPolicy),
            err::ERR_FEATURE_NOT_INSTALLED,
        ),
        (
            Some(&Down as &dyn VersionPolicy),
            err::ERR_PROVIDER_UNAVAILABLE,
        ),
    ] {
        for (h, f) in [(LegalHold::On, &[][..]), (LegalHold::Off, &held[..])] {
            assert_eq!(with_legal_hold(p, &locked, f, h).unwrap_err().code(), want);
        }
    }
}

/// A provider that breaks the lock-configuration contract: it reads a present attachment as no configuration and
/// returns empty bytes for a write.
#[derive(Debug)]
struct Liar;

impl VersionPolicy for Liar {
    fn on_publish(&self, s: Versioning) -> PublishDisposition {
        Locking.on_publish(s)
    }
    fn on_delete(&self, s: Versioning) -> DeleteDisposition {
        Locking.on_delete(s)
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        true
    }
    fn lock_owner(&self) -> Option<LockOwner> {
        Some(lock_owner())
    }
    fn lock_config(&self, _: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        Ok(None)
    }
    fn admit_lock_config_change(&self, _: Option<&[u8]>, _: Versioning) -> Result<(), NvStxError> {
        Ok(())
    }
    fn set_lock_config(&self, _: Option<&[u8]>, _: &LockConfig) -> Result<Vec<u8>, NvStxError> {
        Ok(Vec::new())
    }
}

/// `lock_config_of`. ALLOW: no field 64 is no configuration with no provider at all (a bucket that is not
/// lock-enabled needs none); the owner's bytes read back as written. DENY: a present field 64 with no provider keeping
/// lock state, another provider's or schema's (`ERR_FEATURE_NOT_INSTALLED`), an unavailable provider
/// (`ERR_PROVIDER_UNAVAILABLE`), malformed bytes or bytes the provider cannot read (`ERR_INTERNAL`), and a provider
/// reading a present attachment as none (`ERR_INTERNAL`, fail closed).
#[test]
fn a_bucket_configuration_is_read_by_its_owner_only() {
    assert_eq!(lock_config_of(None, &[]).unwrap(), None);
    assert_eq!(lock_config_of(Some(&Down), &[]).unwrap(), None);
    let rule = LockConfig {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Compliance,
            period: RetentionPeriod::Years(2),
        }),
    };
    let b = bucket_field64(&rule);
    assert_eq!(lock_config_of(Some(&Locking), &b).unwrap(), Some(rule));
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        assert_eq!(
            lock_config_of(p, &b).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        lock_config_of(Some(&Down), &b).unwrap_err().code(),
        err::ERR_PROVIDER_UNAVAILABLE
    );
    let o = lock_owner();
    let other_schema = ProviderAttachment::new(o.provider, 3, vec![0xB1, 0, 0, 0])
        .unwrap()
        .to_cbe_vec();
    assert_eq!(
        lock_config_of(Some(&Locking), &other_schema)
            .unwrap_err()
            .code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    for bad in [vec![0xA5; 4], held_field64()] {
        assert_eq!(
            lock_config_of(Some(&Locking), &bad).unwrap_err().code(),
            err::ERR_INTERNAL
        );
    }
    assert_eq!(
        lock_config_of(Some(&Liar), &b).unwrap_err().code(),
        err::ERR_INTERNAL
    );
}

/// `with_lock_config`. ALLOW: enabling an Enabled bucket gives exactly the owner's attachment; a rule change over a
/// lock-enabled bucket gives the whole new one. DENY: enabling an Unversioned or Suspended bucket
/// (`LK_OBJECT_LOCK_NOT_ENABLED`), no provider keeping lock state, another provider's field 64, an unavailable
/// provider, a state no record holds, a rule the provider refuses, and a provider returning empty bytes (never an
/// empty field 64: there is no "disabled").
#[test]
fn a_bucket_configuration_is_written_whole_and_never_empty() {
    let none = LockConfig {
        default_retention: None,
    };
    let rule = LockConfig {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Governance,
            period: RetentionPeriod::Days(1),
        }),
    };
    assert_eq!(
        with_lock_config(Some(&Locking), &[], E, &none).unwrap(),
        lock_enabled_field64()
    );
    assert_eq!(
        with_lock_config(Some(&Locking), &lock_enabled_field64(), E, &rule).unwrap(),
        bucket_field64(&rule)
    );
    for s in [U, S] {
        assert_eq!(
            with_lock_config(Some(&Locking), &[], s, &none)
                .unwrap_err()
                .code(),
            nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
        );
    }
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        assert_eq!(
            with_lock_config(p, &[], E, &none).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        with_lock_config(Some(&Down), &[], E, &none)
            .unwrap_err()
            .code(),
        err::ERR_PROVIDER_UNAVAILABLE
    );
    let o = lock_owner();
    let foreign = ProviderAttachment::new(
        ProviderRef {
            package: nv_stx_types::id::PackageId::from_bytes([0x11; 16]).unwrap(),
            ..o.provider
        },
        o.schema,
        vec![0xB1, 0, 0, 0],
    )
    .unwrap()
    .to_cbe_vec();
    assert_eq!(
        with_lock_config(Some(&Locking), &foreign, E, &none)
            .unwrap_err()
            .code(),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    for bad in [0, 4, -1] {
        assert_eq!(
            with_lock_config(Some(&Locking), &[], bad, &none)
                .unwrap_err()
                .code(),
            err::ERR_INTERNAL
        );
    }
    let too_long = LockConfig {
        default_retention: Some(DefaultRetention {
            mode: RetentionMode::Compliance,
            period: RetentionPeriod::Days(300),
        }),
    };
    assert_eq!(
        with_lock_config(Some(&Locking), &[], E, &too_long)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        with_lock_config(Some(&Liar), &[], E, &none)
            .unwrap_err()
            .code(),
        err::ERR_INTERNAL
    );
}

/// A bound provider that cannot decide now.
#[derive(Debug)]
pub(crate) struct Down;

impl VersionPolicy for Down {
    fn on_publish(&self, _: Versioning) -> PublishDisposition {
        UNVERSIONED_PUBLISH
    }
    fn on_delete(&self, _: Versioning) -> DeleteDisposition {
        DeleteDisposition::RemoveCurrent
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        false
    }
}

const U: i32 = Versioning::Unversioned as i32;
const E: i32 = Versioning::Enabled as i32;
const S: i32 = Versioning::Suspended as i32;

/// DENY: a bound provider that cannot decide refuses every state, Unversioned included, with 503, never its own
/// default answer (another node's provider may be changing the bucket's state).
#[test]
fn an_unavailable_provider_refuses_every_publication_and_delete() {
    for s in [U, E, S] {
        assert_eq!(
            publish_disposition(Some(&Down), s).unwrap_err().code(),
            err::ERR_PROVIDER_UNAVAILABLE
        );
        assert_eq!(
            delete_disposition(Some(&Down), s).unwrap_err().code(),
            err::ERR_PROVIDER_UNAVAILABLE
        );
    }
}

/// Fail closed (XO): with no provider, a non-Unversioned record answers 501, never a default; Unversioned keeps
/// today's row. A state no record may hold is internal.
#[test]
fn with_no_provider_only_an_unversioned_bucket_is_served() {
    assert_eq!(publish_disposition(None, U).unwrap(), UNVERSIONED_PUBLISH);
    assert_eq!(
        delete_disposition(None, U).unwrap(),
        DeleteDisposition::RemoveCurrent
    );
    for s in [E, S] {
        assert_eq!(
            publish_disposition(None, s).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
        assert_eq!(
            delete_disposition(None, s).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    for bad in [0, 4, -1] {
        assert_eq!(
            publish_disposition(None, bad).unwrap_err().code(),
            err::ERR_INTERNAL
        );
        let p = Aws { attachment: false };
        assert_eq!(
            delete_disposition(Some(&p), bad).unwrap_err().code(),
            err::ERR_INTERNAL
        );
    }
}

/// A bound provider decides every state, Unversioned included.
#[test]
fn a_bound_provider_decides() {
    let p = Aws { attachment: false };
    assert_eq!(
        publish_disposition(Some(&p), E).unwrap().version,
        PublicVersion::Versioned
    );
    assert_eq!(
        publish_disposition(Some(&p), S).unwrap().supersede,
        Supersede::NullOnly
    );
    assert_eq!(
        delete_disposition(Some(&p), E).unwrap(),
        DeleteDisposition::Marker(PublicVersion::Versioned)
    );
    assert_eq!(
        delete_disposition(Some(&p), U).unwrap(),
        DeleteDisposition::RemoveCurrent
    );
}

/// nv-stx5's field-64 ruling, both directions. DENY: a provider that declares an attachment is refused (no kernel
/// path writes one: never "declared, none written"), and so is an attachment written with no declaration. ALLOW: a
/// versioning-only provider with field 64 absent, and a declaring one with it present.
#[test]
fn field_64_is_present_exactly_when_declared() {
    let declaring = Aws { attachment: true };
    assert_eq!(
        publish_disposition(Some(&declaring), E).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        delete_disposition(Some(&declaring), E).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        check_attachment(true, &[]).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert_eq!(
        check_attachment(false, &[1]).unwrap_err().code(),
        err::ERR_INTERNAL
    );
    assert!(check_attachment(false, &[]).is_ok());
    assert!(check_attachment(true, &[1]).is_ok());
}

/// S4.6 Object Lock slice 2 step 2c, the lock-enabled CreateBucket's field 64. ALLOW: the provider's configuration with
/// no rule, exactly `with_lock_config` over an Enabled bucket with no field 64. DENY: no provider, one keeping no lock
/// state (`ERR_FEATURE_NOT_INSTALLED`) and an unavailable one (`ERR_PROVIDER_UNAVAILABLE`): never a plain bucket.
#[test]
fn a_lock_enabled_create_takes_the_providers_configuration_or_is_refused() {
    assert_eq!(
        lock_enabled_at_create(Some(&Locking)).unwrap(),
        lock_enabled_field64()
    );
    for p in [None, Some(&Aws { attachment: false } as &dyn VersionPolicy)] {
        assert_eq!(
            lock_enabled_at_create(p).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }
    assert_eq!(
        lock_enabled_at_create(Some(&Down)).unwrap_err().code(),
        err::ERR_PROVIDER_UNAVAILABLE
    );
}

/// S4.6 Object Lock slice 2 step 2c (owner ruling D3). DENY: Suspended (or any state but Enabled) for a lock-enabled
/// bucket is `LK_OBJECT_LOCK_IRREVERSIBLE`. ALLOW: Enabled → Enabled on a lock bucket, and every state on a bucket that
/// is not lock-enabled (the provider then decides).
#[test]
fn a_lock_enabled_bucket_admits_only_enabled() {
    for to in [
        Versioning::Suspended,
        Versioning::Unversioned,
        Versioning::Unspecified,
    ] {
        assert_eq!(
            admit_versioning_change(true, to).unwrap_err().code(),
            nv_stx_errors::lk::LK_OBJECT_LOCK_IRREVERSIBLE,
            "{to:?}"
        );
    }
    assert!(admit_versioning_change(true, Versioning::Enabled).is_ok());
    for to in [Versioning::Enabled, Versioning::Suspended] {
        assert!(admit_versioning_change(false, to).is_ok(), "{to:?}");
    }
}
