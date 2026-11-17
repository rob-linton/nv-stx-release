//! SEAM-06 §3.14.2 "Retention change rules" (`retention::evaluate_retention_change`), the setting half of
//! PutObjectRetention (TrustedTime T3; design note §4: "Setting rule against `upper`; COMPLIANCE never shortened;
//! GOVERNANCE shortened only with the bypass permission and the literal `true`"). A pure rule: no I/O, no clock.
//!
//! - **Pure extension** (a date at or after the current one, in the same or a stronger mode; GOVERNANCE → COMPLIANCE
//!   is strengthening, OD-LK-12 interim): allowed with `s3:PutObjectRetention` alone, even with time unqualified
//!   (it needs no "now").
//! - **Every other change needs qualified time** (`LK_TIME_UNQUALIFIED`, retryable, otherwise). The current retention
//!   counts as expired only when `qualified.lower ≥ retain_until` (INV-LK-35: the protective side); a new explicit
//!   date must exceed `qualified.upper` (§3.15.4 setting rule).
//! - **Active COMPLIANCE** is never removed, shortened or weakened to GOVERNANCE (`LK_COMPLIANCE_IMMUTABLE`, INV-LK-23).
//! - **Active GOVERNANCE** is shortened, removed or replaced only with both `s3:BypassGovernanceRetention` and the
//!   exact header `x-amz-bypass-governance-retention: true` (INV-LK-24, INV-S3-26): one of the two is
//!   `LK_BYPASS_NOT_PERMITTED`, neither is `LK_RETENTION_ACTIVE` (§3.14.3).
//!
//! The caller passes `now` as `Ok` only when its `RetentionExpiryBlock` view is fresh and inactive (§3.15.4 expiry
//! rule); a blocked or stale view is `Err`, so nothing is ever judged expired under it.

use crate::time::{QualifiedNow, TimeUnavailable, UnixMillis};

/// The retention mode (§3.14.1). COMPLIANCE is the stronger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mode {
    /// Weakened only with the bypass permission and header.
    Governance,
    /// Never weakened while active.
    Compliance,
}

/// A version's retention (§3.14.1 `retention`, without its `source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Retention {
    /// The mode.
    pub mode: Mode,
    /// Protected until this instant (absolute; survives backup and restore unchanged).
    pub retain_until: UnixMillis,
}

/// The caller's SEAM-14 decisions for this request, plus the S3 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RetentionAuthz {
    /// `s3:PutObjectRetention` was allowed.
    pub may_put_retention: bool,
    /// `s3:BypassGovernanceRetention` was allowed.
    pub may_bypass_governance: bool,
    /// The request carries exactly `x-amz-bypass-governance-retention: true` (SEAM-07 parses the literal).
    pub bypass_header: bool,
}

/// Why a retention change is refused; each names its SEAM-06 §6 code (or the S3 answer where §6 has none).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetentionRefusal {
    /// `s3:PutObjectRetention` was denied (SEAM-14's denial, 403 `AccessDenied`).
    NotAuthorized,
    /// The change needs qualified time and there is none (`LK_TIME_UNQUALIFIED`).
    TimeUnqualified,
    /// The new date does not exceed `qualified.upper` (S3 400 `InvalidArgument`: the date must be in the future).
    DateNotInFuture,
    /// Active COMPLIANCE would be removed, shortened or weakened (`LK_COMPLIANCE_IMMUTABLE`).
    ComplianceImmutable,
    /// Active GOVERNANCE would be weakened with exactly one of the bypass permission and header
    /// (`LK_BYPASS_NOT_PERMITTED`).
    BypassNotPermitted,
    /// Active GOVERNANCE would be weakened with neither (`LK_RETENTION_ACTIVE`).
    RetentionActive,
}

/// True when `req` keeps or raises both the date and the mode of `cur`.
fn is_extension(cur: &Retention, req: Option<&Retention>) -> bool {
    req.is_some_and(|r| r.retain_until >= cur.retain_until && r.mode >= cur.mode)
}

/// The retention after setting `req` (`None` removes it) on a version whose retention is `cur`.
///
/// # Errors
/// [`RetentionRefusal`] naming the first rule the change breaks; nothing changes on a refusal.
pub fn evaluate_retention_change(
    cur: Option<&Retention>,
    req: Option<&Retention>,
    authz: &RetentionAuthz,
    now: Result<&QualifiedNow, TimeUnavailable>,
) -> Result<Option<Retention>, RetentionRefusal> {
    if !authz.may_put_retention {
        return Err(RetentionRefusal::NotAuthorized);
    }
    if cur.is_some_and(|c| is_extension(c, req)) {
        // no "now" needed: protection only grows. With qualified time a date already possibly reached is still
        // refused, as S3 and MinIO refuse it (review M1, XO ruling of 11 November 2026)
        if req.is_some_and(|r| now.is_ok_and(|n| n.possibly_reached(r.retain_until))) {
            return Err(RetentionRefusal::DateNotInFuture);
        }
        return Ok(req.copied());
    }
    let now = now.map_err(|_| RetentionRefusal::TimeUnqualified)?;
    if let Some(c) = cur.filter(|c| !now.definitely_reached(c.retain_until)) {
        match c.mode {
            Mode::Compliance => return Err(RetentionRefusal::ComplianceImmutable),
            Mode::Governance => match (authz.may_bypass_governance, authz.bypass_header) {
                (true, true) => {}
                (false, false) => return Err(RetentionRefusal::RetentionActive),
                _ => return Err(RetentionRefusal::BypassNotPermitted),
            },
        }
    }
    if req.is_some_and(|r| now.possibly_reached(r.retain_until)) {
        return Err(RetentionRefusal::DateNotInFuture);
    }
    Ok(req.copied())
}

/// The length of a SEAM-15 `KeyRef v1` (the bytes RecordDirectory `0x22` and SupersedingEnvelope `0x26` store).
pub const KEY_REF_V1_LEN: usize = 96;

/// SEAM-06 §3.18 `KeyRetentionClearance` (key-destruction row): the kernel's statement that, in one SEAM-03 snapshot,
/// nothing retained depends on one exact SEAM-15 `KeyRef`. nv-stx-kms refuses a destroy unless a current clearance
/// covers that `KeyRef` (SEAM-22 §3.20 guard 2). Built only by the metadata provider's issuer, after every check.
// SEAM-06 INV-LK-45: one exact KeyRef (authority, domain, purpose, key ID and version), never a namespace or a bare
// version number
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyRetentionClearance {
    /// The SEAM-15 `KeyRef v1` bytes the clearance covers, exactly as RecordDirectory stores them.
    pub key_ref: [u8; KEY_REF_V1_LEN],
    /// The highest `ProtectionGeneration` change the check observed; 0 when it observed none.
    pub checked_protection_generation_watermark: u64,
    /// The SEAM-03 snapshot timestamp every dependency read of the check was taken at.
    pub computed_at_commit_ts: u64,
    /// The issuing kernel (node and role; SEAM-02).
    pub issued_by: nv_stx_types::ServiceInstanceRef,
}

/// Why no [`KeyRetentionClearance`] is issued (the names nv-stx-kms's destroy guard maps 1:1). Every refusal is
/// fail-closed: the key version stays.
// SEAM-06 INV-LK-45: any dependency, and any doubt, refuses
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClearanceRefusal {
    /// A SEAM-24 `BackupKeyDependency` (`0xB0` kind `0x0B`) row names the key version.
    BackupDependency,
    /// The namespace's backup coverage is unknown (no or an unreadable coverage row): retryable after a backfill.
    BackupCoverageUnknown,
    /// A live RecordDirectory entry, or a SupersedingEnvelope, is wrapped under the key.
    RetainedRecords,
    /// The namespace's `protection_state` is `uncertain`, or the check could not decide (a read or decode failure, or a
    /// scan over its bound).
    Uncertain,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::time::{TimeEvidenceId, TimeState};
    use nv_stx_types::generation::TimePolicyGeneration;
    use nv_stx_types::id::NodeId;

    const LOWER: i64 = 1_000_000;
    const UPPER: i64 = 1_000_040;

    fn now() -> QualifiedNow {
        QualifiedNow::new(
            UnixMillis::from_millis(LOWER),
            UnixMillis::from_millis(UPPER),
            TimePolicyGeneration::new(1).unwrap(),
            TimeEvidenceId::new(1).unwrap(),
            NodeId::from_bytes([7; 16]).unwrap(),
        )
        .unwrap()
    }

    const UNQUALIFIED: TimeUnavailable = TimeUnavailable {
        state: TimeState::Unqualified,
    };

    fn ret(mode: Mode, until: i64) -> Retention {
        Retention {
            mode,
            retain_until: UnixMillis::from_millis(until),
        }
    }

    const PUT: RetentionAuthz = RetentionAuthz {
        may_put_retention: true,
        may_bypass_governance: false,
        bypass_header: false,
    };
    const BYPASS: RetentionAuthz = RetentionAuthz {
        may_put_retention: true,
        may_bypass_governance: true,
        bypass_header: true,
    };

    fn set(
        cur: Option<Retention>,
        req: Option<Retention>,
        authz: RetentionAuthz,
        qualified: bool,
    ) -> Result<Option<Retention>, RetentionRefusal> {
        let n = now();
        let t = if qualified { Ok(&n) } else { Err(UNQUALIFIED) };
        evaluate_retention_change(cur.as_ref(), req.as_ref(), &authz, t)
    }

    use Mode::{Compliance as C, Governance as G};

    /// ALLOW: a first retention with a future date; extensions (date and mode) with time unqualified; a change on an
    /// expired retention; removing nothing.
    #[test]
    fn allow_setting_extending_and_replacing_an_expired_retention() {
        let future = ret(G, UPPER + 1);
        assert_eq!(set(None, Some(future), PUT, true), Ok(Some(future)));
        assert_eq!(set(None, None, PUT, true), Ok(None));
        for (cur, req) in [
            (ret(G, 5_000_000), ret(G, 5_000_000)),
            (ret(G, 5_000_000), ret(G, 6_000_000)),
            (ret(G, 5_000_000), ret(C, 5_000_000)),
            (ret(C, 5_000_000), ret(C, 6_000_000)),
        ] {
            assert_eq!(
                set(Some(cur), Some(req), PUT, false),
                Ok(Some(req)),
                "{cur:?} -> {req:?}"
            );
        }
        // expired (lower >= retain_until): any change, COMPLIANCE included, with a future date or removal
        let expired = ret(C, LOWER);
        assert_eq!(set(Some(expired), None, PUT, true), Ok(None));
        let g = ret(G, UPPER + 10);
        assert_eq!(set(Some(expired), Some(g), PUT, true), Ok(Some(g)));
    }

    /// DENY: COMPLIANCE is never shortened, removed or weakened while active, bypass or not (INV-LK-23).
    #[test]
    fn deny_weakening_active_compliance_even_with_bypass() {
        let cur = ret(C, 5_000_000);
        for req in [Some(ret(C, 4_000_000)), Some(ret(G, 9_000_000)), None] {
            assert_eq!(
                set(Some(cur), req, BYPASS, true),
                Err(RetentionRefusal::ComplianceImmutable),
                "{req:?}"
            );
        }
        // the uncertainty interval counts against expiry: retain_until inside (lower, upper] is still active
        let edge = ret(C, LOWER + 1);
        assert_eq!(
            set(Some(edge), None, BYPASS, true),
            Err(RetentionRefusal::ComplianceImmutable)
        );
    }

    /// DENY + ALLOW (INV-LK-24, INV-S3-26): weakening active GOVERNANCE needs both the bypass permission and the
    /// header; one is LK_BYPASS_NOT_PERMITTED, neither LK_RETENTION_ACTIVE; both allow shortening and removal.
    #[test]
    fn governance_weakens_only_with_both_bypass_permission_and_header() {
        let cur = ret(G, 5_000_000);
        let shorter = ret(G, 4_000_000);
        let perm_only = RetentionAuthz {
            bypass_header: false,
            ..BYPASS
        };
        let header_only = RetentionAuthz {
            may_bypass_governance: false,
            ..BYPASS
        };
        for req in [Some(shorter), None] {
            assert_eq!(
                set(Some(cur), req, PUT, true),
                Err(RetentionRefusal::RetentionActive)
            );
            assert_eq!(
                set(Some(cur), req, perm_only, true),
                Err(RetentionRefusal::BypassNotPermitted)
            );
            assert_eq!(
                set(Some(cur), req, header_only, true),
                Err(RetentionRefusal::BypassNotPermitted)
            );
            assert_eq!(set(Some(cur), req, BYPASS, true), Ok(req));
        }
        // COMPLIANCE with an earlier date is not an extension: it weakens governance's date
        assert_eq!(
            set(Some(cur), Some(ret(C, 4_000_000)), PUT, true),
            Err(RetentionRefusal::RetentionActive)
        );
    }

    /// DENY: no PutObjectRetention permission; a change needing "now" without qualified time; a date not after
    /// `qualified.upper` (the setting rule's protective side), even with bypass.
    #[test]
    fn deny_without_permission_time_or_a_future_date() {
        let req = ret(G, UPPER + 1);
        let none = RetentionAuthz::default();
        assert_eq!(
            set(None, Some(req), none, true),
            Err(RetentionRefusal::NotAuthorized)
        );
        assert_eq!(
            set(
                Some(ret(G, 5_000_000)),
                Some(ret(G, 6_000_000)),
                none,
                false
            ),
            Err(RetentionRefusal::NotAuthorized)
        );
        assert_eq!(
            set(None, Some(req), PUT, false),
            Err(RetentionRefusal::TimeUnqualified)
        );
        assert_eq!(
            set(Some(ret(G, 5_000_000)), None, BYPASS, false),
            Err(RetentionRefusal::TimeUnqualified)
        );
        for until in [UPPER, LOWER, 0] {
            assert_eq!(
                set(None, Some(ret(C, until)), PUT, true),
                Err(RetentionRefusal::DateNotInFuture),
                "{until}"
            );
        }
        assert_eq!(
            set(Some(ret(G, 5_000_000)), Some(ret(G, UPPER)), BYPASS, true),
            Err(RetentionRefusal::DateNotInFuture)
        );
    }

    /// DENY (review M1): an "extension" of an expired retention to a date at or before now is refused with time
    /// qualified, as S3 and MinIO refuse it. PRESERVE: the same extension with time unqualified needs no "now" and is
    /// allowed, and an extension to a future date still is.
    #[test]
    fn deny_extending_to_a_date_already_reached() {
        let expired = ret(G, LOWER - 10);
        for until in [LOWER - 5, LOWER, UPPER] {
            assert_eq!(
                set(Some(expired), Some(ret(G, until)), PUT, true),
                Err(RetentionRefusal::DateNotInFuture),
                "{until}"
            );
        }
        let past = ret(C, LOWER);
        assert_eq!(set(Some(expired), Some(past), PUT, false), Ok(Some(past)));
        let future = ret(G, UPPER + 1);
        assert_eq!(
            set(Some(expired), Some(future), PUT, true),
            Ok(Some(future))
        );
    }
}
