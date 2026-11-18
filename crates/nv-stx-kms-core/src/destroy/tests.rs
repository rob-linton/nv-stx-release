//! Unit tests of the destruction guards (SEAM-22 §3.20; WP-D3-14 task 6 slice 1; CT-KMS-19 unit part): the full
//! guard set passes at each phase (allow), each guard failing alone refuses with its number and code (deny), and with
//! several failing the lowest number is reported.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::registry::KeyPurpose;
use nv_stx_locks::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::{
    KeyAuthorityId, KeyId, NamespaceId, NodeId, PrincipalId, SecurityDomainId, TenantId,
};
use nv_stx_types::scope::NamespaceScope;

use super::*;

// ---- fixtures -----------------------------------------------------------------------------------------------

const T0: i64 = 1_793_577_600_000;
const COOLING_MS: i64 = 7 * 86_400_000;
const PHASES: [DestroyPhase; 3] = [
    DestroyPhase::Request,
    DestroyPhase::CoolingEnded,
    DestroyPhase::ProviderDestroy,
];
const ALL_STATES: [KeyVersionState; 6] = [
    KeyVersionState::Active,
    KeyVersionState::DecryptOnly,
    KeyVersionState::Retired,
    KeyVersionState::Revoked,
    KeyVersionState::DestroyPending,
    KeyVersionState::Destroyed,
];

fn scope_of(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x7e; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
    }
}
fn scope() -> NamespaceScope {
    scope_of(0x55)
}
fn kref_in(scope: NamespaceScope, kid: u8, v: u64) -> KeyRef {
    let domain = KeyDomain::new(
        scope,
        Some(SecurityDomainId::from_bytes([0x5d; 16]).unwrap()),
        KeyPurpose::ObjectRecord,
    )
    .unwrap();
    KeyRef::new(
        KeyAuthorityId::from_bytes([0x0a; 16]).unwrap(),
        domain,
        KeyId::from_bytes([kid; 16]).unwrap(),
        KeyVersion::new(v).unwrap(),
    )
}
fn key() -> KeyRef {
    kref_in(scope(), 0x6b, 3)
}
fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}
fn requester() -> PrincipalId {
    principal(0xa0)
}
fn admin(n: u8) -> PrincipalId {
    principal(0xb0 + n)
}
fn at(lower: i64, upper: i64) -> QualifiedNow {
    QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(upper),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(42).unwrap(),
        NodeId::from_bytes([0x11; 16]).unwrap(),
    )
    .unwrap()
}
fn clearance_for(key: KeyRef) -> KeyRetentionClearanceView {
    KeyRetentionClearanceView {
        namespace: *key.domain().scope(),
        key_version: key,
        checked_protection_generation_watermark: 17,
        data_backups: crate::destroy::BackupDependencyRead::None,
    }
}

/// Facts on which every guard passes at `phase`: the request at `T0` with no cooling elapsed, the later phases one
/// minute after the 7-day period ended (the version then `DestroyPending`).
fn allow(phase: DestroyPhase) -> DestroyFacts {
    let (state, now) = match phase {
        DestroyPhase::Request => (KeyVersionState::Retired, at(T0, T0 + 50)),
        DestroyPhase::CoolingEnded | DestroyPhase::ProviderDestroy => (
            KeyVersionState::DestroyPending,
            at(T0 + COOLING_MS + 60_000, T0 + COOLING_MS + 60_050),
        ),
    };
    DestroyFacts {
        key: key(),
        state,
        clearance: Ok(clearance_for(key())),
        data_backup_dependencies: 0,
        retained_kms_backups: 0,
        tagged_descriptor_refs: None,
        // the last lease's bound is one second before the request
        leases_possibly_live_until: Some(UnixMillis::from_millis(T0 - 1_000)),
        requester: requester(),
        approvers: vec![admin(1), admin(2)],
        required_approvals: DESTROY_APPROVALS_DEFAULT,
        retention_strict: false,
        requested_at: UnixMillis::from_millis(T0),
        cooling_days: COOLING_DAYS_DEFAULT,
        now: Some(now),
        reason: DestroyReason::Stated(RevocationReason::OperatorRequest),
    }
}

/// A state guard 1 refuses at `phase`.
fn bad_state(phase: DestroyPhase) -> KeyVersionState {
    match phase {
        DestroyPhase::Request => KeyVersionState::Active,
        DestroyPhase::CoolingEnded | DestroyPhase::ProviderDestroy => KeyVersionState::Retired,
    }
}

/// Breaks guard `n` (1-8) and only it.
fn break_guard(f: &mut DestroyFacts, phase: DestroyPhase, n: u8) {
    match n {
        1 => f.state = bad_state(phase),
        2 => f.clearance = Err(ClearanceRefusal::NotIssued),
        3 => f.data_backup_dependencies = 1,
        4 => {
            f.leases_possibly_live_until = Some(UnixMillis::from_millis(T0 + 10 * COOLING_MS));
        }
        5 => f.approvers = vec![admin(1)],
        6 => f.retention_strict = true,
        7 => f.cooling_days = 0,
        8 => f.reason = DestroyReason::Billing,
        _ => panic!("no guard {n}"),
    }
}

#[track_caller]
fn refused(phase: DestroyPhase, f: &DestroyFacts, guard: u8, code: &str) -> DestroyRefusal {
    let r = evaluate(phase, f).expect_err("refused");
    assert_eq!(r.guard(), guard, "{phase:?}: {r:?}");
    assert_eq!(r.as_str(), code, "{phase:?}: {r:?}");
    r
}

// ---- allow ----------------------------------------------------------------------------------------------------

#[test]
fn every_guard_passes_at_each_phase() {
    for phase in PHASES {
        assert_eq!(evaluate(phase, &allow(phase)), Ok(()), "{phase:?}");
    }
}

#[test]
fn request_passes_before_any_cooling_has_elapsed() {
    let mut f = allow(DestroyPhase::Request);
    // requested now, cooling not elapsed: guard 7 holds only after the request
    f.requested_at = UnixMillis::from_millis(T0);
    assert_eq!(evaluate(DestroyPhase::Request, &f), Ok(()));
    // and the same facts at completion are refused by guard 7 alone (state aside)
    f.state = KeyVersionState::DestroyPending;
    refused(DestroyPhase::CoolingEnded, &f, 7, "KMS_STATE_CONFLICT");
}

#[test]
fn no_lease_record_and_no_trusted_time_still_passes_at_request() {
    let mut f = allow(DestroyPhase::Request);
    f.leases_possibly_live_until = None;
    f.now = None;
    assert_eq!(evaluate(DestroyPhase::Request, &f), Ok(()));
}

// ---- guard 1: version state -------------------------------------------------------------------------------------

#[test]
fn guard_1_request_needs_retired_or_revoked() {
    for s in ALL_STATES {
        let mut f = allow(DestroyPhase::Request);
        f.state = s;
        let r = evaluate(DestroyPhase::Request, &f);
        if matches!(s, KeyVersionState::Retired | KeyVersionState::Revoked) {
            assert_eq!(r, Ok(()), "{s:?}");
        } else {
            let e = refused(DestroyPhase::Request, &f, 1, "KMS_STATE_CONFLICT");
            assert_eq!(e, DestroyRefusal::VersionState(s));
        }
    }
}

#[test]
fn guard_1_completion_needs_destroy_pending() {
    // a version back in Retired had its destruction cancelled; Revoked never had an intent
    for phase in [DestroyPhase::CoolingEnded, DestroyPhase::ProviderDestroy] {
        for s in ALL_STATES {
            let mut f = allow(phase);
            f.state = s;
            if s == KeyVersionState::DestroyPending {
                assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?} {s:?}");
            } else {
                let e = refused(phase, &f, 1, "KMS_STATE_CONFLICT");
                assert_eq!(e, DestroyRefusal::VersionState(s));
            }
        }
    }
}

// ---- guard 2: retention clearance -------------------------------------------------------------------------------

#[test]
fn guard_2_needs_a_clearance_for_this_exact_key_ref() {
    for phase in PHASES {
        let mut f = allow(phase);
        f.clearance = Err(ClearanceRefusal::NotIssued);
        assert_eq!(
            refused(phase, &f, 2, "KMS_RETENTION_BLOCKED"),
            DestroyRefusal::NoClearance
        );

        let others = [
            // another version of the same key
            clearance_for(kref_in(scope(), 0x6b, 2)),
            // another key at the same version number
            clearance_for(kref_in(scope(), 0x6c, 3)),
            // the same key ID and version in another namespace
            clearance_for(kref_in(scope_of(0x56), 0x6b, 3)),
            // the right KeyRef, computed for another namespace
            KeyRetentionClearanceView {
                namespace: scope_of(0x56),
                ..clearance_for(key())
            },
        ];
        for c in others {
            let mut f = allow(phase);
            f.clearance = Ok(c);
            assert_eq!(
                refused(phase, &f, 2, "KMS_RETENTION_BLOCKED"),
                DestroyRefusal::ClearanceMismatch,
                "{phase:?} {c:?}"
            );
        }
    }
}

// ---- guard 3: backup dependencies -------------------------------------------------------------------------------

#[test]
fn guard_3_refuses_any_backup_dependency() {
    for phase in PHASES {
        for (data, kms) in [(1, 0), (0, 1), (4, 2)] {
            let mut f = allow(phase);
            f.data_backup_dependencies = data;
            f.retained_kms_backups = kms;
            assert_eq!(
                refused(phase, &f, 3, "KMS_BACKUP_DEPENDENCY"),
                DestroyRefusal::BackupDependency {
                    data_backups: data,
                    kms_backups: kms
                }
            );
        }
    }
}

/// SEAM-06 §3.18 (nv-stx8's ruling, 17 Nov 2026): a dependency means no clearance, and the issuer names why. Guard 2
/// refuses every cause; a backup dependency, or one that cannot be read, keeps `KMS_BACKUP_DEPENDENCY` (CT-BAK-45, no
/// override); retained records and `uncertain` are `KMS_RETENTION_BLOCKED`; no answer at all is `NoClearance`.
#[test]
fn guard_2_deny_every_clearance_refusal_cause_with_its_code() {
    let cases = [
        (ClearanceRefusal::BackupDependency, "KMS_BACKUP_DEPENDENCY"),
        (
            ClearanceRefusal::BackupCoverageUnknown,
            "KMS_BACKUP_DEPENDENCY",
        ),
        (ClearanceRefusal::RetainedRecords, "KMS_RETENTION_BLOCKED"),
        (ClearanceRefusal::Uncertain, "KMS_RETENTION_BLOCKED"),
    ];
    for phase in PHASES {
        for (cause, code) in cases {
            let mut f = allow(phase);
            f.clearance = Err(cause);
            assert_eq!(
                refused(phase, &f, 2, code),
                DestroyRefusal::ClearanceRefused(cause),
                "{phase:?}"
            );
            let r = evaluate_except_approvals(phase, &f).expect_err("refused");
            assert_eq!((r.guard(), r.as_str()), (2, code), "{phase:?} {cause:?}");
        }
        let mut f = allow(phase);
        f.clearance = Err(ClearanceRefusal::NotIssued);
        assert_eq!(
            refused(phase, &f, 2, "KMS_RETENTION_BLOCKED"),
            DestroyRefusal::NoClearance
        );
        // allow: an issued clearance with no dependency
        assert_eq!(evaluate(phase, &allow(phase)), Ok(()), "{phase:?}");
    }
}

/// SEAM-22 §3.20 guard 3, defence in depth: an issued clearance only ever says `data_backups: None`; any other value
/// refuses (never passes). The clearance issuer's CP-019 read (SEAM-24 §3.12.1): deny when a `BackupKeyDependency` row
/// names the version or the read is unknown, at every phase and on the approvals path too; allow when it found none.
#[test]
fn guard_3_deny_a_found_or_unknown_backup_read_allow_none() {
    for phase in PHASES {
        let with = |read| {
            let mut f = allow(phase);
            f.clearance = Ok(KeyRetentionClearanceView {
                data_backups: read,
                ..clearance_for(key())
            });
            f
        };
        // deny: a dependency row exists, so destroy is refused (no override)
        let found = with(BackupDependencyRead::Found);
        assert_eq!(
            refused(phase, &found, 3, "KMS_BACKUP_DEPENDENCY"),
            DestroyRefusal::BackupDependency {
                data_backups: 1,
                kms_backups: 0
            }
        );
        assert!(
            evaluate_except_approvals(phase, &found).is_err(),
            "{phase:?}"
        );
        // deny: the read is unknown (no coverage row, or a row that does not read): refused, never passed
        let unknown = with(BackupDependencyRead::Unknown);
        assert_eq!(
            refused(phase, &unknown, 3, "KMS_BACKUP_DEPENDENCY"),
            DestroyRefusal::BackupDependencyUnknown
        );
        assert!(
            evaluate_except_approvals(phase, &unknown).is_err(),
            "{phase:?}"
        );
        // allow: no row, so destroy is allowed
        assert_eq!(
            evaluate(phase, &with(BackupDependencyRead::None)),
            Ok(()),
            "{phase:?}"
        );
    }
}

// ---- guard 4: possibly-live leases ------------------------------------------------------------------------------

#[test]
fn guard_4_refuses_a_possibly_live_lease() {
    for phase in PHASES {
        let lower = allow(phase).now.unwrap().lower().as_millis();
        let upper = allow(phase).now.unwrap().upper().as_millis();
        // bound after now, bound equal to now's lower bound (§3.10: live until lower *passes* the bound), and bound
        // inside the uncertainty interval
        for bound in [upper + 1, lower, lower + 1] {
            let mut f = allow(phase);
            f.leases_possibly_live_until = Some(UnixMillis::from_millis(bound));
            assert_eq!(
                refused(phase, &f, 4, "KMS_LIVE_LEASES"),
                DestroyRefusal::LiveLeases,
                "{phase:?} bound {bound}"
            );
        }
        // the first instant the lower bound has passed
        let mut f = allow(phase);
        f.leases_possibly_live_until = Some(UnixMillis::from_millis(lower - 1));
        assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?}");
    }
}

#[test]
fn guard_4_without_trusted_time_every_lease_is_possibly_live() {
    let mut f = allow(DestroyPhase::Request);
    f.now = None;
    assert_eq!(
        refused(DestroyPhase::Request, &f, 4, "KMS_LIVE_LEASES"),
        DestroyRefusal::LiveLeases
    );
}

// ---- guard 5: approvals -----------------------------------------------------------------------------------------

#[test]
fn guard_5_counts_distinct_approvers_other_than_the_requester() {
    let cases: [(Vec<PrincipalId>, u32); 4] = [
        (vec![admin(1)], 1),              // too few
        (vec![requester(), admin(1)], 1), // the requester's own approval does not count
        (vec![admin(1), admin(1)], 1),    // a duplicate counts once
        (vec![], 0),                      // none
    ];
    for phase in PHASES {
        for (approvers, counted) in &cases {
            let mut f = allow(phase);
            f.approvers = approvers.clone();
            assert_eq!(
                refused(phase, &f, 5, "KMS_APPROVAL_REQUIRED"),
                DestroyRefusal::ApprovalRequired {
                    counted: *counted,
                    required: 2
                },
                "{phase:?} {approvers:?}"
            );
        }
        // the requester's approval beside two others is ignored, not refused
        let mut f = allow(phase);
        f.approvers = vec![admin(2), requester(), admin(1), admin(2)];
        assert_eq!(evaluate(phase, &f), Ok(()));
    }
}

#[test]
fn guard_5_follows_the_policy_count_and_refuses_zero() {
    let mut f = allow(DestroyPhase::Request);
    f.required_approvals = 3;
    assert_eq!(
        refused(DestroyPhase::Request, &f, 5, "KMS_APPROVAL_REQUIRED"),
        DestroyRefusal::ApprovalRequired {
            counted: 2,
            required: 3
        }
    );
    f.approvers.push(admin(3));
    assert_eq!(evaluate(DestroyPhase::Request, &f), Ok(()));

    // a policy requiring no approval cannot let the requester destroy alone
    let mut f = allow(DestroyPhase::Request);
    f.required_approvals = 0;
    refused(DestroyPhase::Request, &f, 5, "KMS_APPROVAL_REQUIRED");
}

// ---- guard 6: strict retention ----------------------------------------------------------------------------------

#[test]
fn guard_6_refuses_under_retention_strict() {
    for phase in PHASES {
        let mut f = allow(phase);
        f.retention_strict = true;
        assert_eq!(
            refused(phase, &f, 6, "KMS_RETENTION_BLOCKED"),
            DestroyRefusal::RetentionStrict
        );
    }
}

// ---- guard 7: cooling period ------------------------------------------------------------------------------------

#[test]
fn guard_7_refuses_before_cooling_has_elapsed() {
    let end = T0 + COOLING_MS;
    for phase in [DestroyPhase::CoolingEnded, DestroyPhase::ProviderDestroy] {
        // well before, one millisecond before, and an interval that straddles the end
        for (lower, upper) in [(T0 + 1, T0 + 2), (end - 1, end - 1), (end - 1, end + 100)] {
            let mut f = allow(phase);
            f.now = Some(at(lower, upper));
            f.leases_possibly_live_until = None;
            assert_eq!(
                refused(phase, &f, 7, "KMS_STATE_CONFLICT"),
                DestroyRefusal::CoolingPending,
                "{phase:?} [{lower}, {upper}]"
            );
        }
        // exactly at the boundary: now >= requested_at + cooling
        let mut f = allow(phase);
        f.now = Some(at(end, end));
        f.leases_possibly_live_until = None;
        assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?}");
        // no trusted time: not provably elapsed
        f.now = None;
        assert_eq!(
            refused(phase, &f, 7, "KMS_STATE_CONFLICT"),
            DestroyRefusal::CoolingPending
        );
    }
}

#[test]
fn guard_7_refuses_a_period_outside_1_to_90_days() {
    for phase in PHASES {
        for days in [0, 91, u32::MAX] {
            let mut f = allow(phase);
            f.cooling_days = days;
            assert_eq!(
                refused(phase, &f, 7, "KMS_STATE_CONFLICT"),
                DestroyRefusal::CoolingOutOfRange { days }
            );
        }
        for days in [COOLING_DAYS_MIN, COOLING_DAYS_MAX] {
            let mut f = allow(phase);
            f.cooling_days = days;
            // move completion past the longest period so both bounds pass at every phase
            if phase != DestroyPhase::Request {
                let t = T0 + 90 * 86_400_000;
                f.now = Some(at(t, t));
            }
            assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?} {days}");
        }
    }
}

#[test]
fn guard_7_overflow_refuses_never_passes() {
    for phase in [DestroyPhase::CoolingEnded, DestroyPhase::ProviderDestroy] {
        let mut f = allow(phase);
        f.requested_at = UnixMillis::from_millis(i64::MAX - 1_000);
        f.now = Some(at(i64::MAX, i64::MAX));
        f.leases_possibly_live_until = None;
        assert_eq!(
            refused(phase, &f, 7, "KMS_STATE_CONFLICT"),
            DestroyRefusal::CoolingOverflow
        );
    }
}

// ---- guard 8: reason --------------------------------------------------------------------------------------------

#[test]
fn guard_8_refuses_billing_and_licensing() {
    for phase in PHASES {
        for r in [DestroyReason::Billing, DestroyReason::Licensing] {
            let mut f = allow(phase);
            f.reason = r;
            assert_eq!(
                refused(phase, &f, 8, "KMS_REASON_REJECTED"),
                DestroyRefusal::ReasonRejected(r)
            );
        }
        for r in [
            RevocationReason::SecurityIncident,
            RevocationReason::KeyCompromised,
            RevocationReason::AdmissionRevoked,
            RevocationReason::NamespaceSuspended,
            RevocationReason::MemberRemoved,
            RevocationReason::PolicyChange,
            RevocationReason::OperatorRequest,
        ] {
            let mut f = allow(phase);
            f.reason = DestroyReason::Stated(r);
            assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?} {r:?}");
        }
    }
}

// ---- ordering ---------------------------------------------------------------------------------------------------

#[test]
fn each_guard_alone_refuses_with_its_number() {
    for phase in PHASES {
        for n in 1..=8 {
            let mut f = allow(phase);
            break_guard(&mut f, phase, n);
            let r = evaluate(phase, &f).expect_err("refused");
            assert_eq!(r.guard(), n, "{phase:?}: {r:?}");
        }
    }
}

#[test]
fn the_lowest_failing_guard_is_reported() {
    for phase in PHASES {
        // guards k..=8 all failing: k is reported
        for k in 1..=8 {
            let mut f = allow(phase);
            for n in k..=8 {
                break_guard(&mut f, phase, n);
            }
            assert_eq!(
                evaluate(phase, &f).unwrap_err().guard(),
                k,
                "{phase:?} k={k}"
            );
        }
        // a pair far apart: the lower wins
        let mut f = allow(phase);
        break_guard(&mut f, phase, 8);
        break_guard(&mut f, phase, 3);
        assert_eq!(refused(phase, &f, 3, "KMS_BACKUP_DEPENDENCY").guard(), 3);
    }
}

// ---- S4.12b C2b-1: a manifest-auth version keying stored v2 stripe descriptors -------------------------------

fn manifest_auth_key() -> KeyRef {
    let k = key();
    let domain = KeyDomain::new(
        *k.domain().scope(),
        k.domain().security_domain(),
        KeyPurpose::ManifestAuth,
    )
    .unwrap();
    KeyRef::new(*k.authority(), domain, *k.key_id(), k.version())
}

/// DENY: a manifest-auth version is not destroyed while v2 descriptors reference it, nor while no count is available
/// (guard 3, `KMS_RETENTION_BLOCKED`), at every phase; ALLOW: with a count of 0 every guard passes, and the count is
/// ignored for another purpose.
#[test]
fn a_manifest_auth_version_is_not_destroyed_while_v2_descriptors_reference_it() {
    for phase in PHASES {
        let mut f = allow(phase);
        f.key = manifest_auth_key();
        f.clearance = Ok(clearance_for(f.key));
        for refs in [None, Some(1), Some(u64::MAX)] {
            f.tagged_descriptor_refs = refs;
            let r = refused(phase, &f, 3, "KMS_RETENTION_BLOCKED");
            assert_eq!(r, DestroyRefusal::DescriptorReferences(refs), "{phase:?}");
        }
        f.tagged_descriptor_refs = Some(0);
        assert_eq!(evaluate(phase, &f), Ok(()), "{phase:?}");
        // an object-record version never reads the count
        let mut g = allow(phase);
        g.tagged_descriptor_refs = Some(7);
        assert_eq!(evaluate(phase, &g), Ok(()), "{phase:?}");
    }
}
