//! The requalification gate (SEAM-19 §3.21; CT-DEP-18 and CT-ID-20, the pure half). Deny: every unmet requirement is
//! named, an absent record or a cleared flag never passes. Allow: a complete record with a fresh admission passes.

use super::*;

const DISABLED_AT_MS: u64 = 1_793_491_200_000;

fn epoch(v: u64) -> KeyEpoch {
    KeyEpoch::new(v).expect("non-zero")
}

fn base() -> RequalificationBaseline {
    RequalificationBaseline {
        key_epoch_at_disable: epoch(3),
        disabled_at_ms: DISABLED_AT_MS,
    }
}

fn complete() -> Requalification {
    Requalification {
        dev_artifacts_removed: true,
        verified_core_restored: true,
        verified_providers_and_config_restored: true,
        state_sanitized_or_reprovisioned: true,
        rotated_key_epoch: epoch(4),
        fresh_admission: Some(FreshAdmission {
            admission_id: [0x5a; 16],
            issued_at_ms: DISABLED_AT_MS + 1,
            decision_sha256: [0xa5; 32],
        }),
    }
}

// ALLOW: the complete record, credentials rotated past the disable epoch and an admission issued after the disable.
#[test]
fn a_complete_record_with_a_fresh_admission_has_nothing_missing() {
    assert!(requalification_missing(Some(&complete()), &base()).is_empty());
}

// DENY (CT-DEP-18, CT-ID-20): no record is never eligible, so clearing a flag by hand cannot report production-ready.
#[test]
fn no_record_is_never_eligible() {
    assert_eq!(
        requalification_missing(None, &base()),
        vec![RequalificationMissing::NoRecord]
    );
}

// DENY: each of keys 5.1-5.4 false is refused with its own name, and the others stay met.
#[test]
fn each_unmet_flag_is_named() {
    type Edit = fn(&mut Requalification);
    let cases: [(Edit, RequalificationMissing); 4] = [
        (
            |r| r.dev_artifacts_removed = false,
            RequalificationMissing::DevArtifactsPresent,
        ),
        (
            |r| r.verified_core_restored = false,
            RequalificationMissing::CoreNotRestored,
        ),
        (
            |r| r.verified_providers_and_config_restored = false,
            RequalificationMissing::ProvidersOrConfigNotRestored,
        ),
        (
            |r| r.state_sanitized_or_reprovisioned = false,
            RequalificationMissing::StateNotSanitized,
        ),
    ];
    for (edit, want) in cases {
        let mut r = complete();
        edit(&mut r);
        assert_eq!(requalification_missing(Some(&r), &base()), vec![want]);
    }
}

// DENY: credentials not rotated past the epoch held at disable (equal or lower) are refused.
#[test]
fn credentials_not_rotated_past_the_disable_epoch_are_refused() {
    for v in [1, 2, 3] {
        let mut r = complete();
        r.rotated_key_epoch = epoch(v);
        assert_eq!(
            requalification_missing(Some(&r), &base()),
            vec![RequalificationMissing::CredentialsNotRotated],
            "rotated_key_epoch {v} vs 3 at disable"
        );
    }
}

// DENY: no admission, and an admission issued at or before the disable began (a pre-disable admission reused).
#[test]
fn a_missing_or_stale_admission_is_refused() {
    let mut r = complete();
    r.fresh_admission = None;
    assert_eq!(
        requalification_missing(Some(&r), &base()),
        vec![RequalificationMissing::NoFreshAdmission]
    );
    for at in [DISABLED_AT_MS, DISABLED_AT_MS - 1, 0] {
        let mut r = complete();
        r.fresh_admission.as_mut().expect("present").issued_at_ms = at;
        assert_eq!(
            requalification_missing(Some(&r), &base()),
            vec![RequalificationMissing::AdmissionNotFresh],
            "issued at {at}"
        );
    }
}

// DENY: an empty record (every requirement unmet) names all six, in key order.
#[test]
fn an_empty_record_names_every_requirement_in_key_order() {
    let r = Requalification {
        dev_artifacts_removed: false,
        verified_core_restored: false,
        verified_providers_and_config_restored: false,
        state_sanitized_or_reprovisioned: false,
        rotated_key_epoch: epoch(3),
        fresh_admission: None,
    };
    assert_eq!(
        requalification_missing(Some(&r), &base()),
        vec![
            RequalificationMissing::DevArtifactsPresent,
            RequalificationMissing::CoreNotRestored,
            RequalificationMissing::ProvidersOrConfigNotRestored,
            RequalificationMissing::StateNotSanitized,
            RequalificationMissing::CredentialsNotRotated,
            RequalificationMissing::NoFreshAdmission,
        ]
    );
}

// The SEAM-17 view states: none of the first four is met without a record; a complete record meets all four; each
// unmet SEAM-19 requirement fails exactly the SEAM-17 requirement that covers it, and never the fifth.
#[test]
fn the_reentry_states_follow_the_missing_requirements() {
    let absent = Some(FrontierInspect::Absent);
    assert!(
        reentry_states(&[RequalificationMissing::NoRecord], None)
            .iter()
            .all(|(_, met)| !met)
    );
    let no_record = reentry_states(&[RequalificationMissing::NoRecord], absent);
    assert!(no_record.iter().take(4).all(|(_, met)| !met));
    let all_met = reentry_states(&requalification_missing(Some(&complete()), &base()), absent);
    assert_eq!(all_met.map(|(n, _)| n), REENTRY_REQUIREMENTS);
    assert!(all_met.iter().all(|(_, met)| *met));
    use RequalificationMissing as M;
    for (m, idx) in [
        (M::CoreNotRestored, 0),
        (M::ProvidersOrConfigNotRestored, 0),
        (M::DevArtifactsPresent, 1),
        (M::StateNotSanitized, 1),
        (M::CredentialsNotRotated, 2),
        (M::NoFreshAdmission, 3),
        (M::AdmissionNotFresh, 3),
    ] {
        let st = reentry_states(&[m], absent);
        for (i, (name, met)) in st.iter().enumerate() {
            assert_eq!(*met, i != idx, "{m:?}: {name}");
        }
    }
}

// Test-clock slice (a), nv-stx3's ruling (1): the fifth requirement is appended last and the first four keep their
// order and names; (2) a card that never used the test clock (inspect Absent) meets it at once, as a production frontier
// does; (3, 5) a test-clock frontier, storage down or an unreadable answer (`None`) leaves it pending.
#[test]
fn the_fifth_requirement_is_last_and_met_only_without_a_test_clock_frontier() {
    assert_eq!(
        REENTRY_REQUIREMENTS,
        [
            "verified_core_restored",
            "unsigned_artifacts_removed",
            "credentials_rotated",
            "fresh_admission",
            "test_clock_frontiers_discarded",
        ]
    );
    let complete = requalification_missing(Some(&complete()), &base());
    for (inspect, met) in [
        (Some(FrontierInspect::Absent), true),
        (Some(FrontierInspect::Production), true),
        (Some(FrontierInspect::TestClock { generation: 4 }), false),
        (None, false),
    ] {
        assert_eq!(test_clock_frontiers_discarded(inspect), met, "{inspect:?}");
        let st = reentry_states(&complete, inspect);
        assert_eq!(
            st.last(),
            Some(&(TEST_CLOCK_FRONTIERS_DISCARDED, met)),
            "{inspect:?}"
        );
        // the first four are unchanged by the frontier
        assert!(st.iter().take(4).all(|(_, m)| *m), "{inspect:?}");
    }
}
