//! SEAM-20 §3.21 per-code management HTTP status, against the owner's text (CT-ERR-01 registry lint, CT-ERR-05 problem
//! documents). The "Approved per-code `http` overrides" table is read from the seam document, so neither the fragments
//! nor the generator (which reads the same table with its own parser) is this test's source.
//! - PRESERVE: every registered code the table approves carries exactly the table's kind and status, and a problem
//!   document for it emits that status on the wire.
//! - DENY: every other registered code has no override and keeps its kind's status; a problem document whose status
//!   differs from its document's management status is refused.
//! - The override is the problem document's status only: the RPC `ErrorStatus` and the CLI exit stay kind-based.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_errors::registry::{entries, lookup_name};
use nv_stx_errors::{ErrorKind, NvStxError};

/// The §3.21 approved rows: (code name, kind public code, status); a row may name several codes.
fn approved_rows() -> Vec<(String, String, u16)> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/SEAM-20-errors-retries.md",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text
        .find("Approved per-code `http` overrides")
        .expect("SEAM-20 §3.21 approved table");
    let rest = &text[start..];
    let head = rest
        .find("| Code | Kind | HTTP | Reason |")
        .expect("table header");
    let mut out = vec![];
    for line in rest[head..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with("| "))
    {
        let c: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let status: u16 = c[2].parse().expect("status");
        for name in c[0].split(',') {
            out.push((
                name.trim().trim_matches('`').to_owned(),
                c[1].trim_matches('`').to_owned(),
                status,
            ));
        }
    }
    out
}

#[test]
fn ct_err_01_registered_overrides_equal_the_seam20_table() {
    let rows = approved_rows();
    // harness health: the table parsed (7 codes in 0.16), else NO DATA rather than a vacuous pass
    assert_eq!(
        rows.len(),
        7,
        "NO DATA: expected the seven-code §3.21 table: {rows:?}"
    );
    let mut overridden = 0;
    for e in entries() {
        match rows.iter().find(|(n, _, _)| n == e.name()) {
            // PRESERVE: an approved code carries the table's kind and status
            Some((name, kind, status)) => {
                assert_eq!(e.kind().public_code(), kind, "{name} kind");
                assert_eq!(e.http_override(), Some(*status), "{name} override");
                overridden += 1;
            }
            // DENY: every other registered code has none
            None => assert_eq!(
                e.http_override(),
                None,
                "{} has an unapproved override",
                e.name()
            ),
        }
    }
    // every approved row is registered: AUZ_RATE_LIMITED, ADM_RATE_LIMITED, ADM_PREAUTH_BUDGET (0.16) and the four
    // CON rows with SEAM-23's fragment (0.17)
    assert_eq!(overridden, rows.len());
    for name in [
        "AUZ_RATE_LIMITED",
        "ADM_RATE_LIMITED",
        "ADM_PREAUTH_BUDGET",
        "CON_AUTHORIZATION_PENDING",
        "CON_AUTHORIZATION_SLOW_DOWN",
        "CON_AUTHORIZATION_EXPIRED",
        "CON_ENROLLMENT_BUDGET_EXHAUSTED",
    ] {
        assert!(lookup_name(name).is_some(), "{name} is not registered");
    }
}

/// ADM is a partial domain: ordinals 6 and 8 (the two approved `http = 429` codes), and since SEAM-21 slice 1 (bucket
/// limits) 14, 15 and 19, since slice 2 (quota enforcement) 1 and 12, and since WP-D3-19 (tenant and namespace
/// limits) 3, and since S4.19 PR-B (bucket ownership transfer) 5, are registered until SEAM-21's own fragment
/// adds the rest. Each registered code's ordinal is
/// its row position in the SEAM-21 §6.1 table, read from the seam document (not from the fragment), so no ordinal can
/// take another row's place.
#[test]
fn ct_err_01_adm_registers_its_codes_at_their_table_positions() {
    let adm: Vec<(u16, &str)> = entries()
        .filter(|e| e.code().domain() == 0x15)
        .map(|e| (e.code().ordinal(), e.name()))
        .collect();
    assert_eq!(
        adm,
        vec![
            (1, "ADM_QUOTA_EXCEEDED"),
            (3, "ADM_PARENT_LIMIT"),
            (5, "ADM_TRANSFER_TARGET_CAPACITY"),
            (6, "ADM_RATE_LIMITED"),
            (8, "ADM_PREAUTH_BUDGET"),
            (12, "ADM_RESERVATION_FENCED"),
            (14, "ADM_DIMENSION_UNSUPPORTED"),
            (15, "ADM_DIMENSION_UNKNOWN"),
            (19, "ADM_LIMIT_ENCODING_INVALID"),
        ]
    );
    const SEAM_21: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-21-admission-quotas.md");
    let start = SEAM_21.find("### 6.1 Error codes").unwrap();
    let end = SEAM_21[start..].find("### 6.2").unwrap() + start;
    let rows: Vec<&str> = SEAM_21[start..end]
        .lines()
        .filter_map(|l| l.strip_prefix("| `ADM_"))
        .filter_map(|l| l.split('`').next())
        .collect();
    for (ordinal, name) in adm {
        let pos = rows
            .iter()
            .position(|r| format!("ADM_{r}") == name)
            .unwrap_or_else(|| panic!("{name} is not a SEAM-21 §6.1 row"));
        assert_eq!(usize::from(ordinal), pos + 1, "{name}: ordinal vs §6.1 row");
    }
}

/// SEAM-21 slice 2: a quota refusal renders S3 `403 QuotaExceeded` (SEAM-21 §6.1 row 1's S3 column, the kind default,
/// no per-code override) and never a retryable 503; a fenced reservation stays non-retryable (row 12).
#[test]
fn adm_quota_exceeded_renders_403_quota_exceeded() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    let q = NvStxError::builder(lookup_name("ADM_QUOTA_EXCEEDED").unwrap().code()).build();
    assert_eq!(q.kind(), ErrorKind::QuotaExceeded);
    let m = to_s3(&q, S3Resource::Object);
    assert_eq!((m.code, m.http), ("QuotaExceeded", 403));
    let f = lookup_name("ADM_RESERVATION_FENCED").unwrap();
    assert_eq!(f.kind(), ErrorKind::Fenced);
    assert_eq!(f.retry_allowed(), &[nv_stx_errors::RetryClass::No]);
}

/// S4.19 PR-B: a transfer target without room is SEAM-21 §6.1 row 5's management column, `409 insufficient_capacity`
/// (the kind's status, no per-code override), retried only after a change (`after_change`), refused before any work.
#[test]
fn adm_transfer_target_capacity_is_409_insufficient_capacity() {
    let e = lookup_name("ADM_TRANSFER_TARGET_CAPACITY").unwrap();
    assert_eq!(e.kind(), ErrorKind::InsufficientCapacity);
    assert_eq!(e.kind().public_code(), "insufficient_capacity");
    #[cfg(feature = "serde")]
    assert_eq!(nv_stx_errors::map::problem::http_status_for(e), 409);
    assert_eq!(e.retry_allowed(), &[nv_stx_errors::RetryClass::AfterChange]);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
}

/// The RPC `ErrorStatus` carries code and kind, never a status, and the CLI exit is the kind's: the override reaches
/// neither (SEAM-20 §3.22, §3.26).
#[test]
fn ct_err_05_override_is_the_problem_status_only() {
    use nv_stx_errors::map::cli::exit_code;
    let e = lookup_name("AUZ_RATE_LIMITED").unwrap();
    let err = NvStxError::builder(e.code()).build();
    let st = err.to_status();
    assert_eq!(st.code, e.code().get());
    assert_eq!(st.kind, u32::from(ErrorKind::Overloaded.to_wire()));
    assert_eq!(
        exit_code(err.kind(), err.effect()),
        exit_code(ErrorKind::Overloaded, nv_stx_errors::Effect::None)
    );
}

#[cfg(feature = "serde")]
mod wire {
    use nv_stx_errors::map::problem::{
        Problem, ProblemRuleViolation, http_status, http_status_for, http_status_of,
    };
    use nv_stx_errors::registry::{entries, lookup_name};
    use nv_stx_errors::{ErrorKind, NvStxError};
    use serde_json::{Value, json};

    fn doc(detail_code: &str, code: &str, status: u16) -> Value {
        json!({
            "type": format!("urn:nv-stx:problem:{code}"),
            "title": "Overloaded",
            "status": status,
            "code": code,
            "detail_code": detail_code,
            "detail": "Retry later.",
            "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz",
            "retry": { "class": "backoff" },
            "effect": "none"
        })
    }

    /// PRESERVE: the approved status is the one the document emits. DENY: the kind's status (503) is refused for an
    /// overridden code, and 429 is refused for a code without an override.
    #[test]
    fn ct_err_05_a_per_code_status_shows_on_the_wire() {
        for name in ["AUZ_RATE_LIMITED", "ADM_RATE_LIMITED", "ADM_PREAUTH_BUDGET"] {
            let e = lookup_name(name).unwrap();
            assert_eq!(http_status_for(e), 429, "{name}");
            assert_eq!(http_status_of(&NvStxError::builder(e.code()).build()), 429);
            let ok: Problem = serde_json::from_value(doc(name, "overloaded", 429)).unwrap();
            let out = serde_json::to_value(&ok).unwrap();
            assert_eq!(out["status"], 429, "{name}");
            assert_eq!(out["detail_code"], name);
            // the kind's status is wrong for this code
            let mut bad = ok.clone();
            bad.status = http_status(ErrorKind::Overloaded);
            assert_eq!(
                bad.check(),
                Err(ProblemRuleViolation::StatusMismatch),
                "{name}"
            );
            assert!(serde_json::to_value(&bad).is_err());
            let read: Problem = serde_json::from_value(doc(name, "overloaded", 503)).unwrap();
            assert_eq!(read.check(), Err(ProblemRuleViolation::StatusMismatch));
        }
        // a code without an override keeps its kind's status: 503 passes, 429 is refused
        let q = lookup_name("MD_QUORUM_UNAVAILABLE").unwrap();
        assert_eq!(q.http_override(), None);
        let code = q.kind().public_code();
        let at = |s: u16| -> Problem {
            serde_json::from_value(doc("MD_QUORUM_UNAVAILABLE", code, s)).unwrap()
        };
        assert_eq!(at(503).check(), Ok(()));
        assert_eq!(serde_json::to_value(at(503)).unwrap()["status"], 503);
        assert_eq!(at(429).check(), Err(ProblemRuleViolation::StatusMismatch));
        assert!(serde_json::to_value(at(429)).is_err());
    }

    /// DENY half, exhaustively: every registered code without an override renders its kind's status, so no kind's
    /// default moved and no code but the approved ones reaches 429.
    #[test]
    fn ct_err_05_every_other_code_keeps_its_kinds_status() {
        let mut n = 0;
        for e in entries().filter(|e| e.http_override().is_none()) {
            assert_eq!(http_status_for(e), http_status(e.kind()), "{}", e.name());
            assert_ne!(http_status_for(e), 429, "{}", e.name());
            n += 1;
        }
        assert!(n > 200, "only {n} codes checked");
        assert!(ErrorKind::ALL.iter().all(|k| http_status(*k) != 429));
    }
}
