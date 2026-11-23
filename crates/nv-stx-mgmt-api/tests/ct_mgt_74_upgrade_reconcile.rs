//! CT-MGT-74 (also SEAM-19's CT-DEP-77): core-upgrade reconciliation after a restart, `upgrade::reconcile`, against
//! SEAM-19 §3.18.2's `reconcile-table` parsed from the seam document and applied by this file's own first-match
//! matcher to every input combination (INV-DEP-63). The matcher shares nothing with `reconcile` but the public types.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_mgmt_api::upgrade::{
    ALL_STATES, CoreUpgradeState as S, Gate, Loaded, ReconcileInputs, Reconciliation,
    UpgradeEvent as E, next, reconcile,
};

const TO: [u8; 32] = [0x11; 32];
const FROM: [u8; 32] = [0x22; 32];
const OTHER: [u8; 32] = [0x33; 32];

/// One row of the table, as written.
#[derive(Debug)]
struct Row {
    id: String,
    states: Vec<String>,
    updater_active: String,
    reached_installed: String,
    l: Vec<String>,
    gate: Vec<String>,
    events: Vec<String>,
    state: String,
    dep: String,
    record: String,
}

fn list(cell: &str) -> Vec<String> {
    cell.split(',').map(|s| s.trim().to_owned()).collect()
}

/// The `reconcile-table` rows between unique markers of the SEAM-19 document: the contract text, never the code.
fn doc_rows() -> Vec<Row> {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../PLANS/architecture/seams/SEAM-19-deployment-runtime.md"
    ))
    .unwrap();
    let (start, end) = (
        "<!-- reconcile-table:begin -->",
        "<!-- reconcile-table:end -->",
    );
    assert_eq!(
        (doc.matches(start).count(), doc.matches(end).count()),
        (1, 1),
        "table markers"
    );
    let body = doc.split(start).nth(1).unwrap().split(end).next().unwrap();
    let rows: Vec<Row> = body
        .lines()
        // a rule row starts `| R<digit>` (the header row starts `| Row`)
        .filter(|l| l.starts_with("| R") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit))
        .map(|l| {
            let c: Vec<&str> = l.split('|').map(str::trim).collect();
            assert_eq!(c.len(), 12, "row cells: {l}");
            Row {
                id: c[1].to_owned(),
                states: list(c[2]),
                updater_active: c[3].to_owned(),
                reached_installed: c[4].to_owned(),
                l: list(c[5]),
                gate: list(c[6]),
                events: list(c[7]),
                state: c[8].to_owned(),
                dep: c[9].to_owned(),
                record: c[10].to_owned(),
            }
        })
        .collect();
    // 20 since q134's R8 rows (XO 22 November 2026)
    assert_eq!(
        rows.len(),
        20,
        "the table has 20 rows; never a vacuous pass"
    );
    rows
}

fn yes_no(cell: &str, v: bool) -> bool {
    match cell {
        "*" => true,
        "yes" => v,
        "no" => !v,
        other => panic!("bad yes/no cell {other}"),
    }
}

fn any_of(cell: &[String], v: &str) -> bool {
    cell == ["*"] || cell.iter().any(|c| c == v)
}

fn l_class(l: Loaded) -> &'static str {
    match l {
        Loaded::Known(d) if d == TO => "to",
        Loaded::Known(d) if d == FROM => "from",
        Loaded::Known(_) => "other",
        Loaded::Unknown => "unknown",
    }
}

fn gate_name(g: Gate) -> &'static str {
    match g {
        Gate::Ready => "ready",
        Gate::Expired => "expired",
        Gate::Pending => "pending",
    }
}

fn event(name: &str) -> E {
    match name {
        "Start" => E::Start,
        "DrainRequired" => E::DrainRequired,
        "InstallQueued" => E::InstallQueued,
        "UpdaterRestart" => E::UpdaterRestart,
        "NewCoreStarted" => E::NewCoreStarted,
        "Committed" => E::Committed,
        "OutcomeUncertain" => E::OutcomeUncertain,
        "NewCoreFailed" => E::NewCoreFailed,
        "RecheckOrDrainFailed" => E::RecheckOrDrainFailed,
        "Cancel" => E::Cancel,
        "OperatorRevert" => E::OperatorRevert,
        "LoadedSupersedes" => E::LoadedSupersedes,
        other => panic!("unknown event {other}"),
    }
}

/// The document's answer: the first matching row, turned into a `Reconciliation`.
fn expected(rows: &[Row], i: &ReconcileInputs) -> (String, Reconciliation) {
    let row = rows
        .iter()
        .find(|r| {
            any_of(&r.states, i.state.as_str())
                && yes_no(&r.updater_active, i.updater_active)
                && yes_no(&r.reached_installed, i.reached_installed)
                && any_of(&r.l, l_class(i.loaded))
                && any_of(&r.gate, gate_name(i.gate))
        })
        .unwrap_or_else(|| panic!("no table row covers {i:?}"));
    let rec = match row.events.as_slice() {
        [d] if d == "defer" => Reconciliation::Defer,
        [n] if n == "noop" => Reconciliation::NoOp,
        [r] if r == "revert" => Reconciliation::Revert,
        evs => Reconciliation::Resolve {
            events: evs.iter().map(|e| event(e)).collect(),
            state: S::parse(&row.state).unwrap_or_else(|| panic!("state {}", row.state)),
            dep_code: match row.dep.as_str() {
                "-" => None,
                // the constants are 'static; the document's text must equal one of them
                d => Some(
                    [
                        nv_stx_mgmt_api::upgrade::DEP_UPGRADE_INTERRUPTED,
                        nv_stx_mgmt_api::upgrade::DEP_LOADED_DIGEST_MISMATCH,
                        nv_stx_mgmt_api::upgrade::DEP_INSTALL_INCOMPLETE,
                    ]
                    .into_iter()
                    .find(|c| *c == d)
                    .unwrap_or_else(|| panic!("DEP code {d} has no constant")),
                ),
            },
            loaded: match (row.record.as_str(), i.loaded) {
                ("-", _) => None,
                ("to", _) => Some(TO),
                ("from", _) => Some(FROM),
                ("L", Loaded::Known(d)) => Some(d),
                (r, l) => panic!("record {r} with {l:?}"),
            },
        },
    };
    (row.id.clone(), rec)
}

/// Every input combination: 13 states x 4 loaded classes x updater active x reached installed x 3 gates = 624.
fn all_inputs() -> Vec<ReconcileInputs> {
    let mut out = Vec::new();
    for state in ALL_STATES {
        for loaded in [
            Loaded::Known(TO),
            Loaded::Known(FROM),
            Loaded::Known(OTHER),
            Loaded::Unknown,
        ] {
            for updater_active in [false, true] {
                for reached_installed in [false, true] {
                    for gate in [Gate::Ready, Gate::Expired, Gate::Pending] {
                        out.push(ReconcileInputs {
                            state,
                            to: TO,
                            from: FROM,
                            loaded,
                            updater_active,
                            reached_installed,
                            gate,
                            // the document's table has no fingerprint column: it describes the flag clear
                            // (the flag's own test is ct_mgt_74_a_bootstrap_from_fingerprint_settles_only_r8_unknown)
                            from_fingerprint_matches: false,
                        });
                    }
                }
            }
        }
    }
    assert_eq!(out.len(), 624);
    out
}

#[test]
fn ct_mgt_74_reconcile_equals_the_seam_19_table_for_every_input() {
    let rows = doc_rows();
    let mut used = std::collections::BTreeSet::new();
    for i in all_inputs() {
        let (id, want) = expected(&rows, &i);
        used.insert(id.clone());
        assert_eq!(reconcile(&i), want, "{id} for {i:?}");
    }
    // every row of the table is reachable (no dead row hides a mistake)
    let ids: std::collections::BTreeSet<String> = rows.iter().map(|r| r.id.clone()).collect();
    assert_eq!(used, ids);
}

#[test]
fn ct_mgt_74_every_resolution_is_a_legal_path_with_the_record_rules() {
    for i in all_inputs() {
        if let Reconciliation::Resolve {
            events,
            state,
            dep_code,
            loaded,
        } = reconcile(&i)
        {
            let reached = events
                .iter()
                .try_fold(i.state, |s, e| next(s, *e))
                .unwrap_or_else(|r| panic!("{i:?}: {events:?} refused by next: {r:?}"));
            assert_eq!(reached, state, "{i:?}");
            // the 0x8041 rule (c): dep_code present iff a failed state
            assert_eq!(
                dep_code.is_some(),
                matches!(state, S::FailedBeforeBoundary | S::FailedAfterBoundary),
                "{i:?}"
            );
            // the 0x8041 rule (f): required in committing/completed, optional after the boundary, else absent
            match state {
                S::Committing | S::Completed => assert!(loaded.is_some(), "{i:?}"),
                S::FailedAfterBoundary | S::ActivationUncertain | S::RevertedUncommitted => {}
                _ => assert!(loaded.is_none(), "{i:?}"),
            }
        }
    }
}

/// DENY, at least one per row (SEAM-19 INV-DEP-63).
#[test]
fn ct_mgt_74_deny() {
    for i in all_inputs() {
        let r = reconcile(&i);
        let state_of = |r: &Reconciliation| match r {
            Reconciliation::Resolve { state, .. } => Some(*state),
            _ => None,
        };
        // reverted_uncommitted only from the two R8 states, and only when the card already runs from (q134)
        if state_of(&r) == Some(S::RevertedUncommitted) {
            assert!(
                matches!(i.state, S::ActivationUncertain | S::FailedAfterBoundary)
                    && i.loaded == Loaded::Known(FROM),
                "{i:?}"
            );
        }
        // completed only with L == to and a ready gate, from committing or (q134) the two R8 states
        if state_of(&r) == Some(S::Completed) {
            assert!(
                matches!(
                    i.state,
                    S::Committing | S::ActivationUncertain | S::FailedAfterBoundary
                ),
                "{i:?}"
            );
            assert_eq!(
                (i.loaded, i.gate),
                (Loaded::Known(TO), Gate::Ready),
                "{i:?}"
            );
        }
        // reconcile itself never supersedes (only `supersede`, when from's artifact is gone) and never reverts a
        // settled or in-flight record
        assert_ne!(state_of(&r), Some(S::SupersededByLoaded), "{i:?}");
        if r == Reconciliation::Revert {
            assert!(
                matches!(i.state, S::ActivationUncertain | S::FailedAfterBoundary),
                "{i:?}"
            );
        }
        match i.state {
            // R7: a settled record never changes
            S::Completed
            | S::Cancelled
            | S::FailedBeforeBoundary
            | S::RevertedUncommitted
            | S::SupersededByLoaded => assert_eq!(r, Reconciliation::NoOp, "{i:?}"),
            // R8 (q134): never left alone, never a guess. L == to with a pending gate waits; with an expired gate it is
            // a revert, never a completion
            S::ActivationUncertain | S::FailedAfterBoundary => {
                assert_ne!(r, Reconciliation::NoOp, "{i:?}");
                if i.loaded == Loaded::Known(TO) && i.gate == Gate::Pending {
                    assert_eq!(r, Reconciliation::Defer, "{i:?}");
                }
                if i.loaded == Loaded::Known(TO) && i.gate == Gate::Expired {
                    assert_eq!(r, Reconciliation::Revert, "{i:?}");
                }
                if matches!(i.loaded, Loaded::Unknown | Loaded::Known(OTHER)) {
                    assert_eq!(r, Reconciliation::Revert, "{i:?}");
                }
            }
            // R1: never resumed, never left waiting, never a success
            S::Planned | S::Started | S::Draining => {
                assert_eq!(state_of(&r), Some(S::FailedBeforeBoundary), "{i:?}")
            }
            // R2: an active updater never resolves, even with L == to
            S::Installing | S::Restarting if i.updater_active => {
                assert_eq!(r, Reconciliation::Defer, "{i:?}")
            }
            // R3-R5: never completes directly, never defers once the updater is done
            S::Installing | S::Restarting => {
                assert!(state_of(&r).is_some(), "{i:?}");
                assert_ne!(state_of(&r), Some(S::Completed), "{i:?}");
                if i.loaded == Loaded::Unknown {
                    // R5: what cannot be determined records no digest
                    assert!(
                        matches!(r, Reconciliation::Resolve { loaded: None, .. }),
                        "{i:?}"
                    );
                }
            }
            S::Committing => {
                // R6: L == to with the gate expired never completes; a pending gate never resolves
                if i.loaded == Loaded::Known(TO) && i.gate == Gate::Expired {
                    assert_eq!(state_of(&r), Some(S::ActivationUncertain), "{i:?}");
                }
                if i.loaded == Loaded::Known(TO) && i.gate == Gate::Pending {
                    assert_eq!(r, Reconciliation::Defer, "{i:?}");
                }
                if matches!(i.loaded, Loaded::Known(d) if d != TO) {
                    assert_eq!(state_of(&r), Some(S::FailedAfterBoundary), "{i:?}");
                }
            }
        }
    }
}

/// PRESERVE: the good path still works end to end through two reconciliations.
#[test]
fn ct_mgt_74_preserve_the_ready_path() {
    let base = ReconcileInputs {
        state: S::Installing,
        to: TO,
        from: FROM,
        loaded: Loaded::Known(TO),
        updater_active: false,
        reached_installed: true,
        gate: Gate::Pending,
        from_fingerprint_matches: false,
    };
    let Reconciliation::Resolve {
        events,
        state,
        dep_code,
        loaded,
    } = reconcile(&base)
    else {
        panic!("R3 must resolve");
    };
    assert_eq!(
        (events, state, dep_code, loaded),
        (
            vec![E::UpdaterRestart, E::NewCoreStarted],
            S::Committing,
            None,
            Some(TO)
        )
    );
    let committing = ReconcileInputs {
        state: S::Committing,
        gate: Gate::Ready,
        ..base
    };
    assert_eq!(
        reconcile(&committing),
        Reconciliation::Resolve {
            events: vec![E::Committed],
            state: S::Completed,
            dep_code: None,
            loaded: Some(TO)
        }
    );
}

/// R8's fallback (q134, XO 22 November 2026), `supersede`, when from's artifact is gone. ALLOW: a known loaded core that
/// verifies settles either R8 state `superseded_by_loaded` with key 11 = L, through `next`. DENY: an unknown L, a known
/// L that does not verify, and any other state change nothing (`NoOp`), so the record stays unsettled.
#[test]
fn ct_mgt_74_supersede_only_on_a_verified_loaded_core() {
    use nv_stx_mgmt_api::upgrade::supersede;
    for i in all_inputs() {
        let r8 = matches!(i.state, S::ActivationUncertain | S::FailedAfterBoundary);
        for accepted in [false, true] {
            let got = supersede(&i, accepted);
            match (r8, i.loaded, accepted) {
                (true, Loaded::Known(l), true) => {
                    assert_eq!(
                        got,
                        Reconciliation::Resolve {
                            events: vec![E::LoadedSupersedes],
                            state: S::SupersededByLoaded,
                            dep_code: None,
                            loaded: Some(l)
                        },
                        "{i:?}"
                    );
                    assert_eq!(
                        next(i.state, E::LoadedSupersedes),
                        Ok(S::SupersededByLoaded)
                    );
                    assert!(S::SupersededByLoaded.is_terminal());
                }
                _ => assert_eq!(got, Reconciliation::NoOp, "{i:?} accepted={accepted}"),
            }
        }
    }
}

/// R8 (c) for a bootstrap `from` (XO ruling on #3905's MAJOR, the 0x0044 from fingerprint). Over every input combination,
/// each with `from` = FROM and with `from` all zero: setting `from_fingerprint_matches` changes the answer in exactly one
/// case. ALLOW: an R8 state with L unknown and `from` all zero settles `reverted_uncommitted` through `next`, with no
/// loaded digest and no DEP code. DENY: everywhere else (a real `from`, a known L, any other state) the answer equals the
/// flag-clear answer, which for L unknown in an R8 state stays a revert (the record stays unsettled when it cannot run).
#[test]
fn ct_mgt_74_a_bootstrap_from_fingerprint_settles_only_r8_unknown() {
    let mut allowed = 0;
    for base in all_inputs() {
        for from in [FROM, [0; 32]] {
            let clear = ReconcileInputs { from, ..base };
            let set = ReconcileInputs {
                from_fingerprint_matches: true,
                ..clear
            };
            let r8 = matches!(clear.state, S::ActivationUncertain | S::FailedAfterBoundary);
            if r8 && clear.loaded == Loaded::Unknown && from == [0; 32] {
                assert_eq!(reconcile(&clear), Reconciliation::Revert, "{clear:?}");
                let got = reconcile(&set);
                assert_eq!(
                    got,
                    Reconciliation::Resolve {
                        events: vec![E::OperatorRevert],
                        state: S::RevertedUncommitted,
                        dep_code: None,
                        loaded: None,
                    },
                    "{set:?}"
                );
                assert_eq!(
                    next(set.state, E::OperatorRevert),
                    Ok(S::RevertedUncommitted)
                );
                allowed += 1;
            } else {
                assert_eq!(reconcile(&set), reconcile(&clear), "{set:?}");
            }
        }
    }
    // 2 R8 states x 1 loaded class x 2 x 2 x 3 = 24: never a vacuous pass
    assert_eq!(allowed, 24);
}
