//! nv-stxctl process exit codes (SEAM-20 §3.26; OD-ERR-15 closed: the custom table), also used by nv-stx-plugin's
//! non-run commands (its run commands report run outcomes 0/20-23 instead).
//!
//! Machine form: `schemas/errors/cli-exit-codes.v1.toml`. The rows follow the §3.3 kind table
//! (`schemas/errors/kinds.v1.toml`): `deadline_exceeded` may carry `effect = unknown`, `cancelled` may carry
//! `effect = committed`, `transport_failure` carries only `effect = none`.

use crate::{Effect, ErrorKind};

/// The process completed successfully. Never produced by [`exit_code`]: a `202` acceptance is not completion.
pub const EXIT_SUCCESS: u8 = 0;

/// The request was accepted but is not complete (`--no-wait`, or `--wait` timed out). Never produced by
/// [`exit_code`]: acceptance is not an error and not a completion (INV-ERR-26).
pub const EXIT_ACCEPTED: u8 = 17;

// Run-command exits (§3.26: "nv-stx-plugin exit codes: 0 PASS, 20 product failure, 21 harness failure, 22 unsupported,
// 23 NO DATA"). The outcome type is SEAM-17's `RunOutcome` (SEAM-01's taxonomy), which this L0 crate cannot see, so the
// numbers live here and the run command maps each outcome to one of them.

/// Every suite run passed, each with at least one executed test.
pub const EXIT_RUN_PASS: u8 = 0;
/// The system under test violated its contract (a failed test, or the code under test does not build).
pub const EXIT_RUN_PRODUCT_FAILURE: u8 = 20;
/// The driver, a fixture or the harness environment failed (NO DATA weight).
pub const EXIT_RUN_HARNESS_FAILURE: u8 = 21;
/// A required capability or interface is not present (`ERR_NOT_AVAILABLE`, `unsupported_feature`, ...).
pub const EXIT_RUN_UNSUPPORTED: u8 = 22;
/// A health gate failed, or no test was executed.
pub const EXIT_RUN_NO_DATA: u8 = 23;

/// The exit code for an error of `kind` whose `effect` is known.
///
/// Returns `None` only for (`cancelled`, `committed`): the work completed, so there is no error exit, and the CLI
/// renders the committed outcome itself (the operation's result), never a bare [`EXIT_SUCCESS`]. A missing response
/// to a mutation is observed by the client and renders as `outcome_unknown` (12), never 0 (INV-ERR-14).
pub const fn exit_code(kind: ErrorKind, effect: Effect) -> Option<u8> {
    use ErrorKind as K;
    // SEAM-20 INV-ERR-27: a multi-item failure where some items committed is "partially succeeded", whatever the kind.
    if matches!(effect, Effect::Partial) {
        return Some(15);
    }
    // SEAM-20 INV-ERR-14: an outcome that may have committed is reconciled first, whatever the kind, so a kind that
    // later gains `effect = unknown` can never exit with a retry-later or usage code.
    if matches!(effect, Effect::Unknown) {
        return Some(12);
    }
    let code = match kind {
        K::Internal => 1,
        K::InvalidArgument
        | K::ValidationFailed
        | K::LimitExceeded
        | K::PayloadInvalid
        | K::ProtocolViolation
        | K::Misdirected => 2,
        K::Unauthenticated => 3,
        K::PermissionDenied => 4,
        K::NotFound => 5,
        K::AlreadyExists
        | K::RevisionConflict
        | K::PreconditionRequired
        | K::StateConflict
        | K::LockConflict
        | K::IdempotencyConflict
        | K::RetentionProtected
        | K::Fenced
        | K::StaleGeneration => 6,
        K::QuotaExceeded | K::ParentLimitExceeded | K::InsufficientCapacity => 7,
        K::GateRejected | K::GateIndeterminate | K::NotReleased => 8,
        K::UnsupportedFeature
        | K::FeatureNotInstalled
        | K::PluginMissing
        | K::RuntimeAbiIncompatible => 9,
        K::ProviderUnavailable
        | K::DependencyUnavailable
        | K::AuthorityUnavailable
        | K::QuorumUnavailable
        | K::KeyUnavailable
        | K::FreshnessUnavailable
        | K::DeviceLost
        | K::NotReady => 10,
        K::Overloaded | K::ResourceExhausted => 11,
        K::OutcomeUnknown => 12,
        K::IntegrityFailure => 14,
        K::DeadlineExceeded | K::TransportFailure | K::Cancelled => match effect {
            Effect::None => 13,
            // SEAM-20 INV-ERR-26: a cancel after commit implies no rollback; the error renderer has no success
            // branch (INV-ERR-01), so the caller renders the committed outcome.
            Effect::Committed if matches!(kind, K::Cancelled) => return None,
            // `committed` on deadline_exceeded or transport_failure, which the kind table does not allow: reconcile
            // before retrying, never a success. (`unknown` returned 12 above.)
            _ => 12,
        },
    };
    Some(code)
}

#[cfg(test)]
mod tests {
    //! CT-ERR-34 (unit half). Three independent sources: the §3.26 table in the seam document (the oracle for the
    //! rows), `kinds.v1.toml` (the closed kind set and each kind's allowed effects) and `cli-exit-codes.v1.toml`
    //! (the machine table), each parsed here by its own small reader, then compared with `exit_code`.
    use super::*;
    use std::collections::BTreeSet;

    const SEAM_DOC: &str =
        include_str!("../../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");
    const KINDS_TOML: &str = include_str!("../../../../schemas/errors/kinds.v1.toml");
    const EXIT_TOML: &str = include_str!("../../../../schemas/errors/cli-exit-codes.v1.toml");

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Row {
        code: u8,
        meaning: String,
        kinds: BTreeSet<String>,
        effect: Option<String>,
        effect_kinds: BTreeSet<String>,
        any_kind: bool,
    }

    #[derive(Debug, Clone)]
    struct Table {
        rows: Vec<Row>,
        no_exit: Vec<(String, String)>,
        undeclared_effect_exit: u8,
    }

    /// One kind of `kinds.v1.toml`: its public code and the effects the kind table allows (default + allowed).
    #[derive(Debug, Clone)]
    struct Kind {
        code: String,
        effects: Vec<String>,
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    // ---- readers -------------------------------------------------------------------------------------------------

    /// The text after `key = "` up to the closing quote (no escapes are used in these files).
    fn str_field(line: &str, key: &str) -> Option<String> {
        let start = line.find(&format!("{key} = \""))? + key.len() + 4;
        let rest = line.get(start..)?;
        Some(rest.get(..rest.find('"')?)?.to_owned())
    }

    /// The quoted names in `key = [ ... ]`; the key must start at a word boundary (`kinds` is not `effect_kinds`).
    fn list_field(line: &str, key: &str) -> Option<BTreeSet<String>> {
        let pat = format!("{key} = [");
        let at = line.match_indices(&pat).map(|(i, _)| i).find(|&i| {
            line.get(..i)
                .and_then(|s| s.chars().last())
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        })?;
        let rest = line.get(at + pat.len()..)?;
        let body = rest.get(..rest.find(']')?)?;
        Some(
            body.split(',')
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| !s.is_empty())
                .collect(),
        )
    }

    fn int_field(line: &str, key: &str) -> Option<u32> {
        let start = line.find(&format!("{key} = "))? + key.len() + 3;
        let digits: String = line
            .get(start..)?
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    }

    fn parse_kinds(text: &str) -> Vec<Kind> {
        text.lines()
            .filter(|l| l.trim_start().starts_with("{ value = "))
            .map(|l| {
                let code = str_field(l, "code").expect("kind code");
                let mut effects = vec![str_field(l, "effect").expect("default effect")];
                effects.extend(list_field(l, "effect_allowed").expect("effect_allowed"));
                Kind { code, effects }
            })
            .collect()
    }

    fn parse_exit_table(text: &str) -> Table {
        let mut rows = Vec::new();
        let mut no_exit = Vec::new();
        let mut undeclared = None;
        for l in text.lines().map(str::trim) {
            if let Some(v) = l.strip_prefix("undeclared_effect_exit = ") {
                undeclared = Some(v.parse().expect("undeclared_effect_exit"));
            } else if l.starts_with("{ code = ") {
                rows.push(Row {
                    code: u8::try_from(int_field(l, "code").expect("code")).expect("u8 exit"),
                    meaning: str_field(l, "meaning").expect("meaning"),
                    kinds: list_field(l, "kinds").expect("kinds"),
                    effect: str_field(l, "effect"),
                    effect_kinds: list_field(l, "effect_kinds").unwrap_or_default(),
                    any_kind: l.contains("any_kind = true"),
                });
            } else if l.starts_with("{ kind = ") {
                no_exit.push((
                    str_field(l, "kind").expect("kind"),
                    str_field(l, "effect").expect("effect"),
                ));
            }
        }
        Table {
            rows,
            no_exit,
            undeclared_effect_exit: undeclared.expect("undeclared_effect_exit"),
        }
    }

    /// The §3.26 exit-code table of the seam document: `| <exit> | <meaning> | <kinds> |` rows, kinds backticked;
    /// `with \`effect = X\`` scopes a segment to an effect; a segment that is only the effect, or says "any kind",
    /// applies to every kind. An effect-scoped segment naming no kind in any other way (a back-reference such as
    /// "same kinds") is refused, so a row cannot silently resolve to nothing.
    fn parse_doc_table(doc: &str) -> Vec<Row> {
        let section = doc.split("\n### 3.26 ").nth(1).expect("§3.26 present");
        let mut rows: Vec<Row> = Vec::new();
        let mut in_table = false;
        for l in section.lines() {
            if !l.starts_with('|') {
                if in_table {
                    break;
                }
                continue;
            }
            in_table = true;
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let (Some(exit), Some(meaning), Some(kinds)) =
                (cells.get(1), cells.get(2), cells.get(3))
            else {
                continue;
            };
            let Ok(code) = exit.parse::<u8>() else {
                continue;
            }; // header and separator
            let mut row = Row {
                code,
                meaning: (*meaning).to_owned(),
                kinds: BTreeSet::new(),
                effect: None,
                effect_kinds: BTreeSet::new(),
                any_kind: false,
            };
            for seg in kinds.split(';') {
                let ticks: Vec<&str> = seg.split('`').skip(1).step_by(2).collect();
                let effect = ticks
                    .iter()
                    .find_map(|t| t.strip_prefix("effect = "))
                    .map(str::to_owned);
                let names: BTreeSet<String> = ticks
                    .iter()
                    .filter(|t| !t.starts_with("effect = "))
                    .map(|t| (*t).to_owned())
                    .collect();
                match effect {
                    None => row.kinds.extend(names),
                    Some(e) => {
                        let only_effect = seg.trim() == format!("`effect = {e}`");
                        if !names.is_empty() {
                            row.effect_kinds = names;
                        } else if only_effect || seg.contains("any kind with") {
                            row.any_kind = true;
                        } else {
                            panic!("§3.26 row {code}: effect-scoped cell names no kind: {seg:?}");
                        }
                        row.effect = Some(e);
                    }
                }
            }
            rows.push(row);
        }
        rows
    }

    // ---- resolution and coverage over the machine table ------------------------------------------------------------

    /// The exit the table gives for (kind, effect), by the resolution order in the TOML header.
    fn resolve(t: &Table, kind: &str, effect: &str) -> Result<Option<u8>, String> {
        let one = |hits: Vec<u8>, what: &str| -> Result<Option<u8>, String> {
            match hits.as_slice() {
                [] => Ok(None),
                [c] => Ok(Some(*c)),
                _ => Err(format!(
                    "({kind}, {effect}) is ambiguous at {what}: {hits:?}"
                )),
            }
        };
        let eff = |r: &Row| r.effect.as_deref() == Some(effect);
        if let Some(c) = one(
            t.rows
                .iter()
                .filter(|r| r.any_kind && eff(r))
                .map(|r| r.code)
                .collect(),
            "any_kind",
        )? {
            return Ok(Some(c));
        }
        if t.no_exit.iter().any(|(k, e)| k == kind && e == effect) {
            return Ok(None);
        }
        let ek = |r: &&Row| r.effect_kinds.contains(kind);
        if let Some(c) = one(
            t.rows
                .iter()
                .filter(ek)
                .filter(|r| eff(r))
                .map(|r| r.code)
                .collect(),
            "effect_kinds",
        )? {
            return Ok(Some(c));
        }
        if t.rows.iter().any(|r| ek(&r)) {
            return Ok(Some(t.undeclared_effect_exit));
        }
        one(
            t.rows
                .iter()
                .filter(|r| r.kinds.contains(kind))
                .map(|r| r.code)
                .collect(),
            "kinds",
        )?
        .map(Some)
        .ok_or_else(|| format!("kind {kind} has no exit row"))
    }

    /// Every kind and every effect the kind table allows for it resolves to exactly one rule, the table names no
    /// unknown kind, and no kind is both effect-independent and effect-scoped.
    fn check_coverage(kinds: &[Kind], t: &Table) -> Result<(), String> {
        let known: BTreeSet<&str> = kinds.iter().map(|k| k.code.as_str()).collect();
        for r in &t.rows {
            for n in r.kinds.iter().chain(&r.effect_kinds) {
                if !known.contains(n.as_str()) {
                    return Err(format!("exit {} names unknown kind {n}", r.code));
                }
            }
        }
        for k in kinds {
            let plain = t.rows.iter().filter(|r| r.kinds.contains(&k.code)).count();
            let scoped = t.rows.iter().any(|r| r.effect_kinds.contains(&k.code));
            if plain > 1 || (plain == 1 && scoped) {
                return Err(format!(
                    "kind {} sits in {plain} kinds rows (effect-scoped: {scoped})",
                    k.code
                ));
            }
            for e in &k.effects {
                resolve(t, &k.code, e)?;
            }
        }
        Ok(())
    }

    fn effect_named(name: &str) -> Effect {
        Effect::ALL
            .into_iter()
            .find(|e| e.name() == name)
            .expect("known effect")
    }

    // ---- tests ---------------------------------------------------------------------------------------------------

    #[test]
    fn ct_err_34_machine_table_matches_seam_document_rows() {
        let doc = parse_doc_table(SEAM_DOC);
        assert_eq!(doc.len(), 17, "§3.26 has rows 0-15 and 17");
        let toml = parse_exit_table(EXIT_TOML).rows;
        assert_eq!(
            toml, doc,
            "cli-exit-codes.v1.toml rows differ from the §3.26 table"
        );
    }

    #[test]
    #[should_panic(expected = "effect-scoped cell names no kind")]
    fn ct_err_34_doc_parser_refuses_a_kindless_back_reference() {
        // The 0.4 wording of row 13 ("same kinds with `effect = none`") would resolve to nothing once row 12 stopped
        // listing kinds; the parser refuses it rather than reading it as every kind.
        let doc = "\n### 3.26 x\n\n| Exit | Meaning | Kinds |\n|---|---|---|\n\
                   | 13 | Deadline | same kinds with `effect = none` |\n";
        parse_doc_table(doc);
    }

    #[test]
    fn ct_err_34_doc_parser_reads_any_kind_and_named_rows() {
        // the paired positive for the refusal above
        let doc = "\n### 3.26 x\n\n| Exit | Meaning | Kinds |\n|---|---|---|\n\
                   | 12 | U | `outcome_unknown`; any kind with `effect = unknown` |\n\
                   | 13 | D | `deadline_exceeded` and `cancelled` with `effect = none` |\n\
                   | 15 | P | `effect = partial` |\n";
        let rows = parse_doc_table(doc);
        let r = |c: u8| rows.iter().find(|r| r.code == c).expect("row").clone();
        assert!(r(12).any_kind && r(12).kinds == set(&["outcome_unknown"]));
        assert_eq!(r(12).effect.as_deref(), Some("unknown"));
        assert!(!r(13).any_kind && r(13).effect_kinds == set(&["deadline_exceeded", "cancelled"]));
        assert!(r(15).any_kind && r(15).kinds.is_empty());
    }

    #[test]
    fn ct_err_34_kind_table_is_error_kind_all() {
        let from_toml: BTreeSet<String> = parse_kinds(KINDS_TOML)
            .into_iter()
            .map(|k| k.code)
            .collect();
        let from_rust: BTreeSet<String> = ErrorKind::ALL
            .iter()
            .map(|k| k.public_code().to_owned())
            .collect();
        assert_eq!(from_toml.len(), 44);
        assert_eq!(from_toml, from_rust);
    }

    #[test]
    fn ct_err_34_every_allowed_pair_resolves_once() {
        let kinds = parse_kinds(KINDS_TOML);
        let t = parse_exit_table(EXIT_TOML);
        assert_eq!(check_coverage(&kinds, &t), Ok(()));
    }

    #[test]
    fn ct_err_34_coverage_refuses_an_extra_kind() {
        // Owner condition 1: a kind table with one more kind than the exit table covers fails the check.
        let mut kinds = parse_kinds(KINDS_TOML);
        kinds.push(Kind {
            code: "brand_new_kind".to_owned(),
            effects: vec!["none".to_owned()],
        });
        let t = parse_exit_table(EXIT_TOML);
        assert_eq!(
            check_coverage(&kinds, &t),
            Err("kind brand_new_kind has no exit row".to_owned())
        );
        // and the paired positive: the same table without the extra kind passes (above), as does a table that
        // gains the row for it
        let mut t2 = t.clone();
        t2.rows
            .iter_mut()
            .find(|r| r.code == 1)
            .expect("row 1")
            .kinds
            .insert("brand_new_kind".to_owned());
        assert_eq!(check_coverage(&kinds, &t2), Ok(()));
    }

    #[test]
    fn ct_err_34_coverage_refuses_an_unknown_or_doubled_kind() {
        let kinds = parse_kinds(KINDS_TOML);
        let mut t = parse_exit_table(EXIT_TOML);
        t.rows
            .iter_mut()
            .find(|r| r.code == 5)
            .expect("row 5")
            .kinds
            .insert("not_a_kind".to_owned());
        assert_eq!(
            check_coverage(&kinds, &t),
            Err("exit 5 names unknown kind not_a_kind".to_owned())
        );
        let mut t = parse_exit_table(EXIT_TOML);
        t.rows
            .iter_mut()
            .find(|r| r.code == 6)
            .expect("row 6")
            .kinds
            .insert("not_found".to_owned());
        assert!(check_coverage(&kinds, &t).is_err_and(|e| e.contains("not_found")));
    }

    #[test]
    fn ct_err_34_exit_code_equals_the_machine_table_for_every_pair() {
        let t = parse_exit_table(EXIT_TOML);
        for kind in ErrorKind::ALL {
            for effect in Effect::ALL {
                let want = resolve(&t, kind.public_code(), effect.name()).expect("resolves");
                assert_eq!(
                    exit_code(kind, effect),
                    want,
                    "({}, {})",
                    kind.public_code(),
                    effect.name()
                );
            }
        }
    }

    #[test]
    fn ct_err_34_rules() {
        use ErrorKind as K;
        for kind in ErrorKind::ALL {
            assert_eq!(
                exit_code(kind, Effect::Partial),
                Some(15),
                "{}",
                kind.public_code()
            );
        }
        for effect in [Effect::None, Effect::Unknown, Effect::Committed] {
            assert_eq!(
                exit_code(K::OutcomeUnknown, effect),
                Some(12),
                "{}",
                effect.name()
            );
        }
        // the one pair kinds.v1.toml allows besides outcome_unknown, named explicitly (owner ruling)
        assert_eq!(exit_code(K::DeadlineExceeded, Effect::Unknown), Some(12));
        for k in [K::DeadlineExceeded, K::TransportFailure, K::Cancelled] {
            assert_eq!(exit_code(k, Effect::None), Some(13), "{}", k.public_code());
        }
        // committed on the two lifecycle kinds that do not allow it: reconcile, never success
        for k in [K::DeadlineExceeded, K::TransportFailure] {
            assert_eq!(
                exit_code(k, Effect::Committed),
                Some(12),
                "{}",
                k.public_code()
            );
        }
        assert_eq!(exit_code(K::NotFound, Effect::None), Some(5));
        assert_eq!(exit_code(K::Internal, Effect::None), Some(1));
        assert_eq!(exit_code(K::IntegrityFailure, Effect::None), Some(14));
    }

    #[test]
    fn ct_err_34_cancel_after_commit_has_no_exit_and_nothing_else_does() {
        // SEAM-20 INV-ERR-26: both halves, (cancelled, committed) has no error exit and (cancelled, none) does.
        assert_eq!(exit_code(ErrorKind::Cancelled, Effect::Committed), None);
        assert_eq!(exit_code(ErrorKind::Cancelled, Effect::None), Some(13));
        let none: Vec<_> = ErrorKind::ALL
            .into_iter()
            .flat_map(|k| Effect::ALL.into_iter().map(move |e| (k, e)))
            .filter(|&(k, e)| exit_code(k, e).is_none())
            .collect();
        assert_eq!(none, vec![(ErrorKind::Cancelled, Effect::Committed)]);
    }

    #[test]
    fn ct_err_34_never_success_never_accepted() {
        // SEAM-20 INV-ERR-01: no error maps to 0, and acceptance (17) is not an error exit.
        for kind in ErrorKind::ALL {
            for effect in Effect::ALL {
                let c = exit_code(kind, effect);
                assert!(
                    c != Some(EXIT_SUCCESS) && c != Some(EXIT_ACCEPTED),
                    "({kind:?}, {effect:?}) -> {c:?}"
                );
            }
        }
        let t = parse_exit_table(EXIT_TOML);
        let empty: Vec<u8> = t
            .rows
            .iter()
            .filter(|r| r.kinds.is_empty() && r.effect.is_none())
            .map(|r| r.code)
            .collect();
        assert_eq!(
            empty,
            vec![EXIT_SUCCESS, EXIT_ACCEPTED],
            "only 0 and 17 carry no kind"
        );
        let codes: BTreeSet<u8> = t.rows.iter().map(|r| r.code).collect();
        assert_eq!(codes, (0..=15).chain([17]).collect());
    }

    #[test]
    fn ct_err_34_any_kind_gaining_unknown_exits_12() {
        // SEAM-20 INV-ERR-14: both halves of the defensive rule. A kind table where provider_unavailable also allows
        // `unknown` still resolves, and to 12 (never 10, retry later); the same kind with `none` keeps its row.
        let mut kinds = parse_kinds(KINDS_TOML);
        kinds
            .iter_mut()
            .find(|k| k.code == "provider_unavailable")
            .expect("provider_unavailable")
            .effects
            .push("unknown".to_owned());
        let t = parse_exit_table(EXIT_TOML);
        assert_eq!(check_coverage(&kinds, &t), Ok(()));
        assert_eq!(resolve(&t, "provider_unavailable", "unknown"), Ok(Some(12)));
        assert_eq!(
            exit_code(ErrorKind::ProviderUnavailable, Effect::Unknown),
            Some(12)
        );
        assert_eq!(resolve(&t, "provider_unavailable", "none"), Ok(Some(10)));
        assert_eq!(
            exit_code(ErrorKind::ProviderUnavailable, Effect::None),
            Some(10)
        );
    }

    #[test]
    fn ct_err_34_run_exits_match_the_seam_document_row() {
        // the §3.26 rule row is the oracle: "nv-stx-plugin exit codes: 0 PASS, 20 product failure, ..."
        let row = SEAM_DOC
            .lines()
            .find(|l| l.starts_with("| nv-stx-plugin exit codes: "))
            .expect("the §3.26 run-exit row");
        let list = row
            .trim_start_matches("| nv-stx-plugin exit codes: ")
            .split(" |")
            .next()
            .expect("row text");
        let pairs: Vec<(u8, &str)> = list
            .split(", ")
            .map(|p| {
                let (n, name) = p.split_once(' ').expect("<number> <class>");
                (n.parse().expect("exit number"), name)
            })
            .collect();
        assert_eq!(
            pairs,
            [
                (EXIT_RUN_PASS, "PASS"),
                (EXIT_RUN_PRODUCT_FAILURE, "product failure"),
                (EXIT_RUN_HARNESS_FAILURE, "harness failure"),
                (EXIT_RUN_UNSUPPORTED, "unsupported"),
                (EXIT_RUN_NO_DATA, "NO DATA"),
            ]
        );
        // a run exit never collides with an error exit other than success (0): 20-23 are outside the nv-stxctl table
        for kind in ErrorKind::ALL {
            for effect in Effect::ALL {
                if let Some(c) = exit_code(kind, effect) {
                    assert!(!(20..=23).contains(&c), "({kind:?}, {effect:?}) -> {c}");
                }
            }
        }
    }

    #[test]
    fn ct_err_34_every_kind_effect_name_round_trips() {
        for kind in parse_kinds(KINDS_TOML) {
            for e in &kind.effects {
                assert_eq!(effect_named(e).name(), e);
            }
        }
    }
}
