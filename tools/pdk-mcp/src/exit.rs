//! The one table from an `nv-stxctl` exit code to the SEAM-20 kinds it stands for (per SEAM-20 §3.26; machine form
//! `schemas/errors/cli-exit-codes.v1.toml`, which the tests read as the independent oracle).
//!
//! An exit code names a class, not a single kind: exit 9 is any of `unsupported_feature`, `feature_not_installed`,
//! `plugin_missing` and `runtime_abi_incompatible`. So the MCP result carries a `kind` label for the class and the
//! full `kinds` list the CLI's table gives for that code; the adapter never guesses a narrower kind than the code says.

/// One row: the exit code, the class label the MCP result shows as `kind`, and the SEAM-20 kinds the code stands for.
pub(crate) struct ExitRow {
    pub(crate) code: i32,
    pub(crate) kind: &'static str,
    pub(crate) kinds: &'static [&'static str],
}

/// Per SEAM-20 §3.26, in code order. 0 and 17 are not error exits, so no kind maps to them.
pub(crate) const EXIT_TABLE: &[ExitRow] = &[
    ExitRow {
        code: 0,
        kind: "ok",
        kinds: &[],
    },
    ExitRow {
        code: 1,
        kind: "internal",
        kinds: &["internal"],
    },
    ExitRow {
        code: 2,
        kind: "invalid_argument",
        kinds: &[
            "invalid_argument",
            "validation_failed",
            "limit_exceeded",
            "payload_invalid",
            "protocol_violation",
            "misdirected",
        ],
    },
    ExitRow {
        code: 3,
        kind: "unauthenticated",
        kinds: &["unauthenticated"],
    },
    ExitRow {
        code: 4,
        kind: "permission_denied",
        kinds: &["permission_denied"],
    },
    ExitRow {
        code: 5,
        kind: "not_found",
        kinds: &["not_found"],
    },
    ExitRow {
        code: 6,
        kind: "conflict",
        kinds: &[
            "already_exists",
            "revision_conflict",
            "precondition_required",
            "state_conflict",
            "lock_conflict",
            "idempotency_conflict",
            "retention_protected",
            "fenced",
            "stale_generation",
        ],
    },
    ExitRow {
        code: 7,
        kind: "limit",
        kinds: &[
            "quota_exceeded",
            "parent_limit_exceeded",
            "insufficient_capacity",
        ],
    },
    ExitRow {
        code: 8,
        kind: "gate",
        kinds: &["gate_rejected", "gate_indeterminate", "not_released"],
    },
    ExitRow {
        code: 9,
        kind: "unsupported_feature",
        kinds: &[
            "unsupported_feature",
            "feature_not_installed",
            "plugin_missing",
            "runtime_abi_incompatible",
        ],
    },
    ExitRow {
        code: 10,
        kind: "unavailable",
        kinds: &[
            "provider_unavailable",
            "dependency_unavailable",
            "authority_unavailable",
            "quorum_unavailable",
            "key_unavailable",
            "freshness_unavailable",
            "device_lost",
            "not_ready",
        ],
    },
    ExitRow {
        code: 11,
        kind: "overloaded",
        kinds: &["overloaded", "resource_exhausted"],
    },
    ExitRow {
        code: 12,
        kind: "outcome_unknown",
        kinds: &["outcome_unknown"],
    },
    ExitRow {
        code: 13,
        kind: "transport_failure",
        kinds: &["deadline_exceeded", "transport_failure", "cancelled"],
    },
    ExitRow {
        code: 14,
        kind: "integrity_failure",
        kinds: &["integrity_failure"],
    },
    ExitRow {
        code: 15,
        kind: "partial",
        kinds: &[],
    },
    ExitRow {
        code: 17,
        kind: "accepted_not_complete",
        kinds: &[],
    },
];

/// The class label of an exit code no row names: never a success, never a guessed kind.
pub(crate) const UNKNOWN_EXIT: &str = "unknown_exit";

/// The row for `code`, if the table has one.
pub(crate) fn row(code: i32) -> Option<&'static ExitRow> {
    EXIT_TABLE.iter().find(|r| r.code == code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One `{ code = N, ... }` line of the oracle file: its code and the union of its `kinds` and `effect_kinds`.
    fn oracle_rows() -> Vec<(i32, Vec<String>)> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/errors/cli-exit-codes.v1.toml"
        );
        let text = std::fs::read_to_string(path).expect("read the SEAM-20 exit-code table");
        let list = |line: &str, key: &str| -> Vec<String> {
            let Some(at) = line.find(&format!("{key} = [")) else {
                return Vec::new();
            };
            let rest = &line[at + key.len() + 4..];
            let end = rest.find(']').expect("closed list");
            rest[..end]
                .split(',')
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        };
        text.lines()
            .map(str::trim)
            .filter(|l| l.starts_with("{ code = "))
            .map(|l| {
                let n: i32 = l["{ code = ".len()..]
                    .split(',')
                    .next()
                    .expect("code")
                    .trim()
                    .parse()
                    .expect("numeric code");
                let mut kinds = list(l, " kinds");
                kinds.extend(list(l, "effect_kinds"));
                (n, kinds)
            })
            .collect()
    }

    /// ALLOW: every code of SEAM-20's machine table has exactly one row here with the same kinds, in the same order,
    /// and no row here names a code the table lacks. The oracle is the schema file, not this table, so an edit that
    /// drifts either side fails here.
    #[test]
    fn exit_table_equals_the_seam_20_cli_exit_code_table() {
        let oracle = oracle_rows();
        assert!(oracle.len() >= 16, "parsed too few rows: {oracle:?}");
        let ours: Vec<(i32, Vec<String>)> = EXIT_TABLE
            .iter()
            .map(|r| (r.code, r.kinds.iter().map(|k| (*k).to_owned()).collect()))
            .collect();
        assert_eq!(ours, oracle);
    }

    /// DENY: a code outside the table has no row (it is shown as `unknown_exit`, never as success or a guessed kind);
    /// the error classes the brief names map as the CLI's table says.
    #[test]
    fn unknown_codes_have_no_row_and_named_classes_map() {
        for c in [16, 18, 69, 101, 125, -1, 255] {
            assert!(row(c).is_none(), "{c}");
        }
        let nine = row(9).expect("9");
        assert!(nine.kinds.contains(&"feature_not_installed"));
        assert!(nine.kinds.contains(&"unsupported_feature"));
        assert_eq!(row(13).expect("13").kind, "transport_failure");
        assert_eq!(row(0).expect("0").kind, "ok");
    }
}
