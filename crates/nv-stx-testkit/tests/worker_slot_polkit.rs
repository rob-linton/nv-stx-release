//! The two independent worker-slot range checks agree (SEAM-19 §3.5, §3.8; OD-DEP-06). The CT-DEP number is
//! assigned by the SEAM-19 owner in the docs PR; until then the test carries no number.
//!
//! The polkit rule `packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules` and storage's decimal check
//! `nv_stx_config::worker_slots::SlotUid::parse` are two spellings of one range, [1000000, 1001023]. The oracle is
//! numeric: each is compared with `FIRST <= n <= LAST` over 999000..=1002100 and with a list of non-canonical names.
//! The rule's regex is run by the `regex` crate (its syntax here is the common subset of JavaScript and Rust:
//! anchors, groups, alternation, classes, counted repeats, an escaped dot). This crate holds the test because
//! `regex` is a [tool] dependency, never one of nv-stx-config.
//!
//! DENY: 999999 and 1001024 are refused by both, and so are signed, zero-padded, spaced, suffixed and path-like
//! names, and every verb but start, stop and kill. PRESERVE: 1000000 and 1001023 are accepted by both.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::Path;

use nv_stx_config::worker_slots::{SLOT_UID_FIRST, SLOT_UID_LAST, SlotUid};

fn rules() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules");
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

/// The rule's slot regex, from the one `var slot = /…/;` line.
fn slot_regex() -> regex::Regex {
    let text = rules();
    let mut found = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("var slot = /"))
        .filter_map(|l| l.strip_suffix("/;"));
    let re = found.next().expect("one `var slot = /…/;` line");
    assert!(found.next().is_none(), "exactly one slot regex");
    regex::Regex::new(re).unwrap()
}

#[test]
fn polkit_and_storage_agree_with_the_numeric_range() {
    let re = slot_regex();
    let in_range = |n: u32| (SLOT_UID_FIRST..=SLOT_UID_LAST).contains(&n);
    for n in 999_000_u32..=1_002_100 {
        let polkit = re.is_match(&format!("nvstx-worker@{n}.service"));
        let storage = SlotUid::parse(&n.to_string()).is_some();
        assert_eq!(polkit, in_range(n), "polkit, uid {n}");
        assert_eq!(storage, in_range(n), "storage, uid {n}");
    }
    // the named ends, both halves
    for (n, ok) in [
        (999_999, false),
        (1_000_000, true),
        (1_001_023, true),
        (1_001_024, false),
        (1_065_535, false),
    ] {
        assert_eq!(re.is_match(&format!("nvstx-worker@{n}.service")), ok, "{n}");
        assert_eq!(SlotUid::parse(&n.to_string()).is_some(), ok, "{n}");
    }
}

#[test]
fn non_canonical_names_are_refused_by_both() {
    let re = slot_regex();
    for uid in [
        "01000000",
        "+1000000",
        "-1000000",
        " 1000000",
        "1000000 ",
        "1e6",
        "",
        "0",
        "1000000\n",
    ] {
        assert!(
            !re.is_match(&format!("nvstx-worker@{uid}.service")),
            "polkit {uid:?}"
        );
        assert_eq!(SlotUid::parse(uid), None, "storage {uid:?}");
    }
    for unit in [
        "nvstx-worker@1000000.service.d",
        "nvstx-worker@1000000.socket",
        "nvstx-worker@1000000.service\n",
        "x-nvstx-worker@1000000.service",
        "../nvstx-worker@1000000.service",
        "nvstx-worker@.service",
        "nvstx-worker@1000000\\x2e.service",
        "nv-stx-storage.service",
    ] {
        assert!(!re.is_match(unit), "polkit {unit:?}");
    }
}

#[test]
fn the_rule_grants_only_start_stop_kill_to_storage() {
    let text = rules();
    let code: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    // exactly one YES, guarded by the slot match and the three verbs
    let yes: Vec<&&str> = code
        .iter()
        .filter(|l| l.contains("polkit.Result.YES"))
        .collect();
    assert_eq!(
        yes,
        [
            &"if (slot.test(unit) && (verb === \"start\" || verb === \"stop\" || verb === \"kill\")) { return polkit.Result.YES; }"
        ]
    );
    // another subject is not handled; another action of storage, StartTransientUnit included (no unit detail), is NO
    assert!(code.contains(
        &"if (subject.user !== \"nvstx-storage\") { return polkit.Result.NOT_HANDLED; }"
    ));
    assert!(code.contains(
        &"if (action.id !== \"org.freedesktop.systemd1.manage-units\") { return polkit.Result.NO; }"
    ));
    assert_eq!(code.last(), Some(&"});"));
    assert!(code.contains(&"return polkit.Result.NO;"));
}

// ---- S2.7 (SEAM-16 OD-EXT-04 (a)): the lb's own rule 51-nv-stx-lbworker.rules and LbSlotUid::parse ----

fn lb_rules() -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/lb/polkit-1/rules.d/51-nv-stx-lbworker.rules");
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {} is not readable (NO DATA): {e}", p.display()))
}

fn regex_of(text: &str) -> regex::Regex {
    let mut found = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("var slot = /"))
        .filter_map(|l| l.strip_suffix("/;"));
    let re = found.next().expect("one `var slot = /…/;` line");
    assert!(found.next().is_none(), "exactly one slot regex");
    regex::Regex::new(re).unwrap()
}

/// ALLOW nvstx-lbworker@1065536 and @1069631, by the rule and by the lb's parse; DENY @1065535 and @1069632, every
/// uid outside the range (numeric oracle over both edges), a storage worker unit, and non-canonical names.
#[test]
fn the_lb_rule_and_the_lb_parse_agree_with_the_numeric_range() {
    use nv_stx_config::worker_slots::{LB_SLOT_UID_FIRST, LB_SLOT_UID_LAST, LbSlotUid};
    let re = regex_of(&lb_rules());
    let in_range = |n: u32| (LB_SLOT_UID_FIRST..=LB_SLOT_UID_LAST).contains(&n);
    for n in (1_064_000_u32..=1_066_100).chain(1_068_900..=1_071_000) {
        let polkit = re.is_match(&format!("nvstx-lbworker@{n}.service"));
        let lb = LbSlotUid::parse(&n.to_string()).is_some();
        assert_eq!(polkit, in_range(n), "polkit, uid {n}");
        assert_eq!(lb, in_range(n), "lb, uid {n}");
    }
    // every uid in the range, so no digit-class hole hides in the middle of the regex
    for n in LB_SLOT_UID_FIRST..=LB_SLOT_UID_LAST {
        assert!(re.is_match(&format!("nvstx-lbworker@{n}.service")), "{n}");
    }
    for (n, ok) in [
        (1_065_535, false),
        (1_065_536, true),
        (1_069_631, true),
        (1_069_632, false),
    ] {
        assert_eq!(
            re.is_match(&format!("nvstx-lbworker@{n}.service")),
            ok,
            "{n}"
        );
        assert_eq!(LbSlotUid::parse(&n.to_string()).is_some(), ok, "{n}");
    }
    for unit in [
        "nvstx-worker@1000000.service",
        "nvstx-worker@1065536.service",
        "nvstx-lbworker@01065536.service",
        "nvstx-lbworker@+1065536.service",
        "nvstx-lbworker@1065536.service.d",
        "nvstx-lbworker@1065536.socket",
        "nvstx-lbworker@.service",
        "x-nvstx-lbworker@1065536.service",
        "nv-stx-lb.service",
    ] {
        assert!(!re.is_match(unit), "polkit {unit:?}");
    }
}

/// DENY: storage's rule never grants an lb worker unit (its regex is nvstx-worker@ in storage's range only), and the
/// lb's rule is a separate subject: nvstx-lb only, start/stop/kill only, every other action NO.
#[test]
fn the_lb_rule_is_nvstx_lb_only_and_storage_never_reaches_an_lb_worker() {
    let storage = slot_regex();
    for n in [1_065_536_u32, 1_069_631] {
        assert!(
            !storage.is_match(&format!("nvstx-lbworker@{n}.service")),
            "{n}"
        );
        assert!(
            !storage.is_match(&format!("nvstx-worker@{n}.service")),
            "{n}"
        );
    }
    let text = lb_rules();
    let code: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .collect();
    let yes: Vec<&&str> = code
        .iter()
        .filter(|l| l.contains("polkit.Result.YES"))
        .collect();
    assert_eq!(
        yes,
        [
            &"if (slot.test(unit) && (verb === \"start\" || verb === \"stop\" || verb === \"kill\")) { return polkit.Result.YES; }"
        ]
    );
    assert!(
        code.contains(&"if (subject.user !== \"nvstx-lb\") { return polkit.Result.NOT_HANDLED; }")
    );
    assert!(code.contains(
        &"if (action.id !== \"org.freedesktop.systemd1.manage-units\") { return polkit.Result.NO; }"
    ));
    assert_eq!(code.last(), Some(&"});"));
    assert!(code.contains(&"return polkit.Result.NO;"));
}
