//! EX-D0-08 PR 2 (the XO's q134; nv-stx3's SEAM-19 rulings (b), Q1-Q5 and the exact-match ruling of 22 November
//! 2026): the grammar `nv-stx-helper` holds a data-service role release's `tmpfiles.d` fragment to before it runs
//! `systemd-tmpfiles`. The compiled `ROLE_TMPFILES` row is the authority: a line passes only when its type, path,
//! mode, user and group equal a line of its role's row, after the generic rules, and the fragment must carry every
//! row line.
//!
//! - The rows are written out here (not read from the compiled table) and must equal `ROLE_TMPFILES`, whose units and
//!   accounts are the `ROLE_ACCOUNTS` rows'.
//! - ALLOW: the shipped `packaging/storage/tmpfiles.d/nv-stx-storage.conf` and `packaging/lb/tmpfiles.d/nv-stx-lb.conf`,
//!   compiled in byte for byte (`include_bytes!`, so a drift between them and the table fails here), validate under
//!   their rows and cover them.
//! - DENY (exact match): the other role's path, a sibling-prefix path, a row path with its mode, user or group
//!   changed, an extra line, a path no role owns (`/var/lib/nv-stx/kms`, `/var/lib/nv-stx/agent`, `/run/nv-stx/helper`,
//!   the bare roots), a missing row line, a non-canonical path (trailing `/`, `//`, `..`, a glob).
//! - DENY (generic rules, checked first): `L`/`C`/`r`/`R`/`x` lines, `D` under `/var/lib`, a setuid or sticky mode, a
//!   world-writable mode, an age set, a `!` or `+` modifier, an `f` with content, a quoted field; and a bad line after
//!   the shipped good lines.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::core_layout::{
    FragmentError, FragmentRule, RELEASE_ROLE_TMPFILES, ROLE_ACCOUNTS, ROLE_TMPFILES,
    RoleTmpfilesRow, RoleTmpfilesType, parse_role_tmpfiles, role_tmpfiles,
};

/// The shipped storage fragment, byte for byte.
const STORAGE_FRAGMENT: &[u8] =
    include_bytes!("../../../packaging/storage/tmpfiles.d/nv-stx-storage.conf");
/// The shipped lb fragment, byte for byte.
const LB_FRAGMENT: &[u8] = include_bytes!("../../../packaging/lb/tmpfiles.d/nv-stx-lb.conf");
/// The shipped TiKV and PD fragment (TPR first install), byte for byte: both members' releases carry it.
const META_FRAGMENT: &[u8] = include_bytes!("../../../packaging/meta/tmpfiles.d/nv-stx-meta.conf");

/// The TiKV and PD units, which share [`META_LINES`].
const META_UNITS: [&str; 2] = ["nv-stx-tikv.service", "nv-stx-pd.service"];

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn storage() -> &'static RoleTmpfilesRow {
    role_tmpfiles("nv-stx-storage.service").unwrap()
}

fn lb() -> &'static RoleTmpfilesRow {
    role_tmpfiles("nv-stx-lb.service").unwrap()
}

/// A row line written out: type, path, mode, user, group.
type Line = (
    RoleTmpfilesType,
    &'static str,
    u16,
    &'static str,
    &'static str,
);

/// The storage row, written out from the rulings (Q1 the root-owned `/srv` line, Q2 the agent's services directory,
/// every other line the role account's) and the shipped fragment's comments.
const STORAGE_LINES: [Line; 10] = {
    use RoleTmpfilesType::Dir;
    let s = "nvstx-storage";
    [
        (Dir, "/srv/nv-stx/pools", 0o755, "root", "root"),
        (Dir, "/var/lib/nv-stx/storage", 0o700, s, s),
        (
            Dir,
            "/var/lib/nv-stx/services/storage",
            0o2750,
            "nvstx-agent",
            s,
        ),
        // CP-001 / S4.23 T2 (b) P1: the webhook files, storage's
        (Dir, "/var/lib/nv-stx/services/storage/webhook", 0o700, s, s),
        (Dir, "/var/lib/nv-stx/keys/storage", 0o700, s, s),
        (Dir, "/var/lib/nv-stx/producers/nvstx-storage", 0o700, s, s),
        (Dir, "/run/nv-stx/storage", 0o2750, s, "nvstx-lb"),
        (Dir, "/run/nv-stx/mdbroker", 0o2750, s, "nvstx-mdadmin"),
        (
            Dir,
            "/run/nv-stx/supervisor/storage",
            0o2750,
            s,
            "nvstx-agent",
        ),
        (Dir, "/run/nv-stx/workers", 0o711, s, s),
    ]
};

/// The lb row, written out likewise.
const LB_LINES: [Line; 6] = {
    use RoleTmpfilesType::Dir;
    let b = "nvstx-lb";
    [
        (Dir, "/var/lib/nv-stx/lb", 0o700, b, b),
        (Dir, "/var/lib/nv-stx/services/lb", 0o2750, "nvstx-agent", b),
        (Dir, "/var/lib/nv-stx/keys/lb", 0o700, b, b),
        (Dir, "/var/lib/nv-stx/producers/nvstx-lb", 0o700, b, b),
        (Dir, "/run/nv-stx/supervisor/lb", 0o2750, b, "nvstx-agent"),
        (Dir, "/run/nv-stx/lbworkers", 0o711, b, b),
    ]
};

/// The TiKV and PD row (SEAM-19 §3.9 `tikv/ pd/` and `keys/tikv/` the account's 0700, Q2 each member's services
/// directory the agent's 2750 in the account's group), written out likewise.
const META_LINES: [Line; 5] = {
    use RoleTmpfilesType::Dir;
    let t = "nvstx-tikv";
    [
        (Dir, "/var/lib/nv-stx/tikv", 0o700, t, t),
        (Dir, "/var/lib/nv-stx/pd", 0o700, t, t),
        (Dir, "/var/lib/nv-stx/keys/tikv", 0o700, t, t),
        (
            Dir,
            "/var/lib/nv-stx/services/metadata-tikv",
            0o2750,
            "nvstx-agent",
            t,
        ),
        (
            Dir,
            "/var/lib/nv-stx/services/metadata-pd",
            0o2750,
            "nvstx-agent",
            t,
        ),
    ]
};

fn compiled(row: &RoleTmpfilesRow) -> Vec<Line> {
    row.lines
        .iter()
        .map(|e| (e.kind, e.path, e.mode, e.user, e.group))
        .collect()
}

/// The rows written out equal the compiled table; their units and accounts are the role accounts' rows; no other unit
/// has a row; no row names a path twice.
#[test]
fn ex_d0_08_the_role_tmpfiles_rows_are_the_rulings_and_the_role_account_units() {
    assert_eq!(RELEASE_ROLE_TMPFILES, "share/tmpfiles.d/nv-stx-role.conf");
    assert_eq!(ROLE_TMPFILES.len(), 4);
    assert_eq!(
        (storage().unit, storage().account),
        ("nv-stx-storage.service", "nvstx-storage")
    );
    assert_eq!((lb().unit, lb().account), ("nv-stx-lb.service", "nvstx-lb"));
    assert_eq!(compiled(storage()), STORAGE_LINES);
    assert_eq!(compiled(lb()), LB_LINES);
    for unit in META_UNITS {
        let row = role_tmpfiles(unit).unwrap();
        assert_eq!((row.unit, row.account), (unit, "nvstx-tikv"));
        assert_eq!(compiled(row), META_LINES, "{unit}");
    }
    let accounts: Vec<_> = ROLE_ACCOUNTS.iter().map(|r| (r.unit, r.account)).collect();
    let tmpfiles: Vec<_> = ROLE_TMPFILES.iter().map(|r| (r.unit, r.account)).collect();
    assert_eq!(tmpfiles, accounts);
    assert_eq!(role_tmpfiles("nv-stx-kms.service"), None);
    for row in &ROLE_TMPFILES {
        let mut paths: Vec<_> = row.lines.iter().map(|e| e.path).collect();
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), row.lines.len(), "{}", row.unit);
    }
}

/// ALLOW: the shipped fragments, byte for byte, validate under their rows and parse to exactly the rows' lines in
/// file order; each is refused under the other role's row.
#[test]
fn ex_d0_08_the_shipped_storage_and_lb_fragments_validate_and_cover_their_rows() {
    let got: Vec<Line> = parse_role_tmpfiles(STORAGE_FRAGMENT, storage())
        .unwrap()
        .iter()
        .map(|e| (e.kind, e.path, e.mode, e.user, e.group))
        .collect();
    assert_eq!(got, STORAGE_LINES);
    let got: Vec<Line> = parse_role_tmpfiles(LB_FRAGMENT, lb())
        .unwrap()
        .iter()
        .map(|e| (e.kind, e.path, e.mode, e.user, e.group))
        .collect();
    assert_eq!(got, LB_LINES);
    // each fragment is its own row's: storage's first line (/srv) is on no lb line, and lb's on no storage line
    refuses(lb(), &text(STORAGE_FRAGMENT), 6, FragmentRule::NotOnRow);
    refuses(storage(), &text(LB_FRAGMENT), 6, FragmentRule::NotOnRow);
}

/// TPR first install. ALLOW: the shipped TiKV and PD fragment, byte for byte, validates under both members' rows and
/// parses to exactly their lines in file order. DENY: it is refused under the storage and lb rows (its first line, the
/// TiKV data directory, is on neither), and the storage fragment is refused under a member's row (its `/srv` line).
#[test]
fn tpr_the_shipped_meta_fragment_validates_under_both_member_rows_only() {
    for unit in META_UNITS {
        let got: Vec<Line> = parse_role_tmpfiles(META_FRAGMENT, role_tmpfiles(unit).unwrap())
            .unwrap()
            .iter()
            .map(|e| (e.kind, e.path, e.mode, e.user, e.group))
            .collect();
        assert_eq!(got, META_LINES, "{unit}");
        refuses(
            role_tmpfiles(unit).unwrap(),
            &text(STORAGE_FRAGMENT),
            6,
            FragmentRule::NotOnRow,
        );
    }
    refuses(storage(), &text(META_FRAGMENT), 5, FragmentRule::NotOnRow);
    refuses(lb(), &text(META_FRAGMENT), 5, FragmentRule::NotOnRow);
}

/// ALLOW: the order of the lines is free, and spacing, tabs, comments and blank lines are not part of a line.
#[test]
fn ex_d0_08_allow_the_row_in_any_order_and_spacing() {
    let shipped = text(STORAGE_FRAGMENT);
    let mut reversed: Vec<&str> = shipped
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    reversed.reverse();
    let mut t = reversed.join("\n");
    t.push('\n');
    let t = t.replace("d     /srv/nv-stx/pools", "\n# c\nd\t/srv/nv-stx/pools\t");
    assert_eq!(
        parse_role_tmpfiles(t.as_bytes(), storage()).unwrap().len(),
        STORAGE_LINES.len()
    );
}

fn refuses(row: &'static RoleTmpfilesRow, text: &str, line: usize, rule: FragmentRule) {
    assert_eq!(
        parse_role_tmpfiles(text.as_bytes(), row),
        Err(FragmentError { line, rule }),
        "{text:?}"
    );
}

/// The shipped storage fragment with the line whose path field is `path` replaced by `line`, and the 1-based number of
/// that line.
fn storage_with(path: &str, line: &str) -> (String, usize) {
    let mut at = 0;
    let mut out = String::new();
    for (i, l) in text(STORAGE_FRAGMENT).lines().enumerate() {
        if !l.starts_with('#') && l.split_whitespace().nth(1) == Some(path) {
            out.push_str(line);
            at = i + 1;
        } else {
            out.push_str(l);
        }
        out.push('\n');
    }
    assert_ne!(at, 0, "no line names {path}");
    (out, at)
}

/// The shipped storage fragment plus `line` at the end, and that line's number.
fn storage_plus(line: &str) -> (String, usize) {
    let good = text(STORAGE_FRAGMENT);
    let n = good.lines().count() + 1;
    (format!("{good}{line}\n"), n)
}

/// DENY (exact match, nv-stx3's list): each case refused at its line with `not_on_row`, after passing the generic rules.
#[test]
fn ex_d0_08_deny_a_line_that_is_not_exactly_a_row_line() {
    let s = "nvstx-storage nvstx-storage -";
    let rewritten: Vec<(&str, String)> = vec![
        // a sibling-prefix path
        (
            "/run/nv-stx/storage",
            "d /run/nv-stx/storage-x 2750 nvstx-storage nvstx-lb -".into(),
        ),
        (
            "/var/lib/nv-stx/storage",
            format!("d /var/lib/nv-stx/storagex 0700 {s}"),
        ),
        // a listed path with its mode, user or group changed (one each)
        (
            "/run/nv-stx/storage",
            "d /run/nv-stx/storage 0750 nvstx-storage nvstx-lb -".into(),
        ),
        (
            "/run/nv-stx/storage",
            "d /run/nv-stx/storage 2750 nvstx-lb nvstx-lb -".into(),
        ),
        (
            "/run/nv-stx/storage",
            "d /run/nv-stx/storage 2750 nvstx-storage nvstx-storage -".into(),
        ),
        (
            "/srv/nv-stx/pools",
            "d /srv/nv-stx/pools 0775 root root -".into(),
        ),
        (
            "/srv/nv-stx/pools",
            "d /srv/nv-stx/pools 0755 nvstx-storage root -".into(),
        ),
        (
            "/srv/nv-stx/pools",
            "d /srv/nv-stx/pools 0755 root nvstx-storage -".into(),
        ),
        (
            "/var/lib/nv-stx/services/storage",
            "d /var/lib/nv-stx/services/storage 0750 nvstx-agent nvstx-storage -".into(),
        ),
        // the type is part of the key
        (
            "/run/nv-stx/workers",
            format!("z /run/nv-stx/workers 0711 {s}"),
        ),
        (
            "/run/nv-stx/workers",
            format!("D /run/nv-stx/workers 0711 {s}"),
        ),
    ];
    for (path, line) in &rewritten {
        let (t, at) = storage_with(path, line);
        refuses(storage(), &t, at, FragmentRule::NotOnRow);
    }
    let appended = [
        // the other role's path in a storage fragment
        "d /var/lib/nv-stx/lb 0700 nvstx-lb nvstx-lb -".to_owned(),
        "d /run/nv-stx/supervisor/lb 2750 nvstx-lb nvstx-agent -".to_owned(),
        format!("d /var/lib/nv-stx/lb 0700 {s}"),
        // an extra line not on the row, under a row path
        format!("d /run/nv-stx/storage/sub 0700 {s}"),
        format!("f /var/lib/nv-stx/storage/marker 0640 {s}"),
        format!("D /run/nv-stx/storage/tmp 0750 {s}"),
        // paths that are no role's, and the bare roots
        format!("d /var/lib/nv-stx/kms 0700 {s}"),
        format!("d /var/lib/nv-stx/agent 0700 {s}"),
        format!("d /run/nv-stx/helper 0700 {s}"),
        format!("d /run/nv-stx 0755 {s}"),
        format!("d /var/lib/nv-stx 0755 {s}"),
        "d /run/nv-stx 0755 root root -".to_owned(),
        "d /var/lib/nv-stx 0755 root root -".to_owned(),
        // outside every tree
        format!("d /etc/nv-stx/storage 0700 {s}"),
        "d /etc/sudoers.d 0750 root root -".to_owned(),
        "d /srv/nv-stx/poolz 0755 root root -".to_owned(),
    ];
    for line in &appended {
        let (t, at) = storage_plus(line);
        refuses(storage(), &t, at, FragmentRule::NotOnRow);
    }
    // the lb row likewise: storage's paths and a sibling prefix
    let lb_text = text(LB_FRAGMENT);
    let n = lb_text.lines().count() + 1;
    for line in [
        "d /run/nv-stx/storage 2750 nvstx-storage nvstx-lb -",
        "d /var/lib/nv-stx/lb-x 0700 nvstx-lb nvstx-lb -",
        "d /run/nv-stx/lbworkers2 0711 nvstx-lb nvstx-lb -",
    ] {
        refuses(
            lb(),
            &format!("{lb_text}{line}\n"),
            n,
            FragmentRule::NotOnRow,
        );
    }
}

/// DENY (coverage): a fragment missing any one row line is refused (line 0, `row_line_missing`), as are an empty
/// fragment and one carrying a row line twice (`duplicate`, at the second).
#[test]
fn ex_d0_08_deny_a_fragment_missing_a_row_line_or_repeating_one() {
    for (row, bytes) in [(storage(), STORAGE_FRAGMENT), (lb(), LB_FRAGMENT)] {
        let all = text(bytes);
        let lines: Vec<&str> = all.lines().collect();
        let data: Vec<usize> = (0..lines.len())
            .filter(|&i| !lines[i].trim().is_empty() && !lines[i].starts_with('#'))
            .collect();
        assert_eq!(data.len(), row.lines.len(), "{}", row.unit);
        for &drop in &data {
            let t: String = lines
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != drop)
                .map(|(_, l)| format!("{l}\n"))
                .collect();
            refuses(row, &t, 0, FragmentRule::RowLineMissing);
        }
        refuses(row, "", 0, FragmentRule::RowLineMissing);
        refuses(row, "# only a comment\n", 0, FragmentRule::RowLineMissing);
        let first = lines[data[0]];
        refuses(
            row,
            &format!("{all}{first}\n"),
            lines.len() + 1,
            FragmentRule::Duplicate,
        );
    }
}

/// DENY (canonical paths): a row path written with a trailing `/`, a doubled `/`, a `.` or `..` component, or a glob is
/// refused by its path rule, never normalised into a match.
#[test]
fn ex_d0_08_deny_a_non_canonical_row_path() {
    use FragmentRule::{PathCharacter, PathNotAbsolute, PathNotNormalised};
    let tail = "2750 nvstx-storage nvstx-lb -";
    for (path, rule) in [
        ("/run/nv-stx/storage/", PathNotNormalised),
        ("/run/nv-stx//storage", PathNotNormalised),
        ("/run/nv-stx/./storage", PathNotNormalised),
        ("/run/nv-stx/x/../storage", PathNotNormalised),
        (
            "/var/lib/nv-stx/../../run/nv-stx/storage",
            PathNotNormalised,
        ),
        ("/run/nv-stx/stor*", PathCharacter),
        ("/run/nv-stx/storag?", PathCharacter),
        ("/run/nv-stx/[s]torage", PathCharacter),
        ("run/nv-stx/storage", PathNotAbsolute),
    ] {
        let (t, at) = storage_with("/run/nv-stx/storage", &format!("d {path} {tail}"));
        refuses(storage(), &t, at, rule);
    }
}

/// DENY (generic rules, the first layer): each refused by its own rule, even on a row path, before the exact match.
#[test]
fn ex_d0_08_deny_each_generic_rule_before_the_exact_match() {
    use FragmentRule::{
        Age, Argument, FieldCount, LineModifier, LineType, ModeSetuidOrSticky, ModeSyntax,
        ModeWorldWritable, Quote, VolatileOutsideRun,
    };
    let s = "nvstx-storage nvstx-storage";
    let cases: Vec<(String, FragmentRule)> = vec![
        (
            "L /var/lib/nv-stx/storage/l - - - - /etc/shadow".into(),
            LineType,
        ),
        (
            "C /var/lib/nv-stx/storage/c - - - - /etc/shadow".into(),
            LineType,
        ),
        ("r /var/lib/nv-stx/storage - - - -".into(), LineType),
        ("R /var/lib/nv-stx/storage - - - -".into(), LineType),
        ("x /var/lib/nv-stx/storage - - - -".into(), LineType),
        ("e /run/nv-stx/storage - - - -".into(), LineType),
        (
            "d! /run/nv-stx/workers 0711 nvstx-storage nvstx-storage -".into(),
            LineModifier,
        ),
        (
            "d+ /run/nv-stx/workers 0711 nvstx-storage nvstx-storage -".into(),
            LineModifier,
        ),
        (
            "z- /run/nv-stx/workers 0711 nvstx-storage nvstx-storage -".into(),
            LineModifier,
        ),
        (
            format!("f /var/lib/nv-stx/storage/x 0640 {s} - content"),
            Argument,
        ),
        (format!("d /var/lib/nv-stx/storage 0700 {s}"), FieldCount),
        (
            format!("D /var/lib/nv-stx/storage 0700 {s} -"),
            VolatileOutsideRun,
        ),
        (
            "D /srv/nv-stx/pools 0755 root root -".into(),
            VolatileOutsideRun,
        ),
        (
            format!("d /run/nv-stx/workers 4711 {s} -"),
            ModeSetuidOrSticky,
        ),
        (
            format!("d /run/nv-stx/workers 1711 {s} -"),
            ModeSetuidOrSticky,
        ),
        (
            format!("d /run/nv-stx/workers 0713 {s} -"),
            ModeWorldWritable,
        ),
        (
            format!("d /run/nv-stx/workers 0777 {s} -"),
            ModeWorldWritable,
        ),
        (format!("d /run/nv-stx/workers 711 {s} -"), ModeSyntax),
        (format!("d /run/nv-stx/workers 0711 {s} 10d"), Age),
        (format!("d /run/nv-stx/workers 0711 {s} 0"), Age),
        (format!("d \"/run/nv-stx/workers\" 0711 {s} -"), Quote),
    ];
    for (line, rule) in &cases {
        let (t, at) = storage_plus(line);
        refuses(storage(), &t, at, *rule);
    }
}

/// DENY: one bad line appended to the shipped good lines refuses the whole fragment, at that line, for both rows.
#[test]
fn ex_d0_08_deny_a_bad_line_after_good_ones_refuses_the_whole_fragment() {
    for (row, bytes, bad) in [
        (
            storage(),
            STORAGE_FRAGMENT,
            "d /etc/nv-stx/evil 0700 nvstx-storage nvstx-storage -",
        ),
        (
            storage(),
            STORAGE_FRAGMENT,
            "L /var/lib/nv-stx/storage/l - - - - /",
        ),
        (
            lb(),
            LB_FRAGMENT,
            "d /var/lib/nv-stx/lb/x 0777 nvstx-lb nvstx-lb -",
        ),
        (
            lb(),
            LB_FRAGMENT,
            "d /var/lib/nv-stx/lb/x 0700 nvstx-lb nvstx-lb -",
        ),
    ] {
        let good = text(bytes);
        let t = format!("{good}{bad}\n");
        let line = good.lines().count() + 1;
        let e = parse_role_tmpfiles(t.as_bytes(), row).unwrap_err();
        assert_eq!(e.line, line, "{}: {bad}", row.unit);
    }
}
