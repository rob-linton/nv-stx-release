//! EX-D0-08 PR 2 (the XO's q134; nv-stx3's SEAM-19 rulings (b) and Q1-Q5 of 22 November 2026): the grammar
//! `nv-stx-helper` holds a data-service role release's `tmpfiles.d` fragment to before it runs `systemd-tmpfiles`.
//!
//! - The rows are written out here from the rulings' text (not read from the compiled table) and must equal
//!   `ROLE_TMPFILES`, whose units and accounts are the `ROLE_ACCOUNTS` rows'.
//! - ALLOW: the shipped `packaging/storage/tmpfiles.d/nv-stx-storage.conf` and `packaging/lb/tmpfiles.d/nv-stx-lb.conf`
//!   validate unchanged under their rows, and their parse equals the lines transcribed here; `D` under `/run/nv-stx`,
//!   `f` without content and `z` lines are accepted.
//! - DENY, each asserted by line and rule: an `/etc` path, `..`, a world-writable mode, a foreign user, a group off the
//!   row, `L`/`C`/`r`/`R`/`x` lines, the `/srv` line with one byte changed, `D` under `/var/lib`, a setuid mode, an
//!   age set, a `!` or `+` modifier, an `f` with content, and a bad line appended to the shipped good lines.
//!
//! The fixtures are read at run time from `CARGO_MANIFEST_DIR`, never through an out-of-package `include_str!`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::core_layout::{
    FragmentError, FragmentRule, RELEASE_ROLE_TMPFILES, ROLE_ACCOUNTS, ROLE_TMPFILES,
    RoleTmpfilesLine, RoleTmpfilesRow, RoleTmpfilesType, parse_role_tmpfiles, role_tmpfiles,
};

fn shipped(role: &str) -> String {
    let path = format!(
        "{}/../../packaging/{role}/tmpfiles.d/nv-stx-{role}.conf",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("harness: {path} is unreadable (NO DATA): {e}"))
}

fn storage() -> &'static RoleTmpfilesRow {
    role_tmpfiles("nv-stx-storage.service").unwrap()
}

fn lb() -> &'static RoleTmpfilesRow {
    role_tmpfiles("nv-stx-lb.service").unwrap()
}

/// A line written out: type, path, mode, user, group.
fn l(kind: RoleTmpfilesType, path: &str, mode: u16, user: &str, group: &str) -> RoleTmpfilesLine {
    RoleTmpfilesLine {
        kind,
        path: path.to_owned(),
        mode,
        user: user.to_owned(),
        group: group.to_owned(),
    }
}

/// A row written out: unit, account, services directory, groups, extra line.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    Option<&'static str>,
);

/// The rulings' rows, written out: Q1 (storage's `/srv` line only), Q2 (the services directory), Q3 (the groups).
#[test]
fn ex_d0_08_the_role_tmpfiles_rows_are_the_rulings_and_the_role_account_units() {
    assert_eq!(RELEASE_ROLE_TMPFILES, "share/tmpfiles.d/nv-stx-role.conf");
    let written: [Row; 2] = [
        (
            "nv-stx-storage.service",
            "nvstx-storage",
            "/var/lib/nv-stx/services/storage",
            &["nvstx-storage", "nvstx-lb", "nvstx-mdadmin", "nvstx-agent"],
            Some("d /srv/nv-stx/pools 0755 root root -"),
        ),
        (
            "nv-stx-lb.service",
            "nvstx-lb",
            "/var/lib/nv-stx/services/lb",
            &["nvstx-lb", "nvstx-agent"],
            None,
        ),
    ];
    let compiled: Vec<_> = ROLE_TMPFILES
        .iter()
        .map(|r| (r.unit, r.account, r.services_dir, r.groups, r.extra))
        .collect();
    assert_eq!(compiled, written);
    let accounts: Vec<_> = ROLE_ACCOUNTS.iter().map(|r| (r.unit, r.account)).collect();
    let tmpfiles: Vec<_> = ROLE_TMPFILES.iter().map(|r| (r.unit, r.account)).collect();
    assert_eq!(tmpfiles, accounts);
    assert_eq!(role_tmpfiles("nv-stx-kms.service"), None);
}

/// ALLOW: the shipped storage and lb fragments validate unchanged, and parse to exactly the lines written out here.
#[test]
fn ex_d0_08_the_shipped_storage_and_lb_fragments_validate() {
    use RoleTmpfilesType::Dir;
    let s = "nvstx-storage";
    assert_eq!(
        parse_role_tmpfiles(shipped("storage").as_bytes(), storage()).unwrap(),
        [
            l(Dir, "/srv/nv-stx/pools", 0o755, "root", "root"),
            l(Dir, "/var/lib/nv-stx/storage", 0o700, s, s),
            l(
                Dir,
                "/var/lib/nv-stx/services/storage",
                0o2750,
                "nvstx-agent",
                s
            ),
            l(Dir, "/var/lib/nv-stx/keys/storage", 0o700, s, s),
            l(Dir, "/var/lib/nv-stx/producers/nvstx-storage", 0o700, s, s),
            l(Dir, "/run/nv-stx/storage", 0o2750, s, "nvstx-lb"),
            l(Dir, "/run/nv-stx/mdbroker", 0o2750, s, "nvstx-mdadmin"),
            l(
                Dir,
                "/run/nv-stx/supervisor/storage",
                0o2750,
                s,
                "nvstx-agent"
            ),
            l(Dir, "/run/nv-stx/workers", 0o711, s, s),
        ]
    );
    let b = "nvstx-lb";
    assert_eq!(
        parse_role_tmpfiles(shipped("lb").as_bytes(), lb()).unwrap(),
        [
            l(Dir, "/var/lib/nv-stx/lb", 0o700, b, b),
            l(Dir, "/var/lib/nv-stx/services/lb", 0o2750, "nvstx-agent", b),
            l(Dir, "/var/lib/nv-stx/keys/lb", 0o700, b, b),
            l(Dir, "/var/lib/nv-stx/producers/nvstx-lb", 0o700, b, b),
            l(Dir, "/run/nv-stx/supervisor/lb", 0o2750, b, "nvstx-agent"),
            l(Dir, "/run/nv-stx/lbworkers", 0o711, b, b),
        ]
    );
    // each fragment is its own row's: storage's under the lb row is refused at its first line (the /srv line)
    assert!(parse_role_tmpfiles(shipped("storage").as_bytes(), lb()).is_err());
    assert!(parse_role_tmpfiles(shipped("lb").as_bytes(), storage()).is_err());
}

/// ALLOW: the other accepted shapes: `D` under `/run/nv-stx`, `f` without content, `z`, and the `/srv` line written
/// with other spacing (the same six fields).
#[test]
fn ex_d0_08_allow_volatile_run_dirs_empty_files_and_adjust_lines() {
    let text = "D /run/nv-stx/storage/tmp 0750 nvstx-storage nvstx-storage -\n\
                f /var/lib/nv-stx/storage/marker 0640 nvstx-storage nvstx-storage -\n\
                z /var/lib/nv-stx/storage/old 2750 nvstx-storage nvstx-lb -\n\
                d\t/srv/nv-stx/pools   0755  root\troot -\n";
    let got = parse_role_tmpfiles(text.as_bytes(), storage()).unwrap();
    let kinds: Vec<_> = got.iter().map(|l| l.kind).collect();
    assert_eq!(
        kinds,
        [
            RoleTmpfilesType::VolatileDir,
            RoleTmpfilesType::File,
            RoleTmpfilesType::Adjust,
            RoleTmpfilesType::Dir
        ]
    );
}

fn refuses(row: &RoleTmpfilesRow, text: &str, line: usize, rule: FragmentRule) {
    assert_eq!(
        parse_role_tmpfiles(text.as_bytes(), row),
        Err(FragmentError { line, rule }),
        "{text:?}"
    );
}

/// DENY: every rule of the rulings, one line each under the storage row (and the lb row where the row matters).
#[test]
fn ex_d0_08_deny_each_role_tmpfiles_rule() {
    use FragmentRule::{
        Age, Argument, Duplicate, LineModifier, LineType, ModeSetuidOrSticky, ModeWorldWritable,
        PathNotNormalised, PathOutsideRoots, ServicesDir, UnknownPrincipal, VolatileOutsideRun,
    };
    let s = storage();
    for (line, rule) in [
        // a path outside the two trees, or one of the trees itself
        (
            "d /etc/nv-stx/storage 0700 nvstx-storage nvstx-storage -",
            PathOutsideRoots,
        ),
        (
            "d /etc/sudoers.d 0700 nvstx-storage nvstx-storage -",
            PathOutsideRoots,
        ),
        (
            "d /var/cache/nv-stx/storage 0700 nvstx-storage nvstx-storage -",
            PathOutsideRoots,
        ),
        (
            "d /var/lib/nv-stx 0700 nvstx-storage nvstx-storage -",
            PathOutsideRoots,
        ),
        (
            "d /run/nv-stx 0700 nvstx-storage nvstx-storage -",
            PathOutsideRoots,
        ),
        ("d /srv/nv-stx/other 0755 root root -", PathOutsideRoots),
        // '..'
        (
            "d /var/lib/nv-stx/../../etc 0700 nvstx-storage nvstx-storage -",
            PathNotNormalised,
        ),
        (
            "d /run/nv-stx/storage/.. 0700 nvstx-storage nvstx-storage -",
            PathNotNormalised,
        ),
        // world-writable
        (
            "d /run/nv-stx/storage 0757 nvstx-storage nvstx-storage -",
            ModeWorldWritable,
        ),
        (
            "d /run/nv-stx/storage 0777 nvstx-storage nvstx-storage -",
            ModeWorldWritable,
        ),
        (
            "f /var/lib/nv-stx/storage/x 0666 nvstx-storage nvstx-storage -",
            ModeWorldWritable,
        ),
        // setuid, sticky
        (
            "d /run/nv-stx/storage 4750 nvstx-storage nvstx-storage -",
            ModeSetuidOrSticky,
        ),
        (
            "f /var/lib/nv-stx/storage/x 4755 nvstx-storage nvstx-storage -",
            ModeSetuidOrSticky,
        ),
        (
            "d /run/nv-stx/storage 1777 nvstx-storage nvstx-storage -",
            ModeSetuidOrSticky,
        ),
        (
            "d /run/nv-stx/storage 1750 nvstx-storage nvstx-storage -",
            ModeSetuidOrSticky,
        ),
        // a foreign user: root, another role's account, the agent off its services line
        (
            "d /var/lib/nv-stx/storage 0700 root nvstx-storage -",
            UnknownPrincipal,
        ),
        (
            "d /var/lib/nv-stx/storage 0700 nvstx-lb nvstx-storage -",
            UnknownPrincipal,
        ),
        (
            "d /var/lib/nv-stx/agent 0700 nvstx-agent nvstx-storage -",
            UnknownPrincipal,
        ),
        (
            "z /var/lib/nv-stx/releases 0755 root root -",
            UnknownPrincipal,
        ),
        // a group off the row
        (
            "d /var/lib/nv-stx/storage 0750 nvstx-storage nvstx-admin -",
            UnknownPrincipal,
        ),
        (
            "d /var/lib/nv-stx/storage 0750 nvstx-storage wheel -",
            UnknownPrincipal,
        ),
        (
            "d /var/lib/nv-stx/storage 0750 nvstx-storage root -",
            UnknownPrincipal,
        ),
        // the services directory other than exactly d, the role's group, 2750
        (
            "d /var/lib/nv-stx/services/storage 2770 nvstx-agent nvstx-storage -",
            ServicesDir,
        ),
        (
            "d /var/lib/nv-stx/services/storage 0750 nvstx-agent nvstx-storage -",
            ServicesDir,
        ),
        (
            "d /var/lib/nv-stx/services/storage 2750 nvstx-agent nvstx-agent -",
            ServicesDir,
        ),
        (
            "z /var/lib/nv-stx/services/storage 2750 nvstx-agent nvstx-storage -",
            ServicesDir,
        ),
        // L, C, r, R, x, F, w, e, q and other types
        ("L /var/lib/nv-stx/storage/l - - - - /etc/shadow", LineType),
        ("C /var/lib/nv-stx/storage/c - - - - /etc/shadow", LineType),
        ("r /var/lib/nv-stx/storage/r - - - -", LineType),
        ("R /var/lib/nv-stx/storage - - - -", LineType),
        ("x /var/lib/nv-stx/storage - - - -", LineType),
        (
            "F /var/lib/nv-stx/storage/f 0640 nvstx-storage nvstx-storage -",
            LineType,
        ),
        ("w /var/lib/nv-stx/storage/w - - - - data", LineType),
        (
            "e /var/lib/nv-stx/storage 0700 nvstx-storage nvstx-storage -",
            LineType,
        ),
        (
            "v /var/lib/nv-stx/storage/v 0700 nvstx-storage nvstx-storage -",
            LineType,
        ),
        // the /srv line with one byte changed
        ("d /srv/nv-stx/pools 0775 root root -", PathOutsideRoots),
        ("d /srv/nv-stx/poolz 0755 root root -", PathOutsideRoots),
        ("d /srv/nv-stx/pools 0755 roOt root -", PathOutsideRoots),
        ("D /srv/nv-stx/pools 0755 root root -", PathOutsideRoots),
        ("d /srv/nv-stx/pools 0755 root root 1", PathOutsideRoots),
        // D under /var/lib
        (
            "D /var/lib/nv-stx/storage 0700 nvstx-storage nvstx-storage -",
            VolatileOutsideRun,
        ),
        // an age set
        (
            "d /run/nv-stx/storage 0750 nvstx-storage nvstx-storage 10d",
            Age,
        ),
        (
            "d /run/nv-stx/storage 0750 nvstx-storage nvstx-storage 0",
            Age,
        ),
        // modifiers
        (
            "d! /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -",
            LineModifier,
        ),
        (
            "d+ /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -",
            LineModifier,
        ),
        (
            "z! /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -",
            LineModifier,
        ),
        (
            "f+ /var/lib/nv-stx/storage/x 0640 nvstx-storage nvstx-storage -",
            LineModifier,
        ),
        (
            "D- /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -",
            LineModifier,
        ),
        // an argument: f with content, or any line with a seventh field
        (
            "f /var/lib/nv-stx/storage/x 0640 nvstx-storage nvstx-storage - content",
            Argument,
        ),
        (
            "d /run/nv-stx/storage 0750 nvstx-storage nvstx-storage - x",
            Argument,
        ),
    ] {
        refuses(s, &format!("{line}\n"), 1, rule);
    }
    // the lb row has no /srv line and no storage group
    refuses(
        lb(),
        "d /srv/nv-stx/pools 0755 root root -\n",
        1,
        PathOutsideRoots,
    );
    refuses(
        lb(),
        "d /run/nv-stx/lb 2750 nvstx-lb nvstx-mdadmin -\n",
        1,
        UnknownPrincipal,
    );
    refuses(
        lb(),
        "d /var/lib/nv-stx/services/storage 2750 nvstx-agent nvstx-lb -\n",
        1,
        UnknownPrincipal,
    );
    // a path twice, the /srv line twice
    refuses(
        s,
        "d /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -\n\
         z /run/nv-stx/storage 0750 nvstx-storage nvstx-storage -\n",
        2,
        Duplicate,
    );
    refuses(
        s,
        "d /srv/nv-stx/pools 0755 root root -\nd /srv/nv-stx/pools 0755 root root -\n",
        2,
        Duplicate,
    );
}

/// DENY: one bad line appended to the shipped good lines refuses the whole fragment, at that line.
#[test]
fn ex_d0_08_deny_a_bad_line_after_good_ones_refuses_the_whole_fragment() {
    for (role, row, bad) in [
        (
            "storage",
            storage(),
            "d /etc/nv-stx/evil 0700 nvstx-storage nvstx-storage -",
        ),
        (
            "storage",
            storage(),
            "L /var/lib/nv-stx/storage/l - - - - /",
        ),
        (
            "lb",
            lb(),
            "d /var/lib/nv-stx/lb/x 0777 nvstx-lb nvstx-lb -",
        ),
    ] {
        let good = shipped(role);
        let text = format!("{good}{bad}\n");
        let line = good.lines().count() + 1;
        let e = parse_role_tmpfiles(text.as_bytes(), row).unwrap_err();
        assert_eq!(e.line, line, "{role}: {bad}");
    }
}
