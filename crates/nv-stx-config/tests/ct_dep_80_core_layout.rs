//! CT-DEP-80, the `core_layout` half (SEAM-19 §3.4, §3.6 "`prepare` rules", §3.9; INV-DEP-66): the grammar
//! `nv-stx-helper prepare` applies to the core fragments before it hands them to systemd.
//!
//! - L1: the directory table below is transcribed by hand from the SEAM-19 §3.9 text (one comment per row names the
//!   phrase it comes from), never derived from the fragment. The parse of the shipped
//!   `packaging/core/tmpfiles.d/nv-stx.conf` must equal it exactly, so a fragment line that drifts from the seam, or a
//!   seam row the fragment lacks, turns this red.
//! - L2: every `ReadWritePaths=` entry of `packaging/core/systemd/nv-stx-agent.service` without a `-` prefix is a
//!   listed `d` path (a missing one stops the unit from starting), and none of them is under `/run/`: `/run` is
//!   empty at every boot and systemd sets up the namespace before ExecStartPre's `prepare` can create the path, so a
//!   required `/run` entry fails every cold start with 226/NAMESPACE (fsp01-bf3, 9 November 2026). A `/run` entry
//!   carries `-` and is itself a listed `d` path, so `prepare` creates it before ExecStart.
//! - L3: the parse of the shipped `packaging/core/sysusers.d/nv-stx.conf` equals the SEAM-19 §3.4 account list.
//! - DENY, each paired with the PRESERVE that the shipped fragment parses: every grammar refusal of the plan's U7/U8
//!   and the CT-DEP-80 fragment list (a non-`d` line, a path outside the roots, `..`, a duplicate, a setuid mode, a
//!   pinned id, an unknown account), plus the subset's other rules, each asserted by line and rule.
//!
//! The fixtures are read at run time from `CARGO_MANIFEST_DIR`, never through an out-of-package `include_str!`
//! (plan R10).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_config::bootstrap::{
    INTERIM_CP020_ACCOUNT_LINE, INTERIM_PROVIDER_UNITS, interim_provider_account_groups,
    interim_provider_service_account,
};
use nv_stx_config::core_layout::{
    AGENT_ACCOUNT, AGENT_GROUPS, AGENT_HOME, ALLOWED_ROOTS, CORE_ACCOUNT_NAMES, DirSpec,
    FragmentError, FragmentRule, MAX_FRAGMENT_BYTES, Membership, Principal, parse_release_sysusers,
    parse_sysusers, parse_tmpfiles,
};

fn read_packaging(rel: &str) -> String {
    let path = format!("{}/../../packaging/core/{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("harness: {path} is unreadable (NO DATA): {e}"))
}

fn tmpfiles() -> String {
    read_packaging("tmpfiles.d/nv-stx.conf")
}

fn sysusers() -> String {
    read_packaging("sysusers.d/nv-stx.conf")
}

const ROOT: Principal = Principal::Root;
const AGENT: Principal = Principal::Agent;

/// L1's oracle: SEAM-19 §3.9 (0.30), transcribed by hand. Where §3.9 states no mode for a directory, the row says
/// what it inherits and why (plan §2.3).
const SEAM_TABLE: &[(&str, u16, Principal, Principal)] = &[
    // "/etc/nv-stx/  root:root 0755 (0.30)"
    ("/etc/nv-stx", 0o755, ROOT, ROOT),
    // "/etc/nv-stx/trust/  operator-provisioned bootstrap trust anchors (root:root 0755 dir, files 0644; 0.30)"
    ("/etc/nv-stx/trust", 0o755, ROOT, ROOT),
    // "/var/lib/nv-stx/  root:root 0755"
    ("/var/lib/nv-stx", 0o755, ROOT, ROOT),
    // "agent/  nvstx-agent 0700"
    ("/var/lib/nv-stx/agent", 0o700, AGENT, AGENT),
    // "journal/ audit/ log/ recovery/" under agent/ (inherit agent/'s nvstx-agent 0700); "identity/ ... 0700"
    ("/var/lib/nv-stx/agent/journal", 0o700, AGENT, AGENT),
    ("/var/lib/nv-stx/agent/audit", 0o700, AGENT, AGENT),
    ("/var/lib/nv-stx/agent/log", 0o700, AGENT, AGENT),
    ("/var/lib/nv-stx/agent/identity", 0o700, AGENT, AGENT),
    ("/var/lib/nv-stx/agent/recovery", 0o700, AGENT, AGENT),
    // "core/  root 0700"
    ("/var/lib/nv-stx/core", 0o700, ROOT, ROOT),
    // "core-updater/  root:nvstx-agent 0750 (0.27)"
    ("/var/lib/nv-stx/core-updater", 0o750, ROOT, AGENT),
    // "packages/  nvstx-agent 0750"
    ("/var/lib/nv-stx/packages", 0o750, AGENT, AGENT),
    // "uploads/<upload-id>/" and "staged/<artifact-digest>/" under packages/ (inherit nvstx-agent 0750)
    ("/var/lib/nv-stx/packages/uploads", 0o750, AGENT, AGENT),
    ("/var/lib/nv-stx/packages/staged", 0o750, AGENT, AGENT),
    // "releases/<artifact-digest>/  root:root 0755"
    ("/var/lib/nv-stx/releases", 0o755, ROOT, ROOT),
    // "roles/<role>/active -> ..  root-owned symlink" (parent root:root 0755)
    ("/var/lib/nv-stx/roles", 0o755, ROOT, ROOT),
    // "installations/<installation-id>/active -> .." (parent root:root 0755)
    ("/var/lib/nv-stx/installations", 0o755, ROOT, ROOT),
    // "services/<role>/  nvstx-agent:nvstx-<role> 0750" (parent root:root 0755; in the agent's ReadWritePaths)
    ("/var/lib/nv-stx/services", 0o755, ROOT, ROOT),
    // "spool/  root:root 0755"
    ("/var/lib/nv-stx/spool", 0o755, ROOT, ROOT),
    // "producers/  root:root 0755"
    ("/var/lib/nv-stx/producers", 0o755, ROOT, ROOT),
    // "keys/  root:root 0755"
    ("/var/lib/nv-stx/keys", 0o755, ROOT, ROOT),
    // "nvstx-agent 0750 under root:root 0755 /var/cache/nv-stx (0.24)"
    ("/var/cache/nv-stx", 0o755, ROOT, ROOT),
    ("/var/cache/nv-stx/code", 0o750, AGENT, AGENT),
    // "/run/nv-stx/  root 0755 (tmpfs; recreated each boot)"
    ("/run/nv-stx", 0o755, ROOT, ROOT),
    // "helper/{queue,results}/  updater/{queue,results}/  root:nvstx-agent 0770" (parents root:root 0755)
    ("/run/nv-stx/helper", 0o755, ROOT, ROOT),
    ("/run/nv-stx/helper/queue", 0o770, ROOT, AGENT),
    ("/run/nv-stx/helper/results", 0o770, ROOT, AGENT),
    ("/run/nv-stx/updater", 0o755, ROOT, ROOT),
    ("/run/nv-stx/updater/queue", 0o770, ROOT, AGENT),
    ("/run/nv-stx/updater/results", 0o770, ROOT, AGENT),
];

type Row = (u16, Principal, Principal);

fn as_map(specs: &[DirSpec]) -> BTreeMap<String, Row> {
    specs
        .iter()
        .map(|s| (s.path.clone(), (s.mode, s.user, s.group)))
        .collect()
}

#[test]
fn ct_dep_80_l1_shipped_tmpfiles_equals_the_seam_3_9_table() {
    let specs =
        parse_tmpfiles(tmpfiles().as_bytes()).expect("the shipped tmpfiles.d fragment parses");
    let expected: BTreeMap<String, Row> = SEAM_TABLE
        .iter()
        .map(|&(p, m, u, g)| (p.to_owned(), (m, u, g)))
        .collect();
    assert_eq!(
        expected.len(),
        SEAM_TABLE.len(),
        "the hand table lists a path twice"
    );
    assert_eq!(
        specs.len(),
        SEAM_TABLE.len(),
        "fragment and seam table differ in size"
    );
    assert_eq!(
        as_map(&specs),
        expected,
        "fragment and SEAM-19 §3.9 table differ"
    );
}

#[test]
fn ct_dep_80_l2_agent_read_write_paths_are_listed_d_paths() {
    let unit = read_packaging("systemd/nv-stx-agent.service");
    let listed: BTreeSet<String> = parse_tmpfiles(tmpfiles().as_bytes())
        .expect("the shipped tmpfiles.d fragment parses")
        .into_iter()
        .map(|s| s.path)
        .collect();
    let entries: Vec<&str> = unit
        .lines()
        .filter_map(|l| l.trim().strip_prefix("ReadWritePaths="))
        .flat_map(str::split_whitespace)
        .collect();
    let required: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|p| !p.starts_with('-'))
        .collect();
    assert!(
        !required.is_empty(),
        "harness: the agent unit has no required ReadWritePaths= entry (NO DATA)"
    );
    for path in &required {
        assert!(
            listed.contains(*path),
            "ReadWritePaths={path} is not a listed d path"
        );
        // DENY: a required /run entry is absent at every cold boot, before `prepare` can run (226/NAMESPACE)
        assert!(
            !path.starts_with("/run/"),
            "ReadWritePaths={path} is under /run without a \"-\" prefix: every cold start fails 226/NAMESPACE"
        );
    }
    // PRESERVE: the agent still writes both request queues, and `prepare` creates them before ExecStart
    let run_optional: Vec<&str> = entries
        .iter()
        .filter_map(|p| p.strip_prefix('-'))
        .filter(|p| p.starts_with("/run/"))
        .collect();
    assert_eq!(
        run_optional,
        ["/run/nv-stx/helper/queue", "/run/nv-stx/updater/queue"]
    );
    for path in run_optional {
        assert!(
            listed.contains(path),
            "-{path} is not a listed d path, so `prepare` never creates it"
        );
    }
}

#[test]
fn ct_dep_80_l3_shipped_sysusers_equals_the_seam_3_4_accounts() {
    let spec =
        parse_sysusers(sysusers().as_bytes()).expect("the shipped sysusers.d fragment parses");
    // the seam's §3.4 text: "the nvstx-agent account and the groups the agent joins (nvstx-admin, nvstx-recovery,
    // nvstx-mdadmin)"; table row nvstx-agent: supplementary groups nvstx-admin, nvstx-recovery, nvstx-mdadmin;
    // nvstx-svcadmit: the XO order of 9 November 2026 (the agent's agent/svcadmit.sock, nvstx-agent:nvstx-svcadmit
    // 0660, SEAM-12 0x0008 agent.svcadmit.local), whose §3.4 group row and nvstx-agent membership the daily docs PR
    // writes (contracts follow code)
    let seam_groups: BTreeSet<&str> = [
        "nvstx-admin",
        "nvstx-recovery",
        "nvstx-mdadmin",
        "nvstx-svcadmit",
    ]
    .into();
    let groups: BTreeSet<&str> = spec.groups.iter().map(String::as_str).collect();
    assert_eq!(groups, seam_groups);
    assert_eq!(spec.groups.len(), 4);
    assert_eq!(spec.user.name, "nvstx-agent");
    // §3.9: agent/ is the agent's home ("Owns /var/lib/nv-stx/agent"); the shipped u line's quoted GECOS (plan R19)
    assert_eq!(spec.user.home, "/var/lib/nv-stx/agent");
    assert_eq!(spec.user.gecos.as_deref(), Some("nv-stx node agent"));
    let memberships: BTreeSet<(&str, &str)> = spec
        .memberships
        .iter()
        .map(|m| (m.user.as_str(), m.group.as_str()))
        .collect();
    let seam_memberships: BTreeSet<(&str, &str)> =
        seam_groups.iter().map(|g| ("nvstx-agent", *g)).collect();
    assert_eq!(memberships, seam_memberships);
    assert_eq!(spec.memberships.len(), 4);
}

#[test]
fn ct_dep_80_constants_name_the_seam_paths() {
    assert_eq!(
        ALLOWED_ROOTS,
        [
            "/etc/nv-stx",
            "/var/lib/nv-stx",
            "/var/cache/nv-stx",
            "/run/nv-stx"
        ]
    );
    assert_eq!(MAX_FRAGMENT_BYTES, 65_536);
    assert_eq!(AGENT_ACCOUNT, "nvstx-agent");
    assert_eq!(
        AGENT_GROUPS,
        [
            "nvstx-admin",
            "nvstx-recovery",
            "nvstx-mdadmin",
            "nvstx-svcadmit"
        ]
    );
    assert_eq!(
        CORE_ACCOUNT_NAMES,
        [
            "nvstx-agent",
            "nvstx-admin",
            "nvstx-recovery",
            "nvstx-mdadmin",
            "nvstx-svcadmit"
        ]
    );
    assert_eq!(AGENT_HOME, "/var/lib/nv-stx/agent");
    assert_eq!(
        nv_stx_config::core_layout::TMPFILES_FRAGMENT,
        "/usr/lib/nv-stx/core/share/tmpfiles.d/nv-stx.conf"
    );
    assert_eq!(
        nv_stx_config::core_layout::SYSUSERS_FRAGMENT,
        "/usr/lib/nv-stx/core/share/sysusers.d/nv-stx.conf"
    );
}

#[test]
fn ct_dep_80_layout_paths_are_relative_before_the_walk() {
    for spec in parse_tmpfiles(tmpfiles().as_bytes()).unwrap() {
        let rel = spec.relative();
        assert!(!rel.is_empty() && !rel.starts_with('/'), "{rel:?}");
        assert_eq!(format!("/{rel}"), spec.path);
    }
}

// ---- DENY / PRESERVE: tmpfiles.d -----------------------------------------------------------------------------

/// The shipped fragment with `line` appended; returns the bytes and the appended line's number.
fn tmpfiles_plus(line: &str) -> (String, usize) {
    let base = tmpfiles();
    assert!(
        base.ends_with('\n'),
        "harness: the fragment has no final newline"
    );
    let number = base.lines().count() + 1;
    (format!("{base}{line}\n"), number)
}

fn tmpfiles_refuses(line: &str, rule: FragmentRule) {
    // PRESERVE on the same fixture: the shipped fragment parses
    assert!(parse_tmpfiles(tmpfiles().as_bytes()).is_ok());
    let (text, number) = tmpfiles_plus(line);
    assert_eq!(
        parse_tmpfiles(text.as_bytes()),
        Err(FragmentError { line: number, rule }),
        "{line:?}"
    );
}

#[test]
fn ct_dep_80_tmpfiles_preserve_a_new_d_line_under_a_root_parses() {
    let (text, _) = tmpfiles_plus("d /var/lib/nv-stx/extra 0750 root nvstx-agent -");
    let specs = parse_tmpfiles(text.as_bytes()).unwrap();
    assert_eq!(specs.len(), SEAM_TABLE.len() + 1);
    assert_eq!(
        specs.last(),
        Some(&DirSpec {
            path: "/var/lib/nv-stx/extra".into(),
            mode: 0o750,
            user: Principal::Root,
            group: Principal::Agent,
        })
    );
    // comments, blank lines and leading whitespace are allowed
    let (text, _) = tmpfiles_plus("   \n\t# a comment\n  d /run/nv-stx/x 0755 root root -");
    assert!(parse_tmpfiles(text.as_bytes()).is_ok());
}

#[test]
fn ct_dep_80_tmpfiles_refuses_non_d_lines() {
    for line in [
        "L /var/lib/nv-stx/link - - - - /etc/shadow",
        "Z /var/lib/nv-stx 0755 root root -",
        "r /var/lib/nv-stx/agent",
        "D /var/lib/nv-stx/x 0755 root root -",
        "d! /var/lib/nv-stx/x 0755 root root -",
        "f /var/lib/nv-stx/x 0644 root root -",
    ] {
        tmpfiles_refuses(line, FragmentRule::LineType);
    }
}

#[test]
fn ct_dep_80_tmpfiles_refuses_a_path_outside_the_roots() {
    for line in [
        "d /etc 0755 root root -",
        "d /etc/nv-stx-evil 0755 root root -",
        "d /var/lib/other 0755 root root -",
        "d /run 0755 root root -",
    ] {
        tmpfiles_refuses(line, FragmentRule::PathOutsideRoots);
    }
}

#[test]
fn ct_dep_80_tmpfiles_refuses_a_path_that_is_not_normalised() {
    for line in [
        "d /var/lib/nv-stx/../../etc 0755 root root -",
        "d /var/lib/nv-stx/./agent 0755 root root -",
        "d /var/lib/nv-stx//agent 0755 root root -",
        "d /var/lib/nv-stx/agent/ 0755 root root -",
    ] {
        tmpfiles_refuses(line, FragmentRule::PathNotNormalised);
    }
    tmpfiles_refuses(
        "d var/lib/nv-stx/x 0755 root root -",
        FragmentRule::PathNotAbsolute,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/a*b 0755 root root -",
        FragmentRule::PathCharacter,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/%h 0755 root root -",
        FragmentRule::Specifier,
    );
    tmpfiles_refuses(
        "d \"/var/lib/nv-stx/x\" 0755 root root -",
        FragmentRule::Quote,
    );
}

#[test]
fn ct_dep_80_tmpfiles_refuses_a_duplicate() {
    tmpfiles_refuses(
        "d /var/lib/nv-stx/agent 0700 nvstx-agent nvstx-agent -",
        FragmentRule::Duplicate,
    );
}

#[test]
fn ct_dep_80_tmpfiles_refuses_special_mode_bits() {
    for mode in ["4755", "2755", "1777", "6750"] {
        tmpfiles_refuses(
            &format!("d /var/lib/nv-stx/x {mode} root root -"),
            FragmentRule::ModeSpecialBits,
        );
    }
    for mode in ["755", "00755", "0758", "~0755", ":0755", "-", "07a5"] {
        tmpfiles_refuses(
            &format!("d /var/lib/nv-stx/x {mode} root root -"),
            FragmentRule::ModeSyntax,
        );
    }
}

#[test]
fn ct_dep_80_tmpfiles_refuses_other_owners_ages_and_field_counts() {
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 nobody root -",
        FragmentRule::UnknownPrincipal,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 root 0 -",
        FragmentRule::UnknownPrincipal,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 nvstx-admin root -",
        FragmentRule::UnknownPrincipal,
    );
    tmpfiles_refuses("d /var/lib/nv-stx/x 0755 root root 10d", FragmentRule::Age);
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 root root",
        FragmentRule::FieldCount,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 root root - arg",
        FragmentRule::FieldCount,
    );
}

#[test]
fn ct_dep_80_layout_refuses_root_path_under_non_root_parent() {
    // DENY: a root-owned directory under nvstx-agent's agent/ (which the agent could rename)
    tmpfiles_refuses(
        "d /var/lib/nv-stx/agent/rootdir 0700 root root -",
        FragmentRule::RootUnderNonRootParent,
    );
    // PRESERVE: an agent-owned child of agent/ (as journal/ is) and a root-owned child of a root-owned path
    let (text, _) = tmpfiles_plus("d /var/lib/nv-stx/agent/more 0700 nvstx-agent nvstx-agent -");
    assert!(parse_tmpfiles(text.as_bytes()).is_ok());
    let (text, _) = tmpfiles_plus("d /var/lib/nv-stx/core/more 0700 root root -");
    assert!(parse_tmpfiles(text.as_bytes()).is_ok());
}

#[test]
fn ct_dep_80_fragment_refuses_escapes_control_characters_size_and_encoding() {
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x\\ y 0755 root root -",
        FragmentRule::ForbiddenCharacter,
    );
    tmpfiles_refuses(
        "d /var/lib/nv-stx/x 0755 root root -\r",
        FragmentRule::ForbiddenCharacter,
    );
    tmpfiles_refuses(
        "# a comment ending in a continuation \\",
        FragmentRule::ForbiddenCharacter,
    );
    let mut big = tmpfiles().into_bytes();
    let pad = usize::try_from(MAX_FRAGMENT_BYTES).unwrap() + 1 - big.len();
    big.extend(std::iter::repeat_n(b'#', pad));
    assert_eq!(
        parse_tmpfiles(&big),
        Err(FragmentError {
            line: 0,
            rule: FragmentRule::TooLarge
        })
    );
    big.truncate(usize::try_from(MAX_FRAGMENT_BYTES).unwrap());
    assert!(
        parse_tmpfiles(&big).is_ok(),
        "exactly MAX_FRAGMENT_BYTES is accepted"
    );
    let mut bad = tmpfiles().into_bytes();
    bad.extend_from_slice(b"# \xff\n");
    assert_eq!(
        parse_tmpfiles(&bad),
        Err(FragmentError {
            line: 0,
            rule: FragmentRule::NotUtf8
        })
    );
}

// ---- DENY / PRESERVE: sysusers.d -----------------------------------------------------------------------------

fn sysusers_plus(line: &str) -> (String, usize) {
    let base = sysusers();
    assert!(
        base.ends_with('\n'),
        "harness: the fragment has no final newline"
    );
    let number = base.lines().count() + 1;
    (format!("{base}{line}\n"), number)
}

/// The shipped fragment with its one `u` line replaced by `line`; returns the bytes and that line's number.
fn sysusers_with_user(line: &str) -> (String, usize) {
    let base = sysusers();
    let (index, _) = base
        .lines()
        .enumerate()
        .find(|(_, l)| l.starts_with("u "))
        .expect("harness: the shipped fragment has a u line");
    let text: Vec<&str> = base
        .lines()
        .enumerate()
        .map(|(i, l)| if i == index { line } else { l })
        .collect();
    (text.join("\n") + "\n", index + 1)
}

fn sysusers_refuses(text: &str, number: usize, rule: FragmentRule) {
    // PRESERVE on the same fixture: the shipped fragment parses
    assert!(parse_sysusers(sysusers().as_bytes()).is_ok());
    assert_eq!(
        parse_sysusers(text.as_bytes()),
        Err(FragmentError { line: number, rule }),
        "{text}"
    );
}

#[test]
fn ct_dep_80_sysusers_preserve_the_shipped_u_line_with_its_quoted_gecos() {
    let (text, _) =
        sysusers_with_user("u nvstx-agent - \"nv-stx node agent\" /var/lib/nv-stx/agent -");
    assert_eq!(
        parse_sysusers(text.as_bytes()),
        parse_sysusers(sysusers().as_bytes())
    );
    let (text, _) = sysusers_with_user("u nvstx-agent - - /var/lib/nv-stx/agent -");
    assert_eq!(parse_sysusers(text.as_bytes()).unwrap().user.gecos, None);
}

#[test]
fn ct_dep_80_sysusers_refuses_a_pinned_id() {
    for line in [
        "u nvstx-agent 0 \"nv-stx node agent\" /var/lib/nv-stx/agent -",
        "u nvstx-agent 0:0 \"nv-stx node agent\" /var/lib/nv-stx/agent -",
        "u nvstx-agent 999 \"nv-stx node agent\" /var/lib/nv-stx/agent -",
        "u nvstx-agent /etc/shadow \"nv-stx node agent\" /var/lib/nv-stx/agent -",
    ] {
        let (text, number) = sysusers_with_user(line);
        sysusers_refuses(&text, number, FragmentRule::IdPinned);
    }
    let (text, number) = sysusers_plus("g nvstx-agent 0");
    sysusers_refuses(&text, number, FragmentRule::IdPinned);
}

#[test]
fn ct_dep_80_sysusers_refuses_an_unknown_account() {
    for line in [
        "g root -",
        "g nvstx-lb -",
        "m nvstx-agent nvstx-agent",
        "m nvstx-agent root",
        "m nvstx-admin nvstx-recovery",
        "m root nvstx-admin",
        // a role account joins nvstx-svcadmit from its own release's fragment, never from the core's
        "m nvstx-kms nvstx-svcadmit",
        "m nvstx-svcadmit nvstx-admin",
    ] {
        let (text, number) = sysusers_plus(line);
        sysusers_refuses(&text, number, FragmentRule::UnknownAccount);
    }
    let (text, number) = sysusers_with_user("u root - \"x\" /var/lib/nv-stx/agent -");
    sysusers_refuses(&text, number, FragmentRule::UnknownAccount);
    let (text, number) = sysusers_with_user("u nvstx-admin - \"x\" /var/lib/nv-stx/agent -");
    sysusers_refuses(&text, number, FragmentRule::UnknownAccount);
}

#[test]
fn ct_dep_80_sysusers_refuses_other_line_types() {
    for line in [
        "r - 500-900",
        "u! nvstx-agent - - /var/lib/nv-stx/agent -",
        "x nvstx-agent",
    ] {
        let (text, number) = sysusers_plus(line);
        sysusers_refuses(&text, number, FragmentRule::LineType);
    }
}

#[test]
fn ct_dep_80_sysusers_refuses_home_shell_quotes_and_field_counts() {
    let cases = [
        ("u nvstx-agent - \"a\" /root -", FragmentRule::Home),
        ("u nvstx-agent - \"a\" - -", FragmentRule::Home),
        (
            "u nvstx-agent - \"a\" /var/lib/nv-stx/agent /bin/sh",
            FragmentRule::Shell,
        ),
        (
            "u nvstx-agent - agent /var/lib/nv-stx/agent -",
            FragmentRule::Quote,
        ),
        (
            "u nvstx-agent - \"a\"b /var/lib/nv-stx/agent -",
            FragmentRule::Quote,
        ),
        (
            "u nvstx-agent - \"unterminated /var/lib/nv-stx/agent -",
            FragmentRule::Quote,
        ),
        (
            "u nvstx-agent - \"a\" /var/lib/nv-stx/agent",
            FragmentRule::FieldCount,
        ),
        (
            "u nvstx-agent - \"a\" /var/lib/nv-stx/agent - extra",
            FragmentRule::FieldCount,
        ),
        (
            "u nvstx-agent - \"%u\" /var/lib/nv-stx/agent -",
            FragmentRule::Specifier,
        ),
    ];
    for (line, rule) in cases {
        let (text, number) = sysusers_with_user(line);
        sysusers_refuses(&text, number, rule);
    }
    for (line, rule) in [
        ("g nvstx-admin", FragmentRule::FieldCount),
        ("g nvstx-admin - extra", FragmentRule::FieldCount),
        ("m nvstx-agent", FragmentRule::FieldCount),
        ("g \"nvstx-admin\" -", FragmentRule::Quote),
    ] {
        let (text, number) = sysusers_plus(line);
        sysusers_refuses(&text, number, rule);
    }
}

#[test]
fn ct_dep_80_sysusers_refuses_duplicates_and_a_missing_user() {
    for line in [
        "g nvstx-admin -",
        "m nvstx-agent nvstx-admin",
        "u nvstx-agent - \"nv-stx node agent\" /var/lib/nv-stx/agent -",
    ] {
        let (text, number) = sysusers_plus(line);
        sysusers_refuses(&text, number, FragmentRule::Duplicate);
    }
    let (text, _) = sysusers_with_user("# no user line");
    sysusers_refuses(&text, 0, FragmentRule::UserMissing);
}

#[test]
fn ct_dep_80_sysusers_spec_lists_the_agent_memberships() {
    let spec = parse_sysusers(sysusers().as_bytes()).unwrap();
    for group in AGENT_GROUPS {
        assert!(spec.memberships.contains(&Membership {
            user: AGENT_ACCOUNT.into(),
            group: group.into(),
        }));
    }
}

/// cp-020's account line, which the helper applies at cp-020's Start (its release ships no fragment, XO q134), against
/// the ceiling the helper derives from the compiled tables (SEAM-19 §3.4 accounts table: `nvstx-cp020`, no
/// supplementary group, written out here). ALLOW: the compiled line is `nvstx-cp020` in no group, and it is cp-020's
/// row's `helper_account` and no other row's. DENY: the same account joining any group, including the one
/// `nvstx-cp023` may join, and another account's `u` line, are refused.
#[test]
fn ct_dep_80_cp020_helper_account_line_is_its_account_in_no_group() {
    let owners: Vec<(&str, &str)> = INTERIM_PROVIDER_UNITS
        .iter()
        .filter_map(|r| r.helper_account.map(|l| (r.instance, l)))
        .collect();
    assert_eq!(owners, [("cp-020", INTERIM_CP020_ACCOUNT_LINE)]);
    let line = format!("{INTERIM_CP020_ACCOUNT_LINE}\n");
    let (user, group) = interim_provider_service_account("cp-020").unwrap();
    assert_eq!((user, group), ("nvstx-cp020", "nvstx-cp020"));
    let allowed = interim_provider_account_groups("cp-020").unwrap();
    assert!(allowed.is_empty(), "{allowed:?}");
    let a = parse_release_sysusers(line.as_bytes(), user, allowed).unwrap();
    assert_eq!(a.name, "nvstx-cp020");
    assert_eq!(a.gecos.as_deref(), Some("nv-stx provider cp-020"));
    assert!(a.groups.is_empty(), "{:?}", a.groups);
    for g in [
        "nvstx-mdadmin",
        "nvstx-agent",
        "nvstx-telemetry",
        "nvstx-lb",
    ] {
        let text = format!("u nvstx-cp020 - - - -\nm nvstx-cp020 {g}\n");
        let e = parse_release_sysusers(text.as_bytes(), user, allowed).unwrap_err();
        assert_eq!((e.line, e.rule), (2, FragmentRule::UnknownAccount), "{g}");
    }
    let e = parse_release_sysusers(b"u nvstx-cp023 - - - -\n", user, allowed).unwrap_err();
    assert_eq!((e.line, e.rule), (1, FragmentRule::UnknownAccount));
}

/// S4.22 (row 43r8c R3: systemd refused `nv-stx-helper.service` with `start-limit-hit` after four starts in four
/// seconds, the queued `install_release` was never drained and the agent waited 300 s for nothing). The helper's
/// oneshot, started per request by its `.path` unit, carries no start rate limit: `StartLimitIntervalSec=0` in
/// `[Unit]`, once, and no other `StartLimit*` key in any section; it stays a `Type=oneshot` the `.path` unit triggers.
#[test]
fn s422_the_helper_unit_has_no_start_rate_limit() {
    let unit = read_packaging("systemd/nv-stx-helper.service");
    let mut section = String::new();
    let mut keys = Vec::new();
    for raw in unit.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_owned();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            keys.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let limits: Vec<(&str, &str, &str)> = keys
        .iter()
        .filter(|(_, k, _)| k.starts_with("StartLimit"))
        .map(|(s, k, v)| (s.as_str(), k.as_str(), v.as_str()))
        .collect();
    assert_eq!(limits, [("Unit", "StartLimitIntervalSec", "0")]);
    assert!(
        keys.iter()
            .any(|(s, k, v)| s == "Service" && k == "Type" && v == "oneshot"),
        "the helper stays a oneshot"
    );
    let path = read_packaging("systemd/nv-stx-helper.path");
    assert!(
        path.lines()
            .any(|l| l.trim() == "Unit=nv-stx-helper.service"),
        "the .path unit still triggers the helper"
    );
}
