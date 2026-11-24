//! F1 (EX-D0-04 generic host: `service_user_missing` for `nvstx-cp023`): a provider release brings its own account
//! (SEAM-19 §3.4, §3.2 account rule) as `data/sysusers.d/nv-stx-provider.conf`, which InstallRelease checks and hands
//! to `systemd-sysusers`.
//!
//! The oracle of "which accounts" is the helper's own refusing code: every row of `INTERIM_PROVIDER_UNITS` (the units
//! UnitControl starts) needs the account `interim_provider_service_account` names, checked by
//! `accounts::service_account`, the function that refused on the generic host. The shipped fragments are read from
//! `packaging/providers/`, and the groups each account joins are the seam's accounts table, written out here (not
//! read from the helper's ceiling table). The `systemd-sysusers` stand-in applies only `u` and `m` lines to a passwd
//! and group text; every DENY is paired with a PRESERVE on the same bed.

use super::*;
use crate::accounts::{parse_group, parse_passwd, service_account};
use nv_stx_config::bootstrap::{
    INTERIM_PROVIDER_UNITS, interim_provider_entrypoint, interim_provider_service_account,
};
use nv_stx_config::core_layout::{FragmentRule, parse_release_sysusers, parse_sysusers};

/// The fragment's path in a release, spelled out.
const FRAGMENT: &str = "data/sysusers.d/nv-stx-provider.conf";

/// SEAM-19 §3.4's accounts table, written out: each provider account and its supplementary groups.
const SEAM_ACCOUNTS: [(&str, &[&str]); 6] = [
    ("nvstx-cp023", &["nvstx-mdadmin"]),
    ("nvstx-authnreference", &[]),
    ("nvstx-cp020", &[]),
    ("nvstx-cp006", &[]),
    // S4.28 R2b: the NVIDIA integration adapters' accounts, no supplementary group (owed: SEAM-19 §3.4 table rows)
    ("nvstx-nvi06dts", &[]),
    ("nvstx-nvi11bmc", &[]),
];

/// A card's account files before any provider release: the core's agent and groups (prepare's output).
const BASE_PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                           nvstx-agent:x:990:990::/var/lib/nv-stx/agent:/usr/sbin/nologin\n";
const BASE_GROUP: &str = "root:x:0:\nnvstx-agent:x:990:\nnvstx-mdadmin:x:991:nvstx-agent\n";

/// The shipped fragment of `instance`'s release.
fn shipped(instance: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../packaging/providers/{instance}/sysusers.d/nv-stx-provider.conf"
    ));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Stages a provider release with `instance`'s compiled entrypoint, carrying `fragment` when given.
fn stage_with(b: &Bed, instance: &str, fragment: Option<&[u8]>) -> ArtifactDigest {
    let ep = interim_provider_entrypoint(instance).unwrap();
    let mut fs = files(ep);
    if let Some(f) = fragment {
        fs.push((FRAGMENT, f.to_vec(), "0444"));
    }
    let m = manifest("provider", "product-service-provider", ep, &fs);
    stage_as(b, &m, &fs)
}

/// Records the calls; on `Sysusers` it applies the installed file's `u` and `m` lines, as `systemd-sysusers` would,
/// and writes the result to the bed's `/etc/passwd` and `/etc/group` (root 0644), where the helper reads them. A new
/// account gets this process's uid and gid (the only owner an unprivileged test may `fchown` a directory to).
struct Sysusers {
    dir: PathBuf,
    ids: (u32, u32),
    calls: Vec<Call>,
    passwd: String,
    group: String,
}

impl Sysusers {
    fn new(b: &Bed) -> Self {
        std::fs::create_dir_all(b.dir.join("etc")).unwrap();
        mode(&b.dir.join("etc"), 0o755);
        let s = Self {
            dir: b.dir.clone(),
            ids: (b.uid, b.gid),
            calls: Vec::new(),
            passwd: BASE_PASSWD.to_owned(),
            group: BASE_GROUP.to_owned(),
        };
        s.write();
        s
    }

    fn write(&self) {
        for (f, text) in [("etc/passwd", &self.passwd), ("etc/group", &self.group)] {
            std::fs::write(self.dir.join(f), text).unwrap();
            mode(&self.dir.join(f), 0o644);
        }
    }

    /// The members of `group`, or `None` when it does not exist.
    fn members(&self, group: &str) -> Option<Vec<String>> {
        parse_group(&self.group)
            .unwrap()
            .into_iter()
            .find(|g| g.name == group)
            .map(|g| g.members)
    }
}

impl Systemctl for Sysusers {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        let argv = call.argv();
        assert_eq!(argv.len(), 2, "{argv:?}");
        assert_eq!(argv[0], "/usr/bin/systemd-sysusers");
        let text = std::fs::read_to_string(self.dir.join(argv[1].trim_start_matches('/'))).unwrap();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f[0] {
                // like systemd-sysusers, an account that exists already is left as it is
                "u" if self
                    .passwd
                    .lines()
                    .any(|l| l.starts_with(&format!("{}:", f[1]))) => {}
                // like systemd-sysusers, a new account's primary group is an existing group of its name when there
                // is one (EX-D0-08: storage's `g nvstx-lb` before lb's `u nvstx-lb`), else a new one
                "u" => {
                    let (uid, new_gid) = self.ids;
                    let existing = parse_group(&self.group)
                        .unwrap()
                        .into_iter()
                        .find(|g| g.name == f[1])
                        .map(|g| g.gid);
                    let gid = existing.unwrap_or(new_gid);
                    self.passwd
                        .push_str(&format!("{}:x:{uid}:{gid}::/:/usr/sbin/nologin\n", f[1]));
                    if existing.is_none() {
                        self.group.push_str(&format!("{}:x:{gid}:\n", f[1]));
                    }
                }
                // (EX-D0-08) a role fragment's `g` line: a group that exists already is left as it is
                "g" if self
                    .group
                    .lines()
                    .any(|l| l.starts_with(&format!("{}:", f[1]))) => {}
                "g" => {
                    let gid = 2000 + u32::try_from(self.group.lines().count()).unwrap();
                    self.group.push_str(&format!("{}:x:{gid}:\n", f[1]));
                }
                // like systemd-sysusers, a membership that exists already is left as it is (a re-install re-applies the
                // same fragment and must change nothing, EX-D0-08)
                "m" => {
                    let mut out = String::new();
                    for l in self.group.lines() {
                        out.push_str(l);
                        let already = l
                            .rsplit(':')
                            .next()
                            .is_some_and(|m| m.split(',').any(|x| x == f[1]));
                        if l.starts_with(&format!("{}:", f[2])) && !already {
                            out.push_str(if l.ends_with(':') { "" } else { "," });
                            out.push_str(f[1]);
                        }
                        out.push('\n');
                    }
                    self.group = out;
                }
                other => panic!("the stand-in applies u, g and m lines only, not {other}"),
            }
        }
        self.write();
        Ok(ChildStatus::Exited(0))
    }
}

fn run_sys(b: &Bed, id: &str, action: &Value, sys: &mut dyn Systemctl) -> Result<Done, Refusal> {
    put(b, id, action);
    drain_queue_with(&b.host, sys, &mut Epoch(3), &mut NoFailpoints)
}

/// The helper's account check, as UnitControl runs it, on the stand-in's files.
fn account_check(s: &Sysusers, user: &'static str, group: &'static str) -> Result<(), String> {
    service_account(
        &parse_passwd(&s.passwd).unwrap(),
        &parse_group(&s.group).unwrap(),
        user,
        group,
    )
    .map(|_| ())
    .map_err(|e| e.rule.to_owned())
}

/// The oracle test (i) and ALLOW (iii): for every unit the helper may start, the account it requires is missing on a
/// fresh card (`service_user_missing`, F1), and after InstallRelease of that instance's release carrying the shipped
/// fragment, `systemd-sysusers` has run on the installed file and the same check passes, with the account in exactly
/// the seam table's groups.
#[test]
fn ct_dep_40_every_account_the_helper_requires_comes_with_its_releases_shipped_fragment() {
    assert!(!INTERIM_PROVIDER_UNITS.is_empty());
    // a row whose account the helper creates at Start (cp-020) ships no fragment: its own test below
    let helper_owned: Vec<&str> = INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|r| r.helper_account.is_some())
        .map(|r| r.instance)
        .collect();
    assert_eq!(helper_owned, ["cp-020"]);
    for row in INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|r| r.helper_account.is_none())
    {
        let (user, group) = interim_provider_service_account(row.instance).unwrap_or_else(|| {
            panic!(
                "{}: UnitControl refuses a row with no account",
                row.instance
            )
        });
        let Some(&(_, groups)) = SEAM_ACCOUNTS.iter().find(|(a, _)| *a == user) else {
            panic!("{user}: not in the seam's accounts table");
        };
        let b = bed();
        let mut s = Sysusers::new(&b);
        assert_eq!(
            account_check(&s, user, group),
            Err("service_user_missing".to_owned()),
            "{user}: a fresh card has no provider account"
        );
        let d = stage_with(&b, row.instance, Some(&shipped(row.instance)));
        executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
        assert_eq!(s.calls, [Call::Sysusers(d)], "{user}");
        assert_eq!(
            Call::Sysusers(d).argv(),
            [
                "/usr/bin/systemd-sysusers".to_owned(),
                format!("/var/lib/nv-stx/releases/{}/{FRAGMENT}", hex(&d.0))
            ]
        );
        assert_eq!(account_check(&s, user, group), Ok(()), "{user}");
        for g in [
            "nvstx-admin",
            "nvstx-recovery",
            "nvstx-mdadmin",
            "nvstx-svcadmit",
        ] {
            let member = s.members(g).is_some_and(|m| m.iter().any(|x| x == user));
            assert_eq!(member, groups.contains(&g), "{user} in {g}");
        }
        // the installed file is the shipped bytes, root 0444
        let installed = release(&b, &d).join(FRAGMENT);
        assert_eq!(std::fs::read(&installed).unwrap(), shipped(row.instance));
        assert_eq!(perm(&installed), 0o444);
        // (iv) the core fragment's check is unchanged: it still refuses a provider account
        assert_eq!(
            parse_sysusers(&shipped(row.instance)).unwrap_err().rule,
            FragmentRule::UnknownAccount,
            "{user}: the core fragment never declares a provider account"
        );
    }
}

/// S4.28 R2b, ALLOW: the two NVIDIA integration adapters' accounts are missing on a fresh card and created by
/// InstallRelease of their releases carrying the shipped fragments (`systemd-sysusers` on the installed file), each
/// then passing UnitControl's account check. DENY: the BMC adapter's release carrying the DTS adapter's fragment
/// (another instance's account) is refused and `systemd-sysusers` never runs.
#[test]
fn ct_dep_40_s428_the_integration_adapters_accounts_come_with_their_releases() {
    for (instance, user) in [
        ("nvi-06-dts", "nvstx-nvi06dts"),
        ("nvi-11-bmc", "nvstx-nvi11bmc"),
    ] {
        assert_eq!(
            interim_provider_service_account(instance),
            Some((user, user))
        );
        let b = bed();
        let mut s = Sysusers::new(&b);
        assert_eq!(
            account_check(&s, user, user),
            Err("service_user_missing".to_owned())
        );
        let d = stage_with(&b, instance, Some(&shipped(instance)));
        executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
        assert_eq!(s.calls, [Call::Sysusers(d)], "{instance}");
        assert_eq!(account_check(&s, user, user), Ok(()), "{instance}");
    }
    let b = bed();
    let mut s = Sysusers::new(&b);
    let d = stage_with(&b, "nvi-11-bmc", Some(&shipped("nvi-06-dts")));
    let r = run_sys(&b, &op(2), &install(&d), &mut s);
    refused(&b, &op(2), r, "DEP_HELPER_REFUSED", "unknown_account");
    assert!(s.calls.is_empty());
}

/// DENY (ii): a fragment declaring another user, a pinned id, a group outside the account's ceiling, another
/// instance's account, a `g` line or a home is refused and `systemd-sysusers` never runs; PRESERVE: the shipped
/// fragment on the same bed runs it once.
#[test]
fn ct_dep_40_a_release_fragment_beyond_its_own_account_is_refused() {
    let cases: [(&str, &str); 7] = [
        ("u nvstx-agent - - - -\n", "unknown_account"),
        ("u root - - - -\n", "unknown_account"),
        ("u nvstx-cp023 991 - - -\n", "id_pinned"),
        (
            "u nvstx-cp023 - - - -\nm nvstx-cp023 nvstx-admin\n",
            "unknown_account",
        ),
        ("u nvstx-authnreference - - - -\n", "unknown_account"),
        ("u nvstx-cp023 - - - -\ng nvstx-evil -\n", "line_type"),
        ("u nvstx-cp023 - - /root -\n", "home"),
    ];
    let b = bed();
    let mut s = Sysusers::new(&b);
    for (n, (text, rule)) in (1u32..).zip(cases) {
        let d = stage_with(&b, "cp-023", Some(text.as_bytes()));
        let r = run_sys(&b, &op(n), &install(&d), &mut s);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", rule);
        assert!(s.calls.is_empty(), "{text:?}: systemd-sysusers ran");
    }
    // the authn-reference release may not create the cp-023 account either
    let d = stage_with(&b, "authn-reference", Some(&shipped("cp-023")));
    let r = run_sys(&b, &op(20), &install(&d), &mut s);
    refused(&b, &op(20), r, "DEP_HELPER_REFUSED", "unknown_account");
    assert!(s.calls.is_empty());
    // S4.22: the cp-006 release may create only nvstx-cp006, in no supplementary group: not another instance's
    // account, not nvstx-cp006 joining a group outside its ceiling (not even the one nvstx-cp023 may join), and not a
    // pinned id
    for (n, (text, rule)) in (30u32..).zip([
        ("u nvstx-cp023 - - - -\n", "unknown_account"),
        ("u nvstx-cp020 - - - -\n", "unknown_account"),
        (
            "u nvstx-cp006 - - - -\nm nvstx-cp006 nvstx-mdadmin\n",
            "unknown_account",
        ),
        (
            "u nvstx-cp006 - - - -\nm nvstx-cp006 nvstx-agent\n",
            "unknown_account",
        ),
        ("u nvstx-cp006 987 - - -\n", "id_pinned"),
    ]) {
        let d = stage_with(&b, "cp-006", Some(text.as_bytes()));
        let r = run_sys(&b, &op(n), &install(&d), &mut s);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", rule);
        assert!(s.calls.is_empty(), "{text:?}: systemd-sysusers ran");
    }
    // PRESERVE
    let d = stage_with(&b, "cp-023", Some(&shipped("cp-023")));
    executed(&b, &op(21), run_sys(&b, &op(21), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::Sysusers(d)]);
    // PRESERVE (S4.22): cp-006's shipped fragment on the same bed runs it once more
    let d6 = stage_with(&b, "cp-006", Some(&shipped("cp-006")));
    executed(&b, &op(22), run_sys(&b, &op(22), &install(&d6), &mut s));
    assert_eq!(s.calls, [Call::Sysusers(d), Call::Sysusers(d6)]);
}

/// cp-020's account (§3.4 accounts table: `nvstx-cp020`, no supplementary group) has one source, the helper at
/// cp-020's Start (XO q134: an older helper refuses a cp-020 fragment, so the release ships none). DENY: a cp-020
/// release carrying any fragment, even exactly the helper's own line, is refused and `systemd-sysusers` never runs;
/// no fragment is shipped under `packaging/providers/cp-020/`. PRESERVE: the release without one installs and runs
/// nothing, and the helper's line, applied, creates `nvstx-cp020` in no supplementary group.
#[test]
fn ct_dep_40_cp020s_release_creates_only_nvstx_cp020_in_no_group() {
    let line = INTERIM_PROVIDER_UNITS
        .iter()
        .find(|r| r.instance == "cp-020")
        .and_then(|r| r.helper_account)
        .unwrap();
    let own = format!("{line}\n");
    let cases: [&str; 4] = [
        own.as_str(),
        "u nvstx-cp020 - - - -\nm nvstx-cp020 nvstx-mdadmin\n",
        "u nvstx-cp023 - - - -\n",
        "u nvstx-cp020 988 - - -\n",
    ];
    let b = bed();
    let mut s = Sysusers::new(&b);
    for (n, text) in (1u32..).zip(cases) {
        let d = stage_with(&b, "cp-020", Some(text.as_bytes()));
        let r = run_sys(&b, &op(n), &install(&d), &mut s);
        refused(
            &b,
            &op(n),
            r,
            "DEP_HELPER_REFUSED",
            "cp-020's account is created by the helper at its Start",
        );
        assert!(s.calls.is_empty(), "{text:?}: systemd-sysusers ran");
    }
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/providers/cp-020/sysusers.d/nv-stx-provider.conf");
    assert!(!p.exists(), "{}: cp-020 ships no fragment", p.display());
    // PRESERVE
    let d = stage_with(&b, "cp-020", None);
    executed(&b, &op(21), run_sys(&b, &op(21), &install(&d), &mut s));
    assert!(s.calls.is_empty());
    assert_eq!(
        account_check(&s, "nvstx-cp020", "nvstx-cp020"),
        Err("service_user_missing".to_owned())
    );
    // the line the helper applies at Start, held to the seam table's groups (none) by the release fragment's own check
    let (_, groups) = SEAM_ACCOUNTS
        .iter()
        .find(|(a, _)| *a == "nvstx-cp020")
        .unwrap();
    let a = parse_release_sysusers(own.as_bytes(), "nvstx-cp020", groups).unwrap();
    assert_eq!(a.name, "nvstx-cp020");
    assert!(a.groups.is_empty(), "{:?}", a.groups);
}

/// The BMC adapter's credential directory beneath the bed, spelled out (the parent of the adapter's default
/// credential reference `/etc/nv-stx/providers/nvi-11-bmc/bmc-credential`), not read from the compiled row.
const BMC_DIR: &str = "etc/nv-stx/providers/nvi-11-bmc";

/// `p`'s type, permission bits, uid and gid, without following a symlink.
fn lstat(p: &Path) -> (bool, u32, u32, u32) {
    let m = std::fs::symlink_metadata(p).unwrap();
    (m.is_dir(), m.mode() & 0o7777, m.uid(), m.gid())
}

/// S4.28 R2b (XO q134: no operator step), ALLOW: on a fresh card (no `/etc/nv-stx/providers`), InstallRelease of the
/// BMC adapter's release with its shipped fragment applies the account and then creates `/etc/nv-stx/providers/
/// nvi-11-bmc/` as a directory 0700 owned by that account's uid and gid as the bed's `/etc/passwd` and `/etc/group`
/// now hold them, its parents root 0755, with nothing inside. Idempotent: the same request again leaves it as it is
/// and never touches a credential file placed in it (bytes and mode); a wrong mode is corrected back to 0700.
#[test]
fn ct_dep_40_s428_install_creates_the_bmc_credential_directory_for_its_account() {
    let b = bed();
    let mut s = Sysusers::new(&b);
    let dir = b.dir.join(BMC_DIR);
    assert!(!b.dir.join("etc/nv-stx").exists(), "a fresh card");
    let d = stage_with(&b, "nvi-11-bmc", Some(&shipped("nvi-11-bmc")));
    executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::Sysusers(d)]);
    let account = parse_passwd(&std::fs::read_to_string(b.dir.join("etc/passwd")).unwrap())
        .unwrap()
        .into_iter()
        .find(|e| e.name == "nvstx-nvi11bmc")
        .unwrap();
    let gid = parse_group(&std::fs::read_to_string(b.dir.join("etc/group")).unwrap())
        .unwrap()
        .into_iter()
        .find(|g| g.name == "nvstx-nvi11bmc")
        .unwrap()
        .gid;
    assert_eq!(lstat(&dir), (true, 0o700, account.uid, gid));
    for p in ["etc/nv-stx", "etc/nv-stx/providers"] {
        assert_eq!(lstat(&b.dir.join(p)), (true, 0o755, b.uid, b.gid), "{p}");
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    // re-run: the operator's credential file inside is never opened, rewritten or re-moded
    let cred = dir.join("bmc-credential");
    std::fs::write(&cred, b"not-a-real-secret").unwrap();
    mode(&cred, 0o600);
    executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
    assert_eq!(lstat(&dir), (true, 0o700, account.uid, gid));
    assert_eq!(std::fs::read(&cred).unwrap(), b"not-a-real-secret");
    assert_eq!(perm(&cred), 0o600);
    // a wrong mode is corrected, still without touching the file
    mode(&dir, 0o755);
    executed(&b, &op(3), run_sys(&b, &op(3), &install(&d), &mut s));
    assert_eq!(lstat(&dir), (true, 0o700, account.uid, gid));
    assert_eq!(std::fs::read(&cred).unwrap(), b"not-a-real-secret");
    assert_eq!(perm(&cred), 0o600);
}

/// S4.28 R2b, DENY: a symlink (to a directory elsewhere) or a regular file planted at `/etc/nv-stx/providers/
/// nvi-11-bmc` refuses InstallRelease; the link is never followed (its target's mode is unchanged) and neither it nor
/// the file is removed. PRESERVE: with the planted entry gone, the same request creates the directory.
#[test]
fn ct_dep_40_s428_a_symlink_or_file_at_the_credential_directory_refuses() {
    let b = bed();
    let mut s = Sysusers::new(&b);
    let providers = b.dir.join("etc/nv-stx/providers");
    std::fs::create_dir_all(&providers).unwrap();
    for p in ["etc/nv-stx", "etc/nv-stx/providers"] {
        mode(&b.dir.join(p), 0o755);
    }
    let elsewhere = b.dir.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    mode(&elsewhere, 0o755);
    let dir = b.dir.join(BMC_DIR);
    symlink(&elsewhere, &dir).unwrap();
    let d = stage_with(&b, "nvi-11-bmc", Some(&shipped("nvi-11-bmc")));
    let r = run_sys(&b, &op(1), &install(&d), &mut s);
    refused(
        &b,
        &op(1),
        r,
        "DEP_HELPER_REFUSED",
        "is not a directory reached without a symlink",
    );
    assert!(
        std::fs::symlink_metadata(&dir)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        perm(&elsewhere),
        0o755,
        "the link's target was never re-moded"
    );
    std::fs::remove_file(&dir).unwrap();
    std::fs::write(&dir, b"planted").unwrap();
    mode(&dir, 0o644);
    let r = run_sys(&b, &op(2), &install(&d), &mut s);
    refused(
        &b,
        &op(2),
        r,
        "DEP_HELPER_REFUSED",
        "is not a directory reached without a symlink",
    );
    assert_eq!(std::fs::read(&dir).unwrap(), b"planted");
    assert_eq!(perm(&dir), 0o644);
    // PRESERVE
    std::fs::remove_file(&dir).unwrap();
    executed(&b, &op(3), run_sys(&b, &op(3), &install(&d), &mut s));
    assert_eq!(lstat(&dir), (true, 0o700, b.uid, b.gid));
}

/// S4.28 R2b, DENY: the DTS adapter reads no credential, so InstallRelease of its release applies its account and
/// creates no credential directory (nothing under `/etc/nv-stx`); PRESERVE: the BMC adapter's release on the same bed
/// creates only its own.
#[test]
fn ct_dep_40_s428_the_dts_release_gets_no_credential_directory() {
    let b = bed();
    let mut s = Sysusers::new(&b);
    let d = stage_with(&b, "nvi-06-dts", Some(&shipped("nvi-06-dts")));
    executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::Sysusers(d)]);
    assert!(!b.dir.join("etc/nv-stx").exists());
    let d = stage_with(&b, "nvi-11-bmc", Some(&shipped("nvi-11-bmc")));
    executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
    let names: Vec<String> = std::fs::read_dir(b.dir.join("etc/nv-stx/providers"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["nvi-11-bmc"]);
}

/// DENY (ii), manifest half: a fragment in a release whose instance has no account the helper starts (cp-005; S4.22
/// gave cp-006 one), or in a plugin release, is refused before anything is written; PRESERVE: the same release without
/// the fragment installs and runs nothing.
#[test]
fn ct_dep_40_a_fragment_outside_a_provider_with_an_account_writes_nothing() {
    let b = bed();
    let mut s = Sysusers::new(&b);
    let d = stage_with(&b, "cp-005", Some(&shipped("cp-023")));
    let r = run_sys(&b, &op(1), &install(&d), &mut s);
    refused(&b, &op(1), r, "DEP_HELPER_REFUSED", "no service account");
    no_release(&b, &d);
    let ep = interim_provider_entrypoint("cp-023").unwrap();
    let mut fs = files(ep);
    fs.push((FRAGMENT, shipped("cp-023"), "0444"));
    let m = manifest("plugin", "processing-worker", ep, &fs);
    let d = stage_as(&b, &m, &fs);
    let r = run_sys(&b, &op(2), &install(&d), &mut s);
    refused(&b, &op(2), r, "DEP_HELPER_REFUSED", "provider release");
    no_release(&b, &d);
    assert!(s.calls.is_empty());
    // PRESERVE: no fragment, no account step
    let d = stage_with(&b, "cp-005", None);
    executed(&b, &op(3), run_sys(&b, &op(3), &install(&d), &mut s));
    assert!(s.calls.is_empty());
}

// ---------------------------------------------------------------------------------------------------------------
// EX-D0-08 (the XO's q134: a fresh node runs its data services with no operator step; nv-stx3's SEAM-19 ruling option
// (2)): a data-service role release brings its role account as `share/sysusers.d/nv-stx-role.conf`, which
// InstallRelease checks line by line against the compiled role row and applies by its installed path; the role's
// activation then passes `role_eligible`, which refused it on the fresh node.

/// The role fragment's path in a release, spelled out.
const ROLE_FRAGMENT: &str = "share/sysusers.d/nv-stx-role.conf";

/// A data-service role, spelled out (not read from the compiled rows): its role, entrypoint, unit, unit file path in
/// the release, shipped fragment, account, the groups the account joins and the groups the fragment creates.
struct RoleCase {
    role: nv_stx_types::topology::ServiceRole,
    ep: &'static str,
    unit: &'static str,
    unit_path: &'static str,
    packaging: &'static str,
    account: &'static str,
    joins: &'static [&'static str],
    creates: &'static [&'static str],
}

const STORAGE_ROLE: RoleCase = RoleCase {
    role: nv_stx_types::topology::ServiceRole::Storage,
    ep: "nv-stx-storage",
    unit: "nv-stx-storage.service",
    unit_path: "units/nv-stx-storage.service",
    packaging: "storage/sysusers.d/nv-stx-storage.conf",
    account: "nvstx-storage",
    joins: &["nvstx-svcadmit"],
    creates: &["nvstx-lb"],
};

const LB_ROLE: RoleCase = RoleCase {
    role: nv_stx_types::topology::ServiceRole::Lb,
    ep: "nv-stx-lb",
    unit: "nv-stx-lb.service",
    unit_path: "units/nv-stx-lb.service",
    packaging: "lb/sysusers.d/nv-stx-lb.conf",
    account: "nvstx-lb",
    joins: &["nvstx-svcadmit"],
    creates: &[],
};

/// The shipped `packaging/<role>/sysusers.d/` fragment of `c`.
fn shipped_role(c: &RoleCase) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../packaging/{}", c.packaging));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Stages a release of `(kind, class)` with `c`'s entrypoint, listing `units` (each with `c`'s unit file) in
/// `units[]`, carrying `fragment` at `ROLE_FRAGMENT` with mode `fmode` when given.
fn stage_role_as(
    b: &Bed,
    (kind, class): (&str, &str),
    c: &RoleCase,
    units: &[&str],
    fragment: Option<(&[u8], &'static str)>,
) -> ArtifactDigest {
    let mut fs = files(c.ep);
    let text = format!("[Unit]\nDescription={}\n", c.ep).into_bytes();
    fs.push((c.unit_path, text.clone(), "0444"));
    if let Some((f, fmode)) = fragment {
        fs.push((ROLE_FRAGMENT, f.to_vec(), fmode));
    }
    let mut v: Value = serde_json::from_slice(&manifest(kind, class, c.ep, &fs)).unwrap();
    v["units"] = Value::Array(
        units
            .iter()
            .map(|u| json!({"unit": u, "path": c.unit_path, "sha256": hex(&sha256(&text))}))
            .collect(),
    );
    let m = jcs(&v).unwrap();
    stage_as(b, &m, &fs)
}

fn stage_role(b: &Bed, c: &RoleCase, fragment: Option<&[u8]>) -> ArtifactDigest {
    stage_role_as(b, DATA, c, &[c.unit], fragment.map(|f| (f, "0444")))
}

/// A data-service release's (kind, class).
const DATA: (&str, &str) = ("data-service", "data-service");

/// A fresh node's account files after the core's `prepare`: the agent, and the core groups (`nvstx-svcadmit` among
/// them); no role account.
fn fresh_node(b: &Bed) -> Sysusers {
    let mut s = Sysusers::new(b);
    s.group
        .push_str("nvstx-svcadmit:x:993:nvstx-agent\nnvstx-admin:x:994:nvstx-agent\n");
    s.write();
    s
}

/// `install::role_eligible` for `c`'s compiled row, on the bed's `/etc/passwd`.
fn eligible(b: &Bed, c: &RoleCase) -> Result<(), String> {
    let row = crate::unit_control::role_row(c.role).unwrap();
    let o = Owners {
        root_uid: b.uid,
        root_gid: b.gid,
        agent_uid: b.uid,
    };
    crate::install::role_eligible(&b.host.root, &o, row).map_err(|e| e.detail)
}

/// ALLOW: on a fresh node (no role account) the storage and lb roles are not eligible (`role_eligible` refuses, the
/// check behind the data-service activation's `ERR_FAILED_PREREQUISITE`); InstallRelease of the role's data-service
/// release carrying the shipped fragment runs `systemd-sysusers` once, on the installed file by its release path (never
/// a `sysusers.d` directory the boot service reads), and the role is then eligible, its account in exactly the groups
/// the seam's table gives it and the groups its fragment creates present. A second InstallRelease of the same release
/// re-applies it and changes nothing.
#[test]
fn ex_d0_08_a_data_service_release_brings_its_role_account_and_the_role_becomes_eligible() {
    for c in [&STORAGE_ROLE, &LB_ROLE] {
        let b = bed();
        let mut s = fresh_node(&b);
        let before = eligible(&b, c).unwrap_err();
        assert!(
            before.contains(&format!("the {} account", c.account))
                && before.contains("is not in /etc/passwd"),
            "{before}"
        );
        let d = stage_role(&b, c, Some(&shipped_role(c)));
        executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
        assert_eq!(s.calls, [Call::RoleSysusers(d)], "{}", c.account);
        let argv = Call::RoleSysusers(d).argv();
        assert_eq!(
            argv,
            [
                "/usr/bin/systemd-sysusers".to_owned(),
                format!("/var/lib/nv-stx/releases/{}/{ROLE_FRAGMENT}", hex(&d.0))
            ]
        );
        // nv-stx3's condition (a): applied only by its release path, never through a directory systemd-sysusers.service
        // reads at boot, and nothing is written to one
        for dir in ["/etc/sysusers.d", "/usr/lib/sysusers.d", "/run/sysusers.d"] {
            assert!(!argv[1].starts_with(dir), "{}", argv[1]);
            assert!(!b.dir.join(dir.trim_start_matches('/')).exists(), "{dir}");
        }
        assert_eq!(eligible(&b, c), Ok(()), "{}", c.account);
        for g in ["nvstx-svcadmit", "nvstx-admin"] {
            let member = s
                .members(g)
                .is_some_and(|m| m.iter().any(|x| x == c.account));
            assert_eq!(member, c.joins.contains(&g), "{} in {g}", c.account);
        }
        for g in c.creates {
            assert!(s.members(g).is_some(), "{g} was not created");
        }
        let installed = release(&b, &d).join(ROLE_FRAGMENT);
        assert_eq!(std::fs::read(&installed).unwrap(), shipped_role(c));
        assert_eq!(perm(&installed), 0o444);
        // idempotent: the same release again re-applies the same file and changes no account
        let (passwd, group) = (s.passwd.clone(), s.group.clone());
        executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
        assert_eq!(s.calls, [Call::RoleSysusers(d), Call::RoleSysusers(d)]);
        assert_eq!((s.passwd.clone(), s.group.clone()), (passwd, group));
        assert_eq!(eligible(&b, c), Ok(()));
    }
}

/// nv-stx3's condition on storage creating group `nvstx-lb`: in either install order the storage and lb releases both
/// apply, the group `nvstx-lb` exists exactly once with one gid, and that gid is `nvstx-lb`'s primary gid. Storage
/// first: lb's `u nvstx-lb` reuses the group storage's `g nvstx-lb` created. Lb first: storage's `g nvstx-lb` is a
/// no-op on lb's existing group. Read with the helper's own `/etc/passwd` and `/etc/group` parsers.
#[test]
fn ex_d0_08_storage_and_lb_share_one_nvstx_lb_group_in_either_install_order() {
    for order in [[&STORAGE_ROLE, &LB_ROLE], [&LB_ROLE, &STORAGE_ROLE]] {
        let b = bed();
        let mut s = fresh_node(&b);
        let mut ds = Vec::new();
        for (n, c) in (1u32..).zip(order) {
            let d = stage_role(&b, c, Some(&shipped_role(c)));
            executed(&b, &op(n), run_sys(&b, &op(n), &install(&d), &mut s));
            ds.push(Call::RoleSysusers(d));
        }
        let first = order[0].account;
        assert_eq!(s.calls, ds, "{first} first");
        let groups: Vec<_> = parse_group(&s.group)
            .unwrap()
            .into_iter()
            .filter(|g| g.name == "nvstx-lb")
            .collect();
        let [g] = &groups[..] else {
            panic!("{first} first: nvstx-lb is listed {} times", groups.len());
        };
        let lb = parse_passwd(&s.passwd)
            .unwrap()
            .into_iter()
            .find(|p| p.name == "nvstx-lb")
            .unwrap();
        assert_eq!(lb.gid, g.gid, "{first} first: nvstx-lb's primary group");
        assert_eq!(eligible(&b, &STORAGE_ROLE), Ok(()), "{first} first");
        assert_eq!(eligible(&b, &LB_ROLE), Ok(()), "{first} first");
    }
}

/// DENY (nv-stx3's condition 2): a storage release fragment that adds the account to `sudo`, `wheel`, `adm` or `root`,
/// declares `root` or another role's account, pins a uid or gid (0 included), gives a login shell or a home, creates a
/// group outside the row, or carries any other line type, is refused `DEP_HELPER_REFUSED` naming the rule; one such
/// line among the shipped good lines refuses the whole fragment. Nothing is applied: `systemd-sysusers` never runs, the
/// account files are unchanged and the role stays ineligible. PRESERVE: the shipped fragment on the same bed applies.
#[test]
fn ex_d0_08_deny_a_role_fragment_beyond_its_row_applies_nothing() {
    let shipped = String::from_utf8(shipped_role(&STORAGE_ROLE)).unwrap();
    let cases: Vec<(String, &str)> = vec![
        (
            "u nvstx-storage - - - -\nm nvstx-storage sudo\n".into(),
            "unknown_account",
        ),
        (
            "u nvstx-storage - - - -\nm nvstx-storage wheel\n".into(),
            "unknown_account",
        ),
        (
            "u nvstx-storage - - - -\nm nvstx-storage adm\n".into(),
            "unknown_account",
        ),
        (
            "u nvstx-storage - - - -\nm nvstx-storage root\n".into(),
            "unknown_account",
        ),
        (
            "u nvstx-storage - - - -\nm nvstx-storage nvstx-admin\n".into(),
            "unknown_account",
        ),
        ("u root - - - -\n".into(), "unknown_account"),
        ("u nvstx-lb - - - -\n".into(), "unknown_account"),
        ("u nvstx-storage 0 - - -\n".into(), "id_pinned"),
        ("u nvstx-storage 0:0 - - -\n".into(), "id_pinned"),
        ("u nvstx-storage 991 - - -\n".into(), "id_pinned"),
        ("u nvstx-storage - - - /bin/bash\n".into(), "shell"),
        ("u nvstx-storage - - /root -\n".into(), "home"),
        (
            "u nvstx-storage - - - -\ng nvstx-lb 0\n".into(),
            "id_pinned",
        ),
        (
            "u nvstx-storage - - - -\ng sudo -\n".into(),
            "unknown_account",
        ),
        (
            "u nvstx-storage - - - -\ng nvstx-admin -\n".into(),
            "unknown_account",
        ),
        ("u nvstx-storage - - - -\nr - 1-100\n".into(), "line_type"),
        (
            format!("{shipped}m nvstx-storage sudo\n"),
            "unknown_account",
        ),
        (format!("{shipped}u root - - - -\n"), "unknown_account"),
    ];
    let b = bed();
    let mut s = fresh_node(&b);
    let (passwd, group) = (s.passwd.clone(), s.group.clone());
    for (n, (text, rule)) in (1u32..).zip(&cases) {
        let d = stage_role(&b, &STORAGE_ROLE, Some(text.as_bytes()));
        let r = run_sys(&b, &op(n), &install(&d), &mut s);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", rule);
        assert!(s.calls.is_empty(), "{text:?}: systemd-sysusers ran");
        assert_eq!((&s.passwd, &s.group), (&passwd, &group), "{text:?}");
        assert!(eligible(&b, &STORAGE_ROLE).is_err(), "{text:?}");
    }
    // PRESERVE
    let d = stage_role(&b, &STORAGE_ROLE, Some(shipped.as_bytes()));
    executed(&b, &op(50), run_sys(&b, &op(50), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::RoleSysusers(d)]);
    assert_eq!(eligible(&b, &STORAGE_ROLE), Ok(()));
}

/// DENY, manifest half (checked before anything is written): the role fragment in a kms-service or provider release,
/// listed 0555, or in a data-service release whose `units[]` names no role unit with a compiled account, or two, is
/// refused and writes no release; `systemd-sysusers` never runs. PRESERVE: a data-service release without the
/// fragment installs inertly and runs nothing (an older release still installs).
#[test]
fn ex_d0_08_deny_a_role_fragment_outside_one_data_service_role_writes_nothing() {
    let b = bed();
    let mut s = fresh_node(&b);
    let frag = shipped_role(&STORAGE_ROLE);
    let ro = Some((&frag[..], "0444"));
    let cases: [(ArtifactDigest, &str); 5] = [
        (
            stage_role_as(
                &b,
                ("kms-service", "kms-service"),
                &STORAGE_ROLE,
                &["nv-stx-kms.service"],
                ro,
            ),
            "data-service release",
        ),
        (
            stage_role_as(
                &b,
                ("provider", "product-service-provider"),
                &STORAGE_ROLE,
                &[],
                ro,
            ),
            "data-service release",
        ),
        (
            stage_role_as(
                &b,
                DATA,
                &STORAGE_ROLE,
                &[STORAGE_ROLE.unit],
                Some((&frag, "0555")),
            ),
            "0444 file",
        ),
        (
            stage_role_as(&b, DATA, &STORAGE_ROLE, &[], ro),
            "not exactly one",
        ),
        (
            stage_role_as(
                &b,
                DATA,
                &STORAGE_ROLE,
                &[STORAGE_ROLE.unit, LB_ROLE.unit],
                ro,
            ),
            "not exactly one",
        ),
    ];
    for (n, (d, cause)) in (1u32..).zip(&cases) {
        let r = run_sys(&b, &op(n), &install(d), &mut s);
        let e = r.unwrap_err();
        assert!(e.detail.contains(cause), "{cause}: {}", e.detail);
        no_release(&b, d);
        assert!(s.calls.is_empty(), "{cause}: systemd-sysusers ran");
    }
    assert!(eligible(&b, &STORAGE_ROLE).is_err());
    // PRESERVE
    let d = stage_role(&b, &STORAGE_ROLE, None);
    executed(&b, &op(9), run_sys(&b, &op(9), &install(&d), &mut s));
    assert!(s.calls.is_empty());
}

/// The compiled role table agrees with the role units: every `ROLE_ACCOUNTS` row is a data-service `ROLE_UNITS` row
/// running as the row's account, the storage and lb rows are the ones written out here, and no row lets a fragment
/// name `root`, `wheel`, `sudo`, `adm`, the agent or a core administration group.
#[test]
fn ex_d0_08_the_role_account_table_is_the_role_units_and_names_no_privileged_group() {
    use nv_stx_config::core_layout::ROLE_ACCOUNTS;
    const PRIVILEGED: [&str; 8] = [
        "root",
        "wheel",
        "sudo",
        "adm",
        "nvstx-agent",
        "nvstx-admin",
        "nvstx-recovery",
        "nvstx-mdadmin",
    ];
    use nv_stx_package::manifest::ArtifactKind::{DataService, ThirdPartyRuntime};
    // the kind of each row's releases, written out: storage and lb data-service, TiKV and PD (TPR first install)
    // third-party-runtime
    let kinds = [
        ("nv-stx-storage.service", DataService),
        ("nv-stx-lb.service", DataService),
        ("nv-stx-tikv.service", ThirdPartyRuntime),
        ("nv-stx-pd.service", ThirdPartyRuntime),
    ];
    assert_eq!(ROLE_ACCOUNTS.len(), kinds.len());
    for (row, (unit_name, kind)) in ROLE_ACCOUNTS.iter().zip(kinds) {
        assert_eq!(row.unit, unit_name);
        let unit = crate::unit_control::role_unit(row.unit).unwrap();
        assert_eq!(unit.kind, kind, "{}", row.unit);
        assert_eq!(unit.account, row.account);
        for g in row.member_of.iter().chain(row.creates) {
            assert!(!PRIVILEGED.contains(g), "{}: {g}", row.unit);
        }
        assert!(!PRIVILEGED.contains(&row.account));
    }
    let none: &[&str] = &[];
    let mut written: Vec<_> = [&STORAGE_ROLE, &LB_ROLE]
        .iter()
        .map(|c| (c.unit, c.account, c.joins, c.creates))
        .collect();
    // TPR first install: the members' one account, which joins and creates nothing
    written.push(("nv-stx-tikv.service", "nvstx-tikv", none, none));
    written.push(("nv-stx-pd.service", "nvstx-tikv", none, none));
    let compiled: Vec<_> = ROLE_ACCOUNTS
        .iter()
        .map(|r| (r.unit, r.account, r.member_of, r.creates))
        .collect();
    assert_eq!(compiled, written);
}

/// EX-D0-08 PR 2: a data-service role release's `tmpfiles.d` fragment at InstallRelease, on this module's bed and role
/// cases.
#[path = "release_tmpfiles_tests.rs"]
mod release_tmpfiles;
