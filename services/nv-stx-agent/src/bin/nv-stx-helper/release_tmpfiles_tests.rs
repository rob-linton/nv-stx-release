//! EX-D0-08 PR 2 (the XO's q134; nv-stx3's SEAM-19 rulings (b), Q1-Q5 and the exact-match ruling of 22 November
//! 2026): a data-service role release brings its directories as `share/tmpfiles.d/nv-stx-role.conf`, which
//! InstallRelease takes only as its manifest lists it (listed but missing, present but unlisted and a digest mismatch
//! are refused before anything is applied), checks line by line against the compiled `ROLE_TMPFILES` row, exactly
//! (step 7c), and applies with `systemd-tmpfiles --create <installed file>` after the role account (step 7b).
//!
//! The oracles are spelled out here: the fragment's path, the `systemd-tmpfiles` argv, and the directories each shipped
//! fragment declares (transcribed from `packaging/<role>/tmpfiles.d/`, which are compiled in byte for byte). The
//! `systemd-tmpfiles` stand-in
//! (`crate::tests::tmpfiles_stand_in`) asserts the argv shape and creates the listed paths beneath the bed's root; the
//! `systemd-sysusers` stand-in is the parent module's. Every DENY is paired with a PRESERVE on the same bed.

use super::*;

/// The role `tmpfiles.d` fragment's path in a release, spelled out.
const TMPFILES: &str = "share/tmpfiles.d/nv-stx-role.conf";

/// The directories the shipped storage fragment declares, in file order, written out.
const STORAGE_DIRS: [&str; 10] = [
    "/srv/nv-stx/pools",
    "/var/lib/nv-stx/storage",
    "/var/lib/nv-stx/services/storage",
    "/var/lib/nv-stx/services/storage/webhook",
    "/var/lib/nv-stx/keys/storage",
    "/var/lib/nv-stx/producers/nvstx-storage",
    "/run/nv-stx/storage",
    "/run/nv-stx/mdbroker",
    "/run/nv-stx/supervisor/storage",
    "/run/nv-stx/workers",
];

/// The directories the shipped lb fragment declares, in file order, written out.
const LB_DIRS: [&str; 6] = [
    "/var/lib/nv-stx/lb",
    "/var/lib/nv-stx/services/lb",
    "/var/lib/nv-stx/keys/lb",
    "/var/lib/nv-stx/producers/nvstx-lb",
    "/run/nv-stx/supervisor/lb",
    "/run/nv-stx/lbworkers",
];

/// The shipped storage fragment, byte for byte.
const STORAGE_TMPFILES: &[u8] =
    include_bytes!("../../../../../packaging/storage/tmpfiles.d/nv-stx-storage.conf");
/// The shipped lb fragment, byte for byte.
const LB_TMPFILES: &[u8] = include_bytes!("../../../../../packaging/lb/tmpfiles.d/nv-stx-lb.conf");

/// The shipped `packaging/<role>/tmpfiles.d/` fragment of `c` and the directories it declares.
fn shipped_tmpfiles(c: &RoleCase) -> (Vec<u8>, &'static [&'static str]) {
    if c.account == "nvstx-storage" {
        (STORAGE_TMPFILES.to_vec(), &STORAGE_DIRS)
    } else {
        (LB_TMPFILES.to_vec(), &LB_DIRS)
    }
}

/// The staged copy of `rel` in `d`'s staged tree.
fn staged(b: &Bed, d: &ArtifactDigest, rel: &str) -> PathBuf {
    b.state.join(format!("packages/staged/{d}/{rel}"))
}

/// Stages a release of `(kind, class)` with `c`'s entrypoint and unit file, listing `units` in `units[]`, carrying the
/// sysusers fragment `sysusers` (0444) and the tmpfiles fragment `tmpfiles` (with its mode) when given.
fn stage_release(
    b: &Bed,
    (kind, class): (&str, &str),
    c: &RoleCase,
    units: &[&str],
    sysusers: Option<&[u8]>,
    tmpfiles: Option<(&[u8], &'static str)>,
) -> ArtifactDigest {
    let mut fs = files(c.ep);
    let text = format!("[Unit]\nDescription={}\n", c.ep).into_bytes();
    fs.push((c.unit_path, text.clone(), "0444"));
    if let Some(f) = sysusers {
        fs.push((ROLE_FRAGMENT, f.to_vec(), "0444"));
    }
    if let Some((f, fmode)) = tmpfiles {
        fs.push((TMPFILES, f.to_vec(), fmode));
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

/// `c`'s data-service release carrying its shipped sysusers fragment and `tmpfiles` (0444).
fn stage_full(b: &Bed, c: &RoleCase, tmpfiles: &[u8]) -> ArtifactDigest {
    stage_release(
        b,
        DATA,
        c,
        &[c.unit],
        Some(&shipped_role(c)),
        Some((tmpfiles, "0444")),
    )
}

/// The `systemd-sysusers` stand-in of the parent module plus the `systemd-tmpfiles` stand-in; records every call and
/// what `systemd-tmpfiles` applied. `fail_tmpfiles` makes `systemd-tmpfiles` exit 1 having applied nothing.
struct Both {
    users: Sysusers,
    root: PathBuf,
    calls: Vec<Call>,
    applied: Vec<String>,
    fail_tmpfiles: bool,
}

impl Both {
    fn new(b: &Bed) -> Self {
        Self {
            users: fresh_node(b),
            root: b.dir.clone(),
            calls: Vec::new(),
            applied: Vec::new(),
            fail_tmpfiles: false,
        }
    }
}

impl Systemctl for Both {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        match call {
            Call::RoleTmpfiles(_) if self.fail_tmpfiles => Ok(ChildStatus::Exited(1)),
            Call::RoleTmpfiles(_) => {
                let applied = crate::tests::tmpfiles_stand_in(&self.root, &call.argv());
                self.applied.extend(applied);
                Ok(ChildStatus::Exited(0))
            }
            _ => self.users.run(call),
        }
    }
}

/// Whether `path` (absolute) exists beneath the bed's root.
fn exists(b: &Bed, path: &str) -> bool {
    b.dir.join(path.trim_start_matches('/')).exists()
}

/// ALLOW: on a fresh node (no role account, no role directory) InstallRelease of the storage, then the lb, release
/// carrying both shipped fragments runs `systemd-sysusers` then `systemd-tmpfiles --create` on the installed files by
/// their release paths, so exactly the fragment's directories now exist (none did before) and the role is eligible.
/// The tmpfiles argv is exactly `[/usr/bin/systemd-tmpfiles, --create, /var/lib/nv-stx/releases/<hex>/<TMPFILES>]`:
/// never `--remove`, `--clean` or `--boot`, never a `tmpfiles.d` directory the boot service reads, and nothing is
/// written to one. The installed fragment is the shipped bytes, 0444. A second InstallRelease of the same release
/// re-applies both and creates nothing new.
#[test]
fn ex_d0_08_pr2_a_fresh_nodes_role_install_creates_exactly_the_fragments_directories() {
    for c in [&STORAGE_ROLE, &LB_ROLE] {
        let b = bed();
        let mut s = Both::new(&b);
        let (frag, dirs) = shipped_tmpfiles(c);
        for d in dirs {
            assert!(!exists(&b, d), "{d} exists before the install");
        }
        let d = stage_full(&b, c, &frag);
        executed(&b, &op(1), run_sys(&b, &op(1), &install(&d), &mut s));
        assert_eq!(
            s.calls,
            [Call::RoleSysusers(d), Call::RoleTmpfiles(d)],
            "{}",
            c.account
        );
        let argv = Call::RoleTmpfiles(d).argv();
        assert_eq!(
            argv,
            [
                "/usr/bin/systemd-tmpfiles".to_owned(),
                "--create".to_owned(),
                format!("/var/lib/nv-stx/releases/{}/{TMPFILES}", hex(&d.0))
            ]
        );
        for dir in ["/etc/tmpfiles.d", "/usr/lib/tmpfiles.d", "/run/tmpfiles.d"] {
            assert!(!argv[2].starts_with(dir), "{}", argv[2]);
            assert!(!exists(&b, dir), "{dir}");
        }
        assert_eq!(s.applied, dirs, "{}", c.account);
        for d in dirs {
            assert!(exists(&b, d), "{d} was not created");
        }
        let installed = release(&b, &d).join(TMPFILES);
        assert_eq!(std::fs::read(&installed).unwrap(), frag);
        assert_eq!(perm(&installed), 0o444);
        assert_eq!(eligible(&b, c), Ok(()));
        // idempotent: the same release again re-applies the same files
        executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
        assert_eq!(
            s.calls,
            [
                Call::RoleSysusers(d),
                Call::RoleTmpfiles(d),
                Call::RoleSysusers(d),
                Call::RoleTmpfiles(d)
            ]
        );
    }
}

/// `shipped` with the line whose path field is `path` replaced by `line` (or dropped when `line` is empty).
fn rewrite(shipped: &str, path: &str, line: &str) -> String {
    let mut hit = false;
    let mut out = String::new();
    for l in shipped.lines() {
        if !l.starts_with('#') && l.split_whitespace().nth(1) == Some(path) {
            hit = true;
            if line.is_empty() {
                continue;
            }
            out.push_str(line);
        } else {
            out.push_str(l);
        }
        out.push('\n');
    }
    assert!(hit, "no line names {path}");
    out
}

/// DENY (nv-stx3's rulings (b), Q1-Q3, the exact-match ruling and their test lists): a storage release whose tmpfiles
/// fragment has an `/etc` path, `..`, a world-writable mode, a foreign user, a group off the row, an
/// `L`/`C`/`r`/`R`/`x` line, the `/srv` line not equal, `D` under `/var/lib`, a setuid mode, an age set, a `!` or `+`
/// modifier or an `f` with content; the lb role's path; a sibling-prefix path; a row path with its mode, user or group
/// changed; an extra line; a path no role owns or a bare root; or one row line missing, is refused
/// `DEP_HELPER_REFUSED` naming the rule, and nothing is applied: neither `systemd-sysusers` nor `systemd-tmpfiles`
/// runs, no directory is created and the account files are unchanged. PRESERVE: the shipped fragment on the same bed
/// applies both.
#[test]
fn ex_d0_08_pr2_deny_a_bad_tmpfiles_line_applies_nothing() {
    let (shipped, dirs) = shipped_tmpfiles(&STORAGE_ROLE);
    let shipped = String::from_utf8(shipped).unwrap();
    let a = "nvstx-storage nvstx-storage -";
    let run_storage = "/run/nv-stx/storage";
    let cases: Vec<(String, &str)> = vec![
        (format!("d /etc/nv-stx/storage 0700 {a}\n"), "not_on_row"),
        (format!("d /etc/sudoers.d 0700 {a}\n"), "not_on_row"),
        (
            format!("d /var/lib/nv-stx/../../etc 0700 {a}\n"),
            "path_not_normalised",
        ),
        (
            format!("d /run/nv-stx/storage 0777 {a}\n"),
            "mode_world_writable",
        ),
        (
            format!("d /run/nv-stx/storage 0752 {a}\n"),
            "mode_world_writable",
        ),
        (
            "d /var/lib/nv-stx/storage 0700 nvstx-lb nvstx-storage -\n".into(),
            "not_on_row",
        ),
        (
            "d /var/lib/nv-stx/storage 0700 root root -\n".into(),
            "not_on_row",
        ),
        (
            "d /var/lib/nv-stx/storage 0750 nvstx-storage nvstx-admin -\n".into(),
            "not_on_row",
        ),
        (
            "d /var/lib/nv-stx/storage 0750 nvstx-storage wheel -\n".into(),
            "not_on_row",
        ),
        // the exact-match ruling's list, each on the otherwise shipped fragment
        (
            format!("{shipped}d /var/lib/nv-stx/lb 0700 nvstx-lb nvstx-lb -\n"),
            "not_on_row",
        ),
        (
            rewrite(
                &shipped,
                run_storage,
                "d /run/nv-stx/storage-x 2750 nvstx-storage nvstx-lb -",
            ),
            "not_on_row",
        ),
        (
            rewrite(
                &shipped,
                run_storage,
                "d /run/nv-stx/storage 0750 nvstx-storage nvstx-lb -",
            ),
            "not_on_row",
        ),
        (
            rewrite(
                &shipped,
                run_storage,
                "d /run/nv-stx/storage 2750 nvstx-lb nvstx-lb -",
            ),
            "not_on_row",
        ),
        (
            rewrite(&shipped, run_storage, &format!("d {run_storage} 2750 {a}")),
            "not_on_row",
        ),
        (
            format!("{shipped}d /run/nv-stx/storage/sub 0700 {a}\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}d /var/lib/nv-stx/kms 0700 {a}\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}d /var/lib/nv-stx/agent 0700 {a}\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}d /run/nv-stx/helper 0700 {a}\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}d /run/nv-stx 0755 root root -\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}d /var/lib/nv-stx 0755 root root -\n"),
            "not_on_row",
        ),
        (rewrite(&shipped, run_storage, ""), "row_line_missing"),
        (
            rewrite(&shipped, "/srv/nv-stx/pools", ""),
            "row_line_missing",
        ),
        (
            "L /var/lib/nv-stx/storage/l - - - - /etc/shadow\n".into(),
            "line_type",
        ),
        (
            "C /var/lib/nv-stx/storage/c - - - - /etc/shadow\n".into(),
            "line_type",
        ),
        ("r /var/lib/nv-stx/storage/r - - - -\n".into(), "line_type"),
        ("R /var/lib/nv-stx/storage - - - -\n".into(), "line_type"),
        ("x /var/lib/nv-stx/storage - - - -\n".into(), "line_type"),
        (
            "d /srv/nv-stx/pools 0775 root root -\n".into(),
            "not_on_row",
        ),
        (
            "d /srv/nv-stx/poolz 0755 root root -\n".into(),
            "not_on_row",
        ),
        (
            format!("D /var/lib/nv-stx/storage 0700 {a}\n"),
            "volatile_outside_run",
        ),
        (
            format!("d /run/nv-stx/storage 4750 {a}\n"),
            "mode_setuid_or_sticky",
        ),
        (
            "d /run/nv-stx/storage 0750 nvstx-storage nvstx-storage 10d\n".into(),
            "age",
        ),
        (
            format!("d! /run/nv-stx/storage 0750 {a}\n"),
            "line_modifier",
        ),
        (
            format!("d+ /run/nv-stx/storage 0750 {a}\n"),
            "line_modifier",
        ),
        (
            format!("f /var/lib/nv-stx/storage/x 0640 {a} content\n"),
            "argument",
        ),
        (
            format!("{shipped}d /etc/nv-stx/evil 0700 {a}\n"),
            "not_on_row",
        ),
        (
            format!("{shipped}L /run/nv-stx/storage/l - - - - /\n"),
            "line_type",
        ),
    ];
    let b = bed();
    let mut s = Both::new(&b);
    let (passwd, group) = (s.users.passwd.clone(), s.users.group.clone());
    for (n, (text, rule)) in (1u32..).zip(&cases) {
        let d = stage_full(&b, &STORAGE_ROLE, text.as_bytes());
        let r = run_sys(&b, &op(n), &install(&d), &mut s);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", rule);
        assert!(s.calls.is_empty(), "{text:?}: {:?} ran", s.calls);
        assert_eq!(
            (&s.users.passwd, &s.users.group),
            (&passwd, &group),
            "{text:?}"
        );
        for d in dirs {
            assert!(!exists(&b, d), "{text:?}: {d} was created");
        }
        for p in ["/etc/nv-stx", "/etc/sudoers.d", "/srv"] {
            assert!(!exists(&b, p), "{text:?}: {p} was created");
        }
    }
    // PRESERVE
    let d = stage_full(&b, &STORAGE_ROLE, shipped.as_bytes());
    executed(&b, &op(90), run_sys(&b, &op(90), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::RoleSysusers(d), Call::RoleTmpfiles(d)]);
    for d in dirs {
        assert!(exists(&b, d), "{d}");
    }
}

/// DENY: a `systemd-tmpfiles` run that fails refuses the InstallRelease (`DEP_HELPER_REFUSED`, the result recorded),
/// after the account step and with nothing after it. PRESERVE: the same release with a working `systemd-tmpfiles` on
/// the same bed applies.
#[test]
fn ex_d0_08_pr2_deny_a_failed_tmpfiles_run_refuses_the_install() {
    let (frag, _) = shipped_tmpfiles(&LB_ROLE);
    let b = bed();
    let mut s = Both::new(&b);
    s.fail_tmpfiles = true;
    let d = stage_full(&b, &LB_ROLE, &frag);
    let r = run_sys(&b, &op(1), &install(&d), &mut s);
    refused(&b, &op(1), r, "DEP_HELPER_REFUSED", "systemd-tmpfiles");
    assert_eq!(s.calls, [Call::RoleSysusers(d), Call::RoleTmpfiles(d)]);
    assert!(s.applied.is_empty());
    // PRESERVE
    s.fail_tmpfiles = false;
    executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
    assert_eq!(s.applied, LB_DIRS);
}

/// DENY (the exact-match ruling's point 3, InstallRelease): the fragment is taken only as the release's manifest lists
/// it. Listed but missing from the staged tree, present in the staged tree but unlisted (a data-service and a provider
/// release), and staged bytes that differ from the listed SHA-256 (same size, and another size) are each refused before
/// anything is written or run: no release tree, no `systemd-sysusers`, no `systemd-tmpfiles`, no directory. PRESERVE:
/// each staged tree restored to what its manifest lists, on the same bed, installs (and a listed fragment applies).
#[test]
fn ex_d0_08_pr2_deny_a_fragment_its_manifest_does_not_list_exactly_at_install() {
    let (frag, dirs) = shipped_tmpfiles(&STORAGE_ROLE);
    let mut changed = frag.clone();
    let at = changed.iter().position(|&c| c == b'0').unwrap();
    changed[at] = b'1';
    let longer = [&frag[..], b"d /run/nv-stx/x 0700 root root -\n"].concat();
    for case in [
        "missing",
        "unlisted",
        "unlisted-provider",
        "changed",
        "longer",
    ] {
        let b = bed();
        let mut s = Both::new(&b);
        let d = match case {
            "unlisted" => stage_release(
                &b,
                DATA,
                &STORAGE_ROLE,
                &[STORAGE_ROLE.unit],
                Some(&shipped_role(&STORAGE_ROLE)),
                None,
            ),
            "unlisted-provider" => stage_release(
                &b,
                ("provider", "product-service-provider"),
                &STORAGE_ROLE,
                &[],
                None,
                None,
            ),
            _ => stage_full(&b, &STORAGE_ROLE, &frag),
        };
        let (code, cause) = match case {
            "missing" => {
                std::fs::remove_file(staged(&b, &d, TMPFILES)).unwrap();
                ("DEP_HELPER_REFUSED", "missing")
            }
            "unlisted" | "unlisted-provider" => {
                write_staged(&b, &d, &frag);
                ("DEP_HELPER_REFUSED", "does not list it")
            }
            "changed" => {
                write_staged(&b, &d, &changed);
                ("DEP_ARTIFACT_DIGEST_MISMATCH", "verified manifest")
            }
            _ => {
                write_staged(&b, &d, &longer);
                ("DEP_ARTIFACT_DIGEST_MISMATCH", "size the manifest lists")
            }
        };
        let r = run_sys(&b, &op(1), &install(&d), &mut s);
        if let Err(e) = &r {
            assert!(e.detail.contains(TMPFILES), "{case}: {}", e.detail);
        }
        refused(&b, &op(1), r, code, cause);
        no_release(&b, &d);
        assert!(s.calls.is_empty(), "{case}: {:?} ran", s.calls);
        for dir in dirs {
            assert!(!exists(&b, dir), "{case}: {dir} was created");
        }
        // PRESERVE: the staged tree restored to what the manifest lists
        if case.starts_with("unlisted") {
            std::fs::remove_file(staged(&b, &d, TMPFILES)).unwrap();
        } else {
            write_staged(&b, &d, &frag);
        }
        executed(&b, &op(2), run_sys(&b, &op(2), &install(&d), &mut s));
        match case {
            "unlisted" => assert_eq!(s.calls, [Call::RoleSysusers(d)]),
            "unlisted-provider" => assert!(s.calls.is_empty(), "{:?}", s.calls),
            _ => {
                assert_eq!(s.calls, [Call::RoleSysusers(d), Call::RoleTmpfiles(d)]);
                assert_eq!(s.applied, dirs);
            }
        }
    }
}

/// Writes `bytes` as the staged [`TMPFILES`] of `d`, as the agent lays staged files out (0640, directories 0750).
fn write_staged(b: &Bed, d: &ArtifactDigest, bytes: &[u8]) {
    let p = staged(b, d, TMPFILES);
    let parent = p.parent().unwrap();
    std::fs::create_dir_all(parent).unwrap();
    mode(parent, 0o750);
    if p.exists() {
        mode(&p, 0o640);
    }
    std::fs::write(&p, bytes).unwrap();
    mode(&p, 0o640);
}

/// DENY, manifest half (checked before anything is written): the tmpfiles fragment in a kms-service or provider
/// release, listed 0555, or in a data-service release whose `units[]` names no role unit with a compiled row, or two,
/// is refused and writes no release; nothing runs. PRESERVE: a data-service release without the tmpfiles fragment
/// still installs and applies only its account (a release built before the fragment).
#[test]
fn ex_d0_08_pr2_deny_a_tmpfiles_fragment_outside_one_data_service_role_writes_nothing() {
    let b = bed();
    let mut s = Both::new(&b);
    let (frag, _) = shipped_tmpfiles(&STORAGE_ROLE);
    let ro = Some((&frag[..], "0444"));
    let cases: [(ArtifactDigest, &str); 5] = [
        (
            stage_release(
                &b,
                ("kms-service", "kms-service"),
                &STORAGE_ROLE,
                &["nv-stx-kms.service"],
                None,
                ro,
            ),
            "data-service release",
        ),
        (
            stage_release(
                &b,
                ("provider", "product-service-provider"),
                &STORAGE_ROLE,
                &[],
                None,
                ro,
            ),
            "data-service release",
        ),
        (
            stage_release(
                &b,
                DATA,
                &STORAGE_ROLE,
                &[STORAGE_ROLE.unit],
                None,
                Some((&frag, "0555")),
            ),
            "0444 file",
        ),
        (
            stage_release(&b, DATA, &STORAGE_ROLE, &[], None, ro),
            "not exactly one",
        ),
        (
            stage_release(
                &b,
                DATA,
                &STORAGE_ROLE,
                &[STORAGE_ROLE.unit, LB_ROLE.unit],
                None,
                ro,
            ),
            "not exactly one",
        ),
    ];
    for (n, (d, cause)) in (1u32..).zip(&cases) {
        let r = run_sys(&b, &op(n), &install(d), &mut s);
        let e = r.unwrap_err();
        assert!(e.detail.contains(cause), "{cause}: {}", e.detail);
        assert!(e.detail.contains(TMPFILES), "{cause}: {}", e.detail);
        no_release(&b, d);
        assert!(s.calls.is_empty(), "{cause}: {:?} ran", s.calls);
    }
    // PRESERVE
    let d = stage_release(
        &b,
        DATA,
        &STORAGE_ROLE,
        &[STORAGE_ROLE.unit],
        Some(&shipped_role(&STORAGE_ROLE)),
        None,
    );
    executed(&b, &op(9), run_sys(&b, &op(9), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::RoleSysusers(d)]);
    assert!(s.applied.is_empty());
}
