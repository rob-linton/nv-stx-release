//! EX-D0-08 PR 2 (nv-stx3's SEAM-19 ruling Q4, 22 November 2026): a storage or lb unit's start or restart re-checks the
//! active release's installed `share/tmpfiles.d/nv-stx-role.conf` with the InstallRelease validator and runs
//! `systemd-tmpfiles --create <that file>` before `systemctl start`, so the role's `/run/nv-stx/` directories exist
//! again after a reboot; a fragment that fails the check, or a failed run, refuses the start with nothing applied.
//!
//! On this module's storage and lb beds (`roles/<role>/active -> ../../releases/<D>`), with the shipped fragments
//! written into release `D` (root 0444) and the `systemd-tmpfiles` stand-in `crate::tests::tmpfiles_stand_in`, which
//! creates the listed paths beneath the bed's root. The oracles are spelled out here: the argv, the fragment's path and
//! each role's `/run` directories (transcribed from `packaging/<role>/tmpfiles.d/`).

use super::*;

/// The fragment's path in release `D`, spelled out.
const FRAGMENT: &str = "share/tmpfiles.d/nv-stx-role.conf";

/// A role case: the bed, the unit, its launch request, its `active` record, its token file, the shipped fragment and the
/// `/run` directories that fragment declares.
struct Case {
    bed: fn() -> Bed,
    unit: fn() -> &'static RoleUnit,
    launch: fn(&str, &str, Option<&str>) -> serde_json::Value,
    active: fn() -> Vec<(u64, Vec<u8>)>,
    env_file: &'static str,
    packaging: &'static str,
    run_dirs: &'static [&'static str],
}

fn l_active() -> Vec<(u64, Vec<u8>)> {
    vec![(
        ACTIVE_SEQ,
        l_activation(&release(), 1, ActivationState::Active),
    )]
}

const STORAGE_CASE: Case = Case {
    bed: storage_bed,
    unit: storage,
    launch: s_launch,
    active: s_adopted,
    env_file: S_ENV_FILE,
    packaging: "storage/tmpfiles.d/nv-stx-storage.conf",
    run_dirs: &[
        "run/nv-stx/storage",
        "run/nv-stx/mdbroker",
        "run/nv-stx/supervisor/storage",
        "run/nv-stx/workers",
    ],
};

const LB_CASE: Case = Case {
    bed: lb_bed,
    unit: lb,
    launch: l_launch,
    active: l_active,
    env_file: L_ENV_FILE,
    packaging: "lb/tmpfiles.d/nv-stx-lb.conf",
    run_dirs: &["run/nv-stx/supervisor/lb", "run/nv-stx/lbworkers"],
};

fn shipped(c: &Case) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../packaging/{}", c.packaging));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Writes `bytes` as release `D`'s fragment, 0444, its directories 0755 (as InstallRelease lays them out).
fn write_fragment(b: &Bed, bytes: &[u8]) {
    let rel = b.dir.join(format!("var/lib/nv-stx/releases/{D}"));
    let f = rel.join(FRAGMENT);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    for d in ["share", "share/tmpfiles.d"] {
        mode(&rel.join(d), 0o755);
    }
    if f.exists() {
        mode(&f, 0o644);
    }
    std::fs::write(&f, bytes).unwrap();
    mode(&f, 0o444);
}

/// `text` with the line whose path field is `path` replaced by `line`; panics when no line has that path.
fn rewrite(text: &str, path: &str, line: &str) -> String {
    let mut hit = false;
    let mut out = String::new();
    for l in text.lines() {
        if l.split_whitespace().nth(1) == Some(path) && !l.starts_with('#') {
            out.push_str(line);
            hit = true;
        } else {
            out.push_str(l);
        }
        out.push('\n');
    }
    assert!(hit, "no line names {path}");
    out
}

/// The installed fragment's argv, spelled out.
fn argv() -> Vec<String> {
    vec![
        "/usr/bin/systemd-tmpfiles".to_owned(),
        "--create".to_owned(),
        format!("/var/lib/nv-stx/releases/{D}/{FRAGMENT}"),
    ]
}

/// Records each call; `systemd-tmpfiles` is the stand-in (exit 1 with nothing applied when `fail_tmpfiles`). At each
/// start or restart it records which of `run_dirs` exist and whether the token file is in place.
struct Tmp {
    root: PathBuf,
    calls: Vec<Call>,
    fail_tmpfiles: bool,
    run_dirs: &'static [&'static str],
    env_file: &'static str,
    at_start: Vec<(Vec<bool>, bool)>,
}

impl Tmp {
    fn new(b: &Bed, c: &Case) -> Self {
        Self {
            root: b.dir.clone(),
            calls: Vec::new(),
            fail_tmpfiles: false,
            run_dirs: c.run_dirs,
            env_file: c.env_file,
            at_start: Vec::new(),
        }
    }
}

impl Systemctl for Tmp {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        match call {
            Call::RoleTmpfiles(_) if self.fail_tmpfiles => return Ok(ChildStatus::Exited(1)),
            Call::RoleTmpfiles(_) => {
                crate::tests::tmpfiles_stand_in(&self.root, &call.argv());
            }
            Call::StartRole(_) | Call::RestartRole(_) => {
                let dirs = self
                    .run_dirs
                    .iter()
                    .map(|d| self.root.join(d).is_dir())
                    .collect();
                self.at_start
                    .push((dirs, self.root.join(self.env_file).exists()));
            }
            _ => {}
        }
        Ok(ChildStatus::Exited(0))
    }
}

/// Every argv the stand-in saw: none names `--remove`, `--clean` or `--boot`, and every `systemd-tmpfiles` one is
/// exactly [`argv`].
fn tmpfiles_argvs_are_create_only(t: &Tmp) {
    for c in &t.calls {
        let a = c.argv();
        assert!(
            !a.iter()
                .any(|w| ["--remove", "--clean", "--boot"].contains(&w.as_str())),
            "{a:?}"
        );
        if matches!(c, Call::RoleTmpfiles(_)) {
            assert_eq!(a, argv());
        }
    }
}

/// ALLOW (ruling Q4): a start (and a restart) of storage and of lb runs `systemd-tmpfiles --create` on the active
/// release's installed fragment, then the token launch: `[tmpfiles, daemon-reload, start|restart]`, every `/run`
/// directory in place when systemctl starts the unit. After a simulated reboot (the role's `/run` directories and the
/// token gone) the next start re-creates them before `systemctl start` the same way.
#[test]
fn ex_d0_08_pr2_role_start_recreates_its_run_directories_after_a_simulated_reboot() {
    for c in [&STORAGE_CASE, &LB_CASE] {
        for (op, launch_call) in [
            ("start", Call::StartRole((c.unit)())),
            ("restart", Call::RestartRole((c.unit)())),
        ] {
            let b = (c.bed)();
            write_fragment(&b, &shipped(c));
            let d: ArtifactDigest = release().parse().unwrap();
            let all = vec![true; c.run_dirs.len()];
            for (id, boot) in [(OP1, "first boot"), (OP2, "after a reboot")] {
                let tok = InstanceToken::generate().unwrap().env_value();
                put(&b, &(c.launch)(id, op, Some(&tok)));
                let mut t = Tmp::new(&b, c);
                let out = drain_queue(&b.host, &mut t, &mut Journal((c.active)()));
                assert_eq!(out.unwrap(), Done::Executed, "{op} {boot}");
                assert_eq!(
                    t.calls,
                    [Call::RoleTmpfiles(d), Call::DaemonReload, launch_call],
                    "{op} {boot}"
                );
                tmpfiles_argvs_are_create_only(&t);
                assert_eq!(t.at_start, [(all.clone(), true)], "{op} {boot}");
                assert_eq!(result(&b, id)["outcome"], "executed");
                // the reboot: /run is empty again (the role's directories and the launch token)
                for dir in c.run_dirs {
                    std::fs::remove_dir_all(b.dir.join(dir)).unwrap();
                }
                std::fs::remove_file(b.dir.join(c.env_file)).unwrap();
            }
        }
    }
}

/// DENY (ruling Q4 (i)-(iii)): a tampered active fragment (a bad line appended to the shipped good ones, a line
/// rewritten, the `/srv` line changed, a `D` under `/var/lib`), an installed file others can write, or a symlink in its
/// place, refuses the start with `DEP_HELPER_REFUSED` and nothing applied: no `systemd-tmpfiles`, no daemon-reload, no
/// start, no token, no directory created. PRESERVE: the shipped fragment restored on the same bed starts.
#[test]
fn ex_d0_08_pr2_deny_a_tampered_active_fragment_refuses_the_start_with_nothing_applied() {
    let shipped_s = String::from_utf8(shipped(&STORAGE_CASE)).unwrap();
    let a = "nvstx-storage nvstx-storage -";
    let tampered: Vec<(String, &str)> = vec![
        (
            format!("{shipped_s}d /etc/nv-stx/evil 0700 {a}\n"),
            "path_outside_roots",
        ),
        (
            format!("{shipped_s}L /run/nv-stx/storage/l - - - - /etc/shadow\n"),
            "line_type",
        ),
        (
            rewrite(
                &shipped_s,
                "/run/nv-stx/workers",
                &format!("d /run/nv-stx/workers 0777 {a}"),
            ),
            "mode_world_writable",
        ),
        (
            rewrite(
                &shipped_s,
                "/srv/nv-stx/pools",
                "d /srv/nv-stx/pools 0775 root root -",
            ),
            "path_outside_roots",
        ),
        (
            format!("D /var/lib/nv-stx/storage 0700 {a}\n"),
            "volatile_outside_run",
        ),
        (
            format!("{shipped_s}d /var/lib/nv-stx/storage2 0700 root root -\n"),
            "unknown_principal",
        ),
    ];
    for (n, (text, rule)) in (1u32..).zip(&tampered) {
        assert_ne!(text, &shipped_s, "the case {n} changed nothing");
        let b = storage_bed();
        write_fragment(&b, text.as_bytes());
        let tok = InstanceToken::generate().unwrap().env_value();
        put(&b, &s_launch(OP1, "start", Some(&tok)));
        let mut t = Tmp::new(&b, &STORAGE_CASE);
        let e = drain_queue(&b.host, &mut t, &mut Journal(s_adopted())).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{n}");
        assert!(
            e.detail.contains(rule),
            "{n}: {} does not name {rule}",
            e.detail
        );
        assert!(t.calls.is_empty(), "{n}: {:?} ran", t.calls);
        assert_eq!(result(&b, OP1)["outcome"], "refused");
        s_no_token_left(&b);
        for d in STORAGE_CASE.run_dirs {
            assert!(!b.dir.join(d).exists(), "{n}: {d} was created");
        }
        assert!(!b.dir.join("srv").exists(), "{n}");
        // PRESERVE: the shipped fragment, same bed, starts
        write_fragment(&b, shipped_s.as_bytes());
        put(&b, &s_launch(OP2, "start", Some(&tok)));
        let mut t = Tmp::new(&b, &STORAGE_CASE);
        let out = drain_queue(&b.host, &mut t, &mut Journal(s_adopted()));
        assert_eq!(out.unwrap(), Done::Executed, "{n}");
        assert_eq!(t.at_start.len(), 1, "{n}");
    }
    // an installed file others can write, and a symlink to a good fragment in its place, are refused alike
    for case in ["writable", "symlink"] {
        let b = storage_bed();
        write_fragment(&b, shipped_s.as_bytes());
        let f = b
            .dir
            .join(format!("var/lib/nv-stx/releases/{D}/{FRAGMENT}"));
        if case == "writable" {
            mode(&f, 0o666);
        } else {
            let good = b.dir.join("good.conf");
            std::fs::rename(&f, &good).unwrap();
            std::os::unix::fs::symlink(&good, &f).unwrap();
        }
        let tok = InstanceToken::generate().unwrap().env_value();
        put(&b, &s_launch(OP1, "start", Some(&tok)));
        let mut t = Tmp::new(&b, &STORAGE_CASE);
        let e = drain_queue(&b.host, &mut t, &mut Journal(s_adopted())).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED", "{case}");
        assert!(t.calls.is_empty(), "{case}: {:?} ran", t.calls);
        s_no_token_left(&b);
    }
}

/// DENY (ruling Q4 (iii)): a `systemd-tmpfiles` run that fails refuses the start (`DEP_HELPER_REFUSED`) before the
/// token is placed: the one call is the tmpfiles run, the unit is never started and no token remains. PRESERVE: the
/// same request id is a recorded refusal, and a new start with a working `systemd-tmpfiles` launches.
#[test]
fn ex_d0_08_pr2_deny_a_failed_tmpfiles_run_refuses_the_start() {
    for c in [&STORAGE_CASE, &LB_CASE] {
        let b = (c.bed)();
        write_fragment(&b, &shipped(c));
        let d: ArtifactDigest = release().parse().unwrap();
        let tok = InstanceToken::generate().unwrap().env_value();
        put(&b, &(c.launch)(OP1, "start", Some(&tok)));
        let mut t = Tmp::new(&b, c);
        t.fail_tmpfiles = true;
        let e = drain_queue(&b.host, &mut t, &mut Journal((c.active)())).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED");
        assert!(e.detail.contains("systemd-tmpfiles"), "{}", e.detail);
        assert_eq!(t.calls, [Call::RoleTmpfiles(d)]);
        assert!(t.at_start.is_empty());
        assert!(!b.dir.join(c.env_file).exists(), "the token file exists");
        assert_eq!(result(&b, OP1)["outcome"], "refused");
        // PRESERVE
        put(&b, &(c.launch)(OP2, "start", Some(&tok)));
        let mut t = Tmp::new(&b, c);
        let out = drain_queue(&b.host, &mut t, &mut Journal((c.active)()));
        assert_eq!(out.unwrap(), Done::Executed);
        assert_eq!(t.at_start, [(vec![true; c.run_dirs.len()], true)]);
    }
}

/// PRESERVE (a release built before the fragment): an active storage release that carries no fragment starts as before,
/// `[daemon-reload, start]`, with no `systemd-tmpfiles` run; kms, which has no `ROLE_TMPFILES` row, never runs one
/// even when its release carries a file at that path.
#[test]
fn ex_d0_08_pr2_a_release_without_the_fragment_or_a_role_without_a_row_runs_no_tmpfiles() {
    let b = storage_bed();
    let tok = InstanceToken::generate().unwrap().env_value();
    put(&b, &s_launch(OP1, "start", Some(&tok)));
    let mut t = Tmp::new(&b, &STORAGE_CASE);
    let out = drain_queue(&b.host, &mut t, &mut Journal(s_adopted()));
    assert_eq!(out.unwrap(), Done::Executed);
    assert_eq!(t.calls, [Call::DaemonReload, Call::StartRole(storage())]);
    // kms: a role without a row
    let b = bed();
    write_fragment(&b, &shipped(&STORAGE_CASE));
    put(&b, &launch(OP1, "start", Some(&tok)));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r).unwrap(), Done::Executed);
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartRole(kms())]);
}
