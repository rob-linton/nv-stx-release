//! EX-D0-08 PR 2 (nv-stx3's SEAM-19 ruling Q4 and the exact-match ruling, 22 November 2026): a storage or lb unit's
//! start or restart re-checks the active release's installed `share/tmpfiles.d/nv-stx-role.conf` against the entry of
//! that release's pinned manifest (`releases/<R>/manifest.json`, whose bytes hash to `R`) and with the InstallRelease
//! validator, and runs `systemd-tmpfiles --create <that file>` before `systemctl start`, so the role's `/run/nv-stx/`
//! directories exist again after a reboot. Listed but missing, present but unlisted, a digest mismatch, a manifest that
//! is not the release's, a fragment off the compiled row, or a failed run refuses the start with nothing applied; a
//! release whose manifest lists no fragment (and has none) starts as before.
//!
//! The beds are this module's storage and lb beds, with a pinned release `R` laid beside the hand-laid `D` as
//! InstallRelease lays one out (files root 0444/0555, directories 0755, the manifest bytes as `manifest.json` 0444) and
//! `roles/<role>/active` pointed at it; the `systemd-tmpfiles` stand-in `crate::tests::tmpfiles_stand_in` creates the
//! listed paths beneath the bed's root. The oracles are spelled out here: the argv, the fragment's path and each role's
//! `/run` directories (transcribed from `packaging/<role>/tmpfiles.d/`, compiled in byte for byte).

use super::*;
use crate::install::tests::{files, manifest};
use nv_stx_package::digest::hex;
use nv_stx_package::json::jcs;
use nv_stx_package::{artifact_digest, sha256};

/// The fragment's path in a release, spelled out.
const FRAGMENT: &str = "share/tmpfiles.d/nv-stx-role.conf";

/// The shipped storage fragment, byte for byte.
const STORAGE_FRAGMENT: &[u8] =
    include_bytes!("../../../../../packaging/storage/tmpfiles.d/nv-stx-storage.conf");
/// The shipped lb fragment, byte for byte.
const LB_FRAGMENT: &[u8] = include_bytes!("../../../../../packaging/lb/tmpfiles.d/nv-stx-lb.conf");

/// A role case: the bed, the unit, its entrypoint and `roles/` directory, its `RoleActivation` codec, its token file,
/// the shipped fragment and the `/run` directories that fragment declares.
struct Case {
    bed: fn() -> Bed,
    unit: fn() -> &'static RoleUnit,
    unit_name: &'static str,
    ep: &'static str,
    role_dir: &'static str,
    activation: fn(&str, u64, ActivationState) -> Vec<u8>,
    env_file: &'static str,
    fragment: &'static [u8],
    run_dirs: &'static [&'static str],
}

const STORAGE_CASE: Case = Case {
    bed: storage_bed,
    unit: storage,
    unit_name: STORAGE,
    ep: "nv-stx-storage",
    role_dir: "storage",
    activation: s_activation,
    env_file: S_ENV_FILE,
    fragment: STORAGE_FRAGMENT,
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
    unit_name: LB,
    ep: "nv-stx-lb",
    role_dir: "lb",
    activation: l_activation,
    env_file: L_ENV_FILE,
    fragment: LB_FRAGMENT,
    run_dirs: &["run/nv-stx/supervisor/lb", "run/nv-stx/lbworkers"],
};

/// A pinned release laid out on a bed.
struct Pinned {
    /// `sha256:<hex>`, as a request and a `RoleActivation` record name it.
    release: String,
    digest: ArtifactDigest,
    /// `releases/<hex>` beneath the bed's root.
    dir: PathBuf,
    /// The manifest bytes (`manifest.json`).
    manifest: Vec<u8>,
}

/// Writes `bytes` at `rel` below `dir` with `m`, its parent directories created.
fn write_at(dir: &Path, rel: &str, bytes: &[u8], m: u32) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    if p.exists() {
        mode(&p, 0o644);
    }
    std::fs::write(&p, bytes).unwrap();
    mode(&p, m);
}

fn dirs_0755(p: &Path) {
    mode(p, 0o755);
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            dirs_0755(&e.path());
        }
    }
}

/// Lays out a data-service release of `c`'s role on `b` as InstallRelease installs one, its manifest listing `listed`
/// as the fragment (0444, with its size and SHA-256) when given, and its tree carrying `on_disk` at the fragment's path
/// when given; then points `roles/<role>/active` at it.
fn pinned(b: &Bed, c: &Case, listed: Option<&[u8]>, on_disk: Option<&[u8]>) -> Pinned {
    let mut fs = files(c.ep);
    let unit_text = format!("[Unit]\nDescription={}\n", c.ep).into_bytes();
    let unit_path: &'static str = if c.role_dir == "storage" {
        "units/nv-stx-storage.service"
    } else {
        "units/nv-stx-lb.service"
    };
    fs.push((unit_path, unit_text.clone(), "0444"));
    if let Some(f) = listed {
        fs.push((FRAGMENT, f.to_vec(), "0444"));
    }
    let mut v: serde_json::Value =
        serde_json::from_slice(&manifest("data-service", "data-service", c.ep, &fs)).unwrap();
    v["units"] = serde_json::json!([
        {"unit": c.unit_name, "path": unit_path, "sha256": hex(&sha256(&unit_text))}
    ]);
    let m = jcs(&v).unwrap();
    let digest = artifact_digest(&m);
    let leaf = hex(&digest.0);
    let dir = b.dir.join(format!("var/lib/nv-stx/releases/{leaf}"));
    for (p, bytes, fmode) in &fs {
        if *p != FRAGMENT {
            write_at(&dir, p, bytes, if *fmode == "0555" { 0o555 } else { 0o444 });
        }
    }
    if let Some(f) = on_disk {
        write_at(&dir, FRAGMENT, f, 0o444);
    }
    write_at(&dir, "manifest.json", &m, 0o444);
    dirs_0755(&dir);
    let link = b
        .dir
        .join(format!("var/lib/nv-stx/roles/{}/active", c.role_dir));
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(format!("../../releases/{leaf}"), &link).unwrap();
    Pinned {
        release: format!("sha256:{leaf}"),
        digest,
        dir,
        manifest: m,
    }
}

/// `c`'s start (or restart) request of release `p` with a fresh token.
fn put_launch(b: &Bed, c: &Case, p: &Pinned, id: &str, op: &str) {
    let tok = InstanceToken::generate().unwrap().env_value();
    put(
        b,
        &request(id, c.unit_name, op, &p.release, EPOCH, Some(&tok)),
    );
}

/// The journal the agent leaves for `p`: the role's `active` record of `p` at [`ACTIVE_SEQ`].
fn active(c: &Case, p: &Pinned) -> Journal {
    Journal(vec![(
        ACTIVE_SEQ,
        (c.activation)(&p.release, 1, ActivationState::Active),
    )])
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

/// The installed fragment's argv for release `p`, spelled out.
fn argv(p: &Pinned) -> Vec<String> {
    vec![
        "/usr/bin/systemd-tmpfiles".to_owned(),
        "--create".to_owned(),
        format!("/var/lib/nv-stx/releases/{}/{FRAGMENT}", hex(&p.digest.0)),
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
/// exactly [`argv`] of `p`.
fn tmpfiles_argvs_are_create_only(t: &Tmp, p: &Pinned) {
    for c in &t.calls {
        let a = c.argv();
        assert!(
            !a.iter()
                .any(|w| ["--remove", "--clean", "--boot"].contains(&w.as_str())),
            "{a:?}"
        );
        if matches!(c, Call::RoleTmpfiles(_)) {
            assert_eq!(a, argv(p));
        }
    }
}

/// A start of `c` over `p` was refused naming `cause`: `DEP_HELPER_REFUSED`, no call at all, a `refused` result, no
/// token and none of the role's `/run` directories (nor `/srv`).
fn start_refused(b: &Bed, c: &Case, p: &Pinned, id: &str, cause: &str) {
    put_launch(b, c, p, id, "start");
    let mut t = Tmp::new(b, c);
    let e = drain_queue(&b.host, &mut t, &mut active(c, p)).unwrap_err();
    assert_eq!(e.code, "DEP_HELPER_REFUSED", "{cause}: {}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(t.calls.is_empty(), "{cause}: {:?} ran", t.calls);
    assert_eq!(result(b, id)["outcome"], "refused");
    assert!(!b.dir.join(c.env_file).exists(), "{cause}: a token remains");
    for d in c.run_dirs {
        assert!(!b.dir.join(d).exists(), "{cause}: {d} was created");
    }
    assert!(!b.dir.join("srv").exists(), "{cause}");
}

/// A start of `c` over `p` executed with exactly `calls` before the launch.
fn start_executed(b: &Bed, c: &Case, p: &Pinned, id: &str, before: &[Call]) {
    put_launch(b, c, p, id, "start");
    let mut t = Tmp::new(b, c);
    let out = drain_queue(&b.host, &mut t, &mut active(c, p));
    assert_eq!(out.unwrap(), Done::Executed, "{id}");
    let mut want = before.to_vec();
    want.extend([Call::DaemonReload, Call::StartRole((c.unit)())]);
    assert_eq!(t.calls, want, "{id}");
    tmpfiles_argvs_are_create_only(&t, p);
}

/// ALLOW (ruling Q4): a start (and a restart) of storage and of lb whose active release's manifest lists the shipped
/// fragment runs `systemd-tmpfiles --create` on that release's installed fragment, then the token launch:
/// `[tmpfiles, daemon-reload, start|restart]`, every `/run` directory in place when systemctl starts the unit. After a
/// simulated reboot (the role's `/run` directories and the token gone) the next start re-creates them before
/// `systemctl start` the same way.
#[test]
fn ex_d0_08_pr2_role_start_recreates_its_run_directories_after_a_simulated_reboot() {
    for c in [&STORAGE_CASE, &LB_CASE] {
        for (op, launch_call) in [
            ("start", Call::StartRole((c.unit)())),
            ("restart", Call::RestartRole((c.unit)())),
        ] {
            let b = (c.bed)();
            let p = pinned(&b, c, Some(c.fragment), Some(c.fragment));
            let all = vec![true; c.run_dirs.len()];
            for (id, boot) in [(OP1, "first boot"), (OP2, "after a reboot")] {
                put_launch(&b, c, &p, id, op);
                let mut t = Tmp::new(&b, c);
                let out = drain_queue(&b.host, &mut t, &mut active(c, &p));
                assert_eq!(out.unwrap(), Done::Executed, "{op} {boot}");
                assert_eq!(
                    t.calls,
                    [
                        Call::RoleTmpfiles(p.digest),
                        Call::DaemonReload,
                        launch_call
                    ],
                    "{op} {boot}"
                );
                tmpfiles_argvs_are_create_only(&t, &p);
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

/// DENY (the exact-match ruling's point 3, at the start; storage and lb): the fragment listed in the active release's
/// manifest but missing; present but not listed; present with bytes other than the listed SHA-256; a `manifest.json`
/// that does not hash to the active release; and a hand-laid tree with no `manifest.json` that carries the fragment.
/// Each refuses the start with `DEP_HELPER_REFUSED` and nothing applied (no `systemd-tmpfiles`, no daemon-reload, no
/// start, no token, no directory). PRESERVE: the same bed with the tree restored to what its manifest lists starts.
#[test]
fn ex_d0_08_pr2_deny_a_fragment_the_active_manifest_does_not_list_exactly_at_start() {
    for c in [&STORAGE_CASE, &LB_CASE] {
        let shipped = c.fragment;
        let tampered = [shipped, b"d /run/nv-stx/evil 0700 root root -\n"].concat();
        for case in ["missing", "unlisted", "digest", "manifest", "hand-laid"] {
            let b = (c.bed)();
            let p = match case {
                "missing" => pinned(&b, c, Some(shipped), None),
                "unlisted" => pinned(&b, c, None, Some(shipped)),
                "digest" => pinned(&b, c, Some(shipped), Some(&tampered)),
                "manifest" => {
                    let p = pinned(&b, c, Some(shipped), Some(shipped));
                    let mut other = p.manifest.clone();
                    other.push(b'\n');
                    write_at(&p.dir, "manifest.json", &other, 0o444);
                    p
                }
                _ => {
                    // the bed's hand-laid release D: no manifest.json, and the fragment written into it
                    let d = b.dir.join(format!("var/lib/nv-stx/releases/{D}"));
                    write_at(&d, FRAGMENT, shipped, 0o444);
                    dirs_0755(&d.join("share"));
                    Pinned {
                        release: release(),
                        digest: release().parse().unwrap(),
                        dir: d,
                        manifest: Vec::new(),
                    }
                }
            };
            let cause = match case {
                "missing" => "listed in the release's manifest but missing",
                "unlisted" | "hand-laid" => "the release's manifest does not list it",
                "digest" => "size and SHA-256 its manifest lists",
                _ => "not the active release's pinned manifest",
            };
            start_refused(&b, c, &p, OP1, cause);
            // PRESERVE: restored, same bed
            let f = p.dir.join(FRAGMENT);
            let before: Vec<Call> = match case {
                "unlisted" | "hand-laid" => {
                    std::fs::remove_file(&f).unwrap();
                    Vec::new()
                }
                "manifest" => {
                    write_at(&p.dir, "manifest.json", &p.manifest, 0o444);
                    vec![Call::RoleTmpfiles(p.digest)]
                }
                _ => {
                    write_at(&p.dir, FRAGMENT, shipped, 0o444);
                    dirs_0755(&p.dir.join("share"));
                    vec![Call::RoleTmpfiles(p.digest)]
                }
            };
            start_executed(&b, c, &p, OP2, &before);
        }
    }
}

/// DENY (ruling Q4 (i)-(iii) and the exact-match ruling): an active release whose manifest lists, with matching bytes,
/// a fragment that is not exactly its row (a bad line appended to the shipped good ones, a row line rewritten or
/// dropped, the `/srv` line changed, a `D` under `/var/lib`, the other role's path, a sibling-prefix path) refuses the
/// start, naming the rule, with nothing applied. PRESERVE: the shipped fragment's release on the same bed starts.
#[test]
fn ex_d0_08_pr2_deny_an_active_fragment_off_its_row_refuses_the_start() {
    let shipped_s = String::from_utf8(STORAGE_FRAGMENT.to_vec()).unwrap();
    let a = "nvstx-storage nvstx-storage -";
    let tampered: Vec<(String, &str)> = vec![
        (
            format!("{shipped_s}d /etc/nv-stx/evil 0700 {a}\n"),
            "not_on_row",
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
                "/run/nv-stx/workers",
                &format!("d /run/nv-stx/workers 0700 {a}"),
            ),
            "not_on_row",
        ),
        (
            rewrite(
                &shipped_s,
                "/srv/nv-stx/pools",
                "d /srv/nv-stx/pools 0775 root root -",
            ),
            "not_on_row",
        ),
        (
            rewrite(&shipped_s, "/run/nv-stx/storage", "# dropped"),
            "row_line_missing",
        ),
        (
            format!("D /var/lib/nv-stx/storage 0700 {a}\n"),
            "volatile_outside_run",
        ),
        (
            format!("{shipped_s}d /var/lib/nv-stx/lb 0700 nvstx-lb nvstx-lb -\n"),
            "not_on_row",
        ),
        (
            rewrite(
                &shipped_s,
                "/run/nv-stx/storage",
                "d /run/nv-stx/storage-x 2750 nvstx-storage nvstx-lb -",
            ),
            "not_on_row",
        ),
        (
            format!("{shipped_s}d /var/lib/nv-stx/storage2 0700 root root -\n"),
            "not_on_row",
        ),
    ];
    let c = &STORAGE_CASE;
    for (n, (text, rule)) in tampered.iter().enumerate() {
        assert_ne!(text, &shipped_s, "the case {n} changed nothing");
        let b = (c.bed)();
        let p = pinned(&b, c, Some(text.as_bytes()), Some(text.as_bytes()));
        start_refused(&b, c, &p, OP1, rule);
        // PRESERVE: the shipped fragment's release, same bed
        let good = pinned(&b, c, Some(STORAGE_FRAGMENT), Some(STORAGE_FRAGMENT));
        start_executed(&b, c, &good, OP2, &[Call::RoleTmpfiles(good.digest)]);
    }
}

/// DENY: an installed fragment others can write, and a symlink to a good fragment in its place, are refused alike,
/// with nothing applied.
#[test]
fn ex_d0_08_pr2_deny_an_untrusted_active_fragment_file() {
    let c = &STORAGE_CASE;
    for case in ["writable", "symlink"] {
        let b = (c.bed)();
        let p = pinned(&b, c, Some(c.fragment), Some(c.fragment));
        let f = p.dir.join(FRAGMENT);
        if case == "writable" {
            mode(&f, 0o666);
        } else {
            let good = b.dir.join("good.conf");
            std::fs::rename(&f, &good).unwrap();
            std::os::unix::fs::symlink(&good, &f).unwrap();
        }
        put_launch(&b, c, &p, OP1, "start");
        let mut t = Tmp::new(&b, c);
        let e = drain_queue(&b.host, &mut t, &mut active(c, &p)).unwrap_err();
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
        let p = pinned(&b, c, Some(c.fragment), Some(c.fragment));
        put_launch(&b, c, &p, OP1, "start");
        let mut t = Tmp::new(&b, c);
        t.fail_tmpfiles = true;
        let e = drain_queue(&b.host, &mut t, &mut active(c, &p)).unwrap_err();
        assert_eq!(e.code, "DEP_HELPER_REFUSED");
        assert!(e.detail.contains("systemd-tmpfiles"), "{}", e.detail);
        assert_eq!(t.calls, [Call::RoleTmpfiles(p.digest)]);
        assert!(t.at_start.is_empty());
        assert!(!b.dir.join(c.env_file).exists(), "the token file exists");
        assert_eq!(result(&b, OP1)["outcome"], "refused");
        // PRESERVE
        put_launch(&b, c, &p, OP2, "start");
        let mut t = Tmp::new(&b, c);
        let out = drain_queue(&b.host, &mut t, &mut active(c, &p));
        assert_eq!(out.unwrap(), Done::Executed);
        assert_eq!(t.at_start, [(vec![true; c.run_dirs.len()], true)]);
    }
}

/// PRESERVE (a release built before the fragment): an active storage or lb release whose manifest lists no fragment
/// and that carries none, and the hand-laid storage release with no manifest and no fragment, start as before,
/// `[daemon-reload, start]`, with no `systemd-tmpfiles` run; kms, which has no `ROLE_TMPFILES` row, never runs one
/// even when its release carries a file at that path.
#[test]
fn ex_d0_08_pr2_a_release_without_the_fragment_or_a_role_without_a_row_runs_no_tmpfiles() {
    for c in [&STORAGE_CASE, &LB_CASE] {
        let b = (c.bed)();
        let p = pinned(&b, c, None, None);
        start_executed(&b, c, &p, OP1, &[]);
    }
    // the hand-laid storage release: no manifest.json, no fragment
    let b = storage_bed();
    let tok = InstanceToken::generate().unwrap().env_value();
    put(&b, &s_launch(OP1, "start", Some(&tok)));
    let mut t = Tmp::new(&b, &STORAGE_CASE);
    let out = drain_queue(&b.host, &mut t, &mut Journal(s_adopted()));
    assert_eq!(out.unwrap(), Done::Executed);
    assert_eq!(t.calls, [Call::DaemonReload, Call::StartRole(storage())]);
    // kms: a role without a row
    let b = bed();
    let d = b.dir.join(format!("var/lib/nv-stx/releases/{D}"));
    write_at(&d, FRAGMENT, STORAGE_FRAGMENT, 0o444);
    dirs_0755(&d.join("share"));
    put(&b, &launch(OP1, "start", Some(&tok)));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r).unwrap(), Done::Executed);
    assert_eq!(r.calls, [Call::DaemonReload, Call::StartRole(kms())]);
}
