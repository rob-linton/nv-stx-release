//! `core recover --inspect|--restart` against a recording runner: every refusal (DENY) happens before ssh runs, and the allowed
//! case (ALLOW) runs exactly the read-only commands with the hardened ssh options.

use super::*;
use std::os::unix::fs::PermissionsExt;

fn card() -> String {
    format!("nd_{}", "a".repeat(26))
}
fn other_card() -> String {
    format!("nd_{}", "c".repeat(26))
}
fn ds() -> String {
    format!("ds_{}", "b".repeat(26))
}
fn pin() -> String {
    format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz")
}
fn wrong_fp() -> String {
    format!("SHA256:{}", "Zz9/+".repeat(8) + "qrs")
}
/// 2027-01-15, before the session's expiry.
const NOW_MS: u64 = 1_800_000_000_000;
const PINNED_KEY: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIPinnedKeyBase64";
const OTHER_KEY: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYOtherKey";

fn session() -> Value {
    json!({
        "session_id": ds(),
        "state": "active",
        "cards": [card()],
        "expires_at": "2099-01-01T00:00:00.000Z",
        "development_epochs": [{"node_id": card(), "development_epoch": "3"}],
        "ssh_recovery": {"card": card(), "host_key_sha256": pin(), "account": "ubuntu",
            "management_key_fingerprint": "nvfp1:abc", "actions": ["inspect"]}
    })
}

fn ran(code: i32, out: &str) -> Ran {
    Ran {
        code: Some(code),
        stdout: out.as_bytes().to_vec(),
        stderr: Vec::new(),
    }
}

/// A recording runner: nv-stxctl answers `session`, ssh-keyscan offers two keys, ssh-keygen fingerprints the pinned
/// key as `pinned_fp`, ssh answers `state` for the state file, `restart` for the restart, `active` for the
/// after-check and a line for the rest.
struct Fake {
    calls: Vec<(String, Vec<String>)>,
    session: Value,
    pinned_fp: String,
    state: Ran,
    restart: Ran,
    active: Ran,
    status: Ran,
    /// The known_hosts file's content at the first ssh call.
    known_hosts: Option<String>,
}

impl Fake {
    fn new(session: Value) -> Self {
        Fake {
            calls: Vec::new(),
            session,
            pinned_fp: pin(),
            state: ran(
                0,
                &json!({"node_id": card(), "mode": "development", "development_epoch": "3",
                "management_key_fingerprint": "nvfp1:abc"})
                .to_string(),
            ),
            restart: ran(0, ""),
            active: ran(0, "active\n"),
            status: ran(0, "output\n"),
            known_hosts: None,
        }
    }
    fn programs(&self) -> Vec<&str> {
        self.calls.iter().map(|(p, _)| p.as_str()).collect()
    }
    fn ssh_calls(&self) -> Vec<&Vec<String>> {
        self.calls
            .iter()
            .filter(|(p, _)| p == "ssh")
            .map(|(_, a)| a)
            .collect()
    }
    fn remote_commands(&self) -> Vec<&str> {
        self.ssh_calls()
            .iter()
            .map(|a| a.last().unwrap().as_str())
            .collect()
    }
}

impl Runner for Fake {
    fn run(
        &mut self,
        program: &str,
        args: &[String],
        stdin: Option<&[u8]>,
    ) -> std::io::Result<Ran> {
        self.calls.push((program.to_owned(), args.to_vec()));
        Ok(match program {
            "nv-stxctl" if args.iter().any(|a| a == "show") => ran(0, &self.session.to_string()),
            "nv-stxctl" => ran(0, &json!({"seq": 1, "action": "inspect"}).to_string()),
            "ssh-keyscan" => ran(
                0,
                &format!(
                    "# bf3:22 SSH-2.0-OpenSSH_8.9\nbf3 ssh-ed25519 {PINNED_KEY}\nbf3 ecdsa-sha2-nistp256 {OTHER_KEY}\n"
                ),
            ),
            "ssh-keygen" => {
                let line = String::from_utf8(stdin.unwrap().to_vec()).unwrap();
                let fp = if line.contains(PINNED_KEY) {
                    self.pinned_fp.clone()
                } else {
                    wrong_fp()
                };
                ran(0, &format!("256 {fp} bf3 (ED25519)\n"))
            }
            "ssh" => {
                if self.known_hosts.is_none() {
                    let kh = args
                        .iter()
                        .find_map(|a| a.strip_prefix("UserKnownHostsFile="))
                        .unwrap();
                    self.known_hosts = Some(std::fs::read_to_string(kh).unwrap());
                }
                match args.last().map(String::as_str) {
                    Some(CAT_STATE) => self.state.clone(),
                    Some(RESTART) => self.restart.clone(),
                    Some(IS_ACTIVE) => self.active.clone(),
                    Some(STATUS) => self.status.clone(),
                    _ => ran(0, "output\n"),
                }
            }
            other => panic!("unexpected program {other}"),
        })
    }
}

/// A key file in this test's own directory, with `mode`.
fn key_file(name: &str, mode: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nv-stx-plugin-recover-test-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let p = dir.join("id_ed25519");
    std::fs::write(&p, "not a real key\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn args(name: &str) -> RecoverArgs {
    RecoverArgs {
        action: OsAction::Inspect,
        session: ds(),
        card: card(),
        host: "bf3".to_owned(),
        port: 22,
        key_file: key_file(name, 0o600),
        profile: Some("pdk".to_owned()),
        nv_stxctl: None,
    }
}

fn cleanup(a: &RecoverArgs) {
    let _ = std::fs::remove_dir_all(a.key_file.parent().unwrap());
}

fn refused(name: &str, session: Value, edit: impl FnOnce(&mut RecoverArgs)) -> (Failure, Fake) {
    let mut a = args(name);
    edit(&mut a);
    let mut f = Fake::new(session);
    let e = run_recover(&a, &mut f, NOW_MS).unwrap_err();
    cleanup(&a);
    assert!(f.ssh_calls().is_empty(), "{name}: ssh ran: {:?}", f.calls);
    (e, f)
}

#[test]
fn deny_a_session_without_an_ssh_recovery_scope() {
    let mut s = session();
    s["ssh_recovery"] = Value::Null;
    let (e, f) = refused("no-scope", s, |_| {});
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert_eq!(f.programs(), ["nv-stxctl"]);
}

#[test]
fn deny_a_scope_that_does_not_allow_inspect() {
    let mut s = session();
    s["ssh_recovery"]["actions"] = json!(["restart"]);
    let (e, f) = refused("no-inspect", s, |_| {});
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert_eq!(f.programs(), ["nv-stxctl"]);
}

#[test]
fn deny_a_scope_without_the_registered_management_key() {
    for fp in [Value::Null, json!(""), json!("nvfp1:"), json!("SHA256:abc")] {
        let mut s = session();
        s["ssh_recovery"]["management_key_fingerprint"] = fp.clone();
        let (e, f) = refused("no-mk", s, |_| {});
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{fp}: {e}");
        assert_eq!(f.programs(), ["nv-stxctl"]);
    }
}

#[test]
fn deny_a_card_not_in_the_session_and_a_scope_naming_another_card() {
    let (e, f) = refused("card-outside", session(), |a| a.card = other_card());
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert_eq!(f.programs(), ["nv-stxctl"]);
    // the card is the session's, but the scope pins the other one: never another card
    let mut s = session();
    s["cards"] = json!([card(), other_card()]);
    let (e, _) = refused("scope-other", s, |a| a.card = other_card());
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert!(e.detail.contains("never reaches another card"), "{e}");
}

#[test]
fn deny_a_session_that_is_not_active_or_has_expired() {
    for state in ["created", "stopping", "stopped", "invalidated"] {
        let mut s = session();
        s["state"] = json!(state);
        let (e, f) = refused(&format!("state-{state}"), s, |_| {});
        assert_eq!(e.kind, ErrorKind::StateConflict, "{state}: {e}");
        assert_eq!(f.programs(), ["nv-stxctl"]);
    }
    let mut s = session();
    s["expires_at"] = json!("2020-01-01T00:00:00.000Z");
    let (e, _) = refused("expired", s, |_| {});
    assert_eq!(e.kind, ErrorKind::StateConflict, "{e}");
}

#[test]
fn deny_an_offered_host_key_that_does_not_match_the_pin() {
    let a = args("mismatch");
    let mut f = Fake::new(session());
    f.pinned_fp = wrong_fp();
    let e = run_recover(&a, &mut f, NOW_MS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert!(e.detail.contains("ssh not run"), "{e}");
    assert_eq!(
        f.programs(),
        ["nv-stxctl", "ssh-keyscan", "ssh-keygen", "ssh-keygen"]
    );
    assert!(f.ssh_calls().is_empty());
    cleanup(&a);
}

#[test]
fn deny_a_key_file_with_group_or_other_access_before_anything_runs() {
    for mode in [0o644, 0o640, 0o604] {
        let a = args(&format!("mode-{mode:o}"));
        std::fs::set_permissions(&a.key_file, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut f = Fake::new(session());
        let e = run_recover(&a, &mut f, NOW_MS).unwrap_err();
        assert_eq!(e.kind, ErrorKind::ValidationFailed, "{mode:o}: {e}");
        assert!(f.calls.is_empty(), "{:?}", f.calls);
        cleanup(&a);
    }
    // a symlink to a 0600 key is refused too
    let a = args("symlink");
    let link = a.key_file.with_file_name("link");
    std::os::unix::fs::symlink(&a.key_file, &link).unwrap();
    let b = RecoverArgs {
        key_file: link,
        ..a.clone()
    };
    let mut f = Fake::new(session());
    let e = run_recover(&b, &mut f, NOW_MS).unwrap_err();
    assert_eq!(e.kind, ErrorKind::ValidationFailed, "{e}");
    assert!(f.calls.is_empty());
    cleanup(&a);
}

#[test]
fn allow_a_matching_pin_runs_exactly_the_three_read_only_commands_with_the_hardened_options() {
    let a = args("allow");
    let (d, c) = (ds(), card());
    let (d, c) = (d.as_str(), c.as_str());
    let mut f = Fake::new(session());
    let out = run_recover(&a, &mut f, NOW_MS).unwrap();
    assert!(out.failure.is_none(), "{:?}", out.failure);
    let r = &out.report;
    assert_eq!(r["node_verified"], true, "{r}");
    assert_eq!(r["source"], "supervision-state");
    assert_eq!(r["node"]["node_id"], card().as_str());
    assert_eq!(r["node"]["mode"], "development");
    assert_eq!(r["node"]["management_key_fingerprint"], "nvfp1:abc");
    assert_eq!(r["target"]["host_key_sha256"], pin().as_str());
    assert_eq!(r["os_action"], json!({"recorded": true, "seq": 1}));
    assert_eq!(r["steps"].as_array().map(Vec::len), Some(3));
    assert_eq!(f.remote_commands(), [CAT_STATE, STATUS, JOURNAL]);
    // the session read, the scan, one fingerprint per offered key, three ssh calls, the os-action record
    assert_eq!(
        f.programs(),
        [
            "nv-stxctl",
            "ssh-keyscan",
            "ssh-keygen",
            "ssh-keygen",
            "ssh",
            "ssh",
            "ssh",
            "nv-stxctl"
        ]
    );
    assert_eq!(
        f.calls[0].1,
        [
            "--profile",
            "pdk",
            "console",
            "dev",
            "sessions",
            "show",
            d,
            "--output",
            "json"
        ]
    );
    assert_eq!(
        f.calls[7].1,
        [
            "--profile",
            "pdk",
            "console",
            "dev",
            "os-actions",
            "report",
            d,
            "--card",
            c,
            "--action",
            "inspect",
            "--unit",
            "nv-stx-agent.service",
            "--output",
            "json"
        ]
    );
    // only the pinned key reached known_hosts, and the scratch directory is gone afterwards
    assert_eq!(
        f.known_hosts.as_deref(),
        Some(format!("bf3 ssh-ed25519 {PINNED_KEY}\n").as_str())
    );
    let key = a.key_file.display().to_string();
    for argv in f.ssh_calls() {
        let kh = argv
            .iter()
            .find_map(|x| x.strip_prefix("UserKnownHostsFile="))
            .unwrap();
        assert!(!Path::new(kh).exists(), "{kh} left behind");
        for o in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "ControlMaster=no",
            "ControlPath=none",
            "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
        ] {
            let at = argv
                .iter()
                .position(|x| x == o)
                .unwrap_or_else(|| panic!("{o} missing: {argv:?}"));
            assert_eq!(argv[at - 1], "-o", "{argv:?}");
        }
        assert_eq!(&argv[..2], ["-F", "/dev/null"]);
        // the key path appears once, right after -i, and never anywhere else
        let at: Vec<usize> = argv
            .iter()
            .enumerate()
            .filter(|(_, x)| x.contains(&key))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "{argv:?}");
        assert_eq!(argv[at[0] - 1], "-i", "{argv:?}");
        let l = argv.iter().position(|x| x == "-l").unwrap();
        assert_eq!(argv[l + 1], "ubuntu");
        let dd = argv.iter().position(|x| x == "--").unwrap();
        assert_eq!(argv[dd + 1], "bf3");
        assert_eq!(argv.len(), dd + 3, "{argv:?}");
    }
    // no call anywhere disables host key checking
    for (_, argv) in &f.calls {
        assert!(
            !argv.iter().any(|x| x
                .replace(' ', "")
                .eq_ignore_ascii_case("StrictHostKeyChecking=no")
                || x.eq_ignore_ascii_case("StrictHostKeyChecking=accept-new")),
            "{argv:?}"
        );
    }
    cleanup(&a);
}

#[test]
fn an_absent_state_file_falls_back_to_the_unit_list_and_reports_the_static_profile() {
    let a = args("fallback");
    let mut f = Fake::new(session());
    f.state = Ran {
        code: Some(1),
        stdout: Vec::new(),
        stderr: b"cat: No such file or directory\n".to_vec(),
    };
    let out = run_recover(&a, &mut f, NOW_MS).unwrap();
    assert!(out.failure.is_none(), "{:?}", out.failure);
    assert_eq!(out.report["source"], "static-profile");
    assert_eq!(out.report["node_verified"], false);
    assert_eq!(
        f.remote_commands(),
        [CAT_STATE, LIST_UNITS, STATUS, JOURNAL]
    );
    cleanup(&a);
}

/// DENY (XO M1 ruling, #2548): a card whose own supervision state names another node, a mode other than
/// development, another management key or another development epoch than the session pins is never inspected.
#[test]
fn a_state_file_naming_another_node_mode_management_key_or_epoch_stops_before_the_inspection() {
    let good = json!({"node_id": card(), "mode": "development", "development_epoch": "3",
        "management_key_fingerprint": "nvfp1:abc"});
    let with = |k: &str, v: Value| {
        let mut s = good.clone();
        s[k] = v;
        s
    };
    for (what, state) in [
        ("another node", with("node_id", json!(other_card()))),
        (
            "production mode",
            with("mode", json!("production_ineligible")),
        ),
        ("no mode", with("mode", Value::Null)),
        (
            "another management key",
            with("management_key_fingerprint", json!("nvfp1:zzz")),
        ),
        (
            "no management key",
            with("management_key_fingerprint", Value::Null),
        ),
        ("another epoch", with("development_epoch", json!("4"))),
        (
            "another epoch as a number",
            with("development_epoch", json!(4)),
        ),
    ] {
        let a = args("state-mismatch");
        let mut f = Fake::new(session());
        f.state = ran(0, &state.to_string());
        let out = run_recover(&a, &mut f, NOW_MS).unwrap();
        cleanup(&a);
        assert_eq!(
            out.failure.as_ref().map(|x| x.kind),
            Some(ErrorKind::PermissionDenied),
            "{what}"
        );
        assert_eq!(out.report["node_verified"], false, "{what}");
        assert_eq!(f.remote_commands(), [CAT_STATE], "{what}");
        // nothing was inspected, so nothing is recorded against the session's card
        assert_eq!(f.programs().last(), Some(&"ssh"), "{what}");
        assert_eq!(out.report["os_action"]["recorded"], false, "{what}");
    }
}

/// ALLOW: an epoch written as a number matches the session's decimal pin, and a session with no epoch pin for the
/// card yet compares node, mode and management key only.
#[test]
fn a_matching_state_file_passes_with_a_numeric_epoch_or_no_epoch_pin() {
    let mut unpinned = session();
    unpinned["development_epochs"] = json!([]);
    for (what, session, epoch) in [
        ("a numeric epoch", session(), json!(3)),
        ("no epoch pin", unpinned, json!("9")),
    ] {
        let a = args("match");
        let mut f = Fake::new(session);
        f.state = ran(
            0,
            &json!({"node_id": card(), "mode": "development", "development_epoch": epoch,
                "management_key_fingerprint": "nvfp1:abc"})
            .to_string(),
        );
        let out = run_recover(&a, &mut f, NOW_MS).unwrap();
        cleanup(&a);
        assert!(out.failure.is_none(), "{what}: {:?}", out.failure);
        assert_eq!(out.report["node_verified"], true, "{what}");
        assert_eq!(f.remote_commands(), [CAT_STATE, STATUS, JOURNAL], "{what}");
    }
}

#[test]
fn parse_takes_the_documented_flags_only() {
    let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let (d, c) = (ds(), card());
    let (d, c) = (d.as_str(), c.as_str());
    let base = [
        "--session",
        d,
        "--card",
        c,
        "--inspect",
        "--ssh-host",
        "bf3:2222",
        "--ssh-key-file",
        "/k",
    ];
    let a = parse_recover(&v(&base)).unwrap();
    assert_eq!(
        (a.action, a.host.as_str(), a.port, a.profile),
        (OsAction::Inspect, "bf3", 2222, None)
    );
    let restart: Vec<String> = v(&base)
        .into_iter()
        .map(|w| {
            if w == "--inspect" {
                "--restart".to_owned()
            } else {
                w
            }
        })
        .collect();
    assert_eq!(parse_recover(&restart).unwrap().action, OsAction::Restart);
    let mut j = v(&base);
    j.extend(v(&["--json", "--profile", "pdk"]));
    assert_eq!(parse_recover(&j).unwrap().profile.as_deref(), Some("pdk"));
    for (what, bad) in [
        (
            "no --inspect",
            v(&[
                "--session",
                d,
                "--card",
                c,
                "--ssh-host",
                "bf3",
                "--ssh-key-file",
                "/k",
            ]),
        ),
        ("both --inspect and --restart", {
            let mut x = v(&base);
            x.push("--restart".into());
            x
        }),
        ("--inspect twice", {
            let mut x = v(&base);
            x.push("--inspect".into());
            x
        }),
        (
            "a card that is no ID",
            v(&[
                "--session",
                d,
                "--card",
                "bf3",
                "--inspect",
                "--ssh-host",
                "h",
                "--ssh-key-file",
                "/k",
            ]),
        ),
        (
            "a session that is no ID",
            v(&[
                "--session",
                "x",
                "--card",
                c,
                "--inspect",
                "--ssh-host",
                "h",
                "--ssh-key-file",
                "/k",
            ]),
        ),
        (
            "a host starting with -",
            v(&[
                "--session",
                d,
                "--card",
                c,
                "--inspect",
                "--ssh-host",
                "-oProxyCommand=x",
                "--ssh-key-file",
                "/k",
            ]),
        ),
        (
            "a key path starting with -",
            v(&[
                "--session",
                d,
                "--card",
                c,
                "--inspect",
                "--ssh-host",
                "h",
                "--ssh-key-file",
                "-x",
            ]),
        ),
        (
            "port 0",
            v(&[
                "--session",
                d,
                "--card",
                c,
                "--inspect",
                "--ssh-host",
                "h:0",
                "--ssh-key-file",
                "/k",
            ]),
        ),
        ("a repeated flag", {
            let mut x = v(&base);
            x.extend(v(&["--card", c]));
            x
        }),
    ] {
        assert!(parse_recover(&bad).is_err(), "{what}");
    }
    assert_eq!(
        host_port("[fe80::1]:2200"),
        Some(("fe80::1".to_owned(), 2200))
    );
    assert_eq!(host_port("192.0.2.7"), Some(("192.0.2.7".to_owned(), 22)));
    assert_eq!(host_port("bf3 x"), None);
}

/// A session whose scope allows `actions`.
fn session_allowing(actions: &[&str]) -> Value {
    let mut s = session();
    s["ssh_recovery"]["actions"] = json!(actions);
    s
}

/// `args` for a restart.
fn restart_args(name: &str) -> RecoverArgs {
    RecoverArgs {
        action: OsAction::Restart,
        ..args(name)
    }
}

/// The `os-actions report` call's `--action` value, if one was made.
fn recorded_action(f: &Fake) -> Option<String> {
    f.calls
        .iter()
        .find(|(p, a)| p == "nv-stxctl" && a.iter().any(|w| w == "report"))
        .and_then(|(_, a)| {
            a.iter()
                .position(|w| w == "--action")
                .and_then(|i| a.get(i + 1).cloned())
        })
}

/// ALLOW (task 4): a scope allowing restart, on a card whose supervision state verifies, runs exactly the state read,
/// a status, the profile's restart and an is-active check, records `restart`, and reports the volatile context lost.
#[test]
fn allow_restart_runs_only_the_profiles_restart_and_records_it() {
    let a = restart_args("restart-ok");
    let mut f = Fake::new(session_allowing(&["restart"]));
    let out = run_recover(&a, &mut f, NOW_MS).unwrap();
    cleanup(&a);
    assert!(out.failure.is_none(), "{:?}", out.failure);
    assert_eq!(f.remote_commands(), [CAT_STATE, STATUS, RESTART, IS_ACTIVE]);
    assert_eq!(recorded_action(&f).as_deref(), Some("restart"));
    assert_eq!(out.report["action"], "restart");
    assert_eq!(out.report["node_verified"], true);
    assert_eq!(out.report["after"]["active_state"], "active");
    assert!(
        out.report["volatile_context"]
            .as_str()
            .is_some_and(|v| v.starts_with("lost")),
        "{}",
        out.report
    );
    assert_eq!(out.report["os_action"]["recorded"], true);
}

/// DENY (task 4): a scope that allows inspect only refuses a restart before ssh runs.
#[test]
fn deny_restart_when_the_scope_allows_inspect_only() {
    let a = restart_args("restart-scope");
    let mut f = Fake::new(session());
    let e = run_recover(&a, &mut f, NOW_MS).unwrap_err();
    cleanup(&a);
    assert_eq!(e.kind, ErrorKind::PermissionDenied, "{e}");
    assert!(e.detail.contains("does not allow restart"), "{e}");
    assert!(f.ssh_calls().is_empty(), "{:?}", f.calls);
}

/// DENY (task 4): a card whose identity is unproven (no state file) or does not match (another management key) is
/// never restarted, and nothing is recorded.
#[test]
fn deny_restart_on_an_unproven_or_mismatched_card() {
    for (what, state, want) in [
        ("no state file", ran(1, ""), vec![CAT_STATE, LIST_UNITS]),
        (
            "another management key",
            ran(
                0,
                &json!({"node_id": card(), "mode": "development", "development_epoch": "3",
                    "management_key_fingerprint": "nvfp1:zzz"})
                .to_string(),
            ),
            vec![CAT_STATE],
        ),
    ] {
        let a = restart_args("restart-unproven");
        let mut f = Fake::new(session_allowing(&["inspect", "restart"]));
        f.state = state;
        let out = run_recover(&a, &mut f, NOW_MS).unwrap();
        cleanup(&a);
        assert_eq!(
            out.failure.as_ref().map(|x| x.kind),
            Some(ErrorKind::PermissionDenied),
            "{what}"
        );
        assert_eq!(f.remote_commands(), want, "{what}");
        assert_eq!(recorded_action(&f), None, "{what}");
        assert_eq!(out.report["os_action"]["recorded"], false, "{what}");
    }
}

/// A restart that fails (sudo wants a password) or leaves the unit inactive is a failure, and the attempt is still
/// recorded: it reached the card.
#[test]
fn a_failed_restart_is_reported_and_still_recorded() {
    for (what, restart, active) in [
        ("sudo refused", ran(1, ""), ran(3, "inactive\n")),
        ("unit not active", ran(0, ""), ran(3, "activating\n")),
    ] {
        let a = restart_args("restart-fail");
        let mut f = Fake::new(session_allowing(&["restart"]));
        f.restart = restart;
        f.active = active;
        let out = run_recover(&a, &mut f, NOW_MS).unwrap();
        cleanup(&a);
        assert_eq!(
            out.failure.as_ref().map(|x| x.kind),
            Some(ErrorKind::DependencyUnavailable),
            "{what}"
        );
        assert_eq!(
            f.remote_commands(),
            [CAT_STATE, STATUS, RESTART, IS_ACTIVE],
            "{what}"
        );
        assert_eq!(recorded_action(&f).as_deref(), Some("restart"), "{what}");
    }
}

/// ALLOW (XO ruling, 15 Nov): a crashed agent (no process: `systemctl status` exits 3, failed) whose persistent
/// supervision state still names the session's card, mode, key and epoch is restarted, and the restart is recorded.
#[test]
fn a_crashed_agent_with_its_state_file_present_is_restarted() {
    let a = restart_args("restart-crashed");
    let mut f = Fake::new(session_allowing(&["restart"]));
    f.status = ran(
        3,
        "x nv-stx-agent.service\n     Active: failed (Result: core-dump)\n",
    );
    let out = run_recover(&a, &mut f, NOW_MS).unwrap();
    cleanup(&a);
    assert!(out.failure.is_none(), "{:?}", out.failure);
    assert_eq!(out.report["node_verified"], true);
    assert_eq!(f.remote_commands(), [CAT_STATE, STATUS, RESTART, IS_ACTIVE]);
    assert_eq!(recorded_action(&f).as_deref(), Some("restart"));
    // the state file is read from the agent's persistent state directory, through sudo (the directory is 0700)
    assert_eq!(
        CAT_STATE,
        "sudo -n cat /var/lib/nv-stx/agent/supervision-state.json"
    );
}

/// DENY (XO ruling, 15 Nov): a stale state file (an older epoch than the session's pin, as left by an agent that
/// crashed before a later entry) is refused: no restart, nothing recorded.
#[test]
fn a_stale_state_file_is_refused_for_restart() {
    let a = restart_args("restart-stale");
    let mut f = Fake::new(session_allowing(&["restart"]));
    f.state = ran(
        0,
        &json!({"node_id": card(), "mode": "development", "development_epoch": "2",
            "management_key_fingerprint": "nvfp1:abc"})
        .to_string(),
    );
    let out = run_recover(&a, &mut f, NOW_MS).unwrap();
    cleanup(&a);
    assert_eq!(
        out.failure.as_ref().map(|x| x.kind),
        Some(ErrorKind::PermissionDenied)
    );
    assert_eq!(f.remote_commands(), [CAT_STATE]);
    assert_eq!(recorded_action(&f), None);
}
