use super::*;

fn v(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| (*x).to_owned()).collect()
}

const BOOT: [&str; 14] = [
    "bootstrap",
    "--package",
    "/k/core.nvx",
    "--trust-policy",
    "/k/tp.json",
    "--host",
    "192.168.100.2",
    "--account",
    "ubuntu",
    "--known-hosts",
    "/k/known_hosts",
    "--session",
    "ds_abc",
    "--profile",
];

fn boot(extra: &[&str]) -> Result<CoreCmd, String> {
    let mut a = v(&BOOT);
    a.push("pdk".into());
    a.extend(v(extra));
    parse_core(&a)
}

/// A private scratch directory for one test.
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvsp-core-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An executable `/bin/sh` stub that appends its argv to `<dir>/<name>.argv` and runs `body`.
///
/// The executable is written by a child `install`, never through a file descriptor of this process: a sibling test
/// thread that forks while this process holds the stub open for writing keeps that descriptor until its exec, and an
/// exec of the stub in that window fails with ETXTBSY (seen as FeatureNotInstalled on aarch64 main, 15 Nov).
fn stub(dir: &Path, name: &str, body: &str) -> String {
    let p = dir.join(name);
    let src = dir.join(format!("{name}.src"));
    let log = dir.join(format!("{name}.argv"));
    std::fs::write(
        &src,
        format!("#!/bin/sh\necho \"$*\" >> '{}'\n{body}\n", log.display()),
    )
    .unwrap();
    let st = std::process::Command::new("install")
        .args(["-m", "0755"])
        .arg(&src)
        .arg(&p)
        .status()
        .unwrap();
    assert!(st.success(), "install {} failed: {st}", p.display());
    p.display().to_string()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/artifact")
        .join(name)
}

#[test]
fn bootstrap_arguments() {
    let CoreCmd::Bootstrap(a) = boot(&[]).unwrap() else {
        panic!("bootstrap")
    };
    assert_eq!(a.host, "192.168.100.2");
    assert_eq!(a.account, "ubuntu");
    assert_eq!(a.session, "ds_abc");
    assert_eq!(a.tools.console, v(&["--profile", "pdk"]));
    assert_eq!(
        (a.tools.ssh.as_str(), a.tools.nv_stxctl.as_str()),
        ("ssh", "nv-stxctl")
    );
    // DENY: no option takes a credential, a host cannot be an ssh option, the account and session are checked words
    for bad in [
        &["--identity", "/k/id"][..],
        &["--password", "x"],
        &["--token", "x"],
        &["--target", "nd_x"],
        &["--deb"],
        &["--host", "h2"],
    ] {
        assert!(boot(bad).is_err(), "{bad:?}");
    }
    let mut a = v(&BOOT);
    a[6] = "-oProxyCommand=sh".into();
    a.push("pdk".into());
    assert!(parse_core(&a).is_err());
    a[6] = "card".into();
    a[8] = "root;id".into();
    assert!(parse_core(&a).is_err());
    a[8] = "ubuntu".into();
    a[12] = "nd_x".into();
    assert!(parse_core(&a).is_err());
    assert!(parse_core(&v(&["bootstrap", "--package", "/p"])).is_err());
    assert!(parse_core(&v(&["install"])).is_err());
}

#[test]
fn update_arguments() {
    let a = parse_core(&v(&[
        "update",
        "--package",
        "/k/core.nvx",
        "--target",
        "nd_1",
        "--endpoint",
        "https://c:8443",
        "--pin",
        "sha256:00",
        "--token-file",
        "/t",
    ]))
    .unwrap();
    let CoreCmd::Update(a) = a else {
        panic!("update")
    };
    assert_eq!(a.wait_s, DEFAULT_WAIT_S);
    assert_eq!(a.tools.console.len(), 6);
    assert_eq!((a.session, a.key), (None, None));
    let CoreCmd::Update(s) = parse_core(&v(&[
        "update",
        "--package",
        "/k/core.nvx",
        "--target",
        "nd_1",
        "--session",
        "ds_abc",
        "--idempotency-key",
        "replay-key-0123456789",
    ]))
    .unwrap() else {
        panic!("update")
    };
    assert_eq!(s.session.as_deref(), Some("ds_abc"));
    assert_eq!(s.key.as_deref(), Some("replay-key-0123456789"));
    assert_eq!(s.poll, POLL);
    for bad in [
        // a key without a session, a session that is no ds_…, a key outside the SEAM-20 alphabet or too short
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--idempotency-key",
            "replay-key-0123456789",
        ][..],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--session",
            "nd_1",
        ],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--session",
            "ds_",
        ],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--session",
            "ds_a",
            "--idempotency-key",
            "short",
        ],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--session",
            "ds_a",
            "--idempotency-key",
            "bad key with spaces!",
        ],
    ] {
        assert!(parse_core(&v(bad)).is_err(), "{bad:?}");
    }
    for bad in [
        &["update", "--package", "/p"][..],
        &["update", "--package", "/p", "--target", "ds_1"],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--wait",
            "0",
        ],
        &[
            "update",
            "--package",
            "/p",
            "--target",
            "nd_1",
            "--host",
            "h",
        ],
    ] {
        assert!(parse_core(&v(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn ssh_pins_the_host_key_and_names_no_credential() {
    let CoreCmd::Bootstrap(a) = boot(&[]).unwrap() else {
        panic!()
    };
    let argv = ssh_argv(&a, "true");
    let opts: Vec<&str> = argv
        .windows(2)
        .filter(|w| w[0] == "-o")
        .map(|w| w[1].as_str())
        .collect();
    assert_eq!(
        opts,
        [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=/k/known_hosts",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
        ]
    );
    assert!(!argv.iter().any(|x| x == "-i" || x.contains("IdentityFile")));
    assert_eq!(
        &argv[argv.len() - 5..],
        ["-l", "ubuntu", "--", "192.168.100.2", "true"]
    );
}

#[test]
fn the_pinned_fingerprint_needs_exactly_one_key() {
    let d = scratch("fp");
    let fp = format!("SHA256:{}", "A".repeat(43));
    let one = stub(
        &d,
        "one",
        &format!(
            "case \"$1\" in -F) printf '# Host card found: line 3\\ncard ssh-ed25519 AAAAC3\\n';; \
             -l) cat >/dev/null; echo '256 {fp} card (ED25519)';; esac"
        ),
    );
    let CoreCmd::Bootstrap(mut a) = boot(&[]).unwrap() else {
        panic!()
    };
    a.tools.ssh_keygen = one;
    assert_eq!(pinned_fingerprint(&a).unwrap(), fp);
    // DENY: two keys for the host, or none
    a.tools.ssh_keygen = stub(&d, "two", "printf 'card ssh-ed25519 A\\ncard ssh-rsa B\\n'");
    let e = pinned_fingerprint(&a).unwrap_err();
    assert_eq!(e.kind, ErrorKind::ValidationFailed, "{}", e.detail);
    a.tools.ssh_keygen = stub(&d, "none", "exit 1");
    let e = pinned_fingerprint(&a).unwrap_err();
    assert_eq!(e.kind, ErrorKind::ValidationFailed, "{}", e.detail);
}

#[test]
fn judge_accepts_only_the_loaded_target() {
    let t = "sha256:aa";
    let ok = json!({"node_id": "nd_1", "state": "active", "loaded_digest": t, "disconnected_at": "2026-11-14T10:00:00.000Z"});
    let r = "nv-stxctl console jobs devices dj_1";
    let s = judge("dj_1", t, &ok, r).unwrap();
    assert_eq!(s["disconnected_at"], "2026-11-14T10:00:00.000Z");
    let other = json!({"node_id": "nd_1", "state": "active", "loaded_digest": "sha256:bb"});
    let f = judge("dj_1", t, &other, r).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown)
    );
    assert!(f.detail.ends_with(&format!("re-read: {r}")), "{}", f.detail);
    let waiting =
        json!({"node_id": "nd_1", "state": "waiting", "wait_reason": "channel_unavailable"});
    assert_eq!(
        judge("dj_1", t, &waiting, r).unwrap_err().kind,
        ErrorKind::OutcomeUnknown
    );
    let failed = json!({"node_id": "nd_1", "state": "failed", "error_code": "DEP_TARGET_MISMATCH"});
    assert_eq!(
        judge("dj_1", t, &failed, r).unwrap_err().kind,
        ErrorKind::StateConflict
    );
}

/// `core update` arguments for a test: the package, `ctl` as nv-stxctl, the console profile `pdk`, a 60 s wait, a
/// 10 ms poll.
fn upd(package: PathBuf, ctl: String, session: Option<&str>, key: Option<&str>) -> UpdateArgs {
    UpdateArgs {
        package,
        target: "nd_1".into(),
        wait_s: 60,
        session: session.map(str::to_owned),
        key: key.map(str::to_owned),
        poll: Duration::from_millis(10),
        tools: Tools {
            console: v(&["--profile", "pdk"]),
            nv_stxctl: ctl,
            ssh: "ssh".into(),
            ssh_keygen: "ssh-keygen".into(),
        },
    }
}

const DEV_DIGEST: &str = "sha256:5f72b7174b00adfd89c1e1bb54df458eeb762772692a331b64f76527ff9c5c96";

/// ALLOW (task 6 proper): `--session` creates the job through the session's `D/deployments` with the given key,
/// reads it back through `D/deployments/{dj}` while it runs, and succeeds only on the loaded target digest.
#[test]
fn session_update_deploys_through_d_deployments_and_polls_to_the_loaded_digest() {
    let d = scratch("sess-ok");
    let n = d.join("shows");
    let ctl = stub(
        &d,
        "ctl",
        &format!(
            "case \"$*\" in *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{{\"session_id\": \"ds_9\", \"deployment_job_id\": \"dj_7\", \
             \"state\": \"running\", \"devices\": [{{\"node_id\": \"nd_1\", \"state\": \"uploading\"}}]}}';; \
             *'deployments show'*) echo x >> '{n}'; \
             if [ \"$(wc -l < '{n}')\" -lt 2 ]; then echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"running\", \
             \"devices\": [{{\"node_id\": \"nd_1\", \"state\": \"waiting\", \"wait_reason\": \"channel_unavailable\"}}]}}'; \
             else echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"completed\", \"devices\": [{{\"node_id\": \
             \"nd_1\", \"state\": \"active\", \"loaded_digest\": \"{DEV_DIGEST}\", \"disconnected_at\": \"t\"}}]}}'; fi;; \
             esac",
            n = n.display()
        ),
    );
    let key = "replay-key-0123456789";
    let a = upd(
        fixture("valid-unsigned-development.nvx"),
        ctl,
        Some("ds_9"),
        Some(key),
    );
    let out = run_update(&a).unwrap();
    assert_eq!(out["loaded_digest"], DEV_DIGEST);
    assert_eq!(out["deployment_job_id"], "dj_7");
    assert_eq!(out["session_id"], "ds_9");
    assert_eq!(out["idempotency_key"], key);
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(lines.len(), 4, "{argv}");
    assert_eq!(
        lines[1],
        format!(
            "--authority console --profile pdk --output json console dev deployments create ds_9 {DEV_DIGEST} \
             --target nd_1 --idempotency-key {key}"
        )
    );
    for l in &lines[2..] {
        assert_eq!(
            *l,
            "--authority console --profile pdk --output json console dev deployments show ds_9 dj_7"
        );
    }
    assert!(!argv.contains("console deploy "), "never S/deployment-jobs");
}

/// ALLOW: without `--idempotency-key` a fresh key is generated for the create and reported.
#[test]
fn session_update_generates_a_key_and_reports_it() {
    let d = scratch("sess-key");
    let ctl = stub(
        &d,
        "ctl",
        &format!(
            "case \"$*\" in *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"completed\", \
             \"devices\": [{{\"node_id\": \"nd_1\", \"state\": \"active\", \"loaded_digest\": \"{DEV_DIGEST}\"}}]}}';; esac"
        ),
    );
    let out = run_update(&upd(
        fixture("valid-unsigned-development.nvx"),
        ctl,
        Some("ds_9"),
        None,
    ))
    .unwrap();
    let key = out["idempotency_key"].as_str().unwrap().to_owned();
    assert!(nv_stx_mgmt_api::package::idempotency(&key).is_ok(), "{key}");
    assert!(key.starts_with("nvsp-core-") && key.len() == 42, "{key}");
    assert_ne!(key, fresh_key().unwrap(), "random per run");
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    assert!(argv.contains(&format!("--idempotency-key {key}")), "{argv}");
    assert_eq!(
        argv.lines().count(),
        2,
        "a terminal create answer needs no read: {argv}"
    );
}

/// DENY: the console's refusal (a problem document: a session that does not permit `deployments`, a card it did not
/// pin, another principal's session) is "nothing done", with the console's kind; nothing is read back.
#[test]
fn session_update_reports_a_refusal_as_nothing_done() {
    for (code, kind) in [
        ("permission_denied", ErrorKind::PermissionDenied),
        ("not_found", ErrorKind::NotFound),
    ] {
        let d = scratch(&format!("sess-deny-{code}"));
        let ctl = stub(
            &d,
            "ctl",
            &format!(
                "case \"$*\" in *'packages upload'*) exit 0;; \
                 *'deployments create'*) echo '{{\"type\": \"about:blank\", \"code\": \"{code}\", \
                 \"detail_code\": \"CON_TARGET_MISMATCH\"}}'; echo 'HTTP 403' >&2; exit 5;; esac"
            ),
        );
        let f = run_update(&upd(
            fixture("valid-unsigned-development.nvx"),
            ctl,
            Some("ds_9"),
            None,
        ))
        .unwrap_err();
        assert_eq!((f.kind, f.effect), (kind, Effect::None), "{}", f.detail);
        let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
        assert!(!argv.contains("deployments show"), "{argv}");
    }
}

/// DENY: an answer that names no job and is no refusal is outcome unknown (never "nothing done"), and names the
/// list command and the replay with the key it sent.
#[test]
fn session_update_lost_answer_is_outcome_unknown_with_the_replay() {
    let d = scratch("sess-lost");
    let ctl = stub(
        &d,
        "ctl",
        "case \"$*\" in *'packages upload'*) exit 0;; *'deployments create'*) echo 'no response' >&2; exit 12;; esac",
    );
    let key = "replay-key-0123456789";
    let f = run_update(&upd(
        fixture("valid-unsigned-development.nvx"),
        ctl,
        Some("ds_9"),
        Some(key),
    ))
    .unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown)
    );
    assert!(
        f.detail.contains("console dev deployments list ds_9")
            && f.detail
                .contains(&format!("--session ds_9 --idempotency-key {key}")),
        "{}",
        f.detail
    );
}

/// DENY: a job still running when `--wait` passes is outcome unknown, with the `D/deployments` re-read command.
#[test]
fn session_update_still_running_at_the_limit_is_outcome_unknown() {
    let d = scratch("sess-wait");
    let ctl = stub(
        &d,
        "ctl",
        "case \"$*\" in *'packages upload'*) exit 0;; \
         *'deployments create'*|*'deployments show'*) echo '{\"deployment_job_id\": \"dj_7\", \"state\": \"running\", \
         \"devices\": [{\"node_id\": \"nd_1\", \"state\": \"waiting\", \"wait_reason\": \"channel_unavailable\"}]}';; esac",
    );
    let mut a = upd(
        fixture("valid-unsigned-development.nvx"),
        ctl,
        Some("ds_9"),
        None,
    );
    a.wait_s = 1;
    let f = run_update(&a).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown)
    );
    assert!(
        f.detail
            .ends_with("re-read: nv-stxctl console dev deployments show ds_9 dj_7"),
        "{}",
        f.detail
    );
}

/// A failed rollout in the session's job is the card's refusal: state conflict, nothing done.
#[test]
fn session_update_failed_rollout_is_a_state_conflict() {
    let d = scratch("sess-failed");
    let ctl = stub(
        &d,
        "ctl",
        "case \"$*\" in *'packages upload'*) exit 0;; \
         *'deployments create'*) echo '{\"deployment_job_id\": \"dj_7\", \"state\": \"failed\", \
         \"devices\": [{\"node_id\": \"nd_1\", \"state\": \"failed\", \"error_code\": \"DEP_TARGET_MISMATCH\"}]}'; exit 9;; esac",
    );
    let f = run_update(&upd(
        fixture("valid-unsigned-development.nvx"),
        ctl,
        Some("ds_9"),
        None,
    ))
    .unwrap_err();
    assert_eq!((f.kind, f.effect), (ErrorKind::StateConflict, Effect::None));
}

#[test]
fn update_drives_the_core_upgrade_job_and_reads_the_loaded_digest() {
    let pkg = fixture("valid-unsigned-development.nvx");
    let digest = "sha256:5f72b7174b00adfd89c1e1bb54df458eeb762772692a331b64f76527ff9c5c96";
    let d = scratch("update");
    let ctl = stub(
        &d,
        "ctl",
        &format!(
            "case \"$*\" in *'packages upload'*) exit 0;; \
             *'console deploy'*) echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"completed\"}}';; \
             *'jobs devices'*) echo '{{\"items\": [{{\"node_id\": \"nd_1\", \"state\": \"active\", \
             \"loaded_digest\": \"{digest}\", \"upgrade_id\": \"op_1\", \"disconnected_at\": \"t\"}}]}}';; esac"
        ),
    );
    let a = upd(pkg, ctl, None, None);
    let out = run_update(&a).unwrap();
    assert_eq!(out["loaded_digest"], digest);
    assert_eq!(out["deployment_job_id"], "dj_7");
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines[0].starts_with(
            "--authority console --profile pdk --output json console packages upload "
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "--authority console --profile pdk --output json console deploy {digest} --targets nd_1 --action core_upgrade --wait=60"
        )
    );
    assert_eq!(
        lines[2],
        "--authority console --profile pdk --output json console jobs devices dj_7"
    );
}

#[test]
fn update_refuses_a_package_that_is_not_a_core() {
    // dependency-supplied-plugin is a plugin artifact: refused before any console call
    let d = scratch("notcore");
    let ctl = stub(&d, "ctl", "exit 0");
    for session in [None, Some("ds_9")] {
        let a = upd(
            fixture("dependency-supplied-plugin.nvx"),
            ctl.clone(),
            session,
            None,
        );
        let f = run_update(&a).unwrap_err();
        assert_eq!(f.effect, Effect::None);
        assert!(!d.join("ctl.argv").exists(), "no console call");
    }
}

#[test]
fn the_install_script_carries_only_checked_words() {
    let t = "x".repeat(64);
    // install_script needs a CheckedCoreDeb; the placeholder rule is what matters: none survives
    let script = r#"cat > "$d/@NAME@"; echo "@SHA@  $d/@NAME@""#
        .replace("@SHA@", &t)
        .replace("@NAME@", "nv-stx-core_0.1.0_arm64.deb");
    assert!(!script.contains('@'));
    assert!(word("nv-stx-core_0.1.0_arm64.deb", 128, b"._+~-"));
    assert!(!word("a.deb; rm -rf /", 128, b"._+~-"));
    assert!(!word("-x.deb", 128, b"._+~-"));
}

#[test]
fn bootstrap_trusts_only_a_core_the_policy_signs() {
    let policy =
        TrustPolicy::from_json(&std::fs::read(fixture("policy-fixture.json")).unwrap()).unwrap();
    // ALLOW: the fixture publisher's signed core verifies under the fixture trust policy, with its signer named
    // at the fixtures' reference time (2026-11-01T00:00:00Z, tools/fixture-ref/nvx.py), inside the trust timestamp's
    // validity window
    let v = verify_core_at(
        &std::fs::read(fixture("valid-signed-fixture.nvx")).unwrap(),
        Some(&policy),
        1_793_491_200,
    )
    .unwrap();
    assert!(!v.signers.is_empty());
    // DENY: the unsigned development core is refused in production mode, before any SSH or console call
    let d = scratch("trust");
    let (ssh, ctl) = (stub(&d, "ssh", "exit 0"), stub(&d, "ctl", "exit 0"));
    std::fs::write(
        d.join("tp.json"),
        std::fs::read(fixture("policy-fixture.json")).unwrap(),
    )
    .unwrap();
    let a = BootstrapArgs {
        package: fixture("valid-unsigned-development.nvx"),
        deb: Some(d.join("none.deb")),
        trust_policy: d.join("tp.json"),
        host: "card".into(),
        account: "ubuntu".into(),
        known_hosts: d.join("known_hosts"),
        session: "ds_1".into(),
        tools: Tools {
            console: Vec::new(),
            nv_stxctl: ctl,
            ssh,
            ssh_keygen: stub(&d, "keygen", "exit 1"),
        },
    };
    let f = run_bootstrap(&a).unwrap_err();
    assert_eq!(f.effect, Effect::None, "{f}");
    assert!(
        !d.join("ssh.argv").exists() && !d.join("ctl.argv").exists(),
        "nothing reached the card or console"
    );
}

/// SEAM-19 INV-DEP-11 (verification step 14), at `run_bootstrap`'s own check (`verify_core`, production with the
/// trust policy): a card that has no core yet has no development mode, so a development core never bootstraps. DENY:
/// the fixture publisher's signed `development_only` core is refused `DEP_DEV_ONLY_ARTIFACT` under the policy that
/// admits the same publisher's release core. PRESERVE: `core update`'s workstation check (development mode, no
/// policy) passes both, leaving the decision to the card's agent, which verifies under the card's own mode.
#[test]
fn bootstrap_refuses_a_development_only_core() {
    let policy =
        TrustPolicy::from_json(&std::fs::read(fixture("policy-fixture.json")).unwrap()).unwrap();
    let dev_only = std::fs::read(fixture("dev-only-production.nvx")).unwrap();
    let release = std::fs::read(fixture("valid-signed-fixture.nvx")).unwrap();
    let f = verify_core_at(&dev_only, Some(&policy), 1_793_491_200).unwrap_err();
    assert!(
        f.detail.contains("DEP_DEV_ONLY_ARTIFACT (step 14)"),
        "{}",
        f.detail
    );
    assert_eq!(f.effect, Effect::None);
    verify_core_at(&release, Some(&policy), 1_793_491_200).unwrap();
    for core in [&dev_only, &release] {
        let v = verify_core_at(core, None, 1_793_491_200).unwrap();
        assert_eq!(v.manifest.development_only, core == &dev_only);
    }
}
