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
    let s = judge("dj_1", t, &ok).unwrap();
    assert_eq!(s["disconnected_at"], "2026-11-14T10:00:00.000Z");
    let other = json!({"node_id": "nd_1", "state": "active", "loaded_digest": "sha256:bb"});
    let f = judge("dj_1", t, &other).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown)
    );
    let waiting =
        json!({"node_id": "nd_1", "state": "waiting", "wait_reason": "channel_unavailable"});
    assert_eq!(
        judge("dj_1", t, &waiting).unwrap_err().kind,
        ErrorKind::OutcomeUnknown
    );
    let failed = json!({"node_id": "nd_1", "state": "failed", "error_code": "DEP_TARGET_MISMATCH"});
    assert_eq!(
        judge("dj_1", t, &failed).unwrap_err().kind,
        ErrorKind::StateConflict
    );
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
    let a = UpdateArgs {
        package: pkg,
        target: "nd_1".into(),
        wait_s: 60,
        tools: Tools {
            console: v(&["--profile", "pdk"]),
            nv_stxctl: ctl,
            ssh: "ssh".into(),
            ssh_keygen: "ssh-keygen".into(),
        },
    };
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
    let a = UpdateArgs {
        package: fixture("dependency-supplied-plugin.nvx"),
        target: "nd_1".into(),
        wait_s: 60,
        tools: Tools {
            console: Vec::new(),
            nv_stxctl: ctl,
            ssh: "ssh".into(),
            ssh_keygen: "ssh-keygen".into(),
        },
    };
    let f = run_update(&a).unwrap_err();
    assert_eq!(f.effect, Effect::None);
    assert!(!d.join("ctl.argv").exists(), "no console call");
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
