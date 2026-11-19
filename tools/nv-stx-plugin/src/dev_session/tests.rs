use super::*;
use std::path::Path;

fn v(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| (*x).to_owned()).collect()
}

/// A private scratch directory for one test.
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvsp-devsess-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An executable `/bin/sh` stub that appends its argv to `<dir>/<name>.argv` and runs `body`, written by a child
/// `install` (never through a descriptor of this process: see `core_cmd/tests.rs` `stub`, ETXTBSY).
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

/// The plugin fixture and its digest (`plugin-v10-v12-pass.expect.json`).
const PLUGIN: &str = "plugin-v10-v12-pass.nvx";
const PLUGIN_DIGEST: &str =
    "sha256:1a57a4499f6d4272ef2c559251bc300c10af5ea4052f2800ff61b6d7b4fbad98";
const KEY: &str = "dev-session-key-0123456789";

/// An attachable session: active, pinning nd_1, permitting deployments.
const SESSION: &str = r#"{"session_id": "ds_9", "state": "active", "cards": ["nd_1"], "permitted_operations": ["runs", "deployments"]}"#;

fn args(package: PathBuf, ctl: String, instance: Option<&str>, key: Option<&str>) -> SessionArgs {
    SessionArgs {
        session: "ds_9".into(),
        target: "nd_1".into(),
        package,
        instance: instance.map(str::to_owned),
        wait_s: 60,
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

/// A `nv-stxctl` stub answering `sessions show` with `session` and the create with `create`, then `shows` in turn.
fn ctl_stub(d: &Path, session: &str, create: &str, show: &str) -> String {
    stub(
        d,
        "ctl",
        &format!(
            "case \"$*\" in *'sessions show'*) echo '{session}';; *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{create}';; *'deployments show'*) echo '{show}';; esac"
        ),
    )
}

#[test]
fn session_form_arguments() {
    let a = parse(&v(&[
        "--session",
        "ds_9",
        "--target",
        "nd_1",
        "--deploy",
        "/k/p.nvx",
        "--profile",
        "pdk",
        "--wait",
        "30",
    ]))
    .unwrap();
    assert_eq!(
        (a.session.as_str(), a.target.as_str(), a.wait_s),
        ("ds_9", "nd_1", 30)
    );
    assert_eq!(a.tools.console, v(&["--profile", "pdk"]));
    assert!(is_session(&v(&["--invoke", "x", "--session", "ds_9"])));
    assert!(!is_session(&v(&["--invoke", "object.committed"])));
    // DENY: malformed IDs, a missing member, a local mode's option, a bad instance, wait or key, a repeat
    for bad in [
        vec!["--session", "nd_1", "--target", "nd_1", "--deploy", "p"],
        vec!["--session", "ds_9", "--target", "ds_9", "--deploy", "p"],
        vec!["--session", "ds_9", "--target", "nd_1"],
        vec!["--session", "ds_9", "--deploy", "p"],
        vec![
            "--session",
            "ds_9",
            "--target",
            "nd_1",
            "--deploy",
            "p",
            "--invoke",
            "object.committed",
        ],
        vec![
            "--session",
            "ds_9",
            "--target",
            "nd_1",
            "--deploy",
            "p",
            "--instance",
            "Cp-1",
        ],
        vec![
            "--session",
            "ds_9",
            "--target",
            "nd_1",
            "--deploy",
            "p",
            "--wait",
            "0",
        ],
        vec![
            "--session",
            "ds_9",
            "--target",
            "nd_1",
            "--deploy",
            "p",
            "--idempotency-key",
            "short",
        ],
        vec![
            "--session",
            "ds_9",
            "--session",
            "ds_8",
            "--target",
            "nd_1",
            "--deploy",
            "p",
        ],
        vec![
            "--session",
            "ds_9",
            "--target",
            "nd_1",
            "--deploy",
            "p",
            "--token",
            "x",
        ],
    ] {
        assert!(parse(&v(&bad)).is_err(), "{bad:?}");
    }
}

/// ALLOW (task 3): a plugin package is verified, the session attached (read, never created), the package uploaded and
/// the install created through `D/deployments` in the plugin form (`--kind plugin`, no `--instance`) with the given key,
/// then read back until the target's row is `active` with its installation.
#[test]
fn a_plugin_installs_through_the_session_and_polls_to_active() {
    let d = scratch("ok");
    let n = d.join("shows");
    let ctl = stub(
        &d,
        "ctl",
        &format!(
            "case \"$*\" in *'sessions show'*) echo '{SESSION}';; *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"running\", \
             \"devices\": [{{\"node_id\": \"nd_1\", \"state\": \"downloading\"}}]}}';; \
             *'deployments show'*) echo x >> '{n}'; \
             if [ \"$(wc -l < '{n}')\" -lt 2 ]; then echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"running\", \
             \"devices\": [{{\"node_id\": \"nd_1\", \"state\": \"installing\"}}]}}'; \
             else echo '{{\"deployment_job_id\": \"dj_7\", \"state\": \"completed\", \"devices\": [{{\"node_id\": \
             \"nd_1\", \"state\": \"active\", \"installation_id\": \"in_4\"}}]}}'; fi;; esac",
            n = n.display()
        ),
    );
    let out = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap();
    assert_eq!(out["state"], "active");
    assert_eq!(out["installation_id"], "in_4");
    assert_eq!(out["artifact"], PLUGIN_DIGEST);
    assert_eq!(out["artifact_kind"], "plugin");
    assert_eq!(out["session_id"], "ds_9");
    assert_eq!(out["idempotency_key"], KEY);
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    let pre = "--authority console --profile pdk --output json console";
    assert_eq!(lines[0], format!("{pre} dev sessions show ds_9"));
    assert!(
        lines[1].starts_with(&format!("{pre} packages upload ")),
        "{argv}"
    );
    assert_eq!(
        lines[2],
        format!(
            "{pre} dev deployments create ds_9 {PLUGIN_DIGEST} --target nd_1 --kind plugin --idempotency-key {KEY}"
        )
    );
    assert_eq!(lines.len(), 5, "{argv}");
    assert!(
        !argv.contains("sessions create") && !argv.contains("sessions start"),
        "attach only"
    );
    assert!(!argv.contains("--instance"), "a plugin names no instance");
}

/// ALLOW: without `--idempotency-key` a fresh key goes out and is reported.
#[test]
fn a_generated_key_is_reported() {
    let d = scratch("key");
    let ctl = ctl_stub(
        &d,
        SESSION,
        r#"{"deployment_job_id": "dj_7", "state": "completed", "devices": [{"node_id": "nd_1", "state": "active", "installation_id": "in_4"}]}"#,
        "",
    );
    let out = run(&args(fixture(PLUGIN), ctl, None, None)).unwrap();
    let key = out["idempotency_key"].as_str().unwrap().to_owned();
    assert!(
        key.starts_with("nvsp-dev-") && nv_stx_mgmt_api::package::idempotency(&key).is_ok(),
        "{key}"
    );
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    assert!(argv.contains(&format!("--idempotency-key {key}")), "{argv}");
}

/// DENY: a session that is not attachable (not active, not pinning the card, not permitting deployments, or not
/// readable) is refused with nothing done: no upload, no create, and never a session create or start.
#[test]
fn an_unattachable_session_is_refused_with_nothing_done() {
    let problem = r#"{"type": "urn:nv-stx:problem:not_found", "status": 404, "code": "not_found"}"#;
    for (name, session, kind) in [
        (
            "created",
            r#"{"session_id": "ds_9", "state": "created", "cards": ["nd_1"], "permitted_operations": ["deployments"]}"#,
            ErrorKind::StateConflict,
        ),
        (
            "stopped",
            r#"{"session_id": "ds_9", "state": "stopped", "cards": ["nd_1"], "permitted_operations": ["deployments"]}"#,
            ErrorKind::StateConflict,
        ),
        (
            "other-card",
            r#"{"session_id": "ds_9", "state": "active", "cards": ["nd_2"], "permitted_operations": ["deployments"]}"#,
            ErrorKind::PermissionDenied,
        ),
        (
            "no-deployments",
            r#"{"session_id": "ds_9", "state": "active", "cards": ["nd_1"], "permitted_operations": ["runs"]}"#,
            ErrorKind::PermissionDenied,
        ),
        ("concealed", problem, ErrorKind::NotFound),
    ] {
        let d = scratch(name);
        let ctl = ctl_stub(&d, session, "", "");
        let f = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap_err();
        assert_eq!(
            (f.kind, f.effect),
            (kind, Effect::None),
            "{name}: {}",
            f.detail
        );
        let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
        assert_eq!(
            argv.lines().count(),
            1,
            "{name}: only the session read: {argv}"
        );
    }
}

/// DENY: a core package, and a plugin given `--instance`, are refused before any console call.
#[test]
fn a_core_or_a_plugin_with_an_instance_is_refused_before_any_call() {
    for (name, pkg, instance) in [
        ("core", "valid-unsigned-development.nvx", None),
        ("instance", PLUGIN, Some("cp-023")),
    ] {
        let d = scratch(name);
        let ctl = ctl_stub(&d, SESSION, "", "");
        let f = run(&args(fixture(pkg), ctl, instance, Some(KEY))).unwrap_err();
        assert_eq!(f.effect, Effect::None, "{name}: {}", f.detail);
        assert!(!d.join("ctl.argv").exists(), "{name}: no console call");
    }
}

/// DENY: the console's refusal of the create is nothing done with its kind; a failed install is a state conflict;
/// an install still running at the limit is outcome unknown naming the re-read command.
#[test]
fn refusal_failure_and_timeout_are_reported_by_kind() {
    let refused = r#"{"type": "urn:nv-stx:problem:permission_denied", "status": 403, "code": "permission_denied"}"#;
    let failed = r#"{"deployment_job_id": "dj_7", "state": "failed", "devices": [{"node_id": "nd_1", "state": "failed", "error_code": "EXT_PACKAGE_REJECTED"}]}"#;
    let running = r#"{"deployment_job_id": "dj_7", "state": "running", "devices": [{"node_id": "nd_1", "state": "installing"}]}"#;
    for (name, create, kind, effect) in [
        (
            "refused",
            refused,
            ErrorKind::PermissionDenied,
            Effect::None,
        ),
        ("failed", failed, ErrorKind::StateConflict, Effect::None),
        (
            "running",
            running,
            ErrorKind::OutcomeUnknown,
            Effect::Unknown,
        ),
    ] {
        let d = scratch(name);
        let ctl = ctl_stub(&d, SESSION, create, running);
        let mut a = args(fixture(PLUGIN), ctl, None, Some(KEY));
        a.wait_s = 1;
        let f = run(&a).unwrap_err();
        assert_eq!((f.kind, f.effect), (kind, effect), "{name}: {}", f.detail);
        if name == "running" {
            assert!(
                f.detail
                    .contains("nv-stxctl console dev deployments show ds_9 dj_7"),
                "{}",
                f.detail
            );
        }
    }
}

/// A lost create answer is outcome unknown with the replay command, which repeats the session form and the key.
#[test]
fn a_lost_create_answer_is_outcome_unknown_with_the_replay() {
    let d = scratch("lost");
    let ctl = ctl_stub(&d, SESSION, "", "");
    let f = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown)
    );
    assert!(
        f.detail.contains(&format!(
            "nv-stx-plugin dev --session ds_9 --target nd_1 --deploy {} --idempotency-key {KEY}",
            fixture(PLUGIN).display()
        )),
        "{}",
        f.detail
    );
}

/// 40c MAJOR: a plugin install the card staged and never activated ends with its row `installed`, the card's own
/// state. ALLOW: the poll stops at the `completed` job and the summary reports `installed` unchanged (never `active`).
#[test]
fn a_plugin_install_the_card_reports_installed_succeeds_as_installed() {
    let d = scratch("installed");
    let done = r#"{"deployment_job_id": "dj_7", "state": "completed", "devices": [{"node_id": "nd_1", "state": "installed", "installation_id": "in_4", "operation_id": "op_5"}]}"#;
    let ctl = ctl_stub(&d, SESSION, done, done);
    let out = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap();
    assert_eq!(
        (
            out["state"].as_str(),
            out["installation_id"].as_str(),
            out["artifact_kind"].as_str()
        ),
        (Some("installed"), Some("in_4"), Some("plugin")),
        "{out}"
    );
}

/// `judge_install`'s table: `active` and, for a plugin, `installed` succeed with the row's state; `installed` for a
/// provider (the card has no such state for one) and a row without its installation are outcome unknown; `failed`
/// is a state conflict.
#[test]
fn judge_install_takes_the_rows_state() {
    let row = |state: &str, id: Option<&str>| {
        let mut v = json!({"node_id": "nd_1", "state": state});
        if let Some(i) = id {
            v["installation_id"] = Value::String(i.to_owned());
        }
        v
    };
    for (state, kind) in [
        ("installed", ArtifactKind::Plugin),
        ("active", ArtifactKind::Plugin),
        ("active", ArtifactKind::Provider),
    ] {
        let s = judge_install("dj_7", PLUGIN_DIGEST, kind, &row(state, Some("in_4")), "r").unwrap();
        assert_eq!(s["state"], state, "{kind}: reported unchanged");
    }
    for (state, kind, id, want) in [
        (
            "installed",
            ArtifactKind::Provider,
            Some("in_4"),
            ErrorKind::OutcomeUnknown,
        ),
        (
            "installed",
            ArtifactKind::Plugin,
            None,
            ErrorKind::OutcomeUnknown,
        ),
        (
            "installing",
            ArtifactKind::Plugin,
            Some("in_4"),
            ErrorKind::OutcomeUnknown,
        ),
        (
            "failed",
            ArtifactKind::Plugin,
            Some("in_4"),
            ErrorKind::StateConflict,
        ),
    ] {
        let f = judge_install("dj_7", PLUGIN_DIGEST, kind, &row(state, id), "r").unwrap_err();
        assert_eq!(f.kind, want, "{state} {kind} {id:?}: {}", f.detail);
    }
}
