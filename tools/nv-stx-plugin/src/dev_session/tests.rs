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
        bucket: Some(binding::Bucket::parse("ns_1/bk_1").unwrap()),
        deadline_ms: Some(50),
        config: None,
        cluster: v(&["--profile", "cl"]),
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

/// A `nv-stxctl` stub answering `sessions show` with `session` and the create with `create`, then `shows` in turn;
/// the binding calls take [`BOUND`]'s answers.
fn ctl_stub(d: &Path, session: &str, create: &str, show: &str) -> String {
    stub(
        d,
        "ctl",
        &format!(
            "case \"$*\" in *'sessions show'*) echo '{session}';; *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{create}';; *'deployments show'*) echo '{show}';; {} esac",
            binding_arms(d, BOUND)
        ),
    )
}

/// A completed install of the plugin on nd_1 as `in_4`.
const INSTALLED: &str = r#"{"deployment_job_id": "dj_7", "state": "completed", "devices": [{"node_id": "nd_1", "state": "active", "installation_id": "in_4"}]}"#;

/// The binding calls' shell answers: the create's, the enable's and the read's.
struct Binding<'a> {
    create: &'a str,
    enable: &'a str,
    get: &'a str,
}

/// The card binds, enables and reads `active`.
const BOUND: Binding<'static> = Binding {
    create: r#"echo '{"binding_id": "bd_5", "generation": "1"}'"#,
    enable: r#"echo '{"binding_id": "bd_5", "generation": "2"}'"#,
    get: r#"echo '{"binding_id": "bd_5", "generation": "2", "effective_state": "active"}'"#,
};

/// The `case` arms of the binding calls. The create's arm first keeps a copy of its `--file` body in `<d>/body.json`
/// and the file's mode in `<d>/body.mode`.
fn binding_arms(d: &Path, b: Binding<'_>) -> String {
    let d = d.display();
    format!(
        "*'plugin_bindings.create'*) p=; for x in \"$@\"; do if [ \"$p\" = --file ]; then cp \"$x\" '{d}/body.json'; \
         stat -c %a \"$x\" > '{d}/body.mode'; fi; p=$x; done; {};; *'plugin_bindings.enable'*) {};; \
         *'plugin_bindings.get'*) {};;",
        b.create, b.enable, b.get
    )
}

/// A `nv-stxctl` stub whose install completes at once and whose binding calls answer `b`.
fn bind_stub(d: &Path, b: Binding<'_>) -> String {
    stub(
        d,
        "ctl",
        &format!(
            "case \"$*\" in *'sessions show'*) echo '{SESSION}';; *'packages upload'*) exit 0;; \
             *'deployments create'*) echo '{INSTALLED}';; {} esac",
            binding_arms(d, b)
        ),
    )
}

/// The cluster calls' prefix (`--cluster-profile cl`).
const CLUSTER: &str = "--authority cluster --profile cl --output json api call";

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
        "--bucket",
        "ns_1/bk_1",
        "--deadline-ms",
        "250",
        "--config",
        "/k/s.json",
        "--cluster-profile",
        "cl",
    ]))
    .unwrap();
    assert_eq!(a.config.as_deref(), Some(Path::new("/k/s.json")));
    assert_eq!(
        (a.session.as_str(), a.target.as_str(), a.wait_s),
        ("ds_9", "nd_1", 30)
    );
    assert_eq!(a.tools.console, v(&["--profile", "pdk"]));
    assert_eq!(
        a.bucket.as_ref().map(ToString::to_string).as_deref(),
        Some("ns_1/bk_1")
    );
    assert_eq!(
        (a.deadline_ms, a.cluster.clone()),
        (Some(250), v(&["--profile", "cl"]))
    );
    // the explicit cluster form passes through as nv-stxctl's own options
    let e = parse(&v(&[
        "--session",
        "ds_9",
        "--target",
        "nd_1",
        "--deploy",
        "p",
        "--bucket",
        "ns_1/bk_1",
        "--cluster-endpoint",
        "https://c:8443",
        "--cluster-ca-file",
        "/k/mk.pem",
        "--cluster-token-file",
        "/k/t",
    ]))
    .unwrap();
    assert_eq!(
        e.cluster,
        v(&[
            "--endpoint",
            "https://c:8443",
            "--ca-file",
            "/k/mk.pem",
            "--token-file",
            "/k/t"
        ])
    );
    // a provider names its instance and binds no bucket
    let p = parse(&v(&[
        "--session",
        "ds_9",
        "--target",
        "nd_1",
        "--deploy",
        "p",
        "--instance",
        "cp-023",
    ]))
    .unwrap();
    assert_eq!((p.bucket, p.cluster.len()), (None, 0));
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
        // each with a valid bucket binding, so that it is refused for its own reason
        let mut bad = bad;
        bad.extend(["--bucket", "ns_1/bk_1", "--cluster-profile", "cl"]);
        assert!(parse(&v(&bad)).is_err(), "{bad:?}");
    }
}

/// DENY (XO ruling, S2.6): a plugin's `--bucket` is required, and refused when malformed; the binding is a cluster call,
/// so it needs the cluster profile or all three explicit cluster flags; a provider (`--instance`) binds no bucket, and
/// `--deadline-ms` is 1-30000. Each is refused by the parse, before anything is read or sent.
#[test]
fn a_missing_bucket_is_refused_before_anything_is_done() {
    let base = ["--session", "ds_9", "--target", "nd_1", "--deploy", "p"];
    for (name, extra, says) in [
        ("no bucket", vec!["--cluster-profile", "cl"], "--bucket"),
        (
            "no bucket nor cluster",
            vec!["--profile", "pdk"],
            "--bucket",
        ),
        (
            "bucket without its namespace",
            vec!["--bucket", "bk_1", "--cluster-profile", "cl"],
            "--bucket",
        ),
        (
            "bucket not bk_",
            vec!["--bucket", "ns_1/nd_1", "--cluster-profile", "cl"],
            "--bucket",
        ),
        (
            "no cluster flags",
            vec!["--bucket", "ns_1/bk_1"],
            "--cluster-profile",
        ),
        (
            "explicit cluster without a token file",
            vec![
                "--bucket",
                "ns_1/bk_1",
                "--cluster-endpoint",
                "https://c",
                "--cluster-ca-file",
                "/k/mk.pem",
            ],
            "--cluster-profile",
        ),
        (
            "provider with a bucket",
            vec![
                "--instance",
                "cp-023",
                "--bucket",
                "ns_1/bk_1",
                "--cluster-profile",
                "cl",
            ],
            "--bucket",
        ),
        (
            "provider with cluster flags",
            vec!["--instance", "cp-023", "--cluster-profile", "cl"],
            "--cluster-profile",
        ),
        (
            "provider with binding settings",
            vec!["--instance", "cp-023", "--config", "/k/s.json"],
            "--config",
        ),
        (
            "deadline 0",
            vec![
                "--bucket",
                "ns_1/bk_1",
                "--cluster-profile",
                "cl",
                "--deadline-ms",
                "0",
            ],
            "--deadline-ms",
        ),
        (
            "deadline above 30000",
            vec![
                "--bucket",
                "ns_1/bk_1",
                "--cluster-profile",
                "cl",
                "--deadline-ms",
                "30001",
            ],
            "--deadline-ms",
        ),
    ] {
        let mut argv = base.to_vec();
        argv.extend(extra);
        let e = parse(&v(&argv)).unwrap_err();
        assert!(e.contains(says), "{name}: {e}");
    }
}

/// DENY: a plugin with a `sync` hook (the fixture's `put.admit`) and no `--deadline-ms` is refused after the local
/// verify and before any call: its binding could not be sent.
#[test]
fn a_sync_hook_without_a_deadline_is_refused_before_any_call() {
    let d = scratch("nodeadline");
    let ctl = ctl_stub(&d, SESSION, INSTALLED, "");
    let mut a = args(fixture(PLUGIN), ctl, None, Some(KEY));
    a.deadline_ms = None;
    let f = run(&a).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::InvalidArgument, Effect::None),
        "{}",
        f.detail
    );
    assert!(f.detail.contains("put.admit") && f.detail.contains("--deadline-ms"));
    assert!(!d.join("ctl.argv").exists(), "no console or cluster call");
}

/// ALLOW (task 3): a plugin package is verified, the session attached (read, never created), the package uploaded and
/// the install created through `D/deployments` in the plugin form (`--kind plugin`, no `--instance`) with the given key,
/// then read back until the target's row is `active` with its installation. Then (S2.6) the installation is bound to
/// `--bucket` at cluster authority: the create carries the installation, the release digest and the manifest's four
/// hooks as subscriptions (the sync one with `--deadline-ms`, the others with none) in a 0600 file removed after the
/// call, the enable follows, and the read sees `active`.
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
             \"nd_1\", \"state\": \"active\", \"installation_id\": \"in_4\"}}]}}'; fi;; {arms} esac",
            n = n.display(),
            arms = binding_arms(&d, BOUND)
        ),
    );
    let out = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap();
    assert_eq!(out["state"], "active");
    assert_eq!(out["installation_id"], "in_4");
    assert_eq!(out["artifact"], PLUGIN_DIGEST);
    assert_eq!(out["artifact_kind"], "plugin");
    assert_eq!(out["session_id"], "ds_9");
    assert_eq!(out["idempotency_key"], KEY);
    assert_eq!(out["bucket"], "ns_1/bk_1");
    assert_eq!(out["binding_id"], "bd_5");
    assert_eq!(out["binding_state"], "active");
    assert_eq!(out["binding_generation"], "2");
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
    // S2.6: create, enable and read at cluster authority, each write under a key derived from the run's
    let create = format!("{CLUSTER} namespaces.buckets.plugin_bindings.create ns_1 bk_1 --file ");
    assert!(lines[5].starts_with(&create), "{argv}");
    assert!(
        lines[5].ends_with(&format!(" --idempotency-key {KEY}.bind-create")),
        "{argv}"
    );
    assert_eq!(
        lines[6],
        format!(
            "{CLUSTER} namespaces.buckets.plugin_bindings.enable ns_1 bk_1 bd_5 --idempotency-key {KEY}.bind-enable"
        )
    );
    assert_eq!(
        lines[7],
        format!("{CLUSTER} namespaces.buckets.plugin_bindings.get ns_1 bk_1 bd_5")
    );
    assert_eq!(lines.len(), 8, "{argv}");
    assert!(
        !argv.contains("sessions create") && !argv.contains("sessions start"),
        "attach only"
    );
    assert!(!argv.contains("--instance"), "a plugin names no instance");
    assert!(!argv.contains("buckets.create"), "never creates a bucket");
    // the body: the installation, the release and the manifest's hooks; a private file, gone after the call
    let body: Value =
        serde_json::from_str(&std::fs::read_to_string(d.join("body.json")).unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "installation_id": "in_4",
            "release_digest": PLUGIN_DIGEST,
            "subscriptions": [
                {"hook": "put.admit", "mode": "sync", "required": true, "deadline_ms": 50},
                {"hook": "object.validate", "mode": "job", "required": true},
                {"hook": "object.committed", "mode": "async", "required": false},
                {"hook": "get.completed", "mode": "best-effort", "required": false},
            ],
        })
    );
    assert_eq!(
        std::fs::read_to_string(d.join("body.mode")).unwrap().trim(),
        "600"
    );
    let path = lines[5]
        .strip_prefix(create.as_str())
        .and_then(|r| r.split(' ').next())
        .unwrap();
    assert!(
        !Path::new(path).exists(),
        "{path} is removed after the call"
    );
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

/// S2.6: a binding the card leaves `pending` past `--wait` is outcome unknown (SEAM-20 INV-ERR-14), never success, and
/// names the re-read command; the install and the two binding writes happened.
#[test]
fn a_binding_still_pending_past_the_wait_is_outcome_unknown() {
    let d = scratch("pending");
    let ctl = bind_stub(
        &d,
        Binding {
            get: r#"echo '{"binding_id": "bd_5", "generation": "2", "effective_state": "pending"}'"#,
            ..BOUND
        },
    );
    let mut a = args(fixture(PLUGIN), ctl, None, Some(KEY));
    a.wait_s = 1;
    let f = run(&a).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown),
        "{}",
        f.detail
    );
    assert!(
        f.detail.contains("pending") && f.detail.contains("bd_5"),
        "{}",
        f.detail
    );
    assert!(
        f.detail.contains(
            "re-read: nv-stxctl --authority cluster --profile cl api call namespaces.buckets.plugin_bindings.get \
             ns_1 bk_1 bd_5"
        ),
        "{}",
        f.detail
    );
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    assert!(
        argv.lines()
            .filter(|l| l.contains("plugin_bindings.get"))
            .count()
            >= 2,
        "read until the limit: {argv}"
    );
}

/// S2.6 DENY: the card's refusal of the binding create (a 422 field refusal) or of its enable (the concealed 404 of a
/// bucket the caller does not own) is a failure with the card's kind and code, and nothing after it is called.
#[test]
fn a_binding_refusal_is_a_failure_with_the_cards_code() {
    let concealed = r#"echo '{"type": "urn:nv-stx:problem:not_found", "status": 404, "code": "not_found", "detail_code": "ERR_CONCEALED_NOT_FOUND"}'; exit 5"#;
    let invalid = r#"echo '{"type": "urn:nv-stx:problem:validation_failed", "status": 422, "code": "validation_failed", "detail_code": "MGT_FIELD_INVALID"}'; exit 2"#;
    for (name, b, kind, code, after) in [
        (
            "enable",
            Binding {
                enable: concealed,
                ..BOUND
            },
            ErrorKind::NotFound,
            "ERR_CONCEALED_NOT_FOUND",
            "plugin_bindings.get",
        ),
        (
            "create",
            Binding {
                create: invalid,
                ..BOUND
            },
            ErrorKind::ValidationFailed,
            "MGT_FIELD_INVALID",
            "plugin_bindings.enable",
        ),
    ] {
        let d = scratch(&format!("refused-{name}"));
        let ctl = bind_stub(&d, b);
        let f = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap_err();
        assert_eq!(
            (f.kind, f.effect),
            (kind, Effect::None),
            "{name}: {}",
            f.detail
        );
        assert!(f.detail.contains(code), "{name}: {}", f.detail);
        let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
        assert!(
            !argv.contains(after),
            "{name}: nothing after the refusal: {argv}"
        );
    }
}

/// S2.6 run 14, ALLOW: `--config` carries the binding's settings in the create body as `settings`, one JSON object
/// (pdk-probe's required `mode` and `max_id_len`), canonical (RFC 8785, as storage stores them), next to the unchanged
/// members. Storage's half, that this body is admitted against pdk-probe's packed descriptor and the body without
/// `settings` is refused, is `scc_metadata::descriptor::tests::s26_a_dev_session_bind_body_is_admitted_with_its_settings`
/// in nv-stx-storage. Without `--config` the body has no `settings` member (the whole-body check of
/// `a_plugin_installs_through_the_session_and_polls_to_active`).
#[test]
fn a_config_file_carries_the_bindings_settings_in_the_create_body() {
    let d = scratch("settings");
    let cfg = d.join("settings.json");
    std::fs::write(&cfg, r#"{"mode": "enforce", "max_id_len": 256}"#).unwrap();
    let mut a = args(fixture(PLUGIN), bind_stub(&d, BOUND), None, Some(KEY));
    a.config = Some(cfg);
    let out = run(&a).unwrap();
    assert_eq!(out["binding_state"], "active");
    let raw = std::fs::read_to_string(d.join("body.json")).unwrap();
    assert!(
        raw.contains(r#""settings":{"max_id_len":256,"mode":"enforce"}"#),
        "{raw}"
    );
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        body,
        json!({
            "installation_id": "in_4",
            "release_digest": PLUGIN_DIGEST,
            "settings": {"mode": "enforce", "max_id_len": 256},
            "subscriptions": [
                {"hook": "put.admit", "mode": "sync", "required": true, "deadline_ms": 50},
                {"hook": "object.validate", "mode": "job", "required": true},
                {"hook": "object.committed", "mode": "async", "required": false},
                {"hook": "get.completed", "mode": "best-effort", "required": false},
            ],
        })
    );
}

/// S2.6 run 14, DENY: a `--config` that is not one strict JSON object (an array, not JSON, a duplicate key) is refused
/// before any console or cluster call, naming the option.
#[test]
fn a_config_that_is_not_one_json_object_is_refused_before_any_call() {
    for (name, text) in [
        ("array", "[1]"),
        ("not json", "{mode"),
        ("duplicate key", r#"{"mode": "enforce", "mode": "observe"}"#),
    ] {
        let d = scratch(&format!("badcfg-{}", name.replace(' ', "-")));
        let cfg = d.join("settings.json");
        std::fs::write(&cfg, text).unwrap();
        let mut a = args(fixture(PLUGIN), bind_stub(&d, BOUND), None, Some(KEY));
        a.config = Some(cfg);
        let f = run(&a).unwrap_err();
        assert_eq!(f.kind, ErrorKind::ValidationFailed, "{name}: {}", f.detail);
        assert!(f.detail.contains("--config"), "{name}: {}", f.detail);
        assert!(!d.join("ctl.argv").exists(), "{name}: no call");
    }
}

/// S2.6 run 14, DENY: the card's 422 `MGT_FIELD_INVALID` to a create sent without settings (a release whose binding
/// schema has required fields checks absent settings as `{}`) is still the card's failure, and its text names
/// `--config`; the same refusal of a create that carried settings does not.
#[test]
fn a_settings_refusal_names_config_only_when_none_were_sent() {
    let invalid = r#"echo '{"type": "urn:nv-stx:problem:validation_failed", "status": 422, "code": "validation_failed", "detail_code": "MGT_FIELD_INVALID"}'; exit 2"#;
    for sent in [false, true] {
        let d = scratch(&format!("hint-{sent}"));
        let ctl = bind_stub(
            &d,
            Binding {
                create: invalid,
                ..BOUND
            },
        );
        let mut a = args(fixture(PLUGIN), ctl, None, Some(KEY));
        if sent {
            let cfg = d.join("settings.json");
            std::fs::write(&cfg, r#"{"mode": "enforce"}"#).unwrap();
            a.config = Some(cfg);
        }
        let f = run(&a).unwrap_err();
        assert_eq!(
            (f.kind, f.effect),
            (ErrorKind::ValidationFailed, Effect::None),
            "{}",
            f.detail
        );
        assert!(f.detail.contains("MGT_FIELD_INVALID"), "{}", f.detail);
        assert_eq!(
            f.detail.contains("--config <file.json>"),
            !sent,
            "settings sent {sent}: {}",
            f.detail
        );
    }
}

/// S2.6: an `nv-stxctl` that cannot make the binding read (its usage exit, nothing sent: the read route is not in its
/// registry) ends the step at once as outcome unknown with the re-read command, without waiting out `--wait`.
#[test]
fn a_read_nv_stxctl_cannot_make_is_outcome_unknown_at_once() {
    let d = scratch("noread");
    let ctl = bind_stub(
        &d,
        Binding {
            get: "echo 'nv-stxctl: namespaces.buckets.plugin_bindings.get is not an operation of the registry' >&2; \
                  exit 2",
            ..BOUND
        },
    );
    let f = run(&args(fixture(PLUGIN), ctl, None, Some(KEY))).unwrap_err();
    assert_eq!(
        (f.kind, f.effect),
        (ErrorKind::OutcomeUnknown, Effect::Unknown),
        "{}",
        f.detail
    );
    assert!(
        f.detail.contains("unread") && f.detail.contains("not an operation of the registry"),
        "{}",
        f.detail
    );
    let argv = std::fs::read_to_string(d.join("ctl.argv")).unwrap();
    assert_eq!(
        argv.lines()
            .filter(|l| l.contains("plugin_bindings.get"))
            .count(),
        1,
        "{argv}"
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
