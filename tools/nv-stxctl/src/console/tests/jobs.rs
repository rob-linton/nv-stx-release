//! `console deploy …` and `console jobs …` (WP-D1-02 slice 1) through the console harness of [`super`]: ALLOW the
//! create with its body, bearer and `Idempotency-Key` (given or generated), and the three reads; DENY a job the console
//! recorded `failed` at create (never exit 0), a console refusal, and every malformed argument before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ND: &str = "nd_00000000000000000000000001";
const DJ: &str = "dj_00000000000000000000000001";
const CREATED: &str = r#"{"deployment_job_id":"dj_00000000000000000000000001","state":"created","devices":[{"node_id":"nd_00000000000000000000000001","state":"desired"}]}"#;
const FAILED: &str = r#"{"deployment_job_id":"dj_00000000000000000000000001","state":"failed","devices":[{"node_id":"nd_00000000000000000000000001","state":"failed","error_code":"DEP_ARTIFACT_DIGEST_MISMATCH"}]}"#;

fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// ALLOW: `console deploy` posts the job with the bearer, the given or a generated `Idempotency-Key` (printed with the
/// replay line) and the one-card body; the three reads send their routes.
#[test]
fn deploy_posts_the_job_with_its_key_and_the_reads_send_their_routes() {
    let f = Fixture::new("jobs");
    let key = "ik_test_deploy_000000001";
    for (given, want_key) in [(Some(key), Some(key)), (None, None)] {
        let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
        let mut argv = vec!["console", "deploy", DIGEST, "--targets", ND];
        if let Some(k) = given {
            argv.extend(["--idempotency-key", k]);
        }
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, format!("{CREATED}\n"));
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with("POST /v1/system/deployment-jobs HTTP/1.1"),
            "{head}"
        );
        assert!(
            head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
            "{head}"
        );
        let sent_key = head
            .lines()
            .find_map(|l| l.strip_prefix("Idempotency-Key: "))
            .unwrap()
            .to_owned();
        match want_key {
            Some(k) => assert_eq!(sent_key, k),
            None => assert!(
                sent_key.starts_with("ik_") && sent_key.len() == 29,
                "{sent_key}"
            ),
        }
        assert!(
            err.contains(&format!("idempotency key: {sent_key}")),
            "{err}"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"artifact": DIGEST, "targets": {"devices": [ND]}, "action": "stage"})
        );
    }
    for (verb, line) in [
        (
            vec!["console", "jobs", "list"],
            "GET /v1/system/deployment-jobs HTTP/1.1".to_owned(),
        ),
        (
            vec!["console", "jobs", "show", DJ],
            format!("GET /v1/system/deployment-jobs/{DJ} HTTP/1.1"),
        ),
        (
            vec!["console", "jobs", "devices", DJ],
            format!("GET /v1/system/deployment-jobs/{DJ}/devices HTTP/1.1"),
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, CREATED)]);
        let (code, _, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(head.starts_with(&line), "{head}");
        assert!(!head.contains("Idempotency-Key"), "{head}");
        assert!(body.is_empty());
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// WP-D1-02 task 6. ALLOW: `console deploy <core> --action core_upgrade` posts the `core_upgrade` action (the replay
/// line names it), and `console jobs devices` prints the card's state, wait reason, code and `upgrade_id` as the
/// console answers them. DENY: an unknown action, or a plugin-installation action without its own flags, is a usage
/// error before any connection.
#[test]
fn deploy_core_upgrade_posts_its_action_and_the_devices_read_shows_the_upgrade() {
    const WAITING: &str = r#"{"items":[{"node_id":"nd_00000000000000000000000001","state":"waiting","wait_reason":"channel_unavailable","error_code":"ERR_OUTCOME_UNKNOWN","upgrade_id":"op_00000000000000000000000001","attempt":1,"verified_bytes":10}]}"#;
    let f = Fixture::new("jobs-core");
    let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
    let (code, _, err) = f.call(
        &f.pin,
        &[
            "console",
            "deploy",
            DIGEST,
            "--targets",
            ND,
            "--action",
            "core_upgrade",
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("--action core_upgrade"), "{err}");
    let (_, body) = sent(&got.recv().unwrap());
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"artifact": DIGEST, "targets": {"devices": [ND]}, "action": "core_upgrade"})
    );

    let got = serve_script(&f.l, &f.cfg, vec![(200, WAITING)]);
    let (code, out, err) = f.call(&f.pin, &["console", "jobs", "devices", DJ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(r#""upgrade_id":"op_00000000000000000000000001""#)
            && out.contains(r#""error_code":"ERR_OUTCOME_UNKNOWN""#)
            && out.contains(r#""wait_reason":"channel_unavailable""#),
        "{out}"
    );
    let _ = got.recv().unwrap();

    // (a bare `install` is the plugin form since S2.6, no longer a usage error)
    for bad in ["core-upgrade", "set_state"] {
        let (code, _, err) = f.call(
            &f.pin,
            &[
                "console",
                "deploy",
                DIGEST,
                "--targets",
                ND,
                "--action",
                bad,
            ],
        );
        assert_eq!(code, EXIT_USAGE, "{bad}: {err}");
        assert!(no_connection(&f.l), "{bad} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

const IN: &str = "in_00000000000000000000000001";

/// Runs `console deploy DIGEST --targets ND <extra>` against a console answering 201, checks it exits 0 and returns
/// the stderr and the body sent.
fn deploy_sent(f: &Fixture, extra: &[&str]) -> (String, serde_json::Value) {
    let got = serve_script(&f.l, &f.cfg, vec![(201, CREATED)]);
    let mut argv = vec!["console", "deploy", DIGEST, "--targets", ND];
    argv.extend(extra);
    let (code, _, err) = f.call(&f.pin, &argv);
    assert_eq!(code, 0, "{extra:?}: {err}");
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/system/deployment-jobs HTTP/1.1")
            && head.contains("\r\nIdempotency-Key: "),
        "{head}"
    );
    (err, serde_json::from_str(&body).unwrap())
}

/// S2.6 (XO MAJOR M2, 17 Nov). ALLOW: `--action install` without `--instance` posts the card's plugin form, a `create`
/// with no `target_instance` member at all (never an empty one). It is the same JSON the console's
/// `a_plugin_release_installs_by_the_plugin_form_and_a_provider_keeps_its_instance` (services/nv-stx-console
/// `api/jobs/tests/install.rs`) drives to `active` against the card double that follows the agent's plugin form. The
/// replay line repeats no `--instance`.
#[test]
fn deploy_install_without_an_instance_posts_the_plugin_form() {
    let f = Fixture::new("jobs-plugin-form");
    let (err, v) = deploy_sent(&f, &["--action", "install"]);
    assert_eq!(
        v,
        serde_json::json!({
            "artifact": DIGEST, "targets": {"devices": [ND]}, "action": "install",
            "create": {
                "release": {"artifact_digest": DIGEST},
                "expected_generation": "0", "desired_state": "active",
            },
        })
    );
    assert!(v["create"].get("target_instance").is_none(), "{v}");
    assert!(err.contains("--action install --idempotency-key "), "{err}");
    assert!(!err.contains("--instance"), "{err}");
}

/// WP-D1-14 (S2.14). ALLOW: `install`, `update` and `set_state` each post exactly the console's create body (the
/// console's own `install_body` and `set_state_body` shapes): the card's v1 `InstallationCreate` at generation `"0"`
/// or the given one as a decimal string, or the installation, its desired state and the revision as the ETag `"r<n>"`
/// whichever of `3`, `r3` or `"r3"` was given; the replay line repeats every flag.
#[test]
fn deploy_plugin_actions_post_the_consoles_bodies() {
    let f = Fixture::new("jobs-plugin");
    let (err, v) = deploy_sent(&f, &["--action", "install", "--instance", "cp-023"]);
    assert_eq!(
        v,
        serde_json::json!({
            "artifact": DIGEST, "targets": {"devices": [ND]}, "action": "install",
            "create": {
                "release": {"artifact_digest": DIGEST}, "target_instance": "cp-023",
                "expected_generation": "0", "desired_state": "active",
            },
        })
    );
    assert!(
        err.contains("--action install --instance cp-023 --idempotency-key "),
        "{err}"
    );

    let (err, v) = deploy_sent(
        &f,
        &[
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "12",
            "--idempotency-key",
            "ik_test_update_000000001",
        ],
    );
    assert_eq!(
        v,
        serde_json::json!({
            "artifact": DIGEST, "targets": {"devices": [ND]}, "action": "update",
            "create": {
                "release": {"artifact_digest": DIGEST}, "target_instance": "cp-023",
                "expected_generation": "12", "desired_state": "active",
            },
        })
    );
    assert!(
        err.contains(
            "--action update --instance cp-023 --expected-generation 12 --idempotency-key ik_test_update_000000001)"
        ),
        "{err}"
    );

    for (rev, desired) in [("3", "disabled"), ("r3", "enabled"), ("\"r3\"", "disabled")] {
        let (err, v) = deploy_sent(
            &f,
            &[
                "--action",
                "set_state",
                "--installation",
                IN,
                "--desired",
                desired,
                "--if-match",
                rev,
            ],
        );
        assert_eq!(
            v,
            serde_json::json!({
                "artifact": DIGEST, "targets": {"devices": [ND]}, "action": "set_state",
                "installation_id": IN, "desired_state": desired, "expected_revision": "\"r3\"",
            }),
            "{rev}"
        );
        assert!(
            err.contains(&format!(
                "--action set_state --installation {IN} --desired {desired} --if-match r3 --idempotency-key "
            )),
            "{err}"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// WP-D1-14 (S2.14). DENY: each plugin-installation refusal is a usage error before any connection, with nothing sent:
/// a flag of another action, a missing flag, a malformed installation ID, instance, generation, desired state or
/// revision, and more than one target.
#[test]
fn deploy_plugin_action_flags_are_checked_before_any_connection() {
    let f = Fixture::new("jobs-plugin-opts");
    let two = format!("{ND},nd_00000000000000000000000002");
    let long = format!("a{}", "b".repeat(64));
    let base = ["console", "deploy", DIGEST, "--targets", ND];
    let set = |rest: &[&'static str]| -> Vec<&'static str> {
        [
            &[
                "--action",
                "set_state",
                "--installation",
                IN,
                "--desired",
                "disabled",
                "--if-match",
                "r3",
            ][..],
            rest,
        ]
        .concat()
    };
    let bad: Vec<Vec<&str>> = vec![
        // a flag of another action
        vec!["--instance", "cp-023"],
        vec!["--action", "stage", "--instance", "cp-023"],
        vec!["--action", "core_upgrade", "--if-match", "r3"],
        vec!["--action", "core_upgrade", "--desired", "enabled"],
        vec![
            "--action",
            "install",
            "--instance",
            "cp-023",
            "--desired",
            "enabled",
        ],
        vec![
            "--action",
            "install",
            "--instance",
            "cp-023",
            "--expected-generation",
            "1",
        ],
        vec![
            "--action",
            "install",
            "--instance",
            "cp-023",
            "--installation",
            IN,
        ],
        vec![
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "1",
            "--if-match",
            "r3",
        ],
        set(&["--instance", "cp-023"]),
        set(&["--expected-generation", "2"]),
        // a missing flag (an install's --instance is optional: a plugin names none)
        vec!["--action", "update", "--instance", "cp-023"],
        vec!["--action", "update", "--expected-generation", "2"],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "disabled",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--if-match",
            "r3",
        ],
        vec![
            "--action",
            "set_state",
            "--desired",
            "disabled",
            "--if-match",
            "r3",
        ],
        // a malformed value
        vec!["--action", "install", "--instance", "Cp-023"],
        vec!["--action", "install", "--instance", "1cp"],
        vec!["--action", "install", "--instance", "cp_023"],
        vec!["--action", "install", "--instance", &long],
        vec![
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "0",
        ],
        vec![
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "01",
        ],
        vec![
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "-1",
        ],
        vec![
            "--action",
            "update",
            "--instance",
            "cp-023",
            "--expected-generation",
            "9007199254740991",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            "in_x",
            "--desired",
            "disabled",
            "--if-match",
            "r3",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            ND,
            "--desired",
            "disabled",
            "--if-match",
            "r3",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "removed",
            "--if-match",
            "r3",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "active",
            "--if-match",
            "r3",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "disabled",
            "--if-match",
            "r0",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "disabled",
            "--if-match",
            "\"3\"",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "disabled",
            "--if-match",
            "r3\r\nX: y",
        ],
        vec![
            "--action",
            "set_state",
            "--installation",
            IN,
            "--desired",
            "disabled",
            "--if-match",
            "W/\"r3\"",
        ],
    ];
    for extra in &bad {
        let mut argv = base.to_vec();
        argv.extend(extra);
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, EXIT_USAGE, "{extra:?}: {err}");
        assert!(out.is_empty(), "{extra:?}");
        assert!(no_connection(&f.l), "{extra:?} connected");
    }
    // more than one target, with an action that is otherwise whole
    let argv = [
        &["console", "deploy", DIGEST, "--targets", &two][..],
        &["--action", "install", "--instance", "cp-023"][..],
    ]
    .concat();
    let (code, _, err) = f.call(&f.pin, &argv);
    assert_eq!(code, EXIT_USAGE, "{err}");
    assert!(no_connection(&f.l), "two targets connected");
    // the new flags belong to `console deploy` only
    for verb in [
        vec!["console", "jobs", "list", "--instance", "cp-023"],
        vec!["console", "jobs", "list", "--installation", IN],
        vec!["console", "jobs", "list", "--desired", "enabled"],
        vec!["console", "jobs", "list", "--expected-generation", "1"],
    ] {
        let (code, _, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a job the console recorded `failed` at create exits non-zero, naming the code and that nothing was sent to the
/// card; a console refusal (a read-only administrator's 403) exits by its problem.
#[test]
fn a_job_refused_at_create_or_a_refused_request_never_exits_zero() {
    const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Denied.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
    let f = Fixture::new("jobs-refused");
    let got = serve_script(&f.l, &f.cfg, vec![(201, FAILED)]);
    let (code, out, err) = f.call(&f.pin, &["console", "deploy", DIGEST, "--targets", ND]);
    assert_ne!(code, 0, "{err}");
    assert!(out.contains("DEP_ARTIFACT_DIGEST_MISMATCH"), "{out}");
    assert!(err.contains("nothing was sent to the card"), "{err}");
    let _ = got.recv().unwrap();

    let got = serve_script(&f.l, &f.cfg, vec![(403, DENIED)]);
    let (code, _, err) = f.call(&f.pin, &["console", "deploy", DIGEST, "--targets", ND]);
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("HTTP 403"), "{err}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: every malformed argument is a usage error before any connection.
#[test]
fn job_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("jobs-opts");
    let two = format!("{ND},nd_00000000000000000000000002");
    let bad: Vec<Vec<&str>> = vec![
        vec!["console", "deploy", "sha256:XYZ", "--targets", ND],
        vec!["console", "deploy", "md5:00", "--targets", ND],
        vec!["console", "deploy", DIGEST],
        vec!["console", "deploy", DIGEST, "--targets", "nd_x"],
        vec!["console", "deploy", DIGEST, "--targets", &two],
        // (a bare `--action install` is the plugin form since S2.6: deploy_install_without_an_instance_posts_the_plugin_form)
        vec![
            "console",
            "deploy",
            DIGEST,
            "--targets",
            ND,
            "--idempotency-key",
            "short",
        ],
        vec!["console", "jobs", "show", "dj_x"],
        vec!["console", "jobs", "show", "../registered-devices"],
        vec!["console", "jobs", "devices"],
        vec!["console", "jobs", "cancel", DJ],
        vec!["console", "jobs", "list", "--targets", ND],
        vec![
            "console",
            "devices",
            "list",
            "--idempotency-key",
            "ik_test_deploy_000000001",
        ],
    ];
    for verb in &bad {
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

const RUNNING: &str = r#"{"deployment_job_id":"dj_00000000000000000000000001","state":"running","devices":[{"node_id":"nd_00000000000000000000000001","state":"downloading"}]}"#;
const COMPLETED: &str = r#"{"deployment_job_id":"dj_00000000000000000000000001","state":"completed","devices":[{"node_id":"nd_00000000000000000000000001","state":"staged"}]}"#;
const FAILED_LATER: &str = r#"{"deployment_job_id":"dj_00000000000000000000000001","state":"failed","devices":[{"node_id":"nd_00000000000000000000000001","state":"failed","error_code":"DEP_ARTIFACT_DIGEST_MISMATCH"}]}"#;

/// WP-D1-14 task 3. ALLOW: `console deploy … --wait` creates the job, then reads `GET /v1/system/deployment-jobs/{dj}`
/// until it is `completed`, prints that final job and exits 0. DENY: a job that ends `failed` exits by its card's
/// `error_code` (never 0, and the same exit a create-time refusal of that code gives).
#[test]
fn deploy_wait_polls_the_job_to_its_terminal_state() {
    let f = Fixture::new("jobs-wait");
    let got = serve_script(
        &f.l,
        &f.cfg,
        vec![(201, CREATED), (200, RUNNING), (200, COMPLETED)],
    );
    let (code, out, err) = f.call(
        &f.pin,
        &["console", "deploy", DIGEST, "--targets", ND, "--wait=30"],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{COMPLETED}\n"));
    assert!(
        err.contains(&format!("deployment job {DJ} created")),
        "{err}"
    );
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/system/deployment-jobs HTTP/1.1"),
        "{head}"
    );
    for _ in 0..2 {
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("GET /v1/system/deployment-jobs/{DJ} HTTP/1.1")),
            "{head}"
        );
        assert!(!head.contains("Idempotency-Key"), "{head}");
        assert!(body.is_empty());
    }
    // the same card error as a create-time refusal gives the same exit
    let refused = serve_script(&f.l, &f.cfg, vec![(201, FAILED)]);
    let (refused_code, _, _) = f.call(&f.pin, &["console", "deploy", DIGEST, "--targets", ND]);
    drop(refused);
    let _g = serve_script(&f.l, &f.cfg, vec![(201, CREATED), (200, FAILED_LATER)]);
    let (code, out, err) = f.call(
        &f.pin,
        &["console", "deploy", DIGEST, "--targets", ND, "--wait"],
    );
    assert_ne!(code, 0, "{err}");
    assert_eq!(code, refused_code, "{err}");
    assert_eq!(out, format!("{FAILED_LATER}\n"));
    let _ = std::fs::remove_dir_all(&f.d);
}

/// WP-D1-14 task 3. DENY: a job still running at the `--wait` limit is `outcome_unknown` (12), never 0, and names the
/// job to read; `--wait` on another console verb, twice, or outside 1..=3600 s is a usage error before any connection.
#[test]
fn deploy_wait_is_bounded_and_belongs_to_deploy() {
    let f = Fixture::new("jobs-wait-bound");
    let _g = serve_script(
        &f.l,
        &f.cfg,
        vec![(201, CREATED), (200, RUNNING), (200, RUNNING)],
    );
    let (code, _, err) = f.call(
        &f.pin,
        &["console", "deploy", DIGEST, "--targets", ND, "--wait=1"],
    );
    assert_eq!(code, 12, "{err}");
    assert!(err.contains(&format!("console jobs show {DJ}")), "{err}");
    for argv in [
        &["console", "jobs", "list", "--wait"][..],
        &[
            "console",
            "deploy",
            DIGEST,
            "--targets",
            ND,
            "--wait",
            "--wait=5",
        ],
        &["console", "deploy", DIGEST, "--targets", ND, "--wait=0"],
        &["console", "deploy", DIGEST, "--targets", ND, "--wait=3601"],
        &["console", "deploy", DIGEST, "--targets", ND, "--wait=+5"],
    ] {
        let (code, _, err) = f.call(&f.pin, argv);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(no_connection(&f.l), "{argv:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S1.10 slice 2. ALLOW: `console deploy <native-dependency> --action service_upgrade` posts exactly
/// `{artifact, targets: {devices: [nd]}, action: "service_upgrade"}` (no member of another action), and the replay line
/// names the action. DENY: a flag of another action beside it, a misspelt action or a second target is a usage error
/// before any connection, with nothing sent.
#[test]
fn deploy_service_upgrade_posts_its_action_and_refuses_foreign_flags() {
    let f = Fixture::new("jobs-service-upgrade");
    let (err, v) = deploy_sent(&f, &["--action", "service_upgrade"]);
    assert_eq!(
        v,
        serde_json::json!({"artifact": DIGEST, "targets": {"devices": [ND]}, "action": "service_upgrade"})
    );
    assert!(
        err.contains("--action service_upgrade --idempotency-key "),
        "{err}"
    );
    let two = format!("{ND},nd_00000000000000000000000002");
    let su = ["--targets", ND, "--action", "service_upgrade"];
    let bad: Vec<Vec<&str>> = vec![
        [&su[..], &["--instance", "cp-023"]].concat(),
        [&su[..], &["--expected-generation", "1"]].concat(),
        [&su[..], &["--if-match", "r3"]].concat(),
        vec!["--targets", ND, "--action", "service-upgrade"],
        vec!["--targets", &two, "--action", "service_upgrade"],
    ];
    for extra in &bad {
        let mut argv = vec!["console", "deploy", DIGEST];
        argv.extend(extra);
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, EXIT_USAGE, "{extra:?}: {err}");
        assert!(out.is_empty(), "{extra:?}");
        assert!(no_connection(&f.l), "{extra:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
