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
/// console answers them. DENY: an action other than `stage` or `core_upgrade` is a usage error before any connection.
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

    for bad in ["install", "core-upgrade", "set_state"] {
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
        vec![
            "console",
            "deploy",
            DIGEST,
            "--targets",
            ND,
            "--action",
            "install",
        ],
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
