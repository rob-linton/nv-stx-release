//! `console profile deploy …` and `console profile show …` (WP-D1-02 task 8) through the console harness of [`super`]:
//! ALLOW the create with its body (the installs in the order given), bearer and `Idempotency-Key`, and the read; DENY
//! every malformed argument before any connection.

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const A: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const B: &str = "sha256:ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const ND: &str = "nd_00000000000000000000000001";
const DJ: &str = "dj_00000000000000000000000001";
const RUNNING: &str = r#"{"id":"dj_00000000000000000000000001","state":"running","device":"nd_00000000000000000000000001","steps":[]}"#;

fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// ALLOW: `console profile deploy` posts the profile with the bearer, the given `Idempotency-Key` (printed with the
/// replay line) and the installs in the order given; `console profile show` reads its route.
#[test]
fn profile_deploy_posts_the_pinned_set_and_show_reads_it() {
    let f = Fixture::new("profiles");
    let key = "ik_test_profile_00000001";
    let got = serve_script(&f.l, &f.cfg, vec![(201, RUNNING)]);
    let (code, out, err) = f.call(
        &f.pin,
        &[
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            &format!("{B}=cp-024"),
            "--install",
            &format!("{A}=cp-023"),
            "--idempotency-key",
            key,
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{RUNNING}\n"));
    assert!(err.contains(&format!("idempotency key: {key}")), "{err}");
    let (head, body) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with("POST /v1/system/profile-deployments HTTP/1.1"),
        "{head}"
    );
    assert!(
        head.contains("\r\nAuthorization: Bearer nvx1a_adminsecret"),
        "{head}"
    );
    assert!(
        head.contains(&format!("\r\nIdempotency-Key: {key}")),
        "{head}"
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "targets": {"devices": [ND]},
            "installs": [
                {"artifact": B, "target_instance": "cp-024"},
                {"artifact": A, "target_instance": "cp-023"},
            ],
        })
    );

    let got = serve_script(&f.l, &f.cfg, vec![(200, RUNNING)]);
    let (code, out, err) = f.call(&f.pin, &["console", "profile", "show", DJ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("{RUNNING}\n"));
    let (head, _) = sent(&got.recv().unwrap());
    assert!(
        head.starts_with(&format!("GET /v1/system/profile-deployments/{DJ} HTTP/1.1")),
        "{head}"
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S2.6 (XO MAJOR M2, 17 Nov). ALLOW: `--install <digest>` without `=<instance>` is a plugin member: the posted
/// member carries no `target_instance` at all, beside a provider member that names its instance, in the order given;
/// the replay line repeats each as given. The console's profile test
/// `a_profile_installs_a_plugin_member_by_the_plugin_form` (services/nv-stx-console `api/jobs/tests/profile.rs`) drives
/// such a member to `active`.
#[test]
fn profile_deploy_posts_a_plugin_member_without_an_instance() {
    let f = Fixture::new("profiles-plugin");
    let key = "ik_test_profile_00000002";
    let got = serve_script(&f.l, &f.cfg, vec![(201, RUNNING)]);
    let (code, _, err) = f.call(
        &f.pin,
        &[
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            B,
            "--install",
            &format!("{A}=cp-023"),
            "--idempotency-key",
            key,
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains(&format!(
            "--install {B} --install {A}=cp-023 --idempotency-key {key}"
        )),
        "{err}"
    );
    let (_, body) = sent(&got.recv().unwrap());
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v,
        serde_json::json!({
            "targets": {"devices": [ND]},
            "installs": [
                {"artifact": B},
                {"artifact": A, "target_instance": "cp-023"},
            ],
        })
    );
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY, before any connection (exit 2): no device, a malformed device, no install, an empty instance after `=`, a
/// malformed digest or instance, a malformed key, `show` of a non-`dj_` ID or with `deploy`'s flags, and
/// `--device`/`--install` given to another verb.
#[test]
fn profile_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("profiles-deny");
    let good = format!("{A}=cp-023");
    let bad_digest = "sha256:XYZ=cp-023".to_owned();
    let bad_instance = format!("{A}=Not-An-Instance");
    let no_eq = format!("{A}=");
    for argv in [
        vec!["console", "profile", "deploy", "--install", &good],
        vec![
            "console",
            "profile",
            "deploy",
            "--device",
            "nd_x",
            "--install",
            &good,
        ],
        vec!["console", "profile", "deploy", "--device", ND],
        vec![
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            &no_eq,
        ],
        vec![
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            &bad_digest,
        ],
        vec![
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            &bad_instance,
        ],
        vec![
            "console",
            "profile",
            "deploy",
            "--device",
            ND,
            "--install",
            &good,
            "--idempotency-key",
            "short",
        ],
        vec![
            "console",
            "profile",
            "show",
            "nd_00000000000000000000000001",
        ],
        vec!["console", "profile", "show", DJ, "--device", ND],
        vec!["console", "profile"],
        vec!["console", "jobs", "list", "--device", ND],
        vec!["console", "jobs", "list", "--install", &good],
    ] {
        let (code, out, err) = f.call(&f.pin, &argv);
        assert_eq!(code, EXIT_USAGE, "{argv:?}: {err}");
        assert!(out.is_empty(), "{argv:?}");
        assert!(no_connection(&f.l), "{argv:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
