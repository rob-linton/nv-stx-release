//! `console dev deployments …` (S2.6, WP-D1-06 task 6 client slice) through the console harness of [`super`] (the
//! in-process `console-tls-v1` server that records every byte it is sent and answers what the test scripts, with the
//! problem documents the real `nv-stx-console` renders for the same refusals).
//!
//! - ALLOW: create sends `POST /dev/v1/sessions/{ds}/deployments` with the bearer, an `Idempotency-Key` (the one given,
//!   else a generated one, printed on stderr with the replay line) and exactly `artifact_digest`, `artifact_kind`
//!   (`core`, always) and `target`; a 201 exits 0 with the view printed. List and show send `GET …/deployments` and
//!   `GET …/deployments/{dj}` with the bearer, no body and no key.
//! - DENY: a session without the `deployments` operation is `CON_ACTION_NOT_DELEGATED` (4); a card the session did not
//!   pin is `CON_TARGET_MISMATCH` (4); the administrator without `console:jobs.run` is `AUZ_DENIED` (4); the key reused
//!   with another body is `ERR_IDEMPOTENCY_KEY_REUSED` (6); a missing, expired, stopped or foreign session, a console
//!   that is not `pdk` and a `dj` the session did not create are the concealed 404 (5); a deployment the console
//!   recorded `failed` at create exits by its code's kind, never 0; a lost answer to create is 12; every malformed or
//!   missing argument, a kind option (so `ERR_UNSUPPORTED` cannot arise) and every other verb's option is 2 with no
//!   connection.

use std::io::Read as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc::Receiver;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::{Fixture, no_connection, serve_script};
use crate::remote::EXIT_USAGE;

const DS: &str = "ds_00000000000000000000000001";
const ND1: &str = "nd_00000000000000000000000001";
const DJ: &str = "dj_00000000000000000000000001";
const DIGEST: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const KEY: &str = "dev-deploy-key-000000001";
const PATH: &str = "/dev/v1/sessions/ds_00000000000000000000000001/deployments";
const VIEW: &str = r#"{"session_id":"ds_00000000000000000000000001","deployment_job_id":"dj_00000000000000000000000001","action":"core_upgrade","artifact":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","artifact_kind":"core","state":"created","devices":[{"node_id":"nd_00000000000000000000000001","state":"desired","attempt":0,"verified_bytes":0,"updated_at":"2026-11-18T00:00:00.000Z"}]}"#;
const ITEMS: &str = r#"{"items":[{"session_id":"ds_00000000000000000000000001","deployment_job_id":"dj_00000000000000000000000001","action":"core_upgrade","artifact":"sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","artifact_kind":"core","state":"created","devices":[{"node_id":"nd_00000000000000000000000001","state":"desired","attempt":0,"verified_bytes":0,"updated_at":"2026-11-18T00:00:00.000Z"}]}]}"#;
/// A deployment the console recorded `failed` at create: the cached artifact does not hash to its digest.
const FAILED: &str = r#"{"session_id":"ds_00000000000000000000000001","deployment_job_id":"dj_00000000000000000000000001","action":"core_upgrade","state":"failed","devices":[{"node_id":"nd_00000000000000000000000001","state":"failed","error_code":"DEP_ARTIFACT_DIGEST_MISMATCH"}]}"#;
/// `ERR_CONCEALED_NOT_FOUND` as the console renders it: no `detail_code` (per SEAM-20 INV-ERR-06).
const CONCEALED: &str = "{\"type\":\"urn:nv-stx:problem:not_found\",\"title\":\"Not found\",\"status\":404,\
\"code\":\"not_found\",\"detail\":\"The resource does not exist.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_ACTION_NOT_DELEGATED`: the session's `permitted_operations` lacks `deployments`.
const NOT_DELEGATED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_ACTION_NOT_DELEGATED\",\
\"detail\":\"The route is not delegable over the console channel or its action group is not in effect.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `CON_TARGET_MISMATCH`: the card is not one the session pinned (target confinement).
const TARGET_MISMATCH: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\
\"status\":403,\"code\":\"permission_denied\",\"detail_code\":\"CON_TARGET_MISMATCH\",\
\"detail\":\"The request targets another node.\",\"request_id\":\"rq_00000000000000000000000000\",\
\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `AUZ_DENIED`: the administrator lacks `console:jobs.run`.
const DENIED: &str = "{\"type\":\"urn:nv-stx:problem:permission_denied\",\"title\":\"Permission denied\",\"status\":403,\
\"code\":\"permission_denied\",\"detail_code\":\"AUZ_DENIED\",\"detail\":\"Not permitted.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";
/// `ERR_IDEMPOTENCY_KEY_REUSED`: the key was used in this session with another body.
const KEY_REUSED: &str = "{\"type\":\"urn:nv-stx:problem:idempotency_conflict\",\"title\":\"Idempotency conflict\",\
\"status\":409,\"code\":\"idempotency_conflict\",\"detail_code\":\"ERR_IDEMPOTENCY_KEY_REUSED\",\
\"detail\":\"The Idempotency-Key was already used for a different request.\",\
\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

/// A create with its key.
const CREATE: [&str; 9] = [
    "console",
    "dev",
    "deployments",
    "create",
    DS,
    DIGEST,
    "--target",
    ND1,
    "--idempotency-key",
];
const LIST: [&str; 5] = ["console", "dev", "deployments", "list", DS];
const SHOW: [&str; 6] = ["console", "dev", "deployments", "show", DS, DJ];

/// `CREATE` with `KEY`.
fn create() -> Vec<&'static str> {
    let mut v = CREATE.to_vec();
    v.push(KEY);
    v
}

/// `create()` with word `i` replaced by `s`.
fn replace(i: usize, s: &str) -> Vec<&str> {
    let mut v = create();
    v[i] = s;
    v
}

/// `create()` with `extra` appended.
fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut v = create();
    v.extend_from_slice(extra);
    v
}

/// The head and the body a request sent.
fn sent(got: &[u8]) -> (String, String) {
    let text = String::from_utf8(got.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

/// The value of header `name` in `head`.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n")
        .find_map(|h| h.strip_prefix(&format!("{name}: ")))
}

/// Serves one connection that reads the whole request (head and `Content-Length` body), then closes without an
/// answer: the request reached the console and its answer was lost.
fn serve_and_drop(l: &TcpListener, cfg: &Arc<ServerConfig>) -> Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let l = l.try_clone().unwrap();
    let cfg = Arc::clone(cfg);
    std::thread::spawn(move || {
        let (tcp, _) = l.accept().unwrap();
        let mut tls = StreamOwned::new(ServerConnection::new(cfg).unwrap(), tcp);
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"\r\n\r\n") {
            match tls.read(&mut b) {
                Ok(1) => got.push(b[0]),
                _ => break,
            }
        }
        let len = String::from_utf8_lossy(&got)
            .to_ascii_lowercase()
            .split("\r\n")
            .find_map(|h| h.strip_prefix("content-length: ").map(str::to_owned))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        let mut rest = vec![0u8; len];
        if len > 0 && tls.read_exact(&mut rest).is_ok() {
            got.extend_from_slice(&rest);
        }
        tls.conn.send_close_notify();
        let _ = std::io::Write::flush(&mut tls);
        let _ = tx.send(got);
    });
    rx
}

/// ALLOW: create posts `{artifact_digest, artifact_kind: "core", target}` and nothing else, with the bearer, a JSON body
/// of its `Content-Length` and the given `Idempotency-Key`, which stderr prints with a replay line naming the whole
/// command; without `--idempotency-key` a generated key goes out and is the one printed. Options before the session ID
/// are taken alike. The 201's view is printed and the exit is 0.
#[test]
fn dev_deployments_create_sends_exactly_the_core_deployment_with_its_key() {
    let f = Fixture::new("ddep-create");
    let mut keyless = CREATE.to_vec();
    keyless.pop();
    let reordered = vec![
        "console",
        "dev",
        "deployments",
        "create",
        "--idempotency-key",
        KEY,
        "--target",
        ND1,
        DS,
        DIGEST,
    ];
    for (verb, given) in [
        (create(), Some(KEY)),
        (keyless, None),
        (reordered, Some(KEY)),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("POST {PATH} HTTP/1.1\r\n")),
            "{head}"
        );
        assert_eq!(
            header(&head, "Authorization"),
            Some("Bearer nvx1a_adminsecret")
        );
        assert_eq!(header(&head, "Content-Type"), Some("application/json"));
        assert_eq!(
            header(&head, "Content-Length"),
            Some(body.len().to_string().as_str())
        );
        let sent_key = header(&head, "Idempotency-Key").expect("an Idempotency-Key went out");
        if let Some(k) = given {
            assert_eq!(sent_key, k);
        }
        assert!(
            nv_stx_mgmt_api::package::idempotency(sent_key).is_ok(),
            "{sent_key}"
        );
        assert!(
            err.contains(&format!(
                "idempotency key: {sent_key} (replay: nv-stxctl ... console dev deployments create {DS} {DIGEST} \
                 --target {ND1} --idempotency-key {sent_key})"
            )),
            "{err}"
        );
        // exactly the three members a core deployment takes: no `--kind` is core
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"artifact_digest": DIGEST, "artifact_kind": "core", "target": ND1}),
            "{verb:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// S2.6 task 3. ALLOW: `--kind plugin` posts the install action with the card's v1 `InstallationCreate` in the plugin
/// form (no `target_instance` at all), `--kind provider --instance <name>` the same with its instance, and `--kind core`
/// is the default's three members; each with the given key, and a replay line repeating the options as given. The
/// console side (`nv-stx-console` `tests/dev_deployments.rs`
/// `a_plugin_deployment_is_an_ordinary_install_job_linked_to_its_session`) takes exactly these bodies.
#[test]
fn dev_deployments_create_sends_a_plugin_or_provider_install() {
    let f = Fixture::new("ddep-plugin");
    let install = |instance: Option<&str>| {
        let mut c = serde_json::json!({
            "release": {"artifact_digest": DIGEST},
            "expected_generation": "0",
            "desired_state": "active",
        });
        if let Some(i) = instance {
            c["target_instance"] = i.into();
        }
        c
    };
    for (extra, kind, replay, want) in [
        (
            vec!["--kind", "plugin"],
            "plugin",
            format!("--target {ND1} --kind plugin"),
            Some(install(None)),
        ),
        (
            vec!["--instance", "cp-023", "--kind", "provider"],
            "provider",
            format!("--target {ND1} --kind provider --instance cp-023"),
            Some(install(Some("cp-023"))),
        ),
        (
            vec!["--kind", "core"],
            "core",
            format!("--target {ND1}"),
            None,
        ),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(201, VIEW)]);
        let verb = with(&extra);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{VIEW}\n"), "{verb:?}");
        assert!(
            err.contains(&format!(
                "console dev deployments create {DS} {DIGEST} {replay} --idempotency-key {KEY})"
            )),
            "{err}"
        );
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("POST {PATH} HTTP/1.1\r\n")),
            "{head}"
        );
        assert_eq!(header(&head, "Idempotency-Key"), Some(KEY));
        let mut expect =
            serde_json::json!({"artifact_digest": DIGEST, "artifact_kind": kind, "target": ND1});
        if let Some(c) = want {
            expect["action"] = "install".into();
            expect["create"] = c;
        }
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v, expect, "{verb:?}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// ALLOW: list sends `GET /dev/v1/sessions/{ds}/deployments` and show `GET …/deployments/{dj}`, each with the bearer,
/// no body and no `Idempotency-Key`; the 200 is printed, exit 0.
#[test]
fn dev_deployments_list_and_show_get_the_deployments() {
    let f = Fixture::new("ddep-read");
    for (verb, path, answer) in [
        (&LIST[..], PATH.to_owned(), ITEMS),
        (&SHOW[..], format!("{PATH}/{DJ}"), VIEW),
    ] {
        let got = serve_script(&f.l, &f.cfg, vec![(200, answer)]);
        let (code, out, err) = f.call(&f.pin, verb);
        assert_eq!(code, 0, "{verb:?}: {err}");
        assert_eq!(out, format!("{answer}\n"), "{verb:?}");
        let (head, body) = sent(&got.recv().unwrap());
        assert!(
            head.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
            "{head}"
        );
        assert_eq!(
            header(&head, "Authorization"),
            Some("Bearer nvx1a_adminsecret")
        );
        assert!(!head.contains("Content-Length"), "{head}");
        assert!(!head.contains("Idempotency-Key"), "{head}");
        assert_eq!(body, "");
        assert!(!err.contains("idempotency key"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// One scripted refusal: why, the verb, the status and problem the console answers, the exit and a needle on stdout.
type Refusal<'a> = (&'a str, Vec<&'a str>, u16, &'static str, u8, &'a str);

/// DENY: what the console refuses never exits 0. A session without the `deployments` operation is
/// `CON_ACTION_NOT_DELEGATED` (4); a card the session did not pin is `CON_TARGET_MISMATCH` (4); an administrator
/// without `console:jobs.run` is `AUZ_DENIED` (4); the key reused with another body is `ERR_IDEMPOTENCY_KEY_REUSED`
/// (6, a conflict); a missing, expired, stopped or foreign session and a console that is not `pdk` answer the same
/// concealed 404 (5) on create, and a missing or foreign session, a non-`pdk` console and a `dj` the session did not
/// create on list and show.
#[test]
fn dev_deployment_refusals_exit_by_their_problem() {
    let f = Fixture::new("ddep-deny");
    let mut cases: Vec<Refusal<'_>> = vec![
        (
            "no deployments operation",
            create(),
            403,
            NOT_DELEGATED,
            4,
            "CON_ACTION_NOT_DELEGATED",
        ),
        (
            "a card the session did not pin",
            create(),
            403,
            TARGET_MISMATCH,
            4,
            "CON_TARGET_MISMATCH",
        ),
        (
            "no console:jobs.run",
            create(),
            403,
            DENIED,
            4,
            "AUZ_DENIED",
        ),
        (
            "the key reused with another body",
            create(),
            409,
            KEY_REUSED,
            6,
            "ERR_IDEMPOTENCY_KEY_REUSED",
        ),
    ];
    for why in [
        "no such session",
        "an expired session",
        "a stopped session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        cases.push((why, create(), 404, CONCEALED, 5, "not_found"));
    }
    for why in [
        "no such session",
        "another administrator's session",
        "a console that is not pdk",
    ] {
        cases.push((why, LIST.to_vec(), 404, CONCEALED, 5, "not_found"));
        cases.push((why, SHOW.to_vec(), 404, CONCEALED, 5, "not_found"));
    }
    cases.push((
        "a dj another session or S/deployment-jobs created",
        SHOW.to_vec(),
        404,
        CONCEALED,
        5,
        "not_found",
    ));
    for (why, verb, status, problem, exit, needle) in cases {
        let got = serve_script(&f.l, &f.cfg, vec![(status, problem)]);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{why}: {verb:?}: {err}");
        assert!(err.contains(&format!("HTTP {status}")), "{why}: {err}");
        assert!(out.contains(needle), "{why}: {out}");
        assert!(!err.contains("may have created"), "{why}: {err}");
        assert!(
            !got.recv().unwrap().is_empty(),
            "{why}: the request went out"
        );
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a deployment the console recorded `failed` at create (its 201) is printed and never exits 0: it exits by its
/// code's kind (`DEP_ARTIFACT_DIGEST_MISMATCH` is `validation_failed`, 2 by SEAM-20 §3.26's table), with stderr saying
/// nothing was sent to the card.
#[test]
fn a_deployment_failed_at_create_is_not_success() {
    let f = Fixture::new("ddep-failed");
    let got = serve_script(&f.l, &f.cfg, vec![(201, FAILED)]);
    let (code, out, err) = f.call(&f.pin, &create());
    assert_eq!(code, 2, "{err}");
    assert_eq!(out, format!("{FAILED}\n"));
    assert!(err.contains("DEP_ARTIFACT_DIGEST_MISMATCH"), "{err}");
    assert!(err.contains("nothing was sent to the card"), "{err}");
    let _ = got.recv().unwrap();
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a create whose answer was lost after the request went out is `outcome_unknown` (12), never 0 and never
/// "nothing done", and stderr says the deployment may have been created, how to check and that a replay under the same
/// key answers the same deployment; a lost list or show is a read (13).
#[test]
fn a_lost_answer_to_a_deployment_create_is_outcome_unknown() {
    let f = Fixture::new("ddep-lost");
    for (verb, exit, may) in [
        (create(), 12, true),
        (LIST.to_vec(), 13, false),
        (SHOW.to_vec(), 13, false),
    ] {
        let got = serve_and_drop(&f.l, &f.cfg);
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, exit, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(err.contains("no response"), "{err}");
        assert_eq!(
            err.contains("may have created the deployment"),
            may,
            "{err}"
        );
        if may {
            assert!(
                err.contains(&format!("console dev deployments list {DS}")),
                "{err}"
            );
            assert!(err.contains(&format!("--idempotency-key {KEY}")), "{err}");
        }
        assert!(!got.recv().unwrap().is_empty(), "the request went out");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}

/// DENY: a session or deployment ID that is not one (or could reshape the path), an artifact digest not in its one
/// canonical form, a missing, repeated or malformed `--target`, a malformed `--idempotency-key`, a `--kind` other than
/// `core`, `plugin` or `provider` or given twice, an option naming a mode (so a mode change cannot be asked for), a
/// provider without a well-formed `--instance` and an `--instance` for a core or a plugin, `--target`, `--kind`,
/// `--instance` and `--idempotency-key` on list or show, `--target` and `--kind` on the other verbs, the other
/// `console dev` verbs' options on create, and a missing, extra or unknown word are usage errors (2) before any
/// connection.
#[test]
fn dev_deployment_arguments_are_checked_before_any_connection() {
    let f = Fixture::new("ddep-opts");
    let key15 = "k".repeat(15);
    let key129 = "k".repeat(129);
    let two_targets = format!("{ND1},nd_00000000000000000000000002");
    let bad: Vec<Vec<&str>> = vec![
        // session IDs: not an ID, a path, a reshaped path or query, another kind's ID
        replace(4, "ds_x"),
        replace(4, "../../v1/system/deployment-jobs"),
        replace(4, "ds_00000000000000000000000001/runs"),
        replace(4, "ds_00000000000000000000000001?x=1"),
        replace(4, ND1),
        replace(4, ""),
        vec!["console", "dev", "deployments", "list", "ds_x"],
        vec![
            "console",
            "dev",
            "deployments",
            "list",
            "ds_00000000000000000000000001/../bundles",
        ],
        vec!["console", "dev", "deployments", "list", DJ],
        vec!["console", "dev", "deployments", "show", "ds_x", DJ],
        // deployment IDs: not an ID, another kind's ID, a path, a query, empty
        vec!["console", "dev", "deployments", "show", DS, "dj_x"],
        vec!["console", "dev", "deployments", "show", DS, ND1],
        vec!["console", "dev", "deployments", "show", DS, DS],
        vec![
            "console",
            "dev",
            "deployments",
            "show",
            DS,
            "dj_00000000000000000000000001/devices",
        ],
        vec![
            "console",
            "dev",
            "deployments",
            "show",
            DS,
            "dj_00000000000000000000000001?x=1",
        ],
        vec!["console", "dev", "deployments", "show", DS, "../1"],
        vec!["console", "dev", "deployments", "show", DS, ""],
        // artifact digests: no prefix, another prefix, uppercase, short, long, a slash
        replace(5, &DIGEST["sha256:".len()..]),
        replace(5, "sha512:00"),
        replace(
            5,
            "SHA256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        replace(
            5,
            "sha256:00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff",
        ),
        replace(5, &DIGEST[..DIGEST.len() - 1]),
        replace(
            5,
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0",
        ),
        replace(
            5,
            "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddee/f",
        ),
        replace(5, ""),
        // targets: missing, twice, without a value, not an ID, another kind's ID, two cards, a path
        {
            let mut v = create();
            v.drain(6..=7);
            v
        },
        with(&["--target", ND1]),
        with(&["--target"]),
        replace(7, ""),
        replace(7, "nd_x"),
        replace(7, DS),
        replace(7, &two_targets),
        replace(7, "nd_00000000000000000000000001/x"),
        // keys: 15 or 129 bytes, a space, a slash, a header break, twice, without a value
        replace(9, &key15),
        replace(9, &key129),
        replace(9, "dev deploy key 0001"),
        replace(9, "dev/deploy/key/0001"),
        replace(9, "dev-deploy-key-0001\r\nX-Evil: 1"),
        with(&["--idempotency-key", KEY]),
        CREATE.to_vec(),
        // a kind outside the three, given twice or under the body's name; a mode: a deployment never changes a mode or
        // an epoch
        with(&["--artifact-kind", "plugin"]),
        with(&["--kind", "service"]),
        with(&["--kind", "Plugin"]),
        with(&["--kind", ""]),
        with(&["--kind", "plugin", "--kind", "plugin"]),
        with(&["--mode", "production"]),
        with(&["--development-epoch", "2"]),
        // an instance: a provider needs one of the card's shape, a core or a plugin names none
        with(&["--kind", "provider"]),
        with(&["--kind", "provider", "--instance", "Cp-023"]),
        with(&["--kind", "provider", "--instance", "cp-023/x"]),
        with(&[
            "--kind",
            "provider",
            "--instance",
            "cp-1",
            "--instance",
            "cp-2",
        ]),
        with(&["--kind", "plugin", "--instance", "cp-023"]),
        with(&["--instance", "cp-023"]),
        vec![
            "console",
            "dev",
            "deployments",
            "list",
            DS,
            "--instance",
            "cp-023",
        ],
        vec![
            "console",
            "dev",
            "deployments",
            "list",
            DS,
            "--kind",
            "plugin",
        ],
        // `console deploy`'s options on create
        with(&["--targets", ND1]),
        with(&["--action", "core_upgrade"]),
        // --target and --idempotency-key on list and show
        vec!["console", "dev", "deployments", "list", DS, "--target", ND1],
        vec![
            "console",
            "dev",
            "deployments",
            "show",
            DS,
            DJ,
            "--target",
            ND1,
        ],
        vec![
            "console",
            "dev",
            "deployments",
            "list",
            DS,
            "--idempotency-key",
            KEY,
        ],
        vec![
            "console",
            "dev",
            "deployments",
            "show",
            DS,
            DJ,
            "--idempotency-key",
            KEY,
        ],
        // --target on the other dev verbs and console verbs; --idempotency-key on another dev verb
        vec![
            "console",
            "dev",
            "bundles",
            "create",
            DS,
            "--bundle-label",
            "repro-1",
            "--target",
            ND1,
        ],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "list",
            DS,
            "--target",
            ND1,
        ],
        vec!["console", "devices", "list", "--target", ND1],
        vec!["console", "devices", "list", "--kind", "plugin"],
        vec![
            "console",
            "dev",
            "core-bootstraps",
            "list",
            DS,
            "--idempotency-key",
            KEY,
        ],
        // the other `console dev` verbs' options on create: one shared list, each verb refuses the rest
        with(&["--card", ND1]),
        with(&["--workspace", "ws1"]),
        with(&["--operations", "deployments"]),
        with(&["--host-key", "SHA256:x"]),
        with(&["--bootstrap-artifact", DIGEST]),
        with(&["--artifact-digest", DIGEST]),
        with(&["--bundle-card", ND1]),
        with(&["--run-card", ND1]),
        with(&["--fault-card", ND1]),
        with(&["--build-package", "p"]),
        // no or an unknown verb, a missing or an extra word
        vec!["console", "dev", "deployments"],
        vec!["console", "dev", "deployments", "create", DS],
        vec![
            "console",
            "dev",
            "deployments",
            "create",
            DS,
            "--target",
            ND1,
        ],
        vec!["console", "dev", "deployments", "delete", DS, DJ],
        vec!["console", "dev", "deployments", "cancel", DS, DJ],
        vec!["console", "dev", "deployments", "list"],
        vec!["console", "dev", "deployments", "list", DS, "extra"],
        vec!["console", "dev", "deployments", "show", DS],
        vec!["console", "dev", "deployments", "show", DS, DJ, "extra"],
        vec!["console", "dev", "deployment", "list", DS],
        with(&["extra"]),
    ];
    for verb in bad {
        let (code, out, err) = f.call(&f.pin, &verb);
        assert_eq!(code, EXIT_USAGE, "{verb:?}: {err}");
        assert!(out.is_empty(), "{verb:?}");
        assert!(no_connection(&f.l), "{verb:?} connected");
    }
    let _ = std::fs::remove_dir_all(&f.d);
}
