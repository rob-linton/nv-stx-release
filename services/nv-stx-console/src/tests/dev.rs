//! WP-D1-01 T1, end to end over loopback TLS: `/dev/v1/sessions` and the `dev_session` family.
//!
//! - ALLOW: an administrator's console session creates a session for a card registered with `dev` delegated: 201,
//!   state `created`, no epoch pinned yet; it is listed and read, and survives a store reopen.
//! - DENY: a node's `NodeMgmt` token or no credential is 401 on create and list; a card this console never registered
//!   is the concealed 404 and a card whose binding does not delegate `dev` is `CON_ACTION_NOT_DELEGATED`, and neither
//!   writes a session; a repeated card is malformed.
//! - OS actions (SEAM-23 §3.20.4): ALLOW: the administrator records a `restart` of a unit on the session's card (201,
//!   seq 1, unreconciled), listed and replayed. DENY: a node token or no credential is 401; a card the session did not
//!   pin is `CON_TARGET_MISMATCH`; an unknown session is the concealed 404; none writes a record.
//! - Builds (SEAM-17 §3.18.5 `D/builds`): ALLOW: the administrator requests a `dev` build of a package (201, seq 1,
//!   `requested`, no artifact yet), reads and lists it, cancels it (a repeat answers the same record), and it replays.
//!   DENY: a node token or no credential is 401; an unknown session is the concealed 404; a bad package name is
//!   malformed; none writes a build.
//! - Artifacts (`D/artifacts`): ALLOW: the administrator records the artifact of a second build (201), which fills
//!   that build's `artifact_digest` in the same batch; a repeat answers the first record (200); it is read, listed and
//!   replayed, unsigned and unverified. DENY: a node token or no credential is 401; a malformed digest is malformed;
//!   an unknown session is the concealed 404; a session whose `permitted_operations` lists neither `builds` nor
//!   `artifacts` is `CON_ACTION_NOT_DELEGATED` on both creates; none writes a record.
//! - Bundles (`D/bundles`): ALLOW: the administrator requests a bundle of the session's card and its artifact (201,
//!   seq 1, `requested`, `crash_consistent`), read, listed and replayed. DENY: a node token or no credential is 401; a
//!   card outside the session is `CON_TARGET_MISMATCH`; an unrecorded artifact is the concealed 404; a session without
//!   `bundles` is `CON_ACTION_NOT_DELEGATED`; none writes a bundle.
//! - Core bootstraps (`D/core-bootstraps`, SEAM-23 §3.20): DENY first, the credential rule: a report with an SSH key,
//!   a password or a `credentials` object beside the record's fields, or a password in the account, is malformed and
//!   neither value is in the journal afterwards (read as bytes). DENY: a node token or no credential is 401; a non-
//!   OpenSSH fingerprint, a non-canonical digest, a signed core without anchors, a development core with anchors or an
//!   unknown verification is malformed; an unrecorded artifact, an unknown or invalidated session is the concealed
//!   404; a session without `core_bootstraps` is `CON_ACTION_NOT_DELEGATED`; none writes a record. ALLOW: a signed
//!   and a development core are recorded (seq 1, 2), read, listed and replayed, and no registered device or
//!   authorization changed.
//! - Runs (`D/runs`, WP-D1-09): see `the_creator_submits_lists_shows_and_cancels_runs_and_every_refusal_writes_nothing`.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::NodeId;

use super::dev_openapi;
use super::{PASSWORD, ask, client, code, login, node_token};
use crate::store::tests::scratch;
use crate::store::{
    BootstrapVerification, BuildState, ConsoleStore, DevSessionState, JOURNAL_FILE, Rec,
    RegisteredDevice, TxnError,
};

/// Stand-ins for an SSH key and password a tool might wrongly send with a core bootstrap report: the journal must
/// never hold either (SEAM-23 §3.20). Plain markers, not key material.
const SSH_KEY_CANARY: &str = "canary-ssh-private-key-0c9d5e";
const SSH_PASSWORD_CANARY: &str = "canary-ssh-password-4a7f21";
use crate::{TLS_CERT_FILE, init, prepare};

pub(super) fn device(node: &str, actions: &[&str]) -> RegisteredDevice {
    RegisteredDevice {
        node_id: node.to_owned(),
        mk_spki_hex: "00".repeat(91),
        fingerprint: "nvfp1:test".to_owned(),
        binding_generation: 1,
        credential_generation: 1,
        delegation_revision: 1,
        delegated_actions: actions.iter().map(|a| (*a).to_owned()).collect(),
        state: "registered".to_owned(),
        device_authorization_id: "dz_test".to_owned(),
        registered_unix_ms: 1,
        credential_chain_der_hex: Vec::new(),
        credential_not_after_unix_s: 0,
        binding_id: None,
        previous_credential_generation: None,
        previous_leaf_sha256_hex: None,
        overlap_until_unix_ms: None,
        last_renew_operation_key: None,
        labels: std::collections::BTreeMap::new(),
        groups: Vec::new(),
        revision: 0,
        revoked_credential_floor: 0,
        pending_delegation: None,
        desired: None,
        desired_receipt: None,
        desired_state_revision_seen: None,
        observed_roles: Vec::new(),
        role_assignment: false,
        roles_as_of_unix_ms: None,
        key_epoch: 1,
    }
}

fn post(path: &str, auth: Option<&str>, body: &serde_json::Value) -> String {
    let body = body.to_string();
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn get(path: &str, auth: Option<&str>) -> String {
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!("GET {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
}

fn val(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

#[test]
fn a_console_session_creates_a_dev_session_for_a_dev_card_and_a_node_token_or_an_undelegated_card_is_refused()
 {
    let d = scratch("dev");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let dev_card = NodeId::from_bytes([0x31; 16]).unwrap().to_text();
    let observe_card = NodeId::from_bytes([0x32; 16]).unwrap().to_text();
    let unknown_card = NodeId::from_bytes([0x33; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&dev_card, &["dev", "observe"])),
                    Rec::Device(device(&observe_card, &["observe"])),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let session_id = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let sessions = "/dev/v1/sessions";
        let request = |cards: &[&str]| {
            serde_json::json!({
                "cards": cards,
                "workspace": "ws-lab-1",
                "permitted_operations": ["dev.capabilities.get", "builds", "artifacts", "bundles", "core_bootstraps"],
                "external_test_endpoints": ["https://s3.test.local:9000"],
            })
        };

        // DENY: a node token or no credential, on create and on list
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(sessions, a, &request(&[&dev_card])))
                .await
                .unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
            let (st, body) = ask(get(sessions, a)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
        }
        // DENY: a card this console never registered, a card without `dev`, and a repeated card; nothing written
        let (st, _) = ask(post(
            sessions,
            Some(&admin),
            &request(&[&dev_card, &unknown_card]),
        ))
        .await
        .unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(post(sessions, Some(&admin), &request(&[&observe_card])))
            .await
            .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (403, "CON_ACTION_NOT_DELEGATED"),
            "{body}"
        );
        let (st, body) = ask(post(
            sessions,
            Some(&admin),
            &request(&[&dev_card, &dev_card]),
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "ERR_MALFORMED_MESSAGE"),
            "{body}"
        );
        let (st, body) = ask(get(sessions, Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["items"].as_array().map(Vec::len)),
            (200, Some(0)),
            "{body}"
        );

        // ALLOW: the administrator's session for the dev card
        let (st, body) = ask(post(sessions, Some(&admin), &request(&[&dev_card])))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let created = val(&body);
        let ds = created["session_id"].as_str().unwrap().to_owned();
        assert!(ds.starts_with("ds_"), "{ds}");
        assert_eq!(created["state"], "created");
        assert_eq!(created["cards"], serde_json::json!([dev_card]));
        assert_eq!(created["development_epochs"], serde_json::json!([]));
        assert_eq!(created["workspace"], "ws-lab-1");
        let (st, body) = ask(get(sessions, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"][0]["session_id"], ds.as_str());
        let (st, body) = ask(get(&format!("{sessions}/{ds}"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!((st, val(&body)), (200, created));
        let (st, _) = ask(get(&format!("{sessions}/ds_unknown"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 404);

        // OS actions in the session
        let actions = format!("{sessions}/{ds}/os-actions");
        let restart = |card: &str| {
            serde_json::json!({"card": card, "action": "restart", "unit": "nv-stx-agent.service"})
        };
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&actions, a, &restart(&dev_card))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&actions, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // DENY: a card the session did not pin, and an unknown session; nothing written
        let (st, body) = ask(post(&actions, Some(&admin), &restart(&observe_card))).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_TARGET_MISMATCH"), "{body}");
        let unknown_session = format!("{sessions}/ds_unknown/os-actions");
        let (st, _) = ask(post(&unknown_session, Some(&admin), &restart(&dev_card))).await.unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(get(&actions, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW: the administrator records the restart of the card's agent unit
        let (st, body) = ask(post(&actions, Some(&admin), &restart(&dev_card))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let recorded = val(&body);
        assert_eq!(recorded["seq"], 1);
        assert_eq!(recorded["card"], dev_card.as_str());
        assert_eq!(recorded["action"], "restart");
        assert_eq!(recorded["reconciled"], false);
        let (st, body) = ask(get(&actions, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([recorded])));

        // builds in the session
        let builds = format!("{sessions}/{ds}/builds");
        let build_req = serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "dev"});
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&builds, a, &build_req)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&builds, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        let (st, _) = ask(post(&format!("{sessions}/ds_unknown/builds"), Some(&admin), &build_req))
            .await
            .unwrap();
        assert_eq!(st, 404);
        let bad = serde_json::json!({"package": "../etc", "profile": "dev"});
        let (st, body) = ask(post(&builds, Some(&admin), &bad)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        let (st, body) = ask(get(&builds, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW: request, read, list, cancel (twice)
        let (st, body) = ask(post(&builds, Some(&admin), &build_req)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let requested = val(&body);
        assert_eq!(requested["seq"], 1);
        assert_eq!(requested["state"], "requested");
        assert_eq!(requested["profile"], "dev");
        assert_eq!(requested["artifact_digest"], serde_json::Value::Null);
        let (st, body) = ask(get(&format!("{builds}/1"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, requested.clone()));
        let (st, body) = ask(get(&builds, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([requested])));
        let cancel = format!("{builds}/1/cancel");
        let (st, body) = ask(post(&cancel, Some(&admin), &serde_json::json!({}))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let cancelled = val(&body);
        assert_eq!(cancelled["state"], "cancelled");
        let (st, body) = ask(post(&cancel, Some(&admin), &serde_json::json!({}))).await.unwrap();
        assert_eq!((st, val(&body)), (200, cancelled));
        let (st, _) = ask(get(&format!("{builds}/2"), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);

        // artifacts in the session
        let artifacts = format!("{sessions}/{ds}/artifacts");
        let digest = format!("sha256:{}", "ab".repeat(32));
        let artifact_req = |build_seq: u32| {
            serde_json::json!({
                "artifact_digest": digest,
                "package": "nv-stx-plugin-hello",
                "source_digest": "cd".repeat(32),
                "target": "aarch64-unknown-linux-gnu",
                "abi": "nvx-abi-1",
                "build_seq": build_seq,
            })
        };
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&artifacts, a, &artifact_req(2))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&artifacts, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        let mut bad = artifact_req(2);
        bad["artifact_digest"] = serde_json::json!("ab".repeat(32));
        let (st, body) = ask(post(&artifacts, Some(&admin), &bad)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        let (st, _) = ask(post(&format!("{sessions}/ds_unknown/artifacts"), Some(&admin), &artifact_req(2)))
            .await
            .unwrap();
        assert_eq!(st, 404);
        // DENY: a session that permits neither builds nor artifacts
        let mut narrow = request(&[&dev_card]);
        narrow["permitted_operations"] = serde_json::json!(["dev.capabilities.get"]);
        let (st, body) = ask(post(sessions, Some(&admin), &narrow)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let narrow_ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        let (st, body) = ask(post(&format!("{sessions}/{narrow_ds}/builds"), Some(&admin), &build_req))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        let (st, body) = ask(post(&format!("{sessions}/{narrow_ds}/artifacts"), Some(&admin), &artifact_req(1)))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        let (st, body) = ask(get(&artifacts, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW: a second build, then its artifact; the build gets the digest, a repeat answers the first record
        let (st, body) = ask(post(&builds, Some(&admin), &build_req)).await.unwrap();
        assert_eq!((st, val(&body)["seq"].clone()), (201, serde_json::json!(2)), "{body}");
        let (st, body) = ask(post(&artifacts, Some(&admin), &artifact_req(2))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let recorded = val(&body);
        assert_eq!(recorded["artifact_digest"], digest.as_str());
        assert_eq!(recorded["build_seq"], 2);
        assert_eq!(recorded["signature_status"], "not_required_development");
        assert_eq!(recorded["provenance_status"], "unverified");
        let (st, body) = ask(post(&artifacts, Some(&admin), &artifact_req(2))).await.unwrap();
        assert_eq!((st, val(&body)), (200, recorded.clone()));
        let (st, body) = ask(get(&format!("{builds}/2"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["artifact_digest"].clone()), (200, serde_json::json!(digest)));
        let (st, body) = ask(get(&format!("{artifacts}/{digest}"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, recorded.clone()));
        let (st, body) = ask(get(&artifacts, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([recorded])));

        // bundles in the session
        let bundles = format!("{sessions}/{ds}/bundles");
        let bundle_req = serde_json::json!({"label": "repro-1", "artifact_digests": [digest]});
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&bundles, a, &bundle_req)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&bundles, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        let mut outside = bundle_req.clone();
        outside["cards"] = serde_json::json!([observe_card]);
        let (st, body) = ask(post(&bundles, Some(&admin), &outside)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_TARGET_MISMATCH"), "{body}");
        let unrecorded = serde_json::json!({"label": "repro-1", "artifact_digests": [format!("sha256:{}", "ee".repeat(32))]});
        let (st, _) = ask(post(&bundles, Some(&admin), &unrecorded)).await.unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(post(&format!("{sessions}/{narrow_ds}/bundles"), Some(&admin), &serde_json::json!({"label": "x"})))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        let (st, body) = ask(get(&bundles, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW
        let (st, body) = ask(post(&bundles, Some(&admin), &bundle_req)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let bundle = val(&body);
        assert_eq!(bundle["seq"], 1);
        assert_eq!(bundle["cards"], serde_json::json!([dev_card]));
        assert_eq!(bundle["state"], "requested");
        assert_eq!(bundle["consistency"], "crash_consistent");
        let (st, body) = ask(get(&format!("{bundles}/1"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, bundle.clone()));
        let (st, body) = ask(get(&bundles, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([bundle])));
        let (st, _) = ask(get(&format!("{bundles}/2"), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);

        // core bootstrap records in the session (SEAM-23 §3.20 "Bootstrap record")
        let boots = format!("{sessions}/{ds}/core-bootstraps");
        let fingerprint = format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz");
        let boot_req = serde_json::json!({
            "host_key_fingerprint": fingerprint,
            "account": "ubuntu",
            "artifact_digest": digest,
            "verification": "verified",
            "trust_anchors": ["nvstx-core-dev-2026"],
        });
        let registry_before = held
            .store()
            .read(|e| serde_json::to_string(&(&e.devices, &e.authorizations)).unwrap())
            .unwrap();
        // DENY (SEAM-23 §3.20 "never stores SSH credentials"): a report carrying any credential, as an extra field or in
        // the account, is refused before the store is touched; the journal is scanned for the values after the restart
        for (field, value) in [
            ("ssh_private_key", serde_json::json!(SSH_KEY_CANARY)),
            ("password", serde_json::json!(SSH_PASSWORD_CANARY)),
            ("credentials", serde_json::json!({"password": SSH_PASSWORD_CANARY})),
        ] {
            let mut leaky = boot_req.clone();
            leaky[field] = value;
            let (st, body) = ask(post(&boots, Some(&admin), &leaky)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{field}: {body}");
        }
        let mut in_account = boot_req.clone();
        in_account["account"] = serde_json::json!(format!("ubuntu:{SSH_PASSWORD_CANARY}"));
        let (st, body) = ask(post(&boots, Some(&admin), &in_account)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        // DENY: no or a node credential; a bad fingerprint, digest or anchor rule; an unrecorded artifact; an unknown
        // session; a session without `core_bootstraps`; an invalidated session
        for a in [Some(node.as_str()), None] {
            let (st, body) = ask(post(&boots, a, &boot_req)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&boots, a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        for (field, value) in [
            ("host_key_fingerprint", serde_json::json!("MD5:aa:bb")),
            ("artifact_digest", serde_json::json!("ab".repeat(32))),
            ("trust_anchors", serde_json::json!([])),
            ("verification", serde_json::json!("skipped")),
        ] {
            let mut bad = boot_req.clone();
            bad[field] = value;
            let (st, body) = ask(post(&boots, Some(&admin), &bad)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{field}: {body}");
        }
        let mut dev_with_anchor = boot_req.clone();
        dev_with_anchor["verification"] = serde_json::json!("not_required_development");
        let (st, body) = ask(post(&boots, Some(&admin), &dev_with_anchor)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        let mut unrecorded = boot_req.clone();
        unrecorded["artifact_digest"] = serde_json::json!(format!("sha256:{}", "ee".repeat(32)));
        let (st, _) = ask(post(&boots, Some(&admin), &unrecorded)).await.unwrap();
        assert_eq!(st, 404);
        let (st, _) = ask(post(&format!("{sessions}/ds_unknown/core-bootstraps"), Some(&admin), &boot_req))
            .await
            .unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(post(&format!("{sessions}/{narrow_ds}/core-bootstraps"), Some(&admin), &boot_req))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        let (st, body) = ask(post(sessions, Some(&admin), &request(&[&dev_card]))).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let gone_ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        let invalidated: Result<(), TxnError<()>> = held.store().transact(|e| {
            let mut x = e.session(&gone_ds).cloned().ok_or(())?;
            x.state = DevSessionState::Invalidated;
            Ok((vec![Rec::Session(x)], ()))
        });
        assert!(invalidated.is_ok());
        let (st, _) = ask(post(&format!("{sessions}/{gone_ds}/core-bootstraps"), Some(&admin), &boot_req))
            .await
            .unwrap();
        assert_eq!(st, 404);
        let (st, body) = ask(get(&boots, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(0)), "{body}");
        // ALLOW: a signed core, then a development core
        let (st, body) = ask(post(&boots, Some(&admin), &boot_req)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let boot = val(&body);
        assert_eq!(boot["seq"], 1);
        assert_eq!(boot["host_key_fingerprint"], fingerprint.as_str());
        assert_eq!(boot["account"], "ubuntu");
        assert_eq!(boot["artifact_digest"], digest.as_str());
        assert_eq!(boot["verification"], "verified");
        assert_eq!(boot["trust_anchors"], serde_json::json!(["nvstx-core-dev-2026"]));
        let mut dev_core = boot_req.clone();
        dev_core["verification"] = serde_json::json!("not_required_development");
        dev_core["trust_anchors"] = serde_json::json!([]);
        let (st, body) = ask(post(&boots, Some(&admin), &dev_core)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        assert_eq!(val(&body)["seq"], 2);
        let (st, body) = ask(get(&format!("{boots}/1"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, boot.clone()));
        let (st, body) = ask(get(&boots, Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].as_array().map(Vec::len)), (200, Some(2)), "{body}");
        let (st, _) = ask(get(&format!("{boots}/3"), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);
        // a bootstrap is never enrollment: no registered device or authorization changed
        let registry_after = held
            .store()
            .read(|e| serde_json::to_string(&(&e.devices, &e.authorizations)).unwrap())
            .unwrap();
        assert_eq!(registry_before, registry_after);
        server.abort();
        ds
    });
    // the session is durable: the store replays it
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.read(|e| e.session(&session_id).map(|x| x.cards.clone()))
            .unwrap(),
        Some(vec![dev_card])
    );
    assert_eq!(
        s.read(|e| e
            .os_actions
            .iter()
            .map(|a| (a.session.clone(), a.seq))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![(session_id.clone(), 1)]
    );
    assert_eq!(
        s.read(|e| e
            .builds
            .iter()
            .map(|b| (b.session.clone(), b.seq, b.state))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![
            (session_id.clone(), 1, BuildState::Cancelled),
            (session_id.clone(), 2, BuildState::Requested)
        ]
    );
    assert_eq!(
        s.read(|e| e
            .artifacts
            .iter()
            .map(|a| (a.session.clone(), a.artifact_digest.clone()))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![(session_id.clone(), format!("sha256:{}", "ab".repeat(32)))]
    );
    assert_eq!(
        s.read(|e| e
            .bundles
            .iter()
            .map(|b| (b.session.clone(), b.seq))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![(session_id.clone(), 1)]
    );
    assert_eq!(
        s.read(|e| e
            .core_bootstraps
            .iter()
            .map(|b| (b.session.clone(), b.seq, b.verification))
            .collect::<Vec<_>>())
            .unwrap(),
        vec![
            (session_id.clone(), 1, BootstrapVerification::Verified),
            (session_id, 2, BootstrapVerification::NotRequiredDevelopment)
        ]
    );
    // no refused credential reached the journal (SEAM-23 §3.20) (an oracle independent of the handler: the file's bytes)
    let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
    for canary in [SSH_KEY_CANARY, SSH_PASSWORD_CANARY] {
        assert!(
            !journal
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "{canary} is in the journal"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn build_paths_parse_only_the_four_d_builds_forms() {
    use crate::api::dev::{BuildPath, build_path};
    let p = "/dev/v1/sessions";
    assert_eq!(
        build_path(&format!("{p}/ds_a/builds")),
        Some(BuildPath::Collection("ds_a"))
    );
    assert_eq!(
        build_path(&format!("{p}/ds_a/builds/7")),
        Some(BuildPath::Item("ds_a", 7))
    );
    assert_eq!(
        build_path(&format!("{p}/ds_a/builds/7/cancel")),
        Some(BuildPath::Cancel("ds_a", 7))
    );
    for bad in [
        "/dev/v1/sessions/ds_a/builds/",
        "/dev/v1/sessions/ds_a/builds/07",
        "/dev/v1/sessions/ds_a/builds/0",
        "/dev/v1/sessions/ds_a/builds/+1",
        "/dev/v1/sessions/ds_a/builds/1/cancel/x",
        "/dev/v1/sessions/ds_a/builds/1/stop",
        "/dev/v1/sessions/ds_a/buildsx",
        "/dev/v1/sessions//builds",
        "/dev/v1/sessions/a/b/builds",
        "/dev/v1/sessions/ds_a/builds/99999999999",
        "/dev/v1/sessions/ds_a/os-actions",
    ] {
        assert_eq!(build_path(bad), None, "{bad}");
    }
}

#[test]
fn artifact_paths_take_only_the_canonical_artifact_digest() {
    use crate::api::dev::{ArtifactPath, artifact_path};
    let p = "/dev/v1/sessions";
    let d = format!("sha256:{}", "0f".repeat(32));
    assert_eq!(
        artifact_path(&format!("{p}/ds_a/artifacts")),
        Some(ArtifactPath::Collection("ds_a"))
    );
    assert_eq!(
        artifact_path(&format!("{p}/ds_a/artifacts/{d}")),
        Some(ArtifactPath::Item("ds_a", &d))
    );
    for bad in [
        format!("{p}/ds_a/artifacts/"),
        format!("{p}/ds_a/artifacts/sha256:{}", "0F".repeat(32)),
        format!("{p}/ds_a/artifacts/sha256:{}", "0f".repeat(31)),
        format!("{p}/ds_a/artifacts/{}", "0f".repeat(32)),
        format!("{p}/ds_a/artifacts/sha512:{}", "0f".repeat(32)),
        format!("{p}/ds_a/artifacts/{d}/x"),
        format!("{p}/ds_a/artifactsx"),
        format!("{p}//artifacts"),
        format!("{p}/ds_a/builds"),
    ] {
        assert_eq!(artifact_path(&bad), None, "{bad}");
    }
}

#[test]
fn core_bootstrap_paths_parse_only_the_collection_and_one_record() {
    use crate::api::dev::core_bootstrap_path;
    assert_eq!(
        core_bootstrap_path("/dev/v1/sessions/ds_a/core-bootstraps"),
        Some(("ds_a", None))
    );
    assert_eq!(
        core_bootstrap_path("/dev/v1/sessions/ds_a/core-bootstraps/12"),
        Some(("ds_a", Some(12)))
    );
    for t in [
        "/dev/v1/sessions/ds_a/core-bootstraps/",
        "/dev/v1/sessions/ds_a/core-bootstraps/0",
        "/dev/v1/sessions/ds_a/core-bootstraps/01",
        "/dev/v1/sessions/ds_a/core-bootstraps/1/x",
        "/dev/v1/sessions//core-bootstraps",
        "/dev/v1/sessions/ds_a/bundles",
    ] {
        assert_eq!(core_bootstrap_path(t), None, "{t}");
    }
}

/// WP-D1-04 `D/stop` (SEAM-17 §3.18.5 session lifecycle), end to end.
/// - ALLOW: the session's creator stops it: 200 `stopped`, its requested build cancelled in the same batch; a repeat
///   answers the same session with nothing written; both survive a store reopen. A stopped session takes no new build
///   (the concealed 404, as an unknown session).
/// - DENY: no credential or a node token is 401; another principal's session and an unknown session are the concealed
///   404, and neither is changed.
#[test]
fn the_creator_stops_its_session_and_its_builds_and_no_one_else_can() {
    let d = scratch("dev-stop");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x41; 16]).unwrap().to_text();
    // another administrator's live session on the same card (no second administrator exists on this branch, so its
    // record is seeded as that administrator's create would have written it)
    let theirs = "ds_".to_owned() + &"b".repeat(26);
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card, &["dev"])),
                    Rec::Session(crate::store::DevSession {
                        id: theirs.clone(),
                        cards: vec![card.clone()],
                        development_epochs: Vec::new(),
                        workspace: "ws-other".to_owned(),
                        permitted_operations: vec!["builds".to_owned()],
                        external_test_endpoints: Vec::new(),
                        state: DevSessionState::Created,
                        created_by: "pr_".to_owned() + &"c".repeat(26),
                        created_unix_ms: 1,
                        expires_unix_ms: u64::MAX,
                        workspace_reset: None,
                        ssh_recovery: None,
                    }),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mine = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({
                "cards": [card],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
                "external_test_endpoints": [],
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let mine = val(&body)["session_id"].as_str().unwrap().to_owned();
        let build = serde_json::json!({"package": "pdk-probe", "profile": "dev"});
        let (st, body) = ask(post(
            &format!("/dev/v1/sessions/{mine}/builds"),
            Some(&admin),
            &build,
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let stop = |ds: &str| format!("/dev/v1/sessions/{ds}/stop");
        let empty = serde_json::json!({});

        // DENY: no credential or a node token; another principal's session; an unknown session. Nothing written
        let before = journal();
        for a in [None, Some(node.as_str())] {
            let (st, body) = ask(post(&stop(&mine), a, &empty)).await.unwrap();
            assert_eq!(
                (st, code(&body).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{body}"
            );
        }
        let unknown = "ds_".to_owned() + &"d".repeat(26);
        for ds in [&theirs, &unknown] {
            let (st, body) = ask(post(&stop(ds), Some(&admin), &empty)).await.unwrap();
            assert_eq!(
                (st, val(&body)["code"].clone()),
                (404, serde_json::json!("not_found")),
                "{ds}: {body}"
            );
        }
        assert_eq!(journal(), before, "a refused stop writes nothing");
        // read from the store: the API conceals another principal's session from this caller (the D/ owner rule)
        assert_eq!(
            held.store()
                .read(|e| e.session(&theirs).map(|x| x.state))
                .unwrap(),
            Some(DevSessionState::Created),
            "another's session is untouched"
        );

        // ALLOW: the creator stops it; its requested build is cancelled with it
        let (st, body) = ask(post(&stop(&mine), Some(&admin), &empty)).await.unwrap();
        assert_eq!(
            (st, val(&body)["state"].clone()),
            (200, serde_json::json!("stopped")),
            "{body}"
        );
        let (_, body) = ask(get(
            &format!("/dev/v1/sessions/{mine}/builds/1"),
            Some(&admin),
        ))
        .await
        .unwrap();
        assert_eq!(val(&body)["state"], "cancelled", "{body}");
        // a repeat answers the same session and writes nothing
        let before = journal();
        let (st, body) = ask(post(&stop(&mine), Some(&admin), &empty)).await.unwrap();
        assert_eq!(
            (st, val(&body)["state"].clone()),
            (200, serde_json::json!("stopped"))
        );
        assert_eq!(journal(), before);
        // a stopped session takes no new work
        let (st, body) = ask(post(
            &format!("/dev/v1/sessions/{mine}/builds"),
            Some(&admin),
            &build,
        ))
        .await
        .unwrap();
        assert_eq!(
            (st, val(&body)["code"].clone()),
            (404, serde_json::json!("not_found")),
            "{body}"
        );
        server.abort();
        mine
    });
    // both survive a reopen
    let s = ConsoleStore::open(&d).unwrap();
    s.read(|e| {
        assert_eq!(e.session(&mine).unwrap().state, DevSessionState::Stopped);
        assert_eq!(e.session(&theirs).unwrap().state, DevSessionState::Created);
        let b = e.builds.iter().find(|b| b.session == mine).unwrap();
        assert_eq!(b.state, BuildState::Cancelled);
        assert!(b.finished_unix_ms.is_some());
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// WP-D1-04 task 5, `D/reset` and `D/reseed` through the real router (PDE §2 L37; SEAM-23 §3.20.1 "Workspace reset").
/// - DENY: no credential or a node token is 401; another principal's session, an unknown one and a stopped one are the
///   concealed 404; a body with a member is 400; each writes nothing.
/// - ALLOW: the creator's active session gets workspace generation 2 (reset), then 3 (reseed), the card side
///   `pending`, one `con.dev_session.operation` record each (89/op 10, 90/op 11). Its epoch pins, cards and state,
///   every registered device record (binding, credential and revocation floors, delegation) and the other session are
///   byte-for-byte what they were, and survive a reopen.
#[test]
#[allow(clippy::too_many_lines)]
fn a_workspace_reset_bumps_the_generation_and_keeps_pins_binding_and_floors() {
    let d = scratch("dev-reset");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x43; 16]).unwrap().to_text();
    let theirs = "ds_".to_owned() + &"e".repeat(26);
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card, &["dev"])),
                    Rec::Session(crate::store::DevSession {
                        id: theirs.clone(),
                        cards: vec![card.clone()],
                        development_epochs: vec![(card.clone(), 7)],
                        workspace: "ws-other".to_owned(),
                        permitted_operations: vec!["builds".to_owned()],
                        external_test_endpoints: Vec::new(),
                        state: DevSessionState::Active,
                        created_by: "pr_".to_owned() + &"c".repeat(26),
                        created_unix_ms: 1,
                        expires_unix_ms: u64::MAX,
                        workspace_reset: None,
                        ssh_recovery: None,
                    }),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mine, devices) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({
                "cards": [card],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        assert_eq!(
            (
                val(&body)["workspace_generation"].clone(),
                val(&body)["workspace_reset"].clone()
            ),
            (serde_json::json!("1"), serde_json::Value::Null),
            "{body}"
        );
        let mine = val(&body)["session_id"].as_str().unwrap().to_owned();
        // the session as D/start leaves it: active, its card's epoch pinned (start itself needs a live channel)
        let started: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&mine).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    state: DevSessionState::Active,
                    development_epochs: vec![(card.clone(), 7)],
                    ..x
                })],
                (),
            ))
        });
        assert!(started.is_ok());
        let snapshot = || {
            held.store()
                .read(|e| {
                    (
                        e.devices.clone(),
                        e.session(&mine).cloned().unwrap(),
                        e.session(&theirs).cloned().unwrap(),
                    )
                })
                .unwrap()
        };
        let (devices, before_mine, before_theirs) = snapshot();
        let reset = |ds: &str, verb: &str| format!("/dev/v1/sessions/{ds}/{verb}");
        let empty = serde_json::json!({});

        // DENY: nothing written by any of these
        let before = journal();
        for verb in ["reset", "reseed"] {
            for a in [None, Some(node.as_str())] {
                let (st, body) = ask(post(&reset(&mine, verb), a, &empty)).await.unwrap();
                assert_eq!(
                    (st, code(&body).as_str()),
                    (401, "AUZ_TOKEN_INVALID"),
                    "{body}"
                );
            }
            let unknown = "ds_".to_owned() + &"d".repeat(26);
            for ds in [&theirs, &unknown] {
                let (st, body) = ask(post(&reset(ds, verb), Some(&admin), &empty))
                    .await
                    .unwrap();
                assert_eq!(
                    (st, val(&body)["code"].clone()),
                    (404, serde_json::json!("not_found")),
                    "{verb} {ds}: {body}"
                );
            }
            let (st, body) = ask(post(
                &reset(&mine, verb),
                Some(&admin),
                &serde_json::json!({"fixtures": "all"}),
            ))
            .await
            .unwrap();
            assert_eq!(st, 400, "{verb}: a member is refused: {body}");
        }
        assert_eq!(journal(), before, "a refused reset writes nothing");
        assert_eq!(
            snapshot(),
            (devices.clone(), before_mine.clone(), before_theirs.clone())
        );

        // ALLOW: reset, then reseed: the generation goes up by one each, the card side pending
        for (verb, generation) in [("reset", "2"), ("reseed", "3")] {
            let (st, body) = ask(post(&reset(&mine, verb), Some(&admin), &empty))
                .await
                .unwrap();
            assert_eq!(st, 200, "{verb}: {body}");
            let v = val(&body);
            assert_eq!(v["workspace_generation"], generation, "{body}");
            assert_eq!(v["workspace_reset"]["kind"], verb, "{body}");
            // no live channel to the card: its answer is pending (sent nowhere), never applied
            assert_eq!(v["workspace_reset"]["card_state"], "pending", "{body}");
            assert_eq!(
                v["workspace_reset"]["cards"],
                serde_json::json!([{
                    "node_id": card, "state": "pending", "detail_code": null,
                    "faults_cleared": null, "fixtures_reseeded": null,
                }]),
                "{body}"
            );
            assert!(v["workspace_reset"]["requested_at"].is_string(), "{body}");
            assert_eq!(v["state"], "active", "{body}");
            assert_eq!(
                v["development_epochs"],
                serde_json::json!([{"node_id": card, "development_epoch": "7"}]),
                "the pins are kept: {body}"
            );
            assert_eq!(v["workspace"], "ws-lab-1", "{body}");
        }
        let (after_devices, after_mine, after_theirs) = snapshot();
        assert_eq!(
            after_devices, devices,
            "binding, floors and registry untouched"
        );
        assert_eq!(after_theirs, before_theirs, "another's session untouched");
        assert_eq!(
            crate::store::DevSession {
                workspace_reset: None,
                ssh_recovery: None,
                ..after_mine.clone()
            },
            before_mine,
            "only the workspace generation changed"
        );
        assert_eq!(after_mine.workspace_generation(), 3);

        // DENY: a stopped session is not reset, and nothing is written
        let (st, _) = ask(post(
            &format!("/dev/v1/sessions/{mine}/stop"),
            Some(&admin),
            &empty,
        ))
        .await
        .unwrap();
        assert_eq!(st, 200);
        let before = journal();
        let (st, body) = ask(post(&reset(&mine, "reset"), Some(&admin), &empty))
            .await
            .unwrap();
        assert_eq!(
            (st, val(&body)["code"].clone()),
            (404, serde_json::json!("not_found")),
            "{body}"
        );
        assert_eq!(journal(), before);
        server.abort();
        (mine, devices)
    });
    // the generation, the pins and the device records survive a reopen; one C1 record per accepted request
    let s = ConsoleStore::open(&d).unwrap();
    s.read(|e| {
        let x = e.session(&mine).unwrap();
        assert_eq!(x.workspace_generation(), 3);
        assert_eq!(
            x.workspace_reset.as_ref().map(|r| r.kind),
            Some(crate::store::WorkspaceResetKind::Reseed)
        );
        assert_eq!(x.development_epochs, vec![(card.clone(), 7)]);
        assert_eq!(e.devices, devices);
        use nv_stx_telemetry::audit::proto::audit_details::Details;
        let sid = nv_stx_types::id::DevSessionId::parse_text(&mine)
            .unwrap()
            .as_bytes()
            .to_vec();
        let ops: Vec<(u32, u32)> = crate::store::tests::c1_view(e)
            .into_iter()
            .filter(|v| v.kind == "con.dev_session.operation")
            .filter_map(|v| match v.event.details.and_then(|x| x.details) {
                Some(Details::ConDevSessionOperation(d)) if d.session_id == sid => {
                    Some((v.action, d.op))
                }
                _ => None,
            })
            .collect();
        assert_eq!(ops, vec![(89, 10), (90, 11), (63, 1)], "{ops:?}");
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// WP-D1-04, the owner rule of every `D/…` route (XO, 8 November 2026), end to end through the real router.
/// - ALLOW: the session's creator writes on every `D/` write route (os-action, build, artifact, bundle, core
///   bootstrap, build cancel, run submit, run cancel) and reads every `D/` read route (the session, each collection
///   and each item).
/// - DENY: once the same session belongs to another principal (its record rewritten as that principal's create would
///   have written it; no second administrator exists on this branch), every one of those routes, reads and writes,
///   is the concealed 404 with nothing written, and the session list shows only the caller's own sessions.
#[test]
#[allow(clippy::too_many_lines)]
fn every_d_route_answers_only_the_sessions_creator() {
    let d = scratch("dev-owner");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x51; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> =
            s.transact(|_| Ok((vec![Rec::Device(device(&card, &["dev"]))], ())));
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let new_session = serde_json::json!({
            "cards": [card],
            "workspace": "ws-lab-1",
            "permitted_operations": ["builds", "artifacts", "bundles", "core_bootstraps", "runs"],
            "external_test_endpoints": [],
        });
        let (st, body) = ask(post("/dev/v1/sessions", Some(&admin), &new_session))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        let base = format!("/dev/v1/sessions/{ds}");
        let digest = format!("sha256:{}", "ab".repeat(32));
        let writes = [
            (
                format!("{base}/os-actions"),
                serde_json::json!({"card": card, "action": "restart", "unit": "nv-stx-agent.service"}),
                201,
            ),
            (
                format!("{base}/builds"),
                serde_json::json!({"package": "nv-stx-plugin-hello", "profile": "dev"}),
                201,
            ),
            (
                format!("{base}/artifacts"),
                serde_json::json!({
                    "artifact_digest": digest,
                    "package": "nv-stx-plugin-hello",
                    "source_digest": "cd".repeat(32),
                    "target": "aarch64-unknown-linux-gnu",
                    "abi": "nvx-abi-1",
                    "build_seq": 1,
                }),
                201,
            ),
            (
                format!("{base}/bundles"),
                serde_json::json!({"label": "repro-1", "artifact_digests": [digest]}),
                201,
            ),
            // export (S2.13): served to the creator (a bundle not captured: 501 failed prerequisite), concealed to others
            (format!("{base}/bundles/1/export"), serde_json::json!({}), 501),
            (
                format!("{base}/core-bootstraps"),
                serde_json::json!({
                    "host_key_fingerprint": format!("SHA256:{}", "Ab1+/".repeat(8) + "xyz"),
                    "account": "ubuntu",
                    "artifact_digest": digest,
                    "verification": "verified",
                    "trust_anchors": ["nvstx-core-dev-2026"],
                }),
                201,
            ),
            (format!("{base}/builds/1/cancel"), serde_json::json!({}), 200),
            (
                format!("{base}/runs"),
                serde_json::json!({"scenario": "s3/put-get", "seed": "7", "heartbeat": {"source": "driver"}}),
                201,
            ),
            (format!("{base}/runs/1/cancel"), serde_json::json!({}), 200),
        ];
        let reads = [
            base.clone(),
            format!("{base}/os-actions"),
            format!("{base}/builds"),
            format!("{base}/builds/1"),
            format!("{base}/artifacts"),
            format!("{base}/artifacts/{digest}"),
            format!("{base}/bundles"),
            format!("{base}/bundles/1"),
            format!("{base}/core-bootstraps"),
            format!("{base}/core-bootstraps/1"),
            format!("{base}/runs"),
            format!("{base}/runs/1"),
        ];

        // ALLOW: the creator, on every write route and then every read route
        for (path, body, want) in &writes {
            let (st, out) = ask(post(path, Some(&admin), body)).await.unwrap();
            assert_eq!(st, *want, "{path}: {out}");
        }
        for path in &reads {
            let (st, out) = ask(get(path, Some(&admin))).await.unwrap();
            assert_eq!(st, 200, "{path}: {out}");
        }
        let (_, out) = ask(get("/dev/v1/sessions", Some(&admin))).await.unwrap();
        assert_eq!(val(&out)["items"].as_array().unwrap().len(), 1);

        // the same session, now another principal's
        let other = "pr_".to_owned() + &"c".repeat(26);
        let moved: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&ds).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    created_by: other.clone(),
                    ..x
                })],
                (),
            ))
        });
        assert!(moved.is_ok());

        // DENY: every route is the concealed 404 and nothing is written; the list hides it
        let before = journal();
        for (path, body, _) in &writes {
            let (st, out) = ask(post(path, Some(&admin), body)).await.unwrap();
            assert_eq!((st, val(&out)["code"].clone()), (404, serde_json::json!("not_found")), "{path}: {out}");
        }
        for path in &reads {
            let (st, out) = ask(get(path, Some(&admin))).await.unwrap();
            assert_eq!((st, val(&out)["code"].clone()), (404, serde_json::json!("not_found")), "{path}: {out}");
        }
        assert_eq!(journal(), before, "a refused D/ request writes nothing");
        let (_, out) = ask(get("/dev/v1/sessions", Some(&admin))).await.unwrap();
        assert_eq!(val(&out)["items"], serde_json::json!([]));
        // ALLOW: the caller's own new session is listed, alone
        let (st, body) = ask(post("/dev/v1/sessions", Some(&admin), &new_session))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let mine = val(&body)["session_id"].clone();
        let (_, out) = ask(get("/dev/v1/sessions", Some(&admin))).await.unwrap();
        let ids: Vec<_> = val(&out)["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["session_id"].clone())
            .collect();
        assert_eq!(ids, vec![mine]);
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn session_of_names_the_session_segment_only() {
    use crate::api::dev::session_of;
    assert_eq!(session_of("/dev/v1/sessions"), None);
    assert_eq!(session_of("/dev/v1/sessions?x=1"), None);
    assert_eq!(session_of("/dev/v1/sessions/ds_a"), Some("ds_a"));
    assert_eq!(session_of("/dev/v1/sessions/ds_a/builds/1"), Some("ds_a"));
    assert_eq!(session_of("/dev/v1/sessions/ds_a?x=1"), Some("ds_a"));
    assert_eq!(session_of("/dev/v1/sessions/"), Some(""));
    assert_eq!(session_of("/dev/v1/sessionsX/ds_a"), None);
    assert_eq!(session_of("/v1/system/registered-devices/nd_a"), None);
}

#[test]
fn run_paths_parse_only_the_four_d_runs_forms() {
    use crate::api::dev::{RunPath, run_path};
    let p = "/dev/v1/sessions";
    assert_eq!(
        run_path(&format!("{p}/ds_a/runs")),
        Some(RunPath::Collection("ds_a"))
    );
    assert_eq!(
        run_path(&format!("{p}/ds_a/runs/7")),
        Some(RunPath::Item("ds_a", 7))
    );
    assert_eq!(
        run_path(&format!("{p}/ds_a/runs/7/cancel")),
        Some(RunPath::Cancel("ds_a", 7))
    );
    for bad in [
        "/dev/v1/sessions/ds_a/runs/",
        "/dev/v1/sessions/ds_a/runs/07",
        "/dev/v1/sessions/ds_a/runs/0",
        "/dev/v1/sessions/ds_a/runs/+1",
        "/dev/v1/sessions/ds_a/runs/1/cancel/x",
        "/dev/v1/sessions/ds_a/runs/1/outcome",
        "/dev/v1/sessions/ds_a/runsx",
        "/dev/v1/sessions//runs",
        "/dev/v1/sessions/a/b/runs",
        "/dev/v1/sessions/ds_a/runs/99999999999",
        "/dev/v1/sessions/ds_a/builds",
    ] {
        assert_eq!(run_path(bad), None, "{bad}");
    }
}

/// The `dev_run` family is `0xC017` (coordinated with nv-stx3: `0xC00D`-`0xC015` are held on open branches and
/// `0xC016` is left for nv-stx3's import cache): a run record encodes under that type and decodes back unchanged, and
/// the neighbouring free codes decode to nothing.
#[test]
fn a_run_record_is_family_0xc017_and_round_trips() {
    use crate::store::{DevRun, HeartbeatSource, RunHeartbeat, RunOutcome, RunState};
    let r = DevRun {
        session: "ds_".to_owned() + &"a".repeat(26),
        seq: 3,
        scenario: "s3/put-get".to_owned(),
        seed: u64::MAX,
        cards: vec![NodeId::from_bytes([0x71; 16]).unwrap().to_text()],
        heartbeat: RunHeartbeat {
            source: HeartbeatSource::Session,
            timeout_s: 1800,
        },
        run_cap_s: 600,
        state: RunState::Finished,
        outcome: Some(RunOutcome::HarnessFailure),
        requested_by: "pr_".to_owned() + &"b".repeat(26),
        submitted_unix_ms: 1,
        finished_unix_ms: Some(2),
    };
    let (ty, version, payload) = Rec::Run(r.clone()).encode().unwrap();
    assert_eq!(ty, 0xC017);
    assert_eq!(version, 1);
    assert_eq!(Rec::decode(0xC017, version, &payload), Some(Rec::Run(r)));
    assert_eq!(Rec::decode(0xC016, version, &payload), None);
    // 0xC018 is dev_fault since S2.13 (nv-stx3 condition (a)): a run's payload is not a fault record
    assert_eq!(Rec::decode(0xC018, version, &payload), None);
    assert_eq!(Rec::decode(0xC019, version, &payload), None);
    let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(v["outcome"], "HarnessFailure");
}

/// S2.13 PR-4: a `D/bundles` record written before the capture (no `document`, `detail_code` or `captured_unix_ms`
/// member) still decodes, with the three `None`; a record without them encodes exactly as before (none of the three
/// members appears), and a captured record round-trips with all three.
#[test]
fn a_bundle_record_written_before_the_capture_still_decodes_and_encodes_as_before() {
    use crate::store::{BundleState, DevBundle};
    let legacy = serde_json::json!({
        "session": "ds_".to_owned() + &"a".repeat(26),
        "seq": 1,
        "label": "repro-1",
        "cards": [NodeId::from_bytes([0x71; 16]).unwrap().to_text()],
        "artifact_digests": [format!("sha256:{}", "ab".repeat(32))],
        "state": "requested",
        "bundle_digest": null,
        "requested_by": "pr_".to_owned() + &"b".repeat(26),
        "created_unix_ms": 1,
    });
    let payload = serde_json::to_vec(&legacy).unwrap();
    let Some(Rec::Bundle(old)) = Rec::decode(0xC009, 1, &payload) else {
        panic!("the legacy bundle record decodes")
    };
    assert_eq!(
        (
            old.state,
            old.document.clone(),
            old.detail_code.clone(),
            old.captured_unix_ms
        ),
        (BundleState::Requested, None, None, None)
    );
    let (ty, version, again) = Rec::Bundle(old.clone()).encode().unwrap();
    assert_eq!((ty, version), (0xC009, 1));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&again).unwrap(),
        legacy
    );
    let captured = DevBundle {
        state: BundleState::Captured,
        bundle_digest: Some(format!("sha256:{}", "cd".repeat(32))),
        document: Some(r#"{"schema":"nv-stx.repro-bundle.v1"}"#.to_owned()),
        captured_unix_ms: Some(2),
        ..old
    };
    let (_, _, bytes) = Rec::Bundle(captured.clone()).encode().unwrap();
    assert_eq!(Rec::decode(0xC009, 1, &bytes), Some(Rec::Bundle(captured)));
}

/// A `D/faults` record of `seq` in session `ds`, in `state`.
fn fault_record(ds: &str, seq: u32, state: crate::store::FaultState) -> crate::store::DevFault {
    use crate::store::{
        DevFault, FaultAction, FaultCleanup, FaultLifetime, FaultProbability, FaultTarget,
        FaultTrigger,
    };
    DevFault {
        session: ds.to_owned(),
        seq,
        failpoint: "mgt.journal.after_append_before_fsync".to_owned(),
        target: FaultTarget {
            node_id: NodeId::from_bytes([0x71; 16]).unwrap().to_text(),
            service: "nv-stx-agent".to_owned(),
            instance: None,
        },
        action: FaultAction::Delay { ms: 40 },
        trigger: FaultTrigger::Probability(FaultProbability {
            p: "0.5".to_owned(),
            seed: u64::MAX.to_string(),
        }),
        lifetime: FaultLifetime {
            max_hits: 2,
            expires_ms: 60_000,
        },
        cleanup: FaultCleanup::Auto,
        selector: None,
        state,
        requested_by: "pr_".to_owned() + &"b".repeat(26),
        created_unix_ms: 1,
        armed_id: Some(7),
        expires_unix_ms: Some(60_001),
        detail_code: None,
        hits: None,
        card_disarm: None,
        removed_unix_ms: None,
        evicted: false,
    }
}

/// S2.13 condition (a): `0xC018` is the console's `dev_fault` family. A fault record encodes under that type (JSON,
/// payload v1) and decodes back unchanged; `0xC019` stays skipped; the tombstone member is left out of a live record's
/// JSON. Applying records upserts by (`ds`, `seq`), a tombstone removes the record, and the session's high-water `seq`
/// survives the removal (a seq is never reused).
#[test]
fn a_fault_record_is_family_0xc018_round_trips_and_a_tombstone_removes_it() {
    use crate::store::{Enrollment, FaultState};
    let ds = "ds_".to_owned() + &"a".repeat(26);
    let r = fault_record(&ds, 3, FaultState::Armed);
    let (ty, version, payload) = Rec::Fault(r.clone()).encode().unwrap();
    assert_eq!((ty, version), (0xC018, 1));
    assert_eq!(
        Rec::decode(0xC018, version, &payload),
        Some(Rec::Fault(r.clone()))
    );
    assert_eq!(Rec::decode(0xC019, version, &payload), None);
    assert_eq!(Rec::decode(0xC017, version, &payload), None);
    let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    assert!(v.get("evicted").is_none(), "{v}");
    assert_eq!(v["action"], serde_json::json!({"delay": {"ms": 40}}));
    assert_eq!(v["trigger"]["probability"]["seed"], u64::MAX.to_string());

    let mut e = Enrollment::default();
    e.apply(Rec::Fault(r.clone()));
    e.apply(Rec::Fault(fault_record(&ds, 4, FaultState::Refused)));
    let removed = crate::store::DevFault {
        state: FaultState::Removed,
        hits: Some(2),
        ..r.clone()
    };
    e.apply(Rec::Fault(removed.clone()));
    assert_eq!(
        e.faults,
        vec![removed.clone(), fault_record(&ds, 4, FaultState::Refused)]
    );
    // the tombstone of seq 4, the session's highest: the record goes, its seq stays used
    let tomb = crate::store::DevFault {
        evicted: true,
        ..fault_record(&ds, 4, FaultState::Refused)
    };
    let (_, _, tp) = Rec::Fault(tomb.clone()).encode().unwrap();
    assert_eq!(Rec::decode(0xC018, 1, &tp), Some(Rec::Fault(tomb.clone())));
    e.apply(Rec::Fault(tomb));
    assert_eq!(e.faults, vec![removed]);
    assert_eq!(e.fault_seqs.get(&ds), Some(&4));
}

/// The `0xC018` payload of `fault_record(ds_a…, 3, armed)` with `selector` (its JSON text, or nothing) after `cleanup`:
/// the golden form, written out member by member so a serde change shows as a diff.
fn fault_golden(selector: &str) -> String {
    let node = NodeId::from_bytes([0x71; 16]).unwrap().to_text();
    format!(
        "{{\"session\":\"ds_{a}\",\"seq\":3,\"failpoint\":\"mgt.journal.after_append_before_fsync\",\
         \"target\":{{\"node_id\":\"{node}\",\"service\":\"nv-stx-agent\",\"instance\":null}},\
         \"action\":{{\"delay\":{{\"ms\":40}}}},\
         \"trigger\":{{\"probability\":{{\"p\":\"0.5\",\"seed\":\"18446744073709551615\"}}}},\
         \"lifetime\":{{\"max_hits\":2,\"expires_ms\":60000}},\"cleanup\":\"auto\",{selector}\
         \"state\":\"armed\",\"requested_by\":\"pr_{b}\",\"created_unix_ms\":1,\"armed_id\":7,\
         \"expires_unix_ms\":60001,\"detail_code\":null,\"hits\":null,\"card_disarm\":null,\
         \"removed_unix_ms\":null}}",
        a = "a".repeat(26),
        b = "b".repeat(26),
    )
}

/// S2.13 PR-3, `0xC018`'s optional `selector` (nv-stx3's SEAM-23 conditions):
/// - COMPAT: a record written before the key (the golden old form) decodes with `selector` `None`, and a record
///   without one encodes byte-identically to that old form.
/// - GOLDEN: a record with one encodes to the pinned form (the key after `cleanup`, IDs as text, the prefix as sent)
///   and decodes back unchanged; an unknown member inside it is refused, never ignored.
/// - Its `Debug` shows the prefix's length, never the prefix.
#[test]
fn a_fault_record_without_a_selector_keeps_the_old_form_and_one_with_it_is_pinned() {
    use crate::store::{FaultSelector, FaultState};
    use nv_stx_types::id::{BucketId, NamespaceId};
    let ds = "ds_".to_owned() + &"a".repeat(26);
    let old = fault_golden("");
    let r = fault_record(&ds, 3, FaultState::Armed);
    assert_eq!(
        Rec::decode(0xC018, 1, old.as_bytes()),
        Some(Rec::Fault(r.clone()))
    );
    let (_, _, payload) = Rec::Fault(r.clone()).encode().unwrap();
    assert_eq!(String::from_utf8(payload).unwrap(), old);

    let (ns, bk) = (
        NamespaceId::from_bytes([0x21; 16]).unwrap().to_text(),
        BucketId::from_bytes([0x22; 16]).unwrap().to_text(),
    );
    let with = FaultSelector {
        namespace_id: ns.clone(),
        bucket_id: bk.clone(),
        key_prefix: "logs/2026/".to_owned(),
    };
    let r = crate::store::DevFault {
        selector: Some(with.clone()),
        ..r
    };
    let golden = fault_golden(&format!(
        "\"selector\":{{\"namespace_id\":\"{ns}\",\"bucket_id\":\"{bk}\",\"key_prefix\":\"logs/2026/\"}},"
    ));
    let (_, _, payload) = Rec::Fault(r.clone()).encode().unwrap();
    assert_eq!(String::from_utf8(payload).unwrap(), golden);
    assert_eq!(
        Rec::decode(0xC018, 1, golden.as_bytes()),
        Some(Rec::Fault(r))
    );
    let extra = golden.replace("\"key_prefix\"", "\"bucket\":\"b\",\"key_prefix\"");
    assert_eq!(Rec::decode(0xC018, 1, extra.as_bytes()), None);
    let shown = format!("{with:?}");
    assert!(
        shown.contains("key_prefix_len: 10") && !shown.contains("logs/"),
        "{shown}"
    );
}

/// S2.13 PR-3: the relayed `dev.faults.arm` body carries the create's selector unchanged (key 8: the two IDs and the
/// prefix bytes), through the card's own encoding and decoding; a selector naming an ID that is not SEAM-02 text, or
/// an empty prefix, builds no body (the create's `ERR_MALFORMED_MESSAGE`).
#[test]
fn the_relayed_arm_carries_the_selector_unchanged() {
    use crate::api::dev::{FaultRequest, wire_arm};
    use nv_stx_console_proto::envelope::{DevFaultArm, FaultSelector};
    use nv_stx_types::id::{BucketId, NamespaceId};
    use std::num::NonZeroU32;
    let (ns, bk) = (
        NamespaceId::from_bytes([0x21; 16]).unwrap(),
        BucketId::from_bytes([0x22; 16]).unwrap(),
    );
    let body = serde_json::json!({
        "failpoint": "io.w6.before_commit",
        "target": {"node_id": NodeId::from_bytes([0x45; 16]).unwrap().to_text(), "service": "nv-stx-storage"},
        "action": {"error": {"code": "IO_COMMIT_AMBIGUOUS"}},
        "trigger": "always",
        "lifetime": {"max_hits": 1, "expires_ms": 60000},
        "selector": {"namespace_id": ns.to_text(), "bucket_id": bk.to_text(), "key_prefix": "logs/2026/"},
    });
    let req: FaultRequest = serde_json::from_value(body.clone()).unwrap();
    let arm = wire_arm(NonZeroU32::new(5).unwrap(), &req).unwrap();
    let want = FaultSelector {
        namespace_id: ns,
        bucket_id: bk,
        key_prefix: b"logs/2026/".to_vec(),
    };
    assert_eq!(arm.selector.as_ref(), Some(&want));
    let relayed = DevFaultArm::decode(&arm.encode().unwrap()).unwrap();
    assert_eq!(relayed.selector, Some(want));
    for (ptr, v) in [
        ("/selector/namespace_id", serde_json::json!(bk.to_text())),
        ("/selector/bucket_id", serde_json::json!("bk_x")),
        ("/selector/key_prefix", serde_json::json!("")),
    ] {
        let mut b = body.clone();
        *b.pointer_mut(ptr).unwrap() = v;
        let req: FaultRequest = serde_json::from_value(b).unwrap();
        assert!(wire_arm(NonZeroU32::MIN, &req).is_none(), "{ptr}");
    }
}

/// S2.13 condition (4): the per-session bound is fixed. At 256 records the next create evicts the session's oldest
/// terminal (refused or removed) record with a tombstone; with none terminal it is `ERR_LIMIT_EXCEEDED` (the card may
/// still hold every entry, so none is dropped). Another session's records never count.
#[test]
fn the_fault_bound_evicts_the_oldest_terminal_record_with_a_tombstone() {
    use crate::api::dev::MAX_FAULTS;
    use crate::store::{Enrollment, FaultState};
    assert_eq!(MAX_FAULTS, 256);
    let ds = "ds_".to_owned() + &"a".repeat(26);
    let other = "ds_".to_owned() + &"c".repeat(26);
    let mut e = Enrollment::default();
    for seq in 1..=10 {
        e.apply(Rec::Fault(fault_record(&other, seq, FaultState::Armed)));
    }
    let max = u32::try_from(MAX_FAULTS).unwrap();
    for seq in 1..=max {
        e.apply(Rec::Fault(fault_record(&ds, seq, FaultState::Armed)));
    }
    // DENY: none terminal
    assert_eq!(
        crate::api::dev::fault_evictions(&e, &ds),
        Err(nv_stx_errors::err::ERR_LIMIT_EXCEEDED)
    );
    // ALLOW: seq 9 and 5 terminal: the oldest (5) goes, as a tombstone of the record
    e.apply(Rec::Fault(fault_record(&ds, 9, FaultState::Removed)));
    e.apply(Rec::Fault(fault_record(&ds, 5, FaultState::Refused)));
    let recs = crate::api::dev::fault_evictions(&e, &ds).unwrap();
    assert_eq!(
        recs,
        vec![Rec::Fault(crate::store::DevFault {
            evicted: true,
            ..fault_record(&ds, 5, FaultState::Refused)
        })]
    );
    // below the bound: nothing
    for r in recs {
        e.apply(r);
    }
    assert_eq!(crate::api::dev::fault_evictions(&e, &ds), Ok(Vec::new()));
    assert_eq!(
        e.faults.iter().filter(|f| f.session == ds).count(),
        MAX_FAULTS - 1
    );
    assert_eq!(e.fault_seqs.get(&ds), Some(&max));
}

#[test]
fn a_scenario_is_one_code_and_one_name_of_the_allowed_bytes() {
    use crate::api::dev::valid_scenario;
    let longest = format!("s3/{}", "a".repeat(125));
    assert_eq!(longest.len(), 128);
    for good in [
        "s3/put-get",
        "cp-021/multipart_copy.v2",
        "a/b",
        "0/9",
        longest.as_str(),
    ] {
        assert!(valid_scenario(good), "{good}");
    }
    let too_long = format!("s3/{}", "a".repeat(126));
    for bad in [
        "",
        "s3",
        "s3/a/b",
        "/s3/a",
        "-s3/a",
        ".s3/a",
        "s3/",
        "/a",
        "s3/-a",
        "s3/.",
        "s3/..",
        "../a",
        "S3/put",
        "s3/put get",
        "s3/put*",
        "s3/put\u{e9}",
        too_long.as_str(),
    ] {
        assert!(!valid_scenario(bad), "{bad}");
    }
}

/// WP-D1-09, SEAM-17 §3.18.5 `D/runs` submit/list/detail/cancel, end to end through the real router. Nothing runs:
/// the console only records.
/// - DENY: no credential or a node token is 401; another principal's session is the concealed 404 on all four routes;
///   a session without `runs` is `CON_ACTION_NOT_DELEGATED`; a card the session did not pin is `CON_TARGET_MISMATCH`;
///   a heartbeat timeout or run cap outside 1-1800 s, a bad scenario, a missing seed or heartbeat, an unknown member
///   and bad cards are malformed; a seed in any form but the decimal string (a JSON number, `null`, a sign, a leading
///   zero, above `u64::MAX`) is 422 `MGT_FIELD_INVALID` on `seed` (nv-stx3's SEAM-17 ruling). None writes anything
///   (the journal's length is unchanged).
/// - ALLOW: the creator submits (201, `requested`, defaults 15 s and 600 s, all the session's cards, no outcome), at
///   both ends of the bounds, the seed's decimal string coming back unchanged from create and detail; shows and lists; cancels (200 `cancelled`) and a repeat answers the same record with
///   nothing written; a finished run is `ERR_OPERATION_NOT_CANCELLABLE`; a session stop ends its pending runs in the
///   same batch and leaves the finished and cancelled ones; all of it survives a store reopen.
#[test]
#[allow(clippy::too_many_lines)]
fn the_creator_submits_lists_shows_and_cancels_runs_and_every_refusal_writes_nothing() {
    use crate::store::{DevRun, DevSession, HeartbeatSource, RunHeartbeat, RunOutcome, RunState};
    let d = scratch("dev-runs");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card_a = NodeId::from_bytes([0x61; 16]).unwrap().to_text();
    let card_b = NodeId::from_bytes([0x62; 16]).unwrap().to_text();
    let unpinned = NodeId::from_bytes([0x63; 16]).unwrap().to_text();
    // another administrator's live session with a requested run (no second administrator exists on this branch, so
    // its records are seeded as that administrator's requests would have written them)
    let theirs = "ds_".to_owned() + &"e".repeat(26);
    let their_run = DevRun {
        session: theirs.clone(),
        seq: 1,
        scenario: "s3/put-get".to_owned(),
        seed: 1,
        cards: vec![card_a.clone()],
        heartbeat: RunHeartbeat {
            source: HeartbeatSource::Driver,
            timeout_s: 15,
        },
        run_cap_s: 600,
        state: RunState::Requested,
        outcome: None,
        requested_by: "pr_".to_owned() + &"f".repeat(26),
        submitted_unix_ms: 1,
        finished_unix_ms: None,
    };
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card_a, &["dev"])),
                    Rec::Device(device(&card_b, &["dev"])),
                    Rec::Device(device(&unpinned, &["dev"])),
                    Rec::Session(DevSession {
                        id: theirs.clone(),
                        cards: vec![card_a.clone()],
                        development_epochs: Vec::new(),
                        workspace: "ws-other".to_owned(),
                        permitted_operations: vec!["runs".to_owned()],
                        external_test_endpoints: Vec::new(),
                        state: DevSessionState::Created,
                        created_by: "pr_".to_owned() + &"f".repeat(26),
                        created_unix_ms: 1,
                        expires_unix_ms: u64::MAX,
                        workspace_reset: None,
                        ssh_recovery: None,
                    }),
                    Rec::Run(their_run.clone()),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mine = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let node = node_token();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let new_session = |ops: &[&str]| {
            serde_json::json!({
                "cards": [card_a, card_b],
                "workspace": "ws-lab-1",
                "permitted_operations": ops,
                "external_test_endpoints": [],
            })
        };
        let (st, body) = ask(post("/dev/v1/sessions", Some(&admin), &new_session(&["runs"])))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let mine = val(&body)["session_id"].as_str().unwrap().to_owned();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &new_session(&["builds"]),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let no_runs = val(&body)["session_id"].as_str().unwrap().to_owned();
        let runs = |ds: &str| format!("/dev/v1/sessions/{ds}/runs");
        let run = serde_json::json!({
            "scenario": "s3/put-get",
            "seed": "42",
            "heartbeat": {"source": "driver"},
        });
        let empty = serde_json::json!({});

        let before = journal();
        // DENY: no credential or a node token
        for a in [None, Some(node.as_str())] {
            let (st, body) = ask(post(&runs(&mine), a, &run)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = ask(get(&runs(&mine), a)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // DENY: another principal's session, on all four routes
        let theirs_base = runs(&theirs);
        for (req, what) in [
            (post(&theirs_base, Some(&admin), &run), "submit"),
            (get(&theirs_base, Some(&admin)), "list"),
            (get(&format!("{theirs_base}/1"), Some(&admin)), "detail"),
            (post(&format!("{theirs_base}/1/cancel"), Some(&admin), &empty), "cancel"),
        ] {
            let (st, body) = ask(req).await.unwrap();
            assert_eq!(
                (st, val(&body)["code"].clone()),
                (404, serde_json::json!("not_found")),
                "{what}: {body}"
            );
        }
        // DENY: a session without the `runs` operation
        let (st, body) = ask(post(&runs(&no_runs), Some(&admin), &run)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        // DENY: a card the session did not pin, alone or beside a pinned one
        for cards in [vec![unpinned.clone()], vec![card_a.clone(), unpinned.clone()]] {
            let mut r = run.clone();
            r["cards"] = serde_json::json!(cards);
            let (st, body) = ask(post(&runs(&mine), Some(&admin), &r)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "CON_TARGET_MISMATCH"), "{body}");
        }
        // DENY: the bounds and the request's shape, all malformed
        let seventeen: Vec<String> = (1..=17u8)
            .map(|i| NodeId::from_bytes([i; 16]).unwrap().to_text())
            .collect();
        let mut bad = Vec::new();
        for t in [0, 1801] {
            bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "driver", "timeout_s": t}}));
            bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "driver"}, "run_cap_s": t}));
        }
        for s in ["", "s3", "s3/a/b", "/s3/a", "-s3/a", ".s3/a", "s3/..", "S3/put", "s3/put get"] {
            bad.push(serde_json::json!({"scenario": s, "seed": "1", "heartbeat": {"source": "driver"}}));
        }
        bad.push(serde_json::json!({"scenario": format!("s3/{}", "a".repeat(126)), "seed": "1", "heartbeat": {"source": "driver"}}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "heartbeat": {"source": "driver"}}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1"}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "ssh"}}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"timeout_s": 15}}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "driver", "x": 1}}));
        bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "driver"}, "outcome": "Pass"}));
        for cards in [
            serde_json::json!([]),
            serde_json::json!([card_a, card_a]),
            serde_json::json!(["not-a-node"]),
            serde_json::json!(seventeen),
        ] {
            bad.push(serde_json::json!({"scenario": "s3/put-get", "seed": "1", "heartbeat": {"source": "driver"}, "cards": cards}));
        }
        for b in &bad {
            let (st, body) = ask(post(&runs(&mine), Some(&admin), b)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{b}: {body}");
        }
        // DENY: a seed in any form but its decimal string is the field problem seed (nv-stx3's SEAM-17 ruling): a JSON
        // number (in range or not), null, a sign, a leading zero, a fraction or exponent, a space, above u64::MAX
        for seed in [
            serde_json::json!(42),
            serde_json::json!(0),
            serde_json::json!(u64::MAX),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::Value::Null,
            serde_json::json!(""),
            serde_json::json!("01"),
            serde_json::json!("00"),
            serde_json::json!("-1"),
            serde_json::json!("+1"),
            serde_json::json!("1.5"),
            serde_json::json!("1e3"),
            serde_json::json!(" 1"),
            serde_json::json!("18446744073709551616"),
            serde_json::json!("99999999999999999999"),
            serde_json::json!("100000000000000000000"),
        ] {
            let b = serde_json::json!({"scenario": "s3/put-get", "seed": seed, "heartbeat": {"source": "driver"}});
            let (st, body) = ask(post(&runs(&mine), Some(&admin), &b)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (422, "MGT_FIELD_INVALID"), "{b}: {body}");
            assert_eq!(super::trust::field(&body), "seed", "{b}: {body}");
            assert_eq!(val(&body)["field_errors"][0]["pointer"], "/seed", "{body}");
        }
        assert_eq!(journal(), before, "a refused D/runs request writes nothing");
        assert_eq!(
            held.store()
                .read(|e| e.runs.clone())
                .unwrap(),
            vec![their_run.clone()],
            "another's run is untouched and no run was written"
        );
        let (st, body) = ask(get(&runs(&mine), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([])), "{body}");

        // ALLOW: submit with the defaults; shown and listed
        let (st, body) = ask(post(&runs(&mine), Some(&admin), &run)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let first = val(&body);
        assert_eq!(first["seq"], 1);
        assert_eq!(first["state"], "requested");
        assert_eq!(first["scenario"], "s3/put-get");
        assert_eq!(first["seed"], "42");
        assert_eq!(first["cards"], serde_json::json!([card_a, card_b]));
        assert_eq!(first["heartbeat"], serde_json::json!({"source": "driver", "timeout_s": 15}));
        assert_eq!(first["run_cap_s"], 600);
        assert!(first.get("outcome").is_none(), "{first}");
        assert!(first["submitted_at"].is_string(), "{first}");
        let (st, body) = ask(get(&format!("{}/1", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, first.clone()));
        let (st, body) = ask(get(&runs(&mine), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["items"].clone()), (200, serde_json::json!([first])));
        // ALLOW: both ends of the bounds, and a card subset
        let longest = format!("s3/{}", "a".repeat(125));
        let (st, body) = ask(post(
            &runs(&mine),
            Some(&admin),
            &serde_json::json!({
                "scenario": longest,
                "seed": "18446744073709551615",
                "cards": [card_b],
                "heartbeat": {"source": "session", "timeout_s": 1800},
                "run_cap_s": 1800,
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let second = val(&body);
        assert_eq!(second["seq"], 2);
        assert_eq!(second["seed"], "18446744073709551615");
        assert_eq!(second["cards"], serde_json::json!([card_b]));
        assert_eq!(second["heartbeat"], serde_json::json!({"source": "session", "timeout_s": 1800}));
        assert_eq!(second["run_cap_s"], 1800);
        // the seed's decimal string round-trips through the store: detail answers the create's record
        let (st, body) = ask(get(&format!("{}/2", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)), (200, second.clone()));
        let (st, body) = ask(post(
            &runs(&mine),
            Some(&admin),
            &serde_json::json!({
                "scenario": "cp-021/multipart.copy_v2",
                "seed": "0",
                "heartbeat": {"source": "driver", "timeout_s": 1},
                "run_cap_s": 1,
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        assert_eq!(val(&body)["seq"], 3);
        assert_eq!(val(&body)["seed"], "0");
        let (_, detail) = ask(get(&format!("{}/3", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!(val(&detail)["seed"], "0");
        let (st, _) = ask(get(&format!("{}/99", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!(st, 404);

        // ALLOW: cancel, then a repeat answers the same record and writes nothing
        let cancel = format!("{}/1/cancel", runs(&mine));
        let (st, body) = ask(post(&cancel, Some(&admin), &empty)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let cancelled = val(&body);
        assert_eq!(cancelled["state"], "cancelled");
        assert!(cancelled["finished_at"].is_string(), "{cancelled}");
        assert!(cancelled.get("outcome").is_none(), "{cancelled}");
        let before = journal();
        let (st, body) = ask(post(&cancel, Some(&admin), &empty)).await.unwrap();
        assert_eq!((st, val(&body)), (200, cancelled.clone()));
        assert_eq!(journal(), before, "a repeated cancel writes nothing");

        // DENY: a finished run is not cancellable (seeded: no route sets an outcome)
        let finished: Result<(), TxnError<()>> = held.store().transact(|_| {
            Ok((
                vec![Rec::Run(DevRun {
                    session: mine.clone(),
                    seq: 4,
                    state: RunState::Finished,
                    outcome: Some(RunOutcome::Pass),
                    finished_unix_ms: Some(2),
                    ..their_run.clone()
                })],
                (),
            ))
        });
        assert!(finished.is_ok());
        let before = journal();
        let (st, body) = ask(post(&format!("{}/4/cancel", runs(&mine)), Some(&admin), &empty))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (409, "ERR_OPERATION_NOT_CANCELLABLE"), "{body}");
        assert_eq!(journal(), before);
        let (_, body) = ask(get(&format!("{}/4", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!((val(&body)["state"].clone(), val(&body)["outcome"].clone()), (serde_json::json!("finished"), serde_json::json!("Pass")));

        // ALLOW: the stop ends the pending runs (2, 3) and leaves the cancelled (1) and finished (4) ones
        let (st, body) = ask(post(&format!("/dev/v1/sessions/{mine}/stop"), Some(&admin), &empty))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (200, serde_json::json!("stopped")), "{body}");
        let (_, body) = ask(get(&runs(&mine), Some(&admin))).await.unwrap();
        let states: Vec<_> = val(&body)["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["seq"].clone(), r["state"].clone()))
            .collect();
        assert_eq!(
            states,
            vec![
                (serde_json::json!(1), serde_json::json!("cancelled")),
                (serde_json::json!(2), serde_json::json!("cancelled")),
                (serde_json::json!(3), serde_json::json!("cancelled")),
                (serde_json::json!(4), serde_json::json!("finished")),
            ]
        );
        let (_, body) = ask(get(&format!("{}/1", runs(&mine)), Some(&admin))).await.unwrap();
        assert_eq!(val(&body), cancelled, "the earlier cancel is not rewritten");
        // a stopped session takes no new run
        let (st, body) = ask(post(&runs(&mine), Some(&admin), &run)).await.unwrap();
        assert_eq!((st, val(&body)["code"].clone()), (404, serde_json::json!("not_found")), "{body}");
        server.abort();
        mine
    });
    // all of it survives a reopen; another's run is untouched
    let s = ConsoleStore::open(&d).unwrap();
    s.read(|e| {
        let of = |ds: &str| {
            e.runs
                .iter()
                .filter(|r| r.session == ds)
                .map(|r| (r.seq, r.state, r.outcome))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of(&mine),
            vec![
                (1, RunState::Cancelled, None),
                (2, RunState::Cancelled, None),
                (3, RunState::Cancelled, None),
                (4, RunState::Finished, Some(RunOutcome::Pass)),
            ]
        );
        assert_eq!(of(&theirs), vec![(1, RunState::Requested, None)]);
        // the stop's C1 records: its own (op 1), then one run_cancel (op 9, code 72) per run it ended, 2 and 3; the
        // explicit cancel of 1 wrote its own earlier, and the finished 4 has none
        use nv_stx_telemetry::audit::proto::audit_details::Details;
        let sid = nv_stx_types::id::DevSessionId::parse_text(&mine)
            .unwrap()
            .as_bytes()
            .to_vec();
        let ops: Vec<(u32, u32, Option<u64>)> = crate::store::tests::c1_view(e)
            .into_iter()
            .filter(|v| v.kind == "con.dev_session.operation")
            .filter_map(|v| match v.event.details.and_then(|x| x.details) {
                Some(Details::ConDevSessionOperation(d)) if d.session_id == sid => {
                    Some((v.action, d.op, d.seq))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            ops.iter().rev().take(3).rev().copied().collect::<Vec<_>>(),
            vec![(63, 1, None), (72, 9, Some(2)), (72, 9, Some(3))],
            "{ops:?}"
        );
        assert_eq!(
            ops.iter()
                .filter(|o| o.1 == 9)
                .map(|o| o.2)
                .collect::<Vec<_>>(),
            vec![Some(1), Some(2), Some(3)],
            "one run_cancel record per cancelled run: {ops:?}"
        );
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// A body-less request of any method.
fn call(method: &str, path: &str, auth: Option<&str>) -> String {
    let auth = auth.map_or_else(String::new, |a| format!("authorization: Bearer {a}\r\n"));
    format!("{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}\r\n")
}

/// nv-stx3's ruling (1), 10 November 2026: the session view (`GET D` and the list) renders each pinned
/// `development_epoch` as its canonical decimal string, a JSON string, exact at `u64::MAX`; the stored record keeps
/// the number.
#[test]
fn the_session_view_renders_each_pinned_development_epoch_as_a_decimal_string() {
    let d = scratch("dev-epoch-text");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let a = NodeId::from_bytes([0x61; 16]).unwrap().to_text();
    let z = NodeId::from_bytes([0x62; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&a, &["dev"])),
                    Rec::Device(device(&z, &["dev"])),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({
                "cards": [a, z],
                "workspace": "ws-epoch",
                "permitted_operations": ["builds"],
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        // the pins D/start writes from each card's HELLO (tests/channel.rs drives start itself)
        let pins = vec![(a.clone(), 7_u64), (z.clone(), u64::MAX)];
        let pinned: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&ds).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    development_epochs: pins.clone(),
                    state: DevSessionState::Active,
                    ..x
                })],
                (),
            ))
        });
        assert!(pinned.is_ok());

        let (st, one) = ask(get(&format!("/dev/v1/sessions/{ds}"), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{one}");
        let (st, list) = ask(get("/dev/v1/sessions", Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{list}");
        for view in [val(&one), val(&list)["items"][0].clone()] {
            let rendered = view["development_epochs"].as_array().unwrap().clone();
            assert_eq!(rendered.len(), pins.len(), "{view}");
            for (r, (node, epoch)) in rendered.iter().zip(&pins) {
                assert_eq!(r["node_id"], node.as_str());
                let text = &r["development_epoch"];
                assert!(text.is_string(), "a JSON string, not a number: {r}");
                assert_eq!(text.as_str(), Some(epoch.to_string().as_str()), "{r}");
            }
        }
        assert_eq!(
            val(&one)["development_epochs"][1]["development_epoch"],
            "18446744073709551615"
        );
        // the stored record keeps the numbers
        assert_eq!(
            held.store()
                .read(|e| e.session(&ds).map(|x| x.development_epochs.clone()))
                .unwrap(),
            Some(pins.clone())
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// nv-stx3's ruling (2), 10 November 2026 (INV-MGT-34), and ruling (a) on #1798, through the real route. The planned
/// rows are every operation `schemas/openapi/nv-stx-dev.v1.openapi.json` marks with `x-nv-stx-stage`, read from the
/// document here as in the code, never a hand list. The refusal order is 401, 403, the concealed 404, then 501.
///
/// - ALLOW: the session's creator, a console administrator, gets 501 `unsupported_feature` / `ERR_FEATURE_PLANNED` on
///   every planned `D/…` row, and nothing is written; a served operation (`GET D/builds`) still answers its 200, to a
///   console.read-only administrator too.
/// - DENY: an unknown `/dev/v1` path, or a planned path under a method it does not list, is the concealed 404; no
///   session is the 401 (authentication before the planned answer); console.read-only holds no planned row (403
///   `AUZ_DENIED`); another creator's session and an unknown session are the concealed 404; none writes anything.
#[test]
#[allow(clippy::too_many_lines)]
fn a_planned_d_row_answers_unsupported_feature_to_its_creator_only() {
    use crate::store::ConsoleRole;
    use nv_stx_types::id::PrincipalId;
    let d = scratch("dev-planned");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x63; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> =
            s.transact(|_| Ok((vec![Rec::Device(device(&card, &["dev"]))], ())));
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let principal = PrincipalId::parse_text(
            val(&body)["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({
                "cards": [card],
                "workspace": "ws-planned",
                "permitted_operations": ["builds"],
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        let base = format!("/dev/v1/sessions/{ds}");
        // every operation the document marks planned (`x-nv-stx-stage`), read from the document itself, never a hand
        // list (nv-stx3's ruling (a) on #1798), under the session `s`
        let doc: serde_json::Value = serde_json::from_str(dev_openapi::DOC).unwrap();
        let digest = format!("sha256:{}", "ab".repeat(32));
        let planned = |s: &str| -> Vec<(String, String)> {
            dev_openapi::operations(&doc)
                .into_iter()
                .filter(|(_, _, op)| dev_openapi::planned(op))
                .map(|(m, t, _)| {
                    let path = dev_openapi::concrete(&t, s, &card, &digest);
                    (m, path)
                })
                .collect()
        };
        assert!(
            !planned(&ds).is_empty(),
            "the document marks no planned operation"
        );
        // a served operation, unaffected by the planned answer: the session's builds (a console.read-only row)
        let served = format!("{base}/builds");
        let concealed = |st: u16, out: &str, what: &str| {
            assert_eq!(
                (st, val(out)["code"].clone(), code(out)),
                (404, serde_json::json!("not_found"), String::new()),
                "{what}: {out}"
            );
        };
        let before = journal();

        // ALLOW: the creator, a console administrator: 501 unsupported_feature on every planned row
        for (method, path) in planned(&ds) {
            let (st, out) = ask(call(&method, &path, Some(&admin))).await.unwrap();
            assert_eq!(
                (st, val(&out)["code"].clone(), code(&out)),
                (
                    501,
                    serde_json::json!("unsupported_feature"),
                    "ERR_FEATURE_PLANNED".to_owned()
                ),
                "{method} {path}: {out}"
            );
        }
        // ALLOW (PRESERVE): a served operation is unaffected, its own 200 for the creator
        let (st, out) = ask(call("GET", &served, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "GET {served}: {out}");

        // DENY: an unknown path, and a planned path under a method it does not list, stay the concealed 404; the whole
        // debug-sessions family is retired (q78, docs PR #1637), so every path of it is unknown, never planned
        for (method, path) in [
            ("POST", format!("{base}/debug-sessions")),
            ("GET", format!("{base}/debug-sessions")),
            ("GET", format!("{base}/debug-sessions/1")),
            ("POST", format!("{base}/debug-sessions/1/attach")),
            ("POST", format!("{base}/debug-sessions/1/stop")),
            ("GET", format!("{base}/no-such-family")),
            ("POST", format!("{base}/runs/1/no-such-action")),
            ("PUT", format!("{base}/runs")),
            ("DELETE", format!("{base}/reset")),
            ("GET", "/dev/v1/no-such-collection".to_owned()),
        ] {
            let (st, out) = ask(call(method, &path, Some(&admin))).await.unwrap();
            concealed(st, &out, &format!("{method} {path}"));
        }
        assert_eq!(
            journal(),
            before,
            "a planned or unknown D/ request writes nothing"
        );

        // DENY: no session is the 401, before the planned answer (the served operation too)
        for (method, path) in planned(&ds)
            .into_iter()
            .chain([("GET".to_owned(), served.clone())])
        {
            let (st, out) = ask(call(&method, &path, None)).await.unwrap();
            assert_eq!(
                (st, code(&out).as_str()),
                (401, "AUZ_TOKEN_INVALID"),
                "{method} {path}: {out}"
            );
        }

        // DENY: console.read-only holds no planned row (no ROUTE_ACTIONS row: console.admin only), the 403 before the
        // planned answer; PRESERVE: it still reads the served D/builds (a read row)
        held.store()
            .set_role(principal, ConsoleRole::ReadOnly)
            .unwrap();
        for (method, path) in planned(&ds) {
            let (st, out) = ask(call(&method, &path, Some(&admin))).await.unwrap();
            assert_eq!(
                (st, code(&out).as_str()),
                (403, "AUZ_DENIED"),
                "{method} {path}: {out}"
            );
        }
        let (st, out) = ask(call("GET", &served, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "read-only GET {served}: {out}");
        held.store()
            .set_role(principal, ConsoleRole::Admin)
            .unwrap();

        // DENY: an unknown session and another creator's session are the concealed 404
        for (method, path) in planned("ds_unknown") {
            let (st, out) = ask(call(&method, &path, Some(&admin))).await.unwrap();
            concealed(st, &out, &format!("{method} {path}"));
        }
        let other = "pr_".to_owned() + &"c".repeat(26);
        let moved: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&ds).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    created_by: other.clone(),
                    ..x
                })],
                (),
            ))
        });
        assert!(moved.is_ok());
        let after_move = journal();
        for (method, path) in planned(&ds) {
            let (st, out) = ask(call(&method, &path, Some(&admin))).await.unwrap();
            concealed(st, &out, &format!("{method} {path}"));
        }
        assert_eq!(
            journal(),
            after_move,
            "a concealed D/ request writes nothing"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// WP-D1-04 task 3, `D/readiness` through the real router, with no card channel live (the live case is the agent's
/// real-console e2e).
/// - DENY: no credential is 401; another principal's session and an unknown one are the concealed 404.
/// - ALLOW: the creator's session lists its card: registered on this console (`ready`), no live development channel
///   (`not_ready`), and the three HELLO facts `unknown`, with no loaded core; once the card's registry record is gone,
///   `card_registered` is `not_ready`. A read: nothing is written.
#[test]
fn readiness_projects_the_registry_and_the_channel_for_the_creator_only() {
    let d = scratch("dev-readiness");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x44; 16]).unwrap().to_text();
    let theirs = "ds_".to_owned() + &"f".repeat(26);
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card, &["dev"])),
                    Rec::Session(crate::store::DevSession {
                        id: theirs.clone(),
                        cards: vec![card.clone()],
                        development_epochs: Vec::new(),
                        workspace: "ws-other".to_owned(),
                        permitted_operations: vec!["builds".to_owned()],
                        external_test_endpoints: Vec::new(),
                        state: DevSessionState::Created,
                        created_by: "pr_".to_owned() + &"c".repeat(26),
                        created_unix_ms: 1,
                        expires_unix_ms: u64::MAX,
                        workspace_reset: None,
                        ssh_recovery: None,
                    }),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({
                "cards": [card],
                "workspace": "ws-lab-1",
                "permitted_operations": ["builds"],
            }),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let mine = val(&body)["session_id"].as_str().unwrap().to_owned();
        let readiness = |ds: &str| format!("/dev/v1/sessions/{ds}/readiness");
        let before = journal();

        // DENY
        let (st, body) = ask(get(&readiness(&mine), None)).await.unwrap();
        assert_eq!(
            (st, code(&body).as_str()),
            (401, "AUZ_TOKEN_INVALID"),
            "{body}"
        );
        let unknown = "ds_".to_owned() + &"d".repeat(26);
        for ds in [&theirs, &unknown] {
            let (st, body) = ask(get(&readiness(ds), Some(&admin))).await.unwrap();
            assert_eq!(
                (st, val(&body)["code"].clone()),
                (404, serde_json::json!("not_found")),
                "{ds}: {body}"
            );
        }

        // ALLOW
        let entry = |node: &str, registered: &str| {
            serde_json::json!({
                "node_id": node,
                "core_installed": "unknown",
                "card_registered": registered,
                "development_enabled": "unknown",
                "development_channel_authenticated": "not_ready",
                "data_stack_ready": "unknown",
                "loaded_core": null,
            })
        };
        let (st, body) = ask(get(&readiness(&mine), Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)),
            (
                200,
                serde_json::json!({"session_id": mine, "cards": [entry(&card, "ready")]})
            ),
            "{body}"
        );
        assert_eq!(journal(), before, "a read writes nothing");
        // a second session card with no registry record on this console: not registered
        let other = NodeId::from_bytes([0x45; 16]).unwrap().to_text();
        let pinned: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&mine).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    cards: vec![card.clone(), other.clone()],
                    ..x
                })],
                (),
            ))
        });
        assert!(pinned.is_ok());
        let (st, body) = ask(get(&readiness(&mine), Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["cards"].clone()),
            (
                200,
                serde_json::json!([entry(&card, "ready"), entry(&other, "not_ready")])
            ),
            "{body}"
        );
        // review HIGH: an admin revoke or remove through the real routes keeps the record (state revoked/removed),
        // and readiness no longer reports the card as registered
        let gone = NodeId::from_bytes([0x46; 16]).unwrap().to_text();
        let pinned: Result<(), TxnError<()>> = held.store().transact(|e| {
            let x = e.session(&mine).unwrap().clone();
            Ok((
                vec![
                    Rec::Device(device(&gone, &["dev"])),
                    Rec::Session(crate::store::DevSession {
                        cards: vec![card.clone(), other.clone(), gone.clone()],
                        ..x
                    }),
                ],
                (),
            ))
        });
        assert!(pinned.is_ok());
        let (st, body) = ask(get(&readiness(&mine), Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["cards"][2].clone()),
            (200, entry(&gone, "ready")),
            "{body}"
        );
        let devices = "/v1/system/registered-devices";
        let (st, body) = ask(post(
            &format!("{devices}/{card}/credentials/revoke"),
            Some(&admin),
            &serde_json::json!({"reason": "card retired"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let (st, body) = ask(format!(
            "DELETE {devices}/{gone} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {admin}\r\ncontent-length: 0\r\n\r\n"
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let states = held.store().read(|e| {
            [&card, &gone]
                .iter()
                .map(|n| e.device(n).map(|d| d.state.clone()))
                .collect::<Vec<_>>()
        });
        assert!(
            matches!(states.as_deref(), Ok([Some(a), Some(b)]) if a == "revoked" && b == "removed"),
            "the records stay: {states:?}"
        );
        let (st, body) = ask(get(&readiness(&mine), Some(&admin))).await.unwrap();
        assert_eq!(
            (st, val(&body)["cards"].clone()),
            (
                200,
                serde_json::json!([
                    entry(&card, "not_ready"),
                    entry(&other, "not_ready"),
                    entry(&gone, "not_ready")
                ])
            ),
            "{body}"
        );
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// The `con.dev_session.fault` C1 records of `e`: (action, op, seq, failpoint, node ID text).
fn fault_audits(e: &crate::store::Enrollment) -> Vec<(u32, u32, u64, String, String)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let views = crate::store::tests::c1_view(e);
    e.c1.iter()
        .zip(views)
        .filter_map(|(r, v)| {
            let d = nv_stx_telemetry::audit::decode(&r.event).expect("a C1 event decodes");
            let ev = d.event();
            if ev.kind_code != nv_stx_telemetry::audit::kinds::CON_DEV_SESSION_FAULT {
                return None;
            }
            let Some(Details::ConDevSessionFault(x)) =
                ev.details.as_ref().and_then(|x| x.details.clone())
            else {
                panic!("con.dev_session.fault without its details");
            };
            let node = NodeId::from_bytes(<[u8; 16]>::try_from(&x.node_id[..]).unwrap()).unwrap();
            Some((v.action, x.op, x.seq, x.failpoint, node.to_text()))
        })
        .collect()
}

/// S2.13 WP-D1-13, `D/faults` through the real router with no live channel to the card (the card end is the agent's
/// real-console e2e). The console only relays, so with no session to the card nothing is armed:
/// - DENY (nothing written): no credential 401; another principal's or an unknown session the concealed 404; a session
///   without the `faults` operation `CON_ACTION_NOT_DELEGATED`; a card the session did not pin `CON_TARGET_MISMATCH`;
///   an unknown member, a lifetime out of the card wire type's bounds, a seed that is a JSON number and a two-part
///   failpoint 400; a DELETE with a body 400; an unknown seq the concealed 404.
/// - The relay: the create writes its `requested` record and its `con.dev_session.fault` record (action 91, op 1, seq
///   1, the failpoint, the card) before the request goes out; with no live session the send fails, so the record is
///   `refused` with `CON_CHANNEL_DISCONNECTED` and that code is the answer. Its remove (never armed) is `removed` with
///   its op-2 record (action 92), and a repeat remove answers it unchanged and writes nothing. All survive a reopen.
#[test]
#[allow(clippy::too_many_lines)]
fn d_faults_are_relayed_audited_and_refused_without_a_live_card_channel() {
    let d = scratch("dev-faults");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x45; 16]).unwrap().to_text();
    let other_card = NodeId::from_bytes([0x46; 16]).unwrap().to_text();
    let theirs = "ds_".to_owned() + &"e".repeat(26);
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&card, &["dev"])),
                    Rec::Session(crate::store::DevSession {
                        id: theirs.clone(),
                        cards: vec![card.clone()],
                        development_epochs: vec![(card.clone(), 7)],
                        workspace: "ws-other".to_owned(),
                        permitted_operations: vec!["faults".to_owned()],
                        external_test_endpoints: Vec::new(),
                        state: DevSessionState::Active,
                        created_by: "pr_".to_owned() + &"c".repeat(26),
                        created_unix_ms: 1,
                        expires_unix_ms: u64::MAX,
                        workspace_reset: None,
                        ssh_recovery: None,
                    }),
                ],
                (),
            ))
        });
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mine, admin_pr) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap().len();
        let delete = |path: &str, body: &str| {
            format!(
                "DELETE {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {admin}\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let mut ids = Vec::new();
        for ops in [vec!["faults"], vec!["runs"]] {
            let (st, body) = ask(post(
                "/dev/v1/sessions",
                Some(&admin),
                &serde_json::json!({"cards": [card], "workspace": "ws-faults", "permitted_operations": ops}),
            ))
            .await
            .unwrap();
            assert_eq!(st, 201, "{body}");
            ids.push(val(&body)["session_id"].as_str().unwrap().to_owned());
        }
        let (mine, no_faults) = (ids[0].clone(), ids[1].clone());
        // both as D/start leaves them: active, the card's epoch pinned (start itself needs a live channel)
        for ds in [&mine, &no_faults] {
            let started: Result<(), TxnError<()>> = held.store().transact(|e| {
                let x = e.session(ds).unwrap().clone();
                Ok((
                    vec![Rec::Session(crate::store::DevSession {
                        state: DevSessionState::Active,
                        development_epochs: vec![(card.clone(), 7)],
                        ..x
                    })],
                    (),
                ))
            });
            assert!(started.is_ok());
        }
        let admin_pr = held
            .store()
            .read(|e| e.session(&mine).unwrap().created_by.clone())
            .unwrap();
        let faults = |ds: &str| format!("/dev/v1/sessions/{ds}/faults");
        let good = serde_json::json!({
            "failpoint": "mgt.journal.after_persist_before_reply",
            "target": {"node_id": card, "service": "nv-stx-agent"},
            "action": {"error": {"code": "IO_COMMIT_AMBIGUOUS"}},
            "trigger": {"probability": {"p": "0.25", "seed": "18446744073709551615"}},
            "lifetime": {"max_hits": 3, "expires_ms": 60000},
        });

        // DENY: nothing written by any of these
        let before = journal();
        let (st, body) = ask(post(&faults(&mine), None, &good)).await.unwrap();
        assert_eq!(st, 401, "{body}");
        let unknown = "ds_".to_owned() + &"d".repeat(26);
        for ds in [&theirs, &unknown] {
            let (st, body) = ask(post(&faults(ds), Some(&admin), &good)).await.unwrap();
            assert_eq!((st, val(&body)["code"].clone()), (404, "not_found".into()), "{body}");
        }
        let (st, body) = ask(post(&faults(&no_faults), Some(&admin), &good))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        let mut elsewhere = good.clone();
        elsewhere["target"]["node_id"] = other_card.clone().into();
        let (st, body) = ask(post(&faults(&mine), Some(&admin), &elsewhere))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "CON_TARGET_MISMATCH"), "{body}");
        let mut bad = Vec::new();
        for (ptr, v) in [
            ("/extra", serde_json::json!(1)),
            ("/lifetime/max_hits", serde_json::json!(0)),
            ("/lifetime/expires_ms", serde_json::json!(3_600_001)),
            ("/trigger/probability/seed", serde_json::json!(7)),
            ("/failpoint", serde_json::json!("mgt.journal")),
        ] {
            let mut b = good.clone();
            if ptr == "/extra" {
                b["extra"] = v;
            } else {
                *b.pointer_mut(ptr).unwrap() = v;
            }
            bad.push(b);
        }
        // S2.13 PR-3: a storage point without a selector, and an agent point with one
        let selector = serde_json::json!({
            "namespace_id": nv_stx_types::id::NamespaceId::from_bytes([0x21; 16]).unwrap().to_text(),
            "bucket_id": nv_stx_types::id::BucketId::from_bytes([0x22; 16]).unwrap().to_text(),
            "key_prefix": "logs/2026/",
        });
        let mut storage = good.clone();
        storage["failpoint"] = "io.w6.before_commit".into();
        storage["target"]["service"] = "nv-stx-storage".into();
        storage["trigger"] = "always".into();
        let mut agent_selected = good.clone();
        agent_selected["selector"] = selector.clone();
        bad.push(storage.clone());
        bad.push(agent_selected);
        storage["selector"] = selector.clone();
        for b in &bad {
            let (st, body) = ask(post(&faults(&mine), Some(&admin), b)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{b}: {body}");
        }
        let (st, body) = ask(delete(&format!("{}/1", faults(&mine)), "{}")).await.unwrap();
        assert_eq!(st, 400, "a DELETE body is refused: {body}");
        let (st, body) = ask(delete(&format!("{}/9", faults(&mine)), "")).await.unwrap();
        assert_eq!(st, 404, "{body}");
        assert_eq!(journal(), before, "a refused D/faults request writes nothing");

        // the relay: recorded and audited, then refused by the missing channel (nothing armed anywhere)
        let (st, body) = ask(post(&faults(&mine), Some(&admin), &good)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (504, "CON_CHANNEL_DISCONNECTED"), "{body}");
        let (st, body) = ask(get(&format!("{}/1", faults(&mine)), Some(&admin)))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v = val(&body);
        assert_eq!(
            (
                v["state"].clone(),
                v["detail_code"].clone(),
                v["armed_id"].clone(),
                v["seq"].clone(),
                v["trigger"].clone()
            ),
            (
                "refused".into(),
                "CON_CHANNEL_DISCONNECTED".into(),
                serde_json::Value::Null,
                1.into(),
                good["trigger"].clone()
            ),
            "{body}"
        );
        let after_create = journal();
        // its remove: never armed, so removed here with its op-2 record; a repeat writes nothing
        let (st, body) = ask(delete(&format!("{}/1", faults(&mine)), "")).await.unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (200, "removed".into()), "{body}");
        let after_remove = journal();
        assert!(after_remove > after_create);
        let (st, again) = ask(delete(&format!("{}/1", faults(&mine)), "")).await.unwrap();
        assert_eq!((st, val(&again)), (200, val(&body)));
        assert_eq!(journal(), after_remove, "a repeat remove writes nothing");
        let (st, body) = ask(get(&faults(&mine), Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(val(&body)["items"].as_array().map(Vec::len), Some(1), "{body}");
        // ALLOW (S2.13 PR-3): a storage point with its selector is recorded with it and relayed (refused here by the
        // missing channel, as above); the view echoes it to the caller
        let (st, body) = ask(post(&faults(&mine), Some(&admin), &storage)).await.unwrap();
        assert_eq!((st, code(&body).as_str()), (504, "CON_CHANNEL_DISCONNECTED"), "{body}");
        let (st, body) = ask(get(&format!("{}/2", faults(&mine)), Some(&admin)))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["selector"].clone()), (200, selector), "{body}");
        let (st, body) = ask(get(&format!("{}/1", faults(&mine)), Some(&admin)))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["selector"].clone()), (200, serde_json::Value::Null), "{body}");
        server.abort();
        (mine, admin_pr)
    });
    // the records and the two audit records survive a reopen
    let s = ConsoleStore::open(&d).unwrap();
    s.read(|e| {
        let f: Vec<_> = e.faults.iter().filter(|f| f.session == mine).collect();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].state, crate::store::FaultState::Removed);
        assert_eq!(f[0].requested_by, admin_pr);
        assert_eq!(f[0].selector, None);
        assert_eq!(
            (
                f[1].seq,
                f[1].state,
                f[1].selector.as_ref().map(|s| s.key_prefix.as_str())
            ),
            (2, crate::store::FaultState::Refused, Some("logs/2026/"))
        );
        let fp = "mgt.journal.after_persist_before_reply".to_owned();
        assert_eq!(
            fault_audits(e),
            vec![
                (91, 1, 1, fp.clone(), card.clone()),
                (92, 2, 1, fp, card.clone()),
                (91, 1, 2, "io.w6.before_commit".to_owned(), card.clone())
            ]
        );
    })
    .unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// S2.13 EX-D1-10 and EX-D1-15 over a created session (no card is asked):
/// - create-body compatibility: a body of only a label (the PR-4b form) is 201 `requested`, and one with a well-formed
///   `workload` and `fixtures` is 201 too; a seed sent as a JSON number, a secret-shaped order entry (an `nvx1` token
///   prefix), a 43-byte name of base64 alphabet only, a non-canonical fixture digest and an unknown workload member are
///   refused (422 `MGT_FIELD_INVALID`, or 400 `ERR_MALFORMED_MESSAGE` for the unknown member) with nothing written;
/// - DENY: export of a `requested` bundle and of a `failed` one is 501 `ERR_FAILED_PREREQUISITE`, of an unknown seq the
///   concealed 404; a captured document with the administrator's bearer token planted in a label value, and one
///   with a bare 64-hex string outside `source_digest`/`symbol_digest`, are 422 `MGT_FIELD_INVALID` on `document`
///   with no value echoed; a stored document that does not match its digest is 500 `ERR_INTERNAL`;
/// - ALLOW: a clean captured document (with a bare hex `source_digest`) is answered as its exact stored bytes;
/// - no export writes anything (the journal is byte-identical before and after).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_bundles_export_refuses_a_planted_canary_and_a_bundle_not_captured() {
    use crate::store::{BundleState, DevBundle};
    let d = scratch("dev-bundle-export");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = NodeId::from_bytes([0x3a; 16]).unwrap().to_text();
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> =
            s.transact(|_| Ok((vec![Rec::Device(device(&card, &["dev", "observe"]))], ())));
        assert!(seeded.is_ok());
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = std::sync::Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let ask = |req: String| ask(&c, addr, req);
        let (_, body) = ask(login("root-admin", PASSWORD)).await.unwrap();
        let admin = val(&body)["access_token"].as_str().unwrap().to_owned();
        // the canary: the administrator's own bearer token, an nv-stx token
        assert!(admin.starts_with("nvx1"), "{admin}");
        let (st, body) = ask(post(
            "/dev/v1/sessions",
            Some(&admin),
            &serde_json::json!({"cards": [card], "workspace": "ws-export", "permitted_operations": ["bundles"]}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        let ds = val(&body)["session_id"].as_str().unwrap().to_owned();
        let bundles = format!("/dev/v1/sessions/{ds}/bundles");
        let count = || {
            held.store()
                .read(|e| e.bundles.iter().filter(|b| b.session == ds).count())
                .unwrap()
        };

        // create-body compatibility and the new members' checks
        let (st, body) = ask(post(&bundles, Some(&admin), &serde_json::json!({"label": "repro-1"})))
            .await
            .unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (201, "requested".into()), "{body}");
        let fixture = format!("sha256:{}", "f1".repeat(32));
        let full = serde_json::json!({
            "label": "repro-2",
            "workload": {"order": ["ct-io/put-crash-w4"], "seed": "7"},
            "fixtures": [{"name": "objects-1k", "digest": fixture}],
        });
        let (st, body) = ask(post(&bundles, Some(&admin), &full)).await.unwrap();
        assert_eq!((st, val(&body)["seq"].clone()), (201, 2.into()), "{body}");
        let refused = [
            ("workload seed as a number", serde_json::json!({"order": ["ct-io/a"], "seed": 7}), None, 422),
            (
                "a secret-shaped order entry",
                serde_json::json!({"order": ["nvx1a_planted/x"], "seed": "7"}),
                None,
                422,
            ),
            ("an unknown workload member", serde_json::json!({"order": ["ct-io/a"], "seed": "7", "note": "x"}), None, 400),
            ("a 43-byte base64-alphabet fixture name", serde_json::Value::Null, Some(("a".repeat(43), fixture.clone())), 422),
            ("a non-canonical fixture digest", serde_json::Value::Null, Some(("f".to_owned(), "f1".repeat(32))), 422),
        ];
        for (why, workload, fixture, status) in refused {
            let mut req = serde_json::json!({"label": "repro-x"});
            if !workload.is_null() {
                req["workload"] = workload;
            }
            if let Some((name, digest)) = fixture {
                req["fixtures"] = serde_json::json!([{"name": name, "digest": digest}]);
            }
            let (st, body) = ask(post(&bundles, Some(&admin), &req)).await.unwrap();
            let want = if status == 422 { "MGT_FIELD_INVALID" } else { "ERR_MALFORMED_MESSAGE" };
            assert_eq!((st, code(&body).as_str()), (status, want), "{why}: {body}");
            assert!(!body.contains(&admin), "{why}: the problem echoes the token");
        }
        assert_eq!(count(), 2, "a refused create writes nothing");

        // captured records as a capture leaves them, planted directly
        let hex = |b: &[u8]| crate::api::rollout::hex(b);
        let plant = |seq: u32, state: BundleState, doc: Option<serde_json::Value>, digest: Option<String>| {
            let text = doc.map(|v| {
                let mut t = String::new();
                super::channel::jcs_oracle(&v, &mut t);
                t
            });
            let bundle_digest = digest.or_else(|| {
                text.as_ref().map(|t| {
                    format!(
                        "sha256:{}",
                        hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, t.as_bytes()).as_ref())
                    )
                })
            });
            let mut rec: DevBundle = serde_json::from_value(serde_json::json!({
                "session": ds,
                "seq": seq,
                "label": "planted",
                "cards": [card],
                "artifact_digests": [],
                "state": "requested",
                "bundle_digest": null,
                "requested_by": "pr_x",
                "created_unix_ms": 1,
            }))
            .unwrap();
            rec.state = state;
            rec.bundle_digest = bundle_digest;
            rec.document = text.clone();
            rec.captured_unix_ms = Some(2);
            held.store()
                .transact(|_| Ok::<_, ()>((vec![Rec::Bundle(rec)], ())))
                .unwrap();
            text
        };
        let clean = serde_json::json!({
            "schema": "nv-stx.repro-bundle.v1",
            "bundle_id": 3,
            "cards": [{"node_id": card, "labels": {"rack": "r1"}}],
            "artifacts": [{"source_digest": "cd".repeat(32), "symbol_digest": null}],
        });
        let clean_text = plant(3, BundleState::Captured, Some(clean.clone()), None).unwrap();
        let mut canary = clean.clone();
        canary["cards"][0]["labels"]["note"] = admin.clone().into();
        plant(4, BundleState::Captured, Some(canary), None);
        let mut bare_hex = clean.clone();
        bare_hex["cards"][0]["labels"]["note"] = "cd".repeat(32).into();
        plant(5, BundleState::Captured, Some(bare_hex), None);
        plant(6, BundleState::Failed, None, None);
        plant(7, BundleState::Captured, Some(clean), Some(format!("sha256:{}", "00".repeat(32))));

        let journal = || std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        let before = journal();
        let export = |n: u32| post(&format!("{bundles}/{n}/export"), Some(&admin), &serde_json::json!({}));
        // ALLOW: the clean document, its exact bytes
        let (st, body) = ask(export(3)).await.unwrap();
        assert_eq!((st, body.as_str()), (200, clean_text.as_str()));
        // DENY
        for (n, status, want) in [
            (1, 501, "ERR_FAILED_PREREQUISITE"),
            (6, 501, "ERR_FAILED_PREREQUISITE"),
            (4, 422, "MGT_FIELD_INVALID"),
            (5, 422, "MGT_FIELD_INVALID"),
            (7, 500, "ERR_INTERNAL"),
        ] {
            let (st, body) = ask(export(n)).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (status, want), "seq {n}: {body}");
            assert!(!body.contains(&admin) && !body.contains("rack"), "seq {n}: {body}");
            if status == 422 {
                assert_eq!(val(&body)["field_errors"][0]["pointer"], "/document", "{body}");
            }
        }
        let (st, _) = ask(export(9)).await.unwrap();
        assert_eq!(st, 404);
        // a body with a member is malformed
        let (st, body) = ask(post(&format!("{bundles}/3/export"), Some(&admin), &serde_json::json!({"upload": true})))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{body}");
        assert_eq!(journal(), before, "an export writes nothing");

        // S2.13 M1 (XO: MAJOR, secrets): the detail scans a stored document too. Seq 4 is a capture as a pre-fix
        // console stored it, unscanned, with the token in a label: GET answers it captured with its digest but no
        // `document`, never echoing the value; the clean seq 3 keeps its document (ALLOW)
        let (st, body) = ask(get(&format!("{bundles}/4"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["state"].clone()), (200, "captured".into()), "{body}");
        assert!(val(&body).get("document").is_none(), "{body}");
        assert!(!body.contains(&admin), "the detail echoes the planted token: {body}");
        let (st, body) = ask(get(&format!("{bundles}/3"), Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut text = String::new();
        super::channel::jcs_oracle(&val(&body)["document"], &mut text);
        assert_eq!(text, clean_text, "{body}");
        server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
