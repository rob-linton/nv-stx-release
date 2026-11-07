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

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::id::NodeId;

use super::{PASSWORD, ask, client, code, login, node_token};
use crate::store::tests::scratch;
use crate::store::{BuildState, ConsoleStore, Rec, RegisteredDevice, TxnError};
use crate::{TLS_CERT_FILE, init, prepare};

fn device(node: &str, actions: &[&str]) -> RegisteredDevice {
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
                "permitted_operations": ["dev.capabilities.get", "builds", "artifacts", "bundles"],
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
        vec![(session_id, 1)]
    );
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
