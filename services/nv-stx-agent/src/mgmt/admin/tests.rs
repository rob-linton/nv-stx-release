//! `agent.admin.local` (SEAM-17 §3.18.2; SEAM-19 INV-DEP-15): the peer's uid decides before the body is read, a
//! non-root refusal is audited with its route's audit_code and changes nothing, and node-root's transitions answer 202
//! with the view. The handler tests take the peer as plain values (the production peer is the sealed `PeerCred`); one
//! test binds the real socket and is refused for the builder's own non-root uid.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::io::Cursor;
use std::os::unix::fs::MetadataExt;

use nv_stx_config::devmode::NodeMode;
use nv_stx_telemetry::audit::kinds::DEV_MODE_REFUSED;

use super::*;
use crate::devmode::tests::{DevCard, ROOT, dev_card, tmp};
use crate::journal::store::AUDIT_RECORD;

const KEY: &str = "ik_0123456789ABCDEFGHJKMNPQRS";
const PEER: Peer = Peer {
    uid: 1000,
    gid: 1000,
    pid: 31337,
};

/// The development-route tests serve no packages store; the reprovision tests are in `package/tests.rs`.
const NO_TRUST: TrustRoute<'static> = TrustRoute {
    packages: None,
    initial_pid_ns: true,
};

fn request(method: &str, path: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{extra}content-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn keyed(path: &str, body: &str) -> Vec<u8> {
    request("POST", path, &format!("idempotency-key: {KEY}\r\n"), body)
}

const ENABLE_BODY: &str =
    r#"{"disposable_data_area":"kingston1tb/dev","reason":"plugin development"}"#;
const DISABLE_BODY: &str = r#"{"reason":"done"}"#;

/// The status and body of one request from `peer`.
fn ask(dev: &DevMode, peer: Peer, req: &[u8]) -> (u16, serde_json::Value) {
    let out = respond(&mut Cursor::new(req.to_vec()), peer, dev, &NO_TRUST).expect("an answer");
    split(&out)
}

fn split(out: &[u8]) -> (u16, serde_json::Value) {
    let text = String::from_utf8(out.to_vec()).unwrap();
    let status: u16 = text[9..12].parse().unwrap();
    let body = text.split_once("\r\n\r\n").unwrap().1;
    (status, serde_json::from_str(body).unwrap())
}

/// The problem's `detail_code`, or its `code` for a concealed refusal.
fn detail(v: &serde_json::Value) -> &str {
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
}

/// The `action` (MGT audit_code) of every `dev.mode.refused` record.
fn refused_actions(c: &DevCard) -> Vec<u32> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == DEV_MODE_REFUSED)
        .map(|e| e.event().action)
        .collect()
}

/// DENY then ALLOW on one card (SEAM-19 INV-DEP-15, SEAM-17 OD-MGT-13): uid 1000 is refused 403
/// `MGT_LOCAL_ONLY_OPERATION` before its body is read (the declared body never arrives, and the answer is still the
/// refusal), with a `dev.mode.refused` record of audit_code 5 and no `0x8050`; then uid 0 with the same request enters
/// development and gets 202 with the view.
#[test]
fn a_non_root_peer_is_refused_before_its_body_and_root_enables() {
    let d = tmp("admin-peer");
    let c = dev_card(&d.0, true);
    // the head declares a body that is never sent: reading it would close the connection instead
    let head_only = request(
        "POST",
        ENABLE_PATH,
        &format!("idempotency-key: {KEY}\r\n"),
        "",
    );
    let head_only = String::from_utf8(head_only)
        .unwrap()
        .replace("content-length: 0", "content-length: 64")
        .into_bytes();
    let (status, body) = ask(&c.dev, PEER, &head_only);
    assert_eq!(status, 403);
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_ENABLE]);
    assert_eq!(c.mode_frames(), 0);
    assert_eq!(c.dev.state().mode, NodeMode::Production);
    // the same peer with a whole body: still refused, a second record, still nothing written
    let (status, _) = ask(&c.dev, PEER, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 403);
    let (status, _) = ask(&c.dev, PEER, &keyed(DISABLE_PATH, DISABLE_BODY));
    assert_eq!(status, 403);
    assert_eq!(
        refused_actions(&c),
        vec![ACTION_ENABLE, ACTION_ENABLE, ACTION_DISABLE]
    );
    assert_eq!(c.mode_frames(), 0);
    // PRESERVE: node-root on the same card
    let (status, view) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202, "{view}");
    assert_eq!(view["mode"], "development");
    assert_eq!(view["development_epoch"], "2");
    assert_eq!(view["verification_policy"], "development_unsigned_allowed");
    assert_eq!(c.mode_frames(), 1);
}

/// DENY: a non-root peer on a path neither route names is refused 403 too (no route is revealed to it), audited as
/// audit_code 1 `unrouted`.
#[test]
fn a_non_root_peer_on_an_unrouted_path_is_audited_unrouted() {
    let d = tmp("admin-unrouted");
    let c = dev_card(&d.0, true);
    let (status, body) = ask(&c.dev, PEER, &keyed("/local/v1/node/claim", "{}"));
    assert_eq!(status, 403);
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED]);
}

/// ALLOW: enable then disable by node-root answer 202 with the view; the disable persists `Disabling` at epoch + 1,
/// runs the sequence and answers `production_ineligible` at that epoch (SEAM-17 §3.18.2 "on success `mode =
/// production_ineligible`"), with the production policy and no unfinished transition.
#[test]
fn root_enables_then_disables_with_202() {
    let d = tmp("admin-root");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let (status, view) = ask(&c.dev, ROOT, &keyed(DISABLE_PATH, DISABLE_BODY));
    assert_eq!(status, 202, "{view}");
    assert_eq!(view["mode"], "production_ineligible");
    assert_eq!(view["development_epoch"], "3");
    assert_eq!(view["verification_policy"], "production_signed");
    assert_eq!(view["production_eligible"], false);
    assert!(view["transition"].is_null(), "{view}");
    assert_eq!(c.mode_frames(), 3);
    assert!(refused_actions(&c).is_empty());
}

/// DENY: a refused entry is 409 `state_conflict` `MGT_MODE_ENTRY_REJECTED` with every failed check in `params.reasons`
/// and the mode in `params.mode`; nothing but its audit record is written. A disable outside development is 409
/// `MGT_DEV_MODE_REQUIRED`.
#[test]
fn a_refused_entry_names_every_failed_check() {
    let d = tmp("admin-entry");
    let c = dev_card(&d.0, false);
    let (status, body) = ask(
        &c.dev,
        ROOT,
        &keyed(ENABLE_PATH, r#"{"reason":"no data area"}"#),
    );
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "state_conflict");
    assert_eq!(detail(&body), "MGT_MODE_ENTRY_REJECTED");
    assert_eq!(
        body["params"]["reasons"],
        serde_json::json!(["dedicated_card", "no_attached_customer_data"])
    );
    assert_eq!(body["params"]["mode"], "production");
    assert_eq!(c.mode_frames(), 0);
    assert_eq!(refused_actions(&c), vec![ACTION_ENABLE]);
    let (status, body) = ask(&c.dev, ROOT, &keyed(DISABLE_PATH, DISABLE_BODY));
    assert_eq!(status, 409);
    assert_eq!(detail(&body), "MGT_DEV_MODE_REQUIRED");
    assert_eq!(refused_actions(&c), vec![ACTION_ENABLE, ACTION_DISABLE]);
    assert_eq!(c.mode_frames(), 0);
}

/// DENY, uid 0: an unknown route or method is the concealed 404; a missing or invalid `Idempotency-Key`, chunked
/// framing, an oversized body, a non-object body, an unknown member and a reason outside its rule are each refused
/// before the state machine, and none of them writes anything.
#[test]
fn root_framing_refusals_change_nothing() {
    let d = tmp("admin-framing");
    let c = dev_card(&d.0, true);
    let before = c.frames().len();
    let cases: Vec<(Vec<u8>, u16, &str)> = vec![
        (keyed("/local/v1/development", "{}"), 404, "not_found"),
        (
            request(
                "GET",
                ENABLE_PATH,
                &format!("idempotency-key: {KEY}\r\n"),
                "",
            ),
            404,
            "not_found",
        ),
        (
            request("POST", ENABLE_PATH, "", ENABLE_BODY),
            400,
            "ERR_IDEMPOTENCY_KEY_REQUIRED",
        ),
        (
            request(
                "POST",
                ENABLE_PATH,
                "idempotency-key: short\r\n",
                ENABLE_BODY,
            ),
            400,
            "ERR_IDEMPOTENCY_KEY_INVALID",
        ),
        (
            request(
                "POST",
                ENABLE_PATH,
                &format!("idempotency-key: {KEY}\r\ntransfer-encoding: chunked\r\n"),
                ENABLE_BODY,
            ),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            keyed(
                ENABLE_PATH,
                &format!(r#"{{"reason":"{}"}}"#, "a".repeat(5000)),
            ),
            413,
            "ERR_LIMIT_EXCEEDED",
        ),
        (keyed(ENABLE_PATH, "[]"), 400, "ERR_MALFORMED_MESSAGE"),
        (
            keyed(ENABLE_PATH, r#"{"reason":"x","mode":"development"}"#),
            400,
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            keyed(ENABLE_PATH, r#"{"reason":""}"#),
            422,
            "MGT_FIELD_INVALID",
        ),
        (
            keyed(ENABLE_PATH, "{\"reason\":\"tab\\there\"}"),
            422,
            "MGT_FIELD_INVALID",
        ),
        (keyed(DISABLE_PATH, "{}"), 400, "ERR_MALFORMED_MESSAGE"),
    ];
    for (req, want_status, want) in cases {
        let (status, body) = ask(&c.dev, ROOT, &req);
        assert_eq!(
            (status, detail(&body)),
            (want_status, want),
            "{}",
            String::from_utf8_lossy(&req)
        );
    }
    assert_eq!(c.frames().len(), before);
    assert_eq!(c.dev.state().mode, NodeMode::Production);
}

/// DENY on the real socket (SEAM-12 INV-NET-39): `bind` opens `agent/admin.sock` 0600 through `bind_unix`, and a
/// connection from this test, whose uid the kernel reports through `SO_PEERCRED` at accept, is refused 403 and audited:
/// the builder runs the tests as a non-root uid, and no header can claim another.
#[test]
fn the_real_socket_refuses_the_builders_non_root_uid() {
    let d = tmp("admin-socket");
    let c = dev_card(&d.0, true);
    let run = d.0.join("run");
    std::fs::create_dir_all(run.join("agent")).unwrap();
    // harness: bind_unix refuses a group- or other-writable directory, whatever the builder's umask
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(run.join("agent"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = std::fs::metadata(&run).unwrap().uid();
    assert_ne!(uid, 0, "this test proves the refusal of a non-root peer");
    let l = bind(&run).unwrap();
    let mode = std::fs::metadata(l.path()).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dev = Arc::clone(&c.dev);
    let server = std::thread::spawn(move || {
        let (stream, cred) = l.accept().unwrap();
        let peer = Peer {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: u32::try_from(cred.pid()).unwrap_or(0),
        };
        connection(stream, peer, &dev, &NO_TRUST);
        peer
    });
    // the SEAM-12 §3.3 path, written out: the bind took it from the generated registry row
    let mut client = UnixStream::connect(run.join("agent/admin.sock")).unwrap();
    client.write_all(&keyed(ENABLE_PATH, ENABLE_BODY)).unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).unwrap();
    let peer = server.join().unwrap();
    assert_eq!(peer.uid, uid);
    let (status, body) = split(&out);
    assert_eq!(status, 403);
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_ENABLE]);
    assert_eq!(c.mode_frames(), 0);
    assert_eq!(c.dev.state().mode, NodeMode::Production);
}

/// WP-D1-03 `core update`. DENY: a non-root peer is refused 403 before its body, audited as `unrouted` (1) until the
/// route has its own audit_code; with no packages store root gets 503 and nothing is queued; a malformed digest is
/// 422 `MGT_FIELD_INVALID`. (The plan, the eligibility gate and the queued request: `package/tests.rs`.)
#[test]
fn core_update_is_root_only_and_needs_the_packages_store() {
    let d = tmp("admin-core-update");
    let c = dev_card(&d.0, true);
    let body = format!(r#"{{"artifact":"sha256:{}"}}"#, "ab".repeat(32));
    let (status, b) = ask(&c.dev, PEER, &keyed(CORE_UPDATE_PATH, &body));
    assert_eq!(status, 403);
    assert_eq!(detail(&b), "MGT_LOCAL_ONLY_OPERATION");
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED]);
    let (status, b) = ask(&c.dev, ROOT, &keyed(CORE_UPDATE_PATH, &body));
    assert_eq!(status, 503, "{b}");
    let (status, b) = ask(
        &c.dev,
        ROOT,
        &keyed(CORE_UPDATE_PATH, r#"{"artifact":"sha256:zz"}"#),
    );
    assert_eq!(status, 422, "{b}");
    assert_eq!(detail(&b), "MGT_FIELD_INVALID");
    let (status, _) = ask(
        &c.dev,
        ROOT,
        &keyed(CORE_UPDATE_PATH, r#"{"artifact":"x","extra":1}"#),
    );
    assert_eq!(status, 400);
}

/// S5.5 (WP-D4-05): `POST /local/v1/development/requalify` on this socket.
/// DENY: a non-root peer is 403 `MGT_LOCAL_ONLY_OPERATION` before its body, audited with action 105; node-root on a
/// node awaiting requalification with nothing restored (no live facts and no test-clock frontier source: the card of a
/// handler test) is 409
/// `MGT_MODE_ENTRY_REJECTED` naming every unmet requirement, and nothing but the refusal's audit record is written. A
/// body field that would carry a requirement is refused as malformed: every requirement is the agent's live reading.
#[test]
fn requalify_is_root_only_and_names_what_is_missing() {
    let d = tmp("admin-requalify");
    let c = dev_card(&d.0, true);
    ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    ask(&c.dev, ROOT, &keyed(DISABLE_PATH, DISABLE_BODY));
    assert_eq!(development_action(REQUALIFY_PATH), Some(105));
    let body = r#"{"reason":"signed core back"}"#;
    let (status, v) = ask(&c.dev, PEER, &keyed(REQUALIFY_PATH, body));
    assert_eq!((status, detail(&v)), (403, "MGT_LOCAL_ONLY_OPERATION"));
    let (status, v) = ask(
        &c.dev,
        ROOT,
        &keyed(
            REQUALIFY_PATH,
            r#"{"reason":"r","credentials_rotated":true}"#,
        ),
    );
    assert_eq!(status, 400, "{v}");
    let (status, v) = ask(&c.dev, ROOT, &keyed(REQUALIFY_PATH, body));
    assert_eq!(
        (status, detail(&v)),
        (409, "MGT_MODE_ENTRY_REJECTED"),
        "{v}"
    );
    assert_eq!(v["params"]["mode"], "production_ineligible");
    assert_eq!(
        v["params"]["reasons"],
        serde_json::json!([
            "dev_artifacts_present",
            "core_not_restored",
            "providers_or_config_not_restored",
            "credentials_not_rotated",
            "no_fresh_admission",
            // test clock (a): no frontier source on a handler test's card, so the fifth requirement is pending too
            "test_clock_frontiers_discarded"
        ])
    );
    assert_eq!(refused_actions(&c), vec![105, 105]);
    assert_eq!(c.mode_frames(), 3);
    assert_eq!(c.dev.state().mode, NodeMode::ProductionIneligible);
}

/// S5.5 slice 2, `POST /local/v1/identity/rotate-mk` (audit_code 103). DENY: a non-root peer (403, before its body),
/// a body that carries anything but a reason (400), and uid 0 on a node not production-ineligible (409, audited 103,
/// nothing written). ALLOW: uid 0 on a production-ineligible node gets 202 with key epoch 2, the new `nvfp1:`
/// fingerprint and `restart_required`, the floors are at key epoch 2, and the batch's audit record is
/// `id.recovery.mk_rotated` with action 103.
#[test]
fn rotate_mk_is_root_only_and_only_from_production_ineligible() {
    use nv_stx_identity::floors::FloorStore;
    use nv_stx_telemetry::audit::kinds::ID_RECOVERY_MK_ROTATED;
    let d = tmp("admin-rotate-mk");
    let c = dev_card(&d.0, true);
    assert_eq!(development_action(ROTATE_MK_PATH), Some(103));
    let body = r#"{"reason":"development exit"}"#;
    let (status, v) = ask(&c.dev, PEER, &keyed(ROTATE_MK_PATH, body));
    assert_eq!((status, detail(&v)), (403, "MGT_LOCAL_ONLY_OPERATION"));
    let (status, v) = ask(
        &c.dev,
        ROOT,
        &keyed(ROTATE_MK_PATH, r#"{"reason":"r","fingerprint":"nvfp1:x"}"#),
    );
    assert_eq!(status, 400, "{v}");
    let before = c.frames().len();
    let (status, v) = ask(&c.dev, ROOT, &keyed(ROTATE_MK_PATH, body));
    assert_eq!(
        (status, detail(&v)),
        (409, "MGT_MODE_ENTRY_REJECTED"),
        "{v}"
    );
    assert_eq!(v["params"]["mode"], "production");
    assert_eq!(refused_actions(&c), vec![103, 103]);
    assert_eq!(
        c.frames().len(),
        before + 1,
        "only the refusal's audit record"
    );
    ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    ask(&c.dev, ROOT, &keyed(DISABLE_PATH, DISABLE_BODY));
    assert_eq!(c.dev.state().mode, NodeMode::ProductionIneligible);
    let (status, v) = ask(&c.dev, ROOT, &keyed(ROTATE_MK_PATH, body));
    assert_eq!(status, 202, "{v}");
    assert_eq!(v["key_epoch"], 2);
    assert_eq!(v["restart_required"], true);
    let fp = v["mk_fingerprint"].as_str().unwrap();
    assert!(fp.starts_with("nvfp1:"), "{fp}");
    let f = c.floors.load().unwrap();
    assert_eq!(f.key_epoch.get(), 2);
    assert_eq!(f.mk_fingerprint.display(), fp);
    let rotated: Vec<u32> = c
        .frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| nv_stx_telemetry::audit::decode(&f.payload).unwrap())
        .filter(|e| e.event().kind_code == ID_RECOVERY_MK_ROTATED)
        .map(|e| e.event().action)
        .collect();
    assert_eq!(rotated, vec![103]);
    assert_eq!(c.dev.state().mode, NodeMode::ProductionIneligible);
}
