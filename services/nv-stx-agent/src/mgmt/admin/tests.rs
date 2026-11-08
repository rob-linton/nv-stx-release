//! `agent.admin.local` (SEAM-17 §3.18.2; SEAM-19 INV-DEP-15): the peer's uid decides before the body is read, a
//! non-root refusal is audited with its route's audit_code and changes nothing, and node-root's transitions answer 202
//! with the view. The handler tests take the peer as plain values (the production peer is the sealed `PeerCred`); one
//! test binds the real socket and is refused for the builder's own non-root uid.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // test module; SEAM-01 §3.11

use std::io::Cursor;
use std::os::unix::fs::MetadataExt;

use nv_stx_config::dev_grant_record as grant_rec;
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
    let mut client = UnixStream::connect(run.join(SOCKET)).unwrap();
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

// ---------------------------------------------------------------------------------------------------------------
// POST /local/v1/development/grants (WP-D1-05 task 5; XO ruling (A), nv-stx-59's amendment)
// ---------------------------------------------------------------------------------------------------------------

const BUILD: &str = "sha256:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e";

/// A grant body for `pid`.
fn grant_body(pid: u32) -> String {
    format!(
        r#"{{"target_build":"{BUILD}","pid":{pid},"capabilities":["step","attach"],"ttl_s":600,"target_kind":"provider"}}"#
    )
}

/// The `0x0051` frames in the journal.
fn grant_frames(c: &DevCard) -> Vec<nv_stx_journal::frame::Frame> {
    c.frames()
        .into_iter()
        .filter(|f| f.record_type == grant_rec::RECORD_TYPE)
        .collect()
}

/// This test process: a pid that is running, whose `/proc/<pid>/stat` the builder can read.
fn own_pid() -> u32 {
    std::process::id()
}

/// Field 22 of `/proc/<pid>/stat`, read by this test on its own: the fields after the last `)` counted from field 3.
fn oracle_start_time(pid: u32) -> u64 {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after = &text[text.rfind(')').unwrap() + 1..];
    let fields: Vec<&str> = after.split(' ').filter(|s| !s.is_empty()).collect();
    fields[22 - 3].trim().parse().unwrap()
}

/// CLOCK_BOOTTIME in ms from `/proc/uptime`, read by this test on its own.
fn oracle_uptime_ms() -> u64 {
    let text = std::fs::read_to_string("/proc/uptime").unwrap();
    let first = text.split(' ').next().unwrap();
    let (s, cs) = first.split_once('.').unwrap();
    s.parse::<u64>().unwrap() * 1000 + cs.parse::<u64>().unwrap() * 10
}

/// The kernel's boot_id, read by this test on its own.
fn oracle_boot_id() -> [u8; 16] {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    let hex: String = text.trim().chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// DENY: a non-root peer is refused 403 `MGT_LOCAL_ONLY_OPERATION` before its body is read (the declared body never
/// arrives), audited `dev.mode.refused` with audit_code 1 `unrouted`; no `0x0051` is written, in development too.
#[test]
fn the_grant_route_refuses_a_non_root_peer_before_its_body() {
    let d = tmp("admin-grant-peer");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let head_only = String::from_utf8(request(
        "POST",
        GRANTS_PATH,
        &format!("idempotency-key: {KEY}\r\n"),
        "",
    ))
    .unwrap()
    .replace("content-length: 0", "content-length: 64")
    .into_bytes();
    let (status, body) = ask(&c.dev, PEER, &head_only);
    assert_eq!(status, 403);
    assert_eq!(detail(&body), "MGT_LOCAL_ONLY_OPERATION");
    let (status, _) = ask(&c.dev, PEER, &keyed(GRANTS_PATH, &grant_body(own_pid())));
    assert_eq!(status, 403);
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED, ACTION_UNROUTED]);
    assert!(grant_frames(&c).is_empty());
}

/// DENY (nv-stx-59's condition 3): outside the initial pid namespace the route refuses every peer, root included,
/// before its body, audited; nothing is written.
#[test]
fn the_grant_route_refuses_outside_the_initial_pid_namespace() {
    let d = tmp("admin-grant-ns");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let nested = TrustRoute {
        packages: None,
        initial_pid_ns: false,
    };
    for peer in [ROOT, PEER] {
        let out = respond(
            &mut Cursor::new(keyed(GRANTS_PATH, &grant_body(own_pid()))),
            peer,
            &c.dev,
            &nested,
        )
        .unwrap();
        let (status, body) = split(&out);
        assert_eq!((status, detail(&body)), (403, "MGT_LOCAL_ONLY_OPERATION"));
    }
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED, ACTION_UNROUTED]);
    assert!(grant_frames(&c).is_empty());
}

/// DENY: root on a node in production is refused 409 `MGT_DEV_MODE_REQUIRED` and audited; no grant.
#[test]
fn the_grant_route_refuses_production_with_409() {
    let d = tmp("admin-grant-prod");
    let c = dev_card(&d.0, true);
    let (status, body) = ask(&c.dev, ROOT, &keyed(GRANTS_PATH, &grant_body(own_pid())));
    assert_eq!(
        (status, detail(&body)),
        (409, "MGT_DEV_MODE_REQUIRED"),
        "{body}"
    );
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED]);
    assert!(grant_frames(&c).is_empty());
    assert_eq!(c.dev.state().mode, NodeMode::Production);
}

/// DENY (nv-stx-59's condition 3): a pid that is not running (no `/proc/<pid>`; above every pid_max) is refused 422
/// `MGT_FIELD_INVALID` naming `pid`, with the reason in `params`, audited; no grant.
#[test]
fn the_grant_route_refuses_an_unknown_pid() {
    let d = tmp("admin-grant-pid");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let (status, body) = ask(&c.dev, ROOT, &keyed(GRANTS_PATH, &grant_body(u32::MAX)));
    assert_eq!(
        (status, detail(&body)),
        (422, "MGT_FIELD_INVALID"),
        "{body}"
    );
    assert_eq!(body["field_errors"][0]["field_id"], "pid");
    assert_eq!(body["params"]["reason"], "the pid is not running");
    assert_eq!(refused_actions(&c), vec![ACTION_UNROUTED]);
    assert!(grant_frames(&c).is_empty());
}

/// DENY: a bad body (not an object, an unknown or a missing member) is 400; each member outside its rule is 422 naming
/// it; a GET is the concealed 404; none of them writes anything.
#[test]
fn the_grant_route_refuses_a_bad_body_and_an_unknown_member() {
    let d = tmp("admin-grant-body");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let before = c.frames().len();
    let pid = own_pid();
    let good = grant_body(pid);
    let swap = |from: &str, to: &str| good.replace(from, to);
    let cases: Vec<(String, u16, &str, Option<&str>)> = vec![
        ("[]".into(), 400, "ERR_MALFORMED_MESSAGE", None),
        (
            good.replace("}", r#","mode":"development"}"#),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            swap(r#","target_kind":"provider""#, ""),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            swap(r#""ttl_s":600"#, r#""ttl_s":-1"#),
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            swap("sha256:5e5e", "sha256:5E5e"),
            422,
            "MGT_FIELD_INVALID",
            Some("target_build"),
        ),
        (
            swap(&format!(r#""pid":{pid}"#), r#""pid":0"#),
            422,
            "MGT_FIELD_INVALID",
            Some("pid"),
        ),
        (
            swap(r#"["step","attach"]"#, "[]"),
            422,
            "MGT_FIELD_INVALID",
            Some("capabilities"),
        ),
        (
            swap(r#"["step","attach"]"#, r#"["attach","attach"]"#),
            422,
            "MGT_FIELD_INVALID",
            Some("capabilities"),
        ),
        (
            swap(r#"["step","attach"]"#, r#"["attach","core"]"#),
            422,
            "MGT_FIELD_INVALID",
            Some("capabilities"),
        ),
        (
            swap(r#""ttl_s":600"#, r#""ttl_s":0"#),
            422,
            "MGT_FIELD_INVALID",
            Some("ttl_s"),
        ),
        (
            swap(r#""ttl_s":600"#, r#""ttl_s":3601"#),
            422,
            "MGT_FIELD_INVALID",
            Some("ttl_s"),
        ),
        (
            swap(r#""provider""#, r#""core""#),
            422,
            "MGT_FIELD_INVALID",
            Some("target_kind"),
        ),
    ];
    for (body, want_status, want, field) in cases {
        let (status, got) = ask(&c.dev, ROOT, &keyed(GRANTS_PATH, &body));
        assert_eq!((status, detail(&got)), (want_status, want), "{body}");
        if let Some(f) = field {
            assert_eq!(got["field_errors"][0]["field_id"], f, "{body}");
        }
    }
    let (status, _) = ask(
        &c.dev,
        ROOT,
        &request(
            "GET",
            GRANTS_PATH,
            &format!("idempotency-key: {KEY}\r\n"),
            "",
        ),
    );
    assert_eq!(status, 404);
    assert_eq!(c.frames().len(), before);
}

/// ALLOW: root in development writes exactly ONE batch holding the `0x0051` record and its `dev.grant.create` audit
/// record, and answers 201. The record decodes to the request: the current epoch, the build, the pid, the start time
/// this test reads from `/proc` itself, the capabilities (in code order), the ttl, the kernel's boot_id and a
/// CLOCK_BOOTTIME between this test's two readings; the helper's rule (`remaining_ms`, which its `grants_of` applies)
/// reads it as live. A second grant is a second batch with a fresh ID.
#[test]
fn root_in_development_writes_one_grant_batch_that_decodes_to_the_request() {
    use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START};
    use nv_stx_telemetry::audit::kinds::DEV_GRANT_CREATE;
    let d = tmp("admin-grant-allow");
    let c = dev_card(&d.0, true);
    let (status, _) = ask(&c.dev, ROOT, &keyed(ENABLE_PATH, ENABLE_BODY));
    assert_eq!(status, 202);
    let before = c.frames().len();
    let pid = own_pid();
    let t0 = oracle_uptime_ms();
    let (status, view) = ask(&c.dev, ROOT, &keyed(GRANTS_PATH, &grant_body(pid)));
    let t1 = oracle_uptime_ms();
    assert_eq!(status, 201, "{view}");
    let frames = c.frames();
    let new = &frames[before..];
    assert_eq!(new.len(), 2, "one batch of two frames: {new:?}");
    assert_eq!(new[0].record_type, grant_rec::RECORD_TYPE);
    assert_eq!(new[0].payload_version, grant_rec::PAYLOAD_VERSION);
    assert_eq!(new[1].record_type, AUDIT_RECORD);
    assert_eq!(new[1].seq, new[0].seq + 1);
    assert_ne!(new[0].flags & FLAG_BATCH_START, 0);
    assert_eq!(new[0].flags & FLAG_BATCH_END, 0);
    assert_ne!(new[1].flags & FLAG_BATCH_END, 0);
    let rec = grant_rec::decode(&new[0].payload, new[0].payload_version).unwrap();
    assert_eq!(rec.development_epoch.get(), 2);
    assert_eq!(rec.build_digest.to_string(), BUILD);
    assert_eq!(rec.pid, pid);
    assert_eq!(rec.start_time_ticks, oracle_start_time(pid));
    assert_eq!(
        rec.capabilities,
        vec![
            grant_rec::DebugCapability::Attach,
            grant_rec::DebugCapability::Step
        ]
    );
    assert_eq!(rec.ttl_ms, 600_000);
    assert_eq!(rec.target_kind, grant_rec::TargetKind::Provider);
    assert_eq!(rec.actor_uid, 0);
    assert_eq!(rec.boot_id, oracle_boot_id());
    assert!(
        (t0..=t1).contains(&rec.issued_boottime_ms),
        "{t0} <= {} <= {t1}",
        rec.issued_boottime_ms
    );
    let live = rec.remaining_ms(&oracle_boot_id(), oracle_uptime_ms());
    assert!(live.is_some_and(|ms| ms <= 600_000), "{live:?}");
    // the audit record of the same batch names the grant
    let ev = nv_stx_telemetry::audit::decode(&new[1].payload).unwrap();
    assert_eq!(ev.event().kind_code, DEV_GRANT_CREATE);
    assert_eq!(ev.event().action, ACTION_UNROUTED);
    let target = ev.event().target.as_ref().unwrap();
    assert_eq!(target.resource_kind, "debug_grant");
    assert_eq!(target.resource_id, rec.grant_id.as_bytes().to_vec());
    // the answer is the record
    assert_eq!(view["grant_id"], rec.grant_id.to_text());
    assert_eq!(view["development_epoch"], "2");
    assert_eq!(view["target_build"], BUILD);
    assert_eq!(view["pid"], pid);
    assert_eq!(view["capabilities"], serde_json::json!(["attach", "step"]));
    assert_eq!(view["ttl_ms"], 600_000);
    assert!(refused_actions(&c).is_empty());
    // the mode is untouched; a second grant is a second batch with its own ID
    assert_eq!(c.dev.state().mode, NodeMode::Development);
    assert_eq!(c.mode_frames(), 1);
    let (status, view2) = ask(&c.dev, ROOT, &keyed(GRANTS_PATH, &grant_body(pid)));
    assert_eq!(status, 201);
    assert_ne!(view2["grant_id"], view["grant_id"]);
    assert_eq!(grant_frames(&c).len(), 2);
}
