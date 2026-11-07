//! `POST /v1/system/console-bindings` (MASTER_PLAN §9.4.19 task 1, slice 1) through the real router (`session::respond`)
//! over a real host journal. Every DENY checks that nothing was journalled, and is paired with an ALLOW on the same
//! host.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::node::journal::{ClaimKind, ClaimRecord, decode_claim_record};
use nv_stx_console_proto::binding::{
    BindingState, ConsoleBinding, ConsoleClaimKind, PendingTarget, decode_binding,
    decode_console_claim, encode_binding, pending_binding,
};
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_BATCH_START, Frame};
use nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH;
use nv_stx_telemetry::audit::decode as decode_audit;
use nv_stx_telemetry::audit::kinds::CON_BINDING_REQUESTED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::journal::store::{AUDIT_RECORD, Store};
use crate::mgmt::local;
use crate::mgmt::session::{Authority, respond};

const PW: &str = "correct horse battery staple";
const WALL_MS: u64 = 1_762_400_000_000;
const BODY: &str =
    r#"{"console_url":"https://Console.Example.com:8443/enroll?x=1","expected_trust":{}}"#;
const KEY: &str = "ik_console_register_0001";

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-console-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    TmpDir(p)
}

fn node(last: u8) -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = last;
    NodeId::from_bytes(b).unwrap()
}

/// A journal double over a real store: `force_read_only` refuses appends (nothing written), `fail_next` gives one
/// `Io` (the outcome unknown; this double writes nothing).
struct FaultJournal {
    store: Store,
    fail_next: bool,
    force_read_only: bool,
}
impl Journal for FaultJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        self.store.append_batch(records)
    }
    fn frames(&self) -> &[Frame] {
        self.store.frames()
    }
    // the injected refusal is the append's only: the account store's reads stay served, so the route is reached
    fn read_only(&self) -> bool {
        self.store.read_only().is_some()
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Some(self.store.node_id())
    }
}

/// A node over the journal in `d`, with the console store, its admin claimed: the host, the journal, the admin's
/// unrestricted bearer and the claim's restricted one.
struct Card {
    host: Arc<ClaimHost>,
    journal: Arc<Mutex<FaultJournal>>,
}

fn card(d: &Path, last: u8, claim: bool) -> (Card, String, String) {
    let fj = Arc::new(Mutex::new(FaultJournal {
        store: Store::open_settled(d, *node(last).as_bytes()).unwrap(),
        fail_next: false,
        force_read_only: false,
    }));
    let j: Arc<Mutex<dyn Journal>> = fj.clone();
    let console = ConsoleHost::open(Arc::clone(&j), WALL_MS).unwrap();
    let host = Arc::new(
        ClaimHost::open(j, node(last), WALL_MS)
            .unwrap()
            .0
            .with_console(Some(Arc::new(console))),
    );
    let c = Card { host, journal: fj };
    if !claim {
        return (c, String::new(), String::new());
    }
    let restricted = local_claim(&c.host);
    let admin = login(&c.host);
    (c, format!("Bearer {admin}"), format!("Bearer {restricted}"))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn exchange<F, Fut>(request: &[u8], serve: F) -> (u16, String, String)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server));
    client.write_all(request).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    let text = String::from_utf8(out).unwrap();
    if text.is_empty() {
        return (0, String::new(), String::new());
    }
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (
        text[9..12].parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

fn ask_on(h: &Arc<ClaimHost>, authority: Authority, request: &[u8]) -> (u16, String, String) {
    let h = Arc::clone(h);
    rt().block_on(exchange(request, move |mut s| async move {
        respond(&mut s, vec![4, 192, 0, 2, 7], &h, authority).await;
    }))
}

fn local_claim(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let h = Arc::clone(h);
    let (status, _, body) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &h).await;
    }));
    assert_eq!(status, 201, "{body}");
    json(&body)["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn login(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, _, body) = ask_on(h, Authority::Node, req.as_bytes());
    assert_eq!(status, 201, "{body}");
    json(&body)["access_token"].as_str().unwrap().to_owned()
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

/// The problem's `detail_code`.
fn detail(body: &str) -> String {
    json(body)["detail_code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The register request: `bearer` and `key` when given, `body` with its true length unless `declared` overrides it.
fn register(
    bearer: Option<&str>,
    key: Option<&str>,
    body: &str,
    declared: Option<usize>,
) -> Vec<u8> {
    let auth = bearer.map_or_else(String::new, |b| format!("authorization: {b}\r\n"));
    let key = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "POST {CONSOLE_BINDINGS_PATH} HTTP/1.1\r\nhost: node\r\n{auth}{key}content-length: {}\r\n\r\n{body}",
        declared.unwrap_or(body.len())
    )
    .into_bytes()
}

fn post(c: &Card, bearer: &str, key: &str, body: &str) -> (u16, String, String) {
    ask_on(
        &c.host,
        Authority::Node,
        &register(Some(bearer), Some(key), body, None),
    )
}

/// The journal's `(record_type, flags)` sequence.
fn frames(c: &Card) -> Vec<(u16, u16)> {
    c.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .map(|f| (f.record_type, f.flags))
        .collect()
}

/// Every `0x8021` record in the journal.
fn bindings(c: &Card) -> Vec<ConsoleBinding> {
    c.journal
        .lock()
        .unwrap()
        .frames()
        .iter()
        .filter(|f| f.record_type == BINDING_RECORD_TYPE)
        .map(|f| decode_binding(&f.payload, f.payload_version).unwrap())
        .collect()
}

/// ALLOW: one batch of exactly `0x8021` (pending, key 6 = 1, key 22 = 0, key 23 = {}), the `0x8023` kind-1 claim of
/// the same binding and the J1 audit, then `202` with the reserved IDs. The auth crate's own `0x8023` decoder reads the
/// claim as a console_pairing record it does not own, so the bootstrap replay tolerates it: the host reopens over the
/// journal and the admin still logs in.
#[test]
fn register_journals_one_batch_and_answers_202() {
    let d = tmp("allow");
    let (c, admin, _) = card(&d.0, 1, true);
    let before = frames(&c).len();
    let (status, head, body) = post(&c, &admin, KEY, BODY);
    assert_eq!(status, 202, "{body}");
    assert!(!head.to_ascii_lowercase().contains("idempotent-replayed"));
    assert!(!head.to_ascii_lowercase().contains("location:"));
    let v = json(&body);
    assert_eq!(v.as_object().unwrap().len(), 4);
    assert_eq!(
        (v["binding_generation"].as_str(), v["state"].as_str()),
        (Some("1"), Some("pending"))
    );

    // the batch: exactly three frames, one batch_start and one batch_end
    let after = frames(&c);
    let batch = &after[before..];
    assert_eq!(
        batch.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![BINDING_RECORD_TYPE, CLAIM_RECORD_TYPE, AUDIT_RECORD]
    );
    assert_ne!(batch[0].1 & FLAG_BATCH_START, 0);
    assert_ne!(batch[2].1 & FLAG_BATCH_END, 0);
    assert_eq!(batch[1].1 & (FLAG_BATCH_START | FLAG_BATCH_END), 0);
    assert_eq!(batch[0].1 & FLAG_BATCH_END, 0);

    let j = c.journal.lock().unwrap();
    let fs = &j.frames()[before..];
    let b = decode_binding(&fs[0].payload, fs[0].payload_version).unwrap();
    assert_eq!(b.state, BindingState::Pending);
    assert_eq!(b.binding_generation, 1);
    let r = b.reservation.as_ref().unwrap();
    assert_eq!((r.binding_floor, r.clamps.len()), (0, 0));
    assert!(b.established.is_none());
    assert_eq!(b.console_identity, "console.example.com");
    assert!(b.channel_enabled);
    assert_eq!(b.card_ceiling, ActionGroup::DEFAULT_CEILING.to_vec());
    assert_eq!(v["binding_id"].as_str().unwrap(), b.binding_id.to_text());
    let claim = decode_console_claim(&fs[1].payload, fs[1].payload_version).unwrap();
    assert_eq!(claim.kind, ConsoleClaimKind::ConsolePairing);
    assert_eq!(claim.binding_id, b.binding_id);
    assert_eq!(claim.rev, 1);
    assert_eq!(v["claim_id"].as_str().unwrap(), claim.claim_id.to_text());
    // the auth decoder (SEAM-17's envelope owner) reads it as a console_pairing record that is not its own
    assert_eq!(
        decode_claim_record(&fs[1].payload, fs[1].payload_version).unwrap(),
        ClaimRecord::Other(ClaimKind::ConsolePairing)
    );
    let ev = decode_audit(&fs[2].payload).unwrap();
    assert_eq!(ev.event().kind_code, CON_BINDING_REQUESTED);
    let Some(Details::ConBindingRequested(det)) =
        ev.event().details.as_ref().and_then(|d| d.details.clone())
    else {
        panic!("the con.binding.requested details");
    };
    assert_eq!(det.binding_id, b.binding_id.as_bytes().to_vec());
    assert_eq!(det.claim_id, claim.claim_id.as_bytes().to_vec());
    assert_eq!((det.binding_generation, det.binding_floor), (1, 0));
    assert_eq!(det.requested_groups, vec![1, 2, 3, 4, 5, 6, 7]);
    // no URL path, query or port in the audit record
    let text = String::from_utf8_lossy(&fs[2].payload).into_owned();
    assert!(!text.contains("enroll") && !text.contains("8443"));
    drop(j);

    // bootstrap replay tolerates the console claim: a second host over the same journal opens and the admin logs in
    let dynj: Arc<Mutex<dyn Journal>> = c.journal.clone();
    let reopened = Arc::new(ClaimHost::open(dynj, node(1), WALL_MS).unwrap().0);
    login(&reopened);
}

/// ALLOW: a second register under a new key reserves g = 2 over floor 1; the floor in memory follows.
#[test]
fn a_second_register_reserves_the_next_generation() {
    let d = tmp("second");
    let (c, admin, _) = card(&d.0, 2, true);
    assert_eq!(post(&c, &admin, KEY, BODY).0, 202);
    let body = r#"{"console_url":"https://c.test","expected_trust":{"spki_sha256":"8ba4e5e1463714d5bd766cc442b278e842426b615157b193a1be871be82e779e"},"requested_groups":["transfer","observe"],"channel_enabled":false}"#;
    let (status, _, out) = post(&c, &admin, "ik_console_register_0002", body);
    assert_eq!(status, 202, "{out}");
    assert_eq!(json(&out)["binding_generation"], "2");
    let bs = bindings(&c);
    assert_eq!(bs.len(), 2);
    assert_eq!(bs[1].binding_generation, 2);
    assert_eq!(bs[1].reservation.as_ref().unwrap().binding_floor, 1);
    assert_eq!(
        bs[1].card_ceiling,
        vec![ActionGroup::Observe, ActionGroup::Transfer]
    );
    assert!(!bs[1].channel_enabled);
    assert!(bs[1].console_pin.spki_sha256.is_some());
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 2);
}

/// DENY: no bearer is 401 and the claim's restricted session 403 `AUZ_DENIED`, nothing journalled; ALLOW: the
/// unrestricted node.admin session on the same host.
#[test]
fn register_needs_an_unrestricted_node_admin() {
    let d = tmp("authz");
    let (c, admin, restricted) = card(&d.0, 3, true);
    let before = frames(&c);
    let (status, head, body) = ask_on(
        &c.host,
        Authority::Node,
        &register(None, Some(KEY), BODY, None),
    );
    assert_eq!(
        (status, detail(&body)),
        (401, "AUZ_TOKEN_INVALID".to_owned())
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("www-authenticate: bearer")
    );
    let (status, _, body) = post(&c, &restricted, KEY, BODY);
    assert_eq!((status, detail(&body)), (403, "AUZ_DENIED".to_owned()));
    assert_eq!(frames(&c), before, "nothing journalled");
    assert!(bindings(&c).is_empty());
    assert_eq!(post(&c, &admin, KEY, BODY).0, 202);
}

/// DENY: the cluster listener refuses before the bearer (503 `AUZ_DEPENDENCY_UNAVAILABLE`), nothing journalled; ALLOW:
/// the same request on agent.mgmt.
#[test]
fn the_cluster_listener_refuses_register() {
    let d = tmp("cluster");
    let (c, admin, _) = card(&d.0, 4, true);
    let before = frames(&c);
    let req = register(Some(&admin), Some(KEY), BODY, None);
    let (status, _, body) = ask_on(&c.host, Authority::Cluster, &req);
    assert_eq!(
        (status, detail(&body)),
        (503, "AUZ_DEPENDENCY_UNAVAILABLE".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(ask_on(&c.host, Authority::Node, &req).0, 202);
}

/// DENY: a missing key is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED` and a malformed one 400 `ERR_IDEMPOTENCY_KEY_INVALID`,
/// both before the body is read: a declared body over the route's cap would otherwise be 413. Nothing journalled.
#[test]
fn the_idempotency_key_is_checked_before_the_body() {
    let d = tmp("idem-key");
    let (c, admin, _) = card(&d.0, 5, true);
    let before = frames(&c);
    let over = Some(MAX_BODY_BYTES + 1);
    let (status, _, body) = ask_on(
        &c.host,
        Authority::Node,
        &register(Some(&admin), None, "", over),
    );
    assert_eq!(
        (status, detail(&body)),
        (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned())
    );
    for bad in ["short", "ik_has space in it_00000", &"k".repeat(129)] {
        let (status, _, body) = ask_on(
            &c.host,
            Authority::Node,
            &register(Some(&admin), Some(bad), "", over),
        );
        assert_eq!(
            (status, detail(&body)),
            (400, "ERR_IDEMPOTENCY_KEY_INVALID".to_owned()),
            "{bad}"
        );
    }
    // the body cap itself still holds once the key is good
    let (status, _, _) = ask_on(
        &c.host,
        Authority::Node,
        &register(Some(&admin), Some(KEY), "", over),
    );
    assert_eq!(status, 413);
    assert_eq!(frames(&c), before);
    assert_eq!(post(&c, &admin, KEY, BODY).0, 202);
}

/// The same key and body replay the first `202` byte for byte with `Idempotent-Replayed: true` and journal nothing; a
/// different body under the key is 409 `ERR_IDEMPOTENCY_KEY_REUSED`, nothing journalled.
#[test]
fn a_replay_answers_the_same_202_and_a_different_body_conflicts() {
    let d = tmp("replay");
    let (c, admin, _) = card(&d.0, 6, true);
    let (status, _, first) = post(&c, &admin, KEY, BODY);
    assert_eq!(status, 202);
    let after = frames(&c);
    let (status, head, again) = post(&c, &admin, KEY, BODY);
    assert_eq!((status, &again), (202, &first));
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true")
    );
    assert_eq!(frames(&c), after);
    let other = r#"{"console_url":"https://other.test","expected_trust":{}}"#;
    let (status, _, body) = post(&c, &admin, KEY, other);
    assert_eq!(
        (status, detail(&body)),
        (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned())
    );
    assert_eq!(frames(&c), after);
    assert_eq!(bindings(&c).len(), 1);
}

/// DENY: an unknown member or a body that is not the request is 400 `ERR_MALFORMED_MESSAGE`; an http URL, userinfo,
/// more than 16 groups, an unknown group and bad hex are 422 `MGT_FIELD_INVALID` naming the member (SEAM-20 §3.21, the
/// problem the other /v1 routes use). Nothing journalled; PRESERVE: the valid body after them.
#[test]
fn bad_bodies_are_refused_and_nothing_is_journalled() {
    let d = tmp("bodies");
    let (c, admin, _) = card(&d.0, 7, true);
    let before = frames(&c);
    let groups17: Vec<String> = (0..17).map(|i| format!("\"g{i}\"")).collect();
    let groups17 = format!(
        r#"{{"console_url":"https://c.test","expected_trust":{{}},"requested_groups":[{}]}}"#,
        groups17.join(",")
    );
    let cases: [(&str, u16, &str, Option<&str>); 9] = [
        (
            r#"{"console_url":"https://c.test","expected_trust":{},"x":1}"#,
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (
            r#"{"console_url":"https://c.test"}"#,
            400,
            "ERR_MALFORMED_MESSAGE",
            None,
        ),
        (r#"["https://c.test"]"#, 400, "ERR_MALFORMED_MESSAGE", None),
        (
            r#"{"console_url":"http://c.test","expected_trust":{}}"#,
            422,
            "MGT_FIELD_INVALID",
            Some("console_url"),
        ),
        (
            r#"{"console_url":"https://u:p@c.test","expected_trust":{}}"#,
            422,
            "MGT_FIELD_INVALID",
            Some("console_url"),
        ),
        (
            &groups17,
            422,
            "MGT_FIELD_INVALID",
            Some("requested_groups"),
        ),
        (
            r#"{"console_url":"https://c.test","expected_trust":{},"requested_groups":["root"]}"#,
            422,
            "MGT_FIELD_INVALID",
            Some("requested_groups"),
        ),
        (
            r#"{"console_url":"https://c.test","expected_trust":{"ca_sha256":"ABCD"}}"#,
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
        (
            r#"{"console_url":"https://c.test","expected_trust":{"spki_sha256":"8BA4E5E1463714D5BD766CC442B278E842426B615157B193A1BE871BE82E779E"}}"#,
            422,
            "MGT_FIELD_INVALID",
            Some("expected_trust"),
        ),
    ];
    for (i, (body, want_status, want_code, field)) in cases.iter().enumerate() {
        let key = format!("ik_console_bad_body_{i:04}");
        let (status, _, out) = post(&c, &admin, &key, body);
        assert_eq!(
            (status, detail(&out).as_str()),
            (*want_status, *want_code),
            "{body}"
        );
        if let Some(f) = field {
            assert_eq!(json(&out)["field_errors"][0]["field_id"], *f, "{body}");
            // the value is never echoed
            assert!(!out.contains("u:p@") && !out.contains("ABCD"));
        }
    }
    assert_eq!(frames(&c), before);
    assert_eq!(post(&c, &admin, KEY, BODY).0, 202);
}

fn target() -> PendingTarget {
    PendingTarget {
        console_url: "https://c.test".to_owned(),
        console_identity: "c.test".to_owned(),
        console_pin: ConsolePin {
            trust: TrustRef::Provisioned,
            spki_sha256: None,
        },
        card_ceiling: ActionGroup::DEFAULT_CEILING.to_vec(),
        channel_enabled: true,
    }
}

/// DENY: with a durable binding at key 6 = u64::MAX the floor has no successor: 500 `DM_GENERATION_OVERFLOW`, nothing
/// written. The seeded record is valid (floor u64::MAX - 1), so the refusal is the route's, not a decode failure.
#[test]
fn a_floor_of_u64_max_is_dm_generation_overflow() {
    let d = tmp("overflow");
    {
        let mut s = Store::open_settled(&d.0, *node(8).as_bytes()).unwrap();
        let id = ConsoleBindingId::from_bytes([0x5A; 16]).unwrap();
        let b = pending_binding(id, target(), u64::MAX - 1, Vec::new()).unwrap();
        assert_eq!(b.binding_generation, u64::MAX);
        s.append_batch(&[(
            BINDING_RECORD_TYPE,
            PAYLOAD_VERSION,
            encode_binding(&b).unwrap(),
        )])
        .unwrap();
    }
    let (c, admin, _) = card(&d.0, 8, true);
    assert_eq!(c.host.console.as_ref().unwrap().floor(), u64::MAX);
    let before = frames(&c);
    let (status, _, body) = post(&c, &admin, KEY, BODY);
    assert_eq!(
        (status, detail(&body)),
        (500, "DM_GENERATION_OVERFLOW".to_owned())
    );
    assert_eq!(frames(&c), before);
    assert_eq!(bindings(&c).len(), 1);
}

/// A read-only journal is 503 `MGT_LOCAL_PERSIST_FAILED`, nothing written; an I/O failure is `ERR_OUTCOME_UNKNOWN`
/// (closed unrendered, see below) and raises the floor in memory (the batch may be durable). After a restart the floor is folded from the journal
/// again and the next register reserves the prior durable maximum + 1.
#[test]
fn a_persist_failure_is_503_and_a_restart_continues_the_floor() {
    let d = tmp("persist");
    {
        let (c, admin, _) = card(&d.0, 9, true);
        assert_eq!(post(&c, &admin, KEY, BODY).0, 202);
        let before = frames(&c);
        c.journal.lock().unwrap().force_read_only = true;
        let (status, _, body) = post(&c, &admin, "ik_console_register_0002", BODY);
        assert_eq!(
            (status, detail(&body)),
            (503, "MGT_LOCAL_PERSIST_FAILED".to_owned())
        );
        assert_eq!(
            c.host.console.as_ref().unwrap().floor(),
            1,
            "nothing written: the floor stays"
        );
        {
            let mut j = c.journal.lock().unwrap();
            j.force_read_only = false;
            j.fail_next = true;
        }
        // ERR_OUTCOME_UNKNOWN has effect unknown, and SEAM-20 INV-ERR-13 refuses that problem without a reconcile
        // identity, which this slice has none of (the replay map is in memory): the connection closes with nothing
        // rendered, as package.rs's Io path does. The client sees a transport failure, an unknown outcome. Reported as
        // a finding (a reconcile reference lands with the 0x0042 idempotency record)
        let (status, head, body) = post(&c, &admin, "ik_console_register_0003", BODY);
        assert_eq!((status, head.as_str(), body.as_str()), (0, "", ""));
        assert_eq!(
            c.host.console.as_ref().unwrap().floor(),
            2,
            "an unknown outcome never reuses g"
        );
        assert_eq!(frames(&c), before);
        // the next register in this process skips the possibly durable g = 2
        let (status, _, body) = post(&c, &admin, "ik_console_register_0004", BODY);
        assert_eq!(status, 202, "{body}");
        assert_eq!(json(&body)["binding_generation"], "3");
    }
    // restart: a new store and console host over the same directory fold the durable maximum (3)
    let (c, _, _) = card(&d.0, 9, false);
    assert_eq!(c.host.console.as_ref().unwrap().floor(), 3);
    let admin = format!("Bearer {}", login(&c.host));
    let (status, _, body) = post(&c, &admin, "ik_console_register_0005", BODY);
    assert_eq!(status, 202, "{body}");
    assert_eq!(json(&body)["binding_generation"], "4");
    // the restart forgot the replays: the first key now reserves anew
    let (status, _, body) = post(&c, &admin, KEY, BODY);
    assert_eq!(
        (status, json(&body)["binding_generation"].as_str()),
        (202, Some("5"))
    );
}

/// An `0x8021` frame that does not decode fails the store's open closed (no floor is guessed).
#[test]
fn an_undecodable_binding_fails_the_open_closed() {
    let d = tmp("undecodable");
    let mut s = Store::open_settled(&d.0, *node(10).as_bytes()).unwrap();
    s.append_batch(&[(BINDING_RECORD_TYPE, PAYLOAD_VERSION, vec![0xA0])])
        .unwrap();
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(s));
    assert!(matches!(
        ConsoleHost::open(j, WALL_MS),
        Err(ConsoleOpenError::Undecodable)
    ));
}
