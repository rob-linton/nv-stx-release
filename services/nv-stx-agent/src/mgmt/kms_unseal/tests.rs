//! `POST /v1/system/kms/unseal-shares` (WP-D3-14 task 5; SEAM-22 §3.14 U2, INV-KMS-13): the officer unseal-share
//! route on `agent.mgmt`, served through the real router (`session::respond`) over a duplex.
//!
//! Oracles independent of the code under test: the KMS end is either a recording double ([`Recorder`]) or a KMS stand-in
//! on a real `SOCK_SEQPACKET` supervisor socket ([`kms_standin`]) that decodes every packet with the KMS's own decoder
//! (`AdminRequest::decode_packet`, the one nv-stx-kms's supervisor runs), so each test sees exactly what reached the
//! KMS; the expected problem codes come from the registry row and SEAM-20, the share bytes are compared byte for byte
//! and searched for in every answer. Every DENY is paired with an ALLOW on the same fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_net::bind::{BindPlan, bind_unix_seqpacket};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::bootstrap_store::Journal;
use crate::journal::store::Store;
use crate::mgmt::local;
use crate::mgmt::session::{Authority, respond};

const PW: &str = "correct horse battery staple";
const SOURCE: [u8; 5] = [4, 192, 0, 2, 9];

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-kms-unseal-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(p)
}

fn node() -> NodeId {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = 0x14;
    NodeId::from_bytes(b).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The node's mode as the host sees it.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// No development state machine: production.
    NoMachine,
    /// A development state machine in production (never enabled).
    Production,
    /// A development state machine enabled by node-root: development.
    Development,
}

/// A host over a fresh journal under `d`, with `end` as its KMS end (`None`: not a KMS card), in `mode`.
fn host_in(d: &Path, end: Option<Arc<dyn KmsUnseal>>, mode: Mode) -> Arc<ClaimHost> {
    let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
        Store::open_settled(&d.join("journal"), *node().as_bytes()).unwrap(),
    ));
    let dev = match mode {
        Mode::NoMachine => None,
        Mode::Production | Mode::Development => {
            let card = crate::devmode::tests::dev_card(&d.join("dev"), true);
            if matches!(mode, Mode::Development) {
                card.dev
                    .enable(
                        crate::devmode::tests::ROOT,
                        &crate::devmode::tests::request(Some("area")),
                    )
                    .unwrap();
            }
            Some(Arc::clone(&card.dev))
        }
    };
    let h = Arc::new(
        ClaimHost::open(j, node(), 1_762_400_000_000)
            .unwrap()
            .0
            .with_kms_unseal(end)
            .with_devmode(dev),
    );
    assert_eq!(
        crate::mgmt::session::in_development(&h),
        matches!(mode, Mode::Development),
        "{mode:?}"
    );
    h
}

/// The host of the tests that submit as the administrator: in development mode, where the SEAM-17 owner's interim
/// admits `node.admin` (the role tests use [`host_in`] for production).
fn host(d: &Path, end: Option<Arc<dyn KmsUnseal>>) -> Arc<ClaimHost> {
    host_in(d, end, Mode::Development)
}

/// The status, the head and the body bytes of one answer from `serve` on a duplex.
async fn exchange<F, Fut>(request: &[u8], serve: F) -> (u16, Vec<u8>)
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
    if out.is_empty() {
        return (0, Vec::new());
    }
    let at = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    (status, out[at + 4..].to_vec())
}

/// One `agent.mgmt` request through the real router.
fn ask(h: &Arc<ClaimHost>, request: &[u8]) -> (u16, Vec<u8>) {
    let h = Arc::clone(h);
    rt().block_on(exchange(request, move |mut s| async move {
        respond(&mut s, SOURCE.to_vec(), &h, Authority::Node).await;
    }))
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap()
}

/// The problem's `detail_code`, or its kind for a concealed refusal.
fn code(body: &[u8]) -> String {
    let v = json(body);
    v["detail_code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap()
        .to_owned()
}

/// The local claim by uid 0: the restricted session's bearer.
fn claim(h: &Arc<ClaimHost>) -> String {
    let body = format!(r#"{{"admin":"admin","password":"{PW}"}}"#);
    let req = format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: ik_0123456789ABCDEFGHJKMNPQRS\r\n\
         content-length: {}\r\n\r\n{body}",
        body.len()
    );
    let h = Arc::clone(h);
    let (status, body) = rt().block_on(exchange(req.as_bytes(), move |mut s| async move {
        local::respond(&mut s, 0, &h).await;
    }));
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    format!(
        "Bearer {}",
        json(&body)["session"]["access_token"].as_str().unwrap()
    )
}

/// A password login's bearer.
fn login(h: &Arc<ClaimHost>, user: &str) -> String {
    let body = format!(r#"{{"mechanism":"local","username":"{user}","password":"{PW}"}}"#);
    let req = format!(
        "POST /v1/auth/sessions HTTP/1.1\r\nhost: node\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, body) = ask(h, req.as_bytes());
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
    format!("Bearer {}", json(&body)["access_token"].as_str().unwrap())
}

/// The claimed host's three callers: the restricted claim session, the administrator's full session and a full
/// session of a `node.read-only` account the administrator created.
struct Callers {
    restricted: String,
    admin: String,
    read_only: String,
    operator: String,
    officer: String,
}

/// Creates the node-local account `login` holding `role` through `POST /v1/system/accounts` as `admin`.
fn account(h: &Arc<ClaimHost>, admin: &str, login: &str, role: &str, key: &str) {
    let body = format!(r#"{{"login":"{login}","password":"{PW}","roles":["{role}"]}}"#);
    let req = format!(
        "POST /v1/system/accounts HTTP/1.1\r\nhost: node\r\nauthorization: {admin}\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (status, body) = ask(h, req.as_bytes());
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&body));
}

/// A `node.kms-officer` account `officer`, written straight to the account store: the route that grants the role (the
/// unseal manifest, SEAM-14 §3.19) is not built, and `POST /v1/system/accounts` refuses it by design. The record is
/// the node-local account record any login reads (its role from `NODE_LOCAL_ROLES`).
pub(crate) fn officer_account(h: &Arc<ClaimHost>) {
    use nv_stx_auth::local::{LoginName, SecretBytes};
    use nv_stx_types::id::{CredentialId, PrincipalId};
    let mut e = OsEntropy(aws_lc_rs::rand::SystemRandom::new());
    let mut account = nv_stx_auth::node::accounts::new_account(
        LoginName::new("officer").unwrap(),
        &SecretBytes::submitted(PW.as_bytes()),
        &["node.operator".to_owned()],
        PrincipalId::generate(&mut e).unwrap(),
        CredentialId::generate(&mut e).unwrap(),
        h.realm,
        h.password_policy(),
    )
    .unwrap();
    account.roles = vec![KMS_OFFICER_ROLE.to_owned()];
    let audit = crate::mgmt::session_audit::record(
        *h.node.as_bytes(),
        1_762_400_000_000_000_000,
        *account.record.principal_id.as_bytes(),
        [7; 16],
        crate::mgmt::session_audit::SessionEvent::Created,
    )
    .unwrap();
    assert_eq!(
        h.store.create_account(account, audit).unwrap(),
        crate::bootstrap_store::AccountWrite::Written
    );
}

fn callers(h: &Arc<ClaimHost>) -> Callers {
    let restricted = claim(h);
    let admin = login(h, "admin");
    account(
        h,
        &admin,
        "viewer",
        "node.read-only",
        "ik_unseal_account_00000001",
    );
    account(
        h,
        &admin,
        "operator",
        "node.operator",
        "ik_unseal_account_00000002",
    );
    officer_account(h);
    let read_only = login(h, "viewer");
    let operator = login(h, "operator");
    let officer = login(h, "officer");
    Callers {
        restricted,
        admin,
        read_only,
        operator,
        officer,
    }
}

/// The route's request with `body` as the share, as `nv-stxctl` sends it (`UploadClient::unseal_share_head`).
fn post(bearer: Option<&str>, body: &[u8]) -> Vec<u8> {
    let client = nv_stx_mgmt_api::package::UploadClient {
        host_header: "node",
        bearer: bearer.map(|b| b.strip_prefix("Bearer ").unwrap()),
        user_agent: "t",
    };
    let mut req = client.unseal_share_head(body.len()).unwrap().into_bytes();
    req.extend_from_slice(body);
    req
}

/// A recognisable 33-byte share (`x = 2`).
fn share() -> Vec<u8> {
    let mut s = vec![0x02];
    s.extend((0..32u8).map(|i| 0xa0 ^ i));
    s
}

/// Whether `body` holds `share` in any form a careless encoder would use: raw, lowercase hex, or base64(url).
fn leaks(body: &[u8], share: &[u8]) -> bool {
    let hex: String = share.iter().map(|b| format!("{b:02x}")).collect();
    let tail = &share[1..];
    body.windows(tail.len()).any(|w| w == tail)
        || String::from_utf8_lossy(body).contains(&hex)
        || String::from_utf8_lossy(body).contains(&hex[2..20])
}

/// The progress a KMS answers: `received` of `k`, sealed, with `refusal`.
fn progress(received: u8, k: u8, state: SealState, refusal: UnsealRefusal) -> Vec<u8> {
    UnsealProgress::new(AdminOp::SubmitUnsealShare, received, k, state, refusal)
        .encode_body()
        .unwrap()
        .to_vec()
}

/// A recording KMS end: every packet it was given, and one canned answer.
struct Recorder {
    seen: Mutex<Vec<Vec<u8>>>,
    answer: Result<Vec<u8>, UnsealError>,
}

impl Recorder {
    fn answering(answer: Result<Vec<u8>, UnsealError>) -> Arc<Self> {
        Arc::new(Self {
            seen: Mutex::new(Vec::new()),
            answer,
        })
    }

    fn seen(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

impl KmsUnseal for Recorder {
    fn submit(&self, packet: &[u8]) -> Result<Vec<u8>, UnsealError> {
        self.seen.lock().unwrap().push(packet.to_vec());
        self.answer.clone()
    }
}

/// DENY (SEAM-14 INV-AUZ-13; the row's `node.admin`): no session is 401 `AUZ_TOKEN_INVALID`; the claim's restricted
/// session and a `node.read-only` account's full session are 403 `AUZ_DENIED`; each before a byte of the body is read,
/// and nothing reaches the KMS. ALLOW on the same host: the administrator's session reaches it.
#[test]
fn unseal_share_deny_without_a_session_or_the_admin_role_sends_nothing() {
    let d = tmp("deny");
    let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
    let h = host(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, body) = ask(&h, &post(None, &share()));
    assert_eq!((status, code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"));
    for (who, bearer) in [("restricted", &c.restricted), ("read-only", &c.read_only)] {
        let (status, body) = ask(&h, &post(Some(bearer), &share()));
        assert_eq!((status, code(&body).as_str()), (403, "AUZ_DENIED"), "{who}");
        assert!(!leaks(&body, &share()), "{who}");
    }
    assert!(rec.seen().is_empty(), "nothing reached the KMS");
    // ALLOW
    let (status, _) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200);
    assert_eq!(rec.seen().len(), 1);
}

/// ALLOW (SEAM-22 §3.14 U2): an administrator's share reaches the KMS as exactly one `SubmitUnsealShare` packet holding
/// the share byte for byte, and the answer is the KMS's progress as JSON, with no share byte in it. A KMS refusal
/// inside the progress is answered 200 with its word.
#[test]
fn unseal_share_allow_an_admin_share_reaches_the_kms_once_and_the_answer_is_its_progress() {
    let d = tmp("allow");
    let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
    let h = host(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        json(&body),
        serde_json::json!({"state": "sealed", "held": 1, "threshold": 3, "refusal": "none"})
    );
    assert!(!leaks(&body, &share()));
    let seen = rec.seen();
    assert_eq!(seen.len(), 1);
    match AdminRequest::decode_packet(&seen[0]).unwrap() {
        AdminRequest::SubmitUnsealShare(s) => assert_eq!(s.share.as_slice(), &share()[..]),
        other => panic!("not a share: {other:?}"),
    }
    // the KMS's refusal is its answer, never the share
    let rec = Recorder::answering(Ok(progress(
        1,
        3,
        SealState::Sealed,
        UnsealRefusal::AlreadySubmitted,
    )));
    let d2 = tmp("allow-refused");
    let h = host(&d2.0, Some(rec as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200);
    assert_eq!(json(&body)["refusal"], "already_submitted");
    assert!(!leaks(&body, &share()));
}

/// DENY: a body above the codec's `MAX_SHARE` is 413 `ERR_LIMIT_EXCEEDED` by its `Content-Length`, before a byte is
/// read; an empty body is 400 `ERR_MALFORMED_MESSAGE`; neither reaches the KMS. The row's bound is the codec's. ALLOW:
/// a share of exactly `MAX_SHARE` bytes is sent (the KMS judges its length against its manifest).
#[test]
fn unseal_share_deny_an_oversize_or_empty_body_before_the_kms() {
    assert_eq!(MAX_SHARE, nv_stx_mgmt_api::kms::MAX_SHARE_BODY);
    let row = nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.operation.0 == nv_stx_mgmt_api::kms::OPERATION)
        .unwrap();
    assert_eq!(
        row.body,
        nv_stx_mgmt_api::route::BodyKind::Chunk {
            max_bytes: u32::try_from(MAX_SHARE).unwrap()
        }
    );
    assert_eq!(row.roles, &[KMS_OFFICER_ROLE]);
    assert!(!row.channel_delegable);
    let d = tmp("bounds");
    let rec = Recorder::answering(Ok(progress(
        0,
        3,
        SealState::Sealed,
        UnsealRefusal::MalformedShare,
    )));
    let h = host(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    // the head declares MAX_SHARE + 1 and sends no body: the answer comes without reading one
    let head = nv_stx_mgmt_api::package::UploadClient {
        host_header: "node",
        bearer: c.admin.strip_prefix("Bearer "),
        user_agent: "t",
    }
    .unseal_share_head(MAX_SHARE + 1)
    .unwrap();
    let (status, body) = ask(&h, head.as_bytes());
    assert_eq!((status, code(&body).as_str()), (413, "ERR_LIMIT_EXCEEDED"));
    let (status, body) = ask(&h, &post(Some(&c.admin), &[]));
    assert_eq!(
        (status, code(&body).as_str()),
        (400, "ERR_MALFORMED_MESSAGE")
    );
    assert!(rec.seen().is_empty());
    // ALLOW
    let (status, body) = ask(&h, &post(Some(&c.admin), &[7u8; MAX_SHARE]));
    assert_eq!(status, 200);
    assert_eq!(json(&body)["refusal"], "malformed_share");
    assert_eq!(rec.seen().len(), 1);
}

/// Off a KMS card (no KMS end attached) the route answers as absent: 401 without a session, 403 without the role, the
/// concealed 404 (no `detail_code`) for the administrator. ALLOW: the same administrator on a KMS card is served.
#[test]
fn unseal_share_off_a_kms_card_is_an_absent_route() {
    let d = tmp("absent");
    let h = host(&d.0, None);
    let c = callers(&h);
    let (status, _) = ask(&h, &post(None, &share()));
    assert_eq!(status, 401);
    let (status, body) = ask(&h, &post(Some(&c.read_only), &share()));
    assert_eq!((status, code(&body).as_str()), (403, "AUZ_DENIED"));
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 404);
    assert!(json(&body).get("detail_code").is_none(), "concealed");
    // ALLOW
    let d2 = tmp("present");
    let rec = Recorder::answering(Ok(progress(1, 2, SealState::Sealed, UnsealRefusal::None)));
    let h = host(&d2.0, Some(rec as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, _) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200);
}

/// A KMS that cannot be reached is 503 `ERR_DEPENDENCY_UNAVAILABLE`; one answering anything but this op's progress is
/// 500 `ERR_INTERNAL`; neither answer holds a share byte.
#[test]
fn unseal_share_an_unreachable_or_garbled_kms_is_refused() {
    let d = tmp("unavailable");
    let h = host(
        &d.0,
        Some(Recorder::answering(Err(UnsealError::Unavailable)) as Arc<dyn KmsUnseal>),
    );
    let c = callers(&h);
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(
        (status, code(&body).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    assert!(!leaks(&body, &share()));
    // the progress of another op, then bytes that are no progress at all
    let status_op = UnsealProgress::new(
        AdminOp::GetMemberStatus,
        0,
        3,
        SealState::Sealed,
        UnsealRefusal::None,
    )
    .encode_body()
    .unwrap()
    .to_vec();
    for answer in [status_op, share()] {
        let d = tmp("garbled");
        let h = host(
            &d.0,
            Some(Recorder::answering(Ok(answer)) as Arc<dyn KmsUnseal>),
        );
        let c = callers(&h);
        let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
        assert_eq!((status, code(&body).as_str()), (500, "ERR_INTERNAL"));
        assert!(!leaks(&body, &share()));
    }
}

/// Every KMS refusal and both seal states map to their documented words (`components.v1.json` `UnsealProgressView`).
#[test]
fn every_kms_refusal_maps_to_its_word() {
    for (r, word) in [
        (UnsealRefusal::None, "none"),
        (UnsealRefusal::MalformedShare, "malformed_share"),
        (UnsealRefusal::NotAnOfficer, "not_an_officer"),
        (UnsealRefusal::AlreadySubmitted, "already_submitted"),
        (UnsealRefusal::CommitmentMismatch, "commitment_mismatch"),
        (UnsealRefusal::AlreadyUnsealed, "already_unsealed"),
        (UnsealRefusal::UnsealFailed, "unseal_failed"),
    ] {
        let v = progress_view(&progress(0, 2, SealState::Sealed, r)).unwrap();
        assert_eq!(serde_json::to_value(v).unwrap()["refusal"], word);
    }
    let v = progress_view(&progress(0, 2, SealState::Unsealed, UnsealRefusal::None)).unwrap();
    assert_eq!(serde_json::to_value(v).unwrap()["state"], "unsealed");
}

/// A KMS stand-in on a real supervisor socket under `rt` (SEAM-12 0x0005, the role binds): it accepts one connection,
/// decodes each packet with the KMS's own decoder, answers each with `answer`, and returns the op and share of every
/// packet it received.
fn kms_standin(rt: &Path, answer: Vec<u8>) -> std::thread::JoinHandle<Vec<(u16, Vec<u8>)>> {
    for (d, mode) in [("supervisor", 0o755), ("supervisor/kms", 0o750)] {
        std::fs::create_dir(rt.join(d)).unwrap();
        std::fs::set_permissions(rt.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let spec = nv_stx_net::registry::listener_by_name("svc.supervisor").unwrap();
    let gid = std::fs::metadata(rt).unwrap().gid();
    let l = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix {
            path: "supervisor/<role>/supervisor.sock",
        },
        rt,
        Some(gid),
        ServiceRole::Kms,
    )
    .unwrap();
    std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; nv_stx_kms_proto::admin::MAX_PACKET];
        while let Ok(n @ 1..) = c.recv(&mut buf) {
            let req = AdminRequest::decode_packet(&buf[..n]).unwrap();
            let share = match &req {
                AdminRequest::SubmitUnsealShare(s) => s.share.to_vec(),
                _ => Vec::new(),
            };
            got.push((req.op().code(), share));
            c.send(&answer).unwrap();
        }
        got
    })
}

/// This test process's effective uid: the uid of the KMS stand-in that binds the socket here.
fn own_uid() -> u32 {
    nv_stx_net::proc_ids::current().unwrap().euid
}

/// The agent's own KMS end ([`SupervisorUnseal`] over [`SupervisorScc`]: its dial, peer check, packet and receive)
/// behind the route, against a KMS stand-in on a real socket, the stand-in's own uid injected as the KMS unit account's.
/// ALLOW: under a held launch the stand-in receives exactly one unseal request, op `0x0121` with the share byte for
/// byte, and its progress is the 200 answer, with no share byte in it. DENY: with no launch held nothing is dialled
/// (503), as for the relay; with no resolved KMS account nothing is dialled either (503).
#[test]
fn unseal_share_allow_the_supervisor_socket_receives_exactly_one_unseal_request() {
    let dir = tmp("socket");
    let standin = kms_standin(
        &dir.0,
        progress(2, 3, SealState::Sealed, UnsealRefusal::None),
    );
    let socket = dir.0.join("supervisor/kms/supervisor.sock");
    let launched = |socket: PathBuf| {
        Arc::new(SupervisorScc::launched(
            socket,
            InstanceToken::from_wire(&[7u8; 32]).unwrap(),
        ))
    };
    let end = SupervisorUnseal::new(launched(socket.clone()), Some(own_uid()));
    let d = tmp("socket-host");
    let h = host(&d.0, Some(Arc::new(end) as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        json(&body),
        serde_json::json!({"state": "sealed", "held": 2, "threshold": 3, "refusal": "none"})
    );
    assert!(!leaks(&body, &share()));
    let seen = standin.join().unwrap();
    assert_eq!(
        seen,
        vec![(nv_stx_kms_proto::admin::OP_SUBMIT_UNSEAL_SHARE, share())]
    );
    // DENY: the same socket path with no launch held, or no resolved KMS account: nothing is dialled
    for end in [
        SupervisorUnseal::new(
            Arc::new(SupervisorScc::new(socket.clone())),
            Some(own_uid()),
        ),
        SupervisorUnseal::new(launched(socket.clone()), None),
    ] {
        let d2 = tmp("socket-undialled");
        let h = host(&d2.0, Some(Arc::new(end) as Arc<dyn KmsUnseal>));
        let c = callers(&h);
        let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
        assert_eq!(
            (status, code(&body).as_str()),
            (503, "ERR_DEPENDENCY_UNAVAILABLE")
        );
    }
}

/// DENY (pilot review M1; SEAM-22 INV-KMS-13): a listener on the KMS supervisor socket that is not the KMS unit account
/// (the stand-in runs as this process, the expected KMS uid is injected as another) is connected to, judged by its
/// sealed `SO_PEERCRED` uid and closed: it receives zero packets (any packet would be decoded and returned, or panic the
/// stand-in), and the route answers 503 `ERR_DEPENDENCY_UNAVAILABLE` with no share byte. ALLOW: the stand-in's own uid
/// injected is served (`unseal_share_allow_the_supervisor_socket_receives_exactly_one_unseal_request`).
#[test]
fn unseal_share_deny_a_supervisor_socket_peer_that_is_not_the_kms_account_receives_nothing() {
    let dir = tmp("socket-impostor");
    let standin = kms_standin(
        &dir.0,
        progress(1, 3, SealState::Sealed, UnsealRefusal::None),
    );
    let socket = dir.0.join("supervisor/kms/supervisor.sock");
    let other = own_uid().wrapping_add(1).max(1);
    assert_ne!(other, own_uid());
    let end = SupervisorUnseal::new(
        Arc::new(SupervisorScc::launched(
            socket,
            InstanceToken::from_wire(&[7u8; 32]).unwrap(),
        )),
        Some(other),
    );
    let d = tmp("socket-impostor-host");
    let h = host(&d.0, Some(Arc::new(end) as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(
        (status, code(&body).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    assert!(!leaks(&body, &share()));
    // the agent connected (the stand-in's accept returned) and closed without writing a packet
    assert!(
        standin.join().unwrap().is_empty(),
        "the impostor received a packet"
    );
}

/// Every `kms.unseal.share_submitted` record the host journal holds, oldest first: its exact bytes and the decoded event.
fn unseal_records(
    h: &Arc<ClaimHost>,
) -> Vec<(Vec<u8>, nv_stx_telemetry::audit::proto::AuditEvent)> {
    h.store
        .audit_records(None, 10_000)
        .unwrap()
        .records
        .into_iter()
        .filter_map(|(_, bytes)| {
            let ev = nv_stx_telemetry::audit::decode(&bytes)
                .ok()?
                .event()
                .clone();
            (ev.kind_code == nv_stx_telemetry::audit::kinds::KMS_UNSEAL_SHARE_SUBMITTED)
                .then_some((bytes, ev))
        })
        .collect()
}

/// The record's details member.
fn unseal_details(
    ev: &nv_stx_telemetry::audit::proto::AuditEvent,
) -> nv_stx_telemetry::audit::proto::KmsUnsealShareSubmitted {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::KmsUnsealShareSubmitted(m)) => m.clone(),
        other => panic!("not the unseal details: {other:?}"),
    }
}

/// The administrator account's principal, from the store (an oracle beside the session).
fn admin_principal(h: &Arc<ClaimHost>) -> Vec<u8> {
    h.store
        .accounts()
        .unwrap()
        .iter()
        .find(|a| a.login.as_str() == "admin")
        .unwrap()
        .record
        .principal_id
        .as_bytes()
        .to_vec()
}

/// Whether any window of 4 consecutive share bytes occurs in `bytes`, raw or as lowercase hex in its text.
fn holds_a_share_window(bytes: &[u8], share: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes).to_lowercase();
    share.windows(4).any(|w| {
        let hex: String = w.iter().map(|b| format!("{b:02x}")).collect();
        bytes.windows(4).any(|b| b == w) || text.contains(&hex)
    })
}

/// ALLOW (XO ruling on #2723; SEAM-22 §3.14; SEAM-18 INV-TEL-02): an accepted submission writes exactly one J1
/// `kms.unseal.share_submitted` record before its 200: actor the administrator's principal (checked against the account
/// store) with its session, action 116 (the registry row's audit_code), outcome succeeded, the request ID set, details
/// outcome 1 (accepted) with the KMS's held 1 of threshold 3, sealed. DENY on the same host first: a refused caller
/// (read-only) writes no record and sends nothing.
#[test]
fn unseal_share_allow_an_accepted_submission_writes_exactly_one_audit_record() {
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    use nv_stx_telemetry::audit::proto::audit_outcome::Outcome;
    let d = tmp("audit-allow");
    let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
    let h = host(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let (status, _) = ask(&h, &post(Some(&c.read_only), &share()));
    assert_eq!(status, 403);
    assert!(
        unseal_records(&h).is_empty(),
        "a refused caller is not a submission"
    );
    assert!(rec.seen().is_empty());
    let (status, body) = ask(&h, &post(Some(&c.admin), &share()));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let row = nv_stx_mgmt_api::ROUTES
        .iter()
        .find(|r| r.operation.0 == nv_stx_mgmt_api::kms::OPERATION)
        .unwrap();
    assert_eq!(
        row.audit_code.map(u32::from),
        Some(ACTION_UNSEAL_SHARES_CREATE)
    );
    let records = unseal_records(&h);
    assert_eq!(records.len(), 1, "exactly one record per submission");
    let ev = &records[0].1;
    let Some(A::Principal(actor)) = ev.actor.as_ref().and_then(|a| a.actor.clone()) else {
        panic!("not a principal actor");
    };
    assert_eq!(actor.principal_id, admin_principal(&h));
    assert_eq!(actor.session_id.len(), 16);
    assert_eq!(ev.action, ACTION_UNSEAL_SHARES_CREATE);
    assert_eq!(ev.request_id.len(), 16);
    assert!(matches!(
        ev.outcome.as_ref().and_then(|o| o.outcome.clone()),
        Some(Outcome::Succeeded(_))
    ));
    let m = unseal_details(ev);
    assert_eq!(
        (m.outcome, m.held, m.threshold, m.seal_state),
        (1, 1, 3, 1),
        "accepted, 1 of 3 held, sealed"
    );
    assert!(m.member_id.is_empty(), "no member ID is known on this path");
    assert_eq!(
        m.common.unwrap().operation_name,
        nv_stx_mgmt_api::kms::OPERATION
    );
}

/// DENY (SEAM-22 §3.14, INV-KMS-13: shares are never audited): the record's encoded bytes and its rendered form
/// (`GET /v1/system/audit`'s JSON, and the decoded event's full `Debug`) hold no window of 4 consecutive share bytes,
/// raw or as hex. And nothing derived from the share: two submissions of different shares and lengths (33 and 40 bytes)
/// with the same KMS answer give records equal in every field but the event ID, the time and the request ID.
#[test]
fn unseal_share_deny_the_audit_record_holds_no_byte_of_the_share() {
    let d = tmp("audit-no-share");
    let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
    let h = host(&d.0, Some(rec as Arc<dyn KmsUnseal>));
    let c = callers(&h);
    let a = share();
    // Every byte of `b` is outside ASCII (0x80..=0xFF): the rendered page is ASCII JSON, so a raw window can match only
    // a real copy of the share. The earlier `0x5a ^ 7i` held the printable windows "ypkb" and "pkbe", both inside the
    // typed-ID alphabet, and a random session ID on the page matched one about once per 1,000 runs (arm-main-red
    // 18729aab3c47; a builder probe caught "cr_0xscfypkb7e8a7jh0qyze48r41": 209 of 409,600 control 4-grams hit).
    let b: Vec<u8> = (0..40u8)
        .map(|i| 0x80 | (0x5a ^ i.wrapping_mul(7)))
        .collect();
    assert!(
        a.iter().skip(1).chain(&b).all(|x| *x >= 0x80),
        "share bytes are outside ASCII, so no ASCII ID can hold a raw window of them"
    );
    for s in [&a, &b] {
        let (status, _) = ask(&h, &post(Some(&c.admin), s));
        assert_eq!(status, 200);
    }
    let records = unseal_records(&h);
    assert_eq!(records.len(), 2);
    for ((bytes, ev), s) in records.iter().zip([&a, &b]) {
        assert!(!holds_a_share_window(bytes, s), "encoded record");
        assert!(
            !holds_a_share_window(format!("{ev:?}").as_bytes(), s),
            "decoded Debug"
        );
    }
    let req = format!(
        "GET /v1/system/audit HTTP/1.1\r\nhost: node\r\nauthorization: {}\r\n\r\n",
        c.admin
    );
    let (status, rendered) = ask(&h, req.as_bytes());
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&rendered));
    assert!(
        String::from_utf8_lossy(&rendered).contains("kms.unseal.share_submitted"),
        "the rendered page holds the records"
    );
    for s in [&a, &b] {
        assert!(
            !holds_a_share_window(&rendered, s),
            "rendered page: {:?}",
            String::from_utf8_lossy(&rendered)
        );
        assert!(!leaks(&rendered, s));
    }
    let strip = |ev: &nv_stx_telemetry::audit::proto::AuditEvent| {
        let mut e = ev.clone();
        e.event_id.clear();
        e.occurred_unix_ns = 0;
        e.request_id.clear();
        e
    };
    assert_eq!(
        strip(&records[0].1),
        strip(&records[1].1),
        "nothing in the record depends on the share"
    );
}

/// ALLOW (XO ruling on #2723: refusals are audited, as the agent's refused logins are): a share the KMS refused
/// (already_submitted) writes one record with outcome 4 and the counts the KMS answered, the envelope outcome succeeded
/// (the KMS answered; the route's 200); an unreachable KMS writes outcome 8 (dependency_unavailable) with no counts and
/// the envelope outcome failed `ERR_DEPENDENCY_UNAVAILABLE` (the route's 503); an unreadable answer writes outcome 9
/// (answer_invalid), ambiguous (the route's 500: the KMS may hold the share).
#[test]
fn unseal_share_a_refused_or_unanswered_submission_writes_its_outcome() {
    use nv_stx_telemetry::audit::proto::audit_outcome::Outcome;
    for (tag, answer, status, want, outcome) in [
        (
            "already",
            Ok(progress(
                2,
                3,
                SealState::Sealed,
                UnsealRefusal::AlreadySubmitted,
            )),
            200,
            (4, 2, 3, 1),
            "succeeded",
        ),
        (
            "unavailable",
            Err(UnsealError::Unavailable),
            503,
            (8, 0, 0, 0),
            "failed",
        ),
        (
            "unreadable",
            Ok(vec![0xff, 0x01]),
            500,
            (9, 0, 0, 0),
            "ambiguous",
        ),
    ] {
        let d = tmp(&format!("audit-{tag}"));
        let h = host(
            &d.0,
            Some(Recorder::answering(answer) as Arc<dyn KmsUnseal>),
        );
        let c = callers(&h);
        let (got, body) = ask(&h, &post(Some(&c.admin), &share()));
        assert_eq!(got, status, "{tag}: {}", String::from_utf8_lossy(&body));
        let records = unseal_records(&h);
        assert_eq!(records.len(), 1, "{tag}");
        let ev = &records[0].1;
        let m = unseal_details(ev);
        assert_eq!(
            (m.outcome, m.held, m.threshold, m.seal_state),
            want,
            "{tag}"
        );
        match (ev.outcome.as_ref().and_then(|o| o.outcome.clone()), outcome) {
            (Some(Outcome::Succeeded(_)), "succeeded")
            | (Some(Outcome::Ambiguous(_)), "ambiguous") => {}
            (Some(Outcome::Failed(f)), "failed") => {
                assert_eq!(f.error_code, "ERR_DEPENDENCY_UNAVAILABLE");
            }
            (other, _) => panic!("{tag}: envelope outcome {other:?}"),
        }
        assert!(!holds_a_share_window(&records[0].0, &share()), "{tag}");
    }
    // every KMS refusal word has its own outcome code, in the proto's order
    let words = [
        (UnsealRefusalView::None, 1, "accepted"),
        (UnsealRefusalView::MalformedShare, 2, "malformed_share"),
        (UnsealRefusalView::NotAnOfficer, 3, "not_an_officer"),
        (UnsealRefusalView::AlreadySubmitted, 4, "already_submitted"),
        (
            UnsealRefusalView::CommitmentMismatch,
            5,
            "commitment_mismatch",
        ),
        (UnsealRefusalView::AlreadyUnsealed, 6, "already_unsealed"),
        (UnsealRefusalView::UnsealFailed, 7, "unseal_failed"),
    ];
    for (refusal, code, word) in words {
        let s = Submitted::Answered(UnsealProgressView {
            state: SealStateView::Sealed,
            held: 0,
            threshold: 2,
            refusal,
        });
        assert_eq!((s.code(), s.word()), (code, word));
    }
    assert_eq!(Submitted::Unavailable.word(), "dependency_unavailable");
    assert_eq!(Submitted::Unreadable.word(), "answer_invalid");
}

/// ALLOW (the SEAM-17 owner's ruling on #2723, 16 November 2026): a `node.kms-officer` account submits in production
/// (no development state machine, and one never enabled) and in development; the administrator submits only in
/// development (the interim). Each allowed share reaches the KMS exactly once and is audited with its submitter.
#[test]
fn unseal_share_allow_a_kms_officer_in_either_mode_and_an_admin_only_in_development() {
    use nv_stx_telemetry::audit::proto::actor::Actor as A;
    for mode in [Mode::NoMachine, Mode::Production, Mode::Development] {
        let d = tmp(&format!("roles-allow-{mode:?}"));
        let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
        let h = host_in(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>), mode);
        let c = callers(&h);
        let (status, body) = ask(&h, &post(Some(&c.officer), &share()));
        assert_eq!(status, 200, "{mode:?}: {}", String::from_utf8_lossy(&body));
        assert_eq!(rec.seen().len(), 1, "{mode:?}");
        let officer = h
            .store
            .accounts()
            .unwrap()
            .into_iter()
            .find(|a| a.login.as_str() == "officer")
            .unwrap();
        assert_eq!(officer.roles, vec![KMS_OFFICER_ROLE.to_owned()]);
        let records = unseal_records(&h);
        assert_eq!(records.len(), 1, "{mode:?}");
        let Some(A::Principal(actor)) = records[0].1.actor.as_ref().and_then(|a| a.actor.clone())
        else {
            panic!("{mode:?}: not a principal actor");
        };
        assert_eq!(
            actor.principal_id,
            officer.record.principal_id.as_bytes().to_vec()
        );
        if matches!(mode, Mode::Development) {
            let (status, _) = ask(&h, &post(Some(&c.admin), &share()));
            assert_eq!(status, 200, "the interim: an administrator in development");
            assert_eq!(rec.seen().len(), 2);
            assert_eq!(unseal_records(&h).len(), 2);
        }
    }
}

/// DENY (the SEAM-17 owner's ruling on #2723; SEAM-14 INV-AUZ-13): `node.operator` and `node.read-only` are 403
/// `AUZ_DENIED` in either mode, and `node.admin` is 403 in production (no development state machine, or one never
/// enabled): each before a byte of the body is read, nothing reaches the KMS, no audit record, no share byte in the
/// answer. ALLOW on the same production host: the officer's share is sent.
#[test]
fn unseal_share_deny_operator_read_only_and_a_production_admin_sends_nothing() {
    for mode in [Mode::NoMachine, Mode::Production, Mode::Development] {
        let d = tmp(&format!("roles-deny-{mode:?}"));
        let rec = Recorder::answering(Ok(progress(1, 3, SealState::Sealed, UnsealRefusal::None)));
        let h = host_in(&d.0, Some(rec.clone() as Arc<dyn KmsUnseal>), mode);
        let c = callers(&h);
        let mut refused = vec![("operator", &c.operator), ("read-only", &c.read_only)];
        if !matches!(mode, Mode::Development) {
            refused.push(("admin in production", &c.admin));
        }
        for (who, bearer) in refused {
            let (status, body) = ask(&h, &post(Some(bearer), &share()));
            assert_eq!(
                (status, code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{mode:?}: {who}"
            );
            assert!(!leaks(&body, &share()), "{mode:?}: {who}");
        }
        assert!(rec.seen().is_empty(), "{mode:?}: nothing reached the KMS");
        assert!(unseal_records(&h).is_empty(), "{mode:?}: no submission");
        // ALLOW
        let (status, _) = ask(&h, &post(Some(&c.officer), &share()));
        assert_eq!(status, 200, "{mode:?}");
        assert_eq!(rec.seen().len(), 1, "{mode:?}");
    }
}

// ---- GET /v1/system/kms/status (the SEAM-17 owner's ruling of 16 November 2026, C1-C3) ----

/// The status route's request as `nv-stxctl keys unseal-share status` sends it (`health::get_request`): no body.
fn get_status(bearer: Option<&str>) -> Vec<u8> {
    nv_stx_mgmt_api::health::get_request(
        nv_stx_mgmt_api::kms::STATUS_PATH,
        "node",
        bearer.map(|b| b.strip_prefix("Bearer ").unwrap()),
        "t",
    )
    .unwrap()
    .into_bytes()
}

/// The progress a KMS answers to `GetMemberStatus`: `received` of `k` in `state`, no refusal.
fn status_progress(received: u8, k: u8, state: SealState) -> Vec<u8> {
    UnsealProgress::new(
        AdminOp::GetMemberStatus,
        received,
        k,
        state,
        UnsealRefusal::None,
    )
    .encode_body()
    .unwrap()
    .to_vec()
}

/// A node-local account `nobody` holding no role at all, written straight to the account store as
/// [`officer_account`] (no route creates a roleless account); returns its full session's bearer.
fn roleless_session(h: &Arc<ClaimHost>) -> String {
    use nv_stx_auth::local::{LoginName, SecretBytes};
    use nv_stx_types::id::{CredentialId, PrincipalId};
    let mut e = OsEntropy(aws_lc_rs::rand::SystemRandom::new());
    let mut account = nv_stx_auth::node::accounts::new_account(
        LoginName::new("nobody").unwrap(),
        &SecretBytes::submitted(PW.as_bytes()),
        &["node.operator".to_owned()],
        PrincipalId::generate(&mut e).unwrap(),
        CredentialId::generate(&mut e).unwrap(),
        h.realm,
        h.password_policy(),
    )
    .unwrap();
    account.roles = Vec::new();
    let audit = crate::mgmt::session_audit::record(
        *h.node.as_bytes(),
        1_762_400_000_000_000_000,
        *account.record.principal_id.as_bytes(),
        [8; 16],
        crate::mgmt::session_audit::SessionEvent::Created,
    )
    .unwrap();
    assert_eq!(
        h.store.create_account(account, audit).unwrap(),
        crate::bootstrap_store::AccountWrite::Written
    );
    login(h, "nobody")
}

/// Every audit record the host journal holds (any kind).
fn audit_count(h: &Arc<ClaimHost>) -> usize {
    h.store.audit_records(None, 10_000).unwrap().records.len()
}

/// A problem body without the members that differ per request, so two refusals can be compared whole.
fn refusal_shape(body: &[u8]) -> serde_json::Value {
    let mut v = json(body);
    if let Some(o) = v.as_object_mut() {
        for k in ["request_id", "instance", "trace_id"] {
            o.remove(k);
        }
    }
    v
}

/// DENY (ruling C2; SEAM-14 INV-AUZ-13): a caller outside the four roles (the claim's restricted session, a principal
/// holding no node role) gets the same refusal, status and body, on a KMS card and off one (403 `AUZ_DENIED`), so it
/// learns nothing about whether the card is a KMS member, and no packet reaches the KMS; no session is the same 401 on
/// both. ALLOW on the same KMS-card host: `node.read-only` is served and reaches the KMS.
#[test]
fn kms_status_deny_outside_the_four_roles_is_the_same_refusal_on_and_off_a_kms_card() {
    let d_on = tmp("status-deny-on");
    let d_off = tmp("status-deny-off");
    let rec = Recorder::answering(Ok(status_progress(1, 3, SealState::Sealed)));
    let on = host_in(
        &d_on.0,
        Some(rec.clone() as Arc<dyn KmsUnseal>),
        Mode::NoMachine,
    );
    let off = host_in(&d_off.0, None, Mode::NoMachine);
    let (c_on, c_off) = (callers(&on), callers(&off));
    let (n_on, n_off) = (roleless_session(&on), roleless_session(&off));
    for (who, b_on, b_off) in [
        (
            "restricted",
            Some(&c_on.restricted),
            Some(&c_off.restricted),
        ),
        ("no node role", Some(&n_on), Some(&n_off)),
        ("no session", None, None),
    ] {
        let (s_on, body_on) = ask(&on, &get_status(b_on.map(String::as_str)));
        let (s_off, body_off) = ask(&off, &get_status(b_off.map(String::as_str)));
        let want = if b_on.is_some() {
            (403, "AUZ_DENIED")
        } else {
            (401, "AUZ_TOKEN_INVALID")
        };
        assert_eq!(
            (s_on, code(&body_on).as_str()),
            want,
            "{who}: on a KMS card"
        );
        assert_eq!(s_on, s_off, "{who}: the status differs by card");
        assert_eq!(
            refusal_shape(&body_on),
            refusal_shape(&body_off),
            "{who}: the body differs by card"
        );
    }
    assert!(rec.seen().is_empty(), "nothing reached the KMS");
    // ALLOW
    let (status, body) = ask(&on, &get_status(Some(&c_on.read_only)));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(rec.seen().len(), 1);
}

/// ALLOW (ruling C1, C2): `node.read-only` reads 200 with the KMS's counts as exactly `state`, `held` and `threshold`
/// (no refusal, share, holder or officer member), the KMS saw exactly one packet and it decodes, with the KMS's own
/// decoder, as `Status` (op 0x0120); no audit record is written. Each of the other three roles is served too, in
/// production (no development interim). Off a KMS card the same read-only caller gets the concealed 404.
#[test]
fn kms_status_allow_read_only_gets_the_counts_and_the_kms_sees_one_status_packet() {
    let d = tmp("status-allow");
    let rec = Recorder::answering(Ok(status_progress(2, 3, SealState::Sealed)));
    let h = host_in(
        &d.0,
        Some(rec.clone() as Arc<dyn KmsUnseal>),
        Mode::NoMachine,
    );
    let c = callers(&h);
    let audited = audit_count(&h);
    let (status, body) = ask(&h, &get_status(Some(&c.read_only)));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        json(&body),
        serde_json::json!({"state": "sealed", "held": 2, "threshold": 3})
    );
    let seen = rec.seen();
    assert_eq!(seen.len(), 1, "exactly one packet");
    assert!(
        matches!(
            AdminRequest::decode_packet(&seen[0]).unwrap(),
            AdminRequest::Status
        ),
        "not a Status packet"
    );
    assert_eq!(audit_count(&h), audited, "a status read is not audited");
    for (who, bearer) in [
        ("admin", &c.admin),
        ("operator", &c.operator),
        ("officer", &c.officer),
    ] {
        let (status, body) = ask(&h, &get_status(Some(bearer)));
        assert_eq!(status, 200, "{who}: {}", String::from_utf8_lossy(&body));
    }
    assert_eq!(rec.seen().len(), 4);
    assert_eq!(audit_count(&h), audited, "no read is audited");
    // off a KMS card: absent, concealed
    let d2 = tmp("status-absent");
    let off = host_in(&d2.0, None, Mode::NoMachine);
    let c = callers(&off);
    let (status, body) = ask(&off, &get_status(Some(&c.read_only)));
    assert_eq!(status, 404);
    assert!(json(&body).get("detail_code").is_none(), "concealed");
}

/// An unavailable KMS is 503 `ERR_DEPENDENCY_UNAVAILABLE`; an answer that is not the status progress (another op's
/// progress, a status progress carrying a refusal, bytes that are no progress) is 500 `ERR_INTERNAL`.
#[test]
fn kms_status_an_unavailable_kms_is_503_and_another_answer_500() {
    let d = tmp("status-unavailable");
    let h = host_in(
        &d.0,
        Some(Recorder::answering(Err(UnsealError::Unavailable)) as Arc<dyn KmsUnseal>),
        Mode::NoMachine,
    );
    let c = callers(&h);
    let (status, body) = ask(&h, &get_status(Some(&c.read_only)));
    assert_eq!(
        (status, code(&body).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    let refused = UnsealProgress::new(
        AdminOp::GetMemberStatus,
        0,
        3,
        SealState::Sealed,
        UnsealRefusal::AlreadyUnsealed,
    )
    .encode_body()
    .unwrap()
    .to_vec();
    for answer in [
        progress(1, 3, SealState::Sealed, UnsealRefusal::None),
        refused,
        vec![0xff, 0x01],
    ] {
        let d = tmp("status-garbled");
        let h = host_in(
            &d.0,
            Some(Recorder::answering(Ok(answer)) as Arc<dyn KmsUnseal>),
            Mode::NoMachine,
        );
        let c = callers(&h);
        let (status, body) = ask(&h, &get_status(Some(&c.read_only)));
        assert_eq!((status, code(&body).as_str()), (500, "ERR_INTERNAL"));
    }
}

/// The agent's own KMS end ([`SupervisorUnseal`]) behind the status route, against the KMS stand-in on a real socket.
/// ALLOW: the stand-in, running as the injected KMS account, receives exactly one request, op `0x0120` with no share,
/// and its progress is the 200 answer. DENY: a peer that is not the KMS account receives nothing (the share's peer-uid
/// rule holds for the status read) and the route is 503.
#[test]
fn kms_status_allow_the_supervisor_socket_receives_exactly_one_status_request() {
    let launched = |socket: PathBuf| {
        Arc::new(SupervisorScc::launched(
            socket,
            InstanceToken::from_wire(&[7u8; 32]).unwrap(),
        ))
    };
    let dir = tmp("status-socket");
    let standin = kms_standin(&dir.0, status_progress(0, 2, SealState::Unsealed));
    let end = SupervisorUnseal::new(
        launched(dir.0.join("supervisor/kms/supervisor.sock")),
        Some(own_uid()),
    );
    let d = tmp("status-socket-host");
    let h = host_in(
        &d.0,
        Some(Arc::new(end) as Arc<dyn KmsUnseal>),
        Mode::NoMachine,
    );
    let c = callers(&h);
    let (status, body) = ask(&h, &get_status(Some(&c.read_only)));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        json(&body),
        serde_json::json!({"state": "unsealed", "held": 0, "threshold": 2})
    );
    assert_eq!(
        standin.join().unwrap(),
        vec![(nv_stx_kms_proto::admin::OP_GET_MEMBER_STATUS, Vec::new())]
    );
    // DENY: an impostor peer
    let dir = tmp("status-socket-impostor");
    let standin = kms_standin(&dir.0, status_progress(0, 2, SealState::Unsealed));
    let other = own_uid().wrapping_add(1).max(1);
    let end = SupervisorUnseal::new(
        launched(dir.0.join("supervisor/kms/supervisor.sock")),
        Some(other),
    );
    let d = tmp("status-socket-impostor-host");
    let h = host_in(
        &d.0,
        Some(Arc::new(end) as Arc<dyn KmsUnseal>),
        Mode::NoMachine,
    );
    let c = callers(&h);
    let (status, body) = ask(&h, &get_status(Some(&c.read_only)));
    assert_eq!(
        (status, code(&body).as_str()),
        (503, "ERR_DEPENDENCY_UNAVAILABLE")
    );
    assert!(
        standin.join().unwrap().is_empty(),
        "the impostor received a packet"
    );
}
