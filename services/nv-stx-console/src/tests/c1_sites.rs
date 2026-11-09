//! The fourteen console writes on chained C1 records (nv-stx3's rulings as SEAM-17/18/23 owner, 9 November 2026), end
//! to end over loopback TLS with the store's fault hook (a batch written, then its `fdatasync` failed).
//!
//! - ALLOW, per route (one table, one helper): with the fault the real route answers 500 `ERR_OUTCOME_UNKNOWN` with
//!   `reconcile: {kind: request, id}`, never a dropped connection. Reopened under a new boot ID (the reboot case of the
//!   poison marker), the store holds exactly one C1 record of that request ID: the route's kind, SEAM-17 audit code
//!   and actor, with the details the ruling names (IDs and codes only).
//! - DENY, one per family (enroll: approve; jobs: create; dev: build): the failed batch leaves neither its state nor its
//!   record in memory, and a journal cut before the batch's last frame (its C1 record) never opens to the state without
//!   the record.
//! - Site 1 (INV-CON-35): a create the pre-authentication budget refuses writes no C1 record and nothing at all.
//! - No secret bytes: the records of a whole ceremony hold no user code, no `device_code` (text or raw), no access token
//!   and no password, and the route records of the table hold no token or password.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_journal::frame::{self, Decoded};
use nv_stx_telemetry::audit::proto::{self as p, audit_details::Details};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    DeploymentJobId, DevSessionId, DeviceAuthorizationId, NodeId, PrincipalId, RequestId,
};

use super::dev::device;
use super::enroll::{Card, contains, get, post, val};
use super::{PASSWORD, ask, client, code, login};
use crate::api::Console;
use crate::api::enroll::unb64;
use crate::store::tests::{BOOT_A, BOOT_B, C1View, c1_view, scratch};
use crate::store::{
    AuthState, ConsoleStore, Enrollment, JOURNAL_FILE, Rec, TxnError, set_boot_id_for_test,
};
use crate::{TLS_CERT_FILE, init, prepare};

/// The console identity cards pin in these tests.
const IDENTITY: &str = "localhost";
const AUTHS: &str = "/v1/system/device-authorizations";
const SESSIONS: &str = "/dev/v1/sessions";
/// A canonical artifact digest the dev routes record.
fn digest() -> String {
    format!("sha256:{}", "ab".repeat(32))
}

/// The fourteen sites, in the brief's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Site {
    Create,
    Approve,
    Deny,
    Redeem,
    Patch,
    Job,
    DevCreate,
    Stop,
    OsAction,
    Build,
    Cancel,
    Artifact,
    Bundle,
    CoreBootstrap,
}

const SITES: [Site; 14] = [
    Site::Create,
    Site::Approve,
    Site::Deny,
    Site::Redeem,
    Site::Patch,
    Site::Job,
    Site::DevCreate,
    Site::Stop,
    Site::OsAction,
    Site::Build,
    Site::Cancel,
    Site::Artifact,
    Site::Bundle,
    Site::CoreBootstrap,
];

/// A served console, signed in as the first administrator.
struct Bed {
    addr: SocketAddr,
    c: tokio_rustls::TlsConnector,
    held: Arc<Console>,
    server: tokio::task::JoinHandle<()>,
    token: String,
    principal: String,
}

impl Bed {
    async fn up(d: &Path) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(d, addr, None, PasswordPolicy::FLOOR).unwrap();
        let held = Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let c = client(
            &std::fs::read(d.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let (st, body) = ask(&c, addr, login("root-admin", PASSWORD)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        Self {
            addr,
            c,
            held,
            server,
            token: v["access_token"].as_str().unwrap().to_owned(),
            principal: v["session"]["principal"]["principal_id"]
                .as_str()
                .unwrap()
                .to_owned(),
        }
    }

    /// One request that must be answered (never a dropped connection).
    async fn ask(&self, req: String) -> (u16, String) {
        ask(&self.c, self.addr, req)
            .await
            .expect("the connection closed without an answer")
    }
}

fn patch(path: &str, token: &str, if_match: &str, body: &serde_json::Value) -> String {
    let body = body.to_string();
    format!(
        "PATCH {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nif-match: {if_match}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn job_post(token: &str, node: &str) -> String {
    let body = serde_json::json!({"artifact": digest(), "targets": {"devices": [node]}, "action": "stage"})
        .to_string();
    format!(
        "POST /v1/system/deployment-jobs HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
         idempotency-key: ik_c1sites_job_0000000001\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The 500 `ERR_OUTCOME_UNKNOWN` problem with `reconcile: {kind: request, id: <its request_id>}`; that ID.
fn reconciles(st: u16, body: &str) -> String {
    let v = val(body);
    assert_eq!(
        (st, v["code"].as_str(), v["detail_code"].as_str()),
        (500, Some("outcome_unknown"), Some("ERR_OUTCOME_UNKNOWN")),
        "{body}"
    );
    let rq = v["request_id"].as_str().unwrap().to_owned();
    assert!(RequestId::parse_text(&rq).is_ok(), "{body}");
    assert_eq!(
        v["reconcile"],
        serde_json::json!({"kind": "request", "id": rq}),
        "{body}"
    );
    rq
}

/// The C1 records of `e` holding request ID `rq` (text).
fn of_request(e: &Enrollment, rq: &str) -> Vec<C1View> {
    let rq = *RequestId::parse_text(rq).unwrap().as_bytes();
    c1_view(e)
        .into_iter()
        .filter(|v| v.event.request_id.as_slice() == rq.as_slice())
        .collect()
}

/// What a site's route needs written before it: the card node's registration with the groups it must delegate.
fn seed(d: &Path, site: Site, node: &str) {
    let groups: &[&str] = match site {
        Site::Create | Site::Approve | Site::Deny | Site::Redeem => return,
        Site::Patch => &["observe"],
        Site::Job => &["packages"],
        _ => &["dev"],
    };
    let s = ConsoleStore::open(d).unwrap();
    let seeded: Result<(), TxnError<()>> =
        s.transact(|_| Ok((vec![Rec::Device(device(node, groups))], ())));
    assert!(seeded.is_ok());
}

/// The IDs a site's prelude learned.
#[derive(Debug, Default)]
struct Ctx {
    dz: String,
    device_code: String,
    ds: String,
    revision: u64,
}

/// A card's create, answered 201: the authorization ID and the `device_code`.
async fn create(b: &Bed, card: &Card) -> (String, String) {
    let (st, body) = b
        .ask(post(AUTHS, None, &card.create_at(IDENTITY, None, 0)))
        .await;
    assert_eq!(st, 201, "{body}");
    let v = val(&body);
    (
        v["device_authorization_id"].as_str().unwrap().to_owned(),
        v["device_code"].as_str().unwrap().to_owned(),
    )
}

fn approval(card: &Card) -> serde_json::Value {
    serde_json::json!({"expected_fingerprint": card.fingerprint(), "delegated_actions": ["observe", "dev"], "reason": "lab"})
}

/// A dev session pinning `node`, answered 201: its ID.
async fn session(b: &Bed, node: &str) -> String {
    let (st, body) = b
        .ask(post(
            SESSIONS,
            Some(&b.token),
            &serde_json::json!({
                "cards": [node],
                "workspace": "ws-c1",
                "permitted_operations": ["builds", "artifacts", "bundles", "core_bootstraps"],
            }),
        ))
        .await;
    assert_eq!(st, 201, "{body}");
    val(&body)["session_id"].as_str().unwrap().to_owned()
}

fn build_body() -> serde_json::Value {
    serde_json::json!({"package": "demo-plugin", "profile": "dev"})
}

fn artifact_body() -> serde_json::Value {
    serde_json::json!({"artifact_digest": digest(), "package": "demo-plugin", "target": "aarch64-unknown-linux-gnu", "abi": "nvpv1"})
}

/// The writes a site's route depends on (each answered as it must be, no fault yet).
async fn prelude(site: Site, b: &Bed, card: &Card, node: &str) -> Ctx {
    let mut ctx = Ctx::default();
    match site {
        Site::Create | Site::Job | Site::DevCreate => {}
        Site::Approve | Site::Deny => (ctx.dz, ctx.device_code) = create(b, card).await,
        Site::Redeem => {
            (ctx.dz, ctx.device_code) = create(b, card).await;
            let (st, body) = b
                .ask(post(
                    &format!("{AUTHS}/{}/approve", ctx.dz),
                    Some(&b.token),
                    &approval(card),
                ))
                .await;
            assert_eq!(st, 200, "{body}");
        }
        Site::Patch => {
            let (st, body) = b
                .ask(get(
                    &format!("/v1/system/registered-devices/{node}"),
                    Some(&b.token),
                ))
                .await;
            assert_eq!(st, 200, "{body}");
            ctx.revision = val(&body)["revision"].as_u64().unwrap();
        }
        _ => {
            ctx.ds = session(b, node).await;
            let pre = match site {
                Site::Cancel => Some(("builds", build_body())),
                Site::Bundle | Site::CoreBootstrap => Some(("artifacts", artifact_body())),
                _ => None,
            };
            if let Some((suffix, body)) = pre {
                let (st, out) = b
                    .ask(post(
                        &format!("{SESSIONS}/{}/{suffix}", ctx.ds),
                        Some(&b.token),
                        &body,
                    ))
                    .await;
                assert_eq!(st, 201, "{out}");
            }
        }
    }
    ctx
}

/// The site's own request.
fn request(site: Site, b: &Bed, card: &Card, node: &str, ctx: &Ctx) -> String {
    let t = Some(b.token.as_str());
    let in_session = |suffix: &str, body: &serde_json::Value| {
        post(&format!("{SESSIONS}/{}/{suffix}", ctx.ds), t, body)
    };
    match site {
        Site::Create => post(AUTHS, None, &card.create_at(IDENTITY, None, 0)),
        Site::Approve => post(&format!("{AUTHS}/{}/approve", ctx.dz), t, &approval(card)),
        Site::Deny => post(
            &format!("{AUTHS}/{}/deny", ctx.dz),
            t,
            &serde_json::json!({"reason": "not ours"}),
        ),
        Site::Redeem => post(
            &format!("{AUTHS}/{}/redeem", ctx.dz),
            None,
            &card.redeem(&ctx.dz, &ctx.device_code, 1),
        ),
        Site::Patch => patch(
            &format!("/v1/system/registered-devices/{node}"),
            &b.token,
            &format!("\"r{}\"", ctx.revision),
            &serde_json::json!({"labels": {"rack": "r1"}, "groups": []}),
        ),
        Site::Job => job_post(&b.token, node),
        Site::DevCreate => post(
            SESSIONS,
            t,
            &serde_json::json!({"cards": [node], "workspace": "ws-c1", "permitted_operations": ["builds"]}),
        ),
        Site::Stop => in_session("stop", &serde_json::json!({})),
        Site::OsAction => in_session(
            "os-actions",
            &serde_json::json!({"card": node, "action": "restart", "unit": "nv-stx-agent.service"}),
        ),
        Site::Build => in_session("builds", &build_body()),
        Site::Cancel => in_session("builds/1/cancel", &serde_json::json!({})),
        Site::Artifact => in_session("artifacts", &artifact_body()),
        Site::Bundle => in_session(
            "bundles",
            &serde_json::json!({"label": "b1", "artifact_digests": [digest()]}),
        ),
        Site::CoreBootstrap => in_session(
            "core-bootstraps",
            &serde_json::json!({
                "host_key_fingerprint": format!("SHA256:{}", "A".repeat(43)),
                "account": "ubuntu",
                "artifact_digest": digest(),
                "verification": "not_required_development",
            }),
        ),
    }
}

/// What the site's record must be: kind, audit code, whether the actor is the administrator (else anonymous), the
/// denial code, and the details (built here from the IDs the store holds and the test chose).
struct Want {
    kind: &'static str,
    action: u32,
    admin: bool,
    denied: Option<&'static str>,
    details: Details,
}

fn dev_op(ds: &str, op: u32, seq: Option<u64>, digest: Option<&str>) -> Details {
    Details::ConDevSessionOperation(p::ConDevSessionOperation {
        session_id: DevSessionId::parse_text(ds).unwrap().as_bytes().to_vec(),
        op,
        seq,
        digest: digest
            .map(|d| d.parse::<ArtifactDigest>().unwrap().as_bytes().to_vec())
            .unwrap_or_default(),
    })
}

#[allow(clippy::too_many_lines)]
fn want(site: Site, card: &Card, node: &str, ctx: &Ctx, e: &Enrollment) -> Want {
    let node_b = NodeId::parse_text(node).unwrap().as_bytes().to_vec();
    let card_b = card.node.as_bytes().to_vec();
    let dz = |t: &str| {
        DeviceAuthorizationId::parse_text(t)
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    let w = |kind, action, admin, details| Want {
        kind,
        action,
        admin,
        denied: None,
        details,
    };
    let d = digest();
    match site {
        Site::Create => {
            let [a] = e.authorizations.as_slice() else {
                panic!("one authorization: {:?}", e.authorizations)
            };
            w(
                "con.enrollment.requested",
                40,
                false,
                Details::ConEnrollmentRequested(p::ConEnrollmentRequested {
                    authorization_id: dz(&a.id),
                    node_id: card_b,
                    key_fingerprint: NodeFingerprint::parse_display(&card.fingerprint())
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                }),
            )
        }
        Site::Approve => w(
            "con.enrollment.approved",
            41,
            true,
            Details::ConEnrollmentApproved(p::ConEnrollmentApproved {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
                // observe 1, dev 7: the codes, ascending
                action_groups: vec![1, 7],
            }),
        ),
        Site::Deny => w(
            "con.enrollment.denied",
            42,
            true,
            Details::ConEnrollmentDenied(p::ConEnrollmentDenied {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
            }),
        ),
        Site::Redeem => w(
            "con.enrollment.redeemed",
            43,
            false,
            Details::ConEnrollmentRedeemed(p::ConEnrollmentRedeemed {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
                binding_id: Vec::new(),
            }),
        ),
        Site::Patch => w(
            "con.device.updated",
            44,
            true,
            Details::ConDeviceUpdated(p::ConDeviceUpdated {
                node_id: node_b,
                // labels 1, groups 2
                changed_fields: vec![1, 2],
            }),
        ),
        Site::Job => {
            let [j] = e.jobs.as_slice() else {
                panic!("one job: {:?}", e.jobs)
            };
            Want {
                // no cache entry for the digest: the job is recorded failed, and its record says why
                denied: Some("CON_ARTIFACT_UNVERIFIED"),
                ..w(
                    "con.job.created",
                    45,
                    true,
                    Details::ConJobCreated(p::ConJobCreated {
                        job_id: DeploymentJobId::parse_text(&j.id)
                            .unwrap()
                            .as_bytes()
                            .to_vec(),
                        job_kind: 1,
                        device_count: 1,
                    }),
                )
            }
        }
        Site::DevCreate => {
            let [x] = e.sessions.as_slice() else {
                panic!("one session: {:?}", e.sessions)
            };
            w(
                "con.dev_session.created",
                46,
                true,
                Details::ConDevSessionCreated(p::ConDevSessionCreated {
                    session_id: DevSessionId::parse_text(&x.id).unwrap().as_bytes().to_vec(),
                    node_ids: node_b,
                }),
            )
        }
        Site::Stop => w(
            "con.dev_session.operation",
            47,
            true,
            dev_op(&ctx.ds, 1, None, None),
        ),
        Site::OsAction => w(
            "con.dev_session.operation",
            48,
            true,
            dev_op(&ctx.ds, 2, Some(1), None),
        ),
        Site::Build => w(
            "con.dev_session.operation",
            49,
            true,
            dev_op(&ctx.ds, 3, Some(1), None),
        ),
        Site::Cancel => w(
            "con.dev_session.operation",
            50,
            true,
            dev_op(&ctx.ds, 4, Some(1), None),
        ),
        Site::Artifact => w(
            "con.dev_session.operation",
            51,
            true,
            dev_op(&ctx.ds, 5, None, Some(&d)),
        ),
        Site::Bundle => w(
            "con.dev_session.operation",
            52,
            true,
            dev_op(&ctx.ds, 6, Some(1), None),
        ),
        Site::CoreBootstrap => w(
            "con.dev_session.operation",
            53,
            true,
            dev_op(&ctx.ds, 7, Some(1), Some(&d)),
        ),
    }
}

/// A fresh console for `site`, its dependencies written; the site's request answered with the fault armed. The store
/// directory, the bed's administrator, the prelude's IDs and the request ID the answer reconciles by.
fn faulted(
    site: Site,
    card: &Card,
    node: &str,
    tag: &str,
) -> (std::path::PathBuf, String, String, Ctx, String) {
    let d = scratch(&format!("{tag}-{site:?}"));
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    seed(&d, site, node);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (principal, token, ctx, rq) = rt.block_on(async {
        let b = Bed::up(&d).await;
        let ctx = prelude(site, &b, card, node).await;
        b.held.store().fail_syncs();
        let (st, body) = b.ask(request(site, &b, card, node, &ctx)).await;
        let rq = reconciles(st, &body);
        // in memory the failed batch left neither its state nor its record
        b.held
            .store()
            .read(|e| {
                assert!(
                    of_request(e, &rq).is_empty(),
                    "{site:?}: a record in memory"
                );
                assert!(
                    !state_present(site, &ctx, e),
                    "{site:?}: the state in memory"
                );
            })
            .unwrap();
        b.server.abort();
        (b.principal.clone(), b.token.clone(), ctx, rq)
    });
    (d, principal, token, ctx, rq)
}

/// Whether the state a site's batch writes is in `e`.
fn state_present(site: Site, ctx: &Ctx, e: &Enrollment) -> bool {
    match site {
        Site::Create => !e.authorizations.is_empty(),
        Site::Approve => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.state == AuthState::Approved),
        Site::Deny => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.state == AuthState::Denied),
        Site::Redeem => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.state == AuthState::Redeemed),
        Site::Patch => e.devices.iter().any(|d| d.labels.contains_key("rack")),
        Site::Job => !e.jobs.is_empty(),
        Site::DevCreate => !e.sessions.is_empty(),
        Site::Stop => e
            .session(&ctx.ds)
            .is_some_and(|x| x.state == crate::store::DevSessionState::Stopped),
        Site::OsAction => e.os_actions.iter().any(|a| a.session == ctx.ds),
        Site::Build => e.builds.iter().any(|x| x.session == ctx.ds),
        Site::Cancel => e
            .builds
            .iter()
            .any(|x| x.session == ctx.ds && x.state == crate::store::BuildState::Cancelled),
        Site::Artifact => e.artifacts.iter().any(|a| a.session == ctx.ds),
        Site::Bundle => e.bundles.iter().any(|x| x.session == ctx.ds),
        Site::CoreBootstrap => e.core_bootstraps.iter().any(|x| x.session == ctx.ds),
    }
}

#[test]
fn every_site_writes_its_c1_record_in_its_batch_and_an_unknown_outcome_reconciles_by_it() {
    let node = NodeId::from_bytes([0x52; 16]).unwrap().to_text();
    for site in SITES {
        let card = Card::with_node(0x53);
        let (d, principal, token, ctx, rq) = faulted(site, &card, &node, "c1-site");
        // the reboot case: a new boot ID replays the possibly-durable batch (the poison marker's fix)
        set_boot_id_for_test(&d, BOOT_B);
        let s = ConsoleStore::open(&d).unwrap();
        assert!(!s.refused(), "{site:?}");
        let (hits, want, state, events) = s
            .read(|e| {
                (
                    of_request(e, &rq),
                    want(site, &card, &node, &ctx, e),
                    state_present(site, &ctx, e),
                    e.c1.iter()
                        .flat_map(|r| r.event.clone())
                        .collect::<Vec<u8>>(),
                )
            })
            .unwrap();
        let [hit] = hits.as_slice() else {
            panic!("{site:?}: exactly one record of the request: {hits:?}")
        };
        assert!(state, "{site:?}: the batch's state beside its record");
        assert_eq!(
            (hit.kind, hit.action, hit.denied.as_deref()),
            (want.kind, want.action, want.denied),
            "{site:?}"
        );
        assert_eq!(
            hit.principal.as_deref(),
            want.admin.then_some(principal.as_str()),
            "{site:?}: the actor"
        );
        assert_eq!(
            hit.event.details.as_ref().and_then(|x| x.details.as_ref()),
            Some(&want.details),
            "{site:?}"
        );
        // NO SECRETS: the chain holds no token or password
        assert!(!contains(&events, token.as_bytes()), "{site:?}");
        assert!(!contains(&events, PASSWORD.as_bytes()), "{site:?}");
        drop(s);
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The offset of the last frame of the journal bytes from `from` on, and how many frames there are.
fn last_frame(bytes: &[u8], from: usize) -> (usize, usize) {
    let (mut at, mut last, mut n) = (from, from, 0);
    while at < bytes.len() {
        let Decoded::Ok(_, len) = frame::decode(&bytes[at..]) else {
            panic!("a whole frame at {at}")
        };
        last = at;
        at += len;
        n += 1;
    }
    (last, n)
}

/// DENY, one per family: a failed batch leaves neither the state nor the record (in memory: see [`faulted`]), and a
/// journal cut before the batch's last frame, its C1 record, never opens to the state without its record.
#[test]
fn a_failed_batch_leaves_neither_the_state_nor_its_record() {
    let node = NodeId::from_bytes([0x54; 16]).unwrap().to_text();
    for site in [Site::Approve, Site::Job, Site::Build] {
        let card = Card::with_node(0x55);
        let (d, _, _, ctx, rq) = faulted(site, &card, &node, "c1-deny");
        let bytes = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        // the faulted batch is the journal's tail: find where it starts (its frames are the last BATCH_START on)
        let mut start = 0;
        let mut at = 0;
        while at < bytes.len() {
            let Decoded::Ok(f, len) = frame::decode(&bytes[at..]) else {
                panic!("a whole frame at {at}")
            };
            if f.flags & frame::FLAG_BATCH_START != 0 {
                start = at;
            }
            at += len;
        }
        let (cut, frames) = last_frame(&bytes, start);
        assert!(
            frames >= 2,
            "{site:?}: the state and its C1 record in one batch"
        );
        let d2 = scratch(&format!("c1-deny-cut-{site:?}"));
        std::fs::write(d2.join(JOURNAL_FILE), &bytes[..cut]).unwrap();
        match ConsoleStore::open(&d2) {
            // a torn batch fails the open
            Err(_) => {}
            Ok(s) => s
                .read(|e| {
                    assert!(of_request(e, &rq).is_empty(), "{site:?}");
                    assert!(
                        !state_present(site, &ctx, e),
                        "{site:?}: the state without its record"
                    );
                })
                .unwrap(),
        }
        // the whole batch, after a reboot: the state exactly with its record
        set_boot_id_for_test(&d, BOOT_B);
        let s = ConsoleStore::open(&d).unwrap();
        s.read(|e| {
            assert_eq!(
                state_present(site, &ctx, e),
                of_request(e, &rq).len() == 1,
                "{site:?}"
            );
        })
        .unwrap();
        drop(s);
        for x in [d, d2] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }
}

/// Site 1 (INV-CON-35): a create the pre-authentication budget refuses (a fourth pending key for one node) writes no
/// C1 record, and nothing at all; the three it admitted have one `con.enrollment.requested` record each.
#[test]
fn a_create_the_pre_auth_budget_refuses_writes_no_c1_record() {
    let d = scratch("c1-budget");
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let b = Bed::up(&d).await;
        let requested = || {
            b.held
                .store()
                .read(|e| {
                    c1_view(e)
                        .into_iter()
                        .filter(|v| v.kind == "con.enrollment.requested")
                        .count()
                })
                .unwrap()
        };
        // ALLOW: three keys of one node are admitted, one record each
        for _ in 0..3 {
            create(&b, &Card::with_node(0x61)).await;
        }
        assert_eq!(requested(), 3);
        // DENY: the fourth key is over the per-node budget
        let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
        let chain = b.held.store().read(|e| e.c1.len()).unwrap();
        let (st, body) = b
            .ask(post(
                AUTHS,
                None,
                &Card::with_node(0x61).create_at(IDENTITY, None, 0),
            ))
            .await;
        assert_eq!(
            (st, code(&body).as_str()),
            (429, "CON_ENROLLMENT_BUDGET_EXHAUSTED"),
            "{body}"
        );
        assert_eq!(requested(), 3);
        assert_eq!(b.held.store().read(|e| e.c1.len()).unwrap(), chain);
        assert_eq!(
            std::fs::read(d.join(JOURNAL_FILE)).unwrap(),
            journal,
            "a budget refusal writes nothing"
        );
        b.server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}

/// NO SECRETS: a whole ceremony (create, approve, redeem, then a device PATCH) writes its four records, and the C1
/// chain holds no user code (as shown or without its dash), no `device_code` (its text or its raw bytes), no access
/// token and no password.
#[test]
fn the_ceremony_records_hold_no_user_code_device_code_token_or_password() {
    let d = scratch("c1-secrets");
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let card = Card::with_node(0x62);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let b = Bed::up(&d).await;
        let (st, body) = b
            .ask(post(AUTHS, None, &card.create_at(IDENTITY, None, 0)))
            .await;
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let dz = v["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code = v["device_code"].as_str().unwrap().to_owned();
        let user_code = v["user_code"].as_str().unwrap().to_owned();
        let (st, body) = b
            .ask(post(
                &format!("{AUTHS}/{dz}/approve"),
                Some(&b.token),
                &approval(&card),
            ))
            .await;
        assert_eq!(st, 200, "{body}");
        let (st, body) = b
            .ask(post(
                &format!("{AUTHS}/{dz}/redeem"),
                None,
                &card.redeem(&dz, &device_code, 1),
            ))
            .await;
        assert_eq!(st, 200, "{body}");
        let one = format!("/v1/system/registered-devices/{}", card.node.to_text());
        let (st, body) = b.ask(get(&one, Some(&b.token))).await;
        assert_eq!(st, 200, "{body}");
        let rev = val(&body)["revision"].as_u64().unwrap();
        let (st, body) = b
            .ask(patch(
                &one,
                &b.token,
                &format!("\"r{rev}\""),
                &serde_json::json!({"labels": {"rack": "r2"}}),
            ))
            .await;
        assert_eq!(st, 200, "{body}");
        let (view, events) = b
            .held
            .store()
            .read(|e| {
                (
                    c1_view(e),
                    e.c1.iter()
                        .flat_map(|r| r.event.clone())
                        .collect::<Vec<u8>>(),
                )
            })
            .unwrap();
        for kind in [
            "con.enrollment.requested",
            "con.enrollment.approved",
            "con.enrollment.redeemed",
            "con.device.updated",
        ] {
            assert_eq!(
                view.iter().filter(|x| x.kind == kind).count(),
                1,
                "{kind}: {view:?}"
            );
        }
        let raw_code = unb64(&device_code, true).unwrap();
        let undashed: String = user_code.chars().filter(|c| *c != '-').collect();
        for secret in [
            user_code.as_bytes(),
            undashed.as_bytes(),
            device_code.as_bytes(),
            raw_code.as_slice(),
            b.token.as_bytes(),
            PASSWORD.as_bytes(),
        ] {
            assert!(!contains(&events, secret), "a secret in the C1 chain");
        }
        // and the authorization's own principal is the administrator who approved
        let admin = PrincipalId::parse_text(&b.principal).unwrap().to_text();
        assert!(
            view.iter()
                .filter(|x| x.kind == "con.enrollment.approved")
                .all(|x| x.principal.as_deref() == Some(admin.as_str()))
        );
        b.server.abort();
    });
    let _ = std::fs::remove_dir_all(&d);
}
