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
//!
//! The enrollment refusals that write state (nv-stx3's rulings, 9 November 2026) are three more rows of the table:
//! approve's counted fingerprint mismatch (`con.enrollment.mismatch`), an expiry observed by approve
//! (`con.enrollment.expired`) and a redeem's re-delivery (`con.enrollment.redeemed`, `delivery` 2). Beside them:
//! - the transition to Expired writes one record for each observer (approve, deny, redeem), and a second look at the
//!   Expired authorization writes nothing at all (DENY: the expiry's failed batch is a row of the DENY test);
//! - a mismatch's record holds both fingerprints and no key bytes, and the third mismatch also records the expiry;
//! - pending and slow_down polls write no C1 record (their poll metric is owed: the console has no metrics path), and
//!   the third slow_down records the expiry;
//! - the first redeem records `delivery` 1 and its re-delivery 2; approve refuses delegated names that are not §3.5.3
//!   groups with nothing written, so a new approval records `unrecognized_count` 0 (nv-stx3's ruling "A + P1",
//!   10 November 2026); and none of these records holds a user code, a `device_code`, a token, a password or the card's
//!   key bytes;
//! - approve compares the fingerprint as its 32 bytes, so the right one approves and a wrong one is a mismatch however
//!   its text is cased (`nvfp1:` prefix included), and text that is no fingerprint is a mismatch recording an empty
//!   expected fingerprint.
//!
//! The PDK `D/runs` writes (nv-stx3's ruling, 10 November 2026) are two more rows: a run submit and a run cancel, each
//! a `con.dev_session.operation` record (audit codes 71 and 72, op 8 and 9) in its batch, as a build's are. Beside the
//! table, the console's audit codes are pairwise distinct (a code names one operation; SEAM-17 §3.2).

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
    AuthState, ConsoleStore, DeviceAuthorization, Enrollment, JOURNAL_FILE, Rec, TxnError,
    set_boot_id_for_test,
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
    /// Approve's counted fingerprint mismatch (the first).
    Mismatch,
    /// Approve observing an authorization past its TTL.
    Expiry,
    /// A repeat redeem re-delivering the stored credential.
    Redeliver,
    /// A PDK run submit (`D/runs`; audit code 71, nv-stx3's ruling, 10 November 2026).
    RunSubmit,
    /// A PDK run cancel (audit code 72).
    RunCancel,
}

const SITES: [Site; 19] = [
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
    Site::Mismatch,
    Site::Expiry,
    Site::Redeliver,
    Site::RunSubmit,
    Site::RunCancel,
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
        Site::Create
        | Site::Approve
        | Site::Deny
        | Site::Redeem
        | Site::Mismatch
        | Site::Expiry
        | Site::Redeliver => return,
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
    serde_json::json!({"expected_fingerprint": card.fingerprint(), "expected_request_nonce_sha256": card.nonce_sha256(), "delegated_actions": ["observe", "dev"], "reason": "lab"})
}

/// `card`'s approval with `expected` in place of its fingerprint.
fn mismatched(card: &Card, expected: &str) -> serde_json::Value {
    let mut v = approval(card);
    v["expected_fingerprint"] = serde_json::json!(expected);
    v
}

/// A well-formed v1 fingerprint that is not `card`'s: its key under another node.
fn other_fingerprint(card: &Card) -> NodeFingerprint {
    NodeFingerprint::compute(&[0x5e; 16], card.spki()).unwrap()
}

/// `card`'s fingerprint bytes.
fn fingerprint_bytes(card: &Card) -> Vec<u8> {
    NodeFingerprint::parse_display(&card.fingerprint())
        .unwrap()
        .as_bytes()
        .to_vec()
}

/// Harness: moves authorization `dz` past its TTL (its stored state unchanged), so the next route to look at it observes
/// the expiry.
fn age_out(b: &Bed, dz: &str) {
    let aged: Result<(), TxnError<()>> = b.held.store().transact(|e| {
        let a = e.authorization(dz).unwrap().clone();
        Ok((
            vec![Rec::Authorization(DeviceAuthorization {
                expires_unix_ms: 1,
                ..a
            })],
            (),
        ))
    });
    assert!(aged.is_ok());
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
                "permitted_operations": ["builds", "artifacts", "bundles", "core_bootstraps", "runs"],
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

fn run_body() -> serde_json::Value {
    serde_json::json!({"scenario": "s3/put-get", "seed": "7", "heartbeat": {"source": "driver"}})
}

/// The writes a site's route depends on (each answered as it must be, no fault yet).
async fn prelude(site: Site, b: &Bed, card: &Card, node: &str) -> Ctx {
    let mut ctx = Ctx::default();
    match site {
        Site::Create | Site::Job | Site::DevCreate => {}
        Site::Approve | Site::Deny | Site::Mismatch => {
            (ctx.dz, ctx.device_code) = create(b, card).await;
        }
        Site::Expiry => {
            (ctx.dz, ctx.device_code) = create(b, card).await;
            age_out(b, &ctx.dz);
        }
        Site::Redeem | Site::Redeliver => {
            (ctx.dz, ctx.device_code) = create(b, card).await;
            let (st, body) = b
                .ask(post(
                    &format!("{AUTHS}/{}/approve", ctx.dz),
                    Some(&b.token),
                    &approval(card),
                ))
                .await;
            assert_eq!(st, 200, "{body}");
            if site == Site::Redeliver {
                let (st, body) = b
                    .ask(post(
                        &format!("{AUTHS}/{}/redeem", ctx.dz),
                        None,
                        &card.redeem(&ctx.dz, &ctx.device_code, 1),
                    ))
                    .await;
                assert_eq!(st, 200, "{body}");
            }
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
                Site::RunCancel => Some(("runs", run_body())),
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
        Site::Approve | Site::Expiry => {
            post(&format!("{AUTHS}/{}/approve", ctx.dz), t, &approval(card))
        }
        Site::Mismatch => post(
            &format!("{AUTHS}/{}/approve", ctx.dz),
            t,
            &mismatched(card, &other_fingerprint(card).display()),
        ),
        Site::Redeliver => post(
            &format!("{AUTHS}/{}/redeem", ctx.dz),
            None,
            &card.redeem(&ctx.dz, &ctx.device_code, 2),
        ),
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
        Site::RunSubmit => in_session("runs", &run_body()),
        Site::RunCancel => in_session("runs/1/cancel", &serde_json::json!({})),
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
                56,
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
            57,
            true,
            Details::ConEnrollmentApproved(p::ConEnrollmentApproved {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
                // observe 1, dev 7: the codes, ascending
                action_groups: vec![1, 7],
                unrecognized_count: 0,
            }),
        ),
        Site::Deny => w(
            "con.enrollment.denied",
            58,
            true,
            Details::ConEnrollmentDenied(p::ConEnrollmentDenied {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
            }),
        ),
        Site::Redeem => w(
            "con.enrollment.redeemed",
            59,
            false,
            Details::ConEnrollmentRedeemed(p::ConEnrollmentRedeemed {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
                binding_id: Vec::new(),
                delivery: 1,
            }),
        ),
        Site::Mismatch => Want {
            denied: Some("CON_FINGERPRINT_MISMATCH"),
            ..w(
                "con.enrollment.mismatch",
                57,
                true,
                Details::ConEnrollmentMismatch(p::ConEnrollmentMismatch {
                    authorization_id: dz(&ctx.dz),
                    node_id: card_b,
                    expected_fingerprint: other_fingerprint(card).as_bytes().to_vec(),
                    presented_fingerprint: fingerprint_bytes(card),
                }),
            )
        },
        Site::Expiry => Want {
            denied: Some("CON_AUTHORIZATION_EXPIRED"),
            ..w(
                "con.enrollment.expired",
                57,
                true,
                Details::ConEnrollmentExpired(p::ConEnrollmentExpired {
                    authorization_id: dz(&ctx.dz),
                    node_id: card_b,
                    observed_by: 1,
                }),
            )
        },
        Site::Redeliver => w(
            "con.enrollment.redeemed",
            59,
            false,
            Details::ConEnrollmentRedeemed(p::ConEnrollmentRedeemed {
                authorization_id: dz(&ctx.dz),
                node_id: card_b,
                binding_id: Vec::new(),
                delivery: 2,
            }),
        ),
        Site::Patch => w(
            "con.device.updated",
            60,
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
                    61,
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
                62,
                true,
                Details::ConDevSessionCreated(p::ConDevSessionCreated {
                    session_id: DevSessionId::parse_text(&x.id).unwrap().as_bytes().to_vec(),
                    node_ids: node_b,
                }),
            )
        }
        Site::Stop => w(
            "con.dev_session.operation",
            63,
            true,
            dev_op(&ctx.ds, 1, None, None),
        ),
        Site::OsAction => w(
            "con.dev_session.operation",
            64,
            true,
            dev_op(&ctx.ds, 2, Some(1), None),
        ),
        Site::Build => w(
            "con.dev_session.operation",
            65,
            true,
            dev_op(&ctx.ds, 3, Some(1), None),
        ),
        Site::Cancel => w(
            "con.dev_session.operation",
            66,
            true,
            dev_op(&ctx.ds, 4, Some(1), None),
        ),
        Site::Artifact => w(
            "con.dev_session.operation",
            67,
            true,
            dev_op(&ctx.ds, 5, None, Some(&d)),
        ),
        Site::Bundle => w(
            "con.dev_session.operation",
            68,
            true,
            dev_op(&ctx.ds, 6, Some(1), None),
        ),
        Site::CoreBootstrap => w(
            "con.dev_session.operation",
            69,
            true,
            dev_op(&ctx.ds, 7, Some(1), Some(&d)),
        ),
        Site::RunSubmit => w(
            "con.dev_session.operation",
            71,
            true,
            dev_op(&ctx.ds, 8, Some(1), None),
        ),
        Site::RunCancel => w(
            "con.dev_session.operation",
            72,
            true,
            dev_op(&ctx.ds, 9, Some(1), None),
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
        Site::RunSubmit => e.runs.iter().any(|x| x.session == ctx.ds),
        Site::RunCancel => e
            .runs
            .iter()
            .any(|x| x.session == ctx.ds && x.state == crate::store::RunState::Cancelled),
        Site::Mismatch => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.failed_approvals == 1),
        Site::Expiry => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.state == AuthState::Expired),
        Site::Redeliver => e
            .authorization(&ctx.dz)
            .is_some_and(|a| a.last_poll_seq == 2),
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
        // the job's actor carries the administrator's console session, as approve's and deny's do
        if matches!(site, Site::Job | Site::Approve | Site::Deny) {
            assert!(hit.session.is_some(), "{site:?}: the actor's session");
        }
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
    // ... and the expiry's write (nv-stx3's rulings, 9 November 2026): neither the Expired state nor its record
    for site in [Site::Approve, Site::Job, Site::Build, Site::Expiry] {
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

/// Site 1 (INV-CON-35): a create the pre-authentication budget refuses (a fourth pending key for one node from one
/// source) writes no `con.enrollment.requested` record; the three it admitted have one each. S5.16 (nv-stx3's lock-out
/// ruling, 23 November 2026): the window's first such refusal writes exactly one `con.enrollment.key_conflict` record
/// (with its window counter), and a second refusal in the window writes nothing at all.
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
        // the budget windows on a fixed test clock, so the key_conflict window never turns over mid-test
        b.held
            .budget_clock_ms
            .store(1_797_123_600_000, std::sync::atomic::Ordering::Relaxed);
        // ALLOW: three keys of one node are admitted, one record each
        for _ in 0..3 {
            create(&b, &Card::with_node(0x61)).await;
        }
        assert_eq!(requested(), 3);
        // DENY: the fourth key from the same source is over the per (node, source) budget: no requested record, the
        // window's one key_conflict record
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
        assert_eq!(records_of(&b, "con.enrollment.key_conflict").len(), 1);
        assert_eq!(b.held.store().read(|e| e.c1.len()).unwrap(), chain + 1);
        // DENY: a fifth key in the same window writes nothing at all
        let journal = std::fs::read(d.join(JOURNAL_FILE)).unwrap();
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
        assert_eq!(b.held.store().read(|e| e.c1.len()).unwrap(), chain + 1);
        assert_eq!(
            std::fs::read(d.join(JOURNAL_FILE)).unwrap(),
            journal,
            "a budget refusal past the window's key_conflict record writes nothing"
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

// ---- the enrollment refusals that write state (nv-stx3's rulings, 9 November 2026) ----

/// A fresh console signed in as its first administrator, on its own runtime: `f` runs against it and its journal file.
fn on_bed<F: std::future::Future<Output = ()>>(
    tag: &str,
    f: impl FnOnce(Bed, std::path::PathBuf) -> F,
) {
    let d = scratch(tag);
    set_boot_id_for_test(&d, BOOT_A);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async { f(Bed::up(&d).await, d.join(JOURNAL_FILE)).await });
    let _ = std::fs::remove_dir_all(&d);
}

/// The C1 records of kind `kind` in `b`'s store.
fn records_of(b: &Bed, kind: &str) -> Vec<C1View> {
    b.held
        .store()
        .read(|e| c1_view(e).into_iter().filter(|v| v.kind == kind).collect())
        .unwrap()
}

/// The whole C1 chain's event bytes, and its length.
fn chain(b: &Bed) -> (Vec<u8>, usize) {
    b.held
        .store()
        .read(|e| {
            (
                e.c1.iter().flat_map(|r| r.event.clone()).collect(),
                e.c1.len(),
            )
        })
        .unwrap()
}

/// The details of `v`.
fn details(v: &C1View) -> Option<&Details> {
    v.event.details.as_ref().and_then(|x| x.details.as_ref())
}

/// The route that observes an expiry.
#[derive(Clone, Copy, Debug)]
enum Observer {
    Approve,
    Deny,
    Redeem,
}

/// The transition to Expired writes exactly one `con.enrollment.expired` record, by whichever route observes it
/// (table-driven: approve 1 / audit code 57 / the administrator, deny 2 / 58 / the administrator, redeem 3 / 59 /
/// anonymous), with the Expired state in its batch. DENY: a second look at the authorization, already Expired, answers
/// the same 410 and writes nothing at all: no state, no record, not one journal byte.
#[test]
fn the_transition_to_expired_writes_one_record_per_observer_and_a_second_look_writes_nothing() {
    on_bed("c1-expiry", |b, journal_file| async move {
        for (i, (observer, observed_by, action, admin)) in [
            (Observer::Approve, 1, 57, true),
            (Observer::Deny, 2, 58, true),
            (Observer::Redeem, 3, 59, false),
        ]
        .into_iter()
        .enumerate()
        {
            let card = Card::with_node(0x70 + u8::try_from(i).unwrap());
            let (dz, device_code) = create(&b, &card).await;
            age_out(&b, &dz);
            let look = |seq: u64| match observer {
                Observer::Approve => post(
                    &format!("{AUTHS}/{dz}/approve"),
                    Some(&b.token),
                    &approval(&card),
                ),
                Observer::Deny => post(
                    &format!("{AUTHS}/{dz}/deny"),
                    Some(&b.token),
                    &serde_json::json!({"reason": "late"}),
                ),
                Observer::Redeem => post(
                    &format!("{AUTHS}/{dz}/redeem"),
                    None,
                    &card.redeem(&dz, &device_code, seq),
                ),
            };
            let before = records_of(&b, "con.enrollment.expired").len();
            let (st, body) = b.ask(look(1)).await;
            assert_eq!(
                (st, code(&body).as_str()),
                (410, "CON_AUTHORIZATION_EXPIRED"),
                "{observer:?}: {body}"
            );
            let all = records_of(&b, "con.enrollment.expired");
            assert_eq!(all.len(), before + 1, "{observer:?}: one record");
            let r = all.last().unwrap();
            assert_eq!(
                (r.action, r.denied.as_deref()),
                (action, Some("CON_AUTHORIZATION_EXPIRED")),
                "{observer:?}"
            );
            assert_eq!(
                r.principal.as_deref(),
                admin.then_some(b.principal.as_str()),
                "{observer:?}: the actor"
            );
            assert_eq!(
                details(r),
                Some(&Details::ConEnrollmentExpired(p::ConEnrollmentExpired {
                    authorization_id: DeviceAuthorizationId::parse_text(&dz)
                        .unwrap()
                        .as_bytes()
                        .to_vec(),
                    node_id: card.node.as_bytes().to_vec(),
                    observed_by,
                })),
                "{observer:?}"
            );
            assert_eq!(
                b.held
                    .store()
                    .read(|e| e.authorization(&dz).map(|a| a.state))
                    .unwrap(),
                Some(AuthState::Expired),
                "{observer:?}: the state beside its record"
            );
            // DENY: the second look writes nothing
            let journal = std::fs::read(&journal_file).unwrap();
            let (_, len) = chain(&b);
            let (st, body) = b.ask(look(2)).await;
            assert_eq!(
                (st, code(&body).as_str()),
                (410, "CON_AUTHORIZATION_EXPIRED"),
                "{observer:?}: {body}"
            );
            assert_eq!(chain(&b).1, len, "{observer:?}: no second record");
            assert_eq!(
                std::fs::read(&journal_file).unwrap(),
                journal,
                "{observer:?}: a second look writes nothing"
            );
        }
        b.server.abort();
    });
}

/// Approve's counted mismatch writes `con.enrollment.mismatch`: denied `CON_FINGERPRINT_MISMATCH` by the administrator,
/// holding the administrator's expected fingerprint (empty when the text is not one) and the card's presented one, and
/// never the card's key bytes. The third mismatch expires the authorization and also writes its expiry record
/// (observed by approve); a fourth look writes nothing.
#[test]
fn a_fingerprint_mismatch_records_both_fingerprints_and_the_third_also_records_the_expiry() {
    on_bed("c1-mismatch", |b, _| async move {
        let card = Card::with_node(0x74);
        let (dz, _) = create(&b, &card).await;
        let approve = format!("{AUTHS}/{dz}/approve");
        let other = other_fingerprint(&card);
        let ids = (
            DeviceAuthorizationId::parse_text(&dz)
                .unwrap()
                .as_bytes()
                .to_vec(),
            card.node.as_bytes().to_vec(),
        );
        let want = |expected: Vec<u8>| {
            Details::ConEnrollmentMismatch(p::ConEnrollmentMismatch {
                authorization_id: ids.0.clone(),
                node_id: ids.1.clone(),
                expected_fingerprint: expected,
                presented_fingerprint: fingerprint_bytes(&card),
            })
        };
        for (n, expected) in [(1, other.display()), (2, "nvfp1:not-this-card".to_owned())] {
            let (_, body) = b
                .ask(post(
                    &approve,
                    Some(&b.token),
                    &mismatched(&card, &expected),
                ))
                .await;
            assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
            let all = records_of(&b, "con.enrollment.mismatch");
            assert_eq!(all.len(), n);
            let r = all.last().unwrap();
            assert_eq!(
                (r.action, r.denied.as_deref(), r.principal.as_deref()),
                (
                    57,
                    Some("CON_FINGERPRINT_MISMATCH"),
                    Some(b.principal.as_str())
                )
            );
            let bytes = if n == 1 {
                other.as_bytes().to_vec()
            } else {
                Vec::new()
            };
            assert_eq!(details(r), Some(&want(bytes)));
        }
        assert!(records_of(&b, "con.enrollment.expired").is_empty());
        // the third mismatch: its record and the expiry's, with the Expired state
        let (_, body) = b
            .ask(post(
                &approve,
                Some(&b.token),
                &mismatched(&card, &other.display()),
            ))
            .await;
        assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
        assert_eq!(records_of(&b, "con.enrollment.mismatch").len(), 3);
        let expired = records_of(&b, "con.enrollment.expired");
        let [x] = expired.as_slice() else {
            panic!("one expiry record: {expired:?}")
        };
        assert_eq!(
            details(x),
            Some(&Details::ConEnrollmentExpired(p::ConEnrollmentExpired {
                authorization_id: ids.0.clone(),
                node_id: ids.1.clone(),
                observed_by: 1,
            }))
        );
        assert_eq!(
            b.held
                .store()
                .read(|e| e.authorization(&dz).map(|a| a.state))
                .unwrap(),
            Some(AuthState::Expired)
        );
        // a fourth look: expired, nothing written
        let (_, len) = chain(&b);
        let (st, body) = b
            .ask(post(&approve, Some(&b.token), &approval(&card)))
            .await;
        assert_eq!(
            (st, code(&body).as_str()),
            (410, "CON_AUTHORIZATION_EXPIRED"),
            "{body}"
        );
        assert_eq!(chain(&b).1, len);
        // NO KEY BYTES: neither the card's SubjectPublicKeyInfo nor its EC point is in the chain
        let (events, _) = chain(&b);
        let spki = card.spki();
        assert!(!contains(&events, spki));
        assert!(!contains(&events, &spki[spki.len() - 65..]));
        b.server.abort();
    });
}

/// The approve's request nonce digest (SEAM-23 §3.4.3, EX-D0-05; nv-stx3's ruling, 21 November 2026), on the console's
/// own routes and store.
///
/// - DENY (malformed): an approval without `expected_request_nonce_sha256`, or with one that is not 64 lowercase hex
///   characters (uppercase, 63 or 65 characters, a sign, a non-hex letter), is 400 `ERR_MALFORMED_MESSAGE` and writes
///   nothing: the authorization stays Pending with no counted mismatch, no record, not one journal byte.
/// - DENY (wrong digest): the right fingerprint with a well-formed digest that is not the SHA-256 of the card's nonce
///   (here the SHA-256 of another nonce, and the nonce's own hex) is a counted `CON_FINGERPRINT_MISMATCH` with its
///   `con.enrollment.mismatch` record (both fingerprints the card's), the redeem stays pending, and the third expires
///   the authorization; the right approval after that is `CON_AUTHORIZATION_EXPIRED`.
/// - ALLOW: another card, approved with its fingerprint and its nonce digest, is approved and redeems.
#[test]
fn apn_a_wrong_nonce_digest_is_a_counted_mismatch_and_a_malformed_one_writes_nothing() {
    on_bed("c1-apn", |b, journal_file| async move {
        let card = Card::with_node(0x77);
        let (dz, device_code) = create(&b, &card).await;
        let approve = format!("{AUTHS}/{dz}/approve");
        let redeem = format!("{AUTHS}/{dz}/redeem");
        let state = || {
            b.held
                .store()
                .read(|e| e.authorization(&dz).map(|a| (a.state, a.failed_approvals)))
                .unwrap()
        };
        let good = card.nonce_sha256();
        assert_eq!(good.len(), 64);
        let mut absent = approval(&card);
        absent
            .as_object_mut()
            .unwrap()
            .remove("expected_request_nonce_sha256");
        let mut malformed = vec![absent];
        for text in [
            good.to_uppercase(),
            good[..63].to_owned(),
            format!("{good}0"),
            format!("+{}", &good[1..]),
            format!("g{}", &good[1..]),
            String::new(),
        ] {
            let mut v = approval(&card);
            v["expected_request_nonce_sha256"] = serde_json::json!(text);
            malformed.push(v);
        }
        let mut wrong_type = approval(&card);
        wrong_type["expected_request_nonce_sha256"] = serde_json::json!(null);
        malformed.push(wrong_type);
        for body in &malformed {
            let journal = std::fs::read(&journal_file).unwrap();
            let (_, len) = chain(&b);
            let (st, answer) = b.ask(post(&approve, Some(&b.token), body)).await;
            assert_eq!(
                (st, code(&answer).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{body}: {answer}"
            );
            assert_eq!(
                state(),
                Some((AuthState::Pending, 0)),
                "{body}: nothing counted"
            );
            assert_eq!(chain(&b).1, len, "{body}: no record");
            assert_eq!(
                std::fs::read(&journal_file).unwrap(),
                journal,
                "{body}: not one journal byte"
            );
        }

        // DENY: well-formed, not this card's nonce digest: counted like a fingerprint mismatch, nothing approved
        let card_fp = fingerprint_bytes(&card);
        let other_digest = crate::api::enroll::hex(
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[8u8; 32]).as_ref(),
        );
        // the nonce's own hex (the card's nonce is 32 bytes of 7) is not its digest either
        let nonce_itself = "07".repeat(32);
        for (n, wrong) in [(1u32, other_digest.clone()), (2, nonce_itself)] {
            let mut v = approval(&card);
            v["expected_request_nonce_sha256"] = serde_json::json!(wrong);
            let (st, body) = b.ask(post(&approve, Some(&b.token), &v)).await;
            assert_eq!(
                (st, code(&body).as_str()),
                (403, "CON_FINGERPRINT_MISMATCH"),
                "{body}"
            );
            assert_eq!(state(), Some((AuthState::Pending, n)));
            let all = records_of(&b, "con.enrollment.mismatch");
            assert_eq!(all.len(), n as usize);
            assert!(matches!(
                details(all.last().unwrap()),
                Some(Details::ConEnrollmentMismatch(m))
                    if m.expected_fingerprint == card_fp && m.presented_fingerprint == card_fp
            ));
            assert!(records_of(&b, "con.enrollment.approved").is_empty());
        }
        // the card's redeem stays pending
        let (st, body) = b
            .ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1)))
            .await;
        assert_eq!(
            (st, code(&body).as_str()),
            (400, "CON_AUTHORIZATION_PENDING"),
            "{body}"
        );
        // the third mismatch expires it, and the right approval then finds it expired
        let mut v = approval(&card);
        v["expected_request_nonce_sha256"] = serde_json::json!(other_digest);
        let (_, body) = b.ask(post(&approve, Some(&b.token), &v)).await;
        assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
        assert_eq!(state(), Some((AuthState::Expired, 3)));
        assert_eq!(records_of(&b, "con.enrollment.expired").len(), 1);
        let (st, body) = b
            .ask(post(&approve, Some(&b.token), &approval(&card)))
            .await;
        assert_eq!(
            (st, code(&body).as_str()),
            (410, "CON_AUTHORIZATION_EXPIRED"),
            "{body}"
        );

        // ALLOW: another card's approval with its own nonce digest approves, and its redeem succeeds
        let second = Card::with_node(0x78);
        let (dz2, code2) = create(&b, &second).await;
        let (st, body) = b
            .ask(post(
                &format!("{AUTHS}/{dz2}/approve"),
                Some(&b.token),
                &approval(&second),
            ))
            .await;
        assert_eq!(
            (st, val(&body)["state"].clone()),
            (200, serde_json::json!("approved")),
            "{body}"
        );
        let (st, body) = b
            .ask(post(
                &format!("{AUTHS}/{dz2}/redeem"),
                None,
                &second.redeem(&dz2, &code2, 1),
            ))
            .await;
        assert_eq!(st, 200, "{body}");
        b.server.abort();
    });
}

/// Pending and slow_down polls are poll bookkeeping: no C1 record (nv-stx3's ruling, 9 November 2026; their poll
/// metric, a console enrollment-poll counter by outcome, is owed: the console has no metrics path). The third
/// slow_down is the transition to Expired and writes its one record, observed by redeem, anonymous.
#[test]
fn pending_and_slow_down_polls_write_no_c1_record_and_the_third_slow_down_records_the_expiry() {
    on_bed("c1-polls", |b, _| async move {
        let card = Card::with_node(0x75);
        let (dz, device_code) = create(&b, &card).await;
        let redeem = format!("{AUTHS}/{dz}/redeem");
        let (_, len) = chain(&b);
        for (seq, want) in [
            (1, (400, "CON_AUTHORIZATION_PENDING")),
            (2, (400, "CON_AUTHORIZATION_SLOW_DOWN")),
            (3, (400, "CON_AUTHORIZATION_SLOW_DOWN")),
        ] {
            let (st, body) = b
                .ask(post(&redeem, None, &card.redeem(&dz, &device_code, seq)))
                .await;
            assert_eq!((st, code(&body).as_str()), want, "poll {seq}: {body}");
            assert_eq!(chain(&b).1, len, "poll {seq}: no C1 record");
        }
        // the poll bookkeeping was written (the slow_downs count, the poll_seq)
        assert_eq!(
            b.held
                .store()
                .read(|e| e
                    .authorization(&dz)
                    .map(|a| (a.slow_downs, a.last_poll_seq)))
                .unwrap(),
            Some((2, 3))
        );
        let (st, body) = b
            .ask(post(&redeem, None, &card.redeem(&dz, &device_code, 4)))
            .await;
        assert_eq!(
            (st, code(&body).as_str()),
            (410, "CON_AUTHORIZATION_EXPIRED"),
            "{body}"
        );
        assert_eq!(chain(&b).1, len + 1);
        let expired = records_of(&b, "con.enrollment.expired");
        let [x] = expired.as_slice() else {
            panic!("one expiry record: {expired:?}")
        };
        assert_eq!((x.action, x.principal.as_deref()), (59, None));
        assert!(matches!(
            details(x),
            Some(Details::ConEnrollmentExpired(e)) if e.observed_by == 3
        ));
        b.server.abort();
    });
}

/// The first redeem records `delivery` 1 and its re-delivery (byte-identical body) `delivery` 2. DENY: approve refuses
/// delegated names that are not §3.5.3 groups with 400 `ERR_MALFORMED_MESSAGE`, as the device PATCH does (nv-stx3's
/// ruling "A + P1", 10 November 2026), writing nothing: the authorization stays Pending, no record, not one journal
/// byte. ALLOW: the plain group names then approve, recording their codes and `unrecognized_count` 0. NO SECRETS: with
/// a mismatch and an expiry as well, the chain holds no user code (shown or undashed), no `device_code` (text or raw),
/// no access token, no password and no card key bytes.
#[test]
fn redeem_records_its_delivery_unknown_names_are_refused_unwritten_and_no_record_holds_a_secret() {
    on_bed("c1-delivery", |b, journal_file| async move {
        let card = Card::with_node(0x76);
        let mut create_body = card.create_at(IDENTITY, None, 0);
        create_body["requested_actions"] = serde_json::json!(["dev", "observe", "frobnicate"]);
        let (st, body) = b.ask(post(AUTHS, None, &create_body)).await;
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        let dz = v["device_authorization_id"].as_str().unwrap().to_owned();
        let device_code = v["device_code"].as_str().unwrap().to_owned();
        let user_code = v["user_code"].as_str().unwrap().to_owned();
        let approve = format!("{AUTHS}/{dz}/approve");
        // a counted mismatch first
        let (_, body) = b
            .ask(post(
                &approve,
                Some(&b.token),
                &mismatched(&card, &other_fingerprint(&card).display()),
            ))
            .await;
        assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{body}");
        // DENY: a name that is not a group (the card requested it) is refused before any write
        let pending = || {
            b.held
                .store()
                .read(|e| {
                    e.authorization(&dz)
                        .map(|a| (a.state, a.failed_approvals, a.delegated_actions.clone()))
                })
                .unwrap()
        };
        let before = pending();
        assert!(
            matches!(before, Some((AuthState::Pending, 1, _))),
            "{before:?}"
        );
        for names in [
            serde_json::json!(["observe", "frobnicate", "frobnicate"]),
            serde_json::json!(["frobnicate"]),
        ] {
            let journal = std::fs::read(&journal_file).unwrap();
            let (_, len) = chain(&b);
            let mut with_unknown = approval(&card);
            with_unknown["delegated_actions"] = names.clone();
            let (st, body) = b.ask(post(&approve, Some(&b.token), &with_unknown)).await;
            assert_eq!(
                (st, code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{names}: {body}"
            );
            assert_eq!(pending(), before, "{names}: no state");
            assert_eq!(chain(&b).1, len, "{names}: no record");
            assert_eq!(
                std::fs::read(&journal_file).unwrap(),
                journal,
                "{names}: not one journal byte"
            );
        }
        assert!(records_of(&b, "con.enrollment.approved").is_empty());
        // ALLOW: the plain group names approve, recorded as their codes with nothing unrecognized
        let mut plain = approval(&card);
        plain["delegated_actions"] = serde_json::json!(["observe"]);
        let (st, body) = b.ask(post(&approve, Some(&b.token), &plain)).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            val(&body)["delegated_actions"],
            serde_json::json!(["observe"])
        );
        let approved = records_of(&b, "con.enrollment.approved");
        let [a] = approved.as_slice() else {
            panic!("one approved record: {approved:?}")
        };
        assert!(matches!(
            details(a),
            Some(Details::ConEnrollmentApproved(x))
                if x.action_groups == [1] && x.unrecognized_count == 0
        ));
        // the first redeem, then its re-delivery
        let redeem = format!("{AUTHS}/{dz}/redeem");
        let (st, first) = b
            .ask(post(&redeem, None, &card.redeem(&dz, &device_code, 1)))
            .await;
        assert_eq!(st, 200, "{first}");
        let (st, again) = b
            .ask(post(&redeem, None, &card.redeem(&dz, &device_code, 2)))
            .await;
        assert_eq!((st, again.as_str()), (200, first.as_str()));
        let deliveries: Vec<u32> = records_of(&b, "con.enrollment.redeemed")
            .iter()
            .map(|r| match details(r) {
                Some(Details::ConEnrollmentRedeemed(x)) => x.delivery,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(deliveries, [1, 2]);
        // an expiry too (another card, observed by redeem)
        let late = Card::with_node(0x77);
        let (dz2, code2) = create(&b, &late).await;
        age_out(&b, &dz2);
        let (st, body) = b
            .ask(post(
                &format!("{AUTHS}/{dz2}/redeem"),
                None,
                &late.redeem(&dz2, &code2, 1),
            ))
            .await;
        assert_eq!(st, 410, "{body}");
        for kind in ["con.enrollment.mismatch", "con.enrollment.expired"] {
            assert_eq!(records_of(&b, kind).len(), 1, "{kind}");
        }
        let (events, _) = chain(&b);
        let raw_code = unb64(&device_code, true).unwrap();
        let raw_code2 = unb64(&code2, true).unwrap();
        let undashed: String = user_code.chars().filter(|c| *c != '-').collect();
        for (spki, what) in [(card.spki(), "card"), (late.spki(), "late")] {
            assert!(!contains(&events, spki), "{what}: SPKI");
            assert!(
                !contains(&events, &spki[spki.len() - 65..]),
                "{what}: point"
            );
        }
        for secret in [
            user_code.as_bytes(),
            undashed.as_bytes(),
            device_code.as_bytes(),
            raw_code.as_slice(),
            code2.as_bytes(),
            raw_code2.as_slice(),
            b.token.as_bytes(),
            PASSWORD.as_bytes(),
        ] {
            assert!(!contains(&events, secret), "a secret in the C1 chain");
        }
        b.server.abort();
    });
}

/// Display form `fp` spelt fully upper-case (`NVFP1:…`), fully lower-case and in mixed case, the prefix included.
fn spellings(fp: &str) -> [(&'static str, String); 3] {
    let mixed: String = fp
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    assert!(mixed != fp.to_ascii_uppercase() && mixed != fp.to_ascii_lowercase());
    [
        ("upper", fp.to_ascii_uppercase()),
        ("lower", fp.to_ascii_lowercase()),
        ("mixed", mixed),
    ]
}

/// nv-stx3's ruling "A + P1" (10 November 2026): approve compares the fingerprints as their 32 bytes. ALLOW: the right
/// fingerprint approves written upper-case (`NVFP1:…`), lower-case and mixed case, with the plain group names. DENY: a
/// wrong one is a mismatch in each spelling, recording its decoded bytes, and text that is no fingerprint (in any case)
/// is a mismatch recording an empty expected fingerprint; none of them approves.
#[test]
fn approve_matches_the_fingerprint_in_any_case_and_refuses_a_wrong_one_in_any_case() {
    on_bed("c1-fp-case", |b, _| async move {
        let state = |dz: &str| {
            b.held
                .store()
                .read(|e| e.authorization(dz).map(|a| a.state))
                .unwrap()
        };
        // ALLOW: one card per spelling
        for i in 0..3 {
            let card = Card::with_node(0x80 + u8::try_from(i).unwrap());
            let (dz, _) = create(&b, &card).await;
            let (case, text) = spellings(&card.fingerprint())[i].clone();
            let (st, body) = b
                .ask(post(
                    &format!("{AUTHS}/{dz}/approve"),
                    Some(&b.token),
                    &mismatched(&card, &text),
                ))
                .await;
            assert_eq!(st, 200, "{case} {text}: {body}");
            assert_eq!(
                val(&body)["delegated_actions"],
                serde_json::json!(["observe", "dev"]),
                "{case}"
            );
            assert_eq!(state(&dz), Some(AuthState::Approved), "{case}");
        }
        assert_eq!(records_of(&b, "con.enrollment.approved").len(), 3);
        assert!(records_of(&b, "con.enrollment.mismatch").is_empty());
        // DENY: a wrong fingerprint (the card's key under another node), and text that is no fingerprint, in each
        // spelling; one card per case
        for n in 0..6 {
            let probe = Card::with_node(0x90 + u8::try_from(n).unwrap());
            let wrong = other_fingerprint(&probe);
            let (text, expected) = if n < 3 {
                (
                    spellings(&wrong.display())[n].1.clone(),
                    wrong.as_bytes().to_vec(),
                )
            } else {
                (
                    spellings("nvfp1:not-this-card")[n - 3].1.clone(),
                    Vec::new(),
                )
            };
            let (dz, _) = create(&b, &probe).await;
            let (_, body) = b
                .ask(post(
                    &format!("{AUTHS}/{dz}/approve"),
                    Some(&b.token),
                    &mismatched(&probe, &text),
                ))
                .await;
            assert_eq!(code(&body), "CON_FINGERPRINT_MISMATCH", "{text}: {body}");
            assert_eq!(state(&dz), Some(AuthState::Pending), "{text}");
            let all = records_of(&b, "con.enrollment.mismatch");
            assert_eq!(all.len(), n + 1, "{text}");
            assert!(
                matches!(
                    details(all.last().unwrap()),
                    Some(Details::ConEnrollmentMismatch(x))
                        if x.expected_fingerprint == expected
                            && x.presented_fingerprint == fingerprint_bytes(&probe)
                ),
                "{text}"
            );
        }
        assert_eq!(records_of(&b, "con.enrollment.approved").len(), 3);
        b.server.abort();
    });
}

/// SEAM-17 §3.2: an audit code names one operation, so the console's codes (every `action` its C1 records carry) are
/// pairwise distinct and never 0, 1 (`unrouted`) or 7 (retired). Some are the card registry's codes on purpose, the
/// same operation served by both (8 `auth.sessions.create`, 9 `auth.sessions.delete_current`, 14
/// `system.console_bindings.delete`), so this does not test disjointness from the registry.
#[test]
fn the_consoles_audit_codes_are_distinct() {
    use crate::api::audit::*;
    use crate::api::{cache_evict, groups, sources, trust};
    // the constants are u16 or u32
    fn wide(c: impl Into<u32>) -> u32 {
        c.into()
    }
    macro_rules! named {
        ($($c:expr),* $(,)?) => { [$((wide($c), stringify!($c))),*] };
    }
    let codes = named![
        ACTION_SESSION_CREATE,
        ACTION_SESSION_DELETE_CURRENT,
        ACTION_SESSION_EXPIRE,
        ACTION_LOGIN_CREDENTIALS_CHANGE,
        ACTION_DESIRED_STATE_UPDATE,
        ACTION_DEV_SESSIONS_START,
        ACTION_DEV_SESSIONS_INVALIDATE,
        ACTION_ADMINISTRATORS_ROLE_CHANGE,
        ACTION_BINDINGS_REVOKE,
        ACTION_BINDINGS_DELETE,
        ACTION_GRANTS_CREATE,
        ACTION_GRANTS_REVOKE,
        ACTION_GRANTS_REDEEM,
        ACTION_DEVICE_AUTHORIZATIONS_CREATE,
        ACTION_DEVICE_AUTHORIZATIONS_APPROVE,
        ACTION_DEVICE_AUTHORIZATIONS_DENY,
        ACTION_DEVICE_AUTHORIZATIONS_REDEEM,
        ACTION_REGISTERED_DEVICES_UPDATE,
        ACTION_DEPLOYMENT_JOBS_CREATE,
        ACTION_DEV_SESSIONS_CREATE,
        ACTION_DEV_SESSIONS_STOP,
        ACTION_DEV_OS_ACTIONS_CREATE,
        ACTION_DEV_BUILDS_CREATE,
        ACTION_DEV_BUILDS_CANCEL,
        ACTION_DEV_ARTIFACTS_CREATE,
        ACTION_DEV_BUNDLES_CREATE,
        ACTION_DEV_CORE_BOOTSTRAPS_CREATE,
        ACTION_STORE_RECOVER,
        ACTION_DEV_RUNS_CREATE,
        ACTION_DEV_RUNS_CANCEL,
        ACTION_DEV_SESSIONS_RESET,
        ACTION_DEV_SESSIONS_RESEED,
        trust::AUDIT_TRUST_CHANGED_ACTION,
        groups::AUDIT_DEVICE_GROUP_CHANGED_ACTION,
        sources::AUDIT_SOURCE_CHANGED_ACTION,
        cache_evict::AUDIT_PACKAGE_EVICTED_ACTION,
    ];
    let mut seen = std::collections::BTreeMap::new();
    for (code, name) in codes {
        assert!(!matches!(code, 0 | 1 | 7), "{name}: reserved code {code}");
        if let Some(other) = seen.insert(code, name) {
            panic!("audit code {code} is both {other} and {name}");
        }
    }
    assert_eq!(seen.len(), 36);
    assert_eq!(
        (seen[&71], seen[&72]),
        ("ACTION_DEV_RUNS_CREATE", "ACTION_DEV_RUNS_CANCEL")
    );
}

/// SEAM-17 §3.2: a code names one operation, so a code the console shares with the card's route registry names the
/// same operation in both. This is the check the old clash fails: the plugin-installation row held 25 while the
/// console's 25 is `console.administrators.role_change` (the row moved to 73, owner ruling, 10 November 2026).
/// SEAM-17 ruling (nv-stx3): a card code may name several routes of one operation family (8 covers
/// `auth.sessions.create` and `auth.challenges.complete`), so the console's name must be one of the card's names.
#[test]
fn a_code_shared_with_the_card_registry_names_the_same_operation() {
    let table = crate::api::audit::action_operations();
    let mut card: std::collections::BTreeMap<u32, std::collections::BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for r in nv_stx_mgmt_api::ROUTES.iter() {
        if let Some(code) = r.audit_code {
            card.entry(u32::from(code))
                .or_default()
                .insert(r.operation.0);
        }
    }
    let mut shared = Vec::new();
    for (code, op) in table {
        if let Some(names) = card.get(&code) {
            assert!(
                names.contains(op),
                "audit code {code} is the console's {op} but the card registry's {names:?}"
            );
            shared.push(code);
        }
    }
    shared.dedup();
    // the shared codes are the operations both serve; a new one is a deliberate change to this list (13: the card's
    // local `system.console_bindings.revoke`, S5.16 slice 3, beside the console's own revoke)
    assert_eq!(
        shared,
        [8, 9, 13, 14],
        "the codes the console shares with the card"
    );
}
