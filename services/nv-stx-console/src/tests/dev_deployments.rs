//! S2.6 (WP-D1-06 task 6 slice 1 and task 3), end to end over loopback TLS: `D/deployments` for `artifact_kind`
//! `core`, `plugin` and `provider`. A deployment is the ordinary `S/deployment-jobs` job (`core_upgrade` for a core,
//! the request's `install`, `update` or `set_state` for a plugin or provider) on one of the session's pinned cards,
//! linked to the session. The independent sides are the console's own store (the job, its rollout and its C1 `con.job.created`
//! record, read back by field) and `schemas/openapi/nv-stx-dev.v1.openapi.json`'s `DeploymentView` member list.
//!
//! - ALLOW: the session's creator deploys a cached core to a pinned card: 201 with a `core_upgrade` job (one card, the
//!   default drain, `offline_safety` `not_applicable`) linked to the session, one `con.job.created` (job kind 2, the
//!   creator's console session as actor) recorded with it; the list and the item show it; the same key and body answer
//!   the same job with nothing recorded. PRESERVE: `S/deployment-jobs` still creates and shows its own jobs (the same
//!   client key there is another job, never the session's), and a plain job is no deployment of any session.
//! - DENY, each with nothing recorded: another body under the key (`ERR_IDEMPOTENCY_KEY_REUSED`); no key
//!   (`ERR_IDEMPOTENCY_KEY_REQUIRED`); an unknown or expired session (the concealed 404); a session without the
//!   `deployments` operation (`CON_ACTION_NOT_DELEGATED`); a card the session did not pin (`CON_TARGET_MISMATCH`);
//!   `artifact_kind` `profile`, or a plugin's `core_upgrade` (`ERR_UNSUPPORTED`); a plugin without an action, a core
//!   with a plugin action or member, a plugin cached under another kind, an install naming another release or
//!   carrying `set_state` members (`MGT_FIELD_INVALID`); a cached plugin digest under `core` (`MGT_FIELD_INVALID`, SEAM-23
//!   INV-CON-31, SEAM-17 INV-MGT-16); a body carrying `mode` or `development_epoch` (`ERR_MALFORMED_MESSAGE`); a
//!   `console.read-only` administrator, who lacks `console:jobs.run` (`AUZ_DENIED`; PRESERVE: it still lists, a read);
//!   another session's `dj` and a plain job's `dj` (the concealed 404); a production console (the unknown path's 404).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{DeploymentJobId, InstallationId, NodeId, PrincipalId};
use serde_json::Value;

use super::dev::device;
use super::dev_openapi::DOC;
use super::{PASSWORD, ask, client, code, login};
use crate::api::Console;
use crate::api::dev::{DeploymentPath, deployment_path};
use crate::store::tests::{c1_view, scratch};
use crate::store::{
    CacheEntry, CacheStep, ConsoleRole, ConsoleStore, CorePrecheck, ROLE_PDK, ROLE_PRODUCTION, Rec,
    TxnError,
};
use crate::{TLS_CERT_FILE, init_with_role, prepare};

/// The card every test session pins, and a registered card no session pins; both delegate [`DELEGATED`].
const PINNED: u8 = 0x71;
const UNPINNED: u8 = 0x72;
/// The channel groups both cards delegate: a core upgrade's and a plugin installation's (`packages`, `installations`).
const DELEGATED: [&str; 5] = [
    "dev",
    "observe",
    "core_upgrade",
    "packages",
    "installations",
];
/// The cached core and the cached plugin.
const CORE: u8 = 1;
const PLUGIN: u8 = 2;

fn card(b: u8) -> String {
    NodeId::from_bytes([b; 16]).unwrap().to_text()
}

/// Deterministic artifact bytes for `tag`.
fn bytes(tag: u8) -> Vec<u8> {
    (0..4096u32)
        .map(|i| u8::try_from((i * 17 + u32::from(tag)) % 251).unwrap())
        .collect()
}

fn sha_hex(b: &[u8]) -> String {
    digest(&SHA256, b)
        .as_ref()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// The digest of `tag`'s bytes, `sha256:<hex>`.
fn artifact(tag: u8) -> String {
    format!("sha256:{}", sha_hex(&bytes(tag)))
}

/// A cache entry of `kind` for `tag`'s bytes with the precheck a PDK console records for a development artifact (5-8
/// and 12-13 not evaluated, the rest pass).
fn entry(tag: u8, kind: &str) -> CacheEntry {
    let nvx = bytes(tag);
    CacheEntry {
        artifact: artifact(tag),
        stream_sha256: sha_hex(&nvx),
        size: u64::try_from(nvx.len()).unwrap(),
        kind: kind.to_owned(),
        package_id: "demo".to_owned(),
        release_id: "demo-1".to_owned(),
        version: "0.1.0".to_owned(),
        precheck: CorePrecheck {
            signature_status: "not_required_development".to_owned(),
            provenance_status: "unverified".to_owned(),
            development_only: true,
            trust_generation: 0,
            verified_at_unix_ms: 1,
            steps: (2..=14)
                .map(|n| CacheStep {
                    step: n,
                    result: if (5..=8).contains(&n) || n == 12 || n == 13 {
                        "not_evaluated"
                    } else {
                        "pass"
                    }
                    .to_owned(),
                    code: None,
                })
                .collect(),
        },
        visibility: "development".to_owned(),
        pinned_by: Vec::new(),
        source: "upload".to_owned(),
        uploaded_by: "pr_x".to_owned(),
        imported_at_unix_ms: 1,
        last_used_at_unix_ms: 1,
    }
}

fn req(
    method: &str,
    path: &str,
    token: Option<&str>,
    key: Option<&str>,
    body: Option<&Value>,
) -> String {
    let auth = token.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
    let key = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    match body {
        Some(b) => {
            let b = b.to_string();
            format!(
                "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}{key}content-type: application/json\r\ncontent-length: {}\r\n\r\n{b}",
                b.len()
            )
        }
        None => format!("{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}{key}\r\n"),
    }
}

fn val(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

fn deploy(digest: &str, kind: &str, target: &str) -> Value {
    serde_json::json!({"artifact_digest": digest, "artifact_kind": kind, "target": target})
}

/// A served console of `role` with the two cards and the two cache entries (records before the open, files after it:
/// the open removes a cached file with no entry), and its root administrator logged in.
struct Bed {
    dir: PathBuf,
    addr: SocketAddr,
    console: Arc<Console>,
    http: tokio_rustls::TlsConnector,
    token: String,
    principal: PrincipalId,
    /// The administrator's console session, `CredentialId` text (the `con.job.created` actor's session).
    session: String,
    server: tokio::task::JoinHandle<()>,
}

impl Bed {
    async fn new(tag: &str, role: u8) -> Self {
        let dir = scratch(tag);
        init_with_role(
            &dir,
            "root-admin",
            PASSWORD.as_bytes(),
            PasswordPolicy::FLOOR,
            role,
        )
        .unwrap();
        {
            let s = ConsoleStore::open(&dir).unwrap();
            let seeded: Result<(), TxnError<()>> = s.transact(|_| {
                Ok((
                    vec![
                        Rec::Device(device(&card(PINNED), &DELEGATED)),
                        Rec::Device(device(&card(UNPINNED), &DELEGATED)),
                        Rec::Cache(entry(CORE, "core")),
                        Rec::Cache(entry(PLUGIN, "plugin")),
                    ],
                    (),
                ))
            });
            assert!(seeded.is_ok());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (console, cfg) = prepare(&dir, addr, None, PasswordPolicy::FLOOR).unwrap();
        for tag in [CORE, PLUGIN] {
            let hex = artifact(tag).strip_prefix("sha256:").unwrap().to_owned();
            std::fs::write(
                dir.join("packages")
                    .join("cache")
                    .join(format!("{hex}.nvx")),
                bytes(tag),
            )
            .unwrap();
        }
        let held = Arc::clone(&console);
        let server = tokio::spawn(crate::api::serve(
            listener,
            tokio_rustls::TlsAcceptor::from(cfg),
            console,
        ));
        let http = client(
            &std::fs::read(dir.join(TLS_CERT_FILE)).unwrap(),
            &[&rustls::version::TLS13],
        );
        let (st, body) = ask(&http, addr, login("root-admin", PASSWORD))
            .await
            .unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        Self {
            dir,
            addr,
            console: held,
            http,
            token: v["access_token"].as_str().unwrap().to_owned(),
            principal: PrincipalId::parse_text(
                v["session"]["principal"]["principal_id"].as_str().unwrap(),
            )
            .unwrap(),
            session: v["session"]["session_id"].as_str().unwrap().to_owned(),
            server,
        }
    }

    async fn ask(&self, r: String) -> (u16, String) {
        ask(&self.http, self.addr, r).await.unwrap()
    }

    /// A development session of the administrator's pinning `cards` and permitting `ops`.
    async fn dev_session(&self, cards: &[String], ops: &[&str]) -> String {
        let body = serde_json::json!({"cards": cards, "workspace": "ws-deploy", "permitted_operations": ops});
        let (st, out) = self
            .ask(req(
                "POST",
                "/dev/v1/sessions",
                Some(&self.token),
                None,
                Some(&body),
            ))
            .await;
        assert_eq!(st, 201, "{out}");
        val(&out)["session_id"].as_str().unwrap().to_owned()
    }

    async fn create(&self, ds: &str, key: Option<&str>, body: &Value) -> (u16, String) {
        self.ask(req(
            "POST",
            &format!("/dev/v1/sessions/{ds}/deployments"),
            Some(&self.token),
            key,
            Some(body),
        ))
        .await
    }

    async fn get(&self, path: &str) -> (u16, String) {
        self.ask(req("GET", path, Some(&self.token), None, None))
            .await
    }

    fn jobs(&self) -> usize {
        self.console.store().read(|e| e.jobs.len()).unwrap()
    }

    /// Every `con.job.created` record: (job ID text, job kind, actor session text).
    fn job_records(&self) -> Vec<(String, u32, Option<String>)> {
        self.console
            .store()
            .read(|e| {
                c1_view(e)
                    .into_iter()
                    .filter_map(|v| match v.event.details.clone().and_then(|x| x.details) {
                        Some(Details::ConJobCreated(j)) => Some((
                            DeploymentJobId::from_bytes(
                                <[u8; 16]>::try_from(&j.job_id[..]).unwrap(),
                            )
                            .unwrap()
                            .to_text(),
                            j.job_kind,
                            v.session.clone(),
                        )),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap()
    }

    /// (jobs, `con.job.created` records): what "nothing recorded" compares.
    fn recorded(&self) -> (usize, usize) {
        (self.jobs(), self.job_records().len())
    }

    fn end(self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// The `DeploymentView` members only a plugin-installation deployment carries (each for its action).
const PLUGIN_ONLY: [&str; 5] = [
    "target_instance",
    "expected_generation",
    "installation_id",
    "desired_state",
    "expected_revision",
];
/// The `DeploymentView` members only a `core_upgrade` deployment carries.
const CORE_ONLY: [&str; 2] = ["drain", "offline_safety"];
/// The hosted instance a provider installs into.
const INSTANCE: &str = "cp-023";

/// An `install` deployment of `digest` (as `kind`) to `target`, with the card's v1 `InstallationCreate` in the form for
/// `kind` (S2.7 3e B1): a provider names its hosted instance, a plugin names none.
fn install(digest: &str, kind: &str, target: &str) -> Value {
    let mut v = serde_json::json!({
        "artifact_digest": digest, "artifact_kind": kind, "target": target, "action": "install",
        "create": {
            "release": {"artifact_digest": digest},
            "expected_generation": "0", "desired_state": "active",
        },
    });
    if kind == "provider" {
        v["create"]["target_instance"] = INSTANCE.into();
    }
    v
}

/// The members `DeploymentView` documents.
fn documented_members() -> BTreeSet<String> {
    let doc: Value = serde_json::from_str(DOC).unwrap();
    doc["components"]["schemas"]["DeploymentView"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect()
}

fn members(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

/// The detail code (or, for the concealed 404, the empty string) and status of a problem answer.
fn problem(st: u16, out: &str) -> (u16, String) {
    (st, code(out))
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_core_deployment_is_an_ordinary_core_upgrade_job_linked_to_its_session() {
    rt().block_on(async {
        let b = Bed::new("dev-deploy-allow", ROLE_PDK).await;
        let (nd, core) = (card(PINNED), artifact(CORE));
        let ds = b.dev_session(std::slice::from_ref(&nd), &["deployments"]).await;
        let body = deploy(&core, "core", &nd);

        // ALLOW: 201, an ordinary core_upgrade job of the one card, linked to the session
        let (st, out) = b.create(&ds, Some("ik-deploy-allow-0001"), &body).await;
        assert_eq!(st, 201, "{out}");
        let v = val(&out);
        assert_eq!(
            members(&v),
            documented_members()
                .into_iter()
                .filter(|m| !PLUGIN_ONLY.contains(&m.as_str()))
                .collect(),
            "the DeploymentView members of a core_upgrade deployment"
        );
        let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
        assert!(DeploymentJobId::parse_text(&dj).is_ok(), "{dj}");
        assert_eq!(
            (
                v["session_id"].as_str(),
                v["action"].as_str(),
                v["artifact"].as_str(),
                v["artifact_kind"].as_str(),
                v["drain"].as_bool(),
                v["offline_safety"].as_str(),
                v["state"].as_str(),
            ),
            (
                Some(ds.as_str()),
                Some("core_upgrade"),
                Some(core.as_str()),
                Some("core"),
                Some(true),
                Some("not_applicable"),
                Some("created"),
            )
        );
        assert_eq!(v["targets"], serde_json::json!([nd]));
        let job = b
            .console
            .store()
            .read(|e| e.jobs.iter().find(|j| j.id == dj).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(job.dev_session.as_deref(), Some(ds.as_str()));
        assert_eq!(job.targets, vec![nd.clone()]);
        let rollouts = b
            .console
            .store()
            .read(|e| e.rollouts.iter().filter(|r| r.job == dj).count())
            .unwrap();
        assert_eq!(rollouts, 1, "one card's rollout");
        // its con.job.created record: kind 2 (core_upgrade), the creator's console session as actor
        assert_eq!(
            b.job_records(),
            vec![(dj.clone(), 2, Some(b.session.clone()))]
        );

        // ALLOW: the list and the item show it
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments")).await;
        assert_eq!(st, 200, "{out}");
        let items = val(&out)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["deployment_job_id"].as_str(), Some(dj.as_str()));
        assert_eq!(items[0]["session_id"].as_str(), Some(ds.as_str()));
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments/{dj}")).await;
        assert_eq!(st, 200, "{out}");
        assert_eq!(val(&out)["deployment_job_id"].as_str(), Some(dj.as_str()));

        // ALLOW: the same key and body answer the same job, nothing recorded
        let before = b.recorded();
        let (st, out) = b.create(&ds, Some("ik-deploy-allow-0001"), &body).await;
        assert_eq!((st, val(&out)["deployment_job_id"].as_str()), (201, Some(dj.as_str())), "{out}");
        assert_eq!(b.recorded(), before, "a replay records nothing");
        // DENY: another body under the key, nothing recorded (another artifact: a member reorder would not do, since
        // `json!` sorts members and so sends the same bytes)
        let other = deploy(&artifact(PLUGIN), "core", &nd);
        assert_ne!(other, body);
        let (st, out) = b.create(&ds, Some("ik-deploy-allow-0001"), &other).await;
        assert_eq!(problem(st, &out), (409, "ERR_IDEMPOTENCY_KEY_REUSED".to_owned()), "{out}");
        assert_eq!(b.recorded(), before);
        // DENY: no key, nothing recorded
        let (st, out) = b.create(&ds, None, &body).await;
        assert_eq!(problem(st, &out), (400, "ERR_IDEMPOTENCY_KEY_REQUIRED".to_owned()), "{out}");
        assert_eq!(b.recorded(), before);

        // PRESERVE: S/deployment-jobs is unchanged: the same client key there is its own job, shown with no session
        let plain = serde_json::json!({"artifact": core, "targets": {"devices": [nd]}, "action": "core_upgrade"});
        let (st, out) = b
            .ask(req(
                "POST",
                "/v1/system/deployment-jobs",
                Some(&b.token),
                Some("ik-deploy-allow-0001"),
                Some(&plain),
            ))
            .await;
        assert_eq!(st, 201, "{out}");
        let plain_dj = val(&out)["deployment_job_id"].as_str().unwrap().to_owned();
        assert_ne!(plain_dj, dj, "the session's key is scoped to the session");
        assert!(val(&out).get("session_id").is_none(), "{out}");
        let (st, out) = b.get(&format!("/v1/system/deployment-jobs/{plain_dj}")).await;
        assert_eq!((st, val(&out).get("session_id").is_none()), (200, true), "{out}");
        let (st, out) = b.get("/v1/system/deployment-jobs").await;
        assert_eq!(st, 200, "{out}");
        assert_eq!(val(&out)["items"].as_array().unwrap().len(), 2, "S/ lists every job");
        // DENY: a plain job is no deployment of the session
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments/{plain_dj}")).await;
        assert_eq!(problem(st, &out), (404, String::new()), "{out}");
        let (_, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments")).await;
        assert_eq!(val(&out)["items"].as_array().unwrap().len(), 1, "{out}");

        // DENY: another session of the same administrator sees none of it
        let ds2 = b.dev_session(std::slice::from_ref(&nd), &["deployments"]).await;
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds2}/deployments/{dj}")).await;
        assert_eq!(problem(st, &out), (404, String::new()), "{out}");
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds2}/deployments")).await;
        assert_eq!((st, val(&out)["items"].as_array().unwrap().len()), (200, 0), "{out}");
        // ... and the same client key there is another session's own job (ALLOW)
        let (st, out) = b.create(&ds2, Some("ik-deploy-allow-0001"), &body).await;
        assert_eq!(st, 201, "{out}");
        let dj2 = val(&out)["deployment_job_id"].as_str().unwrap().to_owned();
        assert_ne!(dj2, dj);
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments/{dj2}")).await;
        assert_eq!(problem(st, &out), (404, String::new()), "{out}");
        // DENY: a malformed deployment ID is the concealed 404
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments/not-a-dj")).await;
        assert_eq!(problem(st, &out), (404, String::new()), "{out}");
        b.end();
    });
}

/// ALLOW (S2.6 task 3): a cached plugin installs through `D/deployments` as the ordinary `install` job of the one
/// pinned card, linked to the session, with its `con.job.created` record (job kind 3); its view carries the
/// installation members and no core-only member; the same key and body replay it. A `set_state` (disable) of an
/// installation is the ordinary `set_state` job (job kind 5). PRESERVE: a core deployment in the same session is
/// still a `core_upgrade` job.
#[test]
#[allow(clippy::too_many_lines)]
fn a_plugin_deployment_is_an_ordinary_install_job_linked_to_its_session() {
    rt().block_on(async {
        let b = Bed::new("dev-deploy-plugin", ROLE_PDK).await;
        let (nd, plugin) = (card(PINNED), artifact(PLUGIN));
        let ds = b.dev_session(std::slice::from_ref(&nd), &["deployments"]).await;
        let body = install(&plugin, "plugin", &nd);

        let (st, out) = b.create(&ds, Some("ik-deploy-plugin-001"), &body).await;
        assert_eq!(st, 201, "{out}");
        let v = val(&out);
        let documented = documented_members();
        assert!(
            members(&v).is_subset(&documented),
            "undocumented members: {:?}",
            members(&v).difference(&documented).collect::<Vec<_>>()
        );
        for m in CORE_ONLY {
            assert!(v.get(m).is_none(), "{m} on an install: {out}");
        }
        assert_eq!(
            (
                v["session_id"].as_str(),
                v["action"].as_str(),
                v["artifact"].as_str(),
                v["artifact_kind"].as_str(),
                v.get("target_instance"),
                v["expected_generation"].as_u64(),
            ),
            (
                Some(ds.as_str()),
                Some("install"),
                Some(plugin.as_str()),
                Some("plugin"),
                None,
                Some(0),
            ),
            "{out}"
        );
        assert_eq!(v["targets"], serde_json::json!([nd]));
        let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
        let job = b
            .console
            .store()
            .read(|e| e.jobs.iter().find(|j| j.id == dj).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(
            (job.dev_session.as_deref(), job.action.as_str()),
            (Some(ds.as_str()), "install")
        );
        assert_eq!(
            b.job_records(),
            vec![(dj.clone(), 3, Some(b.session.clone()))],
            "one con.job.created, job kind 3 (install)"
        );
        // the list and the item show it
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments/{dj}")).await;
        assert_eq!((st, val(&out)["action"].as_str()), (200, Some("install")), "{out}");
        // the same key and body answer the same job, nothing recorded
        let before = b.recorded();
        let (st, out) = b.create(&ds, Some("ik-deploy-plugin-001"), &body).await;
        assert_eq!((st, val(&out)["deployment_job_id"].as_str()), (201, Some(dj.as_str())), "{out}");
        assert_eq!(b.recorded(), before, "a replay records nothing");

        // ALLOW: a disable of an installation is the ordinary set_state job (the release need not be cached)
        let disable = serde_json::json!({
            "artifact_digest": plugin, "artifact_kind": "plugin", "target": nd, "action": "set_state",
            "installation_id": InstallationId::from_bytes([0x11; 16]).unwrap().to_text(),
            "desired_state": "disabled", "expected_revision": "7",
        });
        let (st, out) = b.create(&ds, Some("ik-deploy-plugin-002"), &disable).await;
        assert_eq!(st, 201, "{out}");
        let s = val(&out);
        assert_eq!(
            (s["action"].as_str(), s["desired_state"].as_str(), s["expected_revision"].as_str()),
            (Some("set_state"), Some("disabled"), Some("7")),
            "{out}"
        );
        assert!(members(&s).is_subset(&documented), "{out}");
        let dj2 = s["deployment_job_id"].as_str().unwrap().to_owned();
        assert_eq!(b.job_records().last().map(|r| (r.0.clone(), r.1)), Some((dj2, 5)));

        // PRESERVE: a core in the same session is still a core_upgrade job
        let (st, out) = b
            .create(&ds, Some("ik-deploy-plugin-003"), &deploy(&artifact(CORE), "core", &nd))
            .await;
        assert_eq!((st, val(&out)["action"].as_str()), (201, Some("core_upgrade")), "{out}");
        let (_, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments")).await;
        assert_eq!(val(&out)["items"].as_array().unwrap().len(), 3, "{out}");
        b.end();
    });
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_d_deployments_refusal_records_nothing_and_the_allowed_create_records_one_job() {
    rt().block_on(async {
        let b = Bed::new("dev-deploy-deny", ROLE_PDK).await;
        let (nd, core, plugin) = (card(PINNED), artifact(CORE), artifact(PLUGIN));
        let ds = b.dev_session(std::slice::from_ref(&nd), &["deployments"]).await;
        let without = b.dev_session(std::slice::from_ref(&nd), &["runs"]).await;
        let expired = b.dev_session(std::slice::from_ref(&nd), &["deployments"]).await;
        let moved: Result<(), TxnError<()>> = b.console.store().transact(|e| {
            let x = e.session(&expired).unwrap().clone();
            Ok((
                vec![Rec::Session(crate::store::DevSession {
                    expires_unix_ms: 1,
                    ..x
                })],
                (),
            ))
        });
        assert!(moved.is_ok());
        let good = deploy(&core, "core", &nd);
        let before = b.recorded();
        let unknown = "ds_".to_owned() + &"a".repeat(26);
        let cases: Vec<(&str, String, Value, (u16, &str))> = vec![
            ("an unknown session", unknown, good.clone(), (404, "")),
            ("an expired session", expired.clone(), good.clone(), (404, "")),
            (
                "a session without the deployments operation",
                without.clone(),
                good.clone(),
                (403, "CON_ACTION_NOT_DELEGATED"),
            ),
            (
                "a card the session did not pin",
                ds.clone(),
                deploy(&core, "core", &card(UNPINNED)),
                (403, "CON_TARGET_MISMATCH"),
            ),
            (
                "artifact_kind plugin without an action",
                ds.clone(),
                deploy(&plugin, "plugin", &nd),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "artifact_kind profile (not served)",
                ds.clone(),
                deploy(&plugin, "profile", &nd),
                (501, "ERR_UNSUPPORTED"),
            ),
            (
                "a plugin with the core_upgrade action",
                ds.clone(),
                serde_json::json!({"artifact_digest": plugin, "artifact_kind": "plugin", "target": nd, "action": "core_upgrade"}),
                (501, "ERR_UNSUPPORTED"),
            ),
            (
                "a core with the install action",
                ds.clone(),
                serde_json::json!({"artifact_digest": core, "artifact_kind": "core", "target": nd, "action": "install"}),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "a core with an installation member",
                ds.clone(),
                serde_json::json!({"artifact_digest": core, "artifact_kind": "core", "target": nd, "installation_id": "in_x"}),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "a cached plugin installed as a provider",
                ds.clone(),
                install(&plugin, "provider", &nd),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "a cached core installed as a plugin (SEAM-23 INV-CON-31)",
                ds.clone(),
                install(&core, "plugin", &nd),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "an install whose InstallationCreate names another release",
                ds.clone(),
                {
                    let mut v = install(&plugin, "plugin", &nd);
                    v["create"]["release"]["artifact_digest"] = core.clone().into();
                    v
                },
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "an install with set_state members",
                ds.clone(),
                {
                    let mut v = install(&plugin, "plugin", &nd);
                    v["desired_state"] = "enabled".into();
                    v
                },
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "a plugin install to a card the session did not pin",
                ds.clone(),
                install(&plugin, "plugin", &card(UNPINNED)),
                (403, "CON_TARGET_MISMATCH"),
            ),
            (
                "a plugin install by a session without the deployments operation",
                without.clone(),
                install(&plugin, "plugin", &nd),
                (403, "CON_ACTION_NOT_DELEGATED"),
            ),
            (
                "a cached plugin digest under core",
                ds.clone(),
                deploy(&plugin, "core", &nd),
                (422, "MGT_FIELD_INVALID"),
            ),
            (
                "a mode member",
                ds.clone(),
                serde_json::json!({"artifact_digest": core, "artifact_kind": "core", "target": nd, "mode": "development"}),
                (400, "ERR_MALFORMED_MESSAGE"),
            ),
            (
                "a development_epoch member",
                ds.clone(),
                serde_json::json!({"artifact_digest": core, "artifact_kind": "core", "target": nd, "development_epoch": "2"}),
                (400, "ERR_MALFORMED_MESSAGE"),
            ),
            (
                "an unknown artifact kind",
                ds.clone(),
                deploy(&core, "kernel", &nd),
                (400, "ERR_MALFORMED_MESSAGE"),
            ),
            (
                "a non-canonical digest",
                ds.clone(),
                deploy(&core.to_uppercase(), "core", &nd),
                (400, "ERR_MALFORMED_MESSAGE"),
            ),
        ];
        for (what, s, body, (want_st, want_code)) in cases {
            let (st, out) = b.create(&s, Some("ik-deploy-deny-00001"), &body).await;
            assert_eq!(problem(st, &out), (want_st, want_code.to_owned()), "{what}: {out}");
            assert_eq!(b.recorded(), before, "{what}: nothing recorded");
        }

        // DENY: a console.read-only administrator lacks console:jobs.run; PRESERVE: it still lists (a read)
        b.console.store().set_role(b.principal, ConsoleRole::ReadOnly).unwrap();
        let (st, out) = b.create(&ds, Some("ik-deploy-deny-00002"), &good).await;
        assert_eq!(problem(st, &out), (403, "AUZ_DENIED".to_owned()), "{out}");
        assert_eq!(b.recorded(), before);
        let (st, out) = b.get(&format!("/dev/v1/sessions/{ds}/deployments")).await;
        assert_eq!(st, 200, "{out}");
        b.console.store().set_role(b.principal, ConsoleRole::Admin).unwrap();

        // ALLOW: the same session, card and core, by an administrator: one job and its one record
        let (st, out) = b.create(&ds, Some("ik-deploy-deny-00003"), &good).await;
        assert_eq!(st, 201, "{out}");
        let dj = val(&out)["deployment_job_id"].as_str().unwrap().to_owned();
        assert_eq!(b.recorded(), (before.0 + 1, before.1 + 1));
        assert_eq!(b.job_records().last().map(|r| r.0.clone()), Some(dj.clone()));
        // DENY: another session's dj, and the session without the operation still lists nothing
        let (st, out) = b.get(&format!("/dev/v1/sessions/{without}/deployments/{dj}")).await;
        assert_eq!(problem(st, &out), (404, String::new()), "{out}");
        let (_, out) = b.get(&format!("/dev/v1/sessions/{without}/deployments")).await;
        assert_eq!(val(&out)["items"].as_array().unwrap().len(), 0, "{out}");
        b.end();
    });
}

/// DENY: a production console has no `D/deployments`: each of the three answers the unknown path's concealed 404, byte
/// for byte but the request ID, and records nothing. ALLOW (paired): a pdk console routes the same list.
#[test]
fn d_deployments_on_a_production_console_is_the_unknown_paths_404() {
    rt().block_on(async {
        let prod = Bed::new("dev-deploy-prod", ROLE_PRODUCTION).await;
        let ds = "ds_".to_owned() + &"a".repeat(26);
        let dj = "dj_".to_owned() + &"a".repeat(26);
        let body = deploy(&artifact(CORE), "core", &card(PINNED));
        let strip = |out: &str| {
            let mut v = val(out);
            v.as_object_mut().unwrap().remove("request_id");
            v
        };
        let (ust, uout) = prod.get("/v1/no/such/route/x").await;
        assert_eq!(ust, 404, "{uout}");
        for (method, path) in [
            ("POST", format!("/dev/v1/sessions/{ds}/deployments")),
            ("GET", format!("/dev/v1/sessions/{ds}/deployments")),
            ("GET", format!("/dev/v1/sessions/{ds}/deployments/{dj}")),
        ] {
            let b = (method == "POST").then_some(&body);
            let (st, out) = prod
                .ask(req(
                    method,
                    &path,
                    Some(&prod.token),
                    Some("ik-deploy-prod-00001"),
                    b,
                ))
                .await;
            assert_eq!((st, strip(&out)), (ust, strip(&uout)), "{method} {path}");
        }
        assert_eq!(
            prod.recorded(),
            (0, 0),
            "a production D/deployments request records nothing"
        );
        prod.end();
        let pdk = Bed::new("dev-deploy-pdk", ROLE_PDK).await;
        let ds = pdk.dev_session(&[card(PINNED)], &["deployments"]).await;
        let (st, out) = pdk.get(&format!("/dev/v1/sessions/{ds}/deployments")).await;
        assert_eq!(st, 200, "{out}");
        pdk.end();
    });
}

#[test]
fn deployment_paths_parse_only_the_collection_and_one_item() {
    let ds = "ds_x";
    assert_eq!(
        deployment_path("/dev/v1/sessions/ds_x/deployments"),
        Some(DeploymentPath::Collection(ds))
    );
    assert_eq!(
        deployment_path("/dev/v1/sessions/ds_x/deployments/dj_y"),
        Some(DeploymentPath::Item(ds, "dj_y"))
    );
    for t in [
        "/dev/v1/sessions/ds_x/deployments/",
        "/dev/v1/sessions/ds_x/deployments/dj_y/start",
        "/dev/v1/sessions/ds_x/deploymentsx",
        "/dev/v1/sessions//deployments",
        "/dev/v1/sessions/ds_x/runs",
        "/v1/system/deployment-jobs",
    ] {
        assert_eq!(deployment_path(t), None, "{t}");
    }
}
