//! WP-D1-02 slice 1: the deployment job's create rules and the executor against a scripted card (SEAM-23 §3.17,
//! §3.18; the XO's fail-closed rules of 9 November 2026). Each DENY has its ALLOW beside it.
//!
//! - Rights: a read-only administrator is refused `AUZ_DENIED` with no job recorded and nothing sent; an admin's job
//!   stages. A role taken away after create fails the card `AUZ_DENIED` before any call.
//! - Card: no `packages` delegated is `CON_ACTION_NOT_DELEGATED`, an unknown or revoked card `CON_TARGET_INELIGIBLE`,
//!   each with no job recorded; a delegated card's job stages.
//! - Digest: no cache entry, or cached bytes that do not hash to the entry, is recorded `failed`
//!   (`CON_ARTIFACT_UNVERIFIED`, `DEP_ARTIFACT_DIGEST_MISMATCH`) with nothing sent, also when the bytes change after
//!   create; the untouched entry stages.
//! - Precheck: a failed or missing step, or a signature not verified for the role, is recorded `failed` with nothing
//!   sent; a production console refuses a development artifact `CON_UNSIGNED_REJECTED`; a verified one stages.
//! - Transfer: a card refusal mid-transfer fails the job with the card's code (and the session is deleted); a lost
//!   answer mid-transfer is `waiting`/`channel_unavailable` with `ERR_OUTCOME_UNKNOWN`, never staged, and the next pass
//!   resumes by the card's ranges without resending a chunk; no live session waits with nothing sent.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_auth::local::{LoginName, PasswordPolicy, SecretBytes};
use nv_stx_console_proto::envelope::{BodyDescriptor, ChannelResponse, RequestHeader};
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, auz, con, dep, err, registry};
use nv_stx_mgmt_api::package::UPLOADS_PATH;
use nv_stx_types::id::{NodeId, PackageUploadId, PrincipalId, RequestId};
use tokio::sync::oneshot;

use super::super::channel::{HttpOp, Observed};
use super::super::rollout::{CHUNK_BYTES, CardLink, step};
use super::super::{Answer, Console, entropy};
use super::*;
use crate::store::{CacheStep, ConsoleRole, CorePrecheck, RegisteredDevice, TxnError};

const PASSWORD: &str = "correct horse battery staple";
/// Three chunks: two full, one short.
const SIZE: usize = 2 * 60 * 1024 + 1234;

/// A named change to a cache entry.
type Variant = (&'static str, Box<dyn Fn(&mut CacheEntry)>);

/// A served PDK console (as `init` makes it) and its root administrator's principal.
fn served(tag: &str) -> (PathBuf, Arc<Console>, String) {
    let d = crate::store::tests::scratch(tag);
    crate::init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let (c, _, _) = crate::prepare_serving(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        Some("localhost"),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let v = c
        .login(
            &LoginName::new("root-admin").unwrap(),
            &SecretBytes::submitted(PASSWORD.as_bytes()),
            &[4, 127, 0, 0, 1],
            // a request's permit deadline, as the sign-in route passes it
            nv_stx_auth::local::permit_deadline(
                std::time::Instant::now() + crate::api::REQUEST_DEADLINE,
            ),
        )
        .unwrap();
    (d, c, v.principal_id.to_text())
}

fn node(b: u8) -> String {
    NodeId::from_bytes([b; 16]).unwrap().to_text()
}

fn device(node: &str, actions: &[&str], state: &str) -> RegisteredDevice {
    RegisteredDevice {
        node_id: node.to_owned(),
        mk_spki_hex: "00".repeat(91),
        fingerprint: "nvfp1:test".to_owned(),
        binding_generation: 1,
        credential_generation: 1,
        delegation_revision: 1,
        delegated_actions: actions.iter().map(|a| (*a).to_owned()).collect(),
        state: state.to_owned(),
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

/// The steps a PDK console's precheck records for a development artifact: 5-8 and 12-13 not evaluated, the rest pass.
fn pdk_steps() -> Vec<CacheStep> {
    (2..=14)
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
        .collect()
}

/// Deterministic artifact bytes for `tag`.
fn bytes(tag: u8) -> Vec<u8> {
    (0..SIZE)
        .map(|i| u8::try_from((i * 31 + usize::from(tag)) % 251).unwrap())
        .collect()
}

/// A cache entry for `nvx` (its own SHA-256 as the digest, a verified PDK precheck), its file written in place.
fn cache(c: &Console, nvx: &[u8]) -> CacheEntry {
    let sha = hex(digest(&SHA256, nvx).as_ref());
    cache_as(c, nvx, &format!("sha256:{sha}"))
}

/// [`cache`] under the digest `artifact` (a real container's manifest digest, WP-D1-02 task 8).
fn cache_as(c: &Console, nvx: &[u8], artifact: &str) -> CacheEntry {
    let sha = hex(digest(&SHA256, nvx).as_ref());
    let e = CacheEntry {
        artifact: artifact.to_owned(),
        stream_sha256: sha,
        size: u64::try_from(nvx.len()).unwrap(),
        kind: "provider".to_owned(),
        package_id: "demo".to_owned(),
        release_id: "demo-1".to_owned(),
        version: "0.1.0".to_owned(),
        precheck: CorePrecheck {
            signature_status: "not_required_development".to_owned(),
            provenance_status: "unverified".to_owned(),
            development_only: true,
            trust_generation: 0,
            verified_at_unix_ms: 1,
            steps: pdk_steps(),
        },
        visibility: "development".to_owned(),
        pinned_by: Vec::new(),
        source: "upload".to_owned(),
        uploaded_by: "pr_x".to_owned(),
        imported_at_unix_ms: 1,
        last_used_at_unix_ms: 1,
    };
    std::fs::write(c.packages.cache_file(&e.artifact).unwrap(), nvx).unwrap();
    seed(c, vec![Rec::Cache(e.clone())]);
    e
}

fn seed(c: &Console, recs: Vec<Rec>) {
    let r: Result<(), TxnError<()>> = c.store().transact(|_| Ok((recs, ())));
    assert!(r.is_ok());
}

fn body(artifact: &str, devices: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"artifact": artifact, "targets": {"devices": devices}, "action": "stage"}))
        .unwrap()
}

/// The answer's JSON at `want`, or a panic naming what came instead.
fn ok(a: Answer, want: u16) -> serde_json::Value {
    match a {
        Answer::Json(st, b) if st == want => serde_json::from_slice(&b).unwrap(),
        Answer::Json(st, b) => panic!("{st}: {}", String::from_utf8_lossy(&b)),
        Answer::Problem(code, _) => panic!("problem {:?}", code.name()),
        _ => panic!("no answer"),
    }
}

fn refused(a: Answer) -> ErrorCode {
    match a {
        Answer::Problem(code, _) => code,
        Answer::Json(st, b) => panic!("{st}: {}", String::from_utf8_lossy(&b)),
        _ => panic!("no answer"),
    }
}

fn jobs(c: &Console) -> usize {
    c.store().read(|e: &Enrollment| e.jobs.len()).unwrap()
}

fn rollout(c: &Console, dj: &str) -> DeviceRollout {
    c.store()
        .read(|e: &Enrollment| e.rollouts.iter().find(|r| r.job == dj).cloned())
        .unwrap()
        .unwrap()
}

fn job_state(c: &Console, dj: &str) -> String {
    c.store()
        .read(|e: &Enrollment| e.jobs.iter().find(|j| j.id == dj).map(|j| j.state.clone()))
        .unwrap()
        .unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// One upload session on the scripted card.
#[derive(Debug, Default)]
struct CardSession {
    total: u64,
    received: Vec<(u64, u64)>,
    state: &'static str,
    /// The reservation's `expected_digest` and `artifact_kind`.
    digest: String,
    kind: String,
}

/// What the scripted card does beyond the happy path.
#[derive(Debug, Default)]
struct Script {
    /// No live session.
    offline: bool,
    /// Refuse the chunk at this offset with this code.
    refuse_chunk: Option<(u64, ErrorCode)>,
    /// Apply the chunk at this offset, then lose the answer (once).
    lose_answer_at: Option<u64>,
    /// The card's verification fails with this code.
    verify_fails: Option<&'static str>,
}

/// A card serving the upload routes from memory (SEAM-17 §3.14.2 shapes), logging every call it receives. WP-D1-02
/// task 6: [`core_upgrade::CoreCard`] adds its HELLO and the `S/config` and `S/upgrades` routes (SEAM-17 §3.15, §3.22).
#[derive(Default)]
struct Card {
    script: Mutex<Script>,
    keys: Mutex<HashMap<String, String>>,
    sessions: Mutex<HashMap<String, CardSession>>,
    calls: Mutex<Vec<(String, String)>>,
    core: Mutex<core_upgrade::CoreCard>,
    /// WP-D1-02 task 5: the `S/plugin-installations` and `/v1/operations` half ([`install::InstallCard`]).
    inst: Mutex<install::InstallCard>,
    /// S1.10 slice 2: the `S/service-upgrades` half ([`service_upgrade::SvcCard`]).
    svc: Mutex<service_upgrade::SvcCard>,
}

impl Card {
    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn view(id: &str, s: &CardSession, failure: Option<&str>) -> serde_json::Value {
        let received: Vec<_> = s
            .received
            .iter()
            .map(|(a, b)| serde_json::json!({"start": a, "end": b}))
            .collect();
        let mut v = serde_json::json!({
            "upload_id": id, "state": s.state, "received": received, "max_chunk_bytes": 262_144,
        });
        if let Some(code) = failure {
            v["failure"] = serde_json::json!({"code": code, "detail": "scripted"});
        }
        v
    }
}

fn answer(status: u16, v: &serde_json::Value) -> ChannelResponse {
    ChannelResponse {
        request_id: RequestId::generate(&mut entropy()).unwrap(),
        http_status: status,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Inline(serde_json::to_vec(v).unwrap()),
        critical_keys: Vec::new(),
    }
}

fn refusal(code: ErrorCode) -> ChannelResponse {
    let entry = registry::lookup(code).unwrap();
    ChannelResponse {
        request_id: RequestId::generate(&mut entropy()).unwrap(),
        http_status: http_status_for(entry),
        error: Some(ErrorStatus {
            code: code.get(),
            kind: u32::from(entry.kind().to_wire()),
            retry: u32::from(entry.retry().to_wire()),
            effect: u32::from(entry.effect().to_wire()),
            ..ErrorStatus::default()
        }),
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
}

impl CardLink for Card {
    fn is_live(&self, _node: &str) -> bool {
        !self.script.lock().unwrap().offline
    }

    fn observed(&self, _node: &str) -> Option<Observed> {
        if self.script.lock().unwrap().offline {
            return None;
        }
        Some(self.core.lock().unwrap().hello())
    }

    #[allow(clippy::too_many_lines)]
    fn call(
        &self,
        node: &str,
        op: HttpOp,
    ) -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode> {
        if self.script.lock().unwrap().offline {
            return Err(con::CON_CHANNEL_DISCONNECTED);
        }
        self.calls
            .lock()
            .unwrap()
            .push((op.method.name().to_owned(), op.path.clone()));
        if install::is_route(&op.path) {
            return Ok(self.install_route(&op));
        }
        if service_upgrade::is_route(&op.path) {
            return Ok(self.service_route(node, &op));
        }
        if !op.path.starts_with(UPLOADS_PATH) {
            return Ok(self.core_route(node, &op));
        }
        let (tx, rx) = oneshot::channel();
        let mut sessions = self.sessions.lock().unwrap();
        let rest = op.path.strip_prefix(UPLOADS_PATH).unwrap_or_default();
        let resp = match (op.method.name(), rest) {
            ("POST", "") => {
                let key = op.operation_key.clone().unwrap();
                let mut keys = self.keys.lock().unwrap();
                let id = keys
                    .entry(key)
                    .or_insert_with(|| PackageUploadId::generate(&mut entropy()).unwrap().to_text())
                    .clone();
                let r: serde_json::Value = serde_json::from_slice(&op.body).unwrap();
                let s = sessions.entry(id.clone()).or_insert_with(|| CardSession {
                    total: r["total_size"].as_u64().unwrap(),
                    received: Vec::new(),
                    state: "open",
                    digest: r["expected_digest"].as_str().unwrap().to_owned(),
                    kind: r["artifact_kind"].as_str().unwrap().to_owned(),
                });
                answer(201, &Card::view(&id, s, None))
            }
            (m, r) => {
                let r = r.strip_prefix('/').unwrap();
                let (id, tail) = r.split_once('/').unwrap_or((r, ""));
                let failure = self.script.lock().unwrap().verify_fails;
                let Some(s) = sessions.get_mut(id) else {
                    let _ = tx.send(refusal(err::ERR_CONCEALED_NOT_FOUND));
                    return Ok(rx);
                };
                match (m, tail) {
                    ("GET", "") => answer(
                        200,
                        &Card::view(id, s, failure.filter(|_| s.state == "failed")),
                    ),
                    ("DELETE", "") => {
                        s.state = "aborted";
                        answer(200, &Card::view(id, s, None))
                    }
                    ("POST", "complete") => {
                        s.state = if failure.is_some() {
                            "failed"
                        } else {
                            "verified"
                        };
                        answer(202, &Card::view(id, s, None))
                    }
                    ("PUT", t) => {
                        let off: u64 = t.strip_prefix("chunks/").unwrap().parse().unwrap();
                        let sha = op
                            .headers
                            .iter()
                            .find(|(h, _)| *h == RequestHeader::ChunkSha256)
                            .map(|(_, v)| v.clone())
                            .unwrap();
                        assert_eq!(sha, hex(digest(&SHA256, &op.body).as_ref()), "chunk digest");
                        let mut script = self.script.lock().unwrap();
                        if let Some((at, code)) = script.refuse_chunk
                            && at == off
                        {
                            let _ = tx.send(refusal(code));
                            return Ok(rx);
                        }
                        let end = off + u64::try_from(op.body.len()).unwrap();
                        assert!(end <= s.total);
                        // merged as the card does: contiguous ranges from 0
                        match s.received.last_mut() {
                            Some(last) if last.1 == off => last.1 = end,
                            _ => s.received.push((off, end)),
                        }
                        if script.lose_answer_at == Some(off) {
                            script.lose_answer_at = None;
                            // the card applied the chunk; its answer never arrives (the sender is dropped)
                            return Ok(rx);
                        }
                        answer(200, &Card::view(id, s, None))
                    }
                    _ => refusal(err::ERR_CONCEALED_NOT_FOUND),
                }
            }
        };
        let _ = tx.send(resp);
        Ok(rx)
    }
}

fn create(c: &Console, who: &str, key: &str, b: &[u8]) -> Answer {
    create_blocking(c, who, None, key, b)
}

/// DENY: a read-only administrator is refused before anything (no job, no call); a role taken away after create fails
/// the card `AUZ_DENIED` before any call. ALLOW: an admin's job stages the artifact in three chunks, `completed`.
#[test]
fn deploy_rights_deny_a_read_only_administrator_and_allow_an_admin() {
    let (d, c, admin) = served("jobs-rights");
    let nd = node(0x51);
    seed(
        &c,
        vec![Rec::Device(device(
            &nd,
            &["observe", "packages"],
            "registered",
        ))],
    );
    let nvx = bytes(1);
    let e = cache(&c, &nvx);
    let card = Card::default();
    let p = PrincipalId::parse_text(&admin).unwrap();

    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    let code = refused(create(
        &c,
        &admin,
        "ik_rights_000000000001",
        &body(&e.artifact, &[&nd]),
    ));
    assert_eq!(code, auz::AUZ_DENIED);
    assert_eq!(jobs(&c), 0, "a refused caller records no job");
    rt().block_on(step(&c, &card));
    assert!(card.calls().is_empty(), "nothing reaches the card");

    c.store().set_role(p, ConsoleRole::Admin).unwrap();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_rights_000000000002",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    assert_eq!(
        (v["state"].as_str(), v["devices"][0]["state"].as_str()),
        (Some("created"), Some("desired"))
    );
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("staged", None),
        "{r:?}"
    );
    assert_eq!(r.verified_bytes, u64::try_from(SIZE).unwrap());
    assert_eq!(job_state(&c, &dj), "completed");
    let puts: Vec<_> = card
        .calls()
        .into_iter()
        .filter(|(m, _)| m == "PUT")
        .collect();
    assert_eq!(
        puts.len(),
        SIZE.div_ceil(usize::try_from(CHUNK_BYTES).unwrap())
    );

    // DENY at execution: the creator lost console:jobs.run after create; the card is never called
    let card2 = Card::default();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_rights_000000000003",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj2 = v["deployment_job_id"].as_str().unwrap().to_owned();
    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    rt().block_on(step(&c, &card2));
    let r = rollout(&c, &dj2);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("AUZ_DENIED"))
    );
    assert_eq!(job_state(&c, &dj2), "failed");
    assert!(card2.calls().is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a card without `packages` delegated (`CON_ACTION_NOT_DELEGATED`), an unknown card and a revoked one
/// (`CON_TARGET_INELIGIBLE`), each with no job recorded. ALLOW: the delegated card's job is recorded `created`.
#[test]
fn a_card_without_packages_delegated_is_refused_and_a_delegated_one_is_allowed() {
    let (d, c, admin) = served("jobs-delegated");
    let (plain, revoked, good, unknown) = (node(0x61), node(0x62), node(0x63), node(0x64));
    seed(
        &c,
        vec![
            Rec::Device(device(&plain, &["observe"], "registered")),
            Rec::Device(device(&revoked, &["observe", "packages"], "revoked")),
            Rec::Device(device(&good, &["observe", "packages"], "registered")),
        ],
    );
    let e = cache(&c, &bytes(2));
    for (n, want) in [
        (&plain, con::CON_ACTION_NOT_DELEGATED),
        (&revoked, con::CON_TARGET_INELIGIBLE),
        (&unknown, con::CON_TARGET_INELIGIBLE),
    ] {
        let code = refused(create(
            &c,
            &admin,
            &format!("ik_deleg_{n}"),
            &body(&e.artifact, &[n]),
        ));
        assert_eq!(code, want, "{n}");
    }
    assert_eq!(jobs(&c), 0);
    let v = ok(
        create(
            &c,
            &admin,
            "ik_deleg_00000000000ok",
            &body(&e.artifact, &[&good]),
        ),
        201,
    );
    assert_eq!(v["state"], "created");
    assert_eq!(jobs(&c), 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: no cache entry, and cached bytes that no longer hash to the entry (at create, and changed after create), are
/// each recorded `failed`, never `desired`, and the card gets no reserve. ALLOW: the untouched entry stages.
#[test]
fn an_uncached_digest_or_tampered_bytes_is_recorded_failed_with_no_reserve() {
    let (d, c, admin) = served("jobs-digest");
    let nd = node(0x71);
    seed(
        &c,
        vec![Rec::Device(device(&nd, &["packages"], "registered"))],
    );
    let card = Card::default();

    let missing = format!("sha256:{}", "ab".repeat(32));
    let v = ok(
        create(&c, &admin, "ik_digest_00000000001", &body(&missing, &[&nd])),
        201,
    );
    assert_eq!(v["state"], "failed");
    assert_eq!(v["devices"][0]["state"], "failed");
    assert_eq!(v["devices"][0]["error_code"], "CON_ARTIFACT_UNVERIFIED");

    let nvx = bytes(3);
    let e = cache(&c, &nvx);
    let file = c.packages.cache_file(&e.artifact).unwrap();
    let mut bad = nvx.clone();
    bad[100] ^= 1;
    std::fs::write(&file, &bad).unwrap();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_digest_00000000002",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    assert_eq!(
        (v["state"].as_str(), v["devices"][0]["error_code"].as_str()),
        (Some("failed"), Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
    );

    // ALLOW: the right bytes back, a job that would stage...
    std::fs::write(&file, &nvx).unwrap();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_digest_00000000003",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    assert_eq!(v["state"], "created");
    // ...DENY: the bytes change before the executor sends anything: failed, no reserve
    std::fs::write(&file, &bad).unwrap();
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("DEP_ARTIFACT_DIGEST_MISMATCH"))
    );
    assert!(
        card.calls().is_empty(),
        "no reserve, no chunk: {:?}",
        card.calls()
    );

    // ALLOW: restored, a new job stages
    std::fs::write(&file, &nvx).unwrap();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_digest_00000000004",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    rt().block_on(step(&c, &card));
    assert_eq!(rollout(&c, &dj).state, "staged");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a recorded precheck with a failed step, a step that never ran, or a signature not verified for the role is
/// refused (`failed`, nothing sent); a production console refuses a development artifact `CON_UNSIGNED_REJECTED`.
/// Steps 5-8 are never re-decided. ALLOW: a verified precheck stages.
#[test]
fn a_precheck_that_is_not_verified_is_recorded_failed_and_a_verified_one_stages() {
    let (d, c, admin) = served("jobs-precheck");
    let nd = node(0x81);
    seed(
        &c,
        vec![Rec::Device(device(&nd, &["packages"], "registered"))],
    );
    let card = Card::default();
    let good = cache(&c, &bytes(4));

    // the pure rule: PDK ALLOW for a development entry, production DENY for the same, production ALLOW for a signed one
    assert_eq!(precheck_refusal(&good, true), None);
    assert_eq!(
        precheck_refusal(&good, false),
        Some(con::CON_UNSIGNED_REJECTED)
    );
    let mut signed = good.clone();
    signed.precheck.signature_status = "verified".to_owned();
    signed.precheck.development_only = false;
    signed.visibility = "global_admitted".to_owned();
    signed
        .precheck
        .steps
        .iter_mut()
        .filter(|s| s.step == 12 || s.step == 13)
        .for_each(|s| "pass".clone_into(&mut s.result));
    assert_eq!(precheck_refusal(&signed, false), None);
    // a step the card decides is never re-decided, whatever it says
    let mut five = signed.clone();
    "fail".clone_into(
        &mut five
            .precheck
            .steps
            .iter_mut()
            .find(|s| s.step == 5)
            .unwrap()
            .result,
    );
    assert_eq!(
        precheck_refusal(&five, false),
        Some(con::CON_ARTIFACT_UNVERIFIED),
        "a recorded fail is still a fail"
    );
    let mut card_steps = signed.clone();
    "not_evaluated".clone_into(
        &mut card_steps
            .precheck
            .steps
            .iter_mut()
            .find(|s| s.step == 6)
            .unwrap()
            .result,
    );
    assert_eq!(precheck_refusal(&card_steps, false), None);

    // DENY through create: each variant of the entry is recorded failed with nothing sent
    let variants: [Variant; 3] = [
        (
            "failed step 10",
            Box::new(|e: &mut CacheEntry| {
                let s = e.precheck.steps.iter_mut().find(|s| s.step == 10).unwrap();
                "fail".clone_into(&mut s.result);
                s.code = Some("DEP_SIGNATURE_REQUIRED".to_owned());
            }),
        ),
        (
            "step 3 never ran",
            Box::new(|e: &mut CacheEntry| {
                e.precheck.steps.retain(|s| s.step != 3);
            }),
        ),
        (
            "signature unverified",
            Box::new(|e: &mut CacheEntry| {
                "unverified".clone_into(&mut e.precheck.signature_status);
            }),
        ),
    ];
    for (i, (what, change)) in variants.iter().enumerate() {
        let mut e = good.clone();
        change(&mut e);
        seed(&c, vec![Rec::Cache(e.clone())]);
        let v = ok(
            create(
                &c,
                &admin,
                &format!("ik_precheck_0000000{i:03}"),
                &body(&e.artifact, &[&nd]),
            ),
            201,
        );
        assert_eq!(
            (v["state"].as_str(), v["devices"][0]["error_code"].as_str()),
            (Some("failed"), Some("CON_ARTIFACT_UNVERIFIED")),
            "{what}"
        );
    }
    rt().block_on(step(&c, &card));
    assert!(card.calls().is_empty());

    // ALLOW: the verified entry again
    seed(&c, vec![Rec::Cache(good.clone())]);
    let v = ok(
        create(
            &c,
            &admin,
            "ik_precheck_00000000ok",
            &body(&good.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    rt().block_on(step(&c, &card));
    assert_eq!(rollout(&c, &dj).state, "staged");
    let _ = std::fs::remove_dir_all(&d);
}

/// A card refusal mid-transfer fails the card and the job with the card's code, and the session is deleted; a card
/// whose own verification fails fails with its code. Neither is ever staged.
#[test]
fn a_card_refusal_mid_transfer_fails_the_job_with_the_cards_code() {
    let (d, c, admin) = served("jobs-refusal");
    let nd = node(0x91);
    seed(
        &c,
        vec![Rec::Device(device(&nd, &["packages"], "registered"))],
    );
    let e = cache(&c, &bytes(5));
    let card = Card::default();
    card.script.lock().unwrap().refuse_chunk =
        Some((CHUNK_BYTES, dep::DEP_ARTIFACT_LAYOUT_INVALID));
    let v = ok(
        create(
            &c,
            &admin,
            "ik_refusal_0000000001",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("DEP_ARTIFACT_LAYOUT_INVALID"))
    );
    assert_eq!(
        r.verified_bytes, CHUNK_BYTES,
        "the first chunk was acknowledged"
    );
    assert_eq!(job_state(&c, &dj), "failed");
    assert!(
        card.calls().iter().any(|(m, _)| m == "DELETE"),
        "the session is released"
    );

    let card = Card::default();
    card.script.lock().unwrap().verify_fails = Some("DEP_SIGNATURE_REQUIRED");
    let v = ok(
        create(
            &c,
            &admin,
            "ik_refusal_0000000002",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("failed", Some("DEP_SIGNATURE_REQUIRED"))
    );
    assert_eq!(job_state(&c, &dj), "failed");
    let _ = std::fs::remove_dir_all(&d);
}

/// No live session waits `channel_unavailable` with nothing sent. A lost answer mid-transfer is `waiting` with
/// `ERR_OUTCOME_UNKNOWN`, the job still `running` (never staged or completed); the next pass replays the reserve, reads
/// the card's ranges and sends only the missing chunk, then stages.
#[test]
fn a_channel_drop_mid_transfer_is_outcome_unknown_and_resumes_by_offset() {
    let (d, c, admin) = served("jobs-drop");
    let nd = node(0xA1);
    seed(
        &c,
        vec![Rec::Device(device(&nd, &["packages"], "registered"))],
    );
    let e = cache(&c, &bytes(6));
    let card = Card::default();
    card.script.lock().unwrap().offline = true;
    let v = ok(
        create(
            &c,
            &admin,
            "ik_drop_00000000000001",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        ("waiting", Some("channel_unavailable"), None)
    );
    assert!(card.calls().is_empty());

    {
        let mut s = card.script.lock().unwrap();
        s.offline = false;
        s.lose_answer_at = Some(CHUNK_BYTES);
    }
    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (
            r.state.as_str(),
            r.wait_reason.as_deref(),
            r.error_code.as_deref()
        ),
        (
            "waiting",
            Some("channel_unavailable"),
            Some("ERR_OUTCOME_UNKNOWN")
        )
    );
    assert_eq!(
        job_state(&c, &dj),
        "running",
        "an unknown outcome is never success"
    );

    rt().block_on(step(&c, &card));
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.error_code.as_deref()),
        ("staged", None),
        "{r:?}"
    );
    assert_eq!(job_state(&c, &dj), "completed");
    let calls = card.calls();
    let reserves = calls
        .iter()
        .filter(|(m, p)| m == "POST" && p == UPLOADS_PATH)
        .count();
    assert_eq!(reserves, 2, "the reserve was replayed under its key");
    let mut puts: Vec<_> = calls
        .iter()
        .filter(|(m, _)| m == "PUT")
        .map(|(_, p)| p.clone())
        .collect();
    let n = puts.len();
    puts.sort();
    puts.dedup();
    assert_eq!(n, puts.len(), "no chunk was sent twice: {calls:?}");
    assert_eq!(n, 3);
    assert_eq!(card.sessions.lock().unwrap().len(), 1, "one card session");
    let _ = std::fs::remove_dir_all(&d);
}

/// A replay answers the same job; another body under the key is refused; bodies outside the slice are refused with
/// nothing recorded; the job and its rollout survive a store reopen; the views list and show it.
#[test]
fn a_replay_answers_the_same_job_and_the_job_survives_a_reopen() {
    let (d, c, admin) = served("jobs-replay");
    let (nd, other) = (node(0xB1), node(0xB2));
    seed(
        &c,
        vec![
            Rec::Device(device(&nd, &["packages"], "registered")),
            Rec::Device(device(&other, &["packages"], "registered")),
        ],
    );
    let e = cache(&c, &bytes(7));
    let first = ok(
        create(
            &c,
            &admin,
            "ik_replay_000000000001",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    let again = ok(
        create(
            &c,
            &admin,
            "ik_replay_000000000001",
            &body(&e.artifact, &[&nd]),
        ),
        201,
    );
    assert_eq!(first["deployment_job_id"], again["deployment_job_id"]);
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_replay_000000000001",
            &body(&e.artifact, &[&other])
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    for (b, want) in [
        (body(&e.artifact, &[&nd, &other]), err::ERR_UNSUPPORTED),
        (
            serde_json::to_vec(&serde_json::json!({"artifact": e.artifact, "targets": {"devices": [nd]}, "action": "uninstall"})).unwrap(),
            err::ERR_UNSUPPORTED,
        ),
        (
            serde_json::to_vec(&serde_json::json!({"artifact": e.artifact, "targets": {"devices": [nd]}, "action": "install"})).unwrap(),
            mgt::MGT_FIELD_INVALID,
        ),
        (body("sha256:XYZ", &[&nd]), err::ERR_MALFORMED_MESSAGE),
        (body(&e.artifact, &["nd_not-an-id"]), err::ERR_MALFORMED_MESSAGE),
        (b"[]".to_vec(), err::ERR_MALFORMED_MESSAGE),
    ] {
        assert_eq!(refused(create(&c, &admin, "ik_replay_000000000009", &b)), want);
    }
    assert_eq!(jobs(&c), 1);
    let dj = first["deployment_job_id"].as_str().unwrap().to_owned();
    assert_eq!(ok(list(&c), 200)["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok(get(&c, &dj), 200)["deployment_job_id"].as_str(),
        Some(dj.as_str())
    );
    assert_eq!(
        ok(devices(&c, &dj), 200)["items"][0]["node_id"].as_str(),
        Some(nd.as_str())
    );
    assert_eq!(refused(get(&c, "dj_nope")), err::ERR_CONCEALED_NOT_FOUND);
    drop(c);
    let s = crate::store::ConsoleStore::open(&d).unwrap();
    let (j, r) = s
        .read(|e: &Enrollment| (e.jobs.clone(), e.rollouts.clone()))
        .unwrap();
    assert_eq!((j.len(), r.len()), (1, 1));
    assert_eq!(
        (j[0].id.as_str(), r[0].state.as_str()),
        (dj.as_str(), "desired")
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn job_paths_parse() {
    assert_eq!(path(DEPLOYMENT_JOBS_PATH), Some(JobPath::Collection));
    assert_eq!(
        path("/v1/system/deployment-jobs/dj_x"),
        Some(JobPath::Item("dj_x"))
    );
    assert_eq!(
        path("/v1/system/deployment-jobs/dj_x/devices"),
        Some(JobPath::Devices("dj_x"))
    );
    for t in [
        "/v1/system/deployment-jobs/",
        "/v1/system/deployment-jobs/dj_x/other",
        "/v1/system/deployment-jobs//devices",
        "/v1/system/deployment-jobsx",
    ] {
        assert_eq!(path(t), None, "{t}");
    }
}

mod core_upgrade;
mod groups_eligibility;
mod install;
mod profile;
mod roles;
mod service_upgrade;
