//! WP-D1-14 slice 8, end to end over loopback TLS: `S/deployment-jobs` (SEAM-23 §3.18, §11; nv-stx3's ruling of 8
//! November 2026).
//!
//! - DENY, each writing no job, no rollout and no C1 record:
//!   - a `console.read-only` session's create is 403 `AUZ_DENIED`, and so is its `GET …/{dj}` (`console:jobs.run`);
//!   - no `Idempotency-Key` is `ERR_IDEMPOTENCY_KEY_REQUIRED`;
//!   - an artifact not in the cache, or one whose precheck failed a step, is `CON_ARTIFACT_UNVERIFIED`;
//!   - an action other than `stage`, and a `groups` selector, are `ERR_FEATURE_PLANNED`;
//!   - 65 targets are `ERR_LIMIT_EXCEEDED` (never truncated); a repeated target is `ERR_MALFORMED_MESSAGE`;
//!   - targets that are all excluded are `CON_TARGET_INELIGIBLE`;
//!   - the same key with another body is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - ALLOW: `console.admin` creates a stage job over four devices. One is included; one that did not delegate
//!   `packages` is excluded `not_delegated`; a revoked and an unknown one are excluded `not_registered`. The included
//!   card has no channel, so its rollout is `waiting` / `channel_unavailable`. A replay answers the same job. List,
//!   show and devices read it back, and a `console.read-only` session reads the devices (`console:jobs.read`). The store
//!   holds the job, one rollout, the cache entry pinned by the job and one `con.job.created` C1 record (action 26, the
//!   administrator, details 1 included and 3 excluded), all across a reopen.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_telemetry::audit::kinds::CON_JOB_CREATED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::{NodeId, PrincipalId};

use super::dev::device;
use super::enroll::{get, val};
use super::{PASSWORD, ask, client, code, login};
use crate::store::tests::scratch;
use crate::store::{
    CacheEntry, CacheStep, ConsoleRole, ConsoleStore, CorePrecheck, Enrollment, Rec,
    RegisteredDevice, TxnError,
};
use crate::{TLS_CERT_FILE, init, prepare};

const JOBS: &str = "/v1/system/deployment-jobs";
const GOOD: &str = "sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const FAILED: &str = "sha256:f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0";
const MISSING: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

fn entry(artifact: &str, failed: bool) -> CacheEntry {
    let step = |step: u8, result: &str| CacheStep {
        step,
        result: result.to_owned(),
        code: (result == "fail").then(|| "DEP_ARTIFACT_DIGEST_MISMATCH".to_owned()),
    };
    CacheEntry {
        artifact: artifact.to_owned(),
        stream_sha256: "22".repeat(32),
        size: 4096,
        // a plugin: the packages group (a core artifact needs core_upgrade, SEAM-17 §3.14 ByArtifactKind)
        kind: "plugin".to_owned(),
        package_id: "nv-stx-core".to_owned(),
        release_id: "rl_test".to_owned(),
        version: "0.1.0".to_owned(),
        precheck: CorePrecheck {
            signature_status: "unsigned".to_owned(),
            provenance_status: "unverified".to_owned(),
            development_only: true,
            trust_generation: 0,
            verified_at_unix_ms: 1,
            steps: vec![
                step(2, if failed { "fail" } else { "pass" }),
                step(5, "not_evaluated"),
            ],
        },
        visibility: "development".to_owned(),
        pinned_by: Vec::new(),
        source: "upload".to_owned(),
        uploaded_by: "pr_test".to_owned(),
        imported_at_unix_ms: 1,
        quarantined: false,
        last_used_at_unix_ms: 1,
    }
}

fn create(auth: &str, key: Option<&str>, body: &serde_json::Value) -> String {
    let body = body.to_string();
    let key = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
    format!(
        "POST {JOBS} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {auth}\r\n{key}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn stage(artifact: &str, devices: &[&str]) -> serde_json::Value {
    serde_json::json!({ "artifact": artifact, "action": "stage", "targets": { "devices": devices } })
}

/// The `con.job.created` C1 records: (action, principal, targets, excluded).
fn job_records(e: &Enrollment) -> Vec<(u32, Option<String>, u32, u32)> {
    let views = crate::store::tests::c1_view(e);
    e.c1.iter()
        .zip(views)
        .filter_map(|(r, v)| {
            let d = nv_stx_telemetry::audit::decode(&r.event).expect("a C1 event decodes");
            let ev = d.event();
            if ev.kind_code != CON_JOB_CREATED {
                return None;
            }
            let Some(Details::ConJobCreated(x)) =
                ev.details.as_ref().and_then(|x| x.details.clone())
            else {
                panic!("con.job.created without its details");
            };
            assert_eq!((x.action, x.artifact.len(), x.job.len()), (1, 32, 16));
            Some((v.action, v.principal, x.targets, x.excluded))
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_stage_job_freezes_its_targets_and_is_recorded_and_only_its_devices_are_a_read() {
    let d = scratch("jobs");
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let node = |b: u8| NodeId::from_bytes([b; 16]).unwrap().to_text();
    let (a, observer, revoked, unknown) = (node(0x61), node(0x62), node(0x63), node(0x64));
    {
        let s = ConsoleStore::open(&d).unwrap();
        let seeded: Result<(), TxnError<()>> = s.transact(|_| {
            Ok((
                vec![
                    Rec::Device(device(&a, &["observe", "packages"])),
                    Rec::Device(device(&observer, &["observe"])),
                    Rec::Device(RegisteredDevice {
                        state: crate::api::channel::REVOKED.to_owned(),
                        ..device(&revoked, &["packages"])
                    }),
                    Rec::Cache(entry(GOOD, false)),
                    Rec::Cache(entry(FAILED, true)),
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
    let mut job = String::new();
    let mut admin_id = String::new();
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
        admin_id = principal.to_text();
        let nothing = |why: &str| {
            let (jobs, rollouts, records) = held
                .store()
                .read(|e| (e.jobs.len(), e.rollouts.len(), job_records(e).len()))
                .unwrap();
            assert_eq!((jobs, rollouts, records), (0, 0, 0), "{why} wrote something");
        };
        let all = [a.as_str(), observer.as_str(), revoked.as_str(), unknown.as_str()];

        // DENY: a read-only administrator cannot create a job (console:jobs.run is not a read)
        held.store().set_role(principal, ConsoleRole::ReadOnly).unwrap();
        let (st, body) = ask(create(&admin, Some("ik_test_job_0000001"), &stage(GOOD, &all)))
            .await
            .unwrap();
        assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        nothing("a read-only create");
        held.store().set_role(principal, ConsoleRole::Admin).unwrap();

        // DENY: each refusal writes nothing
        let refused = [
            (None, stage(GOOD, &all), "ERR_IDEMPOTENCY_KEY_REQUIRED"),
            (Some("ik_test_job_0000002"), stage(MISSING, &all), "CON_ARTIFACT_UNVERIFIED"),
            (Some("ik_test_job_0000003"), stage(FAILED, &all), "CON_ARTIFACT_UNVERIFIED"),
            (
                Some("ik_test_job_0000004"),
                serde_json::json!({"artifact": GOOD, "action": "install", "targets": {"devices": [a]}}),
                "ERR_FEATURE_PLANNED",
            ),
            (
                Some("ik_test_job_0000005"),
                serde_json::json!({"artifact": GOOD, "action": "stage", "targets": {"devices": [a], "groups": ["dg_x"]}}),
                "ERR_FEATURE_PLANNED",
            ),
            (
                Some("ik_test_job_0000006"),
                stage(GOOD, &(1..=65u8).map(node).collect::<Vec<_>>().iter().map(String::as_str).collect::<Vec<_>>()),
                "ERR_LIMIT_EXCEEDED",
            ),
            (Some("ik_test_job_0000007"), stage(GOOD, &[a.as_str(), a.as_str()]), "ERR_MALFORMED_MESSAGE"),
            (
                Some("ik_test_job_0000008"),
                stage(GOOD, &[observer.as_str(), revoked.as_str(), unknown.as_str()]),
                "CON_TARGET_INELIGIBLE",
            ),
        ];
        for (key, req, want) in refused {
            let (st, body) = ask(create(&admin, key, &req)).await.unwrap();
            assert!(st >= 400, "{want}: {st} {body}");
            assert_eq!(code(&body), want, "{body}");
            nothing(want);
        }

        // ALLOW: one included, three excluded with their reasons
        let req = stage(GOOD, &all);
        let (st, body) = ask(create(&admin, Some("ik_test_job_0000009"), &req)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        job = v["id"].as_str().unwrap().to_owned();
        assert!(job.starts_with("dj_"), "{body}");
        assert_eq!(
            (
                v["artifact"].clone(),
                v["artifact_kind"].clone(),
                v["action"].clone(),
                v["state"].clone(),
                v["created_by"].clone(),
                v["targets"].clone(),
                v["counts"].clone(),
            ),
            (
                serde_json::json!(GOOD),
                serde_json::json!("plugin"),
                serde_json::json!("stage"),
                serde_json::json!("created"),
                serde_json::json!(admin_id),
                serde_json::json!([{"node_id": a, "group_index": 0}]),
                serde_json::json!({"desired": 0, "waiting": 1, "downloading": 0, "verifying": 0, "staged": 0, "failed": 0}),
            ),
            "{body}"
        );
        let excluded: Vec<(String, String)> = v["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                assert_eq!(x["code"], "CON_TARGET_INELIGIBLE");
                (x["node_id"].as_str().unwrap().to_owned(), x["reason"].as_str().unwrap().to_owned())
            })
            .collect();
        assert_eq!(
            excluded,
            vec![
                (observer.clone(), "not_delegated".to_owned()),
                (revoked.clone(), "not_registered".to_owned()),
                (unknown.clone(), "not_registered".to_owned()),
            ]
        );
        // a replay answers the same job; the same key with another body is refused
        let (st, body) = ask(create(&admin, Some("ik_test_job_0000009"), &req)).await.unwrap();
        assert_eq!((st, val(&body)["id"].as_str()), (201, Some(job.as_str())), "{body}");
        let (st, body) = ask(create(&admin, Some("ik_test_job_0000009"), &stage(GOOD, &[a.as_str()])))
            .await
            .unwrap();
        assert!(st >= 400, "{st} {body}");
        assert_eq!(code(&body), "ERR_IDEMPOTENCY_KEY_REUSED", "{body}");

        // read back: list, show, devices
        let (st, body) = ask(get(JOBS, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{body}");
        assert_eq!(items[0]["id"], serde_json::json!(job));
        let (st, body) = ask(get(&format!("{JOBS}/{job}"), Some(&admin))).await.unwrap();
        assert_eq!((st, val(&body)["id"].as_str()), (200, Some(job.as_str())), "{body}");
        let devices = format!("{JOBS}/{job}/devices");
        let (st, body) = ask(get(&devices, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = val(&body)["items"].clone();
        assert_eq!(items.as_array().unwrap().len(), 1, "{body}");
        assert_eq!(
            (
                items[0]["node_id"].clone(),
                items[0]["state"].clone(),
                items[0]["wait_reason"].clone(),
                items[0]["attempt"].clone()
            ),
            (
                serde_json::json!(a),
                serde_json::json!("waiting"),
                serde_json::json!("channel_unavailable"),
                serde_json::json!(0)
            ),
            "{body}"
        );
        let unknown_job = format!("{JOBS}/dj_{}", "a".repeat(26));
        let (st, body) = ask(get(&unknown_job, Some(&admin))).await.unwrap();
        assert_eq!(st, 404, "{body}");

        // ALLOW: a read-only session reads the per-card states (console:jobs.read) ...
        held.store().set_role(principal, ConsoleRole::ReadOnly).unwrap();
        let (st, body) = ask(get(&devices, Some(&admin))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        // ... and DENY: not the job itself, nor the list (console:jobs.run)
        for path in [format!("{JOBS}/{job}"), JOBS.to_owned()] {
            let (st, body) = ask(get(&path, Some(&admin))).await.unwrap();
            assert_eq!((st, code(&body).as_str()), (403, "AUZ_DENIED"), "{path}: {body}");
        }
        held.store().set_role(principal, ConsoleRole::Admin).unwrap();
        server.abort();
    });

    // the store, reopened: the job, its one rollout, the pinned cache entry and one C1 record
    let s = ConsoleStore::open(&d).unwrap();
    let (jobs, rollouts, pinned, records) = s
        .read(|e| {
            (
                e.jobs
                    .iter()
                    .map(|j| (j.id.clone(), j.targets.len(), j.excluded.len()))
                    .collect::<Vec<_>>(),
                e.rollouts
                    .iter()
                    .map(|r| (r.job.clone(), r.node_id.clone(), r.state.clone()))
                    .collect::<Vec<_>>(),
                e.cache
                    .iter()
                    .find(|c| c.artifact == GOOD)
                    .map(|c| c.pinned_by.clone()),
                job_records(e),
            )
        })
        .unwrap();
    assert_eq!(jobs, vec![(job.clone(), 1, 3)]);
    assert_eq!(rollouts, vec![(job.clone(), a, "waiting".to_owned())]);
    assert_eq!(pinned, Some(vec![job]));
    assert_eq!(records, vec![(26, Some(admin_id), 1, 3)]);
}
