//! WP-D1-02 task 8: profile deployment, a pinned set of provider digests installed on one card in dependency order,
//! nothing auto-installed ([`crate::api::profile`]), against the card double of [`super::install`]. The cached
//! artifacts are real containers whose manifests declare their dependencies by digest. Each DENY has its ALLOW beside
//! it.
//!
//! - Order: B depends on A; a request listing [B, A] installs A first (one install job), creates B's job only once A's
//!   completed, and ends `completed` with exactly two jobs, the card asked to install A before B.
//! - Pinned set: a dependency outside the set (unknown to the console, or installed on the card already, or matched by
//!   digest under another kind) is `DEP_DEPENDENCY_MISSING` with nothing recorded (no profile, no job, no C1 record);
//!   the same members with the dependency pinned are accepted.
//! - Failure: A's install refused by the card fails the profile naming A's digest and the card's code; B's job is never
//!   created.
//! - Rights: a caller without `console:jobs.run` is `AUZ_DENIED` with nothing recorded; an admin's profile is accepted.
//! - Replay and restart: the same key and body answer the same profile, another body is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`; a console reopened mid-profile resumes it to `completed` without a second job for a
//!   step.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_errors::auz;
use nv_stx_package::manifest::Dependency;
use nv_stx_telemetry::audit::kinds::CON_JOB_CREATED;
use nv_stx_types::ArtifactKind;

use super::super::super::import::cache_tests::artifact_with;
use super::super::super::profile as pf;
use super::*;

/// The channel groups an installation job needs.
const ALL: [&str; 3] = ["observe", "packages", "installations"];

/// A registered card delegating every group an install needs.
fn card_at(c: &Console, b: u8) -> String {
    let nd = node(b);
    seed(c, vec![Rec::Device(device(&nd, &ALL, "registered"))]);
    nd
}

/// A cached provider whose manifest declares `deps`; its digest.
fn provider_with(c: &Console, deps: Vec<Dependency>) -> String {
    let (nvx, digest) = artifact_with(deps);
    cache_as(c, &nvx, &digest.to_string()).artifact
}

/// A cached provider depending on the providers `deps`; its digest.
fn provider(c: &Console, deps: &[&str]) -> String {
    provider_with(
        c,
        deps.iter()
            .map(|d| dependency(d, ArtifactKind::Provider))
            .collect(),
    )
}

fn dependency(digest: &str, kind: ArtifactKind) -> Dependency {
    Dependency {
        name: "dep".to_owned(),
        artifact_kind: kind,
        artifact_digest: digest.to_owned(),
    }
}

fn profile_body(nd: &str, installs: &[(&str, &str)]) -> Vec<u8> {
    let installs: Vec<serde_json::Value> = installs
        .iter()
        .map(|(a, t)| serde_json::json!({"artifact": a, "target_instance": t}))
        .collect();
    serde_json::to_vec(&serde_json::json!({"targets": {"devices": [nd]}, "installs": installs}))
        .unwrap()
}

fn create_profile(c: &Console, who: &str, key: &str, b: &[u8]) -> Answer {
    pf::create_blocking(c, who, None, key, b)
}

/// The registered code of a refusal, also of a rendered (field) problem.
fn code_of(a: Answer) -> String {
    match a {
        Answer::Problem(code, _) => code.name().unwrap().to_owned(),
        Answer::ProblemBody(_, b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            v["detail_code"].as_str().unwrap().to_owned()
        }
        Answer::Json(st, b) => panic!("{st}: {}", String::from_utf8_lossy(&b)),
        _ => panic!("no answer"),
    }
}

fn profiles(c: &Console) -> usize {
    c.store().read(|e: &Enrollment| e.profiles.len()).unwrap()
}

fn c1(c: &Console) -> usize {
    c.store().read(|e: &Enrollment| e.c1.len()).unwrap()
}

/// How many C1 `con.job.created` records the store holds.
fn job_records(c: &Console) -> usize {
    c.store()
        .read(|e: &Enrollment| {
            e.c1.iter()
                .filter(|r| {
                    nv_stx_telemetry::audit::decode(&r.event)
                        .unwrap()
                        .event()
                        .kind_code
                        == CON_JOB_CREATED
                })
                .count()
        })
        .unwrap()
}

fn view(c: &Console, id: &str) -> serde_json::Value {
    ok(pf::get(c, id), 200)
}

fn pass(c: &Arc<Console>, card: &Card) {
    rt().block_on(step(c, card));
}

/// Passes until the profile leaves `running` (at most `n`), checking after each that a later step's job exists only once
/// every earlier step's job completed (one step at a time).
fn run_profile(c: &Arc<Console>, card: &Card, id: &str, n: usize) -> serde_json::Value {
    for _ in 0..n {
        pass(c, card);
        let v = view(c, id);
        let steps = v["steps"].as_array().unwrap();
        for (k, s) in steps.iter().enumerate() {
            if !s["job"].is_null() {
                for before in &steps[..k] {
                    assert_eq!(before["job_state"], "completed", "{v}");
                }
            }
        }
        if v["state"] != "running" {
            return v;
        }
    }
    view(c, id)
}

/// The digests the card was asked to install, in order.
fn installs_sent(card: &Card) -> Vec<String> {
    card.inst
        .lock()
        .unwrap()
        .received
        .iter()
        .filter(|r| r.method == "POST")
        .map(|r| {
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            v["release"]["artifact_digest"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// ALLOW: B depends on A by digest; [B, A] is ordered A, B; the first step's job is an ordinary install of A (its
/// `InstallationCreate` at generation 0, one `con.job.created` record); B's job is created only after A's completed;
/// the profile ends `completed` with exactly two jobs, and the card installed A before B. A replay answers the same
/// profile and another body under the key is refused, nothing more recorded.
#[test]
fn a_profile_installs_its_dependency_first_and_completes_one_job_per_step() {
    let (d, c, admin) = served("profile-order");
    let nd = card_at(&c, 0xE1);
    let a = provider(&c, &[]);
    let b = provider(&c, &[&a]);
    let card = Card::default();
    let body = profile_body(&nd, &[(&b, "cp-024"), (&a, "cp-023")]);
    let v = ok(
        create_profile(&c, &admin, "ik_profile_order_000001", &body),
        201,
    );
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(v["state"], "running", "{v}");
    assert_eq!(v["device"], nd.as_str());
    assert_eq!(
        (
            v["steps"][0]["artifact"].as_str(),
            v["steps"][1]["artifact"].as_str()
        ),
        (Some(a.as_str()), Some(b.as_str())),
        "dependencies first"
    );
    assert!(v["steps"][1]["job"].is_null(), "{v}");
    let first = v["steps"][0]["job"].as_str().unwrap().to_owned();
    let j = c.store().read(|e: &Enrollment| e.jobs.clone()).unwrap();
    assert_eq!(j.len(), 1);
    assert_eq!(
        (
            j[0].id.as_str(),
            j[0].artifact.as_str(),
            j[0].action.as_str(),
            j[0].target_instance.as_deref(),
            j[0].expected_generation,
            j[0].state.as_str(),
        ),
        (
            first.as_str(),
            a.as_str(),
            "install",
            Some("cp-023"),
            Some(0),
            "created"
        )
    );
    assert_eq!(job_records(&c), 1, "the first job's con.job.created");

    // replay: the same profile; another body under the key is refused; nothing more recorded
    let again = ok(
        create_profile(&c, &admin, "ik_profile_order_000001", &body),
        201,
    );
    assert_eq!(again["id"], id.as_str());
    assert_eq!(
        code_of(create_profile(
            &c,
            &admin,
            "ik_profile_order_000001",
            &profile_body(&nd, &[(&a, "cp-023")]),
        )),
        "ERR_IDEMPOTENCY_KEY_REUSED"
    );
    assert_eq!((jobs(&c), profiles(&c)), (1, 1));

    let v = run_profile(&c, &card, &id, 10);
    assert_eq!(v["state"], "completed", "{v}");
    assert!(v["failed"].is_null(), "{v}");
    assert_eq!(v["steps"][1]["job_state"], "completed", "{v}");
    assert_eq!(jobs(&c), 2, "exactly one job per step");
    assert_eq!(job_records(&c), 2);
    assert_eq!(installs_sent(&card), vec![a.clone(), b.clone()]);
    // a settled profile is left alone
    pass(&c, &card);
    assert_eq!((jobs(&c), installs_sent(&card).len()), (2, 2));
    assert_eq!(ok(pf::list(&c), 200)["items"].as_array().unwrap().len(), 1);
    assert_eq!(code_of(pf::get(&c, "dj_nope")), "ERR_CONCEALED_NOT_FOUND");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY, nothing recorded (no profile, no job, no C1 record, nothing sent): a dependency the console does not know; a
/// dependency installed on the card already but not in the set (the set is pinned: nothing is assumed); a dependency
/// matched by digest under another kind; and the shape and member rules (a digest twice, no install, two devices, an
/// uncached member, a malformed digest). ALLOW: the same B with A pinned beside it is accepted.
#[test]
fn a_dependency_outside_the_pinned_set_refuses_the_profile_with_nothing_recorded() {
    let (d, c, admin) = served("profile-pinned");
    let nd = card_at(&c, 0xE2);
    let other = card_at(&c, 0xE3);
    let card = Card::default();
    let a = provider(&c, &[]);
    let b = provider(&c, &[&a]);
    let unknown = provider(&c, &[&format!("sha256:{}", "ab".repeat(32))]);
    let wrong_kind = provider_with(&c, vec![dependency(&a, ArtifactKind::Plugin)]);

    // A installed on the card by a profile of its own
    let v = ok(
        create_profile(
            &c,
            &admin,
            "ik_profile_pinned_00001",
            &profile_body(&nd, &[(&a, "cp-023")]),
        ),
        201,
    );
    let v = run_profile(&c, &card, v["id"].as_str().unwrap(), 6);
    assert_eq!(v["state"], "completed", "{v}");
    let (j0, p0, a0, sent0) = (jobs(&c), profiles(&c), c1(&c), card.calls().len());

    let uncached = format!("sha256:{}", "cd".repeat(32));
    for (n, body, want) in [
        (
            2,
            profile_body(&nd, &[(&unknown, "cp-025"), (&a, "cp-026")]),
            "DEP_DEPENDENCY_MISSING",
        ),
        // installed on the card, still not pinned
        (
            3,
            profile_body(&nd, &[(&b, "cp-024")]),
            "DEP_DEPENDENCY_MISSING",
        ),
        (
            4,
            profile_body(&nd, &[(&wrong_kind, "cp-024"), (&a, "cp-026")]),
            "DEP_DEPENDENCY_MISSING",
        ),
        (
            5,
            profile_body(&nd, &[(&a, "cp-026"), (&a, "cp-027")]),
            "MGT_FIELD_INVALID",
        ),
        (6, profile_body(&nd, &[]), "MGT_FIELD_INVALID"),
        (
            7,
            serde_json::to_vec(&serde_json::json!({
                "targets": {"devices": [nd, other]},
                "installs": [{"artifact": a, "target_instance": "cp-026"}],
            }))
            .unwrap(),
            "ERR_UNSUPPORTED",
        ),
        (
            8,
            profile_body(&nd, &[(&uncached, "cp-026")]),
            "CON_ARTIFACT_UNVERIFIED",
        ),
        (
            9,
            profile_body(&nd, &[("sha256:XYZ", "cp-026")]),
            "ERR_MALFORMED_MESSAGE",
        ),
        (
            10,
            serde_json::to_vec(&serde_json::json!({
                "targets": {"devices": [nd], "groups": []},
                "installs": [{"artifact": a, "target_instance": "cp-026"}],
            }))
            .unwrap(),
            "ERR_MALFORMED_MESSAGE",
        ),
        // the step's own InstallationCreate::check: an instance the card's v1 refuses
        (
            11,
            profile_body(&nd, &[(&a, "Not An Instance")]),
            "MGT_FIELD_INVALID",
        ),
    ] {
        let key = format!("ik_profile_pinned_{n:05}");
        assert_eq!(
            code_of(create_profile(&c, &admin, &key, &body)),
            want,
            "case {n}"
        );
    }
    assert_eq!(
        (jobs(&c), profiles(&c), c1(&c)),
        (j0, p0, a0),
        "a refused profile records nothing"
    );
    pass(&c, &card);
    assert_eq!(card.calls().len(), sent0, "nothing reaches the card");

    // ALLOW: B with A pinned (A on another instance)
    let v = ok(
        create_profile(
            &c,
            &admin,
            "ik_profile_pinned_00012",
            &profile_body(&nd, &[(&b, "cp-024"), (&a, "cp-026")]),
        ),
        201,
    );
    assert_eq!(v["steps"][0]["artifact"], a.as_str());
    assert_eq!(jobs(&c), j0 + 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: the card refuses A's install (its instance moved on: `DEP_GENERATION_CONFLICT`); the profile is `failed`
/// naming A's digest and that code, B's job is never created and later passes send nothing more. ALLOW: the success
/// test above is this flow with the card accepting.
#[test]
fn a_failed_step_fails_the_profile_and_creates_no_further_job() {
    let (d, c, admin) = served("profile-fail");
    let nd = card_at(&c, 0xE4);
    let a = provider(&c, &[]);
    let b = provider(&c, &[&a]);
    let card = Card::default();
    card.inst.lock().unwrap().set_generation(1);
    let v = ok(
        create_profile(
            &c,
            &admin,
            "ik_profile_fail_0000001",
            &profile_body(&nd, &[(&b, "cp-024"), (&a, "cp-023")]),
        ),
        201,
    );
    let id = v["id"].as_str().unwrap().to_owned();
    let v = run_profile(&c, &card, &id, 8);
    assert_eq!(v["state"], "failed", "{v}");
    assert_eq!(
        v["failed"],
        serde_json::json!({"artifact": a, "code": "DEP_GENERATION_CONFLICT"})
    );
    assert_eq!(v["steps"][0]["job_state"], "failed", "{v}");
    assert!(v["steps"][1]["job"].is_null(), "{v}");
    for _ in 0..3 {
        pass(&c, &card);
    }
    assert_eq!(jobs(&c), 1, "B's job is never created");
    assert_eq!(
        installs_sent(&card),
        vec![a.clone()],
        "B never reaches the card"
    );
    assert_eq!(view(&c, &id)["state"], "failed");
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a read-only administrator (no `console:jobs.run`) is `AUZ_DENIED`, nothing recorded and nothing sent. ALLOW:
/// the same request by an admin is accepted.
#[test]
fn a_caller_without_jobs_run_is_refused_a_profile_and_an_admin_is_accepted() {
    let (d, c, admin) = served("profile-rights");
    let nd = card_at(&c, 0xE5);
    let a = provider(&c, &[]);
    let card = Card::default();
    let body = profile_body(&nd, &[(&a, "cp-023")]);
    let p = PrincipalId::parse_text(&admin).unwrap();
    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    let before = c1(&c);
    assert_eq!(
        refused(create_profile(&c, &admin, "ik_profile_rights_00001", &body)),
        auz::AUZ_DENIED
    );
    assert_eq!((jobs(&c), profiles(&c), c1(&c)), (0, 0, before));
    pass(&c, &card);
    assert!(card.calls().is_empty(), "nothing reaches the card");
    c.store().set_role(p, ConsoleRole::Admin).unwrap();
    let after_role = c1(&c);
    let v = ok(
        create_profile(&c, &admin, "ik_profile_rights_00002", &body),
        201,
    );
    assert_eq!(v["state"], "running");
    assert_eq!(
        (jobs(&c), profiles(&c), c1(&c)),
        (1, 1, after_role + 1),
        "one batch: the profile, its first job and that job's record"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A console reopened mid-profile (after its first pass) resumes from the store: the profile completes with exactly
/// one job per step and the card installs each member once, in order.
#[test]
fn a_profile_resumes_after_a_reopen_without_a_second_job_for_a_step() {
    let (d, c, admin) = served("profile-reopen");
    let nd = card_at(&c, 0xE6);
    let a = provider(&c, &[]);
    let b = provider(&c, &[&a]);
    let card = Card::default();
    let v = ok(
        create_profile(
            &c,
            &admin,
            "ik_profile_reopen_00001",
            &profile_body(&nd, &[(&b, "cp-024"), (&a, "cp-023")]),
        ),
        201,
    );
    let id = v["id"].as_str().unwrap().to_owned();
    pass(&c, &card);
    drop(c);
    let (c, _, _) = crate::prepare_serving(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        Some("localhost"),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    assert_eq!(view(&c, &id)["state"], "running");
    let v = run_profile(&c, &card, &id, 10);
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(jobs(&c), 2);
    assert_eq!(installs_sent(&card), vec![a, b]);
    let _ = std::fs::remove_dir_all(&d);
}

/// S2.6 (XO MAJOR M2, 17 Nov): a plugin member installs by the card's plugin form. P (a cached `plugin`) depends on
/// the provider A. ALLOW: `[P (no instance), A=cp-023]` is ordered A, P; P's step records and shows no instance, its
/// job sends a create with no `target_instance`, the card double (the agent's plugin form: 201 `installed`) installs
/// it, and the profile ends `completed` with P's rollout `installed` (the card's own state) on P's digest. DENY, nothing recorded (no profile,
/// no job, no C1 record): P naming an instance, and A naming none.
#[test]
#[allow(clippy::too_many_lines)]
fn a_profile_installs_a_plugin_member_by_the_plugin_form() {
    let (d, c, admin) = served("profile-plugin");
    let nd = card_at(&c, 0xE7);
    let a = provider(&c, &[]);
    let p = provider_with(&c, vec![dependency(&a, ArtifactKind::Provider)]);
    let mut entry = c
        .store()
        .read(|e: &Enrollment| e.cache.iter().find(|x| x.artifact == p).cloned())
        .unwrap()
        .unwrap();
    entry.kind = "plugin".to_owned();
    seed(&c, vec![Rec::Cache(entry)]);
    let kinds = c
        .store()
        .read(|e: &Enrollment| {
            e.cache
                .iter()
                .filter(|x| x.artifact == p)
                .map(|x| x.kind.clone())
                .collect::<Vec<_>>()
        })
        .unwrap();
    assert_eq!(kinds, ["plugin"], "P's entry is the plugin's");
    let card = Card::default();
    card.inst.lock().unwrap().plugin_releases.push(p.clone());
    let body = |installs: serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({"targets": {"devices": [nd]}, "installs": installs}))
            .unwrap()
    };

    // DENY: the plugin naming an instance, and the provider naming none
    let before = (jobs(&c), profiles(&c), c1(&c));
    assert_eq!(
        code_of(create_profile(
            &c,
            &admin,
            "ik_profile_plugin_000001",
            &profile_body(&nd, &[(&p, "cp-024"), (&a, "cp-023")]),
        )),
        "MGT_FIELD_INVALID"
    );
    assert_eq!(
        code_of(create_profile(
            &c,
            &admin,
            "ik_profile_plugin_000002",
            &body(serde_json::json!([{"artifact": p}, {"artifact": a}])),
        )),
        "MGT_FIELD_INVALID"
    );
    assert_eq!((jobs(&c), profiles(&c), c1(&c)), before, "nothing recorded");

    // ALLOW: the plugin form for P, A's instance for A
    let v = ok(
        create_profile(
            &c,
            &admin,
            "ik_profile_plugin_000003",
            &body(
                serde_json::json!([{"artifact": p}, {"artifact": a, "target_instance": "cp-023"}]),
            ),
        ),
        201,
    );
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (
            v["steps"][0]["artifact"].as_str(),
            v["steps"][0]["target_instance"].as_str(),
            v["steps"][1]["artifact"].as_str(),
        ),
        (Some(a.as_str()), Some("cp-023"), Some(p.as_str())),
        "dependencies first: {v}"
    );
    assert!(v["steps"][1].get("target_instance").is_none(), "{v}");
    let v = run_profile(&c, &card, &id, 12);
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(installs_sent(&card), vec![a.clone(), p.clone()]);
    let plugin_create = card
        .inst
        .lock()
        .unwrap()
        .received
        .iter()
        .filter(|r| r.method == "POST")
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap())
        .find(|b| b["release"]["artifact_digest"] == p.as_str())
        .unwrap();
    assert!(
        plugin_create.get("target_instance").is_none(),
        "the plugin form: {plugin_create}"
    );
    let dj = v["steps"][1]["job"].as_str().unwrap().to_owned();
    let r = rollout(&c, &dj);
    assert_eq!(
        (r.state.as_str(), r.loaded_digest.as_deref()),
        // the card's plugin create staged P and activated nothing (40c MAJOR)
        ("installed", Some(p.as_str())),
        "{r:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}
