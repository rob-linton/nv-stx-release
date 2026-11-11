//! WP-D3-29 task 6 (t6a): a deployment job's targets resolved from device groups, per-card eligibility with the
//! excluded cards listed, and the offline-safety verdict (SEAM-23 §3.18.1 "Target resolution at create", §3.18.3;
//! INV-CON-45, INV-CON-27; nv-stx3's rulings R1-R6 of 10 November 2026).
//!
//! - A group with one eligible card answers 201 with the job for that card and the others listed in `excluded` with
//!   their reasons, in resolution order (devices first, then group members), each card once; the record survives a
//!   reopen.
//! - No eligible card is `CON_TARGET_INELIGIBLE` (409), two are `ERR_UNSUPPORTED`, an unknown or deleted group is
//!   `MGT_FIELD_INVALID` (`targets.groups`), an unknown role text `MGT_FIELD_INVALID` (`targets.roles`; t6b, which
//!   accepts role selectors, `tests/roles.rs`): each with no job recorded.
//! - A `core_upgrade` job records `offline_safety: not_applicable`; `rollout.group_size` 2 for it, or 0, is
//!   `MGT_FIELD_INVALID` (`rollout.group_size`) and a `stage` group size of 2 is `ERR_UNSUPPORTED`, each with nothing
//!   recorded.
//! - A job record written before the new fields decodes and re-encodes to the same bytes.
//! - `excluded` (and `target_warnings`) list at most `MAX_LISTED_TARGETS` (256) entries, with `*_truncated` and
//!   `*_total`, so a job over a group of about 900 ineligible members is recorded inside one journal frame.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use nv_stx_errors::mgt;
use nv_stx_types::id::DeviceGroupId;

use super::*;
use crate::store::REC_DEPLOYMENT_JOB;
use crate::store::groups::DeviceGroup;

fn group_id(b: u8) -> String {
    DeviceGroupId::from_bytes([b; 16]).unwrap().to_text()
}

fn group(gp: &str) -> Rec {
    Rec::Group(DeviceGroup {
        id: gp.to_owned(),
        name: format!("g-{gp}"),
        revision: 1,
        created_unix_ms: 1,
        deleted: false,
    })
}

/// A device of `state` delegating `actions`, member of `groups`.
fn member(nd: &str, actions: &[&str], state: &str, groups: &[&str]) -> Rec {
    let mut d = device(nd, actions, state);
    d.groups = groups.iter().map(|g| (*g).to_owned()).collect();
    Rec::Device(d)
}

fn targets_body(artifact: &str, devices: &[&str], groups: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "artifact": artifact,
        "targets": {"devices": devices, "groups": groups},
        "action": "stage"
    }))
    .unwrap()
}

/// The `field_errors[0].field_id` of a `MGT_FIELD_INVALID` problem, or a panic naming what came instead.
fn field_refused(a: Answer) -> String {
    match a {
        Answer::ProblemBody(st, b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(
                Some(st),
                registry::lookup(mgt::MGT_FIELD_INVALID).map(http_status_for)
            );
            assert_eq!(v["field_errors"][0]["code"], "MGT_FIELD_INVALID", "{v}");
            v["field_errors"][0]["field_id"]
                .as_str()
                .unwrap()
                .to_owned()
        }
        Answer::Problem(code, _) => panic!("problem {:?}", code.name()),
        Answer::Json(st, b) => panic!("{st}: {}", String::from_utf8_lossy(&b)),
        _ => panic!("no answer"),
    }
}

fn excluded_of(v: &serde_json::Value) -> Vec<(String, String)> {
    v["excluded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["device"].as_str().unwrap().to_owned(),
                x["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn pair(nd: &str, reason: &str) -> (String, String) {
    (nd.to_owned(), reason.to_owned())
}

/// A group of an eligible card, a revoked one and one without `packages`: 201 with the job for the eligible card and
/// the other two excluded with their reasons; a device listed beside the group comes first and is resolved once. The
/// job (and its `excluded`) survives a store reopen and its view is the same after it.
#[test]
fn a_group_with_one_eligible_card_creates_its_job_and_lists_the_excluded() {
    let (d, c, admin) = served("jobs-groups-one");
    let gp = group_id(0x41);
    let (good, revoked, plain) = (node(0x71), node(0x72), node(0x73));
    seed(
        &c,
        vec![
            group(&gp),
            member(&good, &["observe", "packages"], "registered", &[&gp]),
            member(&revoked, &["observe", "packages"], "revoked", &[&gp]),
            member(&plain, &["observe"], "registered", &[&gp]),
        ],
    );
    let e = cache(&c, &bytes(11));

    let v = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000001",
            &targets_body(&e.artifact, &[], &[&gp]),
        ),
        201,
    );
    assert_eq!(v["state"], "created");
    assert_eq!(v["targets"], serde_json::json!([good]));
    assert_eq!(v["devices"][0]["node_id"].as_str(), Some(good.as_str()));
    assert_eq!(v["devices"].as_array().unwrap().len(), 1);
    assert_eq!(
        excluded_of(&v),
        vec![
            pair(&revoked, "target_ineligible"),
            pair(&plain, "action_not_delegated")
        ]
    );
    assert!(v.get("offline_safety").is_none(), "{v}");
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    assert_eq!(ok(get(&c, &dj), 200)["excluded"], v["excluded"]);

    // a device before the group: resolved first, and once although the group names it too
    let w = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000002",
            &targets_body(&e.artifact, &[&plain], &[&gp]),
        ),
        201,
    );
    assert_eq!(w["targets"], serde_json::json!([good]));
    assert_eq!(
        excluded_of(&w),
        vec![
            pair(&plain, "action_not_delegated"),
            pair(&revoked, "target_ineligible")
        ]
    );
    assert_eq!(jobs(&c), 2);

    // the one-card request without a group is today's: an empty `excluded`
    let one = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000003",
            &body(&e.artifact, &[&good]),
        ),
        201,
    );
    assert_eq!(one["excluded"], serde_json::json!([]));

    let before = ok(get(&c, &dj), 200);
    drop(c);
    let s = crate::store::ConsoleStore::open(&d).unwrap();
    let (job, view) = s
        .read(|e: &Enrollment| {
            let j = e.jobs.iter().find(|j| j.id == dj).cloned().unwrap();
            let view = serde_json::to_value(job_view(&j, &e.rollouts)).unwrap();
            (j, view)
        })
        .unwrap();
    assert_eq!(
        job.excluded,
        vec![
            ExcludedTarget {
                device: revoked.clone(),
                reason: "target_ineligible".to_owned()
            },
            ExcludedTarget {
                device: plain.clone(),
                reason: "action_not_delegated".to_owned()
            },
        ]
    );
    assert_eq!(job.offline_safety, None);
    assert_eq!(
        view, before,
        "the view after a reopen is the view before it"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: a group whose only members are revoked or not delegated is `CON_TARGET_INELIGIBLE` (409), and a group of two
/// eligible cards is `ERR_UNSUPPORTED` (one card per job): no job recorded either way.
#[test]
fn a_group_with_no_or_several_eligible_cards_is_refused_with_nothing_recorded() {
    let (d, c, admin) = served("jobs-groups-none");
    let (dead, two) = (group_id(0x42), group_id(0x43));
    let (revoked, plain, a, b) = (node(0x81), node(0x82), node(0x83), node(0x84));
    seed(
        &c,
        vec![
            group(&dead),
            group(&two),
            member(&revoked, &["packages"], "revoked", &[&dead]),
            member(&plain, &["observe"], "registered", &[&dead]),
            member(&a, &["packages"], "registered", &[&two]),
            member(&b, &["packages"], "registered", &[&two]),
        ],
    );
    let e = cache(&c, &bytes(12));

    let code = refused(create(
        &c,
        &admin,
        "ik_groups_00000000011",
        &targets_body(&e.artifact, &[], &[&dead]),
    ));
    assert_eq!(code, con::CON_TARGET_INELIGIBLE);
    assert_eq!(registry::lookup(code).map(http_status_for), Some(409));
    assert_eq!(jobs(&c), 0, "no eligible card records no job");

    let code = refused(create(
        &c,
        &admin,
        "ik_groups_00000000012",
        &targets_body(&e.artifact, &[], &[&two]),
    ));
    assert_eq!(code, err::ERR_UNSUPPORTED);
    assert_eq!(jobs(&c), 0, "two eligible cards record no job");

    // two listed devices, both eligible, are the same refusal
    let code = refused(create(
        &c,
        &admin,
        "ik_groups_00000000013",
        &targets_body(&e.artifact, &[&a, &b], &[]),
    ));
    assert_eq!(code, err::ERR_UNSUPPORTED);
    assert_eq!(jobs(&c), 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// DENY: an unknown group, and a deleted one, are `MGT_FIELD_INVALID` naming `targets.groups`; since t6b an unknown
/// role text is `MGT_FIELD_INVALID` naming `targets.roles` (t6a had every role selector `ERR_UNSUPPORTED`); nothing
/// recorded. The administrator's right still refuses the whole request first.
#[test]
fn an_unknown_group_or_role_text_is_a_field_problem() {
    let (d, c, admin) = served("jobs-groups-unknown");
    let (live, gone) = (group_id(0x44), group_id(0x45));
    let nd = node(0x91);
    let deleted = DeviceGroup {
        id: gone.clone(),
        name: "gone".to_owned(),
        revision: 2,
        created_unix_ms: 1,
        deleted: true,
    };
    seed(
        &c,
        vec![
            group(&live),
            Rec::Group(deleted),
            member(&nd, &["packages"], "registered", &[&live, &gone]),
        ],
    );
    let e = cache(&c, &bytes(13));
    let unknown = group_id(0x46);
    for gp in [unknown.as_str(), gone.as_str(), "gp_not-an-id"] {
        let f = field_refused(create(
            &c,
            &admin,
            "ik_groups_00000000021",
            &targets_body(&e.artifact, &[], &[&live, gp]),
        ));
        assert_eq!(f, "targets.groups", "{gp}");
    }
    // t6b (RE-4) accepts role selectors (tests/roles.rs); an unknown role text is the field problem, nothing recorded
    let roles = serde_json::to_vec(&serde_json::json!({
        "artifact": e.artifact, "targets": {"groups": [live], "roles": ["Storage"]}, "action": "stage"
    }))
    .unwrap();
    assert_eq!(
        field_refused(create(&c, &admin, "ik_groups_00000000022", &roles)),
        "targets.roles"
    );
    // the right is the whole request's, never a per-card exclusion
    let p = PrincipalId::parse_text(&admin).unwrap();
    c.store().set_role(p, ConsoleRole::ReadOnly).unwrap();
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_groups_00000000023",
            &targets_body(&e.artifact, &[], &[&live]),
        )),
        auz::AUZ_DENIED
    );
    assert_eq!(jobs(&c), 0);
    c.store().set_role(p, ConsoleRole::Admin).unwrap();
    let v = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000024",
            &targets_body(&e.artifact, &[], &[&live]),
        ),
        201,
    );
    assert_eq!(v["targets"], serde_json::json!([nd]));
    let _ = std::fs::remove_dir_all(&d);
}

/// A cached `core` artifact (verified PDK precheck) of `tag`.
fn core_entry(c: &Console, tag: u8) -> CacheEntry {
    let mut e = cache(c, &bytes(tag));
    e.kind = "core".to_owned();
    seed(c, vec![Rec::Cache(e.clone())]);
    e
}

fn core_body(artifact: &str, groups: &[&str], rollout: Option<serde_json::Value>) -> Vec<u8> {
    let mut v = serde_json::json!({
        "artifact": artifact, "targets": {"groups": groups}, "action": "core_upgrade"
    });
    if let Some(r) = rollout {
        v["rollout"] = r;
    }
    serde_json::to_vec(&v).unwrap()
}

/// A `core_upgrade` job (here through a group, with a card that does not delegate `core_upgrade` excluded) records
/// `offline_safety: not_applicable`; `rollout.group_size` 2 for it, and 0 for any job, are `MGT_FIELD_INVALID` naming
/// `rollout.group_size`; a `stage` group size of 2 is `ERR_UNSUPPORTED`: nothing recorded. Group size 1 is accepted.
#[test]
fn a_core_upgrade_records_offline_safety_not_applicable_and_refuses_a_larger_group() {
    let (d, c, admin) = served("jobs-groups-core");
    let gp = group_id(0x47);
    let (up, pkg) = (node(0xA1), node(0xA2));
    seed(
        &c,
        vec![
            group(&gp),
            member(&up, &["observe", "core_upgrade"], "registered", &[&gp]),
            member(&pkg, &["observe", "packages"], "registered", &[&gp]),
        ],
    );
    let core = core_entry(&c, 14);
    let stage = cache(&c, &bytes(15));

    for (key, b) in [
        (
            "ik_groups_00000000031",
            core_body(
                &core.artifact,
                &[&gp],
                Some(serde_json::json!({"group_size": 2})),
            ),
        ),
        (
            "ik_groups_00000000032",
            core_body(
                &core.artifact,
                &[&gp],
                Some(serde_json::json!({"group_size": 0})),
            ),
        ),
    ] {
        assert_eq!(
            field_refused(create(&c, &admin, key, &b)),
            "rollout.group_size"
        );
    }
    let mut staged =
        serde_json::from_slice::<serde_json::Value>(&targets_body(&stage.artifact, &[], &[&gp]))
            .unwrap();
    staged["rollout"] = serde_json::json!({"group_size": 2});
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_groups_00000000033",
            &serde_json::to_vec(&staged).unwrap()
        )),
        err::ERR_UNSUPPORTED
    );
    staged["rollout"] = serde_json::json!({"group_size": 1, "rack_serial": true});
    assert_eq!(
        refused(create(
            &c,
            &admin,
            "ik_groups_00000000034",
            &serde_json::to_vec(&staged).unwrap()
        )),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(jobs(&c), 0, "every refusal above records nothing");

    let v = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000035",
            &core_body(
                &core.artifact,
                &[&gp],
                Some(serde_json::json!({"group_size": 1})),
            ),
        ),
        201,
    );
    assert_eq!(v["action"], "core_upgrade");
    assert_eq!(v["offline_safety"], "not_applicable");
    assert_eq!(v["targets"], serde_json::json!([up]));
    assert_eq!(excluded_of(&v), vec![pair(&pkg, "action_not_delegated")]);
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    let stored = c
        .store()
        .read(|e: &Enrollment| e.jobs.iter().find(|j| j.id == dj).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(stored.offline_safety.as_deref(), Some("not_applicable"));

    // a stage job through the same group: the core_upgrade-only card is excluded, no offline-safety verdict
    let s = ok(
        create(
            &c,
            &admin,
            "ik_groups_00000000036",
            &targets_body(&stage.artifact, &[], &[&gp]),
        ),
        201,
    );
    assert_eq!(s["targets"], serde_json::json!([pkg]));
    assert!(s.get("offline_safety").is_none(), "{s}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A `0xC00E` record as the console wrote it before `excluded` and `offline_safety` (a `stage` job and a
/// `core_upgrade` one) decodes with both empty and re-encodes to the same bytes; a record with both round-trips too.
#[test]
fn a_job_record_written_before_the_new_fields_decodes_and_re_encodes_byte_identically() {
    let old = [
        concat!(
            r#"{"id":"dj_00000000000000000000000001","artifact":"sha256:"#,
            "0000000000000000000000000000000000000000000000000000000000000001",
            r#"","artifact_kind":"provider","action":"stage","targets":["nd_00000000000000000000000001"],"#,
            r#""desired_generation":1,"state":"completed","revision":4,"created_by":"pr_00000000000000000000000001","#,
            r#""created_unix_ms":1762700000000,"idempotency_key":"ik_old_0000000000001","request_sha256":"ab"}"#
        ),
        concat!(
            r#"{"id":"dj_00000000000000000000000002","artifact":"sha256:"#,
            "0000000000000000000000000000000000000000000000000000000000000002",
            r#"","artifact_kind":"core","action":"core_upgrade","drain":true,"#,
            r#""targets":["nd_00000000000000000000000002"],"desired_generation":1,"state":"created","revision":1,"#,
            r#""created_by":"pr_00000000000000000000000001","created_unix_ms":1762700000001,"#,
            r#""idempotency_key":"ik_old_0000000000002","request_sha256":"cd"}"#
        ),
    ];
    for bytes in old {
        let Some(Rec::Job(j)) = Rec::decode(REC_DEPLOYMENT_JOB, 1, bytes.as_bytes()) else {
            panic!("{bytes}");
        };
        assert!(j.excluded.is_empty());
        assert_eq!(j.offline_safety, None);
        let (t, v, again) = Rec::Job(j).encode().unwrap();
        assert_eq!((t, v), (REC_DEPLOYMENT_JOB, 1));
        assert_eq!(String::from_utf8(again).unwrap(), bytes);
    }
    let Some(Rec::Job(mut j)) = Rec::decode(REC_DEPLOYMENT_JOB, 1, old[1].as_bytes()) else {
        panic!("decode");
    };
    j.excluded = vec![ExcludedTarget {
        device: "nd_00000000000000000000000003".to_owned(),
        reason: "target_ineligible".to_owned(),
    }];
    j.offline_safety = Some("not_applicable".to_owned());
    let (_, _, new) = Rec::Job(j.clone()).encode().unwrap();
    let text = String::from_utf8(new.clone()).unwrap();
    assert!(
        text.ends_with(r#","excluded":[{"device":"nd_00000000000000000000000003","reason":"target_ineligible"}],"offline_safety":"not_applicable"}"#),
        "{text}"
    );
    assert_eq!(Rec::decode(REC_DEPLOYMENT_JOB, 1, &new), Some(Rec::Job(j)));
}

/// A node ID for the `i`-th of many cards (more than `node`'s 255).
fn wide_node(i: u16) -> String {
    let mut b = [0xEE; 16];
    b[..2].copy_from_slice(&i.to_be_bytes());
    NodeId::from_bytes(b).unwrap().to_text()
}

/// A group `gp` of one eligible card and `revoked` revoked ones (IDs from `first`), seeded; answers the job view of a
/// create over the group and the group's resolution order.
fn create_over_wide_group(
    c: &Console,
    admin: &str,
    key: &str,
    gp: &str,
    first: u16,
    revoked: u16,
) -> (serde_json::Value, Vec<String>) {
    let good = wide_node(first);
    let mut recs = vec![
        group(gp),
        member(&good, &["observe", "packages"], "registered", &[gp]),
    ];
    for i in 1..=revoked {
        recs.push(member(
            &wide_node(first + i),
            &["observe", "packages"],
            "revoked",
            &[gp],
        ));
    }
    seed(c, recs);
    // one artifact per call (`first` is 1000, 2000, ...)
    let e = cache(c, &bytes(u8::try_from(first / 1000 + 100).unwrap()));
    let v = ok(
        create(c, admin, key, &targets_body(&e.artifact, &[], &[gp])),
        201,
    );
    assert_eq!(
        v["targets"],
        serde_json::json!([good]),
        "the one eligible card"
    );
    let order = c
        .store()
        .read(|e: &Enrollment| resolve(e, &[], &[gp.to_owned()], &[]).unwrap())
        .unwrap()
        .into_iter()
        .filter(|n| *n != good)
        .collect();
    (v, order)
}

/// At the bound: a group with 256 ineligible members lists all of them, untruncated, and its record carries no total;
/// with 257 the list keeps the first 256 in resolution order, `excluded_truncated` is true and `excluded_total` 257,
/// also after a reopen.
#[test]
fn the_excluded_list_is_capped_at_its_bound_with_a_flag_and_the_total() {
    let (d, c, admin) = served("jobs-groups-cap-bound");
    let (at, order) = create_over_wide_group(
        &c,
        &admin,
        "ik_groups_cap_000001",
        &group_id(0x51),
        1000,
        256,
    );
    let listed = excluded_of(&at);
    assert_eq!(listed.len(), MAX_LISTED_TARGETS);
    assert_eq!(listed.len(), 256);
    assert!(listed.iter().all(|(_, r)| r == "target_ineligible"));
    assert_eq!(
        listed.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        order
    );
    assert_eq!(at["excluded_truncated"], false, "{at}");
    assert_eq!(at["excluded_total"], 256);
    // the eligible card reports no role-assignment source: listed once, `roles_unreported` (RE-3)
    assert_eq!(at["target_warnings_truncated"], false);
    assert_eq!(at["target_warnings_total"], 1);

    let (over, order) = create_over_wide_group(
        &c,
        &admin,
        "ik_groups_cap_000002",
        &group_id(0x52),
        2000,
        257,
    );
    let listed: Vec<String> = excluded_of(&over).into_iter().map(|(n, _)| n).collect();
    assert_eq!(listed.len(), 256);
    assert_eq!(
        listed,
        order[..256].to_vec(),
        "the first 256 in resolution order"
    );
    assert_eq!(over["excluded_truncated"], true, "{over}");
    assert_eq!(over["excluded_total"], 257);

    let (dj_at, dj_over) = (
        at["deployment_job_id"].as_str().unwrap().to_owned(),
        over["deployment_job_id"].as_str().unwrap().to_owned(),
    );
    drop(c);
    let s = crate::store::ConsoleStore::open(&d).unwrap();
    let (a, o) = s
        .read(|e: &Enrollment| {
            let find = |dj: &str| e.jobs.iter().find(|j| j.id == dj).cloned().unwrap();
            (find(&dj_at), find(&dj_over))
        })
        .unwrap();
    assert_eq!(
        (a.excluded.len(), a.excluded_total),
        (256, 0),
        "no total while complete"
    );
    let (_, _, a_bytes) = Rec::Job(a).encode().unwrap();
    assert!(
        !String::from_utf8(a_bytes)
            .unwrap()
            .contains("excluded_total")
    );
    assert_eq!((o.excluded.len(), o.excluded_total), (256, 257));
    let _ = std::fs::remove_dir_all(&d);
}

/// About 900 ineligible members (the size whose uncapped list overflowed the 64 KiB journal frame and was answered
/// `AUZ_DEPENDENCY_UNAVAILABLE`): the job is recorded, lists 256 of them and says 900 in all.
#[test]
fn a_group_of_900_ineligible_members_records_its_job_with_the_list_truncated() {
    let (d, c, admin) = served("jobs-groups-cap-900");
    let (v, order) = create_over_wide_group(
        &c,
        &admin,
        "ik_groups_cap_000900",
        &group_id(0x53),
        3000,
        900,
    );
    let listed: Vec<String> = excluded_of(&v).into_iter().map(|(n, _)| n).collect();
    assert_eq!(listed, order[..256].to_vec());
    assert_eq!(v["excluded_truncated"], true, "{v}");
    assert_eq!(v["excluded_total"], 900);
    let dj = v["deployment_job_id"].as_str().unwrap().to_owned();
    assert_eq!(ok(get(&c, &dj), 200)["excluded_total"], 900);
    let _ = std::fs::remove_dir_all(&d);
}

/// A group repeated many times in one request resolves once: the targets and their order are those of naming it once
/// (MED-cap-1: resolution is linear under the store lock, never one pass per repetition).
#[test]
fn a_group_repeated_in_one_request_resolves_once() {
    let (d, c, admin) = served("jobs-groups-repeated");
    let gp = group_id(0x54);
    let mut recs = vec![group(&gp)];
    for i in 1..=40u16 {
        recs.push(member(
            &wide_node(4000 + i),
            &["observe", "packages"],
            "revoked",
            &[&gp],
        ));
    }
    seed(&c, recs);
    let (once, many) = c
        .store()
        .read(|e: &Enrollment| {
            let many: Vec<String> = std::iter::repeat_n(gp.clone(), 500).collect();
            (
                resolve(e, &[], std::slice::from_ref(&gp), &[]).unwrap(),
                resolve(e, &[], &many, &[]).unwrap(),
            )
        })
        .unwrap();
    assert_eq!(once.len(), 40);
    assert_eq!(many, once);
    let _ = admin;
    let _ = std::fs::remove_dir_all(&d);
}

/// A registry of `n` registered `storage` cards that report a role-assignment source, all delegating `packages`.
fn role_registry(n: u16) -> Enrollment {
    let mut e = Enrollment::default();
    for i in 0..n {
        let mut d = device(&wide_node(i), &["observe", "packages"], "registered");
        d.role_assignment = true;
        d.observed_roles = vec!["storage".to_owned()];
        e.devices.push(d);
    }
    e
}

/// The shortest of three timed runs of a create's resolution over `e` with a `targets.roles` of `storage` (resolve,
/// then each card's verdict for a plugin), and the verdicts.
fn timed_role_create(e: &Enrollment) -> (std::time::Duration, Vec<(String, CardVerdict)>) {
    let allowed = roles_for(ArtifactKind::Plugin);
    let groups = job_groups("stage", "plugin");
    let mut best = std::time::Duration::MAX;
    let mut out = Vec::new();
    for _ in 0..3 {
        let t = std::time::Instant::now();
        let all = resolve(e, &[], &[], &[DeploymentRole::Storage]).unwrap();
        out = card_verdicts(e, all, &groups, allowed);
        best = best.min(t.elapsed());
    }
    (best, out)
}

/// MED-1 of the MED-cap-1 review: a broad `targets.roles` over a large registry resolves every card and gives each its
/// verdict in time linear in the registry, never one registry scan per card. Four times the cards takes well under
/// eight times as long (a scan per card takes about sixteen), and every verdict equals the per-card lookup's.
#[test]
fn a_broad_role_selector_over_a_large_registry_stays_linear() {
    let (small, large) = (role_registry(2_000), role_registry(8_000));
    let (t_small, _) = timed_role_create(&small);
    let (t_large, verdicts) = timed_role_create(&large);
    assert_eq!(verdicts.len(), 8_000);
    let mut sorted: Vec<&str> = verdicts.iter().map(|(n, _)| n.as_str()).collect();
    sorted.sort_unstable();
    assert!(
        verdicts.iter().map(|(n, _)| n.as_str()).eq(sorted),
        "node order"
    );
    let allowed = roles_for(ArtifactKind::Plugin);
    let groups = job_groups("stage", "plugin");
    for (n, v) in &verdicts {
        // the oracle: the registry's own linear lookup, card by card
        assert_eq!(*v, card_verdict(large.device(n), &groups, allowed), "{n}");
        assert_eq!(*v, CardVerdict::Eligible, "{n}");
    }
    // an absolute allowance keeps scheduler noise on sub-millisecond runs from failing a linear resolution
    assert!(
        t_large <= t_small * 8 + std::time::Duration::from_millis(25),
        "4x the cards took {t_large:?} against {t_small:?}: not linear"
    );
}

/// The worst case fits one frame: both lists full of the longest reasons, with both totals, encode under
/// `nv_stx_journal::frame::MAX_PAYLOAD`; and the capping helpers count past the bound for either list.
#[test]
fn two_full_lists_of_the_longest_entries_fit_one_journal_frame() {
    let Some(Rec::Job(mut j)) = Rec::decode(
        REC_DEPLOYMENT_JOB,
        1,
        concat!(
            r#"{"id":"dj_00000000000000000000000001","artifact":"sha256:"#,
            "0000000000000000000000000000000000000000000000000000000000000001",
            r#"","artifact_kind":"native-dependency","action":"stage","targets":["nd_00000000000000000000000001"],"#,
            r#""desired_generation":1,"state":"completed","revision":4,"created_by":"pr_00000000000000000000000001","#,
            r#""created_unix_ms":1762700000000,"idempotency_key":"ik_old_0000000000001","request_sha256":"ab"}"#
        )
        .as_bytes(),
    ) else {
        panic!("decode");
    };
    let (mut total_x, mut total_w) = (0u64, 0u64);
    for i in 0..u16::MAX {
        push_capped(
            &mut j.excluded,
            &mut total_x,
            ExcludedTarget {
                device: wide_node(i),
                reason: "action_not_delegated".to_owned(),
            },
        );
        push_capped(
            &mut j.target_warnings,
            &mut total_w,
            TargetWarning {
                device: wide_node(i),
                reason: WARNING_ROLES_UNREPORTED.to_owned(),
            },
        );
    }
    assert_eq!((j.excluded.len(), j.target_warnings.len()), (256, 256));
    j.excluded_total = recorded_total(&j.excluded, total_x);
    j.target_warnings_total = recorded_total(&j.target_warnings, total_w);
    assert_eq!(j.target_warnings_total, u64::from(u16::MAX));
    assert_eq!(listed_total(256, j.target_warnings_total), (true, 65_535));
    assert_eq!(listed_total(3, 0), (false, 3));
    let (_, _, bytes) = Rec::Job(j.clone()).encode().unwrap();
    assert!(
        bytes.len() < nv_stx_journal::frame::MAX_PAYLOAD,
        "{} bytes",
        bytes.len()
    );
    assert_eq!(
        Rec::decode(REC_DEPLOYMENT_JOB, 1, &bytes),
        Some(Rec::Job(j))
    );
}
